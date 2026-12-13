"""NVD 2.0 CVE enrichment: authoritative CVSS v3.1 and CWE weakness classes.

Different in shape from the exploit feeds, and the differences are the whole reason this is
its own module rather than another entry in exploit_intel:

  * It is per-CVE, not a bulk dataset. NVD has no "give me everything" download; you ask for
    one CVE (or a small page) at a time.
  * It is rate-limited hard. Without an API key NVD allows ~5 requests per rolling 30s; with
    a free key, ~50. We throttle to stay under the keyless limit and pass the key when set.
  * It is enrichment, not evidence. CWE does not say a vulnerability is being exploited, so it
    never touches the exploit-evidence tier. Its payoff is weakness clustering and a canonical
    CVSS to cross-check the scanner's number against. The one exception is the "Exploit" tag on
    NVD reference URLs: it only means "a PoC write-up is linked", so it feeds the weak nvd_poc
    tier (0.3) rather than the confirmed public_poc tier.

Everything is cached in cve_enrichment on a TTL and every call degrades gracefully: on a
failure or a throttle we log and return whatever is cached, so ingestion never blocks on NVD.
"""

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from app.models.threat_intel import CveEnrichment
from app.settings_store import get_float_setting, get_secret, get_setting

logger = logging.getLogger(__name__)

# Keyless NVD budget is ~5 requests / 30s. Stay comfortably under it: one request every 7s
# without a key. With a key the ceiling is ~50/30s, so 0.7s. A process-wide lock enforces the
# spacing across the scoring worker pool - the feed is per-CVE and the workers are parallel,
# so without this they would burst straight past the limit and get throttled to a crawl.
_KEYLESS_INTERVAL = 7.0
_KEYED_INTERVAL = 0.7
_rate_lock = threading.Lock()
_last_call = 0.0


def _throttle(has_key: bool) -> None:
    global _last_call
    interval = _KEYED_INTERVAL if has_key else _KEYLESS_INTERVAL
    with _rate_lock:
        wait = interval - (time.monotonic() - _last_call)
        if wait > 0:
            time.sleep(wait)
        _last_call = time.monotonic()


def _retryable(exc: BaseException) -> bool:
    """Network errors and 5xx get one more try. 403/429 do not: NVD's rolling window means
    an immediate retry is throttled again."""
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code >= 500
    return isinstance(exc, httpx.TransportError)


@retry(
    stop=stop_after_attempt(2),
    wait=wait_exponential(multiplier=1, min=2, max=10),
    retry=retry_if_exception(_retryable),
    reraise=True,
)
def _fetch_one(client: httpx.Client, api_base: str, cve_id: str) -> dict | None:
    resp = client.get(api_base, params={"cveId": cve_id})
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    payload = resp.json()
    vulns = payload.get("vulnerabilities") or []
    return vulns[0].get("cve") if vulns else None


@dataclass
class NvdRecord:
    """What we keep from one NVD 2.0 `cve` object."""

    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None  # "3.1" | "3.0" | "2.0" | None (no metric yet)
    cwe_ids: list[str] = field(default_factory=list)
    exploit_references: list[str] = field(default_factory=list)


def _pick_metric(entries: list) -> dict:
    """NVD can list several scorers for one version (NVD itself = "Primary", the CNA =
    "Secondary"). Prefer the Primary entry, else the first one with cvssData."""
    usable = [e for e in entries or [] if isinstance(e, dict) and isinstance(e.get("cvssData"), dict)]
    for entry in usable:
        if entry.get("type") == "Primary":
            return entry
    return usable[0] if usable else {}


def parse_cve(cve: dict) -> NvdRecord:
    """Parses an NVD 2.0 `cve` object. CVSS: v3.1, else v3.0, else v2 (older CVEs only ever
    got a v2 score); none of them = no score (NVD has not analysed the CVE yet)."""
    record = NvdRecord()
    metrics = cve.get("metrics") or {}
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entry = _pick_metric(metrics.get(key) or [])
        if not entry:
            continue
        data = entry["cvssData"]
        try:
            score = float(data.get("baseScore"))
        except (TypeError, ValueError):
            continue
        if not 0.0 <= score <= 10.0:
            continue
        record.cvss_score = score
        record.cvss_vector = data.get("vectorString") or None
        record.cvss_version = str(data.get("version") or version)
        break

    for weakness in cve.get("weaknesses", []) or []:
        for desc in weakness.get("description", []) or []:
            value = desc.get("value", "")
            # NVD uses sentinels like "NVD-CWE-noinfo"/"NVD-CWE-Other" for "no CWE assigned".
            if value.startswith("CWE-") and value not in record.cwe_ids:
                record.cwe_ids.append(value)

    # References whose tags include "Exploit" point at a public PoC/exploit write-up. Kept as
    # URLs so the evidence can be linked from the UI; they feed the weak nvd_poc tier only.
    for ref in cve.get("references", []) or []:
        if "Exploit" in (ref.get("tags") or []):
            url = ref.get("url", "")
            if url and url not in record.exploit_references:
                record.exploit_references.append(url)
    return record


def _parse(cve: dict) -> tuple[float | None, str | None, list[str], list[str]]:
    """(cvss_score, cvss_vector, cwe_ids, exploit_references) - kept for older callers."""
    r = parse_cve(cve)
    return r.cvss_score, r.cvss_vector, r.cwe_ids, r.exploit_references


def _apply(row: CveEnrichment, raw: dict | None) -> None:
    record = parse_cve(raw) if raw else NvdRecord()
    row.cvss_v3_score = record.cvss_score
    row.cvss_v3_vector = record.cvss_vector
    row.cvss_version = record.cvss_version
    row.cwe_ids = record.cwe_ids
    row.exploit_references = record.exploit_references
    row.fetched_at = datetime.now(timezone.utc)


def _is_throttle(exc: BaseException) -> bool:
    """NVD answers 403 (keyless or bad key over the limit) or 429 when throttling, and 503
    when overloaded. Continuing would only dig the hole deeper."""
    return isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (403, 429, 503)


def get_cve_enrichment(
    db: Session,
    cve_ids: list[str],
    *,
    fetch_missing: bool = True,
    max_fetch: int | None = None,
    force: bool = False,
) -> dict[str, CveEnrichment]:
    """Return {cve_id: CveEnrichment} for the given CVEs, using and refreshing cve_enrichment.

    Two call sites, two modes, because of the rate limit:

      * The scoring hot path calls with fetch_missing=False - cache only, instant, never
        stalls a parallel run waiting on NVD. Uncached CVEs simply have no enrichment yet.
      * The pre-warm phase (before the worker pool starts) calls with fetch_missing=True and a
        max_fetch cap, so each run enriches a bounded batch of new CVEs at NVD's pace and the
        rest fill in over subsequent runs. A free NVD key makes this ~10x faster.
      * The sandbox (force=True) always hits the live NVD feed for every CVE and writes
        through - it is a live view, never a cached one.

    A fetch failure leaves any stale row in place rather than dropping the data. Rows for CVEs
    NVD has nothing on are still written (empty CWE) so they are not re-requested every run.
    """
    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique:
        return {}

    ttl = get_float_setting(db, "nvd_cache_ttl_hours") or 168.0
    cutoff = datetime.now(timezone.utc) - timedelta(hours=ttl)
    cached = {row.cve_id: row for row in db.query(CveEnrichment).filter(CveEnrichment.cve_id.in_(unique)).all()}

    if force:
        missing, result = list(unique), {}
    else:
        result = {cve: row for cve, row in cached.items() if row.fetched_at >= cutoff}
        missing = [cve for cve in unique if cve not in result]
    if not missing or not fetch_missing:
        # Cache-only mode still returns any stale rows we have - stale CWE is fine, it does
        # not change. Only freshness of CVSS would lag, and NVD CVSS rarely moves.
        for cve in missing:
            if cve in cached:
                result[cve] = cached[cve]
        return result

    if max_fetch is not None:
        missing = missing[:max_fetch]

    api_base = str(get_setting(db, "nvd_api_base"))
    api_key = get_secret(db, "nvd_api_key")
    headers = {"apiKey": api_key} if api_key else {}

    with httpx.Client(timeout=20.0, headers=headers) as client:
        for cve in missing:
            _throttle(bool(api_key))
            try:
                raw = _fetch_one(client, api_base, cve)
            except Exception as exc:
                logger.exception("NVD enrichment fetch failed for %s", cve)
                if cve in cached:
                    result[cve] = cached[cve]  # keep the stale row rather than losing it
                if _is_throttle(exc):
                    break  # throttled: stop now, the next run carries on
                continue
            row = cached.get(cve) or CveEnrichment(cve_id=cve)
            _apply(row, raw)
            db.add(row)
            result[cve] = row
    db.commit()
    return result


@dataclass
class NvdRefresh:
    # {cve: (score before, score after)} for every CVE fetched this run
    scores: dict[str, tuple[float | None, float | None]] = field(default_factory=dict)
    attempted: int = 0
    fetched: int = 0
    errors: list[str] = field(default_factory=list)
    throttled: bool = False
    skipped: int = 0  # CVEs left for a later run (max_fetch / throttle)


def max_fetch_per_run(db: Session) -> int:
    """How many CVEs one scheduled refresh may ask NVD for: ~6 minutes at the documented rate
    either way - 50 keyless (one request / 7 s), 500 with an API key (one / 0.7 s)."""
    return 500 if get_secret(db, "nvd_api_key") else 50


def refresh_missing_cvss(db: Session, cve_ids: list[str], *, max_fetch: int | None = None) -> NvdRefresh:
    """Fetches NVD for the given CVEs that still have no CVSS score: no cve_enrichment row,
    or a row without a score that is older than nvd_cache_ttl_hours (a fresh "NVD has no
    metric yet" row is not asked again before its TTL). At most max_fetch requests, paced to
    NVD's rate limit; on 403/429/503 the run stops and the rest wait for the next run.
    Errors are collected, never raised; a failed CVE keeps its cached row. Commits."""
    from app.prioritization.feed_status import describe_error

    out = NvdRefresh()
    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique:
        return out
    ttl = get_float_setting(db, "nvd_cache_ttl_hours") or 168.0
    cutoff = datetime.now(timezone.utc) - timedelta(hours=ttl)
    cached = {row.cve_id: row for row in db.query(CveEnrichment).filter(CveEnrichment.cve_id.in_(unique)).all()}
    todo = [
        cve for cve in unique
        if cve not in cached or (cached[cve].cvss_v3_score is None and cached[cve].fetched_at < cutoff)
    ]
    limit = max_fetch if max_fetch is not None else max_fetch_per_run(db)
    out.skipped = max(0, len(todo) - limit)
    todo = todo[:limit]
    if not todo:
        return out

    api_base = str(get_setting(db, "nvd_api_base"))
    api_key = get_secret(db, "nvd_api_key")
    headers = {"apiKey": api_key} if api_key else {}
    unreachable = 0
    with httpx.Client(timeout=20.0, headers=headers) as client:
        for index, cve in enumerate(todo):
            _throttle(bool(api_key))
            out.attempted += 1
            try:
                raw = _fetch_one(client, api_base, cve)
            except Exception as exc:  # noqa: BLE001 - keep the cached row, carry on (or stop)
                out.errors.append(f"{cve}: {describe_error(exc)}")
                unreachable = unreachable + 1 if isinstance(exc, httpx.TransportError) else 0
                # Throttled, or NVD unreachable three times running: waiting out the pacing
                # for every remaining CVE would only stall the refresh.
                if _is_throttle(exc) or unreachable >= 3:
                    out.throttled = _is_throttle(exc)
                    out.skipped += len(todo) - index - 1
                    break
                continue
            unreachable = 0
            row = cached.get(cve)
            before = row.cvss_v3_score if row is not None else None
            if row is None:
                row = CveEnrichment(cve_id=cve)
                db.add(row)
            _apply(row, raw)
            out.fetched += 1
            out.scores[cve] = (before, row.cvss_v3_score)
            db.commit()
    return out
