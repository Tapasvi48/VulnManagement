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

Incremental sync (sync_changes, run by the scheduled intel refresh)
-------------------------------------------------------------------
The CVE API 2.0 is also a change feed: lastModStartDate / lastModEndDate (both required, at
most 120 days apart), resultsPerPage up to 2000, startIndex paging. After the first run the
refresh asks only for CVEs NVD modified since the last good pull (the watermark on the
"nvd" intel_feed_status row, minus a small overlap) and updates the ones we track - CVSS
re-scores, new CWEs, vulnStatus "Rejected" - so the cost is proportional to NVD's daily churn
(a few pages), not to the estate. The very first run has no watermark: it backfills only the
CVEs present in our data (per CVE, bounded per run), and the watermark starts from then.
Requests are paced with a sliding window at NVD's documented budget (5 per 30 s keyless,
50 per 30 s with an apiKey header) and 429 / 403 / 503 answers honour Retry-After.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session

from app.models.threat_intel import CveEnrichment
from app.prioritization import feed_http
from app.settings_store import get_float_setting, get_secret, get_setting

logger = logging.getLogger(__name__)

# NVD's documented budget: 5 requests in a rolling 30 s window without a key, 50 with one.
# A process-wide sliding-window limiter enforces it across the scoring worker pool and the
# scheduled refresh - the feed is per-CVE and the workers are parallel, so without this they
# would burst straight past the limit and get throttled to a crawl.
KEYLESS_BUDGET = (5, 30.0)
KEYED_BUDGET = (50, 30.0)
_keyless_limiter = feed_http.RateLimiter(*KEYLESS_BUDGET)
_keyed_limiter = feed_http.RateLimiter(*KEYED_BUDGET)
# The change feed's documented limits.
MAX_WINDOW = timedelta(days=120)
PAGE_SIZE = 2000
# Re-read a few minutes before the watermark: NVD's lastModified and our clock are not one
# clock, and an update stamped just before the previous pull's end must not slip through.
WATERMARK_OVERLAP = timedelta(minutes=15)
# Safety stop per run (2000 records a page); a backlog carries on from the watermark.
MAX_PAGES_PER_RUN = 200
# NVD asks API users to sync the change feed no more often than every two hours; a run that
# comes sooner (Sync all straight after the scheduled refresh) reads nothing.
MIN_SYNC_INTERVAL = timedelta(hours=2)


def change_feed_watermark(db: Session) -> datetime | None:
    """Up to when the change feed has been applied (None before the first incremental run).
    Every cached CVE is rewritten by the change feed when NVD modifies it, so a cached row is
    current up to max(its fetched_at, this watermark) and never needs a per-CVE re-fetch."""
    from app.prioritization import feed_status

    status = feed_status.get(db, FEED_ID)
    if status is None or not status.watermark or not status.last_success_at:
        return None
    try:
        moment = datetime.fromisoformat(status.watermark)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _row_is_current(row: CveEnrichment, cutoff: datetime, watermark: datetime | None) -> bool:
    fetched = row.fetched_at
    if fetched is not None and fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    return (fetched is not None and fetched >= cutoff) or (watermark is not None and watermark >= cutoff)


def _throttle(has_key: bool) -> None:
    (_keyed_limiter if has_key else _keyless_limiter).acquire()


def _fetch_one(client: httpx.Client, api_base: str, cve_id: str) -> dict | None:
    """One CVE record, None when NVD has none. Network errors and 5xx get one more try; a
    429 / 403 only when NVD says how long to wait (Retry-After) - NVD's rolling window means
    an immediate retry is throttled again, so without one the caller stops its run."""
    resp = feed_http.request(
        client, "GET", api_base, params={"cveId": cve_id}, attempts=2, base_delay=2.0,
        retry_statuses={403, 429, 500, 502, 503, 504}, hint_required={403, 429}, passthrough=(404,),
    )
    if resp.status_code == 404:
        return None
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


def _nvd_time(value) -> datetime | None:
    """NVD timestamps ("2026-11-01T12:00:00.000", UTC, no offset) as aware datetimes."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _apply(row: CveEnrichment, raw: dict | None) -> None:
    record = parse_cve(raw) if raw else NvdRecord()
    row.cvss_v3_score = record.cvss_score
    row.cvss_v3_vector = record.cvss_vector
    row.cvss_version = record.cvss_version
    row.cwe_ids = record.cwe_ids
    row.exploit_references = record.exploit_references
    row.fetched_at = datetime.now(timezone.utc)
    if raw:
        row.nvd_last_modified = _nvd_time(raw.get("lastModified"))
        row.nvd_published = _nvd_time(raw.get("published")) or row.nvd_published
        status = str(raw.get("vulnStatus") or "").strip()
        row.vuln_status = status[:32] or None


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
        # A cached row is never asked again per CVE while the change feed keeps it current.
        watermark = change_feed_watermark(db) if fetch_missing else None
        result = {cve: row for cve, row in cached.items() if _row_is_current(row, cutoff, watermark)}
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
    # A row without a score (NVD has no metric yet, or no record: "not found" is remembered as
    # an empty row) is asked again after the TTL - unless the change feed has run since, which
    # rewrites it the moment NVD adds a metric or publishes the record.
    watermark = change_feed_watermark(db)
    todo = [
        cve for cve in unique
        if cve not in cached or (cached[cve].cvss_v3_score is None
                                 and not _row_is_current(cached[cve], cutoff, watermark))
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


# ---------------------------------------------------------------------------
# Change feed (lastModStartDate / lastModEndDate)
# ---------------------------------------------------------------------------

FEED_ID = "nvd"


def _nvd_param(moment: datetime) -> str:
    """NVD's extended ISO-8601 form with an explicit offset (both dates are required)."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def change_windows(start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    """[start, end) cut into windows NVD accepts (at most MAX_WINDOW each)."""
    windows = []
    cursor = start
    while cursor < end:
        stop = min(cursor + MAX_WINDOW, end)
        windows.append((cursor, stop))
        cursor = stop
    return windows


@dataclass
class NvdSync:
    mode: str = "incremental"  # incremental | backfill (first run: no watermark yet)
    watermark: datetime | None = None  # where the next run starts (None = unchanged)
    windows: int = 0
    pages: int = 0
    modified_total: int = 0  # records NVD reported modified in the windows read
    updated: int = 0  # of those, CVEs we track whose record we rewrote
    rejected: set[str] = field(default_factory=set)
    # {cve: (CVSS before, CVSS after)} for every tracked CVE written this run
    scores: dict[str, tuple[float | None, float | None]] = field(default_factory=dict)
    complete: bool = True  # False when the page cap or a throttle cut the run short
    skipped_recent: bool = False  # the last sync was under MIN_SYNC_INTERVAL ago: nothing read
    throttled: bool = False
    errors: list[str] = field(default_factory=list)
    requests: int = 0
    retries: int = 0
    waited_seconds: float = 0.0

    def details(self) -> dict:
        return {
            "mode": self.mode, "windows": self.windows, "pages": self.pages,
            "modified_total": self.modified_total, "updated": self.updated,
            "rejected": len(self.rejected), "complete": self.complete, "throttled": self.throttled,
            "skipped_recent": self.skipped_recent,
            "requests": self.requests, "retries": self.retries,
            "waited_seconds": round(self.waited_seconds, 1),
        }


def _apply_change(row: CveEnrichment, cve: dict) -> bool:
    """Rewrites a tracked row from a change-feed record. False when the record is the one we
    already hold (same lastModified) - re-reading the overlap costs nothing."""
    modified = _nvd_time(cve.get("lastModified"))
    if modified is not None and row.nvd_last_modified is not None and modified <= row.nvd_last_modified:
        return False
    _apply(row, cve)
    return True


def sync_changes(
    db: Session,
    tracked: set[str],
    *,
    now: datetime | None = None,
    max_pages: int = MAX_PAGES_PER_RUN,
) -> NvdSync:
    """Reads NVD's change feed from the stored watermark to `now` and rewrites the
    cve_enrichment rows of the CVEs in `tracked` (plus any CVE already cached) that NVD
    modified. Returns the new watermark to store; with no watermark yet (first run) it reads
    nothing and returns mode "backfill" with the watermark set to `now` - the caller then
    backfills the tracked CVEs per CVE (refresh_missing_cvss). Commits page by page. Raises
    only when the very first request fails (nothing done); a later failure stops the run and
    keeps the watermark at the last window read completely."""
    from app.prioritization import feed_status
    from app.prioritization.feed_status import describe_error

    now = now or datetime.now(timezone.utc)
    out = NvdSync()
    status = feed_status.get(db, FEED_ID)
    previous = None
    if status is not None and status.watermark:
        try:
            previous = datetime.fromisoformat(status.watermark)
        except ValueError:
            previous = None
    if previous is None:
        out.mode = "backfill"
        out.watermark = now
        return out
    if previous.tzinfo is None:
        previous = previous.replace(tzinfo=timezone.utc)
    if now - previous < MIN_SYNC_INTERVAL:
        out.watermark = previous
        out.skipped_recent = True
        return out

    wanted = {c.upper() for c in tracked}
    cached_ids = {r[0] for r in db.query(CveEnrichment.cve_id).all()}
    wanted |= cached_ids
    api_base = str(get_setting(db, "nvd_api_base"))
    api_key = get_secret(db, "nvd_api_key")
    headers = {"apiKey": api_key} if api_key else {}
    stats = feed_http.CallStats()
    start = previous - WATERMARK_OVERLAP
    windows = change_windows(start, now)
    out.watermark = previous
    with httpx.Client(timeout=60.0, headers=headers) as client:
        for window_start, window_end in windows:
            index = 0
            while True:
                if out.pages >= max_pages:
                    out.complete = False
                    break
                _throttle(bool(api_key))
                params = {
                    "lastModStartDate": _nvd_param(window_start),
                    "lastModEndDate": _nvd_param(window_end),
                    "resultsPerPage": PAGE_SIZE,
                    "startIndex": index,
                }
                try:
                    resp = feed_http.request(
                        client, "GET", api_base, params=params, attempts=4, base_delay=6.0,
                        retry_statuses={403, 429, 500, 502, 503, 504}, passthrough=(), stats=stats,
                    )
                    payload = resp.json()
                except Exception as exc:  # noqa: BLE001
                    if out.pages == 0 and out.windows == 0:
                        raise
                    out.errors.append(describe_error(exc))
                    out.throttled = _is_throttle(exc)
                    out.complete = False
                    break
                out.pages += 1
                items = payload.get("vulnerabilities") or []
                try:
                    total = int(payload.get("totalResults", len(items)))
                except (TypeError, ValueError):
                    total = len(items)
                if index == 0:
                    out.modified_total += total
                hits = []
                for item in items:
                    cve = (item or {}).get("cve") if isinstance(item, dict) else None
                    cve_id = str((cve or {}).get("id") or "").upper()
                    if cve_id and cve_id in wanted:
                        hits.append((cve_id, cve))
                if hits:
                    rows = {r.cve_id: r for r in db.query(CveEnrichment).filter(
                        CveEnrichment.cve_id.in_([h[0] for h in hits])).all()}
                    for cve_id, cve in hits:
                        row = rows.get(cve_id)
                        if row is None:
                            before = None
                            row = CveEnrichment(cve_id=cve_id)
                            db.add(row)
                            rows[cve_id] = row
                            _apply(row, cve)
                        else:
                            before = row.cvss_v3_score
                            if not _apply_change(row, cve):
                                continue
                        out.updated += 1
                        out.scores[cve_id] = (before, row.cvss_v3_score)
                        if str(cve.get("vulnStatus") or "").lower() == "rejected":
                            out.rejected.add(cve_id)
                    db.commit()
                index += len(items)
                if not items or index >= total:
                    break
            if not out.complete:
                break
            out.windows += 1
            out.watermark = window_end
    out.requests, out.retries, out.waited_seconds = stats.requests, stats.retries, stats.waited_seconds
    return out


# ---------------------------------------------------------------------------
# Catalog backfill: the whole NVD catalog paged, for a large estate's first fill
# ---------------------------------------------------------------------------

# Above this many tracked CVEs without an NVD record, paging the whole catalog (~150 pages of
# 2,000) is far cheaper than one request per CVE: 50,000 CVEs per CVE take 8+ hours at the
# keyed rate limit (50 / 30 s), the catalog takes ~150 requests. Only tracked CVEs are stored.
CATALOG_BACKFILL_MIN = 1000


@dataclass
class NvdCatalogBackfill:
    start_index: int = 0
    next_index: int | None = None  # where the next run resumes; None = done
    pages: int = 0
    total: int = 0
    written: int = 0
    scores: dict[str, tuple[float | None, float | None]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    throttled: bool = False
    requests: int = 0
    waited_seconds: float = 0.0

    def details(self) -> dict:
        return {"catalog_start": self.start_index, "catalog_index": self.next_index, "catalog_pages": self.pages,
                "catalog_total": self.total, "catalog_written": self.written, "catalog_throttled": self.throttled}


def missing_tracked(db: Session, tracked: set[str]) -> set[str]:
    """Tracked CVEs that have no cve_enrichment row at all."""
    have: set[str] = set()
    ordered = sorted(tracked)
    for start in range(0, len(ordered), 5000):
        chunk = ordered[start:start + 5000]
        have |= {r[0] for r in db.query(CveEnrichment.cve_id).filter(CveEnrichment.cve_id.in_(chunk)).all()}
    return set(tracked) - have


def backfill_catalog(db: Session, tracked: set[str], *, start_index: int = 0,
                     max_pages: int = MAX_PAGES_PER_RUN) -> NvdCatalogBackfill:
    """Pages NVD's whole catalog from start_index and writes the tracked CVEs that have no
    record yet. Resumable: next_index says where to go on (None once the catalog is read).
    Raises only when the first request fails; a later failure stops with next_index set."""
    from app.prioritization.feed_status import describe_error

    out = NvdCatalogBackfill(start_index=start_index, next_index=start_index)
    wanted = missing_tracked(db, {c.upper() for c in tracked})
    if not wanted:
        out.next_index = None
        return out
    api_base = str(get_setting(db, "nvd_api_base"))
    api_key = get_secret(db, "nvd_api_key")
    stats = feed_http.CallStats()
    index = start_index
    with httpx.Client(timeout=120.0, headers={"apiKey": api_key} if api_key else {}) as client:
        while out.pages < max_pages and wanted:
            _throttle(bool(api_key))
            try:
                resp = feed_http.request(
                    client, "GET", api_base, params={"resultsPerPage": PAGE_SIZE, "startIndex": index},
                    attempts=4, base_delay=6.0, retry_statuses={403, 429, 500, 502, 503, 504}, passthrough=(),
                    stats=stats)
                payload = resp.json()
            except Exception as exc:  # noqa: BLE001
                if out.pages == 0:
                    raise
                out.errors.append(describe_error(exc))
                out.throttled = _is_throttle(exc)
                break
            out.pages += 1
            items = payload.get("vulnerabilities") or []
            try:
                out.total = int(payload.get("totalResults", 0))
            except (TypeError, ValueError):
                out.total = 0
            for item in items:
                cve = (item or {}).get("cve") if isinstance(item, dict) else None
                cve_id = str((cve or {}).get("id") or "").upper()
                if cve_id in wanted:
                    row = CveEnrichment(cve_id=cve_id)
                    _apply(row, cve)
                    db.add(row)
                    wanted.discard(cve_id)
                    out.written += 1
                    out.scores[cve_id] = (None, row.cvss_v3_score)
            db.commit()
            index += len(items)
            out.next_index = index
            if not items or index >= out.total:
                out.next_index = None
                break
    out.requests, out.waited_seconds = stats.requests, stats.waited_seconds
    return out
