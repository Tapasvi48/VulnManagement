"""FIRST.org EPSS score lookup, cached locally since EPSS updates at most daily.

The API (https://api.first.org/data/v1/epss) takes a comma-separated `cve` list and answers
{"status": "OK", "total": N, "offset": 0, "limit": 100, "data": [{"cve", "epss",
"percentile", "date"}, ...]}, with "epss" and "percentile" as strings. Results are paged
(`limit`/`offset`), so a batch is read until every page is in.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from app.models.threat_intel import EpssCache
from app.settings_store import get_float_setting, get_setting

logger = logging.getLogger(__name__)

FEED_ID = "epss"
_BATCH_SIZE = 100
# Safety stop for a server that keeps reporting more pages than it sends.
_MAX_PAGES = 50


def _retryable(exc: BaseException) -> bool:
    """Network errors, 429 and 5xx are worth another try; a 4xx or a malformed body is not."""
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code == 429 or exc.response.status_code >= 500
    return isinstance(exc, httpx.TransportError)


def parse_epss_page(payload: object) -> tuple[dict[str, tuple[float, float]], int]:
    """({cve_id: (score, percentile)}, total) from one EPSS API page. Rows with a missing or
    non-numeric score are skipped; a body without a `data` list raises ValueError."""
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise ValueError("EPSS response has no 'data' list")
    result: dict[str, tuple[float, float]] = {}
    for row in payload["data"]:
        if not isinstance(row, dict):
            continue
        try:
            cve_id = str(row["cve"]).strip().upper()
            score, percentile = float(row["epss"]), float(row["percentile"])
        except (KeyError, TypeError, ValueError):
            continue
        if cve_id.startswith("CVE-") and 0.0 <= score <= 1.0:
            result[cve_id] = (score, percentile)
    try:
        total = int(payload.get("total", len(payload["data"])))
    except (TypeError, ValueError):
        total = len(payload["data"])
    return result, total


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=1, max=8),
    retry=retry_if_exception(_retryable),
    reraise=True,
)
def _fetch_page(client: httpx.Client, api_base: str, cve_ids: list[str], offset: int) -> dict:
    params: dict = {"cve": ",".join(cve_ids), "limit": _BATCH_SIZE}
    if offset:
        params["offset"] = offset
    resp = client.get(api_base, params=params)
    resp.raise_for_status()
    try:
        return resp.json()
    except ValueError as exc:
        raise ValueError("EPSS response is not JSON") from exc


def _fetch_epss_batch(api_base: str, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
    """Scores for up to _BATCH_SIZE CVEs, following the API's pages until `total` is in."""
    result: dict[str, tuple[float, float]] = {}
    with httpx.Client(timeout=20.0) as client:
        offset = 0
        for _ in range(_MAX_PAGES):
            payload = _fetch_page(client, api_base, cve_ids, offset)
            page, total = parse_epss_page(payload)
            rows = len(payload.get("data") or [])
            result.update(page)
            offset += rows
            if rows == 0 or offset >= total:
                break
    return result


def _store(db: Session, fetched: dict[str, tuple[float, float]]) -> None:
    now = datetime.now(timezone.utc)
    for cve_id, (score, percentile) in fetched.items():
        existing = db.get(EpssCache, cve_id)
        if existing is None:
            db.add(EpssCache(cve_id=cve_id, score=score, percentile=percentile, fetched_at=now))
        else:
            existing.score = score
            existing.percentile = percentile
            existing.fetched_at = now  # onupdate does not fire when the values are unchanged


@dataclass
class EpssRefresh:
    scores: dict[str, tuple[float, float]] = field(default_factory=dict)  # freshly fetched
    batches: int = 0
    failed_batches: int = 0
    errors: list[str] = field(default_factory=list)


def refresh_epss_scores(db: Session, cve_ids: list[str]) -> EpssRefresh:
    """Re-fetches EPSS for every given CVE (TTL ignored), in batches of _BATCH_SIZE, and
    writes the results through to epss_cache. A failed batch leaves its cached scores as they
    were and is reported in `errors`; the other batches still land. Commits."""
    from app.prioritization.feed_status import describe_error

    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    out = EpssRefresh()
    api_base = str(get_setting(db, "epss_api_base"))
    for start in range(0, len(unique), _BATCH_SIZE):
        chunk = unique[start : start + _BATCH_SIZE]
        out.batches += 1
        try:
            fetched = _fetch_epss_batch(api_base, chunk)
        except Exception as exc:  # noqa: BLE001 - keep the cached scores for this batch
            out.failed_batches += 1
            out.errors.append(describe_error(exc))
            logger.warning("EPSS refresh failed for %d CVE(s): %s", len(chunk), out.errors[-1])
            continue
        _store(db, fetched)
        out.scores.update(fetched)
        db.commit()
    return out


def get_epss_scores(
    db: Session, cve_ids: list[str], *, force: bool = False
) -> dict[str, tuple[float, float]]:
    """Returns {cve_id: (score, percentile)} for the given CVEs, using/refreshing epss_cache.

    force=True (the sandbox's live mode) re-fetches every CVE from the live feed and writes
    through to the cache, instead of serving whatever is already cached."""
    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique:
        return {}

    cutoff = datetime.now(timezone.utc) - timedelta(
        hours=get_float_setting(db, "epss_cache_ttl_hours")
    )
    cached = db.query(EpssCache).filter(EpssCache.cve_id.in_(unique)).all()
    if force:
        result: dict[str, tuple[float, float]] = {}
    else:
        result = {row.cve_id: (row.score, row.percentile) for row in cached if row.fetched_at >= cutoff}

    from app import net_guard

    api_base = str(get_setting(db, "epss_api_base"))
    missing = [c for c in unique if c not in result]
    stale = {row.cve_id: (row.score, row.percentile) for row in cached}
    for start in range(0, len(missing), _BATCH_SIZE):
        chunk = missing[start : start + _BATCH_SIZE]
        try:
            if net_guard.offline():
                raise ConnectionError("public intel is offline")
            fetched = _fetch_epss_batch(api_base, chunk)
        except Exception:
            if not net_guard.offline():
                logger.exception("EPSS fetch failed for %d CVE(s)", len(chunk))
            # The feed is unreachable: an older cached score is far better than none (a
            # missing EPSS silently drops a vulnerability's likelihood to zero).
            for cve_id in chunk:
                if cve_id in stale:
                    result[cve_id] = stale[cve_id]
            continue
        _store(db, fetched)
        result.update(fetched)
    db.commit()

    return result
