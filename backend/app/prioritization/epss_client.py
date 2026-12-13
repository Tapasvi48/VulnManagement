"""FIRST.org EPSS score lookup, cached locally since EPSS updates at most daily."""

import logging
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session
from tenacity import retry, stop_after_attempt, wait_exponential

from app.models.threat_intel import EpssCache
from app.settings_store import get_float_setting, get_setting

logger = logging.getLogger(__name__)

_BATCH_SIZE = 100


@retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=1, max=8), reraise=True)
def _fetch_epss_batch(api_base: str, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
    with httpx.Client(timeout=10.0) as client:
        resp = client.get(api_base, params={"cve": ",".join(cve_ids)})
        resp.raise_for_status()
        payload = resp.json()

    result: dict[str, tuple[float, float]] = {}
    for row in payload.get("data", []):
        cve_id = row.get("cve")
        try:
            result[cve_id.upper()] = (float(row["epss"]), float(row["percentile"]))
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
    return result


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
        for cve_id, (score, percentile) in fetched.items():
            existing = db.get(EpssCache, cve_id)
            if existing is None:
                db.add(EpssCache(cve_id=cve_id, score=score, percentile=percentile))
            else:
                existing.score = score
                existing.percentile = percentile
            result[cve_id] = (score, percentile)
    db.commit()

    return result
