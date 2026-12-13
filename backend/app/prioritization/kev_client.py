"""Local mirror of the CISA Known Exploited Vulnerabilities catalog, refreshed on a TTL."""

import logging
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session
from tenacity import retry, stop_after_attempt, wait_exponential

from app.models.threat_intel import KevEntry
from app.settings_store import get_float_setting, get_setting

logger = logging.getLogger(__name__)


@retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=1, max=8), reraise=True)
def _fetch_kev_catalog(feed_url: str) -> set[str]:
    with httpx.Client(timeout=15.0) as client:
        resp = client.get(feed_url)
        resp.raise_for_status()
        payload = resp.json()
    return {
        vuln["cveID"].strip().upper()
        for vuln in payload.get("vulnerabilities", [])
        if vuln.get("cveID")
    }


def _is_refresh_due(db: Session) -> bool:
    ttl_hours = get_float_setting(db, "kev_cache_ttl_hours")
    cutoff = datetime.now(timezone.utc) - timedelta(hours=ttl_hours)
    newest = db.query(func.max(KevEntry.added_at)).scalar()
    return newest is None or newest < cutoff


def get_kev_cve_set(db: Session) -> set[str]:
    """Returns the cached KEV CVE set, refreshing from CISA first if empty/stale.

    Feed URL and TTL come from settings_store (Exploitability settings page), falling back
    to the env-driven defaults in app/config.py.
    """
    from app import net_guard

    if not net_guard.offline() and _is_refresh_due(db):
        try:
            cve_ids = _fetch_kev_catalog(str(get_setting(db, "kev_feed_url")))
        except Exception:
            logger.exception("KEV feed refresh failed")
        else:
            existing = {row.cve_id for row in db.query(KevEntry.cve_id).all()}
            for cve_id in cve_ids - existing:
                db.add(KevEntry(cve_id=cve_id))
            db.commit()

    return {row.cve_id for row in db.query(KevEntry.cve_id).all()}
