"""Local mirror of the CISA Known Exploited Vulnerabilities catalog, refreshed on a TTL.

Two callers:
  * the scoring path (get_kev_cve_set) refreshes the mirror when the last successful pull is
    older than kev_cache_ttl_hours, and otherwise reads the local table;
  * the scheduled intel refresh (app/prioritization/intel_refresh.py) forces a pull with
    refresh_kev_catalog() and rescores the open vulnerabilities whose KEV status moved.

A failed pull never empties the mirror: the previous catalog stays in place and the error is
recorded on the feed's status row (intel_feed_status, feed "cisa_kev").
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from app.models.threat_intel import KevEntry
from app.prioritization import feed_status
from app.settings_store import get_float_setting, get_setting

logger = logging.getLogger(__name__)

FEED_ID = "cisa_kev"
# After a failed pull the scoring path waits this long before trying again, so a run of
# thousands of vulnerabilities does not re-download (and re-fail) the catalog for each one.
_RETRY_AFTER_FAILURE = timedelta(minutes=15)
# A pull that returns far fewer CVEs than the mirror holds is treated as a broken download,
# not as CISA delisting most of the catalog: the mirror is kept and the pull fails.
_MIN_SHRINK_RATIO = 0.9


def _retryable(exc: BaseException) -> bool:
    """Network errors, 429 and 5xx are worth another try; a 4xx or a malformed body is not."""
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code == 429 or exc.response.status_code >= 500
    return isinstance(exc, httpx.TransportError)


def parse_kev_catalog(payload: object) -> set[str]:
    """CVE IDs from the CISA KEV JSON feed ({"catalogVersion", "count", "vulnerabilities":
    [{"cveID": ...}, ...]}). Raises ValueError on anything that is not that shape, so an HTML
    error page or a truncated body can never be mistaken for an empty catalog."""
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("CISA KEV response has no 'vulnerabilities' list")
    cves: set[str] = set()
    for vuln in payload["vulnerabilities"]:
        if not isinstance(vuln, dict):
            continue
        cve_id = str(vuln.get("cveID") or "").strip().upper()
        if cve_id.startswith("CVE-"):
            cves.add(cve_id)
    return cves


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=1, max=8),
    retry=retry_if_exception(_retryable),
    reraise=True,
)
def _fetch_kev_catalog(feed_url: str) -> set[str]:
    with httpx.Client(timeout=30.0) as client:
        resp = client.get(feed_url)
        resp.raise_for_status()
        try:
            payload = resp.json()
        except ValueError as exc:
            raise ValueError("CISA KEV response is not JSON") from exc
    return parse_kev_catalog(payload)


@dataclass
class KevRefresh:
    total: int = 0  # CVEs in the catalog CISA returned
    added: set[str] = field(default_factory=set)
    removed: set[str] = field(default_factory=set)

    @property
    def changed(self) -> set[str]:
        return self.added | self.removed


def refresh_kev_catalog(db: Session) -> KevRefresh:
    """Pulls the catalog now (whatever the TTL says) and syncs the local mirror to it: new
    CVEs are added, CVEs CISA removed are dropped. Raises on any failure, leaving the mirror
    as it was; the caller records the error. Does not commit the feed status row itself."""
    cve_ids = _fetch_kev_catalog(str(get_setting(db, "kev_feed_url")))
    existing = {row.cve_id for row in db.query(KevEntry.cve_id).all()}
    if existing and len(cve_ids) < _MIN_SHRINK_RATIO * len(existing):
        raise ValueError(
            f"CISA KEV returned {len(cve_ids)} CVEs but {len(existing)} are cached - "
            "looks like a truncated download, keeping the cached catalog"
        )
    result = KevRefresh(total=len(cve_ids), added=cve_ids - existing, removed=existing - cve_ids)
    try:
        for cve_id in sorted(result.added):
            db.add(KevEntry(cve_id=cve_id))
        if result.removed:
            db.query(KevEntry).filter(KevEntry.cve_id.in_(sorted(result.removed))).delete(
                synchronize_session=False
            )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return result


def _is_refresh_due(db: Session) -> bool:
    ttl_hours = get_float_setting(db, "kev_cache_ttl_hours")
    now = datetime.now(timezone.utc)
    status = feed_status.get(db, FEED_ID)
    if status is not None:
        if status.last_success_at is not None and status.last_success_at >= now - timedelta(hours=ttl_hours):
            return False
        if status.last_attempt_at is not None and status.last_attempt_at >= now - _RETRY_AFTER_FAILURE:
            return False
        if status.last_success_at is not None:
            return True
    # No pull recorded yet (data from before feed status existed): judge by the newest entry.
    newest = db.query(func.max(KevEntry.added_at)).scalar()
    return newest is None or newest < now - timedelta(hours=ttl_hours)


def get_kev_cve_set(db: Session) -> set[str]:
    """Returns the cached KEV CVE set, refreshing from CISA first if empty/stale.

    Feed URL and TTL come from settings_store (Exploitability settings page), falling back
    to the env-driven defaults in app/config.py.
    """
    from app import net_guard

    if not net_guard.offline() and _is_refresh_due(db):
        started = datetime.now(timezone.utc)
        try:
            result = refresh_kev_catalog(db)
        except Exception as exc:  # noqa: BLE001 - scoring carries on with the cached catalog
            # Nothing was written (the fetch or the sanity check failed first), so the caller's
            # session is left as it is - no rollback of its pending work.
            logger.warning("KEV feed refresh failed: %s", feed_status.describe_error(exc))
            feed_status.record(db, FEED_ID, started=started, error=feed_status.describe_error(exc))
        else:
            feed_status.record(db, FEED_ID, started=started, item_count=result.total)
        db.commit()

    return {row.cve_id for row in db.query(KevEntry.cve_id).all()}
