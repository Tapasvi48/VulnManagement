"""Local mirror of the CISA Known Exploited Vulnerabilities catalog, refreshed on a TTL.

The pull is a conditional GET (ETag / If-Modified-Since from the last good pull), so an
unchanged catalog costs one 304 and no parse; a changed one is diffed against the mirror
(added, removed, catalog fields such as dueDate or knownRansomwareCampaignUse updated) and
only the CVEs whose membership moved are handed to the rescore.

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
from datetime import date, datetime, timedelta, timezone

import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.threat_intel import KevEntry
from app.prioritization import feed_http, feed_status
from app.settings_store import get_float_setting, get_setting

logger = logging.getLogger(__name__)

FEED_ID = "cisa_kev"
# After a failed pull the scoring path waits this long before trying again, so a run of
# thousands of vulnerabilities does not re-download (and re-fail) the catalog for each one.
_RETRY_AFTER_FAILURE = timedelta(minutes=15)
# A pull that returns far fewer CVEs than the mirror holds is treated as a broken download,
# not as CISA delisting most of the catalog: the mirror is kept and the pull fails.
_MIN_SHRINK_RATIO = 0.9
# The catalog fields kept per CVE, and the JSON keys they come from.
_FIELDS = {
    "vendor_project": "vendorProject",
    "product": "product",
    "vulnerability_name": "vulnerabilityName",
    "date_added": "dateAdded",
    "due_date": "dueDate",
    "known_ransomware": "knownRansomwareCampaignUse",
}
_LIMITS = {"vendor_project": 255, "product": 255, "vulnerability_name": 512, "known_ransomware": 16}


def _retryable(exc: BaseException) -> bool:
    """Network errors, 429 and 5xx are worth another try; a 4xx or a malformed body is not."""
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code == 429 or exc.response.status_code >= 500
    return isinstance(exc, httpx.TransportError)


def _date(value) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10]) if value else None
    except ValueError:
        return None


def parse_kev_entries(payload: object) -> dict[str, dict]:
    """{cve_id: {vendor_project, product, vulnerability_name, date_added, due_date,
    known_ransomware}} from the CISA KEV JSON feed ({"catalogVersion", "count",
    "vulnerabilities": [{"cveID": ...}, ...]}). Raises ValueError on anything that is not that
    shape, so an HTML error page or a truncated body can never be mistaken for an empty
    catalog."""
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("CISA KEV response has no 'vulnerabilities' list")
    entries: dict[str, dict] = {}
    for vuln in payload["vulnerabilities"]:
        if not isinstance(vuln, dict):
            continue
        cve_id = str(vuln.get("cveID") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        record: dict = {}
        for column, key in _FIELDS.items():
            value = vuln.get(key)
            if column in ("date_added", "due_date"):
                record[column] = _date(value)
            else:
                text = str(value).strip() if value not in (None, "") else None
                record[column] = text[: _LIMITS[column]] if text else None
        entries[cve_id] = record
    return entries


def parse_kev_catalog(payload: object) -> set[str]:
    """CVE IDs from the CISA KEV JSON feed - see parse_kev_entries."""
    return set(parse_kev_entries(payload))


def _fetch_kev_catalog(
    feed_url: str, etag: str | None = None, last_modified: str | None = None,
    stats: feed_http.CallStats | None = None,
) -> tuple[dict[str, dict] | None, str | None, str | None]:
    """(entries, etag, last_modified). entries is None when the server answered 304 Not
    Modified to the conditional GET. Retries network errors, 429 (honouring Retry-After)
    and 5xx with back-off."""
    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        resp = feed_http.request(
            client, "GET", feed_url, headers=feed_http.conditional_headers(etag, last_modified),
            passthrough=(304,), stats=stats, attempts=3,
        )
        if resp.status_code == 304:
            return None, etag, last_modified
        try:
            payload = resp.json()
        except ValueError as exc:
            raise ValueError("CISA KEV response is not JSON") from exc
        new_etag, new_modified = feed_http.validators(resp)
    return parse_kev_entries(payload), new_etag, new_modified


@dataclass
class KevRefresh:
    total: int = 0  # CVEs in the catalog CISA returned (the mirror's size on a 304)
    added: set[str] = field(default_factory=set)
    removed: set[str] = field(default_factory=set)
    # Still listed, but a catalog field moved (due date, ransomware use, name, ...).
    updated: set[str] = field(default_factory=set)
    # Listed CVEs whose knownRansomwareCampaignUse changed.
    ransomware_changed: set[str] = field(default_factory=set)
    not_modified: bool = False
    etag: str | None = None
    last_modified: str | None = None
    requests: int = 0
    retries: int = 0

    @property
    def changed(self) -> set[str]:
        """CVEs whose KEV membership moved - what scoring reacts to."""
        return self.added | self.removed

    def details(self) -> dict:
        return {
            "added": len(self.added), "removed": len(self.removed), "updated": len(self.updated),
            "ransomware_changed": len(self.ransomware_changed), "not_modified": self.not_modified,
            "requests": self.requests, "retries": self.retries,
        }

    def record(self, db: Session, started: datetime, *, cves_changed: int | None = None,
               pending: set[str] | None = None) -> None:
        details = self.details()
        if pending:
            details["pending_rescore"] = sorted(pending)[:_MAX_PENDING]
        feed_status.record(
            db, FEED_ID, started=started, item_count=self.total, cves_changed=cves_changed,
            etag=self.etag, last_modified=self.last_modified, details=details,
            watermark=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )


# KEV changes pulled by the scoring path, kept for the next intel refresh to rescore.
_MAX_PENDING = 20000


def pending_rescore(db: Session) -> set[str]:
    """CVEs whose KEV membership the scoring path's own pull changed and that no intel refresh
    has rescored yet: that pull only feeds the vulnerabilities being scored, so without this
    the next scheduled refresh would see "not modified" and never rescore the others."""
    status = feed_status.get(db, FEED_ID)
    details = status.details if status is not None and isinstance(status.details, dict) else {}
    return set(details.get("pending_rescore") or [])


def clear_pending_rescore(db: Session) -> None:
    status = feed_status.get(db, FEED_ID)
    if status is not None and isinstance(status.details, dict) and status.details.get("pending_rescore"):
        status.details = {k: v for k, v in status.details.items() if k != "pending_rescore"}


def refresh_kev_catalog(db: Session, *, conditional: bool = True) -> KevRefresh:
    """Pulls the catalog now (whatever the TTL says) and syncs the local mirror to it: new
    CVEs are added, CVEs CISA removed are dropped, changed catalog fields are updated. With
    conditional=True the request carries the ETag / Last-Modified of the last good pull and
    a 304 answer changes nothing (no download, no parse). Raises on any failure, leaving the
    mirror as it was; the caller records the error. Does not write the feed status row."""
    status = feed_status.get(db, FEED_ID)
    has_rows = db.query(KevEntry.cve_id).limit(1).first() is not None
    etag = status.etag if (conditional and status is not None and has_rows) else None
    modified = status.last_modified if (conditional and status is not None and has_rows) else None
    stats = feed_http.CallStats()
    entries, new_etag, new_modified = _fetch_kev_catalog(str(get_setting(db, "kev_feed_url")), etag, modified, stats)
    result = KevRefresh(etag=new_etag, last_modified=new_modified, requests=stats.requests, retries=stats.retries)
    if entries is None:
        result.not_modified = True
        result.total = db.query(func.count(KevEntry.cve_id)).scalar() or 0
        return result

    existing = {row.cve_id: row for row in db.query(KevEntry).all()}
    if existing and len(entries) < _MIN_SHRINK_RATIO * len(existing):
        raise ValueError(
            f"CISA KEV returned {len(entries)} CVEs but {len(existing)} are cached - "
            "looks like a truncated download, keeping the cached catalog"
        )
    result.total = len(entries)
    result.added = set(entries) - set(existing)
    result.removed = set(existing) - set(entries)
    now = datetime.now(timezone.utc)
    try:
        for cve_id in sorted(result.added):
            db.add(KevEntry(cve_id=cve_id, updated_at=now, **entries[cve_id]))
        for cve_id, row in existing.items():
            record = entries.get(cve_id)
            if record is None:
                continue
            moved = {k: v for k, v in record.items() if getattr(row, k) != v}
            if not moved:
                continue
            # A row mirrored before the fields were kept is filled in, not reported as a change.
            legacy = all(getattr(row, k) is None for k in _FIELDS)
            for key, value in moved.items():
                setattr(row, key, value)
            row.updated_at = now
            if not legacy:
                result.updated.add(cve_id)
                if "known_ransomware" in moved:
                    result.ransomware_changed.add(cve_id)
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
            result.record(db, started, pending=pending_rescore(db) | result.changed)
        db.commit()

    return {row.cve_id for row in db.query(KevEntry.cve_id).all()}
