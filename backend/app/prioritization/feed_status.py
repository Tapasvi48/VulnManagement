"""Per-feed status rows (intel_feed_status) for the public threat-intel feeds.

Written by the scheduled intel refresh (app/prioritization/intel_refresh.py) and by the
scoring path's own CISA KEV pull (kev_client.get_kev_cve_set); read by GET /api/intel/status.
An upsert, not a read-modify-write: scoring workers run in parallel and must never collide
on the row's primary key.
"""

from datetime import datetime, timezone

import httpx
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models.threat_intel import IntelFeedStatus

_MAX_ERROR = 500


def describe_error(exc: BaseException) -> str:
    """A short, credential-free description of a feed failure for the status row and the UI.

    HTTP errors are reduced to the status code and host: an httpx message carries the full
    request URL, and NVD's API key travels in a header, never the URL, but a configured feed
    URL could still carry a token in its query string, so the URL is never repeated."""
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        host = exc.request.url.host if exc.request is not None else ""
        reason = {429: "rate limited", 403: "forbidden (rate limit or bad API key)",
                  404: "not found"}.get(code, "server error" if code >= 500 else "error")
        return f"HTTP {code} {reason} from {host}".strip()
    if isinstance(exc, httpx.TransportError):
        host = ""
        try:
            host = exc.request.url.host
        except RuntimeError:  # no request attached
            pass
        text = f"{type(exc).__name__}: cannot reach {host}" if host else type(exc).__name__
        if "offline" in str(exc).lower() or "unreachable from this network" in str(exc):
            text += f" ({str(exc).split(': ', 1)[-1]})"
        return text[:_MAX_ERROR]
    message = str(exc).split("\n", 1)[0]
    return f"{type(exc).__name__}: {message}"[:_MAX_ERROR]


def get(db: Session, feed: str) -> IntelFeedStatus | None:
    return db.get(IntelFeedStatus, feed)


def record(
    db: Session,
    feed: str,
    *,
    started: datetime,
    error: str | None = None,
    warning: str | None = None,
    item_count: int | None = None,
    cves_changed: int | None = None,
    vulns_rescored: int | None = None,
    watermark: str | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
    details: dict | None = None,
) -> None:
    """Records one attempt to pull `feed`. A successful attempt (error None) moves
    last_success_at and clears the error; a failed one keeps the previous success time and
    counts. `warning` is for an attempt that worked in part (some EPSS batches failed, NVD
    throttled half-way): it counts as a success but its text is shown as the last error.
    Fields passed as None are left as they are. watermark / etag / last_modified are the
    incremental-sync state; a caller only passes them on a successful pull, so a failed
    attempt never moves a watermark. Does not commit."""
    now = datetime.now(timezone.utc)
    problem = error or warning
    values: dict = {
        "last_attempt_at": started,
        "last_error": problem[:_MAX_ERROR] if problem else None,
        "duration_seconds": round((now - started).total_seconds(), 3),
    }
    if error is None:
        values["last_success_at"] = now
    for key, value in (("item_count", item_count), ("cves_changed", cves_changed),
                       ("vulns_rescored", vulns_rescored)):
        if value is not None:
            values[key] = int(value)
    for key, value in (("watermark", watermark), ("etag", etag), ("last_modified", last_modified)):
        if value is not None:
            values[key] = str(value)[:64] if key != "etag" else str(value)[:500]
    if details is not None:
        values["details"] = details
    stmt = insert(IntelFeedStatus).values(feed=feed, **values)
    db.execute(stmt.on_conflict_do_update(index_elements=[IntelFeedStatus.feed], set_=values))
    # The ORM may hold a stale copy of the row from an earlier read in this session.
    existing = db.identity_map.get(db.identity_key(IntelFeedStatus, feed))
    if existing is not None:
        db.expire(existing)
