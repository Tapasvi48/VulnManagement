"""Manual-only prioritization: the queue of vulnerabilities waiting to be (re)scored.

With the ``auto_prioritize`` setting off (the default), nothing scores on its own: a scan or
inventory import, an asset edit, a regroup or a threat-intel / CrowdStrike refresh adds the
dedup keys it touched to ``rescore_pending`` instead, and new vulnerabilities simply stay
unscored. An admin runs prioritization (POST /api/prioritization/run, a background job) for
the pending keys or for everything; every key scored - by that run or by any other scoring,
such as a settings save - leaves the queue (app/prioritization/pipeline.py::_score_chunk).

With ``auto_prioritize`` on, the flows score as they always did.
"""

from __future__ import annotations

from sqlalchemy import String, bindparam, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session

from app.settings_store import get_auto_prioritize

_CHUNK = 20000


def auto_enabled(db: Session) -> bool:
    try:
        return get_auto_prioritize(db)
    except Exception:  # noqa: BLE001 - a broken setting row must not stop an import
        return False


def queue_keys(db: Session, keys, *, commit: bool = True) -> int:
    """Adds these dedup keys to the pending queue (already queued ones keep their time)."""
    ordered = sorted({k for k in (keys or ()) if k})
    if not ordered:
        return 0
    stmt = text(
        "INSERT INTO rescore_pending (dedup_key, queued_at) SELECT k, now() FROM unnest(:keys) AS k "
        "ON CONFLICT (dedup_key) DO NOTHING"
    ).bindparams(bindparam("keys", type_=ARRAY(String)))
    for start in range(0, len(ordered), _CHUNK):
        db.execute(stmt, {"keys": ordered[start:start + _CHUNK]})
    if commit:
        db.commit()
    return len(ordered)


def clear_keys(db: Session, keys) -> None:
    """Drops scored keys from the queue (in the caller's transaction)."""
    ordered = sorted({k for k in (keys or ()) if k})
    stmt = text("DELETE FROM rescore_pending WHERE dedup_key = ANY(:keys)").bindparams(
        bindparam("keys", type_=ARRAY(String)))
    for start in range(0, len(ordered), _CHUNK):
        db.execute(stmt, {"keys": ordered[start:start + _CHUNK]})


def pending_count(db: Session) -> int:
    return int(db.execute(text("SELECT count(*) FROM rescore_pending")).scalar() or 0)


def unscored_count(db: Session) -> int:
    """Vulnerabilities (groups) with no score yet."""
    return int(db.execute(text("SELECT count(*) FROM vulnerability_group WHERE risk_score IS NULL")).scalar() or 0)


def pending_keys(db: Session, lob: str | None = None) -> set[str]:
    """The queued keys plus the keys of every unscored group - optionally only those with a
    group in this LOB (by name)."""
    if lob is None:
        rows = db.execute(text(
            "SELECT dedup_key FROM rescore_pending UNION "
            "SELECT DISTINCT dedup_key FROM vulnerability_group WHERE risk_score IS NULL"))
    else:
        rows = db.execute(text(
            "SELECT DISTINCT g.dedup_key FROM vulnerability_group g WHERE g.lob = :lob AND ("
            " g.risk_score IS NULL OR EXISTS (SELECT 1 FROM rescore_pending p WHERE p.dedup_key = g.dedup_key))"),
            {"lob": lob})
    return {r[0] for r in rows}


def all_keys(db: Session, lob: str | None = None) -> set[str]:
    if lob is None:
        rows = db.execute(text("SELECT DISTINCT dedup_key FROM vulnerability_group"))
    else:
        rows = db.execute(text("SELECT DISTINCT dedup_key FROM vulnerability_group WHERE lob = :lob"), {"lob": lob})
    return {r[0] for r in rows}
