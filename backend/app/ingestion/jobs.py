"""Job control for heavy per-LOB work (scan ingestion): one at a time per LOB, progress,
cooperative cancel and resume.

The job record is the scan_import row itself:

* ``status``        pending -> queued (waiting for its LOB) -> parsing -> normalizing ->
                    deduping -> complete | failed | cancelled | interrupted
* ``progress``      JSON: stage, rows written, bytes read / total, percent, per-stage seconds,
                    updated at every committed batch (``GET /api/scans/{id}``)
* ``rows_committed`` parsed rows already written; a resumed run skips that many rows
* ``cancel_requested`` set by ``POST /api/scans/{id}/cancel``, checked between batches
* ``started_at`` / ``finished_at`` / ``heartbeat_at`` / ``attempts``

One heavy job per LOB: an in-process lock per LOB plus a Postgres advisory lock (held on the
job's own connection), so two uploads into one LOB - from this API, a second worker or a CLI
import - run one after the other instead of interleaving their grouping and lifecycle.
"""

from __future__ import annotations

import contextlib
import logging
import os
import threading
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

ACTIVE_STATUSES = ("pending", "queued", "parsing", "normalizing", "deduping")
RESUMABLE_STATUSES = ("cancelled", "interrupted", "failed")


class JobCancelled(Exception):
    """Raised between batches when the job's cancel flag is set."""


_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def _lock_for(key: str) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(key, threading.Lock())


@contextlib.contextmanager
def lob_job_lock(db: Session, lob_key: str, on_wait=None):
    """Hold the LOB's heavy-job lock for the duration of the block.

    In-process: a lock per LOB. Across processes: a Postgres session-level advisory lock on a
    dedicated connection taken from the session's engine (not from the session, whose
    connection changes from one commit to the next). A session bound to a single connection
    (the test harness) uses the in-process lock only. `on_wait()` is called once if the lock
    is busy, before blocking (to mark the job queued)."""
    from sqlalchemy.engine import Engine

    local = _lock_for(lob_key)
    waited = False
    if not local.acquire(blocking=False):
        if on_wait is not None:
            on_wait()
            waited = True
        local.acquire()
    conn = None
    key = {"k": "ingest:" + lob_key}
    try:
        bind = db.get_bind()
        if isinstance(bind, Engine):
            try:
                conn = bind.connect()
                got = conn.execute(text("SELECT pg_try_advisory_lock(hashtextextended(:k, 0))"), key).scalar()
                conn.commit()
                if not got:
                    if on_wait is not None and not waited:
                        on_wait()
                    conn.execute(text("SELECT pg_advisory_lock(hashtextextended(:k, 0))"), key)
                    conn.commit()
            except Exception:  # noqa: BLE001 - the in-process lock still serialises this process
                logger.warning("Advisory lock for %s unavailable; serialising in this process only", lob_key,
                               exc_info=True)
                if conn is not None:
                    conn.close()
                conn = None
        yield
    finally:
        if conn is not None:
            try:
                conn.execute(text("SELECT pg_advisory_unlock(hashtextextended(:k, 0))"), key)
                conn.commit()
            except Exception:  # noqa: BLE001 - closing the connection releases it too
                logger.debug("advisory unlock failed", exc_info=True)
            conn.close()
        local.release()


def file_position(path: str) -> int | None:
    """Bytes read so far from `path` by this process (Linux /proc), for upload progress."""
    try:
        real = os.path.realpath(path)
        for fd in os.listdir("/proc/self/fd"):
            try:
                if os.readlink(f"/proc/self/fd/{fd}") == real:
                    with open(f"/proc/self/fdinfo/{fd}") as info:
                        for line in info:
                            if line.startswith("pos:"):
                                return int(line.split()[1])
            except OSError:
                continue
    except OSError:
        return None
    return None


class Progress:
    """Writes the job's progress onto its scan_import row (in the caller's transaction)."""

    def __init__(self, scan, file_path: str | None):
        self.scan = scan
        self.path = file_path
        try:
            self.total_bytes = os.path.getsize(file_path) if file_path else None
        except OSError:
            self.total_bytes = None
        self.stage_seconds: dict[str, float] = {}

    def update(self, stage: str, **extra) -> None:
        data = dict(self.scan.progress or {})
        data.update(extra)
        data["stage"] = stage
        if stage in ("parsing", "inserting") and self.path:
            pos = file_position(self.path)
            if pos is not None:
                data["bytes_read"] = pos
            if self.total_bytes:
                data["bytes_total"] = self.total_bytes
                if pos is not None:
                    data["percent"] = round(min(99.0, 100.0 * pos / self.total_bytes * 0.7), 1)
            zipped = self.path.lower().endswith((".xlsx", ".xlsm"))
            if data.get("rows_total") and (pos is None or not self.total_bytes or zipped):
                # An Excel workbook is read through its zip, so the byte position says
                # nothing; rows read of the sheet's rows does.
                data["percent"] = round(min(70.0, 70.0 * (data.get("rows") or 0) / data["rows_total"]), 1)
        elif stage == "grouping":
            data["percent"] = 72.0
        elif stage == "lifecycle":
            data["percent"] = 80.0
        elif stage == "scoring":
            done, total = extra.get("scored"), extra.get("to_score")
            data["percent"] = round(85.0 + (15.0 * done / total if total else 0.0), 1) if done is not None else 85.0
        elif stage == "done":
            data["percent"] = 100.0
        if self.stage_seconds:
            data["stage_seconds"] = dict(self.stage_seconds)
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        self.scan.progress = data
        self.scan.heartbeat_at = datetime.now(timezone.utc)


def write_progress_side(scan_id, extra: dict) -> None:
    """Merges `extra` into a scan job's progress on its own short connection - for a stage
    whose own transaction cannot commit midway (grouping). Cosmetic: errors are ignored."""
    import json

    from app.db.session import SessionLocal

    s = SessionLocal()
    try:
        extra = {**extra, "updated_at": datetime.now(timezone.utc).isoformat()}
        # Never wait on the import's own transaction (it would be waiting on us).
        s.execute(text("SET LOCAL lock_timeout = '300ms'"))
        s.execute(text("UPDATE scan_import SET progress = COALESCE(progress, '{}'::jsonb) || CAST(:p AS jsonb), "
                       "heartbeat_at = now() WHERE id = :id"), {"p": json.dumps(extra), "id": scan_id})
        s.commit()
    except Exception:  # noqa: BLE001
        s.rollback()
    finally:
        s.close()


def check_cancel(db: Session, scan_id) -> None:
    """Raise JobCancelled if the job's cancel flag is set (one indexed read)."""
    flag = db.execute(text("SELECT cancel_requested FROM scan_import WHERE id = :id"), {"id": scan_id}).scalar()
    if flag:
        raise JobCancelled()


def _lob_job_alive(db: Session, lob_key: str) -> bool | None:
    """Whether some live process holds this LOB's heavy-job advisory lock (a job of it is
    running or waiting there). None when that cannot be told (no engine, e.g. the tests)."""
    from sqlalchemy.engine import Engine

    bind = db.get_bind()
    if not isinstance(bind, Engine):
        return None
    key = {"k": "ingest:" + lob_key}
    try:
        with bind.connect() as conn:
            got = conn.execute(text("SELECT pg_try_advisory_lock(hashtextextended(:k, 0))"), key).scalar()
            if got:
                conn.execute(text("SELECT pg_advisory_unlock(hashtextextended(:k, 0))"), key)
            conn.commit()
            return not got
    except Exception:  # noqa: BLE001
        logger.debug("advisory lock probe failed", exc_info=True)
        return None


def mark_interrupted(db: Session) -> int:
    """At startup: jobs a stopped process left mid-run get a clear end state, so nothing shows
    "running" forever and the console stops following them.

    * a scan import mid-file / mid-grouping becomes 'interrupted' (resumable: POST /resume
      continues from its last committed batch);
    * a scan whose findings were complete and that was only scoring becomes complete with its
      scoring marked interrupted - the vulnerabilities are listed, and whatever stayed unscored
      is scored by the startup run (score_unscored);
    * an inventory import still applying becomes 'failed' with the reason - nothing of a
      half-applied match was committed; POST /api/inventory/{id}/resume runs it again.

    A job is left alone when another live process still holds its LOB's job lock (a second
    API worker or a CLI import is running it), or - where the lock cannot be probed - when its
    heartbeat moved in the last 30 s."""
    from datetime import timedelta

    from sqlalchemy import and_, func, or_

    from app.models.inventory_import import INVENTORY_ACTIVE_STATUSES, InventoryImport
    from app.models.scan_import import ScanImport

    recent = datetime.now(timezone.utc) - timedelta(seconds=30)
    now = datetime.now(timezone.utc)
    alive: dict[str, bool | None] = {}

    def dead(lob_id, heartbeat) -> bool:
        k = str(lob_id or "unassigned")
        if k not in alive:
            alive[k] = _lob_job_alive(db, k)
        if alive[k] is None:
            return heartbeat is None or heartbeat < recent
        return not alive[k]

    count = 0
    scans = (
        db.query(ScanImport)
        .filter(or_(ScanImport.status.in_(ACTIVE_STATUSES),
                    and_(ScanImport.status == "complete",
                         ScanImport.progress["stage"].astext == "scoring")))
        .all()
    )
    for scan in scans:
        if not dead(scan.lob_id, scan.heartbeat_at or scan.uploaded_at):
            continue
        count += 1
        if scan.status == "complete":
            progress = dict(scan.progress or {})
            progress.update(stage="done", percent=100.0, scoring_interrupted=True)
            scan.progress = progress
            scan.finished_at = scan.finished_at or now
            note = ("Scoring was interrupted by a restart; the vulnerabilities are listed and the rest are "
                    "scored in the background.")
            scan.error_message = f"{scan.error_message} {note}" if scan.error_message else note
            continue
        scan.status = "interrupted"
        scan.finished_at = now
        scan.error_message = (
            f"Interrupted by a restart after {scan.rows_committed or 0} rows. Resume it to continue "
            "from there."
        )
    inventories = db.query(InventoryImport).filter(InventoryImport.status.in_(INVENTORY_ACTIVE_STATUSES)).all()
    for inv in inventories:
        if not dead(inv.lob_id, inv.heartbeat_at or inv.uploaded_at):
            continue
        count += 1
        inv.status = "failed"
        inv.finished_at = now
        inv.progress = {**(inv.progress or {}), "stage": "failed", "interrupted": True}
        inv.error_message = (
            "Interrupted by a restart before it finished; nothing of it was applied. "
            "Resume it to apply the file again."
        )
    if count:
        db.commit()
    return count
