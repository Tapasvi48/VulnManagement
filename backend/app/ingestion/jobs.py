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


def check_cancel(db: Session, scan_id) -> None:
    """Raise JobCancelled if the job's cancel flag is set (one indexed read)."""
    flag = db.execute(text("SELECT cancel_requested FROM scan_import WHERE id = :id"), {"id": scan_id}).scalar()
    if flag:
        raise JobCancelled()


def mark_interrupted(db: Session) -> int:
    """At startup: jobs left mid-run by a stopped process become 'interrupted' (resumable)."""
    from app.models.scan_import import ScanImport

    from datetime import timedelta

    from sqlalchemy import func

    # A job whose heartbeat moved in the last 30 s may belong to another live process (a CLI
    # import); leave it alone.
    recent = datetime.now(timezone.utc) - timedelta(seconds=30)
    rows = (
        db.query(ScanImport)
        .filter(ScanImport.status.in_(ACTIVE_STATUSES))
        .filter(func.coalesce(ScanImport.heartbeat_at, ScanImport.uploaded_at) < recent)
        .all()
    )
    for scan in rows:
        scan.status = "interrupted"
        scan.error_message = (
            f"Interrupted by a restart after {scan.rows_committed or 0} rows. Resume it to continue "
            "from there."
        )
    if rows:
        db.commit()
    return len(rows)
