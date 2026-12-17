"""Background jobs for long admin actions: a regroup after a dedup rule change, a
prioritization run, a bulk rename of an inventory value, one asset's regroup after an edit.

A job is a ``background_job`` row (app/models/background_job.py) and a daemon thread with its
own session. The work function gets a :class:`JobContext` and reports progress through it
(stage, done, total -> percent) at every batch; the context also raises :class:`JobCancelled`
between batches once ``POST /api/jobs/{id}/cancel`` set the flag. The row ends ``complete``
(with the function's result), ``cancelled`` or ``failed`` (with the error).

* Progress, heartbeat and the final state are written on short connections of their own, so
  the job's own (possibly long) transaction never holds the row and the console sees every
  batch move.
* A job tied to a LOB takes that LOB's heavy-job lock (app/ingestion/jobs.py::lob_job_lock),
  the one scan and inventory imports take, so a regroup never interleaves with an import of
  the same LOB; while it waits the job shows ``queued``.
* While a job runs, its process holds a Postgres advisory lock named after the job. At
  startup (:func:`mark_interrupted`) a queued / running job whose lock nobody holds was left
  by a stopped process and becomes ``failed`` ("interrupted by a restart").
* With ``DISABLE_BACKGROUND_JOBS=1`` (tests, API-only workers), or ``inline=True`` (a worker
  thread that already runs in the background), the function runs inline, on the caller's
  session, before :func:`start_job` returns - so tests can assert its result.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.ingestion.jobs import JobCancelled  # one cancel exception for every kind of job
from app.models.background_job import JOB_ACTIVE_STATUSES, BackgroundJob

logger = logging.getLogger(__name__)

__all__ = ["JobCancelled", "JobContext", "start_job", "job_out", "request_cancel", "mark_interrupted",
           "inline_jobs", "find_active"]

# Progress is published at most this often (a batch can be a few milliseconds).
PROGRESS_INTERVAL_SECONDS = 0.5


def inline_jobs() -> bool:
    return os.environ.get("DISABLE_BACKGROUND_JOBS", "").lower() in ("1", "true", "yes")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _engine_of(db: Session):
    from sqlalchemy.engine import Engine

    bind = db.get_bind()
    return bind if isinstance(bind, Engine) else None


class JobContext:
    """What a job's work function is given: its session, progress reporting and cancel."""

    def __init__(self, job_id: uuid.UUID, db: Session, engine, *, inline: bool, session_factory=None):
        self.job_id = job_id
        self.db = db
        self.engine = engine
        self.inline = inline
        # A factory for extra sessions (parallel scoring); None inline (one connection).
        self.session_factory = session_factory
        self._last = 0.0
        self._progress: dict = {}

    # -- writes on the job row --------------------------------------------------------------
    def _write(self, sets: str, params: dict) -> None:
        params = {**params, "id": self.job_id}
        sql = f"UPDATE background_job SET {sets}, heartbeat_at = now() WHERE id = :id"
        if self.engine is None:
            self.db.execute(text(sql), params)
            return
        try:
            with self.engine.begin() as conn:
                conn.execute(text("SET LOCAL lock_timeout = '2s'"))
                conn.execute(text(sql), params)
        except Exception:  # noqa: BLE001 - progress is a hint; the job goes on
            logger.debug("job progress write failed", exc_info=True)

    def progress(self, stage: str, done: int | None = None, total: int | None = None,
                 detail: str | None = None, force: bool = False, **extra) -> None:
        """Publishes {stage, done, total, percent, detail} (throttled unless force)."""
        percent = None
        if total:
            percent = round(min(100.0, 100.0 * (done or 0) / total), 1)
        data = {**self._progress, **extra, "stage": stage, "done": int(done or 0), "total": int(total or 0),
                "percent": percent, "detail": detail}
        self._progress = data
        now = time.monotonic()
        if not force and now - self._last < PROGRESS_INTERVAL_SECONDS:
            return
        self._last = now
        self._write("progress = CAST(:p AS jsonb)", {"p": json.dumps(data, default=str)})

    def cancelled(self) -> bool:
        sql = text("SELECT cancel_requested FROM background_job WHERE id = :id")
        if self.engine is None:
            return bool(self.db.execute(sql, {"id": self.job_id}).scalar())
        try:
            with self.engine.connect() as conn:
                return bool(conn.execute(sql, {"id": self.job_id}).scalar())
        except Exception:  # noqa: BLE001
            return False

    def check_cancel(self) -> None:
        """Raises JobCancelled if cancel was requested (call between batches)."""
        if self.cancelled():
            raise JobCancelled()

    def set_lob(self, lob_id) -> None:
        self._write("lob_id = :lob", {"lob": lob_id})


def job_out(job: BackgroundJob | None) -> dict | None:
    """The contract's Job shape."""
    if job is None:
        return None
    progress = dict(job.progress or {})
    return {
        "id": str(job.id),
        "kind": job.kind,
        "label": job.label,
        "status": job.status,
        "progress": {
            "stage": progress.get("stage") or job.status,
            "done": int(progress.get("done") or 0),
            "total": int(progress.get("total") or 0),
            "percent": progress.get("percent"),
            "detail": progress.get("detail"),
        },
        "lob_id": str(job.lob_id) if job.lob_id else None,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
        "error": job.error,
        "result": job.result,
    }


def find_active(db: Session, kind: str, lob_id=None) -> BackgroundJob | None:
    query = db.query(BackgroundJob).filter(BackgroundJob.kind == kind, BackgroundJob.status.in_(JOB_ACTIVE_STATUSES))
    if lob_id is not None:
        query = query.filter(BackgroundJob.lob_id == lob_id)
    return query.order_by(BackgroundJob.created_at.desc()).first()


def start_job(
    db: Session,
    kind: str,
    label: str,
    work: Callable[[JobContext], dict | None],
    *,
    lob_id=None,
    lob_lock_key: str | None = None,
    params: dict | None = None,
    inline: bool | None = None,
) -> BackgroundJob:
    """Creates the job row and runs `work(ctx)` - in a daemon thread with its own session, or
    inline on `db` with background jobs disabled. `lob_lock_key` (a LOB id as text, or
    "unassigned") makes the job wait for that LOB's heavy-job lock first. Returns the job row
    (inline: already finished)."""
    run_inline = inline_jobs() if inline is None else inline
    job = BackgroundJob(id=uuid.uuid4(), kind=kind, label=label[:255], status="queued", lob_id=lob_id,
                        params=params, progress={"stage": "queued", "done": 0, "total": 0, "percent": None,
                                                 "detail": None})
    db.add(job)
    db.commit()
    job_id = job.id
    if run_inline:
        _run_inline(db, job_id, work, lob_lock_key)
        db.refresh(job)
        return job
    threading.Thread(target=_run_thread, args=(job_id, work, lob_lock_key), name=f"job-{kind}",
                     daemon=True).start()
    return job


def _finish(ctx: JobContext, status: str, result=None, error: str | None = None) -> None:
    progress = dict(ctx._progress or {})
    if status == "complete":
        progress.update(stage="done", percent=100.0)
        if progress.get("total"):
            progress["done"] = progress["total"]
    elif not progress.get("stage"):
        progress["stage"] = status
    ctx._write(
        "status = :s, finished_at = now(), result = CAST(:r AS jsonb), error = :e, progress = CAST(:p AS jsonb)",
        {"s": status, "r": json.dumps(result, default=str) if result is not None else None, "e": error,
         "p": json.dumps(progress, default=str)},
    )


def _run_inline(db: Session, job_id, work, lob_lock_key) -> None:
    from app.ingestion.jobs import lob_job_lock

    # Writes on the job row go on connections of their own when the session has an engine
    # (they must not wait on, or be rolled back with, the work's transaction); a session bound
    # to one connection (the tests) writes them in its own transaction.
    ctx = JobContext(job_id, db, _engine_of(db), inline=True)
    ctx._write("status = 'running', started_at = now()", {})
    try:
        if lob_lock_key is not None:
            with lob_job_lock(db, lob_lock_key):
                result = work(ctx)
        else:
            result = work(ctx)
        _finish(ctx, "complete", result)
    except JobCancelled:
        db.rollback()
        _finish(ctx, "cancelled", error="Cancelled on request.")
    except Exception as exc:  # noqa: BLE001 - recorded on the job
        logger.exception("Job %s failed", job_id)
        db.rollback()
        _finish(ctx, "failed", error=f"{type(exc).__name__}: {exc}"[:2000])
    db.commit()


def _run_thread(job_id, work, lob_lock_key) -> None:
    from app.db.session import SessionLocal
    from app.ingestion.jobs import lob_job_lock

    db = SessionLocal()
    engine = _engine_of(db)
    ctx = JobContext(job_id, db, engine, inline=False, session_factory=SessionLocal)
    lock_conn = None
    try:
        if engine is not None:
            try:
                lock_conn = engine.connect()
                lock_conn.execute(text("SELECT pg_advisory_lock(hashtextextended(:k, 0))"), {"k": f"job:{job_id}"})
                lock_conn.commit()
            except Exception:  # noqa: BLE001 - restart detection falls back to the heartbeat
                logger.debug("job advisory lock unavailable", exc_info=True)
                if lock_conn is not None:
                    lock_conn.close()
                lock_conn = None

        def queued() -> None:
            ctx.progress("queued", detail="Waiting for another job of this line of business", force=True)

        ctx._write("status = 'running', started_at = now()", {})
        try:
            if lob_lock_key is not None:
                with lob_job_lock(db, lob_lock_key, on_wait=queued):
                    result = work(ctx)
            else:
                result = work(ctx)
            db.commit()
            _finish(ctx, "complete", result)
        except JobCancelled:
            db.rollback()
            _finish(ctx, "cancelled", error="Cancelled on request.")
        except Exception as exc:  # noqa: BLE001 - recorded on the job
            logger.exception("Job %s failed", job_id)
            db.rollback()
            _finish(ctx, "failed", error=f"{type(exc).__name__}: {exc}"[:2000])
    finally:
        db.close()
        if lock_conn is not None:
            try:
                lock_conn.execute(text("SELECT pg_advisory_unlock(hashtextextended(:k, 0))"), {"k": f"job:{job_id}"})
                lock_conn.commit()
            except Exception:  # noqa: BLE001 - closing releases it too
                pass
            lock_conn.close()


def request_cancel(db: Session, job: BackgroundJob) -> BackgroundJob:
    """Sets the cancel flag (checked between batches). A job still queued is cancelled at
    once; a prioritization run also gets the scorer's own stop flag."""
    if job.status in JOB_ACTIVE_STATUSES:
        job.cancel_requested = True
        if job.kind == "prioritize":
            from app.settings_store import request_prioritization_cancel

            request_prioritization_cancel(db)
        db.commit()
    db.refresh(job)
    return job


def mark_interrupted(db: Session) -> int:
    """At startup: queued / running jobs no live process holds become failed. Where the lock
    cannot be probed (no engine), a job whose heartbeat is older than two minutes counts."""
    from datetime import timedelta

    engine = _engine_of(db)
    jobs = db.query(BackgroundJob).filter(BackgroundJob.status.in_(JOB_ACTIVE_STATUSES)).all()
    count = 0
    stale = _now() - timedelta(minutes=2)
    for job in jobs:
        alive = None
        if engine is not None:
            try:
                with engine.connect() as conn:
                    key = {"k": f"job:{job.id}"}
                    got = conn.execute(text("SELECT pg_try_advisory_lock(hashtextextended(:k, 0))"), key).scalar()
                    if got:
                        conn.execute(text("SELECT pg_advisory_unlock(hashtextextended(:k, 0))"), key)
                    conn.commit()
                    alive = not got
            except Exception:  # noqa: BLE001
                alive = None
        if alive is None:
            beat = job.heartbeat_at or job.started_at or job.created_at
            alive = beat is not None and beat >= stale
        if alive:
            continue
        job.status = "failed"
        job.finished_at = _now()
        job.error = "Interrupted by a restart before it finished. Start it again."
        count += 1
    if count:
        db.commit()
    return count
