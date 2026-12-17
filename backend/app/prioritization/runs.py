"""Prioritization runs as background jobs (app/jobs.py): the manual "Run prioritization"
(pending vulnerabilities or all of them, optionally one LOB's) with progress and cancel.

Scoring is by dedup key, and a key is shared by the groups of every LOB that has it (see
run_reprioritize_all), so a run for one LOB also refreshes those other LOBs' groups of the
same keys - it can never give one vulnerability two answers."""

from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from app.jobs import JobCancelled, JobContext, find_active, start_job
from app.models.background_job import BackgroundJob
from app.models.line_of_business import LineOfBusiness

logger = logging.getLogger(__name__)

KIND = "prioritize"


def score_keys_in_job(ctx: JobContext, keys: set[str], label: str, *, enrich: bool = True) -> dict:
    """Scores these keys on the job's session(s), reporting progress per chunk."""
    from app.ingestion.handoff import rescore_keys
    from app.settings_store import clear_prioritization_cancel

    clear_prioritization_cancel(ctx.db)
    total = len(keys)
    ctx.progress("scoring", 0, total, detail=f"{total:,} vulnerabilities to score", force=True)

    def scored(done: int, _total: int) -> None:
        ctx.progress("scoring", done, total)

    completed = True
    if keys:
        kwargs = {"progress_cb": scored, "label": label, "force": True, "enrich": enrich}
        if ctx.session_factory is not None:
            kwargs["session_factory"] = ctx.session_factory
        completed = rescore_keys(ctx.db, keys, **kwargs)
    if not completed:
        clear_prioritization_cancel(ctx.db)
        if ctx.cancelled():
            raise JobCancelled()
    ctx.progress("scoring", total, total, force=True)
    return {"keys": total, "completed": bool(completed)}


def start_prioritization_run(db: Session, scope: str = "pending", lob_id=None) -> BackgroundJob:
    """POST /api/prioritization/run. One run at a time: a run already queued or running is
    returned instead of starting a second one."""
    from app.prioritization.queue import all_keys, pending_keys

    if scope not in ("pending", "all"):
        raise ValueError("scope is pending or all")
    lob_name = None
    if lob_id is not None:
        lob = db.get(LineOfBusiness, lob_id)
        if lob is None:
            raise LookupError("Line of business not found")
        lob_name = lob.name
    running = find_active(db, KIND)
    if running is not None:
        return running
    what = "pending vulnerabilities" if scope == "pending" else "all vulnerabilities"
    label = f"Prioritizing {what}" + (f" of {lob_name}" if lob_name else "")

    def work(ctx: JobContext) -> dict:
        ctx.progress("collecting", detail="Finding what to score", force=True)
        keys = pending_keys(ctx.db, lob_name) if scope == "pending" else all_keys(ctx.db, lob_name)
        out = score_keys_in_job(ctx, keys, label)
        out.update(scope=scope, lob=lob_name)
        return out

    return start_job(db, KIND, label, work, lob_id=lob_id, params={"scope": scope, "lob_id": str(lob_id) if lob_id else None})


def latest_run(db: Session) -> BackgroundJob | None:
    running = find_active(db, KIND)
    if running is not None:
        return running
    return db.query(BackgroundJob).filter(BackgroundJob.kind == KIND).order_by(BackgroundJob.created_at.desc()).first()
