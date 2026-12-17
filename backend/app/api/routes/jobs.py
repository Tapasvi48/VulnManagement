"""Background jobs (app/jobs.py): list, read and cancel.

GET  /api/jobs?active=1&kind=<kind>&limit=20   newest first
GET  /api/jobs/{id}
POST /api/jobs/{id}/cancel                       best effort, checked between batches
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.jobs import job_out, request_cancel
from app.models.background_job import JOB_ACTIVE_STATUSES, BackgroundJob

router = APIRouter(prefix="/api/jobs", tags=["jobs"])


@router.get("")
def list_jobs(
    active: bool = False,
    kind: str | None = None,
    lob_id: uuid.UUID | None = None,
    limit: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    query = db.query(BackgroundJob)
    if active:
        query = query.filter(BackgroundJob.status.in_(JOB_ACTIVE_STATUSES))
    if kind:
        query = query.filter(BackgroundJob.kind == kind)
    if lob_id is not None:
        query = query.filter(BackgroundJob.lob_id == lob_id)
    jobs = query.order_by(BackgroundJob.created_at.desc(), BackgroundJob.id.desc()).limit(limit).all()
    return {"items": [job_out(j) for j in jobs]}


@router.get("/{job_id}")
def get_job(job_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    job = db.get(BackgroundJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return job_out(job)


@router.post("/{job_id}/cancel")
def cancel_job(job_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    job = db.get(BackgroundJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return job_out(request_cancel(db, job))
