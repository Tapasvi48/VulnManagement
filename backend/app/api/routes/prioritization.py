"""Manual-only prioritization (app/prioritization/queue.py, app/prioritization/runs.py).

GET  /api/prioritization/status    {auto_prioritize, pending_keys, unscored_groups, job}
PUT  /api/prioritization/settings  {"auto_prioritize": bool} -> status
POST /api/prioritization/run       {"scope": "pending"|"all", "lob_id": uuid|null} -> {"job_id"}
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.jobs import job_out
from app.prioritization.queue import pending_count, unscored_count
from app.prioritization.runs import latest_run, start_prioritization_run
from app.settings_store import get_auto_prioritize, set_auto_prioritize

router = APIRouter(prefix="/api/prioritization", tags=["prioritization"])


class PrioritizationSettingsIn(BaseModel):
    auto_prioritize: bool


class PrioritizationRunIn(BaseModel):
    scope: str = "pending"
    lob_id: uuid.UUID | None = None


def _status(db: Session) -> dict:
    return {
        "auto_prioritize": get_auto_prioritize(db),
        "pending_keys": pending_count(db),
        "unscored_groups": unscored_count(db),
        "job": job_out(latest_run(db)),
    }


@router.get("/status")
def prioritization_status(db: Session = Depends(get_db)) -> dict:
    return _status(db)


@router.put("/settings")
def update_prioritization_settings(body: PrioritizationSettingsIn, db: Session = Depends(get_db)) -> dict:
    set_auto_prioritize(db, body.auto_prioritize)
    return _status(db)


@router.post("/run")
def run_prioritization(body: PrioritizationRunIn, db: Session = Depends(get_db)) -> dict:
    try:
        job = start_prioritization_run(db, body.scope, body.lob_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"job_id": str(job.id)}
