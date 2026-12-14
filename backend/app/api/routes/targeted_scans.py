"""Targeted Tenable scans (app/ingestion/tenable_scan.py).

POST /api/scans/targeted            {cve_ids | advisory_id | vulnerability_group_id, lob, source,
                                    case_id?, product?, vendor?} -> the launch record (job id).
GET  /api/scans/targeted            recent launches (filters: lob, status, case_id,
                                    vulnerability_group_id, advisory_id, cve).
GET  /api/scans/targeted/{id}       one launch: status, targets, scanner reference.
GET/PUT /api/scans/targeted/settings  enabled (off by default), default source, max targets and the
                                    targeted scan / policy id per LOB.
Registered before /api/scans so "targeted" is never read as a scan id.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.db.lob_scope import get_scoped
from app.ingestion import tenable_scan as svc
from app.models.remediation_case import TargetedScan

router = APIRouter(prefix="/api/scans/targeted", tags=["scans"])


class TargetedIn(BaseModel):
    cve_ids: list[str] | str | None = None
    advisory_id: uuid.UUID | None = None
    vulnerability_group_id: uuid.UUID | None = None
    case_id: uuid.UUID | None = None
    lob: str | None = None
    source: str | None = None
    product: str | None = None
    vendor: str | None = None


class SettingsIn(BaseModel):
    enabled: bool | None = None
    default_source: str | None = None
    max_targets: int | None = None
    lobs: list[dict] | None = None


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)) -> dict:
    return svc.get_settings(db)


@router.put("/settings")
def put_settings(payload: SettingsIn, db: Session = Depends(get_db)) -> dict:
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only an admin can change targeted scan settings")
    try:
        out = svc.set_settings(db, payload.model_dump(exclude_none=True))
    except svc.TargetedScanError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    db.commit()
    return out


@router.post("", status_code=202)
def launch(payload: TargetedIn, db: Session = Depends(get_db)) -> dict:
    import re

    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Only an admin or analyst can launch scans")
    cves = payload.cve_ids
    if isinstance(cves, str):
        cves = [c for c in re.split(r"[\s,;]+", cves) if c.strip()]
    try:
        record = svc.launch(db, lob=payload.lob, source=payload.source, cve_ids=cves, advisory_id=payload.advisory_id,
                            vulnerability_group_id=payload.vulnerability_group_id, case_id=payload.case_id,
                            product=payload.product, vendor=payload.vendor)
    except svc.TargetedScanError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    return svc.scan_summary(record)


@router.get("")
def list_launches(lob: str = "", status: str = "", case_id: uuid.UUID | None = None,
                  vulnerability_group_id: uuid.UUID | None = None, advisory_id: uuid.UUID | None = None,
                  cve: str = "", limit: int = Query(default=50, ge=1, le=500), db: Session = Depends(get_db)) -> dict:
    from app.db.lob_scope import active_scope

    q = db.query(TargetedScan)
    scope = active_scope()
    if scope is not None:
        q = q.filter(TargetedScan.lob.in_(scope))
    if lob:
        q = q.filter(TargetedScan.lob == lob)
    if status:
        q = q.filter(TargetedScan.status == status)
    if case_id:
        q = q.filter(TargetedScan.case_id == case_id)
    if vulnerability_group_id:
        q = q.filter(TargetedScan.vulnerability_group_id == vulnerability_group_id)
    if advisory_id:
        q = q.filter(TargetedScan.advisory_id == advisory_id)
    if cve:
        q = q.filter(TargetedScan.cve_ids.any(cve.strip().upper()))
    rows = q.order_by(TargetedScan.requested_at.desc()).limit(limit).all()
    return {"items": [svc.scan_summary(s) for s in rows]}


@router.get("/{scan_id}")
def get_launch(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    from app.db.lob_scope import in_scope

    record = db.get(TargetedScan, scan_id)
    if record is None or not in_scope(record.lob):
        raise HTTPException(status_code=404, detail="Targeted scan not found")
    return svc.scan_summary(record)
