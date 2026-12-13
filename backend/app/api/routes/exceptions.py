"""Exceptions (SOD) register: list / edit, default template, spreadsheet import with column
mapping, and the ServiceNow connection. See app/remediation/exceptions.py."""

import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.api.routes.exploit_settings import _key_status
from app.models.app_setting import AppSetting
from app.models.risk_context import RiskException
from app.models.solution_status import RESOLVED
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import exceptions as exc_mod
from app.schemas.exploit_settings import ExploitTestOut
from app.settings_store import clear_secret, set_secret

router = APIRouter(prefix="/api/exceptions", tags=["exceptions"])

_MAX_UPLOAD = 25 * 1024 * 1024


class ExceptionOut(BaseModel):
    id: uuid.UUID
    reference: str
    title: str | None
    status: str
    reason: str | None
    approver: str | None
    requested_by: str | None
    approved_at: datetime | None
    valid_from: datetime | None
    expires_at: datetime | None
    scope: dict
    source: str
    in_force: bool
    expiring_soon: bool
    covered_vulnerabilities: int
    updated_at: datetime | None


class ExceptionUpsert(BaseModel):
    reference: str
    title: str | None = None
    status: str = "approved"
    reason: str | None = None
    approver: str | None = None
    requested_by: str | None = None
    expires_at: datetime | None = None
    valid_from: datetime | None = None
    cves: list[str] = []
    plugin_ids: list[str] = []
    name_contains: str = ""
    hosts: list[str] = []
    node_types: list[str] = []
    lobs: list[str] = []
    # Scope to these vulnerabilities exactly (stored as their group keys), e.g. a pending
    # request raised from selected rows. Combined with any other scope field as AND.
    vulnerability_ids: list[uuid.UUID] = []


def _out(db: Session, records: list[RiskException]) -> list[ExceptionOut]:
    now = datetime.now(timezone.utc)
    index = exc_mod.ExceptionIndex(db, now)
    covered: dict[uuid.UUID, int] = {}
    if index.exceptions:
        for g in db.query(VulnerabilityGroup).filter(VulnerabilityGroup.solution_status != RESOLVED).all():
            hit = index.for_group(g)
            if hit is not None:
                covered[hit.id] = covered.get(hit.id, 0) + 1
    return [
        ExceptionOut(
            id=e.id, reference=e.reference, title=e.title, status=e.status, reason=e.reason,
            approver=e.approver, requested_by=e.requested_by, approved_at=e.approved_at,
            valid_from=e.valid_from, expires_at=e.expires_at, scope=e.scope or {}, source=e.source,
            in_force=exc_mod.is_in_force(e, now),
            expiring_soon=bool(e.expires_at and now < e.expires_at <= now + timedelta(days=30)),
            covered_vulnerabilities=covered.get(e.id, 0),
            updated_at=e.updated_at,
        )
        for e in records
    ]


@router.get("", response_model=list[ExceptionOut])
def list_exceptions(db: Session = Depends(get_db)) -> list[ExceptionOut]:
    records = db.query(RiskException).order_by(RiskException.expires_at.asc().nullslast(), RiskException.reference).all()
    return _out(db, records)


@router.put("", response_model=ExceptionOut)
def upsert_exception(payload: ExceptionUpsert, db: Session = Depends(get_db)) -> ExceptionOut:
    fields = payload.model_dump(exclude={"vulnerability_ids"})
    group_keys: list[str] = []
    if payload.vulnerability_ids:
        wanted = set(payload.vulnerability_ids)
        found = db.query(VulnerabilityGroup.id, VulnerabilityGroup.group_key).filter(
            VulnerabilityGroup.id.in_(wanted)).all()
        if len(found) != len(wanted):
            raise HTTPException(status_code=404, detail="One or more vulnerabilities were not found")
        group_keys = sorted({key for _id, key in found})
    fields["cves"] = ",".join(payload.cves)
    fields["plugin_ids"] = ",".join(payload.plugin_ids)
    fields["hosts"] = ",".join(payload.hosts)
    fields["node_types"] = ",".join(payload.node_types)
    fields["lobs"] = ",".join(payload.lobs)
    existing = db.query(RiskException).filter(RiskException.reference == payload.reference.strip()).one_or_none()
    try:
        record = exc_mod.record_from_fields(fields)
    except ValueError as exc:
        # Scoped by vulnerability only (vulnerability_ids here, or created from the drawer and
        # edited here without other fields): the group keys are the whole scope.
        if group_keys and "covers" in str(exc):
            record = exc_mod.record_from_fields({**fields, "cves": "placeholder"})
            record["scope"] = {}
        elif existing is not None and (existing.scope or {}).get("group_keys") and "covers" in str(exc):
            record = exc_mod.record_from_fields({**fields, "cves": "placeholder"})
            record["scope"] = {"group_keys": existing.scope["group_keys"]}
        else:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if group_keys:
        record["scope"]["group_keys"] = group_keys
    elif existing is not None and (existing.scope or {}).get("group_keys"):
        record["scope"]["group_keys"] = existing.scope["group_keys"]
    exc_mod.upsert(db, record, source=existing.source if existing else "manual")
    db.commit()
    exc_mod.refresh_exception_flags(db)
    saved = db.query(RiskException).filter(RiskException.reference == record["reference"]).one()
    return _out(db, [saved])[0]


@router.delete("/{exception_id}", status_code=204)
def delete_exception(exception_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    record = db.get(RiskException, exception_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(record)
    db.commit()
    exc_mod.refresh_exception_flags(db)


@router.get("/template")
def download_template() -> Response:
    return Response(
        content=exc_mod.template_xlsx(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="sod-exception-template.xlsx"'},
    )


@router.get("/fields")
def template_fields() -> list[dict]:
    return [
        {"key": k, "label": label, "required": required, "help": help_text}
        for k, label, required, help_text in exc_mod.TEMPLATE_FIELDS
    ]


async def _read(file: UploadFile) -> tuple[list[str], list[dict]]:
    content = await file.read()
    if len(content) > _MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="File is larger than 25 MB.")
    try:
        return exc_mod.read_table(content, file.filename or "")
    except Exception as exc:  # noqa: BLE001 - any unreadable file is a 400
        raise HTTPException(status_code=400, detail=f"Could not read the file ({type(exc).__name__}).") from exc


@router.post("/import/preview")
async def preview_import(file: UploadFile = File(...)) -> dict:
    """Columns, the first rows, and a suggested mapping onto the template fields."""
    headers, rows = await _read(file)
    if not headers:
        raise HTTPException(status_code=400, detail="The file has no header row.")
    sample = [{h: (str(r.get(h)) if r.get(h) is not None else "") for h in headers} for r in rows[:5]]
    return {"columns": headers, "rows": len(rows), "sample": sample,
            "suggested_mapping": exc_mod.suggest_mapping(headers)}


@router.post("/import")
async def run_import(
    file: UploadFile = File(...), mapping: str = Form(...), db: Session = Depends(get_db)
) -> dict:
    headers, rows = await _read(file)
    try:
        chosen = {k: v for k, v in json.loads(mapping).items() if k in exc_mod.FIELD_KEYS and v in headers}
    except (ValueError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail="mapping must be a JSON object") from exc
    try:
        return exc_mod.import_rows(db, rows, chosen)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- ServiceNow ----------------------------------------------------------------------


class SnowSettingsIn(BaseModel):
    instance_url: str | None = None
    username: str | None = None
    password: str | None = None
    clear_password: bool = False
    table: str | None = None
    query: str | None = None
    field_map: dict[str, str] | None = None
    interval_hours: int | None = None
    full_sync_days: int | None = Field(default=None, ge=1, le=90)
    enabled: bool | None = None


def _snow_out(db: Session) -> dict:
    cfg = exc_mod.get_snow_settings(db)
    row = db.get(AppSetting, exc_mod.SNOW_STATE_KEY)
    return {**cfg, "password": _key_status(db, "servicenow_password").model_dump(),
            "last_sync": dict(row.value) if row is not None and row.value else None}


@router.get("/servicenow")
def get_snow(db: Session = Depends(get_db)) -> dict:
    return _snow_out(db)


@router.put("/servicenow")
def put_snow(payload: SnowSettingsIn, db: Session = Depends(get_db)) -> dict:
    if payload.clear_password:
        clear_secret(db, "servicenow_password")
    if payload.password and payload.password.strip():
        set_secret(db, "servicenow_password", payload.password)
    try:
        exc_mod.set_snow_settings(db, payload.model_dump(exclude={"password", "clear_password"}, exclude_none=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _snow_out(db)


@router.post("/servicenow/test", response_model=ExploitTestOut)
def test_snow(db: Session = Depends(get_db)) -> ExploitTestOut:
    ok, detail = exc_mod.snow_test(db)
    return ExploitTestOut(ok=ok, detail=detail)


@router.post("/servicenow/sync")
def sync_snow(full: bool = False, db: Session = Depends(get_db)) -> dict:
    """Reads records changed since the last run; `?full=true` re-reads the whole query."""
    return exc_mod.snow_sync(db, full=full)
