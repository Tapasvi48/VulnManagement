"""Scanner importers: Qualys VMDR, Rapid7 InsightVM and Tenable.io API pulls (settings, test,
sync) and file uploads for Qualys, Rapid7 and the generic CSV / JSON importer (with saved
column-mapping profiles). Credentials are write-only: responses only say whether one is set.

GET  /api/scanner-imports                              every importer: settings, key status, last run
GET  /api/scanner-imports/{source}/settings            source = qualys | rapid7 | tenable_io
PUT  /api/scanner-imports/{source}/settings            admin
POST /api/scanner-imports/{source}/test                admin
POST /api/scanner-imports/{source}/sync                admin; 202, runs in the background
POST /api/scanner-imports/{source}/upload              source = qualys | rapid7 | generic (multipart)
POST /api/scanner-imports/generic/preview              columns, guessed mapping, first parsed hosts
GET  /api/scanner-imports/generic/profiles
PUT  /api/scanner-imports/generic/profiles/{name}      admin
DELETE /api/scanner-imports/generic/profiles/{name}    admin
"""

from __future__ import annotations

import json
import threading
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.api.routes.exploit_settings import _key_status
from app.db.session import SessionLocal
from app.ingestion.importers import generic, intake, qualys, rapid7, tenable_io
from app.ingestion.importers.common import ImporterError
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.settings_store import clear_secret, set_secret

router = APIRouter(prefix="/api/scanner-imports", tags=["scanner-imports"])

PULLERS = {
    "qualys": (qualys, ("qualys_username", "qualys_password")),
    "rapid7": (rapid7, ("rapid7_username", "rapid7_password")),
    "tenable_io": (tenable_io, ("tenable_io_access_key", "tenable_io_secret_key")),
}
UPLOADERS = {"qualys": qualys, "rapid7": rapid7, "generic": generic}
MAX_UPLOAD = 512 * 1024 * 1024


def _admin() -> None:
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only an admin can change scanner imports")


def _puller(source: str):
    if source not in PULLERS:
        raise HTTPException(status_code=404, detail=f"Unknown importer: {source}")
    return PULLERS[source]


class Rule(BaseModel):
    field: str
    value: str
    lob_id: str


class SettingsIn(BaseModel):
    base_url: str | None = None
    verify_tls: bool | None = None
    enabled: bool | None = None
    interval_hours: int | None = None
    first_sync_days: int | None = None
    page_size: int | None = None
    statuses: str | None = None
    include_potential: bool | None = None
    include_info: bool | None = None
    default_lob_id: str | None = None
    rules: list[Rule] | None = None
    # Credentials: user name + password (Qualys, Rapid7) or access + secret key (Tenable.io).
    username: str | None = None
    password: str | None = None
    access_key: str | None = None
    secret_key: str | None = None
    clear_credentials: bool = False


def _out(db: Session, source: str) -> dict:
    module, keys = _puller(source)
    recent = (db.query(ScanImport).filter(ScanImport.source == source)
              .order_by(ScanImport.uploaded_at.desc()).limit(15).all())
    return {
        "source": source, "product": module.PRODUCT, **module.get_settings(db),
        "credentials": {k: _key_status(db, k).model_dump() for k in keys},
        "state": intake.get_state(db, source) or None,
        "recent_imports": [
            {"id": str(s.id), "name": s.filename, "status": s.status, "findings": s.finding_count,
             "hosts": s.host_count, "scan_time": s.scan_timestamp.isoformat() if s.scan_timestamp else None,
             "imported_at": s.uploaded_at.isoformat() if s.uploaded_at else None}
            for s in recent
        ],
    }


@router.get("")
def overview(db: Session = Depends(get_db)) -> dict:
    return {"importers": [_out(db, s) for s in PULLERS],
            "uploads": sorted(UPLOADERS), "generic_profiles": sorted(generic.get_profiles(db))}


@router.get("/{source}/settings")
def get_settings(source: str, db: Session = Depends(get_db)) -> dict:
    return _out(db, source)


@router.put("/{source}/settings")
def put_settings(source: str, payload: SettingsIn, db: Session = Depends(get_db)) -> dict:
    _admin()
    module, keys = _puller(source)
    if payload.clear_credentials:
        for key in keys:
            clear_secret(db, key)
    given = (payload.username, payload.password) if keys[0].endswith("username") else (payload.access_key, payload.secret_key)
    for key, value in zip(keys, given):
        if value and value.strip():
            set_secret(db, key, value)
    values = payload.model_dump(exclude={"username", "password", "access_key", "secret_key", "clear_credentials"},
                                exclude_none=True)
    try:
        module.set_settings(db, values)
    except ImporterError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return _out(db, source)


@router.post("/{source}/test")
def test(source: str, db: Session = Depends(get_db)) -> dict:
    _admin()
    module, _ = _puller(source)
    ok, detail = module.check_connection(db)
    return {"ok": ok, "detail": detail}


def _run(source: str) -> None:
    db = SessionLocal()
    try:
        PULLERS[source][0].sync(db)
    finally:
        db.close()


@router.post("/{source}/sync", status_code=202)
def sync(source: str, db: Session = Depends(get_db)) -> dict:
    _admin()
    _puller(source)
    if (intake.get_state(db, source) or {}).get("status") == "running":
        raise HTTPException(status_code=409, detail="A sync is already running.")
    threading.Thread(target=_run, args=(source,), name=f"{source}-sync", daemon=True).start()
    return {"status": "started"}


def _profile(profile: str | None) -> dict | None:
    if not profile:
        return None
    try:
        value = json.loads(profile)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="profile must be a JSON object") from exc
    if not isinstance(value, dict):
        raise HTTPException(status_code=400, detail="profile must be a JSON object")
    return value


async def _read(file: UploadFile) -> bytes:
    content = await file.read(MAX_UPLOAD + 1)
    if len(content) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="File too large (512 MB at most).")
    if not content.strip():
        raise HTTPException(status_code=400, detail="The file is empty.")
    return content


@router.post("/generic/preview")
async def preview(file: UploadFile = File(...), profile: str | None = Form(None),
                  profile_name: str | None = Form(None), db: Session = Depends(get_db)) -> dict:
    content = await _read(file)
    chosen = generic.get_profiles(db).get(profile_name) if profile_name else _profile(profile)
    try:
        records, columns = generic.records_from(content, generic.validate(chosen))
        hosts, stats = generic.parse(content, chosen)
    except ImporterError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"columns": columns[:200], "guessed_mapping": generic.guess_mapping(columns), "mapping": stats["mapping"],
            "rows": stats["rows"], "skipped_rows": stats["skipped_rows"], "hosts": len(hosts),
            "findings": sum(len(h.findings) for h in hosts),
            "sample": [{"host": h.label, "name": f.name, "severity": f.severity, "cves": f.cves}
                       for h in hosts[:5] for f in h.findings[:2]]}


@router.get("/generic/profiles")
def profiles(db: Session = Depends(get_db)) -> dict:
    return {"profiles": generic.get_profiles(db), "fields": list(generic.FIELDS)}


@router.put("/generic/profiles/{name}")
def put_profile(name: str, body: dict, db: Session = Depends(get_db)) -> dict:
    _admin()
    try:
        saved = generic.save_profile(db, name, body)
    except ImporterError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return saved


@router.delete("/generic/profiles/{name}", status_code=204)
def delete_profile(name: str, db: Session = Depends(get_db)) -> None:
    _admin()
    generic.delete_profile(db, name)
    db.commit()


@router.post("/{source}/upload")
async def upload(source: str, background_tasks: BackgroundTasks, file: UploadFile = File(...),
                 lob_id: uuid.UUID = Form(...), profile: str | None = Form(None),
                 profile_name: str | None = Form(None), db: Session = Depends(get_db)) -> dict:
    module = UPLOADERS.get(source)
    if module is None:
        raise HTTPException(status_code=404, detail=f"No file import for {source}")
    if db.get(LineOfBusiness, lob_id) is None:
        raise HTTPException(status_code=404, detail="LOB not found")
    content = await _read(file)
    extra = {"profile": _profile(profile), "profile_name": profile_name} if source == "generic" else {}
    try:
        return module.import_file(db, content, file.filename or f"{source} import", lob_id,
                                  session_factory=SessionLocal, background=background_tasks, **extra)
    except ImporterError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
