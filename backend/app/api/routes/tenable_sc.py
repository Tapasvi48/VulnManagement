"""Tenable Security Center connection, LOB routing rules and sync. Keys are write-only."""

import threading
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.api.routes.exploit_settings import _key_status
from app.db.session import SessionLocal
from app.ingestion import tenable_sc
from app.models.scan_import import ScanImport
from app.schemas.exploit_settings import ExploitTestOut
from app.settings_store import clear_secret, set_secret

router = APIRouter(prefix="/api/tenable-sc", tags=["tenable-sc"])


class Rule(BaseModel):
    field: str
    value: str
    lob_id: str


class SettingsIn(BaseModel):
    base_url: str | None = None
    access_key: str | None = None
    secret_key: str | None = None
    clear_keys: bool = False
    verify_tls: bool | None = None
    enabled: bool | None = None
    interval_hours: int | None = None
    lookback_days: int | None = None
    initial_history_days: int | None = None
    window_days: int | None = None
    max_concurrent_downloads: int | None = None
    rules: list[Rule] | None = None


def _out(db: Session) -> dict:
    recent = (
        db.query(ScanImport)
        .filter(ScanImport.source == "tenable_sc")
        .order_by(ScanImport.uploaded_at.desc())
        .limit(15)
        .all()
    )
    return {
        **tenable_sc.get_settings(db),
        "access_key": _key_status(db, "tenable_sc_access_key").model_dump(),
        "secret_key": _key_status(db, "tenable_sc_secret_key").model_dump(),
        "state": _state(db),
        "recent_imports": [
            {"id": str(s.id), "name": s.filename, "status": s.status, "findings": s.finding_count,
             "hosts": s.host_count, "scan_time": s.scan_timestamp.isoformat() if s.scan_timestamp else None,
             "imported_at": s.uploaded_at.isoformat() if s.uploaded_at else None}
            for s in recent
        ],
    }


def _state(db: Session) -> dict | None:
    """The sync state, with the live ingestion progress of the result being imported (its
    scan_import.progress: stage, rows, percent) and whether the run is still alive."""
    state = tenable_sc.get_state(db)
    if not state:
        return state
    state["running"] = tenable_sc.is_running(state)
    if state["running"] and not tenable_sc.sync_in_progress(db):
        # Nothing holds the sync lock: the run stopped (a restart) unless it is just starting.
        beat = state.get("heartbeat_at") or state.get("started_at")
        if beat and (datetime.now(timezone.utc) - datetime.fromisoformat(beat)).total_seconds() > 60:
            state["running"] = False
    if state.get("status") == "running" and not state["running"]:
        state["stale"] = True
    current = next((r for r in state.get("results") or [] if r.get("stage") == "importing"), None)
    if current and current.get("scan_import_id"):
        try:
            scan = db.get(ScanImport, uuid.UUID(current["scan_import_id"]))
        except ValueError:
            scan = None
        if scan is not None:
            p = scan.progress or {}
            state["current_import"] = {"id": current["id"], "name": current.get("name"), "status": scan.status,
                                       "stage": p.get("stage"), "percent": p.get("percent"), "rows": p.get("rows"),
                                       "findings": p.get("findings")}
    return state


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)) -> dict:
    return _out(db)


@router.put("/settings")
def put_settings(payload: SettingsIn, db: Session = Depends(get_db)) -> dict:
    if payload.clear_keys:
        clear_secret(db, "tenable_sc_access_key")
        clear_secret(db, "tenable_sc_secret_key")
    if payload.access_key and payload.access_key.strip():
        set_secret(db, "tenable_sc_access_key", payload.access_key)
    if payload.secret_key and payload.secret_key.strip():
        set_secret(db, "tenable_sc_secret_key", payload.secret_key)
    values = payload.model_dump(exclude={"access_key", "secret_key", "clear_keys"}, exclude_none=True)
    try:
        tenable_sc.set_settings(db, values)
    except tenable_sc.TenableScError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _out(db)


@router.post("/test", response_model=ExploitTestOut)
def test(db: Session = Depends(get_db)) -> ExploitTestOut:
    ok, detail = tenable_sc.check_connection(db)
    return ExploitTestOut(ok=ok, detail=detail)


@router.get("/options")
def options(db: Session = Depends(get_db)) -> dict:
    try:
        return tenable_sc.options(db)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=tenable_sc._safe_error(exc)) from exc


def _run() -> None:
    db = SessionLocal()
    try:
        tenable_sc.sync(db)
    finally:
        db.close()


@router.post("/sync", status_code=202)
def sync(db: Session = Depends(get_db)) -> dict:
    if tenable_sc.sync_in_progress(db):
        raise HTTPException(status_code=409, detail="A sync is already running.")
    threading.Thread(target=_run, name="tenable-sc-sync", daemon=True).start()
    return {"status": "started"}
