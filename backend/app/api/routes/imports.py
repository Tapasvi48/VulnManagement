"""Import preview and saved column mappings for scan and inventory files.

POST   /api/imports/preview                 multipart: file, kind (auto | scan | inventory),
                                            sheet, header_row. The detected sheet and header
                                            row, the columns, the first 5 data rows, the row
                                            count, the fields a column can be mapped to and the
                                            guessed mapping for both kinds - or the reason the
                                            file cannot be read (400).
GET    /api/imports/profiles?kind=scan|inventory
PUT    /api/imports/profiles/{kind}/{name}  {"mapping": {column: field}, "sheet", "header_row"}
                                            (inventory: {"fields": {template field: column}, ...})
A saved profile whose columns are all in the previewed file is applied automatically (its
name comes back as scan.profile / inventory.profile).
DELETE /api/imports/profiles/{kind}/{name}
GET    /api/imports/jobs?since_hours=24    scan and inventory imports of the LOBs the user can see:
                                            every running one plus those that ended in the last
                                            `since_hours`, one shape for both kinds (the console's
                                            import indicator, and how it picks up after a reload)

The import itself: POST /api/scans/upload (mapping, sheet, header_row form fields) and
POST /api/lobs/{lob_id}/inventory/upload (`fields` = {template field: column} for the seven inventory
template fields - IP, Domain name, Node type, Node name, OEM, MSP, OS / software version; the older
`mapping` = {column: target} still works; with either the inventory is applied at once).
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.ingestion import import_mapping
from app.ingestion.inventory_parser import is_inventory_header
from app.ingestion.nessus_csv_parser import SCAN_FIELDS, check_mapping, guess_mapping, is_known_header
from app.ingestion.tabular import TabularError, file_kind, open_table, preview as table_preview

router = APIRouter(prefix="/api/imports", tags=["imports"])

# Read for the preview: the first 64 MB is plenty for the header, 5 rows and a row count.
PREVIEW_MAX_BYTES = 64 * 1024 * 1024
KINDS = ("scan", "inventory")


def _writer() -> None:
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Only an admin or analyst can save import mappings")


def _kind(kind: str) -> str:
    if kind not in KINDS:
        raise HTTPException(status_code=404, detail=f"Unknown import kind: {kind} (scan or inventory)")
    return kind


@router.post("/preview")
async def preview(
    file: UploadFile = File(...),
    kind: str = Form("auto"),
    sheet: str | None = Form(None),
    header_row: int | None = Form(None),
    mapping: str | None = Form(None),
    fields: str | None = Form(None),
    db: Session = Depends(get_db),
) -> dict:
    fmt = file_kind(file.filename)
    if fmt is None:
        raise HTTPException(status_code=400, detail=f"Unsupported file type for '{file.filename}'. Use .csv, .xlsx or .nessus.")
    content = await file.read(PREVIEW_MAX_BYTES + 1)
    truncated = len(content) > PREVIEW_MAX_BYTES
    content = content[:PREVIEW_MAX_BYTES]
    if not content.strip():
        raise HTTPException(status_code=400, detail="The file is empty.")
    if fmt in ("nessus", "json"):
        if fmt == "nessus" and b"NessusClientData" not in content[:65536]:
            raise HTTPException(status_code=400, detail="This is not a Nessus v2 export (.nessus): no NessusClientData_v2 element.")
        return {"kind": "scan", "kind_guess": "scan", "format": fmt, "columns": [], "rows": [], "sheets": [], "sheet": None,
                "header_row": None, "total_rows": None, "notes": [], "mappable": False,
                "scan": {"fields": SCAN_FIELDS, "mapping": {}, "problems": []},
                "inventory": None}
    if fmt == "xlsx" and truncated:
        raise HTTPException(status_code=413, detail="The workbook is too large to preview (over 64 MB). Save it as CSV.")
    known = (lambda c: is_known_header(c) or is_inventory_header(c)) if kind == "auto" else (
        is_known_header if kind == "scan" else is_inventory_header)
    try:
        table = open_table(content=content, fmt=fmt, sheet=sheet or None, header_row=header_row or None, known=known)
    except TabularError as exc:
        raise HTTPException(status_code=400, detail=f"Could not read the file: {exc}") from exc
    try:
        out = table_preview(table, limit=5, count_all=not truncated)
    except Exception as exc:  # noqa: BLE001 - a broken row deep in the file
        raise HTTPException(status_code=400, detail=f"Could not read the file past its header: {exc}") from exc
    finally:
        table.close()
    if truncated:
        out["notes"].append("Only the first 64 MB was read for this preview; the row count is not known yet.")
    columns = out["columns"]

    chosen: dict | None = None
    if mapping:
        try:
            chosen = json.loads(mapping)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="mapping must be a JSON object of {column: field}.") from exc
        if not isinstance(chosen, dict):
            raise HTTPException(status_code=400, detail="mapping must be a JSON object of {column: field}.")

    chosen_fields: dict | None = None
    if fields:
        try:
            chosen_fields = json.loads(fields)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="fields must be a JSON object of {template field: column}.") from exc
        if not isinstance(chosen_fields, dict):
            raise HTTPException(status_code=400, detail="fields must be a JSON object of {template field: column}.")

    scan_guess = guess_mapping(columns)
    kind_guess = import_mapping.guess_kind(scan_guess)
    final_kind = kind if kind in KINDS else kind_guess
    # A saved mapping whose columns are all in this file is applied at once.
    scan_profile = import_mapping.matching_profile(db, "scan", columns)
    scan_default = dict(scan_profile[1]["mapping"]) if scan_profile else scan_guess
    scan_map = chosen if (chosen is not None and final_kind == "scan") else scan_default
    _, scan_problems = check_mapping(columns, scan_map)

    inv_fields = import_mapping.inventory_fields(db)
    inv_guess = import_mapping.guess_inventory_mapping(columns, inv_fields)
    inv_map = chosen if (chosen is not None and final_kind == "inventory") else inv_guess
    _, inv_problems = import_mapping.inventory_column_mapping(columns, inv_map, inv_fields)

    # Field-first inventory mapping: the seven template fields, each one column or none.
    tmpl_guess = import_mapping.guess_template_mapping(columns)
    inv_profile = import_mapping.matching_profile(db, "inventory", columns)
    tmpl_default = dict(inv_profile[1]["fields"]) if inv_profile else tmpl_guess
    tmpl_map, tmpl_problems = import_mapping.check_template_mapping(
        columns, chosen_fields if chosen_fields is not None else tmpl_default)

    return {
        **out, "kind": final_kind, "kind_guess": kind_guess, "mappable": True,
        "scan": {"fields": SCAN_FIELDS, "mapping": scan_map, "guessed": scan_guess, "problems": scan_problems,
                 "profile": scan_profile[0] if scan_profile else None},
        "inventory": {"fields": inv_fields, "mapping": inv_map, "guessed": inv_guess, "problems": inv_problems,
                      "template": import_mapping.INVENTORY_TEMPLATE, "template_mapping": tmpl_map,
                      "template_guessed": tmpl_guess, "template_problems": tmpl_problems,
                      "profile": inv_profile[0] if inv_profile else None},
    }


@router.get("/profiles")
def profiles(kind: str = "scan", db: Session = Depends(get_db)) -> dict:
    return {"kind": _kind(kind), "profiles": import_mapping.get_profiles(db, kind)}


@router.put("/profiles/{kind}/{name}")
def put_profile(kind: str, name: str, body: dict, db: Session = Depends(get_db)) -> dict:
    _writer()
    try:
        saved = import_mapping.save_profile(db, _kind(kind), name, body)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"name": name.strip(), **saved}


@router.delete("/profiles/{kind}/{name}", status_code=204)
def delete_profile(kind: str, name: str, db: Session = Depends(get_db)) -> None:
    _writer()
    import_mapping.delete_profile(db, _kind(kind), name)


def _scan_job(s, lob_names: dict) -> dict:
    from app.ingestion.jobs import ACTIVE_STATUSES

    p = s.progress or {}
    active = s.status in ACTIVE_STATUSES or (s.status == "complete" and p.get("stage") == "scoring")
    return {
        "kind": "scan", "id": str(s.id), "lob_id": str(s.lob_id) if s.lob_id else None,
        "lob_name": lob_names.get(s.lob_id), "filename": s.filename, "status": s.status,
        "stage": p.get("stage") or s.status, "percent": p.get("percent"), "active": active,
        "rows": p.get("rows"), "rows_total": p.get("rows_total"), "findings": p.get("findings", s.finding_count),
        "hosts": s.host_count, "unique": s.groups_total, "prioritized": s.groups_prioritized,
        "scored": p.get("scored"), "to_score": p.get("to_score"), "matched": None, "unmatched": None,
        "error_message": s.error_message, "uploaded_at": s.uploaded_at, "started_at": s.started_at,
        "finished_at": s.finished_at, "progress": p,
    }


def _inventory_job(i, lob_names: dict) -> dict:
    from app.models.inventory_import import INVENTORY_ACTIVE_STATUSES

    p = i.progress or {}
    return {
        "kind": "inventory", "id": str(i.id), "lob_id": str(i.lob_id), "lob_name": lob_names.get(i.lob_id),
        "filename": i.filename, "status": i.status, "stage": p.get("stage") or i.status,
        "percent": p.get("percent"), "active": i.status in INVENTORY_ACTIVE_STATUSES,
        "rows": p.get("rows"), "rows_total": p.get("rows_total") or i.row_count, "findings": None, "hosts": None,
        "unique": None, "prioritized": None, "scored": p.get("scored"), "to_score": p.get("to_score"),
        "matched": i.matched_count, "unmatched": i.unmatched_count, "error_message": i.error_message,
        "uploaded_at": i.uploaded_at, "started_at": i.started_at, "finished_at": i.finished_at, "progress": p,
    }


@router.get("/jobs")
def jobs(since_hours: int = 24, limit: int = 50, db: Session = Depends(get_db)) -> dict:
    """Running imports and the ones that ended recently, newest first (LOB-scoped like every
    list). An import still running is listed whatever its age."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import and_, func, or_

    from app.ingestion.jobs import ACTIVE_STATUSES
    from app.models.inventory_import import INVENTORY_ACTIVE_STATUSES, InventoryImport
    from app.models.line_of_business import LineOfBusiness
    from app.models.scan_import import ScanImport

    since = datetime.now(timezone.utc) - timedelta(hours=max(0, min(since_hours, 24 * 30)))
    limit = max(1, min(limit, 200))
    lob_names = {r[0]: r[1] for r in db.query(LineOfBusiness.id, LineOfBusiness.name)}
    scans = (
        db.query(ScanImport)
        .filter(or_(ScanImport.status.in_(ACTIVE_STATUSES),
                    and_(ScanImport.status == "complete", ScanImport.progress["stage"].astext == "scoring"),
                    func.coalesce(ScanImport.finished_at, ScanImport.uploaded_at) >= since))
        .order_by(ScanImport.uploaded_at.desc()).limit(limit).all()
    )
    invs = (
        db.query(InventoryImport)
        .filter(or_(InventoryImport.status.in_(INVENTORY_ACTIVE_STATUSES),
                    func.coalesce(InventoryImport.finished_at, InventoryImport.uploaded_at) >= since))
        .order_by(InventoryImport.uploaded_at.desc()).limit(limit).all()
    )
    items = [_scan_job(s, lob_names) for s in scans] + [_inventory_job(i, lob_names) for i in invs]
    items.sort(key=lambda j: j["uploaded_at"], reverse=True)
    return {"items": items[:limit], "server_time": datetime.now(timezone.utc)}
