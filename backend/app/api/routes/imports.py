"""Import preview and saved column mappings for scan and inventory files.

POST   /api/imports/uploads?filename=&kind= the file as the request body (or multipart `file`), sent
                                            ONCE: streamed to disk, answered with {upload_id, size,
                                            preview}; staged files are removed after 24 h.
DELETE /api/imports/uploads/{upload_id}      discard a staged file
POST   /api/imports/preview                 multipart: upload_id (or file), kind (auto | scan | inventory),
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

The import itself (upload_id instead of the file: the staged file is moved into place, nothing
is sent twice): POST /api/scans/upload (mapping, sheet, header_row form fields) and
POST /api/lobs/{lob_id}/inventory/upload (`fields` = {template field: column} for the seven inventory
template fields - IP, Domain name, Node type, Node name, OEM, MSP, OS / software version; the older
`mapping` = {column: target} still works; with either the inventory is applied at once).
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session
from pydantic import BaseModel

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


def _json_arg(raw: str | None, what: str) -> dict | None:
    if not raw:
        return None
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"{what}.") from exc
    if not isinstance(value, dict):
        raise HTTPException(status_code=400, detail=f"{what}.")
    return value


def _nessus_preview(fmt: str) -> dict:
    return {"kind": "scan", "kind_guess": "scan", "format": fmt, "columns": [], "rows": [], "sheets": [], "sheet": None,
            "header_row": None, "total_rows": None, "notes": [], "mappable": False,
            "scan": {"fields": SCAN_FIELDS, "mapping": {}, "problems": []},
            "inventory": None}


def _read_table(fmt: str, kind: str, sheet: str | None, header_row: int | None, *, path: str | None = None,
                content: bytes | None = None, count_all: bool = False) -> dict:
    """Header, first rows and the row count of a CSV / Excel file (blocking - run it off the
    event loop). Count inventory records directly because workbook dimensions can be stale."""
    known = (lambda c: is_known_header(c) or is_inventory_header(c)) if kind == "auto" else (
        is_known_header if kind == "scan" else is_inventory_header)
    try:
        table = open_table(path, content=content, fmt=fmt, sheet=sheet or None, header_row=header_row or None, known=known)
    except TabularError as exc:
        raise HTTPException(status_code=400, detail=f"Could not read the file: {exc}") from exc
    try:
        inventory = kind == "inventory" or (
            kind == "auto" and import_mapping.guess_kind(guess_mapping(table.columns)) == "inventory"
        )
        return table_preview(table, limit=5, count_all=count_all or bool(path and inventory))
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - a broken row deep in the file
        raise HTTPException(status_code=400, detail=f"Could not read the file past its header: {exc}") from exc
    finally:
        table.close()


def _mapping_preview(out: dict, kind: str, mapping: str | None, fields: str | None, db: Session) -> dict:
    """The preview plus the guessed / saved / chosen column mapping for both kinds."""
    columns = out["columns"]
    chosen = _json_arg(mapping, "mapping must be a JSON object of {column: field}")
    chosen_fields = _json_arg(fields, "fields must be a JSON object of {template field: column}")

    # Column names saved on the scan template are tried before the built-in header names.
    scan_guess = import_mapping.apply_scan_aliases(columns, guess_mapping(columns), import_mapping.template_aliases(db, "scan"))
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
    template = import_mapping.inventory_template(db)
    tmpl_guess = import_mapping.guess_template_mapping(columns, template)
    inv_profile = import_mapping.matching_profile(db, "inventory", columns)
    tmpl_default = dict(inv_profile[1]["fields"]) if inv_profile else tmpl_guess
    tmpl_map, tmpl_problems = import_mapping.check_template_mapping(
        columns, chosen_fields if chosen_fields is not None else tmpl_default, template)
    # Every column not mapped to a template field is kept on the asset as an inventory attribute.
    extra = [c for c in columns if c not in set(tmpl_map.values())]

    return {
        **out, "kind": final_kind, "kind_guess": kind_guess, "mappable": True,
        "scan": {"fields": SCAN_FIELDS, "mapping": scan_map, "guessed": scan_guess, "problems": scan_problems,
                 "profile": scan_profile[0] if scan_profile else None,
                 "unmapped": [c for c in columns if not scan_map.get(c)]},
        "inventory": {"fields": inv_fields, "mapping": inv_map, "guessed": inv_guess, "problems": inv_problems,
                      "template": [f for f in template if not f.get("hidden")], "template_mapping": tmpl_map,
                      "template_guessed": tmpl_guess, "template_problems": tmpl_problems,
                      "profile": inv_profile[0] if inv_profile else None, "extra_columns": extra},
    }


async def _staged_preview(upload_id: str, kind: str, sheet, header_row, mapping, fields, db: Session) -> dict:
    from starlette.concurrency import run_in_threadpool

    from app.ingestion import staging

    found = staging.get(upload_id)
    if found is None:
        raise HTTPException(status_code=404, detail="That upload is no longer here (uploads are kept for 24 hours); choose the file again.")
    path, meta = found
    fmt = file_kind(meta.get("filename"))
    if fmt in ("nessus", "json"):
        with open(path, "rb") as fh:
            head = fh.read(65536)
        if fmt == "nessus" and b"NessusClientData" not in head:
            raise HTTPException(status_code=400, detail="This is not a Nessus v2 export (.nessus): no NessusClientData_v2 element.")
        return _nessus_preview(fmt)
    out = await run_in_threadpool(_read_table, fmt, kind, sheet, header_row, path=str(path))
    preview = _mapping_preview(out, kind, mapping, fields, db)
    # The staged bytes are immutable. Reuse an exact count for the same sheet and header.
    if preview["kind"] == "inventory" and 0 < (out.get("total_rows") or 0) < 2_000_000:
        try:
            meta["inventory_count"] = dict(sheet=out["sheet"], header=out["header_row"],
                                           rows=out["total_rows"], modified=path.stat().st_mtime_ns)
            staging.save_meta(upload_id, meta)
        except OSError:
            pass  # The import can count the rows itself.
    return preview


@router.post("/uploads")
async def stage_upload(
    request: Request,
    filename: str | None = None,
    kind: str = "auto",
    sheet: str | None = None,
    header_row: int | None = None,
    db: Session = Depends(get_db),
) -> dict:
    """Send a scan or inventory file once: the body is the file itself (any content type but
    multipart, with ?filename=) or a multipart form with a `file` field. Streamed to disk as it
    arrives; the answer is the upload id and the preview (columns, first rows, row count,
    guessed mapping) read from the stored file. Import it with upload_id on POST
    /api/scans/upload or POST /api/lobs/{lob_id}/inventory/upload."""
    import time as _time

    from starlette.concurrency import run_in_threadpool

    from app.config import settings
    from app.ingestion import staging

    limit = settings.max_upload_mb * 1024 * 1024
    ctype = request.headers.get("content-type", "")
    form_file = None
    if ctype.startswith("multipart/"):
        form = await request.form()
        form_file = form.get("file")
        if form_file is None or not hasattr(form_file, "read"):
            raise HTTPException(status_code=400, detail="Send the file as the request body, or as a form field named file.")
        filename = getattr(form_file, "filename", None) or filename
    fmt = file_kind(filename)
    if fmt is None:
        raise HTTPException(status_code=400, detail=f"Unsupported file type for '{filename or 'the file'}'. Use .csv, .xlsx or .nessus.")
    if fmt == "xls":
        raise HTTPException(status_code=400, detail="Old Excel 97-2003 workbooks (.xls) are not supported. Save it as .xlsx or CSV and upload that.")
    await run_in_threadpool(staging.cleanup)
    upload_id, path = staging.new_upload(filename)
    started = _time.perf_counter()
    written = 0
    buffer = bytearray()
    try:
        with open(path, "wb") as out:
            async def chunks():
                if form_file is not None:
                    while chunk := await form_file.read(4 * 1024 * 1024):
                        yield chunk
                else:
                    async for chunk in request.stream():
                        yield chunk

            async for chunk in chunks():
                written += len(chunk)
                if written > limit:
                    raise HTTPException(status_code=413, detail=f"File is larger than the {settings.max_upload_mb} MB upload limit.")
                buffer += chunk
                # Written in 8 MB pieces off the event loop: other requests (progress polls of
                # running imports) are not held up by the disk.
                if len(buffer) >= 8 * 1024 * 1024:
                    data, buffer = bytes(buffer), bytearray()
                    await run_in_threadpool(out.write, data)
            if buffer:
                await run_in_threadpool(out.write, bytes(buffer))
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    if not written:
        path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="The file is empty.")
    seconds = round(_time.perf_counter() - started, 3)
    from datetime import datetime, timezone

    staging.save_meta(upload_id, {"filename": filename, "size": written, "uploaded_at": datetime.now(timezone.utc).isoformat()})
    result = {"upload_id": upload_id, "filename": filename, "size": written, "format": fmt, "receive_seconds": seconds,
              "preview": None, "preview_error": None}
    try:
        result["preview"] = await _staged_preview(upload_id, kind, sheet, header_row, None, None, db)
    except HTTPException as exc:
        # The bytes are here; the user can still pick another sheet or header row.
        result["preview_error"] = exc.detail
    return result


@router.delete("/uploads/{upload_id}", status_code=204)
def discard_upload(upload_id: str) -> None:
    from app.ingestion import staging

    staging.discard(upload_id)


@router.post("/preview")
async def preview(
    file: UploadFile | None = File(None),
    upload_id: str | None = Form(None),
    kind: str = Form("auto"),
    sheet: str | None = Form(None),
    header_row: int | None = Form(None),
    mapping: str | None = Form(None),
    fields: str | None = Form(None),
    db: Session = Depends(get_db),
) -> dict:
    """The preview of a staged upload (upload_id - read from the stored file, nothing sent
    again) or of a file sent with this request (older consoles)."""
    if upload_id:
        return await _staged_preview(upload_id, kind, sheet, header_row, mapping, fields, db)
    if file is None:
        raise HTTPException(status_code=400, detail="Send upload_id (POST /api/imports/uploads) or the file.")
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
        return _nessus_preview(fmt)
    if fmt == "xlsx" and truncated:
        raise HTTPException(status_code=413, detail="The workbook is too large to preview (over 64 MB). Save it as CSV.")
    from starlette.concurrency import run_in_threadpool

    out = await run_in_threadpool(_read_table, fmt, kind, sheet, header_row, content=content, count_all=not truncated)
    if truncated:
        out["notes"].append("Only the first 64 MB was read for this preview; the row count is not known yet.")
    return _mapping_preview(out, kind, mapping, fields, db)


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


@router.get("/templates")
def templates(db: Session = Depends(get_db)) -> dict:
    """The two upload templates an uploaded file is mapped against: inventory (built-in fields
    plus the custom inventory fields) and scan (the scanner fields), each field with the column
    names it is looked for under (edited with PUT /api/imports/templates/{kind})."""
    scan_aliases = import_mapping.template_aliases(db, "scan")
    return {
        "inventory": import_mapping.inventory_template(db),
        "scan": [{"key": f["key"], "label": f["label"], "builtin": True, "aliases": scan_aliases.get(f["key"], []),
                  "required": f.get("required")} for f in SCAN_FIELDS],
    }


class TemplateFieldEdit(BaseModel):
    label: str | None = None
    hidden: bool | None = None


@router.patch("/templates/inventory/fields/{key}")
def patch_template_field(key: str, body: TemplateFieldEdit, db: Session = Depends(get_db)) -> dict:
    """Relabels an inventory template field ({"label"}) or hides / shows it ({"hidden"}). A hidden
    field is not offered or mapped on upload; IP, domain name and node name cannot be hidden.
    A custom field's label is its definition's label. Returns the templates."""
    _writer()
    try:
        import_mapping.save_template_field(db, key, label=body.label, hidden=body.hidden)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"'{key}' is not an inventory template field.") from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return templates(db)


@router.put("/templates/{kind}")
def put_template(kind: str, body: dict, db: Session = Depends(get_db)) -> dict:
    """Saves the column names of each field of the `kind` template: {"aliases": {field: [names]}}."""
    _writer()
    try:
        import_mapping.save_template_aliases(db, _kind(kind), body.get("aliases") or {})
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return templates(db)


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
