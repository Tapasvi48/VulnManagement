import uuid
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile, Query
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.db.lob_scope import get_scoped
from app.config import settings
from app.db.session import SessionLocal
from app.ingestion.inventory_matcher import run_inventory_match
from app.ingestion.inventory_storage import persist, source_args
from app.models.finding import RawFinding
from app.models.host_asset import HostAsset
from app.models.inventory_import import INVENTORY_ACTIVE_STATUSES, InventoryImport, InventoryRecord
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.schemas.inventory import (
    ColumnMappingIn,
    InventoryImportOut,
    InventoryRecordOut,
    InventoryUploadOut,
    UnmatchedScanHostOut,
)
from app.vulnerability_groups.queries import get_severity_counts_by_host

router = APIRouter(prefix="/api", tags=["inventory"])

_SUPPORTED_EXTENSIONS = {".csv": "csv", ".tsv": "csv", ".txt": "csv", ".xlsx": "xlsx", ".xlsm": "xlsx"}
_SAMPLE_ROWS = 5


def _source(inv: InventoryImport) -> dict:
    from sqlalchemy.exc import DBAPIError

    try:
        return source_args(inv)
    except DBAPIError as exc:
        raise HTTPException(503, "Cannot read the inventory backup. Check database access and run "
                                 "`alembic upgrade head` before retrying.") from exc
    except (ValueError, OSError) as exc:
        raise HTTPException(503, str(exc)) from exc


def _prepare_match(db, inv):
    """Backfill a surviving disk-only source in the transaction that queues a retry."""
    from sqlalchemy.exc import SQLAlchemyError

    args = _source(inv)
    if not args:
        raise HTTPException(410, "The original inventory file is missing and there is no stored copy. "
                                 "Choose the original file on this import to keep the mapping.")
    try:
        if args.get("path") and not inv.content:
            persist(db, inv, Path(args["path"]))
    except (SQLAlchemyError, OSError, ValueError) as exc:
        db.rollback()
        raise HTTPException(503, "Could not back up the existing inventory. Check database and storage "
                                 "access and run alembic upgrade head before retrying.") from exc


def _save_source(db, inv, path):
    from sqlalchemy.exc import SQLAlchemyError

    try:
        persist(db, inv, path)
        db.commit()
    except ValueError as exc:
        db.rollback()
        raise HTTPException(400, str(exc)) from exc
    except FileNotFoundError as exc:
        db.rollback()
        raise HTTPException(404, "That upload is no longer here. Choose the file again.") from exc
    except (OSError, SQLAlchemyError) as exc:
        db.rollback()
        raise HTTPException(503, "Inventory was not queued. The server could not save the source file. "
                                 "Check storage, database space and migration 0055, then retry.") from exc


def _read_inventory_head(path: str | None, file_format: str, sheet: str | None, header_row: int | None,
                         *, content: bytes | None = None, sample_only: bool = False) -> dict:
    """Stream the selected table, keeping only the preview rows in memory."""
    from app.ingestion.inventory_parser import is_inventory_header
    from app.ingestion.tabular import TabularError, open_table

    try:
        table = open_table(path, content=content, fmt=file_format, sheet=sheet, header_row=header_row,
                           known=is_inventory_header)
    except TabularError as exc:
        if str(exc) == "The file is empty.":
            return {"columns": [], "sample": [], "total": 0, "sheet": None, "header_row": None}
        raise
    try:
        sample = []
        total = 0
        for _number, cells in table.rows:
            if not any(c.strip() for c in cells):
                continue
            total += 1
            if len(sample) < _SAMPLE_ROWS:
                sample.append({c: cells[i] if i < len(cells) else "" for i, c in enumerate(table.columns)})
            if sample_only and total >= _SAMPLE_ROWS:
                break
        return {"columns": table.columns, "sample": sample, "total": total, "sheet": table.sheet,
                "header_row": table.header_row, "sheets": table.sheets}
    finally:
        table.close()


@router.post("/lobs/{lob_id}/inventory/upload", response_model=InventoryUploadOut)
async def upload_inventory(
    lob_id: uuid.UUID,
    background_tasks: BackgroundTasks,
    file: UploadFile | None = File(None),
    # A file already sent to POST /api/imports/uploads (and previewed from there): moved into
    # place instead of being uploaded again.
    upload_id: str | None = Form(None),
    # From the import preview (POST /api/imports/preview): the sheet, the 1-based header row
    # and {column: target} (target = an inventory field key or host_id:fqdn|ip|netbios). With
    # a mapping the import is matched at once; without one it waits for apply-mapping.
    sheet: str | None = Form(None),
    header_row: int | None = Form(None),
    mapping: str | None = Form(None),
    # Field-first mapping: {template field: column} for the seven inventory template fields
    # (ip, domain_name, node_type, node_name, oem, msp, os_version). Every other column is kept
    # on the asset as an inventory attribute. Takes precedence over `mapping`.
    fields: str | None = Form(None),
    db: Session = Depends(get_db),
) -> InventoryUploadOut:
    import json

    from app.ingestion import staging
    from app.ingestion.import_mapping import check_template_mapping, inventory_column_mapping, inventory_fields, inventory_template
    from app.ingestion.tabular import TabularError

    lob = get_scoped(db, LineOfBusiness, lob_id)
    if lob is None:
        raise HTTPException(status_code=404, detail="LOB not found")

    staged = None
    if upload_id:
        staged = staging.get(upload_id)
        if staged is None:
            raise HTTPException(status_code=404, detail="That upload is no longer here (uploads are kept for 24 hours); choose the file again.")
        filename = staged[1].get("filename") or "unknown"
    elif file is not None:
        filename = file.filename or "unknown"
    else:
        raise HTTPException(status_code=400, detail="Send the file, or the upload_id of a file sent to POST /api/imports/uploads.")

    suffix = Path(filename).suffix.lower()
    file_format = _SUPPORTED_EXTENSIONS.get(suffix)
    if file_format is None:
        hint = " Save an old Excel .xls workbook as .xlsx or CSV." if suffix == ".xls" else ""
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{suffix or 'none'}'. Upload a .csv or .xlsx inventory.{hint}",
        )

    upload_dir = Path(settings.upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)
    inv_id = uuid.uuid4()
    storage_path = upload_dir / f"inventory_{inv_id}{suffix}"
    if staged is not None:
        source = staged[0]
    else:
        # Streamed to disk (an older console sends the file with the import).
        source = storage_path
        written = 0
        with storage_path.open("wb") as out:
            while chunk := await file.read(4 * 1024 * 1024):
                written += len(chunk)
                out.write(chunk)
        if not written:
            storage_path.unlink(missing_ok=True)
            raise HTTPException(status_code=400, detail="The file is empty.")

    def _drop_unstaged() -> None:
        if staged is None:
            storage_path.unlink(missing_ok=True)

    try:
        if staged and staged[1].get("size") and source.stat().st_size != staged[1]["size"]:
            raise FileNotFoundError("Incomplete staged file")
        cached = staged[1].get("inventory_count") if staged else None
        reuse = bool(cached and cached["sheet"] == (sheet or None) and cached["header"] == header_row
                     and cached["modified"] == source.stat().st_mtime_ns)
        head = await run_in_threadpool(_read_inventory_head, str(source), file_format, sheet or None,
                                       header_row or None, sample_only=reuse)
        if reuse:
            head["total"] = cached["rows"]
    except FileNotFoundError as exc:
        raise HTTPException(404, "That upload is no longer here. Choose the file again.") from exc
    except TabularError as exc:
        _drop_unstaged()
        raise HTTPException(status_code=400, detail=f"Could not parse inventory: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        _drop_unstaged()
        raise HTTPException(status_code=400, detail=f"Could not parse inventory: {exc}")
    columns, sample = head["columns"], head["sample"]
    if suffix == ".txt" and len(columns) < 2:
        _drop_unstaged()
        raise HTTPException(400, "Unsupported file type. Choose a delimited text table.")
    if not columns:
        _drop_unstaged()
        raise HTTPException(status_code=400, detail="Inventory file has no header row")
    if not sample:
        _drop_unstaged()
        raise HTTPException(status_code=400, detail="The inventory has a header row but no data rows below it.")

    column_mapping: dict = {}
    try:
        if fields:
            try:
                by_field = json.loads(fields)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="fields must be a JSON object of {template field: column}.") from exc
            clean, problems = check_template_mapping(columns, by_field, inventory_template(db))
            if problems:
                raise HTTPException(status_code=400, detail=" ".join(problems))
            column_mapping = {"fields": clean}
        elif mapping:
            try:
                by_column = json.loads(mapping)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="mapping must be a JSON object of {column: field}.") from exc
            if not isinstance(by_column, dict):
                raise HTTPException(status_code=400, detail="mapping must be a JSON object of {column: field}.")
            column_mapping, problems = inventory_column_mapping(columns, by_column, inventory_fields(db))
            if problems:
                raise HTTPException(status_code=400, detail=" ".join(problems))
    except HTTPException:
        _drop_unstaged()  # a staged file stays, to retry with another mapping
        raise

    total = head["total"]
    where = {k: v for k, v in (("sheet", head["sheet"]), ("header_row", head["header_row"])) if v}
    inv = InventoryImport(
        id=inv_id,
        lob_id=lob_id,
        filename=filename,
        file_format=file_format,
        storage_path=str(storage_path),
        status="matching" if column_mapping else "awaiting_mapping",
        detected_columns=columns,
        column_mapping={**column_mapping, **where},
        row_count=total,
        progress={"stage": "pending", "percent": 0.0, "rows": 0, "rows_total": total} if column_mapping else None,
    )
    db.add(inv)
    # Commit the source before consuming the temporary upload. A failed save can be retried.
    try:
        await run_in_threadpool(_save_source, db, inv, source)
    except Exception:
        _drop_unstaged()
        raise
    if staged is not None:
        try:
            staging.take(upload_id, storage_path)
        except OSError:
            # The committed backup is authoritative even if this volume disappeared.
            pass
    db.refresh(inv)
    if column_mapping:
        background_tasks.add_task(run_inventory_match, inv.id, SessionLocal)

    out = InventoryUploadOut.model_validate(inv)
    out.sheets = head["sheets"]
    out.sample_rows = sample
    return out


@router.post("/inventory/{inventory_id}/file", response_model=InventoryUploadOut)
async def replace_inventory_file(
    inventory_id: uuid.UUID, file: UploadFile = File(...), db: Session = Depends(get_db)
) -> InventoryUploadOut:
    """Send the file again for an inventory whose copy is gone (a restart before the database
    copy existed, or an upload past the copy size). The row, its column mapping and its history
    are kept; the mapping is re-read against the new file's columns and applied from the screen."""
    from app.ingestion.tabular import TabularError

    inv = get_scoped(db, InventoryImport, inventory_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Inventory import not found")
    if inv.status in INVENTORY_ACTIVE_STATUSES:
        raise HTTPException(status_code=409, detail="The inventory is being applied already.")

    filename = file.filename or "unknown"
    suffix = Path(filename).suffix.lower()
    file_format = _SUPPORTED_EXTENSIONS.get(suffix)
    if file_format is None:
        hint = " Save an old Excel .xls workbook as .xlsx or CSV." if suffix == ".xls" else ""
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{suffix or 'none'}'. Upload a .csv or .xlsx inventory.{hint}",
        )

    old_path = Path(inv.storage_path)
    target = Path(settings.upload_dir) / f"inventory_{inv.id}{suffix}"
    if target.exists() or old_path != target:
        target = target.with_name(f"{target.stem}.{uuid.uuid4().hex}{suffix}")
    target.parent.mkdir(parents=True, exist_ok=True)
    # Written beside the target and swapped in, so a bad file leaves the old one (if any) alone.
    staging_path = target.with_name(f"{target.stem}.{uuid.uuid4().hex}.part{suffix}")
    written = 0
    try:
        with staging_path.open("wb") as out:
            while chunk := await file.read(4 * 1024 * 1024):
                written += len(chunk)
                out.write(chunk)
    except OSError as exc:
        staging_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=f"Could not store the file: {exc}") from exc
    if not written:
        staging_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="The file is empty.")

    try:
        previous = (inv.column_mapping or {}) if file_format == inv.file_format else {}
        head = await run_in_threadpool(_read_inventory_head, str(staging_path), file_format,
                                       previous.get("sheet"), previous.get("header_row"))
    except TabularError as exc:
        staging_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=f"Could not parse inventory: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        staging_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=f"Could not parse inventory: {exc}")
    if not head["columns"]:
        staging_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="Inventory file has no header row")
    if suffix == ".txt" and len(head["columns"]) < 2:
        staging_path.unlink(missing_ok=True)
        raise HTTPException(400, "Unsupported file type. Choose a delimited text table.")
    if not head["sample"]:
        staging_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="The inventory has a header row but no data rows below it.")

    inv.filename = filename
    inv.file_format = file_format
    inv.storage_path = str(target)
    inv.detected_columns = head["columns"]
    inv.row_count = head["total"]
    inv.matched_count = 0
    inv.unmatched_count = 0
    # The old mapping may name columns the new file does not have; it stays for the screen to
    # review, and the import waits rather than running with it.
    cm = dict(inv.column_mapping or {})
    for key in ("sheet", "header_row"):
        cm.pop(key, None)
        if head[key]:
            cm[key] = head[key]
    inv.column_mapping = cm
    inv.status = "awaiting_mapping"
    inv.error_message = None
    inv.finished_at = None
    inv.progress = None
    try:
        await run_in_threadpool(_save_source, db, inv, staging_path)
    except Exception:
        staging_path.unlink(missing_ok=True)
        raise
    try:
        staging_path.replace(target)
        if old_path != target:
            old_path.unlink(missing_ok=True)
    except OSError:
        # A different worker may already have restored the committed source.
        staging_path.unlink(missing_ok=True)
    db.refresh(inv)

    out = InventoryUploadOut.model_validate(inv)
    out.sheets = head["sheets"]
    out.sample_rows = head["sample"]
    return out


@router.get("/inventory/mapping-profiles")
def inventory_mapping_profiles(db: Session = Depends(get_db)) -> dict:
    """Saved inventory column mappings ({column: target}); same as GET /api/imports/profiles?kind=inventory."""
    from app.ingestion.import_mapping import get_profiles

    return {"profiles": get_profiles(db, "inventory")}


@router.get("/lobs/{lob_id}/inventory", response_model=list[InventoryImportOut])
def list_inventory(lob_id: uuid.UUID, db: Session = Depends(get_db)) -> list[InventoryImportOut]:
    imports = (
        db.query(InventoryImport)
        .filter(InventoryImport.lob_id == lob_id)
        .order_by(InventoryImport.uploaded_at.desc())
        .all()
    )
    return [InventoryImportOut.model_validate(i) for i in imports]


@router.get(
    "/lobs/{lob_id}/inventory/unmatched-scan-hosts",
    response_model=list[UnmatchedScanHostOut],
)
def list_unmatched_scan_hosts(
    lob_id: uuid.UUID, db: Session = Depends(get_db)
) -> list[UnmatchedScanHostOut]:
    """The reverse of the inventory record matched/unmatched view: hosts that showed up in
    this LOB's SCANS but were not claimed by any inventory row. These carry vulnerabilities
    yet have no inventory classification (node_type/owner), so they'd otherwise be invisible
    in inventory-driven workflows. Empty until at least one inventory mapping has been
    applied (before that, "unmatched" would just mean "no inventory yet")."""
    lob = get_scoped(db, LineOfBusiness, lob_id)
    if lob is None:
        raise HTTPException(status_code=404, detail="LOB not found")

    has_any_records = db.query(InventoryRecord.id).first() is not None
    if not has_any_records:
        return []

    scanned_host_ids = (
        db.query(RawFinding.host_asset_id)
        .join(ScanImport, RawFinding.scan_import_id == ScanImport.id)
        .filter(ScanImport.lob_id == lob_id)
        .distinct()
    )
    inventoried_host_ids = db.query(InventoryRecord.matched_host_asset_id).filter(
        InventoryRecord.matched_host_asset_id.isnot(None)
    )
    hosts = (
        db.query(HostAsset)
        .filter(HostAsset.id.in_(scanned_host_ids))
        .filter(~HostAsset.id.in_(inventoried_host_ids))
        .order_by(HostAsset.host_ip.nullslast())
        .all()
    )

    counts_by_host = get_severity_counts_by_host(db, [h.id for h in hosts])
    items = []
    for h in hosts:
        out = UnmatchedScanHostOut.model_validate(h)
        out.severity_counts = counts_by_host.get(h.id, [])
        items.append(out)
    return items


@router.get("/inventory/target-fields")
def target_fields(db: Session = Depends(get_db)) -> dict:
    """What an inventory column can be mapped to: the asset columns (node type, owner,
    criticality, exposure, EDR, OEM and the support organization that maintains the asset)
    and the template's custom fields. Ownership rules for assets without a support
    organization: GET/PUT /api/cases/ownership-rules."""
    from app.ingestion.inventory_matcher import ASSET_TARGET_FIELDS, OEM_FIELD_KEYS, SUPPORT_ORG_FIELD_KEYS
    from app.models.template import VulnFieldDefinition

    asset_keys = {f["key"] for f in ASSET_TARGET_FIELDS}
    custom = [
        {"key": f.field_key, "label": f.label,
         "column": "oem" if f.field_key in OEM_FIELD_KEYS else "support_org" if f.field_key in SUPPORT_ORG_FIELD_KEYS else None}
        for f in db.query(VulnFieldDefinition).filter(VulnFieldDefinition.source == "inventory")
        .order_by(VulnFieldDefinition.sort_order.asc()).all()
        if f.field_key not in asset_keys
    ]
    return {"asset_fields": ASSET_TARGET_FIELDS, "template_fields": custom}


def _preview_saved(inv: InventoryImport, sheet: str | None, header_row: int | None, *, count: bool) -> dict:
    args = _source(inv)
    try:
        head = _read_inventory_head(args.get("path"), inv.file_format, sheet, header_row,
                                    content=args.get("content"), sample_only=not count)
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"Cannot preview inventory: {exc}") from exc
    if not head["sample"]:
        raise HTTPException(status_code=422, detail="No data rows found below the selected header.")
    return head


@router.post("/inventory/{inventory_id}/apply-mapping", response_model=InventoryImportOut)
def apply_mapping(
    inventory_id: uuid.UUID,
    payload: ColumnMappingIn,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> InventoryImportOut:
    inv = get_scoped(db, InventoryImport, inventory_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Inventory import not found")
    if inv.status in INVENTORY_ACTIVE_STATUSES:
        raise HTTPException(status_code=409, detail="The inventory is being applied already.")
    _prepare_match(db, inv)

    where = {k: (inv.column_mapping or {}).get(k) for k in ("sheet", "header_row")}
    if payload.sheet and payload.sheet != where["sheet"]:
        where["header_row"] = None
    if (payload.sheet and payload.sheet != where["sheet"]) or (
            payload.header_row and payload.header_row != where["header_row"]):
        head = _preview_saved(inv, payload.sheet or where["sheet"],
                              payload.header_row or where["header_row"], count=True)
        inv.detected_columns = head["columns"]
        inv.row_count = head["total"]
        where = {k: head[k] for k in ("sheet", "header_row")}
    where = {k: v for k, v in where.items() if v and not getattr(payload, k)}
    if payload.fields is not None:
        # Field-first: {template field: column}; only those columns are imported.
        from app.ingestion.import_mapping import check_template_mapping, inventory_template

        clean, problems = check_template_mapping(inv.detected_columns, payload.fields, inventory_template(db))
        if problems:
            raise HTTPException(status_code=400, detail=" ".join(problems))
        located = {k: getattr(payload, k) for k in ("sheet", "header_row") if getattr(payload, k)}
        inv.column_mapping = {"fields": clean, **located, **where}
    else:
        if payload.host_id_column not in inv.detected_columns:
            raise HTTPException(
                status_code=400, detail="host_id_column is not one of the detected columns"
            )
        inv.column_mapping = {**payload.model_dump(exclude={"fields"}), **where}
    inv.status = "matching"
    inv.progress = {"stage": "pending", "percent": 0.0, "rows": 0, "rows_total": inv.row_count or None}
    inv.finished_at = None
    inv.error_message = None
    db.commit()
    db.refresh(inv)

    background_tasks.add_task(run_inventory_match, inv.id, SessionLocal)
    return InventoryImportOut.model_validate(inv)


@router.post("/inventory/{inventory_id}/resume", response_model=InventoryImportOut)
def resume_inventory(
    inventory_id: uuid.UUID, background_tasks: BackgroundTasks, db: Session = Depends(get_db)
) -> InventoryImportOut:
    """Run a failed inventory (a restart cut it off, or it failed) again with its mapping."""
    inv = get_scoped(db, InventoryImport, inventory_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Inventory import not found")
    if inv.status in INVENTORY_ACTIVE_STATUSES:
        raise HTTPException(status_code=409, detail="The inventory is being applied already.")
    cm = inv.column_mapping or {}
    if not (isinstance(cm.get("fields"), dict) or cm.get("host_id_column")):
        raise HTTPException(status_code=409, detail="Map the inventory's columns first (apply-mapping).")
    _prepare_match(db, inv)
    inv.status = "matching"
    inv.error_message = None
    inv.finished_at = None
    inv.progress = {"stage": "pending", "percent": 0.0, "rows": 0, "rows_total": inv.row_count or None}
    db.commit()
    db.refresh(inv)
    background_tasks.add_task(run_inventory_match, inv.id, SessionLocal)
    return InventoryImportOut.model_validate(inv)


@router.get("/inventory/{inventory_id}", response_model=InventoryUploadOut)
def get_inventory(inventory_id: uuid.UUID, sample: bool = True, sheet: str | None = None,
                  db: Session = Depends(get_db)) -> InventoryUploadOut:
    """The import plus a sample of its rows (`sample=false`: the import alone - what a progress
    poll needs; the sample re-reads the stored file).

    The sample is re-read from the stored file rather than persisted, so the mapping form
    can be reopened for an import uploaded at any time — mapping used to be reachable only
    from the response to the upload itself, which stranded any import whose mapping step
    was abandoned or needs redoing.
    """
    inv = get_scoped(db, InventoryImport, inventory_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Inventory import not found")

    out = InventoryUploadOut.model_validate(inv)
    if not sample:
        return out
    if not _source(inv):
        out.file_missing = True
        return out
    cm = inv.column_mapping or {}
    changed = bool(sheet and sheet != cm.get("sheet"))
    head = _preview_saved(inv, sheet or cm.get("sheet"), None if changed else cm.get("header_row"),
                          count=bool(sheet))
    out.sheets = head["sheets"]
    out.sample_rows = head["sample"]
    out.detected_columns = head["columns"]
    out.column_mapping = {**cm, "sheet": head["sheet"], "header_row": head["header_row"]}
    if sheet:
        out.row_count = head["total"]
    return out


@router.delete("/inventory/{inventory_id}", status_code=204)
def delete_inventory(inventory_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    """Deletes an inventory import, undoes the classification it wrote, and removes the
    assets that only it created.

    * A node type / owner / inventory field is cleared on each host it matched - but only if
      the host still holds this inventory's value (so a later edit is kept), and another
      inventory of the host supplies its value instead when there is one.
    * Assets only this inventory backed (never scanned, in no other inventory) are deleted.
    * The LOB is regrouped and rescored, since node types feed deduplication and criticality.
    """
    from app.grouping.pipeline import regroup_lob
    from app.ingestion.host_cleanup import prune_orphan_hosts, revert_inventory_fields

    inv = get_scoped(db, InventoryImport, inventory_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Inventory import not found")

    lob_id = inv.lob_id
    lob = get_scoped(db, LineOfBusiness, lob_id)
    records = db.query(InventoryRecord).filter(InventoryRecord.inventory_import_id == inv.id).all()
    keep = {r[0] for r in db.query(InventoryImport.id).filter(InventoryImport.id != inv.id).all()}
    revert_inventory_fields(db, records, keep)

    storage_path = inv.storage_path
    db.query(InventoryRecord).filter(InventoryRecord.inventory_import_id == inv.id).delete(synchronize_session=False)
    db.delete(inv)
    db.commit()
    Path(storage_path).unlink(missing_ok=True)

    prune_orphan_hosts(db, lob.name if lob is not None else None)
    touched = regroup_lob(db, lob_id)
    if touched:
        try:
            from app.prioritization.pipeline import prioritize_dedup_keys

            prioritize_dedup_keys(db, touched)
        except Exception:  # noqa: BLE001 - the delete itself has succeeded
            db.rollback()


@router.get("/inventory/{inventory_id}/records", response_model=list[InventoryRecordOut])
def list_records(
    inventory_id: uuid.UUID,
    matched: bool | None = None,
    limit: int = Query(default=200, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[InventoryRecordOut]:
    query = db.query(InventoryRecord).filter(
        InventoryRecord.inventory_import_id == inventory_id
    )
    # Every row now has an asset (rows no scan has reported get one, never scanned), so
    # "matched" means the asset has actually been scanned.
    scanned = db.query(HostAsset.id).filter(
        (HostAsset.scan_count > 0) | HostAsset.last_scanned_at.isnot(None)
    )
    if matched is True:
        query = query.filter(InventoryRecord.matched_host_asset_id.in_(scanned))
    elif matched is False:
        query = query.filter(
            InventoryRecord.matched_host_asset_id.is_(None)
            | ~InventoryRecord.matched_host_asset_id.in_(scanned)
        )
    records = query.limit(min(limit, 1000)).offset(offset).all()

    host_ids = [r.matched_host_asset_id for r in records if r.matched_host_asset_id is not None]
    counts_by_host = get_severity_counts_by_host(db, host_ids)

    items = []
    for r in records:
        out = InventoryRecordOut.model_validate(r)
        if r.matched_host_asset_id is not None:
            out.severity_counts = counts_by_host.get(r.matched_host_asset_id, [])
        items.append(out)
    return items
