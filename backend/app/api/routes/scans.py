import os
import uuid
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.config import settings
from app.db.session import SessionLocal
from app.grouping.pipeline import regroup_lob
from app.models.host_asset import HostAsset
from app.ingestion.pipeline import run_ingestion
from app.models.finding import NormalizedFinding, RawFinding
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroupInstance
from app.prioritization.pipeline import prioritize_dedup_keys
from app.schemas.scans import ScanImportOut

router = APIRouter(prefix="/api/scans", tags=["scans"])

def _new_cve_intel() -> None:
    from app.ingestion.importers.intake import after_ingestion

    after_ingestion(SessionLocal)


# Upload size limit (settings.max_upload_mb / MAX_UPLOAD_MB); a 10-lakh-finding .nessus export
# is about 1.2 GB. A request that declares a larger body is refused before it is read
# (app/main.py), one that does not is cut off when it passes the limit while streaming.
MAX_UPLOAD_BYTES = settings.max_upload_mb * 1024 * 1024
_UPLOAD_CHUNK = 1024 * 1024

_SUPPORTED_EXTENSIONS = {".nessus": "nessus_xml", ".csv": "tenable_csv", ".xlsx": "tenable_xlsx"}


def _import_options(mapping: str | None, sheet: str | None, header_row: int | None) -> dict:
    """The preview's choices for a CSV / Excel scan: {column: field} mapping, sheet, header row."""
    import json

    options: dict = {}
    if mapping:
        try:
            value = json.loads(mapping)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="mapping must be a JSON object of {column: field}.") from exc
        if not isinstance(value, dict):
            raise HTTPException(status_code=400, detail="mapping must be a JSON object of {column: field}.")
        options["mapping"] = {str(k): str(v or "") for k, v in value.items()}
    if sheet:
        options["sheet"] = sheet
    if header_row:
        if header_row < 1:
            raise HTTPException(status_code=400, detail="header_row is the 1-based row number of the column names.")
        options["header_row"] = header_row
    return options


def _check_table(path: Path, file_format: str, options: dict) -> dict:
    """Reads the header of an uploaded CSV / Excel scan and checks the column mapping (given,
    or guessed from the headers) before the job starts, so a file that cannot be imported is
    refused with the reason at once: the sheet, the header row, the column that is missing."""
    from app.ingestion.nessus_csv_parser import check_mapping, is_known_header
    from app.ingestion.tabular import TabularError, open_table

    fmt = "xlsx" if file_format == "tenable_xlsx" else "csv"
    try:
        table = open_table(str(path), fmt=fmt, sheet=options.get("sheet"), header_row=options.get("header_row"),
                           known=is_known_header)
    except TabularError as exc:
        raise HTTPException(status_code=400, detail=f"Could not read the file: {exc}") from exc
    table.close()
    _field_for, problems = check_mapping(table.columns, options.get("mapping"))
    if problems:
        raise HTTPException(status_code=400, detail=" ".join(problems))
    return {**options, "sheet": table.sheet, "header_row": table.header_row}


@router.post("/upload", response_model=ScanImportOut)
async def upload_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile | None = File(None),
    lob_id: uuid.UUID = Form(...),
    # A file already sent to POST /api/imports/uploads (and previewed from there): moved into
    # place instead of being uploaded again.
    upload_id: str | None = Form(None),
    # CSV / Excel only (from POST /api/imports/preview): {column: field or ""} as JSON, the
    # sheet and the 1-based header row. Without them the headers are matched by name.
    mapping: str | None = Form(None),
    sheet: str | None = Form(None),
    header_row: int | None = Form(None),
    db: Session = Depends(get_db),
) -> ScanImportOut:
    staged = None
    if upload_id:
        from app.ingestion import staging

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
            detail=f"Unsupported file type '{suffix or 'none'}'. Supported: .nessus, .csv and .xlsx.{hint}",
        )
    options = _import_options(mapping, sheet, header_row)

    if db.get(LineOfBusiness, lob_id) is None:
        raise HTTPException(status_code=404, detail="LOB not found")

    upload_dir = Path(settings.upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)

    scan_id = uuid.uuid4()
    storage_path = upload_dir / f"{scan_id}{suffix}"
    # Streamed to disk in 1 MB chunks: a 10-lakh-finding .nessus is over a gigabyte, and
    # reading it whole held all of it in the API process.
    written = 0
    if staged is not None:
        from app.ingestion import staging

        written = int(staged[1].get("size") or 0)
        if file_format in ("tenable_csv", "tenable_xlsx"):
            from starlette.concurrency import run_in_threadpool

            # Checked where it is staged: a mapping problem leaves the upload there to retry with.
            options = await run_in_threadpool(_check_table, staged[0], file_format, options)
        if staging.take(upload_id, storage_path) is None:
            raise HTTPException(status_code=404, detail="That upload is no longer here; choose the file again.")
    else:
        try:
            with storage_path.open("wb") as out:
                while chunk := await file.read(_UPLOAD_CHUNK):
                    written += len(chunk)
                    if written > MAX_UPLOAD_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail=f"File is larger than the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB upload limit.",
                        )
                    out.write(chunk)
        except BaseException:
            storage_path.unlink(missing_ok=True)
            raise

    if file_format in ("tenable_csv", "tenable_xlsx") and staged is None:
        from starlette.concurrency import run_in_threadpool

        try:
            # Off the event loop (reading an Excel header can take seconds), so the progress
            # polls of other imports are not held up.
            options = await run_in_threadpool(_check_table, storage_path, file_format, options)
        except BaseException:
            storage_path.unlink(missing_ok=True)
            raise

    scan_import = ScanImport(
        id=scan_id,
        lob_id=lob_id,
        filename=filename,
        file_format=file_format,
        storage_path=str(storage_path),
        status="pending",
        progress={"stage": "uploaded", "percent": 0.0, "bytes_total": written,
                  **({"import_options": options} if options else {})},
    )
    db.add(scan_import)
    db.commit()
    db.refresh(scan_import)

    background_tasks.add_task(run_ingestion, scan_id, str(storage_path), SessionLocal)
    # Hook (threat-intel integration): CVEs this scan brought get NVD / EPSS / KEV intel at once.
    background_tasks.add_task(_new_cve_intel)

    return ScanImportOut.model_validate(scan_import)


@router.post("/{scan_id}/cancel", response_model=ScanImportOut)
def cancel_scan(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> ScanImportOut:
    """Ask a running import to stop at its next batch (within a few seconds). What it has
    committed stays; it can be resumed (POST /resume) or deleted. A job still waiting for its
    LOB is cancelled as soon as it would start."""
    from app.ingestion.jobs import ACTIVE_STATUSES

    scan_import = db.get(ScanImport, scan_id)
    if scan_import is None:
        raise HTTPException(status_code=404, detail="Scan import not found")
    if scan_import.status not in ACTIVE_STATUSES and not (
        scan_import.status == "complete" and (scan_import.progress or {}).get("stage") == "scoring"
    ):
        raise HTTPException(status_code=409, detail=f"Nothing to cancel: the import is {scan_import.status}.")
    scan_import.cancel_requested = True
    db.commit()
    db.refresh(scan_import)
    return ScanImportOut.model_validate(scan_import)


@router.post("/{scan_id}/resume", response_model=ScanImportOut)
def resume_scan(
    scan_id: uuid.UUID, background_tasks: BackgroundTasks, db: Session = Depends(get_db)
) -> ScanImportOut:
    """Continue a cancelled, failed or interrupted import from its last committed batch."""
    from app.ingestion.jobs import RESUMABLE_STATUSES

    scan_import = db.get(ScanImport, scan_id)
    if scan_import is None:
        raise HTTPException(status_code=404, detail="Scan import not found")
    if scan_import.status not in RESUMABLE_STATUSES:
        raise HTTPException(status_code=409, detail=f"Only a cancelled, failed or interrupted import can be resumed (this one is {scan_import.status}).")
    if not Path(scan_import.storage_path).exists():
        raise HTTPException(status_code=410, detail="The uploaded file is no longer on disk; upload it again.")
    scan_import.status = "pending"
    scan_import.cancel_requested = False
    db.commit()
    db.refresh(scan_import)
    background_tasks.add_task(run_ingestion, scan_id, scan_import.storage_path, SessionLocal, True)
    return ScanImportOut.model_validate(scan_import)


@router.get("", response_model=list[ScanImportOut])
def list_scans(
    lob_id: uuid.UUID | None = None, db: Session = Depends(get_db)
) -> list[ScanImportOut]:
    query = db.query(ScanImport)
    if lob_id is not None:
        query = query.filter(ScanImport.lob_id == lob_id)
    scans = query.order_by(ScanImport.uploaded_at.desc()).all()
    return [ScanImportOut.model_validate(s) for s in scans]


@router.get("/{scan_id}", response_model=ScanImportOut)
def get_scan(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> ScanImportOut:
    scan_import = db.get(ScanImport, scan_id)
    if scan_import is None:
        raise HTTPException(status_code=404, detail="Scan import not found")
    return ScanImportOut.model_validate(scan_import)


def delete_scan_data(db: Session, scan_import: ScanImport) -> None:
    """Deletes a scan_import and everything derived from it (raw/normalized findings and
    their group instances) plus its stored file.

    Does NOT rebuild groups - callers decide how to regroup afterward. A single-scan delete
    calls regroup_lob to cleanly rebuild the LOB's groups from what's left; a whole-LOB delete
    (app/api/routes/lobs.py) just deletes the LOB's groups directly instead, since nothing
    will be re-derived. host_asset rows are left alone either way - they may be shared with
    other scans/inventory imports in the same LOB.
    """
    scan_id = scan_import.id
    raw_finding_ids = [
        row[0] for row in db.query(RawFinding.id).filter(RawFinding.scan_import_id == scan_id).all()
    ]
    normalized_finding_ids = [
        row[0]
        for row in db.query(NormalizedFinding.id)
        .filter(NormalizedFinding.raw_finding_id.in_(raw_finding_ids))
        .all()
    ]
    db.query(VulnerabilityGroupInstance).filter(
        VulnerabilityGroupInstance.normalized_finding_id.in_(normalized_finding_ids)
    ).delete(synchronize_session=False)
    db.query(NormalizedFinding).filter(
        NormalizedFinding.raw_finding_id.in_(raw_finding_ids)
    ).delete(synchronize_session=False)
    db.query(RawFinding).filter(RawFinding.scan_import_id == scan_id).delete(
        synchronize_session=False
    )
    from app.models.host_scan import HostScan

    db.query(HostScan).filter(HostScan.scan_import_id == scan_id).delete(synchronize_session=False)

    storage_path = scan_import.storage_path
    db.delete(scan_import)
    db.commit()

    Path(storage_path).unlink(missing_ok=True)


def _cleanup_hosts(db: Session, lob_id) -> None:
    """After a scan is gone: assets nothing else backs are removed, the rest get their scan
    count / last-scanned date recomputed (an inventory asset becomes 'never scanned' again)."""
    from app.ingestion.host_cleanup import prune_orphan_hosts, refresh_scan_stats
    from app.models.line_of_business import LineOfBusiness

    lob = db.get(LineOfBusiness, lob_id) if lob_id else None
    lob_name = lob.name if lob is not None else None
    prune_orphan_hosts(db, lob_name)
    host_ids = [r[0] for r in db.query(HostAsset.id).filter(
        (HostAsset.lob == lob_name) if lob_name else HostAsset.lob.is_(None)).all()]
    refresh_scan_stats(db, host_ids)


@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    """Deletes a scan and everything derived from it, then rebuilds its LOB's groups."""
    scan_import = db.get(ScanImport, scan_id)
    if scan_import is None:
        raise HTTPException(status_code=404, detail="Scan import not found")

    lob_id = scan_import.lob_id
    delete_scan_data(db, scan_import)

    # regroup_lob handles lob_id=None (the pre-LOB "Unassigned" bucket) too, so this always
    # cleans up groups the deleted scan contributed to, not just LOB-scoped ones.
    touched = regroup_lob(db, lob_id)
    _cleanup_hosts(db, lob_id)
    if touched:
        prioritize_dedup_keys(db, touched)
