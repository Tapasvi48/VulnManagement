"""Hands an importer's hosts to the ingestion pipeline through its public entry point,
app.ingestion.pipeline.run_ingestion - nothing inside the pipeline is changed or bypassed - and
then starts the threat-intel lookup for CVEs the import brought in that have no intel yet
(app.prioritization.intel_refresh.start_new_cve_enrichment)."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from pathlib import Path

from sqlalchemy.orm import Session

from app.config import settings
from app.ingestion.importers.common import Host, write_csv, write_nessus
from app.models.scan_import import ScanImport

logger = logging.getLogger(__name__)


def upload_dir(source: str) -> Path:
    path = Path(settings.upload_dir) / source
    path.mkdir(parents=True, exist_ok=True)
    return path


def after_ingestion(session_factory) -> None:
    """New CVEs get NVD / EPSS / KEV intel at once, in the background (offline: nothing).
    With DISABLE_BACKGROUND_JOBS (API-only workers, tests) no thread is started here; the
    scheduler's integrations step (enrich_new_cves_if_any) picks the CVEs up instead."""
    import os

    if os.environ.get("DISABLE_BACKGROUND_JOBS", "").lower() in ("1", "true", "yes"):
        return
    try:
        from app.prioritization.intel_refresh import start_new_cve_enrichment

        start_new_cve_enrichment(session_factory)
    except Exception:  # noqa: BLE001 - intel is a bonus, the import already worked
        logger.exception("Could not start the new-CVE intel lookup")


def write_scan(
    db: Session,
    hosts: list[Host],
    *,
    source: str,
    lob_id: uuid.UUID,
    filename: str,
    complete: bool,
    policy_name: str | None = None,
    external_ref: str | None = None,
    scan_timestamp: datetime | None = None,
) -> ScanImport:
    """Writes the canonical file and a pending ScanImport (committed); returns the import."""
    scan_id = uuid.uuid4()
    if complete:
        path = upload_dir(source) / f"{scan_id}.nessus"
        write_nessus(path, hosts, report_name=filename, policy_name=policy_name or f"{source}:import")
        file_format = "nessus_xml"
    else:
        path = upload_dir(source) / f"{scan_id}.csv"
        write_csv(path, hosts)
        file_format = "tenable_csv"
    scan = ScanImport(
        id=scan_id, lob_id=lob_id, filename=filename[:512], file_format=file_format,
        storage_path=str(path), status="pending", source=source[:16],
        external_ref=external_ref[:128] if external_ref else None, scan_timestamp=scan_timestamp,
        policy_name=(policy_name or None) if complete else None,
    )
    db.add(scan)
    db.commit()
    return scan


def run_and_enrich(scan_id: uuid.UUID, path: str, session_factory, enrich: bool = True) -> None:
    """run_ingestion, then the new-CVE intel lookup (a background task for uploads)."""
    from app.ingestion.pipeline import run_ingestion

    run_ingestion(scan_id, path, session_factory)
    if enrich:
        after_ingestion(session_factory)


def ingest(db: Session, hosts: list[Host], *, session_factory=None, enrich: bool = True, background=None,
           **kwargs) -> ScanImport:
    """write_scan + run_ingestion + the new-CVE intel lookup. Synchronous, unless `background`
    (FastAPI BackgroundTasks) is given: then the import is returned pending and ingested after
    the response."""
    from app.db.session import SessionLocal
    from app.ingestion.pipeline import run_ingestion

    session_factory = session_factory or SessionLocal
    scan = write_scan(db, hosts, **kwargs)
    if background is not None:
        background.add_task(run_and_enrich, scan.id, scan.storage_path, session_factory, enrich)
        return scan
    run_ingestion(scan.id, scan.storage_path, session_factory)
    db.refresh(scan)
    if enrich and scan.status == "complete":
        after_ingestion(session_factory)
    return scan


def ingest_bytes(db: Session, content: bytes, *, source: str, lob_id: uuid.UUID, filename: str,
                 file_format: str, suffix: str, external_ref: str | None = None,
                 scan_timestamp: datetime | None = None, session_factory=None, enrich: bool = True) -> ScanImport:
    """A scanner's own file (a .nessus export) as it came, through run_ingestion."""
    from app.db.session import SessionLocal
    from app.ingestion.pipeline import run_ingestion

    session_factory = session_factory or SessionLocal
    scan_id = uuid.uuid4()
    path = upload_dir(source) / f"{scan_id}{suffix}"
    path.write_bytes(content)
    scan = ScanImport(id=scan_id, lob_id=lob_id, filename=filename[:512], file_format=file_format,
                      storage_path=str(path), status="pending", source=source[:16],
                      external_ref=external_ref[:128] if external_ref else None, scan_timestamp=scan_timestamp)
    db.add(scan)
    db.commit()
    run_ingestion(scan.id, str(path), session_factory)
    db.refresh(scan)
    if enrich and scan.status == "complete":
        after_ingestion(session_factory)
    return scan


def summary(scan: ScanImport, **extra) -> dict:
    return {"scan_import_id": str(scan.id), "name": scan.filename, "status": scan.status,
            "findings": scan.finding_count, "hosts": scan.host_count, "error": scan.error_message, **extra}


# --- scheduled pulls: state, running flag, failure notice ---------------------------------------


def state_key(source: str) -> str:
    return f"importer_{source}_state"


def get_state(db: Session, source: str) -> dict:
    from app.models.app_setting import AppSetting

    row = db.get(AppSetting, state_key(source))
    return dict(row.value) if row is not None and isinstance(row.value, dict) else {}


def _set_state(db: Session, source: str, state: dict) -> None:
    from app.settings_store import set_setting

    set_setting(db, state_key(source), state)
    db.commit()


def is_due(db: Session, source: str, cfg: dict) -> bool:
    from datetime import timezone

    if not cfg.get("enabled"):
        return False
    state = get_state(db, source)
    if state.get("status") == "running":
        started = state.get("started_at")
        # A run that died with its process leaves "running" behind; 6 h later it is stale.
        if started and (datetime.now(timezone.utc) - datetime.fromisoformat(started)).total_seconds() < 6 * 3600:
            return False
    last = state.get("finished_at")
    if last:
        elapsed = datetime.now(timezone.utc) - datetime.fromisoformat(last)
        if elapsed.total_seconds() < float(cfg.get("interval_hours") or 6) * 3600:
            return False
    return True


def run_sync(db: Session, source: str, product: str, body) -> dict:
    """Runs `body(started, previous_state)` -> dict(imported, skipped, failed, watermark, ...)
    with the shared bookkeeping. Never raises. The watermark only moves on a run that
    completed; a failed run keeps the previous one, so nothing is skipped."""
    from datetime import timezone

    from app.ingestion.importers.common import safe_error

    started = datetime.now(timezone.utc)
    previous = get_state(db, source)
    _set_state(db, source, {**previous, "status": "running", "started_at": started.isoformat()})
    try:
        result = body(started, previous)
        state = {"status": "complete", **result}
    except Exception as exc:  # noqa: BLE001 - every failure is a result for the UI
        db.rollback()
        logger.warning("%s sync failed: %s", product, safe_error(exc, product))
        state = {"status": "failed", "error": safe_error(exc, product), "watermark": previous.get("watermark"),
                 "imported": [], "skipped": [], "failed": []}
    state.update(started_at=started.isoformat(), finished_at=datetime.now(timezone.utc).isoformat())
    for key in ("imported", "skipped", "failed"):
        state[key] = list(state.get(key) or [])[:100]
    _set_state(db, source, state)
    if state["status"] == "failed" or state["failed"]:
        try:
            from app.notifications import teams

            teams.notify_sync_failure(
                db, product, state.get("error") or f"{len(state['failed'])} import(s) failed")
        except Exception:  # noqa: BLE001
            logger.exception("Could not send the %s sync failure notice", product)
    return state
