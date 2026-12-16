"""CrowdStrike Falcon integration: credentials, connection test, sync into the local
crowdstrike_cve table, CSV import, and a read view of what is held.

Same SECURITY CONTRACT as routes/exploit_settings.py: the client ID and secret are write-only
here. Nothing returned or logged by this module contains either, and failure text comes from
crowdstrike_client._safe_error, which is built from status codes rather than requests.
"""

import logging
import threading

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.cache import memo
from app.api.routes.exploit_settings import _key_status
from app.db.session import SessionLocal
from app.models.threat_intel import CrowdStrikeCve
from app.ingestion import crowdstrike_spotlight as spotlight
from app.prioritization import crowdstrike_client as cs
from app.schemas.crowdstrike import (
    CrowdStrikeCloudOut,
    CrowdStrikeCveListOut,
    CrowdStrikeCveOut,
    CrowdStrikeIngestOut,
    CrowdStrikeIngestSettings,
    CrowdStrikeIngestSettingsUpdate,
    CrowdStrikeSettingsOut,
    CrowdStrikeSettingsUpdate,
    CrowdStrikeStatusOut,
    CrowdStrikeSyncIn,
)
from app.schemas.exploit_settings import ExploitTestOut
from app.settings_store import (
    DEFAULT_TELECOM_ACTORS,
    clear_secret,
    get_crowdstrike_settings,
    get_crowdstrike_sync_state,
    get_secret,
    set_crowdstrike_settings,
    set_secret,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/crowdstrike", tags=["crowdstrike"])

_MAX_IMPORT_BYTES = 200 * 1024 * 1024


def _settings_out(db: Session) -> CrowdStrikeSettingsOut:
    cfg = get_crowdstrike_settings(db)
    return CrowdStrikeSettingsOut(
        api_base=cfg["api_base"],
        cloud=cs.cloud_for(cfg["api_base"]),
        clouds=[CrowdStrikeCloudOut(id=c, label=cs.CLOUD_LABELS[c], api_base=url)
                for c, url in cs.CLOUD_BASE_URLS.items()],
        client_id=_key_status(db, "crowdstrike_client_id"),
        client_secret=_key_status(db, "crowdstrike_client_secret"),
        use_intel_api=cfg["use_intel_api"],
        telecom_actors=cfg["telecom_actors"],
        default_telecom_actors=list(DEFAULT_TELECOM_ACTORS),
    )


def _configured(db: Session) -> bool:
    return bool(
        get_secret(db, "crowdstrike_client_id") and get_secret(db, "crowdstrike_client_secret")
    )


@router.get("/settings", response_model=CrowdStrikeSettingsOut)
def get_settings(db: Session = Depends(get_db)) -> CrowdStrikeSettingsOut:
    return _settings_out(db)


@router.put("/settings", response_model=CrowdStrikeSettingsOut)
def update_settings(
    payload: CrowdStrikeSettingsUpdate, db: Session = Depends(get_db)
) -> CrowdStrikeSettingsOut:
    values = payload.model_dump(exclude_unset=True)
    if payload.cloud:
        if payload.cloud not in cs.CLOUD_BASE_URLS:
            raise HTTPException(status_code=400, detail=f"Unknown Falcon cloud: {payload.cloud}")
        values["api_base"] = cs.CLOUD_BASE_URLS[payload.cloud]
    elif payload.api_base is not None and payload.api_base.strip():
        try:
            values["api_base"] = cs.validate_api_base(payload.api_base)
        except cs.CrowdStrikeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if payload.clear_credentials:
        clear_secret(db, "crowdstrike_client_id")
        clear_secret(db, "crowdstrike_client_secret")
    if payload.client_id and payload.client_id.strip():
        set_secret(db, "crowdstrike_client_id", payload.client_id)
    if payload.client_secret and payload.client_secret.strip():
        set_secret(db, "crowdstrike_client_secret", payload.client_secret)
    actors_before = get_crowdstrike_settings(db)["telecom_actors"]
    set_crowdstrike_settings(db, values)
    actors_after = get_crowdstrike_settings(db)["telecom_actors"]
    if actors_before != actors_after:
        # The watch list feeds the threat score: rescore the CVEs attributed to an actor that
        # was added or removed (and nothing else).
        cves = cs.cves_with_actors(db, cs.watchlist_difference(actors_before, actors_after))
        if cves:
            from app.prioritization.pipeline import dedup_keys_for_cves, rescore_keys_soon

            rescore_keys_soon(db, dedup_keys_for_cves(db, cves), label="Rescoring after a watch list change")
    return _settings_out(db)


@router.post("/test", response_model=ExploitTestOut)
def test_crowdstrike(db: Session = Depends(get_db)) -> ExploitTestOut:
    """Authenticates and probes both scopes the integration uses: Spotlight (Vulnerabilities:
    Read) decides ok; Hosts (Hosts: Read, needed for ingestion and coverage) is reported."""
    ok, detail = cs.check_connection(db)
    if ok:
        hosts_ok, hosts_detail = spotlight.check_hosts_scope(db)
        detail = f"{detail} {hosts_detail}" + ("" if hosts_ok else
                                                " Add the Hosts: Read scope for host ingestion and sensor coverage.")
    return ExploitTestOut(ok=ok, detail=detail)


# --- Spotlight findings ingestion and sensor coverage -------------------------------------


def _ingest_out(db: Session) -> CrowdStrikeIngestOut:
    return CrowdStrikeIngestOut(settings=CrowdStrikeIngestSettings(**spotlight.get_settings(db)),
                                state=spotlight.get_state(db))


@router.get("/ingest", response_model=CrowdStrikeIngestOut)
def get_ingest(db: Session = Depends(get_db)) -> CrowdStrikeIngestOut:
    return _ingest_out(db)


@router.put("/ingest", response_model=CrowdStrikeIngestOut)
def put_ingest(payload: CrowdStrikeIngestSettingsUpdate, db: Session = Depends(get_db)) -> CrowdStrikeIngestOut:
    import uuid as _uuid

    from app.models.line_of_business import LineOfBusiness

    values = payload.model_dump(exclude_unset=True)
    lob_ids = [values.get("default_lob_id") or ""] + [str(r.get("lob_id") or "") for r in values.get("rules") or []]
    for lob_id in [i for i in lob_ids if i]:
        try:
            found = db.get(LineOfBusiness, _uuid.UUID(lob_id))
        except ValueError:
            found = None
        if found is None:
            raise HTTPException(status_code=400, detail=f"Unknown LOB id: {lob_id}")
    try:
        spotlight.set_settings(db, values)
    except cs.CrowdStrikeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _ingest_out(db)


def _run_ingest() -> None:
    db = SessionLocal()
    try:
        spotlight.ingest(db)
    except Exception:  # noqa: BLE001 - ingest records its own failures; last resort
        logger.exception("CrowdStrike ingestion thread crashed")
    finally:
        db.close()


@router.post("/ingest/run", response_model=CrowdStrikeIngestOut, status_code=202)
def run_ingest(db: Session = Depends(get_db)) -> CrowdStrikeIngestOut:
    """Starts a Spotlight -> findings ingestion on a background thread; poll GET /ingest."""
    if not _configured(db):
        raise HTTPException(status_code=400, detail="Save a CrowdStrike API client ID and secret first.")
    cfg = spotlight.get_settings(db)
    if not cfg["default_lob_id"] and not cfg["rules"]:
        raise HTTPException(status_code=400, detail="Choose the LOB CrowdStrike hosts are imported into first.")
    state = spotlight.get_state(db)
    if state and state.get("status") == "running":
        raise HTTPException(status_code=409, detail="A CrowdStrike ingestion is already running.")
    from app.settings_store import set_setting

    set_setting(db, spotlight.INGEST_STATE_KEY, {"status": "running", "started_at": None})
    threading.Thread(target=_run_ingest, name="crowdstrike-ingest", daemon=True).start()
    return _ingest_out(db)


@router.get("/coverage")
def get_coverage(db: Session = Depends(get_db)) -> dict:
    """Sensor (EDR) coverage of the asset inventory, as of the last refresh or ingestion."""
    return spotlight.get_coverage(db) or {"status": "never"}


@router.post("/coverage/refresh")
def refresh_coverage(db: Session = Depends(get_db)) -> dict:
    """Pulls the sensor host list now (Hosts: Read) and recomputes coverage."""
    if not _configured(db):
        raise HTTPException(status_code=400, detail="Save a CrowdStrike API client ID and secret first.")
    return spotlight.refresh_coverage(db)


@memo(namespaces=("intel", "data", "settings"), ttl=600)
def _cve_stats(db: Session) -> dict:
    """The CVE counts of the status card. They move only when CrowdStrike rows, the scans or
    the watch list change, so they are cached on those data versions: the card is polled every
    few seconds during a sync and used to recount everything (~0.25-0.5 s at 34k groups)."""
    from sqlalchemy import String, any_, bindparam
    from sqlalchemy.dialects.postgresql import ARRAY

    by_exprt = {rating: 0 for rating in cs.EXPRT_RATINGS}
    by_exprt["UNRATED"] = 0
    for rating, n in (
        db.query(CrowdStrikeCve.exprt_rating, func.count())
        .group_by(CrowdStrikeCve.exprt_rating)
        .all()
    ):
        by_exprt[rating if rating in by_exprt else "UNRATED"] += n

    def count(*criteria) -> int:
        return db.query(func.count()).select_from(CrowdStrikeCve).filter(*criteria).scalar() or 0

    watchlist = get_crowdstrike_settings(db)["telecom_actors"]
    actor_rows = (
        db.query(CrowdStrikeCve.actors)
        .filter(func.jsonb_array_length(CrowdStrikeCve.actors) > 0)
        .all()
    )
    telecom_actor_cves = sum(
        1 for (actors,) in actor_rows if cs.telecom_actors_in(actors or [], watchlist)
    )

    wanted = cs.scan_cves(db)
    covered = 0
    if wanted:
        covered = count(CrowdStrikeCve.cve_id == any_(bindparam("wanted", list(wanted), type_=ARRAY(String))))
    newest = db.query(func.max(CrowdStrikeCve.synced_at)).scalar()
    return {
        "total_cves": sum(by_exprt.values()),
        "by_exprt": by_exprt,
        "actively_used": count(CrowdStrikeCve.exploit_status >= cs.EXPLOIT_ACTIVELY_USED),
        "cisa_kev": count(CrowdStrikeCve.is_cisa_kev.is_(True)),
        "with_actors": len(actor_rows),
        "telecom_actor_cves": telecom_actor_cves,
        "last_synced_at": newest.isoformat() if newest else None,
        "scan_cves": len(wanted),
        "scan_cves_covered": covered,
    }


def _status_out(db: Session) -> CrowdStrikeStatusOut:
    return CrowdStrikeStatusOut(
        configured=_configured(db),
        sync=get_crowdstrike_sync_state(db),
        **_cve_stats(db),
        hosts=spotlight.get_coverage(db),
        ingest=spotlight.get_state(db),
        ingest_settings=spotlight.get_settings(db),
    )


@router.get("/status", response_model=CrowdStrikeStatusOut)
def get_status(db: Session = Depends(get_db)) -> CrowdStrikeStatusOut:
    return _status_out(db)


def _run_sync(full: bool) -> None:
    """Sync now does all of CrowdStrike: the sensor hosts first (status, last seen, sensor,
    containment, written to each matched asset and used for its EDR score), then the ExPRT /
    exploit / actor lookup for the scan CVEs, then - when a LOB is chosen for them - the
    Spotlight detections as findings. Each part records its own outcome; one failing (for
    example a missing Hosts: Read scope) does not stop the others."""
    db = SessionLocal()
    try:
        try:
            spotlight.refresh_coverage(db)
        except Exception:  # noqa: BLE001 - recorded in the coverage state
            logger.exception("CrowdStrike host refresh crashed")
            db.rollback()
        cs.sync(db, full=full)
        cfg = spotlight.get_settings(db)
        if cfg["default_lob_id"] or cfg["rules"]:
            state = spotlight.get_state(db) or {}
            if state.get("status") != "running" or not state.get("started_at"):
                spotlight.ingest(db)
    except Exception:  # noqa: BLE001 - sync records its own failures; this is the last resort
        logger.exception("CrowdStrike sync thread crashed")
    finally:
        db.close()


@router.post("/sync", response_model=CrowdStrikeStatusOut, status_code=202)
def start_sync(
    payload: CrowdStrikeSyncIn, db: Session = Depends(get_db)
) -> CrowdStrikeStatusOut:
    """Starts a sync on a background thread and returns immediately; poll /status."""
    if not _configured(db):
        raise HTTPException(
            status_code=400, detail="Save a CrowdStrike API client ID and secret first."
        )
    state = get_crowdstrike_sync_state(db)
    if state and state.get("status") == "running":
        raise HTTPException(status_code=409, detail="A CrowdStrike sync is already running.")
    cs._set_state(db, status="running", started_at=None)
    threading.Thread(
        target=_run_sync, args=(payload.full or bool(payload.include_estate),),
        name="crowdstrike-sync", daemon=True
    ).start()
    return _status_out(db)


@router.post("/import", response_model=CrowdStrikeStatusOut)
async def import_export(
    file: UploadFile = File(...), db: Session = Depends(get_db)
) -> CrowdStrikeStatusOut:
    """Loads a Spotlight CSV export - the route for a tenant with no API client."""
    content = await file.read()
    if len(content) > _MAX_IMPORT_BYTES:
        raise HTTPException(status_code=413, detail="File is larger than 200 MB.")
    try:
        cs.import_csv(db, content, file.filename or "")
    except cs.CrowdStrikeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _status_out(db)


@router.get("/cves", response_model=CrowdStrikeCveListOut)
def list_cves(
    search: str = "",
    exprt: str = "",
    in_scans_only: bool = False,
    limit: int = Query(default=100, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> CrowdStrikeCveListOut:
    """The local CrowdStrike knowledge base, most severe first."""
    limit = max(1, min(500, limit))
    query = db.query(CrowdStrikeCve)
    if search.strip():
        needle = f"%{search.strip()}%"
        query = query.filter(
            CrowdStrikeCve.cve_id.ilike(needle) | CrowdStrikeCve.description.ilike(needle)
        )
    if exprt.strip().upper() in cs.EXPRT_RATINGS:
        query = query.filter(CrowdStrikeCve.exprt_rating == exprt.strip().upper())
    wanted = set(cs.scan_cves(db))
    if in_scans_only:
        if not wanted:
            return CrowdStrikeCveListOut(total=0, items=[])
        query = query.filter(CrowdStrikeCve.cve_id.in_(wanted))
    total = query.count()
    rows = (
        query.order_by(
            CrowdStrikeCve.exploit_status.desc().nullslast(),
            CrowdStrikeCve.base_score.desc().nullslast(),
            CrowdStrikeCve.cve_id.desc(),
        )
        .offset(max(0, offset))
        .limit(limit)
        .all()
    )
    watchlist = get_crowdstrike_settings(db)["telecom_actors"]
    return CrowdStrikeCveListOut(
        total=total,
        items=[
            CrowdStrikeCveOut(
                cve_id=row.cve_id,
                exprt_rating=row.exprt_rating,
                exploit_status=row.exploit_status,
                exploit_status_label=cs.EXPLOIT_STATUS_LABELS.get(row.exploit_status),
                base_score=row.base_score,
                severity=row.severity,
                is_cisa_kev=bool(row.is_cisa_kev),
                actors=list(row.actors or []),
                telecom_actors=cs.telecom_actors_in(list(row.actors or []), watchlist),
                description=row.description,
                remediation=list(row.remediation or []),
                vendor_advisory=list(row.vendor_advisory or []),
                references=list(row.references or []),
                sensor_host_count=row.sensor_host_count or 0,
                source=row.source,
                synced_at=row.synced_at.isoformat() if row.synced_at else None,
                in_scans=row.cve_id in wanted,
            )
            for row in rows
        ],
    )
