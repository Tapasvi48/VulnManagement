"""Pipeline health, as one feed the notification centre can render.

Prioritization is a long background job made of parts that fail independently and quietly:
the model call degrades to a heuristic when Ollama is unreachable, a feed is skipped when its
API key is missing, and a run that dies leaves a `failed` record nobody looks at. Each of
those already leaves a trace somewhere in AppSetting - this endpoint is the one place that
reads all of them and says what it means.

Everything here is derived from current state on every request. There is no notification
table: an alert about a missing GreyNoise key must disappear the moment the key is saved,
and a stored queue would need its own invalidation rules to manage that.
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.config import settings
from app.schemas.system import SystemNotification, SystemNotificationsOut
from app.settings_store import (
    get_reprioritize_progress,
    get_secret,
)

router = APIRouter(prefix="/api/system", tags=["system"])

# Feeds that are silently skipped at scoring time when their key is absent. Keyless feeds
# (CISA KEV, ExploitDB, Metasploit, EPSS) can't be in this state, so they are not listed.
_KEYED_FEEDS = [
    ("vulncheck_api_key", "VulnCheck KEV", "the KEV superset"),
    ("greynoise_api_key", "GreyNoise", "live active-exploitation telemetry"),
]


def _elapsed(started_at: str | None, finished_at: str | None) -> str:
    if not started_at:
        return ""
    try:
        start = datetime.fromisoformat(started_at)
    except ValueError:
        return ""
    end = datetime.now(timezone.utc)
    if finished_at:
        try:
            end = datetime.fromisoformat(finished_at)
        except ValueError:
            pass
    seconds = max(0, int((end - start).total_seconds()))
    return f"{seconds // 60}m {seconds % 60}s" if seconds >= 60 else f"{seconds}s"


def _ranking_item(progress: dict | None) -> SystemNotification | None:
    """The full reprioritize run, whatever state it is in."""
    if not progress:
        return None

    status = progress.get("status", "idle")
    total = int(progress.get("total") or 0)
    done = int(progress.get("done") or 0)
    took = _elapsed(progress.get("started_at"), progress.get("finished_at"))

    if status == "running":
        return SystemNotification(
            id="ranking:running",
            level="info",
            title="Prioritization run in progress",
            detail=(
                f"Scored {done} of {total} vulnerability groups"
                + (f" · running for {took}" if took else "")
                + ". One model call per group, so this is slow on a local model."
            ),
            source="ranking",
            at=progress.get("started_at"),
            action_path="/vulnerabilities",
            action_label="Watch",
            progress=(done / total) if total else 0.0,
            progress_label=f"{done}/{total}",
        )

    if status == "failed":
        return SystemNotification(
            id="ranking:failed",
            level="error",
            title="Prioritization run failed",
            # The message the run actually died with. Runs that predate this field say so
            # rather than pretending there was no reason.
            detail=progress.get("error")
            or "No error detail was recorded for this run (it predates error capture).",
            source="ranking",
            at=progress.get("finished_at") or progress.get("started_at"),
            action_path="/settings",
            action_label="Check settings",
        )

    if status == "cancelled":
        return SystemNotification(
            id="ranking:cancelled",
            level="warning",
            title="Prioritization run was stopped",
            detail=f"Stopped after {done} of {total} groups. The rest keep their previous scores.",
            source="ranking",
            at=progress.get("finished_at"),
            action_path="/vulnerabilities",
            action_label="Run again",
        )

    if status == "complete":
        return SystemNotification(
            id="ranking:complete",
            level="success",
            title="Prioritization run finished",
            detail=f"Scored {total} vulnerability group{'' if total == 1 else 's'}"
            + (f" in {took}" if took else "")
            + ".",
            source="ranking",
            at=progress.get("finished_at"),
            action_path="/vulnerabilities",
            action_label="View results",
        )
    return None


_STAGE_LABEL = {
    "uploaded": "Uploaded, waiting to start", "queued": "Waiting for another import in this LOB",
    "parsing": "Reading the file", "inserting": "Matching hosts and writing findings",
    "grouping": "Deduplicating into unique vulnerabilities", "lifecycle": "Updating open / fixed state",
    "scoring": "Scoring", "done": "Done",
}


def _iso(value) -> str | None:
    return value.isoformat() if value is not None else None


def _import_items(db: Session) -> list[SystemNotification]:
    """Scan and inventory imports of the last 24 hours: running ones with their progress,
    finished ones with what they brought in, failed ones with the reason."""
    from datetime import timedelta

    from app.ingestion.jobs import ACTIVE_STATUSES
    from app.models.inventory_import import InventoryImport
    from app.models.scan_import import ScanImport

    since = datetime.now(timezone.utc) - timedelta(hours=24)
    items: list[SystemNotification] = []
    for scan in (db.query(ScanImport).filter(ScanImport.uploaded_at >= since)
                 .order_by(ScanImport.uploaded_at.desc()).limit(10)):
        prog = scan.progress or {}
        stage = prog.get("stage") or scan.status
        busy = scan.status in ACTIVE_STATUSES or (scan.status == "complete" and stage == "scoring")
        path = f"/vulnerabilities/imports?scan={scan.id}"
        if busy:
            rows = prog.get("rows")
            total = prog.get("rows_total")
            label = _STAGE_LABEL.get(stage, stage)
            if rows and total:
                label += f" · row {rows:,} of {total:,}"
            elif stage == "scoring" and prog.get("to_score"):
                label += f" · {prog.get('scored') or 0} of {prog['to_score']}"
            items.append(SystemNotification(
                id=f"import:scan:{scan.id}", level="info", title=f"Importing scan {scan.filename}", detail=label,
                source="imports", at=_iso(scan.started_at or scan.uploaded_at), action_path=path, action_label="Follow",
                progress=min(1.0, float(prog.get("percent") or 0) / 100), progress_label=f"{round(float(prog.get('percent') or 0))}%"))
        elif scan.status == "complete":
            items.append(SystemNotification(
                id=f"import:scan:{scan.id}", level="success", title=f"Scan {scan.filename} imported",
                detail=(f"{scan.finding_count:,} findings, {scan.groups_total or 0:,} unique vulnerabilities, "
                        f"{scan.groups_prioritized or 0:,} prioritized" + (f". {scan.error_message}" if scan.error_message else "")),
                source="imports", at=_iso(scan.finished_at or scan.uploaded_at), action_path="/vulnerabilities",
                action_label="View vulnerabilities"))
        elif scan.status in ("failed", "cancelled", "interrupted"):
            items.append(SystemNotification(
                id=f"import:scan:{scan.id}", level="error" if scan.status == "failed" else "warning",
                title=f"Scan {scan.filename} {scan.status}", detail=scan.error_message or "No reason was recorded.",
                source="imports", at=_iso(scan.finished_at or scan.uploaded_at), action_path=path, action_label="Open imports"))
    for inv in (db.query(InventoryImport).filter(InventoryImport.uploaded_at >= since)
                .order_by(InventoryImport.uploaded_at.desc()).limit(5)):
        path = f"/lobs/{inv.lob_id}?tab=imports"
        if inv.status == "matching":
            items.append(SystemNotification(
                id=f"import:inventory:{inv.id}", level="info", title=f"Applying inventory {inv.filename}",
                detail=f"Matching {inv.row_count:,} rows to assets", source="imports", at=_iso(inv.uploaded_at),
                action_path=path, action_label="Follow", progress=0.5, progress_label="matching"))
        elif inv.status == "complete":
            items.append(SystemNotification(
                id=f"import:inventory:{inv.id}", level="success", title=f"Inventory {inv.filename} applied",
                detail=(f"{inv.row_count:,} rows: {inv.matched_count:,} matched scanned hosts, "
                        f"{inv.unmatched_count:,} not scanned yet" + (f". {inv.error_message}" if inv.error_message else "")),
                source="imports", at=_iso(inv.uploaded_at), action_path=path, action_label="Open"))
        elif inv.status == "failed":
            items.append(SystemNotification(
                id=f"import:inventory:{inv.id}", level="error", title=f"Inventory {inv.filename} failed",
                detail=inv.error_message or "No reason was recorded.", source="imports", at=_iso(inv.uploaded_at),
                action_path=path, action_label="Open"))
    return items


def _feed_items(db: Session) -> list[SystemNotification]:
    items: list[SystemNotification] = []
    for key, label, what in _KEYED_FEEDS:
        if get_secret(db, key):
            continue
        items.append(
            SystemNotification(
                id=f"feeds:{key}",
                level="warning",
                title=f"{label} is not being queried",
                detail=(
                    f"No API key is configured, so {what} is skipped on every scoring run. "
                    "Scoring still works; it just has less exploit evidence to go on."
                ),
                source="feeds",
                action_path="/settings",
                action_label="Add key",
            )
        )
    return items


def _email_item() -> SystemNotification | None:
    if settings.smtp_host:
        return None
    return SystemNotification(
        id="email:not-configured",
        level="warning",
        title="Email sending is not configured",
        detail=(
            "SMTP_HOST is unset, so notifying a SPOC about a vulnerability will fail. "
            "Everything else in the pipeline is unaffected."
        ),
        source="email",
        action_path="/email-templates",
        action_label="Email templates",
    )


def _band(item: SystemNotification) -> int:
    """Which block of the feed an item belongs to.

    Sorting by recency alone buries a broken model under a run that finished later, so the
    band comes first. An in-flight job sits directly under hard errors — it is the only item
    that changes while the panel is open, and it is what the user opened the panel to see.
    """
    if item.level == "error":
        return 0
    if item.progress is not None:
        return 1
    return {"warning": 2, "info": 3, "success": 4}[item.level]


@router.get("/notifications", response_model=SystemNotificationsOut)
def list_notifications(db: Session = Depends(get_db)) -> SystemNotificationsOut:
    """Everything currently worth telling the operator about the pipeline."""
    progress = get_reprioritize_progress(db)

    # No model is consulted in prioritization any more, so there is no model-failure or
    # AI test-run notice to raise.
    candidates = [
        _ranking_item(progress),
        *_import_items(db),
        *_feed_items(db),
        _email_item(),
    ]
    items = [item for item in candidates if item is not None]

    # Two stable passes rather than one composite key, because the two criteria sort in
    # opposite directions: newest first within a band, bands ascending. Items with no
    # timestamp (a config warning is a standing condition, not an event) keep their relative
    # order at the end of the recency pass.
    items.sort(key=lambda i: i.at or "", reverse=True)
    items.sort(key=_band)

    running = any(i.progress is not None for i in items)
    return SystemNotificationsOut(
        items=items,
        error_count=sum(1 for i in items if i.level == "error"),
        warning_count=sum(1 for i in items if i.level == "warning"),
        running=running,
    )


@router.get("/scoring-coverage")
def scoring_coverage(db: Session = Depends(get_db)) -> dict:
    """How many vulnerabilities are scored, and from what: CrowdStrike ExPRT or the public
    rating - plus which public sources this network can reach."""
    from sqlalchemy import func

    from app import net_guard
    from app.models.vulnerability_group import VulnerabilityGroup

    total = db.query(func.count(VulnerabilityGroup.id)).scalar() or 0
    scored = db.query(func.count(VulnerabilityGroup.id)).filter(VulnerabilityGroup.risk_score.isnot(None)).scalar() or 0
    by_source = {"crowdstrike": 0, "public": 0}
    for src, n in (
        db.query(VulnerabilityGroup.rating_source, func.count(VulnerabilityGroup.id))
        .filter(VulnerabilityGroup.risk_score.isnot(None)).group_by(VulnerabilityGroup.rating_source).all()
    ):
        by_source["crowdstrike" if src == "crowdstrike" else "public"] += n
    return {"total": total, "scored": scored, "unscored": total - scored, "by_source": by_source,
            "public_sources": net_guard.status()}


@router.get("/scoring-progress")
def scoring_progress(db: Session = Depends(get_db)) -> dict:
    """The latest background scoring run (upload, CrowdStrike sync, rescore, startup)."""
    from app.models.app_setting import AppSetting
    from app.prioritization.pipeline import SCORING_PROGRESS_KEY
    from app.settings_store import get_reprioritize_progress

    row = db.get(AppSetting, SCORING_PROGRESS_KEY)
    progress = dict(row.value) if row is not None and row.value else {"status": "idle"}
    # "Rescore all" keeps its own progress record; show it when it is the one running.
    reprio = get_reprioritize_progress(db) or {}
    if reprio.get("status") == "running" and progress.get("status") != "running":
        progress = {"status": "running", "label": "Rescoring all", "phase": "Scoring",
                    "done": reprio.get("done", 0), "total": reprio.get("total", 0),
                    "started_at": reprio.get("started_at")}
    # A "running" record that has not moved for 10 minutes was cut off by a restart.
    if progress.get("status") == "running" and progress.get("updated_at") and reprio.get("status") != "running":
        from datetime import datetime, timezone

        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(progress["updated_at"])).total_seconds()
            if age > 600:
                progress["status"] = "interrupted"
        except ValueError:
            pass
    from app.prioritization.pipeline import enrichment_queue

    progress["queue"] = enrichment_queue()
    progress["reprioritize"] = reprio or None
    return progress


@router.post("/intel-sync", status_code=202)
def intel_sync(full: bool = False, db: Session = Depends(get_db)) -> dict:
    """One action for all intel: CrowdStrike for the scan CVEs (when configured), then the
    public sources for every CVE CrowdStrike did not rate, then a rescore. Background; the
    header progress bar and the CrowdStrike / Public sources pages show how it went."""
    import threading

    from app.db.session import SessionLocal
    from app.prioritization import crowdstrike_client as cs
    from app.prioritization.pipeline import score_unscored, start_public_enrichment
    from app.models.vulnerability_group import VulnerabilityGroup
    from app.settings_store import get_crowdstrike_sync_state, get_secret

    configured = bool(get_secret(db, "crowdstrike_client_id") and get_secret(db, "crowdstrike_client_secret"))
    if configured:
        state = get_crowdstrike_sync_state(db) or {}
        if state.get("status") == "running":
            return {"started": False, "detail": "A CrowdStrike sync is already running."}
        cs._set_state(db, status="running", started_at=None)

        def run_cs():
            s = SessionLocal()
            try:
                cs.sync(s, full=full)  # rescores what it looked up -> public lookups follow
            finally:
                s.close()
        threading.Thread(target=run_cs, name="intel-sync", daemon=True).start()
        return {"started": True, "crowdstrike": True,
                "detail": "CrowdStrike first, then public sources for the CVEs it does not rate."}

    def run_public():
        s = SessionLocal()
        try:
            score_unscored(s, session_factory=SessionLocal)
            keys = {r[0] for r in s.query(VulnerabilityGroup.dedup_key).distinct().all()}
            start_public_enrichment(keys, SessionLocal)
        finally:
            s.close()
    threading.Thread(target=run_public, name="intel-sync", daemon=True).start()
    return {"started": True, "crowdstrike": False,
            "detail": "CrowdStrike is not connected - checking public sources only."}


@router.get("/public-ssl")
def get_public_ssl(db: Session = Depends(get_db)) -> dict:
    from app import net_guard

    return {"verify": net_guard.public_verify(), "trust": net_guard.trust_info()}


@router.put("/public-ssl")
def set_public_ssl(payload: dict, db: Session = Depends(get_db)) -> dict:
    """Turn certificate checks for the public, keyless intel feeds on or off (for TLS-
    inspecting proxies such as Zscaler). Hosts with credentials always verify."""
    from app import net_guard
    from app.settings_store import set_setting

    _admin_only("change public feed certificate checks")
    verify = bool(payload.get("verify", True))
    set_setting(db, net_guard.PUBLIC_SSL_VERIFY_KEY, verify)
    net_guard.set_public_verify(verify)
    # A source marked unreachable because of the certificate should be retried at once.
    from app import connectivity
    connectivity.reset_all()
    return {"verify": verify}


@router.get("/cache")
def cache_status() -> dict:
    """Cache layer state: backend, hit/miss counters, data versions, size (app/cache.py)."""
    from app import cache

    return cache.stats()


@router.post("/cache/clear")
def cache_clear() -> dict:
    """Empty the cache (entries only; versions are untouched). Viewers cannot POST."""
    from app import cache

    cache.clear()
    return cache.stats()


# ---------------------------------------------------------------------------
# Connectivity diagnostics (app/connectivity.py)
# ---------------------------------------------------------------------------


def _admin_only(what: str) -> None:
    from fastapi import HTTPException

    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail=f"Only an admin can {what}")


@router.get("/connectivity")
def connectivity(db: Session = Depends(get_db)) -> dict:
    """Every feed / integration with the URL it calls, the proxy in use, whether the host is
    currently skipped as unreachable (and until when), and the last test result."""
    from app import connectivity as conn

    return conn.overview(db)


@router.post("/connectivity/test")
def connectivity_test(payload: dict | None = None, db: Session = Depends(get_db)) -> dict:
    """Admin: test one source ({"source": id}) or all of them - DNS, TCP / proxy CONNECT, TLS
    (certificate chain), HTTP - with timings and the failure in plain words. Resets the
    host-down short-circuit for the hosts it tests."""
    from fastapi import HTTPException

    from app import connectivity as conn

    _admin_only("test connectivity")
    source = (payload or {}).get("source") or None
    results = conn.test(db, source)
    if source and not results:
        raise HTTPException(status_code=404, detail=f"Unknown source: {source}")
    from app import net_guard

    return {"results": results, "proxy": conn.proxy_summary(), "trust": net_guard.trust_info()}


@router.post("/connectivity/certificates")
async def connectivity_add_certificate(file: UploadFile = File(...)) -> dict:
    """Admin: trust one more root CA - the Zscaler, VPN or company root that re-signs HTTPS on
    this network. Takes effect at once (no restart) and is kept in backend/certs. Every
    certificate is still verified; this only adds an issuer."""
    from fastapi import HTTPException

    from app import net_guard

    _admin_only("add a root certificate")
    data = await file.read()
    if not data or len(data) > 200_000:
        raise HTTPException(status_code=400, detail="Upload one certificate file (.cer, .crt or .pem).")
    try:
        added = net_guard.add_root_certificate(data, file.filename or "")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {**added, "trust": net_guard.trust_info()}


@router.post("/connectivity/reset")
def connectivity_reset(db: Session = Depends(get_db)) -> dict:
    """Admin: forget every "unreachable, skipped until HH:MM" mark so all sources are tried again."""
    from app import connectivity as conn

    _admin_only("reset the connectivity state")
    conn.reset_all()
    return conn.overview(db)
