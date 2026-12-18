import inspect
import logging
import os
import threading
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import (
    ai_settings,
    analytics,
    attack_surface,
    contact_types,
    contacts,
    crowdstrike,
    cves,
    dashboard,
    email_templates,
    exceptions,
    exploit_settings,
    findings,
    grouping_settings,
    hosts,
    inventory,
    jira_settings,
    lobs,
    remediation,
    risk_context,
    scans,
    scoring_weights,
    servicenow,
    sop_rules,
    system,
    teams,
    templates,
    tenable_sc,
    ticket_status_options,
    tracking,
    vulnerability_groups,
)
from app.db.session import SessionLocal
from app.models.app_setting import AppSetting
from app.remediation.scheduler import start_scheduler, stop_scheduler
from app.settings_store import (
    CROWDSTRIKE_SYNC_STATE_KEY,
    REPRIORITIZE_PROGRESS_KEY,
    get_crowdstrike_sync_state,
    get_reprioritize_progress,
    set_setting,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def _fail_interrupted_jobs(db) -> None:
    """Background jobs (test runs, global reprioritize) die silently when the process
    restarts, but their DB-tracked status would stay "running" forever - blocking new runs
    behind the one-at-a-time 409 guard and showing a progress bar that never moves. On
    startup, mark any such orphan as failed so the UI tells the truth and a new run can start."""
    try:
        now = datetime.now(timezone.utc).isoformat()
        reprio = get_reprioritize_progress(db)
        if reprio is not None and reprio.get("status") == "running":
            # Same explanation the test-run branch above writes. Without it the notification
            # centre can only say "failed", which reads like a bug in scoring rather than
            # what it is - the process went away mid-run.
            reprio.update(
                {
                    "status": "failed",
                    "error": "Interrupted by a backend restart - start a new run. "
                    f"({reprio.get('done', 0)}/{reprio.get('total', 0)} groups were already scored "
                    "and keep their new priorities.)",
                    "finished_at": now,
                }
            )
            set_setting(db, REPRIORITIZE_PROGRESS_KEY, reprio)
            logger.warning("Marked interrupted reprioritize-all run as failed")

        for key in ("tenable_sc_sync_state", "servicenow_sync_state", "crowdstrike_ingest_state",
                    "intel_refresh_progress", "advisory_sync_progress"):
            row = db.get(AppSetting, key)
            if row is not None and row.value and row.value.get("status") == "running":
                row.value = {**row.value, "status": "failed", "finished_at": now,
                             "error": "Interrupted by a backend restart."}
                db.commit()

        from app.prioritization.pipeline import SCORING_PROGRESS_KEY

        scoring = db.get(AppSetting, SCORING_PROGRESS_KEY)
        if scoring is not None and (scoring.value or {}).get("status") == "running":
            scoring.value = {**scoring.value, "status": "interrupted", "phase": "Interrupted by a restart"}
            db.commit()

        cs_sync = get_crowdstrike_sync_state(db)
        if cs_sync is not None and cs_sync.get("status") == "running":
            cs_sync.update(
                {
                    "status": "failed",
                    "error": "Interrupted by a backend restart - start the sync again.",
                    "finished_at": now,
                }
            )
            set_setting(db, CROWDSTRIKE_SYNC_STATE_KEY, cs_sync)
            logger.warning("Marked interrupted CrowdStrike sync as failed")

        # Scan imports a stopped process left mid-run become "interrupted" (resumable).
        from app.ingestion.jobs import mark_interrupted

        if mark_interrupted(db):
            logger.warning("Marked interrupted scan imports as resumable")

        # Background jobs (regroup, prioritization, rename) a stopped process left running.
        from app.jobs import mark_interrupted as mark_jobs_interrupted

        if mark_jobs_interrupted(db):
            logger.warning("Marked interrupted background jobs as failed")

        # Staged uploads (POST /api/imports/uploads) nobody imported within a day.
        from app.ingestion import staging

        staging.cleanup()

        # Say once where uploads land and whether it is writable, so a missing bind mount (the
        # file written by one process, read by another) is visible in the logs.
        from app.config import settings as _settings

        _uploads = Path(_settings.upload_dir)
        logger.info(
            "Uploads dir: %s (exists=%s writable=%s)",
            _uploads, _uploads.exists(), os.access(_uploads, os.W_OK),
        )

        from app.prioritization import telecom_intel

        telecom_intel.ensure_seeded(db)
    except Exception:
        # Never block startup on cleanup - worst case the stale status stays visible.
        logger.exception("Startup cleanup of interrupted jobs failed")
        db.rollback()


_GROUPING_RULE_KEY = "grouping_rule_version"
_GROUPING_RULE = 3
# 2 = a blank node type / OEM no longer splits a vulnerability per host.
# 3 = dedup fields are the inventory template's fields (domain no longer falls back to the
#     scanned FQDN; the default rule is node type + the template's OEM).


def _regroup_once() -> None:
    """Regroups every LOB once after the grouping rule's meaning changed (in place: status,
    deadlines and history are kept). Runs as a rebuild job, so the console shows its progress
    and imports of a LOB wait for it; the keys it changes wait for a prioritization run (or
    are scored, with automatic prioritization on). Background thread - a large estate must not
    hold up startup."""
    import time

    db = SessionLocal()
    try:
        from app.models.app_setting import AppSetting

        row = db.get(AppSetting, _GROUPING_RULE_KEY)
        if row is not None and row.value == _GROUPING_RULE:
            return
        from app.grouping.pipeline import regroup_lob
        from app.grouping.rebuild import start_rebuild
        from app.models.background_job import JOB_ACTIVE_STATUSES, BackgroundJob
        from app.models.scan_import import ScanImport
        from app.prioritization.queue import queue_keys

        lob_ids = [r[0] for r in db.query(ScanImport.lob_id).filter(ScanImport.lob_id.isnot(None)).distinct()]
        status = "complete"
        if lob_ids:
            job = start_rebuild(db, lob_ids)
            job_id = job.id
            while True:
                db.expire_all()
                current = db.get(BackgroundJob, job_id)
                if current is None or current.status not in JOB_ACTIVE_STATUSES:
                    status = current.status if current is not None else "failed"
                    break
                time.sleep(2)
        # Scans imported before lines of business existed.
        touched = regroup_lob(db, None)
        if touched:
            queue_keys(db, touched)
        if status != "complete":
            logger.warning("One-time regroup job ended %s; retried on the next start", status)
            return
        set_setting(db, _GROUPING_RULE_KEY, _GROUPING_RULE)
        logger.info("Regrouped vulnerabilities with grouping rule %s", _GROUPING_RULE)
    except Exception:  # noqa: BLE001 - retried on the next start
        logger.exception("One-time regroup failed")
        db.rollback()
    finally:
        db.close()


def _startup_scoring() -> None:
    """Background, after start: the one-time regroup, then score anything left unscored so
    every vulnerability carries a rank."""
    _regroup_once()
    db = SessionLocal()
    try:
        from app.prioritization.pipeline import score_unscored

        score_unscored(db, session_factory=SessionLocal)
    except Exception:  # noqa: BLE001
        logger.exception("Scoring unscored vulnerabilities at startup failed")
        db.rollback()
    finally:
        db.close()


def _clear_ai_state(db) -> None:
    """AI scoring was removed; drop the stored model-error and AI test-run state so no stale
    "model call failed" notice or AI run lingers."""
    try:
        from app.models.app_setting import AppSetting

        for key in ("ollama_last_error", "prioritization_test_result", "ai_backfill_progress"):
            row = db.get(AppSetting, key)
            if row is not None:
                db.delete(row)
        db.commit()
    except Exception:  # noqa: BLE001
        logger.exception("Clearing AI state failed")
        db.rollback()


def _backfill_scan_history(db) -> None:
    """Hosts imported before scan history existed get a last-scanned date from their newest
    scan, so the Assets page is not blank for them. Runs once per host; cheap when done."""
    try:
        from sqlalchemy import text

        db.execute(text(
            "UPDATE host_asset h SET last_scanned_at = sub.t, scan_count = sub.n "
            "FROM (SELECT r.host_asset_id AS id, max(coalesce(s.scan_timestamp, s.uploaded_at)) AS t, "
            "count(DISTINCT s.id) AS n FROM raw_finding r JOIN scan_import s ON s.id = r.scan_import_id "
            "GROUP BY r.host_asset_id) sub WHERE h.id = sub.id AND h.last_scanned_at IS NULL"
        ))
        db.commit()
        # LOBs whose per-host state was never built (data imported before it existed).
        from app.models.host_scan import VulnHostState
        from app.models.vulnerability_group import VulnerabilityGroup
        from app.remediation.lifecycle import refresh_lob

        built = {r[0] for r in db.query(VulnHostState.lob).distinct().all()}
        for (lob_name,) in db.query(VulnerabilityGroup.lob).distinct().all():
            if lob_name not in built:
                refresh_lob(db, lob_name)
                logger.info("Built per-host vulnerability state for LOB %s", lob_name)
        db.commit()
    except Exception:  # noqa: BLE001 - never block startup; retried on the next start
        logger.exception("Backfilling scan history failed")
        db.rollback()


def _load_public_ssl_setting(db) -> None:
    try:
        from app import net_guard
        from app.models.app_setting import AppSetting

        row = db.get(AppSetting, net_guard.PUBLIC_SSL_VERIFY_KEY)
        env = os.environ.get("PUBLIC_SSL_VERIFY", "0").strip().lower()
        verify = row.value if row is not None and row.value is not None else env not in ("", "0", "false", "no", "off")
        net_guard.set_public_verify(bool(verify))
    except Exception:  # noqa: BLE001
        logger.exception("Could not load the public SSL setting")
        db.rollback()


@contextmanager
def _startup_session(application: FastAPI):
    """A session from the same provider the routes use (app.api.deps.get_db, honouring
    dependency overrides). Startup maintenance must run against the database the app is
    serving - opening SessionLocal directly here made the test client's startup read and
    write the real database instead of the test one."""
    from app.api.deps import get_db

    provided = application.dependency_overrides.get(get_db, get_db)()
    gen = provided if inspect.isgenerator(provided) else None
    db = next(gen) if gen is not None else provided
    try:
        yield db
    finally:
        if gen is not None:
            gen.close()


@asynccontextmanager
async def lifespan(application: FastAPI):
    with _startup_session(application) as db:
        _fail_interrupted_jobs(db)
        _load_public_ssl_setting(db)
        _backfill_scan_history(db)
        _clear_ai_state(db)
    background = os.environ.get("DISABLE_BACKGROUND_JOBS", "").lower() not in ("1", "true", "yes")
    # External ASM (app/easm): its SQLite schema, and its scan / connector schedulers when background work is on
    from app.easm import embedded as _easm

    _easm.startup(background=background)
    if background:  # tests turn these off: they would run against the real DB and network
        threading.Thread(target=_startup_scoring, name="startup-scoring", daemon=True).start()
        start_scheduler()
    try:
        yield
    finally:
        if background:
            stop_scheduler()


from app import net_guard  # noqa: E402

net_guard.install_trust()
net_guard.install()

app = FastAPI(title="Vulnerability Management Platform", version="0.1.0", lifespan=lifespan)


class _ApiReadTimeout:
    """GET requests (not file exports) run their queries under SET LOCAL statement_timeout
    (settings.api_statement_timeout_ms) - see app/db/session.py."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        from app.config import settings as _settings
        from app.db.session import api_read_timeout_ms

        if (scope["type"] == "http" and scope["method"] == "GET" and _settings.api_statement_timeout_ms > 0
                and not scope["path"].endswith((".csv", ".pdf", ".xlsx"))):
            token = api_read_timeout_ms.set(_settings.api_statement_timeout_ms)
            try:
                return await self.inner(scope, receive, send)
            finally:
                api_read_timeout_ms.reset(token)
        return await self.inner(scope, receive, send)


class _SlowRequestLog:
    """Logs every request slower than settings.slow_request_log_seconds (method, path, status,
    seconds) - the first thing to read when users report timeouts."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        from app.config import settings as _settings

        limit = _settings.slow_request_log_seconds
        if scope["type"] != "http" or limit <= 0:
            return await self.inner(scope, receive, send)
        import time

        started = time.perf_counter()
        status = {"code": 0}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        try:
            return await self.inner(scope, receive, send_wrapper)
        finally:
            took = time.perf_counter() - started
            if took >= limit:
                query = scope.get("query_string", b"").decode("latin-1")
                logger.warning("Slow request: %s %s%s -> %s in %.1f s", scope["method"], scope["path"],
                               f"?{query}" if query else "", status["code"] or "no response", took)


class _UploadLimit:
    """Refuse an upload whose declared size is over settings.max_upload_mb before reading it
    (Starlette spools a multipart body to a temp file before the route runs)."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["method"] == "POST" and scope["path"].endswith("/upload"):
            from app.config import settings as _settings

            length = dict(scope.get("headers") or []).get(b"content-length")
            limit = _settings.max_upload_mb * 1024 * 1024
            if length is not None and length.isdigit() and int(length) > limit + 1024 * 1024:
                response = JSONResponse(
                    {"detail": f"File is larger than the {_settings.max_upload_mb} MB upload limit."}, status_code=413)
                return await response(scope, receive, send)
        return await self.inner(scope, receive, send)


from fastapi.responses import JSONResponse  # noqa: E402

from app.cache import ResponseCacheMiddleware  # noqa: E402

# Innermost first: the timeout wraps the routes, the response cache sits outside it (a hit
# runs no query) and inside the sign-in middleware below (so it knows the user's LOB scope).
app.add_middleware(_ApiReadTimeout)
app.add_middleware(_SlowRequestLog)
app.add_middleware(ResponseCacheMiddleware)
app.add_middleware(_UploadLimit)
# Compress JSON answers: the vulnerability list with its score breakdowns is ~5 KB a row and
# shrinks about tenfold, which is most of the console's first load over a VPN.
from starlette.middleware.gzip import GZipMiddleware  # noqa: E402

app.add_middleware(GZipMiddleware, minimum_size=2048, compresslevel=5)

app.add_middleware(
    CORSMiddleware,
    # The UI on this machine, whichever name or port it is opened with (localhost:5173,
    # 127.0.0.1:5173, a second dev server). Extra origins: CORS_ORIGINS, comma-separated.
    allow_origins=[o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()],
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from fastapi import Request  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402


# A query that ran into the statement timeout, or no free database connection, is a clear
# 503 the console shows as is - not a bare "Internal Server Error".
from sqlalchemy.exc import OperationalError as _DbOperationalError  # noqa: E402
from sqlalchemy.exc import TimeoutError as _DbPoolTimeout  # noqa: E402


@app.exception_handler(_DbOperationalError)
async def _database_operational_error(request: Request, exc: _DbOperationalError):
    from psycopg import errors as pg_errors

    from app.config import settings as _settings

    if isinstance(getattr(exc, "orig", None), pg_errors.QueryCanceled):
        seconds = round(_settings.api_statement_timeout_ms / 1000)
        logger.warning("Statement timeout (%s s) on %s %s", seconds, request.method, request.url.path)
        return JSONResponse(
            {"detail": f"The database took longer than {seconds} s to answer this request, so it was "
                       "stopped. Narrow the filter (line of business, severity, search) or try again in a "
                       "minute - data still being imported or scored can slow it down.",
             "error": "statement_timeout"},
            status_code=503, headers={"Retry-After": "10"})
    logger.exception("Database error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "The database could not be reached or refused the request. Try again shortly.",
                         "error": "database_unavailable"}, status_code=503, headers={"Retry-After": "10"})


@app.exception_handler(_DbPoolTimeout)
async def _database_pool_timeout(request: Request, _exc: _DbPoolTimeout):
    logger.warning("No free database connection for %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "The server is busy: every database connection is in use. Try again in a few "
                                   "seconds.", "error": "database_busy"},
                        status_code=503, headers={"Retry-After": "5"})


@app.middleware("http")
async def require_sign_in(request: Request, call_next):
    """Once the first user exists every /api call needs a session token. OEM / MSP accounts
    reach only their portal; viewers only read; user and AD management is admin-only."""
    from app import auth

    path = request.url.path
    if (request.method == "OPTIONS" or not path.startswith("/api/") or path == "/api/health"
            or path.startswith("/api/auth/") and not path.startswith("/api/auth/ldap")):
        return await call_next(request)
    easm = path.startswith("/api/easm/")
    if easm:
        from app.easm import embedded as _easm

        if _easm.is_public(request.method, path):   # health probe and scanner nodes (own token)
            return await call_next(request)
    import inspect

    from app.api.deps import get_db

    # The same session provider the routes use (tests override it with their transaction).
    provided = request.app.dependency_overrides.get(get_db, get_db)()
    gen = provided if inspect.isgenerator(provided) else None
    db = next(gen) if gen is not None else provided
    try:
        if not auth.auth_enabled(db):
            return await (_easm.guard(request, call_next, None) if easm else call_next(request))
        header = request.headers.get("authorization", "")
        token = header[7:] if header.lower().startswith("bearer ") else request.query_params.get("token", "")
        user = auth.user_from_token(db, token) if token else None
        if user is not None and gen is not None:
            db.expunge(user)
    finally:
        if gen is not None:
            gen.close()
    if user is None:
        return JSONResponse({"detail": "Sign in required"}, status_code=401)
    if auth.is_external(user) and not path.startswith("/api/portal/"):
        return JSONResponse({"detail": "Not available to OEM / MSP accounts"}, status_code=403)
    if (path.startswith("/api/users") or path.startswith("/api/auth/ldap")) and user.role != "admin":
        return JSONResponse({"detail": "Admins only"}, status_code=403)
    if user.role == "viewer" and request.method not in ("GET", "HEAD"):
        return JSONResponse({"detail": "Read-only account"}, status_code=403)
    reset = auth.current_user.set(user)
    try:
        if easm:
            return await _easm.guard(request, call_next, user)
        return await call_next(request)
    finally:
        auth.current_user.reset(reset)


from app.db import lob_scope as _lob_scope  # noqa: E402,F401 - registers the per-user LOB scope criteria

# Targeted Tenable scans first: /api/scans/targeted must not be read as /api/scans/{scan_id}.
from app.api.routes import targeted_scans as _targeted_scan_routes  # noqa: E402
app.include_router(_targeted_scan_routes.router)
app.include_router(scans.router)
app.include_router(findings.router)
app.include_router(templates.router)
app.include_router(sop_rules.router)
# Core rework: background jobs, prioritization runs, inventory field values and summaries. The
# summaries router goes before vulnerability_groups (its /api/vulnerabilities/{group_id}).
from app.api.routes import (  # noqa: E402
    inventory_fields as _inventory_field_routes,
    jobs as _job_routes,
    prioritization as _prioritization_routes,
    summaries as _summary_routes,
)
app.include_router(_summary_routes.router)
app.include_router(_job_routes.router)
app.include_router(_prioritization_routes.router)
app.include_router(_inventory_field_routes.router)
app.include_router(vulnerability_groups.router)
app.include_router(dashboard.router)
app.include_router(lobs.router)
app.include_router(inventory.router)
from app.api.routes import sbom as _sbom_routes  # noqa: E402
app.include_router(_sbom_routes.router)
app.include_router(ai_settings.router)
app.include_router(grouping_settings.router)
app.include_router(exploit_settings.router)
app.include_router(hosts.router)
app.include_router(attack_surface.router)
app.include_router(scoring_weights.router)
app.include_router(contacts.router)
app.include_router(contact_types.router)
app.include_router(email_templates.router)
app.include_router(system.router)
app.include_router(remediation.router)
app.include_router(ticket_status_options.router)
app.include_router(crowdstrike.router)
from app.api.routes import tickets as _tickets_routes  # noqa: E402
app.include_router(_tickets_routes.router)
from app.api.routes import auth_routes as _auth_routes, portal as _portal_routes  # noqa: E402
app.include_router(_auth_routes.router)
app.include_router(_portal_routes.router)
app.include_router(risk_context.router)
app.include_router(tracking.router)
app.include_router(exceptions.router)
app.include_router(tenable_sc.router)
app.include_router(analytics.router)
app.include_router(cves.router)
# Integrations: Jira remediation channel, ServiceNow ticketing, Microsoft Teams notifications.
app.include_router(jira_settings.router)
# External ASM runs in this process: its /api/easm/* routes, guarded by require_sign_in above
from app.easm import embedded as _easm_embedded  # noqa: E402

_easm_embedded.include(app)
app.include_router(servicenow.router)
app.include_router(teams.router)
from app.api.routes import intel as _intel_routes  # noqa: E402
app.include_router(_intel_routes.router)
# Scanner importers (Qualys, Rapid7, Tenable.io, generic CSV / JSON) - app/ingestion/importers.
from app.api.routes import scanner_imports as _scanner_import_routes  # noqa: E402
app.include_router(_scanner_import_routes.router)
from app.api.routes import imports as _import_routes  # noqa: E402 - preview + column mappings
app.include_router(_import_routes.router)
# Vendor advisories (CSAF, OSV, GHSA, MSRC, RSS) and manually created remediation cases.
from app.api.routes import advisories as _advisory_routes, cases as _case_routes  # noqa: E402
app.include_router(_advisory_routes.router)
app.include_router(_case_routes.router)


from fastapi import Depends  # noqa: E402

from app.api.deps import get_db  # noqa: E402


@app.get("/api/health")
def health(db=Depends(get_db)):
    """Liveness + database reachability. Open without sign-in (load balancers, the UI's
    connection check)."""
    from sqlalchemy import text

    try:
        db.execute(text("SELECT 1"))
        return {"status": "ok", "database": "ok", "version": app.version}
    except Exception:  # noqa: BLE001
        return JSONResponse({"status": "degraded", "database": "unreachable", "version": app.version},
                            status_code=503)
