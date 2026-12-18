"""External ASM inside the VulnManagement console.

External ASM began as its own web app (own port, own sign-in, own SPA). Here it runs in the console's process:
its API routes are added to the console app under /api/easm/*, the console's sign-in and roles guard them, and
its asset context comes from the console's own inventory instead of a copy of a SQLite file.

What stays External ASM's own: its SQLite database (EASM_DB_PATH, default <data dir>/easm/easm.db) and its
scan engines, schedulers and connectors. Porting ~18k lines of SQLite queries to Postgres would buy nothing the
console needs, and the console reads EASM data only through these routes.

Console role -> External ASM role:
  admin    -> admin (everything)
  analyst  -> admin for scans, targets, triage and reports; not for settings, connectors, notification
              channels, policies, scanner nodes, deleting targets/scan data or the audit log
  viewer   -> viewer (read only)
  auth off (no console users yet) -> admin, like the rest of the console
OEM / MSP accounts never reach /api/easm (the console sends them to their portal only).
"""
from __future__ import annotations

import os
import re
import threading
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.routing import APIRoute
from starlette.concurrency import run_in_threadpool

_lock = threading.Lock()
_started = False

# EASM routes the console replaces: its own users, passwords and sessions (the console signs people in)
_DROP = re.compile(r"^/api/easm/auth/(login|logout|password|me|users)(/|$)")
# admin-only for console analysts: what changes how EASM itself is set up, or deletes evidence
_ANALYST_DENY = [
    (None, re.compile(r"^/api/easm/(settings|connectors|notify|policies|nodes)(/|$)")),
    (None, re.compile(r"^/api/easm/nessus/test/?$")),
    (None, re.compile(r"^/api/easm/audit(/|$)")),
    ("PUT", re.compile(r"^/api/easm/vm/push/?$")),
    ("DELETE", re.compile(r"^/api/easm/targets/[^/]+/?$")),
    ("DELETE", re.compile(r"^/api/easm/scan/artifacts(/|$)")),
    ("DELETE", re.compile(r"^/api/easm/scan/data/?$")),
]


def default_db_path() -> str:
    """Where External ASM keeps its database: EASM_DB_PATH, else EASM_DATA_DIR/easm.db, else beside the console's
    uploads (UPLOAD_DIR's parent /easm), else backend/data/easm/easm.db."""
    if os.environ.get("EASM_DB_PATH"):
        return os.environ["EASM_DB_PATH"]
    if os.environ.get("EASM_DATA_DIR"):
        return os.path.join(os.environ["EASM_DATA_DIR"], "easm.db")
    up = os.environ.get("UPLOAD_DIR", "").rstrip("/")
    if up:
        return os.path.join(os.path.dirname(up) or "/", "easm", "easm.db")
    return str(Path(__file__).resolve().parents[2] / "data" / "easm" / "easm.db")


def configure() -> None:
    """Set the environment External ASM reads at import time. Call before importing app.easm.server."""
    os.environ["EASM_DB_PATH"] = default_db_path()
    os.environ.setdefault("EASM_EMBEDDED", "1")
    Path(os.environ["EASM_DB_PATH"]).parent.mkdir(parents=True, exist_ok=True)


configure()

from . import auth as easm_auth  # noqa: E402
from . import console_link, db as easm_db, server  # noqa: E402

router = APIRouter()


def _flatten(routes):
    for r in routes:
        if isinstance(r, APIRoute):
            yield r
        elif hasattr(r, "original_router"):        # FastAPI >= 0.16x keeps included routers lazily
            yield from _flatten(r.original_router.routes)
        elif hasattr(r, "routes") and not hasattr(r, "app"):
            yield from _flatten(r.routes)


def api_routes() -> list[APIRoute]:
    """External ASM's API routes the console serves as they are (its routers carry no prefixes)."""
    seen, out = set(), []
    for r in _flatten(server.app.router.routes):
        key = (r.path, tuple(sorted(r.methods or ())))
        if r.path.startswith("/api/easm/") and not _DROP.match(r.path) and key not in seen:
            seen.add(key)
            out.append(r)
    return out


def include(app) -> None:
    """Add External ASM to the console app: the console-side routes below, then its own API."""
    from . import vm_link

    app.include_router(router)
    app.include_router(vm_link.router)
    easm_api = APIRouter()
    easm_api.routes.extend(api_routes())
    app.include_router(easm_api)


# ------------------------------------------------------------------ auth bridge
def is_public(method: str, path: str) -> bool:
    """Requests that skip the console sign-in: the health probe and scanner nodes, which carry their own token."""
    method = method.upper()
    if method in ("GET", "HEAD") and path == "/api/easm/health":
        return True
    return method == "POST" and bool(easm_auth._NODE_AGENT_RX.match(path))


def easm_role(console_role: str | None, method: str, path: str) -> str | None:
    """The External ASM role for this console role on this request, or None when the request is refused."""
    if console_role is None or console_role == "admin":
        return "admin"
    if console_role == "viewer":
        return "viewer"
    if console_role == "analyst":
        m = method.upper()
        if any((want is None or want == m) and rx.match(path) for want, rx in _ANALYST_DENY):
            return None
        return "admin"
    return None


async def guard(request: Request, call_next, user=None):
    """Run an /api/easm request as the signed-in console user (None when console sign-in is off)."""
    path, method = request.url.path, request.method.upper()
    if path.startswith("/api/easm/pentest") and "vector" in easm_auth.hidden_modules():
        return JSONResponse({"detail": "Vector Command is not part of this edition", "code": "module_off"}, status_code=404)
    console_role = getattr(user, "role", None) if user is not None else None
    role = easm_role(console_role, method, path)
    need = easm_auth.required_role(method, path) or "viewer"
    if role is None or easm_auth.RANK.get(role, -1) < easm_auth.RANK.get(need, 0):
        return JSONResponse({"detail": "Your role cannot do this in External ASM: it needs an admin",
                             "code": "forbidden"}, status_code=403)
    name = (getattr(user, "email", None) or getattr(user, "name", None) or "console") if user is not None else "console"
    request.state.principal = {"username": name, "role": role, "via": "console", "user_id": None,
                               "csrf": None, "must_change": False}
    resp = await call_next(request)
    if method not in easm_auth.SAFE_METHODS:
        await run_in_threadpool(
            easm_auth.audit, name, easm_auth._action_of(request), role=role, via="console",
            ip=easm_auth.client_ip(request), method=method, target=easm_auth._target_of(request),
            status=resp.status_code, detail=getattr(request.state, "audit_detail", None))
    return resp


@router.get("/api/easm/auth/me")
def me(request: Request):
    p = getattr(request.state, "principal", None) or {}
    from app import auth as console_auth
    user = console_auth.current_user.get(None)
    console_role = getattr(user, "role", None) or ("admin" if p.get("role") == "admin" else p.get("role"))
    return {"username": p.get("username"), "role": p.get("role"), "console_role": console_role, "via": "console", "must_change": False,
            "roles": list(easm_auth.ROLES), "hidden_modules": easm_auth.hidden_modules(), "embedded": True,
            "scan_mode": "remote" if os.environ.get("EASM_SCAN_MODE", "").strip().lower() == "remote" else "local"}


@router.get("/api/easm/shots/{name:path}")
def shot(name: str):
    """A page screenshot. The SPA used to load these from /shots/; here they sit behind the console sign-in."""
    base = Path(server._SHOTS).resolve()
    f = (base / name).resolve()
    if base not in f.parents or not f.is_file():
        raise HTTPException(404, "Not found")
    return FileResponse(str(f))


# ------------------------------------------------------------------ console asset context (read-only)
_EDR_ONLINE = ("online", "normal", "active", "connected")


class ConsoleContext:
    """What the console's inventory knows about an IP: LOB, owner/OEM/MSP, node type, OS, EDR and open findings."""

    def __init__(self, session_factory=None):
        self._factory = session_factory

    def _session(self):
        if self._factory is not None:
            return self._factory()
        from app.db.session import SessionLocal
        return SessionLocal()

    def assets(self, ips):
        from sqlalchemy import func, select

        from app.models.host_asset import HostAsset
        from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance

        ips = sorted({str(i) for i in ips if i})
        if not ips:
            return {}
        out: dict[str, dict] = {}
        s = self._session()
        try:
            hosts = s.execute(select(HostAsset).where(HostAsset.host_ip.in_(ips))).scalars().all()
            by_id = {}
            for h in hosts:
                edr = h.edr_details or {}
                if h.edr_installed:
                    status = str(edr.get("status") or edr.get("containment_status") or "installed").lower()
                    status = "installed" if status in ("normal", "") else status
                elif h.edr_installed is False:
                    status = "missing"
                else:
                    status = "unknown"
                row = out.setdefault(h.host_ip, {
                    "ip": h.host_ip, "name": h.host_fqdn or h.netbios_name or h.host_ip, "lobs": "", "msps": "",
                    "edr_status": status, "edr_detail": edr.get("hostname") or edr.get("platform_name") or "",
                    "edr_last_seen": edr.get("last_seen"), "exposed": 1 if h.internet_exposed else 0,
                    "exposure": "internet" if h.internet_exposed else ("internal" if h.internet_exposed is False else ""),
                    "node_type": h.node_type or "", "os": h.operating_system or h.software_version or "",
                    "in_inventory": 1, "aid": edr.get("device_id") or edr.get("aid"), "crit": 0, "high": 0,
                    "last_scan": h.last_scanned_at.isoformat() if h.last_scanned_at else None,
                    "owner": h.owner or "", "oem": h.oem or "", "criticality": h.criticality or "",
                    "asset_id": str(h.id)})
                lobs = {x for x in row["lobs"].split(", ") if x} | ({h.lob} if h.lob else set())
                msps = {x for x in row["msps"].split(", ") if x} | ({h.support_org} if h.support_org else set())
                row["lobs"], row["msps"] = ", ".join(sorted(lobs)), ", ".join(sorted(msps))
                by_id[h.id] = h.host_ip
            if by_id:
                sev = func.lower(VulnerabilityGroup.max_severity)
                q = (select(VulnerabilityGroupInstance.host_asset_id, sev,
                            func.count(func.distinct(VulnerabilityGroup.id)))
                     .join(VulnerabilityGroup, VulnerabilityGroup.id == VulnerabilityGroupInstance.vulnerability_group_id)
                     .where(VulnerabilityGroupInstance.host_asset_id.in_(list(by_id)),
                            VulnerabilityGroup.solution_status != "resolved",
                            sev.in_(("critical", "high")))
                     .group_by(VulnerabilityGroupInstance.host_asset_id, sev))
                for hid, level, n in s.execute(q):
                    key = "crit" if level == "critical" else "high"
                    out[by_id[hid]][key] += int(n or 0)
        finally:
            s.close()
        return out

    def known_ips(self, ips):
        from sqlalchemy import select

        from app.models.host_asset import HostAsset

        ips = sorted({str(i) for i in ips if i})
        known: set[str] = set()
        if not ips:
            return known
        s = self._session()
        try:
            for i in range(0, len(ips), 5000):
                chunk = ips[i:i + 5000]
                known |= {r for (r,) in s.execute(select(HostAsset.host_ip).where(HostAsset.host_ip.in_(chunk)))}
        finally:
            s.close()
        return known

    def summary(self):
        from sqlalchemy import func, select

        from app.models.host_asset import HostAsset

        s = self._session()
        try:
            n, exposed, edr = s.execute(select(
                func.count(HostAsset.id),
                func.count(HostAsset.id).filter(HostAsset.internet_exposed.is_(True)),
                func.count(HostAsset.id).filter(HostAsset.edr_installed.is_(True)))).one()
        finally:
            s.close()
        return {"connected": True, "file": "VulnManagement console", "tables": ["host_asset", "vulnerability_group"],
                "counts": {"assets": {"n": n, "exposed": exposed, "in_inv": n}, "edr": {"n": edr}}}


# ------------------------------------------------------------------ startup
def startup(background: bool = True) -> None:
    """Create or upgrade the EASM database and, unless background work is off, start its schedulers.
    Replaces server._startup: no first-run admin (the console signs people in), no SQLite console file."""
    global _started
    with _lock:
        if _started:
            return
        _started = True
    easm_db.init_db()
    easm_auth.prune_audit()
    console_link.install(ConsoleContext())
    server._prune_page_assets()
    server.integrations.ensure()
    server.attribution.ensure()
    if not background:
        return
    server.scanner.start_scheduler()
    server.integrations.start_scheduler()
    threading.Thread(target=server.sources.tool_status, daemon=True, name="easm-tool-probe-warmup").start()
    threading.Thread(target=lambda: (server._quiet(server.scanner.merge_duplicate_findings),
                                     server._quiet(server.sources.backfill_cves)),
                     daemon=True, name="easm-findings-upkeep").start()

    def _auto_push_loop():
        from . import vm_link
        import time
        while True:
            time.sleep(120)
            vm_link.auto_push_tick()

    threading.Thread(target=_auto_push_loop, daemon=True, name="easm-vm-auto-push").start()
