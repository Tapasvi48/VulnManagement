"""External ASM inside the console: the parts that tie it to Vulnerability Management.

1. Push to Vulnerability Management. Open EASM findings (the internet-facing vulnerabilities a scan found) go into
   the console's normal import pipeline (app.ingestion.importers.intake), one import per line of business, with
   source "easm". Each push is a *complete* result for policy "easm:external": every EASM host that maps to the LOB is
   in it, with its open findings (possibly none), so the console's lifecycle closes a finding once EASM no longer
   reports it as open, exactly as for a scanner import. Dedup, grouping, prioritization and ownership then work on
   these findings like on any other.

   Which LOB a host goes to, first match wins:
     a. the console inventory: an asset with the same IP (its LOB);
     b. the EASM asset's own LOB (set on the asset, or on the seed it was found from), matched to a LOB by name;
     c. the default LOB in the push settings.
   A host with none of these is left out and counted as "unmatched".

2. Shared configuration. The console-only EASM configuration that used to live in each browser (saved queries,
   reference lists, workflows, alert rules, exposure policies, report definitions, saved views, the tag library) is
   kept here, in the EASM database, so the whole team sees the same set.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.db.session import get_db

from . import db as easm_db

logger = logging.getLogger(__name__)
router = APIRouter()

SETTINGS_KEY = "easm_vm_push"
POLICY = "easm:external"
SOURCE = "easm"
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
OPEN_STATUSES = ("open", "in-progress")
DEFAULTS = {"enabled": False, "auto": False, "min_severity": "medium", "include_accepted": False, "default_lob": "",
            "last": None}
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_lock = threading.Lock()
# where run_ingestion opens its sessions (None = the console default); tests point it at their transaction
SESSION_FACTORY = None


# ------------------------------------------------------------------ settings
def _console_session():
    from app.db.session import SessionLocal

    return SessionLocal()


def get_config(db) -> dict:
    from app.settings_store import get_setting_json

    stored = get_setting_json(db, SETTINGS_KEY)
    return {**DEFAULTS, **(stored if isinstance(stored, dict) else {})}


def _save_config(db, cfg: dict) -> None:
    from app.settings_store import set_setting

    set_setting(db, SETTINGS_KEY, {k: cfg.get(k, v) for k, v in DEFAULTS.items()})


# ------------------------------------------------------------------ building the import
def _lob_maps(db):
    from app.models.line_of_business import LineOfBusiness

    lobs = db.query(LineOfBusiness).filter(LineOfBusiness.is_active.is_(True)).all()
    by_name = {lob.name.strip().lower(): lob for lob in lobs}
    by_id = {str(lob.id): lob for lob in lobs}
    return by_name, by_id


def _inventory_lob(db, ips: list[str]) -> dict[str, str]:
    """ip -> LOB name from the console inventory (first asset wins)."""
    from app.models.host_asset import HostAsset

    out: dict[str, str] = {}
    for i in range(0, len(ips), 5000):
        chunk = ips[i:i + 5000]
        for ip, lob in db.query(HostAsset.host_ip, HostAsset.lob).filter(HostAsset.host_ip.in_(chunk)).all():
            if ip and lob and ip not in out:
                out[ip] = lob
    return out


def _info_text(info) -> str:
    if not info:
        return ""
    if isinstance(info, str):
        try:
            info = json.loads(info)
        except ValueError:
            return info
    if isinstance(info, dict):
        parts = []
        for k in ("description", "matched", "matched_at", "evidence", "output", "extracted", "reference"):
            v = info.get(k)
            if v:
                parts.append(f"{k}: {v if isinstance(v, str) else json.dumps(v, default=str)}")
        return "\n".join(parts) or json.dumps(info, default=str)[:4000]
    return str(info)


def plan(db, cfg: dict | None = None) -> dict:
    """What a push would send: {lob_id: {"lob": name, "hosts": [Host]}} plus counts. Reads only."""
    from app.ingestion.importers.common import Finding, Host

    cfg = cfg or get_config(db)
    floor = SEV_RANK.get(str(cfg.get("min_severity") or "medium").lower(), 2)
    statuses = OPEN_STATUSES + (("accepted",) if cfg.get("include_accepted") else ())
    hosts = easm_db.rows("SELECT h.ip, h.hostname, h.os_guess, h.lob AS host_lob, t.lob AS target_lob "
                         "FROM hosts h LEFT JOIN targets t ON t.id = h.target_id WHERE COALESCE(h.up,1)=1")
    marks = ",".join("?" * len(statuses))
    vulns = easm_db.rows(f"SELECT v.*, p.proto, p.service FROM vulns v LEFT JOIN ports p ON p.ip=v.ip AND p.port=v.port "
                         f"WHERE v.status IN ({marks}) AND COALESCE(v.baselined,0)=0", list(statuses))
    by_ip: dict[str, list[dict]] = {}
    for v in vulns:
        if SEV_RANK.get(str(v.get("severity") or "").lower(), 0) < floor:
            continue
        by_ip.setdefault(v["ip"], []).append(v)

    by_name, by_id = _lob_maps(db)
    inv = _inventory_lob(db, [h["ip"] for h in hosts])
    default = by_id.get(str(cfg.get("default_lob") or ""))
    groups: dict[str, dict] = {}
    unmatched: list[str] = []
    via = {"inventory": 0, "asset": 0, "default": 0}
    findings = 0
    for h in hosts:
        ip = h["ip"]
        lob, how = None, None
        for name, kind in ((inv.get(ip), "inventory"), (h.get("host_lob"), "asset"), (h.get("target_lob"), "asset")):
            if name and by_name.get(str(name).strip().lower()):
                lob, how = by_name[str(name).strip().lower()], kind
                break
        if lob is None and default is not None:
            lob, how = default, "default"
        if lob is None:
            if by_ip.get(ip):
                unmatched.append(ip)
            continue
        via[how] += 1
        fs = []
        for v in by_ip.get(ip, []):
            vid = str(v.get("vuln_id") or v.get("name") or "finding")
            cves = sorted({c.upper() for c in _CVE.findall(f"{vid} {v.get('name') or ''}")})
            sev = SEV_RANK.get(str(v.get("severity") or "").lower(), 0)
            fs.append(Finding(
                plugin_id=f"easm:{vid}"[:64], name=str(v.get("name") or vid)[:500], severity=sev, cves=cves,
                cvss_v3=float(v["cvss"]) if v.get("cvss") not in (None, "") else None,
                port=str(v["port"]) if v.get("port") not in (None, "") else "0", protocol=v.get("proto") or "tcp",
                service=v.get("service") or None, family=f"External ASM ({v.get('source') or 'scan'})",
                description=_info_text(v.get("info")) or None, solution=v.get("remediation") or None,
                output=f"Found by External ASM ({v.get('source') or 'scan'}), first seen {v.get('first_seen') or '?'}, "
                       f"last seen {v.get('last_seen') or '?'}" + (" · in CISA KEV" if v.get("kev") else ""),
                exploit_available=True if v.get("kev") else None))
        findings += len(fs)
        g = groups.setdefault(str(lob.id), {"lob": lob.name, "lob_obj": lob, "hosts": []})
        g["hosts"].append(Host(ip=ip, fqdn=h.get("hostname") or None, os=h.get("os_guess") or None, findings=fs))
    return {"groups": groups, "unmatched": unmatched, "via": via, "findings": findings,
            "hosts": sum(len(g["hosts"]) for g in groups.values()), "min_severity": cfg.get("min_severity")}


def _summary(p: dict) -> dict:
    return {"lobs": [{"lob_id": k, "lob": g["lob"], "hosts": len(g["hosts"]),
                      "findings": sum(len(h.findings) for h in g["hosts"])} for k, g in p["groups"].items()],
            "hosts": p["hosts"], "findings": p["findings"], "unmatched": len(p["unmatched"]),
            "unmatched_sample": p["unmatched"][:20], "via": p["via"], "min_severity": p["min_severity"]}


def run_push(db, ctx=None, trigger: str = "manual") -> dict:
    """Sends the plan through the import pipeline, one complete import per LOB. Returns the summary."""
    from app.ingestion.importers import intake

    if not _lock.acquire(blocking=False):
        raise RuntimeError("A push to Vulnerability Management is already running")
    try:
        p = plan(db)
        out = _summary(p)
        imports = []
        total = len(p["groups"])
        for n, (lob_id, g) in enumerate(p["groups"].items(), 1):
            if ctx is not None:
                ctx.check_cancel()
                ctx.progress("importing", n - 1, total, detail=g["lob"], force=True)
            stamp = datetime.now(timezone.utc)
            scan = intake.ingest(db, g["hosts"], session_factory=SESSION_FACTORY, source=SOURCE, lob_id=g["lob_obj"].id,
                                 filename=f"External ASM {stamp:%Y-%m-%d %H:%M} UTC ({g['lob']})", complete=True,
                                 policy_name=POLICY, external_ref=f"easm-{stamp:%Y%m%d%H%M%S}", scan_timestamp=stamp)
            imports.append(intake.summary(scan, lob=g["lob"]))
        out["imports"] = imports
        out["at"] = datetime.now(timezone.utc).isoformat()
        out["trigger"] = trigger
        cfg = get_config(db)
        cfg["last"] = {k: out[k] for k in ("at", "trigger", "hosts", "findings", "unmatched")} | {
            "imports": len(imports), "failed": sum(1 for i in imports if i.get("status") != "complete")}
        _save_config(db, cfg)
        if ctx is not None:
            ctx.progress("done", total, total, force=True)
        return out
    finally:
        _lock.release()


# ------------------------------------------------------------------ automatic push after scans
_last_seen_scan = {"id": None}


def auto_push_tick() -> None:
    """Called from the console scheduler: pushes once after each newly finished EASM scan, when switched on."""
    db = _console_session()
    try:
        cfg = get_config(db)
        if not (cfg.get("enabled") and cfg.get("auto")):
            return
        row = easm_db.one("SELECT MAX(id) AS id FROM scans WHERE status='ok'")
        newest = row and row.get("id")
        if not newest:
            return
        if _last_seen_scan["id"] is None:
            last = (cfg.get("last") or {}).get("scan_id")
            _last_seen_scan["id"] = last
        if newest == _last_seen_scan["id"]:
            return
        _last_seen_scan["id"] = newest
        out = run_push(db, trigger=f"after scan #{newest}")
        cfg = get_config(db)
        if cfg.get("last"):
            cfg["last"]["scan_id"] = newest
            _save_config(db, cfg)
        logger.info("EASM auto push: %s findings on %s hosts", out["findings"], out["hosts"])
    except RuntimeError:
        pass
    except Exception:  # noqa: BLE001 - a failed push must not stop the scheduler
        logger.exception("EASM automatic push to Vulnerability Management failed")
    finally:
        db.close()


# ------------------------------------------------------------------ routes
def _role(request: Request) -> str:
    return (getattr(request.state, "principal", None) or {}).get("role") or ""


@router.get("/api/easm/vm/push")
def push_status(db: Session = Depends(get_db)):
    from app.jobs import find_active, job_out
    from app.models.line_of_business import LineOfBusiness

    cfg = get_config(db)
    lobs = [{"id": str(lob.id), "name": lob.name} for lob in
            db.query(LineOfBusiness).filter(LineOfBusiness.is_active.is_(True)).order_by(LineOfBusiness.sort_order, LineOfBusiness.name)]
    return {"config": cfg, "lobs": lobs, "job": job_out(find_active(db, "easm_vm_push"))}


@router.put("/api/easm/vm/push")
def push_config(data: dict = Body(default={}), db: Session = Depends(get_db)):
    cfg = get_config(db)
    for k in ("enabled", "auto", "include_accepted"):
        if k in data:
            cfg[k] = bool(data[k])
    if "min_severity" in data:
        sev = str(data["min_severity"] or "").lower()
        if sev not in SEV_RANK:
            raise HTTPException(400, "min_severity must be one of " + ", ".join(SEV_RANK))
        cfg["min_severity"] = sev
    if "default_lob" in data:
        lob = str(data["default_lob"] or "")
        if lob and lob not in _lob_maps(db)[1]:
            raise HTTPException(400, "Unknown line of business")
        cfg["default_lob"] = lob
    _save_config(db, cfg)
    return {"ok": True, "config": cfg}


@router.get("/api/easm/vm/preview")
def push_preview(db: Session = Depends(get_db)):
    return _summary(plan(db))


@router.post("/api/easm/vm/push")
def push_run(db: Session = Depends(get_db)):
    from app.jobs import find_active, job_out, start_job

    if not get_config(db).get("enabled"):
        raise HTTPException(409, "Turn on the push to Vulnerability Management first")
    if find_active(db, "easm_vm_push"):
        raise HTTPException(409, "A push to Vulnerability Management is already running")

    def work(ctx):
        try:
            return run_push(ctx.db, ctx)
        except RuntimeError as exc:
            raise ValueError(str(exc)) from exc

    job = start_job(db, "easm_vm_push", "External ASM → Vulnerability Management", work)
    return {"ok": True, "job": job_out(job)}


# ------------------------------------------------------------------ shared configuration
CONFIG_KEYS = ("queries", "reflists", "workflows", "rules", "exposurePolicies", "reports", "views", "tags",
               "integrations", "remediation")
_CONFIG_MAX = 2_000_000


def _ensure_table() -> None:
    easm_db.get_conn().execute("CREATE TABLE IF NOT EXISTS console_config (key TEXT PRIMARY KEY, value TEXT, "
                               "updated_at TEXT, updated_by TEXT)")


@router.get("/api/easm/config")
def config_all():
    _ensure_table()
    out = {}
    for r in easm_db.rows("SELECT key, value, updated_at, updated_by FROM console_config"):
        try:
            out[r["key"]] = {"value": json.loads(r["value"]), "updated_at": r["updated_at"], "updated_by": r["updated_by"]}
        except ValueError:
            continue
    return {"keys": list(CONFIG_KEYS), "values": out}


@router.put("/api/easm/config/{key}")
def config_put(request: Request, key: str, data: dict = Body(...)):
    if key not in CONFIG_KEYS:
        raise HTTPException(404, "Unknown configuration key")
    text = json.dumps(data.get("value"), default=str)
    if len(text) > _CONFIG_MAX:
        raise HTTPException(413, "That configuration is too large to save")
    _ensure_table()
    who = (getattr(request.state, "principal", None) or {}).get("username") or "console"
    at = easm_db.iso()
    easm_db.get_conn().execute(
        "INSERT INTO console_config(key, value, updated_at, updated_by) VALUES (?,?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
        (key, text, at, who))
    request.state.audit_target = f"shared configuration: {key}"
    return {"ok": True, "updated_at": at}
