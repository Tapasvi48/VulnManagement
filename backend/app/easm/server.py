"""External ASM — a standalone web app (own backend, own SQLite DB, own port) for scanning the external IP
space you add, baselining it and alerting on drift (new open port, new vulnerability, expiring certificate).

Run:  easm/run.sh         (or  uvicorn easm.server:app --port 8770)
It serves its API under /api/easm/* and the single-page UI from easm/static/.

Asset context (optional, read-only): set `console_db` in Settings to the main console's SQLite file and each discovered IP
is matched to what that console knows (LOB, MSP, EDR status) without ever writing to it. Off by default; this site never
reaches internal assets — it only scans the external scope you add."""
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import attribution, auth, console_link, db, evidence, integrations, intel, ml, notify, policy, remote, scanner, sources

# findings counted as confirmed: measured by an active engine. Passive-only claims stay visible but out of counts/scores.
CONF = evidence.counted_sql("source")
from .cache import cached_call

app = FastAPI(title="External ASM")
# outside integrations (ticketing, SIEM export, scheduled export/report) and the attribution review queue
app.include_router(integrations.router)
app.include_router(attribution.router)


# ------------------------------------------------------------------ security headers + optional API token
_API_TOKEN = os.environ.get("EASM_API_TOKEN", "").strip()
_CSP = ("default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdnjs.cloudflare.com https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://unpkg.com https://cdnjs.cloudflare.com; "
        "font-src 'self' https://fonts.gstatic.com https://unpkg.com data:; "
        "img-src 'self' data: blob: https:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")


@app.middleware("http")
async def _security_headers(request, call_next):
    """Headers every response carries: no MIME sniffing, no framing (clickjacking), no referrer leaks."""
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if not request.url.path.startswith("/api/"):
        # the console's own scripts and styles plus the CDNs it loads; anything else is blocked once enforced
        resp.headers.setdefault("Content-Security-Policy", _CSP)
    return resp


@app.middleware("http")
async def _api_token(request, call_next):
    """Sign-in, roles, CSRF and the audit log (easm/auth.py). Every /api/ call needs a session cookie or, for
    automation, `Authorization: Bearer <EASM_API_TOKEN>` when that variable is set."""
    return await auth.middleware(request, call_next)


app.include_router(auth.router)

ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(ROOT, "static")


@app.middleware("http")
async def _static_no_cache(request: Request, call_next):
    """The SPA is under active iteration — always revalidate index.html and app.js so a returning
    browser never renders a stale shell (assets still get 304s via ETag, so this stays cheap)."""
    resp = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.on_event("startup")
def _startup():
    db.init_db()
    auth.bootstrap()     # first run: create the admin (EASM_ADMIN_USER / EASM_ADMIN_PASSWORD or a one-time password)
    auth.prune_audit()
    if os.environ.get("EASM_CONSOLE_DB"):
        db.set_settings({"console_db": os.environ["EASM_CONSOLE_DB"]})
    _prune_page_assets()
    scanner.start_scheduler()
    integrations.ensure()
    attribution.ensure()
    integrations.start_scheduler()
    # probe the installed tools once now, in the background, so the first Settings / Connectors view after a restart
    # reads the cache instead of paying ~30 version probes while a scan competes for the CPU
    threading.Thread(target=sources.tool_status, daemon=True, name="tool-probe-warmup").start()
    threading.Thread(target=lambda: (_quiet(scanner.merge_duplicate_findings), _quiet(sources.backfill_cves)), daemon=True,
                     name="findings-upkeep").start()


# ------------------------------------------------------------------ asset context from the main console (read-only)
def _console_assets(ips):
    """Everything the main console knows about a set of IPs, read-only: inventory (LOB / MSP / node type / OS),
    EDR state plus CrowdStrike detections & Spotlight findings, and communication-matrix rules that expose the IP.
    Each block obeys its Settings toggle (ctx_inventory / ctx_matrix / ctx_detections). Returns {ip: {...}} or {}."""
    s = db.get_settings()
    if console_link.active():   # embedded in the console: ask it directly
        if not ips:
            return {}
        try:
            out = console_link.PROVIDER.assets(sorted({i for i in ips if i})[:500]) or {}
        except Exception as e:  # noqa: BLE001 - context is optional, never take a page down
            print(f"[easm] console context failed: {e}", flush=True)
            return {}
        if s.get("ctx_inventory", "1") != "1":
            for v in out.values():
                for k in ("lobs", "msps", "node_type", "os", "in_inventory"):
                    v.pop(k, None)
        return out
    path = s.get("console_db") or os.environ.get("EASM_CONSOLE_DB", "")
    if not path or not os.path.exists(path) or not ips:
        return {}
    ips = sorted({i for i in ips if i})[:200]
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        c.row_factory = sqlite3.Row
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    except sqlite3.Error:
        return {}
    out = {}
    qs = ",".join("?" * len(ips))
    try:
        cols = "ip, name, lobs, msps, edr_status, edr_detail, edr_last_seen, exposed, exposure, node_type, os, in_inventory, aid, crit, high, last_scan"
        if "asset_registry" in tables:
            for r in c.execute(f"SELECT {cols} FROM asset_registry WHERE ip IN ({qs})", ips):
                out[r["ip"]] = dict(r)
        # EDR: detections + Spotlight per agent (aid), only when the console context is switched on
        if s.get("ctx_detections", "1") == "1" and out and "detections" in tables:
            aids = sorted({v.get("aid") for v in out.values() if v.get("aid")})
            if aids:
                aqs = ",".join("?" * len(aids))
                det = {r["aid"]: dict(r) for r in c.execute(
                    f"""SELECT aid, COUNT(*) total, SUM(severity IN ('Critical','critical','High','high')) severe,
                        MAX(created_at) last_at FROM detections WHERE aid IN ({aqs}) GROUP BY aid""", aids)}
                spot = {}
                if "spotlight_vulns" in tables:
                    spot = {r["aid"]: r["n"] for r in c.execute(
                        f"""SELECT aid, COUNT(*) n FROM spotlight_vulns
                            WHERE status IN ('open','reopened','in_progress') AND aid IN ({aqs}) GROUP BY aid""", aids)}
                for v in out.values():
                    if v.get("aid"):
                        v["detections"] = det.get(v["aid"])
                        v["spotlight"] = spot.get(v["aid"], 0)
        # communication matrix: which rules publish / NAT this IP (inbound internet rules flagged)
        if s.get("ctx_matrix", "1") == "1" and out and "comm_rules" in tables:
            for ip in list(out):
                n = c.execute("""SELECT COUNT(*) n, SUM(COALESCE(inbound_internet,0)) inbound FROM comm_rules
                                 WHERE src=? OR dst=? OR src_nat=? OR dst_nat=? OR src LIKE ? OR dst LIKE ?""",
                              (ip, ip, ip, ip, f"%{ip}%", f"%{ip}%")).fetchone()
                if n and n["n"]:
                    out[ip]["matrix"] = {"rules": n["n"], "inbound": n["inbound"] or 0}
    except sqlite3.Error:
        pass
    finally:
        c.close()
    if s.get("ctx_inventory", "1") != "1":  # inventory context switched off: keep only EDR / matrix facts
        for v in out.values():
            for k in ("lobs", "msps", "node_type", "os", "in_inventory"):
                v.pop(k, None)
    return out


def _context_summary():
    """What the console context currently offers — counts shown on the Settings page."""
    s = db.get_settings()
    return sources.context_summary(s)


def _int_param(v, default, lo, hi):
    """Query/body integer with bounds; junk ("abc", "1e9", None) falls back instead of raising a 500."""
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


PAGE_SIZE_MAX = 10000


def _paged(sql, params, p, order, count=None, count_params=None):
    page = _int_param(p.get("page"), 1, 1, 10_000_000)
    # default page size stays small; callers that need the full set (client-side tables) may request up to
    # PAGE_SIZE_MAX. `total` is always returned, so a client can tell when a page was truncated by the cap.
    size = _int_param(p.get("size"), 50, 1, PAGE_SIZE_MAX)
    # A caller may pass a cheaper COUNT that does not evaluate per-row correlated projections. On a million-host
    # table `COUNT(*) FROM (SELECT six subqueries ...)` is the difference between an index walk and a full join.
    cparams = count_params if count_params is not None else params
    total = db.get_conn().execute(count or f"SELECT COUNT(*) FROM ({sql})", cparams).fetchone()[0]
    rows = db.rows(f"{sql} ORDER BY {order} LIMIT ? OFFSET ?", list(params) + [size, (page - 1) * size])
    return {"total": total, "rows": rows, "page": page, "size": size}


# ------------------------------------------------------------------ evidence
def _annotate_evidence(rows):
    """Tag every record with its evidence class so the UI can separate what we measured from what a
    third-party database claims about us. `engines` is the normalized token list, `evidence` is
    active | passive | unverified. Returns the same row dicts, mutated."""
    for r in rows:
        r["engines"] = evidence.tokens(r.get("source"))
        r["evidence"] = evidence.classify(r.get("source"))
    return rows


def _evidence_clause(p, column):
    """Optional `?evidence=active|passive|unverified` filter for a `source` column."""
    kind = str(p.get("evidence") or "").strip().lower()
    if kind in ("active", "passive", "unverified"):
        sql, params = evidence.clause(column, kind)
        return sql, params
    return None, []


# ------------------------------------------------------------------ dashboard
def _scan_tool_status():
    """sources.tool_status() for the machines that actually scan: this container, or — on a remote-only console,
    which has no scan tools of its own — the tools its registered scanners report (path = "on <scanner>")."""
    st = sources.tool_status()
    if not scanner.remote_only():
        return st
    seen, idle = {}, {}
    for n in remote.list_nodes():
        for b in n.get("tools") or []:
            (seen if n["online"] else idle).setdefault(b, set()).add(n["name"])
    out = {}
    for t in sources.TOOLS:
        names = sorted(set().union(*[seen.get(b, set()) for b in t["bins"]]))
        off = sorted(set().union(*[idle.get(b, set()) for b in t["bins"]]) - set(names))
        # only a scanner that is online right now can run the tool; one reported by an offline scanner is not usable
        out[t["key"]] = {**(st.get(t["key"]) or {}), "found": bool(names), "version": "", "offline_on": off,
                         "path": ("on " + ", ".join(names)) if names else (("on " + ", ".join(off) + " (offline)") if off else "")}
    return out


def _tool_flags():
    """{engine: installed?} from the resolver (so a same-named Python script is never mistaken for the real tool)."""
    return {k: bool(v.get("found")) for k, v in _scan_tool_status().items()}


def _asset_totals():
    """EASM asset discovery totals, incl. shadow IT (live hosts not in the main console inventory, when connected)."""
    hosts_up = db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"]
    domains = db.one("""SELECT (SELECT COUNT(*) FROM targets WHERE kind='host')
                        + (SELECT COUNT(DISTINCT hostname) FROM hosts WHERE COALESCE(hostname,'')<>'') n""")["n"]
    apis = db.one("""SELECT COUNT(*) n FROM web WHERE LOWER(COALESCE(title,'')) LIKE '%api%'
                     OR LOWER(COALESCE(tech,'')) LIKE '%swagger%' OR LOWER(COALESCE(tech,'')) LIKE '%graphql%'
                     OR LOWER(COALESCE(url,'')) LIKE '%/api%'""")["n"]
    shadow = None  # hosts discovered that are NOT in the main console inventory = unapproved / shadow IT
    path = db.get_settings().get("console_db") or os.environ.get("EASM_CONSOLE_DB", "")
    if console_link.active():
        try:
            up = [r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE up=1")]
            known = console_link.PROVIDER.known_ips(up)
            shadow = sum(1 for ip in up if ip not in known)
        except Exception:  # noqa: BLE001
            shadow = None
    elif path and os.path.exists(path):
        try:
            uri = f"file:{path}?mode=ro"
            cc = sqlite3.connect(uri, uri=True, timeout=5)
            known = {r[0] for r in cc.execute("SELECT ip FROM asset_registry")}
            cc.close()
            if len(known) < 2_000_000:
                shadow = sum(1 for r in db.rows("SELECT ip FROM hosts WHERE up=1") if r["ip"] not in known)
        except sqlite3.Error:
            shadow = None
    return {"assets": hosts_up, "domains": domains, "exposed_ips": hosts_up, "apis": apis,
            "web": db.one("SELECT COUNT(*) n FROM web")["n"], "shadow_it": shadow,
            "identities": db.one("SELECT COUNT(DISTINCT value) n FROM (SELECT value FROM identities UNION SELECT account FROM leaked_creds)")["n"]}


def _tls_stats():
    """TLS certificate buckets from the stored per-port TLS detail (days_left)."""
    import json as _j
    out = {"expired": 0, "month": 0, "quarter": 0, "healthy": 0, "total": 0}
    for r in db.rows("SELECT tls FROM ports WHERE state='open' AND tls IS NOT NULL"):
        try:
            dl = (_j.loads(r["tls"]) or {}).get("days_left")
        except ValueError:
            continue
        if dl is None:
            continue
        out["total"] += 1
        out["expired" if dl < 0 else "month" if dl <= 30 else "quarter" if dl <= 90 else "healthy"] += 1
    return out


def _posture_trend():
    """Posture score + direction, from the two most recent finished scans (fewer serious findings = improving)."""
    sc = db.rows("""SELECT vulns_found, ports_found FROM scans WHERE status IN ('ok','error') ORDER BY id DESC LIMIT 2""")
    cur = db.one(f"""SELECT SUM(severity='critical')*8 + SUM(severity='high')*3 + SUM(kev=1)*6 s FROM vulns WHERE status='open' AND {CONF}""")["s"] or 0
    raw = cur + db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND risk>=80")["n"] * 1.5
    now_score = int(round(100 * (1 - math.exp(-raw / 160)))) if raw else 4
    trend = "flat"
    if len(sc) == 2:
        d = (sc[0]["vulns_found"] or 0) - (sc[1]["vulns_found"] or 0)
        trend = "degrading" if d > 0 else "improving" if d < 0 else "flat"
    return {"score": now_score, "trend": trend}


@app.get("/api/easm/graph")
def graph():
    """Outside-in discovery map: org → your targets → live hosts (top by risk) → their riskiest service."""
    targets = db.rows("SELECT id, label, value, kind FROM targets WHERE enabled=1 ORDER BY id")
    counts = {r["target_id"]: r["n"] for r in db.rows("SELECT target_id, COUNT(*) n FROM hosts WHERE up=1 GROUP BY target_id")}
    cap = 220
    hosts = db.rows("""SELECT ip, target_id, risk, open_ports, hostname FROM hosts WHERE up=1 ORDER BY risk DESC, open_ports DESC LIMIT ?""", (cap,))
    top_svc = {}
    for r in db.rows("""SELECT ip, service, product, port, risk FROM ports WHERE state='open' AND risk>=60
                        GROUP BY ip ORDER BY risk DESC"""):
        top_svc.setdefault(r["ip"], f"{r['service'] or r['port']}")
    for h in hosts:
        h["svc"] = top_svc.get(h["ip"], "")
        h["telco"] = bool(db.one("SELECT 1 FROM vulns WHERE ip=? AND category='Telecom exposure' AND status='open' LIMIT 1", (h["ip"],)))
    return {"targets": [{**t, "host_count": counts.get(t["id"], 0)} for t in targets], "hosts": hosts,
            "total_hosts": db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"], "shown": len(hosts)}


_OV_CACHE = {"at": 0.0, "data": None}


def _delta_stats():
    # "What changed since the accepted baseline" — new ports/vulns/hosts still flagged baselined=0,
    # plus the running total of logged deviations. Drives the dashboard delta row.
    cut7 = db.iso(db.now() - timedelta(days=7))
    return {
        "new_ports": db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND baselined=0")["n"],
        "new_vulns": db.one("SELECT COUNT(*) n FROM vulns WHERE status='open' AND baselined=0")["n"],
        "new_hosts": db.one("SELECT COUNT(*) n FROM hosts WHERE up=1 AND first_seen>=?", (cut7,))["n"],
        "closed_ports": db.one("SELECT COUNT(*) n FROM changes WHERE kind='closed_port'")["n"],
        "changes_7d": db.one("SELECT COUNT(*) n FROM changes WHERE at>=?", (cut7,))["n"],
        "by_source": db.rows("SELECT COALESCE(NULLIF(source,''),'unknown') source, COUNT(*) n FROM ports WHERE state='open' GROUP BY source ORDER BY n DESC"),
        "vulns_by_source": db.rows("SELECT COALESCE(NULLIF(source,''),'unknown') source, COUNT(*) n FROM vulns WHERE status='open' GROUP BY source ORDER BY n DESC"),
    }


def _surface_split():
    # external vs internal attack surface, same shape so the overview can render both cards identically
    def part(surf):
        like = "external" if surf == "external" else "internal"
        return {
            "targets": db.one("SELECT COUNT(*) n FROM targets WHERE enabled=1 AND surface=?", (like,))["n"],
            "hosts": db.one("""SELECT COUNT(*) n FROM hosts h LEFT JOIN targets t ON t.id=h.target_id
                                WHERE h.up=1 AND COALESCE(NULLIF(t.surface,''),'external')=?""", (like,))["n"],
            "open_ports": db.one("""SELECT COUNT(*) n FROM ports p JOIN hosts h ON h.ip=p.ip
                                     LEFT JOIN targets t ON t.id=h.target_id
                                     WHERE p.state='open' AND COALESCE(NULLIF(t.surface,''),'external')=?""", (like,))["n"],
            "vulns": db.one("""SELECT COUNT(*) n FROM vulns v JOIN hosts h ON h.ip=v.ip
                               LEFT JOIN targets t ON t.id=h.target_id
                               WHERE v.status='open' AND v.vuln_id NOT LIKE 'telco-exposure-%'
                               AND COALESCE(NULLIF(t.surface,''),'external')=?""", (like,))["n"],
        }
    return {"external": part("external"), "internal": part("internal")}


_EDR_ACTIVE = ("active", "online", "installed", "connected", "healthy")


def _edr_summary(cap=500):
    """EDR coverage of the discovered surface from the console inventory: which up hosts have no (or an offline) agent.
    {configured, total, protected, missing, rows:[{ip,hostname,risk,edr_status}]} — rows powers the 'EDR missing' section."""
    out = {"configured": False, "total": 0, "protected": 0, "missing": 0, "rows": []}
    s = db.get_settings()
    path = s.get("console_db") or os.environ.get("EASM_CONSOLE_DB", "")
    if not console_link.active() and (not path or not os.path.exists(path)):
        return out
    hosts = db.rows("SELECT ip, hostname, risk FROM hosts WHERE up=1 ORDER BY risk DESC, ip LIMIT ?", (cap,))
    if not hosts:
        return out
    out.update(total=len(hosts), configured=True)
    known = {}
    if console_link.active():
        try:
            ctx = console_link.PROVIDER.assets([h["ip"] for h in hosts]) or {}
        except Exception:  # noqa: BLE001
            ctx = {}
        known = {ip: v.get("edr_status") or "" for ip, v in ctx.items()}
    else:
        try:
            c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
            c.row_factory = sqlite3.Row
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "asset_registry" not in tables:
                c.close()
                return out
            qs = ",".join("?" * len(hosts))
            for r in c.execute(f"SELECT ip, name, edr_status FROM asset_registry WHERE ip IN ({qs})", [h["ip"] for h in hosts]):
                known[r["ip"]] = r["edr_status"] or ""
            c.close()
        except sqlite3.Error:
            return out
    for h in hosts:
        st = str(known.get(h["ip"], "")).lower()
        if st in _EDR_ACTIVE:
            out["protected"] += 1
        else:
            out["missing"] += 1
            if len(out["rows"]) < 50:
                out["rows"].append({"ip": h["ip"], "hostname": h["hostname"], "risk": h["risk"],
                                    "edr_status": known.get(h["ip"], "not in inventory")})
    return out


def _scan_queue():
    # Per-target scan posture so the console can show who is running / pending / never scanned.
    running = {j.get("target_id"): j for j in scanner.jobs_snapshot() if j.get("running") and j.get("target_id")}
    for r in db.rows("SELECT target_id, status, progress FROM remote_jobs WHERE status IN ('queued','running') AND target_id IS NOT NULL"):
        try:
            phase = (json.loads(r.get("progress") or "{}").get("phase") or ("remote scan" if r["status"] == "running" else "waiting for scanner"))
        except (TypeError, ValueError):
            phase = "remote scan"
        running.setdefault(r["target_id"], {"phase": phase, "remote": True})
    rows = db.rows("""SELECT t.id, t.label, t.value, t.profile, t.enabled, t.schedule_minutes, t.last_scan_at, t.scanner_id,
                      (SELECT s.status FROM scans s WHERE s.target_id=t.id ORDER BY s.id DESC LIMIT 1) last_scan_status,
                      (SELECT s.id FROM scans s WHERE s.target_id=t.id ORDER BY s.id DESC LIMIT 1) last_scan_id
                      FROM targets t ORDER BY t.id DESC""")
    out = []
    for t in rows:
        job = running.get(t["id"])
        if job:
            st, phase = "running", (job.get("phase") or "scanning")
        elif not t["last_scan_at"]:
            st, phase = "pending", "never scanned"
        elif t["schedule_minutes"] and t["enabled"]:
            st, phase = "scheduled", "recurring"
        else:
            st, phase = "idle", "manual"
        row = {**{k: t[k] for k in ("id", "label", "value", "profile", "enabled", "schedule_minutes",
                                    "last_scan_at", "last_scan_status", "last_scan_id", "scanner_id")},
               "status": st, "phase": phase,
               "recurring": bool(t["schedule_minutes"] and t["enabled"])}
        if job:
            row.update({"overall": job.get("overall"), "eta": job.get("eta"),
                        "mode": job.get("mode"), "started_at": job.get("started_at"), "job_id": job.get("job_id")})
        out.append(row)
    counts = {"running": 0, "pending": 0, "scheduled": 0, "idle": 0, "blocked": 0}
    for r in out:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"targets": out, "counts": counts}


@app.get("/api/easm/model/coverage")
def model_coverage():
    """How complete and how well correlated each unified-model object type is, measured from the rows we hold —
    the connector panel shows these instead of invented scores. Completeness = share of objects whose identifying
    properties are filled; correlation = share that link to an object of another type."""
    def pct(num, den):
        return round(100.0 * num / den) if den else 0

    def frac(num, den):
        return round(num / den, 2) if den else 0.0

    hosts = db.one("SELECT COUNT(*) n FROM hosts")["n"]
    host_named = db.one("SELECT COUNT(*) n FROM hosts WHERE COALESCE(hostname,'')<>''")["n"]
    host_owned = db.one("SELECT COUNT(*) n FROM hosts WHERE COALESCE(asn,'')<>'' AND COALESCE(org,'')<>''")["n"]
    host_ports = db.one("SELECT COUNT(DISTINCT p.ip) n FROM ports p JOIN hosts h ON h.ip=p.ip WHERE p.state='open'")["n"]
    ports = db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"]
    port_serv = db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND COALESCE(service,'')<>''")["n"]
    port_known_host = db.one("SELECT COUNT(*) n FROM ports p JOIN hosts h ON h.ip=p.ip WHERE p.state='open'")["n"]
    certs = db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND tls IS NOT NULL AND tls<>'' AND tls<>'{}'")["n"]
    cert_full = db.one("""SELECT COUNT(*) n FROM ports WHERE state='open' AND tls IS NOT NULL AND tls NOT IN ('','{}')
                          AND tls LIKE '%subject%' AND tls LIKE '%issuer%' AND tls LIKE '%expires%'""")["n"]
    vulns = db.one("SELECT COUNT(*) n FROM vulns WHERE status='open'")["n"]
    vuln_scored = db.one("SELECT COUNT(*) n FROM vulns WHERE status='open' AND (COALESCE(cvss,0)>0 OR COALESCE(severity,'')<>'')")["n"]
    vuln_linked = db.one("SELECT COUNT(*) n FROM vulns v JOIN hosts h ON h.ip=v.ip WHERE v.status='open'")["n"]
    doms = db.one("SELECT COUNT(*) n FROM targets WHERE kind='host' AND enabled=1")["n"]
    dom_scanned = db.one("SELECT COUNT(*) n FROM targets WHERE kind='host' AND enabled=1 AND COALESCE(last_scan_at,'')<>''")["n"]
    dom_resolved = db.one("SELECT COUNT(DISTINCT target_id) n FROM hosts WHERE target_id IN (SELECT id FROM targets WHERE kind='host')")["n"]
    idents = db.one("SELECT COUNT(DISTINCT value) n FROM (SELECT value FROM identities UNION SELECT account FROM leaked_creds)")["n"]
    idents_src = db.one("SELECT COUNT(*) n FROM identities WHERE COALESCE(source,'')<>''")["n"]
    return {"rows": {
        "Machine": {"total": hosts, "completeness": pct(host_owned, hosts), "correlation": frac(host_ports, hosts),
                    "note": "completeness = owner (ASN + registrant) filled · correlation = has at least one open port"},
        "IpAddress": {"total": hosts, "completeness": pct(host_named, hosts), "correlation": frac(host_owned, hosts),
                      "note": "completeness = reverse DNS recorded · correlation = resolved to an ASN and registrant"},
        "NetworkService": {"total": ports, "completeness": pct(port_serv, ports), "correlation": frac(port_known_host, ports),
                           "note": "completeness = service identified · correlation = belongs to a known host"},
        "Certificate": {"total": certs, "completeness": pct(cert_full, certs), "correlation": 1.0 if certs else 0.0,
                        "note": "completeness = subject, issuer and validity read · every certificate binds to a port"},
        "Vulnerability": {"total": vulns, "completeness": pct(vuln_scored, vulns), "correlation": frac(vuln_linked, vulns),
                          "note": "completeness = severity or CVSS present · correlation = reported against a known host"},
        "Domain": {"total": doms, "completeness": pct(dom_scanned, doms), "correlation": frac(dom_resolved, doms),
                   "note": "completeness = scanned at least once · correlation = resolves to a live host"},
        "User": {"total": idents, "completeness": pct(idents_src, idents), "correlation": 0.0,
                 "note": "completeness = collected with a named source · no asset link exists without a directory integration"},
    }}


@app.get("/api/easm/overview")
def overview():
    # the dashboard polls this every few seconds; a short TTL cache keeps it cheap on a lakhs-of-rows database.
    import time as _t
    if not scanner.any_running() and not db.one("SELECT 1 FROM remote_jobs WHERE status IN ('queued','running','ingesting') LIMIT 1") and _OV_CACHE["data"] and _t.time() - _OV_CACHE["at"] < 4:
        return _OV_CACHE["data"]
    o = _overview_build()
    _OV_CACHE.update(at=_t.time(), data=o)
    return o


def _evidence_rollup():
    """Surface size split by evidence class: what an active scan measured versus what a third-party
    database merely claims. Drives the 'confirmed / unverified' framing across the UI."""
    out = {}
    # claimed ports are the passive side of the split: they are shown as claims, never counted as measured open ports
    for key, sql in (("ports", "SELECT source FROM ports WHERE state IN ('open','claimed')"),
                     ("vulns", "SELECT source FROM vulns WHERE status='open' AND vuln_id NOT LIKE 'telco-exposure-%'"),
                     ("web", "SELECT source FROM web")):
        out[key] = evidence.summary(db.rows(sql))
    act_sql, act_prm = evidence.clause("p.source", "active")
    pas_sql, pas_prm = evidence.clause("p.source", "passive")
    confirmed = db.one(f"SELECT COUNT(DISTINCT p.ip) n FROM ports p WHERE p.state='open' AND ({act_sql})", act_prm)["n"]
    intel_only = db.one(f"""SELECT COUNT(DISTINCT p.ip) n FROM ports p WHERE p.state IN ('open','claimed') AND ({pas_sql})
                            AND p.ip NOT IN (SELECT DISTINCT p2.ip FROM ports p2 WHERE p2.state='open' AND ({act_sql}))""",
                        pas_prm + act_prm)["n"]
    out["hosts"] = {"active": confirmed, "passive": intel_only, "unverified": 0}
    return out


def _overview_build():
    cut7 = db.iso(db.now() - timedelta(days=7))
    o = {
        "targets": db.one("SELECT COUNT(*) n, SUM(enabled) enabled FROM targets"),
        "hosts_up": db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"],
        "open_ports": db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"],
        "risky_ports": db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND risk>=80")["n"],
        # The dashboard counts every open finding, exactly like the Vulnerabilities page; `confirmed` is the
        # active-engine subset, so the two numbers can never disagree again (they used to: the dashboard applied
        # the CONF predicate and the findings page did not, showing 10 vs 202 on the same database).
        "vulns": db.one(f"""SELECT COUNT(*) total, SUM(CASE WHEN {CONF} THEN 1 ELSE 0 END) confirmed,
                           SUM(severity='critical') critical, SUM(severity='high') high,
                           SUM(severity='medium') medium, SUM(severity='low') low,
                           SUM(severity IN ('info','unknown')) info, SUM(kev=1) kev
                           FROM vulns WHERE status='open' AND vuln_id NOT LIKE 'telco-exposure-%'"""),
        "web": db.one("SELECT COUNT(*) n FROM web")["n"],
        "evidence": _evidence_rollup(),
        "tls_stats": _tls_stats(),
        # A domain seed owns no host row when the same address was last scanned under an IP seed, so match the
        # host's target_id OR its hostname (exact / sub-domain). COUNT(DISTINCT ip) keeps a host from being
        # counted twice when both conditions are true.
        "by_target": db.rows("""SELECT t.label, t.value,
                                (SELECT COUNT(DISTINCT h.ip) FROM hosts h WHERE h.up=1 AND (
                                    h.target_id=t.id
                                    OR LOWER(COALESCE(h.hostname,''))=LOWER(t.value)
                                    OR LOWER(COALESCE(h.hostname,'')) LIKE '%.'||LOWER(t.value))) hosts,
                                COALESCE((SELECT MAX(h.risk) FROM hosts h WHERE h.up=1 AND (
                                    h.target_id=t.id OR LOWER(COALESCE(h.hostname,''))=LOWER(t.value)
                                    OR LOWER(COALESCE(h.hostname,'')) LIKE '%.'||LOWER(t.value))),0) top_risk,
                                COALESCE((SELECT SUM(h.open_ports) FROM hosts h WHERE h.up=1 AND (
                                    h.target_id=t.id OR LOWER(COALESCE(h.hostname,''))=LOWER(t.value)
                                    OR LOWER(COALESCE(h.hostname,'')) LIKE '%.'||LOWER(t.value))),0) ports
                                FROM targets t WHERE t.enabled=1 ORDER BY hosts DESC LIMIT 8"""),
        "by_asn": db.rows("""SELECT COALESCE(NULLIF(asn,''),'—') asn, COALESCE(NULLIF(asn_holder,''),'Unknown network') holder,
                             COUNT(*) hosts, COALESCE(MAX(risk),0) top_risk, COALESCE(SUM(open_ports),0) ports
                             FROM hosts WHERE up=1 GROUP BY asn ORDER BY hosts DESC LIMIT 10"""),
        "by_owner": db.rows("""SELECT COALESCE(NULLIF(org,''),COALESCE(NULLIF(asn_holder,''),'Unknown')) org,
                              COALESCE(NULLIF(country,''),'') country, COUNT(*) hosts, COALESCE(MAX(risk),0) top_risk
                              FROM hosts WHERE up=1 GROUP BY org ORDER BY hosts DESC LIMIT 10"""),
        "categories": db.rows("""SELECT COALESCE(NULLIF(category,''),'Other') category, COUNT(*) n FROM vulns WHERE status='open' AND vuln_id NOT LIKE 'telco-exposure-%' GROUP BY 1 ORDER BY n DESC"""),
        "top_cves": db.rows("""SELECT vuln_id, name, severity, cvss, kev, epss, COUNT(*) hosts FROM vulns WHERE status='open' AND vuln_id LIKE 'CVE-%'
                               GROUP BY vuln_id ORDER BY kev DESC, CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 ELSE 1 END DESC LIMIT 8"""),
        "tls_grades": db.rows("SELECT COALESCE(tls_grade,'?') grade, COUNT(*) n FROM web WHERE tls_grade IS NOT NULL GROUP BY tls_grade"),
        "alerts_open": db.one("SELECT COUNT(*) n FROM alerts WHERE status='open'")["n"],
        "telecom": db.one("""SELECT COUNT(*) exposures, COUNT(DISTINCT ip) hosts, SUM(severity='critical') critical
                             FROM vulns WHERE status='open' AND category='Telecom exposure'"""),
        "assets": _asset_totals(),
        "posture": _posture_trend(),
        "critical_feed": db.rows("""SELECT v.ip, v.port, v.name, v.severity, v.category, v.kev, v.first_seen FROM vulns v
                             WHERE v.status='open' AND v.vuln_id NOT LIKE 'telco-exposure-%' AND (v.severity='critical' OR v.kev=1) ORDER BY v.first_seen DESC LIMIT 6"""),
        "changes_7d": db.one("SELECT COUNT(*) n FROM changes WHERE at>=?", (cut7,))["n"],
        "delta": _delta_stats(),
        "surfaces": _surface_split(),
        "edr": _edr_summary(),
        "scan_queue": _scan_queue(),
        "last_scan": db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1"),
        "scanning": scanner.any_running() or bool(db.one("SELECT 1 FROM remote_jobs WHERE status IN ('queued','running') LIMIT 1")),
        "tools": _tool_flags(),
        "top_risky": db.rows("""SELECT ip, port, proto, service, product, version, risk FROM ports WHERE state='open' ORDER BY risk DESC, ip LIMIT 10"""),
        "recent_alerts": db.rows("SELECT * FROM alerts WHERE status='open' ORDER BY id DESC LIMIT 8"),
        "port_dist": db.rows("""SELECT port, service, COUNT(*) n FROM ports WHERE state='open' GROUP BY port ORDER BY n DESC LIMIT 12"""),
        "scan_history": db.rows("SELECT id, started_at, ips_up, ports_found, vulns_found, changes, status FROM scans ORDER BY id DESC LIMIT 14"),
    }
    return o


# ------------------------------------------------------------------ targets
_TEXT_LIMITS = {"label": 200, "owner": 120, "lob": 120, "tags": 500, "note": 2000, "created_by": 120}


def _bool01(v):
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, (int, float)) and v in (0, 1):
        return int(v)
    t = str(v).strip().lower()
    if t in ("1", "true", "yes", "on"):
        return 1
    if t in ("0", "false", "no", "off", ""):
        return 0
    raise HTTPException(400, f"expected a boolean, got {v!r}")


def _target_fields(data, keys):
    """Validate the editable seed fields present in `data` (only `keys`). Raises 400 on bad input instead of storing
    junk that later crashes the scanner (e.g. schedule_minutes='abc' → int() in the scheduler, max_ips=-5)."""
    out = {}
    for k in keys:
        if k not in data:
            continue
        v = data[k]
        if k in _TEXT_LIMITS:
            out[k] = re.sub(r"[\x00-\x1f]", " ", str(v if v is not None else "")).strip()[:_TEXT_LIMITS[k]]
        elif k in ("authorized", "enabled"):
            out[k] = _bool01(v)
        elif k == "schedule_minutes":
            try:
                n = int(v)
            except (TypeError, ValueError):
                raise HTTPException(400, "schedule_minutes must be a whole number of minutes (0 = no schedule)")
            if not 0 <= n <= 525600:
                raise HTTPException(400, "schedule_minutes must be between 0 and 525600 (one year)")
            out[k] = n
        elif k == "max_ips":
            try:
                n = int(v)
            except (TypeError, ValueError):
                raise HTTPException(400, "max_ips must be a whole number")
            if not 1 <= n <= 1048576:
                raise HTTPException(400, "max_ips must be between 1 and 1048576")
            out[k] = n
        elif k == "profile":
            out[k] = str(v) if str(v) in scanner.PROFILES else "standard"
        elif k == "surface":
            if str(v) not in ("external", "internal"):
                raise HTTPException(400, "surface must be external or internal")
            out[k] = str(v)
        elif k == "scanner_id":   # pin the seed to a remote scanner; empty / 0 = the default (this server or any)
            if v in (None, "", 0, "0"):
                out[k] = None
            else:
                if not str(v).isdigit() or not db.one("SELECT 1 FROM scanner_nodes WHERE id=?", (int(v),)):
                    raise HTTPException(400, "scanner_id must be the id of a registered scanner")
                out[k] = int(v)
    if "label" in out and not out["label"]:
        raise HTTPException(400, "label must not be empty")
    return out


@app.get("/api/easm/targets")
def targets():
    # A host lives under the seed that scanned it last; a domain seed and the IP seed that resolves to it must
    # still report the same live hosts / ports. Match on target_id OR the host's hostname, exactly as /domains does.
    match = """(h.target_id=t.id OR LOWER(COALESCE(h.hostname,''))=LOWER(t.value)
                OR LOWER(COALESCE(h.hostname,'')) LIKE '%.'||LOWER(t.value))"""
    rows = db.rows(f"""SELECT t.*, (SELECT COUNT(DISTINCT h.ip) FROM hosts h WHERE h.up=1 AND {match}) hosts_up,
                      (SELECT GROUP_CONCAT(DISTINCT h.asn) FROM hosts h WHERE h.asn IS NOT NULL AND h.asn!='' AND {match}) asns,
                      (SELECT COUNT(*) FROM ports p JOIN hosts h ON h.ip=p.ip WHERE p.state='open' AND {match}) open_ports,
                      (SELECT s.status FROM scans s WHERE s.target_id=t.id ORDER BY s.id DESC LIMIT 1) last_scan_status,
                      (SELECT s.finished_at FROM scans s WHERE s.target_id=t.id ORDER BY s.id DESC LIMIT 1) last_scan_finished
                      FROM targets t ORDER BY t.id DESC""")
    for r in rows:
        _, _, n = db.parse_scope(r["value"])
        r["scope_size"] = n
    return {"rows": rows}


def _scope_span(value):
    """(ip version, first, last) as integers for an IP / CIDR / range seed; None for a host name."""
    kind, d, _ = db.parse_scope(value)
    try:
        if kind == "cidr":
            return d.version, int(d.network_address), int(d.broadcast_address)
        if kind == "range":
            return d[0].version, int(d[0]), int(d[1])
        if kind == "ip":
            a = ipaddress.ip_address(d[0])
            return a.version, int(a), int(a)
    except (ValueError, TypeError, IndexError):
        return None
    return None


def _scope_overlap(value):
    """(covering, inside): existing seeds that already cover all of `value`, and existing seeds that lie inside it.
    Host names only match an identical seed."""
    sp = _scope_span(value)
    v = str(value or "").strip().lower()
    covering, inside = [], []
    for t in db.rows("SELECT id, label, value, enabled FROM targets"):
        if sp is None:
            if str(t["value"] or "").strip().lower() == v:
                covering.append(t)
            continue
        ts = _scope_span(t["value"])
        if not ts or ts[0] != sp[0]:
            continue
        if ts[1] <= sp[1] and sp[2] <= ts[2]:
            covering.append(t)
        elif sp[1] <= ts[1] and ts[2] <= sp[2]:
            inside.append(t)
    return covering, inside


def _seed_name(t):
    return f"“{t['label']}” ({t['value']})" + ("" if t["enabled"] else " — disabled")


@app.post("/api/easm/targets")
def add_target(request: Request, data: dict = Body(...)):
    value = str(data.get("value") or "").strip()
    if len(value) > 260:
        raise HTTPException(400, "Target value too long")
    auth.set_audit(request, target=value)
    s = db.get_settings()
    v = _target_fields({"schedule_minutes": 10080, "max_ips": 1024, **data},
                       ("label", "owner", "tags", "lob", "note", "schedule_minutes", "max_ips", "surface"))
    # who added the seed is the signed-in caller, never a value the request body claims
    data = {**data, **v, "created_by": auth.actor_name(request)[:120]}
    kind, _, size = db.parse_scope(value)
    # ASN (AS9498 / asn:9498) or org-name seed → its announced CIDRs. Nothing is added or scanned until the user has
    # picked subnets: the first call returns the list to choose from; the second (with `cidrs`) adds exactly those,
    # and scans only the ones listed in `scan`. Expanding a whole ASN straight into scans hit hundreds of ranges at once.
    m_asn = re.fullmatch(r"(?i)as(?:n:?)?\s*(\d{1,10})", value)
    is_asn = bool(m_asn)
    if is_asn:
        value = f"AS{m_asn.group(1)}"
    if value and (is_asn or kind is None) and s.get("asnmap_enabled", "1") == "1":
        from . import enrich
        max_scope_asn = int(s.get("max_scope") or 1048576)
        cidrs = [c for c in enrich.asn_cidrs(value, s) if db.parse_scope(c)[0] == "cidr" and db.parse_scope(c)[2] <= max_scope_asn]
        if cidrs and not data.get("cidrs"):
            prefixes = []
            for c in cidrs[:1024]:
                cov, _ins = _scope_overlap(c)
                prefixes.append({"cidr": c, "addresses": db.parse_scope(c)[2],
                                 "covered_by": _seed_name(cov[0]) if cov else ""})
            return {"ok": True, "choose": True, "asn": value, "prefixes": prefixes, "total": len(cidrs)}
        if cidrs:
            announced = set(cidrs)
            chosen = [c for c in dict.fromkeys(str(x).strip() for x in (data.get("cidrs") or [])) if c in announced]
            to_scan = {str(x).strip() for x in (data.get("scan") or [])}
            if not chosen:
                raise HTTPException(400, f"Choose at least one subnet announced by {value}")
            created, skipped, scan_ids = [], [], []
            for cidr in chosen:
                if _scope_overlap(cidr)[0]:
                    skipped.append(cidr)   # already covered by a seed: never add a duplicate
                    continue
                try:
                    cur = db.get_conn().execute("""INSERT INTO targets(label, kind, value, owner, tags, lob, authorized, enabled, schedule_minutes, max_ips, profile, note, created_at, surface, created_by, scanner_id)
                                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                  (f"{value} · {cidr}", "cidr", cidr, data.get("owner", ""), data.get("tags", ""), data.get("lob", ""),
                                   1, 1, max(0, int(data.get("schedule_minutes", 10080))), int(data.get("max_ips") or 1024),
                                   "standard", f"Expanded from {value} via asnmap", db.iso(),
                                   "internal" if data.get("surface") == "internal" else "external",
                                   str(data.get("created_by") or "aether.admin"),
                                   _target_fields({"scanner_id": data.get("scanner_id")}, ("scanner_id",)).get("scanner_id")))
                    created.append(cur.lastrowid)
                    if cidr in to_scan:
                        scan_ids.append(cur.lastrowid)
                except sqlite3.IntegrityError:
                    skipped.append(cidr)
            db.get_conn().commit()
            started = sum(1 for tid in scan_ids if scanner.run_scan(tid, None, trigger="seed-added", mode="full", policy="ondemand"))
            return {"ok": True, "expanded_from": value, "cidrs": len(created), "skipped": skipped,
                    "scans_started": started, "scan_started": started > 0}
        if is_asn:
            raise HTTPException(400, f"asnmap found no announced ranges for {value} (is asnmap installed and the ASN valid?)")
    if not kind:
        raise HTTPException(400, "Not a valid IP, CIDR, range, host name or ASN")
    max_scope = int(db.get_settings().get("max_scope") or 1048576)
    if size > max_scope:
        raise HTTPException(400, f"Scope too large ({size:,} addresses, limit {max_scope:,}). Split it or raise max_scope in Settings.")
    # already added? An IP inside an existing subnet, a subnet inside a bigger one, or the same host name is refused
    # with the seed that covers it. A new range that would swallow existing seeds needs an explicit confirmation.
    covering, inside = _scope_overlap(value)
    if covering:
        raise HTTPException(409, f"{value} is already added — it is covered by seed {_seed_name(covering[0])}.")
    if inside and not data.get("confirm_overlap"):
        names = ", ".join(t["value"] for t in inside[:5]) + (f" and {len(inside) - 5} more" if len(inside) > 5 else "")
        raise HTTPException(409, f"Overlaps existing seeds: {value} contains {len(inside)} seed(s) already added ({names}).")
    try:
        pin = _target_fields({"scanner_id": data.get("scanner_id")}, ("scanner_id",)).get("scanner_id")
        cur = db.get_conn().execute("""INSERT INTO targets(label, kind, value, owner, tags, lob, authorized, enabled, schedule_minutes, max_ips, profile, note, created_at, surface, created_by, scanner_id)
                                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                              (data.get("label") or value, kind, value, data.get("owner", ""), data.get("tags", ""), data.get("lob", ""),
                               1, 1, max(0, int(data.get("schedule_minutes", 10080))), int(data.get("max_ips") or 1024),
                               "standard", data.get("note", ""), db.iso(), "internal" if data.get("surface") == "internal" else "external",
                               str(data.get("created_by") or "aether.admin"), pin))
        tid = cur.lastrowid
        db.get_conn().commit()
    except sqlite3.IntegrityError:
        raise HTTPException(400, "That target is already added")
    # Begin the normal pipeline for a new seed: passive discovery, fast reachability,
    # service identification and safe targeted checks. Nessus remains a separate on-demand action.
    job_id = None
    if data.get("autoscan", True):
        job_id = scanner.run_scan(tid, None, trigger="seed-added", mode="full", policy="ondemand")
    return {"ok": True, "id": tid, "scan_started": bool(job_id)}


@app.put("/api/easm/targets/{tid}")
def edit_target(tid: int, data: dict = Body(...)):
    if not db.one("SELECT 1 FROM targets WHERE id=?", (tid,)):
        raise HTTPException(404, "No such target")
    fields = _target_fields(data, ("label", "owner", "tags", "lob", "enabled", "schedule_minutes", "max_ips", "profile", "note", "surface", "scanner_id"))
    if not fields:
        return {"ok": True}
    sets = ", ".join(f"{k}=?" for k in fields)
    db.get_conn().execute(f"UPDATE targets SET {sets} WHERE id=?", list(fields.values()) + [tid])
    db.get_conn().commit()
    _OV_CACHE["at"] = 0   # the Scan Console reads seeds from /overview: show the change on its next poll
    return {"ok": True}


@app.delete("/api/easm/targets/{tid}")
def del_target(tid: int):
    """Delete a seed AND all of its scan results. Host/port/vuln/web/screenshot rows are keyed by IP, so we only
    remove IP-keyed rows whose IP no longer belongs to any remaining host — another seed that still claims the
    address keeps its data. target-keyed tables (subdomains, DNS, takeovers, scans, identities, BBOT events) are
    removed outright, as is the attribution queue, which keys its rows on the seed."""
    stopped = _stop_seed_scans(tid)
    c = db.get_conn()
    ips = [r["ip"] for r in c.execute("SELECT ip FROM hosts WHERE target_id=?", (tid,)).fetchall()]
    for t in ("subdomains", "dns_records", "takeovers", "scans", "scan_engine_failures", "identities", "bbot_events"):
        try:
            c.execute(f"DELETE FROM {t} WHERE target_id=?", (tid,))
        except sqlite3.OperationalError:
            pass
    for t in ("attribution_candidates",):
        try:
            c.execute(f"DELETE FROM {t} WHERE seed_id=?", (tid,))
        except sqlite3.OperationalError:
            pass
    c.execute("DELETE FROM hosts WHERE target_id=?", (tid,))
    # now drop IP-keyed rows for IPs this seed owned that are no longer any host (not shared with another seed)
    for ip in ips:
        if c.execute("SELECT 1 FROM hosts WHERE ip=? LIMIT 1", (ip,)).fetchone():
            continue
        for t in ("ports", "vulns", "web", "page_shots", "changes", "alerts"):
            try:
                c.execute(f"DELETE FROM {t} WHERE ip=?", (ip,))
            except sqlite3.OperationalError:
                pass
    c.execute("DELETE FROM targets WHERE id=?", (tid,))
    c.commit()
    _OV_CACHE["at"] = 0
    return {"ok": True, "deleted_hosts": len(ips), "stopped_scans": stopped}


def _stop_seed_scans(tid, wait_seconds=20):
    """A seed being deleted must not keep scanning: cancel its local scan (and wait for it to reach a checkpoint, so
    it cannot write rows back after the delete) and its queued / running remote jobs. Returns how many were stopped."""
    jids = [j["job_id"] for j in scanner.jobs_snapshot() if j.get("running") and j.get("scope_target_id") == tid]
    for jid in jids:
        scanner.cancel_scan(jid)
    rjobs = db.rows("SELECT id FROM remote_jobs WHERE target_id=? AND status IN ('queued','running')", (tid,))
    for r in rjobs:
        remote.cancel(r["id"])
    deadline = time.time() + wait_seconds
    while jids and time.time() < deadline and any(
            j.get("running") for j in scanner.jobs_snapshot() if j.get("job_id") in jids):
        time.sleep(0.5)
    return len(jids) + len(rjobs)


# ------------------------------------------------------------------ scans
def _scan_groups(entries):
    """{seed id: set of IPs, or None for the whole seed} for a selection of assets, plus the entries no seed covers.
    An IP maps to its host's seed (or the seed whose range contains it); a domain / host name maps to the domain seed
    itself, a host carrying that name, or the seed whose sub-domain list holds it."""
    seeds = db.rows("SELECT id, value FROM targets")
    groups, unknown = {}, []

    def add(tid, ip=None):
        if ip is None:
            groups[tid] = None
        elif groups.get(tid, set()) is not None:
            groups.setdefault(tid, set()).add(ip)
    for e in entries:
        kind = db.parse_scope(e)[0]
        if kind == "ip":
            h = db.one("SELECT target_id FROM hosts WHERE ip=?", (e,))
            tid = h["target_id"] if h and h["target_id"] else None
            if tid is None:
                sp = _scope_span(e)
                for s in seeds:
                    ss = _scope_span(s["value"])
                    if ss and ss[0] == sp[0] and ss[1] <= sp[1] <= ss[2]:
                        tid = s["id"]
                        break
            if tid:
                add(tid, e)
            else:
                unknown.append(e)
        elif kind == "host":
            name = e.lower().rstrip(".")
            seed = next((s for s in seeds if str(s["value"] or "").strip().lower() == name), None)
            if seed:
                add(seed["id"])
                continue
            h = db.one("SELECT ip, target_id FROM hosts WHERE lower(hostname)=? AND target_id IS NOT NULL", (name,))
            if h:
                add(h["target_id"], h["ip"])
                continue
            sd = db.one("SELECT target_id FROM subdomains WHERE lower(host)=? AND target_id IS NOT NULL", (name,))
            if sd:
                add(sd["target_id"])
            else:
                unknown.append(e)
        else:
            unknown.append(e)
    return groups, unknown


def _node_public_base(request: Request):
    return (os.environ.get("EASM_PUBLIC_URL", "").strip() or str(request.base_url)).rstrip("/")


def _node_row(row):
    return {k: v for k, v in (row or {}).items() if k != "token_hash"}


# how a scanner worker starts: the scanner image (backend/Dockerfile.easm-scanner) ships this package as `easm`
_AGENT = "easm.agent"


def _node_deploy(request: Request, node, token):
    """Everything an operator needs to start a worker, generated for where this console is hosted:
    (console URL, docker command, python command, env text, env file name, warning, compose text).
    The token lives only in the env file (chmod 600) — never on a command line, so it stays out of shell history and
    `ps` / `docker inspect`. A console on localhost is reached from a container as host.docker.internal."""
    base = _node_public_base(request)
    image = os.environ.get("EASM_SCANNER_IMAGE", "vuln-easm-scanner:latest")
    name = f"easm-scanner-{node['id']}"
    env_name = f"{name}.env"
    pu = urlparse(base)
    host = (pu.hostname or "").lower()
    local = host in ("localhost", "127.0.0.1", "::1")
    # a container's 127.0.0.1 is the container itself: point it at the Docker host instead
    container_base = base.replace(pu.netloc, pu.netloc.replace(pu.hostname or "", "host.docker.internal"), 1) if local else base
    env = (f"EASM_CENTRAL_URL={container_base}\nEASM_NODE_ID={node['id']}\nEASM_NODE_TOKEN={token}\n"
           f"EASM_DB_PATH=/data/agent.db\n")
    compose = f"""# External ASM remote scanner #{node['id']} ({node['name']})
# 1) put {env_name} next to this file and run: chmod 600 {env_name}
# 2) docker compose pull && docker compose up -d
# 3) docker compose ps            -> STATUS shows "healthy" once the scanner reaches the console
#    docker compose exec scanner python -m {_AGENT} --check
services:
  scanner:
    image: {image}
    container_name: {name}
    hostname: {name}                # shown on the console's Scanners page
    command: ["python", "-m", "{_AGENT}"]
    restart: unless-stopped
    env_file: {env_name}
    shm_size: "1gb"                 # headless Chrome for screenshots
    cap_add: [NET_RAW, NET_ADMIN]   # raw sockets for masscan / nmap SYN scans
    extra_hosts: ["host.docker.internal:host-gateway"]
    volumes: ["{name}:/data"]
    healthcheck:
      test: ["CMD", "python", "-m", "{_AGENT}", "--health"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 30s
volumes:
  {name}:
"""
    docker = (f"chmod 600 {env_name}\n"
              f"docker run -d --name {name} --restart unless-stopped \\\n"
              f"  --shm-size=1g --cap-add NET_RAW --cap-add NET_ADMIN --add-host host.docker.internal:host-gateway \\\n"
              f"  --health-cmd 'python -m {_AGENT} --health' --health-interval 30s \\\n"
              f"  --env-file {env_name} -v {name}:/data {shlex.quote(image)} python -m {_AGENT}")
    python = (f"chmod 600 {env_name}\n"
              f"set -a; . ./{env_name}; set +a; EASM_CENTRAL_URL={shlex.quote(base)} EASM_DB_PATH=./data/agent.db python -m {_AGENT}")
    warn = "" if base.lower().startswith("https://") or local else \
        "The console URL is plain HTTP: the scanner token and every result would cross the network unencrypted. " \
        "Put the console behind HTTPS (EASM_PUBLIC_URL=https://…) before deploying a scanner on another machine."
    return base, docker, python, env, env_name, warn, compose


def _require_node(request: Request, node_id: int):
    authz = request.headers.get("authorization", "").strip()
    token = authz[7:].strip() if authz.lower().startswith("bearer ") else request.headers.get("x-node-token", "").strip()
    node = remote.authenticate_node(node_id, token)
    if not node:
        raise HTTPException(401, "Invalid scanner token")
    return node


@app.get("/api/easm/nodes")
def nodes_list(request: Request):
    remote.sweep_stale()
    pick = remote.pick_node()
    return {"rows": remote.list_nodes(), "public_url": _node_public_base(request), "remote_only": scanner.remote_only(),
            "default_scanner_id": str(db.get_settings().get("default_scanner_id") or ""),
            "next_scanner_id": pick["id"] if pick else None}


@app.post("/api/easm/nodes")
def nodes_create(request: Request, data: dict = Body(default={})):
    try:
        node, token = remote.create_node(data.get("name"), auth.actor_name(request))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    base, docker, python, env, env_name, warn, compose = _node_deploy(request, node, token)
    request.state.audit_target = f"scanner {node['id']} ({node['name']})"
    return {"ok": True, "node": _node_row(node), "token": token, "central_url": base, "deploy_compose": compose,
            "deploy_docker": docker, "deploy_python": python, "deploy_env": env, "env_file": env_name, "warning": warn}


@app.post("/api/easm/nodes/{node_id}/rotate")
def nodes_rotate(request: Request, node_id: int):
    """A new token for this scanner (the old one stops working immediately). Admin only, like every /nodes write."""
    got = remote.rotate_token(node_id)
    if not got:
        raise HTTPException(404, "No such scanner")
    node, token = got
    base, docker, python, env, env_name, warn, compose = _node_deploy(request, node, token)
    request.state.audit_target = f"scanner {node['id']} ({node['name']}) token rotated"
    return {"ok": True, "node": _node_row(node), "token": token, "central_url": base, "deploy_compose": compose,
            "deploy_docker": docker, "deploy_python": python, "deploy_env": env, "env_file": env_name, "warning": warn}


@app.delete("/api/easm/nodes/{node_id}")
def nodes_delete(node_id: int):
    try:
        if not remote.delete_node(node_id):
            raise HTTPException(404, "No such scanner")
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return {"ok": True}


@app.post("/api/easm/nodes/{node_id}/ping")
def node_ping(request: Request, node_id: int, data: dict = Body(default={})):
    """Connection check for a worker (`python -m easm.agent --check`): authenticates the token and records the
    heartbeat, but never claims a scan."""
    node = _require_node(request, node_id)
    remote.touch(node, data, auth.client_ip(request))
    return {"ok": True, "node": {"id": node["id"], "name": node["name"]}, "console_time": db.iso(),
            "queued": db.one("SELECT COUNT(*) n FROM remote_jobs WHERE node_id=? AND status='queued'", (node["id"],))["n"]}


@app.post("/api/easm/nodes/{node_id}/next")
def node_next(request: Request, node_id: int, data: dict = Body(default={})):
    node = _require_node(request, node_id)
    job = remote.next_job(node, data, auth.client_ip(request))
    return {"ok": True, "job": job, "poll_after": 15}


@app.post("/api/easm/nodes/{node_id}/jobs/{job_id}/progress")
def node_progress(request: Request, node_id: int, job_id: int, data: dict = Body(default={})):
    node = _require_node(request, node_id)
    cancel = remote.progress(node, job_id, data)
    if cancel is None:
        raise HTTPException(409, "This scan is no longer running")
    return {"ok": True, "cancel_requested": bool(cancel)}


@app.post("/api/easm/nodes/{node_id}/jobs/{job_id}/result")
def node_result(request: Request, node_id: int, job_id: int, data: dict = Body(default={})):
    node = _require_node(request, node_id)
    res = remote.finish(node, job_id, data)
    if res is None:
        raise HTTPException(409, "This scan is no longer running or was already closed")
    return res


@app.post("/api/easm/scan")
def start_scan(request: Request, data: dict = Body(default={})):
    tid = data.get("target_id")
    if tid not in (None, "", 0):
        try:
            tid = int(tid)
        except (TypeError, ValueError):
            raise HTTPException(400, "target_id must be an integer")
    else:
        tid = None
    raw_ips = data.get("ips") or ([data.get("ip")] if data.get("ip") else [])
    if not isinstance(raw_ips, list):
        raise HTTPException(400, "ips must be a list of IP addresses")
    if len(raw_ips) > 4096:
        raise HTTPException(400, "Too many assets in one scan (max 4096)")
    entries = sorted({str(ip).strip() for ip in raw_ips if str(ip).strip()})
    asset_ips, groups = [], None
    if entries:
        # each selected asset — an IP or a domain / host name — is resolved to the seed it belongs to; a selection
        # that spans several seeds becomes one scan per seed. Domains used to be refused as "not an IP address".
        groups, unknown = _scan_groups(entries)
        if unknown:
            raise HTTPException(400, f"{unknown[0][:80]} is not part of any seed — add it as a seed first")
        if tid and set(groups) != {tid}:
            raise HTTPException(400, "Selected assets do not all belong to the chosen seed")
        if len(groups) == 1:
            tid, only = next(iter(groups.items()))
            asset_ips = sorted(only) if only else []
            groups = None
    if tid:
        t = db.one("SELECT * FROM targets WHERE id=?", (tid,))
        if not t:
            raise HTTPException(404, "No such target")
        if not t.get("enabled"):
            raise HTTPException(400, "That target is disabled — enable it before scanning")
    elif not db.rows("SELECT 1 FROM targets WHERE enabled=1"):
        raise HTTPException(400, "No target to scan")
    mode = data.get("mode") or "full"
    if mode not in ("passive", "fast", "full", "nessus", "openvas"):
        mode = "full"
    deep = bool(data.get("deep"))
    if deep and mode in ("passive", "fast"):
        mode = "full"   # a deep scan is always on top of the full scan
    node_id = data.get("node_id")
    if node_id not in (None, "", 0):
        if groups:
            raise HTTPException(400, "A remote scan covers one seed at a time — choose a seed or scan locally")
        if not tid:
            raise HTTPException(400, "Choose a seed to scan on a remote scanner")
        try:
            rid, sid = remote.dispatch(int(node_id), t, mode=mode, deep=deep, asset_ips=asset_ips, policy="ondemand")
        except ValueError as exc:
            raise HTTPException(409, str(exc))
        node = db.one("SELECT name FROM scanner_nodes WHERE id=?", (int(node_id),)) or {}
        request.state.audit_target = f"remote scan {sid} on scanner {(node.get('name') or node_id)}"
        return {"ok": True, "mode": mode, "job_id": -rid, "remote_job_id": rid, "scan_id": sid,
                "node": node.get("name") or str(node_id),
                "message": f"Scan queued on {node.get('name') or 'the remote scanner'}"}
    scan_settings = db.get_settings()
    if mode in ("nessus", "openvas"):
        # the same question the deep phase asks, so a request cannot start a scan whose engine then does nothing
        blocked = scanner.deep_engine_blockers({mode}, scan_settings)
        if blocked:
            label = scanner.DEEP_ENGINES[mode]
            raise HTTPException(400, f"{label} {list(blocked.values())[0]} — fix it on the Connectors page first")
    if groups:   # several seeds: one scan each, as many as the concurrency cap allows
        jobs, refused = [], []
        for g_tid, g_ips in sorted(groups.items()):
            t = db.one("SELECT label, enabled FROM targets WHERE id=?", (g_tid,))
            if not t or not t["enabled"]:
                refused.append(f"{(t or {}).get('label') or g_tid}: seed is disabled")
                continue
            jid = scanner.run_scan(g_tid, None, trigger="manual", mode=mode, asset_ips=sorted(g_ips) if g_ips else None, deep=deep, policy="ondemand")
            if jid is None:
                refused.append(f"{t['label']}: {scanner.refusal_reason(g_tid)}")
            else:
                jobs.append(jid)
        return {"ok": bool(jobs), "mode": mode, "job_id": jobs[0] if jobs else None, "jobs": jobs, "started": len(jobs),
                "refused": refused, "message": "; ".join(refused) if refused else ""}
    job_id = scanner.run_scan(tid, None, trigger="manual", mode=mode, asset_ips=asset_ips or None, deep=deep, policy="ondemand")
    if job_id is None:
        return {"ok": False, "message": scanner.refusal_reason(tid)}
    if job_id < 0:   # remote-only console: queued on a scanner
        node = db.one("SELECT n.name FROM remote_jobs j JOIN scanner_nodes n ON n.id=j.node_id WHERE j.id=?", (-job_id,)) or {}
        return {"ok": True, "mode": mode, "job_id": job_id, "remote_job_id": -job_id,
                "node": node.get("name"), "message": f"Scan queued on {node.get('name') or 'a remote scanner'}"}
    return {"ok": True, "mode": mode, "job_id": job_id}


# weighted pipeline phases → a monotonic overall progress and a real ETA (per scan job)
_PHASE_SEQ = [("passive", 0.08), ("fast", 0.17), ("active", 0.40), ("nuclei", 0.12), ("web & tls", 0.12), ("identity", 0.06), ("diffing", 0.05)]


def _job_progress(job):
    phase = (job.get("phase") or "").lower()
    idx = 0
    for i, (k, _w) in enumerate(_PHASE_SEQ):
        if k in phase:
            idx = i
    before = sum(w for _k, w in _PHASE_SEQ[:idx])
    frac = (job.get("done", 0) / job["total"]) if job.get("total") else 0
    frac = min(max(frac, 0), 1)
    overall = before + _PHASE_SEQ[idx][1] * frac
    if not job.get("running"):
        overall = 1.0
    overall = min(max(overall, 0.01), 0.995)
    elapsed = None
    if job.get("started_at"):
        try:
            started = __import__("datetime").datetime.strptime(job["started_at"], db.ISO).replace(tzinfo=__import__("datetime").timezone.utc)
            elapsed = max(0, int((db.now() - started).total_seconds()))
        except (ValueError, TypeError):
            elapsed = None
    eta = None
    if job.get("running") and elapsed and overall > 0.03:
        eta = int(elapsed * (1 - overall) / overall)
    # during port discovery the worker knows the sweep's real length (addresses x ports / rate): never report less
    if job.get("running") and "fast" in phase and job.get("disc_eta_end"):
        rem = int(job["disc_eta_end"] - time.time())
        if rem > 0:
            eta = max(eta or 0, rem)
    return overall, eta, elapsed


def _job_view(job):
    overall, eta, elapsed = _job_progress(job)
    # Only copy JSON-serialisable fields: the live job dict also holds a threading.Event
    # ("cancel_event") and may hold other runtime objects, which FastAPI cannot encode.
    safe = {k: v for k, v in job.items() if isinstance(v, (str, int, float, bool, list, dict, type(None)))}
    # the live event stream can be polled every 2.5s: send a short recent slice, not every byte of every command
    safe.pop("_artifact_pending_ids", None)
    arts = safe.get("artifacts")
    if isinstance(arts, list):
        safe["artifacts"] = [{**a, "output": (a.get("output") or "")[-8000:]} for a in arts[-20:]]
        safe["artifact_count"] = int(job.get("artifact_count") or len(arts))
    out = {**safe, "overall": round(overall, 4), "eta": eta, "elapsed": elapsed, "live": {}}
    sid = job.get("scan_id")
    if job.get("running") and sid:
        out["live"] = {
            "ports": db.rows("SELECT ip, port, proto, service, product, version, risk FROM ports WHERE last_scan_id=? AND state='open' ORDER BY risk DESC, last_seen DESC LIMIT 10", (sid,)),
            "vulns": db.rows("SELECT ip, port, vuln_id, name, severity, kev FROM vulns WHERE last_scan_id=? ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, id DESC LIMIT 10", (sid,)),
            "hosts": db.one("SELECT COUNT(*) n FROM hosts WHERE last_scan_id=? AND up=1", (sid,))["n"],
        }
    return out


@app.get("/api/easm/scan/artifacts")
def scan_artifacts(job_id: int = None, scan_id: int = None, tool: str = "", phase: str = "",
                   q: str = "", limit: int = 200):
    """The exact commands a scan ran, with exit codes, duration and bounded output tails.

    Query by `scan_id` (a finished run's durable trail) or `job_id` (a live job before/while it has a scan row).
    `tool`, `phase` and `q` narrow the rows; output is capped at write time by `artifact_max_kb`."""
    limit = max(1, min(int(limit or 200), 1000))
    where, args = [], []
    if job_id:
        where.append("job_id=?")
        args.append(int(job_id))
    if scan_id:
        where.append("scan_id=?")
        args.append(int(scan_id))
    if tool:
        where.append("tool=?")
        args.append(tool)
    if phase:
        where.append("phase LIKE ?")
        args.append(f"%{phase}%")
    if q:
        where.append("(command LIKE ? OR output LIKE ? OR ip LIKE ?)")
        args += [f"%{q}%"] * 3
    if not where:
        raise HTTPException(400, "Pass scan_id or job_id (or a filter) to list artifacts")
    rows = db.rows(f"""SELECT id, scan_id, job_id, target_id, ip, phase, tool, command, exit_code, duration_ms,
                              bytes_out, truncated, timed_out, cancelled, output, created_at
                       FROM scan_artifacts WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?""",
                   tuple(args) + (limit,))
    # Stored output is capped per command, not per response. A 1,000-command run at 64 KB each would otherwise return
    # 64 MB in one JSON body. Keep a useful tail of each command and stop spending the response budget once it is gone.
    _clip_artifact_output(rows)
    live = []
    if job_id:
        job = next((j for j in scanner.jobs_snapshot() if j.get("job_id") == int(job_id)), None)
        live = _clip_artifact_output([dict(r) for r in ((job or {}).get("artifacts") or [])])
    return {"rows": rows, "live": live[-limit:]}


@app.get("/api/easm/scan/artifacts/runs")
def scan_artifact_runs(limit: int = 100):
    """Every run that recorded commands, newest first, built from the artifacts themselves — so a run whose scan row
    was removed (or a live job without one yet) is still listed. Each: key, label fields, command count, tools, errors."""
    rows = db.rows("""SELECT a.scan_id, MAX(a.job_id) job_id, COUNT(*) n, GROUP_CONCAT(DISTINCT a.tool) tools,
                             SUM(CASE WHEN a.timed_out=1 OR a.cancelled=1 OR (a.exit_code IS NOT NULL AND a.exit_code<>0) THEN 1 ELSE 0 END) errors,
                             MIN(a.created_at) first_at, MAX(a.created_at) last_at, SUM(a.duration_ms) ms,
                             s.scope, s.status, s.policy, s.trigger
                      FROM scan_artifacts a LEFT JOIN scans s ON s.id = a.scan_id
                      WHERE a.scan_id IS NOT NULL GROUP BY a.scan_id ORDER BY MAX(a.id) DESC LIMIT ?""",
                   (max(1, min(int(limit or 100), 500)),))
    for r in rows:
        r["tools"] = sorted({t for t in (r.get("tools") or "").split(",") if t})
    return {"rows": rows}


@app.delete("/api/easm/scan/artifacts")
def delete_scan_artifacts(request: Request, scan_id: int = None, job_id: int = None):
    """Delete a run's recorded commands (admin only). The scan's findings are untouched — only the command trail goes."""
    if not scan_id and not job_id:
        raise HTTPException(400, "Pass scan_id or job_id")
    col, val = ("scan_id", int(scan_id)) if scan_id else ("job_id", int(job_id))
    n = db.get_conn().execute(f"DELETE FROM scan_artifacts WHERE {col}=?", (val,)).rowcount
    request.state.audit_target = f"artifacts {col}={val} ({n} commands)"
    return {"ok": True, "deleted": n}


@app.delete("/api/easm/scan/artifacts/{aid}")
def delete_scan_artifact(request: Request, aid: int):
    """Delete one recorded command (admin only)."""
    n = db.get_conn().execute("DELETE FROM scan_artifacts WHERE id=?", (int(aid),)).rowcount
    if not n:
        raise HTTPException(404, "No such command")
    request.state.audit_target = f"artifact #{aid}"
    return {"ok": True, "deleted": n}


def _clip_artifact_output(rows):
    """Trim each artifact's carried output to a response-sized tail, then stop paying for output once the whole
    response has spent its budget. The command, exit code, duration and byte count stay on every row either way —
    the ledger is not lost, only the pasted text."""
    budget = 8 * 1024 * 1024
    for r in rows:
        out = r.get("output") or ""
        if len(out) > 16 * 1024:
            # trim stdout and stderr separately: one tail across both let a tool's progress chatter on stderr push its
            # result (stdout comes first) out of the response
            r["output_clipped"] = True
            i = out.find("\nstderr:\n")
            so, se = (out[:i], out[i + 1:]) if i >= 0 else (out, "")
            se = se[-(4 * 1024):] if len(se) > 4 * 1024 else se
            keep = 16 * 1024 - len(se)
            so = so if len(so) <= keep else ("stdout:\n[... clipped ...]\n" + so[-(keep - 30):] if so.startswith("stdout:") else so[-keep:])
            out = so + ("\n" + se if se else "")
            if se and not se.startswith("stderr:"):
                out = so + "\nstderr:\n" + se
        if len(out) > budget:
            r["output_clipped"] = True
            out = "(response budget reached — filter by tool or narrow the run)"
            budget = 0
        else:
            budget -= len(out)
        r["output"] = out
    return rows


@app.delete("/api/easm/scan/data")
def delete_scan_data(request: Request, confirm: str = "", keep_targets: bool = True):
    """Wipe every result a scan produced, keeping seeds and settings by default.

    Destructive and irreversible, so it needs `?confirm=DELETE` and refuses while a scan is running. The seed list
    (`targets`) and the console/connector settings are configuration, not scan output; `keep_targets=0` removes the
    seeds too for a completely clean install."""
    if confirm != "DELETE":
        raise HTTPException(400, "Pass confirm=DELETE to wipe scan data")
    live = [j for j in scanner.jobs_snapshot() if str(j.get("status") or "").lower() in ("running", "queued")]
    remote_live = db.one("SELECT 1 FROM remote_jobs WHERE status IN ('queued','running','ingesting') LIMIT 1")
    if live or remote_live:
        raise HTTPException(409, "A scan is running or queued — stop it before deleting scan data")
    c = db.get_conn()
    tables = ("scan_artifacts", "scan_engine_failures", "scans", "changes", "alert_delivery", "alerts",
              "hosts", "ports", "vulns", "web", "page_shots", "subdomains", "dns_records", "takeovers",
              "identities", "leaked_creds", "pentest_campaigns", "threat_intel", "remediation",
              "bbot_events", "attribution_candidates", "remote_jobs")
    deleted = {}
    for t in tables:
        try:
            deleted[t] = c.execute(f"DELETE FROM {t}").rowcount
        except sqlite3.OperationalError:
            pass
    if not keep_targets:
        try:
            deleted["targets"] = c.execute("DELETE FROM targets").rowcount
        except sqlite3.OperationalError:
            pass
    else:
        c.execute("UPDATE targets SET last_scan_at=NULL, last_scan_id=NULL")
    c.commit()
    # screenshots / mirrored HTML live on disk beside the DB: rows are gone, the files must not linger either
    import shutil
    base = os.path.dirname(db.DB_PATH)
    for sub in ("screenshots", "mirror", "snapshots"):
        d = os.path.join(base, sub)
        try:
            for name in os.listdir(d):
                path = os.path.join(d, name)
                if os.path.isdir(path):
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    os.remove(path)
        except OSError:
            pass
    request.state.audit_target = f"all scan data ({sum(deleted.values())} rows)"
    return {"ok": True, "deleted": deleted, "kept_targets": bool(keep_targets)}


@app.get("/api/easm/scan/status")
def scan_status():
    jobs = sorted(scanner.jobs_snapshot(), key=lambda j: j.get("job_id", 0), reverse=True)
    views = [_job_view(j) for j in jobs]
    remote_jobs = remote.remote_views()
    views.extend(remote_jobs)
    running = [v for v in views if v.get("running")]
    return {"running": bool(running), "running_count": len(running), "jobs": views,
            "remote_jobs": remote_jobs,
            "max_concurrent": int(db.get_settings().get("max_concurrent_scans") or 3),
            "runs": db.rows("SELECT * FROM scans ORDER BY id DESC LIMIT 20")}


@app.post("/api/easm/scan/{job_id}/cancel")
def cancel_scan(job_id: int):
    if job_id < 0:
        state = remote.cancel(-job_id)
        if not state:
            raise HTTPException(409, "This remote scan is no longer running")
        if state == "queued":
            return {"ok": True, "message": "Cancelled before a scanner picked it up"}
        return {"ok": True, "message": "Cancellation requested; the scanner will stop at its next safe checkpoint"}
    if not scanner.cancel_scan(job_id):
        raise HTTPException(409, "Scan is no longer running")
    return {"ok": True, "message": "Cancellation requested; the scan will stop at its next safe checkpoint"}


@app.get("/api/easm/scan/{sid}/targets")
def scan_targets_breakdown(sid: int):
    """Per-target breakdown for one scan run — which seeds were covered and whether each passed or had failures."""
    run = db.one("SELECT * FROM scans WHERE id=?", (sid,))
    if not run:
        raise HTTPException(404, "No such scan")
    tgts = db.rows("SELECT id, label, value, kind FROM targets WHERE last_scan_id=?", (sid,))
    if not tgts and run["target_id"]:
        tgts = db.rows("SELECT id, label, value, kind FROM targets WHERE id=?", (run["target_id"],))
    out = []
    for t in tgts:
        up = db.one("SELECT COUNT(*) n FROM hosts WHERE last_scan_id=? AND target_id=? AND up=1", (sid, t["id"]))["n"]
        ports = db.one("SELECT COUNT(*) n FROM ports p JOIN hosts h ON h.ip=p.ip WHERE p.last_scan_id=? AND h.target_id=? AND p.state='open'", (sid, t["id"]))["n"]
        vulns = db.one("SELECT COUNT(*) n FROM vulns v JOIN hosts h ON h.ip=v.ip WHERE v.last_scan_id=? AND h.target_id=?", (sid, t["id"]))["n"]
        fails = db.one("SELECT COUNT(*) n FROM scan_engine_failures WHERE scan_id=? AND target_id=? AND status='failed'", (sid, t["id"]))["n"]
        status = "error" if (run["status"] or "").lower() == "error" else ("partial" if fails else "ok")
        out.append({"id": t["id"], "label": t["label"], "value": t["value"], "kind": t["kind"],
                    "hosts_up": up, "ports": ports, "vulns": vulns, "failures": fails, "status": status})
    return {"scan_id": sid, "run_status": run["status"], "scope": run["scope"], "targets": out}


@app.get("/api/easm/scan/engine-failures")
def scan_engine_failures():
    return {"rows": db.rows("""SELECT f.*, t.label scope FROM scan_engine_failures f
                               LEFT JOIN targets t ON t.id=f.target_id
                               WHERE f.status='failed' ORDER BY f.updated_at DESC LIMIT 100""")}


@app.post("/api/easm/scan/engine-failures/{failure_id}/retry")
def retry_engine_failure(failure_id: int):
    if not scanner.retry_passive_source(failure_id):
        raise HTTPException(409, "This failure is no longer retryable or its target is disabled")
    return {"ok": True, "message": "Retrying the failed passive source for this asset"}


@app.post("/api/easm/baseline/accept")
def baseline_accept():
    scanner.accept_baseline()
    return {"ok": True}


# ------------------------------------------------------------------ ports / services
@app.get("/api/easm/ports")
def ports(request: Request):
    p = dict(request.query_params)
    # state: open (default) | claimed | unverified | closed, several joined with "|", or "live" = every state that is
    # still reported (open + claimed + unverified). A claimed port is listed with its state, never counted as open.
    st_raw = str(p.get("state") or "open").strip().lower()
    states = ["open", "claimed", "unverified"] if st_raw == "live" else [x for x in st_raw.split("|") if x] or ["open"]
    w, prm = [f"p.state IN ({','.join('?' * len(states))})"], list(states)
    if p.get("ip"):
        w.append("p.ip=?")
        prm.append(p["ip"])
    if p.get("q"):
        w.append("(p.ip LIKE ? OR p.service LIKE ? OR p.product LIKE ? OR CAST(p.port AS TEXT) LIKE ? OR h.hostname LIKE ?)")
        prm += [f"%{p['q']}%"] * 5
    if p.get("risky") == "1":
        w.append("p.risk>=80")
    if p.get("new") == "1":
        w.append("p.baselined=0")
    if p.get("port"):   # one port, or "22|80" = any of them (the column filter)
        ports_ = [int(x) for x in str(p["port"]).split("|") if x.strip().isdigit()]
        if ports_:
            w.append(f"p.port IN ({','.join('?' * len(ports_))})")
            prm += ports_
    if p.get("proto"):
        protos = [x.strip().lower() for x in p["proto"].split("|") if x.strip()]
        w.append(f"LOWER(COALESCE(p.proto,'tcp')) IN ({','.join('?' * len(protos))})")
        prm += protos
    eq, ep = _evidence_clause(p, "p.source")
    if eq:
        w.append(eq)
        prm += ep
    sort = {"ip": "p.ip", "port": "p.port", "risk": "p.risk", "last_seen": "p.last_seen"}.get(p.get("sort"), "p.risk")
    d = "ASC" if p.get("dir") == "asc" else "DESC"
    out = _paged(f"""SELECT p.ip, p.port, p.proto, p.service, p.product, p.version, p.http, p.risk, p.baselined, p.tls, p.source, p.state, p.first_seen, p.last_seen, p.last_scan_id,
                     h.hostname, h.os_guess, h.asn, h.asn_holder, h.country, h.org, (SELECT COUNT(*) FROM vulns v WHERE v.ip=p.ip AND v.port=p.port AND v.status='open' AND v.vuln_id NOT LIKE 'telco-exposure-%') findings,
                     (SELECT GROUP_CONCAT(DISTINCT v.source) FROM vulns v WHERE v.ip=p.ip AND v.port=p.port AND v.status='open' AND v.vuln_id NOT LIKE 'telco-exposure-%') finding_sources
                     FROM ports p LEFT JOIN hosts h ON h.ip=p.ip WHERE {' AND '.join(w)}""", prm, p, f"{sort} {d}, p.port",
                 count=f"SELECT COUNT(*) FROM ports p LEFT JOIN hosts h ON h.ip=p.ip WHERE {' AND '.join(w)}", count_params=prm)
    ctx = _console_assets({r["ip"] for r in out["rows"]})
    for r in out["rows"]:
        r["asset"] = ctx.get(r["ip"])
    _annotate_evidence(out["rows"])
    return out


# ------------------------------------------------------------------ vulnerabilities
@app.get("/api/easm/vulns")
def vulns(request: Request):
    p = dict(request.query_params)
    # status: one value, several separated by | (open|in-progress), or "all"; in-progress also matches the old
    # "accepted" state the table shows under the same label
    st = str(p.get("status") or "open").strip().lower() or "open"
    sts = [x for x in st.split("|") if x in _VULN_STATUSES]
    if "in-progress" in sts and "accepted" not in sts:
        sts.append("accepted")
    # Telecom exposure classifications are useful inventory context, not vulnerability findings.
    w, prm = ([f"v.status IN ({','.join('?' * len(sts))})"], list(sts)) if sts else ([], [])
    w.append("v.vuln_id NOT LIKE 'telco-exposure-%'")
    sevs = [x for x in str(p.get("severity") or "").split("|") if x]
    if p.get("q"):
        cves = [c.upper() for c in re.findall(r"(?i)cve-\d{4}-\d{4,7}", p["q"])]
        if len(cves) > 1:   # several CVE ids pasted: any of them, exactly
            w.append(f"v.vuln_id IN ({','.join('?' * len(cves))})")
            prm += cves
        else:
            w.append("(v.ip LIKE ? OR v.name LIKE ? OR v.vuln_id LIKE ?)")
            prm += [f"%{p['q']}%"] * 3
    if p.get("cve_id"):   # exact CVE ids (comma / space separated) — the CVE column's click-to-filter
        ids = [c.upper() for c in re.findall(r"(?i)cve-\d{4}-\d{4,7}", p["cve_id"])]
        if ids:
            w.append(f"v.vuln_id IN ({','.join('?' * len(ids))})")
            prm += ids
    if p.get("cve") == "only":     # findings that are a CVE
        w.append("v.vuln_id LIKE 'CVE-%'")
    elif p.get("cve") == "none":   # configuration / weak-crypto / end-of-life checks (no CVE exists for them)
        w.append("v.vuln_id NOT LIKE 'CVE-%'")
    if p.get("cvss_min"):
        try:
            w.append("COALESCE(v.cvss,0)>=?")
            prm.append(float(p["cvss_min"]))
        except ValueError:
            pass
    if p.get("ip"):
        w.append("v.ip=?")
        prm.append(p["ip"])
    if p.get("port"):
        w.append("v.port=?")
        prm.append(int(p["port"]))
    if p.get("new") == "1":
        w.append("v.baselined=0")
    if p.get("source"):
        eq, ep = evidence.source_clause("v.source", [x.strip().lower() for x in p["source"].split("|") if x.strip()])
        w.append(eq)
        prm += ep
    if p.get("category"):
        cats = [x for x in p["category"].split("|") if x]
        w.append(f"v.category IN ({','.join('?' * len(cats))})")
        prm += cats
    if p.get("kev") == "1":
        w.append("v.kev=1")
    if p.get("exploit"):   # kev | likely (EPSS ≥ 50 %, not on KEV) | no — several separated by |
        parts = {"kev": "v.kev=1", "likely": "(COALESCE(v.kev,0)=0 AND COALESCE(v.epss,0)>=0.5)",
                 "no": "(COALESCE(v.kev,0)=0 AND COALESCE(v.epss,0)<0.5)"}
        sel = [parts[x] for x in p["exploit"].split("|") if x in parts]
        if sel:
            w.append("(" + " OR ".join(sel) + ")")
    if p.get("asset"):     # IP, host name or ASN text
        w.append("(v.ip LIKE ? OR v.ip IN (SELECT ip FROM hosts WHERE hostname LIKE ? OR asn LIKE ? OR asn_holder LIKE ?))")
        prm += [f"%{p['asset']}%"] * 4
    for key, col in (("first_days", "v.first_seen"), ("last_days", "v.last_seen")):
        if str(p.get(key) or "").isdigit():   # seen within the last N days
            w.append(f"{col}>=?")
            prm.append(db.iso(db.now() - timedelta(days=int(p[key]))))
    # counts on the same slice without the evidence filter, so the filter chips show real totals
    base_where, base_prm = list(w), list(prm)
    eq, ep = _evidence_clause(p, "v.source")
    if eq:
        w.append(eq)
        prm += ep
    # the severity tiles count every other filter on screen, so they read as "of these, how many are critical"
    cnt_where, cnt_prm = list(w), list(prm)
    if sevs:
        w.append(f"v.severity IN ({','.join('?' * len(sevs))})")
        prm += sevs
    out = _paged(f"""SELECT v.*, h.hostname, h.asn, h.asn_holder, h.country, h.org FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip WHERE {' AND '.join(w)}""", prm, p,
                 "CASE v.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, v.cvss DESC")
    ctx = _console_assets({r["ip"] for r in out["rows"]})
    for r in out["rows"]:
        r["asset"] = ctx.get(r["ip"])
    _annotate_evidence(out["rows"])
    out["evidence"] = evidence.summary(db.rows(f"SELECT v.source FROM vulns v WHERE {' AND '.join(base_where)}", base_prm))
    out["counts"] = db.one(f"""SELECT COUNT(*) total, SUM(v.severity='critical') critical, SUM(v.severity='high') high,
                              SUM(v.severity='medium') medium, SUM(v.severity='low') low,
                              SUM(v.severity IN ('info','unknown')) info, SUM(v.kev=1) kev FROM vulns v
                              WHERE {' AND '.join(cnt_where)}""", cnt_prm)
    out["status"] = st
    # one token per engine, never a transport variant or a repeat — the UI offers these as filter choices
    out["sources"] = sorted({t.split("-", 1)[0] for r in db.rows(
        "SELECT source FROM vulns WHERE COALESCE(source,'')<>'' AND vuln_id NOT LIKE 'telco-exposure-%'") for t in evidence.tokens(r)})
    out["categories"] = [r["category"] for r in db.rows("SELECT DISTINCT category FROM vulns WHERE COALESCE(category,'')<>'' AND vuln_id NOT LIKE 'telco-exposure-%' ORDER BY category")]
    return out


_VULN_STATUSES = ("open", "in-progress", "fixed", "accepted")


@app.put("/api/easm/vulns/{vid}")
def vuln_status(vid: int, data: dict = Body(...)):
    """Triage one finding: open | in-progress | accepted (risk accepted — never auto-closed or auto-reopened by a
    scan) | fixed. Unknown values are rejected (they used to be silently ignored with ok=true)."""
    st = str(data.get("status") or "").strip().lower()
    if st not in _VULN_STATUSES:
        raise HTTPException(400, f"status must be one of {', '.join(_VULN_STATUSES)}")
    remark = str(data.get("remark") or "").strip()[:2000]
    n = db.get_conn().execute("UPDATE vulns SET status=?, miss_count=0, remark=CASE WHEN ?<>'' THEN ? ELSE remark END WHERE id=?",
                              (st, remark, remark, vid)).rowcount
    db.get_conn().commit()
    if not n:
        raise HTTPException(404, "No such finding")
    return {"ok": True, "status": st}


@app.post("/api/easm/vulns/bulk")
def vuln_bulk(data: dict = Body(...)):
    """Bulk-update the status (and optional remark) of many findings at once."""
    st = str(data.get("status") or "").strip().lower()
    ids = [int(i) for i in (data.get("ids") or []) if str(i).isdigit()][:10000]
    if st not in _VULN_STATUSES:
        raise HTTPException(400, f"status must be one of {', '.join(_VULN_STATUSES)}")
    if not ids:
        raise HTTPException(400, "no finding ids given")
    remark = str(data.get("remark") or "").strip()
    q = f"UPDATE vulns SET status=?, remark=CASE WHEN ?<>'' THEN ? ELSE remark END WHERE id IN ({','.join('?' * len(ids))})"
    n = db.get_conn().execute(q, [st, remark, remark, *ids]).rowcount
    db.get_conn().commit()
    return {"ok": True, "updated": n}


# ------------------------------------------------------------------ hosts
_HOST_SORTS = {"ip": "h.ip_num", "ip_num": "h.ip_num", "risk": "h.risk", "asn": "h.asn",
               "org": "h.org", "last_seen": "h.last_seen", "first_seen": "h.first_seen",
               "hostname": "h.hostname", "country": "h.country", "ports": "h.open_ports",
               "netname": "h.netname", "os_guess": "h.os_guess", "attribution": "h.attribution"}


def _host_order(p):
    """Whitelisted ORDER BY for the asset table. A million-row table must sort in SQLite against an index, not by
    shipping every row to the browser; the secondary ip_num key keeps pages stable."""
    col = _HOST_SORTS.get(str(p.get("sort") or ""), "h.risk")
    direction = "ASC" if str(p.get("dir") or "").lower() == "asc" else "DESC"
    return f"{col} {direction}, h.ip_num ASC"


def _quiet(fn):
    try:
        fn()
    except Exception:  # noqa: BLE001 - a background enrichment must never take the server down
        pass


@app.get("/api/easm/hosts")
def hosts(request: Request):
    p = dict(request.query_params)
    w, prm = ["h.up=1"], []
    if p.get("q"):
        w.append("(h.ip LIKE ? OR h.hostname LIKE ? OR h.asn LIKE ? OR h.asn_holder LIKE ? OR h.org LIKE ?"
                 " OR h.netname LIKE ? OR h.country LIKE ? OR h.os_guess LIKE ? OR h.tags LIKE ?)")
        prm += [f"%{p['q']}%"] * 9
    if p.get("ip"):
        w.append("h.ip=?")
        prm.append(p["ip"])
    if p.get("ips"):
        ips = [x.strip() for x in p["ips"].split(",") if x.strip()]
        if ips:
            w.append(f"h.ip IN ({','.join('?' * len(ips))})")
            prm += ips
    if p.get("asn"):   # "a|b" = any of (the column filter sends every picked value)
        vals = [x for x in p["asn"].split("|") if x]
        w.append(f"h.asn IN ({','.join('?' * len(vals))})")
        prm += vals
    if p.get("org"):
        w.append("COALESCE(NULLIF(h.org,''),h.asn_holder)=?")
        prm.append(p["org"])
    if p.get("risky") == "1":
        w.append("h.risk>=80")
    if p.get("netname"):
        vals = [x for x in p["netname"].split("|") if x]
        w.append("(" + " OR ".join("(h.netname=? OR h.netname LIKE ?)" for _ in vals) + ")")
        for x in vals:
            prm += [x, f"%{x}%"]
    if p.get("country"):
        w.append("h.country=?")
        prm.append(p["country"])
    if p.get("os"):
        vals = [x for x in p["os"].split("|") if x]
        w.append("(" + " OR ".join("h.os_guess LIKE ?" for _ in vals) + ")")
        prm += [f"%{x}%" for x in vals]
    if p.get("attribution"):
        vals = [x.strip().lower() for x in p["attribution"].split("|") if x.strip()]
        w.append(f"LOWER(COALESCE(h.attribution,'unverified')) IN ({','.join('?' * len(vals))})")
        prm += vals
    if p.get("watched") == "1":
        w.append("h.watched=1")
    if p.get("vt") == "flagged":  # VirusTotal vendors flag the address
        w.append("EXISTS (SELECT 1 FROM threat_intel t WHERE t.ip=h.ip AND t.source='virustotal' AND t.malicious+t.suspicious>0)")
    elif p.get("vt") == "unchecked":
        w.append("NOT EXISTS (SELECT 1 FROM threat_intel t WHERE t.ip=h.ip AND t.source='virustotal')")
    if p.get("critical") == "1":  # assets with an open critical finding or a critical-risk open port
        w.append("""(EXISTS (SELECT 1 FROM vulns v WHERE v.ip=h.ip AND v.status='open' AND v.severity='critical'
                                          AND v.vuln_id NOT LIKE 'telco-exposure-%')
                    OR EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip AND p.state='open' AND p.risk>=80))""")
    if p.get("new_ports") == "1":  # a port first observed in the last 7 days
        w.append("EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip AND p.state='open' AND p.first_seen>=?)")
        prm.append(db.iso(db.now() - timedelta(days=7)))
    if p.get("new30") == "1":  # asset first seen in the last 30 days (the "New" surface filter)
        w.append("h.first_seen>=?")
        prm.append(db.iso(db.now() - timedelta(days=30)))
    if p.get("tag"):   # one tag, or "a|b" = a host carrying any of them
        vals = [x.strip() for x in p["tag"].split("|") if x.strip()]
        w.append("(" + " OR ".join("(',' || COALESCE(h.tags,'') || ',') LIKE ?" for _ in vals) + ")")
        prm += [f"%,{x},%" for x in vals]
    if p.get("target"):  # assets discovered under one seed/scope
        w.append("h.target_id=?")
        prm.append(int(p["target"]))
    if p.get("domain"):  # assets whose hostname belongs to a domain seed
        w.append("LOWER(h.hostname) LIKE ?")
        prm.append(f"%{p['domain'].strip().lower()}")
    if p.get("cidr"):  # subnet filter via the stored integer ip_num range
        import ipaddress as _ip
        try:
            net = _ip.ip_network(p["cidr"].strip(), strict=False)
            if net.version == 4:
                w.append("h.ip_num BETWEEN ? AND ?")
                prm += [int(net.network_address), int(net.broadcast_address)]
        except ValueError:
            pass
    week_ago = db.iso(db.now() - timedelta(days=7))
    out = _paged(f"""SELECT h.*,
                        (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND v.status='open' AND v.vuln_id NOT LIKE 'telco-exposure-%') vulns,
                        (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND v.status='open' AND v.severity='critical' AND v.vuln_id NOT LIKE 'telco-exposure-%') vulns_critical,
                        (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND v.status='open' AND v.severity='high' AND v.vuln_id NOT LIKE 'telco-exposure-%') vulns_high,
                        (SELECT COUNT(*) FROM ports p WHERE p.ip=h.ip AND p.state='open' AND p.risk>=80) critical_ports,
                        (SELECT COUNT(*) FROM ports p WHERE p.ip=h.ip AND p.state='open' AND p.first_seen>=?) new_ports_7d,
                        (SELECT MAX(c.at) FROM changes c WHERE c.ip=h.ip) last_change_at
                     FROM hosts h WHERE {' AND '.join(w)}""",
                 [week_ago] + prm, p, _host_order(p),
                 count=f"SELECT COUNT(*) FROM hosts h WHERE {' AND '.join(w)}", count_params=prm)
    ctx = _console_assets({r["ip"] for r in out["rows"]})
    # one Nessus lookup table per page instead of 500 scan rows re-read for every asset
    nessus = _nessus_status_index(out["rows"])
    intel = db.intel_for(r["ip"] for r in out["rows"])
    for r in out["rows"]:
        r["asset"] = ctx.get(r["ip"])
        vt = intel.get(r["ip"], {}).get("virustotal")
        r["vt"] = {k: vt.get(k) for k in ("malicious", "suspicious", "harmless", "undetected", "reputation", "fetched_at", "link")} if vt else None
        r["ports"] = db.rows("SELECT port, proto, service, risk FROM ports WHERE ip=? AND state='open' ORDER BY port", (r["ip"],))
        r["nessus_status"] = _nessus_match(nessus, r["ip"], r.get("target_id"))
    return out


@app.post("/api/easm/host/{ip}/intel")
def host_intel_refresh(ip: str):
    """Ask VirusTotal about one address now (passive: the address itself is never contacted) and store the verdict."""
    if not db.one("SELECT 1 FROM hosts WHERE ip=?", (ip,)):
        raise HTTPException(404, "Unknown host")
    s = db.get_settings()
    if not s.get("vt_key"):
        raise HTTPException(400, "Add a VirusTotal API key in Settings → Integrations first")
    data, err = sources.virustotal_ip(ip, s["vt_key"])
    if err:
        raise HTTPException(502, f"VirusTotal: {err}")
    c = db.get_conn()
    db.save_intel(c, ip, {"virustotal": data})
    c.commit()
    return db.intel_for([ip]).get(ip, {})


@app.put("/api/easm/hosts/{ip}/watch")
def host_watch(ip: str, data: dict = Body(default={})):
    """Star / unstar an asset for the analyst watchlist. Any write-capable role may do it; the flag is global, not
    per-user, because it is an operational triage signal the whole team sees."""
    if not db.one("SELECT 1 FROM hosts WHERE ip=?", (ip,)):
        raise HTTPException(404, "Unknown host")
    watched = data.get("watched")
    if watched is None:
        watched = 1
    if isinstance(watched, str):
        watched = 1 if watched.lower() in ("1", "true", "yes", "on") else 0
    db.get_conn().execute("UPDATE hosts SET watched=? WHERE ip=?", (1 if watched else 0, ip))
    db.get_conn().commit()
    return {"ok": True, "ip": ip, "watched": bool(watched)}


def _nessus_status(ip, target_id=None):
    import json as _json
    settings = db.get_settings()
    configured = settings.get("nessus_enabled") == "1" and bool(settings.get("nessus_url"))
    rows = db.rows("SELECT id, target_id, status, started_at, finished_at, message, asset_ips FROM scans WHERE kind='nessus' ORDER BY id DESC LIMIT 500")
    for row in rows:
        try:
            targeted = ip in (_json.loads(row.get("asset_ips") or "[]") if row.get("asset_ips") else [])
        except (ValueError, TypeError):
            targeted = False
        if targeted or (not row.get("asset_ips") and target_id is not None and row.get("target_id") == target_id):
            return row
    # Findings that were imported (CSV paste or the API result pull) are Nessus evidence too — a scan that ran
    # through the import path never creates a scans row with kind='nessus', so without this the asset reads
    # "pending" while its Nessus findings are listed one tab away.
    imported = db.one("SELECT COUNT(*) n FROM vulns WHERE ip=? AND source LIKE '%nessus%'", (ip,))
    n = (imported or {}).get("n") or 0
    if n:
        last = db.one("SELECT MAX(last_seen) at FROM vulns WHERE ip=? AND source LIKE '%nessus%'", (ip,))
        return {"status": "imported", "findings": n, "started_at": (last or {}).get("at") or "",
                "message": f"{n} finding(s) imported from a Nessus scan result"}
    return {"status": "pending" if configured else "not_configured", "message": "No Nessus scan recorded for this asset"}


def _nessus_status_index(hosts):
    """Bind the last 500 Nessus scan rows once for a whole page. The old per-asset helper re-read that set for every
    row, which turned a 10k-row page into 5M row visits."""
    import json as _json
    settings = db.get_settings()
    rows = db.rows("SELECT id, target_id, status, started_at, finished_at, message, asset_ips FROM scans WHERE kind='nessus' ORDER BY id DESC LIMIT 500")
    by_ip, by_target = {}, {}
    for row in rows:
        try:
            ips = _json.loads(row.get("asset_ips") or "[]")
        except (ValueError, TypeError):
            ips = []
        for ip in ips or []:
            by_ip.setdefault(ip, row)
        if not ips and row.get("target_id") is not None:
            by_target.setdefault(row["target_id"], row)
    return {"configured": settings.get("nessus_enabled") == "1" and bool(settings.get("nessus_url")),
            "by_ip": by_ip, "by_target": by_target,
            "imported": {r["ip"]: r for r in db.rows("""SELECT ip, COUNT(*) findings, MAX(last_seen) at
                                                       FROM vulns WHERE source LIKE '%nessus%' GROUP BY ip""")}}


def _nessus_match(idx, ip, target_id=None):
    row = idx["by_ip"].get(ip) or idx["by_target"].get(target_id)
    if row:
        return row
    imp = idx["imported"].get(ip)
    if imp:
        return {"status": "imported", "findings": imp["findings"], "started_at": imp.get("at") or "",
                "message": f"{imp['findings']} finding(s) imported from a Nessus scan result"}
    return {"status": "pending" if idx["configured"] else "not_configured",
            "message": "No Nessus scan recorded for this asset"}


def _host_identity(h, ports=None):
    """Where each identity fact about a host came from. An address registry and a BGP table are authoritative
    for ownership; a hostname or OS from a scanner is what we observed; a passive database only claims it."""
    w = h.get("whois") or {}
    if isinstance(w, str):
        try:
            w = json.loads(w or "{}")
        except (ValueError, TypeError):
            w = {}
    rdap, route = (w.get("rdap") or {}), (w.get("routing") or {})
    measured = any(evidence.classify(p.get("source")) == "active" for p in (ports or []))
    facts = []

    def add(label, value, source, kind):
        if value:
            facts.append({"label": label, "value": str(value), "source": source, "kind": kind})

    add("ASN", h.get("asn"), "BGP routing table (RIPEstat)" if route.get("origin") else "RDAP (address registry)", "registry")
    add("Announced by", h.get("asn_holder"), "BGP routing table (RIPEstat)", "registry")
    add("Registrant", h.get("org"), "RDAP (address registry)" if rdap.get("org") else "BGP routing table (RIPEstat)", "registry")
    add("Allocation", h.get("netname"), "RDAP (address registry)", "registry")
    add("Country", h.get("country"), "RDAP (address registry)", "registry")
    add("Reverse DNS", h.get("hostname"),
        "Pointer record read during the active scan" if measured else "Passive intelligence (never confirmed by us)",
        "measured" if measured else "claimed")
    # The OS is only "measured" when nmap fingerprinted it. A name taken from a service banner is an inference about
    # what the host runs, and the UI says so rather than lending it the scanner's authority.
    if h.get("os_guess"):
        if h.get("os_source") == "banner":
            add("Device / OS", h.get("os_guess"), "Inferred from a service banner on this host", "claimed")
        else:
            add("Device / OS", h.get("os_guess"), "Nmap OS fingerprint", "measured")
    add("Attribution", h.get("attribution"), "Set by an operator during review", "operator")
    return facts


@app.get("/api/easm/host/{ip}")
def host_detail(ip: str):
    h = db.one("SELECT * FROM hosts WHERE ip=?", (ip,))
    if not h:
        raise HTTPException(404, "Unknown host")
    h["ports"] = db.rows("SELECT * FROM ports WHERE ip=? ORDER BY state, port", (ip,))
    # every port carries its state; claimed (third-party database only) and unverified ports are listed but never
    # counted as open
    h["port_counts"] = {k: sum(1 for p in h["ports"] if p.get("state") == k) for k in ("open", "claimed", "unverified", "closed")}
    h["vulns"] = db.rows("""SELECT * FROM vulns WHERE ip=? AND vuln_id NOT LIKE 'telco-exposure-%' ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                            WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, last_seen DESC""", (ip,))
    h["web"] = db.rows("SELECT * FROM web WHERE ip=? ORDER BY port", (ip,))
    h["changes"] = db.rows("SELECT * FROM changes WHERE ip=? ORDER BY id DESC LIMIT 50", (ip,))
    lookup = _source_lookup(h["changes"])
    for ch in h["changes"]:
        ch["evidence"], ch["engines"] = _event_evidence(ch, lookup)
    h["asset"] = _console_assets({ip}).get(ip)
    try:
        h["whois"] = json.loads(h.get("whois") or "{}")
    except (ValueError, TypeError):
        h["whois"] = {}
    try:
        h["tags"] = [x for x in str(h.get("tags") or "").split(",") if x.strip()]
    except AttributeError:
        h["tags"] = []
    # Scan rows retain their actual engine and targeted asset scope. Combine these with
    # per-port/per-finding sources so the host panel can show provenance without guessing.
    scans = db.rows("SELECT id, kind, status, tool, started_at, finished_at, message, asset_ips FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 100", (h.get("target_id"),)) if h.get("target_id") else []
    try:
        import json as _json
        scans += [r for r in db.rows("SELECT id, kind, status, tool, started_at, finished_at, message, asset_ips FROM scans WHERE asset_ips IS NOT NULL AND asset_ips<>'' ORDER BY id DESC LIMIT 100")
                  if ip in (_json.loads(r.get("asset_ips") or "[]") if isinstance(r.get("asset_ips"), str) else [])]
    except (ValueError, TypeError):
        pass
    h["scan_history"] = sorted({r["id"]: r for r in scans}.values(), key=lambda r: r["id"], reverse=True)[:20]
    # seed context (owner / LOB / tags / surface) so the asset view never shows blanks for what the operator typed
    if h.get("target_id"):
        t = db.one("SELECT label, value, owner, lob, tags, surface, profile FROM targets WHERE id=?", (h["target_id"],))
        h["seed"] = t
        for k in ("label", "value", "owner", "lob", "surface", "profile"):
            if t and t.get(k) and not h.get(k):
                h[k] = t[k]
    sources = set()
    for row in h["ports"] + h["web"]:
        sources.update(evidence.tokens(row))
    for row in h["vulns"]:
        if not str(row.get("vuln_id", "")).startswith("telco-exposure-"):
            sources.update(evidence.tokens(row))
    for r in h["scan_history"]:
        sources.update(evidence.tokens(str(r.get("tool") or r.get("kind") or "")))
    # one name per engine: "nmap-udp" is the same scanner as "nmap", and a repeat is never a second source
    h["scan_sources"] = sorted({t.split("-", 1)[0] for t in sources if t}, key=str.casefold)
    _annotate_evidence(h["ports"])
    _annotate_evidence(h["vulns"])
    _annotate_evidence(h["web"])
    h["evidence"] = {
        "ports": evidence.summary(h["ports"]),
        "vulns": evidence.summary([r for r in h["vulns"] if not str(r.get("vuln_id", "")).startswith("telco-exposure-")]),
        "web": evidence.summary(h["web"]),
    }
    h["identity"] = _host_identity(h, h["ports"])
    h["intel"] = db.intel_for([ip]).get(ip, {})
    # A host with no Nessus run is explicitly pending when Nessus is configured.
    h["nessus_last_scan"] = _nessus_status(ip, h.get("target_id"))
    h["nessus_status"] = h["nessus_last_scan"].get("status", "unknown")
    return h


# ------------------------------------------------------------------ tag library (custom tags for seeds and assets)
def _tag_library():
    try:
        lib = json.loads(db.get_settings().get("tag_library") or "[]")
    except (ValueError, TypeError):
        lib = []
    return [str(t).strip() for t in lib if str(t).strip()]


def _save_tag_library(tags):
    conn = db.get_conn()
    conn.execute("UPDATE settings SET value=? WHERE key='tag_library'", (json.dumps(sorted(set(tags), key=str.casefold)),))
    conn.commit()


@app.get("/api/easm/tags")
def tags_list():
    use = {}
    for r in db.rows("SELECT COALESCE(tags,'') tags FROM targets"):
        for t in r["tags"].split(","):
            if t.strip():
                use[t.strip()] = use.get(t.strip(), 0) + 1
    for r in db.rows("SELECT COALESCE(tags,'') tags FROM hosts"):
        for t in r["tags"].split(","):
            if t.strip():
                use[t.strip()] = use.get(t.strip(), 0) + 1
    return {"library": _tag_library(), "usage": use}


@app.post("/api/easm/tags")
def tags_add(data: dict = Body(...)):
    name = str(data.get("name") or "").strip()[:40]
    if not name:
        raise HTTPException(400, "Tag name required")
    lib = _tag_library()
    if name not in lib:
        _save_tag_library(lib + [name])
    return {"library": _tag_library()}


@app.delete("/api/easm/tags/{name}")
def tags_delete(name: str):
    _save_tag_library([t for t in _tag_library() if t.casefold() != name.casefold()])
    return {"library": _tag_library()}


@app.put("/api/easm/host/{ip}/owner")
def host_owner(ip: str, data: dict = Body(...)):
    """Set the owner and line of business of one asset. Empty values clear the override and fall back to the seed's."""
    conn = db.get_conn()
    if not conn.execute("SELECT 1 FROM hosts WHERE ip=?", (ip,)).fetchone():
        raise HTTPException(404, "No such asset")
    conn.execute("UPDATE hosts SET owner=?, lob=? WHERE ip=?",
                 (str(data.get("owner") or "").strip()[:120] or None, str(data.get("lob") or "").strip()[:120] or None, ip))
    conn.commit()
    return {"ok": True}


@app.put("/api/easm/host/{ip}/tags")
def host_tags(ip: str, data: dict = Body(...)):
    tags = data.get("tags")
    if isinstance(tags, str):
        tags = tags.split(",")
    joined = ",".join(dict.fromkeys(str(t).strip()[:40] for t in (tags or []) if str(t).strip()))
    conn = db.get_conn()
    changed = conn.execute("UPDATE hosts SET tags=? WHERE ip=?", (joined, ip)).rowcount
    conn.commit()
    if not changed:
        raise HTTPException(404, "Unknown host")
    return {"ok": True, "tags": joined}


# ------------------------------------------------------------------ web apps
def _data_file(path, subdir):
    """Resolve a stored artifact path, but only inside <data dir>/<subdir>. The path comes from the DB, which an
    import, a restored backup or a future writer bug could populate with anything — '../../etc/passwd' or
    '/data/secret.key' must never be streamed back. Returns the real path or None."""
    if not path:
        return None
    base = os.path.realpath(os.path.join(os.path.dirname(db.DB_PATH), subdir))
    real = os.path.realpath(str(path))
    if os.path.commonpath([base, real]) != base or not os.path.isfile(real):
        return None
    return real


@app.get("/api/easm/page-html")
def page_html(url: str):
    """The HTML a crawled page served on the last scan (site mirror). Plain text, never rendered."""
    import gzip
    from fastapi.responses import PlainTextResponse
    row = db.one("SELECT html_path FROM page_shots WHERE url=?", (url,))
    path = _data_file(row.get("html_path") if row else None, "mirror")
    if not path:
        raise HTTPException(404, "No HTML saved for this page yet — it is mirrored on the next scan")
    with gzip.open(path, "rb") as fh:
        return PlainTextResponse(fh.read().decode("utf-8", errors="replace"), media_type="text/plain; charset=utf-8")


@app.get("/api/easm/web/snapshot")
def web_snapshot(ip: str, port: int):
    """The HTML a web service served on its last scan. Returned as text/plain so it is shown, never rendered."""
    import gzip
    from fastapi.responses import PlainTextResponse
    row = db.one("SELECT snapshot_path FROM web WHERE ip=? AND port=?", (ip, port))
    path = _data_file(row.get("snapshot_path") if row else None, "snapshots")
    if not path:
        raise HTTPException(404, "No snapshot for this service yet — it is captured on the next scan")
    with gzip.open(path, "rb") as fh:
        body = fh.read().decode("utf-8", errors="replace")
    return PlainTextResponse(body, media_type="text/plain; charset=utf-8")


@app.get("/api/easm/web")
def web(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("q"):
        w.append("(web.ip LIKE ? OR web.title LIKE ? OR web.server LIKE ? OR web.tech LIKE ?)")
        prm += [f"%{p['q']}%"] * 4
    if p.get("ip"):
        w.append("web.ip=?")
        prm.append(p["ip"])
    if p.get("ips"):
        ips = [x.strip() for x in p["ips"].split(",") if x.strip()]
        if ips:
            w.append(f"web.ip IN ({','.join('?' * len(ips))})")
            prm += ips
    if p.get("grade"):
        w.append("web.tls_grade=?")
        prm.append(p["grade"])
    eq, ep = _evidence_clause(p, "web.source")
    if eq:
        w.append(eq)
        prm += ep
    out = _paged(f"SELECT web.*, h.asn, h.asn_holder, h.country FROM web LEFT JOIN hosts h ON h.ip=web.ip WHERE {' AND '.join(w)}", prm, p, "web.ip, web.port")
    ctx = _console_assets({r["ip"] for r in out["rows"]})
    for r in out["rows"]:
        r["asset"] = ctx.get(r["ip"])
    _annotate_evidence(out["rows"])
    return out


@app.get("/api/easm/technologies")
def technologies():
    """Web technologies observed on the external surface, grouped for the inventory view.

    Every name comes from a fingerprint an engine actually stored on a `web` row (httpx / whatweb / Wappalyzer
    output in `web.tech`), plus the HTTP Server product. The asset list behind each name is what makes the section
    actionable: click a technology and see exactly which hosts expose it."""
    rows = db.rows("SELECT ip, port, scheme, url, title, server, tech, source FROM web ORDER BY ip, port")
    found = {}
    for r in rows:
        names = []
        try:
            tech = json.loads(r.get("tech") or "[]")
            if isinstance(tech, list):
                names.extend(str(x).strip() for x in tech if str(x).strip())
        except (ValueError, TypeError):
            pass
        srv = str(r.get("server") or "").strip()
        if srv:
            # "nginx/1.18.0" -> "nginx": the version belongs in the asset detail, not in the technology name
            names.append(srv.split("/", 1)[0].strip())
        seen = set()
        for name in names:
            key = name.lower()
            if key in seen or len(key) > 80:
                continue
            seen.add(key)
            rec = found.setdefault(key, {"name": name, "count": 0, "assets": []})
            rec["count"] += 1
            if len(rec["assets"]) < 250:
                rec["assets"].append({"ip": r["ip"], "port": r["port"], "scheme": r.get("scheme") or "https",
                                      "title": r.get("title") or "", "server": srv,
                                      "source": r.get("source") or ""})
    out = sorted(found.values(), key=lambda x: (-x["count"], x["name"].lower()))
    return {"total": len(out), "hosts": len({r["ip"] for r in rows}), "web_rows": len(rows), "rows": out}


# ------------------------------------------------------------------ findings / assessment report
@app.get("/api/easm/findings")
def findings():
    return {
        "by_category": db.rows("""SELECT COALESCE(NULLIF(category,''),'Other') category, COUNT(*) n,
            SUM(severity='critical') critical, SUM(severity='high') high, SUM(severity='medium') medium, SUM(severity='low') low
            FROM vulns WHERE status='open' AND vuln_id NOT LIKE 'telco-exposure-%' GROUP BY 1 ORDER BY n DESC"""),
        "kev": db.rows("""SELECT vuln_id, name, severity, cvss, epss, COUNT(*) hosts, GROUP_CONCAT(DISTINCT ip) ips
                          FROM vulns WHERE status='open' AND kev=1 AND vuln_id NOT LIKE 'telco-exposure-%' GROUP BY vuln_id ORDER BY cvss DESC"""),
        "remediation": db.rows(f"""SELECT COALESCE(NULLIF(remediation,''),'Review the finding') remediation, severity, COUNT(*) hosts,
            GROUP_CONCAT(DISTINCT vuln_id) ids FROM vulns WHERE status='open' AND severity IN ('critical','high') AND vuln_id NOT LIKE 'telco-exposure-%' AND {CONF}
            GROUP BY remediation ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 ELSE 1 END DESC, hosts DESC LIMIT 20"""),
        "exposed_services": db.rows("""SELECT ip, port, proto, service, product, version, risk FROM ports WHERE state='open' AND risk>=75 ORDER BY risk DESC, ip LIMIT 40"""),
        "totals": db.one("""SELECT (SELECT COUNT(*) FROM hosts WHERE up=1) hosts, (SELECT COUNT(*) FROM ports WHERE state='open') ports,
            (SELECT COUNT(*) FROM web) web, (SELECT COUNT(*) FROM vulns WHERE status='open' AND vuln_id NOT LIKE 'telco-exposure-%') vulns,
            (SELECT COUNT(*) FROM vulns WHERE status='open' AND kev=1 AND vuln_id NOT LIKE 'telco-exposure-%') kev"""),
    }


# ------------------------------------------------------------------ export (CSV / JSON)
_EXPORTS = {
    "vulns": ("SELECT ip, port, vuln_id, name, severity, cvss, epss, kev, category, source, status, remediation, first_seen, last_seen FROM vulns WHERE status!='fixed' AND vuln_id NOT LIKE 'telco-exposure-%' ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC",
              ["ip", "port", "vuln_id", "name", "severity", "cvss", "epss", "kev", "category", "source", "evidence", "status", "remediation", "first_seen", "last_seen"]),
    "hosts": ("SELECT ip, hostname, os_guess, open_ports, risk, first_seen, last_seen FROM hosts WHERE up=1 ORDER BY risk DESC",
              ["ip", "hostname", "os_guess", "open_ports", "risk", "first_seen", "last_seen"]),
    "ports": ("SELECT ip, port, proto, service, product, version, risk, source, state, first_seen, last_seen FROM ports WHERE state='open' ORDER BY risk DESC",
              ["ip", "port", "proto", "service", "product", "version", "risk", "source", "evidence", "state", "first_seen", "last_seen"]),
    "web": ("SELECT ip, port, scheme, url, status, title, server, tls_grade, cdn, waf, source FROM web ORDER BY ip, port",
            ["ip", "port", "scheme", "url", "status", "title", "server", "tls_grade", "cdn", "waf", "source", "evidence"]),
}


@app.get("/api/easm/export/{kind}")
def export(kind: str, fmt: str = "csv"):
    """Download findings / hosts / ports / web services as CSV or JSON for a SIEM, a ticket or a report."""
    if kind not in _EXPORTS:
        raise HTTPException(404, "Unknown export")
    sql, cols = _EXPORTS[kind]
    rows = _annotate_evidence(db.rows(sql))
    stamp = db.iso()[:10]
    if fmt == "json":
        return JSONResponse({"generated": db.iso(), "kind": kind, "count": len(rows), "rows": rows},
                            headers={"Content-Disposition": f'attachment; filename="easm-{kind}-{stamp}.json"'})
    import csv
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="easm-{kind}-{stamp}.csv"'})


# ------------------------------------------------------------------ attack-surface inventory: net blocks
@app.get("/api/easm/netblocks")
def netblocks():
    """Live hosts grouped into /24 net blocks, each tagged with the ASN and owner we resolved — the 'what networks
    is my surface spread across' view. Derived from the hosts table, no extra lookups."""
    rows = db.rows("""SELECT ip, asn, asn_holder, org, country, risk, open_ports FROM hosts WHERE up=1""")
    blocks = {}
    for r in rows:
        ip = r["ip"]
        if db.ip_to_num(ip) is None or "." not in ip:
            continue
        cidr = ".".join(ip.split(".")[:3]) + ".0/24"
        b = blocks.setdefault(cidr, {"netblock": cidr, "asn": r["asn"] or "", "asn_holder": r["asn_holder"] or "",
                                     "org": r["org"] or "", "country": r["country"] or "", "hosts": 0, "ports": 0, "top_risk": 0})
        b["hosts"] += 1
        b["ports"] += r["open_ports"] or 0
        b["top_risk"] = max(b["top_risk"], r["risk"] or 0)
        b["asn"] = b["asn"] or (r["asn"] or "")
        b["org"] = b["org"] or (r["org"] or "")
    out = sorted(blocks.values(), key=lambda x: (-x["hosts"], x["netblock"]))
    return {"rows": out, "total": len(out)}


# ------------------------------------------------------------------ attack-surface inventory: domains
@app.get("/api/easm/domains")
def domains():
    """Registered domains / host targets with their sub-domain counts and soonest certificate expiry — the top of the
    attack-surface tree. Built from the targets you added plus the sub-domains and web certificates discovered."""
    import json as _j
    rows = db.rows("""SELECT t.id, t.label, t.value, t.kind, t.created_at, t.last_scan_at,
                      (SELECT COUNT(*) FROM subdomains s WHERE s.target_id=t.id) subdomains
                      FROM targets t WHERE t.enabled=1 ORDER BY subdomains DESC, t.id DESC""")
    # A host is stored under the seed that last scanned it, so a domain seed and the IP seed that resolves to it
    # used to disagree: the domain row had no addresses and its panel showed 0 hosts / 0 ports / 0 findings even
    # though the host was right there. Resolve every target from three sources: the hosts linked to it, the
    # addresses recorded on its sub-domains, and any host whose hostname belongs to the domain.
    all_hosts = db.rows("SELECT ip, hostname, up, target_id FROM hosts")
    subs = db.rows("SELECT target_id, host, ips FROM subdomains")
    linked = {}
    for h in all_hosts:
        if h.get("target_id") is not None:
            linked.setdefault(h["target_id"], []).append(h)
    for r in rows:
        name = str(r["value"] or "").strip().lower().split("/")[0]
        ips = set()
        for h in linked.get(r["id"], []):
            if h.get("up") and h.get("ip"):
                ips.add(h["ip"])
        for s in subs:
            if s["target_id"] != r["id"] or not s.get("ips"):
                continue
            for ip in re.split(r"[,\s]+", str(s["ips"])):
                if ip.strip():
                    ips.add(ip.strip())
        if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", name):
            for h in all_hosts:
                hn = str(h.get("hostname") or "").lower()
                if h.get("up") and h.get("ip") and (hn == name or hn.endswith("." + name)):
                    ips.add(h["ip"])
        r["ips_list"] = sorted(ips)
        r["hosts"] = len(r["ips_list"])
        r["ips"] = ", ".join(r["ips_list"])
        # soonest cert expiry per resolved address (from stored TLS on its open ports)
        days = None
        for ip in r["ips_list"]:
            for p in db.rows("SELECT tls FROM ports WHERE ip=? AND state='open' AND tls IS NOT NULL", (ip,)):
                try:
                    dl = (_j.loads(p["tls"]) or {}).get("days_left")
                except ValueError:
                    dl = None
                if dl is not None and (days is None or dl < days):
                    days = dl
        r["cert_days"] = days
        # CDN / WAF / SaaS tags inferred from the fingerprinted web services on the resolved addresses
        tags = set()
        for ip in r["ips_list"]:
            for w in db.rows("SELECT cdn, waf, tech FROM web WHERE ip=?", (ip,)):
                for v in (w["cdn"], w["waf"]):
                    if v:
                        tags.add(str(v).upper().split()[0])
                if w["tech"] and any(x in w["tech"].lower() for x in ("wordpress", "shopify", "salesforce", "hubspot", "zendesk")):
                    tags.add("SAAS")
        r["tags"] = sorted(tags)[:4]
    # registrar + expiry straight from the registry (RDAP via rdap.org, cached ~24h in intel) — the Domains view
    # would otherwise have nothing honest to put in its Registrar column.
    # The registry only knows registered domains: a seed like airtel-talk.airtel.com is looked up as airtel.com.
    # A lookup that still fails is cached for 6h, so the page does not pay a failed round trip on every load.
    from . import attribution as _attr
    for r in rows[:40]:
        val = str(r["value"] or "").strip().lower().split("/")[0]
        if r["kind"] != "host" or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", val):
            r["registrar"], r["expiry"] = "", ""
            continue
        val = _attr.registrable(val) or val
        res = cached_call("rdap-domain", val, 86400, lambda val=val: intel.rdap_domain(val), neg_ttl=21600)
        d = res[0] if isinstance(res, (list, tuple)) and res and isinstance(res[0], dict) else {}
        r["registrar"] = d.get("registrar") or ""
        r["expiry"] = d.get("expiry") or ""
    return {"rows": rows, "total": len(rows)}


@app.get("/api/easm/recon/events")
def recon_events(request: Request):
    """Everything BBOT found that has no inventory table of its own — code repositories, cloud buckets, sister
    domains in the same Microsoft tenant, social profiles, mobile apps, e-mail addresses, findings — with a count per
    type so the Recon intelligence page can show one tab per kind."""
    from . import bbot_engine
    bbot_engine.ensure_schema()
    p = dict(request.query_params)
    # only what Aether has no table for: ports, host names, web, findings and e-mails BBOT reports are already shown
    # (and de-duplicated) on their own inventory pages, so repeating them here would be noise. ?all=1 lists everything.
    mapped = [] if p.get("all") == "1" else list(bbot_engine.MAPPED_TYPES)
    skip = f"e.type NOT IN ({','.join('?' * len(mapped))})" if mapped else "1=1"
    w, prm = [skip], list(mapped)
    if p.get("type"):
        w.append("e.type=?")
        prm.append(str(p["type"]).upper()[:40])
    if p.get("target"):
        w.append("e.target_id=?")
        prm.append(_int_param(p.get("target"), 0, 0, 10**9))
    if p.get("q"):
        w.append("(e.data LIKE ? OR e.host LIKE ? OR e.module LIKE ? OR e.tags LIKE ?)")
        prm += [f"%{p['q'][:120]}%"] * 4
    where = " AND ".join(w)
    out = _paged(f"""SELECT e.target_id, t.label seed, e.type, e.data, e.host, e.module, e.evidence, e.tags, e.detail,
                            e.first_seen, e.last_seen FROM bbot_events e LEFT JOIN targets t ON t.id=e.target_id WHERE {where}""",
                 prm, p, "e.last_seen DESC, e.type, e.data")
    out["types"] = db.rows(f"SELECT type, COUNT(*) n FROM bbot_events e WHERE {skip} GROUP BY type ORDER BY n DESC", mapped)
    out["covered_elsewhere"] = 0 if not mapped else db.one(
        f"SELECT COUNT(*) n FROM bbot_events WHERE type IN ({','.join('?' * len(mapped))})", mapped)["n"]
    return out


@app.get("/api/easm/whois")
def whois_domain(domain: str = ""):
    """Best-effort RDAP registration record for one registered domain (registrar, expiry, status, nameservers).
    Passive + cached ~24h in intel; returns an `error` field instead of raising so the UI can degrade to '—'."""
    result = cached_call("rdap-domain", domain.lower().strip(), 86400, lambda: intel.rdap_domain(domain))
    data, err = result if isinstance(result, (list, tuple)) and len(result) == 2 else (None, "Cache returned invalid response")
    return {"domain": domain, "error": err or "", "whois": data or {}}


@app.get("/api/easm/dns")
def dns_records(request: Request):
    """Resolved DNS records (A / AAAA / CNAME / MX / NS / TXT) for domain targets and their sub-domains."""
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("type"):
        w.append("type=?")
        prm.append(p["type"])
    if p.get("q"):
        w.append("(host LIKE ? OR value LIKE ?)")
        prm += [f"%{p['q']}%"] * 2
    out = _paged(f"SELECT host, type, value, first_seen, last_seen FROM dns_records WHERE {' AND '.join(w)}", prm, p, "host, type")
    out["types"] = [r["type"] for r in db.rows("SELECT DISTINCT type FROM dns_records ORDER BY type")]
    return out


@app.get("/api/easm/takeovers")
def takeovers(request: Request):
    """Subdomain-takeover candidates: dangling CNAMEs pointing at claimable third-party services."""
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("state"):
        w.append("state=?"); prm.append(p["state"])
    if p.get("q"):
        w.append("(host LIKE ? OR cname LIKE ? OR service LIKE ?)"); prm += [f"%{p['q']}%"] * 3
    rows = db.rows(f"""SELECT id, target_id, host, cname, service, severity, status, confidence, state, evidence,
                       first_seen, last_seen, last_scan_id FROM takeovers WHERE {' AND '.join(w)}
                       ORDER BY CASE confidence WHEN 'confirmed' THEN 0 ELSE 1 END,
                       CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, last_seen DESC""", prm)
    counts = {r["k"]: r["n"] for r in db.rows("SELECT COALESCE(state,'open') k, COUNT(*) n FROM takeovers GROUP BY state")}
    summary = db.one("""SELECT COUNT(*) total,
                        SUM(CASE WHEN confidence='confirmed' THEN 1 ELSE 0 END) confirmed,
                        SUM(CASE WHEN severity='high' THEN 1 ELSE 0 END) high
                        FROM takeovers WHERE state='open'""")
    return {"rows": rows, "total": len(rows), "counts": counts, "summary": summary}


@app.post("/api/easm/takeovers/{tid}")
def update_takeover(tid: int, data: dict = Body(default={})):
    """Change a takeover candidate's triage state: open | acknowledged | resolved | ignored."""
    state = str(data.get("state") or "").strip().lower()
    if state not in ("open", "acknowledged", "resolved", "ignored"):
        raise HTTPException(400, "state must be one of open, acknowledged, resolved, ignored")
    n = db.get_conn().execute("UPDATE takeovers SET state=? WHERE id=?", (state, tid)).rowcount
    db.get_conn().commit()
    if not n:
        raise HTTPException(404, "No such takeover candidate")
    return {"ok": True, "state": state}


@app.post("/api/easm/attribution")
def set_attribution(data: dict = Body(default={})):
    """Discovery attribution review — mark a host (or sub-domain) owned | third-party | out-of-scope | unverified."""
    value = str(data.get("attribution") or "").strip().lower()
    if value not in ("unverified", "owned", "third-party", "out-of-scope"):
        raise HTTPException(400, "attribution must be unverified, owned, third-party or out-of-scope")
    ip, host = data.get("ip"), data.get("host")
    if ip:
        n = db.get_conn().execute("UPDATE hosts SET attribution=? WHERE ip=?", (value, ip)).rowcount
    elif host:
        n = db.get_conn().execute("UPDATE subdomains SET attribution=? WHERE host=?", (value, host)).rowcount
    else:
        raise HTTPException(400, "provide ip or host")
    db.get_conn().commit()
    return {"ok": True, "attribution": value, "updated": n}


_SLA_DAYS = {"critical": 7, "high": 14, "medium": 30, "low": 90, "info": 90}


@app.get("/api/easm/remediation")
def remediation(request: Request):
    """Remediation hub: open findings grouped into prioritised remediation actions with owner / SLA / status."""
    p = dict(request.query_params)
    # group open vulns by a stable signature (remediation text, else name) + severity
    grouped = db.rows("""SELECT COALESCE(NULLIF(remediation,''), name) AS title, severity, category,
                         COUNT(DISTINCT ip) AS hosts, COUNT(*) AS findings,
                         GROUP_CONCAT(DISTINCT vuln_id) AS ids, MAX(kev) AS kev, MAX(cvss) AS cvss, MIN(first_seen) AS first_seen
                         FROM vulns WHERE status='open' GROUP BY title, severity ORDER BY
                         CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                         hosts DESC""")
    import hashlib
    stored = {r["sig"]: r for r in db.rows("SELECT * FROM remediation")}
    out = []
    for g in grouped:
        sig = hashlib.sha1(f"{g['severity']}|{g['title']}".encode()).hexdigest()[:16]
        st = stored.get(sig) or {}
        sla = _SLA_DAYS.get((g["severity"] or "").lower(), 30)
        due = st.get("due_at") or (db.iso(db.now() + timedelta(days=sla)) if g.get("first_seen") else "")
        status = st.get("status") or "open"
        overdue = bool(due and status not in ("resolved", "accepted") and db.iso() > due)
        out.append({"sig": sig, "title": g["title"], "severity": g["severity"], "category": g["category"],
                    "hosts": g["hosts"], "findings": g["findings"], "ids": g["ids"], "kev": g["kev"], "cvss": g["cvss"],
                    "owner": st.get("owner") or "", "status": status, "due_at": due, "sla_days": sla,
                    "note": st.get("note") or "", "overdue": overdue, "first_seen": g.get("first_seen")})
    if p.get("status"):
        out = [o for o in out if o["status"] == p["status"]]
    if p.get("owner"):
        out = [o for o in out if o["owner"] == p["owner"]]
    counts = {"open": 0, "in-progress": 0, "resolved": 0, "accepted": 0, "overdue": 0}
    for o in out:
        counts[o["status"]] = counts.get(o["status"], 0) + 1
        if o["overdue"]:
            counts["overdue"] += 1
    owners = sorted({o["owner"] for o in out if o["owner"]})
    return {"rows": out, "total": len(out), "counts": counts, "owners": owners}


@app.post("/api/easm/remediation/{sig}")
def update_remediation(sig: str, data: dict = Body(default={})):
    """Assign owner / status / due-date / note to a remediation item (persisted by its signature)."""
    now = db.iso()
    row = db.one("SELECT sig FROM remediation WHERE sig=?", (sig,))
    fields = {k: str(data.get(k)) for k in ("owner", "status", "due_at", "note", "title", "severity", "category") if k in data}
    valid_status = ("open", "in-progress", "resolved", "accepted")
    if "status" in fields and fields["status"] not in valid_status:
        raise HTTPException(400, f"status must be one of {', '.join(valid_status)}")
    c = db.get_conn()
    if not row:
        c.execute("INSERT INTO remediation(sig, title, severity, category, owner, status, due_at, note, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (sig, fields.get("title", ""), fields.get("severity", ""), fields.get("category", ""),
                   fields.get("owner", ""), fields.get("status", "open"), fields.get("due_at", ""), fields.get("note", ""), now, now))
    else:
        sets = ", ".join(f"{k}=?" for k in fields) + (", " if fields else "") + "updated_at=?"
        c.execute(f"UPDATE remediation SET {sets} WHERE sig=?", list(fields.values()) + [now, sig])
    c.commit()
    return {"ok": True}


@app.get("/api/easm/leaked")
def leaked(request: Request):
    """Leaked / breached credentials for the organisation's accounts (from a breach feed or CSV import)."""
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("q"):
        w.append("(account LIKE ? OR source LIKE ?)")
        prm += [f"%{p['q']}%"] * 2
    # password_hint is not selected: imports discard passwords, so the column is empty by design and returning it
    # only invites a UI to render a "Passwords" column that can never show anything.
    return _paged(f"SELECT id, account, domain, source, breach_date, first_seen FROM leaked_creds WHERE {' AND '.join(w)}", prm, p, "breach_date DESC, id DESC")


IMPORT_FORMATS = {
    "nessus-csv": ("Nessus CSV", "nessus"), "nessus-xml": ("Nessus .nessus (XML)", "nessus"),
    "openvas-csv": ("OpenVAS / Greenbone CSV", "openvas"), "qualys-csv": ("Qualys CSV", "qualys"),
    "generic-csv": ("Other CSV (columns matched by name)", "import"),
}
_SEV_WORDS = {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium", "low": "low",
              "none": "info", "": "info", "info": "info", "informational": "info", "log": "info", "debug": "info"}


def _import_records(fmt, text):
    """Normalise a scanner export into [{ip, port, vid, name, severity, cvss, solution}] — one parser per template, so a
    Qualys report (1-5 severities, preamble lines before the header) or an OpenVAS one (NVT names, OIDs) imports as
    faithfully as a Nessus CSV."""
    import csv
    import io
    out = []
    if fmt == "nessus-xml":
        import xml.etree.ElementTree as ET
        try:
            root = ET.fromstring(text.encode("utf-8", "replace"))
        except ET.ParseError:
            raise HTTPException(400, "Not a .nessus XML file (export the scan as Nessus, not CSV, for this template)")
        for rh in root.iter("ReportHost"):
            ip = next((t.text for t in rh.iter("tag") if t.get("name") == "host-ip"), None) or rh.get("name") or ""
            for it in rh.iter("ReportItem"):
                cves = [c.text.strip().upper() for c in it.findall("cve") if c.text]
                pid = it.get("pluginID") or ""
                out.append({"ip": ip, "port": int(it.get("port") or 0), "name": it.get("pluginName") or "Nessus finding",
                            "vid": cves[0] if cves else (f"nessus-{pid}" if pid else ""),
                            "severity": {"4": "critical", "3": "high", "2": "medium", "1": "low"}.get(it.get("severity") or "0", "info"),
                            "cvss": float(it.findtext("cvss3_base_score") or it.findtext("cvss_base_score") or 0),
                            "solution": (it.findtext("solution") or "").strip()})
        return out
    lines = text.splitlines()
    if fmt == "qualys-csv":   # Qualys puts report metadata above the real header row
        start = next((i for i, ln in enumerate(lines) if '"QID"' in ln or ",QID," in ln or ln.startswith("QID,")), 0)
        lines = lines[start:]
    try:
        reader = csv.DictReader(io.StringIO("\n".join(lines)))
        rows = list(reader)
    except csv.Error:
        raise HTTPException(400, "Could not parse the CSV")

    def pick(row, *names):
        low = {str(k or "").strip().lower(): v for k, v in row.items()}
        for nm in names:
            v = low.get(nm.lower())
            if v not in (None, ""):
                return str(v).strip()
        return ""

    def num(x):
        try:
            return float(str(x).split()[0])
        except (ValueError, IndexError):
            return 0.0
    for row in rows:
        if fmt == "qualys-csv":
            ip, qid = pick(row, "IP"), pick(row, "QID")
            cves = [c.strip().upper() for c in re.split(r"[,\s]+", pick(row, "CVE ID", "CVE")) if c.strip().upper().startswith("CVE-")]
            out.append({"ip": ip, "port": int(num(pick(row, "Port"))), "name": pick(row, "Title") or f"Qualys QID {qid}",
                        "vid": cves[0] if cves else (f"qualys-{qid}" if qid else ""),
                        "severity": {"5": "critical", "4": "high", "3": "medium", "2": "low"}.get(pick(row, "Severity")[:1], "info"),
                        "cvss": num(pick(row, "CVSS3.1 Base", "CVSS3 Base", "CVSS Base")), "solution": pick(row, "Solution")})
        elif fmt == "openvas-csv":
            oid = pick(row, "NVT OID", "OID")
            cves = [c.strip().upper() for c in re.split(r"[,\s]+", pick(row, "CVEs", "CVE")) if c.strip().upper().startswith("CVE-")]
            sev = _SEV_WORDS.get(pick(row, "Severity").lower(), "")
            cvss = num(pick(row, "CVSS", "Severity Score"))
            if not sev:
                sev = "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low" if cvss > 0 else "info"
            out.append({"ip": pick(row, "IP", "Host"), "port": int(num(pick(row, "Port"))), "name": pick(row, "NVT Name", "Name") or "OpenVAS finding",
                        "vid": cves[0] if cves else (f"openvas-{oid}" if oid else ""), "severity": sev, "cvss": cvss,
                        "solution": pick(row, "Solution", "Summary")})
        else:   # nessus-csv and generic-csv: columns matched by their usual names
            cve = pick(row, "CVE", "CVE ID", "CVEs").split(",")[0].strip().upper()
            pid = pick(row, "Plugin ID", "PluginID", "Plugin", "QID", "ID", "Check ID")
            name = pick(row, "Name", "Plugin Name", "Vulnerability", "Title", "Finding")
            cvss = num(pick(row, "CVSS v3.0 Base Score", "CVSS3 Base Score", "CVSS", "CVSS Base Score", "Score"))
            sev = _SEV_WORDS.get(pick(row, "Risk", "Severity").lower())
            if sev is None:
                sev = "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low" if cvss > 0 else "info"
            pre = "nessus" if fmt == "nessus-csv" else "import"
            out.append({"ip": pick(row, "Host", "IP Address", "IP", "Address", "Asset"), "port": int(num(pick(row, "Port"))),
                        "name": name or f"{IMPORT_FORMATS[fmt][0]} finding",
                        "vid": cve if cve.startswith("CVE-") else (f"{pre}-{pid}" if pid else (f"{pre}-" + name[:40] if name else "")),
                        "severity": sev, "cvss": cvss, "solution": pick(row, "Solution", "Steps to Remediate", "Remediation", "Fix")})
    return out


@app.post("/api/easm/import/nessus")
def import_nessus(data: dict = Body(...)):
    """Import a vulnerability-scanner export. `format` picks the template: nessus-csv (default), nessus-xml,
    openvas-csv, qualys-csv or generic-csv. Creates/updates hosts + findings, tagged with the scanner they came from.
    `target_id` attaches the imported hosts to a current seed; otherwise they land on the external surface."""
    fmt = str(data.get("format") or "nessus-csv").strip().lower()
    if fmt not in IMPORT_FORMATS:
        raise HTTPException(400, f"format must be one of {', '.join(IMPORT_FORMATS)}")
    text = str(data.get("csv") or data.get("content") or "")
    if not text.strip():
        raise HTTPException(400, "Nothing to import — upload or paste the exported scan.")
    label, engine = IMPORT_FORMATS[fmt]
    tid = data.get("target_id")
    tid = int(tid) if str(tid or "").isdigit() else None
    now = db.iso()
    c = db.get_conn()
    hosts, nv, skipped_info, bad = set(), 0, 0, 0
    for r in _import_records(fmt, text):
        ip = (r.get("ip") or "").strip()
        if not ip or db.ip_to_num(ip) is None or not r.get("vid"):
            bad += 1
            continue
        port, vid, sev = int(r.get("port") or 0), r["vid"], r.get("severity") or "info"
        if ip not in hosts:
            hosts.add(ip)
            c.execute("""INSERT INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen) VALUES (?,?,?,1,?,?)
                         ON CONFLICT(ip) DO UPDATE SET up=1, last_seen=excluded.last_seen,
                           target_id=COALESCE(hosts.target_id, excluded.target_id)""",
                      (ip, db.ip_to_num(ip), tid, now, now))
        if sev == "info":
            # Scanner exports list every informational plugin (scan information, service detection, OS detection)
            # as Info / Log. Those are recon facts about the host, not weaknesses: stored as open findings they
            # inflated the per-host risk count and the vulnerabilities tile. The Nessus API pull drops them too.
            skipped_info += 1
            continue
        vsrc = evidence.merge((db.one("SELECT source FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (ip, port, vid)) or {}).get("source"), engine)
        c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, category, remediation)
                     VALUES (?,?,?,?,?,?,?, 'open', ?,?, ?, ?)
                     ON CONFLICT(ip,port,vuln_id) DO UPDATE SET name=excluded.name, severity=excluded.severity,
                       cvss=excluded.cvss, last_seen=excluded.last_seen, remediation=excluded.remediation, status='open',
                       source=CASE WHEN COALESCE(excluded.source,'')='' THEN vulns.source ELSE excluded.source END""",
                  (ip, port, vid, r.get("name") or vid, sev, float(r.get("cvss") or 0), vsrc, now, now,
                   {"nessus": "Nessus", "openvas": "OpenVAS", "qualys": "Qualys"}.get(engine, "Imported"), r.get("solution") or ""))
        nv += 1
    c.commit()
    if not hosts:
        raise HTTPException(400, f"No rows with an IP address were found for the {label} template — check the template matches the file")
    return {"ok": True, "format": fmt, "hosts": len(hosts), "findings": nv, "informational_skipped": skipped_info, "unreadable_rows": bad}


@app.get("/api/easm/import/formats")
def import_formats():
    return {"formats": [{"key": k, "label": v[0]} for k, v in IMPORT_FORMATS.items()]}


@app.post("/api/easm/nessus/import-results")
def import_nessus_results(data: dict = Body(default={})):
    """Pull findings from the completed scans in a connected Nessus straight into EASM — no launch needed. This is
    the working path on Nessus Essentials, where Tenable blocks both API scan-creation and every export format but
    leaves the UI's JSON result endpoints readable. `ips` limits to those hosts; otherwise all completed-scan
    hosts are imported. `target_id` attaches new hosts to a seed; otherwise they land on the external surface."""
    s = db.get_settings()
    blocked = scanner.deep_engine_blockers({"nessus"}, s)
    if blocked:
        raise HTTPException(400, f"Nessus {list(blocked.values())[0]} — fix it on the Connectors page first")
    want = sorted({str(ip).strip() for ip in (data.get("ips") or []) if str(ip).strip()})
    tid = data.get("target_id")
    tid = int(tid) if str(tid or "").isdigit() else None
    res, err = sources.nessus_import_all(s, want or None, timeout=600)
    if err:
        raise HTTPException(400, err)
    if not res:
        return {"ok": True, "hosts": 0, "findings": 0, "message": "No findings to import."}
    now = db.iso()
    c = db.get_conn()
    nhosts, nv = 0, 0
    for ip, rec in res.items():
        if db.ip_to_num(ip) is None:
            continue
        nhosts += 1
        osname = (rec.get("os") or "").strip()
        hostname = (rec.get("hostname") or "").strip()
        prev_h = db.one("SELECT os_guess, os_source FROM hosts WHERE ip=?", (ip,)) or {}
        osname, osrc = db.better_os(prev_h.get("os_guess"), prev_h.get("os_source"), osname, "nessus" if osname else "")
        c.execute("""INSERT INTO hosts(ip, ip_num, target_id, up, hostname, os_guess, os_source, first_seen, last_seen)
                     VALUES (?,?,?,1,?,?,?,?,?)
                     ON CONFLICT(ip) DO UPDATE SET up=1, last_seen=excluded.last_seen,
                       target_id=COALESCE(hosts.target_id, excluded.target_id),
                       hostname=CASE WHEN COALESCE(excluded.hostname,'')='' THEN hosts.hostname ELSE excluded.hostname END,
                       os_guess=CASE WHEN COALESCE(excluded.os_guess,'')='' THEN hosts.os_guess ELSE excluded.os_guess END,
                       os_source=CASE WHEN COALESCE(excluded.os_guess,'')='' THEN hosts.os_source ELSE excluded.os_source END""",
                  (ip, db.ip_to_num(ip), tid, hostname or None, osname or None, osrc or None, now, now))
        for p, pr in sorted(rec.get("ports") or []):
            # Nessus measured this port, so it is active evidence — recorded alongside whichever engine saw it first,
            # otherwise an imported port keeps a passive-only or empty source and files as unverified.
            src = evidence.merge((db.one("SELECT source FROM ports WHERE ip=? AND port=? AND proto=?", (ip, p, pr)) or {}).get("source"), "nessus")
            c.execute("""INSERT INTO ports(ip, port, proto, state, source, first_seen, last_seen)
                         VALUES (?,?,?, 'open', ?,?,?)
                         ON CONFLICT(ip,port,proto) DO UPDATE SET state='open', last_seen=excluded.last_seen,
                           source=CASE WHEN COALESCE(excluded.source,'')='' THEN ports.source ELSE excluded.source END""",
                      (ip, p, pr, src, now, now))
        for v in rec.get("vulns") or []:
            vsrc = evidence.merge((db.one("SELECT source FROM vulns WHERE ip=? AND port=? AND vuln_id=?",
                                          (ip, v.get("port") or 0, v.get("vuln_id"))) or {}).get("source"), "nessus")
            c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, category, remediation)
                         VALUES (?,?,?,?,?,?,?, 'open', ?,?, ?, ?)
                         ON CONFLICT(ip,port,vuln_id) DO UPDATE SET name=excluded.name, severity=excluded.severity,
                           cvss=excluded.cvss, last_seen=excluded.last_seen, remediation=excluded.remediation, status='open',
                           source=CASE WHEN COALESCE(excluded.source,'')='' THEN vulns.source ELSE excluded.source END""",
                      (ip, v.get("port") or 0, v.get("vuln_id"), v.get("name"), v.get("severity"),
                       v.get("cvss") or 0, vsrc, now, now, v.get("category") or "Nessus", v.get("remediation") or ""))
            nv += 1
    c.commit()
    return {"ok": True, "hosts": nhosts, "findings": nv,
            "message": f"Imported {nv} findings across {nhosts} host(s) from Nessus."}


@app.post("/api/easm/leaked/import")
def leaked_import(data: dict = Body(...)):
    """Import leaked credentials from pasted CSV (account,source,breach_date) — one per line. Passwords are never stored."""
    import csv
    import io
    text = str(data.get("csv") or "")
    n = 0
    c = db.get_conn()
    for row in csv.reader(io.StringIO(text)):
        if not row or not row[0].strip():
            continue
        account = row[0].strip()
        source = row[1].strip() if len(row) > 1 else "import"
        bdate = row[2].strip() if len(row) > 2 else ""
        domain = account.split("@")[-1] if "@" in account else ""
        try:
            c.execute("""INSERT INTO leaked_creds(account, domain, source, breach_date, first_seen)
                         VALUES (?,?,?,?,?) ON CONFLICT(account, source) DO NOTHING""",
                      (account, domain, source, bdate, db.iso()))
            n += 1
        except sqlite3.Error:
            pass
    c.commit()
    return {"ok": True, "imported": n}


# ------------------------------------------------------------------ sub-domains (passive recon on domain targets)
@app.get("/api/easm/subdomains")
def subdomains(target_id: int = 0):
    w, prm = ["1=1"], []
    if target_id:
        w.append("s.target_id=?")
        prm.append(target_id)
    rows = db.rows(f"""SELECT s.host, s.ips, s.source, s.first_seen, s.last_seen, t.label target FROM subdomains s
                       LEFT JOIN targets t ON t.id=s.target_id WHERE {' AND '.join(w)} ORDER BY s.host LIMIT 500""", prm)
    return {"rows": rows, "total": db.one("SELECT COUNT(*) n FROM subdomains")["n"]}


@app.get("/api/easm/identities")
def identities(target_id: int = 0):
    """Identities this deployment actually holds evidence for: e-mail addresses harvested by OSINT during recon
    (theHarvester) and accounts from imported breach data. Nothing is inferred from port numbers or host names —
    this app has no directory, agent or AD integration, so an identity we did not collect is not shown."""
    w, prm = ["1=1"], []
    if target_id:
        w.append("i.target_id=?")
        prm.append(target_id)
    rows = db.rows(f"""SELECT i.value name, i.type, i.source, i.first_seen, i.last_seen, i.scan_id,
                              t.label target, '' ip, 0 privileged
                       FROM identities i LEFT JOIN targets t ON t.id=i.target_id
                       WHERE {' AND '.join(w)} ORDER BY i.last_seen DESC LIMIT 500""", prm)
    leak = db.rows("""SELECT account name, 'User account' type, 'Breach data (' || source || ')' source,
                             first_seen, first_seen last_seen, NULL scan_id, domain target,
                             '' ip, 0 privileged
                      FROM leaked_creds ORDER BY breach_date DESC, id DESC LIMIT 500""")
    out, seen = [], set()
    for r in list(rows) + list(leak):
        k = (r["name"] or "").lower()
        if not k or k in seen:
            continue
        seen.add(k)
        out.append(r)
    return {"rows": out, "total": len(out)}


@app.get("/api/easm/intel/{ip}")
def ip_intel(ip: str):
    """Passive intelligence for one IP or host — whois/RDAP, BGP routing and Shodan InternetDB. No packets to the
    target, so it works on any address (used by the host drawer and the Targets quick lookup)."""
    ip = ip.strip()
    if not (intel.is_ip(ip) or re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", ip)):
        raise HTTPException(400, "Enter an IP address or a host name")
    # Stored, not fetched per view: the profile is saved with the address (threat_intel, source "profile") and read
    # back instantly; one older than a day is refreshed in the background. Only a never-seen address waits on the
    # live lookups (scans pre-fill the profile of every host they measure).
    stored = db.intel_for([ip.lower()]).get(ip.lower(), {}).get("profile")
    if stored:
        if (_age_hours(stored.get("fetched_at")) or 0) > 24:
            threading.Thread(target=_refresh_profile, args=(ip,), daemon=True).start()
        return stored
    return _refresh_profile(ip)


def _age_hours(ts):
    try:
        return (db.now() - datetime.strptime(ts, db.ISO).replace(tzinfo=timezone.utc)).total_seconds() / 3600
    except (TypeError, ValueError):
        return None


def _refresh_profile(ip):
    prof = cached_call("ip-intel", ip.lower(), 1800, lambda: intel.passive_profile(ip, db.get_settings()))
    if isinstance(prof, dict) and prof:
        c = db.get_conn()
        db.save_intel(c, ip.lower(), {"profile": prof})
        c.commit()
        prof = {**prof, "fetched_at": db.iso()}
    return prof


@app.post("/api/easm/asn/resolve")
def asn_resolve(data: dict = Body(...)):
    """The prefixes an ASN announces (RIPEstat, keyless). Used to propose scope — nothing is added or scanned automatically."""
    import re as _re
    asn = str(data.get("asn") or "").strip().upper()
    m = _re.fullmatch(r"(?:AS)?(\d{1,10})", asn)
    if not m:
        raise HTTPException(400, "Enter an AS number such as AS64500")
    num = m.group(1)
    import requests
    try:
        r = requests.get("https://stat.ripe.net/data/announced-prefixes/data.json", params={"resource": f"AS{num}"}, timeout=20)
        r.raise_for_status()
        prefixes = sorted({p["prefix"] for p in (r.json().get("data") or {}).get("prefixes", []) if ":" not in p.get("prefix", "")},
                          key=lambda x: (db.ip_to_num(x.split("/")[0]) or 0))
        holder = ""
        for _try in range(2):  # RIPEstat occasionally drops a request; one retry is enough
            try:
                h = requests.get("https://stat.ripe.net/data/as-overview/data.json", params={"resource": f"AS{num}"}, timeout=15).json()
                holder = (h.get("data") or {}).get("holder") or ""
                if holder:
                    break
            except Exception:  # noqa: BLE001
                continue
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"RIPEstat lookup failed: {str(e)[:120]}")
    return {"asn": f"AS{num}", "holder": holder, "prefixes": prefixes[:200], "total": len(prefixes), "source": "RIPEstat"}


# ------------------------------------------------------------------ telecom exposure
@app.get("/api/easm/telecom")
def telecom():
    """Telecom signalling / core / OAM services found on the external surface — these must never face the internet."""
    rows = db.rows("""SELECT v.ip, v.port, v.name, v.severity, v.info, v.first_seen, v.last_seen, v.status, h.hostname
                      FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip
                      WHERE v.category='Telecom exposure' AND v.status='open'
                      ORDER BY CASE v.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 ELSE 1 END DESC, v.ip""")
    ctx = _console_assets({r["ip"] for r in rows})
    planes = {}
    for r in rows:
        info = {}
        try:
            import json as _j
            info = _j.loads(r["info"] or "{}")
        except ValueError:
            pass
        r["plane"] = info.get("plane", "")
        r["element"] = info.get("element", "")
        r["note"] = info.get("note", "")
        r["asset"] = ctx.get(r["ip"])
        planes.setdefault(r["plane"] or "Other", {"plane": r["plane"] or "Other", "n": 0, "critical": 0, "hosts": set()})
        planes[r["plane"] or "Other"]["n"] += 1
        planes[r["plane"] or "Other"]["hosts"].add(r["ip"])
        if r["severity"] == "critical":
            planes[r["plane"] or "Other"]["critical"] += 1
    by_plane = sorted(({**v, "hosts": len(v["hosts"])} for v in planes.values()), key=lambda x: -x["n"])
    return {"rows": rows, "by_plane": by_plane,
            "totals": {"exposures": len(rows), "hosts": len({r["ip"] for r in rows}),
                       "critical": sum(1 for r in rows if r["severity"] == "critical")}}


# ------------------------------------------------------------------ changes & alerts
@app.get("/api/easm/changes")
def changes(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("kind"):
        kinds = p["kind"].split("|")
        w.append(f"kind IN ({','.join('?' * len(kinds))})")
        prm += kinds
    if p.get("q"):
        w.append("(ip LIKE ? OR detail LIKE ?)")
        prm += [f"%{p['q']}%"] * 2
    out = _paged(f"SELECT c.*, h.asn, h.asn_holder FROM changes c LEFT JOIN hosts h ON h.ip=c.ip WHERE {' AND '.join(w)}", prm, p, "c.id DESC")
    lookup = _source_lookup(out["rows"])
    for r in out["rows"]:
        r["evidence"], r["engines"] = _event_evidence(r, lookup)
    return out


def _source_lookup(events=None):
    """(ip, port) -> engine source for the events on this page only.

    The old version selected every port and every open finding on each call. That is fine for a lab and fatal for a
    million-address surface: the event feed allocated two dicts the size of the inventory to label 50 rows. Callers
    pass the page they are about to annotate; None means an empty lookup (used where no event needs evidence)."""
    ports, vulns = {}, {}
    ips = sorted({str(e.get("ip")) for e in (events or []) if e.get("ip")})
    if not ips:
        return {"port": ports, "vuln": vulns}
    marks = ",".join("?" * len(ips))
    for r in db.rows(f"SELECT ip, port, source FROM ports WHERE ip IN ({marks})", ips):
        ports[(r["ip"], r["port"])] = r["source"]
    for r in db.rows(f"SELECT ip, port, source FROM vulns WHERE status='open' AND ip IN ({marks})", ips):
        vulns.setdefault((r["ip"], r["port"]), r["source"])
    return {"port": ports, "vuln": vulns}


@app.get("/api/easm/alerts")
def alerts(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("status"):
        w.append("status=?")
        prm.append(p["status"])
    if p.get("severity"):
        sevs = p["severity"].split("|")
        w.append(f"severity IN ({','.join('?' * len(sevs))})")
        prm += sevs
    out = _paged(f"SELECT a.*, h.asn, h.asn_holder FROM alerts a LEFT JOIN hosts h ON h.ip=a.ip WHERE {' AND '.join(w)}", prm, p, "a.id DESC")
    for row in out["rows"]:
        row["delivery"] = db.rows("SELECT channel, status, detail, updated_at FROM alert_delivery WHERE alert_id=? ORDER BY channel", (row["id"],))
    out["counts"] = db.one("""SELECT SUM(status='open') open, SUM(severity='critical' AND status='open') critical,
                              SUM(severity='high' AND status='open') high FROM alerts""")
    return out


@app.put("/api/easm/alerts/{aid}")
def alert_status(aid: int, data: dict = Body(...)):
    st = str(data.get("status") or "").strip().lower()
    if st not in ("open", "ack", "closed"):
        raise HTTPException(400, "status must be one of open, ack, closed")
    remark = str(data.get("remark") or "").strip()[:2000]
    if st == "closed" and not remark:
        raise HTTPException(400, "Add a closure remark to record why this alert was closed")
    n = db.get_conn().execute("UPDATE alerts SET status=?, acked_at=?, remark=CASE WHEN ?<>'' THEN ? ELSE remark END WHERE id=?",
                              (st, db.iso() if st != "open" else None, remark, remark, aid)).rowcount
    db.get_conn().commit()
    if not n:
        raise HTTPException(404, "No such alert")
    return {"ok": True, "status": st}


@app.post("/api/easm/alerts/ack-all")
def ack_all():
    db.get_conn().execute("UPDATE alerts SET status='ack', acked_at=? WHERE status='open'", (db.iso(),))
    db.get_conn().commit()
    return {"ok": True}


# ------------------------------------------------------------------ integrations (tools, sources, deep-scan engines)
_MODES = {
    "passive": "Internet databases only (Shodan InternetDB / crt.sh / AlienVault OTX) — no packets to the target, seconds",
    "fast": "Passive + fast port discovery (naabu / masscan / nmap top-ports) — open ports in seconds to a minute",
    "full": "Passive + fast ports + active detail (nmap -sV, nuclei, optional Nessus / OpenVAS deep scan)",
}


@app.get("/api/easm/integrations")
def integrations_status():
    """Everything the Settings → integrations area needs: tool detection, passive sources, deep-scan engine status
    and the console-context preview."""
    s = db.get_settings()
    want = {x.strip().lower() for x in (s.get("passive_sources") or "").split(",") if x.strip()}
    return {
        "tools": _scan_tool_status(),
        "sources": {
            "internetdb": {"label": "Shodan InternetDB", "on": "internetdb" in want, "keyless": True,
                           "what": "Ports, CVEs, hostnames Shodan already recorded — keyless"},
            "crtsh": {"label": "crt.sh (CT log)", "on": "crtsh" in want, "keyless": True,
                      "what": "Certificate-transparency names for host targets — keyless"},
            "virustotal": {"label": "VirusTotal", "on": "virustotal" in want, "key_set": bool(s.get("vt_key")),
                           "what": "Passive IP reputation: which vendors flag the address — needs a free API key"},
            "alienvault": {"label": "AlienVault OTX", "on": "alienvault" in want, "keyless": False, "needs_key": True,
                           "what": "OTX passive DNS for the IP (hostnames that pointed at it) — anonymous calls are answered with HTTP 429, so a free OTX key is required"},
        },
        # a live Nessus login costs ~1.5s; the settings card can show a status up to a minute old (keyed on the settings,
        # so changing them is seen at once). The Connectors "Test" button still checks live.
        "nessus": cached_call("nessus-status", "|".join(str(s.get(k) or "") for k in ("nessus_enabled", "nessus_url", "nessus_user")),
                              60, lambda: sources.nessus_status(s)),
        "openvas": {"enabled": s.get("openvas_enabled") == "1", "configured": bool(s.get("openvas_host")),
                    "host": s.get("openvas_host") or "", "port": s.get("openvas_port") or "9390",
                    "what": "Greenbone OpenVAS deep vulnerability scan over GMP"},
        "context": _context_summary(),
        "profiles": {k: v["desc"] for k, v in scanner.PROFILES.items()},
        "modes": _MODES,
        "sandbox": {"enabled": bool(os.environ.get("EASM_SANDBOX_IMAGE")), "image": os.environ.get("EASM_SANDBOX_IMAGE", ""),
                    "docker": bool(__import__("shutil").which("docker")),
                    "what": "Set EASM_SANDBOX_IMAGE to run every active tool inside an ephemeral, network-isolated "
                            "scanner container; host temp directories are mounted read-write at the same paths."},
        "scanning": scanner.any_running(),
    }


@app.post("/api/easm/notify/test")
def notify_test(data: dict = Body(...)):
    """Send one sample alert to a channel (webhook / teams / splunk) so Settings can prove it works."""
    ok, detail = notify.test(str(data.get("channel") or ""), db.get_settings())
    return {"ok": ok, "detail": detail}


@app.post("/api/easm/nessus/test")
def nessus_test():
    """Live connection test to the Nessus server (edition, version, status, available policies/templates)."""
    return sources.nessus_status(db.get_settings(), timeout=6)


# A reserved domain (RFC 2606) is queried instead of a customer asset, so testing a sub-domain source never
# sends a lookup about anyone's real infrastructure. Each URL here is the one easm/osint.py actually calls, except
# Wayback: the pipeline asks the CDX index for archived URLs (`url=*.domain/*`, which streams for tens of seconds),
# while the test uses `matchType=domain&limit=1` — same index, one row, ~1 s — because a check that only proves the
# archive answers must not cost a minute of waiting.
PROBE_DOMAIN = "example.com"
SUBDOMAIN_PROBES = {
    "crtsh": ("crt.sh", "https://crt.sh/?q=%25.{domain}&output=json", None, None),
    "osint_hackertarget": ("HackerTarget", "https://api.hackertarget.com/hostsearch/?q={domain}", None, None),
    "osint_wayback": ("Wayback CDX", "https://web.archive.org/cdx/search/cdx?url={domain}&matchType=domain&output=json&fl=original&limit=1", None, None),
    "osint_certspotter": ("CertSpotter", "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true", None, None),
    "osint_anubis": ("Anubis", "https://anubisdb.com/anubis/subdomains/{domain}", None, None),
    "osint_rapiddns": ("RapidDNS", "https://rapiddns.io/subdomain/{domain}", None, None),
    "urlscan_key": ("urlscan.io", "https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1", "API-Key", "urlscan_key"),
    "securitytrails_key": ("SecurityTrails", "https://api.securitytrails.com/v1/domain/{domain}/subdomains?children_only=false", "APIKEY", "securitytrails_key"),
    "chaos_key": ("Chaos", "https://dns.projectdiscovery.io/dns/{domain}/subdomains", "Authorization", "chaos_key"),
}


def _prune_page_assets():
    """Older builds screenshotted stylesheets, scripts and images as if they were pages. Drop those rows and their
    image files; real pages are untouched. Runs at start-up and is idempotent."""
    from urllib.parse import urlsplit
    from . import enrich
    shots = enrich._shots_dir()
    gone = 0
    for r in db.rows("SELECT url, file FROM page_shots"):
        try:
            path = urlsplit(r["url"]).path or "/"
        except ValueError:
            continue
        if not enrich._SKIP_EXT.search(path):
            continue
        f = os.path.basename(str(r["file"] or ""))
        if f and not db.one("SELECT 1 FROM page_shots WHERE file=? AND url<>?", (f, r["url"])):
            try:
                os.remove(os.path.join(shots, f))
            except OSError:
                pass
        db.get_conn().execute("DELETE FROM page_shots WHERE url=?", (r["url"],))
        gone += 1
    if gone:
        db.get_conn().commit()
    return gone


@app.get("/api/easm/page-shots")
def page_shots(request: Request):
    """Screenshots of individual crawled pages, newest first; ?ip= narrows to one host."""
    """One record per page — a page is (ip, port, path), however it was reached (by IP or by host name, with or
    without the default port or a trailing slash). Its screenshot and its saved HTML are merged from whichever rows
    carry them. Styles, scripts and images are never pages. `stale` = the latest scan of that web service did not
    see the page again. `services` summarises each web service (title, server, TLS grade, page counts)."""
    from urllib.parse import urlsplit
    from . import enrich
    p = request.query_params
    w, prm = ["1=1"], []
    if p.get("ip"):
        w.append("ip=?"); prm.append(p["ip"])
    rows = db.rows(f"SELECT url, ip, port, file, title, status, first_seen, last_seen, last_scan_id, html_path, size, content_type "
                   f"FROM page_shots WHERE {' AND '.join(w)} ORDER BY last_seen DESC LIMIT 5000", prm)
    pages = {}
    for r in rows:
        try:
            u = urlsplit(r["url"])
        except ValueError:
            continue
        path = (u.path or "/").rstrip("/") or "/"
        if enrich._SKIP_EXT.search(path):
            continue
        k = (r["ip"], r["port"], path)
        cur = pages.get(k)
        if cur is None:   # rows come newest first: the first one sets status / title / dates
            pages[k] = cur = {"ip": r["ip"], "port": r["port"], "path": path, "url": r["url"], "scheme": u.scheme or "http",
                              "host": u.hostname or r["ip"], "title": r["title"] or "", "status": r["status"],
                              "file": r["file"], "html_url": r["url"] if r["html_path"] else None, "size": r["size"],
                              "content_type": r["content_type"], "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                              "last_scan_id": r["last_scan_id"] or 0}
            continue
        cur["file"] = cur["file"] or r["file"]
        if not cur["html_url"] and r["html_path"]:
            cur["html_url"], cur["size"], cur["content_type"] = r["url"], r["size"], r["content_type"]
        cur["title"] = cur["title"] or r["title"] or ""
        cur["first_seen"] = min(filter(None, [cur["first_seen"], r["first_seen"]]), default=None)
        cur["last_scan_id"] = max(cur["last_scan_id"], r["last_scan_id"] or 0)
        if r["html_path"] and u.hostname and u.hostname != r["ip"]:
            cur["host"], cur["url"] = u.hostname, r["url"]   # show the name the site answers to, not the bare IP
    web = {(r["ip"], r["port"]): r for r in db.rows(
        "SELECT ip, port, scheme, title, status, server, tech, tls_grade, cdn, waf, screenshot, first_seen, last_seen, last_scan_id FROM web"
        + (" WHERE ip=?" if p.get("ip") else ""), [p["ip"]] if p.get("ip") else [])}
    # the landing-page screenshot taken by the web step lives on the web row: fold it into that service's home page
    for (ip_, port_), wr in web.items():
        if not wr.get("screenshot"):
            continue
        home = pages.get((ip_, port_, "/"))
        if home is None:
            scheme = wr.get("scheme") or "http"
            pages[(ip_, port_, "/")] = {"ip": ip_, "port": port_, "path": "/", "url": f"{scheme}://{ip_}:{port_}/", "scheme": scheme,
                                        "host": ip_, "title": wr.get("title") or "", "status": wr.get("status"),
                                        "file": wr["screenshot"], "html_url": None, "size": None, "content_type": None,
                                        "first_seen": wr.get("first_seen"), "last_seen": wr.get("last_seen"),
                                        "last_scan_id": wr.get("last_scan_id") or 0}
        elif not home["file"]:
            home["file"] = wr["screenshot"]
    latest = {}
    for pg in pages.values():
        latest[(pg["ip"], pg["port"])] = max(latest.get((pg["ip"], pg["port"]), 0), pg["last_scan_id"])
    for pg in pages.values():
        pg["stale"] = pg["last_scan_id"] < latest[(pg["ip"], pg["port"])]
        pg["error"] = bool(pg["status"]) and pg["status"] >= 400
    out = sorted(pages.values(), key=lambda x: (x["ip"], x["port"], x["path"] != "/", x["path"]))
    services = []
    for key in sorted({(x["ip"], x["port"]) for x in out} | set(web)):
        mine = [x for x in out if (x["ip"], x["port"]) == key]
        wr = web.get(key) or {}
        services.append({"ip": key[0], "port": key[1], "scheme": wr.get("scheme") or (mine[0]["scheme"] if mine else "http"),
                         "host": next((x["host"] for x in mine if x["host"] != key[0]), key[0]),
                         "title": wr.get("title") or "", "status": wr.get("status"), "server": wr.get("server") or "",
                         "tech": wr.get("tech") or "", "tls_grade": wr.get("tls_grade") or "", "cdn": wr.get("cdn") or "",
                         "waf": wr.get("waf") or "", "pages": len(mine), "shots": sum(1 for x in mine if x["file"]),
                         "html": sum(1 for x in mine if x["html_url"]), "stale": sum(1 for x in mine if x["stale"])})
    return {"rows": out, "total": len(out), "services": services}


_LAST_TEST = {}   # connector / tool / source name -> {ok, detail, at}: the last live test, shown on Scan Policies


@app.post("/api/easm/connectors/test/{name}")
def connector_test(name: str, request: Request):
    r = _connector_test(name, request)
    _LAST_TEST[name] = {"ok": bool(r.get("ok")), "detail": str(r.get("detail") or "")[:300], "at": db.iso()}
    return r


def _connector_test(name: str, request: Request):
    """Live check for a single connector: returns {ok, detail, quota, proves}.

    `proves` says what the check actually demonstrated, so the UI can never claim more than it earned:
    answered = the remote source returned data, connected = a service handshake succeeded,
    delivered = a sample alert arrived, binary = the tool is installed (no target was touched),
    binary-off = installed but its pipeline switch is off, so a real scan skips it."""
    if name in integrations.CONNECTORS:          # ticketing / SIEM export / scheduled export + report
        return integrations.self_test(name)
    if name == "sso":                            # sign-in belongs to the console in this build (Configure → Users)
        return {"ok": False, "detail": "Single sign-on is handled by the console's own sign-in, not by External ASM."}
    r = _connector_probe(name)
    r.setdefault("quota", None)
    if "proves" not in r:
        if name in ENGINE_SWITCH:
            # an installed binary proves nothing about behaviour — and if its switch is off, a scan will not run it
            r["proves"] = "binary-off" if r["ok"] and db.get_settings().get(ENGINE_SWITCH[name]) != "1" else "binary"
        elif name in ("webhook", "teams", "splunk"):
            r["proves"] = "delivered" if r["ok"] else "unconfigured"
        elif name in ("openvas", "nessus"):
            r["proves"] = "connected" if r["ok"] else "unreachable"
        else:
            r["proves"] = "answered" if r["ok"] else "unreachable"
    return r


# Which Settings switch makes the pipeline use each engine binary. A binary sitting on the box proves the
# connector is installable, not that a scan will call it — the switch decides that.
ENGINE_SWITCH = {
    "nmap": "nmap_enabled", "naabu": "fast_enabled", "masscan": "fast_enabled", "nuclei": "nuclei_enabled",
    "nikto": "nikto_enabled", "httpx": "httpx_enabled", "tlsx": "tlsx_enabled", "sslscan": "sslscan_enabled",
    "testssl": "testssl_enabled", "katana": "katana_enabled", "whatweb": "whatweb_enabled",
    "wafw00f": "wafw00f_enabled", "cdncheck": "cdncheck_enabled", "subfinder": "subfinder_enabled",
    "amass": "amass_enabled", "dnsx": "dnsx_enabled", "theharvester": "theharvester_enabled",
    "asnmap": "asnmap_enabled", "gau": "gau_enabled", "bbot": "bbot_enabled",
    "mapcidr": "mapcidr_enabled", "screenshot": "screenshot_enabled",
}


def _rdap_probe():
    import requests
    try:
        r = requests.get("https://rdap.org/ip/1.1.1.1", timeout=15)
        return {"ok": r.status_code == 200, "detail": "RDAP answered" if r.status_code == 200 else f"RDAP HTTP {r.status_code}"}
    except requests.RequestException as e:
        return {"ok": False, "detail": f"RDAP unreachable: {e}"[:200]}


def _connector_probe(name: str):
    if name == "rdap":
        return _rdap_probe()
    if name == "takeover":   # pure DNS + fingerprint logic on the scanner: nothing external to reach
        return {"ok": True, "detail": "Built in: resolves CNAMEs and matches takeover fingerprints, no external service", "proves": "binary"}
    """Live check for a single connector: returns {ok, detail, proves} where `proves` states what the check
    demonstrated. Works from inside the container so network egress is real."""
    s = db.get_settings()
    import glob
    import requests
    import shutil
    import subprocess
    try:
        if name == "kev":
            r = requests.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=20)
            if r.status_code == 200:
                n = len((r.json() or {}).get("vulnerabilities", []))
                return {"ok": True, "detail": f"CISA KEV feed reachable ({n} entries)", "quota": None}
            return {"ok": False, "detail": f"CISA KEV feed HTTP {r.status_code}"}
        if name == "epss":
            r = requests.get("https://api.first.org/data/v1/epss", params={"cve": "CVE-2021-44228"}, timeout=20)
            if r.status_code == 200:
                return {"ok": True, "detail": "FIRST EPSS API reachable", "quota": None}
            return {"ok": False, "detail": f"FIRST EPSS API HTTP {r.status_code}"}
        if name == "nvd":
            hdrs = {"apiKey": s.get("nvd_api_key")} if s.get("nvd_api_key") else {}
            r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": "CVE-2021-44228"}, headers=hdrs, timeout=20)
            if r.status_code == 200:
                return {"ok": True, "detail": "NIST NVD API reachable", "quota": None}
            return {"ok": False, "detail": f"NIST NVD API HTTP {r.status_code}"}
        if name == "abuseipdb":
            if not s.get("abuseipdb_key"):
                return {"ok": False, "detail": "Add an AbuseIPDB API key first"}
            r = requests.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": "1.1.1.1", "maxAgeInDays": "90"},
                             headers={"Key": s["abuseipdb_key"], "Accept": "application/json"}, timeout=20)
            if r.status_code == 200:
                return {"ok": True, "detail": "AbuseIPDB API reachable", "quota": None}
            return {"ok": False, "detail": f"AbuseIPDB HTTP {r.status_code}"}
        if name == "leakix":
            if not s.get("leakix_key"):
                return {"ok": False, "detail": "Add a LeakIX API key first"}
            # LeakIX authenticates with an `api-key` header (Bearer is rejected with 401 even for a valid key).
            r = requests.get("https://leakix.net/host/1.1.1.1", headers={"api-key": s["leakix_key"], "Accept": "application/json"}, timeout=20)
            if r.status_code in (200, 404):
                n = len((r.json() or {}).get("Services") or []) if r.status_code == 200 else 0
                return {"ok": True, "detail": f"LeakIX key valid — host lookup answered ({n} service records for the probe IP)", "quota": None}
            if r.status_code == 401:
                return {"ok": False, "detail": "LeakIX rejected the API key (401) — copy it again from leakix.net → Settings → API"}
            return {"ok": False, "detail": f"LeakIX HTTP {r.status_code}"}
        if name == "urlhaus":
            if not s.get("urlhaus_key"):
                return {"ok": False, "detail": "Add a URLhaus API key first (abuse.ch now requires one)"}
            r = requests.post("https://urlhaus-api.abuse.ch/v1/ip/", data={"ip": "1.1.1.1"},
                              headers={"Auth-Key": s["urlhaus_key"]}, timeout=20)
            if r.status_code == 200:
                return {"ok": True, "detail": "URLhaus API reachable", "quota": None}
            return {"ok": False, "detail": f"URLhaus HTTP {r.status_code} — check the API key"}
        if name == "internetdb":
            r = requests.get("https://internetdb.shodan.io/1.1.1.1", timeout=20)
            if r.status_code == 200:
                return {"ok": True, "detail": "Shodan InternetDB reachable (keyless)", "quota": None}
            return {"ok": False, "detail": f"Shodan InternetDB HTTP {r.status_code}"}
        if name == "virustotal":
            if not s.get("vt_key"):
                return {"ok": False, "detail": "Add a VirusTotal API v3 key first (free 4/min, 500/day)"}
            r = requests.get("https://www.virustotal.com/api/v3/ip_addresses/1.1.1.1", headers={"x-apikey": s["vt_key"]}, timeout=20)
            if r.status_code == 200:
                return {"ok": True, "detail": "VirusTotal API key valid", "quota": None}
            return {"ok": False, "detail": f"VirusTotal HTTP {r.status_code} — check the API key"}
        if name == "alienvault":
            if not s.get("otx_key"):
                return {"ok": False, "detail": "OTX answers anonymous requests with HTTP 429 — add a free OTX API key"}
            r = requests.get("https://otx.alienvault.com/api/v1/indicators/IPv4/1.1.1.1/passive_dns",
                             headers={"X-OTX-API-KEY": s["otx_key"]}, timeout=20)
            if r.status_code == 200:
                return {"ok": True, "detail": "AlienVault OTX passive DNS answered with this key", "quota": None}
            return {"ok": False, "detail": f"AlienVault OTX HTTP {r.status_code} — check the API key"}
        if name == "screenshot":
            chrome = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
            if chrome:
                return {"ok": True, "detail": f"Chromium found at {chrome}", "quota": None}
            return {"ok": False, "detail": "Chromium not installed in this image — screenshots will not work"}
        if name == "openvas":
            if s.get("openvas_enabled") != "1":
                return {"ok": False, "detail": "OpenVAS is disabled in Settings"}
            try:
                from gvm.connections import TLSConnection
                from gvm.protocols.gmp import Gmp
            except Exception as e:
                return {"ok": False, "detail": f"python-gvm not installed: {str(e)[:120]}"}
            host, port = s.get("openvas_host") or "127.0.0.1", int(s.get("openvas_port") or 9390)
            if not s.get("openvas_user") or not s.get("openvas_pass"):
                return {"ok": False, "detail": f"Set OpenVAS username/password (server {host}:{port}) — a Greenbone server must be running"}
            # Actually open the GMP connection and authenticate — this is the only real proof a deep scan can run.
            try:
                with Gmp(TLSConnection(hostname=host, port=port, timeout=12)) as gmp:
                    gmp.authenticate(s["openvas_user"], s["openvas_pass"])
                    ver = ""
                    try:
                        import xml.etree.ElementTree as ET
                        ver = (ET.fromstring(gmp.get_version()).findtext(".//version") or "")
                    except Exception:  # noqa: BLE001
                        pass
                    return {"ok": True, "detail": f"Greenbone reachable at {host}:{port}, authenticated{(' · GMP ' + ver) if ver else ''}", "quota": None}
            except Exception as e:
                return {"ok": False, "detail": f"Cannot reach/authenticate Greenbone at {host}:{port} — is the server running? ({type(e).__name__})"}
        if name == "nessus":
            if s.get("nessus_enabled") != "1":
                return {"ok": False, "detail": "Nessus is disabled in Settings — enable it to use for deep scans"}
            if not s.get("nessus_url"):
                return {"ok": False, "detail": "Nessus URL not set — add the Nessus server URL (e.g. https://nessus:8834)"}
            have_keys = bool(s.get("nessus_access_key") and s.get("nessus_secret_key"))
            have_login = bool(s.get("nessus_user") and s.get("nessus_pass"))
            if not have_keys and not have_login:
                return {"ok": False, "detail": "Nessus reachable but no credentials — add your Nessus UI username+password (works on all editions, incl. Essentials), or Access+Secret API keys (Manager / Tenable.io)"}
            st = sources.nessus_status(s, timeout=15)
            if not st.get("ok"):
                return {"ok": False, "detail": st.get("error") or "Nessus unreachable"}
            ntype = st.get("nessus_type") or ""
            essentials = "essential" in ntype.lower() or "professional" in ntype.lower()
            if essentials and not have_login:
                return {"ok": False, "detail": f"Connected to {ntype}, but Tenable blocks the API-KEY path on this edition. Add your Nessus UI username+password here — the app will then drive scans via the UI's session path (which Essentials allows). Or use Import Feeds / Manager / Tenable.io."}
            # capability probe via the same auth the scanner uses (session-token when username/password are set):
            # the UI's scan editor must be reachable for scan creation to work.
            probe, perr = sources._nessus_call(s, "/editor/scan/templates", timeout=15)
            if perr:
                if "412" in perr or "api is not available" in perr.lower():
                    return {"ok": False, "detail": f"{ntype or 'This Nessus edition'} refused the API even with these credentials. Add the Nessus UI username+password (session path), or use Import Feeds."}
                return {"ok": False, "detail": f"Nessus auth check failed: {perr}"}
            ntemplates = len((probe or {}).get("templates") or [])
            via = "UI session login" if have_login else "API keys"
            return {"ok": True, "detail": f"Nessus ready for deep scans — {ntype or 'connected'} via {via} ({ntemplates} scan templates)", "quota": None}
        if name == "nuclei" and not scanner.remote_only():   # remote-only: answered from the scanners below
            exe = sources.tool_exe("nuclei")
            if not exe:
                return {"ok": False, "detail": "nuclei is not installed on this scan host"}
            tdir = sources.nuclei_templates()
            if not tdir:
                return {"ok": False, "detail": f"nuclei {sources.tool_status()['nuclei']['version'] or 'installed'} has no template content — run `nuclei -update-templates` on the scanner, otherwise every web scan finds nothing"}
            n = sum(1 for _ in glob.iglob(os.path.join(tdir, "**", "*.yaml"), recursive=True))
            return {"ok": True, "detail": f"nuclei installed · {n:,} templates in {tdir}", "quota": None}
        if name == "nikto":
            p = shutil.which("nikto") or (sources.tool_exe("nikto"))
            if not p:
                return {"ok": False, "detail": "nikto is not installed on this scan host — the pipeline skips it"}
            try:
                chk = subprocess.run([p, "-v"], capture_output=True, text=True, timeout=25)
            except (OSError, subprocess.SubprocessError) as e:
                return {"ok": False, "detail": f"nikto cannot start: {type(e).__name__}"}
            blob = (chk.stdout or "") + (chk.stderr or "")
            if "Required module not found" in blob:
                mod = re.search(r"Required module not found: (\S+)", blob)
                return {"ok": False, "detail": f"nikto is installed but Perl is missing {mod.group(1) if mod else 'a module'} — install libxml-writer-perl on the scanner"}
            if chk.returncode != 0:
                return {"ok": False, "detail": f"nikto exited {chk.returncode}: {blob.strip()[:120]}"}
            ver = next((ln.strip() for ln in (chk.stdout or "").splitlines() if re.search(r"\bnikto\b.*\d", ln, re.I)), "")
            return {"ok": True, "detail": f"nikto ready · {ver[:60]}" if ver else "nikto ready", "quota": None}
        if name == "theharvester":
            if shutil.which("theHarvester") or shutil.which("theharvester"):
                return {"ok": True, "detail": "theHarvester installed", "quota": None}
            return {"ok": False, "detail": "theHarvester is not installed on this scan host — the pipeline skips it"}
        # An engine connector is proven by the binary being there and answering -version — there is no service
        # to dial. This is what lets "Test all" cover every scan tool the page lists, not just a handful.
        tool = _scan_tool_status().get(name)
        if tool:
            if tool["found"] and scanner.remote_only():
                return {"ok": True, "detail": f"{tool['label']} installed {tool['path']}", "quota": None}
            if tool["found"]:
                return {"ok": True, "detail": f"{tool['label']} installed{(' · ' + tool['version']) if tool['version'] else ''}",
                        "quota": None}
            if scanner.remote_only():
                return {"ok": False, "detail": f"{tool['label']} is not on any registered scanner — scans skip it"}
            return {"ok": False, "detail": f"{tool['label']} is not installed on this scan host — the pipeline skips it"}
        # Sub-domain sources are checked through the same session and the same URL the pipeline uses — a probe
        # with a different User-Agent or client can be blocked where the real call is not, which would make the
        # test result a lie about the connector. The domain queried is reserved (RFC 2606), never a customer's.
        if name in SUBDOMAIN_PROBES:
            label, url, hdr, key = SUBDOMAIN_PROBES[name]
            headers = {}
            if key:
                if not s.get(key):
                    return {"ok": False, "detail": f"Add a {label} API key first"}
                headers[hdr] = s[key]
            # Three tries, not one: the measured behaviour of these free sources is a throttle, not an outage —
            # web.archive.org alternates 503 / slow 200 on the same query (5.8 s 503, 18.7 s 200, 5.9 s 503, 13.1 s
            # 200) and crt.sh answers 502 from its own nginx for minutes at a time. One blip is not a dead connector.
            r, last_exc = None, None
            for attempt in range(3):
                try:
                    r = sources._session().get(url.format(domain=PROBE_DOMAIN), headers=headers, timeout=(6, 22))
                    if r.status_code not in (502, 503, 504):
                        break
                except Exception as e:  # noqa: BLE001
                    r = None
                    last_exc = e
                if attempt < 2:
                    time.sleep(3)
            if r is None:
                return {"ok": False, "detail": f"{label} unreachable: {type(last_exc).__name__ if last_exc else 'no response'}"}
            if r.status_code == 200:
                return {"ok": True, "detail": f"{label} answered with data for {PROBE_DOMAIN}", "quota": None}
            if r.status_code in (502, 503, 504):
                return {"ok": False, "detail": f"{label} HTTP {r.status_code} — that server is throttling this scanner "
                                               "right now; the connector is configured correctly, try again later",
                        "quota": None}
            return {"ok": False, "detail": f"{label} HTTP {r.status_code}"}
        # Alert channels are proven by delivering one sample, which is the only real test of a webhook.
        if name in ("webhook", "teams", "splunk"):
            ok, detail = notify.test(name, s)
            return {"ok": ok, "detail": detail, "quota": None}
        return {"ok": False, "detail": f"Unknown connector: {name}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "detail": f"Test failed: {str(e)[:300]}"}


@app.get("/api/easm/context")
def context():
    """Preview of what the read-only console DB offers (inventory, matrix, EDR detections, …)."""
    return _context_summary()


# ------------------------------------------------------------------ settings
@app.get("/api/easm/settings")
def get_settings():
    s = db.get_settings()
    for k in db.SECRET_SETTINGS:                       # never hand a stored credential to a client
        if s.get(k):
            s[k] = db.SECRET_MASK
    s["profiles"] = {k: v["desc"] for k, v in scanner.PROFILES.items()}
    s["tools"] = _tool_flags()
    s["modes"] = _MODES
    return s


# numeric settings: (min, max). A value outside the range is rejected — "abc" or "-1" used to be stored and then
# crash every scan at int(), or (rate 10^9, workers 10^6) turn the scanner into a flood.
_NUM_SETTINGS = {
    "full_sweep_days": (1, 365), "warm_top_ports": (10, 65535), "full_sweep_one_stage_max": (1, 16777216), "fast_rate": (100, 100000),
    "discovery_shard_ips": (0, 16777216), "auto_scan_minutes": (0, 1), "alert_cert_days": (0, 3650),
    "scan_target_workers": (1, 16), "passive_workers": (1, 24), "deep_workers": (1, 32), "enrich_workers": (1, 16),
    "openvas_port": (1, 65535), "rate_limit": (10, 100000), "host_timeout": (10, 7200),
    "passive_max_ips": (0, 1048576), "max_scope": (1, 16777216), "screenshot_cap": (0, 10000),
    "page_shots_per_host": (0, 100), "max_concurrent_scans": (1, 16), "nvd_max_lookups": (0, 1000),
    "port_close_misses": (1, 10), "max_tool_procs": (1, 64), "mirror_pages_per_host": (0, 2000),
    "siem_push_minutes": (0, 1440), "export_hours": (1, 720), "export_keep": (1, 365), "report_hours": (1, 720),
    "bbot_timeout": (10, 1800),             # read with int() per seed: an unvalidated value crashed every BBOT scan
    "deep_recheck_hours": (0, 720),        # 0 = run the slow engines on every scan
    "artifact_max_kb": (0, 1024),          # 0 = the live feed still shows commands, nothing is written to the database
    "artifact_max_rows": (0, 20000), "artifact_max_mb": (0, 1024), "artifact_retention_days": (1, 3650),
}
_ENUM_SETTINGS = {
    "sso_provider": ("entra", "adfs", "okta", "keycloak", "oidc"),
    "tcp_discovery_engine": ("masscan", "naabu", "both"),
    "alert_min_vuln_severity": ("critical", "high", "medium", "low", "info"),
    "ticket_auto_system": ("jira", "servicenow"),
    "ticket_auto_min_severity": ("critical", "high", "medium", "low"),
    "export_format": ("csv", "json", "both"),
}
_URL_SETTINGS = ("webhook_url", "teams_webhook_url", "splunk_hec_url", "nessus_url", "jira_url", "servicenow_url", "siem_webhook_url")


def _validate_setting(k, v):
    """Normalised string value for one setting, or HTTPException(400)."""
    sv = str(v if v is not None else "").strip()
    if k in _NUM_SETTINGS:
        lo, hi = _NUM_SETTINGS[k]
        try:
            n = int(float(sv))
        except ValueError:
            raise HTTPException(400, f"{k} must be a number")
        if not lo <= n <= hi:
            raise HTTPException(400, f"{k} must be between {lo} and {hi}")
        return str(n)
    if k in _ENUM_SETTINGS:
        if sv.lower() not in _ENUM_SETTINGS[k]:
            raise HTTPException(400, f"{k} must be one of {', '.join(_ENUM_SETTINGS[k])}")
        return sv.lower()
    if k in ("tcp_major_ports", "udp_major_ports"):
        ports = scanner.port_list(sv)
        if sv and not ports:
            raise HTTPException(400, f"{k}: list ports as numbers or ranges, e.g. 22, 80, 8000-8100")
        return ",".join(str(p) for p in ports)
    if k == "default_scanner_id":
        if sv and not (sv.isdigit() and db.one("SELECT 1 FROM scanner_nodes WHERE id=?", (int(sv),))):
            raise HTTPException(400, "default_scanner_id must be the id of a registered scanner, or empty")
        return sv
    if k == "sso_ca_pem":
        if not sv:
            return ""
        if len(sv) > 65536:
            raise HTTPException(400, "The CA certificate is larger than 64 KB")
        try:
            from cryptography import x509
            certs = x509.load_pem_x509_certificates(sv.encode())
        except Exception:  # noqa: BLE001 - any parse failure is the operator's input, reported plainly
            raise HTTPException(400, "The CA certificate is not PEM. Paste the Base-64 .cer / .pem (-----BEGIN CERTIFICATE-----).")
        if not certs:
            raise HTTPException(400, "No certificate found in the pasted PEM")
        return sv
    if k == "deep_scan_engine":
        parts = [x.strip().lower() for x in sv.split(",") if x.strip()]
        if any(x not in ("nessus", "openvas", "off") for x in parts):
            raise HTTPException(400, "deep_scan_engine must be nessus, openvas, nessus,openvas or off")
        return ",".join(parts) or "off"
    if k in _URL_SETTINGS:
        if sv and not re.match(r"^https?://[^\s/]+", sv, re.I):
            raise HTTPException(400, f"{k} must be an http(s) URL")
        return sv
    if k == "scan_exclusions":
        toks = [t for t in re.split(r"[\s,;]+", sv) if t]
        bad = [t for t in toks if db.parse_scope(t)[0] not in ("ip", "cidr", "range")]
        if bad:
            raise HTTPException(400, f"scan_exclusions: not an IP, CIDR or range: {bad[0][:60]}")
        return ",".join(toks)
    if k == "passive_sources":
        known = {"internetdb", "crtsh", "virustotal", "alienvault", "abuseipdb", "leakix", "urlhaus"}
        parts = [x.strip().lower() for x in sv.split(",") if x.strip()]
        unknown = [x for x in parts if x not in known]
        if unknown:
            raise HTTPException(400, f"Unknown passive source: {unknown[0][:40]}")
        return ",".join(parts)
    if k.endswith("_enabled") or k.startswith(("alert_new_", "ctx_", "notify_", "osint_")) or k.endswith("_verify") \
            or k in ("verify_major_ports", "first_scan_deep", "deep_scan_biweekly", "takeover_http", "cdn_skip_full_sweep"):
        if sv.lower() in ("1", "true", "on", "yes"):
            return "1"
        if sv.lower() in ("0", "false", "off", "no", ""):
            return "0"
        raise HTTPException(400, f"{k} must be 0 or 1")
    return sv[:4000]


@app.put("/api/easm/settings")
def put_settings(data: dict = Body(...)):
    allowed = set(db.DEFAULT_SETTINGS)
    # the mask is what GET handed out for an unchanged field — writing it back would store the mask, not the key
    kept = {k: v for k, v in data.items() if k in allowed and not (k in db.SECRET_SETTINGS and str(v) == db.SECRET_MASK)}
    # validate everything first, then write: one bad field must not leave the others half-applied
    clean = {k: _validate_setting(k, v) for k, v in kept.items()}
    db.set_settings(clean)
    return get_settings()


# ------------------------------------------------------------------ scan policies (what a scheduled scan runs, per cadence)
@app.get("/api/easm/policies")
def get_policies():
    out = policy.overview()
    s = db.get_settings()
    out["remote_only"] = scanner.remote_only()
    out["scanners"] = [{"id": n["id"], "name": n["name"], "online": n["online"]} for n in remote.list_nodes()]
    out["tool_status"] = _policy_tool_status(s)
    out["sources_detail"] = _passive_sources_detail(s)
    out["port_lists"] = {
        "tcp": scanner.tcp_major_ports(s), "tcp_default": list(scanner.TCP_MAJOR_PORTS), "tcp_custom": bool(s.get("tcp_major_ports")),
        "udp": scanner.udp_major_ports(s), "udp_default": list(scanner.UDP_MAJOR_PORTS), "udp_custom": bool(s.get("udp_major_ports"))}
    out["deep_profile"] = {"nessus": s.get("nessus_policy") or "", "openvas": s.get("openvas_config") or "Full and fast",
                           "engine": s.get("deep_scan_engine") or "off"}
    return out


def _policy_tool_status(s):
    """{name: {state, label, note, where, test, tested}} for every tool and source on Scan Policies — the REAL state:
    state ok / warn / fail. A binary counts only on a scanner that is online now (or this server); an API source runs
    on the scanner too, so with no scanner online it cannot run at all; a keyed source without its key returns
    nothing; and a live test result (Test buttons) overrides the inferred state until the next test."""
    remote_only = scanner.remote_only()
    nodes = remote.list_nodes()
    online = [n["name"] for n in nodes if n["online"]]
    runner = (", ".join(online) if online else "") if remote_only else "this server"
    no_runner = remote_only and not online
    offline_note = ("no scanner is online — it runs when one connects" if nodes else "no scanner registered — add one on the Scanners page")
    out = {}

    def put(name, state, label, note="", where="", test=None):
        last = _LAST_TEST.get(test or name)
        out[name] = {"state": state, "label": label, "note": note, "where": where, "test": test or name,
                     "tested": last}
        if last:   # a live test says more than any inference
            if not last["ok"]:
                out[name].update(state="fail", label="Test failed", note=last["detail"])
            elif state == "warn" and label == "Needs API key":
                pass   # it answered without a key, but a keyed source still returns nothing until the key is set
            elif no_runner:
                out[name].update(state="warn", label="Scanner offline", note=f"answered a test from the console; {offline_note}")
            else:
                out[name].update(state="ok", label="Tested OK", note=last["detail"])
    for k, v in _scan_tool_status().items():
        if v.get("found"):
            put(k, "ok", "Ready", "", v.get("path") or runner)
        elif v.get("offline_on"):
            put(k, "warn", "Scanner offline", f"installed on {', '.join(v['offline_on'])}, which is offline", v.get("path") or "")
        elif no_runner:
            # nothing online has reported its tools yet, so "not installed" would be a guess
            never = [n["name"] for n in nodes if not n.get("last_seen_at")]
            put(k, "warn", "Waiting for a scanner", (f"{', '.join(never)} has never connected — tools are reported when it does"
                                                     if never and len(never) == len(nodes) else offline_note))
        else:
            put(k, "fail", "Not installed", "missing on the online scanners" if remote_only else "not installed on this server")
    chrome_on = any(("chromium" in (n.get("tools") or []) or "google-chrome" in (n.get("tools") or [])) for n in nodes if n["online"]) \
        if remote_only else bool(shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome"))
    put("chromium", "ok" if chrome_on else ("warn" if no_runner else "fail"), "Ready" if chrome_on else ("Scanner offline" if no_runner else "Chromium missing"),
        "" if chrome_on else ("" if no_runner else "no screenshots without Chromium"), runner, test="screenshot")
    keyed = {"virustotal": "vt_key", "alienvault": "otx_key", "abuseipdb": "abuseipdb_key", "urlhaus": "urlhaus_key"}
    api_sources = {"internetdb": "internetdb", "crtsh": "crtsh", "rdap": "rdap", "takeover": "takeover",
                   "virustotal": "virustotal", "alienvault": "alienvault", "abuseipdb": "abuseipdb", "leakix": "leakix", "urlhaus": "urlhaus",
                   "hackertarget": "osint_hackertarget", "wayback": "osint_wayback", "certspotter": "osint_certspotter",
                   "anubis": "osint_anubis", "rapiddns": "osint_rapiddns", "urlscan": "urlscan_key",
                   "securitytrails": "securitytrails_key", "chaos": "chaos_key"}
    needs = {**keyed, "securitytrails": "securitytrails_key", "chaos": "chaos_key"}
    for name, test in api_sources.items():
        if needs.get(name) and not s.get(needs[name]):
            put(name, "warn", "Needs API key", "returns nothing until its key is set on Connectors", "", test)
        elif no_runner:
            put(name, "warn", "Scanner offline", offline_note, "", test)
        else:
            put(name, "ok", "Ready", "", runner, test)
    # the two grouped passive tiles summarise their chosen members
    for grp, members in (("reputation", ("virustotal", "alienvault", "abuseipdb", "leakix", "urlhaus")),
                         ("osint", ("hackertarget", "wayback", "certspotter", "anubis", "rapiddns", "urlscan", "securitytrails", "chaos"))):
        states = [out[m]["state"] for m in members if m in out]
        bad = [m for m in members if m in out and out[m]["state"] != "ok"]
        state = "ok" if states and not bad else ("fail" if "ok" not in states and "fail" in states else "warn")
        put(grp, state, {"ok": "Ready", "warn": "Partly ready" if "ok" in states else "Not ready", "fail": "Failing"}[state],
            f"{len(states) - len(bad)} of {len(states)} sources ready — see the list below" if bad else "", runner, test=grp)
        out[grp]["tested"] = None
    for name, configured in (("nessus", s.get("nessus_enabled") == "1" and bool(s.get("nessus_url")) and bool(
            (s.get("nessus_access_key") and s.get("nessus_secret_key")) or (s.get("nessus_user") and s.get("nessus_pass")))),
                             ("openvas", s.get("openvas_enabled") == "1" and bool(s.get("openvas_user") and s.get("openvas_pass")))):
        put(name, "ok" if configured else "fail", "Configured" if configured else "Not configured",
            "" if configured else "set it up on Connectors", s.get("nessus_url") if name == "nessus" else f"{s.get('openvas_host')}:{s.get('openvas_port')}")
    out["_runner"] = {"remote_only": remote_only, "online": online, "offline": [n["name"] for n in nodes if not n["online"]]}
    return out


def _passive_sources_detail(s):
    """What "Reputation feeds" and "OSINT sources" actually call, each with whether it will return anything."""
    def src(key, label, setting=None, needs=None, optional_key=None):
        on = s.get(setting, "1") == "1" if setting else True
        if needs:
            state = "ready" if s.get(needs) else "needs key"
        elif optional_key:
            state = "ready" if s.get(optional_key) else "keyless"
        else:
            state = "keyless"
        return {"key": key, "label": label, "on": on, "state": state}
    return {
        "reputation": [src("virustotal", "VirusTotal", needs="vt_key"), src("alienvault", "AlienVault OTX", needs="otx_key"),
                       src("abuseipdb", "AbuseIPDB", needs="abuseipdb_key"), src("leakix", "LeakIX", optional_key="leakix_key"),
                       src("urlhaus", "URLhaus", needs="urlhaus_key")],
        "osint": [src("hackertarget", "HackerTarget", "osint_hackertarget"), src("wayback", "Wayback Machine", "osint_wayback"),
                  src("certspotter", "Cert Spotter", "osint_certspotter"), src("anubis", "Anubis", "osint_anubis"),
                  src("rapiddns", "RapidDNS", "osint_rapiddns"), src("gau", "gau (URL archives)", "gau_enabled"),
                  src("otx-dns", "OTX passive DNS", "osint_alienvault", needs="otx_key"),
                  src("urlscan", "urlscan.io", optional_key="urlscan_key"),
                  src("securitytrails", "SecurityTrails", needs="securitytrails_key"), src("chaos", "Chaos", needs="chaos_key")],
    }


@app.get("/api/easm/deep/profiles")
def deep_profiles():
    """Scan profiles the deep scan can use: Nessus templates + saved policies, OpenVAS scan configs. Read live from the
    servers when this console can reach them; otherwise the standard names, so a profile can still be chosen (the
    scanner that runs the deep scan resolves the name on its side)."""
    s = db.get_settings()
    nessus = {"current": s.get("nessus_policy") or "", "live": False, "error": "",
              "options": ["Basic Network Scan", "Advanced Scan", "Web Application Tests", "Credentialed Patch Audit",
                          "Malware Scan", "Policy Compliance Auditing"]}
    if s.get("nessus_enabled") == "1":
        try:
            st = sources.nessus_status(s, timeout=6)
            if st.get("ok"):
                names = [p["name"] for p in (st.get("policies") or [])] + [t["name"] for t in (st.get("templates") or [])]
                nessus.update(live=True, options=list(dict.fromkeys(n for n in names if n)))
            else:
                nessus["error"] = st.get("error") or ""
        except Exception as exc:  # noqa: BLE001 - a listing must never fail the page
            nessus["error"] = str(exc)[:200]
    openvas = {"current": s.get("openvas_config") or "Full and fast", "live": False, "error": "",
               "options": ["Full and fast", "Base", "Discovery", "Host Discovery", "System Discovery", "Log4Shell"]}
    if s.get("openvas_enabled") == "1" and s.get("openvas_user") and s.get("openvas_pass"):
        try:
            names = sources.openvas_configs(s)
            if names:
                openvas.update(live=True, options=names)
        except Exception as exc:  # noqa: BLE001
            openvas["error"] = str(exc)[:200]
    return {"nessus": nessus, "openvas": openvas, "engine": s.get("deep_scan_engine") or "off"}


@app.put("/api/easm/policies")
def put_policies(request: Request, data: dict = Body(...)):
    """Body: {"policies": {cadence: {step: value, …}}} (or the cadence map itself). Partial policies merge onto the
    stored one; the merged policy is validated and nothing is written unless every cadence sent is valid. Admin only."""
    who = (getattr(request.state, "principal", None) or {}).get("username") or ""
    targets = []
    if "weekly_enabled" in data:   # the Weekly policy's schedule switch
        db.set_settings({"weekly_scan_enabled": "1" if data["weekly_enabled"] else "0"})
        targets.append("weekly-schedule")
    updates = data.get("policies") if isinstance(data.get("policies"), dict) else {k: v for k, v in data.items() if k in policy.CADENCES}
    if updates:
        saved, errors = policy.save(updates, who=who)
        if errors:
            first = next(iter(errors.items()))
            raise HTTPException(400, f"{first[0]}: {first[1][0]}" if first[0] != "_" else first[1][0])
        targets += sorted(updates)
    elif not targets:
        raise HTTPException(400, "send {policies: {ondemand|weekly: {step: value}}} and/or {weekly_enabled: true|false}")
    request.state.audit_target = ",".join(targets)
    return policy.overview()


# ------------------------------------------------------------------ EASM insights dashboards (Rapid7 Surface Command style)
def _daily_series(col, days=30):
    """Cumulative count of rows per day over the last `days` days, keyed on an ISO-utc text column.
    Returns {labels: ["MMM D", ...], values: [n, ...]} — the trend lines the dashboard tiles chart."""
    conn = db.get_conn()
    table = col.split(".")[0]
    counts = {r[0]: r[1] for r in conn.execute(f"SELECT substr({col}, 1, 10) d, COUNT(*) FROM {table} WHERE {col} IS NOT NULL AND {col} != '' GROUP BY d")}
    base = db.now() - timedelta(days=days - 1)
    labels, values, run = [], [], 0
    for i in range(days):
        day = (base + timedelta(days=i)).strftime("%Y-%m-%d")
        run += counts.get(day, 0)
        labels.append(f"{int(day[5:7])}/{int(day[8:10])}")
        values.append(run)
    return {"labels": labels, "values": values}


@app.get("/api/easm/dashboards")
def dashboards():
    """All EASM insight tiles in one call: Summary, Vulnerability, Risky Service and Application insights."""
    conn = db.get_conn()
    n = lambda sql, p=(): (conn.execute(sql, p).fetchone()[0] or 0)
    # Certs mirror the Certificates page source: TLS-bearing rows from BOTH ports (open) and web,
    # de-duplicated by ip:port (r7certList keys on ip+":"+port). Counting only `web` under-reported to 0.
    certs = n("""SELECT COUNT(*) FROM (
        SELECT ip||':'||port AS k FROM ports  WHERE state='open' AND tls IS NOT NULL AND tls NOT IN ('','{}','null')
        UNION
        SELECT ip||':'||port AS k FROM web    WHERE tls IS NOT NULL AND tls NOT IN ('','{}','null'))""")
    summary = {
        "external_ips": n("SELECT COUNT(*) FROM hosts WHERE up=1"),
        "network_services": n("SELECT COUNT(*) FROM ports WHERE state='open'"),
        "certs": certs,
        # Seeds added as a hostname are stored with kind='host' (e.g. scanme.nmap.org), so counting kind='domain'
        # alone reported 0 domains while the Domains page listed the seed. Count both hostname seed kinds.
        "domains": n("SELECT COUNT(DISTINCT value) FROM targets WHERE kind IN ('domain','host')"),
        "subdomains": n("SELECT COUNT(*) FROM subdomains"),
        "trend_network_services": _daily_series("ports.first_seen"),
    }
    # Count every open CVE, not only the ones whose port row still exists — a finding without a live port is
    # still a finding, and the Vulnerabilities page counts it.
    total_cves = n("SELECT COUNT(*) FROM vulns v WHERE v.status='open' AND v.vuln_id LIKE 'CVE-%'")
    non_std = n("SELECT COUNT(*) FROM vulns v JOIN ports p ON p.ip=v.ip AND p.port=v.port WHERE v.status='open' AND v.vuln_id LIKE 'CVE-%' AND p.port NOT IN (80,443)")
    vuln = {
        "total_cves": total_cves,
        "kev": n("SELECT COUNT(*) FROM vulns WHERE status='open' AND kev=1"),
        "non_std": non_std,
        "critical_services": [{"name": r["ip"] + ("-" + str(r["port"]) if r["port"] is not None else ""), "id": r["vuln_id"], "cvss": r["cvss"] or 0}
                              for r in db.rows(f"SELECT ip, port, vuln_id, MAX(cvss) cvss FROM vulns WHERE status='open' AND severity='critical' AND {CONF} GROUP BY ip, port, vuln_id ORDER BY cvss DESC LIMIT 10")],
        "trend_cves": _daily_series("vulns.first_seen"),
    }
    risky_by_port = [{"port": r["port"], "n": r["n"]} for r in db.rows("SELECT port, COUNT(*) n FROM ports WHERE state='open' AND risk>=75 GROUP BY port ORDER BY n DESC LIMIT 12")]
    risky = {
        "total": n("SELECT COUNT(*) FROM ports WHERE state='open' AND risk>=75"),
        "non_ssh": n("SELECT COUNT(*) FROM ports WHERE state='open' AND risk>=75 AND port!=22"),
        "by_port": risky_by_port,
        "database": n("SELECT COUNT(*) FROM ports WHERE state='open' AND (service IN ('mysql','mssql','postgresql','oracle','redis','mongodb','memcached') OR port IN (3306,1433,5432,1521,6379,27017,11211))"),
        "rdp": n("SELECT COUNT(*) FROM ports WHERE state='open' AND (service='rdp' OR port IN (3389,6000,5900))"),
        "trend": _daily_series("ports.first_seen"),
    }
    app_counts = {"nginx": 0, "apache": 0, "iis": 0}
    for r in conn.execute("SELECT tech FROM web WHERE tech IS NOT NULL AND tech != ''"):
        t = (r["tech"] or "").lower()
        for k in app_counts:
            if k in t:
                app_counts[k] += 1
    # Application Insights charts (Surface Command style) come from the HTTP Server header: "nginx/1.18.0" is
    # product "nginx" at version "1.18.0", "Microsoft-IIS/10.0" is the IIS httpd family, and so on.
    srv_products = [("openresty", "OpenResty", "openresty"), ("nginx", "nginx", "nginx"),
                    ("apache", "Apache httpd", "apache"), ("iis", "Microsoft IIS httpd", "iis"),
                    ("cloudflare", "CloudFlare", "cloudflare"), ("awselb", "AWS ELB", "awselb"),
                    ("cfn", "CloudFront httpd", "cfn"), ("akamai", "AkamaiGHost", "akamai"),
                    ("exim", "Exim smtpd", "exim")]

    def srv_parse(raw):
        """('nginx/1.18.0') -> (display name, series key, version); unknown products keep their cleaned token."""
        head, _, tail = (raw or "").partition("/")
        cut = lambda s: re.sub(r"\([^)]*\)", " ", s).strip().strip(" ._/-,;")
        head, ver = cut(head), cut(tail).split(" ")[0].lstrip("vV")
        low = head.lower()
        for needle, name, key in srv_products:
            if needle in low:
                return name, key, ver
        return head, low, ver

    products, order = {}, []
    for r in db.rows("SELECT server, COUNT(*) n FROM web WHERE server IS NOT NULL AND server != '' GROUP BY server"):
        name, key, ver = srv_parse(r["server"])
        if not key:
            continue
        if key not in products:
            products[key] = {"name": name, "n": 0, "versions": {}}
            order.append(key)
        products[key]["n"] += r["n"]
        if ver:
            bucket = products[key]["versions"]
            bucket[ver] = bucket.get(ver, 0) + r["n"]
    ranked = sorted(order, key=lambda k: (-products[k]["n"], products[k]["name"].lower()))
    version_series = {k: [{"label": v, "n": c} for v, c in sorted(products[k]["versions"].items(), key=lambda kv: (-kv[1], kv[0]))[:6]]
                      for k in ranked}
    for k in ("nginx", "apache", "iis"):
        version_series.setdefault(k, [])
    applications = {
        "versions": [{"name": k, "n": v} for k, v in app_counts.items()],
        "providers": [{"name": (r["asn_holder"] or "Unknown"), "n": r["n"]} for r in db.rows("SELECT asn_holder, COUNT(*) n FROM hosts WHERE asn_holder IS NOT NULL AND asn_holder != '' GROUP BY asn_holder ORDER BY n DESC LIMIT 6")],
        "server_types": [{"name": products[k]["name"], "n": products[k]["n"]} for k in ranked[:10]],
        "version_series": version_series,
    }
    return {"summary": summary, "vuln": vuln, "risky": risky, "applications": applications, "generated_at": db.iso()}


# ------------------------------------------------------------------ events (unified alert + change stream)
def _event_type(kind):
    k = (kind or "").lower()
    if k.startswith("new_vuln"):
        return "Network Vulnerability"
    if "takeover" in k:
        return "Subdomain Takeover"
    if "host_down" in k or "offline" in k or "unreachable" in k:
        return "Host Unreachable"
    if "host_back_up" in k or "back_up" in k or "new_host" in k:
        return "Host Reachability"
    if "subdomain" in k:
        return "New Asset"
    if "cert" in k:
        return "Certificate"
    if "new_port" in k or "port" in k:
        return "New Exposure"
    return "Configuration Change"


@app.post("/api/easm/events/{eid}/state")
def event_state(eid: str, data: dict = Body(default={})):
    """Open or close any event (alert or change). Closing requires a remark, which is stored and shown."""
    st = str(data.get("state") or "").lower()
    remark = str(data.get("remark") or "").strip()
    if st not in ("open", "closed"):
        raise HTTPException(400, "state must be open or closed")
    if st == "closed" and not remark:
        raise HTTPException(400, "A closure remark is required")
    kind, rid = eid[:1].upper(), eid[1:]
    if not rid.isdigit():
        raise HTTPException(400, "bad event id")
    c = db.get_conn()
    if kind == "A":
        c.execute("UPDATE alerts SET status=?, acked_at=?, remark=CASE WHEN ?<>'' THEN ? ELSE remark END WHERE id=?",
                  ("closed" if st == "closed" else "open", db.iso() if st == "closed" else None, remark, remark, int(rid)))
    elif kind == "C":
        c.execute("UPDATE changes SET acknowledged=?, remark=CASE WHEN ?<>'' THEN ? ELSE remark END WHERE id=?",
                  (1 if st == "closed" else 0, remark, remark, int(rid)))
    else:
        raise HTTPException(400, "unknown event id")
    c.commit()
    return {"ok": True, "state": st}


def _event_rows(status="any"):
    """Unified event records: alerts (deviations that carry triage state) + baseline changes.
    An alert is the triage view of a change, so a change with an alert for the same (kind, ip, port)
    is not returned twice in the feed."""
    rows = []
    awhere, aparams = [], []
    if status in ("open", "ack", "closed"):
        awhere.append("status=?"); aparams.append(status)
    for r in db.rows("SELECT a.id, a.at, a.kind, a.severity, a.ip, a.port, a.title, a.detail, a.status, a.acked_at, a.remark, a.change_id, h.asn FROM alerts a LEFT JOIN hosts h ON h.ip=a.ip" + (" WHERE " + " AND ".join(awhere) if awhere else ""), aparams):
        rows.append({"id": "A" + str(r["id"]), "src": "alert", "at": r["at"], "updated_at": r["acked_at"] or r["at"], "kind": r["kind"] or "deviation",
                     # a finding alert's title ("New medium vulnerability on 1.2.3.4") does not say WHICH finding: lead with it
                     "title": (r["detail"] if (r["kind"] or "") in ("new_vuln", "vuln_reopened") and r["detail"] else r["title"] or r["detail"] or ""),
                     "detail": r["detail"] or "", "severity": (r["severity"] or "info"),
                     "ip": r["ip"], "asn": r["asn"], "port": r["port"], "status": r["status"], "remark": r["remark"], "change_id": r["change_id"],
                     "delivery": db.rows("SELECT channel, status, detail FROM alert_delivery WHERE alert_id=? ORDER BY channel", (r["id"],)),
                     "triaged": 1 if r["status"] != "open" else 0, "event_type": _event_type(r["kind"])})
    if status not in ("ack",):  # change-type events have only open/closed
        for r in db.rows("SELECT c.id, c.at, c.ip, c.port, c.kind, c.severity, c.detail, c.acknowledged, c.remark, c.scan_id, h.asn FROM changes c LEFT JOIN hosts h ON h.ip=c.ip"):
            cst = "closed" if r["acknowledged"] else "open"
            if status in ("open", "closed") and cst != status:
                continue
            rows.append({"id": "C" + str(r["id"]), "src": "change", "at": r["at"], "updated_at": r["at"], "kind": r["kind"] or "change",
                         "title": r["detail"] or r["kind"] or "", "detail": r["detail"] or "", "severity": (r["severity"] or "info"),
                         "ip": r["ip"], "asn": r["asn"], "port": r["port"], "status": cst, "remark": r["remark"], "scan_id": r["scan_id"],
                         "triaged": r["acknowledged"] or 0, "event_type": _event_type(r["kind"])})
    seen_alert = {(r["kind"], r["ip"], r["port"]) for r in rows if r["src"] == "alert"}
    rows = [r for r in rows if not (r["src"] == "change" and (r["kind"], r["ip"], r["port"]) in seen_alert)]
    lookup = _source_lookup(rows)
    for r in rows:
        r["evidence"], r["engines"] = _event_evidence(r, lookup)
    return rows


_VULN_KINDS = ("vuln", "kev", "exposure", "auth", "misconfig", "weak")   # matches new_vuln, vuln_confirmed, vuln_fixed, vuln_reopened


def _event_evidence(ev, lookup=None):
    """Whether the record behind this event was measured by an engine we ran, or only claimed by a database.
    A 'new port' raised from a Shodan match is a lead, not a fact — the feed has to say which it is."""
    ip, port = ev.get("ip"), ev.get("port")
    if not ip:
        return "unverified", []
    kind = str(ev.get("kind") or "")
    if lookup is not None:
        tables = ("vuln", "port") if any(k in kind for k in _VULN_KINDS) else ("port", "vuln")
        for t in tables:
            source = lookup[t].get((ip, port))
            if source is not None:
                return evidence.classify(source), evidence.tokens(source)
        return "unverified", []
    rec = None
    if any(k in kind for k in _VULN_KINDS):
        rec = db.one("SELECT source FROM vulns WHERE ip=? AND status='open'" + (" AND port=?" if port else "") + " ORDER BY last_seen DESC LIMIT 1",
                     (ip, port) if port else (ip,))
    if rec is None and port:
        rec = db.one("SELECT source FROM ports WHERE ip=? AND port=? ORDER BY last_seen DESC LIMIT 1", (ip, port))
    if rec is None and port:
        rec = db.one("SELECT source FROM web WHERE ip=? AND port=? ORDER BY last_seen DESC LIMIT 1", (ip, port))
    source = (rec or {}).get("source")
    return evidence.classify(source), evidence.tokens(source)


def _event_asset(ip):
    """Identity + ownership facts for the asset an event points at, for the drawer's diff header."""
    if not ip:
        return None
    h = db.one("SELECT * FROM hosts WHERE ip=?", (ip,))
    if not h:
        return {"ip": ip, "missing": True}
    seed = db.one("SELECT id, label, value, owner, lob, tags, surface, profile FROM targets WHERE id=?", (h.get("target_id"),)) if h.get("target_id") else None
    try:
        whois = json.loads(h.get("whois") or "{}")
    except (ValueError, TypeError):
        whois = {}
    return {"ip": ip, "hostname": h.get("hostname"), "os_guess": h.get("os_guess"), "up": h.get("up"),
            "asn": h.get("asn"), "asn_holder": h.get("asn_holder"), "netname": h.get("netname"),
            "org": h.get("org") or whois.get("org"), "country": h.get("country") or whois.get("country"),
            "attribution": h.get("attribution"), "risk": h.get("risk"), "open_ports": h.get("open_ports"),
            "tags": [x for x in str(h.get("tags") or "").split(",") if x.strip()],
            "first_seen": h.get("first_seen"), "last_seen": h.get("last_seen"), "last_scan_id": h.get("last_scan_id"),
            "seed": seed}


def _event_provenance(ev):
    """The scan run that produced this event, with the engine that saw the change."""
    sid = ev.get("scan_id")
    if not sid and ev.get("change_id"):
        sid = (db.one("SELECT scan_id FROM changes WHERE id=?", (ev["change_id"],)) or {}).get("scan_id")
    if not sid and ev.get("at"):
        sid = (db.one("SELECT MAX(id) i FROM scans WHERE started_at<=?", (ev["at"],)) or {}).get("i")
    if not sid:
        return None
    s = db.one("SELECT id, kind, status, tool, profile, started_at, finished_at, message, ips_total, ips_up, ports_found, vulns_found, asset_ips FROM scans WHERE id=?", (int(sid),))
    if not s:
        return None
    try:
        s["asset_scope"] = len(json.loads(s.get("asset_ips") or "[]")) if s.get("asset_ips") else s.get("ips_total")
    except (ValueError, TypeError):
        s["asset_scope"] = s.get("ips_total")
    return s


def _event_diff(ev):
    """Before / after view of the changed item, built from the live tables plus the event's own record."""
    ip, port = ev.get("ip"), ev.get("port")
    k = (ev.get("kind") or "").lower()
    txt = f"{ev.get('title') or ''} {ev.get('detail') or ''}"
    if "vuln" in k:
        family = "vuln"
    elif "port" in k:
        family = "port_closed" if any(x in k for x in ("clos", "gone", "remov", "filter", "down")) else "port_open"
    elif any(x in k for x in ("host_down", "offline", "unreachable")):
        family = "host_down"
    elif any(x in k for x in ("back_up", "online", "new_host")):
        family = "host_up"
    elif "subdomain" in k or "domain" in k:
        family = "subdomain"
    elif "cert" in k or "expir" in k:
        family = "cert"
    elif "takeover" in k:
        family = "takeover"
    else:
        family = "change"

    pr = db.one("SELECT * FROM ports WHERE ip=? AND port=? ORDER BY CASE proto WHEN 'tcp' THEN 0 ELSE 1 END LIMIT 1",
                (ip, port)) if ip and port else None
    vr = None
    if ip and family == "vuln":
        vr = db.one("""SELECT * FROM vulns WHERE ip=? AND instr(?, vuln_id)>0 AND vuln_id NOT LIKE 'telco-exposure-%'
                       ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, last_seen DESC LIMIT 1""",
                    (ip, txt)) or db.one("""SELECT * FROM vulns WHERE ip=? AND (? IS NULL OR port IN (?, 0)) AND vuln_id NOT LIKE 'telco-exposure-%'
                       ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, last_seen DESC LIMIT 1""",
                                         (ip, port, port))
    wr = db.one("SELECT * FROM web WHERE ip=? AND port=?", (ip, port)) if ip and port else None
    tls = {}
    for src in (pr or {}).get("tls"), (wr or {}).get("tls"):
        try:
            tls = json.loads(src) if src else tls
        except (ValueError, TypeError):
            pass

    def _found_by(src):
        # one readable line: the evidence class (Active/Passive) + the de-duplicated engines, never a raw
        # "internetdb+internetdb+masscan+..." string
        toks = evidence.tokens(src)
        if not toks:
            return ""
        cls = evidence.classify(src)
        word = {"active": "Active", "passive": "Passive"}.get(cls, "Unverified")
        return f"{word} · {', '.join(toks)}"

    def pvals(p):
        if not p:
            return []
        out = [{"label": "State", "value": p.get("state")}, {"label": "Protocol", "value": f"{p.get('port')}/{p.get('proto')}"}]
        for lab, key in (("Service", "service"), ("Product", "product"), ("Version", "version")):
            if p.get(key):
                out.append({"label": lab, "value": p[key]})
        if p.get("source"):
            out.append({"label": "Found by", "value": _found_by(p["source"])})
        if tls.get("subject") or tls.get("issuer"):
            out.append({"label": "Certificate", "value": f"{tls.get('subject') or tls.get('cn') or ''} · issued by {tls.get('issuer') or '—'}"})
        out.append({"label": "First seen", "value": p.get("first_seen")})
        out.append({"label": "Last seen", "value": p.get("last_seen")})
        return out

    vvals = []
    if vr:
        vvals = [{"label": "Finding", "value": vr.get("name")}, {"label": "Identifier", "value": vr.get("vuln_id")},
                 {"label": "Severity", "value": vr.get("severity")}, {"label": "CVSS", "value": vr.get("cvss")},
                 {"label": "EPSS", "value": vr.get("epss")}, {"label": "CISA KEV", "value": "listed" if vr.get("kev") else "not listed"},
                 {"label": "Port", "value": vr.get("port")}, {"label": "Found by", "value": _found_by(vr.get("source"))},
                 {"label": "Status", "value": vr.get("status")}, {"label": "First seen", "value": vr.get("first_seen")}]
    hvals = [{"label": "Reachable", "value": "yes" if (db.one("SELECT up FROM hosts WHERE ip=?", (ip,)) or {}).get("up") else "no"}] if ip else []

    before, after = [], []
    if family == "port_open":
        before = [{"label": "Exposure", "value": "Not listening in the accepted baseline"}]
        after = pvals(pr) or [{"label": "Exposure", "value": txt}]
    elif family == "port_closed":
        before = pvals(pr) or [{"label": "Exposure", "value": "Previously announced on this port"}]
        after = [{"label": "Exposure", "value": f"Port {port} no longer answers"}]
    elif family == "vuln":
        before = [{"label": "Findings", "value": "Not observed on this asset"}]
        after = vvals or [{"label": "Findings", "value": txt}]
    elif family in ("host_down", "host_up"):
        before = [{"label": "Reachability", "value": "unreachable" if family == "host_down" else "responding"}]
        after = hvals + [{"label": "Recorded", "value": txt}]
    else:
        before = [{"label": "Baseline", "value": "Not present when the baseline was accepted"}]
        after = [{"label": "Now", "value": txt}]
        if pr:
            after += pvals(pr)
    subject = f"{port}/tcp" if port else (ip or ev.get("title") or "asset")
    return {"family": family, "subject": subject, "before": before, "after": after,
            "port": pr, "vuln": vr, "web": wr, "tls": tls}


@app.get("/api/easm/events/{eid}")
def event_detail(eid: str):
    """One event with the asset diff behind it: what the item looked like before and after, the live
    port/finding/web records it touches, the scan that produced it, and this asset's triage remarks."""
    key = eid[:1].upper() + eid[1:]
    allrows = _event_rows()
    ev = next((r for r in allrows if r["id"] == key), None)
    if not ev:
        raise HTTPException(404, "Unknown event")
    prov = _event_provenance(ev)
    same = sorted((r for r in allrows if ev.get("ip") and r.get("ip") == ev["ip"]), key=lambda r: r["at"] or "", reverse=True)
    diff = _event_diff(ev)
    for k in ("change_id", "scan_id"):
        ev.pop(k, None)
    return {"event": ev, "asset": _event_asset(ev.get("ip")), "diff": diff, "provenance": prov,
            "asset_events": [{k: r.get(k) for k in ("id", "at", "updated_at", "kind", "title", "severity", "port", "status", "remark", "src", "evidence", "engines")} for r in same[:40]],
            "remarks": [{k: r.get(k) for k in ("id", "at", "updated_at", "kind", "title", "severity", "port", "ip", "status", "remark")}
                        for r in same if (r.get("remark") or "").strip()][:40]}


@app.get("/api/easm/events")
def events(request: Request):
    """Unified event stream: alerts (deviations that need triage) + baseline changes, with severity counts and a
    weekly severity timeline for the stacked chart."""
    p = request.query_params
    sev_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 1, "": 0, None: 0}
    rows = _event_rows(p.get("status") or "any")
    if p.get("ip"):
        rows = [r for r in rows if r["ip"] == p["ip"]]
    q = (p.get("q") or "").lower()
    if q:
        rows = [r for r in rows if q in (str(r["title"]) + str(r["detail"]) + str(r["ip"]) + str(r["kind"])).lower()]
    if p.get("severity"):
        want = set(p["severity"].split("|"))
        rows = [r for r in rows if r["severity"] in want]
    evidence_counts = {k: sum(1 for r in rows if r["evidence"] == k) for k in ("active", "passive", "unverified")}
    # a delta we measured and a delta a third-party database merely claims are different work items — filter them apart
    ev_kind = str(p.get("evidence") or "").strip().lower()
    if ev_kind in evidence_counts:
        rows = [r for r in rows if r["evidence"] == ev_kind]
    # which engine raised the record behind each event: lets a reader isolate one source (e.g. everything Tenable
    # Nessus reported) without leaving the delta feed. Counted before the filter so the picker keeps every option.
    sc = {}
    for r in rows:
        for t in (r.get("engines") or []):
            key = str(t).split("-", 1)[0]
            b = sc.setdefault(key, {"source": key, "total": 0})
            b["total"] += 1
    source_counts = sorted(sc.values(), key=lambda x: (-x["total"], x["source"]))
    src_filter = {x.strip().lower() for x in str(p.get("source") or "").split("|") if x.strip()}
    if src_filter:
        rows = [r for r in rows if any(str(t) in src_filter or str(t).split("-", 1)[0] in src_filter
                                       for t in (r.get("engines") or []))]
    rows.sort(key=lambda r: (sev_rank.get(r["severity"], 0), r["updated_at"] or ""), reverse=True)
    counts = {s: sum(1 for r in rows if r["severity"] == s) for s in ("critical", "high", "medium", "low", "info")}
    # weekly stacked timeline (last 12 weeks)
    weeks, wseries = [], {s: [] for s in ("critical", "high", "medium", "low", "info")}
    for w in range(12):
        start = db.now() - timedelta(weeks=11 - w)
        lo, hi = start.strftime("%Y-%m-%dT"), (start + timedelta(weeks=1)).strftime("%Y-%m-%dT")
        weeks.append(f"{int(start.strftime('%m'))}/{int(start.strftime('%d'))}")
        for s in wseries:
            wseries[s].append(sum(1 for r in rows if r["severity"] == s and lo <= (r["at"] or "") < hi))
    page = max(1, int(p.get("page") or 1)); size = min(200, max(1, int(p.get("size") or 50)))
    # per-event-type breakdown with severity split (for the "by event type" dashboard on the Events page)
    tc = {}
    for r in rows:
        et = r["event_type"]
        b = tc.setdefault(et, {"event_type": et, "total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        b["total"] += 1
        b[r["severity"] if r["severity"] in b else "info"] += 1
    type_counts = sorted(tc.values(), key=lambda x: (x["critical"] + x["high"], x["total"]), reverse=True)
    # the type tiles are the picker, so they keep every type and its count; the list below is what gets filtered
    want_type = str(p.get("type") or "").strip()
    if want_type:
        rows = [r for r in rows if r["event_type"] == want_type]
    return {"total": len(rows), "counts": counts, "evidence": evidence_counts, "type_counts": type_counts, "source_counts": source_counts,
            "timeline": {"weeks": weeks, "series": wseries},
            "rows": rows[(page - 1) * size: page * size], "page": page, "size": size}


# ------------------------------------------------------------------ AI/ML autonomous assessment campaigns
PENTEST_TECHNIQUES = {
    # Every step reviews evidence that a scan already produced. None of them sends traffic to a target.
    "web-injection": ["Review crawled endpoints & parameters", "Review web-app fingerprints & headers", "Review proven web vulnerabilities", "Review exposed login & admin pages", "Grade & file finding"],
    "network-attack-path": ["Review discovered live hosts & open ports", "Review fingerprinted services & versions", "Match proven CVEs on exposed services", "Review hosts with unverified or passive-only ports", "Grade & file finding"],
    "cloud-misconfig": ["Review subdomains & DNS records", "Review TLS & certificate posture", "Review hosts with exposed services", "Grade & file finding"],
    "identity-attack": ["Review leaked credentials", "Review e-mail identities found", "Grade & file finding"],
    "subdomain-takeover": ["Review discovered subdomains", "Review dangling DNS records", "Review takeover candidates", "Grade & file finding"],
    "exposed-interfaces": ["Review discovered HTTP(S) services", "Review exposed login & admin pages", "Review missing security headers", "Grade & file finding"],
    "telecom-signalling": ["Review signalling ports found", "Review telecom protocol fingerprints", "Review telecom exposure findings", "Grade & file finding"],
}


@app.get("/api/easm/pentest")
def pentest_list():
    """Campaign list + the technique library (attack flows) the UI renders as a playbook DAG."""
    rows = db.rows("SELECT * FROM pentest_campaigns ORDER BY id DESC")
    for r in rows:
        r["steps"] = json.loads(r.get("steps") or "[]")
        r.pop("access_key", None)   # never echoed to a browser; the column is retired and blanked at start-up
    return {"rows": rows, "techniques": [{"key": k, "label": k.replace("-", " ").title(), "steps": v} for k, v in PENTEST_TECHNIQUES.items()]}


@app.post("/api/easm/pentest")
def pentest_add(data: dict = Body(...)):
    name = str(data.get("name") or "").strip()
    tech = str(data.get("technique") or "")
    if not name:
        raise HTTPException(400, "Campaign name is required.")
    if tech not in PENTEST_TECHNIQUES:
        raise HTTPException(400, "Unknown technique.")
    now_ = db.iso()
    steps = [{"label": s, "status": "pending"} for s in PENTEST_TECHNIQUES[tech]]
    c = db.get_conn()
    c.execute("""INSERT INTO pentest_campaigns(name, technique, target, mode, region, access_key, timeout_minutes, status, steps, created_at, updated_at)
                 VALUES (?,?,?,?,?,?,?,'ready',?,?,?)""",
              (name, tech, str(data.get("target") or ""), str(data.get("mode") or "Fully Automated"), str(data.get("region") or "auto"),
               "", int(data.get("timeout_minutes") or 120), json.dumps(steps), now_, now_))
    c.commit()
    return {"ok": True, "id": c.execute("SELECT last_insert_rowid()").fetchone()[0]}


def _pentest_evidence(label):
    """Count of scan results behind one review step. A step only counts as done when something backs it."""
    l = label.lower()
    if "endpoint" in l or "crawled" in l:
        sql = "SELECT COUNT(*) n FROM page_shots"
    elif "takeover" in l or "dangling" in l:
        sql = "SELECT COUNT(*) n FROM takeovers"
    elif "subdomain" in l or "dns" in l:
        sql = "SELECT COUNT(*) n FROM subdomains"
    elif "leaked" in l or "e-mail" in l or "identit" in l:
        sql = "SELECT (SELECT COUNT(*) FROM identities) + (SELECT COUNT(*) FROM leaked_creds) n"
    elif "login" in l or "admin" in l:
        sql = "SELECT COUNT(*) n FROM vulns WHERE vuln_id='web-login-form' AND status='open'"
    elif "tls" in l or "certificate" in l:
        sql = "SELECT COUNT(*) n FROM web WHERE COALESCE(tls,'')<>''"
    elif "header" in l:
        sql = "SELECT COUNT(*) n FROM web WHERE COALESCE(missing_headers,'') NOT IN ('','[]')"
    elif "telecom" in l or "signalling" in l:
        sql = "SELECT COUNT(*) n FROM vulns WHERE vuln_id LIKE 'telco-exposure-%'"
    elif "passive" in l or "unverified" in l:
        sql = "SELECT COUNT(*) n FROM ports WHERE state='unverified' OR source NOT LIKE '%nmap%'"
    elif "port" in l or "host" in l or "fingerprint" in l or "service" in l:
        sql = "SELECT COUNT(*) n FROM ports WHERE state='open'"
    else:   # CVEs, proven vulnerabilities, and anything that is about findings
        sql = f"SELECT COUNT(*) n FROM vulns WHERE status='open' AND {CONF}"
    return int((db.one(sql) or {}).get("n") or 0)


@app.post("/api/easm/pentest/{cid}/run")
def pentest_run(cid: int):
    """Advance a campaign one attack-flow step. Steps chain proven scan evidence — nothing is exploited."""
    r = db.one("SELECT * FROM pentest_campaigns WHERE id=?", (cid,))
    if not r:
        raise HTTPException(404, "Campaign not found.")
    steps = json.loads(r["steps"] or "[]")
    if not steps:   # a row with no steps would index steps[-1] and divide by len(steps)
        raise HTTPException(400, "This campaign has no attack-flow steps. Recreate it from the technique library.")
    status, idx = r["status"], int(r["step_index"] or -1)
    if status != "running":
        idx, status = 0, "running"
        for s in steps:
            s["status"] = "pending"
        findings = 0
    else:
        findings = int(r["findings"] or 0)
    if idx >= len(steps):
        idx = len(steps) - 1
    cur = steps[idx] if isinstance(steps[idx], dict) else {"label": str(steps[idx])}
    label = cur.get("label") or cur.get("name") or ""
    if idx < len(steps) - 1:   # a review step is "done" only when scan evidence backs it, otherwise "no evidence"
        n = _pentest_evidence(label)
        steps[idx] = {"label": label, "status": "done" if n else "no evidence", "evidence": n}
    else:
        steps[idx] = {"label": label, "status": "done"}
    ev = db.one(f"SELECT COUNT(*) n FROM vulns WHERE status='open' AND severity IN ('critical','high') AND {CONF}" + (" AND ip=?" if r["target"] else ""),
                ((r["target"],) if r["target"] else ()))["n"]
    if idx == len(steps) - 1:
        findings = int(ev or 0)
        status, progress = "completed", 1.0
        idx = len(steps)
    else:
        progress = (idx + 1) / len(steps)
        idx += 1
    db.get_conn().execute("UPDATE pentest_campaigns SET status=?, progress=?, step_index=?, steps=?, findings=?, last_run_at=?, updated_at=? WHERE id=?",
                          (status, progress, idx, json.dumps(steps), findings, db.iso(), db.iso(), cid))
    db.get_conn().commit()
    return {"ok": True, "status": status, "progress": progress}


@app.post("/api/easm/pentest/{cid}/stop")
def pentest_stop(cid: int):
    db.get_conn().execute("UPDATE pentest_campaigns SET status='stopped', updated_at=? WHERE id=?", (db.iso(), cid))
    db.get_conn().commit()
    return {"ok": True}


@app.delete("/api/easm/pentest/{cid}")
def pentest_del(cid: int):
    db.get_conn().execute("DELETE FROM pentest_campaigns WHERE id=?", (cid,))
    db.get_conn().commit()
    return {"ok": True}


# ---------------- AI / ML endpoints ----------------
# Deterministic analytics over the scan data (see easm/ml.py). Each handler is wrapped so any exception still
# returns HTTP 200 with an `error` key and the normal shape's empty defaults — the UI never renders a raw error card.
@app.get("/api/easm/ai/summary")
def ai_summary():
    try:
        return ml.summary()
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"headline": "AI summary unavailable", "risk_level": "Moderate", "score": 0,
                             "top_priorities": [], "insight_count": 0, "open_vulns": 0, "kev_count": 0,
                             "exposed_assets": 0, "trending_up": False, "error": str(e)})


@app.get("/api/easm/ai/priorities")
def ai_priorities(limit: int = 25):
    try:
        return {"rows": ml.asset_priority(limit=limit)}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"rows": [], "error": str(e)})


@app.get("/api/easm/ai/insights")
def ai_insights():
    try:
        return {"rows": ml.insights()}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"rows": [], "error": str(e)})


@app.get("/api/easm/ai/anomaly")
def ai_anomaly():
    try:
        return ml.anomaly()
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"window_days": 14, "total_changes": 0, "unique_ips": 0, "mean": 0, "stdev": 0,
                             "threshold": 0, "anomalies": [], "burst_days": [], "severity_mix": {}, "error": str(e)})


@app.get("/api/easm/ai/query")
def ai_query(q: str = ""):
    try:
        f = ml.parse_query(q)
        return {"filters": f, **ml.apply_query(f)}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"filters": {}, "count": 0, "rows": [], "error": str(e)})


# ------------------------------------------------------------------ static SPA
@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


@app.exception_handler(404)
def spa_fallback(request: Request, exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": "Not found"}, status_code=404)
    return FileResponse(os.path.join(STATIC, "index.html"))


if os.path.isdir(STATIC):
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

_SHOTS = os.path.join(os.path.dirname(db.DB_PATH), "screenshots")
os.makedirs(_SHOTS, exist_ok=True)
app.mount("/shots", StaticFiles(directory=_SHOTS), name="shots")
