"""External ASM remote scanner worker.

Run this on a machine (or in the bundled scan image) that can reach the targets and the central console:

    EASM_CENTRAL_URL=https://aether.example EASM_NODE_ID=3 EASM_NODE_TOKEN=... python -m easm.agent

It polls the console for one queued seed, runs the exact same `easm/scanner.py` pipeline locally against a throw-away
local database, then posts the measured hosts / ports / findings / web fingerprints back. The console owns the
baseline diff, the Events feed and alert delivery. The worker never sends alerts itself.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import time
import traceback
import urllib.error
import urllib.request

# The worker must use its own database, never the console's. Set this before db is imported.
os.environ.setdefault("EASM_DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "agent.db"))

from . import db, scanner, sources  # noqa: E402

VERSION = os.environ.get("EASM_VERSION", "dev")
POLL_SECONDS = max(2, int(os.environ.get("EASM_NODE_POLL") or 5))
HEARTBEAT_SECONDS = max(3, int(os.environ.get("EASM_NODE_HEARTBEAT") or 10))
CLEAR_TABLES = ("alert_delivery", "alerts", "changes", "scan_engine_failures", "scan_artifacts", "threat_intel",
                "page_shots", "web", "vulns", "ports", "hosts", "subdomains", "dns_records", "takeovers",
                "scans", "targets")


def _heartbeat_path():
    return os.path.join(os.path.dirname(os.path.abspath(db.DB_PATH)), "heartbeat")


def _beat():
    """Record that the console answered; `--health` (the container healthcheck) reads it."""
    try:
        with open(_heartbeat_path(), "w") as fh:
            fh.write(str(int(time.time())))
    except OSError:
        pass


def health(max_age=None):
    """Exit status for the container healthcheck: 0 when the console answered recently."""
    max_age = max_age or max(120, POLL_SECONDS * 6, HEARTBEAT_SECONDS * 6)
    try:
        with open(_heartbeat_path()) as fh:
            age = time.time() - int(fh.read().strip() or 0)
    except (OSError, ValueError):
        print("unhealthy: the scanner has not reached the console yet")
        return 1
    if age > max_age:
        print(f"unhealthy: no answer from the console for {int(age)} s")
        return 1
    print(f"healthy: console answered {int(age)} s ago")
    return 0


def check():
    """One-shot connection test: reach the console, prove the token, report the tools this machine has."""
    base, node_id, token = _config()
    print(f"console : {base}")
    print(f"scanner : #{node_id}")
    try:
        res = _post(base, node_id, token, f"/api/easm/nodes/{node_id}/ping", _meta(), timeout=20)
    except urllib.error.HTTPError as exc:
        print(f"FAILED  : console answered HTTP {exc.code}" +
              (" - token rejected (rotated or scanner deleted)" if exc.code in (401, 403) else
               " - this console has no such scanner" if exc.code == 404 else ""))
        return 1
    except Exception as exc:  # noqa: BLE001 - report any connection problem plainly
        print(f"FAILED  : cannot reach the console: {exc}")
        return 1
    _beat()
    node = res.get("node") or {}
    tools = _meta().get("tools") or []
    missing = [t for t in ("nmap", "nuclei", "httpx") if t not in tools]
    print(f"OK      : connected as \"{node.get('name')}\"; {res.get('queued', 0)} scan(s) queued")
    print("tools   : " + (", ".join(tools) or "none found"))
    if missing:
        print("warning : missing " + ", ".join(missing) + " - scans that need them will skip those steps")
    return 0


def log(message):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + " " + str(message), flush=True)


def _config():
    base = os.environ.get("EASM_CENTRAL_URL", "").strip().rstrip("/")
    node_id = os.environ.get("EASM_NODE_ID", "").strip()
    token = os.environ.get("EASM_NODE_TOKEN", "").strip()
    if not base or not node_id or not token:
        raise SystemExit("Set EASM_CENTRAL_URL, EASM_NODE_ID and EASM_NODE_TOKEN")
    return base, int(node_id), token


def _post(base, node_id, token, path, body, timeout=90):
    req = urllib.request.Request(base + path, method="POST", data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + token,
                                          "User-Agent": f"easm-scanner/{VERSION}"})
    ctx = None
    if base.lower().startswith("https") and os.environ.get("EASM_NODE_INSECURE") == "1":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310 - user-configured console
            return json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        body = exc.read()[:500].decode("utf-8", "replace")
        raise RuntimeError(f"HTTP {exc.code}: {body}") from exc


def _meta():
    # every engine the console knows about (sources.TOOLS), so a remote-only console can show what its scanners have
    names = dict.fromkeys(b for t in sources.TOOLS for b in t["bins"])
    names.update(dict.fromkeys(("chromium", "chromium-browser", "google-chrome")))
    tools = [t for t in names if scanner.have(t)]
    return {"version": VERSION, "hostname": socket.gethostname(), "tools": tools}


def _clear_local():
    c = db.get_conn()
    for table in CLEAR_TABLES:
        try:
            c.execute(f"DELETE FROM {table}")
        except Exception:  # noqa: BLE001 - an older / partial schema must not block the scan
            pass
    c.commit()
    with scanner._JOBS_LOCK:
        scanner.JOBS.clear()


def _prepare(job):
    _clear_local()
    settings = dict(job.get("settings") or {})
    # the console owns alert delivery. Clearing the destinations here means a local diff can never page anyone twice.
    for key in ("webhook_url", "teams_webhook_url", "splunk_hec_url", "splunk_hec_token"):
        settings[key] = ""
    settings["console_db"] = ""
    db.set_settings(settings)
    t = job.get("target") or {}
    value = str(t.get("value") or "").strip()
    if not value:
        raise RuntimeError("The console sent a job without a target")
    cur = db.get_conn().execute(
        """INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, surface, profile, created_at)
           VALUES (?,?,?,1,1,0,?, 'external', 'standard', ?)""",
        (t.get("label") or value, t.get("kind") or "ip", value,
         int(t.get("max_ips") or 1024), db.iso()))
    db.get_conn().commit()
    return cur.lastrowid, settings


PHASE_SEQ = [("passive", 0.08), ("fast", 0.17), ("active", 0.40), ("nuclei", 0.12),
             ("web & tls", 0.12), ("identity", 0.06), ("diffing", 0.05)]


def _overall(phase, done, total):
    phase = (phase or "").lower()
    idx = 0
    for i, (key, _w) in enumerate(PHASE_SEQ):
        if key in phase:
            idx = i
    before = sum(w for _k, w in PHASE_SEQ[:idx])
    frac = min(max((done or 0) / total, 0), 1) if total else 0
    return min(max(before + PHASE_SEQ[idx][1] * frac, 0.01), 0.99)


def _live(sid):
    if not sid:
        return {"hosts": 0, "ports": [], "vulns": []}
    try:
        return {
            "hosts": db.one("SELECT COUNT(*) n FROM hosts WHERE last_scan_id=? AND up=1", (sid,))["n"],
            "ports": db.rows("""SELECT ip, port, proto, service, product, version, risk FROM ports
                                 WHERE last_scan_id=? AND state='open' ORDER BY risk DESC, last_seen DESC LIMIT 10""", (sid,)),
            "vulns": db.rows("""SELECT ip, port, vuln_id, name, severity, kev FROM vulns WHERE last_scan_id=?
                                 ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3
                                         WHEN 'low' THEN 2 ELSE 1 END DESC, id DESC LIMIT 10""", (sid,)),
        }
    except Exception:  # noqa: BLE001
        return {"hosts": 0, "ports": [], "vulns": []}


def _installed(tool):
    if tool == "testssl":
        return bool(sources.tool_exe("testssl"))
    return bool(scanner.have(tool))


def _ran_engines(settings, mode):
    """A conservative list of engines that this worker has and the settings/policy enabled. Per-host failures are
    reported separately and always win, so an engine listed here still cannot close findings on a host that failed."""
    s = settings
    ran = set()
    if mode == "passive":
        phases = {"passive"}
    elif mode == "fast":
        phases = {"passive", "fast"}
    elif mode in ("nessus", "openvas"):
        phases = set()
    else:
        phases = {"passive", "fast", "active"}
    if "passive" in phases and s.get("passive_enabled") == "1":
        ran.add("passive")
        ran |= {x.strip().lower() for x in str(s.get("passive_sources") or "").split(",") if x.strip()}
        for key in ("subfinder", "dnsx", "takeover"):
            if s.get(f"{key}_enabled") == "1" and _installed(key):
                ran.add(key)
    if "fast" in phases and s.get("fast_enabled") == "1":
        choice = str(s.get("tcp_discovery_engine") or "masscan").lower()
        chosen = {"naabu", "masscan"} if choice == "both" else {choice}
        found = {e for e in chosen if _installed(e)}
        ran |= found or ({"nmap"} if _installed("nmap") else set())
        if _installed("nmap"):
            ran.add("discovery")
    if "active" in phases and s.get("active_enabled") == "1" and _installed("nmap"):
        ran |= {"nmap", "discovery", "active", "telecom"}
        if s.get("nmap_vuln_scripts", "1") == "1":
            ran.add("nmap-vulners")
        if (s.get("nuclei_enabled", "1") == "1" and _installed("nuclei") and sources.nuclei_templates()):
            ran.add("nuclei")
        if s.get("enrich_enabled", "1") == "1":
            for tool in ("httpx", "tlsx", "sslscan", "testssl", "whatweb", "wafw00f", "cdncheck", "katana", "nikto"):
                if s.get(f"{tool}_enabled", "1") == "1" and _installed(tool):
                    ran.add(tool)
            if s.get("screenshot_enabled", "1") == "1":
                ran.add("screenshot")
    if mode in ("nessus", "openvas"):
        ran.add(mode)
    return sorted(ran)


def _collect(tid, sid):
    scan = db.one("SELECT status, message FROM scans WHERE id=?", (sid,)) or {}
    artifacts = db.rows("""SELECT ip, phase, tool, command, exit_code, duration_ms, bytes_out, truncated, timed_out,
                                  cancelled, output, created_at FROM scan_artifacts WHERE scan_id=? ORDER BY id LIMIT 3000""", (sid,))
    return {
        "scan": {"status": scan.get("status") or "ok", "message": scan.get("message") or ""},
        "hosts": db.rows("""SELECT ip, hostname, os_guess, os_source, asn, asn_holder, netname, country, org
                              FROM hosts WHERE last_scan_id=? AND up=1""", (sid,)),
        # 'claimed' rides along too: the console derives a port's state from its source, and dropping the passive
        # claims here made a remote scan store fewer ports than the same scan run locally.
        "ports": db.rows("""SELECT ip, port, proto, service, product, version, extrainfo, tls, http, source
                              FROM ports WHERE last_scan_id=? AND state IN ('open','unverified','claimed')""", (sid,)),
        "vulns": db.rows("""SELECT ip, port, vuln_id, name, severity, cvss, source, info, category, kev, epss, remediation
                              FROM vulns WHERE last_scan_id=? AND status IN ('open','in-progress')""", (sid,)),
        "web": db.rows("""SELECT ip, port, scheme, status, title, server, tech, headers, missing_headers, tls_grade,
                                 tls, cdn, waf, source FROM web WHERE last_scan_id=? AND status>0""", (sid,)),
        "subdomains": db.rows("SELECT host, ips, source FROM subdomains WHERE target_id=?", (tid,)),
        "dns_records": db.rows("SELECT host, type, value FROM dns_records WHERE target_id=?", (tid,)),
        "takeovers": db.rows("""SELECT host, cname, service, severity, status, confidence, evidence
                                  FROM takeovers WHERE target_id=?""", (tid,)),
        "engine_failures": db.rows("""SELECT ip, engine, error, status, attempts, created_at, updated_at
                                        FROM scan_engine_failures WHERE scan_id=?""", (sid,)),
        "artifacts": artifacts,
    }


def _local_job(job_id):
    return next((j for j in scanner.jobs_snapshot() if j.get("job_id") == int(job_id)), None)


def run_job(base, node_id, token, job):
    rid = int(job["id"])
    tid, settings = _prepare(job)
    mode = job.get("mode") or "full"
    asset_ips = job.get("asset_ips") or []
    log(f"job {rid}: target {job.get('target', {}).get('value')} mode={mode} deep={bool(job.get('deep'))}")
    # settings from the console already carry the policy's tool choices; passing the policy name here would make the
    # worker re-apply its own local default policy and overwrite them.
    jid = scanner.run_scan(tid, None, trigger="remote", mode=mode, asset_ips=asset_ips,
                           deep=bool(job.get("deep")), policy=None)
    if jid is None:
        raise RuntimeError(scanner.refusal_reason(tid))
    log(f"job {rid}: local scan #{jid} started")
    last_beat = 0
    sid = None
    local = None
    while True:
        local = _local_job(jid)
        if local:
            sid = local.get("scan_id") or sid
        if not local or not local.get("running"):
            break
        now = time.time()
        if now - last_beat >= HEARTBEAT_SECONDS:
            last_beat = now
            live = _live(sid)
            body = {"phase": local.get("phase") or "", "done": local.get("done") or 0, "total": local.get("total") or 0,
                    "overall": _overall(local.get("phase"), local.get("done") or 0, local.get("total") or 0),
                    "hosts": live["hosts"], "ports": local.get("found_ports") or 0,
                    "vulns": local.get("found_vulns") or 0, "live": {"ports": live["ports"], "vulns": live["vulns"]},
                    "message": local.get("phase") or ""}
            try:
                res = _post(base, node_id, token, f"/api/easm/nodes/{node_id}/jobs/{rid}/progress", body, timeout=30)
                _beat()
                if res.get("cancel_requested"):
                    log(f"job {rid}: console asked to cancel")
                    scanner.cancel_scan(jid)
            except Exception as exc:  # noqa: BLE001 - a heartbeat is best-effort
                log(f"job {rid}: heartbeat failed: {exc}")
        time.sleep(5)
    if sid is None:
        sid = (db.one("SELECT id FROM scans ORDER BY id DESC LIMIT 1") or {}).get("id")
    if not sid:
        raise RuntimeError("The local scan produced no scan row")
    cancelled = bool((local or {}).get("cancel_requested"))
    scan_row = db.one("SELECT status, message FROM scans WHERE id=?", (sid,)) or {}
    payload = _collect(tid, sid)
    ran = _ran_engines(settings, mode)
    phases = {"passive"} if mode == "passive" else ({"passive", "fast"} if mode == "fast" else {"passive", "fast", "active"})
    payload.update({
        "asset_ips": job.get("asset_ips") or [],
        "ran_engines": ran,
        "close_vulns": (mode in ("nessus", "openvas") or ("active" in phases and "nmap" in ran)),
        "close_ports": bool({"nmap", "masscan", "naabu"} & set(ran) and mode != "passive"),
        "udp_probed": bool(settings.get("udp_enabled") == "1" and "nmap" in ran and "active" in phases),
        "tools": _meta().get("tools") or [],
    })
    body = {"ok": True, "cancelled": cancelled, "message": scan_row.get("message") or "", "payload": payload}
    log(f"job {rid}: local scan {sid} {scan_row.get('status')} — uploading {len(payload['hosts'])} hosts, "
        f"{len(payload['ports'])} ports, {len(payload['vulns'])} findings")
    upload(base, node_id, token, rid, body)


UPLOAD_RETRIES = max(1, int(os.environ.get("EASM_NODE_UPLOAD_RETRIES") or 40))


def upload(base, node_id, token, rid, body, sleep=time.sleep):
    """Post a job's results with exponential backoff (15 s doubling to 5 min, EASM_NODE_UPLOAD_RETRIES attempts). The
    console ingests a job once, so a retried upload after a dropped response is safe. A 409 means the console already
    closed the job; 401 / 403 means this token no longer works (rotated or the scanner was deleted) — retrying cannot
    help. When the upload finally fails, the results are saved next to the worker database for a manual re-upload
    instead of being lost. -> "uploaded" | "closed" | "saved:<path>"."""
    delay = 15
    for attempt in range(1, UPLOAD_RETRIES + 1):
        try:
            res = _post(base, node_id, token, f"/api/easm/nodes/{node_id}/jobs/{rid}/result", body, timeout=300)
            log(f"job {rid}: uploaded ({res.get('status') or 'ok'})")
            return "uploaded"
        except RuntimeError as exc:
            msg = str(exc)
            if "HTTP 409" in msg:
                log(f"job {rid}: console closed the job; stopping")
                return "closed"
            if "HTTP 401" in msg or "HTTP 403" in msg:
                log(f"job {rid}: the console rejected this scanner's token ({msg[:80]}) — not retrying")
                break
            log(f"job {rid}: upload attempt {attempt}/{UPLOAD_RETRIES} failed: {msg[:160]}")
        except Exception as exc:  # noqa: BLE001
            log(f"job {rid}: upload attempt {attempt}/{UPLOAD_RETRIES} failed: {exc}")
        if attempt < UPLOAD_RETRIES:
            sleep(delay)
            delay = min(delay * 2, 300)
    path = os.path.join(os.path.dirname(db.DB_PATH) or ".", f"unsent-job-{rid}.json")
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(body, fh)
        log(f"job {rid}: results saved to {path} — re-upload with: "
            f"curl -X POST -H 'Authorization: Bearer $EASM_NODE_TOKEN' -H 'Content-Type: application/json' "
            f"--data @{path} $EASM_CENTRAL_URL/api/easm/nodes/{node_id}/jobs/{rid}/result")
        return "saved:" + path
    except OSError as exc:
        log(f"job {rid}: could not save the results ({exc}); they are lost")
        return "lost"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--health" in argv:
        return health()
    if "--check" in argv:
        return check()
    if os.getenv("EASM_DB_PATH"):
        os.makedirs(os.path.dirname(os.environ["EASM_DB_PATH"]) or ".", exist_ok=True)
    db.init_db()
    base, node_id, token = _config()
    log(f"scanner {node_id} -> {base} (db {db.DB_PATH})")
    while True:
        try:
            res = _post(base, node_id, token, f"/api/easm/nodes/{node_id}/next", _meta(), timeout=60)
            _beat()
            job = res.get("job")
            if not job:
                time.sleep(max(POLL_SECONDS, int(res.get("poll_after") or 0)))
                continue
            try:
                run_job(base, node_id, token, job)
            except Exception as exc:  # noqa: BLE001 - report one failed job, keep the worker alive
                log(f"job {job.get('id')}: failed: {exc}")
                traceback.print_exc()
                try:
                    _post(base, node_id, token, f"/api/easm/nodes/{node_id}/jobs/{int(job['id'])}/result",
                          {"ok": False, "error": str(exc)[:500]}, timeout=60)
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(POLL_SECONDS)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:  # noqa: BLE001
            log(f"poll failed: {exc}")
            time.sleep(max(5, POLL_SECONDS))


if __name__ == "__main__":
    sys.exit(main() or 0)
