"""Remote scanner nodes: tokens, job dispatch, progress and result ingest.

A scanner node is a machine you control that runs the same `easm/scanner.py` pipeline locally. The central console
keeps ownership of the inventory, the baseline diff, the Events feed and alert delivery — the worker only measures.

Only a SHA-256 hash of a node token is stored. The token is returned once, when the node is created; every worker
request authenticates with `Authorization: Bearer <token>`.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import threading
from datetime import datetime, timezone

from . import db, evidence, policy, scanner

NODE_ONLINE_SECONDS = 120
JOB_STALE_SECONDS = int(os.environ.get("EASM_NODE_STALE_SECONDS") or 900)
# a queued job no scanner claims within this long is closed (the scanner was switched off, renamed, never deployed)
QUEUE_TTL_SECONDS = int(os.environ.get("EASM_NODE_QUEUE_TTL") or 86400)
# finished remote jobs kept per scanner (their scans, findings and artifacts stay — only the dispatch record goes)
KEEP_FINISHED = int(os.environ.get("EASM_NODE_KEEP_FINISHED") or 500)
STALE_MESSAGE = "The scanner stopped reporting — the job was closed as failed"
OUTPUT_TAIL = 8000
MAX_ARTIFACTS = 3000
_INGEST_LOCK = threading.Lock()


def _now():
    return db.now()


def _iso(dt=None):
    return db.iso(dt)


def _age_seconds(ts):
    if not ts:
        return None
    try:
        return max(0, int((_now() - datetime.strptime(ts, db.ISO).replace(tzinfo=timezone.utc)).total_seconds()))
    except (TypeError, ValueError):
        return None


def hash_token(token):
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def create_node(name, actor=""):
    name = str(name or "").strip()[:120]
    if not name:
        raise ValueError("Give the scanner a name")
    token = secrets.token_urlsafe(32)
    hint = token[:6] + "…" + token[-4:]
    cur = db.get_conn().execute(
        "INSERT INTO scanner_nodes(name, token_hash, token_hint, created_at, created_by) VALUES (?,?,?,?,?)",
        (name, hash_token(token), hint, _iso(), str(actor or "")[:120]))
    db.get_conn().commit()
    return db.one("SELECT * FROM scanner_nodes WHERE id=?", (cur.lastrowid,)), token


def list_nodes():
    rows = db.rows("""SELECT n.*,
                             (SELECT COUNT(*) FROM remote_jobs j WHERE j.node_id=n.id AND j.status='queued') queued,
                             (SELECT COUNT(*) FROM remote_jobs j WHERE j.node_id=n.id AND j.status='running') running,
                             (SELECT COUNT(*) FROM remote_jobs j WHERE j.node_id=n.id AND j.status IN ('done','error','cancelled')) finished
                        FROM scanner_nodes n ORDER BY n.id""")
    for r in rows:
        age = _age_seconds(r.get("last_seen_at"))
        r["online"] = age is not None and age <= NODE_ONLINE_SECONDS
        r["seen_seconds"] = age
        r["tools"] = _json(r.get("tools"), [])
        r.pop("token_hash", None)
    return rows


def rotate_token(node_id):
    """A new token for an existing scanner; the old one stops working at once. The scanner keeps its id, name and
    history — only the worker's EASM_NODE_TOKEN has to be updated. Returns (node, token) or None."""
    node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(node_id),))
    if not node:
        return None
    token = secrets.token_urlsafe(32)
    db.get_conn().execute("UPDATE scanner_nodes SET token_hash=?, token_hint=?, token_rotated_at=? WHERE id=?",
                          (hash_token(token), token[:6] + "…" + token[-4:], _iso(), node["id"]))
    db.get_conn().commit()
    return db.one("SELECT * FROM scanner_nodes WHERE id=?", (node["id"],)), token


def delete_node(node_id):
    node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(node_id),))
    if not node:
        return False
    active = db.one("SELECT COUNT(*) n FROM remote_jobs WHERE node_id=? AND status IN ('queued','running','ingesting')", (node["id"],))["n"]
    if active:
        raise ValueError("This scanner still has a queued or running scan — cancel it before deleting the scanner")
    db.get_conn().execute("DELETE FROM scanner_nodes WHERE id=?", (node["id"],))
    db.get_conn().commit()
    return True


def authenticate_node(node_id, token):
    node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(node_id),))
    if not node or not token:
        return None
    if not hmac.compare_digest(node["token_hash"], hash_token(token)):
        return None
    return node


def touch(node, meta=None, ip=""):
    meta = meta or {}
    tools = meta.get("tools")
    tools = json.dumps([str(t)[:40] for t in tools][:60]) if isinstance(tools, list) else None
    db.get_conn().execute(
        """UPDATE scanner_nodes SET last_seen_at=?, last_ip=?, version=COALESCE(NULLIF(?,''), version), status='online',
           tools=COALESCE(?, tools), hostname=COALESCE(NULLIF(?,''), hostname) WHERE id=?""",
        (_iso(), str(ip or "")[:64], str(meta.get("version") or "")[:80], tools, str(meta.get("hostname") or "")[:120], node["id"]))
    db.get_conn().commit()


def pick_node():
    """The scanner a remote-only console sends a scan to: the `default_scanner_id` setting when that scanner exists,
    otherwise the online scanner with the shortest queue, otherwise any scanner (the job waits for it to come
    online). None when no scanner is registered."""
    pref = str(db.get_settings().get("default_scanner_id") or "").strip()
    if pref.isdigit():
        node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(pref),))
        if node:
            return node
    rows = list_nodes()
    if not rows:
        return None
    rows.sort(key=lambda r: (not r["online"], (r.get("queued") or 0) + (r.get("running") or 0), r["id"]))
    return db.one("SELECT * FROM scanner_nodes WHERE id=?", (rows[0]["id"],))


def dispatch(node_id, target, mode="full", deep=False, asset_ips=None, policy="ondemand", trigger="manual"):
    """Queue one scan for a node. Returns (remote_job_id, scan_id)."""
    node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(node_id),))
    if not node:
        raise ValueError("No such scanner")
    tid = int(target["id"])
    if db.one("SELECT 1 FROM remote_jobs WHERE target_id=? AND status IN ('queued','running','ingesting')", (tid,)):
        raise ValueError("That seed is already queued or running on a remote scanner")
    for j in scanner.jobs_snapshot():
        if j.get("running") and j.get("scope_target_id") in (None, tid):
            raise ValueError("That seed is already being scanned on this server")
    asset_ips = sorted({str(x).strip() for x in (asset_ips or []) if str(x).strip()})
    label = target.get("label") or target.get("value") or f"target {tid}"
    scope = label if not asset_ips else (", ".join(asset_ips[:3]) + (f" +{len(asset_ips) - 3} more" if len(asset_ips) > 3 else ""))
    c = db.get_conn()
    sid = c.execute(
        """INSERT INTO scans(target_id, scope, kind, profile, status, started_at, tool, trigger, asset_ips, message)
           VALUES (?,?,?, 'standard', 'running', ?, ?, ?, ?, ?)""",
        (tid, scope, mode, _iso(), f"remote:{node['name']}", str(trigger or "manual"), json.dumps(asset_ips),
         f"Queued on {node['name']}")).lastrowid
    rid = c.execute(
        """INSERT INTO remote_jobs(node_id, scan_id, target_id, mode, deep, policy, asset_ips, status, created_at, message)
           VALUES (?,?,?,?,?,?,?, 'queued', ?, ?)""",
        (node["id"], sid, tid, mode, 1 if deep else 0, policy or "ondemand", json.dumps(asset_ips), _iso(),
         f"Queued on {node['name']}")).lastrowid
    c.commit()
    return rid, sid


def _target_of(row):
    t = db.one("SELECT id, label, kind, value, max_ips, enabled FROM targets WHERE id=?", (row.get("target_id"),))
    return t or {}


def next_job(node, meta=None, ip=""):
    """Heartbeat plus claim: the oldest queued job for this node, or the job it already has in flight."""
    touch(node, meta, ip)
    sweep_stale()
    row = db.one("""SELECT * FROM remote_jobs WHERE node_id=? AND status IN ('queued','running')
                    ORDER BY CASE status WHEN 'running' THEN 0 ELSE 1 END, id LIMIT 1""", (node["id"],))
    if not row:
        return None
    if row["status"] == "queued":
        db.get_conn().execute("UPDATE remote_jobs SET status='running', started_at=?, heartbeat_at=?, message=? WHERE id=? AND status='queued'",
                              (_iso(), _iso(), f"Claimed by {node['name']}", row["id"]))
        db.get_conn().commit()
        row = db.one("SELECT * FROM remote_jobs WHERE id=?", (row["id"],))
    target = _target_of(row)
    if not target:
        _fail_job(row, "The seed for this job no longer exists")
        return None
    if not target.get("enabled"):
        _fail_job(row, "The seed was disabled before the scanner picked this scan up")
        return None
    try:
        asset_ips = json.loads(row.get("asset_ips") or "[]")
    except (TypeError, ValueError):
        asset_ips = []
    return {
        "id": row["id"],
        "scan_id": row["scan_id"],
        "mode": row.get("mode") or "full",
        "deep": bool(row.get("deep")),
        "policy": row.get("policy") or "ondemand",
        "asset_ips": asset_ips,
        "cancel_requested": bool(row.get("cancel_requested")),
        "target": target,
        "settings": policy.effective_settings(db.get_settings(), policy.get(row.get("policy") or "ondemand")),
    }


def progress(node, job_id, data):
    row = db.one("SELECT * FROM remote_jobs WHERE id=? AND node_id=?", (int(job_id), node["id"]))
    if not row or row["status"] not in ("running", "ingesting"):
        return None
    allowed = ("phase", "done", "total", "overall", "hosts", "ports", "vulns", "live")
    payload = {k: data.get(k) for k in allowed if data.get(k) is not None}
    db.get_conn().execute("UPDATE remote_jobs SET progress=?, heartbeat_at=?, message=? WHERE id=?",
                          (json.dumps(payload), _iso(), str(data.get("message") or row.get("message") or "")[:500], row["id"]))
    db.get_conn().execute("UPDATE scanner_nodes SET last_seen_at=?, status='online' WHERE id=?", (_iso(), node["id"]))
    db.get_conn().commit()
    return bool(row.get("cancel_requested"))


def cancel(job_id):
    """Cancel a queued job immediately; ask a running worker to stop at its next checkpoint."""
    row = db.one("SELECT * FROM remote_jobs WHERE id=?", (int(job_id),))
    if not row or row["status"] not in ("queued", "running"):
        return None
    if row["status"] == "queued":
        db.get_conn().execute("UPDATE remote_jobs SET status='cancelled', finished_at=?, message=? WHERE id=?",
                              (_iso(), "Cancelled before a scanner picked it up", row["id"]))
        if row.get("scan_id"):
            db.get_conn().execute("UPDATE scans SET status='cancelled', finished_at=?, message=? WHERE id=?",
                                  (_iso(), "Cancelled before a scanner picked it up", row["scan_id"]))
        db.get_conn().commit()
        return "queued"
    db.get_conn().execute("UPDATE remote_jobs SET cancel_requested=1, message=? WHERE id=?",
                          ("Cancellation requested", row["id"]))
    db.get_conn().commit()
    return "running"


def _fail_job(row, message, cancelled=False):
    status = "cancelled" if cancelled else "error"
    db.get_conn().execute("UPDATE remote_jobs SET status=?, finished_at=?, message=? WHERE id=?",
                          (status, _iso(), str(message or "")[:500], row["id"]))
    if row.get("scan_id"):
        db.get_conn().execute("UPDATE scans SET status=?, finished_at=?, message=? WHERE id=?",
                              (status, _iso(), str(message or "")[:500], row["scan_id"]))
    db.get_conn().commit()


def sweep_stale():
    """A worker that stops heartbeating mid-scan must not leave a job 'running' forever, a job no scanner ever claims
    must not sit 'queued' forever, and the finished-job history is kept bounded."""
    for row in db.rows("SELECT * FROM remote_jobs WHERE status IN ('running','ingesting')"):
        age = _age_seconds(row.get("heartbeat_at") or row.get("started_at"))
        limit = JOB_STALE_SECONDS * (4 if row.get("status") == "ingesting" else 1)
        if age is not None and age > limit:
            _fail_job(row, STALE_MESSAGE, cancelled=bool(row.get("cancel_requested")))
    for row in db.rows("SELECT * FROM remote_jobs WHERE status='queued'"):
        age = _age_seconds(row.get("created_at"))
        if age is not None and age > QUEUE_TTL_SECONDS:
            _fail_job(row, f"No scanner picked this scan up within {QUEUE_TTL_SECONDS // 3600} h — check that the scanner is running")
    prune_finished()


def prune_finished(keep=None):
    """Drop the oldest finished dispatch records beyond `keep` per scanner. -> rows deleted."""
    keep = KEEP_FINISHED if keep is None else keep
    n = 0
    for node in db.rows("SELECT id FROM scanner_nodes"):
        n += db.get_conn().execute(
            """DELETE FROM remote_jobs WHERE node_id=? AND status IN ('done','error','cancelled') AND id NOT IN
               (SELECT id FROM remote_jobs WHERE node_id=? AND status IN ('done','error','cancelled') ORDER BY id DESC LIMIT ?)""",
            (node["id"], node["id"], keep)).rowcount
    if n:
        db.get_conn().commit()
    return n


def _json(value, fallback):
    if value in (None, ""):
        return fallback
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return fallback


def _port(p):
    return {"port": int(p["port"]), "proto": p.get("proto") or "tcp", "service": p.get("service") or "",
            "product": p.get("product") or "", "version": p.get("version") or "",
            "extrainfo": p.get("extrainfo") or "", "source": p.get("source") or "remote",
            "tls": _json(p.get("tls"), None), "http": _json(p.get("http"), None)}


def _vuln(v):
    return {"port": int(v.get("port") or 0), "vuln_id": v.get("vuln_id") or "", "name": v.get("name") or "",
            "severity": v.get("severity") or "unknown", "cvss": v.get("cvss") or 0,
            "source": v.get("source") or "remote", "info": _json(v.get("info"), {}),
            "category": v.get("category") or "", "kev": v.get("kev") or 0, "epss": v.get("epss") or 0,
            "remediation": v.get("remediation") or ""}


def _web(w):
    return {"port": int(w["port"]), "scheme": w.get("scheme") or "http", "status": w.get("status"),
            "title": w.get("title") or "", "server": w.get("server") or "",
            "tech": _json(w.get("tech"), []), "headers": _json(w.get("headers"), {}),
            "missing_headers": _json(w.get("missing_headers"), []), "tls_grade": w.get("tls_grade") or "",
            "tls": _json(w.get("tls"), None), "cdn": w.get("cdn") or "", "waf": w.get("waf") or "",
            "source": w.get("source") or "remote"}


def ingest(job, payload, cancelled=False):
    """Apply a worker's measured inventory to the central store, then diff/alert exactly like a local scan."""
    sid, tid = int(job["scan_id"]), int(job["target_id"])
    settings = db.get_settings()
    first_baseline = not db.one("SELECT 1 FROM ports p JOIN hosts h ON h.ip=p.ip WHERE h.target_id=? LIMIT 1", (tid,))
    scan_status = str((payload.get("scan") or {}).get("status") or "ok").lower()
    partial = bool(cancelled or scan_status == "error")
    ran = {str(x) for x in (payload.get("ran_engines") or [])}
    close_vulns = bool(payload.get("close_vulns")) and not partial
    close_ports = bool(payload.get("close_ports")) and not partial
    udp_probed = bool(payload.get("udp_probed"))

    failed_by_ip = {}
    for f in payload.get("engine_failures") or []:
        failed_by_ip.setdefault(str(f.get("ip") or ""), set()).add(str(f.get("engine") or "").lower())

    recs = {}
    host_rows = payload.get("hosts") or []

    def rec(ip):
        if ip not in recs:
            recs[ip] = {"ports": [], "vulns": [], "web": [], "hostname": "", "os_guess": "", "os_source": ""}
        return recs[ip]

    for h in host_rows:
        ip = str(h.get("ip") or "")
        if not ip:
            continue
        r = rec(ip)
        r["hostname"] = h.get("hostname") or ""
        r["os_guess"] = h.get("os_guess") or ""
        r["os_source"] = h.get("os_source") or ""
    for p in payload.get("ports") or []:
        ip = str(p.get("ip") or "")
        if ip:
            rec(ip)["ports"].append(_port(p))
    for v in payload.get("vulns") or []:
        ip = str(v.get("ip") or "")
        if ip:
            rec(ip)["vulns"].append(_vuln(v))
    for w in payload.get("web") or []:
        ip = str(w.get("ip") or "")
        if ip:
            rec(ip)["web"].append(_web(w))

    errors = []
    applied = 0
    for ip in sorted(recs):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            errors.append(f"ignored {ip[:60]}")
            continue
        failed = failed_by_ip.get(ip, set())
        try:
            with _INGEST_LOCK:
                scanner._apply_host(
                    sid, ip, recs[ip], settings, first_baseline, partial=partial, target_id=tid,
                    close_vulns=close_vulns, udp_probed=udp_probed,
                    ran_engines=ran, close_ports=close_ports and not failed,
                    failed_engines=failed, nuclei_skipped=set(payload.get("nuclei_skipped") or ()))
            applied += 1
        except Exception as exc:  # noqa: BLE001 - one bad host must not lose the rest of the run
            errors.append(f"{ip}: {exc}")
    offline = 0
    if (not partial and not first_baseline and not payload.get("asset_ips") and close_ports
            and (job.get("mode") or "full") in ("full", "fast")):
        # The worker starts from an empty local DB, so it cannot diff "host no longer answers" itself. Compare the
        # central seed's known-up hosts against the hosts this run measured; a host missing from N consecutive
        # authoritative runs goes offline and closes its surface, exactly like a local scan's tail.
        need = scanner._miss_threshold(settings)
        failed_global = {str(f.get("engine") or "").lower() for f in (payload.get("engine_failures") or [])}
        if not ({"nmap", "discovery", "naabu", "masscan"} & failed_global):
            for h in db.rows("SELECT ip, COALESCE(miss_count,0) mc FROM hosts WHERE up=1 AND target_id=?", (tid,)):
                ip = h["ip"]
                if ip in recs:
                    continue
                failed = failed_by_ip.get(ip, set())
                if {"nmap", "discovery", "naabu", "masscan"} & failed:
                    continue
                mc = h["mc"] + 1
                if mc < need:
                    db.get_conn().execute("UPDATE hosts SET miss_count=? WHERE ip=?", (mc, ip))
                    continue
                db.get_conn().execute("UPDATE hosts SET up=0, miss_count=? WHERE ip=?", (mc, ip))
                cid = scanner._change(sid, ip, None, "host_down", "low",
                                      f"Host {ip} was reachable before but did not answer in {mc} consecutive scans")
                if settings.get("alert_new_host") == "1":
                    scanner._raise_alert("host_down", "low", ip, None, f"Host offline: {ip}",
                                         "Reachable before, unreachable now", cid)
                live = [(x["port"], x["proto"]) for x in db.rows(
                    "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))]
                for _ in range(need):
                    scanner._miss_ports(sid, ip, live, settings, False)
                    live = [(x["port"], x["proto"]) for x in db.rows(
                        "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))]
                    if not live:
                        break
                db.get_conn().execute("UPDATE vulns SET status='fixed', miss_count=? WHERE ip=? AND status IN ('open','in-progress')",
                                      (need, ip))
                db.get_conn().execute("UPDATE hosts SET open_ports=0 WHERE ip=?", (ip,))
                offline += 1
            db.get_conn().commit()

    # ASN / ownership learned by the worker
    for h in host_rows:
        if not h.get("ip"):
            continue
        if any(h.get(k) for k in ("asn", "asn_holder", "netname", "country", "org")):
            db.get_conn().execute("""UPDATE hosts SET asn=COALESCE(NULLIF(?,''),asn), asn_holder=COALESCE(NULLIF(?,''),asn_holder),
                                     netname=COALESCE(NULLIF(?,''),netname), country=COALESCE(NULLIF(?,''),country),
                                     org=COALESCE(NULLIF(?,''),org), identity_at=COALESCE(NULLIF(identity_at,''),?) WHERE ip=?""",
                                  (h.get("asn") or "", h.get("asn_holder") or "", h.get("netname") or "",
                                   h.get("country") or "", h.get("org") or "", _iso(), h["ip"]))

    if payload.get("subdomains"):
        scanner._store_subdomains(tid, [{**s, "ips": [x for x in str(s.get("ips") or "").split(",") if x]}
                                         for s in payload["subdomains"]], sid)
    if payload.get("dns_records"):
        scanner._store_dns(tid, payload["dns_records"])
    if payload.get("takeovers"):
        scanner._store_takeovers(tid, sid, payload["takeovers"])

    c = db.get_conn()
    for f in (payload.get("engine_failures") or [])[:5000]:
        c.execute("""INSERT OR REPLACE INTO scan_engine_failures(scan_id, target_id, ip, engine, error, status, attempts, created_at, updated_at)
                     VALUES (?,?,?,?,?,?,?,?,?)""",
                  (sid, tid, str(f.get("ip") or ""), str(f.get("engine") or ""), str(f.get("error") or "")[:1000],
                   str(f.get("status") or "failed"), int(f.get("attempts") or 0), f.get("created_at") or _iso(),
                   f.get("updated_at") or _iso()))
    for a in (payload.get("artifacts") or [])[:MAX_ARTIFACTS]:
        c.execute("""INSERT INTO scan_artifacts(scan_id, job_id, target_id, ip, phase, tool, command, exit_code,
                     duration_ms, bytes_out, truncated, timed_out, cancelled, output, created_at)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (sid, 0, tid, a.get("ip") or "", a.get("phase") or "", a.get("tool") or "", a.get("command") or "",
                   a.get("exit_code"), a.get("duration_ms") or 0, a.get("bytes_out") or 0,
                   1 if a.get("truncated") else 0, 1 if a.get("timed_out") else 0, 1 if a.get("cancelled") else 0,
                   str(a.get("output") or "")[-OUTPUT_TAIL:], a.get("created_at") or _iso()))
    c.commit()

    total_up = db.one("SELECT COUNT(*) n FROM hosts WHERE last_scan_id=? AND up=1", (sid,))["n"]
    total_ports = db.one("SELECT COUNT(*) n FROM ports WHERE last_scan_id=? AND state='open'", (sid,))["n"]
    total_vulns = db.one(f"SELECT COUNT(*) n FROM vulns WHERE last_scan_id=? AND {evidence.counted_sql('source')}", (sid,))["n"]
    total_changes = db.one("SELECT COUNT(*) n FROM changes WHERE scan_id=?", (sid,))["n"]
    state = "cancelled" if cancelled else ("error" if scan_status == "error" else "ok")
    summary = "Baseline captured" if first_baseline else f"{total_changes} change(s)"
    extra = str((payload.get("scan") or {}).get("message") or "").strip()
    if state == "cancelled":
        base = "Cancelled · " + summary
    elif state == "error":
        base = extra or "The scanner reported an error"
    else:
        # The worker builds its note from the same diff wording, so its leading summary is ours: say it once.
        if extra.startswith(summary + " ·"):
            extra = extra[len(summary):].lstrip(" ·")
        base = summary + (" · scanner: " + extra[:220] if extra else "")
    if offline:
        base += f" · {offline} host(s) offline"
    if errors:
        base += " · DEGRADED: " + "; ".join(errors[:2])
    c.execute("""UPDATE scans SET status=?, finished_at=?, ips_total=?, ips_up=?, ports_found=?, vulns_found=?, changes=?, message=?
                 WHERE id=?""",
              (state, _iso(), len(recs), total_up, total_ports, total_vulns, total_changes, base[:2000], sid))
    c.execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (_iso(), sid, tid))
    c.commit()
    return {"status": state, "hosts": total_up, "ports": total_ports, "vulns": total_vulns,
            "changes": total_changes, "ingested": applied, "errors": errors[:10]}


def finish(node, job_id, body):
    row = db.one("SELECT * FROM remote_jobs WHERE id=? AND node_id=?", (int(job_id), node["id"]))
    if not row:
        return None
    if row["status"] == "error" and str(row.get("message") or "").startswith(STALE_MESSAGE) and body.get("ok"):
        # The console gave up on the heartbeat, but the scan kept running and finished: its measurement is still good.
        # Re-open the job once and ingest it, saying so, instead of dropping a whole scan's results.
        db.get_conn().execute("UPDATE remote_jobs SET status='running', message=? WHERE id=? AND status='error'",
                              ("Late result accepted after a heartbeat gap", row["id"]))
        db.get_conn().commit()
        row = db.one("SELECT * FROM remote_jobs WHERE id=?", (row["id"],))
    if row["status"] in ("done", "cancelled", "error"):
        return {"ok": True, "duplicate": True, "status": row["status"]}
    if row["status"] not in ("running", "ingesting"):
        return None
    if not body.get("ok"):
        _fail_job(row, body.get("error") or "The scanner could not run this scan", cancelled=bool(row.get("cancel_requested")))
        return {"ok": True, "status": "cancelled" if row.get("cancel_requested") else "error"}
    payload = body.get("payload")
    if not isinstance(payload, dict) or not any(k in payload for k in ("hosts", "ports", "vulns", "web", "subdomains")):
        _fail_job(row, "The scanner returned no measured results")
        return {"ok": False, "status": "error", "message": "The scanner returned no measured results"}
    # one ingest only, even when the worker retries the upload after a dropped response
    cur = db.get_conn().execute("UPDATE remote_jobs SET status='ingesting', heartbeat_at=? WHERE id=? AND status='running'",
                                (_iso(), row["id"]))
    if cur.rowcount == 0:
        now = db.one("SELECT status FROM remote_jobs WHERE id=?", (row["id"],))
        return {"ok": True, "duplicate": True, "status": now["status"]} if now and now["status"] in ("done", "cancelled", "error") else None
    db.get_conn().commit()
    if not db.one("SELECT 1 FROM targets WHERE id=?", (row["target_id"],)):
        # the seed was deleted while this scan ran: its results have nowhere to go and must not recreate its hosts
        _fail_job(row, "The seed was deleted while this scan ran; its results were discarded", cancelled=True)
        return {"ok": True, "status": "cancelled", "discarded": True}
    cancelled = bool(body.get("cancelled") or row.get("cancel_requested"))
    try:
        stats = ingest(row, body.get("payload") or {}, cancelled=cancelled)
    except Exception as exc:  # noqa: BLE001 - always close the job, then report the failure
        _fail_job(row, f"Could not ingest the scanner's results: {exc}")
        return {"ok": False, "status": "error", "message": str(exc)}
    final = "cancelled" if cancelled else ("error" if stats["status"] == "error" else "done")
    db.get_conn().execute("UPDATE remote_jobs SET status=?, finished_at=?, heartbeat_at=?, message=?, result=? WHERE id=?",
                          (final, _iso(), _iso(), str(body.get("message") or "")[:500],
                           json.dumps({k: v for k, v in stats.items() if k != "errors"}), row["id"]))
    db.get_conn().execute("UPDATE scanner_nodes SET last_seen_at=?, status='online' WHERE id=?", (_iso(), node["id"]))
    db.get_conn().commit()
    return {"ok": True, "status": stats["status"], **{k: v for k, v in stats.items() if k != "errors"}}


def remote_views():
    """Active remote jobs shaped like scanner.jobs_snapshot() entries (negative job ids)."""
    sweep_stale()
    rows = db.rows("""SELECT j.*, t.label scope, t.value scope_value, n.name node_name
                        FROM remote_jobs j LEFT JOIN targets t ON t.id=j.target_id
                        LEFT JOIN scanner_nodes n ON n.id=j.node_id
                       WHERE j.status IN ('queued','running') ORDER BY j.id""")
    out = []
    for r in rows:
        p = _json(r.get("progress"), {})
        started = r.get("started_at") or r.get("created_at")
        age = _age_seconds(started)
        running = r["status"] == "running"
        overall = p.get("overall")
        if overall is None:
            overall = 0.05 if running else 0.02
        try:
            overall = min(max(float(overall), 0.01), 0.99)
        except (TypeError, ValueError):
            overall = 0.05
        live = p.get("live") if isinstance(p.get("live"), dict) else {}
        out.append({
            "job_id": -int(r["id"]), "remote_job_id": int(r["id"]), "remote": True,
            "scan_id": r.get("scan_id"), "target": r.get("scope") or r.get("scope_value") or f"target {r.get('target_id')}",
            "node": r.get("node_name") or "scanner", "mode": r.get("mode") or "full",
            "phase": p.get("phase") or ("waiting for scanner" if not running else "remote scan"),
            "started_at": started, "running": True, "overall": overall, "eta": None, "elapsed": age,
            "found_ports": p.get("ports") or 0, "found_vulns": p.get("vulns") or 0,
            "live": {"hosts": p.get("hosts") or 0, "ports": live.get("ports") or [], "vulns": live.get("vulns") or []},
            "cancel_requested": bool(r.get("cancel_requested")),
        })
    return out
