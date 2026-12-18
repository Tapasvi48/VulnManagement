"""EASM scanner engine — external attack-surface discovery for the address space you add.

Scope & safety
  * Packets go only to the address space in the target list — the scanner never widens a seed on its own.
  * Discovery / vulnerability-assessment only: open ports, service + version, TLS certificate, HTTP banner, and
    known-CVE / template lookups. No exploitation, no password attempts, no denial-of-service, no internal pivoting.
  * Intrusive nmap script categories (exploit, dos, brute) are never enabled.

Tools (used automatically when present on PATH; a missing engine is logged as skipped, never substituted):
  nmap     port scan + -sV service/version + safe default scripts (-sC) + ssl-cert; parsed from -oX.
  nuclei   non-intrusive templates against discovered services, web and bare ip:port (severity-tagged JSON).
  masscan / naabu / mapcidr  fast stateless port discovery, with CIDR sharding for very large seeds.
  httpx / tlsx / sslscan / testssl.sh / nikto / whatweb / wafw00f / cdncheck / katana  web, TLS and tech detail.

Each scan diffs against the stored baseline and writes changes + alerts (new open port, new/again-seen vulnerability,
certificate nearing expiry). Runs in a background thread with live progress.
"""
import ipaddress as _ipa
import hashlib
import json
import logging
from urllib.parse import urlparse
import math
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from concurrent.futures import as_completed
from .jobctx import JobPool as ThreadPoolExecutor   # pool tasks inherit the scan job (artifact attribution)

from . import db, enrich, evidence, intel, jobctx, notify, osmap, sources, takeover
from .cache import cached_call

# ---- port risk weighting: which exposed services matter most on the public internet ----
RISKY = {
    3389: ("rdp", 90, "Remote Desktop exposed to the internet"),
    445: ("smb", 95, "SMB / file sharing exposed"),
    139: ("netbios", 80, "NetBIOS exposed"),
    23: ("telnet", 85, "Telnet (clear-text admin) exposed"),
    21: ("ftp", 60, "FTP exposed"),
    3306: ("mysql", 80, "MySQL database exposed"),
    5432: ("postgresql", 80, "PostgreSQL database exposed"),
    1433: ("ms-sql", 80, "MS SQL database exposed"),
    27017: ("mongodb", 85, "MongoDB exposed"),
    6379: ("redis", 85, "Redis exposed (often unauthenticated)"),
    9200: ("elasticsearch", 80, "Elasticsearch exposed"),
    5900: ("vnc", 85, "VNC remote control exposed"),
    2375: ("docker", 95, "Docker API exposed"),
    25: ("smtp", 40, "SMTP exposed"),
    161: ("snmp", 60, "SNMP exposed"),
    8080: ("http-alt", 35, "Alternate HTTP service"),
    8443: ("https-alt", 35, "Alternate HTTPS service"),
    22: ("ssh", 30, "SSH exposed"),
    80: ("http", 20, "Web service"),
    443: ("https", 15, "Web service (TLS)"),
    53: ("domain", 30, "DNS exposed"),
}
COMMON_PORTS = sorted(RISKY) + [110, 143, 993, 995, 587, 465, 3000, 5000, 8000, 8888, 9000, 1521, 11211, 4444, 5601, 15672]

# ---- telecom signalling / core intelligence --------------------------------------------------------------------
# Ports that carry mobile-core, signalling, voice or OAM traffic. On a telecom's INTERNET-facing surface these must
# never be reachable (they belong on private signalling / OAM networks, GRX/IPX or behind SEG/firewalls); if a scan
# finds them exposed it is a critical telecom finding. Each: port -> (proto, short, plane, element, note).
TELCO = {
    2123: ("udp", "GTP-C", "Mobile core (signalling)", "SGSN/GGSN/SGW/PGW", "GPRS Tunnelling Protocol control exposed — mobile-core signalling must never face the internet"),
    2152: ("udp", "GTP-U", "Mobile core (user plane)", "SGW/PGW", "GTP user-plane exposed — subscriber data tunnels reachable"),
    3386: ("udp", "GTP'", "Mobile core (charging)", "CG/CDF", "GTP' charging interface exposed"),
    8805: ("udp", "PFCP", "5G/CUPS (signalling)", "SMF/UPF", "Packet Forwarding Control Protocol exposed (4G CUPS / 5G)"),
    3868: ("tcp", "Diameter", "LTE/IMS signalling", "HSS/PCRF/MME", "Diameter exposed — subscriber auth / policy signalling reachable"),
    5868: ("tcp", "Diameter/TLS", "LTE/IMS signalling", "HSS/PCRF", "Diameter over TLS exposed"),
    5060: ("udp", "SIP", "Voice / VoLTE / IMS", "P-CSCF/SBC", "SIP exposed — VoLTE/IMS or VoIP signalling (toll-fraud / enumeration risk)"),
    5061: ("tcp", "SIP/TLS", "Voice / VoLTE / IMS", "SBC", "SIP over TLS exposed"),
    2905: ("tcp", "M3UA (SS7)", "SS7 / SIGTRAN", "STP/SG", "SS7 SIGTRAN (M3UA) exposed — core signalling, severe interception/fraud risk"),
    14001: ("tcp", "SUA (SS7)", "SS7 / SIGTRAN", "SG", "SS7 SIGTRAN (SUA) exposed"),
    3565: ("tcp", "M2PA (SS7)", "SS7 / SIGTRAN", "SG", "SS7 SIGTRAN (M2PA) exposed"),
    2944: ("tcp", "H.248", "Voice (media gw ctrl)", "MGC/MGW", "Megaco/H.248 media-gateway control exposed"),
    2427: ("udp", "MGCP", "Voice (media gw ctrl)", "MGC", "MGCP exposed"),
    2775: ("tcp", "SMPP", "Messaging (SMS)", "SMSC/SMS-GW", "SMPP exposed — SMS centre reachable (spam / fraud risk)"),
    1812: ("udp", "RADIUS-auth", "AAA", "AAA/PCRF", "RADIUS authentication exposed"),
    1813: ("udp", "RADIUS-acct", "AAA", "AAA", "RADIUS accounting exposed"),
    7547: ("tcp", "TR-069/CWMP", "OAM (CPE mgmt)", "ACS", "TR-069 ACS exposed — CPE auto-config (mass-compromise risk)"),
    830: ("tcp", "NETCONF", "OAM (network mgmt)", "NMS/NE", "NETCONF exposed — direct network-element configuration"),
    179: ("tcp", "BGP", "Routing", "PE/Border router", "BGP exposed — routing peering reachable from the internet"),
    636: ("tcp", "LDAPS", "Subscriber data", "HLR/HSS/Directory", "Subscriber directory (LDAPS) exposed"),
    389: ("tcp", "LDAP", "Subscriber data", "HLR/HSS/Directory", "Subscriber directory (LDAP, clear-text) exposed"),
    1521: ("tcp", "Oracle", "Subscriber data / billing", "HLR/Billing DB", "Oracle DB exposed — often HLR / billing / mediation"),
    162: ("udp", "SNMP-trap", "OAM (network mgmt)", "NMS", "SNMP trap sink exposed"),
}
TELCO_PLANE_SEV = {"SS7 / SIGTRAN": "critical", "Mobile core (signalling)": "critical", "Mobile core (user plane)": "critical",
                   "5G/CUPS (signalling)": "critical", "LTE/IMS signalling": "critical", "Subscriber data": "critical",
                   "Subscriber data / billing": "critical", "Routing": "high", "OAM (network mgmt)": "high",
                   "OAM (CPE mgmt)": "high", "Voice / VoLTE / IMS": "high", "Voice (media gw ctrl)": "high",
                   "Messaging (SMS)": "high", "AAA": "high", "Mobile core (charging)": "high"}
_TELCO_BY_SVC = {"sip": 5060, "diameter": 3868, "gtp": 2123, "radius": 1812, "smpp": 2775, "sigtran": 2905, "megaco": 2944, "mgcp": 2427, "bgp": 179, "netconf": 830}

# Major TCP ports always version-verified on a live host (so 21/22/25/… are never missed by a sparse discovery
# sweep), plus every TCP telecom port from the TELCO map above.
TCP_MAJOR_PORTS = sorted(set([21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 514, 587, 5060, 5061,
                              636, 993, 995, 1433, 1521, 1723, 2049, 3306, 3389, 5432, 5900, 5985, 6379, 8080,
                              8443, 9200, 11211, 27017,
                              # admin / web consoles on non-standard ports
                              3000, 5000, 8000, 8008, 8081, 8888, 9000, 9090, 9443, 10000, 4443,
                              # container / orchestration control planes (an exposed one is a takeover)
                              2375, 2376, 2379, 6443, 10250,
                              # middleware, queues and data stores that ship without auth by default
                              7001, 8009, 9092, 5672, 15672, 5601, 5984, 9042, 9300, 2181, 7474, 8086,
                              # remote access, proxies, file sharing, network gear
                              902, 873, 1080, 3128, 4786, 5986, 1883, 8883, 548,
                              # industrial control systems
                              102, 502, 20000, 44818]
                             + [p for p, v in TELCO.items() if v[0] == "tcp"]))
# Major UDP ports for the UDP pass: common infrastructure UDP + every UDP telecom port (GTP, SIP, PFCP, RADIUS,
# SNMP, …). These are the ports that actually answer UDP and that matter on a telecom surface.
UDP_MAJOR_PORTS = sorted(set([53, 67, 68, 69, 88, 111, 123, 137, 138, 139, 161, 162, 500, 514, 520, 623, 1194, 1434, 1701,
                              1900, 2049, 3389, 3478, 4500, 5353, 5683, 11211, 47808]
                             + [p for p, v in TELCO.items() if v[0] == "udp"]))



def port_list(text, cap=4096):
    """Ports in a comma / space list with optional ranges ("22, 80-90"), deduplicated and sorted; junk is ignored."""
    out = set()
    for a, b in re.findall(r"(\d+)(?:\s*-\s*(\d+))?", str(text or "")):
        lo, hi = int(a), int(b) if b else int(a)
        if 1 <= lo <= hi <= 65535 and hi - lo <= 2048:
            out.update(range(lo, hi + 1))
    return sorted(out)[:cap]


def tcp_major_ports(s=None):
    """The TCP ports nmap always verifies: Settings → tcp_major_ports, or the built-in list when that is empty."""
    return port_list((s or db.get_settings()).get("tcp_major_ports")) or list(TCP_MAJOR_PORTS)


def udp_major_ports(s=None):
    """The UDP ports the UDP pass probes: Settings → udp_major_ports, or the built-in list when that is empty."""
    return port_list((s or db.get_settings()).get("udp_major_ports")) or list(UDP_MAJOR_PORTS)

def telco_classify(port, proto="tcp", service=""):
    """Return telecom classification for a port/service, or None. Matches by port first, then by service name."""
    hit = TELCO.get(port)
    if not hit:
        p = _TELCO_BY_SVC.get((service or "").lower())
        hit = TELCO.get(p) if p else None
        port = p or port
    if not hit:
        return None
    _proto, short, plane, element, note = hit
    return {"port": port, "short": short, "plane": plane, "element": element, "note": note,
            "severity": TELCO_PLANE_SEV.get(plane, "high")}
PROFILES = {
    "fast": {"ports": "--top-ports 100", "scripts": "", "desc": "top 100 ports, no scripts"},
    "standard": {"ports": "--top-ports 1000", "scripts": "-sC", "desc": "top 1000 ports + safe default scripts + service versions"},
    "thorough": {"ports": "-p-", "scripts": "-sC --script ssl-cert,http-title,http-headers", "desc": "all 65535 ports + service/version + TLS/HTTP detail"},
}
SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 1}

# ---- concurrent scan jobs: each running scan has its own status dict in JOBS, keyed by job_id ----
JOBS = {}            # job_id -> status dict (running scans + the most recent finished ones)
_JOBS_LOCK = threading.Lock()
_JOB_SEQ = 0
# a legacy single-status mirror kept so older references (overview "scanning") keep working
STATUS = {"running": False, "scan_id": None, "target": None, "phase": "", "done": 0, "total": 0, "found_ports": 0,
          "found_vulns": 0, "message": "", "started_at": None}


def jobs_snapshot():
    """A stable list of the job dicts. Readers (the status API, overview) must iterate this, never JOBS itself:
    a scan starting on another thread inserts/evicts keys, and iterating the live dict then raises
    'dictionary changed size during iteration' (an intermittent 500 on /scan/status)."""
    with _JOBS_LOCK:
        return list(JOBS.values())


def any_running():
    return any(j.get("running") for j in jobs_snapshot())


def _conflict(running, target_id):
    """Why a new scan of `target_id` (None = every enabled seed) may not start next to the `running` jobs, or None.
    A seed is never scanned by two jobs at once — that includes an all-seeds job, which covers every seed: two
    overlapping sweeps double the packet rate on the target and race each other's closure diff."""
    for j in running:
        # scope_target_id is fixed at registration; target_id is overwritten by the worker with the seed it is on
        jt = j.get("scope_target_id")
        if target_id is None or jt is None or jt == target_id:
            return "This target is already being scanned."
    return None


def remote_only():
    """True on a console without scan tools (EASM_SCAN_MODE=remote, the slim production image): every scan is sent
    to a remote scanner instead of running here."""
    return os.environ.get("EASM_SCAN_MODE", "").strip().lower() == "remote"


_REMOTE_REFUSED = {}   # target_id -> why the last remote-only dispatch of it was refused


def _bound_node(target_id):
    """The scanner this seed is pinned to (targets.scanner_id), when that scanner still exists."""
    return db.one("SELECT n.* FROM targets t JOIN scanner_nodes n ON n.id=t.scanner_id WHERE t.id=?", (target_id,))


def _run_remote(target_id, trigger, mode, asset_ips, deep, policy):
    """run_scan on a remote-only console: queue the seed (or every enabled seed) on a scanner. Returns the negative
    remote job id the status view understands, or None (the reason is kept for refusal_reason)."""
    from . import remote   # lazy: remote imports this module
    tids = [target_id] if target_id else [r["id"] for r in db.rows("SELECT id FROM targets WHERE enabled=1 ORDER BY id")]
    first = None
    for tid in tids:
        node = _bound_node(tid) or remote.pick_node()
        if not node:
            _REMOTE_REFUSED[target_id] = "No remote scanner is registered — add one on the Scanners page; this console does not scan by itself."
            return None
        t = db.one("SELECT * FROM targets WHERE id=?", (tid,))
        try:
            rid, _sid = remote.dispatch(node["id"], t, mode=mode, deep=deep, asset_ips=asset_ips,
                                        policy=policy or "ondemand", trigger=trigger)
        except ValueError as exc:
            _REMOTE_REFUSED[target_id] = str(exc)
            continue
        first = first or -rid
    return first


def refusal_reason(target_id=None):
    """Human-readable reason run_scan() would refuse right now (for the API message)."""
    if remote_only():
        return _REMOTE_REFUSED.pop(target_id, None) or "Scan could not be queued on a remote scanner."
    cap = int(db.get_settings().get("max_concurrent_scans") or 3)
    running = [j for j in jobs_snapshot() if j.get("running")]
    if len(running) >= cap:
        return f"Scan queue is full — {cap} scans already running."
    return _conflict(running, target_id) or "Scan could not be started."


def _new_job(scope_label, mode, target_id=None):
    """Register a job. Caller must hold _JOBS_LOCK (so the capacity/conflict check and the insert are atomic)."""
    global _JOB_SEQ
    _JOB_SEQ += 1
    jid = _JOB_SEQ
    JOBS[jid] = _PhaseJob({"job_id": jid, "running": True, "scan_id": None, "target": scope_label, "phase": "starting",
                           "done": 0, "total": 0, "found_ports": 0, "found_vulns": 0, "message": "", "started_at": db.iso(),
                           "mode": mode, "target_id": target_id, "scope_target_id": target_id,
                           "cancel_event": threading.Event(),
                           "cancel_requested": False})
    # drop old finished jobs so the registry does not grow without bound
    done = [k for k, v in JOBS.items() if not v.get("running")]
    for k in sorted(done)[:-12]:
        JOBS.pop(k, None)
    return JOBS[jid]


class ScanCancelled(Exception):
    pass


def cancel_scan(job_id):
    with _JOBS_LOCK:
        job = JOBS.get(int(job_id))
        if not job or not job.get("running"):
            return False
        job["cancel_requested"] = True
        job["cancel_event"].set()
        return True


def _checkpoint(job):
    if job.get("cancel_event") and job["cancel_event"].is_set():
        raise ScanCancelled("Cancelled by user at a safe checkpoint")


def _sandbox_cmd(cmd):
    """Optionally run a scan tool inside an ephemeral Docker container for isolation.

    Set EASM_SANDBOX_IMAGE to a scanner image (e.g. the one built from easm/Dockerfile) and each active-scan
    tool invocation is wrapped as `docker run --rm ...`. Leave it unset (the default, and the case when the app
    already runs inside the bundled container) to execute the tool directly."""
    img = os.environ.get("EASM_SANDBOX_IMAGE")
    if not img or not shutil.which("docker"):
        return cmd
    # Tools read/write host paths (nuclei's URL list, nmap -oX, masscan -oJ, screenshots). A container without those
    # directories sees missing files and writes results nowhere. Mount each directory a command argument points into,
    # read-write, at the identical path so the tool sees the same argv.
    mounts = set()
    for arg in [str(x) for x in cmd[1:] if isinstance(x, str)]:
        if not arg.startswith("/"):
            continue
        base = arg if os.path.isdir(arg) else os.path.dirname(arg)
        if base and base != "/" and os.path.isdir(base):
            mounts.add(base)
    flags = ["--rm", "--network=host", "--cap-add=NET_RAW", "--cap-add=NET_ADMIN"]
    for base in sorted(mounts):
        flags += ["-v", f"{base}:{base}"]
    if os.environ.get("EASM_SANDBOX_USER"):
        flags += ["--user", os.environ["EASM_SANDBOX_USER"]]
    return ["docker", "run", *flags, img, *cmd]


_ENRICH_ENGINES = {"httpx", "tlsx", "sslscan", "testssl", "nikto", "whatweb", "wafw00f", "cdncheck", "screenshot"}
_HEAVY_TOOLS = {"nmap", "masscan", "naabu", "nuclei"}
_TOOL_SEM = {"sem": None}
_TOOL_SEM_LOCK = threading.Lock()


def _tool_semaphore():
    """Process-wide cap on concurrently running packet-heavy tools. Each scan already bounds its own pools, but three
    concurrent scans × 2 seed workers × 8 nmap verifiers could launch ~50 raw-socket scanners at once — that saturates
    the uplink, distorts timing-based results (missed ports) and is unkind to the targets. Sized once from
    `max_tool_procs`."""
    with _TOOL_SEM_LOCK:
        if _TOOL_SEM["sem"] is None:
            try:
                n = int(db.get_settings().get("max_tool_procs") or 12)
            except (TypeError, ValueError):
                n = 12
            _TOOL_SEM["sem"] = threading.BoundedSemaphore(max(1, min(64, n)))
        return _TOOL_SEM["sem"]


def _job_for_event(cancel_event):
    """The live job that owns this cancel_event, so a subprocess can be attributed to a scan. Called on every
    command (a few per host), never per packet; JOBS holds at most a handful of entries."""
    if cancel_event is None:
        return None
    with _JOBS_LOCK:
        for job in JOBS.values():
            if job.get("cancel_event") is cancel_event:
                return job
    return None


def _artifact_tool(cmd):
    """The actual executable, also when the command is wrapped in `docker run ... <image> <tool>`."""
    parts = [str(x) for x in cmd]
    if parts and os.path.basename(parts[0]) == "docker":
        for i, part in enumerate(parts[1:], 1):
            if part in ("--rm", "--network=host", "--cap-add=NET_RAW", "--cap-add=NET_ADMIN") or part.startswith("--"):
                continue
            # first non-flag after docker is the image; the next token is the tool
            return os.path.basename(parts[i + 1]) if i + 1 < len(parts) else "docker"
    return os.path.basename(parts[0]) if parts else ""


def _artifact_ip(cmd):
    """Best-effort destination of a command: the last argument that is an IP or CIDR."""
    for tok in reversed([str(x) for x in cmd]):
        if tok.startswith("-"):
            continue
        base = tok.split("/")[0].strip("[]")
        try:
            _ipa.ip_address(base)
            return tok
        except ValueError:
            continue
    return ""


def _artifact_ip_text(stdin):
    """The single destination named on stdin (host, host:port or URL), when there is exactly one."""
    hosts = set()
    for line in str(stdin or "").splitlines()[:500]:
        h = re.sub(r"^[a-z]+://", "", line.strip()).split("/")[0].rsplit(":", 1)[0].strip("[]")
        if h:
            hosts.add(h)
    return hosts.pop() if len(hosts) == 1 else ""


_PROGRESS_RE = re.compile(r"^\s*(rate:\s|\[INF\] Stats|\d+(\.\d+)?% done)")


def _squash_progress(text):
    """masscan / naabu redraw a progress line many times a second; stored, thousands of "rate: ..." lines buried the
    result. Keep every other line and only the last progress line, with a count of what was folded."""
    lines = str(text).replace("\r", "\n").split("\n")
    prog = [ln for ln in lines if _PROGRESS_RE.match(ln)]
    if len(prog) <= 3:
        return str(text)
    kept = [ln for ln in lines if ln.strip() and not _PROGRESS_RE.match(ln)]
    return "\n".join(kept + [f"{prog[-1].strip()}   ({len(prog) - 1} earlier progress lines folded)"])


def _clip_tail(text, cap):
    raw = str(text).encode("utf-8", "replace")
    if len(raw) <= cap:
        return str(text), 0
    head = b"[... " + str(len(raw) - cap).encode() + b" bytes truncated ...]\n"
    return (head + raw[-max(0, cap - len(head)):]).decode("utf-8", "ignore"), 1


def _artifact_text(out, err, cap):
    """Labelled stdout and stderr, each trimmed to its own share of the cap. The tail of each is kept (nmap prints its
    result table last, nuclei its findings on the way out, a failed tool its error last), but stderr is chatter for
    most tools, so it gets at most a quarter of the cap and can never push the result off stdout."""
    out, err = _squash_progress(out or ""), _squash_progress(err or "")
    nbytes = len(out.encode("utf-8", "replace")) + len(err.encode("utf-8", "replace"))
    err_cap = min(len(err.encode("utf-8", "replace")), cap // 4) if out else cap
    out_txt, t1 = _clip_tail(out, max(0, cap - err_cap)) if out else ("", 0)
    err_txt, t2 = _clip_tail(err, err_cap) if err else ("", 0)
    parts = []
    if out_txt:
        parts.append("stdout:\n" + out_txt)
    if err_txt:
        parts.append("stderr:\n" + err_txt)
    return "\n".join(parts), nbytes, 1 if (t1 or t2) else 0


def _record_artifact(cmd, started, exit_code=None, out="", err="", timed_out=False, cancelled=False, error=None, stdin=None):
    """Store one command's argv, status, duration and a bounded output tail. Writes the live job's list first (the
    status API shows it immediately) and then the durable row when the scan has an id. Never raises: artifact
    capture must not be able to fail a scan."""
    cancel = jobctx.current_cancel()   # the command's own cancel event names its job exactly; else the thread's job
    job = (_job_for_event(cancel) if cancel is not None else None) or jobctx.current()
    try:
        settings = db.get_settings()
        if settings.get("artifacts_enabled", "1") != "1":
            return   # Settings → Scan artifacts off: no command is recorded, neither in the live view nor the database
        cap = max(0, int(settings.get("artifact_max_kb") or 64) * 1024)
        text, nbytes, truncated = _artifact_text(out, err, cap)
        if stdin:   # targets handed over on stdin (httpx, dnsx, katana …) are part of "what was run"
            lines = str(stdin).splitlines()
            shown = "\n".join(lines[:200]) + (f"\n[... {len(lines) - 200} more lines]" if len(lines) > 200 else "")
            text = f"stdin ({len(lines)} line{'s' if len(lines) != 1 else ''}):\n{shown}\n" + text
        if error and not text:
            text, nbytes = str(error)[:cap], len(str(error))
        row = {"tool": _artifact_tool(cmd), "command": " ".join(str(x) for x in cmd)[:4000],
               "exit_code": exit_code, "duration_ms": int((time.time() - started) * 1000),
               "bytes_out": nbytes, "truncated": truncated, "timed_out": int(bool(timed_out)),
               "cancelled": int(bool(cancelled)), "output": text, "created_at": db.iso(),
               "phase": (job or {}).get("phase") or "", "ip": _artifact_ip(cmd) or _artifact_ip_text(stdin)}
        if job is not None:
            live = job.setdefault("artifacts", [])
            live.append({**row, "at": row["created_at"]})
            if len(live) > 200:
                del live[:len(live) - 200]
            job["artifact_count"] = int(job.get("artifact_count") or 0) + 1
        # live capture above is always on; durable rows obey the per-scan row/byte ceilings so a /8 cannot grow a
        # multi-gigabyte database from command output alone.
        if cap == 0:
            return
        sid = (job or {}).get("scan_id")
        rows_now = int((job or {}).get("_artifact_rows") or 0)
        bytes_now = int((job or {}).get("_artifact_bytes") or 0)
        max_rows = int(settings.get("artifact_max_rows") or 2000)
        max_bytes = int(settings.get("artifact_max_mb") or 16) * 1024 * 1024
        if rows_now >= max_rows or bytes_now >= max_bytes:
            if job is not None and not job.get("_artifact_capped"):
                job["_artifact_capped"] = True
                job["message"] = (job.get("message") or "") + " · command artifacts capped for this scan"
            return
        conn = db.get_conn()
        cur = conn.execute("""INSERT INTO scan_artifacts(scan_id,job_id,target_id,ip,phase,tool,command,exit_code,
                              duration_ms,bytes_out,truncated,timed_out,cancelled,output,created_at)
                              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (sid, job.get("job_id") if job else None,
                            job.get("scope_target_id") if job else None, row["ip"], row["phase"], row["tool"],
                            row["command"], exit_code, row["duration_ms"], nbytes, truncated,
                            int(bool(timed_out)), int(bool(cancelled)), text, row["created_at"]))
        if job is not None:
            job["_artifact_rows"] = rows_now + 1
            job["_artifact_bytes"] = bytes_now + len(text.encode("utf-8", "replace"))
            if sid is None:
                job["_artifact_pending_ids"] = job.get("_artifact_pending_ids") or []
                job["_artifact_pending_ids"].append(cur.lastrowid)
        # keep the table bounded even when nobody opens the UI
        if int((job or {}).get("artifact_count") or 0) % 200 == 1:
            days = max(1, int(settings.get("artifact_retention_days") or 30))
            conn.execute("DELETE FROM scan_artifacts WHERE created_at < ?", (db.iso(db.now() - timedelta(days=days)),))
    except Exception:  # noqa: BLE001
        return




def _run_cancellable(cmd, timeout, cancel_event=None, **kw):
    """subprocess.run(capture_output, text) that is actually killable: if cancel_event fires mid-run the whole
    process group is terminated and ScanCancelled is raised, so Cancel stops a long nmap/masscan without waiting
    for it to finish. Falls back to a plain run when no cancel_event is supplied. Heavy scan tools first take a slot
    from the process-wide tool semaphore (waiting for one stays cancellable). Every invocation is also captured as
    a scan artifact."""
    started = time.time()
    prev = jobctx.current_cancel()
    jobctx.set_cancel(cancel_event)
    try:
        if os.path.basename(str(cmd[0])) not in _HEAVY_TOOLS:
            try:
                proc = _run_cancellable_inner(cmd, timeout, cancel_event, **kw)
            except subprocess.TimeoutExpired as e:
                _record_artifact(cmd, started, getattr(e, "returncode", None), getattr(e, "output", "") or "", timed_out=True)
                raise
            except ScanCancelled:
                _record_artifact(cmd, started, None, cancelled=True)
                raise
            except (OSError, ValueError) as e:
                _record_artifact(cmd, started, None, error=e)
                raise
            _record_artifact(cmd, started, proc.returncode, proc.stdout or "", proc.stderr or "")
            return proc
        sem = _tool_semaphore()
        while not sem.acquire(timeout=0.5):
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled("Cancelled by user while waiting for a scanner slot")
        try:
            try:
                proc = _run_cancellable_inner(cmd, timeout, cancel_event, **kw)
            except subprocess.TimeoutExpired as e:
                _record_artifact(cmd, started, getattr(e, "returncode", None), getattr(e, "output", "") or "", timed_out=True)
                raise
            except ScanCancelled:
                _record_artifact(cmd, started, None, cancelled=True)
                raise
            except (OSError, ValueError) as e:
                _record_artifact(cmd, started, None, error=e)
                raise
            _record_artifact(cmd, started, proc.returncode, proc.stdout or "", proc.stderr or "")
            return proc
        finally:
            sem.release()
    finally:
        jobctx.set_cancel(prev)


def _run_cancellable_inner(cmd, timeout, cancel_event=None, **kw):
    cmd = _sandbox_cmd(cmd)
    if cancel_event is None:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True, **kw)

    def _kill(sig):
        try:
            os.killpg(os.getpgid(proc.pid), sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.send_signal(sig)
            except (ProcessLookupError, OSError):
                pass
    deadline = time.time() + timeout
    while True:
        try:
            out, err = proc.communicate(timeout=0.5)
            return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
        except subprocess.TimeoutExpired:
            if cancel_event.is_set():
                _kill(signal.SIGTERM)
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    _kill(signal.SIGKILL)
                raise ScanCancelled("Cancelled by user during a scan step")
            if time.time() > deadline:
                _kill(signal.SIGKILL)
                out = ""
                try:   # collect what the tool printed before it was killed, so callers can keep partial results
                    out, _err = proc.communicate(timeout=5)
                except (subprocess.TimeoutExpired, ValueError, OSError):
                    pass
                raise subprocess.TimeoutExpired(cmd, timeout, output=out)


_WHICH = {}   # tool → (found?, when looked up). A scan asks `have("nmap")` / `have("nuclei")` per host and per phase.


def have(tool):
    """Is `tool` on PATH? Cached for 10 minutes: the tool set only changes when the image is rebuilt."""
    hit = _WHICH.get(tool)
    if hit is None or time.time() - hit[1] > 600:
        hit = _WHICH[tool] = (shutil.which(tool) is not None, time.time())
    return hit[0]


def port_risk(port, service=""):
    tc = telco_classify(port, service=service)
    if tc:  # exposed telecom signalling/core/OAM is the worst case on an internet surface
        return 100 if tc["severity"] == "critical" else 90
    if port in RISKY:
        return RISKY[port][1]
    s = (service or "").lower()
    if any(x in s for x in ("sql", "mongo", "redis", "elastic", "rdp", "vnc", "telnet")):
        return 75
    if "http" in s:
        return 25
    return 15


# ------------------------------------------------------------------ nmap (real scan)
# Per-host ceilings (seconds) by profile: bounds the worst slow/laggard host so one stubborn address
# cannot dominate the whole range's wall-clock. The stored host_timeout setting still overrides these.
_HOST_TIMEOUT = {"fast": 45, "standard": 120, "thorough": 300}


def _nmap_cmd(ip_or_net, profile):
    prof = PROFILES.get(profile, PROFILES["standard"])
    s = db.get_settings()
    # Speed levers that keep coverage but cut wall-clock:
    #   --max-retries 1      → nmap's default 10 retransmit rounds are the #1 slow-scan cost.
    #   --version-light      → 1/3 the version probe set for fast/standard (thorough keeps full fidelity).
    #   --min-parallelism 10 → keep the packet queue busy across a whole CIDR.
    #   --max-rtt-timeout 3s → cap retransmit-time accounting so dead space is dropped sooner.
    host_to = int(s.get("host_timeout") or _HOST_TIMEOUT.get(profile, 120))
    cmd = ["nmap", "-sV", "-Pn", "-T4", "--open", "-oX", "-", "--host-timeout", f"{host_to}s",
           "--min-rate", str(int(s.get("rate_limit") or 1000)),
           "--max-retries", "1", "--min-parallelism", "10", "--max-rtt-timeout", "3s"]
    if profile != "thorough":
        cmd += ["--version-light"]
    cmd += prof["ports"].split()
    if prof["scripts"]:
        cmd += prof["scripts"].split()
    if profile != "thorough":
        cmd += ["--script", "ssl-cert"]
    cmd.append(ip_or_net)
    return cmd


VULNERS_MAX_PER_PORT = 60


def _nse_findings(scr, port, svc):
    """Findings from the vulnerability NSE scripts of one port (see _nmap_detail_cmd). vulners lists the CVEs known for
    the exact product + version nmap identified — a version match, not an exploit attempt, so each finding says so."""
    sid, out = scr.get("id"), []
    product = " ".join(x for x in ((svc.get("product") or "") if svc is not None else "", (svc.get("version") or "") if svc is not None else "") if x)
    if sid == "vulners":
        for cpe_t in scr.findall("table"):
            cpe = cpe_t.get("key") or ""
            for t in cpe_t.findall("table"):
                e = {x.get("key"): (x.text or "") for x in t.findall("elem")}
                vid = (e.get("id") or "").upper()
                if (e.get("type") or "").lower() != "cve" or not re.fullmatch(r"CVE-\d{4}-\d{4,7}", vid):
                    continue
                try:
                    cvss = float(e.get("cvss") or 0)
                except ValueError:
                    cvss = 0.0
                sev = "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
                exploit = (e.get("is_exploit") or "").lower() == "true"
                out.append({"port": port, "vuln_id": vid, "name": f"{vid} in {product or cpe}", "severity": sev, "cvss": cvss,
                            "source": "nmap-vulners", "category": "Known CVE for the detected version",
                            "kev": 0, "epss": 0, "remediation": f"Upgrade {product or 'the service'} to a release that fixes {vid}.",
                            "info": {"cpe": cpe, "product": product, "exploit_public": exploit,
                                     "confidence": "version match — nmap identified the version; the CVE was not exploited"}})
        # publicly exploitable first, then by score: a version can carry hundreds of CVEs and the cap must keep the ones
        # an attacker would actually use
        out.sort(key=lambda v: (not v["info"]["exploit_public"], -v["cvss"], v["vuln_id"]))
        return out[:VULNERS_MAX_PER_PORT]
    text = scr.get("output") or ""
    if sid == "ssl-heartbleed" and "VULNERABLE" in text:
        out.append({"port": port, "vuln_id": "CVE-2014-0160", "name": "OpenSSL Heartbleed (CVE-2014-0160)", "severity": "high",
                    "cvss": 7.5, "source": "nmap-nse", "category": "TLS vulnerability (confirmed by probe)", "kev": 1, "epss": 0,
                    "remediation": "Upgrade OpenSSL to 1.0.1g or later and re-issue the certificate and keys.",
                    "info": {"script": sid, "output": text[:600]}})
    if sid == "smb-protocols" and re.search(r"SMBv1|NT LM 0\.12", text):
        out.append({"port": port, "vuln_id": "smbv1-enabled", "name": "SMBv1 offered to the internet", "severity": "high",
                    "cvss": 8.1, "source": "nmap-nse", "category": "Legacy protocol", "kev": 0, "epss": 0,
                    "remediation": "Disable SMBv1 and do not expose SMB (445/139) to the internet.",
                    "info": {"script": sid, "output": text[:600]}})
    return out


def _parse_nmap(xml_text):
    out = {}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for host in root.findall("host"):
        st = host.find("status")
        if st is None or st.get("state") != "up":
            continue
        addr = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        hn = host.find("hostnames/hostname")
        # nmap lists several candidate matches; the first is not the best when --osscan-guess is on, so take the
        # highest-reported accuracy and keep it out of os_guess itself (the UI says what kind of proof this is).
        matches = [(int(m.get("accuracy") or 0), m) for m in host.findall("os/osmatch")]
        os_el = max(matches)[1] if matches else None
        rec = out.setdefault(addr, {"hostname": hn.get("name") if hn is not None else "", "os_guess": os_el.get("name") if os_el is not None else "", "ports": [], "vulns": []})
        if host.get("timedout") == "true":
            # --host-timeout fired: whatever is listed is a partial result, and a port NOT listed was simply never
            # probed. The caller must not read this host's silence as "closed".
            rec["timedout"] = True
        for p in host.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            if svc is not None and svc.get("tunnel") == "ssl" and not (svc.get("name") or "").startswith(("ssl", "https")):
                # nmap reports HTTPS as name="http" tunnel="ssl"; dropping the tunnel made every TLS web service read as
                # plain http, so httpx / nikto / nuclei were pointed at http://ip:443
                svc.set("name", "ssl/" + (svc.get("name") or "unknown"))
            portno = int(p.get("portid"))
            tls = None
            for scr in p.findall("script"):
                if scr.get("id") == "ssl-cert":
                    out_tls = {e.get("key"): e.text for e in scr.findall("elem")}
                    tls = {"subject": out_tls.get("commonName", ""), "issuer": out_tls.get("issuer", ""), "raw": scr.get("output", "")[:400]}
                else:
                    rec["vulns"] += _nse_findings(scr, int(p.get("portid")), svc)
            rec["ports"].append({"port": portno, "proto": p.get("protocol"), "service": svc.get("name") if svc is not None else "",
                                 "product": svc.get("product", "") if svc is not None else "", "version": svc.get("version", "") if svc is not None else "",
                                 "extrainfo": svc.get("extrainfo", "") if svc is not None else "",
                                 "tls": tls, "http": None})
    return out


def _run_nmap(value, profile, phase, cancel_event=None, errors=None):
    """Scan a whole target value in one nmap invocation (discovery + fingerprint together); returns {ip: record}.
    A failed / truncated run appends to `errors` so its empty result is not read as "everything closed"."""
    try:
        phase("running nmap")
        proc = _run_cancellable(_nmap_cmd(value, profile), 900, cancel_event)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        phase(f"nmap error: {e}")
        if errors is not None:
            errors.append(str(e)[:80])
        return {}
    if not _nmap_xml_complete(proc.stdout) and errors is not None:
        errors.append(f"nmap rc={proc.returncode}")
    out = _parse_nmap(proc.stdout or "")
    for ip, rec in out.items():
        if rec.get("timedout") and errors is not None:
            errors.append(ip)
    return out


# nuclei template tags that are never run: denial of service, fuzzing, intrusive checks, and anything that tries
# credentials (default-login / brute) — the platform promise is that a scan never attempts a log-in.
NUCLEI_EXCLUDE_TAGS = "dos,fuzz,intrusive,default-login,brute,bruteforce"


def _url_host(u):
    """Host part of a URL or a bare host:port, lower-cased, brackets stripped ('' when unparsable)."""
    u = str(u or "").strip()
    if "://" not in u:
        u = "tcp://" + u
    try:
        return (urlparse(u).hostname or "").lower()
    except ValueError:
        return ""


def _same_host_urls(ip, urls, names=()):
    """Only URLs whose host is this IP (or one of `names`, host names verified to resolve to it). Crawlers and
    redirects surface off-site links; nothing outside the scanned host may be handed to an active engine."""
    allowed = {str(ip).lower()} | {str(n).lower() for n in names if n}
    return [u for u in urls if _url_host(u) in allowed]


def _parse_nuclei_jsonl(text):
    out = []
    for line in (text or "").splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if not isinstance(j, dict):
            continue
        info = j.get("info", {}) or {}
        cls = info.get("classification") or {}
        vid = _norm_vuln_id(j.get("template-id", "nuclei"))
        # a CVE template reports under its CVE id so it de-duplicates with the same CVE from Nessus / OpenVAS
        cves = [c for c in (cls.get("cve-id") or []) if isinstance(c, str)] if isinstance(cls.get("cve-id"), list) else []
        if not vid.startswith("CVE-") and len(cves) == 1:
            vid = _norm_vuln_id(cves[0])
        out.append({"port": _port_of(j.get("matched-at", "")), "vuln_id": vid, "name": info.get("name", ""),
                    "severity": (info.get("severity") or "info").lower(), "cvss": cls.get("cvss-score") or 0,
                    "source": "nuclei", "info": {"matched": j.get("matched-at", ""), "template": j.get("template-id", "")}})
    return out


def nuclei_cmd(urlfile, outfile, kind="web"):
    """The nuclei invocation. Root cause of the scan path storing no nuclei findings: nuclei's host-error budget
    (-max-host-error, default 30). Under real scan load (the concurrent UDP nmap pass, a crawl just before), a few
    i/o timeouts made nuclei mark ip:80 / ip:22 "unresponsive permanently", skip them and still exit 0 — measured
    on scanme: 0 findings in 63 s inside the scan vs 5-12 standalone. Disabling the budget (-nmhe) is no answer:
    a filtered port then soaks up every template's timeout (>600 s on scanme). Measured: -mhe 150, -c 25,
    -timeout 5, -retries 1 → 195 s, 7 findings. No -silent, so any remaining skip notice reaches stderr where it
    is detected and the run reported as partial (findings go to the -o JSONL file and stream on stdout)."""
    cmd = ["nuclei", "-jsonl", "-nc", "-severity", "low,medium,high,critical",
           "-duc", "-ni", "-exclude-tags", NUCLEI_EXCLUDE_TAGS, "-mhe", "150",
           "-rate-limit", "150", "-c", "25", "-bs", "25", "-retries", "1",
           "-timeout", "5", "-list", urlfile, "-o", outfile]
    if kind == "network":   # non-web services: only the protocols that can match them (SSH, FTP, SMTP, TLS …)
        cmd += ["-pt", "tcp,ssl,javascript"]
    return cmd


NUCLEI_TIMEOUT = 480   # wall-clock cap per host (s); a timed-out run keeps the findings it already printed


_STATIC_EXT_RE = re.compile(r"\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|zip)$", re.I)
NUCLEI_CRAWL_CAP = 25


def nuclei_crawl_targets(urls, cap=NUCLEI_CRAWL_CAP):
    """Crawled URLs worth a nuclei pass: no static assets (judged on the path, query ignored), one per path, capped."""
    out, seen = [], set()
    for u in urls:
        try:
            pu = urlparse(str(u))
        except ValueError:
            continue
        path = pu.path or "/"
        if path in ("", "/") or _STATIC_EXT_RE.search(path):
            continue   # the bare base URL is already a target; assets only multiply the load
        key = (pu.netloc.lower(), path)
        if key in seen:
            continue
        seen.add(key)
        out.append(str(u))
        if len(out) >= cap:
            break
    return out


_NUCLEI_SKIP_RE = re.compile(r"Skipped\s+(\S+)\s+from target list as found unresponsive")


def nuclei_skipped_targets(stderr):
    """Targets nuclei dropped as unresponsive (from its stderr log), de-duplicated in order."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", str(stderr or ""))
    return list(dict.fromkeys(_NUCLEI_SKIP_RE.findall(text)))


def skipped_port_set(targets):
    """The port numbers inside nuclei's skipped targets. A target is either a bare ip:port (IPv6 included) or a URL,
    so the port is whatever follows the LAST colon of the host part — never a colon inside an address."""
    out = set()
    for t in targets:
        t = str(t).strip()
        if not t:
            continue
        netloc = urlparse(t if "//" in t else "http://" + t).netloc
        port = netloc.rsplit(":", 1)[-1] if ":" in netloc else ""
        if port.isdigit() and 0 < int(port) <= 65535:
            out.add(int(port))
    return out


def _run_nuclei(ip, ports, phase, cancel_event=None, extra_urls=None, status=None):
    """Non-intrusive nuclei templates, in two passes per host. Returns vuln dicts.

      web pass      the host's web services (same rule as the web / TLS stage, so HTTPS is https://) + crawled pages
      network pass  every other TCP service as ip:port, limited to the protocols that can apply to it
                    (-pt tcp,ssl,javascript: SSH / FTP / SMTP / TLS checks). Handing an SSH port the ~8,000 HTTP
                    templates sent thousands of requests that could never match and got the port marked
                    "unresponsive" — after which the checks that DO apply to it were skipped too.

    `status` (a dict) receives how the run ended: "ok", "partial" (nuclei skipped targets), "skipped" (not installed /
    no templates / nothing to test), "timeout" or "error" — the worse of the two passes."""
    st = status if status is not None else {}
    st["status"] = "skipped"
    if not have("nuclei"):
        return []
    if not sources.nuclei_templates():
        # nuclei without its template content runs nothing and exits rc=1; say so in the live phase log instead of
        # letting "0 vulnerabilities" read as a clean host.
        phase("nuclei skipped · no templates on this scanner (run: nuclei -update-templates)")
        return []
    mine = [p for p in ports if not (p.get("source") and _port_state(p.get("source")) == "claimed")]   # claims: not ours to probe
    web = enrich.web_targets(mine)
    web_ports = {n for n, _ in web}
    urls = [f"{sch}://{ip}:{n}" for n, sch in web]
    if extra_urls and urls:
        # scope guard: crawled URLs that point at another host are dropped, never scanned. Each crawled URL is a
        # whole extra nuclei target (every template again), so static assets are dropped and the rest capped.
        urls += nuclei_crawl_targets(_same_host_urls(ip, [u for u in extra_urls if str(u).lower().startswith("http")]))
    urls = list(dict.fromkeys(urls))[:1500]
    net = [f"{ip}:{p['port']}" for p in mine if p.get("proto", "tcp") == "tcp" and p.get("port") and p["port"] not in web_ports]
    net = list(dict.fromkeys(net))
    if not urls and not net:
        return []
    phase(f"nuclei {ip}")
    rank = {"skipped": 0, "ok": 1, "partial": 2, "error": 3, "timeout": 4}
    out, skipped = [], []
    for targets, kind in ((urls, "web"), (net, "network")):
        if not targets:
            continue
        sub = {}
        out += _nuclei_pass(targets, kind, cancel_event, sub)
        skipped += sub.get("skipped") or []
        if rank.get(sub.get("status"), 0) > rank.get(st["status"], 0):
            st["status"] = sub["status"]
    if skipped:
        st["skipped"] = skipped
    return out


def _nuclei_pass(targets, kind, cancel_event, st):
    """One nuclei run over `targets` (kind: web | network). Results stream to an output file, so findings already
    written survive the timeout instead of being thrown away with the killed process."""
    st["status"] = "error"
    # targets go in a -list file, not as argv after `-target`: nuclei reads only the first token and then fails the
    # whole run on the rest (measured: rc=1, zero findings, with the crawled URLs appended to a host that worked).
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
        fh.write("\n".join(targets) + "\n")
        urlfile = fh.name
    outfile = urlfile[:-4] + ".out.jsonl"
    proc = None
    try:
        try:
            proc = _run_cancellable(nuclei_cmd(urlfile, outfile, kind), NUCLEI_TIMEOUT, cancel_event)
            # A non-zero exit is a partial run even when findings were written: those findings are kept, but its
            # silence about everything else must never close older nuclei findings (the clamp used to read rc=1
            # with an output file as success).
            st["status"] = "ok" if proc.returncode == 0 else "error"
            skipped = nuclei_skipped_targets(proc.stderr)
            if skipped:
                # nuclei dropped targets it judged unresponsive and still exited 0: an incomplete run, never "clean"
                st["skipped"] = skipped
                if st["status"] == "ok":
                    st["status"] = "partial"
        except subprocess.TimeoutExpired as e:
            st["status"] = "timeout"
            # the killed process never flushes its -o file; what it already printed on stdout is kept
            partial_out = e.output if isinstance(e.output, str) else (e.output or b"").decode("utf-8", "ignore")
            proc = subprocess.CompletedProcess([], -9, partial_out, "")
        except OSError:
            st["status"] = "error"
        text = ""
        try:
            with open(outfile, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            pass
        if not text and proc is not None:
            text = proc.stdout or ""
        return _parse_nuclei_jsonl(text)
    finally:
        for f in (urlfile, outfile):
            try:
                os.remove(f)
            except OSError:
                pass


_CVE_RE = re.compile(r"(?i)^cve-(\d{4})-(\d{4,})$")


# The same weakness reported by two engines under their own names (Nessus plugin id vs nuclei template): one row.
# Only pairs that describe exactly the same check; the canonical id is the readable one (a CVE when there is one).
VULN_ALIASES = {
    "nessus-71049": "ssh-weak-mac-algo",            # SSH Weak MAC Algorithms Enabled
    "nessus-153953": "ssh-weakkey-exchange-algo",   # SSH Weak Key Exchange Algorithms Enabled
    "nessus-90317": "ssh-weak-algo-supported",      # SSH Weak Algorithms Supported
    "ssh-cbc-mode-ciphers": "CVE-2008-5161",        # SSH Server CBC Mode Ciphers Enabled (Nessus 70658 reports the CVE)
    "nessus-85582": "http-clickjacking",            # Web Application Potentially Vulnerable to Clickjacking
    "nessus-10114": "CVE-1999-0524",                # ICMP Timestamp Request Remote Date Disclosure
}


def _norm_vuln_id(vid):
    """One id per weakness: nuclei says 'cve-2021-41773', Nessus/InternetDB 'CVE-2021-41773', and some checks have an
    engine-specific name (VULN_ALIASES) — the same finding must not become two rows."""
    v = str(vid or "").strip()
    m = _CVE_RE.match(v)
    if m:
        return f"CVE-{m.group(1)}-{m.group(2)}"
    return VULN_ALIASES.get(v.lower(), v)


def merge_duplicate_findings():
    """Once per start: rows stored under an alias (or an old CVE spelling) fold into the canonical row of the same
    host + port. Sources are merged, the worse severity / higher CVSS / KEV / EPSS kept, and a remark, ticket or
    triage status on the alias row survives. -> rows merged."""
    c = db.get_conn()
    n = 0
    for r in db.rows("SELECT * FROM vulns"):
        canon = _norm_vuln_id(r["vuln_id"])
        keep = None
        if canon == r["vuln_id"]:
            if r["port"]:
                continue
            # a port-less passive claim whose finding is already placed on a port (created by the bug fixed above)
            keep = db.one("SELECT * FROM vulns WHERE ip=? AND vuln_id=? AND port<>0 ORDER BY port LIMIT 1", (r["ip"], canon))
            if not keep or not db.one("SELECT 1 FROM vulns WHERE id=?", (r["id"],)):
                continue
        keep = keep or db.one("SELECT * FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (r["ip"], r["port"], canon))
        if not keep:
            c.execute("UPDATE vulns SET vuln_id=? WHERE id=?", (canon, r["id"]))
            n += 1
            continue
        worse = SEV_RANK.get((r["severity"] or "unknown").lower(), 1) > SEV_RANK.get((keep["severity"] or "unknown").lower(), 1)
        sets = ["source=?", "severity=?", "cvss=MAX(COALESCE(cvss,0),?)", "kev=MAX(COALESCE(kev,0),?)", "epss=MAX(COALESCE(epss,0),?)",
                "first_seen=MIN(first_seen,?)", "last_seen=MAX(last_seen,?)",
                "status=CASE WHEN status='open' AND ? IN ('accepted','in-progress') THEN ? ELSE status END"]
        vals = [evidence.merge(keep["source"], r["source"]), r["severity"] if worse else keep["severity"], r["cvss"] or 0,
                r["kev"] or 0, r["epss"] or 0, r["first_seen"] or keep["first_seen"], r["last_seen"] or keep["last_seen"],
                r["status"], r["status"]]
        # triage the analyst did on the alias row survives (ticket columns exist once the ticketing module ran)
        for col in ("remark", "ticket_key", "ticket_url", "ticket_status"):
            if col in r:
                sets.append(f"{col}=COALESCE(NULLIF({col},''),?)")
                vals.append(r[col])
        c.execute(f"UPDATE vulns SET {', '.join(sets)} WHERE id=?", (*vals, keep["id"]))
        c.execute("DELETE FROM vulns WHERE id=?", (r["id"],))
        n += 1
    c.commit()
    return n


def _port_of(url):
    m = url.rsplit(":", 1)[-1].split("/")[0] if ":" in url else ""
    return int(m) if m.isdigit() else 0


# ------------------------------------------------------------------ fast port discovery (phase 2 of the pipeline)
def _discovery_ports_spec(profile):
    """How wide the fast discovery phase scans. The full scan always sweeps every TCP port (1-65535); verification
    with nmap then runs on what discovery found plus the major and telecom ports."""
    return 65535


def _tmp_list(value):
    """Target list file for tools that read a list (naabu) — one target per line (value may be space-separated)."""
    import tempfile
    f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    f.write("\n".join(value.split()) + "\n")
    f.close()
    return f.name


def _shard_scope(value, shard_ips, s, phase=lambda m: None):
    """Slice a single large CIDR seed into shards so discovery runs several sweeps at once instead of one long
    process. mapcidr does the arithmetic natively; Python's ipaddress is the fallback so a /8 still shards on a
    host without the binary. Range seeds and anything already small are returned untouched."""
    toks = value.split()
    if len(toks) != 1:
        return [value]
    kind, data, size = db.parse_scope(toks[0])
    if kind != "cidr" or size <= shard_ips * 2:
        return [value]
    if s.get("mapcidr_enabled", "1") == "1":
        exe = sources.tool_exe("mapcidr")
        if exe:
            try:
                # -sbh slices the input into blocks of at most N hosts. -sort is deliberately NOT passed: it
                # expands the CIDR to every address first (measured: /16 -sbc 4 -sort printed 65,536 lines).
                # -duc skips the ProjectDiscovery update check (measured on a /16: 616 ms without it, 54 ms with).
                p = subprocess.run([exe, "-cidr", toks[0], "-sbh", str(shard_ips), "-silent", "-duc"],
                                   capture_output=True, text=True, timeout=180)
                shards = [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]
                if shards:
                    phase(f"mapcidr · {len(shards)} shards of {shard_ips} addrs")
                    return shards
            except (subprocess.TimeoutExpired, OSError):
                pass
    if kind != "cidr" or data.version != 4:
        return [value]
    prefix = 32 - max(1, int(math.log2(shard_ips)))
    if prefix <= data.prefixlen:
        return [value]
    try:
        return [str(n) for n in data.subnets(new_prefix=prefix)]
    except ValueError:
        return [value]


_TOP_TCP_CACHE = {}


def top_tcp_ports(n):
    """The n most frequently open TCP ports, from nmap's own port database (nmap-services ranks by observed
    frequency). Falls back to the major-port list when the database is not installed."""
    if n in _TOP_TCP_CACHE:
        return list(_TOP_TCP_CACHE[n])
    ranked = []
    for path in ("/usr/share/nmap/nmap-services", "/usr/local/share/nmap/nmap-services"):
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) < 3 or line.startswith("#"):
                        continue
                    pp, freq = parts[1], parts[2]
                    if not pp.endswith("/tcp"):
                        continue
                    try:
                        ranked.append((float(freq), int(pp.split("/")[0])))
                    except ValueError:
                        continue
            break
        except OSError:
            continue
    if ranked:
        ranked.sort(reverse=True)
        ports = []
        for _f, p in ranked:
            if p not in ports:
                ports.append(p)
            if len(ports) >= n:
                break
    else:
        ports = list(TCP_MAJOR_PORTS)
    _TOP_TCP_CACHE[n] = tuple(ports)
    return ports


def _single_host(shard):
    return shard.count(".") == 3 and "-" not in shard and "/" not in shard and " " not in shard


def _disc_cmd(engine, shard, full, plist, rate, exclude=None, listfile=None):
    """The discovery command one lane runs — shared by the scan and the Scan Policies preview. `listfile` is naabu's
    target file for a multi-address shard; masscan returns None when the shard holds no address (a name only)."""
    rate = str(rate)
    if engine == "naabu":
        cmd = ["naabu", "-silent", "-c", "100", "-rate", rate, "-warm-up-time", "1", "-retries", "1"]
        cmd += ["-p", "-"] if full else ["-p", plist]
        cmd += ["-host", shard] if _single_host(shard) else ["-list", listfile or "<targets.txt>"]
        if exclude and exclude.tool_list(ranges=False):
            cmd += ["-eh", exclude.tool_list(ranges=False)]
        return cmd
    if engine == "masscan":
        # masscan speaks addresses only — given a host name it exits rc=1 in ~10 ms (measured). naabu, which
        # does resolve names, covers names when it runs as a lane.
        addrs = [t for t in shard.split() if db.parse_scope(t)[0] in ("ip", "cidr", "range")]
        if not addrs:
            return None
        cmd = ["masscan", *addrs, "-p", "1-65535" if full else plist, "--rate", rate, "--wait", "10", "-oL", "-"]
        if exclude and exclude.tool_list():
            cmd += ["--exclude", exclude.tool_list()]
        return cmd
    cmd = ["nmap", "-Pn", "-T4", "--open", "-oX", "-", "--min-rate", rate, "--max-retries", "1", "--min-parallelism", "10"]
    cmd += ["-p-"] if full else ["-p", plist]
    if exclude and exclude.tool_list(ranges=False):
        cmd += ["--exclude", exclude.tool_list(ranges=False)]
    return cmd + shard.split()


def _ping_cmd(value, exclude=None):
    """The nmap host-discovery command of a two-stage full sweep — shared by the scan and the preview."""
    cmd = ["nmap", "-sn", "-n", "-T4", "--max-retries", "1", "-PE", "-PP", "-PS21,22,25,80,443,445,3389,8080,8443",
           "-PA80,443", "-oX", "-"]
    if exclude and exclude.tool_list(ranges=False):
        cmd += ["--exclude", exclude.tool_list(ranges=False)]
    return cmd + str(value).split()


def _count_addrs(value):
    """How many addresses a space-separated scope string covers (host names count as one each)."""
    n = 0
    for tok in str(value or "").split():
        _kind, _data, size = db.parse_scope(tok)
        n += max(1, int(size or 1))
    return n


def _ping_sweep(value, s, phase, cancel_event=None, exclude=None):
    """Live addresses in a range, found with nmap host discovery (ICMP echo / timestamp + TCP SYN/ACK to the common
    service ports). It is the second half of the liveness test for a full sweep: an address that answers no ping AND
    no top port is not given a 65,535-port sweep. Costs seconds on a /24. Returns a set of IPs (empty on any error)."""
    if not have("nmap") or s.get("nmap_enabled") != "1":
        return set()
    phase("fast ports · host discovery (ping sweep)")
    cmd = _ping_cmd(value, exclude)
    try:
        proc = _run_cancellable(cmd, 600, cancel_event)
    except ScanCancelled:
        raise
    except Exception:  # noqa: BLE001 - liveness is an optimisation; on any failure the caller sweeps everything
        return set()
    up = set()
    try:
        root = ET.fromstring(proc.stdout or "<x/>")
        for h in root.findall("host"):
            st = h.find("status")
            addr = h.find("address[@addrtype='ipv4']")
            if st is not None and st.get("state") == "up" and addr is not None:
                up.add(addr.get("addr"))
    except ET.ParseError:
        return set()
    return up


def _fast_discover(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
    """Run every installed fast discovery engine concurrently and merge per-port provenance.

    A large single range is sliced into shards (`discovery_shard_ips`, via mapcidr when installed) and the shards
    sweep in parallel, so a /8 is `lanes` concurrent masscans rather than one serial one. The configured packet
    rate is divided across the lanes, so sharding raises throughput without raising the offered rate on the wire.
    A lane that fails is retried once after a short back-off; one that still fails is appended to `errors` (when
    given) so the caller knows this sweep is not a complete measurement and must not close anything on its silence."""
    full = ports is None
    plist = None if full else ",".join(str(p) for p in sorted(set(int(p) for p in ports)))
    rate = max(100, int(s.get("fast_rate") or 5000))
    # TCP discovery engine is configurable: masscan, naabu or both (Settings → Scan pipeline). nmap is only the
    # fallback when the chosen engine(s) are not installed — on a healthy install it is reserved for verification.
    choice = (s.get("tcp_discovery_engine") or "both").lower()
    wanted = {"masscan": ["masscan"], "naabu": ["naabu"], "both": ["naabu", "masscan"]}.get(choice, ["naabu", "masscan"])
    engines = [e for e in wanted if have(e)]
    if not engines:   # neither chosen engine present → fall back to nmap's quick pass so discovery still runs
        engines = [e for e in ("naabu", "masscan", "nmap") if have(e) and (e != "nmap" or s.get("nmap_enabled") == "1")]
    if engines and all(e == "masscan" for e in engines):
        # masscan speaks literals only (`_disc_cmd` drops every host name), so a masscan-only pipeline would sweep
        # nothing at all for a domain seed: the scan reported 0 ports and 0 hosts and left the domain panel empty.
        # Keep masscan for the literal part of the scope and add a resolver lane for the names.
        names = [t for t in value.split() if db.parse_scope(t)[0] not in ("ip", "cidr", "range")]
        if names:
            alt = [e for e in ("naabu", "nmap") if have(e) and (e != "nmap" or s.get("nmap_enabled") == "1")]
            if alt:
                engines = engines + alt[:1]
    if not engines:
        return {}, "unknown"
    shard_ips = max(0, int(s.get("discovery_shard_ips") or 0))
    shards = _shard_scope(value, shard_ips, s, phase) if shard_ips else [value]
    lanes = len(engines) * len(shards)
    workers = max(1, min(lanes, int(s.get("scan_target_workers") or 4) * len(engines)))
    per_engine_rate = str(max(100, rate // max(1, workers)))
    if status is not None:
        # a real duration for the progress bar: probes = addresses x ports, sent at the lane rate (the fixed phase
        # weights used to claim ~16 min for a /24 full sweep that actually needed hours at 1,000 pps)
        nports = 65535 if full else max(1, len(plist.split(",")))
        par = max(1, min(len(shards), workers // max(1, len(engines))))
        secs = _count_addrs(value) * nports / (int(per_engine_rate) * par) + 12
        status["disc_eta_end"] = max(status.get("disc_eta_end") or 0, time.time() + secs)

    def run_one(engine, shard):
        last = None
        for attempt in range(2):
            try:
                return _run_one(engine, shard)
            except ScanCancelled:
                raise
            except (subprocess.TimeoutExpired, FileNotFoundError, OSError, ValueError, RuntimeError) as e:
                last = e
                if isinstance(e, subprocess.TimeoutExpired) or attempt:
                    break   # an hour-long sweep that timed out is not retried — that would double a scan's wall-clock
                if cancel_event is not None and cancel_event.wait(2 * (attempt + 1)):
                    raise ScanCancelled("Cancelled by user during discovery")
                if cancel_event is None:
                    time.sleep(2 * (attempt + 1))
        if errors is not None:
            errors.append(f"{engine}: {str(last)[:80]}")
        return {}

    def _run_one(engine, shard):
        found = {}
        phase(f"fast ports · {engine}" + (f" · {shard}" if len(shards) > 1 else ""))
        listfile = None

        def lane(cmd, timeout=3600):
            """Run one discovery command. On timeout / non-zero exit the output it did print is kept: those are real
            sightings (the scan already records the lane as failed, so its silence still cannot close anything)."""
            try:
                proc = _run_cancellable(cmd, timeout, cancel_event)
            except subprocess.TimeoutExpired as e:
                out = e.output or ""
                if isinstance(out, bytes):
                    out = out.decode("utf-8", "ignore")
                if errors is not None:
                    errors.append(f"{engine}: timed out after {timeout}s (partial output kept)")
                return out, False
            try:
                _check_rc(engine, proc)
            except RuntimeError as e:
                if errors is not None:
                    errors.append(f"{engine}: {str(e)[-140:]}")
                return proc.stdout or "", False
            return proc.stdout or "", True

        try:
            if engine == "naabu":
                # naabu re-sends every probe 3 times by default, so a full 65,535-port sweep took ~3x as long as the
                # masscan lane beside it (~200s vs ~75s on one IP). masscan already gives every port a second,
                # independent chance and nmap re-verifies whatever either finds, so one retry is enough here.
                if not _single_host(shard):
                    listfile = _tmp_list(shard)
                cmd = _disc_cmd("naabu", shard, full, plist, per_engine_rate, exclude, listfile)
                out, _complete = lane(cmd)
                for line in out.splitlines():
                    if ":" in line:
                        ip, _, p = line.rpartition(":")
                        if p.isdigit() and ip:
                            found.setdefault(ip.strip(), set()).add(int(p))
            elif engine == "masscan":
                # masscan speaks addresses only — given a host name it exits rc=1 in ~10 ms (measured). naabu, which
                # does resolve names, is already running as a parallel lane, so skipping the name costs no coverage.
                mcmd = _disc_cmd("masscan", shard, full, plist, per_engine_rate, exclude)
                if mcmd is None:
                    return {}
                out, _complete = lane(mcmd)
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == "open":
                        found.setdefault(parts[3], set()).add(int(parts[2]))
            else:  # nmap's quick top-port pass is one of the parallel fast engines
                cmd = _disc_cmd("nmap", shard, full, plist, per_engine_rate, exclude)
                out, complete = lane(cmd)
                if not _nmap_xml_complete(out):
                    if complete:
                        raise RuntimeError("nmap returned incomplete XML")
                    return found   # partial XML is not parseable; the lane failure is recorded
                for ip, rec in _parse_nmap(out).items():
                    found.setdefault(ip, set()).update(p["port"] for p in rec["ports"])
        finally:
            if listfile:
                try:
                    os.remove(listfile)
                except OSError:
                    pass
        return found

    merged = {}
    jobs = [(engine, shard) for engine in engines for shard in shards]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(run_one, engine, shard): engine for engine, shard in jobs}
        for future in as_completed(futures):
            engine = futures[future]
            try:
                found = future.result()
            except ScanCancelled:
                raise   # a cancel must stop the scan, not read as "this engine found nothing"
            except Exception as e:  # noqa: BLE001 - each engine fails independently; keep the other results
                if errors is not None:
                    errors.append(f"{engine}: {str(e)[:80]}")
                continue
            for ip, ports in found.items():
                if exclude and exclude.excluded(ip):
                    continue   # belt and braces: an excluded address never enters the results
                for port in ports:
                    merged.setdefault(ip, {}).setdefault(port, set()).add(engine)
    source_list = ",".join(engines)
    return merged, source_list


def _check_rc(engine, proc):
    """Raise unless the sweep finished. masscan/naabu exit non-zero when they could not run at all (bad interface,
    no raw socket, unresolvable list), and a lane that dies must not read as "these ports are closed".

    Partial output is the dangerous case, not the safe one: a sweep cut off half way reports the ports it reached and
    is silent about the rest, and that silence closes last scan's open ports. Measured in the scan image, both engines
    exit 0 on a sweep that ran to completion whether or not anything was open (naabu against a host with one open port
    and against one with none, masscan likewise), so any other code means the lane did not finish."""
    if proc.returncode not in (0, None):
        raise RuntimeError(f"{engine} rc={proc.returncode}: {(proc.stderr or '').strip()[:120]}")


# ------------------------------------------------------------------ active detail (phase 3): versions on known ports
def _nmap_detail_cmd(value, ports, profile, s, retries=1):
    """The nmap service/version command for these ports — shared by the scan and the Scan Policies preview."""
    prof = PROFILES.get(profile, PROFILES["standard"])
    rate = str(int(s.get("rate_limit") or 1000))
    # Detail pass runs -sV over the already-known open ports, so full version fidelity is kept here;
    # --max-retries 1 + a bounded per-profile host-timeout stop a single filtered host stalling the whole pass.
    host_to = int(s.get("host_timeout") or _HOST_TIMEOUT.get(profile, 120))
    cmd = ["nmap", "-sV", "-Pn", "-T4", "--open", "-oX", "-", "--host-timeout", f"{host_to}s", "--min-rate", rate, "--max-retries", str(retries), "--max-rtt-timeout", "3s"]
    if os.geteuid() == 0:   # raw sockets: an explicit SYN scan gives nmap -O the probes it needs
        cmd.insert(1, "-sS")
    # OS fingerprint (device/OS detection): only on the already-small live-host set, so it adds little time.
    # Needs raw sockets (root / NET_RAW) — the container runs as root, so this is available in the sandbox.
    if s.get("os_detect_enabled", "1") == "1":
        # No --osscan-limit: that flag makes nmap skip OS detection unless it sees an open *and* a closed port, and a
        # host behind a default-deny firewall has no closed ports to offer — so the flag silently disabled
        # fingerprinting on exactly the hosts we care about. The live-host set is small, so the probe cost is bounded.
        cmd += ["-O", "--osscan-guess"]
    want = {p for p in ports if 0 < p <= 65535}
    # Always version-verify the major TCP ports on a live host, so a sparse discovery sweep never leaves 22/21/25/…
    # unchecked. This only adds a fixed handful of ports to the already-small live-host run.
    if s.get("verify_major_ports", "1") == "1":
        want |= set(tcp_major_ports(s))
    plist = ",".join(str(p) for p in sorted(want))
    if plist:
        cmd += ["-p", plist]
    else:
        # discovery found nothing and major-port verification is off — version-scan common ports only,
        # never a full -p- sweep (that is what hangs on a filtered/CGNAT host for 15+ minutes).
        cmd += ["--top-ports", "1000"]
    # One explicit --script list, so the command shows every script that runs. "default" is what -sC ran; the rest are
    # NSE scripts in the "safe" category, none of which logs in:
    #   vulners        product + version -> known CVEs with CVSS (asks vulners.com about the CPE, not the target)
    #   ssl-heartbleed CVE-2014-0160 on TLS ports      smb-protocols  flags SMBv1 still offered
    scripts = ["default"] if "-sC" in prof["scripts"] else []
    scripts += ["ssl-cert", "http-title", "http-headers"]
    if s.get("nmap_vuln_scripts", "1") == "1":
        scripts += ["vulners", "ssl-heartbleed", "smb-protocols"]
    cmd += ["--script", ",".join(dict.fromkeys(scripts))]
    if "vulners" in scripts:
        cmd += ["--script-args", f"vulners.mincvss={float(s.get('vulners_min_cvss') or 4.0):g}"]
    cmd += value.split()
    return cmd


def _nmap_detail(value, ports, profile, s, phase, cancel_event=None, retries=1, errors=None):
    """Service/version + safe scripts on already-discovered ports — one nmap run for the whole target value.
    Returns {ip: record} exactly like _parse_nmap. When `errors` (a list) is given, every address this run could
    NOT measure reliably (nmap crashed / timed out / produced unparsable XML / hit --host-timeout) is appended to it,
    so the caller never mistakes a failed run's empty result for "every port closed"."""
    cmd = _nmap_detail_cmd(value, ports, profile, s, retries)
    phase(f"active scan · {value}")
    try:
        proc = _run_cancellable(cmd, 900, cancel_event)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        phase(f"nmap error: {e}")
        if errors is not None:
            errors.extend(value.split())
        return {}
    if not _nmap_xml_complete(proc.stdout):
        # nmap exited without a closing </nmaprun> (crash, OOM, bad argument): no measurement happened
        if errors is not None:
            errors.extend(value.split())
        phase(f"nmap error: rc={proc.returncode} {(proc.stderr or '')[:120]}")
        return _parse_nmap(proc.stdout or "")
    recs = _parse_nmap(proc.stdout)
    for ip, rec in recs.items():
        if rec.get("timedout") and errors is not None:
            errors.append(ip)
        for p in rec["ports"]:
            p["source"] = "nmap"
    _enrich_version_cves(recs, s)
    return recs


def _enrich_version_cves(recs, s):
    """KEV, EPSS and a plain summary for the version-matched CVEs (vulners gives only the id and the CVSS)."""
    cves = sorted({v["vuln_id"] for r in recs.values() for v in r.get("vulns", []) if v.get("source") == "nmap-vulners"})
    if not cves:
        return
    try:
        enr = sources._kev_epss_nvd(cves, s, nvd=False)
    except Exception:  # noqa: BLE001 - enrichment is a bonus; the finding stands without it
        return
    for r in recs.values():
        for v in r.get("vulns", []):
            e = enr.get(v["vuln_id"]) if v.get("source") == "nmap-vulners" else None
            if not e:
                continue
            v["kev"] = e.get("kev") or 0
            v["epss"] = e.get("epss") or 0
            if e.get("description"):
                v["info"]["summary"] = e["description"][:600]
            if e.get("remediation"):
                v["remediation"] = e["remediation"]


def _nmap_xml_complete(xml_text):
    """True when nmap's XML is a whole document (it ends with </nmaprun>). A killed or crashed nmap leaves a
    truncated document that parses to nothing — indistinguishable from 'no open ports' unless we check."""
    return bool(xml_text) and "</nmaprun>" in xml_text[-4096:]


def _nmap_udp_cmd(value, s):
    """(nmap UDP command, port list) — shared by the scan and the Scan Policies preview."""
    extra = {int(x) for x in re.findall(r"\d+", s.get("udp_ports") or "")}
    ports = sorted((set(udp_major_ports(s)) | extra) & set(range(1, 65536)))
    plist = ",".join(str(p) for p in ports)
    host_to = int(s.get("host_timeout") or 420)
    rate = str(int(s.get("rate_limit") or 1000))
    # UDP is inherently slow (ICMP-rate-limited silence on closed ports). --max-retries 1, a floor min-rate and
    # version-intensity 0 keep it bounded; it still version-probes the handful of ports that actually answer.
    cmd = ["nmap", "-sU", "-sV", "--version-intensity", "0", "-Pn", "-T4", "--open", "-oX", "-",
           "--host-timeout", f"{host_to}s", "--max-retries", "1", "--min-rate", rate, "--defeat-icmp-ratelimit",
           "-p", plist] + value.split()
    return cmd, ports


def _nmap_udp(value, s, phase, cancel_event=None, errors=None):
    """UDP service discovery + version on the major + telecom UDP port set, via nmap -sU -sV. naabu is TCP-only, so
    nmap is the right tool for UDP. Returns {ip: record} like _parse_nmap, with every port marked proto 'udp'."""
    cmd, ports = _nmap_udp_cmd(value, s)
    phase(f"udp scan · {len(ports)} ports · {value}")
    try:
        proc = _run_cancellable(cmd, 1800, cancel_event)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        phase(f"nmap udp error: {e}")
        if errors is not None:
            errors.extend(value.split())   # no UDP measurement happened: no UDP port may be closed on these
        return {}
    if not _nmap_xml_complete(proc.stdout) and errors is not None:
        errors.extend(value.split())
    recs = _parse_nmap(proc.stdout or "")
    for ip, rec in recs.items():
        if rec.get("timedout") and errors is not None:
            errors.append(ip)
    for rec in recs.values():
        for p in rec["ports"]:
            p["proto"], p["source"] = "udp", "nmap-udp"
    return recs


_CONFIRMERS = {"nmap", "nessus", "openvas", "greenbone", "osp", "httpx", "tlsx", "sslscan", "testssl", "nuclei",
               "whatweb", "wafw00f", "katana", "nikto", "cdncheck", "telecom"}
_DISCOVERY_ONLY = {"masscan", "naabu", "bbot_portscan"}


def _port_state(source):
    """open = measured by one of our engines (a service-level engine, or discovery corroborated by a passive source).
    claimed = only a third-party database reports it (InternetDB, OSINT): shown as a claim, never counted as open.
    unverified = only masscan/naabu saw it and nmap did not confirm it open — kept for transparency, not counted open."""
    toks = {t.split("-", 1)[0] for t in evidence.tokens(source)}
    if toks and toks <= _DISCOVERY_ONLY:
        return "unverified"
    if evidence.classify(source) == "passive":
        return "claimed"
    return "open"


def _merge_rec(dst, rec):
    """Merge one source's record (passive / discovery / active / Nessus / OpenVAS) into the accumulated per-IP record.
    Ports union by (port, proto) with service-detail enrichment; vulns union by id, keeping the better severity."""
    if not rec:
        return dst
    by_key = {(p.get("port"), p.get("proto", "tcp")): p for p in dst["ports"]}
    for p in rec.get("ports") or []:
        if not p.get("port"):
            continue
        k = (p["port"], p.get("proto", "tcp"))
        cur = by_key.get(k)
        if cur is None:
            dst["ports"].append(p)
            by_key[k] = p
            continue
        # fill empty service/product/version (a passive port confirmed by nmap), combine the source tags
        if (p.get("service") or p.get("product") or p.get("version")) and not (cur.get("service") or cur.get("product") or cur.get("version")):
            for f in ("service", "product", "version", "extrainfo", "tls", "http"):
                if p.get(f):
                    cur[f] = p[f]
        if p.get("tls"):  # later probes (tlsx / sslscan: grade, expiry, protocols) enrich nmap's bare certificate record
            cur["tls"] = {**(cur.get("tls") or {}), **p["tls"]} if isinstance(cur.get("tls"), dict) and isinstance(p["tls"], dict) else (cur.get("tls") or p["tls"])
        srcs = {x for x in (cur.get("source", ""), p.get("source", "")) if x}
        if srcs:
            cur["source"] = "+".join(sorted(srcs))
    by_vuln = {(v.get("vuln_id"), v.get("port") or 0): v for v in dst["vulns"]}
    for v in rec.get("vulns") or []:
        if not v.get("vuln_id"):
            continue
        key = (v["vuln_id"], v.get("port") or 0)
        cur = by_vuln.get(key)
        if cur is None and key[1]:  # a passive CVE recorded without a port: confirm it on this port instead of duplicating it
            cur0 = by_vuln.get((v["vuln_id"], 0))
            if cur0 is not None:
                cur0["port"] = v["port"]
                by_vuln.pop((v["vuln_id"], 0), None)
                by_vuln[key] = cur0
                cur = cur0
        if cur is None and not key[1]:   # a port-less passive claim of a finding already placed on a port: the same one
            cur = next((x for (vid, _p), x in by_vuln.items() if vid == v["vuln_id"]), None)
        if cur is None:
            dst["vulns"].append(v)
            by_vuln[key] = v
            continue
        # The same finding from a second engine: one record, and BOTH engines on it. Keeping only one source (unless the
        # newcomer was more severe) dropped the active engine that confirmed a passive CVE, so a measured finding kept
        # reading as a third-party claim and its "confirmed" delta never fired.
        merged_src = evidence.merge(cur.get("source"), v.get("source"))
        best = dict(v) if SEV_RANK.get((v.get("severity") or "unknown").lower(), 1) > SEV_RANK.get((cur.get("severity") or "unknown").lower(), 1) else cur
        best["source"] = merged_src
        best["cvss"] = max(float(cur.get("cvss") or 0), float(v.get("cvss") or 0))
        best["kev"] = 1 if (cur.get("kev") or v.get("kev")) else 0
        best["epss"] = max(float(cur.get("epss") or 0), float(v.get("epss") or 0))
        if best is not cur:
            dst["vulns"][dst["vulns"].index(cur)] = best
            by_vuln[key] = best
    seen_web = {w.get("port") for w in dst.get("web") or []}
    for w in rec.get("web") or []:
        if w.get("port") not in seen_web:
            dst.setdefault("web", []).append(w)
            seen_web.add(w.get("port"))
    if rec.get("hostname") and not dst.get("hostname"):
        dst["hostname"] = rec["hostname"]
    if rec.get("os_guess") and not dst.get("os_guess"):
        dst["os_guess"] = rec["os_guess"]
        if rec.get("os_source"):
            dst["os_source"] = rec["os_source"]
    return dst


# ------------------------------------------------------------------ orchestration: run a scan, diff, alert
def _min_sev_ok(sev, floor):
    return SEV_RANK.get((sev or "unknown").lower(), 1) >= SEV_RANK.get(floor, 3)


def _raise_alert(kind, severity, ip, port, title, detail, change_id):
    at = db.iso()
    cur = db.get_conn().execute(
        "INSERT INTO alerts(at, kind, severity, ip, port, title, detail, status, change_id) VALUES (?,?,?,?,?,?,?, 'open', ?)",
        (at, kind, severity, ip, port, title, detail, change_id))
    alert_id = cur.lastrowid
    try:
        delivered = notify.dispatch(kind, severity, ip, port, title, detail, at)
    except Exception:  # noqa: BLE001 - notification must never break a scan
        delivered = {}
    settings = db.get_settings()
    for channel, _, _ in notify.CHANNELS:
        state = notify.channel_state(settings, channel)
        ok, message = delivered.get(channel, (False, ""))
        status = "sent" if ok else ("failed" if state == "ready" else state)
        detail = message or {"ready": "Delivery failed", "off": "Switched off on the Connectors page",
                             "not_configured": "Not configured"}[state]
        db.get_conn().execute("INSERT OR REPLACE INTO alert_delivery(alert_id, channel, status, detail, updated_at) VALUES (?,?,?,?,?)",
                              (alert_id, channel, status, detail, db.iso()))
    db.get_conn().commit()


def _raise_scan_alerts(scan_id, ip, settings, failed=()):
    """Deliver alerts for the changes this scan just committed on one host.

    Called from the FINAL apply only. A progressive partial apply writes the change row (so the Events page shows it
    immediately) but never notifies anyone: a scan that dies halfway, or a host whose verification failed, must not
    page a human about a provisional observation. Only the three deviations that matter become alerts — a new open
    port, a new vulnerability that an active engine actually measured, and a fixed finding that came back. Host
    offline is raised by the scan tail after it knows discovery was reliable."""
    if {"nmap", "active", "discovery", "naabu", "masscan"} & set(failed or ()):
        return
    rows = db.rows("""SELECT c.id, c.kind, c.severity, c.port, c.detail FROM changes c
                      WHERE c.scan_id=? AND c.ip=? AND c.kind IN ('new_port','new_vuln','vuln_reopened')
                        AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.change_id=c.id)
                      ORDER BY c.id""", (scan_id, ip))
    for c in rows:
        kind, sev, port, detail = c["kind"], c["severity"], c["port"], c["detail"] or ""
        if kind == "new_port":
            if settings.get("alert_new_port") != "1":
                continue
            title = f"Port {port} opened on {ip}"
        else:
            if settings.get("alert_new_vuln") != "1":
                continue
            if not _min_sev_ok(sev, settings.get("alert_min_vuln_severity", "medium")):
                continue
            vid = detail.split(":", 1)[0].strip()
            row = db.one("SELECT source FROM vulns WHERE ip=? AND port=? AND vuln_id=? ORDER BY last_seen DESC LIMIT 1",
                         (ip, port, vid)) or {}
            if evidence.classify(row.get("source")) != "active":
                continue   # third-party claim / discovery-only: a lead, not an alert
            cve = next((t for t in detail.replace(":", " ").split() if t.upper().startswith("CVE-")), "")
            if not cve:
                m = re.search(r"CVE-\d{4}-\d{4,}", detail, re.I)
                cve = m.group(0).upper() if m else ""
            title = (f"{cve} came back on {ip}" if kind == "vuln_reopened" else f"{cve} found on {ip}") if cve else \
                    ("Vulnerability came back" if kind == "vuln_reopened" else "New vulnerability found")
        _raise_alert(kind, sev, ip, port, title, detail, c["id"])


def _change(scan_id, ip, port, kind, severity, detail):
    cur = db.get_conn().execute("INSERT INTO changes(at, ip, port, kind, severity, detail, scan_id) VALUES (?,?,?,?,?,?,?)",
                                (db.iso(), ip, port, kind, severity, detail, scan_id))
    return cur.lastrowid


def _miss_threshold(settings):
    try:
        return max(1, min(10, int((settings or {}).get("port_close_misses") or 2)))
    except (TypeError, ValueError):
        return 2


def _miss_ports(scan_id, ip, keys, settings, first_baseline, t=None):
    """Count one authoritative miss against each (port, proto) in `keys`; close those that reached the
    `port_close_misses` threshold. One lost SYN-ACK / one rate-limited probe must not flap a port closed → open →
    'new port' alert on the next scan, so a port is closed only after N consecutive scans that looked and did not
    see it. Returns the number of ports closed."""
    c = db.get_conn()
    t = t or db.iso()
    need = _miss_threshold(settings)
    closed = 0
    for port, proto in keys:
        row = db.one("SELECT state, COALESCE(miss_count,0) mc FROM ports WHERE ip=? AND port=? AND proto=?", (ip, port, proto))
        if not row or row["state"] not in ("open", "unverified"):
            continue
        mc = row["mc"] + 1
        if mc >= need:
            c.execute("UPDATE ports SET state='closed', miss_count=?, last_scan_id=? WHERE ip=? AND port=? AND proto=?",
                      (mc, scan_id, ip, port, proto))
            closed += 1
            if proto == "tcp":
                # The web table is upsert-only, so a fingerprint outlived its service: the port closed, nothing answered
                # HTTP any more, yet the row kept the asset counted as exposed web surface with last week's title.
                c.execute("DELETE FROM web WHERE ip=? AND port=?", (ip, port))
            # an unverified (discovery-only) port was never counted open, so retiring it is not a closure event
            if not first_baseline and row["state"] == "open":
                _change(scan_id, ip, port, "closed_port", "info",
                        f"Port {port}/{proto} no longer open (missing from {mc} consecutive scans)")
        else:
            c.execute("UPDATE ports SET miss_count=? WHERE ip=? AND port=? AND proto=?", (mc, ip, port, proto))
    return closed


def _vuln_engines_ran(source, ran_engines, failed=()):
    """True when every engine that reported a finding ran again (and did not fail) in this scan."""
    ts = evidence.tokens(source)
    if not ts:
        return False
    for tok in ts:
        base = tok.split("-", 1)[0]
        if tok in failed or base in failed:
            return False
        if not (tok in ran_engines or base in ran_engines):
            return False
    return True


def _apply_host(scan_id, ip, rec, settings, first_baseline, partial=False, target_id=None,
                close_vulns=True, udp_probed=False, ran_engines=None, close_ports=True, failed_engines=None,
                nuclei_skipped=()):
    """Merge one host's findings into the current state, diff against the baseline, and raise changes/alerts.
    `partial=True` is used for the progressive applies between pipeline phases: results land immediately, but
    nothing is marked closed/fixed until the final apply of the scan (so a port seen by the passive phase is not
    'closed' just because a later phase has not re-confirmed it yet).
    Closing is only honest for what this scan actually measured: `close_vulns` is off for a scan that ran no
    vulnerability engine, `close_ports` is off when this host's verification failed (nmap crashed / timed out), a
    UDP port is left open unless `udp_probed` says this scan sent UDP probes at it, and `ran_engines` limits
    finding-closing to the engines that ran — a Nessus finding is never called fixed by a scan that never reached
    Nessus; `failed_engines` are engines that ran but failed for THIS host (their silence proves nothing either).
    Ports and findings close only after `port_close_misses` consecutive authoritative misses. `nuclei_skipped` is
    the set of ports an otherwise finished nuclei run gave up on: findings from those ports are left open."""
    c = db.get_conn()
    t = db.iso()
    failed = set(failed_engines or ())
    existing_live = {(r["port"], r["proto"]) for r in db.rows(
        "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))}
    seen = set()
    new_ports = new_vulns = 0
    risk = 0
    for p in rec["ports"]:
        key = (p["port"], p.get("proto") or "tcp")
        p["proto"] = key[1]
        seen.add(key)
        was = db.one("SELECT baselined, state, service, version, source FROM ports WHERE ip=? AND port=? AND proto=?", (ip, p["port"], p["proto"]))
        tls_val, http_val = p.get("tls"), p.get("http")
        # A closed port's old source must not vote on the new observation: merging `nmap` from the row that was just
        # closed made a later passive claim classify as active, store the port `open` and raise a false "new port".
        prior_src = was["source"] if (was and was["state"] in ("open", "unverified")) else None
        src = evidence.merge(prior_src, p.get("source") or rec.get("source") or "scanner")
        state = _port_state(src)
        if was and was["state"] == "closed" and state == "claimed":
            # Third-party claim for a port we measured closed: not a sighting, and it must not resurrect the row.
            continue
        if state == "open":
            risk = max(risk, port_risk(p["port"], p.get("service") or ""))
        c.execute("""INSERT INTO ports(ip, port, proto, service, product, version, extrainfo, tls, http, risk, baselined, first_seen, last_seen, last_scan_id, source, state, miss_count)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
                     ON CONFLICT(ip, port, proto) DO UPDATE SET
                     service=CASE WHEN COALESCE(excluded.service,'')<>'' THEN excluded.service ELSE ports.service END,
                     product=CASE WHEN COALESCE(excluded.product,'')<>'' THEN excluded.product ELSE ports.product END,
                     version=CASE WHEN COALESCE(excluded.version,'')<>'' THEN excluded.version ELSE ports.version END,
                     extrainfo=CASE WHEN COALESCE(excluded.extrainfo,'')<>'' THEN excluded.extrainfo ELSE ports.extrainfo END,
                     tls=CASE WHEN excluded.tls IS NOT NULL THEN excluded.tls ELSE ports.tls END,
                     http=CASE WHEN excluded.http IS NOT NULL THEN excluded.http ELSE ports.http END,
                     risk=MAX(excluded.risk, ports.risk),
                     state=excluded.state, last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id, miss_count=0,
                     source=CASE WHEN COALESCE(excluded.source,'')='' THEN ports.source ELSE excluded.source END""",
                  (ip, p["port"], p["proto"], p.get("service") or "", p.get("product") or "", p.get("version") or "",
                   p.get("extrainfo") or "",
                   json.dumps(tls_val) if tls_val else None, json.dumps(http_val) if http_val else None,
                   port_risk(p["port"], p.get("service") or ""), 1 if first_baseline else (was["baselined"] if was else 0),
                   t, t, scan_id, src, state))
        if first_baseline:
            continue
        # A port is NEW only when it becomes confirmed-open and was not open before. A discovery-only (unverified)
        # sighting raises nothing — and its later confirmation by nmap raises the change exactly once (it used to
        # raise once for the masscan sighting and again when nmap confirmed it).
        if state == "open" and (not was or was["state"] != "open"):
            new_ports += 1
            label = RISKY.get(p["port"], ("", 0, f"{p.get('service') or 'service'} on {p['port']}/{p['proto']}"))[2]
            pr = port_risk(p["port"], p.get("service") or "")
            sev = "high" if pr >= 80 else "medium" if pr >= 40 else "low"
            svc = p.get("service") or label or "service"
            _change(scan_id, ip, p["port"], "new_port", sev, f"Port {p['port']}/{p['proto']} opened — {svc}")
        elif was and was["version"] and p.get("version") and was["version"] != p["version"]:
            _change(scan_id, ip, p["port"], "service_change", "low", f"{p.get('service')} version {was['version']} -> {p['version']}")
        # certificate expiry is recorded as a change, not an alert: the deviation feed only alerts on a new
        # port, a new/reopened vulnerability and a host that goes offline.
        if not partial and p.get("tls") and isinstance(p["tls"], dict) and p["tls"].get("days_left") is not None:
            dl = p["tls"]["days_left"]
            if dl < int(settings.get("alert_cert_days") or 30) and not db.one(
                    "SELECT 1 FROM changes WHERE ip=? AND port=? AND kind='cert_expiring' AND acknowledged=0 LIMIT 1",
                    (ip, p["port"])):
                sev = "high" if dl < 0 else "medium"
                _change(scan_id, ip, p["port"], "cert_expiring", sev, f"TLS cert {'expired' if dl < 0 else f'expires in {dl}d'}")
    # ports that disappeared -> one more miss, closed at the threshold (final apply only, never on a partial apply,
    # and never for a host whose verification failed this scan)
    if not partial and close_ports:
        gone = []
        for (port, proto) in existing_live - seen:
            if proto == "udp" and not udp_probed:
                # UDP is only probed when the active phase runs with udp_enabled on; silence from a scan that sent no
                # UDP packet is not a measurement, so a UDP port keeps the state its last UDP scan reported.
                continue
            gone.append((port, proto))
        _miss_ports(scan_id, ip, gone, settings, first_baseline, t)
    # telecom exposure: every open signalling / core / OAM port becomes a finding (these must never face the internet).
    # Added once per port — this function runs on every progressive apply with the same accumulated record.
    have_ids = {(v.get("vuln_id"), v.get("port")) for v in rec["vulns"]}
    for p in rec["ports"]:
        tc = telco_classify(p["port"], p.get("proto", "tcp"), p.get("service") or "")
        if tc:
            vid = f"telco-exposure-{tc['short'].lower().replace('/', '-').replace(' ', '')}"
            if (vid, p["port"]) in have_ids:
                continue
            have_ids.add((vid, p["port"]))
            rec["vulns"].append({"port": p["port"], "vuln_id": vid,
                                 "name": f"{tc['short']} exposed — {tc['plane']}", "severity": tc["severity"], "cvss": 0, "source": "telecom",
                                 "category": "Telecom exposure", "kev": 0, "epss": 0,
                                 "remediation": f"Move {tc['short']} ({tc['element']}) off the internet surface; restrict to private signalling/OAM, GRX/IPX or behind a SEG/firewall.",
                                 "info": {"plane": tc["plane"], "element": tc["element"], "note": tc["note"]}})
    # vulnerabilities
    for v in rec["vulns"]:
        v["vuln_id"] = _norm_vuln_id(v["vuln_id"])
        v["port"] = v.get("port") or 0
        was = db.one("SELECT id, baselined, status, source FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (ip, v["port"], v["vuln_id"]))
        if not was and not v["port"]:
            # InternetDB names CVEs without a port. Once a scan placed the finding on its port, the next port-less claim
            # is the same finding: refresh that row instead of inserting a duplicate (and a false "new finding")
            placed = db.one("SELECT id, port, baselined, status, source FROM vulns WHERE ip=? AND vuln_id=? AND port<>0 ORDER BY port LIMIT 1",
                            (ip, v["vuln_id"]))
            if placed:
                v["port"] = placed["port"]
                was = placed
        if not was and v["port"]:
            # the same finding stored earlier without a port (a passive CVE claim) — confirm it on this port instead
            # of keeping two rows for one weakness
            portless = db.one("SELECT id, baselined, status, source FROM vulns WHERE ip=? AND port=0 AND vuln_id=?", (ip, v["vuln_id"]))
            if portless:
                c.execute("UPDATE vulns SET port=? WHERE id=?", (v["port"], portless["id"]))
                was = portless
        # A fixed finding keeps its history, but its old source must not make a new passive claim look active (and a
        # passive claim alone must not reopen it or raise a "vulnerability is back" alert).
        prior_src = was["source"] if (was and was["status"] != "fixed") else None
        src = evidence.merge(prior_src, v.get("source"))
        if was and was["status"] == "fixed" and evidence.classify(src) == "passive":
            continue
        c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, info, status, baselined, first_seen, last_seen,
                     last_scan_id, category, kev, epss, remediation, miss_count)
                     VALUES (?,?,?,?,?,?,?,?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, 0)
                     ON CONFLICT(ip, port, vuln_id) DO UPDATE SET
                     severity=CASE WHEN excluded.severity IN ('unknown','') AND vulns.severity NOT IN ('unknown','') THEN vulns.severity ELSE excluded.severity END,
                     name=CASE WHEN excluded.name GLOB 'CVE-*' AND vulns.name NOT GLOB 'CVE-*' THEN vulns.name ELSE excluded.name END,
                     cvss=MAX(excluded.cvss, vulns.cvss),
                     source=CASE WHEN COALESCE(excluded.source,'')='' THEN vulns.source ELSE excluded.source END,
                     status=CASE WHEN vulns.status IN ('accepted','in-progress') THEN vulns.status ELSE 'open' END,
                     miss_count=0,
                     last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id,
                     category=CASE WHEN COALESCE(excluded.category,'')<>'' THEN excluded.category ELSE vulns.category END,
                     kev=MAX(excluded.kev, vulns.kev), epss=MAX(excluded.epss, vulns.epss),
                     remediation=CASE WHEN COALESCE(excluded.remediation,'')<>'' THEN excluded.remediation ELSE vulns.remediation END""",
                  (ip, v["port"], v["vuln_id"], v.get("name") or v["vuln_id"], v.get("severity") or "unknown", v.get("cvss") or 0, src,
                   json.dumps(v.get("info") or {}),
                   1 if first_baseline else (was["baselined"] if was else 0), t, t, scan_id,
                   v.get("category", ""), 1 if v.get("kev") else 0, v.get("epss") or 0, v.get("remediation", "")))
        if first_baseline:
            continue
        sev = v.get("severity") or "unknown"
        tag = " [KEV]" if v.get("kev") else ""
        if not was:
            new_vulns += 1
            _change(scan_id, ip, v["port"], "new_vuln", sev, f"{v['vuln_id']}: {v.get('name')} ({sev}){tag}")
        elif evidence.classify(was.get("source")) == "passive" and evidence.classify(src) == "active":
            # a third-party claim (InternetDB / Shodan CVE) that one of our engines has now reproduced: the delta that
            # turns a lead into a work item. Raised once — the next scan sees an active source on the row.
            eng = "+".join(t for t in evidence.tokens(v.get("source")) if t) or "an active engine"
            _change(scan_id, ip, v["port"], "vuln_confirmed", sev, f"{v['vuln_id']} confirmed by {eng} (was a passive claim): {v.get('name')} ({sev}){tag}")
            if was["status"] == "fixed":
                _change(scan_id, ip, v["port"], "vuln_reopened", sev, f"{v['vuln_id']} is back after being fixed: {v.get('name')} ({sev}){tag}")
        elif was["status"] == "fixed":
            # a finding that was fixed (by a scan or by hand) is back: that regression is a change, not a silent reopen
            _change(scan_id, ip, v["port"], "vuln_reopened", sev, f"{v['vuln_id']} is back after being fixed: {v.get('name')} ({sev}){tag}")
    # web fingerprints
    for w in rec.get("web", []):
        was_web = db.one("SELECT source FROM web WHERE ip=? AND port=?", (ip, w["port"]))
        if not isinstance(w.get("status"), int) or w["status"] <= 0:
            # No response code: nothing measured an HTTP answer on that port. BBOT's non-active modules report a URL
            # they only heard of with status None, and storing one made a site that never reply into "web surface",
            # a title-less row in the Web view and a line in every aggregate. A fingerprint already on the books is
            # still refreshed (the engine did look), but a claim alone does not create one.
            if not was_web:
                continue
        wsrc = evidence.merge((was_web or {}).get("source"),
                              w.get("source") or "httpx")
        c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, server, tech, headers, missing_headers, tls_grade, tls, cdn, waf, screenshot, source, first_seen, last_seen, last_scan_id)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(ip, port) DO UPDATE SET
                     scheme=CASE WHEN COALESCE(excluded.scheme,'')<>'' THEN excluded.scheme ELSE web.scheme END,
                     status=COALESCE(excluded.status, web.status),
                     title=CASE WHEN COALESCE(excluded.title,'')<>'' THEN excluded.title ELSE web.title END,
                     server=CASE WHEN COALESCE(excluded.server,'')<>'' THEN excluded.server ELSE web.server END,
                     tech=CASE WHEN COALESCE(excluded.tech,'[]') NOT IN ('','[]') THEN excluded.tech ELSE web.tech END,
                     headers=CASE WHEN COALESCE(excluded.headers,'{}') NOT IN ('','{}') THEN excluded.headers ELSE web.headers END,
                     missing_headers=CASE WHEN COALESCE(excluded.missing_headers,'[]') NOT IN ('','[]') THEN excluded.missing_headers ELSE web.missing_headers END,
                     tls_grade=COALESCE(excluded.tls_grade, web.tls_grade),
                     tls=CASE WHEN excluded.tls IS NOT NULL THEN excluded.tls ELSE web.tls END,
                     cdn=CASE WHEN COALESCE(excluded.cdn,'')<>'' THEN excluded.cdn ELSE web.cdn END,
                     waf=CASE WHEN COALESCE(excluded.waf,'')<>'' THEN excluded.waf ELSE web.waf END,
                     source=CASE WHEN COALESCE(excluded.source,'')='' THEN web.source ELSE excluded.source END,
                     screenshot=CASE WHEN COALESCE(excluded.screenshot,'')<>'' THEN excluded.screenshot ELSE web.screenshot END,
                     last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id, miss_count=0""",
                  (ip, w["port"], w["scheme"], f"{w['scheme']}://{ip}:{w['port']}", w.get("status"), w.get("title", ""), w.get("server", ""),
                   json.dumps(w.get("tech") or []), json.dumps(w.get("headers") or {}), json.dumps(w.get("missing_headers") or []),
                   w.get("tls_grade"), json.dumps(w.get("tls")) if w.get("tls") else None, w.get("cdn", ""), w.get("waf", ""),
                   w.get("screenshot", ""), wsrc or "httpx", t, t, scan_id))
    # findings not seen this scan: one more miss, 'fixed' at the threshold (final apply only — a partial phase apply
    # must not close findings — and only when this scan actually ran the engines that reported them).
    # User triage is respected: an 'accepted' (risk-accepted) finding is never auto-closed.
    if not partial and close_vulns:
        need = _miss_threshold(settings)
        stale = c.execute("SELECT id, port, vuln_id, name, severity, source, COALESCE(miss_count,0) mc FROM vulns WHERE ip=? AND status IN ('open','in-progress') "
                          "AND COALESCE(last_scan_id,-1)<>?", (ip, scan_id)).fetchall()
        for row in stale:
            if ran_engines is not None and not _vuln_engines_ran(row["source"], ran_engines, failed):
                # Silence from an engine that never ran (this scan did not reach Nessus) or failed proves nothing.
                continue
            if row["port"] in nuclei_skipped and "nuclei" in evidence.tokens(row["source"] or ""):
                # nuclei ran on this host but gave up on this exact target — its silence is not a fix
                continue
            mc = row["mc"] + 1
            if mc >= need:
                c.execute("UPDATE vulns SET status='fixed', miss_count=? WHERE id=?", (mc, row["id"]))
                if not first_baseline:   # the delta in the other direction: the engine that found it no longer does
                    _change(scan_id, ip, row["port"], "vuln_fixed", "info",
                            f"{row['vuln_id']} no longer detected ({mc} consecutive scans): {row['name'] or row['vuln_id']}")
            else:
                c.execute("UPDATE vulns SET miss_count=? WHERE id=?", (mc, row["id"]))
    # A web fingerprint ages like a finding: the table is upsert-only, so a site that stopped answering HTTP kept its
    # row — and with it the exposed-web count, the Web view and every "runs nginx" aggregate — indefinitely. Only a
    # scan whose httpx pass answered for this host may prove the page is gone (a skipped deep pass records httpx as
    # having failed), and only for a port this scan actually measured open; a port that vanished is closed by the
    # port rule above, which drops the fingerprint with it.
    if not partial and close_ports and ran_engines is not None and _vuln_engines_ran("httpx", ran_engines, failed):
        age = _miss_threshold(settings)
        for row in c.execute("SELECT port, COALESCE(miss_count,0) mc FROM web WHERE ip=? AND COALESCE(last_scan_id,-1)<>?",
                             (ip, scan_id)).fetchall():
            if (row["port"], "tcp") not in seen:
                continue
            mc = row["mc"] + 1
            if mc >= age:
                c.execute("DELETE FROM web WHERE ip=? AND port=?", (ip, row["port"]))
            else:
                c.execute("UPDATE web SET miss_count=? WHERE ip=? AND port=?", (mc, ip, row["port"]))
    num = ipaddress_num(ip)
    was_host = db.one("SELECT up, first_seen FROM hosts WHERE ip=?", (ip,))
    # An OS is only ever learned, never un-learned: a scan that got no fingerprint keeps the previous one instead of
    # blanking it. `os_source` says how we know — nmap's own fingerprint, or a name that appeared in a service banner.
    osv, os_src = rec.get("os_guess") or "", (rec.get("os_source") or "nmap" if rec.get("os_guess") else "")
    if not osv:
        osv = osmap.from_banners(rec)
        os_src = "banner" if osv else ""
    prev_h = db.one("SELECT os_guess, os_source FROM hosts WHERE ip=?", (ip,)) or {}
    osv, os_src = db.better_os(prev_h.get("os_guess"), prev_h.get("os_source"), osv, os_src)
    # A host is alive only on active evidence. A third-party database still listing an address (InternetDB keeps
    # records for weeks) must not revive a host our own scans found offline, nor reset its miss counter.
    alive = (any(evidence.classify(w.get("source")) != "passive" for w in (rec.get("web") or []))
             or any(evidence.classify(p.get("source")) != "passive" for p in rec["ports"]))
    # open_ports counts confirmed-open ports from the store (len(seen) also counted unverified sightings)
    n_open = db.one("SELECT COUNT(*) n FROM ports WHERE ip=? AND state='open'", (ip,))["n"]
    c.execute("""INSERT INTO hosts(ip, ip_num, target_id, hostname, os_guess, os_source, up, first_seen, last_seen, last_scan_id, open_ports, risk)
                 VALUES (?,?,?,?,?,?,1,?,?,?,?,?)
                 ON CONFLICT(ip) DO UPDATE SET
                 hostname=CASE WHEN COALESCE(excluded.hostname,'')<>'' THEN excluded.hostname ELSE hosts.hostname END,
                 target_id=COALESCE(hosts.target_id, excluded.target_id),
                 os_guess=CASE WHEN COALESCE(excluded.os_guess,'')<>'' THEN excluded.os_guess ELSE hosts.os_guess END,
                 os_source=CASE WHEN COALESCE(excluded.os_source,'')<>'' THEN excluded.os_source ELSE hosts.os_source END,
                 up=CASE WHEN ?=1 THEN 1 ELSE hosts.up END,
                 miss_count=CASE WHEN ?=1 THEN 0 ELSE hosts.miss_count END, last_seen=excluded.last_seen,
                 last_scan_id=excluded.last_scan_id, open_ports=excluded.open_ports, risk=excluded.risk""",
              (ip, num, target_id, rec.get("hostname", ""), osv, os_src, t, t, scan_id, n_open, risk,
               1 if alive else 0, 1 if alive else 0))
    if not first_baseline and not partial:
        if not was_host:
            _change(scan_id, ip, None, "new_host", "info", f"New host {ip} discovered" + (f" ({rec.get('hostname')})" if rec.get("hostname") else ""))
        elif not was_host["up"] and alive:
            # previously seen but unreachable in the last scans — reachable again is a change, not an alert
            _change(scan_id, ip, None, "host_back_up", "low", f"Host {ip} was unreachable in previous scans and is reachable again")
        # Alerts are raised only now, from the final apply, so a scan that fails or is cancelled midway cannot
        # deliver a "new port / new finding" alert for a provisional partial result.
        _raise_scan_alerts(scan_id, ip, settings, failed)
    return len(seen), new_ports, new_vulns


def ipaddress_num(ip):
    return db.ip_to_num(ip)


def _fresh(ts, s):
    """True while a sweep timestamp is within the full-sweep interval (full_sweep_days, default 30)."""
    if not ts:
        return False
    try:
        when = datetime.strptime(ts, db.ISO).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return False
    return (db.now() - when).days < int(s.get("full_sweep_days") or 30)


def _host_full_swept(ip, s):
    """True when this host was covered by a full 1-65535 sweep within the full-sweep interval."""
    row = db.one("SELECT full_sweep_at FROM hosts WHERE ip=?", (ip,)) or {}
    return _fresh(row.get("full_sweep_at"), s)


# The slow, per-service engines. They are what a repeat scan skips when nothing about the host changed
# (deep_recheck_hours), and their silence must never close a finding — so a skipped host gets this whole set
# recorded as "did not answer this scan".
_DEEP_ENGINES = _ENRICH_ENGINES | {"nuclei", "katana", "bbot_active"}


def deep_fingerprint(ports):
    """Hash of the TCP services the slow engines would probe — port, proto and the banner fields. A service or
    version string that changes produces a different fingerprint, so the host is deep-scanned again."""
    parts = sorted(f"{p.get('port')}/{p.get('proto') or 'tcp'}/{p.get('service') or ''}/"
                   f"{p.get('product') or ''}/{p.get('version') or ''}"
                   for p in ports or [] if (p.get("proto") or "tcp") == "tcp")
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16] if parts else ""


def _slow_pass_due(ip, fp, s):
    """(run the slow engines?, why-not). A host is skipped only when its service fingerprint is identical to the
    one the last deep pass was run against AND that pass is younger than deep_recheck_hours.

    Named apart from the `_deep_due()` closure inside `_worker`, which answers a different question (was a
    Nessus/OpenVAS deep scan requested for this job) — sharing the name made the module function unreachable."""
    hours = int(s.get("deep_recheck_hours") or 0)
    if hours <= 0 or not fp:
        return True, ""
    row = db.one("SELECT deep_fp, deep_at FROM hosts WHERE ip=?", (ip,)) or {}
    if (row.get("deep_fp") or "") != fp:
        return True, ""
    try:
        when = datetime.strptime(row["deep_at"], db.ISO).replace(tzinfo=timezone.utc)
    except (KeyError, ValueError, TypeError):
        return True, ""
    if db.now() - when < timedelta(hours=hours):
        return False, f"{int((db.now() - when).total_seconds() // 3600)}h old, services unchanged"
    return True, ""


DEEP_RECHECK_DAYS = 14   # what the `deep_scan_biweekly` toggle means, in days


def deep_engine_set(s):
    """The deep engines Settings selects — `nessus`, `openvas`, both, or none when it says off. The raw setting used
    to be split literally, so "off" arrived as an engine nobody recognised and the skip note read
    `Deep scan:  — skipped`."""
    val = str(s.get("deep_scan_engine") or "openvas").strip().lower()
    return {e.strip() for e in val.replace(" ", ",").split(",") if e.strip() and e.strip() not in ("off", "none", "")}


DEEP_ENGINES = {"openvas": "OpenVAS", "nessus": "Nessus"}


def deep_engine_blockers(engines, s):
    """{engine key: why it cannot run} for the engines Settings asks for. A runnable engine is absent, and so is an
    engine that was not asked for. This is the only place that knows what an engine needs, so the scan's skip note and
    the API's "you cannot ask for Nessus yet" refusal cannot drift apart from the run check.

    An engine that cannot reach or authenticate to its server is not a runnable engine: the shipped defaults leave
    `openvas_enabled=1` pointing at a host with no Greenbone credentials, and Nessus needs a URL plus either a
    user/password session or an access/secret key pair."""
    out = {}
    for e in engines:
        if e not in DEEP_ENGINES:
            out[e] = "is not a known deep engine"
        elif e == "openvas":
            if s.get("openvas_enabled") != "1":
                out[e] = "is turned off"
            elif not (s.get("openvas_host") or "").strip():
                out[e] = "has no GVM host (Connectors → OpenVAS)"
            elif not (s.get("openvas_user") and s.get("openvas_pass")):
                out[e] = "has no Greenbone credentials (Connectors → OpenVAS)"
        else:
            if s.get("nessus_enabled") != "1":
                out[e] = "is turned off"
            elif not s.get("nessus_url"):
                out[e] = "has no URL"
            elif not ((s.get("nessus_user") and s.get("nessus_pass"))
                      or (s.get("nessus_access_key") and s.get("nessus_secret_key"))):
                out[e] = "has no credentials (user/password or access/secret key)"
    return out


def deep_engines_to_run(engines, s):
    """Which of the requested deep engines the settings actually allow running: [(key, label)]. The deep phase runs
    this list and the automatic-deep rule below checks it, so the two can never disagree about whether a deep scan is
    even possible. Without this the automatic pass would spend a doomed attempt (and a `… skipped` note) on every scan
    of every seed."""
    blocked = deep_engine_blockers(engines, s)
    return [(k, DEEP_ENGINES[k]) for k in ("openvas", "nessus") if k in engines and k not in blocked]


def _auto_deep_reason(tids, s, scan_id=None, now=None):
    """Why the deep pass should run without the operator asking: `first_scan_deep` (a seed's first scan) or
    `deep_scan_biweekly` (no deep pass recorded for this seed in DEEP_RECHECK_DAYS). Returns a phrase for the scan
    message, or None to leave the scan as it is.

    None whenever no deep engine can actually run — an automatic pass against an unconfigured Nessus would add a
    "Deep scan: … skipped" note to every scan and change nothing else."""
    if not deep_engines_to_run(deep_engine_set(s), s):
        return None
    first_on, biweekly_on = s.get("first_scan_deep") == "1", s.get("deep_scan_biweekly") == "1"
    if not (first_on or biweekly_on):
        return None
    for tid in tids:
        if first_on and not db.one("""SELECT 1 FROM scans WHERE target_id=? AND status IN ('ok','error')
                                     AND (? IS NULL OR id<>?) LIMIT 1""", (tid, scan_id, scan_id)):
            return "first scan of this seed"
        if biweekly_on:
            last = (db.one("SELECT last_deep_scan_at t FROM targets WHERE id=?", (tid,)) or {}).get("t")
            if not last or str(last) < db.iso((now or db.now()) - timedelta(days=DEEP_RECHECK_DAYS)):
                return f"no deep scan of this seed in {DEEP_RECHECK_DAYS} days"
    return None


class _PhaseJob(dict):
    """A scan's status dict that also keeps a timeline of its phases (start/end per phase), so the UI and the
    status API show where the time went. Every STATUS.update(phase=...) goes through here."""
    def update(self, *a, **kw):
        ph = kw.get("phase")
        if ph and ph != self.get("phase"):
            now = time.time()
            log = self.setdefault("phase_log", [])
            if log and log[-1].get("end") is None:
                log[-1]["end"] = now
            log.append({"phase": ph, "start": now, "end": None})
            if len(log) > 400:
                del log[:100]
        super().update(*a, **kw)


# ------------------------------------------------------------------ scope guard: what active engines may touch


class Exclusions:
    """Addresses no active engine may send packets to, whatever the seed says:
      * the `scan_exclusions` setting (IPs, CIDRs, a-b ranges — e.g. a partner's block inside your announced range),
      * hosts an analyst attributed as `out-of-scope` or `third-party` in discovery-attribution review.
    Passive lookups (internet databases) are unaffected — they never touch the host."""

    def __init__(self, settings=None, attributed=None):
        self.nets, self.ranges, self.raw = [], [], []
        for tok in re.split(r"[\s,;]+", str((settings or {}).get("scan_exclusions") or "")):
            tok = tok.strip()
            if not tok:
                continue
            kind, data, _n = db.parse_scope(tok)
            if kind == "cidr":
                self.nets.append(data)
                self.raw.append(str(data))
            elif kind == "range":
                self.ranges.append((int(data[0]), int(data[1])))
                self.raw.append(tok)
            elif kind == "ip":
                self.nets.append(_ipa.ip_network(tok))
                self.raw.append(tok)
        if attributed is None:
            try:
                attributed = [r["ip"] for r in db.rows(
                    "SELECT ip FROM hosts WHERE attribution IN ('out-of-scope','third-party')")]
            except Exception:  # noqa: BLE001 - an old DB without the column simply has no attributions
                attributed = []
        self.hosts = {str(x) for x in attributed if x}

    def __bool__(self):
        return bool(self.nets or self.ranges or self.hosts)

    def excluded(self, ip):
        ip = str(ip or "").strip()
        if ip in self.hosts:
            return True
        try:
            a = _ipa.ip_address(ip)
        except ValueError:
            return False
        if any(a.version == n.version and a in n for n in self.nets):
            return True
        n = int(a)
        return a.version == 4 and any(lo <= n <= hi for lo, hi in self.ranges)

    def filter(self, ips):
        return [ip for ip in ips if not self.excluded(ip)]

    def tool_list(self, ranges=True):
        """Comma list for masscan --exclude (ranges=True: a-b ranges allowed) / naabu -eh / nmap --exclude.
        A tool that cannot take `a-b` gets the equivalent CIDRs instead — dropping the token let packets reach an
        excluded range whenever the exclusion was written as a range."""
        toks = []
        for t in self.raw:
            if ranges or "-" not in t:
                toks.append(t)
                continue
            kind, data, _n = db.parse_scope(t)
            if kind == "range":
                toks.extend(str(n) for n in _ipa.summarize_address_range(*data))
        toks += sorted(self.hosts)
        return ",".join(dict.fromkeys(toks))


_RESOLVE_CACHE = {}


def _name_resolves_to(name, ip):
    """True when DNS name `name` resolves to `ip`. A host name from rDNS or a passive database is only used to reach
    a service (SNI / virtual host) when it actually points at the scanned address — otherwise fetching by name could
    land on a different, out-of-scope machine (a CDN edge, a re-assigned record)."""
    name = str(name or "").strip().rstrip(".").lower()
    if not name or name == ip or db.parse_scope(name)[0] != "host":
        return False
    key = (name, ip)
    hit = _RESOLVE_CACHE.get(key)
    if hit is not None and time.time() - hit[1] < 600:
        return hit[0]
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(name, None)}
    except (OSError, UnicodeError):
        addrs = set()
    ok = ip in addrs
    if len(_RESOLVE_CACHE) > 5000:
        _RESOLVE_CACHE.clear()
    _RESOLVE_CACHE[key] = (ok, time.time())
    return ok


def cdn_classify(ips, s, timeout=60):
    """{ip: provider} for the IPs cdncheck places on a CDN / WAF / shared cloud edge. Those addresses front many
    tenants: a 65,535-port sweep of them measures the provider, not you, and is exactly the traffic a provider's
    abuse desk complains about — so they get the top-port sweep only and are recorded as CDN-fronted."""
    exe = sources.tool_exe("cdncheck")
    ips = [ip for ip in dict.fromkeys(ips) if db.ip_to_num(ip) is not None]
    if not exe or not ips or s.get("cdncheck_enabled", "1") != "1" or s.get("cdn_skip_full_sweep", "1") != "1":
        return {}
    out = {}
    for i in range(0, min(len(ips), 4096), 256):
        chunk = ips[i:i + 256]
        try:
            p = subprocess.run([exe, "-silent", "-resp", "-duc", "-nc", "-i", ",".join(chunk)],
                               capture_output=True, text=True, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError):
            continue
        out.update(parse_cdncheck(p.stdout))
    return out


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def parse_cdncheck(text):
    out = {}
    text = _ANSI_RE.sub("", text or "")   # cdncheck colours its output even with -silent (measured)
    for line in text.splitlines():
        m = re.match(r"^\s*(\S+)\s+\[(cdn|waf|cloud)\]\s*\[([^\]]+)\]", line)
        if m and m.group(2) in ("cdn", "waf"):
            out[m.group(1)] = m.group(3).strip()
    return out


def run_scan(target_id=None, profile=None, trigger="manual", mode="full", asset_ips=None, deep=False, policy=None):
    """Start a scan in its own background thread. Several scans can run at once (up to `max_concurrent_scans`).
    mode: full (passive → fast ports → active), fast (passive → fast ports), passive (internet databases only).
    `policy` (an easm/policy.py name: "ondemand" for a scan started by hand or a new seed, "weekly" for the
    recurring one) narrows a full scan to that policy's steps; None leaves every step Settings switches on.
    Returns the job_id, or None when the concurrency cap is reached (the caller shows 'queue is full').
    On a remote-only console the scan is queued on a scanner instead and the negative remote job id is returned."""
    if trigger != "remote":
        tid_ = int(target_id) if target_id else None
        if remote_only() or (tid_ and _bound_node(tid_)):
            return _run_remote(tid_, trigger, mode, asset_ips, deep, policy)
        if tid_ is None and db.one("SELECT 1 FROM targets WHERE enabled=1 AND scanner_id IS NOT NULL"):
            # "scan all seeds" with some seeds pinned to scanners: one scan per seed, each where it belongs
            started = [run_scan(t["id"], profile, trigger, mode, None, deep, policy)
                       for t in db.rows("SELECT id FROM targets WHERE enabled=1 ORDER BY id")]
            return next((j for j in started if j is not None), None)
    cap = int(db.get_settings().get("max_concurrent_scans") or 3)
    target_id = int(target_id) if target_id else None
    scope = db.one("SELECT label FROM targets WHERE id=?", (target_id,)) if target_id else None
    # The capacity check, the per-seed conflict check and the registration happen under ONE lock acquisition.
    # They used to be three separate steps, so two requests (or the scheduler racing a click) could both pass the
    # checks and launch the same seed twice or exceed max_concurrent_scans.
    with _JOBS_LOCK:
        running = [j for j in JOBS.values() if j.get("running")]
        if len(running) >= cap or _conflict(running, target_id):
            return None
        job = _new_job((scope or {}).get("label") if scope else "all enabled seeds", mode, target_id)
        job["asset_ips"] = list(asset_ips or [])
        job["policy"] = policy if (policy and mode == "full") else None
    th = threading.Thread(target=_worker_guarded, args=(job, target_id, profile, trigger, mode, list(asset_ips or []), bool(deep), job["policy"]), daemon=True, name=f"easm-scan-{job['job_id']}")
    try:
        th.start()
    except RuntimeError:
        job.update(running=False, phase="done", message="Could not start the scan thread")
        return None
    return job["job_id"]


def _worker_guarded(job, *args):
    """_worker's own try/finally starts only after the scan row is created; anything that fails before that
    (a locked DB on the INSERT, a bad settings value) used to leave the job 'running' forever — blocking that seed
    and a concurrency slot until restart."""
    try:
        _worker(job, *args)
    except Exception as e:  # noqa: BLE001
        msg = f"Scan failed to start: {str(e)[:200]}"
        job.update(message=msg)
        # The scan row is inserted before _worker's own try starts. Without this update a setup failure left the row
        # 'running' forever, blocking the seed and a concurrency slot until restart.
        sid = job.get("scan_id")
        if sid:
            try:
                db.get_conn().execute("UPDATE scans SET status='error', finished_at=?, message=? WHERE id=? AND status='running'",
                                      (db.iso(), msg, sid))
                db.get_conn().commit()
            except Exception:  # noqa: BLE001 - never mask the original failure
                pass
    finally:
        if job.get("running"):
            job.update(running=False, phase="done")


def retry_passive_source(failure_id):
    """Retry one failed passive provider for the one asset that originally failed."""
    row = db.one("""SELECT f.*, t.label, t.value, t.enabled
                    FROM scan_engine_failures f JOIN targets t ON t.id=f.target_id
                    WHERE f.id=? AND f.status='failed'""", (failure_id,))
    if not row or not row["enabled"]:
        return False
    c = db.get_conn()
    changed = c.execute("UPDATE scan_engine_failures SET status='retrying', attempts=attempts+1, updated_at=? WHERE id=? AND status='failed'", (db.iso(), failure_id)).rowcount
    if not changed:
        return False
    c.execute("INSERT INTO scans(target_id,scope,kind,profile,status,started_at,tool,trigger,asset_ips) VALUES (?,?, 'engine-retry','standard','running',? ,?,?,?)",
              (row["target_id"], row["label"], db.iso(), row["engine"], f"retry:{row['engine']}:{row['ip']}", json.dumps([row["ip"]])))
    scan_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    c.commit()
    def worker():
        conn = db.get_conn()
        settings = db.get_settings()
        try:
            rec = sources.passive_lookup(row["ip"], settings, sources=[row["engine"]])
            err = (rec.get("errors") or {}).get(row["engine"])
            if err:
                conn.execute("UPDATE scan_engine_failures SET status='failed',error=?,updated_at=? WHERE id=?", (str(err)[:300], db.iso(), failure_id))
                conn.execute("UPDATE scans SET status='error',finished_at=?,message=? WHERE id=?", (db.iso(), str(err)[:300], scan_id))
            else:
                if rec.get("intel"):
                    db.save_intel(conn, row["ip"], rec["intel"])
                baseline = not db.one("SELECT 1 FROM ports p JOIN hosts h ON h.ip=p.ip WHERE h.target_id=? LIMIT 1",
                                      (row["target_id"],))   # first-scan baseline is per seed
                _apply_host(scan_id, row["ip"], rec, settings, baseline, partial=True, target_id=row["target_id"])
                conn.execute("UPDATE scan_engine_failures SET status='resolved',error='',updated_at=? WHERE id=?", (db.iso(), failure_id))
                conn.execute("UPDATE scans SET status='ok',finished_at=?,ips_total=1,ips_up=1,ports_found=?,vulns_found=?,message=? WHERE id=?",
                             (db.iso(), len(rec.get("ports") or []), len(rec.get("vulns") or []), f"Retried {row['engine']} for {row['ip']}", scan_id))
            conn.commit()
        except Exception as e:  # noqa: BLE001
            conn.execute("UPDATE scan_engine_failures SET status='failed',error=?,updated_at=? WHERE id=?", (str(e)[:300], db.iso(), failure_id))
            conn.execute("UPDATE scans SET status='error',finished_at=?,message=? WHERE id=?", (db.iso(), str(e)[:300], scan_id))
            conn.commit()
    threading.Thread(target=worker, daemon=True, name=f"easm-source-retry-{failure_id}").start()
    return True


def _worker(job, *args, **kwargs):
    """Run one scan with the thread's job context set to it — every command run below (in any pool) is filed under
    this job — and restore whatever context the thread had before, so nothing leaks into later work on the thread."""
    prev = (jobctx.current(), jobctx.current_cancel())
    jobctx.set_job(job)
    jobctx.set_cancel(job.get("cancel_event"))
    try:
        return _worker_body(job, *args, **kwargs)
    finally:
        jobctx.set_job(prev[0])
        jobctx.set_cancel(prev[1])
        if job.get("scan_id"):
            threading.Thread(target=_warm_profiles, args=(job["scan_id"],), daemon=True, name="profile-warm").start()


def _warm_profiles(scan_id, cap=200):
    """After a scan: save the passive intelligence profile (RDAP, routing, InternetDB) of the hosts it measured, so the
    asset page shows it at once instead of fetching it live. Hosts with a profile younger than a day are skipped."""
    try:
        s = db.get_settings()
        have = db.intel_for(r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE last_scan_id=? AND up=1", (scan_id,)))
        c = db.get_conn()
        for r in db.rows("SELECT ip FROM hosts WHERE last_scan_id=? AND up=1 LIMIT ?", (scan_id, cap)):
            old = (have.get(r["ip"]) or {}).get("profile")
            if old and old.get("fetched_at", "") > db.iso(db.now() - timedelta(days=1)):
                continue
            prof = intel.passive_profile(r["ip"], s)
            if isinstance(prof, dict) and prof:
                db.save_intel(c, r["ip"], {"profile": prof})
                c.commit()
    except Exception:  # noqa: BLE001 - a warm-up must never surface as a scan problem
        pass


def _worker_body(job, target_id, profile, trigger, mode="full", asset_ips=None, deep=False, policy=None):
    """Pipeline worker: passive internet databases → fast port discovery → active scan (nmap -sV, nuclei,
    optional Nessus / OpenVAS deep scan). Results merge into one record per IP and land progressively; the final
    apply does the baseline diff (closed ports / fixed vulns) and raises changes + alerts.
    `job` is this scan's own status dict in JOBS; it is aliased to STATUS so the body updates only this job."""
    STATUS = job  # noqa: F841 - every STATUS.update below now writes to this job's own status
    asset_ips = sorted({str(ip).strip() for ip in (asset_ips or []) if str(ip).strip()})
    c = db.get_conn()
    c.execute("PRAGMA busy_timeout=20000")  # several scans may write at once; wait rather than fail on a locked DB
    s = db.get_settings()
    if policy:
        # the run's policy names the steps it may take: the toggles are narrowed here, so every rule below (which
        # engines ran and may close their findings, sweep stamps, deep fingerprints) follows the policy
        from . import policy as _policy
        s = _policy.effective_settings(s, _policy.get(policy))
    profile = "standard"   # one full scan every time — there is no profile choice
    if target_id:
        targets = db.rows("SELECT * FROM targets WHERE id=? AND enabled=1", (target_id,))
        scope_label = targets[0]["label"] if targets else f"target {target_id}"
        # a scoped (per-asset) scan touches only the chosen IPs — show those, not the seed's whole CIDR, so the
        # console does not read "Scanning · 10.0.0.0/27" when it is really scanning a single host in that range.
        if asset_ips:
            scope_label = ", ".join(asset_ips[:3]) + (f" +{len(asset_ips) - 3} more" if len(asset_ips) > 3 else "")
    else:
        targets = db.rows("SELECT * FROM targets WHERE enabled=1")
        scope_label = "all enabled targets"
    use_nmap = have("nmap") and s.get("nmap_enabled") == "1"
    sid = c.execute("INSERT INTO scans(target_id, scope, kind, profile, status, started_at, tool, trigger, asset_ips) VALUES (?,?,?,?, 'running', ?, ?, ?, ?)",
                    (target_id, scope_label, mode, profile, db.iso(), "nmap" if use_nmap else "passive-only", trigger, json.dumps(asset_ips or []))).lastrowid
    if policy:
        c.execute("UPDATE scans SET policy=? WHERE id=?", (policy, sid))
    c.commit()
    STATUS.update(scan_id=sid, target=scope_label, mode=mode)
    pending = STATUS.pop("_artifact_pending_ids", None) or []
    if pending:
        for aid in pending[:2000]:
            c.execute("UPDATE scan_artifacts SET scan_id=? WHERE id=? AND scan_id IS NULL", (sid, aid))
        c.commit()
    # phase selection: an explicit mode always runs its phases; "full" obeys the Settings toggles
    if mode == "passive":
        phases = ["passive"]
    elif mode == "fast":
        phases = ["passive", "fast"]
    elif mode in ("nessus", "openvas"):  # on-demand deep vuln scan; use already discovered hosts only
        phases = []
    else:
        phases = [p for p in ("passive", "fast", "active")
                  if s.get(f"{p}_enabled", "1") == "1"] or ["active"]
    notes = []
    if not use_nmap and any(p in phases for p in ("fast", "active")):
        notes.append("Nmap is unavailable or disabled; active service checks were skipped (no simulated findings created)")
    nessus_failed = False
    degraded = []     # honest-status notes: engines that failed, so this scan is not a complete measurement
    excl = Exclusions(s)
    disc_errors = []  # fast-discovery lanes that failed even after a retry
    unreliable_ips = set()   # hosts whose nmap verification failed / timed out: their silence closes nothing
    failed_by_ip = {}        # ip -> engines that ran but failed for that host (passive source error, nuclei timeout, …)
    cdn_ips = {}             # ip -> CDN / shared-edge provider (cdncheck)
    unreliable_tids = set()  # seeds whose whole active pass failed
    nuclei_failed = []       # "ip timeout|error" for hosts whose nuclei run did not complete
    nuclei_skipped_by_ip = {}  # ip -> ports nuclei gave up on inside an otherwise finished run (per-port suppression)
    nuclei_partial = []      # "ip n" for hosts whose nuclei run finished but dropped n targets
    active_seen = set()      # hosts an ACTIVE engine got an answer from in this scan (drives host-down)
    net_ran = False
    deep_ran = set()  # deep engines that completed a pass this scan — only they may close their own findings
    total_ips = total_up = total_ports = total_vulns = total_changes = 0
    try:
        if not targets:
            raise RuntimeError("No enabled target to scan. Add a target first.")
        # ---- scope sizing: expand per-IP only for SMALL targets; keep LARGE ranges unexpanded so lakhs of
        #      addresses never materialise in memory. Discovery tools (naabu/masscan/nmap) take the CIDR directly;
        #      discovered IPs are mapped back to their target by integer range, and passive is skipped above a cap.
        passive_cap = int(s.get("passive_max_ips") or 8192)
        bounds = []          # (tid, lo, hi) integer ranges for mapping a discovered IP back to its target
        small_ips, seen = [], set()
        by_target = {}       # tid -> (target, [ips] | None)   None = large/unexpanded
        scope_total = 0
        large_targets = 0
        for t in targets:
            _checkpoint(job)
            kind, _data, size = db.parse_scope(t["value"])
            scope_total += size or 0
            lo = hi = None
            if kind == "cidr":
                lo, hi = int(_data.network_address), int(_data.broadcast_address)
            elif kind == "range":
                lo, hi = int(_data[0]), int(_data[1])
            elif kind == "ip":
                n = db.ip_to_num(t["value"]); lo = hi = n
            if lo is not None:
                bounds.append((t["id"], lo, hi))
            cap = min(int(t["max_ips"] or 1024), passive_cap)
            if asset_ips:
                # scoped scan: take the requested IPs that are either known hosts or fall within this target's range
                allowed = set(asset_ips)
                # scope guard: a requested IP must lie inside THIS seed's range or be a known host attributed to
                # THIS seed. "Any known host" used to pass, so a scoped scan could reach an IP of another (or a
                # disabled / deleted) seed.
                ips = [ip for ip in sorted(allowed)
                       if (lo is not None and db.ip_to_num(ip) is not None and lo <= db.ip_to_num(ip) <= hi)
                       or db.one("SELECT 1 FROM hosts WHERE ip=? AND target_id=?", (ip, t["id"])) is not None]
                by_target[t["id"]] = (t, ips)
                small_ips.extend((t, ip) for ip in ips)
            elif (size or 0) <= cap:  # small enough to expand (passive + per-IP mapping)
                ips = []
                for ip in db.iter_scope(t["value"], cap=cap):
                    # a name can have several A records; gethostbyname returned only the first and the rest were
                    # dropped by the scope guard, so part of the seed was never scanned.
                    reals = [ip]
                    if db.ip_to_num(ip) is None:
                        try:
                            reals = sorted({ai[4][0] for ai in socket.getaddrinfo(ip, None, socket.AF_INET)})
                        except (OSError, UnicodeError):
                            reals = [ip]
                    for real in reals:
                        if (t["id"], real) not in seen:
                            seen.add((t["id"], real))
                            ips.append(real)
                            small_ips.append((t, real))
                by_target[t["id"]] = (t, ips)
            else:                 # large: don't expand — discovery runs on the value, IPs mapped by range
                by_target[t["id"]] = (t, None)
                large_targets += 1
        if large_targets:
            notes.append(f"{large_targets} large range(s): passive skipped, discovery via masscan/naabu")
        small_map = {ip: t["id"] for t, ip in small_ips}

        def tgt_of(ip):
            tid = small_map.get(ip)
            if tid is not None:
                return tid
            num = db.ip_to_num(ip)
            if num is not None:
                for btid, lo, hi in bounds:
                    if lo is not None and lo <= num <= hi:
                        return btid
            return None

        STATUS["total"] = scope_total
        # First-scan baseline is per seed: a seed with no stored ports yet captures its baseline silently. (It was
        # DB-wide, so adding a new seed to a populated install raised a "new port" alert for every one of its ports.)
        baseline_tids = {tid for tid in by_target if not db.one(
            "SELECT 1 FROM ports p JOIN hosts h ON h.ip=p.ip WHERE h.target_id=? LIMIT 1", (tid,))}
        first_baseline = bool(by_target) and baseline_tids == set(by_target)

        def fb(ip):
            return tgt_of(ip) in baseline_tids
        # Active phases run on every enabled seed and never on an excluded / out-of-scope address. (Seeds used to carry
        # an `authorized` flag as well; the operator never sets it anywhere in the console, so honouring it silently
        # reduced whole scans to passive data with no way to fix it from the UI.)
        active_by_target = {tid: (t, excl.filter(ips) if ips is not None else None) for tid, (t, ips) in by_target.items()}
        if excl and any(len(excl.filter(ips)) != len(ips) for _t, ips in by_target.values() if ips is not None):
            notes.append("excluded / out-of-scope addresses skipped by active engines")
        merged = {}  # ip -> record accumulated across every phase
        udp_probe_ips = set()  # hosts this scan sent a UDP probe at — the only ones a UDP port may be closed on
        _apply_lock = threading.Lock()  # targets scan in parallel (scan_target_workers); guards the shared `merged`

        def rec_for(ip):
            with _apply_lock:
                return merged.setdefault(ip, {"ports": [], "vulns": [], "web": [], "hostname": "", "os_guess": ""})

        def merge_into(ip, rec):
            """Thread-safe accumulate: several targets may be scanning at once."""
            with _apply_lock:
                _merge_rec(merged.setdefault(ip, {"ports": [], "vulns": [], "web": [], "hostname": "", "os_guess": ""}), rec)

        def apply_ip(ip, partial):
            """Write one IP's accumulated record down. partial=True defers close/fix diffing to the final apply.
            Uses the calling thread's own SQLite connection (db.get_conn is thread-local), so it is safe to call
            from the per-target worker pool."""
            with _apply_lock:
                r = merged.get(ip)
            if not r or not (r["ports"] or r["vulns"] or r.get("web")):
                return
            tid = tgt_of(ip)
            STATUS["target_id"] = tid
            _apply_host(sid, ip, r, s, fb(ip), partial=partial, target_id=tid)
            with _apply_lock:
                STATUS.update(found_ports=sum(len(x["ports"]) for x in merged.values()),
                              found_vulns=sum(len(x["vulns"]) for x in merged.values()))
            db.get_conn().commit()

        # ---------------- phase 1: passive — internet databases (no packets to the target) ----------------
        def _passive_pass(progress=True):
            """Internet-database lookups for the expanded addresses. Runs on the worker thread, or alongside the
            port sweep on a thread of its own (its own SQLite connection, merges under the lock)."""
            pc = db.get_conn()
            if progress:
                STATUS.update(total=len(small_ips), done=0, phase="passive · internet databases")
            errs, n_done = {}, 0
            for ip, prec in sources.passive_many([ip for _, ip in small_ips], s):
                _checkpoint(job)
                tid = tgt_of(ip)
                for srcname, _e in (prec.get("errors") or {}).items():
                    errs[srcname] = errs.get(srcname, 0) + 1
                    with _apply_lock:
                        failed_by_ip.setdefault(ip, set()).add(str(srcname).lower())
                    pc.execute("""INSERT INTO scan_engine_failures(scan_id,target_id,ip,engine,error,status,created_at,updated_at)
                                 VALUES (?,?,?,?,?,'failed',?,?) ON CONFLICT(scan_id,ip,engine) DO UPDATE SET error=excluded.error,status='failed',updated_at=excluded.updated_at""",
                               (sid, tid, ip, srcname, str(_e)[:300], db.iso(), db.iso()))
                if not (prec.get("errors") or {}):
                    # A later successful attempt clears an older outstanding failure for this provider/asset.
                    for srcname in (s.get("passive_sources") or "").split(","):
                        pc.execute("UPDATE scan_engine_failures SET status='resolved',error='',updated_at=? WHERE target_id=? AND ip=? AND engine=? AND status='failed'",
                                   (db.iso(), tid, ip, srcname.strip()))
                if prec.get("intel"):
                    db.save_intel(pc, ip, prec["intel"])
                if prec.get("ports") or prec.get("vulns") or prec.get("hostnames"):
                    merge_into(ip, prec)
                    with _apply_lock:
                        rec = merged[ip]
                        if prec.get("hostnames") and not rec.get("hostname"):
                            rec["hostname"] = prec["hostnames"][0]
                    apply_ip(ip, partial=True)
                n_done += 1
                if progress:
                    STATUS["done"] = n_done
            pc.commit()
            if errs:
                notes.append("passive: " + ", ".join(f"{k}×{v}" for k, v in errs.items()))

        # The internet-database lookups send nothing to the target and the port sweep needs nothing from them (it
        # reads the ports already stored; passive claims are never 'open'), so they run side by side and the
        # sweep no longer waits for them. Both are joined before the active phase, which verifies passive claims.
        # A domain seed's sub-domain / DNS recon joins them unless BBOT runs (BBOT feeds ports to the active phase).
        bbot_wanted = "passive" in phases and s.get("bbot_enabled", "0") == "1" and not asset_ips
        side = {"ex": None, "futs": []}
        overlap = "passive" in phases and use_nmap and "fast" in phases and bool(active_by_target)
        if overlap:
            STATUS.update(phase="passive · internet databases (alongside the port sweep)")
            side["ex"] = ThreadPoolExecutor(max_workers=2, thread_name_prefix=f"easm-side-{sid}")
            side["futs"].append(side["ex"].submit(_passive_pass, False))
        elif "passive" in phases:
            _passive_pass()

        def _join_side():
            """Wait for the side passes. Their errors (a cancel included) surface here exactly as they did when the
            passes ran inline — a passive pass that died must not be credited as having run."""
            if not side["futs"]:
                return
            if any(not f.done() for f in side["futs"]):
                STATUS.update(phase="passive · waiting for internet databases / recon")
            try:
                for f in side["futs"]:
                    f.result()
            finally:
                side["futs"] = []
                side["ex"].shutdown(wait=False, cancel_futures=True)

        # ---------------- recon: sub-domains of domain targets (intelligence only — never scanned automatically) ----------------
        passive_sources = {x.strip().lower() for x in (s.get("passive_sources") or "").split(",")}
        recon_on = (s.get("subfinder_enabled", "1") == "1" and sources.tool_exe("subfinder")) or \
                   (s.get("amass_enabled", "1") == "1" and sources.tool_exe("amass")) or "crtsh" in passive_sources

        def _recon_pass(report):
            """Name/DNS/takeover recon of the domain seeds. `report(msg)` names the current phase for the timeline."""
            for tid, (t, _ips) in by_target.items():
                _checkpoint(job)
                if t.get("kind") != "host":
                    continue
                th_emails, recs = [], []
                found = enrich.subdomains(t["value"], s, report, th_emails, recs)
                _store_subdomains(tid, found, sid)
                n_id = _store_identities(tid, sid, th_emails)
                if found:
                    notes.append(f"{len(found)} sub-domains of {t['value']}")
                if n_id:
                    notes.append(f"{n_id} e-mail identities from OSINT")
                if s.get("dnsx_enabled", "1") == "1" and sources.tool_exe("dnsx"):
                    _store_dns(tid, recs)   # every name's records, from the one dnsx pass in enrich.subdomains
                    if recs:
                        notes.append(f"{len(recs)} DNS records")
                    # subdomain-takeover check on the CNAMEs we just resolved (dangling → claimable service)
                    if s.get("takeover_enabled", "1") == "1":
                        report("subdomain-takeover check")
                        tk = takeover.detect(recs, do_http=(s.get("takeover_http", "1") == "1"), phase=report)
                        n_new = _store_takeovers(tid, sid, tk)
                        if tk:
                            notes.append(f"{len(tk)} takeover candidate(s)" + (f", {n_new} new" if n_new else ""))

        # ---------------- recon: BBOT (optional engine, off by default; passive unless bbot_active) ------
        bbot_ran = set()   # bbot_wanted is decided above, with the passive phase

        def _bbot_pass(report):
            nonlocal bbot_ran
            if not bbot_wanted:
                return
            from . import bbot_engine
            b_notes, bbot_ran, b_errors = bbot_engine.pipeline_step(
                by_target, s, excl, sid, tgt_of, merge_into, apply_ip, _store_subdomains, store_dns=_store_dns,
                phase=report, runner=_run_cancellable,
                cancel_event=STATUS.get("cancel_event"), checkpoint=lambda: _checkpoint(job))
            notes[:0] = b_notes   # lead the notes: the scan message keeps only the first few
            degraded.extend(b_errors)

        def _quiet(_m):
            return None

        if overlap and recon_on and not bbot_wanted:
            # sub-domain / DNS / takeover recon writes only its own tables: it runs beside the port sweep too
            side["futs"].append(side["ex"].submit(_recon_pass, _quiet))
        elif "passive" in phases and (recon_on or bbot_wanted):
            if recon_on and bbot_wanted:
                # The two name-harvesting passes are independent and both are dominated by external-API latency: run
                # one after the other and a passive scan of a domain pays subfinder + crt.sh (84 s measured) plus
                # BBOT's own minutes in series. Together the phase costs the slower of the two.
                STATUS.update(phase="passive recon · sub-domains + BBOT (in parallel)")
                ex = ThreadPoolExecutor(max_workers=2)
                futs = [ex.submit(_recon_pass, _quiet), ex.submit(_bbot_pass, _quiet)]
                try:
                    for f in futs:
                        try:
                            f.result()
                        except ScanCancelled:
                            raise
                        except Exception as e:  # noqa: BLE001 - one pass failing must not lose the other's results
                            degraded.append(f"passive recon: {str(e)[:120]}")
                finally:
                    # never wait for the other pass on a cancel — it may be mid-subprocess
                    ex.shutdown(wait=False, cancel_futures=True)
            else:
                rep = lambda m: STATUS.update(phase=m)
                if recon_on:
                    _recon_pass(rep)
                if bbot_wanted:
                    _bbot_pass(rep)

        discovered = {}  # ip -> set of ports found by the fast phase
        scoped = bool(asset_ips)  # a per-asset scan (from Assets / IP Addresses) scans ONLY the chosen IPs

        def _scan_val(t, ips):
            """Scan value for discovery/active. A small seed is scanned through its resolved addresses: a domain
            seed's name reaches masscan, which drops it (`_disc_cmd`), so the sweep found nothing and the scan ended
            with 0 ports and an empty domain panel. Large ranges keep their literal CIDR (ips is None)."""
            return " ".join(ips) if ips else t["value"]
        # ---------------- phase 2: fast port discovery (naabu / masscan / nmap -Pn, no -sV) ----------------
        # how many targets to scan at once (multi-seed scans used to run strictly one target at a time)
        tgt_workers = max(1, min(16, int(s.get("scan_target_workers") or 4)))
        # Discovery does not need nmap: a masscan/naabu-only install still has a port sweep. Gating this on `use_nmap`
        # made such an install report 0 hosts/0 ports with status ok.
        can_discover = use_nmap or have("masscan") or have("naabu")
        net_ran = can_discover and any(p in phases for p in ("fast", "active")) and bool(active_by_target)
        if net_ran and s.get("cdncheck_enabled", "1") == "1":
            # CDN / shared-edge addresses are classified BEFORE the sweep, so they never get a 65,535-port sweep
            pre = [ip for _t, ips in active_by_target.values() if ips for ip in ips]
            if pre:
                STATUS.update(phase=f"cdncheck · {len(pre)} address(es)")
                cdn_ips.update(cdn_classify(pre, s))
                if cdn_ips:
                    notes.append(f"{len(cdn_ips)} CDN-fronted address(es): top-port sweep only")

        def _known_tcp(tid, value):
            """TCP ports already open/unverified on this seed's hosts (re-measured every scan, see below).

            A host belongs to exactly one target_id (the IP seed usually wins), so a domain seed that resolves to the
            same address had an empty known-port set: its warm sweep omitted the high ports and its active pass could
            then count them as misses. Match the seed's value/hostname as well."""
            out = {}
            for kr in db.rows("""SELECT p.ip, p.port FROM ports p JOIN hosts h ON h.ip=p.ip
                                 WHERE (h.target_id=? OR LOWER(h.hostname)=LOWER(?)
                                        OR LOWER(h.hostname) LIKE '%.'||LOWER(?))
                                   AND p.proto='tcp' AND p.state IN ('open','unverified')""", (tid, value, value)):
                if not excl.excluded(kr["ip"]) and kr["ip"] not in cdn_ips:
                    out.setdefault(kr["ip"], set()).add(kr["port"])
            return out

        if can_discover and "fast" in phases and active_by_target:
            STATUS.update(total=max(1, len(active_by_target)), done=0, phase="fast port discovery")
            n_done = 0

            def _disc_one(tid, t, ips):
                tgt_row = db.one("SELECT last_full_sweep_at FROM targets WHERE id=?", (tid,)) or {}
                full_due = not _fresh(tgt_row.get("last_full_sweep_at"), s)
                if s.get("policy_sweep") in ("top", "full"):   # a scheduled scan's policy names its sweep
                    full_due = s["policy_sweep"] == "full"
                # "auto" leaves full_due exactly as the seed's last_full_sweep_at / full_sweep_days decided: top ports
                # this week, the full 65,535 only when due. This is the mode a million-address seed has to use.
                phase_fn = lambda m: STATUS.update(phase=m)
                cancel = STATUS.get("cancel_event")
                if ips is not None and not ips:
                    return   # every address of this seed is excluded / out of scope
                # the warm sweep always includes the ports already known open on this seed: a top-1000 sweep that
                # skipped a known high port would otherwise read as "that port closed" in a fast-mode scan
                known = _known_tcp(tid, t["value"])
                top = sorted(set(top_tcp_ports(int(s.get("warm_top_ports") or 1000))) | set(tcp_major_ports(s))
                             | {p for ps in known.values() for p in ps})
                orig_ips = by_target[tid][1]
                value = _scan_val(t, ips) if (ips is None or ips == orig_ips) else " ".join(ips)
                cdn_here = [ip for ip in (ips or []) if ip in cdn_ips]
                newcomers = []
                found = {}

                def _merge_found(f2):
                    for ip, ps in f2.items():
                        tgt_ports = found.setdefault(ip, {})
                        for p, srcs in ps.items():
                            tgt_ports.setdefault(p, set()).update(srcs)
                def _full_sweep(scope_str):
                    """All 65,535 ports. A scope of up to `full_sweep_one_stage_max` addresses (default 256, a /24) gets one
                    masscan pass over every address and port, so no host can be skipped — at 3,000 packets/s that is
                    ~22 s per address. A larger range is two-stage: a top-port sweep finds what answers, and only those
                    hosts plus the ones the seed already knows get the full sweep (a /16 in one stage would take
                    weeks). `full_sweep_live_only` = "0" sweeps every address in one stage whatever the size."""
                    n_addr = _count_addrs(scope_str)
                    try:
                        one_stage_max = max(1, int(s.get("full_sweep_one_stage_max") or 256))
                    except (TypeError, ValueError):
                        one_stage_max = 256
                    if s.get("full_sweep_live_only", "1") != "1" or n_addr <= one_stage_max:
                        _merge_found(_fast_discover(scope_str, profile, s, phase_fn, cancel_event=cancel, ports=None,
                                                    errors=disc_errors, exclude=excl, status=STATUS)[0])
                        return
                    top_found = _fast_discover(scope_str, profile, s, phase_fn, cancel_event=cancel, ports=top,
                                               errors=disc_errors, exclude=excl, status=STATUS)[0]
                    _merge_found(top_found)
                    # live = the hosts the top-port pass found answering. No separate nmap ping sweep: it only added
                    # hosts that answer ICMP yet have no common port open, many networks drop ICMP anyway, and it was
                    # one more nmap run per range for little gain.
                    live = set(top_found)
                    # A host listening only on a port outside the top list (say 30000) answers nothing in stage 1. Hosts
                    # this seed already knows — seen up by an earlier scan, or with a port claimed by Shodan / InternetDB
                    # — get the full sweep anyway, so such a host is caught once any source has ever seen it.
                    known_hosts = {r["ip"] for r in db.rows(
                        """SELECT DISTINCT h.ip FROM hosts h LEFT JOIN ports p ON p.ip=h.ip
                           WHERE (h.target_id=? OR LOWER(COALESCE(h.hostname,''))=LOWER(?))
                             AND (h.up=1 OR p.state='claimed')""", (tid, t["value"]))}
                    added = {ip for ip in known_hosts - live if tgt_of(ip) is not None}
                    live |= added
                    if live and s.get("cdncheck_enabled", "1") == "1":
                        # a large range is not expanded up-front, so the pre-sweep cdn_ips set is empty: classify the
                        # stage-1 survivors now or every CDN edge gets a 65,535-port sweep.
                        late = cdn_classify(sorted(live), s)
                        if late:
                            cdn_ips.update(late)
                            with _apply_lock:
                                notes.append(f"{len(late)} CDN-fronted address(es) found at stage 2: top-port sweep only")
                    live = sorted(ip for ip in live if ip not in cdn_ips and tgt_of(ip) is not None and not excl.excluded(ip))
                    with _apply_lock:
                        notes.append(f"full sweep: {len(live)} live host(s) of {n_addr} address(es) (answered a top port"
                                     + (f", or already known: {len(added)})" if added else ")"))
                    if live:
                        phase_fn(f"fast ports · full 65,535 sweep of {len(live)} live host(s)")
                        _merge_found(_fast_discover(" ".join(live), profile, s, phase_fn, cancel_event=cancel, ports=None,
                                                    errors=disc_errors, exclude=excl, status=STATUS)[0])

                if full_due:
                    rest = [ip for ip in (ips or []) if ip not in cdn_ips]
                    if cdn_here:
                        if rest:
                            _full_sweep(" ".join(rest))
                        _merge_found(_fast_discover(" ".join(cdn_here), profile, s, phase_fn, cancel_event=cancel, ports=top,
                                                    errors=disc_errors, exclude=excl, status=STATUS)[0])
                    else:
                        _full_sweep(value)
                else:
                    _merge_found(_fast_discover(value, profile, s, phase_fn, cancel_event=cancel, ports=top,
                                                errors=disc_errors, exclude=excl, status=STATUS)[0])
                    # a host that answers but has never had a full sweep gets one now, on just those addresses —
                    # unless it is a CDN / shared edge (classified now if it came from an unexpanded range)
                    newcomers = [ip for ip in found if not _host_full_swept(ip, s) and ip not in cdn_ips]
                    if newcomers and s.get("cdncheck_enabled", "1") == "1":
                        late = cdn_classify(newcomers, s)
                        cdn_ips.update(late)
                        newcomers = [ip for ip in newcomers if ip not in late]
                    if newcomers:
                        phase_fn(f"fast ports · full sweep of {len(newcomers)} new host(s)")
                        _merge_found(_fast_discover(" ".join(newcomers), profile, s, phase_fn, cancel_event=cancel, ports=None,
                                                    errors=disc_errors, exclude=excl)[0])
                for ip, port_sources in found.items():
                    if tgt_of(ip) is None or excl.excluded(ip):
                        continue   # scope guard: discovery output outside the seed (or excluded) is dropped
                    with _apply_lock:
                        discovered.setdefault(ip, set()).update(port_sources)
                        active_seen.add(ip)
                    merge_into(ip, {"ports": [{"port": p, "proto": "tcp", "service": "", "product": "", "version": "",
                                               "source": "+".join(sorted(srcs))} for p, srcs in port_sources.items()], "vulns": []})
                    apply_ip(ip, partial=True)
                # stamp the sweeps that ran: a full sweep stamps the seed and every non-CDN host it reached; a top
                # sweep stamps only the new hosts that were just given their full sweep above. A sweep with failed
                # lanes is not a full sweep and stamps nothing.
                if disc_errors:
                    pass
                elif full_due and found:
                    with _apply_lock:
                        for ip in found:
                            if ip not in cdn_ips:
                                db.get_conn().execute("UPDATE hosts SET full_sweep_at=? WHERE ip=?", (db.iso(), ip))
                        if not scoped:
                            db.get_conn().execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
                elif newcomers:
                    with _apply_lock:
                        for ip in newcomers:
                            db.get_conn().execute("UPDATE hosts SET full_sweep_at=? WHERE ip=?", (db.iso(), ip))
                db.get_conn().execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
                db.get_conn().commit()
            with ThreadPoolExecutor(max_workers=min(tgt_workers, max(1, len(active_by_target)))) as ex:
                futs = [ex.submit(_disc_one, tid, t, ips) for tid, (t, ips) in active_by_target.items()]
                for f in as_completed(futs):
                    _checkpoint(job)
                    f.result()   # re-raise ScanCancelled / surface a genuine error
                    n_done += 1
                    STATUS["done"] = n_done
            if disc_errors:
                degraded.append(f"discovery failed ({'; '.join(sorted(set(disc_errors))[:2])})")

        _join_side()   # the active phase verifies passive claims too, so the side passes must be in
        # ---------------- phase 3: active — service versions on the known ports, then nuclei ----------------
        if use_nmap and "active" in phases and active_by_target:
            STATUS.update(total=max(1, len(active_by_target)), done=0, phase="active scan")
            n_done = 0
            shots_left = int(s.get("screenshot_cap") or 60)
            # Per-target workers share a deep/enrich budget, so split it across the concurrent targets to keep the
            # total thread count bounded (tgt_workers × inner-workers stays near the configured deep_workers).
            inner_div = max(1, min(tgt_workers, max(1, len(active_by_target))))

            def _verify_host(ip, pset, known_p):
                """nmap one host on its own ports — one run: the ports masscan found, the ports passive sources claim,
                the ports open before and the major ports. No second "re-check" run for known ports it missed: a port
                is closed only after it is missed in port_close_misses (2) consecutive scans, which already absorbs a
                lost packet."""
                errs = []
                STATUS.update(phase=f"active scan · nmap {ip} · {len(pset)} port(s)")
                r1 = _nmap_detail(ip, pset, profile, s, lambda m: None, STATUS.get("cancel_event"), errors=errs)
                if errs:
                    with _apply_lock:
                        unreliable_ips.add(ip)
                return r1

            def _active_one(tid, t, ips):
                nonlocal n_done, shots_left
                STATUS["target_id"] = tid
                # for a large (unexpanded) range, the IPs to version-scan are the ones discovery actually found
                tips = ips if ips is not None else [ip for ip in discovered if tgt_of(ip) == tid]
                # ports already known open on this seed's hosts are re-verified every scan, even when this sweep
                # (a top-port sweep) did not reach them — a cheap rescan that catches closures. A scoped (asset) scan
                # re-verifies only its chosen hosts; excluded / out-of-scope hosts are never touched.
                known_by_ip = _known_tcp(tid, t["value"])
                if scoped:
                    known_by_ip = {ip: ps for ip, ps in known_by_ip.items() if ip in (ips or [])}
                # CDN / shared-edge addresses get the discovery sweep but never service probes / vuln scans: findings
                # there describe the provider's edge, not the tenant.
                tips = [ip for ip in dict.fromkeys(list(tips) + [ip for ip in known_by_ip if ip not in tips])
                        if ip not in cdn_ips]
                tips = excl.filter(tips)
                if "fast" in phases:
                    # Version-scan ONLY the hosts the fast phase proved have open ports — never the whole CIDR.
                    # Because the -sV pass uses -Pn, handing nmap a /24 makes it service-probe all 256 addresses
                    # (dead ones included), which is the classic sparse-subnet stall that takes hours. Restricting
                    # to the live IPs turns a /24 from ~2 h into seconds-to-minutes (masscan sweep → nmap -sV on
                    # just the open hosts/ports).
                    live_ips, psets = [], {}
                    for ip in tips:
                        _checkpoint(job)
                        pset = (set(discovered.get(ip, set())) | {p["port"] for p in merged.get(ip, {}).get("ports", [])}
                                | known_by_ip.get(ip, set()))
                        if pset:
                            live_ips.append(ip)
                            psets[ip] = pset
                    if live_ips:
                        # one nmap run per live host, each probing only its own discovered ports (+ the major and telecom
                        # set). A single run over the range's UNION of ports probed every host on every port any host
                        # had open — ~hosts × union probes instead of ~sum(ports) — so it was slower and noisier.
                        recs = {}
                        vworkers = max(1, min(8, len(live_ips)))
                        with ThreadPoolExecutor(max_workers=vworkers) as vx:
                            vfuts = [vx.submit(_verify_host, ip, psets[ip], known_by_ip.get(ip, set())) for ip in live_ips]
                            for ip_, vf in zip(live_ips, vfuts):
                                try:
                                    recs.update(vf.result() or {})
                                except ScanCancelled:
                                    raise
                                except Exception:  # noqa: BLE001 — one host's verify failing must not sink the others
                                    with _apply_lock:
                                        unreliable_ips.add(ip_)
                        tips = live_ips  # downstream nuclei / katana / web+TLS enrich touch only proven-live hosts
                    elif ips is not None and 0 < len(ips) <= 64:
                        # a small / explicitly-chosen target with nothing found in discovery: still fingerprint the
                        # requested hosts directly (top ports) — cheap, it is a handful of IPs, not a whole range.
                        errs = []
                        recs = _nmap_detail(" ".join(ips), set(), profile, s, lambda m: STATUS.update(phase=m),
                                            cancel_event=STATUS.get("cancel_event"), errors=errs)
                        with _apply_lock:
                            unreliable_ips.update(errs)
                    else:
                        recs = {}  # large range, no live hosts discovered → nothing to version-scan
                        tips = []
                else:
                    # no discovery phase requested: one profile scan discovers and fingerprints together
                    errs = []
                    recs = _run_nmap(_scan_val(t, tips) if not excl else " ".join(tips), profile,
                                     lambda m: STATUS.update(phase=m), cancel_event=STATUS.get("cancel_event"), errors=errs)
                    if errs:
                        with _apply_lock:   # the whole profile scan failed: nothing on this seed may close
                            unreliable_ips.update(tips)
                            unreliable_ips.update(known_by_ip)
                            unreliable_tids.add(tid)
                for ip, rec in recs.items():
                    if tgt_of(ip) is not None and not excl.excluded(ip):
                        if rec.get("ports"):
                            with _apply_lock:
                                active_seen.add(ip)
                        merge_into(ip, rec)
                        if ip not in tips:
                            tips.append(ip)
                # Incremental deep pass: nuclei (108-224 s/host measured), web & TLS (54-168 s) and the crawl are the
                # scan's whole cost, and on a repeat scan of an unchanged host they re-measure the same services.
                # Skip only on an identical TCP service fingerprint within deep_recheck_hours — and record the skipped
                # engines as "did not answer" so their old findings stay open instead of being closed on silence.
                slow_on = any(s.get(k, "1") == "1" for k in ("nuclei_enabled", "katana_enabled", "enrich_enabled"))
                # a light policy (daily: httpx / tlsx only) is not a deep pass: it must not stamp the fingerprint
                # that lets the next scan skip nuclei and the crawl
                slow_full = s.get("policy_sweep") is None or all(
                    s.get(k, "1") == "1" for k in ("nuclei_enabled", "katana_enabled", "enrich_enabled"))
                skip_deep = set()
                deep_hard = set()     # hosts whose slow engines did not answer at all — not a baseline to skip on
                deep_fp = {ip: deep_fingerprint((merged.get(ip) or {}).get("ports") or []) for ip in tips}
                if not deep and slow_on and int(s.get("deep_recheck_hours") or 0) > 0:
                    for ip in tips:
                        due, _why = _slow_pass_due(ip, deep_fp.get(ip) or "", s)
                        if not due:
                            skip_deep.add(ip)
                            with _apply_lock:
                                failed_by_ip.setdefault(ip, set()).update(_DEEP_ENGINES)
                    if skip_deep:
                        # Lead the notes: the scan summary keeps only the first few, and "the slow engines did not run"
                        # is the one thing an operator must not miss — without this the run reads as a clean, complete
                        # measurement (45.33.32.156's 21:35 scan showed only the BBOT notes).
                        notes[:0] = [f"{len(skip_deep)} host(s) unchanged since the last deep pass · slow engines skipped"]
                # UDP service discovery runs CONCURRENTLY with the deep TCP steps below (katana / nuclei / web+TLS).
                # UDP is the slowest, wholly-independent step, so overlapping it instead of running it afterwards
                # takes it off the critical path — the host's wall-clock becomes max(deep, udp), not deep + udp.
                udp_ex = udp_future = None
                if s.get("udp_enabled", "1") == "1" and tips:
                    udp_ex = ThreadPoolExecutor(max_workers=1)
                    udp_errs = []
                    udp_future = udp_ex.submit(_nmap_udp, " ".join(tips), s, lambda m: None, STATUS.get("cancel_event"), udp_errs)
                    # recorded before the probe returns: a host with no UDP answer produces no record, and "we asked
                    # and nothing replied" is exactly the case where closing a previously-open UDP port is justified.
                    with _apply_lock:
                        udp_probe_ips.update(tips)
                with _apply_lock:
                    n_done += 1
                    STATUS["done"] = n_done
                db.get_conn().commit()
                deep_workers = max(1, min(32, int(s.get("deep_workers") or 10) // inner_div))
                # katana: crawl live web hosts for extra endpoints (concurrent), then feed them to nuclei
                crawl_urls = {}
                if s.get("katana_enabled", "1") == "1" and sources.tool_exe("katana"):
                    web_hosts = [ip for ip in tips if ip not in skip_deep and merged.get(ip)
                                 and enrich.web_targets(merged[ip]["ports"])]
                    if web_hosts:
                        STATUS.update(total=max(1, len(web_hosts)), done=0, phase=f"crawl · katana · {len(web_hosts)} hosts · {deep_workers} workers")
                        def _crawl(ip):
                            bases = [f"{sch}://{ip}:{p}" for p, sch in enrich.web_targets(merged[ip]["ports"])]
                            return ip, enrich.katana_crawl(bases, s)
                        nc = 0
                        with ThreadPoolExecutor(max_workers=deep_workers) as ex:
                            for f in as_completed([ex.submit(_crawl, ip) for ip in web_hosts]):
                                _checkpoint(job)
                                try:
                                    ip, urls = f.result()
                                except ScanCancelled:
                                    raise
                                except Exception:  # noqa: BLE001 - one crawl failing never aborts the scan
                                    continue
                                # scope guard: only this host's own pages go on to nuclei / mirror / screenshots
                                urls = _same_host_urls(ip, urls)
                                if urls:
                                    crawl_urls[ip] = urls
                                nc += 1
                                STATUS["done"] = nc
                # nuclei, then web & TLS, as ONE per-host pipeline with the hosts in parallel. They used to be two
                # stages with a barrier between them: every host waited for the slowest host's nuclei pass before its own
                # web / TLS pass could start. Per host they still run one after the other — both at once against the same
                # host made nuclei judge it "unresponsive" and skip it. DB writes stay on this (the scan) thread.
                nuc_on = s.get("nuclei_enabled", "1") == "1"
                enr_on = s.get("enrich_enabled", "1") == "1"
                nuc_hosts = [ip for ip in tips if ip not in skip_deep and merged.get(ip)] if nuc_on else []
                enr_hosts = [ip for ip in tips if ip not in skip_deep and merged.get(ip) and (
                    enrich.web_targets(merged[ip]["ports"]) or enrich.tls_ports(merged[ip]["ports"], []))] if enr_on else []
                with _apply_lock:   # screenshot cap is shared across the parallel targets
                    shot_allow = set(enr_hosts[:max(0, shots_left)])
                    shots_left -= len(shot_allow)
                nuc_status = {ip: {} for ip in nuc_hosts}
                ports_snapshot = {ip: list(merged[ip]["ports"]) for ip in set(nuc_hosts) | set(enr_hosts)}
                rec_snapshot = {ip: dict(merged[ip], ports=ports_snapshot[ip]) for ip in enr_hosts}

                def _deep_host(ip):
                    """-> (ip, nuclei vulns | None, web/TLS record | None, web/TLS exception | None)"""
                    vulns = er = err = None
                    if ip in nuc_status:
                        try:
                            vulns = _run_nuclei(ip, ports_snapshot[ip], lambda m: None, STATUS.get("cancel_event"),
                                                crawl_urls.get(ip), nuc_status[ip])
                        except ScanCancelled:
                            raise
                        except Exception:  # noqa: BLE001 - one host failing never aborts the batch
                            vulns = []
                            nuc_status[ip]["status"] = "error"
                    if ip in rec_snapshot:
                        try:
                            er = enrich.enrich_host(ip, rec_snapshot[ip], s, profile, allow_shot=(ip in shot_allow))
                        except ScanCancelled:
                            raise
                        except Exception as e:  # noqa: BLE001
                            err = e
                    return ip, vulns, er, err

                deep_hosts = list(dict.fromkeys(nuc_hosts + enr_hosts))
                if deep_hosts:
                    workers = max(1, min(32, deep_workers))
                    STATUS.update(total=len(deep_hosts), done=0,
                                  phase=f"nuclei + web & TLS · {len(deep_hosts)} hosts · {workers} workers")
                    n_deep = 0
                    enrich_dead = {}
                    with ThreadPoolExecutor(max_workers=workers) as ex:
                        for f in as_completed([ex.submit(_deep_host, ip) for ip in deep_hosts]):
                            _checkpoint(job)
                            ip, vulns, er, err = f.result()
                            if ip in nuc_status:
                                st = nuc_status[ip].get("status")
                                if st in ("timeout", "error"):
                                    # timed out / failed is not "0 findings": its silence must not fix nuclei findings,
                                    # and a host whose slow engines never answered has no fingerprint worth skipping on.
                                    with _apply_lock:
                                        failed_by_ip.setdefault(ip, set()).add("nuclei")
                                        nuclei_failed.append(f"{ip} {st}")
                                    deep_hard.add(ip)
                                elif st == "partial":
                                    # nuclei dropped targets it judged unresponsive: its silence proves nothing about
                                    # exactly those ports, so closure is suppressed per port instead of per host.
                                    ports_ = skipped_port_set(nuc_status[ip].get("skipped") or ())
                                    with _apply_lock:
                                        nuclei_skipped_by_ip.setdefault(ip, set()).update(ports_)
                                        nuclei_partial.append(f"{ip} {len(ports_)}")
                                if vulns:
                                    merge_into(ip, {"ports": [], "vulns": vulns})
                            if err is not None:
                                notes.append(f"web/TLS {ip}: {str(err)[:60]}")
                                deep_hard.add(ip)
                                with _apply_lock:
                                    failed_by_ip.setdefault(ip, set()).update(_ENRICH_ENGINES)
                            elif er is not None:
                                if er["ports"] or er["vulns"] or er["web"]:
                                    merge_into(ip, er)
                                # The host's other engines can all return data while one of them died, and
                                # `enrich_host` still returns normally. Without this the dead engine is credited as
                                # having run, and last scan's nikto / TLS finding on this host takes an authoritative
                                # "miss" and is auto-closed on a probe that never answered.
                                dead = set(er.get("failed") or ()) & _ENRICH_ENGINES
                                if dead:
                                    with _apply_lock:
                                        failed_by_ip.setdefault(ip, set()).update(dead)
                                    for t_ in dead:
                                        enrich_dead[t_] = enrich_dead.get(t_, 0) + 1
                            apply_ip(ip, partial=True)   # DB write stays in the scan thread
                            n_deep += 1
                            STATUS["done"] = n_deep
                    if enrich_dead:
                        # One aggregated note, not one per host: the scan summary only shows the first few notes.
                        notes.append("web/TLS · " + ", ".join(f"{k} no answer on {v} host(s)" for k, v in sorted(enrich_dead.items()))
                                     + " · their findings stay open")
                # Remember what the slow engines just measured, so the next scan of an unchanged host can skip them.
                # The fingerprint is the one taken BEFORE enrich ran, so the comparison is like-for-like. A pass with
                # the slow engines switched off is not one, and a host whose nuclei or web/TLS pass never answered is
                # not a baseline either — but one that skipped a target under load still is, or the speed-up would
                # never apply to a busy host.
                hc = db.get_conn()
                for ip in tips:
                    fp = deep_fp.get(ip) or ""
                    if not fp or not slow_on or not slow_full or ip in skip_deep or ip in deep_hard:
                        continue
                    hc.execute("UPDATE hosts SET deep_fp=?, deep_at=? WHERE ip=?", (fp, db.iso(), ip))
                hc.commit()
                # page snapshots: fetch each live web service's landing page once — text hash (change detection), HTML copy,
                # favicon hash, login-form presence and the e-mail addresses printed on the page (for the seed's domains)
                if s.get("snapshot_enabled", "1") == "1":
                    # only this seed's hosts (the query used to return every host of the scan, so with several
                    # seeds in parallel each one re-snapshotted the others' services)
                    tip_set = set(tips)
                    snap_rows = [r for r in db.rows("""SELECT w.ip, w.port, w.scheme, h.hostname, h.target_id FROM web w
                                           JOIN hosts h ON h.ip=w.ip WHERE h.last_scan_id=?""", (sid,)) if r["ip"] in tip_set]
                    for r in snap_rows:   # fetch by name only when the name really points at this address
                        if r.get("hostname") and not _name_resolves_to(r["hostname"], r["ip"]):
                            r["hostname"] = None
                    if snap_rows:
                        STATUS.update(total=len(snap_rows), done=0, phase=f"page snapshots · {len(snap_rows)} service(s)")
                        snap_dir = os.path.join(os.path.dirname(db.DB_PATH), "snapshots")
                        def _domains_for(row):
                            host = (row.get("hostname") or "").lower()
                            parts = host.split(".")
                            base = ".".join(parts[-2:]) if len(parts) >= 2 else ""
                            tv = db.one("SELECT value FROM targets WHERE id=?", (row.get("target_id"),)) if row.get("target_id") else None
                            tval = (tv or {}).get("value", "").lower()
                            return {d for d in (base, tval if "." in tval and not re.match(r"^[\d.]+$", tval) else "") if d}
                        with ThreadPoolExecutor(max_workers=max(1, min(4, len(snap_rows)))) as ex:
                            sfuts = {ex.submit(enrich.page_snapshot, r["ip"], r["port"], r["scheme"] or "http", r.get("hostname"),
                                               _domains_for(r), snap_dir): r for r in snap_rows}
                            for sf in as_completed(sfuts):
                                _checkpoint(job)
                                r = sfuts[sf]
                                try:
                                    snap = sf.result()
                                except Exception:  # noqa: BLE001
                                    snap = None
                                STATUS["done"] = STATUS.get("done", 0) + 1
                                if not snap:
                                    continue
                                _store_snapshot(r, snap, sid)
                        notes.append(f"{len(snap_rows)} page snapshot(s)")

                # site mirror: follow every web service's own links (same host, HTML pages, up to 3 clicks deep and
                # mirror_pages_per_host pages), plus the pages katana found, and keep each page's HTML. Scripts, styles and
                # images are not mirrored; forms are never submitted.
                mirror_cap = int(s.get("mirror_pages_per_host") or 100)
                mirrored = []   # (ip, port, url, info) — also what the page screenshots below are taken of
                if s.get("mirror_enabled", "1") == "1":
                    mirror_dir = os.path.join(os.path.dirname(db.DB_PATH), "mirror")
                    svc_jobs = []
                    for ip_ in tips:
                        if not merged.get(ip_):
                            continue
                        hn = (db.one("SELECT hostname FROM hosts WHERE ip=?", (ip_,)) or {}).get("hostname") or ""
                        if hn and not _name_resolves_to(hn, ip_):
                            hn = ""   # a name that resolves elsewhere would mirror a different (out-of-scope) machine
                        for port_, sch_ in enrich.web_targets(merged[ip_]["ports"]):
                            svc_jobs.append((ip_, port_, f"{sch_}://{hn or ip_}:{port_}/"))
                    if svc_jobs:
                        STATUS.update(total=len(svc_jobs), done=0, phase=f"site mirror · {len(svc_jobs)} service(s)")
                        with ThreadPoolExecutor(max_workers=max(1, min(4, len(svc_jobs)))) as ex:
                            futs = {ex.submit(enrich.mirror_site, base, mirror_dir, mirror_cap): (ip_, port_) for ip_, port_, base in svc_jobs}
                            for f in as_completed(futs):
                                _checkpoint(job)
                                ip_, port_ = futs[f]
                                try:
                                    site = f.result()
                                except Exception:  # noqa: BLE001
                                    site = {}
                                mirrored += [(ip_, port_, u, inf) for u, inf in site.items()]
                                STATUS["done"] = STATUS.get("done", 0) + 1
                        mirrored_keys = {(ip_, port_, urlparse(u).path or "/") for ip_, port_, u, _ in mirrored}
                        # pages katana found that the link-following crawl did not reach
                        extra = {}
                        for ip_, urls in crawl_urls.items():
                            for u in urls:
                                pu = urlparse(u)
                                port_ = pu.port or (443 if pu.scheme == "https" else 80)
                                if (ip_, port_, pu.path or "/") in mirrored_keys or enrich._SKIP_EXT.search(pu.path or ""):
                                    continue
                                extra.setdefault(u, (ip_, port_))
                        if extra:
                            got = enrich.mirror_pages(list(extra), mirror_dir)
                            mirrored += [(extra[u][0], extra[u][1], u, inf) for u, inf in got.items()]
                        t_now = db.iso()
                        for ip_, port_, mu, mi in mirrored:
                            db.get_conn().execute("""INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id, html_path, body_hash, size, content_type)
                                                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                                                     ON CONFLICT(url) DO UPDATE SET title=COALESCE(NULLIF(excluded.title,''), page_shots.title),
                                                     status=excluded.status, html_path=excluded.html_path, body_hash=excluded.body_hash,
                                                     size=excluded.size, content_type=excluded.content_type, last_seen=excluded.last_seen,
                                                     last_scan_id=excluded.last_scan_id, ip=excluded.ip, port=excluded.port""",
                                              (mu, ip_, port_, None, mi["title"], mi["status"], t_now, t_now, sid,
                                               mi["html_path"], mi["body_hash"], mi["size"], mi["content_type"]))
                        db.get_conn().commit()
                        if mirrored:
                            notes.append(f"{len(mirrored)} page(s) mirrored")

                # page screenshots: the pages the mirror saved, so each page has its screenshot AND its HTML under one
                # URL. Per web service: the home page first, then the shallowest paths, up to page_shots_per_host.
                # Error pages are not mirrored, so they are not captured either. A service the mirror could not reach
                # falls back to the pages katana crawled on it. Never off-site links, never styles/scripts/images.
                per_host = int(s.get("page_shots_per_host") or 0)
                if per_host > 0 and s.get("screenshot_enabled", "1") == "1" and (mirrored or crawl_urls):
                    def _same_host(ip, u):
                        m = re.match(r"https?://\[?([^/\]:]+)", u)
                        return bool(m) and m.group(1) == ip
                    _NOT_PAGE = enrich._SKIP_EXT

                    def _page_rank(u):
                        pth = urlparse(u).path or "/"
                        return (pth.rstrip("/") != "", pth.count("/"), len(pth), pth)
                    by_svc = {}
                    for ip_, port_, mu, mi in mirrored:
                        if (mi.get("status") or 0) < 400 and not _NOT_PAGE.search(urlparse(mu).path or ""):
                            by_svc.setdefault((ip_, port_), []).append(mu)
                    pg_jobs = {}
                    for (ip_, _port), urls in by_svc.items():
                        pg_jobs.setdefault(ip_, []).extend(sorted(dict.fromkeys(urls), key=_page_rank)[:per_host])
                    for ip_, urls in crawl_urls.items():
                        if ip_ in pg_jobs:
                            continue
                        pick = [u for u in urls if _same_host(ip_, u) and not _NOT_PAGE.search(urlparse(u).path or "")]
                        pg_jobs[ip_] = sorted(dict.fromkeys(pick), key=_page_rank)[:per_host]
                    # A service's home page was already photographed by the web / TLS stage (httpx -ss). Reuse that
                    # file for the page row instead of launching Chrome a second time for the same page.
                    reused, t_now = 0, db.iso()
                    for ip_, urls in list(pg_jobs.items()):
                        shot_of = {w.get("port"): w for w in ((merged.get(ip_) or {}).get("web") or []) if w.get("screenshot")}
                        keep = []
                        for u in urls:
                            pu = urlparse(u)
                            port_ = pu.port or (443 if pu.scheme == "https" else 80)
                            w = shot_of.get(port_)
                            if w and (pu.path or "/") == "/" and not pu.query:
                                db.get_conn().execute("""INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id)
                                             VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET file=excluded.file,
                                             title=COALESCE(NULLIF(excluded.title,''), page_shots.title), status=excluded.status,
                                             last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id""",
                                                      (u, ip_, port_, w["screenshot"], (w.get("title") or "")[:200], w.get("status") or 0, t_now, t_now, sid))
                                reused += 1
                            else:
                                keep.append(u)
                        pg_jobs[ip_] = keep
                    if reused:
                        db.get_conn().commit()
                    pg_jobs = {ip: urls for ip, urls in pg_jobs.items() if urls}
                    if pg_jobs:
                        STATUS.update(total=len(pg_jobs), done=0, phase=f"page screenshots · {sum(map(len, pg_jobs.values()))} pages")
                        n_pg = 0
                        with ThreadPoolExecutor(max_workers=max(1, min(4, len(pg_jobs)))) as ex:
                            futs = {ex.submit(enrich.page_screenshots, ip, urls): ip for ip, urls in pg_jobs.items()}
                            for f in as_completed(futs):
                                _checkpoint(job)
                                ip = futs[f]
                                try:
                                    shots = f.result()
                                except Exception as e:  # noqa: BLE001
                                    notes.append(f"page screenshots {ip}: {str(e)[:60]}")
                                    shots = []
                                t_now = db.iso()
                                for sh in shots:   # thread-local connection (safe in the per-target worker)
                                    # same URL as the mirrored row → the shot lands on that row (HTML kept)
                                    db.get_conn().execute("""INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id)
                                                 VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET file=excluded.file,
                                                 title=COALESCE(NULLIF(excluded.title,''), page_shots.title), status=excluded.status,
                                                 last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id""",
                                              (sh["url"], ip, sh["port"], sh["file"], sh["title"], sh["status"], t_now, t_now, sid))
                                n_pg += 1
                                STATUS["done"] = n_pg
                        db.get_conn().commit()
                # join the overlapped UDP scan and merge its open ports/services
                if udp_future is not None:
                    STATUS.update(phase=f"udp scan · {len(tips)} host(s)")
                    try:
                        for ip, urec in (udp_future.result() or {}).items():
                            if tgt_of(ip) is not None and not excl.excluded(ip):
                                with _apply_lock:
                                    active_seen.add(ip)
                                merge_into(ip, urec)
                                apply_ip(ip, partial=True)
                    except ScanCancelled:
                        raise
                    except Exception as e:  # noqa: BLE001
                        notes.append(f"udp scan: {str(e)[:60]}")
                        udp_errs.extend(tips)
                    finally:
                        udp_ex.shutdown(wait=False)
                    if udp_errs:
                        # the UDP pass failed / timed out for these hosts: no UDP measurement, so no UDP closure
                        with _apply_lock:
                            udp_probe_ips.difference_update(udp_errs)
                            degraded.append(f"udp scan incomplete on {len(set(udp_errs))} host(s)")
                db.get_conn().execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
                db.get_conn().commit()
            # run the targets through a bounded pool so multi-seed scans assess several seeds at once
            with ThreadPoolExecutor(max_workers=min(tgt_workers, max(1, len(active_by_target)))) as ex:
                futs = [ex.submit(_active_one, tid, t, ips) for tid, (t, ips) in active_by_target.items()]
                for f in as_completed(futs):
                    f.result()   # surface ScanCancelled / a genuine error
        # ---------------- optional deep vulnerability scan (Nessus / OpenVAS) ----------------
        pol_deep = s.get("policy_deep")   # a scheduled scan's policy: off / due (the toggles below) / on
        if not deep and pol_deep == "on" and mode == "full" and not asset_ips and deep_engines_to_run(deep_engine_set(s), s):
            deep = True
            notes[:0] = ["Deep scan (scan policy)"]
        if not deep and mode == "full" and not asset_ips and pol_deep != "off":
            # the two Settings toggles that used to be read by nobody: a seed's first scan, and every
            # DEEP_RECHECK_DAYS after its last deep pass, run the engine without the operator clicking anything.
            reason = _auto_deep_reason(list(by_target), s, sid)
            if reason:
                deep = True
                notes[:0] = [f"Automatic deep scan ({reason})"]
        if deep or mode in ("nessus", "openvas"):
            # an explicit "deep scan · <engine>" request runs that engine, whatever the default engine setting says;
            # anything else obeys Settings → deep_scan_engine.
            engines = {mode} if mode in ("nessus", "openvas") else deep_engine_set(s)
            engines_to_run = deep_engines_to_run(engines, s)
            # the addresses the engine will assess, kept per seed so the cadence stamp lands only on seeds it
            # really covered — a whole sweep must not mark an untouched seed as deep scanned.
            hosts_by_tid = {tid: ([ip for ip in ips if db.one("SELECT 1 FROM hosts WHERE ip=? AND up=1", (ip,)) is not None]
                                  if ips is not None else
                                  [r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE up=1 AND target_id=?", (tid,))])
                            for tid, (t, ips) in active_by_target.items()}
            scoped_hosts = excl.filter(sorted({ip for ips in hosts_by_tid.values() for ip in ips}))
            kept = set(scoped_hosts)
            deep_tids = [tid for tid, ips in hosts_by_tid.items() if any(ip in kept for ip in ips)]
            if not engines_to_run:
                blocked = deep_engine_blockers(engines, s)
                why = "; ".join(f"{DEEP_ENGINES.get(k, k)} {v}" for k, v in sorted(blocked.items())) \
                    or "no engine selected in Settings (deep_scan_engine is off)"
                notes.append("Deep scan: " + why + " — skipped")
            elif not scoped_hosts:
                notes.append("Deep scan: no host in scope to assess this run")
            else:
                for engine_key, engine_label in engines_to_run:
                    STATUS.update(total=1, done=0, phase=f"{engine_label.lower()} deep vulnerability scan")
                    # the engine polls a scanner of its own for as long as a whole scan, so it gets the cancel event:
                    # a cancelled scan stops the remote task instead of running on with nobody reading its results
                    cancel = STATUS.get("cancel_event")
                    if engine_key == "openvas":
                        res, err = sources.openvas_run(s, scoped_hosts, phase=lambda m: STATUS.update(phase=m), cancel=cancel)
                    else:
                        res, err = sources.nessus_run(s, scoped_hosts, phase=lambda m: STATUS.update(phase=m), cancel=cancel)
                    if err == sources.CANCELLED:
                        raise ScanCancelled(f"{engine_label} deep scan stopped")
                    if err:
                        notes.append(f"{engine_label}: {err}")
                        if engine_key == "nessus":
                            nessus_failed = True
                    else:
                        # It completed, so it may close findings of its own — even when this run found nothing. The
                        # cadence stamp used to sit inside `if res:`, so a clean deep pass overwrote nothing and the
                        # seed stayed "due" forever: `deep_scan_biweekly` then re-ran Nessus on every single scan.
                        deep_ran.add(engine_key)
                        for tid in deep_tids:
                            c.execute("UPDATE targets SET last_deep_scan_at=? WHERE id=?", (db.iso(), tid))
                        c.commit()
                    if res:
                        n = 0
                        for ip, nrec in res.items():
                            if tgt_of(ip) is None:
                                continue
                            _merge_rec(rec_for(ip), {"ports": [{"port": p, "proto": pr, "service": "", "product": "",
                                                                 "version": "", "source": engine_key} for p, pr in sorted(nrec["ports"])],
                                                      "vulns": nrec["vulns"], "source": engine_key,
                                                      "os_guess": nrec.get("os"), "os_source": nrec.get("os_source"),
                                                      "hostname": nrec.get("hostname")})
                            apply_ip(ip, partial=True)
                            n += 1
                        STATUS["done"] = 1
                        notes.append(f"{engine_label} imported findings for {n} hosts")

        # ---------------- final apply: baseline diff (close ports, fix vulns, raise changes + alerts) ----------------
        # Only what this scan actually measured may close anything:
        #   * ports close only on hosts an active engine re-measured successfully (not excluded, nmap
        #     did not fail / time out, discovery did not fail in a fast-only scan), after N consecutive misses;
        #   * findings are fixed only by the engines that reported them, when those engines ran and did not fail for
        #     that host (a passive source that errored, a nuclei run that timed out, …), after N consecutive misses.
        final_partial = mode == "passive" or not (net_ran or deep_ran)
        close_vulns = "active" in phases or bool(deep_ran)
        # Any failed discovery lane means part of the scope was never measured; a successful nmap pass on the hosts we
        # did see cannot prove that a port on a host reached only by the failed shard is closed.
        ports_authoritative = net_ran and not disc_errors
        ran = set(deep_ran)
        passive_ips = set()
        if "passive" in phases:
            ran |= {x.strip().lower() for x in (s.get("passive_sources") or "internetdb").split(",") if x.strip()}
            ran.add("passive")
            ran |= bbot_ran   # only a BBOT run that completed may close the findings it reported
            passive_ips = {ip for _t, ip in small_ips}
        passive_names = {x.strip().lower() for x in (s.get("passive_sources") or "internetdb").split(",") if x.strip()} | {"passive"}
        if can_discover and "fast" in phases:
            choice = (s.get("tcp_discovery_engine") or "both").lower()
            chosen = {"naabu", "masscan"} if choice == "both" else {choice}
            ran |= {e for e in chosen if have(e)} or ({"nmap"} if use_nmap else set())
        if use_nmap and "active" in phases:
            ran |= {"nmap", "discovery", "active", "telecom"}
            # vulners findings are only provable by a scan that actually ran the script
            if s.get("nmap_vuln_scripts", "1") == "1":
                ran.add("nmap-vulners")
            # an engine that is not installed (or has no templates) did not run, whatever its toggle says
            if s.get("nuclei_enabled", "1") == "1" and have("nuclei") and sources.nuclei_templates():
                ran.add("nuclei")
            if s.get("enrich_enabled", "1") == "1":
                for eng in ("httpx", "tlsx", "sslscan", "testssl", "whatweb", "wafw00f", "cdncheck", "katana", "nikto"):
                    if s.get(f"{eng}_enabled", "1") == "1" and sources.tool_exe(eng):
                        ran.add(eng)
                if s.get("screenshot_enabled", "1") == "1":
                    ran.add("screenshot")

        def measured(ip):
            tid_ = tgt_of(ip)
            return (ports_authoritative and tid_ in active_by_target and tid_ not in unreliable_tids
                    and not excl.excluded(ip) and ip not in unreliable_ips)
        STATUS.update(total=max(1, len(merged)), done=0, phase="diffing against baseline")
        for i, ip in enumerate(list(merged)):
            _checkpoint(job)
            STATUS["done"] = i + 1
            r = merged[ip]
            if not (r["ports"] or r["vulns"] or r.get("web")):
                continue
            tid = tgt_of(ip)
            STATUS["target_id"] = tid
            with _apply_lock:
                probed_udp = ip in udp_probe_ips
                failed = set(failed_by_ip.get(ip, set()))
                nuc_skip = set(nuclei_skipped_by_ip.get(ip, ()))
            if ip not in passive_ips:
                failed |= passive_names   # no passive lookup for this address this scan (large range / scoped)
            if not measured(ip):
                failed |= {"nmap", "discovery", "active", "telecom", "naabu", "masscan"}
            _apply_host(sid, ip, r, s, fb(ip), partial=final_partial, target_id=tid,
                        close_vulns=close_vulns, udp_probed=probed_udp and measured(ip), ran_engines=ran,
                        close_ports=measured(ip), failed_engines=failed, nuclei_skipped=nuc_skip)
            if i % 10 == 0:
                c.commit()
        c.commit()
        if unreliable_ips:
            degraded.append(f"nmap verification incomplete on {len(unreliable_ips)} host(s) — their ports were not closed")
        if nuclei_failed:
            degraded.append(f"nuclei timed out / failed on {len(nuclei_failed)} host(s) — their findings stay open")
        if nuclei_partial:
            n_skips = sum(int(x.split()[-1]) for x in nuclei_partial)
            # leads the notes: the summary keeps only the first few, and "these ports were not re-measured" is
            # exactly the caveat that must not be pushed off the message by an informational one.
            notes[:0] = [f"nuclei gave up on {n_skips} target(s) across {len(nuclei_partial)} host(s) "
                         f"(unresponsive under load) · findings on those ports stay open"]
        # ---------------- identity: ASN + owner (whois/RDAP/routing) for every host that lacks it, so no table shows blanks ----------------
        stale = "COALESCE(identity_at,'')='' OR COALESCE(asn,'')=''"
        if by_target:
            tids = list(by_target)
            ph = ",".join("?" * len(tids))
            rows = c.execute(f"SELECT ip FROM hosts WHERE ({stale}) AND (target_id IN ({ph}) OR last_scan_id=?)", tids + [sid]).fetchall()
        else:
            rows = c.execute(f"SELECT ip FROM hosts WHERE ({stale})").fetchall()
        need = [r["ip"] for r in rows if db.ip_to_num(r["ip"]) is not None][:600]
        if need and s.get("policy_identity", "1") == "1":
            STATUS.update(total=len(need), done=0, phase=f"identity · ASN / whois · {len(need)} hosts")
            idents = {}
            for ip in need:
                idents.update(cached_call("identity", ip, 86400, lambda ip=ip: {ip: intel.identities([ip], workers=1).get(ip)}))
            for n_id, (ip, idn) in enumerate(idents.items(), 1):
                if idn:
                    c.execute("""UPDATE hosts SET asn=?, asn_holder=?, netname=?, country=?, org=?, identity_at=?, whois=? WHERE ip=?""",
                              (idn.get("asn", ""), idn.get("asn_holder", ""), idn.get("netname", ""),
                               idn.get("country", ""), idn.get("org", ""), db.iso(),
                               json.dumps(idn.get("whois") or {}), ip))
                STATUS["done"] = n_id
            c.commit()
        # ---------------- hosts in scope this authoritative scan could not reach: offline after N misses ----------------
        # Skip entirely if the scan was cancelled: a half-finished scan never reached most of its scope, so every
        # un-scanned host would be falsely marked offline. Same for an asset-level scan (it measured a handful of IPs)
        # and for a sweep whose discovery failed. A host is "seen" only when an ACTIVE engine got an answer from it —
        # an InternetDB record no longer keeps a dead host up. One silent scan is a miss; the host is marked offline
        # (and its ports closed) only after `port_close_misses` consecutive misses.
        down_tids = [tid for tid in active_by_target if tid not in baseline_tids and tid not in unreliable_tids]
        if (mode in ("full", "fast") and not asset_ips and net_ran and not disc_errors and down_tids
                and not job.get("cancel_requested")):
            ph = ",".join("?" * len(down_tids))
            need = _miss_threshold(s)
            cand = c.execute(f"SELECT ip, COALESCE(miss_count,0) mc FROM hosts WHERE up=1 AND target_id IN ({ph})", down_tids).fetchall()
            for row in cand:
                ip, mc = row["ip"], row["mc"] + 1
                if ip in active_seen or ip in unreliable_ips or excl.excluded(ip):
                    continue
                if mc < need:
                    c.execute("UPDATE hosts SET miss_count=? WHERE ip=?", (mc, ip))
                    continue
                c.execute("UPDATE hosts SET up=0, miss_count=? WHERE ip=?", (mc, ip))
                cid = _change(sid, ip, None, "host_down", "low", f"Host {ip} was reachable before but did not answer in {mc} consecutive scans")
                if s.get("alert_new_host") == "1":
                    _raise_alert("host_down", "low", ip, None, f"Host offline: {ip}", "Reachable before, unreachable now", cid)
                live = [(r_["port"], r_["proto"]) for r_ in db.rows(
                    "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))]
                # the host's ports have now been missed as often as the host itself: close them with it (UDP too,
                # and retire the findings they carried — a host that is offline has no open surface to report)
                for _ in range(need):
                    _miss_ports(sid, ip, live, s, False)
                    live = [(r_["port"], r_["proto"]) for r_ in db.rows(
                        "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))]
                    if not live:
                        break
                c.execute("UPDATE vulns SET status='fixed', miss_count=? WHERE ip=? AND status IN ('open','in-progress')",
                          (need, ip))
                c.execute("UPDATE hosts SET open_ports=0 WHERE ip=?", (ip,))
            c.commit()
        if cdn_ips:
            for ip, prov in cdn_ips.items():
                c.execute("UPDATE hosts SET cdn=? WHERE ip=?", (prov, ip))
            c.commit()
        for tid in by_target:
            c.execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
        total_ips = scope_total
        total_up = db.one("SELECT COUNT(*) n FROM hosts WHERE last_scan_id=? AND up=1", (sid,))["n"]
        total_ports = db.one("SELECT COUNT(*) n FROM ports WHERE last_scan_id=? AND state='open'", (sid,))["n"]
        # the scan summary counts the findings this scan CONFIRMED (an active engine measured them), the same definition
        # the overview and Vulnerabilities page use — passive claims are stored and shown, but not counted as findings
        total_vulns = db.one(f"SELECT COUNT(*) n FROM vulns WHERE last_scan_id=? AND {evidence.counted_sql('source')}", (sid,))["n"]
        total_changes = db.one("SELECT COUNT(*) n FROM changes WHERE scan_id=?", (sid,))["n"]
        msg = "Baseline captured" if first_baseline else f"{total_changes} change(s)"
        if job.get("cancel_requested"):
            msg = "Cancelled · " + msg
        if degraded:
            # engine failures lead the message so a partial measurement never reads as a clean run
            msg += " · DEGRADED: " + "; ".join(degraded[:3])
        if notes:
            # The list carries everything the phases reported; the summary shows the first few, which the phases put
            # in front when a note says engines did not run. One more than three, so a material note never arrives
            # alone and pushes every other caveat off the message.
            msg += " · " + " · ".join(notes[:4])
        # A deep-scan engine being unreachable/blocked (Nessus, OpenVAS) is only a hard failure when the user
        # explicitly asked for a deep-only scan. In a full/fast/passive scan the deep stage is optional, so the
        # scan still succeeds (the skip is recorded as a note) instead of the whole run turning red.
        final_status = "error" if (nessus_failed and mode in ("nessus", "openvas")) else "ok"
        c.execute("""UPDATE scans SET status=?, finished_at=?, ips_total=?, ips_up=?, ports_found=?, vulns_found=?, changes=?, message=? WHERE id=?""",
                  (final_status, db.iso(), total_ips, total_up, total_ports, total_vulns, total_changes, msg, sid))
        c.commit()
        db.backfill_os()   # the web/TLS phase learned banners the port phase never saw
        c.commit()
        STATUS.update(message=msg)
    except Exception as e:  # noqa: BLE001
        cancelled = isinstance(e, ScanCancelled)
        c.execute("UPDATE scans SET status=?, finished_at=?, message=? WHERE id=?", ("cancelled" if cancelled else "error", db.iso(), str(e)[:300], sid))
        c.commit()
        STATUS.update(message=str(e)[:300])
    finally:
        STATUS.update(running=False, phase="done")


_HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")


_store_lock = threading.Lock()


def _store_subdomains(target_id, found, scan_id=None):
    """Upsert sub-domains; when the target already had some, raise a change/alert for each NEW one (change-driven feed).

    Locked: the "did this name exist before?" read and its write must not interleave, because the recon pass and BBOT
    now store names for the same seed concurrently — unguarded, both saw a brand-new name as absent and each raised
    its own change row and alert for it."""
    with _store_lock:
        return _store_subdomains_locked(target_id, found, scan_id)


def _store_subdomains_locked(target_id, found, scan_id=None):
    c = db.get_conn()
    t = db.iso()
    had = db.one("SELECT COUNT(*) n FROM subdomains WHERE target_id=?", (target_id,))["n"]
    n_new = 0
    for f in found:
        # only a real hostname may become a sub-domain row — single characters and punctuation from a malformed
        # source response were previously stored as "subdomains"
        host = str(f.get("host") or "").strip().lower()
        if not _HOSTNAME_RE.match(host) or "." not in host:
            continue
        f = {**f, "host": host}
        existed = db.one("SELECT 1 FROM subdomains WHERE target_id=? AND host=?", (target_id, f["host"]))
        c.execute("""INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen) VALUES (?,?,?,?,?,?)
                     ON CONFLICT(target_id, host) DO UPDATE SET ips=excluded.ips, last_seen=excluded.last_seen""",
                  (target_id, f["host"], ",".join(f.get("ips") or []), f.get("source", ""), t, t))
        if not existed and had and scan_id:   # a genuinely new sub-domain appearing on an already-mapped target
            n_new += 1
            _change(scan_id, f["host"], 0, "new-subdomain", "info", f"New sub-domain discovered: {f['host']}")
    c.commit()
    return n_new


def _store_takeovers(target_id, scan_id, findings):
    """Upsert subdomain-takeover candidates; raise an alert + change for each NEW confirmed one. Returns #new."""
    c = db.get_conn()
    t = db.iso()
    n_new = 0
    for f in findings or []:
        existed = db.one("SELECT id, state FROM takeovers WHERE host=? AND cname=?", (f["host"], f["cname"]))
        c.execute("""INSERT INTO takeovers(target_id, host, cname, service, severity, status, confidence, state, evidence, first_seen, last_seen, last_scan_id)
                     VALUES (?,?,?,?,?,?,?, 'open', ?,?,?,?)
                     ON CONFLICT(host, cname) DO UPDATE SET service=excluded.service, severity=excluded.severity,
                       status=excluded.status, confidence=excluded.confidence, evidence=excluded.evidence,
                       last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id""",
                  (target_id, f["host"], f["cname"], f["service"], f["severity"], f["status"], f["confidence"],
                   f["evidence"], t, t, scan_id))
        if not existed and f.get("confidence") == "confirmed":
            n_new += 1
            _change(scan_id, f["host"], 443, "subdomain-takeover",
                    f["severity"], f"Dangling CNAME → {f['service']}: {f['evidence']}")
    c.commit()
    return n_new


def _store_dns(target_id, recs):
    c = db.get_conn()
    t = db.iso()
    for r in recs:
        c.execute("""INSERT INTO dns_records(target_id, host, type, value, first_seen, last_seen) VALUES (?,?,?,?,?,?)
                     ON CONFLICT(target_id, host, type, value) DO UPDATE SET last_seen=excluded.last_seen""",
                  (target_id, r["host"], r["type"], r["value"], t, t))
    c.commit()


def _store_snapshot(r, snap, scan_id):
    """Record one page snapshot: text-change detection, favicon hash, login-form finding, and e-mail identities."""
    c = db.get_conn()
    ip, port = r["ip"], r["port"]
    prev = db.one("SELECT body_hash FROM web WHERE ip=? AND port=?", (ip, port)) or {}
    t = db.iso()
    c.execute("""UPDATE web SET body_hash=?, favicon_hash=COALESCE(?, favicon_hash), snapshot_path=COALESCE(?, snapshot_path),
                 login_form=? WHERE ip=? AND port=?""",
              (snap["body_hash"], snap.get("favicon_hash"), snap.get("snapshot_path"), snap["login_form"], ip, port))
    if prev.get("body_hash") and prev["body_hash"] != snap["body_hash"]:
        _change(scan_id, ip, port, "web-page-changed", "info", f"Page content changed since the last scan: {snap['url']}")
    # login form: a finding that exists only while the form is there (we never submit or test credentials)
    if snap["login_form"]:
        c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, last_scan_id, category, remediation)
                     VALUES (?,?,?,?,?,?,?, 'open', ?,?,?, 'Exposure', ?)
                     ON CONFLICT(ip,port,vuln_id) DO UPDATE SET last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id,
                     status=CASE WHEN vulns.status IN ('accepted','in-progress') THEN vulns.status ELSE 'open' END""",
                  (ip, port, "web-login-form", f"Login page exposed on {snap['url']}", "info", 0, "snapshot", t, t, scan_id,
                   "Restrict the login page to trusted networks or add MFA; confirm the form is expected to be public."))
    else:
        c.execute("UPDATE vulns SET status='fixed', last_seen=? WHERE ip=? AND port=? AND vuln_id='web-login-form' AND status='open'", (t, ip, port))
    # e-mail addresses printed on the page, for the seed the host belongs to
    if snap.get("emails") and r.get("target_id"):
        for em in snap["emails"]:
            c.execute("""INSERT INTO identities(target_id, value, type, source, context, scan_id, first_seen, last_seen)
                         VALUES (?,?,'email','web page',?,?,?,?) ON CONFLICT(target_id, value, type, source) DO UPDATE SET last_seen=excluded.last_seen""",
                      (r["target_id"], em, snap["url"], scan_id, t, t))
    c.commit()


def _store_identities(target_id, scan_id, emails):
    """Record e-mail addresses that public OSINT actually returned for this domain target. Nothing is invented here —
    an address we did not harvest is simply not stored. Returns #rows written."""
    c = db.get_conn()
    t = db.iso()
    n = 0
    for e in dict.fromkeys(str(x or "").strip().lower() for x in (emails or [])):
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", e):
            continue
        c.execute("""INSERT INTO identities(target_id, value, type, source, context, scan_id, first_seen, last_seen)
                     VALUES (?,?,'Email address','theHarvester OSINT','',?, ?, ?)
                     ON CONFLICT(target_id, value, type, source) DO UPDATE SET last_seen=excluded.last_seen, scan_id=excluded.scan_id""",
                  (target_id, e, scan_id, t, t))
        n += 1
    c.commit()
    return n


def accept_baseline():
    """Mark the whole current state as the accepted baseline (clears 'new' status on everything)."""
    c = db.get_conn()
    c.execute("UPDATE ports SET baselined=1 WHERE state='open'")
    c.execute("UPDATE vulns SET baselined=1 WHERE status='open'")
    c.commit()


def due_targets(now=None):
    """Seeds whose own repeat interval has elapsed since their last scan ATTEMPT (finished, failed or cancelled).

    Keyed on the latest scans.started_at as well as targets.last_scan_at: a scan that errors before any phase stamps
    last_scan_at used to make the seed "due" again on the very next 60 s tick — a failing seed was relaunched every
    minute, forever."""
    now = now or db.now()
    weekly = db.get_settings().get("weekly_scan_enabled") == "1"
    out = []
    for t in db.rows("""SELECT t.*, (SELECT MAX(s.started_at) FROM scans s WHERE s.target_id=t.id) last_attempt
                        FROM targets t WHERE t.enabled=1 AND (t.schedule_minutes>0 OR ?) ORDER BY t.id""", (1 if weekly else 0,)):
        # a seed's own repeat interval wins; with the weekly schedule on, every other seed repeats every 7 days
        minutes = int(t["schedule_minutes"] or 0) or 7 * 1440
        last = max([x for x in (t.get("last_scan_at"), t.get("last_attempt")) if x] or [""])
        if not last or last < db.iso(now - timedelta(minutes=minutes)):
            out.append(t)
    return out


def scheduler_tick(now=None):
    """One scheduler pass. Returns the job ids started. A seed that is already being scanned (by itself or by an
    all-seeds job) is skipped — it no longer stops the pass, which used to starve every seed after it — and the
    pass stops only when the concurrency cap is reached."""
    s = db.get_settings()
    try:
        on = int(s.get("auto_scan_minutes") or 0) > 0 or s.get("weekly_scan_enabled") == "1"
    except (TypeError, ValueError):
        on = s.get("weekly_scan_enabled") == "1"
    if not on:
        return []
    cap = int(s.get("max_concurrent_scans") or 3)
    started = []
    from . import policy   # lazy: policy imports scanner for the full-sweep freshness rule
    for t in due_targets(now):
        # every recurring run gets the weekly policy
        jid = run_scan(t["id"], trigger="scheduled", policy=policy.cadence_for(t, s, now))
        if jid is not None:
            started.append(jid)
            continue
        if sum(1 for j in jobs_snapshot() if j.get("running")) >= cap:
            break   # queue full — the rest stay due and go on a later tick
    return started


_SCHED = {"started": False}


def start_scheduler():
    """Start the background scheduler once per process (a second startup event — reload, tests — must not run two
    loops that race each other for the same due seeds)."""
    with _JOBS_LOCK:
        if _SCHED["started"]:
            return
        _SCHED["started"] = True

    def refresh_nuclei_templates():
        """nuclei's detection content is baked into the image at build time and goes stale: new CVE templates land
        every week. Refresh it once at start-up (after a delay) and then every `nuclei_template_days` (default 7)."""
        if not have("nuclei") or db.get_settings().get("nuclei_template_update", "1") != "1":
            return
        try:
            p = subprocess.run(["nuclei", "-update-templates", "-silent"], capture_output=True, text=True, timeout=900,
                               stdin=subprocess.DEVNULL)
            logging.getLogger("easm.scheduler").info("nuclei templates refreshed rc=%s", p.returncode)
        except Exception:  # noqa: BLE001 - offline scanners keep the templates they have
            logging.getLogger("easm.scheduler").exception("nuclei template refresh failed")

    def loop():
        last_backup = 0.0
        last_templates = time.time() - 6.9 * 86400   # first refresh ~2 hours after start-up, not on every restart
        while True:
            time.sleep(60)
            try:
                scheduler_tick()
            except Exception:  # noqa: BLE001 - the loop must survive, but a failure is logged, not hidden
                logging.getLogger("easm.scheduler").exception("scheduler tick failed")
            try:
                days = max(1, int(db.get_settings().get("nuclei_template_days") or 7))
            except (TypeError, ValueError):
                days = 7
            if time.time() - last_templates >= days * 86400 and not any_running():
                last_templates = time.time()
                threading.Thread(target=refresh_nuclei_templates, daemon=True, name="nuclei-template-refresh").start()
            # one consistent database backup a day; a failed backup is logged and retried on the next tick
            if time.time() - last_backup >= 86400:
                try:
                    db.backup_database()
                    last_backup = time.time()
                except Exception:  # noqa: BLE001
                    logging.getLogger("easm.scheduler").exception("database backup failed")
    threading.Thread(target=loop, daemon=True, name="easm-scheduler").start()


# ------------------------------------------------------------------ Scan Policies: what each step will run
def command_preview(pol, s=None):
    """{step: [{tool, cmd, kind, note}]} — the commands a scan under this policy runs, built by the SAME builders the
    pipeline calls (_disc_cmd, _ping_cmd, _nmap_detail_cmd, _nmap_udp_cmd, nuclei_cmd) with the policy's effective
    settings, against documentation-range example targets. The web / TLS / crawl commands mirror easm/enrich.py.
    kind: "cmd" = a process the scanner starts, "http" = an API call (no packets to the target)."""
    from . import policy as _policy
    s = _policy.effective_settings(dict(s or db.get_settings()), pol)
    rng, host, url = "198.51.100.0/24", "198.51.100.10", "https://198.51.100.10:443"
    top = f"<top-{s.get('warm_top_ports') or 1000}+major+known-open-ports>"
    rate = max(100, int(s.get("fast_rate") or 3000))
    engines = pol.get("engines") or []
    per = max(100, rate // max(1, len(engines)))
    out = {}

    def add(step, tool, cmd, note="", kind="cmd"):
        out.setdefault(step, []).append({"tool": tool, "cmd": cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd),
                                         "kind": kind, "note": note})
    passive = set(pol.get("passive") or [])
    if "internetdb" in passive:
        add("passive", "internetdb", f"GET https://internetdb.shodan.io/{host}", "ports, CVEs and names Shodan already recorded", "http")
    if "crtsh" in passive:
        add("passive", "crtsh", "GET https://crt.sh/?q=%25.example.com&output=json", "certificate-transparency names", "http")
    if "reputation" in passive:
        feeds = [_policy.REPUTATION_LABEL[t] for t in _policy.REPUTATION_TOKENS if t in (pol.get("reputation_feeds") or [])]
        add("passive", "reputation", f"GET {' / '.join(feeds) or 'no feed chosen'} for {host}",
            "only the chosen feeds that have a key or keyless access", "http")
    if "subfinder" in passive:
        add("passive", "subfinder", ["subfinder", "-d", "example.com", "-silent", "-timeout", "20", "-max-time", "2"], "domain seeds only")
    if "dnsx" in passive:
        add("passive", "dnsx", ["dnsx", "-silent", "-json", "-a", "-resp", "-retry", "1"], "names on stdin")
    if "takeover" in passive:
        add("passive", "takeover", "resolve each sub-domain's CNAME and match it against known takeover fingerprints", "", "http")
    if "osint" in passive:
        srcs = [_policy.OSINT_LABEL[t] for t in _policy.OSINT_SOURCES if t in (pol.get("osint_sources") or [])]
        add("passive", "osint", f"GET {' · '.join(srcs) or 'no source chosen'} for example.com", "domain seeds only; keyed sources need their key", "http")
    if pol.get("ports") != "off" and engines:
        full = pol["ports"] == "full"
        if full:
            one_max = s.get("full_sweep_one_stage_max") or "256"
            for e in engines:
                add("ports", e, _disc_cmd(e, rng, True, None, per),
                    f"one pass: all 65,535 ports on every address (a range of up to {one_max} addresses — this /24 is 256)")
            if s.get("full_sweep_live_only", "1") == "1":
                add("ports", " + ".join(engines), f"a range larger than {one_max} addresses: two stages — top ports across the "
                    "range, then all 65,535 ports on the hosts that answered plus the hosts the seed already knows",
                    "larger ranges only", "http")
        else:
            for e in engines:
                add("ports", e, _disc_cmd(e, rng, full, None if full else top, per), "all 65,535 ports" if full else "top ports")
            if pol["ports"] == "auto":
                add("ports", "nmap + " + " + ".join(engines), "when this seed's full sweep is due (Settings → full sweep days): the "
                    "two-stage full sweep instead — top ports across the range, then all 65,535 ports on the hosts that answered or are already known",
                    "full sweep when due", "http")
    if pol.get("verify"):
        add("verify", "nmap", _nmap_detail_cmd(host, [22, 80, 443], "standard", s), "on the ports discovery found (example: 22, 80, 443)")
    if pol.get("udp"):
        add("udp", "nmap", _nmap_udp_cmd(host, s)[0], "major UDP services")
    if pol.get("katana"):
        add("katana", "katana", ["katana", "-list", "<web-urls.txt>", "-silent", "-jc", "-d", "2", "-c", "10", "-timeout", "10", "-rl", "80"])
    if pol.get("nuclei"):
        add("nuclei", "nuclei", nuclei_cmd("<web-urls+crawled-pages.txt>", "<findings.jsonl>"), "web pass · non-intrusive templates")
        add("nuclei", "nuclei", nuclei_cmd("<ip:port of the other services.txt>", "<findings.jsonl>", "network"),
            "network pass · SSH / FTP / SMTP / TLS templates only")
    web = {
        "httpx": ["httpx", "-silent", "-json", "-irh", "-title", "-sc", "-server", "-td", "-cdn", "-fr", "-timeout", "8", "-retries", "1", "-rl", "40"],
        "tlsx": ["tlsx", "-u", f"{host}:443", "-json", "-silent", "-tv", "-cipher", "-ex", "-ss", "-mm", "-timeout", "8", "-retry", "1"],
        "sslscan": ["sslscan", "--no-colour", "--no-failed", "--xml=-", f"{host}:443"],
        "testssl": ["testssl", "--fast", "--quiet", "--warnings", "off", "--jsonfile-pretty", "<report.json>", f"{host}:443"],
        "nikto": ["nikto", "-h", url, "-maxtime", "40s", "-Tuning", "123bde", "-nointeractive", "-ask", "no", "-Format", "json", "-o", "<report.json>"],
        "whatweb": ["whatweb", "--log-json=-", "--no-errors", "-a", "1", url],
        "wafw00f": ["wafw00f", "-a", "-o", "-", url],
    }
    for t in pol.get("web") or []:
        if t in web:
            add("web", t, web[t], {"httpx": "web URLs on stdin", "nikto": "first two web ports of each host"}.get(t, ""))
    if pol.get("mirror"):
        add("mirror", "httpx", ["httpx", "-silent", "-json", "-ss", "-system-chrome", "-esb", "-srd", "<screenshots-dir>", "-st", "12", "-sid", "1",
                                "-no-screenshot-full-page", "-timeout", "12", "-retries", "0", "-rl", "20"], "screenshot of each web page")
    if pol.get("identity"):
        add("identity", "rdap", f"GET https://rdap.org/ip/{host} · RIPEstat routing for the ASN", "owner / ASN / country", "http")
    if pol.get("bbot"):
        add("bbot", "bbot", ["bbot", "-t", "example.com", "-rf", "passive", "--json"], "only when Settings → BBOT is on")
    if pol.get("deep") != "off":
        add("deep", (s.get("deep_scan_engine") or "nessus").split(",")[0],
            "Nessus / OpenVAS REST API: create a scan for the live hosts, launch it, poll, import the results",
            "every run" if pol.get("deep") == "on" else "when due (first scan / every 14 days)", "http")
    return out
