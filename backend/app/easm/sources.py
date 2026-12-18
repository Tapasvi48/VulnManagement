"""EASM sources — passive internet databases, tool detection, and external scanner integrations.

Three jobs, all fail-soft (a missing tool / bad key / unreachable server returns an error string or [] and the scan
carries on):

1. **Passive internet databases** — nothing is ever sent to the target; only the IP or host name is sent to a public
   database, so results come back in milliseconds:
     Shodan InternetDB  https://internetdb.shodan.io/{ip}   keyless (default)
     crt.sh             certificate transparency             keyless, host targets only
   Open ports / CVEs found here are seeded into the results *before* any packet hits the target.

2. **Tool detection** — which engines are installed (nmap, naabu, masscan, httpx, nuclei, amass, subfinder,
   theHarvester, testssl.sh, sslscan, nikto, WhatWeb) plus a short version banner. Shown on the
   Settings page as the integrations grid.

3. **Integrations**
   * Nessus — REST API (default https://<nessus>:8834). Works with **Nessus Community / Essentials** today and with
     **Professional / Expert** when a licence is added: same API, key or user auth, templates + policies, launch,
     poll, import. The feed/edition is reported so you can see which one you are on.
   * OpenVAS / Greenbone — GMP over OSP against a scanner daemon you run yourself (see openvas_run).
"""
import hashlib
import os
import re
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import db
from .cache import cached_call, peek

# A deep engine that stopped because the operator cancelled its scan. The worker turns this into a ScanCancelled, so
# a cancelled pass never reads as "the engine ran and found nothing" (which would close previous findings).
CANCELLED = "cancelled by user"

# ------------------------------------------------------------------ tool catalogue
TOOLS = [
    {"key": "nmap", "label": "nmap", "bins": ["nmap"], "cat": "discovery", "what": "Port scan, service/version, safe scripts", "wired": "Active phase"},
    {"key": "naabu", "label": "naabu", "bins": ["naabu"], "cat": "discovery", "what": "Very fast port discovery (ProjectDiscovery)", "wired": "Fast phase"},
    {"key": "masscan", "label": "masscan", "bins": ["masscan"], "cat": "discovery", "what": "Large-range fast port scan (needs root)", "wired": "Fast phase"},
    {"key": "nuclei", "label": "nuclei", "bins": ["nuclei"], "cat": "active", "what": "Template web-vuln scan (non-intrusive only)", "wired": "Active phase"},
    {"key": "httpx", "label": "httpx", "bins": ["httpx"], "cat": "web", "what": "Web probe, tech and header fingerprinting", "must_match": "current version", "wired": "Web apps"},
    {"key": "amass", "label": "OWASP Amass", "bins": ["amass"], "cat": "recon", "what": "Passive subdomain enumeration (OWASP)", "wired": "Domain targets"},
    {"key": "bbot", "label": "BBOT", "bins": ["bbot"], "cat": "recon", "what": "Recursive OSINT/recon engine (blacklanternsecurity); passive modules unless active modules are enabled", "wired": "Passive / recon phase"},
    {"key": "subfinder", "label": "subfinder", "bins": ["subfinder"], "cat": "recon", "what": "Passive subdomain discovery", "wired": "Domain targets"},
    {"key": "theharvester", "label": "theHarvester", "bins": ["theHarvester", "theharvester"], "cat": "recon", "what": "OSINT harvest: mail, domains, hosts", "wired": "Domain targets"},
    {"key": "testssl", "label": "testssl.sh", "bins": ["testssl.sh", "testssl"], "cat": "web", "what": "Fast TLS protocol and cipher checks", "wired": "TLS audit"},
    {"key": "sslscan", "label": "sslscan", "bins": ["sslscan"], "cat": "web", "what": "Protocol and cipher audit, Heartbleed", "wired": "TLS grade"},
    {"key": "nikto", "label": "nikto", "bins": ["nikto"], "cat": "active", "what": "Bounded web-server misconfiguration checks", "wired": "Web & TLS phase"},
    {"key": "tlsx", "label": "tlsx", "bins": ["tlsx"], "cat": "web", "what": "Certificate and TLS-version grabber", "wired": "TLS grade"},
    {"key": "dnsx", "label": "dnsx", "bins": ["dnsx"], "cat": "recon", "what": "Fast DNS resolution", "must_match": "current version", "wired": "Domain targets"},
    {"key": "asnmap", "label": "asnmap", "bins": ["asnmap"], "cat": "recon", "what": "Map an ASN / org to its network ranges", "wired": "Seed expansion"},
    {"key": "katana", "label": "katana", "bins": ["katana"], "cat": "web", "what": "Web crawler and endpoint discovery", "wired": "Crawl phase"},
    {"key": "whatweb", "label": "WhatWeb", "bins": ["whatweb"], "cat": "web", "what": "Web technology fingerprinting", "wired": "Web enrich (if installed)"},
    {"key": "wafw00f", "label": "wafw00f", "bins": ["wafw00f"], "cat": "web", "what": "WAF fingerprinting", "wired": "Web enrich (if installed)"},
    {"key": "cdncheck", "label": "cdncheck", "bins": ["cdncheck"], "cat": "recon", "what": "CDN / WAF / cloud classification", "wired": "Web enrich (if installed)"},
    {"key": "gau", "label": "gau", "bins": ["gau"], "cat": "recon", "what": "Known-URL archive lookup (Wayback, CommonCrawl, OTX, urlscan)", "wired": "Domain targets"},
    {"key": "mapcidr", "label": "mapcidr", "bins": ["mapcidr"], "cat": "discovery", "what": "Slice a large CIDR/range into shards so discovery parallelises", "wired": "Fast phase (large ranges)"},
]
_TOOL_CACHE = {"at": 0, "data": None}
_TOOL_LOCK = threading.Lock()


_BIN_DIRS = ["/opt/homebrew/bin", "/usr/local/bin", os.path.expanduser("~/go/bin"), os.path.expanduser("~/.local/bin"), "/usr/bin"]


def _is_ver(l):
    """A line that states a version: 'Foo version 1.2', 'Current Version: v1.2.3', 'Nikto 2.6.1', or a bare 'v5.1.1'."""
    if not l or l[0] in "-[" or "usage" in l.lower():
        return False
    return bool(re.search(r"(?i)\bversion\b\W{0,3}v?\d+\.\d+", l) or re.fullmatch(r"v?\d+(\.\d+)+", l)
                or re.match(r"^[A-Za-z][\w.]{1,20}\s+v?\d+\.\d+(\.\d+)*\b", l))


def _version_banner(path):
    """The line of `<tool> -version` / `--version` that actually states a version (some tools print ASCII art or help first)."""
    token = ""
    for flag in ("-version", "--version", "-V", "-v", "-Version"):
        try:
            # stdin=DEVNULL: several scanners (naabu -v, httpx, dnsx) read targets from stdin when given no target, so an
            # inherited stdin made the probe sit until its timeout — five flags x 8s per tool, under the global tool lock,
            # which is what left Settings blank for minutes after a restart while a scan was running.
            p = subprocess.run([path, flag], capture_output=True, text=True, timeout=4, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            continue
        except (OSError, subprocess.SubprocessError):
            return ""
        raw = re.sub(r"\x1b?\[[0-9;]*m", "", (p.stdout or "") + "\n" + (p.stderr or ""))
        lines = [re.sub(r"^\[?(INF|WRN|ERR)\]?\s*", "", l.strip().strip("* ")) for l in raw.splitlines() if l.strip()]
        hit = next((l for l in lines if _is_ver(l)), "")
        if hit:
            return hit[:90]
        m = re.search(r"\bv\d+\.\d+\.\d+\b", raw)  # banner art with the version tacked on (tlsx)
        token = token or (m.group(0) if m else "")
    return token


def _candidates(bins):
    seen, out = set(), []
    for b in bins:
        for d in _BIN_DIRS:  # Homebrew / Go first, so a same-named Python script earlier on PATH cannot shadow the real tool
            c = os.path.join(d, b)
            if c not in seen and os.path.isfile(c) and os.access(c, os.X_OK):
                seen.add(c)
                out.append(c)
        w = shutil.which(b)
        if w and w not in seen:
            seen.add(w)
            out.append(w)
    return out


def _resolve(t):
    """(path, version) of the first candidate that really is this tool, else ('', '')."""
    for path in _candidates(t["bins"]):
        ver = _version_banner(path)
        if t.get("must_match") and t["must_match"] not in ver.lower():
            continue  # e.g. the Python httpx CLI, not ProjectDiscovery's
        return path, ver
    return "", ""


def tool_status(force=False):
    """{key: {label, cat, what, wired, found, path, version}} for the integrations grid. Cached for an hour: the tool
    set only changes when the image is rebuilt (which restarts the process), and `force` re-reads it on demand.
    Each probe runs `<tool> --version`; run one after another they cost ~8s cold, so they run concurrently."""
    with _TOOL_LOCK:
        if not force and _TOOL_CACHE["data"] and time.time() - _TOOL_CACHE["at"] < 3600:
            return _TOOL_CACHE["data"]
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=12) as ex:
            resolved = list(ex.map(_resolve, TOOLS))
        out = {}
        for t, (path, ver) in zip(TOOLS, resolved):
            out[t["key"]] = {"label": t["label"], "cat": t["cat"], "what": t["what"], "wired": t.get("wired", ""),
                             "found": bool(path), "path": path, "version": ver}
        _TOOL_CACHE.update(at=time.time(), data=out)
        return out


def tool_exe(key):
    """Absolute path of an installed engine, or None."""
    t = tool_status().get(key) or {}
    return t.get("path") or None


def have(tool):
    return shutil.which(tool) is not None


def nuclei_templates():
    """nuclei's template directory, or "" when there is none. The nuclei binary ships without its detection
    content (it is a separate download), and with no templates every run exits rc=1 saying
    "no templates provided for scan" — measured in the scan image. That is invisible in the product because zero
    findings and a clean host look identical, so the engine's status is checked, not assumed."""
    for cand in (os.environ.get("NUCLEI_TEMPLATES_DIR"),
                 os.path.expanduser("~/.local/nuclei-templates"),
                 os.path.expanduser("~/nuclei-templates"),
                 "/root/.local/nuclei-templates", "/root/nuclei-templates"):
        if cand and os.path.isdir(cand):
            return cand
    return ""


# ------------------------------------------------------------------ HTTP helpers (one keep-alive session per thread)
_tls = threading.local()


_HOST_GW = None


def host_url(url):
    """Rewrite a loopback host (localhost / 127.0.0.1 / ::1) to host.docker.internal when running inside a
    container, so a service the user runs on the Docker *host* (e.g. Nessus on localhost:8834) is reachable.
    No-op when host.docker.internal does not resolve (not in Docker Desktop) or the host is already non-loopback."""
    global _HOST_GW
    import socket
    url = (url or "").strip()
    m = re.match(r"^(https?://)(127\.0\.0\.1|localhost|\[::1\]|::1)(:\d+)?(/.*)?$", url, re.I)
    if not m:
        return url
    if _HOST_GW is None:
        try:
            socket.getaddrinfo("host.docker.internal", None)
            _HOST_GW = "host.docker.internal"
        except OSError:
            _HOST_GW = ""
    if not _HOST_GW:
        return url
    return f"{m.group(1)}{_HOST_GW}{m.group(3) or ''}{m.group(4) or ''}"


def _session():
    if getattr(_tls, "s", None) is None:
        import requests
        _tls.s = requests.Session()
        _tls.s.headers["User-Agent"] = "EASM-attack-surface"
    return _tls.s


def _get(url, timeout=12, headers=None, auth=None, retries=3):
    """GET JSON with small retries. Returns (data, error)."""
    last = ""
    for attempt in range(retries):
        try:
            r = _session().get(url, timeout=timeout, headers=headers or {}, auth=auth)
        except Exception as e:  # noqa: BLE001
            last = str(e)[:200]
            time.sleep(0.8 * (attempt + 1))
            continue
        if r.status_code == 404:
            return {}, None
        if r.status_code in (502, 503, 504):
            # the free aggregators' own front ends drop requests under load — crt.sh answers 502 from its nginx for
            # minutes at a stretch and Internet Archive 503s — so a blip must not read as a dead connector.
            last = f"HTTP {r.status_code}"
            time.sleep(min(4, 2 ** attempt))
            continue
        if r.status_code == 429:
            last = "rate limited"
            time.sleep(min(4, 2 ** attempt))   # cap backoff so a rate-limited source can't stall the passive phase
            continue
        if r.status_code >= 400:
            return None, f"HTTP {r.status_code}: {r.text[:160]}"
        try:
            return r.json(), None
        except ValueError:
            return None, "non-JSON response"
    return None, last or "request failed"


def _post(url, data=None, timeout=12, headers=None, retries=3):
    """Form-encoded POST JSON with the same retry/status handling as _get. Returns (data, error)."""
    last = ""
    for attempt in range(retries):
        try:
            r = _session().post(url, data=data or {}, timeout=timeout, headers=headers or {})
        except Exception as e:  # noqa: BLE001
            last = str(e)[:200]
            time.sleep(0.8 * (attempt + 1))
            continue
        if r.status_code == 404:
            return {}, None
        if r.status_code == 429:
            last = "rate limited"
            time.sleep(min(4, 2 ** attempt))   # cap backoff so a rate-limited source can't stall the passive phase
            continue
        if r.status_code >= 400:
            return None, f"HTTP {r.status_code}: {r.text[:160]}"
        try:
            return r.json(), None
        except ValueError:
            return None, "non-JSON response"
    return None, last or "request failed"


# ------------------------------------------------------------------ passive internet databases
_IDB_COOLDOWN = {"until": 0.0}


def internetdb(ip):
    """Shodan InternetDB — keyless. Returns ({ports, vulns, cpes, hostnames, tags}, err). {} means 'not seen'.
    A 403/429 means we are rate-limited: back off for 6 h instead of hammering the endpoint on every scan."""
    if time.time() < _IDB_COOLDOWN["until"]:
        return None, "InternetDB rate-limited — backing off, using cached data only"
    try:
        r = _session().get(f"https://internetdb.shodan.io/{ip}", timeout=10)
    except Exception as e:  # noqa: BLE001
        return None, str(e)[:200]
    if r.status_code in (403, 429):
        _IDB_COOLDOWN["until"] = time.time() + 6 * 3600
        return None, f"InternetDB HTTP {r.status_code} — rate-limited, backing off 6 h"
    if r.status_code == 404:
        return {}, None
    if r.status_code >= 400:
        return None, f"HTTP {r.status_code}"
    try:
        return r.json() or {}, None
    except ValueError:
        return None, "InternetDB returned non-JSON"


def crtsh_names(host, limit=5):
    """crt.sh certificate-transparency names for a domain (keyless). Returns sorted names."""
    data, err = _get(f"https://crt.sh/?q=%25.{host}&output=json", timeout=20, retries=2)
    if err or not isinstance(data, list):
        return []
    names = set()
    for row in data:
        for n in str(row.get("name_value") or "").splitlines():
            n = n.strip().lower().lstrip("*.")
            if n.endswith(host.lower()) and re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", n):
                names.add(n)
    return sorted(names)[:limit]


def virustotal_ip(ip, key):
    """VirusTotal IP report (v3 API, needs a free key). Returns ({verdict counts, reputation, flagging engines, network,
    owner, tags, community votes}, err) — passive only: VirusTotal is asked about the address, the address is never touched."""
    data, err = _get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", timeout=15, retries=2,
                     headers={"x-apikey": key})
    if err or not isinstance(data, dict):
        return None, err or "no data"
    a = (data.get("data") or {}).get("attributes") or {}
    stats = a.get("last_analysis_stats") or {}
    flagged = [{"engine": eng, "category": res.get("category"), "result": res.get("result")}
               for eng, res in (a.get("last_analysis_results") or {}).items()
               if isinstance(res, dict) and res.get("category") in ("malicious", "suspicious")][:20]
    cert = a.get("last_https_certificate") or {}
    return {"malicious": int(stats.get("malicious") or 0), "suspicious": int(stats.get("suspicious") or 0),
            "harmless": int(stats.get("harmless") or 0), "undetected": int(stats.get("undetected") or 0),
            "timeout": int(stats.get("timeout") or 0),
            "reputation": a.get("reputation") or 0, "total_votes": a.get("total_votes") or {},
            "tags": a.get("tags") or [], "last_analysis_date": a.get("last_analysis_date") or 0,
            "last_modified": a.get("last_modification_date") or 0,
            "country": a.get("country") or "", "continent": a.get("continent") or "", "asn": a.get("asn") or "",
            "as_owner": a.get("as_owner") or "", "network": a.get("network") or "", "rir": a.get("regional_internet_registry") or "",
            "jarm": a.get("jarm") or "",
            "cert_subject": ((cert.get("subject") or {}).get("CN") or ""), "cert_issuer": ((cert.get("issuer") or {}).get("O") or ""),
            "flagged": flagged, "link": f"https://www.virustotal.com/gui/ip-address/{ip}"}, None


_LEAKIX_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
               "informational": "info", "info": "info", "none": "info"}


def _leakix_leaks(ip, leaks):
    """LeakIX `/host/{ip}` Leaks rows as finding records.

    A leak `type` is what makes a record a leak. LeakIX also returns rows whose `leak` object is empty or carries only
    a severity; an earlier version called those "exposure" and graded them medium, which turned an absent answer into
    an alertable finding on the asset. Likewise the severity is LeakIX's own word for the leak it saw — when it does
    not use one of the grades we model, the row is stored `unknown` rather than being rounded up to medium."""
    out = []
    for r in (leaks or [])[:10]:
        lk = r.get("leak") or {}
        ltype = str(lk.get("type") or "").strip()
        if not ltype:
            continue
        try:
            port = int(r.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        out.append({"port": port,
                    "vuln_id": f"LEAKIX-{ltype}-{port}".replace(" ", "-")[:80],
                    "name": f"LeakIX leak: {ltype} on {ip}:{port}" + (f" ({lk.get('stage')})" if lk.get("stage") else ""),
                    "severity": _LEAKIX_SEV.get(str(lk.get("severity") or "").lower(), "unknown"),
                    "cvss": 0, "source": "leakix", "category": "Data leak (passive)",
                    "kev": 0, "epss": 0,
                    "remediation": "Verify the exposed data/service, restrict access, and rotate any credentials it held.",
                    "info": {"ip": ip, "host": r.get("host"), "port": r.get("port"), "protocol": r.get("protocol"),
                             "event_source": r.get("event_source"), "dataset": lk.get("dataset"),
                             "summary": str(r.get("summary") or "")[:400], "seen": r.get("time")}})
    return out


def passive_lookup(ip, s, sources=None):
    """One passive lookup across the enabled internet databases. Returns a scanner-style record:
    {"ports": [...], "vulns": [...], "hostnames": [...], "errors": {...}}. Never touches the target."""
    want = {str(x).strip().lower() for x in sources} if sources is not None else \
           {x.strip().lower() for x in (s.get("passive_sources") or "internetdb").split(",") if x.strip()}
    out = {"ports": [], "vulns": [], "hostnames": [], "source": "passive", "errors": {}}
    seen_ports, seen_cves = set(), set()

    def add_ports(plist, via):
        for p in plist or []:
            key = (p.get("port"), p.get("proto", "tcp"))
            if not p.get("port"):
                continue
            if key in seen_ports:
                old = next((x for x in out["ports"] if (x.get("port"), x.get("proto", "tcp")) == key), None)
                if old:
                    tags = set(str(old.get("source") or "").split("+")) | {via}
                    old["source"] = "+".join(sorted(x for x in tags if x))
                continue
            seen_ports.add(key)
            p["source"] = p.get("source") or via
            out["ports"].append(p)

    def add_cves(cves, port=0, via=""):
        for c in cves or []:
            c = str(c).upper()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", c):
                continue
            source_name = via or "internetdb"
            if c in seen_cves:
                old = next((x for x in out["vulns"] if x["vuln_id"] == c and x["port"] == port), None)
                if old:
                    old["source"] = "+".join(sorted(set(str(old.get("source") or "").split("+")) | {source_name}))
                continue
            seen_cves.add(c)
            out["vulns"].append({"port": port, "vuln_id": c, "name": c, "severity": "unknown", "cvss": 0,
                                 "source": source_name, "category": "Known CVE (passive intel)",
                                 "kev": 0, "epss": 0, "remediation": "",
                                 "info": {"found_by": "passive internet DB", "port": port}})

    if "internetdb" in want:
        # InternetDB changes slowly: cache a day, and never cache a failure (cached_call skips error pairs)
        data, err = cached_call("provider-internetdb", ip, 86400, lambda: internetdb(ip))
        if err:
            out["errors"]["internetdb"] = err
        elif data:
            add_ports([{"port": int(p), "proto": "tcp", "service": "", "product": "", "version": ""}
                       for p in data.get("ports") or []], "internetdb")
            add_cves(data.get("vulns"), via="internetdb")
            out["hostnames"] = list(data.get("hostnames") or [])[:2]
    if "virustotal" in want and s.get("vt_key"):
        cache_id = hashlib.sha256(str(s["vt_key"]).encode()).hexdigest()[:12]
        data, err = cached_call("provider-virustotal", f"{ip}:{cache_id}", 1800, lambda: virustotal_ip(ip, s["vt_key"]))
        if err:
            out["errors"]["virustotal"] = err
        elif data:
            out.setdefault("intel", {})["virustotal"] = data   # kept for the asset, flagged or not
        if data and not err and (data.get("malicious") or data.get("suspicious")):
            hits = data.get("malicious", 0) + data.get("suspicious", 0)
            out["vulns"].append({"port": 0, "vuln_id": f"VT-{ip.replace('.', '-')}", "name":
                                 f"VirusTotal: {hits} vendor(s) flag this IP" + (f" · {', '.join(data.get('tags')[:3])}" if data.get("tags") else ""),
                                 "severity": "high" if data.get("malicious") else "medium", "cvss": 0,
                                 "source": "virustotal", "category": "Threat intelligence (passive)",
                                 "kev": 0, "epss": 0, "remediation": "Review why VirusTotal vendors flag this address; verify it is genuinely yours and expected.",
                                 "info": {"malicious": data.get("malicious"), "suspicious": data.get("suspicious"),
                                          "flagged_by": [f"{f['engine']}: {f['result']}" for f in data.get("flagged") or []][:8],
                                          "country": data.get("country"), "asn": data.get("as_owner")}})
    if "alienvault" in want and s.get("otx_key"):   # OTX's IP endpoints need a key; unkeyed calls only time out
        data, err = cached_call("provider-otx-ip", ip, 1800,
                                lambda: _get(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/passive_dns",
                                             timeout=15, retries=2,
                                             headers=(({"X-OTX-API-KEY": s["otx_key"]} if s.get("otx_key") else None))))
        if err:
            out["errors"]["alienvault"] = err
        elif data:
            pd = data.get("passive_dns") or (data.get("data") or {}).get("passive_dns") or []
            names = sorted({r.get("hostname") for r in pd if r.get("hostname")})
            out["hostnames"] = out["hostnames"] or names[:2]
            for n in names:
                if re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(n).upper()):
                    add_cves([n], via="alienvault")

    # ---- AbuseIPDB: IP reputation + geolocation (free key: 1,000 lookups/day) ----
    if "abuseipdb" in want and s.get("abuseipdb_key"):
        data, err = cached_call("provider-abuseipdb", ip, 1800, lambda: _get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""},
            headers={"Key": s["abuseipdb_key"], "Accept": "application/json"}, timeout=20))
        if err:
            out["errors"]["abuseipdb"] = err
        elif data:
            d = (data or {}).get("data") or {}
            score = int(d.get("abuseConfidenceScore", 0) or 0)
            if score:
                out["vulns"].append({"port": 0, "vuln_id": f"ABUSEIPDB-{ip.replace('.', '-')}",
                                     "name": f"AbuseIPDB: {score}% confidence of abuse for {ip}",
                                     "severity": "critical" if score >= 75 else "high" if score >= 50 else "medium",
                                     "cvss": 0, "source": "abuseipdb",
                                     "category": "Threat intelligence (passive)",
                                     "kev": 0, "epss": 0, "remediation": "",
                                     "info": {"ip": ip, "country": d.get("countryCode"), "isp": d.get("isp"),
                                              "domain": d.get("domain"), "usage_type": d.get("usageType"),
                                              "total_reports": d.get("totalReports"),
                                              "last_reported": d.get("lastReportedAt")}})

    # ---- LeakIX: exposed services + leaks for the address (free key). LeakIX authenticates with an `api-key`
    #      header — `Authorization: Bearer` is answered 401 even for a valid key. /host/{ip} returns the
    #      observed Services (port, protocol, software) and Leaks; /search answers 204 with no body when empty. ----
    if "leakix" in want and s.get("leakix_key"):
        data, err = cached_call("provider-leakix-host", ip, 1800, lambda: _get(
            f"https://leakix.net/host/{ip}",
            headers={"api-key": s["leakix_key"], "Accept": "application/json"}, timeout=20, retries=2))
        if err:
            out["errors"]["leakix"] = err
        elif data:
            svc_ports = []
            for r in (data.get("Services") or []):
                try:
                    port = int(r.get("port") or 0)
                except (TypeError, ValueError):
                    continue
                if not port:
                    continue
                sw = (r.get("service") or {}).get("software") or {}
                svc_ports.append({"port": port, "proto": r.get("transport") and str(r["transport"][0] if isinstance(r["transport"], list) else r["transport"]).lower() or "tcp",
                                  "service": str(r.get("protocol") or ""), "product": str(sw.get("name") or ""),
                                  "version": str(sw.get("version") or ""), "source": "leakix"})
            add_ports(svc_ports, "leakix")
            out["vulns"] += _leakix_leaks(ip, data.get("Leaks"))

    # ---- URLhaus: malicious URLs / payloads (abuse.ch now requires an Auth-Key on every call) ----
    if "urlhaus" in want and s.get("urlhaus_key"):
        data, err = cached_call("provider-urlhaus", ip, 1800, lambda: _post(
            "https://urlhaus-api.abuse.ch/v1/ip/",
            data={"ip": ip}, headers={"Auth-Key": s["urlhaus_key"]}, timeout=20))
        if err:
            out["errors"]["urlhaus"] = err
        elif data and (data or {}).get("query_status") == "ok":
            for u in (data or {}).get("urls") or []:
                out["vulns"].append({"port": 0, "vuln_id": f"URLHAUS-{u.get('id', ip)}",
                                     "name": f"URLhaus: {u.get('url', 'malicious URL')} ({u.get('threat', 'malware')})",
                                     "severity": "high", "cvss": 0, "source": "urlhaus",
                                     "category": "Threat intelligence (passive)",
                                     "kev": 0, "epss": 0, "remediation": "",
                                     "info": {"ip": ip, "url": u.get("url"), "threat": u.get("threat"),
                                              "tags": u.get("tags"), "first_seen": u.get("firstseen"),
                                              "urlhaus_reference": u.get("urlhaus_reference")}})

    # ---- Wire KEV, EPSS, NVD into every CVE found by any passive source ----
    cves = sorted({v["vuln_id"] for v in out["vulns"] if re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(v["vuln_id"]))})
    if cves:
        enrich = _kev_epss_nvd(cves, s, nvd=False)
        for v in out["vulns"]:
            vid = str(v.get("vuln_id") or "")
            if vid in enrich:
                e = enrich[vid]
                if e.get("kev"):
                    v["kev"] = 1
                if e.get("epss") is not None:
                    v["epss"] = e["epss"]
                if e.get("cvss") and not v.get("cvss"):
                    v["cvss"] = e["cvss"]
                if e.get("severity") and v.get("severity") == "unknown":
                    v["severity"] = e["severity"]
                if e.get("description"):
                    v["name"] = e["description"] or v["name"]
                if e.get("remediation"):
                    v["remediation"] = e["remediation"]
    return out


# ------------------------------------------------------------------ KEV / EPSS / NVD enrichment (wired into every passive CVE)
_KEV_CACHE = {"at": 0, "data": None, "lock": threading.Lock()}
_KV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _kev_feed(s):
    """Download + cache the CISA KEV catalog once (TTL 24h). Returns set of CVE IDs known to be exploited."""
    with _KEV_CACHE["lock"]:
        now = time.time()
        if _KEV_CACHE["data"] is not None and now - _KEV_CACHE["at"] < 86400:
            return _KEV_CACHE["data"]
        try:
            import requests
            r = requests.get(_KV_URL, timeout=30)
            if r.status_code == 200:
                vulns = (r.json() or {}).get("vulnerabilities", [])
                cves = {str(v.get("cveID", "")).upper() for v in vulns if v.get("cveID")}
                _KEV_CACHE.update(at=now, data=cves)
                return cves
        except Exception:  # noqa: BLE001
            pass
        # Unreachable feed: keep what we had and try again in an hour, not on every page load.
        _KEV_CACHE.update(at=now - 86400 + 3600, data=_KEV_CACHE["data"] if _KEV_CACHE["data"] is not None else set())
        return _KEV_CACHE["data"]


def _epss_lookup(cve):
    """First.org EPSS probability for one CVE. Returns (score, source) or (None, None)."""
    try:
        import requests
        r = requests.get("https://api.first.org/data/v1/epss", params={"cve": cve}, timeout=15)
        if r.status_code == 200:
            recs = (r.json() or {}).get("data", [])
            if recs:
                return float(recs[0].get("epss") or 0), recs[0].get("source", "FIRST EPSS")
    except Exception:  # noqa: BLE001
        pass
    return None, None


def _nvd_lookup(cve, s):
    """NIST NVD CVSS vector + description for one CVE. Returns (cvss, severity, description, remediation)."""
    key = s.get("nvd_api_key") or ""
    hdrs = {"apiKey": key} if key else {}
    try:
        import requests
        r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                         params={"cveId": cve}, headers=hdrs, timeout=20)
        if r.status_code == 200:
            recs = (r.json() or {}).get("vulnerabilities", [])
            if recs:
                cve_item = recs[0].get("cve", {})
                metrics = cve_item.get("metrics", {})
                cvss = None; severity = None
                for ver in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    ms = metrics.get(ver)
                    if ms:
                        mv = ms[0].get("cvssData", {})
                        cvss = mv.get("baseScore")
                        severity = mv.get("baseSeverity", "").lower() or None
                        break
                desc = ""
                for d in cve_item.get("descriptions", []):
                    if d.get("lang") == "en":
                        desc = d.get("value", ""); break
                return cvss, severity, desc, None
    except Exception:  # noqa: BLE001
        pass
    return None, None, None, None


def _sev_of(cvss):
    try:
        c = float(cvss or 0)
    except (TypeError, ValueError):
        return None
    return "critical" if c >= 9 else "high" if c >= 7 else "medium" if c >= 4 else "low" if c > 0 else None


def _cvedb_lookup(cve):
    """Shodan CVEDB (free, no key, the database behind InternetDB): (cvss, severity, summary, action, kev, epss) or None.
    Unlike NVD (5 requests / 30 s without a key) it answers every CVE of a scan in seconds."""
    try:
        import requests
        r = requests.get(f"https://cvedb.shodan.io/cve/{cve}", timeout=12)
        if r.status_code != 200:
            return None
        d = r.json() or {}
        cvss = d.get("cvss_v3") or d.get("cvss") or d.get("cvss_v2")
        return (cvss, _sev_of(cvss), (d.get("summary") or "")[:1000], (d.get("propose_action") or "")[:600] or None,
                1 if d.get("kev") else 0, float(d.get("epss") or 0))
    except Exception:  # noqa: BLE001
        return None


def _epss_batch(cves):
    """EPSS for many CVEs in one request per 100 (FIRST's API takes a comma list). Returns {cve: score}."""
    import requests
    got = {}
    for i in range(0, len(cves), 100):
        chunk = cves[i:i + 100]
        try:
            r = requests.get("https://api.first.org/data/v1/epss", params={"cve": ",".join(chunk)}, timeout=20)
            if r.status_code == 200:
                for rec in (r.json() or {}).get("data", []):
                    got[str(rec.get("cve", "")).upper()] = float(rec.get("epss") or 0)
        except Exception:  # noqa: BLE001
            pass
    return got


def _kev_epss_nvd(cves, s, nvd=True):
    """Enrich CVE IDs with the KEV flag, an EPSS score and an NVD CVSS record. Returns {cve: {...}}.

    Both score lookups are one request per CVE and NVD rate-limits hard (measured from its own 429 body: 5 requests
    per 30 s without a key, 50 with one). A previous run sent 276 NVD requests for one host's 138 passive CVEs,
    took 236 s of wall clock and got 251 429s back — ~40 % of the scan spent being told to slow down, and almost
    nothing was enriched. So now: answers are cached for a day (a CVE's score does not change between scans), a
    cached CVE costs nothing, and fresh ones draw on a per-call budget (`nvd_max_lookups`, KEV-first then
    highest-EPSS) spaced to the client's real allowance. CVEs outside the budget keep the severity their passive
    source gave them; only the CVSS line stays unknown."""
    out = {}
    kev_set = _kev_feed(s)
    missing = [c for c in cves if peek("epss", c) is None]
    fetched = _epss_batch(missing) if missing else {}
    for cve in cves:
        if cve in fetched:   # cache only real answers, never a failed batch as 0
            cached_call("epss", cve, 86400, lambda cve=cve: fetched[cve])
        epss = peek("epss", cve) or 0
        out[cve] = {"kev": 1 if cve in kev_set else 0, "epss": epss, "cvss": None, "severity": None, "description": None}
    # CVSS + summary from CVEDB for every CVE (cached a week; a CVE's score does not move between scans), in parallel
    todo = [c for c in cves if peek("cvedb", c) is None]
    if todo:
        with ThreadPoolExecutor(max_workers=8) as ex:
            for cve, rec in zip(todo, ex.map(_cvedb_lookup, todo)):
                if rec:
                    cached_call("cvedb", cve, 7 * 86400, lambda rec=rec: rec)
    for cve in cves:
        rec = peek("cvedb", cve)
        if rec:
            cvss, sev, summ, action, kev, epss = rec
            out[cve].update({"cvss": cvss, "severity": sev, "description": summ or None, "remediation": action})
            out[cve]["kev"] = out[cve]["kev"] or kev
            out[cve]["epss"] = out[cve]["epss"] or epss
    if not nvd:   # passive claims: NVD's rate limit is spent on confirmed findings, never on claims
        return out
    key = s.get("nvd_api_key") or ""
    spacing = 0.7 if key else 6.0
    cap = max(0, int(s.get("nvd_max_lookups") or 25))
    last_at = 0.0
    spent = 0
    for cve in sorted(cves, key=lambda c: (-out[c]["kev"], -(out[c]["epss"] or 0), c)):
        if out[cve]["cvss"]:
            continue              # CVEDB already scored it
        cached = peek("nvd", cve)
        if cached is None:
            if spent >= cap:
                continue          # budget spent; the rest keep their passive severity
            if last_at:
                wait = spacing - (time.time() - last_at)
                if wait > 0:
                    time.sleep(wait)
            last_at = time.time()
            spent += 1
            cached = cached_call("nvd", cve, 86400, lambda cve=cve: _nvd_lookup(cve, s))
        if not cached:
            continue
        cvss, sev, desc = (list(cached) + [None, None, None])[:3]
        out[cve].update({"cvss": cvss, "severity": sev or _sev_of(cvss), "description": desc})
    return out


def backfill_cves(s=None, limit=3000):
    """Score stored CVE findings that still have no CVSS (found before CVEDB was wired in, or when a lookup failed):
    CVSS, severity (only where it was unknown), KEV, EPSS and the summary. -> rows updated."""
    s = s or db.get_settings()
    c = db.get_conn()
    # a score without a severity (scored by an older run): the CVSS bands decide it
    fixed = c.execute("""UPDATE vulns SET severity=CASE WHEN cvss>=9 THEN 'critical' WHEN cvss>=7 THEN 'high' WHEN cvss>=4 THEN 'medium'
                         ELSE 'low' END WHERE COALESCE(severity,'') IN ('','unknown') AND COALESCE(cvss,0)>0""").rowcount
    c.commit()
    cves = [r[0] for r in c.execute("""SELECT DISTINCT vuln_id FROM vulns WHERE vuln_id LIKE 'CVE-%' AND COALESCE(cvss,0)=0
                                        LIMIT ?""", (limit,))]
    if not cves:
        return fixed
    enr = _kev_epss_nvd(cves, s, nvd=False)
    n = 0
    for cve, e in enr.items():
        if not e.get("cvss"):
            continue
        n += c.execute("""UPDATE vulns SET cvss=?, kev=MAX(COALESCE(kev,0),?), epss=CASE WHEN COALESCE(epss,0)=0 THEN ? ELSE epss END,
                            severity=CASE WHEN COALESCE(severity,'') IN ('','unknown') THEN ? ELSE severity END,
                            name=CASE WHEN name=vuln_id AND ? IS NOT NULL THEN ? ELSE name END,
                            remediation=CASE WHEN COALESCE(remediation,'')='' THEN ? ELSE remediation END
                          WHERE vuln_id=? AND COALESCE(cvss,0)=0""",
                       (e["cvss"], e.get("kev") or 0, e.get("epss") or 0, e.get("severity") or "unknown", e.get("description"),
                        e.get("description"), e.get("remediation") or "", cve)).rowcount
    c.commit()
    return n + fixed


def passive_many(ips, s, sources=None, workers=None):
    workers = workers or max(1, min(24, int((s or {}).get("passive_workers") or 8)))
    """Yield (ip, record) for a batch of IPs as lookups finish (InternetDB rate-limits bursts, so keep workers low)."""
    ips = list(ips)
    if not ips:
        return
    ex = ThreadPoolExecutor(max_workers=min(workers, max(1, len(ips))))
    try:
        futs = {ex.submit(passive_lookup, ip, s, sources): ip for ip in ips}
        for f in as_completed(futs):
            ip = futs[f]
            try:
                rec = f.result()
            except Exception as e:  # noqa: BLE001
                rec = {"ports": [], "vulns": [], "hostnames": [], "errors": {"passive": str(e)[:200]}}
            yield ip, rec
    finally:
        # The consumer may stop early (a cancelled scan raises out of its loop and closes this generator). A `with`
        # block would then wait for every queued lookup — thousands of HTTP calls — before the cancel took effect.
        ex.shutdown(wait=False, cancel_futures=True)


# ------------------------------------------------------------------ Nessus (Community / Professional REST API)
_COOKIE = {"url": "", "token": "", "at": 0}
_APITOKEN = {"url": "", "token": "", "at": 0}


def _nessus_api_token(base, s):
    """The Nessus web UI sends an `X-API-Token` header — a GUID baked into its JS bundle (nessus6.js) — on every
    call. Scraping and replaying it makes our requests look exactly like the browser, which some endpoints require.
    Cached per-URL for an hour. Returns '' if it can't be found (harmless; the header is simply omitted)."""
    import re
    base = (base or "").rstrip("/")
    if _APITOKEN["url"] == base and _APITOKEN["token"] and time.time() - _APITOKEN["at"] < 3600:
        return _APITOKEN["token"]
    import requests
    import urllib3
    verify = s.get("nessus_verify") == "1"
    if not verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    tok = ""
    for path in ("/nessus6.js", "/nessus6.min.js"):
        try:
            r = requests.get(base + path, timeout=15, verify=verify)
        except Exception:  # noqa: BLE001
            continue
        if r.status_code != 200 or not r.text:
            continue
        m = re.search(r"""["']X-API-Token["']\s*,\s*["']([0-9A-Fa-f-]{36})["']""", r.text)
        if not m:
            m = re.search(r"getApiToken[\s\S]{0,200}?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})", r.text)
        if m:
            tok = m.group(1)
            break
    _APITOKEN.update(url=base, token=tok, at=time.time())
    return tok


def _raw(base, path, s, method="GET", body=None, headers=None, timeout=20):
    """One Nessus REST call. Returns (json, err)."""
    if not base:
        return None, "Nessus URL not set"
    import requests
    import urllib3
    verify = s.get("nessus_verify") == "1"
    if not verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    hdrs = {"Accept": "application/json", "Content-Type": "application/json"}
    hdrs.update(headers or {})
    try:
        r = requests.request(method, base + path, headers=hdrs, json=body, timeout=timeout, verify=verify)
    except Exception as e:  # noqa: BLE001
        return None, str(e)[:200]
    if r.status_code == 401:
        return None, "unauthorized — check the access/secret key or user/password"
    if r.status_code == 403:
        return None, "forbidden — this licence may not allow that operation"
    if r.status_code >= 400:
        return None, f"HTTP {r.status_code}: {r.text[:180]}"
    if not r.text:
        return {}, None
    try:
        return r.json(), None
    except ValueError:
        return {"raw": r.text[:200]}, None


def _nessus_headers(s):
    """Auth for a Nessus REST call. Prefers session-token login (POST /session → X-Cookie) when a username and
    password are set, because that is exactly how the Nessus web UI talks to the server — and on Nessus Essentials
    / Professional, Tenable blocks the X-ApiKeys REST API (412 'API is not available') while the UI's own
    session-token path keeps working. Falls back to API keys when no login is configured (Manager / Tenable.io)."""
    if s.get("nessus_user") and s.get("nessus_pass"):
        url = host_url(s.get("nessus_url") or "").rstrip("/")

        def _with_apitoken(token):
            hdrs = {"X-Cookie": f"token={token}"}
            apitok = _nessus_api_token(url, s)
            if apitok:
                hdrs["X-API-Token"] = apitok
            return hdrs

        if _COOKIE["url"] == url and _COOKIE["token"] and time.time() - _COOKIE["at"] < 1800:
            return _with_apitoken(_COOKIE["token"]), None
        data, err = _raw(url, "/session", s, method="POST", body={"username": s["nessus_user"], "password": s.get("nessus_pass") or ""})
        if err:
            return None, f"login failed: {err}"
        tok = (data or {}).get("token")
        if not tok:
            return None, "login returned no token"
        _COOKIE.update(url=url, token=tok, at=time.time())
        return _with_apitoken(tok), None
    if s.get("nessus_access_key") and s.get("nessus_secret_key"):
        return {"X-ApiKeys": f"accessKey={s['nessus_access_key']}; secretKey={s['nessus_secret_key']}"}, None
    return None, "no username/password or API keys configured"


def _nessus_call(s, path, method="GET", body=None, timeout=20):
    base = host_url(s.get("nessus_url") or "").rstrip("/")
    hdrs, err = _nessus_headers(s)
    if err:
        return None, err
    return _raw(base, path, s, method=method, body=body, headers=hdrs, timeout=timeout)


def nessus_status(s, timeout=8):
    """Connectivity + which licence/edition you are on. Never raises."""
    if s.get("nessus_enabled") != "1":
        return {"configured": bool(s.get("nessus_url")), "enabled": False, "ok": False, "error": "disabled in Settings"}
    base = host_url(s.get("nessus_url") or "").rstrip("/")
    props, err = _nessus_call(s, "/server/properties", timeout=timeout)
    if err:
        return {"enabled": True, "ok": False, "error": err, "url": base}
    server = (props or {}).get("server") or {}
    st, _ = _nessus_call(s, "/server/status", timeout=timeout)
    status = ((st or {}).get("status") or "").lower()
    # the reliable edition marker is the top-level "nessus_type" (e.g. "Nessus Essentials" / "Nessus Professional"
    # / "Nessus Manager"). Tenable DISABLES the REST scan API on Essentials and Professional (POST /scans returns
    # 412 "API is not available") — only Manager / Tenable.io / Tenable.sc can be driven over the API.
    ntype = str((props or {}).get("nessus_type") or server.get("edition") or "").strip()
    feed = ""
    fd, ferr = _nessus_call(s, "/feed", timeout=timeout)
    if not ferr and isinstance(fd, dict):
        f = fd.get("feed") or fd
        feed = str(f.get("name") or f.get("type") or "")
    edition = ntype or feed
    low = edition.lower()
    # Essentials/Professional block the API-KEY REST path, but the UI's session-token path still works — so only
    # treat it as blocked when there is no username/password to log in with.
    has_login = bool(s.get("nessus_user") and s.get("nessus_pass"))
    api_blocked = ("essential" in low or "professional" in low) and not has_login
    if "professional" in low:
        lic = "professional"
    elif "essential" in low or "community" in low:
        lic = "community"
    elif edition:
        lic = "enterprise"
    else:
        lic = "unknown"
    pols, _ = _nessus_call(s, "/policies", timeout=timeout)
    # the UI's scan-template list lives at /editor/scan/templates; the older /scan-templates is empty under
    # session auth on current builds.
    tmpls, _ = _nessus_call(s, "/editor/scan/templates", timeout=timeout)
    if not (tmpls or {}).get("templates"):
        tmpls, _ = _nessus_call(s, "/scan-templates", timeout=timeout)
    policies = [{"id": p.get("id"), "name": p.get("name"), "kind": "policy"} for p in (pols or {}).get("policies") or []]
    templates = [{"id": t.get("uuid") or t.get("id"), "name": t.get("title") or t.get("name") or "template",
                  "kind": "template"} for t in (tmpls or {}).get("templates") or []]
    return {"enabled": True, "ok": True, "url": base, "version": server.get("version") or "",
            "uuid": server.get("uuid") or "", "status": status or "unknown", "feed": feed or "",
            "licence": lic, "nessus_type": edition, "api_blocked": api_blocked,
            "auth": "api-key" if s.get("nessus_access_key") else "login",
            "policies": policies, "templates": templates, "error": ""}


_SEV_BY_NUM = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
_SEV_BY_STR = {"info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def _nessus_sev(v):
    if isinstance(v, str):
        low = v.strip().lower()
        if low in _SEV_BY_STR:
            return _SEV_BY_STR[low]
        # .nessus exports carry severity as a numeric string ("0".."4")
    try:
        return _SEV_BY_NUM.get(int(v), "unknown")
    except (TypeError, ValueError):
        return "unknown"


def _nessus_download(s, path, timeout=120):
    """GET a Nessus endpoint that returns a file body (a .nessus export), not JSON. Returns (text, err)."""
    import requests
    import urllib3
    base = host_url(s.get("nessus_url") or "").rstrip("/")
    hdrs, err = _nessus_headers(s)
    if err:
        return None, err
    verify = s.get("nessus_verify") == "1"
    if not verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        r = requests.get(base + path, headers=hdrs, timeout=timeout, verify=verify)
    except Exception as e:  # noqa: BLE001
        return None, str(e)[:200]
    if r.status_code >= 400:
        return None, f"HTTP {r.status_code}: {r.text[:160]}"
    return r.text, None


def nessus_import_all(s, ips=None, phase=lambda m: None, timeout=600):
    """On-demand pull of findings from completed Nessus scans into EASM, without launching anything. With `ips`,
    only those hosts; otherwise every host in the completed scans. Returns ({ip:{ports,vulns}}, err).

    This is the only Nessus results path the product reads: Essentials Free licence-blocks every export format, so
    there is no .nessus XML file to parse — the server's own JSON result endpoints are the ones that answer."""
    st = nessus_status(s, timeout=10)
    if not st.get("ok"):
        return {}, st.get("error") or "Nessus unreachable"
    out, err = _nessus_import_completed(s, ips or [], phase, timeout)
    if err == "no_completed_scan":
        return {}, "No completed Nessus scan found. Run a scan in the Nessus UI first, then import."
    if err == "no_live_host":
        return {}, ("Your completed Nessus scan reported 0 hosts — the target didn't respond. Re-run it against "
                    "a reachable host, then import.")
    if err == "no_matching_host":
        return {}, "Completed Nessus scans don't cover the requested hosts."
    return out, err


def _clean_cves(val):
    """Flatten whatever a scanner API put in a CVE field (string, list, or {"value": ...} wrapper) into a list of
    well-formed CVE IDs. Anything that is not a CVE is dropped: a finding's id must be the vendor's, not a parse artefact."""
    out = []
    stack = [val]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, (list, tuple, set)):
            stack.extend(v)
        elif v is not None:
            for tok in re.split(r"[,\s]+", str(v).upper()):
                if re.fullmatch(r"CVE-\d{4}-\d{4,7}", tok) and tok not in out:
                    out.append(tok)
    return out


def _nessus_plugin_detail(s, sid, hid, pid):
    """Read one plugin's finding on one host via the UI JSON API (the only results path Essentials Free allows —
    every export format is licence-blocked). Returns (ports:set, cves:list, cvss:float, solution:str)."""
    d, err = _nessus_call(s, f"/scans/{sid}/hosts/{hid}/plugins/{pid}", timeout=25)
    ports, cves, cvss, solution = set(), [], 0.0, ""
    if err or not d:
        return ports, cves, cvss, solution
    for o in d.get("outputs") or []:
        pm = o.get("ports")
        if isinstance(pm, dict):
            for key in pm:  # keys look like "443 / tcp" or "0 / tcp" (general)
                bits = str(key).split("/")
                try:
                    pn = int(bits[0].strip())
                except (ValueError, IndexError):
                    pn = 0
                proto = (bits[1].strip().lower() if len(bits) > 1 else "tcp") or "tcp"
                if pn:
                    ports.add((pn, proto))
    pa = ((d.get("info") or {}).get("plugindescription") or {}).get("pluginattributes") or {}
    ri = pa.get("risk_information") or {}
    for k in ("cvss3_base_score", "cvssv3_base_score", "cvss_base_score"):
        try:
            cvss = float(ri.get(k))
            break
        except (TypeError, ValueError):
            continue
    for ref in (pa.get("ref_information") or {}).get("ref") or []:
        if str(ref.get("name")).lower() == "cve":
            # Essentials returns either {"values":[{"value":"CVE-..."}]} or the shorthand
            # {"values":"CVE-..."} — normalise both and keep only real CVE IDs, so a malformed ref can never
            # become a finding's identity (a literal "VALUE" vuln_id was stored that way).
            cves += _clean_cves(ref.get("values") if ref.get("values") is not None else ref.get("value"))
    solution = (pa.get("solution") or "").strip()
    return ports, cves, cvss, solution


def _nessus_read_scan(s, sid, want, merged, phase=lambda m: None, budget=400, cancel=None):
    """Walk one scan's hosts → host detail → plugin detail (JSON) and fold findings into `merged`. This is the only
    results path Essentials Free allows (exports are licence-blocked). Returns (any_host, matched, budget_left)."""
    any_host = matched = False
    detail, err = _nessus_call(s, f"/scans/{sid}", timeout=40)
    if err:
        return any_host, matched, budget
    hosts = detail.get("hosts") or []
    if hosts:
        any_host = True
    for h in hosts:
        if cancel is not None and cancel.is_set():
            break   # a cancel must not spend one API call per host on a scan nobody is waiting for any more
        hid = h.get("host_id")
        hd, err = _nessus_call(s, f"/scans/{sid}/hosts/{hid}", timeout=30)
        if err or not hd:
            continue
        hinfo = hd.get("info") or {}
        ip = hinfo.get("host-ip") or h.get("hostname") or ""
        hostname = hinfo.get("host-fqdn") or h.get("hostname") or ""
        if want and ip not in want and hostname not in want and h.get("hostname") not in want:
            continue
        matched = True
        phase(f"nessus: reading {ip or hostname}")
        rec = merged.setdefault(ip or hostname, {"ports": set(), "vulns": []})
        # carry Nessus's host facts so the caller can store OS + hostname (Nessus fingerprints the OS natively)
        osname = (hinfo.get("operating-system") or "").strip()
        if osname and not rec.get("os"):
            rec["os"] = osname
            rec["os_source"] = "nessus"
        if hostname and hostname != ip and not rec.get("hostname"):
            rec["hostname"] = hostname
        for v in hd.get("vulnerabilities") or []:
            sev = _nessus_sev(v.get("severity"))
            if sev == "unknown":
                sev = "info"  # Nessus "info" plugins (severity 0)
            pid = v.get("plugin_id") or v.get("pluginID")
            ports, cves, cvss, solution = (set(), [], 0.0, "")
            if pid and budget > 0:
                budget -= 1
                ports, cves, cvss, solution = _nessus_plugin_detail(s, sid, hid, pid)
            rec["ports"] |= ports
            if sev == "info":
                # "Nessus Scan Information", service detection, TCP timestamps: recon facts, not weaknesses. The
                # ports the plugin reported are still harvested above; the row itself is not a finding, and storing
                # it as one inflated every host's risk count and the vulnerabilities tile.
                continue
            vid = cves[0] if cves else f"nessus-{pid}"
            rec["vulns"].append({"port": (sorted(ports)[0][0] if ports else 0), "vuln_id": vid,
                                 "name": v.get("plugin_name") or vid, "severity": sev, "cvss": cvss,
                                 "source": "nessus", "category": v.get("plugin_family") or "Nessus",
                                 "kev": 0, "epss": 0, "remediation": solution,
                                 "info": {"plugin_id": pid, "engine": "nessus", "cves": cves[:5],
                                          "count": v.get("count")}})
    return any_host, matched, budget


def _nessus_import_completed(s, ips, phase=lambda m: None, timeout=600, cancel=None):
    """Pull findings from completed scans (newest first) that cover `ips`. Returns ({ip:{ports,vulns}}, err)."""
    want = set(ips)
    data, err = _nessus_call(s, "/scans", timeout=30)
    if err:
        return {}, f"list scans: {err}"
    scans = sorted(((data or {}).get("scans") or []),
                   key=lambda sc: sc.get("last_modification_date") or 0, reverse=True)
    completed = [sc for sc in scans if (sc.get("status") or "").lower() in ("completed", "imported")]
    if not completed:
        return {}, "no_completed_scan"
    merged, matched, any_host = {}, False, False
    deadline, budget = time.time() + timeout, 400
    for sc in completed[:12]:
        if cancel is not None and cancel.is_set():
            return {}, CANCELLED
        if time.time() > deadline:
            break
        ah, m, budget = _nessus_read_scan(s, sc.get("id"), want, merged, phase, budget, cancel=cancel)
        any_host = any_host or ah
        matched = matched or m
        if want and want.issubset(set(merged.keys())):
            break
    if not matched:
        return {}, ("no_live_host" if not any_host else "no_matching_host")
    return merged, ""


def nessus_run(s, ips, phase=lambda m: None, timeout=1800, cancel=None):
    """Run a Nessus deep scan for `ips` and import the results. Returns ({ip: {ports, vulns}}, err).

    `cancel` is the scan's cancel_event: a cancelled scan stops the Nessus task instead of letting it run for the
    rest of its deadline, and returns CANCELLED so the worker raises ScanCancelled rather than reading "no findings".

    It creates → launches → polls → reads a scan over the REST API, authenticating the way the Nessus web UI does
    (session token + X-API-Token), which lets even Nessus Essentials launch scans. If the server still refuses
    creation (412 'API is not available'), it falls back to importing the findings of scans already run in the
    Nessus UI, read via the UI's JSON result endpoints (hosts → plugins). Either way EASM gets the vulns."""
    ips = [i for i in ips if i][:2048]
    if not ips:
        return {}, "no IPs"
    st = nessus_status(s, timeout=10)
    if not st.get("ok"):
        return {}, st.get("error") or "Nessus unreachable"

    def _import_mode():
        out, err = _nessus_import_completed(s, ips, phase, timeout, cancel=cancel)
        if err == "no_completed_scan":
            return {}, (f"{st.get('nessus_type') or 'This Nessus edition'} can't launch scans over the API "
                        "(Tenable restriction), and no completed scan was found to import. Run a scan in the "
                        "Nessus UI against these hosts — EASM will import its findings automatically on the next "
                        "deep scan. (Nessus Manager / Tenable.io / Tenable.sc allow fully automated deep scans.)")
        if err == "no_live_host":
            return {}, ("Nessus has a completed scan but it reported 0 hosts — the target didn't respond to "
                        "Nessus (host down/filtered, or a different target than these EASM hosts). Re-run the "
                        "Nessus scan against a reachable host; EASM will import the findings automatically.")
        if err == "no_matching_host":
            return {}, ("Nessus has completed scans with results, but none cover these hosts. Add them as targets "
                        "in a Nessus scan and re-run it; EASM will then import the results automatically.")
        return out, err

    # Only skip straight to import when we KNOW the API is blocked (Essentials/Professional with no way to log in).
    # Otherwise try to create+launch a scan: on current builds the UI session + X-API-Token path lets even
    # Essentials launch scans, and if the server still refuses (412), the create call falls back to import below.
    if st.get("api_blocked"):
        return _import_mode()
    chosen = s.get("nessus_policy") or ""
    uuid, policy_id = "", None
    for p in st.get("templates") or []:
        if chosen and chosen in (str(p["id"]), p["name"]):
            uuid = str(p["id"])
    for p in st.get("policies") or []:
        if chosen and chosen in (str(p["id"]), p["name"]):
            policy_id, uuid = p["id"], str(p["id"])
    if not uuid:
        tmpl = next((t for t in st.get("templates") or [] if "basic" in str(t["name"]).lower()), None)
        uuid = str((tmpl or (st.get("templates") or [{"id": ""}])[0])["id"])
    settings = {"name": f"EASM {db.iso()[:19]} ({len(ips)} hosts)", "text_targets": ",".join(ips), "launch": "ON_DEMAND"}
    if policy_id:
        settings["policy_id"] = policy_id
    created, err = _nessus_call(s, "/scans", method="POST", body={"uuid": uuid, "settings": settings}, timeout=60)
    if err:
        if "api is not available" in err.lower() or "412" in err:
            # scan creation is licence-blocked after all — fall back to importing completed scans
            return _import_mode()
        return {}, f"create scan: {err}"
    scan_obj = (created or {}).get("scan")
    if isinstance(scan_obj, dict):
        scan_id = scan_obj.get("id")
    else:
        scan_id = scan_obj or (created or {}).get("id")
    if not scan_id:
        return {}, "Nessus returned no scan id"
    _, err = _nessus_call(s, f"/scans/{scan_id}/launch", method="POST", body={}, timeout=30)
    if err:
        return {}, f"launch: {err}"
    deadline, last = time.time() + timeout, ""
    while time.time() < deadline:
        if cancel is not None and cancel.is_set():
            # the operator stopped the scan, so stop the Nessus task too — otherwise it keeps hammering the targets
            # for the rest of its deadline with nobody reading the result, and the next cancel behaves the same way
            _nessus_call(s, f"/scans/{scan_id}/stop", method="POST", body={}, timeout=20)
            return {}, CANCELLED
        data, err = _nessus_call(s, f"/scans/{scan_id}", timeout=30)
        if err:
            return {}, f"poll: {err}"
        stt = (((data or {}).get("info") or {}).get("status") or "").lower()
        if stt != last:
            phase(f"nessus: {stt or 'working'}")
            last = stt
        if stt in ("completed", "imported", "canceled"):
            break
        time.sleep(6)
    else:
        return {}, "Nessus scan timed out"
    if cancel is not None and cancel.is_set():
        return {}, CANCELLED
    # read the finished scan's results through the per-host/per-plugin JSON walk (gives ports, CVEs, CVSS,
    # remediation — the scan-detail "hosts" rollup carries none of those on Essentials)
    out = {}
    _nessus_read_scan(s, scan_id, set(ips), out, phase, cancel=cancel)
    return out, ""


def _openvas_sev(threat):
    return {"high": "high", "medium": "medium", "low": "low", "log": "info", "critical": "critical"}.get(str(threat or "").lower(), "info")


def openvas_configs(s, timeout=10):
    """Names of the scan configs on the GVM server (for the deep-scan profile choice). [] when unreachable."""
    import xml.etree.ElementTree as ET
    try:
        from gvm.connections import TLSConnection
        from gvm.protocols.gmp import Gmp
    except ImportError:
        return []
    host, port = s.get("openvas_host") or "127.0.0.1", int(s.get("openvas_port") or 9390)
    if host in ("127.0.0.1", "localhost", "::1"):
        host = (host_url("http://%s" % host).split("://")[-1].split(":")[0]) or host
    with Gmp(TLSConnection(hostname=host, port=port, timeout=timeout)) as gmp:
        gmp.authenticate(s.get("openvas_user") or "", s.get("openvas_pass") or "")
        configs = ET.fromstring(gmp.get_scan_configs())
        return [c.findtext("name") for c in configs.findall(".//config") if c.findtext("name")]


def openvas_run(s, ips, phase=lambda m: None, timeout=7200, cancel=None):
    """Launch a Greenbone/OpenVAS (GVM) scan over GMP and import results. Returns ({ip:{ports,vulns}}, err).
    Free alternative to Nessus. Requires a reachable GVM and `python-gvm` (pip install python-gvm).
    `cancel` is the scan's cancel_event: a cancelled scan stops the GVM task and returns CANCELLED."""
    import xml.etree.ElementTree as ET
    ips = [i for i in ips if i][:4096]
    if not ips:
        return {}, "no IPs"
    try:
        from gvm.connections import TLSConnection
        from gvm.protocols.gmp import Gmp
    except ImportError:
        return {}, "python-gvm not installed — run: pip install python-gvm (then configure OpenVAS in Settings)"
    host, port = s.get("openvas_host") or "127.0.0.1", int(s.get("openvas_port") or 9390)
    if host in ("127.0.0.1", "localhost", "::1"):  # reach a Greenbone server on the Docker host, not the container
        host = (host_url("http://%s" % host).split("://")[-1].split(":")[0]) or host
    user, pw = s.get("openvas_user") or "", s.get("openvas_pass") or ""
    if not user or not pw:
        return {}, "OpenVAS username/password not configured"
    try:
        with Gmp(TLSConnection(hostname=host, port=port, timeout=30)) as gmp:
            gmp.authenticate(user, pw)
            cfg_name = (s.get("openvas_config") or "Full and fast").lower()
            configs = ET.fromstring(gmp.get_scan_configs())
            cfg_id = next((c.get("id") for c in configs.findall(".//config")
                           if (c.findtext("name") or "").lower() == cfg_name), None) \
                or next((c.get("id") for c in configs.findall(".//config")), None)
            scanners = ET.fromstring(gmp.get_scanners())
            scanner_id = next((sc.get("id") for sc in scanners.findall(".//scanner")
                               if "openvas" in (sc.findtext("name") or "").lower()), None) \
                or next((sc.get("id") for sc in scanners.findall(".//scanner")), None)
            if not cfg_id or not scanner_id:
                return {}, "OpenVAS scan config or scanner not found on the GVM server"
            phase("openvas: creating target")
            tgt = ET.fromstring(gmp.create_target(name=f"EASM {db.iso()[:19]} ({len(ips)})", hosts=ips, port_range="T:1-65535,U:1-1024"))
            target_id = tgt.get("id")
            task = ET.fromstring(gmp.create_task(name=f"EASM {db.iso()[:19]}", config_id=cfg_id, target_id=target_id, scanner_id=scanner_id))
            task_id = task.get("id")
            gmp.start_task(task_id)
            phase("openvas: scanning")
            deadline = time.time() + timeout
            report_id, last = None, ""
            while time.time() < deadline:
                if cancel is not None and cancel.is_set():
                    gmp.stop_task(task_id)   # same reason as Nessus: a cancel must stop the engine, not just the reader
                    return {}, CANCELLED
                t = ET.fromstring(gmp.get_task(task_id)).find(".//task")
                status = (t.findtext("status") or "") if t is not None else ""
                if status != last:
                    phase(f"openvas: {status.lower() or 'working'}")
                    last = status
                rid = t.find(".//last_report/report") if t is not None else None
                if rid is not None:
                    report_id = rid.get("id")
                if status in ("Done", "Stopped", "Interrupted"):
                    break
                time.sleep(10)
            else:
                return {}, "OpenVAS scan timed out"
            if cancel is not None and cancel.is_set():
                return {}, CANCELLED
            if not report_id:
                return {}, "OpenVAS produced no report"
            rep = ET.fromstring(gmp.get_report(report_id, details=True, filter_string="rows=-1"))
            out = {}
            for res in rep.findall(".//result"):
                ip = res.findtext("host") or (res.find("host").text if res.find("host") is not None else "")
                ip = (ip or "").strip().split("\n")[0]
                if not ip:
                    continue
                rec = out.setdefault(ip, {"ports": set(), "vulns": []})
                portspec = res.findtext("port") or ""
                m = re.match(r"(\d+)/(tcp|udp)", portspec)
                port_n = int(m.group(1)) if m else 0
                if port_n:
                    rec["ports"].add((port_n, m.group(2)))
                threat = res.findtext("threat") or ""
                if _openvas_sev(threat) == "info":
                    continue  # skip log-level noise
                nvt = res.find("nvt")
                oid = nvt.get("oid") if nvt is not None else ""
                name = (nvt.findtext("name") if nvt is not None else "") or res.findtext("name") or "OpenVAS finding"
                refs = nvt.find("refs") if nvt is not None else None
                cves = _clean_cves([r.get("id") for r in (refs.findall("ref") if refs is not None else [])
                                    if (r.get("type") or "").lower() == "cve"])
                try:
                    cvss = float(res.findtext("severity") or (nvt.findtext("cvss_base") if nvt is not None else 0) or 0)
                except (TypeError, ValueError):
                    cvss = 0
                vid = (cves[0] if cves else f"openvas-{oid}")
                rec["vulns"].append({"port": port_n, "vuln_id": vid, "name": name, "severity": _openvas_sev(threat),
                                     "cvss": cvss, "source": "openvas", "category": "OpenVAS", "kev": 0, "epss": 0,
                                     "remediation": "", "info": {"oid": oid, "engine": "openvas", "cves": cves[:5]}})
            return out, ""
    except Exception as e:  # noqa: BLE001 - any GMP/connection error returns as a soft error (deep scan is optional)
        return {}, f"OpenVAS error: {str(e)[:180]}"


# ------------------------------------------------------------------ asset context from the main console (read-only)
def console_open(path):
    """Open the main console DB read-only, or None. Also returns which context tables exist."""
    import sqlite3
    if not path or not os.path.exists(path):
        return None, set()
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        c.row_factory = sqlite3.Row
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        return c, names
    except sqlite3.Error:
        return None, set()


def _ctx_toggles(s):
    return {"inventory": s.get("ctx_inventory", "1") == "1", "matrix": s.get("ctx_matrix", "1") == "1",
            "detections": s.get("ctx_detections", "1") == "1"}


def context_summary(s=None, path=""):
    """Counts for the Settings page: what the console context currently pulls (inventory, matrix, detections, …)."""
    s = s or db.get_settings()
    from . import console_link
    if console_link.active() and not path:
        try:
            out = console_link.PROVIDER.summary() or {}
        except Exception:  # noqa: BLE001
            out = {"connected": False, "file": "console", "tables": [], "counts": {}}
        out["toggles"] = _ctx_toggles(s)
        return out
    p = path or s.get("console_db") or os.environ.get("EASM_CONSOLE_DB", "")
    c, tables = console_open(p)
    if c is None:
        return {"connected": False, "file": p, "tables": [], "counts": {}, "toggles": _ctx_toggles(s)}
    out = {"connected": True, "file": p, "tables": sorted(tables), "counts": {}, "toggles": _ctx_toggles(s)}
    queries = [
        ("assets", "asset_registry", "SELECT COUNT(*) n, SUM(COALESCE(exposed,0)) exposed, SUM(COALESCE(in_inventory,0)) in_inv FROM asset_registry"),
        ("detections", "detections", "SELECT COUNT(*) n FROM detections"),
        ("matrix_rules", "comm_rules", "SELECT COUNT(*) n, SUM(COALESCE(inbound_internet,0)) inbound FROM comm_rules"),
        ("spotlight", "spotlight_vulns", "SELECT COUNT(*) n FROM spotlight_vulns"),
        ("inventory_rows", "inventory_current", "SELECT COUNT(*) n FROM inventory_current"),
        ("hosts", "hosts", "SELECT COUNT(*) n FROM hosts"),
        ("passive_results", "passive_results", "SELECT COUNT(*) n FROM passive_results"),
    ]
    for key, table, sql in queries:
        if table in tables:
            try:
                out["counts"][key] = {k: v for k, v in dict(c.execute(sql).fetchone()).items()}
            except Exception:  # noqa: BLE001
                pass
    c.close()
    return out
