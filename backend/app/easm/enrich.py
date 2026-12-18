"""Web, TLS and recon enrichment — the engines that run after port discovery finds something to look at.

  httpx     ProjectDiscovery web probe: status, title, server, technologies, CDN and the response headers, from which the
            missing security headers (HSTS / CSP / X-Frame-Options) are derived.
  tlsx      certificate facts (expiry, self-signed, TLS version, cipher) for every TLS port.
  sslscan   protocol and cipher audit: SSLv2/3 and TLS 1.0/1.1, weak ciphers, Heartbleed.
  nikto     web-server misconfiguration scan — bounded in the standard pipeline, with the DoS / injection /
            command-execution tuning classes left out.
  subfinder + dnsx   passive sub-domain discovery for domain targets (recorded as intelligence; never scanned automatically,
            because a discovered name is not an authorised target).

Everything here is discovery / assessment only and fail-soft: a missing binary, a timeout or an unparsable answer yields an
empty result and the scan carries on. Findings use the same record shape as the scanner so they flow through the baseline
diff, alerts and every page unchanged."""
import contextvars
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from .jobctx import JobPool as ThreadPoolExecutor   # tasks keep the scan job, so their commands are recorded
from datetime import datetime, timezone

from . import sources
from .cache import cached_call

# Set by `enrich_host` to a fresh set before it runs a host's engines, read by `_run` when an engine dies. A
# ContextVar (not a module global) because the engines run in a thread pool per host, and two hosts are enriched
# at once — the set object is shared into the pool's threads, so each host collects only its own failures.
_engine_sink = contextvars.ContextVar("easm_engine_sink", default=None)

SEC_HEADERS = [  # httpx key (snake_case), display name, finding id, https only
    ("strict_transport_security", "Strict-Transport-Security", "http-missing-hsts", True),
    ("content_security_policy", "Content-Security-Policy", "http-missing-csp", False),
    ("x_frame_options", "X-Frame-Options", "http-clickjacking", False),
]
# id -> (name, severity, cvss, category, remediation)
META = {
    "http-missing-hsts": ("HTTP Strict Transport Security not set", "low", 3.1, "Security headers", "Add Strict-Transport-Security with a long max-age."),
    "http-missing-csp": ("Content-Security-Policy not set", "low", 3.5, "Security headers", "Add a restrictive Content-Security-Policy."),
    "http-clickjacking": ("Missing X-Frame-Options / frame-ancestors", "low", 4.0, "Security headers", "Set X-Frame-Options: DENY or a CSP frame-ancestors directive."),
    "tls-expired-cert": ("TLS certificate has expired", "high", 7.0, "Misconfiguration", "Install a valid CA-issued certificate and automate renewal."),
    "tls-self-signed": ("TLS certificate is self-signed", "medium", 5.0, "Misconfiguration", "Use a certificate from a trusted CA."),
    "ssl-proto-ssl": ("SSLv2 / SSLv3 enabled", "high", 7.4, "Weak cryptography", "Disable SSLv2 and SSLv3; require TLS 1.2+."),
    "ssl-proto-tls10": ("Deprecated TLS 1.0/1.1 enabled", "medium", 5.0, "Weak cryptography", "Disable TLS 1.0/1.1; require TLS 1.2+."),
    "ssl-weak-cipher": ("Weak TLS cipher suites supported", "medium", 5.3, "Weak cryptography", "Disable RC4, 3DES, NULL, EXPORT and anonymous ciphers; keep AEAD suites only."),
    "CVE-2014-0160": ("OpenSSL Heartbleed information disclosure", "high", 7.5, "Weak cryptography", "Upgrade OpenSSL to 1.0.1g+ and reissue certificates and keys."),
}
WEAK_CIPHER = re.compile(r"RC4|3DES|DES-CBC|NULL|EXPORT|ANON|aNULL|eNULL|MD5|IDEA|SEED", re.I)
WEB_PORTS = {80: "http", 8080: "http", 8000: "http", 8888: "http", 8081: "http", 8008: "http", 3000: "http", 5000: "http", 9000: "http",
             443: "https", 8443: "https", 9443: "https", 4443: "https"}
TLS_SERVICES = ("https", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps", "https-alt")


def _rec(vid, port, source, name=None, severity=None, info=None, kev=0, epss=0.0):
    m = META.get(vid, (vid, "low", 0, "", ""))
    return {"port": port, "vuln_id": vid, "name": name or m[0], "severity": severity or m[1], "cvss": m[2], "source": source,
            "category": m[3], "kev": kev, "epss": epss, "remediation": m[4], "info": info or {}}


def web_targets(ports):
    """[(port, scheme)] for every port that looks like a web service."""
    out, seen = [], set()
    for p in ports:
        n, svc = p.get("port"), (p.get("service") or "").lower()
        if p.get("proto", "tcp") != "tcp" or not n or n in seen:
            continue
        scheme = None
        if svc.startswith("https") or svc == "ssl/http" or "ssl" in svc and "http" in svc:
            scheme = "https"
        elif svc.startswith("http"):
            scheme = "http"
        elif n in WEB_PORTS and svc in ("", "unknown", "tcpwrapped"):
            scheme = WEB_PORTS[n]
        if scheme:
            seen.add(n)
            out.append((n, scheme))
    return out


def tls_ports(ports, web):
    ws = {p for p, sch in web if sch == "https"}
    for p in ports:
        svc = (p.get("service") or "").lower()
        if p.get("proto", "tcp") == "tcp" and p.get("port") and (svc in TLS_SERVICES or svc.startswith("ssl/") or p.get("tls")):
            ws.add(p["port"])
    return sorted(ws)


# The engine tokens the scanner tracks per host (evidence's ran/failed sets). An installed binary is named after its
# token — `testssl.sh`, `nikto.pl` — so matching on the prefix maps the file back to the engine it stands for.
# Anything else (a curl fallback, a helper script) is not an engine and is not recorded.
_ENGINE_TOKENS = ("httpx", "tlsx", "sslscan", "testssl", "nikto", "wafw00f", "whatweb", "cdncheck")


def _engine_token(binary):
    name = os.path.basename(str(binary or "")).lower()
    return next((t for t in _ENGINE_TOKENS if name.startswith(t)), None)


# Which engines each pooled job runs. If the job itself dies — not one binary timing out, the whole task raising —
# every engine it stood for has still not answered, and none of them may be credited with proving absence.
_JOB_ENGINES = {"tls": ("tlsx", "sslscan", "testssl"), "nikto": ("nikto",), "fp": ("wafw00f", "whatweb", "cdncheck")}


def _artifact(cmd, started, code, out="", err="", **kw):
    """Record the command on the scan it runs for (Scan Artifacts). Outside a scan (a connector test) nothing is kept."""
    from . import jobctx, scanner   # lazy: scanner imports this module
    if jobctx.current() is None:
        return
    def _s(x):
        return x.decode("utf-8", "replace") if isinstance(x, (bytes, bytearray)) else (x or "")
    scanner._record_artifact([str(c) for c in cmd], started, code, _s(out), _s(err), **kw)


def _run(cmd, stdin=None, timeout=120, engine=None):
    """stdout of an engine, or "" when it answered with nothing.

    An empty string means two different things — "looked and found nothing" and "never got an answer" — and the
    scanner closes a previous finding only on the first of those. A timeout or an OS-level failure is therefore
    also recorded in the per-host sink (see `enrich_host`), keyed by the engine that failed, so an engine that died
    cannot be credited as a measurement that proves absence."""
    started = time.time()
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        _artifact(cmd, started, p.returncode, p.stdout, p.stderr, stdin=stdin)
        if p.returncode not in (0, None) and not (p.stdout or "").strip():
            # A tool that exits non-zero and printed nothing did not answer: its silence must not prove a finding
            # gone. (A non-zero exit WITH output is kept as a partial result.)
            sink = _engine_sink.get()
            if sink is not None:
                token = engine or _engine_token(cmd[0] if cmd else "")
                if token:
                    sink.add(token)
        return p.stdout or ""
    except (subprocess.TimeoutExpired, OSError) as e:
        if isinstance(e, subprocess.TimeoutExpired):
            _artifact(cmd, started, None, e.output or "", e.stderr or "", timed_out=True, stdin=stdin)
        else:
            _artifact(cmd, started, None, error=e, stdin=stdin)
        sink = _engine_sink.get()
        if sink is not None:
            token = engine or _engine_token(cmd[0] if cmd else "")
            if token:
                sink.add(token)
        return ""


# ------------------------------------------------------------------ httpx
def httpx_probe(ip, targets):
    """Probe each web port. Returns ([web rows], [findings])."""
    exe = sources.tool_exe("httpx")
    if not exe or not targets:
        return [], []
    urls = "\n".join(f"{sch}://{ip}:{port}" for port, sch in targets)
    out = _run([exe, "-silent", "-json", "-irh", "-title", "-sc", "-server", "-td", "-cdn", "-fr", "-timeout", "8", "-retries", "1", "-rl", "40"],
               stdin=urls, timeout=40 + 12 * len(targets))
    web, vulns = [], []
    for line in out.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        try:
            port = int(d.get("port"))
        except (TypeError, ValueError):
            continue
        scheme = d.get("scheme") or "http"
        hdr = {k: str(v)[:140] for k, v in list((d.get("header") or {}).items())[:24]}
        status = d.get("status_code")
        missing = []
        if status and 200 <= int(status) < 400:
            for key, label, vid, https_only in SEC_HEADERS:
                if https_only and scheme != "https":
                    continue
                if key not in hdr:
                    missing.append(label)
                    vulns.append(_rec(vid, port, "httpx", info={"url": d.get("url")}))
        cdn = d.get("cdn_name") or ""
        web.append({"port": port, "scheme": scheme, "status": status, "title": (d.get("title") or "")[:120], "server": d.get("webserver") or "",
                    "tech": list(d.get("tech") or [])[:12], "headers": hdr, "missing_headers": missing, "tls_grade": None,
                    "cdn": cdn, "waf": cdn if (d.get("cdn_type") or "").lower() == "waf" else "", "source": "httpx"})
    return web, vulns


# ------------------------------------------------------------------ web screenshots (httpx + local Chrome)
def _shots_dir():
    from . import db
    d = os.path.join(os.path.dirname(db.DB_PATH), "screenshots")
    os.makedirs(d, exist_ok=True)
    return d


def screenshot_probe(ip, targets, hostname=None, timeout=None):
    """Capture a page screenshot of each web service with httpx + the locally installed Chrome. Best-effort and fully
    isolated from fingerprinting: any failure just yields no image. Returns {port: filename} under the screenshots dir.

    When a hostname is known it is used in the URL instead of the bare IP, so TLS SNI and name-based virtual hosts
    resolve to the real site — screenshotting https://<ip> otherwise yields a cert error or a default/blank page."""
    exe = sources.tool_exe("httpx")
    if not exe or not targets:
        return {}
    # use the hostname only when it is a real DNS name (not a reverse-PTR placeholder or the IP itself)
    host = hostname if (hostname and re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", hostname) and hostname != ip) else ip
    store = _shots_dir()
    srd = tempfile.mkdtemp(prefix="httpxss_")
    urls = "\n".join(f"{sch}://{host}:{port}" for port, sch in targets)
    timeout = timeout or (40 + 25 * len(targets))
    out = _run([exe, "-silent", "-json", "-ss", "-system-chrome", "-esb", "-srd", srd, "-st", "12", "-sid", "1",
                "-no-screenshot-full-page", "-timeout", "12", "-retries", "0", "-rl", "20"], stdin=urls, timeout=timeout,
               engine="screenshot")
    got = {}
    for line in out.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        sp = d.get("screenshot_path") or d.get("screenshot_path_rel")
        try:
            port = int(d.get("port"))
        except (TypeError, ValueError):
            continue
        if sp and os.path.exists(sp):
            dest = f"{ip.replace(':', '_')}_{port}.png"
            try:
                import shutil as _sh
                _sh.copyfile(sp, os.path.join(store, dest))
                got[port] = dest
            except OSError:
                pass
    try:
        import shutil as _sh
        _sh.rmtree(srd, ignore_errors=True)
    except OSError:
        pass
    return got



def page_screenshots(ip, urls, timeout=None):
    """Screenshot individual crawled pages of an in-scope web service (httpx + local Chromium, same engine as the
    landing-page screenshot). Returns [{url, port, file, title, status}] for the pages that rendered."""
    exe = sources.tool_exe("httpx")
    urls = [u for u in dict.fromkeys(urls or []) if u.lower().startswith(("http://", "https://"))]
    if not exe or not urls:
        return []
    store = _shots_dir()
    srd = tempfile.mkdtemp(prefix="httpxpg_")
    timeout = timeout or (40 + 15 * len(urls))
    out = _run([exe, "-silent", "-json", "-ss", "-system-chrome", "-esb", "-srd", srd, "-st", "12", "-sid", "1",
                "-no-screenshot-full-page", "-timeout", "12", "-retries", "0", "-rl", "10"], stdin="\n".join(urls), timeout=timeout)
    got = []
    import hashlib as _hl
    import shutil as _sh
    for line in out.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        # key the shot by the URL we asked for: httpx rewrites it (drops the default port / trailing slash), and the
        # rewritten form no longer matches the mirrored page's row — the same page then showed up twice
        sp, url = d.get("screenshot_path"), d.get("input") or d.get("url")
        if not sp or not url or not os.path.exists(sp):
            continue
        try:
            port = int(d.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        dest = f"{ip.replace(':', '_')}_{port}_{_hl.sha1(url.encode()).hexdigest()[:12]}.png"
        try:
            _sh.copyfile(sp, os.path.join(store, dest))
        except OSError:
            continue
        got.append({"url": url, "port": port, "file": dest, "title": (d.get("title") or "")[:200],
                    "status": d.get("status_code") or d.get("status-code") or 0})
    _sh.rmtree(srd, ignore_errors=True)
    return got

# ------------------------------------------------------------------ tlsx + sslscan
def tlsx_probe(ip, port):
    exe = sources.tool_exe("tlsx")
    if not exe:
        return None
    out = _run([exe, "-u", f"{ip}:{port}", "-json", "-silent", "-tv", "-cipher", "-ex", "-ss", "-mm", "-timeout", "8", "-retry", "1"], timeout=40)
    for line in out.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        return d
    return None


def sslscan_probe(ip, port):
    exe = sources.tool_exe("sslscan")
    if not exe:
        return None
    out = _run([exe, "--no-colour", "--no-failed", "--xml=-", f"{ip}:{port}"], timeout=90)
    i = out.find("<?xml")
    if i < 0:
        return None
    try:
        root = ET.fromstring(out[i:])
    except ET.ParseError:
        return None
    res = {"protocols": {}, "weak": [], "heartbleed": False}
    for p in root.iter("protocol"):
        res["protocols"][f"{p.get('type')} {p.get('version')}"] = p.get("enabled") == "1"
    for c in root.iter("cipher"):
        name, bits = c.get("cipher") or "", int(c.get("bits") or 0)
        if c.get("strength") == "weak" or WEAK_CIPHER.search(name) or 0 < bits < 112:
            res["weak"].append(f"{name} ({c.get('sslversion')})")
    res["heartbleed"] = any(h.get("vulnerable") == "1" for h in root.iter("heartbleed"))
    # the served certificate: sslscan reports key, signature algorithm and identity as child elements, so the
    # inventory can show measured values (and still name the issuer when tlsx did not run).
    short = next((c for c in root.iter("certificate") if (c.get("type") or "") == "short"), None)
    if short is not None:
        pk = short.find("pk")
        if pk is not None:
            ctype, bits = (pk.get("type") or "").strip(), int(pk.get("bits") or 0)
            curve = (pk.get("curve_name") or "").strip()
            if ctype and bits:
                res["key"] = f"{bits} bit {ctype}" + (f" ({curve})" if curve else "")
        res["sig_algo"] = (short.findtext("signature-algorithm") or "").strip()
        res["subject"] = (short.findtext("subject") or "").strip()
        res["issuer"] = (short.findtext("issuer") or "").strip()
        res["self_signed"] = (short.findtext("self-signed") or "").strip().lower() == "true"
        res["not_after"] = (short.findtext("not-valid-after") or "").strip()
    return res


def testssl_probe(ip, port, timeout=45):
    """Run testssl.sh's fast checks for one TLS endpoint and retain actionable results."""
    exe = sources.tool_exe("testssl")
    if not exe:
        return []
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        # through `_run` rather than a bare subprocess.run: a testssl that timed out must be named as an engine that
        # did not answer, or its silence reads as a completed measurement and last scan's finding on this port is closed
        _run([exe, "--fast", "--quiet", "--warnings", "off", "--jsonfile-pretty", path, f"{ip}:{port}"],
             timeout=timeout, engine="testssl")
        try:
            with open(path) as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return []
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    data = data if isinstance(data, list) else (data.get("scanResult") or data.get("results") or []) if isinstance(data, dict) else []
    return testssl_items(data, ip, port)


def testssl_items(data, ip, port):
    """testssl.sh's JSON array as finding records."""
    out = []
    for item in data:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity") or "").lower()
        finding = str(item.get("finding") or item.get("cve") or "").strip()
        test_id = str(item.get("id") or "")
        # testssl.sh grades its own checks with a different vocabulary than "low/medium/high/critical": a failed
        # connect lands in the SAME array as findings as `{"id": "scanProblem", "severity": "FATAL", "finding":
        # "Can't connect to '45.33.32.156:443' ..."}` (measured 2026-10-20 against a filtered 443), and the two
        # grades that mean "this is worth looking at, possibly not" are FPR and WARN. So: the engine's own failure
        # and its meta rows never become a finding, a graded row keeps the grade the tool gave it, and an FPR/WARN
        # is stored as informational under the tool's own words instead of inventing a severity for it.
        if not test_id or not finding or severity in ("fatal", "error", "ok", "info", "none", "na", "n/a"):
            continue
        if severity not in ("low", "medium", "high", "critical"):
            if severity not in ("fpr", "warn"):
                continue
            severity = "info"
        if re.search(r"not vulnerable|not offered|not present|not supported|no vulnerability", finding, re.I):
            continue
        vid = "testssl-" + re.sub(r"[^a-z0-9]+", "-", test_id.lower()).strip("-")[:60]
        out.append({"port": port, "vuln_id": vid, "name": finding[:160], "severity": severity, "cvss": 0,
                    "source": "testssl", "category": "TLS configuration", "kev": 0, "epss": 0,
                    "remediation": "Review the TLS setting reported by testssl.sh and disable obsolete protocols or weak cryptography.",
                    "info": {"test": test_id, "ip": ip, "port": port}})
        if len(out) >= 30:
            break
    return out


def _grade(expired, self_signed, ssl23, heartbleed, tls10, weak):
    if expired or ssl23 or heartbleed:
        return "F"
    if self_signed or weak:
        return "C"
    if tls10:
        return "B"
    return "A"


def tls_probe(ip, port, use_tlsx=True, use_sslscan=True, include_testssl=False):
    """Combine tlsx + sslscan for one TLS port. Returns (tls dict for the port, [findings]) or (None, [])."""
    t = tlsx_probe(ip, port) if use_tlsx else None
    ss = sslscan_probe(ip, port) if use_sslscan else None
    testssl_vulns = testssl_probe(ip, port) if include_testssl else []
    if not t and not ss and not testssl_vulns:
        return None, []
    vulns, days, expired, self_signed = [], None, False, False
    na = (t or {}).get("not_after")
    if na:
        try:
            days = (datetime.fromisoformat(str(na).replace("Z", "+00:00")) - datetime.now(timezone.utc)).days
        except ValueError:
            days = None
    expired = bool((t or {}).get("expired")) or (days is not None and days < 0)
    self_signed = bool((t or {}).get("self_signed"))
    protos = (ss or {}).get("protocols", {})
    ssl23 = any(v for k, v in protos.items() if k in ("ssl 2", "ssl 3"))
    tls10 = any(v for k, v in protos.items() if k in ("tls 1.0", "tls 1.1"))
    weak = (ss or {}).get("weak", [])
    heart = bool((ss or {}).get("heartbleed"))
    if expired:
        vulns.append(_rec("tls-expired-cert", port, "tlsx", info={"not_after": na}))
    if self_signed:
        vulns.append(_rec("tls-self-signed", port, "tlsx"))
    if ssl23:
        vulns.append(_rec("ssl-proto-ssl", port, "sslscan"))
    if tls10:
        vulns.append(_rec("ssl-proto-tls10", port, "sslscan"))
    if weak:
        vulns.append(_rec("ssl-weak-cipher", port, "sslscan", info={"ciphers": weak[:8]}))
    if heart:
        vulns.append(_rec("CVE-2014-0160", port, "sslscan", severity="critical", kev=1, epss=0.94))
    vulns += testssl_vulns
    enabled = [k.upper().replace("SSL ", "SSLv").replace("TLS ", "TLS ") for k, v in protos.items() if v]
    ss = ss or {}
    tls = {"subject": (t or {}).get("subject_cn") or ss.get("subject") or "",
           "issuer": (t or {}).get("issuer_cn") or ss.get("issuer") or "",
           "expires": na, "days_left": days,
           "grade": _grade(expired, self_signed, ssl23, heart, tls10, weak), "protocols": enabled or ([str((t or {}).get("tls_version"))] if t else []),
           "cipher": (t or {}).get("cipher") or "", "self_signed": self_signed or bool(ss.get("self_signed")),
           "key": ss.get("key") or "", "sig_algo": ss.get("sig_algo") or ""}
    # certificate identity for attribution pivots (easm/attribution.py): the SAN list and the subject organisation
    sans = (t or {}).get("subject_an") or []
    if isinstance(sans, list) and sans:
        tls["sans"] = [str(x).strip().lower() for x in sans if x][:100]
    org = (t or {}).get("subject_org") or ""
    if isinstance(org, list):
        org = org[0] if org else ""
    if org:
        tls["org"] = str(org)[:200]
    return tls, vulns


# ------------------------------------------------------------------ nikto (bounded safe checks)
_NIKTO_SELF_ERROR_RE = re.compile(r"^(unable to|could not|failed to|connection (refused|failed|reset)|timed out|"
                                  r"error:|no response)", re.I)


def nikto_items(data):
    """Nikto's JSON vulnerability entries that are findings.

    Nikto reports its own failures in the SAME array as findings: `{"id": "FAIL", "msg": "Unable to connect to
    45.33.32.156:80."}` was stored, alerted on and shown as a low-severity "web server misconfiguration" — the
    engine not reaching the port is not a finding on the asset. The missing-security-header notes are dropped as
    well: httpx already reports them, on every host."""
    out = []
    for h in (data if isinstance(data, list) else [data]) or []:
        for v in (h or {}).get("vulnerabilities", []):
            msg = (v.get("msg") or "").strip()
            if not msg or "Suggested security header missing" in msg \
                    or _NIKTO_SELF_ERROR_RE.match(msg) or str(v.get("id") or "").upper() == "FAIL":
                continue
            out.append(v)
    return out


def nikto_probe(ip, port, scheme, maxtime=40):
    exe = sources.tool_exe("nikto")
    if not exe:
        return []
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        # Tuning 1 interesting files, 2 misconfiguration, 3 info disclosure, b software id, d web-service, e admin console.
        # Left out on purpose: 4 injection, 5 remote retrieval, 6 DoS, 7 retrieval, 8 command exec, 9 SQLi, a auth bypass, c source inclusion.
        _run([exe, "-h", f"{scheme}://{ip}:{port}", "-maxtime", f"{maxtime}s", "-Tuning", "123bde", "-nointeractive", "-ask", "no",
              "-Format", "json", "-o", path], timeout=maxtime + 20)   # -maxtime overruns by seconds, not by 45
        try:
            with open(path) as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return []
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    out, seen = [], set()
    for v in nikto_items(data):
        msg = (v.get("msg") or "").strip()
        vid = f"nikto-{v.get('id') or v.get('OSVDB') or v.get('CheckID')}-{hashlib.md5(msg.encode()).hexdigest()[:6]}"
        if vid in seen:
            continue
        seen.add(vid)
        low = msg.lower()
        sev = "high" if re.search(r"\.git|\.env|backup|\.bak|\.sql|passwd|credentials|private key", low) else \
              "medium" if re.search(r"directory (indexing|listing)|default|admin|login|phpinfo|debug|exposed", low) else \
              "info" if re.search(r"header|allowed http methods|uncommon|x-frame|deprecated", low) else "low"  # hygiene notes, not findings
        out.append({"port": port, "vuln_id": vid, "name": msg[:140], "severity": sev, "cvss": 0, "source": "nikto",
                    "category": "Web server misconfiguration", "kev": 0, "epss": 0, "remediation": "Review the nikto finding and harden the web server.",
                    "info": {"url": f"{scheme}://{ip}:{port}{v.get('url') or ''}", "refs": v.get("references") or ""}})
        if len(out) >= 15:
            return out
    return out


# ------------------------------------------------------------------ per-host entry point
def enrich_host(ip, rec, s, profile, phase=lambda m: None, allow_shot=True):
    """Run the enabled web / TLS engines on one host record. Returns a record to merge ({ports, vulns, web}) and,
    under `failed`, the engine binaries that never answered — the scanner must not read their silence as proof
    that last scan's finding on this host is fixed."""
    ports = rec.get("ports") or []
    web_t = web_targets(ports)
    out = {"ports": [], "vulns": [], "web": []}
    bad = set()
    _engine_sink.set(bad)
    if web_t and s.get("httpx_enabled", "1") == "1":
        phase(f"httpx {ip}")
        out["web"], hv = httpx_probe(ip, web_t)
        out["vulns"] += hv
    if web_t and out["web"] and allow_shot and s.get("screenshot_enabled", "1") == "1":
        phase(f"screenshot {ip}")
        shots = screenshot_probe(ip, web_t, hostname=(rec.get("hostname") or ""))
        for w in out["web"]:
            if w["port"] in shots:
                w["screenshot"] = shots[w["port"]]
    # After httpx, the TLS audit, nikto and the WAF / tech fingerprint are independent of one another. Run one after
    # another they summed to ~110s per host (testssl 45s + nikto 40s per port + wafw00f 40s + whatweb 40s caps); run
    # together the host costs the slowest of them. Results are collected first and merged here, on one thread.
    from .jobctx import JobPool as ThreadPoolExecutor
    tl = tls_ports(ports, web_t)
    tls_on = tl and (s.get("tlsx_enabled", "1") == "1" or s.get("sslscan_enabled", "1") == "1" or s.get("testssl_enabled", "1") == "1")

    def _one_tls(idx, port):
        return port, tls_probe(ip, port, use_tlsx=s.get("tlsx_enabled", "1") == "1",
                               use_sslscan=s.get("sslscan_enabled", "1") == "1",
                               include_testssl=(idx == 0 and s.get("testssl_enabled", "1") == "1"))

    jobs = []

    def _submit(ex, fn, *args):
        # A worker thread has its own context, so the sink set on this thread would be invisible there and a probe
        # that times out in the pool would be lost. Re-binding the host's `bad` set inside the task keeps the
        # failure accounting per host even though pool threads are reused across hosts.
        def _task():
            _engine_sink.set(bad)
            return fn(*args)
        return ex.submit(_task)

    with ThreadPoolExecutor(max_workers=6) as ex:
        if tls_on:
            phase(f"tls {ip} · {len(tl[:6])} port(s)")
            jobs += [("tls", _submit(ex, _one_tls, i, p)) for i, p in enumerate(tl[:6])]
        if s.get("nikto_enabled", "1") == "1" and web_t:
            phase(f"nikto {ip}")
            jobs += [("nikto", _submit(ex, nikto_probe, ip, port, scheme)) for port, scheme in web_t[:2]]
        if out["web"]:
            # works on the httpx rows in place (waf / tech fields only); the TLS merge below touches other fields
            jobs.append(("fp", _submit(ex, _augment_web_fingerprint, ip, out["web"], s, phase)))
        for kind, fut in jobs:
            try:
                res = fut.result()
            except Exception:  # noqa: BLE001 — one probe failing must not drop the others' results
                # The job died, so every engine that job was going to answer for answered with nothing.
                bad.update(_JOB_ENGINES.get(kind, ()))
                continue
            if kind == "tls":
                port, (tls, tv) = res
                if tls:
                    out["ports"].append({"port": port, "proto": "tcp", "service": "", "product": "", "version": "", "tls": tls, "source": "tlsx"})
                    out["vulns"] += tv
                    for w in out["web"]:
                        if w["port"] == port:
                            w["tls_grade"] = tls["grade"]
                            w["tls"] = tls
            elif kind == "nikto":
                out["vulns"] += res or []
    out["failed"] = bad
    return out


def _stamp_web_source(w, engine):
    srcs = {x for x in str(w.get("source") or "").split("+") if x}
    srcs.add(engine)
    w["source"] = "+".join(sorted(srcs))


def _augment_web_fingerprint(ip, web_rows, s, phase):
    """Use-if-installed extras on the primary web service: wafw00f (WAF), whatweb (tech), cdncheck (CDN)."""
    primary = web_rows[0]
    url = f"{primary.get('scheme', 'https')}://{ip}:{primary.get('port')}"
    if s.get("wafw00f_enabled", "1") == "1" and sources.tool_exe("wafw00f"):
        phase(f"wafw00f {ip}")
        o = _run([sources.tool_exe("wafw00f"), "-a", "-o", "-", url], timeout=40)
        m = re.search(r"is behind (.+?)(?: WAF| \()", o) or re.search(r"is behind (.+)", o)
        if m:
            waf = m.group(1).strip().rstrip(".")
            for w in web_rows:
                w["waf"] = w.get("waf") or waf
                _stamp_web_source(w, "wafw00f")
    if s.get("whatweb_enabled", "1") == "1" and sources.tool_exe("whatweb"):
        phase(f"whatweb {ip}")
        o = _run([sources.tool_exe("whatweb"), "--log-json=-", "--no-errors", "-a", "1", url], timeout=40)
        techs = set()
        for line in o.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            techs |= set((d.get("plugins") or {}).keys())
        drop = {"HTTPServer", "Title", "IP", "Country", "RedirectLocation", "UncommonHeaders", "Strict-Transport-Security"}
        techs = [t for t in sorted(techs) if t not in drop]
        if techs:
            cur = list(primary.get("tech") or [])
            primary["tech"] = list(dict.fromkeys(cur + techs))[:20]
            _stamp_web_source(primary, "whatweb")
    if s.get("cdncheck_enabled", "1") == "1" and sources.tool_exe("cdncheck"):
        phase(f"cdncheck {ip}")
        # -nc: cdncheck colours its output even with -silent, and the ANSI codes broke this match (it never hit)
        o = re.sub(r"\x1b\[[0-9;]*m", "", _run([sources.tool_exe("cdncheck"), "-silent", "-resp", "-nc", "-duc", "-i", ip], timeout=20))
        m = re.search(r"\[(cdn|waf|cloud)\]\s*\[([^\]]+)\]", o)
        if m:
            for w in web_rows:
                if m.group(1) == "waf":
                    w["waf"] = w.get("waf") or m.group(2)
                else:
                    w["cdn"] = w.get("cdn") or m.group(2)
                _stamp_web_source(w, "cdncheck")


# ------------------------------------------------------------------ sub-domain recon (domain targets only)
def amass_passive(domain, timeout=90):
    """OWASP Amass passive enumeration (no DNS brute force, no resolution). Returns a set of names.
    Bounded to 90s — passive amass finds the bulk of its names early and its long tail is largely redundant
    with subfinder, so a hard cap keeps the recon phase responsive without measurably losing coverage."""
    exe = sources.tool_exe("amass")
    if not exe:
        return set()
    out = _run([exe, "enum", "-passive", "-silent", "-nocolor", "-timeout", "3", "-d", domain], timeout=timeout)
    names = set()
    for line in out.splitlines():
        m = re.match(r"([a-z0-9._-]+\." + re.escape(domain.lower()) + r")\b", line.strip().lower())
        if m:
            names.add(m.group(1).lstrip("."))
    return names


def _theharvester(osint, domain, emails):
    """theHarvester's (hosts, e-mails) shaped like every other name source here: {host: source}. The e-mails are
    handed to the caller's list on the way, which is why this is a function and not a lambda."""
    hosts, mails = osint.theharvester(domain)
    if emails is not None:
        emails.extend(mails)
    return {n: "theHarvester" for n in hosts}


def subdomains(domain, s, phase=lambda m: None, emails=None, records=None):
    """Passive sub-domain discovery (subfinder + OWASP Amass) and resolution (dnsx). Returns [{host, ips, source}].
    Intelligence only — a discovered name is recorded, never auto-scanned, because it is not in the seed list.
    Pass a list as `emails` to also receive the e-mail addresses theHarvester harvested for the same domain, and a list
    as `records` to receive every DNS record (A / AAAA / CNAME / MX / NS / TXT) of the domain and all its names — one
    dnsx pass serves both the address list and the takeover check."""
    domain = (domain or "").lower()
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        return []
    found = {}  # host -> source
    sf = sources.tool_exe("subfinder")
    sf_on = bool(sf) and s.get("subfinder_enabled", "1") == "1"
    am_on = bool(sources.tool_exe("amass")) and s.get("amass_enabled", "1") == "1"
    passive_sources = {x.strip().lower() for x in (s.get("passive_sources") or "").split(",")}
    ct_on = "crtsh" in passive_sources

    def _sf():
        acc = {}
        for l in _run([sf, "-d", domain, "-silent", "-timeout", "20", "-max-time", "2"], timeout=120).splitlines():
            n = l.strip().lower()
            if n.endswith(domain):
                acc[n] = "subfinder"
        return acc

    def _am():
        return {n: "amass" for n in amass_passive(domain)}

    def _ct():
        return {n: "crt.sh" for n in cached_call("crtsh-subdomains", domain, 86400, lambda: sources.crtsh_names(domain, limit=500))}

    # Every name-harvesting source runs at once: they are independent HTTP/DNS lookups whose results are only unioned
    # afterwards, and serialising them stacked 84 s (subfinder + crt.sh) on top of 57 s (the free OSINT chain) for the
    # same answer. The nested OSINT gather keeps its own pool, so the wall clock is the slowest group, not the sum.
    jobs = []
    if sf_on:
        jobs.append(("subfinder", _sf))
    if am_on:
        jobs.append(("amass", _am))
    if ct_on:
        jobs.append(("crt.sh", _ct))
    try:
        from . import osint
    except Exception:  # noqa: BLE001 - OSINT breadth is best-effort, never break the scan
        osint = None
    if osint is not None:
        jobs.append(("osint", lambda: osint.gather_subdomains(domain, s, lambda m: None)))
        if s.get("theharvester_enabled", "1") == "1":
            jobs.append(("theHarvester", lambda: _theharvester(osint, domain, emails)))
    if jobs:
        phase("passive sub-domain discovery · " + " + ".join(name for name, _fn in jobs))
        with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
            futs = [ex.submit(fn) for _name, fn in jobs]
            parts = []
            for fut in futs:
                try:
                    parts.append(fut.result() or {})
                except Exception:  # noqa: BLE001 - one source failing must not lose the others' names
                    continue
    else:
        parts = []
    for part in parts:
        for n, src in part.items():
            found.setdefault(n, src)
    names = sorted(found)[:2000]
    ips = {}
    if s.get("dnsx_enabled", "1") == "1":
        # ONE dnsx pass over the domain and every name found, with every record type. It used to be two: an A-only pass
        # here, then a full-record pass capped at the first 200 names (resolving ones first) — so the names that do NOT
        # resolve, typically dangling CNAMEs, never reached the takeover check.
        recs = dns_records([domain] + names, s, phase, cap=2001)
        for r in recs:
            if r["type"] == "A":
                ips.setdefault(r["host"], []).append(r["value"])
        if records is not None:
            records.extend(recs)
    if not names:
        return []
    # names that resolve first (they are the live ones), then the rest alphabetically
    return [{"host": n, "ips": ips.get(n, []), "source": found.get(n, "subfinder")}
            for n in sorted(names, key=lambda n: (not ips.get(n), n))]


def dns_records(hosts, s, phase=lambda m: None, cap=2001):
    """Resolve A / AAAA / CNAME / MX / NS / TXT for a set of host names with dnsx. Returns [{host, type, value}]."""
    dx = sources.tool_exe("dnsx")
    hosts = [h for h in dict.fromkeys(hosts) if h][:cap]
    if not dx or not hosts:
        return []
    phase(f"dnsx records · {len(hosts)} names")
    out = []
    raw = _run([dx, "-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp", "-retry", "1"],
               stdin="\n".join(hosts), timeout=300)
    for line in raw.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        host = (d.get("host") or "").lower()
        if not host:
            continue
        for typ, key in (("A", "a"), ("AAAA", "aaaa"), ("CNAME", "cname"), ("MX", "mx"), ("NS", "ns"), ("TXT", "txt")):
            for val in (d.get(key) or []):
                out.append({"host": host, "type": typ, "value": str(val)[:300]})
    return out


def _ripestat_prefixes(asn):
    """Announced IPv4 prefixes for an AS number via RIPEstat (keyless, reliable). Returns [cidr, ...]."""
    data, _ = sources._get(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}", timeout=25, retries=2)
    pref = ((data or {}).get("data") or {}).get("prefixes") or []
    return [p["prefix"] for p in pref if p.get("prefix") and ":" not in p["prefix"]]


def _asn_of_ip(ip):
    data, _ = sources._get(f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}", timeout=20, retries=2)
    asns = ((data or {}).get("data") or {}).get("asns") or []
    return str(asns[0]["asn"]) if asns else None


def asn_cidrs(seed, s):
    """Expand an ASN (AS9498), an IP, or an org name to its announced CIDRs. Returns [cidr, ...].
    Primary source is RIPEstat (keyless); asnmap is used for org lookups only when a PDCP key is configured."""
    seed = (seed or "").strip()
    if not seed or s.get("asnmap_enabled", "1") != "1":
        return []

    def _compute():
        asn = None
        m = re.fullmatch(r"(?i)as(\d+)", seed)
        if m:
            asn = m.group(1)
        elif re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", seed):
            asn = _asn_of_ip(seed)
        if asn:
            return _ripestat_prefixes(asn)
        # org-name seed → asnmap (needs a free PDCP key); without a key we cannot resolve an org to an ASN
        exe, key = sources.tool_exe("asnmap"), s.get("pdcp_key", "")
        if exe and key:
            env = {**os.environ, "PDCP_API_KEY": key}
            try:
                p = subprocess.run([exe, "-org", seed, "-silent", "-duc"], capture_output=True, text=True, timeout=60, env=env)
                return [ln.strip() for ln in p.stdout.splitlines() if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}/\d+", ln.strip())]
            except (subprocess.TimeoutExpired, OSError):
                return []
        return []
    cidrs = cached_call("asn-cidrs", seed.lower(), 86400, _compute) or []
    return sorted({c for c in cidrs if not c.startswith(("0.", "127."))})


def katana_crawl(base_urls, s, timeout=180, cap=1000):
    """Crawl live web services for endpoints with katana. Returns a de-duped list of discovered URLs."""
    exe = sources.tool_exe("katana")
    if not exe or s.get("katana_enabled", "1") != "1" or not base_urls:
        return []
    tf = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    try:
        tf.write("\n".join(base_urls))
        tf.close()
        out = _run([exe, "-list", tf.name, "-silent", "-jc", "-d", "2", "-c", "10", "-timeout", "10", "-rl", "80"], timeout=timeout)
        urls = [l.strip() for l in out.splitlines() if l.strip().lower().startswith("http")]
        return list(dict.fromkeys(urls))[:cap]
    finally:
        try:
            os.remove(tf.name)
        except OSError:
            pass


# ------------------------------------------------------------------ page snapshots (HTML, favicon, login form, e-mails)
_SNAP_BYTES = 300_000      # cap per page: a snapshot is evidence, not a crawl
_FAV_BYTES = 200_000
_UA = "Mozilla/5.0 (compatible; AetherEASM/1.0; +attack-surface-inventory)"


def _murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32 — the favicon hash format used by Shodan and Censys (hash of the base64 of the icon)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & 0xFFFFFFFF
    n = len(data)
    rounded = n & ~3
    for i in range(0, rounded, 4):
        k = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    k = 0
    tail = n & 3
    if tail >= 3:
        k ^= data[rounded + 2] << 16
    if tail >= 2:
        k ^= data[rounded + 1] << 8
    if tail >= 1:
        k ^= data[rounded]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def favicon_hash(content: bytes):
    """Shodan-style favicon hash: signed murmur3 of the base64 (with newlines) of the icon bytes."""
    import base64
    h = _murmur3_32(base64.encodebytes(content))
    return h - 0x100000000 if h >= 0x80000000 else h


def _text_of(html: str) -> str:
    """Visible text only (scripts, styles and tags removed, whitespace collapsed) — the basis of change detection."""
    t = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", html)
    t = re.sub(r"(?s)<[^>]+>", " ", t)
    return re.sub(r"\s+", " ", t).strip().lower()


def _get_same_host(url, timeout=8, max_redirects=5):
    """GET that follows redirects ONLY while they stay on the same host name (scheme / port may change).

    requests' allow_redirects=True follows a Location anywhere — a scanned service answering 302 to
    http://169.254.169.254/latest/meta-data/ (cloud metadata), to localhost, or to any third party would have been
    fetched from inside the scanner and its body stored and served back by /api/easm/page-html (SSRF). A redirect
    off the host ends the fetch. Returns the final streamed Response, or None."""
    import requests
    from urllib.parse import urljoin, urlparse
    host = (urlparse(url).hostname or "").lower()
    cur = url
    for _ in range(max_redirects + 1):
        r = requests.get(cur, timeout=timeout, verify=False, allow_redirects=False, headers={"User-Agent": _UA}, stream=True)
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
            nxt = urljoin(cur, r.headers["location"])
            p = urlparse(nxt)
            r.close()
            if p.scheme not in ("http", "https") or (p.hostname or "").lower() != host:
                return None
            cur = nxt
            continue
        return r
    return None


def page_snapshot(ip, port, scheme, hostname=None, domains=(), snap_dir=None, timeout=8):
    """Fetch one web service's landing page once and record what it shows: a hash of its visible text (change
    detection), a gzipped HTML copy, the favicon hash, whether it presents a login form, and any e-mail addresses on
    it that belong to the seed's domains. Passive-safe: one GET per URL, no forms submitted, no credentials tried.
    Returns a dict, or None when the service did not answer."""
    import gzip
    import urllib3
    from urllib.parse import urljoin, urlparse
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    host = hostname or ip
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    base = f"{scheme}://{host}:{port}/"
    try:
        r = _get_same_host(base, timeout=timeout)
        if r is None:
            return None
        raw = r.raw.read(_SNAP_BYTES, decode_content=True) if r.raw else b""
        r.close()
    except Exception:  # noqa: BLE001
        return None
    html = raw.decode("utf-8", errors="ignore")
    text = _text_of(html)
    out = {"url": r.url or base, "status": r.status_code, "body_hash": hashlib.sha256(text.encode("utf-8")).hexdigest(),
           "login_form": 1 if re.search(r"<input[^>]+type\s*=\s*[\"']?password", html, re.I) else 0,
           "favicon_hash": None, "snapshot_path": None, "emails": []}
    # favicon: the declared icon, else the conventional /favicon.ico
    m = re.search(r"<link[^>]+rel\s*=\s*[\"'](?:shortcut )?icon[\"'][^>]*href\s*=\s*[\"']([^\"']+)", html, re.I)
    fav_url = urljoin(out["url"], m.group(1)) if m else urljoin(out["url"], "/favicon.ico")
    try:
        # the favicon may be declared on any host (a CDN); only fetch it from the scanned service itself
        fr = _get_same_host(fav_url, timeout=timeout) if (urlparse(fav_url).hostname or "").lower() == (urlparse(base).hostname or "").lower() else None
        if fr is None:
            raise ValueError("off-host favicon")
        fbytes = fr.raw.read(_FAV_BYTES, decode_content=True) if fr.raw else b""
        fr.close()
        if fr.status_code == 200 and fbytes and not fbytes.lstrip().startswith(b"<"):
            out["favicon_hash"] = favicon_hash(fbytes)
    except Exception:  # noqa: BLE001
        pass
    # e-mail addresses printed on the page, kept only when they belong to one of the seed's domains
    doms = {d.lower().lstrip("@") for d in domains if d}
    found = set()
    for em in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", html):
        dom = em.split("@", 1)[1].lower().rstrip(".")
        if any(dom == d or dom.endswith("." + d) for d in doms):
            found.add(em.lower())
    out["emails"] = sorted(found)[:50]
    # the HTML itself, gzipped, so the operator can look at exactly what was served
    if snap_dir:
        try:
            os.makedirs(snap_dir, exist_ok=True)
            path = os.path.join(snap_dir, f"{ip.replace(':', '_')}_{port}.html.gz")
            with gzip.open(path, "wb") as fh:
                fh.write(raw)
            out["snapshot_path"] = path
        except OSError:
            pass
    return out


# ------------------------------------------------------------------ site mirror: every HTML page a site serves
_LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#>]+)""", re.I)
_SKIP_EXT = re.compile(r"\.(css|m?js|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|otf|eot|pdf|zip|gz|json|xml|txt|mp4|mp3|avi|mov)(\?|$)", re.I)


def _norm_url(u):
    """Comparable form of a URL: lower-case scheme and host, default port and fragment dropped, no trailing slash."""
    from urllib.parse import urlparse
    p = urlparse(u)
    scheme = p.scheme.lower()
    netloc = p.netloc.lower()
    if (scheme == "http" and netloc.endswith(":80")) or (scheme == "https" and netloc.endswith(":443")):
        netloc = netloc.rsplit(":", 1)[0]
    path = p.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    return f"{scheme}://{netloc}{path}" + (f"?{p.query}" if p.query else "")


def _fetch_html(url, snap_dir, timeout=8):
    """One GET of a page. Returns (info, html): info is None when the URL is not an HTML page or did not answer."""
    import gzip
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        r = _get_same_host(url, timeout=timeout)
        if r is None:
            return None, ""
        raw = r.raw.read(_SNAP_BYTES, decode_content=True) if r.raw else b""
        r.close()
    except Exception:  # noqa: BLE001
        return None, ""
    ctype = (r.headers.get("content-type") or "").split(";")[0].strip().lower()
    if r.status_code >= 400:   # an error page is not the site's content: never mirror it
        return None, ""
    if not raw or ("html" not in ctype and not raw.lstrip()[:15].lower().startswith((b"<!doctype", b"<html"))):
        return None, ""
    html = raw.decode("utf-8", errors="ignore")
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    path = None
    try:
        os.makedirs(snap_dir, exist_ok=True)
        path = os.path.join(snap_dir, f"{hashlib.sha1(_norm_url(r.url or url).encode()).hexdigest()}.html.gz")
        with gzip.open(path, "wb") as fh:
            fh.write(raw)
    except OSError:
        path = None
    info = {"url": url, "final_url": r.url or url, "html_path": path, "body_hash": hashlib.sha256(_text_of(html).encode()).hexdigest(),
            "size": len(raw), "status": r.status_code, "title": (m.group(1).strip() if m else "")[:200],
            "content_type": ctype or "text/html"}
    return info, html


def mirror_site(start, snap_dir, max_pages=100, max_depth=3, timeout=8):
    """Follow a site's own links (same host only, HTML pages only, no forms submitted) from `start`, up to `max_depth`
    clicks deep and `max_pages` pages, and keep each page's HTML. Returns {url: info}."""
    from collections import deque
    from urllib.parse import urljoin, urlparse
    host = urlparse(start).netloc.lower()
    seen, out = set(), {}
    queue = deque([(start, 0)])
    while queue and len(out) < max_pages:
        url, depth = queue.popleft()
        key = _norm_url(url)
        if key in seen:
            continue
        seen.add(key)
        info, html = _fetch_html(url, snap_dir, timeout)
        if not info:
            continue
        out[url] = info
        if depth >= max_depth:
            continue
        for m in _LINK_RE.finditer(html):
            href = m.group(1).strip()
            if not href or href.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
                continue
            absu = urljoin(info["final_url"], href)
            p = urlparse(absu)
            if p.scheme not in ("http", "https") or p.netloc.lower() != host or _SKIP_EXT.search(p.path or ""):
                continue
            if _norm_url(absu) not in seen:
                queue.append((absu, depth + 1))
    return out


def mirror_pages(urls, snap_dir, workers=4):
    """HTML for a list of already-known page URLs (for example what katana found). Returns {url: info}."""
    from .jobctx import JobPool as _TPE

    def one(url):
        info, _html = _fetch_html(url, snap_dir)
        return url, info
    out = {}
    with _TPE(max_workers=max(1, min(workers, len(urls) or 1))) as ex:
        for url, info in ex.map(one, list(dict.fromkeys(urls))):
            if info:
                out[url] = info
    return out
