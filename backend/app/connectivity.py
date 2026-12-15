"""Connectivity diagnostics for every feed and integration (POST /api/system/connectivity/test).

For each source the console shows the exact URL it calls, the proxy in use and, step by step
with timings: DNS (addresses), TCP connect (or the proxy's CONNECT), the TLS handshake with the
certificate chain the server presented - so a Zscaler-issued certificate is visible - and the
HTTP status. A failure is put in plain words ("DNS failed", "Blocked by proxy (403)",
"Certificate not trusted: issued by Zscaler Root CA ...", "Timed out", "Offline mode on").

The TLS step always verifies the certificate. When the admin allows anonymous public
downloads through an untrusted proxy, report that exception separately from trust.
Integration checks send no credentials.

A test first forgets the host-down short-circuit for that host (net_guard.reset), so it always
really tries; "Reset and retry all" forgets it for every host.
"""

from __future__ import annotations

import base64
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
from sqlalchemy.orm import Session

from app import net_guard

# Replaced in tests (DNS failure without touching the network).
_getaddrinfo = socket.getaddrinfo

SAMPLE_CVE = "CVE-2021-44228"
USER_AGENT = "TelecomSec-VM connectivity test"
DEFAULT_TIMEOUT = 8.0

_last: dict[str, dict] = {}
_last_lock = threading.Lock()


@dataclass
class Source:
    id: str
    name: str
    group: str          # intel | exploit | advisory | integration
    url: str            # what the feed / integration is configured to call
    test_url: str       # the concrete URL requested by the test (templates filled in)
    role: str           # what it is used for
    sync: str | None    # intel | advisory:<key> | crowdstrike | None (nothing to sync)
    public: bool = True


def _fill(template: str) -> str:
    year = SAMPLE_CVE.split("-")[1]
    return template.replace("{year}", year).replace("{cve}", SAMPLE_CVE)


def sources(db: Session) -> list[Source]:
    """Every source this installation calls, with the URL it is configured with."""
    from app.advisories import config as adv_config
    from app.settings_store import get_crowdstrike_settings, get_secret, get_setting

    def setting(key: str) -> str:
        return str(get_setting(db, key) or "").strip()

    out: list[Source] = [
        Source("cisa_kev", "CISA KEV catalog", "intel", setting("kev_feed_url"), setting("kev_feed_url"),
               "Known exploited: a CVE in KEV is rated Critical and never scores below High.", "intel"),
        Source("epss", "FIRST EPSS API", "intel", setting("epss_api_base"),
               f"{setting('epss_api_base')}?cve={SAMPLE_CVE}",
               "Exploit probability for the public rating (EPSS 10%+ is High, 1%+ Medium).", "intel"),
        Source("epss_bulk", "FIRST EPSS daily file", "intel", setting("epss_bulk_url"), setting("epss_bulk_url"),
               "Every EPSS score in one file, used once the estate has many CVEs.", "intel"),
        Source("nvd", "NVD CVE API", "intel", setting("nvd_api_base"),
               f"{setting('nvd_api_base')}?cveId={SAMPLE_CVE}",
               "CVSS v3 and CWE when the scanner gives none; places a rating within its band.", "intel"),
        Source("circl", "CIRCL CVE search", "intel", setting("circl_api_base"),
               f"{setting('circl_api_base').rstrip('/')}/{SAMPLE_CVE}",
               "Reference links (advisories, PoC repositories) for a CVE.", "intel"),
        Source("exploitdb", "ExploitDB", "exploit", setting("exploitdb_csv_url"), setting("exploitdb_csv_url"),
               "Weaponized public exploit: public rating High (Critical with CVSS 9+).", "intel"),
        Source("metasploit", "Metasploit modules", "exploit", setting("metasploit_modules_url"),
               setting("metasploit_modules_url"), "Weaponized public exploit (Metasploit module).", "intel"),
        Source("nuclei", "Nuclei templates", "exploit", setting("nuclei_templates_url"),
               setting("nuclei_templates_url"), "Working detection / PoC template: public exploit exists.", "intel"),
        Source("github_poc", "PoC-in-GitHub", "exploit", setting("github_poc_url"), _fill(setting("github_poc_url")),
               "Public proof-of-concept repositories: public rating Medium (High with CVSS 7+).", "intel"),
        Source("trickest", "trickest/cve", "exploit", setting("trickest_cve_url"), _fill(setting("trickest_cve_url")),
               "Second PoC index, catches repositories PoC-in-GitHub misses.", "intel"),
    ]
    if get_secret(db, "vulncheck_api_key"):
        out.append(Source("vulncheck", "VulnCheck KEV", "exploit", setting("vulncheck_kev_url"),
                          setting("vulncheck_kev_url"), "Known exploited (superset of CISA KEV).", "intel"))

    cfg = adv_config.get_config(db)
    if cfg["csaf"].get("enabled"):
        for p in cfg["csaf"].get("providers") or []:
            if p.get("enabled") and p.get("metadata_url"):
                out.append(Source(f"csaf:{p['name']}", f"{p['name']} CSAF advisories", "advisory", p["metadata_url"],
                                  p["metadata_url"], "Vendor advisories: affected products, fixed versions, CVEs.",
                                  "advisory:csaf"))
    if cfg["msrc"].get("enabled"):
        base = str(cfg["msrc"].get("api_base") or "").rstrip("/")
        out.append(Source("msrc", "Microsoft MSRC", "advisory", base, f"{base}/updates",
                          "Microsoft security updates (CVRF): affected products and KBs.", "advisory:msrc"))
    if cfg["osv"].get("enabled"):
        base = str(cfg["osv"].get("api_base") or "").rstrip("/")
        out.append(Source("osv", "OSV.dev", "advisory", base, f"{base}/v1/vulns/GHSA-jfh8-c2jp-5v3q",
                          "Open-source package advisories (fixed versions per ecosystem).", "advisory:osv"))
    if cfg["ghsa"].get("enabled"):
        base = str(cfg["ghsa"].get("api_base") or "").rstrip("/")
        out.append(Source("ghsa", "GitHub advisories", "advisory", base, f"{base}/advisories?per_page=1",
                          "Reviewed GitHub security advisories.", "advisory:ghsa"))

    # Integrations: only when configured. Reachability only - no credentials are sent.
    if get_secret(db, "crowdstrike_client_id"):
        base = get_crowdstrike_settings(db)["api_base"]
        if base:
            out.append(Source("crowdstrike", "CrowdStrike Falcon API", "integration", base, base + "/",
                              "ExPRT rating, exploit status, actors - the main threat source.", "crowdstrike", False))
    try:
        from app.ingestion import tenable_sc

        base = tenable_sc.get_settings(db).get("base_url")
        if base:
            out.append(Source("tenable_sc", "Tenable.sc", "integration", base, base + "/rest/system",
                              "Scan results and targeted scans.", None, False))
    except Exception:  # noqa: BLE001 - a broken setting must not hide the other rows
        pass
    try:
        from app.integrations import servicenow

        base = servicenow.get_settings(db).get("instance_url")
        if base:
            out.append(Source("servicenow", "ServiceNow", "integration", base, base + "/",
                              "Remediation tickets and the exception register.", None, False))
    except Exception:  # noqa: BLE001
        pass
    try:
        from app.settings_store import get_jira_config

        base = get_jira_config(db).get("jira_server")
        if base:
            out.append(Source("jira", "Jira", "integration", base, base + "/rest/api/2/serverInfo",
                              "Remediation tickets.", None, False))
    except Exception:  # noqa: BLE001
        pass
    return [s for s in out if s.url]


# ---------------------------------------------------------------------------- probe


def _name(rdn) -> str:
    parts = []
    for rdn_set in rdn or ():
        for key, value in rdn_set:
            short = {"commonName": "CN", "organizationName": "O", "organizationalUnitName": "OU",
                     "countryName": "C"}.get(key)
            if short:
                parts.append(f"{short}={value}")
    return ", ".join(parts)


def _cn(rdn) -> str:
    for rdn_set in rdn or ():
        for key, value in rdn_set:
            if key == "commonName":
                return value
    return _name(rdn)


def _chain(sock: ssl.SSLSocket, verified: bool) -> list[dict]:
    try:
        certs = sock.get_verified_chain() if verified else sock.get_unverified_chain()
    except Exception:  # noqa: BLE001
        return []
    chain = []
    for cert in certs or []:
        info = _decode(cert)
        if not info:
            continue
        chain.append({"subject": _name(info.get("subject")), "issuer": _name(info.get("issuer")),
                      "subject_cn": _cn(info.get("subject")), "issuer_cn": _cn(info.get("issuer")),
                      "not_after": info.get("notAfter")})
    return chain


def _decode(cert) -> dict | None:
    """Subject / issuer / expiry of one certificate (DER bytes, or a 3.13 Certificate object).
    The standard library only decodes a certificate from a file, hence the temporary file."""
    import os
    import tempfile

    if hasattr(cert, "get_info"):
        try:
            return cert.get_info()
        except Exception:  # noqa: BLE001
            return None
    try:
        pem = ssl.DER_cert_to_PEM_cert(bytes(cert))
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(pem)
            return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        finally:
            os.unlink(path)
    except Exception:  # noqa: BLE001
        return None


class _StepFailed(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _ms(t0: float) -> int:
    return int((time.perf_counter() - t0) * 1000)


def _resolve(host: str, port: int, steps: list, label: str) -> list[str]:
    t0 = time.perf_counter()
    try:
        infos = _getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        steps.append({"step": label, "ok": False, "ms": _ms(t0), "detail": f"{host}: {exc}"})
        raise _StepFailed(f"DNS failed: {host} does not resolve from this machine. On a corporate network, set "
                          "HTTPS_PROXY to the proxy's host:port (see docs/network.md).") from exc
    addrs = []
    for info in infos:
        addr = info[4][0]
        if addr not in addrs:
            addrs.append(addr)
    steps.append({"step": label, "ok": True, "ms": _ms(t0), "detail": f"{host} -> {', '.join(addrs[:4])}",
                  "addresses": addrs[:4]})
    return addrs


def _connect(addrs: list[str], port: int, timeout: float, steps: list, label: str, what: str) -> socket.socket:
    t0 = time.perf_counter()
    last: Exception | None = None
    for addr in addrs[:3]:
        try:
            sock = socket.create_connection((addr, port), timeout=timeout)
            steps.append({"step": label, "ok": True, "ms": _ms(t0), "detail": f"connected to {addr}:{port}"})
            return sock
        except OSError as exc:
            last = exc
    timed_out = isinstance(last, (socket.timeout, TimeoutError))
    steps.append({"step": label, "ok": False, "ms": _ms(t0), "detail": f"{what}: {last}"})
    if timed_out:
        raise _StepFailed(f"Timed out connecting to {what} - a firewall drops the traffic, or the network "
                          "needs a proxy (set HTTPS_PROXY).")
    raise _StepFailed(f"Connection refused or unreachable ({what}): {last}")


def _proxy_connect(sock: socket.socket, proxy: str, host: str, port: int, timeout: float, steps: list) -> None:
    t0 = time.perf_counter()
    parts = urlsplit(proxy)
    lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}", f"User-Agent: {USER_AGENT}"]
    if parts.username:
        from urllib.parse import unquote

        token = base64.b64encode(f"{unquote(parts.username)}:{unquote(parts.password or '')}".encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    sock.settimeout(timeout)
    try:
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except (socket.timeout, TimeoutError) as exc:
        steps.append({"step": "proxy_connect", "ok": False, "ms": _ms(t0), "detail": "no answer to CONNECT"})
        raise _StepFailed("Timed out waiting for the proxy to open the tunnel.") from exc
    status_line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    try:
        code = int(status_line.split()[1])
    except (IndexError, ValueError):
        code = 0
    ok = 200 <= code < 300
    steps.append({"step": "proxy_connect", "ok": ok, "ms": _ms(t0), "detail": status_line or "no answer",
                  "status": code})
    if code == 407:
        raise _StepFailed("Blocked by proxy (407): the proxy wants a login. Put it in HTTPS_PROXY "
                          "(http://user:password@proxy:port) or ask IT for an unauthenticated route.")
    if code == 403:
        raise _StepFailed(f"Blocked by proxy (403): the proxy refuses {host}. Ask IT to allow this host.")
    if not ok:
        raise _StepFailed(f"The proxy answered {status_line or 'nothing'} to CONNECT {host}:{port}.")


def _tunnel(host: str, port: int, proxy: str | None, timeout: float, steps: list, record: bool = True) -> socket.socket:
    """A TCP connection to host:port - directly or through the proxy's CONNECT tunnel."""
    local = steps if record else []
    if proxy:
        p = urlsplit(proxy)
        p_port = p.port or (443 if p.scheme == "https" else 8080)
        addrs = _resolve(p.hostname or "", p_port, local, "proxy_dns")
        sock = _connect(addrs, p_port, timeout, local, "proxy_tcp", f"proxy {p.hostname}:{p_port}")
        try:
            _proxy_connect(sock, proxy, host, port, timeout, local)
        except BaseException:
            sock.close()
            raise
        return sock
    addrs = _resolve(host, port, local, "dns")
    return _connect(addrs, port, timeout, local, "tcp", f"{host}:{port}")


def _tls(host: str, port: int, proxy: str | None, timeout: float, steps: list, ctx: ssl.SSLContext,
         sock: socket.socket) -> dict:
    t0 = time.perf_counter()
    try:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            chain = _chain(tls, verified=True)
            version = tls.version()
        leaf = chain[0] if chain else {}
        steps.append({"step": "tls", "ok": True, "ms": _ms(t0),
                      "detail": f"{version}, certificate {leaf.get('subject_cn', '?')} issued by {leaf.get('issuer_cn', '?')}",
                      "chain": chain})
        return {"trusted": True, "chain": chain}
    except ssl.SSLCertVerificationError as exc:
        steps.append({"step": "tls", "ok": False, "ms": _ms(t0), "detail": f"certificate not trusted: {exc.verify_message}"})
        chain = _presented_chain(host, port, proxy, timeout)
        if chain:
            steps[-1]["chain"] = chain
        root = chain[-1]["issuer_cn"] if chain else ""
        if exc.verify_code == 62 or "hostname" in (exc.verify_message or "").lower():
            raise _StepFailed(f"Certificate does not match {host}: {exc.verify_message}.") from exc
        who = f"issued by {root}" if root else "issued by an unknown authority"
        hint = (" (Zscaler is re-signing HTTPS)" if "zscaler" in root.lower() else
                " (a TLS-inspecting proxy is likely re-signing HTTPS)" if root else "")
        raise _StepFailed(f"Certificate not trusted: {who}{hint}. Upload that root certificate with "
                          "Add root certificate above (on Windows: certmgr.msc, Trusted Root Certification "
                          "Authorities, export it as .cer). It takes effect at once.") from exc
    except (socket.timeout, TimeoutError) as exc:
        steps.append({"step": "tls", "ok": False, "ms": _ms(t0), "detail": "handshake timed out"})
        raise _StepFailed("Timed out during the TLS handshake.") from exc
    except (ssl.SSLError, OSError) as exc:
        steps.append({"step": "tls", "ok": False, "ms": _ms(t0), "detail": str(exc)[:200]})
        raise _StepFailed(f"TLS handshake failed: {str(exc)[:160]}") from exc


def _presented_chain(host: str, port: int, proxy: str | None, timeout: float) -> list[dict]:
    """The chain the server presented, read after verification already failed - only to name the
    issuer in the error. Diagnostic handshake: no request is sent and the socket is closed."""
    try:
        sock = _tunnel(host, port, proxy, timeout, [], record=False)
    except Exception:  # noqa: BLE001
        return []
    diag = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    diag.check_hostname = False
    diag.verify_mode = ssl.CERT_NONE  # read-only: nothing is sent over this connection
    try:
        with diag.wrap_socket(sock, server_hostname=host) as tls:
            return _chain(tls, verified=False)
    except Exception:  # noqa: BLE001
        return []
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _http(url: str, timeout: float, steps: list, verify) -> tuple[bool, str]:
    t0 = time.perf_counter()
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, verify=verify,
                          headers={"User-Agent": USER_AGENT}) as client:
            with client.stream("GET", url) as resp:
                code = resp.status_code
                location = resp.headers.get("location", "")
    except httpx.ProxyError as exc:
        steps.append({"step": "http", "ok": False, "ms": _ms(t0), "detail": str(exc)[:200]})
        text = str(exc)
        if "407" in text:
            return False, "Blocked by proxy (407): the proxy wants a login."
        if "403" in text:
            return False, "Blocked by proxy (403): the proxy refuses this host. Ask IT to allow it."
        return False, f"Proxy error: {text[:160]}"
    except httpx.TimeoutException:
        steps.append({"step": "http", "ok": False, "ms": _ms(t0), "detail": "no answer"})
        return False, "Timed out waiting for the server's answer."
    except httpx.TransportError as exc:
        steps.append({"step": "http", "ok": False, "ms": _ms(t0), "detail": str(exc)[:200]})
        if net_guard.is_cert_error(exc):
            return False, "Certificate not trusted - upload the proxy's root certificate with Add root certificate."
        if "offline" in str(exc).lower():
            return False, "Offline mode on (PUBLIC_INTEL_OFFLINE): public feeds are never contacted."
        return False, f"Request failed: {str(exc)[:160]}"
    detail = f"HTTP {code}" + (f" -> {location}" if location else "")
    if code == 407:
        steps.append({"step": "http", "ok": False, "ms": _ms(t0), "detail": detail, "status": code})
        return False, "Blocked by proxy (407): the proxy wants a login."
    if code == 403:
        steps.append({"step": "http", "ok": False, "ms": _ms(t0), "detail": detail, "status": code})
        return False, ("HTTP 403 Forbidden: the site or a proxy refused the request (a block page, a rate limit, "
                       "or an API key is needed).")
    if code >= 500:
        steps.append({"step": "http", "ok": False, "ms": _ms(t0), "detail": detail, "status": code})
        return False, f"Server error (HTTP {code}) - the site is up but failing; try again later."
    steps.append({"step": "http", "ok": True, "ms": _ms(t0), "detail": detail, "status": code})
    if code == 401:
        return True, "Reachable - the server wants credentials (HTTP 401); this test sends none."
    if code == 429:
        return True, "Reachable - rate limited right now (HTTP 429)."
    if 300 <= code < 400 and location.startswith("http://"):
        return True, f"Reachable, but it redirects to plain http ({location[:80]}) - HTTPS is kept."
    return True, f"Reachable (HTTP {code})."


def probe(url: str, *, timeout: float = DEFAULT_TIMEOUT, ctx: ssl.SSLContext | None = None,
          public: bool | None = None) -> dict:
    """Step-by-step test of one URL - see the module docstring."""
    started = time.perf_counter()
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if parts.scheme == "https" else 80)
    proxy = net_guard.proxy_for(url)
    is_public = net_guard._public(host) if public is None else public
    out: dict = {"url": url, "host": host, "port": port, "proxy": net_guard.mask_proxy(proxy),
                 "ok": False, "reason": "", "failed_step": None, "steps": [], "certificate": None,
                 "tested_at": datetime.now(timezone.utc).isoformat()}
    steps: list = out["steps"]
    if parts.scheme != "https":
        out["reason"] = "Not an https URL - feeds and integrations are only called over https."
        out["failed_step"] = "config"
        return out
    if is_public and net_guard.offline():
        out["reason"] = "Offline mode on (PUBLIC_INTEL_OFFLINE): public feeds are never contacted."
        out["failed_step"] = "offline"
        return out
    if is_public:
        net_guard.reset(host)  # the test always really tries
    ctx = ctx or net_guard.ssl_context()
    try:
        sock = _tunnel(host, port, proxy, timeout, steps)
        if proxy:
            steps.insert(0, {"step": "dns", "ok": True, "ms": 0, "detail": f"{host} is resolved by the proxy"})
        try:
            tls = _tls(host, port, proxy, timeout, steps, ctx, sock)
            out["certificate"] = {"trusted": True, "chain": tls["chain"]}
        except _StepFailed as exc:
            if not (is_public and isinstance(exc.__cause__, ssl.SSLCertVerificationError)
                    and net_guard.unknown_issuer(exc.__cause__)
                    and net_guard.public_exception(httpx.Request("GET", url))):
                raise
            out["certificate"] = {"trusted": False, "chain": steps[-1].get("chain", [])}
            steps[-1]["detail"] += ". Continuing under the anonymous feed exception."
        ok, reason = _http(url, timeout, steps, ctx)
        if ok and not out["certificate"]["trusted"]:
            reason += " Certificate untrusted. Anonymous feed exception enabled."
        out["ok"], out["reason"] = ok, reason
        if not ok:
            out["failed_step"] = "http"
    except _StepFailed as exc:
        out["reason"] = exc.reason
        out["failed_step"] = next((s["step"] for s in reversed(steps) if not s["ok"]), None)
        chain = next((s.get("chain") for s in steps if s.get("chain")), None)
        if chain:
            out["certificate"] = {"trusted": False, "chain": chain}
    out["duration_ms"] = _ms(started)
    return out


# ---------------------------------------------------------------------------- API helpers


def guard_note(host: str) -> dict | None:
    """The host-down short-circuit state in plain words, or None when the host is not marked."""
    st = net_guard.host_state(host)
    if not st:
        return None
    note = None
    if st.get("down") and st.get("retry_at"):
        at = datetime.fromisoformat(st["retry_at"]).astimezone()
        note = (f"Skipped: marked unreachable after {net_guard.FAILURES_TO_TRIP} failures "
                f"({st.get('last_error') or 'connection error'}), retry at {at:%H:%M}")
    return {**st, "note": note}


def proxy_summary() -> dict:
    import os

    def env(name: str) -> str | None:
        value = os.environ.get(name) or os.environ.get(name.lower())
        return value or None

    return {
        "https_proxy": net_guard.mask_proxy(env("HTTPS_PROXY")),
        "http_proxy": net_guard.mask_proxy(env("HTTP_PROXY")),
        "all_proxy": net_guard.mask_proxy(env("ALL_PROXY")),
        "no_proxy": env("NO_PROXY"),
        "note": ("Python reads the proxy from HTTPS_PROXY / NO_PROXY only - not from a PAC file or the "
                 "Windows / macOS settings. With Zscaler in tunnel mode no proxy is needed; only its root "
                 "certificate must be trusted."),
    }


def overview(db: Session) -> dict:
    rows = []
    with _last_lock:
        last = dict(_last)
    for s in sources(db):
        host = (urlsplit(s.test_url).hostname or "").lower()
        rows.append({**asdict(s), "host": host, "proxy": net_guard.mask_proxy(net_guard.proxy_for(s.test_url)),
                     "guard": guard_note(host) if s.public else None, "last_test": last.get(s.id)})
    return {"offline": net_guard.offline(), "proxy": proxy_summary(), "trust": net_guard.trust_info(),
            "verify": net_guard.public_verify(), "sources": rows}


def test(db: Session, source_id: str | None = None, *, timeout: float = DEFAULT_TIMEOUT) -> list[dict]:
    wanted = [s for s in sources(db) if source_id in (None, "", s.id)]

    def run(s: Source) -> dict:
        result = {"id": s.id, "name": s.name, **probe(s.test_url, timeout=timeout, public=s.public)}
        with _last_lock:
            _last[s.id] = result
        return result

    if len(wanted) <= 1:
        return [run(s) for s in wanted]
    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(run, wanted))


def reset_all() -> None:
    net_guard.reset()
    with _last_lock:
        _last.clear()


# Feed-status row (intel_feed_status.feed) -> the connectivity source behind it.
FEED_SOURCE = {"cisa_kev": "cisa_kev", "epss": "epss", "epss_bulk": "epss_bulk", "nvd": "nvd",
               "exploit_refs": "exploitdb", "vulncheck_kev": "vulncheck", "new_cves": "nvd"}


def feed_context(db: Session, feed: str) -> dict:
    """URL, host and the retry time for a feed-status row, so a failure says why and when."""
    sid = FEED_SOURCE.get(feed)
    src = next((s for s in sources(db) if s.id == sid), None) if sid else None
    if src is None:
        return {}
    host = (urlsplit(src.test_url).hostname or "").lower()
    guard = guard_note(host)
    return {"url": src.url, "host": host, "source_id": src.id,
            "retry_at": guard.get("retry_at") if guard else None,
            "guard_note": guard.get("note") if guard else None}
