"""Fail fast on public sites this network cannot reach.

The public intel layers (GitHub PoC, trickest, CIRCL, NVD, EPSS, CISA KEV, ExploitDB, ...)
make one request per CVE. On a network that blocks those sites every request waits for its
full timeout, so scoring a few thousand CVEs could take hours and the scan looked stuck.

After a few consecutive connection failures to a public host it is marked down for a while
and further requests to it fail at once; scoring carries on with whatever is cached. Hosts
the admin configured (CrowdStrike, Tenable.sc, ServiceNow) are never short-circuited.
The per-host state is also what the UI shows as "public sources reachable or not".
"""

import logging
import threading
import time
from datetime import datetime, timezone

import httpx

logger = logging.getLogger(__name__)

_PUBLIC_SUFFIXES = (
    "github.com", "githubusercontent.com", "gitlab.com", "cisa.gov", "first.org",
    "epss.cyentia.com", "nist.gov", "circl.lu", "sploitus.com", "attackerkb.com", "greynoise.io",
    "vulncheck.com", "projectdiscovery.io", "trickest.com", "exploit-db.com",
    # Vendor advisory sources (app/advisories): keyless, public documents only.
    "osv.dev", "osv-vulnerabilities.storage.googleapis.com", "api.msrc.microsoft.com",
    "www.cisco.com", "cert-portal.siemens.com", "security.access.redhat.com",
)
FAILURES_TO_TRIP = 3
DOWN_SECONDS = 15 * 60

_lock = threading.Lock()
_state: dict[str, dict] = {}


def _public(host: str) -> bool:
    host = (host or "").lower()
    return any(host == s or host.endswith("." + s) for s in _PUBLIC_SUFFIXES)


def _iso_ts(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None


def status() -> list[dict]:
    """Per public host: ok / down, last success, last error, and when a host marked down is
    tried again (retry_at)."""
    now = time.time()
    with _lock:
        return [
            {"host": host, "reachable": not (s.get("down_until", 0) > now) and s.get("fails", 0) < FAILURES_TO_TRIP,
             "fails": s.get("fails", 0), "down": s.get("down_until", 0) > now,
             "retry_at": _iso_ts(s.get("down_until")) if s.get("down_until", 0) > now else None,
             "last_ok": s.get("last_ok"), "last_error": s.get("last_error"), "last_error_at": s.get("last_error_at")}
            for host, s in sorted(_state.items())
        ]


def host_state(host: str) -> dict | None:
    host = (host or "").lower()
    return next((row for row in status() if row["host"] == host), None)


def reset(host: str | None = None) -> None:
    """Forget the failures of one host (or of every host) so the next request really tries it -
    used by the connectivity test and "Reset and retry all"."""
    with _lock:
        if host is None:
            _state.clear()
        else:
            _state.pop(host.lower(), None)


def _ok(host: str) -> None:
    with _lock:
        s = _state.setdefault(host, {})
        s.update(fails=0, down_until=0, last_ok=datetime.now(timezone.utc).isoformat())


def _failed(host: str, exc: Exception) -> None:
    with _lock:
        s = _state.setdefault(host, {})
        s["fails"] = s.get("fails", 0) + 1
        s["last_error"] = CERT_HINT if is_cert_error(exc) else type(exc).__name__
        s["last_error_at"] = datetime.now(timezone.utc).isoformat()
        if s["fails"] >= FAILURES_TO_TRIP and not s.get("down_until", 0) > time.time():
            s["down_until"] = time.time() + DOWN_SECONDS
            logger.warning("Public source %s unreachable (%s); skipping it for %d min",
                           host, s["last_error"], DOWN_SECONDS // 60)


_original = httpx.HTTPTransport.handle_request
_installed = False

# Behind a TLS-inspecting proxy (Zscaler and the like) the public feeds fail certificate checks.
# An admin can switch verification off for the PUBLIC, keyless feeds only - never for hosts that
# carry credentials (CrowdStrike, Tenable.sc, ServiceNow). A saved admin preference overrides the startup default.
PUBLIC_SSL_VERIFY_KEY = "public_ssl_verify"
_verify_public = True  # fail closed until startup loads the deployment settings


def set_public_verify(verify: bool) -> None:
    global _verify_public
    _verify_public = bool(verify)
    logger.info("Anonymous feed certificate fallback: %s", "off" if _verify_public else "enabled")


def public_verify() -> bool:
    return _verify_public


def offline() -> bool:
    """PUBLIC_INTEL_OFFLINE=1: never call the public intel feeds (demo, CI, air-gapped
    installs). Scoring then runs on what is cached - the demo seed fills those caches."""
    import os

    return os.environ.get("PUBLIC_INTEL_OFFLINE", "").strip().lower() in ("1", "true", "yes")


def public_exception(request: httpx.Request) -> bool:
    """Apply the admin exception only to anonymous reads from known feed hosts."""
    if _verify_public or request.method != "GET" or request.url.scheme != "https":
        return False
    if request.url.host not in {
        "www.cisa.gov", "api.first.org", "epss.cyentia.com", "services.nvd.nist.gov",
        "cve.circl.lu", "gitlab.com", "raw.githubusercontent.com",
    }:
        return False
    safe_headers = {"host", "user-agent", "accept", "accept-encoding", "connection",
                    "if-none-match", "if-modified-since", "cache-control", "range"}
    safe_params = {"cve", "cveid", "startindex", "resultsperpage", "lastmodstartdate",
                   "lastmodenddate", "pubstartdate", "pubenddate", "limit", "offset", "date"}
    return (not request.url.userinfo and set(request.headers) <= safe_headers
            and all(key.lower() in safe_params for key in request.url.params))


def unknown_issuer(exc: BaseException) -> bool:
    """Recognize issuer failures even when httpcore wraps the TLS exception."""
    import ssl

    for _ in range(8):
        if exc is None:
            break
        if isinstance(exc, ssl.SSLCertVerificationError):
            code = getattr(exc, "verify_code", None)
            if code in {2, 18, 19, 20, 21, 27}:
                return True
        message = str(exc).lower()
        if (isinstance(exc, ssl.SSLCertVerificationError) or is_cert_error(exc)) and any(
            marker in message for marker in (
                "unknown ca", "unknown authority", "untrusted root", "not trusted by the trust provider",
                "unable to get local issuer", "self-signed certificate", "self signed certificate",
                "unable to verify the first certificate", "root certificate which is not trusted",
            )
        ):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def _guarded(self, request: httpx.Request) -> httpx.Response:
    host = request.url.host
    if not _public(host):
        return _original(self, request)
    if offline():
        raise httpx.ConnectError(f"{host} skipped: public intel is offline (PUBLIC_INTEL_OFFLINE)", request=request)
    with _lock:
        st = dict(_state.get(host, {}))
    if st.get("down_until", 0) > time.time():
        until = datetime.fromtimestamp(st["down_until"], timezone.utc).strftime("%H:%M UTC")
        raise httpx.ConnectError(
            f"{host} skipped: unreachable from this network ({FAILURES_TO_TRIP} failed attempts, last "
            f"{'certificate not trusted' if st.get('last_error') == CERT_HINT else st.get('last_error') or 'connection error'}; retry after {until} - or run the connectivity test)",
            request=request)
    try:
        try:
            response = _original(self, request)
        except httpx.ConnectError as exc:
            if not public_exception(request) or not unknown_issuer(exc):
                raise
            logger.warning("Retrying anonymous HTTPS feed on %s with an untrusted issuer", host)
            response = _original(_insecure_for(request), request)
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.ProxyError) as exc:
        _failed(host, exc)
        raise
    _ok(host)
    return response


_insecure_by_proxy: dict[str, httpx.HTTPTransport] = {}


def _insecure_for(request: httpx.Request) -> httpx.HTTPTransport:
    """The fallback transport for a public feed - through the same proxy the
    client would use (HTTPS_PROXY / NO_PROXY), so switching checks off never drops the proxy."""
    proxy = proxy_for(str(request.url))
    key = proxy or ""
    with _lock:
        transport = _insecure_by_proxy.get(key)
        if transport is None:
            transport = httpx.HTTPTransport(verify=False, proxy=proxy)
            _insecure_by_proxy[key] = transport
    return transport


def proxy_for(url: str) -> str | None:
    """The proxy httpx uses for `url` from the environment (HTTPS_PROXY / HTTP_PROXY /
    ALL_PROXY, NO_PROXY honoured), or None for a direct connection. Python does not read PAC
    files or the Windows / macOS proxy settings - see docs/network.md."""
    import urllib.request
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    proxies = urllib.request.getproxies_environment()
    host = parts.hostname or ""
    if proxies.get("no") and urllib.request.proxy_bypass_environment(host, proxies):
        return None
    proxy = proxies.get(parts.scheme) or proxies.get("all")
    if proxy and "://" not in proxy:
        proxy = "http://" + proxy
    return proxy or None


def mask_proxy(proxy: str | None) -> str | None:
    """A proxy URL with any user:password replaced, safe to show and log."""
    if not proxy:
        return None
    from urllib.parse import urlsplit

    parts = urlsplit(proxy)
    if parts.username or parts.password:
        netloc = "***:***@" + (parts.hostname or "") + (f":{parts.port}" if parts.port else "")
        return parts._replace(netloc=netloc).geturl()
    return proxy


def install() -> None:
    """Idempotent; called once at app start."""
    global _installed
    if not _installed:
        httpx.HTTPTransport.handle_request = _guarded
        _installed = True


# ---------------------------------------------------------------------------
# Certificate trust (Zscaler and other TLS-inspecting proxies)
# ---------------------------------------------------------------------------
# A TLS-inspecting proxy re-signs every HTTPS site with its own root certificate. That root
# is installed in the laptop's own trust store by IT, but Python does not read the OS store:
# httpx trusts certifi's bundle only, so CISA KEV, FIRST EPSS, NVD and the rest fail with
# CERTIFICATE_VERIFY_FAILED. On Python 3.13 there is a second cause: VERIFY_X509_STRICT is on
# by default and rejects proxy roots whose Basic Constraints are not marked critical
# (Zscaler's root among them).
#
# Fix, applied to every httpx client in the process (certificates are still verified,
# including the host name):
#  1. the OS trust store via `truststore`, when it is installed (pip install truststore);
#  2. plus certifi's bundle;
#  3. plus every extra root CA found in: EXTRA_CA_BUNDLE / SSL_CERT_FILE / REQUESTS_CA_BUNDLE
#     (a PEM file), EXTRA_CA_DIR, /certs (Docker), the repository's certs/ and backend/certs/;
#  4. without the X.509 strict flag (SSL_STRICT_X509=1 keeps it).

_ssl_ctx = None
_trust_info: dict = {"os_store": False, "os_certificates": 0, "extra_files": [], "strict_x509": True, "skipped": []}


def _env_on(name: str, default: bool) -> bool:
    import os

    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw not in ("0", "false", "no", "off")


def _candidate_ca_files() -> list[str]:
    import glob
    import os

    files: list[str] = []
    for var in ("EXTRA_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        value = os.environ.get(var, "").strip()
        if value and os.path.isfile(value) and value not in files and value != _MERGED_BUNDLE:
            files.append(value)
    here = os.path.dirname(os.path.abspath(__file__))
    folders = [os.environ.get("EXTRA_CA_DIR", "").strip(), "/certs",
               os.path.join(here, "..", "..", "certs"), os.path.join(here, "..", "certs")]
    seen: set[str] = set()
    for folder in folders:
        if not folder:
            continue
        real = os.path.realpath(folder)
        if real in seen or not os.path.isdir(real):
            continue
        seen.add(real)
        for pattern in ("*.pem", "*.crt", "*.cer"):
            for f in sorted(glob.glob(os.path.join(real, pattern))):
                if f not in files:
                    files.append(f)
    return files


def _pem_text(path: str) -> str | None:
    """PEM text of a certificate file; DER files (a Windows .cer export) are converted."""
    import ssl

    data = open(path, "rb").read()
    text = data.decode("utf-8", "ignore")
    if "BEGIN CERTIFICATE" in text:
        return text
    try:
        return ssl.DER_cert_to_PEM_cert(data)
    except Exception:  # noqa: BLE001
        return None


_MERGED_BUNDLE = "/tmp/vuln-platform-ca-bundle.pem"


def build_ssl_context():
    """The SSL context every outbound HTTPS call uses (see the note above). Always verifies."""
    import ssl

    import certifi

    global _trust_info
    info = {"os_store": False, "os_certificates": 0, "extra_files": [],
            "strict_x509": _env_on("SSL_STRICT_X509", False), "skipped": []}
    ctx = None
    if _env_on("SSL_USE_OS_TRUST_STORE", True):
        try:
            import truststore  # optional: pip install truststore

            ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=certifi.where())
            info["os_store"] = True
        except ImportError:
            ctx = None
        except Exception:  # noqa: BLE001 - fall back to certifi
            logger.exception("Could not use the OS trust store; using certifi's bundle")
            ctx = None
    if ctx is None:
        ctx = ssl.create_default_context(cafile=certifi.where())
    if _env_on("SSL_USE_OS_TRUST_STORE", True):
        info["os_certificates"] = _load_os_roots(ctx)
        info["os_store"] = info["os_store"] or info["os_certificates"] > 0
    for path in _candidate_ca_files():
        pem = _pem_text(path)
        if not pem:
            info["skipped"].append(path)
            logger.warning("Skipped %s: not a certificate (export it as PEM / Base-64)", path)
            continue
        try:
            ctx.load_verify_locations(cadata=pem)
            info["extra_files"].append(path)
        except ssl.SSLError as exc:
            info["skipped"].append(path)
            logger.warning("Skipped %s: %s", path, exc)
    strict = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if strict:
        try:
            if info["strict_x509"]:
                ctx.verify_flags |= strict
            else:
                ctx.verify_flags &= ~strict
        except (AttributeError, ValueError):
            info["strict_x509"] = bool(ctx.verify_flags & strict)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    _trust_info = info
    return ctx


def _load_os_roots(ctx) -> int:
    """Adds the operating system's own trusted roots to `ctx` with the standard library alone,
    so a Zscaler or VPN root that IT installed works even where truststore is missing. On
    Windows that is the ROOT and CA stores (the ones the browser uses); elsewhere OpenSSL's
    default locations (/etc/ssl/certs and the like). Returns how many certificates were read."""
    import ssl
    import sys

    count = 0
    if sys.platform == "win32":
        server_auth = "1.3.6.1.5.5.7.3.1"
        for store in ("ROOT", "CA"):
            try:
                found = ssl.enum_certificates(store)  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                continue
            for der, encoding, trust in found:
                if encoding != "x509_asn" or not (trust is True or server_auth in trust):
                    continue
                try:
                    ctx.load_verify_locations(cadata=der)
                    count += 1
                except (ssl.SSLError, ValueError):
                    continue
        return count
    try:
        before = len(ctx.get_ca_certs())
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
        count = max(0, len(ctx.get_ca_certs()) - before)
    except Exception:  # noqa: BLE001 - truststore contexts may not list or load them
        pass
    return count


UPLOAD_DIR_NAME = "certs"


def _upload_dir() -> str:
    """backend/certs: read at start (see _candidate_ca_files) and writable in Docker too,
    where the repository's certs/ is mounted read-only."""
    import os

    return os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", UPLOAD_DIR_NAME))


def add_root_certificate(data: bytes, filename: str = "") -> dict:
    """Trust one more root CA (an admin's upload of the company / Zscaler / VPN root), at once
    and after a restart: it is checked, saved to backend/certs and loaded into the live
    context every client shares, and the "unreachable" marks are cleared so feeds retry now.
    Certificates are still verified; this only adds an issuer to trust."""
    import hashlib
    import os
    import ssl

    text = data.decode("utf-8", "ignore")
    if "BEGIN CERTIFICATE" in text:
        pem = text
    else:
        try:
            pem = ssl.DER_cert_to_PEM_cert(data)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("Not a certificate. Export it from Windows as .cer (DER or Base-64) or as .pem.") from exc
    try:
        probe_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        probe_ctx.load_verify_locations(cadata=pem)
        certs = probe_ctx.get_ca_certs()
    except (ssl.SSLError, ValueError) as exc:
        raise ValueError(f"Not a readable certificate: {exc}") from exc
    if not certs:
        raise ValueError("The file holds no CA certificate (a server's own certificate cannot be used as a root).")
    subject = ", ".join(f"{k}={v}" for rdn in certs[0].get("subject", ()) for k, v in rdn)
    folder = _upload_dir()
    os.makedirs(folder, exist_ok=True)
    digest = hashlib.sha256(pem.encode()).hexdigest()[:12]
    stem = "".join(c if c.isalnum() or c in "-_" else "-" for c in os.path.splitext(os.path.basename(filename))[0])[:40] or "root"
    path = os.path.join(folder, f"uploaded-{stem}-{digest}.pem")
    with open(path, "w") as out:
        out.write(pem.strip() + "\n")
    ctx = ssl_context()
    ctx.load_verify_locations(cadata=pem)
    if path not in _trust_info["extra_files"]:
        _trust_info["extra_files"].append(path)
    reset()
    logger.info("Trusted an uploaded root certificate: %s", subject)
    return {"subject": subject, "file": os.path.basename(path), "certificates": len(certs)}


def ssl_context():
    global _ssl_ctx
    if _ssl_ctx is None:
        _ssl_ctx = build_ssl_context()
    return _ssl_ctx


def trust_info() -> dict:
    """What the process trusts, for the Public sources panel and troubleshooting."""
    import os

    ssl_context()
    return {
        "os_trust_store": _trust_info["os_store"],
        "os_certificates": _trust_info.get("os_certificates", 0),
        "extra_certificates": [os.path.basename(f) for f in _trust_info["extra_files"]],
        "skipped_files": [os.path.basename(f) for f in _trust_info["skipped"]],
        "strict_x509": _trust_info["strict_x509"],
    }


_patched_transports = False


def install_trust() -> None:
    """Make every httpx client that asks for default verification (verify=True) use
    ssl_context(). Explicit contexts and an admin's verify=False for a self-signed internal
    server are left alone. Also writes certifi + the extra CAs to one bundle for libraries
    that read REQUESTS_CA_BUNDLE (requests, urllib)."""
    import os

    global _patched_transports
    if not _patched_transports:
        for cls in (httpx.HTTPTransport, httpx.AsyncHTTPTransport):
            original_init = cls.__init__

            def __init__(self, *args, __orig=original_init, **kwargs):
                if kwargs.get("verify", True) is True and not args:
                    kwargs["verify"] = ssl_context()
                __orig(self, *args, **kwargs)

            cls.__init__ = __init__
        _patched_transports = True
    ctx_files = _candidate_ca_files()
    if ctx_files:
        try:
            import certifi

            with open(_MERGED_BUNDLE, "w") as out:
                out.write(open(certifi.where()).read())
                for f in ctx_files:
                    pem = _pem_text(f)
                    if pem:
                        out.write("\n" + pem.strip() + "\n")
            os.environ.setdefault("REQUESTS_CA_BUNDLE", _MERGED_BUNDLE)
        except Exception:  # noqa: BLE001 - never block startup on this
            logger.exception("Could not write the merged CA bundle")
    info = trust_info()
    logger.info("TLS trust: OS store %s, extra root CAs %s, strict X.509 %s",
                "on" if info["os_trust_store"] else "off (pip install truststore)",
                ", ".join(info["extra_certificates"]) or "none", "on" if info["strict_x509"] else "off")


def install_extra_cas(folder: str | None = None) -> int:
    """Kept for callers of the old name: installs the trust settings above and returns how
    many extra certificate files are trusted. `folder` is added as EXTRA_CA_DIR if given."""
    import os

    global _ssl_ctx
    if folder:
        os.environ.setdefault("EXTRA_CA_DIR", folder)
    _ssl_ctx = None
    install_trust()
    return len(_trust_info["extra_files"])


def is_cert_error(exc: BaseException) -> bool:
    text = f"{type(exc).__name__} {exc}"
    return "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text.lower()


CERT_HINT = ("TLS certificate not trusted - a TLS-inspecting proxy such as Zscaler is likely "
             "re-signing this site. Upload its root certificate with Add root certificate on the "
             "connectivity panel (or put it in certs/, see certs/README.md).")


# ---------------------------------------------------------------------------
# Outbound URL checks for admin-configured integrations
# ---------------------------------------------------------------------------
# Every integration that carries credentials (Jira, ServiceNow, CrowdStrike, Teams) is
# configured with a URL an admin types in. The checks below are the common floor applied
# before such a URL is stored or called: https only (credentials never travel in clear
# text), a real host name, no user:password@ part (which would smuggle credentials or
# disguise the real host), no fragment. Where the service lives on a known set of
# domains (Microsoft Teams webhooks), the host must also be on that list - the URL is then
# not a way to make this server call an arbitrary internal address.


class UnsafeUrlError(ValueError):
    """A configured URL failed the outbound checks. The message is safe to show an admin."""


def validate_outbound_url(url: str, *, label: str = "URL",
                          allowed_suffixes: tuple[str, ...] | None = None) -> str:
    """Returns the URL normalised (stripped, no trailing slash) or raises UnsafeUrlError."""
    from urllib.parse import urlsplit

    text = (url or "").strip()
    if not text:
        raise UnsafeUrlError(f"{label} is empty.")
    if any(ch in text for ch in ("\n", "\r", "\t", " ")):
        raise UnsafeUrlError(f"{label} must not contain spaces or line breaks.")
    try:
        parts = urlsplit(text)
        port = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise UnsafeUrlError(f"{label} is not a valid URL.") from exc
    if parts.scheme.lower() != "https":
        raise UnsafeUrlError(f"{label} must start with https://")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeUrlError(f"{label} has no host name.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UnsafeUrlError(f"{label} must not contain a user name or password.")
    if parts.fragment:
        raise UnsafeUrlError(f"{label} must not contain a # fragment.")
    if port is not None and not (0 < port < 65536):
        raise UnsafeUrlError(f"{label} has an invalid port.")
    if allowed_suffixes is not None and not any(
        host == suffix or host.endswith("." + suffix) for suffix in allowed_suffixes
    ):
        raise UnsafeUrlError(
            f"{label} host {host} is not allowed here (expected a host under: "
            + ", ".join(allowed_suffixes) + ")."
        )
    return text.rstrip("/") if not parts.query else text
