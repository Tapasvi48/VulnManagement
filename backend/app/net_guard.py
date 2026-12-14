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
    "nist.gov", "circl.lu", "sploitus.com", "attackerkb.com", "greynoise.io",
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


def status() -> list[dict]:
    """Per public host: ok / down, last success, last error."""
    now = time.time()
    with _lock:
        return [
            {"host": host, "reachable": not (s.get("down_until", 0) > now) and s.get("fails", 0) < FAILURES_TO_TRIP,
             "last_ok": s.get("last_ok"), "last_error": s.get("last_error"), "last_error_at": s.get("last_error_at")}
            for host, s in sorted(_state.items())
        ]


def _ok(host: str) -> None:
    with _lock:
        s = _state.setdefault(host, {})
        s.update(fails=0, down_until=0, last_ok=datetime.now(timezone.utc).isoformat())


def _failed(host: str, exc: Exception) -> None:
    with _lock:
        s = _state.setdefault(host, {})
        s["fails"] = s.get("fails", 0) + 1
        s["last_error"] = type(exc).__name__
        s["last_error_at"] = datetime.now(timezone.utc).isoformat()
        if s["fails"] >= FAILURES_TO_TRIP and not s.get("down_until", 0) > time.time():
            s["down_until"] = time.time() + DOWN_SECONDS
            logger.warning("Public source %s unreachable (%s); skipping it for %d min",
                           host, s["last_error"], DOWN_SECONDS // 60)


_original = httpx.HTTPTransport.handle_request
_installed = False

# Behind a TLS-inspecting proxy (Zscaler and the like) the public feeds fail certificate checks.
# An admin can switch verification off for the PUBLIC, keyless feeds only - never for hosts that
# carry credentials (CrowdStrike, Tenable.sc, ServiceNow). Off is opt-in, stored in app_setting.
PUBLIC_SSL_VERIFY_KEY = "public_ssl_verify"
_verify_public = True
_insecure_transport: httpx.HTTPTransport | None = None


def set_public_verify(verify: bool) -> None:
    global _verify_public, _insecure_transport
    _verify_public = bool(verify)
    if not _verify_public and _insecure_transport is None:
        _insecure_transport = httpx.HTTPTransport(verify=False)
    logger.info("Certificate checks for public intel sources: %s", "on" if _verify_public else "OFF")


def public_verify() -> bool:
    return _verify_public


def offline() -> bool:
    """PUBLIC_INTEL_OFFLINE=1: never call the public intel feeds (demo, CI, air-gapped
    installs). Scoring then runs on what is cached - the demo seed fills those caches."""
    import os

    return os.environ.get("PUBLIC_INTEL_OFFLINE", "").strip().lower() in ("1", "true", "yes")


def _guarded(self, request: httpx.Request) -> httpx.Response:
    host = request.url.host
    if not _public(host):
        return _original(self, request)
    if offline():
        raise httpx.ConnectError(f"{host} skipped: public intel is offline (PUBLIC_INTEL_OFFLINE)", request=request)
    with _lock:
        down = _state.get(host, {}).get("down_until", 0) > time.time()
    if down:
        raise httpx.ConnectError(f"{host} skipped: unreachable from this network", request=request)
    transport = self if _verify_public or _insecure_transport is None else _insecure_transport
    try:
        response = _original(transport, request)
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.ProxyError) as exc:
        _failed(host, exc)
        raise
    _ok(host)
    return response


def install() -> None:
    """Idempotent; called once at app start."""
    global _installed
    if not _installed:
        httpx.HTTPTransport.handle_request = _guarded
        _installed = True


def install_extra_cas(folder: str = "/certs") -> int:
    """Trust the root certificates in `folder` (e.g. a Zscaler root CA) for every outbound
    HTTPS call: certifi's bundle plus those files, set as SSL_CERT_FILE, which httpx reads.
    Returns how many certificates were added."""
    import glob
    import os

    files = sorted(
        f for pattern in ("*.pem", "*.crt", "*.cer") for f in glob.glob(os.path.join(folder, pattern))
    )
    if not files:
        return 0
    try:
        import certifi

        bundle = "/tmp/ca-bundle-with-extra.pem"
        with open(bundle, "w") as out:
            out.write(open(certifi.where()).read())
            for f in files:
                text = open(f, "rb").read().decode("utf-8", "ignore")
                if "BEGIN CERTIFICATE" not in text:
                    logger.warning("Skipped %s: not a PEM certificate (export it as Base-64 / PEM)", f)
                    continue
                out.write("\n" + text.strip() + "\n")
        os.environ["SSL_CERT_FILE"] = bundle
        os.environ["REQUESTS_CA_BUNDLE"] = bundle
        logger.info("Trusting %d extra root certificate file(s) from %s", len(files), folder)
        return len(files)
    except Exception:  # noqa: BLE001 - never block startup on this
        logger.exception("Could not load extra root certificates")
        return 0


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
