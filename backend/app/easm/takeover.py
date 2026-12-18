"""Subdomain-takeover detection.

Runs on the CNAME records the scan already resolves (easm.enrich.dns_records) — no raw sockets,
no root, so it is safe in any environment. Logic follows the community reference
can-i-take-over-xyz (https://github.com/EdOverflow/can-i-take-over-xyz):

  1. A sub-domain has a CNAME pointing at a third-party service (matched by the service's CNAME suffix).
  2. The pointed-at resource is UNCLAIMED, proven by either:
       - the CNAME target no longer resolving (NXDOMAIN)  — for providers flagged nxdomain, or
       - the service's HTTP "unclaimed" fingerprint string appearing in the page body.
  3. If an attacker can register that resource, they control content on the sub-domain → takeover.

Each finding is graded:  vulnerable -> high   edge (manual-verify) -> medium.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
import urllib.request

# service, [cname suffixes], fingerprint body-string (""=none), nxdomain-signal, status
# Sourced from can-i-take-over-xyz (vulnerable + edge-case providers; "not vulnerable" ones omitted).
FINGERPRINTS = [
    ("AWS/Elastic Beanstalk", ["elasticbeanstalk.com"], "", True, "vulnerable"),
    ("AWS/S3", ["s3.amazonaws.com", "s3-website", "s3.", "amazonaws.com/"], "The specified bucket does not exist", False, "vulnerable"),
    ("Agile CRM", ["agilecrm.com"], "Sorry, this page is no longer available.", False, "vulnerable"),
    ("Anima", ["animaapp.io"], "The page you were looking for does not exist.", False, "vulnerable"),
    ("Bitbucket", ["bitbucket.io"], "Repository not found", False, "vulnerable"),
    ("Campaign Monitor", ["createsend.com", "cmail.com"], "Trying to access your account?", False, "vulnerable"),
    ("Cargo Collective", ["cargocollective.com"], "404 Not Found", False, "vulnerable"),
    ("Digital Ocean", ["digitalocean.com"], "Domain uses DO name servers with no records in DO.", False, "vulnerable"),
    ("Discourse", ["trydiscourse.com"], "", True, "vulnerable"),
    ("Gemfury", ["furyns.com"], "404: This page could not be found.", False, "vulnerable"),
    ("GetResponse", ["gr8.com"], "With GetResponse Landing Pages, lead generation has never been easier", False, "vulnerable"),
    ("Ghost", ["ghost.io"], "Site unavailable", False, "vulnerable"),
    ("HatenaBlog", ["hatenablog.com"], "404 Blog is not found", False, "vulnerable"),
    ("Help Juice", ["helpjuice.com"], "We could not find what you're looking for.", False, "vulnerable"),
    ("Help Scout", ["helpscoutdocs.com"], "No settings were found for this company:", False, "vulnerable"),
    ("JetBrains", ["youtrack.cloud"], "is not a registered InCloud YouTrack", False, "vulnerable"),
    ("LaunchRock", ["launchrock.com"], "", False, "vulnerable"),
    ("Microsoft Azure", ["cloudapp.net", "cloudapp.azure.com", "azurewebsites.net", "blob.core.windows.net",
                         "azure-api.net", "azurehdinsight.net", "azureedge.net", "azurecontainer.io",
                         "database.windows.net", "azuredatalakestore.net", "search.windows.net", "azurecr.io",
                         "redis.cache.windows.net", "servicebus.windows.net", "trafficmanager.net"], "", True, "vulnerable"),
    ("Ngrok", ["ngrok.io"], "ngrok.io not found", False, "vulnerable"),
    ("Pantheon", ["pantheonsite.io"], "404 error unknown site!", False, "vulnerable"),
    ("Readme.io", ["readme.io"], "The creators of this project are still working on making everything perfect!", False, "vulnerable"),
    ("Readthedocs", ["readthedocs.io"], "The link you have followed or the URL that you entered does not exist.", False, "vulnerable"),
    ("Short.io", ["short.io"], "Link does not exist", False, "vulnerable"),
    ("Strikingly", ["strikinglydns.com", "s.strikinglydns.com"], "PAGE NOT FOUND.", False, "vulnerable"),
    ("Surge.sh", ["surge.sh"], "project not found", False, "vulnerable"),
    ("SurveySparrow", ["surveysparrow.com"], "Account not found.", False, "vulnerable"),
    ("Tave", ["uberflip.com", "read.uberflip.com"], "The URL you've accessed does not provide a hub.", False, "vulnerable"),
    ("Uptimerobot", ["stats.uptimerobot.com"], "page not found", False, "vulnerable"),
    ("Wordpress", ["wordpress.com"], "Do you want to register", False, "vulnerable"),
    # edge cases — fingerprint can match but the provider sometimes blocks re-registration; flag for manual review
    ("GitHub Pages", ["github.io"], "There isn't a GitHub Pages site here.", False, "edge"),
    ("Heroku", ["herokuapp.com", "herokudns.com", "herokussl.com"], "No such app", False, "edge"),
    ("Shopify", ["myshopify.com"], "Sorry, this shop is currently unavailable.", False, "edge"),
    ("Fastly", ["fastly.net", "fastlylb.net"], "Fastly error: unknown domain", False, "edge"),
    ("Netlify", ["netlify.app", "netlify.com"], "Not Found - Request ID:", False, "edge"),
    ("Vercel", ["vercel.app", "vercel-dns.com"], "DEPLOYMENT_NOT_FOUND", False, "edge"),
    ("Webflow", ["proxy.webflow.com", "proxy-ssl.webflow.com", "webflow.io"], "The page you are looking for doesn't exist or has been moved.", False, "edge"),
    ("Wix", ["wixdns.net", "wix.com"], "Looks Like This Domain Isn't Connected To A Website Yet!", False, "edge"),
    ("Intercom", ["custom.intercom.help"], "Uh oh. That page doesn't exist.", False, "edge"),
    ("Tumblr", ["domains.tumblr.com"], "Whatever you were looking for doesn't currently exist at this address", False, "edge"),
    ("Tilda", ["tilda.ws"], "Please renew your subscription", False, "edge"),
    ("Zendesk", ["zendesk.com"], "Help Center Closed", False, "edge"),
]

_SEV = {"vulnerable": "high", "edge": "medium"}
_UA = "Aether-ASM/1.0 (+subdomain-takeover-check)"


def _service_for(cname: str):
    c = (cname or "").strip().strip(".").lower()
    if not c:
        return None
    for svc, suffixes, fp, nx, status in FINGERPRINTS:
        for suf in suffixes:
            s = suf.lower()
            if c == s or c.endswith("." + s) or s in c:
                return (svc, fp, nx, status)
    return None


def _resolves(name: str) -> bool:
    """True if the name resolves. A dangling CNAME target (NXDOMAIN / no address) returns False."""
    try:
        socket.getaddrinfo(name, None)
        return True
    except (socket.gaierror, UnicodeError, OSError):
        return False


def _public_address(host: str) -> bool:
    """True only when the name resolves to at least one global address. A discovered sub-domain can point at an
    internal host, and this check runs on the scan box — without it the check becomes a way to reach inside the
    network (SSRF)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    for info in infos:
        try:
            if ipaddress.ip_address(info[4][0]).is_global:
                return True
        except ValueError:
            continue
    return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx is not evidence of anything; following it would let a public host bounce the request to an internal one."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _http_body(host: str, timeout: float = 6.0) -> str:
    """Fetch the sub-domain over https then http; return the body (first 20 KB), '' on failure.
    The page is attacker-controlled either way, so TLS is not verified — what protects the scan host is
    _public_address() and not following redirects. A TLS error just means "try the next scheme"."""
    if not _public_address(host):
        return ""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(_NoRedirect)
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(f"{scheme}://{host}/", headers={"User-Agent": _UA})
            with opener.open(req, timeout=timeout) as r:
                return r.read(20000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 - any network/TLS/HTTP error just means "try the next scheme / give up"
            continue
    return ""


def check_cname(host: str, cname: str, do_http: bool = True):
    """Return a finding dict for one sub-domain->CNAME pair, or None if not a takeover candidate.

    finding = {host, cname, service, severity, status, confidence, evidence}
      confidence: 'confirmed' (fingerprint/NXDOMAIN matched) | 'potential' (points at provider, not proven)
    """
    svc = _service_for(cname)
    if not svc:
        return None
    service, fp, nx_signal, status = svc
    evidence, confidence = "", "potential"
    if nx_signal:
        # takeover is signalled by the CNAME target no longer resolving
        if not _resolves(cname):
            evidence, confidence = f"CNAME target {cname} does not resolve (NXDOMAIN)", "confirmed"
    if confidence != "confirmed" and fp and do_http:
        body = _http_body(host)
        if body and fp.lower() in body.lower():
            evidence, confidence = f"Unclaimed-service fingerprint matched: “{fp[:80]}”", "confirmed"
    if confidence != "confirmed":
        # points at a takeover-prone provider but we could not prove it is unclaimed — report as potential/low
        evidence = f"Sub-domain points at {service} ({cname}); could not confirm the resource is claimed"
    sev = _SEV.get(status, "medium")
    if confidence != "confirmed":
        sev = "low"
    return {"host": host, "cname": cname, "service": service, "severity": sev,
            "status": status, "confidence": confidence, "evidence": evidence}


def detect(dns_records, do_http: bool = True, phase=None):
    """Scan a list of {host,type,value} DNS records for takeover candidates. Returns a list of findings."""
    out, seen = [], set()
    cnames = [r for r in (dns_records or []) if (r.get("type") or "").upper() == "CNAME"]
    for i, r in enumerate(cnames):
        host, cname = (r.get("host") or "").strip().strip("."), (r.get("value") or "").strip().strip(".")
        if not host or not cname or (host, cname) in seen:
            continue
        seen.add((host, cname))
        if phase and i % 10 == 0:
            phase(f"takeover check · {i + 1}/{len(cnames)} CNAMEs")
        f = check_cname(host, cname, do_http=do_http)
        if f:
            out.append(f)
    return out
