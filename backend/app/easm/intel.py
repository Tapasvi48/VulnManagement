"""EASM passive intelligence — whois / RDAP, BGP routing and a one-shot passive lookup.

Everything here is **passive**: only the IP (or host name) is sent to a public registry / internet database, never a
single packet to the target itself. It answers the "who owns this, where is it routed, what is already known about it"
questions (the OWASP-Amass passive view) without touching the asset, so it is safe to run on any address.

Sources, all keyless:
  * RDAP        rdap.org -> the right RIR (APNIC/ARIN/RIPE/…): net range, org/holder, country, abuse contact, dates.
  * RIPEstat    prefix-overview + as-overview: the announced BGP prefix and its origin AS(es).
  * Shodan      InternetDB (via sources.internetdb): ports / CVEs / hostnames already recorded for the IP.
"""
import ipaddress
import re
import threading
import time

_tls = threading.local()
_IDENT_CACHE = {}          # "/24 key" -> identity dict (one whois/routing lookup serves a whole /24)
_IDENT_LOCK = threading.Lock()


def _session():
    if getattr(_tls, "s", None) is None:
        import requests
        _tls.s = requests.Session()
        _tls.s.headers["User-Agent"] = "EASM-attack-surface"
    return _tls.s


def _get(url, timeout=20, params=None, retries=2):
    last = ""
    for attempt in range(retries + 1):
        try:
            r = _session().get(url, timeout=timeout, params=params, allow_redirects=True)
        except Exception as e:  # noqa: BLE001
            last = str(e)[:160]
            time.sleep(0.6 * (attempt + 1))
            continue
        if r.status_code == 404:
            return None, "not found"
        if r.status_code >= 400:
            return None, f"HTTP {r.status_code}"
        try:
            return r.json(), None
        except ValueError:
            return None, "non-JSON response"
    return None, last or "request failed"


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# ------------------------------------------------------------------ RDAP whois
def _vcard(entity):
    """Pull fn / org / email / address out of an RDAP entity's jCard."""
    out = {"name": "", "email": "", "kind": ""}
    arr = (entity.get("vcardArray") or [None, []])[1]
    for v in arr:
        if not isinstance(v, list) or len(v) < 4:
            continue
        key, val = v[0], v[3]
        if key == "fn" and not out["name"]:
            out["name"] = val if isinstance(val, str) else " ".join(str(x) for x in val if x)
        elif key == "org" and not out["name"]:
            out["name"] = val if isinstance(val, str) else " ".join(str(x) for x in val if x)
        elif key == "email" and not out["email"]:
            out["email"] = val if isinstance(val, str) else ""
        elif key == "kind":
            out["kind"] = val
    return out


def _event(obj, action):
    for e in obj.get("events") or []:
        if e.get("eventAction") == action:
            return (e.get("eventDate") or "")[:10]
    return ""


def rdap_ip(ip):
    """RDAP whois for an IP via rdap.org (follows the bootstrap redirect to the owning RIR). Returns (dict, err)."""
    data, err = _get(f"https://rdap.org/ip/{ip}")
    if err or not isinstance(data, dict):
        return None, err or "no RDAP data"
    remarks = []
    for rm in data.get("remarks") or []:
        remarks += [d for d in (rm.get("description") or []) if d]
    org = abuse = admin = ""
    abuse_email = ""
    for e in data.get("entities") or []:
        roles = e.get("roles") or []
        vc = _vcard(e)
        nested = e.get("entities") or []
        if "abuse" in roles or e.get("handle", "").upper().startswith("IRT"):
            abuse = vc["name"] or e.get("handle", "")
            abuse_email = vc["email"] or next((_vcard(n)["email"] for n in nested if _vcard(n)["email"]), "")
        if "registrant" in roles or "administrative" in roles or "technical" in roles:
            org = org or vc["name"]
            admin = admin or vc["name"]
        if not abuse_email:
            for n in nested:
                if "abuse" in (n.get("roles") or []):
                    abuse_email = _vcard(n)["email"] or abuse_email
    net_name = data.get("name") or ""
    start, end = data.get("startAddress") or "", data.get("endAddress") or ""
    cidr = ""
    try:
        if start and end:
            nets = list(ipaddress.summarize_address_range(ipaddress.ip_address(start), ipaddress.ip_address(end)))
            cidr = ", ".join(str(n) for n in nets[:4]) + ("…" if len(nets) > 4 else "")
    except (ValueError, TypeError):
        cidr = ""
    return {
        "handle": data.get("handle") or "",
        "name": net_name, "org": org or (remarks[0] if remarks else ""), "description": remarks[:3],
        "range": f"{start} – {end}" if start and end else "", "cidr": cidr,
        "country": data.get("country") or "", "type": data.get("type") or "",
        "registry": (data.get("port43") or "").replace("whois.", "").split(".")[0].upper() or _rir_of(data),
        "abuse": abuse, "abuse_email": abuse_email,
        "registered": _event(data, "registration"), "last_changed": _event(data, "last changed"),
    }, None


_DOM_CACHE = {}            # "example.com" -> domain RDAP dict (registrar/expiry live only a day, so cache it)
_DOM_LOCK = threading.Lock()


def rdap_domain(domain):
    """RDAP registration record for a registered domain via rdap.org — registrar, expiry, status, nameservers and
    registrant. Returns (dict, err). Cached ~24h per domain so the Domains tab stays fast on re-render."""
    dom = re.sub(r"^www\.", "", str(domain or "").strip().lower().split("/")[0])
    if not dom or "." not in dom or is_ip(dom):
        return None, "not a domain"
    now = time.time()
    with _DOM_LOCK:
        hit = _DOM_CACHE.get(dom)
        if hit and now - hit[0] < 86400:
            return hit[1], None
    data, err = _get(f"https://rdap.org/domain/{dom}", timeout=12, retries=1)
    if err or not isinstance(data, dict):
        return None, err or "no RDAP data"
    registrar = ""
    for e in data.get("entities") or []:
        if "registrar" in (e.get("roles") or []):
            registrar = _vcard(e)["name"] or e.get("handle") or ""
            if registrar:
                break
    ns = [n.get("ldhName") or n.get("unicodeName") or "" for n in (data.get("nameservers") or [])]
    ns = [x for x in ns if x][:6]
    out = {
        "domain": dom,
        "registrar": registrar,
        "registered": _event(data, "registration"),
        "expiry": _event(data, "expiration"),
        "changed": _event(data, "last changed"),
        "status": ", ".join(data.get("status") or [])[:120],
        "nameservers": ns,
        "dnssec": bool((data.get("secureDNS") or {}).get("delegationSigned")),
    }
    with _DOM_LOCK:
        _DOM_CACHE[dom] = (now, out)
    return out, None


def _rir_of(data):
    links = " ".join(l.get("href", "") for l in (data.get("links") or []) if isinstance(l, dict))
    for rir in ("apnic", "arin", "ripe", "lacnic", "afrinic"):
        if rir in links.lower():
            return rir.upper()
    return ""


# ------------------------------------------------------------------ BGP routing (RIPEstat, keyless)
def routing(ip):
    """The announced BGP prefix and its origin AS(es) for an IP. Returns (dict, err)."""
    data, err = _get("https://stat.ripe.net/data/prefix-overview/data.json", params={"resource": ip})
    if err or not isinstance(data, dict):
        return None, err or "no routing data"
    d = data.get("data") or {}
    asns = [{"asn": f"AS{a.get('asn')}", "holder": a.get("holder") or ""} for a in d.get("asns") or []]
    block = (d.get("block") or {}).get("desc") or ""
    return {"prefix": d.get("resource") or "", "announced": bool(d.get("announced")),
            "asns": asns, "origin": asns[0]["asn"] if asns else "", "holder": asns[0]["holder"] if asns else "",
            "rir_block": block}, None


# ------------------------------------------------------------------ per-host identity (ASN + owner), cached per /24
def host_identity(ip):
    """{asn, asn_holder, netname, country, org} for one IP — the 'who owns this / where is it routed' summary used to
    group hosts on the dashboard and the host page. Cached per /24 so a whole range costs one pair of lookups."""
    if not is_ip(ip):
        return {}
    try:
        key = ".".join(ip.split(".")[:3]) if "." in ip else ip
    except Exception:  # noqa: BLE001
        key = ip
    with _IDENT_LOCK:
        if key in _IDENT_CACHE:
            return _IDENT_CACHE[key]
    route, _ = routing(ip)
    whois, _ = rdap_ip(ip)
    route = route or {}
    whois = whois or {}
    ident = {"asn": route.get("origin", ""), "asn_holder": route.get("holder", ""),
             "netname": whois.get("name", ""), "country": whois.get("country", ""),
             "org": whois.get("org", "") or route.get("holder", ""),
             "whois": {"rdap": whois, "routing": route}}
    with _IDENT_LOCK:
        _IDENT_CACHE[key] = ident
    return ident


def identities(ips, workers=6, cap=400):
    """{ip: identity} for a batch of live hosts (bounded, threaded, /24-cached)."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    ips = [i for i in ips if is_ip(i)][:cap]
    out = {}
    if not ips:
        return out
    with ThreadPoolExecutor(max_workers=min(workers, len(ips))) as ex:
        futs = {ex.submit(host_identity, ip): ip for ip in ips}
        for f in as_completed(futs):
            try:
                out[futs[f]] = f.result()
            except Exception:  # noqa: BLE001
                out[futs[f]] = {}
    return out


# ------------------------------------------------------------------ one-shot passive profile
def passive_profile(ip_or_host, settings=None):
    """Full passive profile for one IP or host: whois, routing and whatever Shodan InternetDB already knows.
    Never sends a packet to the target — safe to run on any address, scanned or not."""
    from . import sources
    host = ip_or_host.strip()
    ip = host
    resolved = ""
    if not is_ip(host):
        import socket
        try:
            ip = socket.gethostbyname(host)
            resolved = ip
        except OSError:
            ip = ""
    out = {"query": host, "ip": ip, "resolved": resolved, "whois": None, "routing": None,
           "passive": {"ports": [], "vulns": [], "hostnames": [], "cpes": [], "tags": []}, "errors": {}}
    if not ip:
        out["errors"]["resolve"] = "could not resolve host name"
        return out
    # the three lookups are independent remote calls — run them together so a cold profile costs the slowest one,
    # not the sum (sequentially this took ~25s and the host drawer looked frozen)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=3) as ex:
        fw, fr, fi = ex.submit(rdap_ip, ip), ex.submit(routing, ip), ex.submit(sources.internetdb, ip)
        (whois, werr), (route, rerr), (data, derr) = fw.result(), fr.result(), fi.result()
    out["whois"] = whois
    if werr:
        out["errors"]["whois"] = werr
    out["routing"] = route
    if rerr:
        out["errors"]["routing"] = rerr
    if derr:
        out["errors"]["internetdb"] = derr
    elif data:
        out["passive"] = {"ports": sorted(data.get("ports") or []), "vulns": sorted(data.get("vulns") or []),
                          "hostnames": data.get("hostnames") or [], "cpes": data.get("cpes") or [],
                          "tags": data.get("tags") or []}
    return out
