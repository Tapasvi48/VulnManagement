"""Evidence classification: active scanning is truth, passive intelligence is an unverified delta.

Every port, finding and web record stores the engines that observed it (`source`, "+"-joined).
This module turns that string into an evidence class so the UI can never present a third-party
database's claim about our perimeter as something we actually measured."""
import re

# Engines that send packets to the target and observe the answer themselves.
ACTIVE = {
    "nmap", "masscan", "naabu", "discovery", "active", "httpx", "tlsx", "sslscan", "testssl",
    "nuclei", "nikto", "nessus", "openvas", "greenbone", "osp", "sn1per", "katana", "snapshot",
    "whatweb", "wafw00f", "cdncheck", "telecom",
    # vulnerability-scanner exports imported on the Import page: someone ran that scanner against the asset
    "qualys", "import",
    # Nmap's vulners NSE script reads the service banner we just collected and matches it against the CVE
    # database. It is our own probe (not a third-party API), so its version match is active evidence — but it
    # still is a version inference, not an exploit attempt, and the modal says so.
    "nmap-vulners",
    "bbot_active", "bbot_portscan",   # BBOT's own active probes (see bbot_token below)
}

# Port-discovery engines: they see a SYN-ACK and nothing more. On its own that is a lead, not a confirmed service —
# the scanner stores such ports as state 'unverified' until a service-level engine (nmap et al.) confirms them, so the
# evidence class must agree instead of badging a masscan-only port as measured "active" truth.
DISCOVERY = {"masscan", "naabu", "bbot_portscan"}

# Third-party intelligence about the target, gathered without touching it.
PASSIVE = {
    "shodan", "censys", "internetdb", "crtsh", "crt.sh", "alienvault", "otx", "virustotal",
    "urlscan", "securitytrails", "chaos", "subfinder", "amass", "passive", "anubis",
    "certspotter", "hackertarget", "wayback", "riddler", "threatcrowd", "dnsdumpster",
    "rapiddns", "gau",
    # The keyed reputation/breach providers. Each is an API call about the asset, not a packet to it, so a row from
    # one is a third-party claim. Missing from this set, an AbuseIPDB or LeakIX row classified as `unverified` —
    # neither active nor passive — which dropped it out of the UI's Passive filter and read as an engine we lost
    # track of rather than a source we deliberately did not touch the target with.
    "abuseipdb", "leakix", "urlhaus",
    "bbot",   # BBOT event emitted by a passive (API / database / internal) module
}

# BBOT is one engine with ~140 modules, some passive (they query APIs and databases) and some active (they send
# packets to the target). A BBOT event is classified by the module that EMITTED it, never by the engine as a whole:
# an OPEN_TCP_PORT from `shodan_idb` is a third-party claim, the same event from `portscan` is our own SYN-ACK.
# These are the modules flagged `active` in BBOT 3.0.2 (`bbot -l`, the `flags` column); everything else — the
# `passive` modules plus BBOT's internal ones (dnsresolve, speculate, cloudcheck, excavate on passive data) — is
# passive. An unknown or future module is treated as passive: we never claim a measurement we cannot attribute.
BBOT_ACTIVE_MODULES = frozenset({
    "ajaxpro", "aspnet_bin_exposure", "baddns", "baddns_direct", "baddns_zone", "badsecrets", "bucket_amazon",
    "bucket_digitalocean", "bucket_firebase", "bucket_google", "bucket_hetzner", "bucket_microsoft", "bypass403",
    "dnsbrute", "dnsbrute_mutations", "dnscommonsrv", "dotnetnuke", "filedownload", "fingerprintx", "generic_ssrf",
    "git", "gitlab_com", "gitlab_onprem", "gowitness", "graphql_introspection", "host_header", "http", "hunt",
    "iis_shortnames", "legba", "lightfuzz", "medusa", "newsletters", "ntlm", "nuclei", "oauth", "paramminer_cookies",
    "paramminer_getparams", "paramminer_headers", "portscan", "reflected_parameters", "retirejs", "robots",
    "securitytxt", "sslcert", "telerik", "url_manipulation", "virtualhost", "waf_bypass", "wafw00f", "webbrute",
    "webbrute_shortnames",
})


def bbot_token(module):
    """Evidence token for a BBOT event, from the module that produced it:
    portscan -> `bbot_portscan` (discovery: a bare SYN-ACK, unverified until a service engine confirms it),
    any other active module -> `bbot_active` (we measured it), everything else -> `bbot` (passive claim)."""
    m = str(module or "").strip().lower()
    if m == "portscan":
        return "bbot_portscan"
    if m in BBOT_ACTIVE_MODULES:
        return "bbot_active"
    return "bbot"

# Not evidence about this asset: fabricated demo rows, or a bare record with no engine recorded.
UNVERIFIED = {"simulated", "demo", "scanner", "unknown", ""}


# A token is what a tool self-reports: letters, digits, dot, dash, underscore. Anything else is a malformed row.
_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


def tokens(source):
    """Engine tokens in a `source` string, de-duplicated, in first-seen order. Malformed fragments are dropped rather
    than kept, so one bad write cannot poison a row forever. A DB row dict is read as its `source` column."""
    if isinstance(source, dict):
        source = source.get("source")
    out = []
    for part in re.split(r"[+,]", str(source or "")):
        t = part.strip().lower()
        if t and _TOKEN_RE.match(t) and t not in out:
            out.append(t)
    return out


def merge(*sources):
    """Union of several `source` strings as one de-duplicated token list.

    Every scan that touches a port appends its engine to that port's source. Appending raw turns one port into
    `internetdb+internetdb+masscan+naabu+internetdb+masscan+naabu+nmap…` — unbounded growth for a row that is read
    on every page load, and the SQL-level `instr` guard cannot see it because it compares whole strings, not tokens."""
    return "+".join(_union(*sources))


def _union(*sources):
    out = []
    for s in sources:
        for t in tokens(s):
            if t not in out:
                out.append(t)
    return out


def classify(source):
    """active | passive | unverified — a port seen by both is active (we measured it).

    A token can carry the transport it was found with ("nmap-udp"); the engine is the part before the dash, so a UDP
    port we scanned ourselves is not filed as unverified evidence."""
    known = ACTIVE | PASSIVE
    ts = [(t.split("-", 1)[0] if t.split("-", 1)[0] in known else t) for t in tokens(source)]
    confirmers = ACTIVE - DISCOVERY
    if any(t in confirmers for t in ts):
        return "active"
    disc = any(t in DISCOVERY for t in ts)
    passive = any(t in PASSIVE for t in ts)
    if disc and passive:
        # our own sweep saw the port AND an independent database reports it: corroborated, counted (the scanner's
        # _port_state agrees and stores it 'open')
        return "active"
    if passive:
        return "passive"
    return "unverified"   # discovery-only (a bare SYN-ACK) or no known engine at all


def _expr(col):
    # the transport suffix ("nmap-udp") is not part of the engine name — dropping it keeps the SQL filter agreeing
    # with classify(), otherwise a UDP port we scanned ourselves shows in neither active nor passive.
    return ("replace(replace(replace(replace(COALESCE(%s,''),',','+'),'/tcp','+tcp'),'-udp',''),'-tcp','')" % col)


def source_clause(col, names):
    """SQL predicate matching rows observed by any of the named engines (transport suffix ignored, so choosing
    `nmap` in a filter also finds the ports stored as `nmap-udp`)."""
    e = _expr(col)
    return "(" + " OR ".join(f"instr('+'||{e}||'+','+'||?||'+')>0" for _ in names) + ")", list(names)


def clause(col, kind):
    """SQL predicate that filters a `source` column by evidence class.
    active  -> at least one engine we ran ourselves
    passive -> only third-party intel (never confirmed by an active engine)
    unverified -> no known engine recorded at all."""
    a = sorted(ACTIVE - DISCOVERY)
    d = sorted(DISCOVERY)
    p = sorted(PASSIVE)
    expr = _expr(col)

    def hits(names):
        return " OR ".join(f"instr('+'||{expr}||'+','+'||?||'+')>0" for _ in names)
    # active = a confirming engine, or discovery corroborated by a passive source (mirrors classify())
    active_sql = f"(({hits(a)}) OR (({hits(d)}) AND ({hits(p)})))"
    active_prm = a + d + p
    if kind == "active":
        return active_sql, active_prm
    if kind == "passive":
        return f"NOT {active_sql} AND NOT ({hits(d)}) AND ({hits(p)})", active_prm + d + p
    return f"NOT {active_sql} AND NOT ({hits(p)})", active_prm + p


def summary(rows):
    """{active, passive, unverified} counts across a page of already-selected records."""
    c = {"active": 0, "passive": 0, "unverified": 0}
    for r in rows:
        c[classify(r.get("source"))] += 1
    return c


def counted_sql(col="source"):
    """SQL predicate for findings we count as CONFIRMED: at least one active engine measured them. Passive-only
    claims (InternetDB, OSINT) are shown but kept out of risk scores and severity counts. Engine names are the
    module's own constants, never user input, so they are inlined as SQL literals."""
    e = _expr(col)

    def any_of(names):
        return "(" + " OR ".join("instr('+'||" + e + "||'+'," + "'+" + n + "+'" + ")>0" for n in sorted(names)) + ")"
    return f"({any_of(ACTIVE - DISCOVERY)} OR ({any_of(DISCOVERY)} AND {any_of(PASSIVE)}))"
