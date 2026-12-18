"""EASM AI/ML layer — deterministic, dependency-free analytics over the scan data already in easm.db.

Everything here is a pure read + a transparent scoring pass over the existing tables (hosts, ports, vulns, web,
changes). No new pip deps, no network, no randomness: the same database always yields the same numbers, so the UI
can cache them and a report can be reproduced exactly. Every feature that moves a score is named, so the ranking is
explainable (an "AI" layer you can defend in a meeting, not a black box).

Public surface — called by the /api/easm/ai/* endpoints in server.py:
  asset_priority(limit=25)  exploitability-ranked live hosts + the human-readable drivers behind each score
  insights()               prioritised, data-derived "AI insight" cards (counts are real, never fabricated)
  anomaly()                statistical deviation detection over 14 days of changes (per-IP outliers + burst days)
  parse_query(text)        natural-language question -> structured filters
  apply_query(filters)     run those filters over vulns joined to hosts -> {count, rows}
  summary()                one-call AI posture summary
"""
import json
import math
import re
from datetime import timedelta

from . import db, evidence

# ------------------------------------------------------------------ scoring constants (transparent, documented)
# severity -> points contributed to a host's exploitability score
_SEV_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 2, "unknown": 2}
# severity <-> rank, for MAX()/ORDER BY over the text column in SQL
_RANK_SEV = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info", 0: None}
_RANK_WEIGHT = {5: 40, 4: 25, 3: 12, 2: 5, 1: 2, 0: 0}
_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# service ports that should essentially never face the public internet (datastores, caches, remote access)
_DB_PORTS = {3306, 5432, 6379, 27017, 9200, 1433, 1521, 11211, 3389, 5985, 5984, 2375, 6443, 9200}
_DB_PORT_LIST = [3306, 5432, 6379, 27017, 9200, 1433, 1521, 11211]
_RISKY_PORT_MIN = 75          # a port at/above this risk is "risky"
_EXPOSED_RISK_MIN = 80        # the threshold used for "high-risk service facing the internet" cards

# a finding is "open" unless explicitly closed/fixed/resolved (accepted stays open — it is still on the surface)
_OPEN_VULN_ANY = "COALESCE(v.status,'open') NOT IN ('closed','fixed','resolved','gone','remediated')"
# Open AND confirmed: only findings an active engine measured feed scores and counts. A passive InternetDB CVE claim
# (a version-banner guess by a third party) is shown in the UI but must not rank an asset as the most exploitable —
# the same definition the overview and Vulnerabilities page use (evidence.counted_sql).
_OPEN_VULN = ("COALESCE(v.status,'open') NOT IN ('closed','fixed','resolved','gone','remediated') AND "
              + evidence.counted_sql("v.source"))
_OPEN_VULN_NOALIAS = ("COALESCE(status,'open') NOT IN ('closed','fixed','resolved','gone','remediated') AND "
                      + evidence.counted_sql("source"))

# RFC1918 / loopback / link-local / CGNAT — anything else is treated as internet-reachable
_PRIVATE_RE = re.compile(
    r"^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|"
    r"100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)"
)
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# service / port nicknames people type into a natural-language query -> port number
_PORT_WORDS = {
    "mysql": 3306, "mariadb": 3306, "postgres": 5432, "postgresql": 5432, "psql": 5432,
    "redis": 6379, "mongo": 27017, "mongodb": 27017, "elastic": 9200, "elasticsearch": 9200,
    "kibana": 5601, "memcached": 11211, "memcache": 11211, "mssql": 1433, "sqlserver": 1433,
    "oracle": 1521, "rdp": 3389, "vnc": 5900, "ssh": 22, "telnet": 23, "ftp": 21, "sftp": 22,
    "smtp": 25, "dns": 53, "https": 443, "http": 80, "kafka": 9092, "docker": 2375,
    "kubernetes": 6443, "splunk": 8089, "winrm": 5985, "snmp": 161, "ldap": 389,
    "smb": 445, "cifs": 445, "nfs": 2049, "telnetd": 23,
}

# words stripped from a natural-language query when deriving the leftover free-text `term`
_STOPWORDS = {
    "show", "me", "all", "the", "find", "with", "having", "are", "is", "scan", "assets", "asset",
    "i", "want", "please", "that", "which", "what", "how", "many", "give", "let", "us", "my",
    "and", "or", "on", "for", "in", "to", "a", "an", "of", "at", "by", "be", "do", "does", "has",
    "have", "host", "hosts", "vuln", "vulns", "vulnerability", "vulnerabilities", "finding",
    "findings", "service", "services", "port", "ports", "open", "opened", "closed", "list",
    "tell", "about", "any", "get", "from", "there", "these", "those", "risk", "risky",
    "severity", "severities", "level", "levels", "rated", "ranked", "score", "scored",
    "issues", "problem", "problems", "concern", "concerns", "currently", "remaining", "still",
}


def _is_private(ip):
    """True for RFC1918 / loopback / link-local / CGNAT. Empty / non-IP is treated as private (not exposed)."""
    return bool(_PRIVATE_RE.match(str(ip or "").strip()))


def _num(v, default=0.0):
    """Coerce a possibly-None/str DB value to float, defensively."""
    try:
        if v is None:
            return default
        return float(v)
    except (TypeError, ValueError):
        return default


def _int(v, default=0):
    try:
        if v is None:
            return default
        return int(v)
    except (TypeError, ValueError):
        return default


def _clamp_score(x):
    return int(max(0, min(100, round(x))))


def _days_left(tls_text):
    """Parse the stored TLS JSON blob and return days_left (float) or None. Guarded for bad/empty JSON."""
    if not tls_text:
        return None
    try:
        obj = json.loads(tls_text) if isinstance(tls_text, str) else tls_text
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    dl = obj.get("days_left")
    if isinstance(dl, bool) or not isinstance(dl, (int, float)):
        return None
    return float(dl)


def _mean_std(vals):
    """Population mean & stdev (this is the whole surface, not a sample). Empty -> (0, 0)."""
    n = len(vals)
    if not n:
        return 0.0, 0.0
    m = sum(vals) / n
    var = sum((x - m) ** 2 for x in vals) / n
    return m, math.sqrt(var)


# ------------------------------------------------------------------ 1. exploitability / risk prioritization
def asset_priority(limit=25):
    """Rank live hosts by an explainable 0-100 exploitability score.

    Features (points shown to the UI via `drivers`, top 3 by contribution):
      max severity weight  critical=40 high=25 medium=12 low=5 info=2 (over that host's OPEN vulns)
      CVSS bonus           max_cvss / 10 * 15
      KEV bonus            +15 if any open finding is Known Exploited
      EPSS factor          max_epss * 15
      risky service        min(20, max_open_port_risk / 5)
      breadth              min(8, distinct open ports)
      internet exposure    +6 if the host IP is not private
      missing endpoint     +4 if the host has no reverse-DNS / identity
    """
    try:
        limit = _clamp_limit(limit)
    except Exception:  # noqa: BLE001
        limit = 25

    ports_by = {}
    for r in db.rows(
        "SELECT ip, COUNT(DISTINCT port) np, MAX(COALESCE(risk,0)) maxrisk, "
        "SUM(COALESCE(risk,0)>=75) risky FROM ports WHERE state='open' GROUP BY ip"
    ):
        ports_by[r["ip"]] = r

    vulns_by = {}
    for r in db.rows(
        "SELECT ip, MAX(CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 "
        "WHEN 'low' THEN 2 ELSE 1 END) sevrank, MAX(COALESCE(cvss,0)) maxcvss, MAX(COALESCE(kev,0)) kev, "
        "MAX(COALESCE(epss,0)) maxepss, COUNT(*) n FROM vulns WHERE " + _OPEN_VULN_NOALIAS + " GROUP BY ip"
    ):
        vulns_by[r["ip"]] = r

    out = []
    for h in db.rows("SELECT ip, hostname, org, risk FROM hosts WHERE up=1"):
        ip = h["ip"]
        p = ports_by.get(ip)
        v = vulns_by.get(ip)

        feat = []  # (points, human_label)

        sev_name = None
        maxcvss = 0.0
        kev = 0
        maxepss = 0.0
        if v:
            sev_name = _RANK_SEV.get(_int(v["sevrank"], 1), "info")
            maxcvss = _num(v["maxcvss"])
            kev = _int(v["kev"])
            maxepss = _num(v["maxepss"])
            w = _RANK_WEIGHT.get(_int(v["sevrank"], 1), 2)
            if w > 0:
                feat.append((w, "%s-severity finding" % (sev_name[0].upper() + sev_name[1:] if sev_name else "info")))
            if maxcvss > 0:
                feat.append((maxcvss / 10 * 15, "CVSS %.1f" % maxcvss))
            if kev:
                feat.append((15, "Known Exploited (KEV)"))
            if maxepss > 0:
                feat.append((maxepss * 15, "EPSS %.2f" % maxepss))

        maxrisk = _int(p["maxrisk"]) if p else 0
        risky_ports = _int(p["risky"]) if p else 0
        np = _int(p["np"]) if p else 0
        if maxrisk > 0:
            feat.append((min(20.0, maxrisk / 5.0), "risky exposed service (risk %d)" % maxrisk))
        if np > 0:
            feat.append((min(8.0, np), "%d open port%s" % (np, "" if np == 1 else "s")))
        if not _is_private(ip):
            feat.append((6, "internet-reachable (public IP)"))
        if not (h["hostname"] or "").strip():
            feat.append((4, "no endpoint identity / reverse DNS"))

        score = _clamp_score(sum(x[0] for x in feat))
        drivers = ["%s (+%g)" % (label, pts) for pts, label in sorted(feat, key=lambda t: -t[0])[:3]]

        out.append({
            "ip": ip,
            "hostname": h["hostname"] or "",
            "org": h["org"] or "",
            "score": score,
            "drivers": drivers,
            "max_severity": sev_name,
            "kev": bool(kev),
            "epss": round(maxepss, 3),
            "open_ports": np,
            "risky_ports": risky_ports,
        })

    out.sort(key=lambda r: (-r["score"], -r["open_ports"], r["ip"]))
    return out[:limit]


def _clamp_limit(limit):
    n = _int(limit, 25)
    return max(1, min(200, n or 25))


# ------------------------------------------------------------------ 2. surface-level insight generation
def insights():
    """5-10 prioritised insight cards, every number from a real query. If a metric is zero the card is dropped,
    so an empty dataset yields fewer cards — never a fabricated count."""
    cards = []

    host_ips = db.rows("SELECT ip, hostname FROM hosts WHERE up=1")
    public_ips = {r["ip"] for r in host_ips if not _is_private(r["ip"])}

    # a) databases / remote-access services reachable from the internet
    exposed_db = [r for r in db.rows("SELECT p.ip ip, p.port port FROM ports p JOIN hosts h ON h.ip=p.ip WHERE p.state='open'")
                  if r["port"] in _DB_PORTS and r["ip"] in public_ips]
    if exposed_db:
        plist = ", ".join(str(x) for x in sorted({r["port"] for r in exposed_db}))
        cards.append({
            "title": "Datastores exposed to the internet",
            "body": "%d open endpoint%s on database / remote-access ports (%s) sit on public IPs — these should never "
                    "be internet-reachable." % (len(exposed_db), "" if len(exposed_db) == 1 else "s", plist),
            "severity": "critical", "metric": len(exposed_db), "href": "#qservices",
        })

    # b) high-risk services facing the internet
    risky_exposed = db.one(
        "SELECT COUNT(*) n FROM ports p JOIN hosts h ON h.ip=p.ip "
        "WHERE p.state='open' AND COALESCE(p.risk,0)>=80 AND h.up=1"
    )
    risky_n = _int((risky_exposed or {}).get("n"))
    if risky_n:
        cards.append({
            "title": "High-risk services facing the internet",
            "body": "%d open service%s scored >=80 risk. Each is a prioritised candidate for firewalling or removal."
                    % (risky_n, "" if risky_n == 1 else "s"),
            "severity": "high", "metric": risky_n, "href": "#qservices",
        })

    # c) known-exploited (KEV) findings
    kev = db.one("SELECT COUNT(*) n, COUNT(DISTINCT ip) hosts FROM vulns WHERE kev=1 AND " + _OPEN_VULN_NOALIAS)
    kev_n = _int((kev or {}).get("n"))
    if kev_n:
        cards.append({
            "title": "Known-exploited vulnerabilities are open",
            "body": "%d KEV finding%s across %d host%s — exploited in the wild today, patch these first."
                    % (kev_n, "" if kev_n == 1 else "s", _int((kev or {}).get("hosts")), ""),
            "severity": "critical", "metric": kev_n, "href": "#vulns",
        })

    # d) critical & high findings
    hi = db.one("SELECT COUNT(*) n FROM vulns WHERE severity IN ('critical','high') AND " + _OPEN_VULN_NOALIAS)
    hi_n = _int((hi or {}).get("n"))
    if hi_n:
        cards.append({
            "title": "Critical & high findings unresolved",
            "body": "%d critical/high vulnerabilit%s still open across the external attack surface."
                    % (hi_n, "y" if hi_n == 1 else "ies"),
            "severity": "high", "metric": hi_n, "href": "#vulns",
        })

    # e) hosts with no endpoint identity (unmanaged / agentless proxy)
    noend = db.one("SELECT COUNT(*) n FROM hosts WHERE up=1 AND COALESCE(hostname,'')=''")
    noend_n = _int((noend or {}).get("n"))
    if noend_n:
        noend_ports = db.one(
            "SELECT COUNT(*) n FROM ports p JOIN hosts h ON h.ip=p.ip "
            "WHERE p.state='open' AND h.up=1 AND COALESCE(h.hostname,'')=''")
        cards.append({
            "title": "Hosts with no endpoint identity",
            "body": "%d live host%s expose no reverse-DNS name (%d open ports) — likely unmanaged, so drift goes "
                    "unnoticed." % (noend_n, "" if noend_n == 1 else "s", _int((noend_ports or {}).get("n"))),
            "severity": "medium", "metric": noend_n, "href": "#hosts",
        })

    # f) telecom / signalling exposure (must never reach the internet)
    tel = db.one("SELECT COUNT(*) n, COUNT(DISTINCT ip) hosts FROM vulns WHERE COALESCE(category,'')='Telecom exposure' AND " + _OPEN_VULN_NOALIAS)
    tel_n = _int((tel or {}).get("n"))
    if tel_n:
        cards.append({
            "title": "Telecom / signalling exposure",
            "body": "%d telecom-protocol finding%s on %d host%s — signalling & management services that must never "
                    "face the public internet." % (tel_n, "" if tel_n == 1 else "s", _int((tel or {}).get("hosts")), ""),
            "severity": "critical", "metric": tel_n, "href": "#telecom",
        })

    # g) most-exploitable single asset
    top = asset_priority(limit=1)
    if top:
        t = top[0]
        drv = t["drivers"][0] if t["drivers"] else "combined exposure"
        cards.append({
            "title": "Most exploitable asset",
            "body": "%s scores %d/100, driven by %s. Start the remediation queue here." % (t["ip"], t["score"], drv),
            "severity": "high" if t["score"] >= 60 else "medium", "metric": t["score"], "href": "#assetgraph",
        })

    # h) surface drift — new ports in the last 7 days
    cut7 = db.iso(db.now() - timedelta(days=7))
    newp = _int(db.one("SELECT COUNT(*) n FROM changes WHERE kind='new_port' AND at>=?", (cut7,)).get("n"))
    if newp:
        cards.append({
            "title": "Surface drift: new ports",
            "body": "%d new port%s opened in the last 7 days — confirm which are expected, then baseline or close them."
                    % (newp, "" if newp == 1 else "s"),
            "severity": "medium", "metric": newp, "href": "#changes",
        })

    # i) certificates expiring within 30 days
    exp30 = _cert_expiring(30)
    if exp30:
        cards.append({
            "title": "Certificates expiring soon",
            "body": "%d TLS certificate%s expire within 30 days — renew before they lapse to avoid outages and "
                    "trust warnings." % (exp30, "" if exp30 == 1 else "s"),
            "severity": "high" if exp30 >= 3 else "medium", "metric": exp30, "href": "#web",
        })

    cards.sort(key=lambda c: (-_SEV_ORDER.get(c["severity"], 0), -c["metric"]))
    return cards[:10]


def _cert_expiring(days):
    n = 0
    for r in db.rows("SELECT tls FROM ports WHERE state='open' AND tls IS NOT NULL AND tls NOT IN ('', '{}', 'null')"):
        dl = _days_left(r["tls"])
        if dl is not None and dl <= days:
            n += 1
    return n


# ------------------------------------------------------------------ 3. deviation / anomaly scoring
def anomaly():
    """Statistical outliers over the last 14 days of `changes`:
       - per-IP change counts -> mark IPs above mean + 1.5*stdev (population) as anomalies
       - per-day counts -> 'burst days' above mean + 2*stdev
    Deterministic; when there is no spread (stdev 0) nothing is flagged rather than dividing by zero."""
    window = 14
    cut = db.iso(db.now() - timedelta(days=window))
    rows = db.rows("SELECT ip, kind, severity, substr(at,1,10) d FROM changes WHERE at>=?", (cut,))

    per_ip, per_day, sev_mix, kinds_by_ip = {}, {}, {}, {}
    for r in rows:
        ip = r["ip"] or ""
        per_ip[ip] = per_ip.get(ip, 0) + 1
        d = r["d"] or ""
        per_day[d] = per_day.get(d, 0) + 1
        s = (r["severity"] or "info")
        sev_mix[s] = sev_mix.get(s, 0) + 1
        kinds_by_ip.setdefault(ip, {})
        k = r["kind"] or "change"
        kinds_by_ip[ip][k] = kinds_by_ip[ip].get(k, 0) + 1

    mean, sd = _mean_std(list(per_ip.values()))
    threshold = mean + 1.5 * sd
    # an IP is flagged when its change count exceeds mean + 1.5·σ, i.e. a z-score of 1.5.
    # Expose that as a z threshold so the UI never shows a count-scale number as if it were a z-score.
    z_threshold = 1.5
    anomalies = []
    for ip, c in sorted(per_ip.items(), key=lambda kv: (-kv[1], kv[0])):
        if sd > 0 and c > threshold:
            kinds = sorted(kinds_by_ip[ip].items(), key=lambda kv: (-kv[1], kv[0]))
            anomalies.append({
                "ip": ip, "count": c, "z": round((c - mean) / sd, 2),
                "sample_kinds": [k for k, _ in kinds[:3]],
            })

    dmean, dsd = _mean_std(list(per_day.values()))
    dthr = dmean + 2 * dsd
    burst_days = [{"day": d, "count": c} for d, c in sorted(per_day.items()) if dsd > 0 and c > dthr]

    return {
        "window_days": window,
        "total_changes": len(rows),
        "unique_ips": len(per_ip),
        "mean": round(mean, 2),
        "stdev": round(sd, 2),
        "threshold": round(threshold, 2),
        "threshold_count": round(threshold, 2),
        "z_threshold": z_threshold,
        "anomalies": anomalies,
        "burst_days": burst_days,
        "severity_mix": sev_mix,
    }


# ------------------------------------------------------------------ 4. natural-language query parser
def parse_query(text):
    """Turn a plain-English question into structured filters. Case-insensitive, tolerant, and never raises:
    anything unrecognised falls through to a free-text `term`. Returns at least
    {severities, kev, ports, category, term, raw} plus boolean hints (exposed / no_endpoint / expiring / risky / admin)."""
    raw = str(text or "")
    low = raw.lower()
    out = {
        "severities": [], "kev": False, "ports": [], "category": None, "term": "", "raw": raw,
        "exposed": False, "no_endpoint": False, "expiring": False, "risky": False, "admin": False,
    }
    consumed = []  # phrases removed from the leftover term

    # severities (word-boundary so "highest" is not read as "high")
    for s in ("critical", "high", "medium", "low"):
        if re.search(r"\b%s\b" % s, low):
            out["severities"].append(s)
            consumed.append(s)

    # KEV
    for k in ("kev", "known exploited", "known-exploited", "known exploit", "actively exploited", "exploited"):
        if k in low:
            out["kev"] = True
            consumed.append(k)

    # internet / exposure
    for k in ("internet", "public", "exposed", "exposure", "externally", "facing the internet", "external"):
        if re.search(r"\b%s\b" % re.escape(k), low):
            out["exposed"] = True
            consumed.append(k)

    # no endpoint / agentless
    for k in ("no endpoint", "without agent", "no agent", "agentless", "unmanaged", "no edr", "without edr", "no identity"):
        if k in low:
            out["no_endpoint"] = True
            consumed.append(k)

    # certificates / expiring
    for k in ("expiring", "expires", "expiry", "certificate", "certificates", "cert", "tls"):
        if re.search(r"\b%s\b" % re.escape(k), low):
            out["expiring"] = True
            consumed.append(k)

    if re.search(r"\brisky\b", low) or re.search(r"\brisk\b", low):
        out["risky"] = True
        consumed += ["risky", "risk"]

    if re.search(r"\badmin\b", low) or "administrator" in low:
        out["admin"] = True
        consumed += ["admin", "administrator"]

    # category: match against the actual distinct vulns.category values in this DB
    cat = _match_category(low)
    if cat:
        out["category"] = cat
        consumed.append(cat.lower())

    # explicit "port 8080"
    for m in re.finditer(r"port\s*[:=]?\s*(\d{1,5})", low):
        out["ports"].append(int(m.group(1)))
    # service nicknames -> ports
    for name, pnum in _PORT_WORDS.items():
        if re.search(r"\b%s\b" % re.escape(name), low):
            out["ports"].append(pnum)
            consumed.append(name)
    # generic "database"/"db"/"sql" -> the whole datastore set
    if re.search(r"\b(databases?|dbs?|sql|datastore)\b", low):
        out["ports"].extend(_DB_PORT_LIST)
        consumed += ["database", "databases", "db", "dbs", "sql", "datastore"]

    # bare numbers (after IPv4 octets are masked out so an IP is not read as ports)
    ip_tokens = _IPV4_RE.findall(low)
    stripped = _IPV4_RE.sub(" ", low)
    for m in re.finditer(r"(?<!\w)(\d{1,5})(?!\w)", stripped):
        val = int(m.group(1))
        if 0 < val <= 65535:
            out["ports"].append(val)

    # de-dup ports, preserving order
    seen, pr = set(), []
    for p in out["ports"]:
        if p not in seen:
            seen.add(p)
            pr.append(p)
    out["ports"] = pr

    out["term"] = _leftover_term(low, consumed, ip_tokens)
    return out


def _match_category(low):
    """Return a vulns.category whose leading word appears in the query (e.g. 'telecom' -> 'Telecom exposure')."""
    try:
        for r in db.rows("SELECT DISTINCT category FROM vulns WHERE COALESCE(category,'')<>''"):
            c = r["category"] or ""
            head = c.split()[0].lower() if c.split() else ""
            if head and re.search(r"\b%s\b" % re.escape(head), low):
                return c
    except Exception:  # noqa: BLE001
        return None
    return None


def _leftover_term(low, consumed, ip_tokens):
    """Everything that isn't a recognised keyword/number — the free-text search term (IPs included)."""
    residual = " " + low + " "
    for phrase in consumed:
        for tok in re.split(r"\s+", phrase):
            if tok:
                residual = re.sub(r"\b%s\b" % re.escape(tok), " ", residual)
    residual = _IPV4_RE.sub(" ", residual)          # drop IPs (handled separately below)
    residual = re.sub(r"\b\d{1,5}\b", " ", residual)  # drop numbers already turned into ports
    words = [w for w in residual.split() if w not in _STOPWORDS and len(w) > 1]
    terms = words + list(ip_tokens)                 # let an IP / host be searched directly
    return " ".join(dict.fromkeys(terms))           # dedup, keep order


def apply_query(filters):
    """Run the parsed filters over OPEN vulns joined to hosts and return {count, rows}.
    Only parameterised SQL; every predicate is guarded so unrecognised input degrades to a term search."""
    f = filters or {}
    sevs = [s for s in (f.get("severities") or []) if s in _SEV_WEIGHT and s in ("critical", "high", "medium", "low")]
    kev = bool(f.get("kev"))
    ports = sorted({p for p in (f.get("ports") or []) if isinstance(p, int) and 0 < p <= 65535})
    category = (f.get("category") or "").strip() or None
    risky = bool(f.get("risky"))
    exposed = bool(f.get("exposed"))
    no_endpoint = bool(f.get("no_endpoint"))
    term_tokens = [w for w in re.split(r"\s+", (f.get("term") or "").strip()) if w]

    where = [_OPEN_VULN_ANY]   # the query console searches every open finding, passive claims included
    prm = []
    if sevs:
        where.append("v.severity IN (" + ",".join("?" * len(sevs)) + ")")
        prm += sevs
    if kev:
        where.append("v.kev=1")
    if category:
        where.append("COALESCE(v.category,'')=?")
        prm.append(category)
    if ports:
        where.append("v.port IN (" + ",".join("?" * len(ports)) + ")")
        prm += ports
    if risky and not sevs:
        where.append("(v.severity IN ('critical','high') OR v.kev=1)")
    for w in term_tokens:
        where.append("(v.name LIKE ? OR v.vuln_id LIKE ? OR h.hostname LIKE ? OR v.ip LIKE ?)")
        prm += ["%%%s%%" % w] * 4

    sql = (
        "SELECT v.id, v.ip, v.port, v.vuln_id, v.name, v.severity, v.cvss, v.epss, v.kev, v.category, v.status, "
        "h.hostname, h.org, h.risk AS host_risk "
        "FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip WHERE " + " AND ".join(where) +
        " ORDER BY CASE v.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 "
        "ELSE 1 END DESC, v.cvss DESC, v.id DESC LIMIT 200"
    )
    rows = db.rows(sql, tuple(prm))

    # boolean predicates SQLite can't express cleanly are post-filtered over the (<=200) candidate rows
    if exposed:
        rows = [r for r in rows if not _is_private(r.get("ip"))]
    if no_endpoint:
        rows = [r for r in rows if not (r.get("hostname") or "").strip()]

    return {"count": len(rows), "rows": rows}


# ------------------------------------------------------------------ 5. AI posture summary
def summary():
    """One call the dashboard can banner from: headline + risk_level + score + top 5 priorities + key counts."""
    prio = asset_priority(limit=200)
    top5 = prio[:5]

    open_v = _int(db.one("SELECT COUNT(*) n FROM vulns WHERE " + _OPEN_VULN_NOALIAS).get("n"))
    kev_count = _int(db.one("SELECT COUNT(*) n FROM vulns WHERE kev=1 AND " + _OPEN_VULN_NOALIAS).get("n"))
    crit = _int(db.one("SELECT COUNT(*) n FROM vulns WHERE severity='critical' AND " + _OPEN_VULN_NOALIAS).get("n"))
    high = _int(db.one("SELECT COUNT(*) n FROM vulns WHERE severity='high' AND " + _OPEN_VULN_NOALIAS).get("n"))
    risky_ports = _int(db.one(
        "SELECT COUNT(*) n FROM ports p JOIN hosts h ON h.ip=p.ip "
        "WHERE p.state='open' AND COALESCE(p.risk,0)>=80 AND h.up=1").get("n"))
    exposed_assets = sum(1 for r in db.rows("SELECT ip FROM hosts WHERE up=1") if not _is_private(r["ip"]))

    score = _posture_score(crit, high, open_v, kev_count, risky_ports, exposed_assets)
    risk_level = _risk_level(score)
    headline = _headline(risk_level, exposed_assets, open_v, kev_count, risky_ports)
    trending_up = _trending_up()

    return {
        "headline": headline,
        "risk_level": risk_level,
        "score": score,
        "top_priorities": top5,
        "insight_count": len(insights()),
        "open_vulns": open_v,
        "kev_count": kev_count,
        "exposed_assets": exposed_assets,
        "trending_up": trending_up,
    }


def _posture_score(crit, high, open_v, kev, risky_ports, exposed):
    """Aggregate surface risk 0-100 from capped, additive, explainable buckets."""
    s = 0
    s += min(40.0, crit * 12 + high * 5 + max(0, open_v - crit - high) * 1)
    s += min(20.0, kev * 10)
    s += min(20.0, risky_ports * 4)
    s += min(20.0, exposed * 1)
    return _clamp_score(s)


def _risk_level(score):
    if score < 25:
        return "Low"
    if score < 50:
        return "Moderate"
    if score < 75:
        return "High"
    return "Critical"


def _headline(risk_level, exposed, open_v, kev, risky_ports):
    bits = ["%d internet-reachable host%s" % (exposed, "" if exposed == 1 else "s")]
    bits.append("%d open finding%s" % (open_v, "" if open_v == 1 else "s"))
    if risky_ports:
        bits.append("%d high-risk service%s exposed" % (risky_ports, "" if risky_ports == 1 else "s"))
    if kev:
        bits.append("%d known-exploited" % kev)
    return "%s risk — %s." % (risk_level, ", ".join(bits))


def _trending_up():
    """True if the last 7 days produced more changes than the 7 days before that (drift accelerating)."""
    now = db.now()
    cur = _int(db.one("SELECT COUNT(*) n FROM changes WHERE at>=?", (db.iso(now - timedelta(days=7)),)).get("n"))
    prev = _int(db.one("SELECT COUNT(*) n FROM changes WHERE at>=? AND at<?",
                       (db.iso(now - timedelta(days=14)), db.iso(now - timedelta(days=7)))).get("n"))
    return cur > prev
