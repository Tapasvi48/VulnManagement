"""Scan policies: exactly which tools a scan runs. Two policies:

  ondemand  every scan started with "Scan now" (a seed, all seeds, or the Scan Console) and a newly added seed
  weekly    the recurring scan: every enabled seed is scanned again 7 days after its last scan, when the weekly
            schedule is switched on (`weekly_scan_enabled`); a seed with its own repeat interval keeps that interval

Each policy names its tools step by step (passive sources, discovery engine and sweep depth, nmap verification, UDP,
katana, nuclei, the web / TLS tools, mirror, identity, BBOT, deep scan), so an operator can make a fast on-demand
pass and a thorough weekly one.

The policy is the single authority on which tools run (Settings no longer carries per-tool switches); a tool still has
to be installed, and a keyed source still needs its key. BBOT is off in both default policies. The policy is applied by handing
the pipeline a settings dict with the step toggles narrowed (`effective_settings`), so the pipeline's own rules —
which engines "ran" and may therefore close their findings, the deep-pass fingerprint, the sweep stamps — follow
the policy without a second copy of that logic.
"""
import json

from . import db

CADENCES = ("ondemand", "weekly")
CADENCE_LABEL = {"ondemand": "On-demand scan", "weekly": "Weekly scan"}
CADENCE_LEAD = {"ondemand": "Scan now", "weekly": "Every week"}
WEEK_DAYS = 7

PASSIVE_TOOLS = ("internetdb", "crtsh", "reputation", "subfinder", "dnsx", "takeover", "osint")
PASSIVE_LABEL = {"internetdb": "InternetDB", "crtsh": "crt.sh", "reputation": "Reputation feeds", "subfinder": "subfinder",
                 "dnsx": "dnsx", "takeover": "Takeover check", "osint": "OSINT sources"}
REPUTATION_TOKENS = ("alienvault", "virustotal", "abuseipdb", "leakix", "urlhaus")
REPUTATION_LABEL = {"virustotal": "VirusTotal", "alienvault": "AlienVault OTX", "abuseipdb": "AbuseIPDB", "leakix": "LeakIX",
                    "urlhaus": "URLhaus"}
# which keyless / keyed sub-domain sources "OSINT sources" runs, and the setting (switch or API key) each one reads
OSINT_SOURCES = ("hackertarget", "wayback", "certspotter", "anubis", "rapiddns", "alienvault", "gau", "urlscan",
                 "securitytrails", "chaos")
OSINT_LABEL = {"hackertarget": "HackerTarget", "wayback": "Wayback Machine", "certspotter": "Cert Spotter", "anubis": "Anubis",
               "rapiddns": "RapidDNS", "alienvault": "OTX passive DNS", "gau": "gau URL archives", "urlscan": "urlscan.io",
               "securitytrails": "SecurityTrails", "chaos": "Chaos"}
OSINT_SWITCH = {"hackertarget": "osint_hackertarget", "wayback": "osint_wayback", "certspotter": "osint_certspotter",
                "anubis": "osint_anubis", "rapiddns": "osint_rapiddns", "alienvault": "osint_alienvault", "gau": "gau_enabled"}
OSINT_KEYED = {"urlscan": "urlscan_key", "securitytrails": "securitytrails_key", "chaos": "chaos_key"}
ENGINES = ("masscan", "naabu")
WEB_TOOLS = ("httpx", "tlsx", "sslscan", "testssl", "nikto", "whatweb", "wafw00f")
# whatweb is off by default: httpx -td already identifies the technology stack (Wappalyzer fingerprints) from the same
# response, and whatweb added up to 40 s per host for the same answer. It stays selectable per policy.
DEFAULT_WEB_TOOLS = [t for t in WEB_TOOLS if t != "whatweb"]
PORT_CHOICES = ("off", "top", "auto", "full")
DEEP_CHOICES = ("off", "due", "on")

# step key → how the UI shows it. `type`: bool | ports | tools | deep
STEPS = [
    {"key": "passive", "label": "Passive recon", "type": "tools", "tools": list(PASSIVE_TOOLS), "tool_labels": PASSIVE_LABEL,
     "what": "No packets to the target: Shodan InternetDB, crt.sh, reputation feeds, subfinder + dnsx sub-domains, "
             "takeover check and the keyless OSINT sources."},
    {"key": "reputation_feeds", "label": "Reputation feeds", "type": "tools", "tools": list(REPUTATION_TOKENS),
     "tool_labels": REPUTATION_LABEL, "sub_of": "passive",
     "what": "Which reputation databases the 'Reputation feeds' source asks about each address."},
    {"key": "osint_sources", "label": "OSINT sources", "type": "tools", "tools": list(OSINT_SOURCES),
     "tool_labels": OSINT_LABEL, "sub_of": "passive",
     "what": "Which sub-domain databases the 'OSINT sources' source queries for domain seeds."},
    {"key": "ports", "label": "Port sweep", "type": "ports",
     "what": "Top ports (plus every port already known open), an automatic choice (top ports, with a full 65,535 sweep "
             "when the seed is due for one), or all 65,535 — one pass over every address of a range up to 256 addresses; on a larger range only on hosts that answer a top port or that an earlier scan or Shodan already knows."},
    {"key": "engines", "label": "Discovery engine", "type": "tools", "tools": list(ENGINES),
     "what": "masscan is the fastest raw SYN sweep; adding naabu double-checks it but halves each engine's packet rate."},
    {"key": "verify", "label": "Nmap verification", "type": "bool",
     "what": "nmap -sV on the ports the sweep found, the ports passive sources claim and the ports already known open — "
             "confirms, versions and closes; safe NSE scripts add version-matched CVEs with CVSS (vulners), Heartbleed "
             "and SMBv1."},
    {"key": "udp", "label": "UDP", "type": "bool", "what": "nmap UDP probe of the major UDP services (DNS, SNMP, IKE, SIP, …)."},
    {"key": "katana", "label": "Katana crawl", "type": "bool", "what": "Crawls each web service for extra pages to test."},
    {"key": "nuclei", "label": "Nuclei", "type": "bool", "what": "Non-intrusive nuclei templates on web and network services."},
    {"key": "web", "label": "Web / TLS", "type": "tools", "tools": list(WEB_TOOLS),
     "what": "httpx fingerprint, TLS audit (tlsx, sslscan, testssl), nikto safe checks, whatweb, wafw00f."},
    {"key": "mirror", "label": "Site mirror & screenshots", "type": "bool",
     "what": "Landing-page snapshot, HTML mirror of each site and page screenshots."},
    {"key": "identity", "label": "Identity", "type": "bool", "what": "ASN / whois owner for hosts that lack it (cached a day)."},
    {"key": "bbot", "label": "BBOT", "type": "bool",
     "what": "Optional BBOT recursive recon (slow — off by default). Its preset and active modules are in Settings."},
    {"key": "deep", "label": "Deep scan (Nessus / OpenVAS)", "type": "deep",
     "what": "off · when due (Settings: first-scan / every-14-days deep toggles) · on every run of this policy."},
]
STEP_KEYS = tuple(st["key"] for st in STEPS)
BOOL_STEPS = tuple(st["key"] for st in STEPS if st["type"] == "bool")
TOOL_STEPS = {"passive": PASSIVE_TOOLS, "engines": ENGINES, "web": WEB_TOOLS,
              "reputation_feeds": REPUTATION_TOKENS, "osint_sources": OSINT_SOURCES}
# steps that work on what nmap verified: without verification there is nothing for them to run on
NEEDS_VERIFY = ("udp", "katana", "nuclei", "web", "mirror")

DEFAULTS = {
    # the first look at a seed — and every Scan now: the complete picture. Every passive source, all 65,535 ports on the
    # hosts that are alive (two-stage sweep), nmap verification + UDP, katana crawl, nuclei, every web / TLS tool, site
    # mirror with screenshots, and a deep scan when Settings marks one due (a seed's first scan is).
    "ondemand": {"passive": list(PASSIVE_TOOLS), "ports": "full", "engines": ["masscan"], "verify": True, "udp": True,
                 "katana": True, "nuclei": True, "web": list(DEFAULT_WEB_TOOLS), "mirror": True, "identity": True, "bbot": False,
                 "deep": "due", "reputation_feeds": list(REPUTATION_TOKENS), "osint_sources": list(OSINT_SOURCES)},
    # the recurring re-check: the same pipeline as the first look. masscan sweeps all 65,535 ports of the hosts that
    # are alive (two-stage: ping / top ports across the range, then every port on the live hosts), nmap verifies what
    # it found plus the major ports and every port seen open before — so the weekly delta (new / closed ports,
    # new / confirmed / fixed findings) is measured against the same coverage every week.
    "weekly": {"passive": list(PASSIVE_TOOLS), "ports": "full", "engines": ["masscan"], "verify": True, "udp": True,
               "katana": True, "nuclei": True, "web": list(DEFAULT_WEB_TOOLS), "mirror": True, "identity": True, "bbot": False,
               "deep": "due", "reputation_feeds": list(REPUTATION_TOKENS), "osint_sources": list(OSINT_SOURCES)},
}
DEFAULT_NOTES = {
    "ondemand": "The complete first look — every Scan now and every new seed: all passive sources, all 65,535 ports on "
                "the live hosts, nmap verification, UDP, katana, nuclei, every web / TLS tool, screenshots, and a deep "
                "scan when one is due.",
    "weekly": "The weekly re-check with the same pipeline: masscan on all 65,535 ports of the live hosts, nmap on what it "
              "found plus the major ports and every port seen open before, then the same web and vulnerability tools — "
              "the weekly delta. A deep scan runs when one is due.",
}

SCHEMA = """CREATE TABLE IF NOT EXISTS scan_policies (
  cadence TEXT PRIMARY KEY, steps TEXT NOT NULL, updated_at TEXT, updated_by TEXT);"""


def init_schema(c):
    """Create the policy table and the scans.policy column (which policy a scan ran)."""
    c.executescript(SCHEMA)
    if "policy" not in {r[1] for r in c.execute("PRAGMA table_info(scans)")}:
        c.execute("ALTER TABLE scans ADD COLUMN policy TEXT")


def _copy(p):
    return json.loads(json.dumps(p))


def _label(key):
    return next((st["label"] for st in STEPS if st["key"] == key), key)


def validate(pol):
    """(clean policy, [errors]). Every step key must be present with the right type; unknown keys are refused."""
    if not isinstance(pol, dict):
        return None, ["policy must be an object"]
    # the per-source choices came later: a policy (or API caller) without them runs every source, as before
    pol = {**{k: list(TOOL_STEPS[k]) for k in ("reputation_feeds", "osint_sources")}, **pol}
    unknown = sorted(set(pol) - set(STEP_KEYS))
    missing = [k for k in STEP_KEYS if k not in pol]
    if unknown or missing:
        return None, [f"unknown step: {unknown[0]}" if unknown else f"missing step: {missing[0]}"]
    errs, out = [], {}
    for k in BOOL_STEPS:
        if not isinstance(pol[k], bool):
            errs.append(f"{k} must be true or false")
        out[k] = pol[k]
    if pol["ports"] not in PORT_CHOICES:
        errs.append("ports must be one of " + ", ".join(PORT_CHOICES))
    # The sweep is not a choice any more: every policy runs masscan over all 65,535 ports of the live hosts and nmap
    # on what it found plus the major and previously-open ports, so a weekly delta is measured against the same
    # coverage as the first look. "top" / "auto" saved by an older version read as the full sweep; "off" (a
    # passive-only policy) stays off.
    out["ports"] = "full" if pol["ports"] in ("top", "auto") else pol["ports"]
    if pol["deep"] not in DEEP_CHOICES:
        errs.append("deep must be one of " + ", ".join(DEEP_CHOICES))
    out["deep"] = pol["deep"]
    for k, allowed in TOOL_STEPS.items():
        v = pol[k]
        if not isinstance(v, list) or any(not isinstance(t, str) or t not in allowed for t in v):
            errs.append(f"{k} must be a list of: " + ", ".join(allowed))
            v = []
        out[k] = [t for t in allowed if t in v]   # canonical order, no duplicates
    if errs:
        return None, errs
    if out["ports"] != "off" and not out["engines"]:
        errs.append("a port sweep needs a discovery engine (masscan or naabu)")
    if out["verify"] and out["ports"] == "off":
        errs.append("nmap verification needs a port sweep (off is not a sweep)")
    if not out["verify"]:
        on = [k for k in NEEDS_VERIFY if out[k]]
        if on:
            errs.append(f"{_label(on[0])} needs nmap verification switched on")
    if not (out["passive"] or out["ports"] != "off"):
        errs.append("a policy must run passive recon or a port sweep")
    return (None, errs) if errs else (out, [])


def _migrate(stored):
    """Policies saved by the older 4-cadence model kept `passive` as a bool and had no `engines` step."""
    st = {k: v for k, v in stored.items() if k in STEP_KEYS}
    for k in ("reputation_feeds", "osint_sources"):   # added later: a policy saved before them runs every source
        st.setdefault(k, list(TOOL_STEPS[k]))
    if isinstance(st.get("passive"), bool):
        st["passive"] = list(PASSIVE_TOOLS) if st["passive"] else []
    return st


def get_all():
    """{policy: steps}: the stored policy over the default (a step added later gets its default)."""
    out = {k: _copy(v) for k, v in DEFAULTS.items()}
    for r in db.rows("SELECT cadence, steps FROM scan_policies"):
        if r["cadence"] not in out:
            continue   # daily / monthly / first from the older model are no longer used
        try:
            stored = json.loads(r["steps"] or "{}")
        except ValueError:
            continue
        merged, errs = validate({**out[r["cadence"]], **_migrate(stored)})
        if not errs:
            out[r["cadence"]] = merged
    return out


def get(cadence):
    return get_all().get(cadence) or _copy(DEFAULTS["ondemand"])


def save(updates, who=""):
    """Validate and store {policy: partial-or-whole steps}. Returns (all policies, {policy: [errors]}).
    Nothing is written unless every policy in the request is valid."""
    if not isinstance(updates, dict) or not updates:
        return None, {"_": ["send {policy: {step: value}} for at least one policy"]}
    current = get_all()
    clean, errors = {}, {}
    for cad, pol in updates.items():
        if cad not in CADENCES:
            errors[str(cad)[:40]] = [f"unknown policy (use {', '.join(CADENCES)})"]
            continue
        if not isinstance(pol, dict):
            errors[cad] = ["policy must be an object"]
            continue
        bad = sorted(set(pol) - set(STEP_KEYS))
        if bad:
            errors[cad] = [f"unknown step: {bad[0]}"]
            continue
        ok, errs = validate({**current[cad], **pol})
        if errs:
            errors[cad] = errs
        else:
            clean[cad] = ok
    if errors:
        return None, errors
    c = db.get_conn()
    for cad, pol in clean.items():
        c.execute("""INSERT INTO scan_policies(cadence, steps, updated_at, updated_by) VALUES (?,?,?,?)
                     ON CONFLICT(cadence) DO UPDATE SET steps=excluded.steps, updated_at=excluded.updated_at,
                     updated_by=excluded.updated_by""", (cad, json.dumps(pol), db.iso(), str(who or "")[:80]))
    c.commit()
    return get_all(), {}


def meta():
    """{policy: {updated_at, updated_by}} for the policies an operator has edited."""
    return {r["cadence"]: {"updated_at": r["updated_at"], "updated_by": r["updated_by"]}
            for r in db.rows("SELECT cadence, updated_at, updated_by FROM scan_policies") if r["cadence"] in CADENCES}


def cadence_for(target, s=None, now=None):
    """Every scheduled scan runs the weekly policy."""
    return "weekly"


# ------------------------------------------------------------------ applying a policy to one scan
def effective_settings(s, pol):
    """Settings with every tool step set by the policy. The policy is the single authority on WHICH tools run (the
    per-tool switches left Settings): a stale "off" from an older Settings page can no longer block a tool the policy
    runs. What still gates a tool: it must be installed, and a keyed source still needs its API key."""
    e = dict(s)

    def gate(flag, key):
        e[key] = "1" if flag else "0"
    passive = set(pol["passive"])
    gate(bool(passive), "passive_enabled")
    feeds = pol.get("reputation_feeds", list(REPUTATION_TOKENS))
    e["passive_sources"] = ",".join([t for t in ("internetdb", "crtsh") if t in passive]
                                    + ([t for t in REPUTATION_TOKENS if t in feeds] if "reputation" in passive else []))
    gate("subfinder" in passive, "subfinder_enabled")
    e["amass_enabled"] = "0"   # not bundled, slow, and subfinder + the OSINT sources cover it
    gate("dnsx" in passive, "dnsx_enabled")
    gate("takeover" in passive, "takeover_enabled")
    chosen = set(pol.get("osint_sources", list(OSINT_SOURCES))) if "osint" in passive else set()
    for k in [k for k in s if k.startswith("osint_")] + ["gau_enabled"]:
        gate("osint" in passive, k)
    for src, key in OSINT_SWITCH.items():
        gate(src in chosen, key)
    for src, key in OSINT_KEYED.items():   # a keyed source runs when its key is set: an unchosen one gets no key
        if src not in chosen:
            e[key] = ""
    gate(pol["ports"] != "off", "fast_enabled")
    eng = pol["engines"]
    e["tcp_discovery_engine"] = "both" if len(eng) == 2 else (eng[0] if eng else "masscan")
    if pol["ports"] != "off" or pol["verify"] or pol["udp"]:
        e["nmap_enabled"] = "1"   # verification, UDP and the ping stage of a full sweep all need nmap
    gate(pol["verify"], "active_enabled")
    gate(pol["udp"], "udp_enabled")
    gate(pol["katana"], "katana_enabled")
    gate(pol["nuclei"], "nuclei_enabled")
    web = set(pol["web"])
    gate(bool(web), "enrich_enabled")
    for t in WEB_TOOLS:
        gate(t in web, f"{t}_enabled")
    for key in ("mirror_enabled", "snapshot_enabled", "screenshot_enabled"):
        gate(pol["mirror"], key)
    gate(pol["bbot"], "bbot_enabled")
    e["policy_sweep"] = pol["ports"]
    e["policy_deep"] = pol["deep"]
    e["policy_identity"] = "1" if pol["identity"] else "0"
    return e


def summary(cadence, pol, s=None):
    """One plain-language sentence: "Scan now: passive recon (…), a top-1000 port sweep, …"."""
    s = s or {}
    top = s.get("warm_top_ports") or "1000"
    parts = []
    if pol["passive"]:
        parts.append("passive recon (" + ", ".join(PASSIVE_LABEL[t] for t in pol["passive"]) + ")")
    eng = " + ".join(pol["engines"]) or "no engine"
    if pol["ports"] == "top":
        parts.append(f"a top-{top} port sweep with {eng}")
    elif pol["ports"] == "auto":
        parts.append(f"a top-{top} port sweep with {eng}, and a full 65,535-port sweep when this seed is due")
    elif pol["ports"] == "full":
        parts.append(f"a full 65,535-port sweep of the live hosts with {eng}")
    if pol["verify"]:
        parts.append("nmap verification")
    for k, name in (("udp", "UDP"), ("katana", "katana crawl"), ("nuclei", "nuclei")):
        if pol[k]:
            parts.append(name)
    if pol["web"]:
        parts.append("web / TLS (" + ", ".join(pol["web"]) + ")")
    if pol["mirror"]:
        parts.append("site mirror and screenshots")
    if pol["identity"]:
        parts.append("identity")
    if pol["bbot"]:
        parts.append("BBOT")
    if pol["deep"] == "on":
        parts.append("a deep scan")
    elif pol["deep"] == "due":
        parts.append("a deep scan when one is due")
    body = ", ".join(parts[:-1]) + (" and " if len(parts) > 1 else "") + parts[-1] if parts else "nothing"
    return f"{CADENCE_LEAD[cadence]}: {body}."


def _commands(pols, s):
    """{policy: {step: [commands]}} built by the pipeline's own command builders (scanner.command_preview)."""
    from . import scanner   # lazy: scanner imports this module
    out = {}
    for k in CADENCES:
        try:
            out[k] = scanner.command_preview(pols[k], s)
        except Exception as e:  # noqa: BLE001 - a preview must never take the policies page down
            out[k] = {"_error": [{"tool": "", "cmd": f"preview unavailable: {e}", "kind": "http", "note": ""}]}
    return out


def overview(s=None):
    """What GET /api/easm/policies returns."""
    s = s or db.get_settings()
    pols = get_all()
    seeds = [{"id": t["id"], "value": t["value"], "label": t["label"], "schedule_minutes": t["schedule_minutes"],
              "last_scan_at": t["last_scan_at"], "last_attempt": t["last_attempt"]}
             for t in db.rows("""SELECT id, value, label, schedule_minutes, last_scan_at,
                                        (SELECT MAX(started_at) FROM scans s WHERE s.target_id=t.id) last_attempt
                                 FROM targets t WHERE enabled=1 ORDER BY id LIMIT 200""")]
    return {
        "cadences": [{"key": k, "label": CADENCE_LABEL[k], "note": DEFAULT_NOTES[k]} for k in CADENCES],
        "steps": STEPS, "policies": pols, "defaults": {k: _copy(v) for k, v in DEFAULTS.items()},
        "summaries": {k: summary(k, pols[k], s) for k in CADENCES},
        "meta": meta(), "seeds": seeds, "week_days": WEEK_DAYS,
        "weekly_enabled": s.get("weekly_scan_enabled") == "1",
        "commands": _commands(pols, s),
        "settings": {k: s.get(k) for k in ("full_sweep_days", "warm_top_ports", "bbot_enabled", "bbot_active", "fast_rate", "full_sweep_one_stage_max",
                                           "auto_scan_minutes", "first_scan_deep", "deep_scan_biweekly", "deep_scan_engine")},
    }
