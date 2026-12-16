"""Deterministic risk scoring - two signals, one score.

  threat            - how dangerous the CVE is, as a Critical / High / Medium / Low rating:
                      CrowdStrike's ExPRT rating when CrowdStrike rates the CVE, otherwise a
                      public rating built the same way from KEV, exploits, EPSS and CVSS.
  node_criticality  - how much the node it sits on matters (1-10, telecom context).

score = weighted average of the two (weights rescale to 100), less any compensating control.

Ratings and what they earn: Critical 1.0, High 0.75, Medium 0.4, Low 0.1. Unevenly spaced on
purpose - most CVEs are Low or Medium, so the separation that matters is above those.

Public rating (CVEs CrowdStrike does not rate)
----------------------------------------------
CrowdStrike rates the CVEs in its database (~300k); a CVE it has no ExPRT rating for - very
new, vendor-specific, or a scanner finding with no CVE at all - gets a rating from the first
rule it meets (PUBLIC_RATING_RULES). The rules are fixed so the rating can be justified the
same way every time; the breakdown lists which facts produced it.

CrowdStrike's exploit status (actively used / available) does not add to the score - ExPRT
already includes it. It drives the bucket floors instead (pipeline._bucket_floor): actively
used is never below High, and on a critical node never below Critical.
"""

import math
from dataclasses import dataclass, field

SIGNAL_KEYS = ("threat", "node_criticality", "blast_radius")

SIGNAL_LABELS = {
    "threat": "Threat rating",
    "node_criticality": "Node criticality",
    "blast_radius": "Blast radius",
}

SIGNAL_HELP = {
    "threat": "CrowdStrike ExPRT rating (a public rating from KEV, exploits, EPSS, CVSS and VPR when CrowdStrike does not rate the CVE), placed within its level by CVSS, exploit maturity and likelihood.",
    "node_criticality": "How important the affected node is, 1-10.",
    "blast_radius": "How many hosts have it open, log-scaled: 1 host scores nothing, the cap scores full.",
}

DEFAULT_WEIGHTS = {"threat": 40, "node_criticality": 40, "blast_radius": 20}

# Retained only because stored configs and older callers still pass it; scoring ignores it.
DEFAULT_NO_EVIDENCE_WEIGHTS = dict(DEFAULT_WEIGHTS)

# Public rating thresholds - see public_rating().
EPSS_HIGH = 0.10   # 10% chance of exploitation in 30 days
EPSS_MEDIUM = 0.01
CVSS_CRITICAL = 9.0
CVSS_HIGH = 7.0

# Tenable's Vulnerability Priority Rating (0.1-10) thresholds - a floor on the public rating
# only (it never overrides a CrowdStrike ExPRT rating, and adds no weight of its own).
VPR_HIGH = 9.0
VPR_MEDIUM = 7.0

# Shown on the Risk scoring page; must match public_rating() below.
PUBLIC_RATING_RULES = [
    ("CRITICAL", "Known exploited (CISA / VulnCheck KEV, GreyNoise, telecom watchlist), "
                 "or a weaponized exploit for a CVSS 9.0+ CVE"),
    ("HIGH", "Weaponized exploit (Metasploit / ExploitDB, or an exploit framework the scanner "
             "names - Metasploit, Core Impact, CANVAS), or a public PoC or the scanner's "
             "\"Exploit?\" for a CVSS 7.0+ CVE, or EPSS 10%+, or CVSS 9.0+, or Tenable VPR 9.0+"),
    ("MEDIUM", "Public PoC, or the scanner reports an exploit (\"Exploit?\" = Yes, or Exploit Ease "
               "\"Exploits are available\"), or EPSS 1%+, or CVSS 7.0+, or Tenable VPR 7.0+, "
               "or a telecom weak-configuration pattern"),
    ("LOW", "Anything else"),
]

# Evidence from the scanner's own columns. Not weighted tiers (they are not in the tier table
# and do not change its weights); they feed public_rating() above.
SCANNER_EVIDENCE_LABELS = {
    "scanner_exploit": "Scanner reports an exploit (Exploit? / Exploit Ease)",
    "scanner_framework": "Exploit framework named by the scanner (Metasploit, Core Impact, CANVAS)",
}

# How strongly each kind of evidence counts, 0..1. The strongest applicable tier wins - they
# are not additive, since "in KEV and has a PoC" is not meaningfully worse than "in KEV".
EVIDENCE_TIER_KEYS = (
    "active_exploitation",
    "cs_actively_used",
    "cisa_kev",
    "telecom_campaign",
    "telecom_threat_actor",
    "vulncheck_kev",
    "weaponized_exploit",
    "cs_easily_accessible",
    "telecom_weakness",
    "public_poc",
    "cs_exploit_available",
    "nvd_poc",
)

EVIDENCE_TIER_LABELS = {
    "active_exploitation": "Active exploitation observed (GreyNoise, or stated in a vendor advisory)",
    "cs_actively_used": "Actively used in the wild (CrowdStrike)",
    "cisa_kev": "In CISA KEV catalog",
    "telecom_campaign": "Used in intrusions against telecom operators",
    "telecom_threat_actor": "Used by a telecom-targeting adversary (CrowdStrike)",
    "vulncheck_kev": "In VulnCheck KEV catalog",
    "weaponized_exploit": "Weaponized public exploit (Metasploit, ExploitDB)",
    "cs_easily_accessible": "Exploit easily accessible (CrowdStrike)",
    "telecom_weakness": "Telecom weak-configuration pattern",
    "public_poc": "Proof of concept available",
    "cs_exploit_available": "Exploit available (CrowdStrike)",
    "nvd_poc": "Exploit reference linked (NVD, CIRCL)",
}

# The two telecom tiers rank with the KEV tiers: "this has been used to break into an
# operator" is more specific to this estate than a catalog that covers every industry.
# telecom_weakness covers findings with no CVE at all (default credentials, SNMP "public",
# telnet on a network element) - attackers use these directly, no exploit required.
DEFAULT_EVIDENCE_TIERS = {
    "active_exploitation": 1.0,
    "cs_actively_used": 0.95,
    "cisa_kev": 0.9,
    "telecom_campaign": 0.9,
    "telecom_threat_actor": 0.85,
    "vulncheck_kev": 0.8,
    "weaponized_exploit": 0.65,
    "cs_easily_accessible": 0.65,
    "telecom_weakness": 0.55,
    "public_poc": 0.45,
    "cs_exploit_available": 0.45,
    "nvd_poc": 0.3,
}

_EVIDENCE_ORDER = {key: n for n, key in enumerate(DEFAULT_EVIDENCE_TIERS)}

# Score at or above which a group lands in each bucket; below the last is "low".
DEFAULT_BUCKET_THRESHOLDS = {
    "critical": 80.0,
    "high": 60.0,
    "medium": 35.0,
}

# Risk score at or above which a vulnerability counts as "prioritized".
DEFAULT_PRIORITIZE_THRESHOLD = 35.0

DEFAULT_OPTIONS = {
    # Host count at which the blast-radius term saturates at 1.0.
    "host_count_cap": 500,
    # Prefer EPSS percentile over the raw probability when FIRST.org supplied one.
    "use_epss_percentile": True,
    # Unused; kept so stored configs that carry it still validate.
    "redistribute_when_no_evidence": True,
    # "adjust" - an SOP match shifts the computed bucket, bounded by sop_max_bucket_shift.
    # "override" - the rule sets the bucket outright.
    "sop_mode": "adjust",
    "sop_max_bucket_shift": 1,
    # Extra evidence strength (0..1) when several of a finding's CVEs carry evidence.
    "evidence_cluster_boost_max": 0.25,
    # Which signals take part in the score.
    "enabled_signals": list(SIGNAL_KEYS),
    "known_signals": list(SIGNAL_KEYS),
    "prioritize_threshold": DEFAULT_PRIORITIZE_THRESHOLD,
    # Public fallback (no CrowdStrike data): EPSS share of the EPSS + CVSS blend.
    "fallback_epss_share": 0.5,
    # Node criticality at or above which a vulnerability exploited in the wild is floored at
    # Critical rather than High. 0 switches the rule off.
    "critical_node_floor": 8,
    # The most a compensating control (or several) may take off a score, as a fraction.
    "max_control_reduction": 0.5,
    # Context and time adjustments, applied to the weighted score as multipliers (see
    # compute_score). 0 switches one off.
    #   exposure_boost   - an affected host with it open is reachable from the internet.
    #   edr_discount     - every affected host runs an EDR agent (CrowdStrike Falcon, ...).
    #   sla_breach_boost - still open past its remediation deadline (SLA age).
    "exposure_boost": 0.2,
    "edr_discount": 0.1,
    "sla_breach_boost": 0.1,
    # How much the threat gates the context signals (node criticality, blast radius). 0 is a
    # plain weighted average; at 0.5 a finding with no threat keeps half its context points.
    # Context amplifies a threat - it is not a threat by itself: without the gate an
    # informational finding (ICMP timestamp, CVSS 2.1) on a 9/10 node scores Medium.
    "threat_gate": 0.5,
    # Threat caps: the most a finding may score for its threat rating, whatever the node
    # criticality, blast radius, exposure or SLA age add. Context amplifies a threat; it must
    # not turn an informational finding into a priority. Against the default buckets
    # (Critical >= 80, High >= 60, Medium >= 35):
    #   Info  20 - stays in the lower half of Low, never reaches the prioritize threshold (35).
    #   Low   45 - can reach Medium on a crown-jewel node seen across the estate (worth
    #              scheduling), never High (60): a 15-point margin.
    #   Medium 75 - can reach High on a critical, exposed node, never Critical (80).
    #   High / Critical - uncapped.
    # Evidence floors (KEV, actively exploited) and SOP rules that raise a bucket are applied
    # after the cap and still win - they are deliberate. 0 switches one cap off.
    "score_caps_enabled": True,
    "score_cap_info": 20.0,
    "score_cap_low": 45.0,
    "score_cap_medium": 75.0,
}

# Threat levels the caps apply to, and the option holding each.
CAP_OPTION = {"INFO": "score_cap_info", "LOW": "score_cap_low", "MEDIUM": "score_cap_medium"}
# A capped score approaches its cap smoothly over the last CAP_KNEE points instead of piling
# up at it, so two capped findings still rank by their signals.
CAP_KNEE = 5.0

# Scores the adjustments push past this are compressed so they approach 100 instead of
# piling up at it - the worst stay ranked against each other. Unadjusted scores are untouched.
SOFT_KNEE = 90.0

SOP_MODES = ("adjust", "override")

BUCKETS = ["critical", "high", "medium", "low"]
_BUCKET_RANK = {bucket: rank for rank, bucket in enumerate(BUCKETS)}

NEUTRAL_CRITICALITY = 0.5  # what an unweighted node type scores

# What each ExPRT rating earns of cve_risk. Unevenly spaced on purpose: CrowdStrike rates the
# large majority of CVEs Low or Medium, so the separation that matters is above those.
EXPRT_NORMALIZED = {"CRITICAL": 1.0, "HIGH": 0.75, "MEDIUM": 0.4, "LOW": 0.1}

# Each rating is a band, not a single value: within it the CVE's CVSS (the one CrowdStrike
# shows next to the rating, e.g. 9.7 vs 9.8) places it. Bands do not overlap, so the lowest
# Critical still outranks the highest High - the rating stays the deciding signal.
EXPRT_BANDS = {
    "CRITICAL": (0.85, 1.0),
    "HIGH": (0.62, 0.84),
    "MEDIUM": (0.32, 0.60),
    "LOW": (0.05, 0.30),
}


def in_band(rating: str, cvss: float | None, position: float | None = None) -> float:
    """The threat value: the rating's band, at `position` (0..1) within it - by default the
    CVSS alone (see threat_position for the full blend)."""
    lo, hi = EXPRT_BANDS[rating]
    if position is None:
        position = 0.5 if cvss is None else min(1.0, max(0.0, cvss / 10.0))
    return round(lo + (hi - lo) * min(1.0, max(0.0, position)), 4)


# Where a CVE sits inside its rating's band. The rating decides the band; these three decide
# the place in it, the way Qualys TruRisk, Rapid7 Active Risk and Tenable VPR blend severity,
# exploit maturity and likelihood: half CVSS, 30% exploit maturity, 20% likelihood (EPSS
# percentile, or Tenable VPR when there is no EPSS). A missing CVSS counts as the middle.
THREAT_POSITION_WEIGHTS = {"severity": 0.5, "exploit": 0.3, "likelihood": 0.2}

RATING_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Known exploited (CISA / VulnCheck KEV, active exploitation, CrowdStrike "actively used",
# a telecom campaign or adversary) - never below High, whichever source rated the CVE.
KNOWN_EXPLOITED_FLOOR = "HIGH"

_EXPLOITED_TIERS = {"cisa_kev", "vulncheck_kev", "active_exploitation", "telecom_campaign",
                    "telecom_threat_actor", "cs_actively_used"}
_WEAPONIZED_TIERS = {"weaponized_exploit", "scanner_framework", "cs_easily_accessible"}
_POC_TIERS = {"public_poc", "scanner_exploit", "nvd_poc", "cs_exploit_available"}

CS_EXPLOIT_LABELS = {90: "Actively used", 60: "Easily accessible", 30: "Available", 0: "Unproven"}


def exploit_maturity(inp: "ScoreInput") -> tuple[float, str]:
    """(0..1, label): exploited in the wild 1.0, weaponized 0.75, proof of concept 0.5, none 0."""
    ev = set(inp.evidence)
    status = inp.cs_exploit_status or 0
    if ev & _EXPLOITED_TIERS or status >= 90:
        return 1.0, "Exploited in the wild"
    if ev & _WEAPONIZED_TIERS or status >= 60:
        return 0.75, "Weaponized exploit"
    if ev & _POC_TIERS or status >= 30:
        return 0.5, "Proof of concept"
    return 0.0, "No known exploit"


def _likelihood(inp: "ScoreInput") -> tuple[float | None, str]:
    if inp.epss_percentile is not None:
        return min(1.0, max(0.0, inp.epss_percentile)), "EPSS percentile"
    if inp.epss_score is not None:
        return min(1.0, max(0.0, inp.epss_score)), "EPSS"
    if inp.vpr_score is not None:
        return min(1.0, max(0.0, inp.vpr_score / 10.0)), "Tenable VPR"
    return None, ""


def threat_position(inp: "ScoreInput", cvss: float | None) -> tuple[float, list[dict]]:
    """(0..1 place within the band, the parts it is made of)."""
    parts: list[dict] = []
    sev = 0.5 if cvss is None else min(1.0, max(0.0, cvss / 10.0))
    parts.append({"key": "severity", "label": "Severity (CVSS)", "weight": THREAT_POSITION_WEIGHTS["severity"],
                  "score": round(sev, 3), "value": "unknown" if cvss is None else f"{cvss:.1f}"})
    mat, mat_label = exploit_maturity(inp)
    parts.append({"key": "exploit", "label": "Exploit maturity", "weight": THREAT_POSITION_WEIGHTS["exploit"],
                  "score": mat, "value": mat_label})
    lik, lik_label = _likelihood(inp)
    if lik is not None:
        parts.append({"key": "likelihood", "label": f"Likelihood ({lik_label})",
                      "weight": THREAT_POSITION_WEIGHTS["likelihood"], "score": round(lik, 3),
                      "value": f"{lik * 100:.0f}%" if lik_label != "Tenable VPR" else f"{inp.vpr_score:.1f}"})
    total_w = sum(p["weight"] for p in parts)
    position = sum(p["weight"] * p["score"] for p in parts) / total_w
    return round(position, 4), parts

# Evidenced-CVE count at which the cluster boost reaches its cap.
_CLUSTER_FULL_AT = 9


@dataclass
class ScoreInput:
    """Normalized-ready inputs for one vulnerability group (or dedup_key)."""

    epss_score: float | None = None
    epss_percentile: float | None = None
    cvss_v3: float | None = None
    # CrowdStrike ExPRT rating (CRITICAL/HIGH/MEDIUM/LOW); None = CrowdStrike has no rating.
    exprt_rating: str | None = None
    # CrowdStrike exploit status 0/30/60/90; None = no CrowdStrike data.
    cs_exploit_status: int | None = None
    # CrowdStrike has a record for at least one of the finding's CVEs.
    cs_has_data: bool = False
    node_criticality: int | None = None  # 1..10
    # Where that number came from, shown in the breakdown so it is traceable.
    node_criticality_reason: str | None = None
    host_count: int = 0
    # Hosts with it open right now (blast radius); None falls back to host_count.
    open_host_count: int | None = None
    # CVSS of the CVE that set the ExPRT rating - places the score within the rating's band.
    rating_cvss: float | None = None
    # cvss_v3 was estimated from the scanner's severity (the finding has no CVSS) - say so.
    cvss_from_severity: str | None = None
    # Tenable VPR (highest across the findings), None when the export has none.
    vpr_score: float | None = None
    # The scanner's own severity (critical/high/medium/low/info), for the Info threat level.
    scanner_severity: str | None = None
    # Which evidence tiers apply, e.g. {"cisa_kev", "public_poc"}.
    evidence: set[str] = field(default_factory=set)
    # How many distinct CVEs behind this finding carry exploitation evidence.
    evidence_cve_count: int = 0
    # Largest reduction among the compensating controls that apply, 0..1.
    control_reduction: float = 0.0
    # Context: open hosts reachable from the internet, and EDR coverage of the open hosts
    # (edr_hosts of affected_hosts; 0 affected = unknown, no discount).
    exposed_hosts: int = 0
    affected_hosts: int = 0
    edr_hosts: int = 0
    # Time: days since first seen, and the remediation allowance per bucket for this node
    # ({"critical": 7, ...}, already shortened for critical nodes). None = no SLA known.
    age_days: int | None = None
    sla_days: dict[str, int] | None = None
    # Resolved vulnerabilities are never "past their SLA".
    is_open: bool = True
    # False = only host-local findings (port 0): internet exposure does not reach them.
    network_reachable: bool = True
    # Accepted and ignored: the AI risk signal was removed. Kept so the sandbox assessor,
    # which still records the model's opinion for display, can pass them without a change.
    ai_risk_score: int | None = None
    ai_exploitability_score: float | None = None


@dataclass
class SignalContribution:
    """One row of the "why did it score that" breakdown shown in the UI."""

    key: str
    label: str
    weight: float  # points available to this signal
    normalized: float  # 0..1 - how much of it this finding earned
    points: float  # weight * normalized
    detail: str  # the raw value, for display


@dataclass
class ScoreBreakdown:
    score: float  # 0..100, after compensating controls
    bucket: str
    contributions: list[SignalContribution]
    weights_used: dict[str, float]
    evidence_tier: str | None  # strongest applicable tier, or None
    evidence_strength: float  # 0..1
    # Score before compensating controls, and the fraction they removed.
    base_score: float = 0.0
    control_reduction: float = 0.0
    # "crowdstrike" or "public" - where the threat value came from.
    cve_risk_source: str = "public"
    # Context / controls / time multipliers applied after the weighted score, in order:
    # [{"key", "label", "factor", "applied", "detail"}]. See compute_score.
    adjustments: list[dict] = field(default_factory=list)
    sla_breached: bool = False
    # Threat level the cap is chosen by (INFO / LOW / MEDIUM / HIGH / CRITICAL), and the cap
    # when it lowered the score: {"limit", "level", "uncapped", "label"}; None otherwise.
    threat_level: str = "LOW"
    cap: dict | None = None
    # threat_detail(): the rating, its rule, band, place in the band and the factors read.
    threat_detail: dict = field(default_factory=dict)


def normalize_weights(
    weights: dict[str, float] | None, base: dict[str, float] | None = None
) -> dict[str, float]:
    """Fills in missing keys from `base` and drops unknown ones (including the retired
    epss / cvss / ai_judgment / crowdstrike_exprt keys of older stored configs).

    Weights are not rescaled here; compute_score rescales the enabled set to 100.
    """
    merged = dict(base if base is not None else DEFAULT_WEIGHTS)
    weights = dict(weights or {})
    # Saved before blast radius existed (threat + node only): keep their balance between the
    # two and give blast radius its default share, rather than tacking it on top.
    if weights and "blast_radius" not in weights and {"threat", "node_criticality"} <= set(weights):
        t, n = max(0.0, float(weights["threat"])), max(0.0, float(weights["node_criticality"]))
        share = 100.0 - DEFAULT_WEIGHTS["blast_radius"]
        if t + n > 0:
            weights = {"threat": share * t / (t + n), "node_criticality": share * n / (t + n),
                       "blast_radius": DEFAULT_WEIGHTS["blast_radius"]}
    for key, value in weights.items():
        if key in merged:
            try:
                merged[key] = max(0.0, float(value))
            except (TypeError, ValueError):
                continue
    return merged


WEIGHT_TOTAL = 100.0


def _rescale_to_total(weights: dict[str, float], total: float) -> dict[str, float]:
    current = sum(weights.values())
    if current <= 0:
        return weights
    factor = total / current
    return {key: value * factor for key, value in weights.items()}


def normalize_evidence_tiers(tiers: dict[str, float] | None) -> dict[str, float]:
    merged = dict(DEFAULT_EVIDENCE_TIERS)
    for key, value in (tiers or {}).items():
        if key in merged:
            try:
                merged[key] = min(1.0, max(0.0, float(value)))
            except (TypeError, ValueError):
                continue
    return merged


def _clamped(value, default, low, high, cast=float):
    try:
        return max(low, min(high, cast(value)))
    except (TypeError, ValueError):
        return default


def normalize_options(options: dict | None) -> dict:
    raw = options or {}
    merged = dict(DEFAULT_OPTIONS)
    merged.update({k: v for k, v in raw.items() if k in DEFAULT_OPTIONS})
    d = DEFAULT_OPTIONS
    merged["host_count_cap"] = _clamped(merged["host_count_cap"], d["host_count_cap"], 2, 10**7, int)
    if merged["sop_mode"] not in SOP_MODES:
        merged["sop_mode"] = d["sop_mode"]
    merged["sop_max_bucket_shift"] = _clamped(
        merged["sop_max_bucket_shift"], d["sop_max_bucket_shift"], 0, 3, int
    )
    merged["evidence_cluster_boost_max"] = _clamped(
        merged["evidence_cluster_boost_max"], d["evidence_cluster_boost_max"], 0.0, 0.5
    )
    merged["prioritize_threshold"] = _clamped(
        merged["prioritize_threshold"], d["prioritize_threshold"], 0.0, 100.0
    )
    merged["fallback_epss_share"] = _clamped(
        merged["fallback_epss_share"], d["fallback_epss_share"], 0.0, 1.0
    )
    merged["critical_node_floor"] = _clamped(
        merged["critical_node_floor"], d["critical_node_floor"], 0, 10, int
    )
    merged["max_control_reduction"] = _clamped(
        merged["max_control_reduction"], d["max_control_reduction"], 0.0, 0.9
    )
    merged["exposure_boost"] = _clamped(merged["exposure_boost"], d["exposure_boost"], 0.0, 1.0)
    merged["edr_discount"] = _clamped(merged["edr_discount"], d["edr_discount"], 0.0, 0.5)
    merged["sla_breach_boost"] = _clamped(merged["sla_breach_boost"], d["sla_breach_boost"], 0.0, 1.0)
    merged["threat_gate"] = _clamped(merged["threat_gate"], d["threat_gate"], 0.0, 1.0)
    merged["score_caps_enabled"] = bool(merged["score_caps_enabled"])
    for key in CAP_OPTION.values():
        merged[key] = _clamped(merged[key], d[key], 0.0, 100.0)

    stored = raw.get("enabled_signals")
    enabled = [k for k in SIGNAL_KEYS if k in set(stored or ())]
    # A list saved before a signal existed cannot have chosen to switch it off: anything the
    # saved list did not know about (known_signals) is on.
    known = raw.get("known_signals")
    if stored:
        known_set = set(known) if isinstance(known, list) else set()
        enabled += [k for k in SIGNAL_KEYS if k not in known_set and k not in enabled]
    merged["enabled_signals"] = [k for k in SIGNAL_KEYS if k in enabled] or list(SIGNAL_KEYS)
    merged["known_signals"] = list(SIGNAL_KEYS)
    return merged


def normalize_thresholds(thresholds: dict[str, float] | None) -> dict[str, float]:
    """Keeps thresholds strictly descending so bucket_for_score cannot produce a hole."""
    merged = dict(DEFAULT_BUCKET_THRESHOLDS)
    for key, value in (thresholds or {}).items():
        if key in merged:
            try:
                merged[key] = min(100.0, max(0.0, float(value)))
            except (TypeError, ValueError):
                continue
    if merged["high"] >= merged["critical"]:
        merged["high"] = max(0.0, merged["critical"] - 1)
    if merged["medium"] >= merged["high"]:
        merged["medium"] = max(0.0, merged["high"] - 1)
    return merged


def strongest_evidence(
    evidence: set[str], tiers: dict[str, float]
) -> tuple[str | None, float]:
    """The single highest-scoring applicable tier. Tiers do not stack. Equal strengths are
    settled by evidence_order (the catalog's order, then the name): picked from a set, the tier
    used to depend on the process's hash seed, so the same finding quoted "Proof of concept"
    in one run and "Exploit available (CrowdStrike)" in the next and was rewritten every time."""
    applicable = [(key, tiers[key]) for key in evidence if key in tiers]
    if not applicable:
        return None, 0.0
    return min(applicable, key=lambda kv: (-kv[1], evidence_order(kv[0])))


def evidence_order(tier: str) -> tuple[int, str]:
    """A fixed order for evidence tiers of equal strength (DEFAULT_EVIDENCE_TIERS order)."""
    return (_EVIDENCE_ORDER.get(tier, len(_EVIDENCE_ORDER)), tier)


def _norm_host_count(host_count: int, cap: int) -> float:
    if host_count <= 0:
        return 0.0
    return min(1.0, math.log10(1 + host_count) / math.log10(1 + cap))


def _norm_epss(inp: ScoreInput, use_percentile: bool) -> tuple[float | None, str]:
    if use_percentile and inp.epss_percentile is not None:
        return min(1.0, max(0.0, inp.epss_percentile)), f"EPSS percentile {inp.epss_percentile:.2f}"
    if inp.epss_score is not None:
        return min(1.0, max(0.0, inp.epss_score)), f"EPSS {inp.epss_score:.3f}"
    return None, "no EPSS"


def public_rating(inp: ScoreInput) -> tuple[str, list[str]]:
    """(rating, the facts that produced it) for a CVE CrowdStrike does not rate."""
    ev = inp.evidence
    epss = inp.epss_score
    cvss = inp.cvss_v3
    exploited = [label for tier, label in (
        ("cisa_kev", "CISA KEV"), ("vulncheck_kev", "VulnCheck KEV"),
        ("active_exploitation", "Active exploitation reported"),
        ("telecom_campaign", "telecom watchlist"), ("telecom_threat_actor", "telecom adversary"),
    ) if tier in ev]
    weaponized = bool({"weaponized_exploit", "scanner_framework"} & ev)
    poc = bool({"public_poc", "nvd_poc", "scanner_exploit"} & ev)
    vpr = inp.vpr_score
    facts = exploited[:]
    if "weaponized_exploit" in ev:
        facts.append("weaponized exploit")
    elif weaponized:
        facts.append("exploit framework (scanner)")
    elif poc:
        facts.append("scanner reports an exploit" if ev & {"public_poc", "nvd_poc"} == set() else "public PoC")
    if epss is not None:
        facts.append(f"EPSS {epss * 100:.1f}%")
    if cvss is not None:
        facts.append(f"scanner severity {inp.cvss_from_severity} (no CVSS)" if inp.cvss_from_severity else f"CVSS {cvss:.1f}")
    if "telecom_weakness" in ev:
        facts.append("telecom weak configuration")
    if vpr is not None and vpr >= VPR_MEDIUM:
        facts.append(f"VPR {vpr:.1f}")

    level, _rule, _key = _public_rule(inp, exploited, weaponized, poc)
    return level, (facts if level != "LOW" else facts or ["no CVSS, EPSS or exploit data"])


def _public_rule(inp: ScoreInput, exploited: list[str], weaponized: bool, poc: bool) -> tuple[str, str, str]:
    """(level, the first rule met in words, the factor key behind it) - PUBLIC_RATING_RULES."""
    ev, epss, cvss, vpr = inp.evidence, inp.epss_score, inp.cvss_v3, inp.vpr_score
    c = cvss or 0
    if exploited:
        return "CRITICAL", f"{exploited[0]} (known exploited)", "kev"
    if weaponized and c >= CVSS_CRITICAL:
        return "CRITICAL", f"weaponized exploit and CVSS {c:.1f}", "exploit"
    if weaponized:
        return "HIGH", "weaponized exploit", "exploit"
    if poc and c >= CVSS_HIGH:
        return "HIGH", f"exploit available and CVSS {c:.1f}", "exploit"
    if (epss or 0) >= EPSS_HIGH:
        return "HIGH", f"EPSS {epss * 100:.1f}% (10% or more)", "epss"
    if c >= CVSS_CRITICAL:
        return "HIGH", f"CVSS {c:.1f} (9.0 or more)", "cvss"
    if (vpr or 0) >= VPR_HIGH:
        return "HIGH", f"Tenable VPR {vpr:.1f} (9.0 or more)", "vpr"
    if poc:
        return "MEDIUM", "proof of concept or the scanner reports an exploit", "exploit"
    if (epss or 0) >= EPSS_MEDIUM:
        return "MEDIUM", f"EPSS {epss * 100:.1f}% (1% or more)", "epss"
    if c >= CVSS_HIGH:
        return "MEDIUM", f"CVSS {c:.1f} (7.0 or more)", "cvss"
    if "telecom_weakness" in ev:
        return "MEDIUM", "telecom weak-configuration pattern", "telecom"
    if (vpr or 0) >= VPR_MEDIUM:
        return "MEDIUM", f"Tenable VPR {vpr:.1f} (7.0 or more)", "vpr"
    return "LOW", "no exploit, CVSS under 7.0 and EPSS under 1%", "cvss"


def _public_inputs(inp: ScoreInput) -> tuple[list[str], bool, bool]:
    ev = inp.evidence
    exploited = [label for tier, label in (
        ("cisa_kev", "CISA KEV"), ("vulncheck_kev", "VulnCheck KEV"),
        ("active_exploitation", "Active exploitation reported"),
        ("telecom_campaign", "telecom watchlist"), ("telecom_threat_actor", "telecom adversary"),
    ) if tier in ev]
    return (exploited, bool({"weaponized_exploit", "scanner_framework"} & ev),
            bool({"public_poc", "nvd_poc", "scanner_exploit"} & ev))


def rated_level(inp: ScoreInput) -> tuple[str, str, str, str]:
    """(rating, source "crowdstrike" | "public", the rule in words, the deciding factor key).

    CrowdStrike first: its ExPRT rating when it rates the CVE, raised to High when the CVE is
    known exploited (KEV, actively used). Otherwise the public rating."""
    rating = (inp.exprt_rating or "").strip().upper()
    if rating in EXPRT_BANDS:
        mat, _label = exploit_maturity(inp)
        if mat >= 1.0 and RATING_RANK[rating] < RATING_RANK[KNOWN_EXPLOITED_FLOOR]:
            return (KNOWN_EXPLOITED_FLOOR, "crowdstrike",
                    f"CrowdStrike ExPRT {rating.capitalize()}, raised to High: known exploited", "kev")
        return rating, "crowdstrike", f"CrowdStrike ExPRT {rating.capitalize()}", "exprt"
    exploited, weaponized, poc = _public_inputs(inp)
    level, rule, key = _public_rule(inp, exploited, weaponized, poc)
    return level, "public", rule, key


def threat(inp: ScoreInput, opts: dict, evidence_strength: float, tier_key: str | None) -> tuple[float, str, str]:
    """(0..1, detail, source) for the threat signal - see threat_detail."""
    d = threat_detail(inp)
    return d["value"], d["summary"], d["source"]


def threat_detail(inp: ScoreInput) -> dict:
    """The threat rating worked out step by step, for the score and for the UI:
    the rating and the rule that set it, the band it gives, the place in the band (CVSS,
    exploit maturity, likelihood), the value, and every factor read with where it came from."""
    level, source, rule, rule_key = rated_level(inp)
    cs_rated = source == "crowdstrike"
    cvss = (inp.rating_cvss if inp.rating_cvss is not None else inp.cvss_v3) if cs_rated else inp.cvss_v3
    position, parts = threat_position(inp, cvss)
    value = in_band(level, cvss, position)
    lo, hi = EXPRT_BANDS[level]
    return {
        "rating": level,
        "source": source,
        "rule": rule,
        "band": [lo, hi],
        "position": position,
        "parts": parts,
        "value": value,
        "summary": (f"ExPRT {level.capitalize()}{f' · CVSS {cvss:.1f}' if cvss is not None else ''} (CrowdStrike)"
                    + ("" if rule_key == "exprt" else f" - {rule}")) if cs_rated
        else f"Public rating {level.capitalize()} - {rule}",
        "factors": threat_factors(inp, rule_key, source),
    }


def threat_factors(inp: ScoreInput, rule_key: str, source: str) -> list[dict]:
    """Every input the threat rating can read, in order of authority, each with its value,
    where it came from, and what it did: "sets the rating", "raises the rating", "ranks it in
    the band", or "not available"."""
    ev = inp.evidence
    out: list[dict] = []

    def add(key: str, label: str, value: str | None, src: str, effect: str) -> None:
        out.append({"key": key, "label": label, "value": value if value is not None else "-",
                    "source": src, "effect": effect, "used": effect != "not available",
                    "decides": key == rule_key})

    exprt = (inp.exprt_rating or "").strip().upper()
    add("exprt", "ExPRT rating", exprt.capitalize() if exprt in EXPRT_BANDS else None, "CrowdStrike",
        ("sets the rating" if rule_key == "exprt" else "raised: known exploited") if exprt in EXPRT_BANDS
        else ("not rated by CrowdStrike" if inp.cs_has_data else "not available"))
    status = inp.cs_exploit_status
    if status is not None:
        label = next((v for k, v in sorted(CS_EXPLOIT_LABELS.items(), reverse=True) if status >= k), "Unproven")
        add("cs_exploit", "Exploit status", label, "CrowdStrike", "ranks it in the band")
    kev = [n for t, n in (("cisa_kev", "CISA KEV"), ("vulncheck_kev", "VulnCheck KEV"),
                          ("active_exploitation", "Active exploitation")) if t in ev]
    add("kev", "Known exploited (KEV)", ", ".join(kev) if kev else "No", "CISA / VulnCheck",
        ("raises the rating" if source == "crowdstrike" else "sets the rating") if kev else "ranks it in the band")
    exploit = ("Weaponized (Metasploit / ExploitDB)" if "weaponized_exploit" in ev
               else "Exploit framework (scanner)" if "scanner_framework" in ev
               else "Proof of concept" if ev & {"public_poc", "nvd_poc"}
               else "Scanner says Exploit? = Yes" if "scanner_exploit" in ev else "None found")
    add("exploit", "Public exploit", exploit, "Exploit-DB / Metasploit / scanner", "ranks it in the band")
    if inp.epss_score is not None:
        pct = f" ({inp.epss_percentile * 100:.0f}th percentile)" if inp.epss_percentile is not None else ""
        add("epss", "EPSS", f"{inp.epss_score * 100:.1f}%{pct}", "FIRST", "ranks it in the band")
    else:
        add("epss", "EPSS", None, "FIRST", "not available")
    cvss = inp.rating_cvss if (source == "crowdstrike" and inp.rating_cvss is not None) else inp.cvss_v3
    if cvss is not None:
        src = ("CrowdStrike" if source == "crowdstrike" and inp.rating_cvss is not None
               else f"scanner severity {inp.cvss_from_severity}" if inp.cvss_from_severity else "NVD / scanner")
        add("cvss", "CVSS", f"{cvss:.1f}", src, "ranks it in the band")
    else:
        add("cvss", "CVSS", None, "NVD / scanner", "not available")
    if inp.vpr_score is not None:
        add("vpr", "Tenable VPR", f"{inp.vpr_score:.1f}", "Tenable",
            "ranks it in the band" if inp.epss_score is None and inp.epss_percentile is None else "floor on the public rating")
    if ev & {"telecom_campaign", "telecom_threat_actor", "telecom_weakness"}:
        names = [n for t, n in (("telecom_campaign", "telecom campaign"), ("telecom_threat_actor", "telecom adversary"),
                                ("telecom_weakness", "telecom weak configuration")) if t in ev]
        add("telecom", "Telecom intel", ", ".join(names), "Telecom watchlist / CrowdStrike", "raises the rating")
    return out


def threat_level(inp: ScoreInput) -> str:
    """CRITICAL / HIGH / MEDIUM / LOW / INFO - the rating the score cap is chosen by.

    CrowdStrike's ExPRT rating when it rates the CVE, otherwise the public rating. INFO is a
    public LOW that is informational: the scanner says Info / None, or there is nothing at all
    to rate (no CVSS, no EPSS, no exploit evidence)."""
    rating, source, _rule, _key = rated_level(inp)
    if source == "crowdstrike":
        return rating
    if rating == "LOW":
        sev = (inp.scanner_severity or "").strip().lower()
        if sev in ("info", "informational", "none") or (
                inp.cvss_v3 is None and inp.epss_score is None and not inp.evidence):
            return "INFO"
    return rating


def apply_cap(score: float, level: str, opts: dict) -> tuple[float, dict | None]:
    """(score, cap info) - see DEFAULT_OPTIONS["score_caps_enabled"]."""
    key = CAP_OPTION.get(level)
    if not key or not opts.get("score_caps_enabled", True):
        return score, None
    limit = float(opts.get(key) or 0.0)
    if limit <= 0:
        return score, None
    knee = max(0.0, limit - CAP_KNEE)
    if score <= knee:
        return score, None
    span = limit - knee
    capped = knee + span * (1 - math.exp(-(score - knee) / span)) if span > 0 else limit
    capped = min(score, capped)
    word = {"INFO": "informational", "LOW": "low threat", "MEDIUM": "medium threat"}[level]
    return capped, {"limit": round(limit, 2), "level": level.lower(), "uncapped": round(score, 2),
                    "label": f"Capped at {limit:g}: {word}"}


def bucket_for_score(score: float, thresholds: dict[str, float]) -> str:
    if score >= thresholds["critical"]:
        return "critical"
    if score >= thresholds["high"]:
        return "high"
    if score >= thresholds["medium"]:
        return "medium"
    return "low"


def bucket_band(bucket: str, thresholds: dict[str, float]) -> tuple[float, float]:
    """[low, high) score range of a bucket under these thresholds."""
    t = normalize_thresholds(thresholds)
    return {
        "critical": (t["critical"], 100.0),
        "high": (t["high"], t["critical"]),
        "medium": (t["medium"], t["high"]),
        "low": (0.0, t["medium"]),
    }[bucket]


def place_in_bucket(score: float, bucket: str, thresholds: dict[str, float]) -> float:
    """A score moved into `bucket` by the exploit floor or an SOP rule, placed inside the
    bucket's band so the score agrees with the bucket. Moved up, it lands in the band's lowest
    quarter; moved down, in its highest quarter - so a floored finding ranks below the findings
    that earned the bucket well (only one that barely earned it, inside that same quarter, can sit
    under it), and findings moved the same way keep their relative order."""
    lo, hi = bucket_band(bucket, thresholds)
    hi_open = hi - 0.01 if bucket != "critical" else hi
    quarter = (hi_open - lo) * 0.25
    if score < lo:  # raised
        placed = lo + quarter * (max(0.0, score) / lo if lo > 0 else 0.0)
    elif score >= hi:  # lowered
        span = 100.0 - hi
        placed = hi_open - quarter * ((100.0 - min(100.0, score)) / span if span > 0 else 0.0)
    else:
        placed = score
    return round(min(hi_open, max(lo, placed)), 2)


def shift_bucket(bucket: str, steps: int) -> str:
    """Moves a bucket by `steps` levels; positive is more severe. Clamped to the bucket list."""
    rank = _BUCKET_RANK.get(bucket, _BUCKET_RANK["medium"]) - steps
    return BUCKETS[min(len(BUCKETS) - 1, max(0, rank))]


def clamp_bucket_shift(computed: str, target: str, max_shift: int) -> str:
    """Limits how far an SOP rule may move the computed bucket, so a mis-scoped rule cannot
    bury a critical finding or inflate an informational one across the whole range."""
    if max_shift <= 0:
        return computed
    computed_rank = _BUCKET_RANK.get(computed, _BUCKET_RANK["medium"])
    target_rank = _BUCKET_RANK.get(target, computed_rank)
    delta = target_rank - computed_rank
    if abs(delta) <= max_shift:
        return target
    capped = computed_rank + (max_shift if delta > 0 else -max_shift)
    return BUCKETS[min(len(BUCKETS) - 1, max(0, capped))]


def compute_score(
    inp: ScoreInput,
    *,
    weights: dict[str, float] | None = None,
    no_evidence_weights: dict[str, float] | None = None,  # noqa: ARG001 - retired, ignored
    evidence_tiers: dict[str, float] | None = None,
    thresholds: dict[str, float] | None = None,
    options: dict | None = None,
) -> ScoreBreakdown:
    """Scores one finding 0..100 and returns the per-signal breakdown behind the number."""
    opts = normalize_options(options)
    tiers = normalize_evidence_tiers(evidence_tiers)
    thresholds = normalize_thresholds(thresholds)

    tier_key, evidence_strength = strongest_evidence(inp.evidence, tiers)

    # Several independently-evidenced CVEs behind one finding is a stronger signal than one:
    # a linear ramp to evidence_cluster_boost_max at _CLUSTER_FULL_AT, never above 1.0.
    cluster_boost = 0.0
    if evidence_strength > 0 and inp.evidence_cve_count > 1:
        cap = float(opts["evidence_cluster_boost_max"])
        fraction = min(1.0, (inp.evidence_cve_count - 1) / (_CLUSTER_FULL_AT - 1))
        cluster_boost = min(cap * fraction, 1.0 - evidence_strength)
        evidence_strength += cluster_boost

    active = normalize_weights(weights)
    enabled = set(opts["enabled_signals"])
    active = {key: (value if key in enabled else 0.0) for key, value in active.items()}
    active = _rescale_to_total(active, WEIGHT_TOTAL)

    criticality_norm = (
        NEUTRAL_CRITICALITY
        if inp.node_criticality is None
        else min(1.0, max(0.0, (inp.node_criticality - 1) / 9))
    )
    tdetail = threat_detail(inp)
    threat_norm, threat_text, threat_source = tdetail["value"], tdetail["summary"], tdetail["source"]

    open_hosts = inp.open_host_count if inp.open_host_count is not None else inp.host_count
    blast_norm = _norm_host_count(open_hosts - 1, int(opts["host_count_cap"]) - 1) if open_hosts > 1 else 0.0
    normalized = {"threat": threat_norm, "node_criticality": criticality_norm, "blast_radius": blast_norm}
    details = {
        "blast_radius": f"{open_hosts} open host{'' if open_hosts == 1 else 's'} (full at {int(opts['host_count_cap'])})",
        "threat": threat_text,
        "node_criticality": (
            (f"{inp.node_criticality}/10" if inp.node_criticality is not None else "unrated")
            + (f" - {inp.node_criticality_reason}" if inp.node_criticality_reason else "")
        ),
    }
    # Threat gate: the context signals count in proportion to the threat they amplify.
    gate = float(opts["threat_gate"])
    context_factor = 1.0 - gate * (1.0 - threat_norm) if active.get("threat", 0) > 0 else 1.0
    if context_factor < 0.999:
        for key in ("node_criticality", "blast_radius"):
            details[key] += f" (x{context_factor:.2f} - threat gate)"
    contributions = [
        SignalContribution(
            key=key, label=SIGNAL_LABELS[key], weight=active[key], normalized=normalized[key],
            points=active[key] * normalized[key] * (1.0 if key == "threat" else context_factor),
            detail=details[key],
        )
        for key in SIGNAL_KEYS
    ]
    cve_source = threat_source

    base_score = min(100.0, max(0.0, sum(c.points for c in contributions)))
    reduction = min(
        float(opts["max_control_reduction"]), max(0.0, float(inp.control_reduction or 0.0))
    )
    adjustments: list[dict] = []

    def adjust(key: str, label: str, factor: float, applied: bool, detail: str) -> float:
        adjustments.append({"key": key, "label": label, "factor": round(factor if applied else 1.0, 3),
                            "applied": applied, "detail": detail})
        return factor if applied else 1.0

    # Context: exposure. One internet-reachable host is enough - it is the one an attacker uses.
    boost = float(opts["exposure_boost"])
    exposed = inp.exposed_hosts > 0
    multiplier = adjust(
        "exposure", "Internet exposure", 1 + boost, exposed and boost > 0,
        (f"{inp.exposed_hosts} of {inp.affected_hosts} affected host(s) internet-facing"
         if exposed else "Host-local finding - not reachable over the network" if not inp.network_reachable
         else "No affected host is internet-facing"),
    )
    # Controls: EDR on every affected host (one unprotected host keeps the full risk), then
    # compensating controls.
    discount = float(opts["edr_discount"])
    edr_all = inp.affected_hosts > 0 and inp.edr_hosts >= inp.affected_hosts
    multiplier *= adjust(
        "edr", "EDR coverage", 1 - discount, edr_all and discount > 0,
        (f"EDR on all {inp.affected_hosts} affected host(s)" if edr_all
         else f"EDR on {inp.edr_hosts} of {inp.affected_hosts} affected host(s)" if inp.affected_hosts
         else "No affected hosts"),
    )
    multiplier *= adjust(
        "controls", "Compensating controls", 1 - reduction, reduction > 0,
        f"-{round(reduction * 100)}%" if reduction > 0 else "None apply",
    )
    level = threat_level(inp)
    # Time: past the SLA of the bucket the score would land in without this boost.
    pre_time, _ = apply_cap(_soft_ceiling(base_score * multiplier, base_score), level, opts)
    sla_breached = False
    sla_detail = "No SLA (not scored or age unknown)"
    if inp.age_days is not None and inp.sla_days:
        allowed = inp.sla_days.get(bucket_for_score(pre_time, thresholds))
        if allowed is not None:
            sla_breached = inp.is_open and inp.age_days > allowed
            sla_detail = f"{inp.age_days} days open, SLA {allowed} days" + (" - breached" if sla_breached else "")
    multiplier *= adjust("sla", "Age vs SLA", 1 + float(opts["sla_breach_boost"]),
                         sla_breached and float(opts["sla_breach_boost"]) > 0, sla_detail)

    raw = base_score * multiplier
    uncapped = _soft_ceiling(raw, base_score)
    if raw > 0 and abs(uncapped - raw) > 1e-9:
        # Shown as a step of its own, so base x the listed factors gives the stored score.
        adjustments.append({"key": "ceiling", "label": "Score ceiling", "factor": round(uncapped / raw, 3),
                            "applied": True,
                            "detail": f"{raw:.1f} eased under 100 (scores above {SOFT_KNEE:g} approach 100)"})
    score, cap = apply_cap(uncapped, level, opts)
    if cap is not None:
        adjustments.append({"key": "cap", "label": "Threat cap", "factor": round(score / uncapped, 3) if uncapped else 1.0,
                            "applied": True, "detail": cap["label"]})
    # The bucket is read from the score as stored (2 decimals): 79.996 is stored as 80.0, and
    # a stored 80.0 labelled High would contradict the Critical threshold everyone reads.
    score = round(score, 2)
    return ScoreBreakdown(
        score=score,
        bucket=bucket_for_score(score, thresholds),
        contributions=contributions,
        weights_used=active,
        evidence_tier=tier_key,
        evidence_strength=evidence_strength,
        base_score=round(base_score, 2),
        control_reduction=reduction,
        cve_risk_source=cve_source,
        adjustments=adjustments,
        sla_breached=sla_breached,
        threat_level=level,
        cap=cap,
        threat_detail=tdetail,
    )


def _soft_ceiling(raw: float, base: float) -> float:
    """0..100. A score the adjustments raised above SOFT_KNEE approaches 100 smoothly instead
    of capping, so two boosted criticals still rank against each other. Never below `raw`
    when raw <= SOFT_KNEE, never above 100, and monotonic in raw."""
    raw = max(0.0, raw)
    if raw <= base or raw <= SOFT_KNEE:
        return min(100.0, raw)
    span = 100.0 - SOFT_KNEE
    return max(min(100.0, base), SOFT_KNEE + span * (1 - math.exp(-(raw - SOFT_KNEE) / span)))
