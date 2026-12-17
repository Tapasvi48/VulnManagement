"""Orchestrates per-dedup_key prioritization: gather signals -> weighted deterministic score
-> exploit-evidence floor -> SOP adjustment. Runs once per scan import, after grouping - see
app/ingestion/pipeline.py.

Every group gets a deterministic 0-100 `risk_score` from app/prioritization/scoring.py, built
from admin-configurable weights over six signals (exploit evidence, node criticality, EPSS,
CVSS, AI judgment, blast radius). That score decides the bucket, and because it needs no LLM
call it is always available - the model is an input to the score, not the decider.

priority_source, i.e. what actually set the bucket:
  * "sop_adjusted"   - an SOP rule matched and moved the computed bucket (bounded by
                        options["sop_max_bucket_shift"]). The signals still did the ranking;
                        the rule expressed your house policy on top. Tagged "sop" for the UI.
  * "sop"            - legacy terminal override, only when options["sop_mode"] == "override":
                        the rule sets the bucket outright and no other signal is consulted.
  * "public_exploit" - a named feed (CISA KEV, VulnCheck KEV, ExploitDB/Metasploit PoC,
                        GreyNoise active exploitation) confirmed exploitation and its floor
                        raised the bucket above what the weighted score produced.
  * "weighted_score" - the weighted score alone placed it, with the LLM's risk score folded in
                        as one weighted signal.
  * "heuristic"      - the weighted score placed it with no LLM input available (Ollama down),
                        so the AI signal contributed nothing.

The exploit floor is retained as a safety net independent of the weights: no weight
configuration, however skewed, can drop an actively-exploited CVE below "critical" or a
KEV/PoC-confirmed one below "high". CVSS and EPSS never floor anything - they are weighted
signals only, because neither predicts real-world exploitation well enough to be a gate.
"""

import json
import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import func, update
from sqlalchemy.orm import Session

from app.config import settings
from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_asset import CRITICALITY_RANK, HostAsset
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.prioritization import controls as controls_mod
from app.prioritization import telecom_intel
from app.prioritization.cvss_vector import decode_cvss_vector, summarize as summarize_vector
from app.prioritization.crowdstrike_client import (
    EXPLOIT_ACTIVELY_USED,
    EXPLOIT_AVAILABLE,
    EXPLOIT_EASILY_ACCESSIBLE,
    get_cs_intel,
    telecom_actors_in,
)
from app.prioritization.epss_client import get_epss_scores
from app.prioritization.exploit_intel import (
    classify_sources,
    get_exploit_intel,
    has_weaponized_exploit,
)
from app.prioritization.kev_client import get_kev_cve_set
from app.prioritization.nvd_client import get_cve_enrichment
from app.prioritization.lookup_stats import record_crowdstrike_lookups, record_intel_lookups
from app.prioritization import scoring
from app.prioritization.scoring import BUCKETS
from app.prioritization.sop_matcher import find_matching_sop_rule
from app.prioritization.telecom_catalog import TelecomCatalog
from app.prioritization.trace import AI, COMPUTE, FEED, NULL_TRACE, ScoreTrace
from app.settings_store import (
    REPRIORITIZE_PROGRESS_KEY,
    clear_prioritization_cancel,
    get_criticality_rules,
    get_crowdstrike_settings,
    get_prioritization_tiers,
    get_reprioritize_progress,
    get_scoring_config,
    get_telecom_profile,
    is_prioritization_cancelled,
    set_setting,
)
from app.db.lob_scope import unscoped_fn

logger = logging.getLogger(__name__)

_BUCKET_RANK = {bucket: rank for rank, bucket in enumerate(BUCKETS)}  # critical=0 ... low=3

# What an inventory value with no criticality rule scores, per the Node criticality page:
# "5, average, for all if not specified". Deliberately a midpoint, not zero.
DEFAULT_NODE_CRITICALITY = 5

TAG_EXPLOITED = "exploited_in_wild"  # CISA KEV
TAG_VULNCHECK_KEV = "vulncheck_kev"
TAG_EXPLOIT_AVAILABLE = "exploit_available"  # ExploitDB / Metasploit PoC exists
# NVD links an "Exploit"-tagged reference for one of the group's CVEs - a public PoC write-up
# is linked, which is weak evidence (the nvd_poc tier) and never floors a bucket.
TAG_NVD_POC = "nvd_poc"
TAG_ACTIVE_EXPLOITATION = "active_internet_exploitation"  # GreyNoise
TAG_HIGH_EPSS = "high_epss_score"
TAG_HIGH_CVSS = "high_cvss_score"
# An SOP rule touched this group. In "adjust" mode the rule shifted the computed bucket rather
# than replacing it, so the tag is what the UI highlights on - priority_source says which.
TAG_SOP = "sop"
# CrowdStrike Falcon: its exploit status says the CVE is being used in real intrusions, and
# it attributes use of the CVE to an adversary on the telecom watchlist.
TAG_CS_ACTIVELY_USED = "crowdstrike_actively_used"
TAG_TELECOM_ACTOR = "telecom_threat_actor"
# Telecom intel: the CVE is on the telecom campaign watchlist, or the finding matches a
# weak-configuration pattern (default credentials, SNMP public, exposed signalling...).
TAG_TELECOM_CAMPAIGN = "telecom_campaign"
TAG_TELECOM_WEAKNESS = "telecom_weakness"
TAG_COMPENSATED = "compensating_control"
# From the scanner's own columns (Tenable.sc export): an exploit framework names it, the risk
# was accepted or recast in Tenable.sc (surfaced, never dropped), the product is past its
# security end of life.
TAG_EXPLOIT_FRAMEWORK = "exploit_framework"
TAG_SCANNER_RISK_ACCEPTED = "scanner_risk_accepted"
TAG_END_OF_LIFE = "end_of_life"


@dataclass
class Signals:
    """All exploitation/severity signals gathered for one dedup_key's CVE set."""

    is_kev: bool = False
    in_vulncheck_kev: bool = False
    exploit_available: bool = False
    exploit_sources: list[str] | None = None
    active_exploitation: bool = False
    # NVD links an "Exploit"-tagged reference (weak evidence: a PoC write-up exists, but it is
    # not confirmed like an ExploitDB/Metasploit/nuclei entry). Feeds the nvd_poc tier; it must
    # not floor the bucket, so it deliberately stays out of has_feed_exploitation.
    nvd_poc_available: bool = False
    # How many distinct CVEs behind this finding carry exploitation evidence at all (KEV,
    # exploit feeds, PoC references). 0 when none do, 1 in the common single-CVE case, >1 when
    # the finding spans several independently-evidenced CVEs. Feeds the
    # evidence_cluster_boost_max scoring option.
    evidence_cve_count: int = 0
    epss_score: float | None = None
    cvss_v3: float | None = None
    # CrowdStrike Falcon, from the local crowdstrike_cve table. cs_exploit_status is the
    # Spotlight 0/30/60/90 scale (None = CrowdStrike has no row for these CVEs);
    # cs_telecom_actors are the attributed adversaries that are on the telecom watchlist.
    cs_exploit_status: int | None = None
    cs_telecom_actors: list[str] | None = None
    # CrowdStrike ExPRT rating, used to judge whether a public exploit matters (see floor).
    exprt_rating: str | None = None
    # Telecom intel (app/prioritization/telecom_intel.py): the CVE is on the campaign
    # watchlist / the finding matches a weak-configuration pattern.
    telecom_campaign: bool = False
    telecom_weakness: bool = False

    @property
    def cs_actively_used(self) -> bool:
        return (self.cs_exploit_status or 0) >= EXPLOIT_ACTIVELY_USED

    @property
    def has_feed_exploitation(self) -> bool:
        """True if any external feed (not the LLM) evidences exploitation/PoC."""
        return (
            self.is_kev
            or self.in_vulncheck_kev
            or self.exploit_available
            or self.active_exploitation
            or (self.cs_exploit_status or 0) >= EXPLOIT_AVAILABLE
            or bool(self.cs_telecom_actors)
            or self.telecom_campaign
        )

    @property
    def is_severe(self) -> bool:
        """The CVE itself is high-severity: CVSS 7+ or an ExPRT rating of High/Critical."""
        return (self.cvss_v3 or 0) >= 7.0 or (self.exprt_rating or "") in ("HIGH", "CRITICAL")


def _bucket_floor(signals: Signals) -> str | None:
    """The lowest bucket the evidence allows, whatever the weighted score says.

      * Critical - live exploitation telemetry (GreyNoise).
      * High     - exploited in the wild (KEV, CrowdStrike "actively used", a telecom-targeting
                   adversary, the telecom campaign watchlist); or a weaponized public exploit
                   for a CVE that is itself severe.
      * Medium   - a weaponized public exploit for a low-severity CVE, or a telecom
                   weak-configuration pattern.

    A weaponized exploit alone used to force High regardless of the CVE. That put a username
    enumeration flaw (CVSS 5.3, Metasploit module available) beside remote code execution;
    "an exploit exists" only makes a finding urgent when exploiting it achieves something.
    A proof of concept alone floors nothing.
    """
    if signals.active_exploitation:
        return "critical"
    if _exploited_in_the_wild(signals):
        return "high"
    if has_weaponized_exploit(signals.exploit_sources):
        return "high" if signals.is_severe else "medium"
    if signals.telecom_weakness:
        return "medium"
    return None


def _exploited_in_the_wild(signals: Signals) -> bool:
    """Real-world exploitation, as opposed to "an exploit exists": a KEV listing, CrowdStrike
    reporting active use or use by a telecom-targeting adversary, or GreyNoise telemetry."""
    return bool(
        signals.active_exploitation
        or signals.is_kev
        or signals.in_vulncheck_kev
        or signals.cs_actively_used
        or signals.cs_telecom_actors
        or signals.telecom_campaign
    )


def _floor_for_node(
    floor: str | None, signals: Signals, node_criticality: int, threshold: int
) -> str | None:
    """Raises a High floor to Critical when the vulnerability is exploited in the wild AND
    sits on a node at or above the critical-node threshold (options["critical_node_floor"]).
    A public exploit that nobody is known to be using does not qualify, and neither does a
    low-criticality node - the printer with Log4Shell stays High."""
    if floor is None or threshold <= 0:
        return floor
    if node_criticality >= threshold and _exploited_in_the_wild(signals):
        return "critical"
    return floor


def _raise_to_floor(bucket: str, floor: str | None) -> str:
    if floor is None or _BUCKET_RANK[floor] >= _BUCKET_RANK[bucket]:
        return bucket
    return floor


def _tags_for(signals: Signals) -> list[str]:
    tags = []
    if signals.is_kev:
        tags.append(TAG_EXPLOITED)
    if signals.in_vulncheck_kev:
        tags.append(TAG_VULNCHECK_KEV)
    if signals.exploit_available:
        tags.append(TAG_EXPLOIT_AVAILABLE)
    if signals.active_exploitation:
        tags.append(TAG_ACTIVE_EXPLOITATION)
    if signals.nvd_poc_available:
        tags.append(TAG_NVD_POC)
    if signals.cs_actively_used:
        tags.append(TAG_CS_ACTIVELY_USED)
    if signals.cs_telecom_actors:
        tags.append(TAG_TELECOM_ACTOR)
    if signals.telecom_campaign:
        tags.append(TAG_TELECOM_CAMPAIGN)
    if signals.telecom_weakness:
        tags.append(TAG_TELECOM_WEAKNESS)
    if signals.epss_score is not None and signals.epss_score >= settings.epss_threshold:
        tags.append(TAG_HIGH_EPSS)
    if signals.cvss_v3 is not None and signals.cvss_v3 >= settings.cvss_threshold:
        tags.append(TAG_HIGH_CVSS)
    return tags


def _joined_instances_query(db: Session, group_ids: list):
    return (
        db.query(RawFinding)
        .join(NormalizedFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .join(
            VulnerabilityGroupInstance,
            VulnerabilityGroupInstance.normalized_finding_id == NormalizedFinding.id,
        )
        .filter(VulnerabilityGroupInstance.vulnerability_group_id.in_(group_ids))
    )


def _collect_plugin_ids(db: Session, group_ids: list) -> set[str]:
    # The plugin ids only - loading whole raw findings (descriptions, plugin output, raw_row)
    # to read one column made a popular plugin on 20,000 hosts read 30 MB per score.
    return {
        row[0]
        for row in _joined_instances_query(db, group_ids).with_entities(RawFinding.plugin_id).distinct().all()
    }


# -- criticality rules: which host value a rule's field reads, matched case-insensitively ----
# OEM, support organization (MSP) and LOB are asset columns since the inventory template
# writes them there (app/ingestion/inventory_matcher.py); a rule on "oem" used to read only
# custom_fields and so never matched an asset whose OEM came from the template.
_RULE_COLUMN_FIELDS = {
    "node_type": "node_type", "lob": "lob",
    "oem": "oem", "hardware_make_oem": "oem",
    "msp": "support_org", "support_org": "support_org",
}


def rule_value_key(value) -> str:
    """How a rule value and a host value are compared: trimmed, case-insensitive ("MME",
    "mme " and "Mme" are one node type)."""
    return " ".join(str(value).split()).lower() if value is not None else ""


def normalized_rules(rules: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    """{field: {rule_value_key(value): weight}} - the highest weight where two spellings of
    one value were both given a rule."""
    out: dict[str, dict[str, int]] = {}
    for field_key, weights in (rules or {}).items():
        norm = out.setdefault(field_key, {})
        for value, weight in (weights or {}).items():
            key = rule_value_key(value)
            if key and weight is not None and (key not in norm or weight > norm[key]):
                norm[key] = weight
    return out


def host_rule_value(field_key: str, node_type=None, custom: dict | None = None, columns: dict | None = None):
    """The value a criticality rule on `field_key` reads for one host: its column (node type,
    OEM, support organization, LOB) or, failing that, its inventory field."""
    column = _RULE_COLUMN_FIELDS.get(field_key)
    if field_key == "node_type":
        return node_type
    value = (columns or {}).get(column) if column else None
    if value in (None, ""):
        value = (custom or {}).get(field_key)
    return value


def _host_columns(host) -> dict:
    return {k: getattr(host, k, None) for k in ("oem", "support_org", "lob")}


def best_rule_for_host(node_type, custom, columns, rules_norm) -> tuple[int, str, str] | None:
    best: tuple[int, str, str] | None = None
    for field_key, weights in rules_norm.items():
        value = host_rule_value(field_key, node_type, custom, columns)
        if value in (None, ""):
            continue
        weight = weights.get(rule_value_key(value))
        if weight is not None and (best is None or weight > best[0]):
            best = (weight, field_key, str(value))
    return best


@dataclass
class NodeCriticality:
    """The node_criticality signal plus where it came from, so the number is traceable."""

    value: int
    # asset_label | rule | telecom_catalog | default
    source: str
    reason: str
    # Telecom catalog entry behind the value, when source == "telecom_catalog".
    catalog_entry: dict | None = None


def _group_node_types(db: Session, group_ids: list) -> set[str]:
    """Every node type the catalog could match for these groups: the hosts' own node types
    and the groups' (the group value survives when a host was later re-typed or removed)."""
    node_types = {
        row[0]
        for row in db.query(HostAsset.node_type)
        .join(
            VulnerabilityGroupInstance,
            VulnerabilityGroupInstance.host_asset_id == HostAsset.id,
        )
        .filter(VulnerabilityGroupInstance.vulnerability_group_id.in_(group_ids))
        .distinct()
        .all()
        if row[0]
    }
    node_types.update(
        row[0]
        for row in db.query(VulnerabilityGroup.node_type)
        .filter(VulnerabilityGroup.id.in_(group_ids))
        .all()
        if row[0]
    )
    return node_types


_SOURCE_PRECEDENCE = {"asset_label": 3, "rule": 2, "telecom_catalog": 1}


def _catalog_entry_view(entry) -> dict:
    return {"id": entry.id, "name": entry.name, "domain": entry.domain, "factors": entry.factors,
            "rationale": entry.rationale}


def criticality_over_hosts(
    host_rows, node_types, rules: dict[str, dict[str, int]], catalog: TelecomCatalog
) -> NodeCriticality:
    """The node_criticality of a finding from the hosts it sits on.

    Each host is rated on its own, most specific fact first: its per-asset label, else its
    strongest matching Node criticality rule, else the telecom catalog's rating of its node
    type. The finding takes the highest host rating - it is as important as the most important
    node it sits on (a "low" label on one host no longer drags down the other hosts' rules).
    With no rated host, the catalog's rating of any node type involved (the groups' own
    included), else the 5/10 default.

    host_rows: (label, node_type, {rule field: value}) per distinct host.
    """
    rules_norm = normalized_rules(rules)
    best: tuple | None = None
    for label, node_type, values in host_rows:
        cand = _host_candidate(label, node_type, values, rules_norm, catalog)
        if cand is None:
            continue
        if best is None or (cand[0], _SOURCE_PRECEDENCE[cand[1]]) > (best[0], _SOURCE_PRECEDENCE[best[1]]):
            best = cand
    if best is not None:
        return NodeCriticality(*best)
    return _criticality_fallback(node_types, catalog)


def _host_candidate(label, node_type, values, rules_norm, catalog: TelecomCatalog) -> tuple | None:
    """One host's rating (value, source, reason, catalog view): its per-asset label, else its
    strongest matching rule, else the catalog's rating of its node type; None when unrated."""
    if label in CRITICALITY_RANK:
        return (CRITICALITY_RANK[label], "asset_label", "per-asset criticality label", None)
    hit = best_rule_for_host(node_type, dict(values) if values else {}, None, rules_norm)
    if hit is not None:
        return (hit[0], "rule", f"rule {hit[1]} = {hit[2]}", None)
    entry = catalog.match(node_type) if catalog.enabled and node_type else None
    if entry is not None:
        return (entry.criticality, "telecom_catalog", catalog.explain(entry), _catalog_entry_view(entry))
    return None


def _criticality_fallback(node_types, catalog: TelecomCatalog) -> NodeCriticality:
    if catalog.enabled:
        matches = [e for e in (catalog.match(nt) for nt in sorted(node_types)) if e is not None]
        if matches:
            entry = max(matches, key=lambda e: e.criticality)
            return NodeCriticality(entry.criticality, "telecom_catalog", catalog.explain(entry),
                                   _catalog_entry_view(entry))
    return NodeCriticality(DEFAULT_NODE_CRITICALITY, "default", "no label, rule or catalog match - default")


def _host_rule_values(rules: dict, node_type, custom: dict | None, columns: dict) -> dict:
    """{rule field: the value that rule reads on this host} - what a host row carries."""
    return {k: host_rule_value(k, node_type, custom, columns) for k in rules if k != "node_type"}


def resolve_node_criticality_detail(
    db: Session,
    group_ids: list,
    rules: dict[str, dict[str, int]],
    catalog: TelecomCatalog | None = None,
) -> NodeCriticality:
    """The node_criticality signal for the hosts carrying these groups, with its provenance -
    see criticality_over_hosts (the chunked scoring run reads the same host facts set-based)."""
    catalog = catalog if catalog is not None else TelecomCatalog(get_telecom_profile(db))
    hosts = (
        db.query(HostAsset)
        .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.host_asset_id == HostAsset.id)
        .filter(VulnerabilityGroupInstance.vulnerability_group_id.in_(group_ids))
        .distinct()
        .all()
    )
    rows = [(h.criticality, h.node_type, _host_rule_values(rules, h.node_type, h.custom_fields, _host_columns(h)))
            for h in hosts]
    return criticality_over_hosts(rows, _group_node_types(db, group_ids), rules, catalog)


def host_node_criticality(
    host: HostAsset, rules: dict[str, dict[str, int]], catalog: TelecomCatalog
) -> NodeCriticality:
    """The same precedence as resolve_node_criticality_detail, for one asset on its own:
    per-asset label, then the strongest field rule, then the telecom catalog, then 5."""
    if host.criticality in CRITICALITY_RANK:
        return NodeCriticality(CRITICALITY_RANK[host.criticality], "asset_label", "per-asset label")
    best = best_rule_for_host(host.node_type, host.custom_fields, _host_columns(host), normalized_rules(rules))
    if best is not None:
        return NodeCriticality(best[0], "rule", f"rule {best[1]} = {best[2]}")
    entry = catalog.match(host.node_type) if catalog.enabled and host.node_type else None
    if entry is not None:
        return NodeCriticality(entry.criticality, "telecom_catalog", entry.name)
    return NodeCriticality(DEFAULT_NODE_CRITICALITY, "default", "no node type match")


def resolve_node_criticality(
    db: Session,
    group_ids: list,
    rules: dict[str, dict[str, int]],
    catalog: TelecomCatalog | None = None,
) -> int:
    """Just the 1-10 value - see resolve_node_criticality_detail for how it is chosen."""
    return resolve_node_criticality_detail(db, group_ids, rules, catalog).value


# A finding with no CVSS is rated on its scanner severity, placed mid-band.
_SEVERITY_AS_CVSS = {"critical": 9.5, "high": 7.8, "medium": 5.5, "low": 2.5}


def _scanner_reports_exploit(db: Session, group_ids: list) -> bool:
    """True when the scanner itself says an exploit exists for any of these findings."""
    row = (
        db.query(RawFinding.id)
        .join(NormalizedFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.normalized_finding_id == NormalizedFinding.id)
        .filter(VulnerabilityGroupInstance.vulnerability_group_id.in_(group_ids))
        .filter(
            RawFinding.exploit_available.is_(True)
            | RawFinding.raw_row["exploit_ease"].astext.ilike("%exploits are available%")
            | RawFinding.raw_row["exploit_ease"].astext.ilike("%no exploit is required%")
        )
        .first()
    )
    return row is not None


def _scanner_columns():
    """Aggregates over raw_finding for the scanner-column facts (see scanner_facts)."""
    frameworks = func.nullif(func.trim(func.coalesce(RawFinding.raw_row["exploit_frameworks"].astext, "")), "")
    accepted = func.coalesce(RawFinding.raw_row["accept_risk_comment"].astext, "") != ""
    recast = func.coalesce(RawFinding.raw_row["recast_risk_comment"].astext, "") != ""
    return (
        func.max(RawFinding.vpr_score),
        func.array_agg(func.distinct(frameworks)),
        func.bool_or(accepted | recast),
        func.min(func.nullif(RawFinding.raw_row["security_eol_date"].astext, "")),
    )


@dataclass
class ScannerFacts:
    vpr: float | None = None
    frameworks: list[str] = field(default_factory=list)
    risk_accepted: bool = False
    eol_date: str | None = None

    def add(self, vpr, frameworks, accepted, eol) -> None:
        from app.prioritization.scanner_facts import exploit_frameworks

        if vpr is not None and (self.vpr is None or vpr > self.vpr):
            self.vpr = float(vpr)
        for cell in frameworks or []:
            for name in exploit_frameworks(cell):
                if name not in self.frameworks:
                    self.frameworks.append(name)
        self.risk_accepted = self.risk_accepted or bool(accepted)
        if eol and (self.eol_date is None or str(eol) < self.eol_date):
            self.eol_date = str(eol)

    @property
    def end_of_life(self) -> bool:
        from app.prioritization.scanner_facts import end_of_life

        return end_of_life(self.eol_date)


def _scanner_facts(db: Session, group_ids: list) -> ScannerFacts:
    out = ScannerFacts()
    row = (
        db.query(*_scanner_columns())
        .join(NormalizedFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.normalized_finding_id == NormalizedFinding.id)
        .filter(VulnerabilityGroupInstance.vulnerability_group_id.in_(group_ids))
        .one()
    )
    out.add(*row)
    return out


def keys_needing_rescore(db: Session, dedup_keys, scan_import_id) -> set[str]:
    """Of `dedup_keys` (a scan's vulnerabilities whose group content and open hosts did not
    change), the ones a full rescore would still score differently: a group not scored yet,
    or one to which this scan's findings add a scanner fact the score reads - a new plugin,
    the scanner's exploit flag, a network port, a higher VPR, another exploit framework, a
    risk acceptance or an earlier end-of-life date (the per-group facts ScoringContext reads
    over every instance). Everything else a score reads (CVEs, CVSS, severity, node type,
    owner, open hosts and their exposure / EDR, first-seen dates, cached intel) is covered by
    the content and lifecycle change sets the caller already rescored.

    One aggregate per 2,000 keys, split by "from this scan or not" - the same per-plugin
    aggregate scoring runs, without the intel lookups, scoring and writes."""
    from sqlalchemy import case

    keys = sorted(dedup_keys)
    out: set[str] = set()
    vgi = VulnerabilityGroupInstance
    port = RawFinding.raw_row["port"].astext
    ease = RawFinding.raw_row["exploit_ease"].astext
    exploit = func.bool_or(
        RawFinding.exploit_available.is_(True)
        | ease.ilike("%exploits are available%")
        | ease.ilike("%no exploit is required%")
    )
    net = func.bool_or(func.coalesce(port, "").notin_(("", "0")))
    mine = case((RawFinding.scan_import_id == scan_import_id, True), else_=False)

    def empty() -> dict:
        return {"plugins": set(), "exploit": False, "net": False, "scanner": ScannerFacts()}

    def signature(f: dict) -> tuple:
        sf = f["scanner"]
        return (frozenset(f["plugins"]), f["exploit"], f["net"], sf.vpr, frozenset(sf.frameworks),
                sf.risk_accepted, sf.eol_date)

    for start in range(0, len(keys), 2000):
        chunk = keys[start:start + 2000]
        key_of: dict = {}
        for gid, key, risk, bucket in db.query(
            VulnerabilityGroup.id, VulnerabilityGroup.dedup_key,
            VulnerabilityGroup.risk_score, VulnerabilityGroup.priority_bucket,
        ).filter(VulnerabilityGroup.dedup_key.in_(chunk)):
            key_of[gid] = key
            if risk is None or not bucket:
                out.add(key)
        if not key_of:
            continue
        old: dict[str, dict] = {}
        new: dict[str, dict] = {}
        for gid, plugin_id, is_mine, has_exploit, reachable, *scanner_cols in (
            db.query(vgi.vulnerability_group_id, RawFinding.plugin_id, mine, exploit, net, *_scanner_columns())
            .join(NormalizedFinding, NormalizedFinding.id == vgi.normalized_finding_id)
            .join(RawFinding, RawFinding.id == NormalizedFinding.raw_finding_id)
            .filter(vgi.vulnerability_group_id.in_(list(key_of)))
            .group_by(vgi.vulnerability_group_id, RawFinding.plugin_id, mine)
        ):
            key = key_of[gid]
            targets = (new.setdefault(key, empty()),) if is_mine else (
                old.setdefault(key, empty()), new.setdefault(key, empty()))
            for f in targets:
                f["plugins"].add(plugin_id)
                f["exploit"] = f["exploit"] or bool(has_exploit)
                f["net"] = f["net"] or bool(reachable)
                f["scanner"].add(*scanner_cols)
        for key, f in new.items():
            if key not in out and signature(f) != signature(old.get(key) or empty()):
                out.add(key)
    return out


def _representative_raw_finding(db: Session, group_ids: list) -> RawFinding | None:
    return (
        _joined_instances_query(db, group_ids)
        .order_by(RawFinding.cvss_v3_score.desc().nullslast())
        .first()
    )


@dataclass
class ScoreResult:
    """Everything prioritize_dedup_keys writes onto a dedup_key's groups. Returned, not
    persisted, by score_dedup_key - callers decide whether to apply it (a real reprioritize)
    or just show it (a preview)."""

    epss_score: float | None
    is_kev: bool
    tags: list[str]
    exploit_sources: list[str]
    exploit_links: dict[str, list[str]]
    priority_bucket: str
    priority_source: str
    priority_rationale: str
    sop_rule_id: object | None  # uuid.UUID | None
    ai_risk_score: int | None = None
    # Deterministic weighted score and the per-signal contributions behind it - see
    # app/prioritization/scoring.py. Always populated (no LLM required).
    risk_score: float | None = None
    score_breakdown: dict | None = None
    # CWE weakness classes for this group's CVEs, from NVD (cache-only in the hot path).
    cwe_ids: list[str] | None = None


_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _evidence_set(
    signals: Signals, _unused=None, public_exploit_enabled: bool = True
) -> set[str]:
    """Maps gathered signals onto the evidence tier keys the weighted scorer understands.

    Feed evidence is only admitted when the public_exploit tier is enabled; the model's own
    exploitation opinion is always admitted, since it belongs to the AI tier and is deliberately
    scored far below a confirmed feed (see scoring.DEFAULT_EVIDENCE_TIERS).
    """
    evidence: set[str] = set()
    if public_exploit_enabled:
        if signals.active_exploitation:
            evidence.add("active_exploitation")
        if signals.is_kev:
            evidence.add("cisa_kev")
        if signals.in_vulncheck_kev:
            evidence.add("vulncheck_kev")
        # A weaponized exploit (Metasploit/ExploitDB) and a proof-of-concept (Nuclei/GitHub/
        # trickest/Sploitus) are separate tiers - the former scores higher. classify_sources is
        # the single place that decides which named source is which.
        classified = classify_sources(signals.exploit_sources)
        if classified["weaponized"]:
            evidence.add("weaponized_exploit")
        if classified["poc"]:
            evidence.add("public_poc")
        # NVD's "Exploit" reference tag is weaker than a confirmed feed entry: it only links a
        # write-up. It feeds the nvd_poc tier (0.3), below the confirmed public_poc tier (0.6).
        if signals.nvd_poc_available:
            evidence.add("nvd_poc")
        # CrowdStrike's exploit status maps onto its own tiers, one per level.
        cs_status = signals.cs_exploit_status or 0
        if cs_status >= EXPLOIT_ACTIVELY_USED:
            evidence.add("cs_actively_used")
        elif cs_status >= EXPLOIT_EASILY_ACCESSIBLE:
            evidence.add("cs_easily_accessible")
        elif cs_status >= EXPLOIT_AVAILABLE:
            evidence.add("cs_exploit_available")
        if signals.cs_telecom_actors:
            evidence.add("telecom_threat_actor")
    # Telecom intel is the team's own list and the scanner's own finding, not a public
    # exploit feed, so it applies whether or not that tier is switched on.
    if signals.telecom_campaign:
        evidence.add("telecom_campaign")
    if signals.telecom_weakness:
        evidence.add("telecom_weakness")
    return evidence


def _breakdown_dict(
    scored: scoring.ScoreBreakdown, *, evidence_cve_count: int = 0
) -> dict:
    """JSONB-safe form of a ScoreBreakdown, as persisted on the group and shown in the UI."""
    return {
        "score": scored.score,
        "bucket": scored.bucket,
        "evidence_tier": scored.evidence_tier,
        "evidence_strength": round(scored.evidence_strength, 3),
        "evidence_cve_count": evidence_cve_count,
        "contributions": [
            {
                "key": c.key,
                "label": c.label,
                "weight": round(c.weight, 2),
                "normalized": round(c.normalized, 4),
                "points": round(c.points, 2),
                "detail": c.detail,
            }
            for c in scored.contributions
        ],
    }


def _build_rationale(
    *,
    scored: scoring.ScoreBreakdown,
    score_bucket: str,
    final_bucket: str,
    rule,
    sop_moved: bool,
    floor_moved: bool,
    confirmed_sources: list[str],
    exploit_links: dict[str, list[str]],
) -> str:
    """One line saying what decided the priority. The per-signal numbers are shown beside it
    in the UI, so they are not repeated here."""
    if floor_moved:
        return f"{final_bucket.capitalize()}: exploited / exploit available ({', '.join(confirmed_sources[:4])})."
    if sop_moved and rule is not None:
        return f"{final_bucket.capitalize()}: SOP rule '{rule.name}' moved it from {score_bucket}."
    return f"{final_bucket.capitalize()}: risk score {scored.score:.0f}/100."


@dataclass
class ContextFacts:
    """Exposure, EDR coverage and age of one dedup_key's affected (open) hosts."""

    affected_hosts: int = 0
    exposed_hosts: int = 0
    edr_hosts: int = 0
    age_days: int | None = None
    is_open: bool = True
    network_reachable: bool = True


def _context_facts(db: Session, groups: list[VulnerabilityGroup]) -> ContextFacts:
    """Hosts with it open now (per-host state), falling back to every host it was found on
    when the state is not built yet; their exposure / EDR flags; and how long it has been
    open (oldest first-seen of the groups still open)."""
    from app.models.host_scan import VulnHostState
    from app.models.solution_status import RESOLVED

    keys = [g.group_key for g in groups]
    host_ids = {
        r[0] for r in db.query(VulnHostState.host_asset_id)
        .filter(VulnHostState.group_key.in_(keys), VulnHostState.status == "open").all()
    }
    if not host_ids and not db.query(VulnHostState.id).filter(VulnHostState.group_key.in_(keys)).first():
        host_ids = {
            r[0] for r in db.query(VulnerabilityGroupInstance.host_asset_id)
            .filter(VulnerabilityGroupInstance.vulnerability_group_id.in_([g.id for g in groups])).all()
        }
    facts = ContextFacts(affected_hosts=len(host_ids), network_reachable=_network_reachable(db, groups))
    if host_ids and facts.network_reachable:
        row = (
            db.query(
                func.count(HostAsset.id).filter(HostAsset.internet_exposed.is_(True)),
                func.count(HostAsset.id).filter(HostAsset.edr_installed.is_(True)),
            )
            .filter(HostAsset.id.in_(host_ids))
            .one()
        )
        facts.exposed_hosts = int(row[0] or 0)
    if host_ids:
        facts.edr_hosts = int(
            db.query(func.count(HostAsset.id))
            .filter(HostAsset.id.in_(host_ids), HostAsset.edr_installed.is_(True)).scalar() or 0
        )
    open_groups = [g for g in groups if g.solution_status != RESOLVED]
    facts.is_open = bool(open_groups)
    seen = [g.first_seen_at for g in (open_groups or groups) if g.first_seen_at is not None]
    if seen:
        first = min(seen)
        if first.tzinfo is None:
            first = first.replace(tzinfo=timezone.utc)
        facts.age_days = max(0, (datetime.now(timezone.utc) - first).days)
    return facts


def _network_reachable(db: Session, groups: list[VulnerabilityGroup]) -> bool:
    """Found on a network service (a port other than 0). Port 0 is a host-local check - a
    kernel or sudo flaw needs a foothold first, so the host facing the internet does not make
    it reachable from there (app/api/routes/attack_surface.py draws the same line)."""
    port = RawFinding.raw_row["port"].astext
    return db.query(RawFinding.id).join(
        NormalizedFinding, NormalizedFinding.raw_finding_id == RawFinding.id
    ).join(
        VulnerabilityGroupInstance, VulnerabilityGroupInstance.normalized_finding_id == NormalizedFinding.id
    ).filter(
        VulnerabilityGroupInstance.vulnerability_group_id.in_([g.id for g in groups]),
        port.isnot(None), port.notin_(("", "0")),
    ).first() is not None


def _sla_days_for_node(db: Session, node_criticality: int | None) -> dict[str, int]:
    """The remediation allowance per bucket (app/remediation/deadlines.py), shortened on a
    critical node exactly as the deadline is."""
    from app.remediation.deadlines import get_policy

    policy = get_policy(db)
    days = dict(policy["sla_days"])
    threshold = policy["critical_node_threshold"]
    if threshold > 0 and node_criticality is not None and node_criticality >= threshold:
        days = {b: max(1, round(d * policy["critical_node_factor"])) for b, d in days.items()}
    return days


# --------------------------------------------------------------------------------------------
# Set-based facts for a run of many keys
# --------------------------------------------------------------------------------------------
@dataclass
class KeyFacts:
    """What score_dedup_key reads from findings, hosts and host state for one dedup_key's
    groups - the same values the per-key helpers above compute, gathered for a whole chunk of
    keys at once by ScoringContext.load_chunk."""

    plugin_ids: set[str]
    scanner_exploit: bool
    network_reachable: bool
    criticality_labels: set[str]
    # Distinct (criticality label, node_type, {rule field: value}) of the hosts carrying the
    # groups - see criticality_over_hosts.
    host_rows: list[tuple]
    # Hosts' and groups' node types (what _group_node_types returns).
    node_types: set[str]
    open_rows: int = 0
    state_rows: int = 0
    open_hosts: int = 0
    exposed_hosts: int = 0
    edr_hosts: int = 0
    scanner: "ScannerFacts" = field(default_factory=lambda: ScannerFacts())


def _node_criticality_from_facts(
    facts: KeyFacts, rules: dict[str, dict[str, int]], catalog: TelecomCatalog
) -> NodeCriticality:
    """resolve_node_criticality_detail over pre-fetched host facts (same rules, same values)."""
    return criticality_over_hosts(facts.host_rows, facts.node_types, rules, catalog)


@dataclass(frozen=True)
class _EnrichmentSnapshot:
    """The cve_enrichment columns scoring reads, detached from any session."""

    cve_id: str
    cvss_v3_score: float | None
    cvss_v3_vector: str | None
    cwe_ids: tuple

    @classmethod
    def of(cls, row) -> "_EnrichmentSnapshot":
        return cls(row.cve_id, row.cvss_v3_score, row.cvss_v3_vector, tuple(row.cwe_ids or ()))


def _cs_row_columns():
    from app.models.threat_intel import CrowdStrikeCve as C

    return (C.cve_id, C.exprt_rating, C.exploit_status, C.base_score, C.vector, C.is_cisa_kev, C.actors,
            C.remediation, C.vendor_advisory, C.references, C.description)


@dataclass(frozen=True)
class _CsRow:
    """A crowdstrike_cve row as aggregate_cs_rows reads it, detached from any session."""

    cve_id: str
    exprt_rating: str | None
    exploit_status: int | None
    base_score: float | None
    vector: str | None
    is_cisa_kev: bool
    actors: list
    remediation: list
    vendor_advisory: list
    references: list
    description: str | None


def _upper_unique(cves) -> list[str]:
    return sorted({c.strip().upper() for c in cves if c and c.strip()})


class ScoringContext:
    """Everything score_dedup_key reads, fetched once per run (KEV set, SOP rules, catalog,
    controls, remediation policy) and once per chunk of keys (EPSS / exploit intel / NVD /
    CrowdStrike coverage / telecom campaigns for the chunk's CVEs, and per-group facts from
    findings, hosts and per-host state) - a few set-based queries per chunk in place of
    ~100 queries per key. Read-only apart from the intel lookup telemetry it records."""

    def __init__(self, db: Session, criticality_rules: dict[str, dict[str, int]]):
        from app.prioritization.sop_matcher import load_active_rules
        from app.remediation.deadlines import get_policy

        self.rules = criticality_rules
        self.kev_set = get_kev_cve_set(db)
        self.sop_rules = load_active_rules(db)
        self.catalog = TelecomCatalog(get_telecom_profile(db))
        self.controls = controls_mod.active_controls(db)
        self.policy = get_policy(db)
        self._watchlist: list[str] | None = None
        self._chunk_cves: list[str] = []
        self._key_facts: dict[str, KeyFacts] = {}
        self.open_by_group_key: dict[str, tuple[int, int]] = {}

    # -- per run ------------------------------------------------------------------------
    def telecom_watchlist(self, db: Session) -> list[str]:
        if self._watchlist is None:
            self._watchlist = get_crowdstrike_settings(db)["telecom_actors"]
        return self._watchlist

    def sla_days(self, node_criticality: int | None) -> dict[str, int]:
        days = dict(self.policy["sla_days"])
        threshold = self.policy["critical_node_threshold"]
        if threshold > 0 and node_criticality is not None and node_criticality >= threshold:
            days = {b: max(1, round(d * self.policy["critical_node_factor"])) for b, d in days.items()}
        return days

    # -- per chunk ----------------------------------------------------------------------
    def load_chunk(self, db: Session, groups_by_key: dict[str, list[VulnerabilityGroup]]) -> None:
        from sqlalchemy import cast, literal
        from sqlalchemy.dialects.postgresql import JSONB

        from app.models.threat_intel import CrowdStrikeCve
        from app.models.host_scan import VulnHostState

        groups = [g for gs in groups_by_key.values() for g in gs]
        ids = [g.id for g in groups]
        cves = _upper_unique(c for g in groups for c in (g.cve_list or []))
        # Intel for every CVE in the chunk, one call per feed. Results are per CVE, so a key
        # reads its own slice of them (see epss_for / intel_for / enrichment_for).
        # Per-CVE cache (app/cache.py, "intel" version): a CVE already read by an earlier
        # chunk or run is not read again until an intel table changes; the rest are loaded in
        # one bulk call per feed. Values are shared, read-only.
        from app import cache

        self.epss = cache.per_item(db, "epss", cves, lambda m: get_epss_scores(db, m)) if cves else {}
        self.intel = cache.per_item(
            db, "exploit_intel", cves, lambda m: get_exploit_intel(db, m, fetch_missing=False)) if cves else {}
        # NVD rows as plain snapshots: a cached ORM row expires at the chunk's commit and is
        # detached once its session closes, so a later run reading it from the shared cache
        # failed ("DetachedInstanceError" - the key kept its old score) or reloaded it row by row.
        self.enrichment = cache.per_item(
            db, "cve_enrichment_v2", cves,
            lambda m: {c: _EnrichmentSnapshot.of(r) for c, r in get_cve_enrichment(db, m, fetch_missing=False).items()},
        ) if cves else {}
        # CrowdStrike rows for every CVE of the chunk in one query; each key aggregates its own
        # share (cs_for) instead of one query per key.
        self.cs_rows = cache.per_item(
            db, "cs_rows", cves,
            lambda m: {r.cve_id: _CsRow(*r) for r in db.query(*_cs_row_columns()).filter(CrowdStrikeCve.cve_id.in_(m))},
        ) if cves else {}
        self.cs_covered = set(self.cs_rows)
        self.campaigns = telecom_intel.campaign_hits(db, cves) if cves else []
        self._chunk_cves = cves
        if ids:
            # A feed lookup may commit (a cache write), which expires the chunk's groups; one
            # query reloads them all instead of one lazy load per group later. Only then: with
            # warm caches nothing committed and the groups are as loaded.
            from sqlalchemy import inspect as sa_inspect

            if any(sa_inspect(g).expired for g in groups):
                db.query(VulnerabilityGroup).options(*_scoring_load_options()).filter(
                    VulnerabilityGroup.id.in_(ids)).all()

        facts: dict = {
            g.id: {"plugins": set(), "exploit": False, "net": False, "labels": set(), "hosts": set(),
                   "node_types": {g.node_type} if g.node_type else set(), "scanner": ScannerFacts()}
            for g in groups
        }
        if ids:
            vgi = VulnerabilityGroupInstance
            port = RawFinding.raw_row["port"].astext
            ease = RawFinding.raw_row["exploit_ease"].astext
            exploit = func.bool_or(
                RawFinding.exploit_available.is_(True)
                | ease.ilike("%exploits are available%")
                | ease.ilike("%no exploit is required%")
            )
            net = func.bool_or(func.coalesce(port, "").notin_(("", "0")))
            for gid, plugin_id, has_exploit, reachable, *scanner_cols in (
                db.query(vgi.vulnerability_group_id, RawFinding.plugin_id, exploit, net, *_scanner_columns())
                .join(NormalizedFinding, NormalizedFinding.id == vgi.normalized_finding_id)
                .join(RawFinding, RawFinding.id == NormalizedFinding.raw_finding_id)
                .filter(vgi.vulnerability_group_id.in_(ids))
                .group_by(vgi.vulnerability_group_id, RawFinding.plugin_id)
            ):
                f = facts[gid]
                f["plugins"].add(plugin_id)
                f["exploit"] = f["exploit"] or bool(has_exploit)
                f["net"] = f["net"] or bool(reachable)
                f["scanner"].add(*scanner_cols)

            rule_fields = sorted(k for k in self.rules if k != "node_type")

            def rule_expr(k: str):
                # The column a rule field reads (OEM, support organization, LOB), else the
                # inventory field - see host_rule_value.
                column = _RULE_COLUMN_FIELDS.get(k)
                text_value = HostAsset.custom_fields[k].astext
                if column:
                    return func.coalesce(func.nullif(getattr(HostAsset, column), ""), text_value)
                return text_value

            custom = (
                func.jsonb_build_object(*[x for k in rule_fields for x in (literal(k), rule_expr(k))])
                if rule_fields else cast(literal(None), JSONB)
            )
            for gid, label, node_type, values in (
                db.query(vgi.vulnerability_group_id, HostAsset.criticality, HostAsset.node_type, custom)
                .join(HostAsset, HostAsset.id == vgi.host_asset_id)
                .filter(vgi.vulnerability_group_id.in_(ids))
                .distinct()
            ):
                f = facts[gid]
                if label is not None:
                    f["labels"].add(label)
                if node_type:
                    f["node_types"].add(node_type)
                f["hosts"].add((label, node_type, _freeze(values)))

            # Host state: per group (open hosts on THIS group) and per dedup_key (distinct
            # open hosts across its groups, with their exposure / EDR flags).
            self.open_by_group_key = {
                key: (int(n_open or 0), int(n_all or 0))
                for key, n_open, n_all in db.query(
                    VulnHostState.group_key,
                    func.count(VulnHostState.id).filter(VulnHostState.status == "open"),
                    func.count(VulnHostState.id),
                ).filter(VulnHostState.group_key.in_([g.group_key for g in groups])).group_by(VulnHostState.group_key)
            }
            is_open = VulnHostState.status == "open"
            host_stats = {
                row[0]: row[1:]
                for row in db.query(
                    VulnerabilityGroup.dedup_key,
                    func.count(func.distinct(VulnHostState.host_asset_id)).filter(is_open),
                    func.count(func.distinct(VulnHostState.host_asset_id)).filter(
                        is_open & HostAsset.internet_exposed.is_(True)),
                    func.count(func.distinct(VulnHostState.host_asset_id)).filter(
                        is_open & HostAsset.edr_installed.is_(True)),
                )
                .join(VulnHostState, VulnHostState.group_key == VulnerabilityGroup.group_key)
                .join(HostAsset, HostAsset.id == VulnHostState.host_asset_id)
                .filter(VulnerabilityGroup.id.in_(ids))
                .group_by(VulnerabilityGroup.dedup_key)
            }
        else:
            host_stats = {}

        self._key_facts = {}
        for key, gs in groups_by_key.items():
            parts = [facts[g.id] for g in gs]
            kf = KeyFacts(
                plugin_ids=set().union(*(p["plugins"] for p in parts)),
                scanner_exploit=any(p["exploit"] for p in parts),
                network_reachable=any(p["net"] for p in parts),
                criticality_labels=set().union(*(p["labels"] for p in parts)),
                host_rows=sorted({h for p in parts for h in p["hosts"]}, key=repr),
                node_types=set().union(*(p["node_types"] for p in parts)),
            )
            for p in parts:
                sf = p["scanner"]
                kf.scanner.add(sf.vpr, sf.frameworks, sf.risk_accepted, sf.eol_date)
            for g in gs:
                n_open, n_all = self.open_by_group_key.get(g.group_key, (0, 0))
                kf.open_rows += n_open
                kf.state_rows += n_all
            stats = host_stats.get(key)
            if stats:
                kf.open_hosts, kf.exposed_hosts, kf.edr_hosts = (int(x or 0) for x in stats)
            self._key_facts[key] = kf

    def record_lookups(self, db: Session) -> None:
        """The intel-feed hit/miss telemetry for the chunk's CVEs (what each key records on
        its own when scored alone). Commits, so it runs after the chunk's scores are saved."""
        if self._chunk_cves:
            record_intel_lookups(db, self._chunk_cves, kev_set=self.kev_set, epss_scores=self.epss, intel=self.intel)
            record_crowdstrike_lookups(db, self._chunk_cves, sorted(self.cs_covered))

    def facts_for(self, groups: list[VulnerabilityGroup]) -> KeyFacts:
        return self._key_facts[groups[0].dedup_key]

    def epss_for(self, cve_list) -> dict:
        return {c: self.epss[c] for c in _upper_unique(cve_list) if c in self.epss}

    def intel_for(self, cve_list) -> dict:
        from app.prioritization.exploit_intel import CveIntel

        return {c: self.intel.get(c) or CveIntel() for c in _upper_unique(cve_list)}

    def enrichment_for(self, cve_list) -> dict:
        return {c: self.enrichment[c] for c in _upper_unique(cve_list) if c in self.enrichment}

    def cs_for(self, db: Session, cve_list):
        from app.prioritization.crowdstrike_client import aggregate_cs_rows

        return aggregate_cs_rows([self.cs_rows[c] for c in _upper_unique(cve_list) if c in self.cs_rows])

    def campaign_for(self, cve_list) -> list:
        wanted = set(_upper_unique(cve_list))
        return [e for e in self.campaigns if e.cve_id in wanted]

    def context_for(self, db: Session, groups: list[VulnerabilityGroup], facts: KeyFacts) -> ContextFacts:
        """_context_facts from the chunk's host-state aggregates. A key with no per-host
        state at all (state not built yet) takes the per-key path, which falls back to every
        host it was found on."""
        if facts.state_rows == 0:
            return _context_facts(db, groups)
        from app.models.solution_status import RESOLVED

        out = ContextFacts(affected_hosts=facts.open_hosts, network_reachable=facts.network_reachable)
        if facts.open_hosts and out.network_reachable:
            out.exposed_hosts = facts.exposed_hosts
        if facts.open_hosts:
            out.edr_hosts = facts.edr_hosts
        open_groups = [g for g in groups if g.solution_status != RESOLVED]
        out.is_open = bool(open_groups)
        seen = [g.first_seen_at for g in (open_groups or groups) if g.first_seen_at is not None]
        if seen:
            first = min(seen)
            if first.tzinfo is None:
                first = first.replace(tzinfo=timezone.utc)
            out.age_days = max(0, (datetime.now(timezone.utc) - first).days)
        return out


def _freeze(value):
    """Hashable form of a small JSON value (the rule fields of a host)."""
    if isinstance(value, dict):
        return tuple(sorted((k, _freeze(v)) for k, v in value.items()))
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    return value


def score_dedup_key(
    db: Session,
    groups: list[VulnerabilityGroup],
    ai_config: dict[str, str] | None = None,
    tiers: dict[str, bool] | None = None,
    scoring_config: dict | None = None,
    criticality_rules: dict[str, dict[str, int]] | None = None,
    trace: ScoreTrace | None = None,
    ctx: "ScoringContext | None" = None,
) -> ScoreResult:
    """Computes (but does not persist) the weighted prioritization for one dedup_key, given the
    VulnerabilityGroup rows that share it. `groups` must be non-empty. See the module docstring
    for how priority_source is decided.

    trace, when given, records each external call (intel feeds, then the model) with its
    parameters, a result summary and its elapsed time - the Prioritization Scoring Trace tool
    passes one; every production caller leaves it None. It never changes the computed result.

    tiers (see app/settings_store.py::get_prioritization_tiers) lets an admin turn a tier off
    entirely: a disabled tier is never checked/never wins. Exploit-feed signals (KEV/EPSS/
    exploit_sources) are still computed and shown as tags even when the "public_exploit" tier is
    disabled - disabling it only stops them from flooring the bucket.

    scoring_config and criticality_rules are read once per run by prioritize_dedup_keys and
    passed down; they are fetched here only when a caller (a preview, a test run) scores a
    single dedup_key on its own.

    ctx (a ScoringContext, built by prioritize_dedup_keys for a chunk of keys) supplies every
    fact this function would otherwise query per key - intel for the chunk's CVEs, the rule
    book, catalog and controls, and the per-group facts from findings, hosts and host state -
    so scoring a run of thousands of keys is a few set-based queries per chunk rather than a
    hundred queries per key. Without it (previews, the trace tool) the facts are read here,
    and the result is the same.
    """
    tiers = tiers or {"sop": True, "public_exploit": True, "ai_reasoning": True}
    trace = trace or NULL_TRACE
    config = scoring_config if scoring_config is not None else get_scoring_config(db)
    criticality_rules = (
        criticality_rules if criticality_rules is not None else get_criticality_rules(db)
    )
    options = config["options"]
    group_ids = [g.id for g in groups]
    cve_list = sorted({cve for g in groups for cve in g.cve_list})
    facts = ctx.facts_for(groups) if ctx is not None else None
    plugin_ids = facts.plugin_ids if facts is not None else _collect_plugin_ids(db, group_ids)

    vulnerability_name = groups[0].vulnerability_name
    software_product = groups[0].software_product
    node_type = groups[0].node_type
    max_cvss_v3 = max(
        (g.max_cvss_v3 for g in groups if g.max_cvss_v3 is not None), default=None
    )
    # The scanner's own worst-case severity across every group sharing this dedup_key - given
    # to the LLM as its anchor point (see app/prioritization/ollama_scorer.py).
    normalized_severity = max(
        (g.max_severity for g in groups), key=lambda s: _SEVERITY_ORDER.index(s) if s in _SEVERITY_ORDER else 0
    )

    with trace.step(
        "SOP rule match",
        COMPUTE,
        {"vulnerability_name": vulnerability_name, "software_product": software_product,
         "cve_list": cve_list, "plugin_ids": sorted(plugin_ids), "enabled": tiers.get("sop", True)},
    ) as _s:
        rule = (
            find_matching_sop_rule(
                db,
                vulnerability_name=vulnerability_name,
                software_product=software_product,
                cve_list=cve_list,
                plugin_ids=plugin_ids,
                rules=ctx.sop_rules if ctx is not None else None,
            )
            if tiers.get("sop", True)
            else None
        )
        _s.update(matched=rule is not None, rule_id=str(rule.id) if rule else None,
                  rule_bucket=rule.priority_bucket if rule else None)

    with trace.step("EPSS feed", FEED, {"cves": cve_list}) as _s:
        epss_scores = (
            (ctx.epss_for(cve_list) if ctx is not None else get_epss_scores(db, cve_list)) if cve_list else {}
        )
        epss_score = max((score for score, _ in epss_scores.values()), default=None)
        # Percentile is what the weighted score ranks on - raw EPSS is too skewed to separate
        # findings (see app/prioritization/scoring.py). Kept alongside the raw score, which is
        # what the group row and the high_epss tag still display.
        epss_percentile = max(
            (pct for _, pct in epss_scores.values() if pct is not None), default=None
        )
        _s.update(scores_found=len(epss_scores), max_epss=epss_score, max_percentile=epss_percentile)

    with trace.step("CISA KEV catalog", FEED, {"cves": cve_list}) as _s:
        kev_set = ctx.kev_set if ctx is not None else get_kev_cve_set(db)
        is_kev = any(cve.upper() in kev_set for cve in cve_list)
        _s.update(kev_catalog_size=len(kev_set), is_kev=is_kev,
                  matched_cves=sorted(c for c in cve_list if c.upper() in kev_set))

    with trace.step("Exploit intel", FEED, {"cves": cve_list}) as _s:
        if ctx is not None:
            intel = ctx.intel_for(cve_list) if cve_list else {}  # lookups recorded per chunk
        else:
            intel = get_exploit_intel(db, cve_list, fetch_missing=False) if cve_list else {}
            record_intel_lookups(db, cve_list, kev_set=kev_set, epss_scores=epss_scores, intel=intel)
        exploit_sources = sorted({s for i in intel.values() for s in i.exploit_sources})
        _s.update(
            exploit_sources=exploit_sources,
            vulncheck_kev=any(i.in_vulncheck_kev for i in intel.values()),
            exploit_available=any(i.exploit_available for i in intel.values()),
            active_exploitation=any(i.active_exploitation for i in intel.values()),
            nvd_poc=any(i.nvd_poc for i in intel.values()),
        )

    # CVEs in the KEV set come from the catalog, not the per-CVE intel rows, so the two are
    # unioned to count how many distinct CVEs behind this finding carry any evidence. 0 means
    # "nothing is evidenced"; 1 is the common single-CVE case; >1 (a cluster of independently
    # evidenced CVEs) earns the evidence_cluster_boost bump on top of the strongest tier.
    evidence_cve_count = len(
        {cve for cve, i in intel.items() if i.has_evidence}
        | {cve.upper() for cve in cve_list if cve.upper() in kev_set}
    )

    # CWE from NVD, cache-only: never fetch in the scoring path (rate-limited, would stall the
    # worker pool). The pre-warm phase populates the cache. Union across the group's CVEs.
    with trace.step("NVD / CWE enrichment (cache-only)", FEED, {"cves": cve_list}) as _s:
        enrichment = (
            (ctx.enrichment_for(cve_list) if ctx is not None
             else get_cve_enrichment(db, cve_list, fetch_missing=False))
            if cve_list else {}
        )
        cwe_ids = sorted({cwe for e in enrichment.values() for cwe in (e.cwe_ids or [])})
        _s.update(cwe_ids=cwe_ids)
    # CrowdStrike Falcon, from the local table only - synced separately, never fetched here.
    with trace.step("CrowdStrike intelligence (local)", FEED, {"cves": cve_list}) as _s:
        cs = ctx.cs_for(db, cve_list) if ctx is not None else get_cs_intel(db, cve_list)
        cs_telecom_actors = (
            telecom_actors_in(
                cs.actors,
                ctx.telecom_watchlist(db) if ctx is not None else get_crowdstrike_settings(db)["telecom_actors"],
            )
            if cs.actors
            else []
        )
        if ctx is None:  # a chunk records its lookups once
            record_crowdstrike_lookups(db, cve_list, cs.covered)
        _s.update(
            covered_cves=cs.covered,
            exprt_rating=cs.exprt_rating,
            exploit_status=cs.exploit_status_label,
            cisa_kev=cs.is_cisa_kev,
            actors=cs.actors,
            telecom_actors=cs_telecom_actors,
        )
    # CrowdStrike can know a KEV listing or a base score the scanner and the public feeds did
    # not supply; it never lowers either.
    is_kev = is_kev or cs.is_cisa_kev
    if max_cvss_v3 is None and cs.base_score is not None:
        max_cvss_v3 = cs.base_score
    # Neither the scanner nor CrowdStrike gave a CVSS: NVD's base score (cached; the scheduled
    # intel refresh fetches it for CVEs still missing one) is the next best thing - better
    # than falling back to the scanner's severity word.
    if max_cvss_v3 is None:
        max_cvss_v3 = max(
            (e.cvss_v3_score for e in enrichment.values() if e.cvss_v3_score is not None),
            default=None,
        )
    if cs.has_data and (cs.exploit_status or 0) >= EXPLOIT_AVAILABLE or cs_telecom_actors:
        evidence_cve_count = max(evidence_cve_count, 1)

    # Telecom intel: campaign watchlist (by CVE) and weak-configuration patterns (by name).
    with trace.step("Telecom intel", COMPUTE, {"cves": cve_list, "name": vulnerability_name}) as _s:
        campaign = ctx.campaign_for(cve_list) if ctx is not None else telecom_intel.campaign_hits(db, cve_list)
        weaknesses = telecom_intel.weakness_hits(vulnerability_name)
        _s.update(campaign_cves=[c.cve_id for c in campaign],
                  weakness_patterns=[w.id for w in weaknesses])
    if campaign:
        evidence_cve_count = max(evidence_cve_count, len(campaign))

    signals = Signals(
        exprt_rating=cs.exprt_rating,
        telecom_campaign=bool(campaign),
        telecom_weakness=bool(weaknesses),
        cs_exploit_status=cs.exploit_status,
        cs_telecom_actors=cs_telecom_actors,
        is_kev=is_kev,
        in_vulncheck_kev=any(i.in_vulncheck_kev for i in intel.values()),
        exploit_available=any(i.exploit_available for i in intel.values()),
        exploit_sources=exploit_sources,
        active_exploitation=any(i.active_exploitation for i in intel.values()),
        nvd_poc_available=any(i.nvd_poc for i in intel.values()),
        evidence_cve_count=evidence_cve_count,
        epss_score=epss_score,
        cvss_v3=max_cvss_v3,
    )

    tags = _tags_for(signals)
    public_exploit_enabled = tiers.get("public_exploit", True)
    floor = _bucket_floor(signals) if public_exploit_enabled else None
    has_feed_exploitation = signals.has_feed_exploitation and public_exploit_enabled

    # Every named source of confirmed exploit evidence, not just the bulk PoC feeds -
    # persisted on the group so the UI can say exactly which source(s) justify escalation.
    confirmed_sources = sorted(
        set(exploit_sources)
        | ({"cisa_kev"} if is_kev else set())
        | ({"vulncheck_kev"} if signals.in_vulncheck_kev else set())
        | ({"greynoise_active_exploitation"}
           if any(getattr(i, "greynoise_active", False) or (i.active_exploitation and not getattr(i, "vendor_exploited", False))
                  for i in intel.values())
           else set())
        | ({"vendor_advisory_exploited"} if any(getattr(i, "vendor_exploited", False) for i in intel.values()) else set())
        | ({"crowdstrike_actively_used"} if signals.cs_actively_used else set())
        | (
            {"crowdstrike_exploit_available"}
            if EXPLOIT_AVAILABLE <= (cs.exploit_status or 0) < EXPLOIT_ACTIVELY_USED
            else set()
        )
        | ({"crowdstrike_telecom_actor"} if cs_telecom_actors else set())
        | ({"telecom_campaign"} if campaign else set())
    )

    # Merge per-source exploit URLs across every CVE in this dedup_key, plus a universal
    # NVD reference link per CVE - available even when no scanner-specific link exists,
    # and needs no extra network call since it's just a well-known URL pattern. When NVD
    # actually links an "Exploit"-tagged reference, _layer_nvd_pocs already put those URLs
    # under "nvd" and they win over the synthetic detail-page link.
    exploit_links: dict[str, list[str]] = {}
    for i in intel.values():
        for src, urls in i.exploit_links.items():
            bucket_urls = exploit_links.setdefault(src, [])
            for url in urls:
                if url not in bucket_urls:
                    bucket_urls.append(url)
    if cve_list and "nvd" not in exploit_links:
        exploit_links["nvd"] = [f"https://nvd.nist.gov/vuln/detail/{cve}" for cve in cve_list]

    # Blast radius across every group sharing this dedup_key: the same vulnerability on the same
    # node type in two LOBs is two rows but one remediation job, so the host counts add.
    host_count = sum(g.host_count or 0 for g in groups)
    # Blast radius: hosts with it open now, across every LOB sharing this vulnerability.
    from app.models.host_scan import VulnHostState

    _keys = [g.group_key for g in groups]
    if facts is not None:
        open_host_count = facts.open_rows
        has_state = facts.state_rows > 0
    else:
        open_host_count = (
            db.query(func.count(VulnHostState.id))
            .filter(VulnHostState.group_key.in_(_keys), VulnHostState.status == "open").scalar()
        )
        has_state = bool(open_host_count) or (
            db.query(VulnHostState.id).filter(VulnHostState.group_key.in_(_keys)).first() is not None
        )
    if not open_host_count and not has_state:
        open_host_count = host_count  # per-host state not built yet: every host counts as open
    catalog = ctx.catalog if ctx is not None else TelecomCatalog(get_telecom_profile(db))
    if facts is not None:
        criticality = _node_criticality_from_facts(facts, criticality_rules, catalog)
        node_types = facts.node_types
    else:
        criticality = resolve_node_criticality_detail(db, group_ids, criticality_rules, catalog)
        node_types = _group_node_types(db, group_ids)
    node_criticality = criticality.value

    # Compensating controls that cover this finding. The largest reduction applies.
    applied_controls = controls_mod.applicable_controls(
        ctx.controls if ctx is not None else controls_mod.active_controls(db),
        controls_mod.FindingFacts(
            node_types=node_types,
            lobs={g.lob for g in groups if g.lob},
            cves=set(cve_list),
            plugin_ids=set(plugin_ids),
            vulnerability_name=vulnerability_name,
        ),
        catalog,
    )
    control_reduction = controls_mod.reduction_for(applied_controls)
    if applied_controls:
        tags.append(TAG_COMPENSATED)
    scanner_facts = facts.scanner if facts is not None else _scanner_facts(db, group_ids)
    if scanner_facts.frameworks:
        tags.append(TAG_EXPLOIT_FRAMEWORK)
    if scanner_facts.risk_accepted:
        tags.append(TAG_SCANNER_RISK_ACCEPTED)
    if scanner_facts.end_of_life:
        tags.append(TAG_END_OF_LIFE)
    node_floor = _floor_for_node(
        floor, signals, node_criticality, int(options["critical_node_floor"])
    )
    critical_node_escalated = node_floor != floor
    floor = node_floor

    sop_rule_id = rule.id if rule is not None else None
    ai_risk_score: int | None = None
    risk_score: float | None = None
    breakdown: dict | None = None

    if rule is not None and options["sop_mode"] == "override":
        # Legacy terminal behaviour, retained behind the "override" option: the rule decides the
        # bucket and no signal is consulted. Nothing is scored, so risk_score stays null.
        bucket = rule.priority_bucket
        rationale = rule.rationale
        source = "sop"
        tags.append(TAG_SOP)
    else:
        # The AI risk score was removed from prioritization: the score is the four signals
        # and nothing else, so it is the same every run and needs no model to be reachable.
        evidence = _evidence_set(signals, None, public_exploit_enabled)
        # The scanner's own exploit flag ("Exploit?" / "Exploit Ease: Exploits are available")
        # - the only exploit signal a finding without a CVE has.
        if facts.scanner_exploit if facts is not None else _scanner_reports_exploit(db, group_ids):
            evidence.add("scanner_exploit")
        # "Exploit Frameworks" (Metasploit, Core Impact, CANVAS): a packaged exploit, which
        # the public rating treats like a weaponized one. VPR is a floor on the same rating.
        if scanner_facts.frameworks:
            evidence.add("scanner_framework")
        # No CVSS (common for findings without a CVE): the scanner's severity stands in.
        rating_cvss_input = max_cvss_v3
        cvss_from_severity = None
        if rating_cvss_input is None and normalized_severity in _SEVERITY_AS_CVSS:
            rating_cvss_input = _SEVERITY_AS_CVSS[normalized_severity]
            cvss_from_severity = normalized_severity.capitalize()
        context = (
            ctx.context_for(db, groups, facts) if facts is not None else _context_facts(db, groups)
        )
        sla_days = (
            ctx.sla_days(node_criticality) if ctx is not None else _sla_days_for_node(db, node_criticality)
        )

        with trace.step(
            "Weighted score",
            COMPUTE,
            {
                "epss_percentile": epss_percentile,
                "cvss_v3": max_cvss_v3,
                "node_criticality": node_criticality,
                "node_criticality_source": criticality.source,
                "exprt_rating": cs.exprt_rating,
                "host_count": host_count,
                "control_reduction": control_reduction,
                "evidence": sorted(evidence),
            },
        ) as _s:
            scored = scoring.compute_score(
                scoring.ScoreInput(
                    epss_score=epss_score,
                    epss_percentile=epss_percentile,
                    cvss_v3=rating_cvss_input,
                    cvss_from_severity=cvss_from_severity,
                    node_criticality=node_criticality,
                    node_criticality_reason=criticality.reason,
                    exprt_rating=cs.exprt_rating,
                    cs_exploit_status=cs.exploit_status,
                    cs_has_data=cs.has_data,
                    host_count=host_count,
                    open_host_count=open_host_count,
                    rating_cvss=cs.rating_cvss,
                    vpr_score=scanner_facts.vpr,
                    scanner_severity=normalized_severity,
                    control_reduction=control_reduction,
                    evidence=evidence,
                    evidence_cve_count=signals.evidence_cve_count,
                    exposed_hosts=context.exposed_hosts,
                    affected_hosts=context.affected_hosts,
                    edr_hosts=context.edr_hosts,
                    age_days=context.age_days,
                    sla_days=sla_days,
                    is_open=context.is_open,
                    network_reachable=context.network_reachable,
                ),
                weights=config["weights"],
                no_evidence_weights=config["no_evidence_weights"],
                evidence_tiers=config["evidence_tiers"],
                thresholds=config["thresholds"],
                options=options,
            )
            _s.update(score=round(scored.score, 1), bucket=scored.bucket,
                      evidence_tier=scored.evidence_tier)
        risk_score = scored.score
        breakdown = _breakdown_dict(scored, evidence_cve_count=signals.evidence_cve_count)
        # The two context blocks behind the score, kept with it so the detail view can show
        # why this node is rated as it is and what CrowdStrike said, without re-deriving.
        # What the catalog says about this node type even when a label or rule won, so the
        # detail view can show both and why one took precedence.
        catalog_view = criticality.catalog_entry
        if catalog_view is None:
            for nt in sorted(node_types):
                entry = catalog.match(nt)
                if entry is not None:
                    catalog_view = {"id": entry.id, "name": entry.name, "domain": entry.domain,
                                    "factors": entry.factors, "rationale": entry.rationale,
                                    "criticality": entry.criticality}
                    break
        breakdown["node_criticality"] = {
            "value": criticality.value,
            "source": criticality.source,
            "reason": criticality.reason,
            "catalog_entry": catalog_view,
            "factor_weights": catalog.factor_weights,
            "peak_share": catalog.peak_share,
        }
        breakdown["crowdstrike"] = {
            "covered_cves": cs.covered,
            "exprt_rating": cs.exprt_rating,
            "exploit_status": cs.exploit_status,
            "exploit_status_label": cs.exploit_status_label,
            "is_cisa_kev": cs.is_cisa_kev,
            "actors": cs.actors,
            "telecom_actors": cs_telecom_actors,
            "remediation": cs.remediation[:5],
            "vendor_advisory": cs.vendor_advisory[:8],
            "references": cs.references[:8],
            "description": cs.description,
        }
        # What the CVE's own rating is made of: the decoded CVSS vector (reachable over the
        # network? login needed?) beside the numbers cve_risk was computed from.
        vector = cs.vector or next(
            (e.cvss_v3_vector for e in enrichment.values() if e.cvss_v3_vector), None
        )
        decoded = decode_cvss_vector(vector)
        # Every piece of exploit evidence found, not only the strongest one that scored -
        # the detail view lists all of them, each with its source and links.
        tier_strengths = scoring.normalize_evidence_tiers(config["evidence_tiers"])
        breakdown["evidence"] = sorted(
            (
                {"tier": t, "label": scoring.EVIDENCE_TIER_LABELS.get(t) or scoring.SCANNER_EVIDENCE_LABELS.get(t, t),
                 "strength": round(tier_strengths.get(t, 0.0), 2),
                 "used": t == scored.evidence_tier}
                for t in evidence
            ),
            key=lambda e: (-e["strength"], scoring.evidence_order(e["tier"])),
        )
        breakdown["exploit_sources"] = confirmed_sources
        breakdown["exploit_links"] = {k: v[:3] for k, v in exploit_links.items() if k != "nvd"}
        if scored.cve_risk_source == "crowdstrike":
            rating, rating_facts = scored.threat_detail.get("rating") or (cs.exprt_rating or "").upper(), [
                scored.threat_detail.get("rule") or "CrowdStrike ExPRT"]
        else:
            rating, rating_facts = scoring.public_rating(scoring.ScoreInput(
                epss_score=epss_score, cvss_v3=rating_cvss_input, cvss_from_severity=cvss_from_severity,
                evidence=evidence, vpr_score=scanner_facts.vpr))
        breakdown["cve_profile"] = {
            "rating": rating,
            "rating_source": scored.cve_risk_source,
            "rating_facts": rating_facts,
            "is_kev": is_kev,
            "cves": cve_list,
            "source": scored.cve_risk_source,
            "exprt_rating": cs.exprt_rating,
            "exploit_status_label": cs.exploit_status_label,
            "cvss_v3": max_cvss_v3,
            "epss_score": epss_score,
            "epss_percentile": epss_percentile,
            "vector": vector,
            "vector_summary": summarize_vector(decoded),
            "vector_metrics": decoded,
        }
        breakdown["telecom_intel"] = {
            "campaign": [
                {"cve_id": c.cve_id, "campaign": c.campaign, "source": c.source, "url": c.url,
                 "note": c.note}
                for c in campaign
            ],
            "weaknesses": [{"id": w.id, "label": w.label, "why": w.why} for w in weaknesses],
        }
        # What the scanner's own columns said (Tenable.sc export): shown beside the rating.
        breakdown["scanner"] = {
            "vpr_score": scanner_facts.vpr,
            "exploit_reported": "scanner_exploit" in evidence,
            "exploit_frameworks": scanner_facts.frameworks,
            "risk_accepted": scanner_facts.risk_accepted,
            "security_eol_date": scanner_facts.eol_date,
            "end_of_life": scanner_facts.end_of_life,
        }
        breakdown["base_score"] = scored.base_score
        breakdown["threat"] = scored.threat_detail
        breakdown["adjustments"] = scored.adjustments
        breakdown["threat_level"] = scored.threat_level
        breakdown["cap"] = scored.cap
        breakdown["context"] = {
            "affected_hosts": context.affected_hosts,
            "exposed_hosts": context.exposed_hosts,
            "edr_hosts": context.edr_hosts,
            "network_reachable": context.network_reachable,
            "age_days": context.age_days,
            "sla_days": sla_days,
            "sla_breached": scored.sla_breached,
        }
        breakdown["control_reduction"] = round(scored.control_reduction, 3)
        breakdown["compensating_controls"] = [
            {"id": str(c.id), "name": c.name, "reduction_pct": c.reduction_pct}
            for c in applied_controls
        ]
        score_bucket = scored.bucket
        bucket = score_bucket

        # SOP adjusts the computed bucket rather than replacing it, bounded by
        # sop_max_bucket_shift so a mis-scoped rule cannot move a finding across the whole range.
        sop_moved = False
        if rule is not None:
            bucket = scoring.clamp_bucket_shift(
                bucket, rule.priority_bucket, int(options["sop_max_bucket_shift"])
            )
            sop_moved = bucket != score_bucket
            tags.append(TAG_SOP)

        # The exploit floor is applied LAST so it always wins: no weight configuration and no
        # SOP rule can bury an actively-exploited or KEV-confirmed vulnerability.
        floored = _raise_to_floor(bucket, floor)
        floor_moved = floored != bucket
        bucket = floored

        if floor_moved:
            source = "public_exploit"
        elif sop_moved:
            source = "sop_adjusted"
        else:
            source = "weighted_score"

        # The bucket and the 0-100 score must tell the same story: a list sorted by score
        # cannot put a High above a Critical. When the exploit floor or an SOP rule moved the
        # bucket, the score is placed inside the new bucket's band, proportionally, so the
        # order among moved findings (and against the rest of the band) still follows the
        # signals. breakdown["weighted_score"] keeps the number before the move.
        if bucket != score_bucket:
            breakdown["weighted_score"] = risk_score
            weighted = risk_score
            risk_score = scoring.place_in_bucket(
                risk_score, bucket, scoring.normalize_thresholds(config["thresholds"])
            )
            breakdown["score"] = risk_score
            breakdown["bucket"] = bucket
            # The move is a step of the calculation like the others, so the breakdown's base x
            # factors still lands on the stored score ("How this risk is scored").
            breakdown["adjustments"] = list(breakdown.get("adjustments") or []) + [{
                "key": "exploit_floor" if floor_moved else "sop",
                "label": "Exploit evidence floor" if floor_moved else "SOP rule",
                "factor": round(risk_score / weighted, 3) if weighted else 1.0,
                "applied": True,
                "detail": (f"{weighted:.1f} placed in the {bucket.capitalize()} band ({risk_score:.1f})"
                           + (f": {', '.join(confirmed_sources[:3])}" if floor_moved and confirmed_sources
                              else f": rule '{rule.name}'" if (sop_moved and rule is not None) else "")),
            }]

        rationale = _build_rationale(
            scored=scored,
            score_bucket=score_bucket,
            final_bucket=bucket,
            rule=rule,
            sop_moved=sop_moved,
            floor_moved=floor_moved,
            confirmed_sources=confirmed_sources,
            exploit_links=exploit_links,
        )
        if critical_node_escalated and floor_moved:
            rationale = (
                f"Critical: exploited in the wild on a node rated {node_criticality}/10."
            )

    return ScoreResult(
        epss_score=epss_score,
        is_kev=is_kev,
        tags=tags,
        exploit_sources=confirmed_sources,
        exploit_links=exploit_links,
        priority_bucket=bucket,
        priority_source=source,
        priority_rationale=rationale,
        sop_rule_id=sop_rule_id,
        ai_risk_score=ai_risk_score,
        risk_score=risk_score,
        score_breakdown=breakdown,
        cwe_ids=cwe_ids,
    )


def _score_values(group: VulnerabilityGroup, result: ScoreResult, open_count: int | None = None) -> dict:
    """The columns a score writes onto one group, as {attribute: value} (the chunked run writes
    them for a whole chunk in one executemany instead of an ORM UPDATE per group)."""
    profile = (result.score_breakdown or {}).get("cve_profile") or {}
    values = {
        "epss_score": result.epss_score,
        "is_kev": result.is_kev,
        "tags": list(result.tags) + [t for t in (group.user_tags or []) if t not in result.tags],
        "ai_risk_score": result.ai_risk_score,
        "risk_score": result.risk_score,
        "score_breakdown": result.score_breakdown or {},
        "exploit_sources": result.exploit_sources,
        "exploit_links": result.exploit_links,
        "priority_bucket": result.priority_bucket,
        "priority_source": result.priority_source,
        "priority_rationale": result.priority_rationale,
        "sop_rule_id": result.sop_rule_id,
        "cwe_ids": result.cwe_ids if result.cwe_ids is not None else group.cwe_ids,
        "rating_source": profile.get("rating_source") if result.risk_score is not None else None,
    }
    if open_count is not None:
        values["open_host_count"] = open_count
    return values


def _apply_score_result(
    group: VulnerabilityGroup, result: ScoreResult, open_counts: tuple[int, int] | None = None
) -> None:
    """Writes a score onto one group. open_counts = (open, all) per-host state rows of this
    group when the caller already has them (a chunked run); otherwise they are queried."""
    for name, value in _score_values(group, result).items():
        if name == "cwe_ids" and result.cwe_ids is None:
            continue
        setattr(group, name, value)
    # Open hosts of THIS group (its LOB); the score's blast radius sums every LOB sharing it.
    from sqlalchemy.orm import object_session

    from app.models.host_scan import VulnHostState

    if open_counts is not None:
        group.open_host_count = open_counts[0] if open_counts[1] else (group.host_count or 0)
        return
    session = object_session(group)
    if session is not None:
        states = dict(
            session.query(VulnHostState.status, func.count(VulnHostState.id))
            .filter(VulnHostState.group_key == group.group_key).group_by(VulnHostState.status).all()
        )
        # No per-host state yet (built after the scan's replay): every host counts as open.
        group.open_host_count = states.get("open", 0) if states else (group.host_count or 0)


def _prewarm_feeds(db: Session, dedup_keys: set[str]) -> None:
    """Fill the shared intel caches once, before any worker starts.

    Two reasons this has to happen up front rather than lazily inside each worker:

      * correctness - the caches (exploit_ref, epss_cache, kev_entry) are shared tables. N
        threads missing the same cold CVE would each fetch it and each try to insert it, and
        the losers of that race take a unique-violation that rolls back their whole scoring
        transaction. Warming first means workers only ever read.
      * speed - these feeds are bulk by nature. CISA KEV, ExploitDB and Metasploit are whole
        datasets fetched in one request each and EPSS is batched, so the cost is per unique
        CVE, not per vulnerability. Doing it once for 4,000 CVEs is minutes; doing it inside
        a 40,000-iteration loop is not.
    """
    cve_set: set[str] = set()
    for row in (
        db.query(VulnerabilityGroup.cve_list)
        .filter(VulnerabilityGroup.dedup_key.in_(dedup_keys))
        .all()
    ):
        cve_set.update(row[0] or [])

    get_kev_cve_set(db)
    if cve_set:
        cves = sorted(cve_set)
        # Bulk feeds (KEV, ExploitDB, Metasploit) and batched EPSS only. The per-CVE PoC
        # lookups (GitHub, trickest, CIRCL) are one request per CVE and run afterwards in the
        # background enricher, so scoring never waits on them.
        get_exploit_intel(db, cves, fetch_missing=False)
        get_epss_scores(db, cves)
        # NVD (CWE, exploit-tagged references) is rate-limited to ~6 s a request without a
        # key, so it is not fetched here either - the background enricher does it.
    logger.info("Pre-warmed intel caches for %d unique CVE(s)", len(cve_set))


def _groups_for_key(db: Session, dedup_key: str, open_only: bool) -> list[VulnerabilityGroup]:
    """The groups sharing a dedup_key; with open_only, resolved ones are left out, so a
    rescore triggered by new threat intel never rewrites the record of a closed finding."""
    query = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.dedup_key == dedup_key)
    if open_only:
        from app.models.solution_status import RESOLVED

        query = query.filter(VulnerabilityGroup.solution_status != RESOLVED)
    return query.all()


SCORING_PROGRESS_KEY = "scoring_progress"


class _ProgressWriter:
    """Publishes a background scoring run's progress (for the progress bar and its ETA) to
    app_setting, at most every 2 s, on its own session so it never touches the caller's
    transaction."""

    def __init__(self, session_factory, label: str, total: int):
        import time
        from datetime import datetime, timezone

        self.factory, self.label, self.total = session_factory, label, total
        self.started = datetime.now(timezone.utc).isoformat()
        self._time = time
        self._last = 0.0
        self.write(0, phase="Fetching public intel", force=True)

    def write(self, done: int, *, phase: str = "Scoring", status: str = "running", force: bool = False) -> None:
        from datetime import datetime, timezone

        now = self._time.monotonic()
        if not force and now - self._last < 2:
            return
        self._last = now
        db = self.factory()
        try:
            from app.settings_store import set_setting

            set_setting(db, SCORING_PROGRESS_KEY, {
                "status": status, "label": self.label, "phase": phase, "done": done,
                "total": self.total, "started_at": self.started,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            })
        except Exception:  # noqa: BLE001 - progress is cosmetic
            db.rollback()
        finally:
            db.close()


# Keys scored per chunk: the chunk's facts are fetched in a few set-based queries, its
# scores written in one transaction. Big enough that per-chunk overhead is noise, small enough
# that a chunk's groups and intel stay a few MB and an interrupted run loses little.
SCORING_CHUNK_SIZE = 500


@unscoped_fn
def prioritize_dedup_keys(
    db: Session,
    dedup_keys: set[str],
    progress_cb: Callable[[int, int], None] | None = None,
    session_factory: Callable[[], Session] | None = None,
    max_workers: int | None = None,
    label: str = "Scoring vulnerabilities",
    enrich: bool = True,
    open_only: bool = False,
    stats: dict | None = None,
) -> bool:
    """Scores every VulnerabilityGroup sharing each dedup_key, writing the same
    priority/tags onto all of them (they represent one vulnerability across LOBs/owners).

    Keys are scored in chunks of SCORING_CHUNK_SIZE (see ScoringContext): each chunk's intel,
    rule book and per-group facts are read set-based, its keys scored in memory and written in
    one commit. A chunk that is committed stays scored, so a run that is stopped or crashes
    keeps its finished work, and whatever is left unscored (risk_score null) is picked up by
    score_unscored at the next start - the run is resumable.

    progress_cb, when given, is called (done_count, total_count) after each chunk - used by
    run_ingestion (and the global reprioritize job) to show live "N of M groups prioritized".

    Checks the cooperative cancel flag (app/settings_store.py::is_prioritization_cancelled)
    once per chunk so a long run can be stopped from the UI - see
    app/api/routes/vulnerability_groups.py's /reprioritize/stop. Returns False if stopped
    early, True if it ran to completion.

    With a session_factory (background callers) the work runs on its own session, the live
    progress bar is published and the public-intel enricher is started afterwards; without
    one (in-request callers), or with max_workers / ai_scoring_workers of 1, it runs on `db`.
    More workers no longer mean threads: the scoring is arithmetic over pre-fetched facts, so
    one session is faster than a pool of threads contending for the interpreter lock.

    open_only=True scores and writes only the groups that are not resolved (the threat-intel
    refresh: new KEV/EPSS/CVSS facts change the priority of open work, not of closed history).

    Only groups whose score columns actually change are written (one UPDATE per chunk); pass a
    dict as `stats` to get groups_written / groups_unchanged / keys_failed back.
    """
    tiers = get_prioritization_tiers(db)
    # Read once per run, not once per dedup_key: a 7k-group reprioritize would otherwise issue
    # 14k redundant settings queries, and a mid-run weight change would score the first half of
    # the estate differently from the second.
    scoring_config = get_scoring_config(db)
    criticality_rules = get_criticality_rules(db)
    total = len(dedup_keys)
    if total == 0:
        return True

    workers = max(1, max_workers if max_workers is not None else settings.ai_scoring_workers)
    if workers == 1:
        # One connection asked for (tests, single-connection deployments): stay on `db`.
        session_factory = None
    writer = None
    if session_factory is not None:
        writer = _ProgressWriter(session_factory, label, total)
        _prewarm_feeds(db, dedup_keys)
        writer.write(0, force=True)

    def progress(done: int) -> None:
        if progress_cb is not None:
            progress_cb(done, total)
        if writer is not None:
            writer.write(done)

    work = session_factory() if session_factory is not None else db
    try:
        done, cancelled = _score_in_chunks(
            work, db, dedup_keys, tiers, scoring_config, criticality_rules, progress, open_only, stats,
            session_factory=session_factory,
        )
    finally:
        if work is not db:
            work.close()

    _refresh_exceptions_for(db, dedup_keys)
    if writer is not None:
        writer.write(done, status="cancelled" if cancelled else "complete", phase="Done", force=True)
        if not cancelled and enrich:
            start_public_enrichment(dedup_keys, session_factory)
    logger.info("Prioritized %d/%d dedup_key(s)%s", done, total, " (cancelled)" if cancelled else "")
    return not cancelled


# Score columns shared by every group of a dedup key, and the per-group ones, with their SQL
# types for the bulk UPDATE (jsonb_to_recordset).
_KEY_COLUMNS = {
    "epss_score": "double precision", "is_kev": "boolean", "ai_risk_score": "integer",
    "risk_score": "double precision", "score_breakdown": "jsonb", "exploit_sources": "varchar[]",
    "exploit_links": "jsonb", "priority_bucket": "text", "priority_source": "text",
    "priority_rationale": "text", "sop_rule_id": "uuid", "rating_source": "text",
}
_GROUP_COLUMNS = {"tags": "varchar[]", "cwe_ids": "varchar[]", "open_host_count": "integer"}

# Group columns scoring never reads but a full row load would decode (the stored breakdown is
# several KB of JSON per group): left unloaded on the groups a chunk scores.
def _scoring_load_options():
    from sqlalchemy.orm import defer

    return [defer(VulnerabilityGroup.score_breakdown), defer(VulnerabilityGroup.exploit_links),
            defer(VulnerabilityGroup.remediation), defer(VulnerabilityGroup.priority_rationale),
            defer(VulnerabilityGroup.ai_rank_rationale)]


def write_chunk_scores(db: Session, per_key: list[dict], per_group: list[dict]) -> int:
    """Writes a chunk's scores in ONE UPDATE and only where something changed.

    per_key: one row per scored key ({"i": n, <_KEY_COLUMNS>}); per_group: one row per group
    ({"id", "i": n of its key, <_GROUP_COLUMNS>}). The breakdown travels once per key, not once
    per group, and the database compares old and new values itself (IS DISTINCT FROM, jsonb
    by value), so the stored breakdowns never have to be loaded into Python to see whether a
    score moved. Not an ORM update: a rescore is not a sighting, so last_seen_at (an ORM
    onupdate column) does not move - an intel refresh used to make every rescored
    vulnerability look seen today. Returns how many groups were written."""
    if not per_group:
        return 0
    from sqlalchemy import text

    key_cols = ", ".join(f"{c} {t}" for c, t in _KEY_COLUMNS.items())
    group_cols = ", ".join(f"{c} {t}" for c, t in _GROUP_COLUMNS.items())
    assign = ", ".join([f"{c} = k.{c}" for c in _KEY_COLUMNS] + [f"{c} = v.{c}" for c in _GROUP_COLUMNS])
    changed = " OR ".join([f"g.{c} IS DISTINCT FROM k.{c}" for c in _KEY_COLUMNS]
                          + [f"g.{c} IS DISTINCT FROM v.{c}" for c in _GROUP_COLUMNS])
    result = db.execute(
        text(
            f"UPDATE vulnerability_group g SET {assign} "
            f"FROM jsonb_to_recordset(CAST(:groups AS jsonb)) AS v(id uuid, i integer, {group_cols}) "
            f"JOIN jsonb_to_recordset(CAST(:keys AS jsonb)) AS k(i integer, {key_cols}) ON k.i = v.i "
            f"WHERE g.id = v.id AND ({changed})"
        ),
        {"groups": json.dumps(per_group, default=str), "keys": json.dumps(per_key, default=str)},
    )
    return result.rowcount or 0


# Chunks scored at once by a background run (each on its own session). Scoring a chunk is
# about half database time (its fact queries and its UPDATE) and half Python; with two workers
# one chunk's queries run while the other's scores are computed. More than two only adds
# interpreter-lock contention on a 4-core host (measured: docs/perf-pass-notes.md).
SCORING_PARALLEL_CHUNKS = 2


def _score_chunk(
    work: Session, ctx: "ScoringContext", chunk: list[str], tiers: dict, scoring_config: dict,
    criticality_rules: dict, open_only: bool,
) -> tuple[int, int, int]:
    """Scores one chunk of keys and writes it in one UPDATE: (written, unchanged, failed)."""
    by_key: dict[str, list[VulnerabilityGroup]] = {}
    per_key: list[dict] = []
    per_group: list[dict] = []
    failed = 0
    try:
        query = work.query(VulnerabilityGroup).options(*_scoring_load_options()).filter(
            VulnerabilityGroup.dedup_key.in_(chunk))
        if open_only:
            from app.models.solution_status import RESOLVED

            query = query.filter(VulnerabilityGroup.solution_status != RESOLVED)
        for group in query.order_by(VulnerabilityGroup.group_key):
            by_key.setdefault(group.dedup_key, []).append(group)
        ctx.load_chunk(work, by_key)
        for key in chunk:
            groups = by_key.get(key)
            if not groups:
                continue
            try:
                result = score_dedup_key(
                    work, groups, {}, tiers=tiers, scoring_config=scoring_config,
                    criticality_rules=criticality_rules, ctx=ctx,
                )
            except Exception:
                # One bad vulnerability must not abort a 40,000-key run: it keeps its
                # previous priority and the coverage panel shows what stayed unscored.
                logger.exception("Scoring failed for dedup_key %r", key)
                failed += 1
                continue
            index = len(per_key)
            shared = None
            for group in groups:
                n_open, n_all = ctx.open_by_group_key.get(group.group_key, (0, 0))
                values = _score_values(group, result, n_open if n_all else (group.host_count or 0))
                if shared is None:
                    shared = {"i": index, **{c: values[c] for c in _KEY_COLUMNS}}
                    per_key.append(shared)
                per_group.append({"id": group.id, "i": index, **{c: values[c] for c in _GROUP_COLUMNS}})
        written = write_chunk_scores(work, per_key, per_group)
        # Scored (or gone): off the manual-prioritization queue, in the same transaction.
        from app.prioritization.queue import clear_keys

        clear_keys(work, chunk)
        work.commit()
        ctx.record_lookups(work)
        return written, len(per_group) - written, failed
    except Exception:
        # A database error mid-chunk: nothing of the chunk was written. Score its keys one
        # at a time, each in its own transaction, so one bad row costs one key.
        logger.exception("Scoring a chunk of %d key(s) failed; retrying its keys one by one", len(chunk))
        work.rollback()
        failed = sum(
            1 for key in chunk
            if not _score_one_key_in(work, key, tiers, scoring_config, criticality_rules, open_only)
        )
        return 0, 0, failed


def _score_in_chunks(
    work: Session,
    control: Session,
    dedup_keys: set[str],
    tiers: dict,
    scoring_config: dict,
    criticality_rules: dict,
    progress: Callable[[int], None],
    open_only: bool,
    stats: dict | None = None,
    session_factory: Callable[[], Session] | None = None,
) -> tuple[int, bool]:
    """Scores the keys chunk by chunk; per chunk the facts are read set-based, every key scored
    in memory, and only the groups whose score columns actually changed are written - in one
    UPDATE. With a session_factory and more than one chunk, SCORING_PARALLEL_CHUNKS chunks run
    at once, each worker on its own session; progress is still reported from this thread.
    stats (when given) receives written / unchanged / failed counts."""
    stats = stats if stats is not None else {}
    for name in ("groups_written", "groups_unchanged", "keys_failed"):
        stats.setdefault(name, 0)
    keys = sorted(dedup_keys)
    chunks = [keys[i:i + SCORING_CHUNK_SIZE] for i in range(0, len(keys), SCORING_CHUNK_SIZE)]

    def add(result: tuple[int, int, int]) -> None:
        stats["groups_written"] += result[0]
        stats["groups_unchanged"] += result[1]
        stats["keys_failed"] += result[2]

    workers = min(SCORING_PARALLEL_CHUNKS, len(chunks)) if session_factory is not None else 1
    if workers <= 1:
        ctx = ScoringContext(work, criticality_rules)
        done = 0
        for chunk in chunks:
            if is_prioritization_cancelled(control):
                logger.info("Prioritization cancelled after %d/%d dedup_key(s)", done, len(keys))
                return done, True
            add(_score_chunk(work, ctx, chunk, tiers, scoring_config, criticality_rules, open_only))
            done += len(chunk)
            progress(done)
        return done, False

    import queue

    lock = threading.Lock()
    pending = iter(chunks)
    events: "queue.Queue[tuple[str, object]]" = queue.Queue()
    cancelled = threading.Event()

    def worker() -> None:
        session = session_factory()
        try:
            ctx = ScoringContext(session, criticality_rules)
            while not cancelled.is_set():
                with lock:
                    chunk = next(pending, None)
                if chunk is None:
                    return
                if is_prioritization_cancelled(session):
                    cancelled.set()
                    return
                result = _score_chunk(session, ctx, chunk, tiers, scoring_config, criticality_rules, open_only)
                events.put(("chunk", (len(chunk), result)))
        except Exception as exc:  # noqa: BLE001 - reported to the coordinating thread
            logger.exception("Scoring worker failed")
            events.put(("error", exc))
        finally:
            session.close()
            events.put(("exit", None))

    threads = [threading.Thread(target=worker, name=f"scoring-{n}", daemon=True) for n in range(workers)]
    for thread in threads:
        thread.start()
    running = workers
    done = 0
    error: Exception | None = None
    while running:
        kind, payload = events.get()
        if kind == "exit":
            running -= 1
        elif kind == "error":
            error = payload  # type: ignore[assignment]
        else:
            n, result = payload  # type: ignore[misc]
            add(result)
            done += n
            progress(done)
    for thread in threads:
        thread.join()
    if error is not None:
        raise error
    if cancelled.is_set():
        logger.info("Prioritization cancelled after %d/%d dedup_key(s)", done, len(keys))
        return done, True
    return done, False


def _score_one_key_in(
    db: Session, dedup_key: str, tiers: dict, scoring_config: dict, criticality_rules: dict,
    open_only: bool = False,
) -> bool:
    """Score one dedup_key with per-key queries and commit it; a failure is logged and rolled
    back (the key keeps its previous priority)."""
    try:
        groups = _groups_for_key(db, dedup_key, open_only)
        if not groups:
            return True
        result = score_dedup_key(
            db, groups, {}, tiers=tiers, scoring_config=scoring_config, criticality_rules=criticality_rules,
        )
        for group in groups:
            _apply_score_result(group, result)
        db.commit()
        return True
    except Exception:
        logger.exception("Scoring failed for dedup_key %r", dedup_key)
        db.rollback()
        return False


def _score_one_key(
    session_factory: Callable[[], Session],
    dedup_key: str,
    ai_config: dict,
    tiers: dict,
    scoring_config: dict,
    criticality_rules: dict,
    open_only: bool = False,
) -> bool:
    """Score one dedup_key on its own session (kept for callers that score a single key)."""
    db = session_factory()
    try:
        return _score_one_key_in(db, dedup_key, tiers, scoring_config, criticality_rules, open_only)
    finally:
        db.close()


def _refresh_exceptions_for(db: Session, dedup_keys: set[str]) -> None:
    """Scored groups (often new ones, after a scan) get their exception flag. Best-effort."""
    try:
        from sqlalchemy import String, any_, bindparam
        from sqlalchemy.dialects.postgresql import ARRAY

        from app.remediation.exceptions import ExceptionIndex, refresh_exception_flags

        keys = list(dedup_keys)
        index = ExceptionIndex(db)
        if not index.exceptions:
            # No exception in force: only flags left from an expired or deleted one to clear -
            # one UPDATE, not every scored group loaded to compare.
            for start in range(0, len(keys), 20000):
                part = bindparam("keys", keys[start:start + 20000], type_=ARRAY(String))
                db.query(VulnerabilityGroup).filter(
                    VulnerabilityGroup.dedup_key == any_(part),
                    VulnerabilityGroup.exception_ref.isnot(None) | VulnerabilityGroup.exception_expires_at.isnot(None),
                ).update({"exception_ref": None, "exception_expires_at": None}, synchronize_session=False)
            db.commit()
            return
        groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.dedup_key.in_(keys)).all()
        refresh_exception_flags(db, groups, index=index)
    except Exception:  # noqa: BLE001 - the scores themselves are saved
        logger.exception("Refreshing exception flags after scoring failed")
        db.rollback()


def run_reprioritize_all(
    session_factory: Callable[[], Session], lob: str | None = None
) -> None:
    """Re-runs prioritization for every existing VulnerabilityGroup, in the background.

    Unlike a dedup-fields "Rebuild groups" run, this only touches priority_bucket/source/
    rationale/tags/exploit_*  - group identity (dedup_key/group_key) and admin-set
    status/solution_status are untouched. Progress is tracked in AppSetting (same pattern as
    ollama_last_error) so the frontend can poll it - see app/api/routes/vulnerability_groups.py.
    """
    db: Session = session_factory()
    # Bound before the try so the failure handler can always report how far the run got.
    dedup_keys: set[str] = set()
    started_at = datetime.now(timezone.utc).isoformat()
    try:
        # A stale cancel from a previous run must not block this new one.
        clear_prioritization_cancel(db)

        # Scoping to a LOB selects that LOB's dedup_keys — but scoring is BY dedup_key, and a
        # dedup_key is shared across LOBs by design (one vulnerability on one node type from
        # one OEM is the same vulnerability wherever it appears). So a per-LOB run also
        # refreshes groups in other LOBs that share those keys. That is correct - it cannot
        # produce two different answers for the same vulnerability - but it does mean "run for
        # Core Network" is not strictly confined to Core Network, and the UI says so.
        key_query = db.query(VulnerabilityGroup.dedup_key).distinct()
        if lob is not None:
            key_query = key_query.filter(VulnerabilityGroup.lob == lob)
        dedup_keys = {row[0] for row in key_query.all()}
        set_setting(
            db,
            REPRIORITIZE_PROGRESS_KEY,
            {
                "status": "running",
                "total": len(dedup_keys),
                "done": 0,
                "started_at": started_at,
                "lob": lob,
            },
        )

        # Throttled: at 40,000 keys an unthrottled callback is 40,000 write+commit round
        # trips on the coordinating connection, which becomes its own bottleneck once the
        # scoring itself is parallel. Every 1% (and always the last one) is enough for a bar.
        step = max(1, len(dedup_keys) // 100)

        def _on_progress(done: int, total: int) -> None:
            if done % step and done != total:
                return
            set_setting(
                db,
                REPRIORITIZE_PROGRESS_KEY,
                {
                    "status": "running",
                    "total": total,
                    "done": done,
                    "started_at": started_at,
                    "lob": lob,
                },
            )

        completed = prioritize_dedup_keys(
            db,
            dedup_keys,
            progress_cb=_on_progress,
            label="Rescoring all" if lob is None else f"Rescoring {lob}",
            session_factory=session_factory,
        )

        set_setting(
            db,
            REPRIORITIZE_PROGRESS_KEY,
            {
                "status": "complete" if completed else "cancelled",
                "total": len(dedup_keys),
                "done": len(dedup_keys) if completed else get_reprioritize_progress(db).get("done", 0),
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "lob": lob,
            },
        )
    except Exception as exc:  # noqa: BLE001 - the message is the whole point, see below
        logger.exception("run_reprioritize_all failed")
        # Keep the reason and the counts. This used to store a bare {"status": "failed"},
        # which meant a run that died on, say, an unreachable model left the UI able to say
        # only "failed" - the actual message was in the container log and nowhere a user
        # could see it. The notification feed reads `error` straight off this record.
        set_setting(
            db,
            REPRIORITIZE_PROGRESS_KEY,
            {
                "status": "failed",
                "total": len(dedup_keys),
                "done": (get_reprioritize_progress(db) or {}).get("done", 0),
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "lob": lob,
                "error": f"{type(exc).__name__}: {exc}",
            },
        )
    finally:
        db.close()


@unscoped_fn
def score_unscored(db: Session, session_factory: Callable[[], Session] | None = None, *, force: bool = False) -> int:
    """Scores every vulnerability that has no score yet (an upload whose scoring was
    interrupted, a regroup, a restart). With automatic prioritization off (the default) this
    does nothing unless forced: unscored vulnerabilities wait for a manual run."""
    from app.prioritization.queue import auto_enabled

    if not force and not auto_enabled(db):
        return 0
    keys = {
        row[0] for row in db.query(VulnerabilityGroup.dedup_key)
        .filter(VulnerabilityGroup.risk_score.is_(None)).distinct().all()
    }
    if not keys:
        return 0
    prioritize_dedup_keys(db, keys, session_factory=session_factory, label="Scoring unscored vulnerabilities")
    logger.info("Scored %d previously unscored vulnerability key(s)", len(keys))
    return len(keys)


def dedup_keys_for_cves(db: Session, cve_ids, *, open_only: bool = False) -> set[str]:
    """The dedup keys of the vulnerabilities carrying any of these CVEs - one indexed query
    (GIN on cve_list), not a scan of every group's CVE list in Python."""
    from sqlalchemy import String, bindparam
    from sqlalchemy.dialects.postgresql import ARRAY

    wanted = {c.strip().upper() for c in cve_ids if c and c.strip()}
    if not wanted:
        return set()
    # Stored lists are upper-case in practice; the lower-case spellings cover a scanner that
    # wrote "cve-...". The exact (normalised) match is re-checked below.
    probe = sorted(wanted | {c.lower() for c in wanted})
    keys: set[str] = set()
    for start in range(0, len(probe), 20000):
        part = bindparam("cves", probe[start:start + 20000], type_=ARRAY(String))
        query = db.query(VulnerabilityGroup.dedup_key, VulnerabilityGroup.cve_list).filter(
            VulnerabilityGroup.cve_list.op("&&")(part)
        )
        if open_only:
            from app.models.solution_status import RESOLVED

            query = query.filter(VulnerabilityGroup.solution_status != RESOLVED)
        keys.update(
            key for key, cves in query.all()
            if key not in keys and any((c or "").strip().upper() in wanted for c in (cves or []))
        )
    return keys


def rescore_for_cves(
    db: Session,
    cve_ids: set[str],
    session_factory: Callable[[], Session] | None = None,
    *,
    open_only: bool = False,
    label: str = "Rescoring after CrowdStrike sync",
    enrich: bool = True,
    force: bool = False,
) -> int:
    """Rescores the vulnerabilities carrying any of these CVEs - after a CrowdStrike sync
    brought new ratings for them, or a threat-intel refresh moved their KEV status / EPSS /
    CVSS (open_only=True: resolved vulnerabilities are left as they are). Returns how many
    dedup keys were rescored - or, with automatic prioritization off, queued for the next
    manual run (force=True scores anyway)."""
    keys = dedup_keys_for_cves(db, cve_ids, open_only=open_only)
    if keys and not force:
        from app.prioritization.queue import auto_enabled, queue_keys

        if not auto_enabled(db):
            # Manual prioritization: a feed refresh only queues what its new facts touch.
            queue_keys(db, keys)
            return len(keys)
    if keys:
        completed = prioritize_dedup_keys(db, keys, session_factory=session_factory, label=label,
                                          enrich=enrich, open_only=open_only)
        if completed is False:
            raise RuntimeError("Rescoring was cancelled before all affected vulnerabilities were updated.")
    return len(keys)


@unscoped_fn
def rescore_affected(
    db: Session,
    *,
    dedup_keys=(),
    group_ids=(),
    cves=(),
    host_ids=(),
    session_factory: Callable[[], Session] | None = None,
    open_only: bool = False,
    label: str = "Rescoring affected vulnerabilities",
    enrich: bool = True,
    progress_cb: Callable[[int, int], None] | None = None,
) -> dict:
    """THE entry point for "these things changed, rescore what depends on them".

    Give any mix of dedup keys, group ids, CVE ids and host ids; they are resolved set-based to
    the dedup keys they touch (a score is per dedup key, shared by its groups in every LOB) and
    only those are scored, chunk by chunk, with a single UPDATE per chunk for the groups whose
    score actually changed. Returns {"keys", "groups_written", "groups_unchanged",
    "keys_failed", "completed"}."""
    from sqlalchemy import String, any_, bindparam, select
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    keys = {k for k in dedup_keys if k}
    ids = [str(g) for g in group_ids if g]
    for start in range(0, len(ids), 20000):
        part = bindparam("ids", ids[start:start + 20000], type_=ARRAY(PG_UUID(as_uuid=False)))
        keys.update(r[0] for r in db.execute(
            select(VulnerabilityGroup.dedup_key).where(VulnerabilityGroup.id == any_(part)).distinct()
        ))
    if cves:
        keys |= dedup_keys_for_cves(db, cves, open_only=open_only)
    hosts = [str(h) for h in host_ids if h]
    if hosts:
        from app.models.vulnerability_group import VulnerabilityGroupInstance as VGI

        for start in range(0, len(hosts), 20000):
            part = bindparam("hosts", hosts[start:start + 20000], type_=ARRAY(PG_UUID(as_uuid=False)))
            keys.update(r[0] for r in db.execute(
                select(VulnerabilityGroup.dedup_key)
                .join(VGI, VGI.vulnerability_group_id == VulnerabilityGroup.id)
                .where(VGI.host_asset_id == any_(part)).distinct()
            ))
    stats: dict = {"keys": len(keys), "groups_written": 0, "groups_unchanged": 0, "keys_failed": 0}
    if not keys:
        stats["completed"] = True
        return stats
    stats["completed"] = prioritize_dedup_keys(
        db, keys, progress_cb=progress_cb, session_factory=session_factory, label=label,
        enrich=enrich, open_only=open_only, stats=stats,
    )
    return stats


@unscoped_fn
def rescore_all(
    db: Session,
    *,
    session_factory: Callable[[], Session] | None = None,
    open_only: bool = False,
    label: str = "Rescoring after a scoring settings change",
    enrich: bool = False,
) -> dict:
    """Rescores every vulnerability (open_only=True: only open ones) - for changes that can move any score:
    scoring weights, bucket thresholds, the telecom watch list. Unchanged scores are not
    written, so the run costs the scoring arithmetic plus only the rows that really moved."""
    query = db.query(VulnerabilityGroup.dedup_key).distinct()
    if open_only:
        from app.models.solution_status import RESOLVED

        query = query.filter(VulnerabilityGroup.solution_status != RESOLVED)
    keys = {r[0] for r in query.all()}
    return rescore_affected(db, dedup_keys=keys, session_factory=session_factory,
                            open_only=open_only, label=label, enrich=enrich)


def _rule_sql_value(field_key: str):
    from sqlalchemy import literal

    if field_key == "node_type":
        expr = HostAsset.node_type
    else:
        column = _RULE_COLUMN_FIELDS.get(field_key)
        text_value = HostAsset.custom_fields[field_key].astext
        expr = func.coalesce(func.nullif(getattr(HostAsset, column), ""), text_value) if column else text_value
    # rule_value_key in SQL: trimmed, inner whitespace collapsed, lower case.
    return func.lower(func.regexp_replace(func.trim(expr), literal(r"\s+"), literal(" "), literal("g")))


def hosts_matching_rule_values(db: Session, values: dict[str, set[str]]) -> list:
    """Ids of the assets whose value for each field is one of `values[field]` (compared with
    rule_value_key)."""
    from sqlalchemy import or_

    conds = [
        _rule_sql_value(field_key).in_(sorted({rule_value_key(v) for v in vals}))
        for field_key, vals in values.items() if vals
    ]
    if not conds:
        return []
    # A host with its own per-asset criticality label is rated by the label alone
    # (criticality_over_hosts): no rule or catalog change can move it.
    unlabeled = or_(HostAsset.criticality.is_(None), HostAsset.criticality.notin_(sorted(CRITICALITY_RANK)))
    return [r[0] for r in db.query(HostAsset.id).filter(or_(*conds), unlabeled)]


def changed_rule_values(old: dict, new: dict) -> dict[str, set[str]]:
    """The (field, value) pairs whose rule weight a save added, changed or removed."""
    a, b = normalized_rules(old), normalized_rules(new)
    out: dict[str, set[str]] = {}
    for field_key in set(a) | set(b):
        before, after = a.get(field_key, {}), b.get(field_key, {})
        diff = {v for v in set(before) | set(after) if before.get(v) != after.get(v)}
        if diff:
            out[field_key] = diff
    return out


# Above this many vulnerabilities a settings save rescores in the background, so the request
# returns at once; below it the answer already carries the new scores.
RESCORE_INLINE_MAX = 3000


def rescore_hosts(db: Session, host_ids, label: str = "Rescoring after a criticality change", *,
                  feed: bool = False) -> dict:
    """Rescores every vulnerability on these assets - after a criticality rule or the telecom
    catalog changed what they are worth. Inline for a few thousand vulnerabilities, else in
    the background (the scoring progress bar shows it). Returns {hosts, vulnerabilities,
    background}."""
    from sqlalchemy import any_, bindparam, select
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    ids = list(dict.fromkeys(host_ids or ()))
    keys: set[str] = set()
    for start in range(0, len(ids), 20000):
        part = bindparam("ids", ids[start:start + 20000], type_=ARRAY(PG_UUID(as_uuid=True)))
        keys |= {r[0] for r in db.execute(
            select(VulnerabilityGroup.dedup_key).distinct()
            .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.vulnerability_group_id == VulnerabilityGroup.id)
            .where(VulnerabilityGroupInstance.host_asset_id == any_(part)))}
    out = {"hosts": len(ids), "vulnerabilities": len(keys), "background": False}
    if not keys:
        return out
    if feed:
        # A feed refresh (CrowdStrike host coverage), not an admin's save: with automatic
        # prioritization off the keys wait for the next manual run.
        from app.prioritization.queue import auto_enabled, queue_keys

        if not auto_enabled(db):
            queue_keys(db, keys)
            out["queued"] = True
            return out
    if len(keys) <= RESCORE_INLINE_MAX or _background_jobs_disabled():
        prioritize_dedup_keys(db, keys, max_workers=1, label=label, enrich=False)
        return out
    queue_rescore(keys, label=label)
    out["background"] = True
    return out


def keys_whose_criticality_changes(db: Session, host_ids, rules_before: dict, rules_after: dict) -> set[str]:
    """Of the dedup keys on these hosts, the ones whose node criticality (value, source or the
    rule quoted) differs under rules_after from rules_before - the only scores a rule save can
    move. A finding takes its most critical host's rating, so a new MME level changes nothing
    on a finding that also sits on a more critical node. Set-based: one query for the key/host
    pairs, one for the hosts, then each host rated once per rule set."""
    from sqlalchemy import any_, bindparam, select
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    ids = list(dict.fromkeys(host_ids or ()))
    if not ids:
        return set()
    candidates: set[str] = set()
    for start in range(0, len(ids), 20000):
        part = bindparam("ids", ids[start:start + 20000], type_=ARRAY(PG_UUID(as_uuid=True)))
        candidates |= {r[0] for r in db.execute(
            select(VulnerabilityGroup.dedup_key).distinct()
            .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.vulnerability_group_id == VulnerabilityGroup.id)
            .where(VulnerabilityGroupInstance.host_asset_id == any_(part)))}
    if not candidates:
        return set()
    hosts_by_key: dict[str, set] = {}
    ordered = sorted(candidates)
    for start in range(0, len(ordered), 5000):
        part = bindparam("keys", ordered[start:start + 5000], type_=ARRAY(VulnerabilityGroup.dedup_key.type))
        for key, host_id in db.execute(
            select(VulnerabilityGroup.dedup_key, VulnerabilityGroupInstance.host_asset_id).distinct()
            .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.vulnerability_group_id == VulnerabilityGroup.id)
            .where(VulnerabilityGroup.dedup_key == any_(part))
        ):
            hosts_by_key.setdefault(key, set()).add(host_id)
    catalog = TelecomCatalog(get_telecom_profile(db))
    norm_before, norm_after = normalized_rules(rules_before), normalized_rules(rules_after)
    fields = {**rules_before, **rules_after}
    every_host = sorted({h for hs in hosts_by_key.values() for h in hs})
    rating: dict = {}
    for start in range(0, len(every_host), 20000):
        part = bindparam("hosts", every_host[start:start + 20000], type_=ARRAY(PG_UUID(as_uuid=True)))
        for host_id, label, node_type, custom, oem, support_org, lob in db.execute(
            select(HostAsset.id, HostAsset.criticality, HostAsset.node_type, HostAsset.custom_fields,
                   HostAsset.oem, HostAsset.support_org, HostAsset.lob).where(HostAsset.id == any_(part))
        ):
            values = _host_rule_values(fields, node_type, custom, {"oem": oem, "support_org": support_org, "lob": lob})
            rating[host_id] = (_host_candidate(label, node_type, values, norm_before, catalog),
                               _host_candidate(label, node_type, values, norm_after, catalog))

    def best(cands) -> tuple:
        # The winning (value, precedence) and every distinct rating that reaches it: when two
        # ratings tie, which one the scorer quotes depends on host order, so a key counts as
        # changed whenever the tied set differs.
        cands = [c for c in cands if c is not None]
        if not cands:
            return ()
        top = max((c[0], _SOURCE_PRECEDENCE[c[1]]) for c in cands)
        return top, frozenset((c[1], c[2]) for c in cands if (c[0], _SOURCE_PRECEDENCE[c[1]]) == top)

    changed = set()
    for key, hosts in hosts_by_key.items():
        pairs = [rating[h] for h in hosts if h in rating]
        if best(p[0] for p in pairs) != best(p[1] for p in pairs):
            changed.add(key)
    return changed


def _background_jobs_disabled() -> bool:
    import os

    return os.environ.get("DISABLE_BACKGROUND_JOBS", "").lower() in ("1", "true", "yes")


def rescore_keys_soon(db: Session, keys: set[str], *, label: str) -> dict:
    """Rescores these dedup keys after a settings save: inline (the answer already carries the
    new scores) for up to RESCORE_INLINE_MAX keys or with background jobs off, else in the
    coalescing background worker. Returns {vulnerabilities, background}."""
    out = {"vulnerabilities": len(keys), "background": False}
    if not keys:
        return out
    if len(keys) <= RESCORE_INLINE_MAX or _background_jobs_disabled():
        rescore_affected(db, dedup_keys=keys, enrich=False, label=label)
        return out
    queue_rescore(set(keys), label=label)
    out["background"] = True
    return out


def dedup_keys_for_sop_match(db: Session, match_type: str | None, match_value: str | None) -> set[str]:
    """The dedup keys an SOP rule definition (match_type, match_value) can match - a superset of
    what sop_matcher picks (it reads one group's name/product per key), resolved in SQL."""
    from sqlalchemy import select

    value = (match_value or "").strip()
    if not value or not match_type:
        return set()
    if match_type == "cve":
        return dedup_keys_for_cves(db, {value})
    if match_type == "plugin_id":
        stmt = (
            select(VulnerabilityGroup.dedup_key).distinct()
            .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.vulnerability_group_id == VulnerabilityGroup.id)
            .join(NormalizedFinding, NormalizedFinding.id == VulnerabilityGroupInstance.normalized_finding_id)
            .join(RawFinding, RawFinding.id == NormalizedFinding.raw_finding_id)
            .where(RawFinding.plugin_id == value)
        )
    elif match_type == "vulnerability_name_contains":
        escaped = value.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        stmt = select(VulnerabilityGroup.dedup_key).distinct().where(
            func.lower(VulnerabilityGroup.vulnerability_name).like(f"%{escaped}%", escape="\\"))
    elif match_type == "cpe_product":
        stmt = select(VulnerabilityGroup.dedup_key).distinct().where(
            func.lower(VulnerabilityGroup.software_product) == value.lower())
    else:
        return set()
    return {r[0] for r in db.execute(stmt)}


def rescore_after_sop_change(db: Session, before: dict | None, after: dict | None,
                             rule_id=None, extra_keys=()) -> dict:
    """An SOP rule was added, edited or deleted: rescore the vulnerabilities its old or new
    definition can match, plus those it is recorded on (sop_rule_id). Rule changes used to
    take effect only at the next Re-prioritize."""
    keys: set[str] = set(extra_keys)
    for definition in (before, after):
        if definition:
            keys |= dedup_keys_for_sop_match(db, definition.get("match_type"), definition.get("match_value"))
    if rule_id is not None:
        keys |= {r[0] for r in db.query(VulnerabilityGroup.dedup_key).filter(
            VulnerabilityGroup.sop_rule_id == rule_id).distinct()}
    return rescore_keys_soon(db, keys, label="Rescoring after an SOP rule change")


# One background rescore worker for settings saves. Saves made while it runs are merged into
# ONE follow-up run (five criticality edits in a row used to start five overlapping threads
# scoring the same vulnerabilities); a pending full rescore swallows any pending key set.
_rescore_lock = threading.Lock()
_rescore_pending_keys: set[str] = set()
_rescore_pending_all = False
_rescore_pending_label = ""
_rescore_running = False
_rescore_idle = threading.Event()
_rescore_idle.set()


def queue_rescore(keys: set[str] | None, *, label: str) -> None:
    """Background, coalesced rescore: keys=None means every vulnerability."""
    global _rescore_pending_all, _rescore_pending_label, _rescore_running
    with _rescore_lock:
        if keys is None:
            _rescore_pending_all = True
        else:
            _rescore_pending_keys.update(keys)
        _rescore_pending_label = label
        _rescore_idle.clear()
        if _rescore_running:
            return
        _rescore_running = True

    def run():
        global _rescore_pending_all, _rescore_running
        from app.db.session import SessionLocal

        while True:
            with _rescore_lock:
                everything, keys_now, label_now = _rescore_pending_all, set(_rescore_pending_keys), _rescore_pending_label
                _rescore_pending_all = False
                _rescore_pending_keys.clear()
                if not everything and not keys_now:
                    _rescore_running = False
                    _rescore_idle.set()
                    return
            work = SessionLocal()
            try:
                # An admin's save: scored as a background job (GET /api/jobs shows it).
                from app.jobs import start_job
                from app.prioritization.runs import KIND, score_keys_in_job

                def job_work(ctx, everything=everything, keys_now=keys_now, label_now=label_now):
                    keys = keys_now
                    if everything:
                        keys = {r[0] for r in ctx.db.query(VulnerabilityGroup.dedup_key).distinct()}
                    ctx.session_factory = SessionLocal
                    return score_keys_in_job(ctx, keys, label_now, enrich=False)

                try:
                    start_job(work, KIND, label_now, job_work, inline=True)
                except Exception:  # noqa: BLE001 - the job's own failures are caught inside it
                    # No job row (the jobs table unreachable): score all the same, unrecorded.
                    logger.warning("Rescore (%s) runs without a job row", label_now, exc_info=True)
                    try:
                        work.rollback()
                    except Exception:  # noqa: BLE001
                        pass
                    if everything:
                        keys_now = {r[0] for r in work.query(VulnerabilityGroup.dedup_key).distinct()}
                    prioritize_dedup_keys(work, keys_now, session_factory=SessionLocal, label=label_now,
                                          enrich=False)
            except Exception:  # noqa: BLE001 - the next save or scheduled run catches up
                logger.exception("Background rescore (%s) failed", label_now)
            finally:
                work.close()

    threading.Thread(target=run, name="settings-rescore", daemon=True).start()


def wait_for_settings_rescore(timeout: float | None = None) -> bool:
    """Blocks until the background settings rescore is idle (tests, benchmarks)."""
    return _rescore_idle.wait(timeout)


def rescore_after_settings_change(db: Session, label: str = "Rescoring after a scoring settings change") -> dict:
    """A save that can move any score (weights, bucket thresholds, priority tiers): every
    vulnerability is rescored - inline for a small estate or with background jobs off, else in
    the coalescing background worker. Unchanged scores are not rewritten."""
    keys = db.query(func.count(func.distinct(VulnerabilityGroup.dedup_key))).scalar() or 0
    if keys == 0:
        return {"vulnerabilities": 0, "background": False}
    if keys <= RESCORE_INLINE_MAX or _background_jobs_disabled():
        stats = rescore_all(db, label=label)
        return {"vulnerabilities": keys, "background": False, "changed": stats.get("groups_written", 0)}
    queue_rescore(None, label=label)
    return {"vulnerabilities": keys, "background": True}


_enrich_lock = threading.Lock()
# Keys asked for while a run was going: several uploads in a row queue here and are looked
# up together in one follow-up run, instead of one run per upload or being dropped.
_enrich_pending: set[str] = set()
_enrich_running = False


def start_public_enrichment(dedup_keys: set[str], session_factory) -> None:
    """Background: per-CVE public PoC lookups for these vulnerabilities' CVEs, then a rescore
    of those whose evidence changed. One run at a time; keys that arrive meanwhile are merged
    into one follow-up run. A no-op when every CVE is cached."""
    global _enrich_running
    from app import net_guard

    if net_guard.offline():
        return  # PUBLIC_INTEL_OFFLINE: nothing to look up
    with _enrich_lock:
        _enrich_pending.update(dedup_keys)
        if _enrich_running:
            return  # the running worker takes these after its current batch
        _enrich_running = True

    def run():
        global _enrich_running
        while True:
            with _enrich_lock:
                keys = set(_enrich_pending)
                _enrich_pending.clear()
                if not keys:
                    _enrich_running = False
                    return
            try:
                enrich_public_intel(keys, session_factory)
            except Exception:  # noqa: BLE001
                logger.exception("Public intel enrichment failed")
    threading.Thread(target=run, name="public-enrichment", daemon=True).start()


def enrichment_queue() -> dict:
    """{running, queued}: for the progress indicator."""
    with _enrich_lock:
        return {"running": _enrich_running, "queued": len(_enrich_pending)}


def enrich_public_intel(dedup_keys: set[str], session_factory, chunk: int = 25, workers: int = 8) -> int:
    """Looks up uncached CVEs in the per-CVE public sources, 16 chunks in parallel, then
    rescores the vulnerabilities whose exploit evidence changed. Returns keys rescored."""
    db = session_factory()
    try:
        cves: set[str] = set()
        for (cve_list,) in db.query(VulnerabilityGroup.cve_list).filter(VulnerabilityGroup.dedup_key.in_(list(dedup_keys))):
            cves.update(c.upper() for c in (cve_list or []))
        if not cves:
            return 0
        ordered = sorted(cves)
        before = {c: set(i.exploit_sources) for c, i in get_exploit_intel(db, ordered, fetch_missing=False).items()}
    finally:
        db.close()

    writer = _ProgressWriter(session_factory, "Checking public exploit sources", len(ordered))
    after: dict[str, set] = {}
    done = 0

    def work(part: list[str]) -> dict[str, set]:
        s = session_factory()
        try:
            return {c: set(i.exploit_sources) for c, i in get_exploit_intel(s, part, fetch_missing=True).items()}
        finally:
            s.close()

    parts = [ordered[i:i + chunk] for i in range(0, len(ordered), chunk)]
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="enrich") as pool:
        for result in pool.map(work, parts):
            after.update(result)
            done += len(result)
            writer.write(done)
    # NVD last: rate-limited, so a bounded batch per run; later runs fill the rest.
    db = session_factory()
    try:
        writer.write(done, phase="NVD details (rate-limited)", force=True)
        get_cve_enrichment(db, ordered, fetch_missing=True, max_fetch=200)
        nvd_after = {c: set(i.exploit_sources) for c, i in get_exploit_intel(db, ordered, fetch_missing=False).items()}
        for c, srcs in nvd_after.items():
            after[c] = after.get(c, set()) | srcs
    except Exception:  # noqa: BLE001
        logger.exception("NVD enrichment failed; continuing without it")
    finally:
        db.close()
    writer.write(done, status="complete", phase="Done", force=True)

    changed = {c for c in ordered if after.get(c, set()) != before.get(c, set())}
    if not changed:
        return 0
    db = session_factory()
    try:
        keys = {
            key for key, cve_list in db.query(VulnerabilityGroup.dedup_key, VulnerabilityGroup.cve_list)
            .filter(VulnerabilityGroup.dedup_key.in_(list(dedup_keys)))
            if any((c or "").upper() in changed for c in (cve_list or []))
        }
        if keys:
            from app.prioritization.queue import auto_enabled, queue_keys

            if not auto_enabled(db):
                queue_keys(db, keys)  # manual prioritization: new evidence waits for the next run
            else:
                prioritize_dedup_keys(db, keys, session_factory=session_factory,
                                      label="Rescoring with new exploit evidence", enrich=False)
        return len(keys)
    finally:
        db.close()
