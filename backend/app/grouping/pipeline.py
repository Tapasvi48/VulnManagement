"""Rolls per-host NormalizedFindings into deduplicated VulnerabilityGroup rows.

dedup_key = vulnerability_name + the terms of the LOB's dedup rule (app/grouping/rules.py:
an AND of OR-fallback terms over inventory / scan fields, one rule per LOB with a default,
app/settings_store.py::get_dedup_rules). Without saved rules the default rule is the old
global dedup_fields list (default node_type+OEM - the original hardcoded spec), which gives
the same keys it always did. Fields can be the built-ins (node_type/oem_vendor/
software_product/domain_name), the inventory template fields, any admin-defined custom
template field (HostAsset.custom_fields, populated by inventory match) or an extra inventory
column (attr:<header>, HostAsset.inventory_attributes). group_key = dedup_key + "::" +
lob, where lob is the LOB the scan was uploaded into (scan_import.lob_id). The same
vulnerability seen under two LOBs becomes two groups, each with its own owner/status, which is
what makes the "same vulnerability, conflicting status across owners" view in the
vulnerabilities API possible (compare groups sharing a dedup_key).
"""

import uuid

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.settings_store import get_dedup_fields
from app.db.lob_scope import unscoped_fn
from app.ingestion.ids import uuid7

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _in_ids(column, ids):
    """`column = ANY(:ids)` with the ids as one array parameter. An IN list of thousands of
    placeholders is a query text the driver re-parses on every call - seconds per regroup."""
    from sqlalchemy import any_, bindparam
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    return column == any_(bindparam(None, list(ids), type_=ARRAY(PG_UUID(as_uuid=True))))


def _norm(value: str | None, default: str) -> str:
    if value is None:
        return default
    stripped = value.strip().lower()
    return stripped or default


def compute_dedup_key(
    *,
    vulnerability_name: str,
    node_type: str | None,
    oem_vendor: str | None,
    software_product: str | None,
    host_id: uuid.UUID | None = None,
    host_custom_fields: dict | None,
    dedup_fields: list[str] | None = None,
    rule: dict | None = None,
    host_fqdn: str | None = None,
    inventory_attributes: dict | None = None,
) -> str:
    """dedup identity = vulnerability_name + the rule's terms (app/grouping/rules.py).

    `rule` is a dedup rule ({"terms": [[field, ...], ...]}); the older `dedup_fields` list is
    the rule with one single-field term per field. Terms are processed in a fixed (sorted)
    order regardless of how they're stored in settings, so the key is deterministic.

    When no field of a term has a value (no inventory match yet, or no OEM could be read from
    the scan - the usual case for CSV exports), the segment is a shared "-": the same plugin on
    several unclassified hosts is ONE vulnerability, which is what deduplication is for. Once
    the field is populated, regroup_lob / regroup_hosts split the group by the real value.
    """
    from app.grouping.rules import KeyBuilder, rule_from_fields

    builder = KeyBuilder(rule if rule is not None else rule_from_fields(dedup_fields or []))
    sig = builder.host_signature(node_type=node_type, custom=host_custom_fields, host_fqdn=host_fqdn,
                                 attributes=inventory_attributes)
    return builder.key(vulnerability_name, sig, oem_vendor, software_product)


class RuleBook:
    """The dedup rule of every LOB (by name, as groups carry it), built once per run."""

    def __init__(self, default: dict, per_lob: dict, lob_names: dict):
        from app.grouping.rules import KeyBuilder

        self.default = KeyBuilder(default)
        self._by_id = {str(k): KeyBuilder(v) for k, v in (per_lob or {}).items()}
        self._names = lob_names  # name -> id (text)
        self._cache: dict = {}

    def for_lob_id(self, lob_id):
        return self._by_id.get(str(lob_id), self.default) if lob_id is not None else self.default

    def for_lob_name(self, name):
        hit = self._cache.get(name)
        if hit is None:
            lob_id = self._names.get(name)
            hit = self._cache[name] = self.for_lob_id(lob_id) if lob_id is not None else self.default
        return hit


def rulebook(db: Session) -> RuleBook:
    """Every LOB's dedup rule. With no rules saved yet, the default is the old dedup_fields
    setting (read through this module's get_dedup_fields)."""
    from app.grouping.rules import rule_from_fields
    from app.settings_store import get_dedup_rules, get_stored_dedup_rules

    if get_stored_dedup_rules(db) is None:
        default, per_lob = rule_from_fields(get_dedup_fields(db)), {}
    else:
        rules = get_dedup_rules(db)
        default, per_lob = rules["default"], rules["per_lob"]
    names = {name: str(lob_id) for lob_id, name in db.query(LineOfBusiness.id, LineOfBusiness.name)} if per_lob else {}
    return RuleBook(default, per_lob, names)


def effective_rule(db: Session, lob_id) -> dict:
    return rulebook(db).for_lob_id(lob_id).rule


def mark_rule_applied(db: Session, lob_id) -> None:
    """Records that this LOB's groups are built with its current rule (it is not stale)."""
    from app.settings_store import get_dedup_rules_applied, set_dedup_rules_applied

    if lob_id is None:
        return
    sig = rulebook(db).for_lob_id(lob_id).signature
    applied = get_dedup_rules_applied(db)
    if applied.get(str(lob_id)) != sig:
        applied[str(lob_id)] = sig
        set_dedup_rules_applied(db, applied)


def compute_group_key(dedup_key: str, lob: str | None) -> str:
    return f"{dedup_key}::{_norm(lob, 'unassigned')}"


def _resolve_scan_lob(db: Session, scan_import_id: uuid.UUID) -> str | None:
    """The LOB a scan was uploaded into, used as the LOB for all of its groups."""
    scan = db.get(ScanImport, scan_import_id)
    if scan is None or scan.lob_id is None:
        return None
    lob = db.get(LineOfBusiness, scan.lob_id)
    return lob.name if lob is not None else None


# Fields a person (or the follow-up sweep) set on a vulnerability. Carried to its successor
# when a regroup changes its identity, so status, vendor follow-up and notes are not lost.
_TRACKING_FIELDS = (
    "solution_status", "resolved_at", "closed_reason", "vendor_name", "vendor_case_ref",
    "next_followup_at", "last_followup_at", "followup_count", "remediation",
    "remediation_generated_at",
)
# The last scoring result, carried so a regrouped vulnerability is not "unscored" until the
# next rescore.
_SCORE_FIELDS = (
    "priority_bucket", "priority_source", "priority_rationale", "risk_score", "score_breakdown",
    "tags", "exploit_sources", "exploit_links", "epss_score", "is_kev", "cwe_ids",
    "sop_rule_id", "ai_rank", "ai_rank_rationale",
)


@unscoped_fn
def regroup_lob(db: Session, lob_id: uuid.UUID | None, on_progress=None, on_batch=None) -> set[str]:
    """Re-derive one LOB's vulnerability groups (or the pre-LOB "Unassigned" bucket) from its
    scans - after an inventory match changed node types, after a scan was deleted, or after
    the dedup fields changed.

    In place, not delete-and-recreate. A group whose identity (group_key) is unchanged keeps
    its row - and with it its status, deadline history, vendor follow-up, event log and
    remediation tickets. A group whose identity changed (typically "Unclassified" becoming a
    real node type once the inventory is applied) hands that history to its successor when
    its findings all moved to one group; a group none of whose findings remain is deleted.
    Per-host open/fixed state is then replayed (app/remediation/lifecycle.py), so first-seen
    dates come from the scans themselves and deadlines do not restart. Returns touched
    dedup_keys.

    `on_progress(stage, done, total)` reports the run (findings grouped of the LOB's
    findings, then the hand-over and lifecycle stages); `on_batch()` is called between batches
    (a job's cancel check raises there, before anything of the regroup is committed beyond
    the unlinking, which a rerun repairs).
    """
    # The LOB's groups stay loaded across this function's commits: re-reading each one after
    # every commit (to check whether it is still used, a query per group) was most of a
    # regroup's time when the groups kept their identity.
    keep = db.expire_on_commit
    db.expire_on_commit = False
    try:
        return _regroup_lob(db, lob_id, on_progress, on_batch)
    finally:
        db.expire_on_commit = keep


def _regroup_lob(db: Session, lob_id: uuid.UUID | None, on_progress=None, on_batch=None) -> set[str]:
    if lob_id is None:
        lob_name = "Unassigned"
        scan_ids = [
            row[0] for row in db.query(ScanImport.id).filter(ScanImport.lob_id.is_(None)).all()
        ]
    else:
        lob = db.get(LineOfBusiness, lob_id)
        if lob is None:
            return set()
        lob_name = lob.name
        scan_ids = [
            row[0]
            for row in db.query(ScanImport.id).filter(ScanImport.lob_id == lob_id).all()
        ]

    old_groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.lob == lob_name).all()
    old_ids = [g.id for g in old_groups]
    finding_to_old: dict = {}
    if old_ids:
        for finding_id, group_id in (
            db.query(VulnerabilityGroupInstance.normalized_finding_id,
                     VulnerabilityGroupInstance.vulnerability_group_id)
            .filter(_in_ids(VulnerabilityGroupInstance.vulnerability_group_id, old_ids))
            .all()
        ):
            finding_to_old[finding_id] = group_id
        db.query(VulnerabilityGroupInstance).filter(
            _in_ids(VulnerabilityGroupInstance.vulnerability_group_id, old_ids)
        ).delete(synchronize_session=False)
        # Aggregates are rebuilt from the findings that remain, so a deleted scan's worse
        # severity or extra CVEs do not linger.
        for group in old_groups:
            group.max_severity = "info"
            group.max_cvss_v3 = None
            group.max_cvss_v2 = None
            group.cve_list = []
            group.host_count = 0
        db.commit()

    touched: set[str] = set()
    total = 0
    if on_progress is not None and scan_ids:
        total = int(db.query(func.coalesce(func.sum(ScanImport.finding_count), 0))
                    .filter(_in_ids(ScanImport.id, scan_ids)).scalar() or 0)
        on_progress("grouping", 0, total)
    base = 0
    for scan_id in scan_ids:
        def grouped(rows: int, _vulns: int, _base=base) -> None:
            if on_progress is not None:
                on_progress("grouping", min(total, _base + rows) if total else _base + rows, total)

        before = base
        touched |= group_scan_findings(db, scan_id, count_hosts=False, on_batch=on_batch,  # refresh_lob counts below
                                       on_progress=grouped if on_progress is not None else None)
        if on_progress is not None:
            base = before + int(db.query(ScanImport.finding_count).filter(ScanImport.id == scan_id).scalar() or 0)
            on_progress("grouping", min(base, total) if total else base, total)

    if old_ids:
        # Where each finding landed now - one join, not an IN list of every finding id.
        new_of: dict = dict(
            db.query(VulnerabilityGroupInstance.normalized_finding_id,
                     VulnerabilityGroupInstance.vulnerability_group_id)
            .join(VulnerabilityGroup, VulnerabilityGroup.id == VulnerabilityGroupInstance.vulnerability_group_id)
            .filter(VulnerabilityGroup.lob == lob_name)
            .all()
        )
        if on_progress is not None:
            on_progress("handing over history", 0, 0)
        _hand_over(db, old_groups, finding_to_old, new_of)
        db.commit()

    from app.remediation.lifecycle import refresh_lob

    if on_progress is not None:
        on_progress("lifecycle", 0, 0)
    refresh_lob(db, lob_name)
    mark_rule_applied(db, lob_id)
    return touched


def _hand_over(db: Session, old_groups: list, finding_to_old: dict, new_of: dict) -> None:
    """Old groups none of whose findings remain: deleted, handing their history (status,
    deadlines, events, tickets) to the one group all their findings moved to, if one.

    Set-based: the successors and the tickets are read in one query each, the events move in
    one UPDATE and the groups go in one DELETE per 5,000 (a delete through the ORM loaded
    each group's instances and cost a few statements per group - thousands per regroup)."""
    from sqlalchemy import bindparam, text
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    from app.models.remediation import RemediationTicket

    old_ids = [g.id for g in old_groups]
    if not old_ids:
        return
    findings_of_old: dict = {}
    for finding_id, group_id in finding_to_old.items():
        findings_of_old.setdefault(group_id, []).append(finding_id)
    still_used: set = set()
    for start in range(0, len(old_ids), 20000):
        still_used.update(
            row[0]
            for row in db.query(VulnerabilityGroupInstance.vulnerability_group_id)
            .filter(_in_ids(VulnerabilityGroupInstance.vulnerability_group_id, old_ids[start:start + 20000]))
            .distinct()
        )
    gone = [old for old in old_groups if old.id not in still_used]
    if not gone:
        return
    successor_of: dict = {}
    for old in gone:
        successors = {new_of[f] for f in findings_of_old.get(old.id, ()) if f in new_of}
        if len(successors) == 1:
            new_id = successors.pop()
            if new_id != old.id:
                successor_of[old.id] = new_id

    db.flush()
    if successor_of:
        uuids = ARRAY(PG_UUID(as_uuid=True))
        # Status, deadlines and follow-up (when the successor's status is the same or not
        # set yet) and the last score (when the successor has none) come from the old group,
        # in two UPDATEs. Where several old groups hand over to one, the last one counts, as
        # it did when they were copied one by one.
        source_of: dict = {}
        for old in gone:
            if old.id in successor_of:
                source_of[successor_of[old.id]] = old.id
        pairs = {"olds": list(source_of.values()), "news": list(source_of)}
        mapping = (
            "FROM unnest(:olds, :news) AS m(old_id, new_id) JOIN vulnerability_group o ON o.id = m.old_id "
            "WHERE n.id = m.new_id"
        )
        for fields, condition in (
            (_TRACKING_FIELDS, " AND (n.solution_status = o.solution_status OR n.solution_status IS NULL "
                               "OR n.solution_status = 'solution_not_available')"),
            (_SCORE_FIELDS, " AND coalesce(n.priority_bucket, '') = ''"),
        ):
            sets = ", ".join(f"{f} = o.{f}" for f in fields)
            db.execute(
                text(f"UPDATE vulnerability_group n SET {sets}, last_seen_at = now() {mapping}{condition}")
                .bindparams(bindparam("olds", type_=uuids), bindparam("news", type_=uuids)),
                pairs,
            )
        for obj in list(db.identity_map.values()):
            if isinstance(obj, VulnerabilityGroup) and obj.id in source_of:
                db.expire(obj)
        movers = list(successor_of)
        tickets_of: dict = {}
        taken: dict = {}
        for start in range(0, len(movers), 5000):
            for ticket in db.query(RemediationTicket).filter(
                _in_ids(RemediationTicket.vulnerability_group_id, movers[start:start + 5000])
            ):
                tickets_of.setdefault(ticket.vulnerability_group_id, []).append(ticket)
        targets = list(set(successor_of.values()))
        for start in range(0, len(targets), 5000):
            for group_id, contact_id in db.query(RemediationTicket.vulnerability_group_id, RemediationTicket.contact_id).filter(
                _in_ids(RemediationTicket.vulnerability_group_id, targets[start:start + 5000])
            ):
                taken.setdefault(group_id, set()).add(contact_id)
        for old in gone:
            new_id = successor_of.get(old.id)
            if new_id is None:
                continue
            # A ticket moves unless the successor already has one for that contact (as it
            # stood before this group's tickets moved).
            already = set(taken.get(new_id, ()))
            for ticket in tickets_of.get(old.id, ()):
                if ticket.contact_id not in already:
                    ticket.vulnerability_group_id = new_id
                    taken.setdefault(new_id, set()).add(ticket.contact_id)
        db.flush()
        olds = list(successor_of)
        db.execute(
            text(
                "UPDATE vuln_event e SET vulnerability_group_id = m.new_id "
                "FROM unnest(:olds, :news) AS m(old_id, new_id) WHERE e.vulnerability_group_id = m.old_id"
            ).bindparams(bindparam("olds", type_=ARRAY(PG_UUID(as_uuid=True))),
                         bindparam("news", type_=ARRAY(PG_UUID(as_uuid=True)))),
            {"olds": olds, "news": [successor_of[o] for o in olds]},
        )
    # The groups themselves (their remaining tickets, events and links cascade in the
    # database, as they did when the ORM deleted them).
    gone_ids = [old.id for old in gone]
    gone_set = set(gone_ids)
    for start in range(0, len(gone_ids), 5000):
        db.execute(
            text("DELETE FROM vulnerability_group WHERE id = ANY(:ids)").bindparams(
                bindparam("ids", type_=ARRAY(PG_UUID(as_uuid=True)))),
            {"ids": gone_ids[start:start + 5000]},
        )
    for old in gone:
        if old in db:
            db.expunge(old)
    if successor_of:
        for tickets in tickets_of.values():
            for ticket in tickets:
                if ticket.vulnerability_group_id in gone_set and ticket in db:
                    db.expunge(ticket)  # cascaded away with its group
    from app import cache

    cache.mark_dirty(db, "data")


def regroup_hosts(db: Session, lob_id: uuid.UUID | None, host_ids, on_progress=None) -> set[str]:
    """regroup_lob for a few hosts: after an inventory changed these hosts' node type or
    template fields, move only THEIR findings of this LOB to the groups they belong in now.

    The rest of the LOB is left as it is - a full regroup would rebuild it to the same
    result. The groups the hosts leave get their severity, CVSS, CVEs and host count
    recomputed from the findings that remain (or are deleted, handing their history to the
    one group their findings all moved to - as regroup_lob does), the groups they join merge
    the findings in, and the per-host lifecycle is replayed for these hosts only. Returns the
    dedup_keys of every group they left or joined.

    A LOB-less inventory (the "Unassigned" bucket, whose groups take the host's own LOB)
    falls back to the full regroup.

    `on_progress(stage, done, total)` reports the run (scans of the LOB grouped, then the
    aggregates, hand-over and lifecycle stages)."""
    host_ids = list(dict.fromkeys(host_ids or ()))
    if not host_ids:
        return set()
    if lob_id is None:
        return regroup_lob(db, lob_id, on_progress=on_progress)
    keep = db.expire_on_commit
    db.expire_on_commit = False
    try:
        return _regroup_hosts(db, lob_id, host_ids, on_progress)
    finally:
        db.expire_on_commit = keep


def _regroup_hosts(db: Session, lob_id: uuid.UUID, host_ids: list, on_progress=None) -> set[str]:
    import logging
    import time

    from sqlalchemy import any_, bindparam, func
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    from app.remediation.lifecycle import refresh_hosts

    lob = db.get(LineOfBusiness, lob_id)
    if lob is None:
        return set()
    lob_name = lob.name
    VGI = VulnerabilityGroupInstance
    G = VulnerabilityGroup
    hosts = bindparam("hosts", host_ids, type_=ARRAY(PG_UUID(as_uuid=True)))

    from sqlalchemy import text

    t0 = time.perf_counter()
    times: dict[str, float] = {}

    def mark(name: str) -> None:
        nonlocal t0
        now = time.perf_counter()
        times[name] = round(now - t0, 2)
        t0 = now

    def report(stage: str, done: int = 0, total: int = 0) -> None:
        if on_progress is not None:
            on_progress(stage, done, total)

    # The hosts' findings leave their groups: one DELETE ... RETURNING (it used to read every
    # placement, then delete them by id 20,000 at a time). Kept: which group each finding was
    # in, to hand a group's history to the one group all its findings move to.
    db.flush()
    finding_to_old: dict = {}
    for finding_id, group_id in db.execute(
        text(
            "DELETE FROM vulnerability_group_instance i USING vulnerability_group g "
            "WHERE g.id = i.vulnerability_group_id AND g.lob = :lob AND i.host_asset_id = ANY(:hosts) "
            "RETURNING i.normalized_finding_id, i.vulnerability_group_id"
        ).bindparams(hosts),
        {"lob": lob_name},
    ):
        finding_to_old[finding_id] = group_id
    old_ids = list(set(finding_to_old.values()))
    touched_keys: set[str] = set()
    group_keys: set[str] = set()
    for start in range(0, len(old_ids), 20000):
        for group_key, dedup_key in db.query(G.group_key, G.dedup_key).filter(_in_ids(G.id, old_ids[start:start + 20000])):
            group_keys.add(group_key)
            touched_keys.add(dedup_key)
    if finding_to_old:
        from app import cache

        cache.mark_dirty(db, "data")
    db.commit()
    mark("unlink")

    scan_ids = [r[0] for r in db.query(ScanImport.id).filter(ScanImport.lob_id == lob_id)]
    report("grouping", 0, len(scan_ids))
    for n, scan_id in enumerate(scan_ids, 1):
        touched_keys |= group_scan_findings(db, scan_id, host_ids=host_ids, count_hosts=False)  # refresh_hosts counts
        report("grouping", n, len(scan_ids))
    mark("group")
    report("aggregates")

    # The groups the hosts left: their aggregates from the findings that remain (a group
    # they also joined is recomputed too - merging only ever raises them).
    old_groups = db.query(G).filter(_in_ids(G.id, old_ids)).all() if old_ids else []
    if old_groups:
        sev: dict = {}
        cvss: dict = {}
        counts: dict = {}
        cves: dict = {}
        for start in range(0, len(old_ids), 5000):
            part = old_ids[start:start + 5000]
            base = (
                db.query(VGI.vulnerability_group_id)
                .join(NormalizedFinding, NormalizedFinding.id == VGI.normalized_finding_id)
                .join(RawFinding, RawFinding.id == NormalizedFinding.raw_finding_id)
                .filter(_in_ids(VGI.vulnerability_group_id, part))
            )
            for gid, severity in base.with_entities(VGI.vulnerability_group_id, NormalizedFinding.normalized_severity).distinct():
                if _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(sev.get(gid), 0):
                    sev[gid] = severity
            for gid, v3, v2, n in base.with_entities(
                VGI.vulnerability_group_id, func.max(RawFinding.cvss_v3_score), func.max(RawFinding.cvss_v2_score),
                func.count(func.distinct(VGI.host_asset_id)),
            ).group_by(VGI.vulnerability_group_id):
                cvss[gid] = (v3, v2)
                counts[gid] = n
            for gid, cve in base.with_entities(
                VGI.vulnerability_group_id, func.unnest(RawFinding.cve_list).label("cve")
            ).distinct():
                cves.setdefault(gid, set()).add(cve)
        for group in old_groups:
            if group.id not in cvss:
                continue  # none of its findings remain: handed over / deleted below
            group.max_severity = sev.get(group.id) or "info"
            group.max_cvss_v3, group.max_cvss_v2 = cvss[group.id]
            group.cve_list = sorted(cves.get(group.id, ()))
            group.host_count = counts[group.id]

    mark("aggregates")
    report("handing over history")
    # Where the findings are now, and the groups the hosts are in now.
    new_of: dict = {}
    new_group_ids: set = set()
    for finding_id, group_id in db.query(VGI.normalized_finding_id, VGI.vulnerability_group_id).join(
        G, G.id == VGI.vulnerability_group_id
    ).filter(VGI.host_asset_id == any_(hosts), G.lob == lob_name).yield_per(50000):
        new_of[finding_id] = group_id
        new_group_ids.add(group_id)
    new_group_ids = list(new_group_ids)
    for start in range(0, len(new_group_ids), 20000):
        for group_key, dedup_key in db.query(G.group_key, G.dedup_key).filter(
            _in_ids(G.id, new_group_ids[start:start + 20000])
        ):
            group_keys.add(group_key)
            touched_keys.add(dedup_key)
    if old_groups:
        _hand_over(db, old_groups, finding_to_old, new_of)
    db.commit()
    mark("hand_over")

    report("lifecycle")
    refresh_hosts(db, lob_name, host_ids, group_keys)
    mark("lifecycle")
    logging.getLogger(__name__).info("Regrouped %d host(s) of %s: %s", len(host_ids), lob_name, times)
    return touched_keys


def rebuild_all_groups(db: Session) -> set[str]:
    """Rebuild every LOB's groups platform-wide - used when the dedup_fields setting changes.

    Same destructive-rebuild trade-off as regroup_lob (manual status edits are lost), just
    applied to every LOB instead of one, since dedup_fields is a global setting. Callers are
    expected to gate this behind an explicit admin action (e.g. a "Rebuild groups" button),
    not run it automatically.
    """
    lob_ids = [row[0] for row in db.query(LineOfBusiness.id).all()]
    touched: set[str] = set()
    for lob_id in lob_ids:
        touched |= regroup_lob(db, lob_id)
    return touched


# Findings read and instances written per round trip while grouping a scan.
GROUPING_BATCH = 20000


def group_scan_findings(
    db: Session, scan_import_id: uuid.UUID, changed: set[str] | None = None, on_batch=None,
    on_progress=None,
    host_ids: list | None = None,
    count_hosts: bool = True,
) -> set[str]:
    """Group every NormalizedFinding produced by one scan import into VulnerabilityGroups.

    Streamed, for scans of lakhs of findings: the scan's hosts are read once; its findings
    are read GROUPING_BATCH at a time (columns, not ORM objects) through a server-side
    cursor; each batch's groups are looked up in one query, built or merged in memory, and
    its instances written with COPY; host counts come from one aggregate per 2,000 groups.
    Memory is bounded by the batch and the number of distinct vulnerabilities, not by the
    size of the scan. (It used to issue a query per finding, then to hold every finding of
    the scan in memory at once.)

    Idempotent: findings that already have a VulnerabilityGroupInstance (e.g. a retried run)
    are skipped for creation but still contribute their dedup_key to the returned set, so
    callers can decide whether to recompute prioritization.

    `on_batch`, when given, is called after each batch (a job's cancel check raises there).

    `changed`, when given, receives the dedup_keys whose group this scan created or whose
    content (severity, CVSS, CVEs, template fields, owner) it changed - what a rescan needs to
    rescore besides the vulnerabilities whose open hosts changed.

    `host_ids`, when given, limits it to those hosts' findings (regroup_hosts).

    `count_hosts=False` leaves the groups' host counts to the lifecycle replay that follows.
    """
    from types import SimpleNamespace

    from sqlalchemy import String, any_, bindparam, func, select
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    scan_lob = _resolve_scan_lob(db, scan_import_id)
    book = rulebook(db)
    scan_builder = book.for_lob_name(scan_lob) if scan_lob else None
    VGI = VulnerabilityGroupInstance

    touched_dedup_keys: set[str] = set()
    only = bindparam("only_hosts", list(host_ids), type_=ARRAY(PG_UUID(as_uuid=True))) if host_ids is not None else None
    # The scan's hosts, once (a host carries ~50 findings; its columns were re-read per row).
    host_q = db.query(HostAsset.id, HostAsset.node_type, HostAsset.lob, HostAsset.owner, HostAsset.custom_fields,
                      HostAsset.host_fqdn, HostAsset.inventory_attributes)
    if only is not None:
        host_q = host_q.filter(HostAsset.id == any_(only))
    else:
        host_q = host_q.filter(
            HostAsset.id.in_(select(RawFinding.host_asset_id).where(RawFinding.scan_import_id == scan_import_id)))
    # Each host's part of the key (its values of the rule's host-side fields) is worked out
    # once here, under the rule of the LOB its groups go to (the scan's LOB; a pre-LOB scan
    # takes the host's own).
    hosts = {}
    for r in host_q:
        builder = scan_builder or book.for_lob_name(r[2])
        custom = r[4]
        # The domain name is a host column (host_fqdn), not a custom field; when it is a dedup
        # field the group's template fields carry it too, so grouping by domain shows it.
        if builder.by_domain and r[5] and not (custom or {}).get("domain_name"):
            custom = {**(custom or {}), "domain_name": r[5]}
        sig = builder.host_signature(node_type=r[1], custom=custom, host_fqdn=r[5], attributes=r[6])
        hosts[r[0]] = (r[1], r[2], r[3], custom, builder, sig)

    # Informational results (severity 0: scan information, service detection, OS
    # identification) are facts about the host, not vulnerabilities. They stay on the raw
    # findings and still prove the host was scanned (host_scan), but never become a
    # vulnerability to fix, count or chase. Read through a server-side cursor on the driver
    # (plain tuples): building an ORM result row per finding was a fifth of grouping's time.
    findings_sql = (
        "SELECT n.id, n.vulnerability_name, n.normalized_severity, n.oem_vendor, n.software_product, "
        "n.software_version, r.cvss_v3_score, r.cvss_v2_score, r.cve_list, r.host_asset_id, "
        "EXISTS (SELECT 1 FROM vulnerability_group_instance i WHERE i.normalized_finding_id = n.id) AS linked "
        "FROM normalized_finding n JOIN raw_finding r ON n.raw_finding_id = r.id "
        "WHERE r.scan_import_id = %(scan)s AND coalesce(lower(n.normalized_severity), '') <> 'info'"
        + (" AND r.host_asset_id = ANY(%(hosts)s)" if host_ids is not None else "")
    )
    findings_params = {"scan": scan_import_id, "hosts": list(host_ids) if host_ids is not None else None}

    # Groups as plain records, not ORM objects: building a VulnerabilityGroup per new group and
    # flushing it (an INSERT ... RETURNING per row, the statement re-parsed per batch) and an
    # attribute event per merged row was most of grouping's time once an inventory split a
    # LOB's vulnerabilities by node type (lakhs of groups). New groups are inserted with one
    # executemany per batch; changed ones are written once, at the end, in one UPDATE per
    # 5,000 rows (see _write_group_changes).
    db.flush()  # anything the caller has pending is visible to the reads below
    groups: dict[str, _Group] = {}
    missing: set[str] = set()  # group_keys known not to exist yet in the database
    key_cache: dict[tuple, tuple[str, str, str | None]] = {}
    touched_group_ids: set[uuid.UUID] = set()
    grouped_rows = 0
    driver = db.connection().connection.driver_connection
    reader = driver.cursor(name=f"grouping_{uuid.uuid4().hex}")
    reader.itersize = GROUPING_BATCH
    reader.execute(findings_sql, findings_params)
    while True:
        batch = reader.fetchmany(GROUPING_BATCH)
        if not batch:
            break
        grouped_rows += len(batch)
        keyed = []
        for row in batch:
            host = hosts.get(row[9])
            if host is None:
                continue  # no asset (the old inner join to host_asset left these out too)
            _node_type, host_lob, _owner, _custom, builder, sig = host
            # The scan's LOB is the source of truth; host.lob (set by inventory) is a
            # fallback for pre-LOB scans that never carried a lob_id.
            lob = scan_lob or host_lob
            ck = (row[1], row[3], row[4], lob, sig) if builder.uses_finding else (row[1], lob, sig)
            hit = key_cache.get(ck)
            if hit is None:
                dedup_key = builder.key(row[1], sig, row[3], row[4])
                hit = key_cache[ck] = (dedup_key, compute_group_key(dedup_key, lob), lob)
            keyed.append((hit, row, host))

        # Existing groups for this batch's keys, one query per 5,000 keys.
        unknown = sorted({k[0][1] for k in keyed if not k[1][10]} - groups.keys() - missing)
        for start in range(0, len(unknown), 5000):
            part = unknown[start:start + 5000]
            # One array parameter, not an IN list of 1,000 placeholders: the driver re-parses
            # a query text that long on every call (seconds per regroup of a large LOB).
            keys = bindparam("group_keys", part, type_=ARRAY(String))
            for r in db.execute(
                select(*_GROUP_COLUMNS).where(VulnerabilityGroup.group_key == any_(keys))
            ):
                groups[r.group_key] = _Group.loaded(r)
            missing.update(k for k in part if k not in groups)

        instances = []
        created: list[dict] = []
        pending: dict[str, list] = {}  # group_key -> [severity rank, severity, max v3, max v2, CVEs]
        for (dedup_key, group_key, lob), row, host in keyed:
            (nf_id, name, severity, oem, product, version, cvss3, cvss2, cves, host_id, is_linked) = row
            node_type, _host_lob, owner, custom = host[:4]
            touched_dedup_keys.add(dedup_key)
            if is_linked:
                continue
            group = groups.get(group_key)
            if group is None:
                group = groups[group_key] = _Group.new(
                    uuid7(), dedup_key, severity, cvss3, cvss2, list(dict.fromkeys(cves or [])), owner,
                    dict(custom or {}),
                )
                created.append({
                    "id": group.id, "dedup_key": dedup_key, "group_key": group_key,
                    "node_type": node_type or "Unclassified", "vulnerability_name": name, "oem_vendor": oem,
                    "software_product": product, "software_version": version, "lob": lob or "Unassigned",
                    "owner": owner, "max_severity": severity, "max_cvss_v3": cvss3, "max_cvss_v2": cvss2,
                    "cve_list": list(group.cves), "custom_fields": dict(group.custom), "host_count": 0,
                })
                missing.discard(group_key)
                if changed is not None:
                    changed.add(dedup_key)
            else:
                # Aggregated per batch in plain values and applied to the group once (below).
                agg = pending.get(group_key)
                if agg is None:
                    agg = pending[group_key] = [0, None, None, None, set()]
                rank = _SEVERITY_RANK.get(severity, 0)
                if rank > agg[0]:
                    agg[0], agg[1] = rank, severity
                if cvss3 is not None and (agg[2] is None or cvss3 > agg[2]):
                    agg[2] = cvss3
                if cvss2 is not None and (agg[3] is None or cvss2 > agg[3]):
                    agg[3] = cvss2
                if cves:
                    agg[4].update(cves)
                # Later hosts can contribute template fields the first host lacked.
                if custom:
                    merged = None
                    for key, value in custom.items():
                        if value not in (None, "") and not group.custom.get(key):
                            if merged is None:
                                merged = dict(group.custom)
                            merged[key] = value
                    if merged is not None:
                        group.custom = merged
                        group.custom_changed = True
                if group.owner is None and owner:
                    group.owner = owner
            touched_group_ids.add(group.id)
            instances.append((uuid7(), group.id, nf_id, host_id))

        for group_key, (rank, severity, cvss3, cvss2, cves) in pending.items():
            group = groups[group_key]
            if rank > _SEVERITY_RANK.get(group.sev, 0):
                group.sev = severity
            if cvss3 is not None and (group.v3 is None or cvss3 > group.v3):
                group.v3 = cvss3
            if cvss2 is not None and (group.v2 is None or cvss2 > group.v2):
                group.v2 = cvss2
            if cves:
                group.cves = sorted(set(group.cves or ()) | cves)

        if created:
            _insert_groups(db, created)  # groups exist before their instances reference them
        if instances:
            conn = db.connection().connection.driver_connection
            with conn.cursor() as cur:
                with cur.copy(
                    "COPY vulnerability_group_instance (id, vulnerability_group_id, normalized_finding_id, "
                    "host_asset_id) FROM STDIN"
                ) as copy:
                    copy.set_types(["uuid", "uuid", "uuid", "uuid"])
                    for inst in instances:
                        copy.write_row(inst)
        if created or instances:
            from app import cache

            cache.mark_dirty(db, "data")  # COPY / Core writes bypass the ORM's write tracking
        if on_batch is not None:
            on_batch()  # the job's cancel check (app/ingestion/jobs.py)
        if on_progress is not None:
            on_progress(grouped_rows, len(groups))
    reader.close()

    # Host counts for every touched group, in one aggregate per 20,000 groups. A caller that
    # replays the lifecycle right after (regroup_lob, regroup_hosts) skips this: the
    # lifecycle writes every one of these groups' host count again (open hosts).
    ids = list(touched_group_ids) if count_hosts else []
    by_id = {g.id: g for g in groups.values()}
    for start in range(0, len(ids), 20000):
        chunk = ids[start:start + 20000]
        for group_id, n in (
            db.query(VGI.vulnerability_group_id, func.count(func.distinct(VGI.host_asset_id)))
            .filter(_in_ids(VGI.vulnerability_group_id, chunk))
            .group_by(VGI.vulnerability_group_id).all()
        ):
            by_id[group_id].host_count = n

    if changed is not None:
        # What a rescan changed in a group it did not create: severity, CVSS, CVEs, owner or
        # template fields (the host count follows the lifecycle's open-host change set).
        for group in groups.values():
            if not group.is_new and group.dedup_key not in changed and group.content_changed():
                changed.add(group.dedup_key)
    _write_group_changes(db, [g for g in groups.values() if g.id in touched_group_ids and g.dirty()])
    db.commit()
    return touched_dedup_keys


class _Group:
    """One vulnerability group as grouping needs it: its id and the aggregates a scan can
    change, with the values it had when read (or inserted) to tell what to write back."""

    __slots__ = ("id", "dedup_key", "sev", "v3", "v2", "cves", "owner", "custom", "host_count",
                 "is_new", "custom_changed", "orig")

    @classmethod
    def loaded(cls, r) -> "_Group":
        g = cls()
        g.id, g.dedup_key = r.id, r.dedup_key
        g.sev, g.v3, g.v2 = r.max_severity, r.max_cvss_v3, r.max_cvss_v2
        g.cves, g.owner, g.custom = list(r.cve_list or []), r.owner, dict(r.custom_fields or {})
        g.host_count, g.is_new, g.custom_changed = r.host_count, False, False
        g.orig = g.state()
        return g

    @classmethod
    def new(cls, id_, dedup_key, sev, v3, v2, cves, owner, custom) -> "_Group":
        g = cls()
        g.id, g.dedup_key, g.sev, g.v3, g.v2 = id_, dedup_key, sev, v3, v2
        g.cves, g.owner, g.custom, g.host_count = cves, owner, custom, 0
        g.is_new, g.custom_changed = True, False
        g.orig = g.state()  # as inserted
        return g

    def state(self) -> tuple:
        return (self.sev, self.v3, self.v2, list(self.cves), self.owner, dict(self.custom), self.host_count)

    def content_changed(self) -> bool:
        return self.state()[:5] != self.orig[:5] or self.custom_changed

    def dirty(self) -> bool:
        return self.state() != self.orig


def _insert_groups(db: Session, rows: list[dict]) -> None:
    """New groups in one INSERT ... SELECT per 5,000, from a JSON array: an executemany ran
    the statement once per group (a quarter of a large regroup's grouping time at lakhs of
    new groups). The model's Python-side defaults are filled here, as the ORM would; columns
    with only a server default take it."""
    import json

    from sqlalchemy import text

    table = VulnerabilityGroup.__table__
    for row in rows:
        for column, default in _PY_DEFAULTS:
            if column not in row:
                row[column] = default.arg(None) if default.is_callable else default.arg
    columns = sorted(rows[0]) if rows else []
    names = ", ".join(columns)
    stmt = text(
        f"INSERT INTO {table.name} ({names}) SELECT {names} "
        f"FROM jsonb_populate_recordset(NULL::{table.name}, CAST(:rows AS jsonb))"
    )
    for start in range(0, len(rows), 5000):
        db.execute(stmt, {"rows": json.dumps(rows[start:start + 5000], default=str)})


# (column, ColumnDefault) for the group columns whose default is computed in Python.
_PY_DEFAULTS = tuple(
    (c.name, c.default) for c in VulnerabilityGroup.__table__.columns
    if c.default is not None and (c.default.is_scalar or c.default.is_callable)
)


_GROUP_COLUMNS = (
    VulnerabilityGroup.id, VulnerabilityGroup.group_key, VulnerabilityGroup.dedup_key,
    VulnerabilityGroup.max_severity, VulnerabilityGroup.max_cvss_v3, VulnerabilityGroup.max_cvss_v2,
    VulnerabilityGroup.cve_list, VulnerabilityGroup.owner, VulnerabilityGroup.custom_fields,
    VulnerabilityGroup.host_count,
)


def _write_group_changes(db: Session, changed_groups: list) -> None:
    """The aggregates grouping changed, in one UPDATE per 5,000 groups (last_seen_at moves as
    the model's onupdate would move it). A VulnerabilityGroup of these the session already
    holds (regroup_lob keeps the LOB's loaded) gets the written values as its committed state,
    so a later flush neither reverts nor re-reads them."""
    import json

    from sqlalchemy import text
    from sqlalchemy.orm.attributes import set_committed_value
    from sqlalchemy.orm.util import identity_key

    stmt = text(
        "UPDATE vulnerability_group g SET max_severity = u.max_severity, max_cvss_v3 = u.max_cvss_v3, "
        "max_cvss_v2 = u.max_cvss_v2, cve_list = u.cve_list, owner = u.owner, custom_fields = u.custom_fields, "
        "host_count = u.host_count, last_seen_at = now() "
        "FROM jsonb_to_recordset(CAST(:rows AS jsonb)) AS u(id uuid, max_severity varchar, max_cvss_v3 float8, "
        "max_cvss_v2 float8, cve_list varchar[], owner varchar, custom_fields jsonb, host_count int) "
        "WHERE g.id = u.id"
    )
    counts_only = [g for g in changed_groups if g.state()[:6] == g.orig[:6]]
    if counts_only:
        # Only the host count moved (the usual case for an existing group): a narrow UPDATE.
        from sqlalchemy import bindparam
        from sqlalchemy.dialects.postgresql import ARRAY, INTEGER, UUID as PG_UUID

        narrow = text(
            "UPDATE vulnerability_group g SET host_count = u.n, last_seen_at = now() "
            "FROM unnest(:ids, :counts) AS u(id, n) WHERE g.id = u.id"
        ).bindparams(bindparam("ids", type_=ARRAY(PG_UUID(as_uuid=True))), bindparam("counts", type_=ARRAY(INTEGER)))
        for start in range(0, len(counts_only), 20000):
            part = counts_only[start:start + 20000]
            db.execute(narrow, {"ids": [g.id for g in part], "counts": [g.host_count for g in part]})
        narrowed = {g.id for g in counts_only}
        wide = [g for g in changed_groups if g.id not in narrowed]
    else:
        wide = changed_groups
    for start in range(0, len(wide), 5000):
        part = wide[start:start + 5000]
        rows = [{"id": str(g.id), "max_severity": g.sev, "max_cvss_v3": g.v3, "max_cvss_v2": g.v2,
                 "cve_list": list(g.cves or []), "owner": g.owner, "custom_fields": g.custom or {},
                 "host_count": g.host_count} for g in part]
        db.execute(stmt, {"rows": json.dumps(rows, default=str)})
    if not changed_groups:
        return
    for g in changed_groups:
        obj = db.identity_map.get(identity_key(VulnerabilityGroup, g.id))
        if obj is not None:
            for attr, value in (("max_severity", g.sev), ("max_cvss_v3", g.v3), ("max_cvss_v2", g.v2),
                                ("cve_list", list(g.cves or [])), ("owner", g.owner),
                                ("custom_fields", dict(g.custom or {})), ("host_count", g.host_count)):
                set_committed_value(obj, attr, value)


_BUILTIN_FIELDS = ("node_type", "oem_vendor", "software_product")
