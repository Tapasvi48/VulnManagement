"""Rolls per-host NormalizedFindings into deduplicated VulnerabilityGroup rows.

dedup_key = vulnerability_name + whichever fields are enabled via
app/settings_store.py::get_dedup_fields (admin-configurable, default node_type+OEM - the
original hardcoded spec). Enabled fields can be the built-ins (node_type/oem_vendor/
software_product, backed by first-class columns) or any admin-defined custom template field
(read from HostAsset.custom_fields, populated by inventory match - see
app/settings_store.py::get_valid_dedup_fields). Software product/version are informational
display fields unless explicitly enabled as dedup segments. group_key = dedup_key + "::" +
lob, where lob is the LOB the scan was uploaded into (scan_import.lob_id). The same
vulnerability seen under two LOBs becomes two groups, each with its own owner/status, which is
what makes the "same vulnerability, conflicting status across owners" view in the
vulnerabilities API possible (compare groups sharing a dedup_key).
"""

import uuid

from sqlalchemy.orm import Session

from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.settings_store import get_dedup_fields
from app.db.lob_scope import unscoped_fn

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
    host_id: uuid.UUID,
    host_custom_fields: dict | None,
    dedup_fields: list[str],
) -> str:
    """dedup identity = vulnerability_name + whichever configured fields are enabled.

    Built-in fields (node_type/oem_vendor/software_product) read from the arguments above;
    any other configured field is read from host_custom_fields. Fields are processed in a
    fixed (sorted) order regardless of how they're stored in settings, so the key is
    deterministic.

    When an enabled field is blank (no inventory match yet, or no OEM could be read from the
    scan - the usual case for CSV exports), the segment is a shared "-": the same plugin on
    several unclassified hosts is ONE vulnerability, which is what deduplication is for.
    (It used to fold in the host id, so a blank OEM meant one row per host and nothing was
    ever deduplicated.) Once the field is populated, regroup_lob splits the group by the
    real value.
    """
    builtin_values = {
        "node_type": node_type,
        "oem_vendor": oem_vendor,
        "software_product": software_product,
    }
    segments = [_norm(vulnerability_name, "unknown")]
    for field in sorted(dedup_fields):
        raw_value = (
            builtin_values[field]
            if field in builtin_values
            else (host_custom_fields or {}).get(field)
        )
        normalized = _norm(raw_value, "")
        is_blank = not normalized or (field == "node_type" and normalized == "unclassified")
        segments.append("-" if is_blank else normalized)
    return "|".join(segments)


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
def regroup_lob(db: Session, lob_id: uuid.UUID | None) -> set[str]:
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
    """
    # The LOB's groups stay loaded across this function's commits: re-reading each one after
    # every commit (to check whether it is still used, a query per group) was most of a
    # regroup's time when the groups kept their identity.
    keep = db.expire_on_commit
    db.expire_on_commit = False
    try:
        return _regroup_lob(db, lob_id)
    finally:
        db.expire_on_commit = keep


def _regroup_lob(db: Session, lob_id: uuid.UUID | None) -> set[str]:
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
    for scan_id in scan_ids:
        touched |= group_scan_findings(db, scan_id)

    if old_ids:
        # Where each finding landed now - one join, not an IN list of every finding id.
        new_of: dict = dict(
            db.query(VulnerabilityGroupInstance.normalized_finding_id,
                     VulnerabilityGroupInstance.vulnerability_group_id)
            .join(VulnerabilityGroup, VulnerabilityGroup.id == VulnerabilityGroupInstance.vulnerability_group_id)
            .filter(VulnerabilityGroup.lob == lob_name)
            .all()
        )
        _hand_over(db, old_groups, finding_to_old, new_of)
        db.commit()

    from app.remediation.lifecycle import refresh_lob

    refresh_lob(db, lob_name)
    return touched


def _hand_over(db: Session, old_groups: list, finding_to_old: dict, new_of: dict) -> None:
    """Old groups none of whose findings remain: deleted, handing their history (status,
    deadlines, events, tickets) to the one group all their findings moved to, if one."""
    from app.models.remediation import RemediationTicket
    from app.models.vulnerability_group import VulnEvent

    old_ids = [g.id for g in old_groups]
    findings_of_old: dict = {}
    for finding_id, group_id in finding_to_old.items():
        findings_of_old.setdefault(group_id, []).append(finding_id)
    still_used = {
        row[0]
        for row in db.query(VulnerabilityGroupInstance.vulnerability_group_id)
        .filter(_in_ids(VulnerabilityGroupInstance.vulnerability_group_id, old_ids))
        .distinct()
        .all()
    }
    for old in old_groups:
        if old.id in still_used:
            continue
        successors = {new_of[f] for f in findings_of_old.get(old.id, ()) if f in new_of}
        if len(successors) == 1:
            new = db.get(VulnerabilityGroup, successors.pop())
            if new is not None and new.id != old.id:
                if new.solution_status == old.solution_status or new.solution_status in (None, "solution_not_available"):
                    for name in _TRACKING_FIELDS:
                        setattr(new, name, getattr(old, name))
                if not new.priority_bucket:
                    for name in _SCORE_FIELDS:
                        setattr(new, name, getattr(old, name))
                db.query(VulnEvent).filter(VulnEvent.vulnerability_group_id == old.id).update(
                    {"vulnerability_group_id": new.id}, synchronize_session=False
                )
                taken = {
                    r[0] for r in db.query(RemediationTicket.contact_id)
                    .filter(RemediationTicket.vulnerability_group_id == new.id).all()
                }
                for ticket in db.query(RemediationTicket).filter(
                    RemediationTicket.vulnerability_group_id == old.id
                ).all():
                    if ticket.contact_id not in taken:
                        ticket.vulnerability_group_id = new.id
        db.delete(old)


def regroup_hosts(db: Session, lob_id: uuid.UUID | None, host_ids) -> set[str]:
    """regroup_lob for a few hosts: after an inventory changed these hosts' node type or
    template fields, move only THEIR findings of this LOB to the groups they belong in now.

    The rest of the LOB is left as it is - a full regroup would rebuild it to the same
    result. The groups the hosts leave get their severity, CVSS, CVEs and host count
    recomputed from the findings that remain (or are deleted, handing their history to the
    one group their findings all moved to - as regroup_lob does), the groups they join merge
    the findings in, and the per-host lifecycle is replayed for these hosts only. Returns the
    dedup_keys of every group they left or joined.

    A LOB-less inventory (the "Unassigned" bucket, whose groups take the host's own LOB)
    falls back to the full regroup."""
    host_ids = list(dict.fromkeys(host_ids or ()))
    if not host_ids:
        return set()
    if lob_id is None:
        return regroup_lob(db, lob_id)
    keep = db.expire_on_commit
    db.expire_on_commit = False
    try:
        return _regroup_hosts(db, lob_id, host_ids)
    finally:
        db.expire_on_commit = keep


def _regroup_hosts(db: Session, lob_id: uuid.UUID, host_ids: list) -> set[str]:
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

    def placements() -> list[tuple]:
        return (
            db.query(VGI.id, VGI.normalized_finding_id, VGI.vulnerability_group_id, G.group_key, G.dedup_key)
            .join(G, G.id == VGI.vulnerability_group_id)
            .filter(VGI.host_asset_id == any_(hosts), G.lob == lob_name)
            .all()
        )

    t0 = time.perf_counter()
    times: dict[str, float] = {}

    def mark(name: str) -> None:
        nonlocal t0
        now = time.perf_counter()
        times[name] = round(now - t0, 2)
        t0 = now

    before = placements()
    finding_to_old = {r[1]: r[2] for r in before}
    old_ids = list({r[2] for r in before})
    touched_keys = {r[4] for r in before}
    group_keys = {r[3] for r in before}
    inst_ids = [r[0] for r in before]
    for start in range(0, len(inst_ids), 20000):
        db.query(VGI).filter(_in_ids(VGI.id, inst_ids[start:start + 20000])).delete(synchronize_session=False)
    db.commit()
    mark("unlink")

    scan_ids = [r[0] for r in db.query(ScanImport.id).filter(ScanImport.lob_id == lob_id)]
    for scan_id in scan_ids:
        touched_keys |= group_scan_findings(db, scan_id, host_ids=host_ids)
    mark("group")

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
    after = placements()
    new_of = {r[1]: r[2] for r in after}
    touched_keys |= {r[4] for r in after}
    group_keys |= {r[3] for r in after}
    if old_groups:
        _hand_over(db, old_groups, finding_to_old, new_of)
    db.commit()
    mark("hand_over")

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
    """
    from types import SimpleNamespace

    from sqlalchemy import String, any_, bindparam, func, select
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    scan_lob = _resolve_scan_lob(db, scan_import_id)
    dedup_fields = get_dedup_fields(db)
    VGI = VulnerabilityGroupInstance

    touched_dedup_keys: set[str] = set()
    only = bindparam("only_hosts", list(host_ids), type_=ARRAY(PG_UUID(as_uuid=True))) if host_ids is not None else None
    # The scan's hosts, once (a host carries ~50 findings; its columns were re-read per row).
    host_q = db.query(HostAsset.id, HostAsset.node_type, HostAsset.lob, HostAsset.owner, HostAsset.custom_fields,
                      HostAsset.host_fqdn)
    if only is not None:
        host_q = host_q.filter(HostAsset.id == any_(only))
    else:
        host_q = host_q.filter(
            HostAsset.id.in_(select(RawFinding.host_asset_id).where(RawFinding.scan_import_id == scan_import_id)))
    # The domain name is a host column (host_fqdn), not a custom field; when it is a dedup
    # field it is read like one, so grouping by domain works for hosts imported earlier too.
    by_domain = "domain_name" in dedup_fields
    hosts = {}
    for r in host_q:
        custom = r[4]
        if by_domain and r[5] and not (custom or {}).get("domain_name"):
            custom = {**(custom or {}), "domain_name": r[5]}
        hosts[r[0]] = (r[1], r[2], r[3], custom)

    linked = select(VGI.id).where(VGI.normalized_finding_id == NormalizedFinding.id).exists()
    stmt = (
        select(
            NormalizedFinding.id, NormalizedFinding.vulnerability_name, NormalizedFinding.normalized_severity,
            NormalizedFinding.oem_vendor, NormalizedFinding.software_product, NormalizedFinding.software_version,
            RawFinding.cvss_v3_score, RawFinding.cvss_v2_score, RawFinding.cve_list, RawFinding.host_asset_id,
            linked.label("linked"),
        )
        .join(RawFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .where(RawFinding.scan_import_id == scan_import_id)
        # Informational results (severity 0: scan information, service detection, OS
        # identification) are facts about the host, not vulnerabilities. They stay on the
        # raw findings and still prove the host was scanned (host_scan), but never become a
        # vulnerability to fix, count or chase.
        .where(func.coalesce(func.lower(NormalizedFinding.normalized_severity), "") != "info")
        .execution_options(yield_per=GROUPING_BATCH)
    )
    if only is not None:
        stmt = stmt.where(RawFinding.host_asset_id == any_(only))

    groups: dict[str, VulnerabilityGroup] = {}
    missing: set[str] = set()  # group_keys known not to exist yet in the database
    key_cache: dict[tuple, tuple[str, str, str | None]] = {}
    touched_group_ids: set[uuid.UUID] = set()
    grouped_rows = 0
    for batch in db.execute(stmt).partitions():
        grouped_rows += len(batch)
        keyed = []
        for row in batch:
            host = hosts.get(row[9])
            if host is None:
                continue  # no asset (the old inner join to host_asset left these out too)
            node_type, host_lob, owner, custom = host
            # The scan's LOB is the source of truth; host.lob (set by inventory) is a
            # fallback for pre-LOB scans that never carried a lob_id.
            lob = scan_lob or host_lob
            custom_part = (
                tuple((f, repr(custom.get(f))) for f in dedup_fields if f not in _BUILTIN_FIELDS)
                if custom else ()
            )
            ck = (row[1], node_type, row[3], row[4], lob, custom_part)
            hit = key_cache.get(ck)
            if hit is None:
                dedup_key = compute_dedup_key(
                    vulnerability_name=row[1], node_type=node_type, oem_vendor=row[3], software_product=row[4],
                    host_id=row[9], host_custom_fields=custom, dedup_fields=dedup_fields,
                )
                hit = key_cache[ck] = (dedup_key, compute_group_key(dedup_key, lob), lob)
            keyed.append((hit, row, host))

        # Existing groups for this batch's keys, one query.
        unknown = sorted({k[0][1] for k in keyed if not k[1][10]} - groups.keys() - missing)
        for start in range(0, len(unknown), 5000):
            part = unknown[start:start + 5000]
            # One array parameter, not an IN list of 1,000 placeholders: the driver re-parses
            # a query text that long on every call (seconds per regroup of a large LOB).
            keys = bindparam("group_keys", part, type_=ARRAY(String))
            for g in db.query(VulnerabilityGroup).filter(VulnerabilityGroup.group_key == any_(keys)):
                groups[g.group_key] = g
            missing.update(k for k in part if k not in groups)

        instances = []
        pending: dict[str, list] = {}  # group_key -> [severity rank, severity, max v3, max v2, CVEs]
        befores: dict[str, tuple] = {}
        custom_changed: set[str] = set()
        for (dedup_key, group_key, lob), row, host in keyed:
            (nf_id, name, severity, oem, product, version, cvss3, cvss2, cves, host_id, is_linked) = row
            node_type, _host_lob, owner, custom = host
            touched_dedup_keys.add(dedup_key)
            if is_linked:
                continue
            group = groups.get(group_key)
            if group is None:
                group = VulnerabilityGroup(
                    id=uuid.uuid4(),
                    dedup_key=dedup_key,
                    group_key=group_key,
                    node_type=node_type or "Unclassified",
                    vulnerability_name=name,
                    oem_vendor=oem,
                    software_product=product,
                    software_version=version,
                    lob=lob or "Unassigned",
                    owner=owner,
                    max_severity=severity,
                    max_cvss_v3=cvss3,
                    max_cvss_v2=cvss2,
                    cve_list=list(dict.fromkeys(cves or [])),
                    custom_fields=dict(custom or {}),
                )
                db.add(group)
                groups[group_key] = group
                missing.discard(group_key)
                if changed is not None:
                    changed.add(dedup_key)
            else:
                if changed is not None and dedup_key not in changed and group_key not in befores:
                    befores[group_key] = (dedup_key, (group.max_severity, group.max_cvss_v3, group.max_cvss_v2,
                                                      list(group.cve_list or []), group.owner))
                # Aggregated per batch in plain values and applied to the ORM row once (below):
                # setting cve_list / max_* on the mapped object per finding cost a sorted set
                # union and attribute event per row - most of grouping's time at 10 lakh rows.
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
                    merged = dict(group.custom_fields or {})
                    changed_fields = False
                    for key, value in custom.items():
                        if value not in (None, "") and not merged.get(key):
                            merged[key] = value
                            changed_fields = True
                    if changed_fields:
                        group.custom_fields = merged
                        custom_changed.add(group_key)
                if group.owner is None and owner:
                    group.owner = owner
            touched_group_ids.add(group.id)
            instances.append((uuid.uuid4(), group.id, nf_id, host_id))

        for group_key, (rank, severity, cvss3, cvss2, cves) in pending.items():
            group = groups[group_key]
            if rank > _SEVERITY_RANK.get(group.max_severity, 0):
                group.max_severity = severity
            if cvss3 is not None and (group.max_cvss_v3 is None or cvss3 > group.max_cvss_v3):
                group.max_cvss_v3 = cvss3
            if cvss2 is not None and (group.max_cvss_v2 is None or cvss2 > group.max_cvss_v2):
                group.max_cvss_v2 = cvss2
            if cves:
                group.cve_list = sorted(set(group.cve_list or ()) | cves)
        for group_key, (dedup_key, before) in befores.items():
            group = groups[group_key]
            after = (group.max_severity, group.max_cvss_v3, group.max_cvss_v2, list(group.cve_list or []), group.owner)
            if before != after or group_key in custom_changed:
                changed.add(dedup_key)

        db.flush()  # groups exist before their instances reference them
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
            from app import cache

            cache.mark_dirty(db, "data")  # COPY bypasses the ORM's write tracking
        if on_batch is not None:
            on_batch()  # the job's cancel check (app/ingestion/jobs.py)
        if on_progress is not None:
            on_progress(grouped_rows, len(groups))

    # Host counts for every touched group, in one aggregate per 2,000 groups.
    ids = list(touched_group_ids)
    by_id = {g.id: g for g in groups.values()}
    for start in range(0, len(ids), 20000):
        chunk = ids[start:start + 20000]
        for group_id, n in (
            db.query(VGI.vulnerability_group_id, func.count(func.distinct(VGI.host_asset_id)))
            .filter(_in_ids(VGI.vulnerability_group_id, chunk))
            .group_by(VGI.vulnerability_group_id).all()
        ):
            by_id[group_id].host_count = n

    db.commit()
    return touched_dedup_keys


_BUILTIN_FIELDS = ("node_type", "oem_vendor", "software_product")
