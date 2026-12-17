from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, case, func, select, text, true
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.contact import Contact
from app.models.remediation import RemediationTicket
from app.remediation.aging import SLA_THRESHOLD_DAYS, is_overdue, ticket_age_days
from app.models.finding import RawFinding
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.models.notification_log import NotificationLog
from app.models.scan_import import ScanImport
from app.models.solution_status import RESOLVED
from app.models.template import VulnFieldDefinition
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.schemas.dashboard import (
    BreakdownRow,
    ConflictingGroupRow,
    CountBucket,
    DashboardActivity,
    DashboardBreakdown,
    DashboardMetrics,
    DashboardSummary,
    DimensionBreakdown,
    DimensionOption,
    DimensionRow,
    LobNetPrioritization,
    NetPrioritization,
    PrioritizedVulnerability,
    ScanAgeBucket,
    ScanMetrics,
    ScanSeverityRow,
    ScanTopRow,
    ScanTrendPoint,
)

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

# Named columns admins can group/split by. Anything else is treated as a custom template
# field stored in vulnerability_group.custom_fields (JSONB).
_NAMED_FIELDS = {
    "owner": VulnerabilityGroup.owner,
    "oem_vendor": VulnerabilityGroup.oem_vendor,
    "node_type": VulnerabilityGroup.node_type,
    "lob": VulnerabilityGroup.lob,
    "solution_status": VulnerabilityGroup.solution_status,
    "priority_bucket": VulnerabilityGroup.priority_bucket,
    "max_severity": VulnerabilityGroup.max_severity,
}


# Fields whose authoritative source is the uploaded inventory spreadsheet, not the scan.
#
# oem_vendor is the case that matters: the VulnerabilityGroup.oem_vendor *column* is filled by
# app/ingestion/pipeline.py from extract_software_identity(), i.e. it is a vendor guessed out
# of the scan's CPE string. The OEM an analyst actually reports on is a template field mapped
# from the inventory (app/ingestion/inventory_matcher.py writes anything that is not
# node_type/owner into HostAsset.custom_fields, which app/grouping/pipeline.py copies onto
# VulnerabilityGroup.custom_fields).
#
# So for reporting we read the inventory value first and only fall back to the scan-parsed
# vendor when no inventory column has been mapped to that key yet. This affects the dashboard
# only - ingestion, dedup_key computation and the stored column are untouched.
# Named column -> the inventory template field that should take precedence over it. The
# inventory key is NOT assumed to match the column name: OEM arrives from the uploaded
# inventory as "hardware_make_oem" (values like "Ciena Site Manager", "TNMS"), whereas the
# oem_vendor COLUMN holds a software vendor that app/ingestion/normalizer.py regex-parses out
# of the scan's CPE string (values like "openbsd", "ntp", "jquery"). They are different facts
# with the same-sounding name, so grouping on the column alone reports the scan's guess.
_INVENTORY_FIRST_FIELDS = {"oem_vendor": "hardware_make_oem"}


def _field_expr(field_key: str):
    """SQL expression for a group_by/status field.

    Resolution order: an inventory-sourced template field (JSONB) coalesced over its
    scan-derived column, else a plain named column, else a JSONB custom template field.
    """
    column = _NAMED_FIELDS.get(field_key)
    inventory_key = _INVENTORY_FIRST_FIELDS.get(field_key)
    if inventory_key is not None and column is not None:
        return func.coalesce(
            func.nullif(VulnerabilityGroup.custom_fields[inventory_key].astext, ""), column
        )
    if column is not None:
        return column
    return VulnerabilityGroup.custom_fields[field_key].astext


def _counts_by(db: Session, column, lob: str | None) -> list[CountBucket]:
    query = db.query(column, func.count(VulnerabilityGroup.id))
    if lob is not None:
        query = query.filter(VulnerabilityGroup.lob == lob)
    rows = query.group_by(column).order_by(func.count(VulnerabilityGroup.id).desc()).all()
    return [CountBucket(key=key or "Unassigned", count=count) for key, count in rows]


@router.get("/summary", response_model=DashboardSummary)
def get_dashboard_summary(
    lob: str | None = None,
    conflicting_limit: int = Query(1000, ge=0, le=100_000),
    db: Session = Depends(get_db),
) -> DashboardSummary:
    base = db.query(VulnerabilityGroup)
    if lob is not None:
        base = base.filter(VulnerabilityGroup.lob == lob)
    total_groups = base.count()

    raw_query = db.query(RawFinding)
    if lob is not None:
        raw_query = (
            raw_query.join(ScanImport, RawFinding.scan_import_id == ScanImport.id)
            .join(LineOfBusiness, ScanImport.lob_id == LineOfBusiness.id)
            .filter(LineOfBusiness.name == lob)
        )
    total_raw_findings = raw_query.count()

    # Groups whose dedup key has siblings in disagreement on solution status: six columns,
    # joined to the conflicting keys in SQL (not every whole row, nor an IN list of keys).
    G = VulnerabilityGroup
    conflicting = (
        db.query(G.dedup_key).group_by(G.dedup_key)
        .having(func.count(func.distinct(G.solution_status)) > 1).subquery()
    )
    conflicting_query = db.query(G.id, G.dedup_key, G.vulnerability_name, G.lob, G.owner, G.solution_status).join(
        conflicting, conflicting.c.dedup_key == G.dedup_key)
    if lob is not None:
        conflicting_query = conflicting_query.filter(G.lob == lob)
    # Bounded: on a large estate this list ran to tens of thousands of rows (1.6 MB).
    conflicting_total = conflicting_query.order_by(None).count()
    conflicting_rows = conflicting_query.order_by(G.dedup_key, G.id).limit(conflicting_limit).all()

    return DashboardSummary(
        total_groups=total_groups,
        total_raw_findings=total_raw_findings,
        by_severity=_counts_by(db, VulnerabilityGroup.max_severity, lob),
        by_priority_bucket=_counts_by(db, VulnerabilityGroup.priority_bucket, lob),
        by_owner=_counts_by(db, VulnerabilityGroup.owner, lob),
        by_lob=_counts_by(db, VulnerabilityGroup.lob, lob),
        by_node_type=_counts_by(db, VulnerabilityGroup.node_type, lob),
        by_solution_status=_counts_by(db, VulnerabilityGroup.solution_status, lob),
        conflicting_status=[
            ConflictingGroupRow(
                group_id=gid,
                dedup_key=key,
                vulnerability_name=name,
                lob=g_lob,
                owner=owner,
                solution_status=status,
            )
            for gid, key, name, g_lob, owner, status in conflicting_rows
        ],
        conflicting_total=conflicting_total,
    )


def _count_buckets(db: Session, column, filter_) -> list[CountBucket]:
    """Count groups grouped by `column` under `filter_` — one aggregate query, no N+1."""
    return [
        CountBucket(key=key or "Unassigned", count=count)
        for key, count in (
            db.query(column, func.count(VulnerabilityGroup.id))
            .filter(filter_)
            .group_by(column)
            .all()
        )
    ]


@router.get("/activity", response_model=DashboardActivity)
def get_dashboard_activity(
    days: int = Query(7, ge=1, le=365), db: Session = Depends(get_db)
) -> DashboardActivity:
    """Live deltas over a trailing window (default 7 days) plus standing totals.

    Everything is a single-pass aggregate query. The severity breakdowns keep empty buckets
    absent — the frontend formats a compact "X critical · Y high · ..." string from them.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    new_groups = (
        db.query(func.count(VulnerabilityGroup.id))
        .filter(VulnerabilityGroup.first_seen_at >= cutoff)
        .scalar()
        or 0
    )
    new_groups_by_severity = _count_buckets(
        db, VulnerabilityGroup.max_severity, VulnerabilityGroup.first_seen_at >= cutoff
    )
    remediated = (
        db.query(func.count(VulnerabilityGroup.id))
        .filter(VulnerabilityGroup.resolved_at >= cutoff)
        .scalar()
        or 0
    )
    new_lobs = (
        db.query(func.count(LineOfBusiness.id))
        .filter(LineOfBusiness.created_at >= cutoff)
        .scalar()
        or 0
    )
    new_hosts = (
        db.query(func.count(HostAsset.id))
        .filter(HostAsset.first_seen_at >= cutoff)
        .scalar()
        or 0
    )
    new_scans = (
        db.query(func.count(ScanImport.id))
        .filter(ScanImport.uploaded_at >= cutoff)
        .scalar()
        or 0
    )
    new_notifications = (
        db.query(func.count(NotificationLog.id))
        .filter(NotificationLog.sent_at >= cutoff)
        .scalar()
        or 0
    )

    total_groups = db.query(func.count(VulnerabilityGroup.id)).scalar() or 0
    total_raw_findings = db.query(func.count(RawFinding.id)).scalar() or 0
    total_hosts = db.query(func.count(HostAsset.id)).scalar() or 0
    total_lobs = db.query(func.count(LineOfBusiness.id)).scalar() or 0
    total_by_severity = _count_buckets(db, VulnerabilityGroup.max_severity, True)

    return DashboardActivity(
        new_groups=new_groups,
        new_groups_by_severity=new_groups_by_severity,
        remediated=remediated,
        new_lobs=new_lobs,
        new_hosts=new_hosts,
        new_scans=new_scans,
        new_notifications=new_notifications,
        total_groups=total_groups,
        total_raw_findings=total_raw_findings,
        total_hosts=total_hosts,
        total_lobs=total_lobs,
        total_by_severity=total_by_severity,
    )


# Named columns offered in the home page's "slice by" picker, with the label an analyst
# reads rather than the column name. priority_bucket/max_severity/solution_status are
# deliberately absent: the page already charts those as its own severity and status splits.
_DIMENSION_COLUMN_LABELS = {
    "lob": "Line of business",
    "owner": "Owner",
    "node_type": "Node type",
    "oem_vendor": "OEM / vendor",
}

# custom_fields keys the picker hides: the first four already have a named column above, and
# the inventory keys in _INVENTORY_FIRST_FIELDS are what those columns coalesce over — offering
# both would put two entries in the picker that return byte-identical rows.
_DIMENSION_KEY_DENYLIST = {"node_type", "owner", "lob", "criticality"} | set(
    _INVENTORY_FIRST_FIELDS.values()
)

_IS_OPEN = VulnerabilityGroup.solution_status != RESOLVED
_IS_RESOLVED = VulnerabilityGroup.solution_status == RESOLVED


def _count_if(condition) -> object:
    """COUNT(*) FILTER (WHERE condition) — expressed as a CASE so it works on any backend."""
    return func.count(case((condition, 1)))


def _dimension_rows(
    db: Session, field_key: str, lob: str | None = None
) -> list[DimensionRow]:
    """Open/remediated split per value of `field_key`, most open work first.

    One grouped aggregate, so slicing by a 400-value inventory field costs the same as
    slicing by LOB. Rows are ordered by the open critical/high load rather than by raw
    total: the question the home page asks is "who needs attention first", and a value with
    900 remediated lows is not the answer.
    """
    expr = _field_expr(field_key)
    query = db.query(
        expr,
        func.count(VulnerabilityGroup.id),
        _count_if(_IS_RESOLVED),
        _count_if(and_(_IS_OPEN, VulnerabilityGroup.max_severity == "critical")),
        _count_if(and_(_IS_OPEN, VulnerabilityGroup.max_severity == "high")),
        func.coalesce(func.sum(VulnerabilityGroup.risk_score), 0.0),
        func.count(VulnerabilityGroup.ai_risk_score),
        func.count(VulnerabilityGroup.ai_rank),
    )
    if lob is not None:
        query = query.filter(VulnerabilityGroup.lob == lob)
    rows = query.group_by(expr).all()

    result = [
        DimensionRow(
            key=key or "Unassigned",
            total=total,
            open=total - remediated,
            remediated=remediated,
            open_critical=open_critical,
            open_high=open_high,
            net_risk_score=round(float(net_risk or 0), 1),
            ai_scored=ai_scored,
            ranked=ranked,
        )
        for (
            key,
            total,
            remediated,
            open_critical,
            open_high,
            net_risk,
            ai_scored,
            ranked,
        ) in rows
    ]
    result.sort(
        key=lambda r: (-r.open_critical, -r.open_high, -r.open, -r.net_risk_score, r.key)
    )
    return result


@router.get("/metrics", response_model=DashboardMetrics)
def get_dashboard_metrics(
    lob: str | None = None, db: Session = Depends(get_db)
) -> DashboardMetrics:
    """The home page's standing posture — open vs remediated, the severity mix behind the
    open work, and the LOB roll-up including which LOB is worst off.

    Unlike /activity this carries no time window: it is the current state of the estate.
    """
    scope = VulnerabilityGroup.lob == lob if lob is not None else true()

    totals = db.query(
        func.count(VulnerabilityGroup.id),
        _count_if(_IS_RESOLVED),
        _count_if(and_(_IS_OPEN, VulnerabilityGroup.max_severity == "critical")),
        _count_if(and_(_IS_OPEN, VulnerabilityGroup.max_severity == "high")),
    ).filter(scope).one()
    total_groups, total_remediated, open_critical, open_high = totals

    # Hosts carrying at least one unresolved group — "how much of the estate is affected",
    # which the raw host count cannot answer.
    # A semi-join per host (the instance's host is a required foreign key, so this is the
    # same number as COUNT(DISTINCT host)) - it stops at each host's first open instance
    # instead of de-duplicating lakhs of them. The host table is read as a plain table so
    # the count stays keyed on the groups' LOB scope, as before.
    hosts = HostAsset.__table__
    open_instance = (
        select(VulnerabilityGroupInstance.id)
        .join(VulnerabilityGroup, VulnerabilityGroup.id == VulnerabilityGroupInstance.vulnerability_group_id)
        .where(VulnerabilityGroupInstance.host_asset_id == hosts.c.id, _IS_OPEN, scope)
        .exists()
    )
    hosts_with_open = db.execute(
        select(func.count()).select_from(hosts).where(open_instance)
    ).scalar() or 0

    lob_rows = _dimension_rows(db, "lob", lob)

    return DashboardMetrics(
        total_groups=total_groups,
        total_open=total_groups - total_remediated,
        total_remediated=total_remediated,
        total_hosts=db.query(func.count(HostAsset.id)).scalar() or 0,
        total_lobs=db.query(func.count(LineOfBusiness.id)).scalar() or 0,
        hosts_with_open=hosts_with_open,
        open_critical=open_critical,
        open_high=open_high,
        open_by_severity=_count_buckets(
            db, VulnerabilityGroup.max_severity, and_(_IS_OPEN, scope)
        ),
        open_by_priority=_count_buckets(
            db, VulnerabilityGroup.priority_bucket, and_(_IS_OPEN, scope)
        ),
        by_solution_status=_count_buckets(db, VulnerabilityGroup.solution_status, scope),
        # lob_rows is already sorted worst-first, so the head is the LOB needing attention.
        top_lob=lob_rows[0] if lob_rows else None,
        lob_rows=lob_rows,
    )


@router.get("/dimensions", response_model=list[DimensionOption])
def list_dimensions(db: Session = Depends(get_db)) -> list[DimensionOption]:
    """Every field the home page can slice by — the named columns plus whatever the
    uploaded inventory actually put on the groups (OEM, MSP, region, ...).

    Custom keys are discovered from the data rather than assumed, so a newly mapped
    inventory column is selectable on the next upload without a code change. A key with a
    template definition behind it wears that definition's label.
    """
    options = [
        DimensionOption(field_key=key, label=label, source="column")
        for key, label in _DIMENSION_COLUMN_LABELS.items()
    ]

    labels: dict[str, str] = {}
    order: dict[str, int] = {}
    for field in db.query(VulnFieldDefinition).all():
        labels[field.field_key] = field.label
        order[field.field_key] = field.sort_order

    present = {
        key
        for (key,) in db.execute(
            text(
                "SELECT DISTINCT key FROM vulnerability_group g, "
                "jsonb_each(g.custom_fields) AS kv(key, value) "
                "WHERE jsonb_typeof(value) = 'string' AND value #>> '{}' <> ''"
            )
        ).all()
    } - _DIMENSION_KEY_DENYLIST

    custom = [
        DimensionOption(
            field_key=key,
            label=labels.get(key, key.replace("_", " ").strip().capitalize()),
            source="inventory" if key in labels else "custom",
        )
        for key in present
    ]
    custom.sort(key=lambda o: (order.get(o.field_key, 1 << 30), o.label.lower()))
    return options + custom


@router.get("/dimension", response_model=DimensionBreakdown)
def get_dimension(
    field_key: str,
    lob: str | None = None,
    limit: int = Query(12, ge=1, le=100),
    db: Session = Depends(get_db),
) -> DimensionBreakdown:
    """Open/remediated metrics for one sliced field — the OEM-wise, MSP-wise and
    custom-field panels on the home page all come through here."""
    rows = _dimension_rows(db, field_key, lob)
    label = _DIMENSION_COLUMN_LABELS.get(field_key)
    if label is None:
        definition = (
            db.query(VulnFieldDefinition)
            .filter(VulnFieldDefinition.field_key == field_key)
            .one_or_none()
        )
        label = definition.label if definition else field_key.replace("_", " ").capitalize()

    return DimensionBreakdown(
        field_key=field_key,
        label=label,
        rows=rows[:limit],
        truncated=max(0, len(rows) - limit),
    )


@router.get("/breakdown", response_model=DashboardBreakdown)
def get_breakdown(
    group_by: str,
    lob: str | None = None,
    status_dimension: str = "solution_status",
    db: Session = Depends(get_db),
) -> DashboardBreakdown:
    """Solution-status split by a template field (person/OEM/etc.) within a LOB (#6).

    Returns one row per value of `group_by`, each carrying counts split by
    `status_dimension` (solution_status by default; also priority_bucket / etc.).
    """
    if status_dimension not in _NAMED_FIELDS:
        raise HTTPException(
            status_code=400,
            detail=f"status_dimension must be one of {sorted(_NAMED_FIELDS)}",
        )

    group_expr = _field_expr(group_by)
    status_expr = _field_expr(status_dimension)

    query = db.query(group_expr, status_expr, func.count(VulnerabilityGroup.id))
    if lob is not None:
        query = query.filter(VulnerabilityGroup.lob == lob)
    rows = query.group_by(group_expr, status_expr).all()

    grouped: dict[str, dict[str, int]] = {}
    totals: dict[str, int] = {}
    for group_value, status_value, count in rows:
        gkey = group_value or "Unassigned"
        skey = status_value or "unassigned"
        grouped.setdefault(gkey, {})[skey] = grouped.setdefault(gkey, {}).get(skey, 0) + count
        totals[gkey] = totals.get(gkey, 0) + count

    result_rows = [
        BreakdownRow(
            key=gkey,
            total=totals[gkey],
            statuses=[
                CountBucket(key=skey, count=cnt)
                for skey, cnt in sorted(statuses.items(), key=lambda kv: kv[1], reverse=True)
            ],
        )
        for gkey, statuses in sorted(grouped.items(), key=lambda kv: totals[kv[0]], reverse=True)
    ]

    return DashboardBreakdown(
        lob=lob,
        group_by=group_by,
        status_dimension=status_dimension,
        rows=result_rows,
    )


_BUCKET_ORDER = ["critical", "high", "medium", "low"]
_BUCKET_RANK_EXPR = func.array_position(
    list(_BUCKET_ORDER), VulnerabilityGroup.priority_bucket
)


@router.get("/net-prioritization", response_model=NetPrioritization)
def get_net_prioritization(
    limit: int = Query(10, ge=1, le=50), db: Session = Depends(get_db)
) -> NetPrioritization:
    """Net prioritization roll-up for the home page: which LOB needs attention first and
    which specific vulnerabilities drive it, each carrying its "why" remark.

    LOB rows aggregate the deterministic weighted risk_score (null groups count as 0) into a
    net risk figure, and bucket mix counts expose the severity composition driving it. The
    top-vulnerability list orders by the persisted AI rank when available (so the batch
    ranker's remediation order is honored) and otherwise by risk_score desc, then
    criticality - and every row carries the combined score + rank rationale as its remark.
    """
    # Open vulnerabilities only: a fixed one carries no risk, and counting it made a LOB that
    # had just remediated look worse than one that had not started.
    from app.vulnerability_groups.listing import exception_in_force

    G = VulnerabilityGroup
    open_ = G.solution_status != "resolved"
    # Per-LOB roll-up in one aggregate (it loaded every open vulnerability, score breakdown
    # and all, to count them in Python).
    lob_key = func.coalesce(G.lob, "Unassigned")
    per_lob: dict[str, dict] = {}
    for lob, bucket, n, score_sum in (
        db.query(lob_key, G.priority_bucket, func.count(G.id), func.sum(func.coalesce(G.risk_score, 0)))
        .filter(open_).group_by(lob_key, G.priority_bucket)
    ):
        row = per_lob.setdefault(lob, {"n": 0, "sum": 0.0, "buckets": {b: 0 for b in _BUCKET_ORDER}})
        row["n"] += n
        row["sum"] += float(score_sum or 0)
        if bucket in row["buckets"]:
            row["buckets"][bucket] += n

    lobs = []
    for lob, row in per_lob.items():
        buckets = row["buckets"]
        critical = buckets["critical"]
        high = buckets["high"]
        lobs.append(
            LobNetPrioritization(
                lob=lob,
                group_count=row["n"],
                critical_count=critical,
                high_count=high,
                by_bucket=[
                    CountBucket(key=b, count=buckets[b])
                    for b in _BUCKET_ORDER
                    if buckets[b] > 0
                ],
                avg_risk_score=round(row["sum"] / row["n"], 1) if row["n"] else 0.0,
                net_risk_score=round(row["sum"], 1),
            )
        )
    lobs.sort(
        key=lambda row: (
            -row.critical_count,
            -row.high_count,
            -row.net_risk_score,
            row.lob,
        )
    )

    def _remark(g: VulnerabilityGroup) -> str | None:
        parts = []
        if g.priority_rationale:
            parts.append(g.priority_rationale)
        if g.ai_rank_rationale:
            parts.append(f"Rank #{g.ai_rank}: {g.ai_rank_rationale}")
        return " ".join(parts) if parts else None

    # Ranked groups first (by rank), then the rest; highest risk first within each. Accepted
    # risk (an in-force exception) is not something to work on next.
    top = (
        db.query(G).filter(open_, ~exception_in_force())
        .order_by(func.coalesce(G.ai_rank, 10**6), func.coalesce(G.risk_score, 0).desc(), G.id)
        .limit(limit).all()
    )
    top_vulns = [
        PrioritizedVulnerability(
            group_id=g.id,
            vulnerability_name=g.vulnerability_name,
            lob=g.lob or "Unassigned",
            owner=g.owner,
            node_type=g.node_type,
            max_severity=g.max_severity,
            priority_bucket=g.priority_bucket,
            risk_score=g.risk_score,
            ai_rank=g.ai_rank,
            host_count=g.host_count,
            is_kev=g.is_kev,
            exploit_sources=list(g.exploit_sources or []),
            remark=_remark(g),
        )
        for g in top
    ]

    return NetPrioritization(lobs=lobs, top_vulnerabilities=top_vulns)


@router.get("/aging")
def remediation_aging(db: Session = Depends(get_db)) -> dict:
    now = datetime.now(timezone.utc)
    buckets = {"on_time": 0, "due_soon": 0, "overdue": 0}
    tickets_out: list[dict] = []
    contacts = {c.id: c for c in db.query(Contact).all()}
    tickets = db.query(RemediationTicket).all()
    # One query for every linked vulnerability (was one db.get per ticket). LOB scope applies
    # here too, so a scoped user's tickets on other LOBs drop out just as before.
    wanted = {t.vulnerability_group_id for t in tickets if t.vulnerability_group_id}
    vulns = {g.id: g for g in db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id.in_(wanted))} if wanted else {}
    for ticket in tickets:
        vuln = vulns.get(ticket.vulnerability_group_id)
        if vuln is None:
            continue
        age = ticket_age_days(ticket, now)
        overdue = is_overdue(ticket, vuln, now)
        threshold = SLA_THRESHOLD_DAYS.get(vuln.priority_bucket or "low", 30)
        if overdue:
            buckets["overdue"] += 1
        elif age is not None and age >= 0.75 * threshold:
            buckets["due_soon"] += 1
        else:
            buckets["on_time"] += 1
        recommendation = None
        if overdue and isinstance(vuln.remediation, dict):
            recommendation = vuln.remediation.get("summary") or vuln.remediation.get("recommendation")
        contact = contacts.get(ticket.contact_id)
        tickets_out.append({
            "ticket_id": str(ticket.id), "contact_name": contact.name if contact else None,
            "vulnerability_name": vuln.vulnerability_name, "priority_bucket": vuln.priority_bucket,
            "age_days": round(age, 1) if age is not None else None,
            "status_key": ticket.current_status_key, "reminder_count": ticket.reminder_count,
            "overdue": overdue, "recommendation": recommendation})
    tickets_out.sort(key=lambda t: (not t["overdue"], -(t["age_days"] or 0)))
    return {"buckets": buckets, "tickets": tickets_out}


# --- Scan-dated posture -------------------------------------------------------------------

_SEVERITIES = ("critical", "high", "medium", "low")
_AGE_BUCKETS = (  # (key, label, lower bound in days, upper bound or None)
    ("0-30", "Up to 30 days", 0, 30),
    ("31-60", "31 to 60 days", 30, 60),
    ("61-90", "61 to 90 days", 60, 90),
    ("91-180", "91 to 180 days", 90, 180),
    ("181+", "Over 180 days", 180, None),
)


@router.get("/scan-metrics", response_model=ScanMetrics)
def get_scan_metrics(
    lob: str | None = None,
    days: int = Query(30, ge=1, le=365),
    weeks: int = Query(12, ge=4, le=52),
    top: int = Query(8, ge=1, le=50),
    db: Session = Depends(get_db),
) -> ScanMetrics:
    """The estate by the scanner's own dates: per (vulnerability, host) pair, when a scan first
    found it and when a later scan confirmed it gone (vuln_host_state, rebuilt from the scans'
    own timestamps - app/remediation/lifecycle.py), never when a file was uploaded.

    New / fixed in the last `days`, ageing of what is still open, mean time to remediate
    (pairs fixed in the last 90 days), the weekly new / fixed / open trend and the OEMs and
    node types carrying the most open critical findings. A handful of aggregates over the
    pairs, whatever the estate's size; cached per data version like every dashboard."""
    from sqlalchemy import Integer, cast, extract

    from app.models.host_scan import VulnHostState

    S, G, H = VulnHostState, VulnerabilityGroup, HostAsset
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    mttr_since = now - timedelta(days=90)
    is_open = S.status == "open"
    is_fixed = S.status == "fixed"
    fixed_recent = and_(is_fixed, S.fixed_at.isnot(None), S.fixed_at >= mttr_since)
    age_days = extract("epoch", now - S.first_seen_at) / 86400.0
    fix_days = extract("epoch", S.fixed_at - S.first_seen_at) / 86400.0
    severity = func.coalesce(G.max_severity, "low")

    def scoped(query):
        return query.filter(S.lob == lob) if lob is not None else query

    # 1. Per severity: open, new, fixed, the ageing of what is open, time to fix - one pass.
    age_cols = []
    for _key, _label, low, high in _AGE_BUCKETS:
        cond = and_(is_open, S.first_seen_at.isnot(None), age_days >= low)
        if high is not None:
            cond = and_(cond, age_days < high)
        age_cols.append(func.count().filter(cond))
    per_sev = scoped(
        db.query(
            severity,
            func.count().filter(is_open),
            func.count().filter(S.first_seen_at >= since),
            func.count().filter(is_fixed, S.fixed_at >= since),
            func.avg(fix_days).filter(fixed_recent),
            func.count().filter(fixed_recent),
            func.count().filter(is_open, S.times_reopened > 0),
            *age_cols,
        ).join(G, G.group_key == S.group_key)
    ).group_by(severity).all()
    by_sev = {row[0]: row for row in per_sev}
    by_severity, ageing_sums = [], [[0, 0, 0] for _ in _AGE_BUCKETS]
    for sev in _SEVERITIES:
        row = by_sev.get(sev)
        if row is None:
            by_severity.append(ScanSeverityRow(severity=sev, open=0, new=0, fixed=0, mttr_days=None))
            continue
        by_severity.append(ScanSeverityRow(
            severity=sev, open=row[1], new=row[2], fixed=row[3],
            mttr_days=round(float(row[4]), 1) if row[4] is not None else None))
        for i, n in enumerate(row[7:]):
            ageing_sums[i][0] += n
            if sev == "critical":
                ageing_sums[i][1] += n
            elif sev == "high":
                ageing_sums[i][2] += n
    totals = [sum(r[i] or 0 for r in per_sev) for i in (1, 2, 3, 5, 6)]
    open_instances, new_instances, fixed_instances, fixed_90, reopened = totals
    mttr = None
    if fixed_90:
        mttr = sum(float(r[4]) * r[5] for r in per_sev if r[4] is not None and r[5]) / fixed_90
    median = scoped(db.query(func.percentile_cont(0.5).within_group(fix_days)).filter(fixed_recent)).scalar() \
        if fixed_90 else None

    # 2. Weekly trend by scan date: new and fixed per week, open at each week's end rebuilt
    # from the pairs' first-found and fixed dates (counts before the window seed the total).
    this_monday = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    first_week = this_monday - timedelta(weeks=weeks - 1)

    def week_counts(col, *conds) -> tuple[list[int], int]:
        idx = cast(func.floor(extract("epoch", col - first_week) / 604800), Integer)
        idx = case((col < first_week, -1), else_=idx)
        out, before = [0] * weeks, 0
        for i, n in scoped(db.query(idx, func.count()).filter(col.isnot(None), *conds)).group_by(idx):
            if i is None:
                continue
            if i < 0:
                before += n
            elif i < weeks:
                out[i] += n
        return out, before

    new_w, new_before = week_counts(S.first_seen_at)
    fixed_w, fixed_before = week_counts(S.fixed_at, is_fixed)
    trend, running = [], new_before - fixed_before
    for i in range(weeks):
        running += new_w[i] - fixed_w[i]
        trend.append(ScanTrendPoint(week_start=(first_week + timedelta(weeks=i)).date().isoformat(),
                                    new=new_w[i], fixed=fixed_w[i], open=max(0, running)))

    # 3. Where the open critical work sits: the hosts' OEM and node type (inventory values).
    # Open pairs are counted per host first, then rolled up by (OEM, node type) in one pass.
    per_host = scoped(
        db.query(S.host_asset_id.label("host_id"), func.count().label("n"),
                 func.count().filter(G.max_severity == "critical").label("c"),
                 func.count().filter(G.max_severity == "high").label("h"))
        .join(G, G.group_key == S.group_key).filter(is_open)
    ).group_by(S.host_asset_id).subquery("per_host")
    oem_key = func.coalesce(func.nullif(H.oem, ""), "Not set")
    node_key = func.coalesce(func.nullif(H.node_type, ""), "Not set")
    combos = db.query(oem_key, node_key, func.sum(per_host.c.n), func.sum(per_host.c.c), func.sum(per_host.c.h),
                      func.count()).join(per_host, per_host.c.host_id == H.id).group_by(oem_key, node_key).all()
    hosts_with_open = sum(int(r[5]) for r in combos)

    def top_by(pos: int) -> list[ScanTopRow]:
        acc: dict[str, list[int]] = {}
        for row in combos:
            a = acc.setdefault(row[pos], [0, 0, 0, 0])
            for i in range(4):
                a[i] += int(row[2 + i] or 0)
        rows = sorted(acc.items(), key=lambda kv: (-kv[1][1], -kv[1][2], -kv[1][0], kv[0]))
        return [ScanTopRow(key=k, open=v[0], critical=v[1], high=v[2], hosts=v[3]) for k, v in rows[:top]]

    # Unique vulnerabilities: first found by a scan (the earliest of its pairs) / closed.
    g_scope = (G.lob == lob) if lob is not None else true()
    open_unique, new_unique, fixed_unique = db.query(
        func.count().filter(_IS_OPEN),
        func.count().filter(G.first_seen_at >= since),
        func.count().filter(_IS_RESOLVED, G.resolved_at >= since),
    ).filter(g_scope).one()

    # The latest scan date the per-host state saw (a finding seen, or a fix confirmed); the
    # import's own scan date / upload time only when there is no per-host state yet.
    last_seen, last_fixed = scoped(db.query(func.max(S.last_seen_at), func.max(S.fixed_at))).one()
    last_scan_at = max((d for d in (last_seen, last_fixed) if d is not None), default=None)
    if last_scan_at is None:
        last_scan = db.query(func.max(func.coalesce(ScanImport.scan_timestamp, ScanImport.uploaded_at)))
        if lob is not None:
            last_scan = last_scan.join(LineOfBusiness, LineOfBusiness.id == ScanImport.lob_id).filter(LineOfBusiness.name == lob)
        last_scan_at = last_scan.scalar()

    return ScanMetrics(
        as_of=now, lob=lob, days=days, last_scan_at=last_scan_at,
        open_instances=open_instances,
        open_critical=next((r.open for r in by_severity if r.severity == "critical"), 0),
        open_high=next((r.open for r in by_severity if r.severity == "high"), 0),
        new_instances=new_instances, fixed_instances=fixed_instances, reopened_open=reopened,
        mttr_days=round(mttr, 1) if mttr is not None else None,
        mttr_median_days=round(float(median), 1) if median is not None else None,
        fixed_last_90d=fixed_90,
        open_unique=open_unique or 0, new_unique=new_unique or 0, fixed_unique=fixed_unique or 0,
        hosts_with_open=hosts_with_open,
        by_severity=by_severity,
        ageing=[ScanAgeBucket(key=k, label=label, open=s[0], critical=s[1], high=s[2])
                for (k, label, _lo, _hi), s in zip(_AGE_BUCKETS, ageing_sums)],
        trend=trend,
        top_oem=top_by(0),
        top_node_type=top_by(1),
    )
