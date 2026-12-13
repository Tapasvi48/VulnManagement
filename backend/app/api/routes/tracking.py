"""Remediation tracking and the CISO overview: deadlines, vendor follow-up, exceptions, the
per-vulnerability event log, and the estate-level numbers built from them."""

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.lob_scope import get_scoped
from app.api.deps import get_db
from app.models.host_scan import VulnHostState
from app.models.risk_context import RiskException
from app.models.solution_status import (
    RESOLVED,
    SOLUTION_NOT_AVAILABLE,
    SOLUTION_STATUS_VALUES,
)
from app.models.template import VulnFieldDefinition
from app.models.vulnerability_group import VulnEvent, VulnerabilityGroup
from app.remediation import deadlines
from app.remediation.exceptions import ExceptionIndex
from app.schemas.tracking import (
    BreakdownRow,
    CisoOverview,
    DeadlineList,
    DeadlineRow,
    DimensionChoice,
    EventOut,
    ExceptionIn,
    RemediationPolicy,
    TrackingDetail,
    TrackingUpdate,
    TrendPoint,
)

router = APIRouter(prefix="/api", tags=["remediation-tracking"])

_BUCKET_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_STATE_ORDER = {"overdue": 0, "due_soon": 1, "on_track": 2, "exception": 3, "unscored": 4, "resolved": 5}


# --- policy ------------------------------------------------------------------


@router.get("/remediation-policy", response_model=RemediationPolicy)
def get_policy(db: Session = Depends(get_db)) -> RemediationPolicy:
    return RemediationPolicy(**deadlines.get_policy(db))


@router.put("/remediation-policy", response_model=RemediationPolicy)
def put_policy(payload: RemediationPolicy, db: Session = Depends(get_db)) -> RemediationPolicy:
    deadlines.set_policy(db, payload.model_dump())
    return RemediationPolicy(**deadlines.get_policy(db))


@router.post("/remediation/followups/run")
def run_followups(db: Session = Depends(get_db)) -> dict:
    """Runs the automatic follow-up sweep now instead of waiting for the scheduler."""
    return deadlines.sweep(db)


# --- per vulnerability ---------------------------------------------------------


def _host_counts(db: Session, group_keys: list[str] | None = None) -> dict[str, tuple[int, int]]:
    """group_key -> (hosts open, hosts fixed), counted in SQL (lakhs of pairs at scale)."""
    from sqlalchemy import func

    S = VulnHostState
    query = db.query(
        S.group_key, func.count(S.id).filter(S.status == "open"), func.count(S.id).filter(S.status != "open"),
    )
    if group_keys is not None:
        query = query.filter(S.group_key.in_(group_keys))
    return {k: (n_open, n_fixed) for k, n_open, n_fixed in query.group_by(S.group_key)}


def _groups_for_tracking(query) -> list[VulnerabilityGroup]:
    """The groups of `query` without their large JSON / text columns, which the estate-wide
    deadline and CISO views never show. Of score_breakdown only the node criticality is read
    (deadlines.sla_days_for), so only that value is fetched and put in place - as the
    loaded state, so nothing is ever written back."""
    from sqlalchemy.orm import defer
    from sqlalchemy.orm.attributes import set_committed_value

    G = VulnerabilityGroup
    value = G.score_breakdown["node_criticality"]["value"]
    rows = (
        query.options(defer(G.score_breakdown), defer(G.exploit_links), defer(G.remediation),
                      defer(G.priority_rationale), defer(G.ai_rank_rationale))
        .add_columns(value)
        .all()
    )
    groups = []
    for group, criticality in rows:
        set_committed_value(
            group, "score_breakdown",
            {"node_criticality": {"value": criticality}} if criticality is not None else {},
        )
        groups.append(group)
    return groups


def _tracking_fields(
    group: VulnerabilityGroup, policy: dict, now: datetime, index: ExceptionIndex,
    host_counts: dict[str, tuple[int, int]],
) -> dict:
    exc = index.for_group(group) if group.solution_status != RESOLVED else None
    t = deadlines.tracking_for(group, policy, now, exc)
    hosts_open, hosts_fixed = host_counts.get(group.group_key, (group.host_count or 0, 0))
    return {
        "group_id": group.id,
        "solution_status": group.solution_status,
        "state": t["state"],
        "sla_days": t["sla_days"],
        "due_at": t["due_at"],
        "days_left": t["days_left"],
        "age_days": t["age_days"],
        "first_seen_at": group.first_seen_at,
        "resolved_at": group.resolved_at,
        "closed_reason": group.closed_reason,
        "vendor_name": group.vendor_name,
        "vendor_case_ref": group.vendor_case_ref,
        "next_followup_at": group.next_followup_at,
        "last_followup_at": group.last_followup_at,
        "followup_count": group.followup_count or 0,
        "exception_id": exc.id if exc else None,
        "exception_ref": exc.reference if exc else None,
        "exception_reason": exc.reason if exc else None,
        "exception_approver": exc.approver if exc else None,
        "exception_expires_at": exc.expires_at if exc else None,
        "hosts_open": hosts_open,
        "hosts_fixed": hosts_fixed,
    }


def _get_group(db: Session, group_id: uuid.UUID) -> VulnerabilityGroup:
    group = get_scoped(db, VulnerabilityGroup, group_id)
    if group is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return group


def _detail(db: Session, group: VulnerabilityGroup) -> TrackingDetail:
    now = datetime.now(timezone.utc)
    events = (
        db.query(VulnEvent)
        .filter(VulnEvent.vulnerability_group_id == group.id)
        .order_by(VulnEvent.created_at.desc(), VulnEvent.id)
        .limit(100)
        .all()
    )
    return TrackingDetail(
        **_tracking_fields(
            group, deadlines.get_policy(db), now, ExceptionIndex(db, now),
            _host_counts(db, [group.group_key]),
        ),
        events=[
            EventOut(id=e.id, kind=e.kind, detail=e.detail, actor=e.actor, created_at=e.created_at)
            for e in events
        ],
    )


@router.get("/vulnerabilities/{group_id}/tracking", response_model=TrackingDetail)
def get_tracking(group_id: uuid.UUID, db: Session = Depends(get_db)) -> TrackingDetail:
    return _detail(db, _get_group(db, group_id))


@router.patch("/vulnerabilities/{group_id}/tracking", response_model=TrackingDetail)
def update_tracking(
    group_id: uuid.UUID, payload: TrackingUpdate, db: Session = Depends(get_db)
) -> TrackingDetail:
    """Status, vendor follow-up details and notes in one call. Naming a vendor on a
    "Solution not available" vulnerability without a follow-up date sets one from the policy,
    so it cannot be parked and forgotten."""
    group = _get_group(db, group_id)
    fields = payload.model_dump(exclude_unset=True)
    now = datetime.now(timezone.utc)

    if fields.get("solution_status"):
        if fields["solution_status"] not in SOLUTION_STATUS_VALUES:
            raise HTTPException(status_code=400, detail="Unknown status")
        deadlines.set_status(db, group, fields["solution_status"], now=now)

    vendor_changed = False
    for key in ("vendor_name", "vendor_case_ref"):
        if key in fields:
            value = (fields[key] or "").strip() or None
            vendor_changed = vendor_changed or value != getattr(group, key)
            setattr(group, key, value)
    if "next_followup_at" in fields:
        vendor_changed = vendor_changed or fields["next_followup_at"] != group.next_followup_at
        group.next_followup_at = fields["next_followup_at"]

    if (group.solution_status == SOLUTION_NOT_AVAILABLE and group.vendor_name
            and group.next_followup_at is None):
        interval = deadlines.get_policy(db)["followup_interval_days"]
        group.next_followup_at = now + timedelta(days=interval)
        vendor_changed = True
    if vendor_changed and group.solution_status == SOLUTION_NOT_AVAILABLE and group.vendor_name:
        deadlines.log_event(
            db, group, "followup",
            f"Awaiting {group.vendor_name or 'vendor'}"
            + (f", case {group.vendor_case_ref}" if group.vendor_case_ref else "")
            + (f"; next follow-up {group.next_followup_at.date().isoformat()}"
               if group.next_followup_at else ""),
        )
    note = (fields.get("note") or "").strip()
    if note:
        deadlines.log_event(db, group, "note", note)

    db.commit()
    db.refresh(group)
    return _detail(db, group)


@router.put("/vulnerabilities/{group_id}/exception", response_model=TrackingDetail)
def set_exception(
    group_id: uuid.UUID, payload: ExceptionIn, db: Session = Depends(get_db)
) -> TrackingDetail:
    """Records an exception for this one vulnerability. If the reference already exists (an
    SOD covering several), this vulnerability is added to its scope."""
    group = _get_group(db, group_id)
    if payload.expires_at is not None and payload.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Expiry must be in the future")
    reference = payload.reference.strip()
    exc = db.query(RiskException).filter(RiskException.reference == reference).one_or_none()
    if exc is None:
        exc = RiskException(reference=reference, status="approved", source="manual", scope={})
        db.add(exc)
    scope = dict(exc.scope or {})
    keys = list(scope.get("group_keys") or [])
    if group.group_key not in keys:
        keys.append(group.group_key)
    scope["group_keys"] = keys
    exc.scope = scope
    exc.reason = payload.reason.strip() or exc.reason
    exc.approver = payload.approver.strip() or exc.approver
    exc.expires_at = payload.expires_at or exc.expires_at
    exc.status = "approved"
    deadlines.log_event(
        db, group, "exception",
        f"Exception {reference} recorded"
        + (f", approved by {exc.approver}" if exc.approver else "")
        + (f", until {exc.expires_at.date().isoformat()}" if exc.expires_at else ", no expiry"),
    )
    db.commit()
    from app.remediation.exceptions import refresh_exception_flags

    refresh_exception_flags(db)
    db.refresh(group)
    return _detail(db, group)


@router.delete("/vulnerabilities/{group_id}/exception", response_model=TrackingDetail)
def remove_exception(group_id: uuid.UUID, db: Session = Depends(get_db)) -> TrackingDetail:
    """Takes this vulnerability out of the exception covering it. An exception that named
    only this vulnerability is withdrawn; one with a wider scope (CVE, node type, a whole
    SOD register entry) must be changed on the Exceptions page instead."""
    group = _get_group(db, group_id)
    exc = ExceptionIndex(db).for_group(group)
    if exc is None:
        return _detail(db, group)
    scope = dict(exc.scope or {})
    keys = list(scope.get("group_keys") or [])
    others = {k: v for k, v in scope.items() if k != "group_keys" and v}
    if group.group_key not in keys or others:
        raise HTTPException(
            status_code=409,
            detail=f"Covered by exception {exc.reference}, which has a wider scope - edit it on the Exceptions page.",
        )
    keys.remove(group.group_key)
    if keys:
        scope["group_keys"] = keys
        exc.scope = scope
    else:
        exc.status = "withdrawn"
    deadlines.log_event(db, group, "exception", f"Exception {exc.reference} withdrawn")
    db.commit()
    from app.remediation.exceptions import refresh_exception_flags

    refresh_exception_flags(db)
    db.refresh(group)
    return _detail(db, group)


# --- deadline list -------------------------------------------------------------


@router.get("/remediation/deadlines", response_model=DeadlineList)
def list_deadlines(
    state: str = "",
    lob: str = "",
    status: str = "",
    search: str = "",
    priority: str = "",
    node_type: str = "",
    limit: int = Query(default=200, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> DeadlineList:
    """Every vulnerability with its deadline state, most urgent first. `counts` covers the
    whole (LOB-filtered) estate so the filter tabs can show totals whatever is selected."""
    policy = deadlines.get_policy(db)
    now = datetime.now(timezone.utc)
    index = ExceptionIndex(db, now)
    host_counts = _host_counts(db)
    query = db.query(VulnerabilityGroup)
    if lob:
        query = query.filter(VulnerabilityGroup.lob == lob)
    rows = [(g, _tracking_fields(g, policy, now, index, host_counts)) for g in _groups_for_tracking(query)]

    counts = {s: 0 for s in deadlines.STATES}
    status_counts = {s: 0 for s in SOLUTION_STATUS_VALUES}
    for g, t in rows:
        counts[t["state"]] += 1
        status_counts[g.solution_status] = status_counts.get(g.solution_status, 0) + 1

    needle = search.strip().lower()
    selected = [
        (g, t)
        for g, t in rows
        if (not state or t["state"] == state)
        and (not status or g.solution_status == status)
        and (not priority or (g.priority_bucket or "unscored") == priority)
        and (not node_type or g.node_type == node_type)
        and (
            not needle
            or needle in g.vulnerability_name.lower()
            or needle in (g.node_type or "").lower()
            or any(needle in c.lower() for c in (g.cve_list or []))
        )
    ]
    selected.sort(
        key=lambda gt: (
            _STATE_ORDER.get(gt[1]["state"], 9),
            gt[1]["days_left"] if gt[1]["days_left"] is not None else 1e9,
            _BUCKET_ORDER.get(gt[0].priority_bucket or "", 9),
        )
    )
    limit = max(1, min(1000, limit))
    return DeadlineList(
        counts=counts,
        status_counts=status_counts,
        total=len(selected),
        lobs=sorted({g.lob for g, _ in rows if g.lob}),
        node_types=sorted({g.node_type for g, _ in rows if g.node_type}),
        items=[
            DeadlineRow(
                **t,
                vulnerability_name=g.vulnerability_name,
                node_type=g.node_type,
                lob=g.lob,
                owner=g.owner,
                priority_bucket=g.priority_bucket,
                risk_score=g.risk_score,
                host_count=g.host_count or 0,
                cve_list=list(g.cve_list or []),
            )
            for g, t in selected[offset:offset + limit]
        ],
    )


# --- CISO overview ---------------------------------------------------------------

_IN_THE_WILD_TAGS = {
    "exploited_in_wild", "vulncheck_kev", "active_internet_exploitation",
    "crowdstrike_actively_used", "telecom_threat_actor", "telecom_campaign",
}


def _dimension_value(group: VulnerabilityGroup, dimension: str) -> str:
    if dimension == "lob":
        return group.lob or "Unassigned"
    if dimension == "node_type":
        return group.node_type or "Unclassified"
    if dimension == "oem_vendor":
        return group.oem_vendor or "Unknown OEM"
    if dimension == "owner":
        return group.owner or "No owner"
    value = (group.custom_fields or {}).get(dimension)
    return str(value) if value not in (None, "") else "Not set"


def _dimensions(db: Session, groups: list[VulnerabilityGroup]) -> list[DimensionChoice]:
    """LOB, OEM, node type and owner, then every inventory field that has values on a
    vulnerability - which is where MSP, site and the like come from."""
    labels = {f.field_key: f.label for f in db.query(VulnFieldDefinition).all()}
    present: set[str] = set()
    for g in groups:
        present.update(k for k, v in (g.custom_fields or {}).items() if v not in (None, ""))
    custom = sorted(present, key=lambda k: (("msp" not in k.lower()), labels.get(k, k).lower()))
    return [
        DimensionChoice(key="lob", label="Line of business"),
        DimensionChoice(key="oem_vendor", label="OEM"),
        DimensionChoice(key="node_type", label="Node type"),
        DimensionChoice(key="owner", label="Owner"),
        *[DimensionChoice(key=k, label=labels.get(k, k)) for k in custom],
    ]


@router.get("/dashboard/ciso", response_model=CisoOverview)
def ciso_overview(by: str = "lob", lob: str = "", db: Session = Depends(get_db)) -> CisoOverview:
    """The estate in the numbers a CISO asks for, by LOB, OEM, node type, MSP or any
    inventory field.

    Remediated means closed in the period - either confirmed by a rescan that no longer
    finds the vulnerability on any of its hosts ("verified"), or marked resolved by a person.
    Hosts fixed counts (vulnerability, host) pairs a rescan confirmed fixed, so partial
    progress on a widespread vulnerability is visible before the whole thing closes.
    Remediation rate = remediated this month / (remediated this month + still open).
    """
    policy = deadlines.get_policy(db)
    from app.settings_store import get_scoring_config

    threshold = get_scoring_config(db)["options"]["prioritize_threshold"]
    now = datetime.now(timezone.utc)
    week_ago = now - timedelta(days=7)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    query = db.query(VulnerabilityGroup)
    if lob:
        query = query.filter(VulnerabilityGroup.lob == lob)
    groups = _groups_for_tracking(query)
    dims = _dimensions(db, groups)
    if by not in {d.key for d in dims}:
        by = "lob"
    index = ExceptionIndex(db, now)

    group_by_key = {g.group_key: g for g in groups}
    from sqlalchemy import func

    S = VulnHostState
    # (vulnerability, fixed at, how many hosts): the fixed pairs share their scan times, so
    # lakhs of pairs fold into a few rows per vulnerability.
    fixed_pairs = [
        (key, fixed_at, n)
        for key, fixed_at, n in db.query(S.group_key, S.fixed_at, func.count(S.id))
        .filter(S.status == "fixed", S.fixed_at.isnot(None))
        .group_by(S.group_key, S.fixed_at)
        if key in group_by_key
    ]

    def is_new_month(g) -> bool:
        return g.first_seen_at is not None and g.first_seen_at >= month_start

    def closed_since(g, since) -> bool:
        return g.solution_status == RESOLVED and g.resolved_at is not None and g.resolved_at >= since

    tracked = [
        (g, deadlines.tracking_for(g, policy, now, index.for_group(g) if g.solution_status != RESOLVED else None))
        for g in groups
    ]
    open_groups = [(g, t) for g, t in tracked if g.solution_status != RESOLVED]

    open_cves = {c.upper() for g, _ in open_groups for c in (g.cve_list or [])}
    old_cves = {c.upper() for g in groups if not is_new_month(g) for c in (g.cve_list or [])}
    new_cves = {c.upper() for g in groups if is_new_month(g) for c in (g.cve_list or [])}

    recently_closed = [
        (g.resolved_at - g.first_seen_at).total_seconds() / 86400.0
        for g in groups
        if closed_since(g, now - timedelta(days=90)) and g.first_seen_at is not None
    ]

    this_monday = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    # One pass over the groups and fixed pairs (not 12 x N), bucketed by week index.
    first_week = this_monday - timedelta(weeks=11)
    opened_w = [0] * 12
    closed_w = [0] * 12
    fixed_w = [0] * 12

    def week_of(ts) -> int:
        if ts is None or ts < first_week:
            return -1
        i = int((ts - first_week).total_seconds() // 604800)
        return i if i < 12 else -1

    for g in groups:
        i = week_of(g.first_seen_at)
        if i >= 0:
            opened_w[i] += 1
        if g.solution_status == RESOLVED:
            i = week_of(g.resolved_at)
            if i >= 0:
                closed_w[i] += 1
    for _k, f, n in fixed_pairs:
        i = week_of(f)
        if i >= 0:
            fixed_w[i] += n
    trend = [
        TrendPoint(
            week_start=(first_week + timedelta(weeks=i)).date().isoformat(),
            opened=opened_w[i], closed=closed_w[i], hosts_fixed=fixed_w[i],
        )
        for i in range(12)
    ]

    buckets: dict[str, dict] = {}

    def bucket(key: str) -> dict:
        return buckets.setdefault(
            key,
            {"open": 0, "critical": 0, "high": 0, "overdue": 0, "exceptions": 0,
             "rollout_pending": 0, "no_solution": 0, "no_remark": 0,
             "new_this_month": 0, "closed_this_week": 0,
             "remediated_this_month": 0, "hosts_fixed_this_month": 0, "cves": set()},
        )

    for g, t in tracked:
        row = bucket(_dimension_value(g, by))
        if is_new_month(g):
            row["new_this_month"] += 1
        if closed_since(g, week_ago):
            row["closed_this_week"] += 1
        if closed_since(g, month_start):
            row["remediated_this_month"] += 1
        if g.solution_status == RESOLVED:
            continue
        row["open"] += 1
        row["cves"].update(c.upper() for c in (g.cve_list or []))
        if g.priority_bucket in ("critical", "high"):
            row[g.priority_bucket] += 1
        if t["state"] == "overdue":
            row["overdue"] += 1
        if t["state"] == "exception":
            row["exceptions"] += 1
        status_col = {"solution_available": "rollout_pending",
                      "solution_not_available": "no_solution", "no_remark": "no_remark"}
        if g.solution_status in status_col:
            row[status_col[g.solution_status]] += 1
    for key, fixed_at, n in fixed_pairs:
        if fixed_at >= month_start:
            bucket(_dimension_value(group_by_key[key], by))["hosts_fixed_this_month"] += n

    def count_state(name: str) -> int:
        return sum(1 for _, t in open_groups if t["state"] == name)

    remediated_month = sum(1 for g in groups if closed_since(g, month_start))
    all_exceptions = db.query(RiskException).all()
    in_force = [e for e in all_exceptions if e.status == "approved" and (e.expires_at is None or e.expires_at > now)]

    from app.models.host_asset import HostAsset

    host_query = db.query(HostAsset.last_scanned_at, HostAsset.last_credentialed)
    if lob:
        host_query = host_query.filter(HostAsset.lob == lob)
    hosts = host_query.all()
    stale_before = now - timedelta(days=30)

    bucket_of = {g.group_key: (g.priority_bucket or "unscored") for g, _ in open_groups}
    pairs_by_priority = {b: 0 for b in ("critical", "high", "medium", "low", "unscored")}
    keys_with_pairs = set()
    for key, n_open in db.query(S.group_key, func.count(S.id).filter(S.status == "open")).group_by(S.group_key):
        keys_with_pairs.add(key)
        if n_open and key in bucket_of:
            pairs_by_priority[bucket_of[key]] += n_open
    for g, _ in open_groups:
        if g.group_key not in keys_with_pairs:
            pairs_by_priority[g.priority_bucket or "unscored"] += g.host_count or 0
    open_pairs = sum(pairs_by_priority.values())
    order = ["critical", "high", "medium", "low", "unscored"]
    cve_best: dict[str, str] = {}
    for g, _ in open_groups:
        b = g.priority_bucket or "unscored"
        for c in {c.upper() for c in (g.cve_list or [])}:
            if c not in cve_best or order.index(b) < order.index(cve_best[c]):
                cve_best[c] = b
    cves_by_priority = {b: sum(1 for v in cve_best.values() if v == b) for b in order}

    return CisoOverview(
        as_of=now,
        open_total=len(open_groups),
        open_instances=open_pairs,
        open_instances_by_priority=pairs_by_priority,
        cves_by_priority=cves_by_priority,
        open_by_priority={
            b: sum(1 for g, _ in open_groups if (g.priority_bucket or "unscored") == b)
            for b in ("critical", "high", "medium", "low", "unscored")
        },
        unique_cves_open=len(open_cves),
        closed_this_week=sum(1 for g in groups if closed_since(g, week_ago)),
        closed_this_month=remediated_month,
        auto_closed_this_month=sum(
            1 for g in groups if closed_since(g, month_start) and g.closed_reason == "not_seen_in_scan"
        ),
        remediated_this_week=sum(1 for g in groups if closed_since(g, week_ago)),
        remediated_this_month=remediated_month,
        verified_this_month=sum(
            1 for g in groups if closed_since(g, month_start) and g.closed_reason == "not_seen_in_scan"
        ),
        hosts_fixed_this_week=sum(n for _k, f, n in fixed_pairs if f >= week_ago),
        hosts_fixed_this_month=sum(n for _k, f, n in fixed_pairs if f >= month_start),
        remediation_rate=(
            round(100 * remediated_month / (remediated_month + len(open_groups)), 1)
            if (remediated_month + len(open_groups)) else None
        ),
        new_this_week=sum(1 for g in groups if g.first_seen_at and g.first_seen_at >= week_ago),
        new_this_month=sum(1 for g in groups if is_new_month(g)),
        new_unique_cves_this_month=len(new_cves - old_cves),
        overdue=count_state("overdue"),
        due_soon=count_state("due_soon"),
        within_sla=count_state("on_track") + count_state("due_soon"),
        exceptions=count_state("exception"),
        exception_records=len(in_force),
        exceptions_expiring_30d=sum(
            1 for e in in_force if e.expires_at is not None and e.expires_at <= now + timedelta(days=30)
        ),
        status_counts={
            s: sum(1 for g, _ in open_groups if g.solution_status == s)
            for s in SOLUTION_STATUS_VALUES if s != RESOLVED
        },
        exploited_open=sum(1 for g, _ in open_groups if _IN_THE_WILD_TAGS & set(g.tags or [])),
        prioritized=sum(
            1 for g, _ in open_groups
            if g.risk_score is not None and g.risk_score >= threshold
            and not (g.exception_ref and (g.exception_expires_at is None or g.exception_expires_at > now))
        ),
        assets_total=len(hosts),
        assets_stale_30d=sum(1 for t, _c in hosts if t is None or t < stale_before),
        assets_uncredentialed=sum(1 for _t, c in hosts if c is False),
        mean_days_to_close=(
            round(sum(recently_closed) / len(recently_closed), 1) if recently_closed else None
        ),
        trend=trend,
        dimension=by,
        dimensions=dims,
        breakdown=sorted(
            (
                BreakdownRow(key=key, unique_cves=len(row.pop("cves")), **row)
                for key, row in buckets.items()
            ),
            key=lambda r: (-r.overdue, -r.critical, -r.open, r.key.lower()),
        ),
    )
