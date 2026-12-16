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
            group, deadlines.get_policy(db), now, _FlagExceptions(db, [group], now),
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
    whole (LOB-filtered) estate so the filter tabs can show totals whatever is selected.

    States, counts, filters, order and paging are computed in SQL (app/remediation/
    deadline_sql.py); only the returned page is built in Python."""
    from sqlalchemy import func

    from app.remediation import deadline_sql as dsql

    policy = deadlines.get_policy(db)
    now = datetime.now(timezone.utc)
    G = VulnerabilityGroup
    state_col = dsql.state_expr(policy, now)

    base = db.query(G)
    if lob:
        base = base.filter(G.lob == lob)

    counts = {s: 0 for s in deadlines.STATES}
    status_counts = {s: 0 for s in SOLUTION_STATUS_VALUES}
    for st, sol, n in base.with_entities(state_col, G.solution_status, func.count(G.id)).group_by(state_col, G.solution_status):
        counts[st] = counts.get(st, 0) + n
        status_counts[sol] = status_counts.get(sol, 0) + n

    selected = base
    if state:
        selected = selected.filter(state_col == state)
    if status:
        selected = selected.filter(G.solution_status == status)
    if priority:
        selected = selected.filter(func.coalesce(G.priority_bucket, "unscored") == priority)
    if node_type:
        selected = selected.filter(G.node_type == node_type)
    needle = search.strip()
    if needle:
        like = "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        selected = selected.filter(
            G.vulnerability_name.ilike(like, escape="\\")
            | func.coalesce(G.node_type, "").ilike(like, escape="\\")
            | func.array_to_string(G.cve_list, func.chr(31)).ilike(like, escape="\\")
        )
    total = selected.with_entities(func.count(G.id)).scalar() or 0

    limit = max(1, min(1000, limit))
    # Sort narrow rows (ids only), then load the page's groups: a top-N sort over lakhs of full
    # rows costs seconds, over ids tens of milliseconds.
    page_ids = [
        gid for (gid,) in selected.with_entities(G.id).order_by(
            dsql.rank_expr(state_col, dsql.STATE_ORDER),
            dsql.due_at_expr(policy, now).asc().nullslast(),
            dsql.rank_expr(G.priority_bucket, dsql.BUCKET_ORDER),
            G.id,
        ).offset(offset).limit(limit)
    ]
    by_id = {g.id: g for g in _groups_for_tracking(db.query(G).filter(G.id.in_(page_ids)))} if page_ids else {}
    page = [by_id[i] for i in page_ids if i in by_id]
    host_counts = _host_counts(db, [g.group_key for g in page]) if page else {}
    index = _FlagExceptions(db, page, now)
    return DeadlineList(
        counts=counts,
        status_counts=status_counts,
        total=total,
        lobs=[r[0] for r in base.with_entities(G.lob).filter(G.lob.isnot(None), G.lob != "").distinct().order_by(G.lob)],
        node_types=[r[0] for r in base.with_entities(G.node_type).filter(G.node_type.isnot(None), G.node_type != "")
                    .distinct().order_by(G.node_type)],
        items=[
            DeadlineRow(
                **_tracking_fields(g, policy, now, index, host_counts),
                vulnerability_name=g.vulnerability_name,
                node_type=g.node_type,
                lob=g.lob,
                owner=g.owner,
                priority_bucket=g.priority_bucket,
                risk_score=g.risk_score,
                host_count=g.host_count or 0,
                cve_list=list(g.cve_list or []),
            )
            for g in page
        ],
    )


class _FlagExceptions:
    """`ExceptionIndex.for_group` answered from the rows' in-force exception flag (the flag
    the lists and the SQL states read), with the exception record looked up for its details."""

    def __init__(self, db: Session, groups: list, now: datetime):
        self.now = now
        refs = {g.exception_ref for g in groups if g.exception_ref}
        self.records = (
            {e.reference: e for e in db.query(RiskException).filter(RiskException.reference.in_(refs))} if refs else {}
        )

    def for_group(self, group):
        if not group.exception_ref or (group.exception_expires_at is not None and group.exception_expires_at <= self.now):
            return None
        record = self.records.get(group.exception_ref)
        if record is not None:
            return record
        return _ExceptionStub(reference=group.exception_ref, expires_at=group.exception_expires_at)


class _ExceptionStub:
    def __init__(self, reference: str, expires_at):
        self.id = None
        self.reference = reference
        self.reason = None
        self.approver = None
        self.expires_at = expires_at


# --- CISO overview ---------------------------------------------------------------

_IN_THE_WILD_TAGS = {
    "exploited_in_wild", "vulncheck_kev", "active_internet_exploitation",
    "crowdstrike_actively_used", "telecom_threat_actor", "telecom_campaign",
}


_DIMENSION_DEFAULTS = {"lob": "Unassigned", "node_type": "Unclassified", "oem_vendor": "Unknown OEM", "owner": "No owner"}


def _dimension_value(group: VulnerabilityGroup, dimension: str) -> str:
    if dimension in _DIMENSION_DEFAULTS:
        return getattr(group, dimension) or _DIMENSION_DEFAULTS[dimension]
    value = (group.custom_fields or {}).get(dimension)
    return str(value) if value not in (None, "") else "Not set"


def _dimension_expr(dimension: str):
    """_dimension_value as SQL (the CISO breakdown groups by it)."""
    from sqlalchemy import func

    if dimension in _DIMENSION_DEFAULTS:
        return func.coalesce(func.nullif(getattr(VulnerabilityGroup, dimension), ""), _DIMENSION_DEFAULTS[dimension])
    return func.coalesce(func.nullif(VulnerabilityGroup.custom_fields[dimension].astext, ""), "Not set")


def _dimensions(db: Session, lob: str = "") -> list[DimensionChoice]:
    """LOB, OEM, node type and owner, then every inventory field that has values on a
    vulnerability - which is where MSP, site and the like come from."""
    from sqlalchemy import true

    from sqlalchemy import func

    labels = {f.field_key: f.label for f in db.query(VulnFieldDefinition).all()}
    G = VulnerabilityGroup
    kv = func.jsonb_each_text(G.custom_fields).table_valued("key", "value").render_derived()
    query = db.query(kv.c.key).select_from(G).join(kv, true()).filter(kv.c.value != "")
    if lob:
        query = query.filter(G.lob == lob)
    present = {k for (k,) in query.distinct()}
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

    Every number is an aggregate in SQL (a handful of queries whatever the estate's size);
    deadline states come from app/remediation/deadline_sql.py, the same rules as the deadline
    register.
    """
    from sqlalchemy import Integer, and_, cast, func, literal, or_
    from sqlalchemy.dialects.postgresql import array as pg_array

    from app.models.host_asset import HostAsset
    from app.remediation import deadline_sql as dsql
    from app.settings_store import get_scoring_config

    policy = deadlines.get_policy(db)
    threshold = get_scoring_config(db)["options"]["prioritize_threshold"]
    now = datetime.now(timezone.utc)
    week_ago = now - timedelta(days=7)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    G = VulnerabilityGroup
    S = VulnHostState

    def scoped(query):
        return query.filter(G.lob == lob) if lob else query

    dims = _dimensions(db, lob)
    if by not in {d.key for d in dims}:
        by = "lob"
    dim = _dimension_expr(by).label("dim")
    state = dsql.state_expr(policy, now)
    is_open = G.solution_status != RESOLVED
    is_new_month = and_(G.first_seen_at.isnot(None), G.first_seen_at >= month_start)
    resolved_since = lambda since: and_(G.solution_status == RESOLVED, G.resolved_at.isnot(None), G.resolved_at >= since)  # noqa: E731
    bucket = func.coalesce(G.priority_bucket, "unscored")
    n = lambda cond: func.count(G.id).filter(cond)  # noqa: E731
    status_col = {"solution_available": "rollout_pending", "solution_not_available": "no_solution",
                  "no_remark": "no_remark"}
    measures = {
        "open": n(is_open),
        "critical": n(and_(is_open, G.priority_bucket == "critical")),
        "high": n(and_(is_open, G.priority_bucket == "high")),
        "overdue": n(and_(is_open, state == "overdue")),
        "exceptions": n(and_(is_open, state == "exception")),
        **{col: n(and_(is_open, G.solution_status == s)) for s, col in status_col.items()},
        "new_this_month": n(is_new_month),
        "closed_this_week": n(resolved_since(week_ago)),
        "remediated_this_month": n(resolved_since(month_start)),
        # Estate-level only (summed over the rows below).
        "_due_soon": n(and_(is_open, state == "due_soon")),
        "_on_track": n(and_(is_open, state == "on_track")),
        "_auto_closed_month": n(and_(resolved_since(month_start), G.closed_reason == "not_seen_in_scan")),
        "_new_week": n(and_(G.first_seen_at.isnot(None), G.first_seen_at >= week_ago)),
        "_exploited": n(and_(is_open, G.tags.op("&&")(pg_array(sorted(_IN_THE_WILD_TAGS))))),
        "_prioritized": n(and_(is_open, G.risk_score.isnot(None), G.risk_score >= threshold,
                               ~dsql.exception_in_force(now))),
        **{f"_prio_{b}": n(and_(is_open, bucket == b)) for b in ("medium", "low", "unscored")},
        **{f"_status_{s}": n(and_(is_open, G.solution_status == s)) for s in SOLUTION_STATUS_VALUES
           if s != RESOLVED and s not in status_col},
    }
    names = list(measures)
    per_dim = {
        row[0]: dict(zip(names, row[1:]))
        for row in scoped(db.query(dim, *measures.values())).group_by(dim)
    }
    totals = {k: sum(r[k] for r in per_dim.values()) for k in names}

    # CVEs: open per dimension, and per CVE whether it is open / new this month / older.
    cve = func.upper(func.unnest(G.cve_list)).label("cve")
    cve_rows = scoped(db.query(dim, cve, is_open.label("is_open"), is_new_month.label("is_new"), bucket.label("bucket"))).subquery()
    cves_per_dim = dict(
        db.query(cve_rows.c.dim, func.count(func.distinct(cve_rows.c.cve)))
        .filter(cve_rows.c.is_open).group_by(cve_rows.c.dim)
    )
    order = ["critical", "high", "medium", "low", "unscored"]
    rank = dsql.rank_expr(cve_rows.c.bucket, order)
    per_cve = (
        db.query(
            func.bool_or(cve_rows.c.is_open), func.min(rank).filter(cve_rows.c.is_open),
            func.bool_or(cve_rows.c.is_new), func.bool_or(~cve_rows.c.is_new),
        ).group_by(cve_rows.c.cve).all()
    )
    unique_cves_open = sum(1 for is_o, _r, _n, _o in per_cve if is_o)
    cves_by_priority = {b: 0 for b in order}
    for is_o, best, _n, _o in per_cve:
        if is_o and best is not None:
            cves_by_priority[order[min(best, len(order) - 1)]] += 1
    new_unique_cves = sum(1 for _o, _r, is_n, is_old in per_cve if is_n and not is_old)

    # Trend: opened / closed / hosts fixed per week, the last 12 weeks.
    this_monday = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    first_week = this_monday - timedelta(weeks=11)

    def week_idx(col):
        return cast(func.floor(func.extract("epoch", col - first_week) / 604800), Integer)

    def weekly(query, col) -> list[int]:
        out = [0] * 12
        w = week_idx(col)
        for i, k in query.filter(col.isnot(None), col >= first_week).with_entities(w, func.count()).group_by(w):
            if i is not None and 0 <= i < 12:
                out[i] += k
        return out

    opened_w = weekly(scoped(db.query(G)), G.first_seen_at)
    closed_w = weekly(scoped(db.query(G)).filter(G.solution_status == RESOLVED), G.resolved_at)
    # Fixed (vulnerability, host) pairs: every figure is within the trend window or this month,
    # so only recent fixes are read (index on fixed_at).
    since = min(first_week, month_start, week_ago)
    fixed = scoped(db.query(S).join(G, G.group_key == S.group_key)).filter(
        S.status == "fixed", S.fixed_at.isnot(None), S.fixed_at >= since)
    fixed_w = weekly(fixed, S.fixed_at)
    hosts_fixed_week = fixed.with_entities(func.count(S.id)).filter(S.fixed_at >= week_ago).scalar() or 0
    fixed_month_by_dim = dict(fixed.filter(S.fixed_at >= month_start).with_entities(dim, func.count(S.id)).group_by(dim))
    trend = [
        TrendPoint(week_start=(first_week + timedelta(weeks=i)).date().isoformat(),
                   opened=opened_w[i], closed=closed_w[i], hosts_fixed=fixed_w[i])
        for i in range(12)
    ]

    mean_close = scoped(db.query(G)).filter(resolved_since(now - timedelta(days=90)), G.first_seen_at.isnot(None)).with_entities(
        func.avg(func.extract("epoch", G.resolved_at - G.first_seen_at) / 86400.0)).scalar()

    # Open (vulnerability, host) pairs per priority: the open host states of each open
    # vulnerability, or its host count when it has no host states at all.
    pairs = (
        db.query(S.group_key.label("k"), func.count(S.id).filter(S.status == "open").label("n_open"))
        .group_by(S.group_key).subquery()
    )
    pairs_by_priority = {b: 0 for b in order}
    for b, k in (
        scoped(db.query(bucket, func.sum(func.coalesce(pairs.c.n_open, func.coalesce(G.host_count, 0)))))
        .outerjoin(pairs, pairs.c.k == G.group_key).filter(is_open).group_by(bucket)
    ):
        pairs_by_priority[b] = int(k or 0)

    all_exceptions = db.query(RiskException).all()
    in_force = [e for e in all_exceptions if e.status == "approved" and (e.expires_at is None or e.expires_at > now)]

    host_query = db.query(
        func.count(HostAsset.id),
        func.count(HostAsset.id).filter(or_(HostAsset.last_scanned_at.is_(None), HostAsset.last_scanned_at < now - timedelta(days=30))),
        func.count(HostAsset.id).filter(HostAsset.last_credentialed.is_(False)),
    )
    if lob:
        host_query = host_query.filter(HostAsset.lob == lob)
    assets_total, assets_stale, assets_uncred = host_query.one()

    open_total = totals["open"]
    remediated_month = totals["remediated_this_month"]
    breakdown = []
    for key, row in per_dim.items():
        key = key if key is not None else "Not set"
        breakdown.append(BreakdownRow(
            key=key, unique_cves=cves_per_dim.get(key, 0),
            hosts_fixed_this_month=fixed_month_by_dim.get(key, 0),
            **{k: v for k, v in row.items() if not k.startswith("_")},
        ))
    breakdown.sort(key=lambda r: (-r.overdue, -r.critical, -r.open, r.key.lower()))
    return CisoOverview(
        as_of=now,
        open_total=open_total,
        open_instances=sum(pairs_by_priority.values()),
        open_instances_by_priority=pairs_by_priority,
        cves_by_priority=cves_by_priority,
        open_by_priority={"critical": totals["critical"], "high": totals["high"],
                          **{b: totals[f"_prio_{b}"] for b in ("medium", "low", "unscored")}},
        unique_cves_open=unique_cves_open,
        closed_this_week=totals["closed_this_week"],
        closed_this_month=remediated_month,
        auto_closed_this_month=totals["_auto_closed_month"],
        remediated_this_week=totals["closed_this_week"],
        remediated_this_month=remediated_month,
        verified_this_month=totals["_auto_closed_month"],
        hosts_fixed_this_week=hosts_fixed_week,
        hosts_fixed_this_month=sum(fixed_month_by_dim.values()),
        remediation_rate=(
            round(100 * remediated_month / (remediated_month + open_total), 1)
            if (remediated_month + open_total) else None
        ),
        new_this_week=totals["_new_week"],
        new_this_month=totals["new_this_month"],
        new_unique_cves_this_month=new_unique_cves,
        overdue=totals["overdue"],
        due_soon=totals["_due_soon"],
        within_sla=totals["_on_track"] + totals["_due_soon"],
        exceptions=totals["exceptions"],
        exception_records=len(in_force),
        exceptions_expiring_30d=sum(
            1 for e in in_force if e.expires_at is not None and e.expires_at <= now + timedelta(days=30)
        ),
        status_counts={
            s: (totals[status_col[s]] if s in status_col else totals[f"_status_{s}"])
            for s in SOLUTION_STATUS_VALUES if s != RESOLVED
        },
        exploited_open=totals["_exploited"],
        prioritized=totals["_prioritized"],
        assets_total=assets_total,
        assets_stale_30d=assets_stale,
        assets_uncredentialed=assets_uncred,
        mean_days_to_close=round(float(mean_close), 1) if mean_close is not None else None,
        trend=trend,
        dimension=by,
        dimensions=dims,
        breakdown=breakdown,
    )
