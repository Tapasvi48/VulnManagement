"""Vulnerability analytics over time: open / new / remediated, counted three ways, for any
date range, filtered by category and optionally split into series.

The three counts
----------------
  vulnerabilities - every (vulnerability, host) pair: Log4Shell on 40 hosts is 40.
  unique          - deduplicated vulnerabilities (one per vulnerability / node type / LOB).
  cves            - distinct CVE IDs. Lower than unique because many scanner findings
                    (configuration, end of life, weak ciphers) carry no CVE at all.

The three measures
------------------
  new         - first seen inside the period.
  remediated  - fixed inside the period: a host pair when a rescan confirmed it fixed (or
                its vulnerability was closed by hand); a unique vulnerability when it was
                closed; a CVE when the last open vulnerability carrying it was closed.
  open        - still open at the end of each period (a snapshot, not a count of events).

Dates come from the per-host scan replay (app/remediation/lifecycle.py), so "new in July"
means first detected by a scan in July, not uploaded in July.
"""

from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import Date, case, cast, exists, func, literal
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.host_scan import VulnHostState
from app.models.solution_status import RESOLVED, STATUS_LABELS
from app.models.vulnerability_group import VulnerabilityGroup

router = APIRouter(prefix="/api/analytics", tags=["analytics"])

MEASURES = ("open", "new", "remediated")
UNITS = ("vulnerabilities", "unique", "cves")
SPLITS = ("none", "priority", "status", "lob", "oem_vendor", "node_type")
PRIORITY_ORDER = ["critical", "high", "medium", "low", "unscored"]


class SeriesPoint(BaseModel):
    period_start: date
    period_end: date
    values: dict[str, int]
    total: int


class AnalyticsOut(BaseModel):
    measure: str
    unit: str
    interval: str
    date_from: date
    date_to: date
    split_by: str
    series_keys: list[str]
    points: list[SeriesPoint]
    # For new / remediated: the sum over the whole range. For open: the value at date_to.
    totals: dict[str, int]  # {"vulnerabilities", "unique", "cves"} for the chosen measure
    by_series: dict[str, int]  # the chosen unit, per series, over the range


class FilterOptions(BaseModel):
    priority: list[str]
    status: list[dict]
    lob: list[str]
    oem_vendor: list[str]
    node_type: list[str]


def _periods(start: date, end: date, interval: str) -> list[tuple[date, date]]:
    out = []
    cursor = start
    if interval == "week":
        cursor = start - timedelta(days=start.weekday())
    elif interval == "month":
        cursor = start.replace(day=1)
    while cursor <= end:
        if interval == "day":
            nxt = cursor + timedelta(days=1)
        elif interval == "week":
            nxt = cursor + timedelta(days=7)
        else:
            nxt = (cursor.replace(day=28) + timedelta(days=4)).replace(day=1)
        out.append((max(cursor, start), min(nxt - timedelta(days=1), end)))
        cursor = nxt
    return out


def _auto_interval(start: date, end: date) -> str:
    days = (end - start).days + 1
    return "day" if days <= 31 else "week" if days <= 183 else "month"


def _split_expr(split: str):
    """The series a vulnerability falls in, as SQL (the same values _attr gives; status is
    grouped by its stored value and labelled afterwards)."""
    G = VulnerabilityGroup

    def named(col, default: str):
        return func.coalesce(func.nullif(col, ""), default)

    if split == "priority":
        return named(G.priority_bucket, "unscored")
    if split == "status":
        return G.solution_status
    if split == "lob":
        return named(G.lob, "Unassigned")
    if split == "oem_vendor":
        return named(G.oem_vendor, "Unknown OEM")
    if split == "node_type":
        return named(G.node_type, "Unclassified")
    return literal("All")


def _label(split: str, value):
    if split == "status":
        return STATUS_LABELS.get(value, value)
    return value


def _utc_day(col):
    return cast(func.timezone("UTC", col), Date)


def _filtered_groups(db: Session, priority, status, lob, oem, node_type, split: str):
    """The filtered vulnerabilities as a subquery: key, series, first-seen day, resolved day
    (only when resolved), host count and CVEs - never loaded into Python."""
    G = VulnerabilityGroup
    query = db.query(
        G.group_key.label("group_key"),
        _split_expr(split).label("attr"),
        _utc_day(G.first_seen_at).label("first_day"),
        case((G.solution_status == RESOLVED, _utc_day(G.resolved_at)), else_=None).label("ended_day"),
        G.host_count.label("host_count"),
        G.cve_list.label("cve_list"),
    )
    if lob:
        query = query.filter(G.lob.in_(lob))
    if node_type:
        query = query.filter(G.node_type.in_(node_type))
    if status:
        query = query.filter(G.solution_status.in_(status))
    if oem:
        query = query.filter(func.coalesce(func.nullif(G.oem_vendor, ""), "Unknown OEM").in_(oem))
    if priority:
        query = query.filter(func.coalesce(func.nullif(G.priority_bucket, ""), "unscored").in_(priority))
    return query.subquery("fg")


def _event_counts(db: Session, priority, status, lob, oem, node_type, split: str) -> tuple[Counter, Counter, Counter, Counter]:
    """Per unit, {(series, started day, ended day or None): weight}, aggregated in SQL.

    Folding by day is all the period arithmetic needs (every boundary is a UTC day), so lakhs
    of host pairs and vulnerabilities come back as a few hundred rows; the previous version
    loaded every vulnerability into Python (6 s at 1.15 lakh)."""
    fg = _filtered_groups(db, priority, status, lob, oem, node_type, split)
    S = VulnHostState

    def fold(rows) -> Counter:
        out: Counter = Counter()
        for attr, began, ended, n in rows:
            out[(_label(split, attr), began, ended)] += int(n or 0)
        return out

    # Host pairs: the per-host scan dates where the vulnerability has them ...
    is_fixed = S.status == "fixed"
    began = func.coalesce(_utc_day(S.first_seen_at), fg.c.first_day)
    ended = case((is_fixed, _utc_day(S.fixed_at)), else_=fg.c.ended_day)
    pair_q = db.query(fg.c.attr, began, ended, func.count()).join(S, S.group_key == fg.c.group_key)
    if lob:
        pair_q = pair_q.filter(S.lob.in_(lob))
    pairs = fold(pair_q.group_by(fg.c.attr, began, ended))
    # ... and its host count where it has no per-host history.
    has_state = exists().where(S.group_key == fg.c.group_key)
    if lob:
        has_state = exists().where(S.group_key == fg.c.group_key, S.lob.in_(lob))
    weight = func.greatest(1, func.coalesce(fg.c.host_count, 0))
    pairs += fold(
        db.query(fg.c.attr, fg.c.first_day, fg.c.ended_day, func.sum(weight)).filter(~has_state)
        .group_by(fg.c.attr, fg.c.first_day, fg.c.ended_day)
    )

    uniques = fold(
        db.query(fg.c.attr, fg.c.first_day, fg.c.ended_day, func.count())
        .group_by(fg.c.attr, fg.c.first_day, fg.c.ended_day)
    )

    # CVEs: per (CVE, series) the earliest start and, when every vulnerability carrying it is
    # closed, the latest close; then counted per (series, start, end). The unsplit headline
    # treats a CVE once whatever series carry it.
    cve_rows = (
        db.query(fg.c.attr.label("attr"), func.upper(func.unnest(fg.c.cve_list)).label("cve"),
                 fg.c.first_day.label("first_day"), fg.c.ended_day.label("ended_day"))
        .subquery("cr")
    )

    def per_cve(by_attr: bool) -> Counter:
        keys = [cve_rows.c.cve] + ([cve_rows.c.attr] if by_attr else [])
        inner = (
            db.query(
                (cve_rows.c.attr if by_attr else literal("All")).label("attr"),
                func.min(cve_rows.c.first_day).label("began"),
                case((func.bool_or(cve_rows.c.ended_day.is_(None)), None),
                     else_=func.max(cve_rows.c.ended_day)).label("ended"),
            )
            .group_by(*keys)
            .subquery("pc")
        )
        rows = db.query(inner.c.attr, inner.c.began, inner.c.ended, func.count()).group_by(
            inner.c.attr, inner.c.began, inner.c.ended)
        if by_attr:
            return fold(rows)
        out: Counter = Counter()
        for _attr, b, e, n in rows:
            out[("All", b, e)] += int(n)
        return out

    return pairs, uniques, per_cve(True), per_cve(False)


@router.get("/options", response_model=FilterOptions)
def options(db: Session = Depends(get_db)) -> FilterOptions:
    G = VulnerabilityGroup

    def values(col) -> list:
        return [v for (v,) in db.query(col).distinct()]

    return FilterOptions(
        priority=PRIORITY_ORDER,
        status=[{"value": k, "label": v} for k, v in STATUS_LABELS.items()],
        lob=sorted({v for v in values(G.lob) if v}),
        oem_vendor=sorted({v or "Unknown OEM" for v in values(G.oem_vendor)}),
        node_type=sorted({v for v in values(G.node_type) if v}),
    )


@router.get("", response_model=AnalyticsOut)
def analytics(
    measure: str = "new",
    unit: str = "vulnerabilities",
    date_from: date | None = None,
    date_to: date | None = None,
    interval: str = "auto",
    split_by: str = "none",
    priority: list[str] = Query(default=[]),
    status: list[str] = Query(default=[]),
    lob: list[str] = Query(default=[]),
    oem_vendor: list[str] = Query(default=[]),
    node_type: list[str] = Query(default=[]),
    db: Session = Depends(get_db),
) -> AnalyticsOut:
    if measure not in MEASURES or unit not in UNITS or split_by not in SPLITS:
        raise HTTPException(status_code=400, detail="Unknown measure, unit or split.")
    today = datetime.now(timezone.utc).date()
    date_to = min(date_to or today, today)
    date_from = date_from or (date_to - timedelta(days=29))
    if date_from > date_to:
        raise HTTPException(status_code=400, detail="'From' is after 'To'.")
    if interval not in ("day", "week", "month"):
        interval = _auto_interval(date_from, date_to)
    periods = _periods(date_from, date_to, interval)

    pairs, uniques, cves, unsplit_cves = _event_counts(db, priority, status, lob, oem_vendor, node_type, split_by)
    data = {"vulnerabilities": pairs, "unique": uniques, "cves": cves}
    # The headline totals never depend on the split: a CVE carried by a critical and a high
    # vulnerability is one CVE, even though the split chart shows it under both.
    totals_data = {"vulnerabilities": pairs, "unique": uniques, "cves": unsplit_cves}

    def count(items, start: date, end: date) -> dict[str, int]:
        out: dict[str, int] = defaultdict(int)
        for (attr, began, ended), weight in items.items():
            if measure == "new":
                hit = began is not None and start <= began <= end
            elif measure == "remediated":
                hit = ended is not None and start <= ended <= end
            else:  # open at the end of the period
                hit = began is not None and began <= end and (ended is None or ended > end)
            if hit:
                out[attr] += weight
        return out

    points = []
    keys: set[str] = set()
    for p_start, p_end in periods:
        values = dict(count(data[unit], p_start, p_end))
        keys.update(values)
        points.append(SeriesPoint(period_start=p_start, period_end=p_end, values=values,
                                  total=sum(values.values())))

    range_start, range_end = date_from, date_to
    if measure == "open":
        totals = {u: sum(count(totals_data[u], range_end, range_end).values()) for u in UNITS}
        by_series = dict(count(data[unit], range_end, range_end))
    else:
        totals = {u: sum(count(totals_data[u], range_start, range_end).values()) for u in UNITS}
        by_series = dict(count(data[unit], range_start, range_end))

    order = PRIORITY_ORDER if split_by == "priority" else None
    series_keys = sorted(keys | set(by_series), key=lambda k: (order.index(k) if order and k in order else 99, -by_series.get(k, 0), k))
    return AnalyticsOut(
        measure=measure, unit=unit, interval=interval, date_from=date_from, date_to=date_to,
        split_by=split_by, series_keys=series_keys, points=points, totals=totals,
        by_series=by_series,
    )
