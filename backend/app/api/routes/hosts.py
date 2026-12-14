import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.cache import memo
from app.db.lob_scope import get_scoped
from app.api.deps import get_db
from app.models.host_asset import CRITICALITY_RANK, HostAsset
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.schemas.dashboard import CountBucket
from app.schemas.hosts import HostDetailOut, HostListResponse, HostScanOut, HostSummaryOut, HostUpdate
from app.schemas.vulnerability_groups import VulnerabilityGroupOut
from app.settings_store import get_criticality_rules, get_telecom_profile
from app.vulnerability_groups.queries import get_severity_counts_by_host
from app.remediation.ownership import get_rules as ownership_rules

router = APIRouter(prefix="/api/hosts", tags=["hosts"])


def _host_columns():
    from sqlalchemy import Text, case, func, literal

    return {
        "host": func.coalesce(HostAsset.host_fqdn, HostAsset.host_ip, HostAsset.netbios_name),
        "host_ip": HostAsset.host_ip,
        "host_fqdn": HostAsset.host_fqdn,
        "netbios_name": HostAsset.netbios_name,
        "lob": HostAsset.lob,
        "node_type": HostAsset.node_type,
        "owner": HostAsset.owner,
        "oem": HostAsset.oem,
        "support_org": HostAsset.support_org,
        "software_version": HostAsset.software_version,
        "criticality": HostAsset.criticality,
        "operating_system": HostAsset.operating_system,
        "scanner_uuid": HostAsset.scanner_uuid,
        "last_credentialed": case((HostAsset.last_credentialed.is_(None), literal("Unknown")),
                                  (HostAsset.last_credentialed.is_(True), literal("Yes")), else_=literal("No")),
        "last_scanned_at": case((HostAsset.last_scanned_at.is_(None), literal("Never")),
                                else_=func.to_char(HostAsset.last_scanned_at, "DD/MM/YYYY")),
        "scan_count": func.cast(HostAsset.scan_count, Text),
    }


def _host_expr(key: str):
    if key.startswith("cf."):
        return HostAsset.custom_fields[key[3:]].astext
    return _host_columns().get(key)


def _host_filters(query, cf: str | None, except_key: str | None = None):
    import json

    try:
        filters = json.loads(cf) if cf else {}
    except ValueError:
        filters = {}
    for key, f in (filters or {}).items():
        if key == except_key or not isinstance(f, dict):
            continue
        expr = _host_expr(key)
        if expr is None:
            continue
        values = [str(v) for v in (f.get("values") or [])][:500]
        text = (f.get("text") or "").strip()
        if values:
            query = query.filter(expr.in_(values))
        if text:
            query = query.filter(expr.ilike(f"%{text}%"))
    return query


@router.get("/facets")
def host_facets(column: str, db: Session = Depends(get_db), lob: str | None = None,
                scanned: str | None = None, cf: str | None = None) -> list[dict]:
    from sqlalchemy import func

    expr = _host_expr(column)
    if expr is None:
        raise HTTPException(status_code=400, detail=f"Column {column!r} cannot be filtered")
    query = _host_filters(db.query(HostAsset), cf, except_key=column)
    if lob is not None:
        query = query.filter(HostAsset.lob == lob)
    if scanned == "yes":
        query = query.filter((HostAsset.scan_count > 0) | HostAsset.last_scanned_at.isnot(None))
    elif scanned == "no":
        query = query.filter(((HostAsset.scan_count == 0) | HostAsset.scan_count.is_(None)) & HostAsset.last_scanned_at.is_(None))
    label = expr.label("v")
    rows = (query.with_entities(label, func.count(HostAsset.id)).group_by(label)
            .order_by(func.count(HostAsset.id).desc()).limit(300).all())
    return [{"value": v, "count": n} for v, n in rows if v not in (None, "")]


@router.get("", response_model=HostListResponse)
def list_hosts(
    db: Session = Depends(get_db),
    lob: str | None = None,
    node_type: str | None = None,
    owner: str | None = None,
    criticality: str | None = None,
    search: str | None = None,
    scanned: str | None = None,  # "yes" | "no" - "no" = only known from an inventory
    exposed: bool | None = None,
    edr: bool | None = None,
    cf: str | None = None,
    # Up to 50k in one response for the LOB workspace, which filters its hosts in the
    # browser: one request means criticality is worked out once, not once per 500-row page.
    limit: int = Query(default=100, ge=1, le=50000),
    offset: int = Query(default=0, ge=0),
) -> HostListResponse:
    query = _host_filters(db.query(HostAsset), cf)
    if lob is not None:
        query = query.filter(HostAsset.lob == lob)
    if node_type is not None:
        query = query.filter(HostAsset.node_type == node_type)
    if owner is not None:
        query = query.filter(HostAsset.owner == owner)
    if criticality is not None:
        query = query.filter(HostAsset.criticality == criticality)
    if exposed is not None:
        query = query.filter(HostAsset.internet_exposed.is_(True) if exposed else HostAsset.internet_exposed.isnot(True))
    if edr is not None:
        query = query.filter(HostAsset.edr_installed.is_(True) if edr else HostAsset.edr_installed.isnot(True))
    if scanned == "yes":
        query = query.filter((HostAsset.scan_count > 0) | HostAsset.last_scanned_at.isnot(None))
    elif scanned == "no":
        query = query.filter(
            ((HostAsset.scan_count == 0) | HostAsset.scan_count.is_(None))
            & HostAsset.last_scanned_at.is_(None)
        )
    if search:
        like = f"%{search}%"
        query = query.filter(
            (HostAsset.host_ip.ilike(like))
            | (HostAsset.host_fqdn.ilike(like))
            | (HostAsset.netbios_name.ilike(like))
        )

    # Ranked: most critical node first, then the worst open findings, so the asset list and
    # the LOB workspace read as a to-do list rather than an alphabetical inventory. The whole
    # ranking is cached per (filters, LOB scope, data + settings version) - app/cache.py - so
    # paging through it, or coming back to it, costs one page load.
    ranked_ids, crit = _ranking(db, (lob, node_type, owner, criticality, search, scanned, exposed, edr, cf))
    total = len(ranked_ids)
    page_ids = ranked_ids[offset: offset + limit]
    loaded = {h.id: h for h in db.query(HostAsset).filter(HostAsset.id.in_(page_ids))} if page_ids else {}
    counts_by_host = get_severity_counts_by_host(db, page_ids)

    rules = ownership_rules(db)
    inventoried = _inventoried(db, page_ids)
    items = [_summary(loaded[i], counts_by_host.get(i, []), crit[i], rules) for i in page_ids if i in loaded]
    for item in items:
        item.in_inventory = item.id in inventoried
    return HostListResponse(total=total, items=items)


def _inventoried(db: Session, host_ids: list) -> set:
    """The hosts among `host_ids` that an inventory row names."""
    from app.models.inventory_import import InventoryRecord

    if not host_ids:
        return set()
    out: set = set()
    for start in range(0, len(host_ids), 5000):
        chunk = host_ids[start:start + 5000]
        out |= {r[0] for r in db.query(InventoryRecord.matched_host_asset_id)
                .filter(InventoryRecord.matched_host_asset_id.in_(chunk)).distinct()}
    return out


@memo(namespaces=("data", "settings"), ttl=600, scoped=True, copy_result=False)
def _ranking(db: Session, filters: tuple) -> tuple[list, dict]:
    """(host ids in rank order, {id: NodeCriticality}) for one filter combination."""
    from sqlalchemy import func, literal

    from app.prioritization.pipeline import host_node_criticality

    lob, node_type, owner, criticality, search, scanned, exposed, edr, cf = filters
    query = _host_filters(db.query(HostAsset), cf)
    if lob is not None:
        query = query.filter(HostAsset.lob == lob)
    if node_type is not None:
        query = query.filter(HostAsset.node_type == node_type)
    if owner is not None:
        query = query.filter(HostAsset.owner == owner)
    if criticality is not None:
        query = query.filter(HostAsset.criticality == criticality)
    if exposed is not None:
        query = query.filter(HostAsset.internet_exposed.is_(True) if exposed else HostAsset.internet_exposed.isnot(True))
    if edr is not None:
        query = query.filter(HostAsset.edr_installed.is_(True) if edr else HostAsset.edr_installed.isnot(True))
    if scanned == "yes":
        query = query.filter((HostAsset.scan_count > 0) | HostAsset.last_scanned_at.isnot(None))
    elif scanned == "no":
        query = query.filter(
            ((HostAsset.scan_count == 0) | HostAsset.scan_count.is_(None))
            & HostAsset.last_scanned_at.is_(None)
        )
    if search:
        like = f"%{search}%"
        query = query.filter(
            (HostAsset.host_ip.ilike(like))
            | (HostAsset.host_fqdn.ilike(like))
            | (HostAsset.netbios_name.ilike(like))
        )

    rules = get_criticality_rules(db)
    catalog = telecom_catalog(db)
    # Only the custom fields the criticality rules read, not every host's whole JSON.
    rule_fields = sorted(k for k in rules if k != "node_type")
    custom = (
        func.jsonb_build_object(*[x for k in rule_fields for x in (literal(k), HostAsset.custom_fields[k])])
        if rule_fields else literal(None)
    )
    ranked = query.with_entities(
        HostAsset.id, HostAsset.criticality, HostAsset.node_type, custom, HostAsset.host_key
    ).all()
    # Criticality depends only on (label, node type, rule fields): worked out once per
    # distinct combination, not once per host.
    from types import SimpleNamespace

    by_combo: dict = {}
    crit: dict = {}
    for h in ranked:
        combo = (h[1], h[2], repr(sorted((h[3] or {}).items())))
        value = by_combo.get(combo)
        if value is None:
            value = by_combo[combo] = host_node_criticality(
                SimpleNamespace(criticality=h[1], node_type=h[2], custom_fields=h[3] or {}), rules, catalog)
        crit[h[0]] = value
    worst = _worst_counts(db)
    none = (0, 0, 0, 0)
    ranked.sort(key=lambda h: (-crit[h[0]].value, tuple(-n for n in worst.get(h[0], none)), h[4]))
    return [h[0] for h in ranked], crit


@memo(namespaces=("settings",), copy_result=False)
def telecom_catalog(db: Session):
    """The telecom node catalog built from the stored profile, once per settings version."""
    from app.prioritization.telecom_catalog import TelecomCatalog

    return TelecomCatalog(get_telecom_profile(db))


@memo(namespaces=("data",), ttl=600, scoped=True, copy_result=False)
def _worst_counts(db: Session) -> dict:
    """Per host: distinct vulnerabilities at (critical, high, medium, low), in one aggregate
    for every host in scope, cached per data version and shared by every filter.

    The same numbers as get_severity_counts_by_host, but only the four the ranking reads and
    without an IN list of every host id (20k ids at a 10-lakh-finding estate)."""
    from sqlalchemy import func, select

    VGI, G = VulnerabilityGroupInstance, VulnerabilityGroup
    distinct_group = func.distinct(VGI.vulnerability_group_id)
    query = (
        select(
            VGI.host_asset_id,
            *(func.count(distinct_group).filter(G.max_severity == k) for k in ("critical", "high", "medium", "low")),
        )
        .join(G, G.id == VGI.vulnerability_group_id)
        .group_by(VGI.host_asset_id)
    )
    rows = db.execute(query).all()
    return {r[0]: tuple(r[1:]) for r in rows}


@router.patch("/{host_id}", response_model=HostSummaryOut)
def update_host(
    host_id: uuid.UUID,
    body: HostUpdate,
    db: Session = Depends(get_db),
) -> HostSummaryOut:
    """Updates the editable per-asset fields. criticality is validated against
    CRITICALITY_RANK so a typo cannot poison the node_criticality signal."""

    host = get_scoped(db, HostAsset, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="Host not found")

    # exclude_unset distinguishes "field omitted" from "explicitly null", so the UI can clear
    # an assigned criticality back to unset.
    data = body.model_dump(exclude_unset=True)
    if "criticality" in data:
        criticality = data["criticality"]
        if criticality is not None and criticality not in CRITICALITY_RANK:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid criticality {criticality!r}; must be one of "
                + ", ".join(CRITICALITY_RANK),
            )
    regroup = "node_type" in data and (data["node_type"] or None) != host.node_type
    for key in ("criticality", "owner", "internet_exposed", "edr_installed", "node_type", "oem", "support_org",
                "software_version"):
        if key in data:
            value = data[key]
            setattr(host, key, value.strip() or None if isinstance(value, str) else value)
    db.add(host)
    db.commit()
    db.refresh(host)
    _rescore_host(db, host, regroup=regroup)

    return _summary(host, get_severity_counts_by_host(db, [host.id]).get(host.id, []), _criticality(db, host), ownership_rules(db))


def _criticality(db: Session, host: HostAsset):
    from app.prioritization.pipeline import host_node_criticality

    return host_node_criticality(host, get_criticality_rules(db), telecom_catalog(db))


def _rescore_host(db: Session, host: HostAsset, regroup: bool = False) -> None:
    """Criticality, exposure, EDR and node type all feed the score of every vulnerability on
    this asset; rescore them now so the list never shows a score built on the old values.
    A node type change also moves the findings to the right group (node type is part of the
    vulnerability's identity), so the asset's LOB is regrouped first."""
    from app.prioritization.pipeline import prioritize_dedup_keys

    try:
        touched: set[str] = set()
        if regroup:
            from app.grouping.pipeline import regroup_lob
            from app.models.line_of_business import LineOfBusiness

            lob = db.query(LineOfBusiness).filter(LineOfBusiness.name == host.lob).first() if host.lob else None
            touched |= regroup_lob(db, lob.id if lob is not None else None)
        touched |= {
            r[0] for r in db.query(VulnerabilityGroup.dedup_key)
            .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.vulnerability_group_id == VulnerabilityGroup.id)
            .filter(VulnerabilityGroupInstance.host_asset_id == host.id).distinct().all()
        }
        if touched:
            prioritize_dedup_keys(db, touched)
    except Exception:  # noqa: BLE001 - the edit itself is saved; the next rescore catches up
        import logging

        logging.getLogger(__name__).exception("Rescore after asset edit failed")
        db.rollback()


def _summary(h: HostAsset, severity_counts: list, crit=None, rules: list | None = None) -> HostSummaryOut:
    from app.remediation.ownership import party_for

    return HostSummaryOut(
        oem=h.oem,
        support_org=h.support_org,
        software_version=h.software_version,
        responsible_party=party_for(h, rules or []),
        id=h.id,
        host_ip=h.host_ip,
        host_fqdn=h.host_fqdn,
        netbios_name=h.netbios_name,
        node_type=h.node_type,
        owner=h.owner,
        lob=h.lob,
        criticality=h.criticality,
        custom_fields=h.custom_fields or {},
        scanner_uuid=h.scanner_uuid,
        mac_address=h.mac_address,
        operating_system=h.operating_system,
        last_scanned_at=h.last_scanned_at,
        last_credentialed=h.last_credentialed,
        scan_count=h.scan_count or 0,
        internet_exposed=h.internet_exposed,
        edr_installed=h.edr_installed,
        severity_counts=severity_counts,
        node_criticality=crit.value if crit is not None else None,
        node_criticality_source=crit.source if crit is not None else None,
        node_criticality_reason=crit.reason if crit is not None else None,
    )


@router.get("/{host_id}", response_model=HostDetailOut)
def get_host(host_id: uuid.UUID, db: Session = Depends(get_db)) -> HostDetailOut:
    host = get_scoped(db, HostAsset, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="Host not found")

    group_ids = (
        db.query(VulnerabilityGroupInstance.vulnerability_group_id)
        .filter(VulnerabilityGroupInstance.host_asset_id == host_id)
        .distinct()
    )
    groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id.in_(group_ids)).all()

    severity_counts: dict[str, int] = {}
    for g in groups:
        severity_counts[g.max_severity] = severity_counts.get(g.max_severity, 0) + 1

    groups.sort(key=lambda g: -(g.risk_score or -1))
    summary = _summary(host, [CountBucket(key=k, count=v) for k, v in severity_counts.items()], _criticality(db, host), ownership_rules(db))
    return HostDetailOut(
        **summary.model_dump(),
        vulnerability_groups=[VulnerabilityGroupOut.model_validate(g) for g in groups],
    )


@router.get("/{host_id}/scans", response_model=list[HostScanOut])
def host_scans(host_id: uuid.UUID, db: Session = Depends(get_db)) -> list[HostScanOut]:
    """Every scan that covered this asset, newest first - when, how, and what it found."""
    from app.models.host_scan import HostScan
    from app.models.scan_import import ScanImport

    rows = (
        db.query(HostScan, ScanImport.filename, ScanImport.source)
        .join(ScanImport, ScanImport.id == HostScan.scan_import_id)
        .filter(HostScan.host_asset_id == host_id)
        .order_by(HostScan.scan_ended_at.desc().nullslast())
        .limit(200)
        .all()
    )
    return [
        HostScanOut.model_validate(hs).model_copy(update={"scan_name": name, "scan_source": source})
        for hs, name, source in rows
    ]
