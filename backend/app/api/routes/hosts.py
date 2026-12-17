import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.cache import memo
from app.db.lob_scope import get_scoped
from app.api.deps import get_db
from app.models.host_asset import CRITICALITY_RANK, HostAsset
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.schemas.dashboard import CountBucket
from app.models.line_of_business import LineOfBusiness
from app.schemas.hosts import (
    HostDetailOut, HostListResponse, HostScanOut, HostSummaryOut, HostUpdate, HostUpdateOut,
)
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
    if key.startswith("attr."):
        # An inventory column kept as it was in the file (host_asset.inventory_attributes).
        return HostAsset.inventory_attributes[key[5:]].astext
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


def _has_vulns():
    from sqlalchemy import exists

    return exists().where(VulnerabilityGroupInstance.host_asset_id == HostAsset.id)


def _in_inventory():
    from sqlalchemy import exists

    from app.models.inventory_import import InventoryRecord

    return exists().where(InventoryRecord.matched_host_asset_id == HostAsset.id)


def _scanned():
    return (HostAsset.scan_count > 0) | HostAsset.last_scanned_at.isnot(None)


def _not_scanned():
    return ((HostAsset.scan_count == 0) | HostAsset.scan_count.is_(None)) & HostAsset.last_scanned_at.is_(None)


# The list's filters, in a fixed order - the key of the cached ranking.
_FILTER_KEYS = ("lob", "node_type", "owner", "criticality", "search", "scanned", "exposed", "edr", "cf",
                "has_vulns", "in_inventory")


def _apply_filters(query, f: dict):
    """Every list filter but the column ones in `cf` (applied by _host_filters)."""
    query = _host_filters(query, f.get("cf"))
    if f.get("lob") is not None:
        query = query.filter(HostAsset.lob == f["lob"])
    if f.get("node_type") is not None:
        query = query.filter(HostAsset.node_type == f["node_type"])
    if f.get("owner") is not None:
        query = query.filter(HostAsset.owner == f["owner"])
    if f.get("criticality") is not None:
        query = query.filter(HostAsset.criticality == f["criticality"])
    exposed, edr = f.get("exposed"), f.get("edr")
    if exposed is not None:
        query = query.filter(HostAsset.internet_exposed.is_(True) if exposed else HostAsset.internet_exposed.isnot(True))
    if edr is not None:
        query = query.filter(HostAsset.edr_installed.is_(True) if edr else HostAsset.edr_installed.isnot(True))
    if f.get("scanned") == "yes":
        query = query.filter(_scanned())
    elif f.get("scanned") == "no":
        query = query.filter(_not_scanned())
    if f.get("has_vulns") == "yes":
        query = query.filter(_has_vulns())
    elif f.get("has_vulns") == "no":
        query = query.filter(~_has_vulns())
    if f.get("in_inventory") == "yes":
        query = query.filter(_in_inventory())
    elif f.get("in_inventory") == "no":
        query = query.filter(~_in_inventory())
    search = (f.get("search") or "").strip()
    if search:
        like = f"%{search}%"
        query = query.filter(
            (HostAsset.host_ip.ilike(like))
            | (HostAsset.host_fqdn.ilike(like))
            | (HostAsset.netbios_name.ilike(like))
            | (HostAsset.node_type.ilike(like))
            | (HostAsset.custom_fields["node_name"].astext.ilike(like))
        )
    return query


@router.get("/facets")
def host_facets(column: str, db: Session = Depends(get_db), lob: str | None = None,
                scanned: str | None = None, cf: str | None = None, has_vulns: str | None = None,
                in_inventory: str | None = None, search: str | None = None) -> list[dict]:
    from sqlalchemy import func

    expr = _host_expr(column)
    if expr is None:
        raise HTTPException(status_code=400, detail=f"Column {column!r} cannot be filtered")
    query = _host_filters(db.query(HostAsset), cf, except_key=column)
    query = _apply_filters(query, {"lob": lob, "scanned": scanned, "has_vulns": has_vulns,
                                   "in_inventory": in_inventory, "search": search})
    label = expr.label("v")
    rows = (query.with_entities(label, func.count(HostAsset.id)).group_by(label)
            .order_by(func.count(HostAsset.id).desc()).limit(300).all())
    return [{"value": v, "count": n} for v, n in rows if v not in (None, "")]


# Sorts other than the default risk ranking, worked out by the database (ORDER BY + LIMIT),
# so paging an 80,000-asset estate by name or last scan costs one indexed query a page.
def _sort_columns():
    from sqlalchemy import func

    return {
        "name": func.lower(func.coalesce(HostAsset.custom_fields["node_name"].astext, HostAsset.host_fqdn,
                                         HostAsset.netbios_name, HostAsset.host_ip)),
        "host": func.lower(func.coalesce(HostAsset.host_fqdn, HostAsset.host_ip, HostAsset.netbios_name)),
        "ip": HostAsset.host_ip,
        "node_type": HostAsset.node_type,
        "lob": HostAsset.lob,
        "owner": HostAsset.owner,
        "oem": HostAsset.oem,
        "support_org": HostAsset.support_org,
        "software_version": HostAsset.software_version,
        "criticality": HostAsset.criticality,
        "last_scanned": HostAsset.last_scanned_at,
        "scan_count": HostAsset.scan_count,
    }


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
    has_vulns: str | None = None,  # "yes" | "no" - any vulnerability (open or not) on it
    in_inventory: str | None = None,  # "yes" | "no" - an inventory row names it
    # risk (default: most critical node, then worst open findings), or a column (name, ip,
    # node_type, lob, owner, oem, support_org, software_version, criticality, last_scanned,
    # scan_count), or attr:<inventory column>.
    sort: str = "risk",
    dir: str = "asc",
    # False leaves inventory_attributes out of each row (a client loading many rows for joins).
    attributes: bool = True,
    # Up to 50k in one response for callers that filter in the browser; the console pages.
    limit: int = Query(default=100, ge=1, le=50000),
    offset: int = Query(default=0, ge=0),
) -> HostListResponse:
    from sqlalchemy import func

    filters = {"lob": lob, "node_type": node_type, "owner": owner, "criticality": criticality, "search": search,
               "scanned": scanned, "exposed": exposed, "edr": edr, "cf": cf, "has_vulns": has_vulns,
               "in_inventory": in_inventory}
    if sort in ("risk", "", None):
        # Ranked: most critical node first, then the worst open findings, so the asset list
        # reads as a to-do list rather than an alphabetical inventory. The whole ranking is
        # cached per (filters, LOB scope, data + settings version) - app/cache.py - so paging
        # through it, or coming back to it, costs one page load.
        ranked_ids, crit = _ranking(db, tuple(filters[k] for k in _FILTER_KEYS))
        if dir == "desc":
            ranked_ids = ranked_ids[::-1]
        total = len(ranked_ids)
        page_ids = ranked_ids[offset: offset + limit]
    else:
        if sort.startswith("attr:"):
            expr = func.lower(HostAsset.inventory_attributes[sort[5:]].astext)
        elif sort == "vulns":
            from sqlalchemy import select

            expr = (select(func.count(func.distinct(VulnerabilityGroupInstance.vulnerability_group_id)))
                    .where(VulnerabilityGroupInstance.host_asset_id == HostAsset.id).scalar_subquery())
        else:
            expr = _sort_columns().get(sort)
            if expr is None:
                raise HTTPException(status_code=400, detail=f"Cannot sort by {sort!r}")
        query = _apply_filters(db.query(HostAsset.id), filters)
        total = _count(db, filters)
        order = expr.desc().nullslast() if dir == "desc" else expr.asc().nullslast()
        page_ids = [r[0] for r in query.order_by(order, HostAsset.host_key).offset(offset).limit(limit)]
        crit = None
    loaded = {h.id: h for h in db.query(HostAsset).filter(HostAsset.id.in_(page_ids))} if page_ids else {}
    if crit is None:
        from app.prioritization.pipeline import host_node_criticality

        rules_c, catalog = get_criticality_rules(db), telecom_catalog(db)
        crit = {i: host_node_criticality(h, rules_c, catalog) for i, h in loaded.items()}
    counts_by_host = get_severity_counts_by_host(db, page_ids)

    rules = ownership_rules(db)
    inventoried = _inventoried(db, page_ids)
    sources = _inventory_sources(db, [h.inventory_import_id for h in loaded.values()])
    items = [_summary(loaded[i], counts_by_host.get(i, []), crit.get(i), rules, sources) for i in page_ids if i in loaded]
    eol = _eol_hosts(db, page_ids)
    for item in items:
        item.in_inventory = item.id in inventoried
        item.end_of_life = item.id in eol
        if not attributes:
            item.inventory_attributes = {}
    return HostListResponse(total=total, items=items)


def _eol_hosts(db: Session, host_ids: list) -> set:
    """Hosts among `host_ids` carrying a vulnerability the scanner marks past its security end
    of life (the end_of_life tag, from Tenable's "Security End of Life Date")."""
    if not host_ids:
        return set()
    return {
        r[0] for r in db.query(VulnerabilityGroupInstance.host_asset_id)
        .join(VulnerabilityGroup, VulnerabilityGroup.id == VulnerabilityGroupInstance.vulnerability_group_id)
        .filter(VulnerabilityGroupInstance.host_asset_id.in_(host_ids))
        .filter(VulnerabilityGroup.tags.any("end_of_life"))
        .distinct()
    }


@memo(namespaces=("data",), ttl=600, scoped=True)
def _count(db: Session, filters: dict) -> int:
    from sqlalchemy import func

    return _apply_filters(db.query(func.count(HostAsset.id)), filters).scalar() or 0


@router.get("/counts")
def host_counts(db: Session = Depends(get_db), lob: str | None = None) -> dict:
    """How the estate splits: every asset, scanned or not, in an inventory or not, with any
    vulnerability - one aggregate, so the asset page shows the whole 80,000 at once."""
    return _host_counts(db, lob)


@memo(namespaces=("data",), ttl=600, scoped=True)
def _host_counts(db: Session, lob: str | None) -> dict:
    from sqlalchemy import func

    scanned, inv, vulns = _scanned(), _in_inventory(), _has_vulns()
    query = db.query(
        func.count(HostAsset.id),
        func.count(HostAsset.id).filter(scanned),
        func.count(HostAsset.id).filter(inv),
        func.count(HostAsset.id).filter(vulns),
    )
    if lob is not None:
        query = query.filter(HostAsset.lob == lob)
    edr_yes = HostAsset.edr_installed.is_(True)
    edr_cs = HostAsset.edr_details["source"].astext == "crowdstrike"
    exposed = HostAsset.internet_exposed.is_(True)
    query = query.add_columns(func.count(HostAsset.id).filter(edr_yes), func.count(HostAsset.id).filter(edr_cs),
                              func.count(HostAsset.id).filter(exposed),
                              func.count(HostAsset.id).filter(exposed, HostAsset.edr_installed.isnot(True)))
    total, n_scanned, n_inv, n_vulns, n_edr, n_cs, n_exposed, n_exposed_no_edr = (int(x or 0) for x in query.one())
    by_lob_q = db.query(HostAsset.lob, func.count(HostAsset.id), func.count(HostAsset.id).filter(edr_yes),
                        func.count(HostAsset.id).filter(edr_cs), func.count(HostAsset.id).filter(exposed))
    if lob is not None:
        by_lob_q = by_lob_q.filter(HostAsset.lob == lob)
    by_lob = sorted(({"lob": name, "count": int(n), "edr": int(e or 0), "crowdstrike": int(c or 0),
                      "no_edr": int(n) - int(e or 0), "internet_exposed": int(x or 0)}
                     for name, n, e, c, x in by_lob_q.group_by(HostAsset.lob)),
                    key=lambda r: -r["count"])
    return {
        "total": total,
        "scanned": n_scanned,
        "not_scanned": total - n_scanned,
        "in_inventory": n_inv,
        "not_in_inventory": total - n_inv,
        "with_vulns": n_vulns,
        "without_vulns": total - n_vulns,
        # Real EDR figures for the whole estate (the browser holds only part of a large one).
        "edr": n_edr,
        "no_edr": total - n_edr,
        "crowdstrike": n_cs,
        "internet_exposed": n_exposed,
        "exposed_no_edr": n_exposed_no_edr,
        "by_lob": by_lob,
    }


@router.get("/attribute-columns")
def attribute_columns(db: Session = Depends(get_db), lob: str | None = None) -> list[dict]:
    """The inventory columns kept on assets beyond the template fields (their original
    headers), with how many assets carry each - what the asset table's Columns picker offers."""
    return _attribute_columns(db, lob)


@memo(namespaces=("data",), ttl=600, scoped=True)
def _attribute_columns(db: Session, lob: str | None) -> list[dict]:
    from sqlalchemy import func, select

    inner = select(func.jsonb_object_keys(HostAsset.inventory_attributes).label("key")).where(
        HostAsset.inventory_attributes != {})
    if lob is not None:
        inner = inner.where(HostAsset.lob == lob)
    inner = inner.subquery()
    query = select(inner.c.key, func.count()).group_by(inner.c.key)
    rows = db.execute(query).all()
    return sorted(({"key": k, "count": int(n)} for k, n in rows), key=lambda r: (-r["count"], r["key"]))[:500]


def _inventory_sources(db: Session, import_ids) -> dict:
    """{inventory import id: {import_id, filename, uploaded_at}} for the asset detail/list."""
    from app.models.inventory_import import InventoryImport

    wanted = {i for i in import_ids if i is not None}
    if not wanted:
        return {}
    return {
        r.id: {"import_id": str(r.id), "filename": r.filename,
               "uploaded_at": r.uploaded_at.isoformat() if r.uploaded_at else None}
        for r in db.query(InventoryImport.id, InventoryImport.filename, InventoryImport.uploaded_at)
        .filter(InventoryImport.id.in_(wanted))
    }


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

    query = _apply_filters(db.query(HostAsset), dict(zip(_FILTER_KEYS, filters)))

    rules = get_criticality_rules(db)
    catalog = telecom_catalog(db)
    # Only the custom fields the criticality rules read, not every host's whole JSON.
    rule_fields = sorted(k for k in rules if k != "node_type")
    custom = (
        func.jsonb_build_object(*[x for k in rule_fields for x in (literal(k), HostAsset.custom_fields[k])])
        if rule_fields else literal(None)
    )
    ranked = query.with_entities(
        HostAsset.id, HostAsset.criticality, HostAsset.node_type, custom, HostAsset.host_key,
        HostAsset.oem, HostAsset.support_org, HostAsset.lob,
    ).all()
    # Criticality depends only on (label, node type, rule fields): worked out once per
    # distinct combination, not once per host.
    from types import SimpleNamespace

    by_combo: dict = {}
    crit: dict = {}
    for h in ranked:
        combo = (h[1], h[2], repr(sorted((h[3] or {}).items())), h[5], h[6], h[7])
        value = by_combo.get(combo)
        if value is None:
            value = by_combo[combo] = host_node_criticality(
                SimpleNamespace(criticality=h[1], node_type=h[2], custom_fields=h[3] or {},
                                oem=h[5], support_org=h[6], lob=h[7]), rules, catalog)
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


@router.patch("/{host_id}", response_model=HostUpdateOut)
def update_host(
    host_id: uuid.UUID,
    body: HostUpdate,
    db: Session = Depends(get_db),
) -> HostUpdateOut:
    """Updates the editable per-asset fields. criticality is validated against
    CRITICALITY_RANK so a typo cannot poison the node_criticality signal.

    node_type may be set to null (unclassified). oem / support_org / software_version are
    written to their template fields too (custom_fields oem / msp / os_version), which is
    what dedup and the field summaries read. When the edit changes the asset's dedup identity
    under its LOB's rule, the asset is regrouped in a background job (regroup_job_id);
    nothing is scored here unless automatic prioritization is on."""
    from app.grouping.pipeline import rulebook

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
    lob = db.query(LineOfBusiness).filter(LineOfBusiness.name == host.lob).first() if host.lob else None
    builder = rulebook(db).for_lob_id(lob.id if lob is not None else None)

    def identity() -> tuple:
        return builder.host_signature(node_type=host.node_type, custom=host.custom_fields, host_fqdn=host.host_fqdn,
                                      attributes=host.inventory_attributes)

    before = identity()
    custom = dict(host.custom_fields or {})
    for key in ("criticality", "owner", "internet_exposed", "edr_installed", "node_type", "oem", "support_org",
                "software_version"):
        if key in data:
            value = data[key]
            value = (" ".join(value.split()) or None) if isinstance(value, str) else value
            setattr(host, key, value)
            template_key = _TEMPLATE_KEY_OF.get(key)
            if template_key is not None:
                if value is None:
                    custom.pop(template_key, None)
                else:
                    custom[template_key] = value
    for key, value in (data.get("custom_fields") or {}).items():
        key = str(key).strip()
        if not key:
            continue
        value = " ".join(str(value).split()) if value is not None else ""
        if value:
            custom[key] = value
        else:
            custom.pop(key, None)
        column = {"oem": "oem", "msp": "support_org", "os_version": "software_version"}.get(key)
        if column:
            setattr(host, column, value[:255] or None)
    host.custom_fields = custom
    regroup = identity() != before
    db.add(host)
    db.commit()
    db.refresh(host)
    job_id = _rescore_host(db, host, regroup=regroup, lob=lob)
    db.refresh(host)

    summary = _summary(host, get_severity_counts_by_host(db, [host.id]).get(host.id, []), _criticality(db, host),
                       ownership_rules(db))
    return HostUpdateOut(**summary.model_dump(), regroup_job_id=job_id)


# Asset columns that are also inventory template fields (custom_fields keys).
_TEMPLATE_KEY_OF = {"oem": "oem", "support_org": "msp", "software_version": "os_version"}


def _criticality(db: Session, host: HostAsset):
    from app.prioritization.pipeline import host_node_criticality

    return host_node_criticality(host, get_criticality_rules(db), telecom_catalog(db))


def _rescore_host(db: Session, host: HostAsset, regroup: bool = False, lob=None) -> str | None:
    """Criticality, exposure, EDR and node type all feed the score of every vulnerability on
    this asset. An identity change (node type, or a field of the LOB's dedup rule) moves its
    findings to the right groups first - only this asset's (regroup_hosts), in a background
    job whose id is returned. The vulnerabilities then go to the prioritization hand-off:
    queued, or rescored with automatic prioritization on."""
    from app.ingestion.handoff import rescore_keys

    try:
        keys = {
            r[0] for r in db.query(VulnerabilityGroup.dedup_key)
            .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.vulnerability_group_id == VulnerabilityGroup.id)
            .filter(VulnerabilityGroupInstance.host_asset_id == host.id).distinct().all()
        }
        if regroup and keys:
            from app.grouping.rebuild import start_host_regroup

            label = f"Regrouping {host.host_fqdn or host.host_ip or host.host_key} after an edit"
            job = start_host_regroup(db, lob.id if lob is not None else None, [host.id], label)
            return str(job.id)
        if keys:
            rescore_keys(db, keys)
    except Exception:  # noqa: BLE001 - the edit itself is saved; the next rescore catches up
        import logging

        logging.getLogger(__name__).exception("Rescore after asset edit failed")
        db.rollback()
    return None


def _summary(h: HostAsset, severity_counts: list, crit=None, rules: list | None = None,
             sources: dict | None = None) -> HostSummaryOut:
    from app.remediation.ownership import party_for

    return HostSummaryOut(
        inventory_attributes=h.inventory_attributes or {},
        inventory_source=(sources or {}).get(h.inventory_import_id),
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
        edr_details=getattr(h, "edr_details", None),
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
    summary = _summary(host, [CountBucket(key=k, count=v) for k, v in severity_counts.items()], _criticality(db, host),
                       ownership_rules(db), _inventory_sources(db, [host.inventory_import_id]))
    summary.in_inventory = bool(_inventoried(db, [host.id]))
    summary.end_of_life = any("end_of_life" in (g.tags or []) for g in groups)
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
