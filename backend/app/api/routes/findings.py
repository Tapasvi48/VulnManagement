from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.schemas.findings import FindingListResponse, FindingOut

router = APIRouter(prefix="/api/findings", tags=["findings"])

# Canonical raw_row key -> normalized CSV headers that carry the same value. Rows ingested
# before the parser learned these aliases only have them inside raw_row["source_columns"],
# keyed by the exact original header, so fall back to matching the header by shape.
_RAW_ROW_HEADER_ALIASES: dict[str, tuple[str, ...]] = {
    "protocol": ("protocol",),
    "port": ("port",),
    "cpe": ("cpe",),
    "cvss_v2_temporal_score": ("cvssv2temporalscore", "cvssv20temporalscore"),
    "cvss_v3_temporal_score": ("cvssv3temporalscore", "cvssv30temporalscore"),
    "cvss_v2_vector": ("cvssv2vector", "cvssv20vector"),
    "cvss_v3_vector": ("cvssv3vector", "cvssv30vector"),
    "exploit_ease": ("exploitease",),
}


def _normalize_header(header: str) -> str:
    return "".join(ch for ch in header.strip().lower() if ch.isalnum())


def _raw_value(raw_row: dict, key: str) -> str | None:
    """Read a scan field out of raw_row, falling back to the verbatim source columns."""
    value = raw_row.get(key)
    if value not in (None, ""):
        return str(value)

    source_columns = raw_row.get("source_columns")
    if not isinstance(source_columns, dict):
        return None
    wanted = _RAW_ROW_HEADER_ALIASES.get(key, (key,))
    for header, raw in source_columns.items():
        if raw in (None, "") or _normalize_header(str(header)) not in wanted:
            continue
        return str(raw)
    return None


def _raw_float(raw_row: dict, key: str) -> float | None:
    value = _raw_value(raw_row, key)
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _raw_columns():
    """Filterable raw-finding columns -> SQL text expressions (what the table shows)."""
    from sqlalchemy import Text, cast, func

    return {
        "vulnerability_name": NormalizedFinding.vulnerability_name,
        "plugin_name": RawFinding.plugin_name,
        "name": RawFinding.plugin_name,
        "severity": func.initcap(NormalizedFinding.normalized_severity),
        "host": func.coalesce(RawFinding.host_fqdn, RawFinding.host_ip),
        "host_ip": RawFinding.host_ip,
        "host_fqdn": RawFinding.host_fqdn,
        "plugin_id": RawFinding.plugin_id,
        "port": RawFinding.raw_row["port"].astext,
        "protocol": RawFinding.raw_row["protocol"].astext,
        "node_type": HostAsset.node_type,
        "lob": HostAsset.lob,
        "owner": HostAsset.owner,
        "oem_vendor": NormalizedFinding.oem_vendor,
        "software_product": NormalizedFinding.software_product,
        "cvss_v3_base_score": func.to_char(RawFinding.cvss_v3_score, "FM990.0"),
        "exploit_ease": RawFinding.raw_row["exploit_ease"].astext,
        "mac_address": RawFinding.mac_address,
    }


def _findings_query(db: Session, lob: str | None, search: str | None, severity: str | None,
                    cf: str | None, except_key: str | None = None):
    import json

    from sqlalchemy import func
    from sqlalchemy.dialects.postgresql import array as pg_array

    query = (
        db.query(NormalizedFinding, RawFinding, HostAsset)
        .join(RawFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .outerjoin(HostAsset, RawFinding.host_asset_id == HostAsset.id)
    )
    if lob is not None:
        # Scope to the LOB the scan was uploaded into (the segregation boundary).
        query = (
            query.join(ScanImport, RawFinding.scan_import_id == ScanImport.id)
            .join(LineOfBusiness, ScanImport.lob_id == LineOfBusiness.id)
            .filter(LineOfBusiness.name == lob)
        )
    if severity:
        query = query.filter(NormalizedFinding.normalized_severity == severity)
    if search:
        like = f"%{search}%"
        query = query.filter(
            RawFinding.plugin_name.ilike(like) | RawFinding.host_ip.ilike(like)
            | RawFinding.host_fqdn.ilike(like) | func.array_to_string(RawFinding.cve_list, " ").ilike(like)
        )
    columns = _raw_columns()
    try:
        filters = json.loads(cf) if cf else {}
    except ValueError:
        filters = {}
    for key, f in (filters or {}).items():
        if key == except_key or not isinstance(f, dict):
            continue
        text = (f.get("text") or "").strip()
        values = [str(v) for v in (f.get("values") or [])][:500]
        if key == "cve":
            if values:
                query = query.filter(RawFinding.cve_list.op("&&")(pg_array(values)))
            if text:
                query = query.filter(func.array_to_string(RawFinding.cve_list, " ").ilike(f"%{text}%"))
            continue
        expr = columns.get(key)
        if expr is None:
            continue
        if values:
            query = query.filter(expr.in_(values))
        if text:
            query = query.filter(expr.ilike(f"%{text}%"))
    return query


@router.get("/facets")
def finding_facets(
    column: str,
    db: Session = Depends(get_db),
    lob: str | None = None,
    search: str | None = None,
    severity: str | None = None,
    cf: str | None = None,
) -> list[dict]:
    from sqlalchemy import func, select

    query = _findings_query(db, lob, search, severity, cf, except_key=column)
    if column == "cve":
        sub = query.with_entities(RawFinding.cve_list.label("c")).subquery()
        inner = select(func.unnest(sub.c.c).label("v")).subquery()
        rows = db.execute(select(inner.c.v, func.count()).group_by(inner.c.v)
                          .order_by(func.count().desc()).limit(300)).all()
    else:
        expr = _raw_columns().get(column)
        if expr is None:
            raise HTTPException(status_code=400, detail=f"Column {column!r} cannot be filtered")
        label = expr.label("v")
        rows = (query.with_entities(label, func.count(RawFinding.id)).group_by(label)
                .order_by(func.count(RawFinding.id).desc()).limit(300).all())
    return [{"value": v, "count": n} for v, n in rows if v not in (None, "")]


@router.get("", response_model=FindingListResponse)
def list_findings(
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    lob: str | None = None,
    search: str | None = None,
    severity: str | None = None,
    cf: str | None = None,
) -> FindingListResponse:
    query = _findings_query(db, lob, search, severity, cf)
    total = query.count()
    rows = query.order_by(RawFinding.severity.desc(), RawFinding.id).offset(offset).limit(limit).all()

    items = []
    for normalized, raw, host in rows:
        raw_row = raw.raw_row or {}
        items.append(
            FindingOut(
                id=normalized.id,
                host_ip=raw.host_ip,
                host_fqdn=raw.host_fqdn,
                mac_address=raw.mac_address,
                vulnerability_name=normalized.vulnerability_name,
                normalized_severity=normalized.normalized_severity,
                sop_rule_name=normalized.sop_rule_name,
                severity_overridden=normalized.severity_overridden,
                original_normalized_severity=normalized.original_normalized_severity,
                cvss_v3_score=raw.cvss_v3_score,
                cvss_v2_score=raw.cvss_v2_score,
                vpr_score=raw.vpr_score,
                exploit_available=raw.exploit_available,
                primary_cve=normalized.primary_cve,
                oem_vendor=normalized.oem_vendor,
                software_product=normalized.software_product,
                software_version=normalized.software_version,
                plugin_id=raw.plugin_id,
                plugin_name=raw.plugin_name,
                protocol=_raw_value(raw_row, "protocol"),
                port=_raw_value(raw_row, "port"),
                plugin_output=raw.plugin_output,
                description=raw.description,
                solution=raw.solution,
                # normalized.cpe is the parsed CPE the OEM/product regex ran on; raw_row
                # keeps the scanner's original string when normalization dropped it.
                cpe=normalized.cpe or _raw_value(raw_row, "cpe"),
                cve_list=raw.cve_list or [],
                exploit_ease=_raw_value(raw_row, "exploit_ease"),
                cvss_v2_temporal_score=_raw_float(raw_row, "cvss_v2_temporal_score"),
                cvss_v3_temporal_score=_raw_float(raw_row, "cvss_v3_temporal_score"),
                cvss_v2_vector=_raw_value(raw_row, "cvss_v2_vector"),
                cvss_v3_vector=_raw_value(raw_row, "cvss_v3_vector"),
                node_type=host.node_type if host else None,
                owner=host.owner if host else None,
                lob=host.lob if host else None,
                host_custom_fields=(host.custom_fields or {}) if host else {},
                raw_row=raw_row,
            )
        )
    return FindingListResponse(total=total, items=items)
