import re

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
    "risk_factor": ("riskfactor", "risk"),
    "stig_severity": ("stigseverity",),
    "exploit_frameworks": ("exploitframeworks",),
    "repository": ("repository",),
    "see_also": ("seealso",),
    "synopsis": ("synopsis",),
    "bid": ("bid",),
    "cross_references": ("crossreferences",),
    "check_type": ("checktype",),
    "plugin_version": ("version", "pluginversion"),
    "plugin_publication_date": ("pluginpublicationdate",),
    "plugin_modification_date": ("pluginmodificationdate",),
    "vuln_publication_date": ("vulnpublicationdate",),
    "patch_publication_date": ("patchpublicationdate",),
    "security_eol_date": ("securityendoflifedate",),
    "first_discovered": ("firstdiscovered",),
    "last_observed": ("lastobserved",),
    "accept_risk_comment": ("acceptriskcomment",),
    "recast_risk_comment": ("recastriskcomment",),
    "agent_id": ("agentid",),
    "host_id": ("hostid",),
}

_TENABLE_TEXT_FIELDS = (
    "risk_factor", "stig_severity", "exploit_frameworks", "repository", "see_also", "synopsis", "bid",
    "cross_references", "check_type", "plugin_version", "plugin_publication_date",
    "plugin_modification_date", "vuln_publication_date", "patch_publication_date", "security_eol_date",
    "first_discovered", "last_observed", "accept_risk_comment", "recast_risk_comment", "agent_id",
)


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


_CVE_TEXT = re.compile(r"[A-Za-z0-9 -]+")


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
        clause = (
            RawFinding.plugin_name.ilike(like) | RawFinding.host_ip.ilike(like) | RawFinding.host_fqdn.ilike(like)
        )
        # The CVE text cannot be indexed; it is only searched when the text could be part
        # of a CVE id list (letters, digits, '-' and spaces) - an IP or a host name with a
        # dot never matches one, and skipping it lets the trigram indexes answer.
        if _CVE_TEXT.fullmatch(search):
            clause = clause | func.array_to_string(RawFinding.cve_list, " ").ilike(like)
        query = query.filter(clause)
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
    after: str | None = Query(default=None, description="Keyset cursor (next_cursor of the previous page)"),
) -> FindingListResponse:
    from sqlalchemy import and_, func, or_

    query = _findings_query(db, lob, search, severity, cf)
    filtered = any(v not in (None, "") for v in (lob, search, severity, cf))
    # Count the ids, not the rows: query.count() wrapped the selected columns (raw rows and
    # their JSON) in a subquery, which at lakhs of findings read the whole table.
    # Unfiltered, every normalized finding is one row (it has exactly one raw finding and the
    # host join is outer), so the count needs no join at all.
    count_query = db.query(func.count(NormalizedFinding.id)) if not filtered else (
        query.with_entities(func.count(NormalizedFinding.id)).order_by(None)
    )
    total = count_query.scalar() or 0

    # Page the ids first (the order is served by the (severity DESC, id) index), then load
    # only that page's rows: a deep page no longer drags every skipped row's columns along.
    # Unfiltered, the page comes from raw_finding alone - an index-only scan of
    # (severity DESC, id), no join to normalized_finding for rows that are only skipped.
    page = (query if filtered else db.query(RawFinding)).with_entities(RawFinding.id, RawFinding.severity).order_by(
        RawFinding.severity.desc(), RawFinding.id
    )
    if after:
        cursor = _decode_cursor(after)
        page = page.filter(or_(
            RawFinding.severity < cursor[0],
            and_(RawFinding.severity == cursor[0], RawFinding.id > cursor[1]),
        ))
    else:
        page = page.offset(offset)
    page_rows = page.limit(limit).all()
    ids = [r[0] for r in page_rows]
    by_id = {}
    if ids:
        by_id = {
            raw.id: (normalized, raw, host)
            for normalized, raw, host in _findings_query(db, None, None, None, None)
            .filter(RawFinding.id.in_(ids)).all()
        }
    rows = [by_id[i] for i in ids if i in by_id]
    next_cursor = (
        f"{page_rows[-1][1]}:{page_rows[-1][0]}" if len(page_rows) == limit else None
    )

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
                plugin_output_truncated=bool((raw_row or {}).get("plugin_output_truncated")) if isinstance(raw_row, dict) else False,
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
                **{k: _raw_value(raw_row, k) for k in _TENABLE_TEXT_FIELDS},
                scanner_host_id=_raw_value(raw_row, "host_id"),
                node_type=host.node_type if host else None,
                owner=host.owner if host else None,
                lob=host.lob if host else None,
                host_custom_fields=(host.custom_fields or {}) if host else {},
                raw_row=raw_row,
            )
        )
    return FindingListResponse(total=total, items=items, next_cursor=next_cursor)


def _decode_cursor(after: str):
    import uuid as _uuid

    try:
        severity, ident = after.split(":", 1)
        return int(severity), _uuid.UUID(ident)
    except (ValueError, AttributeError):
        raise HTTPException(status_code=400, detail="Invalid cursor") from None


@router.get("/export.csv")
def export_findings(
    db: Session = Depends(get_db),
    lob: str | None = None,
    search: str | None = None,
    severity: str | None = None,
    cf: str | None = None,
):
    """Every finding of the current view - same filters and order as the table - as CSV.

    Postgres writes the CSV itself (COPY (SELECT ...) TO STDOUT, parameters bound by the
    driver) and the blocks are passed straight through: no Python row objects at all, so 10
    lakh rows stream at disk / network speed with flat memory."""
    from fastapi.responses import StreamingResponse
    from sqlalchemy import func

    columns = (
        func.coalesce(RawFinding.host_fqdn, RawFinding.host_ip).label("Host"),
        RawFinding.host_ip.label("IP"),
        NormalizedFinding.vulnerability_name.label("Vulnerability"),
        func.initcap(NormalizedFinding.normalized_severity).label("Severity"),
        RawFinding.cvss_v3_score.label("CVSS v3"),
        RawFinding.plugin_id.label("Plugin ID"),
        NormalizedFinding.primary_cve.label("Primary CVE"),
        func.array_to_string(RawFinding.cve_list, " ").label("CVEs"),
        RawFinding.raw_row["port"].astext.label("Port"),
        RawFinding.raw_row["protocol"].astext.label("Protocol"),
        NormalizedFinding.oem_vendor.label("OEM"),
        NormalizedFinding.software_product.label("Product"),
        NormalizedFinding.software_version.label("Version"),
        HostAsset.node_type.label("Node type"),
        HostAsset.lob.label("LOB"),
        HostAsset.owner.label("Owner"),
    )
    query = (
        _findings_query(db, lob, search, severity, cf)
        .with_entities(*columns)
        .order_by(RawFinding.severity.desc(), RawFinding.id)
    )
    bind = db.get_bind()
    compiled = query.statement.compile(dialect=bind.dialect)
    sql = f"COPY ({compiled}) TO STDOUT WITH (FORMAT csv, HEADER)"
    params = compiled.params
    cursor = db.connection().connection.driver_connection.cursor()

    def blocks():
        piece = bytearray()
        try:
            with cursor.copy(sql, params) as copy:
                for block in copy:
                    piece += block
                    if len(piece) >= 65536:
                        yield bytes(piece)
                        piece.clear()
            if piece:
                yield bytes(piece)
        finally:
            cursor.close()

    return StreamingResponse(blocks(), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="findings.csv"'})
