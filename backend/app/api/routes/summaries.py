"""Vulnerability summaries: open work rolled up by one field (GET /api/vulnerabilities/summary).

One SQL aggregate over the open host x vulnerability pairs (vuln_host_state), joined to the
vulnerability group (severity, priority, LOB, OEM vendor, solution status) and - only when the
field is an asset field - to the asset (node type, domain name, the template fields, custom
fields and the extra inventory columns, ``attr:<header>``). The whole roll-up of one
(field, LOB, status, user scope) is cached per data version (app/cache.py), so paging and
repeat views cost a dictionary lookup.

Counts per row:
- vulnerabilities: distinct vulnerability groups with a pair in the row
- open_instances: open host x vulnerability pairs
- hosts: distinct assets with a pair in the row
- by_severity / by_priority: distinct groups by the group's max severity / priority bucket
  (no bucket = "unscored"). Severities other than critical/high/medium/low (info) are not
  broken out.
With status=all the fixed pairs count too (vulnerabilities, hosts, breakdowns); open_instances
stays the open pairs.

Registered in app/main.py before the vulnerability_groups router, whose
``/api/vulnerabilities/{group_id}`` would otherwise take "summary" as an id.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.cache import memo
from app.db.lob_scope import active_scope
from app.grouping import fields as gfields
from app.models.line_of_business import LineOfBusiness

router = APIRouter(prefix="/api/vulnerabilities", tags=["summaries"])

# Fields read off the vulnerability group (or the pair), not the asset.
GROUP_FIELDS: dict[str, tuple[str, str, str]] = {
    # key: (SQL, label, source)
    "lob": ("p.lob", "LOB", "vulnerability"),
    "max_severity": ("g.max_severity", "Severity", "vulnerability"),
    "priority_bucket": ("g.priority_bucket", "Priority", "vulnerability"),
    "solution_status": ("g.solution_status", "Solution status", "vulnerability"),
    "oem_vendor": ("nullif(btrim(g.oem_vendor), '')", "OEM vendor", "scan"),
    "software_product": ("nullif(btrim(g.software_product), '')", "Software product", "scan"),
}
SEVERITIES = ("critical", "high", "medium", "low")
PRIORITIES = ("critical", "high", "medium", "low")


def _lob_name(db: Session, lob: str | None) -> str | None:
    if not lob:
        return None
    row = None
    try:
        row = db.get(LineOfBusiness, uuid.UUID(lob))
    except ValueError:
        pass
    if row is None:
        row = db.query(LineOfBusiness).filter(LineOfBusiness.name == lob).one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Unknown LOB: {lob}")
    return row.name


@memo(namespaces=("data", "settings"), scoped=True)
def summary_fields(db: Session, lob_name: str | None) -> list[dict]:
    """Every field a summary can be grouped by: the group fields, then the asset fields
    (built-ins, template fields, custom fields, the extra inventory columns of that LOB)."""
    out = [{"key": k, "label": label, "source": source}
           for k, (_, label, source) in GROUP_FIELDS.items() if k not in ("oem_vendor", "software_product")]
    out += gfields.available_fields(db, lob_name)
    return out


@memo(namespaces=("data",), scoped=True, copy_result=False)
def _rollup(db: Session, group_by: str, lob_name: str | None, status: str, scope: tuple | None) -> list[dict]:
    params: dict = {}
    where = []
    if status == "open":
        where.append("s.status = 'open'")
    if lob_name is not None:
        where.append("s.lob = :lob")
        params["lob"] = lob_name
    if scope is not None:
        where.append("s.lob = ANY(:scope)")
        params["scope"] = list(scope)
    if group_by in GROUP_FIELDS:
        value = GROUP_FIELDS[group_by][0]
        join_host = ""
    else:
        value = gfields.host_field_sql(group_by, params, alias="h")
        join_host = "JOIN host_asset h ON h.id = p.host_asset_id"
    sev = ", ".join(
        f"count(DISTINCT p.group_key) FILTER (WHERE g.max_severity = '{s}') AS sev_{s}" for s in SEVERITIES)
    pri = ", ".join(
        f"count(DISTINCT p.group_key) FILTER (WHERE g.priority_bucket = '{b}') AS pri_{b}" for b in PRIORITIES)
    # Starts with SELECT (not WITH): app/cache.py takes a text statement that does not as a
    # possible write and would drop the cache on every read.
    sql = f"""SELECT {value} AS value,
               count(DISTINCT p.group_key) AS vulnerabilities,
               count(*) FILTER (WHERE p.status = 'open') AS open_instances,
               count(DISTINCT p.host_asset_id) AS hosts,
               {sev}, {pri},
               count(DISTINCT p.group_key) FILTER (
                   WHERE g.priority_bucket IS NULL OR g.priority_bucket NOT IN ('critical', 'high', 'medium', 'low')
               ) AS pri_unscored
        FROM (
            SELECT s.group_key, s.host_asset_id, s.status, s.lob
            FROM vuln_host_state s
            {"WHERE " + " AND ".join(where) if where else ""}
        ) p
        JOIN vulnerability_group g ON g.group_key = p.group_key
        {join_host}
        GROUP BY 1
    """
    rows = []
    for r in db.execute(text(sql), params).mappings():
        rows.append({
            "value": r["value"],
            "vulnerabilities": int(r["vulnerabilities"]),
            "open_instances": int(r["open_instances"]),
            "hosts": int(r["hosts"]),
            "by_severity": {s: int(r[f"sev_{s}"]) for s in SEVERITIES},
            "by_priority": {**{b: int(r[f"pri_{b}"]) for b in PRIORITIES}, "unscored": int(r["pri_unscored"])},
        })
    # Most open work first; blanks last among equals; then by value.
    rows.sort(key=lambda r: (-r["open_instances"], -r["vulnerabilities"], r["value"] is None, str(r["value"] or "")))
    return rows


@router.get("/summary")
def vulnerability_summary(
    group_by: str = Query("node_type"),
    lob: str | None = None,
    status: str = Query("open"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> dict:
    """Open vulnerabilities rolled up by one field (see the module docstring for the counts)."""
    if status not in ("open", "all"):
        raise HTTPException(status_code=400, detail="status is open or all")
    lob_name = _lob_name(db, lob)
    fields = summary_fields(db, lob_name)
    known = {f["key"]: f for f in fields}
    if group_by not in known and group_by not in GROUP_FIELDS:
        valid = group_by.startswith(gfields.ATTR_PREFIX) and bool(group_by[len(gfields.ATTR_PREFIX):].strip())
        if not valid:
            raise HTTPException(
                status_code=400,
                detail=f"Cannot summarise by '{group_by}'. Fields: {', '.join(known)}.")
    scope = active_scope()
    rows = _rollup(db, group_by, lob_name, status, tuple(sorted(scope)) if scope is not None else None)
    label = known[group_by]["label"] if group_by in known else (
        GROUP_FIELDS[group_by][1] if group_by in GROUP_FIELDS else group_by[len(gfields.ATTR_PREFIX):])
    return {
        "group_by": group_by,
        "label": label,
        "total_rows": len(rows),
        "rows": [dict(r) for r in rows[offset:offset + limit]],
        "fields": fields,
    }
