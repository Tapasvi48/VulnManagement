"""Inventory field values per LOB, and renaming one value on every asset of the LOB.

GET  /api/lobs/{lob_id}/field-values?field=<key>
     {"field", "label", "values": [{"value": str|null, "hosts": int, "open_vulnerabilities": int}]}
     (null = blank; open_vulnerabilities = distinct open vulnerabilities on those assets)
POST /api/lobs/{lob_id}/field-values/rename  {"field", "from": str|null, "to": str}
     -> {"hosts_changed": int, "job_id": uuid|null}

A rename is one set-based UPDATE over the LOB's assets (the node_type column, the template
field in custom_fields together with its asset column, a custom field, or an extra inventory
column). When the field is part of the LOB's dedup rule, only the changed assets are regrouped,
in a background job (regroup_hosts); otherwise their vulnerabilities only join the
prioritization queue (node type / OEM / MSP feed criticality rules). Nothing is scored here.
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.db.lob_scope import get_scoped
from app.grouping.fields import field_label, host_field_sql, is_host_field
from app.grouping.rules import ATTR_PREFIX, COLUMN_OF
from app.models.line_of_business import LineOfBusiness

router = APIRouter(prefix="/api/lobs", tags=["inventory fields"])


class RenameIn(BaseModel):
    field: str
    from_: str | None = Field(default=None, alias="from")
    to: str

    model_config = {"populate_by_name": True}


def _lob(db: Session, lob_id: uuid.UUID) -> LineOfBusiness:
    lob = get_scoped(db, LineOfBusiness, lob_id)
    if lob is None:
        raise HTTPException(status_code=404, detail="Line of business not found")
    return lob


def _check_field(db: Session, field: str) -> None:
    if not field or not is_host_field(db, field):
        raise HTTPException(status_code=400, detail=(
            f"'{field}' is not an inventory field of the assets (node_type, domain_name, oem, msp, os_version, "
            "node_name, a custom template field or attr:<column>)."))


@router.get("/{lob_id}/field-values")
def field_values(lob_id: uuid.UUID, field: str = Query(...), db: Session = Depends(get_db)) -> dict:
    lob = _lob(db, lob_id)
    _check_field(db, field)
    params: dict = {"lob": lob.name}
    expr = host_field_sql(field, params)
    rows = db.execute(text(
        # A plain SELECT (a WITH statement reads to app/cache.py as a possible write).
        "SELECT v.value, count(DISTINCT v.id) AS hosts, count(DISTINCT s.group_key) AS open_vulns "
        f"FROM (SELECT h.id, {expr} AS value FROM host_asset h WHERE h.lob = :lob) v LEFT JOIN vuln_host_state s ON s.host_asset_id = v.id AND s.status = 'open' AND s.lob = :lob "
        "GROUP BY v.value ORDER BY count(DISTINCT v.id) DESC, v.value NULLS FIRST"
    ), params).all()
    return {
        "field": field,
        "label": field_label(db, field),
        "values": [{"value": r[0], "hosts": int(r[1]), "open_vulnerabilities": int(r[2])} for r in rows],
    }


def _set_clause(field: str, params: dict) -> str:
    """SET ... for the new value :to (NULL clears it)."""
    if field == "node_type":
        return "node_type = left(CAST(:to AS text), 128)"
    if field.startswith(ATTR_PREFIX):
        params["k"] = field[len(ATTR_PREFIX):]
        return ("inventory_attributes = CASE WHEN CAST(:to AS text) IS NULL THEN coalesce(inventory_attributes, '{}'::jsonb) - CAST(:k AS text) "
                "ELSE jsonb_set(coalesce(inventory_attributes, '{}'::jsonb), ARRAY[CAST(:k AS text)], to_jsonb(CAST(:to AS text))) END")
    params["k"] = field
    sets = ("custom_fields = CASE WHEN CAST(:to AS text) IS NULL THEN coalesce(custom_fields, '{}'::jsonb) - CAST(:k AS text) "
            "ELSE jsonb_set(coalesce(custom_fields, '{}'::jsonb), ARRAY[CAST(:k AS text)], to_jsonb(CAST(:to AS text))) END")
    column = COLUMN_OF.get(field)
    if column:
        sets += f", {column} = left(CAST(:to AS text), 255)"
    return sets


@router.post("/{lob_id}/field-values/rename")
def rename_field_value(lob_id: uuid.UUID, body: RenameIn, db: Session = Depends(get_db)) -> dict:
    from app.grouping.pipeline import rulebook
    from app.grouping.rebuild import start_host_regroup
    from app.grouping.rules import rule_fields

    lob = _lob(db, lob_id)
    field = body.field
    _check_field(db, field)
    to = " ".join((body.to or "").split()) or None
    source = body.from_
    params: dict = {"lob": lob.name, "to": to}
    expr = host_field_sql(field, params)
    if source is None or not source.strip():
        where = f"{expr} IS NULL"
    else:
        params["src"] = source.strip()
        where = f"{expr} = :src"
    if to is not None and source is not None and source.strip() == to:
        return {"hosts_changed": 0, "job_id": None}
    sets = _set_clause(field, params)
    changed = [r[0] for r in db.execute(text(
        f"UPDATE host_asset h SET {sets} WHERE h.lob = :lob AND {where} RETURNING h.id"), params)]
    # What the vulnerability tables show of the field (the group's node type / template
    # fields, as its first host had them) follows the rename too.
    if changed and field == "node_type":
        gparams = {"lob": lob.name, "to": to or "Unclassified"}
        gwhere = ("(node_type IS NULL OR btrim(node_type) = '' OR node_type = 'Unclassified')"
                  if "src" not in params else "btrim(node_type) = :src")
        if "src" in params:
            gparams["src"] = params["src"]
        db.execute(text(f"UPDATE vulnerability_group SET node_type = :to WHERE lob = :lob AND {gwhere}"), gparams)
    elif changed and not field.startswith(ATTR_PREFIX) and "src" in params:
        db.execute(text(
            "UPDATE vulnerability_group SET custom_fields = CASE WHEN CAST(:to AS text) IS NULL THEN custom_fields - CAST(:k AS text) "
            "ELSE jsonb_set(custom_fields, ARRAY[CAST(:k AS text)], to_jsonb(CAST(:to AS text))) END "
            "WHERE lob = :lob AND btrim(custom_fields ->> CAST(:k AS text)) = :src"),
            {"lob": lob.name, "to": to, "k": field, "src": params["src"]})
    db.commit()
    if not changed:
        return {"hosts_changed": 0, "job_id": None}
    from app import cache

    cache.bump_local(("data",))
    in_rule = field in rule_fields(rulebook(db).for_lob_id(lob.id).rule)
    label = f"Renaming {field_label(db, field)} '{source or '(blank)'}' to '{to or '(blank)'}' in {lob.name}"
    if in_rule:
        job = start_host_regroup(db, lob.id, changed, label, kind="rename",
                                 result={"field": field, "from": source, "to": to, "hosts_changed": len(changed)})
        return {"hosts_changed": len(changed), "job_id": str(job.id)}
    # Not part of this LOB's identity: no regroup; the scores that may read it wait in the queue.
    from app.ingestion.handoff import rescore_keys

    keys = _keys_of_hosts(db, changed)
    rescore_keys(db, keys)
    return {"hosts_changed": len(changed), "job_id": None}


def _keys_of_hosts(db: Session, host_ids: list) -> set[str]:
    from sqlalchemy import bindparam
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    out: set[str] = set()
    stmt = text(
        "SELECT DISTINCT g.dedup_key FROM vulnerability_group_instance i "
        "JOIN vulnerability_group g ON g.id = i.vulnerability_group_id WHERE i.host_asset_id = ANY(:ids)"
    ).bindparams(bindparam("ids", type_=ARRAY(PG_UUID(as_uuid=True))))
    for start in range(0, len(host_ids), 20000):
        out |= {r[0] for r in db.execute(stmt, {"ids": host_ids[start:start + 20000]})}
    return out
