import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.template import (
    SOURCE_INVENTORY,
    SOURCE_SCAN,
    SYSTEM_FIELD_KEYS,
    VulnFieldDefinition,
)
from app.schemas.templates import (
    VulnFieldDefinitionCreate,
    VulnFieldDefinitionOut,
    VulnFieldDefinitionUpdate,
)

router = APIRouter(prefix="/api/templates", tags=["templates"])


@router.get("/fields", response_model=list[VulnFieldDefinitionOut])
def list_fields(db: Session = Depends(get_db)) -> list[VulnFieldDefinitionOut]:
    fields = db.query(VulnFieldDefinition).order_by(VulnFieldDefinition.sort_order.asc()).all()
    return [VulnFieldDefinitionOut.model_validate(f) for f in fields]


@router.post("/fields", response_model=VulnFieldDefinitionOut, status_code=201)
def create_field(
    payload: VulnFieldDefinitionCreate, db: Session = Depends(get_db)
) -> VulnFieldDefinitionOut:
    if payload.field_key in SYSTEM_FIELD_KEYS:
        raise HTTPException(status_code=400, detail="field_key is reserved for a system field")
    existing = (
        db.query(VulnFieldDefinition)
        .filter(VulnFieldDefinition.field_key == payload.field_key)
        .one_or_none()
    )
    if existing is not None:
        raise HTTPException(status_code=400, detail="field_key already exists")

    field = VulnFieldDefinition(
        field_key=payload.field_key,
        label=payload.label,
        field_type=payload.field_type,
        options=payload.options,
        is_required=payload.is_required,
        is_system=False,
        # Admin-added fields are inventory fields by definition: the scan set is fixed by the
        # scanner export and cannot be extended from the UI.
        source=SOURCE_INVENTORY,
        sort_order=payload.sort_order,
    )
    db.add(field)
    db.commit()
    db.refresh(field)
    return VulnFieldDefinitionOut.model_validate(field)


@router.patch("/fields/{field_id}", response_model=VulnFieldDefinitionOut)
def update_field(
    field_id: uuid.UUID, payload: VulnFieldDefinitionUpdate, db: Session = Depends(get_db)
) -> VulnFieldDefinitionOut:
    field = db.get(VulnFieldDefinition, field_id)
    if field is None:
        raise HTTPException(status_code=404, detail="Field not found")

    updates = payload.model_dump(exclude_unset=True)
    # Scan fields carry the scanner export's own column names, which
    # app/ingestion/nessus_csv_parser.py matches headers against. Renaming one would silently
    # stop that column being parsed on the next upload, so the label is frozen; ordering,
    # requiredness and select options stay editable.
    if field.source == SOURCE_SCAN and "label" in updates and updates["label"] != field.label:
        raise HTTPException(
            status_code=400,
            detail=(
                f"'{field.label}' is a scanner column - its name is fixed by the scan export "
                "and cannot be renamed. Reorder or hide it instead."
            ),
        )
    for key, value in updates.items():
        setattr(field, key, value)

    db.commit()
    db.refresh(field)
    return VulnFieldDefinitionOut.model_validate(field)


@router.delete("/fields/{field_id}", status_code=204)
def delete_field(field_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    """Deletes a field definition, including system fields (node_type/lob/owner/status/
    solution_status) - admin choice, explicitly unlocked per user request.

    Note: this only removes the field from Template Settings and from the inventory
    column-mapping picker (app/ingestion/inventory_matcher.py reads HostAsset columns
    directly, not this table) - it does NOT rename or drop the underlying node_type/owner/
    status/solution_status database columns, and status/solution_status's dropdown options
    are hardcoded in the frontend/schemas regardless of this table's contents. Deleting
    node_type or owner here removes them from the inventory-upload mapping screen, so new
    inventory imports can no longer set them per host.
    """
    field = db.get(VulnFieldDefinition, field_id)
    if field is None:
        raise HTTPException(status_code=404, detail="Field not found")
    in_rules = _dedup_rules_using(db, field.field_key)
    if in_rules:
        raise HTTPException(
            status_code=409,
            detail=f"'{field.label}' is used by the dedup rule of {', '.join(in_rules)}. Remove it from "
                   "those rules (Settings > Deduplication) and rebuild, then delete the field.",
        )

    db.delete(field)
    db.commit()


def _dedup_rules_using(db: Session, key: str) -> list[str]:
    """Where a custom field is used in a dedup rule: "the default rule" and / or "LOB <name>".
    Built-in fields (node type, domain name...) work without their definition, so never block."""
    from app.grouping.fields import BUILTIN_KEYS, TEMPLATE_KEYS
    from app.grouping.rules import rule_fields
    from app.models.line_of_business import LineOfBusiness
    from app.settings_store import get_dedup_rules

    if key in BUILTIN_KEYS or key in TEMPLATE_KEYS:
        return []
    rules = get_dedup_rules(db)
    out = []
    if key in rule_fields(rules["default"]):
        out.append("the default rule")
    for lob_id, rule in rules["per_lob"].items():
        if key in rule_fields(rule):
            lob = db.get(LineOfBusiness, uuid.UUID(lob_id)) if _is_uuid(lob_id) else None
            out.append(f"LOB {lob.name if lob else lob_id}")
    return out


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except ValueError:
        return False
