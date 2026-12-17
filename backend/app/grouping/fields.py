"""The asset / finding fields the console can deduplicate on, summarise by and rename values
of: built-ins, the inventory template fields (with the labels the admin gave them), custom
template fields and the extra inventory columns kept on the assets (``attr:<header>``).

Each field is {"key", "label", "source"} with source scan | inventory | custom | attribute.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.grouping.rules import ATTR_PREFIX, FIELD_LABELS, FIELD_SOURCES

BUILTIN_KEYS = ("node_type", "oem_vendor", "software_product", "domain_name")
TEMPLATE_KEYS = ("oem", "msp", "os_version", "node_name")
# Keys that are not template fields (identifiers / scan data) and so never custom.
_NOT_CUSTOM = set(BUILTIN_KEYS) | set(TEMPLATE_KEYS) | {"ip", "lob", "owner", "solution_status", "status"}


def _template_labels(db: Session) -> dict[str, str]:
    try:
        from app.ingestion.import_mapping import inventory_template

        return {f["key"]: f["label"] for f in inventory_template(db)}
    except Exception:  # noqa: BLE001 - labels are cosmetic
        return {}


def custom_field_defs(db: Session) -> list[tuple[str, str]]:
    """(key, label) of every admin-defined inventory field (Template fields page)."""
    from app.models.template import SOURCE_INVENTORY, SOURCE_LEGACY, VulnFieldDefinition

    rows = (db.query(VulnFieldDefinition.field_key, VulnFieldDefinition.label)
            .filter(VulnFieldDefinition.is_system.is_(False),
                    VulnFieldDefinition.source.in_((SOURCE_INVENTORY, SOURCE_LEGACY)))
            .order_by(VulnFieldDefinition.sort_order.asc(), VulnFieldDefinition.label.asc()).all())
    return [(k, label) for k, label in rows if k not in _NOT_CUSTOM]


def attribute_headers(db: Session, lob_name: str | None = None) -> list[str]:
    """The extra inventory column headers present on the assets (of one LOB)."""
    from app.ingestion.inventory_matcher import REVIEW_COLUMN

    sql = "SELECT DISTINCT k FROM host_asset h, jsonb_object_keys(h.inventory_attributes) AS k " \
          "WHERE jsonb_typeof(h.inventory_attributes) = 'object'"
    params: dict = {}
    if lob_name is not None:
        sql += " AND h.lob = :lob"
        params["lob"] = lob_name
    headers = sorted({r[0] for r in db.execute(text(sql), params)} - {REVIEW_COLUMN})
    return headers


def available_fields(db: Session, lob_name: str | None = None, *, for_dedup: bool = False,
                     keep: set[str] | frozenset = frozenset()) -> list[dict]:
    """Every field. For dedup (``for_dedup``) only the inventory template's fields (built-in,
    custom and extra columns): the scan-reported ones (OEM vendor / software product from the
    scanner) are left out unless a saved rule still uses them (``keep``), so that rule shows."""
    labels = _template_labels(db)
    out: list[dict] = []
    for key in BUILTIN_KEYS + TEMPLATE_KEYS:
        if for_dedup and FIELD_SOURCES[key] == "scan" and key not in keep:
            continue
        out.append({"key": key, "label": labels.get(key) or FIELD_LABELS[key], "source": FIELD_SOURCES[key]})
    customs = custom_field_defs(db)
    custom_labels = set()
    for key, label in customs:
        out.append({"key": key, "label": label, "source": "custom"})
        custom_labels.add(label)
    for header in attribute_headers(db, lob_name):
        if header in custom_labels:
            continue  # a custom field's value is kept under its label too
        out.append({"key": f"{ATTR_PREFIX}{header}", "label": header, "source": "attribute"})
    return out


def field_label(db: Session, key: str) -> str:
    if key.startswith(ATTR_PREFIX):
        return key[len(ATTR_PREFIX):]
    labels = _template_labels(db)
    if key in labels:
        return labels[key]
    if key in FIELD_LABELS:
        return FIELD_LABELS[key]
    for k, label in custom_field_defs(db):
        if k == key:
            return label
    return key


def valid_rule_fields(db: Session) -> set[str]:
    from app.settings_store import get_valid_dedup_fields

    return set(BUILTIN_KEYS) | set(TEMPLATE_KEYS) | set(get_valid_dedup_fields(db)) | {k for k, _ in custom_field_defs(db)}


# --- SQL ---------------------------------------------------------------------------------------
# Host-side fields as SQL over host_asset aliased `h` (text, trimmed, '' -> NULL), the same
# values dedup reads (app/grouping/rules.py::host_value). Keys are validated by the caller;
# custom / attribute names go in as bind parameters, never into the SQL text.
SCAN_FIELDS = ("oem_vendor", "software_product")


def host_field_sql(key: str, params: dict, alias: str = "h") -> str:
    """SQL for one host-side field (and its bind parameter added to `params`)."""
    h = alias
    if key == "node_type":
        expr = f"{h}.node_type"
    elif key == "domain_name":
        # The inventory template's Domain name only, as dedup reads it (rules.host_value).
        expr = f"({h}.custom_fields ->> 'domain_name')"
    elif key.startswith(ATTR_PREFIX):
        name = f"p_{len(params)}"
        params[name] = key[len(ATTR_PREFIX):]
        expr = f"({h}.inventory_attributes ->> CAST(:{name} AS text))"
    else:
        name = f"p_{len(params)}"
        params[name] = key
        expr = f"({h}.custom_fields ->> CAST(:{name} AS text))"
    return f"nullif(btrim({expr}), '')"


def is_host_field(db: Session, key: str) -> bool:
    if key in SCAN_FIELDS:
        return False
    if key in ("node_type", "domain_name") or key in TEMPLATE_KEYS:
        return True
    if key.startswith(ATTR_PREFIX):
        return bool(key[len(ATTR_PREFIX):].strip())
    return key in {k for k, _ in custom_field_defs(db)}
