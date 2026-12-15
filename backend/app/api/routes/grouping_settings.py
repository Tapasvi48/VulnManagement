from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.grouping.pipeline import rebuild_all_groups
from app.models.host_asset import HostAsset
from app.models.template import VulnFieldDefinition
from app.prioritization.pipeline import (
    DEFAULT_NODE_CRITICALITY,
    changed_rule_values,
    hosts_matching_rule_values,
    normalized_rules,
    prioritize_dedup_keys,
    rescore_hosts,
    rule_value_key,
)
from app.prioritization.telecom_catalog import (
    DEFAULT_FACTOR_WEIGHTS,
    DEFAULT_PEAK_SHARE,
    FACTOR_HELP,
    FACTOR_KEYS,
    FACTOR_LABELS,
    TelecomCatalog,
)
from app.schemas.grouping_settings import (
    CriticalityFieldValues,
    CriticalityRuleValue,
    CriticalityRulesOut,
    CriticalityRulesUpdate,
    CriticalityValuesOut,
    DedupFieldsOut,
    DedupFieldsUpdate,
    FieldRuleRow,
    FieldRules,
    PrioritizationTiersOut,
    RescoreOut,
    RebuildGroupsResult,
    TelecomEntryOut,
    TelecomFactorOut,
    TelecomInventoryRow,
    TelecomSuggestion,
    TelecomMatchedValue,
    TelecomProfileOut,
    TelecomProfileUpdate,
    TelecomResolveOut,
)
from app.settings_store import (
    get_criticality_rules,
    get_dedup_fields,
    get_prioritization_tiers,
    get_telecom_profile,
    get_valid_dedup_fields,
    set_criticality_rules,
    set_dedup_fields,
    set_prioritization_tiers,
    set_telecom_profile,
)

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("/dedup-fields", response_model=DedupFieldsOut)
def get_dedup_fields_setting(db: Session = Depends(get_db)) -> DedupFieldsOut:
    return DedupFieldsOut(dedup_fields=get_dedup_fields(db))


@router.put("/dedup-fields", response_model=DedupFieldsOut)
def update_dedup_fields_setting(
    payload: DedupFieldsUpdate, db: Session = Depends(get_db)
) -> DedupFieldsOut:
    invalid = set(payload.dedup_fields) - get_valid_dedup_fields(db)
    if invalid:
        raise HTTPException(
            status_code=400, detail=f"Unknown dedup field(s): {sorted(invalid)}"
        )
    set_dedup_fields(db, payload.dedup_fields)
    return DedupFieldsOut(dedup_fields=get_dedup_fields(db))


@router.post("/dedup-fields/rebuild", response_model=RebuildGroupsResult)
def rebuild_groups(db: Session = Depends(get_db)) -> RebuildGroupsResult:
    """Rebuilds every LOB's VulnerabilityGroups against the current dedup_fields setting.

    Synchronous and platform-wide: an explicit admin action (button click), not something
    triggered implicitly, since it discards manual status/solution_status edits on every
    existing group. See app/grouping/pipeline.py::rebuild_all_groups.
    """
    touched = rebuild_all_groups(db)
    if touched:
        prioritize_dedup_keys(db, touched)
    return RebuildGroupsResult(touched_dedup_keys=len(touched))


@router.get("/prioritization-tiers", response_model=PrioritizationTiersOut)
def get_prioritization_tiers_setting(db: Session = Depends(get_db)) -> PrioritizationTiersOut:
    return PrioritizationTiersOut(**get_prioritization_tiers(db))


@router.put("/prioritization-tiers", response_model=PrioritizationTiersOut)
def update_prioritization_tiers_setting(
    payload: PrioritizationTiersOut, db: Session = Depends(get_db)
) -> PrioritizationTiersOut:
    set_prioritization_tiers(
        db, {"sop": payload.sop, "public_exploit": payload.public_exploit, "ai_reasoning": payload.ai_reasoning}
    )
    return PrioritizationTiersOut(**get_prioritization_tiers(db))


@router.get("/node-criticality", response_model=CriticalityRulesOut)
def get_node_criticality_setting(db: Session = Depends(get_db)) -> CriticalityRulesOut:
    return CriticalityRulesOut(rules=get_criticality_rules(db))


@router.put("/node-criticality", response_model=CriticalityRulesOut)
def update_node_criticality_setting(
    payload: CriticalityRulesUpdate, db: Session = Depends(get_db)
) -> CriticalityRulesOut:
    for field, weights in payload.rules.items():
        invalid = [w for w in weights.values() if not (1 <= w <= 10)]
        if invalid:
            raise HTTPException(status_code=400, detail="Criticality weights must be 1-10")
    before = get_criticality_rules(db)
    set_criticality_rules(db, payload.rules)
    rescore = _rescore_changed(db, before, get_criticality_rules(db), {}, {})
    return CriticalityRulesOut(rules=get_criticality_rules(db), rescore=rescore)


def _catalog_levels(db: Session, profile: dict) -> dict[str, int | None]:
    """What the telecom catalog rates each node type of the estate (None: no match / off)."""
    catalog = TelecomCatalog(profile)
    values = [r[0] for r in db.query(HostAsset.node_type).filter(HostAsset.node_type.isnot(None)).distinct()]
    out: dict[str, int | None] = {}
    for value in values:
        entry = catalog.match(value) if catalog.enabled and value else None
        out[value] = entry.criticality if entry is not None else None
    return out


def _rescore_changed(db: Session, rules_before: dict, rules_after: dict,
                     levels_before: dict, levels_after: dict) -> RescoreOut | None:
    """A criticality save takes effect at once: the vulnerabilities on every asset whose
    rule or catalog rating it changed are rescored (they used to wait for a manual
    Re-prioritize, so a new level looked as if it did nothing)."""
    changed = changed_rule_values(rules_before, rules_after)
    moved = {v for v in set(levels_before) | set(levels_after) if levels_before.get(v) != levels_after.get(v)}
    if moved:
        changed.setdefault("node_type", set()).update(rule_value_key(v) for v in moved)
    if not changed:
        return None
    return RescoreOut(**rescore_hosts(db, hosts_matching_rule_values(db, changed)))


@router.get("/node-criticality/values", response_model=CriticalityValuesOut)
def node_criticality_values(db: Session = Depends(get_db)) -> CriticalityValuesOut:
    """Every matchable inventory value with the host count behind it - the left-panel list
    for the Node criticality page. Values come from the estate itself: node_type plus each
    inventory template field key present in host_asset.custom_fields (OEM, MSP, ...)."""
    rules = get_criticality_rules(db)

    labels: dict[str, str] = {}
    sort: dict[str, int] = {}
    for field in db.query(VulnFieldDefinition).all():
        labels[field.field_key] = field.label
        sort[field.field_key] = field.sort_order

    counts: dict[str, dict[str, int]] = {"node_type": {}}
    for value, n in (
        db.query(HostAsset.node_type, func.count())
        .filter(HostAsset.node_type.isnot(None), HostAsset.node_type != "")
        .group_by(HostAsset.node_type)
        .all()
    ):
        counts["node_type"][value] = n

    rows = db.execute(
        text(
            "SELECT key, value #>> '{}' AS value, count(*) AS n FROM host_asset h, "
            "jsonb_each(h.custom_fields) AS kv(key, value) "
            "WHERE jsonb_typeof(value) = 'string' AND value #>> '{}' <> '' "
            "GROUP BY key, value"
        )
    ).all()
    for field_key, value, n in rows:
        counts.setdefault(field_key, {})[value] = n

    def field_weight(field_key: str, value: str) -> int | None:
        return rules.get(field_key, {}).get(value)

    catalog = TelecomCatalog(get_telecom_profile(db))

    def catalog_match(field_key: str, value: str):
        if field_key != "node_type" or not catalog.enabled:
            return None
        return catalog.match(value)

    fields: list[CriticalityFieldValues] = []
    for field_key in sorted(counts):
        values = sorted(
            counts[field_key],
            key=lambda v: (-counts[field_key][v], v),
        )
        fields.append(
            CriticalityFieldValues(
                field_key=field_key,
                label=labels.get(field_key, field_key),
                values=[
                    CriticalityRuleValue(
                        value=value,
                        host_count=counts[field_key][value],
                        weight=field_weight(field_key, value),
                        catalog_weight=(entry.criticality if entry else None),
                        catalog_entry=(entry.name if entry else None),
                    )
                    for value in values
                    for entry in [catalog_match(field_key, value)]
                ],
            )
        )
    # node_type first (it is the historical primary key), then template order, then the rest.
    fields.sort(key=lambda f: (0 if f.field_key == "node_type" else 1, sort.get(f.field_key, 1 << 30), f.label.lower()))
    return CriticalityValuesOut(fields=fields)


_TELECOM_FORMULA = (
    "criticality = round(1 + 9 x ((1 - peak share) x weighted average of the five ratings "
    "+ peak share x highest rating)), ratings rescaled from 1-5 to 0-1"
)


def _telecom_profile_out(db: Session) -> TelecomProfileOut:
    profile = get_telecom_profile(db)
    catalog = TelecomCatalog(profile)
    all_rules = get_criticality_rules(db)
    rules_norm = normalized_rules(all_rules)
    node_rule_of = rules_norm.get("node_type", {})

    counts = {
        value: n
        for value, n in db.query(HostAsset.node_type, func.count())
        .filter(HostAsset.node_type.isnot(None), HostAsset.node_type != "")
        .group_by(HostAsset.node_type)
        .all()
    }
    matched: dict[str, list[TelecomMatchedValue]] = {}
    unmatched: list[TelecomMatchedValue] = []
    inventory: list[TelecomInventoryRow] = []
    for value in sorted(counts, key=lambda v: (-counts[v], v)):
        manual = catalog.manual_match(value)
        found = catalog.match(value) if catalog.enabled else None
        rule = node_rule_of.get(rule_value_key(value))
        inventory.append(
            TelecomInventoryRow(
                value=value,
                host_count=counts[value],
                match="manual" if manual else ("auto" if found else "none"),
                entry_id=found.id if found else None,
                entry_name=found.name if found else None,
                catalog_criticality=found.criticality if found else None,
                rule_weight=rule,
                effective_criticality=(
                    rule if rule is not None
                    else (found.criticality if found else DEFAULT_NODE_CRITICALITY)
                ),
                suggestions=[
                    TelecomSuggestion(id=e.id, name=e.name, criticality=e.criticality)
                    for e in (catalog.suggest(value) if not found else [])
                ],
                factors=found.factors if found else None,
                rated=bool(found and found.id.startswith(NODE_TYPE_ENTRY_PREFIX)),
            )
        )
        row = TelecomMatchedValue(
            value=value, host_count=counts[value], overridden_by_rule=rule is not None
        )
        entry = catalog.match(value)
        if entry is None:
            unmatched.append(row)
        else:
            matched.setdefault(entry.id, []).append(row)

    # Unmatched first: that is the work to do. Then by host count.
    inventory.sort(key=lambda r: (r.match != "none", -r.host_count, r.value.lower()))
    return TelecomProfileOut(
        enabled=catalog.enabled,
        inventory=inventory,
        factors=[
            TelecomFactorOut(
                key=key,
                label=FACTOR_LABELS[key],
                help=FACTOR_HELP[key],
                weight=catalog.factor_weights[key],
                default_weight=DEFAULT_FACTOR_WEIGHTS[key],
            )
            for key in FACTOR_KEYS
        ],
        entries=[
            TelecomEntryOut(
                id=e.id,
                name=e.name,
                domain=e.domain,
                aliases=e.aliases,
                factors=e.factors,
                default_factors=e.default_factors,
                rationale=e.rationale,
                criticality=e.criticality,
                builtin=e.builtin,
                overridden=e.overridden,
                matched_values=matched.get(e.id, []),
            )
            for e in catalog.entries
        ],
        unmatched_values=unmatched,
        default_weight=DEFAULT_NODE_CRITICALITY,
        peak_share=catalog.peak_share,
        default_peak_share=DEFAULT_PEAK_SHARE,
        formula=_TELECOM_FORMULA,
        rule_fields=_field_rule_rows(db, all_rules, rules_norm),
    )


# Asset columns a criticality rule can match besides node type (see host_rule_value).
_RULE_FIELDS = {"oem": "OEM", "support_org": "Support organization (MSP)", "lob": "Line of business"}


def _field_rule_rows(db: Session, rules: dict, rules_norm: dict) -> list[FieldRules]:
    """Every OEM, support organization and LOB of the estate with its asset count and the
    rule set for it - plus rules for values no asset carries (yet), so none is hidden."""
    out: list[FieldRules] = []
    for field_key, label in _RULE_FIELDS.items():
        column = getattr(HostAsset, field_key)
        counts: dict[str, int] = {}
        shown: dict[str, str] = {}
        for value, n in (
            db.query(column, func.count()).filter(column.isnot(None), column != "").group_by(column)
        ):
            key = rule_value_key(value)
            counts[key] = counts.get(key, 0) + n
            shown.setdefault(key, value)
        for value in rules.get(field_key, {}):
            shown.setdefault(rule_value_key(value), value)
        weights = rules_norm.get(field_key, {})
        rows = [FieldRuleRow(value=shown[k], host_count=counts.get(k, 0), weight=weights.get(k)) for k in shown]
        rows.sort(key=lambda r: (r.weight is None, -r.host_count, r.value.lower()))
        out.append(FieldRules(field_key=field_key, label=label, values=rows))
    return out


# A node type rated directly on the Node types page is stored as a custom catalog entry with
# this id prefix, mapped to exactly that inventory value.
NODE_TYPE_ENTRY_PREFIX = "custom_nt_"


def _rate_node_types(current: dict, patch: dict) -> dict:
    """Turns {node type: {factor: 1-5} | None} into custom entries and mappings. Factors not
    given keep the rating the catalog has for that node type (or 3), so an admin can set only
    the two or three that matter to them."""
    from app.prioritization.telecom_catalog import FACTOR_KEYS, clamp_rating, mapping_key, slugify

    custom = [dict(c) for c in current.get("custom_entries") or []]
    mappings = dict(current.get("mappings") or {})
    base = TelecomCatalog({
        **current,
        "custom_entries": [c for c in custom if not c["id"].startswith(NODE_TYPE_ENTRY_PREFIX)],
        "mappings": {k: v for k, v in mappings.items() if not v.startswith(NODE_TYPE_ENTRY_PREFIX)},
    })
    for value, ratings in patch.items():
        value = " ".join(str(value).split())
        if not mapping_key(value):
            continue
        entry_id = f"{NODE_TYPE_ENTRY_PREFIX}{slugify(value)}"
        custom = [c for c in custom if c["id"] != entry_id]
        if mappings.get(mapping_key(value)) == entry_id:
            mappings.pop(mapping_key(value))
        if ratings is None:
            continue
        unknown = set(ratings) - set(FACTOR_KEYS)
        if unknown:
            raise HTTPException(status_code=400, detail=f"Unknown factor {sorted(unknown)[0]!r}")
        found = base.match(value)
        factors = {k: (found.factors[k] if found else 3) for k in FACTOR_KEYS}
        factors.update({k: clamp_rating(v) for k, v in ratings.items()})
        custom.append({
            "id": entry_id, "name": value, "domain": found.domain if found else "Custom",
            "aliases": [value], "factors": factors,
            "rationale": f"Rated on the Node types page{f' (catalog: {found.name})' if found else ''}.",
        })
        mappings[mapping_key(value)] = entry_id
    return {"custom_entries": custom, "mappings": mappings}


@router.get("/telecom-criticality", response_model=TelecomProfileOut)
def get_telecom_criticality(db: Session = Depends(get_db)) -> TelecomProfileOut:
    """The telecom node catalog as it applies to this estate: the method's factor weights,
    every node type with its ratings and resulting criticality, and which inventory node
    types each one matches (or that nothing matches)."""
    return _telecom_profile_out(db)


@router.put("/telecom-criticality", response_model=TelecomProfileOut)
def update_telecom_criticality(
    payload: TelecomProfileUpdate, db: Session = Depends(get_db)
) -> TelecomProfileOut:
    """Merges the submitted slice over the stored profile. Everything is validated and
    clamped by telecom_catalog.normalize_profile on the way in."""
    current = get_telecom_profile(db)
    rules_before = get_criticality_rules(db)
    levels_before = _catalog_levels(db, current)
    submitted = payload.model_dump(exclude_unset=True)
    mapping_patch = submitted.pop("mappings", None)
    rule_patch = submitted.pop("node_type_rules", None)
    field_patch = submitted.pop("field_rules", None) or {}
    rated_patch = submitted.pop("node_type_factors", None) or {}
    if rated_patch:
        submitted.update(_rate_node_types(current, rated_patch))
        # Rating a node type is how its level is set now, so an old fixed level for it,
        # which would win over the ratings, is cleared unless this save sets one.
        rule_patch = {**{v: None for v, r in rated_patch.items() if r is not None}, **(rule_patch or {})}
    if rule_patch:
        field_patch = {**field_patch, "node_type": {**field_patch.get("node_type", {}), **rule_patch}}
    merged = {**current, **{k: v for k, v in submitted.items() if v is not None}}
    if mapping_patch:
        from app.prioritization.telecom_catalog import mapping_key

        mappings = dict(merged["mappings"])
        for value, entry_id in mapping_patch.items():
            if entry_id:
                mappings[value] = entry_id
            else:
                mappings.pop(mapping_key(value), None)
        merged["mappings"] = mappings
    if field_patch:
        rules = get_criticality_rules(db)
        for field_key, patch in field_patch.items():
            if field_key not in _RULE_FIELDS and field_key != "node_type":
                raise HTTPException(status_code=400, detail=f"Unknown criticality field {field_key!r}")
            field_rules = dict(rules.get(field_key, {}))
            for value, weight in (patch or {}).items():
                value = " ".join(str(value).split())
                # One rule per value whatever its spelling: a save replaces "mme" with "MME".
                for existing in [v for v in field_rules if rule_value_key(v) == rule_value_key(value)]:
                    field_rules.pop(existing)
                if weight is None:
                    continue
                if not 1 <= weight <= 10:
                    raise HTTPException(status_code=400, detail="Criticality must be 1-10")
                if value:
                    field_rules[value] = weight
            if field_rules:
                rules[field_key] = field_rules
            else:
                rules.pop(field_key, None)
        set_criticality_rules(db, rules)
    set_telecom_profile(db, merged)
    out = _telecom_profile_out(db)
    out.rescore = _rescore_changed(db, rules_before, get_criticality_rules(db), levels_before,
                                   _catalog_levels(db, get_telecom_profile(db)))
    return out


@router.get("/telecom-criticality/resolve", response_model=TelecomResolveOut)
def resolve_telecom_node_type(node_type: str, db: Session = Depends(get_db)) -> TelecomResolveOut:
    """What the catalog makes of one free-text node type - the "try a name" box."""
    catalog = TelecomCatalog(get_telecom_profile(db))
    entry = catalog.match(node_type)
    if entry is None:
        return TelecomResolveOut(
            node_type=node_type,
            matched=False,
            criticality=DEFAULT_NODE_CRITICALITY,
            reason="No catalog entry matches - this would score the default.",
        )
    return TelecomResolveOut(
        node_type=node_type,
        matched=True,
        entry_id=entry.id,
        entry_name=entry.name,
        criticality=entry.criticality,
        reason=catalog.explain(entry),
    )


_FACTOR_SHORT = {
    "service_impact": "Service impact (1-5)",
    "data_sensitivity": "Data sensitivity (1-5)",
    "exposure": "External exposure (1-5)",
    "control_reach": "Control reach (1-5)",
    "regulatory": "Regulatory (1-5)",
}
_INV_SHEET = "Inventory node types"
_INV_HEADERS = ["Inventory node type", "Hosts", "Read as (catalog node type)",
                "Override criticality (1-10)", *_FACTOR_SHORT.values(), "Criticality now", "How"]


@router.get("/telecom-criticality/export")
def export_telecom_catalog(format: str = "xlsx", db: Session = Depends(get_db)):
    """The node criticality workbook.

    Sheet 1 lists every node type in the uploaded inventories, ready to edit and upload back:
      * Read as        - dropdown of catalog node types (what this inventory value is);
      * Override       - a fixed 1-10 for this exact value (wins over the catalog);
      * five ratings   - pre-filled from the catalog entry; change any of them and this value
                         gets its own rating on upload, without touching other node types.
    Sheet 2 is the catalog (the dropdown's source), sheet 3 the method.
    """
    import csv
    import io

    from fastapi.responses import Response

    profile = _telecom_profile_out(db)
    entries = {e.id: e for e in profile.entries}
    factor_keys = [f.key for f in profile.factors]

    inv_rows = []
    for r in sorted(profile.inventory, key=lambda r: (-r.effective_criticality, r.value.lower())):
        entry = entries.get(r.entry_id) if r.entry_id else None
        inv_rows.append([
            r.value, r.host_count, entry.name if entry else "", r.rule_weight,
            *[(entry.factors.get(k) if entry else None) for k in factor_keys],
            r.effective_criticality,
            {"auto": "matched by name", "manual": "mapped by hand", "none": "not mapped"}[r.match]
            + (" + override" if r.rule_weight is not None else ""),
        ])

    if format == "csv":
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(_INV_HEADERS)
        writer.writerows(inv_rows)
        return Response(content=out.getvalue().encode("utf-8-sig"), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="node-criticality.csv"'})

    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = Workbook()
    head_fill = PatternFill("solid", fgColor="1F2937")
    edit_fill = PatternFill("solid", fgColor="FFF7D6")
    lock_fill = PatternFill("solid", fgColor="F1F5F9")

    ws = wb.active
    ws.title = _INV_SHEET
    ws.append(_INV_HEADERS)
    for row in inv_rows:
        ws.append(row)
    n = len(inv_rows) + 1
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = head_fill
        cell.alignment = Alignment(wrap_text=True, vertical="center")
    ws.row_dimensions[1].height = 36
    for row in ws.iter_rows(min_row=2, max_row=max(n, 2)):
        for idx, cell in enumerate(row):
            # Yellow = edit me; grey = information.
            cell.fill = edit_fill if 2 <= idx <= 8 else lock_fill
    for col, width in zip("ABCDEFGHIJK", [30, 8, 40, 14, 12, 12, 12, 12, 12, 11, 24]):
        ws.column_dimensions[col].width = width
    ws.freeze_panes = "B2"

    cat = wb.create_sheet("Catalog")
    cat.append(["Domain", "Node type", "Criticality (1-10)", *_FACTOR_SHORT.values(),
                "Matches inventory names", "Why it matters", "Source"])
    for e in profile.entries:
        cat.append([e.domain, e.name, e.criticality, *[e.factors.get(k) for k in factor_keys],
                    ", ".join(e.aliases), e.rationale, "built-in" if e.builtin else "custom"])
    for cell in cat[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = head_fill
    for col, width in zip("ABCDEFGHIJK", [26, 40, 12, 12, 12, 12, 12, 12, 40, 80, 10]):
        cat.column_dimensions[col].width = width
    cat.freeze_panes = "C2"

    last = len(profile.entries) + 1
    rows_range = f"{max(n, 2) + 200}"
    read_as = DataValidation(type="list", formula1=f"=Catalog!$B$2:$B${last}", allow_blank=True,
                             showErrorMessage=True, errorTitle="Pick a catalog node type",
                             error="Choose a node type from the list (Catalog sheet), or leave blank.")
    override = DataValidation(type="whole", operator="between", formula1="1", formula2="10", allow_blank=True,
                              showErrorMessage=True, error="Override criticality is a whole number 1-10.")
    rating = DataValidation(type="whole", operator="between", formula1="1", formula2="5", allow_blank=True,
                            showErrorMessage=True, error="Ratings are whole numbers 1-5.")
    ws.add_data_validation(read_as)
    ws.add_data_validation(override)
    ws.add_data_validation(rating)
    read_as.add(f"C2:C{rows_range}")
    override.add(f"D2:D{rows_range}")
    rating.add(f"E2:I{rows_range}")

    method = wb.create_sheet("How to fill")
    lines = [
        ["Edit the yellow columns on the first sheet, save, and upload the file on the Node criticality page."],
        [],
        ["Read as", "Pick what this inventory value is from the dropdown (the Catalog sheet). Blank = not mapped."],
        ["Override", "A fixed criticality 1-10 for this exact value. Wins over the catalog. Blank = no override."],
        ["Ratings", "Pre-filled from the catalog. Change any of them and this value gets its own rating "
                    "on upload, leaving the catalog entry and other node types unchanged."],
        ["Criticality now / How", "What it scores today and why. Information only."],
        [],
        ["Precedence", f"Host label > override > catalog > default {profile.default_weight}/10"],
        ["Formula", profile.formula],
        ["Highest-rating share", f"{round(profile.peak_share * 100)}%"],
        [],
        ["Factor", "Weight", "Meaning"],
    ]
    for line in lines:
        method.append(line)
    total = sum(f.weight for f in profile.factors) or 1
    for f in profile.factors:
        method.append([f.label, f"{round(100 * f.weight / total)}%", f.help])
    method["A1"].font = Font(bold=True)
    method.column_dimensions["A"].width = 24
    method.column_dimensions["B"].width = 100
    method.column_dimensions["C"].width = 100

    buf = io.BytesIO()
    wb.save(buf)
    return Response(
        content=buf.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="node-criticality.xlsx"'},
    )


@router.post("/telecom-criticality/import")
async def import_telecom_catalog(file: UploadFile = File(...), db: Session = Depends(get_db)) -> dict:
    """Applies an edited node-criticality workbook (see export_telecom_catalog).

    Per inventory node type: Read as -> manual mapping (blank removes one set by hand);
    Override -> fixed criticality (blank removes it); ratings that differ from the chosen
    catalog entry -> a custom node type for just this value, mapped to it.
    """
    import io

    from openpyxl import load_workbook

    from app.prioritization.telecom_catalog import FACTOR_KEYS, clamp_rating, mapping_key, slugify

    content = await file.read()
    try:
        wb = load_workbook(io.BytesIO(content), data_only=True)
        ws = wb[_INV_SHEET] if _INV_SHEET in wb.sheetnames else wb.worksheets[0]
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail="Upload the .xlsx downloaded from this page.") from exc
    rows = list(ws.iter_rows(values_only=True))
    if not rows or str(rows[0][0] or "").strip() != _INV_HEADERS[0]:
        raise HTTPException(status_code=400, detail=f"First sheet must start with '{_INV_HEADERS[0]}' - use the downloaded file.")

    profile = get_telecom_profile(db)
    by_name = {e.name.lower(): e for e in TelecomCatalog(profile).entries}
    current = {r.value: r for r in _telecom_profile_out(db).inventory}
    mappings = dict(profile["mappings"])
    custom = [c for c in profile["custom_entries"]]
    rules = get_criticality_rules(db)
    node_rules = dict(rules.get("node_type", {}))
    result = {"mapped": 0, "unmapped": 0, "overrides": 0, "custom_ratings": 0, "unchanged": 0, "errors": []}

    for idx, row in enumerate(rows[1:], start=2):
        value = str(row[0] or "").strip()
        if not value:
            continue
        before = (mappings.get(mapping_key(value)), node_rules.get(value), len(custom))
        read_as = str(row[2] or "").strip()
        entry = by_name.get(read_as.lower()) if read_as else None
        if read_as and entry is None:
            result["errors"].append(f"Row {idx}: '{read_as}' is not a catalog node type")
            continue
        try:
            override = int(row[3]) if row[3] not in (None, "") else None
            if override is not None and not 1 <= override <= 10:
                raise ValueError
            ratings = {k: clamp_rating(v) for k, v in zip(FACTOR_KEYS, row[4:9]) if v not in (None, "")}
        except (TypeError, ValueError):
            result["errors"].append(f"Row {idx}: override must be 1-10 and ratings 1-5")
            continue

        key = mapping_key(value)
        own_id = f"custom_{slugify(value)}"
        base = entry.factors if entry else {}
        if ratings and (entry is None or any(ratings.get(k, base.get(k)) != base.get(k) for k in FACTOR_KEYS)):
            # Its own rating: a custom node type for exactly this value.
            factors = {k: ratings.get(k, base.get(k, 3)) for k in FACTOR_KEYS}
            custom = [c for c in custom if c["id"] != own_id]
            custom.append({"id": own_id, "name": value, "domain": entry.domain if entry else "Custom",
                           "aliases": [value], "factors": factors,
                           "rationale": (f"Re-rated from {entry.name}. " + entry.rationale) if entry else "Rated in the workbook."})
            mappings[key] = own_id
            result["custom_ratings"] += 1
        elif entry is not None:
            if current.get(value) is None or current[value].entry_id != entry.id or current[value].match == "manual":
                mappings[key] = entry.id
            custom = [c for c in custom if c["id"] != own_id]
            result["mapped"] += 1
        else:
            if mappings.pop(key, None):
                result["unmapped"] += 1
            custom = [c for c in custom if c["id"] != own_id]

        if override is not None:
            node_rules[value] = override
            result["overrides"] += 1
        else:
            node_rules.pop(value, None)
        if before == (mappings.get(key), node_rules.get(value), len(custom)):
            result["unchanged"] += 1

    rules_before = get_criticality_rules(db)
    levels_before = _catalog_levels(db, profile)
    set_telecom_profile(db, {**profile, "mappings": mappings, "custom_entries": custom})
    rules["node_type"] = node_rules
    if not node_rules:
        rules.pop("node_type")
    set_criticality_rules(db, rules)
    rescore = _rescore_changed(db, rules_before, get_criticality_rules(db), levels_before,
                               _catalog_levels(db, get_telecom_profile(db)))
    result["rescore"] = rescore.model_dump() if rescore else None
    return result
