from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.host_asset import HostAsset
from app.models.template import VulnFieldDefinition
from app.prioritization.pipeline import (
    DEFAULT_NODE_CRITICALITY,
    changed_rule_values,
    hosts_matching_rule_values,
    normalized_rules,
    rescore_hosts,
    rule_value_key,
)
from app.prioritization.telecom_catalog import (
    DEFAULT_FACTOR_WEIGHTS,
    DEFAULT_PEAK_SHARE,
    FACTOR_HELP,
    FACTOR_KEYS,
    FACTOR_LABELS,
    LEVEL_GUIDE,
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


# --- dedup rules (per LOB) -------------------------------------------------------------------
# Rule = {"terms": [[field, ...], ...]}: an AND of OR-fallback terms (app/grouping/rules.py).


def _lob_ids(db: Session) -> list:
    from app.models.line_of_business import LineOfBusiness

    return [r[0] for r in db.query(LineOfBusiness.id).order_by(LineOfBusiness.name).all()]


def _effective(rules: dict, lob_id) -> dict:
    return rules["per_lob"].get(str(lob_id)) or rules["default"]


def _stale_lobs(db: Session, rules: dict | None = None) -> list[str]:
    """LOBs with scans whose rule changed since their groups were last built."""
    from app.grouping.rules import signature
    from app.models.scan_import import ScanImport
    from app.settings_store import get_dedup_rules, get_dedup_rules_applied

    rules = rules or get_dedup_rules(db)
    applied = get_dedup_rules_applied(db)
    with_scans = {str(r[0]) for r in db.query(ScanImport.lob_id).filter(ScanImport.lob_id.isnot(None)).distinct()}
    out = []
    for lob_id in _lob_ids(db):
        key = str(lob_id)
        if key in with_scans and key in applied and applied[key] != signature(_effective(rules, lob_id)):
            out.append(key)
    return out


def _dedup_rules_out(db: Session) -> dict:
    from app.grouping.fields import available_fields
    from app.grouping.rules import rule_fields
    from app.settings_store import get_dedup_rules

    rules = get_dedup_rules(db)
    used = set(rule_fields(rules["default"]))
    for rule in rules["per_lob"].values():
        used |= set(rule_fields(rule))
    return {
        "default": rules["default"],
        "per_lob": rules["per_lob"],
        "fields": available_fields(db, for_dedup=True, keep=used),
        "stale_lobs": _stale_lobs(db, rules),
    }


@router.get("/dedup-rules")
def get_dedup_rules_setting(db: Session = Depends(get_db)) -> dict:
    return _dedup_rules_out(db)


def _save_dedup_rules(db: Session, default, per_lob: dict) -> None:
    """Validates and saves; LOBs whose groups were never recorded as built with a rule are
    recorded as built with the rule they had before this save (so the save, not the upgrade,
    is what makes them stale)."""
    from app.grouping.fields import valid_rule_fields
    from app.grouping.rules import RuleError, normalize_rule, signature, validate_rule
    from app.models.line_of_business import LineOfBusiness
    from app.settings_store import (
        get_dedup_rules,
        get_dedup_rules_applied,
        set_dedup_rules,
        set_dedup_rules_applied,
    )

    valid = valid_rule_fields(db)
    try:
        clean_default = normalize_rule(default)
        validate_rule(clean_default, valid)
        clean_per_lob: dict = {}
        known = {str(r[0]) for r in db.query(LineOfBusiness.id)}
        for lob_id, rule in (per_lob or {}).items():
            if str(lob_id) not in known:
                raise RuleError(f"Unknown line of business {lob_id}")
            if rule is None:
                continue  # null = use the default
            clean = normalize_rule(rule)
            validate_rule(clean, valid)
            clean_per_lob[str(lob_id)] = clean
    except RuleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    before = get_dedup_rules(db)
    applied = get_dedup_rules_applied(db)
    changed = False
    for lob_id in _lob_ids(db):
        if str(lob_id) not in applied:
            applied[str(lob_id)] = signature(_effective(before, lob_id))
            changed = True
    if changed:
        set_dedup_rules_applied(db, applied)
    set_dedup_rules(db, clean_default, clean_per_lob)


@router.put("/dedup-rules")
def update_dedup_rules_setting(body: dict, db: Session = Depends(get_db)) -> dict:
    """Body {"default": Rule, "per_lob": {lob_id: Rule}}; a LOB absent from per_lob uses the
    default. Saving changes no group: the LOBs whose rule changed show as stale until rebuilt
    (POST /dedup-rules/rebuild). 400 on unknown field keys or an empty term."""
    if not isinstance(body, dict) or "default" not in body:
        raise HTTPException(status_code=400, detail="Body is {\"default\": Rule, \"per_lob\": {lob_id: Rule}}.")
    per_lob = body.get("per_lob") or {}
    if not isinstance(per_lob, dict):
        raise HTTPException(status_code=400, detail="per_lob is an object of {lob_id: Rule}.")
    _save_dedup_rules(db, body["default"], per_lob)
    return _dedup_rules_out(db)


@router.post("/dedup-rules/rebuild")
def rebuild_dedup_rules(body: dict | None = None, db: Session = Depends(get_db)) -> dict:
    """Regroups LOBs with their current rule as a background job (progress on
    GET /api/jobs/{id}); never scores - touched vulnerabilities join the prioritization queue.
    lob_ids null = every stale LOB, or every LOB when none is stale."""
    from app.grouping.rebuild import start_rebuild

    lob_ids = (body or {}).get("lob_ids")
    known = {str(i): i for i in _lob_ids(db)}
    if lob_ids is None:
        chosen = [known[i] for i in _stale_lobs(db)] or list(known.values())
    else:
        if not isinstance(lob_ids, list):
            raise HTTPException(status_code=400, detail="lob_ids is a list of LOB ids or null.")
        unknown = [str(i) for i in lob_ids if str(i) not in known]
        if unknown:
            raise HTTPException(status_code=404, detail=f"Unknown line(s) of business: {unknown}")
        chosen = [known[str(i)] for i in lob_ids]
    job = start_rebuild(db, chosen)
    return {"job_id": str(job.id)}


# --- the old single-list setting: the default rule as one single-field term per field ----------


@router.get("/dedup-fields", response_model=DedupFieldsOut)
def get_dedup_fields_setting(db: Session = Depends(get_db)) -> DedupFieldsOut:
    from app.grouping.rules import fields_of_rule_flat
    from app.settings_store import get_dedup_rules

    return DedupFieldsOut(dedup_fields=fields_of_rule_flat(get_dedup_rules(db)["default"]))


@router.put("/dedup-fields", response_model=DedupFieldsOut)
def update_dedup_fields_setting(
    payload: DedupFieldsUpdate, db: Session = Depends(get_db)
) -> DedupFieldsOut:
    from app.grouping.fields import valid_rule_fields
    from app.grouping.rules import rule_from_fields
    from app.settings_store import get_dedup_rules, get_stored_dedup_rules

    invalid = {f for f in payload.dedup_fields if not f.startswith("attr:")} - valid_rule_fields(db)
    if invalid:
        raise HTTPException(
            status_code=400, detail=f"Unknown dedup field(s): {sorted(invalid)}"
        )
    if get_stored_dedup_rules(db) is None:
        # No per-LOB rules saved: the old setting is all there is (and stays byte-compatible).
        from app.settings_store import get_dedup_rules_applied, set_dedup_rules_applied
        from app.grouping.rules import signature

        applied = get_dedup_rules_applied(db)
        before = get_dedup_rules(db)
        missing = {str(i): signature(_effective(before, i)) for i in _lob_ids(db) if str(i) not in applied}
        if missing:
            set_dedup_rules_applied(db, {**applied, **missing})
        set_dedup_fields(db, payload.dedup_fields)
    else:
        _save_dedup_rules(db, rule_from_fields(payload.dedup_fields), get_dedup_rules(db)["per_lob"])
    return get_dedup_fields_setting(db)


@router.post("/dedup-fields/rebuild", response_model=RebuildGroupsResult)
def rebuild_groups(db: Session = Depends(get_db)) -> RebuildGroupsResult:
    """Rebuilds every LOB's groups with its current rule - as a background job now (it used to
    regroup the whole estate and score it inside the request: a timeout on a large estate).
    Scoring is left to the prioritization queue. touched_dedup_keys is known only when the job
    ran inline (background jobs disabled); job_id is the job to follow."""
    from app.grouping.rebuild import start_rebuild

    job = start_rebuild(db, _lob_ids(db))
    touched = int((job.result or {}).get("touched_dedup_keys") or 0) if job.status == "complete" else 0
    return RebuildGroupsResult(touched_dedup_keys=touched, job_id=str(job.id))


@router.get("/prioritization-tiers", response_model=PrioritizationTiersOut)
def get_prioritization_tiers_setting(db: Session = Depends(get_db)) -> PrioritizationTiersOut:
    return PrioritizationTiersOut(**get_prioritization_tiers(db))


@router.put("/prioritization-tiers", response_model=PrioritizationTiersOut)
def update_prioritization_tiers_setting(
    payload: PrioritizationTiersOut, db: Session = Depends(get_db)
) -> PrioritizationTiersOut:
    before = get_prioritization_tiers(db)
    set_prioritization_tiers(
        db, {"sop": payload.sop, "public_exploit": payload.public_exploit, "ai_reasoning": payload.ai_reasoning}
    )
    after = get_prioritization_tiers(db)
    if after != before:
        # The tiers decide which rules may move a bucket: every score is rescored at once.
        from app.prioritization.pipeline import rescore_after_settings_change

        rescore_after_settings_change(db, label="Rescoring after a prioritization tier change")
    return PrioritizationTiersOut(**after)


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


def _catalog_levels(db: Session, profile: dict) -> dict[str, tuple | None]:
    """What the telecom catalog says of each node type of the estate (None: no match / off):
    its level and everything a score's explanation quotes of it (entry, factors, reasoning),
    so a re-mapping or re-rating that keeps the level still refreshes the explanations."""
    catalog = TelecomCatalog(profile)
    values = [r[0] for r in db.query(HostAsset.node_type).filter(HostAsset.node_type.isnot(None)).distinct()]
    out: dict[str, tuple | None] = {}
    for value in values:
        entry = catalog.match(value) if catalog.enabled and value else None
        out[value] = (entry.criticality, entry.id, entry.name, entry.domain, repr(entry.factors),
                      entry.rationale, catalog.explain(entry)) if entry is not None else None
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
    hosts = hosts_matching_rule_values(db, changed)
    if moved:
        # A catalog rating moved: the catalog view quoted on every finding of those node types
        # changes too, so all of their vulnerabilities are rescored.
        return RescoreOut(**rescore_hosts(db, hosts))
    # A rule change: only the findings whose node criticality it actually moves (a finding is
    # rated by its most critical host - a new MME level changes nothing on one that also sits
    # on an HSS). Unchanged scores would not be written anyway; this skips scoring them.
    from app.prioritization.pipeline import keys_whose_criticality_changes, rescore_keys_soon

    keys = keys_whose_criticality_changes(db, hosts, rules_before, rules_after)
    out = rescore_keys_soon(db, keys, label="Rescoring after a criticality change")
    return RescoreOut(hosts=len(hosts), vulnerabilities=out["vulnerabilities"], background=out["background"])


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
                levels=list(LEVEL_GUIDE.get(key, ())),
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
    if TelecomCatalog(get_telecom_profile(db)).factor_weights != TelecomCatalog(current).factor_weights:
        # The method's factor weights are quoted on every finding's explanation and can move
        # any catalog level: everything is rescored (unchanged scores are not rewritten).
        from app.prioritization.pipeline import rescore_after_settings_change

        done = rescore_after_settings_change(db, label="Rescoring after a node rating method change")
        out.rescore = RescoreOut(hosts=0, vulnerabilities=done["vulnerabilities"], background=done["background"])
        return out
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
    "service_impact": "Customer impact",
    "data_sensitivity": "Subscriber & PII data",
    "exposure": "Exposure",
    "control_reach": "Control over other nodes",
    "regulatory": "Regulatory & national",
}
_INV_SHEET = "Inventory node types"
_INV_HEADERS = ["Inventory node type", "Hosts", "Same as (catalog node type)",
                "Fixed level (1-10)", *_FACTOR_SHORT.values(), "Level now", "How it is set"]


@router.get("/telecom-criticality/export")
def export_telecom_catalog(format: str = "xlsx", db: Session = Depends(get_db)):
    """The node criticality workbook.

    Sheet 1 lists every node type in the uploaded inventories, ready to edit and upload back:
      * Same as      - dropdown of catalog node types (what this inventory value is);
      * Fixed level  - a fixed 1-10 for this exact value (wins over the ratings);
      * five ratings - dropdowns whose options spell out what each rating means
                       ("3 - 100k to 1 million subscribers ..."), pre-filled with the
                       ratings in force; change any and this node type gets its own rating.
    Then the rating guide, the catalog (the dropdown's source) and the method.
    """
    import csv
    import io

    from fastapi.responses import Response

    from app.prioritization.telecom_catalog import level_text

    profile = _telecom_profile_out(db)
    entries = {e.id: e for e in profile.entries}
    factor_keys = [f.key for f in profile.factors]

    def how(r) -> str:
        base = ("your ratings" if r.rated else {"auto": "matched by name", "manual": "mapped by hand",
                                                "none": "not mapped (default)"}[r.match])
        return base + (" + fixed level" if r.rule_weight is not None else "")

    inv_rows = []
    for r in sorted(profile.inventory, key=lambda r: (-r.effective_criticality, r.value.lower())):
        entry = entries.get(r.entry_id) if r.entry_id else None
        factors = r.factors or (entry.factors if entry else None) or {}
        same_as = "" if r.rated else (entry.name if entry else "")
        inv_rows.append([
            r.value, r.host_count, same_as, r.rule_weight,
            *[(level_text(k, factors[k]) if k in factors else None) for k in factor_keys],
            r.effective_criticality, how(r),
        ])

    if format == "csv":
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(_INV_HEADERS)
        writer.writerows(inv_rows)
        return Response(content=out.getvalue().encode("utf-8-sig"), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="node-criticality.csv"'})

    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = Workbook()
    head_fill = PatternFill("solid", fgColor="1F2937")
    edit_fill = PatternFill("solid", fgColor="FFF7D6")
    lock_fill = PatternFill("solid", fgColor="F1F5F9")
    thin = Side(style="thin", color="D1D5DB")
    level_fill = {  # Level now: red critical .. green low
        "crit": PatternFill("solid", fgColor="FECACA"), "high": PatternFill("solid", fgColor="FED7AA"),
        "med": PatternFill("solid", fgColor="FEF08A"), "low": PatternFill("solid", fgColor="BBF7D0"),
    }

    def header(ws, height=36):
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = head_fill
            cell.alignment = Alignment(wrap_text=True, vertical="center")
        ws.row_dimensions[1].height = height

    ws = wb.active
    ws.title = _INV_SHEET
    ws.append(_INV_HEADERS)
    for row in inv_rows:
        ws.append(row)
    n = len(inv_rows) + 1
    header(ws, 40)
    level_col = 4 + len(factor_keys)  # 0-based index of "Level now"
    for row in ws.iter_rows(min_row=2, max_row=max(n, 2)):
        for idx, cell in enumerate(row):
            # Yellow = edit me; grey = information.
            cell.fill = edit_fill if 2 <= idx < level_col else lock_fill
            cell.border = Border(bottom=thin)
            if 4 <= idx < level_col:
                cell.alignment = Alignment(wrap_text=True, vertical="top")
        lvl = row[level_col].value
        if isinstance(lvl, int):
            row[level_col].fill = level_fill["crit" if lvl >= 9 else "high" if lvl >= 7 else "med" if lvl >= 4 else "low"]
            row[level_col].font = Font(bold=True)
    widths = [30, 8, 36, 12, *([34] * len(factor_keys)), 10, 26]
    for i, width in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = width
    ws.freeze_panes = "B2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(_INV_HEADERS))}{max(n, 2)}"

    guide = wb.create_sheet("Rating guide")
    guide.append(["Factor", "Weight", "1", "2", "3", "4", "5"])
    total = sum(f.weight for f in profile.factors) or 1
    for f in profile.factors:
        guide.append([f.label, f"{round(100 * f.weight / total)}%", *f.levels])
    header(guide, 24)
    guide.column_dimensions["A"].width = 26
    guide.column_dimensions["B"].width = 9
    for col in "CDEFG":
        guide.column_dimensions[col].width = 34
    for row in guide.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")

    cat = wb.create_sheet("Catalog")
    cat.append(["Domain", "Node type", "Level (1-10)", *_FACTOR_SHORT.values(),
                "Matches inventory names", "Why it matters", "Source"])
    for e in sorted(profile.entries, key=lambda e: (e.domain, e.name)):
        cat.append([e.domain, e.name, e.criticality, *[e.factors.get(k) for k in factor_keys],
                    ", ".join(e.aliases), e.rationale, "built-in" if e.builtin else "custom"])
    header(cat, 30)
    for col, width in zip("ABCDEFGHIJK", [26, 40, 10, 12, 12, 12, 12, 12, 40, 80, 10]):
        cat.column_dimensions[col].width = width
    cat.freeze_panes = "C2"

    # Hidden list sheet: the dropdown options (catalog names sorted, then each factor's levels).
    lists = wb.create_sheet("Lists")
    names = sorted(e.name for e in profile.entries)
    for i, name in enumerate(names, start=1):
        lists.cell(row=i, column=1, value=name)
    for j, k in enumerate(factor_keys, start=2):
        for r_ in range(1, 6):
            lists.cell(row=r_, column=j, value=level_text(k, r_))
    lists.sheet_state = "hidden"

    rows_range = f"{max(n, 2) + 200}"
    read_as = DataValidation(type="list", formula1=f"=Lists!$A$1:$A${len(names)}", allow_blank=True,
                             showErrorMessage=True, errorTitle="Pick a catalog node type",
                             error="Choose a node type from the list, or leave blank.")
    override = DataValidation(type="whole", operator="between", formula1="1", formula2="10", allow_blank=True,
                              showErrorMessage=True, error="The fixed level is a whole number 1-10.")
    ws.add_data_validation(read_as)
    ws.add_data_validation(override)
    read_as.add(f"C2:C{rows_range}")
    override.add(f"D2:D{rows_range}")
    for j, k in enumerate(factor_keys):
        col_list = get_column_letter(j + 2)
        col_sheet = get_column_letter(5 + j)
        dv = DataValidation(type="list", formula1=f"=Lists!${col_list}$1:${col_list}$5", allow_blank=True,
                            showErrorMessage=True, errorTitle="Pick a rating",
                            error="Choose one of the five ratings from the list.")
        ws.add_data_validation(dv)
        dv.add(f"{col_sheet}2:{col_sheet}{rows_range}")

    method = wb.create_sheet("How to fill")
    lines = [
        ["Edit the yellow columns on the first sheet, save, and upload the file on the Node types page."],
        [],
        ["Same as", "Pick what this inventory node type is from the dropdown. It then takes that node "
                    "type's ratings. Use it when a name differs but the node is the same (for example "
                    "'MME-POOL-2' is the MME)."],
        ["Ratings", "Pick a rating from each dropdown; the 'Rating guide' sheet explains every option. "
                    "Change any rating and this node type gets its own ratings."],
        ["Fixed level", "A fixed level 1-10 for this exact node type. Wins over the ratings. Blank = none."],
        ["Level now / How it is set", "What it scores today and why. Information only."],
        [],
        ["Precedence", f"Asset label > fixed level > ratings > catalog > default {profile.default_weight}/10"],
        ["Formula", profile.formula],
        ["Highest-rating share", f"{round(profile.peak_share * 100)}%"],
    ]
    for line in lines:
        method.append(line)
    method["A1"].font = Font(bold=True)
    method.column_dimensions["A"].width = 24
    method.column_dimensions["B"].width = 110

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

    Per inventory node type:
      * Same as      -> mapped to that catalog node type (blank removes a manual mapping);
      * ratings      -> when they differ from what is in force, the node type gets its own
                        ratings (same as rating it on the page);
      * Fixed level  -> a fixed 1-10 (blank removes it).
    Rating cells take the dropdown text ("4 - 1 to 10 million ...") or a plain number.
    """
    import io

    from openpyxl import load_workbook

    from app.prioritization.telecom_catalog import FACTOR_KEYS, mapping_key, parse_rating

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
    rules = get_criticality_rules(db)
    node_rules = dict(rules.get("node_type", {}))
    patch: dict[str, dict | None] = {}
    result = {"mapped": 0, "rated": 0, "unmapped": 0, "overrides": 0, "unchanged": 0, "errors": []}
    n_f = len(FACTOR_KEYS)

    for idx, row in enumerate(rows[1:], start=2):
        row = tuple(row) + (None,) * max(0, 4 + n_f - len(row))
        value = " ".join(str(row[0] or "").split())
        if not value:
            continue
        same_as = str(row[2] or "").strip()
        entry = by_name.get(same_as.lower()) if same_as else None
        if same_as and entry is None:
            result["errors"].append(f"Row {idx}: '{same_as}' is not a catalog node type")
            continue
        try:
            override = int(float(row[3])) if row[3] not in (None, "") else None
            if override is not None and not 1 <= override <= 10:
                raise ValueError
            ratings = {k: r for k, r in ((k, parse_rating(v)) for k, v in zip(FACTOR_KEYS, row[4:4 + n_f])) if r is not None}
        except (TypeError, ValueError):
            result["errors"].append(f"Row {idx}: fixed level must be 1-10 and ratings 1-5")
            continue

        key = mapping_key(value)
        cur = current.get(value)
        in_force = dict(cur.factors or {}) if cur and cur.factors else {}
        changed = False
        if entry is not None:
            base = entry.factors
            if ratings and any(ratings.get(k, base.get(k)) != base.get(k) for k in FACTOR_KEYS):
                patch[value] = {k: ratings.get(k, base.get(k, 3)) for k in FACTOR_KEYS}
                result["rated"] += 1
                changed = not (cur and cur.rated and all(patch[value][k] == in_force.get(k) for k in FACTOR_KEYS))
            else:
                if cur is None or cur.rated or cur.entry_id != entry.id or cur.match == "manual":
                    changed = cur is None or cur.rated or cur.entry_id != entry.id
                    mappings[key] = entry.id
                    if cur is not None and cur.rated:
                        patch[value] = None
                result["mapped"] += 1
        elif ratings:
            if not in_force or any(ratings.get(k, in_force.get(k)) != in_force.get(k) for k in FACTOR_KEYS):
                patch[value] = {k: ratings.get(k, in_force.get(k, 3)) for k in FACTOR_KEYS}
                result["rated"] += 1
                changed = True
        else:
            if cur is not None and cur.rated:
                patch[value] = None
                changed = True
            if mappings.pop(key, None):
                result["unmapped"] += 1
                changed = True

        if override is not None:
            changed = changed or node_rules.get(value) != override
            node_rules[value] = override
            result["overrides"] += 1
        elif value in node_rules:
            node_rules.pop(value)
            changed = True
        if not changed:
            result["unchanged"] += 1

    rules_before = get_criticality_rules(db)
    levels_before = _catalog_levels(db, profile)
    updated = {**profile, "mappings": mappings}
    updated.update(_rate_node_types(updated, patch))
    set_telecom_profile(db, updated)
    rules["node_type"] = node_rules
    if not node_rules:
        rules.pop("node_type")
    set_criticality_rules(db, rules)
    rescore = _rescore_changed(db, rules_before, get_criticality_rules(db), levels_before,
                               _catalog_levels(db, get_telecom_profile(db)))
    result["rescore"] = rescore.model_dump() if rescore else None
    return result
