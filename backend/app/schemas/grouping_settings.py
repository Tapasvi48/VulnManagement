from pydantic import BaseModel


class DedupFieldsOut(BaseModel):
    dedup_fields: list[str]


class DedupFieldsUpdate(BaseModel):
    # Validated against the DB-backed set of valid fields (built-ins + custom template
    # fields) in the route handler, not here - Pydantic validators can't reach the DB. See
    # app/api/routes/grouping_settings.py.
    dedup_fields: list[str]


class RebuildGroupsResult(BaseModel):
    touched_dedup_keys: int
    job_id: str | None = None


class PrioritizationTiersOut(BaseModel):
    sop: bool
    public_exploit: bool
    ai_reasoning: bool


# Criticality weights keyed by inventory field value: {field_key: {value: weight}}.
# field_key is "node_type" (a HostAsset column) or an inventory template field key stored in
# host_asset.custom_fields (e.g. hardware_make_oem). Weights are 1-10.
class CriticalityRulesOut(BaseModel):
    rules: dict[str, dict[str, int]]
    # What an unmatched value scores. The user-facing contract: "5, average, if not specified".
    default_weight: int = 5
    # After a save: the assets the changed rules match and the vulnerabilities rescored.
    rescore: "RescoreOut | None" = None


class RescoreOut(BaseModel):
    hosts: int
    vulnerabilities: int
    # True when there were too many to rescore before answering: the scoring progress shows it.
    background: bool = False


class FieldRuleRow(BaseModel):
    value: str
    host_count: int
    weight: int | None = None


class FieldRules(BaseModel):
    """Criticality by an asset column other than node type: OEM, support organization, LOB."""

    field_key: str
    label: str
    values: list[FieldRuleRow] = []


class CriticalityRulesUpdate(BaseModel):
    rules: dict[str, dict[str, int]]


class CriticalityRuleValue(BaseModel):
    value: str
    host_count: int
    # Current weight for this value, or null when unset (scores default_weight).
    weight: int | None = None
    # What the telecom catalog rates this value (node_type values only), and the entry it
    # matched - what the value scores when no explicit weight is set. Null = no match.
    catalog_weight: int | None = None
    catalog_entry: str | None = None


class CriticalityFieldValues(BaseModel):
    field_key: str
    label: str
    values: list[CriticalityRuleValue]


class CriticalityValuesOut(BaseModel):
    fields: list[CriticalityFieldValues]


class TelecomFactorOut(BaseModel):
    key: str
    label: str
    help: str
    weight: float
    default_weight: float
    # What ratings 1..5 mean for this factor, in telecom terms (LEVEL_GUIDE).
    levels: list[str] = []


class TelecomMatchedValue(BaseModel):
    value: str
    host_count: int
    # True when an explicit Node criticality rule overrides the catalog for this value.
    overridden_by_rule: bool = False


class TelecomEntryOut(BaseModel):
    id: str
    name: str
    domain: str
    aliases: list[str]
    factors: dict[str, int]
    default_factors: dict[str, int] | None = None
    rationale: str
    criticality: int
    builtin: bool
    overridden: bool = False
    # Node types in this estate's inventory that resolve to this entry.
    matched_values: list[TelecomMatchedValue] = []


class TelecomSuggestion(BaseModel):
    id: str
    name: str
    criticality: int


class TelecomInventoryRow(BaseModel):
    """One inventory node type and how it is being read."""

    value: str
    host_count: int
    # manual (admin chose the entry) | auto (matched by name) | none
    match: str
    entry_id: str | None = None
    entry_name: str | None = None
    # What the catalog rates it; null when nothing matched.
    catalog_criticality: int | None = None
    # An explicit 1-10 override set for this exact value; wins over the catalog.
    rule_weight: int | None = None
    # What it scores today, after precedence.
    effective_criticality: int
    suggestions: list[TelecomSuggestion] = []
    # The 1-5 ratings behind the catalog level (the matched entry's, or the ones set for
    # this node type on the Node types page), and whether they were set for it there.
    factors: dict[str, int] | None = None
    rated: bool = False


class TelecomProfileOut(BaseModel):
    enabled: bool
    inventory: list[TelecomInventoryRow] = []
    factors: list[TelecomFactorOut]
    entries: list[TelecomEntryOut]
    # Inventory node types no entry matches - these score the default until a custom node
    # type or an explicit rule covers them.
    unmatched_values: list[TelecomMatchedValue]
    default_weight: int = 5
    # Share of the criticality taken from the node's single highest factor (0-1).
    peak_share: float
    default_peak_share: float
    formula: str
    rule_fields: list[FieldRules] = []
    rescore: RescoreOut | None = None


class TelecomCustomEntryIn(BaseModel):
    id: str | None = None
    name: str
    domain: str = "Custom"
    aliases: list[str] = []
    factors: dict[str, int] = {}
    rationale: str = ""


class TelecomProfileUpdate(BaseModel):
    """Every field optional so one control can save alone."""

    enabled: bool | None = None
    factor_weights: dict[str, float] | None = None
    peak_share: float | None = None
    # {inventory value: entry id} - null/"" removes a manual mapping.
    mappings: dict[str, str | None] | None = None
    # {inventory value: 1-10} explicit overrides - null removes one.
    node_type_rules: dict[str, int | None] | None = None
    # {field_key (oem | support_org | lob): {value: 1-10 or null to remove}}
    field_rules: dict[str, dict[str, int | None]] | None = None
    custom_entries: list[TelecomCustomEntryIn] | None = None
    factor_overrides: dict[str, dict[str, int]] | None = None
    # {inventory node type: {factor key: 1-5}} - rates that node type directly (customer
    # impact, PII data, exposure ...); null goes back to the catalog's ratings.
    node_type_factors: dict[str, dict[str, int] | None] | None = None


class TelecomResolveOut(BaseModel):
    node_type: str
    matched: bool
    entry_id: str | None = None
    entry_name: str | None = None
    criticality: int
    reason: str


CriticalityRulesOut.model_rebuild()
