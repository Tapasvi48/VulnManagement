import uuid

from pydantic import BaseModel, ConfigDict


class FindingOut(BaseModel):
    """One raw scan finding, carrying every field the canonical scan template names.

    The 19 `source="scan"` template fields are all represented here (see
    app/models/template.py). Some come from real raw_finding/normalized_finding columns,
    the rest are read back out of raw_finding.raw_row - no schema migration was needed to
    surface them, because the CSV parser already stores the whole source row.

    Inventory-sourced values are NOT enumerated: they arrive as `host_custom_fields`
    verbatim from host_asset.custom_fields so a field added in Template Settings shows up
    without a backend change.
    """

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    host_ip: str | None
    host_fqdn: str | None
    mac_address: str | None = None
    vulnerability_name: str
    normalized_severity: str
    cvss_v3_score: float | None
    cvss_v2_score: float | None
    vpr_score: float | None = None
    exploit_available: bool | None = None
    primary_cve: str | None
    oem_vendor: str | None
    software_product: str | None
    software_version: str | None

    # --- SOP severity override applied at ingestion (see app/ingestion/pipeline.py) -----
    # When severity_overridden is true, normalized_severity is the rule's target bucket and
    # original_normalized_severity is what the scanner-derived severity was before the rule.
    # The badge in the Raw table renders sop_rule_name.
    sop_rule_name: str | None = None
    severity_overridden: bool = False
    original_normalized_severity: str | None = None

    # --- remaining default scan-template fields -----------------------------------------
    plugin_id: str | None = None
    plugin_name: str | None = None
    protocol: str | None = None
    port: str | None = None
    plugin_output: str | None = None
    # True when the scanner's Plugin Output was longer than the stored cap (64 KB).
    plugin_output_truncated: bool = False
    description: str | None = None
    # "Steps to Remediate" in the scan template == raw_finding.solution.
    solution: str | None = None
    cpe: str | None = None
    cve_list: list[str] = []
    exploit_ease: str | None = None
    cvss_v2_temporal_score: float | None = None
    cvss_v3_temporal_score: float | None = None
    cvss_v2_vector: str | None = None
    cvss_v3_vector: str | None = None
    # --- the rest of a Tenable.sc export (raw_finding.raw_row) ---------------------------
    risk_factor: str | None = None
    stig_severity: str | None = None
    exploit_frameworks: str | None = None
    repository: str | None = None
    see_also: str | None = None
    synopsis: str | None = None
    bid: str | None = None
    cross_references: str | None = None
    check_type: str | None = None
    plugin_version: str | None = None
    plugin_publication_date: str | None = None
    plugin_modification_date: str | None = None
    vuln_publication_date: str | None = None
    patch_publication_date: str | None = None
    security_eol_date: str | None = None
    first_discovered: str | None = None
    last_observed: str | None = None
    accept_risk_comment: str | None = None
    recast_risk_comment: str | None = None
    agent_id: str | None = None
    scanner_host_id: str | None = None

    # --- inventory-sourced classification attached by the inventory match ---------------
    # node_type/owner are promoted to real host_asset columns; every other inventory
    # template field stays in host_asset.custom_fields (app/ingestion/inventory_matcher.py).
    node_type: str | None = None
    owner: str | None = None
    lob: str | None = None
    host_custom_fields: dict = {}

    raw_row: dict = {}


class FindingListResponse(BaseModel):
    total: int
    items: list[FindingOut]
    # Keyset cursor for the next page (pass as ?after=); offset paging still works.
    next_cursor: str | None = None
