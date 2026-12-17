from datetime import datetime
import uuid

from pydantic import BaseModel, ConfigDict

from app.schemas.dashboard import CountBucket
from app.schemas.vulnerability_groups import VulnerabilityGroupOut


class HostSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    host_ip: str | None
    host_fqdn: str | None
    netbios_name: str | None
    node_type: str | None
    owner: str | None
    lob: str | None
    # Analyst-assigned per-asset criticality (critical/high/medium/low/info).
    criticality: str | None = None
    # Every inventory template field except node_type/owner, which the inventory match
    # promotes to real host_asset columns (app/ingestion/inventory_matcher.py::_apply_fields).
    # Returned verbatim so the UI can build columns straight off the template.
    custom_fields: dict = {}
    severity_counts: list[CountBucket] = []
    # Effective node criticality 1-10 and where it came from (asset_label / rule /
    # telecom_catalog / default) - what scoring uses for this asset.
    node_criticality: int | None = None
    node_criticality_source: str | None = None
    node_criticality_reason: str | None = None
    # Scanner identity and scan history (app/ingestion/asset_identity.py).
    scanner_uuid: str | None = None
    mac_address: str | None = None
    operating_system: str | None = None
    last_scanned_at: datetime | None = None
    last_credentialed: bool | None = None
    scan_count: int = 0
    # Risk context (app/prioritization/pipeline.py): internet-facing and EDR agent present.
    # None = unknown (scored as not exposed / no EDR).
    internet_exposed: bool | None = None
    edr_installed: bool | None = None
    # CrowdStrike sensor record: agent_id, status, sensor_state, last_seen, sensor_version...
    edr_details: dict | None = None
    # OEM of the asset and the partner organization (OEM / MSP) that maintains it; the
    # responsible party is that organization, else the ownership rules, else "internal"
    # (app/remediation/ownership.py).
    oem: str | None = None
    support_org: str | None = None
    # OS / software version from the inventory (template field "OS / software version").
    software_version: str | None = None
    responsible_party: str | None = None
    # Whether any inventory row names this asset. False = seen only by scans ("not in
    # inventory"): its vulnerabilities are listed and scored all the same, and an inventory
    # uploaded later enriches this same asset (matched by name within the LOB, IP only as a
    # hint). None when not worked out (detail of an older response).
    in_inventory: bool | None = None
    # Every inventory column that is not a template field, under its original header, from
    # the inventory that last described this asset (host_asset.inventory_attributes).
    inventory_attributes: dict = {}
    # That inventory: {import_id, filename, uploaded_at}; None when no inventory set it.
    inventory_source: dict | None = None
    # A vulnerability on it is past the product's security end of life (Tenable's
    # "Security End of Life Date") - the vendor ships no more fixes.
    end_of_life: bool = False


class HostListResponse(BaseModel):
    total: int
    items: list[HostSummaryOut]


class HostUpdate(BaseModel):
    """Editable per-asset fields. A change to what the asset's vulnerabilities are keyed on
    (node type, or a template field its LOB's dedup rule uses) regroups the asset in a
    background job; the vulnerabilities on it join the prioritization queue (or are rescored
    with automatic prioritization on). custom_fields merges {template field key: value}
    (null removes the value)."""

    criticality: str | None = None
    node_type: str | None = None
    owner: str | None = None
    internet_exposed: bool | None = None
    edr_installed: bool | None = None
    oem: str | None = None
    support_org: str | None = None
    software_version: str | None = None
    custom_fields: dict[str, str | None] | None = None


class HostUpdateOut(HostSummaryOut):
    # The background job regrouping the asset, when the edit changed its identity.
    regroup_job_id: str | None = None


class HostDetailOut(HostSummaryOut):
    # custom_fields is inherited from HostSummaryOut.
    vulnerability_groups: list[VulnerabilityGroupOut]


class HostScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_import_id: uuid.UUID
    scan_name: str | None = None
    scan_source: str | None = None
    scan_started_at: datetime | None
    scan_ended_at: datetime | None
    credentialed: bool | None
    complete: bool
    ip: str | None
    fqdn: str | None
    finding_count: int
