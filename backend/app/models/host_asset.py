import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# Per-asset criticality values, most critical first. Maps the analyst-assigned label onto the
# same 1..10 scale the node-type weights use, so a flagged asset feeds the node_criticality
# signal as (rank / 10). Shared by the hosts API and the prioritization pipeline.
CRITICALITY_RANK = {"critical": 10, "high": 8, "medium": 6, "low": 4, "info": 2}


class HostAsset(Base):
    """A scanned host, classified by node type / LOB / owner for grouping and dashboards."""

    __tablename__ = "host_asset"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    # host_key = COALESCE(fqdn, netbios_name, ip) - documented simplification,
    # see plan re: IP reuse under DHCP.
    host_key: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    host_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    host_fqdn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    netbios_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Feeds vulnerability_group.dedup_key / group_key - see app/grouping/pipeline.py.
    node_type: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    lob: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Who makes the equipment / software (inventory "Hardware Make/OEM"), and the partner
    # organization (OEM or MSP) that maintains the asset (inventory "MSP" / support_org, else
    # the ownership rules - app/remediation/ownership.py). support_org names the partner
    # organization a split case ticket is assigned to (migration 0050).
    oem: Mapped[str | None] = mapped_column(String(255), nullable=True)
    support_org: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    # OS / software release of the node as the inventory states it (template field "OS /
    # software version", migration 0051); operating_system below is what the scanner reported.
    software_version: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Analyst-assigned asset criticality (critical/high/medium/low/info). Unlike the node
    # type criticality weights this is a per-asset fact, set on the inventory hosts table.
    # When present it feeds the node_criticality signal for that asset's groups.
    criticality: Mapped[str | None] = mapped_column(String(16), nullable=True)

    custom_fields: Mapped[dict] = mapped_column(JSONB, default=dict)
    # Every inventory column not mapped to a template field, under its original header
    # ({"Site": "Site-012", "Rack": "R04-U22", ...}), and the inventory import that wrote
    # them (migration 0053). Shown in the asset detail and as optional assets-list columns.
    inventory_attributes: Mapped[dict] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))
    inventory_import_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)

    # Context the risk score uses (app/prioritization/pipeline.py): reachable from the
    # internet, and whether an EDR agent (CrowdStrike Falcon or similar) runs on it. None =
    # unknown, which scores as "not exposed" / "no EDR". Set by an inventory column, the
    # asset PATCH, or (edr_installed) the CrowdStrike sensor-coverage refresh.
    internet_exposed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    edr_installed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # The CrowdStrike sensor's own record for this asset (agent id, containment status, last
    # seen, sensor version, OS), written by the coverage refresh; None when no sensor matched.
    edr_details: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    # --- Scanner identity and scan history (app/ingestion/asset_identity.py) ---------------
    # The scanner's own id for the host (Tenable host UUID / agent UUID) - the strongest
    # identifier, stable across IP changes. MAC and OS as last reported.
    scanner_uuid: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    mac_address: Mapped[str | None] = mapped_column(String(255), nullable=True)
    operating_system: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Every IP / FQDN / NetBIOS / MAC this asset has been seen with, so a host scanned once
    # by name and later by IP is still one asset: {"ip": [...], "fqdn": [...], ...}.
    identifiers: Mapped[dict] = mapped_column(JSONB, default=dict)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_scan_import_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    last_credentialed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    scan_count: Mapped[int] = mapped_column(Integer, default=0)

    # When scans saw the asset: the earliest / latest host_scan time of its scans (HOST_START /
    # HOST_END, a CSV's "Last Observed", else the scan's own time) - written at ingestion
    # (asset_identity.HostScanRecorder.flush). An asset only the inventory knows keeps the
    # time it was created.
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
