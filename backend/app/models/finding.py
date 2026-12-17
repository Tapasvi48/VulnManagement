import uuid
from datetime import datetime

from sqlalchemy import ARRAY, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


class RawFinding(Base):
    """One row per host+plugin record, exactly as extracted from the scan file."""

    __tablename__ = "raw_finding"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_import_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_import.id"), index=True
    )
    # Set by the ingestion pipeline alongside host_ip/fqdn/netbios below - lets grouping
    # look up the host's node_type/lob/owner without re-deriving host_key.
    host_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("host_asset.id"), nullable=True, index=True
    )

    host_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    host_fqdn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    netbios_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(64), nullable=True)

    plugin_id: Mapped[str] = mapped_column(String(64), index=True)
    plugin_name: Mapped[str] = mapped_column(String(1024))
    severity: Mapped[int] = mapped_column(Integer)  # raw scanner severity 0-4

    cvss_v2_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v3_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cve_list: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)

    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    solution: Mapped[str | None] = mapped_column(Text, nullable=True)
    plugin_output: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Tenable.sc-specific fields (null for plain .nessus XML imports).
    vpr_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    exploit_available: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    raw_row: Mapped[dict] = mapped_column(JSONB, default=dict)

    # The scanner's own dates for this finding (Tenable.sc "First Discovered" / "Last
    # Observed"; None when the file has none, e.g. a .nessus). Read by the per-host replay
    # (app/remediation/lifecycle.py) so first / last seen are the scanner's, not the upload's.
    first_discovered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    normalized: Mapped["NormalizedFinding"] = relationship(
        back_populates="raw_finding", uselist=False
    )


class NormalizedFinding(Base):
    """Cleaned/derived fields used by dedup and prioritization. 1:1 with RawFinding."""

    __tablename__ = "normalized_finding"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    raw_finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("raw_finding.id"), unique=True
    )

    vulnerability_name: Mapped[str] = mapped_column(String(1024))
    normalized_severity: Mapped[str] = mapped_column(String(16))  # info/low/medium/high/critical
    # SOP rule applied at ingestion time. When set, normalized_severity was overridden by the
    # rule's target bucket and the badge in the Raw table points at this rule name.
    sop_rule_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    severity_overridden: Mapped[bool] = mapped_column(Boolean, default=False)
    # The scanner-derived severity before the SOP override (same scale as normalized_severity).
    original_normalized_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)

    cpe: Mapped[str | None] = mapped_column(String(512), nullable=True)
    oem_vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    software_product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    software_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    primary_cve: Mapped[str | None] = mapped_column(String(32), nullable=True)

    raw_finding: Mapped["RawFinding"] = relationship(back_populates="normalized")
