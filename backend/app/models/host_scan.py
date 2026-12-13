import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class HostScan(Base):
    """One host in one scan: that it was scanned, when, how, and what was found.

    This is what makes a rescan meaningful. A vulnerability can only be called fixed on a
    host when there is a later, comparable scan OF THAT HOST that did not report it - which
    needs a record of the host being scanned even when nothing was found on it.

    `complete` says whether the scan result is a full picture of the host. A .nessus file is
    (every check ran and reported); a CSV export usually is not (filtered by severity or
    plugin), so absence from a CSV proves nothing. Only complete host scans close findings.
    """

    __tablename__ = "host_scan"
    __table_args__ = (UniqueConstraint("host_asset_id", "scan_import_id", name="uq_host_scan"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("host_asset.id", ondelete="CASCADE"), index=True
    )
    scan_import_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_import.id", ondelete="CASCADE"), index=True
    )
    # When the scanner was on this host (HOST_START / HOST_END), else the scan's own time.
    scan_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    scan_ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    # Credentialed (authenticated) checks ran. None = unknown (CSV).
    credentialed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    complete: Mapped[bool] = mapped_column(Boolean, default=False)
    # The identifiers the scanner reported for the host in this scan.
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fqdn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    netbios_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(255), nullable=True)
    scanner_uuid: Mapped[str | None] = mapped_column(String(128), nullable=True)
    operating_system: Mapped[str | None] = mapped_column(String(512), nullable=True)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    properties: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class VulnHostState(Base):
    """Current state of one vulnerability on one host - rebuilt by replay, never edited."""

    __tablename__ = "vuln_host_state"
    # Indexes as migrations 0047/0048 leave them: composite ones only (each single-column
    # index they replace was a left prefix of one of these), plus the open-pairs partial index.
    __table_args__ = (
        UniqueConstraint("group_key", "host_asset_id", name="uq_vuln_host_state"),
        Index("ix_vuln_host_state_lob_status", "lob", "status"),
        Index("ix_vhs_group_status", "group_key", "status"),
        Index("ix_vuln_host_state_host_status", "host_asset_id", "status"),
        Index("ix_vhs_open_group", "group_key", postgresql_include=["host_asset_id"],
              postgresql_where=text("status = 'open'")),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    lob: Mapped[str] = mapped_column(String(128))
    group_key: Mapped[str] = mapped_column(String(1088))
    host_asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("host_asset.id", ondelete="CASCADE")
    )
    status: Mapped[str] = mapped_column(String(8))
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    fixed_by_scan_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    times_reopened: Mapped[int] = mapped_column(Integer, default=0)
    # Carried from the last detection so one new scan can be applied without replaying the
    # LOB's history (lifecycle.apply_scan): an uncredentialed / other-policy look must not
    # close it. replayed=False rows predate this and force one full replay.
    last_credentialed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_policy: Mapped[str | None] = mapped_column(String(255), nullable=True)
    replayed: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
