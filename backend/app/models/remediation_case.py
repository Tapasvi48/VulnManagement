"""Remediation cases: a fix plan an analyst opens by hand (CASE-0001).

A case groups vulnerabilities (many), tickets raised for it (many) and the vendor advisories
behind it (many). It can also watch CVEs that no scan has found yet (a brand-new PHP CVE):
when a later ingestion finds one of those CVEs on the case's product / LOB, the vulnerability
is linked to the case automatically and an event is written (app/remediation/cases.py).

Flow: open -> in_progress -> awaiting_verification -> resolved -> closed.
"""

import uuid
from datetime import date, datetime

from sqlalchemy import Date, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

CASE_STATUSES = ("open", "in_progress", "awaiting_verification", "resolved", "closed")
CASE_STATUS_LABELS = {
    "open": "Open",
    "in_progress": "In progress",
    "awaiting_verification": "Awaiting verification",
    "resolved": "Resolved",
    "closed": "Closed",
}
CASE_CLOSURE_REASONS = ("patched", "mitigated", "accepted_risk", "false_positive", "not_applicable", "duplicate")
CASE_PRIORITIES = ("critical", "high", "medium", "low")


class RemediationCase(Base):
    __tablename__ = "remediation_case"
    __table_args__ = (Index("ix_remediation_case_watch_cves", "watch_cves", postgresql_using="gin"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    number: Mapped[int] = mapped_column(Integer, unique=True, index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True)
    closure_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    priority: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    lob: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # CVEs to link as soon as a scan finds them on this product / LOB.
    watch_cves: Mapped[list[str]] = mapped_column(ARRAY(String), default=list, server_default="{}")
    # manual (opened by an analyst) | advisory (opened from an advisory)
    origin: Mapped[str] = mapped_column(String(16), default="manual", server_default="manual")
    created_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def ref(self) -> str:
        return f"CASE-{self.number:04d}"


class RemediationCaseVulnerability(Base):
    __tablename__ = "remediation_case_vulnerability"
    __table_args__ = (UniqueConstraint("case_id", "vulnerability_group_id", name="uq_case_vuln"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("remediation_case.id", ondelete="CASCADE"), index=True)
    vulnerability_group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerability_group.id", ondelete="CASCADE"), index=True)
    # manual | watch (a watched CVE a scan found) | advisory
    added_by: Mapped[str] = mapped_column(String(16), default="manual")
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class RemediationCaseTicket(Base):
    __tablename__ = "remediation_case_ticket"
    __table_args__ = (UniqueConstraint("case_id", "ticket_id", name="uq_case_ticket"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("remediation_case.id", ondelete="CASCADE"), index=True)
    ticket_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("ticket.id", ondelete="CASCADE"), index=True)
    # Who the ticket is for: a partner organization ("Ericsson (OEM)") or "internal" (nodes no
    # partner maintains, assigned to the LOB owner). Null for a ticket raised by hand.
    party: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)


class RemediationCaseAdvisory(Base):
    __tablename__ = "remediation_case_advisory"
    __table_args__ = (UniqueConstraint("case_id", "advisory_id", name="uq_case_advisory"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("remediation_case.id", ondelete="CASCADE"), index=True)
    advisory_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("advisory.id", ondelete="CASCADE"), index=True)


class RemediationCaseEvent(Base):
    __tablename__ = "remediation_case_event"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("remediation_case.id", ondelete="CASCADE"), index=True)
    # created | status | assigned | due | priority | linked | unlinked | watch | ticket | advisory | comment
    kind: Mapped[str] = mapped_column(String(32))
    detail: Mapped[str] = mapped_column(Text)
    actor: Mapped[str] = mapped_column(String(64), default="user")
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


class TargetedScan(Base):
    """A Tenable scan launched for one vulnerability, a CVE list or an advisory, in one LOB
    (app/ingestion/tenable_scan.py). Results come back through the ordinary Tenable pull.

    status: launched (the scanner accepted it) | failed (it refused; message says why) |
    not_sent (PUBLIC_INTEL_OFFLINE: recorded, nothing sent)."""

    __tablename__ = "targeted_scan"
    __table_args__ = (Index("ix_targeted_scan_cve_ids", "cve_ids", postgresql_using="gin"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source: Mapped[str] = mapped_column(String(16))  # tenable_io | tenable_sc
    lob: Mapped[str] = mapped_column(String(128), index=True)
    status: Mapped[str] = mapped_column(String(16), default="requested", server_default="requested", index=True)
    cve_ids: Mapped[list[str]] = mapped_column(ARRAY(String), default=list, server_default="{}")
    advisory_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("advisory.id", ondelete="SET NULL"), nullable=True, index=True)
    vulnerability_group_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerability_group.id", ondelete="SET NULL"), nullable=True, index=True)
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("remediation_case.id", ondelete="SET NULL"), nullable=True, index=True)
    # affected: hosts a scan already found it on | product: hosts running the matched product
    target_basis: Mapped[str] = mapped_column(String(16), default="affected", server_default="affected")
    target_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    targets: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]")
    remote_scan_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    remote_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    launched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
