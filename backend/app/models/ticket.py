"""Remediation tickets: one unit of work covering one or more vulnerabilities.

Flow: open -> in_progress -> (waiting_vendor) -> resolved -> verified.
"Resolved" is the team's claim; "verified" is the rescan agreeing (every linked
vulnerability closed). A rescan that still finds one reopens the ticket.
"""

import uuid
from datetime import datetime

from sqlalchemy import Date, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

TICKET_STATUSES = ("open", "in_progress", "waiting_vendor", "resolved", "verified")
TICKET_STATUS_LABELS = {
    "open": "Open",
    "in_progress": "In progress",
    "waiting_vendor": "Waiting on vendor",
    "resolved": "Resolved",
    "verified": "Verified",
}


class Ticket(Base):
    __tablename__ = "ticket"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    number: Mapped[int] = mapped_column(Integer, unique=True, index=True)
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(32), default="open", index=True)
    priority: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    assignee: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    # Partner (OEM / MSP) organization the ticket is shared with - its portal users see it
    # (migration 0044). Tickets from before it are shared by assignee == organization name.
    organization: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    due_date: Mapped[datetime | None] = mapped_column(Date, nullable=True)
    lob: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    external_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Link to an external tracker (migration 0041) - see app/remediation/external_tickets.py.
    # external_system: "servicenow" | "jira"; external_id: the record's stable id there
    # (ServiceNow sys_id, Jira issue key); external_ref keeps the human number (INC0012345).
    # external_status is the remote state seen at the last sync, which is what tells a change
    # made over there apart from one made here.
    external_system: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    external_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    external_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    external_status: Mapped[str | None] = mapped_column(String(128), nullable=True)
    external_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def ref(self) -> str:
        return f"TKT-{self.number:04d}"


class TicketVulnerability(Base):
    __tablename__ = "ticket_vulnerability"
    __table_args__ = (UniqueConstraint("ticket_id", "vulnerability_group_id", name="uq_ticket_vuln"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ticket_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("ticket.id", ondelete="CASCADE"), index=True)
    vulnerability_group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerability_group.id", ondelete="CASCADE"), index=True
    )


class TicketEvent(Base):
    __tablename__ = "ticket_event"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ticket_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("ticket.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32))  # created | status | comment | assigned | verified | reopened
    detail: Mapped[str] = mapped_column(Text)
    actor: Mapped[str] = mapped_column(String(64), default="user")
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


class TicketHost(Base):
    """The (vulnerability, host) pairs a ticket covers (migration 0050). A case split into
    vendor tickets gives each party only the nodes it owns. A ticket without rows covers every
    open host of its vulnerabilities, as tickets always did."""

    __tablename__ = "ticket_host"
    __table_args__ = (UniqueConstraint("ticket_id", "vulnerability_group_id", "host_asset_id", name="uq_ticket_host"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ticket_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("ticket.id", ondelete="CASCADE"), index=True)
    vulnerability_group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerability_group.id", ondelete="CASCADE"), index=True)
    host_asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("host_asset.id", ondelete="CASCADE"), index=True)
