"""Remediation ticketing: per-(vulnerability, contact) tickets, the admin-configured status
dropdown, status history, and a per-inbound-mail ingest log. Contacts and scoping already
exist (app/models/contact.py, app/vulnerability_groups/scope.py); this only adds what the
reply/tracking loop needs. Only one delivery channel is ever active
(settings.remediation_channel), so a ticket carries a single status with no cross-channel
reconciliation."""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class RemediationTicket(Base):
    __tablename__ = "remediation_ticket"
    __table_args__ = (UniqueConstraint("vulnerability_group_id", "contact_id", name="uq_remticket_vuln_contact"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vulnerability_group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerability_group.id", ondelete="CASCADE"), index=True)
    contact_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("contact.id", ondelete="CASCADE"), index=True)
    current_status_key: Mapped[str] = mapped_column(String(64), default="acknowledged")
    last_status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reminder_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Jira channel linkage (migration 0025). jira_last_status is the Jira status name seen at
    # the last sync - the memory that tells "Jira moved" apart from "we moved".
    jira_issue_key: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    jira_issue_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    jira_last_status: Mapped[str | None] = mapped_column(String(128), nullable=True)


class TicketStatusOption(Base):
    __tablename__ = "ticket_status_option"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    label: Mapped[str] = mapped_column(String(128))
    maps_to_solution_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resets_aging: Mapped[bool] = mapped_column(Boolean, default=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


class TicketStatusHistory(Base):
    __tablename__ = "ticket_status_history"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ticket_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("remediation_ticket.id", ondelete="CASCADE"), index=True)
    from_status_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    to_status_key: Mapped[str] = mapped_column(String(64))
    remark: Mapped[str | None] = mapped_column(Text, nullable=True)
    channel: Mapped[str] = mapped_column(String(16))
    source_detail: Mapped[str | None] = mapped_column(String(255), nullable=True)
    applied_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class MailIngest(Base):
    __tablename__ = "remediation_mail_ingest"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    message_id: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    from_address: Mapped[str] = mapped_column(String(255))
    matched_contact_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    matched_ticket_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    parsed_status_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome: Mapped[str] = mapped_column(String(24))
    raw_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    received_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    processed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
