"""Background jobs (app/jobs.py) and the manual-prioritization pending queue.

``background_job`` is one row per long-running admin action (regroup after a dedup rule
change, a prioritization run, a bulk rename of an inventory value): what it is, its
progress ({stage, done, total, percent, detail}), cooperative cancel flag, outcome and error.
Scan and inventory imports keep their own job rows (scan_import / inventory_import).

``rescore_pending`` is the queue of vulnerabilities (dedup keys) whose score may be out of
date because something they depend on changed while automatic prioritization is off
(app/prioritization/queue.py). A run of prioritization clears what it scored.
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, Text, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

JOB_ACTIVE_STATUSES = ("queued", "running")
JOB_FINAL_STATUSES = ("complete", "failed", "cancelled")


class BackgroundJob(Base):
    __tablename__ = "background_job"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    label: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    progress: Mapped[dict] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))
    lob_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    params: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    result: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RescorePending(Base):
    __tablename__ = "rescore_pending"

    dedup_key: Mapped[str] = mapped_column(Text, primary_key=True)
    queued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
