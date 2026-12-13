import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class LineOfBusiness(Base):
    """A Line of Business - the top-level segregation unit.

    Scans and inventory are uploaded per-LOB, and every VulnerabilityGroup belongs to
    exactly one LOB (see app/grouping/pipeline.py). A few LOBs are seeded on migration;
    admins add more via /api/lobs. LOBs are never hard-deleted (scans/groups reference
    them by name) - they are deactivated instead.
    """

    __tablename__ = "line_of_business"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    # Who answers for the LOB, and the Tenable.sc repository its scans come from.
    owner_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    tenable_repository: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
