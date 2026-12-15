import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class SbomSnapshot(Base):
    __tablename__ = "sbom_snapshot"
    __table_args__ = (UniqueConstraint("lob_id", "product", "release", "digest", name="uq_sbom_snapshot"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    lob_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("line_of_business.id", ondelete="CASCADE"))
    product: Mapped[str] = mapped_column(String(200))
    release: Mapped[str] = mapped_column(String(100))
    filename: Mapped[str] = mapped_column(String(512))
    digest: Mapped[str] = mapped_column(String(64))
    summary: Mapped[dict] = mapped_column(JSONB)
    components: Mapped[list] = mapped_column(JSONB, deferred=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
