import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, LargeBinary, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

# inventory_import.status lifecycle:
#   awaiting_mapping -> (admin submits column mapping) -> [queued ->] matching -> complete | failed
# queued: another import of the same LOB is running (one heavy job per LOB, app/ingestion/jobs.py).
# A job a restart cut off becomes failed with the reason; POST /api/inventory/{id}/resume reruns it.
INVENTORY_ACTIVE_STATUSES = ("queued", "matching")


class InventoryImport(Base):
    """An uploaded inventory spreadsheet (CSV/XLSX) scoped to one LOB.

    On upload we parse the header row + sample rows (detected_columns) and wait for the
    admin to submit a column_mapping. Applying the mapping matches each row to a HostAsset
    and writes template fields (node_type/owner/custom_fields) onto the host - see
    app/ingestion/inventory_matcher.py.
    """

    __tablename__ = "inventory_import"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    lob_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("line_of_business.id"), index=True
    )
    filename: Mapped[str] = mapped_column(String(512))
    file_format: Mapped[str] = mapped_column(String(16))  # csv | xlsx
    storage_path: Mapped[str] = mapped_column(String(1024))
    # Durable copy of the uploaded bytes. The file under UPLOAD_DIR is fast to stream, but it
    # lives in the container's uploads volume: a restart without that mount (or an ephemeral
    # host) loses it while this row survives on the database volume. The match job and
    # apply-mapping/resume restore the file from here when it is missing. Deferred so list and
    # detail responses never load the blob.
    content: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)
    status: Mapped[str] = mapped_column(String(32), default="awaiting_mapping")

    # Column header -> sample values, captured at upload so the mapping UI can be built.
    detected_columns: Mapped[list] = mapped_column(JSONB, default=list)
    # {"host_id_column": str, "host_id_field": "fqdn|ip|netbios", "field_map": {field_key: column}}
    column_mapping: Mapped[dict] = mapped_column(JSONB, default=dict)

    row_count: Mapped[int] = mapped_column(Integer, default=0)
    matched_count: Mapped[int] = mapped_column(Integer, default=0)
    unmatched_count: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    # Job progress (migration 0052): {"stage": queued|reading|matching|regrouping|scoring|done,
    # "rows", "rows_total", "percent", "stage_seconds", "updated_at"}.
    progress: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    records: Mapped[list["InventoryRecord"]] = relationship(
        back_populates="inventory_import", cascade="all, delete-orphan"
    )


class InventoryRecord(Base):
    """One row from an inventory spreadsheet, plus how it matched a host.

    Kept for auditability and to back the "raw uploaded after matching" view: matched_host_asset_id
    is null when no host matched the row's identifier.
    """

    __tablename__ = "inventory_record"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    inventory_import_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("inventory_import.id"), index=True
    )
    host_identifier: Mapped[str | None] = mapped_column(String(512), nullable=True)
    matched_host_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("host_asset.id"), nullable=True, index=True
    )
    row: Mapped[dict] = mapped_column(JSONB, default=dict)
    mapped_fields: Mapped[dict] = mapped_column(JSONB, default=dict)

    inventory_import: Mapped["InventoryImport"] = relationship(back_populates="records")


class InventoryFileChunk(Base):
    """Large source files, read in order only after a scoped inventory lookup."""
    __tablename__ = "inventory_file_chunk"

    inventory_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("inventory_import.id", ondelete="CASCADE"), primary_key=True
    )
    position: Mapped[int] = mapped_column(Integer, primary_key=True)
    data: Mapped[bytes] = mapped_column(LargeBinary)
