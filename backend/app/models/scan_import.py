import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# scan_import.status lifecycle: pending -> queued -> parsing -> normalizing -> deduping
# -> complete | failed | cancelled | interrupted   (see app/ingestion/jobs.py)


class ScanImport(Base):
    __tablename__ = "scan_import"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    # LOB the scan was uploaded into - grouping stamps every resulting VulnerabilityGroup
    # with this LOB (see app/grouping/pipeline.py). Nullable for pre-LOB scans.
    lob_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("line_of_business.id"), nullable=True, index=True
    )
    filename: Mapped[str] = mapped_column(String(512))
    file_format: Mapped[str] = mapped_column(String(32))  # nessus_xml | tenable_csv
    storage_path: Mapped[str] = mapped_column(String(1024))
    status: Mapped[str] = mapped_column(String(32), default="pending")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    # Fine-grained progress during the "prioritizing" stage - see
    # app/prioritization/pipeline.py::prioritize_dedup_keys's progress_cb.
    groups_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    groups_prioritized: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scan_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # upload | tenable_sc - and, for a pulled scan, the scanner's own id for the result
    # ("tsc:<scanResult id>") so the same result is never imported twice.
    source: Mapped[str] = mapped_column(String(16), default="upload")
    external_ref: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    # The scan policy the result was produced with (.nessus <Policy><policyName>). A finding
    # is only closed by a later scan run with the same policy - see lifecycle.rebuild_lob.
    policy_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Hosts covered by this scan (host_scan rows), filled at ingestion.
    host_count: Mapped[int] = mapped_column(Integer, default=0)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    # --- Background job control (app/ingestion/jobs.py) -------------------------------
    # Live progress (stage, rows, bytes read/total, percent, per-stage seconds).
    progress: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    # Parsed rows already committed; a resumed run skips this many rows of the file.
    rows_committed: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
