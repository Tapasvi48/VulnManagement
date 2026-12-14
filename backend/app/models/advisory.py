"""Vendor security advisories (CSAF providers, OSV.dev, GitHub Security Advisories, Microsoft
MSRC, OEM PSIRT RSS/Atom feeds) and their links to the estate's vulnerabilities.

An advisory never changes a risk score's weights. It adds what the vendor says: fixed versions,
the fix or workaround text, and - only when the vendor states it explicitly - that the
vulnerability is exploited (see app/advisories/matching.py and docs/integrations-checklist.md).
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

ADVISORY_SOURCES = ("csaf", "osv", "ghsa", "msrc", "rss")
SOURCE_LABELS = {
    "csaf": "CSAF provider",
    "osv": "OSV.dev",
    "ghsa": "GitHub Security Advisories",
    "msrc": "Microsoft MSRC",
    "rss": "PSIRT RSS/Atom",
}


class Advisory(Base):
    __tablename__ = "advisory"
    __table_args__ = (
        UniqueConstraint("source", "source_id", name="uq_advisory_source_id"),
        Index("ix_advisory_cves", "cves", postgresql_using="gin"),
        Index("ix_advisory_product_keys", "product_keys", postgresql_using="gin"),
        Index("ix_advisory_published_id", "published", "id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source: Mapped[str] = mapped_column(String(16), index=True)
    # The advisory's own id at its source (cisco-sa-..., RHSA-2026:1234, GHSA-..., CVE id for
    # MSRC, the item guid / link for RSS).
    source_id: Mapped[str] = mapped_column(String(255))
    # Which configured feed it came from (a CSAF provider or RSS feed name); null for the
    # single-endpoint sources.
    feed: Mapped[str | None] = mapped_column(String(128), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    vendor_key: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    title: Mapped[str] = mapped_column(Text)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The vendor's own rating (Critical / High / Important / ...), normalised to
    # critical | high | medium | low | none in `severity`; the original in `severity_text`.
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    severity_text: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    cves: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    # [{vendor, product, ecosystem, affected: [ranges/versions], fixed: [versions]}]
    products: Mapped[list] = mapped_column(JSONB, default=list)
    # Normalised "vendor:product" keys of `products`, for the estate match (never an IP).
    product_keys: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    fix: Mapped[str | None] = mapped_column(Text, nullable=True)
    workaround: Mapped[str | None] = mapped_column(Text, nullable=True)
    # True only when the advisory itself states exploitation (CSAF threat exploit_status,
    # MSRC "Exploited:Yes", explicit wording in the text) - see matching.states_exploitation.
    exploited: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false", index=True)
    # sha256 of the source record: an unchanged record is never rewritten.
    raw_hash: Mapped[str] = mapped_column(String(64))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AdvisoryVulnerability(Base):
    """advisory <-> vulnerability_group. match_kind: "cve" (a CVE on both) or "product" (the
    advisory's vendor/product is the vulnerability's software and its version is affected)."""

    __tablename__ = "advisory_vulnerability"
    __table_args__ = (UniqueConstraint("advisory_id", "vulnerability_group_id", name="uq_advisory_vuln"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    advisory_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("advisory.id", ondelete="CASCADE"), index=True)
    vulnerability_group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerability_group.id", ondelete="CASCADE"), index=True)
    match_kind: Mapped[str] = mapped_column(String(16), default="cve")
    matched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
