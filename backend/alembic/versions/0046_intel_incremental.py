"""Incremental threat-intel feeds and scanner importers. Additive.

* intel_feed_status: watermark, ETag / Last-Modified and per-feed counters (details) for the
  incremental pulls (NVD change feed, EPSS bulk file, CISA KEV, exploit bulk sources,
  VulnCheck KEV).
* kev_entry: the catalog's own fields, so a refresh diffs what changed per CVE.
* epss_cache.score_date and epss_history (score trend per CVE in our data).
* cve_enrichment: NVD lastModified and vulnStatus (Rejected CVEs are flagged, not dropped).
* intel_miss: negative cache for the new-CVE enrichment (feed had nothing for a CVE).
* scanner_kb_entry: Qualys QID / Rapid7 vulnerability details cached by the API importers.

Revision ID: 0046
Revises: 0045
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0046"
down_revision = "0045"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("intel_feed_status", sa.Column("watermark", sa.String(64), nullable=True))
    op.add_column("intel_feed_status", sa.Column("etag", sa.Text(), nullable=True))
    op.add_column("intel_feed_status", sa.Column("last_modified", sa.String(64), nullable=True))
    op.add_column("intel_feed_status", sa.Column("details", JSONB(), nullable=True))

    op.add_column("kev_entry", sa.Column("vendor_project", sa.String(255), nullable=True))
    op.add_column("kev_entry", sa.Column("product", sa.String(255), nullable=True))
    op.add_column("kev_entry", sa.Column("vulnerability_name", sa.String(512), nullable=True))
    op.add_column("kev_entry", sa.Column("date_added", sa.Date(), nullable=True))
    op.add_column("kev_entry", sa.Column("due_date", sa.Date(), nullable=True))
    op.add_column("kev_entry", sa.Column("known_ransomware", sa.String(16), nullable=True))
    op.add_column("kev_entry", sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True))

    op.add_column("epss_cache", sa.Column("score_date", sa.Date(), nullable=True))
    op.create_table(
        "epss_history",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("score_date", sa.Date(), primary_key=True),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("percentile", sa.Float(), nullable=False),
    )
    op.create_index("ix_epss_history_score_date", "epss_history", ["score_date"])

    op.add_column("cve_enrichment", sa.Column("nvd_last_modified", sa.DateTime(timezone=True), nullable=True))
    op.add_column("cve_enrichment", sa.Column("vuln_status", sa.String(32), nullable=True))

    op.create_table(
        "intel_miss",
        sa.Column("feed", sa.String(32), primary_key=True),
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_table(
        "scanner_kb_entry",
        sa.Column("source", sa.String(16), primary_key=True),
        sa.Column("ref", sa.String(128), primary_key=True),
        sa.Column("data", JSONB(), nullable=False, server_default="{}"),
        sa.Column("fetched_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("scanner_kb_entry")
    op.drop_table("intel_miss")
    op.drop_column("cve_enrichment", "vuln_status")
    op.drop_column("cve_enrichment", "nvd_last_modified")
    op.drop_index("ix_epss_history_score_date", table_name="epss_history")
    op.drop_table("epss_history")
    op.drop_column("epss_cache", "score_date")
    for column in ("updated_at", "known_ransomware", "due_date", "date_added", "vulnerability_name",
                   "product", "vendor_project"):
        op.drop_column("kev_entry", column)
    for column in ("details", "last_modified", "etag", "watermark"):
        op.drop_column("intel_feed_status", column)
