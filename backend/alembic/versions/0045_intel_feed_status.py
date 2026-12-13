"""Threat-intel feed status (scheduled KEV / EPSS / NVD refresh) and the CVSS version NVD
gave for a cached CVE. Additive.

Revision ID: 0045
Revises: 0044
"""

import sqlalchemy as sa
from alembic import op

revision = "0045"
down_revision = "0044"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "intel_feed_status",
        sa.Column("feed", sa.String(32), primary_key=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("item_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cves_changed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("vulns_rescored", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("duration_seconds", sa.Float(), nullable=True),
    )
    op.add_column("cve_enrichment", sa.Column("cvss_version", sa.String(8), nullable=True))


def downgrade() -> None:
    op.drop_column("cve_enrichment", "cvss_version")
    op.drop_table("intel_feed_status")
