"""Exposure / EDR on assets and the exception flag on vulnerabilities. Additive.

Revision ID: 0042
Revises: 0041
"""

import sqlalchemy as sa
from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_asset", sa.Column("internet_exposed", sa.Boolean(), nullable=True))
    op.add_column("host_asset", sa.Column("edr_installed", sa.Boolean(), nullable=True))
    op.add_column("vulnerability_group", sa.Column("exception_ref", sa.String(128), nullable=True))
    op.add_column(
        "vulnerability_group", sa.Column("exception_expires_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_index("ix_vulnerability_group_exception_ref", "vulnerability_group", ["exception_ref"])


def downgrade() -> None:
    op.drop_index("ix_vulnerability_group_exception_ref", table_name="vulnerability_group")
    op.drop_column("vulnerability_group", "exception_expires_at")
    op.drop_column("vulnerability_group", "exception_ref")
    op.drop_column("host_asset", "edr_installed")
    op.drop_column("host_asset", "internet_exposed")
