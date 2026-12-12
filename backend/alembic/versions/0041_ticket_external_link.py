"""External tracker link on ticket (ServiceNow / Jira). Additive.

Revision ID: 0041
Revises: 0040
"""

import sqlalchemy as sa
from alembic import op

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ticket", sa.Column("external_system", sa.String(16), nullable=True))
    op.add_column("ticket", sa.Column("external_id", sa.String(64), nullable=True))
    op.add_column("ticket", sa.Column("external_url", sa.String(512), nullable=True))
    op.add_column("ticket", sa.Column("external_status", sa.String(128), nullable=True))
    op.add_column("ticket", sa.Column("external_synced_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_ticket_external_system", "ticket", ["external_system"])
    # One remote record is linked to one ticket.
    op.create_index(
        "uq_ticket_external",
        "ticket",
        ["external_system", "external_id"],
        unique=True,
        postgresql_where=sa.text("external_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_ticket_external", table_name="ticket")
    op.drop_index("ix_ticket_external_system", table_name="ticket")
    for col in ("external_synced_at", "external_status", "external_url", "external_id", "external_system"):
        op.drop_column("ticket", col)
