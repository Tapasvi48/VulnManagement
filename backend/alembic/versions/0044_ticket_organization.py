"""Partner organization on tickets (OEM / MSP portal access). Additive.

Revision ID: 0044
Revises: 0043
"""

import sqlalchemy as sa
from alembic import op

revision = "0044"
down_revision = "0043"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ticket", sa.Column("organization", sa.String(255), nullable=True))
    op.create_index("ix_ticket_organization", "ticket", ["organization"])


def downgrade() -> None:
    op.drop_index("ix_ticket_organization", table_name="ticket")
    op.drop_column("ticket", "organization")
