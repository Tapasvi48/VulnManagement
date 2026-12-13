"""LOB owner e-mail and Tenable repository; analyst-added tags on vulnerabilities. Additive.

Revision ID: 0043
Revises: 0042
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("line_of_business", sa.Column("owner_email", sa.String(255), nullable=True))
    op.add_column("line_of_business", sa.Column("tenable_repository", sa.String(255), nullable=True))
    op.add_column(
        "vulnerability_group",
        sa.Column("user_tags", postgresql.ARRAY(sa.String()), nullable=False, server_default="{}"),
    )


def downgrade() -> None:
    op.drop_column("vulnerability_group", "user_tags")
    op.drop_column("line_of_business", "tenable_repository")
    op.drop_column("line_of_business", "owner_email")
