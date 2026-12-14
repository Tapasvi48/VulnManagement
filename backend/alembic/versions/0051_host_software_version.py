"""host_asset.software_version: the OS / software version of the node, from the inventory
template field "OS / software version" (app/ingestion/import_mapping.INVENTORY_TEMPLATE).
Separate from operating_system, which is what the scanner last reported.

Revision ID: 0051
Revises: 0050
"""

import sqlalchemy as sa
from alembic import op

revision = "0051"
down_revision = "0050"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_asset", sa.Column("software_version", sa.String(255), nullable=True))


def downgrade() -> None:
    op.drop_column("host_asset", "software_version")
