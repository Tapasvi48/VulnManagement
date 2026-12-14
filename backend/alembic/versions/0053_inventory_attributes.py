"""Every inventory column is kept: the columns not mapped to one of the seven template fields
are stored on the asset as its inventory attributes, under their original header, with the
inventory import that set them (the asset detail shows the source file and upload time).

* host_asset.inventory_attributes   JSONB {column header: value}, '{}' by default
* host_asset.inventory_import_id    the inventory import that last wrote them (no FK: deleting
                                    an inventory clears it - app/ingestion/host_cleanup.py)
* index host_asset(inventory_import_id)

Revision ID: 0053
Revises: 0052
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0053"
down_revision = "0052"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_asset", sa.Column("inventory_attributes", JSONB, nullable=False,
                                          server_default=sa.text("'{}'::jsonb")))
    op.add_column("host_asset", sa.Column("inventory_import_id", UUID(as_uuid=True), nullable=True))
    op.create_index("ix_host_asset_inventory_import_id", "host_asset", ["inventory_import_id"])


def downgrade() -> None:
    op.drop_index("ix_host_asset_inventory_import_id", table_name="host_asset")
    op.drop_column("host_asset", "inventory_import_id")
    op.drop_column("host_asset", "inventory_attributes")
