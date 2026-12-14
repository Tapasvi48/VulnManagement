"""Inventory imports become jobs like scan imports: live progress, timing and a heartbeat, so the
console can follow (and, after a refresh, pick up again) an inventory that is still being applied,
and a restart can tell a dead job from a live one. Also indexes inventory_record's asset link,
which "is this asset in an inventory" and the orphan cleanup look up.

* inventory_import.progress      JSON: stage (queued, reading, matching, regrouping, scoring, done),
                                 rows / rows_total, percent, per-stage seconds
* inventory_import.started_at / finished_at / heartbeat_at
* index inventory_record(matched_host_asset_id)

Revision ID: 0052
Revises: 0051
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0052"
down_revision = "0051"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("inventory_import", sa.Column("progress", JSONB, nullable=True))
    op.add_column("inventory_import", sa.Column("started_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("inventory_import", sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("inventory_import", sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_inventory_record_matched_host_asset_id", "inventory_record", ["matched_host_asset_id"])


def downgrade() -> None:
    op.drop_index("ix_inventory_record_matched_host_asset_id", table_name="inventory_record")
    op.drop_column("inventory_import", "heartbeat_at")
    op.drop_column("inventory_import", "finished_at")
    op.drop_column("inventory_import", "started_at")
    op.drop_column("inventory_import", "progress")
