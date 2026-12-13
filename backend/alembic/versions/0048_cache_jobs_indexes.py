"""Cache versions, background job control, and indexes measured on the 10-lakh dataset.

* cache_version_{data,intel,settings}: shared counters for app/cache.py (bumped after a
  writing transaction commits, read once per cached HTTP request).
* scan_import job columns (progress, rows_committed, cancel_requested, attempts, started_at,
  finished_at, heartbeat_at) - app/ingestion/jobs.py.
* Redundant indexes dropped. Each is a strict left prefix (or an exact copy) of another
  index on the same table, so the planner keeps an equivalent plan (checked with EXPLAIN
  ANALYZE on the 1M dataset), and every COPY / upsert of an import maintains one index fewer:
    raw_finding.ix_raw_finding_severity               prefix of ix_raw_finding_severity_id (severity DESC, id)
    vuln_host_state.ix_vuln_host_state_lob            prefix of ix_vuln_host_state_lob_status (lob, status)
    vuln_host_state.ix_vuln_host_state_group_key      prefix of uq_vuln_host_state (group_key, host_asset_id)
    vuln_host_state.ix_vuln_host_state_host_asset_id  prefix of ix_vuln_host_state_host_status (host_asset_id, status)
    vulnerability_group_instance.ix_vulnerability_group_instance_host_id  prefix of ix_vgi_host_group
    host_asset.ix_host_asset_host_key                 copy of the unique host_asset_host_key_key
* ix_vgi_group_host (vulnerability_group_id, host_asset_id) replaces the single-column
  ix_vulnerability_group_instance_group_id: the list's "seen on which hosts" (array_agg of
  distinct hosts) and per-group finding counts become index-only scans. 100 groups after a
  rescan (1.47M instances): 247 ms -> 50 ms (EXPLAIN ANALYZE in docs/scalability.md).
* ix_vhs_open_group: partial index over the open (vulnerability, host) pairs only. Fixed
  pairs are history that grows with every rescan; the "open on which hosts" lookups of a
  page read just the open ones, index-only (host_asset_id is INCLUDEd). EXPLAIN ANALYZE in
  docs/scalability.md.

Revision ID: 0048
Revises: 0047
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0048"
down_revision = "0047"
branch_labels = None
depends_on = None

_NAMESPACES = ("data", "intel", "settings")


_JOB_COLUMNS = [
    sa.Column("progress", JSONB(), nullable=True),
    sa.Column("rows_committed", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false()),
    sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
]


_REDUNDANT = [
    ("ix_raw_finding_severity", "raw_finding", "(severity)"),
    ("ix_vuln_host_state_lob", "vuln_host_state", "(lob)"),
    ("ix_vuln_host_state_group_key", "vuln_host_state", "(group_key)"),
    ("ix_vuln_host_state_host_asset_id", "vuln_host_state", "(host_asset_id)"),
    ("ix_vulnerability_group_instance_host_id", "vulnerability_group_instance", "(host_asset_id)"),
    ("ix_host_asset_host_key", "host_asset", "(host_key)"),
    ("ix_vulnerability_group_instance_group_id", "vulnerability_group_instance", "(vulnerability_group_id)"),
]


def upgrade() -> None:
    for ns in _NAMESPACES:
        op.execute(f"CREATE SEQUENCE IF NOT EXISTS cache_version_{ns}")
    for col in _JOB_COLUMNS:
        op.add_column("scan_import", col)
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_vgi_group_host ON vulnerability_group_instance "
        "(vulnerability_group_id, host_asset_id)"
    )
    for name, _table, _cols in _REDUNDANT:
        op.execute(f"DROP INDEX IF EXISTS {name}")
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_vhs_open_group ON vuln_host_state (group_key) "
        "INCLUDE (host_asset_id) WHERE status = 'open'"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_vhs_open_group")
    op.execute("DROP INDEX IF EXISTS ix_vgi_group_host")
    for name, table, cols in _REDUNDANT:
        op.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table} {cols}")
    for col in reversed(_JOB_COLUMNS):
        op.drop_column("scan_import", col.name)
    for ns in _NAMESPACES:
        op.execute(f"DROP SEQUENCE IF EXISTS cache_version_{ns}")
