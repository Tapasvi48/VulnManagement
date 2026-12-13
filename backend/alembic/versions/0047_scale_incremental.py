"""Scale: incremental lifecycle after a rescan, and indexes for the lists at 10 lakh findings.

* vuln_host_state.last_credentialed / last_policy / replayed - what one new scan needs to be
  applied to the stored open/fixed state without replaying the LOB's whole history.
  Existing rows are replayed=false, so the first scan after the upgrade replays once.
* Indexes for the findings list (its order and search) and the lifecycle's lookups; two
  duplicates of unique indexes dropped.

Revision ID: 0047
Revises: 0046
"""

import sqlalchemy as sa
from alembic import op

revision = "0047"
down_revision = "0046"
branch_labels = None
depends_on = None


_INDEXES = [
    # Lifecycle: the incremental close (host + status) and the per-LOB open counts.
    ("ix_vuln_host_state_host_status", "vuln_host_state", "(host_asset_id, status)"),
    ("ix_vuln_host_state_lob_status", "vuln_host_state", "(lob, status)"),
    # Scan-scoped host lookups (legacy-observation check, host_scan records).
    ("ix_raw_finding_scan_host", "raw_finding", "(scan_import_id, host_asset_id)"),
    # Findings list: its order (severity DESC, id) served from the index, and the search box
    # (host IP / FQDN "contains") answered by trigram indexes like plugin_name's.
    ("ix_raw_finding_severity_id", "raw_finding", "(severity DESC, id)"),
    ("ix_raw_finding_host_ip_trgm", "raw_finding", "USING gin (host_ip gin_trgm_ops)"),
    ("ix_raw_finding_host_fqdn_trgm", "raw_finding", "USING gin (host_fqdn gin_trgm_ops)"),
    # Hosts list ranking: distinct vulnerabilities per host, read in index order.
    ("ix_vgi_host_group", "vulnerability_group_instance", "(host_asset_id, vulnerability_group_id)"),
]

# 0037 indexed columns that already carry a unique index; at 10 lakh rows each duplicate
# only costs insert time and disk.
_REDUNDANT = [
    ("ix_normalized_finding_raw", "normalized_finding", "(raw_finding_id)"),
    ("ix_vgi_normalized", "vulnerability_group_instance", "(normalized_finding_id)"),
]


def upgrade() -> None:
    op.add_column("vuln_host_state", sa.Column("last_credentialed", sa.Boolean(), nullable=True))
    op.add_column("vuln_host_state", sa.Column("last_policy", sa.String(255), nullable=True))
    op.add_column(
        "vuln_host_state",
        sa.Column("replayed", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    for name, table, cols in _INDEXES:
        op.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table} {cols}")
    for name, _table, _cols in _REDUNDANT:
        op.execute(f"DROP INDEX IF EXISTS {name}")


def downgrade() -> None:
    for name, table, cols in _REDUNDANT:
        op.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table} {cols}")
    for name, _table, _cols in reversed(_INDEXES):
        op.execute(f"DROP INDEX IF EXISTS {name}")
    op.drop_column("vuln_host_state", "replayed")
    op.drop_column("vuln_host_state", "last_policy")
    op.drop_column("vuln_host_state", "last_credentialed")
