"""First seen / last seen from the scan data: the scanner's own per-finding dates
(Tenable.sc "First Discovered" / "Last Observed") on raw_finding.

Existing rows keep NULL here; scripts/backfill_scan_dates.py fills them from raw_row and
recomputes the per-host states, vulnerability and asset dates (one-off, see its docstring)."""
from alembic import op

revision = "0063_tsc"
down_revision = "0060_core"
branch_labels = None
depends_on = None


def upgrade():
    # Nullable, no default: a metadata-only change, instant on a large raw_finding.
    op.execute("ALTER TABLE raw_finding ADD COLUMN IF NOT EXISTS first_discovered_at timestamptz")
    op.execute("ALTER TABLE raw_finding ADD COLUMN IF NOT EXISTS last_observed_at timestamptz")


def downgrade():
    op.execute("ALTER TABLE raw_finding DROP COLUMN IF EXISTS last_observed_at")
    op.execute("ALTER TABLE raw_finding DROP COLUMN IF EXISTS first_discovered_at")
