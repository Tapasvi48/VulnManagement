"""Read paths at scale: a covering index for the per-host severity counts, and one duplicate
index fewer to maintain on every grouping write.

* ix_vg_id_severity (id) INCLUDE (max_severity): the asset list's ranking and the host
  severity counts join every (host, vulnerability) instance to its vulnerability's severity;
  with this the join is index-only instead of a heap fetch per vulnerability (735 -> 372 ms at
  3.9 lakh instances / 1.15 lakh vulnerabilities).
* ix_vulnerability_group_group_key duplicated the unique constraint
  vulnerability_group_group_key_key on the same column. Dropped only where that constraint
  exists (a database built by create_all has the unique index under this name instead).
"""
from alembic import op

revision = "0066_perf"
down_revision = "0059_vm"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("CREATE INDEX IF NOT EXISTS ix_vg_id_severity ON vulnerability_group (id) INCLUDE (max_severity)")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'vulnerability_group_group_key_key')
               AND EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'ix_vulnerability_group_group_key'
                           AND indexdef NOT LIKE 'CREATE UNIQUE%') THEN
                DROP INDEX ix_vulnerability_group_group_key;
            END IF;
        END $$;
        """
    )


def downgrade():
    op.execute("DROP INDEX IF EXISTS ix_vg_id_severity")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'vulnerability_group_group_key_key') THEN
                CREATE INDEX IF NOT EXISTS ix_vulnerability_group_group_key ON vulnerability_group (group_key);
            END IF;
        END $$;
        """
    )
