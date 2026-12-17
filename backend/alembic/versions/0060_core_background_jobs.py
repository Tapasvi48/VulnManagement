"""Background jobs with progress (app/jobs.py) and the manual-prioritization queue
(rescore_pending: dedup keys whose score may be stale while automatic prioritization is off)."""
from alembic import op

revision = "0060_core"
down_revision = "0059_vm"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        "CREATE TABLE IF NOT EXISTS background_job ("
        " id uuid PRIMARY KEY,"
        " kind varchar(32) NOT NULL,"
        " label varchar(255) NOT NULL DEFAULT '',"
        " status varchar(16) NOT NULL DEFAULT 'queued',"
        " progress jsonb NOT NULL DEFAULT '{}'::jsonb,"
        " lob_id uuid,"
        " params jsonb,"
        " result jsonb,"
        " error text,"
        " cancel_requested boolean NOT NULL DEFAULT false,"
        " created_at timestamptz NOT NULL DEFAULT now(),"
        " started_at timestamptz,"
        " finished_at timestamptz,"
        " heartbeat_at timestamptz)"
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_background_job_kind ON background_job (kind)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_background_job_status ON background_job (status)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_background_job_lob_id ON background_job (lob_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_background_job_created_at ON background_job (created_at)")
    op.execute(
        "CREATE TABLE IF NOT EXISTS rescore_pending ("
        " dedup_key text PRIMARY KEY,"
        " queued_at timestamptz NOT NULL DEFAULT now())"
    )


def downgrade():
    op.execute("DROP TABLE IF EXISTS rescore_pending")
    op.execute("DROP TABLE IF EXISTS background_job")
