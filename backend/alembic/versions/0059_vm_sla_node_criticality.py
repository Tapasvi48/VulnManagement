"""Console speed: the node criticality the SLA rules need, as a stored generated column on
vulnerability_group (read by app/remediation/deadline_sql.py instead of de-TOASTing the score
breakdown JSON several times per row in the deadline register and the CISO overview)."""
from alembic import op

revision = "0059_vm"
down_revision = "0058"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        "ALTER TABLE vulnerability_group ADD COLUMN IF NOT EXISTS sla_node_criticality numeric "
        "GENERATED ALWAYS AS (CASE WHEN jsonb_typeof(score_breakdown -> 'node_criticality' -> 'value') = 'number' "
        "THEN trunc((score_breakdown -> 'node_criticality' ->> 'value')::numeric) END) STORED"
    )


def downgrade():
    op.execute("ALTER TABLE vulnerability_group DROP COLUMN IF EXISTS sla_node_criticality")
