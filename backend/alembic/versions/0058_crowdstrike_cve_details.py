"""The rest of what Falcon Spotlight says about a CVE (CISA due date, remediation level,
exploitability and impact scores, CWE, vulnerability types, affected products, ExPRT
history), kept as one JSON object on crowdstrike_cve."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0058"
down_revision = "0057"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("crowdstrike_cve", sa.Column("details", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")))


def downgrade():
    op.drop_column("crowdstrike_cve", "details")
