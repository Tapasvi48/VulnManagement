"""What the CrowdStrike sensor reports for an asset: agent id, containment, last seen,
sensor version, OS - shown on the asset and used to decide whether its EDR counts."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0057"
down_revision = "0056"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("host_asset", sa.Column("edr_details", JSONB(), nullable=True))


def downgrade():
    op.drop_column("host_asset", "edr_details")
