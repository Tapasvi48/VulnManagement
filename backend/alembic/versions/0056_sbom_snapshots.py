"""Store software bills of materials by business unit, product and release."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0056"
down_revision = "0055"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "sbom_snapshot",
        sa.Column("id", UUID(), primary_key=True),
        sa.Column("lob_id", UUID(), sa.ForeignKey("line_of_business.id", ondelete="CASCADE"), nullable=False),
        sa.Column("product", sa.String(200), nullable=False),
        sa.Column("release", sa.String(100), nullable=False),
        sa.Column("filename", sa.String(512), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("summary", JSONB(), nullable=False),
        sa.Column("components", JSONB(), nullable=False),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("lob_id", "product", "release", "digest", name="uq_sbom_snapshot"),
    )


def downgrade():
    op.drop_table("sbom_snapshot")
