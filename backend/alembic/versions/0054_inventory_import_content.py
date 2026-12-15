"""Keep the uploaded inventory bytes in the database, so a restart that loses the uploads
volume (the file is on the container layer while the row is on the database volume) no longer
breaks apply-mapping with "The workbook could not be opened: [Errno 2] ...".

* inventory_import.content   BYTEA, nullable; a durable copy the match job restores from when
                             the file under UPLOAD_DIR is gone. Rows uploaded before this
                             migration have no copy and still ask for a re-upload if the file
                             is missing.

Revision ID: 0054
Revises: 0053
"""

import sqlalchemy as sa
from alembic import op

revision = "0054"
down_revision = "0053"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("inventory_import", sa.Column("content", sa.LargeBinary(), nullable=True))


def downgrade() -> None:
    op.drop_column("inventory_import", "content")
