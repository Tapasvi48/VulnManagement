"""CrowdStrike Spotlight ingestion: clear the old 5-lakh detection cap from saved settings.

max_rows used to default to 500000 and every save of the ingestion settings stored the
default with them, so an install that ever saved them stops a run at 5 lakh detections -
the rest of a larger estate was never imported. The cap now defaults to 0 (none); a stored
500000 is taken to be that old default and cleared. Any other value was chosen by an admin
and is kept. Data only, no schema change."""
import json

import sqlalchemy as sa
from alembic import op

revision = "0065_cs"
down_revision = "0063_tsc"
branch_labels = None
depends_on = None

KEY = "crowdstrike_ingest_settings"
OLD_DEFAULT = 500000


def migrated_settings(value: dict) -> dict:
    """The stored settings with the old default cap cleared (pure: covered by a test)."""
    out = dict(value or {})
    if out.get("max_rows") in (OLD_DEFAULT, str(OLD_DEFAULT)):
        out["max_rows"] = 0
    return out


def upgrade():
    bind = op.get_bind()
    row = bind.execute(sa.text("SELECT value FROM app_setting WHERE key = :k"), {"k": KEY}).first()
    if row is None or not isinstance(row[0], dict):
        return
    new = migrated_settings(row[0])
    if new != row[0]:
        bind.execute(
            sa.text("UPDATE app_setting SET value = CAST(:v AS jsonb) WHERE key = :k"),
            {"v": json.dumps(new), "k": KEY},
        )


def downgrade():
    pass  # the old default is not restored: it silently truncated large estates
