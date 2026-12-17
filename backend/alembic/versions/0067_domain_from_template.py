"""Dedup fields are the inventory template's fields: copy the Domain name each asset's latest
inventory row gave into custom_fields where it is missing (inventories uploaded before the
matcher kept it there), so dedup and summaries read it from the template value instead of the
scanned FQDN.

Revision ID: 0067_domain_tpl
Revises: 0066_perf
"""

from alembic import op

revision = "0067_domain_tpl"
down_revision = "0066_perf"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        WITH latest AS (
            SELECT DISTINCT ON (r.matched_host_asset_id)
                   r.matched_host_asset_id AS host_id,
                   nullif(btrim(r.mapped_fields ->> 'domain_name'), '') AS domain
            FROM inventory_record r
            JOIN inventory_import i ON i.id = r.inventory_import_id
            WHERE r.matched_host_asset_id IS NOT NULL
              AND nullif(btrim(r.mapped_fields ->> 'domain_name'), '') IS NOT NULL
            ORDER BY r.matched_host_asset_id, i.uploaded_at DESC NULLS LAST
        )
        UPDATE host_asset h
        SET custom_fields = coalesce(h.custom_fields, '{}'::jsonb) || jsonb_build_object('domain_name', latest.domain)
        FROM latest
        WHERE h.id = latest.host_id
          AND nullif(btrim(coalesce(h.custom_fields, '{}'::jsonb) ->> 'domain_name'), '') IS NULL
    """)


def downgrade() -> None:
    # The copied values are the inventory's own and harmless to keep.
    pass
