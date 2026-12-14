"""Vendor tickets inside a case, asset ownership and targeted Tenable scans.

* host_asset.oem / host_asset.support_org: the equipment / software maker and the partner
  organization (OEM or MSP) that maintains the asset. Filled from the inventory mapping
  ("Hardware Make/OEM" and "MSP" columns, or oem / support_org) and backfilled here from the
  custom fields an earlier inventory upload already stored.
* ticket_host: the (vulnerability, host) pairs a ticket covers. A case split into vendor
  tickets gives each party only the nodes it owns; a ticket without rows covers every open
  host of its vulnerabilities, as before.
* remediation_case_ticket.party: who the ticket is for ("Ericsson (OEM)", or "internal").
* cve_enrichment.nvd_published: NVD's publication time, for the "new this week" inbox.
* targeted_scan: a Tenable.io / Tenable.sc scan launched for one vulnerability, CVE list or
  advisory, with its targets and the outcome of the launch.

Revision ID: 0050
Revises: 0049
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID

revision = "0050"
down_revision = "0049"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_asset", sa.Column("oem", sa.String(255), nullable=True))
    op.add_column("host_asset", sa.Column("support_org", sa.String(255), nullable=True))
    op.create_index("ix_host_asset_support_org", "host_asset", ["support_org"])
    # What an earlier inventory upload already said (custom fields), never the IP.
    op.execute(
        "UPDATE host_asset SET oem = left(nullif(trim(coalesce(custom_fields->>'oem', "
        "custom_fields->>'hardware_make_oem')), ''), 255) WHERE oem IS NULL"
    )
    op.execute(
        "UPDATE host_asset SET support_org = left(nullif(trim(coalesce(custom_fields->>'support_org', "
        "custom_fields->>'msp')), ''), 255) WHERE support_org IS NULL"
    )

    op.create_table(
        "ticket_host",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("ticket_id", UUID(as_uuid=True), sa.ForeignKey("ticket.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vulnerability_group_id", UUID(as_uuid=True),
                  sa.ForeignKey("vulnerability_group.id", ondelete="CASCADE"), nullable=False),
        sa.Column("host_asset_id", UUID(as_uuid=True), sa.ForeignKey("host_asset.id", ondelete="CASCADE"),
                  nullable=False),
        sa.UniqueConstraint("ticket_id", "vulnerability_group_id", "host_asset_id", name="uq_ticket_host"),
    )
    op.create_index("ix_ticket_host_ticket_id", "ticket_host", ["ticket_id"])
    op.create_index("ix_ticket_host_host_asset_id", "ticket_host", ["host_asset_id"])
    op.create_index("ix_ticket_host_vulnerability_group_id", "ticket_host", ["vulnerability_group_id"])

    op.add_column("remediation_case_ticket", sa.Column("party", sa.String(255), nullable=True))
    op.create_index("ix_remediation_case_ticket_party", "remediation_case_ticket", ["party"])

    op.add_column("cve_enrichment", sa.Column("nvd_published", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_cve_enrichment_nvd_published", "cve_enrichment", ["nvd_published"])

    op.create_table(
        "targeted_scan",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("lob", sa.String(128), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="requested"),
        sa.Column("cve_ids", ARRAY(sa.String()), nullable=False, server_default="{}"),
        sa.Column("advisory_id", UUID(as_uuid=True), sa.ForeignKey("advisory.id", ondelete="SET NULL"), nullable=True),
        sa.Column("vulnerability_group_id", UUID(as_uuid=True),
                  sa.ForeignKey("vulnerability_group.id", ondelete="SET NULL"), nullable=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("remediation_case.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("target_basis", sa.String(16), nullable=False, server_default="affected"),
        sa.Column("target_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("targets", JSONB(), nullable=False, server_default="[]"),
        sa.Column("remote_scan_id", sa.String(64), nullable=True),
        sa.Column("remote_ref", sa.String(128), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("requested_by", sa.String(255), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("launched_at", sa.DateTime(timezone=True), nullable=True),
    )
    for col in ("lob", "status", "requested_at", "advisory_id", "vulnerability_group_id", "case_id"):
        op.create_index(f"ix_targeted_scan_{col}", "targeted_scan", [col])
    op.create_index("ix_targeted_scan_cve_ids", "targeted_scan", ["cve_ids"], postgresql_using="gin")


def downgrade() -> None:
    op.drop_table("targeted_scan")
    op.drop_index("ix_cve_enrichment_nvd_published", table_name="cve_enrichment")
    op.drop_column("cve_enrichment", "nvd_published")
    op.drop_index("ix_remediation_case_ticket_party", table_name="remediation_case_ticket")
    op.drop_column("remediation_case_ticket", "party")
    op.drop_table("ticket_host")
    op.drop_index("ix_host_asset_support_org", table_name="host_asset")
    op.drop_column("host_asset", "support_org")
    op.drop_column("host_asset", "oem")
