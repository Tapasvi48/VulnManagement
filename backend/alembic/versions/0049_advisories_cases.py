"""Vendor advisories and manual remediation cases.

* advisory: one vendor advisory (CSAF provider, OSV.dev, GitHub Security Advisories, Microsoft
  MSRC, PSIRT RSS/Atom), unique per (source, source_id); GIN indexes on its CVEs and normalised
  product keys for the estate match. advisory_vulnerability links it to vulnerability groups
  (match by CVE, or by vendor/product of the scanned software - never by IP).
* remediation_case (CASE-0001) and its links to vulnerabilities, tickets and advisories, the
  CVEs it watches for (not yet found by any scan) and its event log.

Revision ID: 0049
Revises: 0048
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID

revision = "0049"
down_revision = "0048"
branch_labels = None
depends_on = None


def _uuid_pk():
    return sa.Column("id", UUID(as_uuid=True), primary_key=True)


def _now(name: str, nullable: bool = False):
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable, server_default=sa.func.now())


def upgrade() -> None:
    op.create_table(
        "advisory",
        _uuid_pk(),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("source_id", sa.String(255), nullable=False),
        sa.Column("feed", sa.String(128), nullable=True),
        sa.Column("vendor", sa.String(255), nullable=True),
        sa.Column("vendor_key", sa.String(128), nullable=True),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(16), nullable=True),
        sa.Column("severity_text", sa.String(64), nullable=True),
        sa.Column("cvss", sa.Float(), nullable=True),
        sa.Column("published", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated", sa.DateTime(timezone=True), nullable=True),
        sa.Column("url", sa.String(1024), nullable=True),
        sa.Column("cves", ARRAY(sa.String()), nullable=False, server_default="{}"),
        sa.Column("products", JSONB(), nullable=False, server_default="[]"),
        sa.Column("product_keys", ARRAY(sa.String()), nullable=False, server_default="{}"),
        sa.Column("fix", sa.Text(), nullable=True),
        sa.Column("workaround", sa.Text(), nullable=True),
        sa.Column("exploited", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("raw_hash", sa.String(64), nullable=False),
        _now("fetched_at"),
        _now("created_at"),
        sa.UniqueConstraint("source", "source_id", name="uq_advisory_source_id"),
    )
    op.create_index("ix_advisory_source", "advisory", ["source"])
    op.create_index("ix_advisory_vendor", "advisory", ["vendor"])
    op.create_index("ix_advisory_vendor_key", "advisory", ["vendor_key"])
    op.create_index("ix_advisory_severity", "advisory", ["severity"])
    op.create_index("ix_advisory_exploited", "advisory", ["exploited"])
    op.create_index("ix_advisory_published_id", "advisory", ["published", "id"])
    op.create_index("ix_advisory_cves", "advisory", ["cves"], postgresql_using="gin")
    op.create_index("ix_advisory_product_keys", "advisory", ["product_keys"], postgresql_using="gin")

    op.create_table(
        "advisory_vulnerability",
        _uuid_pk(),
        sa.Column("advisory_id", UUID(as_uuid=True), sa.ForeignKey("advisory.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vulnerability_group_id", UUID(as_uuid=True),
                  sa.ForeignKey("vulnerability_group.id", ondelete="CASCADE"), nullable=False),
        sa.Column("match_kind", sa.String(16), nullable=False, server_default="cve"),
        _now("matched_at"),
        sa.UniqueConstraint("advisory_id", "vulnerability_group_id", name="uq_advisory_vuln"),
    )
    op.create_index("ix_advisory_vulnerability_advisory_id", "advisory_vulnerability", ["advisory_id"])
    op.create_index("ix_advisory_vulnerability_vulnerability_group_id", "advisory_vulnerability",
                    ["vulnerability_group_id"])

    op.create_table(
        "remediation_case",
        _uuid_pk(),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.String(32), nullable=False, server_default="open"),
        sa.Column("closure_reason", sa.String(32), nullable=True),
        sa.Column("priority", sa.String(16), nullable=True),
        sa.Column("lob", sa.String(128), nullable=True),
        sa.Column("owner", sa.String(255), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("vendor", sa.String(255), nullable=True),
        sa.Column("product", sa.String(255), nullable=True),
        sa.Column("watch_cves", ARRAY(sa.String()), nullable=False, server_default="{}"),
        sa.Column("origin", sa.String(16), nullable=False, server_default="manual"),
        sa.Column("created_by", sa.String(255), nullable=True),
        _now("created_at"),
        _now("updated_at"),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_remediation_case_number", "remediation_case", ["number"], unique=True)
    for col in ("status", "priority", "lob", "owner", "created_at"):
        op.create_index(f"ix_remediation_case_{col}", "remediation_case", [col])
    op.create_index("ix_remediation_case_watch_cves", "remediation_case", ["watch_cves"], postgresql_using="gin")

    def link_table(name: str, other: str, other_table: str, unique: str, extra=()):
        op.create_table(
            name,
            _uuid_pk(),
            sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("remediation_case.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column(other, UUID(as_uuid=True), sa.ForeignKey(f"{other_table}.id", ondelete="CASCADE"),
                      nullable=False),
            *extra,
            sa.UniqueConstraint("case_id", other, name=unique),
        )
        op.create_index(f"ix_{name}_case_id", name, ["case_id"])
        op.create_index(f"ix_{name}_{other}", name, [other])

    link_table("remediation_case_vulnerability", "vulnerability_group_id", "vulnerability_group", "uq_case_vuln",
               (sa.Column("added_by", sa.String(16), nullable=False, server_default="manual"), _now("added_at")))
    link_table("remediation_case_ticket", "ticket_id", "ticket", "uq_case_ticket")
    link_table("remediation_case_advisory", "advisory_id", "advisory", "uq_case_advisory")

    op.create_table(
        "remediation_case_event",
        _uuid_pk(),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("remediation_case.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("actor", sa.String(64), nullable=False, server_default="user"),
        _now("at"),
    )
    op.create_index("ix_remediation_case_event_case_id", "remediation_case_event", ["case_id"])
    op.create_index("ix_remediation_case_event_at", "remediation_case_event", ["at"])


def downgrade() -> None:
    op.drop_table("remediation_case_event")
    op.drop_table("remediation_case_advisory")
    op.drop_table("remediation_case_ticket")
    op.drop_table("remediation_case_vulnerability")
    op.drop_table("remediation_case")
    op.drop_table("advisory_vulnerability")
    op.drop_table("advisory")
