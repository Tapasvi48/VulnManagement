"""Turn a contact's scope into ranked vulnerabilities and materialize a ticket per vuln.
Scope resolution is reused from app/vulnerability_groups/scope.py — the same engine the
email-template digests use — so a contact sees exactly the groups their scope covers, ranked
by the platform's own priority order."""

from sqlalchemy.orm import Session

from app.models.contact import Contact
from app.models.remediation import RemediationTicket
from app.models.vulnerability_group import VulnerabilityGroup
from app.vulnerability_groups.scope import resolve_scope

_BUCKET_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def scoped_ranked_vulns(db: Session, contact: Contact) -> list[VulnerabilityGroup]:
    query, _lob = resolve_scope(
        db, scope_mode=contact.scope_mode, scope_lob_id=contact.scope_lob_id,
        scope_filters=contact.scope_filters)
    # The JSONB blobs are not needed here (deferred: still loaded if a caller touches them).
    from sqlalchemy.orm import defer

    vulns = query.options(defer(VulnerabilityGroup.score_breakdown), defer(VulnerabilityGroup.remediation),
                          defer(VulnerabilityGroup.exploit_links)).all()
    vulns.sort(key=lambda v: (_BUCKET_ORDER.get((v.priority_bucket or "low"), 3), -(v.risk_score or 0.0)))
    return vulns


def sync_tickets(db: Session, contact: Contact) -> list[RemediationTicket]:
    existing = {t.vulnerability_group_id: t
                for t in db.query(RemediationTicket).filter(RemediationTicket.contact_id == contact.id).all()}
    for vuln in scoped_ranked_vulns(db, contact):
        if vuln.id not in existing:
            ticket = RemediationTicket(vulnerability_group_id=vuln.id, contact_id=contact.id)
            db.add(ticket)
            existing[vuln.id] = ticket
    db.flush()
    return list(existing.values())
