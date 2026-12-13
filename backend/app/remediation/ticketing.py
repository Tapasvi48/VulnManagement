"""Ticket workflow - raise, work, resolve, verified by rescan. See app/models/ticket.py."""

from datetime import date, datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.solution_status import RESOLVED
from app.models.ticket import TICKET_STATUS_LABELS, TICKET_STATUSES, Ticket, TicketEvent, TicketVulnerability
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import deadlines

_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def event(db: Session, ticket: Ticket, kind: str, detail: str, actor: str = "user") -> None:
    if actor == "user":
        from app.auth import actor_name

        actor = actor_name()
    db.add(TicketEvent(ticket_id=ticket.id, kind=kind, detail=detail[:2000], actor=actor[:64]))


def linked_groups(db: Session, ticket: Ticket) -> list[VulnerabilityGroup]:
    return (
        db.query(VulnerabilityGroup)
        .join(TicketVulnerability, TicketVulnerability.vulnerability_group_id == VulnerabilityGroup.id)
        .filter(TicketVulnerability.ticket_id == ticket.id).all()
    )


def worst_priority(groups: list[VulnerabilityGroup]) -> str | None:
    buckets = [g.priority_bucket for g in groups if g.priority_bucket in _RANK]
    return min(buckets, key=_RANK.get) if buckets else None


def create(db: Session, group_ids: list, title: str, assignee: str | None = None,
           due_date: date | None = None, notes: str | None = None, external_ref: str | None = None,
           organization: str | None = None) -> Ticket:
    groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id.in_(group_ids)).all()
    if not groups:
        raise ValueError("No vulnerabilities to put on the ticket")
    priority = worst_priority(groups)
    if due_date is None and priority:
        days = deadlines.get_policy(db)["sla_days"].get(priority)
        if days:
            due_date = (datetime.now(timezone.utc) + timedelta(days=int(days))).date()
    lobs = {g.lob for g in groups}
    number = (db.query(func.max(Ticket.number)).scalar() or 0) + 1
    ticket = Ticket(number=number, title=title.strip()[:300] or groups[0].vulnerability_name[:300],
                    status="open", priority=priority, assignee=(assignee or "").strip() or None,
                    organization=(organization or "").strip()[:255] or None,
                    due_date=due_date, lob=lobs.pop() if len(lobs) == 1 else None,
                    notes=(notes or "").strip() or None, external_ref=(external_ref or "").strip() or None)
    db.add(ticket)
    db.flush()
    for g in groups:
        db.add(TicketVulnerability(ticket_id=ticket.id, vulnerability_group_id=g.id))
        deadlines.log_event(db, g, "ticket", f"Added to {ticket.ref}: {ticket.title}")
        if ticket.assignee and not g.assignee:
            g.assignee = ticket.assignee
    event(db, ticket, "created", f"Raised for {len(groups)} vulnerabilit{'y' if len(groups) == 1 else 'ies'}")
    db.commit()
    return ticket


def set_status(db: Session, ticket: Ticket, status: str, comment: str | None = None, actor: str = "user") -> None:
    if status not in TICKET_STATUSES:
        raise ValueError(f"Unknown ticket status {status!r}")
    if status == ticket.status:
        return
    now = datetime.now(timezone.utc)
    previous = ticket.status
    ticket.status = status
    if status in ("resolved", "verified") and ticket.resolved_at is None:
        ticket.resolved_at = now
    if status == "verified":
        ticket.verified_at = now
    if status not in ("resolved", "verified"):
        ticket.resolved_at = None
        ticket.verified_at = None
    detail = f"{TICKET_STATUS_LABELS[previous]} → {TICKET_STATUS_LABELS[status]}"
    event(db, ticket, "status", detail + (f" — {comment.strip()}" if comment and comment.strip() else ""), actor)
    # Teams card (no-op unless Teams is enabled with the ticket_status event; never raises).
    from app.notifications import teams

    who = actor
    if who == "user":
        from app.auth import actor_name

        who = actor_name()
    teams.notify_ticket_status(db, ticket, previous, status, who, comment)
    # Keep the vulnerabilities' own status in step with the work.
    if status == "waiting_vendor":
        for g in linked_groups(db, ticket):
            if g.solution_status != RESOLVED:
                deadlines.set_status(db, g, "solution_not_available", actor=actor, reason=f"{ticket.ref} waiting on vendor")
    if status == "in_progress":
        for g in linked_groups(db, ticket):
            if g.solution_status not in (RESOLVED, "solution_available"):
                deadlines.set_status(db, g, "solution_available", actor=actor, reason=f"{ticket.ref} in progress")


def refresh_verification(db: Session) -> int:
    """Rescan truth: a ticket whose vulnerabilities are all closed is Verified; a Verified or
    Resolved ticket whose vulnerability a rescan found again goes back to In progress."""
    changed = 0
    for ticket in db.query(Ticket).filter(Ticket.status != "verified").all():
        groups = linked_groups(db, ticket)
        if groups and all(g.solution_status == RESOLVED for g in groups):
            set_status(db, ticket, "verified", actor="system",
                       comment="every vulnerability on it is closed (confirmed by rescan or closed by hand)")
            changed += 1
    for ticket in db.query(Ticket).filter(Ticket.status == "verified").all():
        reopened = [g for g in linked_groups(db, ticket) if g.solution_status != RESOLVED]
        if reopened:
            set_status(db, ticket, "in_progress", actor="system",
                       comment=f"a rescan found {len(reopened)} vulnerabilit{'y' if len(reopened) == 1 else 'ies'} again")
            event(db, ticket, "reopened", "Reopened by rescan", "system")
            changed += 1
    if changed:
        db.commit()
    return changed
