"""Remediation tickets API. Flow and rules: app/remediation/tickets.py."""

import uuid
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.db.lob_scope import get_scoped
from app.api.deps import get_db
from app.models.solution_status import RESOLVED
from app.models.ticket import TICKET_STATUS_LABELS, TICKET_STATUSES, Ticket, TicketEvent, TicketVulnerability
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import external_tickets as ext
from app.remediation import ticketing as svc

router = APIRouter(prefix="/api/tickets", tags=["tickets"])


class TicketCreate(BaseModel):
    vulnerability_ids: list[uuid.UUID]
    title: str = ""
    assignee: str | None = None
    due_date: date | None = None
    notes: str | None = None
    external_ref: str | None = None
    # Partner (OEM / MSP) organization to share it with on the portal.
    organization: str | None = None
    # Also raise it in an external tracker right away: "servicenow" or "jira".
    external_system: str | None = None


class ExternalLinkIn(BaseModel):
    system: str  # "servicenow" | "jira"


class TicketUpdate(BaseModel):
    status: str | None = None
    comment: str | None = None
    assignee: str | None = None
    due_date: date | None = None
    title: str | None = None
    external_ref: str | None = None
    # Set by the worst linked vulnerability at creation; an analyst may override it.
    priority: str | None = None
    # Partner organization the ticket is shared with ("" or null stops sharing it).
    organization: str | None = None


def _case_links(db: Session, ticket_ids: list) -> dict:
    """ticket id -> (case ref, party) for tickets that belong to a case (split per party or raised
    from it). A case the caller cannot see is left out."""
    from app.models.remediation_case import RemediationCase, RemediationCaseTicket

    if not ticket_ids:
        return {}
    rows = (db.query(RemediationCaseTicket.ticket_id, RemediationCase.number, RemediationCaseTicket.party)
            .join(RemediationCase, RemediationCase.id == RemediationCaseTicket.case_id)
            .filter(RemediationCaseTicket.ticket_id.in_(ticket_ids)).order_by(RemediationCase.number).all())
    out: dict = {}
    for tid, number, party in rows:
        out.setdefault(tid, (f"CASE-{number:04d}", party))
    return out


def _summary(db: Session, t: Ticket, counts: dict | None = None, links: dict | None = None) -> dict:
    total, open_, hosts = (counts or {}).get(t.id, (0, 0, 0))
    case_ref, party = (links if links is not None else _case_links(db, [t.id])).get(t.id, (None, None))
    overdue = bool(t.due_date and t.status not in ("resolved", "verified") and t.due_date < date.today())
    return {
        "id": str(t.id), "ref": t.ref, "title": t.title, "status": t.status,
        "status_label": TICKET_STATUS_LABELS.get(t.status, t.status), "priority": t.priority,
        "assignee": t.assignee, "organization": t.organization,
        "due_date": t.due_date.isoformat() if t.due_date else None, "overdue": overdue,
        "lob": t.lob, "external_ref": t.external_ref, "notes": t.notes,
        "external_system": t.external_system, "external_url": t.external_url,
        "external_status": t.external_status,
        "external_synced_at": t.external_synced_at.isoformat() if t.external_synced_at else None,
        "vulnerabilities": total, "vulnerabilities_open": open_, "hosts_open": hosts,
        "case_ref": case_ref, "party": party,
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "updated_at": t.updated_at.isoformat() if t.updated_at else None,
        "resolved_at": t.resolved_at.isoformat() if t.resolved_at else None,
        "verified_at": t.verified_at.isoformat() if t.verified_at else None,
    }


def _counts(db: Session, ticket_ids: list) -> dict:
    if not ticket_ids:
        return {}
    rows = (
        db.query(TicketVulnerability.ticket_id, func.count(VulnerabilityGroup.id),
                 func.count(VulnerabilityGroup.id).filter(VulnerabilityGroup.solution_status != RESOLVED),
                 func.coalesce(func.sum(VulnerabilityGroup.open_host_count).filter(VulnerabilityGroup.solution_status != RESOLVED), 0))
        .join(VulnerabilityGroup, VulnerabilityGroup.id == TicketVulnerability.vulnerability_group_id)
        .filter(TicketVulnerability.ticket_id.in_(ticket_ids)).group_by(TicketVulnerability.ticket_id).all()
    )
    out = {r[0]: (r[1], r[2], int(r[3] or 0)) for r in rows}
    # A ticket split from a case by party covers only its own nodes.
    for tid, (vulns_open, hosts_open) in svc.scoped_counts(db, list(out)).items():
        out[tid] = (out[tid][0], vulns_open, hosts_open)
    return out


@router.get("")
def list_tickets(status: str = "", assignee: str = "", search: str = "", lob: str = "",
                 limit: int = Query(default=100, ge=1, le=5000), offset: int = Query(default=0, ge=0), db: Session = Depends(get_db)) -> dict:
    svc.refresh_verification(db)
    base = db.query(Ticket)
    if lob:
        base = base.filter(Ticket.lob == lob)
    if assignee:
        base = base.filter(Ticket.assignee == assignee)
    if search:
        like = f"%{search.strip()}%"
        num = search.strip().upper().removeprefix("TKT-").lstrip("0")
        base = base.filter(or_(Ticket.title.ilike(like), Ticket.assignee.ilike(like), Ticket.external_ref.ilike(like),
                               Ticket.number == int(num)) if num.isdigit() else
                           or_(Ticket.title.ilike(like), Ticket.assignee.ilike(like), Ticket.external_ref.ilike(like)))
    by_status = dict(base.with_entities(Ticket.status, func.count(Ticket.id)).group_by(Ticket.status).all())
    query = base
    if status == "active":
        query = query.filter(Ticket.status.in_(("open", "in_progress", "waiting_vendor")))
    elif status:
        query = query.filter(Ticket.status == status)
    total = query.count()
    rows = (query.order_by(Ticket.status.in_(("resolved", "verified")), Ticket.due_date.asc().nullslast(),
                           Ticket.number.desc()).offset(offset).limit(max(1, min(500, limit))).all())
    counts = _counts(db, [t.id for t in rows])
    links = _case_links(db, [t.id for t in rows])
    assignees = sorted(a for (a,) in db.query(Ticket.assignee).distinct().all() if a)
    return {
        "total": total,
        "counts": {s: by_status.get(s, 0) for s in TICKET_STATUSES} | {
            "active": sum(by_status.get(s, 0) for s in ("open", "in_progress", "waiting_vendor"))},
        "assignees": assignees,
        "items": [_summary(db, t, counts, links) for t in rows],
    }


@router.post("", status_code=201)
def create_ticket(payload: TicketCreate, db: Session = Depends(get_db)) -> dict:
    if payload.external_system and payload.external_system not in ext.SYSTEMS:
        raise HTTPException(status_code=400, detail=f"Unknown external system: {payload.external_system}")
    try:
        ticket = svc.create(db, payload.vulnerability_ids, payload.title, payload.assignee,
                            payload.due_date, payload.notes, payload.external_ref, payload.organization)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    external_error = None
    if payload.external_system:
        # The ticket exists either way; a tracker failure is reported, not fatal.
        try:
            ext.push_ticket(db, ticket, payload.external_system)
        except ext.ExternalTicketError as exc:
            db.rollback()
            external_error = str(exc)
    out = _summary(db, ticket, _counts(db, [ticket.id]))
    if external_error:
        out["external_error"] = external_error
    return out


def _get(db: Session, ticket_id: uuid.UUID) -> Ticket:
    ticket = get_scoped(db, Ticket, ticket_id)
    if ticket is None:
        raise HTTPException(status_code=404, detail="Ticket not found")
    return ticket


@router.get("/for-vulnerability/{group_id}")
def tickets_for_vulnerability(group_id: uuid.UUID, db: Session = Depends(get_db)) -> list[dict]:
    rows = (db.query(Ticket).join(TicketVulnerability, TicketVulnerability.ticket_id == Ticket.id)
            .filter(TicketVulnerability.vulnerability_group_id == group_id).order_by(Ticket.number.desc()).all())
    return [{"id": str(t.id), "ref": t.ref, "title": t.title, "status": t.status,
             "status_label": TICKET_STATUS_LABELS.get(t.status, t.status), "assignee": t.assignee} for t in rows]


@router.get("/{ticket_id}")
def get_ticket(ticket_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    ticket = _get(db, ticket_id)
    out = _summary(db, ticket, _counts(db, [ticket.id]))
    out["vulnerability_items"] = [
        {"id": str(g.id), "vulnerability_name": g.vulnerability_name, "node_type": g.node_type, "lob": g.lob,
         "priority_bucket": g.priority_bucket, "risk_score": g.risk_score, "solution_status": g.solution_status,
         "open_hosts": g.open_host_count if g.solution_status != RESOLVED else 0}
        for g in sorted(svc.linked_groups(db, ticket), key=lambda g: (g.solution_status == RESOLVED, -(g.risk_score or 0)))
    ]
    out["events"] = [
        {"kind": e.kind, "detail": e.detail, "actor": e.actor, "at": e.at.isoformat() if e.at else None}
        for e in db.query(TicketEvent).filter(TicketEvent.ticket_id == ticket.id).order_by(TicketEvent.at.desc()).all()
    ]
    return out


@router.patch("/{ticket_id}")
def update_ticket(ticket_id: uuid.UUID, payload: TicketUpdate, db: Session = Depends(get_db)) -> dict:
    ticket = _get(db, ticket_id)
    data = payload.model_dump(exclude_unset=True)
    try:
        if data.get("status"):
            svc.set_status(db, ticket, data["status"], data.get("comment"))
        elif data.get("comment"):
            svc.event(db, ticket, "comment", data["comment"].strip())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if "assignee" in data and (data["assignee"] or None) != ticket.assignee:
        ticket.assignee = (data["assignee"] or "").strip() or None
        svc.event(db, ticket, "assigned", f"Assigned to {ticket.assignee}" if ticket.assignee else "Unassigned")
    if "due_date" in data and data["due_date"] != ticket.due_date:
        ticket.due_date = data["due_date"]
        svc.event(db, ticket, "due", f"Due {ticket.due_date.isoformat()}" if ticket.due_date else "Due date removed")
    if "organization" in data:
        org = (data["organization"] or "").strip()[:255] or None
        if org != ticket.organization:
            svc.event(db, ticket, "shared", f"Shared with {org}" if org else
                      f"No longer shared with {ticket.organization}")
            ticket.organization = org
    if data.get("priority") is not None:
        priority = data["priority"].strip().lower()
        if priority not in ("critical", "high", "medium", "low"):
            raise HTTPException(status_code=422, detail="priority must be critical, high, medium or low")
        if priority != ticket.priority:
            svc.event(db, ticket, "priority", f"Priority {ticket.priority or 'none'} -> {priority}")
            ticket.priority = priority
    for field in ("title", "external_ref"):
        if field in data and data[field] is not None:
            setattr(ticket, field, data[field].strip()[:300] or getattr(ticket, field))
    db.commit()
    return get_ticket(ticket.id, db)


@router.delete("/{ticket_id}", status_code=204)
def delete_ticket(ticket_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    """Admins only (when sign-in is on). Removes the ticket, its links and its history; the
    vulnerabilities themselves are untouched. Prefer moving a real ticket to a closed status -
    this is for tickets raised by mistake or by tests."""
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only an admin can delete a ticket")
    ticket = _get(db, ticket_id)
    db.query(TicketEvent).filter(TicketEvent.ticket_id == ticket.id).delete(synchronize_session=False)
    db.query(TicketVulnerability).filter(TicketVulnerability.ticket_id == ticket.id).delete(synchronize_session=False)
    db.delete(ticket)
    db.commit()


@router.post("/{ticket_id}/vulnerabilities")
def add_vulnerabilities(ticket_id: uuid.UUID, payload: dict, db: Session = Depends(get_db)) -> dict:
    ticket = _get(db, ticket_id)
    have = {r[0] for r in db.query(TicketVulnerability.vulnerability_group_id).filter(TicketVulnerability.ticket_id == ticket.id)}
    try:
        wanted = {uuid.UUID(str(gid)) for gid in payload.get("ids") or []}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="ids must be vulnerability UUIDs") from exc
    # Only vulnerabilities that exist (and that this user can see): an unknown id was a 500.
    existing = {r[0] for r in db.query(VulnerabilityGroup.id).filter(VulnerabilityGroup.id.in_(wanted))} if wanted else set()
    if wanted - existing:
        raise HTTPException(status_code=404, detail=f"{len(wanted - existing)} vulnerability id(s) not found")
    added = 0
    for gid in sorted(existing, key=str):
        if gid not in have:
            db.add(TicketVulnerability(ticket_id=ticket.id, vulnerability_group_id=gid))
            added += 1
    if added:
        svc.event(db, ticket, "linked", f"Added {added} vulnerabilit{'y' if added == 1 else 'ies'}")
        ticket.priority = svc.worst_priority(svc.linked_groups(db, ticket)) or ticket.priority
    db.commit()
    return {"added": added}


@router.post("/{ticket_id}/external")
def link_external(ticket_id: uuid.UUID, payload: ExternalLinkIn, db: Session = Depends(get_db)) -> dict:
    """Raises the ticket in ServiceNow or Jira and links it (idempotent for the same system)."""
    ticket = _get(db, ticket_id)
    if payload.system not in ext.SYSTEMS:
        raise HTTPException(status_code=400, detail=f"Unknown external system: {payload.system}")
    if ticket.external_id and ticket.external_system != payload.system:
        raise HTTPException(status_code=409, detail=f"{ticket.ref} is already linked to "
                            f"{ext.label(ticket.external_system or '')} {ticket.external_ref or ''}".strip())
    try:
        ext.push_ticket(db, ticket, payload.system)
    except ext.ExternalTicketError as exc:
        db.rollback()
        code = 400 if isinstance(exc, ext.ExternalTicketConfigError) else 502
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    return get_ticket(ticket.id, db)


@router.post("/{ticket_id}/external/sync")
def sync_external(ticket_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    """Two-way status sync of one linked ticket with its tracker, now."""
    ticket = _get(db, ticket_id)
    if not ticket.external_id or ticket.external_system not in ext.SYSTEMS:
        raise HTTPException(status_code=400, detail="This ticket is not linked to ServiceNow or Jira")
    try:
        tracker = ext.open_tracker(db, ticket.external_system)
    except ext.ExternalTicketError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    before = ticket.status
    try:
        outcome = ext.sync_ticket(db, ticket, tracker)
        db.commit()
    except ext.ExternalTicketError as exc:
        db.rollback()
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    finally:
        tracker.close()
    out = get_ticket(ticket.id, db)
    # sync_outcome: "aligned" (both sides agree), "pushed" (our status sent to the tracker),
    # "pulled" (the tracker's status applied here) or "unchanged". sync_result spells it out.
    out["sync_outcome"] = outcome
    out["sync_result"] = {
        "outcome": outcome, "changed": ticket.status != before,
        "from": before, "to": ticket.status, "external_status": ticket.external_status,
    }
    return out
