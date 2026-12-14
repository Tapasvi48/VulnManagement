"""OEM / MSP portal: the tickets assigned to the signed-in user's organization, and the
updates an outside party may make - progress, waiting on vendor, resolved, comments, and the
solution status of the vulnerabilities on their tickets."""

import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import and_, func, or_
from sqlalchemy.orm import Session

from app import auth
from app.api.deps import get_db
from app.api.routes.tickets import _case_links, _counts, _summary, get_ticket
from app.models.solution_status import SOLUTION_STATUS_VALUES
from app.models.ticket import Ticket, TicketVulnerability
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import deadlines
from app.remediation import ticketing as svc

router = APIRouter(prefix="/api/portal", tags=["portal"])

PORTAL_STATUSES = ("in_progress", "waiting_vendor", "resolved")


def _org() -> str:
    user = auth.current_user.get()
    if user is None or not user.organization:
        raise HTTPException(status_code=403, detail="This account has no organization.")
    return user.organization


def _shared_with_org():
    """Tickets shared with the signed-in partner: `organization` names it, or (tickets from
    before that field, organization empty) the assignee is the organization's name."""
    org = _org().lower()
    return or_(func.lower(Ticket.organization) == org,
               and_(Ticket.organization.is_(None), func.lower(Ticket.assignee) == org))


def _own(db: Session, ticket_id: uuid.UUID) -> Ticket:
    ticket = db.query(Ticket).filter(Ticket.id == ticket_id, _shared_with_org()).one_or_none()
    if ticket is None:
        raise HTTPException(status_code=404, detail="Ticket not found")
    return ticket


@router.get("/tickets")
def my_tickets(status: str = "", db: Session = Depends(get_db)) -> dict:
    svc.refresh_verification(db)
    base = db.query(Ticket).filter(_shared_with_org())
    by = dict(base.with_entities(Ticket.status, func.count(Ticket.id)).group_by(Ticket.status).all())
    q = base.filter(Ticket.status == status) if status else base
    rows = q.order_by(Ticket.status.in_(("resolved", "verified")), Ticket.due_date.asc().nullslast()).limit(500).all()
    counts = _counts(db, [t.id for t in rows])
    links = _case_links(db, [t.id for t in rows])
    return {"organization": _org(), "counts": by, "items": [_summary(db, t, counts, links) for t in rows]}


@router.get("/tickets/{ticket_id}")
def my_ticket(ticket_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    _own(db, ticket_id)
    out = get_ticket(ticket_id, db)
    # Hosts behind each vulnerability, so the vendor knows exactly where to fix.
    from app.models.host_asset import HostAsset
    from app.models.host_scan import VulnHostState
    from app.models.ticket import TicketHost

    # A ticket split from a case by party lists only the nodes that party maintains.
    split = db.query(TicketHost.id).filter(TicketHost.ticket_id == ticket_id).first() is not None
    for item in out["vulnerability_items"]:
        g = db.get(VulnerabilityGroup, uuid.UUID(item["id"]))
        q = (db.query(HostAsset.host_ip, HostAsset.host_fqdn)
             .join(VulnHostState, VulnHostState.host_asset_id == HostAsset.id)
             .filter(VulnHostState.group_key == g.group_key, VulnHostState.status == "open"))
        if split:
            q = q.join(TicketHost, (TicketHost.host_asset_id == HostAsset.id)
                       & (TicketHost.vulnerability_group_id == g.id) & (TicketHost.ticket_id == ticket_id))
        hosts = q.limit(200).all()
        item["hosts"] = [h.host_fqdn or h.host_ip for h in hosts]
        item["cves"] = list(g.cve_list or [])
    return out


class PortalUpdate(BaseModel):
    status: str | None = None
    comment: str | None = None


@router.patch("/tickets/{ticket_id}")
def update_my_ticket(ticket_id: uuid.UUID, payload: PortalUpdate, db: Session = Depends(get_db)) -> dict:
    ticket = _own(db, ticket_id)
    who = f"{auth.actor_name()} ({_org()})"
    if payload.status:
        if payload.status not in PORTAL_STATUSES:
            raise HTTPException(status_code=400, detail="You can set In progress, Waiting on vendor or Resolved.")
        svc.set_status(db, ticket, payload.status, payload.comment, actor=who)
    elif payload.comment and payload.comment.strip():
        svc.event(db, ticket, "comment", payload.comment.strip(), who)
    db.commit()
    return my_ticket(ticket_id, db)


@router.patch("/vulnerabilities/{group_id}")
def update_my_vulnerability(group_id: uuid.UUID, payload: dict, db: Session = Depends(get_db)) -> dict:
    status = payload.get("solution_status")
    if status not in SOLUTION_STATUS_VALUES or status == "resolved":
        raise HTTPException(status_code=400, detail="Choose Rollout pending, No solution or No remark - a rescan closes it.")
    mine = (db.query(TicketVulnerability.id).join(Ticket, Ticket.id == TicketVulnerability.ticket_id)
            .filter(TicketVulnerability.vulnerability_group_id == group_id,
                    _shared_with_org()).first())
    group = db.get(VulnerabilityGroup, group_id)
    if not mine or group is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    deadlines.set_status(db, group, status, actor=f"{auth.actor_name()} ({_org()})")
    db.commit()
    return {"id": str(group.id), "solution_status": group.solution_status}
