"""Remediation cases API. Rules and the watched-CVE linking: app/remediation/cases.py.

GET    /api/cases                       filters: status (or "active"), priority, lob, owner, origin,
                                        watching (yes: has watched CVEs no scan found yet), search;
                                        keyset paging (`after` = next_cursor). First page cached.
POST   /api/cases                       create from vulnerability_ids, or cve_ids (+ product /
                                        vendor / lob), or advisory_id.
GET    /api/cases/{id}                  one case (id or CASE-0001) with vulnerabilities, tickets,
                                        advisories, watched CVEs and events.
PATCH  /api/cases/{id}                  status (+ closure_reason), owner, due_date, priority, title,
                                        description, product, vendor, watch_cves, comment.
POST   /api/cases/{id}/vulnerabilities  {ids} add; DELETE /api/cases/{id}/vulnerabilities/{gid} remove.
POST   /api/cases/{id}/tickets          raise a ticket for the case's open vulnerabilities.
POST   /api/cases/{id}/advisories       {ids} link advisories.
DELETE /api/cases/{id}                  admin only.
LOB scope: like tickets - a scoped user sees and opens cases of their LOBs only.
"""

from __future__ import annotations

import uuid
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.db.lob_scope import get_scoped
from app.models.advisory import Advisory
from app.models.remediation_case import (
    CASE_STATUS_LABELS,
    CASE_STATUSES,
    RemediationCase,
    RemediationCaseAdvisory,
    RemediationCaseEvent,
    RemediationCaseTicket,
    RemediationCaseVulnerability,
)
from app.models.solution_status import RESOLVED
from app.models.ticket import TICKET_STATUS_LABELS, Ticket
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import cases as svc

router = APIRouter(prefix="/api/cases", tags=["cases"])
ACTIVE = ("open", "in_progress", "awaiting_verification")


class CaseCreate(BaseModel):
    title: str = ""
    description: str | None = None
    vulnerability_ids: list[uuid.UUID] | None = None
    # CVE ids to watch (a list, or free text separated by spaces / commas).
    cve_ids: list[str] | str | None = None
    advisory_id: uuid.UUID | None = None
    vendor: str | None = None
    product: str | None = None
    lob: str | None = None
    priority: str | None = None
    owner: str | None = None
    due_date: date | None = None


class CaseUpdate(BaseModel):
    status: str | None = None
    closure_reason: str | None = None
    comment: str | None = None
    owner: str | None = None
    due_date: date | None = None
    priority: str | None = None
    title: str | None = None
    description: str | None = None
    product: str | None = None
    vendor: str | None = None
    watch_cves: list[str] | str | None = None


class IdsIn(BaseModel):
    ids: list[uuid.UUID]


class CaseTicketIn(BaseModel):
    title: str = ""
    assignee: str | None = None
    due_date: date | None = None
    notes: str | None = None
    external_system: str | None = None
    organization: str | None = None


def _summary(c: RemediationCase, counts: dict | None) -> dict:
    n = counts or {}
    seen = n.get("cves") or set()
    unseen = [cve for cve in c.watch_cves or [] if cve not in seen]
    overdue = bool(c.due_date and c.status not in svc.CLOSED and c.due_date < date.today())
    return {
        "id": str(c.id), "ref": c.ref, "title": c.title, "description": c.description, "status": c.status,
        "status_label": CASE_STATUS_LABELS.get(c.status, c.status), "closure_reason": c.closure_reason,
        "priority": c.priority, "lob": c.lob, "owner": c.owner, "vendor": c.vendor, "product": c.product,
        "due_date": c.due_date.isoformat() if c.due_date else None, "overdue": overdue, "origin": c.origin,
        "watch_cves": list(c.watch_cves or []), "watch_unseen": unseen,
        "vulnerabilities": n.get("vulnerabilities", 0), "vulnerabilities_open": n.get("open", 0),
        "hosts_open": n.get("hosts", 0), "max_risk": n.get("risk"), "tickets": n.get("tickets", 0),
        "created_by": c.created_by, "created_at": c.created_at.isoformat() if c.created_at else None,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
        "resolved_at": c.resolved_at.isoformat() if c.resolved_at else None,
    }


@router.get("")
def list_cases(status: str = "", priority: str = "", lob: str = "", owner: str = "", origin: str = "",
               watching: str = "", search: str = "", after: int | None = None,
               limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)) -> dict:
    base = db.query(RemediationCase)
    if lob:
        base = base.filter(RemediationCase.lob == lob)
    if owner:
        base = base.filter(RemediationCase.owner == owner)
    if priority:
        base = base.filter(RemediationCase.priority.in_([p.strip().lower() for p in priority.split(",") if p.strip()]))
    if origin:
        base = base.filter(RemediationCase.origin == origin)
    if watching in ("yes", "true"):
        base = base.filter(func.cardinality(RemediationCase.watch_cves) > 0)
    if search:
        like = f"%{search.strip()}%"
        num = search.strip().upper().removeprefix("CASE-").lstrip("0")
        conds = [RemediationCase.title.ilike(like), RemediationCase.product.ilike(like),
                 RemediationCase.vendor.ilike(like), RemediationCase.owner.ilike(like),
                 func.array_to_string(RemediationCase.watch_cves, " ").ilike(like)]
        if num.isdigit():
            conds.append(RemediationCase.number == int(num))
        base = base.filter(or_(*conds))
    by_status = dict(base.with_entities(RemediationCase.status, func.count(RemediationCase.id))
                     .group_by(RemediationCase.status).all())
    query = base
    if status == "active":
        query = query.filter(RemediationCase.status.in_(ACTIVE))
    elif status:
        query = query.filter(RemediationCase.status.in_([s.strip() for s in status.split(",") if s.strip()]))
    total = query.count()
    if after is not None:
        query = query.filter(RemediationCase.number < after)
    rows = query.order_by(RemediationCase.number.desc()).limit(limit + 1).all()
    more = len(rows) > limit
    rows = rows[:limit]
    counts = svc.counts_for(db, [c.id for c in rows])
    owners = sorted(o for (o,) in db.query(RemediationCase.owner).distinct().all() if o)
    return {
        "total": total,
        "counts": {s: by_status.get(s, 0) for s in CASE_STATUSES} | {"active": sum(by_status.get(s, 0) for s in ACTIVE)},
        "owners": owners,
        "items": [_summary(c, counts.get(c.id)) for c in rows],
        "next_cursor": rows[-1].number if more and rows else None,
    }


@router.post("", status_code=201)
def create_case(payload: CaseCreate, db: Session = Depends(get_db)) -> dict:
    try:
        case = svc.create(db, title=payload.title, description=payload.description,
                          vulnerability_ids=payload.vulnerability_ids, cve_ids=payload.cve_ids,
                          advisory_id=payload.advisory_id, vendor=payload.vendor, product=payload.product,
                          lob=payload.lob, priority=payload.priority, owner=payload.owner, due_date=payload.due_date)
    except svc.CaseError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return get_case(str(case.id), db)


def _get(db: Session, ident: str) -> RemediationCase:
    case = None
    text = ident.strip()
    if text.upper().startswith("CASE-") and text[5:].isdigit():
        found = db.query(RemediationCase).filter(RemediationCase.number == int(text[5:])).first()
        case = get_scoped(db, RemediationCase, found.id) if found is not None else None
    else:
        try:
            case = get_scoped(db, RemediationCase, uuid.UUID(text))
        except ValueError:
            case = None
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.get("/{case_id}")
def get_case(case_id: str, db: Session = Depends(get_db)) -> dict:
    case = _get(db, case_id)
    groups = svc.linked_groups(db, case)
    out = _summary(case, svc.counts_for(db, [case.id]).get(case.id))
    added_by = dict(db.query(RemediationCaseVulnerability.vulnerability_group_id, RemediationCaseVulnerability.added_by)
                    .filter(RemediationCaseVulnerability.case_id == case.id).all())
    out["vulnerability_items"] = [
        {"id": str(g.id), "vulnerability_name": g.vulnerability_name, "lob": g.lob, "node_type": g.node_type,
         "software_product": g.software_product, "software_version": g.software_version, "cves": list(g.cve_list or []),
         "priority_bucket": g.priority_bucket, "risk_score": g.risk_score, "solution_status": g.solution_status,
         "open_hosts": g.open_host_count if g.solution_status != RESOLVED else 0, "added_by": added_by.get(g.id, "manual")}
        for g in sorted(groups, key=lambda g: (g.solution_status == RESOLVED, -(g.risk_score or 0)))
    ]
    tickets = (db.query(Ticket).join(RemediationCaseTicket, RemediationCaseTicket.ticket_id == Ticket.id)
               .filter(RemediationCaseTicket.case_id == case.id).order_by(Ticket.number.desc()).all())
    out["ticket_items"] = [{"id": str(t.id), "ref": t.ref, "title": t.title, "status": t.status,
                            "status_label": TICKET_STATUS_LABELS.get(t.status, t.status), "assignee": t.assignee,
                            "external_ref": t.external_ref, "external_url": t.external_url} for t in tickets]
    advisories = (db.query(Advisory).join(RemediationCaseAdvisory, RemediationCaseAdvisory.advisory_id == Advisory.id)
                  .filter(RemediationCaseAdvisory.case_id == case.id).all())
    out["advisory_items"] = [{"id": str(a.id), "source": a.source, "source_id": a.source_id, "vendor": a.vendor,
                              "title": a.title, "severity": a.severity, "url": a.url, "exploited": a.exploited,
                              "cves": list(a.cves or [])} for a in advisories]
    out["events"] = [{"kind": e.kind, "detail": e.detail, "actor": e.actor, "at": e.at.isoformat() if e.at else None}
                     for e in db.query(RemediationCaseEvent).filter(RemediationCaseEvent.case_id == case.id)
                     .order_by(RemediationCaseEvent.at.desc(), RemediationCaseEvent.id).limit(500).all()]
    return out


@router.patch("/{case_id}")
def update_case(case_id: str, payload: CaseUpdate, db: Session = Depends(get_db)) -> dict:
    case = _get(db, case_id)
    data = payload.model_dump(exclude_unset=True)
    try:
        if data.get("status"):
            svc.set_status(db, case, data["status"], data.get("closure_reason"), data.get("comment"))
        elif data.get("comment"):
            svc.event(db, case, "comment", data["comment"].strip())
        if "owner" in data and ((data["owner"] or "").strip() or None) != case.owner:
            case.owner = (data["owner"] or "").strip()[:255] or None
            svc.event(db, case, "assigned", f"Owner {case.owner}" if case.owner else "Owner removed")
        if "due_date" in data and data["due_date"] != case.due_date:
            case.due_date = data["due_date"]
            svc.event(db, case, "due", f"Due {case.due_date.isoformat()}" if case.due_date else "Due date removed")
        if data.get("priority") is not None:
            prio = data["priority"].strip().lower()
            if prio not in svc._RANK:
                raise svc.CaseError("priority must be critical, high, medium or low")
            if prio != case.priority:
                svc.event(db, case, "priority", f"Priority {case.priority or 'none'} → {prio}")
                case.priority = prio
        for field, limit in (("title", 300), ("product", 255), ("vendor", 255)):
            if field in data and data[field] is not None:
                value = data[field].strip()[:limit]
                if field == "title" and not value:
                    continue
                if value != (getattr(case, field) or ""):
                    setattr(case, field, value or None)
                    svc.event(db, case, "edited", f"{field.capitalize()} set to {value or '—'}")
        if "description" in data:
            case.description = (data["description"] or "").strip() or None
        if "watch_cves" in data:
            cves = svc.parse_cves(data["watch_cves"])
            if cves != list(case.watch_cves or []):
                added = [c for c in cves if c not in (case.watch_cves or [])]
                case.watch_cves = cves
                svc.event(db, case, "watch", f"Watching {len(cves)} CVE{'s' if len(cves) != 1 else ''}"
                          + (f" (added {', '.join(added[:5])})" if added else ""))
                db.flush()
                if added:
                    found = svc._candidates(db, case, added)
                    if found:
                        svc.add_vulnerabilities(db, case, found, "watch",
                                                detail=f"{len(found)} vulnerabilities already carry a newly watched CVE")
    except svc.CaseError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    db.commit()
    return get_case(str(case.id), db)


@router.delete("/{case_id}", status_code=204)
def delete_case(case_id: str, db: Session = Depends(get_db)) -> None:
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only an admin can delete a case")
    case = _get(db, case_id)
    db.delete(case)
    db.commit()


@router.post("/{case_id}/vulnerabilities")
def add_vulnerabilities(case_id: str, payload: IdsIn, db: Session = Depends(get_db)) -> dict:
    case = _get(db, case_id)
    wanted = set(payload.ids)
    groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id.in_(wanted)).all() if wanted else []
    if len(groups) != len(wanted):
        raise HTTPException(status_code=404, detail=f"{len(wanted) - len(groups)} vulnerability id(s) not found")
    if case.lob and any(g.lob != case.lob for g in groups):
        raise HTTPException(status_code=422, detail=f"{case.ref} is for {case.lob}; every vulnerability must be in it")
    added = svc.add_vulnerabilities(db, case, groups, "manual")
    if added and not case.priority:
        case.priority = svc.worst_priority(svc.linked_groups(db, case))
    db.commit()
    return {"added": added}


@router.delete("/{case_id}/vulnerabilities/{group_id}")
def remove_vulnerability(case_id: str, group_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    case = _get(db, case_id)
    link = (db.query(RemediationCaseVulnerability)
            .filter(RemediationCaseVulnerability.case_id == case.id,
                    RemediationCaseVulnerability.vulnerability_group_id == group_id).first())
    if link is None:
        raise HTTPException(status_code=404, detail="That vulnerability is not on the case")
    group = db.get(VulnerabilityGroup, group_id)
    db.delete(link)
    svc.event(db, case, "unlinked", f"Removed {group.vulnerability_name if group else group_id}")
    db.commit()
    return {"removed": 1}


@router.post("/{case_id}/tickets", status_code=201)
def create_ticket(case_id: str, payload: CaseTicketIn, db: Session = Depends(get_db)) -> dict:
    from app.api.routes.tickets import _counts, _summary as ticket_summary
    from app.remediation import external_tickets as ext

    case = _get(db, case_id)
    if payload.external_system and payload.external_system not in ext.SYSTEMS:
        raise HTTPException(status_code=400, detail=f"Unknown external system: {payload.external_system}")
    try:
        ticket, external_error = svc.create_ticket(
            db, case, title=payload.title, assignee=payload.assignee, due_date=payload.due_date, notes=payload.notes,
            external_system=payload.external_system, organization=payload.organization)
    except (svc.CaseError, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    out = ticket_summary(db, ticket, _counts(db, [ticket.id]))
    out["case_ref"] = case.ref
    if external_error:
        out["external_error"] = external_error
    return out


@router.post("/{case_id}/advisories")
def link_advisories(case_id: str, payload: IdsIn, db: Session = Depends(get_db)) -> dict:
    case = _get(db, case_id)
    have = {r[0] for r in db.query(RemediationCaseAdvisory.advisory_id).filter(RemediationCaseAdvisory.case_id == case.id)}
    advisories = db.query(Advisory).filter(Advisory.id.in_(set(payload.ids))).all()
    if len(advisories) != len(set(payload.ids)):
        raise HTTPException(status_code=404, detail="Advisory not found")
    added = 0
    for a in advisories:
        if a.id in have:
            continue
        db.add(RemediationCaseAdvisory(case_id=case.id, advisory_id=a.id))
        svc.event(db, case, "advisory", f"Linked {a.source_id}: {a.title[:200]}")
        added += 1
    db.commit()
    return {"added": added}
