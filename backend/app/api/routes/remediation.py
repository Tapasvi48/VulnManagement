import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.config import settings
from app.models.contact import Contact
from app.models.remediation import MailIngest, RemediationTicket
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications.email_sender import EmailSendError
from app.remediation.ingest import run_ingest
from app.remediation.mailbox import get_mailbox_reader
from app.remediation.request_digest import send_request
from app.remediation.status import UnknownStatusOption, apply_status
from app.remediation.tickets import scoped_ranked_vulns, sync_tickets
from app.schemas.remediation import ContactTicketOut, MailIngestOut, ReviewApplyIn, SendRequestIn
from app.settings_store import get_remediation_channel

router = APIRouter(prefix="/api/remediation", tags=["remediation"])


@router.post("/send")
def send_requests(payload: SendRequestIn, db: Session = Depends(get_db)) -> dict:
    if get_remediation_channel(db) != "email":
        raise HTTPException(status_code=400, detail="Email channel is not active")
    if not settings.smtp_host:
        raise HTTPException(status_code=400, detail="SMTP is not configured")
    if not settings.remediation_reply_to:
        raise HTTPException(status_code=400, detail="remediation_reply_to is not configured")
    results: dict[str, int] = {}
    for cid in payload.contact_ids:
        contact = db.get(Contact, cid)
        if contact is None:
            continue
        try:
            results[str(cid)] = send_request(db, contact)
        except EmailSendError as exc:
            raise HTTPException(status_code=502, detail=str(exc))
    db.commit()
    return {"sent": results}


@router.post("/ingest/run")
def ingest_run(db: Session = Depends(get_db)) -> dict:
    if get_remediation_channel(db) != "email":
        raise HTTPException(status_code=400, detail="Email channel is not active")
    rows = run_ingest(db, get_mailbox_reader())
    return {"processed": len(rows), "outcomes": [r.outcome for r in rows]}


@router.get("/review-queue", response_model=list[MailIngestOut])
def review_queue(db: Session = Depends(get_db)) -> list[MailIngestOut]:
    rows = (db.query(MailIngest).filter(MailIngest.outcome == "review_queue")
            .order_by(MailIngest.processed_at.desc()).all())
    return [MailIngestOut.model_validate(r) for r in rows]


@router.post("/review-queue/{ingest_id}/apply")
def review_apply(ingest_id: uuid.UUID, payload: ReviewApplyIn, db: Session = Depends(get_db)) -> dict:
    row = db.get(MailIngest, ingest_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Ingest row not found")
    ticket = db.get(RemediationTicket, payload.ticket_id)
    if ticket is None:
        raise HTTPException(status_code=404, detail="Ticket not found")
    try:
        apply_status(db, ticket, payload.status_key, remark=payload.remark,
                     channel="analyst", source_detail=row.message_id, applied_by="analyst")
    except UnknownStatusOption:
        raise HTTPException(status_code=400, detail="Unknown status option")
    row.outcome = "applied"
    db.commit()
    return {"status": "applied"}


@router.get("/contacts/{contact_id}/tickets", response_model=list[ContactTicketOut])
def contact_tickets(contact_id: uuid.UUID, db: Session = Depends(get_db)) -> list[ContactTicketOut]:
    contact = db.get(Contact, contact_id)
    if contact is None:
        raise HTTPException(status_code=404, detail="Contact not found")
    scoped = scoped_ranked_vulns(db, contact)
    tickets = {t.vulnerability_group_id: t for t in sync_tickets(db, contact)}
    # Build the response before committing: commit expires every loaded row, and reading
    # them back afterwards cost one SELECT per vulnerability and per ticket (N+1).
    out: list[ContactTicketOut] = []
    for v in scoped:
        t = tickets[v.id]
        out.append(ContactTicketOut(
            ticket_id=t.id, vulnerability_group_id=v.id, vulnerability_name=v.vulnerability_name,
            node_type=v.node_type, oem_vendor=v.oem_vendor, priority_bucket=v.priority_bucket,
            risk_score=v.risk_score, current_status_key=t.current_status_key,
            last_status_at=t.last_status_at, first_sent_at=t.first_sent_at, reminder_count=t.reminder_count))
    db.commit()
    return out
