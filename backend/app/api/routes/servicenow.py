"""ServiceNow ticketing: settings (secrets write-only, masked on read), connection test,
raising a remediation ticket in ServiceNow and the two-way state sync.

The exception-register import from ServiceNow is a separate feature under
/api/exceptions/servicenow (routes/exceptions.py).

SECURITY CONTRACT (same as routes/exploit_settings.py): the password and the OAuth client
secret only travel inbound; GET returns {configured, hint, source} for each. Failure text is
built by app/integrations/servicenow._safe_error, never from a request.
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.api.routes.exploit_settings import _key_status
from app.integrations import servicenow as sn
from app.models.ticket import Ticket
from app.remediation import external_tickets as ext
from app.schemas.exploit_settings import ExploitTestOut
from app.settings_store import clear_secret, set_secret

router = APIRouter(prefix="/api/servicenow", tags=["servicenow"])


class ServiceNowSettingsIn(BaseModel):
    instance_url: str | None = None
    auth_mode: str | None = None
    username: str | None = None
    client_id: str | None = None
    table: str | None = None
    assignment_group: str | None = None
    caller_id: str | None = None
    category: str | None = None
    extra_fields: dict[str, str] | None = None
    inbound_state_map: dict[str, str] | None = None
    outbound_state_map: dict[str, dict[str, str]] | None = None
    enabled: bool | None = None
    interval_minutes: int | None = None
    # Write-only secrets: blank/omitted leaves the stored value unchanged.
    password: str | None = None
    client_secret: str | None = None
    clear_password: bool = False
    clear_client_secret: bool = False


def _settings_out(db: Session) -> dict:
    cfg = sn.get_settings(db)
    linked = db.query(Ticket.id).filter(Ticket.external_system == "servicenow",
                                        Ticket.external_id.isnot(None)).count()
    return {
        **cfg,
        "password": _key_status(db, sn.PASSWORD_KEY).model_dump(),
        "client_secret": _key_status(db, sn.CLIENT_SECRET_KEY).model_dump(),
        "default_inbound_state_map": dict(sn.DEFAULT_INBOUND_STATE_MAP),
        "effective_outbound_state_map": sn.outbound_map(cfg),
        "linked_tickets": linked,
        "last_sync": sn.get_sync_state(db),
    }


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)) -> dict:
    return _settings_out(db)


@router.put("/settings")
def put_settings(payload: ServiceNowSettingsIn, db: Session = Depends(get_db)) -> dict:
    values = payload.model_dump(exclude={"password", "client_secret", "clear_password", "clear_client_secret"},
                                exclude_none=True)
    try:
        sn.validate_settings(values)  # before any secret is touched
    except sn.ServiceNowError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if payload.clear_password:
        clear_secret(db, sn.PASSWORD_KEY)
    elif payload.password and payload.password.strip():
        set_secret(db, sn.PASSWORD_KEY, payload.password)
    if payload.clear_client_secret:
        clear_secret(db, sn.CLIENT_SECRET_KEY)
    elif payload.client_secret and payload.client_secret.strip():
        set_secret(db, sn.CLIENT_SECRET_KEY, payload.client_secret)
    sn.set_settings(db, values)
    return _settings_out(db)


@router.post("/test", response_model=ExploitTestOut)
def test_connection(db: Session = Depends(get_db)) -> ExploitTestOut:
    ok, detail = sn.check_connection(db)
    return ExploitTestOut(ok=ok, detail=detail)


@router.post("/tickets/{ticket_id}")
def raise_ticket(ticket_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    """Creates the ServiceNow record for a remediation ticket (idempotent once linked)."""
    ticket = db.get(Ticket, ticket_id)
    if ticket is None:
        raise HTTPException(status_code=404, detail="Ticket not found")
    if ticket.external_id and ticket.external_system != "servicenow":
        raise HTTPException(status_code=409, detail=f"{ticket.ref} is already linked to "
                            f"{ext.label(ticket.external_system or '')} {ticket.external_ref or ''}".strip())
    try:
        ext.push_ticket(db, ticket, "servicenow")
    except ext.ExternalTicketError as exc:
        db.rollback()
        code = 400 if isinstance(exc, ext.ExternalTicketConfigError) else 502
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    return {"ticket_id": str(ticket.id), "ref": ticket.ref, "external_system": ticket.external_system,
            "external_ref": ticket.external_ref, "external_url": ticket.external_url,
            "external_status": ticket.external_status}


@router.post("/sync")
def sync_now(db: Session = Depends(get_db)) -> dict:
    """Two-way state sync of every ServiceNow-linked ticket (the scheduler runs the same)."""
    return ext.sync_system(db, "servicenow")
