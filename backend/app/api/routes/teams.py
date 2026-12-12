"""Microsoft Teams notifications: settings (webhook URL write-only, masked on read), the event
switches, a test message and a manual run of the KEV / critical / SLA watch.
See app/notifications/teams.py."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.api.routes.exploit_settings import _key_status
from app.notifications import teams
from app.schemas.exploit_settings import ExploitTestOut
from app.settings_store import clear_secret, get_setting_json, set_secret

router = APIRouter(prefix="/api/teams", tags=["teams"])


class TeamsSettingsIn(BaseModel):
    enabled: bool | None = None
    events: list[str] | None = None
    watch_interval_minutes: int | None = None
    # The platform's own address, for "Open" links on cards.
    app_url: str | None = None
    # Write-only: blank/omitted leaves the stored URL unchanged.
    webhook_url: str | None = None
    clear_webhook_url: bool = False


def _settings_out(db: Session) -> dict:
    cfg = teams.get_settings(db)
    return {
        **cfg,
        "webhook_url": _key_status(db, teams.WEBHOOK_SECRET_KEY).model_dump(),
        "available_events": [{"id": e, "label": teams.EVENT_LABELS[e]} for e in teams.EVENTS],
        "last_watch": get_setting_json(db, teams.WATCH_STATE_KEY) or None,
    }


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)) -> dict:
    return _settings_out(db)


@router.put("/settings")
def put_settings(payload: TeamsSettingsIn, db: Session = Depends(get_db)) -> dict:
    try:
        url = teams.validate_webhook_url(payload.webhook_url) if payload.webhook_url and payload.webhook_url.strip() else None
        if payload.app_url is not None:
            teams.validate_app_url(payload.app_url)
        teams.set_settings(db, payload.model_dump(exclude={"webhook_url", "clear_webhook_url"}, exclude_none=True))
    except teams.TeamsError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if payload.clear_webhook_url:
        clear_secret(db, teams.WEBHOOK_SECRET_KEY)
    elif url:
        set_secret(db, teams.WEBHOOK_SECRET_KEY, url)
    return _settings_out(db)


@router.post("/test", response_model=ExploitTestOut)
def send_test(db: Session = Depends(get_db)) -> ExploitTestOut:
    ok, detail = teams.send_test(db)
    return ExploitTestOut(ok=ok, detail=detail)


@router.post("/watch/run")
def run_watch(db: Session = Depends(get_db)) -> dict:
    """Runs the KEV / critical / SLA-breach watch now (normally every watch_interval_minutes)."""
    return teams.watch(db, force=True)
