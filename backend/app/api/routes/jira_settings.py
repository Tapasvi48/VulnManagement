"""Jira integration settings: connection config, API token (write-only, masked on read), the
active remediation channel, a connection test, a manual sync trigger and the linked-issue list.

Companion to routes/remediation.py with the same SECURITY CONTRACT as routes/exploit_settings.py:
  * A stored API token never leaves the process. GET returns only {configured, hint, source}.
  * PUT is write-only for the token: blank/omitted means "leave unchanged"; clearing needs the
    explicit clear_api_token flag.
  * Tokens are never logged, and exception text is scrubbed before it reaches a response.
"""

import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.remediation import RemediationTicket
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation.jira_client import JiraError
from app.remediation.jira_sync import get_jira_client, run_jira_sync
from app.schemas.jira_settings import (
    ApiKeyStatus,
    JiraLinkedOut,
    JiraSettingsOut,
    JiraSettingsUpdate,
    JiraTestOut,
)
from app.net_guard import UnsafeUrlError, validate_outbound_url
from app.settings_store import (
    JIRA_SYNC_STATE_KEY,
    REMEDIATION_CHANNELS,
    clear_jira_secret,
    get_jira_config,
    get_jira_secret,
    get_remediation_channel,
    get_setting_json,
    jira_secret_is_from_db,
    set_jira_secret,
    set_jira_status_map,
    set_setting,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/jira", tags=["jira"])

_ALLOWED_CHANNELS = set(REMEDIATION_CHANNELS)
# Payload field -> stored setting key.
_TEXT_KEYS = {"server": "jira_server", "email": "jira_email", "project_key": "jira_project_key",
              "issue_type": "jira_issue_type"}


def _mask(secret: str) -> str | None:
    if not secret:
        return None
    if len(secret) < 8:
        return "•" * 8
    return "•" * 4 + secret[-4:]


def _token_status(db: Session) -> ApiKeyStatus:
    token = get_jira_secret(db)
    if not token:
        return ApiKeyStatus(configured=False, hint=None, source="none")
    return ApiKeyStatus(
        configured=True,
        hint=_mask(token),
        source="db" if jira_secret_is_from_db(db) else "env",
    )


def _scrub(text: str, token: str) -> str:
    if token and len(token) >= 4:
        return text.replace(token, "[redacted]")
    return text


def _settings_out(db: Session) -> JiraSettingsOut:
    config = get_jira_config(db)
    linked = (db.query(func.count(RemediationTicket.id))
              .filter(RemediationTicket.jira_issue_key.isnot(None)).scalar() or 0)
    return JiraSettingsOut(
        server=config["jira_server"],
        email=config["jira_email"],
        project_key=config["jira_project_key"],
        issue_type=config["jira_issue_type"],
        sync_interval_seconds=config["jira_sync_interval_seconds"],
        channel=config["remediation_channel"],
        token=_token_status(db),
        linked_issues=linked,
        status_map=config["jira_status_map"],
        last_sync=get_setting_json(db, JIRA_SYNC_STATE_KEY) or None,
    )


@router.get("/settings", response_model=JiraSettingsOut)
def get_settings(db: Session = Depends(get_db)) -> JiraSettingsOut:
    return _settings_out(db)


@router.put("/settings", response_model=JiraSettingsOut)
def update_settings(payload: JiraSettingsUpdate, db: Session = Depends(get_db)) -> JiraSettingsOut:
    data = payload.model_dump()
    # Validate everything first so a bad value never leaves a half-applied save behind.
    if data.get("channel") is not None and data["channel"] not in _ALLOWED_CHANNELS:
        raise HTTPException(status_code=400, detail=f"Unknown channel: {data['channel']}")
    if data.get("server"):
        try:
            data["server"] = validate_outbound_url(data["server"], label="Jira server URL")
        except UnsafeUrlError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    for key, value in data.items():
        if key in ("api_token", "clear_api_token"):
            continue  # handled below - write-only
        if value is None:
            continue
        if key == "channel":
            set_setting(db, "remediation_channel", value)
        elif key in _TEXT_KEYS:
            set_setting(db, _TEXT_KEYS[key], str(value).strip())
        elif key == "sync_interval_seconds":
            set_setting(db, "jira_sync_interval_seconds", max(30, int(value)))
        elif key == "status_map":
            set_jira_status_map(db, value)
    if payload.clear_api_token:
        clear_jira_secret(db)
    elif payload.api_token:
        set_jira_secret(db, payload.api_token)
    return _settings_out(db)


@router.post("/test", response_model=JiraTestOut)
def test_connection(db: Session = Depends(get_db)) -> JiraTestOut:
    token = get_jira_secret(db)
    try:
        client = get_jira_client(db)
        name = client.test_connection()
        return JiraTestOut(ok=True, detail=f"Connected to {client.server} as {name}.")
    except Exception as exc:  # noqa: BLE001 - every failure is reported, not raised
        detail = _scrub(f"{type(exc).__name__}: {exc}", token)
        logger.warning("Jira connection test failed: %s", detail)
        return JiraTestOut(ok=False, detail=detail)


@router.post("/sync")
def sync_issues(db: Session = Depends(get_db)) -> dict:
    """Manual trigger of the same bidirectional sync the scheduler runs."""
    if get_remediation_channel(db) not in ("", "jira"):
        raise HTTPException(status_code=400, detail="Jira channel is not active")
    try:
        client = get_jira_client(db)
    except JiraError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        return run_jira_sync(db, client)
    except JiraError as exc:
        detail = _scrub(str(exc), get_jira_secret(db))
        raise HTTPException(status_code=502, detail=detail) from exc


@router.get("/linked", response_model=list[JiraLinkedOut])
def linked_issues(db: Session = Depends(get_db)) -> list[JiraLinkedOut]:
    rows = (db.query(RemediationTicket, VulnerabilityGroup)
            .join(VulnerabilityGroup, VulnerabilityGroup.id == RemediationTicket.vulnerability_group_id)
            .filter(RemediationTicket.jira_issue_key.isnot(None))
            .order_by(RemediationTicket.first_sent_at.desc().nullslast())
            .limit(200).all())
    return [
        JiraLinkedOut(
            ticket_id=t.id,
            vulnerability_name=v.vulnerability_name,
            lob=v.lob,
            priority_bucket=v.priority_bucket,
            current_status_key=t.current_status_key,
            jira_issue_key=t.jira_issue_key,
            jira_issue_url=t.jira_issue_url,
            jira_last_status=t.jira_last_status,
            first_sent_at=t.first_sent_at,
        )
                for t, v in rows
    ]

