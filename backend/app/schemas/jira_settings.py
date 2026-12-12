import uuid
from datetime import datetime

from pydantic import BaseModel


class ApiKeyStatus(BaseModel):
    """Non-reversible description of a stored credential - the server never sends the key."""

    configured: bool
    hint: str | None
    source: str


class JiraSettingsOut(BaseModel):
    server: str
    email: str
    project_key: str
    issue_type: str
    sync_interval_seconds: int
    channel: str
    token: ApiKeyStatus
    linked_issues: int
    # {Jira status name: ticket status option key}; empty = match by option label/key and
    # the built-in fallback for standard Jira names.
    status_map: dict[str, str] = {}
    # Outcome of the last sync (manual or scheduled), or None.
    last_sync: dict | None = None


class JiraSettingsUpdate(BaseModel):
    server: str | None = None
    email: str | None = None
    project_key: str | None = None
    issue_type: str | None = None
    sync_interval_seconds: int | None = None
    channel: str | None = None
    status_map: dict[str, str] | None = None
    # Write-only: blank/omitted leaves the stored token unchanged.
    api_token: str | None = None
    clear_api_token: bool = False


class JiraTestOut(BaseModel):
    ok: bool
    detail: str


class JiraLinkedOut(BaseModel):
    ticket_id: uuid.UUID
    vulnerability_name: str
    lob: str
    priority_bucket: str | None
    current_status_key: str
    jira_issue_key: str | None
    jira_issue_url: str | None
    jira_last_status: str | None
    first_sent_at: datetime | None
