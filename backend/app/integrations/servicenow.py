"""ServiceNow ticketing: push remediation tickets to ServiceNow and follow their state.

This is the outbound/ticketing side. Pulling the SOD exception register from a ServiceNow
table is a separate, read-only feature (app/remediation/exceptions.py) with its own
settings; the two may point at the same instance but use their own accounts, because an
exception-register reader usually has no write access to incidents.

What it does
------------
* Creates one record per remediation ticket (app/models/ticket.py) in a configurable table:
  `incident` by default, or Vulnerability Response's `sn_vul_vulnerable_item`, or any custom
  table. The ServiceNow number becomes the ticket's external_ref, the sys_id its external_id.
* Reads the record's state back and maps it onto the ticket status (inbound_state_map), and
  pushes local status changes out as field updates (outbound_state_map). The reconciliation
  rule (who wins when both moved) lives in app/remediation/external_tickets.py.

Authentication
--------------
* basic - a ServiceNow user + password (HTTP Basic). Roles: itil (incident read/write) or
  sn_vul.remediation_owner / sn_vul.vulnerability_write for Vulnerability Response tables.
* oauth - OAuth 2.0 client credentials against {instance}/oauth_token.do (ServiceNow
  Washington DC+ with the client-credentials grant enabled; the OAuth application user's
  roles apply).

SECURITY: the password, client secret and bearer token never go into a log line, an
exception message or a return value; _safe_error() builds failure text from status codes and
ServiceNow's own error message only. The instance URL passes net_guard.validate_outbound_url
(https, real host, no embedded credentials) before it is stored or called.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone

import httpx
from sqlalchemy.orm import Session

from app.models.app_setting import AppSetting
from app.net_guard import UnsafeUrlError, validate_outbound_url
from app.settings_store import get_secret, set_setting

logger = logging.getLogger(__name__)

SETTINGS_KEY = "servicenow_ticketing"
SYNC_STATE_KEY = "servicenow_ticket_sync_state"
PASSWORD_KEY = "servicenow_ticket_password"
CLIENT_SECRET_KEY = "servicenow_client_secret"

AUTH_MODES = ("basic", "oauth")
TICKET_STATUSES = ("open", "in_progress", "waiting_vendor", "resolved", "verified")

_TABLE_RE = re.compile(r"^[a-z][a-z0-9_]{1,79}$")
_SYS_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_TIMEOUT = 30.0

# ServiceNow state (display value, lower-case, or raw value) -> ticket status. Display values
# are used because they are stable across tables (incident "In Progress" is 2, a vulnerable
# item's "Under Investigation" is another number). Anything not listed (e.g. "Canceled")
# leaves the ticket alone.
DEFAULT_INBOUND_STATE_MAP: dict[str, str] = {
    "new": "open",
    "open": "open",
    "in progress": "in_progress",
    "work in progress": "in_progress",
    "under investigation": "in_progress",
    "in review": "in_progress",
    "awaiting implementation": "in_progress",
    "on hold": "waiting_vendor",
    "deferred": "waiting_vendor",
    "resolved": "resolved",
    "closed": "resolved",
    "closed complete": "resolved",
}

# Ticket status -> fields written to the record. Incident state codes are standard
# (1 New, 2 In Progress, 3 On Hold, 6 Resolved, 7 Closed); hold_reason 4 = Awaiting Vendor.
# Resolving an incident needs a close code and notes. Other tables have workflow-specific
# codes, so they start with no outbound mapping (state is then only read, never written).
DEFAULT_OUTBOUND_STATE_MAP: dict[str, dict[str, dict[str, str]]] = {
    "incident": {
        "open": {"state": "1"},
        "in_progress": {"state": "2"},
        "waiting_vendor": {"state": "3", "hold_reason": "4"},
        "resolved": {"state": "6", "close_code": "Solution provided",
                     "close_notes": "Remediated - tracked in the vulnerability platform."},
        "verified": {"state": "6", "close_code": "Solution provided",
                     "close_notes": "Remediation verified by rescan in the vulnerability platform."},
    },
}

# Ticket priority bucket -> (impact, urgency); ServiceNow derives priority from the pair.
_IMPACT_URGENCY = {"critical": ("1", "1"), "high": ("1", "2"), "medium": ("2", "2"), "low": ("3", "3")}

DEFAULTS: dict = {
    "instance_url": "",
    "auth_mode": "basic",
    "username": "",
    "client_id": "",
    "table": "incident",
    "assignment_group": "",
    "caller_id": "",
    "category": "",
    # Extra fields written on create, e.g. {"u_source": "vuln-platform"}.
    "extra_fields": {},
    "inbound_state_map": {},
    "outbound_state_map": {},
    # Scheduled two-way sync of linked tickets.
    "enabled": False,
    "interval_minutes": 15,
}


class ServiceNowError(Exception):
    """A failure whose message is safe to show an admin."""


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def _clean_str_map(value) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k).strip(): str(v).strip() for k, v in value.items() if str(k).strip() and v is not None}


def get_settings(db: Session) -> dict:
    """Stored ticketing settings merged over DEFAULTS and normalised. Never holds a secret."""
    row = db.get(AppSetting, SETTINGS_KEY)
    stored = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
    cfg = {**DEFAULTS, **{k: v for k, v in stored.items() if k in DEFAULTS}}
    cfg["instance_url"] = str(cfg["instance_url"] or "").strip().rstrip("/")
    if not cfg["instance_url"]:
        # Same instance as the exception register, when only that one is configured.
        exc_row = db.get(AppSetting, "servicenow_settings")
        if exc_row is not None and isinstance(exc_row.value, dict):
            cfg["instance_url"] = str(exc_row.value.get("instance_url") or "").strip().rstrip("/")
    cfg["auth_mode"] = cfg["auth_mode"] if cfg["auth_mode"] in AUTH_MODES else "basic"
    cfg["table"] = str(cfg["table"] or "incident").strip().lower()
    for key in ("username", "client_id", "assignment_group", "caller_id", "category"):
        cfg[key] = str(cfg[key] or "").strip()
    cfg["extra_fields"] = _clean_str_map(cfg["extra_fields"])
    cfg["inbound_state_map"] = {
        k.lower(): v for k, v in _clean_str_map(cfg["inbound_state_map"]).items() if v in TICKET_STATUSES
    }
    outbound = cfg["outbound_state_map"] if isinstance(cfg["outbound_state_map"], dict) else {}
    cfg["outbound_state_map"] = {
        status: _clean_str_map(fields) for status, fields in outbound.items()
        if status in TICKET_STATUSES and isinstance(fields, dict)
    }
    cfg["enabled"] = bool(cfg["enabled"])
    try:
        cfg["interval_minutes"] = max(5, min(1440, int(cfg["interval_minutes"])))
    except (TypeError, ValueError):
        cfg["interval_minutes"] = DEFAULTS["interval_minutes"]
    return cfg


def validate_settings(values: dict) -> dict:
    """Checks a settings patch; returns it with the URL normalised. Raises ServiceNowError."""
    out = {k: v for k, v in values.items() if k in DEFAULTS and v is not None}
    if out.get("instance_url"):
        try:
            out["instance_url"] = validate_outbound_url(out["instance_url"], label="ServiceNow instance URL")
        except UnsafeUrlError as exc:
            raise ServiceNowError(str(exc)) from exc
    if "auth_mode" in out and out["auth_mode"] not in AUTH_MODES:
        raise ServiceNowError("auth_mode must be basic or oauth")
    if "table" in out and not _TABLE_RE.match(str(out["table"]).strip().lower()):
        raise ServiceNowError("Table must be a ServiceNow table name such as incident or sn_vul_vulnerable_item")
    for key in ("inbound_state_map",):
        if key in out:
            bad = [v for v in _clean_str_map(out[key]).values() if v not in TICKET_STATUSES]
            if bad:
                raise ServiceNowError(f"Unknown ticket status in {key}: {', '.join(sorted(set(bad)))}")
    if "outbound_state_map" in out:
        if not isinstance(out["outbound_state_map"], dict) or any(
            s not in TICKET_STATUSES or not isinstance(f, dict) for s, f in out["outbound_state_map"].items()
        ):
            raise ServiceNowError("outbound_state_map must be {ticket status: {field: value}}")
    return out


def set_settings(db: Session, values: dict) -> dict:
    current = get_settings(db)
    current.update(validate_settings(values))
    set_setting(db, SETTINGS_KEY, current)
    return get_settings(db)


def inbound_map(cfg: dict) -> dict[str, str]:
    return {**DEFAULT_INBOUND_STATE_MAP, **cfg.get("inbound_state_map", {})}


def outbound_map(cfg: dict) -> dict[str, dict[str, str]]:
    base = {s: dict(f) for s, f in DEFAULT_OUTBOUND_STATE_MAP.get(cfg.get("table") or "incident", {}).items()}
    base.update(cfg.get("outbound_state_map") or {})
    return base


# ---------------------------------------------------------------------------
# Pure mapping helpers (no network, no DB) - covered by tests/test_servicenow.py
# ---------------------------------------------------------------------------


def field_parts(value) -> tuple[str, str]:
    """(value, display_value) of a field read with sysparm_display_value=all, or of a plain
    value when it was read without it."""
    if isinstance(value, dict):
        return str(value.get("value") or ""), str(value.get("display_value") or "")
    text = "" if value is None else str(value)
    return text, text


def snow_state_to_ticket_status(state, mapping: dict[str, str] | None = None) -> str | None:
    """A record's state field -> ticket status, by display value then raw value."""
    mapping = mapping if mapping is not None else DEFAULT_INBOUND_STATE_MAP
    raw, display = field_parts(state)
    for key in (display.strip().lower(), raw.strip().lower()):
        if key and key in mapping:
            return mapping[key]
    return None


def state_marker(state) -> str:
    """What is remembered as "the remote state at the last sync" (raw value preferred)."""
    raw, display = field_parts(state)
    return (raw or display)[:128]


def build_ticket_fields(ticket, groups: list, cfg: dict, *, app_url: str = "") -> dict:
    """The fields of a new ServiceNow record for a remediation ticket. `ticket` needs ref,
    title, priority, due_date, lob, notes, id; each group vulnerability_name, priority_bucket,
    cve_list, open_host_count, node_type, lob."""
    priority = (ticket.priority or "").lower()
    impact, urgency = _IMPACT_URGENCY.get(priority, ("2", "2"))
    lines = [
        f"Remediation ticket {ticket.ref} from the vulnerability management platform.",
        f"Priority: {priority.title() or 'Unscored'}",
        f"Due: {ticket.due_date.isoformat() if ticket.due_date else 'n/a'}",
        f"LOB: {ticket.lob or 'multiple'}",
    ]
    if ticket.notes:
        lines += ["", f"Notes: {ticket.notes}"]
    lines += ["", f"Vulnerabilities ({len(groups)}):"]
    for g in groups[:50]:
        cves = ", ".join((g.cve_list or [])[:10])
        lines.append(
            f"- [{(g.priority_bucket or 'unscored').upper()}] {g.vulnerability_name}"
            f" | {g.node_type or 'n/a'} / {g.lob or 'n/a'} | open hosts: {g.open_host_count or 0}"
            + (f" | {cves}" if cves else "")
        )
    if len(groups) > 50:
        lines.append(f"... and {len(groups) - 50} more")
    if app_url:
        lines += ["", f"Platform: {app_url.rstrip('/')}/remediation/tickets/{ticket.id}"]
    fields = {
        "short_description": f"[{priority.title() or 'Vuln'}] {ticket.ref} {ticket.title}"[:160],
        "description": "\n".join(lines)[:30000],
        "impact": impact,
        "urgency": urgency,
        "correlation_id": str(ticket.id),
        "correlation_display": "vuln-platform",
    }
    for key in ("assignment_group", "caller_id", "category"):
        if cfg.get(key):
            fields[key] = cfg[key]
    fields.update(cfg.get("extra_fields") or {})
    return fields


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


def _safe_error(exc: Exception) -> str:
    if isinstance(exc, ServiceNowError):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        message = ""
        try:
            err = exc.response.json().get("error") or {}
            if isinstance(err, dict):
                message = str(err.get("message") or "")[:200]
            elif isinstance(err, str):
                message = err[:200]
        except Exception:  # noqa: BLE001 - non-JSON error body: no extra detail
            message = ""
        hint = {
            400: "ServiceNow rejected the request",
            401: "user/password or OAuth client rejected",
            403: "the account lacks the role for this table (itil, or sn_vul roles for Vulnerability Response)",
            404: "table or record not found",
            429: "rate limited by ServiceNow",
        }.get(status, "")
        return " - ".join(p for p in (f"HTTP {status}", hint, message) if p)
    if isinstance(exc, httpx.HTTPError):
        return f"Could not reach ServiceNow ({type(exc).__name__})"
    return f"Unexpected error ({type(exc).__name__})"


class ServiceNowClient:
    """Thin Table API client. Use as a context manager, or call close()."""

    def __init__(self, instance_url: str, *, table: str = "incident", auth_mode: str = "basic",
                 username: str = "", password: str = "", client_id: str = "", client_secret: str = "",
                 transport: httpx.BaseTransport | None = None) -> None:
        try:
            self.instance_url = validate_outbound_url(instance_url, label="ServiceNow instance URL")
        except UnsafeUrlError as exc:
            raise ServiceNowError(str(exc)) from exc
        table = (table or "incident").strip().lower()
        if not _TABLE_RE.match(table):
            raise ServiceNowError("Invalid ServiceNow table name")
        self.table = table
        self.auth_mode = auth_mode if auth_mode in AUTH_MODES else "basic"
        if self.auth_mode == "basic" and not (username and password):
            raise ServiceNowError("ServiceNow user and password are required for basic authentication.")
        if self.auth_mode == "oauth" and not (client_id and client_secret):
            raise ServiceNowError("ServiceNow OAuth client ID and secret are required.")
        self._username = username
        self._password = password
        self._client_id = client_id
        self._client_secret = client_secret
        self._token: str | None = None
        extra = {"transport": transport} if transport is not None else {}
        self._http = httpx.Client(
            base_url=self.instance_url, timeout=_TIMEOUT,
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            auth=(username, password) if self.auth_mode == "basic" else None,
            **extra,
        )

    # -- plumbing ------------------------------------------------------------

    def __enter__(self) -> "ServiceNowClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def _login(self) -> None:
        resp = self._http.post(
            "/oauth_token.do",
            data={"grant_type": "client_credentials", "client_id": self._client_id,
                  "client_secret": self._client_secret},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        resp.raise_for_status()
        token = (resp.json() or {}).get("access_token")
        if not token:
            raise ServiceNowError("ServiceNow returned no access token.")
        self._token = str(token)

    def _request(self, method: str, path: str, **kwargs) -> dict:
        try:
            for attempt in (0, 1):
                headers = dict(kwargs.pop("headers", None) or {})
                if self.auth_mode == "oauth":
                    if self._token is None:
                        self._login()
                    headers["Authorization"] = f"Bearer {self._token}"
                resp = self._http.request(method, path, headers=headers, **kwargs)
                if resp.status_code == 401 and self.auth_mode == "oauth" and attempt == 0:
                    self._token = None  # expired token: log in again once
                    continue
                resp.raise_for_status()
                if resp.status_code == 204 or not resp.content:
                    return {}
                body = resp.json()
                return body if isinstance(body, dict) else {}
        except (httpx.HTTPError, ValueError) as exc:  # ValueError: a non-JSON body
            raise ServiceNowError(_safe_error(exc)) from exc
        return {}

    def _record_path(self, sys_id: str) -> str:
        sys_id = str(sys_id or "").strip().lower()
        if not _SYS_ID_RE.match(sys_id):
            raise ServiceNowError("Not a ServiceNow sys_id")
        return f"/api/now/table/{self.table}/{sys_id}"

    def record_url(self, sys_id: str) -> str:
        return f"{self.instance_url}/{self.table}.do?sys_id={sys_id}"

    # -- API -------------------------------------------------------------------

    def test_connection(self) -> str:
        """Reads one record id from the table: proves URL, credentials and read access."""
        body = self._request("GET", f"/api/now/table/{self.table}",
                             params={"sysparm_limit": "1", "sysparm_fields": "sys_id"})
        count = len(body.get("result") or [])
        return f"Connected to {self.instance_url}; table {self.table} is readable" + (
            "." if count else " (no records visible to this account yet).")

    def create_record(self, fields: dict) -> dict:
        body = self._request("POST", f"/api/now/table/{self.table}", json=fields,
                             params={"sysparm_fields": "sys_id,number,state",
                                     "sysparm_display_value": "all", "sysparm_exclude_reference_link": "true"})
        result = body.get("result") or {}
        sys_id, _ = field_parts(result.get("sys_id"))
        if not sys_id:
            raise ServiceNowError("ServiceNow created a record but returned no sys_id")
        return result

    def update_record(self, sys_id: str, fields: dict) -> dict:
        body = self._request("PATCH", self._record_path(sys_id), json=fields,
                             params={"sysparm_fields": "sys_id,number,state",
                                     "sysparm_display_value": "all", "sysparm_exclude_reference_link": "true"})
        return body.get("result") or {}

    def get_record(self, sys_id: str) -> dict:
        body = self._request("GET", self._record_path(sys_id),
                             params={"sysparm_fields": "sys_id,number,state,short_description,sys_updated_on",
                                     "sysparm_display_value": "all", "sysparm_exclude_reference_link": "true"})
        return body.get("result") or {}

    def get_records(self, sys_ids: list[str], batch: int = 100) -> dict[str, dict]:
        """{sys_id: record} for many records, one Table API query per `batch` ids
        (sys_idIN...), instead of one GET per record. Ids that are not well-formed are skipped;
        records the query does not return (deleted, no read access) are simply absent, and
        the caller falls back to get_record for them, which reports the real error."""
        ids = sorted({str(i or "").strip().lower() for i in sys_ids} - {""})
        ids = [i for i in ids if _SYS_ID_RE.match(i)]
        found: dict[str, dict] = {}
        for start in range(0, len(ids), batch):
            chunk = ids[start:start + batch]
            body = self._request("GET", f"/api/now/table/{self.table}",
                                 params={"sysparm_query": "sys_idIN" + ",".join(chunk),
                                         "sysparm_fields": "sys_id,number,state,short_description,sys_updated_on",
                                         "sysparm_limit": str(len(chunk)),
                                         "sysparm_display_value": "all",
                                         "sysparm_exclude_reference_link": "true"})
            for record in body.get("result") or []:
                sys_id, _ = field_parts(record.get("sys_id"))
                if sys_id:
                    found[sys_id.lower()] = record
        return found

    def add_work_note(self, sys_id: str, text: str) -> None:
        self._request("PATCH", self._record_path(sys_id), json={"work_notes": text[:4000]})


def get_client(db: Session, transport: httpx.BaseTransport | None = None) -> ServiceNowClient:
    """Client from the stored settings and secrets. Raises ServiceNowError when incomplete."""
    cfg = get_settings(db)
    if not cfg["instance_url"]:
        raise ServiceNowError("Set the ServiceNow instance URL first.")
    return ServiceNowClient(
        cfg["instance_url"], table=cfg["table"], auth_mode=cfg["auth_mode"],
        username=cfg["username"], password=get_secret(db, PASSWORD_KEY),
        client_id=cfg["client_id"], client_secret=get_secret(db, CLIENT_SECRET_KEY),
        transport=transport,
    )


def check_connection(db: Session) -> tuple[bool, str]:
    try:
        with get_client(db) as client:
            return True, client.test_connection()
    except Exception as exc:  # noqa: BLE001 - every failure is a result for the UI
        return False, _safe_error(exc)


def get_sync_state(db: Session) -> dict | None:
    row = db.get(AppSetting, SYNC_STATE_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) and row.value else None


def record_sync_state(db: Session, state: dict) -> None:
    state = {**state, "finished_at": state.get("finished_at") or datetime.now(timezone.utc).isoformat()}
    set_setting(db, SYNC_STATE_KEY, state)
