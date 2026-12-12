"""Microsoft Teams notifications: Adaptive Card messages posted to a channel webhook.

Works with both kinds of Teams webhook URL:
  * a Workflows (Power Automate) "Post to a channel when a webhook request is received" flow
    - hosts under logic.azure.com / powerplatform.com - which answers 202 Accepted;
  * a legacy Office 365 connector "Incoming Webhook" (*.webhook.office.com), which answers 200.
Both take the same body: {"type": "message", "attachments": [{adaptive card}]}.

Events (each can be switched off on the settings page)
------------------------------------------------------
  kev_match              a vulnerability newly matches the CISA KEV catalog
  critical_vulnerability a vulnerability newly prioritized Critical
  sla_breach             a vulnerability newly past its remediation deadline
  ticket_status          a remediation ticket changed status (by a person, the portal, a
                         rescan or a tracker sync)
  sync_failure           a scheduled/manual integration sync failed (CrowdStrike, Tenable.sc,
                         ServiceNow, Jira)

The first three are found by watch(), run by the scheduler: it compares what is open now with
what was already announced (app_setting "teams_notified") and posts one summary card per
event type. The first run for an event type only records the current backlog - switching the
integration on must not flood a channel with every KEV match the estate already has.
ticket_status and sync_failure are posted where they happen, through notify_*().

SECURITY: the webhook URL carries its own signature, so it is stored as a secret
(settings_store "teams_webhook_url"), masked on read, never logged. It must be https on a
Microsoft webhook host (ALLOWED_WEBHOOK_SUFFIXES) - the setting cannot be used to make this
server call an arbitrary address. Posting never raises into the caller: a notification that
cannot be delivered is logged (without the URL) and the business action carries on.
"""

from __future__ import annotations

import logging
import re
import threading
from datetime import datetime, timezone

import httpx
from sqlalchemy.orm import Session

from app.models.app_setting import AppSetting
from app.net_guard import UnsafeUrlError, validate_outbound_url
from app.settings_store import get_secret, get_setting_json, set_setting

logger = logging.getLogger(__name__)

SETTINGS_KEY = "teams_settings"
NOTIFIED_KEY = "teams_notified"
WATCH_STATE_KEY = "teams_watch_state"
LAST_RESULT_KEY = "teams_last_result"
APP_URL_KEY = "public_app_url"
WEBHOOK_SECRET_KEY = "teams_webhook_url"

EVENTS = ("kev_match", "critical_vulnerability", "sla_breach", "ticket_status", "sync_failure")
EVENT_LABELS = {
    "kev_match": "New CISA KEV match",
    "critical_vulnerability": "New critical vulnerability",
    "sla_breach": "SLA breach",
    "ticket_status": "Ticket status change",
    "sync_failure": "Integration sync failure",
}
WATCHED_EVENTS = ("kev_match", "critical_vulnerability", "sla_breach")

# Microsoft-operated hosts that serve Teams webhooks (commercial and US government clouds).
ALLOWED_WEBHOOK_SUFFIXES = (
    "webhook.office.com",
    "logic.azure.com",
    "powerplatform.com",
    "webhook.office365.us",
    "logic.azure.us",
    "powerplatform.microsoft.us",
)

DEFAULTS = {"enabled": False, "events": list(EVENTS), "watch_interval_minutes": 15}
_TIMEOUT = 10.0
_MAX_ITEMS = 10  # rows listed on one summary card
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


class TeamsError(Exception):
    """A delivery failure whose message is safe to show (never contains the URL)."""


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def validate_webhook_url(url: str) -> str:
    try:
        return validate_outbound_url(url, label="Teams webhook URL", allowed_suffixes=ALLOWED_WEBHOOK_SUFFIXES)
    except UnsafeUrlError as exc:
        raise TeamsError(str(exc)) from exc


def validate_app_url(url: str) -> str:
    """The platform's own address, used for "Open" links on cards (http allowed: it is only
    put into a link, never called)."""
    from urllib.parse import urlsplit

    text = (url or "").strip().rstrip("/")
    if not text:
        return ""
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
        raise TeamsError("Platform URL must be an http(s) address without credentials.")
    return text


def get_settings(db: Session) -> dict:
    row = db.get(AppSetting, SETTINGS_KEY)
    stored = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
    cfg = {**DEFAULTS, **{k: v for k, v in stored.items() if k in DEFAULTS}}
    cfg["enabled"] = bool(cfg["enabled"])
    events = cfg["events"] if isinstance(cfg["events"], list) else list(EVENTS)
    cfg["events"] = [e for e in EVENTS if e in events]
    try:
        cfg["watch_interval_minutes"] = max(5, min(1440, int(cfg["watch_interval_minutes"])))
    except (TypeError, ValueError):
        cfg["watch_interval_minutes"] = DEFAULTS["watch_interval_minutes"]
    app_url = get_setting_json(db, APP_URL_KEY)
    cfg["app_url"] = app_url if isinstance(app_url, str) else ""
    return cfg


def set_settings(db: Session, values: dict) -> dict:
    current = get_settings(db)
    if values.get("events") is not None:
        unknown = [e for e in values["events"] if e not in EVENTS]
        if unknown:
            raise TeamsError(f"Unknown event(s): {', '.join(unknown)}")
    if values.get("app_url") is not None:
        set_setting(db, APP_URL_KEY, validate_app_url(values["app_url"]))
    stored = {k: current[k] for k in DEFAULTS}
    stored.update({k: v for k, v in values.items() if k in DEFAULTS and v is not None})
    set_setting(db, SETTINGS_KEY, stored)
    return get_settings(db)


def webhook_url(db: Session) -> str:
    return get_secret(db, WEBHOOK_SECRET_KEY)


# ---------------------------------------------------------------------------
# Cards - pure functions, covered by tests/test_teams.py
# ---------------------------------------------------------------------------


def _clean(text, limit: int = 400) -> str:
    value = _CONTROL_RE.sub(" ", str(text if text is not None else ""))
    return value if len(value) <= limit else value[: limit - 1] + "…"


def build_card(title: str, text: str = "", facts: list[tuple[str, str]] | None = None,
               items: list[str] | None = None, link: str | None = None,
               link_title: str = "Open in the platform", color: str = "Default") -> dict:
    """A Teams message carrying one Adaptive Card (schema 1.4, full width)."""
    body: list[dict] = [{"type": "TextBlock", "text": _clean(title, 200), "weight": "Bolder",
                         "size": "Medium", "wrap": True, "color": color}]
    if text:
        body.append({"type": "TextBlock", "text": _clean(text, 1500), "wrap": True})
    if facts:
        body.append({"type": "FactSet", "facts": [
            {"title": _clean(k, 60), "value": _clean(v, 300)} for k, v in facts if v not in (None, "")
        ]})
    for item in (items or [])[:_MAX_ITEMS]:
        body.append({"type": "TextBlock", "text": "• " + _clean(item, 300), "wrap": True, "spacing": "Small"})
    card: dict = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "msteams": {"width": "Full"},
        "body": body,
    }
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": link_title, "url": link}]
    return {
        "type": "message",
        "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
                         "content": card}],
    }


def _vuln_line(g) -> str:
    hosts = getattr(g, "open_host_count", None) or 0
    return (f"[{(g.priority_bucket or 'unscored').upper()}] {g.vulnerability_name} — "
            f"{g.lob or 'n/a'} / {g.node_type or 'n/a'}, {hosts} open host{'s' if hosts != 1 else ''}")


# ---------------------------------------------------------------------------
# Delivery
# ---------------------------------------------------------------------------


def post_card(url: str, payload: dict, transport: httpx.BaseTransport | None = None) -> None:
    """Posts synchronously. Raises TeamsError (text never includes the URL)."""
    url = validate_webhook_url(url)
    try:
        extra = {"transport": transport} if transport is not None else {}
        with httpx.Client(timeout=_TIMEOUT, **extra) as client:
            resp = client.post(url, json=payload)
    except httpx.HTTPError as exc:
        raise TeamsError(f"Could not reach Teams ({type(exc).__name__})") from exc
    if resp.status_code >= 400:
        hint = {400: "the webhook rejected the card", 401: "the webhook rejected the request",
                403: "the webhook or flow is disabled", 404: "the webhook no longer exists",
                429: "rate limited by Teams"}.get(resp.status_code, "")
        raise TeamsError(f"HTTP {resp.status_code}" + (f" - {hint}" if hint else ""))
    # A legacy connector reports some failures as HTTP 200 with an error text body.
    body = (resp.text or "").strip()
    if resp.status_code == 200 and body and body != "1" and "error" in body.lower()[:200]:
        raise TeamsError("Teams accepted the request but reported: " + _clean(body, 200))


def _dispatch(fn) -> None:
    """Runs a delivery off the caller's thread (an HTTP call must not hold a request or a
    DB transaction). Tests replace this to run synchronously."""
    threading.Thread(target=fn, name="teams-notify", daemon=True).start()


def _deliver(url: str, payload: dict, event: str) -> None:
    try:
        post_card(url, payload)
    except TeamsError as exc:
        logger.warning("Teams notification (%s) not delivered: %s", event, exc)
    except Exception:  # noqa: BLE001 - a notification must never take a thread down noisily
        logger.exception("Teams notification (%s) failed", event)


def notify(db: Session, event: str, title: str, text: str = "", *, facts=None, items=None,
           link_path: str | None = None, color: str = "Default") -> bool:
    """Posts one card when Teams is enabled, the event is switched on and a webhook is set.
    Returns whether a delivery was started. Never raises."""
    try:
        cfg = get_settings(db)
        if not cfg["enabled"] or event not in cfg["events"]:
            return False
        url = webhook_url(db)
        if not url:
            return False
        link = f"{cfg['app_url'].rstrip('/')}{link_path}" if cfg["app_url"] and link_path else None
        payload = build_card(title, text, facts=facts, items=items, link=link, color=color)
        _dispatch(lambda: _deliver(url, payload, event))
        return True
    except Exception:  # noqa: BLE001
        logger.exception("Could not prepare Teams notification (%s)", event)
        return False


def send_test(db: Session, transport: httpx.BaseTransport | None = None) -> tuple[bool, str]:
    """Synchronous test message for the settings page (works even while disabled)."""
    url = webhook_url(db)
    if not url:
        return False, "Save a Teams webhook URL first."
    cfg = get_settings(db)
    payload = build_card(
        "Vulnerability platform: test message",
        "Teams notifications are connected. Enabled events: "
        + (", ".join(EVENT_LABELS[e] for e in cfg["events"]) or "none") + ".",
        link=cfg["app_url"] or None, color="Good",
    )
    try:
        post_card(url, payload, transport=transport)
    except TeamsError as exc:
        return False, str(exc)
    set_setting(db, LAST_RESULT_KEY, {"ok": True, "at": datetime.now(timezone.utc).isoformat()})
    return True, "Test message posted to Teams."


# ---------------------------------------------------------------------------
# Event hooks
# ---------------------------------------------------------------------------


def notify_ticket_status(db: Session, ticket, previous: str, status: str, actor: str = "",
                         comment: str | None = None) -> bool:
    from app.models.ticket import TICKET_STATUS_LABELS

    before = TICKET_STATUS_LABELS.get(previous, previous)
    after = TICKET_STATUS_LABELS.get(status, status)
    facts = [("Ticket", f"{ticket.ref} {ticket.title}"), ("Status", f"{before} → {after}"),
             ("Priority", (ticket.priority or "").title()), ("Assignee", ticket.assignee or ""),
             ("Due", ticket.due_date.isoformat() if ticket.due_date else ""), ("By", actor or ""),
             ("External", f"{ticket.external_system}: {ticket.external_ref}" if getattr(ticket, "external_system", None) else "")]
    if comment and comment.strip():
        facts.append(("Comment", comment.strip()))
    color = "Good" if status in ("resolved", "verified") else "Default"
    return notify(db, "ticket_status", f"{ticket.ref} is now {after}", facts=facts,
                  link_path=f"/remediation/tickets/{ticket.id}", color=color)


def notify_sync_failure(db: Session, source: str, error: str) -> bool:
    return notify(db, "sync_failure", f"{source} sync failed", _clean(error, 600),
                  facts=[("Source", source), ("When", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))],
                  link_path="/settings", color="Attention")


# ---------------------------------------------------------------------------
# Watch: KEV matches, new criticals, SLA breaches
# ---------------------------------------------------------------------------


def _current_sets(db: Session, events: list[str]) -> dict[str, dict]:
    """{event: {group id: group}} of what currently qualifies."""
    from app.models.solution_status import RESOLVED
    from app.models.vulnerability_group import VulnerabilityGroup

    out: dict[str, dict] = {}
    base = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.solution_status != RESOLVED)
    if "kev_match" in events:
        out["kev_match"] = {str(g.id): g for g in base.filter(VulnerabilityGroup.is_kev.is_(True)).all()}
    if "critical_vulnerability" in events:
        out["critical_vulnerability"] = {
            str(g.id): g for g in base.filter(VulnerabilityGroup.priority_bucket == "critical").all()}
    if "sla_breach" in events:
        from app.remediation import deadlines
        from app.remediation.exceptions import ExceptionIndex

        policy = deadlines.get_policy(db)
        index = ExceptionIndex(db)
        now = datetime.now(timezone.utc)
        breached = {}
        for g in base.filter(VulnerabilityGroup.priority_bucket.isnot(None)).all():
            if deadlines.tracking_for(g, policy, now, index.for_group(g))["state"] == "overdue":
                breached[str(g.id)] = g
        out["sla_breach"] = breached
    return out


_WATCH_TEXT = {
    "kev_match": ("{n} vulnerabilit{y} newly matched the CISA KEV catalog",
                  "Known exploited in the wild - CISA KEV listing.", "Attention"),
    "critical_vulnerability": ("{n} vulnerabilit{y} newly prioritized Critical",
                               "Newly ranked Critical by the platform's prioritization.", "Attention"),
    "sla_breach": ("{n} vulnerabilit{y} breached the remediation SLA",
                   "Past the remediation deadline with no exception on file.", "Warning"),
}


def watch(db: Session, force: bool = False) -> dict:
    """Announces what newly qualifies for each watched event. Safe to run often; each group
    is announced once per event (until it stops qualifying and qualifies again)."""
    cfg = get_settings(db)
    events = [e for e in WATCHED_EVENTS if e in cfg["events"]]
    if not cfg["enabled"] or not events or not webhook_url(db):
        return {"skipped": True}
    if not force:
        state = get_setting_json(db, WATCH_STATE_KEY)
        last = state.get("finished_at") if isinstance(state, dict) else None
        if last:
            try:
                if (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds() \
                        < cfg["watch_interval_minutes"] * 60:
                    return {"skipped": True}
            except ValueError:
                pass
    notified_raw = get_setting_json(db, NOTIFIED_KEY)
    notified: dict = dict(notified_raw) if isinstance(notified_raw, dict) else {}
    current = _current_sets(db, events)
    result: dict = {}
    for event in events:
        now_ids = current.get(event, {})
        seen = notified.get(event)
        if not isinstance(seen, list):
            # First run for this event: record the backlog silently.
            notified[event] = sorted(now_ids)
            result[event] = {"baseline": len(now_ids)}
            continue
        new_ids = [i for i in now_ids if i not in set(seen)]
        if new_ids:
            groups = sorted((now_ids[i] for i in new_ids), key=lambda g: -(g.risk_score or 0))
            title_t, text, color = _WATCH_TEXT[event]
            n = len(groups)
            shown = groups if n <= _MAX_ITEMS else groups[: _MAX_ITEMS - 1]
            lines = [_vuln_line(g) for g in shown]
            if n > len(shown):
                lines.append(f"... and {n - len(shown)} more")
            notify(db, event, title_t.format(n=n, y="y" if n == 1 else "ies"), text, items=lines,
                   link_path="/vulnerabilities", color=color)
        # Keep only what still qualifies: the list stays bounded, and a vulnerability that is
        # closed and comes back is announced again.
        notified[event] = sorted(now_ids)
        result[event] = {"new": len(new_ids)}
    set_setting(db, NOTIFIED_KEY, notified)
    set_setting(db, WATCH_STATE_KEY, {"finished_at": datetime.now(timezone.utc).isoformat(), **{
        k: v for k, v in result.items()}})
    return result
