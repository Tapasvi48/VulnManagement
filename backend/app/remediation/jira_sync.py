"""Bidirectional Jira sync for the remediation channel.

Direction out (platform -> Jira): every scoped ticket gets one Jira issue. The issue's
summary/priority/labels/description come from the vulnerability record, and the issue key +
browse URL are stored on the ticket so the UI can link straight to it.

Direction in (Jira -> platform): each linked issue's status is mapped onto an active
TicketStatusOption and applied through the same apply_status() the email channel and the UI
use, so one audit trail serves all channels.

Direction back out (platform -> Jira): when the ticket's own status option is ahead of what
Jira shows, the loop fires the matching workflow transition (destination status name equals
the option's label or key). jira_last_status is the memory that makes the loop idempotent in
both directions - a status only moves when it actually changed.
"""

import logging
import re
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.contact import Contact
from app.models.remediation import RemediationTicket, TicketStatusOption
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation.jira_client import JiraClient, JiraError
from app.remediation.status import UnknownStatusOption, apply_status
from app.remediation.tickets import scoped_ranked_vulns, sync_tickets
from app.settings_store import (
    JIRA_SYNC_STATE_KEY,
    get_jira_config,
    get_jira_secret,
    get_jira_status_map,
    get_remediation_channel,
    get_setting_json,
    set_setting,
)

logger = logging.getLogger(__name__)

# Fallback mapping for the standard Jira workflow status names that do not collide with any
# admin-configured option label. Explicit options always win (matched by label or key first).
_JIRA_STATUS_FALLBACK = {
    "done": "resolved",
    "closed": "resolved",
    "resolved": "resolved",
    "to do": "acknowledged",
    "open": "acknowledged",
    "backlog": "acknowledged",
    "new": "acknowledged",
    "in progress": "in_progress",
    "reopened": "in_progress",
    "in review": "in_progress",
}

_PRIORITY_BY_BUCKET = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low"}


def get_jira_client(db: Session) -> JiraClient:
    """Client built from the effective (DB-over-env) Jira settings. Raises JiraError when
    any required value is missing."""
    config = get_jira_config(db)
    token = get_jira_secret(db)
    if not config["jira_server"] or not config["jira_email"] or not token:
        raise JiraError("Jira is not configured: server, email and API token are required")
    from app.net_guard import UnsafeUrlError, validate_outbound_url

    try:
        validate_outbound_url(config["jira_server"], label="Jira server URL")
    except UnsafeUrlError as exc:
        raise JiraError(str(exc)) from exc
    return JiraClient(
        server=config["jira_server"],
        email=config["jira_email"],
        api_token=token,
        project_key=config["jira_project_key"],
        issue_type=config["jira_issue_type"] or "Task",
    )


def jira_status_to_option_key(db: Session, status_name: str) -> str | None:
    """Map a Jira status name onto an active TicketStatusOption key, in this order:
      1. the admin-configured mapping (Jira settings -> status map),
      2. an option whose label or key equals the status name (case-insensitive),
      3. the built-in fallback for the standard Jira workflow names.
    Only active option keys are ever returned, so a mapped status can always be applied."""
    if not status_name:
        return None
    name = status_name.strip().lower()
    active = db.query(TicketStatusOption).filter(TicketStatusOption.is_active.is_(True)).all()
    keys = {opt.key for opt in active}
    configured = get_jira_status_map(db).get(name)
    if configured and configured in keys:
        return configured
    for opt in active:
        if opt.key.lower() == name or (opt.label or "").lower() == name:
            return opt.key
    fallback = _JIRA_STATUS_FALLBACK.get(name)
    return fallback if fallback in keys else None


def _option_for_key(db: Session, key: str) -> TicketStatusOption | None:
    return (db.query(TicketStatusOption)
            .filter(TicketStatusOption.key == key, TicketStatusOption.is_active.is_(True))
            .one_or_none())


def _priority_name(vuln: VulnerabilityGroup) -> str:
    return _PRIORITY_BY_BUCKET.get((vuln.priority_bucket or "").lower(), "Medium")


def build_description(vuln: VulnerabilityGroup) -> str:
    """Plain-text description written to the Jira issue body (converted to ADF client-side)."""
    return "\n".join([
        f"Vulnerability: {vuln.vulnerability_name}",
        f"Node type: {vuln.node_type or 'n/a'}",
        f"OEM: {vuln.oem_vendor or 'n/a'}",
        f"LOB: {vuln.lob or 'n/a'}",
        f"Severity: {(vuln.priority_bucket or vuln.max_severity or 'unknown').title()}",
        f"Risk score: {vuln.risk_score if vuln.risk_score is not None else 'n/a'}",
        f"Solution status: {(vuln.solution_status or 'n/a').replace('_', ' ').title()}",
        f"Dedup key: {vuln.dedup_key}",
    ])


def prefetch_statuses(client: JiraClient, keys: list[str]) -> None:
    """Batched status read for a sweep (JiraClient.statuses), kept on the client for this run
    so _issue_status_name needs one GET only for an issue the batch did not return."""
    statuses = getattr(client, "statuses", None)
    if statuses is None or not keys:
        return
    try:
        client._status_batch = statuses(keys)
    except JiraError:
        client._status_batch = {}


def _issue_status_name(client: JiraClient, ticket: RemediationTicket) -> str:
    batch = getattr(client, "_status_batch", None)
    if batch:
        name = batch.pop(str(ticket.jira_issue_key or "").strip().upper(), None)
        if name is not None:
            return name
    issue = client.get_issue(ticket.jira_issue_key)
    return (issue.get("fields", {}) or {}).get("status", {}).get("name", "")


def jira_label(text: str | None) -> str:
    """Jira labels cannot contain spaces; "Core Network" becomes "Core_Network"."""
    label = re.sub(r"\s+", "_", str(text or "").strip())[:255]
    return label or "vuln-platform"


def ensure_issue(db: Session, client: JiraClient, ticket: RemediationTicket,
                 vuln: VulnerabilityGroup) -> None:
    """Create the Jira issue for a ticket that has none yet, then link key + URL back."""
    if ticket.jira_issue_key:
        return
    key, url = client.create_issue(
        summary=f"[{vuln.priority_bucket or vuln.max_severity or 'vuln'}] {vuln.vulnerability_name}",
        description=build_description(vuln),
        priority_name=_priority_name(vuln),
        labels=[jira_label(vuln.lob)],
    )
    ticket.jira_issue_key = key
    ticket.jira_issue_url = url
    if ticket.first_sent_at is None:
        ticket.first_sent_at = datetime.now(timezone.utc)
    logger.info("Created Jira issue %s for ticket %s", key, ticket.id)


def _matches(db: Session, jira_status: str, option: TicketStatusOption) -> bool:
    """True when a Jira status name stands for the option (same name, or mapped onto it)."""
    name = (jira_status or "").strip().lower()
    if not name:
        return False
    if name in (option.key.lower(), (option.label or "").lower()):
        return True
    return jira_status_to_option_key(db, jira_status) == option.key


def push_status_to_jira(db: Session, client: JiraClient, ticket: RemediationTicket,
                        option: TicketStatusOption | None, current: str | None = None) -> bool:
    """Fire the workflow transition whose destination status stands for the option (same
    name first, then any status the mapping sends to it). Returns True when Jira is now
    aligned with the local status."""
    if not ticket.jira_issue_key or option is None:
        return False
    if current is None:
        current = _issue_status_name(client, ticket)
    if _matches(db, current, option):
        ticket.jira_last_status = current
        return True
    transitions = client.list_transitions(ticket.jira_issue_key)
    exact = [t for t in transitions
             if ((t.get("to") or {}).get("name", "")).lower() in (option.key.lower(), (option.label or "").lower())]
    mapped = [t for t in transitions if _matches(db, (t.get("to") or {}).get("name", ""), option)]
    for transition in exact or mapped:
        dest = (transition.get("to") or {}).get("name", "")
        client.transition(ticket.jira_issue_key, transition["id"])
        ticket.jira_last_status = dest
        return True
    return False


def sync_one_ticket(db: Session, client: JiraClient, ticket: RemediationTicket,
                    vuln: VulnerabilityGroup) -> dict:
    """Create the issue if needed, then reconcile status in both directions. Never raises -
    a failure on one ticket is recorded and the rest of the sweep continues.

    Who wins is decided by jira_last_status (the Jira status seen at the previous sync):
      * Jira and the local option already agree        -> nothing to do;
      * Jira has not moved since the last sync          -> the local status is newer: push it;
      * Jira moved since the last sync                  -> Jira is newer: pull it (Jira also
                                                           wins when both moved);
      * first sync of a new issue                       -> push if a transition exists, else
                                                           pull."""
    result = {"created": False, "pushed": False, "pulled": False, "error": None}
    try:
        was_linked = bool(ticket.jira_issue_key)
        ensure_issue(db, client, ticket, vuln)
        if ticket.jira_issue_key is None:
            return result
        result["created"] = not was_linked
        status_name = _issue_status_name(client, ticket)
        option = _option_for_key(db, ticket.current_status_key)
        if option is not None and _matches(db, status_name, option):
            ticket.jira_last_status = status_name
            return result
        first_sync = ticket.jira_last_status is None
        jira_moved = not first_sync and ticket.jira_last_status != status_name
        # Local status option ahead of Jira -> push the matching transition.
        if not jira_moved and option is not None and push_status_to_jira(
                db, client, ticket, option, current=status_name):
            result["pushed"] = True
            return result
        # Jira status ahead of local -> pull it through apply_status (the shared audit path).
        if jira_moved or first_sync:
            option_key = jira_status_to_option_key(db, status_name)
            if option_key and option_key != ticket.current_status_key:
                apply_status(db, ticket, option_key, channel="jira",
                             source_detail=ticket.jira_issue_key, applied_by="jira")
                result["pulled"] = True
        ticket.jira_last_status = status_name
    except (JiraError, UnknownStatusOption) as exc:
        result["error"] = str(exc)
        logger.warning("Jira sync failed for ticket %s: %s", ticket.id, exc)
    return result


def sync_contact(db: Session, client: JiraClient, contact: Contact) -> dict:
    """Create/reconcile a Jira issue for every ticket in the contact's scoped set."""
    stats = {"tickets": 0, "created": 0, "pushed": 0, "pulled": 0, "errors": 0}
    tickets = {t.vulnerability_group_id: t for t in sync_tickets(db, contact)}
    for vuln in scoped_ranked_vulns(db, contact):
        ticket = tickets.get(vuln.id)
        if ticket is None:
            continue
        stats["tickets"] += 1
        r = sync_one_ticket(db, client, ticket, vuln)
        stats["created"] += int(r["created"])
        stats["pushed"] += int(r["pushed"])
        stats["pulled"] += int(r["pulled"])
        stats["errors"] += int(r["error"] is not None)
    db.flush()
    return stats


def run_jira_sync(db: Session, client: JiraClient | None = None) -> dict:
    """Create missing issues for every contact's tickets and reconcile statuses both ways.
    Returns aggregate stats; a per-contact failure is logged and counted, never raised.
    The outcome is also stored (jira_sync_state) for the settings page and the scheduler."""
    started = datetime.now(timezone.utc).isoformat()
    client = client or get_jira_client(db)
    total = {"contacts": 0, "tickets": 0, "created": 0, "pushed": 0, "pulled": 0, "errors": 0}
    linked = [k for (k,) in db.query(RemediationTicket.jira_issue_key)
              .filter(RemediationTicket.jira_issue_key.isnot(None)).all()]
    prefetch_statuses(client, linked)
    for contact in db.query(Contact).order_by(Contact.name).all():
        stats = sync_contact(db, client, contact)
        total["contacts"] += 1
        for key in ("tickets", "created", "pushed", "pulled", "errors"):
            total[key] += stats[key]
    db.commit()
    set_setting(db, JIRA_SYNC_STATE_KEY, {
        **total, "status": "complete" if not total["errors"] else "partial",
        "started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(),
    })
    if total["errors"]:
        from app.notifications import teams

        teams.notify_sync_failure(db, "Jira", f"{total['errors']} ticket(s) failed to sync")
    return total


def jira_sync_if_due(db: Session) -> dict | None:
    """Scheduler hook: runs the sync when the Jira channel is active, Jira is configured and
    the configured interval has passed since the last run. A configuration or connection
    failure is recorded (and announced to Teams), never raised."""
    if get_remediation_channel(db) != "jira":
        return None
    config = get_jira_config(db)
    if not (config["jira_server"] and config["jira_email"] and get_jira_secret(db)):
        return None
    state = get_setting_json(db, JIRA_SYNC_STATE_KEY) or {}
    last = state.get("finished_at") if isinstance(state, dict) else None
    if last:
        try:
            elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds()
        except ValueError:
            elapsed = None
        if elapsed is not None and elapsed < config["jira_sync_interval_seconds"]:
            return None
    try:
        return run_jira_sync(db)
    except JiraError as exc:
        db.rollback()
        now = datetime.now(timezone.utc).isoformat()
        set_setting(db, JIRA_SYNC_STATE_KEY, {"status": "failed", "error": str(exc)[:500],
                                              "started_at": now, "finished_at": now})
        from app.notifications import teams

        teams.notify_sync_failure(db, "Jira", str(exc))
        return {"status": "failed", "error": str(exc)}
