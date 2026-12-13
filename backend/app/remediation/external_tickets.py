"""Remediation tickets (app/models/ticket.py) mirrored into an external tracker.

A ticket can be linked to one record in ServiceNow or one issue in Jira. The link is created
on demand (POST /api/tickets/{id}/external, or with `external_system` when the ticket is
raised) and then kept in step both ways by sync_ticket(), manually or by the scheduler.

The two trackers sit behind one small interface (Tracker): create a record for a ticket,
read its state, push a status. Everything else - who wins, what is recorded - is decided
here once, so ServiceNow and Jira behave the same:

  * the remote state maps onto the local status  -> aligned, nothing to do;
  * the remote has not moved since the last sync  -> the local change is newer: push it
    (if the tracker has a way to express that status; otherwise leave the remote alone);
  * the remote moved since the last sync          -> pull it through ticketing.set_status,
    the same path the UI uses, so the event log and the vulnerability side effects apply.
    The remote also wins when both moved.
  * "resolved" over there and "verified" here count as aligned: verification is the
    rescan's call, never the tracker's.

ticket.external_status is that memory: the remote state seen at the last sync.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.ticket import Ticket
from app.remediation import ticketing

logger = logging.getLogger(__name__)

SYSTEMS = ("servicenow", "jira")
_SYSTEM_LABELS = {"servicenow": "ServiceNow", "jira": "Jira"}
SYNC_STATE_KEYS = {"servicenow": "servicenow_ticket_sync_state", "jira": "jira_ticket_sync_state"}
_MAX_PER_RUN = 500

# Jira workflow status name (lower-case) -> ticket status, for tickets (not the per-contact
# remediation tickets, which map onto status options - see jira_sync.py).
JIRA_TICKET_STATUS_MAP = {
    "to do": "open",
    "open": "open",
    "new": "open",
    "backlog": "open",
    "selected for development": "open",
    "in progress": "in_progress",
    "in review": "in_progress",
    "reopened": "in_progress",
    "blocked": "waiting_vendor",
    "on hold": "waiting_vendor",
    "waiting for vendor": "waiting_vendor",
    "waiting on vendor": "waiting_vendor",
    "done": "resolved",
    "resolved": "resolved",
    "closed": "resolved",
}
_JIRA_PRIORITY = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low"}


class ExternalTicketError(Exception):
    """A failure whose message is safe to show."""


class ExternalTicketConfigError(ExternalTicketError):
    """The tracker is not (fully) configured - nothing was sent."""


def label(system: str) -> str:
    return _SYSTEM_LABELS.get(system, system)


def _app_url(db: Session) -> str:
    from app.settings_store import get_setting_json

    value = get_setting_json(db, "public_app_url")
    return str(value or "").strip().rstrip("/") if isinstance(value, str) else ""


def _aligned(remote_status: str | None, local_status: str) -> bool:
    if remote_status is None:
        return False
    return remote_status == local_status or (remote_status == "resolved" and local_status == "verified")


# ---------------------------------------------------------------------------
# Trackers
# ---------------------------------------------------------------------------


class ServiceNowTracker:
    system = "servicenow"

    def __init__(self, db: Session, client=None, transport=None) -> None:
        from app.integrations import servicenow as sn

        self._sn = sn
        self.cfg = sn.get_settings(db)
        try:
            self.client = client or sn.get_client(db, transport=transport)
        except sn.ServiceNowError as exc:
            raise ExternalTicketConfigError(str(exc)) from exc
        self.app_url = _app_url(db)

    def close(self) -> None:
        self.client.close()

    def create(self, ticket: Ticket, groups: list) -> dict:
        fields = self._sn.build_ticket_fields(ticket, groups, self.cfg, app_url=self.app_url)
        try:
            record = self.client.create_record(fields)
        except self._sn.ServiceNowError as exc:
            raise ExternalTicketError(str(exc)) from exc
        sys_id, _ = self._sn.field_parts(record.get("sys_id"))
        number, number_display = self._sn.field_parts(record.get("number"))
        return {"external_id": sys_id, "ref": number_display or number or sys_id,
                "url": self.client.record_url(sys_id), "marker": self._sn.state_marker(record.get("state"))}

    def prefetch(self, external_ids: list[str]) -> None:
        """Reads the state of many records in batched queries (see get_records); fetch then
        uses the batch and only asks for a record on its own when the batch lacked it."""
        try:
            batch = self.client.get_records(list(external_ids))
            # A record without its state field is no answer; that ticket reads on its own.
            self._batch = {k: v for k, v in batch.items() if "state" in v}
        except self._sn.ServiceNowError:
            self._batch = {}

    def fetch(self, external_id: str) -> tuple[str, str | None]:
        record = (getattr(self, "_batch", None) or {}).pop(str(external_id or "").strip().lower(), None)
        try:
            record = record if record is not None else self.client.get_record(external_id)
        except self._sn.ServiceNowError as exc:
            raise ExternalTicketError(str(exc)) from exc
        state = record.get("state")
        return (self._sn.state_marker(state),
                self._sn.snow_state_to_ticket_status(state, self._sn.inbound_map(self.cfg)))

    def push(self, external_id: str, status: str, note: str = "") -> str | None:
        fields = dict(self._sn.outbound_map(self.cfg).get(status) or {})
        if not fields:
            return None
        if note:
            fields["work_notes"] = note[:4000]
        try:
            record = self.client.update_record(external_id, fields)
        except self._sn.ServiceNowError as exc:
            raise ExternalTicketError(str(exc)) from exc
        return self._sn.state_marker(record.get("state")) or fields.get("state")


class JiraTracker:
    system = "jira"

    def __init__(self, db: Session, client=None) -> None:
        from app.remediation.jira_client import JiraError
        from app.remediation.jira_sync import get_jira_client

        self._error = JiraError
        try:
            self.client = client or get_jira_client(db)
        except JiraError as exc:
            raise ExternalTicketConfigError(str(exc)) from exc
        self.app_url = _app_url(db)

    def close(self) -> None:
        return None

    def _description(self, ticket: Ticket, groups: list) -> str:
        lines = [f"Remediation ticket {ticket.ref} from the vulnerability management platform.",
                 f"Due: {ticket.due_date.isoformat() if ticket.due_date else 'n/a'}", "",
                 f"Vulnerabilities ({len(groups)}):"]
        for g in groups[:50]:
            cves = ", ".join((g.cve_list or [])[:10])
            lines.append(f"- [{(g.priority_bucket or 'unscored').upper()}] {g.vulnerability_name}"
                         f" ({g.node_type or 'n/a'} / {g.lob or 'n/a'}, open hosts {g.open_host_count or 0})"
                         + (f" {cves}" if cves else ""))
        if self.app_url:
            lines += ["", f"Platform: {self.app_url}/remediation/tickets/{ticket.id}"]
        return "\n".join(lines)

    def create(self, ticket: Ticket, groups: list) -> dict:
        from app.remediation.jira_sync import jira_label

        try:
            key, url = self.client.create_issue(
                summary=f"[{(ticket.priority or 'vuln')}] {ticket.ref} {ticket.title}",
                description=self._description(ticket, groups),
                priority_name=_JIRA_PRIORITY.get((ticket.priority or "").lower(), "Medium"),
                labels=sorted({jira_label(ticket.lob), "vuln-platform"}),
            )
            marker = self.client.get_status(key)
        except self._error as exc:
            raise ExternalTicketError(str(exc)) from exc
        return {"external_id": key, "ref": key, "url": url, "marker": marker}

    def prefetch(self, external_ids: list[str]) -> None:
        """Reads the status of many issues with batched JQL searches (see statuses); fetch
        then uses the batch and only asks for an issue on its own when the batch lacked it."""
        statuses = getattr(self.client, "statuses", None)
        self._batch = statuses(list(external_ids)) if statuses else {}

    def fetch(self, external_id: str) -> tuple[str, str | None]:
        name = (getattr(self, "_batch", None) or {}).pop(str(external_id or "").strip().upper(), None)
        try:
            name = name if name is not None else self.client.get_status(external_id)
        except self._error as exc:
            raise ExternalTicketError(str(exc)) from exc
        return name, JIRA_TICKET_STATUS_MAP.get(name.strip().lower())

    def push(self, external_id: str, status: str, note: str = "") -> str | None:
        wanted = "resolved" if status == "verified" else status
        try:
            for transition in self.client.list_transitions(external_id):
                dest = str((transition.get("to") or {}).get("name") or "")
                if JIRA_TICKET_STATUS_MAP.get(dest.strip().lower()) == wanted:
                    self.client.transition(external_id, transition["id"])
                    if note:
                        self.client.add_comment(external_id, note)
                    return dest
        except self._error as exc:
            raise ExternalTicketError(str(exc)) from exc
        return None


def open_tracker(db: Session, system: str, **kwargs):
    if system == "servicenow":
        return ServiceNowTracker(db, **kwargs)
    if system == "jira":
        return JiraTracker(db, **kwargs)
    raise ExternalTicketConfigError(f"Unknown external system: {system}")


# ---------------------------------------------------------------------------
# Link + sync
# ---------------------------------------------------------------------------


def push_ticket(db: Session, ticket: Ticket, system: str, tracker=None) -> Ticket:
    """Creates the remote record for a ticket and links it. Raises ExternalTicketError."""
    if system not in SYSTEMS:
        raise ExternalTicketError(f"Unknown external system: {system}")
    if ticket.external_id:
        if ticket.external_system == system:
            return ticket  # already linked - idempotent
        raise ExternalTicketError(
            f"{ticket.ref} is already linked to {label(ticket.external_system or '')} {ticket.external_ref or ''}".strip())
    own = tracker is None
    tracker = tracker or open_tracker(db, system)
    try:
        created = tracker.create(ticket, ticketing.linked_groups(db, ticket))
    finally:
        if own:
            tracker.close()
    ticket.external_system = system
    ticket.external_id = str(created["external_id"])[:64]
    ticket.external_ref = str(created.get("ref") or created["external_id"])[:128]
    ticket.external_url = (created.get("url") or None) and str(created["url"])[:512]
    ticket.external_status = (created.get("marker") or None) and str(created["marker"])[:128]
    ticket.external_synced_at = datetime.now(timezone.utc)
    ticketing.event(db, ticket, "external", f"Raised in {label(system)} as {ticket.external_ref}", "system")
    db.commit()
    return ticket


def sync_ticket(db: Session, ticket: Ticket, tracker) -> str:
    """Reconciles one linked ticket (see the module docstring). Returns aligned / pushed /
    pulled / unchanged. Raises ExternalTicketError on a remote failure."""
    marker, remote_status = tracker.fetch(ticket.external_id)
    now = datetime.now(timezone.utc)
    outcome = "unchanged"
    if _aligned(remote_status, ticket.status):
        outcome = "aligned"
    else:
        first = ticket.external_status is None
        moved = not first and ticket.external_status != marker
        if not moved:
            new_marker = tracker.push(ticket.external_id, ticket.status,
                                      note=f"Status set to {ticket.status.replace('_', ' ')} in the vulnerability platform ({ticket.ref}).")
            if new_marker is not None:
                marker = new_marker
                outcome = "pushed"
        if outcome != "pushed" and (moved or first) and remote_status and remote_status != "verified":
            ticketing.set_status(db, ticket, remote_status,
                                 comment=f"from {label(tracker.system)} {ticket.external_ref or ''}".strip(),
                                 actor=tracker.system)
            outcome = "pulled"
    ticket.external_status = (marker or None) and str(marker)[:128]
    ticket.external_synced_at = now
    return outcome


def sync_system(db: Session, system: str, tracker=None) -> dict:
    """Syncs every ticket linked to `system`. Never raises: failures are counted, the outcome
    is stored under the system's sync-state key and a failure is announced to Teams."""
    from app.settings_store import set_setting

    started = datetime.now(timezone.utc).isoformat()
    stats = {"tickets": 0, "aligned": 0, "pushed": 0, "pulled": 0, "unchanged": 0, "errors": 0}
    errors: list[str] = []
    own = tracker is None
    try:
        tracker = tracker or open_tracker(db, system)
    except ExternalTicketError as exc:
        state = {"status": "failed", "error": str(exc), "started_at": started,
                 "finished_at": datetime.now(timezone.utc).isoformat(), **stats}
        set_setting(db, SYNC_STATE_KEYS[system], state)
        _announce_failure(db, system, str(exc))
        return state
    try:
        tickets = (db.query(Ticket).filter(Ticket.external_system == system, Ticket.external_id.isnot(None))
                   .order_by(Ticket.external_synced_at.asc().nullsfirst()).limit(_MAX_PER_RUN).all())
        # One batched read for all linked records instead of one request per ticket.
        prefetch = getattr(tracker, "prefetch", None)
        if prefetch is not None and tickets:
            prefetch([t.external_id for t in tickets])
        for ticket in tickets:
            stats["tickets"] += 1
            try:
                stats[sync_ticket(db, ticket, tracker)] += 1
                db.commit()
            except ExternalTicketError as exc:
                db.rollback()
                stats["errors"] += 1
                if len(errors) < 20:
                    errors.append(f"{ticket.ref}: {exc}")
    finally:
        if own:
            tracker.close()
    state = {"status": "complete" if not stats["errors"] else "partial", "started_at": started,
             "finished_at": datetime.now(timezone.utc).isoformat(), "errors_detail": errors, **stats}
    set_setting(db, SYNC_STATE_KEYS[system], state)
    if stats["errors"]:
        _announce_failure(db, system, f"{stats['errors']} ticket(s) failed to sync. " + "; ".join(errors[:3]))
    return state


def _announce_failure(db: Session, system: str, detail: str) -> None:
    from app.notifications import teams

    teams.notify_sync_failure(db, f"{label(system)} tickets", detail)


def _due(db: Session, key: str, seconds: float) -> bool:
    from app.settings_store import get_setting_json

    state = get_setting_json(db, key)
    last = state.get("finished_at") if isinstance(state, dict) else None
    if not last:
        return True
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds() >= seconds
    except ValueError:
        return True


def sync_if_due(db: Session) -> dict:
    """Scheduler hook: syncs ServiceNow-linked tickets when its sync is enabled and due, and
    Jira-linked tickets when Jira is configured and its interval has passed. No-op (and no
    network call) when nothing is linked."""
    from app.integrations import servicenow as sn
    from app.settings_store import get_jira_config, get_jira_secret

    out: dict = {}
    linked = {s for (s,) in db.query(Ticket.external_system).filter(Ticket.external_id.isnot(None)).distinct().all()}
    if "servicenow" in linked:
        cfg = sn.get_settings(db)
        if cfg["enabled"] and _due(db, SYNC_STATE_KEYS["servicenow"], cfg["interval_minutes"] * 60):
            out["servicenow"] = sync_system(db, "servicenow")
    if "jira" in linked:
        jcfg = get_jira_config(db)
        if jcfg["jira_server"] and get_jira_secret(db) and _due(
                db, SYNC_STATE_KEYS["jira"], jcfg["jira_sync_interval_seconds"]):
            out["jira"] = sync_system(db, "jira")
    return out
