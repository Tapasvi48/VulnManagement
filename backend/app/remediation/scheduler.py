"""Background loops: the hourly deadline sweep and pulls, the integrations loop, the
threat-intel refresh loop, and two loops
for the email channel (poll the reply mailbox, sweep overdue tickets) that are no-ops unless
the email channel is active. Plain threading, no new dependency; each loop owns its DB
session and never lets one bad iteration kill the loop."""

import logging
import threading

from app.config import settings
from app.db.session import SessionLocal
from app.remediation.deadlines import sweep as sweep_deadlines
from app.remediation.ingest import run_ingest
from app.remediation.mailbox import get_mailbox_reader
from app.remediation.reminders import sweep_reminders

logger = logging.getLogger(__name__)
_stop = threading.Event()
_threads: list[threading.Thread] = []


def _loop(interval: int, work) -> None:
    while not _stop.wait(interval):
        db = SessionLocal()
        try:
            work(db)
        except Exception:  # noqa: BLE001
            logger.exception("Remediation background task failed")
        finally:
            db.close()


def _periodic(db) -> None:
    """Hourly: vendor follow-ups, then the Tenable.sc pull, CrowdStrike lookup of new scan
    CVEs, and the ServiceNow pull, each only when configured and due. Each step is independent."""
    from app.ingestion.tenable_sc import sync_if_due as tsc_sync_if_due
    from app.prioritization.crowdstrike_client import sync_if_due as cs_sync_if_due
    from app.remediation.exceptions import snow_sync_if_due

    # Tenable first so CVEs from a scan pulled this hour are looked up in CrowdStrike now.
    from app.prioritization.pipeline import score_unscored

    def score_missing(db) -> None:
        score_unscored(db, session_factory=SessionLocal)

    for step in (sweep_deadlines, tsc_sync_if_due, cs_sync_if_due, score_missing, snow_sync_if_due):
        try:
            step(db)
        except Exception:  # noqa: BLE001 - one failing step must not stop the others
            logger.exception("Scheduled step %s failed", getattr(step, "__name__", step))
            db.rollback()


# How often the integrations loop wakes. Each step decides for itself whether it is due
# (its own interval setting), so this is only the resolution of those intervals.
INTEGRATIONS_TICK_SECONDS = 300


def _integrations(db) -> None:
    """Every few minutes: Jira channel sync, ticket sync with ServiceNow / Jira, CrowdStrike
    Spotlight ingestion, the scanner API importers (Tenable.io, Qualys, Rapid7), intel for new
    CVEs and the Teams watch (KEV, criticals, SLA breaches) - each only when configured,
    enabled and due. Each step is independent."""
    from app.ingestion.crowdstrike_spotlight import coverage_if_due as cs_hosts_if_due
    from app.ingestion.crowdstrike_spotlight import ingest_if_due as cs_ingest_if_due
    from app.notifications.teams import watch as teams_watch
    from app.remediation.external_tickets import sync_if_due as tickets_sync_if_due
    from app.remediation.jira_sync import jira_sync_if_due
    from app.ingestion.importers.scheduler import importers_sync_if_due
    from app.prioritization.intel_refresh import enrich_new_cves_if_any

    def new_cve_intel(db) -> None:
        # Intel for CVEs an import just brought (EPSS / NVD lookups for those CVEs only).
        enrich_new_cves_if_any(db, session_factory=SessionLocal)

    for step in (jira_sync_if_due, tickets_sync_if_due, cs_hosts_if_due, cs_ingest_if_due, importers_sync_if_due,
                 new_cve_intel, teams_watch):
        try:
            step(db)
        except Exception:  # noqa: BLE001 - one failing step must not stop the others
            logger.exception("Integration step %s failed", getattr(step, "__name__", step))
            db.rollback()


# How often the threat-intel loop wakes to check whether the refresh is due. The refresh
# itself runs every intel_refresh_interval_hours (Exploitability settings, default 24 h).
INTEL_TICK_SECONDS = 600


def _intel_refresh(db) -> None:
    """Scheduled threat-intel refresh (CISA KEV, EPSS, NVD CVSS) and a rescore of the open
    vulnerabilities whose intel moved - see app/prioritization/intel_refresh.py - then the
    new-CVE stragglers and the vendor advisory sync (app/advisories/sync.py). Its own loop:
    a run can take several minutes (NVD's rate limit) and must not hold up the hourly or the
    integrations steps. Does nothing while PUBLIC_INTEL_OFFLINE is set."""
    from app import net_guard
    from app.advisories.sync import sync_if_due as advisories_sync_if_due
    from app.prioritization.intel_refresh import pick_up_stragglers, refresh_if_due

    if net_guard.offline():
        return

    def stragglers(db) -> None:
        # Open CVEs an earlier pass missed (it failed, ran out of NVD budget or was skipped).
        pick_up_stragglers(db, session_factory=SessionLocal)

    def advisories(db) -> None:
        # Vendor advisory sources (CSAF, OSV, GHSA, MSRC, RSS), each on its own interval.
        advisories_sync_if_due(db, session_factory=SessionLocal)

    for step in (lambda db: refresh_if_due(db, session_factory=SessionLocal), stragglers, advisories):
        try:
            step(db)
        except Exception:  # noqa: BLE001 - one failing step must not stop the others
            logger.exception("Intel step %s failed", getattr(step, "__name__", step))
            try:
                db.rollback()
            except Exception:  # noqa: BLE001 - a dead session: the loop opens a new one next tick
                pass


def _when_email_channel(work):
    """Wraps an email-channel loop body so it only runs while the effective remediation
    channel is "email". The channel is a runtime setting (Jira settings page, DB value over
    the REMEDIATION_CHANNEL env default), so it is checked on every tick: switching to Jira
    stops the reply polling and email reminders without a restart, and switching back to
    email resumes them."""

    def run(db) -> None:
        from app.settings_store import get_remediation_channel

        if get_remediation_channel(db) == "email":
            work(db)

    return run


def start_scheduler() -> None:
    _stop.clear()
    # Vendor follow-up and exception expiry run whatever the ticket channel is: they are
    # about the vulnerability's own deadline, not about the email reply loop. The integrations
    # loop likewise runs whatever the channel is (each step checks its own settings). The two
    # email loops always start but do nothing while another channel is active.
    specs = [
        (settings.remediation_sweep_interval_seconds, _periodic),
        (INTEGRATIONS_TICK_SECONDS, _integrations),
        (INTEL_TICK_SECONDS, _intel_refresh),
        (settings.remediation_ingest_interval_seconds,
         _when_email_channel(lambda db: run_ingest(db, get_mailbox_reader()))),
        (settings.remediation_sweep_interval_seconds, _when_email_channel(lambda db: sweep_reminders(db))),
    ]
    for interval, work in specs:
        thread = threading.Thread(target=_loop, args=(interval, work), daemon=True)
        _threads.append(thread)
        thread.start()
    logger.info("Remediation scheduler started (%d loops)", len(_threads))


def stop_scheduler() -> None:
    _stop.set()
    _threads.clear()
