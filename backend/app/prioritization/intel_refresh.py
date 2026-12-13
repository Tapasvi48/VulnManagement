"""Scheduled threat-intel refresh: keep the public intel behind OPEN vulnerabilities current.

The feed caches (kev_entry, epss_cache, cve_enrichment) are otherwise refreshed only when a
vulnerability is scored - on upload, score_unscored or a manual reprioritize. Nothing would
rescore an existing open vulnerability when CISA adds its CVE to KEV or its EPSS jumps, so
a finding could sit at Medium for weeks after it started being exploited.

One run (run_intel_refresh), every intel_refresh_interval_hours (default 24, 0 = off) from the
scheduler or on demand from POST /api/intel/refresh:

  1. CISA KEV - pull the whole catalog now (TTL ignored) and sync the mirror.
  2. FIRST EPSS - re-fetch the score of every CVE on an open vulnerability, 100 per request.
  3. NVD CVSS - fetch CVEs on open vulnerabilities that still have no CVSS, paced to NVD's rate
     limit (more per run with an API key); the rest wait for the next run.
  4. Rescore only the open vulnerabilities carrying a CVE whose KEV status changed, whose EPSS
     moved by >= EPSS_MIN_CHANGE or crossed scoring.EPSS_HIGH, or whose NVD CVSS changed
     (pipeline.rescore_for_cves with open_only=True - resolved findings are not rewritten).
  5. Run the Teams watch at once, so a vulnerability that just became KEV-listed is announced
     now rather than at the next watch tick.

Each feed gets a status row (intel_feed_status): last attempt, last success, error text, item
count, CVEs changed and vulnerabilities rescored. A failing feed keeps its cached data and does
not stop the others. With PUBLIC_INTEL_OFFLINE set the run does nothing at all.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app import net_guard
from app.models.solution_status import RESOLVED
from app.models.threat_intel import CveEnrichment, EpssCache, IntelFeedStatus, KevEntry
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import feed_status
from app.prioritization.scoring import EPSS_HIGH
from app.settings_store import get_float_setting, get_setting_json, set_setting

logger = logging.getLogger(__name__)

PROGRESS_KEY = "intel_refresh_progress"
# EPSS moves a little every day; only a move this large (or one across EPSS_HIGH) is worth a
# rescore. Absolute, on the 0-1 probability scale.
EPSS_MIN_CHANGE = 0.05
FEEDS = (
    ("cisa_kev", "CISA KEV catalog", "Known exploited vulnerabilities (whole catalog)"),
    ("epss", "FIRST EPSS", "Exploit prediction score of every CVE on an open vulnerability"),
    ("nvd", "NVD CVSS", "CVSS base score for CVEs that still have none"),
)
FEED_LABELS = {feed: label for feed, label, _ in FEEDS}

_run_lock = threading.Lock()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def epss_changed(before: float | None, after: float | None) -> bool:
    """True when an EPSS move is worth a rescore: at least EPSS_MIN_CHANGE, or across the
    EPSS_HIGH line in either direction. A CVE with no previous score counts from 0."""
    if after is None:
        return False
    old = before or 0.0
    return abs(after - old) >= EPSS_MIN_CHANGE - 1e-9 or (old >= EPSS_HIGH) != (after >= EPSS_HIGH)


def _open_query(db: Session):
    return db.query(VulnerabilityGroup).filter(VulnerabilityGroup.solution_status != RESOLVED)


def open_cves(db: Session) -> set[str]:
    """Every CVE on a vulnerability that is not resolved."""
    cves: set[str] = set()
    for (cve_list,) in _open_query(db).with_entities(VulnerabilityGroup.cve_list).all():
        cves.update((c or "").strip().upper() for c in (cve_list or []) if (c or "").strip())
    return cves


def _open_groups_with(db: Session, cves: set[str]) -> int:
    if not cves:
        return 0
    return sum(
        1 for (cve_list,) in _open_query(db).with_entities(VulnerabilityGroup.cve_list).all()
        if any((c or "").upper() in cves for c in (cve_list or []))
    )


# ---------------------------------------------------------------------------
# Job progress (polled by the console, like the reprioritize job)
# ---------------------------------------------------------------------------


def get_progress(db: Session) -> dict | None:
    value = get_setting_json(db, PROGRESS_KEY)
    return dict(value) if isinstance(value, dict) else None


def _set_progress(db: Session, **values) -> dict:
    current = get_progress(db) or {}
    current.update(values)
    current["updated_at"] = _now().isoformat()
    set_setting(db, PROGRESS_KEY, current)
    return current


def is_running(db: Session) -> bool:
    progress = get_progress(db)
    return bool(progress and progress.get("status") == "running") or _run_lock.locked()


def start_job(db: Session, trigger: str) -> dict:
    """Marks a run as started (status running) before the background task picks it up, so a
    poll straight after POST /api/intel/refresh already sees it."""
    set_setting(db, PROGRESS_KEY, {
        "status": "running", "trigger": trigger, "phase": "Queued", "started_at": _now().isoformat(),
        "finished_at": None, "error": None, "summary": None, "updated_at": _now().isoformat(),
    })
    return get_progress(db) or {}


# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------


def _refresh_kev(db: Session, cves: set[str]) -> set[str]:
    from app.prioritization.kev_client import FEED_ID, refresh_kev_catalog

    started = _now()
    try:
        result = refresh_kev_catalog(db)
    except Exception as exc:  # noqa: BLE001 - the cached catalog stays (nothing was written)
        error = feed_status.describe_error(exc)
        logger.warning("Intel refresh: CISA KEV failed: %s", error)
        feed_status.record(db, FEED_ID, started=started, error=error)
        db.commit()
        return set()
    changed = result.changed & cves
    feed_status.record(db, FEED_ID, started=started, item_count=result.total, cves_changed=len(changed))
    db.commit()
    logger.info("Intel refresh: CISA KEV %d CVEs (%d added, %d removed; %d on open vulnerabilities)",
                result.total, len(result.added), len(result.removed), len(changed))
    return changed


def _refresh_epss(db: Session, cves: set[str]) -> set[str]:
    from app.prioritization.epss_client import FEED_ID, refresh_epss_scores

    started = _now()
    ordered = sorted(cves)
    before = {
        row.cve_id: row.score
        for row in db.query(EpssCache.cve_id, EpssCache.score).filter(EpssCache.cve_id.in_(ordered)).all()
    } if ordered else {}
    try:
        result = refresh_epss_scores(db, ordered)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        feed_status.record(db, FEED_ID, started=started, error=feed_status.describe_error(exc))
        db.commit()
        return set()
    changed = {cve for cve, (score, _) in result.scores.items() if epss_changed(before.get(cve), score)}
    if result.batches and result.failed_batches == result.batches:
        feed_status.record(db, FEED_ID, started=started, error=result.errors[0])
        db.commit()
        return set()
    warning = (
        f"{result.failed_batches} of {result.batches} batches failed: {result.errors[0]}"
        if result.failed_batches else None
    )
    feed_status.record(db, FEED_ID, started=started, warning=warning,
                       item_count=len(result.scores), cves_changed=len(changed))
    db.commit()
    logger.info("Intel refresh: EPSS %d scores for %d CVEs, %d moved enough to rescore",
                len(result.scores), len(ordered), len(changed))
    return changed


def _refresh_nvd(db: Session, cves: set[str]) -> set[str]:
    from app.prioritization.nvd_client import refresh_missing_cvss

    started = _now()
    try:
        result = refresh_missing_cvss(db, sorted(cves))
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        feed_status.record(db, "nvd", started=started, error=feed_status.describe_error(exc))
        db.commit()
        return set()
    changed = {cve for cve, (old, new) in result.scores.items() if new is not None and new != old}
    if result.attempted and not result.fetched:
        feed_status.record(db, "nvd", started=started, error=result.errors[0] if result.errors else "No NVD record fetched")
        db.commit()
        return set()
    warning = None
    if result.throttled:
        warning = (f"NVD throttled the refresh after {result.fetched} request(s); "
                   f"{result.skipped} CVE(s) left for the next run ({result.errors[-1]})")
    elif result.errors:
        warning = f"{len(result.errors)} CVE(s) failed: {result.errors[-1]}"
        if result.skipped:
            warning += f"; {result.skipped} CVE(s) left for the next run"
    elif result.skipped:
        warning = f"{result.skipped} CVE(s) still without CVSS are left for the next run (NVD rate limit)"
    feed_status.record(db, "nvd", started=started, warning=warning,
                       item_count=result.fetched, cves_changed=len(changed))
    db.commit()
    logger.info("Intel refresh: NVD fetched %d CVE(s), %d CVSS changed, %d left", result.fetched,
                len(changed), result.skipped)
    return changed


def run_intel_refresh(
    db: Session,
    session_factory: Callable[[], Session] | None = None,
    *,
    trigger: str = "scheduled",
) -> dict:
    """One refresh of KEV, EPSS and NVD CVSS for the open estate, then a rescore of what moved.
    Returns the summary (also stored on the job's progress record). session_factory, when
    given, lets the rescore run on parallel workers; without it the rescore is sequential on
    `db` (tests, small estates)."""
    if net_guard.offline():
        logger.info("Intel refresh skipped: public intel is offline (PUBLIC_INTEL_OFFLINE)")
        return {"status": "skipped", "reason": "offline"}
    if not _run_lock.acquire(blocking=False):
        return {"status": "skipped", "reason": "already running"}
    try:
        progress = get_progress(db) or {}
        if progress.get("status") != "running":
            start_job(db, trigger)
        try:
            cves = open_cves(db)
            _set_progress(db, phase="CISA KEV catalog", open_cves=len(cves))
            kev = _refresh_kev(db, cves)
            _set_progress(db, phase=f"EPSS for {len(cves)} CVE(s)")
            epss = _refresh_epss(db, cves)
            _set_progress(db, phase="NVD CVSS for CVEs without a score")
            nvd = _refresh_nvd(db, cves)

            changed = kev | epss | nvd
            per_feed = {"cisa_kev": kev, "epss": epss, "nvd": nvd}
            vulns = _open_groups_with(db, changed)
            _set_progress(db, phase=f"Rescoring {vulns} open vulnerabilit{'y' if vulns == 1 else 'ies'}")
            from app.prioritization import pipeline

            keys = 0
            if changed:
                keys = pipeline.rescore_for_cves(
                    db, changed, session_factory=session_factory, open_only=True,
                    label="Rescoring after threat-intel refresh", enrich=False,
                )
            for feed, feed_cves in per_feed.items():
                db.query(IntelFeedStatus).filter(IntelFeedStatus.feed == feed).update(
                    {"vulns_rescored": _open_groups_with(db, feed_cves)}, synchronize_session=False
                )
            db.commit()

            announced = None
            if vulns:
                try:
                    from app.notifications import teams

                    announced = teams.watch(db, force=True)
                except Exception:  # noqa: BLE001 - a notification problem never fails the refresh
                    logger.exception("Teams watch after the intel refresh failed")
                    db.rollback()

            summary = {
                "open_cves": len(cves),
                "kev_changed": sorted(kev),
                "epss_changed": len(epss),
                "nvd_changed": len(nvd),
                "cves_changed": len(changed),
                "vulns_rescored": vulns,
                "dedup_keys_rescored": keys,
                "teams": announced,
            }
            _set_progress(db, status="complete", phase="Done", finished_at=_now().isoformat(),
                          summary=summary, error=None)
            logger.info("Intel refresh done: %d CVE(s) changed, %d open vulnerabilit(ies) rescored",
                        len(changed), vulns)
            return {"status": "complete", **summary}
        except Exception as exc:  # noqa: BLE001 - recorded on the job for the console
            logger.exception("Intel refresh failed")
            db.rollback()
            _set_progress(db, status="failed", phase="Failed", finished_at=_now().isoformat(),
                          error=feed_status.describe_error(exc))
            return {"status": "failed", "error": feed_status.describe_error(exc)}
    finally:
        _run_lock.release()


def run_job(session_factory: Callable[[], Session], trigger: str = "manual") -> None:
    """Background-task entry point (POST /api/intel/refresh): own session, parallel rescore."""
    db = session_factory()
    try:
        run_intel_refresh(db, session_factory, trigger=trigger)
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Schedule
# ---------------------------------------------------------------------------


def interval_hours(db: Session) -> float:
    return get_float_setting(db, "intel_refresh_interval_hours")


def next_run_at(db: Session) -> datetime | None:
    """When the scheduler will next run the refresh: the last run's start + the interval
    (now, if it never ran). None when the schedule is off or public intel is offline."""
    hours = interval_hours(db)
    if hours <= 0 or net_guard.offline():
        return None
    progress = get_progress(db) or {}
    try:
        last = datetime.fromisoformat(progress["started_at"]) if progress.get("started_at") else None
    except (TypeError, ValueError):
        last = None
    if last is None:
        return _now()
    return last + timedelta(hours=hours)


def refresh_if_due(db: Session, session_factory: Callable[[], Session] | None = None) -> dict | None:
    """Scheduler step: runs the refresh when the interval has passed. No-op when offline, when
    the interval is 0 or while a run (manual or scheduled) is still going."""
    if net_guard.offline() or interval_hours(db) <= 0 or is_running(db):
        return None
    due = next_run_at(db)
    if due is None or due > _now():
        return None
    return run_intel_refresh(db, session_factory, trigger="scheduled")


def status(db: Session) -> dict:
    """Feed rows + job + schedule, for GET /api/intel/status."""
    rows = {row.feed: row for row in db.query(IntelFeedStatus).all()}
    counts = {
        "cisa_kev": db.query(KevEntry).count(),
        "epss": db.query(EpssCache).count(),
        "nvd": db.query(CveEnrichment).filter(CveEnrichment.cvss_v3_score.isnot(None)).count(),
    }
    now = _now()
    feeds = []
    for feed, label, description in FEEDS:
        row = rows.get(feed)
        success = row.last_success_at if row else None
        feeds.append({
            "feed": feed,
            "label": label,
            "description": description,
            "last_attempt_at": row.last_attempt_at.isoformat() if row and row.last_attempt_at else None,
            "last_success_at": success.isoformat() if success else None,
            "age_hours": round((now - success).total_seconds() / 3600, 2) if success else None,
            "last_error": row.last_error if row else None,
            "ok": bool(row and row.last_success_at and (not row.last_attempt_at or row.last_success_at >= row.last_attempt_at)),
            "item_count": row.item_count if row else 0,
            "cached_count": counts[feed],
            "cves_changed": row.cves_changed if row else 0,
            "vulns_rescored": row.vulns_rescored if row else 0,
            "duration_seconds": row.duration_seconds if row else None,
        })
    nxt = next_run_at(db)
    return {
        "offline": net_guard.offline(),
        "interval_hours": interval_hours(db),
        "next_run_at": nxt.isoformat() if nxt else None,
        "job": get_progress(db),
        "feeds": feeds,
    }
