"""Scheduled threat-intel refresh: keep the public intel behind OPEN vulnerabilities current.

The feed caches (kev_entry, epss_cache, cve_enrichment) are otherwise refreshed only when a
vulnerability is scored - on upload, score_unscored or a manual reprioritize. Nothing would
rescore an existing open vulnerability when CISA adds its CVE to KEV or its EPSS jumps, so
a finding could sit at Medium for weeks after it started being exploited.

One run (run_intel_refresh), every intel_refresh_interval_hours (default 24, 0 = off) from the
scheduler or on demand from POST /api/intel/refresh. Every step is incremental, so the cost
follows what the feeds changed, not the size of the estate:

  1. CISA KEV - conditional GET (ETag / If-Modified-Since); a changed catalog is diffed against
     the mirror (added / removed / catalog fields updated).
  2. FIRST EPSS - at scale (epss_refresh_mode "auto" with >= epss_bulk_min_cves open CVEs, or
     "bulk") the daily bulk file, loaded once per model date; otherwise the API, 100 CVEs per
     request. Score history is kept for the CVEs in our data.
  3. NVD - the CVE API change feed from the stored watermark (only CVEs NVD modified since the
     last good pull), then a bounded per-CVE backfill of open CVEs that still have no record.
  4. Exploit sources - ExploitDB / Metasploit / nuclei by conditional GET and diff, VulnCheck
     KEV by its modified-since index between periodic full backups.
  5. Rescore only the open vulnerabilities carrying a CVE whose KEV status changed, whose EPSS
     moved by >= EPSS_MIN_CHANGE or crossed a public rating threshold, whose NVD CVSS changed, or whose
     exploit sources changed (pipeline.rescore_for_cves with open_only=True).
  6. Run the Teams watch at once, so a vulnerability that just became KEV-listed is announced
     now rather than at the next watch tick.

New CVEs do not wait for the daily run: enrich_new_cves() looks up just the CVEs a scan
brought that have no EPSS / NVD data yet and rescores their vulnerabilities. It runs in the
background right after an import (start_new_cve_enrichment) and on the integrations tick.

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
from app.cache import memo as _memo
from app.models.solution_status import RESOLVED
from app.models.threat_intel import CveEnrichment, EpssCache, ExploitRef, IntelFeedStatus, KevEntry
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import feed_status
from app.prioritization.scoring import EPSS_HIGH, EPSS_MEDIUM
from app.settings_store import get_float_setting, get_setting_json, set_setting

logger = logging.getLogger(__name__)

PROGRESS_KEY = "intel_refresh_progress"
# EPSS moves a little every day; only a move this large (or one across a rating threshold) is worth a
# rescore. Absolute, on the 0-1 probability scale.
EPSS_MIN_CHANGE = 0.05
FEEDS = (
    ("cisa_kev", "CISA KEV catalog", "Known exploited vulnerabilities - conditional GET, diffed against the mirror"),
    ("epss", "FIRST EPSS", "Exploit prediction score of every CVE on an open vulnerability (API or daily bulk file)"),
    ("epss_bulk", "FIRST EPSS bulk file", "Daily file of every scored CVE, loaded once per model date"),
    ("nvd", "NVD CVE API", "Change feed since the watermark, plus a bounded backfill of CVEs without a record"),
    ("exploit_refs", "Public exploit sources", "ExploitDB, Metasploit and nuclei - conditional GET, diffed"),
    ("vulncheck_kev", "VulnCheck KEV", "VulnCheck KEV - modified-since index between full backups (API token)"),
    ("new_cves", "New-CVE enrichment", "EPSS / NVD lookups for CVEs a scan just brought in"),
)
FEED_LABELS = {feed: label for feed, label, _ in FEEDS}

_run_lock = threading.Lock()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def epss_changed(before: float | None, after: float | None) -> bool:
    """True when an EPSS move is worth a rescore: at least EPSS_MIN_CHANGE, or across the
    Medium or High threshold in either direction. A CVE with no previous score counts from 0."""
    if after is None:
        return False
    old = before or 0.0
    return abs(after - old) >= EPSS_MIN_CHANGE - 1e-9 or any(
        (old >= threshold) != (after >= threshold) for threshold in (EPSS_MEDIUM, EPSS_HIGH)
    )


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
        if any((c or "").strip().upper() in cves for c in (cve_list or []))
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
    from app.prioritization.kev_client import FEED_ID, pending_rescore, refresh_kev_catalog

    started = _now()
    # Changes the scoring path's own KEV pull made since the last refresh: still to rescore.
    pending = pending_rescore(db)
    try:
        result = refresh_kev_catalog(db)
    except Exception as exc:  # noqa: BLE001 - the cached catalog stays (nothing was written)
        error = feed_status.describe_error(exc)
        logger.warning("Intel refresh: CISA KEV failed: %s", error)
        feed_status.record(db, FEED_ID, started=started, error=error)
        db.commit()
        return set()
    changed = (result.changed | pending) & cves
    result.record(db, started, cves_changed=len(changed))  # pending handed over: cleared
    db.commit()
    logger.info("Intel refresh: CISA KEV %d CVEs (%s; %d added, %d removed, %d updated; %d on open vulnerabilities)",
                result.total, "not modified" if result.not_modified else "downloaded", len(result.added),
                len(result.removed), len(result.updated), len(changed))
    return changed


def use_epss_bulk(db: Session, cve_count: int) -> bool:
    from app.settings_store import get_exploit_intel_config

    config = get_exploit_intel_config(db)
    mode = config.get("epss_refresh_mode", "auto")
    return mode == "bulk" or (mode == "auto" and cve_count >= config.get("epss_bulk_min_cves", 1000.0))


def _refresh_epss_bulk(db: Session, cves: set[str]) -> set[str] | None:
    """The daily bulk file. None when it failed (the caller falls back to the API)."""
    from app.prioritization.epss_client import BULK_FEED_ID, FEED_ID, refresh_epss_bulk

    started = _now()
    try:
        result = refresh_epss_bulk(db)
    except Exception as exc:  # noqa: BLE001 - the cache stays; the API is the fallback
        db.rollback()
        error = feed_status.describe_error(exc)
        logger.warning("Intel refresh: EPSS bulk file failed: %s", error)
        feed_status.record(db, BULK_FEED_ID, started=started, error=error)
        db.commit()
        return None
    changed = {cve for cve, (old, new) in result.tracked_scores.items() if cve in cves and epss_changed(old, new)}
    feed_status.record(
        db, BULK_FEED_ID, started=started, item_count=result.total, cves_changed=len(changed),
        watermark=result.score_date.isoformat() if result.score_date else None,
        etag=result.etag, last_modified=result.last_modified, details=result.details(),
    )
    feed_status.record(db, FEED_ID, started=started, item_count=len(result.tracked_scores),
                       cves_changed=len(changed), details={"mode": "bulk", **result.details()})
    db.commit()
    logger.info("Intel refresh: EPSS bulk %s (%d rows, model date %s), %d open CVE(s) moved enough to rescore",
                "not modified" if result.not_modified else "loaded", result.total, result.score_date, len(changed))
    return changed


def _refresh_epss(db: Session, cves: set[str]) -> set[str]:
    from app.prioritization.epss_client import FEED_ID, refresh_epss_scores

    fallback_note = None
    if use_epss_bulk(db, len(cves)):
        changed = _refresh_epss_bulk(db, cves)
        if changed is not None:
            return changed
        fallback_note = "bulk file failed, used the API"

    started = _now()
    ordered = sorted(cves)
    before = {}
    for start in range(0, len(ordered), 5000):
        chunk = ordered[start:start + 5000]
        before.update({row.cve_id: row.score for row in
                       db.query(EpssCache.cve_id, EpssCache.score).filter(EpssCache.cve_id.in_(chunk)).all()})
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
    if fallback_note:
        warning = f"{fallback_note}" + (f"; {warning}" if warning else "")
    feed_status.record(db, FEED_ID, started=started, warning=warning,
                       item_count=len(result.scores), cves_changed=len(changed),
                       details={"mode": "api", "batches": result.batches, "failed_batches": result.failed_batches,
                                "skipped_fresh": result.skipped_fresh, "skipped_miss": result.skipped_miss})
    db.commit()
    logger.info("Intel refresh: EPSS %d scores for %d CVEs, %d moved enough to rescore",
                len(result.scores), len(ordered), len(changed))
    return changed


def _refresh_nvd(db: Session, cves: set[str]) -> set[str]:
    from app.prioritization.nvd_client import FEED_ID, refresh_missing_cvss, sync_changes

    started = _now()
    try:
        sync = sync_changes(db, cves)
    except Exception as exc:  # noqa: BLE001 - nothing read; the watermark stays
        db.rollback()
        feed_status.record(db, FEED_ID, started=started, error=feed_status.describe_error(exc))
        db.commit()
        return set()
    # Backfill of tracked CVEs with no NVD record: per CVE for a handful, the paged catalog for
    # a large estate (resumed from where the previous run stopped).
    from app.prioritization import nvd_client

    previous = feed_status.get(db, FEED_ID)
    catalog_index = ((previous.details or {}).get("catalog_index") if previous is not None else None)
    catalog = None
    try:
        if catalog_index is not None or len(nvd_client.missing_tracked(db, cves)) >= nvd_client.CATALOG_BACKFILL_MIN:
            catalog = nvd_client.backfill_catalog(db, cves, start_index=int(catalog_index or 0))
        result = refresh_missing_cvss(db, sorted(cves)) if catalog is None or catalog.next_index is None \
            else nvd_client.NvdRefresh()
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        feed_status.record(db, FEED_ID, started=started, error=feed_status.describe_error(exc),
                           details={**sync.details(), "catalog_index": catalog_index})
        db.commit()
        return set()
    changed = {cve for cve, (old, new) in sync.scores.items() if cve in cves and new != old}
    changed |= {cve for cve, (old, new) in result.scores.items() if new is not None and new != old}
    if catalog is not None:
        changed |= {cve for cve, (_, new) in catalog.scores.items() if new is not None}
    details = {**sync.details(), "backfilled": result.fetched, "backfill_left": result.skipped,
               "backfill_errors": len(result.errors),
               **(catalog.details() if catalog is not None else {"catalog_index": None})}
    watermark = sync.watermark.isoformat(timespec="seconds") if sync.watermark else None
    if result.attempted and not result.fetched and not sync.updated and not (catalog and catalog.written):
        feed_status.record(db, FEED_ID, started=started, error=result.errors[0] if result.errors else "No NVD record fetched",
                           watermark=watermark if sync.mode == "incremental" else None, details=details)
        db.commit()
        return set()
    warnings = []
    # Work the per-run budget leaves for the next run is progress, not a problem: it goes in
    # details["note"] (shown as information), never in the warning that marks a run "partial".
    notes = []
    if not sync.complete:
        warnings.append(f"change feed stopped early ({sync.pages} page(s) read"
                        + (f"; {sync.errors[-1]}" if sync.errors else "") + "); the next run resumes from the watermark")
    if catalog is not None and catalog.next_index is not None:
        text = (f"NVD catalog backfill at record {catalog.next_index:,} of {catalog.total:,}"
                + (f" ({catalog.errors[-1]})" if catalog.errors else "") + "; the next run goes on from there")
        (warnings if catalog.errors else notes).append(text)
    if result.throttled:
        warnings.append(f"NVD throttled the backfill after {result.fetched} request(s); "
                        f"{result.skipped} CVE(s) left for the next run ({result.errors[-1]})")
    elif result.errors:
        warnings.append(f"{len(result.errors)} CVE(s) failed: {result.errors[-1]}"
                        + (f"; {result.skipped} CVE(s) left for the next run" if result.skipped else ""))
    elif result.skipped:
        notes.append(f"{result.skipped} CVE(s) still without CVSS wait for the next run (per-run NVD budget)")
    if notes:
        details["note"] = "; ".join(notes)
    feed_status.record(db, FEED_ID, started=started, warning="; ".join(warnings) or None,
                       item_count=sync.updated + result.fetched + (catalog.written if catalog else 0),
                       cves_changed=len(changed),
                       watermark=watermark, details=details)
    db.commit()
    logger.info("Intel refresh: NVD %s - %d changed record(s) read, %d tracked updated, %d backfilled, "
                "%d CVSS changed, %d left", sync.mode, sync.modified_total, sync.updated, result.fetched,
                len(changed), result.skipped)
    return changed


def _refresh_exploits(db: Session, cves: set[str]) -> tuple[set[str], set[str]]:
    """(open CVEs whose exploit sources changed, of those the VulnCheck-KEV ones)."""
    from app.prioritization import exploit_intel

    try:
        result = exploit_intel.refresh_exploit_refs(db)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        feed_status.record(db, exploit_intel.BULK_FEED_ID, started=_now(), error=feed_status.describe_error(exc))
        db.commit()
        return set(), set()
    changed = result.changed & cves
    vulncheck = set()
    if changed and result.vulncheck.get("status") == "ok":
        vulncheck = {r[0] for r in db.query(ExploitRef.cve_id).filter(
            ExploitRef.cve_id.in_(sorted(changed)), ExploitRef.in_vulncheck_kev.is_(True)).all()}
    return changed, vulncheck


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
            _set_progress(db, phase="NVD change feed and backfill")
            nvd = _refresh_nvd(db, cves)
            _set_progress(db, phase="Public exploit sources and VulnCheck KEV")
            exploits, vulncheck = _refresh_exploits(db, cves)

            changed = kev | epss | nvd | exploits
            per_feed = {"cisa_kev": kev, "epss": epss, "nvd": nvd, "exploit_refs": exploits,
                        "vulncheck_kev": vulncheck}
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
                "exploit_changed": len(exploits),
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
        "epss_bulk": db.query(EpssCache).count(),
        "nvd": db.query(CveEnrichment).filter(CveEnrichment.cvss_v3_score.isnot(None)).count(),
        "exploit_refs": db.query(ExploitRef).count(),
        "vulncheck_kev": db.query(ExploitRef).filter(ExploitRef.in_vulncheck_kev.is_(True)).count(),
        "new_cves": 0,
    }
    now = _now()
    feeds = []
    from app import connectivity

    # The connectivity sources are built once for the page (feed_context rebuilt all of them,
    # ~30 settings reads, for each of the seven feeds).
    try:
        by_id = {src.id: src for src in connectivity.sources(db)}
    except Exception:  # noqa: BLE001 - the status page must load whatever a setting holds
        by_id = {}

    def _where(feed: str) -> dict:
        from urllib.parse import urlsplit

        src = by_id.get(connectivity.FEED_SOURCE.get(feed))
        if src is None:
            return {}
        host = (urlsplit(src.test_url).hostname or "").lower()
        guard = connectivity.guard_note(host)
        return {"url": src.url, "host": host, "source_id": src.id,
                "retry_at": guard.get("retry_at") if guard else None,
                "guard_note": guard.get("note") if guard else None}

    for feed, label, description in FEEDS:
        row = rows.get(feed)
        try:
            where = _where(feed)
        except Exception:  # noqa: BLE001 - the status page must load whatever a setting holds
            where = {}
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
            "watermark": row.watermark if row else None,
            "details": row.details if row else None,
            "url": where.get("url"),
            "host": where.get("host"),
            "source_id": where.get("source_id"),
            "retry_at": where.get("retry_at"),
            "guard_note": where.get("guard_note"),
        })
    nxt = next_run_at(db)
    return {
        "offline": net_guard.offline(),
        "interval_hours": interval_hours(db),
        "next_run_at": nxt.isoformat() if nxt else None,
        "job": get_progress(db),
        "feeds": feeds,
    }


# ---------------------------------------------------------------------------
# New CVEs: intel at once, not at the next daily run
# ---------------------------------------------------------------------------

NEW_CVES_FEED = "new_cves"
_new_cve_lock = threading.Lock()


_WITHOUT_INTEL_SQL = (
    "FROM (SELECT DISTINCT upper(btrim(c)) AS cve_id FROM vulnerability_group g, "
    "unnest(g.cve_list) AS c WHERE g.solution_status IS DISTINCT FROM :resolved "
    "AND c IS NOT NULL AND btrim(c) <> '') t "
    "LEFT JOIN cve_enrichment e ON e.cve_id = t.cve_id "
    "LEFT JOIN epss_cache p ON p.cve_id = t.cve_id "
    "LEFT JOIN intel_miss m ON m.feed = 'epss' AND m.cve_id = t.cve_id "
    "AND m.checked_at > now() - interval '12 hours' "
    "WHERE t.cve_id LIKE 'CVE-%' AND (e.cve_id IS NULL OR (p.cve_id IS NULL AND m.cve_id IS NULL)) ")


def cves_without_intel(db: Session, limit: int = 20000) -> list[str]:
    """CVEs on open vulnerabilities that have no NVD record, or no EPSS score and no recent
    "EPSS has nothing" note. One set-based query, so it is cheap to run on every tick."""
    from sqlalchemy import text

    rows = db.execute(text("SELECT t.cve_id " + _WITHOUT_INTEL_SQL + "ORDER BY t.cve_id DESC LIMIT :limit"),
                      {"resolved": RESOLVED, "limit": limit}).all()
    return [r[0] for r in rows]


@_memo(namespaces=("data", "intel"), ttl=60)
def count_cves_without_intel(db: Session) -> int:
    """Polled by the new-CVE status card; cached until scans or intel change (60 s at most,
    since "EPSS has nothing" notes are not a cache-invalidating write)."""
    from sqlalchemy import text

    return int(db.execute(text("SELECT count(*) " + _WITHOUT_INTEL_SQL), {"resolved": RESOLVED}).scalar() or 0)


def new_cve_status(db: Session) -> dict:
    """GET /api/intel/new-cves/status: open CVEs still without intel, and the last pass."""
    from app.models.threat_intel import IntelFeedStatus

    row = db.get(IntelFeedStatus, NEW_CVES_FEED)
    failed = bool(row and row.last_error and row.last_attempt_at
                  and (row.last_success_at is None or row.last_attempt_at > row.last_success_at))
    return {
        "pending_cves": count_cves_without_intel(db),
        "running": _new_cve_lock.locked(),
        "refresh_running": _run_lock.locked(),
        "offline": net_guard.offline(),
        "last_run_at": row.last_attempt_at.isoformat() if row and row.last_attempt_at else None,
        "last_success_at": row.last_success_at.isoformat() if row and row.last_success_at else None,
        "last_result": None if row is None else ("failed" if failed else ("partial" if row.last_error else "ok")),
        "last_error": row.last_error if failed else None,
        "last_warning": row.last_error if row and not failed else None,
        "last_cves": row.item_count if row else 0,
        "last_cves_changed": row.cves_changed if row else 0,
        "last_details": (row.details or {}) if row else {},
        "last_note": ((row.details or {}).get("note") if row else None),
        "sync_all": sync_all_state(db),
    }


# ---------------------------------------------------------------------------
# Sync all: every prioritization source in one run, one result row per source
# ---------------------------------------------------------------------------

SYNC_ALL_KEY = "intel_sync_all"
_sync_all_lock = threading.Lock()
# A manual "Sync all" keeps looking up new CVEs pass after pass until none are left, NVD
# throttles, or this many passes ran (each pass is the per-run NVD budget).
SYNC_ALL_MAX_PASSES = 20

SYNC_ALL_SOURCES = (
    ("crowdstrike_hosts", "CrowdStrike hosts", "Sensor status, last seen and policy for each asset"),
    ("crowdstrike_cves", "CrowdStrike ExPRT", "ExPRT rating, exploit status and actors for scan CVEs"),
    ("cisa_kev", "CISA KEV", "Known exploited vulnerabilities"),
    ("epss", "EPSS", "Exploit prediction score"),
    ("nvd", "NVD", "CVSS and CVE details"),
    ("exploit_refs", "Public exploits", "ExploitDB, Metasploit and nuclei"),
    ("vulncheck_kev", "VulnCheck KEV", "VulnCheck known exploited list (API token)"),
    ("new_cves", "New CVE lookup", "EPSS and NVD for CVEs a scan just brought in"),
    ("rescore", "Rescore", "Open vulnerabilities whose intel changed"),
)


def sync_all_state(db: Session) -> dict | None:
    from app.settings_store import get_setting_json

    value = get_setting_json(db, SYNC_ALL_KEY)
    if not value:
        return None
    state = dict(value)
    if state.get("status") == "running" and not _sync_all_lock.locked():
        # The process that ran it is gone (restart): report it as stopped, not running forever.
        state["status"] = "failed"
        state["error"] = "Stopped before it finished (the backend restarted)"
    return state


def _save_sync_all(db: Session, state: dict) -> None:
    from app.settings_store import set_setting

    set_setting(db, SYNC_ALL_KEY, state)


def _source_rows(started_at: str) -> list[dict]:
    return [{"key": key, "label": label, "description": desc, "status": "pending",
             "message": None, "items": None, "finished_at": None} for key, label, desc in SYNC_ALL_SOURCES]


def is_sync_all_running() -> bool:
    return _sync_all_lock.locked()


def start_sync_all(session_factory: Callable[[], Session]) -> dict | None:
    """Starts Sync all on a background thread. None when one is already running."""
    if not _sync_all_lock.acquire(blocking=False):
        return None
    db = session_factory()
    try:
        started = _now().isoformat()
        state = {"status": "running", "started_at": started, "finished_at": None,
                 "phase": "Starting", "sources": _source_rows(started), "error": None}
        _save_sync_all(db, state)
    finally:
        db.close()

    def run() -> None:
        db2 = session_factory()
        try:
            run_sync_all(db2, session_factory, state)
        except Exception as exc:  # noqa: BLE001 - recorded on the state
            logger.exception("Sync all crashed")
            db2.rollback()
            state.update(status="failed", error=feed_status.describe_error(exc), finished_at=_now().isoformat())
            _save_sync_all(db2, state)
        finally:
            db2.close()
            _sync_all_lock.release()

    threading.Thread(target=run, name="intel-sync-all", daemon=True).start()
    return state


def _feed_row_result(db: Session, feed: str, since: datetime) -> tuple[str, str | None, int | None]:
    """(status, message, items) of one public feed after the refresh ran."""
    row = db.get(IntelFeedStatus, feed)
    if row is None or row.last_attempt_at is None or row.last_attempt_at < since:
        if feed == "vulncheck_kev":
            return "skipped", "No VulnCheck API token saved", None
        return "skipped", "Not run this time", None
    failed = row.last_success_at is None or row.last_success_at < row.last_attempt_at
    note = (row.details or {}).get("note") if isinstance(row.details, dict) else None
    if failed:
        return "failed", row.last_error or "Failed", row.item_count
    if row.last_error:
        return "warning", row.last_error, row.item_count
    return "success", note, row.item_count


def run_sync_all(db: Session, session_factory: Callable[[], Session] | None, state: dict) -> dict:
    """CrowdStrike (hosts, then ExPRT), then KEV / EPSS / NVD / exploit sources with a rescore,
    then the new-CVE lookup pass after pass. Every source gets a result row; one failing never
    stops the others. Results are cached in the usual tables; this state is what the console
    shows."""
    sources = {row["key"]: row for row in state["sources"]}

    def put(key: str, status_: str, message: str | None = None, items: int | None = None) -> None:
        row = sources[key]
        row.update(status=status_, message=(message or None) and str(message)[:400], items=items,
                   finished_at=_now().isoformat() if status_ not in ("pending", "running") else None)
        _save_sync_all(db, state)

    def phase(text: str, *keys: str) -> None:
        state["phase"] = text
        for key in keys:
            sources[key]["status"] = "running"
        _save_sync_all(db, state)

    # 1. CrowdStrike ------------------------------------------------------------------
    from app.settings_store import get_secret

    configured = bool(get_secret(db, "crowdstrike_client_id") and get_secret(db, "crowdstrike_client_secret"))
    if not configured:
        put("crowdstrike_hosts", "skipped", "CrowdStrike is not connected")
        put("crowdstrike_cves", "skipped", "CrowdStrike is not connected")
    else:
        from app.ingestion import crowdstrike_spotlight as spotlight
        from app.prioritization import crowdstrike_client as cs

        phase("CrowdStrike sensor hosts", "crowdstrike_hosts")
        try:
            hosts = spotlight.refresh_coverage(db) or {}
            if hosts.get("status") == "failed":
                put("crowdstrike_hosts", "failed", hosts.get("error"))
            else:
                put("crowdstrike_hosts", "success",
                    f"{hosts.get('sensor_hosts') or 0:,} sensor hosts, {hosts.get('assets_with_sensor') or 0:,} assets have a sensor",
                    hosts.get("sensor_hosts"))
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            put("crowdstrike_hosts", "failed", feed_status.describe_error(exc))
        phase("CrowdStrike ExPRT lookup", "crowdstrike_cves")
        try:
            result = cs.sync(db) or {}
            if result.get("status") == "failed":
                put("crowdstrike_cves", "failed", result.get("error"))
            else:
                notes = result.get("notes") or []
                put("crowdstrike_cves", "warning" if notes else "success",
                    "; ".join(str(n) for n in notes[:2]) if notes else
                    f"{result.get('looked_up', 0):,} CVEs looked up, {result.get('cves_written', 0):,} rated",
                    result.get("cves_written"))
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            put("crowdstrike_cves", "failed", feed_status.describe_error(exc))

    # 2. Public feeds and rescore ------------------------------------------------------
    public = ("cisa_kev", "epss", "nvd", "exploit_refs", "vulncheck_kev")
    if net_guard.offline():
        for key in public + ("new_cves",):
            put(key, "skipped", "Public threat intel is turned off on this installation")
        put("rescore", "skipped", "Nothing changed")
    else:
        since = _now()
        phase("KEV, EPSS, NVD and exploit sources", *public)
        refresh = run_intel_refresh(db, session_factory, trigger="sync_all")
        if refresh.get("status") == "skipped" and refresh.get("reason") == "already running":
            for key in public:
                put(key, "skipped", "A refresh was already running; its results show in the table below")
        else:
            for key in public:
                st, msg, items = _feed_row_result(db, key, since)
                if refresh.get("status") == "failed" and st == "skipped":
                    st, msg = "failed", refresh.get("error")
                put(key, st, msg, items)
        rescored = int(refresh.get("vulns_rescored") or 0)

        phase("New CVE lookup", "new_cves")
        passes, looked, left, throttled, error, new_changed = 0, 0, 0, False, None, 0
        if _new_cve_lock.acquire(timeout=600):
            try:
                while passes < SYNC_ALL_MAX_PASSES:
                    pending = cves_without_intel(db)
                    if not pending:
                        left = 0
                        break
                    passes += 1
                    out = enrich_new_cves(db, pending, session_factory=session_factory)
                    if out.get("status") == "failed":
                        error = out.get("error")
                        break
                    looked += int(out.get("cves") or 0)
                    left = int(out.get("nvd_left") or 0)
                    new_changed += int(out.get("cves_changed") or 0)
                    if out.get("nvd_throttled"):
                        throttled = True
                        break
                    if not left or not out.get("nvd_fetched"):
                        break
            finally:
                _new_cve_lock.release()
        else:
            error = "Another lookup was busy for 10 minutes"
        if error:
            put("new_cves", "failed", error, looked)
        elif throttled:
            put("new_cves", "warning", f"NVD throttled the lookup; {left:,} CVE(s) wait for the next pass", looked)
        elif left:
            put("new_cves", "success", f"{looked:,} CVE(s) looked up; {left:,} wait for the next pass", looked)
        else:
            put("new_cves", "success",
                f"{looked:,} CVE(s) looked up" if looked else "Every open CVE already has its intel", looked)
        parts = []
        if rescored:
            parts.append(f"{rescored:,} open vulnerabilit{'y' if rescored == 1 else 'ies'} rescored")
        if new_changed:
            parts.append(f"{new_changed:,} new CVE(s) scored with their intel")
        put("rescore", "success", "; ".join(parts) or "No score needed to change", rescored or None)

    rows = state["sources"]
    failed = sum(1 for r in rows if r["status"] == "failed")
    state.update(status="failed" if failed == len([r for r in rows if r["status"] != "skipped"]) and failed
                 else ("partial" if failed or any(r["status"] == "warning" for r in rows) else "complete"),
                 phase="Done", finished_at=_now().isoformat(),
                 counts={s: sum(1 for r in rows if r["status"] == s)
                         for s in ("success", "warning", "failed", "skipped")})
    _save_sync_all(db, state)
    return state


def enrich_new_cves(
    db: Session,
    cve_ids: list[str] | set[str] | None = None,
    session_factory: Callable[[], Session] | None = None,
    *,
    rescore: bool = True,
    max_nvd: int | None = None,
) -> dict:
    """EPSS, NVD and KEV for just the given CVEs (default: every open CVE still without
    intel), then a rescore of the open vulnerabilities whose CVEs got data. EPSS is one API
    request per 100 CVEs (or nothing, when the daily bulk file already covered them); NVD is
    per CVE, paced, at most max_nvd (default the per-run budget: 50 keyless, 500 keyed) - the
    rest are picked up by the next pass. KEV is the local mirror (refreshed if its TTL ran
    out). Never raises; records the "new_cves" status row."""
    if net_guard.offline():
        return {"status": "skipped", "reason": "offline"}
    from app.prioritization import epss_client, kev_client, nvd_client

    started = _now()
    wanted = sorted({c.strip().upper() for c in (cve_ids if cve_ids is not None else cves_without_intel(db))
                     if c and c.strip().upper().startswith("CVE-")})
    if not wanted:
        return {"status": "complete", "cves": 0}
    summary: dict = {"cves": len(wanted)}
    try:
        have_epss = set()
        have_nvd = set()
        for start in range(0, len(wanted), 5000):
            chunk = wanted[start:start + 5000]
            have_epss |= {r[0] for r in db.query(EpssCache.cve_id).filter(EpssCache.cve_id.in_(chunk)).all()}
            have_nvd |= {r[0] for r in db.query(CveEnrichment.cve_id).filter(CveEnrichment.cve_id.in_(chunk)).all()}
        need_epss = [c for c in wanted if c not in have_epss]
        need_nvd = [c for c in wanted if c not in have_nvd]
        epss = epss_client.get_epss_scores(db, need_epss) if need_epss else {}
        nvd = nvd_client.refresh_missing_cvss(
            db, need_nvd, max_fetch=max_nvd if max_nvd is not None else nvd_client.max_fetch_per_run(db),
        ) if need_nvd else nvd_client.NvdRefresh()
        kev = kev_client.get_kev_cve_set(db)
        changed = set(epss) | {c for c, (_, new) in nvd.scores.items() if new is not None} | (set(wanted) & kev)
        summary.update(epss_asked=len(need_epss), epss_found=len(epss), nvd_asked=len(need_nvd),
                       nvd_fetched=nvd.fetched, nvd_left=nvd.skipped, nvd_throttled=nvd.throttled,
                       kev_listed=sum(1 for c in wanted if c in kev), cves_changed=len(changed))
        keys = 0
        if rescore and changed:
            from app.prioritization import pipeline

            keys = pipeline.rescore_for_cves(db, changed, session_factory=session_factory, open_only=True,
                                             label="Scoring new CVEs with their threat intel", enrich=False)
        summary["dedup_keys_rescored"] = keys
        warning = None
        if nvd.throttled:
            warning = f"NVD throttled the lookup; {nvd.skipped} CVE(s) left for the next pass"
        elif nvd.skipped:
            summary["note"] = f"{nvd.skipped} CVE(s) wait for the next pass (per-run NVD budget)"
        feed_status.record(db, NEW_CVES_FEED, started=started, item_count=len(wanted),
                           cves_changed=len(changed), warning=warning, details=summary)
        db.commit()
        logger.info("New-CVE enrichment: %d CVE(s), %d EPSS, %d NVD, %d rescored key(s)",
                    len(wanted), len(epss), nvd.fetched, keys)
        return {"status": "complete", **summary}
    except Exception as exc:  # noqa: BLE001 - recorded, never raised
        logger.exception("New-CVE enrichment failed")
        db.rollback()
        feed_status.record(db, NEW_CVES_FEED, started=started, error=feed_status.describe_error(exc),
                           details=summary)
        db.commit()
        return {"status": "failed", "error": feed_status.describe_error(exc), **summary}


def enrich_new_cves_if_any(db: Session, session_factory: Callable[[], Session] | None = None) -> dict | None:
    """Scheduler step (integrations tick): enriches open CVEs still without intel, if any.
    Skipped while the daily refresh or another enrichment runs."""
    if net_guard.offline() or _run_lock.locked() or _new_cve_lock.locked():
        return None
    if not cves_without_intel(db, limit=1):
        return None
    with _new_cve_lock:
        return enrich_new_cves(db, session_factory=session_factory)


def pick_up_stragglers(db: Session, session_factory: Callable[[], Session] | None = None) -> dict | None:
    """Intel-loop step: open CVEs a pass missed - the pass after an import failed (NVD / EPSS
    down), ran out of its NVD budget, or never started because another pass held the lock -
    get their intel here, after the scheduled refresh had its turn. Same guards as the
    integrations step, so the two never run at once. Also rescores the open vulnerabilities
    whose KEV listing the scoring path's own catalog pull changed (kev_client.pending_rescore),
    instead of leaving them for the next daily refresh."""
    if not (net_guard.offline() or _run_lock.locked()):
        rescore_pending_kev(db, session_factory)
    return enrich_new_cves_if_any(db, session_factory=session_factory)


def rescore_pending_kev(db: Session, session_factory: Callable[[], Session] | None = None) -> int:
    """Rescores the open vulnerabilities carrying a CVE whose KEV membership changed in a pull
    no refresh has acted on yet, then forgets those CVEs. Returns dedup keys rescored."""
    from app.prioritization import kev_client, pipeline

    pending = kev_client.pending_rescore(db)
    if not pending:
        return 0
    keys = pipeline.rescore_for_cves(db, pending, session_factory=session_factory, open_only=True,
                                     label="Rescoring after a CISA KEV change", enrich=False)
    kev_client.clear_pending_rescore(db)
    db.commit()
    return keys


def start_new_cve_enrichment(session_factory: Callable[[], Session]) -> bool:
    """Background: enrich_new_cves for whatever an import just brought. Returns False when a
    pass is already running (it, or the next tick, picks the new CVEs up)."""
    if net_guard.offline() or not _new_cve_lock.acquire(blocking=False):
        return False

    def run() -> None:
        db = session_factory()
        try:
            enrich_new_cves(db, session_factory=session_factory)
        except Exception:  # noqa: BLE001
            logger.exception("New-CVE enrichment failed")
        finally:
            db.close()
            _new_cve_lock.release()

    threading.Thread(target=run, name="new-cve-intel", daemon=True).start()
    return True
