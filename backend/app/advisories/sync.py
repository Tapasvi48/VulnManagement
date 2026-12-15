"""Advisory sync: run the source adapters, write and link what changed, record status.

run_source(db, source): one adapter run.
  * Reads the source's incremental state (watermarks, ETags) from its feed status row
    (intel_feed_status, feed "adv_<source>") and writes the new state back only when the run
    worked, so a failed run never moves a watermark.
  * Records are upserted as they come (an unchanged record is not rewritten), then linked to
    the estate: by CVE, and by vendor/product of scanned software (never by IP).
  * Effect on prioritisation (no weight changes): CVEs for which a revision adds or removes exploitation evidence
    are rescored (the exploited flag feeds the existing active-exploitation evidence tier, see
    exploit_intel.get_exploit_intel); CVEs of advisories for products in the estate that have
    no EPSS / NVD data yet go through enrich_new_cves, so they are scored the moment a scan
    finds them.
sync_all / sync_if_due: every enabled source, each on its own interval (scheduler: intel loop).
"""

from __future__ import annotations

import copy
import logging
import threading
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app import net_guard
from app.advisories import config as adv_config
from app.advisories import store
from app.advisories.sources import crowdstrike, csaf, ghsa, msrc, osv, rss
from app.advisories.sources.base import SourceContext, SourceRun
from app.prioritization import feed_status
from app.settings_store import get_setting_json, set_setting

logger = logging.getLogger(__name__)

ADAPTERS = {"csaf": csaf, "osv": osv, "ghsa": ghsa, "msrc": msrc, "rss": rss, "crowdstrike": crowdstrike}


def _needs_network(source: str) -> bool:
    return getattr(ADAPTERS[source], "NEEDS_NETWORK", True)
PROGRESS_KEY = "advisory_sync_progress"
MAX_ENRICH = 500
_lock = threading.Lock()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def feed_id(source: str) -> str:
    return ADAPTERS[source].FEED_ID


def get_progress(db: Session) -> dict | None:
    value = get_setting_json(db, PROGRESS_KEY)
    return dict(value) if isinstance(value, dict) else None


def _set_progress(db: Session, **values) -> None:
    current = get_progress(db) or {}
    current.update(values, updated_at=_now().isoformat())
    set_setting(db, PROGRESS_KEY, current)
    db.commit()


def is_running(db: Session) -> bool:
    progress = get_progress(db) or {}
    if progress.get("status") == "running" and not _lock.locked():
        # A run left "running" by a stopped process: stale after an hour.
        updated = progress.get("updated_at")
        try:
            if updated and datetime.fromisoformat(updated) < _now() - timedelta(hours=1):
                return False
        except ValueError:
            return False
    return _lock.locked() or progress.get("status") == "running"


def start_job(db: Session, sources: list[str], trigger: str) -> dict:
    set_setting(db, PROGRESS_KEY, {"status": "running", "trigger": trigger, "sources": sources, "phase": "Queued",
                                   "started_at": _now().isoformat(), "finished_at": None, "error": None,
                                   "summary": None, "updated_at": _now().isoformat()})
    db.commit()
    return get_progress(db) or {}


def _enrich_estate_cves(db: Session, advisory_ids: list, estate_keys: set[str],
                        session_factory: Callable[[], Session] | None) -> dict | None:
    """New CVEs in advisories for products in the estate get EPSS / NVD / KEV now."""
    if not advisory_ids or net_guard.offline():
        return None
    rows = db.execute(text(
        "SELECT DISTINCT c FROM advisory a, unnest(a.cves) c "
        "WHERE a.id = ANY(:ids) AND (a.product_keys && CAST(:keys AS varchar[]) "
        "OR EXISTS (SELECT 1 FROM advisory_vulnerability av WHERE av.advisory_id = a.id)) "
        "AND NOT EXISTS (SELECT 1 FROM cve_enrichment e WHERE e.cve_id = c) "
        "ORDER BY c DESC LIMIT :limit"),
        {"ids": list(advisory_ids), "keys": sorted(estate_keys), "limit": MAX_ENRICH}).all()
    cves = [r[0] for r in rows]
    if not cves:
        return None
    from app.prioritization import intel_refresh

    return intel_refresh.enrich_new_cves(db, cves, session_factory=session_factory)


def run_source(db: Session, source: str, *, session_factory: Callable[[], Session] | None = None) -> dict:
    """One run of one adapter. Never raises; returns a summary and records the status row."""
    module = ADAPTERS[source]
    started = _now()
    if net_guard.offline() and _needs_network(source):
        return {"source": source, "status": "skipped", "reason": "offline"}
    cfg = adv_config.source_config(db, source)
    previous = feed_status.get(db, module.FEED_ID)
    state = dict((previous.details or {}).get("state") or {}) if previous is not None else {}
    totals = store.UpsertResult()
    estate = store.estate_products(db)
    # Persist the remaining work in the same transaction as each imported batch.
    # On retry the adapter may return 304 or only unchanged records.
    pending_key = f"advisory_pending_{source}_state"
    pending = get_setting_json(db, pending_key) or {}
    pending_ids = {uuid.UUID(value) for value in pending.get("ids", [])}
    pending_cves = set(pending.get("cves", []))

    def emit(records):
        result = store.upsert(db, records)
        if result.changed:
            pending_ids.update(result.changed)
            pending_cves.update(result.rescore_cves)
            set_setting(db, pending_key, {"ids": sorted(map(str, pending_ids)), "cves": sorted(pending_cves)})
        totals.merge(result)

    ctx = SourceContext(db=db, config=cfg, state=copy.deepcopy(state), emit=emit, estate=estate)
    try:
        run: SourceRun = module.sync(ctx, adv_config.github_token(db)) if source == "ghsa" else module.sync(ctx)
    except Exception as exc:  # noqa: BLE001 - recorded; the cached advisories stay
        db.rollback()
        error = feed_status.describe_error(exc)
        logger.warning("Advisory sync %s failed: %s", source, error)
        feed_status.record(db, module.FEED_ID, started=started, error=error)
        db.commit()
        return {"source": source, "status": "failed", "error": error}

    links = {"cve": 0, "product": 0}
    enrich = None
    rescored = 0
    processing_error = None
    try:
        links = store.link(db, list(pending_ids), index=estate)
        db.commit()
        if pending_cves:
            from app.prioritization import pipeline

            rescored = pipeline.rescore_for_cves(
                db, pending_cves, session_factory=session_factory, open_only=True,
                label="Rescoring after a vendor advisory", enrich=False,
            )
        enrich = _enrich_estate_cves(db, list(pending_ids), set(estate), session_factory)
        if enrich and enrich.get("status") == "failed":
            raise RuntimeError(enrich.get("error") or "Advisory enrichment failed")
        if pending_ids or pending_cves:
            set_setting(db, pending_key, {})
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        run.error("linking or rescoring", exc)
        processing_error = run.errors[-1]

    failed = processing_error is not None or (
        bool(run.errors) and run.documents == 0 and not run.not_modified and not totals.changed
    )
    summary = {
        "source": source, "documents": run.documents, "created": len(totals.created), "updated": len(totals.updated),
        "unchanged": totals.unchanged, "linked_by_cve": links["cve"], "linked_by_product": links["product"],
        "removed_exploited_cves": sorted(totals.removed_exploited_cves)[:50],
        "dedup_keys_rescored": rescored,
        "newly_exploited_cves": sorted(totals.newly_exploited_cves)[:50], "requests": run.requests,
        "not_modified": run.not_modified, "errors": run.errors[:20],
        "enriched_cves": (enrich or {}).get("cves", 0) if isinstance(enrich, dict) else 0,
    }
    details = {"state": run.state if not failed else state, "last": summary, **run.details}
    if failed:
        feed_status.record(db, module.FEED_ID, started=started, error=processing_error or run.errors[0], details=details)
        status = "failed"
    else:
        warning = (f"{len(run.errors)} problem(s): " + "; ".join(run.errors[:3])) if run.errors else None
        feed_status.record(db, module.FEED_ID, started=started, warning=warning, item_count=run.documents,
                           cves_changed=len(pending_cves), watermark=run.watermark, details=details)
        status = "complete"
    db.commit()
    logger.info("Advisory sync %s: %d read, %d new, %d changed, %d unchanged, links %s",
                source, run.documents, len(totals.created), len(totals.updated), totals.unchanged, links)
    out = {"status": status, **summary}
    if failed:
        out["error"] = processing_error or run.errors[0]
    return out


def _configured(source: str, config: dict) -> bool:
    if source == "rss":
        return bool(config.get("feeds"))
    if source == "csaf":
        return any(p.get("enabled") and p.get("metadata_url") for p in config.get("providers", []))
    return True


def enabled_sources(db: Session) -> list[str]:
    if not adv_config.master_enabled(db):
        return []
    cfg = adv_config.get_config(db)
    return [s for s in ADAPTERS if cfg[s].get("enabled") and _configured(s, cfg[s])]


def sync_all(db: Session, sources: list[str] | None = None, *, trigger: str = "manual",
             session_factory: Callable[[], Session] | None = None) -> dict:
    if not _lock.acquire(blocking=False):
        return {"status": "skipped", "reason": "already running"}
    try:
        wanted = sources or enabled_sources(db)
        progress = get_progress(db) or {}
        if progress.get("status") != "running" or trigger == "scheduled":
            start_job(db, wanted, trigger)
        results = {}
        for source in wanted:
            _set_progress(db, phase=f"{ADAPTERS[source].LABEL}")
            results[source] = run_source(db, source, session_factory=session_factory)
        failed = [s for s, r in results.items() if r.get("status") == "failed"]
        status = "failed" if failed and len(failed) == len(results) else "complete"
        _set_progress(db, status=status,
                      phase="Done", finished_at=_now().isoformat(), summary=results,
                      error=("; ".join(f"{s}: {results[s].get('error')}" for s in failed) or None))
        return {"status": status, "results": results}
    except Exception as exc:  # noqa: BLE001
        logger.exception("Advisory sync failed")
        db.rollback()
        _set_progress(db, status="failed", phase="Failed", finished_at=_now().isoformat(),
                      error=feed_status.describe_error(exc))
        return {"status": "failed", "error": feed_status.describe_error(exc)}
    finally:
        _lock.release()


def run_job(session_factory: Callable[[], Session], sources: list[str] | None, trigger: str = "manual") -> None:
    db = session_factory()
    try:
        sync_all(db, sources, trigger=trigger, session_factory=session_factory)
    finally:
        db.close()


def due_sources(db: Session) -> list[str]:
    if not adv_config.master_enabled(db):
        return []
    cfg = adv_config.get_config(db)
    now = _now()
    due = []
    for source, module in ADAPTERS.items():
        sc = cfg[source]
        hours = float(sc.get("interval_hours") or 0)
        if not sc.get("enabled") or hours <= 0 or not _configured(source, sc):
            continue
        row = feed_status.get(db, module.FEED_ID)
        last = row.last_attempt_at if row is not None else None
        if last is None or last + timedelta(hours=hours) <= now:
            due.append(source)
    return due


def sync_if_due(db: Session, session_factory: Callable[[], Session] | None = None) -> dict | None:
    """Scheduler step (intel loop): each enabled source when its interval has passed."""
    if is_running(db):
        return None
    due = [s for s in due_sources(db) if not (net_guard.offline() and _needs_network(s))]
    if not due:
        return None
    return sync_all(db, due, trigger="scheduled", session_factory=session_factory)


def status(db: Session) -> dict:
    cfg = adv_config.get_config(db)
    sources = []
    for source, module in ADAPTERS.items():
        row = feed_status.get(db, module.FEED_ID)
        sc = cfg[source]
        details = (row.details or {}) if row is not None else {}
        nxt = None
        configured = _configured(source, sc)
        if (configured and sc.get("enabled") and float(sc.get("interval_hours") or 0) > 0
                and adv_config.master_enabled(db) and not (net_guard.offline() and _needs_network(source))):
            nxt = ((row.last_attempt_at + timedelta(hours=float(sc["interval_hours"])))
                   if row is not None and row.last_attempt_at else _now()).isoformat()
        sources.append({
            "source": source, "feed": module.FEED_ID, "label": module.LABEL, "configured": configured,
            "needs_network": _needs_network(source),
            "enabled": bool(sc.get("enabled")), "interval_hours": float(sc.get("interval_hours") or 0),
            "last_attempt_at": row.last_attempt_at.isoformat() if row is not None and row.last_attempt_at else None,
            "last_success_at": row.last_success_at.isoformat() if row is not None and row.last_success_at else None,
            "last_error": row.last_error if row is not None else None,
            "ok": bool(row is not None and row.last_success_at and (not row.last_attempt_at or row.last_success_at >= row.last_attempt_at)),
            "item_count": row.item_count if row is not None else 0,
            "watermark": row.watermark if row is not None else None,
            "duration_seconds": row.duration_seconds if row is not None else None,
            "next_run_at": nxt,
            "last": details.get("last"),
            "advisories": db.execute(text("SELECT count(*) FROM advisory WHERE source = :s"), {"s": source}).scalar() or 0,
        })
    return {"offline": net_guard.offline(), "master_enabled": adv_config.master_enabled(db),
            "job": get_progress(db), "sources": sources,
            "github_token": adv_config.github_token_status(db)}
