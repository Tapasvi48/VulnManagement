"""One-off: first seen / last seen recomputed from the scan data for data imported before they
were (migration 0063_tsc). Safe to run more than once; each step only writes what changes.

  1. raw_finding.first_discovered_at / last_observed_at from the "First Discovered" / "Last
     Observed" text already kept in raw_row (CSV / Excel exports), in id-ordered batches;
  2. host_scan times of CSV / Excel hosts that were dated by the upload: the host's latest
     Last Observed in that scan;
  3. scan_import.scan_timestamp where missing: the scan's latest host time;
  4. per LOB, under its heavy-job lock: the per-host replay (vuln_host_state first / last seen
     from the scanner's dates and scan times) and the vulnerabilities' first_seen_at /
     last_seen_at, host counts and open / closed state (lifecycle.refresh_lob);
  5. host_asset.first_seen_at / last_seen_at from its host_scan rows (or, for assets scanned
     before host_scan existed, from the scans of its findings).

Run with scripts/backfill_scan_dates.py while no import is running (each LOB is locked during
its replay, so a running import only delays it).
"""

from __future__ import annotations

import logging
import time
import uuid

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.ingestion.scan_dates import parse_scan_date

logger = logging.getLogger(__name__)

_TABULAR = ("tenable_csv", "tenable_xlsx")


def backfill_raw_dates(db: Session, batch: int = 50000) -> int:
    """Step 1. Returns rows written."""
    written, last = 0, uuid.UUID(int=0)
    select = text(
        "SELECT id, raw_row->>'first_discovered', raw_row->>'last_observed' FROM raw_finding "
        "WHERE id > :last AND first_discovered_at IS NULL AND last_observed_at IS NULL "
        "AND (raw_row->>'first_discovered' IS NOT NULL OR raw_row->>'last_observed' IS NOT NULL) "
        "ORDER BY id LIMIT :n"
    )
    while True:
        rows = db.execute(select, {"last": last, "n": batch}).all()
        if not rows:
            break
        last = rows[-1][0]
        values = [(rid, parse_scan_date(fd), parse_scan_date(lo)) for rid, fd, lo in rows]
        values = [v for v in values if v[1] is not None or v[2] is not None]
        if values:
            conn = db.connection().connection.driver_connection
            with conn.cursor() as cur:
                cur.execute("CREATE TEMP TABLE IF NOT EXISTS _raw_dates (id uuid, fd timestamptz, lo timestamptz)")
                cur.execute("TRUNCATE _raw_dates")
                with cur.copy("COPY _raw_dates (id, fd, lo) FROM STDIN") as copy:
                    copy.set_types(["uuid", "timestamptz", "timestamptz"])
                    for row in values:
                        copy.write_row(row)
            written += db.execute(text(
                "UPDATE raw_finding r SET first_discovered_at = d.fd, last_observed_at = d.lo "
                "FROM _raw_dates d WHERE r.id = d.id")).rowcount or 0
        db.commit()
    return written


def backfill_host_scan_times(db: Session) -> int:
    """Step 2. Returns host_scan rows re-dated."""
    n = db.execute(text(
        "UPDATE host_scan hs SET scan_started_at = m.t, scan_ended_at = m.t "
        "FROM (SELECT r.scan_import_id, r.host_asset_id, max(r.last_observed_at) AS t FROM raw_finding r "
        "      JOIN scan_import s ON s.id = r.scan_import_id "
        "      WHERE r.last_observed_at IS NOT NULL AND s.file_format = ANY(:fmts) "
        "      GROUP BY r.scan_import_id, r.host_asset_id) m, scan_import s "
        "WHERE hs.scan_import_id = m.scan_import_id AND hs.host_asset_id = m.host_asset_id "
        "AND s.id = hs.scan_import_id "
        "AND (hs.scan_ended_at IS NULL OR hs.scan_ended_at = coalesce(s.scan_timestamp, s.uploaded_at)) "
        "AND hs.scan_ended_at IS DISTINCT FROM m.t"
    ), {"fmts": list(_TABULAR)}).rowcount or 0
    db.commit()
    return n


def backfill_scan_timestamps(db: Session) -> int:
    """Step 3. Returns scans dated."""
    n = db.execute(text(
        "UPDATE scan_import s SET scan_timestamp = m.t FROM ("
        "  SELECT scan_import_id, max(coalesce(scan_ended_at, scan_started_at)) AS t FROM host_scan "
        "  GROUP BY scan_import_id) m "
        "WHERE s.id = m.scan_import_id AND s.scan_timestamp IS NULL AND m.t IS NOT NULL"
    )).rowcount or 0
    db.commit()
    return n


def backfill_lobs(db: Session) -> dict:
    """Step 4. Returns {lob: pairs replayed}."""
    from app.ingestion import jobs
    from app.models.line_of_business import LineOfBusiness
    from app.models.vulnerability_group import VulnerabilityGroup
    from app.remediation.lifecycle import rebuild_lob, apply_lifecycle

    done = {}
    names = sorted({r[0] for r in db.query(VulnerabilityGroup.lob).distinct() if r[0]})
    for name in names:
        ids = [str(r[0]) for r in db.query(LineOfBusiness.id).filter(LineOfBusiness.name == name)]
        key = ids[0] if ids else "unassigned"
        db.commit()
        with jobs.lob_job_lock(db, key):
            counts = rebuild_lob(db, name)
            apply_lifecycle(db, name)
        done[name] = counts.get("pairs", 0)
        logger.info("Replayed %s: %s pairs", name, done[name])
    return done


def backfill_asset_dates(db: Session) -> int:
    """Step 5. Returns assets re-dated."""
    n = db.execute(text(
        "UPDATE host_asset h SET first_seen_at = a.f, last_seen_at = a.l FROM ("
        "  SELECT host_asset_id, min(coalesce(scan_started_at, scan_ended_at)) AS f, "
        "         max(coalesce(scan_ended_at, scan_started_at)) AS l FROM host_scan GROUP BY host_asset_id) a "
        "WHERE h.id = a.host_asset_id AND a.f IS NOT NULL "
        "AND (h.first_seen_at IS DISTINCT FROM a.f OR h.last_seen_at IS DISTINCT FROM a.l)"
    )).rowcount or 0
    n += db.execute(text(
        "UPDATE host_asset h SET first_seen_at = a.f, last_seen_at = a.l FROM ("
        "  SELECT r.host_asset_id, min(coalesce(s.scan_timestamp, s.uploaded_at)) AS f, "
        "         max(coalesce(s.scan_timestamp, s.uploaded_at)) AS l FROM raw_finding r "
        "  JOIN scan_import s ON s.id = r.scan_import_id "
        "  WHERE r.host_asset_id IS NOT NULL "
        "  AND NOT EXISTS (SELECT 1 FROM host_scan hs WHERE hs.host_asset_id = r.host_asset_id) "
        "  GROUP BY r.host_asset_id) a "
        "WHERE h.id = a.host_asset_id "
        "AND (h.first_seen_at IS DISTINCT FROM a.f OR h.last_seen_at IS DISTINCT FROM a.l)"
    )).rowcount or 0
    db.commit()
    return n


def backfill_scan_dates(db: Session, batch: int = 50000) -> dict:
    """Every step, timed. Returns counts and seconds per step."""
    from app import cache

    report: dict = {}
    for step, fn in (("raw_finding_dates", lambda: backfill_raw_dates(db, batch)),
                     ("host_scan_times", lambda: backfill_host_scan_times(db)),
                     ("scan_timestamps", lambda: backfill_scan_timestamps(db)),
                     ("lob_replay", lambda: backfill_lobs(db)),
                     ("asset_dates", lambda: backfill_asset_dates(db))):
        t = time.perf_counter()
        result = fn()
        report[step] = {"result": result, "seconds": round(time.perf_counter() - t, 2)}
        logger.info("Backfill %s: %s in %.1fs", step, result, report[step]["seconds"])
    cache.mark_dirty(db, "data")
    db.commit()
    report["total_seconds"] = round(sum(v["seconds"] for v in report.values() if isinstance(v, dict)), 2)
    return report
