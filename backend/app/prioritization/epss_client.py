"""FIRST.org EPSS scores, cached locally since EPSS updates at most daily.

Two ways in:

* The daily bulk file (epss_bulk_url, default https://epss.cyentia.com/epss_scores-current.csv.gz):
  every scored CVE (~250k rows) in one gzipped CSV, headed by
  "#model_version:v2025.03.14,score_date:2026-12-12T00:00:00+0000" and "cve,epss,percentile".
  refresh_epss_bulk() loads it once per model date - conditional GET, then COPY into a temp
  table and one set-based upsert - so the scheduled refresh costs one download however many
  CVEs the estate holds. It is what the refresh uses at scale (epss_refresh_mode).
* The API (https://api.first.org/data/v1/epss) takes a comma-separated `cve` list and answers
  {"status": "OK", "total": N, "offset": 0, "limit": 100, "data": [{"cve", "epss",
  "percentile", "date"}, ...]}, with "epss" and "percentile" as strings. Results are paged
  (`limit`/`offset`), so a batch is read until every page is in. Used for the CVEs a new scan
  brings between two bulk loads, and for small estates.

Score history: for CVEs in our data, a point (score, percentile, model date) is kept in
epss_history whenever the score moved, for the trend shown next to a vulnerability.
A CVE EPSS has nothing for is remembered (intel_miss) and asked again only after
_MISS_RECHECK, so a scoring run does not re-ask the API for the same unknown CVEs.
"""

import csv
import gzip
import io
import logging
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

import httpx
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models.threat_intel import EpssCache, EpssHistory, IntelMiss
from app.prioritization import feed_http, feed_status
from app.settings_store import get_float_setting, get_setting

logger = logging.getLogger(__name__)

FEED_ID = "epss"
BULK_FEED_ID = "epss_bulk"
_BATCH_SIZE = 100
# A CVE the API had no score for is asked again after this long (a CVE published today is
# scored by the next daily model run).
_MISS_RECHECK = timedelta(hours=12)
# History points closer than this are the same point.
_HISTORY_EPSILON = 1e-6
# Safety stop for a server that keeps reporting more pages than it sends.
_MAX_PAGES = 50


def parse_epss_page(payload: object) -> tuple[dict[str, tuple[float, float]], int]:
    """({cve_id: (score, percentile)}, total) from one EPSS API page. Rows with a missing or
    non-numeric score are skipped; a body without a `data` list raises ValueError."""
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise ValueError("EPSS response has no 'data' list")
    result: dict[str, tuple[float, float]] = {}
    for row in payload["data"]:
        if not isinstance(row, dict):
            continue
        try:
            cve_id = str(row["cve"]).strip().upper()
            score, percentile = float(row["epss"]), float(row["percentile"])
        except (KeyError, TypeError, ValueError):
            continue
        if cve_id.startswith("CVE-") and 0.0 <= score <= 1.0:
            result[cve_id] = (score, percentile)
    try:
        total = int(payload.get("total", len(payload["data"])))
    except (TypeError, ValueError):
        total = len(payload["data"])
    return result, total


def _page_dates(payload: dict) -> dict[str, date]:
    """{cve: model date} from an API page's per-row "date"."""
    dates: dict[str, date] = {}
    for row in payload.get("data") or []:
        if isinstance(row, dict) and row.get("cve") and row.get("date"):
            try:
                dates[str(row["cve"]).strip().upper()] = date.fromisoformat(str(row["date"])[:10])
            except ValueError:
                continue
    return dates


def _fetch_page(client: httpx.Client, api_base: str, cve_ids: list[str], offset: int) -> dict:
    """One API page. 429 (Retry-After honoured), 5xx and network errors are retried."""
    params: dict = {"cve": ",".join(cve_ids), "limit": _BATCH_SIZE}
    if offset:
        params["offset"] = offset
    resp = feed_http.request(client, "GET", api_base, params=params, attempts=3, passthrough=())
    try:
        return resp.json()
    except ValueError as exc:
        raise ValueError("EPSS response is not JSON") from exc


def _fetch_epss_batch(api_base: str, cve_ids: list[str],
                      dates: dict[str, date] | None = None) -> dict[str, tuple[float, float]]:
    """Scores for up to _BATCH_SIZE CVEs, following the API's pages until `total` is in.
    The model date of each score goes into `dates` when given."""
    result: dict[str, tuple[float, float]] = {}
    with httpx.Client(timeout=20.0) as client:
        offset = 0
        for _ in range(_MAX_PAGES):
            payload = _fetch_page(client, api_base, cve_ids, offset)
            page, total = parse_epss_page(payload)
            if dates is not None:
                dates.update(_page_dates(payload))
            rows = len(payload.get("data") or [])
            result.update(page)
            offset += rows
            if rows == 0 or offset >= total:
                break
    return result


def _store(db: Session, fetched: dict[str, tuple[float, float]],
           dates: dict[str, date] | None = None, asked: list[str] | None = None) -> None:
    """Writes API results through to epss_cache (+ a history point when the score moved) and
    remembers the CVEs in `asked` the API had nothing for."""
    now = datetime.now(timezone.utc)
    dates = dates or {}
    for cve_id, (score, percentile) in fetched.items():
        existing = db.get(EpssCache, cve_id)
        if existing is None:
            db.add(EpssCache(cve_id=cve_id, score=score, percentile=percentile, fetched_at=now,
                             score_date=dates.get(cve_id)))
        else:
            existing.score = score
            existing.percentile = percentile
            existing.fetched_at = now  # onupdate does not fire when the values are unchanged
            if dates.get(cve_id):
                existing.score_date = dates[cve_id]
    today = now.date()
    record_history(db, [(c, dates.get(c) or today, s, p) for c, (s, p) in fetched.items()])
    if asked is not None:
        misses = [c for c in asked if c not in fetched]
        if misses:
            stmt = insert(IntelMiss).values([{"feed": FEED_ID, "cve_id": c, "checked_at": now} for c in misses])
            db.execute(stmt.on_conflict_do_update(index_elements=["feed", "cve_id"],
                                                  set_={"checked_at": stmt.excluded.checked_at}))
        if fetched:
            db.query(IntelMiss).filter(IntelMiss.feed == FEED_ID,
                                       IntelMiss.cve_id.in_(list(fetched))).delete(synchronize_session=False)


def record_history(db: Session, points: list[tuple[str, date, float, float]]) -> int:
    """Adds (cve, model date, score, percentile) points to epss_history where the score or
    percentile moved since the CVE's latest point. Returns how many were written."""
    if not points:
        return 0
    cves = sorted({p[0] for p in points})
    last: dict[str, tuple[date, float, float]] = {}
    for start in range(0, len(cves), 5000):
        chunk = cves[start:start + 5000]
        rows = db.execute(text(
            "SELECT DISTINCT ON (cve_id) cve_id, score_date, score, percentile FROM epss_history "
            "WHERE cve_id = ANY(:cves) ORDER BY cve_id, score_date DESC"), {"cves": chunk}).all()
        last.update({r[0]: (r[1], r[2], r[3]) for r in rows})
    values = []
    for cve, day, score, percentile in points:
        prev = last.get(cve)
        if prev is not None and (day <= prev[0] or (abs(prev[1] - score) < _HISTORY_EPSILON
                                                     and abs(prev[2] - percentile) < _HISTORY_EPSILON)):
            continue
        values.append({"cve_id": cve, "score_date": day, "score": score, "percentile": percentile})
        last[cve] = (day, score, percentile)
    for start in range(0, len(values), 5000):
        db.execute(insert(EpssHistory).values(values[start:start + 5000]).on_conflict_do_nothing())
    return len(values)


def history(db: Session, cve_id: str, days: int | None = None) -> list[dict]:
    """The stored EPSS points of one CVE, oldest first."""
    query = db.query(EpssHistory).filter(EpssHistory.cve_id == cve_id.strip().upper())
    if days:
        query = query.filter(EpssHistory.score_date >= date.today() - timedelta(days=days))
    return [
        {"date": row.score_date.isoformat(), "score": row.score, "percentile": row.percentile}
        for row in query.order_by(EpssHistory.score_date).all()
    ]


def _recent_misses(db: Session, cve_ids: list[str]) -> set[str]:
    if not cve_ids:
        return set()
    cutoff = datetime.now(timezone.utc) - _MISS_RECHECK
    found: set[str] = set()
    for start in range(0, len(cve_ids), 5000):
        found.update(r[0] for r in db.query(IntelMiss.cve_id).filter(
            IntelMiss.feed == FEED_ID, IntelMiss.cve_id.in_(cve_ids[start:start + 5000]),
            IntelMiss.checked_at >= cutoff).all())
    return found


@dataclass
class EpssRefresh:
    scores: dict[str, tuple[float, float]] = field(default_factory=dict)  # freshly fetched
    batches: int = 0
    failed_batches: int = 0
    errors: list[str] = field(default_factory=list)
    # Not asked: already holding today's model scores (or read in the last
    # _REFRESH_MIN_AGE), or answered "no score" within _MISS_RECHECK.
    skipped_fresh: int = 0
    skipped_miss: int = 0


# EPSS publishes one model run a day. A score read this recently, or one already of today's
# model date, is not asked for again by a refresh - so Sync all right after the scheduled
# refresh (or the other way round) costs no request at all.
_REFRESH_MIN_AGE = timedelta(hours=12)


def due_for_refresh(db: Session, cve_ids: list[str], now: datetime | None = None) -> tuple[list[str], int, int]:
    """(CVEs a refresh should ask the API for, how many are fresh, how many are recent misses)."""
    now = now or datetime.now(timezone.utc)
    today = now.date()
    cutoff = now - _REFRESH_MIN_AGE
    fresh: set[str] = set()
    for start in range(0, len(cve_ids), 5000):
        chunk = cve_ids[start:start + 5000]
        fresh |= {
            r[0] for r in db.query(EpssCache.cve_id).filter(
                EpssCache.cve_id.in_(chunk),
                (EpssCache.fetched_at >= cutoff) | (EpssCache.score_date >= today),
            )
        }
    rest = [c for c in cve_ids if c not in fresh]
    missed = _recent_misses(db, rest)
    return [c for c in rest if c not in missed], len(fresh), len(missed)


def refresh_epss_scores(db: Session, cve_ids: list[str], *, force: bool = False) -> EpssRefresh:
    """Re-fetches EPSS for the given CVEs, in batches of _BATCH_SIZE, and writes the results
    through to epss_cache. CVEs whose cached score is of today's model date or was read in the
    last _REFRESH_MIN_AGE, and CVEs EPSS answered "no score" for within _MISS_RECHECK, are not
    asked again (force=True asks for all). A failed batch leaves its cached scores as they
    were and is reported in `errors`; the other batches still land. Commits."""
    from app.prioritization.feed_status import describe_error

    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    out = EpssRefresh()
    if not force:
        unique, out.skipped_fresh, out.skipped_miss = due_for_refresh(db, unique)
    api_base = str(get_setting(db, "epss_api_base"))
    for start in range(0, len(unique), _BATCH_SIZE):
        chunk = unique[start : start + _BATCH_SIZE]
        out.batches += 1
        dates: dict[str, date] = {}
        try:
            fetched = _fetch_epss_batch(api_base, chunk, dates)
        except Exception as exc:  # noqa: BLE001 - keep the cached scores for this batch
            out.failed_batches += 1
            out.errors.append(describe_error(exc))
            logger.warning("EPSS refresh failed for %d CVE(s): %s", len(chunk), out.errors[-1])
            continue
        _store(db, fetched, dates, asked=chunk)
        out.scores.update(fetched)
        db.commit()
    return out


def get_epss_scores(
    db: Session, cve_ids: list[str], *, force: bool = False
) -> dict[str, tuple[float, float]]:
    """Returns {cve_id: (score, percentile)} for the given CVEs, using/refreshing epss_cache.

    force=True (the sandbox's live mode) re-fetches every CVE from the live feed and writes
    through to the cache, instead of serving whatever is already cached."""
    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique:
        return {}

    cutoff = datetime.now(timezone.utc) - timedelta(
        hours=get_float_setting(db, "epss_cache_ttl_hours")
    )
    cached = db.query(EpssCache).filter(EpssCache.cve_id.in_(unique)).all()
    if force:
        result: dict[str, tuple[float, float]] = {}
    else:
        result = {row.cve_id: (row.score, row.percentile) for row in cached if row.fetched_at >= cutoff}

    from app import net_guard

    api_base = str(get_setting(db, "epss_api_base"))
    stale = {row.cve_id: (row.score, row.percentile) for row in cached}
    missing = [c for c in unique if c not in result]
    if not force:
        # Known to have no EPSS score as of a recent check: serve nothing rather than asking
        # the API again on every scoring run.
        recent = _recent_misses(db, [c for c in missing if c not in stale])
        missing = [c for c in missing if c not in recent]
    for start in range(0, len(missing), _BATCH_SIZE):
        chunk = missing[start : start + _BATCH_SIZE]
        dates: dict[str, date] = {}
        try:
            if net_guard.offline():
                raise ConnectionError("public intel is offline")
            fetched = _fetch_epss_batch(api_base, chunk, dates)
        except Exception:
            if not net_guard.offline():
                logger.exception("EPSS fetch failed for %d CVE(s)", len(chunk))
            # The feed is unreachable: an older cached score is far better than none (a
            # missing EPSS silently drops a vulnerability's likelihood to zero).
            for cve_id in chunk:
                if cve_id in stale:
                    result[cve_id] = stale[cve_id]
            continue
        _store(db, fetched, dates, asked=chunk)
        result.update(fetched)
    db.commit()

    return result


# ---------------------------------------------------------------------------
# Daily bulk file
# ---------------------------------------------------------------------------


@dataclass
class EpssBulkRefresh:
    total: int = 0  # rows in the file
    score_date: date | None = None
    model_version: str | None = None
    not_modified: bool = False  # 304, or the same model date as the last load
    # {cve: (score before, score after)} for the tracked CVEs (those on vulnerabilities)
    tracked_scores: dict[str, tuple[float | None, float]] = field(default_factory=dict)
    history_points: int = 0
    pruned: int = 0
    etag: str | None = None
    last_modified: str | None = None
    bytes: int = 0
    seconds_download: float = 0.0
    seconds_load: float = 0.0

    def details(self) -> dict:
        return {
            "rows": self.total, "score_date": self.score_date.isoformat() if self.score_date else None,
            "model_version": self.model_version, "not_modified": self.not_modified,
            "tracked_cves": len(self.tracked_scores), "history_points": self.history_points,
            "history_pruned": self.pruned, "bytes": self.bytes,
            "seconds_download": round(self.seconds_download, 3), "seconds_load": round(self.seconds_load, 3),
        }


def parse_epss_bulk(raw: bytes) -> tuple[dict, list[tuple[str, float, float]]]:
    """({model_version, score_date}, [(cve, score, percentile), ...]) from the bulk file,
    gzipped or not. Raises ValueError when the header row is not cve,epss,percentile."""
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    text_body = raw.decode("utf-8-sig", errors="replace")
    meta: dict = {}
    lines = text_body.splitlines()
    index = 0
    while index < len(lines) and lines[index].startswith("#"):
        for part in lines[index].lstrip("#").split(","):
            key, _, value = part.partition(":")
            meta[key.strip()] = value.strip()
        index += 1
    reader = csv.reader(lines[index:])
    header = [h.strip().lower() for h in next(reader, [])]
    if header[:3] != ["cve", "epss", "percentile"]:
        raise ValueError("EPSS bulk file has no 'cve,epss,percentile' header")
    rows: list[tuple[str, float, float]] = []
    for row in reader:
        if len(row) < 3:
            continue
        cve = row[0].strip().upper()
        try:
            score, percentile = float(row[1]), float(row[2])
        except ValueError:
            continue
        if cve.startswith("CVE-") and 0.0 <= score <= 1.0:
            rows.append((cve, score, percentile))
    out = {"model_version": meta.get("model_version")}
    try:
        out["score_date"] = date.fromisoformat(meta.get("score_date", "")[:10])
    except ValueError:
        out["score_date"] = None
    return out, rows


def tracked_cves_sql() -> str:
    """Every CVE on a vulnerability (any status), upper-cased - the CVEs we keep history for."""
    return ("SELECT DISTINCT upper(btrim(c)) AS cve_id FROM vulnerability_group, "
            "unnest(cve_list) AS c WHERE c IS NOT NULL AND btrim(c) <> ''")


def _copy_rows(db: Session, table: str, rows: list[tuple[str, float, float]], score_date: date) -> None:
    """Bulk-loads rows into a temp table with COPY (psycopg 3) - one round trip for 250k rows.
    Falls back to batched INSERTs on another driver."""
    from app import cache

    cache.mark_dirty(db, "intel")  # COPY bypasses the ORM's write tracking
    raw = db.connection().connection.driver_connection
    cursor_factory = getattr(raw, "cursor", None)
    if cursor_factory is not None:
        with raw.cursor() as cur:
            if hasattr(cur, "copy"):
                with cur.copy(f"COPY {table} (cve_id, score, percentile, score_date) FROM STDIN") as copy:
                    for cve, score, percentile in rows:
                        copy.write_row((cve, score, percentile, score_date))
                return
    for start in range(0, len(rows), 5000):  # pragma: no cover - non-psycopg driver
        db.execute(text(f"INSERT INTO {table} (cve_id, score, percentile, score_date) "
                        "VALUES (:c, :s, :p, :d)"),
                   [{"c": c, "s": s, "p": p, "d": score_date} for c, s, p in rows[start:start + 5000]])


def refresh_epss_bulk(db: Session, *, force: bool = False) -> EpssBulkRefresh:
    """Loads the daily EPSS bulk file into epss_cache (every CVE in it), adds history points
    for the CVEs on our vulnerabilities and returns their before/after scores. Conditional
    GET; a 304 or a file for a model date already loaded changes nothing (force=True reloads
    anyway). Raises on a failed download or a malformed / truncated file, leaving the cache
    as it was. Commits. Does not write the feed status row."""
    import time as _time

    status = feed_status.get(db, BULK_FEED_ID)
    out = EpssBulkRefresh()
    etag = status.etag if (status is not None and not force) else None
    modified = status.last_modified if (status is not None and not force) else None
    started = _time.monotonic()
    with httpx.Client(timeout=httpx.Timeout(30.0, read=300.0), follow_redirects=True) as client:
        resp = feed_http.request(client, "GET", str(get_setting(db, "epss_bulk_url")),
                                 headers=feed_http.conditional_headers(etag, modified), passthrough=(304,))
        out.seconds_download = _time.monotonic() - started
        if resp.status_code == 304:
            out.not_modified = True
            out.etag, out.last_modified = etag, modified
            out.total = status.item_count if status is not None else 0
            out.score_date = date.fromisoformat(status.watermark) if status and status.watermark else None
            return out
        out.etag, out.last_modified = feed_http.validators(resp)
        content = resp.content
    out.bytes = len(content)
    started = _time.monotonic()
    meta, rows = parse_epss_bulk(content)
    out.total = len(rows)
    out.model_version = meta.get("model_version")
    out.score_date = meta.get("score_date") or datetime.now(timezone.utc).date()
    previous_rows = status.item_count if status is not None and status.last_success_at else 0
    if previous_rows and out.total < 0.5 * previous_rows:
        raise ValueError(f"EPSS bulk file has {out.total} rows, the last load had {previous_rows} - "
                         "looks truncated, keeping the cached scores")
    if not rows:
        raise ValueError("EPSS bulk file holds no scores")
    if not force and status is not None and status.watermark == out.score_date.isoformat():
        out.not_modified = True
        out.seconds_load = _time.monotonic() - started
        return out

    try:
        db.execute(text("CREATE TEMP TABLE IF NOT EXISTS epss_bulk_load (cve_id varchar(32), "
                        "score float8, percentile float8, score_date date)"))
        db.execute(text("TRUNCATE epss_bulk_load"))
        _copy_rows(db, "epss_bulk_load", rows, out.score_date)
        # Duplicate CVE rows in a file would break the upsert; keep one.
        tracked = db.execute(text(
            "SELECT b.cve_id, c.score, b.score, b.percentile FROM epss_bulk_load b "
            f"JOIN ({tracked_cves_sql()}) t ON t.cve_id = b.cve_id "
            "LEFT JOIN epss_cache c ON c.cve_id = b.cve_id")).all()
        out.tracked_scores = {r[0]: (r[1], r[2]) for r in tracked}
        db.execute(text(
            "INSERT INTO epss_cache (cve_id, score, percentile, score_date, fetched_at) "
            "SELECT DISTINCT ON (cve_id) cve_id, score, percentile, score_date, now() FROM epss_bulk_load "
            "ORDER BY cve_id "
            "ON CONFLICT (cve_id) DO UPDATE SET score = excluded.score, percentile = excluded.percentile, "
            "score_date = excluded.score_date, fetched_at = excluded.fetched_at"))
        # Scores now known: forget earlier misses for them.
        db.execute(text("DELETE FROM intel_miss m USING epss_bulk_load b "
                        "WHERE m.feed = :feed AND m.cve_id = b.cve_id"), {"feed": FEED_ID})
        keep_days = get_float_setting(db, "epss_history_days")
        if keep_days > 0:
            out.history_points = record_history(
                db, [(row[0], out.score_date, row[2], row[3]) for row in tracked])
            cutoff = out.score_date - timedelta(days=int(keep_days))
            out.pruned = db.execute(text("DELETE FROM epss_history WHERE score_date < :cutoff"),
                                    {"cutoff": cutoff}).rowcount or 0
        db.execute(text("DROP TABLE IF EXISTS epss_bulk_load"))
        db.commit()
    except Exception:
        db.rollback()
        raise
    out.seconds_load = _time.monotonic() - started
    return out


def bulk_is_fresh(db: Session, hours: float = 26.0) -> bool:
    """True when the bulk file was loaded within `hours` (the cache then holds every CVE
    EPSS scores, so a CVE without a row simply has no score yet)."""
    status = feed_status.get(db, BULK_FEED_ID)
    return bool(status and status.last_success_at
                and status.last_success_at >= datetime.now(timezone.utc) - timedelta(hours=hours))
