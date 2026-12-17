"""Tenable Security Center (Tenable.sc) - pull finished scan results automatically.

How it works
------------
Every completed scan result in Tenable.sc is downloaded as the scanner's own .nessus file
and fed through exactly the same ingestion as a manual upload (app/ingestion/pipeline.py):
asset identity on every identifier, a host_scan record per host, per-host open/fixed replay,
auto-close and reopen, scoring and deadlines. One import path, so a pulled scan and an
uploaded export can never disagree.

Which LOB a result belongs to
-----------------------------
Each domain has its own scanner, and in Tenable.sc that normally means its own repository
(and usually a naming convention for its scans). So LOB routing is a list of rules,
evaluated in order, first match wins:
    {"field": "repository", "value": "Core-Repo", "lob_id": "..."}
    {"field": "scan_name",  "value": "CORE -",    "lob_id": "..."}   (case-insensitive contains)
    {"field": "ip_range",   "value": "10.10.0.0/16, 10.20.0.0/16", "lob_id": "..."}
Repository and scan-name rules are checked first, from the result's metadata. If none
matches, the result is downloaded and its hosts' IPs are checked against the ip_range rules;
the LOB whose ranges hold most of the scanned hosts wins (the hosts' IPs are read with a byte
scan of the host-ip tags, not an XML parse, and the same downloaded file is then imported). A
result nothing matches is skipped and listed in the sync result, never guessed.

Inside the LOB the asset is matched on the scanner's host UUID, FQDN, NetBIOS name, MAC and
finally IP (app/ingestion/asset_identity.py), which is what keeps a VM and its KVM host, or a
server and its iLO, apart when they share an IP.

What is pulled
--------------
Every completed scan result, in the order the scans finished (finishTime), so each host's
history is built forwards and the newest result is the newest look at its hosts. A result
imported out of order (older than one already imported) is still put in its place by the
per-host replay (app/remediation/lifecycle.py), which orders by scan time, not import time.

  * First sync: every result in history (initial_history_days = 0, the default) or the last
    N days. The /rest/scanResult list is read in windows of window_days, so a long history
    is never one unbounded response.
  * Later syncs: everything since the end of the previous listing, less lookback_days (a
    result that finished late, or a scan that was still running then), plus anything a
    previous run left unfinished.
  * Already imported (scan_import.external_ref = "tsc:<id>", status complete) is skipped
    from one query, without a request to Tenable.sc. A result whose import failed or was
    interrupted is resumed from its last committed batch (attempts are capped).

How it runs
-----------
Downloads run concurrently (max_concurrent_downloads, bounded prefetch), streamed to disk
and unzipped there - a result of lakhs of findings is never held in memory. Imports run one
at a time in finish-time order while the next results download. Each result is its own
ingestion job (its own transactions, progress, cancel and resume); the sync itself holds no
transaction open across the run and writes its progress per result to the sync state
(stage: queued / downloading / downloaded / importing / complete / failed / skipped, bytes,
findings, hosts). One sync at a time (a Postgres advisory lock); a stopped run is picked up
by the next one.
"""

import logging
import mmap
import re
import shutil
import threading
import time
import uuid
import zipfile
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models.app_setting import AppSetting
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.settings_store import get_secret, set_setting

logger = logging.getLogger(__name__)

SETTINGS_KEY = "tenable_sc_settings"
STATE_KEY = "tenable_sc_sync_state"
RULE_FIELDS = ("repository", "scan_name", "ip_range")
# "All history" starts here (Tenable.sc 4.x); listing windows before the first result are cheap.
HISTORY_FLOOR = datetime(2015, 1, 1, tzinfo=timezone.utc)
# Result statuses that will still change (their scan is not over): the next sync lists from
# when the earliest of them was created, so a long scan is never missed.
_UNFINISHED_STATUSES = {"running", "queued", "paused", "pausing", "resuming", "preparing", "initializing", "pending"}
# A result whose import failed is retried by later syncs up to this many attempts in all.
MAX_ATTEMPTS = 3
# Per-result rows kept in the sync state (the newest), and how often a run rewrites it.
STATE_RESULTS_KEPT = 500
STATE_WRITE_SECONDS = 2.0
_CHUNK = 1 << 20

DEFAULTS = {
    "base_url": "",
    "verify_tls": True,
    "enabled": False,
    "interval_hours": 6,
    # Later syncs re-list this many days before the end of the previous listing.
    "lookback_days": 14,
    # The first sync takes this many days of history; 0 = all of it.
    "initial_history_days": 0,
    # The scan result list is read in windows of this many days.
    "window_days": 30,
    "max_concurrent_downloads": 3,
    "rules": [],
}
_LIMITS = {"interval_hours": (1, 168), "lookback_days": (1, 365), "initial_history_days": (0, 3650),
           "window_days": (1, 365), "max_concurrent_downloads": (1, 8)}


class TenableScError(Exception):
    """A failure whose message is safe to show an admin."""


def get_settings(db: Session) -> dict:
    row = db.get(AppSetting, SETTINGS_KEY)
    stored = dict(row.value) if row is not None and row.value else {}
    cfg = {**DEFAULTS, **{k: v for k, v in stored.items() if k in DEFAULTS}}
    cfg["base_url"] = str(cfg["base_url"] or "").strip().rstrip("/")
    cfg["verify_tls"] = bool(cfg["verify_tls"])
    cfg["enabled"] = bool(cfg["enabled"])
    for key, (low, high) in _LIMITS.items():
        try:
            cfg[key] = max(low, min(high, int(cfg[key])))
        except (TypeError, ValueError):
            cfg[key] = DEFAULTS[key]
    cfg["rules"] = [
        {"field": r["field"], "value": str(r.get("value") or "").strip(), "lob_id": str(r.get("lob_id") or "")}
        for r in (cfg["rules"] or [])
        if isinstance(r, dict) and r.get("field") in RULE_FIELDS and str(r.get("value") or "").strip() and r.get("lob_id")
    ]
    return cfg


def set_settings(db: Session, values: dict) -> None:
    cfg = get_settings(db)
    cfg.update({k: v for k, v in values.items() if k in DEFAULTS and v is not None})
    if cfg["base_url"] and not str(cfg["base_url"]).lower().startswith("https://"):
        raise TenableScError("Tenable.sc URL must start with https://")
    set_setting(db, SETTINGS_KEY, cfg)
    set_setting(db, SETTINGS_KEY, get_settings(db))


def _safe_error(exc: Exception) -> str:
    if isinstance(exc, TenableScError):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        hint = {401: "API keys rejected", 403: "the API user lacks permission on scan results",
                404: "endpoint not found - check the URL"}.get(exc.response.status_code, "")
        return f"HTTP {exc.response.status_code}" + (f" - {hint}" if hint else "")
    if isinstance(exc, httpx.ConnectError):
        return "Could not connect to Tenable.sc (check the URL and that this server can reach it)"
    if isinstance(exc, httpx.HTTPError):
        return f"Could not reach Tenable.sc ({type(exc).__name__})"
    if isinstance(exc, zipfile.BadZipFile):
        return "The downloaded result is not a valid archive"
    return f"Unexpected error ({type(exc).__name__})"


def _client(db: Session) -> httpx.Client:
    cfg = get_settings(db)
    access = get_secret(db, "tenable_sc_access_key")
    secret = get_secret(db, "tenable_sc_secret_key")
    if not cfg["base_url"] or not access or not secret:
        raise TenableScError("Set the Tenable.sc URL, access key and secret key first.")
    return httpx.Client(
        base_url=cfg["base_url"],
        verify=cfg["verify_tls"],
        timeout=httpx.Timeout(60.0, read=600.0),
        # One connection per concurrent download plus the listing.
        limits=httpx.Limits(max_connections=cfg["max_concurrent_downloads"] + 2),
        headers={"x-apikey": f"accesskey={access}; secretkey={secret};", "Accept": "application/json"},
    )


def _response(resp: httpx.Response):
    resp.raise_for_status()
    body = resp.json()
    if isinstance(body, dict) and body.get("error_code"):
        raise TenableScError(f"Tenable.sc error {body.get('error_code')}: {str(body.get('error_msg'))[:200]}")
    return body.get("response") if isinstance(body, dict) else body


_LIST_FIELDS = "id,name,status,importStatus,createdTime,startTime,finishTime,repository,totalIPs,scannedIPs"


def list_scan_results(client: httpx.Client, since: datetime, until: datetime | None = None,
                      window_days: int = 30) -> list[dict]:
    """Every scan result between since and until (now), read window by window and merged by
    id: Tenable.sc filters the list by time and answers one window with one response, so a
    long history is many small responses, not one unbounded one."""
    until = until or datetime.now(timezone.utc)
    step = timedelta(days=max(1, window_days))
    seen: dict[str, dict] = {}
    lo = since
    while lo < until:
        hi = min(until, lo + step)
        params = {"fields": _LIST_FIELDS, "startTime": str(int(lo.timestamp())), "endTime": str(int(hi.timestamp()))}
        data = _response(client.get("/rest/scanResult", params=params))
        items = []
        if isinstance(data, dict):
            for bucket in ("usable", "manageable"):
                items += data.get(bucket) or []
        elif isinstance(data, list):
            items = data
        for item in items:
            rid = str(item.get("id"))
            if rid not in seen:
                seen[rid] = item
        lo = hi
    return list(seen.values())


def list_repositories(client: httpx.Client) -> list[dict]:
    data = _response(client.get("/rest/repository", params={"fields": "id,name,description"}))
    return [{"id": str(r.get("id")), "name": r.get("name")} for r in (data or [])]


def download_to(client: httpx.Client, result_id: str, directory: Path, on_bytes=None) -> Path:
    """The scan result as a .nessus file on disk, streamed (Tenable.sc sends it zipped; the
    archive is unpacked on disk and removed). Returns the .nessus path, which only ever
    appears complete (written under another name, then renamed): one already there is a
    finished earlier download and is reused."""
    directory.mkdir(parents=True, exist_ok=True)
    part = directory / f"tsc-{result_id}.part"
    final = directory / f"tsc-{result_id}.nessus"
    if final.exists() and final.stat().st_size > 0:
        if on_bytes is not None:
            on_bytes(final.stat().st_size)
        return final
    received = 0
    with client.stream("POST", f"/rest/scanResult/{result_id}/download", json={"downloadType": "v2"}) as resp:
        resp.raise_for_status()
        with open(part, "wb") as out:
            for chunk in resp.iter_bytes(_CHUNK):
                out.write(chunk)
                received += len(chunk)
                if on_bytes is not None:
                    on_bytes(received)
    with open(part, "rb") as fh:
        zipped = fh.read(2) == b"PK"
    if zipped:
        with zipfile.ZipFile(part) as zf:
            names = [n for n in zf.namelist() if n.lower().endswith(".nessus")] or zf.namelist()
            if not names:
                raise TenableScError(f"Scan result {result_id} downloaded as an empty archive.")
            unpacking = directory / f"tsc-{result_id}.unzip"
            with zf.open(names[0]) as src, open(unpacking, "wb") as dst:
                shutil.copyfileobj(src, dst, _CHUNK)
        unpacking.replace(final)
        part.unlink(missing_ok=True)
    else:
        part.replace(final)
    return final


def download_nessus(client: httpx.Client, result_id: str) -> bytes:
    """The scan result as .nessus bytes (small results and tools; the sync streams to disk)."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        return download_to(client, result_id, Path(tmp)).read_bytes()


def _networks(value: str) -> list:
    import ipaddress

    nets = []
    for part in re.split(r"[,\s;]+", value or ""):
        if part:
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                continue
    return nets


def route_by_ip(host_ips: list[str], rules: list[dict]) -> str | None:
    """The LOB whose ip_range rules contain the most of the scanned hosts, or None."""
    import ipaddress

    counts: dict[str, int] = {}
    ranges = [(r["lob_id"], _networks(r["value"])) for r in rules if r["field"] == "ip_range"]
    for ip in host_ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        for lob_id, nets in ranges:
            if any(addr in n for n in nets):
                counts[lob_id] = counts.get(lob_id, 0) + 1
                break
    return max(counts, key=counts.get) if counts else None


_HOST_RE = re.compile(rb"<ReportHost\s+name=[\"']([^\"']*)[\"']")
_HOST_IP_RE = re.compile(rb"<tag\s+name=[\"']host-ip[\"']\s*>\s*([^<\s]*)\s*</tag>")


def _scan_host_ips(buf) -> list[str]:
    ips = []
    for m in _HOST_RE.finditer(buf):
        end = buf.find(b"</HostProperties>", m.end())
        nxt = buf.find(b"<ReportHost", m.end())
        if end < 0 or (0 <= nxt < end):
            end = nxt if nxt >= 0 else len(buf)
        tag = _HOST_IP_RE.search(buf, m.end(), end)
        ip = (tag.group(1) if tag else m.group(1)).decode("utf-8", "replace").strip()
        if ip:
            ips.append(ip)
    return ips


def host_ips_in(nessus: bytes) -> list[str]:
    """host-ip of every ReportHost in a .nessus document (falling back to its name)."""
    return _scan_host_ips(nessus)


def host_ips_in_file(path: Path) -> list[str]:
    """host_ips_in for a file on disk: a regex scan over a memory map - no XML tree, a few
    hundred MB/s - for routing; the full (defused) parse happens once, at ingestion."""
    with open(path, "rb") as fh:
        if fh.seek(0, 2) == 0:
            return []
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            return _scan_host_ips(mm)


def route_to_lob(result: dict, rules: list[dict]) -> str | None:
    """First matching repository / scan-name rule's LOB id, or None."""
    repo = result.get("repository") or {}
    repo_name = str(repo.get("name") or "").lower() if isinstance(repo, dict) else str(repo).lower()
    repo_id = str(repo.get("id") or "") if isinstance(repo, dict) else ""
    name = str(result.get("name") or "").lower()
    for rule in rules:
        value = rule["value"].lower()
        if rule["field"] == "repository" and value in (repo_name, repo_id):
            return rule["lob_id"]
        if rule["field"] == "scan_name" and value in name:
            return rule["lob_id"]
    return None


def _epoch(result: dict, key: str) -> int:
    try:
        return int(result.get(key) or 0)
    except (TypeError, ValueError):
        return 0


def _finish_time(result: dict) -> datetime | None:
    value = _epoch(result, "finishTime")
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc) if value else None
    except (OverflowError, OSError, ValueError):
        return None


def check_connection(db: Session) -> tuple[bool, str]:
    try:
        cfg = get_settings(db)
        with _client(db) as client:
            repos = list_repositories(client)
            results = list_scan_results(client, datetime.now(timezone.utc) - timedelta(days=cfg["lookback_days"]),
                                        window_days=cfg["window_days"])
        return True, f"Connected. {len(repos)} repositories, {len(results)} scan result(s) in the last {cfg['lookback_days']} days."
    except Exception as exc:  # noqa: BLE001 - every failure is a result for the UI
        return False, _safe_error(exc)


def options(db: Session) -> dict:
    """Repositories and recent scan names, for building the LOB rules."""
    cfg = get_settings(db)
    with _client(db) as client:
        repos = list_repositories(client)
        results = list_scan_results(client, datetime.now(timezone.utc) - timedelta(days=cfg["lookback_days"]),
                                    window_days=cfg["window_days"])
    return {
        "repositories": repos,
        "recent_scans": sorted({str(r.get("name")) for r in results if r.get("name")})[:200],
    }


# --- sync -----------------------------------------------------------------------------------------

_LOCAL_LOCK = threading.Lock()


class _SyncLock:
    """One sync at a time: in this process, and across processes by a Postgres advisory lock
    on a dedicated connection (a session bound to one connection - tests - uses the process
    lock only)."""

    def __init__(self, db: Session):
        self.db = db
        self.conn = None

    def acquire(self) -> bool:
        from sqlalchemy import text
        from sqlalchemy.engine import Engine

        if not _LOCAL_LOCK.acquire(blocking=False):
            return False
        bind = self.db.get_bind()
        if isinstance(bind, Engine):
            try:
                self.conn = bind.connect()
                got = self.conn.execute(text("SELECT pg_try_advisory_lock(hashtextextended('tenable_sc_sync', 0))")).scalar()
                self.conn.commit()
                if not got:
                    self.release()
                    return False
            except Exception:  # noqa: BLE001 - the process lock still serialises this process
                logger.warning("Tenable.sc sync lock unavailable; serialising in this process only", exc_info=True)
                if self.conn is not None:
                    self.conn.close()
                self.conn = None
        return True

    def release(self) -> None:
        from sqlalchemy import text

        if self.conn is not None:
            try:
                self.conn.execute(text("SELECT pg_advisory_unlock(hashtextextended('tenable_sc_sync', 0))"))
                self.conn.commit()
            except Exception:  # noqa: BLE001
                pass
            finally:
                self.conn.close()
                self.conn = None
        if _LOCAL_LOCK.locked():
            _LOCAL_LOCK.release()


class _Progress:
    """The sync state as the run goes: totals, the result being worked on and one row per
    result. Written from the sync's thread only, at each change of stage and at most every
    STATE_WRITE_SECONDS while downloads move; download threads only update byte counts."""

    def __init__(self, db: Session, started: datetime, carried: dict):
        self.db = db
        self.state = {
            "status": "running", "started_at": started.isoformat(), "heartbeat_at": started.isoformat(),
            "phase": "listing", "total": 0, "done": 0, "results": [],
            **{k: carried[k] for k in ("listed_through", "running_since") if carried.get(k)},
        }
        self.rows: dict[str, dict] = {}
        self._last_write = 0.0
        self.lock = threading.Lock()

    def row(self, rid: str, **values) -> dict:
        with self.lock:
            row = self.rows.get(rid)
            if row is None:
                row = self.rows[rid] = {"id": rid}
            row.update(values)
            return row

    def write(self, force: bool = False, **values) -> None:
        self.state.update(values)
        now = time.monotonic()
        if not force and now - self._last_write < STATE_WRITE_SECONDS:
            return
        self._last_write = now
        with self.lock:
            rows = [dict(r) for r in self.rows.values()]
        self.state["results"] = rows[-STATE_RESULTS_KEPT:]
        self.state["done"] = sum(1 for r in rows if r.get("stage") in ("complete", "failed", "skipped"))
        self.state["heartbeat_at"] = datetime.now(timezone.utc).isoformat()
        set_setting(self.db, STATE_KEY, dict(self.state))


def _sync_window(cfg: dict, carried: dict, now: datetime) -> datetime:
    """Where this run's listing starts: all history (or initial_history_days) the first time;
    afterwards the end of the last listing less lookback_days - earlier still if a scan was
    running at the last listing."""
    listed = carried.get("listed_through")
    if listed:
        since = datetime.fromisoformat(listed) - timedelta(days=cfg["lookback_days"])
        running = carried.get("running_since")
        if running:
            since = min(since, datetime.fromisoformat(running))
        return max(HISTORY_FLOOR, since)
    if cfg["initial_history_days"]:
        return now - timedelta(days=cfg["initial_history_days"])
    return HISTORY_FLOOR


def _unfinished(db: Session) -> dict[str, ScanImport]:
    """Pulled results a previous run did not finish importing (resumable, attempts left)."""
    from app.ingestion.jobs import RESUMABLE_STATUSES

    rows = (db.query(ScanImport).filter(ScanImport.source == "tenable_sc",
                                        ScanImport.status.in_([*RESUMABLE_STATUSES, "pending"]))
            .filter(ScanImport.status != "cancelled").all())
    return {s.external_ref[4:]: s for s in rows
            if s.external_ref and s.external_ref.startswith("tsc:") and (s.attempts or 0) < MAX_ATTEMPTS}


def sync(db: Session, session_factory=None) -> dict:
    """Pulls and ingests every completed result not imported yet, oldest first. Never raises;
    records the outcome (and progress per result) in the sync state."""
    from app.db.session import SessionLocal

    session_factory = session_factory or SessionLocal
    lock = _SyncLock(db)
    if not lock.acquire():
        state = get_state(db) or {}
        return {**state, "busy": True}
    try:
        return _sync(db, session_factory)
    finally:
        lock.release()


def _sync(db: Session, session_factory) -> dict:
    from app.ingestion.pipeline import run_ingestion

    started = datetime.now(timezone.utc)
    carried = get_state(db) or {}
    progress = _Progress(db, started, carried)
    progress.write(force=True)
    imported, skipped, failed = [], [], []
    executor = None
    try:
        cfg = get_settings(db)
        lob_names = {str(l.id): l.name for l in db.query(LineOfBusiness).all()}
        refs = {ref: status for ref, status in db.query(ScanImport.external_ref, ScanImport.status)
                .filter(ScanImport.source == "tenable_sc", ScanImport.external_ref.isnot(None))}
        unfinished = _unfinished(db)
        db.commit()  # nothing is held open while Tenable.sc answers
        has_ip_rules = any(r["field"] == "ip_range" for r in cfg["rules"])
        upload_dir = Path(settings.upload_dir) / "tenable_sc"
        upload_dir.mkdir(parents=True, exist_ok=True)

        with _client(db) as client:
            since = _sync_window(cfg, carried, started)
            listed = list_scan_results(client, since, started, window_days=cfg["window_days"])
            running = [r for r in listed if str(r.get("status") or "").lower() in _UNFINISHED_STATUSES]
            running_since = min((_epoch(r, "createdTime") or _epoch(r, "startTime") for r in running), default=0)
            # Work: completed results not imported, plus results a previous run left
            # unfinished, oldest finish first.
            work: list[dict] = []
            for result in listed:
                rid = str(result.get("id"))
                if str(result.get("status") or "").lower() != "completed":
                    continue
                status = refs.get(f"tsc:{rid}")
                if status is not None and rid not in unfinished:
                    continue  # imported (or being imported, or cancelled by an admin)
                work.append(result)
            listed_ids = {str(r.get("id")) for r in work}
            for rid, scan in unfinished.items():
                if rid not in listed_ids:
                    work.append({"id": rid, "name": scan.filename.removesuffix(".nessus"), "status": "Completed",
                                 "finishTime": str(int(scan.scan_timestamp.timestamp())) if scan.scan_timestamp else "0",
                                 "_scan_import_id": str(scan.id), "_lob_id": str(scan.lob_id) if scan.lob_id else None})
            work.sort(key=lambda r: (_epoch(r, "finishTime"), str(r.get("id"))))
            for result in work:
                rid = str(result.get("id"))
                finish = _finish_time(result)
                progress.row(rid, name=str(result.get("name") or f"Scan result {rid}"), stage="queued",
                             finish_time=finish.isoformat() if finish else None,
                             resumed=rid in unfinished or None)
            progress.write(force=True, phase="importing", total=len(work), listed=len(listed),
                           listed_from=since.isoformat())

            # Route by metadata first; downloads (and ip_range routing) run ahead on threads.
            def _prepare(result: dict, lob_id: str | None) -> tuple[Path, str | None]:
                rid = str(result.get("id"))
                progress.row(rid, stage="downloading", bytes=0)
                path = download_to(client, rid, upload_dir, on_bytes=lambda n: progress.row(rid, bytes=n))
                if lob_id is None and has_ip_rules:
                    lob_id = route_by_ip(host_ips_in_file(path), cfg["rules"])
                progress.row(rid, stage="downloaded", bytes=path.stat().st_size)
                return path, lob_id

            plan: list[tuple[dict, str | None]] = []
            for result in work:
                rid = str(result.get("id"))
                name = str(result.get("name") or f"Scan result {rid}")
                lob_id = result.get("_lob_id") or route_to_lob(result, cfg["rules"])
                if lob_id is None and not has_ip_rules:
                    skipped.append({"id": rid, "name": name, "reason": "no LOB rule matches"})
                    progress.row(rid, stage="skipped", reason="no LOB rule matches")
                    continue
                if lob_id is not None and lob_id not in lob_names:
                    skipped.append({"id": rid, "name": name, "reason": "the rule's LOB no longer exists"})
                    progress.row(rid, stage="skipped", reason="the rule's LOB no longer exists")
                    continue
                plan.append((result, lob_id))

            executor = ThreadPoolExecutor(max_workers=cfg["max_concurrent_downloads"], thread_name_prefix="tsc-dl")
            ahead = cfg["max_concurrent_downloads"] + 1  # bounded prefetch: disk holds a few results
            futures: dict[int, Future] = {}

            def _submit(i: int) -> None:
                if i < len(plan) and i not in futures:
                    futures[i] = executor.submit(_prepare, *plan[i])

            for i in range(ahead):
                _submit(i)
            for i, (result, _lob) in enumerate(plan):
                rid = str(result.get("id"))
                name = str(result.get("name") or f"Scan result {rid}")
                future = futures.pop(i)
                while True:
                    try:
                        path, lob_id = future.result(timeout=STATE_WRITE_SECONDS)
                        break
                    except TimeoutError:
                        progress.write(current=rid)
                    except Exception as exc:  # noqa: BLE001 - one bad result must not stop the rest
                        path = None
                        failed.append({"id": rid, "name": name, "error": _safe_error(exc)})
                        progress.row(rid, stage="failed", error=_safe_error(exc))
                        break
                _submit(i + ahead)
                if path is None:
                    progress.write(force=True)
                    continue
                if lob_id is None or lob_id not in lob_names:
                    reason = "no LOB rule matches" if lob_id is None else "the rule's LOB no longer exists"
                    skipped.append({"id": rid, "name": name, "reason": reason})
                    progress.row(rid, stage="skipped", reason=reason)
                    path.unlink(missing_ok=True)
                    progress.write(force=True)
                    continue
                entry = _import(db, run_ingestion, session_factory, result, rid, name, lob_id, lob_names, path,
                                unfinished.get(rid), progress)
                (imported if entry.get("status") == "complete" else failed).append(entry)
                progress.write(force=True)
        state = {"status": "complete"}
        # The listing reached `started`: the next run starts from there (less the lookback).
        state["listed_through"] = started.isoformat()
        state["running_since"] = (datetime.fromtimestamp(running_since, tz=timezone.utc).isoformat()
                                  if running_since else None)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        state = {"status": "failed", "error": _safe_error(exc)}
        for key in ("listed_through", "running_since"):
            if carried.get(key):
                state[key] = carried[key]
    finally:
        if executor is not None:
            executor.shutdown(wait=True, cancel_futures=True)
    state.update(
        started_at=started.isoformat(), finished_at=datetime.now(timezone.utc).isoformat(),
        imported=imported[-STATE_RESULTS_KEPT:], skipped=skipped[:100], failed=failed[:100],
        total=progress.state.get("total", 0), listed=progress.state.get("listed"),
        listed_from=progress.state.get("listed_from"), phase="done",
    )
    with progress.lock:
        state["results"] = [dict(r) for r in progress.rows.values()][-STATE_RESULTS_KEPT:]
    state["done"] = sum(1 for r in state["results"] if r.get("stage") in ("complete", "failed", "skipped"))
    state = {k: v for k, v in state.items() if v is not None}
    set_setting(db, STATE_KEY, state)
    if state["status"] == "failed" or failed:
        from app.notifications import teams

        teams.notify_sync_failure(
            db, "Tenable.sc", state.get("error") or f"{len(failed)} scan result(s) failed to import")
    return state


def _import(db: Session, run_ingestion, session_factory, result: dict, rid: str, name: str, lob_id: str,
            lob_names: dict, path: Path, previous: ScanImport | None, progress: _Progress) -> dict:
    """One downloaded result through the ordinary ingestion (or a previous attempt resumed)."""
    entry = {"id": rid, "name": name, "lob": lob_names[lob_id]}
    try:
        if previous is not None:
            scan = db.get(ScanImport, previous.id)
            scan.storage_path = str(path)
            scan.status = "pending"
            scan.cancel_requested = False
            resume = bool(scan.rows_committed) or bool((scan.progress or {}).get("parsed"))
        else:
            scan = ScanImport(
                id=uuid.uuid4(), lob_id=uuid.UUID(lob_id), filename=f"{name}.nessus",
                file_format="nessus_xml", storage_path=str(path), status="pending",
                source="tenable_sc", external_ref=f"tsc:{rid}", scan_timestamp=_finish_time(result),
            )
            db.add(scan)
            resume = False
        db.commit()
        scan_id = scan.id
        progress.row(rid, stage="importing", scan_import_id=str(scan_id), lob=lob_names[lob_id])
        progress.write(force=True, current=rid)
        if resume:
            run_ingestion(scan_id, str(path), session_factory, True)
        else:
            run_ingestion(scan_id, str(path), session_factory)
        db.expire_all()
        scan = db.get(ScanImport, scan_id)
        entry.update(status=scan.status, findings=scan.finding_count, hosts=scan.host_count,
                     scan_import_id=str(scan_id))
        if scan.status != "complete":
            entry["error"] = (scan.error_message or scan.status)[:300]
        progress.row(rid, stage="complete" if scan.status == "complete" else "failed",
                     findings=scan.finding_count, hosts=scan.host_count, error=entry.get("error"))
        db.commit()
    except Exception as exc:  # noqa: BLE001 - one bad result must not stop the rest
        db.rollback()
        entry.update(status="failed", error=_safe_error(exc))
        progress.row(rid, stage="failed", error=_safe_error(exc))
    return entry


def get_state(db: Session) -> dict | None:
    row = db.get(AppSetting, STATE_KEY)
    return dict(row.value) if row is not None and row.value else None


# A run whose state has not moved for this long is treated as stopped (a restart) by the
# scheduler and the Sync button; the advisory lock still keeps two runs apart.
STALE_AFTER = timedelta(minutes=30)


def sync_in_progress(db: Session) -> bool:
    """A sync holds the lock right now (this process, or another through the advisory lock).
    A state left "running" by a stopped process does not count."""
    from sqlalchemy import text
    from sqlalchemy.engine import Engine

    if _LOCAL_LOCK.locked():
        return True
    bind = db.get_bind()
    if not isinstance(bind, Engine):
        return False
    try:
        with bind.connect() as conn:
            got = conn.execute(text("SELECT pg_try_advisory_lock(hashtextextended('tenable_sc_sync', 0))")).scalar()
            if got:
                conn.execute(text("SELECT pg_advisory_unlock(hashtextextended('tenable_sc_sync', 0))"))
            conn.commit()
            return not got
    except Exception:  # noqa: BLE001
        return is_running(get_state(db))


def is_running(state: dict | None) -> bool:
    if not state or state.get("status") != "running":
        return False
    beat = state.get("heartbeat_at") or state.get("started_at")
    try:
        return datetime.now(timezone.utc) - datetime.fromisoformat(beat) < STALE_AFTER
    except (TypeError, ValueError):
        return False


def sync_if_due(db: Session) -> dict | None:
    """Scheduler hook: syncs when enabled and the interval has passed since the last run."""
    cfg = get_settings(db)
    if not cfg["enabled"]:
        return None
    state = get_state(db) or {}
    if sync_in_progress(db):
        return None
    last = state.get("finished_at")
    if last and state.get("status") != "running":
        elapsed = datetime.now(timezone.utc) - datetime.fromisoformat(last)
        if elapsed.total_seconds() < cfg["interval_hours"] * 3600:
            return None
    return sync(db)
