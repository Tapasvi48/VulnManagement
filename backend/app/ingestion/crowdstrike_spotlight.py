"""CrowdStrike Falcon as a finding source: Spotlight vulnerabilities per host, and sensor
(EDR) coverage of the asset inventory.

The intelligence side of the integration (app/prioritization/crowdstrike_client.py) keeps a
per-CVE knowledge base for scoring. This module is the other half: it turns Falcon's own
host-level detections into findings, so a vulnerability seen only by the sensor appears in
the platform exactly as a scanner finding would.

How it works
------------
1. Hosts: every sensor-managed device - `/devices/queries/devices-scroll/v1` (scroll token)
   then `/devices/entities/devices/v2` (POST, batches). Scope "Hosts: Read". Only the fields
   this module reads are kept per device (DEVICE_FIELDS), not the whole record.
2. Detections: `/spotlight/combined/vulnerabilities/v1` - the detections themselves with the
   cve, host_info and remediation facets, 5,000 a page (the API's maximum). Scope
   "Vulnerabilities: Read". This replaced ids-then-entities (400 ids a page, then 100 ids per
   entities call): 4.5 lakh detections went from ~5,500 requests to ~95.
3. Each detection becomes one ParsedHostFinding (host from the device record: hostname, IP,
   MAC, OS), streamed to a JSON-lines file per LOB as it arrives and fed through the normal
   ingestion pipeline (app/ingestion/pipeline.py, file_format "crowdstrike_spotlight") - asset
   identity, host scan records, grouping, open/fixed replay, scoring and deadlines all apply
   unchanged. Hosts with a sensor but no open detection are recorded as scanned-clean, so a
   fix reported by Falcon closes the finding. Policy name "CrowdStrike Falcon Spotlight" keeps
   that closing logic to CrowdStrike's own findings (a Nessus scan never closes them and vice
   versa).
4. Incremental: after a full run, the next runs ask Spotlight only for detections whose
   updated_timestamp moved since the previous run started (minus an hour), whatever their
   status - a closed detection is an update too. That change list is read without facets
   (aid, id, status, timestamps only). Only the hosts (aids) those detections belong to are
   re-read (their open detections, `aid:[...]`, 100 hosts a query, several queries at once)
   and ingested; every other host is left as it is. A full snapshot still runs every
   `full_sync_days` (default 7), when more than half the sensor hosts changed, or when there
   is no watermark yet.
5. LOB: one import per LOB. Hosts are routed by ip_range rules (first match) and otherwise
   go to the default LOB; with no default LOB, unrouted hosts are skipped and counted.

Reading every detection, provably (iter_detections)
---------------------------------------------------
Spotlight pages with an opaque `after` token, and a query paged very deep can stop handing
out tokens before its `total` is reached; a token can also expire while a long run is busy.
The old loop took "no token" as "no more rows": the run then looked complete, every host the
cut-off missed was written as scanned-clean, and the detections past the cut were closed as
fixed. Now each query is sorted by created_timestamp (which never changes for a detection)
and read as a keyset: the cursor is the second of the newest row read plus the ids already
read in that second. A query is restarted from that position (`created_timestamp:>=`) every
PARTITION_ROWS rows, when a token is refused, and whenever a query ends short of its own
`total` - so no single query is ever paged deep, and a truncated one is resumed instead of
believed. A query of more than one page that does reach its total is checked once more with
a count of what lies past the last second read (in case `total` is itself capped). A restart that brings nothing new while rows are still missing marks the run
incomplete. A full run is split into up to `workers` created_timestamp windows of about equal
size (count probes on the ids endpoint), read in parallel threads; the windows are disjoint
and together cover every detection.

An incomplete run (that, or max_rows reached) is still imported, but as an incomplete scan
(scan option complete=False): it adds and updates findings and closes nothing, writes no
scanned-clean hosts, and is not counted as the full snapshot.

Kept per finding (raw_row) - keys other code reads
--------------------------------------------------
* first_discovered / last_observed: Spotlight's created_timestamp / updated_timestamp (the
  keys Tenable CSV imports use too, for first and last seen).
* status (open / reopen), spotlight_id, aid, exprt_rating, exploit_status, is_cisa_kev,
  cisa_due_date, remediation_level, published_date, spotlight_published_date, vector,
  products (installed product versions), fixed_version (from the remediation text),
  remediation_links, cpe (built from the app's normalised vendor / product / version, so the
  finding gets its OEM vendor, product and version like a scanner finding does).
* accept_risk_comment: set for a detection suppressed in Falcon (suppression_info), so the
  scorer's risk-accepted fact applies as it does for a Tenable accepted risk.
Per host (host_properties, kept on the scan's host_scan record): crowdstrike-aid, platform,
operating-system, crowdstrike-internet-exposure, crowdstrike-asset-criticality,
crowdstrike-managed-by, crowdstrike-host-groups, crowdstrike-tags and, in an incremental run,
crowdstrike-closed: {plugin_id: closed_timestamp} for the host's detections Falcon closed since
the last run (when they were fixed, by Falcon's clock; the scan time is when we learnt it).

What else a run updates
-----------------------
* crowdstrike_cve: the cve facet of every detection is CrowdStrike's per-CVE assessment
  (ExPRT rating, exploit status, KEV, actors, remediation), so the ingestion writes it to the
  knowledge base scoring reads, records the CVEs as looked up (the hourly lookup then skips
  them), and rescores the vulnerabilities whose CrowdStrike data changed.
* Assets: host_info's internet_exposure and asset_criticality are kept in the asset's sensor
  record (edr_details) and set internet_exposed / criticality where nothing else (inventory,
  an analyst) has; the changed assets are rescored.

Coverage (compute_coverage) matches sensor hosts against the asset inventory on host name,
IP and MAC and reports which assets have no sensor - the gap where only scanning sees.

Never logs or returns a credential; failure text comes from crowdstrike_client._safe_error.
"""

from __future__ import annotations

import json
import logging
import queue
import re
import threading
import time
import uuid
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from sqlalchemy.orm import Session

from app.ingestion.nessus_xml_parser import ParsedHostFinding
from app.ingestion.scan_dates import parse_scan_date
from app.models.app_setting import AppSetting
from app.prioritization import crowdstrike_client as cs
from app.settings_store import get_secret, set_setting

logger = logging.getLogger(__name__)

INGEST_SETTINGS_KEY = "crowdstrike_ingest_settings"
INGEST_STATE_KEY = "crowdstrike_ingest_state"
COVERAGE_KEY = "crowdstrike_coverage"
FILE_FORMAT = "crowdstrike_spotlight"
SOURCE = "crowdstrike"
POLICY_NAME = "CrowdStrike Falcon Spotlight"

DEVICE_QUERY_PATH = "/devices/queries/devices-scroll/v1"
DEVICE_ENTITY_PATH = "/devices/entities/devices/v2"
VULN_QUERY_PATH = "/spotlight/queries/vulnerabilities/v1"  # ids only: count probes
VULN_ENTITY_PATH = "/spotlight/entities/vulnerabilities/v2"
VULN_COMBINED_PATH = "/spotlight/combined/vulnerabilities/v1"
_DEVICE_PAGE = 5000
_DEVICE_ENTITY_BATCH = 1000
COMBINED_PAGE = 5000  # the combined endpoint's maximum page
# Restart a query from its keyset position after this many rows, so no query is paged deep
# enough to meet Spotlight's deep-paging limit or outlive its `after` token.
PARTITION_ROWS = 100_000
FACETS = ("cve", "host_info", "remediation")
SORT_FIELD = "created_timestamp"
_OPEN_FILTER = "status:['open','reopen']"
# A full run is split into parallel windows only when it is at least this big per window.
_MIN_WINDOW_ROWS = 25_000
_AID_BATCH = 100  # hosts per `aid:[...]` query (~3.7 KB of filter)

_SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0, "info": 0, "unknown": None}

DEFAULTS = {
    "enabled": False,          # scheduled ingestion
    "interval_hours": 6,
    "default_lob_id": "",      # LOB for hosts no rule routes
    "rules": [],               # [{"field": "ip_range", "value": "10.0.0.0/8", "lob_id": "..."}]
    "device_filter": "",       # optional FQL on devices, e.g. platform_name:'Linux'
    # Optional cap on detections per run; 0 = none. It used to default to 5 lakh, which
    # silently stopped larger estates (and then closed nothing for the rest of them).
    "max_rows": 0,
    "full_sync_days": 7,       # a full snapshot at least this often; incremental in between
    # The sensor host status (online, last seen, containment, sensor version) cached on each
    # asset. Refreshed this often whenever an API client is saved, even with ingestion off.
    "hosts_interval_hours": 4,
    "workers": 4,              # Spotlight queries read in parallel (1-8)
}
_CHANGE_OVERLAP = timedelta(hours=1)
# Incremental runs re-read the changed hosts; past this share of all hosts a full run is cheaper.
_INCREMENTAL_MAX_SHARE = 0.5

# Device record fields this module reads (host_fields, edr_details, compute_coverage, routing).
# A full device record is ~3-5 KB; tens of thousands of them were held for the whole run.
DEVICE_FIELDS = (
    "device_id", "hostname", "machine_domain", "local_ip", "external_ip", "mac_address", "platform_name",
    "os_version", "last_seen", "first_seen", "agent_version", "status", "product_type_desc",
    "reduced_functionality_mode", "device_policies", "tags", "site_name", "ou", "system_manufacturer",
    "system_product_name", "kernel_version", "provision_status", "filesystem_containment_status", "groups",
)


# ---------------------------------------------------------------------------
# Settings / state
# ---------------------------------------------------------------------------


def get_settings(db: Session) -> dict:
    row = db.get(AppSetting, INGEST_SETTINGS_KEY)
    stored = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
    cfg = {**DEFAULTS, **{k: v for k, v in stored.items() if k in DEFAULTS}}
    cfg["enabled"] = bool(cfg["enabled"])
    cfg["default_lob_id"] = str(cfg["default_lob_id"] or "")
    cfg["device_filter"] = str(cfg["device_filter"] or "").strip()
    for key, low, high in (("interval_hours", 1, 168), ("max_rows", 0, 50_000_000), ("full_sync_days", 0, 90),
                           ("hosts_interval_hours", 0, 168), ("workers", 1, 8)):
        try:
            cfg[key] = max(low, min(high, int(cfg[key])))
        except (TypeError, ValueError):
            cfg[key] = DEFAULTS[key]
    if 0 < cfg["max_rows"] < 1000:
        cfg["max_rows"] = 1000
    cfg["rules"] = [
        {"field": "ip_range", "value": str(r.get("value") or "").strip(), "lob_id": str(r.get("lob_id") or "")}
        for r in (cfg["rules"] or [])
        if isinstance(r, dict) and r.get("field", "ip_range") == "ip_range"
        and str(r.get("value") or "").strip() and r.get("lob_id")
    ]
    return cfg


def set_settings(db: Session, values: dict) -> dict:
    cfg = get_settings(db)
    cfg.update({k: v for k, v in values.items() if k in DEFAULTS and v is not None})
    if "'" in cfg.get("device_filter", "") and cfg["device_filter"].count("'") % 2:
        raise cs.CrowdStrikeError("Device filter has an unbalanced quote.")
    set_setting(db, INGEST_SETTINGS_KEY, cfg)
    return get_settings(db)


def get_state(db: Session) -> dict | None:
    row = db.get(AppSetting, INGEST_STATE_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) and row.value else None


def get_coverage(db: Session) -> dict | None:
    row = db.get(AppSetting, COVERAGE_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) and row.value else None


# ---------------------------------------------------------------------------
# Hosts API
# ---------------------------------------------------------------------------


def iter_device_ids(client, fql: str = "") -> Iterator[str]:
    """Every device id, following the scroll token."""
    offset: str | None = None
    seen = 0
    while True:
        params: dict = {"limit": str(_DEVICE_PAGE)}
        if fql:
            params["filter"] = fql
        if offset:
            params["offset"] = offset
        body = cs._request(client, "GET", DEVICE_QUERY_PATH, params=params).json()
        ids = [str(i) for i in body.get("resources") or []]
        yield from ids
        seen += len(ids)
        pagination = (body.get("meta") or {}).get("pagination") or {}
        offset = pagination.get("offset")
        total = pagination.get("total")
        if not ids or not offset or (isinstance(total, int) and seen >= total):
            return


def slim_device(device: dict) -> dict:
    return {k: device[k] for k in DEVICE_FIELDS if device.get(k) not in (None, "", [], {})}


def fetch_devices(client, fql: str = "") -> dict[str, dict]:
    """{device_id: device record (DEVICE_FIELDS only)} for every sensor host."""
    devices: dict[str, dict] = {}
    batch: list[str] = []

    def flush() -> None:
        if not batch:
            return
        body = cs._request(client, "POST", DEVICE_ENTITY_PATH, json={"ids": list(batch)}).json()
        for device in body.get("resources") or []:
            if isinstance(device, dict) and device.get("device_id"):
                devices[str(device["device_id"])] = slim_device(device)
        batch.clear()

    for device_id in iter_device_ids(client, fql):
        batch.append(device_id)
        if len(batch) >= _DEVICE_ENTITY_BATCH:
            flush()
    flush()
    return devices


# ---------------------------------------------------------------------------
# Spotlight paging (see "Reading every detection, provably" above)
# ---------------------------------------------------------------------------


def _fql_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _second(value) -> str | None:
    """A Spotlight timestamp cut to its UTC second, in FQL's format; None if unreadable."""
    text = str(value or "").strip()
    if len(text) >= 19 and text[19:20] in ("", "Z", "."):
        return text[:19] + "Z"
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return _fql_time(moment)


def new_stream_stats() -> dict:
    return {"requests": 0, "rows": 0, "restarts": 0, "token_restarts": 0, "short_queries": 0,
            "complete": True, "reason": None}


def _merge_stats(parts: list[dict]) -> dict:
    out = new_stream_stats()
    out["streams"] = len(parts)
    for part in parts:
        for key in ("requests", "rows", "restarts", "token_restarts", "short_queries"):
            out[key] += part.get(key) or 0
        if not part.get("complete", True):
            out["complete"] = False
            out["reason"] = out["reason"] or part.get("reason")
    return out


# An `after` token Spotlight no longer accepts comes back as one of these.
_TOKEN_REFUSED = (400, 404, 410, 422)


def iter_detection_pages(client, fql: str, facets: Iterable[str] = FACETS, stats: dict | None = None, *,
                         page_size: int = COMBINED_PAGE, partition_rows: int = PARTITION_ROWS,
                         stop: threading.Event | None = None) -> Iterator[list[dict]]:
    """Every detection matching `fql`, a page (list) at a time, each exactly once - read as a
    keyset on created_timestamp (see the module docstring). `stats` (new_stream_stats())
    receives the request count, the restarts, and complete=False with a reason when rows
    were left unread."""
    stats = stats if stats is not None else new_stream_stats()
    facets = list(facets)
    lower: str | None = None          # the second the current query starts at
    boundary: str | None = None       # the second of the newest row read
    at_boundary: set[str] = set()     # ids already read in that second
    untimed: set[str] = set()         # ids without a created_timestamp (never seen in practice)
    verified = 0                      # end-of-stream checks made (a safety bound only)
    while True:
        query = fql if lower is None else f"{fql}+{SORT_FIELD}:>='{lower}'"
        after: str | None = None
        returned = 0
        total: int | None = None
        fresh = 0
        resume = False
        while True:
            if stop is not None and stop.is_set():
                return
            params: list[tuple[str, str]] = [("filter", query), ("limit", str(page_size)),
                                             ("sort", f"{SORT_FIELD}|asc"), *(("facet", f) for f in facets)]
            if after:
                params.append(("after", after))
            try:
                body = cs._request(client, "GET", VULN_COMBINED_PATH, params=params).json()
            except httpx.HTTPStatusError as exc:
                if after and exc.response.status_code in _TOKEN_REFUSED:
                    stats["requests"] += 1
                    stats["token_restarts"] += 1
                    resume = True
                    break
                raise
            stats["requests"] += 1
            resources = body.get("resources") or []
            pagination = (body.get("meta") or {}).get("pagination") or {}
            if total is None and isinstance(pagination.get("total"), int):
                total = pagination["total"]
            page: list[dict] = []
            for row in resources:
                if not isinstance(row, dict):
                    continue
                returned += 1
                rid = str(row.get("id") or "")
                sec = _second(row.get(SORT_FIELD))
                if sec is None:
                    if rid in untimed:
                        continue
                    untimed.add(rid)
                elif sec == boundary:
                    if rid in at_boundary:
                        continue  # read before the restart
                    at_boundary.add(rid)
                elif boundary is None or sec > boundary:
                    boundary, at_boundary = sec, {rid}
                page.append(row)
            if page:
                fresh += len(page)
                stats["rows"] += len(page)
                yield page
            after = pagination.get("after")
            if not resources or not after:
                # The end of this query - or a cut short of its own total (deep paging).
                if total is not None and returned < total:
                    stats["short_queries"] += 1
                    resume = True
                elif boundary is not None and returned >= page_size and verified < 1000:
                    # A long query that says it is done: check nothing is left past the last
                    # second read (a total that is itself capped would hide a cut-off).
                    verified += 1
                    left = count_detections(client, f"{fql}+{SORT_FIELD}:>='{boundary}'")
                    stats["requests"] += 1
                    if left is not None and left > len(at_boundary):
                        stats["short_queries"] += 1
                        resume = True
                break
            if returned >= partition_rows:
                resume = True
                break
        if not resume:
            return
        if not fresh:
            # Restarted from the same position and nothing new came: rows are missing that this
            # API will not page to (more detections in one second than a query returns).
            stats["complete"] = False
            stats["reason"] = (f"Spotlight stopped returning detections at {boundary or 'the start'} "
                               f"({returned:,} of {total if total is not None else '?'} in the last query)")
            return
        stats["restarts"] += 1
        lower = boundary


def count_detections(client, fql: str) -> int | None:
    """meta.pagination.total of a filter - one request, one id."""
    body = cs._request(client, "GET", VULN_QUERY_PATH, params={"filter": fql, "limit": "1"}).json()
    total = ((body.get("meta") or {}).get("pagination") or {}).get("total")
    return total if isinstance(total, int) else None


def split_windows(client, fql: str, parts: int, stats: dict | None = None) -> list[str]:
    """`fql` split into up to `parts` created_timestamp windows of about equal size:
    [start, b1), [b1, b2), ... [bn, open end). Disjoint, and together every detection - a
    detection's created_timestamp never changes. One window when the result is small."""
    if parts <= 1:
        return [fql]
    total = count_detections(client, fql)
    probes = 1
    if not total or total < parts * _MIN_WINDOW_ROWS:
        parts = max(1, min(parts, (total or 0) // _MIN_WINDOW_ROWS))
        if parts <= 1:
            if stats is not None:
                stats["probes"] = probes
            return [fql]
    body = cs._request(client, "GET", VULN_COMBINED_PATH,
                       params=[("filter", fql), ("limit", "1"), ("sort", f"{SORT_FIELD}|asc")]).json()
    probes += 1
    first = _second(((body.get("resources") or [{}])[0] or {}).get(SORT_FIELD))
    if not first:
        return [fql]
    start = datetime.fromisoformat(first.replace("Z", "+00:00"))
    end = datetime.now(timezone.utc) + timedelta(seconds=1)
    bounds: list[datetime] = []
    lo_floor = start
    for k in range(1, parts):
        target = total * k / parts
        lo, hi = lo_floor, end
        best = None
        # Binary search on whole seconds for count(created < t) ~ target (within 5%).
        while (hi - lo).total_seconds() > 1:
            mid = lo + timedelta(seconds=int((hi - lo).total_seconds() // 2))
            below = count_detections(client, f"{fql}+{SORT_FIELD}:<'{_fql_time(mid)}'") or 0
            probes += 1
            best = mid
            if abs(below - target) <= total * 0.05 / parts:
                break
            if below < target:
                lo = mid
            else:
                hi = mid
        if best is not None and best > lo_floor and (not bounds or best > bounds[-1]):
            bounds.append(best)
            lo_floor = best
    if stats is not None:
        stats["probes"] = probes
    if not bounds:
        return [fql]
    marks = [_fql_time(b) for b in bounds]
    windows = [f"{fql}+{SORT_FIELD}:<'{marks[0]}'"]
    windows += [f"{fql}+{SORT_FIELD}:>='{a}'+{SORT_FIELD}:<'{b}'" for a, b in zip(marks, marks[1:])]
    windows.append(f"{fql}+{SORT_FIELD}:>='{marks[-1]}'")
    return windows


_DONE = object()


def parallel_pages(client, fqls: list[str], facets: Iterable[str], workers: int, stats: list[dict],
                   **kwargs) -> Iterator[list[dict]]:
    """Reads every query in `fqls` (iter_detection_pages) on up to `workers` threads and yields
    their pages as they arrive. The hand-over queue holds at most one page per worker, so memory
    stays flat however large the estate. One stream's stats per query is appended to `stats`.
    An error in any stream stops the others and is raised here; closing the generator early
    stops them too."""
    facets = list(facets)
    workers = max(1, min(workers, len(fqls))) if fqls else 0
    if not workers:
        return
    pages: queue.Queue = queue.Queue(maxsize=workers)
    stop = threading.Event()
    todo = iter(fqls)
    todo_lock = threading.Lock()
    errors: list[BaseException] = []

    def put(item) -> bool:
        while not stop.is_set():
            try:
                pages.put(item, timeout=0.2)
                return True
            except queue.Full:
                continue
        return False

    def work() -> None:
        try:
            while not stop.is_set():
                with todo_lock:
                    fql = next(todo, None)
                if fql is None:
                    return
                part = new_stream_stats()
                part["filter"] = fql
                stats.append(part)
                for page in iter_detection_pages(client, fql, facets, part, stop=stop, **kwargs):
                    if not put(page):
                        return
        except BaseException as exc:  # noqa: BLE001 - handed to the consumer
            errors.append(exc)
            stop.set()
        finally:
            pages.put(_DONE)  # the consumer always drains, so this never blocks for long

    threads = [threading.Thread(target=work, name=f"spotlight-{i}", daemon=True) for i in range(workers)]
    for t in threads:
        t.start()
    finished = 0
    try:
        while finished < len(threads):
            item = pages.get()
            if item is _DONE:
                finished += 1
                continue
            if not stop.is_set():
                yield item
        if errors:
            raise errors[0]
    finally:
        stop.set()
        while finished < len(threads):
            if pages.get() is _DONE:
                finished += 1
        for t in threads:
            t.join(timeout=5)


def iter_vulnerabilities(client, fql: str = _OPEN_FILTER, max_rows: int | None = None,
                         capped: dict | None = None, stats: dict | None = None,
                         facets: Iterable[str] = FACETS) -> Iterator[dict]:
    """Spotlight detections (combined endpoint, one keyset stream). With max_rows the stream
    stops there and capped["hit"] is set; stats as iter_detection_pages."""
    rows = 0
    for page in iter_detection_pages(client, fql, facets, stats):
        for resource in page:
            yield resource
            rows += 1
            if max_rows and rows >= max_rows:
                if capped is not None:
                    capped["hit"] = True
                return


def changes_since(client, since: datetime, workers: int = 1, stats: list | None = None) -> dict:
    """Detections updated (opened, reopened, closed, re-scored) since `since`, read without
    facets: {"aids": hosts they are on, "closed": {aid: {plugin_id: closed_timestamp}},
    "rows": n, "complete": bool}."""
    stats = stats if stats is not None else []
    fql = f"updated_timestamp:>'{_fql_time(since)}'"
    split: dict = {}
    windows = split_windows(client, fql, workers, split)
    aids: set[str] = set()
    closed: dict[str, dict[str, str]] = {}
    rows = 0
    for page in parallel_pages(client, windows, (), workers, stats):
        for r in page:
            rows += 1
            aid = str(r.get("aid") or "")
            if not aid:
                continue
            aids.add(aid)
            if str(r.get("status") or "").lower() == "closed":
                cve_id = str(r.get("vulnerability_id") or (r.get("cve") or {}).get("id") or "").strip().upper()
                if cs._CVE_RE.fullmatch(cve_id):
                    closed.setdefault(aid, {})[f"CS-{cve_id}"[:64]] = r.get("closed_timestamp") or r.get("updated_timestamp")
    merged = _merge_stats(stats)
    return {"aids": aids, "closed": closed, "rows": rows, "complete": merged["complete"],
            "reason": merged["reason"], "probes": split.get("probes", 0)}


def changed_aids(client, since: datetime, max_rows: int = 0) -> set[str] | None:
    """Hosts with a detection updated since `since`; None when that list could not be read
    completely (then a full run is the safe answer). max_rows is kept for older callers."""
    out = changes_since(client, since)
    return out["aids"] if out["complete"] else None


def open_filters_for_hosts(aids: list[str]) -> list[str]:
    out = []
    for start in range(0, len(aids), _AID_BATCH):
        chunk = ",".join(f"'{a}'" for a in aids[start:start + _AID_BATCH] if "'" not in a)
        if chunk:
            out.append(f"{_OPEN_FILTER}+aid:[{chunk}]")
    return out


def iter_open_for_hosts(client, aids: list[str], workers: int = 1, stats: list | None = None) -> Iterator[dict]:
    """Every open detection of the given hosts (FQL: status AND aid in [...], in batches)."""
    for page in parallel_pages(client, open_filters_for_hosts(aids), FACETS, workers,
                               stats if stats is not None else []):
        yield from page


def _mode(cfg: dict, previous: dict, started: datetime) -> tuple[str, datetime | None]:
    """("full", None) or ("incremental", since)."""
    mark, full_at = previous.get("watermark"), previous.get("full_sync_at")
    if not mark or not full_at or not cfg["full_sync_days"]:
        return "full", None
    try:
        mark_at, full = datetime.fromisoformat(mark), datetime.fromisoformat(full_at)
    except ValueError:
        return "full", None
    if started - full >= timedelta(days=cfg["full_sync_days"]):
        return "full", None
    return "incremental", mark_at - _CHANGE_OVERLAP


# ---------------------------------------------------------------------------
# Mapping - pure functions, covered by tests/test_crowdstrike_spotlight.py
# ---------------------------------------------------------------------------


def _mac(value) -> str | None:
    text = str(value or "").strip().replace("-", ":").lower()
    return text or None


def _names(items) -> list[str]:
    """Host groups / tags arrive as strings or objects with a name."""
    out: list[str] = []
    for item in items or []:
        name = item.get("name") if isinstance(item, dict) else item
        name = str(name or "").strip()
        if name and name not in out:
            out.append(name)
    return out


def host_fields(device: dict | None, host_info: dict | None = None) -> dict:
    """ParsedHostFinding host identity from a device record (host_info as fallback), plus the
    host facts Spotlight adds (internet exposure, asset criticality, groups, tags)."""
    device = device or {}
    info = host_info or {}
    hostname = str(device.get("hostname") or info.get("hostname") or "").strip()
    domain = str(device.get("machine_domain") or info.get("machine_domain") or "").strip().lower()
    fqdn = None
    if "." in hostname:
        fqdn = hostname.lower()
    elif hostname and domain and "." in domain:
        fqdn = f"{hostname}.{domain}".lower()
    netbios = hostname.split(".")[0].upper() if hostname else None
    os_name = str(device.get("os_version") or info.get("os_version") or device.get("platform_name")
                  or info.get("platform") or "").strip()
    props = {"crowdstrike-aid": str(device.get("device_id") or info.get("aid") or ""),
             "platform": str(device.get("platform_name") or info.get("platform") or "")}
    if os_name:
        props["operating-system"] = os_name
    for key, prop in (("internet_exposure", "crowdstrike-internet-exposure"),
                      ("asset_criticality", "crowdstrike-asset-criticality"),
                      ("managed_by", "crowdstrike-managed-by"),
                      ("entity_id", "crowdstrike-entity-id")):
        value = str(info.get(key) or "").strip()
        if value:
            props[prop] = value[:128]
    groups = _names(info.get("groups"))
    if groups:
        props["crowdstrike-host-groups"] = ", ".join(groups)[:512]
    tags = _names(info.get("tags") or device.get("tags"))
    if tags:
        props["crowdstrike-tags"] = ", ".join(tags)[:512]
    return {
        "host_ip": str(device.get("local_ip") or info.get("local_ip") or "").strip() or None,
        "host_fqdn": fqdn,
        "netbios_name": netbios,
        "mac_address": _mac(device.get("mac_address")),
        "host_properties": {k: v for k, v in props.items() if v},
    }


def host_extras(host_info: dict | None) -> dict:
    """What Spotlight knows about a host beyond the device record, for the asset (edr_details,
    internet_exposed, criticality): internet_exposure, asset_criticality, managed_by, groups."""
    info = host_info or {}
    out = {k: str(info.get(k)).strip()[:64] for k in ("internet_exposure", "asset_criticality", "managed_by")
           if str(info.get(k) or "").strip()}
    groups = _names(info.get("groups"))
    if groups:
        out["host_groups"] = groups[:20]
    return out


def _severity(cve: dict) -> int:
    text = str(cve.get("severity") or "").strip().lower()
    if text in _SEVERITY and _SEVERITY[text] is not None:
        return _SEVERITY[text]
    score = cs._as_float(cve.get("base_score"))
    if score is None:
        return 0
    return 4 if score >= 9 else 3 if score >= 7 else 2 if score >= 4 else 1 if score > 0 else 0


def _products(resource: dict) -> list[str]:
    names: list[str] = []
    for app in resource.get("apps") or []:
        if not isinstance(app, dict):
            continue
        name = str(app.get("product_name_normalized") or app.get("product_name_version") or "").strip()
        if name and name not in names:
            names.append(name)
    return names


_CPE_UNSAFE = re.compile(r"[^a-z0-9._\-~]+")


def _cpe_part(text) -> str:
    return _CPE_UNSAFE.sub("_", str(text or "").strip().lower()).strip("_")


def app_cpe(app: dict) -> str | None:
    """A CPE 2.3 name for a Spotlight app (normalised vendor, product and the version from
    product_name_version), so the finding gets an OEM vendor / product / version as a scanner
    finding with a CPE does. None without a vendor and product."""
    vendor, product = _cpe_part(app.get("vendor_normalized")), _cpe_part(app.get("product_name_normalized"))
    if not vendor or not product:
        return None
    full = str(app.get("product_name_version") or "")
    named = str(app.get("product_name_normalized") or "")
    version = full[len(named):].strip() if named and full.lower().startswith(named.lower()) else full.rsplit(" ", 1)[-1]
    version = _cpe_part(version) if version and any(ch.isdigit() for ch in version) else "*"
    return f"cpe:2.3:a:{vendor}:{product}:{version or '*'}:*:*:*:*:*:*:*"


_FIXED_RE = re.compile(r"(?:version|to|>=|or later than|at least)\s+v?(\d+(?:[.\-_]\w+)+|\d+)", re.IGNORECASE)


def fixed_version(texts: list[str]) -> str | None:
    """The version a remediation names ("Update OpenSSL to version 3.0.13" -> "3.0.13")."""
    for text in texts:
        match = _FIXED_RE.search(text or "")
        if match:
            return match.group(1)[:64]
    return None


def finding_from_vulnerability(resource: dict, device: dict | None, host: dict | None = None) -> ParsedHostFinding | None:
    """One Spotlight detection -> one finding, or None without a usable CVE id. `host` is
    host_fields() for this detection's host when the caller has it already (one per host,
    not one per detection)."""
    cve = resource.get("cve") or {}
    cve_id = str(cve.get("id") or resource.get("vulnerability_id") or "").strip().upper()
    if not cs._CVE_RE.fullmatch(cve_id):
        return None
    products = _products(resource)
    # Stable across hosts (no version), so one vulnerability groups across the estate.
    name = f"{cve_id} in {products[0]}" if products else cve_id
    apps = [a for a in resource.get("apps") or [] if isinstance(a, dict)]
    versions = [str(a.get("product_name_version")) for a in apps if a.get("product_name_version")]
    host = host or host_fields(device, resource.get("host_info"))
    remediation: list[str] = []
    links: list[str] = []
    for entity in ((resource.get("remediation") or {}).get("entities") or []):
        if isinstance(entity, dict):
            text = str(entity.get("action") or entity.get("title") or "").strip()
            if text and text not in remediation:
                remediation.append(text)
            link = str(entity.get("link") or entity.get("vendor_url") or entity.get("reference") or "").strip()
            if link.startswith("http") and link not in links:
                links.append(link[:500])
    exploit = cs.normalize_exploit_status(cve.get("exploit_status"))
    score = cs._as_float(cve.get("base_score"))
    vector = str(cve.get("vector") or "").strip()[:128] or None
    v2 = bool(vector) and not vector.upper().startswith("CVSS:3") and "AU:" in vector.upper()
    hostname = host["netbios_name"] or host["host_ip"] or "host"
    status = str(resource.get("status") or "open")
    output = (f"Detected by CrowdStrike Falcon Spotlight on {hostname}"
              + (f"; installed: {', '.join(versions[:5])}" if versions else "")
              + f"; status: {status}")
    cisa = cve.get("cisa_info") or {}
    suppression = resource.get("suppression_info") or {}
    suppressed = bool(suppression.get("is_suppressed"))
    fixed = fixed_version(remediation)
    raw = {
        "source": SOURCE,
        "spotlight_id": resource.get("id"),
        "aid": resource.get("aid"),
        "status": status,
        "exprt_rating": cs.normalize_exprt(cve.get("exprt_rating")),
        "exploit_status": exploit,
        "is_cisa_kev": cs._as_bool(cisa.get("is_cisa_kev")),
        "cisa_due_date": str(cisa.get("due_date") or "")[:40] or None,
        "remediation_level": str(cve.get("remediation_level") or "")[:16] or None,
        "published_date": str(cve.get("published_date") or "")[:40] or None,
        "spotlight_published_date": str(cve.get("spotlight_published_date") or "")[:40] or None,
        "vector": vector,
        "first_discovered": resource.get("created_timestamp"),
        "last_observed": resource.get("updated_timestamp"),
        "products": versions[:10] or None,
        "fixed_version": fixed,
        "remediation_links": links[:5] or None,
        "plugin_family": "CrowdStrike Spotlight",
        "risk_factor": str(cve.get("severity") or "").title() or None,
        "port": None, "protocol": None,
        "cpe": next((c for c in (app_cpe(a) for a in apps) if c), None),
        "source_columns": {},
    }
    if suppressed:
        reason = str(suppression.get("reason") or "suppressed").strip()
        comment = str(suppression.get("comment") or "").strip()
        raw["accept_risk_comment"] = (f"Suppressed in Falcon Spotlight ({reason})" + (f": {comment}" if comment else ""))[:500]
    solution = "\n".join(remediation + ([f"Fixed in version {fixed}."] if fixed and not any(fixed in r for r in remediation) else [])
                         + links[:3])
    return ParsedHostFinding(
        host_ip=host["host_ip"],
        host_fqdn=host["host_fqdn"],
        netbios_name=host["netbios_name"],
        mac_address=host["mac_address"],
        plugin_id=f"CS-{cve_id}"[:64],
        plugin_name=name[:1024],
        severity=_severity(cve),
        cvss_v2_score=score if v2 else None,
        cvss_v3_score=None if v2 else score,
        cve_list=[cve_id],
        description=(str(cve.get("description") or "").strip() or None),
        solution=solution or None,
        plugin_output=output,
        exploit_available=None if exploit is None else exploit >= cs.EXPLOIT_AVAILABLE,
        host_properties=host["host_properties"],
        raw_row={k: v for k, v in raw.items() if v is not None or k in ("port", "protocol")},
        # Spotlight's own created / updated timestamps: the finding's first discovered / last
        # observed, read by the lifecycle replay for first and last seen (as a Tenable.sc export's).
        first_discovered=parse_scan_date(raw.get("first_discovered")),
        last_observed=parse_scan_date(raw.get("last_observed")),
    )


def host_only_finding(device: dict, host: dict | None = None) -> ParsedHostFinding:
    """Marker for a sensor host with no open detection: scanned, nothing found."""
    host = host or host_fields(device)
    return ParsedHostFinding(
        host_ip=host["host_ip"], host_fqdn=host["host_fqdn"], netbios_name=host["netbios_name"],
        mac_address=host["mac_address"], plugin_id="", plugin_name="", severity=0,
        cvss_v2_score=None, cvss_v3_score=None, cve_list=[], description=None, solution=None,
        plugin_output=None, raw_row={"source": SOURCE, "aid": device.get("device_id")},
        host_properties=host["host_properties"], host_only=True,
    )


def route_lob(ip: str | None, rules: list[dict], default_lob_id: str) -> str | None:
    """LOB id for a host: the first ip_range rule containing its IP, else the default."""
    from app.ingestion.tenable_sc import route_by_ip

    if ip and rules:
        hit = route_by_ip([ip], rules)
        if hit:
            return hit
    return default_lob_id or None


_FIELDS = tuple(ParsedHostFinding.__dataclass_fields__)


def finding_json(item: ParsedHostFinding) -> str:
    """One JSON line. Not dataclasses.asdict, which deep-copies every nested dict first."""
    return json.dumps({f: getattr(item, f) for f in _FIELDS}, default=str, separators=(",", ":"))


def write_jsonl(path: Path, findings: Iterable[ParsedHostFinding]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for item in findings:
            fh.write(finding_json(item) + "\n")


def parse_spotlight_file(file_path: str) -> Iterator[ParsedHostFinding]:
    """Pipeline parser for file_format "crowdstrike_spotlight" (JSON lines)."""
    fields = set(_FIELDS)
    with open(file_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            data = json.loads(line)
            item = ParsedHostFinding(**{k: v for k, v in data.items() if k in fields})
            # Dates come back from the JSON line as text.
            item.first_discovered = parse_scan_date(item.first_discovered)
            item.last_observed = parse_scan_date(item.last_observed)
            yield item


# ---------------------------------------------------------------------------
# Coverage
# ---------------------------------------------------------------------------


def _short(name) -> str:
    return str(name or "").strip().lower().split(".")[0]


def compute_coverage(devices: list[dict], assets: list, now: datetime | None = None,
                     stale_days: int = 7, sample: int = 200, covered_ids: set | None = None,
                     matches: dict | None = None) -> dict:
    """Matches sensor hosts with assets (host name or MAC - never the IP alone). `assets`
    need id, host_key, host_ip, host_fqdn, netbios_name, mac_address, lob, node_type,
    identifiers. `covered_ids`, when given, collects the ids of assets with a sensor."""
    now = now or datetime.now(timezone.utc)
    by_name: dict[str, dict] = {}
    by_ip: dict[str, dict] = {}
    by_mac: dict[str, dict] = {}
    platforms: dict[str, int] = {}
    online = 0
    for d in devices:
        if d.get("hostname"):
            by_name.setdefault(_short(d["hostname"]), d)
        if d.get("local_ip"):
            by_ip.setdefault(str(d["local_ip"]).strip(), d)
        mac = _mac(d.get("mac_address"))
        if mac:
            by_mac.setdefault(mac, d)
        platform = str(d.get("platform_name") or "Unknown")
        platforms[platform] = platforms.get(platform, 0) + 1
        try:
            seen = datetime.fromisoformat(str(d.get("last_seen") or "").replace("Z", "+00:00"))
            if seen.tzinfo is None:
                seen = seen.replace(tzinfo=timezone.utc)
            if now - seen <= timedelta(days=stale_days):
                online += 1
        except ValueError:
            pass
    matched_devices: set[str] = set()
    covered = 0
    uncovered: list[dict] = []
    for a in assets:
        known = a.identifiers or {}
        names = {_short(v) for v in [a.netbios_name, a.host_fqdn, *known.get("fqdn", []), *known.get("netbios", [])] if v}
        macs = {m for m in (_mac(v) for v in [a.mac_address, *known.get("mac", [])]) if m}
        # Host name or MAC only. An IP alone never identifies the machine: a KVM host and
        # its VMs share one, and LOBs reuse private ranges - matching on it would mark a VM
        # protected because its hypervisor runs the sensor. The IP may confirm, not decide.
        hit = next((by_name[n] for n in names if n in by_name), None) \
            or next((by_mac[m] for m in macs if m in by_mac), None)
        if hit is not None:
            covered += 1
            matched_devices.add(str(hit.get("device_id")))
            if covered_ids is not None:
                covered_ids.add(a.id)
            if matches is not None:
                matches[a.id] = hit
        elif len(uncovered) < sample:
            uncovered.append({"id": str(a.id), "host": a.host_fqdn or a.netbios_name or a.host_ip or a.host_key,
                              "ip": a.host_ip, "lob": a.lob, "node_type": a.node_type})
    total = len(assets)
    return {
        "sensor_hosts": len(devices),
        "sensor_hosts_seen_recently": online,
        "stale_after_days": stale_days,
        "platforms": dict(sorted(platforms.items(), key=lambda kv: -kv[1])),
        "assets_total": total,
        "assets_with_sensor": covered,
        "assets_without_sensor": total - covered,
        "coverage_percent": round(100.0 * covered / total, 1) if total else None,
        "sensors_not_in_inventory": max(0, len(devices) - len(matched_devices)),
        "uncovered_sample": uncovered,
    }


def _parse_time(value) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def edr_details(device: dict, now: datetime | None = None, stale_days: int = 7) -> dict:
    """The sensor record kept on the asset: what the asset page shows and what decides
    whether its EDR counts (a sensor not seen for stale_days protects nothing)."""
    now = now or datetime.now(timezone.utc)
    seen = _parse_time(device.get("last_seen"))
    age = (now - seen) if seen else None
    state = ("online" if age is not None and age <= timedelta(hours=24) else
             "seen recently" if age is not None and age <= timedelta(days=stale_days) else "stale")
    return {
        "source": "crowdstrike",
        "agent_id": str(device.get("device_id") or ""),
        "hostname": device.get("hostname"),
        "status": device.get("status") or "normal",  # normal, contained, containment_pending...
        "sensor_state": state,
        "last_seen": device.get("last_seen"),
        "first_seen": device.get("first_seen"),
        "sensor_version": device.get("agent_version"),
        "os_version": device.get("os_version"),
        "platform": device.get("platform_name"),
        "product_type": device.get("product_type_desc"),
        "local_ip": device.get("local_ip"),
        "external_ip": device.get("external_ip"),
        "reduced_functionality": str(device.get("reduced_functionality_mode") or "").lower() == "yes",
        "prevention_policy": ((device.get("device_policies") or {}).get("prevention") or {}).get("policy_id"),
        "tags": list(device.get("tags") or [])[:20],
        "machine_domain": device.get("machine_domain"),
        "site_name": device.get("site_name"),
        "ou": list(device.get("ou") or [])[:5] if isinstance(device.get("ou"), list) else device.get("ou"),
        "manufacturer": device.get("system_manufacturer"),
        "model": device.get("system_product_name"),
        "kernel_version": device.get("kernel_version"),
        "provision_status": device.get("provision_status"),
        "filesystem_containment": device.get("filesystem_containment_status"),
        "host_groups": len(device.get("groups") or []),
        "synced_at": now.isoformat(),
    }


# Falcon's asset criticality -> the asset's criticality label (CRITICALITY_RANK).
_FALCON_CRITICALITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
                       "noncritical": "low", "non-critical": "low"}
_SPOTLIGHT_HOST_KEYS = ("internet_exposure", "asset_criticality", "managed_by", "host_groups", "applied")


def _apply_host_facts(asset, details: dict, facts: dict) -> bool:
    """Spotlight's internet exposure / asset criticality onto the asset, where nothing else
    (an inventory column, an analyst) has set them: a value is only replaced when it is still
    the one CrowdStrike set last time (details["applied"]). Returns True when a scored field
    changed."""
    previous = dict(((asset.edr_details or {}).get("applied")) or {})
    applied: dict = {}
    changed = False
    exposure = str(facts.get("internet_exposure") or "").strip().lower()
    exposed = True if exposure in ("yes", "true", "exposed") else False if exposure in ("no", "false", "not exposed") else None
    if exposed is not None:
        if asset.internet_exposed is None or ("internet_exposed" in previous
                                              and asset.internet_exposed == previous["internet_exposed"]):
            if asset.internet_exposed is not exposed:
                asset.internet_exposed = exposed
                changed = True
            applied["internet_exposed"] = exposed
    label = _FALCON_CRITICALITY.get(str(facts.get("asset_criticality") or "").strip().lower())
    if label:
        if asset.criticality is None or ("criticality" in previous and asset.criticality == previous["criticality"]):
            if asset.criticality != label:
                asset.criticality = label
                changed = True
            applied["criticality"] = label
    details.update({k: v for k, v in facts.items() if k in _SPOTLIGHT_HOST_KEYS})
    if applied:
        details["applied"] = applied
    return changed


def apply_edr_flags(db: Session, assets: list, covered_ids: set, matches: dict | None = None,
                    stale_days: int = 7, changed_ids: set | None = None, extras: dict | None = None) -> int:
    """Asset with a Falcon sensor -> edr_installed True and the sensor record kept on it. A
    sensor not seen for stale_days, or in reduced functionality mode, does not count as EDR
    for scoring. An asset without a sensor keeps an inventory's answer (it may run another
    EDR) and is marked False only when nothing said otherwise. `extras` ({aid: host_extras()},
    from a Spotlight ingestion) adds internet exposure and asset criticality (see
    _apply_host_facts); without it the ones a previous ingestion stored are kept. Returns how
    many changed; changed_ids collects the assets whose scored fields moved."""
    changed = 0
    now = datetime.now(timezone.utc)

    def _note(asset) -> None:
        if changed_ids is not None:
            changed_ids.add(asset.id)

    for a in assets:
        device = (matches or {}).get(a.id)
        if a.id in covered_ids:
            details = edr_details(device, now, stale_days) if device else None
            working = details is None or (details["sensor_state"] != "stale" and not details["reduced_functionality"])
            if details is not None:
                facts = (extras or {}).get(details["agent_id"])
                if facts:
                    if _apply_host_facts(a, details, facts):
                        changed += 1
                        _note(a)
                else:
                    details.update({k: v for k, v in (a.edr_details or {}).items() if k in _SPOTLIGHT_HOST_KEYS})
                a.edr_details = details
            if a.edr_installed is not working:
                a.edr_installed = working
                changed += 1
                _note(a)
        else:
            if (a.edr_details or {}).get("source") == "crowdstrike":
                a.edr_details = None
                if a.edr_installed:
                    a.edr_installed = False
                    changed += 1
                _note(a)
            elif a.edr_installed is None:
                a.edr_installed = False  # scores the same as unknown: no rescore needed
                changed += 1
    db.commit()
    return changed


def refresh_coverage(db: Session) -> dict:
    """Pulls the sensor host list and recomputes coverage. Never raises; stores the result."""
    from app.models.host_asset import HostAsset

    started = datetime.now(timezone.utc).isoformat()
    try:
        cfg = get_settings(db)
        with cs._open_client(db) as client:
            devices = list(fetch_devices(client, cfg["device_filter"]).values())
        assets = db.query(HostAsset).all()
        covered_ids: set = set()
        matches: dict = {}
        result = {"status": "complete", **compute_coverage(devices, assets, covered_ids=covered_ids, matches=matches)}
        details = [edr_details(d) for d in matches.values()]
        result["contained"] = sum(1 for d in details if d["status"] != "normal")
        result["stale_sensors"] = sum(1 for d in details if d["sensor_state"] == "stale")
        changed_ids: set = set()
        result["assets_changed"] = apply_edr_flags(db, assets, covered_ids, matches, changed_ids=changed_ids)
        if changed_ids:
            try:
                from app.prioritization.pipeline import rescore_hosts

                result["rescored"] = rescore_hosts(db, changed_ids, label="Rescoring after the CrowdStrike host refresh",
                                                   feed=True)
            except Exception:  # noqa: BLE001 - coverage itself succeeded
                logger.exception("Rescore after the CrowdStrike host refresh failed")
                db.rollback()
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        db.rollback()
        result = {"status": "failed", "error": cs._safe_error(exc)}
    result.update(started_at=started, finished_at=datetime.now(timezone.utc).isoformat())
    set_setting(db, COVERAGE_KEY, result)
    return result


def check_hosts_scope(db: Session) -> tuple[bool, str]:
    """Smallest Hosts API call - proves the Hosts: Read scope."""
    try:
        with cs._open_client(db) as client:
            resp = client.get(DEVICE_QUERY_PATH, params={"limit": "1"})
            resp.raise_for_status()
            total = ((resp.json().get("meta") or {}).get("pagination") or {}).get("total")
        return True, "Hosts API readable" + (f" ({total:,} sensor hosts)." if isinstance(total, int) else ".")
    except Exception as exc:  # noqa: BLE001
        return False, "Hosts API: " + cs._safe_error(exc)


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------


class _LobFiles:
    """One JSON-lines file per LOB, written as the detections stream in (nothing is held)."""

    def __init__(self, directory: Path):
        self.directory = directory
        self.handles: dict[str, object] = {}
        self.paths: dict[str, Path] = {}
        self.ids: dict[str, uuid.UUID] = {}
        self.counts: dict[str, int] = {}

    def write(self, lob_id: str, item: ParsedHostFinding) -> None:
        fh = self.handles.get(lob_id)
        if fh is None:
            scan_id = uuid.uuid4()
            path = self.directory / f"{scan_id}.jsonl"
            # A large buffer: each flush releases the GIL, and the paging threads then hold it
            # through a whole page's JSON decode - small flushes stalled the writer for that long.
            fh = path.open("w", encoding="utf-8", buffering=4 << 20)
            self.handles[lob_id], self.paths[lob_id], self.ids[lob_id] = fh, path, scan_id
            self.counts[lob_id] = 0
        fh.write(finding_json(item) + "\n")  # type: ignore[attr-defined]
        self.counts[lob_id] += 1

    def close(self) -> None:
        for fh in self.handles.values():
            fh.close()  # type: ignore[attr-defined]
        self.handles = {}

    def discard(self) -> None:
        self.close()
        for path in self.paths.values():
            path.unlink(missing_ok=True)


class _CveKnowledge:
    """crowdstrike_cve rows from the detections' cve facet. The facet repeats on every
    detection of a CVE, so a row is parsed only when a detection brings a remediation or
    product combination not seen for it yet; hosts are counted by a small int per host."""

    def __init__(self):
        self.rows: dict[str, dict] = {}
        self.hosts: dict[str, set[int]] = {}
        self.seen: dict[str, set] = {}

    def add(self, resource: dict, host_ref: int) -> None:
        cve = resource.get("cve")
        if not cve:
            return
        cve_id = str(cve.get("id") or "").strip().upper()
        if not cs._CVE_RE.fullmatch(cve_id):
            return
        entities = (resource.get("remediation") or {}).get("entities") or []
        sig = (tuple(str(e.get("id") or e.get("title") or "") for e in entities if isinstance(e, dict)),
               tuple(_products(resource)))
        seen = self.seen.setdefault(cve_id, set())
        if sig not in seen and len(seen) < 64:
            seen.add(sig)
            row = cs.parse_spotlight_row(resource)
            if row is not None:
                self.rows[cve_id] = cs.merge_rows(self.rows.get(cve_id), row)
        self.hosts.setdefault(cve_id, set()).add(host_ref)

    def finish(self) -> dict[str, dict]:
        for cve_id, row in self.rows.items():
            row["sensor_host_count"] = len(self.hosts.get(cve_id, ()))
        return self.rows


def _save_cve_knowledge(db: Session, rows: dict[str, dict], incremental: bool, notes: list[str]) -> dict:
    """Writes the run's CVE knowledge, marks those CVEs looked up, and rescores the
    vulnerabilities whose CrowdStrike data changed (before the import, so the import's own
    scoring of new findings already sees the new data)."""
    out = {"cves_written": 0, "cves_changed": 0, "cves_rescored": 0}
    if not rows:
        return out
    cves = sorted(rows)
    try:
        before = cs.scoring_fingerprints(db, cves)
        out["cves_written"] = cs.upsert_rows(db, rows, keep_host_count=incremental)
        cs._record_lookups(db, cves, set(cves))
        after = cs.scoring_fingerprints(db, cves)
        changed = {c for c in cves if before.get(c) is not None and after.get(c) != before.get(c)}
        out["cves_changed"] = len(changed)
        if changed:
            from app.db.session import SessionLocal
            from app.prioritization.pipeline import rescore_for_cves

            out["cves_rescored"] = rescore_for_cves(db, changed, session_factory=SessionLocal,
                                                    label="Rescoring after CrowdStrike Spotlight ingestion")
    except Exception:  # noqa: BLE001 - the findings import goes ahead regardless
        logger.exception("Saving CrowdStrike CVE knowledge from Spotlight failed")
        db.rollback()
        notes.append("The CrowdStrike CVE ratings from this run could not be saved; the next CVE sync fills them in.")
    return out


class _Progress:
    """The running state, written every few seconds so the console can show the run moving."""

    def __init__(self, db: Session, base: dict):
        self.db, self.base, self.last = db, base, 0.0

    def update(self, force: bool = False, **values) -> None:
        now = time.monotonic()
        if not force and now - self.last < 3.0:
            return
        self.last = now
        self.base.update(values)
        try:
            set_setting(self.db, INGEST_STATE_KEY, dict(self.base))
        except Exception:  # noqa: BLE001 - progress is a nicety
            self.db.rollback()


def ingest(db: Session, session_factory=None) -> dict:
    """Pulls sensor hosts and open Spotlight detections and ingests them, one scan import
    per LOB. Never raises: the outcome is stored (crowdstrike_ingest_state) and returned."""
    from app.config import settings
    from app.db.session import SessionLocal
    from app.ingestion.pipeline import run_ingestion
    from app.models.host_asset import HostAsset
    from app.models.line_of_business import LineOfBusiness
    from app.models.scan_import import ScanImport

    session_factory = session_factory or SessionLocal
    started = datetime.now(timezone.utc)
    clock = time.monotonic()
    previous = get_state(db) or {}
    keep = {k: previous[k] for k in ("watermark", "full_sync_at") if previous.get(k)}
    progress = _Progress(db, {"status": "running", "started_at": started.isoformat(), "phase": "hosts", **keep})
    progress.update(force=True)
    mode = "full"
    changed: set[str] | None = None
    imports: list[dict] = []
    notes: list[str] = []
    files: _LobFiles | None = None
    try:
        cfg = get_settings(db)
        lob_names = {str(l.id): l.name for l in db.query(LineOfBusiness).all()}
        if not cfg["default_lob_id"] and not cfg["rules"]:
            raise cs.CrowdStrikeError("Choose the LOB CrowdStrike hosts are imported into (default LOB or IP rules).")
        upload_dir = Path(settings.upload_dir) / "crowdstrike"
        upload_dir.mkdir(parents=True, exist_ok=True)
        files = _LobFiles(upload_dir)
        knowledge = _CveKnowledge()
        stream_stats: list[dict] = []
        change_stats: list[dict] = []
        host_cache: dict[str, tuple[dict, str | None, int]] = {}  # aid -> (host fields, LOB, index)
        extras: dict[str, dict] = {}
        with_findings: set[str] = set()
        closed: dict[str, dict[str, str]] = {}
        counts = {"detections": 0, "unrouted": 0, "not_cve": 0, "outside_filter": 0}
        capped = False
        windows = 1
        with cs._open_client(db) as client:
            devices = fetch_devices(client, cfg["device_filter"])
            progress.update(force=True, phase="detections", sensor_hosts=len(devices))
            mode, since = _mode(cfg, previous, started)
            if mode == "incremental":
                change = changes_since(client, since, cfg["workers"], change_stats)
                share = len(change["aids"]) / max(1, len(devices))
                if not change["complete"]:
                    mode = "full"
                    notes.append("The change list since the last run could not be read completely: full snapshot.")
                elif share > _INCREMENTAL_MAX_SHARE and len(change["aids"]) > 100:
                    mode = "full"
                    notes.append(f"{len(change['aids']):,} of {len(devices):,} hosts changed since the last run: "
                                 "full snapshot (cheaper than re-reading them one by one).")
                else:
                    changed, closed = change["aids"], change["closed"]
            if mode == "full":
                fqls = split_windows(client, _OPEN_FILTER, cfg["workers"])
                windows = len(fqls)
            else:
                fqls = open_filters_for_hosts(sorted(changed or ()))
            pages = parallel_pages(client, fqls, FACETS, cfg["workers"], stream_stats)
            try:
                for page in pages:
                    for resource in page:
                        aid = str(resource.get("aid") or "")
                        if cfg["device_filter"] and aid not in devices:
                            counts["outside_filter"] += 1
                            continue  # outside the configured device filter
                        cached = host_cache.get(aid)
                        if cached is None:
                            host = host_fields(devices.get(aid), resource.get("host_info"))
                            cached = (host, route_lob(host["host_ip"], cfg["rules"], cfg["default_lob_id"]), len(host_cache))
                            host_cache[aid] = cached
                            facts = host_extras(resource.get("host_info"))
                            if facts:
                                extras[aid] = facts
                        host, lob_id, ref = cached
                        knowledge.add(resource, ref)
                        item = finding_from_vulnerability(resource, None, host)
                        if item is None:
                            counts["not_cve"] += 1
                            continue
                        if lob_id not in lob_names:
                            counts["unrouted"] += 1
                            continue
                        if aid in closed and aid not in with_findings:
                            item.host_properties = {**host["host_properties"], "crowdstrike-closed": closed[aid]}
                        files.write(lob_id, item)
                        with_findings.add(aid)
                        counts["detections"] += 1
                        if cfg["max_rows"] and counts["detections"] >= cfg["max_rows"]:
                            capped = True
                            break
                    if capped:
                        break
                    progress.update(detections=counts["detections"],
                                    requests=sum(s["requests"] for s in stream_stats))
            finally:
                pages.close()
        reading = _merge_stats(stream_stats)
        complete = reading["complete"] and not capped
        # Sensor hosts with nothing open: scanned clean (closes fixed findings). Only when every
        # detection was read - a missing row would then not mean "fixed".
        if complete:
            for aid, device in devices.items():
                if aid in with_findings or (mode == "incremental" and aid not in (changed or ())):
                    continue
                host = host_cache[aid][0] if aid in host_cache else host_fields(device)
                lob_id = route_lob(host["host_ip"], cfg["rules"], cfg["default_lob_id"])
                if lob_id in lob_names:
                    marker = host_only_finding(device, host)
                    if aid in closed:
                        marker.host_properties = {**host["host_properties"], "crowdstrike-closed": closed[aid]}
                    files.write(lob_id, marker)
        elif capped:
            notes.append(f"Stopped at {cfg['max_rows']:,} detections (max_rows): imported as an incomplete scan - "
                         "nothing was closed and hosts without detections were not marked clean.")
        else:
            notes.append(f"Not every detection could be read ({reading['reason']}): imported as an incomplete "
                         "scan - nothing was closed and hosts without detections were not marked clean.")
        files.close()
        for key, text in (("unrouted", "detection(s) on hosts no LOB rule matched were skipped"),
                          ("outside_filter", "detection(s) on hosts outside the device filter were skipped"),
                          ("not_cve", "detection(s) without a CVE id (misconfigurations) were skipped")):
            if counts[key]:
                notes.append(f"{counts[key]:,} {text}.")
        fetched_at = round(time.monotonic() - clock, 1)
        progress.update(force=True, phase="saving", detections=counts["detections"],
                        requests=reading["requests"] + sum(s["requests"] for s in change_stats))

        knowledge_out = _save_cve_knowledge(db, knowledge.finish(), mode == "incremental", notes)
        del knowledge

        for lob_id, path in files.paths.items():
            scan_id = files.ids[lob_id]
            scan = ScanImport(
                id=scan_id, lob_id=uuid.UUID(lob_id),
                filename=f"CrowdStrike Spotlight {started:%Y-%m-%d %H:%M} UTC" + ("" if complete else " (incomplete)"),
                file_format=FILE_FORMAT, storage_path=str(path), status="pending", source=SOURCE,
                external_ref=f"cs:spotlight:{started:%Y%m%dT%H%M%S}:{lob_id[:8]}",
                scan_timestamp=started, policy_name=POLICY_NAME,
            )
            if not complete:
                # Read by the pipeline: the hosts' scans are not complete, so nothing is closed.
                scan.progress = {"import_options": {"complete": False}}
            db.add(scan)
            db.commit()
            progress.update(force=True, phase="importing", importing=lob_names[lob_id])
            run_ingestion(scan_id, str(path), session_factory)
            db.refresh(scan)
            imports.append({"lob": lob_names[lob_id], "scan_import_id": str(scan_id), "status": scan.status,
                            "findings": scan.finding_count, "hosts": scan.host_count,
                            "error": scan.error_message if scan.status == "failed" else None})
        # Coverage comes for free from the device list just pulled.
        assets = db.query(HostAsset).all()
        covered_ids: set = set()
        matches: dict = {}
        coverage = {"status": "complete",
                    **compute_coverage(list(devices.values()), assets, covered_ids=covered_ids, matches=matches),
                    "started_at": started.isoformat(), "finished_at": datetime.now(timezone.utc).isoformat()}
        changed_assets: set = set()
        apply_edr_flags(db, assets, covered_ids, matches, extras=extras, changed_ids=changed_assets)
        set_setting(db, COVERAGE_KEY, coverage)
        rescored_hosts = None
        if changed_assets:
            try:
                from app.prioritization.pipeline import rescore_hosts

                rescored_hosts = rescore_hosts(db, changed_assets, label="Rescoring after the CrowdStrike host facts changed",
                                               feed=True)
            except Exception:  # noqa: BLE001 - the ingestion itself succeeded
                logger.exception("Rescore after the CrowdStrike host facts changed failed")
                db.rollback()
        failed = [i for i in imports if i["status"] == "failed"]
        state = {"status": "failed" if failed and len(failed) == len(imports) else "complete",
                 "sensor_hosts": len(devices), "detections": counts["detections"], "imports": imports, "notes": notes,
                 "mode": mode, "changed_hosts": len(changed) if mode == "incremental" else None,
                 "closed_detections": sum(len(v) for v in closed.values()) if mode == "incremental" else None,
                 "complete": complete, "windows": windows, "workers": cfg["workers"],
                 "requests": reading["requests"] + sum(s["requests"] for s in change_stats),
                 "query_restarts": reading["restarts"], "token_restarts": reading["token_restarts"],
                 "short_queries": reading["short_queries"], "fetch_seconds": fetched_at,
                 "assets_updated": len(changed_assets), "rescored_hosts": rescored_hosts, **knowledge_out}
        if failed or not complete:
            if failed:
                state["error"] = f"{len(failed)} LOB import(s) failed"
            state.update(keep)  # the next run reads again from the previous watermark
        else:
            # The next run picks up from here; only a complete full run is the full snapshot.
            state["watermark"] = started.isoformat()
            state["full_sync_at"] = started.isoformat() if mode == "full" else previous.get("full_sync_at")
    except Exception as exc:  # noqa: BLE001 - see docstring
        db.rollback()
        if files is not None and not imports:
            files.discard()
        logger.warning("CrowdStrike ingestion failed: %s", cs._safe_error(exc), exc_info=not isinstance(exc, (cs.CrowdStrikeError, httpx.HTTPError)))
        state = {"status": "failed", "error": cs._safe_error(exc), "imports": imports, "notes": notes, **keep}
    state.update(started_at=started.isoformat(), finished_at=datetime.now(timezone.utc).isoformat())
    set_setting(db, INGEST_STATE_KEY, state)
    if state["status"] == "failed" or state.get("error"):
        from app.notifications import teams

        teams.notify_sync_failure(db, "CrowdStrike Spotlight ingestion", state.get("error") or "failed")
    return state



def ingest_if_due(db: Session) -> dict | None:
    """Scheduler hook: ingests when enabled, configured and the interval has passed."""
    cfg = get_settings(db)
    if not cfg["enabled"]:
        return None
    if not (get_secret(db, "crowdstrike_client_id") and get_secret(db, "crowdstrike_client_secret")):
        return None
    state = get_state(db) or {}
    if state.get("status") == "running":
        started = state.get("started_at")
        if not started:
            return None  # a manual run is just starting
        try:
            # A run older than a day died with the process; let a new one start.
            if datetime.now(timezone.utc) - datetime.fromisoformat(started) < timedelta(days=1):
                return None
        except ValueError:
            return None
    last = state.get("finished_at")
    if last:
        try:
            if (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds() < cfg["interval_hours"] * 3600:
                return None
        except ValueError:
            pass
    return ingest(db)


def coverage_if_due(db: Session) -> dict | None:
    """Scheduler hook: refreshes the cached sensor host status on every matched asset when an
    API client is saved and hosts_interval_hours has passed (0 turns the schedule off).
    Independent of the detection ingestion switch: host status is wanted even when findings
    come only from Tenable."""
    cfg = get_settings(db)
    hours = cfg["hosts_interval_hours"]
    if not hours:
        return None
    if not (get_secret(db, "crowdstrike_client_id") and get_secret(db, "crowdstrike_client_secret")):
        return None
    last = (get_coverage(db) or {}).get("finished_at")
    if last:
        try:
            if (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds() < hours * 3600:
                return None
        except ValueError:
            pass
    return refresh_coverage(db)
