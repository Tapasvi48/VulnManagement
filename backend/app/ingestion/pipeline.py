"""Orchestrates parse -> normalize -> host resolution for one uploaded scan.

Runs inside a FastAPI BackgroundTasks job, so it owns its own DB session
(the request-scoped session is gone by the time this executes).
"""

import logging
import time
import uuid
from datetime import datetime, timezone
from collections.abc import Callable, Iterator

from sqlalchemy import String, func, text
from sqlalchemy.orm import Session

from app.csv_limits import cap_text
from app.grouping.pipeline import group_scan_findings
from app.ingestion.asset_identity import AssetResolver, HostScanRecorder
from app.ingestion.ids import uuid7
from app.ingestion.nessus_csv_parser import parse_nessus_csv_file, parse_nessus_xlsx_file
from app.ingestion.nessus_xml_parser import ParsedHostFinding, parse_nessus_file
from app.ingestion.normalizer import extract_software_identity, normalized_severity_from_raw
from app.prioritization.sop_matcher import find_matching_sop_rule, load_active_rules
from app.models.scan_import import ScanImport
from app.db.lob_scope import unscoped_fn

logger = logging.getLogger(__name__)

# Findings are written in batches of this many with COPY (see _FindingWriter). Each batch is
# one transaction, so memory stays flat whatever the file size.
BATCH_SIZE = 5000
# Imports at least this large refresh the planner statistics before the set-based stages.
ANALYZE_AFTER_FINDINGS = 20000

def _vacuum_finding_tables(db) -> None:
    """VACUUM (ANALYZE) the tables COPY just filled: besides fresh statistics it sets the
    visibility map, without which the index-only scans the finding list relies on (count,
    severity order, deep pages) fetch every heap page - a deep page went from ~90 ms to
    ~450-700 ms right after a 10-lakh import. VACUUM cannot run in a transaction, so it needs
    its own autocommit connection; with a session bound to a connection (tests) plain
    ANALYZE is used instead. Takes a few seconds at 10 lakh rows."""
    from sqlalchemy.engine import Engine

    bind = db.get_bind()
    tables = "raw_finding, normalized_finding, vulnerability_group_instance"
    if isinstance(bind, Engine):
        with bind.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.execute(text(f"VACUUM (ANALYZE) {tables}"))
    else:
        db.execute(text(f"ANALYZE {tables}"))
        db.commit()


# Wall time per stage of the last run_ingestion in this process (seconds) - logged at the end
# of every run and read by scripts/scale_benchmark.py.
LAST_STAGE_TIMINGS: dict[str, float] = {}


def _parse_crowdstrike_spotlight(file_path: str) -> Iterator[ParsedHostFinding]:
    # Imported lazily: the CrowdStrike module pulls in the API client, which a plain
    # scanner upload does not need.
    from app.ingestion.crowdstrike_spotlight import parse_spotlight_file

    return parse_spotlight_file(file_path)


_PARSERS: dict[str, Callable[[str], Iterator[ParsedHostFinding]]] = {
    "nessus_xml": parse_nessus_file,
    "tenable_csv": parse_nessus_csv_file,
    "tenable_xlsx": parse_nessus_xlsx_file,
    # Written by app/ingestion/crowdstrike_spotlight.py from the Falcon API (JSON lines).
    "crowdstrike_spotlight": _parse_crowdstrike_spotlight,
}
# Spreadsheet formats: read through a header row and a column mapping (app/ingestion/tabular.py).
_TABULAR_FORMATS = ("tenable_csv", "tenable_xlsx")


def _with_options(parse_file, options: dict, stats: dict):
    """The CSV / Excel parser with the preview's choices (mapping, sheet, header row)."""
    mapping = options.get("mapping") or None
    sheet = options.get("sheet") or None
    header_row = options.get("header_row") or None

    def run(path: str):
        return parse_file(path, mapping=mapping, sheet=sheet, header_row=header_row, stats=stats)

    return run


def _rows_total(file_format: str, path: str, options: dict) -> int | None:
    """Data rows in a CSV / Excel file, for "rows N of M" progress (an estimate for CSV)."""
    try:
        if file_format == "tenable_csv":
            from app.ingestion.tabular import count_csv_rows

            lines = count_csv_rows(path)
            return max(0, lines - 1) if lines else None
        from app.ingestion.tabular import open_table
        from app.ingestion.nessus_csv_parser import is_known_header

        table = open_table(path, fmt="xlsx", sheet=options.get("sheet") or None,
                           header_row=options.get("header_row") or None, known=is_known_header)
        table.close()
        return table.total_rows
    except Exception:  # noqa: BLE001 - only a progress hint; the parse reports real errors
        return None


def _nothing_read_message(filename: str, stats: dict) -> str:
    columns = stats.get("columns") or []
    skipped = stats.get("skipped_rows") or 0
    where = f" (header row {stats['header_row']})" if stats.get("header_row") else ""
    if not columns:
        return f"No table found in {filename}."
    if not stats.get("rows"):
        return f"{filename} has a header row{where} but no data rows below it."
    mapped = stats.get("mapping") or {}
    if not any(f in mapped.values() for f in ("plugin_name", "plugin_id")):
        return ("Missing required column: the vulnerability name or plugin ID. "
                f"Columns in the file{where}: {', '.join(columns[:25])}.")
    if not any(f in mapped.values() for f in ("host", "fqdn", "netbios_name")):
        return ("Missing required column: a host column (IP address, DNS name or NetBIOS name). "
                f"Columns in the file{where}: {', '.join(columns[:25])}.")
    return (f"None of the {stats.get('rows')} data rows could be imported ({skipped} skipped): "
            + "; ".join(stats.get("skipped_examples") or []) + ".")


# Formats that hold the source's full result for every host in them (so a finding missing
# from a host is fixed there). A CSV export may be filtered, so it is not one of them.
_COMPLETE_FORMATS = ("nessus_xml", "crowdstrike_spotlight")

_RAW_COLUMNS = (
    "id", "scan_import_id", "host_asset_id", "host_ip", "host_fqdn", "netbios_name", "mac_address",
    "plugin_id", "plugin_name", "severity", "cvss_v2_score", "cvss_v3_score", "cve_list", "description",
    "solution", "plugin_output", "vpr_score", "exploit_available", "raw_row", "first_discovered_at",
    "last_observed_at",
)
_RAW_TYPES = (
    "uuid", "uuid", "uuid", "varchar", "varchar", "varchar", "varchar", "varchar", "varchar", "int4",
    "float8", "float8", "varchar[]", "text", "text", "text", "float8", "bool", "jsonb", "timestamptz",
    "timestamptz",
)
_NORM_COLUMNS = (
    "id", "raw_finding_id", "vulnerability_name", "normalized_severity", "sop_rule_name",
    "severity_overridden", "original_normalized_severity", "cpe", "oem_vendor", "software_product",
    "software_version", "primary_cve",
)
_NORM_TYPES = (
    "uuid", "uuid", "varchar", "varchar", "varchar", "bool", "varchar", "varchar", "varchar", "varchar",
    "varchar", "varchar",
)


class _FindingWriter:
    """Writes raw + normalized findings with COPY, BATCH_SIZE rows at a time.

    The ORM path (an object per finding, a flush per 500) cost ~0.3 ms a finding and held
    every object in the session until commit; COPY is ~20x faster and keeps nothing. Ids are
    generated here, so the normalized row can point at its raw row without a round trip.

    SOP rules are evaluated at ingestion: a match overrides the normalized severity with the
    rule's target bucket and records the badge + the pre-override severity on the finding.
    The rule book is read once per upload.
    """

    def __init__(self, db: Session, scan_import_id: uuid.UUID):
        self.db = db
        self.scan_import_id = scan_import_id
        self.rows: list[tuple[uuid.UUID, ParsedHostFinding]] = []
        self.sop_rules = load_active_rules(db)
        self._rule_cache: dict = {}
        self.written = 0

    def add(self, host_id: uuid.UUID, item: ParsedHostFinding) -> None:
        self.rows.append((host_id, item))

    def full(self) -> bool:
        return len(self.rows) >= BATCH_SIZE

    def _rule_for(self, name: str, product: str | None, cves: list[str], plugin_id: str):
        if not self.sop_rules:
            return None
        key = (name, product, tuple(cves), plugin_id)
        if key not in self._rule_cache:
            if len(self._rule_cache) > 200_000:
                self._rule_cache.clear()
            self._rule_cache[key] = find_matching_sop_rule(
                self.db, vulnerability_name=name, software_product=product, cve_list=cves,
                plugin_ids={plugin_id}, rules=self.sop_rules,
            )
        return self._rule_cache[key]

    def flush(self) -> None:
        if not self.rows:
            return
        from psycopg.types.json import Jsonb

        # Hosts created since the last batch must exist before findings reference them.
        self.db.flush()
        raw_rows, norm_rows = [], []
        for host_id, item in self.rows:
            raw_id = uuid7()
            # A Plugin Output of hundreds of KB (package lists, certificate dumps) is kept up to
            # PLUGIN_OUTPUT_MAX_CHARS with a flag on the row - never a reason to fail the row.
            plugin_output, full_length = cap_text(item.plugin_output)
            raw_row = item.raw_row or {}
            if full_length is not None:
                raw_row = {**raw_row, "plugin_output_truncated": True, "plugin_output_length": full_length}
            raw_rows.append((
                raw_id, self.scan_import_id, host_id, item.host_ip, item.host_fqdn, item.netbios_name,
                item.mac_address, item.plugin_id, item.plugin_name, item.severity, item.cvss_v2_score,
                item.cvss_v3_score, list(item.cve_list or []), item.description, item.solution,
                plugin_output, item.vpr_score, item.exploit_available, Jsonb(raw_row),
                item.first_discovered, item.last_observed,
            ))
            cpe, vendor, product, version = extract_software_identity(
                plugin_output, explicit_cpe=raw_row.get("cpe")
            )
            name = item.plugin_name.strip() or item.plugin_id
            base_severity = normalized_severity_from_raw(item.severity, item.cvss_v3_score)
            rule = self._rule_for(name, product, item.cve_list, item.plugin_id)
            norm_rows.append((
                uuid7(), raw_id, name, rule.priority_bucket if rule else base_severity,
                rule.name if rule else None, bool(rule), base_severity, cpe, vendor, product, version,
                item.cve_list[0] if item.cve_list else None,
            ))
        conn = self.db.connection().connection.driver_connection
        with conn.cursor() as cur:
            with cur.copy(f"COPY raw_finding ({', '.join(_RAW_COLUMNS)}) FROM STDIN") as copy:
                copy.set_types(list(_RAW_TYPES))
                for row in raw_rows:
                    copy.write_row(row)
            with cur.copy(f"COPY normalized_finding ({', '.join(_NORM_COLUMNS)}) FROM STDIN") as copy:
                copy.set_types(list(_NORM_TYPES))
                for row in norm_rows:
                    copy.write_row(row)
        from app import cache

        cache.mark_dirty(self.db, "data")  # COPY bypasses the ORM's write tracking
        self.written += len(self.rows)
        self.rows = []
        self.db.commit()


class _Stages:
    """Wall-clock per ingestion stage, for the log and the scale benchmark."""

    def __init__(self):
        self.times: dict[str, float] = {}
        self._t = time.perf_counter()

    def mark(self, stage: str) -> None:
        now = time.perf_counter()
        self.times[stage] = round(self.times.get(stage, 0.0) + now - self._t, 2)
        self._t = now

    def add(self, stage: str, seconds: float) -> None:
        self.times[stage] = round(self.times.get(stage, 0.0) + seconds, 2)


@unscoped_fn
def run_ingestion(
    scan_import_id: uuid.UUID, file_path: str, session_factory: Callable[[], Session], resume: bool = False
) -> None:
    """The background job for one scan: parse -> normalize -> host matching -> insert ->
    grouping -> lifecycle -> scoring, with progress, cancel and resume (app/ingestion/jobs.py).

    Runs under its LOB's heavy-job lock (queued while another job holds it). Every batch
    commits the findings together with the job's resume point (rows_committed), so a
    cancelled, failed or interrupted run continues where it stopped when resumed
    (resume=True): parsed rows already written are skipped, grouping and the lifecycle are
    idempotent, and scoring is redone for the scan's vulnerabilities."""
    from app.ingestion import jobs

    db: Session = session_factory()
    try:
        scan_import = db.get(ScanImport, scan_import_id)
        if scan_import is None:
            logger.error("scan_import %s not found, aborting ingestion", scan_import_id)
            return
        if _PARSERS.get(scan_import.file_format) is None:
            raise ValueError(f"Unsupported file_format '{scan_import.file_format}'")

        def _queued() -> None:
            scan_import.status = "queued"
            scan_import.progress = {**(scan_import.progress or {}), "stage": "queued",
                                    "waiting_for": "another job in this LOB"}
            db.commit()

        with jobs.lob_job_lock(db, str(scan_import.lob_id or "unassigned"), on_wait=_queued):
            db.refresh(scan_import)
            if scan_import.cancel_requested:
                raise jobs.JobCancelled()
            _run_ingestion(db, scan_import, file_path, resume=resume)
    except jobs.JobCancelled:
        logger.info("Ingestion cancelled for scan_import=%s", scan_import_id)
        db.rollback()
        scan_import = db.get(ScanImport, scan_import_id)
        if scan_import is not None:
            scan_import.status = "cancelled"
            scan_import.cancel_requested = False
            scan_import.finished_at = datetime.now(timezone.utc)
            scan_import.error_message = (
                f"Cancelled after {scan_import.rows_committed or 0} rows. Resume to continue, or delete the scan."
            )
            db.commit()
    except Exception as exc:
        logger.exception("Ingestion failed for scan_import=%s", scan_import_id)
        db.rollback()
        scan_import = db.get(ScanImport, scan_import_id)
        if scan_import is not None:
            scan_import.status = "failed"
            scan_import.error_message = str(exc)[:2000]
            scan_import.finished_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()


def _link_advisories_and_cases(db: Session, scan_import_id) -> None:
    """After a scan: link its LOB's vulnerabilities to the vendor advisories held (by CVE or affected product) and
    to open remediation cases that watch one of their CVEs (app/remediation/cases.py). By LOB
    and CVE, never by IP. Each step on its own: a failure here never fails the scan."""
    from app.models.line_of_business import LineOfBusiness
    from app.models.vulnerability_group import VulnerabilityGroup

    try:
        si = db.get(ScanImport, scan_import_id)
        lob = db.get(LineOfBusiness, si.lob_id).name if si is not None and si.lob_id else None
    except Exception:
        logger.exception("Advisory/case linking: LOB lookup failed")
        db.rollback()
        return
    try:
        from app.advisories import store as advisory_store

        q = db.query(VulnerabilityGroup.id)
        if lob:
            q = q.filter(VulnerabilityGroup.lob == lob)
        ids = [r[0] for r in q]
        for start in range(0, len(ids), 20000):
            advisory_store.link_groups(db, ids[start:start + 20000])
        db.commit()
    except Exception:
        logger.exception("Advisory linking after scan failed")
        db.rollback()
    try:
        from app.remediation import cases as remediation_cases

        remediation_cases.link_watched(db, lob=lob)
    except Exception:
        logger.exception("Case watch-linking after scan failed")
        db.rollback()


def _run_ingestion(db: Session, scan_import: ScanImport, file_path: str, resume: bool) -> None:
    from app.ingestion import jobs

    scan_import_id = scan_import.id
    parse_file = _PARSERS[scan_import.file_format]
    # Column mapping, sheet and header row chosen in the import preview (POST /api/scans/upload
    # keeps them on the job's progress record, so a resumed run reads the file the same way).
    options = dict((scan_import.progress or {}).get("import_options") or {})
    parse_stats: dict = {}
    tabular_format = scan_import.file_format in _TABULAR_FORMATS
    if tabular_format:
        parse_file = _with_options(parse_file, options, parse_stats)
    progress = jobs.Progress(scan_import, file_path)
    parsed_already = resume and bool((scan_import.progress or {}).get("parsed"))
    skip = (scan_import.rows_committed or 0) if resume and not parsed_already else 0
    if not resume:
        scan_import.rows_committed = 0
    scan_import.attempts = (scan_import.attempts or 0) + 1
    scan_import.started_at = scan_import.started_at or datetime.now(timezone.utc)
    scan_import.finished_at = None
    scan_import.error_message = None
    scan_import.status = "parsing"
    rows_total = _rows_total(scan_import.file_format, file_path, options) if tabular_format else None
    progress.update("parsing", rows=skip, resumed_from=skip or None, rows_total=rows_total)
    db.commit()

    stages = _Stages()
    finding_count = 0
    hosts_seen: dict = {}
    if not parsed_already:
        writer = _FindingWriter(db, scan_import_id)

        # Assets are resolved per LOB on every identifier the scanner reports, and every host
        # in the scan gets a host_scan record - see app/ingestion/asset_identity.py.
        from app.grouping.pipeline import _resolve_scan_lob

        if scan_import.file_format == "nessus_xml" and not scan_import.policy_name:
            from app.ingestion.nessus_xml_parser import read_policy_name

            scan_import.policy_name = read_policy_name(file_path)
        resolver = AssetResolver(db, _resolve_scan_lob(db, scan_import_id))
        recorder = HostScanRecorder(
            scan_import_id,
            scan_import.scan_timestamp,
            # A .nessus file is the scanner's full result; a CSV export may be filtered.
            # An importer can say its file is not the full result (import option complete=False,
            # e.g. a CrowdStrike run that could not read every detection): then nothing closes.
            complete_by_default=scan_import.file_format in _COMPLETE_FORMATS and options.get("complete", True) is not False,
            fallback_time=scan_import.uploaded_at,
        )
        if skip:
            # A resumed run: host_scan rows are only written after the whole file is read, so
            # any left by a run that died exactly then are rebuilt here.
            from app.models.host_scan import HostScan

            db.query(HostScan).filter(HostScan.scan_import_id == scan_import_id).delete(synchronize_session=False)
        stages.mark("setup")
        # Batches commit as they go; the assets and the scan row stay loaded across those
        # commits instead of being re-read one by one after each.
        db.expire_on_commit = False

        unnamed = 0
        columns_seen: list[str] = []
        clock = time.perf_counter
        t_parse = t_match = t_write = 0.0
        consumed = 0
        last_tick = clock()
        items = iter(parse_file(file_path))
        while True:
            t0 = clock()
            item = next(items, None)
            t1 = clock()
            t_parse += t1 - t0
            if item is None:
                break
            consumed += 1
            if item.plugin_name == f"Plugin {item.plugin_id}":
                unnamed += 1
                if not columns_seen:
                    columns_seen = list(((item.raw_row or {}).get("source_columns") or {}).keys())
            host = resolver.resolve(item)
            hosts_seen[host.id] = host
            recorder.observe(host, item)
            t2 = clock()
            t_match += t2 - t1
            if consumed % 1000 == 0 and t2 - last_tick >= 1.0:
                # Between batches too, so a small or slow file shows rows moving at once.
                last_tick = t2
                progress.update("inserting", rows=consumed, findings=finding_count,
                                skipped_rows=parse_stats.get("skipped_rows") or None)
                db.commit()
            if item.host_only:
                continue
            finding_count += 1
            if consumed <= skip:
                continue  # written by the earlier attempt
            writer.add(host.id, item)
            if writer.full():
                if scan_import.status != "normalizing":
                    scan_import.status = "normalizing"
                scan_import.finding_count = finding_count
                scan_import.rows_committed = consumed
                progress.stage_seconds.update(parse=round(t_parse, 1), host_matching=round(t_match, 1),
                                              insert=round(t_write, 1))
                progress.update("inserting", rows=consumed, findings=finding_count)
                writer.flush()  # commits the batch and the resume point together
                t_write += clock() - t2
                jobs.check_cancel(db, scan_import_id)

        t2 = clock()
        scan_import.rows_committed = consumed
        writer.flush()
        t_write += clock() - t2
        stages.add("parse", t_parse)
        stages.add("host_matching", t_match)
        stages.add("insert+normalize", t_write)
        stages.mark("_ingest_loop")
        if tabular_format and not consumed and not skip:
            # Nothing usable in the file: say why, instead of a "complete" scan with nothing in it.
            raise ValueError(_nothing_read_message(scan_import.filename, parse_stats))
        scan_import.host_count = recorder.flush(db, hosts_seen)
        if scan_import.scan_timestamp is None and recorder.latest_file_time is not None:
            # A file uploaded without a scan date (a CSV export, a .nessus) is dated by what the
            # scanner wrote in it (latest HOST_END / Last Observed), not by the upload.
            scan_import.scan_timestamp = recorder.latest_file_time
        stages.mark("host_scan_records")
        db.expire_on_commit = True
        if finding_count and unnamed >= finding_count * 0.9:
            # Not a failure - the findings are usable - but say plainly why names are missing.
            scan_import.error_message = (
                "No vulnerability-name column was recognised, so findings are named by plugin ID. "
                "Expected a column such as 'Vulnerability Name', 'Plugin Name' or 'Name'. "
                f"Columns in the file: {', '.join(columns_seen[:25]) or 'none detected'}."
            )[:2000]
        skipped = parse_stats.get("skipped_rows") or 0
        if skipped:
            note = (f"{skipped} row{'s' if skipped != 1 else ''} skipped: "
                    + "; ".join(parse_stats.get("skipped_examples") or []) + ".")
            scan_import.error_message = ((scan_import.error_message + " ") if scan_import.error_message else "") + note
        scan_import.finding_count = finding_count
        progress.update("grouping", rows=consumed, findings=finding_count, parsed=True,
                        skipped_rows=skipped or None, rows_total=consumed + skipped if tabular_format else rows_total)
    else:
        finding_count = scan_import.finding_count or 0
        progress.update("grouping", resumed_at="grouping")

    scan_import.status = "deduping"
    db.commit()
    stages.mark("_status")
    content_changed: set[str] = set()

    def _grouped(rows: int, vulns: int) -> None:
        # Grouping runs in one transaction (a server-side cursor), so its progress is written
        # on a separate connection: "Unifying: N of M findings, K vulnerabilities".
        jobs.write_progress_side(scan_import_id, {
            "grouped": rows, "vulnerabilities": vulns, "done": rows, "total": finding_count,
            "percent": round(70.0 + 10.0 * min(1.0, rows / finding_count), 1) if finding_count else 72.0,
        })

    touched_dedup_keys = group_scan_findings(
        db, scan_import_id, changed=content_changed, on_batch=lambda: jobs.check_cancel(db, scan_import_id),
        on_progress=_grouped,
    )
    stages.mark("grouping")
    if finding_count >= ANALYZE_AFTER_FINDINGS:
        # A large import changes the tables' shape faster than autovacuum notices; the
        # set-based lifecycle and scoring queries that follow plan on fresh statistics.
        try:
            db.execute(text("ANALYZE vulnerability_group, host_asset, host_scan, vuln_host_state"))
            db.commit()
            _vacuum_finding_tables(db)
        except Exception:
            logger.warning("ANALYZE after import failed", exc_info=True)
            db.rollback()
        stages.mark("analyze")
    jobs.check_cancel(db, scan_import_id)
    progress.stage_seconds.update({k: v for k, v in stages.times.items() if not k.startswith("_")})
    progress.update("lifecycle")
    db.commit()

    # This scan's step in the LOB's history: per-host open/fixed, auto-close, reopen, and
    # first-seen dates - see app/remediation/lifecycle.py. A rescan is applied
    # incrementally (only changed pairs written, fixed pairs closed in one UPDATE); an
    # out-of-order or pre-upgrade history is replayed in full.
    lifecycle_keys: set[str] = set()
    try:
        from sqlalchemy import func as _f

        from app.models.host_scan import VulnHostState
        from app.models.vulnerability_group import VulnerabilityGroup
        from app.remediation.lifecycle import refresh_after_scan

        def _open_sets() -> dict:
            # Count plus an order-independent hash of the open hosts: a rescan that fixes
            # one host and opens another keeps the count but changes the set.
            return {
                k: (n, h) for k, n, h in db.query(
                    VulnHostState.group_key, _f.count(VulnHostState.id),
                    _f.sum(_f.hashtext(_f.cast(VulnHostState.host_asset_id, String))),
                ).filter(VulnHostState.status == "open").group_by(VulnHostState.group_key)
            }

        result = refresh_after_scan(db, scan_import_id, before_full_replay=_open_sets)
        changed = result.get("changed")
        if changed is None and result.get("before") is not None:
            before, after = result["before"], _open_sets()
            changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
        # Blast radius = open hosts: a rescan that closed (or reopened) hosts of OTHER
        # vulnerabilities changes their score too, so they are rescored with this scan's.
        if changed:
            changed = list(changed)
            for start in range(0, len(changed), 5000):
                lifecycle_keys |= {
                    row[0] for row in db.query(VulnerabilityGroup.dedup_key)
                    .filter(VulnerabilityGroup.group_key.in_(changed[start:start + 5000])).distinct()
                }
    except Exception:
        logger.exception("Post-scan reconcile failed for scan_import=%s", scan_import_id)
        db.rollback()

    stages.mark("lifecycle")
    # What to rescore: only the vulnerabilities this scan changed - groups it created or whose
    # content it changed, those whose open hosts changed (here or, through blast radius, in
    # other vulnerabilities), groups not scored yet, and those to which it added a scanner
    # fact the score reads. A rescan of the same hosts rescores almost nothing; the rest keep
    # the scores they have, which is what a full rescore would give them (tested in
    # tests/test_incremental_rescore.py). Intel is not re-read: scoring uses the cached feeds.
    touched_dedup_keys |= lifecycle_keys
    rescore_keys = content_changed | lifecycle_keys
    try:
        from app.prioritization.pipeline import keys_needing_rescore

        rescore_keys |= keys_needing_rescore(db, touched_dedup_keys - rescore_keys, scan_import_id)
    except Exception:
        logger.exception("Finding what to rescore failed for scan_import=%s; rescoring all", scan_import_id)
        db.rollback()
        rescore_keys = set(touched_dedup_keys)
    stages.mark("rescore_set")
    # Tickets: a rescan that closed (or reopened) their vulnerabilities verifies (or reopens) them.
    try:
        from app.remediation.ticketing import refresh_verification

        refresh_verification(db)
    except Exception:
        logger.exception("Ticket verification after scan failed")
        db.rollback()
    stages.mark("ticket_verification")
    _link_advisories_and_cases(db, scan_import_id)
    stages.mark("advisories_cases")

    # The findings and unique vulnerabilities are complete and visible now; scoring
    # follows. It used to run first, so on a network where the public intel sites are slow
    # or blocked the upload sat in "deduping" until scoring finished.
    scan_import = db.get(ScanImport, scan_import_id)
    progress.scan = scan_import
    scan_import.finding_count = finding_count
    scan_import.groups_total = len(touched_dedup_keys)
    scan_import.status = "complete"
    progress.stage_seconds.update({k: v for k, v in stages.times.items() if not k.startswith("_")})
    # Vulnerabilities whose score stands as it is count as scored from the start.
    reused = len(touched_dedup_keys - rescore_keys)
    from app.prioritization.queue import auto_enabled, queue_keys

    manual = not auto_enabled(db)
    if not manual:
        progress.update("scoring", scored=0, to_score=len(rescore_keys), rescored=len(rescore_keys), unchanged=reused)
    db.commit()

    # Score at upload - only with automatic prioritization on. Off (the default), the
    # vulnerabilities this scan changed join the pending queue and keep the scores they have
    # (new ones stay unscored) until an admin runs prioritization (app/prioritization/queue.py).
    prioritized = 0
    if manual:
        try:
            queue_keys(db, rescore_keys)
        except Exception:
            logger.exception("Queueing for prioritization failed for scan_import=%s", scan_import_id)
            db.rollback()
            scan_import = db.get(ScanImport, scan_import_id)
            progress.scan = scan_import
        stages.mark("scoring")
        scan_import.finding_count = finding_count
        scan_import.groups_total = len(touched_dedup_keys)
        scan_import.groups_prioritized = reused
        scan_import.status = "complete"
        scan_import.finished_at = datetime.now(timezone.utc)
        progress.stage_seconds.update({k: v for k, v in stages.times.items() if not k.startswith("_")})
        progress.update("done", scored=0, to_score=0, rescored=0, unchanged=reused,
                        queued_for_prioritization=len(rescore_keys), prioritization="manual")
        db.commit()
        LAST_STAGE_TIMINGS.clear()
        LAST_STAGE_TIMINGS.update({k: v for k, v in stages.times.items() if not k.startswith("_")})
        logger.info("Ingestion complete for scan_import=%s, %d findings, %d groups, %d queued for prioritization; "
                    "stage seconds %s", scan_import_id, finding_count, len(touched_dedup_keys), len(rescore_keys),
                    LAST_STAGE_TIMINGS)
        return
    try:
        from app.db.session import SessionLocal
        from app.ingestion.handoff import rescore_keys as rescore_dedup_keys

        def _progress(done: int, _total: int) -> None:
            # Per scored chunk: the scan shows "N of M scored" while scoring runs.
            # The last chunk is reported when the whole run (exception flags too) is done.
            nonlocal prioritized
            prioritized = reused + min(done, _total - 1)
            scan_import.groups_prioritized = prioritized
            progress.update("scoring", scored=done, to_score=_total)
            db.commit()
            jobs.check_cancel(db, scan_import_id)

        prioritized = reused
        if not rescore_keys or rescore_dedup_keys(
            db, rescore_keys, session_factory=SessionLocal,
            label=f"Scoring {scan_import.filename}", progress_cb=_progress,
        ):
            prioritized = len(touched_dedup_keys)
    except jobs.JobCancelled:
        raise
    except Exception:
        logger.exception("Scoring at upload failed for scan_import=%s", scan_import_id)
        db.rollback()
        scan_import = db.get(ScanImport, scan_import_id)
        progress.scan = scan_import
    stages.mark("scoring")

    scan_import.finding_count = finding_count
    scan_import.groups_total = len(touched_dedup_keys)
    scan_import.groups_prioritized = prioritized
    scan_import.status = "complete"
    scan_import.finished_at = datetime.now(timezone.utc)
    progress.stage_seconds.update({k: v for k, v in stages.times.items() if not k.startswith("_")})
    progress.update("done", scored=len(rescore_keys) if prioritized == len(touched_dedup_keys) else prioritized - reused,
                    to_score=len(rescore_keys), rescored=len(rescore_keys), unchanged=reused)
    db.commit()
    LAST_STAGE_TIMINGS.clear()
    LAST_STAGE_TIMINGS.update({k: v for k, v in stages.times.items() if not k.startswith("_")})
    logger.info(
        "Ingestion complete for scan_import=%s, %d findings, %d groups; stage seconds %s",
        scan_import_id,
        finding_count,
        len(touched_dedup_keys),
        LAST_STAGE_TIMINGS,
    )
