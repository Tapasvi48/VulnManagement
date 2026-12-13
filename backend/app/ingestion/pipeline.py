"""Orchestrates parse -> normalize -> host resolution for one uploaded scan.

Runs inside a FastAPI BackgroundTasks job, so it owns its own DB session
(the request-scoped session is gone by the time this executes).
"""

import logging
import uuid
from collections.abc import Callable, Iterator

from sqlalchemy.orm import Session

from app.grouping.pipeline import group_scan_findings
from app.ingestion.asset_identity import AssetResolver, HostScanRecorder
from app.ingestion.nessus_csv_parser import parse_nessus_csv_file, parse_nessus_xlsx_file
from app.ingestion.nessus_xml_parser import ParsedHostFinding, parse_nessus_file
from app.ingestion.normalizer import extract_software_identity, normalized_severity_from_raw
from app.models.finding import NormalizedFinding, RawFinding
from app.prioritization.sop_matcher import find_matching_sop_rule, load_active_rules
from app.models.host_asset import HostAsset
from app.models.scan_import import ScanImport
from app.db.lob_scope import unscoped_fn

logger = logging.getLogger(__name__)

BATCH_SIZE = 500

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
# Formats that hold the source's full result for every host in them (so a finding missing
# from a host is fixed there). A CSV export may be filtered, so it is not one of them.
_COMPLETE_FORMATS = ("nessus_xml", "crowdstrike_spotlight")


def _flush_batch(db: Session, batch: list[RawFinding]) -> None:
    db.add_all(batch)
    db.flush()

    # SOP rules are evaluated at ingestion: a match overrides the normalized severity with the
    # rule's target bucket and records the badge + the pre-override severity on the finding.
    # Rules are loaded once per batch so a thousand-finding upload is not a query per row.
    sop_rules = load_active_rules(db)

    for raw in batch:
        cpe, vendor, product, version = extract_software_identity(
            raw.plugin_output, explicit_cpe=(raw.raw_row or {}).get("cpe")
        )
        base_severity = normalized_severity_from_raw(raw.severity, raw.cvss_v3_score)
        rule = find_matching_sop_rule(
            db,
            vulnerability_name=raw.plugin_name.strip() or raw.plugin_id,
            software_product=product,
            cve_list=raw.cve_list,
            plugin_ids={raw.plugin_id},
            rules=sop_rules,
        )
        db.add(
            NormalizedFinding(
                raw_finding_id=raw.id,
                vulnerability_name=raw.plugin_name.strip() or raw.plugin_id,
                normalized_severity=rule.priority_bucket if rule else base_severity,
                sop_rule_name=rule.name if rule else None,
                severity_overridden=bool(rule),
                original_normalized_severity=base_severity,
                cpe=cpe,
                oem_vendor=vendor,
                software_product=product,
                software_version=version,
                primary_cve=raw.cve_list[0] if raw.cve_list else None,
            )
        )

    db.commit()


@unscoped_fn
def run_ingestion(
    scan_import_id: uuid.UUID, file_path: str, session_factory: Callable[[], Session]
) -> None:
    db: Session = session_factory()
    try:
        scan_import = db.get(ScanImport, scan_import_id)
        if scan_import is None:
            logger.error("scan_import %s not found, aborting ingestion", scan_import_id)
            return

        parse_file = _PARSERS.get(scan_import.file_format)
        if parse_file is None:
            raise ValueError(f"Unsupported file_format '{scan_import.file_format}'")

        scan_import.status = "parsing"
        db.commit()

        batch: list[RawFinding] = []
        finding_count = 0

        # Assets are resolved per LOB on every identifier the scanner reports, and every host
        # in the scan gets a host_scan record - see app/ingestion/asset_identity.py.
        from app.grouping.pipeline import _resolve_scan_lob

        if scan_import.file_format == "nessus_xml" and not scan_import.policy_name:
            from app.ingestion.nessus_xml_parser import read_policy_name

            scan_import.policy_name = read_policy_name(file_path)
        resolver = AssetResolver(db, _resolve_scan_lob(db, scan_import_id))
        recorder = HostScanRecorder(
            scan_import_id,
            scan_import.scan_timestamp or scan_import.uploaded_at,
            # A .nessus file is the scanner's full result; a CSV export may be filtered.
            complete_by_default=scan_import.file_format in _COMPLETE_FORMATS,
        )
        hosts_seen: dict = {}

        unnamed = 0
        columns_seen: list[str] = []
        for item in parse_file(file_path):
            if item.plugin_name == f"Plugin {item.plugin_id}":
                unnamed += 1
                if not columns_seen:
                    columns_seen = list(((item.raw_row or {}).get("source_columns") or {}).keys())
            host = resolver.resolve(item)
            hosts_seen[host.id] = host
            recorder.observe(host, item)
            if item.host_only:
                continue

            batch.append(
                RawFinding(
                    scan_import_id=scan_import_id,
                    host_asset_id=host.id,
                    host_ip=item.host_ip,
                    host_fqdn=item.host_fqdn,
                    netbios_name=item.netbios_name,
                    mac_address=item.mac_address,
                    plugin_id=item.plugin_id,
                    plugin_name=item.plugin_name,
                    severity=item.severity,
                    cvss_v2_score=item.cvss_v2_score,
                    cvss_v3_score=item.cvss_v3_score,
                    cve_list=item.cve_list,
                    description=item.description,
                    solution=item.solution,
                    plugin_output=item.plugin_output,
                    vpr_score=item.vpr_score,
                    exploit_available=item.exploit_available,
                    raw_row=item.raw_row,
                )
            )
            finding_count += 1

            if len(batch) >= BATCH_SIZE:
                scan_import.status = "normalizing"
                _flush_batch(db, batch)
                batch = []

        if batch:
            _flush_batch(db, batch)
        scan_import.host_count = recorder.flush(db, hosts_seen)
        if finding_count and unnamed >= finding_count * 0.9:
            # Not a failure - the findings are usable - but say plainly why names are missing.
            scan_import.error_message = (
                "No vulnerability-name column was recognised, so findings are named by plugin ID. "
                "Expected a column such as 'Vulnerability Name', 'Plugin Name' or 'Name'. "
                f"Columns in the file: {', '.join(columns_seen[:25]) or 'none detected'}."
            )[:2000]

        scan_import.status = "deduping"
        db.commit()
        touched_dedup_keys = group_scan_findings(db, scan_import_id)

        # Replay this LOB's scan history: per-host open/fixed, auto-close, reopen, and
        # first-seen dates - see app/remediation/lifecycle.py.
        try:
            from sqlalchemy import func as _f

            from app.models.host_scan import VulnHostState
            from app.models.vulnerability_group import VulnerabilityGroup
            from app.remediation.lifecycle import refresh_after_scan

            def _open_counts() -> dict:
                return dict(db.query(VulnHostState.group_key, _f.count(VulnHostState.id))
                            .filter(VulnHostState.status == "open").group_by(VulnHostState.group_key).all())

            before = _open_counts()
            refresh_after_scan(db, scan_import_id)
            after = _open_counts()
            # Blast radius = open hosts: a rescan that closed (or reopened) hosts of OTHER
            # vulnerabilities changes their score too, so they are rescored with this scan's.
            changed = {k for k in set(before) | set(after) if before.get(k, 0) != after.get(k, 0)}
            if changed:
                touched_dedup_keys |= {
                    row[0] for row in db.query(VulnerabilityGroup.dedup_key)
                    .filter(VulnerabilityGroup.group_key.in_(changed)).all()
                }
        except Exception:
            logger.exception("Post-scan reconcile failed for scan_import=%s", scan_import_id)
            db.rollback()

        # Tickets: a rescan that closed (or reopened) their vulnerabilities verifies (or reopens) them.
        try:
            from app.remediation.ticketing import refresh_verification

            refresh_verification(db)
        except Exception:
            logger.exception("Ticket verification after scan failed")
            db.rollback()

        # The findings and unique vulnerabilities are complete and visible now; scoring
        # follows. It used to run first, so on a network where the public intel sites are slow
        # or blocked the upload sat in "deduping" until scoring finished.
        scan_import.finding_count = finding_count
        scan_import.groups_total = len(touched_dedup_keys)
        scan_import.status = "complete"
        db.commit()

        # Score at upload. This was disabled while scoring made one model call per
        # vulnerability; the score is now arithmetic over cached intel, so a new scan is
        # prioritized - and gets its deadlines - without anyone pressing Rescore.
        prioritized = 0
        try:
            from app.db.session import SessionLocal
            from app.prioritization.pipeline import prioritize_dedup_keys

            if touched_dedup_keys and prioritize_dedup_keys(
                db, touched_dedup_keys, session_factory=SessionLocal,
                label=f"Scoring {scan_import.filename}",
            ):
                prioritized = len(touched_dedup_keys)
        except Exception:
            logger.exception("Scoring at upload failed for scan_import=%s", scan_import_id)
            db.rollback()
            scan_import = db.get(ScanImport, scan_import_id)

        scan_import.finding_count = finding_count
        scan_import.groups_total = len(touched_dedup_keys)
        scan_import.groups_prioritized = prioritized
        scan_import.status = "complete"
        db.commit()
        logger.info(
            "Ingestion complete for scan_import=%s, %d findings, %d groups",
            scan_import_id,
            finding_count,
            len(touched_dedup_keys),
        )
    except Exception as exc:
        logger.exception("Ingestion failed for scan_import=%s", scan_import_id)
        db.rollback()
        scan_import = db.get(ScanImport, scan_import_id)
        if scan_import is not None:
            scan_import.status = "failed"
            scan_import.error_message = str(exc)[:2000]
            db.commit()
    finally:
        db.close()
