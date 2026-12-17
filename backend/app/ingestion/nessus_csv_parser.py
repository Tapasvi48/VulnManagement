"""Parser for Nessus/Tenable.sc CSV scan exports.

Column layout is not fixed - Nessus/Tenable.sc lets the analyst choose which columns to
include when exporting, and Tenable.sc's own "Vulnerability Export" carries far more columns
than a plain Nessus report (Family, Repository, VPR, STIG Severity, CVSS vectors/temporal
scores, discovery/publication dates, exploit metadata, etc.). Headers are matched
case-insensitively against known aliases below; every recognized field is promoted onto the
same ParsedHostFinding shape the XML parser produces, and every column - recognized or not -
is also copied verbatim into raw_row["source_columns"] (keyed by the exact original header)
so nothing is ever lost regardless of which scanner/export variant produced the file.
"""

import csv
import re
from collections.abc import Iterator

from app.ingestion.nessus_xml_parser import ParsedHostFinding
from app.ingestion.scan_dates import parse_scan_date

from app.csv_limits import cap_text, raise_field_limit

raise_field_limit()  # Tenable Plugin Output cells exceed csv's 131072-character default

_RISK_TO_SEVERITY = {
    "none": 0, "info": 0, "informational": 0,
    "low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4,
}


def _severity_value(value: str | None) -> int | None:
    """The "Severity" column: numeric 0-4 in Nessus exports, but text ("Critical", "High",
    "Info") in Tenable Security Center and Tenable.io exports. Unknown text -> None, so the
    Risk / CVSS fallback decides instead of the finding silently becoming informational."""
    number = _to_int(value)
    if number is not None:
        return number if 0 <= number <= 4 else None
    if value:
        return _RISK_TO_SEVERITY.get(value.strip().lower())
    return None

# Normalized (lowercased, alnum-only) CSV header -> canonical field name.
_HEADER_ALIASES = {
    "pluginid": "plugin_id",
    "plugin": "plugin_id",
    "cve": "cve",
    "cvss": "cvss_v2_score",
    "cvssv2basescore": "cvss_v2_score",
    "cvssv20basescore": "cvss_v2_score",
    "cvssv3basescore": "cvss_v3_score",
    "cvssv30basescore": "cvss_v3_score",
    "risk": "risk",
    "riskfactor": "risk",
    "severity": "severity_num",
    "host": "host",
    "ipaddress": "host",
    "protocol": "protocol",
    "port": "port",
    "name": "plugin_name",
    "pluginname": "plugin_name",
    "vulnerabilityname": "plugin_name",
    "vulnerability": "plugin_name",
    "title": "plugin_name",
    "plugintext": "plugin_output",
    "output": "plugin_output",
    "seealso": "see_also",
    "references": "see_also",
    "firstdiscovered": "first_discovered",
    "firstseen": "first_discovered",
    "lastobserved": "last_observed",
    "lastseen": "last_observed",
    "vulnpublicationdate": "vuln_publication_date",
    "vulnerabilitypublicationdate": "vuln_publication_date",
    "patchpublicationdate": "patch_publication_date",
    "remarks": "remarks",
    "remark": "remarks",
    "family": "plugin_family",
    "synopsis": "synopsis",
    "description": "description",
    "solution": "solution",
    "stepstoremediate": "solution",
    "pluginoutput": "plugin_output",
    "fqdn": "fqdn",
    "dnsname": "fqdn",
    "netbiosname": "netbios_name",
    "netbios": "netbios_name",
    "macaddress": "mac_address",
    "cpe": "cpe",
    "exploit": "exploit_available",
    "vulnerabilitypriorityrating": "vpr_score",
    "vpr": "vpr_score",
    "hostid": "host_id_ext",
    # Common spellings in other tools' and hand-made sheets.
    "ip": "host",
    "ipv4": "host",
    "hostip": "host",
    "assetip": "host",
    "hostname": "fqdn",
    "cves": "cve",
    "cveid": "cve",
    "cvssv3": "cvss_v3_score",
    "cvssv2": "cvss_v2_score",
    "vulnerabilitytitle": "plugin_name",
    "finding": "plugin_name",
    "findingname": "plugin_name",
    "findingtitle": "plugin_name",
    "sev": "risk",
    # Temporal scores and vectors are part of the scanner's default visible columns but were
    # previously unmapped, so they only survived inside raw_row under their original header.
    # Naming them here puts them on ParsedHostFinding like every other default scan field.
    "cvssv2temporalscore": "cvss_v2_temporal_score",
    "cvssv3temporalscore": "cvss_v3_temporal_score",
    "cvssv20temporalscore": "cvss_v2_temporal_score",
    "cvssv30temporalscore": "cvss_v3_temporal_score",
    "cvssv2vector": "cvss_v2_vector",
    "cvssv3vector": "cvss_v3_vector",
    "cvssv20vector": "cvss_v2_vector",
    "cvssv30vector": "cvss_v3_vector",
    "exploitease": "exploit_ease",
    # The rest of a Tenable.sc vulnerability export (every column of its default export).
    "repository": "repository",
    "stigseverity": "stig_severity",
    "exploitframeworks": "exploit_frameworks",
    "bid": "bid",
    "crossreferences": "cross_references",
    "xref": "cross_references",
    "securityendoflifedate": "security_eol_date",
    "endoflifedate": "security_eol_date",
    "pluginpublicationdate": "plugin_publication_date",
    "pluginmodificationdate": "plugin_modification_date",
    "checktype": "check_type",
    "version": "plugin_version",
    "pluginversion": "plugin_version",
    "recastriskcomment": "recast_risk_comment",
    "acceptriskcomment": "accept_risk_comment",
    "agentid": "agent_id",
    "agentuuid": "agent_id",
    "tenableuuid": "host_id_ext",
    "hostuuid": "host_id_ext",
}


def _normalize_header(header: str) -> str:
    return "".join(ch for ch in header.strip().lower() if ch.isalnum())


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _to_float(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _to_int(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(float(value))
    except ValueError:
        return None


def _to_bool(value: str | None) -> bool | None:
    if not value:
        return None
    lowered = value.strip().lower()
    if lowered in ("yes", "true", "1"):
        return True
    if lowered in ("no", "false", "0"):
        return False
    return None


def _split_cves(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in re.split(r"[,\n;]+", value) if part.strip()]


def _severity_from_risk(
    risk: str | None, cvss_v3: float | None, cvss_v2: float | None
) -> int:
    if risk:
        mapped = _RISK_TO_SEVERITY.get(risk.strip().lower())
        if mapped is not None:
            return mapped

    score = cvss_v3 if cvss_v3 is not None else cvss_v2
    if score is None:
        return 0
    if score >= 9.0:
        return 4
    if score >= 7.0:
        return 3
    if score >= 4.0:
        return 2
    if score > 0:
        return 1
    return 0


def _known_headers(cells: list[str]) -> int:
    """How many cells are column names this parser recognises."""
    return sum(1 for c in cells if c and _normalize_header(c) in _HEADER_ALIASES)


def is_known_header(cell: str) -> bool:
    return _normalize_header(cell) in _HEADER_ALIASES


# The fields a scan column can be mapped to (the import preview's dropdowns). A row needs a
# host (IP, DNS name or NetBIOS name) and a vulnerability (name or plugin ID).
SCAN_FIELDS: list[dict] = [
    {"key": "host", "label": "Host IP address", "group": "Host", "required": "host"},
    {"key": "fqdn", "label": "DNS name / hostname", "group": "Host", "required": "host"},
    {"key": "netbios_name", "label": "NetBIOS name", "group": "Host", "required": "host"},
    {"key": "mac_address", "label": "MAC address", "group": "Host"},
    {"key": "host_id_ext", "label": "Scanner host ID (Tenable Host ID)", "group": "Host"},
    {"key": "agent_id", "label": "Agent ID (Nessus Agent UUID)", "group": "Host"},
    {"key": "repository", "label": "Repository", "group": "Host"},
    {"key": "plugin_id", "label": "Plugin / check ID", "group": "Vulnerability", "required": "vuln"},
    {"key": "plugin_name", "label": "Vulnerability name", "group": "Vulnerability", "required": "vuln"},
    {"key": "cve", "label": "CVE(s)", "group": "Vulnerability"},
    {"key": "severity_num", "label": "Severity (0-4 or Critical/High/...)", "group": "Vulnerability"},
    {"key": "risk", "label": "Risk factor", "group": "Vulnerability"},
    {"key": "cvss_v3_score", "label": "CVSS v3 base score", "group": "Vulnerability"},
    {"key": "cvss_v2_score", "label": "CVSS v2 base score", "group": "Vulnerability"},
    {"key": "vpr_score", "label": "VPR score (Vulnerability Priority Rating)", "group": "Vulnerability"},
    {"key": "stig_severity", "label": "STIG severity", "group": "Vulnerability"},
    {"key": "cvss_v3_temporal_score", "label": "CVSS v3 temporal score", "group": "Vulnerability"},
    {"key": "cvss_v2_temporal_score", "label": "CVSS v2 temporal score", "group": "Vulnerability"},
    {"key": "cvss_v3_vector", "label": "CVSS v3 vector", "group": "Vulnerability"},
    {"key": "cvss_v2_vector", "label": "CVSS v2 vector", "group": "Vulnerability"},
    {"key": "port", "label": "Port", "group": "Service"},
    {"key": "protocol", "label": "Protocol", "group": "Service"},
    {"key": "plugin_family", "label": "Plugin family", "group": "Details"},
    {"key": "synopsis", "label": "Synopsis", "group": "Details"},
    {"key": "description", "label": "Description", "group": "Details"},
    {"key": "solution", "label": "Solution", "group": "Details"},
    {"key": "plugin_output", "label": "Plugin output / evidence", "group": "Details"},
    {"key": "see_also", "label": "References (see also)", "group": "Details"},
    {"key": "cpe", "label": "CPE", "group": "Details"},
    {"key": "exploit_available", "label": "Exploit available (Exploit?)", "group": "Exploit"},
    {"key": "exploit_ease", "label": "Exploit ease", "group": "Exploit"},
    {"key": "exploit_frameworks", "label": "Exploit frameworks (Metasploit, Core, CANVAS)", "group": "Exploit"},
    {"key": "bid", "label": "BID", "group": "Details"},
    {"key": "cross_references", "label": "Cross references", "group": "Details"},
    {"key": "check_type", "label": "Check type", "group": "Details"},
    {"key": "plugin_version", "label": "Plugin version", "group": "Details"},
    {"key": "recast_risk_comment", "label": "Recast risk comment", "group": "Risk acceptance"},
    {"key": "accept_risk_comment", "label": "Accept risk comment", "group": "Risk acceptance"},
    {"key": "first_discovered", "label": "First seen", "group": "Dates"},
    {"key": "last_observed", "label": "Last seen", "group": "Dates"},
    {"key": "vuln_publication_date", "label": "Vulnerability published", "group": "Dates"},
    {"key": "patch_publication_date", "label": "Patch published", "group": "Dates"},
    {"key": "plugin_publication_date", "label": "Plugin published", "group": "Dates"},
    {"key": "plugin_modification_date", "label": "Plugin modified", "group": "Dates"},
    {"key": "security_eol_date", "label": "Security end of life date", "group": "Dates"},
    {"key": "remarks", "label": "Remarks", "group": "Details"},
]
SCAN_FIELD_KEYS = {f["key"] for f in SCAN_FIELDS}
_FIELD_LABEL = {f["key"]: f["label"] for f in SCAN_FIELDS}


def guess_mapping(columns: list[str]) -> dict[str, str]:
    """{column: field} for the columns this parser recognises (first column wins a field)."""
    out: dict[str, str] = {}
    taken: set[str] = set()
    for column in columns:
        field = _HEADER_ALIASES.get(_normalize_header(column))
        if field and field in SCAN_FIELD_KEYS and field not in taken:
            out[column] = field
            taken.add(field)
    return out


def check_mapping(columns: list[str], mapping: dict[str, str] | None) -> tuple[dict[str, str], list[str]]:
    """The effective {field: column} for `mapping` ({column: field or ""}; None = guessed),
    and the problems that stop an import (unknown column or field, a field mapped twice, no
    host column, no vulnerability column) - each naming the column or field."""
    problems: list[str] = []
    by_column = guess_mapping(columns) if mapping is None else mapping
    field_for: dict[str, str] = {}
    for column, field in by_column.items():
        if not field or field == "ignore":
            continue
        if column not in columns:
            problems.append(f"Column '{column}' is not in the file (columns: {', '.join(columns[:20])}).")
            continue
        if field not in SCAN_FIELD_KEYS:
            problems.append(f"'{field}' is not a scan field (column '{column}').")
            continue
        if field in field_for:
            problems.append(f"{_FIELD_LABEL[field]} is mapped to two columns: '{field_for[field]}' and '{column}'.")
            continue
        field_for[field] = column
    if not any(k in field_for for k in ("host", "fqdn", "netbios_name")):
        problems.append("Missing required column: a host column (Host IP address, DNS name or NetBIOS name). "
                        f"Columns in the file: {', '.join(columns[:25])}.")
    if not any(k in field_for for k in ("plugin_name", "plugin_id")):
        problems.append("Missing required column: the vulnerability name or plugin ID. "
                        f"Columns in the file: {', '.join(columns[:25])}.")
    return field_for, problems


def _table(file_path: str, fmt: str, sheet: str | None, header_row: int | None):
    from app.ingestion.tabular import open_table

    return open_table(file_path, fmt=fmt, sheet=sheet, header_row=header_row, known=is_known_header)


def parse_nessus_xlsx_file(file_path: str, *, mapping: dict | None = None, sheet: str | None = None,
                           header_row: int | None = None, stats: dict | None = None) -> Iterator[ParsedHostFinding]:
    """An Excel export of the same columns as the CSV (Tenable SC / Nessus report sheets, or
    any sheet with a column mapping). The header is the row that names the most known
    columns, on the sheet that has the best one (a workbook may open on a summary)."""
    table = _table(file_path, "xlsx", sheet, header_row)
    try:
        yield from _parse_rows(table.columns, table.records(), mapping=mapping, stats=stats, header_row=table.header_row)
    finally:
        table.close()


def parse_nessus_csv_file(file_path: str, *, mapping: dict | None = None, sheet: str | None = None,
                          header_row: int | None = None, stats: dict | None = None) -> Iterator[ParsedHostFinding]:
    """Parse a Nessus/Tenable.sc CSV scan export, yielding one record per row.

    Streamed: only the first 30 rows are held (to find the header, skipping report lines
    above the table); the rest is read row by row, so a multi-GB export costs no more memory
    than a small one. UTF-8 (BOM or not), Excel's UTF-16 "Unicode text" and Windows-1252 are
    read; the separator (, ; tab |) is detected."""
    table = _table(file_path, "csv", None, header_row)
    try:
        yield from _parse_rows(table.columns, table.records(), mapping=mapping, stats=stats, header_row=table.header_row)
    finally:
        table.close()


def _skip(stats: dict | None, number: int, reason: str) -> None:
    if stats is None:
        return
    stats["skipped_rows"] = stats.get("skipped_rows", 0) + 1
    examples = stats.setdefault("skipped_examples", [])
    if len(examples) < 5:
        examples.append(f"row {number}: {reason}")


def _parse_rows(fieldnames: list[str], reader, *, mapping: dict | None = None, stats: dict | None = None,
                header_row: int | None = None) -> Iterator[ParsedHostFinding]:
    """Rows ((row number, dict keyed by the file's own headers), or plain dicts) -> findings.
    Shared by CSV and Excel. `mapping` ({column: field}, "" / "ignore" = not imported)
    replaces the header guess entirely; without it the headers are matched by name."""
    if True:  # keeps the original indentation of the body below
        field_for: dict[str, str] = {}
        if mapping:
            for header, canonical in mapping.items():
                if canonical and canonical != "ignore" and canonical in SCAN_FIELD_KEYS and canonical not in field_for:
                    field_for[canonical] = header
        else:
            for header in fieldnames:
                canonical = _HEADER_ALIASES.get(_normalize_header(header))
                if canonical and canonical not in field_for:
                    field_for[canonical] = header
        if stats is not None:
            stats["columns"] = list(fieldnames)
            stats["mapping"] = {v: k for k, v in field_for.items()}
            stats["header_row"] = header_row
            stats.setdefault("rows", 0)
        has_host = any(k in field_for for k in ("host", "fqdn", "netbios_name"))
        mapped_headers = set(field_for.values())
        unmapped_headers = [h for h in fieldnames if h not in mapped_headers]

        def get(row: dict, canonical: str) -> str | None:
            header = field_for.get(canonical)
            return _clean(row.get(header)) if header else None

        number = header_row or 1
        for item in reader:
            if isinstance(item, tuple):
                number, row = item
            else:
                number, row = number + 1, item
            if stats is not None:
                stats["rows"] += 1
            plugin_id = get(row, "plugin_id") or ""
            plugin_name = get(row, "plugin_name") or ""
            if not plugin_id and not plugin_name:
                _skip(stats, number, "no vulnerability name or plugin ID")
                continue
            if has_host and not (get(row, "host") or get(row, "fqdn") or get(row, "netbios_name")):
                _skip(stats, number, "no host (IP address, DNS name or NetBIOS name)")
                continue
            if plugin_id.endswith(".0") and plugin_id[:-2].isdigit():  # Excel stores 19506 as 19506.0
                plugin_id = plugin_id[:-2]
            # Never blank: a blank name made every unnamed plugin dedupe into one "unknown".
            plugin_name = plugin_name or f"Plugin {plugin_id}"

            cvss_v2_score = _to_float(get(row, "cvss_v2_score"))
            cvss_v3_score = _to_float(get(row, "cvss_v3_score"))
            risk = get(row, "risk")
            # "Severity" (0-4, or its text form) is authoritative when present; Risk Factor
            # text and then CVSS are the fallback for exports that omit it.
            severity_num = _severity_value(get(row, "severity_num"))
            severity = (
                severity_num
                if severity_num is not None
                else _severity_from_risk(risk, cvss_v3_score, cvss_v2_score)
            )

            # Columns not mapped to a field, verbatim under their own header (the mapped ones
            # are stored once, under their field - plugin output and descriptions used to be
            # stored twice per finding).
            source_columns = {
                header: cap_text(_clean(row.get(header)))[0] for header in unmapped_headers
            }

            first_text, last_text = get(row, "first_discovered"), get(row, "last_observed")
            yield ParsedHostFinding(
                first_discovered=parse_scan_date(first_text) if first_text else None,
                last_observed=parse_scan_date(last_text) if last_text else None,
                host_ip=get(row, "host"),
                host_fqdn=get(row, "fqdn"),
                netbios_name=get(row, "netbios_name"),
                mac_address=get(row, "mac_address"),
                host_id_ext=get(row, "host_id_ext"),
                agent_id=get(row, "agent_id"),
                repository=get(row, "repository"),
                plugin_id=plugin_id,
                plugin_name=plugin_name,
                severity=severity,
                cvss_v2_score=cvss_v2_score,
                cvss_v3_score=cvss_v3_score,
                cve_list=_split_cves(get(row, "cve")),
                description=get(row, "description"),
                solution=get(row, "solution"),
                plugin_output=get(row, "plugin_output"),
                vpr_score=_to_float(get(row, "vpr_score")),
                exploit_available=_to_bool(get(row, "exploit_available")),
                raw_row={
                    "port": get(row, "port"),
                    "protocol": get(row, "protocol"),
                    "plugin_family": get(row, "plugin_family"),
                    "risk_factor": risk,
                    "cpe": get(row, "cpe"),
                    # Default scan columns with no dedicated raw_finding column. Written under
                    # their canonical key (not just inside source_columns, which is keyed by
                    # whatever header the export happened to use) so readers can look them up
                    # deterministically - see app/api/routes/findings.py.
                    "cvss_v2_temporal_score": get(row, "cvss_v2_temporal_score"),
                    "cvss_v3_temporal_score": get(row, "cvss_v3_temporal_score"),
                    "cvss_v2_vector": get(row, "cvss_v2_vector"),
                    "cvss_v3_vector": get(row, "cvss_v3_vector"),
                    "exploit_ease": get(row, "exploit_ease"),
                    "synopsis": get(row, "synopsis"),
                    "see_also": get(row, "see_also"),
                    "first_discovered": first_text,
                    "last_observed": last_text,
                    "vuln_publication_date": get(row, "vuln_publication_date"),
                    "patch_publication_date": get(row, "patch_publication_date"),
                    "remarks": get(row, "remarks"),
                    "repository": get(row, "repository"),
                    "stig_severity": get(row, "stig_severity"),
                    "exploit_frameworks": get(row, "exploit_frameworks"),
                    "bid": get(row, "bid"),
                    "cross_references": get(row, "cross_references"),
                    "security_eol_date": get(row, "security_eol_date"),
                    "plugin_publication_date": get(row, "plugin_publication_date"),
                    "plugin_modification_date": get(row, "plugin_modification_date"),
                    "check_type": get(row, "check_type"),
                    "plugin_version": get(row, "plugin_version"),
                    "recast_risk_comment": get(row, "recast_risk_comment"),
                    "accept_risk_comment": get(row, "accept_risk_comment"),
                    "agent_id": get(row, "agent_id"),
                    "host_id": get(row, "host_id_ext"),
                    "source_columns": source_columns,
                },
            )
