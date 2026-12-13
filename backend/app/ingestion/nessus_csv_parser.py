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


def _xlsx_rows(file_path: str) -> tuple[list[str], Iterator[dict]]:
    """Header row + data rows of the first sheet. Header = the first row with at least three
    non-empty cells, so a title line above the table is skipped."""
    from openpyxl import load_workbook

    wb = load_workbook(file_path, read_only=True, data_only=True)
    # The sheet with the most recognisable Tenable headers (a workbook may open on a summary).
    best = None
    for sheet in wb.worksheets:
        for index, row in enumerate(sheet.iter_rows(values_only=True, max_row=30)):
            cells = ["" if c is None else str(c).strip() for c in row]
            score = _known_headers(cells)
            if score >= 2 and (best is None or score > best[0]):
                best = (score, sheet, index, cells)
    if best is None:
        return [], iter(())
    _, sheet, header_index, headers = best
    rows = sheet.iter_rows(values_only=True, min_row=header_index + 2)

    def data() -> Iterator[dict]:
        for row in rows:
            values = ["" if c is None else (c.isoformat() if hasattr(c, "isoformat") else str(c)) for c in row]
            if not any(v.strip() for v in values):
                continue
            yield {h: (values[i] if i < len(values) else "") for i, h in enumerate(headers) if h}

    return [h for h in headers if h], data()


def parse_nessus_xlsx_file(file_path: str) -> Iterator[ParsedHostFinding]:
    """An Excel export of the same columns as the CSV (Tenable SC / Nessus report sheets)."""
    headers, rows = _xlsx_rows(file_path)
    yield from _parse_rows(headers, rows)


def parse_nessus_csv_file(file_path: str) -> Iterator[ParsedHostFinding]:
    """Parse a Nessus/Tenable.sc CSV scan export, yielding one record per row."""
    import itertools

    # Streamed: only the first 30 lines are held (to find the header); the rest is read row
    # by row, so a multi-GB export costs no more memory than a small one.
    with open(file_path, newline="", encoding=_encoding(file_path)) as f:
        # Skip report lines above the table: the header is the first line (of 30) that names
        # at least two columns this parser knows.
        head = list(itertools.islice(f, 30))
        start = 0
        for i, row in enumerate(csv.reader(head)):
            if _known_headers(row) >= 2:
                start = i
                break
        reader = csv.DictReader(itertools.chain(head[start:], f))
        if reader.fieldnames is None:
            return
        yield from _parse_rows(list(reader.fieldnames), reader)


def _encoding(file_path: str) -> str:
    """Excel's "Unicode text" CSVs are UTF-16; everything else is read as UTF-8 (BOM ok)."""
    with open(file_path, "rb") as f:
        head = f.read(4)
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    return "utf-8-sig"


def _parse_rows(fieldnames: list[str], reader) -> Iterator[ParsedHostFinding]:
    """Rows (dicts keyed by the file's own headers) -> findings. Shared by CSV and Excel."""
    if True:  # keeps the original indentation of the body below
        field_for: dict[str, str] = {}
        for header in fieldnames:
            canonical = _HEADER_ALIASES.get(_normalize_header(header))
            if canonical and canonical not in field_for:
                field_for[canonical] = header

        def get(row: dict, canonical: str) -> str | None:
            header = field_for.get(canonical)
            return _clean(row.get(header)) if header else None

        for row in reader:
            plugin_id = get(row, "plugin_id") or ""
            plugin_name = get(row, "plugin_name") or ""
            if not plugin_id and not plugin_name:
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

            source_columns = {
                header: _clean(row.get(header)) for header in fieldnames
            }

            yield ParsedHostFinding(
                host_ip=get(row, "host"),
                host_fqdn=get(row, "fqdn"),
                netbios_name=get(row, "netbios_name"),
                mac_address=get(row, "mac_address"),
                host_id_ext=get(row, "host_id_ext"),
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
                    "first_discovered": get(row, "first_discovered"),
                    "last_observed": get(row, "last_observed"),
                    "vuln_publication_date": get(row, "vuln_publication_date"),
                    "patch_publication_date": get(row, "patch_publication_date"),
                    "remarks": get(row, "remarks"),
                    "source_columns": source_columns,
                },
            )
