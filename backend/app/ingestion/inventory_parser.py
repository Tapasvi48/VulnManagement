"""Parse an uploaded inventory spreadsheet (CSV or XLSX) into columns + row dicts.

Used by the inventory upload endpoint (to detect columns for the mapping UI) and by the
matcher (to iterate rows). Values are coerced to stripped strings; blank cells become "".

The header is the first row that looks like column names (a title line above the table is
skipped), or the row the user picked in the import preview; for a workbook, the sheet with
the best header or the one picked (app/ingestion/tabular.py).
"""

import re

from app.ingestion.tabular import TabularError, open_table

from app.csv_limits import raise_field_limit

raise_field_limit()  # Tenable Plugin Output cells exceed csv's 131072-character default

# Column names an inventory usually has - only used to find the header row.
_KNOWN = {
    "hostname", "host", "hostnamefqdn", "fqdn", "dnsname", "name", "nodename", "devicename", "assetname", "ip",
    "ipaddress", "managementip", "mgmtip", "oamip", "netbios", "netbiosname", "nodetype", "type", "devicetype", "owner",
    "owneremail", "criticality", "businesscriticality", "vendor", "oem", "hardwarevendor", "hardwaremakeoem", "msp",
    "supportorg", "environment", "env", "site", "location", "region", "circle", "lob", "model", "serial",
    "serialnumber", "os", "operatingsystem", "edr", "edrinstalled", "internetexposed", "internetfacing", "exposure",
    "domainname", "domain", "nename", "netype", "osversion", "softwareversion", "swversion", "ossoftwareversion",
}


def norm(header: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(header or "").lower())


def is_inventory_header(cell: str) -> bool:
    return norm(cell) in _KNOWN


def parse_inventory(contents: bytes, file_format: str, sheet: str | None = None,
                    header_row: int | None = None) -> tuple[list[str], list[dict[str, str]]]:
    """Returns (columns, rows). Each row is a dict keyed by column header. Raises
    TabularError (a ValueError) with a message for the user when the file cannot be read."""
    if file_format not in ("csv", "xlsx"):
        raise ValueError(f"Unsupported inventory format '{file_format}'")
    try:
        table = open_table(content=contents, fmt=file_format, sheet=sheet, header_row=header_row,
                           known=is_inventory_header)
    except TabularError as exc:
        if str(exc) == "The file is empty.":
            return [], []
        raise
    try:
        rows = [row for _number, row in table.records()]
    finally:
        table.close()
    return table.columns, rows
