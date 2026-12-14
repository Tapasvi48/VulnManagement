"""Column mapping for CSV / Excel imports, per column: each column of the file is mapped to one
target field or ignored. Shared by the import preview (POST /api/imports/preview), the scan
upload (POST /api/scans/upload, field keys of app/ingestion/nessus_csv_parser.SCAN_FIELDS)
and the inventory upload (POST /api/lobs/{id}/inventory/upload, the inventory target fields
plus one host identifier column). Saved mappings (profiles) per kind live in AppSetting.
"""

from __future__ import annotations

import re

from sqlalchemy.orm import Session

from app.ingestion.inventory_parser import norm

# Host identifier choices of an inventory column ("host_id:<field>", see ColumnMappingIn).
HOST_ID_TARGETS = [
    {"key": "host_id:fqdn", "label": "Host identifier: hostname / FQDN", "group": "Host identifier", "required": "host"},
    {"key": "host_id:ip", "label": "Host identifier: IP address (matched within this LOB)", "group": "Host identifier",
     "required": "host"},
    {"key": "host_id:netbios", "label": "Host identifier: NetBIOS name", "group": "Host identifier", "required": "host"},
]
_HOST_ID_GUESS = {
    "host_id:fqdn": ("hostname", "host", "fqdn", "dnsname", "hostnamefqdn", "nodename", "devicename", "assetname", "name",
                     "servername", "nename", "device", "node", "system"),
    "host_id:ip": ("ip", "ipaddress", "managementip", "mgmtip", "oamip", "hostip", "ipv4", "assetip", "mgmtaddress",
                   "managementaddress", "oamaddress"),
    "host_id:netbios": ("netbios", "netbiosname"),
}
_FIELD_GUESS = {
    "node_type": ("nodetype", "type", "devicetype", "nftype", "netype", "role", "function", "assettype"),
    "owner": ("owner", "owneremail", "contact", "responsible", "ownername"),
    "criticality": ("criticality", "businesscriticality", "assetcriticality", "tier", "priority"),
    "internet_exposed": ("internetexposed", "internetfacing", "exposure", "exposed", "public", "dmz"),
    "edr_installed": ("edr", "edrinstalled", "edrstatus", "edragent", "crowdstrike", "falcon"),
    "oem": ("oem", "vendor", "hardwarevendor", "manufacturer", "make", "hardwaremakeoem"),
    "support_org": ("supportorg", "msp", "supportorganization", "supportpartner", "maintainer"),
}
SCAN_KIND_FIELDS = ("cve", "severity_num", "risk", "cvss_v2_score", "cvss_v3_score", "plugin_output", "solution",
                    "synopsis", "vpr_score")


def inventory_fields(db: Session) -> list[dict]:
    """Every target an inventory column can take: the host identifier, the asset columns and
    the template's inventory fields (GET /api/inventory/target-fields)."""
    from app.api.routes.inventory import target_fields

    tf = target_fields(db)
    out = list(HOST_ID_TARGETS)
    out += [{"key": f["key"], "label": f["label"], "group": "Asset"} for f in tf["asset_fields"]]
    out += [{"key": f["key"], "label": f["label"], "group": "Inventory field"} for f in tf["template_fields"]]
    return out


def guess_inventory_mapping(columns: list[str], fields: list[dict]) -> dict[str, str]:
    """{column: target}: one host identifier (a name before an IP) and the fields whose key or
    label matches a column name."""
    out: dict[str, str] = {}
    normed = {c: norm(c) for c in columns}
    for target in ("host_id:fqdn", "host_id:netbios", "host_id:ip"):
        hit = next((c for c in columns if normed[c] in _HOST_ID_GUESS[target] and c not in out), None)
        if hit:
            out[hit] = target
            break
    taken = set(out.values())
    for f in fields:
        key = f["key"]
        if key.startswith("host_id:") or key in taken:
            continue
        names = {norm(key), norm(f["label"]), *_FIELD_GUESS.get(key, ())}
        hit = next((c for c in columns if c not in out and normed[c] in names), None)
        if hit:
            out[hit] = key
            taken.add(key)
    return out


def inventory_column_mapping(columns: list[str], by_column: dict[str, str], fields: list[dict]) -> tuple[dict, list[str]]:
    """{column: target} -> the stored column_mapping ({host_id_column, host_id_field,
    field_map}) and the problems that stop it, each naming the column or field."""
    known = {f["key"]: f["label"] for f in fields}
    problems: list[str] = []
    host: list[tuple[str, str]] = []
    field_map: dict[str, str] = {}
    for column, target in by_column.items():
        if not target or target == "ignore":
            continue
        if column not in columns:
            problems.append(f"Column '{column}' is not in the file (columns: {', '.join(columns[:20])}).")
            continue
        if target.startswith("host_id:"):
            host.append((column, target.split(":", 1)[1]))
            continue
        if target not in known:
            problems.append(f"'{target}' is not an inventory field (column '{column}').")
            continue
        if target in field_map:
            problems.append(f"{known[target]} is mapped to two columns: '{field_map[target]}' and '{column}'.")
            continue
        field_map[target] = column
    if not host:
        problems.append("Missing required column: map one column as the host identifier (hostname / FQDN, IP "
                        f"address or NetBIOS name). Columns in the file: {', '.join(columns[:25])}.")
    elif len(host) > 1:
        problems.append("Map only one column as the host identifier (now: "
                        + ", ".join(f"'{c}'" for c, _ in host) + "). Keep the hostname; an IP is matched only within the LOB.")
    mapping = {"host_id_column": host[0][0], "host_id_field": host[0][1], "field_map": field_map} if host else {}
    return mapping, problems


def guess_kind(scan_mapping: dict[str, str]) -> str:
    """scan when the columns name a vulnerability and something only a scan has (CVE, severity,
    CVSS, plugin output...), else inventory."""
    fields = set(scan_mapping.values())
    if fields & {"plugin_name", "plugin_id"} and fields & set(SCAN_KIND_FIELDS):
        return "scan"
    return "inventory"


# --- saved mappings ------------------------------------------------------------------------------

_PROFILE_KEY = {"scan": "import_profiles_scan", "inventory": "import_profiles_inventory"}


def get_profiles(db: Session, kind: str) -> dict:
    from app.models.app_setting import AppSetting

    row = db.get(AppSetting, _PROFILE_KEY[kind])
    value = row.value if row is not None and isinstance(row.value, dict) else {}
    return dict(value.get("profiles") or {})


def save_profile(db: Session, kind: str, name: str, body: dict) -> dict:
    from app.settings_store import set_setting

    name = re.sub(r"\s+", " ", (name or "").strip())[:80]
    if not name:
        raise ValueError("A mapping profile needs a name.")
    mapping = body.get("mapping")
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError("A mapping profile needs a mapping of {column: field}.")
    profile = {"mapping": {str(k)[:255]: str(v or "")[:80] for k, v in list(mapping.items())[:500]}}
    if body.get("sheet"):
        profile["sheet"] = str(body["sheet"])[:120]
    if body.get("header_row"):
        try:
            profile["header_row"] = max(1, int(body["header_row"]))
        except (TypeError, ValueError) as exc:
            raise ValueError("header_row is the 1-based row number of the column names.") from exc
    profiles = get_profiles(db, kind)
    profiles[name] = profile
    set_setting(db, _PROFILE_KEY[kind], {"profiles": profiles})
    return profile


def delete_profile(db: Session, kind: str, name: str) -> None:
    from app.settings_store import set_setting

    profiles = get_profiles(db, kind)
    profiles.pop(name, None)
    set_setting(db, _PROFILE_KEY[kind], {"profiles": profiles})
