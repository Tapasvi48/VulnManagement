"""Column mapping for CSV / Excel imports.

Inventory files are mapped from the TEMPLATE side: seven fields (IP, Domain name, Node type,
Node name, OEM, MSP, OS / software version), each taking one column of the uploaded sheet or
none ({field: column}, INVENTORY_TEMPLATE). Every other column of the sheet is not imported.
The older per-column shape ({column: target}, one host identifier column) is still accepted
for the classic app and existing callers.

Scan files keep a per-column mapping: Shared by the import preview (POST /api/imports/preview), the scan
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
# The inventory template, in the order the console shows it. `identifier` fields name the host
# (at least one must be mapped); precedence when matching is node name, then domain name, and
# the IP only as a hint inside the LOB (app/ingestion/inventory_matcher.py).
INVENTORY_TEMPLATE: list[dict] = [
    {"key": "ip", "label": "IP", "target": "host_ip", "identifier": True,
     "hint": "Management / OAM IP. Matched only inside this line of business, never on its own."},
    {"key": "domain_name", "label": "Domain name", "target": "host_fqdn", "identifier": True,
     "hint": "Fully qualified DNS name (FQDN)."},
    {"key": "node_type", "label": "Node type", "target": "node_type", "identifier": False,
     "hint": "MME, AMF, HSS, router... Drives criticality and deduplication."},
    {"key": "node_name", "label": "Node name", "target": "hostname", "identifier": True,
     "hint": "Hostname / network element name. The strongest identifier."},
    {"key": "oem", "label": "OEM", "target": "oem", "identifier": False,
     "hint": "Equipment or software maker."},
    {"key": "msp", "label": "MSP", "target": "support_org", "identifier": False,
     "hint": "Partner organization that maintains the node."},
    {"key": "os_version", "label": "OS / software version", "target": "software_version", "identifier": False,
     "hint": "Operating system or software release running on the node."},
]
TEMPLATE_KEYS = [f["key"] for f in INVENTORY_TEMPLATE]
TEMPLATE_LABEL = {f["key"]: f["label"] for f in INVENTORY_TEMPLATE}
IDENTIFIER_KEYS = ("node_name", "domain_name", "ip")
# Header names (normalized: lower case, letters and digits only) that suggest each field, best first.
_TEMPLATE_GUESS: dict[str, tuple[str, ...]] = {
    "node_name": ("nodename", "nename", "hostname", "host", "devicename", "elementname", "networkelement", "ne",
                  "nodeid", "neid", "node", "servername", "assetname", "systemname", "name", "device", "system"),
    "domain_name": ("domainname", "fqdn", "dnsname", "domain", "hostnamefqdn", "fullyqualifieddomainname", "dns"),
    "ip": ("ip", "ipaddress", "managementip", "mgmtip", "oamip", "hostip", "nodeip", "neip", "ipv4", "assetip",
           "mgmtaddress", "managementaddress", "oamaddress", "primaryip", "address"),
    "node_type": ("nodetype", "netype", "nftype", "devicetype", "elementtype", "assettype", "type", "role",
                  "function", "nodeclass"),
    "oem": ("oem", "vendor", "oemvendor", "hardwarevendor", "manufacturer", "make", "hardwaremakeoem", "supplier"),
    "msp": ("msp", "managedserviceprovider", "managedby", "supportorg", "supportorganization", "supportpartner", "maintainer",
            "amcvendor", "partner"),
    "os_version": ("ossoftwareversion", "osversion", "softwareversion", "swversion", "osrelease", "os",
                   "operatingsystem", "osandversion", "firmwareversion", "firmware", "release", "swrelease",
                   "version", "software", "sw", "swload"),
}
# Contained-in-header fallbacks (for headers like "Node Name (Primary)" or "OS/SW Ver").
_TEMPLATE_CONTAINS: dict[str, tuple[str, ...]] = {
    "node_name": ("nodename", "hostname", "nename", "devicename", "nelabel", "nodelabel", "elementname", "elementlabel"),
    "domain_name": ("fqdn", "domain", "dnsname", "fullyqualified"),
    "ip": ("ipaddress", "ipaddr", "mgmtip", "oamip", "managementip", "ipv4", "oamaddr", "mgmtaddr", "managementaddr"),
    "node_type": ("nodetype", "netype", "devicetype", "elementtype", "function", "nodeclass"),
    "oem": ("oem", "vendor", "manufacturer", "maker"),
    "msp": ("msp", "managedservice", "managedby", "maintainedby", "supportorg", "supportedby"),
    "os_version": ("osversion", "softwareversion", "swversion", "ossw", "ossoftware", "firmware", "osver", "swver",
                   "software", "release"),
}


# --- editable upload templates ---------------------------------------------------------------
# The inventory template is the seven built-in fields plus every custom inventory field of the
# Template fields page (vuln_field_definition, source "inventory"). Each field can carry the
# column names it is looked for under in an uploaded file ("aliases"), edited in the console
# and kept in AppSetting "import_templates": {"inventory": {"aliases": {field: [names]}},
# "scan": {"aliases": {field: [names]}}}. Those names are tried before the built-in guesses.
TEMPLATES_SETTING = "import_templates"
# Custom inventory fields that are the same thing as a built-in one (their values already go
# to that built-in field), so they are not offered twice.
_SAME_AS_BUILTIN = {"hardware_make_oem": "oem", "support_org": "msp"}


def _template_settings(db: Session | None) -> dict:
    if db is None:
        return {}
    from app.models.app_setting import AppSetting

    row = db.get(AppSetting, TEMPLATES_SETTING)
    return row.value if row is not None and isinstance(row.value, dict) else {}


def template_aliases(db: Session | None, kind: str) -> dict[str, list[str]]:
    raw = (_template_settings(db).get(kind) or {}).get("aliases") or {}
    return {str(k): [str(v) for v in vals if str(v).strip()] for k, vals in raw.items() if isinstance(vals, list)}


def template_field_settings(db: Session | None) -> dict[str, dict]:
    """Admin edits of the inventory template's fields: {key: {"label": str, "hidden": bool}}."""
    raw = (_template_settings(db).get("inventory") or {}).get("fields") or {}
    return {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}


def inventory_template(db: Session | None, include_hidden: bool = True) -> list[dict]:
    """The inventory template: built-in fields, then the custom inventory fields, each with the
    column names it is looked for under, its label (an admin may relabel a built-in; default_label
    is the original), whether it can be hidden / removed (removable: not an identifier) and
    whether it is hidden (a hidden field is not offered or mapped on upload)."""
    aliases = template_aliases(db, "inventory")
    edits = template_field_settings(db)
    out = []
    for f in INVENTORY_TEMPLATE:
        edit = edits.get(f["key"], {})
        hidden = bool(edit.get("hidden")) and not f["identifier"]
        out.append({**f, "label": str(edit.get("label") or f["label"]), "default_label": f["label"],
                    "removable": not f["identifier"], "hidden": hidden, "builtin": True,
                    "aliases": aliases.get(f["key"], [])})
    if db is not None:
        from app.models.template import VulnFieldDefinition

        seen = set(TEMPLATE_KEYS)
        for d in (db.query(VulnFieldDefinition).filter(VulnFieldDefinition.source == "inventory")
                  .order_by(VulnFieldDefinition.sort_order.asc(), VulnFieldDefinition.label.asc()).all()):
            if d.field_key in seen or d.field_key in _SAME_AS_BUILTIN:
                continue
            seen.add(d.field_key)
            out.append({"key": d.field_key, "label": d.label, "default_label": d.label, "target": "custom_fields",
                        "identifier": False, "removable": True,
                        "hidden": bool(edits.get(d.field_key, {}).get("hidden")),
                        "hint": "Your own inventory field: kept on the asset and usable as a dedup field.",
                        "builtin": False, "aliases": aliases.get(d.field_key, [])})
    if not include_hidden:
        out = [f for f in out if not f.get("hidden")]
    return out


def save_template_field(db: Session, key: str, label: str | None = None, hidden: bool | None = None) -> None:
    """Relabels / hides one inventory template field. Built-in identifier fields (IP, domain
    name, node name) cannot be hidden; a custom field's label is its definition's label."""
    from app.settings_store import set_setting

    fields = {f["key"]: f for f in inventory_template(db)}
    field = fields.get(key)
    if field is None:
        raise KeyError(key)
    if hidden and field.get("identifier"):
        raise ValueError(f"'{field['label']}' identifies the asset and cannot be hidden.")
    if label is not None:
        label = re.sub(r"\s+", " ", str(label)).strip()[:120]
        if not label:
            raise ValueError("A field label cannot be empty.")
    data = dict(_template_settings(db))
    inv = dict(data.get("inventory") or {})
    edits = dict(inv.get("fields") or {})
    edit = dict(edits.get(key) or {})
    if label is not None:
        if field.get("builtin"):
            if label == field["default_label"]:
                edit.pop("label", None)
            else:
                edit["label"] = label
        else:
            from app.models.template import VulnFieldDefinition

            definition = db.query(VulnFieldDefinition).filter(VulnFieldDefinition.field_key == key).one_or_none()
            if definition is not None:
                definition.label = label
    if hidden is not None:
        if hidden:
            edit["hidden"] = True
        else:
            edit.pop("hidden", None)
    if edit:
        edits[key] = edit
    else:
        edits.pop(key, None)
    inv["fields"] = edits
    data["inventory"] = inv
    set_setting(db, TEMPLATES_SETTING, data)


def guess_template_mapping(columns: list[str], template: list[dict] | None = None) -> dict[str, str]:
    """{field: column} for the inventory template: the column names saved on each field first,
    then exact built-in header names (in the order of _TEMPLATE_GUESS), then headers that
    contain a field's name, then a custom field's own label or key. A column is used once."""
    template = template if template is not None else [{**f, "aliases": []} for f in INVENTORY_TEMPLATE]
    keys = [f["key"] for f in template]
    out: dict[str, str] = {}
    used: set[str] = set()
    normed = {c: norm(c) for c in columns}

    def take(key: str, names) -> bool:
        for name in names:
            hit = next((c for c in columns if c not in used and normed[c] == name), None)
            if hit:
                out[key] = hit
                used.add(hit)
                return True
        return False

    template = [f for f in template if not f.get("hidden")]
    keys = [f["key"] for f in template]
    for f in template:
        if f.get("aliases"):
            take(f["key"], [norm(a) for a in f["aliases"]])
    order = ("node_name", "domain_name", "ip", "node_type", "oem", "msp", "os_version")
    for key in order:
        if key in keys and key not in out:
            take(key, _TEMPLATE_GUESS[key])
    for f in template:
        if not f.get("builtin", f["key"] in TEMPLATE_LABEL) and f["key"] not in out:
            take(f["key"], [norm(f["label"]), norm(f["key"])])
    for key in order:
        if key in out or key not in keys:
            continue
        hit = next((c for c in columns if c not in used and any(s in normed[c] for s in _TEMPLATE_CONTAINS[key])), None)
        if hit:
            out[key] = hit
            used.add(hit)
    return {k: out[k] for k in keys if k in out}


def check_template_mapping(columns: list[str], fields: dict, template: list[dict] | None = None) -> tuple[dict[str, str], list[str]]:
    """The clean {field: column} for a template mapping and the problems that stop the import,
    each in words for the user. Empty / null / "" columns mean "not in this file"."""
    template = template if template is not None else INVENTORY_TEMPLATE
    hidden = {f["key"] for f in template if f.get("hidden")}
    labels = {f["key"]: f["label"] for f in template if f["key"] not in hidden}
    problems: list[str] = []
    clean: dict[str, str] = {}
    if not isinstance(fields, dict):
        return {}, ["The field mapping must be a JSON object of {template field: column}."]
    for key, column in fields.items():
        if column in (None, "", "ignore") or key in hidden:
            continue  # a hidden field is never mapped
        if key not in labels:
            problems.append(f"'{key}' is not an inventory template field (fields: {', '.join(labels.values())}).")
            continue
        column = str(column)
        if column not in columns:
            problems.append(f"{labels[key]}: column '{column}' is not in the file "
                            f"(columns: {', '.join(columns[:25])}).")
            continue
        clean[key] = column
    if not any(k in clean for k in IDENTIFIER_KEYS):
        problems.append("Map at least one of IP, Domain name or Node name: a host needs an identifier. "
                        f"Columns in the file: {', '.join(columns[:25])}.")
    return {k: clean[k] for k in labels if k in clean}, problems


def is_template_mapping(mapping: dict | None) -> bool:
    """True for a stored / saved mapping in the field-first shape ({"fields": {field: column}})."""
    return isinstance(mapping, dict) and isinstance(mapping.get("fields"), dict)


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
    fields = body.get("fields")
    if kind == "inventory" and fields is not None:
        # Field-first (template) shape: {field: column}.
        if not isinstance(fields, dict):
            raise ValueError("fields must be a JSON object of {template field: column}.")
        keys = [f["key"] for f in inventory_template(db)]
        unknown = [k for k in fields if k not in keys]
        if unknown:
            raise ValueError(f"Not inventory template fields: {', '.join(map(str, unknown))}. "
                             f"Fields: {', '.join(keys)}.")
        clean = {k: str(v)[:255] for k, v in fields.items() if v not in (None, "")}
        if not any(k in clean for k in IDENTIFIER_KEYS):
            raise ValueError("A mapping profile must map at least one of IP, Domain name or Node name.")
        profile: dict = {"fields": {k: clean[k] for k in keys if k in clean}}
    else:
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


def profile_columns(profile: dict) -> set[str]:
    """The sheet columns a saved profile uses."""
    if is_template_mapping(profile):
        return {str(c) for c in profile["fields"].values() if c}
    return {str(c) for c, v in (profile.get("mapping") or {}).items() if v}


def matching_profile(db: Session, kind: str, columns: list[str]) -> tuple[str, dict] | None:
    """The saved profile to apply automatically to a file with these headers: one whose every
    column is in the file (the one using the most columns; for an inventory only a field-first
    profile). None when no profile fits."""
    have = set(columns)
    best: tuple[int, str, dict] | None = None
    for name, profile in sorted(get_profiles(db, kind).items()):
        if kind == "inventory" and not is_template_mapping(profile):
            continue
        used = profile_columns(profile)
        if not used or not used <= have:
            continue
        if best is None or len(used) > best[0]:
            best = (len(used), name, profile)
    return (best[1], best[2]) if best else None


def save_template_aliases(db: Session, kind: str, aliases: dict) -> dict[str, list[str]]:
    """Replaces the column names of the `kind` template ({field: [names]}); unknown fields are
    refused, names are trimmed and de-duplicated (by their normalized form)."""
    from app.settings_store import set_setting

    if kind not in ("inventory", "scan"):
        raise ValueError("kind is inventory or scan.")
    if not isinstance(aliases, dict):
        raise ValueError("aliases must be a JSON object of {field: [column names]}.")
    if kind == "inventory":
        known = {f["key"] for f in inventory_template(db)}
    else:
        from app.ingestion.nessus_csv_parser import SCAN_FIELD_KEYS as known
    clean: dict[str, list[str]] = {}
    for key, names in aliases.items():
        if key not in known:
            raise ValueError(f"'{key}' is not a {kind} template field.")
        if isinstance(names, str):
            names = names.split(",")
        seen: set[str] = set()
        keep = []
        for name in names or []:
            name = re.sub(r"\s+", " ", str(name)).strip()[:120]
            if name and norm(name) and norm(name) not in seen:
                seen.add(norm(name))
                keep.append(name)
        if keep:
            clean[key] = keep[:30]
    data = dict(_template_settings(db))
    data[kind] = {**(data.get(kind) or {}), "aliases": clean}
    set_setting(db, TEMPLATES_SETTING, data)
    return clean


def apply_scan_aliases(columns: list[str], guessed: dict[str, str], aliases: dict[str, list[str]]) -> dict[str, str]:
    """The scan guess ({column: field}) with the template's saved column names applied first:
    a column named like a field's saved name takes that field."""
    if not aliases:
        return guessed
    normed = {c: norm(c) for c in columns}
    out: dict[str, str] = {}
    taken: set[str] = set()
    for field, names in aliases.items():
        wanted = {norm(n) for n in names}
        hit = next((c for c in columns if c not in out and normed[c] in wanted), None)
        if hit:
            out[hit] = field
            taken.add(field)
    for column, field in guessed.items():
        if column not in out and field not in taken:
            out[column] = field
            taken.add(field)
    return out
