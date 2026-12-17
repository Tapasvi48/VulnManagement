"""Match an inventory spreadsheet to scanned hosts and stamp template fields onto them.

Runs inside a FastAPI BackgroundTasks job (owns its own DB session), mirroring
app/ingestion/pipeline.run_ingestion. The admin-supplied column_mapping says which column
identifies the host, which host field it matches (fqdn/ip/netbios), and which columns feed
which template fields. After writing node_type/owner/custom_fields/lob onto matched hosts,
the LOB is fully re-grouped (node_type feeds the dedup_key). Re-prioritization is left to
the Prioritization Test page while in POC mode.
"""

import logging
import uuid
from collections.abc import Callable
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.grouping.pipeline import regroup_hosts
from app.models.host_asset import HostAsset
from app.models.inventory_import import InventoryImport, InventoryRecord
from app.models.line_of_business import LineOfBusiness
from app.db.lob_scope import unscoped_fn

logger = logging.getLogger(__name__)

# host_id_field value -> HostAsset attribute used for matching.
_HOST_FIELD_ATTR = {
    "fqdn": "host_fqdn",
    "ip": "host_ip",
    "netbios": "netbios_name",
}

# Template field_keys that map to first-class HostAsset columns rather than custom_fields.
_HOST_COLUMN_FIELDS = {"node_type", "owner"}

# Inventory field keys that fill the asset's OEM and its maintaining partner organization
# (the party a case's vendor ticket goes to - app/remediation/ownership.py). The default
# inventory template already has "Hardware Make/OEM" and "MSP"; oem / support_org are the
# column names themselves. The value is also kept in custom_fields under its own key.
OEM_FIELD_KEYS = ("oem", "hardware_make_oem")
SUPPORT_ORG_FIELD_KEYS = ("support_org", "msp")

# Mapping targets that are asset columns (shown first by GET /api/inventory/target-fields).
ASSET_TARGET_FIELDS = [
    {"key": "node_type", "label": "Node type", "column": "node_type"},
    {"key": "owner", "label": "Owner", "column": "owner"},
    {"key": "criticality", "label": "Asset criticality", "column": "criticality"},
    {"key": "internet_exposed", "label": "Internet exposed", "column": "internet_exposed"},
    {"key": "edr_installed", "label": "EDR installed", "column": "edr_installed"},
    {"key": "oem", "label": "OEM / vendor of the asset", "column": "oem"},
    {"key": "support_org", "label": "Support organization (OEM / MSP partner)", "column": "support_org"},
]


def _build_host_index(db: Session, host_attr: str, lob_name: str | None = None) -> dict[str, list[HostAsset]]:
    """Hosts by identifier. With a LOB, only that LOB's hosts (and unassigned ones): the same
    private IP in another LOB is a different machine."""
    from sqlalchemy import or_

    index: dict[str, list[HostAsset]] = {}
    query = db.query(HostAsset)
    if lob_name:
        query = query.filter(or_(HostAsset.lob == lob_name, HostAsset.lob.is_(None)))
    for host in query.all():
        value = getattr(host, host_attr)
        if value:
            index.setdefault(value.strip().lower(), []).append(host)
    return index


class _HostKeys:
    """The host_keys already taken under this LOB's prefix, read once per run: a new asset's
    key is checked here instead of one query (and a flush) per inventory row - 2,000 new
    assets used to cost ~7 s of round trips."""

    def __init__(self, db: Session, lob_name: str):
        prefix = f"{lob_name.lower()}|"
        like = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        self.next_suffix: dict[str, int] = {}
        self.taken = {r[0] for r in db.query(HostAsset.host_key).filter(HostAsset.host_key.like(like, escape="\\"))}

    def new(self, base: str) -> str:
        base = base[:255]
        key, n = base, self.next_suffix.get(base, 1)
        while key in self.taken:
            n += 1
            suffix = f"#{n}"
            key = base[:255 - len(suffix)] + suffix
        self.next_suffix[base] = n
        self.taken.add(key)
        return key


def _new_inventory_host(db: Session, host_attr: str, identifier: str, lob_name: str,
                        keys: "_HostKeys | None" = None) -> HostAsset:
    """An asset for an inventory row no scan has reported yet. It shows in Assets as never
    scanned, and a later scan of the same IP / FQDN / NetBIOS name in this LOB attaches to it
    (app/ingestion/asset_identity.AssetResolver), so the node type is already there when the
    findings arrive - the inventory can be uploaded before or after the scan. Inserted with the
    run's next flush (its id is set here, so records can point at it before that)."""
    keys = keys or _HostKeys(db, lob_name)
    host = HostAsset(id=uuid.uuid4(), host_key=keys.new(f"{lob_name.lower()}|{identifier.strip().lower()}"),
                     lob=lob_name, identifiers={}, scan_count=0)
    setattr(host, host_attr, identifier.strip())
    db.add(host)
    return host


_TRUE = {"yes", "y", "true", "1", "installed", "exposed", "internet", "public", "external", "protected"}
_FALSE = {"no", "n", "false", "0", "not installed", "none", "internal", "private", "unprotected", "missing"}
# Inventory wording for the per-asset criticality label -> the stored value.
_CRITICALITY_WORDS = {
    "critical": "critical", "very high": "critical", "5": "critical", "p1": "critical",
    "high": "high", "4": "high", "p2": "high",
    "medium": "medium", "moderate": "medium", "3": "medium", "p3": "medium",
    "low": "low", "2": "low", "p4": "low",
    "info": "info", "informational": "info", "1": "info", "none": "info",
}


def parse_flag(value) -> bool | None:
    """An inventory yes/no cell (Yes / No / Installed / Internet-facing / true / 1 ...)."""
    text = str(value or "").strip().lower()
    if text in _TRUE or text.startswith("internet"):
        return True
    if text in _FALSE:
        return False
    return None


def _apply_fields(host: HostAsset, mapped: dict[str, str], lob_name: str) -> None:
    """node_type / owner / criticality / internet_exposed / edr_installed / oem / support_org
    are asset columns (scoring and the case split read them); every other mapped field is kept
    in custom_fields."""
    custom = dict(host.custom_fields or {})
    for field_key, value in mapped.items():
        if value in (None, ""):
            continue
        if field_key == "node_type":
            host.node_type = value
        elif field_key == "owner":
            host.owner = value
        elif field_key == "criticality":
            label = _CRITICALITY_WORDS.get(str(value).strip().lower())
            if label is not None:
                host.criticality = label
            custom[field_key] = value
        elif field_key in OEM_FIELD_KEYS:
            host.oem = str(value).strip()[:255] or host.oem
            custom[field_key] = value
        elif field_key in SUPPORT_ORG_FIELD_KEYS:
            host.support_org = str(value).strip()[:255] or host.support_org
            custom[field_key] = value
        elif field_key in ("internet_exposed", "edr_installed"):
            flag = parse_flag(value)
            if flag is not None:
                setattr(host, field_key, flag)
            custom[field_key] = value
        else:
            custom[field_key] = value
    host.custom_fields = custom
    host.lob = lob_name


def _disambiguate(hosts: list[HostAsset], row: dict[str, str], host_attr: str) -> list[HostAsset]:
    """Several assets in this LOB share the row's identifier - by design for an IP (a KVM host
    and its VMs, a server and its iLO). An IP alone never decides which machine a row
    describes: the row must also carry a name / MAC / scanner id that one of them has.
    Returns that one asset, or [] when the row cannot tell them apart (nothing is written)."""
    if len(hosts) <= 1 or host_attr != "host_ip":
        return hosts
    cells = {str(v).strip().lower() for v in row.values() if v and str(v).strip()}
    short = {c.split(".")[0] for c in cells}

    def names(h: HostAsset) -> set[str]:
        known = h.identifiers or {}
        values = [h.host_fqdn, h.netbios_name, h.mac_address, h.scanner_uuid,
                  *known.get("fqdn", []), *known.get("netbios", []), *known.get("mac", [])]
        out = {str(v).strip().lower() for v in values if v}
        return out | {v.split(".")[0] for v in out}

    hits = [h for h in hosts if names(h) & (cells | short)]
    return hits if len(hits) == 1 else []


# --- field-first (template) mapping ----------------------------------------------------------

# Template fields whose value is written to an asset column (the inventory template,
# app/ingestion/import_mapping.INVENTORY_TEMPLATE). ip / domain_name / node_name identify the host.
TEMPLATE_COLUMN = {"node_type": "node_type", "oem": "oem", "msp": "support_org", "os_version": "software_version"}


def _short(name: str) -> str:
    return name.split(".")[0] if name and not _is_ip(name) else name


def _is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _host_names(host: HostAsset) -> set[str]:
    """Every name an asset is known by (FQDN, its short form, NetBIOS name, the inventory's
    node name), lower case."""
    known = host.identifiers or {}
    values = [host.host_fqdn, host.netbios_name, (host.custom_fields or {}).get("node_name"),
              *known.get("fqdn", []), *known.get("netbios", [])]
    out = {str(v).strip().lower() for v in values if v and str(v).strip()}
    return out | {_short(v) for v in out}


class _TemplateIndex:
    """This LOB's assets (and unassigned ones) by name, by FQDN and by IP."""

    def __init__(self, db: Session, lob_name: str, hosts: list | None = None):
        from sqlalchemy import or_

        self.by_name: dict[str, set] = {}
        self.by_fqdn: dict[str, set] = {}
        self.by_ip: dict[str, set] = {}
        self.no_ip: set = set()
        self.no_name: set = set()
        self.no_fqdn: set = set()
        if hosts is None:
            hosts = db.query(HostAsset).filter(or_(HostAsset.lob == lob_name, HostAsset.lob.is_(None))).all()
        for host in hosts:
            self.add(host)

    def add(self, host: HostAsset) -> None:
        known = host.identifiers or {}
        names = _host_names(host)
        addresses = {str(v).strip() for v in [host.host_ip, *known.get("ip", [])] if v}
        for name in names:
            self.by_name.setdefault(name, set()).add(host)
        for fqdn in [host.host_fqdn, *known.get("fqdn", [])]:
            if fqdn:
                self.by_fqdn.setdefault(str(fqdn).strip().lower(), set()).add(host)
        for ip in addresses:
            self.by_ip.setdefault(ip, set()).add(host)
        if host.host_fqdn:
            self.no_fqdn.discard(host)
        else:
            self.no_fqdn.add(host)
        if addresses:
            self.no_ip.discard(host)
        else:
            self.no_ip.add(host)
        if names:
            self.no_name.discard(host)
        else:
            self.no_name.add(host)


def match_template_row(index: _TemplateIndex, node_name: str, domain: str, ip: str) -> tuple[list[HostAsset], bool]:
    """Match a device, never all machines in a shared DNS domain.

    A node name takes precedence over a domain column. A valid management address
    distinguishes repeated names. Intersect indexes before enumerating candidates
    so a common name or domain does not turn an 80k-row import into a quadratic scan.
    """
    name = node_name.strip().lower()
    dom = domain.strip().lower()
    address = ip.strip() if ip and _is_ip(ip.strip()) else ""
    at_ip = index.by_ip.get(address, set())
    if not name and not dom:
        candidates = at_ip
    else:
        label = name or dom
        candidates = index.by_name.get(label, set())
        # A short label can identify a fully qualified host, but two distinct
        # qualified names with the same first label are not interchangeable.
        if not candidates and "." in label and not _is_ip(label):
            candidates = index.by_name.get(_short(label), set()) & index.no_fqdn
        if address:
            candidates = (candidates & at_ip) or (candidates & index.no_ip)
        if name and dom:
            exact = candidates & index.by_fqdn.get(dom, set())
            if exact:
                candidates = exact
            elif not address and "." not in name:
                candidates = candidates & index.no_fqdn
        if address and not candidates:
            # An IP-only scan may acquire a name. Named machines sharing an
            # address must not absorb another node.
            candidates = at_ip & index.no_name
    if len(candidates) == 1:
        return [next(iter(candidates))], False
    return [], len(candidates) > 1


# Inventory rows that cannot be tied to exactly one existing asset are kept as assets of their
# own, with this column saying why, so nothing in the file is dropped.
REVIEW_COLUMN = "Review"
AMBIGUOUS_NOTE = ("Kept as its own asset: its IP or name is shared by other assets of this line of business "
                  "and nothing else on the row tells them apart")
REPEAT_NOTE = "Kept as its own asset: an earlier row of the file has the same node name, domain name and IP"

_ID_PLACEHOLDERS = {"-", "--", "n/a", "na", "none", "unknown", "null", "not available", "not applicable"}


def _identifier(value: str) -> str:
    return "" if value.casefold() in _ID_PLACEHOLDERS else value


def _new_template_host(db: Session, node_name: str, domain: str, ip: str, lob_name: str,
                       keys: "_HostKeys | None" = None) -> HostAsset:
    """An asset for a row no scan or earlier inventory has named. The node name is its NetBIOS-
    style short name (an FQDN-looking one is its FQDN), the domain name its FQDN, the IP a hint.
    Inserted with the run's next flush; its id is set here."""
    primary = (node_name or domain or ip).strip()
    keys = keys or _HostKeys(db, lob_name)
    host = HostAsset(id=uuid.uuid4(), host_key=keys.new(f"{lob_name.lower()}|{primary.lower()}"), lob=lob_name,
                     identifiers={}, custom_fields={}, scan_count=0)
    _fill_identity(host, node_name, domain, ip)
    db.add(host)
    return host


def _fill_identity(host: HostAsset, node_name: str, domain: str, ip: str) -> None:
    """Identifiers the asset lacks, from the row (never overwrites what a scan reported)."""
    node_name, domain, ip = node_name.strip(), domain.strip(), ip.strip()
    if domain and not host.host_fqdn and not ("." in node_name and not _is_ip(node_name)):
        host.host_fqdn = domain[:255]
    if node_name:
        if "." in node_name and not _is_ip(node_name):
            if not host.host_fqdn:
                host.host_fqdn = node_name[:255]
        elif not host.netbios_name:
            host.netbios_name = node_name[:255]
    if ip and not host.host_ip and _is_ip(ip):
        host.host_ip = ip[:64]


def apply_template_fields(host: HostAsset, values: dict[str, str], lob_name: str) -> None:
    """Writes the template fields of one row onto its asset: node type, OEM, MSP (the support
    organization) and OS / software version are asset columns; the node name is also kept in
    custom_fields (with the OEM and MSP, as before)."""
    custom = dict(host.custom_fields or {})
    for key, value in values.items():
        value = str(value or "").strip()
        if not value:
            continue
        if key == "node_type":
            host.node_type = value[:128]
        elif key == "oem":
            host.oem = value[:255]
            custom["oem"] = value
        elif key == "msp":
            host.support_org = value[:255]
            custom["msp"] = value
        elif key == "os_version":
            host.software_version = value[:255]
            # Also kept in custom_fields so a dedup key on os_version resolves (grouping reads
            # custom fields for anything that is not a built-in segment).
            custom["os_version"] = value
        elif key == "node_name":
            custom["node_name"] = value
        elif key == "domain_name":
            # The host column (host_fqdn) is set by the matcher; kept here too so a dedup key
            # on the domain resolves and the vulnerability tables can show it.
            custom["domain_name"] = value
        elif key != "ip":
            # A custom template field (Template fields page): kept under its own key, so it
            # can be a dedup field and a criticality rule value.
            custom[key] = value
    host.custom_fields = custom
    host.lob = lob_name


def _write_records(db: Session, records: list[dict]) -> None:
    """The run's inventory_record rows in a few multi-row INSERTs (after the hosts they point at
    are flushed), instead of an ORM object each."""
    from sqlalchemy import insert

    db.flush()
    for start in range(0, len(records), 2000):
        db.execute(insert(InventoryRecord), records[start:start + 2000])


class _Light:
    """An asset as the bulk inventory match needs it: plain attributes instead of an ORM
    object (80,000 ORM objects, their identity map and one INSERT / UPDATE each were most of
    the time an 80k-row inventory took). The matching helpers above read the same names."""

    __slots__ = ("id", "host_key", "host_ip", "host_fqdn", "netbios_name", "identifiers", "custom_fields",
                 "scan_count", "last_scanned_at", "node_type", "owner", "lob", "criticality", "internet_exposed",
                 "edr_installed", "oem", "support_org", "software_version", "inventory_attributes",
                 "inventory_import_id", "new", "touched", "orig", "orig_facts")

    WRITTEN = ("host_ip", "host_fqdn", "netbios_name", "node_type", "lob", "oem", "support_org", "software_version",
               "custom_fields", "inventory_attributes", "inventory_import_id", "identifiers")

    def __init__(self, **values):
        for name in self.__slots__:
            setattr(self, name, values.get(name))
        self.new = bool(values.get("new"))
        self.touched = False
        self.custom_fields = dict(self.custom_fields or {})
        self.identifiers = self.identifiers or {}
        self.inventory_attributes = dict(self.inventory_attributes or {})
        self.orig = None if self.new else self.snapshot()
        self.orig_facts = None if self.new else self.facts()

    def snapshot(self) -> tuple:
        return tuple(repr(getattr(self, n)) for n in self.WRITTEN)

    def facts(self) -> tuple:
        """What grouping and scoring read (see _host_facts)."""
        return (self.node_type, self.owner, self.lob, self.criticality, self.internet_exposed, self.edr_installed,
                self.custom_fields, self.inventory_attributes)


def _load_light_hosts(db: Session, lob_name: str) -> list[_Light]:
    from sqlalchemy import or_

    cols = (HostAsset.id, HostAsset.host_key, HostAsset.host_ip, HostAsset.host_fqdn, HostAsset.netbios_name,
            HostAsset.identifiers, HostAsset.custom_fields, HostAsset.scan_count, HostAsset.last_scanned_at,
            HostAsset.node_type, HostAsset.owner, HostAsset.lob, HostAsset.criticality, HostAsset.internet_exposed,
            HostAsset.edr_installed, HostAsset.oem, HostAsset.support_org, HostAsset.software_version,
            HostAsset.inventory_attributes, HostAsset.inventory_import_id)
    names = [c.key for c in cols]
    return [_Light(**dict(zip(names, row)))
            for row in db.query(*cols).filter(or_(HostAsset.lob == lob_name, HostAsset.lob.is_(None)))]


def _copy_rows(db: Session, table: str, columns: tuple, types: tuple, rows) -> None:
    conn = db.connection().connection.driver_connection
    with conn.cursor() as cur:
        with cur.copy(f"COPY {table} ({', '.join(columns)}) FROM STDIN") as copy:
            copy.set_types(list(types))
            for row in rows:
                copy.write_row(row)


_HOST_INSERT = ("id", "host_key", "host_ip", "host_fqdn", "netbios_name", "node_type", "lob", "oem", "support_org",
                "software_version", "custom_fields", "identifiers", "scan_count", "inventory_attributes",
                "inventory_import_id")
_HOST_INSERT_TYPES = ("uuid", "varchar", "varchar", "varchar", "varchar", "varchar", "varchar", "varchar", "varchar",
                      "varchar", "jsonb", "jsonb", "int4", "jsonb", "uuid")
_HOST_UPDATE = ("id", "host_ip", "host_fqdn", "netbios_name", "node_type", "lob", "oem", "support_org",
                "software_version", "custom_fields", "inventory_attributes", "inventory_import_id", "identifiers")
_HOST_UPDATE_TYPES = ("uuid", "varchar", "varchar", "varchar", "varchar", "varchar", "varchar", "varchar", "varchar",
                      "jsonb", "jsonb", "uuid", "jsonb")


def _write_light_hosts(db: Session, hosts: list[_Light]) -> tuple[int, int]:
    """New assets with COPY; changed ones with one UPDATE ... FROM a COPY-filled temp table."""
    from psycopg.types.json import Jsonb
    from sqlalchemy import text

    new = [h for h in hosts if h.new]
    changed = [h for h in hosts if not h.new and h.touched and h.snapshot() != h.orig]
    if new:
        _copy_rows(db, "host_asset", _HOST_INSERT, _HOST_INSERT_TYPES, (
            (h.id, h.host_key, h.host_ip, h.host_fqdn, h.netbios_name, h.node_type, h.lob, h.oem, h.support_org,
             h.software_version, Jsonb(h.custom_fields or {}), Jsonb(h.identifiers or {}), 0,
             Jsonb(h.inventory_attributes or {}), h.inventory_import_id) for h in new))
    if changed:
        db.execute(text(
            "CREATE TEMP TABLE _inv_host_update (id uuid PRIMARY KEY, host_ip varchar, host_fqdn varchar, "
            "netbios_name varchar, node_type varchar, lob varchar, oem varchar, support_org varchar, "
            "software_version varchar, custom_fields jsonb, inventory_attributes jsonb, inventory_import_id uuid, "
            "identifiers jsonb) "
            "ON COMMIT DROP"))
        _copy_rows(db, "_inv_host_update", _HOST_UPDATE, _HOST_UPDATE_TYPES, (
            (h.id, h.host_ip, h.host_fqdn, h.netbios_name, h.node_type, h.lob, h.oem, h.support_org,
             h.software_version, Jsonb(h.custom_fields or {}), Jsonb(h.inventory_attributes or {}),
             h.inventory_import_id, Jsonb(h.identifiers or {})) for h in changed))
        db.execute(text(
            "UPDATE host_asset h SET host_ip = u.host_ip, host_fqdn = u.host_fqdn, netbios_name = u.netbios_name, "
            "node_type = u.node_type, lob = u.lob, oem = u.oem, support_org = u.support_org, "
            "software_version = u.software_version, custom_fields = u.custom_fields, "
            "inventory_attributes = u.inventory_attributes, inventory_import_id = u.inventory_import_id, "
            "identifiers = u.identifiers "
            "FROM _inv_host_update u WHERE h.id = u.id"))
    from app import cache

    cache.mark_dirty(db, "data")  # COPY bypasses the ORM's write tracking
    return len(new), len(changed)


def _write_records(db: Session, records: list[tuple]) -> None:
    """The run's inventory_record rows with COPY (after the hosts they point at are written)."""
    from psycopg.types.json import Jsonb

    _copy_rows(db, "inventory_record",
               ("id", "inventory_import_id", "host_identifier", "matched_host_asset_id", "row", "mapped_fields"),
               ("uuid", "uuid", "varchar", "uuid", "jsonb", "jsonb"),
               ((rid, iid, ident[:512] if ident else None, hid, Jsonb(row), Jsonb(values))
                for rid, iid, ident, hid, row, values in records))


def _match_template(db: Session, inv: InventoryImport, columns: list[str], rows, fields: dict[str, str],
                    lob_name: str, on_rows: Callable[[int], None] | None = None,
                    on_write: Callable[[int, int], None] | None = None) -> tuple[int, int, int, set, set]:
    """Matches every row with the field-first mapping and writes the result in bulk.

    `rows` yields (row number, cells) in `columns` order. The seven template fields go where
    they always did (node type, OEM, MSP, OS / software version on the asset; node name,
    domain name and IP identify it); every other column is kept on the asset as an inventory
    attribute under its own header. Returns (matched, unmatched, ambiguous, the ids of
    scanned assets whose grouping / scoring facts changed). `on_rows(n)` every 500 rows."""
    hosts = _load_light_hosts(db, lob_name)
    index = _TemplateIndex(db, lob_name, hosts)
    keys = _HostKeys(db, lob_name)
    position = {c: i for i, c in enumerate(columns)}
    wanted = [(key, position[col]) for key, col in fields.items() if col and col in position]
    mapped_cols = {col for col in fields.values() if col}
    extra = [(col, i) for i, col in enumerate(columns) if col not in mapped_cols]
    from app.ingestion.import_mapping import inventory_template

    custom_label = {f["key"]: f["label"] for f in inventory_template(db) if not f.get("builtin")}
    custom_keys = [(k, custom_label[k]) for k in fields if k in custom_label]
    matched = unmatched = ambiguous = 0
    records: list[tuple] = []
    created: list[_Light] = []
    inv_id = inv.id
    by_row: dict[str, _Light] = {}
    for h in hosts:
        for key in (h.identifiers or {}).get("inventory_row", []) or []:
            by_row.setdefault(key, h)
    taken: set = set()
    occurrence: dict[str, int] = {}

    n = 0
    for _number, cells in rows:
        width = len(cells)
        if not any(cells):
            continue
        n += 1
        if on_rows is not None and n % 500 == 0:
            on_rows(n)
        values = {key: (cells[i].strip() if i < width and cells[i] else "") for key, i in wanted}
        node_name, domain, ip = (_identifier(values.get(k, "")) for k in ("node_name", "domain_name", "ip"))
        if ip in {"0.0.0.0", "::"} or (ip and not _is_ip(ip)):
            ip = ""
        if not node_name and "node_name" in values:
            values["node_name"] = ""
        identifier = node_name or domain or ip
        if not identifier:
            unmatched += 1
            records.append((uuid.uuid4(), inv_id, None, None, values, values))
            continue
        # Every row is an asset. A row is tied to the asset it landed on the last time this
        # file (or an earlier version of it) was applied by its identifiers and their
        # occurrence in the file, so re-applying never creates a second copy.
        ident_key = "|".join(x.lower() for x in (node_name, domain, ip))
        occurrence[ident_key] = occurrence.get(ident_key, 0) + 1
        row_key = ident_key if occurrence[ident_key] == 1 else f"{ident_key}#{occurrence[ident_key]}"
        host = by_row.get(row_key)
        review = ""
        if host is not None and host.id in taken:
            host = None
        if host is not None:
            review = host.inventory_attributes.get(REVIEW_COLUMN, "") if occurrence[ident_key] == 1 else REPEAT_NOTE
        else:
            found, unclear = match_template_row(index, node_name, domain, ip)
            if found and found[0].id not in taken:
                host = found[0]
            elif unclear:
                review = AMBIGUOUS_NOTE
            elif found:
                review = REPEAT_NOTE
        if review:
            ambiguous += 1
        if host is None:
            primary = (node_name or domain or ip).strip()
            host = _Light(id=uuid.uuid4(), host_key=keys.new(f"{lob_name.lower()}|{primary.lower()}"), lob=lob_name,
                          identifiers={}, custom_fields={}, scan_count=0, new=True)
            created.append(host)
        taken.add(host.id)
        host.identifiers = {**(host.identifiers or {}), "inventory_row": [row_key]}
        if (host.scan_count or 0) > 0 or host.last_scanned_at:
            matched += 1
        else:
            unmatched += 1
        _fill_identity(host, node_name, domain, ip)
        apply_template_fields(host, values, lob_name)
        attrs = {col: cells[i].strip() for col, i in extra if i < width and cells[i] and cells[i].strip()}
        for key, label in custom_keys:
            if values.get(key):
                attrs[label] = values[key]
        if review:
            attrs[REVIEW_COLUMN] = review
        # Each asset takes one row of this inventory: its attributes replace what an earlier
        # inventory left.
        host.inventory_attributes = attrs
        host.inventory_import_id = inv_id
        host.touched = True
        index.add(host)
        records.append((uuid.uuid4(), inv_id, identifier, host.id, values, values))
    if on_rows is not None:
        on_rows(n)

    # Scoring facts (attributes aside) changed: rescored. Identity changed: regrouped too (the
    # extra inventory columns count only where this LOB's dedup rule uses one).
    from app.grouping.pipeline import rulebook

    by_attrs = rulebook(db).for_lob_id(inv.lob_id).uses_attributes
    scanned = [h for h in hosts if h.touched and ((h.scan_count or 0) > 0 or h.last_scanned_at)
               and h.orig_facts is not None]
    regroup = {h.id for h in scanned if _identity(h.facts(), by_attrs) != _identity(h.orig_facts, by_attrs)}
    changed = {h.id for h in scanned if h.facts()[:7] != h.orig_facts[:7]} | regroup
    if on_write:
        on_write(0, n)
    _write_light_hosts(db, hosts + created)
    if on_write:
        on_write(1, n)
    _write_records(db, records)
    return matched, unmatched, ambiguous, changed, regroup


# What a host change must touch: its groups (node type, owner, LOB and the template fields
# are part of a vulnerability's identity) and their scores (node criticality, exposure, EDR).
def _host_facts(db: Session, lob_name: str) -> dict:
    from sqlalchemy import or_

    return {
        r[0]: tuple(r[1:])
        for r in db.query(HostAsset.id, HostAsset.node_type, HostAsset.owner, HostAsset.lob, HostAsset.criticality,
                          HostAsset.internet_exposed, HostAsset.edr_installed, HostAsset.custom_fields,
                          HostAsset.inventory_attributes)
        .filter(or_(HostAsset.lob == lob_name, HostAsset.lob.is_(None)))
    }


def _identity(facts: tuple | None, by_attributes: bool = False) -> tuple | None:
    """The part of _host_facts a host's groups are keyed on (node type, owner, LOB, template
    fields, and the extra inventory columns where the LOB's dedup rule uses one); the rest
    (criticality, exposure, EDR) only changes scores."""
    if facts is None:
        return None
    return (facts[0], facts[1], facts[2], facts[6], facts[7] if by_attributes and len(facts) > 7 else None)


def _changed_hosts(before: dict, after: dict, by_attributes: bool = False) -> set:
    """Hosts that existed before the run and whose grouping / scoring facts it changed (a host
    the run created has no findings yet, so it touches no vulnerability)."""
    return {hid for hid, facts in after.items() if hid in before and (
        before[hid][:7] != facts[:7] or _identity(before[hid], by_attributes) != _identity(facts, by_attributes))}


def _dedup_keys_of_hosts(db: Session, host_ids: set) -> set[str]:
    from sqlalchemy import any_, bindparam, select
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance as VGI

    if not host_ids:
        return set()
    ids = list(host_ids)
    out: set[str] = set()
    for start in range(0, len(ids), 20000):
        part = bindparam("ids", ids[start:start + 20000], type_=ARRAY(PG_UUID(as_uuid=True)))
        out |= {r[0] for r in db.execute(
            select(VulnerabilityGroup.dedup_key).distinct()
            .join(VGI, VGI.vulnerability_group_id == VulnerabilityGroup.id)
            .where(VGI.host_asset_id == any_(part)))}
    return out


# Rows the upload request already read, handed to the job it starts in this process (keyed
# by import id, sheet and header row) so a workbook is not parsed twice. A few entries at most.
_PARSED: dict = {}
_PARSED_MAX = 4


def remember_parsed(inventory_import_id, sheet, header_row, rows: list[dict]) -> None:
    while len(_PARSED) >= _PARSED_MAX:
        _PARSED.pop(next(iter(_PARSED)))
    _PARSED[(inventory_import_id, sheet or None, header_row or None)] = rows


def _take_parsed(inventory_import_id, sheet, header_row) -> list[dict] | None:
    return _PARSED.pop((inventory_import_id, sheet or None, header_row or None), None)


class _Progress:
    """The job's progress on its inventory_import row. Stage boundaries are saved with the job's
    own commits; within a long stage (matching 5,000 rows, scoring) `publish` writes the row on
    a short connection of its own, so the console sees rows move without committing half the
    match. A session bound to a single connection (tests) only gets the stage boundaries."""

    # Share of the bar per stage (reading the file, matching rows, regrouping, scoring).
    SPANS = {"queued": (0, 0), "reading": (0, 10), "matching": (10, 45), "writing": (45, 55), "regrouping": (55, 75),
             "scoring": (75, 99), "done": (100, 100)}

    def __init__(self, db: Session, inv: InventoryImport):
        from sqlalchemy.engine import Engine

        self.db, self.inv = db, inv
        bind = db.get_bind()
        self.engine = bind if isinstance(bind, Engine) else None
        self.stage_seconds: dict[str, float] = {}
        self._t = None
        self._stage = None

    def update(self, stage: str, done: int | None = None, total: int | None = None, **extra) -> dict:
        """Sets the progress on the job's row (saved with the job's next commit)."""
        data = self._compute(stage, done, total, **extra)
        self.inv.progress = data
        self.inv.heartbeat_at = datetime.now(timezone.utc)
        return data

    def _compute(self, stage: str, done: int | None = None, total: int | None = None, **extra) -> dict:
        import time

        now = time.perf_counter()
        if self._stage and self._stage != stage and self._t is not None:
            self.stage_seconds[self._stage] = round(self.stage_seconds.get(self._stage, 0.0) + now - self._t, 2)
        if self._stage != stage:
            self._t = now
        self._stage = stage
        lo, hi = self.SPANS.get(stage, (0, 99))
        frac = (done / total) if (done is not None and total) else 0.0
        data = dict(getattr(self, "_published", None) or self.inv.progress or {})
        data.update(extra)
        data.update(stage=stage, percent=round(lo + (hi - lo) * min(1.0, frac), 1),
                    stage_seconds=dict(self.stage_seconds), updated_at=datetime.now(timezone.utc).isoformat())
        if stage == "matching" and done is not None:
            data["rows"] = done
        if stage == "scoring" and done is not None:
            data["scored"], data["to_score"] = done, total
        if stage == "regrouping" and done is not None:
            data["done"], data["total"] = done, total
        self._published = data
        return data

    def publish(self, stage: str, done: int | None = None, total: int | None = None, **extra) -> None:
        """Mid-stage progress, written outside the job's transaction (best effort)."""
        import json

        from sqlalchemy import text

        # Not set on the ORM row: a flush mid-match would hold the row's lock in the job's
        # transaction, and this write (on another connection) would wait for it.
        data = self._compute(stage, done, total, **extra)
        if self.engine is None:
            return
        try:
            with self.engine.begin() as conn:
                conn.execute(text("SET LOCAL lock_timeout = '2s'"))
                conn.execute(text("UPDATE inventory_import SET progress = CAST(:p AS jsonb), heartbeat_at = now() "
                                  "WHERE id = :id"), {"p": json.dumps(data), "id": self.inv.id})
        except Exception:  # noqa: BLE001 - progress is a hint; the job goes on
            logger.debug("inventory progress write failed", exc_info=True)


@unscoped_fn
def run_inventory_match(
    inventory_import_id: uuid.UUID, session_factory: Callable[[], Session]
) -> None:
    """The background job for one inventory: read the file, match its rows to this LOB's
    assets and write the template fields, then regroup and rescore what that changed.

    Runs under the LOB's heavy-job lock (app/ingestion/jobs.py), the one scan imports take:
    an inventory and a scan uploaded together for one LOB run one after the other (the second
    shows as queued). Interleaved, each resolved hosts against the assets as they were when it
    started, so the scan's hosts and the inventory's rows became two sets of assets and the
    scan's vulnerabilities never got their node types."""
    from app.ingestion import jobs

    db: Session = session_factory()
    try:
        inv = db.get(InventoryImport, inventory_import_id)
        if inv is None:
            logger.error("inventory_import %s not found, aborting match", inventory_import_id)
            return

        def _queued() -> None:
            inv.status = "queued"
            inv.progress = {**(inv.progress or {}), "stage": "queued", "percent": 0.0,
                            "waiting_for": "another import in this line of business"}
            inv.heartbeat_at = datetime.now(timezone.utc)
            db.commit()

        with jobs.lob_job_lock(db, str(inv.lob_id or "unassigned"), on_wait=_queued):
            db.refresh(inv)
            _run_inventory_match(db, inv, session_factory)
    except Exception as exc:
        logger.exception("Inventory match failed for import=%s", inventory_import_id)
        db.rollback()
        inv = db.get(InventoryImport, inventory_import_id)
        if inv is not None:
            inv.status = "failed"
            inv.error_message = str(exc)[:2000]
            inv.finished_at = datetime.now(timezone.utc)
            inv.progress = {**(inv.progress or {}), "stage": "failed"}
            db.commit()
    finally:
        db.close()


def _run_inventory_match(db: Session, inv: InventoryImport, session_factory: Callable[[], Session]) -> None:
    inventory_import_id = inv.id
    lob = db.get(LineOfBusiness, inv.lob_id)
    lob_name = lob.name if lob is not None else "Unassigned"

    mapping = inv.column_mapping or {}
    template_fields = mapping.get("fields") if isinstance(mapping.get("fields"), dict) else None
    host_id_column = mapping.get("host_id_column")
    host_id_field = mapping.get("host_id_field")
    field_map: dict[str, str] = mapping.get("field_map", {})
    host_attr = _HOST_FIELD_ATTR.get(host_id_field)
    if template_fields is None and (not host_id_column or host_attr is None):
        raise ValueError("column_mapping requires fields, or host_id_column and a valid host_id_field")

    progress = _Progress(db, inv)
    inv.status = "matching"
    inv.started_at = datetime.now(timezone.utc)
    inv.finished_at = None
    inv.error_message = None
    inv.progress = {"stage": "reading", "percent": 0.0, "rows": 0, "rows_total": inv.row_count or None}
    progress.update("reading")
    db.commit()

    from app.ingestion.inventory_parser import is_inventory_header
    from app.ingestion.tabular import open_table

    from app.ingestion.inventory_storage import source_args

    source = source_args(inv)
    if not source:
        raise ValueError("This earlier inventory has no source file or database backup. "
                         "Choose the original file to recover this import and keep the mapping.")
    table = open_table(**source, fmt=inv.file_format, sheet=mapping.get("sheet") or None,
                       header_row=mapping.get("header_row") or None, known=is_inventory_header)
    try:
        total = inv.row_count or table.count_rows() or 0
        progress.update("matching", 0, total, rows_total=total)
        db.commit()

        # Replace previous results in the same transaction as the new records.
        db.query(InventoryRecord).filter(InventoryRecord.inventory_import_id == inv.id).delete(synchronize_session=False)

        from time import monotonic
        last_update = 0.0

        def on_write(step, count):
            progress.publish("writing", step, 2, rows=count, rows_total=count)

        def on_rows(n):
            nonlocal last_update
            now = monotonic()
            if n < total and now - last_update < 0.4:
                return
            last_update = now
            progress.publish("matching", n, max(total, n), rows_total=max(total, n))

        matched = unmatched = ambiguous = 0
        counted = [0]

        def counting(rows):
            for item in rows:
                if any(item[1]):
                    counted[0] += 1
                yield item

        if template_fields is not None:
            matched, unmatched, ambiguous, changed, regroup = _match_template(
                db, inv, table.columns, counting(table.rows), template_fields, lob_name, on_rows, on_write)
            before = after = None
        else:
            before = _host_facts(db, lob_name)
            rows = (row for _number, row in table.records())
            mapped_columns = {c for c in field_map.values() if c} | {host_id_column}
            host_index = _build_host_index(db, host_attr, lob_name)
            keys = _HostKeys(db, lob_name)
            records: list[tuple] = []
            for n, row in enumerate(rows, 1):
                counted[0] = n
                if n % 500 == 0:
                    on_rows(n)
                identifier = (row.get(host_id_column) or "").strip()
                mapped = {
                    field_key: row.get(column, "")
                    for field_key, column in field_map.items()
                    if column
                }
                candidates = host_index.get(identifier.lower(), []) if identifier else []
                hosts = _disambiguate(candidates, row, host_attr)
                if candidates and not hosts:
                    # Shared IP and nothing else on the row to tell the assets apart: classify
                    # none of them rather than stamp one machine's node type onto another.
                    ambiguous += 1
                    unmatched += 1
                    records.append((uuid.uuid4(), inv.id, identifier or None, None, row, mapped))
                    continue
                # "Matched" = a scanned host has this identifier. The rest are not in any scan
                # yet: they still become assets, so the inventory is complete in Assets.
                scanned = [h for h in hosts if (h.scan_count or 0) > 0 or h.last_scanned_at]
                if scanned:
                    matched += 1
                else:
                    unmatched += 1
                if not hosts and identifier:
                    host = _new_inventory_host(db, host_attr, identifier, lob_name, keys)
                    host_index.setdefault(identifier.lower(), []).append(host)
                    hosts = [host]

                records.append((uuid.uuid4(), inv.id, identifier or None, hosts[0].id if hosts else None, row, mapped))
                attrs = {k: str(v).strip() for k, v in row.items() if k not in mapped_columns and v and str(v).strip()}
                for host in hosts:
                    _apply_fields(host, mapped, lob_name)
                    host.inventory_attributes = attrs
                    host.inventory_import_id = inv.id
            on_write(0, counted[0])
            db.flush()
            on_write(1, counted[0])
            _write_records(db, records)
        total = counted[0]
    finally:
        table.close()

    from sqlalchemy import func

    linked, distinct_hosts = db.query(
        func.count(InventoryRecord.matched_host_asset_id),
        func.count(func.distinct(InventoryRecord.matched_host_asset_id)),
    ).filter(InventoryRecord.inventory_import_id == inv.id).one()
    # In the field-first import every row with an identifier is an asset (see _match_template).
    missing = max(0, total - linked - (0 if template_fields is not None else ambiguous))
    inv.row_count = total
    inv.matched_count = matched
    inv.unmatched_count = unmatched
    if not ambiguous:
        inv.error_message = None
    elif template_fields is not None:
        inv.error_message = (
            f"{ambiguous:,} row(s) share their node name, domain name or IP with another asset or another row. "
            f"Each was kept as an asset of its own and marked in the {REVIEW_COLUMN} column in Assets."
        )
    else:
        inv.error_message = (
            f"{ambiguous} row(s) name an IP that several assets in this LOB share (e.g. a KVM host "
            "and its VMs) and carry no host name or MAC to tell them apart - they were not applied. "
            "Map the host-name column as the identifier instead."
        )
    notes = [inv.error_message] if inv.error_message else []
    if missing:
        notes.append(f"{missing:,} rows had no usable identifier. Check the mapped node name, FQDN and IP columns.")
    if linked > distinct_hosts:
        notes.append(f"{linked - distinct_hosts:,} additional rows referred to already counted assets. "
                     "If these should be separate devices, check the identifier columns and apply the mapping again.")
    inv.error_message = " ".join(notes) or None
    db.flush()
    if before is not None:
        from app.grouping.pipeline import rulebook

        by_attrs = rulebook(db).for_lob_id(inv.lob_id).uses_attributes
        after = _host_facts(db, lob_name)
        changed = _changed_hosts(before, after, by_attrs)
        regroup = {h for h in changed
                   if _identity(before.get(h), by_attrs) != _identity(after.get(h), by_attrs)}
    progress.update("regrouping", rows=total, rows_total=total, distinct_assets=distinct_hosts,
                    repeated_rows=linked - distinct_hosts, missing_ids=missing, ambiguous_rows=ambiguous,
                    applied_rows=linked)
    db.commit()

    # Re-applying with a different mapping can leave assets an earlier run created and
    # nothing names any more.
    from app.ingestion.host_cleanup import prune_orphan_hosts

    prune_orphan_hosts(db, lob_name)

    # node_type / template fields changed on scanned hosts -> rebuild this LOB's groups so the
    # dedup_key reflects the classification, then rescore what that touched: node criticality
    # comes from the node type. An inventory that changes no scanned host's facts (applied
    # again, or naming only hosts no scan has reported) changes no vulnerability: both steps
    # are skipped.
    # Rescored: the vulnerabilities the changed hosts were in (they lose those hosts, or are
    # gone and other LOBs' groups of the same key change) and the ones they are in now.
    # Only the changed hosts' findings are regrouped (regroup_hosts) - not the whole LOB - and
    # only for hosts whose node type, owner, LOB or template fields changed: a criticality,
    # exposure or EDR change keeps the groups and only rescores them.
    before_keys = _dedup_keys_of_hosts(db, changed)
    touched: set[str] = set()
    if before_keys:
        if regroup:
            def _regrouped(stage: str, done: int, total_steps: int) -> None:
                # Regrouping runs in the job's transaction: published on a connection of its own.
                progress.publish("regrouping", done, total_steps, regroup_stage=stage,
                                 hosts_regrouping=len(regroup))

            regroup_hosts(db, inv.lob_id, regroup, on_progress=_regrouped)
        touched = before_keys | _dedup_keys_of_hosts(db, changed)
    from app.prioritization.queue import auto_enabled, queue_keys

    manual = not auto_enabled(db)
    if manual:
        # Automatic prioritization is off: what this inventory changed waits for a manual run.
        queued = queue_keys(db, touched, commit=False) if touched else 0
    else:
        progress.update("scoring", 0, len(touched))
    db.commit()
    if touched and not manual:
        try:
            from app.ingestion.handoff import rescore_keys

            def _scored(done: int, total_keys: int) -> None:
                progress.update("scoring", done, total_keys)
                db.commit()

            rescore_keys(db, touched, session_factory=session_factory, progress_cb=_scored,
                                  label=f"Scoring after inventory {inv.filename}")
        except Exception:
            logger.exception("Rescore after inventory match failed for import=%s", inventory_import_id)
            db.rollback()

    inv = db.get(InventoryImport, inventory_import_id)
    progress.inv = inv
    inv.status = "complete"
    inv.finished_at = datetime.now(timezone.utc)
    progress.update("done", rows=total, rows_total=total, regrouped=bool(before_keys),
                    rescored=0 if manual else len(touched), hosts_changed=len(changed),
                    hosts_regrouped=len(regroup) if before_keys else 0,
                    queued_for_prioritization=queued if manual else 0,
                    prioritization="manual" if manual else "automatic")
    db.commit()
    logger.info(
        "Inventory match complete for import=%s: %d matched, %d unmatched, %d scanned host(s) changed, "
        "%d vulnerability key(s) rescored; stage seconds %s",
        inventory_import_id, matched, unmatched, len(changed), len(touched), progress.stage_seconds,
    )
