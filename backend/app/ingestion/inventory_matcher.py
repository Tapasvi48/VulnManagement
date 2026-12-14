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

from sqlalchemy.orm import Session

from app.grouping.pipeline import regroup_lob
from app.ingestion.inventory_parser import parse_inventory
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


def _new_inventory_host(db: Session, host_attr: str, identifier: str, lob_name: str) -> HostAsset:
    """An asset for an inventory row no scan has reported yet. It shows in Assets as never
    scanned, and a later scan of the same IP / FQDN / NetBIOS name in this LOB attaches to it
    (app/ingestion/asset_identity.AssetResolver), so the node type is already there when the
    findings arrive - the inventory can be uploaded before or after the scan."""
    base = f"{lob_name.lower()}|{identifier.strip().lower()}"
    key, n = base, 1
    while db.query(HostAsset.id).filter(HostAsset.host_key == key).first() is not None:
        n += 1
        key = f"{base}#{n}"
    host = HostAsset(host_key=key, lob=lob_name, identifiers={}, scan_count=0)
    setattr(host, host_attr, identifier.strip())
    db.add(host)
    db.flush()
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

    def __init__(self, db: Session, lob_name: str):
        from sqlalchemy import or_

        self.by_name: dict[str, list[HostAsset]] = {}
        self.by_fqdn: dict[str, list[HostAsset]] = {}
        self.by_ip: dict[str, list[HostAsset]] = {}
        for host in db.query(HostAsset).filter(or_(HostAsset.lob == lob_name, HostAsset.lob.is_(None))).all():
            self.add(host)

    def add(self, host: HostAsset) -> None:
        for name in _host_names(host):
            bucket = self.by_name.setdefault(name, [])
            if host not in bucket:
                bucket.append(host)
        known = host.identifiers or {}
        for fqdn in {str(v).strip().lower() for v in [host.host_fqdn, *known.get("fqdn", [])] if v}:
            bucket = self.by_fqdn.setdefault(fqdn, [])
            if host not in bucket:
                bucket.append(host)
        for ip in {str(v).strip() for v in [host.host_ip, *known.get("ip", [])] if v}:
            bucket = self.by_ip.setdefault(ip, [])
            if host not in bucket:
                bucket.append(host)


def _narrow(hosts: list[HostAsset], domain: str, ip: str) -> list[HostAsset]:
    """Several assets share the name: keep the one whose FQDN, then IP, the row also gives."""
    if len(hosts) <= 1:
        return hosts
    if domain:
        hit = [h for h in hosts if domain in _host_names(h)]
        if len(hit) == 1:
            return hit
        hosts = hit or hosts
    if ip:
        hit = [h for h in hosts if h.host_ip == ip or ip in (h.identifiers or {}).get("ip", [])]
        if len(hit) == 1:
            return hit
    return hosts


def match_template_row(index: _TemplateIndex, node_name: str, domain: str, ip: str) -> tuple[list[HostAsset], bool]:
    """(the asset the row describes, ambiguous). Node name first, then domain name; the IP is
    only a hint inside the LOB: it picks an asset only when exactly one there has it and that
    asset's names do not contradict the row's (a VM and its KVM host share an IP)."""
    name = node_name.strip().lower()
    dom = domain.strip().lower()
    if name:
        found = list(index.by_name.get(name, []))
        if "." in name:
            found += [h for h in index.by_name.get(_short(name), []) if h not in found]
        if found:
            found = _narrow(found, dom, ip)
            return (found, False) if len(found) == 1 else ([], True)
    if dom:
        found = list(index.by_fqdn.get(dom, [])) or list(index.by_name.get(dom, []))
        if found:
            found = _narrow(found, "", ip)
            return (found, False) if len(found) == 1 else ([], True)
    if ip:
        row_names = {n for n in (name, _short(name), dom, _short(dom)) if n}
        found = [h for h in index.by_ip.get(ip, []) if not row_names or not _host_names(h) or _host_names(h) & row_names]
        if len(found) == 1:
            return found, False
        if len(found) > 1:
            return [], True
    return [], False


def _new_template_host(db: Session, node_name: str, domain: str, ip: str, lob_name: str) -> HostAsset:
    """An asset for a row no scan or earlier inventory has named. The node name is its NetBIOS-
    style short name (an FQDN-looking one is its FQDN), the domain name its FQDN, the IP a hint."""
    primary = (node_name or domain or ip).strip()
    base = f"{lob_name.lower()}|{primary.lower()}"
    key, n = base, 1
    while db.query(HostAsset.id).filter(HostAsset.host_key == key).first() is not None:
        n += 1
        key = f"{base}#{n}"
    host = HostAsset(host_key=key, lob=lob_name, identifiers={}, custom_fields={}, scan_count=0)
    _fill_identity(host, node_name, domain, ip)
    db.add(host)
    db.flush()
    return host


def _fill_identity(host: HostAsset, node_name: str, domain: str, ip: str) -> None:
    """Identifiers the asset lacks, from the row (never overwrites what a scan reported)."""
    node_name, domain, ip = node_name.strip(), domain.strip(), ip.strip()
    if domain and not host.host_fqdn:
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
        elif key == "node_name":
            custom["node_name"] = value
    host.custom_fields = custom
    host.lob = lob_name


def _match_template(db: Session, inv: InventoryImport, rows: list[dict], fields: dict[str, str], lob_name: str) -> tuple[int, int, int]:
    """Matches every row with the field-first mapping. Only the mapped columns are read."""
    index = _TemplateIndex(db, lob_name)
    matched = unmatched = ambiguous = 0
    for row in rows:
        values = {key: str(row.get(column, "") or "").strip() for key, column in fields.items() if column}
        node_name, domain, ip = values.get("node_name", ""), values.get("domain_name", ""), values.get("ip", "")
        identifier = node_name or domain or ip
        if not identifier:
            unmatched += 1
            db.add(InventoryRecord(inventory_import_id=inv.id, host_identifier=None, matched_host_asset_id=None,
                                   row=values, mapped_fields=values))
            continue
        hosts, unclear = match_template_row(index, node_name, domain, ip)
        if unclear:
            ambiguous += 1
            unmatched += 1
            db.add(InventoryRecord(inventory_import_id=inv.id, host_identifier=identifier, matched_host_asset_id=None,
                                   row=values, mapped_fields=values))
            continue
        if not hosts:
            host = _new_template_host(db, node_name, domain, ip, lob_name)
            hosts = [host]
        host = hosts[0]
        if (host.scan_count or 0) > 0 or host.last_scanned_at:
            matched += 1
        else:
            unmatched += 1
        _fill_identity(host, node_name, domain, ip)
        apply_template_fields(host, values, lob_name)
        index.add(host)
        db.add(InventoryRecord(inventory_import_id=inv.id, host_identifier=identifier, matched_host_asset_id=host.id,
                               row=values, mapped_fields=values))
    return matched, unmatched, ambiguous


@unscoped_fn
def run_inventory_match(
    inventory_import_id: uuid.UUID, session_factory: Callable[[], Session]
) -> None:
    db: Session = session_factory()
    try:
        inv = db.get(InventoryImport, inventory_import_id)
        if inv is None:
            logger.error("inventory_import %s not found, aborting match", inventory_import_id)
            return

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

        inv.status = "matching"
        db.commit()

        with open(inv.storage_path, "rb") as fh:
            contents = fh.read()
        _columns, rows = parse_inventory(contents, inv.file_format, sheet=mapping.get("sheet") or None,
                                         header_row=mapping.get("header_row") or None)

        matched = 0
        unmatched = 0
        ambiguous = 0
        if template_fields is not None:
            matched, unmatched, ambiguous = _match_template(db, inv, rows, template_fields, lob_name)
            rows_to_match: list[dict] = []
        else:
            rows_to_match = rows
        host_index = _build_host_index(db, host_attr, lob_name) if rows_to_match else {}

        for row in rows_to_match:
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
                db.add(InventoryRecord(
                    inventory_import_id=inv.id, host_identifier=identifier or None,
                    matched_host_asset_id=None, row=row, mapped_fields=mapped,
                ))
                continue
            # "Matched" = a scanned host has this identifier. The rest are not in any scan
            # yet: they still become assets, so the inventory is complete in Assets.
            scanned = [h for h in hosts if (h.scan_count or 0) > 0 or h.last_scanned_at]
            if scanned:
                matched += 1
            else:
                unmatched += 1
            if not hosts and identifier:
                host = _new_inventory_host(db, host_attr, identifier, lob_name)
                host_index.setdefault(identifier.lower(), []).append(host)
                hosts = [host]

            db.add(InventoryRecord(
                inventory_import_id=inv.id,
                host_identifier=identifier or None,
                matched_host_asset_id=hosts[0].id if hosts else None,
                row=row,
                mapped_fields=mapped,
            ))
            for host in hosts:
                _apply_fields(host, mapped, lob_name)

        inv.row_count = len(rows)
        inv.matched_count = matched
        inv.unmatched_count = unmatched
        if not ambiguous:
            inv.error_message = None
        elif template_fields is not None:
            inv.error_message = (
                f"{ambiguous} row(s) could be more than one asset of this LOB (an IP several assets share, e.g. "
                "a KVM host and its VMs, or a repeated node name) and nothing else on the row tells them apart - "
                "they were not applied. Map the Node name or Domain name column too."
            )
        else:
            inv.error_message = (
                f"{ambiguous} row(s) name an IP that several assets in this LOB share (e.g. a KVM host "
                "and its VMs) and carry no host name or MAC to tell them apart - they were not applied. "
                "Map the host-name column as the identifier instead."
            )
        db.commit()

        # Re-applying with a different mapping can leave assets an earlier run created and
        # nothing names any more.
        from app.ingestion.host_cleanup import prune_orphan_hosts

        prune_orphan_hosts(db, lob_name)

        # node_type/custom fields just changed on the hosts -> rebuild this LOB's groups so
        # the dedup_key reflects the classification, then rescore them: node criticality
        # comes from the node type, so scores carried over from before the inventory are
        # stale. Scoring is arithmetic over cached intel, so this is quick.
        touched = regroup_lob(db, inv.lob_id)
        if touched:
            try:
                from app.prioritization.pipeline import prioritize_dedup_keys

                prioritize_dedup_keys(db, touched, session_factory=session_factory)
            except Exception:
                logger.exception("Rescore after inventory match failed for import=%s", inventory_import_id)
                db.rollback()

        inv.status = "complete"
        db.commit()
        logger.info(
            "Inventory match complete for import=%s: %d matched, %d unmatched",
            inventory_import_id,
            matched,
            unmatched,
        )
    except Exception as exc:
        logger.exception("Inventory match failed for import=%s", inventory_import_id)
        db.rollback()
        inv = db.get(InventoryImport, inventory_import_id)
        if inv is not None:
            inv.status = "failed"
            inv.error_message = str(exc)[:2000]
            db.commit()
    finally:
        db.close()
