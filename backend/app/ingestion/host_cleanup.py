"""Keeping assets in step with what backs them, after a scan or inventory is deleted.

An asset exists because a scan reported it (raw findings, host_scan) or an inventory row
named it (inventory_record). When the last of those is deleted, the asset goes too - it
used to stay behind as a node with no scan and no inventory. An asset that remains gets its
scan count and last-scanned date recomputed from the scans that are left.
"""

import logging

from sqlalchemy import false, func
from sqlalchemy.orm import Session

from app.models.finding import RawFinding
from app.models.host_asset import HostAsset
from app.models.host_scan import HostScan, VulnHostState
from app.models.inventory_import import InventoryRecord
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroupInstance

logger = logging.getLogger(__name__)

# Inventory field keys whose value is an asset column (inventory_matcher._apply_fields and
# apply_template_fields).
_COLUMN_KEYS = {"oem": "oem", "hardware_make_oem": "oem", "msp": "support_org", "support_org": "support_org",
                "os_version": "software_version"}


def refresh_scan_stats(db: Session, host_ids: list | None = None) -> None:
    """scan_count / last_scanned_at / last_scan_import_id from the scans that still exist."""
    query = db.query(HostAsset)
    if host_ids is not None:
        if not host_ids:
            return
        query = query.filter(HostAsset.id.in_(host_ids))
    hosts = query.all()
    ids = [h.id for h in hosts]
    stats = {
        row[0]: (row[1], row[2])
        for row in db.query(HostScan.host_asset_id, func.count(HostScan.id), func.max(func.coalesce(HostScan.scan_ended_at, HostScan.scan_started_at)))
        .filter(HostScan.host_asset_id.in_(ids)).group_by(HostScan.host_asset_id).all()
    } if ids else {}
    # Scans recorded before host_scan existed: fall back to raw findings.
    legacy = {
        row[0]: (row[1], row[2])
        for row in db.query(RawFinding.host_asset_id, func.count(func.distinct(RawFinding.scan_import_id)),
                            func.max(func.coalesce(ScanImport.scan_timestamp, ScanImport.uploaded_at)))
        .join(ScanImport, ScanImport.id == RawFinding.scan_import_id)
        .filter(RawFinding.host_asset_id.in_(ids)).group_by(RawFinding.host_asset_id).all()
    } if ids else {}
    for host in hosts:
        count, last = stats.get(host.id) or legacy.get(host.id) or (0, None)
        host.scan_count = int(count or 0)
        host.last_scanned_at = last
        if not count:
            host.last_scan_import_id = None
            host.last_credentialed = None
    db.commit()


def prune_orphan_hosts(db: Session, lob_name: str | None = None) -> int:
    """Deletes assets no scan and no inventory row refers to. Returns how many.

    NOT EXISTS per asset (each an index probe) rather than NOT IN the union of every finding,
    host scan, inventory row and group instance of the estate - that read all of them on each
    inventory applied, seconds on a large database."""
    from sqlalchemy import exists

    query = db.query(HostAsset.id).filter(
        ~exists().where(RawFinding.host_asset_id == HostAsset.id),
        ~exists().where(HostScan.host_asset_id == HostAsset.id),
        ~exists().where(InventoryRecord.matched_host_asset_id == HostAsset.id),
        ~exists().where(VulnerabilityGroupInstance.host_asset_id == HostAsset.id),
    )
    if lob_name is not None:
        query = query.filter((HostAsset.lob == lob_name) | HostAsset.lob.is_(None))
    orphan_ids = [row[0] for row in query.all()]
    if not orphan_ids:
        return 0
    db.query(VulnHostState).filter(VulnHostState.host_asset_id.in_(orphan_ids)).delete(synchronize_session=False)
    db.query(HostAsset).filter(HostAsset.id.in_(orphan_ids)).delete(synchronize_session=False)
    db.commit()
    logger.info("Removed %d asset(s) with no scan or inventory left", len(orphan_ids))
    return len(orphan_ids)


def revert_inventory_fields(db: Session, records: list[InventoryRecord], keep_import_ids: set) -> list:
    """Undoes what a deleted inventory wrote onto its hosts: a node type / owner / custom
    field is cleared only if it still holds the value this inventory set and no other
    inventory row for the host sets it. A value someone changed since is kept.
    Returns the host ids it touched."""
    touched = []
    for record in records:
        if record.matched_host_asset_id is None:
            continue
        host = db.get(HostAsset, record.matched_host_asset_id)
        if host is None:
            continue
        others = db.query(InventoryRecord).filter(
            InventoryRecord.matched_host_asset_id == host.id,
            InventoryRecord.inventory_import_id.in_(keep_import_ids) if keep_import_ids else false(),
        ).all()
        other_values: dict = {}
        for other in others:
            for key, value in (other.mapped_fields or {}).items():
                if value not in (None, ""):
                    other_values[key] = value
        custom = dict(host.custom_fields or {})
        for key, value in (record.mapped_fields or {}).items():
            if value in (None, ""):
                continue
            replacement = other_values.get(key)
            if key == "node_type":
                if host.node_type == value:
                    host.node_type = replacement
            elif key == "owner":
                if host.owner == value:
                    host.owner = replacement
            elif key in _COLUMN_KEYS:
                # oem / msp / os_version: an asset column (and, for oem / msp, a custom field).
                column = _COLUMN_KEYS[key]
                if getattr(host, column) == str(value).strip()[:255]:
                    setattr(host, column, str(replacement).strip()[:255] if replacement else None)
                if custom.get(key) == value:
                    if replacement is None:
                        custom.pop(key, None)
                    else:
                        custom[key] = replacement
            elif custom.get(key) == value:
                if replacement is None:
                    custom.pop(key, None)
                else:
                    custom[key] = replacement
        host.custom_fields = custom
        if host.inventory_import_id == record.inventory_import_id:
            # The extra columns came from this inventory; they go with it.
            host.inventory_attributes = {}
            host.inventory_import_id = None
        touched.append(host.id)
    db.commit()
    return touched
