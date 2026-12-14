"""Targeted Tenable scans: "run a scan for this vulnerability / CVE / advisory, now".

A new CVE from the daily intel or an advisory, or a vulnerability a vendor says is fixed, can
be checked at once instead of waiting for the next scheduled scan. The request names what to
look for (vulnerability_group_id, cve_ids or advisory_id), the LOB and the scanner. The
results come back through the ordinary incremental Tenable pull (Tenable.io importer /
Tenable.sc sync), so asset identity, closure and scoring are exactly those of any scan.

Targets (the scanner needs addresses; they are scan targets only, never used to identify an
asset - identity stays LOB + device identity):
  1. affected: the LOB's hosts where a scan already found it open (FQDN preferred, else IP);
  2. product: when no scan has found it yet (a CVE that only an advisory or the NVD names),
     the LOB's hosts running the matched product (vulnerabilities of that vendor/product on
     them, any status);
  3. none: refused with a message - nothing is launched against an empty or guessed range.

Launch:
  * Tenable.io: POST /scans/{targeted_scan_id}/launch {"alt_targets": [...]} - an existing scan
    configured per LOB, run once against these targets only.
  * Tenable.sc: with a policy id configured, an on-demand scan is created from it
    (POST /rest/scan, type "policy", ipList = the targets, schedule "now"), which starts it;
    otherwise the configured scan's ipList is set to the targets (PATCH /rest/scan/{id}) and it
    is launched (POST /rest/scan/{id}/launch) - use a scan dedicated to targeted launches.

Off by default (Settings -> Integrations -> Tenable: "Allow targeted scans"). While
PUBLIC_INTEL_OFFLINE is set (demo, CI) the request is recorded and nothing is sent.
Every request is written as a targeted_scan row and as an event on the case / vulnerability.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx
from sqlalchemy import String, cast
from sqlalchemy.dialects.postgresql import ARRAY as PG_ARRAY
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.orm import Session

from app import net_guard
from app.ingestion.importers.common import ImporterError, safe_error
from app.models.app_setting import AppSetting
from app.models.remediation_case import TargetedScan
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.settings_store import set_setting

SETTINGS_KEY = "tenable_targeted_scans"
SOURCES = {"tenable_io": "Tenable.io", "tenable_sc": "Tenable.sc"}
DEFAULTS = {
    "enabled": False,
    "default_source": "tenable_io",
    "max_targets": 512,
    # [{"lob": "Core", "tenable_io_scan_id": "", "tenable_sc_scan_id": "",
    #   "tenable_sc_policy_id": "", "tenable_sc_repository_id": ""}]
    "lobs": [],
}
_LOB_FIELDS = ("tenable_io_scan_id", "tenable_sc_scan_id", "tenable_sc_policy_id", "tenable_sc_repository_id")


class TargetedScanError(ValueError):
    """A request that cannot be launched; the message is safe to show (no URL, no key)."""

    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


# --- settings ------------------------------------------------------------------------------------


def get_settings(db: Session) -> dict:
    row = db.get(AppSetting, SETTINGS_KEY)
    stored = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
    cfg = {**DEFAULTS, **{k: v for k, v in stored.items() if k in DEFAULTS}}
    cfg["enabled"] = bool(cfg["enabled"])
    cfg["default_source"] = cfg["default_source"] if cfg["default_source"] in SOURCES else "tenable_io"
    try:
        cfg["max_targets"] = max(1, min(5000, int(cfg["max_targets"])))
    except (TypeError, ValueError):
        cfg["max_targets"] = DEFAULTS["max_targets"]
    cfg["lobs"] = _clean_lobs(cfg["lobs"], strict=False)
    return cfg


def _clean_lobs(lobs, strict: bool) -> list[dict]:
    out, seen = [], set()
    for i, item in enumerate(lobs if isinstance(lobs, list) else []):
        if not isinstance(item, dict) or not str(item.get("lob") or "").strip():
            if strict:
                raise TargetedScanError(f"Row {i + 1} needs a line of business")
            continue
        lob = str(item["lob"]).strip()[:128]
        if lob in seen:
            if strict:
                raise TargetedScanError(f"{lob} is listed twice")
            continue
        seen.add(lob)
        entry = {"lob": lob}
        for key in _LOB_FIELDS:
            value = str(item.get(key) or "").strip()
            if value and not value.isdigit():
                if strict:
                    raise TargetedScanError(f"{lob}: {key.replace('_', ' ')} must be a number (the id in Tenable)")
                value = ""
            entry[key] = value
        out.append(entry)
    return out


def set_settings(db: Session, values: dict) -> dict:
    cfg = get_settings(db)
    for key in ("enabled", "default_source", "max_targets"):
        if values.get(key) is not None:
            cfg[key] = values[key]
    if cfg["default_source"] not in SOURCES:
        raise TargetedScanError("default_source must be tenable_io or tenable_sc")
    if values.get("lobs") is not None:
        cfg["lobs"] = _clean_lobs(values["lobs"], strict=True)
    set_setting(db, SETTINGS_KEY, cfg)
    return get_settings(db)


def _lob_config(cfg: dict, lob: str) -> dict:
    return next((x for x in cfg["lobs"] if x["lob"] == lob), {})


# --- targets -------------------------------------------------------------------------------------


def _overlap(cves: list[str]):
    return VulnerabilityGroup.cve_list.op("&&")(cast(pg_array([str(c) for c in cves]), PG_ARRAY(String)))


def _address(host) -> str | None:
    return (host.host_fqdn or "").strip() or (host.host_ip or "").strip() or None


def _hosts_open_on(db: Session, groups: list) -> list:
    from app.models.host_asset import HostAsset
    from app.models.host_scan import VulnHostState

    keys = [g.group_key for g in groups]
    if not keys:
        return []
    return (db.query(HostAsset).join(VulnHostState, VulnHostState.host_asset_id == HostAsset.id)
            .filter(VulnHostState.group_key.in_(keys), VulnHostState.status == "open").distinct().all())


def product_match_keys(vendor: str | None, product: str | None) -> set[str]:
    """"vendor:product" and the bare product key, so an advisory's keys, a case's product and
    a scanned software name can meet."""
    from app.advisories import normalize as nz

    keys = set(nz.product_keys(vendor, product))
    bare = nz.product_key(product, vendor)
    if bare:
        keys.add(bare)
    return keys


def _bare(keys: set[str]) -> set[str]:
    return keys | {k.split(":", 1)[1] for k in keys if ":" in k}


def _hosts_running(db: Session, lob: str, product_keys: set[str]) -> list:
    """Hosts in the LOB on which any vulnerability of one of these vendor/product keys was
    ever seen - the estate's software inventory as the scans report it."""
    from app.models.host_asset import HostAsset

    wanted = _bare(product_keys)
    if not wanted:
        return []
    groups = [g for g in db.query(VulnerabilityGroup).filter(VulnerabilityGroup.lob == lob,
                                                            VulnerabilityGroup.software_product.isnot(None)).all()
              if _bare(product_match_keys(g.oem_vendor, g.software_product)) & wanted]
    if not groups:
        return []
    ids = host_ids_seen_on(db, groups)
    if not ids:
        return []
    return db.query(HostAsset).filter(HostAsset.id.in_(ids), HostAsset.lob == lob).all()


def host_ids_seen_on(db: Session, groups: list) -> set:
    """Hosts on which these groups were ever seen, open or fixed: the pair state
    (vuln_host_state) and the raw scan instances together."""
    from app.models.host_scan import VulnHostState

    if not groups:
        return set()
    ids = {h for (h,) in db.query(VulnHostState.host_asset_id)
           .filter(VulnHostState.group_key.in_([g.group_key for g in groups])).distinct()}
    ids |= {h for (h,) in db.query(VulnerabilityGroupInstance.host_asset_id)
            .filter(VulnerabilityGroupInstance.vulnerability_group_id.in_([g.id for g in groups])).distinct()}
    return ids


def resolve_targets(db: Session, *, lob: str, cve_ids: list[str] | None = None, advisory=None,
                    group: VulnerabilityGroup | None = None, product: str | None = None,
                    vendor: str | None = None) -> tuple[list[str], str, list[str]]:
    """(addresses, basis, cves): basis "affected" or "product"; addresses de-duplicated, FQDN
    preferred. Raises TargetedScanError when no host is known."""
    cves = [c for c in (cve_ids or [])]
    groups: list = []
    if group is not None:
        groups = [group]
        cves = cves or list(group.cve_list or [])
    if advisory is not None:
        from app.models.advisory import AdvisoryVulnerability

        cves = cves + [c for c in advisory.cves or [] if c not in cves]
        groups += (db.query(VulnerabilityGroup)
                   .join(AdvisoryVulnerability, AdvisoryVulnerability.vulnerability_group_id == VulnerabilityGroup.id)
                   .filter(AdvisoryVulnerability.advisory_id == advisory.id, VulnerabilityGroup.lob == lob).all())
    if cves:
        groups += db.query(VulnerabilityGroup).filter(_overlap(cves), VulnerabilityGroup.lob == lob).all()
    groups = list({g.id: g for g in groups if g.lob == lob}.values())
    hosts = _hosts_open_on(db, groups)
    basis = "affected"
    if not hosts:
        keys: set[str] = set()
        if advisory is not None:
            keys |= set(advisory.product_keys or [])
        if product:
            keys |= product_match_keys(vendor, product)
        if group is not None and group.software_product:
            keys |= product_match_keys(group.oem_vendor, group.software_product)
        hosts = _hosts_running(db, lob, keys)
        basis = "product"
    addresses: list[str] = []
    for h in sorted(hosts, key=lambda h: (_address(h) or "")):
        a = _address(h)
        if a and a not in addresses:
            addresses.append(a)
    if not addresses:
        what = ", ".join(cves[:3]) or (group.vulnerability_name if group is not None else "it")
        raise TargetedScanError(
            f"No host in {lob} is known to carry {what} or to run the affected product - nothing to scan. "
            "Upload the inventory or run the LOB's regular scan first.")
    return addresses, basis, cves


# --- launch --------------------------------------------------------------------------------------


def _client(db: Session, source: str) -> httpx.Client:
    """The configured, authenticated client of the existing integration (keys write-only)."""
    if source == "tenable_io":
        from app.ingestion.importers import tenable_io

        return tenable_io._client(db)
    from app.ingestion import tenable_sc

    try:
        return tenable_sc._client(db)
    except tenable_sc.TenableScError as exc:
        raise ImporterError(str(exc)) from exc


def _json(resp: httpx.Response) -> dict:
    resp.raise_for_status()
    try:
        body = resp.json()
    except ValueError:
        return {}
    if isinstance(body, dict) and body.get("error_code"):
        raise ImporterError(f"Tenable.sc error {body.get('error_code')}: {str(body.get('error_msg'))[:200]}")
    if isinstance(body, dict) and isinstance(body.get("response"), dict):
        return body["response"]
    return body if isinstance(body, dict) else {}


def launch_io(client: httpx.Client, scan_id: str, targets: list[str]) -> tuple[str, str | None]:
    body = _json(client.post(f"/scans/{scan_id}/launch", json={"alt_targets": targets}))
    return scan_id, str(body.get("scan_uuid") or "") or None


def launch_sc(client: httpx.Client, lob_cfg: dict, targets: list[str], name: str) -> tuple[str, str | None]:
    ip_list = ",".join(targets)
    policy = lob_cfg.get("tenable_sc_policy_id")
    if policy:
        payload = {"name": name[:250], "type": "policy", "policy": {"id": policy}, "ipList": ip_list,
                   "schedule": {"type": "now"}, "dhcpTracking": "true", "description": "TelecomSec targeted scan"}
        if lob_cfg.get("tenable_sc_repository_id"):
            payload["repository"] = {"id": lob_cfg["tenable_sc_repository_id"]}
        body = _json(client.post("/rest/scan", json=payload))
        result = body.get("scanResult") if isinstance(body.get("scanResult"), dict) else {}
        return str(body.get("id") or ""), str(result.get("id") or "") or None
    scan_id = lob_cfg["tenable_sc_scan_id"]
    _json(client.patch(f"/rest/scan/{scan_id}", json={"ipList": ip_list}))
    body = _json(client.post(f"/rest/scan/{scan_id}/launch", json={}))
    result = body.get("scanResult") if isinstance(body.get("scanResult"), dict) else {}
    return scan_id, str(result.get("id") or "") or None


def launch(db: Session, *, lob: str | None = None, source: str | None = None, cve_ids=None,
           advisory_id: uuid.UUID | None = None, vulnerability_group_id: uuid.UUID | None = None,
           case_id: uuid.UUID | None = None, product: str | None = None, vendor: str | None = None) -> TargetedScan:
    """Validate, resolve targets, launch (or record while offline), write the record and the
    events. Raises TargetedScanError for anything the caller should show."""
    from app.advisories import normalize as nz
    from app.auth import actor_name
    from app.db.lob_scope import in_scope
    from app.models.advisory import Advisory
    from app.models.remediation_case import RemediationCase

    cfg = get_settings(db)
    if not cfg["enabled"]:
        raise TargetedScanError("Targeted scans are off. Turn on \"Allow targeted scans\" in the Tenable integration settings.", 409)
    source = source or cfg["default_source"]
    if source not in SOURCES:
        raise TargetedScanError("source must be tenable_io or tenable_sc")
    cves: list[str] = []
    for token in cve_ids or []:
        cve = nz.valid_cve(str(token))
        if cve is None:
            raise TargetedScanError(f"{str(token)[:40]} is not a CVE id")
        if cve not in cves:
            cves.append(cve)
    group = db.get(VulnerabilityGroup, vulnerability_group_id) if vulnerability_group_id else None
    if vulnerability_group_id and group is None:
        raise TargetedScanError("Vulnerability not found", 404)
    advisory = db.get(Advisory, advisory_id) if advisory_id else None
    if advisory_id and advisory is None:
        raise TargetedScanError("Advisory not found", 404)
    case = db.get(RemediationCase, case_id) if case_id else None
    if case_id and case is None:
        raise TargetedScanError("Case not found", 404)
    if not (cves or advisory or group):
        raise TargetedScanError("Give cve_ids, advisory_id or vulnerability_group_id")
    lob = (lob or "").strip() or (group.lob if group is not None else None) or (case.lob if case is not None else None)
    if not lob:
        raise TargetedScanError("Choose the line of business to scan")
    if group is not None and group.lob != lob:
        raise TargetedScanError(f"That vulnerability is in {group.lob}, not {lob}")
    if not in_scope(lob):
        raise TargetedScanError("You cannot launch scans in that line of business", 403)
    lob_cfg = _lob_config(cfg, lob)
    label = SOURCES[source]
    if source == "tenable_io" and not lob_cfg.get("tenable_io_scan_id"):
        raise TargetedScanError(f"No {label} targeted scan id is set for {lob} (Tenable integration settings).")
    if source == "tenable_sc" and not (lob_cfg.get("tenable_sc_scan_id") or lob_cfg.get("tenable_sc_policy_id")):
        raise TargetedScanError(f"No {label} targeted scan or policy id is set for {lob} (Tenable integration settings).")
    if case is not None and not product:
        product, vendor = case.product, vendor or case.vendor
    addresses, basis, cves = resolve_targets(db, lob=lob, cve_ids=cves, advisory=advisory, group=group,
                                             product=product, vendor=vendor)
    if len(addresses) > cfg["max_targets"]:
        raise TargetedScanError(f"{len(addresses)} targets is more than the {cfg['max_targets']} allowed per targeted scan; "
                                "narrow it to one vulnerability or raise the limit.")
    what = (group.vulnerability_name if group is not None else advisory.source_id if advisory is not None
            else ", ".join(cves[:3]) + (" …" if len(cves) > 3 else ""))
    record = TargetedScan(source=source, lob=lob, status="requested", cve_ids=cves,
                          advisory_id=advisory.id if advisory else None, vulnerability_group_id=group.id if group else None,
                          case_id=case.id if case else None, target_basis=basis, target_count=len(addresses),
                          targets=addresses, requested_by=actor_name()[:255])
    db.add(record)
    db.flush()
    if net_guard.offline():
        record.status = "not_sent"
        record.message = "Recorded only: outbound calls are off (PUBLIC_INTEL_OFFLINE)."
    else:
        try:
            with _client(db, source) as client:
                if source == "tenable_io":
                    remote_id, ref = launch_io(client, lob_cfg["tenable_io_scan_id"], addresses)
                else:
                    remote_id, ref = launch_sc(client, lob_cfg, addresses, f"TelecomSec targeted: {what} ({lob})")
            record.status, record.remote_scan_id, record.remote_ref = "launched", remote_id or None, ref
            record.launched_at = datetime.now(timezone.utc)
            record.message = f"{label} accepted the scan of {len(addresses)} host{'s' if len(addresses) != 1 else ''}"
        except Exception as exc:  # noqa: BLE001 - recorded and shown; never the URL or a key
            record.status = "failed"
            record.message = safe_error(exc, label)
    _record_events(db, record, group, case, advisory, what)
    db.commit()
    return record


def _record_events(db: Session, record: TargetedScan, group, case, advisory, what: str) -> None:
    from app.remediation import deadlines

    verb = {"launched": "launched", "failed": "could not be launched", "not_sent": "recorded (not sent)"}[record.status]
    text = (f"{SOURCES[record.source]} targeted scan {verb} for {what} in {record.lob}: "
            f"{record.target_count} host{'s' if record.target_count != 1 else ''}"
            + (" running the product" if record.target_basis == "product" else ""))
    if record.status == "failed" and record.message:
        text += f" ({record.message})"
    if group is not None:
        deadlines.log_event(db, group, "scan", text)
    if case is not None:
        from app.remediation.cases import event

        event(db, case, "scan", text)


def scan_summary(s: TargetedScan) -> dict:
    return {
        "id": str(s.id), "source": s.source, "source_label": SOURCES.get(s.source, s.source), "lob": s.lob,
        "status": s.status, "cve_ids": list(s.cve_ids or []), "advisory_id": str(s.advisory_id) if s.advisory_id else None,
        "vulnerability_group_id": str(s.vulnerability_group_id) if s.vulnerability_group_id else None,
        "case_id": str(s.case_id) if s.case_id else None, "target_basis": s.target_basis,
        "target_count": s.target_count, "targets": list(s.targets or [])[:50], "remote_scan_id": s.remote_scan_id,
        "remote_ref": s.remote_ref, "message": s.message, "requested_by": s.requested_by,
        "requested_at": s.requested_at.isoformat() if s.requested_at else None,
        "launched_at": s.launched_at.isoformat() if s.launched_at else None,
    }
