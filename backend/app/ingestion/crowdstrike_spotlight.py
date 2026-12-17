"""CrowdStrike Falcon as a finding source: Spotlight vulnerabilities per host, and sensor
(EDR) coverage of the asset inventory.

The intelligence side of the integration (app/prioritization/crowdstrike_client.py) keeps a
per-CVE knowledge base for scoring. This module is the other half: it turns Falcon's own
host-level detections into findings, so a vulnerability seen only by the sensor appears in
the platform exactly as a scanner finding would.

How it works
------------
1. Hosts: every sensor-managed device - `/devices/queries/devices-scroll/v1` (scroll token)
   then `/devices/entities/devices/v2` (POST, batches). Scope "Hosts: Read".
2. Vulnerabilities: open Spotlight detections - `/spotlight/queries/vulnerabilities/v1`
   (`after` token, 400 ids a page) then `/spotlight/entities/vulnerabilities/v2` for the
   page's ids. Scope "Vulnerabilities: Read".
3. Each detection becomes one ParsedHostFinding (host from the device record: hostname, IP,
   MAC, OS), written as JSON lines and fed through the normal ingestion pipeline
   (app/ingestion/pipeline.py, file_format "crowdstrike_spotlight") - asset identity, host
   scan records, grouping, open/fixed replay, scoring and deadlines all apply unchanged.
   Hosts with a sensor but no open detection are recorded as scanned-clean, so a fix
   reported by Falcon closes the finding. Policy name "CrowdStrike Falcon Spotlight" keeps
   that closing logic to CrowdStrike's own findings (a Nessus scan never closes them and
   vice versa).
4. Incremental: after a full run, the next runs ask Spotlight only for detections whose
   updated_timestamp moved since the previous run started (minus an hour), whatever their
   status - a closed detection is an update too. Only the hosts (aids) those detections belong
   to are re-read (their open detections, `aid:[...]` in batches) and ingested; every other
   host is left as it is. A full snapshot still runs every `full_sync_days` (default 7), when
   the change list hits max_rows, or when there is no watermark yet.
5. LOB: one import per LOB. Hosts are routed by ip_range rules (first match) and otherwise
   go to the default LOB; with no default LOB, unrouted hosts are skipped and counted.

Coverage (compute_coverage) matches sensor hosts against the asset inventory on host name,
IP and MAC and reports which assets have no sensor - the gap where only scanning sees.

Never logs or returns a credential; failure text comes from crowdstrike_client._safe_error.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Iterator
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.ingestion.nessus_xml_parser import ParsedHostFinding
from app.models.app_setting import AppSetting
from app.prioritization import crowdstrike_client as cs
from app.settings_store import get_secret, set_setting

logger = logging.getLogger(__name__)

INGEST_SETTINGS_KEY = "crowdstrike_ingest_settings"
INGEST_STATE_KEY = "crowdstrike_ingest_state"
COVERAGE_KEY = "crowdstrike_coverage"
FILE_FORMAT = "crowdstrike_spotlight"
SOURCE = "crowdstrike"
POLICY_NAME = "CrowdStrike Falcon Spotlight"

DEVICE_QUERY_PATH = "/devices/queries/devices-scroll/v1"
DEVICE_ENTITY_PATH = "/devices/entities/devices/v2"
VULN_QUERY_PATH = "/spotlight/queries/vulnerabilities/v1"
VULN_ENTITY_PATH = "/spotlight/entities/vulnerabilities/v2"
_DEVICE_PAGE = 5000
_DEVICE_ENTITY_BATCH = 1000
_VULN_PAGE = 400  # Spotlight's maximum for queries and entities
_ENTITY_GET_BATCH = 100
_OPEN_FILTER = "status:['open','reopen']"

_SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0, "info": 0, "unknown": None}

DEFAULTS = {
    "enabled": False,          # scheduled ingestion
    "interval_hours": 6,
    "default_lob_id": "",      # LOB for hosts no rule routes
    "rules": [],               # [{"field": "ip_range", "value": "10.0.0.0/8", "lob_id": "..."}]
    "device_filter": "",       # optional FQL on devices, e.g. platform_name:'Linux'
    "max_rows": 500000,        # safety cap on detections per run
    "full_sync_days": 7,       # a full snapshot at least this often; incremental in between
    # The sensor host status (online, last seen, containment, sensor version) cached on each
    # asset. Refreshed this often whenever an API client is saved, even with ingestion off.
    "hosts_interval_hours": 4,
}
_CHANGE_OVERLAP = timedelta(hours=1)
_AID_BATCH = 50


# ---------------------------------------------------------------------------
# Settings / state
# ---------------------------------------------------------------------------


def get_settings(db: Session) -> dict:
    row = db.get(AppSetting, INGEST_SETTINGS_KEY)
    stored = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
    cfg = {**DEFAULTS, **{k: v for k, v in stored.items() if k in DEFAULTS}}
    cfg["enabled"] = bool(cfg["enabled"])
    cfg["default_lob_id"] = str(cfg["default_lob_id"] or "")
    cfg["device_filter"] = str(cfg["device_filter"] or "").strip()
    for key, low, high in (("interval_hours", 1, 168), ("max_rows", 1000, 5_000_000), ("full_sync_days", 0, 90),
                           ("hosts_interval_hours", 0, 168)):
        try:
            cfg[key] = max(low, min(high, int(cfg[key])))
        except (TypeError, ValueError):
            cfg[key] = DEFAULTS[key]
    cfg["rules"] = [
        {"field": "ip_range", "value": str(r.get("value") or "").strip(), "lob_id": str(r.get("lob_id") or "")}
        for r in (cfg["rules"] or [])
        if isinstance(r, dict) and r.get("field", "ip_range") == "ip_range"
        and str(r.get("value") or "").strip() and r.get("lob_id")
    ]
    return cfg


def set_settings(db: Session, values: dict) -> dict:
    cfg = get_settings(db)
    cfg.update({k: v for k, v in values.items() if k in DEFAULTS and v is not None})
    if "'" in cfg.get("device_filter", "") and cfg["device_filter"].count("'") % 2:
        raise cs.CrowdStrikeError("Device filter has an unbalanced quote.")
    set_setting(db, INGEST_SETTINGS_KEY, cfg)
    return get_settings(db)


def get_state(db: Session) -> dict | None:
    row = db.get(AppSetting, INGEST_STATE_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) and row.value else None


def get_coverage(db: Session) -> dict | None:
    row = db.get(AppSetting, COVERAGE_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) and row.value else None


# ---------------------------------------------------------------------------
# API paging
# ---------------------------------------------------------------------------


def iter_device_ids(client, fql: str = "") -> Iterator[str]:
    """Every device id, following the scroll token."""
    offset: str | None = None
    seen = 0
    while True:
        params: dict = {"limit": str(_DEVICE_PAGE)}
        if fql:
            params["filter"] = fql
        if offset:
            params["offset"] = offset
        body = cs._request(client, "GET", DEVICE_QUERY_PATH, params=params).json()
        ids = [str(i) for i in body.get("resources") or []]
        yield from ids
        seen += len(ids)
        pagination = (body.get("meta") or {}).get("pagination") or {}
        offset = pagination.get("offset")
        total = pagination.get("total")
        if not ids or not offset or (isinstance(total, int) and seen >= total):
            return


def fetch_devices(client, fql: str = "") -> dict[str, dict]:
    """{device_id: device record} for every sensor host."""
    devices: dict[str, dict] = {}
    batch: list[str] = []

    def flush() -> None:
        if not batch:
            return
        body = cs._request(client, "POST", DEVICE_ENTITY_PATH, json={"ids": list(batch)}).json()
        for device in body.get("resources") or []:
            if isinstance(device, dict) and device.get("device_id"):
                devices[str(device["device_id"])] = device
        batch.clear()

    for device_id in iter_device_ids(client, fql):
        batch.append(device_id)
        if len(batch) >= _DEVICE_ENTITY_BATCH:
            flush()
    flush()
    return devices


def iter_vulnerabilities(client, fql: str = _OPEN_FILTER, max_rows: int | None = None,
                         capped: dict | None = None) -> Iterator[dict]:
    """Spotlight detections: a page of ids (after token), then their entities."""
    after: str | None = None
    rows = 0
    while True:
        params: dict = {"filter": fql, "limit": str(_VULN_PAGE)}
        if after:
            params["after"] = after
        body = cs._request(client, "GET", VULN_QUERY_PATH, params=params).json()
        ids = [str(i) for i in body.get("resources") or []]
        # Entities are fetched by GET with the ids in the query string; 100 per request keeps
        # the request line well under common proxy limits (ids are ~70 characters each).
        for start in range(0, len(ids), _ENTITY_GET_BATCH):
            chunk = ids[start:start + _ENTITY_GET_BATCH]
            detail = cs._request(client, "GET", VULN_ENTITY_PATH, params=[("ids", i) for i in chunk]).json()
            for resource in detail.get("resources") or []:
                if isinstance(resource, dict):
                    yield resource
                    rows += 1
                    if max_rows and rows >= max_rows:
                        if capped is not None:
                            capped["hit"] = True
                        return
        after = ((body.get("meta") or {}).get("pagination") or {}).get("after")
        if not ids or not after:
            return


def _fql_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def changed_aids(client, since: datetime, max_rows: int) -> set[str] | None:
    """Hosts with a detection updated (opened, reopened, closed, re-scored) since `since`;
    None when the change list is longer than max_rows (then a full run is cheaper)."""
    capped: dict = {}
    aids = {str(r.get("aid")) for r in iter_vulnerabilities(
        client, fql=f"updated_timestamp:>'{_fql_time(since)}'", max_rows=max_rows, capped=capped) if r.get("aid")}
    return None if capped.get("hit") else aids


def iter_open_for_hosts(client, aids: list[str]) -> Iterator[dict]:
    """Every open detection of the given hosts (FQL: status AND aid in [...], in batches)."""
    for start in range(0, len(aids), _AID_BATCH):
        chunk = ",".join(f"'{a}'" for a in aids[start:start + _AID_BATCH] if "'" not in a)
        yield from iter_vulnerabilities(client, fql=f"{_OPEN_FILTER}+aid:[{chunk}]")


def _mode(cfg: dict, previous: dict, started: datetime) -> tuple[str, datetime | None]:
    """("full", None) or ("incremental", since)."""
    mark, full_at = previous.get("watermark"), previous.get("full_sync_at")
    if not mark or not full_at or not cfg["full_sync_days"]:
        return "full", None
    try:
        mark_at, full = datetime.fromisoformat(mark), datetime.fromisoformat(full_at)
    except ValueError:
        return "full", None
    if started - full >= timedelta(days=cfg["full_sync_days"]):
        return "full", None
    return "incremental", mark_at - _CHANGE_OVERLAP


# ---------------------------------------------------------------------------
# Mapping - pure functions, covered by tests/test_crowdstrike_spotlight.py
# ---------------------------------------------------------------------------


def _mac(value) -> str | None:
    text = str(value or "").strip().replace("-", ":").lower()
    return text or None


def host_fields(device: dict | None, host_info: dict | None = None) -> dict:
    """ParsedHostFinding host identity from a device record (host_info as fallback)."""
    device = device or {}
    info = host_info or {}
    hostname = str(device.get("hostname") or info.get("hostname") or "").strip()
    domain = str(device.get("machine_domain") or info.get("machine_domain") or "").strip().lower()
    fqdn = None
    if "." in hostname:
        fqdn = hostname.lower()
    elif hostname and domain and "." in domain:
        fqdn = f"{hostname}.{domain}".lower()
    netbios = hostname.split(".")[0].upper() if hostname else None
    os_name = str(device.get("os_version") or info.get("os_version") or device.get("platform_name")
                  or info.get("platform") or "").strip()
    props = {"crowdstrike-aid": str(device.get("device_id") or info.get("aid") or ""),
             "platform": str(device.get("platform_name") or info.get("platform") or "")}
    if os_name:
        props["operating-system"] = os_name
    return {
        "host_ip": str(device.get("local_ip") or info.get("local_ip") or "").strip() or None,
        "host_fqdn": fqdn,
        "netbios_name": netbios,
        "mac_address": _mac(device.get("mac_address")),
        "host_properties": {k: v for k, v in props.items() if v},
    }


def _severity(cve: dict) -> int:
    text = str(cve.get("severity") or "").strip().lower()
    if text in _SEVERITY and _SEVERITY[text] is not None:
        return _SEVERITY[text]
    score = cs._as_float(cve.get("base_score"))
    if score is None:
        return 0
    return 4 if score >= 9 else 3 if score >= 7 else 2 if score >= 4 else 1 if score > 0 else 0


def _products(resource: dict) -> list[str]:
    names: list[str] = []
    for app in resource.get("apps") or []:
        if not isinstance(app, dict):
            continue
        name = str(app.get("product_name_normalized") or app.get("product_name_version") or "").strip()
        if name and name not in names:
            names.append(name)
    return names


def finding_from_vulnerability(resource: dict, device: dict | None) -> ParsedHostFinding | None:
    """One Spotlight detection -> one finding, or None without a usable CVE id."""
    cve = resource.get("cve") or {}
    cve_id = str(cve.get("id") or "").strip().upper()
    if not cs._CVE_RE.fullmatch(cve_id):
        return None
    products = _products(resource)
    # Stable across hosts (no version), so one vulnerability groups across the estate.
    name = f"{cve_id} in {products[0]}" if products else cve_id
    versions = [str(a.get("product_name_version")) for a in resource.get("apps") or []
                if isinstance(a, dict) and a.get("product_name_version")]
    host = host_fields(device, resource.get("host_info"))
    remediation = []
    for entity in ((resource.get("remediation") or {}).get("entities") or []):
        if isinstance(entity, dict):
            text = str(entity.get("action") or entity.get("title") or "").strip()
            if text and text not in remediation:
                remediation.append(text)
    exploit = cs.normalize_exploit_status(cve.get("exploit_status"))
    hostname = host["netbios_name"] or host["host_ip"] or "host"
    output = (f"Detected by CrowdStrike Falcon Spotlight on {hostname}"
              + (f"; installed: {', '.join(versions[:5])}" if versions else "")
              + f"; status: {resource.get('status') or 'open'}")
    return ParsedHostFinding(
        host_ip=host["host_ip"],
        host_fqdn=host["host_fqdn"],
        netbios_name=host["netbios_name"],
        mac_address=host["mac_address"],
        plugin_id=f"CS-{cve_id}"[:64],
        plugin_name=name[:1024],
        severity=_severity(cve),
        cvss_v2_score=None,
        cvss_v3_score=cs._as_float(cve.get("base_score")),
        cve_list=[cve_id],
        description=(str(cve.get("description") or "").strip() or None),
        solution="\n".join(remediation) or None,
        plugin_output=output,
        exploit_available=None if exploit is None else exploit >= cs.EXPLOIT_AVAILABLE,
        host_properties=host["host_properties"],
        raw_row={
            "source": SOURCE,
            "spotlight_id": resource.get("id"),
            "aid": resource.get("aid"),
            "exprt_rating": cs.normalize_exprt(cve.get("exprt_rating")),
            "exploit_status": exploit,
            "is_cisa_kev": bool((cve.get("cisa_info") or {}).get("is_cisa_kev")),
            "first_discovered": resource.get("created_timestamp"),
            "last_observed": resource.get("updated_timestamp"),
            "plugin_family": "CrowdStrike Spotlight",
            "risk_factor": str(cve.get("severity") or "").title() or None,
            "port": None, "protocol": None, "cpe": None,
            "source_columns": {},
        },
    )


def host_only_finding(device: dict) -> ParsedHostFinding:
    """Marker for a sensor host with no open detection: scanned, nothing found."""
    host = host_fields(device)
    return ParsedHostFinding(
        host_ip=host["host_ip"], host_fqdn=host["host_fqdn"], netbios_name=host["netbios_name"],
        mac_address=host["mac_address"], plugin_id="", plugin_name="", severity=0,
        cvss_v2_score=None, cvss_v3_score=None, cve_list=[], description=None, solution=None,
        plugin_output=None, raw_row={"source": SOURCE, "aid": device.get("device_id")},
        host_properties=host["host_properties"], host_only=True,
    )


def route_lob(ip: str | None, rules: list[dict], default_lob_id: str) -> str | None:
    """LOB id for a host: the first ip_range rule containing its IP, else the default."""
    from app.ingestion.tenable_sc import route_by_ip

    if ip and rules:
        hit = route_by_ip([ip], rules)
        if hit:
            return hit
    return default_lob_id or None


def write_jsonl(path: Path, findings: list[ParsedHostFinding]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for item in findings:
            fh.write(json.dumps(asdict(item), default=str) + "\n")


def parse_spotlight_file(file_path: str) -> Iterator[ParsedHostFinding]:
    """Pipeline parser for file_format "crowdstrike_spotlight" (JSON lines)."""
    fields = set(ParsedHostFinding.__dataclass_fields__)
    with open(file_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            data = json.loads(line)
            yield ParsedHostFinding(**{k: v for k, v in data.items() if k in fields})


# ---------------------------------------------------------------------------
# Coverage
# ---------------------------------------------------------------------------


def _short(name) -> str:
    return str(name or "").strip().lower().split(".")[0]


def compute_coverage(devices: list[dict], assets: list, now: datetime | None = None,
                     stale_days: int = 7, sample: int = 200, covered_ids: set | None = None,
                     matches: dict | None = None) -> dict:
    """Matches sensor hosts with assets (host name or MAC - never the IP alone). `assets`
    need id, host_key, host_ip, host_fqdn, netbios_name, mac_address, lob, node_type,
    identifiers. `covered_ids`, when given, collects the ids of assets with a sensor."""
    now = now or datetime.now(timezone.utc)
    by_name: dict[str, dict] = {}
    by_ip: dict[str, dict] = {}
    by_mac: dict[str, dict] = {}
    platforms: dict[str, int] = {}
    online = 0
    for d in devices:
        if d.get("hostname"):
            by_name.setdefault(_short(d["hostname"]), d)
        if d.get("local_ip"):
            by_ip.setdefault(str(d["local_ip"]).strip(), d)
        mac = _mac(d.get("mac_address"))
        if mac:
            by_mac.setdefault(mac, d)
        platform = str(d.get("platform_name") or "Unknown")
        platforms[platform] = platforms.get(platform, 0) + 1
        try:
            seen = datetime.fromisoformat(str(d.get("last_seen") or "").replace("Z", "+00:00"))
            if seen.tzinfo is None:
                seen = seen.replace(tzinfo=timezone.utc)
            if now - seen <= timedelta(days=stale_days):
                online += 1
        except ValueError:
            pass
    matched_devices: set[str] = set()
    covered = 0
    uncovered: list[dict] = []
    for a in assets:
        known = a.identifiers or {}
        names = {_short(v) for v in [a.netbios_name, a.host_fqdn, *known.get("fqdn", []), *known.get("netbios", [])] if v}
        macs = {m for m in (_mac(v) for v in [a.mac_address, *known.get("mac", [])]) if m}
        # Host name or MAC only. An IP alone never identifies the machine: a KVM host and
        # its VMs share one, and LOBs reuse private ranges - matching on it would mark a VM
        # protected because its hypervisor runs the sensor. The IP may confirm, not decide.
        hit = next((by_name[n] for n in names if n in by_name), None) \
            or next((by_mac[m] for m in macs if m in by_mac), None)
        if hit is not None:
            covered += 1
            matched_devices.add(str(hit.get("device_id")))
            if covered_ids is not None:
                covered_ids.add(a.id)
            if matches is not None:
                matches[a.id] = hit
        elif len(uncovered) < sample:
            uncovered.append({"id": str(a.id), "host": a.host_fqdn or a.netbios_name or a.host_ip or a.host_key,
                              "ip": a.host_ip, "lob": a.lob, "node_type": a.node_type})
    total = len(assets)
    return {
        "sensor_hosts": len(devices),
        "sensor_hosts_seen_recently": online,
        "stale_after_days": stale_days,
        "platforms": dict(sorted(platforms.items(), key=lambda kv: -kv[1])),
        "assets_total": total,
        "assets_with_sensor": covered,
        "assets_without_sensor": total - covered,
        "coverage_percent": round(100.0 * covered / total, 1) if total else None,
        "sensors_not_in_inventory": max(0, len(devices) - len(matched_devices)),
        "uncovered_sample": uncovered,
    }


def _parse_time(value) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def edr_details(device: dict, now: datetime | None = None, stale_days: int = 7) -> dict:
    """The sensor record kept on the asset: what the asset page shows and what decides
    whether its EDR counts (a sensor not seen for stale_days protects nothing)."""
    now = now or datetime.now(timezone.utc)
    seen = _parse_time(device.get("last_seen"))
    age = (now - seen) if seen else None
    state = ("online" if age is not None and age <= timedelta(hours=24) else
             "seen recently" if age is not None and age <= timedelta(days=stale_days) else "stale")
    return {
        "source": "crowdstrike",
        "agent_id": str(device.get("device_id") or ""),
        "hostname": device.get("hostname"),
        "status": device.get("status") or "normal",  # normal, contained, containment_pending...
        "sensor_state": state,
        "last_seen": device.get("last_seen"),
        "first_seen": device.get("first_seen"),
        "sensor_version": device.get("agent_version"),
        "os_version": device.get("os_version"),
        "platform": device.get("platform_name"),
        "product_type": device.get("product_type_desc"),
        "local_ip": device.get("local_ip"),
        "external_ip": device.get("external_ip"),
        "reduced_functionality": str(device.get("reduced_functionality_mode") or "").lower() == "yes",
        "prevention_policy": ((device.get("device_policies") or {}).get("prevention") or {}).get("policy_id"),
        "tags": list(device.get("tags") or [])[:20],
        "machine_domain": device.get("machine_domain"),
        "site_name": device.get("site_name"),
        "ou": list(device.get("ou") or [])[:5] if isinstance(device.get("ou"), list) else device.get("ou"),
        "manufacturer": device.get("system_manufacturer"),
        "model": device.get("system_product_name"),
        "kernel_version": device.get("kernel_version"),
        "provision_status": device.get("provision_status"),
        "filesystem_containment": device.get("filesystem_containment_status"),
        "host_groups": len(device.get("groups") or []),
        "synced_at": now.isoformat(),
    }


def apply_edr_flags(db: Session, assets: list, covered_ids: set, matches: dict | None = None,
                    stale_days: int = 7, changed_ids: set | None = None) -> int:
    """Asset with a Falcon sensor -> edr_installed True and the sensor record kept on it. A
    sensor not seen for stale_days, or in reduced functionality mode, does not count as EDR
    for scoring. An asset without a sensor keeps an inventory's answer (it may run another
    EDR) and is marked False only when nothing said otherwise. Returns how many changed;
    scoring picks the flag up on the next rescore."""
    changed = 0
    now = datetime.now(timezone.utc)

    def _note(asset) -> None:
        if changed_ids is not None:
            changed_ids.add(asset.id)

    for a in assets:
        device = (matches or {}).get(a.id)
        if a.id in covered_ids:
            details = edr_details(device, now, stale_days) if device else None
            working = details is None or (details["sensor_state"] != "stale" and not details["reduced_functionality"])
            if details is not None:
                a.edr_details = details
            if a.edr_installed is not working:
                a.edr_installed = working
                changed += 1
                _note(a)
        else:
            if (a.edr_details or {}).get("source") == "crowdstrike":
                a.edr_details = None
                if a.edr_installed:
                    a.edr_installed = False
                    changed += 1
                _note(a)
            elif a.edr_installed is None:
                a.edr_installed = False  # scores the same as unknown: no rescore needed
                changed += 1
    db.commit()
    return changed


def refresh_coverage(db: Session) -> dict:
    """Pulls the sensor host list and recomputes coverage. Never raises; stores the result."""
    from app.models.host_asset import HostAsset

    started = datetime.now(timezone.utc).isoformat()
    try:
        cfg = get_settings(db)
        with cs._open_client(db) as client:
            devices = list(fetch_devices(client, cfg["device_filter"]).values())
        assets = db.query(HostAsset).all()
        covered_ids: set = set()
        matches: dict = {}
        result = {"status": "complete", **compute_coverage(devices, assets, covered_ids=covered_ids, matches=matches)}
        details = [edr_details(d) for d in matches.values()]
        result["contained"] = sum(1 for d in details if d["status"] != "normal")
        result["stale_sensors"] = sum(1 for d in details if d["sensor_state"] == "stale")
        changed_ids: set = set()
        result["assets_changed"] = apply_edr_flags(db, assets, covered_ids, matches, changed_ids=changed_ids)
        if changed_ids:
            try:
                from app.prioritization.pipeline import rescore_hosts

                result["rescored"] = rescore_hosts(db, changed_ids, label="Rescoring after the CrowdStrike host refresh",
                                                   feed=True)
            except Exception:  # noqa: BLE001 - coverage itself succeeded
                logger.exception("Rescore after the CrowdStrike host refresh failed")
                db.rollback()
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        db.rollback()
        result = {"status": "failed", "error": cs._safe_error(exc)}
    result.update(started_at=started, finished_at=datetime.now(timezone.utc).isoformat())
    set_setting(db, COVERAGE_KEY, result)
    return result


def check_hosts_scope(db: Session) -> tuple[bool, str]:
    """Smallest Hosts API call - proves the Hosts: Read scope."""
    try:
        with cs._open_client(db) as client:
            resp = client.get(DEVICE_QUERY_PATH, params={"limit": "1"})
            resp.raise_for_status()
            total = ((resp.json().get("meta") or {}).get("pagination") or {}).get("total")
        return True, "Hosts API readable" + (f" ({total:,} sensor hosts)." if isinstance(total, int) else ".")
    except Exception as exc:  # noqa: BLE001
        return False, "Hosts API: " + cs._safe_error(exc)


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------


def ingest(db: Session, session_factory=None) -> dict:
    """Pulls sensor hosts and open Spotlight detections and ingests them, one scan import
    per LOB. Never raises: the outcome is stored (crowdstrike_ingest_state) and returned."""
    from app.config import settings
    from app.db.session import SessionLocal
    from app.ingestion.pipeline import run_ingestion
    from app.models.host_asset import HostAsset
    from app.models.line_of_business import LineOfBusiness
    from app.models.scan_import import ScanImport

    session_factory = session_factory or SessionLocal
    started = datetime.now(timezone.utc)
    previous = get_state(db) or {}
    set_setting(db, INGEST_STATE_KEY, {"status": "running", "started_at": started.isoformat(),
                                       **{k: previous[k] for k in ("watermark", "full_sync_at") if previous.get(k)}})
    mode = "full"
    changed: set[str] | None = None
    imports: list[dict] = []
    notes: list[str] = []
    try:
        cfg = get_settings(db)
        lob_names = {str(l.id): l.name for l in db.query(LineOfBusiness).all()}
        if not cfg["default_lob_id"] and not cfg["rules"]:
            raise cs.CrowdStrikeError("Choose the LOB CrowdStrike hosts are imported into (default LOB or IP rules).")
        per_lob: dict[str, list[ParsedHostFinding]] = {}
        unrouted = 0
        capped: dict = {}
        detections = 0
        with cs._open_client(db) as client:
            devices = fetch_devices(client, cfg["device_filter"])
            with_findings: set[str] = set()
            mode, since = _mode(cfg, previous, started)
            if mode == "incremental":
                changed = changed_aids(client, since, cfg["max_rows"])
                if changed is None:
                    mode = "full"
                    notes.append("More changed detections than max_rows since the last run: full snapshot.")
            stream = (iter_vulnerabilities(client, max_rows=cfg["max_rows"], capped=capped) if mode == "full"
                      else iter_open_for_hosts(client, sorted(changed)))
            for resource in stream:
                aid = str(resource.get("aid") or "")
                if cfg["device_filter"] and aid not in devices:
                    continue  # outside the configured device filter
                item = finding_from_vulnerability(resource, devices.get(aid))
                if item is None:
                    continue
                lob_id = route_lob(item.host_ip, cfg["rules"], cfg["default_lob_id"])
                if lob_id not in lob_names:
                    unrouted += 1
                    continue
                per_lob.setdefault(lob_id, []).append(item)
                with_findings.add(aid)
                detections += 1
        # Sensor hosts with nothing open: scanned clean (closes fixed findings). Skipped when
        # the detection list was capped - a missing row would then not mean "fixed".
        if not capped.get("hit"):
            for aid, device in devices.items():
                if aid in with_findings or (mode == "incremental" and aid not in changed):
                    continue
                lob_id = route_lob(device.get("local_ip"), cfg["rules"], cfg["default_lob_id"])
                if lob_id in lob_names:
                    per_lob.setdefault(lob_id, []).append(host_only_finding(device))
        else:
            notes.append(f"Stopped at {cfg['max_rows']:,} detections (max_rows); hosts without "
                         "detections were not marked clean in this run.")
        if unrouted:
            notes.append(f"{unrouted:,} detection(s) on hosts no LOB rule matched were skipped.")

        upload_dir = Path(settings.upload_dir) / "crowdstrike"
        upload_dir.mkdir(parents=True, exist_ok=True)
        for lob_id, items in per_lob.items():
            scan_id = uuid.uuid4()
            path = upload_dir / f"{scan_id}.jsonl"
            write_jsonl(path, items)
            scan = ScanImport(
                id=scan_id, lob_id=uuid.UUID(lob_id),
                filename=f"CrowdStrike Spotlight {started:%Y-%m-%d %H:%M} UTC",
                file_format=FILE_FORMAT, storage_path=str(path), status="pending", source=SOURCE,
                external_ref=f"cs:spotlight:{started:%Y%m%dT%H%M%S}:{lob_id[:8]}",
                scan_timestamp=started, policy_name=POLICY_NAME,
            )
            db.add(scan)
            db.commit()
            run_ingestion(scan_id, str(path), session_factory)
            db.refresh(scan)
            imports.append({"lob": lob_names[lob_id], "scan_import_id": str(scan_id), "status": scan.status,
                            "findings": scan.finding_count, "hosts": scan.host_count,
                            "error": scan.error_message if scan.status == "failed" else None})
        # Coverage comes for free from the device list just pulled.
        assets = db.query(HostAsset).all()
        covered_ids: set = set()
        matches: dict = {}
        coverage = {"status": "complete",
                    **compute_coverage(list(devices.values()), assets, covered_ids=covered_ids, matches=matches),
                    "started_at": started.isoformat(), "finished_at": datetime.now(timezone.utc).isoformat()}
        apply_edr_flags(db, assets, covered_ids, matches)
        set_setting(db, COVERAGE_KEY, coverage)
        failed = [i for i in imports if i["status"] == "failed"]
        state = {"status": "failed" if failed and len(failed) == len(imports) else "complete",
                 "sensor_hosts": len(devices), "detections": detections, "imports": imports, "notes": notes,
                 "mode": mode, "changed_hosts": len(changed) if mode == "incremental" else None}
        if failed:
            state["error"] = f"{len(failed)} LOB import(s) failed"
            state.update({k: previous[k] for k in ("watermark", "full_sync_at") if previous.get(k)})
        else:
            # The next run picks up from here; a capped full run is no full snapshot.
            state["watermark"] = started.isoformat()
            full_done = mode == "full" and not capped.get("hit")
            state["full_sync_at"] = started.isoformat() if full_done else previous.get("full_sync_at")
    except Exception as exc:  # noqa: BLE001 - see docstring
        db.rollback()
        logger.warning("CrowdStrike ingestion failed: %s", cs._safe_error(exc))
        state = {"status": "failed", "error": cs._safe_error(exc), "imports": imports, "notes": notes,
                 **{k: previous[k] for k in ("watermark", "full_sync_at") if previous.get(k)}}
    state.update(started_at=started.isoformat(), finished_at=datetime.now(timezone.utc).isoformat())
    set_setting(db, INGEST_STATE_KEY, state)
    if state["status"] == "failed" or state.get("error"):
        from app.notifications import teams

        teams.notify_sync_failure(db, "CrowdStrike Spotlight ingestion", state.get("error") or "failed")
    return state


def ingest_if_due(db: Session) -> dict | None:
    """Scheduler hook: ingests when enabled, configured and the interval has passed."""
    cfg = get_settings(db)
    if not cfg["enabled"]:
        return None
    if not (get_secret(db, "crowdstrike_client_id") and get_secret(db, "crowdstrike_client_secret")):
        return None
    state = get_state(db) or {}
    if state.get("status") == "running":
        started = state.get("started_at")
        if not started:
            return None  # a manual run is just starting
        try:
            # A run older than a day died with the process; let a new one start.
            if datetime.now(timezone.utc) - datetime.fromisoformat(started) < timedelta(days=1):
                return None
        except ValueError:
            return None
    last = state.get("finished_at")
    if last:
        try:
            if (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds() < cfg["interval_hours"] * 3600:
                return None
        except ValueError:
            pass
    return ingest(db)


def coverage_if_due(db: Session) -> dict | None:
    """Scheduler hook: refreshes the cached sensor host status on every matched asset when an
    API client is saved and hosts_interval_hours has passed (0 turns the schedule off).
    Independent of the detection ingestion switch: host status is wanted even when findings
    come only from Tenable."""
    cfg = get_settings(db)
    hours = cfg["hosts_interval_hours"]
    if not hours:
        return None
    if not (get_secret(db, "crowdstrike_client_id") and get_secret(db, "crowdstrike_client_secret")):
        return None
    last = (get_coverage(db) or {}).get("finished_at")
    if last:
        try:
            if (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds() < hours * 3600:
                return None
        except ValueError:
            pass
    return refresh_coverage(db)
