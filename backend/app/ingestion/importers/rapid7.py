"""Rapid7 InsightVM import: API pull (incremental) and file upload.

API pull - InsightVM / Nexpose console API v3 (https://<console>:3780/api/3, HTTP Basic with a
console user that has "View Site Asset Data"):
  * incremental: POST /api/3/assets/search with filters site-id in [..] and last-scan-date
    is-on-or-after <watermark date>; each asset's own history then decides precisely whether it
    was scanned after the watermark (the filter is per day);
  * per asset: GET /api/3/assets/{id}/vulnerabilities (paged) - every current vulnerability of the
    asset, so its result is complete and the pipeline closes what is no longer reported
    (policy "rapid7:insightvm");
  * vulnerability details (title, severity, CVSS, CVEs, description, exploit count) come from
    GET /api/3/vulnerabilities/{id}, fetched once and cached (scanner_kb_entry, 30 days);
  * paging: page / size, until page.totalPages; 429 / 503 honour Retry-After.
LOB routing per asset: IP range rule, then site rule (site name), then the default LOB.

Files (upload): XML Export 2.0 (<NexposeReport version="2.0">) and CSV exports with the usual
"Asset IP Address" / "Vulnerability ID" columns. A report can be filtered, so a file never
closes anything.
"""

from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime, timedelta, timezone

import httpx
from defusedxml import ElementTree as ET
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.ingestion.importers import intake
from app.ingestion.importers.common import (
    Finding,
    Host,
    ImporterError,
    clamp_int,
    clean,
    clean_rules,
    cves_in,
    lob_for_ip,
    load,
    parse_time,
    require_https,
    safe_error,
    save,
    split_hostname,
    to_float,
)
from app.models.line_of_business import LineOfBusiness
from app.models.threat_intel import ScannerKbEntry
from app.prioritization import feed_http
from app.settings_store import get_secret

from app.csv_limits import raise_field_limit

raise_field_limit()  # Tenable Plugin Output cells exceed csv's 131072-character default

SOURCE = "rapid7"
PRODUCT = "Rapid7 InsightVM"
SETTINGS_KEY = "importer_rapid7"
POLICY = "rapid7:insightvm"
KB_MAX_AGE = timedelta(days=30)
RULE_FIELDS = ("site", "ip_range")
VULNERABLE = ("vulnerable", "vulnerable-exploited", "vulnerable-version", "vulnerable-potential")

DEFAULTS = {
    "base_url": "",
    "verify_tls": True,
    "enabled": False,
    "interval_hours": 6,
    "first_sync_days": 30,
    "page_size": 500,
    "include_potential": True,
    "default_lob_id": "",
    "rules": [],
}


def get_settings(db: Session) -> dict:
    cfg = load(db, SETTINGS_KEY, DEFAULTS)
    cfg["base_url"] = str(cfg["base_url"] or "").strip().rstrip("/")
    for key in ("verify_tls", "enabled", "include_potential"):
        cfg[key] = bool(cfg[key])
    cfg["interval_hours"] = clamp_int(cfg["interval_hours"], 1, 168, 6)
    cfg["first_sync_days"] = clamp_int(cfg["first_sync_days"], 1, 365, 30)
    cfg["page_size"] = clamp_int(cfg["page_size"], 10, 500, 500)
    cfg["default_lob_id"] = str(cfg["default_lob_id"] or "")
    try:
        cfg["rules"] = clean_rules(cfg["rules"], RULE_FIELDS)
    except ImporterError:
        cfg["rules"] = []
    return cfg


def set_settings(db: Session, values: dict) -> dict:
    cfg = get_settings(db)
    cfg.update({k: v for k, v in values.items() if k in DEFAULTS and v is not None})
    cfg["base_url"] = require_https(cfg["base_url"], PRODUCT)
    cfg["rules"] = clean_rules(cfg["rules"], RULE_FIELDS)
    save(db, SETTINGS_KEY, cfg)
    return get_settings(db)


def _client(db: Session) -> httpx.Client:
    cfg = get_settings(db)
    user, password = get_secret(db, "rapid7_username"), get_secret(db, "rapid7_password")
    if not cfg["base_url"] or not user or not password:
        raise ImporterError("Set the InsightVM console URL, user name and password first.")
    return httpx.Client(base_url=cfg["base_url"] + "/api/3", verify=cfg["verify_tls"], auth=(user, password),
                        timeout=httpx.Timeout(60.0, read=300.0), headers={"Accept": "application/json"})


def _call(client: httpx.Client, method: str, path: str, **kwargs) -> dict:
    resp = feed_http.request(client, method, path, attempts=4, passthrough=(), base_delay=3.0, **kwargs)
    try:
        return resp.json()
    except ValueError as exc:
        raise ImporterError("InsightVM answered with something that is not JSON") from exc


def paged(client: httpx.Client, method: str, path: str, size: int, json_body=None, max_pages: int = 10000):
    for page in range(max_pages):
        body = _call(client, method, path, params={"page": page, "size": size},
                     **({"json": json_body} if json_body is not None else {}))
        yield from body.get("resources") or []
        total = int((body.get("page") or {}).get("totalPages") or 0)
        if page + 1 >= total:
            return


def _severity(value) -> int:
    """Critical / Severe / Moderate or the 1-10 level -> Nessus 0..4."""
    text = str(value or "").strip().lower()
    named = {"critical": 4, "severe": 3, "moderate": 2, "low": 1, "informational": 0, "info": 0}
    if text in named:
        return named[text]
    try:
        level = float(text)
    except ValueError:
        return 2
    return 4 if level >= 8 else 3 if level >= 4 else 2 if level >= 1 else 0


def _vuln_details(raw: dict) -> dict:
    cvss = raw.get("cvss") or {}
    description = raw.get("description") or {}
    return {
        "title": raw.get("title"), "severity": raw.get("severity") or raw.get("severityScore"),
        "cvss_v2": to_float(((cvss.get("v2") or {}).get("score"))), "cvss_v3": to_float(((cvss.get("v3") or {}).get("score"))),
        "cves": cves_in(raw.get("cves") or []), "description": description.get("text") if isinstance(description, dict) else description,
        "exploit": bool(raw.get("exploits")) if raw.get("exploits") is not None else None,
        "categories": raw.get("categories") or [],
    }


def kb_lookup(db: Session, client: httpx.Client, ids: set[str]) -> dict[str, dict]:
    ids = {i for i in ids if i}
    rows = db.query(ScannerKbEntry).filter(ScannerKbEntry.source == SOURCE,
                                           ScannerKbEntry.ref.in_(sorted(ids))).all() if ids else []
    now = datetime.now(timezone.utc)
    out = {r.ref: dict(r.data or {}) for r in rows}
    fresh = {r.ref for r in rows if r.fetched_at and now - r.fetched_at <= KB_MAX_AGE}
    fetched = []
    for vuln_id in sorted(ids - fresh):
        try:
            details = _vuln_details(_call(client, "GET", f"/vulnerabilities/{vuln_id}"))
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                continue
            raise
        out[vuln_id] = details
        fetched.append({"source": SOURCE, "ref": vuln_id[:128], "data": details, "fetched_at": now})
    for start in range(0, len(fetched), 500):
        stmt = insert(ScannerKbEntry).values(fetched[start:start + 500])
        db.execute(stmt.on_conflict_do_update(index_elements=["source", "ref"],
                                              set_={"data": stmt.excluded.data, "fetched_at": now}))
    if fetched:
        db.commit()
    return out


def _last_scan(asset: dict) -> datetime | None:
    dates = [parse_time(h.get("date")) for h in asset.get("history") or []
             if str(h.get("type") or "").upper() in ("SCAN", "AGENT-IMPORT", "AGENT_IMPORT")]
    dates = [d for d in dates if d is not None]
    return max(dates) if dates else None


def asset_host(asset: dict, vulns: list[dict], kb: dict, cfg: dict) -> Host:
    names = [asset.get("hostName")] + [n.get("name") for n in asset.get("hostNames") or [] if isinstance(n, dict)]
    fqdn = netbios = None
    for name in names:
        f, n = split_hostname(name)
        fqdn, netbios = fqdn or f, netbios or n
    when = _last_scan(asset)
    host = Host(ip=clean(asset.get("ip")), fqdn=fqdn, netbios=netbios, mac=clean(asset.get("mac")),
                os=clean(asset.get("os") or (asset.get("osFingerprint") or {}).get("description")),
                scanner_id=("rapid7-asset-id", str(asset["id"])) if asset.get("id") is not None else None,
                start=when, end=when)
    for vuln in vulns:
        status = str(vuln.get("status") or "vulnerable").lower()
        if status not in VULNERABLE or (status == "vulnerable-potential" and not cfg["include_potential"]):
            continue
        vid = str(vuln.get("id"))
        details = kb.get(vid) or {}
        results = vuln.get("results") or [{}]
        for result in results:
            host.findings.append(Finding(
                plugin_id=f"R7-{vid}"[:64], name=details.get("title") or f"InsightVM {vid}",
                severity=_severity(details.get("severity")), cves=details.get("cves") or cves_in(vid),
                cvss_v2=details.get("cvss_v2"), cvss_v3=details.get("cvss_v3"),
                port=str(result.get("port")) if result.get("port") is not None else None,
                protocol=result.get("protocol"), family=(details.get("categories") or ["InsightVM"])[0],
                description=details.get("description"), output=result.get("proof"),
                exploit_available=details.get("exploit")))
    return host


def _route(asset: dict, site_name: str, cfg: dict, valid: set[str]) -> str | None:
    lob = lob_for_ip(asset.get("ip"), [r for r in cfg["rules"] if r["lob_id"] in valid])
    if lob:
        return lob
    for rule in cfg["rules"]:
        if rule["field"] == "site" and rule["value"].lower() == site_name.lower() and rule["lob_id"] in valid:
            return rule["lob_id"]
    return cfg["default_lob_id"] if cfg["default_lob_id"] in valid else None


def sync(db: Session, session_factory=None) -> dict:
    cfg = get_settings(db)

    def body(started: datetime, previous: dict) -> dict:
        lobs = {str(l.id): l.name for l in db.query(LineOfBusiness).all()}
        valid = set(lobs)
        if not any(r["lob_id"] in valid for r in cfg["rules"]) and cfg["default_lob_id"] not in valid:
            raise ImporterError("Set a default LOB or at least one LOB rule first.")
        mark = previous.get("watermark")
        since = datetime.fromisoformat(mark) if mark else started - timedelta(days=cfg["first_sync_days"])
        by_lob: dict[str, list[Host]] = {}
        seen, skipped, assets_read, vuln_ids = set(), [], 0, set()
        pending: list[tuple[str, dict, list[dict]]] = []
        with _client(db) as client:
            for site in paged(client, "GET", "/sites", 500):
                name = str(site.get("name") or site.get("id"))
                search = {"match": "all", "filters": [
                    {"field": "site-id", "operator": "in", "values": [site.get("id")]},
                    {"field": "last-scan-date", "operator": "is-on-or-after", "value": since.strftime("%Y-%m-%d")},
                ]}
                for asset in paged(client, "POST", "/assets/search", cfg["page_size"], json_body=search):
                    assets_read += 1
                    if asset.get("id") in seen:
                        continue
                    last = _last_scan(asset)
                    if last is not None and last < since:
                        continue  # same day as the watermark but scanned before it
                    lob_id = _route(asset, name, cfg, valid)
                    if lob_id is None:
                        skipped.append({"name": clean(asset.get("hostName")) or asset.get("ip"), "site": name,
                                        "reason": "no LOB rule matches"})
                        continue
                    seen.add(asset.get("id"))
                    vulns = list(paged(client, "GET", f"/assets/{asset['id']}/vulnerabilities", cfg["page_size"]))
                    vuln_ids.update(str(v.get("id")) for v in vulns)
                    pending.append((lob_id, asset, vulns))
            kb = kb_lookup(db, client, vuln_ids)
        for lob_id, asset, vulns in pending:
            by_lob.setdefault(lob_id, []).append(asset_host(asset, vulns, kb, cfg))
        imported, failed = [], []
        for lob_id, hosts in by_lob.items():
            try:
                scan = intake.ingest(
                    db, hosts, session_factory=session_factory, source=SOURCE, lob_id=uuid.UUID(lob_id),
                    complete=True, policy_name=POLICY, filename=f"InsightVM - {lobs[lob_id]} - {started:%Y-%m-%d %H:%M}",
                    external_ref=f"rapid7:{lob_id[:8]}:{started:%Y%m%dT%H%M%S}",
                    scan_timestamp=max((h.end for h in hosts if h.end), default=started))
                (imported if scan.status == "complete" else failed).append(intake.summary(scan, lob=lobs[lob_id]))
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                failed.append({"lob": lobs[lob_id], "error": safe_error(exc, PRODUCT)})
        return {"imported": imported, "skipped": skipped, "failed": failed, "assets": len(seen),
                "assets_read": assets_read, "since": since.isoformat(),
                "watermark": started.isoformat() if not failed else mark}

    return intake.run_sync(db, SOURCE, PRODUCT, body)


def sync_if_due(db: Session) -> dict | None:
    return sync(db) if intake.is_due(db, SOURCE, get_settings(db)) else None


def check_connection(db: Session) -> tuple[bool, str]:
    try:
        with _client(db) as client:
            body = _call(client, "GET", "/sites", params={"page": 0, "size": 1})
        total = (body.get("page") or {}).get("totalResources", len(body.get("resources") or []))
        return True, f"Connected. {total} site(s) visible to this user."
    except Exception as exc:  # noqa: BLE001
        return False, safe_error(exc, PRODUCT)


# --- file upload -----------------------------------------------------------------------------------


def _text_of(el) -> str | None:
    return clean(" ".join(t.strip() for t in el.itertext() if t and t.strip())) if el is not None else None


def parse_xml_export(content: bytes, cfg: dict) -> tuple[list[Host], datetime | None]:
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ImporterError("The file is not valid XML") from exc
    if root.tag != "NexposeReport":
        raise ImporterError(f"Unsupported InsightVM XML ({root.tag}); export as XML Export 2.0.")
    definitions = {}
    for vuln in root.iterfind("VulnerabilityDefinitions/vulnerability"):
        vid = vuln.get("id")
        if not vid:
            continue
        definitions[vid.lower()] = {
            "title": vuln.get("title"), "severity": vuln.get("severity"),
            "cvss_v2": to_float(vuln.get("cvssScore")), "cvss_v3": to_float(vuln.get("cvssV3Score")),
            "cves": cves_in([r.text for r in vuln.iterfind("references/reference")
                             if (r.get("source") or "").upper() == "CVE"]),
            "description": _text_of(vuln.find("description")), "solution": _text_of(vuln.find("solution")),
            "exploit": True if vuln.find("exploits/exploit") is not None else None,
        }
    when = None
    for scan in root.iterfind("scans/scan"):
        moment = scan.get("endTime") or scan.get("startTime")
        if moment:
            try:
                parsed = datetime.strptime(moment[:15], "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)
                when = max(when, parsed) if when else parsed
            except ValueError:
                pass
    allowed = set(VULNERABLE) - (set() if cfg["include_potential"] else {"vulnerable-potential"})
    hosts = []
    for node in root.iterfind("nodes/node"):
        fqdn = netbios = None
        for name in node.iterfind("names/name"):
            f, n = split_hostname(name.text)
            fqdn, netbios = fqdn or f, netbios or n
        os_el = node.find("fingerprints/os")
        host = Host(ip=clean(node.get("address")), fqdn=fqdn, netbios=netbios, mac=clean(node.get("hardware-address")),
                    os=clean(" ".join(filter(None, [os_el.get("vendor"), os_el.get("product"), os_el.get("version")])))
                    if os_el is not None else None, start=when, end=when)
        tests = [(t, None, None) for t in node.iterfind("tests/test")]
        for endpoint in node.iterfind("endpoints/endpoint"):
            for test in endpoint.iter("test"):
                tests.append((test, endpoint.get("port"), endpoint.get("protocol")))
        for test, port, protocol in tests:
            if (test.get("status") or "").lower() not in allowed:
                continue
            vid = test.get("id") or ""
            details = definitions.get(vid.lower(), {})
            host.findings.append(Finding(
                plugin_id=f"R7-{vid}"[:64], name=details.get("title") or f"InsightVM {vid}",
                severity=_severity(details.get("severity")), cves=details.get("cves") or [],
                cvss_v2=details.get("cvss_v2"), cvss_v3=details.get("cvss_v3"), port=port, protocol=protocol,
                description=details.get("description"), solution=details.get("solution"),
                output=_text_of(test), exploit_available=details.get("exploit"), family="InsightVM"))
        hosts.append(host)
    return hosts, when


_CSV_ALIASES = {
    "ip": ("asset ip address", "ip address", "ip"),
    "names": ("asset names", "asset name", "host name", "hostname"),
    "mac": ("asset mac addresses", "asset mac address", "mac address"),
    "os": ("asset os name", "operating system", "asset os"),
    "id": ("vulnerability id", "vuln id", "nexpose id"),
    "title": ("vulnerability title", "title"),
    "severity": ("vulnerability severity level", "vulnerability severity", "severity"),
    "cvss": ("vulnerability cvss score", "cvss score", "cvss"),
    "cvss3": ("vulnerability cvssv3 score", "cvss v3 score", "cvssv3 score", "cvss3"),
    "cves": ("vulnerability cve ids", "cve ids", "cves", "cve"),
    "proof": ("vulnerability proof", "proof"),
    "port": ("service port", "port"),
    "protocol": ("service protocol", "protocol"),
    "solution": ("vulnerability solution", "solution", "fix"),
    "description": ("vulnerability description", "description"),
    "result": ("vulnerability test result code", "vulnerability test result", "test result"),
}


def parse_csv(content: bytes, cfg: dict) -> list[Host]:
    reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig", errors="replace")))
    headers = {(h or "").strip().lower(): h for h in (reader.fieldnames or [])}
    column = {key: next((headers[a] for a in aliases if a in headers), None) for key, aliases in _CSV_ALIASES.items()}
    if not column["ip"] or not (column["id"] or column["title"]):
        raise ImporterError("No InsightVM columns found (expected 'Asset IP Address' and 'Vulnerability ID').")
    hosts: dict[str, Host] = {}
    for row in reader:
        def get(key):
            return clean(row.get(column[key])) if column[key] else None

        ip = get("ip")
        if not ip:
            continue
        result = (get("result") or "").lower()
        if result in ("vp",) and not cfg["include_potential"]:
            continue
        if result and result not in ("ve", "vv", "vp", "vulnerable", "vulnerable-exploited", "vulnerable-version",
                                     "vulnerable-potential"):
            continue
        if ip not in hosts:
            fqdn = netbios = None
            for name in (get("names") or "").split(","):
                f, n = split_hostname(name)
                fqdn, netbios = fqdn or f, netbios or n
            hosts[ip] = Host(ip=ip, fqdn=fqdn, netbios=netbios, mac=(get("mac") or "").split(",")[0].strip() or None,
                             os=get("os"))
        vid = get("id") or get("title")
        hosts[ip].findings.append(Finding(
            plugin_id=f"R7-{vid}"[:64], name=get("title") or f"InsightVM {vid}", severity=_severity(get("severity")),
            cves=cves_in(get("cves")), cvss_v2=to_float(get("cvss")), cvss_v3=to_float(get("cvss3")),
            port=get("port"), protocol=get("protocol"), description=get("description"), solution=get("solution"),
            output=get("proof"), family="InsightVM"))
    return list(hosts.values())


def import_file(db: Session, content: bytes, filename: str, lob_id: uuid.UUID, *, session_factory=None,
                background=None) -> dict:
    cfg = get_settings(db)
    if content.lstrip().lstrip(b"\xef\xbb\xbf").startswith(b"<"):
        hosts, when = parse_xml_export(content, cfg)
    else:
        hosts, when = parse_csv(content, cfg), None
    if not any(h.findings for h in hosts):
        raise ImporterError("The file holds no vulnerability rows.")
    scan = intake.ingest(db, hosts, session_factory=session_factory, background=background, source=SOURCE, lob_id=lob_id,
                         filename=filename, complete=False, scan_timestamp=when)
    return intake.summary(scan)
