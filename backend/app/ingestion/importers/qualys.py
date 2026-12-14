"""Qualys VMDR import: API pull (incremental) and file upload.

API pull - Host List Detection API v2 (GET /api/2.0/fo/asset/host/vm/detection/?action=list),
the documented bulk endpoint for vulnerability data:
  * incremental: vm_scan_since=<last run start - 10 min> returns only hosts scanned since the
    previous run; each host comes with ALL its current detections (status New / Active /
    Re-Opened by default), so a host's result is complete and the pipeline closes what Qualys
    no longer reports for it (policy "qualys:vm-detection");
  * paging: truncation_limit=<page size>; a truncated answer carries <WARNING><URL> with the
    next page (id_min=...), followed only when it is on the configured API host;
  * auth: HTTP Basic with an API user, plus the X-Requested-With header Qualys requires;
  * limits: 409 / 429 answers carry X-RateLimit-ToWait-Sec (or Retry-After) and are retried
    after that wait (app/prioritization/feed_http.py);
  * QIDs are resolved through the KnowledgeBase API (/api/2.0/fo/knowledge_base/vuln/) once
    and cached (scanner_kb_entry, refreshed after 30 days) - title, CVEs, CVSS, solution.
LOB routing: one query per rule - asset group title (ag_titles=) or IP range (ips=) - then the
default LOB for the remaining hosts; a host goes to the first query that returned it.

Files (upload): the Host List Detection XML (as the API returns it), a scan result XML
(<SCAN><IP><VULNS><CAT><VULN>) and a CSV scan report (report lines above the table allowed).
A scan result XML is the scan's full output (complete, policy = its option profile); the
detection XML and CSV reports may be filtered, so they never close anything.
"""

from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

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
    ip_ranges,
    load,
    parse_time,
    require_https,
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

SOURCE = "qualys"
PRODUCT = "Qualys VMDR"
SETTINGS_KEY = "importer_qualys"
POLICY = "qualys:vm-detection"
DETECTION_PATH = "/api/2.0/fo/asset/host/vm/detection/"
KB_PATH = "/api/2.0/fo/knowledge_base/vuln/"
KB_MAX_AGE = timedelta(days=30)
KB_CHUNK = 300
RULE_FIELDS = ("asset_group", "ip_range")
OVERLAP = timedelta(minutes=10)

DEFAULTS = {
    "base_url": "",
    "verify_tls": True,
    "enabled": False,
    "interval_hours": 6,
    "first_sync_days": 30,
    "page_size": 1000,
    "statuses": "New,Active,Re-Opened",
    "include_potential": True,
    "include_info": False,
    "default_lob_id": "",
    "rules": [],
}


def get_settings(db: Session) -> dict:
    cfg = load(db, SETTINGS_KEY, DEFAULTS)
    cfg["base_url"] = str(cfg["base_url"] or "").strip().rstrip("/")
    for key in ("verify_tls", "enabled", "include_potential", "include_info"):
        cfg[key] = bool(cfg[key])
    cfg["interval_hours"] = clamp_int(cfg["interval_hours"], 1, 168, 6)
    cfg["first_sync_days"] = clamp_int(cfg["first_sync_days"], 1, 365, 30)
    cfg["page_size"] = clamp_int(cfg["page_size"], 10, 10000, 1000)
    statuses = [s.strip() for s in str(cfg["statuses"] or "").split(",")
                if s.strip() in ("New", "Active", "Re-Opened", "Fixed")]
    cfg["statuses"] = ",".join(statuses) or DEFAULTS["statuses"]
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
    user, password = get_secret(db, "qualys_username"), get_secret(db, "qualys_password")
    if not cfg["base_url"] or not user or not password:
        raise ImporterError("Set the Qualys API URL, user name and password first.")
    return httpx.Client(base_url=cfg["base_url"], verify=cfg["verify_tls"], auth=(user, password),
                        timeout=httpx.Timeout(60.0, read=600.0),
                        headers={"X-Requested-With": "TelecomSec"})


def _get(client: httpx.Client, url: str, params: dict | None = None) -> bytes:
    resp = feed_http.request(client, "GET", url, params=params, attempts=4, passthrough=(),
                             retry_statuses={409, 429, 500, 502, 503, 504}, base_delay=5.0)
    return resp.content


def _qualys_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- parsing ---------------------------------------------------------------------------------------


def _txt(el, path: str) -> str | None:
    found = el.find(path) if el is not None else None
    return clean(found.text) if found is not None and found.text else None


def _severity(value) -> int:
    """Qualys 1 (minimal) .. 5 (urgent) -> Nessus 0 .. 4."""
    try:
        return max(0, min(4, int(str(value).strip()) - 1))
    except (TypeError, ValueError):
        return 2


def _root(content: bytes):
    try:
        return ET.fromstring(content)
    except ET.ParseError as exc:
        raise ImporterError("Qualys answered with something that is not XML") from exc


def _api_error(root) -> None:
    if root.tag == "SIMPLE_RETURN":
        code, text = _txt(root, "RESPONSE/CODE"), _txt(root, "RESPONSE/TEXT")
        raise ImporterError(f"Qualys API error {code or ''}: {(text or 'no detail')[:200]}".strip())


def parse_detections(content: bytes) -> tuple[list[dict], str | None]:
    """Host List Detection XML -> ([{id, ip, dns, fqdn, netbios, os, scanned, auth_scanned,
    detections: [{qid, type, severity, port, protocol, results, status}]}], next page URL)."""
    root = _root(content)
    _api_error(root)
    hosts = []
    for host in root.iterfind("RESPONSE/HOST_LIST/HOST"):
        detections = []
        for det in host.iterfind("DETECTION_LIST/DETECTION"):
            detections.append({
                "qid": _txt(det, "QID"), "type": _txt(det, "TYPE") or "Confirmed",
                "severity": _txt(det, "SEVERITY"), "port": _txt(det, "PORT"),
                "protocol": _txt(det, "PROTOCOL"), "results": _txt(det, "RESULTS"),
                "status": _txt(det, "STATUS"),
            })
        hosts.append({
            "id": _txt(host, "ID"), "ip": _txt(host, "IP") or _txt(host, "IPV6"), "dns": _txt(host, "DNS"),
            "fqdn": _txt(host, "DNS_DATA/FQDN"), "netbios": _txt(host, "NETBIOS"), "os": _txt(host, "OS"),
            "scanned": parse_time(_txt(host, "LAST_VM_SCANNED_DATE") or _txt(host, "LAST_SCAN_DATETIME")),
            "auth_scanned": parse_time(_txt(host, "LAST_VM_AUTH_SCANNED_DATE")),
            "detections": detections,
        })
    next_url = None
    for warning in root.iterfind("RESPONSE/WARNING"):
        next_url = _txt(warning, "URL") or next_url
    return hosts, next_url


def parse_kb(content: bytes) -> dict[str, dict]:
    root = _root(content)
    _api_error(root)
    out = {}
    for vuln in root.iterfind("RESPONSE/VULN_LIST/VULN"):
        qid = _txt(vuln, "QID")
        if not qid:
            continue
        out[qid] = {
            "title": _txt(vuln, "TITLE"), "severity": _txt(vuln, "SEVERITY_LEVEL"),
            "category": _txt(vuln, "CATEGORY"), "type": _txt(vuln, "VULN_TYPE"),
            "cves": cves_in([_txt(c, "ID") for c in vuln.iterfind("CVE_LIST/CVE")]),
            "cvss_v2": to_float(_txt(vuln, "CVSS/BASE")), "cvss_v3": to_float(_txt(vuln, "CVSS_V3/BASE")),
            "diagnosis": _txt(vuln, "DIAGNOSIS"), "solution": _txt(vuln, "SOLUTION"),
            "exploit": vuln.find("CORRELATION/EXPLOITS") is not None or None,
        }
    return out


def _finding(qid: str, det: dict, kb: dict, *, title=None, cves=None, cvss_v2=None, cvss_v3=None,
             description=None, solution=None) -> Finding:
    entry = kb.get(qid) or {}
    return Finding(
        plugin_id=f"QID-{qid}", name=title or entry.get("title") or f"Qualys QID {qid}",
        severity=_severity(det.get("severity") or entry.get("severity")),
        cves=cves or entry.get("cves") or [], cvss_v2=cvss_v2 if cvss_v2 is not None else entry.get("cvss_v2"),
        cvss_v3=cvss_v3 if cvss_v3 is not None else entry.get("cvss_v3"),
        port=det.get("port"), protocol=(det.get("protocol") or "tcp").lower(),
        family=entry.get("category") or "Qualys", description=description or entry.get("diagnosis"),
        solution=solution or entry.get("solution"), output=det.get("results"),
        exploit_available=entry.get("exploit"),
    )


def _wanted(det: dict, cfg: dict) -> bool:
    kind = (det.get("type") or "Confirmed").lower()
    if kind.startswith("info") or kind == "ig":
        return cfg["include_info"]
    if kind.startswith("potential") or kind == "practice":
        return cfg["include_potential"]
    return True


def _qids(raw_hosts: list[dict], cfg: dict) -> set[str]:
    """The QIDs that become findings (informational and fixed detections need no KB entry)."""
    return {d["qid"] for h in raw_hosts for d in h["detections"]
            if d.get("qid") and _wanted(d, cfg) and (d.get("status") or "Active").lower() != "fixed"}


def to_hosts(raw_hosts: list[dict], kb: dict, cfg: dict) -> list[Host]:
    hosts = []
    for raw in raw_hosts:
        fqdn, netbios = split_hostname(raw.get("fqdn") or raw.get("dns"))
        host = Host(ip=raw.get("ip"), fqdn=fqdn, netbios=clean(raw.get("netbios")) or netbios, os=raw.get("os"),
                    scanner_id=("qualys-host-id", raw["id"]) if raw.get("id") else None,
                    start=raw.get("scanned"), end=raw.get("scanned"))
        if raw.get("auth_scanned") and raw.get("scanned"):
            host.credentialed = raw["auth_scanned"] >= raw["scanned"] - timedelta(hours=1)
        host.findings = [_finding(d["qid"], d, kb) for d in raw.get("detections", [])
                         if d.get("qid") and _wanted(d, cfg)
                         and (d.get("status") or "Active").lower() != "fixed"]
        hosts.append(host)
    return hosts


# --- KnowledgeBase cache ------------------------------------------------------------------------


def kb_lookup(db: Session, client: httpx.Client | None, qids: set[str]) -> dict[str, dict]:
    """QID -> KB entry, from the cache; missing or stale entries fetched (when a client is given)."""
    qids = {q for q in qids if q}
    rows = db.query(ScannerKbEntry).filter(ScannerKbEntry.source == SOURCE,
                                           ScannerKbEntry.ref.in_(sorted(qids))).all() if qids else []
    cached = {r.ref: r for r in rows}
    out = {ref: dict(r.data or {}) for ref, r in cached.items()}
    if client is None:
        return out
    now = datetime.now(timezone.utc)
    needed = sorted(q for q in qids if q not in cached or cached[q].fetched_at is None
                    or now - cached[q].fetched_at > KB_MAX_AGE)
    for start in range(0, len(needed), KB_CHUNK):
        chunk = needed[start:start + KB_CHUNK]
        found = parse_kb(_get(client, KB_PATH, {"action": "list", "details": "All", "ids": ",".join(chunk)}))
        if found:
            db.execute(insert(ScannerKbEntry).values(
                [{"source": SOURCE, "ref": qid, "data": data, "fetched_at": now} for qid, data in found.items()]
            ).on_conflict_do_update(index_elements=["source", "ref"],
                                    set_={"data": insert(ScannerKbEntry).excluded.data, "fetched_at": now}))
            db.commit()
        out.update(found)
    return out


# --- API pull ------------------------------------------------------------------------------------------


def fetch_hosts(client: httpx.Client, base_url: str, params: dict, max_pages: int = 1000) -> list[dict]:
    allowed = urlsplit(base_url)
    hosts, url, query = [], DETECTION_PATH, params
    for _ in range(max_pages):
        page, next_url = parse_detections(_get(client, url, query))
        hosts.extend(page)
        if not next_url:
            return hosts
        parts = urlsplit(next_url)
        if (parts.scheme, parts.netloc) != (allowed.scheme, allowed.netloc) or not parts.path.endswith(DETECTION_PATH.rstrip("/") + "/"):
            raise ImporterError("Qualys pointed the next page at another host; stopped.")
        url, query = next_url, None
    raise ImporterError(f"More than {max_pages} pages of detections; raise the page size.")


def _queries(cfg: dict, valid_lobs: set[str]) -> list[tuple[str, dict, str]]:
    out = []
    for rule in cfg["rules"]:
        if rule["lob_id"] not in valid_lobs:
            continue
        if rule["field"] == "asset_group":
            out.append((rule["lob_id"], {"ag_titles": rule["value"]}, f"asset group {rule['value']}"))
        else:
            ranges = ",".join(a if a == b else f"{a}-{b}" for a, b in ip_ranges(rule["value"]))
            out.append((rule["lob_id"], {"ips": ranges}, f"IP range {rule['value']}"))
    if cfg["default_lob_id"] in valid_lobs:
        out.append((cfg["default_lob_id"], {}, "default"))
    return out


def base_params(cfg: dict, since: datetime) -> dict:
    return {"action": "list", "output_format": "XML", "show_results": "1", "status": cfg["statuses"],
            "truncation_limit": str(cfg["page_size"]), "vm_scan_since": _qualys_time(since),
            "show_igs": "1" if cfg["include_info"] else "0"}


def sync(db: Session, session_factory=None) -> dict:
    cfg = get_settings(db)

    def body(started: datetime, previous: dict) -> dict:
        lobs = {str(l.id): l.name for l in db.query(LineOfBusiness).all()}
        queries = _queries(cfg, set(lobs))
        if not queries:
            raise ImporterError("Set a default LOB or at least one LOB rule first.")
        mark = previous.get("watermark")
        since = (datetime.fromisoformat(mark) - OVERLAP) if mark else started - timedelta(days=cfg["first_sync_days"])
        imported, skipped, failed, seen = [], [], [], set()
        with _client(db) as client:
            for lob_id, extra, label in queries:
                raw = [h for h in fetch_hosts(client, cfg["base_url"], {**base_params(cfg, since), **extra})
                       if (h.get("id") or h.get("ip")) not in seen]
                seen.update(h.get("id") or h.get("ip") for h in raw)
                if not raw:
                    skipped.append({"name": label, "lob": lobs[lob_id], "reason": "no host scanned since the last run"})
                    continue
                kb = kb_lookup(db, client, _qids(raw, cfg))
                try:
                    scan = intake.ingest(
                        db, to_hosts(raw, kb, cfg), session_factory=session_factory, source=SOURCE,
                        lob_id=uuid.UUID(lob_id), complete=True, policy_name=POLICY,
                        filename=f"Qualys VMDR - {label} - {started:%Y-%m-%d %H:%M}",
                        external_ref=f"qualys:{lob_id[:8]}:{started:%Y%m%dT%H%M%S}",
                        scan_timestamp=max((h["scanned"] for h in raw if h.get("scanned")), default=started),
                    )
                    entry = intake.summary(scan, lob=lobs[lob_id], query=label)
                    (imported if scan.status == "complete" else failed).append(entry)
                except Exception as exc:  # noqa: BLE001 - one LOB must not stop the rest
                    db.rollback()
                    from app.ingestion.importers.common import safe_error

                    failed.append({"name": label, "lob": lobs[lob_id], "error": safe_error(exc, PRODUCT)})
        return {"imported": imported, "skipped": skipped, "failed": failed, "hosts": len(seen),
                "since": since.isoformat(), "watermark": started.isoformat() if not failed else mark}

    return intake.run_sync(db, SOURCE, PRODUCT, body)


def sync_if_due(db: Session) -> dict | None:
    return sync(db) if intake.is_due(db, SOURCE, get_settings(db)) else None


def check_connection(db: Session) -> tuple[bool, str]:
    from app.ingestion.importers.common import safe_error

    try:
        cfg = get_settings(db)
        with _client(db) as client:
            params = {**base_params(cfg, datetime.now(timezone.utc) - timedelta(days=1)), "truncation_limit": "1"}
            hosts, _ = parse_detections(_get(client, DETECTION_PATH, params))
        return True, f"Connected. {len(hosts)} host(s) on the first page of yesterday's detections."
    except Exception as exc:  # noqa: BLE001
        return False, safe_error(exc, PRODUCT)


# --- file upload -----------------------------------------------------------------------------------


def parse_scan_xml(content: bytes, cfg: dict) -> tuple[list[Host], str | None, datetime | None]:
    """A Qualys scan result XML -> (hosts, option profile title, scan date)."""
    root = _root(content)
    _api_error(root)
    profile = None
    when = None
    for key in root.iterfind("HEADER/KEY"):
        if (key.get("value") or "").upper() == "DATE":
            when = parse_time(clean(key.text))
    profile = _txt(root, "HEADER/OPTION_PROFILE/OPTION_PROFILE_TITLE")
    hosts = []
    for ip in root.iterfind("IP"):
        fqdn, netbios = split_hostname(ip.get("name"))
        host = Host(ip=clean(ip.get("value")), fqdn=fqdn, netbios=_txt(ip, "NETBIOS_HOSTNAME") or netbios,
                    os=_txt(ip, "OS"), start=when, end=when)
        sections = [("VULNS", "Confirmed"), ("PRACTICES", "Potential")] + ([("INFOS", "Info")] if cfg["include_info"] else [])
        for section, kind in sections:
            for cat in ip.iterfind(f"{section}/CAT"):
                for vuln in cat:
                    qid = clean(vuln.get("number"))
                    if not qid:
                        continue
                    det = {"severity": vuln.get("severity"), "port": clean(cat.get("port")),
                           "protocol": clean(cat.get("protocol")), "results": _txt(vuln, "RESULT"), "type": kind}
                    if not _wanted(det, cfg):
                        continue
                    host.findings.append(_finding(
                        qid, det, {}, title=_txt(vuln, "TITLE"),
                        cves=cves_in(vuln.get("cveid"), [_txt(c, "ID") for c in vuln.iterfind("CVE_ID_LIST/CVE_ID")]),
                        cvss_v2=to_float(_txt(vuln, "CVSS_BASE")), cvss_v3=to_float(_txt(vuln, "CVSS3_BASE")),
                        description=_txt(vuln, "DIAGNOSIS"), solution=_txt(vuln, "SOLUTION")))
        hosts.append(host)
    return hosts, profile, when


def _csv_rows(content: bytes) -> list[dict]:
    text = content.decode("utf-8-sig", errors="replace")
    lines = text.splitlines()
    for i, row in enumerate(csv.reader(lines[:60])):
        names = {c.strip().lower() for c in row}
        if "qid" in names and ("ip" in names or "ip address" in names):
            return list(csv.DictReader(io.StringIO("\n".join(lines[i:]))))
    raise ImporterError("No Qualys report table found (expected a header row with IP and QID columns).")


def parse_csv(content: bytes, cfg: dict) -> list[Host]:
    rows = _csv_rows(content)
    hosts: dict[tuple, Host] = {}

    def col(row: dict, *names) -> str | None:
        lowered = {(k or "").strip().lower(): v for k, v in row.items()}
        for name in names:
            if clean(lowered.get(name)):
                return clean(lowered.get(name))
        return None

    for row in rows:
        qid = col(row, "qid")
        ip = col(row, "ip", "ip address")
        if not qid or not ip:
            continue
        kind = col(row, "type") or "Vuln"
        det = {"severity": col(row, "severity"), "port": col(row, "port"), "protocol": col(row, "protocol"),
               "results": col(row, "results"),
               "type": {"vuln": "Confirmed", "practice": "Potential", "ig": "Info"}.get(kind.lower(), kind)}
        if not _wanted(det, cfg) or (col(row, "vuln status") or "").lower() == "fixed":
            continue
        fqdn, netbios = split_hostname(col(row, "fqdn") or col(row, "dns"))
        key = (ip, fqdn)
        host = hosts.setdefault(key, Host(ip=ip, fqdn=fqdn, netbios=col(row, "netbios") or netbios, os=col(row, "os")))
        host.findings.append(_finding(
            qid, det, {}, title=col(row, "title"), cves=cves_in(col(row, "cve id", "cve")),
            cvss_v2=to_float((col(row, "cvss base", "cvss") or "").split(" ")[0]),
            cvss_v3=to_float((col(row, "cvss3.1 base", "cvss3 base", "cvss3.1", "cvss3") or "").split(" ")[0]),
            description=col(row, "threat"), solution=col(row, "solution")))
    return list(hosts.values())


def import_file(db: Session, content: bytes, filename: str, lob_id: uuid.UUID, *, session_factory=None,
                background=None) -> dict:
    """An uploaded Qualys export -> ingested scan. Runs synchronously (call it in a thread)."""
    cfg = get_settings(db)
    head = content.lstrip()[:400]
    if head.startswith(b"<") or head.startswith(b"\xef\xbb\xbf<"):
        root_tag = _root(content).tag
        if root_tag == "HOST_LIST_VM_DETECTION_OUTPUT":
            raw, _ = parse_detections(content)
            kb = kb_lookup(db, None, _qids(raw, cfg))
            hosts, complete, policy, when = to_hosts(raw, kb, cfg), False, None, None
        elif root_tag == "SCAN":
            hosts, profile, when = parse_scan_xml(content, cfg)
            complete, policy = True, f"qualys:{profile or 'scan'}"
        else:
            raise ImporterError(f"Unsupported Qualys XML ({root_tag}); upload a scan result or host detection XML.")
    else:
        hosts, complete, policy, when = parse_csv(content, cfg), False, None, None
    if not any(h.findings for h in hosts) and not complete:
        raise ImporterError("The file holds no vulnerability rows.")
    scan = intake.ingest(db, hosts, session_factory=session_factory, background=background, source=SOURCE, lob_id=lob_id,
                         filename=filename, complete=complete, policy_name=policy, scan_timestamp=when)
    return intake.summary(scan)
