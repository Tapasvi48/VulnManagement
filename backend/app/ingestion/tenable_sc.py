"""Tenable Security Center (Tenable.sc) - pull finished scan results automatically.

How it works
------------
Every completed scan result in Tenable.sc is downloaded as the scanner's own .nessus file
and fed through exactly the same ingestion as a manual upload (app/ingestion/pipeline.py):
asset identity on every identifier, a host_scan record per host, per-host open/fixed replay,
auto-close and reopen, scoring and deadlines. One import path, so a pulled scan and an
uploaded export can never disagree.

Which LOB a result belongs to
-----------------------------
Each domain has its own scanner, and in Tenable.sc that normally means its own repository
(and usually a naming convention for its scans). So LOB routing is a list of rules,
evaluated in order, first match wins:
    {"field": "repository", "value": "Core-Repo", "lob_id": "..."}
    {"field": "scan_name",  "value": "CORE -",    "lob_id": "..."}   (case-insensitive contains)
    {"field": "ip_range",   "value": "10.10.0.0/16, 10.20.0.0/16", "lob_id": "..."}
Repository and scan-name rules are checked first, from the result's metadata. If none
matches, the result is downloaded and its hosts' IPs are checked against the ip_range rules;
the LOB whose ranges hold most of the scanned hosts wins. A result nothing matches is skipped
and listed in the sync result, never guessed.

Inside the LOB the asset is matched on the scanner's host UUID, FQDN, NetBIOS name, MAC and
finally IP (app/ingestion/asset_identity.py), which is what keeps a VM and its KVM host, or a
server and its iLO, apart when they share an IP.

What is pulled
--------------
Results whose status is Completed, finished within `lookback_days`, not already imported
(scan_import.external_ref = "tsc:<id>"). Each is imported once; the history of a host is
built from successive results.

Authentication is an API key pair (Tenable.sc 5.13+): header
"x-apikey: accesskey=<access>; secretkey=<secret>;". The keys are secrets: never logged,
never returned.
"""

import io
import logging
import re
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models.app_setting import AppSetting
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.settings_store import get_secret, set_setting

logger = logging.getLogger(__name__)

SETTINGS_KEY = "tenable_sc_settings"
STATE_KEY = "tenable_sc_sync_state"
RULE_FIELDS = ("repository", "scan_name", "ip_range")

DEFAULTS = {
    "base_url": "",
    "verify_tls": True,
    "enabled": False,
    "interval_hours": 6,
    "lookback_days": 14,
    "rules": [],
}


class TenableScError(Exception):
    """A failure whose message is safe to show an admin."""


def get_settings(db: Session) -> dict:
    row = db.get(AppSetting, SETTINGS_KEY)
    stored = dict(row.value) if row is not None and row.value else {}
    cfg = {**DEFAULTS, **{k: v for k, v in stored.items() if k in DEFAULTS}}
    cfg["base_url"] = str(cfg["base_url"] or "").strip().rstrip("/")
    cfg["verify_tls"] = bool(cfg["verify_tls"])
    cfg["enabled"] = bool(cfg["enabled"])
    for key, low, high in (("interval_hours", 1, 168), ("lookback_days", 1, 365)):
        try:
            cfg[key] = max(low, min(high, int(cfg[key])))
        except (TypeError, ValueError):
            cfg[key] = DEFAULTS[key]
    cfg["rules"] = [
        {"field": r["field"], "value": str(r.get("value") or "").strip(), "lob_id": str(r.get("lob_id") or "")}
        for r in (cfg["rules"] or [])
        if isinstance(r, dict) and r.get("field") in RULE_FIELDS and str(r.get("value") or "").strip() and r.get("lob_id")
    ]
    return cfg


def set_settings(db: Session, values: dict) -> None:
    cfg = get_settings(db)
    cfg.update({k: v for k, v in values.items() if k in DEFAULTS and v is not None})
    if cfg["base_url"] and not str(cfg["base_url"]).lower().startswith("https://"):
        raise TenableScError("Tenable.sc URL must start with https://")
    set_setting(db, SETTINGS_KEY, cfg)
    set_setting(db, SETTINGS_KEY, get_settings(db))


def _safe_error(exc: Exception) -> str:
    if isinstance(exc, TenableScError):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        hint = {401: "API keys rejected", 403: "the API user lacks permission on scan results",
                404: "endpoint not found - check the URL"}.get(exc.response.status_code, "")
        return f"HTTP {exc.response.status_code}" + (f" - {hint}" if hint else "")
    if isinstance(exc, httpx.ConnectError):
        return "Could not connect to Tenable.sc (check the URL and that this server can reach it)"
    if isinstance(exc, httpx.HTTPError):
        return f"Could not reach Tenable.sc ({type(exc).__name__})"
    return f"Unexpected error ({type(exc).__name__})"


def _client(db: Session) -> httpx.Client:
    cfg = get_settings(db)
    access = get_secret(db, "tenable_sc_access_key")
    secret = get_secret(db, "tenable_sc_secret_key")
    if not cfg["base_url"] or not access or not secret:
        raise TenableScError("Set the Tenable.sc URL, access key and secret key first.")
    return httpx.Client(
        base_url=cfg["base_url"],
        verify=cfg["verify_tls"],
        timeout=httpx.Timeout(60.0, read=600.0),
        headers={"x-apikey": f"accesskey={access}; secretkey={secret};", "Accept": "application/json"},
    )


def _response(resp: httpx.Response):
    resp.raise_for_status()
    body = resp.json()
    if isinstance(body, dict) and body.get("error_code"):
        raise TenableScError(f"Tenable.sc error {body.get('error_code')}: {str(body.get('error_msg'))[:200]}")
    return body.get("response") if isinstance(body, dict) else body


def list_scan_results(client: httpx.Client, since: datetime) -> list[dict]:
    params = {
        "fields": "id,name,status,importStatus,finishTime,startTime,repository,totalIPs,scannedIPs,details",
        "startTime": str(int(since.timestamp())),
        "endTime": str(int(datetime.now(timezone.utc).timestamp())),
    }
    data = _response(client.get("/rest/scanResult", params=params))
    results = []
    if isinstance(data, dict):
        for bucket in ("usable", "manageable"):
            for item in data.get(bucket) or []:
                if item.get("id") not in {r.get("id") for r in results}:
                    results.append(item)
    elif isinstance(data, list):
        results = data
    return results


def list_repositories(client: httpx.Client) -> list[dict]:
    data = _response(client.get("/rest/repository", params={"fields": "id,name,description"}))
    return [{"id": str(r.get("id")), "name": r.get("name")} for r in (data or [])]


def download_nessus(client: httpx.Client, result_id: str) -> bytes:
    """The scan result as a .nessus file. Tenable.sc returns it zipped."""
    resp = client.post(f"/rest/scanResult/{result_id}/download", json={"downloadType": "v2"})
    resp.raise_for_status()
    content = resp.content
    if content[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            names = [n for n in zf.namelist() if n.lower().endswith(".nessus")] or zf.namelist()
            if not names:
                raise TenableScError(f"Scan result {result_id} downloaded as an empty archive.")
            return zf.read(names[0])
    return content


def _networks(value: str) -> list:
    import ipaddress

    nets = []
    for part in re.split(r"[,\s;]+", value or ""):
        if part:
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                continue
    return nets


def route_by_ip(host_ips: list[str], rules: list[dict]) -> str | None:
    """The LOB whose ip_range rules contain the most of the scanned hosts, or None."""
    import ipaddress

    counts: dict[str, int] = {}
    ranges = [(r["lob_id"], _networks(r["value"])) for r in rules if r["field"] == "ip_range"]
    for ip in host_ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        for lob_id, nets in ranges:
            if any(addr in n for n in nets):
                counts[lob_id] = counts.get(lob_id, 0) + 1
                break
    return max(counts, key=counts.get) if counts else None


def host_ips_in(nessus: bytes) -> list[str]:
    """host-ip of every ReportHost in a .nessus document (falling back to its name)."""
    import xml.etree.ElementTree as ET

    ips = []
    for _event, elem in ET.iterparse(io.BytesIO(nessus), events=("end",)):
        if elem.tag == "ReportHost":
            ip = next((t.text for t in elem.iter("tag") if t.get("name") == "host-ip" and t.text), None)
            ips.append((ip or elem.get("name") or "").strip())
            elem.clear()
    return [i for i in ips if i]


def route_to_lob(result: dict, rules: list[dict]) -> str | None:
    """First matching repository / scan-name rule's LOB id, or None."""
    repo = result.get("repository") or {}
    repo_name = str(repo.get("name") or "").lower() if isinstance(repo, dict) else str(repo).lower()
    repo_id = str(repo.get("id") or "") if isinstance(repo, dict) else ""
    name = str(result.get("name") or "").lower()
    for rule in rules:
        value = rule["value"].lower()
        if rule["field"] == "repository" and value in (repo_name, repo_id):
            return rule["lob_id"]
        if rule["field"] == "scan_name" and value in name:
            return rule["lob_id"]
    return None


def _finish_time(result: dict) -> datetime | None:
    try:
        value = int(result.get("finishTime") or 0)
        return datetime.fromtimestamp(value, tz=timezone.utc) if value else None
    except (TypeError, ValueError):
        return None


def check_connection(db: Session) -> tuple[bool, str]:
    try:
        with _client(db) as client:
            repos = list_repositories(client)
            results = list_scan_results(client, datetime.now(timezone.utc) - timedelta(days=get_settings(db)["lookback_days"]))
        return True, f"Connected. {len(repos)} repositories, {len(results)} scan result(s) in the lookback window."
    except Exception as exc:  # noqa: BLE001 - every failure is a result for the UI
        return False, _safe_error(exc)


def options(db: Session) -> dict:
    """Repositories and recent scan names, for building the LOB rules."""
    with _client(db) as client:
        repos = list_repositories(client)
        results = list_scan_results(client, datetime.now(timezone.utc) - timedelta(days=get_settings(db)["lookback_days"]))
    return {
        "repositories": repos,
        "recent_scans": sorted({str(r.get("name")) for r in results if r.get("name")})[:200],
    }


def sync(db: Session, session_factory=None) -> dict:
    """Pulls and ingests every new completed result. Never raises; records the outcome."""
    from app.db.session import SessionLocal
    from app.ingestion.pipeline import run_ingestion

    session_factory = session_factory or SessionLocal
    started = datetime.now(timezone.utc)
    set_setting(db, STATE_KEY, {"status": "running", "started_at": started.isoformat()})
    imported, skipped, failed = [], [], []
    try:
        cfg = get_settings(db)
        lob_names = {str(l.id): l.name for l in db.query(LineOfBusiness).all()}
        since = started - timedelta(days=cfg["lookback_days"])
        upload_dir = Path(settings.upload_dir) / "tenable_sc"
        upload_dir.mkdir(parents=True, exist_ok=True)
        with _client(db) as client:
            results = list_scan_results(client, since)
            for result in sorted(results, key=lambda r: int(r.get("finishTime") or 0)):
                rid = str(result.get("id"))
                name = str(result.get("name") or f"Scan result {rid}")
                if str(result.get("status") or "").lower() != "completed":
                    continue
                ref = f"tsc:{rid}"
                if db.query(ScanImport.id).filter(ScanImport.external_ref == ref).first() is not None:
                    continue
                lob_id = route_to_lob(result, cfg["rules"])
                content = None
                if lob_id is None and any(r["field"] == "ip_range" for r in cfg["rules"]):
                    try:
                        content = download_nessus(client, rid)
                        lob_id = route_by_ip(host_ips_in(content), cfg["rules"])
                    except Exception as exc:  # noqa: BLE001
                        failed.append({"id": rid, "name": name, "error": _safe_error(exc)})
                        continue
                if lob_id is None or lob_id not in lob_names:
                    skipped.append({"id": rid, "name": name, "reason": "no LOB rule matches"})
                    continue
                try:
                    content = content if content is not None else download_nessus(client, rid)
                    scan_id = uuid.uuid4()
                    path = upload_dir / f"{scan_id}.nessus"
                    path.write_bytes(content)
                    scan = ScanImport(
                        id=scan_id, lob_id=uuid.UUID(lob_id), filename=f"{name}.nessus",
                        file_format="nessus_xml", storage_path=str(path), status="pending",
                        source="tenable_sc", external_ref=ref, scan_timestamp=_finish_time(result),
                    )
                    db.add(scan)
                    db.commit()
                    run_ingestion(scan_id, str(path), session_factory)
                    db.refresh(scan)
                    entry = {"id": rid, "name": name, "lob": lob_names[lob_id], "status": scan.status,
                             "findings": scan.finding_count, "hosts": scan.host_count}
                    (imported if scan.status == "complete" else failed).append(entry)
                except Exception as exc:  # noqa: BLE001 - one bad result must not stop the rest
                    db.rollback()
                    failed.append({"id": rid, "name": name, "error": _safe_error(exc)})
        state = {"status": "complete"}
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        state = {"status": "failed", "error": _safe_error(exc)}
    state.update(
        started_at=started.isoformat(), finished_at=datetime.now(timezone.utc).isoformat(),
        imported=imported, skipped=skipped[:100], failed=failed[:100],
    )
    set_setting(db, STATE_KEY, state)
    if state["status"] == "failed" or failed:
        from app.notifications import teams

        teams.notify_sync_failure(
            db, "Tenable.sc", state.get("error") or f"{len(failed)} scan result(s) failed to import")
    return state


def get_state(db: Session) -> dict | None:
    row = db.get(AppSetting, STATE_KEY)
    return dict(row.value) if row is not None and row.value else None


def sync_if_due(db: Session) -> dict | None:
    """Scheduler hook: syncs when enabled and the interval has passed since the last run."""
    cfg = get_settings(db)
    if not cfg["enabled"]:
        return None
    state = get_state(db) or {}
    if state.get("status") == "running":
        return None
    last = state.get("finished_at")
    if last:
        elapsed = datetime.now(timezone.utc) - datetime.fromisoformat(last)
        if elapsed.total_seconds() < cfg["interval_hours"] * 3600:
            return None
    return sync(db)
