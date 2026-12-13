"""Tenable Vulnerability Management (Tenable.io) import: API pull, incremental.

Same model as the Tenable.sc connector (app/ingestion/tenable_sc.py): every completed scan run
is exported as a .nessus file and ingested once (scan_import.external_ref =
"tio:<scan id>:<history id>"), so the pipeline keeps the scanner's policy and closes findings a
later run of the same policy no longer reports.

  * auth: X-ApiKeys: accessKey=<..>;secretKey=<..> (an API key pair of a user with at least
    "Scan Operator" / "Can View" on the scans);
  * incremental: GET /scans?last_modification_date=<epoch of the last run - 1 h> lists only scans
    changed since; GET /scans/{id}/history lists their runs; runs already imported are skipped
    by external_ref;
  * export: POST /scans/{id}/export?history_id=<run> {"format": "nessus"}, poll
    GET /scans/{id}/export/{file}/status until "ready", then GET .../download;
  * 429 / 5xx are retried, honouring Retry-After.
LOB routing: scan name contains / folder name rules, then IP range rules on the hosts of the
exported file, then the default LOB.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session

from app.ingestion.importers import intake
from app.ingestion.importers.common import (
    ImporterError,
    clamp_int,
    clean_rules,
    load,
    require_https,
    safe_error,
    save,
)
from app.ingestion.tenable_sc import host_ips_in, route_by_ip
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.prioritization import feed_http
from app.settings_store import get_secret

SOURCE = "tenable_io"
PRODUCT = "Tenable.io"
SETTINGS_KEY = "importer_tenable_io"
RULE_FIELDS = ("scan_name", "folder", "ip_range")
OVERLAP = timedelta(hours=1)
EXPORT_POLLS = 120

DEFAULTS = {
    "base_url": "https://cloud.tenable.com",
    "verify_tls": True,
    "enabled": False,
    "interval_hours": 6,
    "first_sync_days": 14,
    "default_lob_id": "",
    "rules": [],
}


def get_settings(db: Session) -> dict:
    cfg = load(db, SETTINGS_KEY, DEFAULTS)
    cfg["base_url"] = str(cfg["base_url"] or DEFAULTS["base_url"]).strip().rstrip("/")
    cfg["verify_tls"], cfg["enabled"] = bool(cfg["verify_tls"]), bool(cfg["enabled"])
    cfg["interval_hours"] = clamp_int(cfg["interval_hours"], 1, 168, 6)
    cfg["first_sync_days"] = clamp_int(cfg["first_sync_days"], 1, 365, 14)
    cfg["default_lob_id"] = str(cfg["default_lob_id"] or "")
    try:
        cfg["rules"] = clean_rules(cfg["rules"], RULE_FIELDS)
    except ImporterError:
        cfg["rules"] = []
    return cfg


def set_settings(db: Session, values: dict) -> dict:
    cfg = get_settings(db)
    cfg.update({k: v for k, v in values.items() if k in DEFAULTS and v is not None})
    cfg["base_url"] = require_https(cfg["base_url"], PRODUCT) or DEFAULTS["base_url"]
    cfg["rules"] = clean_rules(cfg["rules"], RULE_FIELDS)
    save(db, SETTINGS_KEY, cfg)
    return get_settings(db)


def _client(db: Session) -> httpx.Client:
    cfg = get_settings(db)
    access, secret = get_secret(db, "tenable_io_access_key"), get_secret(db, "tenable_io_secret_key")
    if not access or not secret:
        raise ImporterError("Set the Tenable.io access key and secret key first.")
    return httpx.Client(base_url=cfg["base_url"], verify=cfg["verify_tls"], timeout=httpx.Timeout(60.0, read=600.0),
                        headers={"X-ApiKeys": f"accessKey={access};secretKey={secret}", "Accept": "application/json"})


def _call(client: httpx.Client, method: str, path: str, **kwargs) -> httpx.Response:
    return feed_http.request(client, method, path, attempts=4, passthrough=(), base_delay=3.0, **kwargs)


def list_scans(client: httpx.Client, since: datetime) -> tuple[list[dict], dict[str, str]]:
    body = _call(client, "GET", "/scans", params={"last_modification_date": int(since.timestamp())}).json()
    folders = {str(f.get("id")): str(f.get("name") or "") for f in body.get("folders") or []}
    return list(body.get("scans") or []), folders


def list_runs(client: httpx.Client, scan_id) -> list[dict]:
    body = _call(client, "GET", f"/scans/{scan_id}/history", params={"limit": 50}).json()
    return list(body.get("history") or [])


def export_nessus(client: httpx.Client, scan_id, history_id) -> bytes:
    started = _call(client, "POST", f"/scans/{scan_id}/export", params={"history_id": history_id},
                    json={"format": "nessus"}).json()
    file_id = started.get("file")
    if file_id is None:
        raise ImporterError("Tenable.io did not start the export.")
    for attempt in range(EXPORT_POLLS):
        status = _call(client, "GET", f"/scans/{scan_id}/export/{file_id}/status").json().get("status")
        if str(status).lower() == "ready":
            return _call(client, "GET", f"/scans/{scan_id}/export/{file_id}/download").content
        if str(status).lower() in ("error", "cancelled"):
            raise ImporterError(f"Tenable.io export {status}.")
        feed_http._sleep(min(30.0, 2.0 + attempt))
    raise ImporterError("Tenable.io export did not finish in time.")


def _run_end(run: dict) -> datetime | None:
    for key in ("time_end", "last_modification_date", "time_start"):
        try:
            value = int(run.get(key) or 0)
        except (TypeError, ValueError):
            continue
        if value:
            return datetime.fromtimestamp(value, tz=timezone.utc)
    return None


def _route(scan: dict, folders: dict, cfg: dict, valid: set[str]) -> str | None:
    name = str(scan.get("name") or "").lower()
    folder = folders.get(str(scan.get("folder_id")), "").lower()
    for rule in cfg["rules"]:
        if rule["lob_id"] not in valid:
            continue
        if rule["field"] == "scan_name" and rule["value"].lower() in name:
            return rule["lob_id"]
        if rule["field"] == "folder" and rule["value"].lower() == folder:
            return rule["lob_id"]
    return None


def sync(db: Session, session_factory=None) -> dict:
    cfg = get_settings(db)

    def body(started: datetime, previous: dict) -> dict:
        lobs = {str(l.id): l.name for l in db.query(LineOfBusiness).all()}
        valid = set(lobs)
        mark = previous.get("watermark")
        since = (datetime.fromisoformat(mark) - OVERLAP) if mark else started - timedelta(days=cfg["first_sync_days"])
        ip_rules = [r for r in cfg["rules"] if r["field"] == "ip_range" and r["lob_id"] in valid]
        imported, skipped, failed = [], [], []
        with _client(db) as client:
            scans, folders = list_scans(client, since)
            for scan in scans:
                name = str(scan.get("name") or f"Scan {scan.get('id')}")
                runs = [r for r in list_runs(client, scan.get("id"))
                        if str(r.get("status") or "").lower() == "completed" and (_run_end(r) or started) >= since]
                for run in sorted(runs, key=lambda r: _run_end(r) or started):
                    ref = f"tio:{scan.get('id')}:{run.get('history_id') or run.get('id')}"
                    if db.query(ScanImport.id).filter(ScanImport.external_ref == ref).first() is not None:
                        continue
                    try:
                        lob_id = _route(scan, folders, cfg, valid)
                        content = None
                        if lob_id is None and ip_rules:
                            content = export_nessus(client, scan.get("id"), run.get("history_id") or run.get("id"))
                            lob_id = route_by_ip(host_ips_in(content), ip_rules)
                        lob_id = lob_id or (cfg["default_lob_id"] if cfg["default_lob_id"] in valid else None)
                        if lob_id is None:
                            skipped.append({"name": name, "reason": "no LOB rule matches"})
                            continue
                        content = content or export_nessus(client, scan.get("id"), run.get("history_id") or run.get("id"))
                        scan_import = intake.ingest_bytes(
                            db, content, source=SOURCE, lob_id=uuid.UUID(lob_id), filename=f"{name}.nessus",
                            file_format="nessus_xml", suffix=".nessus", external_ref=ref,
                            scan_timestamp=_run_end(run), session_factory=session_factory)
                        entry = intake.summary(scan_import, lob=lobs[lob_id])
                        (imported if scan_import.status == "complete" else failed).append(entry)
                    except Exception as exc:  # noqa: BLE001 - one run must not stop the rest
                        db.rollback()
                        failed.append({"name": name, "error": safe_error(exc, PRODUCT)})
        return {"imported": imported, "skipped": skipped, "failed": failed, "since": since.isoformat(),
                "watermark": started.isoformat() if not failed else mark}

    return intake.run_sync(db, SOURCE, PRODUCT, body)


def sync_if_due(db: Session) -> dict | None:
    return sync(db) if intake.is_due(db, SOURCE, get_settings(db)) else None


def check_connection(db: Session) -> tuple[bool, str]:
    try:
        with _client(db) as client:
            scans, folders = list_scans(client, datetime.now(timezone.utc) - timedelta(days=get_settings(db)["first_sync_days"]))
        return True, f"Connected. {len(scans)} scan(s) changed in the lookback window, {len(folders)} folder(s)."
    except Exception as exc:  # noqa: BLE001
        return False, safe_error(exc, PRODUCT)
