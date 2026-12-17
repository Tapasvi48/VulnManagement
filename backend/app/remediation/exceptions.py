"""Exceptions (SOD): which vulnerabilities an exception covers, and getting exceptions in -
by hand, from a spreadsheet, or from ServiceNow.

Matching
--------
An exception is in force when its status is "approved", valid_from (if set) has passed and
expires_at (if set) has not. Its scope is matched like a compensating control - every field
given must match, any value within a field matches - with two additions:
  * group_keys - specific vulnerabilities (what "Record exception" in the drawer creates);
  * hosts      - IPs / FQDNs / host names; matches if the vulnerability is open on any of them.

Spreadsheet import
------------------
There is one default template (TEMPLATE_FIELDS). Any other register can be imported by
mapping its columns onto those fields; suggest_mapping() pre-fills that mapping from the
header names. Rows upsert on `reference`, so a re-import updates the same exceptions.

ServiceNow
----------
The same field set is mapped onto a ServiceNow table's columns (settings), pulled through
the Table API, and upserted on the same reference - so the first load can come from a
spreadsheet and every later change from ServiceNow without duplicates.
"""

import csv
import io
import logging
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session

from app.models.app_setting import AppSetting
from app.models.host_asset import HostAsset
from app.models.host_scan import VulnHostState
from app.models.risk_context import RiskException
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import controls as controls_mod
from app.settings_store import get_secret, get_setting_json, set_setting
from app.db.lob_scope import unscoped_fn

logger = logging.getLogger(__name__)

STATUSES = ("approved", "pending", "rejected", "withdrawn")

# (field, label, required, help). The order is the template's column order.
TEMPLATE_FIELDS: tuple[tuple[str, str, bool, str], ...] = (
    ("reference", "SOD Reference", True, "Unique id of the exception, e.g. SOD-2026-014 or a ServiceNow number"),
    ("title", "Title", False, "Short description"),
    ("status", "Status", False, "Approved / Pending / Rejected / Withdrawn (default Approved)"),
    ("cves", "CVE IDs", False, "Comma-separated, e.g. CVE-2023-20198, CVE-2023-20273"),
    ("plugin_ids", "Plugin IDs", False, "Nessus plugin IDs, comma-separated"),
    ("name_contains", "Vulnerability Name Contains", False, "Text that appears in the finding name"),
    ("hosts", "Hosts / IPs", False, "IPs, FQDNs or host names, comma-separated"),
    ("node_types", "Node Types", False, "e.g. HSS, STP"),
    ("lobs", "Line of Business", False, "LOB names, comma-separated"),
    ("reason", "Justification", False, "Why the risk is accepted"),
    ("approver", "Approved By", False, ""),
    ("requested_by", "Requested By", False, ""),
    ("approved_at", "Approval Date", False, "YYYY-MM-DD"),
    ("valid_from", "Valid From", False, "YYYY-MM-DD"),
    ("expires_at", "Expiry Date", False, "YYYY-MM-DD - leave blank only for permanent exceptions"),
)
FIELD_KEYS = tuple(f[0] for f in TEMPLATE_FIELDS)
SCOPE_LIST_FIELDS = ("cves", "plugin_ids", "hosts", "node_types", "lobs")

# Header spellings seen in real registers, normalized (lower-case, alphanumerics only).
_ALIASES = {
    "reference": ("sodreference", "sodref", "sod", "sodno", "sodnumber", "reference", "ref", "number",
                  "exceptionid", "exceptionnumber", "riskacceptanceid", "id", "ticket", "ticketno"),
    "title": ("title", "shortdescription", "summary", "subject", "name"),
    "status": ("status", "state", "approvalstatus", "approval"),
    "cves": ("cve", "cves", "cveid", "cveids", "cvelist"),
    "plugin_ids": ("pluginid", "pluginids", "plugin", "nessusplugin", "nessuspluginid"),
    "name_contains": ("vulnerability", "vulnerabilityname", "vulnname", "finding", "findingname", "namecontains"),
    "hosts": ("host", "hosts", "ip", "ips", "ipaddress", "ipaddresses", "hostname", "asset", "assets", "fqdn", "configurationitem", "ci"),
    "node_types": ("nodetype", "nodetypes", "netype", "devicetype", "assettype"),
    "lobs": ("lob", "lineofbusiness", "domain", "businessunit"),
    "reason": ("justification", "reason", "businessjustification", "rationale", "description", "comments"),
    "approver": ("approvedby", "approver", "riskowner", "approvername"),
    "requested_by": ("requestedby", "requester", "raisedby", "openedby"),
    "approved_at": ("approvaldate", "approvedon", "approvedat", "dateapproved"),
    "valid_from": ("validfrom", "startdate", "effectivedate", "from"),
    "expires_at": ("expirydate", "expiry", "expires", "expireson", "enddate", "validto", "validtill", "validuntil", "duedate"),
}


def _norm_header(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def suggest_mapping(columns: list[str]) -> dict[str, str]:
    """{field: column} for every template field a header recognisably names."""
    normalized = {_norm_header(c): c for c in columns if c}
    mapping: dict[str, str] = {}
    for field in FIELD_KEYS:
        label = _norm_header(next(f[1] for f in TEMPLATE_FIELDS if f[0] == field))
        for alias in (label, *_ALIASES.get(field, ())):
            if alias in normalized and normalized[alias] not in mapping.values():
                mapping[field] = normalized[alias]
                break
    return mapping


def read_table(content: bytes, filename: str) -> tuple[list[str], list[dict]]:
    """Headers and rows from a CSV or the first sheet of an XLSX."""
    if filename.lower().endswith((".xlsx", ".xlsm")):
        from openpyxl import load_workbook

        sheet = load_workbook(io.BytesIO(content), read_only=True, data_only=True).worksheets[0]
        rows = list(sheet.iter_rows(values_only=True))
        if not rows:
            return [], []
        headers = [str(h).strip() if h is not None else f"Column {i + 1}" for i, h in enumerate(rows[0])]
        return headers, [
            {h: v for h, v in zip(headers, r)} for r in rows[1:]
            if any(v not in (None, "") for v in r)
        ]
    text = content.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    headers = [h for h in (reader.fieldnames or []) if h is not None]
    return headers, [r for r in reader if any((v or "").strip() for v in r.values() if isinstance(v, str))]


def _split(value) -> list[str]:
    if value is None:
        return []
    return [p.strip() for p in re.split(r"[,;\n|]+", str(value)) if p.strip()]


def _date(value) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    text = str(value).strip()
    for candidate in (text, text[:19], text[:10]):
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d-%b-%Y", "%d %b %Y"):
            try:
                return datetime.strptime(candidate, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    raise ValueError(f"unrecognised date '{text}'")


def _status(value) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return "approved"
    for status in STATUSES:
        if text.startswith(status[:4]):
            return status
    if text in ("accepted", "closed complete", "closed", "active", "yes"):
        return "approved"
    if text in ("cancelled", "canceled", "closed incomplete", "revoked"):
        return "withdrawn"
    return "pending"


def record_from_fields(fields: dict) -> dict:
    """Normalizes one row (already keyed by template field) into exception columns.
    Raises ValueError with a readable reason for a row that cannot be used."""
    reference = str(fields.get("reference") or "").strip()
    if not reference:
        raise ValueError("missing SOD reference")
    scope = {k: _split(fields.get(k)) for k in SCOPE_LIST_FIELDS}
    scope["cves"] = [c.upper() for c in scope["cves"]]
    name = str(fields.get("name_contains") or "").strip()
    if name:
        scope["name_contains"] = name
    scope = {k: v for k, v in scope.items() if v}
    if not scope:
        raise ValueError("does not say what it covers (no CVE, plugin, name, host, node type or LOB)")
    return {
        "reference": reference[:128],
        "title": (str(fields.get("title") or "").strip() or None),
        "status": _status(fields.get("status")),
        "reason": (str(fields.get("reason") or "").strip() or None),
        "approver": (str(fields.get("approver") or "").strip()[:255] or None),
        "requested_by": (str(fields.get("requested_by") or "").strip()[:255] or None),
        "approved_at": _date(fields.get("approved_at")),
        "valid_from": _date(fields.get("valid_from")),
        "expires_at": _date(fields.get("expires_at")),
        "scope": scope,
    }


def upsert(db: Session, record: dict, *, source: str, external_id: str | None = None, raw: dict | None = None) -> str:
    """Creates or updates by reference. Returns "created" / "updated"."""
    existing = db.query(RiskException).filter(RiskException.reference == record["reference"]).one_or_none()
    outcome = "updated" if existing else "created"
    if existing is None:
        existing = RiskException(reference=record["reference"])
        db.add(existing)
    for key, value in record.items():
        setattr(existing, key, value)
    existing.source = source
    if external_id:
        existing.external_id = external_id
    if raw is not None:
        existing.raw = {k: (v.isoformat() if isinstance(v, (date, datetime)) else v) for k, v in raw.items()}
    return outcome


def import_rows(db: Session, rows: list[dict], mapping: dict[str, str], *, source: str = "upload") -> dict:
    """Applies a column mapping ({field: column}) to rows and upserts them."""
    if "reference" not in mapping:
        raise ValueError("Map a column to SOD Reference - it is how exceptions are matched on re-import.")
    result = {"created": 0, "updated": 0, "skipped": 0, "errors": []}
    for index, row in enumerate(rows, start=2):
        fields = {field: row.get(column) for field, column in mapping.items() if column}
        try:
            record = record_from_fields(fields)
        except ValueError as exc:
            result["skipped"] += 1
            if len(result["errors"]) < 50:
                result["errors"].append(f"Row {index}: {exc}")
            continue
        result[upsert(db, record, source=source, raw={k: v for k, v in row.items() if k})] += 1
    db.commit()
    refresh_exception_flags(db)
    return result


def template_xlsx() -> bytes:
    """The default SOD template: headers, one example row, and a sheet explaining each column."""
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    wb = Workbook()
    ws = wb.active
    ws.title = "Exceptions"
    ws.append([f[1] for f in TEMPLATE_FIELDS])
    ws.append(["SOD-2026-001", "Legacy SSL on STP pending vendor patch", "Approved", "CVE-2016-2183",
               "42873", "", "10.0.3.3", "STP", "Core", "Vendor patch due in Q1; signalling firewall in place",
               "CISO", "Core Ops", "2026-11-01", "2026-11-01", "2027-02-28"])
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F2937")
    for i, f in enumerate(TEMPLATE_FIELDS, start=1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = max(14, len(f[1]) + 4)
    guide = wb.create_sheet("How to fill")
    guide.append(["Column", "Required", "What to enter"])
    for _key, label, required, help_text in TEMPLATE_FIELDS:
        guide.append([label, "Yes" if required else "", help_text])
    guide.append([])
    guide.append(["At least one of CVE IDs, Plugin IDs, Vulnerability Name Contains, Hosts / IPs, "
                  "Node Types or Line of Business must be filled. Every filled column must match."])
    for cell in guide[1]:
        cell.font = Font(bold=True)
    guide.column_dimensions["A"].width = 30
    guide.column_dimensions["C"].width = 90
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


# --- matching ---------------------------------------------------------------------------


def is_in_force(exc: RiskException, now: datetime) -> bool:
    return (
        exc.status == "approved"
        and (exc.valid_from is None or exc.valid_from <= now)
        and (exc.expires_at is None or exc.expires_at > now)
    )


@dataclass
class _Facts:
    facts: controls_mod.FindingFacts
    group_key: str
    hosts: set[str]


class ExceptionIndex:
    """In-force exceptions, loaded once, with a per-vulnerability lookup."""

    def __init__(self, db: Session, now: datetime | None = None):
        from app.prioritization.telecom_catalog import TelecomCatalog
        from app.settings_store import get_telecom_profile

        self.now = now or datetime.now(timezone.utc)
        self.exceptions = [e for e in db.query(RiskException).all() if is_in_force(e, self.now)]
        self.catalog = TelecomCatalog(get_telecom_profile(db)) if self.exceptions else None
        self._hosts: dict[str, set[str]] = {}
        if any((e.scope or {}).get("hosts") for e in self.exceptions):
            for key, ip, fqdn, name in (
                db.query(VulnHostState.group_key, HostAsset.host_ip, HostAsset.host_fqdn, HostAsset.netbios_name)
                .join(HostAsset, HostAsset.id == VulnHostState.host_asset_id)
                .filter(VulnHostState.status == "open")
                .all()
            ):
                self._hosts.setdefault(key, set()).update(v.lower() for v in (ip, fqdn, name) if v)

        # Each exception's scope split and normalised once (it was redone per vulnerability):
        # (exception, group keys, hosts, the remaining scope normalised, its CVE set, its LOB set).
        self._prepared = []
        for exc in self.exceptions:
            scope = dict(exc.scope or {})
            keys = scope.pop("group_keys", None)
            hosts = {h.lower() for h in scope.pop("hosts", None) or []}
            rest = controls_mod.normalize_scope(scope)
            if scope and not rest:
                continue  # a scope with nothing usable in it matches nothing (as control_matches says)
            self._prepared.append((
                exc, set(keys) if keys else None, hosts, rest,
                set(rest["cves"]) if "cves" in rest else None,
                {v.lower() for v in rest["lobs"]} if "lobs" in rest else None,
            ))

    def for_group(self, group: VulnerabilityGroup) -> RiskException | None:
        """The first in-force exception covering `group` (anything with group_key, node_type,
        lob, cve_list and vulnerability_name - an ORM row or a plain result row)."""
        if not self.exceptions:
            return None
        facts = None
        group_cves = None
        for exc, keys, hosts, rest, cves, lobs in self._prepared:
            if keys and group.group_key not in keys:
                continue
            if hosts and not (hosts & self._hosts.get(group.group_key, set())):
                continue
            if not (keys or hosts or rest):
                continue
            if rest:
                # Cheap rejections first (the same tests control_matches makes).
                if cves is not None:
                    if group_cves is None:
                        group_cves = {c.upper() for c in group.cve_list or []}
                    if not (cves & group_cves):
                        continue
                if lobs is not None and (group.lob or "").lower() not in lobs:
                    continue
                if facts is None:
                    facts = controls_mod.FindingFacts(
                        node_types={group.node_type} if group.node_type else set(),
                        lobs={group.lob} if group.lob else set(),
                        cves=set(group.cve_list or []),
                        plugin_ids=set(),
                        vulnerability_name=group.vulnerability_name,
                    )
                if not controls_mod.control_matches(rest, facts, self.catalog):
                    continue
            return exc
        return None


# --- ServiceNow --------------------------------------------------------------------------

SNOW_SETTINGS_KEY = "servicenow_settings"
SNOW_STATE_KEY = "servicenow_sync_state"

DEFAULT_SNOW = {
    "instance_url": "",
    "username": "",
    "table": "",
    "query": "",
    # {template field: ServiceNow column}; reference is required.
    "field_map": {"reference": "number", "title": "short_description", "status": "state",
                  "reason": "justification", "approver": "approved_by", "expires_at": "expiry_date"},
    "interval_hours": 24,
    # Runs in between read only records changed since the last complete run (sys_updated_on);
    # a full read every full_sync_days catches anything the change filter could miss.
    "full_sync_days": 7,
    "enabled": False,
}

# ServiceNow reads a sys_updated_on value in the API user's own time zone, which this side
# does not know; a day of overlap covers every zone, and re-reading a record is harmless.
_SNOW_OVERLAP = timedelta(days=1)


def get_snow_settings(db: Session) -> dict:
    row = db.get(AppSetting, SNOW_SETTINGS_KEY)
    stored = dict(row.value) if row is not None and row.value else {}
    merged = {**DEFAULT_SNOW, **{k: v for k, v in stored.items() if k in DEFAULT_SNOW}}
    merged["field_map"] = {k: v for k, v in (merged.get("field_map") or {}).items() if k in FIELD_KEYS and v}
    try:
        merged["interval_hours"] = max(1, min(168, int(merged["interval_hours"])))
    except (TypeError, ValueError):
        merged["interval_hours"] = 24
    merged["instance_url"] = str(merged["instance_url"] or "").strip().rstrip("/")
    return merged


def set_snow_settings(db: Session, values: dict) -> None:
    current = get_snow_settings(db)
    current.update({k: v for k, v in values.items() if k in DEFAULT_SNOW and v is not None})
    if current["instance_url"] and not current["instance_url"].lower().startswith("https://"):
        raise ValueError("ServiceNow instance URL must start with https://")
    set_setting(db, SNOW_SETTINGS_KEY, current)


def _snow_client(db: Session) -> tuple[httpx.Client, dict]:
    cfg = get_snow_settings(db)
    password = get_secret(db, "servicenow_password")
    if not (cfg["instance_url"] and cfg["username"] and password and cfg["table"]):
        raise ValueError("ServiceNow instance, user, password and table must all be set.")
    if "reference" not in cfg["field_map"]:
        raise ValueError("Map a ServiceNow column to SOD Reference.")
    client = httpx.Client(base_url=cfg["instance_url"], auth=(cfg["username"], password), timeout=60.0,
                          headers={"Accept": "application/json"})
    return client, cfg


def _snow_error(exc: Exception) -> str:
    if isinstance(exc, ValueError):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        hint = {401: "user or password rejected", 403: "user lacks read access to the table",
                404: "table not found"}.get(exc.response.status_code, "")
        return f"HTTP {exc.response.status_code}" + (f" - {hint}" if hint else "")
    if isinstance(exc, httpx.HTTPError):
        return f"Could not reach ServiceNow ({type(exc).__name__})"
    return f"Unexpected error ({type(exc).__name__})"


def _snow_page(client: httpx.Client, cfg: dict, offset: int, limit: int,
               changed_since: datetime | None = None) -> list[dict]:
    params = {"sysparm_limit": str(limit), "sysparm_offset": str(offset),
              "sysparm_display_value": "true", "sysparm_exclude_reference_link": "true"}
    query = cfg["query"]
    if changed_since is not None:
        since = f"sys_updated_on>={changed_since:%Y-%m-%d %H:%M:%S}"
        query = f"{query}^{since}" if query else since
    if query:
        params["sysparm_query"] = query
    resp = client.get(f"/api/now/table/{cfg['table']}", params=params)
    resp.raise_for_status()
    return resp.json().get("result") or []


def snow_test(db: Session) -> tuple[bool, str]:
    try:
        client, cfg = _snow_client(db)
        with client:
            rows = _snow_page(client, cfg, 0, 1)
        if rows:
            missing = [c for c in cfg["field_map"].values() if c not in rows[0]]
            if missing:
                return False, f"Connected, but the table has no column(s): {', '.join(missing)}"
            return True, f"Connected. Columns: {', '.join(sorted(rows[0])[:25])}"
        return True, "Connected. The query returned no records."
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        return False, _snow_error(exc)


def _snow_fingerprint(cfg: dict) -> str:
    return f"{cfg['instance_url']}|{cfg['table']}|{cfg['query']}"


def _snow_changed_since(previous: dict, cfg: dict, now: datetime) -> datetime | None:
    """None for a full read: first run, the table/query changed, or the last full read is
    older than full_sync_days. Otherwise the last good watermark less the overlap."""
    watermark, full_at = previous.get("watermark"), previous.get("full_sync_at")
    if not watermark or not full_at or previous.get("query_fingerprint") != _snow_fingerprint(cfg):
        return None
    try:
        watermark, full_at = datetime.fromisoformat(watermark), datetime.fromisoformat(full_at)
    except (TypeError, ValueError):
        return None
    try:
        full_days = max(1, min(90, int(cfg.get("full_sync_days") or 7)))
    except (TypeError, ValueError):
        full_days = 7
    if now - full_at >= timedelta(days=full_days):
        return None
    return (watermark - _SNOW_OVERLAP).astimezone(timezone.utc)


def snow_sync(db: Session, full: bool = False) -> dict:
    """Pulls every record the configured query returns and upserts it. Never raises."""
    started = datetime.now(timezone.utc)
    previous = get_setting_json(db, SNOW_STATE_KEY) or {}
    previous = previous if isinstance(previous, dict) else {}
    try:
        client, cfg = _snow_client(db)
        changed_since = None if full else _snow_changed_since(previous, cfg, started)
        rows: list[dict] = []
        with client:
            offset = 0
            while True:
                page = _snow_page(client, cfg, offset, 500, changed_since)
                rows.extend(page)
                if len(page) < 500 or len(rows) >= 50000:
                    break
                offset += 500
        mapping = cfg["field_map"]
        result = {"created": 0, "updated": 0, "skipped": 0, "errors": []}
        for row in rows:
            fields = {field: row.get(column) for field, column in mapping.items()}
            try:
                record = record_from_fields(fields)
            except ValueError as exc:
                result["skipped"] += 1
                if len(result["errors"]) < 50:
                    result["errors"].append(f"{row.get(mapping['reference']) or row.get('sys_id')}: {exc}")
                continue
            result[upsert(db, record, source="servicenow", external_id=row.get("sys_id"), raw=row)] += 1
        db.commit()
        refresh_exception_flags(db)
        full = changed_since is None
        state = {"status": "complete", "records": len(rows), **result,
                 "mode": "full" if full else "incremental",
                 # The next run reads changes from this run's start (less the overlap).
                 "watermark": started.isoformat(),
                 "full_sync_at": started.isoformat() if full else previous.get("full_sync_at"),
                 "query_fingerprint": _snow_fingerprint(cfg)}
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        state = {"status": "failed", "error": _snow_error(exc),
                 # A failed run keeps the last good watermark so nothing is skipped.
                 **{k: previous.get(k) for k in ("watermark", "full_sync_at", "query_fingerprint")
                    if previous.get(k)}}
    state.update(started_at=started.isoformat(), finished_at=datetime.now(timezone.utc).isoformat())
    set_setting(db, SNOW_STATE_KEY, state)
    if state["status"] == "failed":
        from app.notifications import teams

        teams.notify_sync_failure(db, "ServiceNow exceptions", state["error"])
    return state


def snow_sync_if_due(db: Session) -> dict | None:
    """Scheduler hook: syncs when enabled and the interval has passed."""
    cfg = get_snow_settings(db)
    if not cfg["enabled"]:
        return None
    row = db.get(AppSetting, SNOW_STATE_KEY)
    last = (row.value or {}).get("finished_at") if row is not None and row.value else None
    if last:
        elapsed = datetime.now(timezone.utc) - datetime.fromisoformat(last)
        if elapsed.total_seconds() < cfg["interval_hours"] * 3600:
            return None
    return snow_sync(db)


# --- denormalised flag on vulnerability_group ---------------------------------------------


@unscoped_fn
def refresh_exception_flags(db: Session, groups: list[VulnerabilityGroup] | None = None,
                            index: "ExceptionIndex | None" = None, commit: bool = True) -> int:
    """Writes the in-force exception (reference + expiry) onto each vulnerability it covers,
    and clears it where none applies any more. Lists, tab counts and the dashboard read the
    columns, so accepted risk is left out of "prioritized" and SLA breaches in SQL.

    `groups` None = every vulnerability (after an exception was added, edited, imported,
    synced or deleted). Returns how many rows changed.

    The whole-estate pass reads only the columns the matching needs (a lakh of full rows,
    score breakdowns and all, took about a minute and a GB of memory) and writes only the
    rows whose flag moved, in one batched UPDATE; with no exception in force it is a single
    UPDATE that clears whatever is still set."""
    index = index or ExceptionIndex(db)
    if groups is not None:
        changed = 0
        for group in groups:
            exc = index.for_group(group)
            ref = exc.reference if exc is not None else None
            until = exc.expires_at if exc is not None else None
            if group.exception_ref != ref or group.exception_expires_at != until:
                group.exception_ref = ref
                group.exception_expires_at = until
                changed += 1
        if commit:
            db.commit()
        return changed

    from sqlalchemy import bindparam, or_, select, update

    G = VulnerabilityGroup
    table = G.__table__
    if not index.exceptions:
        changed = db.execute(
            update(table).where(or_(table.c.exception_ref.isnot(None), table.c.exception_expires_at.isnot(None)))
            .values(exception_ref=None, exception_expires_at=None)
        ).rowcount or 0
    else:
        writes: list[dict] = []
        rows = db.execute(
            select(G.id, G.group_key, G.node_type, G.lob, G.cve_list, G.vulnerability_name,
                   G.exception_ref, G.exception_expires_at).execution_options(yield_per=5000)
        )
        for row in rows:
            exc = index.for_group(row)
            ref = exc.reference if exc is not None else None
            until = exc.expires_at if exc is not None else None
            if row.exception_ref != ref or row.exception_expires_at != until:
                writes.append({"_id": row.id, "_ref": ref, "_until": until})
        stmt = update(table).where(table.c.id == bindparam("_id")).values(
            exception_ref=bindparam("_ref"), exception_expires_at=bindparam("_until"))
        for i in range(0, len(writes), 5000):
            db.execute(stmt, writes[i:i + 5000])
        changed = len(writes)
    # Rows this session already holds re-read the flag on next access (the UPDATEs bypass
    # the identity map).
    for obj in list(db.identity_map.values()):
        if isinstance(obj, VulnerabilityGroup):
            db.expire(obj, ["exception_ref", "exception_expires_at"])
    if commit:
        db.commit()
    return changed


def covered_counts(db: Session, now: datetime | None = None) -> dict[str, int]:
    """Open vulnerabilities each in-force exception covers, by reference - read from the
    flag refresh_exception_flags keeps on every vulnerability (the same flag the lists,
    counts and deadline states read), as one aggregate."""
    from sqlalchemy import func, or_

    from app.models.solution_status import RESOLVED

    now = now or datetime.now(timezone.utc)
    G = VulnerabilityGroup
    return dict(
        db.query(G.exception_ref, func.count(G.id))
        .filter(G.exception_ref.isnot(None), G.solution_status != RESOLVED,
                or_(G.exception_expires_at.is_(None), G.exception_expires_at > now))
        .group_by(G.exception_ref)
        .all()
    )
