"""Generic scanner import: any CSV or JSON findings export, through a column mapping.

A mapping names, for each canonical field, the column (CSV) or the dot path (JSON, e.g.
"asset.ip" or "vuln.cves") that holds it:

    ip, fqdn, hostname, mac, os        - the host (at least one of ip / fqdn / hostname per row)
    name (required), plugin_id, severity, cves, cvss_v2, cvss_v3, port, protocol,
    description, solution, output, exploit_available

severity accepts 0-4, the words critical / high / medium / low / info (and their usual
synonyms), a CVSS-like 0-10 number when `severity_scale` is "cvss", or any text through
`severity_map` ({"P1": 4, "P2": 3, ...}). JSON input is a list of records, or an object whose
`records_path` (dot path) holds that list. Without a mapping, common column names are guessed.
Saved mappings (profiles) live in the importer_generic setting. A generic export may be
filtered, so it never closes anything (it is ingested as a partial result).
"""

from __future__ import annotations

import csv
import io
import json
import re
import uuid

from sqlalchemy.orm import Session

from app.ingestion.importers import intake
from app.ingestion.importers.common import (
    Finding,
    Host,
    ImporterError,
    clean,
    cves_in,
    load,
    save,
    split_hostname,
    to_float,
)

from app.csv_limits import raise_field_limit

raise_field_limit()  # Tenable Plugin Output cells exceed csv's 131072-character default

SOURCE = "generic"
SETTINGS_KEY = "importer_generic"
FIELDS = ("ip", "fqdn", "hostname", "mac", "os", "name", "plugin_id", "severity", "cves", "cvss_v2", "cvss_v3",
          "port", "protocol", "description", "solution", "output", "exploit_available")
GUESSES = {
    "ip": ("ip", "ip address", "ipaddress", "host ip", "asset ip", "ipv4", "address"),
    "fqdn": ("fqdn", "dns name", "dns", "host fqdn"),
    "hostname": ("hostname", "host name", "host", "asset", "asset name", "device", "device name"),
    "mac": ("mac", "mac address"),
    "os": ("os", "operating system"),
    "name": ("name", "title", "vulnerability", "vulnerability name", "vulnerability title", "finding", "issue",
             "plugin name", "check"),
    "plugin_id": ("plugin id", "id", "vulnerability id", "check id", "rule id", "qid"),
    "severity": ("severity", "risk", "risk rating", "priority", "severity level"),
    "cves": ("cve", "cves", "cve id", "cve ids", "cve list"),
    "cvss_v2": ("cvss", "cvss v2", "cvss2", "cvss base score", "cvss v2 base score"),
    "cvss_v3": ("cvss v3", "cvss3", "cvssv3", "cvss v3 base score", "cvss 3"),
    "port": ("port", "service port"),
    "protocol": ("protocol", "proto"),
    "description": ("description", "details", "summary"),
    "solution": ("solution", "remediation", "fix", "recommendation"),
    "output": ("output", "evidence", "proof", "plugin output", "result"),
    "exploit_available": ("exploit available", "exploitable", "exploit"),
}
_WORDS = {"critical": 4, "urgent": 4, "very high": 4, "high": 3, "important": 3, "severe": 3, "serious": 3,
          "medium": 2, "moderate": 2, "warning": 2, "low": 1, "minor": 1, "info": 0, "informational": 0,
          "information": 0, "none": 0, "log": 0}


def get_profiles(db: Session) -> dict:
    cfg = load(db, SETTINGS_KEY, {"profiles": {}})
    return dict(cfg["profiles"] or {})


def save_profile(db: Session, name: str, profile: dict) -> dict:
    name = (name or "").strip()[:80]
    if not name:
        raise ImporterError("A mapping profile needs a name.")
    profiles = get_profiles(db)
    profiles[name] = validate(profile)
    save(db, SETTINGS_KEY, {"profiles": profiles})
    return profiles[name]


def delete_profile(db: Session, name: str) -> None:
    profiles = get_profiles(db)
    profiles.pop(name, None)
    save(db, SETTINGS_KEY, {"profiles": profiles})


def validate(profile: dict | None) -> dict:
    profile = dict(profile or {})
    mapping = {k: str(v).strip() for k, v in (profile.get("mapping") or {}).items() if k in FIELDS and str(v or "").strip()}
    unknown = set((profile.get("mapping") or {})) - set(FIELDS)
    if unknown:
        raise ImporterError(f"Unknown mapping field(s): {', '.join(sorted(unknown))}. Known: {', '.join(FIELDS)}.")
    severity_map = {}
    for key, value in (profile.get("severity_map") or {}).items():
        level = _WORDS.get(str(value).strip().lower()) if not str(value).strip().isdigit() else int(value)
        if level is None or not 0 <= level <= 4:
            raise ImporterError(f"severity_map value for {key!r} must be 0-4 or critical/high/medium/low/info.")
        severity_map[str(key).strip().lower()] = level
    scale = str(profile.get("severity_scale") or "auto").lower()
    if scale not in ("auto", "cvss", "nessus"):
        raise ImporterError("severity_scale must be auto, cvss or nessus.")
    return {"mapping": mapping, "severity_map": severity_map, "severity_scale": scale,
            "records_path": str(profile.get("records_path") or "").strip(),
            "delimiter": str(profile.get("delimiter") or "")[:1]}


def _norm(header: str) -> str:
    return re.sub(r"[\s_\-]+", " ", str(header or "").strip().lower())


def guess_mapping(columns: list[str]) -> dict:
    by_norm = {_norm(c): c for c in columns}
    mapping = {}
    for field, aliases in GUESSES.items():
        for alias in aliases:
            if alias in by_norm and by_norm[alias] not in mapping.values():
                mapping[field] = by_norm[alias]
                break
    return mapping


def _dig(record, path: str):
    value = record
    for part in path.split("."):
        if isinstance(value, dict):
            value = value.get(part)
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def severity_of(value, profile: dict, cvss: float | None) -> int:
    text = clean(value)
    if text is not None:
        mapped = profile["severity_map"].get(text.lower())
        if mapped is not None:
            return mapped
        if text.lower() in _WORDS:
            return _WORDS[text.lower()]
        try:
            number = float(text)
        except ValueError:
            number = None
        if number is not None:
            if profile["severity_scale"] == "nessus" or (profile["severity_scale"] == "auto" and number.is_integer() and number <= 4):
                return max(0, min(4, int(number)))
            return 4 if number >= 9 else 3 if number >= 7 else 2 if number >= 4 else 1 if number > 0 else 0
    if cvss is not None:
        return 4 if cvss >= 9 else 3 if cvss >= 7 else 2 if cvss >= 4 else 1 if cvss > 0 else 0
    return 2


def _bool(value) -> bool | None:
    text = (clean(value) or "").lower()
    if text in ("true", "yes", "y", "1"):
        return True
    if text in ("false", "no", "n", "0"):
        return False
    return None


def records_from(content: bytes, profile: dict) -> tuple[list, list[str]]:
    """(records, the column names / top-level keys seen)."""
    text = content.decode("utf-8-sig", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith(("[", "{")):
        try:
            data = json.loads(stripped)
        except ValueError as exc:
            raise ImporterError("The file looks like JSON but does not parse.") from exc
        if profile["records_path"]:
            data = _dig(data, profile["records_path"])
        elif isinstance(data, dict):
            lists = [v for v in data.values() if isinstance(v, list)]
            data = lists[0] if len(lists) == 1 else None
        if not isinstance(data, list):
            raise ImporterError("No list of records found in the JSON; set records_path.")
        records = [r for r in data if isinstance(r, dict)]
        return records, sorted({k for r in records[:50] for k in r})
    sample = text[:20000]
    delimiter = profile["delimiter"]
    if not delimiter:
        try:
            delimiter = csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
        except csv.Error:
            delimiter = ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    return list(reader), list(reader.fieldnames or [])


def parse(content: bytes, profile: dict | None) -> tuple[list[Host], dict]:
    profile = validate(profile)
    records, columns = records_from(content, profile)
    mapping = profile["mapping"] or guess_mapping(columns)
    if "name" not in mapping:
        raise ImporterError(f"Map the vulnerability name column. Columns in the file: {', '.join(columns[:30])}.")
    if not any(k in mapping for k in ("ip", "fqdn", "hostname")):
        raise ImporterError("Map at least one host column (ip, fqdn or hostname).")
    hosts: dict[tuple, Host] = {}
    stats = {"rows": len(records), "skipped_rows": 0, "mapping": mapping}
    for record in records:
        def get(field):
            path = mapping.get(field)
            if not path:
                return None
            value = record.get(path) if path in record else _dig(record, path)
            if isinstance(value, list):
                return ",".join(str(v) for v in value)
            return value

        name = clean(get("name"))
        fqdn, netbios = split_hostname(get("fqdn") or get("hostname"))
        ip = clean(get("ip"))
        if not name or not (ip or fqdn or netbios):
            stats["skipped_rows"] += 1
            continue
        key = (ip, fqdn, netbios)
        host = hosts.setdefault(key, Host(ip=ip, fqdn=fqdn, netbios=netbios, mac=clean(get("mac")), os=clean(get("os"))))
        cvss3, cvss2 = to_float(get("cvss_v3")), to_float(get("cvss_v2"))
        plugin = clean(get("plugin_id")) or name
        host.findings.append(Finding(
            plugin_id=f"GEN-{plugin}"[:64], name=name, severity=severity_of(get("severity"), profile, cvss3 or cvss2),
            cves=cves_in(get("cves")), cvss_v2=cvss2, cvss_v3=cvss3, port=clean(get("port")),
            protocol=(clean(get("protocol")) or "").lower() or None, description=clean(get("description")),
            solution=clean(get("solution")), output=clean(get("output")),
            exploit_available=_bool(get("exploit_available")), family="Generic import"))
    return list(hosts.values()), stats


def import_file(db: Session, content: bytes, filename: str, lob_id: uuid.UUID, *, profile: dict | None = None,
                profile_name: str | None = None, session_factory=None, background=None) -> dict:
    if profile_name:
        profile = get_profiles(db).get(profile_name)
        if profile is None:
            raise ImporterError(f"No mapping profile named {profile_name!r}.")
    hosts, stats = parse(content, profile)
    if not hosts:
        raise ImporterError("No row had both a vulnerability name and a host.")
    scan = intake.ingest(db, hosts, session_factory=session_factory, background=background, source=SOURCE, lob_id=lob_id,
                         filename=filename, complete=False)
    return intake.summary(scan, rows=stats["rows"], skipped_rows=stats["skipped_rows"], mapping=stats["mapping"])
