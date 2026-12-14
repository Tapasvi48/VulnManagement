"""Shared pieces of the scanner importers: the canonical host / finding shape, the writers that
turn it into a file the ingestion pipeline already parses, settings / state storage, LOB routing
rules and the HTTP error text shown to an admin.

Canonical files:
  * a complete result (every open finding of every host in it - Qualys host detections, Rapid7
    asset vulnerabilities, a Tenable.io scan) is written as a .nessus XML file, so the pipeline
    records each host as fully scanned and the lifecycle closes what is no longer reported by a
    later result of the same policy (ScanImport.policy_name);
  * a partial export (a CSV report, a filtered XML report, a generic file) is written as a
    Tenable-style CSV, which the pipeline never uses to close anything.

Asset identity: hosts keep the identifiers the pipeline matches on (IP, FQDN, NetBIOS, MAC,
always within the LOB). A scanner's own host id is kept as a plain host property
(e.g. "qualys-host-id") and never as a scanner UUID tag: a host scanned by two products must
not be split into two assets because the products number it differently.
"""

from __future__ import annotations

import csv
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

import httpx
from sqlalchemy.orm import Session

from app.models.app_setting import AppSetting
from app.settings_store import set_setting

from app.csv_limits import raise_field_limit

raise_field_limit()  # Tenable Plugin Output cells exceed csv's 131072-character default

SEVERITY_NAMES = {0: "None", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
_INVALID_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
RULE_FIELDS_ALL = ("ip_range", "asset_group", "tag", "site", "scan_name", "folder")


class ImporterError(Exception):
    """A failure whose message is safe to show an admin (no URL, no credential)."""


@dataclass
class Finding:
    plugin_id: str
    name: str
    severity: int  # 0 info .. 4 critical (Nessus scale)
    cves: list[str] = field(default_factory=list)
    cvss_v2: float | None = None
    cvss_v3: float | None = None
    port: str | None = None
    protocol: str | None = None
    service: str | None = None
    family: str | None = None
    description: str | None = None
    solution: str | None = None
    output: str | None = None
    exploit_available: bool | None = None


@dataclass
class Host:
    ip: str | None = None
    fqdn: str | None = None
    netbios: str | None = None
    mac: str | None = None
    os: str | None = None
    scanner_id: tuple[str, str] | None = None  # (property name, value), e.g. ("qualys-host-id", "123")
    start: datetime | None = None
    end: datetime | None = None
    credentialed: bool | None = None
    findings: list[Finding] = field(default_factory=list)

    @property
    def label(self) -> str:
        return self.ip or self.fqdn or self.netbios or (self.scanner_id[1] if self.scanner_id else "unknown")


# --- small value helpers ------------------------------------------------------------------------


def clean(value) -> str | None:
    if value is None:
        return None
    text = _INVALID_XML.sub("", str(value)).strip()
    return text or None


def to_float(value) -> float | None:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if 0.0 <= number <= 10.0 else None


def cves_in(*values) -> list[str]:
    seen: list[str] = []
    for value in values:
        if value is None:
            continue
        items = value if isinstance(value, (list, tuple, set)) else [value]
        for item in items:
            for match in _CVE.findall(str(item)):
                cve = match.upper()
                if cve not in seen:
                    seen.append(cve)
    return seen


def split_hostname(name: str | None) -> tuple[str | None, str | None]:
    """(fqdn, netbios) from one host name: dotted names are FQDNs, bare names NetBIOS-style."""
    name = clean(name)
    if not name:
        return None, None
    try:
        ipaddress.ip_address(name)
        return None, None  # an IP reported as a name is not a name
    except ValueError:
        pass
    return (name.lower(), None) if "." in name else (None, name.upper())


def parse_time(value) -> datetime | None:
    text = clean(value)
    if not text:
        return None
    try:
        if text.isdigit():
            number = int(text)
            return datetime.fromtimestamp(number / 1000 if number > 10**11 else number, tz=timezone.utc)
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, OverflowError, OSError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# --- canonical writers ----------------------------------------------------------------------------


def _tag(name: str, value) -> str:
    value = clean(value)
    return f'<tag name={quoteattr(name)}>{escape(value)}</tag>' if value else ""


def write_nessus(path: Path, hosts: list[Host], *, report_name: str, policy_name: str) -> int:
    """Writes `hosts` as a .nessus v2 file; returns the number of findings written."""
    count = 0
    with open(path, "w", encoding="utf-8") as out:
        out.write('<?xml version="1.0" ?>\n<NessusClientData_v2>\n<Policy><policyName>')
        out.write(escape(clean(policy_name) or "imported"))
        out.write("</policyName></Policy>\n")
        out.write(f"<Report name={quoteattr(clean(report_name) or 'import')}>\n")
        for host in hosts:
            out.write(f"<ReportHost name={quoteattr(clean(host.label) or 'unknown')}><HostProperties>")
            out.write(_tag("host-ip", host.ip) + _tag("host-fqdn", host.fqdn) + _tag("netbios-name", host.netbios)
                      + _tag("mac-address", host.mac) + _tag("operating-system", host.os))
            if host.scanner_id:
                out.write(_tag(host.scanner_id[0], host.scanner_id[1]))
            for name, moment in (("HOST_START_TIMESTAMP", host.start), ("HOST_END_TIMESTAMP", host.end)):
                if moment is not None:
                    out.write(_tag(name, str(int(moment.timestamp()))))
            if host.credentialed is not None:
                out.write(_tag("Credentialed_Scan", "true" if host.credentialed else "false"))
            out.write("</HostProperties>\n")
            for f in host.findings:
                attrs = {
                    "port": clean(f.port) or "0", "svc_name": clean(f.service) or "general",
                    "protocol": clean(f.protocol) or "tcp", "severity": str(max(0, min(4, int(f.severity)))),
                    "pluginID": (clean(f.plugin_id) or "unknown")[:64], "pluginName": clean(f.name) or clean(f.plugin_id) or "unknown",
                    "pluginFamily": clean(f.family) or "Imported",
                }
                out.write("<ReportItem " + " ".join(f"{k}={quoteattr(v)}" for k, v in attrs.items()) + ">")
                out.write(f"<risk_factor>{SEVERITY_NAMES[int(attrs['severity'])]}</risk_factor>")
                for tag, value in (("description", f.description), ("solution", f.solution), ("plugin_output", f.output)):
                    value = clean(value)
                    if value:
                        out.write(f"<{tag}>{escape(value[:60000])}</{tag}>")
                if f.cvss_v2 is not None:
                    out.write(f"<cvss_base_score>{f.cvss_v2}</cvss_base_score>")
                if f.cvss_v3 is not None:
                    out.write(f"<cvss3_base_score>{f.cvss_v3}</cvss3_base_score>")
                if f.exploit_available is not None:
                    out.write(f"<exploit_available>{'true' if f.exploit_available else 'false'}</exploit_available>")
                for cve in f.cves:
                    out.write(f"<cve>{escape(cve)}</cve>")
                out.write("</ReportItem>\n")
                count += 1
            out.write("</ReportHost>\n")
        out.write("</Report>\n</NessusClientData_v2>\n")
    return count


CSV_COLUMNS = ("Plugin ID", "Name", "Severity", "Host", "DNS Name", "NetBIOS Name", "MAC Address", "Protocol",
               "Port", "CVE", "CVSS v2.0 Base Score", "CVSS v3.0 Base Score", "Family", "Description",
               "Solution", "Plugin Output", "Exploit?")


def write_csv(path: Path, hosts: list[Host]) -> int:
    """Writes `hosts` as a Tenable-style CSV export (a partial result); returns the row count."""
    count = 0
    with open(path, "w", newline="", encoding="utf-8") as out:
        writer = csv.writer(out)
        writer.writerow(CSV_COLUMNS)
        for host in hosts:
            for f in host.findings:
                writer.writerow([
                    (clean(f.plugin_id) or "")[:64], clean(f.name) or "", max(0, min(4, int(f.severity))),
                    host.ip or "", host.fqdn or "", host.netbios or "", host.mac or "",
                    clean(f.protocol) or "", clean(f.port) or "", ",".join(f.cves),
                    "" if f.cvss_v2 is None else f.cvss_v2, "" if f.cvss_v3 is None else f.cvss_v3,
                    clean(f.family) or "", clean(f.description) or "", clean(f.solution) or "",
                    (clean(f.output) or "")[:30000],
                    "" if f.exploit_available is None else ("Yes" if f.exploit_available else "No"),
                ])
                count += 1
    return count


# --- settings / state -----------------------------------------------------------------------------


def load(db: Session, key: str, defaults: dict) -> dict:
    row = db.get(AppSetting, key)
    stored = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
    return {**defaults, **{k: v for k, v in stored.items() if k in defaults}}


def save(db: Session, key: str, value: dict) -> None:
    set_setting(db, key, value)


def clamp_int(value, low: int, high: int, default: int) -> int:
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def clean_rules(rules, fields: tuple[str, ...]) -> list[dict]:
    out = []
    for rule in rules or []:
        if not isinstance(rule, dict) or rule.get("field") not in fields:
            continue
        value = str(rule.get("value") or "").strip()
        lob_id = str(rule.get("lob_id") or "").strip()
        if value and lob_id:
            if rule["field"] == "ip_range":
                networks(value)  # raises ImporterError on a bad range
            out.append({"field": rule["field"], "value": value, "lob_id": lob_id})
    return out


def networks(value: str) -> list:
    """"10.0.0.0/16, 10.1.0.1-10.1.0.50" -> ip_network objects."""
    nets = []
    for part in (p.strip() for p in str(value).split(",")):
        if not part:
            continue
        try:
            if "-" in part:
                first, last = (ipaddress.ip_address(x.strip()) for x in part.split("-", 1))
                nets.extend(ipaddress.summarize_address_range(first, last))
            else:
                nets.append(ipaddress.ip_network(part, strict=False))
        except (ValueError, TypeError) as exc:
            raise ImporterError(f"Not an IP range: {part}") from exc
    return nets


def ip_ranges(value: str) -> list[tuple[str, str]]:
    """(first, last) address pairs for APIs that take ranges rather than CIDR blocks."""
    return [(str(n.network_address), str(n.broadcast_address if n.num_addresses > 1 else n.network_address))
            for n in networks(value)]


def lob_for_ip(ip: str | None, rules: list[dict]) -> str | None:
    if not ip:
        return None
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for rule in rules:
        if rule["field"] == "ip_range" and any(address in net for net in networks(rule["value"])):
            return rule["lob_id"]
    return None


def safe_error(exc: BaseException, product: str) -> str:
    if isinstance(exc, ImporterError):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        hint = {401: "credentials rejected", 403: "the API user lacks permission",
                404: "endpoint not found - check the URL", 409: "API concurrency or rate limit reached",
                429: "rate limited"}.get(code, "server error" if code >= 500 else "")
        return f"{product}: HTTP {code}" + (f" - {hint}" if hint else "")
    if isinstance(exc, httpx.ConnectError):
        return f"Could not connect to {product} (check the URL and that this server can reach it)"
    if isinstance(exc, httpx.HTTPError):
        return f"Could not reach {product} ({type(exc).__name__})"
    return f"{product}: unexpected error ({type(exc).__name__})"


def require_https(url: str, product: str) -> str:
    url = str(url or "").strip().rstrip("/")
    if url and not url.lower().startswith("https://"):
        raise ImporterError(f"{product} URL must start with https://")
    return url
