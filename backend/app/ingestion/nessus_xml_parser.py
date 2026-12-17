"""Streaming parser for .nessus (XML) scan files.

Scan files are untrusted input (they arrive via file upload), so this uses
defusedxml rather than stdlib xml.etree directly - it forbids DTDs, entity
expansion, and external entity references, guarding against XXE/billion-laughs
style attacks embedded in a malicious or corrupted scan file.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as ET


@dataclass
class ParsedHostFinding:
    host_ip: str | None
    host_fqdn: str | None
    netbios_name: str | None
    plugin_id: str
    plugin_name: str
    severity: int
    cvss_v2_score: float | None
    cvss_v3_score: float | None
    cve_list: list[str]
    description: str | None
    solution: str | None
    plugin_output: str | None
    raw_row: dict
    mac_address: str | None = None
    # Scanner-assigned host identifier (e.g. Tenable.sc "Host ID"), used as a host-identity
    # fallback when a row has no FQDN/NetBIOS/IP - see app/ingestion/pipeline.py::_host_key.
    host_id_ext: str | None = None
    # Nessus Agent UUID (Tenable.sc "Agent ID"): as strong as the host ID for telling hosts apart.
    agent_id: str | None = None
    #: Tenable.sc repository the finding came from: kept on the asset (identifiers["repository"]),
    #: never used to match assets.
    repository: str | None = None
    vpr_score: float | None = None
    exploit_available: bool | None = None
    # Every HostProperties tag of the ReportHost this row came from (.nessus only). Shared
    # by all rows of one host. Drives the host-scan record: scan window, credentialed or
    # not, scanner host UUID, OS - see app/ingestion/asset_identity.py.
    host_properties: dict | None = None
    # True for the single marker row emitted for a host the scan covered but reported no
    # findings on. Records that the host WAS scanned (so its old findings can be closed);
    # never becomes a finding itself.
    host_only: bool = False
    # The scanner's own dates for this finding on this host (Tenable.sc "First Discovered" /
    # "Last Observed", or a connector's equivalent), parsed - None when the source has none.
    # They feed vuln_host_state.first_seen_at / last_seen_at (app/remediation/lifecycle.py).
    first_discovered: datetime | None = None
    last_observed: datetime | None = None


def _text(el: Element, tag: str) -> str | None:
    child = el.find(tag)
    if child is None or child.text is None:
        return None
    stripped = child.text.strip()
    return stripped or None


def _float(el: Element, tag: str) -> float | None:
    val = _text(el, tag)
    if val is None:
        return None
    try:
        return float(val)
    except ValueError:
        return None


def read_policy_name(file_path: str) -> str | None:
    """The <Policy><policyName> of a .nessus file, read without parsing the hosts."""
    try:
        for event, elem in ET.iterparse(file_path, events=("end",)):
            if elem.tag == "policyName":
                return (elem.text or "").strip() or None
            if elem.tag in ("Preferences", "ReportHost"):
                return None
    except ET.ParseError:
        return None
    return None


def parse_nessus_file(file_path: str) -> Iterator[ParsedHostFinding]:
    """Stream-parse a .nessus file, yielding one record per ReportItem.

    Uses iterparse, and each ReportHost is cleared and detached once its items are yielded,
    so memory stays bounded (one host's subtree) however large the file is.
    """
    parents: list[Element] = []
    for event, elem in ET.iterparse(file_path, events=("start", "end")):
        if event == "start":
            if elem.tag == "Report":
                parents.append(elem)
            continue
        if elem.tag != "ReportHost":
            continue

        host_ip: str | None = None
        host_fqdn: str | None = None
        netbios_name: str | None = None
        mac_address: str | None = None

        props = elem.find("HostProperties")
        host_properties: dict = {"report_host_name": elem.get("name")}
        if props is not None:
            for tag_el in props.findall("tag"):
                name = tag_el.get("name")
                value = (tag_el.text or "").strip() or None
                if name and value is not None and len(host_properties) < 400:
                    host_properties[name] = value[:2000]
                if name == "host-ip":
                    host_ip = value or host_ip
                elif name == "host-fqdn":
                    host_fqdn = value or host_fqdn
                elif name == "netbios-name":
                    netbios_name = value or netbios_name
                elif name == "mac-address":
                    mac_address = value or mac_address

        # Fallback: the ReportHost name= attribute is what Nessus actually
        # targeted, used when HostProperties omits all three identity tags.
        if host_ip is None and host_fqdn is None and netbios_name is None:
            host_ip = elem.get("name")

        items = elem.findall("ReportItem")
        if not items:
            yield ParsedHostFinding(
                host_ip=host_ip, host_fqdn=host_fqdn, netbios_name=netbios_name,
                mac_address=mac_address, plugin_id="", plugin_name="", severity=0,
                cvss_v2_score=None, cvss_v3_score=None, cve_list=[], description=None,
                solution=None, plugin_output=None, raw_row={},
                host_properties=host_properties, host_only=True,
            )
        for item in items:
            cve_list = [(c.text or "").strip() for c in item.findall("cve") if c.text]

            yield ParsedHostFinding(
                host_ip=host_ip,
                host_fqdn=host_fqdn,
                netbios_name=netbios_name,
                mac_address=mac_address,
                plugin_id=item.get("pluginID", ""),
                plugin_name=item.get("pluginName", ""),
                severity=int(item.get("severity") or "0"),
                cvss_v2_score=_float(item, "cvss_base_score"),
                cvss_v3_score=_float(item, "cvss3_base_score"),
                cve_list=cve_list,
                description=_text(item, "description"),
                solution=_text(item, "solution"),
                plugin_output=_text(item, "plugin_output"),
                raw_row={
                    "port": item.get("port"),
                    "protocol": item.get("protocol"),
                    "svc_name": item.get("svc_name"),
                    "plugin_family": item.get("pluginFamily"),
                    "risk_factor": _text(item, "risk_factor"),
                },
                host_properties=host_properties,
            )

        # Drop the finished host from the tree entirely (clear() alone leaves an empty
        # element per host on the Report), so memory stays flat across 20,000 hosts.
        elem.clear()
        for parent in parents:
            if len(parent) and parent[0] is elem:
                parent.remove(elem)
