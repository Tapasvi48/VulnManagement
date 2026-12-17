"""The scan / inventory upload flow the console drives: preview (header row, columns, first 5
rows) for CSV and Excel, a per-column mapping that the import honours, parse errors that name
the problem, job progress, scan-only uploads listing their vulnerabilities (hosts become
"not in inventory" assets an inventory later enriches), saved mappings and the notification
when an import finishes."""

import io
import json

import pytest
from openpyxl import Workbook
from sqlalchemy.orm import sessionmaker

import app.prioritization.pipeline as prio
from app.ingestion import jobs
from app.models.finding import RawFinding
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport


@pytest.fixture()
def env(db, tmp_path, monkeypatch):
    from app.api.routes import inventory as inventory_routes
    from app.api.routes import scans as scan_routes
    from app.config import settings

    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: True)
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    monkeypatch.setattr(scan_routes, "SessionLocal", lambda: factory())
    monkeypatch.setattr(inventory_routes, "SessionLocal", lambda: factory())
    lob = LineOfBusiness(name="Packet Core")
    db.add(lob)
    db.commit()
    return {"lob": lob}


SCAN_ROWS = [
    ("10.20.0.1", "mme01.core.example", "OpenSSH < 9.6 multiple vulnerabilities", "High", "CVE-2023-48795", "22", "Upgrade OpenSSH"),
    ("10.20.0.1", "mme01.core.example", "TLS 1.0 enabled", "Medium", "", "443", "Disable TLS 1.0"),
    ("10.20.0.2", "sgw01.core.example", "OpenSSH < 9.6 multiple vulnerabilities", "High", "CVE-2023-48795", "22", "Upgrade OpenSSH"),
    ("10.20.0.3", "", "SNMP default community", "Critical", "CVE-1999-0517", "161", "Change the community"),
    ("10.20.0.4", "pgw01.core.example", "Apache httpd outdated", "Critical", "CVE-2021-41773", "80", "Upgrade httpd"),
    ("10.20.0.5", "hss01.core.example", "Weak SSH MACs", "Low", "", "22", "Remove weak MACs"),
    ("10.20.0.6", "pcrf01.core.example", "Telnet enabled", "High", "", "23", "Disable telnet"),
]
ODD_HEADERS = ["Asset Address", "Device", "Finding Title", "Sev", "Vuln Refs", "Svc Port", "Fix"]
ODD_MAPPING = {"Asset Address": "host", "Device": "fqdn", "Finding Title": "plugin_name", "Sev": "severity_num",
               "Vuln Refs": "cve", "Svc Port": "port", "Fix": "solution"}


def _csv(headers, rows, title_lines=()) -> bytes:
    out = io.StringIO()
    for line in title_lines:
        out.write(line + "\n")
    out.write(",".join(headers) + "\n")
    for row in rows:
        out.write(",".join(f'"{c}"' if "," in c else c for c in row) + "\n")
    return out.getvalue().encode()


def _xlsx(headers, rows, *, sheet="Findings", title=None, extra_sheet=True) -> bytes:
    wb = Workbook()
    ws = wb.active
    if extra_sheet:
        ws.title = "Summary"
        ws.append(["Quarterly scan report"])
        ws.append(["Generated", "2026-12-01"])
        ws = wb.create_sheet(sheet)
    else:
        ws.title = sheet
    if title:
        ws.append([title])
    ws.append(list(headers))
    for row in rows:
        ws.append(list(row))
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _upload_scan(client, lob, name, content, **form):
    data = {"lob_id": str(lob.id), **{k: (json.dumps(v) if isinstance(v, dict) else str(v)) for k, v in form.items()}}
    return client.post("/api/scans/upload", data=data, files={"file": (name, content)})


# --- preview ----------------------------------------------------------------------------------


def test_preview_csv_finds_the_header_below_a_title_and_returns_five_rows(client, env):
    content = _csv(["Plugin ID", "Name", "Host", "Risk", "CVE", "Port"],
                   [(str(1000 + i), r[2], r[0], r[3], r[4], r[5]) for i, r in enumerate(SCAN_ROWS)],
                   title_lines=("Tenable.sc vulnerability export", ""))
    r = client.post("/api/imports/preview", files={"file": ("export.csv", content)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["format"] == "csv" and body["header_row"] == 3  # below the title and a blank line
    assert body["columns"] == ["Plugin ID", "Name", "Host", "Risk", "CVE", "Port"]
    assert len(body["rows"]) == 5 and body["rows"][0][:3] == ["1000", SCAN_ROWS[0][2], "10.20.0.1"]
    assert body["total_rows"] == len(SCAN_ROWS)
    assert body["kind"] == "scan" and body["kind_guess"] == "scan"
    assert body["scan"]["mapping"] == {"Plugin ID": "plugin_id", "Name": "plugin_name", "Host": "host", "Risk": "risk",
                                       "CVE": "cve", "Port": "port"}
    assert body["scan"]["problems"] == []
    assert {f["key"] for f in body["scan"]["fields"]} >= {"host", "fqdn", "plugin_id", "plugin_name", "cve", "severity_num",
                                                          "cvss_v3_score", "port", "protocol", "solution", "first_discovered"}


def test_preview_xlsx_picks_the_data_sheet_and_header_row(client, env):
    content = _xlsx(["Plugin ID", "Plugin Name", "IP Address", "Severity", "CVE"],
                    [(str(2000 + i), r[2], r[0], r[3], r[4]) for i, r in enumerate(SCAN_ROWS)],
                    title="Findings for Packet Core")
    body = client.post("/api/imports/preview", files={"file": ("scan.xlsx", content)}).json()
    assert body["format"] == "xlsx" and body["sheets"] == ["Summary", "Findings"] and body["sheet"] == "Findings"
    assert body["header_row"] == 2 and body["columns"] == ["Plugin ID", "Plugin Name", "IP Address", "Severity", "CVE"]
    assert len(body["rows"]) == 5 and body["rows"][4] == ["2004", "Apache httpd outdated", "10.20.0.4", "Critical", "CVE-2021-41773"]
    assert body["total_rows"] == len(SCAN_ROWS) and body["kind"] == "scan"
    # The user can point at another sheet / header row.
    other = client.post("/api/imports/preview", files={"file": ("scan.xlsx", content)},
                        data={"sheet": "Summary", "header_row": "2"}).json()
    assert other["sheet"] == "Summary" and other["columns"] == ["Generated", "2026-12-01"]


def test_preview_inventory_guesses_kind_and_host_identifier(client, env):
    content = _csv(["Hostname", "Mgmt IP", "Node Type", "Owner Email", "Vendor"],
                   [("mme01.core.example", "10.20.0.1", "MME", "core-ops@example.net", "Ericsson")])
    body = client.post("/api/imports/preview", files={"file": ("cmdb.csv", content)}).json()
    assert body["kind"] == "inventory"
    assert body["inventory"]["mapping"] == {"Hostname": "host_id:fqdn", "Node Type": "node_type", "Owner Email": "owner",
                                            "Vendor": "oem"}
    assert body["inventory"]["problems"] == []
    keys = {f["key"] for f in body["inventory"]["fields"]}
    assert {"host_id:fqdn", "host_id:ip", "node_type", "owner", "criticality"} <= keys


# --- parse errors name the problem -------------------------------------------------------------


def test_parse_errors_name_the_problem(client, env):
    lob = env["lob"]
    r = client.post("/api/imports/preview", files={"file": ("old.xls", b"\xd0\xcf\x11\xe0junk")})
    assert r.status_code == 400 and ".xls" in r.json()["detail"]
    r = client.post("/api/imports/preview", files={"file": ("renamed.csv", b"PK\x03\x04" + b"\x00" * 50)})
    assert r.status_code == 400 and "Excel workbook" in r.json()["detail"]
    r = client.post("/api/imports/preview", files={"file": ("broken.xlsx", b"not a zip at all")})
    assert r.status_code == 400 and "not a valid .xlsx" in r.json()["detail"]
    content = _xlsx(ODD_HEADERS, SCAN_ROWS)
    r = client.post("/api/imports/preview", files={"file": ("scan.xlsx", content)}, data={"sheet": "Data"})
    assert r.status_code == 400 and "Sheet 'Data'" in r.json()["detail"] and "Summary, Findings" in r.json()["detail"]

    # Upload with no vulnerability column: refused at once, naming what is missing and what is there.
    r = _upload_scan(client, lob, "hosts.csv", _csv(["Host", "Port", "Owner"], [("10.1.1.1", "22", "ops")]))
    assert r.status_code == 400
    assert "vulnerability name or plugin ID" in r.json()["detail"] and "Host, Port, Owner" in r.json()["detail"]
    # A mapping naming a column the file does not have.
    r = _upload_scan(client, lob, "scan.xlsx", content, mapping={**ODD_MAPPING, "Hostname": "fqdn"})
    assert r.status_code == 400 and "Column 'Hostname' is not in the file" in r.json()["detail"]
    # A field mapped twice.
    r = _upload_scan(client, lob, "scan.xlsx", content, mapping={**ODD_MAPPING, "Fix": "plugin_name"})
    assert r.status_code == 400 and "mapped to two columns" in r.json()["detail"]
    assert client.get("/api/scans").json() == []

    # Rows with no usable host: the job fails and says which rows and why.
    rows = [("", "", r[2], r[3], r[4], r[5], r[6]) for r in SCAN_ROWS[:3]]
    r = _upload_scan(client, lob, "nohosts.xlsx", _xlsx(ODD_HEADERS, rows), mapping=ODD_MAPPING)
    assert r.status_code == 200, r.text
    scan = client.get(f"/api/scans/{r.json()['id']}").json()
    assert scan["status"] == "failed"
    assert "row 4: no host" in scan["error_message"] and "None of the 3 data rows" in scan["error_message"]


# --- mapping override, progress, scan-only listing ------------------------------------------------


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_custom_mapping_is_honoured_and_progress_is_reported(client, db, env, monkeypatch):
    lob = env["lob"]
    seen: list[dict] = []
    real = jobs.Progress.update

    def spy(self, stage, **extra):
        real(self, stage, **extra)
        seen.append(dict(self.scan.progress))

    monkeypatch.setattr(jobs.Progress, "update", spy)
    # "Device" would be ignored by the name guess and "Finding Title" / "Sev" are unknown names:
    # only the mapping makes this file importable. "Fix" is ignored on purpose.
    mapping = {**ODD_MAPPING, "Fix": ""}
    r = _upload_scan(client, lob, "odd.xlsx", _xlsx(ODD_HEADERS, SCAN_ROWS, title="Report"), mapping=mapping)
    assert r.status_code == 200, r.text
    pending = r.json()
    assert pending["status"] == "pending" and pending["progress"]["stage"] == "uploaded"
    assert pending["progress"]["import_options"]["sheet"] == "Findings"
    assert pending["progress"]["import_options"]["header_row"] == 2

    scan = client.get(f"/api/scans/{pending['id']}").json()
    assert scan["status"] == "complete" and scan["finding_count"] == len(SCAN_ROWS)
    assert scan["progress"]["stage"] == "done" and scan["progress"]["percent"] == 100.0
    assert scan["progress"]["rows"] == len(SCAN_ROWS) and scan["progress"]["rows_total"] == len(SCAN_ROWS)
    stages = [p["stage"] for p in seen]
    assert stages[0] == "parsing" and seen[0]["rows_total"] == len(SCAN_ROWS)
    assert {"grouping", "lifecycle", "scoring", "done"} <= set(stages)

    rows = db.query(RawFinding).filter(RawFinding.scan_import_id == pending["id"]).all()
    by_name = {(r.host_ip, r.plugin_name): r for r in rows}
    ssh = by_name[("10.20.0.1", "OpenSSH < 9.6 multiple vulnerabilities")]
    assert ssh.host_fqdn == "mme01.core.example" and ssh.severity == 3 and ssh.cve_list == ["CVE-2023-48795"]
    assert ssh.raw_row["port"] == "22" and ssh.solution is None  # Fix was set to Ignore
    assert by_name[("10.20.0.4", "Apache httpd outdated")].severity == 4


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_scan_only_upload_lists_vulnerabilities_and_inventory_enriches_the_same_hosts(client, db, env):
    lob = env["lob"]
    content = _csv(["Plugin ID", "Name", "Host", "DNS Name", "Risk", "CVE", "Port"],
                   [(str(3000 + i), r[2], r[0], r[1], r[3], r[4], r[5]) for i, r in enumerate(SCAN_ROWS)])
    r = _upload_scan(client, lob, "core.csv", content)
    assert r.status_code == 200, r.text
    assert client.get(f"/api/scans/{r.json()['id']}").json()["status"] == "complete"

    vulns = client.get("/api/vulnerabilities", params={"lob": "Packet Core"}).json()
    names = {v["vulnerability_name"] for v in vulns["items"]}
    assert vulns["total"] == 6 and "SNMP default community" in names and "Telnet enabled" in names
    assert all(v["lob"] == "Packet Core" for v in vulns["items"])
    hosts = client.get("/api/hosts", params={"lob": "Packet Core", "limit": 100}).json()
    assert hosts["total"] == 6 and all(h["in_inventory"] is False for h in hosts["items"])
    before = {h["host_fqdn"] or h["host_ip"]: h["id"] for h in hosts["items"]}

    # The inventory arrives later: matched by host name within the LOB, the same assets get
    # their node type. No new asset for a scanned host, none merged on IP.
    inv = _csv(["Hostname", "Mgmt IP", "Node Type", "Owner Email"],
               [("mme01.core.example", "10.20.0.1", "MME", "core-ops@example.net"),
                ("sgw01.core.example", "10.20.0.2", "SGW", "core-ops@example.net"),
                ("amf09.core.example", "10.20.9.9", "AMF", "5g-ops@example.net")])
    mapping = {"Hostname": "host_id:fqdn", "Mgmt IP": "", "Node Type": "node_type", "Owner Email": "owner"}
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", inv)},
                    data={"mapping": json.dumps(mapping)})
    assert r.status_code == 200, r.text
    assert r.json()["column_mapping"]["host_id_column"] == "Hostname"
    record = client.get(f"/api/inventory/{r.json()['id']}").json()
    assert record["status"] == "complete" and record["matched_count"] == 2 and record["unmatched_count"] == 1

    db.expire_all()
    hosts = client.get("/api/hosts", params={"lob": "Packet Core", "limit": 100}).json()
    by_name = {h["host_fqdn"] or h["host_ip"]: h for h in hosts["items"]}
    assert hosts["total"] == 7  # the six scanned hosts + amf09 (inventory only)
    assert by_name["mme01.core.example"]["id"] == before["mme01.core.example"]
    assert by_name["mme01.core.example"]["node_type"] == "MME" and by_name["mme01.core.example"]["in_inventory"] is True
    assert by_name["10.20.0.3"]["in_inventory"] is False and by_name["amf09.core.example"]["in_inventory"] is True
    # Node type is part of the deduplication key: the OpenSSH finding on the MME and on the
    # SGW are now two vulnerabilities (one per node type); nothing was lost.
    assert client.get("/api/vulnerabilities", params={"lob": "Packet Core"}).json()["total"] == 7

    # The bell: what the import brought in.
    notes = client.get("/api/system/notifications").json()["items"]
    done = [n for n in notes if n["id"].startswith("import:scan:")]
    assert done and done[0]["level"] == "success" and done[0]["title"] == "Scan core.csv imported"
    assert done[0]["detail"].startswith("7 findings, 6 unique vulnerabilities")
    assert any(n["title"] == "Inventory cmdb.csv applied" for n in notes)


def test_inventory_upload_with_a_bad_mapping_is_refused_with_the_reason(client, env):
    lob = env["lob"]
    inv = _csv(["Hostname", "Node Type"], [("mme01.core.example", "MME")])
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", inv)},
                    data={"mapping": json.dumps({"Node Type": "node_type"})})
    assert r.status_code == 400 and "host identifier" in r.json()["detail"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", b"Hostname,Node Type\n")})
    assert r.status_code == 400 and "no data rows" in r.json()["detail"]
    # Without a mapping it waits for one (the classic flow), with the sample rows.
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", inv)})
    assert r.status_code == 200 and r.json()["status"] == "awaiting_mapping" and r.json()["sample_rows"]


def test_mapping_profiles_per_kind(client, env):
    body = {"mapping": ODD_MAPPING, "sheet": "Findings", "header_row": 2}
    assert client.put("/api/imports/profiles/scan/Vendor X export", json=body).status_code == 200
    assert client.put("/api/imports/profiles/inventory/CMDB", json={"mapping": {"Hostname": "host_id:fqdn"}}).status_code == 200
    scan = client.get("/api/imports/profiles", params={"kind": "scan"}).json()["profiles"]
    assert scan == {"Vendor X export": {"mapping": ODD_MAPPING, "sheet": "Findings", "header_row": 2}}
    assert list(client.get("/api/inventory/mapping-profiles").json()["profiles"]) == ["CMDB"]
    assert client.put("/api/imports/profiles/scan/x", json={"mapping": {}}).status_code == 400
    assert client.get("/api/imports/profiles", params={"kind": "other"}).status_code == 404
    assert client.delete("/api/imports/profiles/scan/Vendor X export").status_code == 204
    assert client.get("/api/imports/profiles", params={"kind": "scan"}).json()["profiles"] == {}


def test_hosts_seen_only_in_a_scan_are_assets_of_its_lob(db, env, client):
    """The scan's LOB owns the new assets; the same IP in another LOB stays another asset."""
    lob = env["lob"]
    other = LineOfBusiness(name="RAN")
    db.add(other)
    db.commit()
    content = _csv(["Plugin ID", "Name", "Host", "Risk"], [("1", "Telnet enabled", "10.99.0.1", "High")])
    assert _upload_scan(client, lob, "a.csv", content).status_code == 200
    assert _upload_scan(client, other, "b.csv", content).status_code == 200
    db.expire_all()
    hosts = db.query(HostAsset).filter(HostAsset.host_ip == "10.99.0.1").all()
    assert sorted(h.lob for h in hosts) == ["Packet Core", "RAN"]
    assert {s.status for s in db.query(ScanImport).all()} == {"complete"}


# --- field-first inventory mapping (the seven template fields) ------------------------------------

TEMPLATE_HEADERS = ["Remarks", "Rack", "NE Software", "Managed By", "Mgmt Address", "Circle", "Element Name",
                    "Equipment Maker", "FQDN", "Serial", "Function", "Owner Email"]
TEMPLATE_ROWS = [
    ("spare", "R12", "RHEL 8.6", "Ericsson MS", "10.20.0.1", "Mumbai", "mme01", "Ericsson", "mme01.core.example",
     "SN1", "MME", "ops@example.net"),
    ("", "R13", "SR OS 22.10.R1", "Nokia MS", "10.20.7.7", "Delhi", "PE-ROUTER-07", "Nokia", "", "SN2", "Router",
     "net@example.net"),
]
TEMPLATE_FIELDS = {"ip": "Mgmt Address", "domain_name": "FQDN", "node_type": "Function", "node_name": "Element Name",
                   "oem": "Equipment Maker", "msp": "Managed By", "os_version": "NE Software"}


def test_preview_offers_the_seven_template_fields_with_a_guess(client, env):
    body = client.post("/api/imports/preview", files={"file": ("cmdb.csv", _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS))},
                       data={"kind": "inventory"}).json()
    inv = body["inventory"]
    assert [f["label"] for f in inv["template"]] == ["IP", "Domain name", "Node type", "Node name", "OEM", "MSP",
                                                     "OS / software version"]
    guess = inv["template_mapping"]
    assert guess["node_name"] == "Element Name" and guess["domain_name"] == "FQDN" and guess["ip"] == "Mgmt Address"
    assert guess["oem"] == "Equipment Maker" and guess["node_type"] == "Function" and guess["msp"] == "Managed By"
    assert inv["template_problems"] == []
    # Nothing is said about the columns that are not mapped.
    assert not any("Remarks" in p or "Rack" in p for p in inv["template_problems"])


def test_field_first_inventory_imports_only_the_seven_fields(client, db, env):
    lob = env["lob"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS))},
                    data={"fields": json.dumps(TEMPLATE_FIELDS)})
    assert r.status_code == 200, r.text
    assert r.json()["column_mapping"]["fields"] == TEMPLATE_FIELDS
    record = client.get(f"/api/inventory/{r.json()['id']}").json()
    assert record["status"] == "complete" and record["row_count"] == 2

    db.expire_all()
    mme = db.query(HostAsset).filter(HostAsset.host_fqdn == "mme01.core.example").one()
    assert (mme.host_ip, mme.netbios_name, mme.node_type, mme.oem, mme.support_org, mme.software_version, mme.lob) == (
        "10.20.0.1", "mme01", "MME", "Ericsson", "Ericsson MS", "RHEL 8.6", "Packet Core")
    pe = db.query(HostAsset).filter(HostAsset.netbios_name == "PE-ROUTER-07").one()
    assert pe.software_version == "SR OS 22.10.R1" and pe.host_ip == "10.20.7.7" and pe.host_fqdn is None
    # The other columns (owner, serial, circle, rack, remarks) were not imported anywhere.
    for host in (mme, pe):
        assert host.owner is None
        assert not {"Owner Email", "Serial", "Circle", "Rack", "Remarks"} & set(host.custom_fields or {})
        assert "ops@example.net" not in json.dumps(host.custom_fields)
    records = client.get(f"/api/inventory/{r.json()['id']}/records").json()
    assert all(set(rec["row"]) <= set(TEMPLATE_FIELDS) for rec in records)
    # The asset detail shows the OS / software version.
    detail = client.get(f"/api/hosts/{mme.id}").json()
    assert detail["software_version"] == "RHEL 8.6" and detail["support_org"] == "Ericsson MS"


def test_field_first_mapping_needs_an_identifier_and_real_columns(client, env):
    lob = env["lob"]
    content = _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS)
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", content)},
                    data={"fields": json.dumps({"node_type": "Function", "oem": "Equipment Maker", "ip": ""})})
    assert r.status_code == 400
    assert "Map at least one of IP, Domain name or Node name" in r.json()["detail"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", content)},
                    data={"fields": json.dumps({"node_name": "Hostname"})})
    assert r.status_code == 400 and "Node name: column 'Hostname' is not in the file" in r.json()["detail"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", content)},
                    data={"fields": json.dumps({"node_name": "Element Name", "colour": "Rack"})})
    assert r.status_code == 400 and "'colour' is not an inventory template field" in r.json()["detail"]
    # The preview says the same before anything is uploaded.
    body = client.post("/api/imports/preview", files={"file": ("cmdb.csv", content)},
                       data={"kind": "inventory", "fields": json.dumps({"oem": "Equipment Maker"})}).json()
    assert any("a host needs an identifier" in p for p in body["inventory"]["template_problems"])


def test_field_first_inventory_never_unifies_assets_by_ip_alone(client, db, env):
    """A scanned KVM host and the VM inventoried with the same IP stay two assets; the inventory
    row with only the IP attaches to the one asset of the LOB that has it."""
    lob = env["lob"]
    content = _csv(["Plugin ID", "Name", "Host", "DNS Name", "Risk"],
                   [("1", "Telnet enabled", "10.30.0.5", "kvm05.core.example", "High"),
                    ("2", "SNMP default community", "10.30.0.9", "", "High")])
    assert _upload_scan(client, lob, "kvm.csv", content).status_code == 200
    inv = _csv(["IP", "Node", "Type", "OS"],
               [("10.30.0.5", "vnf-sbc-01", "SBC", "SBC 9.1"),   # same IP as the KVM host, another name
                ("10.30.0.9", "", "Router", "IOS-XE 17.9"),       # IP only: the one asset with it
                ("10.30.0.5", "kvm05", "KVM host", "RHEL 9.2")])  # the KVM host by its short name
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("inv.csv", inv)},
                    data={"fields": json.dumps({"ip": "IP", "node_name": "Node", "node_type": "Type", "os_version": "OS"})})
    assert r.status_code == 200, r.text
    db.expire_all()
    at_ip = db.query(HostAsset).filter(HostAsset.host_ip == "10.30.0.5").all()
    assert sorted(h.node_type for h in at_ip) == ["KVM host", "SBC"]
    kvm = next(h for h in at_ip if h.host_fqdn == "kvm05.core.example")
    assert kvm.scan_count == 1 and kvm.software_version == "RHEL 9.2"
    router = db.query(HostAsset).filter(HostAsset.host_ip == "10.30.0.9").one()
    assert router.node_type == "Router" and router.scan_count == 1
    record = client.get(f"/api/inventory/{r.json()['id']}").json()
    assert record["matched_count"] == 2 and record["unmatched_count"] == 1


def test_field_first_reapply_and_delete_revert_the_template_fields(client, db, env):
    lob = env["lob"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS))})
    inv_id = r.json()["id"]
    assert r.json()["status"] == "awaiting_mapping"
    assert client.post(f"/api/inventory/{inv_id}/apply-mapping", json={"fields": {"oem": "Equipment Maker"}}).status_code == 400
    r = client.post(f"/api/inventory/{inv_id}/apply-mapping", json={"fields": TEMPLATE_FIELDS})
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.query(HostAsset).filter(HostAsset.software_version == "RHEL 8.6").count() == 1
    assert client.delete(f"/api/inventory/{inv_id}").status_code == 204
    db.expire_all()
    # The assets only this inventory created are gone with it.
    assert db.query(HostAsset).filter(HostAsset.lob == "Packet Core").count() == 0


def test_apply_mapping_restores_a_lost_file_from_the_database(client, db, env, tmp_path):
    """A restart that loses the uploads volume takes the file but not the import row; the copy
    kept in the database rewrites it, so apply-mapping still matches instead of failing."""
    lob = env["lob"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS))})
    assert r.status_code == 200, r.text
    inv_id = r.json()["id"]
    path = tmp_path / f"inventory_{inv_id}.csv"
    path.unlink()

    resp = client.post(f"/api/inventory/{inv_id}/apply-mapping", json={"fields": TEMPLATE_FIELDS})
    assert resp.status_code == 200, resp.text
    assert path.exists()  # rewritten from the database copy
    db.expire_all()
    assert db.query(HostAsset).filter(HostAsset.software_version == "RHEL 8.6").count() == 1


def test_apply_mapping_without_file_or_stored_copy_is_410(client, db, env, tmp_path):
    """Rows from before the copy existed have no stored bytes: with the file gone, apply-mapping
    says so (410) and leaves the import waiting, rather than queuing a job that dies on open."""
    from app.models.inventory_import import InventoryImport

    lob = env["lob"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS))})
    assert r.status_code == 200, r.text
    inv_id = r.json()["id"]
    inv = db.get(InventoryImport, inv_id)
    inv.content = None  # simulate an upload from before migration 0054
    db.commit()
    (tmp_path / f"inventory_{inv_id}.csv").unlink()

    resp = client.post(f"/api/inventory/{inv_id}/apply-mapping", json={"fields": TEMPLATE_FIELDS})
    assert resp.status_code == 410
    assert "no stored copy" in resp.json()["detail"].lower()
    db.expire_all()
    inv = db.get(InventoryImport, inv_id)
    assert inv is not None and inv.status == "awaiting_mapping"
    assert inv.error_message is None


def test_replace_file_keeps_the_row_and_its_mapping(client, db, env, tmp_path):
    """A row whose copy is gone (uploaded before migration 0054) accepts the file again on the
    same import: the response to the 410 says the mapping is kept, and this is how it is."""
    from app.models.inventory_import import InventoryImport

    lob = env["lob"]
    content = _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS)
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", content)},
                    data={"fields": json.dumps(TEMPLATE_FIELDS)})
    assert r.status_code == 200, r.text
    inv_id = r.json()["id"]
    inv = db.get(InventoryImport, inv_id)
    inv.content = None  # simulate an upload from before migration 0054
    db.commit()
    (tmp_path / f"inventory_{inv_id}.csv").unlink()

    assert client.post(f"/api/inventory/{inv_id}/apply-mapping",
                       json={"fields": TEMPLATE_FIELDS}).status_code == 410

    resp = client.post(f"/api/inventory/{inv_id}/file", files={"file": ("cmdb.csv", content)})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["id"] == inv_id and body["status"] == "awaiting_mapping"
    assert body["column_mapping"]["fields"] == TEMPLATE_FIELDS
    assert body["row_count"] == 2 and body["sample_rows"]
    assert (tmp_path / f"inventory_{inv_id}.csv").exists()
    db.expire_all()
    assert db.get(InventoryImport, inv_id).content is not None

    # The mapping applies against the new file and the same row finishes.
    applied = client.post(f"/api/inventory/{inv_id}/apply-mapping", json={"fields": TEMPLATE_FIELDS})
    assert applied.status_code == 200, applied.text
    db.expire_all()
    assert db.get(InventoryImport, inv_id).status == "complete"
    assert db.query(HostAsset).filter(HostAsset.software_version == "RHEL 8.6").count() == 1


def test_replace_file_rejects_what_the_upload_would(client, db, env):
    lob = env["lob"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS))})
    inv_id = r.json()["id"]
    bad = client.post(f"/api/inventory/{inv_id}/file", files={"file": ("notes.txt", b"hello")})
    assert bad.status_code == 400 and "Unsupported file type" in bad.json()["detail"]
    empty = client.post(f"/api/inventory/{inv_id}/file", files={"file": ("cmdb.csv", b"")})
    assert empty.status_code == 400 and "empty" in empty.json()["detail"].lower()
    header_only = client.post(f"/api/inventory/{inv_id}/file",
                              files={"file": ("cmdb.csv", _csv(TEMPLATE_HEADERS, []))})
    assert header_only.status_code == 400 and "no data rows" in header_only.json()["detail"]
    # The original row and file are untouched by the refusals.
    assert client.get(f"/api/inventory/{inv_id}", params={"sample": False}).json()["status"] == "awaiting_mapping"
    assert client.post(f"/api/inventory/{inv_id}/apply-mapping",
                       json={"fields": TEMPLATE_FIELDS}).status_code == 200


def test_template_profile_round_trip_and_auto_apply(client, env):
    fields = {"ip": "Mgmt Address", "node_name": "Element Name", "os_version": "NE Software", "node_type": ""}
    r = client.put("/api/imports/profiles/inventory/OEM export", json={"fields": fields})
    assert r.status_code == 200, r.text
    assert r.json()["fields"] == {"ip": "Mgmt Address", "node_name": "Element Name", "os_version": "NE Software"}
    saved = client.get("/api/imports/profiles", params={"kind": "inventory"}).json()["profiles"]
    assert saved == {"OEM export": {"fields": {"ip": "Mgmt Address", "node_name": "Element Name",
                                               "os_version": "NE Software"}}}
    assert client.put("/api/imports/profiles/inventory/bad", json={"fields": {"oem": "Equipment Maker"}}).status_code == 400
    assert client.put("/api/imports/profiles/inventory/bad", json={"fields": {"color": "Rack"}}).status_code == 400
    # A file with those headers gets the saved mapping, not the guess.
    body = client.post("/api/imports/preview", files={"file": ("cmdb.csv", _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS))},
                       data={"kind": "inventory"}).json()
    assert body["inventory"]["profile"] == "OEM export"
    assert body["inventory"]["template_mapping"] == saved["OEM export"]["fields"]
    # A file without them gets the guess.
    other = client.post("/api/imports/preview", files={"file": ("x.csv", _csv(["Hostname", "Vendor"], [("a", "b")]))},
                        data={"kind": "inventory"}).json()
    assert other["inventory"]["profile"] is None and other["inventory"]["template_mapping"] == {
        "node_name": "Hostname", "oem": "Vendor"}


def test_apply_mapping_on_a_database_missing_the_copy_column_is_503(client, db, env, tmp_path, monkeypatch):
    """A database behind migration 0054 must not be reported as "no stored copy" (which sends
    the user to re-upload a file that is fine); it names the missing migration instead."""
    from sqlalchemy.exc import ProgrammingError

    from app.models.inventory_import import InventoryImport

    lob = env["lob"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", _csv(TEMPLATE_HEADERS, TEMPLATE_ROWS))})
    inv_id = r.json()["id"]
    (tmp_path / f"inventory_{inv_id}.csv").unlink()  # a file lost to a restart; only the copy could help

    real = InventoryImport.content

    def behind(self):
        raise ProgrammingError("SELECT ... content", {}, Exception('column "content" does not exist'))

    monkeypatch.setattr(InventoryImport, "content", property(behind))
    resp = client.post(f"/api/inventory/{inv_id}/apply-mapping", json={"fields": TEMPLATE_FIELDS})
    assert resp.status_code == 503
    assert "alembic upgrade head" in resp.json()["detail"]
    monkeypatch.undo()
    assert isinstance(real, object)
