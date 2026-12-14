"""Large imports: the file is sent once (staged upload, preview read from the stored file),
inventory columns outside the template are kept on the asset, the asset list pages every
inventory asset server-side, a full Tenable.sc export maps every column, the scanner's
exploit columns and VPR feed the public threat rating, and Host ID / Agent ID identify a
host across scans without ever unifying hosts by IP alone."""

import csv
import io
import json

import pytest
from sqlalchemy.orm import sessionmaker

import app.prioritization.pipeline as prio
from app.ingestion import staging
from app.ingestion.nessus_csv_parser import guess_mapping, parse_nessus_csv_file
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.prioritization import scoring
from app.prioritization.scanner_facts import end_of_life, exploit_frameworks

_REAL_PRIORITIZE = prio.prioritize_dedup_keys

TENABLE_HEADERS = [
    "Plugin", "Plugin Name", "Family", "Severity", "IP Address", "Protocol", "Port", "Exploit?", "Repository",
    "MAC Address", "DNS Name", "NetBIOS Name", "Plugin Output", "Synopsis", "Description", "Steps to Remediate",
    "See Also", "Risk Factor", "STIG Severity", "Vulnerability Priority Rating", "CVSS V2 Base Score",
    "CVSS V3 Base Score", "CVSS V2 Temporal Score", "CVSS V3 Temporal Score", "CVSS V2 Vector", "CVSS V3 Vector",
    "CPE", "CVE", "BID", "Cross References", "First Discovered", "Last Observed", "Vuln Publication Date",
    "Security End of Life Date", "Patch Publication Date", "Plugin Publication Date", "Plugin Modification Date",
    "Exploit Ease", "Exploit Frameworks", "Check Type", "Version", "Recast Risk Comment", "Accept Risk Comment",
    "Agent ID", "Host ID",
]


def _tenable_row(**over) -> dict:
    row = {h: "" for h in TENABLE_HEADERS}
    row.update({
        "Plugin": "97833", "Plugin Name": "MS17-010: Security Update for Microsoft Windows SMB Server",
        "Family": "Windows", "Severity": "Critical", "IP Address": "10.30.0.1", "Protocol": "TCP", "Port": "445",
        "Exploit?": "Yes", "Repository": "Core-Repo", "MAC Address": "00:50:56:aa:bb:01",
        "DNS Name": "hss01.core.example", "NetBIOS Name": "HSS01", "Plugin Output": "SMBv1 is enabled",
        "Synopsis": "The remote host is missing a security update.", "Description": "Remote code execution.",
        "Steps to Remediate": "Apply MS17-010.", "See Also": "https://example.com/ms17-010",
        "Risk Factor": "Critical", "STIG Severity": "I", "Vulnerability Priority Rating": "9.8",
        "CVSS V2 Base Score": "9.3", "CVSS V3 Base Score": "8.1", "CVSS V2 Temporal Score": "8.1",
        "CVSS V3 Temporal Score": "7.7", "CVSS V2 Vector": "AV:N/AC:M/Au:N/C:C/I:C/A:C",
        "CVSS V3 Vector": "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "CPE": "cpe:/o:microsoft:windows",
        "CVE": "CVE-2017-0143,CVE-2017-0144", "BID": "96703", "Cross References": "MSKB #4013389",
        "First Discovered": "Jan 5, 2024 10:01:12 UTC", "Last Observed": "Dec 1, 2026 08:00:00 UTC",
        "Vuln Publication Date": "Mar 14, 2017 00:00:00 UTC", "Security End of Life Date": "Jan 14, 2020",
        "Patch Publication Date": "Mar 14, 2017 00:00:00 UTC", "Plugin Publication Date": "Mar 20, 2017",
        "Plugin Modification Date": "Nov 30, 2024", "Exploit Ease": "Exploits are available",
        "Exploit Frameworks": "Metasploit (MS17-010 EternalBlue), CANVAS, Core Impact", "Check Type": "remote",
        "Version": "1.42", "Recast Risk Comment": "", "Accept Risk Comment": "Isolated lab host",
        "Agent ID": "", "Host ID": "4a2c1e9e-0000-4000-8000-000000000001",
    })
    row.update(over)
    return row


def _tenable_csv(rows: list[dict]) -> bytes:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=TENABLE_HEADERS)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return out.getvalue().encode()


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
    return {"lob": lob, "tmp": tmp_path}


INV_HEADERS = ["IP", "Domain name", "Node type", "Node name", "OEM", "MSP", "OS / software version",
               "Rack", "Serial number", "Site"]
INV_FIELDS = {"ip": "IP", "domain_name": "Domain name", "node_type": "Node type", "node_name": "Node name",
              "oem": "OEM", "msp": "MSP", "os_version": "OS / software version"}


def _inventory_csv(n: int) -> bytes:
    out = io.StringIO()
    out.write(",".join(INV_HEADERS) + "\n")
    for i in range(n):
        out.write(f"10.40.{i // 250}.{i % 250 + 1},ne{i:04d}.core.example,MME,ne{i:04d},Ericsson,Ericsson MS,"
                  f"RHEL 8.6,R{i % 7},SN{i:05d},Site-{i % 3}\n")
    return out.getvalue().encode()


def _stage(client, name: str, content: bytes, kind: str):
    r = client.post("/api/imports/uploads", params={"filename": name, "kind": kind}, content=content,
                    headers={"content-type": "application/octet-stream"})
    assert r.status_code == 200, r.text
    return r.json()


# --- 1. one upload, preview from the stored file -------------------------------------------------


def test_staged_upload_previews_from_the_stored_file_and_imports_without_a_second_upload(client, db, env):
    lob = env["lob"]
    content = _inventory_csv(30)
    staged = _stage(client, "cmdb.csv", content, "inventory")
    assert staged["size"] == len(content) and staged["format"] == "csv"
    assert staged["preview"]["total_rows"] == 30 and len(staged["preview"]["rows"]) == 5
    path, meta = staging.get(staged["upload_id"])
    assert meta["filename"] == "cmdb.csv" and open(path, "rb").read() == content

    # The preview again (another sheet / header row choice) reads the same stored file.
    again = client.post("/api/imports/preview", data={"upload_id": staged["upload_id"], "kind": "inventory"})
    assert again.status_code == 200, again.text
    assert again.json()["inventory"]["template_mapping"]["node_name"] == "Node name"

    r = client.post(f"/api/lobs/{lob.id}/inventory/upload",
                    data={"upload_id": staged["upload_id"], "fields": json.dumps(INV_FIELDS)})
    assert r.status_code == 200, r.text
    assert client.get(f"/api/inventory/{r.json()['id']}").json()["status"] == "complete"
    assert staging.get(staged["upload_id"]) is None  # taken into the import's own storage
    assert db.query(HostAsset).count() == 30

    # A scan the same way: one upload, then the import by id.
    scan = _stage(client, "tenable.csv", _tenable_csv([_tenable_row()]), "scan")
    assert scan["preview"]["scan"]["mapping"]["Host ID"] == "host_id_ext"
    r = client.post("/api/scans/upload", data={"upload_id": scan["upload_id"], "lob_id": str(lob.id)})
    assert r.status_code == 200, r.text
    assert client.get(f"/api/scans/{r.json()['id']}").json()["status"] == "complete"

    # A staged upload that is gone is a clear 404, not a crash.
    assert client.post("/api/imports/preview", data={"upload_id": "0" * 32, "kind": "scan"}).status_code == 404


def test_staged_uploads_older_than_a_day_are_cleaned_up(env):
    import os
    import time

    upload_id, path = staging.new_upload("old.csv")
    open(path, "wb").write(b"a,b\n")
    staging.save_meta(upload_id, {"filename": "old.csv", "size": 4})
    old = time.time() - 25 * 3600
    for p in os.listdir(staging.staged_dir()):
        os.utime(os.path.join(staging.staged_dir(), p), (old, old))
    staging.cleanup(max_age_hours=24)
    assert staging.get(upload_id) is None


# --- 2. extra inventory columns kept and returned --------------------------------------------------


def test_inventory_columns_outside_the_template_are_kept_on_the_asset(client, db, env):
    lob = env["lob"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", _inventory_csv(3))},
                    data={"fields": json.dumps(INV_FIELDS)})
    assert r.status_code == 200, r.text
    db.expire_all()
    host = db.query(HostAsset).filter(HostAsset.netbios_name == "ne0001").one()
    assert host.inventory_attributes == {"Rack": "R1", "Serial number": "SN00001", "Site": "Site-1"}

    page = client.get("/api/hosts", params={"search": "ne0001"}).json()
    item = page["items"][0]
    assert item["inventory_attributes"]["Serial number"] == "SN00001"
    assert item["inventory_source"]["filename"] == "cmdb.csv" and item["inventory_source"]["uploaded_at"]
    detail = client.get(f"/api/hosts/{host.id}").json()
    assert detail["inventory_attributes"]["Rack"] == "R1" and detail["in_inventory"] is True

    columns = {c["key"]: c["count"] for c in client.get("/api/hosts/attribute-columns").json()}
    assert columns == {"Rack": 3, "Serial number": 3, "Site": 3}
    # Filter and sort on an inventory column.
    rows = client.get("/api/hosts", params={"cf": json.dumps({"attr.Site": {"values": ["Site-2"]}})}).json()
    assert rows["total"] == 1 and rows["items"][0]["netbios_name"] == "ne0002"
    by_serial = client.get("/api/hosts", params={"sort": "attr:Serial number", "dir": "desc"}).json()
    assert [h["netbios_name"] for h in by_serial["items"]] == ["ne0002", "ne0001", "ne0000"]

    # Deleting the inventory takes its columns off the asset again.
    assert client.delete(f"/api/inventory/{r.json()['id']}").status_code in (200, 204)
    db.expire_all()
    host = db.query(HostAsset).filter(HostAsset.netbios_name == "ne0001").one_or_none()
    assert host is None or host.inventory_attributes == {}


# --- 3. every inventory asset in the list, with or without findings ------------------------------


def test_hosts_list_pages_every_inventory_asset_and_counts_them(client, db, env):
    lob = env["lob"]
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", _inventory_csv(120))},
                    data={"fields": json.dumps(INV_FIELDS)})
    assert r.status_code == 200, r.text
    scan = _tenable_csv([_tenable_row(**{"DNS Name": "ne0005.core.example", "NetBIOS Name": "ne0005",
                                         "IP Address": "10.40.0.6", "Host ID": "", "Agent ID": ""}),
                         _tenable_row(**{"DNS Name": "ext01.example", "NetBIOS Name": "EXT01",
                                         "IP Address": "192.0.2.10", "Host ID": "", "Agent ID": ""})])
    r = client.post("/api/scans/upload", data={"lob_id": str(lob.id)}, files={"file": ("t.csv", scan)})
    assert r.status_code == 200, r.text

    counts = client.get("/api/hosts/counts").json()
    assert counts["total"] == 121 and counts["in_inventory"] == 120 and counts["not_in_inventory"] == 1
    assert counts["scanned"] == 2 and counts["not_scanned"] == 119 and counts["with_vulns"] == 2

    seen = set()
    for offset in range(0, 121, 50):
        page = client.get("/api/hosts", params={"limit": 50, "offset": offset, "sort": "name"}).json()
        assert page["total"] == 121
        seen |= {h["id"] for h in page["items"]}
    assert len(seen) == 121

    with_vulns = client.get("/api/hosts", params={"has_vulns": "yes"}).json()
    assert with_vulns["total"] == 2
    no_vulns = client.get("/api/hosts", params={"has_vulns": "no", "in_inventory": "yes"}).json()
    assert no_vulns["total"] == 119
    assert client.get("/api/hosts", params={"in_inventory": "no"}).json()["items"][0]["host_fqdn"] == "ext01.example"
    # The scanned inventory host is the inventory's asset, not a second one.
    hits = client.get("/api/hosts", params={"search": "ne0005"}).json()
    assert hits["total"] == 1 and hits["items"][0]["in_inventory"] is True and hits["items"][0]["scan_count"] >= 1


# --- 4. a full Tenable.sc export maps every column -----------------------------------------------


def test_every_tenable_header_is_mapped_and_stored(tmp_path):
    mapping = guess_mapping(TENABLE_HEADERS)
    assert set(mapping) == set(TENABLE_HEADERS) and all(mapping.values())
    assert mapping["Plugin"] == "plugin_id" and mapping["Version"] == "plugin_version"
    assert mapping["Exploit?"] == "exploit_available" and mapping["Host ID"] == "host_id_ext"
    assert mapping["Agent ID"] == "agent_id" and mapping["Exploit Frameworks"] == "exploit_frameworks"

    path = tmp_path / "t.csv"
    path.write_bytes(_tenable_csv([_tenable_row(**{"Agent ID": "agent-77"})]))
    item = next(parse_nessus_csv_file(str(path)))
    raw = item.raw_row
    assert item.vpr_score == 9.8 and item.exploit_available is True and item.cvss_v3_score == 8.1
    assert item.host_id_ext == "4a2c1e9e-0000-4000-8000-000000000001" and item.agent_id == "agent-77"
    assert raw["stig_severity"] == "I" and raw["repository"] == "Core-Repo" and raw["check_type"] == "remote"
    assert raw["exploit_frameworks"].startswith("Metasploit") and raw["accept_risk_comment"] == "Isolated lab host"
    assert raw["security_eol_date"] == "Jan 14, 2020" and raw["plugin_version"] == "1.42" and raw["bid"] == "96703"
    # Mapped columns are stored once (not again under their header).
    assert raw["source_columns"] == {}
    assert exploit_frameworks(raw["exploit_frameworks"]) == ["Metasploit", "CANVAS", "Core Impact"]
    assert end_of_life(raw["security_eol_date"]) is True


# --- 5. Exploit? / frameworks / VPR feed the public rating ---------------------------------------


def test_scanner_exploit_columns_and_vpr_raise_the_public_rating():
    base = dict(cvss_v3=5.0, epss_score=None)
    assert scoring.public_rating(scoring.ScoreInput(**base))[0] == "LOW"
    # "Exploit?" = Yes alone: an exploit exists -> Medium.
    assert scoring.public_rating(scoring.ScoreInput(**base, evidence={"scanner_exploit"}))[0] == "MEDIUM"
    # A framework (Metasploit / Core / CANVAS) counts as weaponized -> High; Critical at CVSS 9+.
    rating, facts = scoring.public_rating(scoring.ScoreInput(**base, evidence={"scanner_framework"}))
    assert rating == "HIGH" and "exploit framework (scanner)" in facts
    assert scoring.public_rating(scoring.ScoreInput(cvss_v3=9.8, evidence={"scanner_framework"}))[0] == "CRITICAL"
    # VPR: 7+ at least Medium, 9+ at least High; it never lowers a rating.
    assert scoring.public_rating(scoring.ScoreInput(**base, vpr_score=7.4))[0] == "MEDIUM"
    rating, facts = scoring.public_rating(scoring.ScoreInput(**base, vpr_score=9.2))
    assert rating == "HIGH" and "VPR 9.2" in facts
    assert scoring.public_rating(scoring.ScoreInput(cvss_v3=9.8, vpr_score=1.0))[0] == "HIGH"
    # The threat signal follows the rating: framework > exploit flag > nothing.
    def threat(**kw):
        return scoring.threat(scoring.ScoreInput(**base, **kw), {}, 0.0, None)[0]
    assert threat(evidence={"scanner_framework"}) > threat(evidence={"scanner_exploit"}) > threat()
    assert threat(vpr_score=9.5) > threat()


def test_scored_vulnerability_carries_the_scanner_columns(client, db, env, monkeypatch):
    from app.models.vulnerability_group import VulnerabilityGroup

    prioritize_dedup_keys = _REAL_PRIORITIZE
    # No outbound network: the public feeds are empty here.
    monkeypatch.setattr(prio, "get_epss_scores", lambda _db, _cves: {})
    monkeypatch.setattr(prio, "get_kev_cve_set", lambda *_a, **_k: set())
    lob = env["lob"]
    row = _tenable_row(**{"CVE": "", "CVSS V3 Base Score": "5.0", "CVSS V2 Base Score": "", "Severity": "Medium"})
    r = client.post("/api/scans/upload", data={"lob_id": str(lob.id)},
                    files={"file": ("t.csv", _tenable_csv([row]))})
    assert r.status_code == 200, r.text
    db.expire_all()
    keys = {g.dedup_key for g in db.query(VulnerabilityGroup)}
    prioritize_dedup_keys(db, keys)
    db.expire_all()
    group = db.query(VulnerabilityGroup).one()
    assert {"exploit_framework", "scanner_risk_accepted", "end_of_life"} <= set(group.tags)
    scanner = group.score_breakdown["scanner"]
    assert scanner["vpr_score"] == 9.8 and scanner["exploit_frameworks"] == ["Metasploit", "CANVAS", "Core Impact"]
    assert scanner["risk_accepted"] is True and scanner["end_of_life"] is True
    assert group.score_breakdown["cve_profile"]["rating"] in ("HIGH", "CRITICAL")

    detail = client.get(f"/api/vulnerabilities/{group.id}").json()["details"]
    assert detail["vpr_score"] == 9.8 and detail["stig_severity"] == "I" and detail["end_of_life"] is True
    assert detail["accept_risk_comments"] == ["Isolated lab host"] and detail["exploit_available"] is True
    assert detail["patch_age_days"] > 365 and detail["cross_references"] == ["MSKB #4013389"]
    host = client.get("/api/hosts", params={"has_vulns": "yes"}).json()["items"][0]
    assert host["end_of_life"] is True


# --- 6. Host ID / Agent ID match across scans; IP alone never unifies ----------------------------


def test_host_id_matches_across_scans_and_ip_alone_never_unifies(client, db, env):
    lob = env["lob"]
    uuid_a, uuid_b = "4a2c1e9e-0000-4000-8000-00000000000a", "4a2c1e9e-0000-4000-8000-00000000000b"
    first = [
        _tenable_row(**{"IP Address": "10.50.0.1", "DNS Name": "", "NetBIOS Name": "", "MAC Address": "",
                        "Host ID": uuid_a}),
        # Same IP, another Host ID: a different machine (a VM behind the same address).
        _tenable_row(**{"IP Address": "10.50.0.1", "DNS Name": "", "NetBIOS Name": "", "MAC Address": "",
                        "Host ID": uuid_b, "Plugin": "11111", "Plugin Name": "Other finding"}),
        # Agent only: no Host ID, no name.
        _tenable_row(**{"IP Address": "10.50.0.9", "DNS Name": "", "NetBIOS Name": "", "MAC Address": "",
                        "Host ID": "", "Agent ID": "agent-x1"}),
    ]
    r = client.post("/api/scans/upload", data={"lob_id": str(lob.id)}, files={"file": ("s1.csv", _tenable_csv(first))})
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.query(HostAsset).count() == 3
    a = db.query(HostAsset).filter(HostAsset.scanner_uuid == uuid_a).one()

    # The next scan: host A moved to a new IP, and the agent host too - same assets.
    second = [
        _tenable_row(**{"IP Address": "10.50.7.7", "DNS Name": "", "NetBIOS Name": "", "MAC Address": "",
                        "Host ID": uuid_a}),
        _tenable_row(**{"IP Address": "10.50.0.99", "DNS Name": "", "NetBIOS Name": "", "MAC Address": "",
                        "Host ID": "", "Agent ID": "AGENT-X1"}),
        # A newcomer on host B's old IP with no identifier of its own but a different name is
        # not host B.
        _tenable_row(**{"IP Address": "10.50.0.1", "DNS Name": "new01.core.example", "NetBIOS Name": "",
                        "MAC Address": "", "Host ID": "4a2c1e9e-0000-4000-8000-00000000000c"}),
    ]
    r = client.post("/api/scans/upload", data={"lob_id": str(lob.id)}, files={"file": ("s2.csv", _tenable_csv(second))})
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.query(HostAsset).count() == 4
    a = db.get(HostAsset, a.id)
    assert a.host_ip == "10.50.7.7" and a.scan_count == 2
    agent_hosts = [h for h in db.query(HostAsset) if "agent-x1" in (h.identifiers or {}).get("agent", [])]
    assert len(agent_hosts) == 1 and agent_hosts[0].host_ip == "10.50.0.99"
    assert db.query(HostAsset).filter(HostAsset.scanner_uuid == uuid_b).one().scan_count == 1
