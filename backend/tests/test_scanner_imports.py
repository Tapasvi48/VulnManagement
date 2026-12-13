"""Scanner importers (app/ingestion/importers): Qualys VMDR, Rapid7 InsightVM, Tenable.io API
pulls with mocked HTTP (httpx.MockTransport, routed by host), their file parsers, the generic
CSV / JSON importer with a column mapping, the canonical files they hand to the real ingestion
pipeline, the settings / upload API and the scheduler hook.
"""

import base64
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy.orm import sessionmaker

import app.prioritization.pipeline as prio
from app.ingestion.importers import common, generic, intake, qualys, rapid7, scheduler, tenable_io
from app.ingestion.nessus_xml_parser import parse_nessus_file
from app.models.finding import RawFinding
from app.models.host_asset import HostAsset
from app.models.host_scan import HostScan
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.threat_intel import ScannerKbEntry
from app.settings_store import set_secret
from tests.test_intel_feeds import feeds  # noqa: F401 - fixture

QUALYS = "qualysapi.qualys.example"
R7 = "insightvm.core.example"
TIO = "cloud.tenable.com"


@pytest.fixture()
def env(db, tmp_path, monkeypatch):
    """Real ingestion against the test transaction; files under tmp_path."""
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: True)
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: [])
    monkeypatch.setattr(intake.settings, "upload_dir", str(tmp_path))
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    core, ran = LineOfBusiness(name="Core"), LineOfBusiness(name="RAN")
    db.add_all([core, ran])
    db.flush()
    db.commit()
    return {"factory": lambda: factory(), "core": core, "ran": ran}


def _findings(db, scan_id):
    return db.query(RawFinding).filter(RawFinding.scan_import_id == scan_id).order_by(RawFinding.plugin_id).all()


# --- canonical writer ------------------------------------------------------------------------------


def test_canonical_nessus_round_trips_through_the_parser(tmp_path):
    host = common.Host(ip="10.0.0.1", fqdn="gw01.core.example", netbios="GW01", mac="00:11:22:33:44:55",
                       os="Linux", scanner_id=("qualys-host-id", "77"), credentialed=True,
                       start=datetime(2026, 12, 12, tzinfo=timezone.utc), end=datetime(2026, 12, 12, 1, tzinfo=timezone.utc))
    host.findings = [common.Finding(plugin_id="QID-1", name='Bad <thing> & "quotes"\x07', severity=4,
                                    cves=["CVE-2026-0001"], cvss_v3=9.8, port="443", protocol="tcp",
                                    output="line1\nline2\x00")]
    path = tmp_path / "x.nessus"
    assert common.write_nessus(path, [host], report_name="r", policy_name="qualys:vm-detection") == 1
    [row] = list(parse_nessus_file(str(path)))
    assert (row.host_ip, row.host_fqdn, row.netbios_name, row.mac_address) == ("10.0.0.1", "gw01.core.example", "GW01", "00:11:22:33:44:55")
    assert row.plugin_name == 'Bad <thing> & "quotes"' and row.cve_list == ["CVE-2026-0001"] and row.severity == 4
    assert row.cvss_v3_score == 9.8 and row.plugin_output == "line1\nline2"
    props = row.host_properties
    assert props["qualys-host-id"] == "77" and props["Credentialed_Scan"] == "true"
    assert "host-uuid" not in props  # a scanner's id never becomes an identity tag


def test_split_hostname_and_ranges():
    assert common.split_hostname("GW01.Core.Example") == ("gw01.core.example", None)
    assert common.split_hostname("gw01") == (None, "GW01")
    assert common.split_hostname("10.0.0.1") == (None, None)
    assert common.ip_ranges("10.0.0.0/30, 10.1.0.5") == [("10.0.0.0", "10.0.0.3"), ("10.1.0.5", "10.1.0.5")]
    with pytest.raises(common.ImporterError):
        common.networks("10.0.0.300/8")


# --- Qualys ----------------------------------------------------------------------------------------


def detection_xml(hosts, next_url=None):
    body = []
    for h in hosts:
        dets = "".join(
            f"<DETECTION><QID>{d['qid']}</QID><TYPE>{d.get('type', 'Confirmed')}</TYPE><SEVERITY>{d.get('sev', 4)}</SEVERITY>"
            f"<PORT>{d.get('port', 443)}</PORT><PROTOCOL>tcp</PROTOCOL><RESULTS><![CDATA[{d.get('results', 'proof')}]]></RESULTS>"
            f"<STATUS>{d.get('status', 'Active')}</STATUS></DETECTION>" for d in h["dets"])
        body.append(
            f"<HOST><ID>{h['id']}</ID><IP>{h['ip']}</IP><TRACKING_METHOD>IP</TRACKING_METHOD>"
            f"<OS><![CDATA[Linux 5.x]]></OS><DNS><![CDATA[{h.get('dns', '')}]]></DNS><NETBIOS>{h.get('netbios', '')}</NETBIOS>"
            f"<LAST_SCAN_DATETIME>2026-12-12T10:00:00Z</LAST_SCAN_DATETIME>"
            f"<LAST_VM_SCANNED_DATE>2026-12-12T10:00:00Z</LAST_VM_SCANNED_DATE>"
            f"<LAST_VM_AUTH_SCANNED_DATE>2026-12-12T10:00:00Z</LAST_VM_AUTH_SCANNED_DATE>"
            f"<DETECTION_LIST>{dets}</DETECTION_LIST></HOST>")
    warning = (f"<WARNING><CODE>1980</CODE><TEXT>1 record limit exceeded.</TEXT><URL><![CDATA[{next_url}]]></URL></WARNING>"
               if next_url else "")
    return (f'<?xml version="1.0" encoding="UTF-8" ?><HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE>'
            f"<DATETIME>2026-12-13T00:00:00Z</DATETIME><HOST_LIST>{''.join(body)}</HOST_LIST>{warning}"
            f"</RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>").encode()


def kb_xml(qids):
    vulns = "".join(
        f"<VULN><QID>{q}</QID><VULN_TYPE>Vulnerability</VULN_TYPE><SEVERITY_LEVEL>{sev}</SEVERITY_LEVEL>"
        f"<TITLE><![CDATA[{title}]]></TITLE><CATEGORY>Web server</CATEGORY>"
        f"<CVE_LIST><CVE><ID><![CDATA[{cve}]]></ID></CVE></CVE_LIST>"
        f"<DIAGNOSIS><![CDATA[diag]]></DIAGNOSIS><SOLUTION><![CDATA[patch]]></SOLUTION>"
        f"<CVSS_V3><BASE>9.8</BASE></CVSS_V3>{'<CORRELATION><EXPLOITS/></CORRELATION>' if q == '38170' else ''}</VULN>"
        for q, (sev, title, cve) in qids.items())
    return (f"<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST>{vulns}</VULN_LIST></RESPONSE>"
            f"</KNOWLEDGE_BASE_VULN_LIST_OUTPUT>").encode()


KB = {"38170": (4, "OpenSSL heap overflow", "CVE-2026-1111"), "11827": (3, "Apache HTTP issue", "CVE-2026-2222"),
      "90001": (2, "Weak cipher", "CVE-2026-3333")}


def qualys_api(feeds, pages_for, kb_calls):
    def handler(request):
        if request.url.path == qualys.KB_PATH:
            ids = request.url.params["ids"].split(",")
            kb_calls.append(ids)
            return httpx.Response(200, content=kb_xml({q: KB[q] for q in ids if q in KB}))
        assert request.url.path == qualys.DETECTION_PATH
        return pages_for(request)

    feeds.on(QUALYS, handler)


def _setup_qualys(db, env, **extra):
    set_secret(db, "qualys_username", "apiuser")
    set_secret(db, "qualys_password", "pw-not-real-0000")
    qualys.set_settings(db, {"base_url": f"https://{QUALYS}", "enabled": True, "default_lob_id": str(env["core"].id),
                             **extra})
    db.commit()


def test_qualys_sync_is_incremental_and_ingests_complete_hosts(db, feeds, env):
    _setup_qualys(db, env, rules=[{"field": "asset_group", "value": "RAN Nodes", "lob_id": str(env["ran"].id)}])
    host_a = {"id": "1", "ip": "10.1.0.1", "dns": "enb1.ran.example", "dets": [{"qid": "38170"}]}
    host_b = {"id": "2", "ip": "10.0.0.2", "dns": "hss01", "dets": [
        {"qid": "11827", "sev": 3}, {"qid": "90001", "sev": 2, "type": "Potential"},
        {"qid": "45038", "sev": 1, "type": "Info"}, {"qid": "38170", "status": "Fixed"}]}
    host_c = {"id": "3", "ip": "10.0.0.3", "dets": [{"qid": "38170"}]}
    asked, kb_calls = [], []

    def pages(request):
        asked.append(request)
        params = request.url.params
        if params.get("ag_titles") == "RAN Nodes":
            return httpx.Response(200, content=detection_xml([host_a]))
        if params.get("id_min") == "3":
            return httpx.Response(200, content=detection_xml([host_c]))
        if len([r for r in asked if "ag_titles" not in r.url.params]) == 1:
            return httpx.Response(409, headers={"X-RateLimit-ToWait-Sec": "12"})  # concurrency limit
        nxt = f"https://{QUALYS}{qualys.DETECTION_PATH}?action=list&output_format=XML&id_min=3"
        return httpx.Response(200, content=detection_xml([host_a, host_b], next_url=nxt))

    qualys_api(feeds, pages, kb_calls)
    state = qualys.sync(db, session_factory=env["factory"])
    assert state["status"] == "complete", state
    assert feeds.sleeps == [12.0]
    first = asked[0]
    assert first.headers["X-Requested-With"] and first.headers["Authorization"].startswith("Basic ")
    assert base64.b64decode(first.headers["Authorization"][6:]).decode() == "apiuser:pw-not-real-0000"
    since = datetime.fromisoformat(first.url.params["vm_scan_since"].replace("Z", "+00:00"))
    assert timedelta(days=29) < datetime.now(timezone.utc) - since < timedelta(days=31)
    assert first.url.params["status"] == "New,Active,Re-Opened" and first.url.params["show_results"] == "1"

    assert [i["lob"] for i in state["imported"]] == ["RAN", "Core"]
    ran_scan = db.query(ScanImport).filter_by(lob_id=env["ran"].id, source="qualys").one()
    core_scan = db.query(ScanImport).filter_by(lob_id=env["core"].id, source="qualys").one()
    assert (core_scan.file_format, core_scan.policy_name, core_scan.status) == ("nessus_xml", "qualys:vm-detection", "complete")
    # Host A went to RAN by its asset group and was not imported again under the default LOB.
    assert [f.host_ip for f in _findings(db, ran_scan.id)] == ["10.1.0.1"]
    core = _findings(db, core_scan.id)
    assert [(f.host_ip, f.plugin_id, f.severity) for f in core] == [
        ("10.0.0.2", "QID-11827", 2), ("10.0.0.3", "QID-38170", 3), ("10.0.0.2", "QID-90001", 1)]
    assert core[0].cve_list == ["CVE-2026-2222"] and core[0].plugin_name == "Apache HTTP issue"
    assert core[0].netbios_name == "HSS01" and core[0].cvss_v3_score == 9.8
    scans = db.query(HostScan).filter_by(scan_import_id=core_scan.id).all()
    assert all(s.complete and s.credentialed for s in scans)
    assert kb_calls == [["38170"], ["11827", "90001"]]  # info QID 45038 and fixed rows never looked up twice

    # Second run: from the watermark (minus the overlap); KB answers come from the cache.
    mark = datetime.fromisoformat(intake.get_state(db, "qualys")["watermark"])
    asked.clear()
    qualys_api(feeds, lambda r: (asked.append(r), httpx.Response(200, content=detection_xml([host_b])))[1], kb_calls)
    state = qualys.sync(db, session_factory=env["factory"])
    since = datetime.fromisoformat(asked[0].url.params["vm_scan_since"].replace("Z", "+00:00"))
    assert abs((mark - qualys.OVERLAP - since).total_seconds()) < 1
    assert len(kb_calls) == 2 and db.query(ScannerKbEntry).filter_by(source="qualys").count() == 3


def test_qualys_refuses_a_next_page_on_another_host_and_keeps_its_watermark(db, feeds, env):
    _setup_qualys(db, env)
    qualys_api(feeds, lambda r: httpx.Response(200, content=detection_xml(
        [{"id": "1", "ip": "10.0.0.1", "dets": []}], next_url="https://evil.example/api/2.0/fo/asset/host/vm/detection/")), [])
    state = qualys.sync(db, session_factory=env["factory"])
    assert state["status"] == "failed" and "another host" in state["error"]
    assert state["watermark"] is None and "pw-not-real" not in json.dumps(state)


def test_qualys_api_error_and_bad_credentials(db, feeds, env):
    _setup_qualys(db, env)
    feeds.on(QUALYS, lambda r: httpx.Response(401))
    ok, detail = qualys.check_connection(db)
    assert not ok and detail == "Qualys VMDR: HTTP 401 - credentials rejected"
    error = b"<SIMPLE_RETURN><RESPONSE><CODE>1965</CODE><TEXT>This API cannot be run again for another 10 minutes</TEXT></RESPONSE></SIMPLE_RETURN>"
    feeds.on(QUALYS, lambda r: httpx.Response(200, content=error))
    assert "1965" in qualys.sync(db, session_factory=env["factory"])["error"]


QUALYS_SCAN_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<SCAN value="scan/1765500000.12345">
<HEADER><KEY value="TITLE">Core weekly</KEY><KEY value="DATE">2026-12-12T09:00:00Z</KEY>
<OPTION_PROFILE><OPTION_PROFILE_TITLE option_profile_default="0">Core authenticated</OPTION_PROFILE_TITLE></OPTION_PROFILE></HEADER>
<IP value="10.0.0.9" name="mme01.core.example"><OS>Linux 4.x</OS><NETBIOS_HOSTNAME>MME01</NETBIOS_HOSTNAME>
<VULNS><CAT value="Web server" port="443" protocol="tcp">
<VULN number="38170" severity="5" cveid="CVE-2026-1111"><TITLE>OpenSSL heap overflow</TITLE>
<CVE_ID_LIST><CVE_ID><ID>CVE-2026-1112</ID></CVE_ID></CVE_ID_LIST><DIAGNOSIS>d</DIAGNOSIS><SOLUTION>s</SOLUTION><RESULT>OpenSSL 1.0.2</RESULT></VULN>
</CAT></VULNS>
<INFOS><CAT value="Information gathering"><VULN number="45038" severity="1"><TITLE>Host scan time</TITLE></VULN></CAT></INFOS>
</IP></SCAN>"""

QUALYS_CSV = b'''"Scan Results","Core weekly"
"Launch Date","12/12/2026 at 09:00:00 (GMT)"

"IP","DNS","NetBIOS","OS","IP Status","QID","Title","Type","Severity","Port","Protocol","FQDN","SSL","CVE ID","CVSS Base","CVSS3.1 Base","Threat","Solution","Results"
"10.0.0.9","mme01","MME01","Linux","host scanned, found vuln","38170","OpenSSL heap overflow","Vuln","5","443","tcp","mme01.core.example","yes","CVE-2026-1111, CVE-2026-1112","7.5 (AV:N)","9.8 (AV:N)","threat","patch","proof"
"10.0.0.9","mme01","MME01","Linux","host scanned, found vuln","45038","Host scan time","Ig","1","","","","","","","","","",""
'''


def test_qualys_file_uploads(db, env):
    scan = qualys.import_file(db, QUALYS_SCAN_XML, "core.xml", env["core"].id, session_factory=env["factory"])
    imported = db.get(ScanImport, scan["scan_import_id"])
    assert (imported.file_format, imported.policy_name, imported.status) == ("nessus_xml", "qualys:Core authenticated", "complete")
    [row] = _findings(db, imported.id)
    assert row.cve_list == ["CVE-2026-1111", "CVE-2026-1112"] and row.severity == 4 and row.host_fqdn == "mme01.core.example"

    scan = qualys.import_file(db, QUALYS_CSV, "report.csv", env["core"].id, session_factory=env["factory"])
    imported = db.get(ScanImport, scan["scan_import_id"])
    assert imported.file_format == "tenable_csv" and imported.status == "complete"
    [row] = _findings(db, imported.id)
    assert (row.plugin_id, row.cvss_v2_score, row.cvss_v3_score) == ("QID-38170", 7.5, 9.8)
    # Same host (same IP and FQDN, same LOB) from two Qualys files is one asset.
    assert db.query(HostAsset).filter(HostAsset.host_ip == "10.0.0.9").count() == 1
    with pytest.raises(common.ImporterError):
        qualys.import_file(db, b"<foo/>", "x.xml", env["core"].id, session_factory=env["factory"])


# --- Rapid7 ------------------------------------------------------------------------------------------


def r7_api(feeds, assets, calls):
    sites = [{"id": 1, "name": "Core DC"}, {"id": 2, "name": "RAN South"}]
    vulns = {
        101: [{"id": "openssl-cve-2026-1111", "status": "vulnerable", "results": [{"port": 443, "protocol": "tcp", "proof": "v1.0.2"}]},
              {"id": "ssh-weak-mac", "status": "vulnerable-potential", "results": [{"port": 22, "protocol": "tcp"}]}],
        102: [{"id": "openssl-cve-2026-1111", "status": "vulnerable", "results": [{"port": 443, "protocol": "tcp"}]}],
        103: [{"id": "apache-cve-2026-2222", "status": "invulnerable"}],
    }
    details = {"openssl-cve-2026-1111": {"id": "openssl-cve-2026-1111", "title": "OpenSSL heap overflow", "severity": "Critical",
                                         "cvss": {"v2": {"score": 7.5}, "v3": {"score": 9.8}}, "cves": ["CVE-2026-1111"],
                                         "description": {"text": "desc"}, "exploits": 2, "categories": ["OpenSSL"]},
               "ssh-weak-mac": {"id": "ssh-weak-mac", "title": "SSH weak MAC", "severity": "Moderate", "cves": []}}

    def handler(request):
        calls.append(request)
        path = request.url.path
        page = int(request.url.params.get("page", 0))
        if path == "/api/3/sites":
            return httpx.Response(200, json={"resources": sites, "page": {"number": 0, "size": 500, "totalPages": 1, "totalResources": 2}})
        if path == "/api/3/assets/search":
            body = json.loads(request.content)
            site = body["filters"][0]["values"][0]
            rows = [a for a in assets if a["site"] == site]
            chunk = rows[page:page + 1]  # one asset per page: exercises paging
            return httpx.Response(200, json={"resources": chunk, "page": {"number": page, "size": 1, "totalPages": len(rows)}})
        if path.startswith("/api/3/assets/") and path.endswith("/vulnerabilities"):
            asset_id = int(path.split("/")[4])
            return httpx.Response(200, json={"resources": vulns.get(asset_id, []), "page": {"number": 0, "totalPages": 1}})
        if path.startswith("/api/3/vulnerabilities/"):
            vid = path.rsplit("/", 1)[1]
            return httpx.Response(200, json=details[vid]) if vid in details else httpx.Response(404)
        return httpx.Response(404)

    feeds.on(R7, handler)


def test_rapid7_sync_routes_assets_and_caches_vulnerability_details(db, feeds, env):
    set_secret(db, "rapid7_username", "nxuser")
    set_secret(db, "rapid7_password", "pw-not-real-1111")
    rapid7.set_settings(db, {"base_url": f"https://{R7}:3780", "rules": [
        {"field": "site", "value": "ran south", "lob_id": str(env["ran"].id)},
        {"field": "ip_range", "value": "10.9.0.0/16", "lob_id": str(env["ran"].id)}],
        "default_lob_id": str(env["core"].id)})
    db.commit()
    now = datetime.now(timezone.utc)
    recent = (now - timedelta(hours=2)).isoformat()
    assets = [
        {"site": 1, "id": 101, "ip": "10.0.0.5", "hostName": "pgw01.core.example", "mac": "AA:BB:CC:00:11:22",
         "os": "Linux", "history": [{"type": "SCAN", "date": recent}]},
        {"site": 1, "id": 102, "ip": "10.9.1.1", "hostName": "enb9", "history": [{"type": "SCAN", "date": recent}]},
        {"site": 2, "id": 103, "ip": "10.2.0.1", "history": [{"type": "SCAN", "date": recent}]},
    ]
    calls = []
    r7_api(feeds, assets, calls)
    state = rapid7.sync(db, session_factory=env["factory"])
    assert state["status"] == "complete", state
    search = json.loads(next(c for c in calls if c.url.path == "/api/3/assets/search").content)
    assert search["filters"][1] == {"field": "last-scan-date", "operator": "is-on-or-after",
                                    "value": (now - timedelta(days=30)).strftime("%Y-%m-%d")}
    core = db.query(ScanImport).filter_by(source="rapid7", lob_id=env["core"].id).one()
    ran = db.query(ScanImport).filter_by(source="rapid7", lob_id=env["ran"].id).one()
    assert core.policy_name == "rapid7:insightvm" and core.file_format == "nessus_xml"
    rows = _findings(db, core.id)
    assert [(r.plugin_id, r.severity, r.host_fqdn) for r in rows] == [
        ("R7-openssl-cve-2026-1111", 4, "pgw01.core.example"), ("R7-ssh-weak-mac", 2, "pgw01.core.example")]
    assert rows[0].cve_list == ["CVE-2026-1111"] and rows[0].cvss_v3_score == 9.8
    # 10.9.1.1 is in site "Core DC" but its IP rule sends it to RAN; asset 103 has nothing open.
    assert {r.host_ip for r in _findings(db, ran.id)} == {"10.9.1.1"}
    assert db.query(HostScan).filter_by(scan_import_id=ran.id).count() == 2
    detail_calls = [c for c in calls if c.url.path.startswith("/api/3/vulnerabilities/")]
    assert len(detail_calls) == 3  # two details + one 404 for the invulnerable check

    # Next run: nothing scanned since the watermark -> no import; details not fetched again.
    for a in assets:
        a["history"] = [{"type": "SCAN", "date": (now - timedelta(days=2)).isoformat()}]
    calls.clear()
    state = rapid7.sync(db, session_factory=env["factory"])
    assert state["imported"] == [] and state["assets"] == 0
    assert not [c for c in calls if "/vulnerabilities" in c.url.path]


R7_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<NexposeReport version="2.0">
<scans><scan id="5" name="Core" startTime="20261212T090000000" endTime="20261212T100000000" status="finished"/></scans>
<nodes><node address="10.0.0.7" status="alive" hardware-address="001122334455">
<names><name>sgw01.core.example</name></names>
<fingerprints><os certainty="0.9" vendor="Linux" product="Linux" version="5.4"/></fingerprints>
<tests><test id="ssh-weak-mac" status="vulnerable-version"><Paragraph>hmac-md5</Paragraph></test></tests>
<endpoints><endpoint protocol="tcp" port="443" status="open"><services><service name="HTTPS"><tests>
<test id="openssl-cve-2026-1111" status="vulnerable-exploited"><Paragraph>OpenSSL 1.0.2</Paragraph></test>
<test id="apache-cve-2026-2222" status="not-vulnerable"/>
</tests></service></services></endpoint></endpoints></node></nodes>
<VulnerabilityDefinitions>
<vulnerability id="openssl-cve-2026-1111" title="OpenSSL heap overflow" severity="10" cvssScore="7.5" cvssV3Score="9.8">
<description><ContainerBlockElement><Paragraph>desc</Paragraph></ContainerBlockElement></description>
<references><reference source="CVE">CVE-2026-1111</reference><reference source="URL">https://example.org</reference></references>
<exploits><exploit id="1" title="x" type="exploitdb" link="x" skillLevel="Expert"/></exploits>
<solution><ContainerBlockElement><Paragraph>Upgrade</Paragraph></ContainerBlockElement></solution></vulnerability>
<vulnerability id="ssh-weak-mac" title="SSH weak MAC" severity="3" cvssScore="2.6"/>
</VulnerabilityDefinitions></NexposeReport>"""

R7_CSV = b"""Asset IP Address,Asset Names,Asset MAC Addresses,Asset OS Name,Vulnerability ID,Vulnerability Title,Vulnerability Severity Level,Vulnerability CVSS Score,Vulnerability CVSSv3 Score,Vulnerability CVE IDs,Vulnerability Proof,Service Port,Service Protocol,Vulnerability Test Result Code
10.0.0.8,amf01.core.example,,Linux,openssl-cve-2026-1111,OpenSSL heap overflow,9,7.5,9.8,CVE-2026-1111,OpenSSL 1.0.2,443,tcp,VE
10.0.0.8,amf01.core.example,,Linux,apache-x,Apache X,5,5.0,,,,80,tcp,NV
"""


def test_rapid7_file_uploads(db, env):
    scan = rapid7.import_file(db, R7_XML, "core.xml", env["core"].id, session_factory=env["factory"])
    imported = db.get(ScanImport, scan["scan_import_id"])
    assert imported.file_format == "tenable_csv" and imported.status == "complete"  # a report may be filtered
    rows = _findings(db, imported.id)
    assert [(r.plugin_id, r.severity, r.raw_row["port"]) for r in rows] == [
        ("R7-openssl-cve-2026-1111", 4, "443"), ("R7-ssh-weak-mac", 2, None)]
    assert rows[0].cve_list == ["CVE-2026-1111"] and rows[0].exploit_available is True and rows[0].solution == "Upgrade"

    scan = rapid7.import_file(db, R7_CSV, "core.csv", env["core"].id, session_factory=env["factory"])
    [row] = _findings(db, scan["scan_import_id"])
    assert (row.host_ip, row.severity, row.cvss_v3_score) == ("10.0.0.8", 4, 9.8)


# --- Tenable.io ----------------------------------------------------------------------------------------

NESSUS = """<?xml version="1.0"?><NessusClientData_v2><Policy><policyName>Core credentialed</policyName></Policy>
<Report name="r"><ReportHost name="10.9.0.1"><HostProperties><tag name="host-ip">10.9.0.1</tag></HostProperties>
<ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="1001" pluginName="OpenSSL X">
<cve>CVE-2026-1111</cve></ReportItem></ReportHost></Report></NessusClientData_v2>"""


def test_tenable_io_exports_each_completed_run_once(db, feeds, env):
    set_secret(db, "tenable_io_access_key", "ak-not-real")
    set_secret(db, "tenable_io_secret_key", "sk-not-real")
    tenable_io.set_settings(db, {"rules": [{"field": "folder", "value": "Core", "lob_id": str(env["core"].id)},
                                           {"field": "ip_range", "value": "10.9.0.0/16", "lob_id": str(env["ran"].id)}]})
    db.commit()
    end = int((datetime.now(timezone.utc) - timedelta(hours=3)).timestamp())
    calls, polls = [], {"n": 0}

    def handler(request):
        calls.append(request)
        assert request.headers["X-ApiKeys"] == "accessKey=ak-not-real;secretKey=sk-not-real"
        path = request.url.path
        if path == "/scans":
            return httpx.Response(200, json={"folders": [{"id": 3, "name": "Core"}, {"id": 4, "name": "Other"}],
                                             "scans": [{"id": 10, "name": "Core weekly", "folder_id": 3},
                                                       {"id": 11, "name": "Misc", "folder_id": 4}]})
        if path.endswith("/history"):
            return httpx.Response(200, json={"history": [
                {"id": 900 + int(path.split("/")[2]), "status": "completed", "time_end": end},
                {"id": 1, "status": "running", "time_end": None}]})
        if path.endswith("/export") and request.method == "POST":
            assert json.loads(request.content) == {"format": "nessus"}
            return httpx.Response(200, json={"file": 55})
        if path.endswith("/status"):
            polls["n"] += 1
            return httpx.Response(200, json={"status": "loading" if polls["n"] % 2 else "ready"})
        if path.endswith("/download"):
            return httpx.Response(200, content=NESSUS.encode())
        return httpx.Response(404)

    feeds.on(TIO, handler)
    state = tenable_io.sync(db, session_factory=env["factory"])
    assert state["status"] == "complete", state
    refs = {s.external_ref: s.lob_id for s in db.query(ScanImport).filter_by(source="tenable_io").all()}
    assert refs == {"tio:10:910": env["core"].id, "tio:11:911": env["ran"].id}  # folder rule, then IP rule
    core = db.query(ScanImport).filter_by(external_ref="tio:10:910").one()
    assert core.policy_name == "Core credentialed" and core.status == "complete"
    first_since = int(calls[0].url.params["last_modification_date"])
    assert abs(first_since - int((datetime.now(timezone.utc) - timedelta(days=14)).timestamp())) < 60

    calls.clear()
    state = tenable_io.sync(db, session_factory=env["factory"])
    assert state["imported"] == [] and not [c for c in calls if "export" in c.url.path]


# --- generic -----------------------------------------------------------------------------------------


def test_generic_csv_with_guessed_columns(db, env):
    content = b"Host,IP Address,Vulnerability,Severity,CVE,Port\nnode1.core.example,10.0.5.1,Telnet enabled,High,,23\n" \
              b"node1.core.example,10.0.5.1,Old OpenSSL,critical,CVE-2026-1111;CVE-2026-1112,443\n,,orphan,low,,\n"
    scan = generic.import_file(db, content, "tool.csv", env["core"].id, session_factory=env["factory"])
    assert scan["rows"] == 3 and scan["skipped_rows"] == 1 and scan["mapping"]["name"] == "Vulnerability"
    rows = _findings(db, scan["scan_import_id"])
    assert sorted((r.plugin_name, r.severity, tuple(r.cve_list)) for r in rows) == [
        ("Old OpenSSL", 4, ("CVE-2026-1111", "CVE-2026-1112")), ("Telnet enabled", 3, ())]
    assert db.get(ScanImport, scan["scan_import_id"]).file_format == "tenable_csv"


def test_generic_json_with_mapping_and_severity_map(db, env):
    payload = {"meta": {"tool": "x"}, "data": {"items": [
        {"asset": {"ip": "10.0.6.1", "name": "upf01"}, "check": {"title": "Default creds", "level": "P1"},
         "refs": ["CVE-2026-4444"], "score": "9.1"},
        {"asset": {"ip": "10.0.6.1", "name": "upf01"}, "check": {"title": "Banner", "level": "P4"}, "refs": []},
    ]}}
    profile = {"records_path": "data.items", "severity_map": {"P1": "critical", "P4": 0},
               "mapping": {"ip": "asset.ip", "hostname": "asset.name", "name": "check.title", "severity": "check.level",
                           "cves": "refs", "cvss_v3": "score"}}
    generic.save_profile(db, "tool-x", profile)
    scan = generic.import_file(db, json.dumps(payload).encode(), "x.json", env["core"].id, profile_name="tool-x",
                               session_factory=env["factory"])
    rows = _findings(db, scan["scan_import_id"])
    assert sorted((r.plugin_name, r.severity, r.cvss_v3_score) for r in rows) == [("Banner", 0, None), ("Default creds", 4, 9.1)]
    assert {r.netbios_name for r in rows} == {"UPF01"}
    with pytest.raises(common.ImporterError, match="Unknown mapping"):
        generic.validate({"mapping": {"hostt": "x"}})
    with pytest.raises(common.ImporterError, match="name column"):
        generic.parse(b"ip,foo\n1.1.1.1,x\n", None)


# --- API + scheduler --------------------------------------------------------------------------------


def test_settings_api_keeps_credentials_write_only(client, db):
    body = client.put("/api/scanner-imports/qualys/settings", json={
        "base_url": "https://qualysapi.qualys.example/", "username": "apiuser", "password": "pw-not-real-2222",
        "rules": [{"field": "ip_range", "value": "10.0.0.0/8", "lob_id": "x"}]}).json()
    assert body["base_url"] == "https://qualysapi.qualys.example"
    assert body["credentials"]["qualys_password"]["configured"] and "pw-not-real" not in json.dumps(body)
    assert client.put("/api/scanner-imports/qualys/settings", json={"base_url": "http://plain"}).status_code == 400
    assert client.put("/api/scanner-imports/qualys/settings", json={
        "rules": [{"field": "ip_range", "value": "not-an-ip", "lob_id": "x"}]}).status_code == 400
    overview = client.get("/api/scanner-imports").json()
    assert [i["source"] for i in overview["importers"]] == ["qualys", "rapid7", "tenable_io"]
    assert client.get("/api/scanner-imports/nope/settings").status_code == 404


def test_upload_api_generic_preview_and_import(client, db, env, monkeypatch):
    from app.api.routes import scanner_imports

    monkeypatch.setattr(scanner_imports, "SessionLocal", env["factory"])
    csv_bytes = b"ip,title,severity\n10.0.7.1,Weak SNMP community,high\n"
    preview = client.post("/api/scanner-imports/generic/preview", files={"file": ("t.csv", csv_bytes)}).json()
    assert preview["guessed_mapping"] == {"ip": "ip", "name": "title", "severity": "severity"} and preview["findings"] == 1
    resp = client.post("/api/scanner-imports/generic/upload", files={"file": ("t.csv", csv_bytes)},
                       data={"lob_id": str(env["core"].id)})
    assert resp.status_code == 200, resp.text
    db.expire_all()
    assert db.get(ScanImport, resp.json()["scan_import_id"]).status == "complete"
    bad = client.post("/api/scanner-imports/generic/upload", files={"file": ("t.csv", b"a,b\n1,2\n")},
                      data={"lob_id": str(env["core"].id)})
    assert bad.status_code == 400
    assert client.post("/api/scanner-imports/tenable_io/upload", files={"file": ("t.csv", csv_bytes)},
                       data={"lob_id": str(env["core"].id)}).status_code == 404


def test_scheduler_runs_only_enabled_and_due_importers(db, monkeypatch):
    ran = []
    for module in (qualys, rapid7, tenable_io):
        monkeypatch.setattr(module, "sync", lambda _db, session_factory=None, m=module: ran.append(m.SOURCE) or {"status": "complete"})
    assert scheduler.importers_sync_if_due(db) == {}
    qualys.set_settings(db, {"enabled": True})
    assert scheduler.importers_sync_if_due(db) == {"qualys": "complete"} and ran == ["qualys"]
    intake._set_state(db, "qualys", {"status": "complete", "finished_at": datetime.now(timezone.utc).isoformat()})
    assert scheduler.importers_sync_if_due(db) == {}  # not due within its interval


def test_tenable_sc_routing_helpers_reused_by_tenable_io():
    # The Tenable.io importer reuses Tenable.sc's IP routing helpers; keep their contract pinned.
    from app.ingestion.tenable_sc import host_ips_in, route_by_ip

    assert host_ips_in(NESSUS.encode()) == ["10.9.0.1"]
    assert route_by_ip(["10.9.0.1"], [{"field": "ip_range", "value": "10.9.0.0/16", "lob_id": "R"}]) == "R"
