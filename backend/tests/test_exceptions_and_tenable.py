"""Exception register (template, import with column mapping, matching, ServiceNow) and the
Tenable.sc connector (LOB routing, download, sync) - network layers faked."""

import io
import json
import zipfile
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.ingestion import tenable_sc
from app.models.line_of_business import LineOfBusiness
from app.models.risk_context import RiskException
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import exceptions as exc_mod
from app.settings_store import set_secret
from tests.tsc_fake import FakeTenableSc

NOW = datetime.now(timezone.utc)


def _group(db, name="Weak SSL", node="STP", lob="Core", cves=("CVE-2016-2183",)):
    g = VulnerabilityGroup(dedup_key=f"dk-{name}-{node}", group_key=f"dk-{name}-{node}::{lob}", node_type=node,
                           vulnerability_name=name, lob=lob, max_severity="high", cve_list=list(cves))
    db.add(g)
    db.flush()
    return g


def test_suggest_mapping_recognises_common_headers():
    mapping = exc_mod.suggest_mapping(["SOD No", "CVE", "IP Address", "Business Justification",
                                       "Approved By", "Valid Till", "Something else"])
    assert mapping == {"reference": "SOD No", "cves": "CVE", "hosts": "IP Address",
                       "reason": "Business Justification", "approver": "Approved By",
                       "expires_at": "Valid Till"}


def test_template_round_trips_through_import(db):
    headers, rows = exc_mod.read_table(exc_mod.template_xlsx(), "t.xlsx")
    assert headers[0] == "SOD Reference" and len(rows) == 1
    result = exc_mod.import_rows(db, rows, exc_mod.suggest_mapping(headers))
    assert result == {"created": 1, "updated": 0, "skipped": 0, "errors": []}
    record = db.query(RiskException).one()
    assert record.scope["cves"] == ["CVE-2016-2183"] and record.scope["node_types"] == ["STP"]
    assert record.expires_at == datetime(2027, 2, 28, tzinfo=timezone.utc)
    # Re-importing updates, never duplicates.
    assert exc_mod.import_rows(db, rows, exc_mod.suggest_mapping(headers))["updated"] == 1


def test_import_reports_unusable_rows():
    rows = [{"Ref": "", "CVE": "CVE-1"}, {"Ref": "SOD-2", "CVE": ""}, {"Ref": "SOD-3", "CVE": "CVE-3", "Exp": "31/02/2027x"}]
    with pytest.raises(ValueError):
        exc_mod.import_rows(None, rows, {"cves": "CVE"})


def test_matching_scope_status_and_dates(db):
    stp = _group(db)
    other = _group(db, name="Telnet", node="HSS", cves=())
    db.add_all([
        RiskException(reference="A", status="approved", scope={"cves": ["CVE-2016-2183"], "node_types": ["STP"]}),
        RiskException(reference="B", status="pending", scope={"name_contains": "telnet"}),
        RiskException(reference="C", status="approved", scope={"name_contains": "telnet"},
                      expires_at=NOW - timedelta(days=1)),
    ])
    db.flush()
    index = exc_mod.ExceptionIndex(db)
    assert index.for_group(stp).reference == "A"
    assert index.for_group(other) is None  # B pending, C expired


def test_exceptions_api(client, db):
    _group(db)
    assert client.get("/api/exceptions/template").status_code == 200
    preview = client.post("/api/exceptions/import/preview",
                          files={"file": ("r.csv", "SOD No,CVE,Expiry\nSOD-9,CVE-2016-2183,2099-01-01\n", "text/csv")}).json()
    assert preview["suggested_mapping"] == {"reference": "SOD No", "cves": "CVE", "expires_at": "Expiry"}
    result = client.post("/api/exceptions/import",
                         files={"file": ("r.csv", "SOD No,CVE,Expiry\nSOD-9,CVE-2016-2183,2099-01-01\n", "text/csv")},
                         data={"mapping": json.dumps(preview["suggested_mapping"])}).json()
    assert result["created"] == 1
    listing = client.get("/api/exceptions").json()
    assert listing[0]["in_force"] and listing[0]["covered_vulnerabilities"] == 1
    assert client.put("/api/exceptions", json={"reference": "X"}).status_code == 400  # no scope


class _FakeSnow:
    def __init__(self, rows):
        self.rows = rows

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, path, params=None):
        offset = int(params["sysparm_offset"])
        page = self.rows[offset: offset + int(params["sysparm_limit"])]
        return httpx.Response(200, json={"result": page}, request=httpx.Request("GET", "https://x" + path))


def test_servicenow_sync_upserts_on_reference(db, monkeypatch):
    rows = [{"sys_id": "1", "number": "RITM001", "short_description": "SSL", "state": "Approved",
             "u_cves": "CVE-2016-2183", "expiry_date": "2099-01-01"},
            {"sys_id": "2", "number": "RITM002", "state": "Approved", "u_cves": ""}]
    exc_mod.set_snow_settings(db, {"instance_url": "https://x.service-now.com", "username": "u", "table": "u_sod",
                                   "field_map": {"reference": "number", "title": "short_description",
                                                 "status": "state", "cves": "u_cves", "expires_at": "expiry_date"}})
    monkeypatch.setattr(exc_mod, "_snow_client", lambda _db: (_FakeSnow(rows), exc_mod.get_snow_settings(db)))
    state = exc_mod.snow_sync(db)
    assert state["status"] == "complete" and state["created"] == 1 and state["skipped"] == 1
    record = db.query(RiskException).one()
    assert (record.reference, record.source, record.external_id) == ("RITM001", "servicenow", "1")
    assert exc_mod.snow_sync(db)["updated"] == 1


def test_servicenow_settings_reject_http(db):
    with pytest.raises(ValueError):
        exc_mod.set_snow_settings(db, {"instance_url": "http://x"})


# --- Tenable.sc ------------------------------------------------------------------------


def test_route_to_lob_first_rule_wins():
    rules = [{"field": "repository", "value": "Core-Repo", "lob_id": "L1"},
             {"field": "scan_name", "value": "ran -", "lob_id": "L2"}]
    assert tenable_sc.route_to_lob({"repository": {"id": "7", "name": "Core-Repo"}, "name": "x"}, rules) == "L1"
    assert tenable_sc.route_to_lob({"repository": {"name": "Other"}, "name": "RAN - weekly"}, rules) == "L2"
    assert tenable_sc.route_to_lob({"repository": {"name": "Other"}, "name": "IT"}, rules) is None


NESSUS = ('<?xml version="1.0"?><NessusClientData_v2><Report name="r"><ReportHost name="10.1.1.1">'
          '<HostProperties><tag name="host-ip">10.1.1.1</tag></HostProperties>'
          '<ReportItem port="0" severity="2" pluginID="1" pluginName="Thing"/></ReportHost></Report></NessusClientData_v2>')


def test_sync_imports_new_completed_results_once(db, monkeypatch, tmp_path):
    lob = LineOfBusiness(name="Core")
    db.add(lob)
    db.flush()
    tenable_sc.set_settings(db, {"base_url": "https://sc.example", "rules": [
        {"field": "repository", "value": "Core-Repo", "lob_id": str(lob.id)}]})
    finished = NOW - timedelta(hours=2)
    fake = FakeTenableSc()
    fake.add("11", "Core weekly", finished, NESSUS)
    fake.add("12", "IT weekly", finished, NESSUS, repository="IT")
    fake.add("13", "Core running", finished, NESSUS, status="Running")
    ingested = []
    monkeypatch.setattr(tenable_sc, "_client", fake.client)
    monkeypatch.setattr(tenable_sc.settings, "upload_dir", str(tmp_path))

    def fake_ingest(scan_id, path, factory, resume=False):
        ingested.append(open(path).read())
        scan = db.get(ScanImport, scan_id)
        scan.status = "complete"
        db.commit()

    monkeypatch.setattr("app.ingestion.pipeline.run_ingestion", fake_ingest)
    state = tenable_sc.sync(db)
    assert state["status"] == "complete"
    assert [i["id"] for i in state["imported"]] == ["11"]
    assert [s["id"] for s in state["skipped"]] == ["12"]
    assert fake.downloads == ["/rest/scanResult/11/download"] and ingested == [NESSUS]
    scan = db.query(ScanImport).filter_by(external_ref="tsc:11").one()
    assert (scan.source, scan.lob_id, scan.file_format) == ("tenable_sc", lob.id, "nessus_xml")
    # Second run: already imported, nothing downloaded again.
    assert tenable_sc.sync(db)["imported"] == [] and fake.downloads == ["/rest/scanResult/11/download"]


def test_sync_failure_is_recorded_without_leaking_keys(db, monkeypatch):
    tenable_sc.set_settings(db, {"base_url": "https://sc.example"})
    set_secret(db, "tenable_sc_access_key", "ACCESSKEY123456")
    set_secret(db, "tenable_sc_secret_key", "SECRETKEY987654")

    def refuse(_db):
        raise httpx.ConnectError("boom SECRETKEY987654")

    monkeypatch.setattr(tenable_sc, "_client", refuse)
    state = tenable_sc.sync(db)
    assert state["status"] == "failed" and "SECRETKEY" not in json.dumps(state)


def test_tenable_settings_api_hides_keys(client):
    body = client.put("/api/tenable-sc/settings", json={"base_url": "https://sc.example/", "access_key": "AK-12345678",
                                                        "secret_key": "SK-87654321"}).json()
    assert body["base_url"] == "https://sc.example" and body["secret_key"]["configured"]
    assert "SK-87654321" not in json.dumps(body)
    assert client.put("/api/tenable-sc/settings", json={"base_url": "http://x"}).status_code == 400


def test_route_by_ip_picks_the_lob_holding_most_hosts():
    rules = [{"field": "ip_range", "value": "10.1.0.0/16", "lob_id": "CORE"},
             {"field": "ip_range", "value": "10.2.0.0/16, 10.3.0.0/16", "lob_id": "RAN"}]
    assert tenable_sc.route_by_ip(["10.1.1.1", "10.2.0.5", "10.3.9.9"], rules) == "RAN"
    assert tenable_sc.route_by_ip(["192.168.1.1", "bad"], rules) is None
    assert tenable_sc.host_ips_in(NESSUS.encode()) == ["10.1.1.1"]


def test_sync_routes_by_ip_range_when_metadata_rules_do_not_match(db, monkeypatch, tmp_path):
    lob = LineOfBusiness(name="Core")
    db.add(lob)
    db.flush()
    tenable_sc.set_settings(db, {"base_url": "https://sc.example", "rules": [
        {"field": "ip_range", "value": "10.1.0.0/16", "lob_id": str(lob.id)}]})
    fake = FakeTenableSc()
    fake.add("21", "Weekly", NOW - timedelta(hours=1), NESSUS, repository="Shared")
    monkeypatch.setattr(tenable_sc, "_client", fake.client)
    monkeypatch.setattr(tenable_sc.settings, "upload_dir", str(tmp_path))

    def fake_ingest(scan_id, path, factory, resume=False):
        db.get(ScanImport, scan_id).status = "complete"
        db.commit()

    monkeypatch.setattr("app.ingestion.pipeline.run_ingestion", fake_ingest)
    state = tenable_sc.sync(db)
    assert [i["id"] for i in state["imported"]] == ["21"]
    assert fake.downloads == ["/rest/scanResult/21/download"]  # downloaded once, not twice
