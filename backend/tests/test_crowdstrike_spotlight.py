"""CrowdStrike Falcon as a finding source (app/ingestion/crowdstrike_spotlight.py): mapping
Spotlight detections to findings, paging the Hosts and Spotlight APIs, ingestion through the
real pipeline, sensor coverage, and the cloud / ingest settings API.

The Falcon API is faked with httpx.MockTransport behind the real client (cs._open_client),
the same pattern as tests/test_crowdstrike.py."""

from datetime import datetime as _dt, timedelta as _td, timezone as _tz
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest
from sqlalchemy.orm import sessionmaker

import app.prioritization.pipeline as prio
from app.config import settings as app_settings
from app.ingestion import crowdstrike_spotlight as spotlight
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness

# A sensor seen yesterday counts as current; a fixed date would go stale as the calendar moves on.
_RECENT = (_dt.now(_tz.utc) - _td(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import crowdstrike_client as cs
from app.settings_store import set_secret

DEVICES = {
    "aid1": {"device_id": "aid1", "hostname": "web01", "machine_domain": "corp.example",
             "local_ip": "10.0.0.1", "mac_address": "AA-BB-CC-00-00-01", "platform_name": "Linux",
             "os_version": "RHEL 9.2", "last_seen": _RECENT},
    "aid2": {"device_id": "aid2", "hostname": "db01", "local_ip": "10.0.0.2", "platform_name": "Linux",
             "mac_address": "aa:bb:cc:00:00:02", "last_seen": _RECENT},
    "aid3": {"device_id": "aid3", "hostname": "app03", "local_ip": "10.0.0.3", "platform_name": "Windows",
             "last_seen": "2025-01-01T00:00:00Z"},
}

LOG4J = {
    "id": "aid1_v1", "aid": "aid1", "status": "open",
    "created_timestamp": "2026-12-01T00:00:00Z", "updated_timestamp": "2026-12-10T00:00:00Z",
    "cve": {"id": "cve-2021-44228", "base_score": 10.0, "severity": "CRITICAL", "exploit_status": 90,
            "exprt_rating": "CRITICAL", "description": "Log4Shell", "cisa_info": {"is_cisa_kev": True}},
    "apps": [{"product_name_version": "Log4j 2.14.1", "product_name_normalized": "Log4j"}],
    "remediation": {"entities": [{"title": "Update Apache Log4j", "action": "Update to 2.17.1 or later"}]},
    "host_info": {"hostname": "web01", "local_ip": "10.0.0.1"},
}
NOT_A_CVE = {"id": "aid2_v2", "aid": "aid2", "status": "open", "cve": {"id": "CS-MISCONFIG-1"}}
WEBP = {
    "id": "aid2_v3", "aid": "aid2", "status": "reopen",
    "cve": {"id": "CVE-2023-4863", "base_score": 8.8, "severity": "HIGH", "exploit_status": 30},
    "apps": [{"product_name_version": "libwebp 1.0", "product_name_normalized": "libwebp"}],
}


def _configure(db, lob_id=None):
    set_secret(db, "crowdstrike_client_id", "id-1234567890")
    set_secret(db, "crowdstrike_client_secret", "s3cr3t-value-abcdef")
    if lob_id is not None:
        spotlight.set_settings(db, {"default_lob_id": str(lob_id)})


class FakeFalcon:
    """Hosts + Spotlight API. `vulns` can be changed between runs."""

    def __init__(self, vulns):
        self.vulns = list(vulns)
        self.calls: list[tuple[str, str]] = []
        self.filters: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        query = parse_qs(request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query)
        self.calls.append((request.method, path))
        if path == "/oauth2/token":
            assert b"s3cr3t-value-abcdef" in request.content
            return httpx.Response(201, json={"access_token": "tok", "expires_in": 1799})
        assert request.headers["Authorization"] == "Bearer tok"
        if path == spotlight.DEVICE_QUERY_PATH:
            # Two scroll pages: aid1, aid2 then aid3.
            if "offset" not in query:
                return httpx.Response(200, json={"resources": ["aid1", "aid2"],
                                                 "meta": {"pagination": {"offset": "scroll-1", "total": 3}}})
            assert query["offset"] == ["scroll-1"]
            return httpx.Response(200, json={"resources": ["aid3"],
                                             "meta": {"pagination": {"offset": "scroll-2", "total": 3}}})
        if path == spotlight.DEVICE_ENTITY_PATH:
            import json

            ids = json.loads(request.content)["ids"]
            return httpx.Response(200, json={"resources": [DEVICES[i] for i in ids if i in DEVICES]})
        if path in (spotlight.VULN_QUERY_PATH, spotlight.VULN_COMBINED_PATH):
            fql = query["filter"][0]
            rows = self.vulns
            if fql.startswith("updated_timestamp:>"):
                since = fql.split("'")[1]
                rows = [v for v in rows if (v.get("updated_timestamp") or "") > since]
            else:
                assert fql.startswith("status:['open','reopen']")
                rows = [v for v in rows if v.get("status", "open") in ("open", "reopen")]
                if "+aid:[" in fql:
                    wanted_aids = {a.strip("'") for a in fql.split("+aid:[")[1].split("]")[0].split(",")}
                    rows = [v for v in rows if v["aid"] in wanted_aids]
            if "+created_timestamp:>='" in fql:  # a keyset restart / end-of-stream check
                since = fql.split("+created_timestamp:>='")[1].split("'")[0]
                rows = [v for v in rows if (v.get("created_timestamp") or "")[:19] + "Z" >= since]
            if path == spotlight.VULN_QUERY_PATH:  # count probe
                assert query["limit"] == ["1"]
                return httpx.Response(200, json={"resources": [v["id"] for v in rows[:1]],
                                                 "meta": {"pagination": {"total": len(rows)}}})
            self.filters.append(fql)
            facets = set(query.get("facet", []))
            if facets:
                assert facets == {"cve", "host_info", "remediation"}
            else:  # the change list is read without facets
                rows = [{k: v for k, v in r.items() if k not in ("cve", "host_info", "remediation")} for r in rows]
            assert query["sort"] == ["created_timestamp|asc"]
            # Page size 2: the `after` token carries on to the rest.
            start = int(query.get("after", ["0"])[0])
            page = rows[start:start + 2]
            after = str(start + 2) if start + 2 < len(rows) else None
            meta = {"pagination": {"total": len(rows), **({"after": after} if after else {})}}
            return httpx.Response(200, json={"resources": page, "meta": meta})
        return httpx.Response(404, json={"errors": [{"message": "no such path"}]})


@pytest.fixture()
def falcon(monkeypatch):
    def install(vulns):
        fake = FakeFalcon(vulns)
        real = httpx.Client
        monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(fake.handler), **kw))
        return fake

    return install


# --- mapping (pure) ---------------------------------------------------------------------


def test_finding_from_vulnerability_maps_host_and_cve():
    item = spotlight.finding_from_vulnerability(LOG4J, DEVICES["aid1"])
    assert item.plugin_id == "CS-CVE-2021-44228"
    assert item.plugin_name == "CVE-2021-44228 in Log4j"  # no version: groups across hosts
    assert item.cve_list == ["CVE-2021-44228"] and item.severity == 4 and item.cvss_v3_score == 10.0
    assert (item.host_ip, item.host_fqdn, item.netbios_name) == ("10.0.0.1", "web01.corp.example", "WEB01")
    assert item.mac_address == "aa:bb:cc:00:00:01"
    assert item.exploit_available is True
    assert item.solution == "Update to 2.17.1 or later"
    assert item.raw_row["is_cisa_kev"] is True and item.raw_row["source"] == "crowdstrike"
    assert item.host_properties["crowdstrike-aid"] == "aid1"
    assert "Log4j 2.14.1" in item.plugin_output


def test_detection_without_a_cve_is_skipped_and_severity_falls_back_to_score():
    assert spotlight.finding_from_vulnerability(NOT_A_CVE, DEVICES["aid2"]) is None
    scored = {**WEBP, "cve": {"id": "CVE-2023-4863", "base_score": 7.5}}
    assert spotlight.finding_from_vulnerability(scored, DEVICES["aid2"]).severity == 3


def test_host_only_marker_and_jsonl_round_trip(tmp_path):
    marker = spotlight.host_only_finding(DEVICES["aid3"])
    assert marker.host_only and marker.plugin_id == "" and marker.netbios_name == "APP03"
    items = [spotlight.finding_from_vulnerability(LOG4J, DEVICES["aid1"]), marker]
    path = tmp_path / "cs.jsonl"
    spotlight.write_jsonl(path, items)
    assert list(spotlight.parse_spotlight_file(str(path))) == items


def test_route_lob_uses_ip_rules_then_default():
    rules = [{"field": "ip_range", "value": "10.1.0.0/16", "lob_id": "lob-a"}]
    assert spotlight.route_lob("10.1.2.3", rules, "lob-default") == "lob-a"
    assert spotlight.route_lob("10.9.0.1", rules, "lob-default") == "lob-default"
    assert spotlight.route_lob("10.9.0.1", rules, "") is None


def test_compute_coverage_matches_on_name_and_mac_never_ip_alone():
    from datetime import datetime, timezone

    def asset(i, **kw):
        base = dict(id=i, host_key=f"k{i}", host_ip=None, host_fqdn=None, netbios_name=None,
                    mac_address=None, lob="Core", node_type=None, identifiers={})
        return SimpleNamespace(**{**base, **kw})

    assets = [asset(1, netbios_name="WEB01"),                    # by name
              asset(2, host_ip="10.0.0.9", mac_address="aa:bb:cc:00:00:02"),  # by MAC
              asset(3, host_ip="10.0.0.3"),                       # same IP as a sensor: NOT enough
              asset(4, host_fqdn="mail.corp.example", host_ip="10.0.0.50")]  # no sensor
    covered: set = set()
    out = spotlight.compute_coverage(list(DEVICES.values()), assets,
                                     now=datetime(2026, 12, 12, tzinfo=timezone.utc), covered_ids=covered)
    assert out["sensor_hosts"] == 3 and out["sensor_hosts_seen_recently"] == 2
    assert out["assets_with_sensor"] == 2 and out["assets_without_sensor"] == 2
    assert out["coverage_percent"] == 50.0 and out["sensors_not_in_inventory"] == 1
    assert covered == {1, 2}
    assert [u["host"] for u in out["uncovered_sample"]] == ["10.0.0.3", "mail.corp.example"]
    assert out["platforms"] == {"Linux": 2, "Windows": 1}


# --- paging through the real client -------------------------------------------------------


def test_paging_follows_scroll_and_after_tokens(db, falcon):
    _configure(db)
    fake = falcon([LOG4J, NOT_A_CVE, WEBP])
    with cs._open_client(db) as client:
        devices = spotlight.fetch_devices(client)
        vulns = list(spotlight.iter_vulnerabilities(client))
    assert sorted(devices) == ["aid1", "aid2", "aid3"]
    assert [v["id"] for v in vulns] == ["aid1_v1", "aid2_v2", "aid2_v3"]
    pages = [p for m, p in fake.calls if p == spotlight.VULN_COMBINED_PATH]
    assert len(pages) == 2  # two pages of detections, facets included - no entities calls
    assert [p for m, p in fake.calls if p == spotlight.DEVICE_QUERY_PATH] == [spotlight.DEVICE_QUERY_PATH] * 2


def test_max_rows_caps_the_detection_stream(db, falcon):
    _configure(db)
    falcon([LOG4J, NOT_A_CVE, WEBP])
    capped: dict = {}
    with cs._open_client(db) as client:
        rows = list(spotlight.iter_vulnerabilities(client, max_rows=1, capped=capped))
    assert len(rows) == 1 and capped == {"hit": True}


# --- ingestion end to end -------------------------------------------------------------------


@pytest.fixture()
def lob(db):
    row = LineOfBusiness(name="Core")
    db.add(row)
    db.flush()
    return row


@pytest.fixture()
def real_pipeline(db, monkeypatch, tmp_path):
    """Runs the real run_ingestion against the test transaction (as tests/test_scan_lifecycle.py)."""
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: True)
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: [])
    monkeypatch.setattr(app_settings, "upload_dir", str(tmp_path))
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    return lambda: factory()


def test_ingest_creates_findings_hosts_and_coverage_then_closes_a_fix(db, lob, falcon, real_pipeline):
    _configure(db, lob.id)
    fake = falcon([LOG4J, NOT_A_CVE, WEBP])
    state = spotlight.ingest(db, session_factory=real_pipeline)
    assert state["status"] == "complete", state
    assert state["sensor_hosts"] == 3 and state["detections"] == 2
    assert len(state["imports"]) == 1 and state["imports"][0]["lob"] == "Core"
    assert state["imports"][0]["findings"] == 2 and state["imports"][0]["hosts"] == 3

    scan = db.query(ScanImport).filter_by(source="crowdstrike").one()
    assert (scan.file_format, scan.policy_name, scan.lob_id) == ("crowdstrike_spotlight", spotlight.POLICY_NAME, lob.id)
    db.expire_all()
    log4j = db.query(VulnerabilityGroup).filter_by(vulnerability_name="CVE-2021-44228 in Log4j").one()
    assert log4j.solution_status != "resolved"
    assert db.query(VulnerabilityGroup).filter_by(vulnerability_name="CVE-2023-4863 in libwebp").count() == 1
    # Every sensor host is an asset, the clean one included.
    assert db.query(HostAsset).count() == 3
    coverage = spotlight.get_coverage(db)
    assert coverage["status"] == "complete" and coverage["coverage_percent"] == 100.0

    # Next run (incremental): Falcon closed Log4j on web01 -> only web01 is re-read, and the
    # replay closes the finding.
    fake.vulns = [{**LOG4J, "status": "closed", "updated_timestamp": "2099-01-01T00:00:00Z"}, NOT_A_CVE, WEBP]
    fake.filters.clear()
    state = spotlight.ingest(db, session_factory=real_pipeline)
    assert state["status"] == "complete" and state["mode"] == "incremental" and state["changed_hosts"] == 1
    assert fake.filters[0].startswith("updated_timestamp:>'") and fake.filters[1] == "status:['open','reopen']+aid:['aid1']"
    assert state["imports"][0]["hosts"] == 1 and state["imports"][0]["findings"] == 0
    db.expire_all()
    log4j = db.query(VulnerabilityGroup).filter_by(vulnerability_name="CVE-2021-44228 in Log4j").one()
    assert log4j.solution_status == "resolved"
    webp = db.query(VulnerabilityGroup).filter_by(vulnerability_name="CVE-2023-4863 in libwebp").one()
    assert webp.solution_status != "resolved"


def test_ingest_without_a_lob_fails_cleanly(db, falcon):
    _configure(db)
    falcon([LOG4J])
    state = spotlight.ingest(db)
    assert state["status"] == "failed" and "LOB" in state["error"]
    assert spotlight.get_state(db)["status"] == "failed"


def test_ingest_if_due_respects_switch_and_interval(db, lob, monkeypatch):
    _configure(db, lob.id)
    runs = []
    monkeypatch.setattr(spotlight, "ingest", lambda _db: runs.append(1) or {"status": "complete"})
    assert spotlight.ingest_if_due(db) is None  # disabled
    spotlight.set_settings(db, {"enabled": True})
    assert spotlight.ingest_if_due(db) == {"status": "complete"} and runs == [1]
    from datetime import datetime, timezone

    from app.settings_store import set_setting

    set_setting(db, spotlight.INGEST_STATE_KEY,
                {"status": "complete", "finished_at": datetime.now(timezone.utc).isoformat()})
    assert spotlight.ingest_if_due(db) is None and runs == [1]  # interval not elapsed


# --- settings API ---------------------------------------------------------------------------


def test_cloud_selection_and_api_base_allowlist(client):
    saved = client.put("/api/crowdstrike/settings", json={"cloud": "us-2"})
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["api_base"] == "https://api.us-2.crowdstrike.com" and body["cloud"] == "us-2"
    assert {c["id"] for c in body["clouds"]} == {"us-1", "us-2", "eu-1", "us-gov-1"}
    gov = client.put("/api/crowdstrike/settings", json={"cloud": "us-gov-1"}).json()
    assert gov["api_base"] == "https://api.laggar.gcw.crowdstrike.com"
    assert client.put("/api/crowdstrike/settings", json={"cloud": "mars-1"}).status_code == 400
    # The client secret is sent to this host: only CrowdStrike's own hosts are accepted.
    assert client.put("/api/crowdstrike/settings", json={"api_base": "https://api.evil.example"}).status_code == 400


def test_ingest_settings_api(client, db, lob):
    assert client.get("/api/crowdstrike/ingest").json()["settings"]["enabled"] is False
    bad = client.put("/api/crowdstrike/ingest", json={"default_lob_id": "00000000-0000-0000-0000-000000000000"})
    assert bad.status_code == 400
    ok = client.put("/api/crowdstrike/ingest", json={"enabled": True, "default_lob_id": str(lob.id),
                                                     "interval_hours": 12})
    assert ok.status_code == 200, ok.text
    assert ok.json()["settings"]["default_lob_id"] == str(lob.id) and ok.json()["settings"]["interval_hours"] == 12
    # No credentials yet: a run is refused before any thread starts.
    assert client.post("/api/crowdstrike/ingest/run").status_code == 400
    assert client.get("/api/crowdstrike/coverage").json() == {"status": "never"}
    assert client.post("/api/crowdstrike/coverage/refresh").status_code == 400


def test_coverage_refresh_endpoint(client, db, falcon):
    _configure(db)
    falcon([])
    db.add(HostAsset(host_key="web01", netbios_name="WEB01", host_ip="10.0.0.1", lob="Core", identifiers={}))
    db.add(HostAsset(host_key="mail", host_fqdn="mail.corp.example", host_ip="10.0.0.50", lob="Core", identifiers={}))
    db.flush()
    out = client.post("/api/crowdstrike/coverage/refresh").json()
    assert out["status"] == "complete", out
    assert out["assets_total"] == 2 and out["assets_with_sensor"] == 1 and out["coverage_percent"] == 50.0
    assert out["sensors_not_in_inventory"] == 2
    assert client.get("/api/crowdstrike/coverage").json()["assets_with_sensor"] == 1


def test_incremental_run_with_no_change_imports_nothing_and_full_runs_return(db, lob, falcon, monkeypatch):
    _configure(db, lob.id)
    fake = falcon([LOG4J, WEBP])
    ingested = []
    monkeypatch.setattr("app.ingestion.pipeline.run_ingestion", lambda *a: ingested.append(a))
    monkeypatch.setattr(app_settings, "upload_dir", "/tmp")
    first = spotlight.ingest(db)
    assert first["mode"] == "full" and first["watermark"] and first["full_sync_at"] == first["watermark"]
    second = spotlight.ingest(db)
    assert (second["mode"], second["changed_hosts"], second["imports"]) == ("incremental", 0, [])
    assert second["full_sync_at"] == first["full_sync_at"] and len(ingested) == 1
    # A week after the last full snapshot the next run is full again.
    state = spotlight.get_state(db)
    state["full_sync_at"] = "2000-01-01T00:00:00+00:00"
    from app.settings_store import set_setting

    set_setting(db, spotlight.INGEST_STATE_KEY, state)
    assert spotlight.ingest(db)["mode"] == "full"
    assert fake.filters[-1] == "status:['open','reopen']"


def test_host_refresh_keeps_the_sensor_record_and_a_stale_sensor_is_no_edr(client, db, falcon):
    """Sync now reads the sensor hosts: each matched asset keeps its agent id, status, last
    seen, sensor and OS; a sensor not seen for a week does not count as EDR for scoring."""
    _configure(db)
    falcon([])
    web = HostAsset(host_key="web01", netbios_name="WEB01", host_ip="10.0.0.1", lob="Core", identifiers={})
    app = HostAsset(host_key="app03", netbios_name="app03", host_ip="10.0.0.3", lob="Core", identifiers={})
    db.add_all([web, app])
    db.flush()
    out = client.post("/api/crowdstrike/coverage/refresh").json()
    assert out["status"] == "complete" and out["stale_sensors"] == 1
    db.expire_all()
    assert web.edr_details["agent_id"] == "aid1" and web.edr_details["os_version"] == "RHEL 9.2"
    assert web.edr_details["status"] == "normal"
    assert app.edr_details["sensor_state"] == "stale" and app.edr_installed is False
    body = client.get(f"/api/hosts/{web.id}").json()
    assert body["edr_details"]["agent_id"] == "aid1"
    status = client.get("/api/crowdstrike/status").json()
    assert status["hosts"]["assets_with_sensor"] == 2 and status["ingest_settings"]["default_lob_id"] == ""


def test_sync_now_runs_hosts_cves_and_findings(monkeypatch, db):
    """One Sync now covers the hosts, the CVE lookup and (with a LOB chosen) the findings."""
    from app.api.routes import crowdstrike as route

    ran: list[str] = []
    monkeypatch.setattr(route, "SessionLocal", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(spotlight, "refresh_coverage", lambda d: ran.append("hosts"))
    monkeypatch.setattr(cs, "sync", lambda d, full=False: ran.append("cves"))
    monkeypatch.setattr(spotlight, "ingest", lambda d: ran.append("findings"))
    monkeypatch.setattr(spotlight, "get_settings", lambda d: {"default_lob_id": "", "rules": []})
    route._run_sync(False)
    assert ran == ["hosts", "cves"]
    monkeypatch.setattr(spotlight, "get_settings", lambda d: {"default_lob_id": "x", "rules": []})
    ran.clear()
    route._run_sync(False)
    assert ran == ["hosts", "cves", "findings"]


def test_spotlight_dates_feed_first_and_last_seen(tmp_path):
    """Spotlight's created / updated timestamps become the finding's first discovered / last
    observed, which the lifecycle replay uses for first and last seen (not the import time)."""
    resource = {**LOG4J, "created_timestamp": "2026-03-01T10:00:00Z", "updated_timestamp": "2026-11-20T08:30:00Z"}
    item = spotlight.finding_from_vulnerability(resource, DEVICES["aid1"])
    assert item.first_discovered.isoformat().startswith("2026-03-01T10:00")
    assert item.last_observed.isoformat().startswith("2026-11-20T08:30")
    path = tmp_path / "cs.jsonl"
    spotlight.write_jsonl(path, [item])
    assert list(spotlight.parse_spotlight_file(str(path))) == [item]
