"""Targeted Tenable scans (app/ingestion/tenable_scan.py) and the "new this week" inbox
(GET /api/intel/new). HTTP is httpx.MockTransport only - no network."""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone

import httpx
import pytest

from app.ingestion import tenable_scan
from app.models.advisory import Advisory
from app.models.remediation_case import TargetedScan
from app.models.threat_intel import CveEnrichment, KevEntry
from app.models.vulnerability_group import VulnEvent
from tests.test_vendor_tickets import host, open_on, vuln


@pytest.fixture(autouse=True)
def online(monkeypatch):
    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE", raising=False)


def configure(client, **extra):
    body = {"enabled": True, "lobs": [{"lob": "Core", "tenable_io_scan_id": "42", "tenable_sc_scan_id": "17"},
                                      {"lob": "RAN", "tenable_sc_policy_id": "9", "tenable_sc_repository_id": "3"}]}
    body.update(extra)
    r = client.put("/api/scans/targeted/settings", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def mock(monkeypatch, handler):
    calls = []

    def wrapped(request: httpx.Request):
        calls.append(request)
        return handler(request)

    def client(_db, source):
        base = "https://cloud.tenable.example" if source == "tenable_io" else "https://sc.example"
        return httpx.Client(base_url=base, transport=httpx.MockTransport(wrapped))

    monkeypatch.setattr(tenable_scan, "_client", client)
    return calls


def test_off_by_default_and_settings_validation(client, db):
    s = client.get("/api/scans/targeted/settings").json()
    assert s["enabled"] is False and s["lobs"] == []
    g = vuln(db, "PHP CGI", cves=("CVE-2026-7001",))
    r = client.post("/api/scans/targeted", json={"vulnerability_group_id": str(g.id)})
    assert r.status_code == 409 and "off" in r.json()["detail"]
    bad = client.put("/api/scans/targeted/settings", json={"lobs": [{"lob": "Core", "tenable_io_scan_id": "abc"}]})
    assert bad.status_code == 422


def test_tenable_io_launch_with_alt_targets(client, db, monkeypatch):
    configure(client)
    a, b = host(db, "mme1", ip="10.0.0.5"), host(db, "mme2", ip="10.0.0.5")
    b.host_fqdn = None  # no name: the IP is its scan address (never its identity)
    g = vuln(db, "PHP CGI", cves=("CVE-2026-7001",))
    open_on(db, g, a, b)
    calls = mock(monkeypatch, lambda req: httpx.Response(200, json={"scan_uuid": "abc-123"}))
    r = client.post("/api/scans/targeted", json={"vulnerability_group_id": str(g.id), "source": "tenable_io"})
    assert r.status_code == 202, r.text
    out = r.json()
    assert out["status"] == "launched" and out["remote_ref"] == "abc-123" and out["target_basis"] == "affected"
    assert out["lob"] == "Core" and out["target_count"] == 2 and out["cve_ids"] == ["CVE-2026-7001"]
    [req] = calls
    assert req.method == "POST" and req.url.path == "/scans/42/launch"
    assert json.loads(req.content) == {"alt_targets": ["10.0.0.5", "mme1.example"]}
    # Recorded on the vulnerability, listed, and readable by id.
    assert db.query(VulnEvent).filter(VulnEvent.vulnerability_group_id == g.id, VulnEvent.kind == "scan").count() == 1
    assert client.get("/api/scans/targeted", params={"vulnerability_group_id": str(g.id)}).json()["items"][0]["id"] == out["id"]
    assert client.get(f"/api/scans/targeted/{out['id']}").json()["status"] == "launched"


def test_tenable_sc_dedicated_scan_and_policy(client, db, monkeypatch):
    configure(client)
    a = host(db, "gw1")
    g = vuln(db, "IOS XE web UI", cves=("CVE-2023-20198",), product="IOS XE")
    open_on(db, g, a)
    seen = []

    def handler(req):
        seen.append((req.method, req.url.path, json.loads(req.content or b"{}")))
        if req.method == "POST" and req.url.path == "/rest/scan":
            return httpx.Response(200, json={"error_code": 0, "response": {"id": "77", "scanResult": {"id": "501"}}})
        return httpx.Response(200, json={"error_code": 0, "response": {"scanResult": {"id": "500"}}})

    mock(monkeypatch, handler)
    # Core: a dedicated scan -> its ipList is set, then it is launched.
    out = client.post("/api/scans/targeted", json={"cve_ids": "CVE-2023-20198", "lob": "Core", "source": "tenable_sc"}).json()
    assert out["status"] == "launched" and out["remote_scan_id"] == "17" and out["remote_ref"] == "500"
    assert seen[:2] == [("PATCH", "/rest/scan/17", {"ipList": "gw1.example"}), ("POST", "/rest/scan/17/launch", {})]
    # RAN: an on-demand scan from the policy, with the RAN host only (same IP, other LOB).
    r = host(db, "gw1", lob_name="RAN")
    rg = vuln(db, "IOS XE web UI", lob_name="RAN", cves=("CVE-2023-20198",), product="IOS XE")
    rg.group_key = "dk-iosxe::RAN"
    open_on(db, rg, r)
    seen.clear()
    out = client.post("/api/scans/targeted", json={"cve_ids": ["CVE-2023-20198"], "lob": "RAN", "source": "tenable_sc"}).json()
    assert out["status"] == "launched" and out["remote_scan_id"] == "77" and out["remote_ref"] == "501"
    [(method, path, body)] = seen
    assert (method, path) == ("POST", "/rest/scan") and body["ipList"] == "gw1.example"
    assert body["policy"] == {"id": "9"} and body["repository"] == {"id": "3"} and body["schedule"] == {"type": "now"}


def test_missing_config_no_targets_and_product_fallback(client, db, monkeypatch):
    configure(client, lobs=[{"lob": "Core", "tenable_io_scan_id": "42"}])
    calls = mock(monkeypatch, lambda req: httpx.Response(200, json={"scan_uuid": "u1"}))
    # No scan id for RAN on Tenable.io.
    r = client.post("/api/scans/targeted", json={"cve_ids": ["CVE-2026-9999"], "lob": "RAN"})
    assert r.status_code == 422 and "RAN" in r.json()["detail"]
    # A brand-new CVE nothing in Core carries, product unknown: refused, nothing launched.
    r = client.post("/api/scans/targeted", json={"cve_ids": ["CVE-2026-9999"], "lob": "Core"})
    assert r.status_code == 422 and "nothing to scan" in r.json()["detail"]
    assert calls == [] and db.query(TargetedScan).count() == 0
    # From an advisory naming PHP: the Core hosts running PHP are the targets.
    web = host(db, "web1")
    old = vuln(db, "PHP old bug", cves=("CVE-2020-1111",))
    open_on(db, old, web, status="fixed")  # fixed long ago, but PHP still runs there
    adv = Advisory(source="osv", source_id="GHSA-php-1", vendor="PHP Group", title="PHP 8.3 RCE", cves=["CVE-2026-9999"],
                   products=[], product_keys=["php_group:php"], raw_hash="x" * 64)
    db.add(adv)
    db.flush()
    out = client.post("/api/scans/targeted", json={"advisory_id": str(adv.id), "lob": "Core"}).json()
    assert out["status"] == "launched" and out["target_basis"] == "product" and out["targets"] == ["web1.example"]
    assert len(calls) == 1


def test_offline_records_without_sending(client, db, monkeypatch):
    configure(client)
    a = host(db, "mme1")
    g = vuln(db, "PHP CGI", cves=("CVE-2026-7001",))
    open_on(db, g, a)
    case = client.post("/api/cases", json={"vulnerability_ids": [str(g.id)], "title": "PHP"}).json()
    calls = mock(monkeypatch, lambda req: httpx.Response(500))
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    out = client.post("/api/scans/targeted", json={"vulnerability_group_id": str(g.id), "case_id": case["id"]}).json()
    assert out["status"] == "not_sent" and "PUBLIC_INTEL_OFFLINE" in out["message"] and calls == []
    detail = client.get(f"/api/cases/{case['id']}").json()
    assert detail["scans"][0]["id"] == out["id"]
    assert any(e["kind"] == "scan" for e in detail["events"])


def test_scanner_refusal_is_recorded_without_secrets(client, db, monkeypatch):
    configure(client)
    a = host(db, "mme1")
    g = vuln(db, "PHP CGI", cves=("CVE-2026-7001",))
    open_on(db, g, a)
    mock(monkeypatch, lambda req: httpx.Response(403, json={"error": "forbidden"}))
    out = client.post("/api/scans/targeted", json={"vulnerability_group_id": str(g.id)}).json()
    assert out["status"] == "failed" and "403" in out["message"] and "example" not in out["message"]


# --- new this week ---------------------------------------------------------------------------------


def test_new_this_week_inbox(client, db):
    now = datetime.now(timezone.utc)
    mme = host(db, "mme1")
    web = host(db, "web1")
    # A vulnerability a scan found this week (confirmed), CVE also published by NVD.
    php = vuln(db, "PHP CGI", cves=("CVE-2026-7001",))
    open_on(db, php, mme)
    db.add(CveEnrichment(cve_id="CVE-2026-7001", cvss_v3_score=9.8, nvd_published=now - timedelta(days=2), cwe_ids=[],
                         exploit_references=[]))
    # An old vulnerability (not new) on PHP: the product runs on web1.
    old = vuln(db, "PHP old", cves=("CVE-2020-1111",))
    old.first_seen_at = now - timedelta(days=200)
    open_on(db, old, web, status="fixed")
    # KEV added this week for PHP, not found by any scan yet -> matched by product.
    db.add(KevEntry(cve_id="CVE-2026-8888", vendor_project="PHP Group", product="PHP", vulnerability_name="PHP RCE",
                    date_added=date.today() - timedelta(days=1)))
    # KEV for a product nobody runs -> not in the inbox.
    db.add(KevEntry(cve_id="CVE-2026-0001", vendor_project="Acme", product="Widget", date_added=date.today()))
    # An advisory last month -> outside the window.
    db.add(Advisory(source="rss", source_id="old-1", vendor="PHP Group", title="Old", cves=["CVE-2025-1"], products=[],
                    product_keys=["php_group:php"], raw_hash="y" * 64, published=now - timedelta(days=40)))
    db.flush()

    out = client.get("/api/intel/new").json()
    by = {i["key"]: i for i in out["items"]}
    assert set(by) == {"CVE-2026-7001", "CVE-2026-8888"}
    confirmed = by["CVE-2026-7001"]
    assert confirmed["confirmed"] is True and set(confirmed["sources"]) == {"nvd", "scan"}
    assert confirmed["affected"] == {"total": 1, "by_lob": {"Core": 1}, "basis": "scan"}
    assert confirmed["severity"] == "critical" and confirmed["vulnerability_ids"] == [str(php.id)]
    kev = by["CVE-2026-8888"]
    assert kev["confirmed"] is False and kev["kev"] is True and kev["sources"] == ["kev"]
    assert kev["affected"]["basis"] == "product" and kev["affected"]["by_lob"] == {"Core": 2}  # mme1 and web1 run PHP
    assert kev["products"] and "PHP" in kev["products"][0]
    assert out["counts"]["total"] == 2 and out["counts"]["unconfirmed"] == 1 and out["sync"]["intel_interval_hours"] == 24
    assert all(v == 24 for k, v in out["sync"]["advisory_intervals"].items() if k != "crowdstrike")  # CrowdStrike remediations are local, every 6 h

    # Filters and keyset paging.
    assert [i["key"] for i in client.get("/api/intel/new", params={"source": "kev"}).json()["items"]] == ["CVE-2026-8888"]
    assert client.get("/api/intel/new", params={"confirmed": "yes"}).json()["counts"]["total"] == 1
    first = client.get("/api/intel/new", params={"limit": 1}).json()
    assert len(first["items"]) == 1 and first["next_cursor"]
    second = client.get("/api/intel/new", params={"limit": 1, "after": first["next_cursor"]}).json()
    assert len(second["items"]) == 1 and second["items"][0]["key"] != first["items"][0]["key"] and second["next_cursor"] is None

    # A case for it and a scan request show on the item.
    case = client.post("/api/cases", json={"cve_ids": ["CVE-2026-8888"], "product": "PHP", "lob": "Core"}).json()
    item = next(i for i in client.get("/api/intel/new").json()["items"] if i["key"] == "CVE-2026-8888")
    assert item["case"]["ref"] == case["ref"]
