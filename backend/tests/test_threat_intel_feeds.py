"""Threat intel feeds page work: CrowdStrike Spotlight details, advisories built from CrowdStrike
remediations, the vendor-advisory master switch, OSV off by default, and real EDR counts."""

from types import SimpleNamespace

from app.advisories import config as adv_config
from app.advisories import sync as adv_sync
from app.advisories.sources import crowdstrike as cs_adv
from app.models.host_asset import HostAsset
from app.prioritization import crowdstrike_client as cs


def _row(cve, **kw):
    base = dict(cve_id=cve, severity="HIGH", base_score=7.5, is_cisa_kev=False, exploit_status=30,
                exprt_rating="HIGH", published_date="2025-01-02T00:00:00Z", remediation=[], vendor_advisory=[])
    base.update(kw)
    return SimpleNamespace(**base)


def test_spotlight_details_are_kept():
    row = cs.parse_spotlight_row({
        "cve": {"id": "CVE-2024-1111", "exprt_rating": "HIGH", "remediation_level": "O",
                "exploitability_score": 3.9, "impact_score": 5.9, "cwes": ["CWE-79"], "types": ["XSS"],
                "cisa_info": {"is_cisa_kev": True, "due_date": "2024-06-01T00:00:00Z"}},
        "apps": [{"product_name_version": "nginx 1.18"}],
    })
    d = row["details"]
    assert d["cisa_due_date"].startswith("2024-06-01")
    assert d["remediation_level"] == "O"
    assert d["exploitability_score"] == 3.9 and d["cwes"] == ["CWE-79"] and d["types"] == ["XSS"]
    assert all(v not in (None, "", []) for v in d.values())


def test_crowdstrike_advisories_group_by_remediation():
    fix = {"title": "Update nginx", "action": "Upgrade to 1.25.4", "link": "https://nginx.org/en/security_advisories.html"}
    recs = cs_adv.build_records([
        _row("CVE-2024-1", remediation=[fix], is_cisa_kev=True, base_score=9.8, severity="CRITICAL"),
        _row("CVE-2024-2", remediation=[fix]),
        _row("CVE-2024-3", vendor_advisory=["https://support.example.com/adv/42"]),
    ])
    assert len(recs) == 2
    nginx = next(r for r in recs if r.title == "Update nginx")
    assert nginx.cves == ["CVE-2024-1", "CVE-2024-2"]
    assert nginx.exploited is True and nginx.cvss == 9.8 and nginx.severity_text == "Critical"
    assert nginx.url == fix["link"] and nginx.fix == "Upgrade to 1.25.4"
    assert nginx.source_id.startswith("CS-")
    other = next(r for r in recs if r.title != "Update nginx")
    assert other.cves == ["CVE-2024-3"] and other.url == "https://support.example.com/adv/42"


def test_master_switch_and_osv_default(db):
    assert adv_config.master_enabled(db) is True
    assert "osv" not in adv_sync.enabled_sources(db)
    assert "crowdstrike" in adv_sync.enabled_sources(db)
    adv_config.set_master_enabled(db, False)
    db.commit()
    assert adv_sync.enabled_sources(db) == [] and adv_sync.due_sources(db) == []
    assert adv_sync.status(db)["master_enabled"] is False


def test_advisory_sync_refused_when_switched_off(client, db):
    adv_config.set_master_enabled(db, False)
    db.commit()
    r = client.post("/api/advisories/sync", json={})
    assert r.status_code in (401, 403, 409)


def test_host_counts_report_edr(client, db):
    db.add_all([
        HostAsset(host_key="ip:10.9.0.1", host_ip="10.9.0.1", edr_installed=True, edr_details={"source": "crowdstrike"}),
        HostAsset(host_key="ip:10.9.0.2", host_ip="10.9.0.2", edr_installed=True),
        HostAsset(host_key="ip:10.9.0.3", host_ip="10.9.0.3", edr_installed=False, internet_exposed=True),
    ])
    db.commit()
    r = client.get("/api/hosts/counts")
    assert r.status_code == 200, r.text
    c = r.json()
    assert c["edr"] >= 2 and c["crowdstrike"] >= 1 and c["no_edr"] >= 1 and c["exposed_no_edr"] >= 1
