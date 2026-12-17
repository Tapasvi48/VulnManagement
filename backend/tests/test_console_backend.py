"""Backend fixes found while wiring the redesigned console to a live server, plus the
end-to-end demo path: seed -> score -> prioritized list -> exception -> ticket -> dashboard.

Unit tests first (scoring model, bucket placement, inventory disambiguation, offline intel),
then API tests on small hand-built data, then the e2e over scripts/seed_demo.py.
"""

import importlib.util
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from app import net_guard
from app.prioritization import scoring
from app.prioritization.scoring import ScoreInput, compute_score

THRESHOLDS = {"critical": 80, "high": 60, "medium": 35}
SLA = {"critical": 7, "high": 15, "medium": 30, "low": 45}


# --- scoring model ------------------------------------------------------------------------

def test_threat_gate_keeps_an_informational_finding_on_a_critical_node_out_of_medium():
    # ICMP timestamp disclosure (CVSS 2.1) on a 9/10 node: a weighted average let node
    # criticality alone carry it to Medium, i.e. onto the Prioritized list.
    inp = ScoreInput(cvss_v3=2.1, node_criticality=9, host_count=2, open_host_count=2)
    gated = compute_score(inp)
    ungated = compute_score(inp, options={"threat_gate": 0})
    assert gated.bucket == "low" and gated.score < 35
    assert ungated.bucket == "medium"
    node = next(c for c in gated.contributions if c.key == "node_criticality")
    assert "threat gate" in node.detail


def test_threat_gate_leaves_a_high_threat_finding_essentially_unchanged():
    inp = ScoreInput(cvss_v3=10.0, epss_score=0.95, evidence={"cisa_kev"}, evidence_cve_count=1,
                     node_criticality=9, host_count=3, open_host_count=3)
    gated, ungated = compute_score(inp), compute_score(inp, options={"threat_gate": 0})
    assert gated.score >= ungated.score - 2.0
    assert gated.bucket == ungated.bucket


def _base(**kw):
    defaults = dict(cvss_v3=7.5, epss_score=0.2, node_criticality=7, host_count=4, open_host_count=4,
                    affected_hosts=4)
    return ScoreInput(**{**defaults, **kw})


def _adj(breakdown, key):
    return next(a for a in breakdown.adjustments if a["key"] == key)


def test_internet_exposure_raises_the_score_only_when_a_host_is_exposed():
    plain = compute_score(_base())
    exposed = compute_score(_base(exposed_hosts=1))
    assert exposed.score > plain.score
    assert _adj(exposed, "exposure")["applied"] and not _adj(plain, "exposure")["applied"]
    assert _adj(exposed, "exposure")["factor"] == pytest.approx(1.2)


def test_host_local_finding_is_labelled_not_network_reachable():
    local = compute_score(_base(network_reachable=False))
    assert "not reachable" in _adj(local, "exposure")["detail"]


def test_edr_discount_needs_every_affected_host_covered():
    partial = compute_score(_base(edr_hosts=3))
    full = compute_score(_base(edr_hosts=4))
    assert not _adj(partial, "edr")["applied"]
    assert _adj(full, "edr")["applied"] and full.score < partial.score


def test_sla_breach_boosts_only_open_findings_past_their_deadline():
    within = compute_score(_base(age_days=5, sla_days=SLA))
    breached = compute_score(_base(age_days=120, sla_days=SLA))
    resolved = compute_score(_base(age_days=120, sla_days=SLA, is_open=False))
    assert breached.sla_breached and not within.sla_breached and not resolved.sla_breached
    assert breached.score > within.score
    assert resolved.score == within.score


def test_adjusted_scores_stay_within_0_100_and_keep_their_order():
    a = compute_score(ScoreInput(cvss_v3=10, epss_score=0.97, evidence={"cisa_kev"}, evidence_cve_count=1,
                                 node_criticality=10, host_count=400, open_host_count=400, affected_hosts=400,
                                 exposed_hosts=10, age_days=300, sla_days=SLA))
    b = compute_score(ScoreInput(cvss_v3=10, epss_score=0.97, evidence={"cisa_kev"}, evidence_cve_count=1,
                                 node_criticality=10, host_count=40, open_host_count=40, affected_hosts=40,
                                 exposed_hosts=1, age_days=300, sla_days=SLA))
    assert 0 <= b.score <= a.score <= 100
    assert a.score >= a.base_score


def test_place_in_bucket_puts_a_raised_score_low_in_the_band_and_a_lowered_one_high():
    raised = scoring.place_in_bucket(79.0, "critical", THRESHOLDS)
    assert 80 <= raised <= 85
    assert scoring.place_in_bucket(40.0, "critical", THRESHOLDS) < raised  # order kept
    lowered = scoring.place_in_bucket(92.0, "high", THRESHOLDS)
    assert 75 <= lowered < 80
    for score in (0, 12.5, 34.9, 59.99, 80, 100):
        for bucket in ("critical", "high", "medium", "low"):
            lo, hi = scoring.bucket_band(bucket, THRESHOLDS)
            placed = scoring.place_in_bucket(score, bucket, THRESHOLDS)
            assert lo <= placed <= hi and scoring.bucket_for_score(placed, THRESHOLDS) == bucket


# --- ingestion / intel ----------------------------------------------------------------------

def _asset(**kw):
    base = dict(host_fqdn=None, netbios_name=None, mac_address=None, scanner_uuid=None, identifiers={})
    return SimpleNamespace(**{**base, **kw})


def test_inventory_row_never_picks_between_assets_by_ip_alone():
    from app.ingestion.inventory_matcher import _disambiguate

    kvm = _asset(host_fqdn="kvm-host-01.cloud.local", mac_address="00:50:56:04:00:01")
    vm = _asset(host_fqdn="vnf-epdg-01.cloud.local", mac_address="00:50:56:04:00:05")
    assert _disambiguate([kvm, vm], {"IP": "10.40.0.11"}, "host_ip") == []
    assert _disambiguate([kvm, vm], {"IP": "10.40.0.11", "Name": "vnf-epdg-01"}, "host_ip") == [vm]
    assert _disambiguate([kvm, vm], {"IP": "10.40.0.11", "MAC": "00:50:56:04:00:01"}, "host_ip") == [kvm]
    assert _disambiguate([kvm], {"IP": "10.40.0.11"}, "host_ip") == [kvm]


def test_inventory_flags_parse_common_spellings():
    from app.ingestion.inventory_matcher import parse_flag

    assert parse_flag("Yes") is True and parse_flag("Internet-facing") is True and parse_flag("1") is True
    assert parse_flag("No") is False and parse_flag("false") is False
    assert parse_flag("") is None and parse_flag("maybe") is None


def test_offline_mode_refuses_public_intel_hosts(monkeypatch):
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    net_guard.install()
    with pytest.raises(httpx.ConnectError):
        httpx.get("https://api.first.org/data/v1/epss?cve=CVE-2021-44228", timeout=2)


def test_epss_falls_back_to_a_stale_cached_score_when_the_feed_is_down(db, monkeypatch):
    from app.models.threat_intel import EpssCache
    from app.prioritization import epss_client

    db.add(EpssCache(cve_id="CVE-2099-0001", score=0.42, percentile=0.9,
                     fetched_at=datetime.now(timezone.utc) - timedelta(days=30)))
    db.flush()

    def down(*_a, **_k):
        raise httpx.ConnectError("feed down")

    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE", raising=False)
    monkeypatch.setattr(epss_client, "_fetch_epss_batch", down)
    assert epss_client.get_epss_scores(db, ["CVE-2099-0001"]) == {"CVE-2099-0001": (0.42, 0.9)}


# --- API on hand-built data -----------------------------------------------------------------

def _group(db, name, lob="Core", score=50.0, bucket="medium", **kw):
    from app.models.vulnerability_group import VulnerabilityGroup

    g = VulnerabilityGroup(
        dedup_key=f"{name}|{lob}", group_key=f"{name}|{lob}::{lob}", node_type="HSS", vulnerability_name=name,
        lob=lob, max_severity="high", risk_score=score, priority_bucket=bucket, priority_source="weighted_score",
        **kw)
    db.add(g)
    db.flush()
    return g


def test_prioritized_excludes_resolved_and_excepted_and_counts_agree(client, db):
    from app.remediation.exceptions import refresh_exception_flags
    from app.models.risk_context import RiskException

    keep = _group(db, "Keep me", score=70, bucket="high")
    _group(db, "Already fixed", score=90, bucket="critical", solution_status="resolved")
    excepted = _group(db, "Accepted risk", score=85, bucket="critical")
    _group(db, "Below threshold", score=20, bucket="low")
    db.add(RiskException(reference="SOD-1", status="approved", scope={"group_keys": [excepted.group_key]},
                         expires_at=datetime.now(timezone.utc) + timedelta(days=10), source="manual"))
    db.flush()
    refresh_exception_flags(db, commit=False)
    db.flush()

    body = client.get("/api/vulnerabilities", params={"tab": "prioritized"}).json()
    assert [i["id"] for i in body["items"]] == [str(keep.id)]
    counts = client.get("/api/vulnerabilities/counts").json()
    assert counts["prioritized"] == body["total"] == 1
    assert counts["excepted"] == 1
    detail = client.get(f"/api/vulnerabilities/{excepted.id}").json()
    assert detail["exception_ref"] == "SOD-1" and detail["exception_expires_at"]
    assert client.get("/api/dashboard/ciso").json()["prioritized"] == 1


def test_setting_and_removing_a_per_vulnerability_exception_updates_the_flag(client, db):
    g = _group(db, "Exception target", score=70, bucket="high")
    expires = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    r = client.put(f"/api/vulnerabilities/{g.id}/exception", json={"reference": "SOD-9", "expires_at": expires})
    assert r.status_code == 200
    assert client.get("/api/vulnerabilities/counts").json()["prioritized"] == 0
    assert client.delete(f"/api/vulnerabilities/{g.id}/exception").status_code in (200, 204)
    assert client.get("/api/vulnerabilities/counts").json()["prioritized"] == 1


@pytest.mark.parametrize("path,params", [
    ("/api/vulnerabilities", {"limit": -1}),
    ("/api/vulnerabilities", {"offset": -1}),
    ("/api/tickets", {"limit": 0}),
    ("/api/hosts", {"offset": -5}),
    ("/api/remediation/deadlines", {"limit": -1}),
])
def test_negative_paging_is_a_422_not_a_500(client, path, params):
    assert client.get(path, params=params).status_code == 422


def test_health_is_open_once_users_exist(client, db, monkeypatch):
    from app import auth
    from app.models.user import User

    monkeypatch.delenv("AUTH_DISABLED", raising=False)
    db.add(User(email="a@x.local", name="A", role="admin", password_hash=auth.hash_password("Sufficient-Pass-123")))
    db.flush()
    assert client.get("/api/vulnerabilities").status_code == 401
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["database"] == "ok"


def test_cors_allows_the_console_dev_and_preview_origins(client):
    for origin in ("http://localhost:5173", "http://localhost:4173"):
        r = client.options("/api/vulnerabilities", headers={
            "Origin": origin, "Access-Control-Request-Method": "GET"})
        assert r.headers.get("access-control-allow-origin") == origin


def test_lob_scoped_user_sees_only_their_lobs(client, db, monkeypatch):
    from app import auth
    from app.models.line_of_business import LineOfBusiness
    from app.models.user import User

    monkeypatch.delenv("AUTH_DISABLED", raising=False)
    db.add_all([LineOfBusiness(name="Core"), LineOfBusiness(name="IT")])
    mine = _group(db, "Mine", lob="Core", score=70, bucket="high")
    theirs = _group(db, "Theirs", lob="IT", score=90, bucket="critical")
    pw = "Sufficient-Pass-123"
    db.add_all([
        User(email="admin@x.local", name="Admin", role="admin", password_hash=auth.hash_password(pw)),
        User(email="core@x.local", name="Core", role="analyst", lob_scope=["Core"],
             password_hash=auth.hash_password(pw)),
    ])
    db.flush()

    def headers(email):
        token = client.post("/api/auth/login", json={"email": email, "password": pw}).json()["token"]
        return {"Authorization": f"Bearer {token}"}

    scoped, admin = headers("core@x.local"), headers("admin@x.local")
    body = client.get("/api/vulnerabilities", headers=scoped).json()
    assert [i["id"] for i in body["items"]] == [str(mine.id)]
    assert client.get("/api/vulnerabilities/counts", headers=scoped).json()["ranked"] == 1
    assert [lob["name"] for lob in client.get("/api/lobs", headers=scoped).json()] == ["Core"]
    assert client.get(f"/api/vulnerabilities/{theirs.id}", headers=scoped).status_code == 404
    assert client.get("/api/dashboard/ciso", headers=scoped).json()["open_total"] == 1
    assert client.get("/api/vulnerabilities", headers=admin).json()["total"] == 2


# --- end to end over the demo seed ----------------------------------------------------------

def _load_seed():
    path = Path(__file__).resolve().parent.parent / "scripts" / "seed_demo.py"
    spec = importlib.util.spec_from_file_location("seed_demo_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def seeded(db, tmp_path, monkeypatch):
    from sqlalchemy.orm import sessionmaker

    from app.config import settings

    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    monkeypatch.setenv("DEMO_ADMIN_PASSWORD", "Seed-Test-Passw0rd!")
    monkeypatch.setattr(settings, "ai_scoring_workers", 1)  # one connection: score sequentially
    seed = _load_seed()
    monkeypatch.setattr(seed, "log", lambda _msg: None)
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    counts = seed.seed(db, factory, tmp_path, only=("core", "ran", "cloud"))
    db.expire_all()
    return seed, factory, counts


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_demo_seed_to_dashboard_end_to_end(client, db, seeded):
    from app.models.host_asset import HostAsset
    from app.models.vulnerability_group import VulnerabilityGroup

    seed, factory, seed_counts = seeded

    # Assets: same IP in two LOBs, and a VM sharing its KVM host's IP, stay separate.
    assert {h.lob for h in db.query(HostAsset).filter(HostAsset.host_ip == "10.10.1.11")} == {
        "Core Network", "Radio Access"}
    kvm_ip = db.query(HostAsset).filter(HostAsset.host_ip == "10.40.0.11").all()
    assert len(kvm_ip) == 2 and {h.host_fqdn.split(".")[0] for h in kvm_ip} == {"kvm-host-01", "vnf-epdg-01"}
    assert all(h.node_type for h in kvm_ip)  # the inventory row reached the right machine

    # Score -> prioritized list, ordered by bucket then score, every score inside its band.
    cfg = client.get("/api/scoring/config").json()
    threshold = cfg["options"]["prioritize_threshold"]
    counts = client.get("/api/vulnerabilities/counts").json()
    assert counts["unscored"] == 0 and counts["prioritized"] == seed_counts["prioritized"]
    listed = client.get("/api/vulnerabilities", params={"tab": "prioritized", "limit": 500}).json()
    assert listed["total"] == counts["prioritized"] > 0
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    keys = [(rank[i["priority_bucket"]], -i["risk_score"]) for i in listed["items"]]
    assert keys == sorted(keys)
    for item in listed["items"]:
        assert item["risk_score"] >= threshold and item["solution_status"] != "resolved"
        assert item["exception_ref"] is None
        assert scoring.bucket_for_score(item["risk_score"], cfg["thresholds"]) == item["priority_bucket"]
    # Hygiene noise never reaches the list; an internet-facing KEV on an edge device leads it.
    names = [i["vulnerability_name"] for i in listed["items"]]
    assert not any("ICMP Timestamp" in n for n in names)
    top = listed["items"][0]
    assert top["is_kev"] and top["score_breakdown"]["context"]["exposed_hosts"] > 0

    # Exception: the top item leaves the prioritized list and is counted as excepted.
    expires = (datetime.now(timezone.utc) + timedelta(days=60)).isoformat()
    r = client.put(f"/api/vulnerabilities/{top['id']}/exception",
                   json={"reference": "SOD-E2E-1", "reason": "e2e", "expires_at": expires})
    assert r.status_code == 200
    after = client.get("/api/vulnerabilities/counts").json()
    assert after["prioritized"] == counts["prioritized"] - 1 and after["excepted"] == counts["excepted"] + 1
    relisted = client.get("/api/vulnerabilities", params={"tab": "prioritized", "limit": 500}).json()
    assert top["id"] not in {i["id"] for i in relisted["items"]}

    # Ticket for the new top item.
    nxt = relisted["items"][0]
    r = client.post("/api/tickets", json={"vulnerability_ids": [nxt["id"]], "title": "E2E ticket",
                                          "assignee": "Core Ops"})
    assert r.status_code == 201, r.text
    tickets = client.get("/api/tickets", params={"search": "E2E ticket"}).json()
    assert tickets["total"] == 1

    # Dashboard agrees with the list.
    ciso = client.get("/api/dashboard/ciso").json()
    assert ciso["prioritized"] == after["prioritized"]
    assert ciso["open_total"] == after["unresolved"]
    assert sum(ciso["open_by_priority"].values()) == after["unresolved"]
    net = client.get("/api/dashboard/net-prioritization").json()
    assert sum(row["group_count"] for row in net["lobs"]) == db.query(VulnerabilityGroup).filter(
        VulnerabilityGroup.solution_status != "resolved").count()

    # Asset context: marking a host internet-facing rescores its vulnerabilities.
    host = (db.query(HostAsset).filter(HostAsset.lob == "Core Network", HostAsset.internet_exposed.is_(False))
            .order_by(HostAsset.host_fqdn).first())
    detail = client.get(f"/api/hosts/{host.id}").json()
    reachable = [g for g in detail["vulnerability_groups"]
                 if g.get("score_breakdown", {}).get("context", {}).get("network_reachable")]
    r = client.patch(f"/api/hosts/{host.id}", json={"internet_exposed": True})
    assert r.status_code == 200 and r.json()["internet_exposed"] is True
    if reachable:
        g = client.get(f"/api/vulnerabilities/{reachable[0]['id']}").json()
        assert g["score_breakdown"]["context"]["exposed_hosts"] >= 1

    # Idempotent: a second run adds nothing.
    before = (db.query(HostAsset).count(), db.query(VulnerabilityGroup).count())
    seed.seed(db, factory, Path(seed.__file__).parent / "unused", only=("core", "ran", "cloud"))
    db.expire_all()
    assert (db.query(HostAsset).count(), db.query(VulnerabilityGroup).count()) == before


def test_csv_export_and_controls_list_read_only_the_columns_they_need(client, db):
    from app.models.risk_context import CompensatingControl

    _group(db, "Exported one", score=70, bucket="high", cve_list=["CVE-2021-44228"])
    db.add(CompensatingControl(name="WAF", reduction_pct=20, scope={"name_contains": "Exported"}, is_active=True))
    db.flush()
    csv_text = client.get("/api/vulnerabilities/export.csv").text
    assert csv_text.splitlines()[0].startswith("Rank,Vulnerability,Priority")
    assert "Exported one" in csv_text and "CVE-2021-44228" in csv_text
    controls = client.get("/api/compensating-controls").json()
    assert controls[0]["covered_vulnerabilities"] == 1
