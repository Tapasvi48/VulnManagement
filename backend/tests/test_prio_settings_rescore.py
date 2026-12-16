"""Settings saves rescore exactly what they can move.

* a node criticality rule change rescores only the findings whose node rating it moves (a
  finding takes its most critical host's rating), and never hosts with their own label;
* SOP rule create / edit / delete rescore the findings the rule can match, and deleting a rule
  that was applied no longer fails on the foreign key;
* a change of the node rating method's factor weights rescores everything.
"""

from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import pipeline
from app.settings_store import get_criticality_rules
from tests.test_intel_feeds import estate, feeds  # noqa: F401 - fixtures


def _add_host(db, group, host_key, **host_fields):
    from app.models.finding import NormalizedFinding, RawFinding
    from app.models.host_asset import HostAsset
    from app.models.scan_import import ScanImport
    from app.models.vulnerability_group import VulnerabilityGroupInstance

    scan = ScanImport(filename=f"{host_key}.nessus", file_format="nessus_xml", storage_path="/tmp/t")
    host = HostAsset(host_key=host_key, **host_fields)
    db.add_all([scan, host])
    db.flush()
    raw = RawFinding(scan_import_id=scan.id, plugin_id="77", plugin_name=group.vulnerability_name, severity=3)
    db.add(raw)
    db.flush()
    normalized = NormalizedFinding(raw_finding_id=raw.id, vulnerability_name=group.vulnerability_name,
                                   normalized_severity="high")
    db.add(normalized)
    db.flush()
    db.add(VulnerabilityGroupInstance(vulnerability_group_id=group.id, normalized_finding_id=normalized.id,
                                      host_asset_id=host.id))
    db.commit()
    return host


def test_rule_change_only_counts_findings_whose_most_critical_host_moves(db, estate, monkeypatch):
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    a, b, c = estate  # every group sits on an HSS host (rule HSS = 9)
    mme = _add_host(db, a, "mme-1", node_type="MME")
    before = {"node_type": {"HSS": 9}}
    # MME at 5 is below the HSS host gw-rce also sits on: nothing moves.
    assert pipeline.keys_whose_criticality_changes(db, [mme.id], before, {"node_type": {"HSS": 9, "MME": 5}}) == set()
    # MME at 10 now rates gw-rce; portal-xss has no MME host.
    assert pipeline.keys_whose_criticality_changes(
        db, [mme.id], before, {"node_type": {"HSS": 9, "MME": 10}}) == {"gw-rce"}
    # A tie at 9 changes which rule the explanation can quote: counted.
    assert pipeline.keys_whose_criticality_changes(
        db, [mme.id], before, {"node_type": {"HSS": 9, "MME": 9}}) == {"gw-rce"}


def test_labelled_hosts_are_not_rescored_for_a_rule_change(db, estate):
    a, b, c = estate
    labelled = _add_host(db, b, "mme-labelled", node_type="MME", criticality="critical")
    plain = _add_host(db, a, "mme-plain", node_type="MME")
    ids = set(pipeline.hosts_matching_rule_values(db, {"node_type": {"MME"}}))
    assert plain.id in ids and labelled.id not in ids


def test_node_criticality_save_rescores_only_the_moved_findings(client, db, estate, monkeypatch):
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    a, b, c = estate
    _add_host(db, a, "mme-1", node_type="MME")
    asked = []
    real = pipeline.rescore_affected
    monkeypatch.setattr(pipeline, "rescore_affected",
                        lambda _db, **k: asked.append(set(k["dedup_keys"])) or real(_db, **k))
    rules = get_criticality_rules(db)
    r = client.put("/api/settings/node-criticality", json={"rules": {**rules, "node_type": {"HSS": 9, "MME": 4}}})
    assert r.status_code == 200, r.text
    assert r.json()["rescore"]["vulnerabilities"] == 0 and asked == []
    r = client.put("/api/settings/node-criticality", json={"rules": {**rules, "node_type": {"HSS": 9, "MME": 10}}})
    assert r.json()["rescore"]["vulnerabilities"] == 1 and asked == [{"gw-rce"}]
    db.expire_all()
    assert a.score_breakdown["node_criticality"]["value"] == 10
    assert b.score_breakdown["node_criticality"]["value"] == 9


def test_sop_rule_create_edit_delete_rescore_the_matched_findings(client, db, estate, monkeypatch):
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    a, b, c = estate
    assert a.sop_rule_id is None
    rule = client.post("/api/sop-rules", json={
        "name": "Gateway house rule", "match_type": "cve", "match_value": "cve-2026-1001",
        "priority_bucket": "critical", "rationale": "Gateways first"}).json()
    db.expire_all()
    # The save took effect without a Re-prioritize: A carries the rule, B does not.
    assert str(a.sop_rule_id) == rule["id"] and b.sop_rule_id is None

    asked = []
    real = pipeline.rescore_affected
    monkeypatch.setattr(pipeline, "rescore_affected",
                        lambda _db, **k: asked.append(set(k["dedup_keys"])) or real(_db, **k))
    # Re-pointed at B's CVE: both the old and the new matches are rescored.
    r = client.patch(f"/api/sop-rules/{rule['id']}", json={"match_value": "CVE-2026-1002"})
    assert r.status_code == 200
    assert asked == [{"gw-rce", "portal-xss"}]
    db.expire_all()
    assert a.sop_rule_id is None and str(b.sop_rule_id) == rule["id"]

    # A save that changes nothing a score reads rescoring nothing.
    asked.clear()
    client.patch(f"/api/sop-rules/{rule['id']}", json={"match_value": "CVE-2026-1002"})
    assert asked == []

    # Deleting a rule that was applied used to fail on the foreign key.
    r = client.delete(f"/api/sop-rules/{rule['id']}")
    assert r.status_code == 204, r.text
    db.expire_all()
    assert b.sop_rule_id is None and asked == [{"portal-xss"}]


def test_sop_keys_for_each_match_type(db, estate):
    a, b, c = estate
    assert pipeline.dedup_keys_for_sop_match(db, "cve", "cve-2026-1002") == {"portal-xss"}
    assert pipeline.dedup_keys_for_sop_match(db, "vulnerability_name_contains", "gateway") == {"gw-rce"}
    assert pipeline.dedup_keys_for_sop_match(db, "vulnerability_name_contains", "%") == set()
    assert pipeline.dedup_keys_for_sop_match(db, "plugin_id", "1") == {"portal-xss"}  # _attach_host: plugin = index
    assert pipeline.dedup_keys_for_sop_match(db, "cpe_product", "") == set()


def test_factor_weight_change_rescores_everything(client, db, estate, monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline, "rescore_after_settings_change",
                        lambda *_a, **_k: calls.append(1) or {"vulnerabilities": 2, "background": False})
    from app.prioritization.telecom_catalog import TelecomCatalog
    from app.settings_store import get_telecom_profile

    weights = dict(TelecomCatalog(get_telecom_profile(db)).factor_weights)
    first = sorted(weights)[0]
    weights[first] = weights[first] + 1
    r = client.put("/api/settings/telecom-criticality", json={"factor_weights": weights})
    assert r.status_code == 200, r.text
    assert calls == [1] and r.json()["rescore"]["vulnerabilities"] == 2
    # Saving the same weights again rescores nothing new.
    client.put("/api/settings/telecom-criticality", json={"factor_weights": weights})
    assert calls == [1]


def test_a_second_intel_refresh_and_sync_all_ask_nothing_that_is_fresh(db, feeds, estate, monkeypatch):
    """The scheduled refresh, then Sync all straight after it: EPSS and NVD are not asked again
    (fresh scores, change feed under its interval), KEV is one conditional GET that changes
    nothing, and nothing is rescored."""
    import httpx

    from app.prioritization import intel_refresh
    from tests.test_intel_feeds import EPSS_HOST, KEV_HOST, NVD_HOST, epss_handler, kev_payload

    feeds.on(KEV_HOST, lambda r: httpx.Response(200, json=kev_payload(["CVE-2021-44228"]),
                                                headers={"ETag": '"v1"'}))
    feeds.on(EPSS_HOST, epss_handler({"CVE-2026-1001": 0.01, "CVE-2026-1002": 0.02}))
    feeds.on(NVD_HOST, lambda r: httpx.Response(200, json={"resultsPerPage": 0, "startIndex": 0,
                                                            "totalResults": 0, "vulnerabilities": []}))
    first = intel_refresh.run_intel_refresh(db, trigger="scheduled")
    assert first["status"] == "complete"
    feeds.requests.clear()

    feeds.on(KEV_HOST, lambda r: httpx.Response(304) if r.headers.get("If-None-Match") == '"v1"'
             else httpx.Response(200, json=kev_payload(["CVE-2021-44228"])))
    second = intel_refresh.run_intel_refresh(db, trigger="sync_all")
    assert second["status"] == "complete" and second["vulns_rescored"] == 0
    assert feeds.to(EPSS_HOST) == [] and feeds.to(NVD_HOST) == []
    kev = feeds.to(KEV_HOST)
    assert len(kev) == 1 and kev[0].headers.get("If-None-Match") == '"v1"'


def test_prioritized_list_filters_by_several_risk_severities(client, db, estate):
    a, b, c = estate
    b.priority_bucket = None
    db.commit()
    bucket = a.priority_bucket

    def names(param):
        body = client.get("/api/vulnerabilities", params={"priority_bucket": param, "limit": 50}).json()
        return sorted(i["dedup_key"] if "dedup_key" in i else i["id"] for i in body["items"])

    one = names(bucket)
    assert len(one) == 2  # A and C share the bucket
    assert len(names(f"{bucket.upper()},unscored")) == 3
    assert len(names("unscored")) == 1
    assert names("nonsense") == []


def test_findings_without_a_cve_or_without_intel_are_scored_consistently(db, estate, monkeypatch):
    """No CVE at all, and a CVE no feed knows: both get a score (from severity / CVSS and the
    node), the breakdown multiplies out to it and the bucket is the stored score's bucket."""
    import math

    from app.prioritization import scoring
    from tests.test_intel_feeds import _vuln
    from tests.test_rescore_fast import _product

    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    bare = _vuln(db, "Weak SSH ciphers", [], cvss=None, dedup="ssh-ciphers")
    unknown = _vuln(db, "Odd daemon", ["CVE-2026-9999"], cvss=6.1, dedup="odd-daemon")
    db.commit()
    stats = pipeline.rescore_affected(db, dedup_keys={"ssh-ciphers", "odd-daemon"}, enrich=False)
    assert stats["keys_failed"] == 0 and stats["groups_written"] == 2
    db.expire_all()
    thresholds = scoring.normalize_thresholds(None)
    for g in (bare, unknown):
        bd = g.score_breakdown
        assert g.risk_score is not None and 0 <= g.risk_score <= 100
        assert bd["score"] == g.risk_score
        assert math.isclose(_product(bd), g.risk_score, rel_tol=0.01, abs_tol=0.1), bd
        if g.priority_source in ("computed", "scored"):
            assert g.priority_bucket == scoring.bucket_for_score(g.risk_score, thresholds)


def test_equal_strength_evidence_is_picked_the_same_way_every_run():
    """Tiers of equal strength used to be picked in set order (the hash seed of the process):
    the explanation flipped between runs and every rescore rewrote those vulnerabilities."""
    from app.prioritization import scoring

    tiers = scoring.normalize_evidence_tiers(None)
    for evidence in ({"public_poc", "cs_exploit_available"}, {"cs_exploit_available", "public_poc"},
                     {"weaponized_exploit", "cs_easily_accessible", "nvd_poc"}):
        first = scoring.strongest_evidence(evidence, tiers)
        for order in (sorted(evidence), sorted(evidence, reverse=True)):
            assert scoring.strongest_evidence(list(order), tiers) == first
    assert scoring.strongest_evidence({"public_poc", "cs_exploit_available"}, tiers)[0] == "public_poc"
