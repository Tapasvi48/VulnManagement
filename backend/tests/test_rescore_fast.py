"""Fast, incremental rescoring and the scoring fixes of the prioritization pass.

* a rescore writes only the groups whose score really moved, in one UPDATE per chunk, and
  never touches last_seen_at (a rescore is not a sighting);
* rescore_affected resolves dedup keys / group ids / CVEs / hosts to exactly the keys involved;
* scoring settings saves (weights, tiers, the telecom watch list) rescore at once;
* "How this risk is scored": base x listed factors lands on the stored score, and the bucket
  is the stored score's bucket;
* node criticality rates each host on its own;
* intel that is fresh is never fetched again (EPSS, NVD, CrowdStrike), and a KEV change seen
  by the scoring path is still rescored by the refresh.
"""

from datetime import datetime, timedelta, timezone
import math
import random

import httpx
import pytest
from sqlalchemy.orm import sessionmaker

from app.models.threat_intel import CrowdStrikeCve, CveEnrichment, EpssCache, KevEntry
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import crowdstrike_client as cs
from app.prioritization import epss_client, intel_refresh, kev_client, nvd_client, pipeline, scoring
from app.prioritization.telecom_catalog import TelecomCatalog
from tests.test_crowdstrike import SPOTLIGHT_ROW, _FakeClient
from tests.test_intel_feeds import (  # noqa: F401 - fixtures
    EPSS_HOST, KEV_HOST, NVD_HOST, epss_handler, estate, feeds, kev_payload,
)


def _all_keys(db) -> set[str]:
    return {k for (k,) in db.query(VulnerabilityGroup.dedup_key).distinct()}


def _offline(monkeypatch):
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")


# --- skip-unchanged bulk writes ---------------------------------------------------------------


def test_unchanged_rescore_writes_nothing_and_never_moves_last_seen(db, estate, monkeypatch):
    _offline(monkeypatch)
    a, b, c = estate
    seen = {g.id: g.last_seen_at for g in db.query(VulnerabilityGroup)}
    stats = pipeline.rescore_affected(db, dedup_keys=_all_keys(db), enrich=False)
    assert stats["completed"] is True and stats["keys"] == 2
    assert stats["groups_written"] == 0 and stats["groups_unchanged"] == 3 and stats["keys_failed"] == 0

    # EPSS of B's CVE moves: only B is written, and last_seen_at stays put everywhere.
    db.get(EpssCache, "CVE-2026-1002").score = 0.9
    db.commit()
    before_a = (a.risk_score, a.score_breakdown)
    stats = pipeline.rescore_affected(db, cves={"cve-2026-1002"}, enrich=False)
    assert stats["keys"] == 1 and stats["groups_written"] == 1
    db.expire_all()
    assert b.epss_score == 0.9 and (a.risk_score, a.score_breakdown) == before_a
    assert {g.id: g.last_seen_at for g in db.query(VulnerabilityGroup)} == seen


def test_rescore_affected_resolves_ids_cves_and_hosts(db, estate, monkeypatch):
    from app.models.vulnerability_group import VulnerabilityGroupInstance as VGI

    _offline(monkeypatch)
    a, b, c = estate
    asked = []
    monkeypatch.setattr(pipeline, "prioritize_dedup_keys", lambda _db, keys, **k: asked.append(set(keys)) or True)
    pipeline.rescore_affected(db, group_ids=[b.id])
    pipeline.rescore_affected(db, cves=["CVE-2026-1001"])
    pipeline.rescore_affected(db, cves=["CVE-2026-1001"], open_only=True)
    host = db.query(VGI.host_asset_id).filter(VGI.vulnerability_group_id == c.id).scalar()
    pipeline.rescore_affected(db, host_ids=[host])
    assert asked == [{"portal-xss"}, {"gw-rce"}, {"gw-rce"}, {"gw-rce"}]
    assert pipeline.rescore_affected(db, cves=["CVE-1999-0001"])["keys"] == 0
    assert pipeline.dedup_keys_for_cves(db, ["CVE-2026-1001"], open_only=True) == {"gw-rce"}


def test_a_second_run_in_the_same_process_reuses_cached_enrichment(db, estate, monkeypatch):
    """The process-wide cache used to hold ORM rows of a closed session: the next run on a new
    session failed with DetachedInstanceError and those vulnerabilities kept stale scores."""
    _offline(monkeypatch)
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    for _ in range(2):
        work = factory()
        try:
            stats = pipeline.rescore_affected(work, dedup_keys=_all_keys(work), enrich=False)
        finally:
            work.close()
        assert stats["keys_failed"] == 0


# --- settings saves rescore ------------------------------------------------------------------


def test_scoring_weight_change_rescores_everything_at_once(client, db, estate, monkeypatch):
    _offline(monkeypatch)
    a, b, c = estate
    weights = client.get("/api/scoring/config").json()["weights"]
    before = {g.id: g.risk_score for g in db.query(VulnerabilityGroup)}
    weights["node_criticality"] = 5 if weights["node_criticality"] != 5 else 30
    assert client.put("/api/scoring/config", json={"weights": weights}).status_code == 200
    db.expire_all()
    after = {g.id: g.risk_score for g in db.query(VulnerabilityGroup)}
    assert after != before
    # Exactly what a full rescore gives.
    pipeline.prioritize_dedup_keys(db, _all_keys(db), enrich=False)
    db.expire_all()
    assert {g.id: g.risk_score for g in db.query(VulnerabilityGroup)} == after

    calls = []
    monkeypatch.setattr(pipeline, "rescore_after_settings_change", lambda *_a, **_k: calls.append(1))
    client.put("/api/scoring/config", json={"weights": weights})  # same values: no rescore
    assert calls == []


def test_tier_change_rescores_and_an_unchanged_save_does_not(client, db, monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline, "rescore_after_settings_change", lambda *_a, **_k: calls.append(1))
    tiers = client.get("/api/settings/prioritization-tiers").json()
    assert client.put("/api/settings/prioritization-tiers", json=tiers).status_code == 200
    assert calls == []
    tiers["public_exploit"] = not tiers["public_exploit"]
    assert client.put("/api/settings/prioritization-tiers", json=tiers).status_code == 200
    assert calls == [1]


def test_watch_list_change_rescores_only_cves_of_the_changed_actor(client, db, estate, monkeypatch):
    a, b, c = estate
    db.add_all([CrowdStrikeCve(cve_id="CVE-2026-1001", actors=["QUOKKA TESTER"]),
                CrowdStrikeCve(cve_id="CVE-2026-1002", actors=["Other Spider"])])
    db.commit()
    asked = []
    monkeypatch.setattr(pipeline, "rescore_affected", lambda _db, **k: asked.append(set(k["dedup_keys"])) or {})
    actors = client.get("/api/crowdstrike/settings").json()["telecom_actors"]
    assert not any("quokka" in x.lower() for x in actors)
    r = client.put("/api/crowdstrike/settings", json={"telecom_actors": actors + ["QuokkaTester"]})
    assert r.status_code == 200, r.text
    assert asked == [{"gw-rce"}]
    client.put("/api/crowdstrike/settings", json={"telecom_actors": actors + ["QuokkaTester"]})
    assert asked == [{"gw-rce"}]  # unchanged list: nothing


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_background_rescores_are_coalesced(monkeypatch):
    runs = []
    gate = __import__("threading").Event()

    def fake_prioritize(_db, keys, **_k):
        gate.wait(5)
        runs.append(set(keys))
        return True

    monkeypatch.setattr(pipeline, "prioritize_dedup_keys", fake_prioritize)
    monkeypatch.setattr("app.db.session.SessionLocal", lambda: type("S", (), {"close": lambda self: None})())
    pipeline.queue_rescore({"a"}, label="t")
    pipeline.queue_rescore({"b"}, label="t")
    pipeline.queue_rescore({"c"}, label="t")
    gate.set()
    assert pipeline.wait_for_settings_rescore(10)
    # The first run took what was queued when it started; the rest ran once, together.
    assert sum(len(r) for r in runs) == 3 and len(runs) <= 2


# --- breakdown / bucket consistency ------------------------------------------------------------


def _product(breakdown: dict) -> float:
    value = float(breakdown["base_score"])
    for step in breakdown.get("adjustments") or []:
        if step.get("applied"):
            value *= float(step["factor"])
    return value


def test_breakdown_factors_multiply_to_the_stored_score(db, estate, monkeypatch):
    _offline(monkeypatch)
    for group in db.query(VulnerabilityGroup):
        bd = group.score_breakdown
        assert bd["score"] == group.risk_score
        assert math.isclose(_product(bd), group.risk_score, rel_tol=0.01, abs_tol=0.1), (bd, group.risk_score)


def test_kev_floor_shows_as_a_step_of_the_breakdown(db, estate, monkeypatch):
    _offline(monkeypatch)
    a, b, c = estate
    db.add(KevEntry(cve_id="CVE-2026-1002", added_at=datetime.now(timezone.utc)))
    db.commit()
    pipeline.prioritize_dedup_keys(db, {"portal-xss"}, enrich=False)
    db.expire_all()
    steps = [s["key"] for s in b.score_breakdown["adjustments"]]
    if b.score_breakdown.get("weighted_score") is not None:
        assert "exploit_floor" in steps
    assert math.isclose(_product(b.score_breakdown), b.risk_score, rel_tol=0.01, abs_tol=0.1)


def test_soft_ceiling_is_listed_and_bucket_follows_the_rounded_score():
    rng = random.Random(3)
    thresholds = scoring.normalize_thresholds(None)
    for _ in range(3000):
        hosts = rng.randint(0, 50)
        inp = scoring.ScoreInput(
            cvss_v3=rng.choice([None, round(rng.uniform(0, 10), 1)]),
            epss_score=rng.choice([None, rng.random()]),
            epss_percentile=rng.random(),
            node_criticality=rng.randint(1, 10),
            host_count=hosts, open_host_count=hosts,
            evidence=set(rng.sample(["cisa_kev", "public_poc", "scanner_exploit"], rng.randint(0, 2))),
            affected_hosts=hosts,
            exposed_hosts=min(hosts, rng.randint(0, 5)),
            edr_hosts=rng.randint(0, hosts) if hosts else 0,
            age_days=rng.randint(0, 400),
            sla_days={"critical": 7, "high": 30, "medium": 90, "low": 180},
        )
        out = scoring.compute_score(inp)
        assert out.score == round(out.score, 2)
        assert out.bucket == scoring.bucket_for_score(out.score, thresholds)
        product = out.base_score
        for step in out.adjustments:
            if step.get("applied"):
                product *= step["factor"]
        assert math.isclose(product, out.score, rel_tol=0.01, abs_tol=0.1), out


# --- node criticality per host ---------------------------------------------------------------


def test_a_low_label_on_one_host_does_not_drag_down_another_hosts_rule():
    catalog = TelecomCatalog({"enabled": False})
    rules = {"node_type": {"HSS": 10}}
    rows = [("low", "MME", ()), (None, "HSS", ())]
    result = pipeline.criticality_over_hosts(rows, {"HSS", "MME"}, rules, catalog)
    assert result.value == 10
    # A label still wins over a rule on its OWN host.
    only = pipeline.criticality_over_hosts([("low", "HSS", ())], {"HSS"}, rules, catalog)
    assert only.value < 10
    # No rated host: the 5/10 default.
    assert pipeline.criticality_over_hosts([(None, "X", ())], {"X"}, {}, catalog).value == 5


# --- intel never fetched again when fresh ----------------------------------------------------


def test_epss_second_refresh_asks_nothing(db, feeds):
    cves = [f"CVE-2026-{i:04d}" for i in range(1, 6)]
    feeds.on(EPSS_HOST, epss_handler({c: 0.1 for c in cves[:4]}))
    first = epss_client.refresh_epss_scores(db, cves)
    db.commit()
    assert len(feeds.to(EPSS_HOST)) == 1 and first.skipped_fresh == 0
    feeds.requests.clear()
    second = epss_client.refresh_epss_scores(db, cves)
    assert feeds.to(EPSS_HOST) == []
    assert second.skipped_fresh == 4 and second.skipped_miss == 1
    # force (the manual "refresh now") still asks.
    epss_client.refresh_epss_scores(db, cves, force=True)
    assert len(feeds.to(EPSS_HOST)) == 1


def test_nvd_cached_rows_are_current_under_the_change_feed_watermark(db, feeds):
    from app.prioritization import feed_status

    old = datetime.now(timezone.utc) - timedelta(days=60)
    db.add(CveEnrichment(cve_id="CVE-2026-7777", cvss_v3_score=None, cvss_version=None, cwe_ids=[],
                         exploit_references=[], fetched_at=old))
    feed_status.record(db, "nvd", started=datetime.now(timezone.utc),
                       watermark=datetime.now(timezone.utc).isoformat(), details={})
    db.commit()
    nvd_client.get_cve_enrichment(db, ["CVE-2026-7777"], fetch_missing=True)
    assert feeds.to(NVD_HOST) == []  # the change feed would have rewritten it: no per-CVE ask
    sync = nvd_client.sync_changes(db, {"CVE-2026-7777"})
    assert sync.skipped_recent and feeds.to(NVD_HOST) == []


def test_kev_change_seen_by_the_scoring_path_is_still_rescored(db, feeds, estate, monkeypatch):
    a, b, c = estate
    feeds.on(KEV_HOST, lambda r: httpx.Response(200, json=kev_payload(["CVE-2021-44228", "CVE-2026-1001"])))
    # The scoring path pulls the catalog first (it was due) ...
    monkeypatch.setattr(kev_client, "_is_refresh_due", lambda _db: True)
    assert "CVE-2026-1001" in kev_client.get_kev_cve_set(db)
    assert "CVE-2026-1001" in kev_client.pending_rescore(db)
    # ... then the straggler pass rescores what that pull changed, once.
    rescored = []
    monkeypatch.setattr(pipeline, "rescore_for_cves", lambda _db, cves, **k: rescored.append(set(cves)) or 1)
    intel_refresh.rescore_pending_kev(db, None)
    assert rescored == [{"CVE-2026-1001"}] and kev_client.pending_rescore(db) == set()


def test_crowdstrike_sync_rescores_only_cves_whose_rating_changed(db, monkeypatch):
    monkeypatch.setattr(cs, "scan_cves", lambda _db: ["CVE-2021-44228"])
    monkeypatch.setattr(cs, "_open_client", lambda _db: _FakeClient({"cve.id:['CVE-2021-44228']": [SPOTLIGHT_ROW]}))
    monkeypatch.setattr(cs, "_collect_intel", lambda *a: 0)
    asked = []
    monkeypatch.setattr("app.prioritization.pipeline.rescore_for_cves",
                        lambda _db, cves, **k: asked.append(set(cves)) or 1)
    assert cs.sync(db)["rescored"] == 1
    # A full sync that brings the very same rating back rescores nothing.
    again = cs.sync(db, full=True)
    assert again["status"] == "complete" and again["looked_up"] == 1
    assert again["cves_changed"] == 0 and again["rescored"] == 0
    assert asked == [{"CVE-2021-44228"}]
