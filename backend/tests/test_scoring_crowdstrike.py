"""Three-signal scoring: threat rating (CrowdStrike ExPRT placed within its band by CVSS,
public rating when CrowdStrike has no rating), node criticality and blast radius; floors;
compensating controls."""

import pytest

from app.prioritization import scoring
from app.prioritization.pipeline import Signals, _bucket_floor, _evidence_set, _floor_for_node, _tags_for


def _score(node=5, **kw):
    return scoring.compute_score(scoring.ScoreInput(node_criticality=node, **kw))


def _part(result, key):
    return next(c for c in result.contributions if c.key == key)


def _band(rating):
    lo, hi = scoring.EXPRT_BANDS[rating]
    return lambda v: lo <= v <= hi


def test_three_signals_40_40_20():
    assert scoring.SIGNAL_KEYS == ("threat", "node_criticality", "blast_radius")
    r = _score(exprt_rating="CRITICAL", cs_has_data=True)
    assert sum(r.weights_used.values()) == pytest.approx(100)
    assert r.weights_used == pytest.approx({"threat": 40, "node_criticality": 40, "blast_radius": 20})
    assert [c.key for c in r.contributions] == ["threat", "node_criticality", "blast_radius"]


def test_cvss_orders_within_a_rating_and_bands_never_overlap():
    a = _part(_score(exprt_rating="CRITICAL", cs_has_data=True, rating_cvss=9.8), "threat").normalized
    b = _part(_score(exprt_rating="CRITICAL", cs_has_data=True, rating_cvss=9.7), "threat").normalized
    assert a > b and _band("CRITICAL")(a) and _band("CRITICAL")(b)
    worst_critical = scoring.in_band("CRITICAL", 0.0)
    best_high = scoring.in_band("HIGH", 10.0)
    assert worst_critical > best_high


def test_blast_radius_is_log_scaled_and_saturates():
    one = _part(_score(exprt_rating="HIGH", cs_has_data=True, open_host_count=1), "blast_radius").normalized
    ten = _part(_score(exprt_rating="HIGH", cs_has_data=True, open_host_count=10), "blast_radius").normalized
    two_hundred = _part(_score(exprt_rating="HIGH", cs_has_data=True, open_host_count=200), "blast_radius").normalized
    full = _part(_score(exprt_rating="HIGH", cs_has_data=True, open_host_count=5000), "blast_radius").normalized
    assert one == 0 and 0 < ten < two_hundred < full == 1.0
    assert two_hundred < 3 * ten  # 20x the hosts is not 20x the weight


def test_old_two_signal_weights_keep_their_balance():
    w = scoring.normalize_weights({"threat": 60, "node_criticality": 40})
    assert w == pytest.approx({"threat": 48, "node_criticality": 32, "blast_radius": 20})


def test_exprt_alone_rates_the_cve():
    r = _score(exprt_rating="MEDIUM", cs_exploit_status=30, cs_has_data=True)
    assert _band("MEDIUM")(_part(r, "threat").normalized) and r.cve_risk_source == "crowdstrike"
    # Public CVSS and EPSS place it within CrowdStrike's level, never change the level.
    a = _score(exprt_rating="LOW", cs_has_data=True, cvss_v3=10.0, epss_score=0.9)
    assert _band("LOW")(_part(a, "threat").normalized)


def test_known_exploited_is_never_below_high():
    for kw in ({"evidence": {"cisa_kev"}}, {"cs_exploit_status": 90}):
        r = _score(exprt_rating="LOW", cs_has_data=True, **kw)
        assert r.threat_detail["rating"] == "HIGH" and r.threat_level == "HIGH"
        assert _band("HIGH")(_part(r, "threat").normalized)
        assert "raised to High" in r.threat_detail["rule"]
        assert any(f["decides"] and f["key"] == "kev" for f in r.threat_detail["factors"])


def test_place_in_band_blends_cvss_exploit_and_likelihood():
    plain = _score(exprt_rating="HIGH", cs_has_data=True, rating_cvss=8.0)
    exploited = _score(exprt_rating="HIGH", cs_has_data=True, rating_cvss=8.0, cs_exploit_status=60)
    likely = _score(exprt_rating="HIGH", cs_has_data=True, rating_cvss=8.0, cs_exploit_status=60, epss_percentile=0.99)
    a, b, c = (_part(x, "threat").normalized for x in (plain, exploited, likely))
    assert a < b < c and all(_band("HIGH")(x) for x in (a, b, c))
    keys = [p["key"] for p in likely.threat_detail["parts"]]
    assert keys == ["severity", "exploit", "likelihood"]


@pytest.mark.parametrize(
    "kw, rating",
    [
        ({"evidence": {"cisa_kev"}, "cvss_v3": 5.0}, "CRITICAL"),
        ({"evidence": {"telecom_campaign"}}, "CRITICAL"),
        ({"evidence": {"weaponized_exploit"}, "cvss_v3": 9.8}, "CRITICAL"),
        ({"evidence": {"weaponized_exploit"}, "cvss_v3": 5.3}, "HIGH"),
        ({"evidence": {"public_poc"}, "cvss_v3": 7.5}, "HIGH"),
        ({"epss_score": 0.2, "cvss_v3": 5.0}, "HIGH"),
        ({"cvss_v3": 9.1}, "HIGH"),
        ({"evidence": {"public_poc"}, "cvss_v3": 5.0}, "MEDIUM"),
        ({"epss_score": 0.02}, "MEDIUM"),
        ({"cvss_v3": 7.5, "epss_score": 0.001}, "MEDIUM"),
        ({"evidence": {"telecom_weakness"}}, "MEDIUM"),
        ({"cvss_v3": 5.0, "epss_score": 0.001}, "LOW"),
        ({}, "LOW"),
    ],
)
def test_public_rating_rules(kw, rating):
    assert scoring.public_rating(scoring.ScoreInput(**kw))[0] == rating
    r = _score(**kw)
    assert r.cve_risk_source == "public" and _band(rating)(_part(r, "threat").normalized)
    assert _part(r, "threat").detail.startswith(f"Public rating {rating.capitalize()}")


def test_crowdstrike_record_without_exprt_uses_the_public_rating():
    r = _score(cs_has_data=True, cs_exploit_status=30, cvss_v3=9.5)
    assert r.cve_risk_source == "public" and _band("HIGH")(_part(r, "threat").normalized)


def test_unknown_to_crowdstrike_is_not_scored_as_low():
    assert _score(cvss_v3=9.8).score > _score(exprt_rating="LOW", cs_has_data=True).score


def test_node_criticality_drives_the_ranking():
    hss = _score(node=9, exprt_rating="HIGH", cs_has_data=True)
    printer = _score(node=2, exprt_rating="HIGH", cs_has_data=True)
    assert hss.score > printer.score
    assert _part(hss, "node_criticality").detail.startswith("9/10")


def test_retired_weight_keys_are_dropped():
    weights = scoring.normalize_weights({"cve_risk": 40, "exploit_evidence": 30, "node_criticality": 70})
    assert set(weights) == {"threat", "node_criticality", "blast_radius"} and weights["node_criticality"] == 70


def test_compensating_control_scales_the_score_and_is_capped():
    base = _score(exprt_rating="CRITICAL", cs_has_data=True)
    reduced = _score(exprt_rating="CRITICAL", cs_has_data=True, control_reduction=0.3)
    assert reduced.score == pytest.approx(base.score * 0.7, abs=0.01)
    capped = _score(exprt_rating="CRITICAL", cs_has_data=True, control_reduction=0.95)
    assert capped.control_reduction == scoring.DEFAULT_OPTIONS["max_control_reduction"]


@pytest.mark.parametrize("status, tier", [(90, "cs_actively_used"), (60, "cs_easily_accessible"), (30, "cs_exploit_available")])
def test_exploit_status_maps_to_one_evidence_tier(status, tier):
    assert _evidence_set(Signals(cs_exploit_status=status), None, True) == {tier}


def test_telecom_intel_is_evidence():
    signals = Signals(telecom_campaign=True, telecom_weakness=True)
    assert _evidence_set(signals, None, False) == {"telecom_campaign", "telecom_weakness"}
    assert {"telecom_campaign", "telecom_weakness"} <= set(_tags_for(signals))


def test_floors():
    assert _bucket_floor(Signals(cs_exploit_status=90)) == "high"
    assert _bucket_floor(Signals(cs_telecom_actors=["X"])) == "high"
    assert _bucket_floor(Signals(telecom_campaign=True)) == "high"
    assert _bucket_floor(Signals(telecom_weakness=True)) == "medium"
    assert _bucket_floor(Signals(cs_exploit_status=60)) is None
    used = Signals(cs_exploit_status=90)
    assert _floor_for_node(_bucket_floor(used), used, 9, 8) == "critical"
    assert _floor_for_node(_bucket_floor(used), used, 2, 8) == "high"
    assert _floor_for_node("high", used, 10, 0) == "high"


def test_finding_without_a_cve_uses_scanner_exploit_and_severity():
    # Scanner says an exploit exists, severity High stands in for the missing CVSS.
    rating, facts = scoring.public_rating(scoring.ScoreInput(
        evidence={"scanner_exploit"}, cvss_v3=7.8, cvss_from_severity="High"))
    assert rating == "HIGH"
    assert "scanner reports an exploit" in facts and "scanner severity High (no CVSS)" in facts
    # Without the exploit flag, a Medium-severity finding with no CVSS rates Low.
    assert scoring.public_rating(scoring.ScoreInput(cvss_v3=5.5, cvss_from_severity="Medium"))[0] == "LOW"
    # Critical severity and no CVSS: High.
    assert scoring.public_rating(scoring.ScoreInput(cvss_v3=9.5, cvss_from_severity="Critical"))[0] == "HIGH"
