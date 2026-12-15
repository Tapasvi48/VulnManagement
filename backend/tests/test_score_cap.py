"""Threat caps: node criticality / blast radius / exposure / SLA age amplify a threat; they must
not carry a low-threat finding to High or an informational one out of Low."""
from app.prioritization.scoring import ScoreInput, apply_cap, compute_score, normalize_options, threat_level

SLA = {"critical": 7, "high": 15, "medium": 30, "low": 45}


def _worst_context(**kw):
    """Crown-jewel node, every host has it, internet-facing, long past its SLA."""
    base = dict(node_criticality=10, host_count=500, open_host_count=500, exposed_hosts=3,
                affected_hosts=500, age_days=400, sla_days=SLA)
    return ScoreInput(**{**base, **kw})


def test_low_threat_never_reaches_high_on_the_worst_node():
    # CrowdStrike rates it Low (CVSS 9.8, an exploit and a high EPSS place it at the top of the Low band).
    inp = _worst_context(cvss_v3=9.8, exprt_rating="LOW", cs_exploit_status=30, epss_percentile=0.99)
    assert threat_level(inp) == "LOW"
    capped, free = compute_score(inp), compute_score(inp, options={"score_caps_enabled": False})
    assert free.score >= 60  # the problem: context alone made it High
    assert capped.score <= 45 and capped.bucket in ("low", "medium")
    assert capped.cap and capped.cap["limit"] == 45 and capped.cap["uncapped"] == free.score
    assert capped.cap["label"] == "Capped at 45: low threat"
    assert any(a["key"] == "cap" and a["applied"] for a in capped.adjustments)


def test_informational_stays_low():
    for inp in (_worst_context(scanner_severity="info"), _worst_context()):
        assert threat_level(inp) == "INFO"
        scored = compute_score(inp)
        assert scored.score <= 20 and scored.bucket == "low"


def test_medium_threat_never_becomes_critical():
    inp = _worst_context(cvss_v3=7.5)  # public Medium
    assert threat_level(inp) == "MEDIUM"
    scored = compute_score(inp)
    assert 60 <= scored.score <= 75 and scored.bucket == "high"
    assert compute_score(inp, options={"score_caps_enabled": False}).bucket == "critical"
    # CrowdStrike's rating decides the level when it rates the CVE.
    assert threat_level(_worst_context(cvss_v3=9.8, exprt_rating="MEDIUM")) == "MEDIUM"


def test_high_and_critical_are_uncapped():
    inp = _worst_context(cvss_v3=9.8, evidence={"cisa_kev"}, evidence_cve_count=1)
    assert threat_level(inp) == "CRITICAL"
    scored = compute_score(inp)
    assert scored.cap is None and scored.bucket == "critical"
    assert compute_score(_worst_context(exprt_rating="HIGH", cvss_v3=8.0)).cap is None


def test_scores_under_the_cap_are_untouched_and_order_is_kept():
    low = ScoreInput(cvss_v3=3.0, node_criticality=3, host_count=1, open_host_count=1)
    assert compute_score(low).cap is None
    assert compute_score(low).score == compute_score(low, options={"score_caps_enabled": False}).score
    opts = normalize_options({})
    a, _ = apply_cap(50, "LOW", opts)
    b, _ = apply_cap(70, "LOW", opts)
    assert 40 < a < b < 45


def test_caps_are_configurable():
    inp = _worst_context(cvss_v3=3.9)
    assert compute_score(inp, options={"score_cap_low": 30}).score < 30
    assert compute_score(inp, options={"score_cap_low": 0}).cap is None  # 0 switches it off
    opts = normalize_options({"score_cap_medium": 500, "score_caps_enabled": 0})
    assert opts["score_cap_medium"] == 100 and opts["score_caps_enabled"] is False
