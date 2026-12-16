"""Remediation deadlines: SLA by priority and node criticality, the state order, vendor
follow-up, exceptions, post-scan auto-close / reopen, and the CISO overview numbers."""

from datetime import datetime, timedelta, timezone

import pytest

from app.models.vulnerability_group import VulnEvent, VulnerabilityGroup
from app.models.risk_context import RiskException
from app.remediation import deadlines

NOW = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)
POLICY = deadlines.normalize_policy(None)


def _group(db, name="v", *, bucket="high", age_days=0.0, node_crit=None, status="no_remark", **kw):
    group = VulnerabilityGroup(
        dedup_key=f"dk-{name}", group_key=f"dk-{name}::L", node_type="router",
        vulnerability_name=name, lob="L", max_severity="high", priority_bucket=bucket,
        solution_status=status, first_seen_at=NOW - timedelta(days=age_days),
        score_breakdown=({"node_criticality": {"value": node_crit}} if node_crit else {}), **kw,
    )
    db.add(group)
    db.flush()
    return group


def test_policy_normalization():
    policy = deadlines.normalize_policy({"sla_days": {"critical": 0, "high": "x"},
                                         "critical_node_factor": 9, "auto_close": 0})
    assert policy["sla_days"] == {"critical": 1, "high": 30, "medium": 60, "low": 90}
    assert policy["critical_node_factor"] == 1.0 and policy["auto_close"] is False


@pytest.mark.parametrize(
    "bucket, node_crit, expected",
    [("critical", None, 7), ("critical", 9, 4), ("high", 8, 15), ("high", 7, 30), ("low", None, 90),
     (None, 9, None)],
)
def test_sla_days_by_priority_and_node(db, bucket, node_crit, expected):
    assert deadlines.sla_days_for(_group(db, bucket=bucket, node_crit=node_crit), POLICY) == expected


def test_states(db):
    def state(**kw):
        return deadlines.tracking_for(_group(db, kw.pop("name"), **kw), POLICY, NOW)["state"]

    assert state(name="a", age_days=1) == "on_track"
    assert state(name="b", age_days=25) == "due_soon"  # 30-day SLA, 5 left
    assert state(name="c", age_days=31) == "overdue"
    assert state(name="d", age_days=31, status="resolved") == "resolved"
    assert state(name="e", bucket=None) == "unscored"
    # An in-force exception takes a late finding out of the breach count.
    late = _group(db, "f", age_days=31)
    assert deadlines.tracking_for(late, POLICY, NOW, exception=object())["state"] == "exception"
    # Awaiting a vendor does not stop the clock.
    late = deadlines.tracking_for(_group(db, "h", age_days=31, status="solution_not_available"), POLICY, NOW)
    assert (late["state"], late["vendor_dependent"]) == ("overdue", True)


def test_set_status_keeps_resolution_fields_truthful_and_logs(db):
    group = _group(db)
    deadlines.set_status(db, group, "resolved", now=NOW)
    assert (group.resolved_at, group.closed_reason) == (NOW, "manual")
    deadlines.set_status(db, group, "solution_not_available", now=NOW)
    assert group.resolved_at is None and group.closed_reason is None
    deadlines.set_status(db, group, "solution_not_available", now=NOW)  # no change, no event
    db.flush()
    assert db.query(VulnEvent).filter_by(vulnerability_group_id=group.id).count() == 2


def test_sweep_follows_up_once_and_moves_the_date(db):
    group = _group(db, status="solution_not_available", vendor_name="Cisco", vendor_case_ref="SR-1",
                   next_followup_at=NOW - timedelta(hours=1), owner=None)
    assert deadlines.sweep(db, NOW)["followups"] == 1
    assert group.followup_count == 1 and group.last_followup_at == NOW
    assert group.next_followup_at == NOW + timedelta(days=POLICY["followup_interval_days"])
    event = db.query(VulnEvent).filter_by(vulnerability_group_id=group.id, kind="followup").one()
    assert "Cisco" in event.detail and "SR-1" in event.detail and event.actor == "system"
    assert deadlines.sweep(db, NOW)["followups"] == 0  # not due again yet


def test_tracking_api(client, db):
    group = _group(db, "api", age_days=1)
    base = f"/api/vulnerabilities/{group.id}"
    body = client.patch(f"{base}/tracking", json={"solution_status": "solution_not_available",
                                                  "vendor_name": "Nokia", "note": "Raised with TAC"}).json()
    assert body["solution_status"] == "solution_not_available" and body["vendor_name"] == "Nokia"
    assert body["next_followup_at"] is not None  # set from the policy, not left blank
    assert {e["kind"] for e in body["events"]} == {"status", "followup", "note"}

    expires = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    exc = client.put(f"{base}/exception", json={"reference": "SOD-42", "approver": "CISO",
                                                "expires_at": expires}).json()
    assert exc["state"] == "exception" and exc["exception_ref"] == "SOD-42"
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    assert client.put(f"{base}/exception", json={"reference": "x", "expires_at": past}).status_code == 400
    assert client.delete(f"{base}/exception").json()["exception_ref"] is None
    # The exception was only for this vulnerability, so removing it withdrew it.
    assert client.get("/api/exceptions").json()[0]["status"] == "withdrawn"
    assert client.patch(f"{base}/tracking", json={"solution_status": "bogus"}).status_code == 400

    # The older PATCH endpoint also goes through the logged path.
    client.patch(base, json={"solution_status": "resolved"})
    assert client.get(f"{base}/tracking").json()["closed_reason"] == "manual"


def test_deadline_list_and_ciso_overview(client, db):
    now = datetime.now(timezone.utc)

    def make(name, **kw):
        g = _group(db, name, **kw)
        g.first_seen_at = now - timedelta(days=kw.get("age_days", 0))
        return g

    make("late", age_days=40, cve_list=["CVE-2024-1"], tags=["exploited_in_wild"])
    make("fresh", age_days=1, cve_list=["CVE-2024-1", "CVE-2024-2"], custom_fields={"msp": "Acme"})
    closed = make("done", age_days=10, status="resolved", cve_list=["CVE-2024-3"])
    closed.resolved_at = now - timedelta(days=1)
    waived = make("waived", age_days=40)
    db.add(RiskException(reference="SOD-1", status="approved", scope={"group_keys": [waived.group_key]}))
    make("vendor", age_days=2, status="solution_not_available")
    db.flush()
    # Exceptions reach the lists, counts, deadlines and dashboards through the in-force flag on
    # each vulnerability; every API path that writes an exception refreshes it (added here by hand).
    from app.remediation.exceptions import refresh_exception_flags

    refresh_exception_flags(db, commit=False)
    db.flush()

    listing = client.get("/api/remediation/deadlines").json()
    assert listing["counts"]["overdue"] == 1 and listing["counts"]["exception"] == 1
    assert listing["status_counts"]["solution_not_available"] == 1
    assert listing["items"][0]["vulnerability_name"] == "late"  # most urgent first
    only = client.get("/api/remediation/deadlines", params={"state": "overdue"}).json()
    assert [r["vulnerability_name"] for r in only["items"]] == ["late"]

    ciso = client.get("/api/dashboard/ciso", params={"by": "msp"}).json()
    assert ciso["open_total"] == 4 and ciso["closed_this_week"] == 1
    assert ciso["unique_cves_open"] == 2  # CVE-2024-1 counted once across two vulnerabilities
    assert ciso["overdue"] == 1 and ciso["exceptions"] == 1 and ciso["status_counts"]["solution_not_available"] == 1
    assert ciso["exploited_open"] == 1
    assert ciso["mean_days_to_close"] == pytest.approx(9.0, abs=0.1)
    assert ciso["dimension"] == "msp"
    rows = {r["key"]: r for r in ciso["breakdown"]}
    assert rows["Acme"]["open"] == 1 and rows["Not set"]["overdue"] == 1
    assert sum(p["closed"] for p in ciso["trend"]) == 1
    # An unknown dimension falls back rather than failing.
    assert client.get("/api/dashboard/ciso", params={"by": "nope"}).json()["dimension"] == "lob"


def test_policy_api_round_trip(client):
    policy = client.get("/api/remediation-policy").json()
    policy["sla_days"]["critical"] = 3
    saved = client.put("/api/remediation-policy", json=policy).json()
    assert saved["sla_days"]["critical"] == 3
