"""Console speed pass (engineer C): the SQL deadline rules agree with the Python ones, list rows
carry the register's deadline, list paging is a total order, the per-page conflicting-status
check, and bulk actions on large / bad selections."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import deadline_sql as dsql
from app.remediation import deadlines

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def _g(db, name, *, bucket="high", age=0.0, crit=None, status="no_remark", lob="L", dedup=None, exc=None, **kw):
    g = VulnerabilityGroup(
        dedup_key=dedup or f"dk-{name}", group_key=f"{dedup or 'dk-' + name}::{lob}", node_type="router",
        vulnerability_name=name, lob=lob, max_severity="high", priority_bucket=bucket, solution_status=status,
        first_seen_at=NOW - timedelta(days=age), host_count=1,
        score_breakdown=({"node_criticality": {"value": crit}} if crit is not None else {}),
        exception_ref=exc[0] if exc else None, exception_expires_at=exc[1] if exc else None, **kw,
    )
    db.add(g)
    db.flush()
    return g


def _mixed(db):
    return [
        _g(db, "a", bucket="critical", age=3, crit=9.7),        # critical node: 7 days -> 4
        _g(db, "b", bucket="critical", age=3, crit=7.9),        # truncated to 7: below 8, full SLA
        _g(db, "c", bucket="high", age=26),                     # due soon
        _g(db, "d", bucket="high", age=40),                     # overdue
        _g(db, "e", bucket="medium", age=1, crit="9"),          # a string is not a number
        _g(db, "f", bucket=None, age=50),                       # unscored
        _g(db, "g", bucket="low", age=200, status="resolved"),  # resolved
        _g(db, "h", bucket="high", age=40, exc=("SOD-1", None)),                       # in force
        _g(db, "i", bucket="high", age=40, exc=("SOD-2", NOW - timedelta(days=1))),    # expired
        _g(db, "j", bucket="low", age=89.5, crit=8),            # low on a critical node: 90 -> 45, overdue
    ]


def test_generated_node_criticality_and_sql_states_match_python(db):
    groups = _mixed(db)
    policy = deadlines.normalize_policy({"critical_node_threshold": 8, "critical_node_factor": 0.5})
    rows = {
        gid: (crit, state, due)
        for gid, crit, state, due in db.execute(
            select(VulnerabilityGroup.id, VulnerabilityGroup.sla_node_criticality,
                   dsql.state_expr(policy, NOW), dsql.due_at_expr(policy, NOW))
            .where(VulnerabilityGroup.id.in_([g.id for g in groups]))
        )
    }
    for g in groups:
        crit, state, due = rows[g.id]
        expect_crit = deadlines.node_criticality_of(g)
        assert (None if crit is None else int(crit)) == expect_crit, g.vulnerability_name
        in_force = g.exception_ref and (g.exception_expires_at is None or g.exception_expires_at > NOW)
        t = deadlines.tracking_for(g, policy, NOW, object() if in_force else None)
        assert state == t["state"], g.vulnerability_name
        if t["due_at"] is not None:
            assert due == t["due_at"], g.vulnerability_name
    assert rows[groups[0].id][2] == groups[0].first_seen_at + timedelta(days=4)  # 7 days halved, rounded
    assert rows[groups[1].id][2] == groups[1].first_seen_at + timedelta(days=7) and rows[groups[9].id][1] == "overdue"
    assert rows[groups[7].id][1] == "exception" and rows[groups[8].id][1] == "overdue"


def test_list_rows_carry_the_registers_deadline(client, db):
    _mixed(db)
    rows = client.get("/api/vulnerabilities", params={"limit": 500}).json()["items"]
    register = {r["group_id"]: r for r in client.get("/api/remediation/deadlines", params={"limit": 500}).json()["items"]}
    assert len(rows) == 10
    for r in rows:
        d = register[r["id"]]
        assert (r["deadline_state"], r["sla_days"]) == (d["state"], d["sla_days"]), r["vulnerability_name"]
        assert (r["due_at"] is None) == (d["due_at"] is None)
        if r["due_at"]:
            assert datetime.fromisoformat(r["due_at"]) == datetime.fromisoformat(d["due_at"])


def test_list_paging_never_repeats_or_skips_rows_with_equal_sort_keys(client, db):
    ids = {str(_g(db, f"same{i:02d}", bucket="high", age=1).id) for i in range(23)}
    seen: list[str] = []
    for offset in range(0, 30, 7):
        page = client.get("/api/vulnerabilities", params={"limit": 7, "offset": offset}).json()
        assert page["total"] == 23
        seen += [r["id"] for r in page["items"]]
    assert len(seen) == 23 and set(seen) == ids
    # The deadline register pages the same way.
    reg: list[str] = []
    for offset in range(0, 30, 7):
        reg += [r["group_id"] for r in client.get("/api/remediation/deadlines", params={"limit": 7, "offset": offset}).json()["items"]]
    assert len(reg) == 23 and set(reg) == ids


def test_conflicting_status_is_flagged_on_a_filtered_page(client, db):
    _g(db, "x1", dedup="dk-shared", lob="Core", status="solution_available")
    _g(db, "x2", dedup="dk-shared", lob="RAN", status="solution_not_available")
    _g(db, "y", lob="Core")
    rows = client.get("/api/vulnerabilities", params={"lob": "Core"}).json()["items"]
    flags = {r["vulnerability_name"]: r["has_conflicting_status"] for r in rows}
    assert flags == {"x1": True, "y": False}


def test_bulk_counts_found_rows_and_rejects_bad_or_oversized_selections(client, db, monkeypatch):
    a, b = _g(db, "b1"), _g(db, "b2", assignee="Ops")
    unknown = "00000000-0000-0000-0000-000000000001"
    r = client.post("/api/vulnerabilities/bulk", json={"ids": [str(a.id), str(b.id), str(a.id), unknown], "assignee": "Ops"})
    assert r.status_code == 200
    assert r.json() == {"updated": 2, "changed": 1, "not_found": 1}
    assert client.post("/api/vulnerabilities/bulk", json={"ids": ["nope"], "assignee": "x"}).status_code == 400
    from app.api.routes import vulnerability_groups as vg

    monkeypatch.setattr(vg, "_BULK_MAX", 1)
    r = client.post("/api/vulnerabilities/bulk", json={"ids": [str(a.id), str(b.id)], "solution_status": "resolved"})
    assert r.status_code == 400
    db.expire_all()
    assert {g.solution_status for g in db.query(VulnerabilityGroup)} == {"no_remark"}


@pytest.mark.parametrize("state", ["overdue", "exception", "unscored"])
def test_deadline_register_state_filter_and_counts_agree(client, db, state):
    _mixed(db)
    page = client.get("/api/remediation/deadlines", params={"state": state, "limit": 500}).json()
    assert page["total"] == page["counts"][state] == len(page["items"])
    assert all(r["state"] == state for r in page["items"])


def test_control_counts_every_vulnerability_sharing_the_same_facts(client, db):
    # Same name / node type / LOB / CVEs, different dedup keys (e.g. two OEMs): counted twice.
    _g(db, "OpenSSH flaw", dedup="dk-o1", cve_list=["CVE-2024-1"])
    _g(db, "OpenSSH flaw", dedup="dk-o2", cve_list=["CVE-2024-1"])
    _g(db, "Other", cve_list=["CVE-2024-2"])
    assert client.get("/api/compensating-controls").json() == []
    r = client.post("/api/compensating-controls", json={"name": "IPS", "reduction_pct": 20, "scope": {"cves": ["CVE-2024-1"]}})
    assert r.status_code == 201 and r.json()["covered_vulnerabilities"] == 2
    assert [c["covered_vulnerabilities"] for c in client.get("/api/compensating-controls").json()] == [2]


def test_dashboard_summary_lists_conflicting_groups_of_the_lob(client, db):
    _g(db, "x1", dedup="dk-c", lob="Core", status="solution_available")
    _g(db, "x2", dedup="dk-c", lob="RAN", status="solution_not_available")
    _g(db, "z", dedup="dk-same", lob="Core")
    _g(db, "z", dedup="dk-same", lob="RAN")
    rows = client.get("/api/dashboard/summary").json()["conflicting_status"]
    assert sorted(r["lob"] for r in rows) == ["Core", "RAN"] and {r["dedup_key"] for r in rows} == {"dk-c"}
    core = client.get("/api/dashboard/summary", params={"lob": "Core"}).json()["conflicting_status"]
    assert [(r["vulnerability_name"], r["solution_status"]) for r in core] == [("x1", "solution_available")]
