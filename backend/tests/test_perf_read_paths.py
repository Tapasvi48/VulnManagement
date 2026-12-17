"""Read-path behaviour added in the perf pass: clear 503s for database timeouts, the
single-flight memo, the exception register's SQL counts and the scan-dated dashboard."""

import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import APIRouter
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeout


def _route(client, path, exc):
    router = APIRouter()

    @router.get(path)
    def boom():
        raise exc

    client.app.include_router(router)


def test_statement_timeout_is_a_clear_503(client):
    from psycopg import errors as pg_errors

    _route(client, "/api/_test/slow", OperationalError(
        "SELECT 1", {}, pg_errors.QueryCanceled("canceling statement due to statement timeout")))
    r = client.get("/api/_test/slow")
    assert r.status_code == 503
    assert r.json()["error"] == "statement_timeout"
    assert "took longer than" in r.json()["detail"]
    assert r.headers.get("retry-after")


def test_pool_exhaustion_is_a_clear_503(client):
    _route(client, "/api/_test/busy", PoolTimeout("QueuePool limit reached"))
    r = client.get("/api/_test/busy")
    assert r.status_code == 503
    assert r.json()["error"] == "database_busy"


def test_memo_is_single_flight(db):
    """Concurrent callers of the same memoized function under the same versions compute it once."""
    from app import cache

    calls = []

    @cache.memo(namespaces=("data",), ttl=60)
    def slow(_db, arg):
        calls.append(arg)
        time.sleep(0.3)
        return {"arg": arg}

    cache.clear()
    out = []
    threads = [threading.Thread(target=lambda: out.append(slow(None, 7))) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert out == [{"arg": 7}] * 5
    assert calls == [7]


def test_memo_single_flight_does_not_swallow_errors(db):
    from app import cache

    calls = []

    @cache.memo(namespaces=("data",), ttl=60)
    def failing(_db):
        calls.append(1)
        raise ValueError("boom")

    cache.clear()
    for _ in range(2):
        with pytest.raises(ValueError):
            failing(None)
    assert len(calls) == 2  # a failure is not cached


def _estate(db):
    """Two hosts, three vulnerabilities, host pairs with scan dates (not upload dates)."""
    from datetime import datetime, timedelta, timezone

    from app.models.host_asset import HostAsset
    from app.models.host_scan import VulnHostState
    from app.models.vulnerability_group import VulnerabilityGroup

    now = datetime.now(timezone.utc)
    h1 = HostAsset(host_key="h1.core", host_fqdn="h1.core", lob="Core", node_type="MME", oem="Ericsson")
    h2 = HostAsset(host_key="h2.core", host_fqdn="h2.core", lob="Core", node_type=None, oem="Nokia")
    db.add_all([h1, h2])
    db.flush()

    def group(name, sev, status="no_remark", first=None, resolved=None):
        g = VulnerabilityGroup(dedup_key=f"{name}|Core", group_key=f"{name}|Core", node_type="MME",
                               vulnerability_name=name, lob="Core", max_severity=sev, solution_status=status,
                               first_seen_at=first, resolved_at=resolved)
        db.add(g)
        db.flush()
        return g

    crit = group("Crit", "critical", first=now - timedelta(days=100))
    high = group("High", "high", first=now - timedelta(days=10))
    fixed = group("Fixed", "medium", status="resolved", first=now - timedelta(days=40), resolved=now - timedelta(days=5))

    def pair(g, h, status, first_days, fixed_days=None, reopened=0):
        db.add(VulnHostState(lob="Core", group_key=g.group_key, host_asset_id=h.id, status=status,
                             first_seen_at=now - timedelta(days=first_days),
                             last_seen_at=now - timedelta(days=fixed_days or 1),
                             fixed_at=now - timedelta(days=fixed_days) if fixed_days is not None else None,
                             times_reopened=reopened))

    pair(crit, h1, "open", 100, reopened=1)
    pair(crit, h2, "open", 45)
    pair(high, h1, "open", 10)
    pair(high, h2, "fixed", 20, fixed_days=4)
    pair(fixed, h1, "fixed", 40, fixed_days=5)
    db.flush()
    return now


def test_scan_metrics_use_scan_dates(client, db):
    _estate(db)
    r = client.get("/api/dashboard/scan-metrics", params={"days": 30, "weeks": 12})
    assert r.status_code == 200, r.text
    m = r.json()
    assert m["open_instances"] == 3 and m["open_critical"] == 2 and m["open_high"] == 1
    assert m["new_instances"] == 2  # first found 10 and 20 days ago
    assert m["fixed_instances"] == 2  # confirmed fixed 4 and 5 days ago
    assert m["reopened_open"] == 1
    # (20-4 + 40-5) / 2 = 25.5 days, from the scans' own dates
    assert m["mttr_days"] == 25.5 and m["mttr_median_days"] == 25.5 and m["fixed_last_90d"] == 2
    assert m["hosts_with_open"] == 2
    assert m["open_unique"] == 2 and m["new_unique"] == 1 and m["fixed_unique"] == 1
    ageing = {b["key"]: b for b in m["ageing"]}
    assert ageing["0-30"]["open"] == 1 and ageing["0-30"]["high"] == 1
    assert ageing["31-60"]["critical"] == 1 and ageing["91-180"]["critical"] == 1
    sev = {r["severity"]: r for r in m["by_severity"]}
    assert sev["critical"]["open"] == 2 and sev["high"]["fixed"] == 1 and sev["medium"]["mttr_days"] == 35.0
    assert m["top_oem"][0]["key"] in ("Ericsson", "Nokia") and m["top_oem"][0]["critical"] == 1
    nodes = {r["key"]: r for r in m["top_node_type"]}
    assert nodes["MME"]["open"] == 2 and nodes["Not set"]["critical"] == 1
    trend = m["trend"]
    assert len(trend) == 12
    assert sum(p["new"] for p in trend) == 5 - 1  # the 100-day-old pair predates the 12 weeks
    assert sum(p["fixed"] for p in trend) == 2
    assert trend[-1]["open"] == 3
    # The last scan is the latest scan-dated observation (open pairs last seen a day ago), not an upload time.
    gap = datetime.fromisoformat(m["as_of"].replace("Z", "+00:00")) - datetime.fromisoformat(m["last_scan_at"].replace("Z", "+00:00"))
    assert timedelta(hours=23) < gap < timedelta(hours=25)


def test_scan_metrics_lob_scope(client, db):
    _estate(db)
    m = client.get("/api/dashboard/scan-metrics", params={"lob": "Elsewhere"}).json()
    assert m["open_instances"] == 0 and m["top_oem"] == [] and m["mttr_days"] is None


def test_exception_register_counts_from_flags(client, db):
    from datetime import datetime, timedelta, timezone

    from app.models.risk_context import RiskException
    from app.models.vulnerability_group import VulnerabilityGroup
    from app.remediation.exceptions import refresh_exception_flags

    groups = []
    for i, cves in enumerate((["CVE-2024-0001"], ["CVE-2024-0001", "CVE-2024-0002"], ["CVE-2024-0003"])):
        g = VulnerabilityGroup(dedup_key=f"v{i}", group_key=f"v{i}", node_type="HSS", vulnerability_name=f"V{i}",
                               lob="Core", max_severity="high", cve_list=cves,
                               solution_status="resolved" if i == 1 else "no_remark")
        db.add(g)
        groups.append(g)
    db.add(RiskException(reference="SOD-CVE", status="approved", scope={"cves": ["cve-2024-0001"]}, source="manual",
                         expires_at=datetime.now(timezone.utc) + timedelta(days=5)))
    db.add(RiskException(reference="SOD-OLD", status="approved", scope={"cves": ["CVE-2024-0003"]}, source="manual",
                         expires_at=datetime.now(timezone.utc) - timedelta(days=1)))
    db.add(RiskException(reference="SOD-EMPTY", status="approved", scope={"group_keys": ["v2"], "cves": []},
                         source="manual"))
    db.flush()
    # v0, v1 by CVE (any case); a scope with an empty field matches nothing, as before
    assert refresh_exception_flags(db, commit=False) == 2
    assert [g.exception_ref for g in groups] == ["SOD-CVE", "SOD-CVE", None]
    rows = {e["reference"]: e for e in client.get("/api/exceptions").json()}
    assert rows["SOD-CVE"]["covered_vulnerabilities"] == 1  # the resolved one is not counted
    assert rows["SOD-OLD"]["covered_vulnerabilities"] == 0 and not rows["SOD-OLD"]["in_force"]
    assert rows["SOD-EMPTY"]["covered_vulnerabilities"] == 0
    # Nothing in force any more: one UPDATE clears every flag.
    db.query(RiskException).delete()
    db.flush()
    assert refresh_exception_flags(db, commit=False) == 2
    assert [g.exception_ref for g in groups] == [None, None, None]


def test_dashboard_summary_conflict_list_is_bounded(client, db):
    from app.models.vulnerability_group import VulnerabilityGroup as G

    for i, status in enumerate(["Open", "Fixed", "Open", "Fixed"]):
        db.add(G(group_key=f"conf-{i}", dedup_key="conf-key" if i < 2 else "conf-key-2",
                 vulnerability_name=f"Conf {i}", lob="Core", node_type="router", max_severity="high",
                 solution_status=status, host_count=1))
    db.commit()
    full = client.get("/api/dashboard/summary").json()
    assert full["conflicting_total"] == 4 and len(full["conflicting_status"]) == 4
    cut = client.get("/api/dashboard/summary", params={"conflicting_limit": 1}).json()
    assert cut["conflicting_total"] == 4 and len(cut["conflicting_status"]) == 1
