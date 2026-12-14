"""Remediation cases opened by hand: from vulnerabilities, from CVE ids to watch (+ product),
from an advisory; watched CVEs linked after a later scan; status / owner / due / priority with
events; a ticket raised from a case; LOB scope like tickets. Plus the new-CVE intel status and
the straggler pick-up in the intel loop."""

from __future__ import annotations

import uuid

import pytest

from app.advisories import store
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import cases as svc


def group(db, name, *, lob="Core", cves=(), product=None, version=None, bucket="high", risk=70.0):
    g = VulnerabilityGroup(dedup_key=f"dk-{name}-{lob}", group_key=f"dk-{name}::{lob}", node_type="MME",
                           vulnerability_name=name, lob=lob, max_severity="high", priority_bucket=bucket,
                           risk_score=risk, cve_list=list(cves), software_product=product, software_version=version,
                           oem_vendor="The PHP Group" if product == "PHP" else None, open_host_count=4)
    db.add(g)
    db.flush()
    return g


def test_create_from_vulnerabilities_and_work_it(client, db):
    a = group(db, "OpenSSH regreSSHion", cves=["CVE-2024-6387"], bucket="critical", risk=91)
    b = group(db, "OpenSSH agent forwarding", cves=["CVE-2023-38408"])
    c = client.post("/api/cases", json={"vulnerability_ids": [str(a.id), str(b.id)], "title": "OpenSSH on Core",
                                        "owner": "Core Ops"})
    assert c.status_code == 201, c.text
    c = c.json()
    assert c["ref"] == "CASE-0001" and c["status"] == "open" and c["origin"] == "manual"
    assert c["priority"] == "critical" and c["lob"] == "Core" and c["due_date"]
    assert c["vulnerabilities"] == 2 and c["hosts_open"] == 8 and c["watch_cves"] == []
    assert {v["added_by"] for v in c["vulnerability_items"]} == {"manual"}

    # Status, owner, due date, priority: each writes an event.
    d = client.patch(f"/api/cases/{c['id']}", json={"status": "in_progress", "owner": "Transport Ops",
                                                    "due_date": "2027-01-31", "priority": "high",
                                                    "comment": "change window Friday"}).json()
    assert d["status"] == "in_progress" and d["owner"] == "Transport Ops" and d["due_date"] == "2027-01-31"
    kinds = [e["kind"] for e in d["events"]]
    assert {"created", "status", "assigned", "due", "priority"} <= set(kinds)
    # Closing needs a reason.
    assert client.patch(f"/api/cases/{c['id']}", json={"status": "closed"}).status_code == 422
    assert client.patch(f"/api/cases/{c['id']}", json={"status": "closed", "closure_reason": "mitigated"}).json()["closure_reason"] == "mitigated"
    # By ref too.
    assert client.get("/api/cases/CASE-0001").json()["id"] == c["id"]
    assert client.get("/api/cases/CASE-0099").status_code == 404

    # Remove / add a vulnerability.
    assert client.delete(f"/api/cases/{c['id']}/vulnerabilities/{b.id}").json()["removed"] == 1
    assert client.post(f"/api/cases/{c['id']}/vulnerabilities", json={"ids": [str(b.id)]}).json()["added"] == 1
    other = group(db, "Elsewhere", lob="Transport")
    assert client.post(f"/api/cases/{c['id']}/vulnerabilities", json={"ids": [str(other.id)]}).status_code == 422


def test_create_from_vulnerabilities_and_their_cve_does_not_link_twice(client, db):
    # "New this week" -> Create case sends the found vulnerabilities and their CVE to watch.
    a = group(db, "PHP-CGI argument injection", cves=["CVE-2024-4577"], product="PHP")
    b = group(db, "PHP-CGI argument injection", lob="IT", cves=["CVE-2024-4577"], product="PHP")
    r = client.post("/api/cases", json={"vulnerability_ids": [str(a.id), str(b.id)], "cve_ids": ["CVE-2024-4577"],
                                        "product": "PHP", "title": "PHP CVE-2024-4577 across the estate"})
    assert r.status_code == 201, r.text
    c = r.json()
    assert c["vulnerabilities"] == 2 and c["watch_cves"] == ["CVE-2024-4577"]
    assert sorted(v["added_by"] for v in c["vulnerability_items"]) == ["manual", "manual"]


def test_create_from_cves_watches_and_links_after_ingestion(client, db):
    # A new PHP CVE no scan has found yet.
    c = client.post("/api/cases", json={"cve_ids": "CVE-2026-9001, cve-2026-9002", "product": "PHP",
                                        "vendor": "The PHP Group", "lob": "Core", "title": "PHP 8.3 RCE"}).json()
    assert c["watch_cves"] == ["CVE-2026-9001", "CVE-2026-9002"] and c["watch_unseen"] == c["watch_cves"]
    assert c["vulnerabilities"] == 0 and c["status"] == "open"
    assert client.post("/api/cases", json={"cve_ids": "CVE-26-1 nonsense"}).status_code == 422
    assert client.post("/api/cases", json={"title": "nothing"}).status_code == 422

    # A later scan brings the CVE: on PHP in Core (linked), on another LOB and on another
    # product (not linked).
    hit = group(db, "PHP heap overflow", cves=["CVE-2026-9001"], product="PHP", version="8.3.14")
    group(db, "PHP heap overflow", lob="Transport", cves=["CVE-2026-9001"], product="PHP")
    group(db, "Other product", cves=["CVE-2026-9001"], product="nginx")
    assert svc.link_watched(db, lob="Core") == 1
    assert svc.link_watched(db, lob="Core") == 0  # idempotent
    d = client.get(f"/api/cases/{c['id']}").json()
    assert [v["id"] for v in d["vulnerability_items"]] == [str(hit.id)]
    assert d["vulnerability_items"][0]["added_by"] == "watch"
    assert d["watch_unseen"] == ["CVE-2026-9002"]
    watch_events = [e for e in d["events"] if e["kind"] == "watch" and e["actor"] == "system"]
    assert watch_events and "CVE-2026-9001" in watch_events[0]["detail"]
    # The list shows the unseen watch.
    listed = client.get("/api/cases", params={"watching": "yes"}).json()
    assert listed["items"][0]["watch_unseen"] == ["CVE-2026-9002"]


def test_ingestion_hook_links_watched_cves(db, monkeypatch):
    from app.ingestion import pipeline
    from app.models.line_of_business import LineOfBusiness
    from app.models.scan_import import ScanImport

    lob = LineOfBusiness(name="Core")
    db.add(lob)
    db.flush()
    si = ScanImport(filename="scan.csv", file_format="csv", storage_path="/tmp/none", status="parsing", lob_id=lob.id)
    db.add(si)
    db.flush()
    case = svc.create(db, cve_ids=["CVE-2026-9100"], lob="Core", title="Watch")
    store.upsert(db, [store.AdvisoryRecord(source="rss", source_id="adv-9100", title="adv", raw={},
                                           cves=["CVE-2026-9100"])])
    g = group(db, "New one", cves=["CVE-2026-9100"])
    pipeline._link_advisories_and_cases(db, si.id)
    assert [x.id for x in svc.linked_groups(db, case)] == [g.id]
    from app.models.advisory import AdvisoryVulnerability

    assert db.query(AdvisoryVulnerability).filter_by(vulnerability_group_id=g.id).count() == 1


def test_create_from_advisory_and_ticket_from_case(client, db):
    g = group(db, "Acme SSH", cves=["CVE-2026-1001"], bucket="critical")
    res = store.upsert(db, [store.AdvisoryRecord(source="csaf", source_id="acme-sa-1", title="Acme OS SSH RCE",
                                                 raw={"a": 1}, vendor="Acme Networks", cves=["CVE-2026-1001", "CVE-2026-1002"],
                                                 severity_text="Critical",
                                                 products=[{"vendor": "Acme Networks", "product": "Acme OS"}])])
    store.link(db)
    adv_id = res.created[0]
    c = client.post("/api/cases", json={"advisory_id": str(adv_id)}).json()
    assert c["origin"] == "advisory" and c["title"] == "Acme OS SSH RCE" and c["product"] == "Acme OS"
    assert c["vulnerabilities"] == 1 and c["watch_unseen"] == ["CVE-2026-1002"]
    assert c["advisory_items"][0]["source_id"] == "acme-sa-1"
    assert client.get(f"/api/advisories/{adv_id}").json()["cases"][0]["ref"] == c["ref"]

    t = client.post(f"/api/cases/{c['id']}/tickets", json={"assignee": "Core Ops"})
    assert t.status_code == 201, t.text
    t = t.json()
    assert t["ref"].startswith("TKT-") and t["case_ref"] == c["ref"] and t["vulnerabilities"] == 1
    d = client.get(f"/api/cases/{c['id']}").json()
    assert d["status"] == "in_progress" and d["ticket_items"][0]["ref"] == t["ref"] and d["tickets"] == 1
    db.expire_all()
    assert db.get(VulnerabilityGroup, g.id).assignee == "Core Ops"
    # Nothing open: no ticket.
    empty = client.post("/api/cases", json={"cve_ids": ["CVE-2026-7777"]}).json()
    assert client.post(f"/api/cases/{empty['id']}/tickets", json={}).status_code == 422


def test_list_filters_and_paging(client, db):
    for i in range(5):
        svc.create(db, cve_ids=[f"CVE-2026-{5000 + i}"], title=f"Case {i}", lob="Core" if i % 2 else "Transport",
                   priority="high" if i < 2 else "low")
    page = client.get("/api/cases", params={"limit": 2}).json()
    assert page["total"] == 5 and [i["ref"] for i in page["items"]] == ["CASE-0005", "CASE-0004"]
    nxt = client.get("/api/cases", params={"limit": 10, "after": page["next_cursor"]}).json()
    assert [i["ref"] for i in nxt["items"]] == ["CASE-0003", "CASE-0002", "CASE-0001"] and nxt["next_cursor"] is None
    assert client.get("/api/cases", params={"lob": "Core"}).json()["total"] == 2
    assert client.get("/api/cases", params={"priority": "high"}).json()["total"] == 2
    assert client.get("/api/cases", params={"search": "CASE-0003"}).json()["items"][0]["title"] == "Case 2"
    assert client.get("/api/cases", params={"search": "CVE-2026-5004"}).json()["total"] == 1
    assert client.get("/api/cases", params={"status": "active"}).json()["counts"]["active"] == 5


def test_lob_scope_like_tickets(client, db, monkeypatch):
    from app import auth
    from app.models.user import User

    core = svc.create(db, cve_ids=["CVE-2026-6001"], title="Core case", lob="Core")
    transport = svc.create(db, cve_ids=["CVE-2026-6002"], title="Transport case", lob="Transport")
    estate = svc.create(db, cve_ids=["CVE-2026-6003"], title="Estate-wide")
    user = User(id=uuid.uuid4(), email="core@example.test", name="Core analyst", role="analyst", lob_scope=["Core"])
    token = auth.current_user.set(user)
    try:
        listed = client.get("/api/cases").json()
        assert [i["title"] for i in listed["items"]] == ["Core case"]
        assert client.get(f"/api/cases/{transport.id}").status_code == 404
        assert client.get(f"/api/cases/{estate.id}").status_code == 404
        assert client.get(f"/api/cases/{core.id}").status_code == 200
        # A scoped user's case lands in their LOB; another LOB is refused.
        mine = client.post("/api/cases", json={"cve_ids": ["CVE-2026-6004"]}).json()
        assert mine["lob"] == "Core"
        assert client.post("/api/cases", json={"cve_ids": ["CVE-2026-6005"], "lob": "Transport"}).status_code == 422
    finally:
        auth.current_user.reset(token)


# --- new-CVE intel status and the straggler pick-up ---------------------------------------------


def test_new_cves_status(client, db, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from app.prioritization import feed_status, intel_refresh

    group(db, "Fresh", cves=["CVE-2026-8001", "CVE-2026-8002"])
    s = client.get("/api/intel/new-cves/status").json()
    assert s["pending_cves"] == 2 and s["running"] is False and s["last_run_at"] is None and s["last_result"] is None
    started = datetime.now(timezone.utc) - timedelta(minutes=1)
    feed_status.record(db, intel_refresh.NEW_CVES_FEED, started=started, error="NVD answered HTTP 503")
    s = client.get("/api/intel/new-cves/status").json()
    assert s["last_result"] == "failed" and "503" in s["last_error"] and s["last_run_at"]
    feed_status.record(db, intel_refresh.NEW_CVES_FEED, started=datetime.now(timezone.utc), item_count=2)
    s = client.get("/api/intel/new-cves/status").json()
    assert s["last_result"] == "ok" and s["last_cves"] == 2


def test_intel_loop_picks_up_stragglers(db, monkeypatch):
    """After a failed pass (or one skipped by the lock) the intel loop runs the new-CVE
    enrichment again for whatever is still without intel, next to the scheduled refresh and
    the advisory sync."""
    from app.prioritization import feed_status, intel_refresh
    from app.remediation import scheduler

    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE", raising=False)
    group(db, "Straggler", cves=["CVE-2026-8101"])
    db.commit()  # a savepoint: the loop rolls back after a failing step
    from datetime import datetime, timezone

    feed_status.record(db, intel_refresh.NEW_CVES_FEED, started=datetime.now(timezone.utc), error="EPSS timed out")
    calls = []
    monkeypatch.setattr(intel_refresh, "refresh_if_due", lambda db, **k: calls.append("refresh"))
    monkeypatch.setattr(intel_refresh, "enrich_new_cves",
                        lambda db, cve_ids=None, **k: calls.append(("enrich", intel_refresh.cves_without_intel(db))))
    monkeypatch.setattr("app.advisories.sync.sync_if_due", lambda db, **k: calls.append("advisories"))
    monkeypatch.setattr(scheduler, "SessionLocal", lambda: db)
    scheduler._intel_refresh(db)
    assert calls == ["refresh", ("enrich", ["CVE-2026-8101"]), "advisories"]

    # A step that fails does not stop the others.
    calls.clear()
    monkeypatch.setattr(intel_refresh, "refresh_if_due", lambda db, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    scheduler._intel_refresh(db)
    assert calls[-1] == "advisories" and calls[0][0] == "enrich"

    # Offline: nothing runs.
    calls.clear()
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    scheduler._intel_refresh(db)
    assert calls == []
    # Nothing pending: no enrichment.
    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE")
    monkeypatch.setattr(intel_refresh, "cves_without_intel", lambda db, limit=20000: [])
    assert intel_refresh.pick_up_stragglers(db) is None
