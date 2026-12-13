"""Backend answers to the console's "Gaps found by the console" list
(docs/backend-integration-notes.md) and the bugs found while auditing the live API:
host ids on list rows, analyst tags, per-vulnerability pending exceptions, ticket delete /
priority / partner organization, LOB owner fields, LOB scope on findings and inventory, and the
remediation aging dashboard's query count."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import event

from app import auth
from app.models.host_asset import HostAsset
from app.models.host_scan import VulnHostState
from app.models.line_of_business import LineOfBusiness
from app.models.user import User
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance

PW = "Sufficient-Pass-123"


def _group(db, name, lob="Core", score=50.0, bucket="medium", **kw):
    g = VulnerabilityGroup(
        dedup_key=f"{name}|{lob}", group_key=f"{name}|{lob}::{lob}", node_type="HSS", vulnerability_name=name,
        lob=lob, max_severity="high", risk_score=score, priority_bucket=bucket, priority_source="weighted_score",
        **kw)
    db.add(g)
    db.flush()
    return g


def _host(db, name, lob="Core", ip="10.0.0.1"):
    h = HostAsset(host_key=f"{lob}|{name}", host_ip=ip, host_fqdn=f"{name}.example", lob=lob)
    db.add(h)
    db.flush()
    return h


def _login(client, email):
    token = client.post("/api/auth/login", json={"email": email, "password": PW}).json()["token"]
    return {"Authorization": f"Bearer {token}"}


# --- gap 1: host ids on list rows --------------------------------------------------------------

def test_list_rows_carry_host_ids_and_open_host_ids(client, db):
    g = _group(db, "Two hosts", score=70, bucket="high")
    open_h, fixed_h = _host(db, "a", ip="10.0.0.1"), _host(db, "b", ip="10.0.0.2")
    from app.models.finding import NormalizedFinding, RawFinding
    from app.models.scan_import import ScanImport

    scan = ScanImport(filename="s.nessus", file_format="nessus_xml", storage_path="/dev/null", status="complete")
    db.add(scan)
    db.flush()
    for h in (open_h, fixed_h):
        raw = RawFinding(scan_import_id=scan.id, host_asset_id=h.id, plugin_id="1", plugin_name="Two hosts",
                         severity=3, cve_list=[], raw_row={})
        db.add(raw)
        db.flush()
        nf = NormalizedFinding(raw_finding_id=raw.id, vulnerability_name="Two hosts", normalized_severity="high")
        db.add(nf)
        db.flush()
        db.add(VulnerabilityGroupInstance(vulnerability_group_id=g.id, normalized_finding_id=nf.id,
                                          host_asset_id=h.id))
    db.add_all([
        VulnHostState(group_key=g.group_key, host_asset_id=open_h.id, lob="Core", status="open"),
        VulnHostState(group_key=g.group_key, host_asset_id=fixed_h.id, lob="Core", status="fixed"),
    ])
    db.flush()
    row = client.get("/api/vulnerabilities").json()["items"][0]
    assert set(row["host_ids"]) == {str(open_h.id), str(fixed_h.id)}
    assert row["open_host_ids"] == [str(open_h.id)]
    full = client.get("/api/vulnerabilities", params={"breakdown": "full"}).json()["items"][0]
    assert "score_breakdown" in full


# --- gap 5: analyst tags, notes ----------------------------------------------------------------

def test_patch_tags_keeps_system_tags_and_logs_the_change(client, db):
    g = _group(db, "Tag me", tags=["KEV"])
    r = client.patch(f"/api/vulnerabilities/{g.id}", json={"tags": [" vendor-ack ", "q1", "q1"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["user_tags"] == ["vendor-ack", "q1"] and body["tags"] == ["KEV", "vendor-ack", "q1"]
    body = client.patch(f"/api/vulnerabilities/{g.id}", json={"tags": ["q2"]}).json()
    assert body["tags"] == ["KEV", "q2"] and body["user_tags"] == ["q2"]
    assert client.patch(f"/api/vulnerabilities/{g.id}", json={"tags": [f"t{i}" for i in range(51)]}).status_code == 422
    # Notes go on the event log through the tracking endpoint.
    client.patch(f"/api/vulnerabilities/{g.id}/tracking", json={"note": "Vendor confirms fix in 23.4"})
    events = client.get(f"/api/vulnerabilities/{g.id}/tracking").json()["events"]
    assert {(e["kind"], e["detail"]) for e in events} >= {("note", "Vendor confirms fix in 23.4"),
                                                         ("tags", "Tags: q2")}


# --- gap 2: pending exception scoped to exact vulnerabilities ------------------------------------

def test_pending_exception_by_vulnerability_ids_covers_only_those_and_is_not_in_force(client, db):
    target = _group(db, "Target", score=70, bucket="high", cve_list=["CVE-2024-0001"])
    sibling = _group(db, "Sibling", score=70, bucket="high", cve_list=["CVE-2024-0001"])
    expires = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    r = client.put("/api/exceptions", json={"reference": "SOD-REQ-1", "status": "pending",
                                            "vulnerability_ids": [str(target.id)], "expires_at": expires})
    assert r.status_code == 200, r.text
    assert r.json()["scope"] == {"group_keys": [target.group_key]} and r.json()["in_force"] is False
    assert client.get("/api/vulnerabilities/counts").json()["excepted"] == 0  # pending: not in force
    r = client.put("/api/exceptions", json={"reference": "SOD-REQ-1", "status": "approved", "expires_at": expires})
    assert r.status_code == 200 and r.json()["scope"] == {"group_keys": [target.group_key]}
    assert r.json()["covered_vulnerabilities"] == 1
    db.expire_all()
    assert client.get(f"/api/vulnerabilities/{target.id}").json()["exception_ref"] == "SOD-REQ-1"
    assert client.get(f"/api/vulnerabilities/{sibling.id}").json()["exception_ref"] is None
    missing = client.put("/api/exceptions", json={"reference": "SOD-REQ-2", "vulnerability_ids": [str(uuid.uuid4())]})
    assert missing.status_code == 404


# --- gaps 3 and 4: ticket delete, priority, partner organization ----------------------------------

def test_ticket_priority_override_and_delete(client, db):
    g = _group(db, "Ticketed", score=70, bucket="high")
    t = client.post("/api/tickets", json={"vulnerability_ids": [str(g.id)], "title": "T"}).json()
    assert t["priority"] == "high"
    assert client.patch(f"/api/tickets/{t['id']}", json={"priority": "Critical"}).json()["priority"] == "critical"
    assert client.patch(f"/api/tickets/{t['id']}", json={"priority": "urgent"}).status_code == 422
    assert client.delete(f"/api/tickets/{t['id']}").status_code == 204
    assert client.get(f"/api/tickets/{t['id']}").status_code == 404
    assert client.get(f"/api/vulnerabilities/{g.id}").status_code == 200  # the vulnerability stays


def test_ticket_delete_is_admin_only(client, db, monkeypatch):
    monkeypatch.delenv("AUTH_DISABLED", raising=False)
    g = _group(db, "Keep ticket")
    db.add_all([User(email="admin@x.local", name="A", role="admin", password_hash=auth.hash_password(PW)),
                User(email="an@x.local", name="B", role="analyst", password_hash=auth.hash_password(PW))])
    db.flush()
    admin, analyst = _login(client, "admin@x.local"), _login(client, "an@x.local")
    t = client.post("/api/tickets", json={"vulnerability_ids": [str(g.id)]}, headers=analyst).json()
    assert client.delete(f"/api/tickets/{t['id']}", headers=analyst).status_code == 403
    assert client.delete(f"/api/tickets/{t['id']}", headers=admin).status_code == 204


def test_ticket_organization_shares_it_on_the_partner_portal(client, db, monkeypatch):
    monkeypatch.delenv("AUTH_DISABLED", raising=False)
    g1, g2, g3 = _group(db, "Shared"), _group(db, "Legacy"), _group(db, "Internal")
    db.add_all([User(email="admin@x.local", name="A", role="admin", password_hash=auth.hash_password(PW)),
                User(email="p@oem.example", name="P", role="oem", organization="Nokia",
                     password_hash=auth.hash_password(PW))])
    db.flush()
    admin, partner = _login(client, "admin@x.local"), _login(client, "p@oem.example")
    shared = client.post("/api/tickets", json={"vulnerability_ids": [str(g1.id)], "assignee": "Core Ops",
                                               "organization": "Nokia"}, headers=admin).json()
    assert shared["organization"] == "Nokia" and shared["assignee"] == "Core Ops"
    legacy = client.post("/api/tickets", json={"vulnerability_ids": [str(g2.id)], "assignee": "nokia"},
                         headers=admin).json()  # shared the old way: assignee = organization name
    internal = client.post("/api/tickets", json={"vulnerability_ids": [str(g3.id)], "assignee": "Core Ops"},
                           headers=admin).json()

    mine = client.get("/api/portal/tickets", headers=partner).json()
    assert {t["id"] for t in mine["items"]} == {shared["id"], legacy["id"]}
    assert client.get(f"/api/portal/tickets/{internal['id']}", headers=partner).status_code == 404
    assert client.get(f"/api/portal/tickets/{shared['id']}", headers=partner).status_code == 200

    # Stop sharing: the partner loses it, and the change is on the ticket's history.
    r = client.patch(f"/api/tickets/{shared['id']}", json={"organization": ""}, headers=admin)
    assert r.status_code == 200 and r.json()["organization"] is None
    assert any(e["kind"] == "shared" for e in r.json()["events"])
    assert client.get(f"/api/portal/tickets/{shared['id']}", headers=partner).status_code == 404


# --- gap 6: LOB owner and Tenable repository -------------------------------------------------------

def test_lob_owner_email_and_tenable_repository_round_trip(client, db):
    r = client.post("/api/lobs", json={"name": "Radio", "owner_email": " ran-lead@op.example ",
                                       "tenable_repository": "RAN-Repo"})
    assert r.status_code == 201, r.text
    lob = r.json()
    assert lob["owner_email"] == "ran-lead@op.example" and lob["tenable_repository"] == "RAN-Repo"
    r = client.patch(f"/api/lobs/{lob['id']}", json={"owner_email": "new-lead@op.example"})
    assert r.json()["owner_email"] == "new-lead@op.example" and r.json()["tenable_repository"] == "RAN-Repo"
    assert any(x["owner_email"] == "new-lead@op.example" for x in client.get("/api/lobs").json())


# --- LOB scope: raw findings and inventory imports (leaked to scoped users before) -----------------

def test_lob_scope_covers_raw_findings_and_inventory_imports(client, db, monkeypatch):
    from app.models.finding import NormalizedFinding, RawFinding
    from app.models.inventory_import import InventoryImport
    from app.models.scan_import import ScanImport

    monkeypatch.delenv("AUTH_DISABLED", raising=False)
    core, it = LineOfBusiness(name="Core"), LineOfBusiness(name="IT")
    db.add_all([core, it])
    db.flush()
    for lob, name in ((core, "core-finding"), (it, "it-finding")):
        scan = ScanImport(lob_id=lob.id, filename=f"{name}.nessus", file_format="nessus_xml",
                          storage_path="/dev/null", status="complete")
        db.add(scan)
        db.flush()
        raw = RawFinding(scan_import_id=scan.id, host_ip="10.0.0.9", plugin_id="1", plugin_name=name,
                         severity=3, cve_list=[], raw_row={})
        db.add(raw)
        db.flush()
        db.add(NormalizedFinding(raw_finding_id=raw.id, vulnerability_name=name, normalized_severity="high"))
        db.add(InventoryImport(lob_id=lob.id, filename=f"{name}.csv", file_format="csv",
                               storage_path="/dev/null", status="complete"))
    db.add_all([User(email="admin@x.local", name="A", role="admin", password_hash=auth.hash_password(PW)),
                User(email="core@x.local", name="C", role="analyst", lob_scope=["Core"],
                     password_hash=auth.hash_password(PW))])
    db.flush()
    scoped, admin = _login(client, "core@x.local"), _login(client, "admin@x.local")

    names = [f["vulnerability_name"] for f in client.get("/api/findings", headers=scoped).json()["items"]]
    assert names == ["core-finding"]
    assert client.get("/api/findings", headers=admin).json()["total"] == 2
    assert client.get(f"/api/lobs/{it.id}/inventory", headers=scoped).json() == []
    assert len(client.get(f"/api/lobs/{core.id}/inventory", headers=scoped).json()) == 1
    other = db.query(InventoryImport).filter(InventoryImport.lob_id == it.id).one()
    assert client.get(f"/api/inventory/{other.id}", headers=scoped).status_code == 404
    assert client.get(f"/api/inventory/{other.id}", headers=admin).status_code == 200


# --- remediation aging dashboard: one query for the linked vulnerabilities --------------------------

def test_aging_dashboard_does_not_query_once_per_ticket(client, db):
    from app.models.contact import Contact
    from app.models.remediation import RemediationTicket

    c = Contact(name="Al", email="al@vendor.example")
    db.add(c)
    db.flush()
    for i in range(30):
        g = _group(db, f"Aging {i}", bucket="high")
        db.add(RemediationTicket(vulnerability_group_id=g.id, contact_id=c.id,
                                 first_sent_at=datetime.now(timezone.utc) - timedelta(days=i)))
    db.flush()
    statements = []
    engine = db.get_bind().engine

    def count(*_a, **_k):
        statements.append(1)

    event.listen(engine, "before_cursor_execute", count)
    try:
        body = client.get("/api/dashboard/aging").json()
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert len(body["tickets"]) == 30 and body["buckets"]["overdue"] > 0
    assert len(statements) < 15, len(statements)


# --- many vulnerabilities' details in one request (the console's first load) ---------------------

def _with_findings(db, g, hosts, port="443", output="evidence"):
    from app.models.finding import NormalizedFinding, RawFinding
    from app.models.scan_import import ScanImport

    scan = ScanImport(filename=f"{g.vulnerability_name}.nessus", file_format="nessus_xml",
                      storage_path="/dev/null", status="complete")
    db.add(scan)
    db.flush()
    for h in hosts:
        raw = RawFinding(scan_import_id=scan.id, host_asset_id=h.id, plugin_id="1001", plugin_name=g.vulnerability_name,
                         severity=3, cve_list=[], plugin_output=output, description=f"{g.vulnerability_name} text",
                         raw_row={"port": port, "protocol": "tcp"})
        db.add(raw)
        db.flush()
        nf = NormalizedFinding(raw_finding_id=raw.id, vulnerability_name=g.vulnerability_name, normalized_severity="high")
        db.add(nf)
        db.flush()
        db.add(VulnerabilityGroupInstance(vulnerability_group_id=g.id, normalized_finding_id=nf.id, host_asset_id=h.id))
        db.add(VulnHostState(group_key=g.group_key, host_asset_id=h.id, lob=g.lob, status="open"))
    db.flush()


def test_bulk_details_match_the_detail_endpoint_with_a_fixed_query_count(client, db, monkeypatch):
    groups = []
    for i in range(12):
        g = _group(db, f"Bulk {i}", score=40 + i)
        _with_findings(db, g, [_host(db, f"b{i}a", ip="10.9.0.1"), _host(db, f"b{i}b", ip="10.9.0.1")])
        groups.append(g)
    ids = [str(g.id) for g in groups]

    statements = []
    engine = db.get_bind().engine

    def count(*_a, **_k):
        statements.append(1)

    def run(n):
        statements.clear()
        event.listen(engine, "before_cursor_execute", count)
        try:
            r = client.post("/api/vulnerabilities/details", json={"ids": ids[:n]})
        finally:
            event.remove(engine, "before_cursor_execute", count)
        assert r.status_code == 200, r.text
        return r.json()["items"], len(statements)

    few, q_few = run(2)
    items, q_all = run(12)
    assert len(few) == 2 and q_all == q_few, (q_few, q_all)  # no per-row queries

    # Request order, same payload as GET /{id} (hosts, occurrences, full breakdown), minus the evidence text.
    assert [x["id"] for x in items] == ids
    for item in items:
        one = client.get(f"/api/vulnerabilities/{item['id']}").json()
        assert {h["id"] for h in item["hosts"]} == {h["id"] for h in one["hosts"]} and len(item["hosts"]) == 2
        strip = lambda occ: [{k: v for k, v in o.items() if k != "plugin_output"} for o in occ]  # noqa: E731
        assert strip(item["occurrences"]) == strip(one["occurrences"]) and len(item["occurrences"]) == 2
        assert all(o["plugin_output"] is None for o in item["occurrences"])
        assert all(o["plugin_output"] == "evidence" for o in one["occurrences"])
        assert item["details"]["description"] == one["details"]["description"]
        assert item["score_breakdown"] == one["score_breakdown"]
    # Two hosts sharing one IP stay two hosts.
    assert len({o["host_id"] for o in items[0]["occurrences"]}) == 2
    with_output = client.post("/api/vulnerabilities/details", json={"ids": ids[:1], "plugin_output": True}).json()
    assert with_output["items"][0]["occurrences"][0]["plugin_output"] == "evidence"

    # Unknown ids are skipped; more than 500 ids is refused.
    r = client.post("/api/vulnerabilities/details", json={"ids": [str(uuid.uuid4()), ids[0]]})
    assert [x["id"] for x in r.json()["items"]] == [ids[0]]
    assert client.post("/api/vulnerabilities/details", json={"ids": [str(uuid.uuid4()) for _ in range(501)]}).status_code == 422

    # A LOB-scoped user gets only their LOB's rows.
    monkeypatch.delenv("AUTH_DISABLED", raising=False)
    other = _group(db, "Other LOB", lob="IT")
    db.add(User(email="core2@x.local", name="C", role="analyst", lob_scope=["Core"], password_hash=auth.hash_password(PW)))
    db.flush()
    scoped = _login(client, "core2@x.local")
    got = client.post("/api/vulnerabilities/details", json={"ids": [str(other.id), ids[0]]}, headers=scoped).json()
    assert [x["id"] for x in got["items"]] == [ids[0]]
