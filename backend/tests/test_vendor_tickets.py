"""A case split into tickets per responsible party: one per partner organization (OEM / MSP)
for the nodes it maintains, one internal ticket (LOB owner) for the rest; idempotent re-run
that adds only new work; the ownership-rule fallback; LOB scope; vendor buckets; the case
status rolling up from its tickets; the partner portal listing only the vendor's own nodes;
the inventory filling oem / support_org."""

from __future__ import annotations

import uuid

from app.models.host_asset import HostAsset
from app.models.host_scan import VulnHostState
from app.models.line_of_business import LineOfBusiness
from app.models.ticket import Ticket, TicketHost
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import cases as svc
from app.remediation import ticketing


def lob(db, name, owner=None):
    row = LineOfBusiness(name=name, owner_email=owner)
    db.add(row)
    db.flush()
    return row


def host(db, name, *, lob_name="Core", oem=None, support_org=None, node_type="MME", ip="10.0.0.1"):
    # Same IP on purpose: identity is LOB + name, never the IP.
    h = HostAsset(host_key=f"{lob_name}|{name}", host_fqdn=f"{name}.example", host_ip=ip, lob=lob_name,
                  node_type=node_type, oem=oem, support_org=support_org, identifiers={}, custom_fields={})
    db.add(h)
    db.flush()
    return h


def vuln(db, name, *, lob_name="Core", cves=("CVE-2026-7001",), product="PHP", bucket="critical"):
    g = VulnerabilityGroup(dedup_key=f"dk-{name}", group_key=f"dk-{name}::{lob_name}", node_type="MME",
                           vulnerability_name=name, lob=lob_name, max_severity="critical", priority_bucket=bucket,
                           risk_score=90.0, cve_list=list(cves), software_product=product, oem_vendor="PHP Group",
                           open_host_count=0)
    db.add(g)
    db.flush()
    return g


def open_on(db, group, *hosts, status="open"):
    for h in hosts:
        db.add(VulnHostState(lob=group.lob, group_key=group.group_key, host_asset_id=h.id, status=status))
    group.open_host_count = (group.open_host_count or 0) + (len(hosts) if status == "open" else 0)
    db.flush()


def estate(db):
    lob(db, "Core", owner="core-owner@example.test")
    lob(db, "RAN", owner="ran-owner@example.test")
    hosts = {
        "mme1": host(db, "mme1", support_org="Ericsson (OEM)"),
        "mme2": host(db, "mme2", oem="Ericsson AB"),          # rule: OEM contains Ericsson
        "hss1": host(db, "hss1", oem="Nokia", node_type="HSS"),  # rule: node type HSS -> Nokia
        "web1": host(db, "web1", oem="Dell", node_type="Web"),   # nobody: internal
    }
    php = vuln(db, "PHP CGI argument injection")
    open_on(db, php, *hosts.values())
    return hosts, php


def rules(client):
    r = client.put("/api/cases/ownership-rules", json={"rules": [
        {"field": "oem", "value": "Ericsson", "organization": "Ericsson (OEM)"},
        {"field": "node_type", "value": "hss", "organization": "Nokia (OEM)"},
    ]})
    assert r.status_code == 200, r.text
    return r.json()


def test_ownership_rules_validation(client, db):
    assert client.get("/api/cases/ownership-rules").json()["rules"] == []
    assert client.put("/api/cases/ownership-rules", json={"rules": [{"field": "ip", "value": "10.0.0.1",
                                                                     "organization": "X"}]}).status_code == 422
    assert client.put("/api/cases/ownership-rules", json={"rules": [{"field": "oem", "value": "x",
                                                                     "organization": "internal"}]}).status_code == 422
    out = rules(client)
    assert [r["organization"] for r in out["rules"]] == ["Ericsson (OEM)", "Nokia (OEM)"]


def test_split_creates_one_ticket_per_party_and_is_idempotent(client, db):
    hosts, php = estate(db)
    rules(client)
    case = client.post("/api/cases", json={"vulnerability_ids": [str(php.id)], "title": "PHP CVE-2026-7001"}).json()

    preview = client.get(f"/api/cases/{case['id']}/split-tickets").json()
    parties = {p["party"]: p for p in preview["parties"]}
    assert set(parties) == {"Ericsson (OEM)", "Nokia (OEM)", "internal"}
    assert parties["Ericsson (OEM)"]["assets"] == 2 and parties["Ericsson (OEM)"]["vulnerabilities"] == 1
    assert parties["internal"]["assignee"] == "core-owner@example.test" and parties["internal"]["organization"] is None
    assert all(p["action"] == "create" for p in preview["parties"]) and preview["to_create"] == 3

    done = client.post(f"/api/cases/{case['id']}/split-tickets", json={}).json()
    assert len(done["created"]) == 3 and done["updated"] == []
    detail = done["case"]
    assert detail["status"] == "in_progress" and detail["tickets"] == 3
    by_party = {t["party"]: t for t in detail["ticket_items"]}
    eri = db.get(Ticket, uuid.UUID(by_party["Ericsson (OEM)"]["id"]))
    assert eri.organization == "Ericsson (OEM)" and eri.lob == "Core"
    covered = {h for (h,) in db.query(TicketHost.host_asset_id).filter(TicketHost.ticket_id == eri.id)}
    assert covered == {hosts["mme1"].id, hosts["mme2"].id}
    assert by_party["Ericsson (OEM)"]["hosts_open"] == 2 and by_party["Ericsson (OEM)"]["total"] == 2
    internal = db.get(Ticket, uuid.UUID(by_party["internal"]["id"]))
    assert internal.assignee == "core-owner@example.test" and internal.organization is None

    # Re-run: nothing new, nothing created.
    again = client.post(f"/api/cases/{case['id']}/split-tickets", json={}).json()
    assert again["created"] == [] and again["updated"] == []
    assert all(p["action"] == "none" for p in client.get(f"/api/cases/{case['id']}/split-tickets").json()["parties"])

    # A new vulnerability on an Ericsson node joins the open Ericsson ticket; no new ticket.
    php2 = vuln(db, "PHP heap overflow", cves=("CVE-2026-7002",))
    open_on(db, php2, hosts["mme2"])
    client.post(f"/api/cases/{case['id']}/vulnerabilities", json={"ids": [str(php2.id)]})
    plan = {p["party"]: p for p in client.get(f"/api/cases/{case['id']}/split-tickets").json()["parties"]}
    assert plan["Ericsson (OEM)"]["action"] == "add" and plan["Ericsson (OEM)"]["new_vulnerabilities"] == 1
    third = client.post(f"/api/cases/{case['id']}/split-tickets", json={}).json()
    assert third["created"] == [] and [u["party"] for u in third["updated"]] == ["Ericsson (OEM)"]
    assert len(ticketing.linked_groups(db, eri)) == 2
    assert db.query(Ticket).count() == 3


def test_split_without_rules_is_internal_and_per_lob(client, db):
    lob(db, "Core", owner="core-owner@example.test")
    lob(db, "RAN", owner="ran-owner@example.test")
    a = host(db, "a1")
    b = host(db, "b1", lob_name="RAN")
    core = vuln(db, "OpenSSH regreSSHion", cves=("CVE-2024-6387",), product="OpenSSH")
    ran = vuln(db, "OpenSSH regreSSHion", lob_name="RAN", cves=("CVE-2024-6387",), product="OpenSSH")
    ran.group_key = "dk-ran::RAN"
    open_on(db, core, a)
    open_on(db, ran, b)
    case = svc.create(db, vulnerability_ids=[core.id, ran.id], title="regreSSHion")
    plan = svc.public_plan(svc.split_plan(db, case))
    assert [(p["party"], p["lob"], p["assignee"]) for p in plan] == [
        ("internal", "Core", "core-owner@example.test"), ("internal", "RAN", "ran-owner@example.test")]
    out = svc.split_tickets(db, case)
    assert len(out["created"]) == 2
    # A case with nothing open has nothing to split.
    empty = svc.create(db, cve_ids=["CVE-2026-0404"], title="Not found yet")
    r = client.post(f"/api/cases/{empty.id}/split-tickets", json={})
    assert r.status_code == 422 and "nothing to split" in r.json()["detail"]


def test_split_respects_lob_scope(client, db):
    from app import auth
    from app.models.user import User

    lob(db, "Core", owner="core-owner@example.test")
    lob(db, "RAN", owner="ran-owner@example.test")
    a = host(db, "a1", support_org="Nokia (OEM)")
    b = host(db, "b1", lob_name="RAN", support_org="Nokia (OEM)")
    core = vuln(db, "Junos RCE", cves=("CVE-2026-1300",), product="Junos")
    ran = vuln(db, "Junos RCE", lob_name="RAN", cves=("CVE-2026-1300",), product="Junos")
    ran.group_key = "dk-junos::RAN"
    open_on(db, core, a)
    open_on(db, ran, b)
    estate_case = svc.create(db, vulnerability_ids=[core.id, ran.id], title="Junos estate")
    core_case = svc.create(db, vulnerability_ids=[core.id], title="Junos core", lob="Core")
    svc.split_tickets(db, estate_case)
    core_ticket = svc.split_tickets(db, core_case, parties=["nokia (oem)"])["created"][0]["ref"]
    user = User(id=uuid.uuid4(), email="core@example.test", name="Core analyst", role="analyst", lob_scope=["Core"])
    token = auth.current_user.set(user)
    try:
        # The estate-wide case is not theirs; their own LOB's case is.
        assert client.get(f"/api/cases/{estate_case.id}/split-tickets").status_code == 404
        plan = client.get(f"/api/cases/{core_case.id}/split-tickets").json()["parties"]
        assert [(p["party"], p["lob"], p["action"]) for p in plan] == [("Nokia (OEM)", "Core", "none")]
        # Vendor buckets show only cases and tickets of their LOB (not the estate-wide case's).
        buckets = client.get("/api/cases/by-vendor").json()["items"]
        assert [(b["organization"], [i["ticket"]["ref"] for i in b["items"]]) for b in buckets] == [
            ("Nokia (OEM)", [core_ticket])]
    finally:
        auth.current_user.reset(token)


def test_by_vendor_buckets(client, db):
    hosts, php = estate(db)
    rules(client)
    c1 = svc.create(db, vulnerability_ids=[php.id], title="PHP")
    svc.split_tickets(db, c1)
    ssh = vuln(db, "OpenSSH", cves=("CVE-2024-6387",), product="OpenSSH")
    open_on(db, ssh, hosts["mme1"], hosts["web1"])
    c2 = svc.create(db, vulnerability_ids=[ssh.id], title="OpenSSH")
    svc.split_tickets(db, c2)

    out = client.get("/api/cases/by-vendor").json()
    names = [b["organization"] for b in out["items"]]
    assert names[0] == "Ericsson (OEM)" and "internal" not in names and "Nokia (OEM)" in names
    eri = out["items"][0]
    assert eri["cases"] == 2 and eri["open_tickets"] == 2 and eri["vulnerabilities_open"] == 2
    assert {i["case"]["title"] for i in eri["items"]} == {"PHP", "OpenSSH"}
    assert all(i["ticket"]["total"] >= 1 and i["ticket"]["fixed"] == 0 for i in eri["items"])
    with_internal = client.get("/api/cases/by-vendor", params={"include_internal": "true"}).json()["items"]
    assert with_internal[-1]["organization"] == "internal" and with_internal[-1]["kind"] == "internal"


def test_case_status_rolls_up_from_tickets(client, db):
    hosts, php = estate(db)
    rules(client)
    case = svc.create(db, vulnerability_ids=[php.id], title="PHP")
    svc.split_tickets(db, case)
    tickets = [db.get(Ticket, uuid.UUID(t["id"])) for t in client.get(f"/api/cases/{case.id}").json()["ticket_items"]]
    assert case.status == "in_progress"

    # Every party says done -> awaiting verification.
    for t in tickets:
        r = client.patch(f"/api/tickets/{t.id}", json={"status": "resolved"})
        assert r.status_code == 200, r.text
    assert client.get(f"/api/cases/{case.id}").json()["status"] == "awaiting_verification"

    # A vendor reopens its ticket -> the case is back in progress.
    client.patch(f"/api/tickets/{tickets[0].id}", json={"status": "in_progress"})
    assert client.get(f"/api/cases/{case.id}").json()["status"] == "in_progress"
    client.patch(f"/api/tickets/{tickets[0].id}", json={"status": "resolved"})

    # A rescan closes the Ericsson nodes only: that ticket alone is verified.
    eri = next(t for t in tickets if t.organization == "Ericsson (OEM)")
    for h in (hosts["mme1"], hosts["mme2"]):
        db.query(VulnHostState).filter(VulnHostState.host_asset_id == h.id).update({"status": "fixed"})
    db.flush()
    ticketing.refresh_verification(db)
    db.refresh(eri)
    assert eri.status == "verified"
    assert {t.status for t in tickets if t.id != eri.id} == {"resolved"}
    assert client.get(f"/api/cases/{case.id}").json()["status"] == "awaiting_verification"
    progress = {t["party"]: (t["fixed"], t["total"]) for t in client.get(f"/api/cases/{case.id}").json()["ticket_items"]}
    assert progress["Ericsson (OEM)"] == (2, 2) and progress["internal"] == (0, 1)

    # The rest of the estate is fixed: every ticket verified -> the case resolves.
    db.query(VulnHostState).update({"status": "fixed"})
    db.flush()
    ticketing.refresh_verification(db)
    detail = client.get(f"/api/cases/{case.id}").json()
    assert detail["status"] == "resolved" and detail["closure_reason"] == "patched"
    assert any(e["kind"] == "status" and "verified" in e["detail"] for e in detail["events"])

    # A rescan finds it again on an internal node: ticket reopened, case back in progress.
    db.query(VulnHostState).filter(VulnHostState.host_asset_id == hosts["web1"].id).update({"status": "open"})
    db.flush()
    ticketing.refresh_verification(db)
    assert client.get(f"/api/cases/{case.id}").json()["status"] == "in_progress"


def test_portal_lists_only_the_vendors_nodes(client, db):
    from app import auth
    from app.models.user import User

    hosts, php = estate(db)
    rules(client)
    case = svc.create(db, vulnerability_ids=[php.id], title="PHP")
    svc.split_tickets(db, case)
    user = User(id=uuid.uuid4(), email="psirt@ericsson.test", name="Ericsson", role="oem", organization="Ericsson (OEM)")
    token = auth.current_user.set(user)
    try:
        mine = client.get("/api/portal/tickets").json()["items"]
        assert len(mine) == 1 and mine[0]["hosts_open"] == 2
        detail = client.get(f"/api/portal/tickets/{mine[0]['id']}").json()
        assert sorted(detail["vulnerability_items"][0]["hosts"]) == ["mme1.example", "mme2.example"]
    finally:
        auth.current_user.reset(token)


def test_inventory_fills_oem_and_support_org(db):
    from app.ingestion.inventory_matcher import _apply_fields
    from app.remediation.ownership import party_for

    h = host(db, "x1")
    _apply_fields(h, {"hardware_make_oem": "Nokia", "msp": "Accenture (MSP)", "node_type": "HSS"}, "Core")
    assert (h.oem, h.support_org, h.node_type) == ("Nokia", "Accenture (MSP)", "HSS")
    assert h.custom_fields["msp"] == "Accenture (MSP)"
    _apply_fields(h, {"support_org": "Nokia (OEM)", "oem": "Nokia Solutions"}, "Core")
    assert (h.oem, h.support_org) == ("Nokia Solutions", "Nokia (OEM)")
    assert party_for(h, []) == "Nokia (OEM)"
    h.support_org = None
    assert party_for(h, []) == "internal"
    assert party_for(h, [{"field": "oem", "value": "nokia", "organization": "Nokia (OEM)", "lob": "RAN"}]) == "internal"
    assert party_for(h, [{"field": "oem", "value": "nokia", "organization": "Nokia (OEM)", "lob": None}]) == "Nokia (OEM)"


def test_host_api_exposes_ownership(client, db):
    h = host(db, "api1", oem="Ericsson")
    out = client.get(f"/api/hosts/{h.id}").json()
    assert out["oem"] == "Ericsson" and out["support_org"] is None and out["responsible_party"] == "internal"
    client.patch(f"/api/hosts/{h.id}", json={"support_org": "Ericsson (OEM)"})
    assert client.get(f"/api/hosts/{h.id}").json()["responsible_party"] == "Ericsson (OEM)"
    fields = client.get("/api/inventory/target-fields").json()
    assert {"oem", "support_org"} <= {f["key"] for f in fields["asset_fields"]}


def test_ticket_lists_carry_case_and_party(client, db):
    hosts, php = estate(db)
    rules(client)
    case = client.post("/api/cases", json={"vulnerability_ids": [str(php.id)], "title": "PHP"}).json()
    client.post(f"/api/cases/{case['id']}/split-tickets", json={})
    items = client.get("/api/tickets", params={"limit": 50}).json()["items"]
    assert {(t["case_ref"], t["party"]) for t in items} == {(case["ref"], "Ericsson (OEM)"), (case["ref"], "Nokia (OEM)"),
                                                            (case["ref"], "internal")}
    one = next(t for t in items if t["party"] == "Nokia (OEM)")
    assert client.get(f"/api/tickets/{one['id']}").json()["case_ref"] == case["ref"]
