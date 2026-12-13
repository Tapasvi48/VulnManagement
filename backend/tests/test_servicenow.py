"""ServiceNow ticketing (app/integrations/servicenow.py, app/remediation/external_tickets.py,
routes/servicenow.py): record fields, state mapping, the Table API client (basic and OAuth),
settings with write-only secrets, raising a ticket and the two-way state sync.

ServiceNow is faked with httpx.MockTransport - passed to the client directly, or installed
behind httpx.Client for the route tests (the pattern of tests/test_crowdstrike.py)."""

import base64
import json
from datetime import date
from types import SimpleNamespace

import httpx
import pytest

from app.integrations import servicenow as sn
from app.models.ticket import Ticket
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import external_tickets as ext
from app.remediation import ticketing

INSTANCE = "https://acme-test.service-now.com"
SYS_ID = "0123456789abcdef0123456789abcdef"


def _ticket(**kw):
    base = dict(id="7d0c9a3e-0000-4000-8000-000000000001", ref="TKT-0007", title="Patch OpenSSL",
                priority="critical", due_date=date(2026, 12, 31), lob="Core", notes=None)
    return SimpleNamespace(**{**base, **kw})


def _group(**kw):
    base = dict(vulnerability_name="OpenSSL X", priority_bucket="critical", cve_list=["CVE-2026-0001"],
                open_host_count=3, node_type="MME", lob="Core")
    return SimpleNamespace(**{**base, **kw})


# --- pure helpers -----------------------------------------------------------------------


def test_build_ticket_fields():
    cfg = {**sn.DEFAULTS, "assignment_group": "Network Ops", "extra_fields": {"u_source": "vuln-platform"}}
    fields = sn.build_ticket_fields(_ticket(), [_group()], cfg, app_url="https://vm.example/")
    assert fields["short_description"] == "[Critical] TKT-0007 Patch OpenSSL"
    assert (fields["impact"], fields["urgency"]) == ("1", "1")
    assert fields["assignment_group"] == "Network Ops" and fields["u_source"] == "vuln-platform"
    assert fields["correlation_id"] == "7d0c9a3e-0000-4000-8000-000000000001"
    assert "[CRITICAL] OpenSSL X | MME / Core | open hosts: 3 | CVE-2026-0001" in fields["description"]
    assert "https://vm.example/remediation/tickets/7d0c9a3e-0000-4000-8000-000000000001" in fields["description"]
    assert "caller_id" not in fields  # empty settings are not sent
    low = sn.build_ticket_fields(_ticket(priority="low"), [], sn.DEFAULTS)
    assert (low["impact"], low["urgency"]) == ("3", "3")


@pytest.mark.parametrize("state, expected", [
    ({"value": "2", "display_value": "In Progress"}, "in_progress"),
    ({"value": "6", "display_value": "Resolved"}, "resolved"),
    ({"value": "3", "display_value": "On Hold"}, "waiting_vendor"),
    ({"value": "8", "display_value": "Canceled"}, None),  # unmapped: ticket left alone
    ("Closed", "resolved"),
    ("6", None),  # a bare code is ambiguous across tables
])
def test_state_mapping(state, expected):
    assert sn.snow_state_to_ticket_status(state) == expected


def test_inbound_and_outbound_overrides():
    cfg = {**sn.DEFAULTS, "table": "sn_vul_vulnerable_item",
           "inbound_state_map": {"remediated": "resolved"},
           "outbound_state_map": {"resolved": {"state": "3"}}}
    assert sn.snow_state_to_ticket_status({"value": "3", "display_value": "Remediated"},
                                          sn.inbound_map(cfg)) == "resolved"
    # Another table starts with no outbound mapping; only the configured status is written.
    assert sn.outbound_map(cfg) == {"resolved": {"state": "3"}}
    assert sn.outbound_map(sn.DEFAULTS)["waiting_vendor"] == {"state": "3", "hold_reason": "4"}


@pytest.mark.parametrize("values", [
    {"instance_url": "http://acme.service-now.com"},
    {"instance_url": "https://user:pw@acme.service-now.com"},
    {"table": "incident; drop"},
    {"auth_mode": "kerberos"},
    {"inbound_state_map": {"resolved": "done"}},
    {"outbound_state_map": {"finished": {"state": "6"}}},
])
def test_validate_settings_rejects(values):
    with pytest.raises(sn.ServiceNowError):
        sn.validate_settings(values)


# --- client -----------------------------------------------------------------------------


def _record(state_value="1", state_display="New", number="INC0010001"):
    return {"sys_id": {"value": SYS_ID, "display_value": SYS_ID},
            "number": {"value": number, "display_value": number},
            "state": {"value": state_value, "display_value": state_display}}


def test_basic_auth_create_get_update():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        expected = base64.b64encode(b"svc.vuln:pw-123456").decode()
        assert request.headers["Authorization"] == f"Basic {expected}"
        if request.method == "POST":
            return httpx.Response(201, json={"result": _record()})
        if request.method == "PATCH":
            return httpx.Response(200, json={"result": _record("2", "In Progress")})
        return httpx.Response(200, json={"result": _record("6", "Resolved")})

    with sn.ServiceNowClient(INSTANCE + "/", username="svc.vuln", password="pw-123456",
                             transport=httpx.MockTransport(handler)) as client:
        created = client.create_record({"short_description": "x"})
        assert sn.field_parts(created["number"]) == ("INC0010001", "INC0010001")
        assert client.get_record(SYS_ID)["state"]["display_value"] == "Resolved"
        assert client.update_record(SYS_ID, {"state": "2"})["state"]["value"] == "2"
        assert client.record_url(SYS_ID) == f"{INSTANCE}/incident.do?sys_id={SYS_ID}"
    post, get, patch = seen
    assert post.url.path == "/api/now/table/incident" and json.loads(post.content) == {"short_description": "x"}
    assert post.url.params["sysparm_display_value"] == "all"
    assert get.url.path == f"/api/now/table/incident/{SYS_ID}"
    assert patch.method == "PATCH" and json.loads(patch.content) == {"state": "2"}


def test_record_ids_are_validated_before_any_request():
    with sn.ServiceNowClient(INSTANCE, username="u", password="p",
                             transport=httpx.MockTransport(lambda r: pytest.fail("no request expected"))) as client:
        with pytest.raises(sn.ServiceNowError):
            client.get_record("../../sys_user")


def test_oauth_logs_in_and_retries_once_on_expiry():
    tokens = iter(["tok-1", "tok-2"])
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth_token.do":
            form = dict(x.split("=", 1) for x in request.content.decode().split("&"))
            assert form["grant_type"] == "client_credentials" and form["client_id"] == "cid"
            return httpx.Response(200, json={"access_token": next(tokens), "expires_in": 1800})
        seen.append(request.headers["Authorization"])
        if request.headers["Authorization"] == "Bearer tok-1":
            return httpx.Response(401, json={"error": {"message": "token expired"}})
        return httpx.Response(200, json={"result": [{"sys_id": SYS_ID}]})

    with sn.ServiceNowClient(INSTANCE, auth_mode="oauth", client_id="cid", client_secret="csecret",
                             transport=httpx.MockTransport(handler)) as client:
        assert "readable" in client.test_connection()
    assert seen == ["Bearer tok-1", "Bearer tok-2"]


def test_errors_are_safe_and_explain_the_role():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": {"message": "Operation against table not allowed"}})

    with sn.ServiceNowClient(INSTANCE, username="svc", password="super-secret-pw",
                             transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(sn.ServiceNowError) as exc:
            client.test_connection()
    text = str(exc.value)
    assert "HTTP 403" in text and "itil" in text and "not allowed" in text
    assert "super-secret-pw" not in text


def test_client_refuses_incomplete_or_unsafe_settings():
    with pytest.raises(sn.ServiceNowError):
        sn.ServiceNowClient("http://acme.service-now.com", username="u", password="p")
    with pytest.raises(sn.ServiceNowError):
        sn.ServiceNowClient(INSTANCE, username="u", password="")
    with pytest.raises(sn.ServiceNowError):
        sn.ServiceNowClient(INSTANCE, auth_mode="oauth", client_id="cid")


# --- reconcile (fake tracker, no network) -------------------------------------------------


class _FakeTracker:
    system = "servicenow"

    def __init__(self, marker, remote, push_result="2"):
        self.marker, self.remote, self.push_result = marker, remote, push_result
        self.pushed = []

    def fetch(self, external_id):
        return self.marker, self.remote

    def push(self, external_id, status, note=""):
        self.pushed.append(status)
        return self.push_result

    def close(self):
        pass


@pytest.fixture()
def ticket(db):
    group = VulnerabilityGroup(dedup_key="dk-sn", group_key="dk-sn::Core", node_type="MME",
                               vulnerability_name="OpenSSL X", lob="Core", max_severity="high",
                               priority_bucket="critical", risk_score=90.0)
    db.add(group)
    db.flush()
    return ticketing.create(db, [group.id], "Patch OpenSSL")


def test_sync_ticket_pushes_a_local_change_and_pulls_a_remote_one(db, ticket):
    ticket.external_system, ticket.external_id, ticket.external_status = "servicenow", SYS_ID, "1"
    ticket.status = "in_progress"
    # Remote unchanged since the last sync ("1"), local moved: push.
    fake = _FakeTracker("1", "open")
    assert ext.sync_ticket(db, ticket, fake) == "pushed"
    assert fake.pushed == ["in_progress"] and ticket.external_status == "2"
    # Remote moved to Resolved: pull through the normal workflow.
    fake = _FakeTracker("6", "resolved")
    assert ext.sync_ticket(db, ticket, fake) == "pulled"
    assert ticket.status == "resolved" and ticket.external_status == "6" and fake.pushed == []
    # Remote resolved, local verified (by rescan): aligned, nothing written.
    ticket.status = "verified"
    assert ext.sync_ticket(db, ticket, _FakeTracker("6", "resolved")) == "aligned"


# --- routes -------------------------------------------------------------------------------


class FakeServiceNow:
    def __init__(self):
        self.state = ("1", "New")
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.url.host == "acme-test.service-now.com"
        path = request.url.path
        if request.method == "GET" and path == "/api/now/table/incident":
            return httpx.Response(200, json={"result": [{"sys_id": SYS_ID}]})
        if request.method == "POST" and path == "/api/now/table/incident":
            return httpx.Response(201, json={"result": _record(*self.state)})
        if path == f"/api/now/table/incident/{SYS_ID}":
            if request.method == "PATCH":
                body = json.loads(request.content)
                if "state" in body:
                    self.state = (body["state"], {"1": "New", "2": "In Progress", "3": "On Hold",
                                                  "6": "Resolved"}[body["state"]])
            return httpx.Response(200, json={"result": _record(*self.state)})
        return httpx.Response(404, json={"error": {"message": "not found"}})


@pytest.fixture()
def fake_sn(monkeypatch):
    fake = FakeServiceNow()
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(fake.handler), **kw))
    return fake


def _configure(client, **extra):
    resp = client.put("/api/servicenow/settings", json={
        "instance_url": INSTANCE, "username": "svc.vuln", "password": "pw-abcdef7890",
        "assignment_group": "Network Ops", **extra})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_settings_never_return_secrets(client):
    body = _configure(client)
    assert body["password"] == {"configured": True, "hint": "••••7890", "source": "db"}
    assert body["client_secret"]["configured"] is False
    assert body["instance_url"] == INSTANCE and body["table"] == "incident"
    assert "pw-abcdef7890" not in client.get("/api/servicenow/settings").text
    # A save without the password keeps it; clearing removes it.
    again = client.put("/api/servicenow/settings", json={"category": "Security"}).json()
    assert again["password"]["configured"] and again["category"] == "Security"
    cleared = client.put("/api/servicenow/settings", json={"clear_password": True}).json()
    assert cleared["password"]["configured"] is False


def test_settings_reject_unsafe_url_without_storing_the_password(client):
    resp = client.put("/api/servicenow/settings", json={"instance_url": "http://acme.service-now.com",
                                                        "password": "should-not-be-saved"})
    assert resp.status_code == 400
    assert client.get("/api/servicenow/settings").json()["password"]["configured"] is False


def test_test_connection_endpoint(client, fake_sn):
    _configure(client)
    out = client.post("/api/servicenow/test").json()
    assert out["ok"] is True and "acme-test.service-now.com" in out["detail"]


def test_raise_ticket_and_two_way_sync(client, db, ticket, fake_sn):
    _configure(client)
    raised = client.post(f"/api/servicenow/tickets/{ticket.id}")
    assert raised.status_code == 200, raised.text
    body = raised.json()
    assert body["external_system"] == "servicenow" and body["external_ref"] == "INC0010001"
    assert body["external_url"] == f"{INSTANCE}/incident.do?sys_id={SYS_ID}"
    create = [r for r in fake_sn.requests if r.method == "POST"][0]
    fields = json.loads(create.content)
    assert fields["assignment_group"] == "Network Ops" and fields["correlation_id"] == str(ticket.id)
    assert "TKT-0001" in fields["short_description"]
    # Idempotent: raising again does not create a second record.
    assert client.post(f"/api/servicenow/tickets/{ticket.id}").status_code == 200
    assert len([r for r in fake_sn.requests if r.method == "POST"]) == 1

    # Someone resolves the incident in ServiceNow -> the ticket follows.
    fake_sn.state = ("6", "Resolved")
    out = client.post("/api/servicenow/sync").json()
    assert out["status"] == "complete" and out["pulled"] == 1, out
    db.expire_all()
    assert db.get(Ticket, ticket.id).status == "resolved"

    # The ticket is reopened here -> pushed to ServiceNow with a work note.
    assert client.patch(f"/api/tickets/{ticket.id}", json={"status": "in_progress"}).status_code == 200
    out = client.post("/api/servicenow/sync").json()
    assert out["pushed"] == 1, out
    patch = [r for r in fake_sn.requests if r.method == "PATCH"][-1]
    sent = json.loads(patch.content)
    assert sent["state"] == "2" and "in progress" in sent["work_notes"]
    assert fake_sn.state == ("2", "In Progress")
    assert client.get("/api/servicenow/settings").json()["linked_tickets"] == 1

    detail = client.get(f"/api/tickets/{ticket.id}").json()
    assert detail["external_system"] == "servicenow" and detail["external_status"] == "2"


def test_ticket_external_endpoint_and_create_with_system(client, db, fake_sn):
    _configure(client)
    groups = []
    for name in ("Vuln A", "Vuln B"):
        g = VulnerabilityGroup(dedup_key=f"dk-{name}", group_key=f"dk-{name}::Core", node_type="MME",
                               vulnerability_name=name, lob="Core", max_severity="high",
                               priority_bucket="high", risk_score=70.0)
        db.add(g)
        groups.append(g)
    db.flush()
    created = client.post("/api/tickets", json={"vulnerability_ids": [str(groups[0].id)],
                                                "external_system": "servicenow"})
    assert created.status_code == 201, created.text
    assert created.json()["external_system"] == "servicenow" and "external_error" not in created.json()

    plain = client.post("/api/tickets", json={"vulnerability_ids": [str(groups[1].id)]}).json()
    linked = client.post(f"/api/tickets/{plain['id']}/external", json={"system": "servicenow"})
    assert linked.status_code == 200, linked.text
    assert linked.json()["external_ref"] == "INC0010001"
    synced = client.post(f"/api/tickets/{plain['id']}/external/sync").json()
    assert synced["sync_outcome"] == "aligned" and synced["status"] == "open"
    assert client.post(f"/api/tickets/{plain['id']}/external", json={"system": "trello"}).status_code == 400
    assert client.post("/api/tickets", json={"vulnerability_ids": [str(groups[1].id)],
                                             "external_system": "trello"}).status_code == 400


def test_raise_without_configuration_is_a_400(client, ticket):
    resp = client.post(f"/api/servicenow/tickets/{ticket.id}")
    assert resp.status_code == 400 and "instance URL" in resp.json()["detail"]


def test_ticket_sync_reports_a_structured_result(client, db, fake_sn):
    """POST /api/tickets/{id}/external/sync returns sync_result {outcome, changed, from, to,
    external_status} beside the sync_outcome string (console gap 9)."""
    _configure(client)
    g = VulnerabilityGroup(dedup_key="dk-sync", group_key="dk-sync::Core", node_type="MME",
                           vulnerability_name="Sync me", lob="Core", max_severity="high",
                           priority_bucket="high", risk_score=70.0)
    db.add(g)
    db.flush()
    ticket = client.post("/api/tickets", json={"vulnerability_ids": [str(g.id)],
                                               "external_system": "servicenow"}).json()
    fake_sn.state = ("6", "Resolved")
    out = client.post(f"/api/tickets/{ticket['id']}/external/sync").json()
    assert out["sync_outcome"] == "pulled"
    assert out["sync_result"] == {"outcome": "pulled", "changed": True, "from": "open", "to": "resolved",
                                  "external_status": "6"}
    again = client.post(f"/api/tickets/{ticket['id']}/external/sync").json()
    assert again["sync_result"]["changed"] is False and again["sync_result"]["from"] == "resolved"
