"""Microsoft Teams notifications (app/notifications/teams.py, routes/teams.py): the Adaptive
Card body, webhook URL validation, delivery results, the event switches, the hooks in the
ticket workflow and the KEV / critical watch. Teams is faked with httpx.MockTransport;
teams._dispatch is replaced so a delivery runs on the test's own thread."""

import json

import httpx
import pytest

from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications import teams
from app.settings_store import set_secret

WEBHOOK = "https://prod-00.westeurope.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=TESTSIG"


# --- pure -----------------------------------------------------------------------------------


def test_build_card_envelope():
    msg = teams.build_card("TKT-0001 is now Resolved", "done", facts=[("Ticket", "TKT-0001"), ("Empty", "")],
                           items=[f"row {i}" for i in range(15)], link="https://vm.example/x", color="Good")
    assert msg["type"] == "message"
    att = msg["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = att["content"]
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.4"
    assert card["body"][0]["text"] == "TKT-0001 is now Resolved" and card["body"][0]["color"] == "Good"
    facts = card["body"][2]["facts"]
    assert facts == [{"title": "Ticket", "value": "TKT-0001"}]  # empty facts are dropped
    assert len([b for b in card["body"] if b.get("text", "").startswith("• ")]) == 10
    assert card["actions"] == [{"type": "Action.OpenUrl", "title": "Open in the platform", "url": "https://vm.example/x"}]


@pytest.mark.parametrize("url", [
    WEBHOOK,
    "https://prod-00.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=X",
    "https://contoso.webhook.office.com/webhookb2/abc@def/IncomingWebhook/123/456",
    "https://default123.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc",
])
def test_webhook_url_accepted(url):
    assert teams.validate_webhook_url(url)


@pytest.mark.parametrize("url", [
    "http://prod-00.westeurope.logic.azure.com/workflows/abc",  # not https
    "https://evil.example/webhook",                             # not a Microsoft webhook host
    "https://logic.azure.com.evil.example/x",                   # suffix trick
    "https://169.254.169.254/latest/meta-data",
    "",
])
def test_webhook_url_rejected(url):
    with pytest.raises(teams.TeamsError):
        teams.validate_webhook_url(url)


@pytest.mark.parametrize("status, body, ok", [
    (202, "", True),          # Workflows
    (200, "1", True),         # legacy connector
    (200, "Microsoft Teams endpoint returned HTTP error 413", False),
    (400, "bad card", False),
    (404, "", False),
])
def test_post_card_results(status, body, ok):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST" and json.loads(request.content)["type"] == "message"
        return httpx.Response(status, text=body)

    payload = teams.build_card("t")
    if ok:
        teams.post_card(WEBHOOK, payload, transport=httpx.MockTransport(handler))
    else:
        with pytest.raises(teams.TeamsError) as exc:
            teams.post_card(WEBHOOK, payload, transport=httpx.MockTransport(handler))
        assert "TESTSIG" not in str(exc.value) and "logic.azure.com" not in str(exc.value)


# --- delivery through the settings ------------------------------------------------------------


@pytest.fixture()
def posted(monkeypatch):
    """Captures every card posted to Teams, synchronously."""
    cards: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "prod-00.westeurope.logic.azure.com"
        assert request.url.params["sig"] == "TESTSIG"
        cards.append(json.loads(request.content))
        return httpx.Response(202)

    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setattr(teams, "_dispatch", lambda fn: fn())
    return cards


def _enable(db, events=None):
    set_secret(db, teams.WEBHOOK_SECRET_KEY, WEBHOOK)
    teams.set_settings(db, {"enabled": True, "events": list(events or teams.EVENTS),
                            "app_url": "https://vm.example"})


def _title(card):
    return card["attachments"][0]["content"]["body"][0]["text"]


def test_notify_respects_switch_event_and_webhook(db, posted):
    assert teams.notify_sync_failure(db, "Tenable.sc", "HTTP 401") is False  # disabled
    _enable(db, events=["ticket_status"])
    assert teams.notify_sync_failure(db, "Tenable.sc", "HTTP 401") is False  # event switched off
    teams.set_settings(db, {"events": ["sync_failure"]})
    assert teams.notify_sync_failure(db, "Tenable.sc", "HTTP 401") is True
    assert _title(posted[-1]) == "Tenable.sc sync failed"
    action = posted[-1]["attachments"][0]["content"]["actions"][0]
    assert action["url"] == "https://vm.example/settings"


def test_ticket_status_change_posts_a_card(client, db, posted):
    _enable(db)
    group = VulnerabilityGroup(dedup_key="dk-t", group_key="dk-t::Core", node_type="MME",
                               vulnerability_name="Vuln T", lob="Core", max_severity="high",
                               priority_bucket="high", risk_score=60.0)
    db.add(group)
    db.flush()
    t = client.post("/api/tickets", json={"vulnerability_ids": [str(group.id)], "title": "Patch T"}).json()
    assert posted == []  # creating is not a status change
    client.patch(f"/api/tickets/{t['id']}", json={"status": "in_progress", "comment": "window Friday"})
    assert len(posted) == 1
    card = posted[0]["attachments"][0]["content"]
    assert _title(posted[0]).startswith(f"{t['ref']} is now ")
    facts = {f["title"]: f["value"] for f in card["body"][1]["facts"]}
    assert facts["Comment"] == "window Friday" and "→" in facts["Status"]
    assert card["actions"][0]["url"] == f"https://vm.example/remediation/tickets/{t['id']}"


def test_watch_baselines_then_announces_new_kev_and_critical(db, posted):
    _enable(db, events=["kev_match", "critical_vulnerability"])
    old = VulnerabilityGroup(dedup_key="dk-old", group_key="dk-old::Core", node_type="MME",
                             vulnerability_name="Old KEV", lob="Core", max_severity="critical",
                             priority_bucket="critical", is_kev=True, risk_score=95.0)
    db.add(old)
    db.flush()
    first = teams.watch(db, force=True)
    assert first["kev_match"] == {"baseline": 1} and posted == []  # backlog is not announced

    new = VulnerabilityGroup(dedup_key="dk-new", group_key="dk-new::Core", node_type="MME",
                             vulnerability_name="New KEV", lob="Core", max_severity="critical",
                             priority_bucket="high", is_kev=True, risk_score=80.0, open_host_count=2)
    db.add(new)
    db.flush()
    second = teams.watch(db, force=True)
    assert second["kev_match"] == {"new": 1} and second["critical_vulnerability"] == {"new": 0}
    assert len(posted) == 1
    assert _title(posted[0]) == "1 vulnerability newly matched the CISA KEV catalog"
    body = posted[0]["attachments"][0]["content"]["body"]
    assert any("New KEV" in b.get("text", "") and "2 open hosts" in b.get("text", "") for b in body)

    # Nothing new: no card. Not forced and within the interval: skipped entirely.
    teams.watch(db, force=True)
    assert len(posted) == 1
    assert teams.watch(db) == {"skipped": True}


def test_send_test_works_while_disabled(db, posted):
    assert teams.send_test(db) == (False, "Save a Teams webhook URL first.")
    set_secret(db, teams.WEBHOOK_SECRET_KEY, WEBHOOK)
    ok, detail = teams.send_test(db)
    assert ok, detail
    assert _title(posted[0]) == "Vulnerability platform: test message"


# --- routes -------------------------------------------------------------------------------


def test_settings_api_masks_the_webhook(client):
    saved = client.put("/api/teams/settings", json={"enabled": True, "webhook_url": WEBHOOK,
                                                     "events": ["kev_match", "sync_failure"],
                                                     "app_url": "https://vm.example/"})
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["webhook_url"]["configured"] is True and body["webhook_url"]["source"] == "db"
    assert "TESTSIG" not in saved.text and "TESTSIG" not in client.get("/api/teams/settings").text
    assert body["events"] == ["kev_match", "sync_failure"] and body["app_url"] == "https://vm.example"
    assert {e["id"] for e in body["available_events"]} == set(teams.EVENTS)

    assert client.put("/api/teams/settings", json={"webhook_url": "https://evil.example/hook"}).status_code == 400
    assert client.put("/api/teams/settings", json={"events": ["everything"]}).status_code == 400
    # The rejected URL did not replace the stored one.
    assert client.get("/api/teams/settings").json()["webhook_url"]["configured"] is True
    cleared = client.put("/api/teams/settings", json={"clear_webhook_url": True}).json()
    assert cleared["webhook_url"]["configured"] is False


def test_test_endpoint(client, posted):
    assert client.post("/api/teams/test").json()["ok"] is False
    client.put("/api/teams/settings", json={"webhook_url": WEBHOOK})
    out = client.post("/api/teams/test").json()
    assert out["ok"] is True and out["detail"] == "Test message posted to Teams."
    assert len(posted) == 1
