"""Jira settings API (routes/jira_settings.py): values are stored under the keys the sync
reads (they used to be saved under the payload names and never took effect), the API token is
write-only, the server URL is validated, and the connection test goes through the client."""

from app.settings_store import get_jira_config, get_jira_secret, get_remediation_channel


class _Resp:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


def _save(client, **extra):
    resp = client.put("/api/jira/settings", json={
        "server": "https://acme.atlassian.net/", "email": "bot@corp.example", "project_key": "VULN",
        "issue_type": "Bug", "sync_interval_seconds": 120, "channel": "jira",
        "api_token": "tok-abcdef123456", "status_map": {"Ready for QA": "patched"}, **extra})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_settings_are_effective_and_token_is_masked(client, db):
    body = _save(client)
    assert body["server"] == "https://acme.atlassian.net" and body["project_key"] == "VULN"
    assert body["token"] == {"configured": True, "hint": "••••3456", "source": "db"}
    assert body["status_map"] == {"ready for qa": "patched"} and body["channel"] == "jira"
    assert "tok-abcdef123456" not in client.get("/api/jira/settings").text

    config = get_jira_config(db)
    assert config["jira_server"] == "https://acme.atlassian.net"
    assert config["jira_email"] == "bot@corp.example" and config["jira_issue_type"] == "Bug"
    assert config["jira_sync_interval_seconds"] == 120
    assert get_remediation_channel(db) == "jira" and get_jira_secret(db) == "tok-abcdef123456"

    # Omitting the token keeps it; clearing removes it.
    assert client.put("/api/jira/settings", json={"email": "ops@corp.example"}).json()["token"]["configured"]
    assert client.put("/api/jira/settings", json={"clear_api_token": True}).json()["token"]["configured"] is False


def test_bad_values_are_rejected_before_anything_is_saved(client, db):
    assert client.put("/api/jira/settings", json={"server": "http://jira.corp.example",
                                                  "email": "x@corp.example"}).status_code == 400
    assert client.put("/api/jira/settings", json={"channel": "pigeon", "email": "x@corp.example"}).status_code == 400
    assert get_jira_config(db)["jira_email"] != "x@corp.example"


def test_connection_test_endpoint(client, monkeypatch):
    _save(client)
    seen = []

    def fake_request(method, url, **kwargs):
        seen.append(url)
        return _Resp(200, {"displayName": "Vuln Bot"})

    monkeypatch.setattr("app.remediation.jira_client.httpx.request", fake_request)
    out = client.post("/api/jira/test").json()
    assert out == {"ok": True, "detail": "Connected to https://acme.atlassian.net as Vuln Bot."}
    assert seen == ["https://acme.atlassian.net/rest/api/3/myself"]

    monkeypatch.setattr("app.remediation.jira_client.httpx.request",
                        lambda method, url, **kw: _Resp(401, {"errorMessages": ["bad tok-abcdef123456"]}))
    failed = client.post("/api/jira/test").json()
    assert failed["ok"] is False and "tok-abcdef123456" not in failed["detail"]


def test_sync_requires_the_jira_channel(client):
    _save(client, channel="email")
    assert client.post("/api/jira/sync").status_code == 400
