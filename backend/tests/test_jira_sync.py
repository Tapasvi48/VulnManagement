"""Tests for the bidirectional Jira sync. A fake Jira client stands in for the REST API so
the create/link/push/pull decision logic is tested against a scripted remote."""

import uuid

import pytest

from app.models.contact import Contact
from app.models.line_of_business import LineOfBusiness
from app.models.remediation import RemediationTicket, TicketStatusOption
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import jira_sync as js
from app.remediation.jira_client import JiraError
from app.remediation.jira_sync import (
    build_description,
    ensure_issue,
    get_jira_client,
    jira_status_to_option_key,
    run_jira_sync,
    sync_contact,
    sync_one_ticket,
)


class FakeJira:
    """Scripted stand-in for JiraClient: statuses are a mutable map, transitions a list."""

    def __init__(self, default_status="To Do", transitions=None):
        self.default_status = default_status
        self.issue_statuses: dict[str, str] = {}
        self.transitions = transitions or []
        self.created: list[dict] = []
        self.transition_calls: list[tuple[str, str]] = []
        self.bad_key = False

    def create_issue(self, **kw):
        if self.bad_key:
            raise JiraError("Jira returned no issue key for this ticket")
        key = f"VULN-{len(self.created) + 1}"
        self.created.append(kw)
        self.issue_statuses[key] = self.default_status
        return key, f"https://acme.atlassian.net/browse/{key}"

    def get_issue(self, key):
        return {"fields": {"status": {"name": self.issue_statuses.get(key, self.default_status)}}}

    def list_transitions(self, key):
        return self.transitions

    def transition(self, key, transition_id):
        self.transition_calls.append((key, str(transition_id)))
        for t in self.transitions:
            if t["id"] == str(transition_id):
                self.issue_statuses[key] = t["to"]["name"]


class _Resp:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


def _vuln(db, name="CVE-1", bucket="high"):
    v = VulnerabilityGroup(dedup_key="k", group_key=f"k::{name}::{uuid.uuid4()}",
                           node_type="perimeter", vulnerability_name=name, oem_vendor="Ivanti",
                           lob="Payments", max_severity="high", priority_bucket=bucket,
                           risk_score=42.0, solution_status="solution_not_available")
    db.add(v)
    db.flush()
    return v


def _contact(db):
    c = Contact(name="Al", email="al@vendor.com")
    db.add(c)
    db.flush()
    return c


def _ticket(db, vuln, contact=None):
    if contact is None:
        contact = _contact(db)
    t = RemediationTicket(vulnerability_group_id=vuln.id, contact_id=contact.id)
    db.add(t)
    db.flush()
    return t


def _seed_options(db):
    db.add(TicketStatusOption(key="acknowledged", label="Acknowledged", sort_order=10))
    db.add(TicketStatusOption(key="in_progress", label="In progress", sort_order=20))
    db.add(TicketStatusOption(key="resolved", label="Resolved",
                              maps_to_solution_status="resolved", sort_order=40))
    db.flush()


def test_status_mapping_prefers_option_label(db):
    _seed_options(db)
    assert jira_status_to_option_key(db, "Resolved") == "resolved"
    assert jira_status_to_option_key(db, "IN PROGRESS") == "in_progress"
    assert jira_status_to_option_key(db, "Done") == "resolved"
    assert jira_status_to_option_key(db, "To Do") == "acknowledged"
    assert jira_status_to_option_key(db, "") is None


def test_build_description_includes_vuln_fields(db):
    v = _vuln(db)
    text = build_description(v)
    assert "CVE-1" in text and "High" in text and "Payments" in text
    assert "Ivanti" in text and "42" in text


def test_ensure_issue_links_ticket(db):
    _seed_options(db)
    v = _vuln(db)
    t = _ticket(db, v)
    client = FakeJira()
    ensure_issue(db, client, t, v)
    assert t.jira_issue_key == "VULN-1"
    assert t.jira_issue_url == "https://acme.atlassian.net/browse/VULN-1"
    assert t.first_sent_at is not None
    assert client.created[0]["labels"] == ["Payments"]
    assert client.created[0]["priority_name"] == "High"
    ensure_issue(db, client, t, v)  # idempotent
    assert len(client.created) == 1


def test_sync_one_creates_and_records_status(db):
    _seed_options(db)
    v = _vuln(db)
    t = _ticket(db, v)
    client = FakeJira(default_status="To Do", transitions=[])
    result = sync_one_ticket(db, client, t, v)
    assert result["created"] is True and result["pushed"] is False and result["pulled"] is False
    assert t.jira_last_status == "To Do"
    assert t.current_status_key == "acknowledged"


def test_sync_one_pulls_jira_status(db):
    _seed_options(db)
    v = _vuln(db)
    t = _ticket(db, v)
    client = FakeJira(default_status="Done", transitions=[])
    result = sync_one_ticket(db, client, t, v)
    assert result["pulled"] is True and result["created"] is True
    db.refresh(t)
    assert t.current_status_key == "resolved"
    db.refresh(v)
    assert v.solution_status == "resolved"


def test_sync_one_pushes_local_status_to_jira(db):
    _seed_options(db)
    v = _vuln(db)
    t = _ticket(db, v)
    t.current_status_key = "resolved"
    client = FakeJira(default_status="To Do",
                      transitions=[{"id": "31", "name": "Resolve Issue", "to": {"name": "Resolved"}}])
    result = sync_one_ticket(db, client, t, v)
    assert result["pushed"] is True
    assert client.transition_calls == [("VULN-1", "31")]
    assert t.jira_last_status == "Resolved"


def test_sync_one_never_raises_on_error(db):
    _seed_options(db)
    v = _vuln(db)
    t = _ticket(db, v)
    client = FakeJira()
    client.bad_key = True
    result = sync_one_ticket(db, client, t, v)
    assert result["error"] is not None and result["created"] is False


def test_sync_contact_and_run(db, monkeypatch):
    _seed_options(db)
    lob = LineOfBusiness(name="Payments")
    db.add(lob)
    db.flush()
    c = Contact(name="Al", email="al@vendor.com", lob_id=lob.id, scope_mode="lob", scope_lob_id=lob.id)
    db.add(c)
    db.flush()
    v = _vuln(db, name="CVE-9", bucket="critical")
    db.add(v)
    db.flush()

    client = FakeJira()
    stats = sync_contact(db, client, c)
    assert stats["tickets"] == 1 and stats["created"] == 1

    again = sync_contact(db, client, c)  # idempotent - nothing new to link
    assert again["created"] == 0 and again["pushed"] == 0 and again["pulled"] == 0

    # run_jira_sync commits; neutralise that so the test transaction stays intact for the
    # final assertion (matches the conftest rollback-on-teardown contract).
    monkeypatch.setattr(db, "commit", lambda: None)
    total = run_jira_sync(db, client)
    assert total["contacts"] == 1 and total["tickets"] == 1 and total["created"] == 0

    ticket = db.query(RemediationTicket).filter(RemediationTicket.contact_id == c.id).one()
    assert ticket.jira_issue_key == "VULN-1"


def test_get_jira_client_requires_config(db):
    # No Jira settings are stored in the test DB and env defaults are empty.
    with pytest.raises(JiraError, match="not configured"):
        get_jira_client(db)


def test_get_jira_client_from_db_config(db, monkeypatch):
    fake_config = {
        "jira_server": "https://acme.atlassian.net",
        "jira_email": "bot@corp.com",
        "jira_project_key": "VULN",
        "jira_issue_type": "Task",
        "jira_sync_interval_seconds": 600,
        "remediation_channel": "jira",
    }
    monkeypatch.setattr(js, "get_jira_config", lambda d: fake_config)
    monkeypatch.setattr(js, "get_jira_secret", lambda d: "tok-123")

    client = get_jira_client(db)
    assert client.server == "https://acme.atlassian.net"
    assert client.project_key == "VULN" and client.email == "bot@corp.com"

    def fake_request(method, url, **kwargs):
        if "/createmeta" in url:
            return _Resp(200, {"projects": [{"issuetypes": [{"id": "10001", "name": "Task"}]}]})
        return _Resp(201, {"key": "VULN-42"})

    monkeypatch.setattr("app.remediation.jira_client.httpx.request", fake_request)
    key, url = client.create_issue(summary="s", description="d", priority_name="High")
    assert key == "VULN-42" and url == "https://acme.atlassian.net/browse/VULN-42"


def test_configured_status_map_wins_and_inactive_keys_are_ignored(db):
    from app.settings_store import set_jira_status_map

    _seed_options(db)
    set_jira_status_map(db, {"Ready for QA": "in_progress", "Won't Fix": "no_such_option"})
    assert jira_status_to_option_key(db, "ready for qa") == "in_progress"
    # A mapping to an unknown option is ignored instead of failing the whole sync.
    assert jira_status_to_option_key(db, "Won't Fix") is None
    assert jira_status_to_option_key(db, "Done") == "resolved"


def test_labels_never_contain_spaces(db):
    assert js.jira_label("Core Network") == "Core_Network"
    assert js.jira_label("") == "vuln-platform"
    _seed_options(db)
    v = _vuln(db)
    v.lob = "Core Network"
    t = _ticket(db, v)
    client = FakeJira()
    ensure_issue(db, client, t, v)
    assert all(" " not in label for label in client.created[0]["labels"])


def test_jira_unchanged_local_change_is_pushed_on_a_later_sync(db):
    _seed_options(db)
    v = _vuln(db)
    t = _ticket(db, v)
    client = FakeJira(default_status="To Do",
                      transitions=[{"id": "21", "name": "Start", "to": {"name": "In Progress"}}])
    t.current_status_key = "acknowledged"
    sync_one_ticket(db, client, t, v)
    assert t.jira_last_status == "To Do" and client.transition_calls == []
    # The owner reports progress locally; Jira has not moved since -> pushed.
    t.current_status_key = "in_progress"
    result = sync_one_ticket(db, client, t, v)
    assert result["pushed"] is True and client.transition_calls == [("VULN-1", "21")]
    assert t.jira_last_status == "In Progress"


def test_run_reads_linked_statuses_in_one_batch(db, monkeypatch):
    """run_jira_sync asks for every linked issue's status in one batched search; an issue
    the batch lacked is read on its own (JiraClient.statuses / get_issue)."""
    _seed_options(db)
    lob = LineOfBusiness(name="Payments")
    db.add(lob)
    db.flush()
    c = Contact(name="Bo", email="bo@vendor.com", lob_id=lob.id, scope_mode="lob", scope_lob_id=lob.id)
    db.add(c)
    db.flush()
    for n in range(3):
        db.add(_vuln(db, name=f"CVE-B{n}", bucket="high"))
    db.flush()

    class BatchJira(FakeJira):
        def __init__(self):
            super().__init__()
            self.batches, self.single = [], []

        def statuses(self, keys):
            self.batches.append(sorted(keys))
            return {k: self.issue_statuses[k] for k in keys if k != "VULN-3"}

        def get_issue(self, key):
            self.single.append(key)
            return super().get_issue(key)

    client = BatchJira()
    sync_contact(db, client, c)  # links VULN-1..3
    client.single.clear()
    monkeypatch.setattr(db, "commit", lambda: None)
    run_jira_sync(db, client)
    assert client.batches == [["VULN-1", "VULN-2", "VULN-3"]] and client.single == ["VULN-3"]
