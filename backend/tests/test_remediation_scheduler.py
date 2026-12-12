from app.remediation import scheduler as sch


class _FakeThread:
    started: list = []

    def __init__(self, *a, **k):
        pass

    def start(self):
        _FakeThread.started.append(1)


def _run(monkeypatch, channel: str) -> int:
    _FakeThread.started = []
    monkeypatch.setattr(sch.settings, "remediation_channel", channel)
    monkeypatch.setattr(sch.threading, "Thread", _FakeThread)
    sch.start_scheduler()
    sch.stop_scheduler()
    return len(_FakeThread.started)


def test_only_the_deadline_sweep_and_integrations_run_when_not_email(monkeypatch):
    # Vendor follow-up, exception expiry and the integrations loop (Jira, ServiceNow,
    # CrowdStrike, Teams - each checks its own settings) do not depend on the ticket channel.
    assert _run(monkeypatch, "jira") == 2


def test_email_adds_the_two_ticket_loops(monkeypatch):
    assert _run(monkeypatch, "email") == 4


def test_integrations_loop_runs_every_step_even_when_one_fails(monkeypatch):
    calls = []

    def boom(_db):
        calls.append("jira")
        raise RuntimeError("down")

    monkeypatch.setattr("app.remediation.jira_sync.jira_sync_if_due", boom)
    monkeypatch.setattr("app.remediation.external_tickets.sync_if_due", lambda _db: calls.append("tickets"))
    monkeypatch.setattr("app.ingestion.crowdstrike_spotlight.ingest_if_due", lambda _db: calls.append("cs"))
    monkeypatch.setattr("app.notifications.teams.watch", lambda _db: calls.append("teams"))

    class _Db:
        def rollback(self):
            calls.append("rollback")

    sch._integrations(_Db())
    assert calls == ["jira", "rollback", "tickets", "cs", "teams"]
