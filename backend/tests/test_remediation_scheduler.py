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


def test_every_loop_starts_whatever_the_env_channel(monkeypatch):
    # The channel is a runtime setting (DB over env), so the two email loops always start and
    # decide on each tick whether to work - see test_email_loops_follow_the_runtime_channel.
    # Five: hourly sweep, integrations, threat-intel refresh, and the two email loops.
    assert _run(monkeypatch, "jira") == 5
    assert _run(monkeypatch, "email") == 5


def test_email_loops_follow_the_runtime_channel(db):
    from app.settings_store import set_setting

    calls = []
    work = sch._when_email_channel(lambda _db: calls.append(1))
    set_setting(db, "remediation_channel", "jira")
    work(db)
    assert calls == []  # switched to Jira on the settings page: no email polling/reminders
    set_setting(db, "remediation_channel", "email")
    work(db)
    assert calls == [1]


def test_integrations_loop_runs_every_step_even_when_one_fails(monkeypatch):
    calls = []

    def boom(_db):
        calls.append("jira")
        raise RuntimeError("down")

    monkeypatch.setattr("app.remediation.jira_sync.jira_sync_if_due", boom)
    monkeypatch.setattr("app.remediation.external_tickets.sync_if_due", lambda _db: calls.append("tickets"))
    monkeypatch.setattr("app.ingestion.crowdstrike_spotlight.coverage_if_due", lambda _db: calls.append("cs_hosts"))
    monkeypatch.setattr("app.ingestion.crowdstrike_spotlight.ingest_if_due", lambda _db: calls.append("cs"))
    monkeypatch.setattr("app.ingestion.importers.scheduler.importers_sync_if_due", lambda _db: calls.append("importers"))
    monkeypatch.setattr("app.prioritization.intel_refresh.enrich_new_cves_if_any",
                        lambda _db, session_factory=None: calls.append("new_cves"))
    monkeypatch.setattr("app.notifications.teams.watch", lambda _db: calls.append("teams"))

    class _Db:
        def rollback(self):
            calls.append("rollback")

    sch._integrations(_Db())
    assert calls == ["jira", "rollback", "tickets", "cs_hosts", "cs", "importers", "new_cves", "teams"]
