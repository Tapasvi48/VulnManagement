"""Tenable.sc sync: full history on the first run, incremental after, finish-time order,
bounded concurrent streamed downloads, resume, per-result progress, one run at a time - and,
end to end through the real ingestion, overlapping results fixing / keeping / reopening per
host whatever order Tenable.sc lists them in or they arrive."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import sessionmaker

import app.prioritization.pipeline as prio
from app.ingestion import tenable_sc
from app.models.host_asset import HostAsset
from app.models.host_scan import VulnHostState
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnEvent, VulnerabilityGroup
from tests.test_scan_lifecycle import INFO, host, nessus
from tests.tsc_fake import FakeTenableSc

NOW = datetime.now(timezone.utc).replace(microsecond=0)
SMALL = nessus(host("a.core", "10.1.1.1", [("1", "Thing"), INFO]))


@pytest.fixture()
def lob(db):
    lob = LineOfBusiness(name="Core")
    db.add(lob)
    db.flush()
    tenable_sc.set_settings(db, {"base_url": "https://sc.example", "rules": [
        {"field": "repository", "value": "Core-Repo", "lob_id": str(lob.id)}]})
    return lob


@pytest.fixture()
def fake(monkeypatch, tmp_path):
    fake = FakeTenableSc()
    monkeypatch.setattr(tenable_sc, "_client", fake.client)
    monkeypatch.setattr(tenable_sc.settings, "upload_dir", str(tmp_path))
    return fake


@pytest.fixture()
def recorded(db, monkeypatch):
    """run_ingestion replaced by a recorder that marks the scan complete."""
    calls = []

    def fake_ingest(scan_id, path, factory, resume=False):
        scan = db.get(ScanImport, scan_id)
        calls.append({"ref": scan.external_ref, "resume": resume, "path": path})
        scan.status = "complete"
        scan.finding_count = 1
        db.commit()

    monkeypatch.setattr("app.ingestion.pipeline.run_ingestion", fake_ingest)
    return calls


def test_first_sync_takes_all_history_in_finish_order(db, lob, fake, recorded):
    # Listed newest first and spread over two years: all imported, oldest finish first.
    fake.add("3", "Core c", NOW - timedelta(days=1), SMALL)
    fake.add("1", "Core a", NOW - timedelta(days=700), SMALL)
    fake.add("2", "Core b", NOW - timedelta(days=200), SMALL, created=NOW - timedelta(days=203))
    state = tenable_sc.sync(db)
    assert state["status"] == "complete"
    assert [c["ref"] for c in recorded] == ["tsc:1", "tsc:2", "tsc:3"]
    # Read window by window (30 days each) from the history floor to now.
    assert len(fake.list_calls) > 100 and fake.list_calls[0][0] == int(tenable_sc.HISTORY_FLOOR.timestamp())
    assert all(b - a <= 30 * 86400 for a, b in fake.list_calls)
    assert state["listed_through"] and state["total"] == 3 and state["done"] == 3
    rows = {r["id"]: r for r in state["results"]}
    assert all(r["stage"] == "complete" and r["bytes"] > 0 for r in rows.values())
    # The scan time is Tenable.sc's finish time.
    scan = db.query(ScanImport).filter_by(external_ref="tsc:1").one()
    assert scan.scan_timestamp == NOW - timedelta(days=700)


def test_initial_history_days_limits_the_first_sync(db, lob, fake, recorded):
    tenable_sc.set_settings(db, {"initial_history_days": 30})
    fake.add("1", "Core old", NOW - timedelta(days=90), SMALL)
    fake.add("2", "Core new", NOW - timedelta(days=3), SMALL)
    tenable_sc.sync(db)
    assert [c["ref"] for c in recorded] == ["tsc:2"]


def test_later_syncs_list_from_the_last_listing_and_skip_imported_cheaply(db, lob, fake, recorded):
    fake.add("1", "Core a", NOW - timedelta(days=5), SMALL)
    tenable_sc.sync(db)
    fake.list_calls.clear()
    fake.downloads.clear()
    fake.add("2", "Core b", NOW - timedelta(hours=1), SMALL)
    # NOW is fixed when this module is imported, and a long test run can start this test many
    # minutes later, so measure against the clock around the first sync instead of NOW.
    state = tenable_sc.sync(db)
    after_second = datetime.now(timezone.utc)
    # From the previous listing's end less lookback_days (14), not from the start of history.
    first_start = fake.list_calls[0][0]
    assert first_start <= int((after_second - timedelta(days=14)).timestamp()) + 1
    assert first_start >= int((after_second - timedelta(days=14)).timestamp()) - 300
    assert len(fake.list_calls) == 1
    assert [c["ref"] for c in recorded] == ["tsc:1", "tsc:2"]
    assert fake.downloads == ["/rest/scanResult/2/download"]  # result 1 not fetched again
    assert [i["id"] for i in state["imported"]] == ["2"]


def test_a_scan_running_at_the_last_sync_is_picked_up_when_it_completes(db, lob, fake, recorded):
    created = NOW - timedelta(days=40)  # long scan: started well before the lookback window
    running = fake.add("7", "Core long", NOW, SMALL, status="Running", created=created)
    tenable_sc.sync(db)
    assert recorded == []
    running.update(status="Completed", finishTime=str(int(NOW.timestamp())))
    tenable_sc.sync(db)
    assert [c["ref"] for c in recorded] == ["tsc:7"]


def test_downloads_run_concurrently_bounded_and_imports_stay_in_order(db, lob, fake, recorded):
    tenable_sc.set_settings(db, {"max_concurrent_downloads": 3})
    fake.delay = 0.3
    for i in range(8):
        fake.add(str(100 + i), f"Core {i}", NOW - timedelta(hours=10 - i), SMALL)
    state = tenable_sc.sync(db)
    assert state["status"] == "complete" and len(state["imported"]) == 8
    assert 1 < fake.peak <= 3
    assert [c["ref"] for c in recorded] == [f"tsc:{100 + i}" for i in range(8)]


def test_one_failed_download_does_not_stop_the_rest(db, lob, fake, recorded):
    fake.add("1", "Core a", NOW - timedelta(days=2), SMALL)
    fake.add("2", "Core b", NOW - timedelta(days=1), SMALL)
    fake.fail_downloads = {"1"}
    state = tenable_sc.sync(db)
    assert [f["id"] for f in state["failed"]] == ["1"] and "HTTP 500" in state["failed"][0]["error"]
    assert [c["ref"] for c in recorded] == ["tsc:2"]
    # Never imported, so the next sync (with the lookback) tries it again.
    fake.fail_downloads = set()
    tenable_sc.sync(db)
    assert [c["ref"] for c in recorded] == ["tsc:2", "tsc:1"]


def test_an_interrupted_import_is_resumed_without_downloading_again(db, lob, fake, monkeypatch):
    fake.add("1", "Core a", NOW - timedelta(days=2), SMALL)
    calls = []

    def dies(scan_id, path, factory, resume=False):
        calls.append(resume)
        scan = db.get(ScanImport, scan_id)
        scan.attempts = (scan.attempts or 0) + 1
        scan.rows_committed = 5000
        scan.status = "interrupted" if len(calls) == 1 else "complete"
        db.commit()

    monkeypatch.setattr("app.ingestion.pipeline.run_ingestion", dies)
    first = tenable_sc.sync(db)
    assert [f["id"] for f in first["failed"]] == ["1"]
    # Lookback no longer covers it: the resume comes from the unfinished import itself.
    tenable_sc.set_settings(db, {"lookback_days": 1})
    fake.results.clear()
    second = tenable_sc.sync(db)
    assert calls == [False, True]
    assert [i["id"] for i in second["imported"]] == ["1"]
    assert fake.downloads == ["/rest/scanResult/1/download"]  # the file on disk was reused
    assert db.query(ScanImport).filter_by(external_ref="tsc:1").count() == 1


def test_failed_imports_stop_being_retried_after_max_attempts(db, lob, fake, monkeypatch):
    fake.add("1", "Core a", NOW - timedelta(days=2), SMALL)
    calls = []

    def fails(scan_id, path, factory, resume=False):
        calls.append(1)
        scan = db.get(ScanImport, scan_id)
        scan.attempts = (scan.attempts or 0) + 1
        scan.status = "failed"
        db.commit()

    monkeypatch.setattr("app.ingestion.pipeline.run_ingestion", fails)
    for _ in range(tenable_sc.MAX_ATTEMPTS + 2):
        tenable_sc.sync(db)
    assert len(calls) == tenable_sc.MAX_ATTEMPTS


def test_one_sync_at_a_time(db, lob, fake, recorded):
    fake.add("1", "Core a", NOW - timedelta(days=2), SMALL)
    assert tenable_sc._LOCAL_LOCK.acquire(blocking=False)
    try:
        state = tenable_sc.sync(db)
    finally:
        tenable_sc._LOCAL_LOCK.release()
    assert state.get("busy") and recorded == [] and fake.list_calls == []


def test_a_stale_running_state_does_not_block_the_next_sync():
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    fresh = datetime.now(timezone.utc).isoformat()
    assert not tenable_sc.is_running({"status": "running", "started_at": old, "heartbeat_at": old})
    assert tenable_sc.is_running({"status": "running", "started_at": old, "heartbeat_at": fresh})


def test_ip_range_routing_reads_host_ips_without_parsing_the_file(tmp_path):
    hosts = "".join(
        f'<ReportHost name="h{i}"><HostProperties><tag name="HOST_END">x</tag><tag name="host-ip">10.{i % 3}.0.{i}</tag>'
        f'</HostProperties><ReportItem pluginID="1" pluginName="&lt;ReportHost name=&quot;x&quot;&gt;"/></ReportHost>'
        for i in range(30)
    ) + '<ReportHost name="10.9.9.9"><HostProperties></HostProperties></ReportHost>'
    path = tmp_path / "r.nessus"
    path.write_text(f'<?xml version="1.0"?><NessusClientData_v2><Report name="r">{hosts}</Report></NessusClientData_v2>')
    ips = tenable_sc.host_ips_in_file(path)
    assert len(ips) == 31 and ips[0] == "10.0.0.0" and ips[-1] == "10.9.9.9"
    rules = [{"field": "ip_range", "value": "10.1.0.0/16", "lob_id": "A"},
             {"field": "ip_range", "value": "10.0.0.0/16", "lob_id": "B"}]
    assert tenable_sc.route_by_ip(ips, rules) in ("A", "B")


def test_settings_api_reports_progress_and_new_options(client, db, lob, fake, recorded):
    fake.add("1", "Core a", NOW - timedelta(days=2), SMALL)
    body = client.put("/api/tenable-sc/settings", json={"initial_history_days": 90, "max_concurrent_downloads": 20,
                                                       "window_days": 7}).json()
    assert (body["initial_history_days"], body["max_concurrent_downloads"], body["window_days"]) == (90, 8, 7)
    tenable_sc.sync(db)
    state = client.get("/api/tenable-sc/settings").json()["state"]
    assert state["status"] == "complete" and state["running"] is False
    assert state["results"][0]["stage"] == "complete"


# --- end to end: overlapping results through the real ingestion ---------------------------------

X = ("1001", "OpenSSL Vulnerability X")


def _t(day: int) -> datetime:
    return datetime(2026, 11, day, 10, 0, tzinfo=timezone.utc)


def _h(fqdn: str, ip: str, items, day: int) -> str:
    return host(fqdn, ip, [*items, INFO], start=_t(day).strftime("%a %b %d %H:%M:%S %Y"))


@pytest.fixture()
def real_ingest(db, monkeypatch):
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: True)
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: [])
    return sessionmaker(bind=db.get_bind(), autoflush=False)


def _state_by_host(db):
    names = {h.id: h.host_fqdn for h in db.query(HostAsset).all()}
    refs = {s.id: s.external_ref for s in db.query(ScanImport).all()}
    key = db.query(VulnerabilityGroup.group_key).filter_by(vulnerability_name=X[1]).scalar()
    return {names[s.host_asset_id]: (s.status, refs.get(s.fixed_by_scan_id), s.last_seen_at)
            for s in db.query(VulnHostState).filter_by(group_key=key).all()}


def test_overlapping_results_update_earlier_ones_per_host(db, lob, fake, real_ingest):
    """Three scans of different, overlapping IP sets. Listed in a shuffled order; imported
    in finish order; then a fourth result that finished BEFORE the third arrives in a later
    sync (out of order) and must not undo the third's fixes."""
    a, b, c = ("a.core", "10.1.0.1"), ("b.core", "10.1.0.2"), ("c.core", "10.1.0.3")
    fake.add("30", "Core 3", _t(3), nessus(_h(*a, [], 3), _h(*b, [X], 3)))           # A fixed, B still open
    fake.add("10", "Core 1", _t(1), nessus(_h(*a, [X], 1), _h(*b, [X], 1)))
    fake.add("20", "Core 2", _t(2), nessus(_h(*b, [X], 2), _h(*c, [X], 2)))
    state = tenable_sc.sync(db, session_factory=lambda: real_ingest())
    assert state["status"] == "complete", state
    assert [i["id"] for i in state["imported"]] == ["10", "20", "30"]
    db.expire_all()
    assert {h: v[:2] for h, v in _state_by_host(db).items()} == {
        "a.core": ("fixed", "tsc:30"), "b.core": ("open", None), "c.core": ("open", None)}

    # Result 25 (finished on day 2.5, between 2 and 3) reaches Tenable.sc late: it reports X
    # on A, which result 30 (later) had fixed, and finds C clean.
    fake.add("25", "Core 2b", _t(2) + timedelta(hours=12),
             nessus(host("a.core", "10.1.0.1", [X, INFO], start="Mon Nov 02 22:00:00 2026"),
                    host("c.core", "10.1.0.3", [INFO], start="Mon Nov 02 22:00:00 2026")),
             created=NOW - timedelta(hours=1))
    state = tenable_sc.sync(db, session_factory=lambda: real_ingest())
    assert [i["id"] for i in state["imported"]] == ["25"]
    db.expire_all()
    states = _state_by_host(db)
    assert states["a.core"][:2] == ("fixed", "tsc:30")      # not reopened by an older look
    assert states["a.core"][2] == datetime(2026, 11, 2, 22, 0, tzinfo=timezone.utc)  # last seen moved to 2.5, not past 3
    assert states["c.core"][:2] == ("fixed", "tsc:25")      # C was not in result 30: 25 fixes it
    assert states["b.core"][:2] == ("open", None)
    group = db.query(VulnerabilityGroup).filter_by(vulnerability_name=X[1]).one()
    assert group.solution_status != "resolved" and group.host_count == 1
    assert group.last_seen_at == _t(3) and group.first_seen_at == _t(1)
    assert db.query(VulnEvent).filter_by(vulnerability_group_id=group.id, kind="reopened").count() == 0

    # B is fixed by a final result: the vulnerability closes, dated by that scan.
    fake.add("40", "Core 4", _t(4), nessus(_h(*b, [], 4)), created=NOW)
    tenable_sc.sync(db, session_factory=lambda: real_ingest())
    db.expire_all()
    group = db.query(VulnerabilityGroup).filter_by(vulnerability_name=X[1]).one()
    assert group.solution_status == "resolved" and group.closed_reason == "not_seen_in_scan"
    assert group.resolved_at == _t(4)
    assert _state_by_host(db)["b.core"][:2] == ("fixed", "tsc:40")
