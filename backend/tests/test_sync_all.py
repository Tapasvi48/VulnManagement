"""Sync all: one run over every prioritization source with a result row each, and the new-CVE /
NVD status no longer calling a per-run budget leftover "partial"."""

from datetime import datetime, timedelta, timezone

from app.models.threat_intel import IntelFeedStatus
from app.prioritization import feed_status, intel_refresh


def _fresh_state():
    return {"status": "running", "started_at": None, "sources": intel_refresh._source_rows(""), "phase": None}


def test_sync_all_offline_without_crowdstrike_reports_every_source(db, monkeypatch):
    monkeypatch.setattr(intel_refresh.net_guard, "offline", lambda: True)
    state = intel_refresh.run_sync_all(db, None, _fresh_state())
    rows = {r["key"]: r for r in state["sources"]}
    assert set(rows) == {k for k, _, _ in intel_refresh.SYNC_ALL_SOURCES}
    assert rows["crowdstrike_hosts"]["status"] == "skipped"
    assert "not connected" in rows["crowdstrike_cves"]["message"]
    assert rows["nvd"]["status"] == "skipped"
    assert state["status"] == "complete" and state["phase"] == "Done"
    assert state["counts"]["skipped"] == len(rows)
    assert intel_refresh.sync_all_state(db)["counts"]["skipped"] == len(rows)


def test_feed_result_success_warning_failed(db):
    since = datetime.now(timezone.utc) - timedelta(seconds=5)
    feed_status.record(db, "epss", started=datetime.now(timezone.utc), item_count=10)
    feed_status.record(db, "cisa_kev", started=datetime.now(timezone.utc), error="boom")
    feed_status.record(db, "nvd", started=datetime.now(timezone.utc), warning="NVD throttled", item_count=3,
                       details={"note": "x"})
    db.commit()
    assert intel_refresh._feed_row_result(db, "epss", since)[0] == "success"
    assert intel_refresh._feed_row_result(db, "cisa_kev", since)[:2] == ("failed", "boom")
    assert intel_refresh._feed_row_result(db, "nvd", since)[0] == "warning"
    assert intel_refresh._feed_row_result(db, "vulncheck_kev", since)[0] == "skipped"


def test_budget_leftover_is_a_note_not_partial(db):
    feed_status.record(db, intel_refresh.NEW_CVES_FEED, started=datetime.now(timezone.utc), item_count=600,
                       details={"note": "100 CVE(s) wait for the next pass (per-run NVD budget)"})
    db.commit()
    out = intel_refresh.new_cve_status(db)
    assert out["last_result"] == "ok"
    assert "next pass" in out["last_note"]
    assert db.get(IntelFeedStatus, intel_refresh.NEW_CVES_FEED).last_error is None


def test_sync_all_routes(client, monkeypatch):
    out = client.get("/api/intel/sync-all/status")
    assert out.status_code == 200 and len(out.json()["sources"]) == len(intel_refresh.SYNC_ALL_SOURCES)
    monkeypatch.setattr(intel_refresh, "start_sync_all", lambda f: None)
    assert client.post("/api/intel/sync-all").status_code == 409
