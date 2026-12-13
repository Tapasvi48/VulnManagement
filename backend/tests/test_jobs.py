"""Background ingestion jobs (app/ingestion/jobs.py): cancel mid-file, resume from the last
committed row without duplicates, progress, restart recovery, and the upload size limits."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import sessionmaker

import app.ingestion.pipeline as ingest_pipeline
import app.prioritization.pipeline as prio
from app.ingestion import jobs
from app.ingestion.pipeline import run_ingestion
from app.models.finding import RawFinding
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup
from tests.test_scan_lifecycle import host, nessus

HOSTS, ITEMS = 60, 10  # 600 findings, in batches of 100


@pytest.fixture()
def setup(db, tmp_path, monkeypatch):
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: True)
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: [])
    monkeypatch.setattr(ingest_pipeline, "BATCH_SIZE", 100)
    lob = LineOfBusiness(name="Jobs")
    db.add(lob)
    db.flush()
    items = [(str(2000 + i), f"Plugin {i}") for i in range(ITEMS)]
    content = nessus(*(host(name=f"node{h:03d}.example", ip=f"10.9.{h // 200}.{h % 200}", items=items)
                       for h in range(HOSTS)))
    path = tmp_path / "big.nessus"
    path.write_text(content)
    scan = ScanImport(lob_id=lob.id, filename=path.name, file_format="nessus_xml", storage_path=str(path),
                      scan_timestamp=datetime(2026, 11, 1, tzinfo=timezone.utc))
    db.add(scan)
    db.commit()
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    return scan, str(path), (lambda: factory())


def test_cancel_mid_file_then_resume_completes_without_duplicates(db, setup, monkeypatch):
    scan, path, factory = setup
    real = jobs.check_cancel
    calls = {"n": 0}

    def cancel_on_third_batch(session, scan_id):
        calls["n"] += 1
        if calls["n"] == 3:
            raise jobs.JobCancelled()
        return real(session, scan_id)

    monkeypatch.setattr(jobs, "check_cancel", cancel_on_third_batch)
    run_ingestion(scan.id, path, factory)
    db.expire_all()
    cancelled = db.get(ScanImport, scan.id)
    assert cancelled.status == "cancelled", cancelled.error_message
    assert 0 < cancelled.rows_committed < HOSTS * ITEMS
    assert cancelled.progress["stage"] in ("parsing", "inserting")
    partial = db.query(RawFinding).filter_by(scan_import_id=scan.id).count()
    assert partial == cancelled.rows_committed

    monkeypatch.setattr(jobs, "check_cancel", real)
    run_ingestion(scan.id, path, factory, True)
    db.expire_all()
    done = db.get(ScanImport, scan.id)
    assert done.status == "complete", done.error_message
    assert done.attempts == 2 and done.finished_at is not None
    assert done.progress["stage"] == "done" and done.progress["percent"] == 100.0
    assert db.query(RawFinding).filter_by(scan_import_id=scan.id).count() == HOSTS * ITEMS
    groups = db.query(VulnerabilityGroup).all()
    assert len(groups) == ITEMS
    assert all(g.host_count == HOSTS for g in groups)


def test_cancel_and_resume_endpoints_check_the_state(client, db, setup):
    scan, _path, _factory = setup
    scan.status = "complete"
    db.commit()
    assert client.post(f"/api/scans/{scan.id}/cancel").status_code == 409
    assert client.post(f"/api/scans/{scan.id}/resume").status_code == 409

    scan.status = "parsing"
    db.commit()
    r = client.post(f"/api/scans/{scan.id}/cancel")
    assert r.status_code == 200 and r.json()["cancel_requested"] is True
    with pytest.raises(jobs.JobCancelled):
        jobs.check_cancel(db, scan.id)


def test_restart_marks_stale_active_jobs_interrupted(db, setup):
    scan, _path, _factory = setup
    scan.status = "parsing"
    scan.rows_committed = 300
    scan.heartbeat_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    db.commit()
    assert jobs.mark_interrupted(db) == 1
    db.expire_all()
    stale = db.get(ScanImport, scan.id)
    assert stale.status == "interrupted" and "300" in stale.error_message

    stale.status = "parsing"
    stale.heartbeat_at = datetime.now(timezone.utc)  # a live job in another process
    db.commit()
    assert jobs.mark_interrupted(db) == 0


def test_one_job_per_lob_waits_and_reports_queued(db):
    import threading

    order = []
    waited = threading.Event()
    with jobs.lob_job_lock(db, "lob-x"):
        def second():
            with jobs.lob_job_lock(db, "lob-x", on_wait=waited.set):
                order.append("second")

        t = threading.Thread(target=second)
        t.start()
        assert waited.wait(5)
        order.append("first")
    t.join(5)
    assert order == ["first", "second"]
    with jobs.lob_job_lock(db, "lob-y"):  # another LOB is not blocked
        pass


def test_upload_over_the_limit_is_refused(client, db, monkeypatch, tmp_path):
    from app.api.routes import scans
    from app.config import settings

    lob = LineOfBusiness(name="Upload limits")
    db.add(lob)
    db.commit()
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))

    # Declared size over the limit: refused before the body is read.
    monkeypatch.setattr(settings, "max_upload_mb", 0)
    big = b"x" * (2 * 1024 * 1024)
    r = client.post("/api/scans/upload", data={"lob_id": str(lob.id)}, files={"file": ("a.nessus", big)})
    assert r.status_code == 413

    # Streamed size over the limit (a chunked upload has no Content-Length): stopped while
    # writing, and the partial file is removed.
    monkeypatch.setattr(settings, "max_upload_mb", 100)
    monkeypatch.setattr(scans, "MAX_UPLOAD_BYTES", 1000)
    r = client.post("/api/scans/upload", data={"lob_id": str(lob.id)}, files={"file": ("a.nessus", b"y" * 5000)})
    assert r.status_code == 413
    assert list(tmp_path.iterdir()) == []
