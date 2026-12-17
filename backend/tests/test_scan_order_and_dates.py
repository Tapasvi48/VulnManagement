"""Overlapping scans of different IP sets, imported in and out of order, and first / last seen
taken from the scan data (not the upload).

Four synthetic .nessus results, as a user running 3-4 scans of overlapping IP ranges would
produce them:
    S1 (Nov 1): A, B, C report X; A also reports Y
    S2 (Nov 2): B reports X, C is clean, D reports X          (A not scanned)
    S3 (Nov 3): A and B are clean                             (C, D not scanned)
    S4 (Nov 4): C reports X again, D is clean                 (A, B not scanned)
Whatever order they are imported in, the per-host answer is the one the scan times give:
    A: X fixed by S3, Y fixed by S3   B: X fixed by S3   C: X reopened (open)   D: X fixed by S4
    X open (on C), first seen Nov 1, last seen Nov 4;  Y resolved at Nov 3, last seen Nov 1.
"""

from datetime import datetime, timezone

import pytest

from app.models.host_asset import HostAsset
from app.models.host_scan import HostScan, VulnHostState
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnEvent, VulnerabilityGroup
from app.remediation import lifecycle
from tests.test_scan_lifecycle import INFO, host, ingest, nessus  # noqa: F401 - ingest is a fixture

X = ("1001", "OpenSSL Vulnerability X")
Y = ("1002", "Apache Vulnerability Y")
IPS = {"A": "10.0.0.1", "B": "10.0.0.2", "C": "10.0.0.3", "D": "10.0.0.4"}


def _t(day: int) -> datetime:
    return datetime(2026, 11, day, 10, 0, tzinfo=timezone.utc)


def _h(name: str, items, day: int) -> str:
    return host(f"{name.lower()}.core", IPS[name], [*items, INFO], start=_t(day).strftime("%a %b %d %H:%M:%S %Y"))


SCANS = {
    1: nessus(_h("A", [X, Y], 1), _h("B", [X], 1), _h("C", [X], 1)),
    2: nessus(_h("B", [X], 2), _h("C", [], 2), _h("D", [X], 2)),
    3: nessus(_h("A", [], 3), _h("B", [], 3)),
    4: nessus(_h("C", [X], 4), _h("D", [], 4)),
}


def _host_id(db, name):
    return db.query(HostAsset.id).filter(HostAsset.host_fqdn == f"{name.lower()}.core").scalar()


def _group(db, plugin):
    return db.query(VulnerabilityGroup).filter_by(vulnerability_name=plugin[1]).one()


def _pairs(db) -> dict:
    """(plugin name, host letter) -> (status, fixed_by scan number, first, last, times reopened)."""
    names = {_host_id(db, n): n for n in IPS}
    keys = {g.group_key: g.vulnerability_name for g in db.query(VulnerabilityGroup).all()}
    return {
        (keys[s.group_key], names[s.host_asset_id]): (s.status, s.fixed_by_scan_id, s.first_seen_at, s.last_seen_at,
                                                      s.times_reopened)
        for s in db.query(VulnHostState).all()
    }


def _run(db, ingest, order):
    scans = {}
    for n in order:
        scans[n] = ingest(SCANS[n], when=_t(n)).id
    return scans


def _assert_final(db, scans):
    pairs = _pairs(db)
    x, y = X[1], Y[1]
    assert pairs[(x, "A")][:2] == ("fixed", scans[3])
    assert pairs[(y, "A")][:2] == ("fixed", scans[3])
    assert pairs[(x, "B")][:2] == ("fixed", scans[3])
    assert pairs[(x, "C")][:2] == ("open", None)
    assert pairs[(x, "C")][4] == 1  # fixed by S2, reopened by S4
    assert pairs[(x, "D")][:2] == ("fixed", scans[4])
    # Last seen is the last scan that reported it on that host - never an import time.
    assert {h: pairs[(x, h)][3] for h in "ABCD"} == {"A": _t(1), "B": _t(2), "C": _t(4), "D": _t(2)}
    assert {h: pairs[(x, h)][2] for h in "ABCD"} == {"A": _t(1), "B": _t(1), "C": _t(1), "D": _t(2)}

    gx, gy = _group(db, X), _group(db, Y)
    assert gx.solution_status != "resolved" and gx.host_count == 1
    assert (gx.first_seen_at, gx.last_seen_at) == (_t(1), _t(4))
    assert gy.solution_status == "resolved" and gy.closed_reason == "not_seen_in_scan"
    assert gy.resolved_at == _t(3)
    assert (gy.first_seen_at, gy.last_seen_at) == (_t(1), _t(1))
    # The assets' own first / last seen are their scan times.
    a = db.get(HostAsset, _host_id(db, "A"))
    c = db.get(HostAsset, _host_id(db, "C"))
    assert (a.first_seen_at, a.last_seen_at) == (_t(1), _t(3))
    assert (c.first_seen_at, c.last_seen_at) == (_t(1), _t(4))


@pytest.mark.parametrize("order", [(1, 2, 3, 4), (4, 3, 2, 1), (3, 1, 4, 2), (2, 4, 1, 3)])
def test_overlapping_scans_in_any_import_order_give_the_scan_time_answer(db, ingest, order):
    scans = _run(db, ingest, order)
    _assert_final(db, scans)
    # And it is exactly what a full replay of the history gives.
    before = _pairs(db)
    lifecycle.refresh_lob(db, "Core")
    db.expire_all()
    assert _pairs(db) == before


def test_every_prefix_of_an_out_of_order_import_matches_a_full_replay(db, ingest):
    """After each import (here oldest-last), the stored state equals replaying what is in."""
    for n in (3, 4, 1, 2):
        ingest(SCANS[n], when=_t(n))
        state = _pairs(db)
        lifecycle.refresh_lob(db, "Core")
        db.expire_all()
        assert _pairs(db) == state, f"after importing S{n}"


def test_an_older_result_imported_late_does_not_reopen_or_move_last_seen_back(db, ingest, monkeypatch):
    calls = []
    real = lifecycle.replay_scan_hosts
    monkeypatch.setattr(lifecycle, "replay_scan_hosts", lambda *a, **k: calls.append(1) or real(*a, **k))
    ingest(SCANS[3], when=_t(3))   # A, B clean on Nov 3 - nothing to close yet
    ingest(SCANS[1], when=_t(1))   # Nov 1, imported after Nov 3: A/B report X and Y
    assert calls, "an older result is replayed in its place, not applied on top"
    gy = _group(db, Y)
    # Y was found on Nov 1 and the Nov 3 scan of A no longer reports it: fixed, not open.
    assert gy.solution_status == "resolved" and gy.resolved_at == _t(3)
    assert (gy.first_seen_at, gy.last_seen_at) == (_t(1), _t(1))
    assert db.query(VulnEvent).filter_by(vulnerability_group_id=gy.id, kind="reopened").count() == 0
    # C was only in the old result: open there (no later scan of C).
    assert _pairs(db)[(X[1], "C")][0] == "open"


def test_hosts_not_in_a_later_scan_keep_their_state(db, ingest):
    ingest(SCANS[1], when=_t(1))
    ingest(SCANS[3], when=_t(3))   # only A and B
    pairs = _pairs(db)
    assert pairs[(X[1], "C")][:2] == ("open", None)
    assert pairs[(X[1], "A")][0] == "fixed" and pairs[(X[1], "B")][0] == "fixed"


# --- dates from the scan data ---------------------------------------------------------------------

CSV = (
    "Plugin,Plugin Name,IP Address,DNS Name,Severity,First Discovered,Last Observed\n"
    "1001,OpenSSL Vulnerability X,10.0.9.1,z.core,High,\"Jan 5, 2026 08:00:00 UTC\",\"Nov 20, 2026 09:00:00 UTC\"\n"
    "1002,Apache Vulnerability Y,10.0.9.1,z.core,High,\"Mar 2, 2026 08:00:00 UTC\",\"Oct 1, 2026 07:30:00 UTC\"\n"
)


def test_csv_first_discovered_and_last_observed_drive_first_and_last_seen(db, ingest, tmp_path):
    from sqlalchemy.orm import sessionmaker

    from app.ingestion.pipeline import run_ingestion
    from app.models.finding import RawFinding

    path = tmp_path / "export.csv"
    path.write_text(CSV)
    scan = ScanImport(lob_id=ingest.lob.id, filename="export.csv", file_format="tenable_csv", storage_path=str(path))
    db.add(scan)
    db.commit()
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    run_ingestion(scan.id, str(path), lambda: factory())
    db.expire_all()
    scan = db.get(ScanImport, scan.id)
    assert scan.status == "complete", scan.error_message
    nov20 = datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc)
    # The export had no scan date: it is dated by its latest Last Observed, not the upload.
    assert scan.scan_timestamp == nov20
    raw = {r.plugin_id: r for r in db.query(RawFinding).filter_by(scan_import_id=scan.id)}
    assert raw["1001"].first_discovered_at == datetime(2026, 1, 5, 8, 0, tzinfo=timezone.utc)
    assert raw["1002"].last_observed_at == datetime(2026, 10, 1, 7, 30, tzinfo=timezone.utc)
    hs = db.query(HostScan).filter_by(scan_import_id=scan.id).one()
    assert hs.scan_ended_at == nov20
    gx, gy = _group(db, X), _group(db, Y)
    assert (gx.first_seen_at, gx.last_seen_at) == (datetime(2026, 1, 5, 8, 0, tzinfo=timezone.utc), nov20)
    assert (gy.first_seen_at, gy.last_seen_at) == (datetime(2026, 3, 2, 8, 0, tzinfo=timezone.utc),
                                                    datetime(2026, 10, 1, 7, 30, tzinfo=timezone.utc))
    asset = db.get(HostAsset, hs.host_asset_id)
    assert (asset.first_seen_at, asset.last_seen_at) == (nov20, nov20)

    # A later .nessus of the host reports X again: first seen stays the scanner's Jan 5.
    ingest(nessus(host("z.core", "10.0.9.1", [X, INFO], start="Wed Dec 02 10:00:00 2026")),
           when=datetime(2026, 12, 2, 10, tzinfo=timezone.utc))
    gx = _group(db, X)
    assert gx.first_seen_at == datetime(2026, 1, 5, 8, 0, tzinfo=timezone.utc)
    assert gx.last_seen_at == datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)


def test_editing_a_vulnerability_is_not_a_sighting(db, ingest):
    from app.remediation import deadlines

    ingest(SCANS[1], when=_t(1))
    g = _group(db, X)
    seen = g.last_seen_at
    deadlines.set_status(db, g, "in_progress", actor="tester", reason="working on it")
    g.assignee = "someone"
    db.commit()
    db.expire_all()
    assert _group(db, X).last_seen_at == seen == _t(1)


def test_scan_date_parser_formats():
    from app.ingestion.scan_dates import parse_scan_date

    utc = timezone.utc
    assert parse_scan_date("Nov 13, 2026 10:00:00 UTC") == datetime(2026, 11, 13, 10, tzinfo=utc)
    assert parse_scan_date("Mar 4, 2024 06:38:21 EST") == datetime(2024, 3, 4, 11, 38, 21, tzinfo=utc)
    assert parse_scan_date("2026-11-13T10:00:00Z") == datetime(2026, 11, 13, 10, tzinfo=utc)
    assert parse_scan_date("2026-11-13 10:00:00") == datetime(2026, 11, 13, 10, tzinfo=utc)
    assert parse_scan_date("13/11/2026 10:00") == datetime(2026, 11, 13, 10, tzinfo=utc)
    assert parse_scan_date("Thu Nov 12 10:00:00 2026") == datetime(2026, 11, 12, 10, tzinfo=utc)
    assert parse_scan_date(str(int(datetime(2026, 1, 2, tzinfo=utc).timestamp()))) == datetime(2026, 1, 2, tzinfo=utc)
    assert parse_scan_date("not a date") is None
    assert parse_scan_date("Jan 1, 1970 00:00:00 UTC") is None  # an unset scanner date
    assert parse_scan_date("Jan 1, 2099 00:00:00 UTC") is None  # a clock error


def test_backfill_recomputes_scan_dates_for_data_imported_before(db, ingest, tmp_path):
    """Data as an older version left it (no raw dates, CSV hosts dated by the upload, group
    dates = import time / now()) is put back to what a fresh import gives."""
    from sqlalchemy import text
    from sqlalchemy.orm import sessionmaker

    from app.ingestion.pipeline import run_ingestion
    from app.remediation.seen_backfill import backfill_scan_dates

    ingest(SCANS[1], when=_t(1))
    ingest(SCANS[3], when=_t(3))
    path = tmp_path / "export.csv"
    path.write_text(CSV)
    scan = ScanImport(lob_id=ingest.lob.id, filename="export.csv", file_format="tenable_csv", storage_path=str(path))
    db.add(scan)
    db.commit()
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    run_ingestion(scan.id, str(path), lambda: factory())
    db.expire_all()

    def snapshot():
        db.expire_all()
        return (
            sorted((str(g.group_key), g.first_seen_at, g.last_seen_at, g.solution_status, g.host_count)
                   for g in db.query(VulnerabilityGroup).all()),
            sorted((str(s.group_key), str(s.host_asset_id), s.status, s.first_seen_at, s.last_seen_at)
                   for s in db.query(VulnHostState).all()),
            sorted((str(h.id), h.first_seen_at, h.last_seen_at) for h in db.query(HostAsset).all()),
            sorted((str(s.id), s.scan_timestamp) for s in db.query(ScanImport).all()),
        )

    fresh = snapshot()
    # What the previous version stored.
    db.execute(text("UPDATE raw_finding SET first_discovered_at = NULL, last_observed_at = NULL"))
    db.execute(text("UPDATE host_scan hs SET scan_started_at = s.uploaded_at, scan_ended_at = s.uploaded_at "
                    "FROM scan_import s WHERE s.id = hs.scan_import_id AND s.file_format = 'tenable_csv'"))
    db.execute(text("UPDATE scan_import SET scan_timestamp = NULL WHERE file_format = 'tenable_csv'"))
    db.execute(text("UPDATE vulnerability_group SET first_seen_at = now(), last_seen_at = now()"))
    db.execute(text("UPDATE vuln_host_state SET first_seen_at = now(), last_seen_at = now()"))
    db.execute(text("UPDATE host_asset SET first_seen_at = now(), last_seen_at = now()"))
    db.commit()
    assert snapshot() != fresh

    report = backfill_scan_dates(db, batch=1)
    assert report["raw_finding_dates"]["result"] == 2
    assert report["host_scan_times"]["result"] == 1 and report["scan_timestamps"]["result"] == 1
    assert snapshot() == fresh
    # Again: nothing left to change.
    again = backfill_scan_dates(db)
    assert again["raw_finding_dates"]["result"] == 0 and again["asset_dates"]["result"] == 0
