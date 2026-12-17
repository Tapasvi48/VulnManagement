"""Scan and inventory imports of one line of business, in either order and at the same time,
end in the same state; jobs a restart cut off end with a clear status; an inventory that
changes no scanned host does not regroup or rescore the LOB.

The state checked each time: one asset per machine (nothing unified by IP alone - a KVM host
and its VM share an IP here), the scanned hosts carry the inventory's node type and are in the
inventory, every vulnerability of the LOB is grouped by that node type and scored, and no job
is left running."""

import io
import json
import threading
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import sessionmaker

import app.prioritization.pipeline as prio
from app.ingestion import jobs
from app.ingestion.inventory_matcher import run_inventory_match
from app.ingestion.pipeline import run_ingestion
from app.models.host_asset import HostAsset
from app.models.inventory_import import InventoryImport
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup

# Six nodes; kvm01 and its VM vm01 share 10.30.0.10. The scan reports five of them (by IP and
# DNS name) plus a host the inventory does not know.
INV_HEADERS = ["Network Element Inventory", "", "", "", ""]
INV_COLUMNS = ["NE Name", "Mgmt IP", "FQDN", "Element Type", "Vendor"]
INV_ROWS = [
    ("mme01", "10.30.0.1", "mme01.core.example", "MME", "Ericsson"),
    ("amf01", "10.30.0.2", "amf01.core.example", "AMF", "Nokia"),
    ("hss01", "10.30.0.3", "hss01.core.example", "HSS", "Ericsson"),
    ("kvm01", "10.30.0.10", "kvm01.core.example", "KVM Host", "HPE"),
    ("vm01", "10.30.0.10", "vm01.core.example", "VM", "HPE"),
    ("spare01", "10.30.0.99", "spare01.core.example", "Router", "Cisco"),
]
INV_FIELDS = {"node_name": "NE Name", "ip": "Mgmt IP", "domain_name": "FQDN", "node_type": "Element Type",
              "oem": "Vendor"}
SCAN_HOSTS = [("10.30.0.1", "mme01.core.example"), ("10.30.0.2", "amf01.core.example"),
              ("10.30.0.3", "hss01.core.example"), ("10.30.0.10", "kvm01.core.example"),
              ("10.30.0.10", "vm01.core.example"), ("172.16.9.9", "rogue.dmz.example")]
PLUGINS = [("5001", "OpenSSH < 9.6 multiple vulnerabilities", "High", "CVE-2023-48795"),
           ("5002", "TLS 1.0 enabled", "Medium", ""),
           ("5003", "Apache httpd outdated", "Critical", "CVE-2021-41773")]


def _csv(header, rows, title=None) -> bytes:
    out = io.StringIO()
    if title:
        out.write(title + "\n")
    out.write(",".join(header) + "\n")
    for row in rows:
        out.write(",".join(row) + "\n")
    return out.getvalue().encode()


INVENTORY = _csv(INV_COLUMNS, INV_ROWS, title="Network Element Inventory - Core")
SCAN = _csv(["Plugin ID", "Name", "Risk", "CVE", "Host", "DNS Name", "Port"],
            [(p, n, r, c, ip, dns, "22") for ip, dns in SCAN_HOSTS for p, n, r, c in PLUGINS])


@pytest.fixture()
def env(db, tmp_path, monkeypatch):
    from app.api.routes import inventory as inventory_routes
    from app.api.routes import scans as scan_routes
    from app.config import settings

    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")  # scoring reads the feeds' caches only, never the network
    real = prio.prioritize_dedup_keys
    scored: list[set] = []

    def one_session_scoring(session, keys, *a, **k):
        scored.append(set(keys))
        k["session_factory"] = None  # the test's single connection
        return real(session, keys, *a, **k)

    monkeypatch.setattr(prio, "prioritize_dedup_keys", one_session_scoring)
    monkeypatch.setattr(prio, "start_public_enrichment", lambda *a, **k: None)
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    monkeypatch.setattr(scan_routes, "SessionLocal", lambda: factory())
    monkeypatch.setattr(inventory_routes, "SessionLocal", lambda: factory())
    monkeypatch.setattr(scan_routes, "_new_cve_intel", lambda: None)
    lob = LineOfBusiness(name="Packet Core Jobs")
    db.add(lob)
    db.commit()
    return {"lob": lob, "factory": lambda: factory(), "scored": scored, "tmp": tmp_path}


def _upload_inventory(client, lob):
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", INVENTORY)},
                    data={"fields": json.dumps(INV_FIELDS), "header_row": "2"})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _upload_scan(client, lob):
    r = client.post("/api/scans/upload", files={"file": ("core.csv", SCAN)}, data={"lob_id": str(lob.id)})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _assert_end_state(client, db, lob):
    db.expire_all()
    hosts = db.query(HostAsset).filter(HostAsset.lob == lob.name).all()
    # 6 inventory nodes + the rogue host: one asset each, kvm01 and vm01 kept apart.
    assert len(hosts) == 7, sorted((h.host_fqdn, h.host_ip) for h in hosts)
    by_fqdn = {h.host_fqdn: h for h in hosts}
    assert by_fqdn["kvm01.core.example"].id != by_fqdn["vm01.core.example"].id
    assert by_fqdn["kvm01.core.example"].node_type == "KVM Host" and by_fqdn["vm01.core.example"].node_type == "VM"
    assert by_fqdn["mme01.core.example"].node_type == "MME" and (by_fqdn["mme01.core.example"].scan_count or 0) > 0
    assert by_fqdn["spare01.core.example"].node_type == "Router" and not by_fqdn["spare01.core.example"].scan_count
    assert by_fqdn["rogue.dmz.example"].node_type is None

    listed = client.get("/api/hosts", params={"lob": lob.name, "limit": 100}).json()["items"]
    flags = {h["host_fqdn"]: h["in_inventory"] for h in listed}
    assert flags["mme01.core.example"] is True and flags["vm01.core.example"] is True
    assert flags["rogue.dmz.example"] is False

    groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.lob == lob.name).all()
    # 3 plugins x (MME, AMF, HSS, KVM Host, VM, unclassified rogue) = 18 vulnerabilities.
    assert len(groups) == 18
    assert {g.node_type for g in groups} == {"MME", "AMF", "HSS", "KVM Host", "VM", "Unclassified"}
    assert all(g.risk_score is not None for g in groups), [g.dedup_key for g in groups if g.risk_score is None]
    total = client.get("/api/vulnerabilities", params={"lob": lob.name}).json()["total"]
    assert total == 18

    running = db.query(ScanImport).filter(ScanImport.status.in_(jobs.ACTIVE_STATUSES)).count()
    running += db.query(InventoryImport).filter(InventoryImport.status.in_(("queued", "matching"))).count()
    assert running == 0
    jobs_list = client.get("/api/imports/jobs").json()["items"]
    assert jobs_list and not any(j["active"] for j in jobs_list)
    assert {j["kind"] for j in jobs_list} == {"scan", "inventory"}
    assert all(j["lob_name"] == lob.name for j in jobs_list)


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_inventory_then_scan(client, db, env):
    lob = env["lob"]
    inv_id = _upload_inventory(client, lob)
    inv = client.get(f"/api/inventory/{inv_id}", params={"sample": "false"}).json()
    assert inv["status"] == "complete" and inv["progress"]["stage"] == "done" and inv["progress"]["percent"] == 100
    assert inv["sample_rows"] == [] and inv["finished_at"]
    # Nothing scanned yet: no vulnerability to regroup or rescore.
    assert inv["progress"]["regrouped"] is False and inv["progress"]["rescored"] == 0
    scan_id = _upload_scan(client, lob)
    assert client.get(f"/api/scans/{scan_id}").json()["status"] == "complete"
    _assert_end_state(client, db, lob)


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_scan_then_inventory_and_reapplying_it_changes_nothing(client, db, env):
    lob = env["lob"]
    _upload_scan(client, lob)
    db.expire_all()
    assert {g.node_type for g in db.query(VulnerabilityGroup).filter(VulnerabilityGroup.lob == lob.name)} == {"Unclassified"}
    env["scored"].clear()
    inv_id = _upload_inventory(client, lob)
    inv = client.get(f"/api/inventory/{inv_id}", params={"sample": "false"}).json()
    assert inv["status"] == "complete", inv["error_message"]
    assert inv["matched_count"] == 5 and inv["unmatched_count"] == 1
    p = inv["progress"]
    assert p["regrouped"] is True and p["rescored"] > 0 and p["rows"] == 6 and p["rows_total"] == 6
    assert set(p["stage_seconds"]) >= {"reading", "matching", "regrouping", "scoring"}
    assert env["scored"] and env["scored"][-1]
    _assert_end_state(client, db, lob)

    # The same inventory again: no scanned host's facts change, so nothing is regrouped or
    # rescored (it used to rebuild and rescore the whole LOB every time).
    env["scored"].clear()
    r = client.post(f"/api/inventory/{inv_id}/resume")
    assert r.status_code == 200, r.text
    again = client.get(f"/api/inventory/{inv_id}", params={"sample": "false"}).json()
    assert again["status"] == "complete" and again["progress"]["regrouped"] is False
    assert again["progress"]["rescored"] == 0 and env["scored"] == []
    _assert_end_state(client, db, lob)


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_scan_and_inventory_at_the_same_time_run_one_after_the_other(db, env, monkeypatch):
    """Both uploaded together: the inventory waits (queued) for the scan's job instead of
    resolving hosts against a half-imported LOB - interleaved, the scan and the inventory each
    created their own assets for the same machines and the scan's vulnerabilities never got
    a node type."""
    from fastapi.testclient import TestClient

    import app.grouping.pipeline as grouping
    import app.ingestion.pipeline as ingest
    from app.api.deps import get_db
    from app.main import app

    lob, factory = env["lob"], env["factory"]
    scan_path = env["tmp"] / "core.csv"
    scan_path.write_bytes(SCAN)
    inv_path = env["tmp"] / "cmdb.csv"
    inv_path.write_bytes(INVENTORY)
    scan = ScanImport(lob_id=lob.id, filename="core.csv", file_format="tenable_csv", storage_path=str(scan_path),
                      status="pending", progress={"stage": "uploaded"})
    inv = InventoryImport(lob_id=lob.id, filename="cmdb.csv", file_format="csv", storage_path=str(inv_path),
                          status="matching", detected_columns=INV_COLUMNS,
                          column_mapping={"fields": INV_FIELDS, "header_row": 2}, row_count=6)
    db.add_all([scan, inv])
    db.commit()

    # The scan's job stops inside its grouping stage (holding the LOB's job lock) until released.
    in_grouping, release = threading.Event(), threading.Event()
    real_group = grouping.group_scan_findings

    def paused_group(*a, **k):
        in_grouping.set()
        assert release.wait(20)
        return real_group(*a, **k)

    monkeypatch.setattr(ingest, "group_scan_findings", paused_group)
    queued = threading.Event()
    real_lock = jobs.lob_job_lock

    def lock_reporting_queued(session, key, on_wait=None):
        def waiting():
            if on_wait is not None:
                on_wait()
            queued.set()
        return real_lock(session, key, on_wait=waiting)

    monkeypatch.setattr(jobs, "lob_job_lock", lock_reporting_queued)

    t_scan = threading.Thread(target=run_ingestion, args=(scan.id, str(scan_path), factory))
    t_scan.start()
    t_inv = threading.Thread(target=run_inventory_match, args=(inv.id, factory))
    try:
        assert in_grouping.wait(20)
        t_inv.start()
        assert queued.wait(20)
        db.expire_all()
        waiting = db.get(InventoryImport, inv.id)
        assert waiting.status == "queued" and waiting.progress["stage"] == "queued"
    finally:
        release.set()  # never leave a job thread behind on the shared test connection
        t_scan.join(120)
        if t_inv.is_alive() or t_inv.ident:
            t_inv.join(120)
    assert not t_scan.is_alive() and not t_inv.is_alive()

    db.expire_all()
    assert db.get(ScanImport, scan.id).status == "complete"
    assert db.get(InventoryImport, inv.id).status == "complete"
    app.dependency_overrides[get_db] = lambda: db
    try:
        with TestClient(app) as client:
            _assert_end_state(client, db, lob)
    finally:
        app.dependency_overrides.clear()


def test_restart_gives_cut_off_jobs_a_clear_status_and_an_inventory_can_be_resumed(client, db, env):
    lob = env["lob"]
    old = datetime.now(timezone.utc) - timedelta(minutes=10)
    inv_path = env["tmp"] / "cmdb.csv"
    inv_path.write_bytes(INVENTORY)
    inv = InventoryImport(lob_id=lob.id, filename="cmdb.csv", file_format="csv", storage_path=str(inv_path),
                          status="matching", detected_columns=INV_COLUMNS, heartbeat_at=old,
                          column_mapping={"fields": INV_FIELDS, "header_row": 2}, row_count=6,
                          progress={"stage": "matching", "percent": 30.0})
    parsing = ScanImport(lob_id=lob.id, filename="a.csv", file_format="tenable_csv", storage_path="/nonexistent",
                         status="parsing", rows_committed=120, heartbeat_at=old)
    scoring = ScanImport(lob_id=lob.id, filename="b.csv", file_format="tenable_csv", storage_path="/nonexistent",
                         status="complete", heartbeat_at=old, progress={"stage": "scoring", "percent": 90.0})
    db.add_all([inv, parsing, scoring])
    db.commit()

    assert jobs.mark_interrupted(db) == 3
    db.expire_all()
    cut = db.get(InventoryImport, inv.id)
    assert cut.status == "failed" and "restart" in cut.error_message and cut.finished_at is not None
    assert cut.progress["stage"] == "failed"
    p = db.get(ScanImport, parsing.id)
    assert p.status == "interrupted" and "120" in p.error_message
    s = db.get(ScanImport, scoring.id)
    assert s.status == "complete" and s.progress["stage"] == "done" and "Scoring was interrupted" in s.error_message
    assert not any(j["active"] for j in client.get("/api/imports/jobs").json()["items"])
    assert jobs.mark_interrupted(db) == 0  # nothing left to mark

    r = client.post(f"/api/inventory/{inv.id}/resume")
    assert r.status_code == 200, r.text
    db.expire_all()  # the job wrote through its own session; the test shares one with the API
    done = client.get(f"/api/inventory/{inv.id}", params={"sample": "false"}).json()
    assert done["status"] == "complete" and done["error_message"] is None and done["row_count"] == 6
    assert client.post(f"/api/inventory/{inv.id}/resume").status_code == 200  # complete can be re-run too

    # A job whose heartbeat is fresh may belong to another live process: left alone.
    live = InventoryImport(lob_id=lob.id, filename="c.csv", file_format="csv", storage_path=str(inv_path),
                           status="matching", detected_columns=INV_COLUMNS, heartbeat_at=datetime.now(timezone.utc),
                           column_mapping={"fields": INV_FIELDS}, row_count=6)
    db.add(live)
    db.commit()
    assert jobs.mark_interrupted(db) == 0
    assert client.post(f"/api/inventory/{live.id}/resume").status_code == 409
