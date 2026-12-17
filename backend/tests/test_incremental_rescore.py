"""After a scan or an inventory import only the affected vulnerabilities are regrouped and
rescored - and the result is exactly what a full regroup and a full rescore give.

* an inventory that classifies some scanned hosts moves only THEIR findings
  (app/grouping/pipeline.py::regroup_hosts) and replays only their lifecycle;
* a rescan rescores only what it changed: new or changed groups, groups whose open hosts
  changed, unscored groups and groups to which it added a scanner fact the score reads
  (app/prioritization/pipeline.py::keys_needing_rescore).
"""

import json

import pytest
from sqlalchemy.orm import sessionmaker

import app.prioritization.pipeline as prio
from app.grouping.pipeline import regroup_lob
from app.models.host_scan import VulnHostState
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup
from tests.test_scale_imports import INV_FIELDS, INV_HEADERS, _tenable_csv, _tenable_row

PLUGINS = [
    ("97833", "MS17-010: Security Update for Microsoft Windows SMB Server", "CVE-2017-0143,CVE-2017-0144", "8.1",
     "Critical"),
    ("51192", "SSL Certificate Cannot Be Trusted", "", "6.4", "Medium"),
    ("104743", "TLS Version 1.0 Protocol Detection", "", "6.5", "Medium"),
    ("156164", "Apache Log4Shell RCE", "CVE-2021-44228", "10.0", "Critical"),
]


def _host(i: int) -> dict:
    return {"IP Address": f"10.30.0.{i + 1}", "DNS Name": f"node{i:02d}.core.example", "NetBIOS Name": f"NODE{i:02d}",
            "MAC Address": f"00:50:56:aa:bb:{i:02x}", "Host ID": f"4a2c1e9e-0000-4000-8000-{i:012d}"}


def _row(i: int, plugin: tuple, **over) -> dict:
    pid, name, cves, cvss, sev = plugin
    return _tenable_row(**{**_host(i), "Plugin": pid, "Plugin Name": name, "CVE": cves, "CVSS V3 Base Score": cvss,
                           "Severity": sev, "Vulnerability Priority Rating": "6.0", "Exploit Frameworks": "",
                           "Accept Risk Comment": "", "Exploit?": "No", "Exploit Ease": "", **over})


def _inventory(rows: list[tuple[int, str]]) -> bytes:
    lines = [",".join(INV_HEADERS)]
    for i, node_type in rows:
        h = _host(i)
        lines.append(f"{h['IP Address']},{h['DNS Name']},{node_type},{h['NetBIOS Name']},Ericsson,Ericsson MS,"
                     f"RHEL 8.6,R1,SN{i:05d},Site-1")
    return ("\n".join(lines) + "\n").encode()


@pytest.fixture()
def env(db, tmp_path, monkeypatch):
    from app.api.routes import inventory as inventory_routes
    from app.api.routes import scans as scan_routes
    from app.config import settings

    # Real scoring, on the test session, with no public feed reachable.
    monkeypatch.setattr(settings, "ai_scoring_workers", 1)
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")  # never reach a public feed
    monkeypatch.setattr(prio, "get_epss_scores", lambda _db, cves: {c: (0.5, 0.9) for c in cves})
    monkeypatch.setattr(prio, "get_kev_cve_set", lambda *_a, **_k: {"CVE-2021-44228"})
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    monkeypatch.setattr(scan_routes, "SessionLocal", lambda: factory())
    monkeypatch.setattr(inventory_routes, "SessionLocal", lambda: factory())
    lob = LineOfBusiness(name="Packet Core")
    db.add(lob)
    db.commit()
    return lob


def _scan(client, lob, name: str, rows: list[dict]) -> dict:
    r = client.post("/api/scans/upload", data={"lob_id": str(lob.id)}, files={"file": (name, _tenable_csv(rows))})
    assert r.status_code == 200, r.text
    job = client.get(f"/api/scans/{r.json()['id']}").json()
    assert job["status"] == "complete", job
    return job


def _snapshot(db) -> dict:
    db.expire_all()
    groups = {
        g.group_key: (g.dedup_key, g.node_type, g.max_severity, g.max_cvss_v3, g.max_cvss_v2, tuple(g.cve_list or ()),
                      g.host_count, g.first_seen_at, g.solution_status, g.owner, g.risk_score, g.priority_bucket,
                      tuple(sorted(g.tags or ())), json.dumps(g.score_breakdown, sort_keys=True, default=str))
        for g in db.query(VulnerabilityGroup)
    }
    states = sorted(
        (s.group_key, str(s.host_asset_id), s.status, s.first_seen_at, s.last_seen_at, s.fixed_at, s.times_reopened)
        for s in db.query(VulnHostState)
    )
    return {"groups": groups, "states": states}


def _full(db, lob) -> dict:
    """What a full regroup of the LOB and a full rescore of every vulnerability give."""
    regroup_lob(db, lob.id)
    prio.prioritize_dedup_keys(db, {g.dedup_key for g in db.query(VulnerabilityGroup)}, max_workers=1)
    return _snapshot(db)


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_inventory_and_rescan_touch_only_what_changed_and_match_a_full_rebuild(client, db, env):
    lob = env
    # Scan 1: ten hosts, four plugins each.
    job1 = _scan(client, lob, "scan1.csv", [_row(i, p) for i in range(10) for p in PLUGINS])
    assert job1["groups_total"] == 4
    db.expire_all()
    assert all(g.risk_score is not None for g in db.query(VulnerabilityGroup))

    # Inventory: four of the ten hosts get a node type; only their findings move.
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload",
                    files={"file": ("cmdb.csv", _inventory([(0, "MME"), (1, "MME"), (2, "HSS"), (3, "HSS")]))},
                    data={"fields": json.dumps(INV_FIELDS)})
    assert r.status_code == 200, r.text
    inv = client.get(f"/api/inventory/{r.json()['id']}").json()
    progress = inv.get("progress") or {}
    assert progress.get("hosts_changed") == 4 and progress.get("hosts_regrouped") == 4, progress
    after_inventory = _snapshot(db)
    assert len(after_inventory["groups"]) == 12  # 4 plugins x (Unclassified, MME, HSS)
    assert after_inventory == _full(db, lob)

    # Scan 2, the same hosts: one host fixed nothing new; host 4 gains a plugin, host 5 reports
    # a higher VPR and an exploit framework for TLS 1.0 - the rest is identical.
    rows = [_row(i, p) for i in range(10) for p in PLUGINS]
    rows.append(_row(4, ("42873", "SSL Medium Strength Cipher Suites Supported (SWEET32)", "CVE-2016-2183", "7.5",
                         "High")))
    rows = [
        _row(5, PLUGINS[2], **{"Vulnerability Priority Rating": "9.1", "Exploit Frameworks": "Metasploit"})
        if r["Plugin"] == PLUGINS[2][0] and r["IP Address"] == "10.30.0.6" else r
        for r in rows
    ]
    job2 = _scan(client, lob, "scan2.csv", rows)
    db.expire_all()
    scan2 = db.get(ScanImport, job2["id"])
    progress = scan2.progress or {}
    # 13 vulnerabilities in the scan; rescored: the new one (SWEET32, Unclassified) and TLS 1.0
    # on Unclassified hosts (a new fact) - not the ten that did not change.
    assert scan2.groups_total == 13
    assert progress.get("rescored") == 2 and progress.get("unchanged") == 11, progress
    assert scan2.groups_prioritized == 13
    after_rescan = _snapshot(db)
    tls = next(v for k, v in after_rescan["groups"].items() if k.startswith("tls version 1.0") and "|-|" in k)
    assert '"vpr_score": 9.1' in tls[-1]
    assert after_rescan == _full(db, lob)


def test_regroup_hosts_moves_only_those_hosts_and_matches_a_full_regroup(client, db, env):
    from app.grouping.pipeline import regroup_hosts
    from app.ingestion.inventory_matcher import _dedup_keys_of_hosts, _identity
    from app.models.host_asset import HostAsset

    lob = env
    _scan(client, lob, "scan1.csv", [_row(i, p) for i in range(6) for p in PLUGINS[:3]]
          + [_row(5, PLUGINS[3])])
    db.expire_all()
    hosts = {h.netbios_name: h for h in db.query(HostAsset)}
    # NODE05 alone carries Log4Shell: moving it empties the Unclassified Log4Shell group,
    # which hands its history to the MME one.
    moved = [hosts["NODE01"].id, hosts["NODE05"].id]
    before_keys = _dedup_keys_of_hosts(db, set(moved) | {hosts["NODE02"].id})
    hosts["NODE01"].node_type = "MME"
    hosts["NODE05"].node_type = "MME"
    hosts["NODE02"].internet_exposed = True  # a score fact only: rescored, not regrouped
    db.commit()
    assert _identity(("MME", None, "x", None, None, None, {})) != _identity(("HSS", None, "x", None, None, None, {}))
    assert _identity(("MME", None, "x", "high", True, None, {})) == _identity(("MME", None, "x", None, None, None, {}))

    touched = regroup_hosts(db, lob.id, moved)
    touched |= before_keys | _dedup_keys_of_hosts(db, set(moved) | {hosts["NODE02"].id})
    prio.prioritize_dedup_keys(db, touched, max_workers=1)
    partial = _snapshot(db)
    assert not any(k.startswith("apache log4shell rce|-|") for k in partial["groups"])
    assert partial == _full(db, lob)
