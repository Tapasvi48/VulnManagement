"""The set-based regroup paths: new groups inserted in bulk with the model's defaults, old
groups handed over and deleted in bulk, the lifecycle replay written with COPY and applied
with one UPDATE."""

import pytest

from app.grouping.pipeline import regroup_lob
from app.models.contact import Contact
from app.models.host_scan import VulnHostState
from app.models.remediation import RemediationTicket
from app.models.solution_status import DEFAULT_SOLUTION_STATUS
from app.models.vulnerability_group import VulnEvent, VulnerabilityGroup
from app.remediation.lifecycle import apply_lifecycle
from tests.test_scan_lifecycle import X, _inventory, host, ingest, nessus  # noqa: F401


def _x_groups(db):
    db.expire_all()
    return db.query(VulnerabilityGroup).filter(VulnerabilityGroup.vulnerability_name == X[1]).all()


def test_new_group_gets_the_model_defaults(db, ingest, monkeypatch):
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: ["node_type", "oem_vendor"])
    ingest(nessus(host(ip="10.0.0.1", items=[X])))
    (group,) = _x_groups(db)
    assert group.solution_status == DEFAULT_SOLUTION_STATUS
    assert group.priority_source == "unscored"
    assert (group.tags, group.cwe_ids, group.exploit_sources, group.user_tags) == ([], [], [], [])
    assert (group.score_breakdown, group.exploit_links, group.remediation) == ({}, {}, {})
    assert group.is_kev is False and group.followup_count == 0
    assert group.host_count == 1 and group.first_seen_at is not None and group.last_seen_at is not None


def test_inventory_change_hands_status_events_and_tickets_to_the_new_group(db, ingest, tmp_path, monkeypatch):
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: ["node_type", "oem_vendor"])
    _inventory(db, tmp_path, ingest.lob, "10.0.0.1,MME,Core Ops\n10.0.0.2,HLR,Core Ops\n")
    ingest(nessus(host(ip="10.0.0.1", items=[X]), host(ip="10.0.0.2", items=[X])))
    groups = {g.node_type: g for g in _x_groups(db)}
    assert set(groups) == {"MME", "HLR"}
    contact = Contact(name="Core NOC", email="noc@example.invalid")
    db.add(contact)
    db.flush()
    for g in groups.values():
        g.vendor_name = "Nokia"
        g.priority_bucket, g.risk_score = "P2", 70.0
        db.add(VulnEvent(vulnerability_group_id=g.id, kind="note", detail=f"TAC {g.node_type}", actor="user"))
        # Both old groups have a ticket for the same contact: only one may move (unique).
        db.add(RemediationTicket(vulnerability_group_id=g.id, contact_id=contact.id))
    db.commit()
    old_ids = {g.id for g in groups.values()}

    # Both hosts become the same node type: the two vulnerabilities become one.
    _inventory(db, tmp_path, ingest.lob, "10.0.0.1,SGW,Core Ops\n10.0.0.2,SGW,Core Ops\n")
    (group,) = _x_groups(db)
    assert group.node_type == "SGW" and group.id not in old_ids
    assert db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id.in_(old_ids)).count() == 0
    assert group.host_count == 2
    # Each old group's findings all moved here, so each handed over its history.
    assert group.vendor_name == "Nokia"
    assert (group.priority_bucket, group.risk_score) == ("P2", 70.0)  # the last score, until rescored
    notes = {e.detail for e in db.query(VulnEvent).filter_by(vulnerability_group_id=group.id, kind="note")}
    assert notes == {"TAC MME", "TAC HLR"}
    assert db.query(RemediationTicket).filter_by(vulnerability_group_id=group.id).count() == 1
    assert db.query(RemediationTicket).count() == 1  # the other cascaded away with its group
    keys = {s.group_key for s in db.query(VulnHostState).filter(VulnHostState.lob == "Core")}
    assert keys == {group.group_key}


def test_regroup_lob_twice_changes_nothing(db, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X]), host("b.core", "10.0.0.2", [X])))
    before = [(g.id, g.group_key, g.host_count, g.first_seen_at, g.max_severity) for g in _x_groups(db)]
    pairs = sorted((s.group_key, str(s.host_asset_id), s.status, s.first_seen_at)
                   for s in db.query(VulnHostState))
    regroup_lob(db, ingest.lob.id)
    regroup_lob(db, ingest.lob.id)
    after = [(g.id, g.group_key, g.host_count, g.first_seen_at, g.max_severity) for g in _x_groups(db)]
    assert after == before
    assert sorted((s.group_key, str(s.host_asset_id), s.status, s.first_seen_at)
                  for s in db.query(VulnHostState)) == pairs


def test_apply_lifecycle_writes_counts_closes_and_reopens(db, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X]), host("b.core", "10.0.0.2", [X])))
    (group,) = _x_groups(db)
    assert group.host_count == 2
    # One host fixed: still open, counted on its open host only.
    db.query(VulnHostState).filter(VulnHostState.group_key == group.group_key).filter(
        VulnHostState.host_asset_id == db.query(VulnHostState.host_asset_id).limit(1).scalar_subquery()
    ).update({"status": "fixed"}, synchronize_session=False)
    db.commit()
    assert apply_lifecycle(db, "Core", auto_close=True) == {"closed": 0, "reopened": 0}
    (group,) = _x_groups(db)
    assert group.host_count == 1 and group.solution_status != "resolved"
    # Both fixed: closed automatically, with its event.
    db.query(VulnHostState).update({"status": "fixed"}, synchronize_session=False)
    db.commit()
    assert apply_lifecycle(db, "Core", auto_close=True) == {"closed": 1, "reopened": 0}
    (group,) = _x_groups(db)
    assert (group.solution_status, group.closed_reason, group.host_count) == ("resolved", "not_seen_in_scan", 2)
    # Open again on one host: reopened. Only the named groups are touched.
    db.query(VulnHostState).update({"status": "open"}, synchronize_session=False)
    db.commit()
    assert apply_lifecycle(db, "Core", auto_close=True, group_keys=set()) == {"closed": 0, "reopened": 0}
    assert apply_lifecycle(db, "Core", auto_close=True, group_keys={group.group_key}) == {"closed": 0, "reopened": 1}
    (group,) = _x_groups(db)
    assert group.solution_status != "resolved" and group.host_count == 2
    assert db.query(VulnEvent).filter_by(vulnerability_group_id=group.id, kind="reopened").count() == 1


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_rescore_hand_off_is_split_into_calls_and_reports_progress_as_one_run(db, monkeypatch):
    import app.prioritization.pipeline as prio
    from app.ingestion import handoff

    calls, seen = [], []
    monkeypatch.setattr(handoff, "RESCORE_CALL_KEYS", 2)

    def fake(_db, keys, progress_cb=None, **_k):
        calls.append(set(keys))
        if progress_cb:
            progress_cb(len(keys), len(keys))
        return True

    monkeypatch.setattr(prio, "prioritize_dedup_keys", fake)
    assert handoff.rescore_keys(db, {"a", "b", "c", "d", "e"}, progress_cb=lambda d, t: seen.append((d, t)))
    assert calls == [{"a", "b"}, {"c", "d"}, {"e"}]
    assert seen == [(2, 5), (4, 5), (5, 5)]
    # A run that stops is reported, and no further keys are asked for.
    calls.clear()
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda _db, keys, **_k: calls.append(set(keys)) and False)
    assert handoff.rescore_keys(db, {"a", "b", "c"}) is False
    assert calls == [{"a", "b"}]
    assert handoff.rescore_keys(db, set()) is True


def test_uuid7_ids_are_version_7_unique_and_increasing():
    import uuid

    from app.ingestion.ids import uuid7

    ids = [uuid7() for _ in range(20000)]
    assert all(isinstance(i, uuid.UUID) and i.version == 7 and i.variant == uuid.RFC_4122 for i in ids)
    assert len(set(ids)) == len(ids) and ids == sorted(ids)
