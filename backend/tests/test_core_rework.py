"""Core rework: background jobs, dedup rules per LOB, manual-only prioritization, inventory
field values / rename, asset edits, template field edits and the vulnerability summary."""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text

from app.grouping.pipeline import compute_dedup_key
from app.grouping.rules import KeyBuilder, RuleError, normalize_rule, rule_from_fields
from app.jobs import job_out, start_job
from app.models.background_job import BackgroundJob
from app.models.host_asset import HostAsset
from app.models.host_scan import VulnHostState
from app.models.vulnerability_group import VulnerabilityGroup
from app.settings_store import get_auto_prioritize, set_auto_prioritize, set_dedup_fields
from tests.test_scan_lifecycle import X, host, ingest, nessus  # noqa: F401

Y = ("1002", "Apache Vulnerability Y")


def _groups(db, name=X[1]):
    db.expire_all()
    return db.query(VulnerabilityGroup).filter(VulnerabilityGroup.vulnerability_name == name).all()


def _asset(db, ip):
    db.expire_all()
    return next(h for h in db.query(HostAsset).all() if ip in (h.ip_addresses or []) or h.host_key.endswith(ip)
                or (h.identifiers or {}).get("ip") == ip)


def _set_hosts(db, **by_name):
    """Sets custom fields / node type on the assets named a.core, b.core ..."""
    db.expire_all()
    for h in db.query(HostAsset).all():
        for name, values in by_name.items():
            if (h.host_fqdn or "").startswith(name):
                values = dict(values)
                if "node_type" in values:
                    h.node_type = values.pop("node_type")
                h.custom_fields = {**(h.custom_fields or {}), **values}
    db.commit()


# --- jobs ---------------------------------------------------------------------------------------

def test_job_runs_inline_and_reports_progress(db, client):
    def work(ctx):
        ctx.progress("counting", 1, 2, force=True)
        ctx.progress("counting", 2, 2, force=True)
        return {"answer": 42}

    job = start_job(db, "test", "A test job", work)
    db.expire_all()
    out = client.get(f"/api/jobs/{job.id}").json()
    assert out["status"] == "complete" and out["result"] == {"answer": 42}
    assert out["progress"]["stage"] == "done" and out["progress"]["done"] == 2
    assert out["progress"]["percent"] == 100
    assert set(out) >= {"id", "kind", "label", "status", "progress", "lob_id", "created_at", "started_at",
                        "finished_at", "error", "result"}
    listed = client.get("/api/jobs", params={"kind": "test"}).json()["items"]
    assert [j["id"] for j in listed] == [str(job.id)]
    assert client.get("/api/jobs", params={"active": 1, "kind": "test"}).json()["items"] == []


def test_failed_job_keeps_the_error(db, client):
    def work(ctx):
        raise RuntimeError("boom")

    job = start_job(db, "test", "Failing", work)
    out = client.get(f"/api/jobs/{job.id}").json()
    assert out["status"] == "failed" and "boom" in out["error"]


def test_cancel_a_queued_job(db, client):
    job = BackgroundJob(kind="test", label="Waiting", status="queued", progress={})
    db.add(job)
    db.commit()
    out = client.post(f"/api/jobs/{job.id}/cancel").json()
    assert out["status"] in ("cancelled", "queued")
    db.expire_all()
    assert db.get(BackgroundJob, job.id).cancel_requested or db.get(BackgroundJob, job.id).status == "cancelled"
    assert client.get(f"/api/jobs/{uuid.uuid4()}").status_code == 404


def test_interrupted_jobs_fail_on_restart(db):
    from datetime import datetime, timedelta, timezone

    from app.jobs import mark_interrupted

    job = BackgroundJob(kind="test", label="Old", status="running", progress={},
                        heartbeat_at=datetime.now(timezone.utc) - timedelta(minutes=10))
    db.add(job)
    db.commit()
    assert mark_interrupted(db) >= 1
    db.expire_all()
    assert db.get(BackgroundJob, job.id).status == "failed"


# --- rules --------------------------------------------------------------------------------------

@pytest.mark.parametrize("fields", [["node_type", "oem_vendor"], ["oem_vendor", "node_type", "msp"], [],
                                    ["domain_name"], ["os_version", "node_type"]])
def test_converted_dedup_fields_give_byte_identical_keys(fields):
    custom = {"msp": "Acme", "domain_name": "core.example", "os_version": "8.1"}
    for node_type, oem in (("MME", "Nokia"), (None, None), ("unclassified", "Ericsson")):
        old = compute_dedup_key(vulnerability_name="CVE-1", node_type=node_type, oem_vendor=oem,
                                software_product="p", host_id=uuid.uuid4(), host_custom_fields=custom,
                                dedup_fields=fields)
        new = compute_dedup_key(vulnerability_name="CVE-1", node_type=node_type, oem_vendor=oem,
                                software_product="p", host_id=uuid.uuid4(), host_custom_fields=custom,
                                rule=rule_from_fields(fields))
        assert old == new


def test_or_term_falls_back_to_the_next_field():
    rule = normalize_rule({"terms": [["domain_name", "node_type"]]})
    b = KeyBuilder(rule)
    with_domain = b.key("X", b.host_signature(node_type="MME", custom={"domain_name": "a.example"}), None, None)
    without = b.key("X", b.host_signature(node_type="MME", custom={}), None, None)
    assert with_domain == "x|a.example" and without == "x|mme"
    blank = b.key("X", b.host_signature(node_type=None, custom={}), None, None)
    assert blank == "x|-"


def test_empty_term_is_rejected():
    with pytest.raises(RuleError):
        normalize_rule({"terms": [[]]})


def test_dedup_rules_api_validates_and_marks_lobs_stale(db, client, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X])))
    out = client.get("/api/settings/dedup-rules").json()
    assert set(out) == {"default", "per_lob", "fields", "stale_lobs"}
    assert out["stale_lobs"] == []
    keys = {f["key"] for f in out["fields"]}
    # Dedup offers the inventory template's fields; scan-reported ones only if a rule uses them.
    assert {"node_type", "domain_name", "oem", "msp", "os_version", "node_name"} <= keys
    assert "oem_vendor" not in keys and "software_product" not in keys
    bad = client.put("/api/settings/dedup-rules", json={"default": {"terms": [["nope"]]}, "per_lob": {}})
    assert bad.status_code == 400 and "nope" in bad.text
    empty = client.put("/api/settings/dedup-rules", json={"default": {"terms": [[]]}, "per_lob": {}})
    assert empty.status_code == 400
    lob_id = str(ingest.lob.id)
    saved = client.put("/api/settings/dedup-rules", json={
        "default": out["default"], "per_lob": {lob_id: {"terms": [["domain_name", "node_type"]]}}})
    assert saved.status_code == 200, saved.text
    assert saved.json()["per_lob"][lob_id] == {"terms": [["domain_name", "node_type"]]}
    assert saved.json()["stale_lobs"] == [lob_id]
    # The old endpoint keeps working and reads the default rule.
    assert client.get("/api/settings/dedup-fields").status_code == 200


def test_rebuild_job_applies_the_per_lob_rule_and_never_scores(db, client, ingest, monkeypatch):
    from app.prioritization import pipeline as prio

    monkeypatch.undo()  # drop the ingest fixture's empty dedup fields: rules decide
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: pytest.fail("rebuild must not score"))
    ingest(nessus(host("a.core", "10.0.0.1", [X]), host("b.core", "10.0.0.2", [X])))
    _set_hosts(db, **{"a.core": {"domain_name": "dom1"}, "b.core": {"domain_name": "dom2"}})
    lob_id = str(ingest.lob.id)
    resp = client.put("/api/settings/dedup-rules", json={
        "default": {"terms": []}, "per_lob": {lob_id: {"terms": [["domain_name"]]}}})
    assert resp.status_code == 200, resp.text
    job_id = client.post("/api/settings/dedup-rules/rebuild", json={"lob_ids": [lob_id]}).json()["job_id"]
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "complete", job
    assert job["kind"] == "regroup"
    assert sorted(g.dedup_key for g in _groups(db)) == [f"{X[1].lower()}|dom1", f"{X[1].lower()}|dom2"]
    assert client.get("/api/settings/dedup-rules").json()["stale_lobs"] == []
    # Nothing scored, but the touched keys wait for the next run.
    assert db.execute(text("SELECT count(*) FROM rescore_pending")).scalar() >= 2


def test_legacy_rebuild_endpoint_returns_a_job(db, client, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X])))
    out = client.post("/api/settings/dedup-fields/rebuild").json()
    assert out.get("job_id")
    assert client.get(f"/api/jobs/{out['job_id']}").json()["status"] == "complete"


# --- manual prioritization ----------------------------------------------------------------------

def test_auto_prioritize_is_off_by_default(db, client):
    assert get_auto_prioritize(db) is False
    out = client.get("/api/prioritization/status").json()
    assert set(out) == {"auto_prioritize", "pending_keys", "unscored_groups", "job"}
    assert out["auto_prioritize"] is False
    out = client.put("/api/prioritization/settings", json={"auto_prioritize": True}).json()
    assert out["auto_prioritize"] is True


def test_scan_import_queues_instead_of_scoring(db, client, ingest, monkeypatch):
    from app.prioritization import pipeline as prio

    called = []
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: called.append(1) or True)
    ingest(nessus(host("a.core", "10.0.0.1", [X, Y])))
    assert called == []
    (group,) = _groups(db)
    assert group.risk_score is None
    status = client.get("/api/prioritization/status").json()
    assert status["pending_keys"] == 2 and status["unscored_groups"] == 2


def test_scan_import_scores_when_auto_is_on(db, ingest, monkeypatch):
    from app.prioritization import pipeline as prio

    called = []
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: called.append(1) or True)
    set_auto_prioritize(db, True)
    ingest(nessus(host("a.core", "10.0.0.1", [X])))
    assert called
    assert db.execute(text("SELECT count(*) FROM rescore_pending")).scalar() == 0


def test_run_pending_scores_and_clears_the_queue(db, client, ingest, monkeypatch):
    from app.prioritization import pipeline as prio

    ingest(nessus(host("a.core", "10.0.0.1", [X, Y])))
    monkeypatch.undo()
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: [])
    monkeypatch.setattr("app.prioritization.pipeline.rescore_for_cves", lambda *a, **k: 0)
    assert prio.prioritize_dedup_keys.__module__ == "app.prioritization.pipeline"
    resp = client.post("/api/prioritization/run", json={"scope": "pending"})
    assert resp.status_code == 200, resp.text
    job = client.get(f"/api/jobs/{resp.json()['job_id']}").json()
    assert job["status"] == "complete", job
    assert job["kind"] == "prioritize" and job["result"]["keys"] == 2
    status = client.get("/api/prioritization/status").json()
    assert status["pending_keys"] == 0 and status["unscored_groups"] == 0
    assert status["job"]["id"] == job["id"]
    assert client.post("/api/prioritization/run", json={"scope": "bad"}).status_code == 400
    assert client.post("/api/prioritization/run", json={"scope": "all", "lob_id": str(uuid.uuid4())}).status_code == 404


def test_feed_rescore_queues_when_manual(db, ingest):
    from app.prioritization.pipeline import rescore_hosts

    ingest(nessus(host("a.core", "10.0.0.1", [X])))
    db.execute(text("DELETE FROM rescore_pending"))
    db.commit()
    ids = [h.id for h in db.query(HostAsset).all()]
    out = rescore_hosts(db, ids, feed=True)
    assert out.get("queued") is True
    assert db.execute(text("SELECT count(*) FROM rescore_pending")).scalar() == 1


# --- field values, rename, host edit ------------------------------------------------------------

def test_field_values_and_rename(db, client, ingest, monkeypatch):
    ingest(nessus(host("a.core", "10.0.0.1", [X]), host("b.core", "10.0.0.2", [X, Y]),
                  host("c.core", "10.0.0.3", [Y])))
    _set_hosts(db, **{"a.core": {"node_type": "MME"}, "b.core": {"node_type": "MME"}})
    lob_id = str(ingest.lob.id)
    out = client.get(f"/api/lobs/{lob_id}/field-values", params={"field": "node_type"}).json()
    assert out["field"] == "node_type" and out["label"]
    by = {v["value"]: v for v in out["values"]}
    assert by["MME"]["hosts"] == 2 and by["MME"]["open_vulnerabilities"] == 2
    assert None in by or "unclassified" in by
    # No node type in the LOB's rule (ingest uses []): renamed without a regroup.
    resp = client.post(f"/api/lobs/{lob_id}/field-values/rename", json={"field": "node_type", "from": "MME", "to": "SGW"})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"hosts_changed": 2, "job_id": None}
    out = client.get(f"/api/lobs/{lob_id}/field-values", params={"field": "node_type"}).json()
    assert "SGW" in {v["value"] for v in out["values"]} and "MME" not in {v["value"] for v in out["values"]}
    # A field in the rule regroups the changed assets in a job.
    resp = client.put("/api/settings/dedup-rules", json={"default": {"terms": []},
                                                         "per_lob": {lob_id: {"terms": [["msp"]]}}})
    assert resp.status_code == 200
    client.post("/api/settings/dedup-rules/rebuild", json={"lob_ids": [lob_id]})
    resp = client.post(f"/api/lobs/{lob_id}/field-values/rename", json={"field": "msp", "from": None, "to": "Acme"})
    body = resp.json()
    assert body["hosts_changed"] == 3 and body["job_id"]
    assert client.get(f"/api/jobs/{body['job_id']}").json()["status"] == "complete"
    assert {g.dedup_key for g in _groups(db)} == {f"{X[1].lower()}|acme"}
    bad = client.get(f"/api/lobs/{lob_id}/field-values", params={"field": "nope"})
    assert bad.status_code == 400


def test_host_patch_node_type_regroups_in_a_job(db, client, ingest, monkeypatch):
    ingest(nessus(host("a.core", "10.0.0.1", [X]), host("b.core", "10.0.0.2", [X])))
    lob_id = str(ingest.lob.id)
    client.put("/api/settings/dedup-rules", json={"default": {"terms": []},
                                                 "per_lob": {lob_id: {"terms": [["node_type"]]}}})
    client.post("/api/settings/dedup-rules/rebuild", json={"lob_ids": [lob_id]})
    a = next(h for h in db.query(HostAsset).all() if h.host_fqdn.startswith("a.core"))
    resp = client.patch(f"/api/hosts/{a.id}", json={"node_type": "MME", "oem": "Nokia"})
    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert out["regroup_job_id"]
    assert client.get(f"/api/jobs/{out['regroup_job_id']}").json()["status"] == "complete"
    assert sorted(g.dedup_key for g in _groups(db)) == sorted([f"{X[1].lower()}|-", f"{X[1].lower()}|mme"])
    db.expire_all()
    a = db.get(HostAsset, a.id)
    assert a.oem == "Nokia" and a.custom_fields["oem"] == "Nokia"
    # Clearing the node type is allowed.
    resp = client.patch(f"/api/hosts/{a.id}", json={"node_type": None})
    assert resp.status_code == 200, resp.text
    assert {g.dedup_key for g in _groups(db)} == {f"{X[1].lower()}|-"}


# --- template fields ----------------------------------------------------------------------------

def test_template_fields_relabel_and_hide(db, client):
    tmpl = {f["key"]: f for f in client.get("/api/imports/templates").json()["inventory"]}
    assert tmpl["oem"]["hidden"] is False and tmpl["oem"]["removable"] is True
    assert tmpl["ip"]["removable"] is False and tmpl["oem"]["default_label"]
    out = client.patch("/api/imports/templates/inventory/fields/oem", json={"label": "Vendor", "hidden": True})
    assert out.status_code == 200, out.text
    tmpl = {f["key"]: f for f in out.json()["inventory"]}
    assert tmpl["oem"]["label"] == "Vendor" and tmpl["oem"]["hidden"] is True
    assert client.patch("/api/imports/templates/inventory/fields/ip", json={"hidden": True}).status_code == 400
    assert client.patch("/api/imports/templates/inventory/fields/nope", json={"label": "x"}).status_code == 404
    relabel = client.patch("/api/imports/templates/inventory/fields/node_name", json={"label": "Element"})
    assert {f["key"]: f for f in relabel.json()["inventory"]}["node_name"]["label"] == "Element"

    from app.ingestion.import_mapping import check_template_mapping, guess_template_mapping, inventory_template

    template = inventory_template(db)
    assert "oem" not in guess_template_mapping(["IP", "OEM"], template)
    clean, problems = check_template_mapping(["IP", "OEM"], {"ip": "IP", "oem": "OEM"}, template)
    assert clean == {"ip": "IP"} and not problems


def test_custom_field_in_a_rule_cannot_be_deleted(db, client):
    from app.models.template import VulnFieldDefinition

    created = client.post("/api/templates/fields", json={"field_key": "site", "label": "Site", "field_type": "text",
                                                         "source": "inventory"})
    assert created.status_code in (200, 201), created.text
    field_id = created.json()["id"]
    resp = client.put("/api/settings/dedup-rules", json={"default": {"terms": [["site", "node_type"]]}, "per_lob": {}})
    assert resp.status_code == 200, resp.text
    refused = client.delete(f"/api/templates/fields/{field_id}")
    assert refused.status_code == 409 and "default rule" in refused.json()["detail"]
    client.put("/api/settings/dedup-rules", json={"default": {"terms": [["node_type"]]}, "per_lob": {}})
    assert client.delete(f"/api/templates/fields/{field_id}").status_code == 204
    assert db.query(VulnFieldDefinition).filter_by(field_key="site").count() == 0


# --- summary ------------------------------------------------------------------------------------

def test_vulnerability_summary(db, client, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X]), host("b.core", "10.0.0.2", [X, Y]),
                  host("c.core", "10.0.0.3", [Y])))
    _set_hosts(db, **{"a.core": {"node_type": "MME", "Site": "x"}, "b.core": {"node_type": "MME"}})
    db.execute(text("UPDATE host_asset SET inventory_attributes = '{\"Rack\": \"R1\"}'::jsonb"))
    db.commit()
    out = client.get("/api/vulnerabilities/summary", params={"group_by": "node_type"}).json()
    assert out["group_by"] == "node_type" and out["label"]
    rows = {r["value"]: r for r in out["rows"]}
    assert rows["MME"]["vulnerabilities"] == 2 and rows["MME"]["open_instances"] == 3 and rows["MME"]["hosts"] == 2
    assert set(rows["MME"]["by_severity"]) == {"critical", "high", "medium", "low"}
    assert rows["MME"]["by_priority"]["unscored"] == 2
    assert out["total_rows"] == len(out["rows"]) == 2
    keys = {f["key"] for f in out["fields"]}
    assert {"lob", "max_severity", "priority_bucket", "solution_status", "node_type", "attr:Rack"} <= keys
    by_lob = client.get("/api/vulnerabilities/summary", params={"group_by": "lob", "lob": ingest.lob.name}).json()
    assert by_lob["rows"][0]["value"] == "Core" and by_lob["rows"][0]["open_instances"] == 4
    by_id = client.get("/api/vulnerabilities/summary", params={"group_by": "attr:Rack", "lob": str(ingest.lob.id)}).json()
    assert by_id["rows"][0]["value"] == "R1" and by_id["rows"][0]["hosts"] == 3
    page = client.get("/api/vulnerabilities/summary", params={"group_by": "node_type", "limit": 1, "offset": 1}).json()
    assert len(page["rows"]) == 1 and page["total_rows"] == 2
    assert client.get("/api/vulnerabilities/summary", params={"group_by": "nope"}).status_code == 400
    assert client.get("/api/vulnerabilities/summary", params={"lob": "Nope"}).status_code == 404
    assert client.get("/api/vulnerabilities/summary", params={"status": "x"}).status_code == 400
    # Fixed pairs count with status=all only.
    db.execute(text("UPDATE vuln_host_state SET status = 'fixed' WHERE host_asset_id = "
                    "(SELECT id FROM host_asset WHERE host_fqdn LIKE 'c.core%')"))
    db.commit()
    from app import cache

    cache.reset_for_tests()
    open_rows = client.get("/api/vulnerabilities/summary", params={"group_by": "lob"}).json()["rows"]
    all_rows = client.get("/api/vulnerabilities/summary", params={"group_by": "lob", "status": "all"}).json()["rows"]
    assert open_rows[0]["hosts"] == 2 and all_rows[0]["hosts"] == 3
    assert all_rows[0]["open_instances"] == open_rows[0]["open_instances"] == 3
    assert db.query(VulnHostState).count() == 4
    assert job_out(None) is None


def test_domain_is_the_template_value_not_the_scanned_fqdn():
    from app.grouping.rules import KeyBuilder

    builder = KeyBuilder({"terms": [["domain_name"], ["node_type"]]})
    # The inventory gave a domain: it is used.
    sig = builder.host_signature(node_type="AMF", custom={"domain_name": "Core-North"}, host_fqdn="amf1.example")
    assert builder.key("CVE-X", sig) == "cve-x|core-north|amf"
    # No inventory domain: blank, never the scanner's FQDN.
    sig = builder.host_signature(node_type="AMF", custom={}, host_fqdn="amf1.example")
    assert builder.key("CVE-X", sig) == "cve-x|-|amf"


def test_rule_signature_carries_the_field_meaning_version():
    from app.grouping.rules import FIELD_SEMANTICS, signature

    assert signature({"terms": [["node_type"]]}).startswith(f"v{FIELD_SEMANTICS}:")
