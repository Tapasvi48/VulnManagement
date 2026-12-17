"""Spotlight ingestion at estate scale: every detection read exactly once whatever the API does
(deep-paging cut-off, expired `after` tokens, rate limits, server errors, token expiry), what a
run that cannot read everything does instead (imports without closing anything), and the
Spotlight fields now kept: CVE knowledge, host facts on the asset, closed timestamps, CPE,
fixed version, suppression.

The tenant is tests/falcon_fake.py (index-generated, so a few lakh detections cost no memory
in the fake); the client is the real one (cs._open_client) behind httpx.MockTransport."""

import os
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy.orm import sessionmaker

import app.prioritization.pipeline as prio
from app.config import settings as app_settings
from app.ingestion import crowdstrike_spotlight as spotlight
from app.models.host_asset import HostAsset
from app.models.host_scan import HostScan
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.threat_intel import CrowdStrikeCve, CrowdStrikeLookup
from app.prioritization import crowdstrike_client as cs
from app.settings_store import set_secret, set_setting
from tests.falcon_fake import FalconEstate


def _configure(db, lob_id=None, **ingest):
    set_secret(db, "crowdstrike_client_id", "id-1234567890")
    set_secret(db, "crowdstrike_client_secret", "s3cr3t-value-abcdef")
    if lob_id is not None:
        spotlight.set_settings(db, {"default_lob_id": str(lob_id), **ingest})


@pytest.fixture()
def no_sleep(monkeypatch):
    waits: list[float] = []
    monkeypatch.setattr("time.sleep", waits.append)
    return waits


def _read_all(db, estate, monkeypatch, fql="status:['open','reopen']", workers=1, **kwargs):
    estate.install(monkeypatch)
    stats: list[dict] = []
    seen: dict[str, int] = {}
    with cs._open_client(db) as client:
        fqls = spotlight.split_windows(client, fql, workers) if workers > 1 else [fql]
        for page in spotlight.parallel_pages(client, fqls, (), workers, stats, **kwargs):
            for row in page:
                seen[row["id"]] = seen.get(row["id"], 0) + 1
    return seen, spotlight._merge_stats(stats), fqls


# --- paging: provably complete --------------------------------------------------------------


def test_deep_paging_cut_off_is_resumed_not_believed(db, monkeypatch, no_sleep):
    """Spotlight stops handing out `after` tokens 3,000 rows into any query. The old loop took
    that as the end; the keyset restart reads on, each detection once - across a block of
    500 detections created in the same second."""
    _configure(db)
    estate = FalconEstate(20_000, 700, tie_block=500, deep_cap=3_000)
    seen, stats, _ = _read_all(db, estate, monkeypatch, page_size=1_000)
    assert set(seen) == estate.open_ids() and max(seen.values()) == 1
    assert stats["complete"] and stats["short_queries"] >= 6 and stats["restarts"] >= 6


def test_a_capped_total_does_not_hide_the_cut_off(db, monkeypatch, no_sleep):
    """The API cuts every query at 3,000 rows and also reports total=3,000: the end-of-stream
    count past the last second read finds the rest."""
    _configure(db)
    estate = FalconEstate(20_000, 700, tie_block=500, deep_cap=3_000, cap_total=True)
    seen, stats, _ = _read_all(db, estate, monkeypatch, page_size=1_000)
    assert set(seen) == estate.open_ids() and max(seen.values()) == 1
    assert stats["complete"] and stats["short_queries"] >= 6


def test_expired_after_tokens_and_planned_restarts(db, monkeypatch, no_sleep):
    _configure(db)
    estate = FalconEstate(12_000, 300, tie_block=200, expire_after_every=4)
    seen, stats, _ = _read_all(db, estate, monkeypatch, page_size=500, partition_rows=2_000)
    assert set(seen) == estate.open_ids() and max(seen.values()) == 1
    assert stats["complete"] and stats["token_restarts"] >= 3


def test_parallel_windows_cover_the_estate_once(db, monkeypatch, no_sleep):
    """A full run is split into created_timestamp windows read on several threads: disjoint,
    and together every detection - with rate limits, server errors and an expiring token
    thrown in."""
    _configure(db)
    monkeypatch.setattr(spotlight, "_MIN_WINDOW_ROWS", 1_000)
    estate = FalconEstate(16_000, 400, tie_block=300, throttle_every=17, fail_every=23, token_ttl_requests=40,
                          deep_cap=2_500)
    seen, stats, windows = _read_all(db, estate, monkeypatch, workers=4, page_size=700)
    assert len(windows) == 4
    assert set(seen) == estate.open_ids() and max(seen.values()) == 1
    assert stats["complete"] and estate.tokens_issued > 1


def test_more_rows_in_one_second_than_a_query_returns_is_reported_incomplete(db, monkeypatch, no_sleep):
    _configure(db)
    estate = FalconEstate(8_000, 200, tie_block=4_000, deep_cap=1_500)
    seen, stats, _ = _read_all(db, estate, monkeypatch, page_size=500)
    assert not stats["complete"] and "stopped returning" in stats["reason"]
    assert len(seen) < len(estate.open_ids()) and max(seen.values()) == 1


@pytest.mark.skipif(os.environ.get("SKIP_SCALE_TESTS") == "1", reason="SKIP_SCALE_TESTS=1")
@pytest.mark.scale
def test_four_and_a_half_lakh_detections_past_a_two_lakh_cut_off(db, monkeypatch, no_sleep):
    """The estate the user reported: well over 2 lakh detections, with the API cutting every
    query off at 2 lakh. Read in 4 parallel windows; every open detection exactly once."""
    _configure(db)
    estate = FalconEstate(450_000, 30_000, deep_cap=200_000, expire_after_every=50)
    seen, stats, windows = _read_all(db, estate, monkeypatch, workers=4)
    assert len(windows) == 4 and stats["complete"]
    assert len(seen) == len(estate.open_ids()) == 438_750 and max(seen.values()) == 1


# --- the client: rate limits, errors, token expiry ----------------------------------------


def test_request_waits_out_rate_limits_retries_server_errors_and_renews_the_token(db, monkeypatch, no_sleep):
    _configure(db)
    answers = [httpx.Response(429, headers={"X-RateLimit-RetryAfter": "0", "X-RateLimit-Remaining": "0"}),
               httpx.Response(503), httpx.Response(401), httpx.Response(200, json={"resources": []})]
    tokens = []

    def handler(request):
        if request.url.path == "/oauth2/token":
            tokens.append(1)
            return httpx.Response(201, json={"access_token": f"t{len(tokens)}", "expires_in": 1799})
        return answers.pop(0)

    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    with cs._open_client(db) as client:
        assert cs._request(client, "GET", "/x").json() == {"resources": []}
        assert len(tokens) == 2  # re-login on the 401
        client._cs_expires_at = 0  # the token is about to run out: renewed before the call
        answers.append(httpx.Response(200, json={"ok": 1}))
        cs._request(client, "GET", "/y")
        assert len(tokens) == 3
    assert len(no_sleep) == 2 and all(w <= cs._MAX_WAIT for w in no_sleep)


def test_persistent_server_error_gives_up_after_the_retries(db, monkeypatch, no_sleep):
    _configure(db)

    def handler(request):
        if request.url.path == "/oauth2/token":
            return httpx.Response(201, json={"access_token": "t"})
        return httpx.Response(502)

    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    with cs._open_client(db) as client, pytest.raises(httpx.HTTPStatusError):
        cs._request(client, "GET", "/x")
    assert len(no_sleep) == cs._RETRIES


# --- mapping: the Spotlight fields now kept ------------------------------------------------


def test_mapping_keeps_dates_cpe_fixed_version_suppression_and_host_facts():
    estate = FalconEstate(1_000, 20)
    row = estate.detection(501, {"cve", "host_info", "remediation"})  # 501 % 501 == 0: suppressed
    item = spotlight.finding_from_vulnerability(row, None)
    raw = item.raw_row
    assert raw["first_discovered"] == row["created_timestamp"] and raw["last_observed"] == row["updated_timestamp"]
    assert raw["cpe"].startswith("cpe:2.3:a:openssl:openssl:3.0.")
    assert raw["fixed_version"].startswith("3.0.1") and "Fixed in" not in item.solution
    assert raw["accept_risk_comment"].startswith("Suppressed in Falcon Spotlight (ACCEPT_RISK)")
    assert raw["remediation_level"] == "O" and raw["vector"].startswith("CVSS:3.1")
    assert raw["status"] in ("open", "reopen") and raw["products"]
    props = item.host_properties
    assert props["crowdstrike-asset-criticality"] and props["crowdstrike-host-groups"] == "Core"
    assert props["crowdstrike-internet-exposure"] in ("Yes", "No")
    # A CVSS v2 vector puts the score in the v2 column.
    v2 = {**row, "cve": {**row["cve"], "vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "base_score": 7.5}}
    item = spotlight.finding_from_vulnerability(v2, None)
    assert (item.cvss_v2_score, item.cvss_v3_score) == (7.5, None)


def test_cpe_and_fixed_version_helpers():
    assert spotlight.app_cpe({"vendor_normalized": "Apache", "product_name_normalized": "Log4j",
                              "product_name_version": "Log4j 2.14.1"}) == "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"
    assert spotlight.app_cpe({"product_name_normalized": "Log4j"}) is None
    assert spotlight.fixed_version(["Update to 2.17.1 or later"]) == "2.17.1"
    assert spotlight.fixed_version(["Apply the vendor workaround"]) is None
    from app.ingestion.normalizer import extract_software_identity

    _, vendor, product, version = extract_software_identity(None, "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*")
    assert (vendor, product, version) == ("apache", "log4j", "2.14.1")


def test_settings_defaults_and_clamps(db):
    cfg = spotlight.get_settings(db)
    assert cfg["max_rows"] == 0 and cfg["workers"] == 4
    cfg = spotlight.set_settings(db, {"max_rows": 5, "workers": 99})
    assert cfg["max_rows"] == 1000 and cfg["workers"] == 8


# --- ingestion end to end -------------------------------------------------------------------


@pytest.fixture()
def lob(db):
    row = LineOfBusiness(name="Core")
    db.add(row)
    db.flush()
    return row


@pytest.fixture()
def real_pipeline(db, monkeypatch, tmp_path):
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: True)
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: [])
    monkeypatch.setattr(app_settings, "upload_dir", str(tmp_path))
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    return lambda: factory()


@pytest.fixture()
def rescores(monkeypatch):
    calls = {"cves": [], "hosts": []}
    monkeypatch.setattr(prio, "rescore_for_cves", lambda db, cves, **k: calls["cves"].append(set(cves)) or len(cves))
    monkeypatch.setattr(prio, "rescore_hosts", lambda db, ids, **k: calls["hosts"].append(set(ids)) or {})
    return calls


def test_ingest_writes_cve_knowledge_host_facts_and_closed_dates(db, lob, monkeypatch, real_pipeline, rescores, no_sleep):
    _configure(db, lob.id)
    estate = FalconEstate(600, 30, cves=40, tie_block=50).install(monkeypatch)
    # An analyst already rated host 1 (asset criticality from Falcon must not overwrite it).
    db.add(HostAsset(host_key="host00001", netbios_name="HOST00001", host_ip="10.0.0.1", lob="Core",
                     identifiers={}, criticality="medium"))
    db.flush()
    state = spotlight.ingest(db, session_factory=real_pipeline)
    assert state["status"] == "complete" and state["complete"], state
    assert state["detections"] == len(estate.open_ids()) and state["mode"] == "full"
    assert state["imports"][0]["hosts"] == 30

    # crowdstrike_cve from the cve facet: rated, host-counted, and marked looked up.
    row = db.get(CrowdStrikeCve, estate.cve_id(3))
    assert row.exprt_rating and row.exploit_status is not None and row.sensor_host_count >= 1
    assert db.get(CrowdStrikeLookup, estate.cve_id(3)).found is True
    open_cves = {estate.cve_id(int(i.rsplit("_", 1)[1])) for i in estate.open_ids()}
    assert state["cves_written"] == len(open_cves) == 39  # one CVE is only on closed detections

    # Host facts: internet exposure and Falcon's criticality, except where an analyst set one.
    db.expire_all()
    h0 = db.query(HostAsset).filter_by(netbios_name="HOST00000").one()
    h1 = db.query(HostAsset).filter_by(netbios_name="HOST00001").one()
    h2 = db.query(HostAsset).filter_by(netbios_name="HOST00002").one()
    assert h0.internet_exposed is True and h0.criticality == "critical"  # host 0: exposed, Critical
    assert h1.internet_exposed is False and h1.criticality == "medium"  # analyst's label kept
    assert h2.criticality == "low" and h2.edr_details["asset_criticality"] == "Noncritical"
    assert h0.edr_details["applied"] == {"internet_exposed": True, "criticality": "critical"}
    assert h0.id in rescores["hosts"][0]

    # A host refresh (no Spotlight facts) keeps what the ingestion stored.
    spotlight.apply_edr_flags(db, [h0], {h0.id}, {h0.id: estate.device(0)})
    assert h0.edr_details["internet_exposure"] == "Yes" and h0.edr_details["applied"]

    # Falcon changes its mind about host 0 -> the value it set follows.
    estate.detection = (lambda orig: lambda i, f: {**orig(i, f), "host_info": {**orig(i, f).get("host_info", {}),
                        "asset_criticality": "High"}} if "host_info" in f else orig(i, f))(estate.detection)
    later = datetime.now(timezone.utc) + timedelta(minutes=5)
    estate.close(0, later)  # Falcon closes detection 0 (host 0): incremental run
    for i in range(30, 600, 30):
        estate.bump(i, later)  # host 0's other detections were re-evaluated
    state = spotlight.ingest(db, session_factory=real_pipeline)
    assert state["mode"] == "incremental" and state["changed_hosts"] == 1 and state["closed_detections"] == 1
    db.expire_all()
    assert h0.criticality == "high"
    scan = db.get(ScanImport, state["imports"][0]["scan_import_id"])
    record = db.query(HostScan).filter_by(scan_import_id=scan.id).one()
    assert record.properties["crowdstrike-closed"] == {f"CS-{estate.cve_id(0)}": estate.detection(0, set())["closed_timestamp"]}


def test_incomplete_run_imports_without_closing_anything(db, lob, monkeypatch, real_pipeline, rescores, no_sleep):
    """Rows the API will not page to: the run is imported as an incomplete scan - findings it
    did read are added, none is closed, no host is marked clean, the watermark stays."""
    _configure(db, lob.id)
    estate = FalconEstate(3_000, 60, tie_block=40, closed_every=0).install(monkeypatch)
    state = spotlight.ingest(db, session_factory=real_pipeline)
    assert state["complete"] and state["detections"] == 3_000
    first = dict(spotlight.get_state(db))
    # Falcon now refuses to page past 1,000 rows of any query, and a block of 2,000 detections
    # shares one second: unreadable. (A detection missing from this run must not be closed.)
    FalconEstate(3_000, 60, tie_block=2_000, closed_every=0, deep_cap=1_000).install(monkeypatch)
    monkeypatch.setattr(spotlight, "_mode", lambda *a: ("full", None))
    monkeypatch.setattr(spotlight, "PARTITION_ROWS", 100_000)
    state = spotlight.ingest(db, session_factory=real_pipeline)
    assert state["status"] == "complete" and state["complete"] is False, state
    assert any("incomplete scan" in n for n in state["notes"])
    assert state["watermark"] == first["watermark"] and state["full_sync_at"] == first["full_sync_at"]
    scan = db.get(ScanImport, state["imports"][0]["scan_import_id"])
    assert scan.filename.endswith("(incomplete)")
    assert db.query(HostScan).filter_by(scan_import_id=scan.id, complete=True).count() == 0
    from app.models.vulnerability_group import VulnerabilityGroup

    db.expire_all()
    assert db.query(VulnerabilityGroup).filter(VulnerabilityGroup.solution_status == "resolved").count() == 0


def test_max_rows_is_an_incomplete_run_too(db, lob, monkeypatch, rescores, no_sleep):
    _configure(db, lob.id, max_rows=1_000)
    FalconEstate(3_000, 60).install(monkeypatch)
    ingested = []
    monkeypatch.setattr("app.ingestion.pipeline.run_ingestion", lambda *a: ingested.append(a))
    monkeypatch.setattr(app_settings, "upload_dir", "/tmp")
    state = spotlight.ingest(db)
    assert state["detections"] == 1_000 and state["complete"] is False and "watermark" not in state
    assert any("max_rows" in n for n in state["notes"])
    scan = db.get(ScanImport, state["imports"][0]["scan_import_id"])
    assert scan.progress == {"import_options": {"complete": False}}


def test_old_default_cap_is_migrated():
    """Installs that saved the settings carry max_rows=500000 (the old default), which stopped
    larger estates; migration 0065_cs clears it and keeps a cap an admin chose."""
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0065_cs_spotlight_ingest_settings.py"
    spec = importlib.util.spec_from_file_location("m0065_cs", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.migrated_settings({"max_rows": 500000, "enabled": True}) == {"max_rows": 0, "enabled": True}
    assert module.migrated_settings({"max_rows": 200000}) == {"max_rows": 200000}
