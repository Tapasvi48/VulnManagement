"""CrowdStrike integration: parsing Spotlight/Intelligence/CSV shapes, merging and upserting
into crowdstrike_cve, the aggregate scoring reads, and the settings API's secret handling.
No test here touches the network - the sync's HTTP layer is exercised through a fake client."""

import httpx
import pytest

from app.models.threat_intel import CrowdStrikeCve, CrowdStrikeLookup
from app.prioritization import crowdstrike_client as cs
from app.settings_store import get_crowdstrike_sync_state, set_secret

SPOTLIGHT_ROW = {
    "id": "aid1_abc",
    "aid": "aid1",
    "status": "open",
    "cve": {
        "id": "CVE-2021-44228",
        "base_score": 10.0,
        "severity": "CRITICAL",
        "exploit_status": 90,
        "exprt_rating": "CRITICAL",
        "description": "Log4Shell",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cisa_info": {"is_cisa_kev": True, "due_date": "2021-12-24T00:00:00Z"},
        "actors": ["LIMINAL PANDA", "WIZARD SPIDER"],
        "references": ["https://logging.apache.org/log4j/2.x/security.html"],
        "published_date": "2021-12-10T10:15:00Z",
    },
    "remediation": {"entities": [{"id": "r1", "title": "Update Apache Log4j",
                                  "action": "Update to 2.17.1 or later"}]},
}


def test_parse_spotlight_row():
    row = cs.parse_spotlight_row(SPOTLIGHT_ROW)
    assert row["cve_id"] == "CVE-2021-44228"
    assert row["exprt_rating"] == "CRITICAL"
    assert row["exploit_status"] == cs.EXPLOIT_ACTIVELY_USED
    assert row["is_cisa_kev"] is True
    assert row["actors"] == ["LIMINAL PANDA", "WIZARD SPIDER"]
    assert row["remediation"] == [{"title": "Update Apache Log4j",
                                   "action": "Update to 2.17.1 or later"}]


def test_parse_spotlight_row_without_a_cve_is_skipped():
    assert cs.parse_spotlight_row({"cve": {"id": "CS-MISCONFIG-1"}}) is None
    assert cs.parse_spotlight_row({}) is None


@pytest.mark.parametrize(
    "value, expected",
    [(90, 90), ("60", 60), (45, 30), ("Actively Used", 90), ("easily accessible", 60),
     ("Available", 30), ("unproven", 0), (0, 0), (None, None), ("", None), ("weird", None)],
)
def test_normalize_exploit_status(value, expected):
    assert cs.normalize_exploit_status(value) == expected


def test_normalize_exprt():
    assert cs.normalize_exprt("high") == "HIGH"
    assert cs.normalize_exprt("UNKNOWN") is None
    assert cs.normalize_exprt(None) is None


def test_parse_intel_row_has_no_exprt_and_reads_related_actors():
    row = cs.parse_intel_row({
        "cve": "cve-2023-20198",
        "cvss_v3_base": {"score": 10.0, "severity": "CRITICAL"},
        "exploit_status": "Actively Used",
        "related_actors": [{"name": "OPERATOR PANDA"}],
    })
    assert row["cve_id"] == "CVE-2023-20198"
    assert row["exprt_rating"] is None
    assert row["exploit_status"] == 90
    assert row["actors"] == ["OPERATOR PANDA"]
    assert row["source"] == "intel"


def test_merge_keeps_the_more_severe_value_and_unions_lists():
    low = {**cs.parse_spotlight_row(SPOTLIGHT_ROW), "exprt_rating": "LOW", "exploit_status": 30,
           "actors": ["A"]}
    high = {**cs.parse_spotlight_row(SPOTLIGHT_ROW), "exprt_rating": "HIGH", "exploit_status": 90,
            "actors": ["B"]}
    merged = cs.merge_rows(cs.merge_rows(None, low), high)
    assert merged["exprt_rating"] == "HIGH"
    assert merged["exploit_status"] == 90
    assert merged["actors"] == ["A", "B"]


CSV = (
    "Hostname,CVE ID,ExPRT Rating,Exploit status,Base Score,CISA KEV,Remediation\n"
    "srv1,CVE-2021-44228,Critical,Actively used,10,Yes,Update Log4j\n"
    "srv2,CVE-2021-44228,Critical,Actively used,10,Yes,Update Log4j\n"
    "srv1,CVE-2020-0001,Low,Unproven,5.5,No,\n"
    "srv3,not-a-cve,Low,Unproven,1,No,\n"
)


def test_parse_csv_export_merges_hosts_and_skips_non_cves():
    rows, read = cs.parse_csv_export(CSV.encode())
    assert read == 4
    assert set(rows) == {"CVE-2021-44228", "CVE-2020-0001"}
    log4j = rows["CVE-2021-44228"]
    assert log4j["sensor_host_count"] == 2
    assert log4j["exprt_rating"] == "CRITICAL"
    assert log4j["exploit_status"] == 90
    assert log4j["is_cisa_kev"] is True
    assert log4j["remediation"] == [{"title": "Update Log4j"}]


def test_parse_csv_export_needs_a_cve_column():
    with pytest.raises(cs.CrowdStrikeError):
        cs.parse_csv_export(b"host,score\nsrv1,5\n")


def test_import_then_aggregate_for_scoring(db):
    state = cs.import_csv(db, CSV.encode(), "export.csv")
    assert state["cves_written"] == 2
    assert get_crowdstrike_sync_state(db)["status"] == "complete"

    intel = cs.get_cs_intel(db, ["cve-2021-44228", "CVE-2020-0001", "CVE-1999-0001"])
    assert intel.covered == ["CVE-2020-0001", "CVE-2021-44228"]
    assert intel.exprt_rating == "CRITICAL"  # the most severe across the set
    assert intel.exploit_status == 90
    assert intel.is_cisa_kev

    nothing = cs.get_cs_intel(db, ["CVE-1999-0001"])
    assert not nothing.has_data and nothing.exprt_rating is None


def test_upsert_without_a_rating_does_not_erase_one(db):
    cs.upsert_rows(db, {"CVE-2021-1": {"cve_id": "CVE-2021-1", "exprt_rating": "HIGH",
                                       "exploit_status": 60, "source": "spotlight"}})
    cs.upsert_rows(db, {"CVE-2021-1": {"cve_id": "CVE-2021-1", "exprt_rating": None,
                                       "exploit_status": None, "actors": ["X"],
                                       "source": "intel"}})
    row = db.get(CrowdStrikeCve, "CVE-2021-1")
    db.refresh(row)
    assert (row.exprt_rating, row.exploit_status, row.actors) == ("HIGH", 60, ["X"])


def test_telecom_actor_matching_ignores_case_and_spacing():
    assert cs.telecom_actors_in(["LightBasin", "WIZARD SPIDER"], ["LIGHT BASIN"]) == ["LightBasin"]
    assert cs.telecom_actors_in(["WIZARD SPIDER"], ["LIMINAL PANDA"]) == []


class _FakeClient:
    """Stands in for the authenticated httpx client: serves canned Spotlight pages by filter."""

    def __init__(self, pages: dict[str, list[dict]]):
        self.pages = pages
        self.filters: list[str] = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, path, params=None, **_kw):
        fql = dict(params)["filter"] if not isinstance(params, dict) else params["filter"]
        self.filters.append(fql)
        body = {"resources": self.pages.get(fql, []), "meta": {"pagination": {}}}
        return httpx.Response(200, json=body, request=httpx.Request(method, "https://x" + path))


def _configure(db):
    set_secret(db, "crowdstrike_client_id", "id-1234567890")
    set_secret(db, "crowdstrike_client_secret", "s3cr3t-value-abcdef")


def test_sync_looks_up_scan_cves_only_and_records_misses(db, monkeypatch):
    other = {**SPOTLIGHT_ROW, "aid": "aid2", "cve": {**SPOTLIGHT_ROW["cve"], "id": "CVE-2022-0002",
                                                     "exprt_rating": "MEDIUM", "exploit_status": 0}}
    batch = "cve.id:['CVE-2021-44228','CVE-2022-0002','CVE-2023-0003']"
    fake = _FakeClient({batch: [SPOTLIGHT_ROW, other]})
    monkeypatch.setattr(cs, "_open_client", lambda _db: fake)
    monkeypatch.setattr(cs, "scan_cves", lambda _db: ["CVE-2021-44228", "CVE-2022-0002",
                                                      "CVE-2023-0003"])
    monkeypatch.setattr(cs, "_collect_intel", lambda *a: 0)

    state = cs.sync(db)
    assert state["status"] == "complete"
    assert fake.filters == [batch]  # no whole-estate pull
    assert (state["looked_up"], state["cves_written"]) == (3, 2)
    assert (state["scan_cves"], state["scan_cves_covered"]) == (3, 2)
    assert db.get(CrowdStrikeCve, "CVE-2022-0002").exprt_rating == "MEDIUM"
    # Two CVEs rated by CrowdStrike; the third goes to the public sources.
    assert (state["crowdstrike_rated"], state["sent_to_public"]) == (2, 1)
    miss = db.get(CrowdStrikeLookup, "CVE-2023-0003")
    assert miss is not None and miss.found is False

    # Second sync the same day: every CVE is fresh, CrowdStrike is not called.
    fake.filters.clear()
    again = cs.sync(db)
    assert again["status"] == "complete" and again["to_look_up"] == 0
    assert fake.filters == []
    assert "last 24 h" in again["notes"][0]

    # Full sync asks about all of them again, including the one CrowdStrike did not know.
    full = cs.sync(db, full=True)
    assert full["mode"] == "full" and full["looked_up"] == 3
    assert fake.filters == [batch]


def test_full_sync_resumes_after_a_broken_connection(db, monkeypatch):
    """100 CVEs, the connection to CrowdStrike is lost after the first batch (and stays lost
    through every retry): the next Full sync continues with the rest instead of starting again."""
    cves = [f"CVE-2024-{n:05d}" for n in range(1, 301)]  # two batches of 200 and 100
    monkeypatch.setattr(cs, "scan_cves", lambda _db: cves)
    monkeypatch.setattr(cs, "_collect_intel", lambda *a: 0)
    asked: list[list[str]] = []

    class Flaky(_FakeClient):
        def request(self, method, path, params=None, **kw):
            fql = dict(params)["filter"]
            batch = fql[len("cve.id:["):-1].replace("'", "").split(",")
            asked.append(batch)
            if batch[0] == cves[200] and self.fail:
                raise httpx.ConnectError("connection reset")
            return super().request(method, path, params=params, **kw)

    fake = Flaky({})
    fake.fail = True
    monkeypatch.setattr(cs, "_open_client", lambda _db: fake)
    sleeps: list[float] = []
    monkeypatch.setattr("time.sleep", sleeps.append)
    first = cs.sync(db, full=True)
    assert first["status"] == "failed" and first["looked_up"] == 200
    assert len(sleeps) == cs._RETRIES  # retried with backoff before giving up

    fake.fail = False
    asked.clear()
    second = cs.sync(db, full=True)
    assert second["status"] == "complete", second
    assert second["looked_up"] == 100 and asked == [cves[200:]]
    assert "Continued" in second["notes"][0]

    # Once complete, the next Full sync is a fresh one over everything.
    asked.clear()
    third = cs.sync(db, full=True)
    assert third["looked_up"] == 300 and len(asked) == 2


def test_capped_spotlight_batch_asks_again_for_the_cves_not_seen(monkeypatch):
    busy = {**SPOTLIGHT_ROW}
    quiet = {**SPOTLIGHT_ROW, "cve": {**SPOTLIGHT_ROW["cve"], "id": "CVE-2022-0002"}}
    filters = []

    class Paged:
        def request(self, method, path, params=None, **kw):
            fql = dict(params)["filter"]
            filters.append(fql)
            if "CVE-2021-44228" in fql:  # busy CVE fills every page
                body = {"resources": [busy], "meta": {"pagination": {"after": "more"}}}
            else:
                body = {"resources": [quiet], "meta": {"pagination": {}}}
            return httpx.Response(200, json=body, request=httpx.Request(method, "https://x" + path))

    monkeypatch.setattr(cs, "_MAX_PAGES_PER_BATCH", 2)
    merged: dict = {}
    cs._collect_spotlight(Paged(), "cve.id:['CVE-2021-44228','CVE-2022-0002']", merged,
                          wanted={"CVE-2021-44228", "CVE-2022-0002"})
    assert set(merged) == {"CVE-2021-44228", "CVE-2022-0002"}
    assert filters[-1] == "cve.id:['CVE-2022-0002']"


def test_sync_with_no_scan_cves_finishes_without_calling_crowdstrike(db, monkeypatch):
    def boom(_db):
        raise AssertionError("must not connect")

    monkeypatch.setattr(cs, "_open_client", boom)
    monkeypatch.setattr(cs, "scan_cves", lambda _db: [])
    for full in (False, True):
        state = cs.sync(db, full=full)
        assert state["status"] == "complete"
        assert state["to_look_up"] == 0
        assert "nothing to look up" in state["notes"][0]


def test_sync_if_due_is_quiet_when_nothing_new(db, monkeypatch):
    monkeypatch.setattr(cs, "scan_cves", lambda _db: ["CVE-2021-44228"])
    assert cs.sync_if_due(db) is None  # not configured
    _configure(db)
    called = []
    monkeypatch.setattr(cs, "sync", lambda _db, **kw: called.append(kw) or {"status": "complete"})
    assert cs.sync_if_due(db) == {"status": "complete"}
    cs._record_lookups(db, ["CVE-2021-44228"], set())
    assert cs.sync_if_due(db) is None and len(called) == 1


def test_targeted_spotlight_stops_paging_once_the_batch_is_seen(db, monkeypatch):
    _configure(db)
    monkeypatch.setattr(cs, "scan_cves", lambda _db: ["CVE-2021-44228"])
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth2/token":
            return httpx.Response(201, json={"access_token": "tok"})
        calls.append(request.url.path)
        if len(calls) == 1:  # rate limited once
            return httpx.Response(429, headers={"Retry-After": "0"}, json={})
        # A CVE on many hosts: Spotlight would page forever; one page is enough.
        return httpx.Response(200, json={"resources": [SPOTLIGHT_ROW],
                                         "meta": {"pagination": {"after": "next"}}})

    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setattr("time.sleep", lambda _s: None)
    state = cs.sync(db)
    assert state["status"] == "complete", state
    assert calls == [cs._SPOTLIGHT_PATH, cs._SPOTLIGHT_PATH]  # 429, retry, then stop
    assert db.get(CrowdStrikeCve, "CVE-2021-44228").exprt_rating == "CRITICAL"


def test_sync_failure_is_recorded_without_leaking_the_secret(db, monkeypatch):
    set_secret(db, "crowdstrike_client_id", "id-1234567890")
    set_secret(db, "crowdstrike_client_secret", "s3cr3t-value-abcdef")

    def refuse(_db):
        request = httpx.Request("POST", "https://api.crowdstrike.com/oauth2/token",
                                content=b"client_secret=s3cr3t-value-abcdef")
        raise httpx.HTTPStatusError(
            "401 for s3cr3t-value-abcdef", request=request,
            response=httpx.Response(401, json={"errors": [{"message": "access denied"}]},
                                    request=request),
        )

    monkeypatch.setattr(cs, "_open_client", refuse)
    monkeypatch.setattr(cs, "scan_cves", lambda _db: ["CVE-2021-44228"])
    state = cs.sync(db)
    assert state["status"] == "failed"
    assert "HTTP 401" in state["error"] and "access denied" in state["error"]
    assert "s3cr3t" not in str(state)


def test_missing_credentials_give_a_clear_error(db):
    ok, detail = cs.check_connection(db)
    assert not ok and "not configured" in detail


def test_settings_api_never_returns_credentials(client):
    saved = client.put(
        "/api/crowdstrike/settings",
        json={"client_id": "abcdef0123456789", "client_secret": "topsecretvalue9876",
              "api_base": "https://api.eu-1.crowdstrike.com/", "telecom_actors": ["LIMINAL PANDA"]},
    )
    assert saved.status_code == 200
    body = saved.json()
    assert body["api_base"] == "https://api.eu-1.crowdstrike.com"
    assert body["client_secret"] == {"configured": True, "hint": "••••9876", "source": "db"}
    assert body["telecom_actors"] == ["LIMINAL PANDA"]
    assert "topsecretvalue9876" not in saved.text and "abcdef0123456789" not in saved.text
    assert "topsecretvalue9876" not in client.get("/api/crowdstrike/settings").text

    # A later save that omits the credentials leaves them in place.
    again = client.put("/api/crowdstrike/settings", json={"use_intel_api": False}).json()
    assert again["client_secret"]["configured"] and again["use_intel_api"] is False

    cleared = client.put("/api/crowdstrike/settings", json={"clear_credentials": True}).json()
    assert not cleared["client_id"]["configured"]


def test_settings_api_rejects_a_non_https_base(client):
    resp = client.put("/api/crowdstrike/settings", json={"api_base": "http://evil.example"})
    assert resp.status_code == 400


def test_sync_endpoint_requires_credentials(client):
    assert client.post("/api/crowdstrike/sync", json={}).status_code == 400


def test_import_and_browse_endpoints(client):
    resp = client.post("/api/crowdstrike/import", files={"file": ("e.csv", CSV, "text/csv")})
    assert resp.status_code == 200
    status = resp.json()
    assert status["total_cves"] == 2
    assert status["by_exprt"]["CRITICAL"] == 1 and status["actively_used"] == 1

    listing = client.get("/api/crowdstrike/cves", params={"exprt": "critical"}).json()
    assert listing["total"] == 1
    assert listing["items"][0]["exploit_status_label"] == "actively used"

    bad = client.post("/api/crowdstrike/import", files={"file": ("e.csv", "a,b\n1,2\n", "text/csv")})
    assert bad.status_code == 400


def test_check_connection_through_the_real_client(db, monkeypatch):
    """Regression: the token request used to open the httpx client before `with` re-opened
    it, which httpx rejects ("Cannot open a client instance more than once")."""
    set_secret(db, "crowdstrike_client_id", "id-1234567890")
    set_secret(db, "crowdstrike_client_secret", "s3cr3t-value-abcdef")
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        if request.url.path == "/oauth2/token":
            return httpx.Response(201, json={"access_token": "tok"})
        assert request.headers["Authorization"] == "Bearer tok"
        return httpx.Response(200, json={"resources": [], "meta": {"pagination": {"total": 42}}})

    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    ok, detail = cs.check_connection(db)
    assert ok, detail
    assert "42" in detail
    assert seen == ["/oauth2/token", cs._SPOTLIGHT_PATH]


def test_intelligence_403_is_a_note_and_spotlight_results_are_kept(db, monkeypatch):
    monkeypatch.setattr(cs, "scan_cves", lambda _db: ["CVE-2021-44228", "CVE-2023-0003"])
    fake = _FakeClient({"cve.id:['CVE-2021-44228','CVE-2023-0003']": [SPOTLIGHT_ROW]})
    monkeypatch.setattr(cs, "_open_client", lambda _db: fake)

    def forbidden(*_a):
        req = httpx.Request("GET", "https://x/intel/queries/vulnerabilities/v1")
        raise httpx.HTTPStatusError("403", request=req, response=httpx.Response(403, request=req))

    monkeypatch.setattr(cs, "_collect_intel", forbidden)
    state = cs.sync(db)
    assert state["status"] == "complete"
    assert state["cves_written"] == 1
    assert "HTTP 403" in state["notes"][0] and "public rating" in state["notes"][0]


def test_sync_rescores_the_vulnerabilities_it_looked_up(db, monkeypatch):
    monkeypatch.setattr(cs, "scan_cves", lambda _db: ["CVE-2021-44228"])
    monkeypatch.setattr(cs, "_open_client", lambda _db: _FakeClient({"cve.id:['CVE-2021-44228']": [SPOTLIGHT_ROW]}))
    monkeypatch.setattr(cs, "_collect_intel", lambda *a: 0)
    asked = []
    monkeypatch.setattr("app.prioritization.pipeline.rescore_for_cves",
                        lambda _db, cves, **k: asked.append(set(cves)) or 1)
    state = cs.sync(db)
    assert state["status"] == "complete" and state["rescored"] == 1
    assert asked == [{"CVE-2021-44228"}]


def test_unreachable_public_host_is_skipped_after_a_few_failures():
    from app import net_guard

    net_guard._state.clear()
    calls = []

    def refuse(self, request):
        calls.append(request.url.host)
        raise httpx.ConnectError("blocked", request=request)

    original = net_guard._original
    net_guard._original = refuse
    try:
        transport = httpx.HTTPTransport()
        for _ in range(6):
            with pytest.raises(httpx.ConnectError):
                net_guard._guarded(transport, httpx.Request("GET", "https://api.first.org/data/v1/epss"))
        assert len(calls) == net_guard.FAILURES_TO_TRIP  # the rest failed at once
        assert not [s for s in net_guard.status() if s["host"] == "api.first.org"][0]["reachable"]
        # A configured host (CrowdStrike) is never short-circuited.
        for _ in range(5):
            with pytest.raises(httpx.ConnectError):
                net_guard._guarded(transport, httpx.Request("GET", "https://api.crowdstrike.com/x"))
        assert calls.count("api.crowdstrike.com") == 5
    finally:
        net_guard._original = original
        net_guard._state.clear()


def test_public_ssl_switch_only_affects_public_hosts():
    from app import net_guard

    seen = []
    original = net_guard._original

    def record(transport, request):
        insecure = transport in net_guard._insecure_by_proxy.values()
        seen.append((request.url.host, insecure))
        if request.url.host == "www.cisa.gov" and not insecure:
            raise httpx.ConnectError("CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate", request=request)
        return httpx.Response(200, request=request)

    net_guard._original = record
    try:
        net_guard.set_public_verify(False)
        transport = httpx.HTTPTransport()
        net_guard._guarded(transport, httpx.Request("GET", "https://www.cisa.gov/feed"))
        net_guard._guarded(transport, httpx.Request("GET", "https://api.crowdstrike.com/x"))
        assert seen == [("www.cisa.gov", False), ("www.cisa.gov", True), ("api.crowdstrike.com", False)]
    finally:
        net_guard.set_public_verify(True)
        net_guard._original = original
        net_guard._state.clear()
