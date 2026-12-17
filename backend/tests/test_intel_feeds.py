"""Public threat-intel feeds (CISA KEV, FIRST EPSS, NVD 2.0, CIRCL) and the scheduled intel
refresh (app/prioritization/intel_refresh.py, routes/intel.py).

No test touches the network: every feed is answered by httpx.MockTransport, routed by host.
Payloads follow the real feeds' shapes. Retry back-off and the NVD / CIRCL pacing are switched
off so failure paths run instantly.
"""

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.models.solution_status import RESOLVED
from app.models.threat_intel import CirclCache, CveEnrichment, EpssCache, IntelFeedStatus, KevEntry
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import circl_client, epss_client, intel_refresh, kev_client, nvd_client, pipeline
from app.prioritization.pipeline import rescore_for_cves as _real_rescore_for_cves

KEV_HOST = "www.cisa.gov"
EPSS_HOST = "api.first.org"
NVD_HOST = "services.nvd.nist.gov"
CIRCL_HOST = "cve.circl.lu"
TEAMS_WEBHOOK = "https://prod-00.westeurope.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=TESTSIG"


# --- fixtures --------------------------------------------------------------------------------


class FakeFeeds:
    """Routes every httpx.Client request by host to a handler; records what was asked."""

    def __init__(self):
        self.handlers: dict = {}
        self.requests: list[httpx.Request] = []
        self.unexpected: list[str] = []

    def on(self, host, handler):
        self.handlers[host] = handler

    def to(self, host) -> list[httpx.Request]:
        return [r for r in self.requests if r.url.host == host]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        handler = self.handlers.get(request.url.host)
        if handler is None:
            self.unexpected.append(str(request.url))
            return httpx.Response(599)
        return handler(request)


@pytest.fixture()
def feeds(monkeypatch):
    fake = FakeFeeds()
    real = httpx.Client

    def client(*args, **kwargs):
        kwargs.pop("transport", None)
        return real(*args, transport=httpx.MockTransport(fake), **kwargs)

    monkeypatch.setattr(httpx, "Client", client)
    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE", raising=False)
    from app.prioritization import exploit_intel, feed_http

    fake.sleeps = []
    monkeypatch.setattr(feed_http, "_sleep", lambda s: fake.sleeps.append(round(s, 2)))
    monkeypatch.setattr(nvd_client, "_throttle", lambda _has_key: None)
    monkeypatch.setattr(circl_client, "_throttle", lambda: None)
    # The bulk exploit sources (ExploitDB, Metasploit, nuclei, VulnCheck) have their own tests
    # (tests/test_intel_incremental.py) - keep their cache as it is here.
    monkeypatch.setattr(exploit_intel, "_refresh_exploit_refs", lambda _db: None)
    monkeypatch.setattr(exploit_intel, "refresh_exploit_refs", lambda _db, **_k: exploit_intel.ExploitRefresh())
    yield fake
    assert fake.unexpected == [], f"unexpected outbound requests: {fake.unexpected}"


# --- real-shaped payloads -------------------------------------------------------------------


def kev_payload(cves: list[str]) -> dict:
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.12.12",
        "dateReleased": "2026-12-12T17:01:44.0753Z",
        "count": len(cves),
        "vulnerabilities": [
            {
                "cveID": cve,
                "vendorProject": "Example",
                "product": "Gateway",
                "vulnerabilityName": "Example Gateway Remote Code Execution",
                "dateAdded": "2026-12-11",
                "shortDescription": "A remote attacker can execute code.",
                "requiredAction": "Apply mitigations per vendor instructions.",
                "dueDate": "2027-01-01",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "https://example.com/advisory",
                "cwes": ["CWE-787"],
            }
            for cve in cves
        ],
    }


def epss_row(cve: str, score: float, percentile: float = 0.5) -> dict:
    # The API sends the numbers as strings.
    return {"cve": cve, "epss": f"{score:.9f}", "percentile": f"{percentile:.9f}", "date": "2026-12-12"}


def epss_handler(scores: dict[str, float], page_size: int = 100):
    """A FIRST EPSS API: filters by the `cve` list, pages by limit/offset (honouring at most
    page_size rows per page, like the real API's own cap)."""

    def handle(request: httpx.Request) -> httpx.Response:
        wanted = [c for c in request.url.params.get("cve", "").split(",") if c]
        assert len(wanted) <= 100, "EPSS batches must stay at 100 CVEs"
        rows = [epss_row(c, scores[c]) for c in wanted if c in scores]
        offset = int(request.url.params.get("offset", 0))
        limit = min(int(request.url.params.get("limit", 100)), page_size)
        return httpx.Response(200, json={
            "status": "OK", "status-code": 200, "version": "1.0", "access": "public",
            "total": len(rows), "offset": offset, "limit": limit, "data": rows[offset:offset + limit],
        })

    return handle


def nvd_cve(cve_id: str, metrics: dict | None = None, cwes=("CWE-79",), refs=()) -> dict:
    return {
        "id": cve_id,
        "sourceIdentifier": "cve@mitre.org",
        "published": "2021-12-10T10:15:09.143",
        "lastModified": "2026-11-01T12:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Example vulnerability."}],
        "metrics": metrics or {},
        "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary",
                        "description": [{"lang": "en", "value": c} for c in cwes]}],
        "references": [{"url": url, "source": "cve@mitre.org", "tags": tags} for url, tags in refs],
    }


def v3(score, version="3.1", kind="Primary", vector=None):
    return {
        "source": "nvd@nist.gov" if kind == "Primary" else "cna@example.com",
        "type": kind,
        "cvssData": {"version": version,
                     "vectorString": vector or f"CVSS:{version}/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                     "baseScore": score, "baseSeverity": "CRITICAL"},
        "exploitabilityScore": 3.9, "impactScore": 5.9,
    }


def v2(score):
    return {"source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {"version": "2.0", "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "baseScore": score},
            "baseSeverity": "HIGH"}


def nvd_response(cve: dict) -> dict:
    return {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "format": "NVD_CVE",
            "version": "2.0", "timestamp": "2026-12-12T10:00:00.000",
            "vulnerabilities": [{"cve": cve}]}


# --- CISA KEV --------------------------------------------------------------------------------


def test_kev_catalog_parse_real_shape():
    payload = kev_payload(["CVE-2021-44228", "CVE-2023-4966"])
    payload["vulnerabilities"].append({"cveID": " cve-2024-3400 ", "vendorProject": "Palo Alto"})
    payload["vulnerabilities"].append({"vendorProject": "no id"})
    payload["vulnerabilities"].append("junk")
    assert kev_client.parse_kev_catalog(payload) == {"CVE-2021-44228", "CVE-2023-4966", "CVE-2024-3400"}
    for broken in ({}, {"vulnerabilities": None}, [], "<html>maintenance</html>"):
        with pytest.raises(ValueError):
            kev_client.parse_kev_catalog(broken)


def test_kev_refresh_adds_and_removes_and_rejects_a_truncated_catalog(db, feeds):
    for cve in ("CVE-2021-44228", "CVE-2020-0001"):
        db.add(KevEntry(cve_id=cve))
    db.flush()
    catalog = ["CVE-2021-44228", "CVE-2026-1111"]
    feeds.on(KEV_HOST, lambda r: httpx.Response(200, json=kev_payload(catalog)))
    result = kev_client.refresh_kev_catalog(db)
    assert result.total == 2 and result.added == {"CVE-2026-1111"} and result.removed == {"CVE-2020-0001"}
    assert {r.cve_id for r in db.query(KevEntry).all()} == {"CVE-2021-44228", "CVE-2026-1111"}

    # A download that lost most of the catalog is a broken download, not mass delisting.
    for i in range(20):
        db.add(KevEntry(cve_id=f"CVE-2019-{1000 + i}"))
    db.flush()
    with pytest.raises(ValueError, match="truncated"):
        kev_client.refresh_kev_catalog(db)
    assert db.query(KevEntry).count() == 22


@pytest.mark.parametrize("status", [429, 500, 503])
def test_kev_errors_keep_the_cached_catalog_and_record_the_error(db, feeds, status):
    db.add(KevEntry(cve_id="CVE-2021-44228", added_at=datetime.now(timezone.utc) - timedelta(days=3)))
    db.flush()
    feeds.on(KEV_HOST, lambda r: httpx.Response(status, text="busy"))
    assert kev_client.get_kev_cve_set(db) == {"CVE-2021-44228"}
    assert len(feeds.to(KEV_HOST)) == 3  # retried: 429 / 5xx are transient
    row = db.get(IntelFeedStatus, "cisa_kev")
    assert row.last_error.startswith(f"HTTP {status}") and KEV_HOST in row.last_error
    assert row.last_success_at is None and row.last_attempt_at is not None
    # Within the retry-after window the scoring path does not hammer the feed again.
    kev_client.get_kev_cve_set(db)
    assert len(feeds.to(KEV_HOST)) == 3


def test_kev_network_error_keeps_cache(db, feeds):
    db.add(KevEntry(cve_id="CVE-2021-44228"))
    db.flush()

    def down(request):
        raise httpx.ConnectError("connection refused", request=request)

    feeds.on(KEV_HOST, down)
    with pytest.raises(httpx.ConnectError):
        kev_client.refresh_kev_catalog(db)
    assert {r.cve_id for r in db.query(KevEntry).all()} == {"CVE-2021-44228"}


def test_kev_ttl_follows_the_last_successful_pull(db, feeds):
    feeds.on(KEV_HOST, lambda r: httpx.Response(200, json=kev_payload(["CVE-2021-44228"])))
    assert kev_client.get_kev_cve_set(db) == {"CVE-2021-44228"}
    assert db.get(IntelFeedStatus, "cisa_kev").item_count == 1
    # Fresh pull: no request until kev_cache_ttl_hours have passed, even though CISA added
    # nothing (the old check keyed on the newest entry re-downloaded every call then).
    kev_client.get_kev_cve_set(db)
    kev_client.get_kev_cve_set(db)
    assert len(feeds.to(KEV_HOST)) == 1


# --- FIRST EPSS ------------------------------------------------------------------------------


def test_epss_parse_real_shape():
    payload = {
        "status": "OK", "status-code": 200, "version": "1.0", "access": "public",
        "total": 4, "offset": 0, "limit": 100,
        "data": [epss_row("CVE-2021-44228", 0.94358, 0.99961), epss_row("cve-2022-27225", 0.00224, 0.60386),
                 {"cve": "CVE-2023-0001", "epss": "n/a", "percentile": "0.1"}, {"cve": "CVE-2023-0002"}],
    }
    scores, total = epss_client.parse_epss_page(payload)
    assert total == 4
    assert scores == {"CVE-2021-44228": (0.94358, 0.99961), "CVE-2022-27225": (0.00224, 0.60386)}
    with pytest.raises(ValueError):
        epss_client.parse_epss_page({"status": "error", "message": "bad query"})


def test_epss_refresh_batches_and_follows_pages(db, feeds):
    cves = [f"CVE-2026-{i:05d}" for i in range(250)]
    scores = {c: (i % 100) / 100 for i, c in enumerate(cves)}
    feeds.on(EPSS_HOST, epss_handler(scores, page_size=40))  # the server pages at 40 rows
    result = epss_client.refresh_epss_scores(db, cves)
    assert result.batches == 3 and result.failed_batches == 0
    assert result.scores == {c: (s, 0.5) for c, s in scores.items()}
    assert db.query(EpssCache).count() == 250
    # 100 + 100 + 50 CVEs; 40-row pages: 3 + 3 + 2 requests.
    assert len(feeds.to(EPSS_HOST)) == 8
    assert {r.url.params.get("offset", "0") for r in feeds.to(EPSS_HOST)} == {"0", "40", "80"}


def test_epss_failed_batch_keeps_the_cached_scores(db, feeds):
    db.add(EpssCache(cve_id="CVE-2026-00000", score=0.31, percentile=0.9,
                     fetched_at=datetime.now(timezone.utc) - timedelta(days=5)))
    db.flush()
    cves = [f"CVE-2026-{i:05d}" for i in range(150)]
    good = epss_handler({c: 0.02 for c in cves})

    def handler(request):
        if "CVE-2026-00000" in request.url.params.get("cve", ""):
            return httpx.Response(429, json={"status": "error"})
        return good(request)

    feeds.on(EPSS_HOST, handler)
    result = epss_client.refresh_epss_scores(db, cves)
    assert result.failed_batches == 1 and result.batches == 2 and len(result.scores) == 50
    assert "HTTP 429" in result.errors[0]
    assert db.get(EpssCache, "CVE-2026-00000").score == 0.31  # first batch failed: kept


# --- NVD 2.0 ---------------------------------------------------------------------------------


def test_nvd_parse_prefers_v31_primary_then_v30_then_v2():
    both = nvd_cve("CVE-2021-44228", {
        "cvssMetricV31": [v3(9.0, kind="Secondary"), v3(10.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")],
        "cvssMetricV30": [v3(9.8, version="3.0")],
        "cvssMetricV2": [v2(9.3)],
    }, cwes=("CWE-502", "CWE-400", "NVD-CWE-noinfo"),
        refs=[("https://github.com/x/poc", ["Exploit", "Third Party Advisory"]), ("https://vendor/adv", ["Vendor Advisory"])])
    r = nvd_client.parse_cve(both)
    assert (r.cvss_score, r.cvss_version) == (10.0, "3.1") and "S:C" in r.cvss_vector
    assert r.cwe_ids == ["CWE-502", "CWE-400"] and r.exploit_references == ["https://github.com/x/poc"]

    r = nvd_client.parse_cve(nvd_cve("CVE-2018-0001", {"cvssMetricV30": [v3(7.5, version="3.0")], "cvssMetricV2": [v2(5.0)]}))
    assert (r.cvss_score, r.cvss_version) == (7.5, "3.0") and r.cvss_vector.startswith("CVSS:3.0/")

    r = nvd_client.parse_cve(nvd_cve("CVE-2009-0001", {"cvssMetricV2": [v2(6.8)]}))
    assert (r.cvss_score, r.cvss_version, r.cvss_vector) == (6.8, "2.0", "AV:N/AC:L/Au:N/C:P/I:P/A:P")

    # Awaiting analysis: no metrics at all, or a metric with no usable score.
    for metrics in ({}, {"cvssMetricV31": []}, {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": None}}]}):
        r = nvd_client.parse_cve(nvd_cve("CVE-2026-9999", metrics, cwes=("NVD-CWE-noinfo",)))
        assert (r.cvss_score, r.cvss_vector, r.cvss_version, r.cwe_ids) == (None, None, None, [])
    # The legacy 4-tuple helper is the same parse.
    assert nvd_client._parse(both)[0] == 10.0


def test_nvd_refresh_fetches_only_cves_missing_cvss(db, feeds):
    old = datetime.now(timezone.utc) - timedelta(days=30)
    db.add_all([
        CveEnrichment(cve_id="CVE-2021-0001", cvss_v3_score=9.8, cwe_ids=[], exploit_references=[]),  # has CVSS
        CveEnrichment(cve_id="CVE-2021-0002", cvss_v3_score=None, cwe_ids=[], exploit_references=[]),  # fresh negative
        CveEnrichment(cve_id="CVE-2021-0003", cvss_v3_score=None, cwe_ids=[], exploit_references=[], fetched_at=old),
    ])
    db.flush()
    records = {
        "CVE-2021-0003": nvd_cve("CVE-2021-0003", {"cvssMetricV30": [v3(8.1, version="3.0")]}),
        "CVE-2021-0004": nvd_cve("CVE-2021-0004", {"cvssMetricV2": [v2(4.3)]}),
    }

    def handler(request):
        assert request.url.path == "/rest/json/cves/2.0"
        cve = request.url.params["cveId"]
        if cve not in records:
            return httpx.Response(404)
        return httpx.Response(200, json=nvd_response(records[cve]))

    feeds.on(NVD_HOST, handler)
    result = nvd_client.refresh_missing_cvss(
        db, ["CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003", "CVE-2021-0004", "CVE-2021-0005"])
    asked = sorted(r.url.params["cveId"] for r in feeds.to(NVD_HOST))
    assert asked == ["CVE-2021-0003", "CVE-2021-0004", "CVE-2021-0005"]
    assert result.scores == {"CVE-2021-0003": (None, 8.1), "CVE-2021-0004": (None, 4.3), "CVE-2021-0005": (None, None)}
    assert db.get(CveEnrichment, "CVE-2021-0004").cvss_version == "2.0"
    assert db.get(CveEnrichment, "CVE-2021-0005").cvss_v3_score is None  # negative cached
    assert all("apiKey" not in r.headers for r in feeds.to(NVD_HOST))


def test_nvd_throttle_stops_the_run_and_keeps_cache(db, feeds):
    from app.settings_store import set_secret

    set_secret(db, "nvd_api_key", "test-nvd-key-0000")
    old = datetime.now(timezone.utc) - timedelta(days=30)
    db.add(CveEnrichment(cve_id="CVE-2021-0001", cvss_v3_score=None, cwe_ids=["CWE-20"],
                         exploit_references=[], fetched_at=old))
    db.flush()
    feeds.on(NVD_HOST, lambda r: httpx.Response(429, text="Too Many Requests"))
    result = nvd_client.refresh_missing_cvss(db, ["CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"])
    assert result.throttled and result.fetched == 0 and result.skipped == 2
    assert len(feeds.to(NVD_HOST)) == 1  # 429 is not retried and stops the run
    assert feeds.to(NVD_HOST)[0].headers["apiKey"] == "test-nvd-key-0000"
    assert "HTTP 429" in result.errors[0] and "test-nvd-key" not in result.errors[0]
    assert db.get(CveEnrichment, "CVE-2021-0001").cwe_ids == ["CWE-20"]  # untouched
    assert nvd_client.max_fetch_per_run(db) == 500  # keyed budget


# --- CIRCL -----------------------------------------------------------------------------------


def test_circl_lookup_caches_hits_and_misses_and_keeps_stale_rows_on_error(db, feeds):
    old = datetime.now(timezone.utc) - timedelta(days=30)
    db.add(CirclCache(cve_id="CVE-2020-0003", references=["https://example.com/old"], fetched_at=old))
    db.flush()
    cve_json5 = {
        "dataType": "CVE_RECORD", "dataVersion": "5.1",
        "cveMetadata": {"cveId": "CVE-2020-0001", "state": "PUBLISHED"},
        "containers": {
            "cna": {"references": [{"url": "https://github.com/acme/poc"}, {"url": "https://vendor.example/sa-1"}]},
            "adp": [{"references": [{"url": "https://ignored.example"}]}],  # list-shaped container: skipped
        },
    }

    def handler(request):
        cve = request.url.path.rsplit("/", 1)[-1]
        if cve == "CVE-2020-0001":
            return httpx.Response(200, json=cve_json5)
        if cve == "CVE-2020-0002":
            return httpx.Response(404)
        return httpx.Response(502)

    feeds.on(CIRCL_HOST, handler)
    refs = circl_client.get_circl_references(db, ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"])
    assert refs == {
        "CVE-2020-0001": ["https://github.com/acme/poc", "https://vendor.example/sa-1"],
        "CVE-2020-0002": [],
        "CVE-2020-0003": ["https://example.com/old"],  # 502: the stale row is served
    }
    assert circl_client.references_hint_poc(refs["CVE-2020-0001"])
    assert db.get(CirclCache, "CVE-2020-0002").references == []  # the miss is cached
    feeds.requests.clear()
    circl_client.get_circl_references(db, ["CVE-2020-0001", "CVE-2020-0002"])
    assert feeds.requests == []  # both fresh in the cache now


# --- the scheduled refresh -------------------------------------------------------------------


def _vuln(db, name, cves, *, lob="Core", node_type="HSS", cvss=7.5, status=None, dedup=None):
    g = VulnerabilityGroup(
        dedup_key=dedup or f"{name}|{node_type}", group_key=f"{dedup or name}::{lob}", node_type=node_type,
        vulnerability_name=name, lob=lob, max_severity="high", max_cvss_v3=cvss, cve_list=cves,
        host_count=3, open_host_count=3,
    )
    if status:
        g.solution_status = status
    db.add(g)
    db.flush()
    return g


def _score_all(db, monkeypatch):
    """Initial scoring, with the feeds out of the picture (offline: caches only)."""
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    keys = {k for (k,) in db.query(VulnerabilityGroup.dedup_key).distinct()}
    pipeline.prioritize_dedup_keys(db, keys)
    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE")


@pytest.fixture()
def estate(db, monkeypatch):
    """Three vulnerabilities: A (open, CVE about to be KEV-listed, critical node), B (open,
    unrelated CVE) and C (resolved, same vulnerability and CVE as A, other LOB)."""
    from app.settings_store import set_criticality_rules

    set_criticality_rules(db, {"node_type": {"HSS": 9}})
    now = datetime.now(timezone.utc)
    db.add(KevEntry(cve_id="CVE-2021-44228", added_at=now - timedelta(days=2)))
    db.add_all([
        EpssCache(cve_id="CVE-2026-1001", score=0.01, percentile=0.4, fetched_at=now - timedelta(days=1)),
        EpssCache(cve_id="CVE-2026-1002", score=0.02, percentile=0.5, fetched_at=now - timedelta(days=1)),
    ])
    for cve, score in (("CVE-2026-1001", 7.5), ("CVE-2026-1002", 7.5)):
        db.add(CveEnrichment(cve_id=cve, cvss_v3_score=score, cvss_version="3.1", cwe_ids=[], exploit_references=[]))
    db.flush()
    a = _vuln(db, "Gateway RCE", ["CVE-2026-1001"], dedup="gw-rce")
    b = _vuln(db, "Portal XSS", ["CVE-2026-1002"], dedup="portal-xss")
    c = _vuln(db, "Gateway RCE", ["CVE-2026-1001"], lob="Enterprise", dedup="gw-rce")
    # A host so the node-criticality rule applies.
    _attach_host(db, [a, b, c])
    _score_all(db, monkeypatch)
    c.solution_status = RESOLVED
    db.commit()
    monkeypatch.setattr(pipeline, "rescore_for_cves", _real_rescore_for_cves)
    return a, b, c


def _attach_host(db, groups):
    """One HSS host under each group, so the node-criticality rule (HSS = 9) applies."""
    from app.models.finding import NormalizedFinding, RawFinding
    from app.models.host_asset import HostAsset
    from app.models.scan_import import ScanImport
    from app.models.vulnerability_group import VulnerabilityGroupInstance

    scan = ScanImport(filename="t.nessus", file_format="nessus_xml", storage_path="/tmp/t")
    db.add(scan)
    db.flush()
    for i, g in enumerate(groups):
        host = HostAsset(host_key=f"hss-{i}", node_type="HSS")
        raw = RawFinding(scan_import_id=scan.id, plugin_id=str(i), plugin_name=g.vulnerability_name, severity=3)
        db.add_all([host, raw])
        db.flush()
        normalized = NormalizedFinding(raw_finding_id=raw.id, vulnerability_name=g.vulnerability_name,
                                       normalized_severity="high")
        db.add(normalized)
        db.flush()
        db.add(VulnerabilityGroupInstance(vulnerability_group_id=g.id, normalized_finding_id=normalized.id,
                                          host_asset_id=host.id))
    db.flush()


def _snapshot(g):
    return (g.risk_score, g.priority_bucket, list(g.tags or []), g.is_kev, g.epss_score)


def _feeds_answering(feeds, kev_cves, epss_scores):
    feeds.on(KEV_HOST, lambda r: httpx.Response(200, json=kev_payload(kev_cves)))
    feeds.on(EPSS_HOST, epss_handler(epss_scores))


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_refresh_rescores_exactly_the_open_vulnerabilities_whose_intel_moved(db, feeds, estate, monkeypatch):
    a, b, c = estate
    assert not a.is_kev and a.priority_bucket != "critical"
    before_b, before_c = _snapshot(b), _snapshot(c)

    rescored_keys: list[set] = []
    real = pipeline.prioritize_dedup_keys

    def spy(db_, keys, **kw):
        rescored_keys.append(set(keys))
        assert kw.get("open_only") is True
        return real(db_, keys, **kw)

    monkeypatch.setattr(pipeline, "prioritize_dedup_keys", spy)
    # CISA adds CVE-2026-1001; EPSS barely moves for both (below the 0.05 threshold).
    _feeds_answering(feeds, ["CVE-2021-44228", "CVE-2026-1001"],
                     {"CVE-2026-1001": 0.03, "CVE-2026-1002": 0.04})
    result = intel_refresh.run_intel_refresh(db, trigger="manual")

    assert result["status"] == "complete"
    assert result["kev_changed"] == ["CVE-2026-1001"] and result["epss_changed"] == 0
    assert result["vulns_rescored"] == 1 and rescored_keys == [{"gw-rce"}]
    db.expire_all()
    assert a.is_kev and a.priority_bucket == "critical" and "exploited_in_wild" in a.tags
    assert _snapshot(b) == before_b  # unaffected: untouched
    assert _snapshot(c) == before_c and not c.is_kev  # resolved: untouched, same CVE or not
    assert feeds.to(NVD_HOST) == []  # every open CVE already has a CVSS

    rows = {r.feed: r for r in db.query(IntelFeedStatus).all()}
    assert rows["cisa_kev"].item_count == 2 and rows["cisa_kev"].cves_changed == 1
    assert rows["cisa_kev"].vulns_rescored == 1 and rows["cisa_kev"].last_error is None
    assert rows["epss"].item_count == 2 and rows["epss"].cves_changed == 0 and rows["epss"].vulns_rescored == 0
    assert rows["nvd"].item_count == 0 and rows["nvd"].last_success_at is not None
    assert db.get(EpssCache, "CVE-2026-1002").score == 0.04  # cache refreshed even without rescore
    job = intel_refresh.get_progress(db)
    assert job["status"] == "complete" and job["trigger"] == "manual" and job["summary"]["vulns_rescored"] == 1


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_epss_jump_and_threshold_crossing_trigger_a_rescore(db, feeds, estate):
    a, b, c = estate
    assert intel_refresh.epss_changed(0.01, 0.06) and intel_refresh.epss_changed(0.08, 0.11)  # crosses 0.10
    assert not intel_refresh.epss_changed(0.11, 0.14) and intel_refresh.epss_changed(None, 0.04)
    assert intel_refresh.epss_changed(None, 0.12) and intel_refresh.epss_changed(0.3, 0.2)
    _feeds_answering(feeds, ["CVE-2021-44228"], {"CVE-2026-1001": 0.01, "CVE-2026-1002": 0.35})
    result = intel_refresh.run_intel_refresh(db)
    assert result["epss_changed"] == 1 and result["kev_changed"] == [] and result["vulns_rescored"] == 1
    db.expire_all()
    assert b.epss_score == pytest.approx(0.35) and "high_epss_score" in b.tags
    assert db.get(IntelFeedStatus, "epss").vulns_rescored == 1


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_new_nvd_cvss_triggers_a_rescore(db, feeds, estate):
    a, b, c = estate
    d = _vuln(db, "Legacy daemon", ["CVE-2009-0042"], cvss=None, dedup="legacy")
    _feeds_answering(feeds, ["CVE-2021-44228"], {})
    feeds.on(NVD_HOST, lambda r: httpx.Response(200, json=nvd_response(
        nvd_cve("CVE-2009-0042", {"cvssMetricV2": [v2(9.3)]}))))
    result = intel_refresh.run_intel_refresh(db)
    assert [r.url.params["cveId"] for r in feeds.to(NVD_HOST)] == ["CVE-2009-0042"]
    assert result["nvd_changed"] == 1 and result["vulns_rescored"] == 1
    db.expire_all()
    assert d.risk_score is not None and "high_cvss_score" in d.tags  # rated on NVD's 9.3
    assert d.score_breakdown["cve_profile"]["cvss_v3"] == 9.3


def test_failing_feeds_keep_their_cache_and_record_errors(db, feeds, estate):
    a, b, c = estate
    before = (_snapshot(a), _snapshot(b))

    def down(request):
        raise httpx.ConnectError("connection refused", request=request)

    feeds.on(KEV_HOST, lambda r: httpx.Response(503))
    feeds.on(EPSS_HOST, down)
    result = intel_refresh.run_intel_refresh(db)
    assert result["status"] == "complete" and result["vulns_rescored"] == 0
    rows = {r.feed: r for r in db.query(IntelFeedStatus).all()}
    assert rows["cisa_kev"].last_error == f"HTTP 503 server error from {KEV_HOST}"
    assert rows["epss"].last_error == f"ConnectError: cannot reach {EPSS_HOST}"
    assert rows["cisa_kev"].last_success_at is None and rows["epss"].last_success_at is None
    assert {r.cve_id for r in db.query(KevEntry).all()} == {"CVE-2021-44228"}
    assert db.get(EpssCache, "CVE-2026-1002").score == 0.02
    db.expire_all()
    assert (_snapshot(a), _snapshot(b)) == before

    # The next good run clears the error and keeps the success time. NVD now has a watermark
    # from the first run, so this run reads its change feed (nothing modified).
    _feeds_answering(feeds, ["CVE-2021-44228"], {"CVE-2026-1001": 0.01, "CVE-2026-1002": 0.02})
    feeds.on(NVD_HOST, lambda r: httpx.Response(200, json={
        "resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}))
    intel_refresh.run_intel_refresh(db)
    db.expire_all()
    status = {f["feed"]: f for f in intel_refresh.status(db)["feeds"]}
    assert status["cisa_kev"]["ok"] and status["cisa_kev"]["last_error"] is None
    assert status["epss"]["ok"] and status["epss"]["age_hours"] < 0.1


def test_offline_mode_does_nothing(db, feeds, estate, monkeypatch):
    a, b, c = estate
    before = (_snapshot(a), _snapshot(b), _snapshot(c))
    _feeds_answering(feeds, ["CVE-2021-44228", "CVE-2026-1001"], {"CVE-2026-1002": 0.9})
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    assert intel_refresh.run_intel_refresh(db) == {"status": "skipped", "reason": "offline"}
    assert intel_refresh.refresh_if_due(db) is None
    assert feeds.requests == []
    assert db.query(IntelFeedStatus).count() == 0 and intel_refresh.get_progress(db) is None
    db.expire_all()
    assert (_snapshot(a), _snapshot(b), _snapshot(c)) == before
    status = intel_refresh.status(db)
    assert status["offline"] is True and status["next_run_at"] is None


@pytest.mark.usefixtures("auto_prioritize")  # scores as it goes: automatic mode
def test_teams_announces_a_vulnerability_newly_kev_listed_by_the_refresh(db, feeds, estate, monkeypatch):
    from app.notifications import teams
    from app.settings_store import set_secret

    a, b, c = estate
    cards = []

    def teams_handler(request):
        cards.append(json.loads(request.content))
        return httpx.Response(202)

    feeds.on("prod-00.westeurope.logic.azure.com", teams_handler)
    monkeypatch.setattr(teams, "_dispatch", lambda fn: fn())
    set_secret(db, teams.WEBHOOK_SECRET_KEY, TEAMS_WEBHOOK)
    teams.set_settings(db, {"enabled": True, "events": ["kev_match"], "app_url": "https://vm.example"})
    teams.watch(db, force=True)  # baseline: nothing KEV-listed yet
    assert cards == []

    _feeds_answering(feeds, ["CVE-2021-44228", "CVE-2026-1001"], {})
    result = intel_refresh.run_intel_refresh(db)
    assert result["teams"] == {"kev_match": {"new": 1}}
    assert len(cards) == 1
    body = cards[0]["attachments"][0]["content"]["body"]
    assert body[0]["text"] == "1 vulnerability newly matched the CISA KEV catalog"
    assert any("Gateway RCE" in b.get("text", "") for b in body)


def test_schedule_is_due_by_interval_setting(db, feeds, estate, monkeypatch):
    from app.settings_store import set_setting

    calls = []
    monkeypatch.setattr(intel_refresh, "run_intel_refresh", lambda *a, **k: calls.append(k) or {"status": "complete"})
    assert intel_refresh.interval_hours(db) == 24.0
    assert intel_refresh.refresh_if_due(db) == {"status": "complete"}  # never ran: due now
    set_setting(db, intel_refresh.PROGRESS_KEY, {"status": "complete",
                                                 "started_at": (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()})
    assert intel_refresh.refresh_if_due(db) is None  # ran 3 h ago, interval 24 h
    set_setting(db, "intel_refresh_interval_hours", 2.0)
    assert intel_refresh.refresh_if_due(db) == {"status": "complete"}
    set_setting(db, "intel_refresh_interval_hours", 0.0)
    assert intel_refresh.refresh_if_due(db) is None and intel_refresh.next_run_at(db) is None
    assert [k["trigger"] for k in calls] == ["scheduled", "scheduled"]


def test_scheduler_loop_step_skips_offline(monkeypatch):
    from app.remediation import scheduler

    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    called = []
    monkeypatch.setattr(intel_refresh, "refresh_if_due", lambda *a, **k: called.append(1))
    scheduler._intel_refresh(None)
    assert called == []
    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE")
    scheduler._intel_refresh(None)
    assert called == [1]


# --- API -------------------------------------------------------------------------------------


def test_status_and_manual_refresh_api(client, db, feeds, estate, monkeypatch):
    status = client.get("/api/intel/status").json()
    assert [f["feed"] for f in status["feeds"]] == [
        "cisa_kev", "epss", "epss_bulk", "nvd", "exploit_refs", "vulncheck_kev", "new_cves"]
    assert status["job"]["status"] == "idle" and status["interval_hours"] == 24.0
    assert status["feeds"][0]["cached_count"] == 1 and status["feeds"][0]["last_success_at"] is None
    assert status["next_run_at"] is not None and status["offline"] is False

    # The background job runs on the test's session instead of the app's own pool.
    monkeypatch.setattr(intel_refresh, "run_job", lambda _factory, trigger="manual": intel_refresh.run_intel_refresh(db, trigger=trigger))
    _feeds_answering(feeds, ["CVE-2021-44228", "CVE-2026-1001"], {})
    started = client.post("/api/intel/refresh")
    assert started.status_code == 202 and started.json()["status"] == "running"
    job = client.get("/api/intel/refresh/status").json()
    assert job["status"] == "complete" and job["summary"]["vulns_rescored"] == 1
    status = client.get("/api/intel/status").json()
    kev = status["feeds"][0]
    assert kev["ok"] and kev["item_count"] == 2 and kev["cves_changed"] == 1 and kev["vulns_rescored"] == 1
    assert status["job"]["trigger"] == "manual" and status["next_run_at"] > status["job"]["started_at"]

    intel_refresh.start_job(db, "scheduled")  # a run in progress
    assert client.post("/api/intel/refresh").status_code == 409
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    resp = client.post("/api/intel/refresh")
    assert resp.status_code == 409 and "offline" in resp.json()["detail"]


def test_manual_refresh_is_admin_only(db):
    from fastapi import BackgroundTasks, HTTPException

    from app import auth
    from app.api.routes.intel import start_refresh
    from app.models.user import User

    token = auth.current_user.set(User(name="Ops", email="ops@example.com", role="user"))
    try:
        with pytest.raises(HTTPException) as exc:
            start_refresh(BackgroundTasks(), db)
        assert exc.value.status_code == 403
    finally:
        auth.current_user.reset(token)


def test_refresh_interval_is_editable_through_the_exploit_settings_api(client):
    assert client.get("/api/exploit-intel/settings").json()["intel_refresh_interval_hours"] == 24.0
    resp = client.put("/api/exploit-intel/settings", json={"intel_refresh_interval_hours": 6})
    assert resp.status_code == 200 and resp.json()["intel_refresh_interval_hours"] == 6.0
    assert client.get("/api/intel/status").json()["interval_hours"] == 6.0
    assert client.put("/api/exploit-intel/settings", json={"intel_refresh_interval_hours": -1}).status_code == 422


def test_nvd_unreachable_stops_after_three_connection_failures(db, feeds):
    def down(request):
        raise httpx.ConnectError("connection refused", request=request)

    feeds.on(NVD_HOST, down)
    result = nvd_client.refresh_missing_cvss(db, [f"CVE-2021-000{i}" for i in range(1, 7)])
    assert result.attempted == 3 and result.skipped == 3 and not result.throttled
    assert len(feeds.to(NVD_HOST)) == 6  # each CVE tried twice (transport errors are retried)
    assert db.query(CveEnrichment).count() == 0
