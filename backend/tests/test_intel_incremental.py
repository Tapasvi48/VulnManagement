"""Incremental threat-intel feeds: CISA KEV conditional GET + diff, the EPSS daily bulk file and
score history, the NVD change feed (lastModStartDate / lastModEndDate windows, paging, rejected
CVEs, watermark), the exploit bulk sources by conditional GET + diff, VulnCheck KEV full /
incremental, the shared retry / Retry-After / rate-limit plumbing, and intel for new CVEs.

Every feed is answered by httpx.MockTransport (the `feeds` fixture of test_intel_feeds);
waits are recorded instead of slept.
"""

import gzip
import io
import json
import zipfile
from datetime import date, datetime, timedelta, timezone

import httpx
import pytest

from app.models.threat_intel import (
    CveEnrichment,
    EpssCache,
    EpssHistory,
    ExploitRef,
    IntelFeedStatus,
    IntelMiss,
    KevEntry,
    PocGithubCache,
)
from app.prioritization import (
    epss_client,
    exploit_intel,
    feed_http,
    feed_status,
    intel_refresh,
    kev_client,
    nvd_client,
)
from app.settings_store import set_secret, set_setting
from tests.test_intel_feeds import (  # noqa: F401 - fixtures
    EPSS_HOST,
    KEV_HOST,
    NVD_HOST,
    _vuln,
    epss_handler,
    feeds,
    kev_payload,
    nvd_cve,
    v3,
)

EPSS_BULK_HOST = "epss.cyentia.com"
# The shared `feeds` fixture stubs the bulk exploit refresh out; these tests run the real one.
refresh_exploit_refs = exploit_intel.refresh_exploit_refs


def _status(db, feed):
    db.expire_all()
    return db.get(IntelFeedStatus, feed)


# --- shared HTTP plumbing ---------------------------------------------------------------------


def test_retry_after_seconds_and_http_date():
    assert feed_http.retry_after_seconds(httpx.Response(429, headers={"Retry-After": "12"})) == 12
    later = (datetime.now(timezone.utc) + timedelta(seconds=90)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    assert 80 <= feed_http.retry_after_seconds(httpx.Response(503, headers={"Retry-After": later})) <= 91
    assert feed_http.retry_after_seconds(httpx.Response(429)) is None
    assert feed_http.retry_after_seconds(httpx.Response(429, headers={"Retry-After": "soon"})) is None


def test_rate_limiter_is_a_sliding_window(monkeypatch):
    clock = {"t": 0.0}
    waits = []

    def sleep(seconds):
        waits.append(round(seconds, 2))
        clock["t"] += seconds

    monkeypatch.setattr(feed_http, "_sleep", sleep)
    limiter = feed_http.RateLimiter(5, 30.0, clock=lambda: clock["t"])
    for _ in range(5):
        assert limiter.acquire() == 0.0
    clock["t"] = 10.0
    assert limiter.acquire() == pytest.approx(20.01)  # waits for the first call to age out
    assert waits == [20.01]


def test_request_honours_retry_after_then_succeeds(feeds):
    answers = [httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(200, json={"ok": True})]
    feeds.on("api.example.org", lambda r: answers.pop(0))
    stats = feed_http.CallStats()
    with httpx.Client() as client:
        resp = feed_http.request(client, "GET", "https://api.example.org/x", stats=stats)
    assert resp.json() == {"ok": True}
    assert feeds.sleeps == [7.0] and stats.retries == 1 and stats.throttled == 1


def test_request_without_hint_does_not_retry_a_hint_required_status(feeds):
    feeds.on("api.example.org", lambda r: httpx.Response(429))
    with httpx.Client() as client, pytest.raises(httpx.HTTPStatusError):
        feed_http.request(client, "GET", "https://api.example.org/x", hint_required={429})
    assert len(feeds.to("api.example.org")) == 1


# --- CISA KEV ---------------------------------------------------------------------------------


def test_kev_conditional_get_and_field_diff(db, feeds):
    catalog = kev_payload(["CVE-2021-44228", "CVE-2023-4966"])
    seen_headers = []

    def handler(request):
        seen_headers.append(dict(request.headers))
        if request.headers.get("If-None-Match") == '"v1"':
            return httpx.Response(304)
        return httpx.Response(200, json=catalog, headers={"ETag": '"v1"', "Last-Modified": "Sat, 12 Dec 2026 17:00:00 GMT"})

    feeds.on(KEV_HOST, handler)
    started = datetime.now(timezone.utc)
    first = kev_client.refresh_kev_catalog(db)
    first.record(db, started)
    assert first.added == {"CVE-2021-44228", "CVE-2023-4966"} and not first.not_modified
    row = db.get(KevEntry, "CVE-2023-4966")
    assert row.date_added == date(2026, 12, 11) and row.due_date == date(2027, 1, 1)
    assert row.known_ransomware == "Unknown" and row.vendor_project == "Example"
    assert _status(db, "cisa_kev").etag == '"v1"'

    second = kev_client.refresh_kev_catalog(db)
    assert second.not_modified and second.changed == set() and second.total == 2
    assert seen_headers[-1]["if-none-match"] == '"v1"'
    assert seen_headers[-1]["if-modified-since"] == "Sat, 12 Dec 2026 17:00:00 GMT"

    # CISA moves a due date and flags ransomware use: an update, not a membership change.
    catalog["vulnerabilities"][1]["knownRansomwareCampaignUse"] = "Known"
    catalog["vulnerabilities"][1]["dueDate"] = "2026-12-20"
    feeds.on(KEV_HOST, lambda r: httpx.Response(200, json=catalog, headers={"ETag": '"v2"'}))
    third = kev_client.refresh_kev_catalog(db)
    assert third.updated == {"CVE-2023-4966"} and third.ransomware_changed == {"CVE-2023-4966"}
    assert third.changed == set()  # nothing to rescore: scoring reads membership
    db.expire_all()
    assert db.get(KevEntry, "CVE-2023-4966").due_date == date(2026, 12, 20)


def test_kev_legacy_rows_are_filled_in_without_counting_as_updates(db, feeds):
    db.add(KevEntry(cve_id="CVE-2021-44228"))
    db.flush()
    feeds.on(KEV_HOST, lambda r: httpx.Response(200, json=kev_payload(["CVE-2021-44228"])))
    result = kev_client.refresh_kev_catalog(db)
    assert result.updated == set() and result.added == set()
    assert db.get(KevEntry, "CVE-2021-44228").vulnerability_name == "Example Gateway Remote Code Execution"


def test_kev_429_waits_for_retry_after(db, feeds):
    answers = [httpx.Response(429, headers={"Retry-After": "30"}), httpx.Response(200, json=kev_payload(["CVE-2021-44228"]))]
    feeds.on(KEV_HOST, lambda r: answers.pop(0))
    result = kev_client.refresh_kev_catalog(db)
    assert result.added == {"CVE-2021-44228"} and result.retries == 1 and feeds.sleeps == [30.0]


# --- EPSS bulk file + history ------------------------------------------------------------------


def bulk_file(scores: dict[str, float], day: str = "2026-12-12", gz: bool = True) -> bytes:
    lines = [f"#model_version:v2025.03.14,score_date:{day}T00:00:00+0000", "cve,epss,percentile"]
    lines += [f"{cve},{score:.5f},{min(1.0, score + 0.1):.5f}" for cve, score in scores.items()]
    body = ("\n".join(lines) + "\n").encode()
    return gzip.compress(body) if gz else body


def test_epss_bulk_parse():
    meta, rows = epss_client.parse_epss_bulk(bulk_file({"CVE-2021-44228": 0.94, "cve-2020-0001": 0.01}))
    assert meta == {"model_version": "v2025.03.14", "score_date": date(2026, 12, 12)}
    assert rows == [("CVE-2021-44228", 0.94, pytest.approx(1.0)), ("CVE-2020-0001", 0.01, pytest.approx(0.11))]
    with pytest.raises(ValueError):
        epss_client.parse_epss_bulk(b"<html>maintenance</html>")


@pytest.fixture()
def tracked(db):
    """Two open vulnerabilities carrying CVE-2026-0001 / CVE-2026-0002."""
    _vuln(db, "Gateway RCE", ["CVE-2026-0001"], dedup="gw")
    _vuln(db, "Portal XSS", ["cve-2026-0002 "], dedup="portal")
    return {"CVE-2026-0001", "CVE-2026-0002"}


def test_epss_bulk_loads_everything_and_keeps_history_for_tracked_cves(db, feeds, tracked):
    estate = {f"CVE-2025-{i:05d}": (i % 100) / 1000 for i in range(3000)}
    estate.update({"CVE-2026-0001": 0.02, "CVE-2026-0002": 0.30})
    files = {"body": bulk_file(estate)}

    def handler(request):
        if request.headers.get("If-None-Match") == '"day1"':
            return httpx.Response(304)
        return httpx.Response(200, content=files["body"], headers={"ETag": files.get("etag", '"day1"')})

    feeds.on(EPSS_BULK_HOST, handler)
    db.add(EpssCache(cve_id="CVE-2026-0002", score=0.05, percentile=0.5))
    db.flush()
    set_setting(db, "epss_refresh_mode", "bulk")
    changed = intel_refresh._refresh_epss(db, tracked)

    assert db.query(EpssCache).count() == 3002  # the whole file, not just our CVEs
    assert changed == tracked  # New 2% crosses Medium and 5% -> 30% crosses High.
    assert db.get(EpssCache, "CVE-2026-0001").score_date == date(2026, 12, 12)
    assert {(h.cve_id, h.score) for h in db.query(EpssHistory).all()} == {("CVE-2026-0001", 0.02), ("CVE-2026-0002", 0.3)}
    bulk = _status(db, "epss_bulk")
    assert bulk.item_count == 3002 and bulk.watermark == "2026-12-12" and bulk.etag == '"day1"'
    assert _status(db, "epss").details["mode"] == "bulk"
    assert feeds.to(EPSS_HOST) == []  # no per-CVE API calls at all

    # Same file again: 304, nothing rewritten.
    assert intel_refresh._refresh_epss(db, tracked) == set()
    assert _status(db, "epss_bulk").details["not_modified"] is True

    # Next model day: one score moves, the other stays -> one new history point.
    estate["CVE-2026-0001"] = 0.40
    files.update(body=bulk_file(estate, day="2026-12-13"), etag='"day2"')
    feeds.on(EPSS_BULK_HOST, lambda r: httpx.Response(200, content=files["body"], headers={"ETag": '"day2"'}))
    assert intel_refresh._refresh_epss(db, tracked) == {"CVE-2026-0001"}
    points = epss_client.history(db, "CVE-2026-0001")
    assert [(p["date"], p["score"]) for p in points] == [("2026-12-12", 0.02), ("2026-12-13", 0.4)]
    assert len(epss_client.history(db, "CVE-2026-0002")) == 1  # unchanged: no new point


def test_epss_bulk_failure_falls_back_to_the_api_and_a_truncated_file_is_rejected(db, feeds, tracked):
    set_setting(db, "epss_refresh_mode", "bulk")
    feeds.on(EPSS_BULK_HOST, lambda r: httpx.Response(503))
    feeds.on(EPSS_HOST, epss_handler({"CVE-2026-0001": 0.5, "CVE-2026-0002": 0.01}))
    changed = intel_refresh._refresh_epss(db, tracked)
    assert changed == tracked and len(feeds.to(EPSS_HOST)) == 1
    assert "HTTP 503" in _status(db, "epss_bulk").last_error
    assert "bulk file failed" in _status(db, "epss").last_error  # a warning: the API worked

    # A good load of 3000 rows, then a file with 10 rows: a broken download, cache kept.
    big = {f"CVE-2025-{i:05d}": 0.01 for i in range(3000)}
    feeds.on(EPSS_BULK_HOST, lambda r: httpx.Response(200, content=bulk_file(big)))
    intel_refresh._refresh_epss(db, tracked)
    feeds.on(EPSS_BULK_HOST, lambda r: httpx.Response(200, content=bulk_file(dict(list(big.items())[:10]), day="2026-12-13")))
    with pytest.raises(ValueError, match="truncated"):
        epss_client.refresh_epss_bulk(db)
    assert db.query(EpssCache).count() >= 3000


def test_epss_auto_mode_uses_the_api_for_a_small_estate(db, feeds, tracked):
    assert intel_refresh.use_epss_bulk(db, 999) is False and intel_refresh.use_epss_bulk(db, 1000) is True
    feeds.on(EPSS_HOST, epss_handler({"CVE-2026-0001": 0.5}))
    intel_refresh._refresh_epss(db, tracked)
    assert feeds.to(EPSS_BULK_HOST) == [] and len(feeds.to(EPSS_HOST)) == 1


def test_epss_misses_are_not_asked_again_within_the_recheck_window(db, feeds):
    feeds.on(EPSS_HOST, epss_handler({"CVE-2026-0001": 0.2}))
    scores = epss_client.get_epss_scores(db, ["CVE-2026-0001", "CVE-2026-0999"])
    assert set(scores) == {"CVE-2026-0001"}
    assert db.get(IntelMiss, ("epss", "CVE-2026-0999")) is not None
    assert db.get(EpssHistory, ("CVE-2026-0001", date(2026, 12, 12))).score == 0.2
    epss_client.get_epss_scores(db, ["CVE-2026-0001", "CVE-2026-0999"])
    assert len(feeds.to(EPSS_HOST)) == 1  # cached hit, remembered miss


def test_epss_history_api(client, db):
    db.add_all([EpssHistory(cve_id="CVE-2026-0001", score_date=date(2026, 12, d), score=0.1 * d, percentile=0.5)
                for d in (10, 11)])
    db.add(EpssCache(cve_id="CVE-2026-0001", score=0.11, percentile=0.5, score_date=date(2026, 12, 11)))
    db.flush()
    body = client.get("/api/intel/epss/cve-2026-0001/history").json()
    assert body["current"]["date"] == "2026-12-11"
    assert [p["date"] for p in body["history"]] == ["2026-12-10", "2026-12-11"]
    assert client.get("/api/intel/epss/not-a-cve/history").status_code == 422


# --- NVD change feed ---------------------------------------------------------------------------


def _page(cves, total, start=0):
    return {"resultsPerPage": len(cves), "startIndex": start, "totalResults": total, "format": "NVD_CVE",
            "version": "2.0", "timestamp": "2026-12-12T10:00:00.000", "vulnerabilities": [{"cve": c} for c in cves]}


def test_nvd_first_run_backfills_and_sets_the_watermark(db, feeds):
    feeds.on(NVD_HOST, lambda r: httpx.Response(200, json=_page([nvd_cve("CVE-2026-0001", {"cvssMetricV31": [v3(9.8)]})], 1)))
    changed = intel_refresh._refresh_nvd(db, {"CVE-2026-0001"})
    assert changed == {"CVE-2026-0001"}
    assert [r.url.params.get("cveId") for r in feeds.to(NVD_HOST)] == ["CVE-2026-0001"]  # per CVE, no change feed
    row = _status(db, "nvd")
    assert row.watermark and row.details["mode"] == "backfill" and row.details["backfilled"] == 1
    enrichment = db.get(CveEnrichment, "CVE-2026-0001")
    assert enrichment.vuln_status == "Analyzed" and enrichment.nvd_last_modified.year == 2026


def test_nvd_change_feed_windows_pages_and_rejected(db, feeds, monkeypatch):
    now = datetime(2026, 12, 13, 6, 0, tzinfo=timezone.utc)
    watermark = now - timedelta(days=200)
    feed_status.record(db, "nvd", started=watermark, watermark=watermark.isoformat())
    old = datetime(2026, 1, 1, tzinfo=timezone.utc)
    db.add_all([
        CveEnrichment(cve_id="CVE-2021-0001", cvss_v3_score=5.0, cwe_ids=[], exploit_references=[], nvd_last_modified=old),
        CveEnrichment(cve_id="CVE-2021-0002", cvss_v3_score=7.5, cwe_ids=[], exploit_references=[], nvd_last_modified=old),
    ])
    db.flush()
    noise = [nvd_cve(f"CVE-2020-{i:05d}") for i in range(2000)]  # modified, but not ours
    rescored = nvd_cve("CVE-2021-0001", {"cvssMetricV31": [v3(9.1)]})
    rejected = nvd_cve("CVE-2021-0002")
    rejected["vulnStatus"] = "Rejected"
    new_tracked = nvd_cve("CVE-2026-0003", {"cvssMetricV31": [v3(6.1)]})

    def handler(request):
        params = request.url.params
        assert params["resultsPerPage"] == "2000"
        start = datetime.fromisoformat(params["lastModStartDate"])
        end = datetime.fromisoformat(params["lastModEndDate"])
        assert end - start <= timedelta(days=120) and "cveId" not in params
        index = int(params["startIndex"])
        if start < watermark:  # first window: 2001 records over two pages
            return httpx.Response(200, json=_page(noise if index == 0 else [rescored], 2001, index))
        return httpx.Response(200, json=_page([rejected, new_tracked], 2))

    feeds.on(NVD_HOST, handler)
    sync = nvd_client.sync_changes(db, {"CVE-2026-0003"}, now=now)
    assert sync.mode == "incremental" and sync.windows == 2 and sync.pages == 3 and sync.complete
    assert sync.modified_total == 2003 and sync.updated == 3 and sync.rejected == {"CVE-2021-0002"}
    assert sync.scores == {"CVE-2021-0001": (5.0, 9.1), "CVE-2021-0002": (7.5, None), "CVE-2026-0003": (None, 6.1)}
    assert sync.watermark == now
    first = feeds.to(NVD_HOST)[0].url.params
    assert datetime.fromisoformat(first["lastModStartDate"]) == watermark - nvd_client.WATERMARK_OVERLAP
    assert db.get(CveEnrichment, "CVE-2021-0002").vuln_status == "Rejected"
    assert db.query(CveEnrichment).filter(CveEnrichment.cve_id.like("CVE-2020-%")).count() == 0

    # Re-reading the same records (overlap) rewrites nothing.
    again = nvd_client.sync_changes(db, {"CVE-2026-0003"}, now=now)
    assert again.updated == 0


def test_nvd_change_feed_throttle_and_failure_keep_the_watermark(db, feeds):
    now = datetime.now(timezone.utc)
    mark = (now - timedelta(days=1)).isoformat()
    feed_status.record(db, "nvd", started=now, watermark=mark)
    db.commit()  # a failed run rolls back to here
    answers = [httpx.Response(403, headers={"Retry-After": "30"}), httpx.Response(200, json=_page([], 0))]
    feeds.on(NVD_HOST, lambda r: answers.pop(0))
    sync = nvd_client.sync_changes(db, set(), now=now)
    assert sync.complete and feeds.sleeps == [30.0] and sync.watermark == now

    feeds.on(NVD_HOST, lambda r: httpx.Response(500))
    assert intel_refresh._refresh_nvd(db, set()) == set()
    row = _status(db, "nvd")
    assert "HTTP 500" in row.last_error and row.watermark == mark[:64]


def test_nvd_change_windows_are_at_most_120_days():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    windows = nvd_client.change_windows(start, start + timedelta(days=250))
    assert [(b - a).days for a, b in windows] == [120, 120, 10]


# --- exploit bulk sources + VulnCheck ---------------------------------------------------------

GITHUB = "raw.githubusercontent.com"
GITLAB = "gitlab.com"


def _exploitdb(rows):
    return "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes\n" + "".join(
        f"{i},exploits/x/{i}.py,Exploit {i},2020-01-01,a,remote,linux,,2020-01-01,,1,{cve}\n" for i, cve in rows)


def _bulk_feeds(feeds, state):
    def gitlab(request):
        if request.headers.get("If-None-Match") == state["edb_etag"]:
            return httpx.Response(304)
        return httpx.Response(200, text=_exploitdb(state["edb"]), headers={"ETag": state["edb_etag"]})

    def github(request):
        if "metasploit" in request.url.path:
            if request.headers.get("If-None-Match") == '"msf"':
                return httpx.Response(304)
            return httpx.Response(200, json={"exploit/x/y": {"references": ["CVE-2017-0143", {"type": "cve", "ref": "2019-0708"}]}},
                                  headers={"ETag": '"msf"'})
        if request.headers.get("If-None-Match") == '"nuc"':
            return httpx.Response(304)
        return httpx.Response(200, text=json.dumps({"ID": "CVE-2021-44228", "file_path": "http/cves/2021/CVE-2021-44228.yaml"}) + "\n",
                              headers={"ETag": '"nuc"'})

    feeds.on(GITLAB, gitlab)
    feeds.on(GITHUB, github)


def test_exploit_refs_conditional_get_and_diff(db, feeds):
    state = {"edb": [(1, "CVE-2017-0143"), (2, "CVE-2010-0001")], "edb_etag": '"e1"'}
    _bulk_feeds(feeds, state)
    first = refresh_exploit_refs(db)
    assert first.changed == {"CVE-2017-0143", "CVE-2010-0001", "CVE-2019-0708", "CVE-2021-44228"}
    eternal = db.get(ExploitRef, "CVE-2017-0143")
    assert eternal.exploit_sources == ["exploitdb", "metasploit"]
    assert eternal.exploit_links["exploitdb"] == ["https://www.exploit-db.com/exploits/1"]
    assert _status(db, "exploit_exploitdb").etag == '"e1"' and _status(db, "exploit_refs").item_count == 4

    second = refresh_exploit_refs(db)
    assert second.changed == set() and {v["status"] for v in second.per_source.values()} == {"not_modified"}

    # ExploitDB drops CVE-2010-0001 and adds CVE-2024-0001; the others are unchanged (304).
    state.update(edb=[(1, "CVE-2017-0143"), (3, "CVE-2024-0001")], edb_etag='"e2"')
    third = refresh_exploit_refs(db)
    assert third.changed == {"CVE-2010-0001", "CVE-2024-0001"} and third.rows_deleted == 1
    db.expire_all()
    assert db.get(ExploitRef, "CVE-2010-0001") is None
    assert db.get(ExploitRef, "CVE-2017-0143").exploit_sources == ["exploitdb", "metasploit"]  # metasploit kept on 304


def test_exploit_refs_failed_source_keeps_its_links(db, feeds):
    state = {"edb": [(1, "CVE-2017-0143")], "edb_etag": '"e1"'}
    _bulk_feeds(feeds, state)
    refresh_exploit_refs(db)
    feeds.on(GITLAB, lambda r: httpx.Response(500))
    result = refresh_exploit_refs(db, force=True)
    assert result.per_source["exploitdb"]["status"] == "failed"
    assert db.get(ExploitRef, "CVE-2017-0143").exploit_sources == ["exploitdb", "metasploit"]
    assert "HTTP 500" in _status(db, "exploit_exploitdb").last_error


def _zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("vulncheck_kev.json", json.dumps(entries))
    return buf.getvalue()


def test_vulncheck_full_backup_then_incremental_index(db, feeds):
    _bulk_feeds(feeds, {"edb": [], "edb_etag": '"e0"'})
    set_secret(db, "vulncheck_api_key", "vc-test-token-0000")
    seen = []

    def vulncheck(request):
        seen.append(request)
        if request.url.path == "/v3/backup/vulncheck-kev":
            assert request.headers["Authorization"] == "Bearer vc-test-token-0000"
            return httpx.Response(200, json={"data": [{"url": "https://downloads.vulncheck.example/kev.zip?sig=x"}]})
        assert request.url.path == "/v3/index/vulncheck-kev"
        page = int(request.url.params["page"])
        rows = [{"cve": ["CVE-2026-7777"]}] if page == 1 else [{"cve": ["CVE-2026-8888"]}]
        return httpx.Response(200, json={"_meta": {"total_pages": 2, "page": page}, "data": rows})

    feeds.on("api.vulncheck.com", vulncheck)
    feeds.on("downloads.vulncheck.example", lambda r: (
        seen.append(r), httpx.Response(200, content=_zip([{"cve": ["CVE-2021-44228"]}, {"cve": ["CVE-2023-4966"]}])))[1])
    first = refresh_exploit_refs(db)
    assert first.vulncheck["mode"] == "full" and first.vulncheck["total"] == 2
    assert db.get(ExploitRef, "CVE-2023-4966").in_vulncheck_kev
    assert "Authorization" not in seen[1].headers  # the signed URL gets no bearer token

    second = refresh_exploit_refs(db)
    assert second.vulncheck["mode"] == "incremental" and second.vulncheck["added"] == 2
    index_calls = [r for r in seen if r.url.path == "/v3/index/vulncheck-kev"]
    assert [r.url.params["page"] for r in index_calls] == ["1", "2"]
    assert index_calls[0].url.params["lastModStartDate"] == (date.today() - timedelta(days=1)).isoformat()
    assert {"CVE-2026-7777", "CVE-2026-8888"} <= second.changed
    assert _status(db, "vulncheck_kev").item_count == 4
    assert "vc-test-token" not in json.dumps(_status(db, "vulncheck_kev").details)


def test_bulk_refresh_due_follows_the_status_row(db, feeds):
    assert exploit_intel._bulk_refresh_due(db)
    feed_status.record(db, "exploit_refs", started=datetime.now(timezone.utc), item_count=0)
    assert not exploit_intel._bulk_refresh_due(db)  # fresh even though no row changed


def test_github_poc_lookups_are_cached(db, feeds):
    feeds.on(GITHUB, lambda r: httpx.Response(404))
    intel = {"CVE-2026-0001": exploit_intel.CveIntel()}
    exploit_intel._maybe_fetch_github_pocs(db, ["CVE-2026-0001"], intel)
    assert db.get(PocGithubCache, "CVE-2026-0001").found is False
    exploit_intel._maybe_fetch_github_pocs(db, ["CVE-2026-0001"], intel)
    assert len(feeds.to(GITHUB)) == 1


# --- new CVEs ----------------------------------------------------------------------------------


def test_new_cves_get_intel_at_once_and_only_they_are_asked(db, feeds, monkeypatch):
    from app.prioritization import pipeline

    db.add(CveEnrichment(cve_id="CVE-2021-0001", cvss_v3_score=7.0, cwe_ids=[], exploit_references=[]))
    db.add(EpssCache(cve_id="CVE-2021-0001", score=0.1, percentile=0.5))
    _vuln(db, "Known", ["CVE-2021-0001"], dedup="known")
    _vuln(db, "Brand new", ["CVE-2026-4242"], dedup="new")
    db.add(KevEntry(cve_id="CVE-2026-4242"))
    feed_status.record(db, "cisa_kev", started=datetime.now(timezone.utc), item_count=1)
    db.flush()
    assert intel_refresh.cves_without_intel(db) == ["CVE-2026-4242"]

    feeds.on(EPSS_HOST, epss_handler({"CVE-2026-4242": 0.6}))
    feeds.on(NVD_HOST, lambda r: httpx.Response(200, json=_page([nvd_cve("CVE-2026-4242", {"cvssMetricV31": [v3(9.8)]})], 1)))
    rescored = []
    monkeypatch.setattr(pipeline, "rescore_for_cves", lambda db_, cves, **kw: rescored.append((set(cves), kw)) or 1)
    result = intel_refresh.enrich_new_cves(db)
    assert result["status"] == "complete" and result["epss_found"] == 1 and result["nvd_fetched"] == 1
    assert result["kev_listed"] == 1
    assert [r.url.params["cve"] for r in feeds.to(EPSS_HOST)] == ["CVE-2026-4242"]
    assert [r.url.params["cveId"] for r in feeds.to(NVD_HOST)] == ["CVE-2026-4242"]
    assert rescored[0][0] == {"CVE-2026-4242"} and rescored[0][1]["open_only"] is True
    assert intel_refresh.cves_without_intel(db) == []
    assert intel_refresh.enrich_new_cves_if_any(db) is None  # nothing left
    assert _status(db, "new_cves").details["cves"] == 1


def test_new_cve_enrichment_is_skipped_offline(db, feeds, monkeypatch):
    _vuln(db, "Brand new", ["CVE-2026-4242"], dedup="new")
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    assert intel_refresh.enrich_new_cves(db) == {"status": "skipped", "reason": "offline"}
    assert intel_refresh.enrich_new_cves_if_any(db) is None
    assert intel_refresh.start_new_cve_enrichment(lambda: db) is False
    assert feeds.requests == []


def test_status_reports_watermark_and_details(client, db):
    feed_status.record(db, "nvd", started=datetime.now(timezone.utc), watermark="2026-12-13T00:00:00+00:00",
                       details={"mode": "incremental", "pages": 2})
    nvd = next(f for f in client.get("/api/intel/status").json()["feeds"] if f["feed"] == "nvd")
    assert nvd["watermark"] == "2026-12-13T00:00:00+00:00" and nvd["details"]["pages"] == 2


def test_nvd_catalog_backfill_for_a_large_estate_resumes_across_runs(db, feeds, monkeypatch):
    monkeypatch.setattr(nvd_client, "CATALOG_BACKFILL_MIN", 2)
    monkeypatch.setattr(nvd_client, "PAGE_SIZE", 2)
    catalog = [nvd_cve(c, {"cvssMetricV31": [v3(7.0)]}) for c in
               ("CVE-2026-0001", "CVE-2020-9999", "CVE-2026-0002", "CVE-2019-8888", "CVE-2026-0003")]

    def handler(request):
        params = request.url.params
        assert "cveId" not in params
        if "lastModStartDate" in params:  # the change feed, once the catalog is done
            return httpx.Response(200, json=_page([], 0))
        start, size = int(params["startIndex"]), int(params["resultsPerPage"])
        return httpx.Response(200, json=_page(catalog[start:start + size], len(catalog), start))

    feeds.on(NVD_HOST, handler)
    tracked = {"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"}
    first = nvd_client.backfill_catalog(db, tracked, max_pages=1)
    assert (first.written, first.next_index, first.total) == (1, 2, 5)
    feed_status.record(db, "nvd", started=datetime.now(timezone.utc), details=first.details())
    db.commit()
    # The scheduled step picks the catalog up where it stopped and stores only tracked CVEs.
    changed = intel_refresh._refresh_nvd(db, tracked)
    assert changed == {"CVE-2026-0002", "CVE-2026-0003"}
    assert [int(r.url.params["startIndex"]) for r in feeds.to(NVD_HOST)] == [0, 2, 4]
    details = _status(db, "nvd").details
    assert details["catalog_index"] is None and details["catalog_written"] == 2
    assert db.query(CveEnrichment).count() == 3  # nothing stored for CVEs we do not track
    # Done: an immediate rerun reads nothing at all (the watermark is fresh) ...
    feeds.requests.clear()
    assert intel_refresh._refresh_nvd(db, tracked) == set()
    assert feeds.to(NVD_HOST) == []
    # ... and once the watermark is older than MIN_SYNC_INTERVAL the next run neither pages
    # the catalog nor asks per CVE: it reads the change feed only.
    status = _status(db, "nvd")
    status.watermark = (datetime.now(timezone.utc) - nvd_client.MIN_SYNC_INTERVAL - timedelta(minutes=5)).isoformat()
    db.commit()
    assert intel_refresh._refresh_nvd(db, tracked) == set()
    assert [("lastModStartDate" in r.url.params) for r in feeds.to(NVD_HOST)] == [True]
    assert _status(db, "nvd").last_error is None
