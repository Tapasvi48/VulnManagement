"""Vendor advisory sync (app/advisories): every adapter against httpx.MockTransport - a first
run, an incremental second run that downloads nothing new, malformed input and offline mode -
plus matching to the estate (by CVE and by vendor / product, never by IP), the effect on the
exploitation evidence and the /api/advisories routes. No request leaves the process."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import httpx
import pytest

from app.advisories import config as adv_config
from app.advisories import fetch, store, sync
from app.advisories import normalize as nz
from app.advisories.sources import csaf, ghsa, msrc, osv, rss
from app.models.advisory import Advisory, AdvisoryVulnerability
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import feed_status

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeHTTP:
    """Routes by URL without the query. A route is a callable(request) -> Response or a
    Response. Records every request; anything unrouted is recorded as unexpected (599)."""

    def __init__(self):
        self.routes: dict[str, object] = {}
        self.requests: list[httpx.Request] = []
        self.unexpected: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        key = str(request.url).split("?", 1)[0]
        route = self.routes.get(key)
        if route is None:
            self.unexpected.append(str(request.url))
            return httpx.Response(599)
        return route(request) if callable(route) else route

    def urls(self) -> list[str]:
        return [str(r.url).split("?", 1)[0] for r in self.requests]

    def reset(self) -> None:
        self.requests = []


def etagged(body, etag: str, content_type="application/json"):
    """A conditional resource: 304 when the client sends the matching If-None-Match."""
    content = body if isinstance(body, (bytes, str)) else json.dumps(body)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("If-None-Match") == etag:
            return httpx.Response(304, headers={"ETag": etag})
        return httpx.Response(200, content=content, headers={"ETag": etag, "Content-Type": content_type})

    return handler


@pytest.fixture()
def http(monkeypatch):
    fake = FakeHTTP()
    real = httpx.Client

    def client(*args, **kwargs):
        kwargs.pop("transport", None)
        return real(*args, transport=httpx.MockTransport(fake), **kwargs)

    monkeypatch.setattr(httpx, "Client", client)
    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE", raising=False)
    from app.prioritization import feed_http

    monkeypatch.setattr(feed_http, "_sleep", lambda s: None)
    # Intel enrichment of the advisories' CVEs has its own tests: count the calls here.
    calls: list[list[str]] = []

    def fake_enrich(db, cve_ids=None, session_factory=None, **_k):
        calls.append(sorted(cve_ids or []))
        return {"status": "complete", "cves": len(cve_ids or [])}

    monkeypatch.setattr("app.prioritization.intel_refresh.enrich_new_cves", fake_enrich)
    fake.enriched = calls
    yield fake


def only(db, source: str, values: dict | None = None) -> None:
    """Enable just `source` (the others off) with these settings."""
    cfg = {s: {"enabled": s == source} for s in sync.ADAPTERS}
    cfg[source].update(values or {})
    adv_config.set_config(db, cfg)


def group(db, name, *, lob="Core", cves=(), vendor=None, product=None, version=None, ip_like=None):
    g = VulnerabilityGroup(dedup_key=f"dk-{name}-{lob}", group_key=f"dk-{name}::{lob}", node_type="MME",
                           vulnerability_name=name, lob=lob, max_severity="high", priority_bucket="high",
                           risk_score=70.0, cve_list=list(cves), oem_vendor=vendor, software_product=product,
                           software_version=version, open_host_count=3)
    db.add(g)
    db.flush()
    return g


# --- normalisation ---------------------------------------------------------------------------


def test_normalise_vendor_product_and_versions():
    assert nz.vendor_key("Cisco Systems, Inc.") == "cisco"
    assert nz.vendor_key("Red Hat") == "redhat"
    assert nz.product_key("Cisco IOS XE Software", "Cisco") == "ios_xe"
    assert nz.product_keys("The PHP Group", "PHP") == ["php:php"]
    assert nz.version_affected("17.9.3", [], ["17.9.4a"]) is True
    assert nz.version_affected("17.9.5", [], ["17.9.4a"]) is False
    assert nz.version_affected("8.3.14", ["<8.3.15"], []) is True
    assert nz.version_affected(None, ["<1.0"], []) is True  # unknown version: possibly affected
    assert nz.states_exploitation("Cisco is aware of attempted exploitation of this vulnerability.")
    assert not nz.states_exploitation("The PSIRT is not aware of any public announcements or malicious use.")
    assert nz.states_exploitation("Exploited:Yes") and not nz.states_exploitation("Exploited:No")
    assert nz.cves_in("fixes CVE-2026-1001 and cve-2026-22002, not CVE-26-1") == ["CVE-2026-1001", "CVE-2026-22002"]


def test_fetch_never_leaves_the_bases():
    bases = ["https://psirt.example.com/csaf/"]
    assert fetch.within("https://psirt.example.com/csaf/white/2026/a.json", bases)
    assert not fetch.within("https://psirt.example.com/other/a.json", bases)
    assert not fetch.within("http://psirt.example.com/csaf/a.json", bases)
    assert not fetch.within("https://evil.example.net/csaf/a.json", bases)
    assert not fetch.within("https://user:pw@psirt.example.com/csaf/a.json", bases)
    assert not fetch.within("https://psirt.example.com.evil.net/csaf/a.json", bases)


def test_settings_validate_urls(db):
    with pytest.raises(adv_config.ConfigError):
        adv_config.set_config(db, {"csaf": {"providers": [{"name": "X", "metadata_url": "http://x.example.com/p.json"}]}})
    with pytest.raises(adv_config.ConfigError):
        adv_config.set_config(db, {"csaf": {"providers": [{"name": "X", "metadata_url": "https://x.example.com/a/p.json",
                                                           "base_urls": ["https://x.example.com/b/"]}]}})
    cfg = adv_config.set_config(db, {"csaf": {"providers": [{"name": "Nokia", "metadata_url":
                                                            "https://psirt.example.org/.well-known/csaf/provider-metadata.json"}]}})
    assert cfg["csaf"]["providers"][0]["base_urls"] == ["https://psirt.example.org/"]
    assert adv_config.get_config(db)["rss"]["feeds"] == []


# --- CSAF -------------------------------------------------------------------------------------

BASE = "https://psirt.example.com/"
META = BASE + ".well-known/csaf/provider-metadata.json"
DIR = BASE + "csaf/white/"
ROLIE = BASE + "csaf/feed-tlp-white.json"


def csaf_doc(tid: str, cve: str, *, when: datetime, exploited=False, fixed="17.9.5") -> dict:
    notes = [{"category": "summary", "text": ("Acme is aware of attempted exploitation of this vulnerability."
                                               if exploited else "An attacker could execute code.")}]
    return {
        "document": {
            "category": "csaf_security_advisory", "csaf_version": "2.0",
            "publisher": {"name": "Acme Networks", "category": "vendor", "namespace": "https://acme.example"},
            "title": f"Acme OS {tid} Remote Code Execution",
            "tracking": {"id": tid, "status": "final", "version": "1", "initial_release_date": iso(when),
                         "current_release_date": iso(when)},
            "notes": notes,
            "references": [{"category": "self", "url": f"https://psirt.example.com/advisories/{tid}"}],
        },
        "product_tree": {"branches": [{"category": "vendor", "name": "Acme Networks", "branches": [
            {"category": "product_name", "name": "Acme OS", "branches": [
                {"category": "product_version", "name": "17.9.3", "product": {"product_id": "P1", "name": "Acme OS 17.9.3"}},
                {"category": "product_version", "name": fixed, "product": {"product_id": "P2", "name": f"Acme OS {fixed}"}},
            ]}]}]},
        "vulnerabilities": [{
            "cve": cve,
            "product_status": {"known_affected": ["P1"], "fixed": ["P2"]},
            "remediations": [{"category": "vendor_fix", "details": f"Upgrade to {fixed}", "product_ids": ["P1"]},
                             {"category": "workaround", "details": "Disable the SSH server", "product_ids": ["P1"]}],
            "scores": [{"products": ["P1"], "cvss_v3": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL",
                                                       "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
        }],
    }


def csaf_routes(fake: FakeHTTP, *, changes_etag="c1"):
    d1, d2 = NOW - timedelta(days=3), NOW - timedelta(days=1)
    fake.routes[META] = etagged({"canonical_url": META, "distributions": [
        {"directory_url": DIR}, {"rolie": {"feeds": [{"url": ROLIE, "tlp_label": "WHITE"}]}},
        {"directory_url": "https://evil.example.net/csaf/"}]}, "m1")
    changes = (f'"2026/acme-sa-0002.json","{iso(d2)}"\n"2026/acme-sa-0001.json","{iso(d1)}"\n'
               f'"2026/broken.json","{iso(d1)}"\n"../escape.json","{iso(d1)}"\nnot,a,date\n'
               f'"2019/old.json","2019-01-01T00:00:00Z"\n')
    fake.routes[DIR + "changes.csv"] = etagged(changes, changes_etag, "text/csv")
    fake.routes[DIR + "2026/acme-sa-0001.json"] = httpx.Response(
        200, json=csaf_doc("acme-sa-0001", "CVE-2026-1001", when=d1, exploited=True))
    fake.routes[DIR + "2026/acme-sa-0002.json"] = httpx.Response(
        200, json=csaf_doc("acme-sa-0002", "CVE-2026-1002", when=d2))
    fake.routes[DIR + "2026/broken.json"] = httpx.Response(200, content=b"{not json")
    fake.routes[ROLIE] = etagged({"feed": {"id": "acme", "entry": [
        {"id": "acme-sa-0003", "updated": iso(d2), "link": [{"rel": "self", "href": BASE + "csaf/white/2026/acme-sa-0003.json"}]},
        {"id": "outside", "updated": iso(d2), "link": [{"rel": "self", "href": "https://evil.example.net/x.json"}]},
    ]}}, "r1")
    fake.routes[DIR + "2026/acme-sa-0003.json"] = httpx.Response(
        200, json=csaf_doc("acme-sa-0003", "CVE-2026-1003", when=d2))


def csaf_settings(db):
    only(db, "csaf", {"providers": [{"name": "Acme", "metadata_url": META, "base_urls": [BASE]}]})


def test_csaf_first_run_second_run_and_bases(db, http):
    csaf_settings(db)
    csaf_routes(http)
    g = group(db, "Acme SSH", cves=["CVE-2026-1001"], vendor="Acme Networks", product="Acme OS", version="17.9.3")
    g_fixed = group(db, "Acme other", lob="Transport", vendor="Acme Networks", product="Acme OS", version="17.9.5")

    first = sync.run_source(db, "csaf")
    assert first["status"] == "complete", first
    assert first["created"] == 3 and first["documents"] == 3
    # The bad document and both links outside the base are reported, never fetched.
    assert any("broken" in e for e in first["errors"])
    assert sum("outside the configured base" in e for e in first["errors"]) == 2
    assert not any("evil.example.net" in u for u in http.urls()) and http.unexpected == []
    assert not any("escape" in u or "old.json" in u for u in http.urls())

    adv = db.query(Advisory).filter_by(source="csaf", source_id="acme-sa-0001").one()
    assert adv.vendor_key == "acmenetworks" and adv.cves == ["CVE-2026-1001"] and adv.severity == "critical"
    assert adv.exploited is True and "17.9.5" in adv.products[0]["fixed"] and "Disable the SSH" in adv.workaround
    # Linked by CVE, and by product + affected version - the fixed version is not linked.
    links = {(av.advisory_id, av.vulnerability_group_id): av.match_kind for av in db.query(AdvisoryVulnerability)}
    assert links[(adv.id, g.id)] == "cve"
    assert all(gid != g_fixed.id for (_a, gid) in links)
    row = feed_status.get(db, "adv_csaf")
    assert row.last_success_at is not None and row.watermark
    # A CVE of an advisory for a product in the estate goes through the intel enrichment.
    assert any("CVE-2026-1002" in c for c in http.enriched)

    # Second run: metadata, changes.csv and the ROLIE feed answer 304 - nothing is downloaded.
    http.reset()
    second = sync.run_source(db, "csaf")
    assert second["status"] == "complete" and second["created"] == 0 and second["updated"] == 0
    assert second["documents"] == 0 and second["not_modified"] == 3
    assert all(r.headers.get("If-None-Match") for r in http.requests)
    assert not any(u.endswith(".json") and "acme-sa" in u for u in http.urls())


def test_csaf_changed_listing_downloads_only_newer(db, http):
    csaf_settings(db)
    csaf_routes(http)
    sync.run_source(db, "csaf")
    # changes.csv changed (new ETag) and lists one newer document.
    d3 = NOW - timedelta(hours=2)
    http.routes[DIR + "changes.csv"] = etagged(
        f'"2026/acme-sa-0004.json","{iso(d3)}"\n"2026/acme-sa-0002.json","{iso(NOW - timedelta(days=1))}"\n', "c2", "text/csv")
    http.routes[DIR + "2026/acme-sa-0004.json"] = httpx.Response(200, json=csaf_doc("acme-sa-0004", "CVE-2026-1004", when=d3))
    http.reset()
    out = sync.run_source(db, "csaf")
    docs = [u for u in http.urls() if "acme-sa" in u]
    assert docs == [DIR + "2026/acme-sa-0004.json"] and out["created"] == 1


def test_csaf_malformed_metadata_and_offline(db, http, monkeypatch):
    csaf_settings(db)
    http.routes[META] = httpx.Response(200, content=b"<html>not json</html>")
    out = sync.run_source(db, "csaf")
    assert out["status"] == "failed" and "JSON" in out["error"]
    assert db.query(Advisory).count() == 0
    assert feed_status.get(db, "adv_csaf").last_error

    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    http.reset()
    assert sync.run_source(db, "csaf")["status"] == "skipped"
    assert sync.sync_if_due(db) is None
    assert http.requests == []


def test_csaf_redirect_outside_base_is_refused(db, http):
    csaf_settings(db)
    http.routes[META] = httpx.Response(302, headers={"Location": "https://evil.example.net/meta.json"})
    out = sync.run_source(db, "csaf")
    assert out["status"] == "failed" and "outside" in out["error"]
    assert http.unexpected == []


def test_csaf_parse_rejects_non_csaf():
    with pytest.raises(ValueError):
        csaf.parse_document({"hello": "world"})
    with pytest.raises(ValueError):
        csaf.parse_document({"document": {"tracking": {}}})


# --- OSV ---------------------------------------------------------------------------------------

OSV_API = "https://api.osv.dev"
OSV_EXPORT = "https://osv-vulnerabilities.storage.googleapis.com"


def osv_vuln(vid: str, cve: str, modified: datetime, *, eco="Packagist", name="php/php-src", fixed="8.3.15") -> dict:
    return {"id": vid, "aliases": [cve], "modified": iso(modified), "published": iso(modified - timedelta(days=1)),
            "summary": f"PHP {vid} heap overflow", "details": "A crafted request can overflow a buffer.",
            "affected": [{"package": {"ecosystem": eco, "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "8.3.0"}, {"fixed": fixed}]}]}],
            "database_specific": {"severity": "HIGH"},
            "references": [{"type": "ADVISORY", "url": f"https://github.com/advisories/{vid}"}]}


def test_osv_querybatch_and_export_incremental(db, http):
    only(db, "osv", {"export_ecosystems": ["Packagist"], "product_map": [
        {"vendor": "php", "product": "php", "ecosystem": "Packagist", "package": "php/php-src"}]})
    g = group(db, "PHP heap overflow", vendor="The PHP Group", product="PHP", version="8.3.14")
    m1 = NOW - timedelta(days=2)
    queries = []

    def querybatch(request):
        body = json.loads(request.content)
        queries.append(body)
        return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-php-0001", "modified": iso(m1)}]}]})

    http.routes[OSV_API + "/v1/querybatch"] = querybatch
    http.routes[OSV_API + "/v1/vulns/GHSA-php-0001"] = httpx.Response(200, json=osv_vuln("GHSA-php-0001", "CVE-2026-2001", m1))
    m2 = NOW - timedelta(days=1)
    export = (f"{iso(m2)},PKS-2026-0002\n{iso(m2)},PKS-2026-0003\n{iso(NOW - timedelta(days=60))},PKS-old\n"
              f"garbage line\n{iso(m2)},../../etc\n")
    http.routes[OSV_EXPORT + "/Packagist/modified_id.csv"] = etagged(export, "e1", "text/csv")
    http.routes[OSV_EXPORT + "/Packagist/PKS-2026-0002.json"] = httpx.Response(
        200, json=osv_vuln("PKS-2026-0002", "CVE-2026-2002", m2))
    # Not a package we track: read, not kept.
    http.routes[OSV_EXPORT + "/Packagist/PKS-2026-0003.json"] = httpx.Response(
        200, json=osv_vuln("PKS-2026-0003", "CVE-2026-2003", m2, name="acme/unrelated"))

    first = sync.run_source(db, "osv")
    assert first["status"] == "complete", first
    assert queries[0]["queries"] == [{"package": {"ecosystem": "Packagist", "name": "php/php-src"}, "version": "8.3.14"}]
    assert {a.source_id for a in db.query(Advisory)} == {"GHSA-php-0001", "PKS-2026-0002"}
    adv = db.query(Advisory).filter_by(source_id="GHSA-php-0001").one()
    assert "php:php" in adv.product_keys and adv.severity == "high"
    # PHP 8.3.14 < fixed 8.3.15: linked by product, with the fixed version on the advisory.
    assert db.query(AdvisoryVulnerability).filter_by(advisory_id=adv.id, vulnerability_group_id=g.id).one().match_kind == "product"
    assert http.unexpected == []

    http.reset()
    second = sync.run_source(db, "osv")
    # querybatch again (ids + modified only), but no record is downloaded: same modified time,
    # and the export answers 304.
    assert second["created"] == 0 and second["updated"] == 0 and second["not_modified"] == 1
    assert http.urls() == [OSV_API + "/v1/querybatch", OSV_EXPORT + "/Packagist/modified_id.csv"]


def test_osv_malformed(db, http):
    only(db, "osv", {"export_ecosystems": ["PyPI"], "packages": [{"ecosystem": "PyPI", "name": "django"}]})
    http.routes[OSV_API + "/v1/querybatch"] = httpx.Response(200, json={"oops": True})
    http.routes[OSV_EXPORT + "/PyPI/modified_id.csv"] = httpx.Response(404)
    out = sync.run_source(db, "osv")
    assert out["status"] == "failed"
    assert db.query(Advisory).count() == 0
    with pytest.raises(ValueError):
        osv.parse_vuln({"summary": "no id"})


# --- GitHub Security Advisories ----------------------------------------------------------------

GH = "https://api.github.com"


def ghsa_item(gid: str, cve: str, updated: datetime) -> dict:
    return {"ghsa_id": gid, "cve_id": cve, "summary": "Laravel SQL injection", "description": "Details.",
            "severity": "critical", "html_url": f"https://github.com/advisories/{gid}",
            "published_at": iso(updated - timedelta(days=1)), "updated_at": iso(updated),
            "cvss": {"score": 9.1}, "identifiers": [{"type": "GHSA", "value": gid}, {"type": "CVE", "value": cve}],
            "vulnerabilities": [{"package": {"ecosystem": "composer", "name": "laravel/framework"},
                                 "vulnerable_version_range": "< 11.9.2", "first_patched_version": "11.9.2"}]}


def test_ghsa_incremental_with_token(db, http):
    only(db, "ghsa")
    adv_config.set_github_token(db, "ghp_test_token_not_real_1234")
    u1 = NOW - timedelta(days=2)
    seen = []

    def page(request):
        seen.append(request)
        since = request.url.params.get("updated", "")
        if since.startswith(">=") and since[2:] >= iso(u1):
            return httpx.Response(200, json=[ghsa_item("GHSA-aaaa-bbbb-cccc", "CVE-2026-3001", u1)])
        if request.url.params.get("page") == "2":
            return httpx.Response(200, json=[ghsa_item("GHSA-dddd-eeee-ffff", "CVE-2026-3002", u1)])
        return httpx.Response(200, json=[ghsa_item("GHSA-aaaa-bbbb-cccc", "CVE-2026-3001", u1)],
                              headers={"Link": f'<{GH}/advisories?page=2&per_page=100>; rel="next", '
                                               f'<{GH}/advisories?page=2>; rel="last"'})

    http.routes[GH + "/advisories"] = page
    first = sync.run_source(db, "ghsa")
    assert first["created"] == 2, first
    assert seen[0].headers["Authorization"] == "Bearer ghp_test_token_not_real_1234"
    assert seen[0].url.params["sort"] == "updated" and seen[0].url.params["direction"] == "asc"
    adv = db.query(Advisory).filter_by(source_id="GHSA-aaaa-bbbb-cccc").one()
    assert adv.cves == ["CVE-2026-3001"] and adv.severity == "critical" and adv.cvss == 9.1
    # The token never shows: only a hint.
    status = adv_config.github_token_status(db)
    assert status["configured"] and status["hint"] == "…1234"

    seen.clear()
    second = sync.run_source(db, "ghsa")
    assert seen[0].url.params["updated"] == ">=" + iso(u1)  # from the watermark
    assert second["created"] == 0 and second["updated"] == 0


def test_ghsa_pagination_outside_base_and_malformed(db, http):
    only(db, "ghsa")
    http.routes[GH + "/advisories"] = httpx.Response(
        200, json=[ghsa_item("GHSA-x", "CVE-2026-3009", NOW)],
        headers={"Link": '<https://evil.example.net/advisories?page=2>; rel="next"'})
    out = sync.run_source(db, "ghsa")
    assert out["created"] == 1 and any("outside the API base" in e for e in out["errors"])
    assert http.unexpected == []
    http.routes[GH + "/advisories"] = httpx.Response(200, json={"message": "Bad credentials"})
    assert sync.run_source(db, "ghsa")["status"] == "failed"


# --- MSRC CVRF ---------------------------------------------------------------------------------

MS = "https://api.msrc.microsoft.com/cvrf/v3.0"


def msrc_doc(cves: list[tuple[str, bool]]) -> dict:
    return {"DocumentTitle": {"Value": "December 2026 Security Updates"},
            "ProductTree": {"FullProductName": [{"ProductID": "11926", "Value": "Windows Server 2022"}]},
            "Vulnerability": [{
                "CVE": cve, "Title": {"Value": f"Windows {cve} Elevation of Privilege"},
                "Notes": [{"Type": 2, "Value": "<p>An attacker who exploits this could gain SYSTEM.</p>"}],
                "Threats": [{"Type": 1, "Description": {"Value": f"Publicly Disclosed:No;Exploited:{'Yes' if exp else 'No'};"},
                             "ProductID": ["11926"]},
                            {"Type": 3, "Description": {"Value": "Important"}, "ProductID": ["11926"]}],
                "CVSSScoreSets": [{"BaseScore": 7.8, "ProductID": ["11926"]}],
                "Remediations": [{"Type": 2, "Description": {"Value": "5048654"}, "FixedBuild": "10.0.20348.2966",
                                  "ProductID": ["11926"]}],
                "RevisionHistory": [{"Date": "2026-12-09T08:00:00Z", "Number": "1.0"}],
            } for cve, exp in cves]}


def test_msrc_months_incremental(db, http):
    only(db, "msrc", {"initial_months": 2})
    months = {"value": [
        {"ID": "2026-Oct", "InitialReleaseDate": "2026-10-14T07:00:00Z", "CurrentReleaseDate": "2026-10-20T07:00:00Z"},
        {"ID": "2026-Nov", "InitialReleaseDate": "2026-11-11T08:00:00Z", "CurrentReleaseDate": "2026-11-12T08:00:00Z"},
        {"ID": "2026-Dec", "InitialReleaseDate": "2026-12-09T08:00:00Z", "CurrentReleaseDate": "2026-12-09T08:00:00Z"},
    ]}
    http.routes[MS + "/updates"] = etagged(months, "u1")
    http.routes[MS + "/cvrf/2026-Nov"] = httpx.Response(200, json=msrc_doc([("CVE-2026-4001", False)]))
    http.routes[MS + "/cvrf/2026-Dec"] = httpx.Response(200, json=msrc_doc([("CVE-2026-4101", True), ("CVE-2026-4102", False)]))
    first = sync.run_source(db, "msrc")
    assert first["created"] == 3, first
    assert MS + "/cvrf/2026-Oct" not in http.urls()  # first run: the last two months only
    exploited = db.query(Advisory).filter_by(source="msrc", source_id="CVE-2026-4101").one()
    assert exploited.exploited and exploited.fix == "Install KB5048654" and exploited.severity == "high"
    assert exploited.products[0]["fixed"] == ["10.0.20348.2966"]
    assert not db.query(Advisory).filter_by(source_id="CVE-2026-4102").one().exploited

    http.reset()
    assert sync.run_source(db, "msrc")["not_modified"] == 1
    assert http.urls() == [MS + "/updates"]

    # December revised: only that month is downloaded again.
    months["value"][2]["CurrentReleaseDate"] = "2026-12-12T08:00:00Z"
    http.routes[MS + "/updates"] = etagged(months, "u2")
    http.reset()
    sync.run_source(db, "msrc")
    assert [u for u in http.urls() if "/v3.0/cvrf/" in u] == [MS + "/cvrf/2026-Dec"]


def test_msrc_malformed(db, http):
    only(db, "msrc")
    http.routes[MS + "/updates"] = httpx.Response(200, json=[1, 2, 3])
    assert sync.run_source(db, "msrc")["status"] == "failed"


# --- RSS / Atom --------------------------------------------------------------------------------

FEED = "https://psirt.example.org/advisories/feed.xml"
RSS = f"""<?xml version="1.0"?>
<rss version="2.0"><channel><title>Example PSIRT</title>
<item><title>Critical: Example SBC authentication bypass (CVE-2026-5001)</title>
<link>https://psirt.example.org/advisories/ESA-2026-01</link><guid>ESA-2026-01</guid>
<pubDate>{(NOW - timedelta(days=1)).strftime('%a, %d %b %Y %H:%M:%S +0000')}</pubDate>
<description>&lt;p&gt;Example is aware of active exploitation of CVE-2026-5001. Fixed in 5.2.1.&lt;/p&gt;</description></item>
<item><title>Example MME DoS</title><link>http://insecure.example.org/x</link><guid>ESA-2026-02</guid>
<pubDate>{(NOW - timedelta(days=2)).strftime('%a, %d %b %Y %H:%M:%S +0000')}</pubDate>
<description>Fixes CVE-2026-5002 and CVE-2026-5003.</description></item>
</channel></rss>"""


def test_rss_feed_incremental(db, http):
    only(db, "rss", {"feeds": [{"name": "Example PSIRT", "url": FEED, "vendor": "Example"}]})
    http.routes[FEED] = etagged(RSS, "f1", "application/rss+xml")
    first = sync.run_source(db, "rss")
    assert first["created"] == 2, first
    a = db.query(Advisory).filter_by(source="rss", source_id="ESA-2026-01").one()
    assert a.cves == ["CVE-2026-5001"] and a.exploited and a.severity == "critical" and a.vendor == "Example"
    assert "<p>" not in (a.summary or "")
    b = db.query(Advisory).filter_by(source_id="ESA-2026-02").one()
    assert b.cves == ["CVE-2026-5002", "CVE-2026-5003"] and b.url is None  # http link dropped
    http.reset()
    second = sync.run_source(db, "rss")
    assert second["not_modified"] == 1 and second["created"] == 0


def test_rss_malformed_and_xxe(db, http):
    only(db, "rss", {"feeds": [{"name": "Bad", "url": FEED}]})
    http.routes[FEED] = httpx.Response(200, content=b"<html><body>not a feed")
    assert sync.run_source(db, "rss")["status"] == "failed"
    evil = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            b'<rss><channel><item><title>&x;</title></item></channel></rss>')
    with pytest.raises(ValueError):
        rss.parse_feed(evil, {"name": "x"})


# --- effect on prioritisation, routes -----------------------------------------------------------


def test_vendor_exploited_feeds_evidence_tier_and_breakdown(db, client, http, monkeypatch):
    from app.prioritization import exploit_intel
    from app.prioritization.exploit_intel import get_exploit_intel

    # Only the vendor layer here: the public exploit sources have their own tests.
    monkeypatch.setattr(exploit_intel, "_refresh_exploit_refs", lambda _db: None)
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")

    g = group(db, "Acme SSH", cves=["CVE-2026-1001"], vendor="Acme Networks", product="Acme OS", version="17.9.3")
    store.upsert(db, [store.AdvisoryRecord(
        source="rss", source_id="A-1", title="Acme SSH RCE", raw={"x": 1}, vendor="Acme Networks",
        cves=["CVE-2026-1001"], severity_text="Critical", exploited=True,
        products=[{"vendor": "Acme Networks", "product": "Acme OS", "affected": ["17.9.3"], "fixed": ["17.9.5"]}],
        fix="Upgrade to 17.9.5")])
    store.link(db)
    db.commit()
    intel = get_exploit_intel(db, ["CVE-2026-1001"])["CVE-2026-1001"]
    assert intel.vendor_exploited and intel.active_exploitation
    detail = client.get(f"/api/vulnerabilities/{g.id}").json()
    assert "vendor_advisories" in detail, detail
    assert detail["vendor_advisories"][0]["source_id"] == "A-1"
    fix = detail["score_breakdown"]["vendor_fix"]
    assert fix["fixed_versions"] == ["Acme OS 17.9.5"] and fix["vendor_states_exploited"] is True


def test_routes_list_filters_detail_and_sync(db, client, http, monkeypatch):
    g = group(db, "Acme SSH", cves=["CVE-2026-1001"])
    store.upsert(db, [
        store.AdvisoryRecord(source="csaf", source_id=f"acme-{i}", title=f"Acme {i}", raw={"i": i}, vendor="Acme Networks",
                             cves=[f"CVE-2026-{1001 + i}"], severity_text="High" if i % 2 else "Critical",
                             published=NOW - timedelta(days=i),
                             products=[{"vendor": "Acme Networks", "product": "Acme OS", "affected": [], "fixed": ["2.0"]}])
        for i in range(5)])
    store.link(db)
    db.commit()
    page = client.get("/api/advisories", params={"limit": 2}).json()
    assert page["total"] == 5 and len(page["items"]) == 2 and page["next_cursor"]
    rest = client.get("/api/advisories", params={"limit": 10, "after": page["next_cursor"]}).json()
    assert len(rest["items"]) == 3 and not ({i["id"] for i in rest["items"]} & {i["id"] for i in page["items"]})
    assert client.get("/api/advisories", params={"matched": "yes"}).json()["total"] == 1
    assert client.get("/api/advisories", params={"cve": "CVE-2026-1001"}).json()["items"][0]["source_id"] == "acme-0"
    assert client.get("/api/advisories", params={"severity": "critical"}).json()["total"] == 3
    assert client.get("/api/advisories", params={"cve": "nope"}).status_code == 422
    first = page["items"][0]
    d = client.get(f"/api/advisories/{first['id']}").json()
    assert d["source_id"] == "acme-0" and d["vulnerability_items"][0]["id"] == str(g.id)
    assert client.get("/api/advisories/00000000-0000-0000-0000-000000000000").status_code == 404

    st = client.get("/api/advisories/sources").json()
    assert {s["source"] for s in st["sources"]} == set(sync.ADAPTERS)
    settings = client.get("/api/advisories/settings").json()
    assert settings["github_token"] == {"configured": False, "hint": None, "source": "none"}
    r = client.put("/api/advisories/settings", json={"rss": {"feeds": [{"name": "x", "url": "http://x.example"}]}})
    assert r.status_code == 422
    r = client.put("/api/advisories/settings", json={"github_token": "ghp_secret_value_abcd"}).json()
    assert r["github_token"]["hint"] == "…abcd" and "ghp_secret" not in json.dumps(r)
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    # Offline: the network sources are refused; CrowdStrike's local advisories still build.
    assert client.post("/api/advisories/sync", json={"sources": ["rss"]}).status_code == 409
    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE")
    assert client.post("/api/advisories/sync/nope").status_code == 404


def test_scheduler_due_sources(db, http):
    only(db, "rss", {"feeds": [{"name": "Example PSIRT", "url": FEED}], "interval_hours": 6})
    http.routes[FEED] = etagged(RSS, "f1", "application/rss+xml")
    assert sync.due_sources(db) == ["rss"]
    out = sync.sync_if_due(db)
    assert out["results"]["rss"]["created"] == 2
    assert sync.due_sources(db) == []  # next one in 6 h
    assert sync.get_progress(db)["status"] == "complete"


def test_never_matched_by_ip(db, http):
    # A vulnerability whose only link to the advisory would be a host address is not linked.
    g = group(db, "Host 10.0.0.5", vendor=None, product=None)
    store.upsert(db, [store.AdvisoryRecord(source="rss", source_id="ip-1", title="10.0.0.5 exposed", raw={},
                                           vendor="Acme", products=[{"vendor": "Acme", "product": "10.0.0.5"}])])
    assert store.link(db) == {"cve": 0, "product": 0}
    assert db.query(AdvisoryVulnerability).filter_by(vulnerability_group_id=g.id).count() == 0
