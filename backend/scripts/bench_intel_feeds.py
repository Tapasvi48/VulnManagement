"""Timing of the incremental threat-intel feeds for a large estate, with every feed mocked.

    python scripts/bench_intel_feeds.py [--cves 50000] [--db vuln_intel_bench]

Builds its OWN database (default vuln_intel_bench on the local server; dropped and re-created
each run) with --cves open vulnerabilities, one CVE each, and answers every feed with
httpx.MockTransport using realistic sizes:

  * CISA KEV: a 1,500-entry catalog; the second run gets 304 Not Modified;
  * EPSS: the daily bulk file of 300,000 scores (gzip); next day 5 % of the scores move;
  * NVD: first run = catalog backfill (250,000 records paged, ours stored), then a one-day change feed
    of 3,000 modified records (1,000 of them ours) and a 120-day catch-up of 60,000 records;
  * exploit sources: ExploitDB 50,000 rows, Metasploit 3,000 modules, nuclei 3,000 templates,
    second run 304.

Rate-limit waits (NVD 50 requests / 30 s with a key) are switched off and reported separately
as the minimum wall time the API's published limit would add. The rescore is counted, not run
(it belongs to the scoring pipeline). Prints one JSON document with the timings.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import os
import random
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))
SERVER = "postgresql+psycopg://vuln:vuln@127.0.0.1:5432"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cves", type=int, default=50000)
    parser.add_argument("--db", default="vuln_intel_bench")
    args = parser.parse_args()
    os.environ["DATABASE_URL"] = f"{SERVER}/{args.db}"
    os.environ.pop("PUBLIC_INTEL_OFFLINE", None)
    os.environ["DISABLE_BACKGROUND_JOBS"] = "1"

    import psycopg

    with psycopg.connect("host=127.0.0.1 user=vuln password=vuln dbname=postgres", autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{args.db}"')
        conn.execute(f'CREATE DATABASE "{args.db}"')

    import httpx
    from sqlalchemy import create_engine, insert
    from sqlalchemy.orm import sessionmaker

    import app.models  # noqa: F401
    from app.db.base import Base
    from app.models.vulnerability_group import VulnerabilityGroup
    from app.prioritization import feed_http, intel_refresh, nvd_client, pipeline

    engine = create_engine(f"{SERVER}/{args.db}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False)
    db = Session()

    rnd = random.Random(7)
    ours = [f"CVE-{2015 + i % 11}-{100000 + i}" for i in range(args.cves)]
    t0 = time.perf_counter()
    rows = [{"dedup_key": f"v{i}", "group_key": f"v{i}::Core", "node_type": "HSS", "vulnerability_name": f"Vuln {i}",
             "lob": "Core", "max_severity": "high", "cve_list": [cve], "host_count": 1, "open_host_count": 1}
            for i, cve in enumerate(ours)]
    for start in range(0, len(rows), 5000):
        db.execute(insert(VulnerabilityGroup), rows[start:start + 5000])
    db.commit()
    seed_seconds = time.perf_counter() - t0

    # --- fake feeds ------------------------------------------------------------------------------
    day = {"n": 0}
    kev_cves = rnd.sample(ours, 300) + [f"CVE-2010-{i:05d}" for i in range(1200)]
    population = ours + [f"CVE-2009-{i:06d}" for i in range(300000 - len(ours))]
    base_scores = {c: round(rnd.random() ** 3, 5) for c in population}

    def epss_file() -> bytes:
        moved = set(rnd.sample(population, len(population) // 20)) if day["n"] else set()
        out = io.StringIO()
        out.write(f"#model_version:v2025.03.14,score_date:2026-12-{10 + day['n']:02d}T00:00:00+0000\ncve,epss,percentile\n")
        for cve in population:
            score = min(1.0, base_scores[cve] * (3 if cve in moved else 1))
            out.write(f"{cve},{score:.5f},{min(1.0, score + 0.05):.5f}\n")
        return gzip.compress(out.getvalue().encode(), compresslevel=6)

    def nvd_record(cve: str, score: float, modified: str = "2026-12-01T10:00:00.000") -> dict:
        return {"cve": {"id": cve, "lastModified": modified, "vulnStatus": "Analyzed",
                        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": score,
                                                                                       "vectorString": "CVSS:3.1/AV:N"}}]},
                        "weaknesses": [], "references": [], "descriptions": []}}

    change_set: list[str] = []
    stats = {"nvd_pages": 0, "nvd_backfill_requests": 0, "nvd_catalog_pages": 0}
    catalog = sorted(population[:250000])  # NVD holds ~300k records; ours are all in it

    def handler(request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host == "www.cisa.gov":
            if request.headers.get("If-None-Match") == '"kev1"':
                return httpx.Response(304)
            body = {"vulnerabilities": [{"cveID": c, "vendorProject": "V", "product": "P", "vulnerabilityName": "n",
                                         "dateAdded": "2026-01-01", "dueDate": "2026-02-01",
                                         "knownRansomwareCampaignUse": "Unknown"} for c in kev_cves]}
            return httpx.Response(200, json=body, headers={"ETag": '"kev1"'})
        if host == "epss.cyentia.com":
            tag = f'"epss{day["n"]}"'
            if request.headers.get("If-None-Match") == tag:
                return httpx.Response(304)
            return httpx.Response(200, content=epss_file(), headers={"ETag": tag})
        if host == "services.nvd.nist.gov":
            params = request.url.params
            if "cveId" in params:
                stats["nvd_backfill_requests"] += 1
                return httpx.Response(200, json={"totalResults": 1, "vulnerabilities": [nvd_record(params["cveId"], 7.5)]})
            start, size = int(params["startIndex"]), int(params["resultsPerPage"])
            if "lastModStartDate" not in params:  # the whole catalog (first fill)
                stats["nvd_catalog_pages"] += 1
                page = catalog[start:start + size]
                return httpx.Response(200, json={"totalResults": len(catalog), "startIndex": start, "resultsPerPage": len(page),
                                                 "vulnerabilities": [nvd_record(c, 7.5) for c in page]})
            stats["nvd_pages"] += 1
            page = change_set[start:start + size]
            return httpx.Response(200, json={"totalResults": len(change_set), "startIndex": start, "resultsPerPage": len(page),
                                             "vulnerabilities": [nvd_record(c, 9.1, "2026-12-12T10:00:00.000") for c in page]})
        if host == "gitlab.com":
            if request.headers.get("If-None-Match") == '"edb"':
                return httpx.Response(304)
            out = io.StringIO()
            writer = csv.writer(out)
            writer.writerow(["id", "file", "description", "date_published", "codes"])
            for i in range(50000):
                writer.writerow([i, f"exploits/x/{i}.py", "x", "2020-01-01", population[(i * 7) % len(population)]])
            return httpx.Response(200, text=out.getvalue(), headers={"ETag": '"edb"'})
        if host == "raw.githubusercontent.com":
            if "metasploit" in path:
                if request.headers.get("If-None-Match") == '"msf"':
                    return httpx.Response(304)
                mods = {f"exploit/m/{i}": {"references": [population[(i * 13) % len(population)]]} for i in range(3000)}
                return httpx.Response(200, json=mods, headers={"ETag": '"msf"'})
            if request.headers.get("If-None-Match") == '"nuc"':
                return httpx.Response(304)
            lines = "\n".join(json.dumps({"ID": population[(i * 17) % len(population)]}) for i in range(3000))
            return httpx.Response(200, text=lines, headers={"ETag": '"nuc"'})
        if host == "api.first.org":
            wanted = [c for c in request.url.params.get("cve", "").split(",") if c]
            data = [{"cve": c, "epss": "0.5", "percentile": "0.9", "date": "2026-12-12"} for c in wanted]
            return httpx.Response(200, json={"total": len(data), "offset": 0, "limit": 100, "data": data})
        return httpx.Response(404)

    real_client = httpx.Client

    def client(*a, **kw):
        kw.pop("transport", None)
        return real_client(*a, transport=httpx.MockTransport(handler), **kw)

    httpx.Client = client
    feed_http._sleep = lambda s: None
    nvd_client._throttle = lambda _has_key: None
    rescored = []
    pipeline.rescore_for_cves = lambda _db, cves, **kw: rescored.append(len(cves)) or 0
    from app.settings_store import set_secret, set_setting

    set_secret(db, "nvd_api_key", "bench-key-not-real")
    set_setting(db, "epss_refresh_mode", "bulk")
    db.commit()

    def timed(label: str, fn, results: dict):
        start = time.perf_counter()
        value = fn()
        results[label] = round(time.perf_counter() - start, 2)
        return value

    results: dict = {"cves": args.cves, "seed_seconds": round(seed_seconds, 2)}
    first: dict = {}
    timed("cisa_kev", lambda: intel_refresh._refresh_kev(db, set(ours)), first)
    timed("epss_bulk_300k", lambda: intel_refresh._refresh_epss(db, set(ours)), first)
    timed("nvd_first_run_catalog_backfill", lambda: intel_refresh._refresh_nvd(db, set(ours)), first)
    first_catalog_pages = stats["nvd_catalog_pages"]
    timed("exploit_sources", lambda: intel_refresh._refresh_exploits(db, set(ours)), first)
    first["total"] = round(sum(first.values()), 2)
    results["first_run_seconds"] = first

    # Next day.
    day["n"] = 1
    from app.models.threat_intel import IntelFeedStatus

    status = db.get(IntelFeedStatus, "nvd")
    status.watermark = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    db.commit()
    change_set[:] = rnd.sample(ours, 1000) + [f"CVE-2008-{i:05d}" for i in range(2000)]
    daily: dict = {}
    timed("cisa_kev_304", lambda: intel_refresh._refresh_kev(db, set(ours)), daily)
    epss_changed = timed("epss_next_day", lambda: intel_refresh._refresh_epss(db, set(ours)), daily)
    nvd_changed = timed("nvd_change_feed_1_day", lambda: intel_refresh._refresh_nvd(db, set(ours)), daily)
    timed("exploit_sources_304", lambda: intel_refresh._refresh_exploits(db, set(ours)), daily)
    daily["total"] = round(sum(daily.values()), 2)
    daily["epss_cves_to_rescore"] = len(epss_changed)
    daily["nvd_cves_to_rescore"] = len(nvd_changed)
    results["daily_run_seconds"] = daily

    # 120-day catch-up after an outage.
    status = db.get(IntelFeedStatus, "nvd")
    status.watermark = (datetime.now(timezone.utc) - timedelta(days=119)).isoformat()
    db.commit()
    change_set[:] = rnd.sample(ours, 10000) + [f"CVE-2007-{i:05d}" for i in range(50000)]
    pages_before = stats["nvd_pages"]
    catch: dict = {}
    timed("nvd_120_day_catch_up_60k_records", lambda: intel_refresh._refresh_nvd(db, set(ours)), catch)
    pages = stats["nvd_pages"] - pages_before
    catch["nvd_pages"] = pages
    catch["min_wait_at_50_req_per_30s"] = round(max(0, pages - 50) * 30 / 50, 1)
    results["catch_up"] = catch

    # New CVEs from a scan: 500 CVEs nobody had seen.
    new = [f"CVE-2026-{900000 + i}" for i in range(500)]
    db.execute(insert(VulnerabilityGroup), [
        {"dedup_key": f"n{i}", "group_key": f"n{i}::Core", "node_type": "HSS", "vulnerability_name": f"New {i}",
         "lob": "Core", "max_severity": "high", "cve_list": [c], "host_count": 1, "open_host_count": 1}
        for i, c in enumerate(new)])
    db.commit()
    # Bulk-loaded EPSS covers known CVEs; these are not in the file, so they go to the API.
    newc: dict = {}
    pending = timed("find_cves_without_intel", lambda: intel_refresh.cves_without_intel(db), newc)
    newc["pending"] = len(pending)
    outcome = timed("enrich_500_new_cves", lambda: intel_refresh.enrich_new_cves(db, rescore=False, max_nvd=500), newc)
    newc["epss_found"], newc["nvd_fetched"] = outcome.get("epss_found"), outcome.get("nvd_fetched")
    newc["nvd_min_wait_at_50_req_per_30s"] = round(max(0, 500 - 50) * 30 / 50, 1)
    results["new_cves"] = newc
    results["nvd_catalog_backfill"] = {"pages": first_catalog_pages,
                                       "min_wait_at_50_req_per_30s": round(max(0, first_catalog_pages - 50) * 30 / 50, 1),
                                       "min_wait_keyless_5_req_per_30s": round(max(0, first_catalog_pages - 5) * 30 / 5, 1)}
    results["nvd_per_cve_requests_total"] = stats["nvd_backfill_requests"]
    print(json.dumps(results, indent=2))
    db.close()
    engine.dispose()


if __name__ == "__main__":
    main()
