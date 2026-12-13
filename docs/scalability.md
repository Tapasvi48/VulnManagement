# Scalability: measured at 10 lakh findings

These are the numbers for the work described in [architecture.md](architecture.md). Every
figure in this document was measured. Nothing is estimated.

**Setup**
- Machine: 4 vCPU, 15 GB RAM, local SSD.
- PostgreSQL 16 with default server settings: `shared_buffers` 128 MB, `work_mem` 4 MB.
  The app sets `jit=off` and a per-request `work_mem` of 32 MB.
- Fixture: `scripts/gen_scale_fixture.py --findings 1000000 --hosts 20000` produces a
  1.16 GB `.nessus` file.
  - 5 LOBs share one IP plan.
  - A third of IPs are shared by a KVM host and its VM.
  - About 8,000 plugins.
  - The `rescan` variant is a week later, with 5% of findings fixed and 1% new.
- Database: a separate database, `vuln_scale`, used by `scripts/scale_benchmark.py`.
- Baseline: commit d2008f6, the code before any scale work, run with the same harness.

To reproduce:

```
python scripts/gen_scale_fixture.py --findings 1000000 --out /tmp/scale
python scripts/gen_scale_fixture.py --findings 1000000 --variant rescan --out /tmp/scale
python scripts/scale_benchmark.py reset
python scripts/scale_benchmark.py api /tmp/scale/scale_1000000_base.nessus --port 8079
python scripts/scale_benchmark.py import /tmp/scale/scale_1000000_rescan.nessus
python scripts/scale_benchmark.py endpoints --port 8079
```

## Ingestion, 1M findings, one report

The numbers are wall seconds per stage. Both runs are on the CLI path
(`scale_benchmark.py import`), which calls the same `run_ingestion` as an upload.

| Stage | Baseline (d2008f6) | Now | Change |
|---|---:|---:|---|
| Parse (streaming) | 26.0 | 25.2 | Same parser. It was already streaming. |
| Host matching (LOB + device identity) | 64.3 | 4.5 | In-memory index of the LOB's assets, built once per scan |
| Insert + normalize | 454.8 | 85.3 | `COPY` in batches of 5,000, instead of ORM inserts |
| Host-scan records | 12.5 | 6.0 | Bulk |
| Grouping | 63.5 | 65.5 | Not improved: see Misses |
| `ANALYZE` | – | 1.1 | Fresh statistics. The `VACUUM (ANALYZE)` of the finding tables added afterwards measured 1.1 s at 2M rows. |
| Lifecycle (open/fixed per host) | 36.1 | 20.0 | `apply_scan` in SQL |
| Scoring (7,065 vulnerabilities) | 505.9 | 18.5 | Chunks of 500 keys, bulk intel per chunk, per-CVE cache, one session |
| **Total wall** | **1,190.9** | **227.4** | **5.2× faster** |
| Peak RSS (import process) | 2,134 MB | 571 MB | Bounded batches. No full-scan lists in memory. |

The final upload run's stage timings, read from `scan_import.progress.stage_seconds`, are
within 3 s of these per stage.

**Upload path** (`scale_benchmark.py api`): uvicorn server, multipart upload, background job.

| | Baseline | Now |
|---|---:|---:|
| Upload request, 1.16 GB streamed to disk | 4.8 s | 3.0 s |
| Visible (`complete`) | 839 s | 212 s |
| Fully scored | 1,530 s | 229 s |
| Server peak RSS | 2,150 MB | 614 MB |

**Incremental rescan** of the same estate a week later: 972k findings, about 37k
(vulnerability, host) pairs fixed, and 1% new.

| Stage | Seconds |
|---|---:|
| Parse | 24.1 |
| Host matching | 3.6 |
| Insert + normalize | 99.0 |
| Host-scan records | 5.7 |
| Grouping | 70.2 |
| Lifecycle | 21.4 |
| Scoring | 22.2 |
| **Wall** | **249.5** |

Peak RSS was 562 MB.
- **Scoring** covers only the vulnerabilities whose content or open-host count changed. Every
  vulnerability changed here, because fixed hosts move the blast radius of all of them.
- **Lifecycle** rewrites only the pairs that changed.
- **Raw findings** of every scan are kept as history, so insert cost is per scan.

**Target:** 1M findings fully ingested, grouped and scored in under about 10 minutes.
**Met**, at 3.8 minutes (229 s through the API).

**Target:** peak RSS under about 2 GB. **Met**, at 614 MB for the server and 571 MB for the
CLI.

## Endpoints at 1M findings

All timings are in milliseconds, measured over HTTP from the client.

- **Baseline:** pre-scale code, median of 3.
- **Cold:** every cache emptied (`POST /api/system/cache/clear`), then one request with
  `Cache-Control: no-cache`. Postgres' own buffer cache is warm.
- **Warm:** served by the response cache (`X-Cache: HIT`).
- **304:** `If-None-Match` with the ETag from the warm response.
- **After rescan:** the same estate after the rescan above, with 1.97M findings across two
  scans. This column is also cold.

| Endpoint | Baseline | Cold | Warm (HIT) | 304 | Cold after rescan |
|---|---:|---:|---:|---:|---:|
| `/api/vulnerabilities` page 1 | 938 | 259 | 6.1 | 1.9 | 216 |
| `… ?tab=prioritized` (the queue) | 1,173 | 253 | 4.5 | 1.7 | 193 |
| `… filtered` (severity, LOB, CVE text) | 350 | 120 | 3.1 | 1.6 | 94 |
| `… ?search=openssh` | 841 | 229 | 3.7 | 1.5 | 186 |
| `… deep page` | 187 | 92 | ETag only | 1.9 | 97 |
| `/api/vulnerabilities/counts` | 11 | 10 | 1.3 | 1.1 | 10 |
| `/api/findings` page 1 | 661 | 52 | 1.7 | 1.4 | 73 |
| `/api/findings` filtered (`search=10.0.1`, high) | 1,584 | 622 | 1.8 | 1.5 | 1,172 |
| `/api/findings?offset=500000` | 3,913 | 708 → 81* | ETag only | 2.2 | 468 → 81* |
| `/api/hosts` page 1 | 2,619 | 1,246 (39 once the ranking is cached) | 1.7 | 1.3 | 655 |
| `/api/hosts` deep page | 2,626 | 598 (12 once cached) | ETag only | 1.6 | 506 |
| `/api/dashboard/summary` | 193 | 136 | 1.8 | 1.3 | 239 |
| `/api/dashboard/metrics` | 562 | 126 | 1.6 | 1.3 | 212 |
| `/api/dashboard/net-prioritization` | 1,037 | 25 | 1.6 | 1.3 | 26 |
| `/api/dashboard/ciso` | 2,626 | 970 | 2.1 | 1.4 | 869 |
| `/api/analytics` | 22,578 | 544 | 1.7 | 1.3 | 474 |
| `/api/remediation/deadlines` | 2,181 | 533 | 1.9 | 1.6 | 464 |
| `/api/vulnerabilities/export.csv` (7k rows) | 1,152 | 175 | n/a | 2.4 | 248 |
| `/api/findings/export.csv` (1M rows, 160 MB) | none | 3,488 | n/a | n/a | 6,747 (1.97M rows, 315 MB) |

\* The first figure was measured straight after the import, when Postgres' visibility map is
not set yet, so the index-only scan fetches heap pages. The job now runs
`VACUUM (ANALYZE)` on the finding tables after a large import, which takes 1.1 s at 2M rows.
The second figure is the same query after that VACUUM (EXPLAIN ANALYZE, 81 ms).

**Cache hits** cost 1–6 ms for every cached endpoint. A 304 costs 1–2 ms. The hit rate
depends on how often data changes: every committed write to findings or groups bumps the
data version. Server RSS with a warm cache was 189 MB.

**Targets**
- **Lists under about 500 ms.** Met for vulnerabilities, the queue, findings page 1 and keyset
  pages, and hosts once the ranking is cached.
  - **Missed** for the broad findings text search: 0.6 s at 1M and 1.2 s at 2M findings. See
    Misses.
  - **Missed** for the first `/api/hosts` request after a data change: 0.5–1.2 s.
- **Dashboards under about 1 s cold, much faster warm.** Met.
  - The slowest is CISO, at 0.87–0.97 s cold and 2 ms warm.
  - Analytics went from 22.6 s to 0.5 s.

## Index changes (migration 0048), with EXPLAIN ANALYZE on the 1M + rescan data

**Dropped.** Each of these was a left prefix or an exact copy of another index:

| Dropped | Covered by | Query | Before | After |
|---|---|---|---:|---:|
| `ix_raw_finding_severity` | `ix_raw_finding_severity_id (severity DESC, id)` | `count(*) WHERE severity=4` | 94.8 ms | 25.3 ms |
| `ix_vuln_host_state_lob` | `(lob, status)` | `count(*) WHERE lob=…` | 27.2 ms | 28.0 ms |
| `ix_vuln_host_state_group_key` | `uq_vuln_host_state (group_key, host_asset_id)` and `ix_vhs_open_group` | open hosts of 100 groups | 34.0 ms | 33.0 ms (index-only) |
| `ix_vuln_host_state_host_asset_id` | `(host_asset_id, status)` | one host's states | 0.31 ms | 0.43 ms |
| `ix_vulnerability_group_instance_host_id` | `ix_vgi_host_group` | one host's instances | 0.09 ms | 0.06 ms |
| `ix_vulnerability_group_instance_group_id` | `ix_vgi_group_host` (new) | see below | | |
| `ix_host_asset_host_key` | unique `host_asset_host_key_key` | host by key | same plan | |

The `severity=4` gain comes from the post-import VACUUM, not from the index swap: the
same plan became index-only with 0 heap fetches.

Together the dropped indexes were about 80 MB after the rescan. Each one was also
maintained on every COPY and upsert.

**Added**
- `ix_vgi_group_host (vulnerability_group_id, host_asset_id)` serves the vulnerability
  list's "seen on which hosts" (`array_agg(DISTINCT host)`) for 100 groups over 1.47M
  instances. That went from a seq scan at 247 ms to an index-only scan at 50 ms. Finding
  counts per group went from 183 ms to 21 ms. The page as a whole went from 448 ms to 221 ms
  in process.
- `ix_vhs_open_group (group_key) INCLUDE (host_asset_id) WHERE status='open'` is a partial
  index over open pairs only. "Open on which hosts" becomes an index-only scan with 0 heap
  fetches. It only gets smaller than the full index as fixed history grows: 5% fixed after
  one rescan.

**Query change in the same pass.** The scanner sources of a page's vulnerabilities now use
one `EXISTS` per scanner format instead of joining every instance to its finding and scan.
That went from 413 ms to 13 ms for 100 groups after the rescan.

## Misses and why

- **Grouping (about 65 s per 1M findings) is unchanged from the baseline.**
  - The cost is a Python pass over 1M rows: the dedup key depends on admin-configured
    fields, including inventory custom fields, plus `COPY` of 750k instances. Profiling at
    100k puts about half of it in ORM flushes of the new groups and the rest in the row loop.
  - Moving the dedup-key computation into SQL would need the configurable fields expressed
    as SQL. That is the next step if grouping matters, but the import is well within target
    without it.
- **Broad findings text search** (`search=10.0.1` matches about 115k of 2M rows).
  - The trigram indexes find candidates in about 90 ms, but the exact count rechecks and
    joins about 115k wide rows (1.4 KB each, beyond 128 MB of `shared_buffers`).
  - It is 0.5 s at 1M and 1.1 s at 2M cold, and 2 ms when cached.
  - Fixes: raise `shared_buffers` (see below), or show an estimated count for searches that
    match over about 10k rows.
- **First `/api/hosts` after a data change** (0.5–1.2 s).
  - The per-host worst-severity counts aggregate 1.47M instances: 0.4–0.65 s in SQL, with
    the index already index-only.
  - The result is memoized per data version and shared by every filter and page, so only the
    first request after an import pays this.
- **Findings CSV export** at 2M rows takes 6.7 s for 315 MB. The time is bounded by
  serialization and transfer. Memory stays flat, with a peak of 111 MB in a test client.

## Recommended Postgres settings at this size

These are not applied by the app. Server settings belong to the DBA.

| Setting | Default | Recommended | Why |
|---|---|---|---|
| `shared_buffers` | 128 MB | 25% of RAM (about 4 GB here) | `raw_finding` is 1.4 GB per 1M findings. Search and deep pages read it. |
| `effective_cache_size` | 4 GB | 50–75% of RAM | Planner costing for index scans |
| `work_mem` | 4 MB | 32–64 MB | The app sets 32 MB for API reads. Background jobs use the server value. |
| `random_page_cost` | 4 | 1.1 on SSD | Favors the index-only and keyset plans |
| `jit` | on | off | The app turns it off per connection. On this workload it cost 100–300 ms of compile time per aggregate. |
| `maintenance_work_mem` | 64 MB | 512 MB–1 GB | Faster VACUUM and index builds after large imports |

## Tests

- `tests/test_scale.py` (marker `scale`, about 15 s) runs 50,000 findings and 1,000 hosts
  end to end. It checks:
  - streaming ingest;
  - one asset per device despite shared IPs;
  - grouping and scoring, with every risk in 0–100;
  - keyset pages;
  - the COPY CSV export;
  - loose time and memory bounds.

  Skip it with `-m "not scale"` or `SKIP_SCALE_TESTS=1`.
- `tests/test_cache.py` covers:
  - LRU, TTL and the byte budget;
  - Redis fallback;
  - version bumps on commit and settings, and ignored progress keys;
  - memo copies and the uncommitted-write bypass;
  - `per_item`;
  - HTTP HIT, 304, BYPASS and invalidation;
  - the admin endpoints.
- `tests/test_jobs.py` covers:
  - cancel mid-file, then resume with no duplicates;
  - cancel and resume state checks;
  - restart marking jobs interrupted;
  - one job per LOB;
  - both upload-limit paths.
