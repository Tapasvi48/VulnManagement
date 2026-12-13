# Backend architecture

This document covers the parts of the backend that decide how it behaves at volume. It runs on
one machine with one PostgreSQL database and one FastAPI process. There is no queue, search
service or Redis, unless you configure Redis yourself. The measured numbers for 10 lakh
(1,000,000) findings are in [scalability.md](scalability.md).

## Components

| Component | Where | Role |
|---|---|---|
| API | `app/main.py`, `app/api/routes/*` | FastAPI on uvicorn. Sync routes run on the thread pool. |
| Middleware, outer to inner | `app/main.py`, `app/cache.py` | 1. Sign-in and LOB scope. 2. CORS. 3. `_UploadLimit` (413 before the body is read). 4. `ResponseCacheMiddleware`. 5. `_ApiReadTimeout`. 6. Routes. |
| Ingestion job | `app/ingestion/pipeline.py::run_ingestion`, `app/ingestion/jobs.py` | Upload → parse → findings → grouping → lifecycle → scoring, in the background. |
| Grouping | `app/grouping/pipeline.py::group_scan_findings` | Findings → unique vulnerabilities (`vulnerability_group`) and instances. |
| Lifecycle | `app/remediation/lifecycle.py::apply_scan` | Per (vulnerability, host) open/fixed state, advanced by one scan in SQL. |
| Scoring | `app/prioritization/pipeline.py::prioritize_dedup_keys` | Risk 0–100 per vulnerability, in chunks of 500 dedup keys. |
| Intel clients | `app/prioritization/{epss,kev,nvd,exploit_intel,crowdstrike}_client.py` | Read from their tables; fetching runs in background jobs, never during scoring. |
| Cache | `app/cache.py` | Response cache, ETags, function memos, per-CVE intel cache. |
| Database | PostgreSQL 16 | The only state. Shared cache version counters live here too. |

## Data flow: upload or pull → scored queue

1. **Upload** (`POST /api/scans/upload`).
   - `_UploadLimit` refuses a declared body over `MAX_UPLOAD_MB` (default 4096) with 413.
   - The route streams the file to `UPLOAD_DIR` in 1 MB chunks and counts bytes, so a chunked
     body over the limit also gets 413 and the partial file is removed.
   - It creates the `scan_import` row (`pending`) and returns. The request never parses the file.
   - Tenable.sc and CrowdStrike pulls, and the CLI, call the same `run_ingestion`.
2. **Job start** (`run_ingestion`).
   - It takes the LOB's job lock: an in-process lock plus a Postgres advisory lock on
     `ingest:<lob_id>`, held on a dedicated connection.
   - A second import for the same LOB shows `queued` and waits. Other LOBs run in parallel.
3. **Parse and insert** (`parsing`).
   - Streaming parsers handle `.nessus` (iterparse), CSV and XLSX (read-only).
   - Each row resolves its asset through an in-memory index of the LOB's hosts, built once per
     scan (`app/ingestion/asset_identity.py`).
   - The match key is LOB + device identity, strongest identifier first: scanner UUID, FQDN,
     NetBIOS name, MAC, and the IP only when no other identifier contradicts it.
   - An IP alone never merges two devices. Every LOB reuses the same private address plan,
     and a KVM host and its VM can share an IP.
   - Raw and normalized findings are written with `COPY`, 5,000 rows per batch, one commit
     per batch.
   - After each batch the job writes `rows_committed` and `progress`, then checks the cancel
     flag.
4. **Grouping** (`grouping`).
   - The scan's findings are read 20,000 at a time through a server-side cursor, as columns
     only.
   - The groups each batch touches are looked up in one query, built or merged in memory, and
     the instances are written with `COPY`.
   - Host counts come from one aggregate per 2,000 groups.
   - Memory is bounded by the batch size and the number of distinct vulnerabilities.
5. **Lifecycle** (`lifecycle`).
   - `apply_scan` advances `vuln_host_state` with set-based `INSERT … ON CONFLICT` and
     `UPDATE … FROM`.
   - It opens, keeps or reopens the pairs this scan reports, and fixes the open pairs that a
     complete host scan no longer reports.
   - It returns the group keys whose open hosts changed.
   - A rescan of the same report rewrites nothing that did not change.
6. **Complete.**
   - The status becomes `complete`, so findings and vulnerabilities are visible.
   - `ANALYZE` runs on the big tables when the scan has 20,000 or more findings, so the next
     plans see the new row counts.
7. **Scoring** (`scoring`).
   - Only the dedup keys this scan created or changed are scored, plus those whose open-host
     count moved.
   - Each chunk of 500 keys reads its intel in bulk: EPSS, exploit intel, NVD enrichment and
     CrowdStrike coverage. These go through the per-CVE cache (`cache.per_item`), so each
     chunk queries only CVEs not seen since the last intel change.
   - Each chunk is scored in memory and written in one commit, so a stopped run keeps its
     finished chunks.
   - Unscored groups (`risk_score IS NULL`) are picked up at the next start.
   - Progress is reported as `progress.scored` / `progress.to_score`.
8. **Queue.** `GET /api/vulnerabilities?tab=prioritized` reads `vulnerability_group`, which
   holds thousands of rows rather than millions, ordered by bucket and then risk.

## Job model

The job record is the `scan_import` row itself (migration 0048).

| Column | Meaning |
|---|---|
| `status` | `pending` → `queued` → `parsing` → … → `complete`, or `cancelled` / `interrupted` / `failed` |
| `progress` (JSONB) | `stage`, `percent`, `bytes_read` / `bytes_total` (from `/proc/self/fdinfo`), `scored` / `to_score`, `stage_seconds`, `updated_at` |
| `rows_committed` | Source rows whose findings are committed: the resume point |
| `cancel_requested` | Set by `POST /api/scans/{id}/cancel`; checked once per batch, grouping batch and scoring chunk |
| `attempts`, `started_at`, `finished_at`, `heartbeat_at` | Bookkeeping. The heartbeat moves with every progress write. |

- **Cancel.** The job stops at the next check. Its committed rows stay, and the status
  becomes `cancelled`.
- **Resume** (`POST /api/scans/{id}/resume`, for cancelled, interrupted or failed jobs).
  - The job re-parses the file.
  - It skips writing the first `rows_committed` rows, but still resolves their assets so
    host identity is the same.
  - Then it continues. Grouping is idempotent, because instances that already exist are
    skipped, and so are the lifecycle and scoring steps.
  - The 50k test and `tests/test_jobs.py` check that the resumed result has exactly one row
    per finding.
- **Restart.** At startup, jobs that were active with no heartbeat for 30 s become
  `interrupted`, and can be resumed.
- **One heavy job per LOB.** Two uploads to the same LOB run one after the other. The
  advisory lock also serializes a CLI import running in another process.

## Caching

All of the caching is in `app/cache.py`.

**Backend**
- The default is an in-process TTL + LRU map (`CACHE_MAX_ENTRIES` = 5000, `CACHE_MAX_MB` =
  256).
- If `REDIS_URL` is set and the `redis` module is importable, a Redis backend is used instead.
  Otherwise it logs one warning and stays in process.
- `CACHE_DISABLED=1` turns caching off.

**Invalidation by data version, not TTL**
- There are three namespaces: `data` (findings, groups, hosts, tickets, exceptions, risk
  context and the rest), `intel` (EPSS, KEV, NVD, exploit and CrowdStrike tables) and
  `settings` (`app_setting`, scoring and criticality configuration).
- Every cache key includes the current version of the namespaces it depends on. A bump makes
  the old entries unreachable, and LRU and TTL then evict them.
- A write is detected from SQLAlchemy session events:
  - `after_flush` for ORM objects;
  - `do_orm_execute` for ORM bulk DML and `text()` DML (the table is parsed from the SQL);
  - an explicit `cache.mark_dirty()` after raw `COPY`.
- The process-local counter is bumped at write time, so the writer's own later reads miss.
  It is bumped again at commit or rollback.
- The shared counter, a Postgres sequence `cache_version_<ns>`, is bumped by `nextval` after
  commit. Other processes, such as a CLI import or a second API worker, see it.
- The shared counters are read once per cached HTTP request, and otherwise at most every
  0.5 s.
- Progress, state and cancel settings (`*_progress`, `*_state` and so on) are ignored, so a
  running job's progress writes don't flush the dashboards.
- These all bump `data`: ingestion (every COPY batch and commit), rescoring, ticket,
  exception and risk-context changes, and lifecycle. Settings changes bump `settings`.
  Intel refreshes bump `intel`.

**Where each cache sits**

| Cache | Key | TTL | What |
|---|---|---|---|
| HTTP body | path + sorted query + LOB scope + all versions | 120–300 s | `/api/dashboard/*`, `/api/analytics*`, `/api/vulnerabilities/{counts,facets}`, the first page of `/api/vulnerabilities` (including the prioritized queue), `/api/findings`, `/api/hosts` and `/api/cves`, `/api/{findings,hosts}/facets`, `/api/remediation/deadlines`, `/api/lobs*`. Only 200 JSON responses up to `CACHE_MAX_BODY_MB` (4) are kept. |
| ETag / 304 | same key + TTL time bucket | n/a | The above, plus every page of `/api/vulnerabilities`, `/api/findings`, `/api/hosts` and `/api/cves`, the vulnerability CSV export, and host and vulnerability details. `If-None-Match` answers 304 before any query runs. |
| `memo` (settings) | function + args + settings version | 300 s | Scoring config, prioritization tiers, criticality rules, telecom profile, dedup fields; the telecom node catalog (node-type criticality lookups). Deep-copied on return. Bypassed while the session has uncommitted writes. |
| `memo` (data, scoped) | + data version + LOB scope | 300–600 s | LOB scope resolution (`db/lob_scope.py`: LOB, scan and inventory ids), host ranking for `/api/hosts` (`_ranking`, `_worst_counts`). |
| `per_item` (intel) | CVE + intel version | 900 s | EPSS, exploit intel, NVD enrichment, CrowdStrike coverage, loaded in bulk per scoring chunk for the missing CVEs only. Absent CVEs are cached as absent. |

**Request headers**
- Responses carry `X-Cache: HIT|MISS|BYPASS`.
- `Cache-Control: no-cache` on a request skips the cache read but still refills it.
- `GET /api/system/cache` shows hit rate, entries and versions.
- `POST /api/system/cache/clear` empties the cache.

**Summary tables are not used.** The slowest aggregate at 1M findings is the CISO dashboard,
at about 0.7 s cold. It works over `vulnerability_group` (thousands of rows) and pre-grouped
`vuln_host_state` counts, so the response cache is enough. A materialized view becomes worth
it once groups reach hundreds of thousands. See Scaling limits.

## Database

- **Pool.**
  - The size comes from `DB_POOL_SIZE`. With 0 (auto) it is `max(10, AI_SCORING_WORKERS + 5)`.
  - `DB_MAX_OVERFLOW` (20), `DB_POOL_TIMEOUT_SECONDS`, `DB_POOL_RECYCLE_SECONDS` and
    `pool_pre_ping` are also set.
  - JIT is off (`DB_JIT=false`). On this workload it added 100–300 ms of compile time to
    aggregate queries and saved nothing.
- **Statement timeout for API reads.**
  - GET requests run with `SET LOCAL statement_timeout = API_STATEMENT_TIMEOUT_MS` (30 s) and
    `work_mem = API_WORK_MEM_MB` (32 MB), so a runaway filter fails instead of holding a
    connection.
  - CSV, PDF and XLSX exports are exempt. Background jobs are not affected.
- **Indexes.** Migration 0048 drops seven indexes that were exact copies or left prefixes of
  other indexes:
  - `ix_raw_finding_severity`
  - `ix_vuln_host_state_{lob,group_key,host_asset_id}`
  - `ix_vulnerability_group_instance_{host_id,group_id}`
  - `ix_host_asset_host_key`

  Every import maintains fewer indexes. Migration 0048 also adds:
  - `ix_vgi_group_host (vulnerability_group_id, host_asset_id)`, which makes the list's "seen on
    which hosts" and finding counts index-only;
  - the partial index `ix_vhs_open_group (group_key) INCLUDE (host_asset_id) WHERE status = 'open'`,
    for the "open on which hosts" lookups.

  The plans are in scalability.md.
  Earlier migrations (0037, 0047) already provided:
  - trigram indexes for "contains" search;
  - GIN on CVE arrays;
  - `(severity DESC, id)` for the findings order and keyset paging;
  - `(group_key, status)`, `(lob, status)` and `(host_asset_id, status)` on `vuln_host_state`;
  - `(host_asset_id, vulnerability_group_id)` on instances.
- **Paging.** `/api/findings` takes `after=<next_cursor>` (keyset on `(severity, id)`), so
  deep pages do not get slower. `offset` still works. Unfiltered, the page is an index-only
  scan of `raw_finding` alone, and only the 100 page rows are loaded.
- **No N+1.** List endpoints load their page's related data in one query per relation: host
  ids per vulnerability, sources, finding counts and custom fields. Host ranking computes
  criticality once per distinct (node type, label, rule fields), not once per host.
- **Exports.**
  - `GET /api/vulnerabilities/export.csv` streams plain columns through a server-side
    cursor (`yield_per` 1,000).
  - `GET /api/findings/export.csv` has Postgres write the CSV itself:
    `COPY (SELECT …) TO STDOUT WITH (FORMAT csv, HEADER)`, with parameters bound by the
    driver. The blocks are passed straight through, in pieces of about 64 KB.
  - Memory stays flat. 1.97M findings export in about 7 s.

## Scaling limits on one machine

The measured setup is 4 CPUs, 15 GB RAM, and default Postgres settings
(`shared_buffers` = 128 MB).

- **Ingestion is single-threaded per LOB.** A 1M-finding file takes about 3.5–4 minutes. Five
  LOBs can import in parallel, up to CPU and disk.
- **Grouping is the slowest stage** at about 1 minute per 1M findings. It is a Python pass over
  columns: dedup keys depend on admin-configurable fields, including inventory custom fields.
- **The response cache is per process.** With several uvicorn workers, each fills its own
  cache, and the version counters are shared. Use Redis if the hit rate matters across
  workers.
- **Wide `raw_finding` rows** (scanner output and raw JSON, about 1.4 KB per row) dominate disk
  and buffer use. Filtered text search over 1M findings is about 0.3–0.6 s cold with 128 MB of
  shared buffers.
- **Recommended Postgres settings for this size**: `shared_buffers` = 25% of RAM,
  `effective_cache_size` = 50–75%, `work_mem` = 32–64 MB, `random_page_cost` = 1.1 on SSD,
  `jit = off`, and autovacuum left on. The app already sets `jit` and per-request `work_mem`.

## Beyond one machine

The order below is by benefit for effort.

1. **Redis** (`REDIS_URL`). This gives one shared response and memo cache for several API
   workers or hosts. The version counters stay in Postgres, so invalidation is unchanged.
2. **Separate the job runner from the API.** Run `run_ingestion` and scoring in a worker
   process, as the CLI path already does. The advisory lock already serializes per LOB
   across processes. The `scan_import` row is the queue, and `pending` rows can be claimed
   with `SELECT … FOR UPDATE SKIP LOCKED`.
3. **A read replica** for GET traffic (dashboards, lists, exports). The routes are already
   read-only on GET. Route `get_db` to a replica engine for GETs, and keep the version reads
   on the primary.
4. **Partition the per-finding tables** (`raw_finding`, `normalized_finding`,
   `vulnerability_group_instance`):
   - by LOB, using list partitioning on `lob` or `scan_import.lob_id`, which matches the
     segregation boundary and the per-LOB job lock;
   - or by scan time (range), so old scans are dropped as whole partitions.

   `vuln_host_state` and `vulnerability_group` stay unpartitioned, because they are small.
5. **Materialized summaries** (per LOB × bucket × status counts and weekly open/closed
   trends), refreshed by the job after lifecycle and scoring. They become worth it once
   `vulnerability_group` reaches hundreds of thousands of rows and the CISO and analytics
   aggregates pass about 1 s cold.
