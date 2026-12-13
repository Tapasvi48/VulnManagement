# Architecture for lakhs of vulnerabilities

> Earlier notes, kept for the score and read-path tables. The current architecture,
> covering jobs, caching, indexes and scaling limits, is in [architecture.md](architecture.md).
> The measured numbers at 10 lakh findings are in [scalability.md](scalability.md). Some
> statements below are superseded:
> - Ingestion now uses COPY in batches of 5,000.
> - Scoring runs chunked on one session, not a thread pool.
> - Host ranking is cached per data version.

How the platform stays fast when scans bring hundreds of thousands of findings. It runs on
PostgreSQL plus the FastAPI backend, with no queue or search service. Every heavy step is a
set-based SQL operation, and the browser only ever holds one page of rows.

## Data shape

| Table | Rows at scale | What it is |
|---|---|---|
| `raw_finding` / `normalized_finding` | lakhs to millions | One per scanner row (host × plugin × port). |
| `vulnerability_group_instance` | same as findings | Links a finding to its unique vulnerability. |
| `vuln_host_state` | one per (vulnerability, host) | Open or fixed, replayed from scan history. |
| `vulnerability_group` | thousands to tens of thousands | Unique vulnerabilities: plugin × node type × OEM, per LOB. These rows are what people work on. |
| `host_asset` | tens of thousands | Assets from scans and inventories. |

Lakhs of findings typically collapse to thousands of unique vulnerabilities. The expensive
tables are the per-finding ones, so nothing on the read path scans them unfiltered.

## Write path (upload → visible → scored)

1. **Parse** the CSV, Excel or .nessus file in a streaming pass. Rows go in batches of 500,
   are normalised (OEM, product, version) and are checked against SOP rules once per batch.
2. **Resolve each asset** with an in-memory index of the LOB's hosts, built once per scan.
   Inventory-only assets are matched here too.
3. **Group the findings** set-based in `grouping/pipeline.py::group_scan_findings`:
   - one read of the scan's findings, as columns only;
   - one read of the existing groups;
   - groups built in memory;
   - instances bulk-inserted 5,000 at a time;
   - host counts computed in one aggregate.

   This step used to run one query per finding, and a 200k-row scan did not finish in 11
   minutes.
4. **Replay the lifecycle** in `remediation/lifecycle.py`: per-host open or fixed state from
   the scan timeline, bulk-inserted. Auto-close and reopen are applied per group.
5. **Mark the scan complete.** Findings and unique vulnerabilities are visible from here on.
6. **Score in the background** with a pool of worker threads (`ai_scoring_workers`,
   default 8):
   - The public feeds are fetched once per run, not per vulnerability.
   - Any public site that fails 3 times is skipped for 15 minutes (`net_guard.py`).
   - Scoring covers this scan's vulnerabilities, plus any whose open-host count changed
     because the rescan closed hosts (blast radius).
   - Progress and an ETA show in the header bar.

## CrowdStrike sync

- **What is looked up:** only CVEs that appear in scans, 200 per request.
- **Order of sources:** Spotlight first, stopping once the batch has been seen. Falcon
  Intelligence follows for anything still unrated.
- **Saving:** each batch is saved as it completes, so a broken connection resumes at the
  next batch.
- **"Sync new CVEs":** skips CVEs looked up in the last 24 hours. It runs hourly and is a
  no-op when nothing is new.
- **Full sync:** asks about every CVE again.
- **Afterwards:** the sync rescores the vulnerabilities carrying the CVEs it looked up.

## Read path (every table pages on the server)

| Screen | Endpoint | What the server does |
|---|---|---|
| Unique, Prioritized, Known exploited, Unresolved | `GET /api/vulnerabilities?tab=&cf=&limit=&offset=` | Filters (incl. column filters), sorts by priority then score, pages |
| Tab badges | `GET /api/vulnerabilities/counts` | All counts plus the top score in one SQL pass |
| Column filter value lists | `GET /api/vulnerabilities/facets?column=` | `GROUP BY` that column under the other active filters |
| Raw findings | `GET /api/findings?search=&severity=&cf=` + `/facets` | Same, over findings |
| CVEs | `GET /api/cves?priority=&rating=&kev_only=&limit=&offset=` | Aggregates columns only (no score JSON, no per-host rows) |
| Assets | `GET /api/hosts?cf=` + `/facets` | Same, over assets |

**Column filters** (`cf`) are JSON: `{"column": {"text": "contains", "values": ["exact"]}}`.
Each filterable column maps to a SQL expression that produces the same text the table
shows, so a value picked from the list matches the cell exactly
(`vulnerability_groups/listing.py`).

**Denormalised for filtering and sorting.** `vulnerability_group.rating_source`
(CrowdStrike or Public) and `open_host_count` are written at scoring time and indexed.

**Indexes** (migration 0037):
- trigram (`pg_trgm`) on vulnerability and plugin names, for "contains" search;
- GIN on the CVE arrays;
- B-tree on node type, host IP, severity, the join keys, `(group_key, status)` on per-host
  state, and the host LOB.

## Score

The score is the weighted sum of three metrics (default 40 / 40 / 20), minus any
compensating control:

| Metric | Value 0–1 |
|---|---|
| Threat rating | The CrowdStrike ExPRT level, placed within its band by the CVSS of the CVE that set the rating: Critical 0.85–1.0, High 0.62–0.84, Medium 0.32–0.60, Low 0.05–0.30. Bands never overlap, so the lowest Critical still outranks the highest High. CVEs CrowdStrike does not rate get the public rating on the same bands. |
| Node criticality | (criticality − 1) / 9 |
| Blast radius | Hosts with it open, log-scaled: 1 host → 0, the cap (default 500) → 1 |

Floors then apply: exploited in the wild is never below High, and is Critical on a node with
criticality 8 or more.

## Known limits

- **LOB workspace host table:** still loads the LOB's hosts in full, then filters in the
  browser. This is fine up to roughly 20k hosts per LOB.
- **Host ranking:** the hosts endpoint ranks by node criticality computed in Python for the
  filtered set, so a page costs O(filtered hosts).
- **Remediation deadlines:** returns up to 50k open vulnerabilities in one response.
- **ExPRT values:** CrowdStrike's API gives ExPRT as a level (Critical/High/Medium/Low). The
  9.7 / 9.8 figure shown next to it is the CVE's CVSS base score, which is what places a
  vulnerability within its level.
