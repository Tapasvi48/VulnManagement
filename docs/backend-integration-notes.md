# Backend integration notes (console redesign)

Owner: backend engineer. The console team appends to **Gaps found by the console** at the end;
each gap gets a reply under it.

> **Restart your API process after pulling backend changes.** The scoring model changed
> (threat gate, bucket placement, exposure / EDR / SLA adjustments). A long-running
> `uvicorn` started before the change keeps scoring with the old code, and a "Reprioritize"
> run through it rewrites every score with the old numbers. Re-run
> `POST /api/vulnerabilities/reprioritize` once after restarting.
>
> **2026-12-13:** migration 0044 (ticket `organization`) - run `alembic upgrade head` (already
> applied to `vuln_platform`) and restart any API started before it to get `organization`.
>
> **2026-12-13:** migration 0045 (`intel_feed_status`, `cve_enrichment.cvss_version`) for the
> scheduled threat-intel refresh - already applied to `vuln_platform`; restart the API to get
> `/api/intel/*` (see **Threat intel** below).

## Running it

```bash
cd backend
export DATABASE_URL="postgresql+psycopg://vuln:vuln@127.0.0.1:5432/vuln_platform"
alembic upgrade head                      # head is 0045
export PUBLIC_INTEL_OFFLINE=1             # no NVD/EPSS/KEV/CIRCL calls - cached intel only
DEMO_ADMIN_PASSWORD='choose-one' python scripts/seed_demo.py
uvicorn app.main:app --port 8000
```

Tests (`backend/`): `DATABASE_URL=... python -m pytest -q` - 438 passing on 2026-12-13. They run on
their own `vuln_platform_test` database (or `TEST_DATABASE_URL`), never on the one above. The
seed -> score -> prioritized list -> exception -> ticket -> dashboard path is
`tests/test_console_backend.py::test_demo_seed_to_dashboard_end_to_end`.

`scripts/seed_demo.py` is idempotent (first run ~70 s on an empty database, second run ~20 s,
changes nothing but intel freshness and scores). Without `DEMO_ADMIN_PASSWORD` it generates a password and prints it **once**.
Other demo accounts use `DEMO_USER_PASSWORD` (falls back to the admin password):

| Account | Role | Notes |
|---|---|---|
| admin@telecomsec.local | admin | |
| analyst@telecomsec.local | analyst | `lob_scope` = Core Network, Radio Access |
| viewer@telecomsec.local | viewer | |
| partner@ericsson.example | oem | organization "Ericsson" (portal) |

### What the seed creates

- 5 LOBs: Core Network, Radio Access, Enterprise IT, Cloud Platform, Billing & BSS (the four
  empty placeholder LOBs from migration 0011 are deactivated, not deleted).
- 144 hosts from `scripts/fixtures/inventory_*.csv` (regenerate with
  `scripts/build_demo_fixtures.py`), with node type, owner, criticality, internet-facing,
  EDR agent, host type, hypervisor, environment, site.
  - Same IPs in two LOBs (Core/RAN `10.10.1.11-13`, IT/BSS `172.16.20.11-13`) stay separate
    assets - assets are matched by LOB + device identity, never by IP alone.
  - `vnf-epdg-01` is a VM sharing `10.40.0.11` with its KVM host `kvm-host-01`: two assets.
  - One host per LOB is in inventory but never scanned ("not scanned yet").
- Findings through the real ingestion path: a baseline scan 95 days ago and a current scan 3
  days ago per LOB (`.nessus`; Billing & BSS current is a Tenable CSV). Fixed findings
  auto-close (49 resolved), the rest age past their SLA.
- Offline threat intel for 44 CVEs (`fixtures/demo_intel.csv`): EPSS, CISA KEV, exploit refs,
  CrowdStrike ExPRT.
- SOP rule (Unencrypted Telnet -> High), 2 compensating controls, 2 risk exceptions
  (SOD-2026-0142, SOD-2026-0157), contacts, 4 tickets (TKT-0001..0004; TKT-0002 is shared with
  the Ericsson partner portal through `organization`).

Result (verified on a fresh database, 2026-12-13): 144 assets, 566 vulnerabilities (517 open),
277 prioritized, 248 KEV/exploited, 2 excepted, 4 tickets. Top: F5 BIG-IP iControl REST on an
internet-facing Cloud Platform load balancer, 90.7.

## Scoring model (what `risk_score` / `priority_bucket` mean now)

`risk_score` is 0-100 and always agrees with `priority_bucket` (Critical >= 80, High >= 60,
Medium >= 35, Low below; thresholds and every factor below are editable on Scoring settings,
`GET/PUT /api/scoring/config` -> `options`). Prioritized = open, `risk_score >=
prioritize_threshold` (35), and no in-force exception.

1. **Weighted base** - threat (CrowdStrike ExPRT, else public rating from KEV / exploit
   evidence / EPSS / CVSS) 40, node criticality (telecom catalog business-impact factors or the
   inventory criticality) 40, blast radius (open hosts) 20.
2. **Threat gate** (`threat_gate`, default 0.5) - node criticality and blast radius count in
   proportion to the threat. Before, an ICMP timestamp finding (CVSS 2.1) on a 9/10 node
   scored Medium and landed on the Prioritized list; now it is Low.
3. **Adjustments**, multiplied in order, each shown in `score_breakdown.adjustments`
   (`{key, label, factor, applied, detail}`):
   - `exposure` x1.2 (`exposure_boost`) when an open affected host is `internet_exposed`
     and the finding is network-reachable (port != 0; host-local findings are not boosted).
   - `edr` x0.9 (`edr_discount`) when **every** open affected host has `edr_installed`.
   - `controls` - the strongest compensating control (max 50%).
   - `sla` x1.1 (`sla_breach_boost`) when open longer than the remediation-policy SLA for
     its bucket (halved on critical nodes).
   Scores pushed past 90 are compressed toward 100 (never above, order kept).
4. **Floors / SOP** - KEV or in-the-wild exploitation floors at High, at Critical on a node
   >= 8/10; SOP rules shift the bucket. A score moved by a floor/SOP is placed inside its new
   bucket's band (raised -> lowest quarter, lowered -> highest quarter), so it ranks below the
   findings that earned the bucket well (one that barely earned it, inside that same quarter,
   can still sit under it - e.g. on the seed a floored KEV at 84.9 above an earned 84.6); the
   unmoved number is kept as `score_breakdown.weighted_score`.

`score_breakdown.context` = `{affected_hosts, exposed_hosts, edr_hosts, network_reachable,
age_days, sla_days, sla_breached}`. The console's four layers map to: threat =
`contributions[threat]`, context = `contributions[node_criticality, blast_radius]` +
`adjustments[exposure]`, controls = `adjustments[edr, controls]` + exception, time =
`adjustments[sla]`. Use the server's `risk_score`/`priority_bucket` rather than recomputing.

## API changes for the console

| What | Where |
|---|---|
| `exception_ref`, `exception_expires_at`, `open_host_count` on every vulnerability row | `GET /api/vulnerabilities`, `/{id}`, host detail |
| List rows keep a slim `score_breakdown`: `cve_profile` rating, `context`, `adjustments` (key/factor/applied) - full breakdown on `/{id}` | `GET /api/vulnerabilities` |
| `excepted` count; `prioritized` now excludes resolved and excepted | `GET /api/vulnerabilities/counts` |
| Filterable column `exception` (`Excepted` / `None`) | `cf={"exception":{"values":["Excepted"]}}`, `/api/vulnerabilities/facets?column=exception` |
| `prioritized` (same definition as the tab) | `GET /api/dashboard/ciso` |
| Net prioritization counts open vulnerabilities only; top list skips excepted | `GET /api/dashboard/net-prioritization` |
| Host `internet_exposed`, `edr_installed`; filters `exposed=true`, `edr=false` | `GET /api/hosts` |
| Edit asset context: `criticality`, `node_type`, `owner`, `internet_exposed`, `edr_installed` - rescores that host's vulnerabilities (regroups the LOB if node type changed) | `PATCH /api/hosts/{id}` |
| Inventory mapping fields `criticality`, `internet_exposed`, `edr_installed` become asset columns (Yes/No/Installed/Internet-facing...) | `POST /api/inventory/{id}/apply-mapping` |
| Health: open without sign-in, checks the DB: `{"status":"ok","database":"ok","version"}`, 503 when the DB is down | `GET /api/health` |
| Paging validated: `limit` >= 1 (max 5000 on most lists), `offset` >= 0 -> 422 instead of 500 | all list routes |
| CORS: any `http(s)://localhost` / `127.0.0.1` port (5173, 4173 included) | middleware |
| `host_ids` / `open_host_ids` on list rows; `breakdown=full` for the complete score breakdown | `GET /api/vulnerabilities` |
| Analyst tags: `tags` replaces the analyst's own set (`user_tags`), system tags (KEV...) kept | `PATCH /api/vulnerabilities/{id}` |
| Notes: `note` adds a note to the event log; events listed newest first | `PATCH` / `GET /api/vulnerabilities/{id}/tracking` |
| Exception scoped to exact vulnerabilities: `vulnerability_ids` (stored as group keys), any `status` incl. `pending` | `PUT /api/exceptions` |
| Ticket `priority` override, `organization` (partner portal sharing), delete (admins) | `POST/PATCH /api/tickets`, `DELETE /api/tickets/{id}` |
| `sync_result` `{outcome, changed, from, to, external_status}` beside `sync_outcome` | `POST /api/tickets/{id}/external/sync` |
| LOB `owner_email`, `tenable_repository` | `GET/POST/PATCH /api/lobs` |

### LOB scope (row-level)

A non-admin user with `lob_scope` (e.g. analyst@telecomsec.local) now sees only those LOBs on
every route - lists, counts, exports, dashboards, analytics, hosts, tickets, scans, raw
findings, inventory imports, `/api/lobs`;
other LOBs' items 404. Admins and users with an empty scope are unrestricted. Tickets that span
several LOBs (`lob` null) are hidden from scoped users. (`app/db/lob_scope.py`)

## Fixes (each has a test in `backend/tests/test_console_backend.py` unless noted)

- `/api/health` answered 401 once a user existed.
- Prioritized tab / counts included resolved and excepted vulnerabilities; the dashboard had no
  matching figure.
- Score and bucket disagreed after the KEV floor / SOP rules (a High at 70 above a Critical at
  69; a "critical" at 34.6).
- Node criticality alone pushed informational findings to Medium (threat gate).
- Exposure, EDR coverage and SLA age were not part of the score at all.
- Assets: inventory rows matched by IP alone could update the wrong machine when several assets
  in a LOB share an IP (KVM host + VM); CrowdStrike coverage matched sensors to assets by IP
  alone (`test_crowdstrike_spotlight.py`). Both now need a name / MAC / scanner id.
- EPSS: with an expired cache and the feed unreachable, the EPSS signal silently dropped to zero;
  now the stale cached score is used.
- `PUBLIC_INTEL_OFFLINE=1` stops every public-feed call (EPSS/KEV/NVD/CIRCL/exploit refresh
  and background enrichment) - the demo never reaches out.
- 500 on negative `limit` / `offset`.
- Slow: CSV export 3.2 s -> 0.1 s (loaded every JSONB blob), compensating-controls list 0.55 s ->
  0.03 s (node-type catalog match now memoised), contact tickets 1.0 s -> 0.07 s (N+1 after
  commit).
- Net prioritization counted fixed vulnerabilities as LOB risk.
- LOB scope leaked raw findings and inventory: a Core/RAN-scoped analyst saw all 1,614 raw
  findings (Billing & BSS included) on `/api/findings` and other LOBs' inventory imports on
  `/api/lobs/{id}/inventory` and `/api/inventory/{id}`. Raw/normalized findings, host scans,
  inventory imports and records are now scoped too (`test_console_gaps.py`).
- `/api/dashboard/aging` ran one query per remediation request (566 on the seed): 0.5-1 s ->
  0.08 s (`test_console_gaps.py`).
- Partner portal could only see tickets whose assignee was the organization name; tickets now
  have an `organization` (migration 0044), so the assignee can stay the internal owner.

## Threat intel

The public feeds behind the score - CISA KEV, FIRST EPSS, NVD CVSS (and CIRCL references) - are
cached locally (`kev_entry`, `epss_cache`, `cve_enrichment`, `circl_cache`). Until now they were
only refreshed when a vulnerability was scored, so an existing open vulnerability did not move
when CISA listed its CVE or its EPSS jumped. Now (`app/prioritization/intel_refresh.py`):

**Scheduled refresh** - its own scheduler loop (`app/remediation/scheduler.py`, wakes every
10 min, runs when due), every `intel_refresh_interval_hours` (default 24, 0 = off; editable on
`PUT /api/exploit-intel/settings` and in the console). One run:

1. CISA KEV - whole catalog, TTL ignored; mirror synced (adds, and drops delisted CVEs; a
   download with < 90 % of the cached count is rejected as truncated and the cache kept).
2. EPSS - every CVE on an open (not resolved) vulnerability, 100 per request, following the
   API's `total`/`offset` pages.
3. NVD - CVEs on open vulnerabilities that still have no CVSS (no row, or a "no metric yet"
   row older than `nvd_cache_ttl_hours`); v3.1 (Primary first) > v3.0 > v2 (stored with
   `cvss_version`). Paced to NVD's limit: 50 CVEs/run keyless, 500 with `nvd_api_key`; 403/429/503
   or three connection failures stop the step, the rest waits for the next run.
4. Rescore **only open vulnerabilities** carrying a CVE whose KEV status changed, whose EPSS
   moved >= 0.05 or crossed `EPSS_HIGH` (0.10), or whose NVD CVSS changed
   (`rescore_for_cves(..., open_only=True)`; resolved groups sharing the dedup key are not
   rewritten).
5. Teams watch runs at once (forced), so a vulnerability newly KEV-listed is announced now.

A failing feed keeps its cache, records the error and does not stop the other feeds.
`PUBLIC_INTEL_OFFLINE=1`: the refresh does nothing (no request, no status row, no rescore) and
`POST /api/intel/refresh` answers 409.

Scoring change: when neither the scanner nor CrowdStrike gives a CVSS, the cached NVD base score
is used (before falling back to the scanner's severity word). The scoring path's own KEV pull
now keys its 24 h TTL on the last *successful* pull (it re-downloaded on every call once CISA
had added nothing for a day) and waits 15 min after a failed one.

**API**

| What | Where |
|---|---|
| Per feed (`cisa_kev`, `epss`, `nvd`): `last_attempt_at`, `last_success_at`, `age_hours`, `ok`, `last_error`, `item_count`, `cached_count`, `cves_changed`, `vulns_rescored`, `duration_seconds`; plus `offline`, `interval_hours`, `next_run_at`, `job` | `GET /api/intel/status` |
| Start a refresh in the background (admin; 409 while one runs or offline); returns the job, 202 | `POST /api/intel/refresh` |
| Poll the job: `status` idle/running/complete/failed, `phase`, `trigger`, `summary` (`kev_changed`, `epss_changed`, `nvd_changed`, `cves_changed`, `vulns_rescored`) | `GET /api/intel/refresh/status` |
| `intel_refresh_interval_hours` (0-168), `nvd_cache_ttl_hours` | `GET/PUT /api/exploit-intel/settings` |

Errors are stored without URLs or keys (`HTTP 503 server error from www.cisa.gov`,
`ConnectError: cannot reach api.first.org`). A partial run (some EPSS batches failed, NVD
throttled) counts as a success with a note in `last_error`. On this sandbox the three hosts are
blocked by the proxy, so `vuln_platform` currently shows each feed's last pull as failed with
`ProxyError`; the cached seed intel is unchanged.

**Console:** Settings -> Vulnerability management -> **Threat intel feeds**
(`/configure/intel-feeds`, `frontend/src/app/pages/settings/IntelFeedsPage.tsx`, adapters
`api.intel.*` in `frontend/src/app/live/api.ts`): per-feed status, age, items, changes, errors,
"Refresh now" with step progress (polls every 2 s while running, 30 s otherwise), and the
interval. Demo mode shows sample status and simulates a refresh.

**Tests:** `backend/tests/test_intel_feeds.py` (26) - real-shaped KEV / EPSS (paged, batched) /
NVD 2.0 (v3.1, v3.0, v2, missing metrics) / CIRCL payloads through `httpx.MockTransport`;
429/5xx/connection errors keep the cache and record the error; the refresh rescores exactly the
affected open vulnerabilities (newly KEV-listed -> Critical on a 9/10 node; unaffected and
resolved ones untouched); EPSS jump / threshold crossing and new NVD CVSS trigger a rescore;
Teams announces the new KEV match; offline does nothing; schedule, API and admin check.

## Scan and inventory upload flow (preview, column mapping, progress, notifications)

Tests: `backend/tests/test_import_flow.py`.

- `POST /api/imports/preview` (multipart: `file`, `kind` auto|scan|inventory, optional `sheet`, `header_row`,
  `mapping`): reads a CSV/TSV/XLSX without importing it. Returns `format`, `sheets`, `sheet`, the detected
  1-based `header_row` (title rows above the header are skipped), `columns`, the first 5 data `rows`,
  `total_rows`, `notes` (encoding, delimiter), `kind_guess`, `mappable` (false for .nessus/.json) and, for
  both kinds, `{fields, mapping: {column: field}, guessed, problems}`. Unreadable files are 400 with a
  readable `detail` (.xls, a workbook renamed .csv, a broken .xlsx, a missing sheet).
- `POST /api/scans/upload` takes optional form fields `mapping` (JSON `{column: field}`, "" = ignore; it
  replaces header guessing entirely), `sheet`, `header_row`. CSV/XLSX are checked before the job starts:
  400 names the missing column or the unknown/duplicate mapping. Options are kept in
  `scan_import.progress.import_options` (no migration).
- Job progress (`GET /api/scans/{id}` -> `progress`): `stage` uploaded -> parsing -> inserting -> grouping ->
  lifecycle -> scoring -> done, with `rows`, `rows_total`, `percent`, `skipped_rows`. A file whose rows
  all fail ends `failed` with e.g. "None of the 3 data rows could be imported (3 skipped): row 4: no host ...".
- `POST /api/lobs/{id}/inventory/upload` takes `mapping` (`{column: target}`, targets `host_id:fqdn|ip|netbios`
  or a field key from `GET /api/inventory/target-fields`), `sheet`, `header_row`; with a mapping it is
  validated and matched at once (status `matching` -> `complete`). Without one it waits for apply-mapping
  as before.
- Saved mappings: `GET /api/imports/profiles?kind=scan|inventory`, `PUT/DELETE /api/imports/profiles/{kind}/{name}`
  (analyst/admin). `GET /api/inventory/mapping-profiles` is the inventory list.
- `GET /api/hosts` rows carry `in_inventory` (true/false; a scan-only host is false).
- `GET /api/system/notifications` adds `source: "imports"` items for the last 24 h: running imports with
  progress, "Scan X imported" ("N findings, M unique vulnerabilities, K prioritized"), failures with the
  reason, "Inventory X applied".
- Scan-only uploads were already listed by the backend; the console now attributes a group to its LOB by
  `lob` in live mode (not only through loaded assets) and uploads from the LOB workspace go to the backend.

## Gaps found by the console

<!-- Console team: add items below; the backend replies under each. -->

### Console (frontend) gaps, found while wiring live mode

Checked against my own API on port 8001 with `frontend/src/app/live/__tests__/live.check.mjs`
(39 checks, all passing). The console works around every item below; each says what it would
expect instead.

1. **Vulnerability list has no host ids.** `GET /api/vulnerabilities` rows carry `host_count`
   but not which hosts, and the score's `contributions` only come with `/{id}`. The console
   calls `GET /api/vulnerabilities/{id}` for every row after the list (566 calls, about 6 s on
   the seed). Expected: `host_ids` on list rows, or a bulk `POST /api/vulnerabilities/details
   {ids: [...]}` returning hosts, occurrences and the full `score_breakdown`.
   > **Backend:** done. List rows now carry `host_ids` (every host it was seen on) and
   > `open_host_ids` (still open), two queries per page; `GET /api/vulnerabilities?breakdown=full`
   > returns the complete `score_breakdown` (contributions, evidence) on every row. Together they
   > replace the per-row calls. Test: `test_list_rows_carry_host_ids_and_open_host_ids`.
2. **No pending exception for specific vulnerabilities.** `PUT /api/vulnerabilities/{id}/exception`
   always records an approved exception; `PUT /api/exceptions` (which takes `status: pending`)
   scopes only by CVE / plugin / name / host / node type / LOB. The console requests
   exceptions through `PUT /api/exceptions` scoped by CVE + LOB + node type, so a request can
   cover other groups with the same CVE in that LOB and node type. Expected: a
   `vulnerability_ids` (or `group_keys`) scope on `ExceptionUpsert`.
   > **Backend:** done. `PUT /api/exceptions` takes `vulnerability_ids`; they are stored as the
   > vulnerabilities' group keys (`scope.group_keys`) and cover exactly those, with any `status`
   > (`pending` is recorded but not in force until approved). Approving later with the same
   > `reference` keeps the scope. Unknown ids -> 404. Test:
   > `test_pending_exception_by_vulnerability_ids_covers_only_those_and_is_not_in_force`.
3. **No ticket delete.** There is no `DELETE /api/tickets/{id}`, so the live check leaves one
   "[console check]" ticket per run (moved to `verified`). Expected: a delete for admins, or a
   way to cancel/archive a ticket.
   > **Backend:** done. `DELETE /api/tickets/{id}` -> 204, admins only (403 for others when
   > sign-in is on); removes the ticket, its links and history, never the vulnerabilities. Tests:
   > `test_ticket_priority_override_and_delete`, `test_ticket_delete_is_admin_only`.
4. **Ticket fields the console has but the API does not:** `priority` and a partner
   `organization`. `TicketUpdate` takes status / comment / assignee / due_date / title only.
   The console shares a ticket with a partner by setting `assignee` to the organization name
   (what `/api/portal/*` keys on); priority stays in the browser. Expected: `priority` and
   `organization` on tickets.
   > **Backend:** done. `PATCH /api/tickets/{id}` takes `priority` (critical/high/medium/low,
   > else 422; logged). New `organization` on tickets (migration 0044) in `POST /api/tickets`,
   > `PATCH` (`""` or null stops sharing; logged as a `shared` event) and every ticket payload.
   > The portal shows a partner the tickets whose `organization` is theirs, plus older tickets
   > with no organization whose assignee is the organization name - so `assignee` can go back to
   > the internal owner. Test: `test_ticket_organization_shares_it_on_the_partner_portal`.
5. **Vulnerability notes and tags are read-only.** `VulnerabilityGroupUpdate` accepts
   `solution_status` and `assignee` only (extra fields 422). The console keeps notes and added
   tags in the browser in live mode. Expected: `PATCH /api/vulnerabilities/{id}` with `tags`, and
   a notes/comments endpoint.
   > **Backend:** done. `PATCH /api/vulnerabilities/{id}` `{"tags": [...]}` replaces the analyst's
   > own tags (`user_tags`; trimmed, de-duplicated, max 50, 64 chars each, else 422); `tags` =
   > system tags + analyst tags, and rescoring keeps the analyst's. Notes already existed:
   > `PATCH /api/vulnerabilities/{id}/tracking {"note": "..."}` writes a `note` event and
   > `GET .../tracking` returns `events` (`kind`, `detail`, `actor`, `created_at`; tag changes
   > included). Test: `test_patch_tags_keeps_system_tags_and_logs_the_change`.
6. **LOB has no owner, colour or Tenable repository.** `LineOfBusiness` has name / description /
   is_active / sort_order. The console keeps the rest in the browser (lost on reload in live
   mode; the colour comes from a palette). Expected: `owner_email` and `tenable_repository`
   at least.
   > **Backend:** done. `owner_email` and `tenable_repository` on `GET/POST/PATCH /api/lobs`
   > (migration 0043). Colour stays in the console. Test:
   > `test_lob_owner_email_and_tenable_repository_round_trip`.
7. **LOB delete wipes data.** `DELETE /api/lobs/{id}` hard-deletes scans, findings and
   vulnerability groups. The console's Delete deactivates instead (`PATCH is_active=false`).
   No change needed; noting the choice.
   > **Backend:** agreed - deactivating is the right default for the console.
8. **Shared database and pytest.** `backend/tests/conftest.py` runs `drop_all/create_all` on the
   same `vuln_platform` database the APIs on 8000/8001 use, so every backend test run wipes the
   seed and every account (the console's check accounts have to be recreated before each run).
   Expected: tests on their own database (e.g. `TEST_DATABASE_URL`).
   > **Backend:** checked - pytest does not touch `vuln_platform`: `tests/conftest.py` builds and
   > drops its own `vuln_platform_test` on the same server (a full run on 2026-12-13 left the
   > seed's 566 vulnerabilities and all 8 accounts in place). The wipe was more likely a seed
   > against a fresh database or an older checkout. Added anyway: `TEST_DATABASE_URL` picks
   > another test database, and the test session refuses to start if it would be the
   > application database.
9. **`POST /api/tickets/{id}/external/sync`** returns the ticket plus `sync_outcome`, whose shape
   is not typed anywhere; the console shows only the resulting `external_status`. Expected: a
   documented `sync_outcome` (`changed`, `from`, `to`).
   > **Backend:** done. `sync_outcome` stays the string `aligned` | `pushed` | `pulled` |
   > `unchanged`; new `sync_result` = `{outcome, changed, from, to, external_status}` (`from`/`to`
   > are our ticket status before/after; `changed` is true when the tracker's status was pulled
   > in). Test: `test_ticket_sync_reports_a_structured_result` (`test_servicenow.py`).
10. **Deadlines register paging:** `GET /api/remediation/deadlines` now caps `limit` at 5000; the
    console pages it. No change needed.
    > **Backend:** noted, no change.

### Console update (second pass): what the console now uses, what is still open

Checked against a fresh API on port 8001 (restarted after migration 0044) with
`frontend/src/app/live/__tests__/live.check.mjs`: 48 checks, all passing, including a
server-side render of 90 console routes in live mode, a LOB-scoped analyst account and the
demo mode with no backend. The console keeps a fallback for each item below, so it also works
against a backend without it.

- Item 1 (host ids): **used.** The console lists with `breakdown=full`, so the queue, every score
  panel (contributions + adjustments) and each vulnerability's hosts are complete from the list
  alone. Still open: the per-host occurrences (plugin, port, state - the console's "findings",
  used by Trends, the asset drawer and attack surface) only come with `GET
  /api/vulnerabilities/{id}`, so the console still fetches each detail once in the background
  (566 calls, ~11 s for the whole load on the seed; refetched only when a scan touches the
  vulnerability). `GET /api/findings` rows carry neither the host id nor the vulnerability id, so
  they cannot replace those calls. Expected: `vulnerability_group_id` and `host_id` on
  `/api/findings` rows (or `occurrences` behind a list flag). **Closed:** see "Slow live first
  load" below (bulk `POST /api/vulnerabilities/details`).
- Item 2 (exception scope): **used.** Requests send `vulnerability_ids`; the check asserts the
  stored `group_keys` and that another vulnerability sharing the CVE is not covered.
- Item 3 (ticket delete): **used** by the check's cleanup (falls back to `verified` on a 405).
- Item 4 (ticket priority / organization): **used.** Priority writes `critical/high/medium/low`;
  sharing writes `organization` ("Ericsson (OEM)" in the console is "Ericsson" on the API). The
  check asserts the shared ticket shows on the partner's `/api/portal/tickets`.
- Item 5 (tags / notes): **used.** Tags write the analyst's own tags (`PATCH .../{id}` `tags`,
  system tags kept); notes are tracking notes (`PATCH .../{id}/tracking` `note`, read back from
  the tracking events of kind `note`). Tracking notes cannot be deleted, so each check run adds
  one "Console check note" to one vulnerability.
- Item 6 (LOB owner / repository): **used** (`owner_email`, `tenable_repository`). The colour
  stays in the browser.
- Item 8 (shared database): fixed on the backend (`TEST_DATABASE_URL`). One leftover:
  `tests/test_harness.py::test_engine_is_the_test_database` asserts the name
  `vuln_platform_test`, so it fails when `TEST_DATABASE_URL` names another database (410 passed,
  1 failed that way). Expected: compare with the configured test database name.
- Item 9 (sync outcome): **used** (`sync_result`: the toast says whether the status moved and
  which way).
- New, used: `PATCH /api/hosts/{id}` from the asset drawer and the asset bulk bar (criticality,
  owner); the check asserts the rescore shows in the queue and restores the host. LOB moves, org
  units and asset tags stay in the browser (no backend field; the drawer's LOB field is read-only
  in live mode).

### Slow live first load: per-vulnerability detail calls replaced by a bulk endpoint

The open part of item 1 above is closed. The console's first load spent most of its time fetching
`GET /api/vulnerabilities/{id}` once per vulnerability for the per-host occurrences (566 calls on
the seed), because `/api/findings` rows name neither the host nor the vulnerability.

- **Backend:** new `POST /api/vulnerabilities/details` with `{"ids": [...], "plugin_output": false}`
  (at most 500 ids, else 422). Each item is exactly what `GET /{id}` returns (hosts, occurrences,
  scanner text, full `score_breakdown`, last notification), in request order; unknown ids and ids
  outside the caller's LOB scope are left out. `plugin_output` (up to 4 KB per occurrence) is
  omitted unless asked for; `GET /{id}` still returns it. Both routes now share one batched
  builder (`_build_details`), so the query count is fixed for any number of ids. Test:
  `test_bulk_details_match_the_detail_endpoint_with_a_fixed_query_count` (same payload as
  `GET /{id}`, constant queries for 2 vs 12 ids, two hosts sharing an IP stay two hosts, 422 over
  500 ids, LOB scope).
- **Console:** `loadDetails` (and `refreshVulns` after a write) calls the bulk route in chunks of
  250 ids, in parallel; on a 404/405 (older backend) it falls back to the per-row calls.
- Measured on the seed (566 vulnerabilities, 1,041 occurrences, API on one local worker): the
  details step went from 8.7 s (566 calls, 8 at a time) to 0.5 s (3 calls, 3.4 MB); the whole
  `loadAll` is 2.2 s and 29 requests, with every vulnerability's hosts and findings loaded.

### Threat-intel feeds incremental + integrations audit (intel engineer)

Full list of integrations, schedules, credentials and tests: `docs/integrations-checklist.md`.

Owned files changed: `app/prioritization/{feed_http (new),feed_status,kev_client,epss_client,
nvd_client,circl_client,exploit_intel,intel_refresh}.py`, `app/ingestion/importers/**` (new:
Qualys, Rapid7, Tenable.io, generic CSV/JSON, shared intake), `app/api/routes/{intel,scanner_imports
(new),exceptions}.py`, `app/remediation/{exceptions,external_tickets,jira_sync,jira_client}.py`,
`app/integrations/servicenow.py`, `app/notifications/email_sender.py`, `app/auth.py` +
`routes/auth_routes.py` (LDAP), migration `0046_intel_incremental` (new tables `epss_history`,
`intel_miss`, `scanner_kb_entry`; columns on KEV / enrichment / feed status).

Small hooks in shared files (kept minimal, clearly marked):
- `app/main.py`: `include_router(scanner_imports.router)` (3 lines).
- `app/api/routes/scans.py`: upload adds one background task, `_new_cve_intel()`, after
  `run_ingestion`; it calls `importers.intake.after_ingestion` (new CVEs get EPSS/KEV/exploit/NVD
  intel and only affected groups are rescored). No change to the pipeline itself.
- `app/remediation/scheduler.py`: integrations steps `importers` (scanner API pulls when due) and
  `new_cves` added; `tests/test_remediation_scheduler.py` expects them.
- `app/ingestion/crowdstrike_spotlight.py`: incremental mode (changed hosts since the watermark,
  full read every 7 days). Not in the scale engineer's list, but it is ingestion: please keep
  `changed_aids` / `iter_open_for_hosts` if you touch it.
- Migration chain: `0045 -> 0046 (intel) -> 0047 (scale)`.

Importers feed the pipeline only through `run_ingestion(scan_id, path, session_factory)`: complete
API results as `.nessus` (`nessus_xml`, so closure works), partial files as Tenable-style CSV
(`tenable_csv`). Scanner host ids are host properties, never identity tags; assets are matched by
LOB + device identity as before.

Test status when this was written: the default command (`pytest -q` on `vuln_platform_test`)
passes on the live tree, 495 tests. With another `TEST_DATABASE_URL` only the known
`test_harness.py::test_engine_is_the_test_database` name check fails. The same holds on a clean
`HEAD` copy with only these files applied.

### Cases split into vendor tickets, daily intel inbox, targeted Tenable scans (0050)

* No case is generated per product any more (console demo data included); cases are manual.
* `GET/PUT /api/cases/ownership-rules`, `GET/POST /api/cases/{id}/split-tickets`,
  `GET /api/cases/by-vendor`; case detail `ticket_items` carry `party`, `organization`, `lob`,
  `due_date`, `overdue`, `fixed` / `total`; case detail also has `scans`.
* Hosts: `oem`, `support_org` (PATCH-able, inventory-mapped) and `responsible_party`.
* `GET /api/intel/new` (inbox), `GET/PUT /api/scans/targeted/settings`,
  `POST/GET /api/scans/targeted`, `GET /api/scans/targeted/{id}`.
* Advisory sources default to every 24 h (OSV, GHSA, RSS were shorter).
* Tests: `tests/test_vendor_tickets.py`, `tests/test_targeted_scans.py`.
* Details in `integrations-checklist.md`, "Remediation cases".
* Fix: creating a case from vulnerabilities plus their CVE to watch (what "New this week" sends)
  linked the same group twice (unique violation); `add_vulnerabilities` now de-duplicates and
  flushes. Test: `test_cases.py::test_create_from_vulnerabilities_and_their_cve_does_not_link_twice`.
* Console: `/remediation/vendors` (vendor buckets, `GET /api/cases/by-vendor`),
  `/vulnerabilities/new` ("New this week", `GET /api/intel/new`, Create case / Run Tenable scan),
  targeted-scan settings card on the Tenable.io / Tenable.sc integration Settings tab
  (`/api/scans/targeted/settings`), advisory source schedule on `/configure/intel-feeds`
  (`GET /api/advisories/sources`), "Run Tenable scan" on cases, vulnerabilities and advisories.
* vuln_platform at 0050 with ownership rules (OEM Ericsson / Nokia, node type Workstation ->
  Accenture) and CASE-0002..0004 (OpenSSH, Log4Shell, glibc) split into vendor + internal tickets.

## Template-driven import mapping (migration 0051)

* Inventory maps 7 template fields only: `ip`, `domain_name`, `node_type`, `node_name`, `oem`,
  `msp`, `os_version`. Other sheet columns are not imported. At least one of IP / Domain name /
  Node name must be mapped (400 otherwise).
* `POST /api/imports/preview` (inventory) adds `template`, `template_mapping`, `template_guessed`,
  `template_problems`, `profile`; scan preview adds `scan.profile` (saved profile auto-applied
  when its columns are all in the file).
* `POST /api/inventory/uploads` and `/api/imports` take form field `fields` (JSON
  `{field: column}`); stored as `column_mapping = {"fields": {...}, sheet, header_row}`.
  `apply-mapping` accepts `{"fields": {...}}`. Old `mapping` / `host_id_column` shape still works.
* Identity: node name, then domain (fqdn), IP only when exactly one LOB asset has it and its
  names don't contradict the row. Never unified by IP alone.
* Migration 0051 adds `host_asset.software_version` (OS / software version), exposed on host
  summary/detail and PATCH. msp -> `support_org`, oem -> `oem`. vuln_platform is at 0051.
* Tests: `tests/test_import_flow.py` (6 template tests).

## Reliable, visible and faster imports (migration 0052)

* Migration 0052: `inventory_import.progress` (JSONB), `started_at`, `finished_at`,
  `heartbeat_at`; index on `inventory_record.matched_host_asset_id`. vuln_platform is at 0052.
* Inventory jobs now run under the same per-LOB job lock as scans (`ingest:<lob_id>`). Status
  `queued` while another scan / inventory of the LOB runs, then `matching`, then `complete` /
  `failed`. Before, a scan and an inventory uploaded together each created their own asset for the
  same machine (duplicates) and the scan's vulnerabilities never got node types.
* Inventory `progress`: `{stage: pending|queued|reading|matching|regrouping|scoring|done|failed,
  percent, rows, rows_total, scored, to_score, stage_seconds, regrouped, rescored,
  hosts_changed, interrupted}`. Only vulnerabilities of scanned hosts whose facts changed are
  regrouped / rescored; re-applying an unchanged inventory rescored nothing.
* `GET /api/inventory/{id}?sample=false` skips re-reading the file (use it to poll; the default
  still returns `sample_rows`). `POST /api/inventory/{id}/resume` applies it again with its
  stored mapping (409 while running or without a mapping, 410 when the file is gone).
* `GET /api/imports/jobs?since_hours=24&limit=50` - scans and inventories of every visible LOB:
  running ones whatever their age plus those ended in the window. Each item: `kind, id, lob_id,
  lob_name, filename, status, stage, percent, active, rows, rows_total, findings, hosts, unique,
  prioritized, scored, to_score, matched, unmatched, error_message, uploaded_at, started_at,
  finished_at, progress`. The console reads it at start to pick imports up after a reload.
* Restart (`mark_interrupted`): a job is dead when its LOB's advisory lock is free (or, without
  that probe, its heartbeat is >30 s old). Scans -> `interrupted` ("...Resume it to continue");
  a scan left in its scoring stage -> stage `done` with a note (vulnerabilities stay listed);
  inventories -> `failed` with "Interrupted by a restart before it finished; nothing of it was
  applied. Resume it to apply the file again."
* Speed (5k-row inventory / 30k-finding scan, fresh DB): inventory after scan 66.7 s -> 12.9 s,
  scan 10.0 s -> 9.4 s; inventory first 49.9 s -> 2.1 s. Bulk host / record inserts, ORM bulk
  score updates, `= ANY(array)` instead of huge IN lists, NOT EXISTS orphan prune, the file parsed
  once (upload hands its rows to the job), uploads parsed off the event loop.
* Tests: `tests/test_import_jobs.py` (inventory then scan, scan then inventory + re-apply, both at
  once, restart + resume).

## Large imports, every inventory column, every asset, the full Tenable export (migration 0053)

* Migration 0053: `host_asset.inventory_attributes` (JSONB, default `{}`) holds every inventory
  column that is not a template field, under the file's own header; `host_asset.inventory_import_id`
  (indexed) is the upload that last wrote it. Deleting / reverting that inventory clears both.
* **Staged upload (file sent once).** `POST /api/imports/uploads?filename=&kind=scan|inventory&sheet=&header_row=`
  takes the raw body (`application/octet-stream`) or a multipart `file`, streams it to
  `{upload_dir}/staged/<32 hex>` and answers `{upload_id, filename, size, format, receive_seconds,
  preview, preview_error}`. `POST /api/imports/preview` takes `upload_id` in place of `file` (404
  when gone); `POST /api/scans/upload` and `POST /api/inventory/upload` take the form field
  `upload_id` in place of `file`. `DELETE /api/imports/uploads/{id}` drops one; files older than
  24 h are removed at startup. Before, the console sent the file twice (preview, then import) and
  both requests parsed the whole workbook.
* **xlsx reader.** `ingestion/xlsx_fast.py` streams the sheet XML itself (shared strings, date
  styles, row count from `<dimension>`); openpyxl stays the fallback. openpyxl's read-only
  `max_row` scanned the whole sheet when the file has no dimension tag, so a preview of a
  20 MB workbook took ~21 s. The inventory job writes hosts and records with COPY.
* **Hosts API (every asset, server-side).** `GET /api/hosts` adds `has_vulns=yes|no`,
  `in_inventory=yes|no`, `sort=risk|name|host|ip|node_type|lob|owner|oem|support_org|software_version|criticality|last_scanned|scan_count|vulns|attr:<header>`,
  `dir=asc|desc`, `attributes=false` (omit `inventory_attributes`), and `cf={"attr.<header>": {...}}`
  filters an inventory column. Rows carry `in_inventory`, `end_of_life`, `inventory_attributes`.
  `GET /api/hosts/counts?lob=` -> `{total, scanned, not_scanned, in_inventory, not_in_inventory,
  with_vulns, without_vulns, by_lob}`; `GET /api/hosts/attribute-columns?lob=` -> `[{key, count}]`;
  the detail adds `inventory_source: {import_id, filename, uploaded_at}`. The console lists assets
  from these (50 a page) instead of loading them into the browser, where a 20,000-asset cap
  hid the rest of an 80,000-asset inventory; it still loads every asset with vulnerabilities.
* **Tenable.sc export: all 45 headers auto-map.** New canonical fields: `repository`,
  `stig_severity`, `exploit_frameworks`, `bid`, `cross_references`, `security_eol_date`,
  `plugin_publication_date`, `plugin_modification_date`, `check_type`, `plugin_version`,
  `recast_risk_comment`, `accept_risk_comment`, `agent_id`, `host_id` (Host ID). `source_columns`
  now holds only headers no field maps (mapped values are no longer stored twice). Findings
  (`GET /api/findings`) and the vulnerability detail (`details.*`, occurrences' `repository`,
  `accept_risk_comment`, `recast_risk_comment`, `plugin_output`) return them.
* **Identity.** Host ID -> `scanner_uuid` (estate-wide); Agent ID -> new `agent` identifier, matched
  right after it; then DNS name, NetBIOS name, MAC; IP stays a hint within the LOB with the
  contradiction check. MAC and the Tenable.sc repository are kept on the host (`identifiers`;
  repository is never used to match).
* **Scoring (weights unchanged: threat 40 / node criticality 40 / blast radius 20).** The scanner's
  columns only feed the *public* rating used when CrowdStrike has no ExPRT rating:
  `Exploit Frameworks` (Metasploit, Core Impact, CANVAS, D2 Elliot, ExploitHub) = weaponized
  exploit (evidence `scanner_framework`); `Exploit?` = Yes or Exploit Ease "Exploits are
  available" = PoC-level (`scanner_exploit`); `Vulnerability Priority Rating` >= 9.0 -> at least
  HIGH, >= 7.0 -> at least MEDIUM (highest VPR across the group's findings). CVSS v3 is preferred
  over v2 as before. Tags: `exploit_framework`, `end_of_life` (Security End of Life Date passed),
  `scanner_risk_accepted` (Accept / Recast Risk Comment: surfaced, never dropped). The breakdown
  gains `scanner: {vpr_score, exploit_reported, exploit_frameworks, risk_accepted,
  security_eol_date, end_of_life}`; hosts carrying an EOL vulnerability return `end_of_life`.
* **Timings** (scratch DB, 80,000-row inventory xlsx, 150,000-finding / 7,500-host Tenable export,
  inventory first): inventory preview 21.2 s -> 0.5 s, upload request 21.7 s -> 0.7 s, total 70.5 s
  -> 15.6 s; scan CSV 63.9 s -> 61.1 s total (setup + insert 19 s, grouping 13 s, scoring 10 s);
  scan xlsx 243 s -> 81 s (preview 70.5 s -> 1.4 s, parse 78 s -> 24 s). Every one of the 7,500
  scanned hosts matched (in_inventory 80,000, not_in_inventory 500 = the scan-only hosts). Assets
  page: first page 0.5 s, any page 0.03-0.1 s, counts 0.3 s (before: 20,000 assets loaded in
  1.6 s, the rest never shown).
* Tests: `tests/test_scale_imports.py`.
