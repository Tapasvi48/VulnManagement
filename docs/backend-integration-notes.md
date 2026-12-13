# Backend integration notes (console redesign)

Owner: backend engineer. The console team appends to **Gaps found by the console** at the end;
each gap gets a reply under it.

> **Restart your API process after pulling backend changes.** The scoring model changed
> (threat gate, bucket placement, exposure / EDR / SLA adjustments). A long-running
> `uvicorn` started before the change keeps scoring with the old code, and a "Reprioritize"
> run through it rewrites every score with the old numbers. Re-run
> `POST /api/vulnerabilities/reprioritize` once after restarting.

## Running it

```bash
cd backend
export DATABASE_URL="postgresql+psycopg://vuln:vuln@127.0.0.1:5432/vuln_platform"
alembic upgrade head                      # head is 0042
export PUBLIC_INTEL_OFFLINE=1             # no NVD/EPSS/KEV/CIRCL calls - cached intel only
DEMO_ADMIN_PASSWORD='choose-one' python scripts/seed_demo.py
uvicorn app.main:app --port 8000
```

`scripts/seed_demo.py` is idempotent (second run ~15 s, changes nothing but intel freshness
and scores). Without `DEMO_ADMIN_PASSWORD` it generates a password and prints it **once**.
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
  (SOD-2026-0142, SOD-2026-0157), contacts, 4 tickets (TKT-0001..0004).

Result: 566 vulnerabilities (517 open), ~276 prioritized, 248 KEV/exploited, 3 excepted.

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
   bucket's band (raised -> lowest quarter, lowered -> highest quarter), so it never outranks
   one that earned the bucket; the unmoved number is kept as `score_breakdown.weighted_score`.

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

### LOB scope (row-level)

A non-admin user with `lob_scope` (e.g. analyst@telecomsec.local) now sees only those LOBs on
every route - lists, counts, exports, dashboards, analytics, hosts, tickets, scans, `/api/lobs`;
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
2. **No pending exception for specific vulnerabilities.** `PUT /api/vulnerabilities/{id}/exception`
   always records an approved exception; `PUT /api/exceptions` (which takes `status: pending`)
   scopes only by CVE / plugin / name / host / node type / LOB. The console requests
   exceptions through `PUT /api/exceptions` scoped by CVE + LOB + node type, so a request can
   cover other groups with the same CVE in that LOB and node type. Expected: a
   `vulnerability_ids` (or `group_keys`) scope on `ExceptionUpsert`.
3. **No ticket delete.** There is no `DELETE /api/tickets/{id}`, so the live check leaves one
   "[console check]" ticket per run (moved to `verified`). Expected: a delete for admins, or a
   way to cancel/archive a ticket.
4. **Ticket fields the console has but the API does not:** `priority` and a partner
   `organization`. `TicketUpdate` takes status / comment / assignee / due_date / title only.
   The console shares a ticket with a partner by setting `assignee` to the organization name
   (what `/api/portal/*` keys on); priority stays in the browser. Expected: `priority` and
   `organization` on tickets.
5. **Vulnerability notes and tags are read-only.** `VulnerabilityGroupUpdate` accepts
   `solution_status` and `assignee` only (extra fields 422). The console keeps notes and added
   tags in the browser in live mode. Expected: `PATCH /api/vulnerabilities/{id}` with `tags`, and
   a notes/comments endpoint.
6. **LOB has no owner, colour or Tenable repository.** `LineOfBusiness` has name / description /
   is_active / sort_order. The console keeps the rest in the browser (lost on reload in live
   mode; the colour comes from a palette). Expected: `owner_email` and `tenable_repository`
   at least.
7. **LOB delete wipes data.** `DELETE /api/lobs/{id}` hard-deletes scans, findings and
   vulnerability groups. The console's Delete deactivates instead (`PATCH is_active=false`).
   No change needed; noting the choice.
8. **Shared database and pytest.** `backend/tests/conftest.py` runs `drop_all/create_all` on the
   same `vuln_platform` database the APIs on 8000/8001 use, so every backend test run wipes the
   seed and every account (the console's check accounts have to be recreated before each run).
   Expected: tests on their own database (e.g. `TEST_DATABASE_URL`).
9. **`POST /api/tickets/{id}/external/sync`** returns the ticket plus `sync_outcome`, whose shape
   is not typed anywhere; the console shows only the resulting `external_status`. Expected: a
   documented `sync_outcome` (`changed`, `from`, `to`).
10. **Deadlines register paging:** `GET /api/remediation/deadlines` now caps `limit` at 5000; the
    console pages it. No change needed.
