# Integrations checklist (vulnerability management and prioritisation)

One line of truth per integration: what it does, when it runs, whether it reads only what
changed, how it is tested, and exactly what to create on the other side. Details of Jira,
ServiceNow tickets, CrowdStrike and Teams are in `docs/integrations.md`.

Common rules

* Secrets are write-only: sent on `PUT`, never returned (`GET` shows `configured` and the last
  four characters), never logged, never in an error message. Env variables are only defaults;
  the console settings (table `app_setting`) win.
* Outbound URLs must be `https://` with no user name/password in them (`app/net_guard.py`).
* `PUBLIC_INTEL_OFFLINE=1` turns every public-feed call off (air-gapped mode): feeds report
  `skipped`, scoring uses what is stored, uploads still work.
* All feed HTTP goes through `app/prioritization/feed_http.py`: 3 retries with exponential
  backoff on 5xx and network errors, `429`/`503` wait for `Retry-After` (or Qualys
  `X-RateLimit-ToWait-Sec`, capped), a sliding-window rate limiter, conditional GET
  (`ETag` / `If-Modified-Since`).
* Scheduled work: intel refresh every `intel_refresh_interval_hours` (default 24, 0 = off);
  integrations loop every 5 minutes, each integration then applies its own interval
  (`app/remediation/scheduler.py`). Off when `DISABLE_BACKGROUND_JOBS=1`. A failed scheduled
  sync is announced to Teams when Teams is enabled.
* Per-feed status (last success, last error, item count, watermark, timing, rescored count):
  `GET /api/intel/status`; run now: `POST /api/intel/refresh`.
* Tests never touch the network: httpx `MockTransport`, monkeypatched `httpx.request`,
  `smtplib` and `ldap3` fakes.

## Threat intelligence feeds (prioritisation)

| Feed | What it gives | Schedule | Incremental | Tested | Credentials |
|---|---|---|---|---|---|
| **NVD CVE API 2.0** (`nvd_client.py`) | CVSS v3.1/v4, CWE, description, rejected status | Intel refresh (daily) | Yes. Change feed `lastModStartDate/lastModEndDate` from a stored watermark, windows of at most 120 days, 2,000 per page, watermark moves only after a full successful pass. First run, or ≥1,000 tracked CVEs without data: resumable whole-catalogue backfill that stores only our CVEs; fewer: per-CVE lookups. Rejected CVEs are flagged. Rate limit 5 req/30 s keyless, 50/30 s with key. | `test_intel_incremental.py` (windows, paging, rejected, throttle, failure keeps watermark, catalogue resume) | **NVD API key** (optional, strongly advised): request at nvd.nist.gov/developers/request-an-api-key; sent as the `apiKey` header. Setting `nvd_api_key` (Exploit intel settings) / env `NVD_API_KEY`. |
| **CISA KEV** (`kev_client.py`) | Known exploited, dateAdded, dueDate, ransomware use | Intel refresh | Yes. Conditional GET (`304` = no work); diff by CVE, only added/changed/removed entries are written and only affected groups rescored. | `test_intel_incremental.py`, `test_intel_feeds.py` | None |
| **FIRST EPSS** (`epss_client.py`) | Probability + percentile, daily history (`epss_history`) | Intel refresh | Yes. Daily bulk CSV (`epss_scores-YYYY-MM-DD.csv.gz`, conditional); only changed scores written and rescored; per-CVE API (100 per call) for brand-new CVEs; CVEs EPSS does not know are remembered (`intel_miss`) and retried later, not every run. `GET /api/intel/epss/{cve}/history`. | `test_intel_incremental.py` | None |
| **CIRCL CVE search** (`circl_client.py`) | Fallback CVSS/CWE when NVD has none | Intel refresh, CVEs without data only | Yes (misses cached) | `test_circl_client.py` | None |
| **Exploit references**: Exploit-DB CSV, Metasploit modules, nuclei templates, PoC-in-GitHub, trickest/cve, Sploitus (`exploit_intel.py`) | Public exploit / PoC / weaponised flags | Intel refresh | Yes. Bulk sources by conditional GET; only CVEs whose sources changed are written/rescored; per-CVE lookups cached (`exploit_ref_cache_ttl_hours`, PoC cache 7 days). | `test_intel_incremental.py`, `test_intel_feeds.py` | None (optional GitHub token not required) |
| **VulnCheck KEV** (`exploit_intel.py`) | Exploited-in-the-wild beyond CISA KEV, with references | Intel refresh | Yes. Full backup (`/v3/backup/vulncheck-kev`) every `vulncheck_full_sync_days` (7), in between the index API filtered by `lastModStartDate`. | `test_intel_incremental.py` | **VulnCheck API token** (free community tier works): vulncheck.com → account → API tokens; sent as `Authorization: Bearer`. Setting `vulncheck_api_key`. |
| **GreyNoise** (`exploit_intel.py`) | Active internet scanning/exploitation per CVE | On demand per CVE, cached 12 h | Cached | `test_intel_feeds.py` | **GreyNoise API key** (`key` header). Setting `greynoise_api_key`. |
| **AttackerKB** (`exploit_intel.py`) | Rapid7 community exploitability assessment | Per CVE, cached 7 days | Cached | `test_intel_feeds.py` | **AttackerKB API key** (`Authorization: Bearer`). Setting `attackerkb_api_key`. |
| **CrowdStrike Falcon intelligence / ExPRT** (`crowdstrike_client.py`) | ExPRT rating, exploit status, actors (telecom actor boost) | Intel refresh + `POST /api/crowdstrike/sync` | Per-CVE knowledge base, only CVEs we hold | `test_crowdstrike*.py` | Same API client as Spotlight below. |

**New CVEs from a scan get intel at once.** After every ingestion (upload, Tenable.sc/io,
Qualys, Rapid7, Spotlight, generic) `intake.after_ingestion` runs `enrich_new_cves`: EPSS
per-CVE API, KEV/VulnCheck/exploit references from the stored bulk data, NVD per-CVE, then
rescoring of only the affected groups. Also `POST /api/intel/new-cves` and a scheduler step.

**Stragglers and status.** The intel loop (every 10 minutes) also runs the new-CVE pass for
whatever is still without intel after a failed pass, an NVD budget cut or a pass the lock
skipped (`intel_refresh.pick_up_stragglers`). `GET /api/intel/new-cves/status` gives the open
CVEs still without intel (pending), the last pass (time, `ok` / `partial` / `failed`, error)
and whether one runs now; the console shows it as "Sync new vulnerabilities" on Settings →
Threat intel feeds, with a button for `POST /api/intel/new-cves`.

## Vendor advisories (`app/advisories`, `/api/advisories`)

Stored as `advisory` (unique on source + source id: vendor, title, summary, vendor severity,
CVSS, published / updated, URL, CVEs, products with affected ranges and fixed versions,
fix / workaround text, "vendor says exploited", raw hash), linked to vulnerabilities in
`advisory_vulnerability` by **CVE** and by **normalised vendor:product** of the scanned
software (CPE vendor / product, inventory product fields) when the version is affected or
unknown. Never by IP. An unchanged record (same hash) is not rewritten.

| Source | What | Incremental | Tested | Credentials |
|---|---|---|---|---|
| **CSAF 2.0 providers / aggregators** (`sources/csaf.py`) | OEM PSIRT advisories. Seeded: Cisco, Siemens ProductCERT, Red Hat; Nokia, Ericsson, Huawei, Juniper slots (add the provider-metadata.json URL to enable) | `provider-metadata.json`, `changes.csv` and ROLIE feeds by conditional GET; only documents changed after the distribution's watermark are downloaded; `max_documents` per run, the watermark moves to the last one read. Nothing outside the provider's configured https base URLs is fetched (links, ROLIE entries and redirects included). | `test_advisories.py` | None |
| **OSV.dev** (`sources/osv.py`) | Open-source packages (Packagist / PHP, npm, PyPI, Maven, Debian ...) | `querybatch` for estate packages (product map, e.g. php → Debian php8.2, log4j → Maven log4j-core, + configured packages) returns ids + modified times; a record is downloaded only when new or modified. Per-ecosystem `modified_id.csv` by conditional GET from a watermark. | `test_advisories.py` | None |
| **GitHub Security Advisories** (`sources/ghsa.py`) | Reviewed GHSA for every ecosystem | `updated>=` watermark, sorted ascending, `Link: next` followed only inside api.github.com | `test_advisories.py` | Optional **GitHub token** (no scopes needed; raises the rate limit). Write-only setting `github_token` on `/api/advisories/settings`, or env `GITHUB_ADVISORY_TOKEN`. |
| **Microsoft MSRC CVRF v3** (`sources/msrc.py`) | One advisory per CVE: severity, `Exploited:Yes`, KB and fixed build per product | Month list by conditional GET; a month is downloaded only when its `CurrentReleaseDate` changed; the first run reads the last `initial_months` (3) | `test_advisories.py` | None |
| **PSIRT RSS / Atom** (`sources/rss.py`) | Any vendor feed (title, link, date, CVE ids from the text) | Conditional GET per feed + per-feed date watermark; parsed with defusedxml | `test_advisories.py` | None. Feeds list in the settings. |

Each source has enable / disable and `interval_hours` (`PUT /api/advisories/settings`), a
status row (`adv_<source>` in `intel_feed_status`, `GET /api/advisories/sources`), runs in the
intel loop when due, and on demand: `POST /api/advisories/sync` (all) or
`/api/advisories/sync/{source}`. `GET /api/advisories` lists with filters (vendor, product,
cve, severity, source, matched yes/no, exploited, since, search) and keyset paging;
`GET /api/advisories/{id}` gives products, fixed versions, matched vulnerabilities and cases.
`PUBLIC_INTEL_OFFLINE=1`: no source runs.

**Effect on prioritisation** (the risk formula and its weights do not change):

* Fix information: a vulnerability's detail carries `vendor_advisories` and
  `score_breakdown.vendor_fix` (fixed versions, fix / workaround available) - shown next to
  the score, not part of it.
* "Vendor says exploited" goes into the existing **active exploitation** evidence tier, only
  when the advisory explicitly states exploitation (CSAF `exploit_status` threat or a
  statement such as "aware of active exploitation", MSRC `Exploited:Yes`); "not aware of any
  exploitation" never counts. Confirmed source `vendor_advisory_exploited`. CVEs newly marked
  this way are rescored.
* New CVEs in advisories for products in the estate go through the new-CVE enrichment
  (EPSS / NVD / KEV) at once, so they are scored the moment a scan finds them.

## Remediation cases (`/api/cases`)

How a case is created:

* Cases are made by people, never generated one per product. A case is one problem (for
  example a PHP CVE across the estate).
* **Manual**, `POST /api/cases`, from (a) selected vulnerabilities (the vulnerability list's
  bulk bar), (b) CVE ids + product / vendor / LOB for a CVE no scan has found yet (e.g. a new
  PHP CVE): the CVEs go on the case's **watch list**, or (c) an advisory (its CVEs, product and
  the vulnerabilities it is already linked to).
* After every ingestion, open cases watching a CVE link the vulnerabilities that now carry it
  on the case's product and LOB (by CVE and product, never IP), with a case event.

A case (`CASE-0001`) has status open / in progress / awaiting verification / resolved /
closed (closing needs a reason), priority, LOB, owner, due date (default from the SLA policy),
vulnerabilities, tickets (`POST /api/cases/{id}/tickets` reuses the ticket workflow),
advisories and an event history. LOB scope works like tickets.

**Vendor tickets.** A case holds many tickets: one per responsible party (OEM / MSP) for the
nodes it maintains, plus an internal ticket (assigned to the LOB owner) for nodes with no
vendor; one ticket per party **per LOB**, so LOB segregation holds.

* Responsible party per asset: `host_asset.oem` / `host_asset.support_org`, filled by the
  inventory mapping (target fields `oem` / `hardware_make_oem`, `support_org` / `msp`;
  `GET /api/inventory/target-fields`), shown in the host APIs (`oem`, `support_org`,
  `responsible_party`). Order: `support_org`, then the ownership rules
  (`GET/PUT /api/cases/ownership-rules`: field `oem` (contains), `node_type` or `lob` (equal),
  case-insensitive, optional per-rule LOB), else internal.
* `GET /api/cases/{id}/split-tickets` previews (party, LOB, assets, vulnerabilities, pairs,
  create / add / none); `POST` creates the tickets (`organization` = the party, so the partner
  portal shows them to that vendor only) limited to their exact vulnerability x host pairs
  (`ticket_host`). Re-running is idempotent: only new pairs are added, to the party's open
  ticket. Optional `external_system` pushes each new ticket.
* A split ticket counts, verifies and reopens on its own pairs only; the portal lists only the
  vendor's nodes.
* Case status rolls up from its tickets: all done and verified -> resolved; all done ->
  awaiting verification; any reopened -> in progress. Closed cases are left alone.
* Vendor buckets: `GET /api/cases/by-vendor` (every case in which a party holds a ticket, with
  open / overdue counts and fixed X / Y per ticket; `include_internal`, `include_closed`).

**Targeted Tenable scan** (`app/ingestion/tenable_scan.py`, `/api/scans/targeted`): off by
default (`PUT /api/scans/targeted/settings`: `enabled`, `default_source`, `max_targets`, and
per LOB a Tenable.io scan id, a Tenable.sc scan id, or a Tenable.sc policy + repository id).
`POST /api/scans/targeted` (vulnerability, case, advisory or CVE ids + product, LOB) targets
the hosts with the CVE open; with none, the LOB's hosts running the product; with none either,
422 and nothing is sent. Tenable.io: `POST /scans/{id}/launch {"alt_targets": [...]}`.
Tenable.sc: the configured scan's `ipList` is set and it is launched, or an on-demand policy
scan is created with `ipList`. Each launch is a `targeted_scan` row (`GET /api/scans/targeted`,
`/{id}`) and an event on the vulnerability and the case. `PUBLIC_INTEL_OFFLINE=1`: recorded as
`not_sent`, nothing is sent. Tested with httpx MockTransport (`test_targeted_scans.py`).

**New this week** (`GET /api/intel/new?days=7`, cached, keyset `after`): CVEs that NVD
published, CISA added to KEV, an advisory announced, or a scan first found in the window,
kept only when the estate has them (scan) or runs the product (vendor:product, never IP). Each
item: sources, severity / CVSS / EPSS / KEV, affected hosts by LOB, its case and last targeted
scan. Filters: source, lob, confirmed, kev, severity, has_case, search. Advisory sources and the
intel refresh run daily (24 h) by default; `sync` in the answer gives the schedule.

Migration `0050_vendor_tickets_targeted_scans`: `host_asset.oem` / `support_org`,
`ticket_host`, `remediation_case_ticket.party`, `cve_enrichment.nvd_published`,
`targeted_scan`.

**Timing, 50,000 open CVEs, all feeds mocked** (`scripts/bench_intel_feeds.py`, own throwaway
DB, rate-limit sleeps not counted):

| Run | KEV | EPSS | NVD | Exploit refs | Total |
|---|---|---|---|---|---|
| First run | 0.13 s | 6.8 s (300k-row bulk) | 9.2 s (125-page catalogue backfill) | 3.9 s | ~20 s |
| Daily | 0.01 s (304) | 3.3 s (1,769 rescored) | 2.1 s (1-day change feed, 1,000 rescored) | 0.37 s (304) | ~5.8 s |

NVD catch-up of 120 days (60k records, 30 pages): 3.7 s. Enriching 500 new CVEs: 2.2 s.
NVD's own rate limit adds wall-clock time on a first run: ≥45 s with an API key, ≥12 min
without, which is why the key is advised.

## Finding sources (ingestion)

All pulled results go through the public entry point `app.ingestion.pipeline.run_ingestion`
(as `.nessus` for complete results, Tenable-style CSV for partial ones), so asset identity
(LOB + device identity, never IP alone), closure, scoring and deadlines are the same as for
an upload. Scanner host ids are kept as non-identity host properties.

| Source | What | Schedule | Incremental | Tested | Credentials |
|---|---|---|---|---|---|
| **Nessus / Tenable files** | `.nessus` (complete scan) and Tenable CSV uploads | On upload (`POST /api/scans/upload`) | n/a | existing scan tests | None |
| **Tenable.sc** (`app/ingestion/tenable_sc.py`) | Finished scan results, downloaded as `.nessus` | Integrations loop, own interval | Yes: only completed results within `lookback_days` not yet imported (`external_ref tsc:<id>`) | `test_exceptions_and_tenable.py` | **Access key + secret key** of an API-key-enabled user with read access to the repositories (Tenable.sc 5.13+; header `x-apikey`). `/api/tenable-sc/settings`. |
| **Tenable.io / Tenable Vulnerability Management** (`importers/tenable_io.py`) | Completed scan histories exported as `.nessus` | Every `interval_hours` (6) | Yes: `/scans?last_modification_date=` watermark, each history imported once (`tio:<scan>:<history>`) | `test_scanner_imports.py` | **Access key + secret key** (Settings → My account → API keys) of a user with **Can View** on the scans (Scan Operator role or higher); header `X-ApiKeys`. `/api/scanner-imports/tenable_io/settings`. |
| **Qualys VMDR** (`importers/qualys.py`) | Host List Detection API v2 (`/api/2.0/fo/asset/host/vm/detection/`), KnowledgeBase for titles/CVEs (cached 30 days) | Every `interval_hours` (6) | Yes: `vm_scan_since` = last watermark − 10 min, truncation URL followed (same host only); 409/429 back off | `test_scanner_imports.py` | **API user name + password** (Basic auth + `X-Requested-With`), user with **API access** enabled, **VM** module and scope over the asset groups; KnowledgeBase read. Platform API URL (e.g. `https://qualysapi.qualys.eu`). Files: detection XML, scan XML, CSV via upload. |
| **Rapid7 InsightVM** (`importers/rapid7.py`) | Console API v3: sites → assets scanned since watermark → vulnerabilities (definitions cached) | Every `interval_hours` (6) | Yes: `assets/search` on `last-scan-date` per site | `test_scanner_imports.py` | **Console user name + password** (Basic) with **View Site Asset Data** on the sites; console URL `https://<console>:3780`. Files: XML Export 2.0 and CSV via upload. |
| **Generic CSV / JSON** (`importers/generic.py`) | Any export with a saved column mapping (host, IP, title, severity, CVE, port, ...) | Upload | n/a | `test_scanner_imports.py` | None. Preview + mapping profiles at `/api/scanner-imports/generic/*`. |
| **CrowdStrike Falcon Spotlight** (`app/ingestion/crowdstrike_spotlight.py`) | Open detections per host + sensor coverage | Every `interval_hours` (6) | Yes (new): hosts changed since the watermark (`updated_timestamp`, 1 h overlap) are re-read; full read every `full_sync_days` (7) or when no watermark | `test_crowdstrike_spotlight.py` | **API client id + secret** (Support → API clients and keys), scopes **Vulnerabilities: Read**, **Hosts: Read**, optional **Intel: Read**; pick the cloud (us-1, us-2, eu-1, us-gov-1). `/api/crowdstrike/settings`. |

LOB routing for every pulled source is a rule list (asset group / site / scan name / folder /
IP range) plus a default LOB; a result no rule places is skipped and listed, never guessed.
`/api/scanner-imports` shows each source's last run; `POST /api/scanner-imports/{source}/sync`
runs one now.

## Remediation, exceptions and notifications

| Integration | What | Schedule | Incremental | Tested | Credentials |
|---|---|---|---|---|---|
| **Jira** (Cloud / Data Center, REST v3) | Issues per remediation ticket, two-way status | `jira_sync_interval_seconds` (600) | Status read in batches of 100 (`key in (...)` JQL; a rejected batch is halved until the bad key is alone) instead of one GET per issue | `test_jira_*.py`, `test_integrations_audit.py` | **Account email + API token** (id.atlassian.com → Security → API tokens), project key, issue type; Browse/Create/Transition issues and Add comments in the project. `/api/jira/settings`. |
| **ServiceNow tickets** (Table API) | Raise a record per ticket, two-way state | Integrations loop, own interval | States read in batches of 100 (`sys_idIN...`) | `test_servicenow.py`, `test_integrations_audit.py` | **Basic** (user + password) or **OAuth** (client id + secret, plus user) with `itil` or the table's create/read/write ACLs (`sn_vul.*` roles for the vulnerability tables). `/api/servicenow/settings`. |
| **ServiceNow exceptions (SOD register)** | Risk exceptions from a table/query | `interval_hours` (24) | Yes (new): `sys_updated_on>=` last good run − 1 day; full read every `full_sync_days` (7), when the table/query changes, or `POST .../sync?full=true` | `test_exceptions_and_tenable.py`, `test_integrations_audit.py` | User + password with read on the table. `/api/exceptions/servicenow`. |
| **Microsoft Teams** | Alerts: KEV match, critical vulnerability, SLA breach, ticket status, sync failure | Event driven + watch | n/a | `test_teams.py` | **Incoming webhook / Workflows URL** of the channel (secret). `/api/teams/settings`. |
| **SMTP email** (`notifications/email_sender.py`) | Remediation mail, digests | Event driven | n/a | `test_integrations_audit.py` (new) | Env `SMTP_HOST`, `SMTP_PORT` (587 STARTTLS or 465 implicit TLS), `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM_ADDRESS`, `SMTP_USE_TLS=true`. The certificate is verified; a password is never sent without TLS. |
| **Remediation mailbox** (`remediation/mailbox.py`) | Reads replies (IMAP or Microsoft Graph) | `remediation_ingest_interval_seconds` (600) | Unread only | existing remediation tests | IMAP host/user/password, or Graph tenant id, client id, secret (`Mail.ReadWrite` application permission scoped to the mailbox) and mailbox. Env `REMEDIATION_*`. |
| **LDAP / Active Directory sign-in** (`app/auth.py`) | Console sign-in with AD accounts | On login | n/a | `test_integrations_audit.py` (new) | `server_url` (`ldaps://dc:636`, or `ldap://` which now always uses StartTLS), `bind_template` (e.g. `{username}@corp.local` or a DN template; values are escaped), `allowed_domain`, `verify_tls` (keep on), `start_tls`. No service account: the user's own bind. `/api/auth/ldap`. |

## What was fixed in the audit

* LDAP: user names are validated and escaped (no DN/filter injection, foreign domains
  refused), `ldap://` uses StartTLS, empty passwords refused, an AD login can no longer take
  over a local password account, and a first AD sign-in no longer fails as "disabled".
* SMTP: verified TLS context, port 465 implicit TLS, never a password in clear text.
* CrowdStrike Spotlight: incremental by changed hosts instead of a full re-read every run.
* Jira and ServiceNow ticket syncs: batched status reads (one request per 100 tickets).
* ServiceNow exceptions: incremental by `sys_updated_on`.
* Missing sources added: Qualys VMDR, Rapid7 InsightVM, Tenable.io, generic CSV/JSON.

## Credentials to obtain (summary)

| For | What to ask for |
|---|---|
| NVD | API key (free) |
| VulnCheck | API token (free community) |
| GreyNoise | API key |
| AttackerKB | API key (optional) |
| GitHub advisories | Token (optional, no scopes) |
| CSAF providers | The provider-metadata.json URL of each OEM PSIRT (no credentials) |
| CrowdStrike | API client id + secret; scopes Vulnerabilities: Read, Hosts: Read, optional Intel: Read; tenant cloud |
| Tenable.sc | Access key + secret key, read on the repositories |
| Tenable.io | Access key + secret key, Can View on scans |
| Qualys VMDR | API user + password with API access and VM scope; platform API URL |
| Rapid7 InsightVM | Console user + password with View Site Asset Data; console URL |
| Jira | Account email + API token; project key; issue type |
| ServiceNow | User + password (or OAuth client id + secret); table and roles (itil / sn_vul.*); exceptions table + query |
| Teams | Channel webhook URL |
| SMTP | Host, port, user, password, from address |
| Remediation mailbox | IMAP credentials, or Graph tenant/client id/secret + mailbox |
| LDAP / AD | Server URL (LDAPS), bind template, allowed domain |
