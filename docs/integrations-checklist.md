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
