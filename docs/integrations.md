# Integrations: Jira, ServiceNow, CrowdStrike, Microsoft Teams

How to connect the four integrations the backend ships with, what access each one needs,
and which endpoints the frontend calls. Every setting is stored in the `app_setting` table
(`app/settings_store.py`) and can be changed at runtime from the settings pages; the
environment variables listed are only defaults.

Common rules for all four:

* **Secrets are write-only.** API tokens, passwords, client secrets and the Teams webhook
  URL are sent on `PUT` and never returned. `GET` returns `{configured, hint, source}`
  (`hint` is the last four characters, e.g. `••••3456`). Omitting a secret on `PUT` keeps the
  stored value; each settings page has an explicit `clear_*` flag to remove it.
* **Outbound URLs are checked** (`app/net_guard.validate_outbound_url`): `https://` only, no
  user name or password in the URL, no fragment. CrowdStrike API hosts must be under
  `crowdstrike.com`, Teams webhook hosts must be Microsoft webhook hosts. A rejected URL is a
  `400` and nothing from that request is saved.
* **Error messages never contain credentials** - they are built from the HTTP status and the
  remote system's own error text.
* **Scheduled work** runs in the integrations loop of `app/remediation/scheduler.py` (every
  5 minutes; each integration then applies its own interval). It is off when
  `DISABLE_BACKGROUND_JOBS=1`. A failed scheduled sync is announced to Teams (event
  `sync_failure`) when Teams is enabled.

---

## Jira (Cloud or Data Center, REST API v3)

Two uses:

1. **Remediation channel** - one Jira issue per (vulnerability, owner) remediation ticket,
   statuses synced both ways (`app/remediation/jira_sync.py`). Active when the channel is
   set to `jira`.
2. **Ticket tracker** - a platform ticket (`TKT-0001`) can be raised as a Jira issue and kept
   in step (`app/remediation/external_tickets.py`, see "Raising tickets" below).

### What to create in Jira

* A service account (e.g. `vm-bot@your-company.example`) and an **API token** for it
  (Atlassian account → Security → API tokens). Authentication is HTTP Basic with
  email + token.
* Project permissions for that account in the target project: **Browse Projects**,
  **Create Issues**, **Edit Issues**, **Transition Issues**, **Add Comments**
  (and **Assign Issues** if your workflow requires an assignee on transition).
* The workflow must have transitions into statuses that mean "in progress" and "done".
  Status names are matched case-insensitively; custom names can be mapped (`status_map`).

### Settings - `PUT /api/jira/settings`

| Field | Meaning |
|---|---|
| `server` | Site URL, e.g. `https://your-site.atlassian.net` (https only) |
| `email` | Account email used with the token |
| `api_token` | Write-only. `clear_api_token: true` removes it |
| `project_key` | Project for new issues, e.g. `VULN` |
| `issue_type` | Issue type name (default `Task`; the first non-subtask type is used if the name is not found) |
| `sync_interval_seconds` | Scheduled sync interval (minimum 30, default 600) |
| `channel` | `jira` or `email` - the remediation channel |
| `status_map` | Optional `{Jira status name: ticket status option key}`, e.g. `{"Ready for QA": "in_progress"}` |

Env defaults: `JIRA_SERVER`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY`,
`JIRA_ISSUE_TYPE`, `JIRA_SYNC_INTERVAL_SECONDS`, `REMEDIATION_CHANNEL`.

Status sync: Jira status → local option by `status_map`, then by option label/key, then by
standard names (To Do/Open → acknowledged, In Progress → in_progress, Done/Closed/Resolved →
resolved). If Jira has not moved since the last sync, a local change is pushed through the
matching transition; if Jira moved, Jira wins.

### Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET / PUT | `/api/jira/settings` | Settings (token masked), last sync result, linked issue count |
| POST | `/api/jira/test` | Calls `/rest/api/3/myself` with the stored credentials |
| POST | `/api/jira/sync` | Manual two-way sync (400 when the channel is not `jira`) |
| GET | `/api/jira/linked` | Remediation tickets linked to Jira issues |

---

## ServiceNow (Table API)

Two separate features use ServiceNow:

* **Exception register import** (existing): `/api/exceptions/servicenow*`, settings key
  `servicenow_settings`.
* **Ticketing** (`app/integrations/servicenow.py`): raise a platform ticket as an incident
  (or a record in any table, e.g. `sn_vul_vulnerable_item`) and sync its state both ways.
  If no instance URL is set here, the exception register's instance URL is used.

### What to create in ServiceNow

* An integration user (`Web service access only` ticked). Roles:
  * `incident` table: **itil** (create, read, update incidents and work notes);
  * Vulnerability Response tables: **sn_vul.vulnerability_write** (or the
    `sn_vul.remediation_owner` / `sn_vul.vulnerability_analyst` role your instance uses);
  * any custom table: read/write ACLs on that table.
* Authentication, either:
  * **basic** - user name + password; or
  * **oauth** - an OAuth API endpoint for external clients (System OAuth → Application
    Registry) with the **client credentials** grant enabled
    (`glide.oauth.inbound.client.credential.grant_type.enabled = true`) and an OAuth
    application user set to the integration user. Tokens are requested from
    `/oauth_token.do`; an expired token is renewed once automatically.

### Settings - `PUT /api/servicenow/settings`

| Field | Meaning |
|---|---|
| `instance_url` | `https://<instance>.service-now.com` |
| `auth_mode` | `basic` or `oauth` |
| `username`, `password` | Basic auth. `password` is write-only (`clear_password`) |
| `client_id`, `client_secret` | OAuth. `client_secret` is write-only (`clear_client_secret`) |
| `table` | Target table, default `incident` |
| `assignment_group`, `caller_id`, `category` | Written on create when set (sys_id or display value) |
| `extra_fields` | Extra fields on create, e.g. `{"u_source": "vuln-platform"}` |
| `inbound_state_map` | Extra `{state display value: ticket status}` entries (lower-cased) |
| `outbound_state_map` | `{ticket status: {field: value}}` written when the platform changes status |
| `enabled`, `interval_minutes` | Scheduled two-way sync of linked tickets (default 15 min) |

Defaults: inbound maps New/Open → open, In Progress/Under Investigation → in_progress,
On Hold/Deferred → waiting_vendor, Resolved/Closed → resolved (Canceled and unknown states are
ignored). Outbound for `incident`: open → state 1, in_progress → 2, waiting_vendor → 3 with
hold_reason 4 (Awaiting Vendor), resolved/verified → 6 with close code "Solution provided" and
close notes. Other tables have no outbound mapping until you configure one (their state is
then only read). Records carry `correlation_id` = the platform ticket id, impact/urgency from
the ticket priority and, when `public_app_url` is set (Teams settings), a link back.

### Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET / PUT | `/api/servicenow/settings` | Settings (secrets masked), effective state maps, linked ticket count, last sync |
| POST | `/api/servicenow/test` | Reads one record id from the table (proves URL, credentials and read ACL) |
| POST | `/api/servicenow/tickets/{ticket_id}` | Raise the ticket in ServiceNow (idempotent once linked) |
| POST | `/api/servicenow/sync` | Two-way state sync of every ServiceNow-linked ticket |

---

## Raising tickets in an external tracker

Any platform ticket can be linked to one ServiceNow record or one Jira issue:

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/tickets` with `"external_system": "servicenow" \| "jira"` | Create the ticket and raise it at once (a tracker failure is returned as `external_error`; the ticket still exists) |
| POST | `/api/tickets/{id}/external` `{"system": "servicenow" \| "jira"}` | Raise an existing ticket |
| POST | `/api/tickets/{id}/external/sync` | Sync that one ticket now; returns `sync_outcome` (aligned / pushed / pulled / unchanged) |

Ticket responses include `external_system`, `external_ref` (INC number or issue key),
`external_url`, `external_status` (remote state at the last sync) and `external_synced_at`.
Rule for conflicts: if the remote has not changed since the last sync, the platform's status is
pushed; if it changed, the remote status is applied through the normal ticket workflow (so the
event log, vulnerability status and Teams card all follow). "Resolved" remotely and "Verified"
locally count as aligned - verification is the rescan's decision.

Database: migration `0041_ticket_external_link` adds the `ticket.external_*` columns.

---

## CrowdStrike Falcon

Two parts share one API client and one set of credentials:

1. **Intelligence** (existing, `app/prioritization/crowdstrike_client.py`) - ExPRT rating,
   exploit status and actors per CVE, used in scoring.
2. **Findings and sensor coverage** (`app/ingestion/crowdstrike_spotlight.py`) - open
   Spotlight detections per host ingested as findings through the normal pipeline
   (file format `crowdstrike_spotlight`, policy "CrowdStrike Falcon Spotlight"), and EDR
   coverage of the asset inventory.

### What to create in Falcon

Support → API Clients and Keys → Add new API client, with scopes:

| Scope | Needed for |
|---|---|
| **Vulnerabilities (Spotlight): Read** | Spotlight queries and entities (intelligence and findings) |
| **Hosts: Read** | Sensor host list - findings ingestion and coverage |
| Intel / Vulnerabilities (Falcon Intelligence): Read | Optional - intelligence lookup for CVEs Spotlight does not know (`use_intel_api`) |

Pick the cloud your tenant is in:

| `cloud` | API base |
|---|---|
| `us-1` | `https://api.crowdstrike.com` |
| `us-2` | `https://api.us-2.crowdstrike.com` |
| `eu-1` | `https://api.eu-1.crowdstrike.com` |
| `us-gov-1` | `https://api.laggar.gcw.crowdstrike.com` |

Authentication is OAuth2 client credentials (`/oauth2/token`); the token is renewed once on a
401 and `429` responses are retried after `Retry-After`.

### Settings

`PUT /api/crowdstrike/settings`: `client_id`, `client_secret` (write-only; `clear_credentials`),
`cloud` (or a custom `api_base` on a `crowdstrike.com` host), `use_intel_api`,
`telecom_actors`. Env defaults: `CROWDSTRIKE_API_BASE`, `CROWDSTRIKE_CLIENT_ID`,
`CROWDSTRIKE_CLIENT_SECRET`.

`PUT /api/crowdstrike/ingest` (findings ingestion):

| Field | Meaning |
|---|---|
| `enabled` | Scheduled ingestion |
| `interval_hours` | 1-168, default 6 |
| `default_lob_id` | LOB for hosts no rule matches (required unless rules cover everything) |
| `rules` | `[{"field": "ip_range", "value": "10.0.0.0/8", "lob_id": "..."}]` - first match wins |
| `device_filter` | Optional FQL on hosts, e.g. `platform_name:'Linux'` |
| `max_rows` | Safety cap on detections per run (default 500 000) |

How ingestion works: hosts via `/devices/queries/devices-scroll/v1` + `/devices/entities/devices/v2`;
detections with status open/reopen via `/spotlight/queries/vulnerabilities/v1` (`after`
token, 400 per page) + `/spotlight/entities/vulnerabilities/v2`. One finding per (host, CVE),
named "CVE-… in <product>" so it groups across hosts. Hosts with a sensor and no open
detection are recorded as scanned clean, so a fix reported by Falcon closes the finding
(only CrowdStrike scans close CrowdStrike findings). One scan import per LOB per run.

### Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET / PUT | `/api/crowdstrike/settings` | Credentials (masked), cloud, intelligence options |
| POST | `/api/crowdstrike/test` | Token + Spotlight probe; also reports whether Hosts: Read works |
| GET | `/api/crowdstrike/status` | Intelligence knowledge-base status |
| POST | `/api/crowdstrike/sync` | Intelligence sync |
| POST | `/api/crowdstrike/import` | CSV import of a Spotlight export (no API) |
| GET | `/api/crowdstrike/cves` | Browse the CVE knowledge base |
| GET / PUT | `/api/crowdstrike/ingest` | Findings ingestion settings + last run |
| POST | `/api/crowdstrike/ingest/run` | Start an ingestion now (202; poll `GET /ingest`) |
| GET | `/api/crowdstrike/coverage` | Last sensor coverage result |
| POST | `/api/crowdstrike/coverage/refresh` | Pull the host list and recompute coverage |

---

## Microsoft Teams

Adaptive Card messages posted to a channel (`app/notifications/teams.py`).

### What to create in Teams

Either:

* **Workflows** (recommended; Office 365 connectors are being retired): in the channel,
  … → Workflows → "Post to a channel when a webhook request is received". Copy the HTTP POST
  URL (host under `logic.azure.com` or `*.powerplatform.com`); it answers `202 Accepted`.
* **Incoming Webhook** connector (legacy): channel → Connectors → Incoming Webhook. URL under
  `*.webhook.office.com`.

US government clouds (`*.webhook.office365.us`, `*.logic.azure.us`,
`*.powerplatform.microsoft.us`) are accepted too. The URL carries its own signature - treat it
as a secret.

### Settings - `PUT /api/teams/settings`

| Field | Meaning |
|---|---|
| `webhook_url` | Write-only; `clear_webhook_url: true` removes it. Env default `TEAMS_WEBHOOK_URL` |
| `enabled` | Master switch for event notifications |
| `events` | Any of `kev_match`, `critical_vulnerability`, `sla_breach`, `ticket_status`, `sync_failure` |
| `watch_interval_minutes` | How often KEV / critical / SLA changes are checked (5-1440, default 15) |
| `app_url` | The platform's own address, used for "Open in the platform" buttons (also used for links in ServiceNow and Jira records) |

Events:

* `kev_match`, `critical_vulnerability`, `sla_breach` - found by the scheduled watch, one
  summary card per type listing what newly qualifies. The first run only records the current
  backlog, so switching Teams on does not post every existing KEV match.
* `ticket_status` - posted whenever a ticket changes status (UI, rescan verification, tracker
  sync).
* `sync_failure` - CrowdStrike (intelligence and ingestion), Tenable.sc, ServiceNow
  (exceptions and tickets) and Jira sync failures.

Delivery runs on a background thread and never blocks or fails the action that triggered it.

### Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET / PUT | `/api/teams/settings` | Settings (webhook masked), available events, last watch run |
| POST | `/api/teams/test` | Posts a test card now (works while notifications are disabled) |
| POST | `/api/teams/watch/run` | Runs the KEV / critical / SLA watch now |

---

## Frontend status

The current frontend calls `/api/crowdstrike/{settings,test,status,sync,import,cves}`,
`/api/exceptions/servicenow{,/test,/sync}`, `/api/jira/{settings,test,sync}` and
`/api/tickets*`. It has no screens yet for `/api/servicenow/*`, `/api/teams/*`,
`/api/crowdstrike/{ingest,coverage}` or the ticket `external` endpoints; the backend
endpoints above are ready for them. (The Jira settings router existed but was not registered,
so the Jira page received 404s until this change.)
