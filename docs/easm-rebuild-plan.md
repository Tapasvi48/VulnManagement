# External ASM — rebuild plan, inventory and gap list

Owner: External ASM area (`frontend/src/app/pages/easm/**`, `frontend/src/app/data/easm.ts`,
`frontend/src/app/live/easm.ts`). Supersedes the route table in `docs/easm-feature-map.md` (kept for history).

Sources studied:

- The original product, `edr-automate/easm`: `static/index.html`, `app.js` (4,636 lines), `r7views.js` (2,144),
  `aifcviews.js`, `integrations.js`, `recon.js`, `policy.js`, `tools.js`, `auth.js`, `ui-select.js`; `server.py`
  (every `/api/easm/*` route, plus the routers in `auth.py`, `sso.py`, `integrations.py`, `attribution.py`) and the
  SQLite schema in `db.py`; docs `rapid7-ui-spec.md`, `rapid7-pages-inventory.md`, `feature-spec.md`,
  `feature-parity.md`, `gap-analysis.md`, `asm-capability-gap.md`.
- The console's first port (`pages/easm/*`, rated 1/10 by the user) and `docs/easm-feature-map.md`.
- Reference products (feature and information-architecture reference only, no visual copying or branding):
  Rapid7 Surface Command docs (external attack surface, discovery seeds, dynamic seed queries, testing status,
  properties panel, relationship graph, column filters, saved filter views, widgets) and FireCompass (continuous
  passive + active recon, asset graph, attribution, validation of vulnerabilities, attack-path identification,
  multi-stage attack playbooks, leaked credentials, shadow IT metrics, compliance mapping, audit trail).

Why the first port scored 1/10: every original feature was technically present but flattened into 17 thin pages
with tiny tables, no unified inventory, no entity page with evidence/history/relationships, no saved views, no
column control, no real charts beyond sparklines, no attack paths, no shadow-IT view, no ticketing/VM push, no
reports beyond a text block, and the live adapter typed only seven lists.

---

## 1. Inventory of the original UI (every page, panel, chart, column, filter, action, workflow)

Legend: `→` new home in the rebuilt console. Every item is checked once the rebuilt area carries it.

### 1.1 Shell and cross-cutting

- [x] Left nav with sections (Overview, Dashboards, Scan Console, Scan Artifacts, Scan Policies; Inventory; Risk;
      Queries & Automation; Administration; FireCompass/AI) → EASM sub-nav with 6 groups and live counts
- [x] ⌘K search (hosts, IPs, CVEs, pages) → console palette + inventory search with `field:value` syntax
- [x] Live scan indicator / progress pill on every page, live refresh pill → mode strip shows running scans; pages
      re-read lists on a timer while scans run
- [x] Toasts, confirm dialogs, text prompts, Esc-to-close stack → kit Toast / ConfirmDialog / Modal
- [x] Evidence model: Active (measured by our scans) vs Passive (claimed by a database) vs Unverified, engine chips
      with logos, port state pill (open / claimed / unverified / closed) → `Evidence` pill + engine chips everywhere
- [x] Column filters on every table (value lists with select all / clear / apply) → facet chips + per-column filter
- [x] `qpage` list chrome: Columns chooser, Export (CSV, selected), Saved views (save current, reset), Run workflow
      on selection, bulk select → `AssetTable` (columns, density, saved views incl. locked pre-made views,
      export CSV/JSON of filtered or selected rows, bulk actions, workflows)
- [x] Workflow menu per row: Open full asset view, Tag object, Scan now, Set owner & LOB (+ R7 list: create
      ServiceNow incident, send email, write to sheet, create service ticket, manage orphan / shadow IT) → row and
      drawer action menus (ticket Jira/ServiceNow, Teams notify, email, tag, owner/LOB, scan, mark shadow IT,
      push to vulnerability module, view graph)
- [x] Owner & LOB modal (single and bulk), tag library modal, attribution select (Unverified / Owned / Third-party
      / Out of scope) → drawer + bulk actions
- [x] Production edition hides modules (`hidden_modules` from `/auth/me`) → honoured in connected mode
- [x] Sign-in, users, SSO, change password (auth.js, sso.py) → console-level sign-in; EASM API token kept for the
      session only (Settings → Server); audit log page kept

### 1.2 Overview (`overview`)

- [x] Hero "Your Attack Surface": on-prem vs cloud counts + ratio bar, total assets, identities, privileged identities
- [x] "Understanding your data" explainer, "Query your Attack Surface" button
- [x] Source strip: active services/findings vs passive, hosts proved live vs database-only
- [x] Priority actions: KEV findings, high-risk services, certificates expired/expiring, changes (7d)
- [x] External attack surface cards: domains, IPs, certificates, services, EDR coverage
- [x] Internal attack surface cards (seeds, live hosts, open ports, findings)
→ Overview: exposure score 0–100 with grade and 90-day trend, KPI tiles with deltas, new/changed assets, critical
  exposures, KEV-exposed services, certificate expiry buckets, takeover risks, top risky assets, exposure by LOB and
  category, asset composition, on-prem/cloud ratio, evidence strip, telecom plane strip, scan coverage, recent changes.

### 1.3 Dashboards (`dashboards`, R7 §8)

- [x] EASM Summary: total external IPs / network services / certs / domains & subdomains + network services trend
- [x] Vulnerability insights: services with critical CVEs (name, id, max CVSS), total CVEs on services, services
      with CISA KEV, CVEs trend, non-80/443 vulnerabilities
- [x] Application insights: nginx / Apache / IIS version bars, server types table, hosting provider pie
- [x] Risky service insights: total risky, non-SSH risky, risky by port pie, risky databases, RDP, risky trend
- [x] Data coverage (`/model/coverage`) → Insights page: score / SLA / exposure and asset trends, KEV services on
      Overview, vulnerable technologies (versions in Assets → Technologies), hosting donut, most exposed ports, risky
      services (risk 70+, non-SSH, databases, remote admin), data coverage bars; every tile drills down

### 1.4 Scan Console (`dashboard`)

- [x] Status tabs All / Active / Processing / Scheduled / Recurring / Failed / Completed with counts; KPI tiles
- [x] Columns: Task / seed, State (progress ring + phase + ETA), Mode, Last scan, Repeat (cadence select),
      Scanner (select), Actions (Run now, Cancel, Assets, Delete seed, Commands)
- [x] Include deep scan toggle, scanner select, Scan all seeds
- [x] Recent runs table (Scope, Type, Trigger, Started, Duration, Status, Results)
- [x] Live job panels with phases (passive → port discovery → service → vuln templates → web & TLS → ASN/whois →
      baseline diff), live ports and findings feed, cancel
→ Scans & schedules → Tasks, Runs (+ run drawer: phases, logs, targets, artifacts), Schedule (calendar of due runs).

### 1.5 Scan Artifacts (`artifacts`) — command trail grouped by stage (recon, host discovery, port discovery,
service verification, UDP, web & TLS, vuln templates, screenshots, deep scan), filters tool / status, columns Tool,
Target, What it found, Time, Status; copy command, delete one / all → Scans → Command trail. [x]

### 1.6 Scan Policies (`policy.js`) — on-demand vs weekly policy, per stage/tool toggles, port list editor, deep
scan profile (Nessus/OpenVAS), seeds with repeat / next run, reset to defaults, copy command → Scans → Policies. [x]

### 1.7 Engine failures + retry; import results (Nessus CSV/.nessus, OpenVAS CSV, Qualys CSV) → Scans tabs. [x]

### 1.8 Assets (`r7assets`): Seeds tab (Seed, Type, Status, Owner/LOB, ASN, Live hosts, Open ports, Repeat, Last
scan, Assets, Actions; filters type/status/source/subnet size; bulk scan / enable / disable / delete; add seeds)
and Assets tab (watchlist, critical only, new ports 7d, Nessus for selected, scan surface) → Discovery & scope →
Seeds and Assets → IP addresses (views "Watchlist", "Critical", "New ports · 7d"). [x]

### 1.9 IP addresses (`qips`) — IP Address, IP Version, Network, ASN, Owner/Organization, OS, VirusTotal, Public?,
Cloud provider, Attribution, Tags; IP slide-over with General / Vulnerabilities / DNS & Whois (RDAP) / Correlation /
VirusTotal tabs → Assets?type=ip + entity drawer (Overview, Services, Findings, Evidence, Intel, Relationships,
History, Triage). [x]

### 1.10 Host detail (`openHost`) — tabs Overview, Ports & services (state, port, service, product/version, TLS,
risk, observed by, seen), Web apps, Vulnerabilities, Changes, Triage & remarks; Scan this asset, Deep scan
Nessus/OpenVAS, watchlist, passive claim review, intel (VirusTotal, InternetDB, RDAP, BGP), console asset context
(IP + LOB match, ambiguity) → entity drawer for IPs. [x]

### 1.11 Network services (`qservices`, `ports`) — IP, Port, Hostname, Service, Application protocol, state, source,
TLS, risk, seen; new only / high-risk only → Assets?type=service. Service panel → drawer. [x]

### 1.12 Domains (`r7domains`) — Name, Type (TLD / subdomain), Registrar, Organization, IP addresses, ASN, Testing
status, Severity, Status, first/last discovered; domain panel (whois/RDAP, DNS) → Assets?type=domain and
type=subdomain; DNS records & SPF/DMARC in the domain drawer. [x]

### 1.13 Surface inventory (`surface`, FireCompass tabs) — Domains, SubDomains, Active IPs, NetBlocks, Ports, Web
Apps, DNS, Leaked, APIs; "Newly added" filter; per-seed scoping → inventory type tabs + "New in 7 days" view +
seed facet; APIs are web apps flagged `api`. [x]

### 1.14 Certificates (`r7certificates`) — Name, Common Name, Issuer, ASN, Expires, Days until expiration, Key
size, Signature algorithm, Protocol, Testing status, Severity, first/last discovered → Assets?type=certificate. [x]

### 1.15 Screenshots (`screenshots`) — filters All / Has screenshot / HTML only / Errors / Not in latest scan;
viewer with Screenshot / HTML source / Live page, prev/next → Web apps gallery layout + viewer. [x]

### 1.16 Technologies — technology chips with any/all matching, Asset, Port, Technologies, Page, Server →
Assets?type=technology (aggregated, CVEs per version, "where it runs"). [x]

### 1.17 Identities (`r7identities`) — Name, Type, Source, Access, Target, first/last seen; leaked accounts →
Shadow IT & leaks → Identities / Leaked credentials. [x]

### 1.18 Attribution review (`integrations.js`) — Candidate, Type, Related seed, Confidence, Top reasons, Last
proposed; Owned / Third-party / Out of scope / Add as seed / Undo; Find candidates → Discovery → Review queue
(confidence score with signal breakdown, R7 testing-status vocabulary, bulk decisions). [x]

### 1.19 Recon intelligence (`recon.js`) — Kind, What was found, Host, Seed, Found by, Last seen → Shadow IT & leaks →
Recon. [x]

### 1.20 Vulnerabilities (`vulns`) — risk distribution bar, severity counters, filters severity / status (incl. All
states) / engine / category / KEV / EPSS ≥ 50% / has CVE / evidence active-passive, chips + Clear all, per-row state
dropdown, bulk In progress / Fixed / Reopen, finding drawer (evidence, CVSS/EPSS/KEV, NVD link, remediation) →
Exposures. [x]

### 1.21 Findings & report (`findings`) — summary by category, copy summary → Reports. Remediation plan
(`/remediation`: owner, due, status, SLA, overdue) → Exposures → Remediation plan. [x]

### 1.22 Takeover risk — Sub-domain, Points at (CNAME), Service, Severity, Confidence, Evidence, State; Ack /
Resolve / Ignore → Exposures → Takeover risk. [x]

### 1.23 Telecom exposure (`telecom`) — Severity, Host, Port, Protocol, Plane, Element, Why it matters →
Exposures → Telecom planes. [x]

### 1.24 Events (`events`) — severity counters, severity timeline (Delta / Cumulative, Unique / Non-unique), table
(title, event type, target, severity, updated, triaged), Splunk delivery state, reopen/close, event drawer (The
change / Asset / Triage & remarks) → Changes (drift chart by day, filterable timeline, review / baseline) and
Alerts & policies → Alerts (status, remarks) and Delivery & jobs (Splunk / Teams / webhook delivery state). [x]

### 1.25 Changes (`changes`) — When, Change, Host, ASN, Detail, Source, Severity; accept baseline → Changes. [x]

### 1.26 Alerts (`alerts`) — Open / Acknowledged / Closed, Acknowledge all, Acknowledge, Close (remark), Reopen →
Alerts & policies → Alerts. [x]

### 1.27 Attack map / topology (`map`), Asset graph (`assetgraph`: typed nodes, Types / Hidden nodes, zoom/fit) →
Asset graph page + per-entity relationship graph. [x]

### 1.28 Query Builder (`r7workspace`), Saved Queries (Edit, Execute, Copy), Reference Lists (List, Upload, Edit),
Workflows (builder, Run, Edit, All runs log) → Query & automation. [x]

### 1.29 Connectors (`r7connectors`: categories, turned on / off, Test, Test all, configure panel with What it
fills, Save, Test connection, Import results now) and Import feeds (schedule, run now) → Settings → Connectors
(scanner and OSINT feeds, test), Integrations → Connectors (Jira, ServiceNow, Teams, Splunk, vulnerability module)
and Scans → Import. [x]

### 1.30 Scanners (`scanners`) — Scanner, Status, Last seen, Version · tools, Jobs, Token, Actions; Add scanner with
one-time token + install command; rotate; delete → Scanners (+ assigned seeds per scanner). [x]

### 1.31 Settings — pipeline depth, engines, limits, exclusions, alert toggles, integrations, artifacts; delete scan
data → Settings tabs. [x]

### 1.32 AI Center (`aiCenter`: summary, priorities, insights, anomaly), Ask the surface (`nlquery`), Anomaly
(change-rate outliers) → Red team → AI risk, Anomalies; Query → Ask the surface. [x]

### 1.33 Vector Command (`r7vector`: KPIs, coverage, validations) and AI Pentest (`pentest`: technique library,
attack-flow DAG, run / stop / delete, steps with evidence) → Red team → Campaigns (Report summary, Campaign
details, Attack flow, Attack chain, Attack path table). [x]

### 1.34 Tickets panel (`integrations.js`: list per finding, Sync, Create ticket) → finding drawer Tickets section and
Integrations → Tickets. [x]

---

## 2. Gap list (what the original and the first port lacked) and what the rebuild adds

| # | Gap | Rebuild |
|---|---|---|
| 1 | No unified inventory; each asset type a separate page with different chrome | One Assets page, 10 type tabs (domains, subdomains, IPs, netblocks, ASNs, cloud, web apps, services, technologies, certificates) with shared facets, search syntax, columns, views, bulk actions |
| 2 | No saved views beyond one local view per table | Saved views per type (pre-made locked views + user views, save, delete), URL-addressable filters |
| 3 | Entity detail only for IPs | Entity drawer for every type: properties, evidence (engines, commands, banners, screenshots), findings, relationships list + graph, history timeline, triage (testing status, owner, LOB, tags, notes) |
| 4 | No testing-status / review vocabulary | R7 vocabulary on every external asset: Approved, Not reviewed, Not approved, SaaS, Rejected, Unknown (read-only) |
| 5 | Attribution review had no score breakdown | Confidence 0–100 with weighted signals (certificate SAN, registrant, NS, favicon hash, ASN, reverse DNS), bulk decisions |
| 6 | No exposure score with trend | Exposure score 0–100, explainable penalties, 90-day trend, grade |
| 7 | Findings lacked validation and prioritisation | Validation status (validated / likely / unvalidated / false positive) with history, exploit maturity, explainable priority 0–100 (severity × exposure × KEV × EPSS × asset criticality × telecom plane) |
| 8 | No attack paths | Derived attack paths (entry → pivot → impact) with MITRE ATT&CK techniques, linked evidence, validation |
| 9 | No shadow-IT view | Shadow IT: unsanctioned cloud resources (mark sanctioned), live sub-domains nobody claimed (set attribution), third-party hosted names |
| 10 | Leaked credentials only listed | Leak status (new → reset / ignored, bulk), privileged flag, exposure type (plaintext / hash / session cookie), import |
| 11 | Alerts only per change kind | Alert rules (conditions, scope, severity, channels, throttle) and exposure policies with pass/fail and framework mapping (PCI DSS, ISO 27001, NIS2, GSMA FS.11) |
| 12 | Reports were a text block | Report library (executive, technical, change delta, telecom, compliance), live assessment preview with print / PDF, schedule, send to recipients, run history |
| 13 | Ticketing only via server settings | Integrations: Jira / ServiceNow (configure, test, ticket list with sync, bulk tickets from exposures), Teams, Splunk, push to the vulnerability module (IP + LOB matching, never IP alone) |
| 14 | Schedule only as a cadence select | Schedule tab: scheduler switches, per-seed repeat, next run and a 7-day run strip per seed, run now |
| 15 | Technology inventory not first-class | Technologies tab with versions, CVE counts, everywhere-it-runs, company marks |
| 16 | Cloud assets invisible | Cloud tab (buckets, tenants, load balancers, CDN, Kubernetes APIs) with provider marks and public flag |
| 17 | Live adapter typed seven lists | `live/easm.ts` types every route used (≈60) from server.py and db.py, with a clear "Connect your EASM server" state |

---

## 3. New information architecture (routes, as built)

| Group | Page | Route | Tabs (`?tab=`) |
|---|---|---|---|
| — | Overview | `/easm` | — (score with penalties, KPI tiles, trend, by-LOB, fix-first list, risky assets, KEV services, telecom planes, live scans, recent changes) |
| — | Insights | `/easm/insights` | — (score trend, SLA, exposure / asset trends, per-LOB score, aging, hosting, categories, ports, vulnerable technologies, certificate expiry) |
| Inventory | Assets | `/easm/assets` | `?type=` domain · subdomain · ip · netblock · asn · cloud · webapp · service · technology · certificate (`&q=`, facet params, `&layout=gallery`) |
| Inventory | Graph | `/easm/graph` | Explore relationships (`?focus=type:id`) · Seed map (`?view=seed`) |
| Risk | Exposures | `/easm/exposures` | all · plan (remediation plan) · takeover · telecom |
| Risk | Changes | `/easm/changes` | — (drift strip, timeline, review / baseline) |
| Risk | Shadow IT & leaks | `/easm/shadow` | shadow · leaked · identities · recon |
| Risk | Red team | `/easm/redteam` | paths (`&path=`) · campaigns · ai |
| Discovery | Discovery & scope | `/easm/discovery` | seeds (`&new=1`, `&seed=`) · review · exclusions · asn · dns |
| Discovery | Scans | `/easm/scans` | runs · schedule · policies · artifacts · failures · import (`&new=1`) |
| Discovery | Scanners | `/easm/scanners` | — |
| Operate | Query | `/easm/query` | query (`&q=`) · saved · lists · workflows |
| Operate | Alerts & policies | `/easm/alerts` | alerts · rules · policies · channels · delivery |
| Operate | Reports | `/easm/reports` | library · preview (live assessment) · history |
| Operate | Integrations | `/easm/integrations` | connectors (Jira, ServiceNow, Teams, Splunk, vulnerability module) · tickets · vm |
| Operate | Settings | `/easm/settings` | server · pipeline · engines · osint · limits · connectors · data · tags · audit |

Old routes (`/easm/hosts`, `/services`, `/web`, `/certificates`, `/domains`, `/findings`, `/scope`, `/explore`,
`/validation`, `/policies`) redirect to their new home with the matching tab, so no bookmark breaks.

## 4. Modes

- **Demo** (console demo, no EASM URL): deterministic telecom-operator dataset (core network portals, OSS/BSS,
  roaming/interconnect, customer apps, cloud), scan simulator, everything writable in localStorage under new
  `easm3.*` keys so stale shapes from the first port never load.
- **Console live, no EASM URL**: every page shows "Connect your EASM server" (with an "Explore sample data" switch
  for the session), never sample data presented as real.
- **Connected** (Settings → Server URL, optional bearer token): `live/easm.ts` reads the real routes with a timeout;
  errors and timeouts appear on the page; actions call the matching POST/PUT/DELETE and reload. Features the server
  has no route for (saved views, report templates, alert rules, exposure policies) are kept in the browser and say so.
