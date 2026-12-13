# External ASM — feature map (Aether EASM → TelecomSec console)

Every feature of the existing Aether EASM product (`edr-automate/easm`: `server.py` routes and the `static/*.js` UI)
and where it now lives in the console's **External ASM** area (`/easm`, files in
`frontend/src/app/pages/easm/`, data in `frontend/src/app/data/easm.ts`).

How the area runs:

- **Demo mode** (no server URL set): deterministic sample data for an example operator, scans simulated in the
  browser (phases advance live while a page is open). A "Demo mode" strip on every page says so.
- **Connected mode** (Settings → EASM server): lists read the real `/api/easm/*` routes with a per-call timeout
  (default 15 s); actions call the matching POST/PUT/DELETE route and reload. Errors and timeouts are shown on the
  page and in the red mode strip — sample data is never shown in its place.
- Hosts are keyed by IP for external seeds and by (LOB, IP) for internal seeds. Console assets are matched by IP
  **within the host's LOB**; several matches are shown as *ambiguous*; nothing is ever merged by IP.

## Navigation (sub-nav groups)

| Group | Page | Route |
|---|---|---|
| — | Overview (+ Insights tab) | `/easm`, `/easm?tab=insights` |
| — | Assessment report | `/easm/reports` |
| Discovery | Scope & targets | `/easm/scope` |
| Discovery | Scans | `/easm/scans` (`?tab=artifacts|failures|import`) |
| Discovery | Scanners | `/easm/scanners` |
| Inventory | Hosts | `/easm/hosts` (`?tab=watch|netblocks`) |
| Inventory | Services & ports | `/easm/services` (`?tab=telecom|ports`) |
| Inventory | Web apps | `/easm/web` (`?tab=tech|shots`) |
| Inventory | Certificates | `/easm/certificates` |
| Inventory | Domains & attribution | `/easm/domains` (`?tab=subdomains|dns|takeover|attribution|recon|identities|asn`) |
| Risk | Findings | `/easm/findings` (`?tab=plan|categories`) |
| Risk | Changes | `/easm/changes` |
| Risk | Alerts & channels | `/easm/alerts` (`?tab=channels|rules`) |
| Risk | Policies & controls | `/easm/policies` (`?tab=ondemand|weekly`) |
| Automation | Queries & automation | `/easm/explore` (`?tab=saved|lists|workflows|graph`) |
| Automation | Validation & AI | `/easm/validation` (`?tab=ai`) |
| Automation | Settings | `/easm/settings` (`?tab=pipeline|engines|osint|limits|connectors|data|tags|audit`) |

Shared on every page: host detail drawer, finding detail drawer, console asset drawer, mode strip, Copy as CSV/JSON.

## Server routes → new home

| Route(s) | Feature | New home |
|---|---|---|
| `GET /overview`, `GET /dashboards` | Surface summary, KPI tiles, R7 dashboards (summary, vulnerability, risky services, applications) | Overview (score /100, KPIs with deltas + sparklines, health ring, category/LOB exposure, fix-first list, drift, cert expiry, riskiest hosts) and Overview → Insights |
| `GET /model/coverage` | Data coverage / correlation completeness | Overview → Insights → Data coverage |
| `GET /graph` | Topology map (targets → hosts) | Queries & automation → Asset graph (seed → ASN → host → services) |
| `GET/POST /targets`, `PUT/DELETE /targets/{id}` | Seeds: CIDR, range, IP, host, domain, ASN; owner, LOB, tags, schedule, max IPs, profile, surface, scanner, note; overlap check; ASN prefix chooser | Scope & targets (add/edit modal with live validation, overlap warnings, ASN chooser, scan now, pause, delete with results) |
| `POST /asn/resolve` | ASN → announced prefixes | Domains & attribution → ASN & whois (add chosen prefixes as seeds); also the ASN chooser in the seed modal |
| `GET/POST /nodes`, `POST /nodes/{id}/rotate|ping`, `DELETE /nodes/{id}` | Remote scanners, token, heartbeat | Scanners (create with one-time token + install command, heartbeat check, rotate, delete, assigned seeds, queue) |
| `POST /nodes/{id}/next`, `/jobs/{job}/progress`, `/jobs/{job}/result` | Agent pull protocol | Server↔agent only; its effect is shown as queue depth, last seen and job progress on Scanners and Scans |
| `POST /scan`, `GET /scan/status`, `POST /scan/{job}/cancel` | Start (mode, deep, node, asset subset), live jobs, cancel | Scans (runs, live progress, phases discovery→ports→services→web→TLS→vulns→screenshots, per-phase logs, skipped engines with reasons, cancel); Scan now from Scope, Hosts, host drawer |
| `GET /scan/{sid}/targets` | Hosts a run touched | Scans → run drawer → Targets |
| `GET /scan/artifacts`, `/scan/artifacts/runs`, `DELETE /scan/artifacts[/{id}]` | Command trail (args, exit code, duration, output tail) | Scans → Command trail; Settings → Artifacts & data (delete all) |
| `DELETE /scan/data` | Delete scan history | Settings → Artifacts & data |
| `GET /scan/engine-failures`, `POST …/{id}/retry` | Engine failures + retry | Scans → Engine failures |
| `POST /baseline/accept` | Accept current state as baseline | Changes → Accept as baseline |
| `GET /ports` | Network services | Services & ports (all, telecom & management, by port) |
| `GET /vulns`, `PUT /vulns/{id}`, `POST /vulns/bulk`, `GET /findings` | Findings + triage | Findings (severity counters; filters status/engine/category/KEV/LOB/telecom/verdict; bulk triage; detail drawer with evidence, CVSS/EPSS/KEV, remediation, accept risk, false positive, fixed, reopen, Create ticket, Send email) |
| `GET /remediation`, `POST /remediation/{sig}` | Remediation plan per issue (owner, due, status) | Findings → Remediation plan |
| `GET /hosts`, `GET /host/{ip}` | Host inventory + detail | Hosts + host drawer (ports, web stack, screenshot tile, certificates, findings, changes) |
| `PUT /hosts/{ip}/watch` | Watchlist | Hosts → Watchlist; Watch button in host drawer |
| `PUT /host/{ip}/owner` | Owner / LOB override | Host drawer → Set owner / LOB |
| `GET/POST /tags`, `DELETE /tags/{name}`, `PUT /host/{ip}/tags` | Tag library, host tags | Settings → Tags; host drawer → Edit tags; Hosts bulk tags |
| `POST /host/{ip}/intel`, `GET /intel/{ip}` | VirusTotal reputation, InternetDB, RDAP/whois, BGP | Host drawer → Passive intelligence (+ Refresh reputation) |
| `GET /context` | Console asset context for a host | Host drawer → Console asset context (IP + LOB match, ambiguity shown, EDR, OEM) |
| `GET /web`, `GET /technologies` | Web services, tech fingerprint, security headers | Web apps (services, technologies, header coverage) |
| `GET /page-shots`, `GET /web/snapshot`, `GET /page-html` | Screenshots and HTML mirror | Web apps → Screenshots; HTML snapshot in host drawer |
| `GET /netblocks` | Net blocks | Hosts → Net blocks |
| `GET /telecom` | Telecom plane exposures (SS7/SIGTRAN, Diameter, GTP, PFCP, SIP, SMPP, SNMP, NETCONF, TR-069, BGP, BMC, EMS/OSS) | Services → Telecom & management; telecom banner on Overview, host and finding drawers; report section 4 |
| `GET /domains`, `GET /whois` | Domains, registrar, expiry, NS, DNSSEC | Domains & attribution → Domains (whois/RDAP modal, expiry warnings) |
| `GET /subdomains` | Sub-domains, sources, "newly added" | Domains & attribution → Sub-domains |
| `GET /dns` | DNS records | Domains & attribution → DNS records (+ SPF/DMARC check) |
| `GET /takeovers`, `POST /takeovers/{id}` | Dangling CNAME takeover risk | Domains & attribution → Takeover risk (evidence, acknowledge/resolve/ignore/reopen) |
| `POST /attribution` | Owned / third-party / out-of-scope | Host drawer menu; Sub-domains row menu |
| attribution candidates (integrations.js) | Attribution review | Domains & attribution → Attribution review (accept adds a seed, reject) |
| `GET /recon/events` | BBOT recon (repos, buckets, tenants, apps, sister domains) | Domains & attribution → Recon intelligence |
| `GET /identities` | OSINT e-mail identities | Domains & attribution → Identities & leaks |
| `GET /leaked`, `POST /leaked/import` | Leaked credentials + import | Domains & attribution → Identities & leaks (import from paste or file; passwords dropped) |
| `POST /import/nessus`, `GET /import/formats`, `POST /nessus/import-results` | Import Nessus/OpenVAS/Qualys/CSV results | Scans → Import results |
| `GET /changes` | Drift feed | Changes (by day, filters, reviewed state, drift by type) |
| `GET /events`, `GET /events/{id}`, `POST /events/{id}/state` | Unified event stream + state | Changes (mark reviewed / reopen) and Alerts |
| `GET /alerts`, `PUT /alerts/{id}`, `POST /alerts/ack-all` | Alerts, ack, close, remark | Alerts & channels → Alerts |
| `GET /integrations`, `POST /notify/test` | Webhook, Teams, Splunk HEC channels + test | Alerts & channels → Channels (Test button per channel) |
| `POST /nessus/test`, `POST /connectors/test/{name}` | Connector checks | Settings → Connectors (Test per connector) |
| `GET/PUT /settings` | Pipeline, engines, passive/OSINT keys, limits, exclusions, alert rules, integrations, artifacts | Settings tabs; alert and integration rules in Alerts & channels → Rules & integrations |
| `GET/PUT /policies`, `GET /deep/profiles` | On-demand and weekly scan policies, deep scan | Policies & controls → policy tabs |
| (controls) | Continuous exposure controls (pass/fail) | Policies & controls → Exposure controls |
| `GET /export/{kind}` | CSV/JSON export | Copy as CSV / JSON on every list (downloads are blocked in the hosted console); scheduled export in Rules & integrations |
| report send / schedule | Summary report | Assessment report (Copy as text/CSV, Send to channels); schedule in Rules & integrations |
| `GET/POST /pentest`, `POST /pentest/{id}/run|stop`, `DELETE /pentest/{id}` | Vector Command validation campaigns (attack flow, mode, timeout) | Validation & AI → Validation campaigns |
| `GET /ai/summary`, `/ai/priorities`, `/ai/insights`, `/ai/anomaly` | AI center: ML risk, priorities, anomaly | Validation & AI → AI risk & anomalies (explainable factors, change-rate outliers; server summary in connected mode) |
| `GET /ai/query` | Natural-language query | Queries & automation → Query builder (plain-language box) |

## Static UI views → new home

| Old view (`static/*.js`) | New home |
|---|---|
| overview | Overview |
| dashboards | Overview → Insights |
| dashboard (Scan console), renderJobs/renderProgress | Scans |
| artifacts | Scans → Command trail |
| policies (policy.js) | Policies & controls |
| assets, hosts, openHost, openOwnerLobModal | Hosts + host drawer |
| qips (IP addresses), openSubnetPanel | Hosts (+ Net blocks) |
| qservices, ports, openServicePanel | Services & ports |
| telecom | Services → Telecom & management |
| domains, attacksurface, openDomainPanel, surface | Domains & attribution |
| attribution (integrations.js) | Domains & attribution → Attribution review |
| recon (recon.js) | Domains & attribution → Recon intelligence |
| identities, openIdentityPanel | Domains & attribution → Identities & leaks |
| certificates, openCertPanel | Certificates |
| screenshots, web, openShotViewer | Web apps (+ Screenshots) |
| technologies | Web apps → Technologies |
| vulns, findings, openVuln | Findings + finding drawer |
| takeover | Domains & attribution → Takeover risk |
| events, openEvent, changes | Changes |
| alerts | Alerts & channels |
| workspace (query builder), openQRow | Queries & automation → Query builder |
| savedqueries | Queries & automation → Saved queries |
| referencelists | Queries & automation → Reference lists |
| workflows | Queries & automation → Workflows |
| assetgraph, map | Queries & automation → Asset graph |
| importfeeds | Scans → Import results; Domains → Identities & leaks (breach import) |
| connectors | Settings → Connectors; Alerts & channels → Channels |
| scanners | Scanners |
| settings | Settings |
| ai, nlquery, anomaly (aifcviews.js) | Validation & AI → AI risk & anomalies; Query builder plain-language box |
| vector, pentest | Validation & AI → Validation campaigns |
| search (⌘K) | Console command palette (⌘K → "External ASM") and Query builder |
| openAddSeedsModal, openAsnChooser, openSeedPanel | Scope & targets → Add seed (ASN chooser) / edit |
| openCmd | Scans → Command trail |
| audit (auth.js) | Settings → Audit log |
| users, sso, login, password screens (auth.js, sso.py) | Console-level sign-in and users (`/configure/users`); the EASM server's own API token is entered in Settings → EASM server for the session only |

## Telecom knowledge carried over

SS7/SIGTRAN 2905 (+14001, 3565 SCTP), Diameter 3868/5868, GTP-C 2123 / GTP-U 2152 (+3386), PFCP 8805,
S1-AP/NG-AP 36412/38412, SIP 5060/5061, SMPP 2775, H.248/MGCP, RADIUS 1812/1813, TR-069 7547, NETCONF 830,
SNMP 161/162, BGP 179, iLO/iDRAC/IPMI 623, and vendor EMS/OSS consoles (Ericsson ENM, Nokia NetAct, Huawei
iMaster/U2000, ZTE NetNumen …) are classified as high-risk with a plain-language risk and fix text
(`TELCO` in `data/easm.ts`), surfaced in Services, host/finding drawers, Overview, Policies controls,
Validation campaigns and the report.
