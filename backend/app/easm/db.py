"""EASM database: a small SQLite store for the external attack-surface site. Separate file (easm/data/easm.db) from the main
console, so this site stands alone. WAL mode, a few indexes; everything the scanner finds lands here and the API reads it.

Tables
  targets    the scope you add (a CIDR, an IP range, a single IP, a host or an ASN) — nothing is touched unless it is here.
             Each target has an owner, tags, an optional schedule and a per-run IP cap.
  scans      one scan run: what it covered, its status/progress, counts and which tool produced it.
  hosts      the current state of each discovered IP (up/down, hostname, OS guess, when first/last seen).
  ports      the current open port/service inventory, one row per ip+port+proto, with product/version and TLS/HTTP detail.
  vulns      findings (CVE or template id) per ip/port, with severity and source; status open/fixed/accepted.
  changes    the diff of every scan against the baseline: new_port, closed_port, service_change, new_host, new_vuln, …
  alerts     changes that matter (a new open port, a new high/critical vuln, a soon-to-expire cert) raised for action.
  baseline   the accepted "known good" state: a port/vuln that is baselined is expected; anything new is a change + alert.
"""
import ipaddress
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone

from . import evidence, osmap

ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EASM_DB_PATH") or os.path.join(ROOT, "data", "easm.db")
ISO = "%Y-%m-%dT%H:%M:%SZ"
_local = threading.local()


def backup_database(keep=14):
    """Write a consistent copy of the database to <data>/backups/ and prune all but the newest `keep` copies.

    Uses SQLite's online backup API, so it is safe while scans are writing (a plain file copy of a WAL database can
    be torn). Returns the backup path."""
    backup_dir = os.path.join(os.path.dirname(DB_PATH), "backups")
    os.makedirs(backup_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = os.path.join(backup_dir, f"easm-{stamp}.db")
    src = sqlite3.connect(DB_PATH, timeout=30)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    copies = sorted(f for f in os.listdir(backup_dir) if f.startswith("easm-") and f.endswith(".db"))
    for old in copies[:-keep] if keep > 0 else []:
        os.remove(os.path.join(backup_dir, old))
    return dest


def now():
    return datetime.now(timezone.utc)


def iso(d=None):
    return (d or now()).strftime(ISO)


def get_conn():
    c = getattr(_local, "conn", None)
    if c is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        # isolation_level=None -> autocommit: every statement commits immediately, so a write holds SQLite's single
        # write lock only for that one statement (milliseconds), never across the slow network I/O of a scan's OSINT
        # phase. Without this, Python's implicit deferred transaction stayed open from the first write until the next
        # .commit(), so a long passive phase held the lock for minutes and every web request's session-heartbeat
        # write hit "database is locked" past the busy timeout. The explicit .commit() calls elsewhere are harmless
        # no-ops in this mode. No code uses `with conn:` or rollback(), so there is nothing relying on deferred txns.
        c = _local.conn = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=30000")  # wait up to 30s for the lock instead of erroring immediately
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA cache_size=-32000")   # ~32 MB page cache — keeps big (lakhs-of-rows) dashboards warm
        c.execute("PRAGMA mmap_size=268435456")  # 256 MB memory-mapped I/O for large reads
        c.execute("PRAGMA temp_store=MEMORY")
    return c


SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT, kind TEXT, value TEXT UNIQUE, owner TEXT, tags TEXT,
  authorized INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, schedule_minutes INTEGER DEFAULT 0, max_ips INTEGER DEFAULT 1024,
  surface TEXT DEFAULT 'external',
  profile TEXT DEFAULT 'standard', note TEXT, created_at TEXT, last_scan_at TEXT, last_scan_id INTEGER);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER, scope TEXT, kind TEXT, profile TEXT, status TEXT,
  started_at TEXT, finished_at TEXT, ips_total INTEGER DEFAULT 0, ips_up INTEGER DEFAULT 0, ports_found INTEGER DEFAULT 0,
  vulns_found INTEGER DEFAULT 0, changes INTEGER DEFAULT 0, tool TEXT, message TEXT, trigger TEXT, asset_ips TEXT);
CREATE TABLE IF NOT EXISTS scan_engine_failures (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, target_id INTEGER, ip TEXT NOT NULL, engine TEXT NOT NULL,
  error TEXT, status TEXT DEFAULT 'failed', attempts INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT,
  UNIQUE(scan_id, ip, engine));
CREATE INDEX IF NOT EXISTS ix_engine_failures_status ON scan_engine_failures(status, updated_at);

-- every external command a scan ran: the exact argv, exit code, duration and a bounded output tail. This is the
-- audit trail behind a finding ("which tool said this, with what arguments, and what did it print?").
-- threat-intelligence verdicts per address (VirusTotal today): what the reputation services say about an IP we scanned,
-- kept even when nobody flags it ("0 of 94 vendors" is an answer too), refreshed by every passive lookup
CREATE TABLE IF NOT EXISTS threat_intel (
  ip TEXT, source TEXT, malicious INTEGER DEFAULT 0, suspicious INTEGER DEFAULT 0, harmless INTEGER DEFAULT 0,
  undetected INTEGER DEFAULT 0, reputation INTEGER DEFAULT 0, data TEXT, fetched_at TEXT, PRIMARY KEY (ip, source));

CREATE TABLE IF NOT EXISTS scan_artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, job_id INTEGER, target_id INTEGER, ip TEXT,
  phase TEXT, tool TEXT, command TEXT, exit_code INTEGER, duration_ms INTEGER, bytes_out INTEGER DEFAULT 0,
  truncated INTEGER DEFAULT 0, timed_out INTEGER DEFAULT 0, cancelled INTEGER DEFAULT 0, output TEXT, created_at TEXT);
CREATE INDEX IF NOT EXISTS ix_artifacts_scan ON scan_artifacts(scan_id, id);
CREATE INDEX IF NOT EXISTS ix_artifacts_job ON scan_artifacts(job_id, id);
CREATE INDEX IF NOT EXISTS ix_artifacts_tool ON scan_artifacts(tool, created_at);

CREATE TABLE IF NOT EXISTS hosts (
  ip TEXT PRIMARY KEY, ip_num INTEGER, target_id INTEGER, hostname TEXT, os_guess TEXT, up INTEGER DEFAULT 1,
  first_seen TEXT, last_seen TEXT, last_scan_id INTEGER, open_ports INTEGER DEFAULT 0, risk INTEGER DEFAULT 0,
  asn TEXT, asn_holder TEXT, netname TEXT, country TEXT, org TEXT, identity_at TEXT, watched INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_hosts_num ON hosts(ip_num);
CREATE INDEX IF NOT EXISTS ix_hosts_tgt ON hosts(target_id);
CREATE INDEX IF NOT EXISTS ix_hosts_scan ON hosts(last_scan_id);
CREATE INDEX IF NOT EXISTS ix_hosts_up ON hosts(up, target_id);

CREATE TABLE IF NOT EXISTS ports (
  ip TEXT, port INTEGER, proto TEXT, service TEXT, product TEXT, version TEXT, extrainfo TEXT,
  state TEXT DEFAULT 'open',
  tls TEXT, http TEXT, risk INTEGER DEFAULT 0, baselined INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT,
  last_scan_id INTEGER, PRIMARY KEY (ip, port, proto));
CREATE INDEX IF NOT EXISTS ix_ports_ip ON ports(ip);
CREATE INDEX IF NOT EXISTS ix_ports_ip_state_risk ON ports(ip, state, risk);
CREATE INDEX IF NOT EXISTS ix_ports_state ON ports(state);
CREATE INDEX IF NOT EXISTS ix_ports_risk ON ports(state, risk);

CREATE TABLE IF NOT EXISTS vulns (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, port INTEGER, vuln_id TEXT, name TEXT, severity TEXT, cvss REAL,
  source TEXT, info TEXT, status TEXT DEFAULT 'open', baselined INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT,
  last_scan_id INTEGER, category TEXT, kev INTEGER DEFAULT 0, epss REAL DEFAULT 0, remediation TEXT, UNIQUE(ip, port, vuln_id));
CREATE INDEX IF NOT EXISTS ix_vulns_ip ON vulns(ip);
CREATE INDEX IF NOT EXISTS ix_vulns_sev ON vulns(severity);
CREATE INDEX IF NOT EXISTS ix_vulns_status ON vulns(status);
-- hot per-scan lookups (live scan view, scan summary, per-target breakdown, change feed, scheduler back-off)
CREATE INDEX IF NOT EXISTS ix_ports_scan ON ports(last_scan_id, state);
CREATE INDEX IF NOT EXISTS ix_vulns_scan ON vulns(last_scan_id);
CREATE INDEX IF NOT EXISTS ix_vulns_ip_status ON vulns(ip, status);
CREATE INDEX IF NOT EXISTS ix_vulns_ip_status_sev ON vulns(ip, status, severity);

-- fingerprinted web services (one row per http/https endpoint): tech stack, security headers, TLS grade, screenshot
CREATE TABLE IF NOT EXISTS web (
  ip TEXT, port INTEGER, scheme TEXT, url TEXT, status INTEGER, title TEXT, server TEXT, tech TEXT, headers TEXT,
  missing_headers TEXT, tls_grade TEXT, tls TEXT, cdn TEXT, waf TEXT, screenshot TEXT, source TEXT,
  first_seen TEXT, last_seen TEXT, last_scan_id INTEGER, miss_count INTEGER DEFAULT 0, PRIMARY KEY (ip, port));
CREATE INDEX IF NOT EXISTS ix_web_ip ON web(ip);

CREATE TABLE IF NOT EXISTS changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, ip TEXT, port INTEGER, kind TEXT, severity TEXT, detail TEXT,
  scan_id INTEGER, acknowledged INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_changes_at ON changes(at);
CREATE INDEX IF NOT EXISTS ix_changes_ip ON changes(ip);
CREATE INDEX IF NOT EXISTS ix_changes_ip_at ON changes(ip, at);
CREATE INDEX IF NOT EXISTS ix_changes_scan ON changes(scan_id);
CREATE INDEX IF NOT EXISTS ix_scans_target ON scans(target_id, id);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, kind TEXT, severity TEXT, ip TEXT, port INTEGER, title TEXT, detail TEXT,
  status TEXT DEFAULT 'open', change_id INTEGER, acked_at TEXT, remark TEXT);
CREATE INDEX IF NOT EXISTS ix_alerts_at ON alerts(at);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS ix_alerts_kind_ip ON alerts(kind, ip, port, status);
CREATE TABLE IF NOT EXISTS alert_delivery (
  alert_id INTEGER NOT NULL, channel TEXT NOT NULL, status TEXT NOT NULL, detail TEXT, updated_at TEXT,
  PRIMARY KEY(alert_id, channel));

-- sub-domains found by passive recon for domain targets (intelligence only; never scanned automatically)
CREATE TABLE IF NOT EXISTS subdomains (
  target_id INTEGER, host TEXT, ips TEXT, source TEXT, first_seen TEXT, last_seen TEXT, PRIMARY KEY (target_id, host));

-- DNS records (A / AAAA / CNAME / MX / TXT / NS) resolved for domain targets and their sub-domains
CREATE TABLE IF NOT EXISTS dns_records (
  target_id INTEGER, host TEXT, type TEXT, value TEXT, first_seen TEXT, last_seen TEXT,
  PRIMARY KEY (target_id, host, type, value));
CREATE INDEX IF NOT EXISTS ix_dns_host ON dns_records(host);

-- identities observed by external reconnaissance only (this app has no directory / agent integration):
-- e-mail addresses harvested by theHarvester or taken from a certificate SAN. Value is lower-cased for dedupe.
CREATE TABLE IF NOT EXISTS identities (
  target_id INTEGER, value TEXT, type TEXT, source TEXT, context TEXT DEFAULT '', scan_id INTEGER,
  first_seen TEXT, last_seen TEXT, PRIMARY KEY (target_id, value, type, source));
CREATE INDEX IF NOT EXISTS ix_identities_value ON identities(value);

-- leaked / breached credentials for the organisation's accounts (from a breach-data source or CSV import).
-- password_hint is retired and kept empty: imports discard passwords on purpose, so a "Passwords" column could
-- only ever be blank — and a plaintext credential would be one bad INSERT away.
CREATE TABLE IF NOT EXISTS leaked_creds (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account TEXT, domain TEXT, source TEXT, password_hint TEXT DEFAULT '',
  breach_date TEXT, first_seen TEXT, UNIQUE(account, source));
CREATE INDEX IF NOT EXISTS ix_leaked_domain ON leaked_creds(domain);

-- AI/ML autonomous assessment campaigns (playbooks/campaigns style): a technique, a target and an
-- attack-flow of steps. Discovery/assessment only — steps never exploit, they chain what scans already proved.
-- access_key is retired and kept empty: no engine reads it, and a plaintext credential would come back on every list.
CREATE TABLE IF NOT EXISTS pentest_campaigns (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, technique TEXT, target TEXT, mode TEXT DEFAULT 'Fully Automated',
  region TEXT DEFAULT 'auto', access_key TEXT DEFAULT '', timeout_minutes INTEGER DEFAULT 120,
  status TEXT DEFAULT 'ready', progress REAL DEFAULT 0, step_index INTEGER DEFAULT -1, steps TEXT,
  findings INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT, last_run_at TEXT);

-- subdomain-takeover candidates (dangling CNAMEs pointing at claimable third-party services)
CREATE TABLE IF NOT EXISTS takeovers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER, host TEXT, cname TEXT, service TEXT,
  severity TEXT, status TEXT, confidence TEXT, state TEXT DEFAULT 'open', evidence TEXT,
  first_seen TEXT, last_seen TEXT, last_scan_id INTEGER, UNIQUE(host, cname));
CREATE INDEX IF NOT EXISTS ix_takeovers_state ON takeovers(state);

-- per-page screenshots of the pages katana crawled on an in-scope web service (one row per URL)
CREATE TABLE IF NOT EXISTS page_shots (
  url TEXT PRIMARY KEY, ip TEXT, port INTEGER, file TEXT, title TEXT, status INTEGER,
  first_seen TEXT, last_seen TEXT, last_scan_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_page_shots_ip ON page_shots(ip);

-- remediation hub: one row per remediation action (grouped findings), with owner / SLA / status tracking
CREATE TABLE IF NOT EXISTS remediation (
  sig TEXT PRIMARY KEY, title TEXT, severity TEXT, category TEXT, owner TEXT DEFAULT '',
  status TEXT DEFAULT 'open', due_at TEXT, note TEXT DEFAULT '', created_at TEXT, updated_at TEXT);

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);

-- remote scanner workers: a machine you control polls the console for a queued seed, runs the same scan
-- pipeline locally, and posts the results back. Only the SHA-256 hash of the node token is stored.
CREATE TABLE IF NOT EXISTS scanner_nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, token_hint TEXT,
  created_at TEXT, created_by TEXT, last_seen_at TEXT, last_ip TEXT, version TEXT,
  status TEXT DEFAULT 'offline', note TEXT);

-- one scan handed to one scanner node. `progress` is the worker's last heartbeat (phase, counts, live rows);
-- `result` is the small summary kept after ingest. Cancellation is cooperative: the worker polls and stops its
-- own local scan at its next safe checkpoint.
CREATE TABLE IF NOT EXISTS remote_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, node_id INTEGER NOT NULL, scan_id INTEGER, target_id INTEGER,
  mode TEXT, deep INTEGER DEFAULT 0, policy TEXT, asset_ips TEXT,
  status TEXT DEFAULT 'queued', created_at TEXT, started_at TEXT, finished_at TEXT, heartbeat_at TEXT,
  message TEXT, progress TEXT, cancel_requested INTEGER DEFAULT 0, result TEXT,
  FOREIGN KEY(node_id) REFERENCES scanner_nodes(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS ix_remote_jobs_node ON remote_jobs(node_id, status, id);
CREATE INDEX IF NOT EXISTS ix_remote_jobs_status ON remote_jobs(status, id);
CREATE INDEX IF NOT EXISTS ix_remote_jobs_target ON remote_jobs(target_id, status);
"""

DEFAULT_SETTINGS = {
    # ---- pipeline ----
    "passive_enabled": "1",                # phase 1: passive lookup from internet databases (no packets to the target)
    "passive_sources": "internetdb,crtsh,alienvault,virustotal,abuseipdb,leakix,urlhaus",  # which passive sources to try
    "fast_enabled": "1",                   # phase 2: fast SYN/top-port discovery (naabu, masscan or nmap without -sV)
    "full_sweep_days": "30",               # every seed/host gets a full 1-65535 TCP sweep this often; other scans sweep the top ports
    "full_sweep_one_stage_max": "256",     # a range up to this many addresses gets ONE masscan pass of all 65,535 ports on every address
    "full_sweep_live_only": "1",           # on a range, give the 65,535-port sweep only to hosts that answer a top port or are already known (0 = every address)
    "weekly_scan_enabled": "0",            # the Weekly scan policy: re-scan every enabled seed 7 days after its last scan
    "nuclei_template_update": "1",         # refresh nuclei's detection templates on a schedule (they are baked into the image at build)
    "nuclei_template_days": "7",           # how often the nuclei templates are refreshed
    "deep_recheck_hours": "12",            # a host whose measured service set is unchanged gets its slow engines
                                           # (nuclei / web+TLS / crawl / screenshots) this often, not every scan; 0 = every scan
    "warm_top_ports": "1000",              # ports in the top-port sweep (nmap's frequency ranking) plus the major/telecom set
    "fast_rate": "3000",                   # discovery rate (packets/sec): 10k lost ports on a 1-host test; 2-3k found every port on repeat runs
    "tcp_discovery_engine": "masscan",     # one engine by default (masscan: fastest raw SYN sweep); naabu or both are optional
    "discovery_shard_ips": "65536",        # split a single range seed larger than this into shards swept in parallel (0 = never shard)
    "udp_enabled": "1",                    # phase 3b: UDP service discovery + version via nmap -sU on the UDP port set
    "udp_ports": "",                       # extra UDP ports to probe (comma list); always probes the built-in major + telecom UDP set
    "tcp_major_ports": "",                 # TCP ports nmap always verifies on a live host (empty = the built-in major + telecom list)
    "udp_major_ports": "",                 # UDP ports the UDP pass probes (empty = the built-in major + telecom list)
    "verify_major_ports": "1",             # always version-verify the major TCP ports (22,21,25,…) on a live host even if discovery missed them
    "active_enabled": "1",                 # phase 3: active service/version scan + nuclei templates
    "auto_scan_minutes": "1",              # background scheduler on (1) / off (0): each seed runs when its own repeat is due
    # ---- alerts ----
    "alert_new_port": "1",                 # raise an alert when a new open port appears
    "alert_new_vuln": "1",                 # raise an alert on a new vulnerability
    "alert_new_subdomain": "1",            # raise an alert when a new sub-domain appears on an already-mapped target
    "alert_new_host": "1",                 # raise an alert when a host first appears, comes back online, or drops offline
    "alert_min_vuln_severity": "medium",   # lowest vuln severity that raises an alert
    "alert_cert_days": "30",               # warn when a TLS certificate expires within this many days
    "webhook_url": "",                     # optional: POST alerts here (Slack-compatible / generic JSON)
    # ---- alert delivery: Microsoft Teams + Splunk HEC ----
    "notify_teams": "1",                   # send alerts whenever the Teams webhook is configured
    "teams_webhook_url": "",               # the Teams channel connector URL
    "notify_splunk": "1",                  # send alerts whenever Splunk HEC is configured
    "splunk_hec_url": "",                  # e.g. https://splunk.example.com:8088
    "splunk_hec_token": "",                # Splunk HEC token
    "splunk_index": "main",                # Splunk index to write to
    "splunk_sourcetype": "easm:alert",     # Splunk sourcetype
    "splunk_verify": "0",                  # verify the Splunk server's TLS certificate
    # ---- outside integrations (easm/integrations.py) ----
    "jira_enabled": "0",                   # ticketing: Jira (Cloud: e-mail + API token; Server/DC: personal access token)
    "jira_url": "",                        # e.g. https://yourcompany.atlassian.net
    "jira_email": "",                      # Jira Cloud account e-mail (leave empty for a Server/DC personal access token)
    "jira_token": "",                      # Jira API token / personal access token
    "jira_project": "",                    # project key tickets are created in, e.g. SEC
    "jira_issue_type": "Task",             # issue type name
    "jira_verify": "1",                    # verify the Jira server's TLS certificate
    "servicenow_enabled": "0",             # ticketing: ServiceNow Table API
    "servicenow_url": "",                  # e.g. https://yourinstance.service-now.com
    "servicenow_user": "",
    "servicenow_pass": "",
    "servicenow_table": "incident",        # table records are created in
    "servicenow_verify": "1",
    "ticket_auto_enabled": "0",            # auto-rule: ticket new confirmed findings at or above the severity below
    "ticket_auto_system": "jira",          # jira | servicenow
    "ticket_auto_min_severity": "critical",
    "siem_splunk_enabled": "0",            # SIEM export: push new changes + findings over the Splunk HEC settings above
    "siem_webhook_enabled": "0",           # SIEM export: push the same events to a generic JSON webhook
    "siem_webhook_url": "",
    "siem_webhook_secret": "",             # optional HMAC-SHA256 key; signature sent as X-EASM-Signature
    "siem_push_minutes": "15",             # how often new events are pushed
    "export_enabled": "0",                 # scheduled inventory export to <data>/exports
    "export_hours": "24",
    "export_format": "csv",                # csv | json | both
    "export_keep": "30",                   # files kept per export kind
    "report_enabled": "0",                 # scheduled summary report through the alert channels (webhook / Teams / Splunk)
    "report_hours": "168",
    # ---- engines & tools ----
    "enrich_enabled": "1",                 # web & TLS enrichment after the active scan (httpx, tlsx, sslscan)
    "httpx_enabled": "1",                  # web probe: status, title, server, technologies, CDN, security headers
    "tlsx_enabled": "1",                   # certificate facts for TLS ports
    "sslscan_enabled": "1",                # protocol / cipher audit, Heartbleed
    "testssl_enabled": "1",                # fast protocol and cipher checks on the first TLS port per host
    "nikto_enabled": "1",                  # bounded safe web checks on up to two web ports per discovered host (installed in image)
    "screenshot_enabled": "1",             # capture a page screenshot of each web service (httpx + local Chrome)
    "subfinder_enabled": "1",              # passive sub-domain discovery for domain targets
    "amass_enabled": "0",                  # OWASP Amass passive sub-domain enumeration for domain targets
    "bbot_enabled": "0",                   # BBOT recursive recon engine in the passive/recon phase (easm/bbot_engine.py)
    "bbot_preset": "aether-free",          # "aether-free" = keyless modules that do what Aether's pipeline does not (bbot_engine); or BBOT preset names
    "bbot_active": "0",                    # allow BBOT's active modules — off means BBOT stays passive
    "bbot_modules": "",                    # extra BBOT modules to enable (-m)
    "bbot_exclude_modules": "",            # BBOT modules to exclude (-em)
    "bbot_timeout": "180",                 # seconds per seed before BBOT is stopped (partial results are kept). The
                                           # duplicate modules that used to eat a 900 s budget are dropped (bbot_engine)
    "dnsx_enabled": "1",                   # resolve the discovered sub-domains
    "takeover_enabled": "1",               # check resolved CNAMEs for dangling subdomain-takeover candidates
    "takeover_http": "1",                  # also HTTP-probe each candidate to confirm the unclaimed fingerprint
    # ---- newly wired engines ----
    "asnmap_enabled": "1",                 # expand an ASN / org seed to its announced CIDRs before scanning
    "pdcp_key": "",                        # optional free ProjectDiscovery Cloud key (needed for asnmap org lookups)
    "katana_enabled": "1",                 # crawl live web services for endpoints, feed them to nuclei
    "theharvester_enabled": "0",           # theHarvester OSINT (sub-domains + emails) for domain targets (installed from GitHub)
    "wafw00f_enabled": "1",                # WAF fingerprint on web hosts (use if installed)
    "whatweb_enabled": "1",                # WhatWeb technology fingerprint on web hosts (use if installed)
    "cdncheck_enabled": "1",               # cdncheck CDN/WAF classification (use if installed)
    "mapcidr_enabled": "1",                # slice large CIDR/range seeds into shards so discovery runs in parallel
    # ---- concurrency (the effective deep-scan model) ----
    "scan_target_workers": "2",            # how many seed targets to scan in parallel (multi-seed speed)
    "passive_workers": "4",                # parallel passive internet-DB lookups across IPs
    "deep_workers": "6",                  # bounded worker pool size for the deep phase (nuclei / katana / enrich)
    # ---- free passive OSINT sources (keyless unless a free key is supplied) ----
    "osint_hackertarget": "1",             # hackertarget.com host search (keyless, rate-limited)
    "osint_wayback": "1",                  # Wayback Machine CDX host extraction (keyless)
    "osint_certspotter": "1",              # Cert Spotter certificate transparency (keyless free tier)
    "osint_anubis": "1",                   # Anubis sub-domain DB (anubisdb.com, keyless)
    "osint_rapiddns": "1",                 # RapidDNS.io sub-domain list (keyless HTML table)
    "gau_enabled": "1",                    # gau: hostnames from Wayback/CommonCrawl/OTX/urlscan URL archives (slow, ~100 s)
    "osint_alienvault": "1",               # AlienVault OTX passive DNS — only runs when otx_key is set (anonymous calls get HTTP 429)
    "otx_key": "",                         # free AlienVault OTX API key; required for this source to return anything
    "nmap_vuln_scripts": "1",              # nmap verify also runs vulners / ssl-heartbleed / smb-protocols (safe NSE)
    "vulners_min_cvss": "4.0",             # vulners lists CVEs at or above this CVSS for a detected version
    "vt_key": "",                          # optional free VirusTotal API v3 key; the on/off switch is passive_sources
    "securitytrails_key": "",              # optional free-tier SecurityTrails API key
    "chaos_key": "",                       # optional free ProjectDiscovery Chaos API key
    "urlscan_key": "",                     # optional free urlscan.io API key
    # ---- tag library: custom tags offered when tagging seeds and assets (JSON array of names) ----
    "tag_library": "[]",
    # ---- deep vulnerability scan cadence (Nessus or OpenVAS) ----
    "deep_scan_engine": "openvas",          # nessus | openvas | nessus,openvas | off — which deep vuln scanner(s) to drive (Nessus kept, switched off)
    "first_scan_deep": "1",                # run a deep vuln scan automatically on a target's first scan
    "deep_scan_biweekly": "1",             # re-run the deep vuln scan every 14 days automatically
    # ---- OpenVAS / Greenbone GVM (free deep scanner), GMP over TLS ----
    "openvas_enabled": "1",
    "openvas_host": "127.0.0.1",
    "openvas_port": "9390",
    "openvas_user": "",
    "openvas_pass": "",
    "openvas_config": "Full and fast",     # GVM scan config name
    "enrich_workers": "4",                 # parallel hosts during web & TLS enrichment
    "nuclei_enabled": "1",                 # use nuclei for web vulns when it is installed
    "nmap_enabled": "1",                   # use nmap when it is installed (off or absent → the active phase is skipped, never simulated)
    "os_detect_enabled": "1",              # nmap -O OS / device fingerprint on the live-host set (needs raw sockets)
    "rate_limit": "1000",                  # nmap --min-rate cap, packets/sec
    "host_timeout": "420",                  # nmap --host-timeout (sec): give up on a filtered host instead of hanging
    "port_close_misses": "2",              # consecutive authoritative scans a port/finding must be missing before it is closed/fixed
    "default_scanner_id": "",              # remote-only console (EASM_SCAN_MODE=remote): the scanner that gets every scan; empty = least busy online one
    "artifacts_enabled": "1",              # record every command a scan runs (Scan Artifacts); 0 records nothing, live or stored
    "artifact_max_kb": "64",                # per-command output tail kept in scan_artifacts (0 disables persistence)
    "artifact_max_rows": "2000",            # most command rows one scan may persist (live view keeps the latest 200)
    "artifact_max_mb": "16",                # most output bytes one scan may persist, across all of its commands
    "artifact_retention_days": "30",       # prune stored command artifacts older than this; live scan view is unaffected
    "max_tool_procs": "12",                # process-wide cap on concurrent heavy scan tools (nmap/masscan/naabu/nuclei) across all scans
    "scan_exclusions": "",                 # never send packets here: comma/space list of IPs, CIDRs or a-b ranges (overrides any seed)
    "cdn_skip_full_sweep": "1",            # cdncheck IPs before the sweep; CDN / shared-edge IPs get the top-port sweep only
    # ---- scale (large ranges) ----
    "passive_max_ips": "8192",             # above this scope size the passive per-IP phase is skipped (it cannot do lakhs)
    "max_scope": "16777216",               # largest scope (addresses) a single target may hold (default /8 = 16.7M)
    "screenshot_cap": "60",                # most web screenshots to capture per scan (keeps big scans bounded)
    "page_shots_per_host": "8",            # extra screenshots of crawled pages per web host (0 = service landing page only)
    "mirror_pages_per_host": "100",        # pages the site mirror keeps per web host (the mirror stores each page's HTML)
    "max_concurrent_scans": "3",           # how many scans may run at the same time
    # ---- passive internet databases ----
    "nvd_max_lookups": "10",               # CVEs per scan scored by a NIST NVD CVSS lookup (its limit: 5 req/30s keyless, 50 with a key); answers cache for a day, so later scans pick up the rest
    "nvd_api_key": "",                     # optional NIST NVD API key (higher rate limits, otherwise 5 req / 30s)
    "abuseipdb_key": "",                   # optional free AbuseIPDB API key (reputation + geolocation, 1k lookups/day)
    "leakix_key": "",                      # optional free LeakIX API key (breach / exposure data, generous limits)
    "urlhaus_key": "",                     # free URLhaus API key (malicious URLs / payloads; abuse.ch requires a key on every call)
    # ---- Nessus (Community now; Professional when a licence is added), REST API on :8834 ----
    "nessus_enabled": "0",
    "nessus_url": "https://127.0.0.1:8834",
    "nessus_access_key": "",
    "nessus_secret_key": "",
    "nessus_user": "",                     # alternative to keys: cookie login
    "nessus_pass": "",
    "nessus_policy": "",                   # scan policy / template UUID (Community: "Basic Network Scan")
    "nessus_verify": "0",                  # verify the TLS certificate of the Nessus server
    # ---- single sign-on: OpenID Connect (Entra ID / Azure AD, Okta, Keycloak — any OIDC issuer) ----
    "sso_enabled": "0",                      # off until an issuer and client are configured; local password login always stays on
    "sso_label": "Entra ID",                 # the name shown on the sign-in button
    "sso_issuer": "",                        # e.g. https://login.microsoftonline.com/<tenant-id>/v2.0 — metadata is discovered from here
    "sso_client_id": "",                     # the app registration's (client) application ID
    "sso_client_secret": "",                 # the app registration's client secret; sealed at rest, never returned by the API
    "sso_scopes": "openid profile email",    # scopes requested; groups need the Group.Read.All app consent in Entra for the claim to appear
    "sso_auto_provision": "1",               # first sign-in creates the account with the default role below
    "sso_default_role": "viewer",            # role given to a provisioned account an admin has not promoted yet
    "sso_allowed_groups": "",                # comma-separated IdP group object IDs or names that may sign in at all (empty = no group gate)
    "sso_analyst_groups": "",                # retired with the analyst role (kept so old settings still load); ignored
    "sso_admin_groups": "",                  # members of any of these get the admin role on every sign-in
    "sso_allowed_domains": "",               # comma-separated e-mail domains allowed to sign in (empty = any domain the IdP vouches for)
    "sso_verify_tls": "1",                   # verify the IdP's TLS certificate on the token and JWKS endpoints
    "sso_provider": "entra",                 # entra | adfs | okta | keycloak | oidc — picks the setup form and the defaults below
    "sso_ca_pem": "",                        # PEM CA certificate(s) the IdP's TLS chains to (AD FS on an internal PKI); empty = system CAs
    # ---- asset context from the main console (read-only) ----
    "console_db": "",                      # optional read-only path to the main console DB for asset context
    "ctx_inventory": "1",                  # LOB / MSP / node type / OS from the inventory
    "ctx_matrix": "1",                     # communication-matrix rules that expose this IP
    "ctx_detections": "1",                 # CrowdStrike detections + Spotlight findings for the asset
}

# Settings keys that hold a credential. They are stored like any other setting, but the API returns SECRET_MASK
# instead of the value (server.py masks on the way out and ignores the mask on the way in), so a key never
# leaves the process in a response body, browser cache, proxy log or support screenshot.
SECRET_SETTINGS = frozenset({
    "vt_key", "otx_key", "urlscan_key", "securitytrails_key", "chaos_key",
    "pdcp_key", "nvd_api_key", "abuseipdb_key", "leakix_key", "urlhaus_key",
    "nessus_access_key", "nessus_secret_key", "nessus_pass", "splunk_hec_token", "openvas_pass",
    # a Slack / Teams / generic webhook URL carries the delivery token in its path, so the URL itself is a credential
    "webhook_url", "teams_webhook_url",
    # outside integrations (easm/integrations.py)
    "jira_token", "servicenow_pass", "siem_webhook_url", "siem_webhook_secret",
    # single sign-on (easm/sso.py)
    "sso_client_secret",
})
SECRET_MASK = "********"


def init_db():
    c = get_conn()
    c.executescript(SCHEMA)
    # retire settings whose engine no longer exists, so an upgraded DB cannot carry (or the API leak) config nothing reads
    for dead in ("shodan_key", "censys_id", "censys_secret", "sn1per_enabled", "sn1per_path", "sn1per_mode",
                 "reconng_enabled", "osint_urlscan", "osint_virustotal", "scan_profile", "hibp_key"):
        c.execute("DELETE FROM settings WHERE key=?", (dead,))
    # the campaign access key was never read by any engine, so a pasted credential sat in a plaintext column and came
    # back on every list call; the form no longer asks, and values saved before that are dropped
    c.execute("UPDATE pentest_campaigns SET access_key='' WHERE COALESCE(access_key,'')<>''")
    c.execute("UPDATE leaked_creds SET password_hint='' WHERE COALESCE(password_hint,'')<>''")
    c.execute("UPDATE targets SET profile='standard' WHERE lower(COALESCE(profile,''))='telco'")
    passive = c.execute("SELECT value FROM settings WHERE key='passive_sources'").fetchone()
    if passive:
        allowed = {"internetdb", "crtsh", "virustotal", "alienvault", "abuseipdb", "leakix", "urlhaus"}
        parts = {part.strip().lower() for part in str(passive[0] or "").split(",") if part.strip()}
        # only rewrite when the stored list holds names the pipeline no longer knows (legacy junk)
        if parts - allowed:
            normalized = ",".join(sorted(parts & allowed) or ["internetdb"])
            c.execute("UPDATE settings SET value=? WHERE key='passive_sources'", (normalized,))
    # lightweight migrations for columns added after a DB was first created
    cols = {r[1] for r in c.execute("PRAGMA table_info(vulns)")}
    for col, decl in [("category", "TEXT"), ("kev", "INTEGER DEFAULT 0"), ("epss", "REAL DEFAULT 0"), ("remediation", "TEXT"), ("remark", "TEXT")]:
        if col not in cols:
            c.execute(f"ALTER TABLE vulns ADD COLUMN {col} {decl}")
    # NOTE: 'accepted' (risk accepted) and 'in-progress' are distinct triage states the API and UI both offer. An older
    # build rewrote every 'accepted' row to 'in-progress' on each start-up, silently undoing risk acceptances.
    if "miss_count" not in cols:  # consecutive authoritative scans that did not re-observe an open finding
        c.execute("ALTER TABLE vulns ADD COLUMN miss_count INTEGER DEFAULT 0")
    pcols = {r[1] for r in c.execute("PRAGMA table_info(ports)")}
    if "source" not in pcols:  # which engine found the port: passive | discovery | active
        c.execute("ALTER TABLE ports ADD COLUMN source TEXT")
    if "miss_count" not in pcols:  # consecutive authoritative scans that did not re-observe an open port
        c.execute("ALTER TABLE ports ADD COLUMN miss_count INTEGER DEFAULT 0")
    if "extrainfo" not in pcols:  # nmap's version extra-info — where a banner names its own OS ("... Ubuntu 2ubuntu2.13")
        c.execute("ALTER TABLE ports ADD COLUMN extrainfo TEXT")
    wcols = {r[1] for r in c.execute("PRAGMA table_info(web)")}
    if "source" not in wcols:  # same provenance for the fingerprinted web service (httpx | tlsx | nmap | passive)
        c.execute("ALTER TABLE web ADD COLUMN source TEXT")
    tcols = {r[1] for r in c.execute("PRAGMA table_info(targets)")}
    if "surface" not in tcols:
        c.execute("ALTER TABLE targets ADD COLUMN surface TEXT DEFAULT 'external'")
    if "last_full_sweep_at" not in tcols:  # when the seed's full 1-65535 sweep last ran; drives the full/top cadence
        c.execute("ALTER TABLE targets ADD COLUMN last_full_sweep_at TEXT")
    if "last_deep_scan_at" not in tcols:  # biweekly deep-scan cadence tracking
        c.execute("ALTER TABLE targets ADD COLUMN last_deep_scan_at TEXT")
    if "lob" not in tcols:  # line of business for the seed (alongside owner/tags)
        c.execute("ALTER TABLE targets ADD COLUMN lob TEXT DEFAULT ''")
    if "created_by" not in tcols:  # who added the seed (distinct from `owner`, which is the asset's business owner)
        c.execute("ALTER TABLE targets ADD COLUMN created_by TEXT DEFAULT 'aether.admin'")
    if "scanner_id" not in tcols:  # the remote scanner every scan of this seed runs on (NULL = the default choice)
        c.execute("ALTER TABLE targets ADD COLUMN scanner_id INTEGER")
    scols = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
    if "asset_ips" not in scols:
        c.execute("ALTER TABLE scans ADD COLUMN asset_ips TEXT")
    from . import policy   # scan policies: their table and scans.policy (lazy import: policy imports db)
    policy.init_schema(c)
    hcols = {r[1] for r in c.execute("PRAGMA table_info(hosts)")}
    for col in ("asn", "asn_holder", "netname", "country", "org", "identity_at"):  # whois / ASN identity per host
        if col not in hcols:
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} TEXT")
    if "watched" not in hcols:  # analyst star / watchlist flag; filterable in the asset table
        c.execute("ALTER TABLE hosts ADD COLUMN watched INTEGER DEFAULT 0")
    # created after the migration above: on an older DB the SCHEMA pass would reference a column that does not exist yet
    c.execute("CREATE INDEX IF NOT EXISTS ix_hosts_watched ON hosts(watched, up)")
    # deep-pass freshness: the fingerprint of the service set the last slow engines (nuclei / web+TLS / crawl) were
    # run against, and when. An unchanged fingerprint within deep_recheck_hours lets the next scan skip them.
    for col, decl in (("deep_fp", "TEXT"), ("deep_at", "TEXT")):
        if col not in hcols:
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} {decl}")
    wcols = {r[1] for r in c.execute("PRAGMA table_info(web)")}
    for col, decl in (("body_hash", "TEXT"), ("favicon_hash", "INTEGER"), ("snapshot_path", "TEXT"), ("login_form", "INTEGER DEFAULT 0")):
        if col not in wcols:   # page snapshot: text hash for change detection, favicon hash, HTML copy, login form
            c.execute(f"ALTER TABLE web ADD COLUMN {col} {decl}")
    if "miss_count" not in wcols:  # a fingerprint not re-observed by a scan that ran httpx ages out, like a port
        c.execute("ALTER TABLE web ADD COLUMN miss_count INTEGER DEFAULT 0")
        # one-time backlog: the table is upsert-only, so fingerprints left on ports a later scan closed were still
        # counted as live web surface. Only rows whose port is explicitly closed count: a missing, 'claimed' or
        # 'unverified' port row proves nothing about the service.
        c.execute("""DELETE FROM web WHERE EXISTS (SELECT 1 FROM ports p WHERE p.ip=web.ip AND p.port=web.port
                     AND p.proto='tcp' AND p.state='closed')""")
    pcols = {r[1] for r in c.execute("PRAGMA table_info(page_shots)")}
    for col, decl in (("html_path", "TEXT"), ("body_hash", "TEXT"), ("size", "INTEGER"), ("content_type", "TEXT")):
        if col not in pcols:   # site mirror: each crawled page's HTML (gzipped), its text hash and size
            c.execute(f"ALTER TABLE page_shots ADD COLUMN {col} {decl}")
    if "owner" not in hcols:  # per-asset owner and line of business; they override the seed's when set
        c.execute("ALTER TABLE hosts ADD COLUMN owner TEXT")
    if "lob" not in hcols:
        c.execute("ALTER TABLE hosts ADD COLUMN lob TEXT")
    if "full_sweep_at" not in hcols:  # last all-port (1-65,535) sweep that covered this host; a newcomer gets one
        c.execute("ALTER TABLE hosts ADD COLUMN full_sweep_at TEXT")
    if "attribution" not in hcols:  # discovery attribution review: unverified | owned | third-party | out-of-scope
        c.execute("ALTER TABLE hosts ADD COLUMN attribution TEXT DEFAULT 'unverified'")
    if "whois" not in hcols:  # full RDAP/whois + BGP record per host, stored as JSON at identity time
        c.execute("ALTER TABLE hosts ADD COLUMN whois TEXT")
    if "os_source" not in hcols:  # how the OS was learned: nmap (fingerprint) | banner (inferred from a service)
        c.execute("ALTER TABLE hosts ADD COLUMN os_source TEXT")
    if "miss_count" not in hcols:  # consecutive authoritative scans in which this live host did not answer
        c.execute("ALTER TABLE hosts ADD COLUMN miss_count INTEGER DEFAULT 0")
    if "cdn" not in hcols:  # CDN / shared-edge provider (cdncheck) — such IPs are not given full-port sweeps
        c.execute("ALTER TABLE hosts ADD COLUMN cdn TEXT")
    if "tags" not in hcols:  # user-assigned custom tags (comma separated), shown as an optional table column
        c.execute("ALTER TABLE hosts ADD COLUMN tags TEXT DEFAULT ''")
    sdcols = {r[1] for r in c.execute("PRAGMA table_info(subdomains)")}
    if "attribution" not in sdcols:
        c.execute("ALTER TABLE subdomains ADD COLUMN attribution TEXT DEFAULT 'unverified'")
    acols = {r[1] for r in c.execute("PRAGMA table_info(alerts)")}
    if "remark" not in acols:
        c.execute("ALTER TABLE alerts ADD COLUMN remark TEXT")
    ncols = {r[1] for r in c.execute("PRAGMA table_info(scanner_nodes)")}
    if ncols and "tools" not in ncols:  # tools the worker reported it has installed (JSON list) and its hostname
        c.execute("ALTER TABLE scanner_nodes ADD COLUMN tools TEXT")
        c.execute("ALTER TABLE scanner_nodes ADD COLUMN hostname TEXT")
        c.execute("ALTER TABLE scanner_nodes ADD COLUMN token_rotated_at TEXT")
    chcols = {r[1] for r in c.execute("PRAGMA table_info(changes)")}
    if "remark" not in chcols:  # closure remark for change-type events
        c.execute("ALTER TABLE changes ADD COLUMN remark TEXT")
    # Ports that only a third-party database claims (InternetDB, OSINT) are 'claimed', not 'open': open-port totals
    # count what our own engines measured. Idempotent — a port an active engine confirms is re-stated 'open' by the scan.
    passive_sql, passive_prm = evidence.clause("source", "passive")
    c.execute(f"UPDATE ports SET state='claimed' WHERE state='open' AND {passive_sql}", passive_prm)
    # An older cache bug stored a source's name list as its string repr, so every character ("a", ")", "'") became a
    # "subdomain". Writers validate names now; drop the rows that slipped in before that.
    host_ok = re.compile(r"^(?=.{4,253}$)([a-z0-9_*](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")
    junk = [h for (h,) in c.execute("SELECT DISTINCT host FROM subdomains").fetchall()
            if not host_ok.match(str(h or "").strip().lower())]
    for h in junk:
        c.execute("DELETE FROM subdomains WHERE host=?", (h,))
    for k, v in DEFAULT_SETTINGS.items():
        c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?,?)", (k, v))
    # Jobs are process-local; a running row after restart has no worker left to finish it.
    c.execute("UPDATE scans SET status='error', message=COALESCE(NULLIF(message,''), 'Interrupted when the scan service restarted') WHERE lower(status)='running'")
    # Older builds appended the engine to a row's `source` on every scan without de-duplicating, so a port can read
    # "internetdb+internetdb+masscan+naabu+internetdb+masscan+naabu+nessus". The token list is a set, so rewrite any
    # stored string that still repeats (or malforms) a token — the writers are fixed, the rows are not.
    for table in ("ports", "web", "vulns", "subdomains"):
        for rid, val in c.execute(f"SELECT rowid AS rid, source FROM {table} WHERE COALESCE(source,'')<>''").fetchall():
            parts = [p for p in re.split(r"[+,]", str(val or "")) if p.strip()]
            fixed = evidence.merge(val)
            # only collapse a repeat: a string that lost tokens to a malformed fragment is left as it is, so a broken
            # row stays visible instead of being silently emptied.
            if fixed and fixed != val and len(fixed.split("+")) < len(parts):
                c.execute(f"UPDATE {table} SET source=? WHERE rowid=?", (fixed, rid))
    backfill_os()
    c.commit()
    try:
        from . import auth   # users / sessions / audit_log live with the auth module (imported late: auth imports db)
    except ImportError:      # the remote-scanner image ships without the console's login code
        auth = None
    if auth:
        auth.init_schema(c)


_OS_RANK = {"nessus": 3, "nmap": 2, "banner": 1}


def better_os(prev_os, prev_src, new_os, new_src):
    """Keep the stronger OS claim: Nessus's native fingerprint > nmap -O > an inference from a service banner.
    A weaker source never replaces a stronger one, but a stronger one always replaces a weaker one."""
    if not new_os:
        return (prev_os or "", prev_src or "") if prev_os else ("", "")
    if prev_os and _OS_RANK.get(prev_src or "", 0) > _OS_RANK.get(new_src or "", 0):
        return prev_os, prev_src
    return new_os, new_src


def backfill_os():
    """Name the OS for a host whose services announce one, when no fingerprint was ever obtained.

    Most firewalled hosts give nmap nothing to fingerprint, yet their own banners carry the distribution
    (`Apache/2.4.7 (Ubuntu)`). The result is stored as os_source='banner' so the UI presents it as an inference.
    Run at startup and after every scan — a later web/TLS phase often learns the banner the port phase missed."""
    c = get_conn()
    hosts = [r["ip"] for r in c.execute("SELECT ip FROM hosts WHERE COALESCE(os_guess,'')=''").fetchall()]
    for ip in hosts:
        texts = ["".join(str(x or "") for x in row) for row in c.execute(
            "SELECT service, product, version, extrainfo FROM ports WHERE ip=?", (ip,))]
        texts += ["".join(str(x or "") for x in row) for row in c.execute("SELECT server, tech FROM web WHERE ip=?", (ip,))]
        name = osmap.from_texts(texts)
        if name:
            c.execute("UPDATE hosts SET os_guess=?, os_source='banner' WHERE ip=? AND COALESCE(os_guess,'')=''", (name, ip))
    return len(hosts)


# ------------------------------------------------------------------ credentials at rest (Fernet / AES-128-CBC + HMAC)
_FERNET = {"f": None, "checked": False}


def _fernet():
    """The cipher for stored credentials. Key: EASM_SECRET_KEY (a Fernet key) when set, else a random key file beside
    the database, created owner-only (0600) on first use. Losing the key means re-entering the credentials."""
    if _FERNET["f"] is None:
        from cryptography.fernet import Fernet
        key = os.environ.get("EASM_SECRET_KEY", "").strip().encode()
        if not key:
            path = os.path.join(os.path.dirname(DB_PATH), "secret.key")
            if not os.path.exists(path):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(Fernet.generate_key())
            with open(path, "rb") as fh:
                key = fh.read().strip()
        _FERNET["f"] = Fernet(key)
    return _FERNET["f"]


def _seal(value):
    return "enc:" + _fernet().encrypt(str(value).encode()).decode()


def _open(value):
    if not str(value).startswith("enc:"):
        return value          # stored before encryption existed; re-sealed by _seal_existing()
    try:
        return _fernet().decrypt(str(value)[4:].encode()).decode()
    except Exception:  # noqa: BLE001 — a key change must not crash the app; the credential is simply unusable
        return ""


def _seal_existing(c):
    """One-time: seal any credential that is still stored in plain text."""
    if _FERNET["checked"]:
        return
    _FERNET["checked"] = True
    for r in c.execute("SELECT key, value FROM settings WHERE key IN (%s)" % ",".join("?" * len(SECRET_SETTINGS)), tuple(SECRET_SETTINGS)).fetchall():
        if r["value"] and not str(r["value"]).startswith("enc:"):
            c.execute("UPDATE settings SET value=? WHERE key=?", (_seal(r["value"]), r["key"]))
    c.commit()


def get_settings():
    c = get_conn()
    _seal_existing(c)
    s = dict(DEFAULT_SETTINGS)
    for r in c.execute("SELECT key, value FROM settings"):
        s[r["key"]] = _open(r["value"]) if r["key"] in SECRET_SETTINGS else r["value"]
    return s


def set_settings(vals):
    c = get_conn()
    for k, v in vals.items():
        stored = str(v)
        if k in SECRET_SETTINGS and stored and stored != SECRET_MASK:
            stored = _seal(stored)
        c.execute("INSERT INTO settings(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, stored))
    c.commit()


def save_intel(c, ip, intel):
    """Store threat-intel verdicts {source: record} for one address (record from sources.virustotal_ip & co)."""
    import json
    for src, d in (intel or {}).items():
        if not isinstance(d, dict):
            continue
        c.execute("""INSERT INTO threat_intel(ip, source, malicious, suspicious, harmless, undetected, reputation, data, fetched_at)
                     VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(ip, source) DO UPDATE SET malicious=excluded.malicious,
                     suspicious=excluded.suspicious, harmless=excluded.harmless, undetected=excluded.undetected,
                     reputation=excluded.reputation, data=excluded.data, fetched_at=excluded.fetched_at""",
                  (ip, src, int(d.get("malicious") or 0), int(d.get("suspicious") or 0), int(d.get("harmless") or 0),
                   int(d.get("undetected") or 0), int(d.get("reputation") or 0), json.dumps(d), iso()))


def intel_for(ips):
    """{ip: {source: record}} for these addresses."""
    import json
    out, ips = {}, list(ips)
    for i in range(0, len(ips), 500):
        ch = ips[i:i + 500]
        for r in rows(f"SELECT ip, source, data, fetched_at FROM threat_intel WHERE ip IN ({','.join('?' * len(ch))})", ch):
            try:
                d = json.loads(r["data"] or "{}")
            except (ValueError, TypeError):
                d = {}
            d["fetched_at"] = r["fetched_at"]
            out.setdefault(r["ip"], {})[r["source"]] = d
    return out


def rows(sql, params=()):
    return [dict(r) for r in get_conn().execute(sql, params).fetchall()]


def one(sql, params=()):
    r = get_conn().execute(sql, params).fetchone()
    return dict(r) if r else None


def ip_to_num(ip):
    try:
        a = ipaddress.ip_address(ip)
        return int(a) if a.version == 4 else None
    except ValueError:
        return None


def parse_scope(value):
    """A target's value -> (kind, [list of IP strings], count). Supports CIDR, a-b range, single IP, and host names.
    Large CIDRs are expanded lazily by the caller; here we validate and size them."""
    v = str(value or "").strip()
    if not v:
        return None, [], 0
    if "/" in v:
        try:
            net = ipaddress.ip_network(v, strict=False)
            return "cidr", net, net.num_addresses
        except ValueError:
            return None, [], 0
    if "-" in v and v.count(".") >= 3:
        try:
            a, b = v.split("-", 1)
            a = ipaddress.ip_address(a.strip())
            b = ipaddress.ip_address(b.strip()) if "." in b else ipaddress.ip_address(".".join(str(a).split(".")[:3] + [b.strip()]))
            # a reversed range (or one mixing v4/v6) used to size as zero/negative and slip past the max_scope check
            if a.version != b.version or int(b) < int(a):
                return None, [], 0
            return "range", (a, b), int(b) - int(a) + 1
        except ValueError:
            return None, [], 0
    try:
        ipaddress.ip_address(v)
        return "ip", [v], 1
    except ValueError:
        pass
    # every label must start and end with an alphanumeric: the old `[a-z0-9.-]+` pattern accepted "-iL.com", which a
    # scan tool's argv parser reads as an option rather than a target name
    if re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", v, re.I):
        return "host", [v], 1
    return None, [], 0


def iter_scope(value, cap=4096):
    """Yield up to `cap` IP strings for a target value (for the simulator and for feeding a scanner)."""
    kind, data, _ = parse_scope(value)
    n = 0
    if kind == "cidr":
        hosts = data.hosts() if data.num_addresses > 2 else iter(data)
        for ip in hosts:
            yield str(ip)
            n += 1
            if n >= cap:
                return
    elif kind == "range":
        a, b = data
        for i in range(int(a), min(int(b), int(a) + cap - 1) + 1):
            yield str(ipaddress.ip_address(i))
    elif kind in ("ip", "host"):
        yield from data
