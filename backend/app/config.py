from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://vuln:vuln@db:5432/vuln_platform"

    # How many dedup_keys are scored concurrently. The wall in a prioritization run is the
    # per-vulnerability model call, not the database, so this is really "how many requests
    # will the Ollama host serve at once" - size it to the GPU, not to the CPU count. 1
    # restores the old strictly-sequential behaviour.
    ai_scoring_workers: int = 8
    upload_dir: str = "/data/uploads"
    # Largest accepted upload (MB). A 10-lakh-finding .nessus export is about 1.2 GB; uploads
    # stream to disk in 1 MB chunks, so the limit is about disk, not memory.
    max_upload_mb: int = 4096

    # --- Database pool and timeouts (app/db/session.py) ---------------------
    # 0 = size the pool from the scoring workers (max(10, ai_scoring_workers + 5)).
    db_pool_size: int = 0
    db_max_overflow: int = 20
    db_pool_timeout_seconds: int = 30
    db_pool_recycle_seconds: int = 1800
    # Statement timeout for API reads (GET requests, not exports or background jobs): a
    # runaway filter fails fast instead of holding a connection. 0 turns it off.
    api_statement_timeout_ms: int = 30000
    # Per-transaction work_mem for API reads: the list filters' bitmap scans and the
    # dashboards' hash aggregates stay in memory instead of going lossy / spilling to disk.
    api_work_mem_mb: int = 32
    # Requests slower than this are logged (method, path, status, seconds) as a warning, so the
    # slow ones can be found in the logs of a deployment. 0 turns it off.
    slow_request_log_seconds: float = 5.0
    # Postgres JIT compiles each query (~20 ms here) before running it - a loss for the
    # short, frequent queries of this app. Off for the app's connections unless set to true.
    db_jit: bool = False

    # --- Cache (app/cache.py) ----------------------------------------------
    # In-process TTL+LRU by default; REDIS_URL (with the redis client installed) shares it
    # between workers. CACHE_DISABLED=1 turns every cache off. See docs/architecture.md.
    cache_max_entries: int = 5000
    cache_max_mb: int = 256

    anthropic_api_key: str = ""  # legacy, no longer used - see app/prioritization/ollama_scorer.py
    ai_provider: str = "ollama"
    ai_model: str = "llama3.1"
    ollama_base_url: str = "http://host.docker.internal:11434"
    # Business/operational environment the AI reasons against when scoring & ranking - the
    # model uses this to weigh exploitability that is specific to how the estate is used
    # (e.g. a telecom operator: network elements, signaling/RAN exposure, customer-facing
    # services). Configurable at runtime in AI Settings.
    environment_context: str = (
        "Telecommunications (telco) network operator environment: network elements such as "
        "routers, firewalls, RAN/Core/IMS nodes and network management systems, with "
        "customer-facing services where an outage or compromise cascades across regions "
        "and subscribers."
    )
    epss_threshold: float = 0.10
    cvss_threshold: float = 7.0
    epss_api_base: str = "https://api.first.org/data/v1/epss"
    # EPSS daily bulk file (every scored CVE, gzipped CSV, ~250k rows). The scheduled refresh
    # loads it once a day instead of asking the API per CVE once the estate is large
    # (epss_refresh_mode "auto": bulk at >= epss_bulk_min_cves open CVEs; "bulk"; "api").
    epss_bulk_url: str = "https://epss.cyentia.com/epss_scores-current.csv.gz"
    epss_refresh_mode: str = "auto"
    epss_bulk_min_cves: float = 1000.0
    # Days of EPSS score history kept per CVE in our data (trend); 0 keeps none.
    epss_history_days: float = 365.0
    # NVD 2.0 - authoritative CVSS v3.1 + CWE. Keyless works (throttled); a free key raises
    # the rate limit ~10x. Enrichment only, never an exploit-evidence signal.
    nvd_api_base: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str = ""
    nvd_cache_ttl_hours: float = 168.0
    # CIRCL CVE lookup (cve.circl.lu): keyless, fast per-CVE JSON with a full reference list
    # (advisories, GHSA, GitHub, go.dev issue trackers, ...). Supplements NVD references when
    # surfacing PoC/advisory links for a CVE.
    circl_api_base: str = "https://cve.circl.lu/api/cve"
    circl_cache_ttl_hours: float = 168.0
    epss_cache_ttl_hours: float = 24.0
    kev_feed_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    kev_cache_ttl_hours: float = 24.0
    # Scheduled threat-intel refresh (app/prioritization/intel_refresh.py): every N hours pull
    # CISA KEV, EPSS for every CVE on an open vulnerability and missing NVD CVSS, then rescore
    # the open vulnerabilities whose KEV status / EPSS / CVSS moved. 0 turns the schedule off
    # (a manual refresh from the console still works).
    intel_refresh_interval_hours: float = 24.0
    osv_api_base: str = "https://api.osv.dev/v1/vulns"

    # --- Exploit intelligence feeds ---------------------------------------
    # Bulk, keyless "a public exploit/PoC exists" sources.
    exploitdb_csv_url: str = (
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
    )
    metasploit_modules_url: str = (
        "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
    )
    # ProjectDiscovery Nuclei templates index: one JSON object per line, keyed by CVE. A CVE
    # present here has a working detection/PoC template, which is the same "a public exploit
    # exists" signal as ExploitDB/Metasploit.
    nuclei_templates_url: str = (
        "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
    )
    # PoC-in-GitHub (nomi-sec): per-CVE JSON listing public PoC repositories, fetched lazily
    # for CVEs the bulk feeds missed. {year}/{cve} come from the CVE id itself.
    github_poc_url: str = (
        "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
    )
    exploit_ref_cache_ttl_hours: float = 24.0
    # VulnCheck KEV (superset of CISA KEV) - requires an API token to enable.
    vulncheck_api_key: str = ""
    vulncheck_kev_url: str = "https://api.vulncheck.com/v3/backup/vulncheck-kev"
    # Paged index of the same dataset, queried with lastModStartDate for the incremental
    # pulls between full backups (vulncheck_full_sync_days).
    vulncheck_index_url: str = "https://api.vulncheck.com/v3/index/vulncheck-kev"
    vulncheck_full_sync_days: float = 7.0
    # GreyNoise live active-exploitation telemetry - per-CVE, requires an API key.
    greynoise_api_key: str = ""
    greynoise_api_base: str = "https://api.greynoise.io/v2/cve"
    greynoise_cache_ttl_hours: float = 12.0
    github_poc_cache_ttl_hours: float = 168.0
    # trickest/cve: keyless per-CVE markdown listing public PoC repositories. Same signal as
    # PoC-in-GitHub, different index, so it catches repos nomi-sec misses. {year}/{cve} from the id.
    trickest_cve_url: str = (
        "https://raw.githubusercontent.com/trickest/cve/main/{year}/{cve}.md"
    )
    # Sploitus: aggregator of public exploits/PoCs. Keyless JSON search endpoint; best-effort
    # (rate-limited), a failure never fails scoring.
    sploitus_search_url: str = "https://sploitus.com/search"
    # AttackerKB (Rapid7): assessment/exploitability data - requires an API key to enable, inert
    # without one (like VulnCheck). Contributes weak PoC-level evidence.
    attackerkb_api_key: str = ""
    attackerkb_api_base: str = "https://api.attackerkb.com/v1/topics"
    poc_ref_cache_ttl_hours: float = 168.0

    # --- CrowdStrike Falcon ------------------------------------------------
    # API client (Falcon console > Support and resources > API clients and keys) with the
    # "Vulnerabilities: Read" scope for Spotlight. "Intel: Read" is optional and only used to
    # look up CVEs Spotlight has not seen on a sensor-managed host.
    # The base URL is per-cloud: api.crowdstrike.com (US-1), api.us-2.crowdstrike.com,
    # api.eu-1.crowdstrike.com, api.laggar.gcw.crowdstrike.com (US-GOV-1).
    crowdstrike_api_base: str = "https://api.crowdstrike.com"
    crowdstrike_client_id: str = ""
    crowdstrike_client_secret: str = ""

    # --- Scanner importers (app/ingestion/importers/) ----------------------
    # Credentials are secrets (settings_store.EXPLOIT_INTEL_SECRET_KEYS), entered on the
    # importer settings; the env values are the fallback. Never logged or returned.
    qualys_username: str = ""
    qualys_password: str = ""
    rapid7_username: str = ""
    rapid7_password: str = ""
    tenable_io_access_key: str = ""
    tenable_io_secret_key: str = ""

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from_address: str = ""
    smtp_use_tls: bool = True

    # --- Jira (remediation channel "jira") ----------------------------------
    # Env defaults; the Jira settings page stores DB overrides (app/settings_store.py).
    jira_server: str = ""
    jira_email: str = ""
    jira_api_token: str = ""
    jira_project_key: str = ""
    jira_issue_type: str = "Task"
    jira_sync_interval_seconds: int = 600

    # --- Microsoft Teams notifications -----------------------------------
    # Incoming-webhook / Workflows URL. A secret (the URL carries its own signature): masked
    # on read, settable on the Teams settings page.
    teams_webhook_url: str = ""

    # --- Remediation ticketing --------------------------------------------
    remediation_channel: str = "email"
    remediation_token_secret: str = "change-me-in-env"
    remediation_reply_to: str = ""
    remediation_token_ttl_days: int = 30
    remediation_mailbox_kind: str = "imap"
    remediation_imap_host: str = ""
    remediation_imap_user: str = ""
    remediation_imap_password: str = ""
    remediation_graph_tenant_id: str = ""
    remediation_graph_client_id: str = ""
    remediation_graph_client_secret: str = ""
    remediation_graph_mailbox: str = ""
    remediation_ingest_interval_seconds: int = 600
    remediation_sweep_interval_seconds: int = 3600
    remediation_reminders_before_escalation: int = 2


settings = Settings()
