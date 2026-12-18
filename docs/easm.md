# External ASM in the console

External ASM (EASM) runs inside the console. There is no separate EASM server, URL or sign-in: the backend serves it at
`/api/easm/*` behind the console's own sign-in, and the pages live under **External ASM** in the console.

## How it is built

- **Backend:** `backend/app/easm/` is the EASM server from the earlier standalone build, mounted into the console's FastAPI
  app by `app/easm/embedded.py`. It keeps its own SQLite database (inventory, scans, evidence, screenshots), because its
  data model and scan engine were written for it and it moves fast; the console's Postgres holds users, lines of
  business, the asset inventory and Vulnerability Management.
- **Access:** console roles map onto EASM rights: admin = full, analyst = everything except server settings, connectors,
  alert channels, scan policies, scanners, the audit log, deleting seeds or scan data, and VM push settings, viewer = read only, OEM/MSP = no access.
- **Scanning:** the console image has no scan tools (nmap, nuclei, httpx, subfinder and the rest). Real scans run on a
  scanner: the `easm-scanner` service in `docker-compose.yml` (built from `backend/Dockerfile.easm-scanner`) or the same
  image on any other machine that can reach the console.
- **Shared configuration:** saved queries, reference lists, workflows, alert rules, exposure policies, report
  definitions, saved views, tags, integrations and remediation templates are stored on the server (`/api/easm/config`)
  and shared by the team. The first person to open the pages after the upgrade uploads what their browser had.
- **Vulnerability Management link:** External ASM → Exposures → *Push to Vulnerability Management* imports open external
  findings into each line of business (LOB from the console inventory by IP, then the asset's LOB, then the seed's LOB,
  then the default LOB you pick). Each push is a complete import per LOB, so findings fixed outside close in VM on the
  next push. It can run after each finished scan (*Automatic*), checked every 2 minutes.

## Setup after pulling

1. Rebuild the backend image (new Python packages: `requests`, `cryptography`):
   `docker compose build backend && docker compose up -d backend`
2. No Alembic migration is needed for EASM. Its SQLite database is created at `EASM_DB_PATH`
   (`./data/easm/easm.db` on the host via the new volume) on first start.
3. Optional environment for the backend (`.env` or compose):
   - `EASM_SCAN_MODE` = `local` (default) or `remote`. Use `remote` once a scanner is registered, so scans are queued
     for it.
   - `EASM_PUBLIC_URL` = the console address the scanner uses to reach the backend, for example
     `https://vuln.example.internal`. Used in the scanner's setup text.
   - `EASM_SCANNER_IMAGE` = image name shown in the scanner's setup text (default `vuln-easm-scanner:latest`).
4. Add a scanner: External ASM → Scanners → *Add scanner*. Save the env text it shows as `data/easm-scanner.env`, then
   `docker compose --profile easm build easm-scanner && docker compose --profile easm up -d easm-scanner`. Set
   `EASM_SCAN_MODE=remote` for the backend and restart it. The scanner shows online within a minute.
5. Optional: in External ASM → Settings → Integrations add the API keys you use (Shodan, VirusTotal, AbuseIPDB, NVD and
   the rest). Each has a *Test* button.

## Pages

Overview, Insights, AI center · Assets, Graph (surface map), Screenshots · Exposures, Changes, Anomalies,
Shadow IT & leaks, Red team · Discovery & scope, Scans, Scanners · Query, Alerts & policies, Reports, Import feeds,
Integrations, Settings.

## Known limits

- Scan history in Scans shows the last 20 runs (the server has no paged history route yet).
- Workflows and report schedules are stored but not run by the server; the pages say so.
- Exposures filters in the browser and loads up to 10,000 findings, with a note when that limit is reached.
- Red-team campaigns review evidence that scans already collected; they send no traffic to targets.
