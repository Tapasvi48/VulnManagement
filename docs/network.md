# Network: proxies, Zscaler and the connectivity test

The backend calls public feeds (CISA KEV, FIRST EPSS, NVD, CIRCL, ExploitDB on gitlab.com,
Metasploit / Nuclei / PoC-in-GitHub / trickest on raw.githubusercontent.com, CSAF advisories on
www.cisco.com, Siemens and Red Hat, Microsoft MSRC, OSV, GitHub advisories) and the integrations
you configure (CrowdStrike, Tenable.sc, ServiceNow, Jira). The backend verifies HTTPS first. By default,
anonymous GETs to supported public feed hosts can retry over HTTPS without verification
when the issuer is unknown. Requests carrying API keys still require a trusted certificate.
See [certificate settings](../certs/README.md) for the admin override and proxy setup.

## See what fails: the connectivity test

Console: **Configure > Threat intel feeds > Connectivity** (admins). One row per source with the
exact URL it calls, the proxy in use, and the result of the last test. **Test** (one row) or
**Test all** runs, with timings:

| Step | What it shows |
|---|---|
| DNS | the addresses the host resolves to (or "resolved by the proxy") |
| TCP / proxy CONNECT | a direct connection, or the proxy's answer to `CONNECT host:443` |
| TLS | the certificate chain the server presented: subject and issuer of each certificate |
| HTTP | the status of a real GET of the feed URL (no credentials are sent) |

The failure is put in plain words:

* **DNS failed** - the host does not resolve here. On a corporate network that usually means
  only the proxy can resolve public names: set `HTTPS_PROXY` (below).
* **Blocked by proxy (403)** / **(407)** - the proxy refuses this host (ask IT to allow it) or
  wants a login (`http://user:password@proxy:port`).
* **Certificate not trusted: issued by Zscaler Root CA** - Zscaler re-signs HTTPS. Trust its root:
  `pip install truststore` (the backend then uses the Windows / macOS certificate store, where IT
  installed the root) or put the root certificate in `certs/` (see `certs/README.md`). Restart.
* **Timed out** - a firewall drops the traffic, or a proxy is needed.
* **Offline mode on** - `PUBLIC_INTEL_OFFLINE=1`; public feeds are never contacted.
* **Skipped: marked unreachable after 3 failures, retry at HH:MM** - after three connection
  failures a public host is skipped for 15 minutes so scoring does not wait on timeouts. A test
  clears that mark for the host it tests; **Reset and retry all** clears it for every host.

API: `GET /api/system/connectivity`, `POST /api/system/connectivity/test {"source": "nvd"}` (no
body: all), `POST /api/system/connectivity/reset`.

## Corporate proxy

Python (httpx) reads the proxy from the environment only:

```bash
export HTTPS_PROXY=http://proxy.corp.example:8080      # user:password@ if it needs a login
export HTTP_PROXY=http://proxy.corp.example:8080
export NO_PROXY=localhost,127.0.0.1,.corp.example        # hosts reached directly
```

Windows (PowerShell): `$env:HTTPS_PROXY = "http://proxy.corp.example:8080"` before starting uvicorn.

**PAC files are not read**, and neither are the Windows / macOS proxy settings. If your laptop uses
a PAC file (`http://.../proxy.pac`), open it and take the `PROXY host:port` it returns for public
sites, and set that as `HTTPS_PROXY`. The connectivity panel shows which proxy the backend uses
(credentials masked).

Every httpx client in the backend keeps `trust_env` on, so the proxy applies to all feeds and
integrations. Credentials in the proxy URL are never shown or logged.

## Zscaler

* **Tunnel mode (Zscaler Client Connector, the usual laptop setup)**: traffic is captured at the
  network layer, no proxy setting is needed. Only the Zscaler root certificate must be trusted
  (truststore or `certs/`). The TLS step of the test then shows `issued by Zscaler ...` and
  succeeds.
* **Explicit proxy mode** (a PAC file or `gateway.zscaler.net:80/9400`): set `HTTPS_PROXY` as
  above *and* trust the root.
* A Zscaler block page answers HTTP 403: the HTTP step shows it. Ask IT to allow the host listed
  in the URL column.
