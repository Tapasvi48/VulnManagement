# Extra root certificates (Zscaler and other TLS-inspecting proxies)

Behind Zscaler, every HTTPS site (CISA KEV, FIRST EPSS, NVD, GitHub, CrowdStrike…) is re-signed
with the proxy's own root certificate. Python does not read your laptop's certificate store by
itself, so the feed syncs fail with `CERTIFICATE_VERIFY_FAILED`. The backend fixes this for every
outbound call. The backend verifies HTTPS first. By default, anonymous downloads from
supported public feeds retry without certificate checks if the issuer is unknown.
A proxy could alter data on that retry. Requests with credentials still require trusted certificates.

To require verification on every request, clear **Settings → Threat intel feeds → Certificate trust
→ Retry anonymous public feeds when the certificate issuer is unknown**. Saved admin choices
override the startup default (`PUBLIC_SSL_VERIFY=1` for strict verification).

## Option 1: use the laptop's own certificate store (automatic)

Your IT team has already installed the Zscaler root in Windows or macOS. A backend that runs
directly on Windows reads the Windows ROOT and CA stores at start with Python's own `ssl`
module, so nothing needs installing. `truststore` (in `backend/requirements.txt`) adds full
OS verification on Windows and macOS on top.

## Option 1b: Add root certificate in the console (no restart)

**Settings → Threat intel feeds → Connectivity → Add root certificate.** Pick the exported
`.cer` (see below). It is checked, kept in `backend/certs/`, trusted at once, and every source
is tested again. Use this when the backend runs in Docker, where it cannot see the Windows store.

## Option 2: put the Zscaler root certificate in this folder

Use this for Docker, or if Option 1 is not enough. Export the root certificate:

- **Windows:** run `certmgr.msc` → Trusted Root Certification Authorities → Certificates →
  "Zscaler Root CA" → right-click → All Tasks → Export → "Base-64 encoded X.509 (.CER)".
  A DER (binary) .cer also works.
- **Mac:** Keychain Access → System Roots or System → "Zscaler Root CA" → File → Export Items →
  format "Privacy Enhanced Mail (.pem)".

Save it here as, for example, `certs/zscaler-root.pem` (`.pem`, `.crt` or `.cer`) and restart:

- **Docker:** `docker compose up -d` (this folder is mounted at `/certs`).
- **Running the backend directly:** it reads this folder and `backend/certs/` on its own.

## Other settings

| Setting | What it does |
|---|---|
| `EXTRA_CA_DIR` | Another folder of root certificates to trust. |
| `EXTRA_CA_BUNDLE` (or `SSL_CERT_FILE`) | One PEM file of root certificates to trust. |
| `SSL_USE_OS_TRUST_STORE=0` | Don't use the laptop's certificate store. |
| `SSL_STRICT_X509=1` | Keep Python 3.13's strict X.509 checks. They are off by default because they reject Zscaler's root ("Basic Constraints of CA cert not marked critical"). |

## Check it

In the console: **Settings → Threat intel feeds → Certificate trust** shows whether the
operating system store is used and which extra certificates were loaded. The backend log says
the same at startup (`TLS trust: …`). Then press **Refresh now** on the feeds.

Files here are not committed, apart from this README.

## Proxy (HTTPS_PROXY / NO_PROXY)

Trusting the root is enough with Zscaler in tunnel mode. If your network needs an explicit proxy,
set `HTTPS_PROXY=http://proxy-host:port` (and `NO_PROXY` for internal hosts) before starting the
backend - Python does not read PAC files or the Windows / macOS proxy settings. Details and the
per-feed connectivity test (DNS, proxy CONNECT, TLS chain, HTTP status): `docs/network.md`.
