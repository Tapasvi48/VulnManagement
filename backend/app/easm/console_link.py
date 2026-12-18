"""Asset context from the console this External ASM runs inside.

Standalone, External ASM read a copy of a console's SQLite file (setting `console_db`). Embedded in the
VulnManagement console it asks the console itself instead: app/easm/embedded.py installs a provider here
that reads the console's Postgres inventory (host assets, LOB, owner, EDR, open findings) read-only.

A provider has three methods:
  assets(ips)      -> {ip: {...}}  what the console knows about each IP (same keys the SQLite reader returned)
  known_ips(ips)   -> set          which of these IPs the console inventory holds (shadow IT = the rest)
  summary()        -> dict         what the context offers, for the Settings page
"""

PROVIDER = None


def install(provider):
    global PROVIDER
    PROVIDER = provider


def active():
    return PROVIDER is not None
