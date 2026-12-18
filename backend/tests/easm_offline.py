"""Keeps External ASM code in tests off the internet (imported by tests/easm/conftest.py and
tests/test_easm_embedded.py). Passive lookups (RDAP, BGP, InternetDB, crt.sh ...) are refused for the whole run,
because a scan a test starts keeps running in its own thread after that test ends."""
import urllib.request
from urllib.parse import urlparse

import requests

_LOCAL = {"localhost", "127.0.0.1", "::1", "testserver", ""}
_real_request = requests.sessions.Session.request
_real_urlopen = urllib.request.urlopen


def _host(url):
    url = getattr(url, "full_url", url)
    try:
        return (urlparse(str(url)).hostname or "").lower()
    except ValueError:
        return ""


def _refuse_request(self, method, url, *a, **kw):
    if _host(url) in _LOCAL:
        return _real_request(self, method, url, *a, **kw)
    raise requests.ConnectionError(f"tests never reach the internet ({method} {url})")


def _refuse_urlopen(url, *a, **kw):
    if _host(url) in _LOCAL:
        return _real_urlopen(url, *a, **kw)
    raise OSError(f"tests never reach the internet ({getattr(url, 'full_url', url)})")


requests.sessions.Session.request = _refuse_request
urllib.request.urlopen = _refuse_urlopen
