"""CIRCL CVE reference lookup: keyless, per-CVE, full advisory/PoC reference list.

NVD's "Exploit"-tagged references miss a lot: many CVEs carry their PoC only in a vendor
advisory, a GHSA, a GitHub repo or a go.dev issue tracker that NVD does not tag. CIRCL
(cve.circl.lu) serves the full reference list for a CVE with no API key, which makes it a
cheap way to surface PoC/advisory links for CVEs the bulk feeds and NVD tagging miss.

How it participates in evidence (kept deliberately weak):

  * The reference list is displayed as advisory links, it never proves exploitation on its
    own.
  * A reference URL whose host is a known PoC/exploit hub (github.com, GHSA, snyk.io,
    huntr.dev, go.dev, ...) sets the same weak `nvd_poc` flag NVD's "Exploit" tag sets, which
    feeds the nvd_poc tier (0.3) - never the bucket floor or the strong public_poc tier.

Everything is cached in circl_cache on a TTL and the call degrades gracefully: on any failure
we log and return cached data, so ingestion never blocks on CIRCL. Negatives (404 = no record)
are cached too.
"""

import logging
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session

from app.models.threat_intel import CirclCache
from app.settings_store import get_float_setting, get_setting

logger = logging.getLogger(__name__)

# CIRCL is keyless and does not publish a hard request budget, but we stay polite: a short
# process-wide spacing so a parallel worker pool does not hammer it.
_REQUEST_INTERVAL = 0.25
_rate_lock = threading.Lock()
_last_call = 0.0

# Reference hosts that point at a PoC/exploit write-up rather than just a vendor advisory.
# github.com is broad by design: CVE references to GitHub are overwhelmingly PoC repos or
# issue trackers carrying a repro (the vulnerable project's own homepage is rarely referenced).
_POC_HOSTS = {
    "github.com",
    "www.github.com",
    "security-advisories.github.com",
    "github.io",
    "exploit-db.com",
    "www.exploit-db.com",
    "packetstormsecurity.com",
    "metasploit.com",
    "snyk.io",
    "huntr.dev",
    "go.dev",
    "raw.githubusercontent.com",
}


def _throttle() -> None:
    global _last_call
    with _rate_lock:
        wait = _REQUEST_INTERVAL - (time.monotonic() - _last_call)
        if wait > 0:
            time.sleep(wait)
        _last_call = time.monotonic()


def _host_of(url: str) -> str:
    try:
        from urllib.parse import urlparse

        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def references_hint_poc(urls: list[str]) -> bool:
    """True when any reference URL lives on a known PoC/exploit hub.

    Shared with exploit_intel so the CIRCL layer and any future reference source classify a
    URL the same way.
    """
    return any(_host_of(url) in _POC_HOSTS for url in urls or [])


def _fetch_one(client: httpx.Client, api_base: str, cve_id: str) -> list[str]:
    """Reference URL list for one CVE, [] on a CIRCL miss (404 / no references).

    CIRCL serves CVE JSON 5.0: references live under containers.cna.references. The legacy
    `refmap` shape (list of {ref, type} records) is still parsed as a fallback for CVEs CIRCL
    has not re-exported yet.
    """
    from app.prioritization import feed_http

    # 429 honours Retry-After; 5xx and network errors get one more try.
    resp = feed_http.request(client, "GET", f"{api_base.rstrip('/')}/{cve_id}", attempts=2, passthrough=(404,))
    if resp.status_code == 404:
        return []
    payload = resp.json()
    urls: list[str] = []

    containers = payload.get("containers") or {}
    for container in containers.values():
        if not isinstance(container, dict):
            continue
        for ref in container.get("references") or []:
            if isinstance(ref, dict) and ref.get("url"):
                urls.append(ref["url"])

    refmap = payload.get("refmap") or {}
    for value in refmap.values():
        for entry in value or []:
            if not isinstance(entry, dict):
                continue
            url = (entry.get("ref") or "").strip()
            if url and url not in urls:
                urls.append(url)

    # De-duplicate while preserving order.
    seen, ordered = set(), []
    for url in urls:
        if url not in seen:
            seen.add(url)
            ordered.append(url)
    return ordered


def get_circl_references(
    db: Session,
    cve_ids: list[str],
    *,
    force: bool = False,
    max_fetch: int | None = None,
) -> dict[str, list[str]]:
    """Return {cve_id: [reference urls]} for the given CVEs, using/refreshing circl_cache.

    `force=True` always hits the live API (the sandbox's live view). Otherwise a row younger
    than the circl_cache_ttl_hours setting is served from cache; stale or missing rows are
    fetched (up to `max_fetch` when given). A 404 or fetch failure leaves any cached row in
    place and records nothing for a never-seen CVE - the next call retries it.
    """
    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique:
        return {}

    ttl = get_float_setting(db, "circl_cache_ttl_hours") or 168.0
    cutoff = datetime.now(timezone.utc) - timedelta(hours=ttl)
    cached = {row.cve_id: row for row in db.query(CirclCache).filter(CirclCache.cve_id.in_(unique)).all()}

    if force:
        missing, result = list(unique), {}
    else:
        result = {
            cve: list(row.references or [])
            for cve, row in cached.items()
            if row.fetched_at >= cutoff
        }
        missing = [cve for cve in unique if cve not in result]
    if not missing:
        return result

    if max_fetch is not None:
        missing = missing[:max_fetch]
    if not missing:  # max_fetch=0: cache only
        return result

    api_base = str(get_setting(db, "circl_api_base"))
    with httpx.Client(timeout=15.0) as client:
        for cve in missing:
            _throttle()
            try:
                refs = _fetch_one(client, api_base, cve)
            except Exception:
                logger.exception("CIRCL reference lookup failed for %s", cve)
                if cve in cached:
                    result[cve] = list(cached[cve].references or [])  # keep stale data
                continue
            row = cached.get(cve) or CirclCache(cve_id=cve)
            row.references = refs
            db.add(row)
            result[cve] = refs
    db.commit()
    return result
