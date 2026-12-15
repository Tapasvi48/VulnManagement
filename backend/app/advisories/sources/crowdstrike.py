"""Advisories from CrowdStrike Falcon Spotlight.

Spotlight attaches remediations to each CVE it detects (a title such as "Update Microsoft
Windows 10 to KB5034441", the action to take, and links to the vendor's advisory). The
CrowdStrike sync keeps them on each crowdstrike_cve row. This adapter turns them into
advisories: one per remediation, carrying every CVE it fixes, so the Advisories page shows
CrowdStrike's fix guidance next to the vendor feeds. A CVE with vendor advisory links but no
remediation gets one advisory per link. Reads only the local table: no request leaves the
backend, so it runs behind any proxy and even with the public feeds turned off.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

from app.advisories import normalize as nz
from app.advisories.sources.base import SourceContext, SourceRun
from app.advisories.store import AdvisoryRecord

SOURCE = "crowdstrike"
FEED_ID = "adv_crowdstrike"
LABEL = "CrowdStrike Spotlight remediations"
NEEDS_NETWORK = False
_BATCH = 200
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_VERB = re.compile(r"^(?:update|upgrade|apply|install|patch|remove|uninstall|disable|enable)\s+(?:the\s+)?", re.I)


def _vendor(title: str) -> str:
    """'Update Microsoft Windows 10 to KB…' -> 'Microsoft'. Falls back to CrowdStrike."""
    rest = _VERB.sub("", title or "").strip()
    word = rest.split(" ", 1)[0].strip(" ,.:;()") if rest else ""
    return word if word and word[0].isalpha() and len(word) > 1 else "CrowdStrike"


def _ident(key: str) -> str:
    return "CS-" + hashlib.sha1(key.encode("utf-8")).hexdigest()[:16].upper()


def _link_title(url: str) -> str:
    parts = urlsplit(url)
    path = parts.path.rstrip("/").rsplit("/", 1)[-1] if parts.path else ""
    return f"{parts.netloc} {path}".strip() or url


def build_records(rows) -> list[AdvisoryRecord]:
    """crowdstrike_cve rows -> advisory records (pure; covered by tests)."""
    groups: dict[str, dict] = {}

    def group(key: str, title: str) -> dict:
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"title": title, "actions": [], "links": [], "cves": set(), "severity": 0,
                               "cvss": None, "exploited": False, "published": [], "kev": False, "exprt": set()}
        return g

    def add(g: dict, r, action: str | None = None, links: tuple = ()) -> None:
        g["cves"].add(r.cve_id)
        if action and action not in g["actions"]:
            g["actions"].append(action)
        for link in links:
            if link and link not in g["links"]:
                g["links"].append(link)
        g["severity"] = max(g["severity"], _SEV_RANK.get((r.severity or "").upper(), 0))
        if r.base_score is not None and (g["cvss"] is None or r.base_score > g["cvss"]):
            g["cvss"] = r.base_score
        g["exploited"] = g["exploited"] or bool(r.is_cisa_kev) or (r.exploit_status or 0) >= 90
        g["kev"] = g["kev"] or bool(r.is_cisa_kev)
        if r.exprt_rating:
            g["exprt"].add(r.exprt_rating)
        if r.published_date:
            g["published"].append(r.published_date)

    for r in rows:
        remediation = [x for x in (r.remediation or []) if isinstance(x, dict)]
        for item in remediation:
            title = str(item.get("title") or item.get("action") or "").strip()
            if not title:
                continue
            key = (str(item.get("link") or item.get("vendor_url") or "").strip() or title).lower()
            add(group(key, title), r, str(item.get("action") or "").strip() or None,
                (str(item.get("vendor_url") or "").strip(), str(item.get("link") or item.get("reference") or "").strip()))
        if not remediation:
            for url in (r.vendor_advisory or [])[:5]:
                url = str(url).strip()
                if url.startswith("http"):
                    add(group(url.lower(), f"Vendor advisory {_link_title(url)}"), r, None, (url,))

    names = {v: k.title() for k, v in _SEV_RANK.items()}
    out = []
    for key, g in groups.items():
        cves = sorted(g["cves"])
        url = next((u for u in g["links"] if u.startswith("https://")), None) or next(
            (u for u in g["links"] if u.startswith("http")), None)
        text = "; ".join(g["actions"]) or None
        summary = (f"CrowdStrike Spotlight recommends this for {len(cves)} CVE{'s' if len(cves) != 1 else ''}"
                   + (f" (ExPRT {', '.join(sorted(g['exprt']))})" if g["exprt"] else "")
                   + (". At least one is on CISA KEV." if g["kev"] else ".")
                   + (f"\n\n{text}" if text else ""))
        published = sorted(g["published"])
        raw = {"key": key, "title": g["title"], "cves": cves, "actions": g["actions"], "links": g["links"],
               "severity": g["severity"], "cvss": g["cvss"], "exploited": g["exploited"]}
        out.append(AdvisoryRecord(
            source=SOURCE, source_id=_ident(key), raw=raw, title=g["title"][:500], vendor=_vendor(g["title"]),
            summary=summary, severity_text=names.get(g["severity"]), cvss=g["cvss"],
            published=nz.parse_dt(published[0]) if published else None, url=url, cves=cves,
            fix=text, exploited=g["exploited"],
        ))
    return out


def sync(ctx: SourceContext) -> SourceRun:
    from sqlalchemy import func, or_

    from app.models.threat_intel import CrowdStrikeCve

    run = SourceRun(state=dict(ctx.state))
    rows = ctx.db.query(CrowdStrikeCve).filter(or_(
        func.jsonb_array_length(CrowdStrikeCve.remediation) > 0,
        func.jsonb_array_length(CrowdStrikeCve.vendor_advisory) > 0)).all()
    records = build_records(rows)
    run.documents = len(records)
    for start in range(0, len(records), _BATCH):
        ctx.emit(records[start:start + _BATCH])
    run.details = {"cves": len(rows)}
    return run
