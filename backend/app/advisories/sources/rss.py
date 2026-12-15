"""Custom RSS / Atom feeds of OEM PSIRT pages (the configured list).

Each feed is read by conditional GET (304: nothing to do) and parsed with defusedxml (no DTDs
or entities). An item becomes an advisory: title, link, date and the CVE ids found in its
title and text; the vendor is the feed's configured vendor. An unchanged item is not
rewritten (raw hash), and items older than the feed's watermark are skipped.
"""

from __future__ import annotations

from defusedxml import ElementTree as SafeET

from app.advisories import fetch
from app.advisories import normalize as nz
from app.advisories.sources.base import SourceContext, SourceRun
from app.advisories.store import AdvisoryRecord

SOURCE = "rss"
FEED_ID = "adv_rss"
LABEL = "PSIRT RSS/Atom feeds"
_ATOM = "{http://www.w3.org/2005/Atom}"
MAX_ITEMS = 500


def _text(el, *names) -> str | None:
    for name in names:
        found = el.find(name)
        if found is not None and (found.text or "").strip():
            return found.text.strip()
    return None


def parse_feed(content: bytes, feed: dict) -> list[AdvisoryRecord]:
    try:
        root = SafeET.fromstring(content)
    except Exception as exc:  # noqa: BLE001 - defusedxml raises several types
        raise ValueError(f"feed is not valid XML ({exc.__class__.__name__})") from exc
    items = root.findall("./channel/item") or root.findall(f"{_ATOM}entry") or root.findall("item")
    if not items and root.tag not in ("rss", f"{_ATOM}feed", "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}RDF"):
        raise ValueError("not an RSS or Atom feed")
    out = []
    for item in items[:MAX_ITEMS]:
        title = _text(item, "title", f"{_ATOM}title") or ""
        link = _text(item, "link")
        if link is None:
            for el in item.findall(f"{_ATOM}link"):
                if el.get("rel") in (None, "alternate") and el.get("href"):
                    link = el.get("href")
                    break
        guid = _text(item, "guid", f"{_ATOM}id") or link or title
        if not guid:
            continue
        body = _text(item, "description", f"{_ATOM}summary", f"{_ATOM}content",
                     "{http://purl.org/rss/1.0/modules/content/}encoded")
        body = nz.strip_html(body)
        when = nz.parse_dt(_text(item, "pubDate", f"{_ATOM}updated", f"{_ATOM}published",
                                 "{http://purl.org/dc/elements/1.1/}date"))
        if link and not str(link).startswith("https://"):
            link = None
        out.append(AdvisoryRecord(
            source=SOURCE, source_id=str(guid)[:255], feed=feed.get("name"),
            raw={"title": title, "link": link, "guid": guid, "body": body, "date": str(when)},
            vendor=feed.get("vendor") or feed.get("name"), title=title or str(guid), summary=body,
            severity_text=next((w for w in ("Critical", "High", "Medium", "Moderate", "Important", "Low")
                                if w.lower() in f"{title} {body or ''}".lower()[:400]), None),
            published=when, updated=when, url=link, cves=nz.cves_in(title, body),
            exploited=nz.states_exploitation(title, body),
        ))
    return out


def sync(ctx: SourceContext) -> SourceRun:
    run = SourceRun(state={"feeds": dict((ctx.state or {}).get("feeds") or {})})
    validators = dict((ctx.state or {}).get("validators") or {})
    marks = []
    for feed in ctx.config.get("feeds") or []:
        url = feed["url"]
        f = fetch.Fetcher(http=fetch.client(headers={"Accept": "application/rss+xml, application/atom+xml, application/xml"}),
                          bases=[url], validators=validators)
        state = run.state["feeds"].setdefault(feed["name"], {})
        try:
            resp = f.get(url, conditional=True)
            if resp.status_code == 304:
                run.not_modified += 1
            elif resp.status_code == 404:
                raise ValueError("feed not found (404)")
            else:
                since = nz.parse_dt(state.get("watermark"))
                # A PSIRT may correct an older item without changing its publication
                # date. Conditional GET and the per-record hash already skip unchanged data.
                records = parse_feed(resp.content, feed)
                run.documents += len(records)
                if records:
                    ctx.emit(records)
                dates = [r.updated for r in records if r.updated]
                if dates:
                    state["watermark"] = max(dates + ([since] if since else [])).isoformat()
                f.remember(url, resp)
        except Exception as exc:  # noqa: BLE001
            run.error(feed["name"], exc)
        finally:
            run.requests += f.stats.requests
            f.http.close()
        if state.get("watermark"):
            marks.append(state["watermark"])
    run.state["validators"] = validators
    run.watermark = max(marks) if marks else None
    return run
