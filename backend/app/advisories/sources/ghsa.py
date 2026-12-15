"""GitHub Security Advisories, REST (GET /advisories, the global reviewed database).

Incremental by `updated`: each run asks for advisories updated since the watermark
(`updated=>=<watermark>`, sorted by updated, ascending) and follows the Link rel="next" pages -
only while they stay on the API host - up to `max_pages`. The watermark moves to the newest
`updated_at` read, so a capped run is continued by the next. A token is optional (higher rate
limit); without one the public limit applies.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from app.advisories import fetch
from app.advisories import normalize as nz
from app.advisories.sources.base import SourceContext, SourceRun
from app.advisories.store import AdvisoryRecord

SOURCE = "ghsa"
FEED_ID = "adv_ghsa"
LABEL = "GitHub Security Advisories"
_NEXT = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


def parse_advisory(adv: dict, product_map: list[dict] | None = None) -> AdvisoryRecord:
    if not isinstance(adv, dict) or not adv.get("ghsa_id"):
        raise ValueError("not a GitHub advisory (no ghsa_id)")
    cves = nz.cves_in(adv.get("cve_id"), [i.get("value") for i in adv.get("identifiers") or [] if isinstance(i, dict)])
    products, extra = [], []
    for v in adv.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        pkg = v.get("package") or {}
        eco, name = str(pkg.get("ecosystem") or ""), str(pkg.get("name") or "")
        if not name:
            continue
        patched = v.get("first_patched_version")
        if isinstance(patched, dict):
            patched = patched.get("identifier")
        entry = {"vendor": eco, "product": name, "ecosystem": eco,
                 "affected": [v["vulnerable_version_range"]] if v.get("vulnerable_version_range") else [],
                 "fixed": [str(patched)] if patched else []}
        for m in product_map or []:
            if m.get("package") == name:
                for key in nz.product_keys(m.get("vendor") or m.get("product"), m.get("product")):
                    extra.append(key)
                    entry["estate_key"] = key
        products.append(entry)
    cvss = (adv.get("cvss") or {}).get("score") if isinstance(adv.get("cvss"), dict) else None
    text = " ".join(x for x in (adv.get("summary"), adv.get("description")) if x)
    return AdvisoryRecord(
        source=SOURCE, source_id=str(adv["ghsa_id"]), raw=adv,
        vendor=products[0]["ecosystem"] if products else "GitHub",
        title=str(adv.get("summary") or adv["ghsa_id"]), summary=adv.get("description"),
        severity_text=adv.get("severity"), cvss=float(cvss) if isinstance(cvss, (int, float)) and cvss else None,
        published=nz.parse_dt(adv.get("published_at")), updated=nz.parse_dt(adv.get("updated_at")),
        url=adv.get("html_url"), cves=cves, products=products, extra_keys=extra,
        fix="; ".join(f"{p['product']} {p['fixed'][0]}" for p in products if p["fixed"]) or None,
        exploited=nz.states_exploitation(text),
    )


def sync(ctx: SourceContext, token: str = "") -> SourceRun:
    cfg = ctx.config
    api = cfg.get("api_base", "https://api.github.com").rstrip("/")
    run = SourceRun(state=dict(ctx.state or {}))
    since = nz.parse_dt(run.state.get("watermark")) or (
        datetime.now(timezone.utc) - timedelta(days=int(cfg.get("initial_days", 30))))
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    f = fetch.Fetcher(http=fetch.client(headers=headers), bases=[api + "/"])
    params = {"type": "reviewed", "sort": "updated", "direction": "asc", "per_page": 100}
    ecosystems = cfg.get("ecosystems") or [None]
    checkpoints = dict(run.state.get("ecosystems") or {})
    product_map = cfg.get("product_map") or (ctx.db and _osv_map(ctx)) or []
    try:
        for eco in ecosystems:
            key = eco or "*"
            cursor = nz.parse_dt(checkpoints.get(key)) or since
            newest = cursor
            errors_before = len(run.errors)
            url = f"{api}/advisories"
            query = dict(params, **({"ecosystem": eco} if eco else {}))
            query["updated"] = f">={cursor.strftime('%Y-%m-%dT%H:%M:%SZ')}"
            pages = 0
            while url and pages < int(cfg.get("max_pages", 10)):
                pages += 1
                resp = f.get(url, params=query) if query else f.get(url)
                query = None  # the next link carries its own query
                if resp.status_code == 404:
                    raise ValueError("GitHub advisory endpoint returned HTTP 404")
                items = f.json(resp)
                if not isinstance(items, list):
                    raise ValueError("advisories answer is not a list")
                batch = []
                for adv in items:
                    try:
                        rec = parse_advisory(adv, product_map)
                        batch.append(rec)
                        run.documents += 1
                        if rec.updated and rec.updated > newest:
                            newest = rec.updated
                    except Exception as exc:  # noqa: BLE001
                        run.error("advisory", exc)
                if batch:
                    ctx.emit(batch)
                m = _NEXT.search(resp.headers.get("Link", ""))
                url = m.group(1) if m else None
                if url and not fetch.within(url, [api + "/"]):
                    run.error("pagination", "next page outside the API base; stopped")
                    url = None
            if len(run.errors) == errors_before:
                checkpoints[key] = newest.isoformat()
    except Exception as exc:  # noqa: BLE001
        run.error("GitHub", exc)
    finally:
        run.requests = f.stats.requests
        f.http.close()
    if checkpoints:
        run.state["ecosystems"] = checkpoints
        # A fast ecosystem must never advance the cursor for a slower or failed one.
        run.state["watermark"] = min(nz.parse_dt(checkpoints.get(eco or "*")) or since
                                     for eco in ecosystems).isoformat()
    run.watermark = run.state.get("watermark")
    return run


def _osv_map(ctx: SourceContext) -> list[dict]:
    from app.advisories.config import source_config

    return source_config(ctx.db, "osv").get("product_map") or []
