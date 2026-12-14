"""OSV.dev: open-source package advisories (Packagist / PHP, npm, PyPI, Maven, Debian, Ubuntu...).

Two incremental paths:
  * querybatch for the packages in the estate: scanned software mapped to an OSV package by
    the `product_map` setting (e.g. php -> Debian php8.2, log4j -> Maven log4j-core), with the
    scanned version, plus packages listed in the settings. querybatch answers ids + modified
    times only; an advisory is downloaded only when it is new or its `modified` moved.
  * the per-ecosystem modified_id.csv export (conditional GET): ids modified since the
    ecosystem's watermark, downloaded and kept when they touch a tracked package.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.advisories import fetch
from app.advisories import normalize as nz
from app.advisories.sources.base import SourceContext, SourceRun
from app.advisories.store import AdvisoryRecord
from app.models.advisory import Advisory

SOURCE = "osv"
FEED_ID = "adv_osv"
LABEL = "OSV.dev"
BATCH = 1000


def _cvss_from(vuln: dict) -> float | None:
    for sev in vuln.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        score = sev.get("score")
        try:
            return float(score)
        except (TypeError, ValueError):
            pass
    return None


def parse_vuln(vuln: dict, product_map: list[dict] | None = None) -> AdvisoryRecord:
    if not isinstance(vuln, dict) or not vuln.get("id"):
        raise ValueError("not an OSV record (no id)")
    vid = str(vuln["id"])
    cves = nz.cves_in([vid] + [str(a) for a in vuln.get("aliases") or []])
    products: list[dict] = []
    extra: list[str] = []
    ecosystems: list[str] = []
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        eco, name = str(pkg.get("ecosystem") or ""), str(pkg.get("name") or "")
        if not name:
            continue
        affected, fixed = [], []
        for rng in aff.get("ranges") or []:
            introduced = None
            for ev in (rng or {}).get("events") or []:
                if "introduced" in ev:
                    introduced = ev["introduced"]
                if "fixed" in ev:
                    fixed.append(str(ev["fixed"]))
                    affected.append((f">={introduced} " if introduced not in (None, "0") else "") + f"<{ev['fixed']}")
                if "last_affected" in ev:
                    affected.append((f">={introduced} " if introduced not in (None, "0") else "") + f"<={ev['last_affected']}")
        affected += [str(v) for v in (aff.get("versions") or [])[:50]]
        products.append({"vendor": eco, "product": name, "ecosystem": eco, "affected": affected[:60], "fixed": fixed[:30]})
        base_eco = eco.split(":", 1)[0]
        ecosystems.append(base_eco)
        for m in product_map or []:
            if m.get("package") == name and m.get("ecosystem", "").split(":", 1)[0] == base_eco:
                for key in nz.product_keys(m.get("vendor") or m.get("product"), m.get("product")):
                    extra.append(key)
                    products[-1]["estate_key"] = key
    db_spec = vuln.get("database_specific") or {}
    severity_text = db_spec.get("severity") if isinstance(db_spec, dict) else None
    url = None
    for ref in vuln.get("references") or []:
        if isinstance(ref, dict) and ref.get("type") == "ADVISORY" and str(ref.get("url", "")).startswith("https://"):
            url = ref["url"]
            break
    url = url or f"https://osv.dev/vulnerability/{vid}"
    text = " ".join(x for x in (vuln.get("summary"), vuln.get("details")) if x)
    return AdvisoryRecord(
        source=SOURCE, source_id=vid, raw=vuln, vendor=ecosystems[0] if ecosystems else "OSV",
        title=str(vuln.get("summary") or vid), summary=vuln.get("details"), severity_text=severity_text,
        cvss=_cvss_from(vuln), published=nz.parse_dt(vuln.get("published")), updated=nz.parse_dt(vuln.get("modified")),
        url=url, cves=cves, products=products, extra_keys=extra,
        fix="; ".join(f"{p['product']} {', '.join(p['fixed'])}" for p in products if p["fixed"]) or None,
        exploited=nz.states_exploitation(text),
    )


def tracked_packages(ctx: SourceContext) -> list[dict]:
    """[{ecosystem, name, version?}] from the product map over the estate + the configured list."""
    out: dict[tuple, dict] = {}
    for m in ctx.config.get("product_map") or []:
        keys = nz.product_keys(m.get("vendor") or m.get("product"), m.get("product"))
        for key in keys:
            for _gid, version in ctx.estate.get(key, []):
                entry = {"ecosystem": m["ecosystem"], "name": m["package"]}
                if version:
                    entry["version"] = str(version)
                out[(entry["ecosystem"], entry["name"], entry.get("version"))] = entry
    for p in ctx.config.get("packages") or []:
        out[(p["ecosystem"], p["name"], p.get("version"))] = dict(p)
    return list(out.values())


def sync(ctx: SourceContext) -> SourceRun:
    cfg = ctx.config
    api = cfg.get("api_base", "https://api.osv.dev").rstrip("/")
    export = cfg.get("export_base", "https://osv-vulnerabilities.storage.googleapis.com").rstrip("/")
    run = SourceRun(state={"ecosystems": dict((ctx.state or {}).get("ecosystems") or {})})
    validators = dict((ctx.state or {}).get("validators") or {})
    f = fetch.Fetcher(http=fetch.client(headers={"Accept": "application/json"}), bases=[api + "/", export + "/"],
                      validators=validators)
    product_map = cfg.get("product_map") or []
    budget = int(cfg.get("max_per_run", 500))
    known = {sid: upd for sid, upd in ctx.db.query(Advisory.source_id, Advisory.updated).filter(Advisory.source == SOURCE)}
    packages = tracked_packages(ctx)
    tracked_names = {(p["ecosystem"].split(":", 1)[0], p["name"]) for p in packages}
    marks = []
    try:
        # 1. querybatch for the estate's packages.
        wanted: dict[str, datetime | None] = {}
        for start in range(0, len(packages), BATCH):
            chunk = packages[start:start + BATCH]
            queries = [{"package": {"ecosystem": p["ecosystem"], "name": p["name"]},
                        **({"version": p["version"]} if p.get("version") else {})} for p in chunk]
            try:
                data = f.json(f.post(f"{api}/v1/querybatch", {"queries": queries}))
                results = data.get("results") if isinstance(data, dict) else None
                if not isinstance(results, list):
                    raise ValueError("querybatch answer has no results list")
                for res in results:
                    for v in (res or {}).get("vulns") or []:
                        if isinstance(v, dict) and v.get("id"):
                            wanted[str(v["id"])] = nz.parse_dt(v.get("modified"))
            except Exception as exc:  # noqa: BLE001
                run.error("querybatch", exc)
        batch: list[AdvisoryRecord] = []
        for vid, modified in sorted(wanted.items()):
            have = known.get(vid)
            if have is not None and (modified is None or modified <= have):
                continue
            if budget <= 0:
                break
            budget -= 1
            try:
                resp = f.get(f"{api}/v1/vulns/{vid}")
                if resp.status_code == 404:
                    continue
                rec = parse_vuln(f.json(resp), product_map)
                batch.append(rec)
                known[vid] = rec.updated
                run.documents += 1
            except Exception as exc:  # noqa: BLE001
                run.error(vid, exc)
        if batch:
            ctx.emit(batch)
        run.details["queried_packages"] = len(packages)
        run.details["querybatch_ids"] = len(wanted)

        # 2. modified-ID export per ecosystem.
        for eco in cfg.get("export_ecosystems") or []:
            estate = run.state["ecosystems"].setdefault(eco, {})
            url = f"{export}/{eco}/modified_id.csv"
            try:
                resp = f.get(url, conditional=True)
                if resp.status_code == 304:
                    run.not_modified += 1
                    if estate.get("watermark"):
                        marks.append(estate["watermark"])
                    continue
                if resp.status_code == 404:
                    raise ValueError("modified_id.csv not found")
                since = nz.parse_dt(estate.get("watermark")) or (
                    datetime.now(timezone.utc) - timedelta(days=int(cfg.get("initial_days", 7))))
                rows = []
                for line in resp.text.splitlines():
                    parts = line.strip().split(",")
                    if len(parts) < 2:
                        continue
                    when = nz.parse_dt(parts[0])
                    vid = parts[1].strip()
                    if when is not None and vid and when > since and "/" not in vid and ".." not in vid:
                        rows.append((when, vid))
                rows.sort()
                complete = True
                last = None
                batch = []
                for when, vid in rows:
                    have = known.get(vid)
                    last = when
                    if have is not None and have >= when:
                        continue
                    if budget <= 0:
                        complete = False
                        break
                    budget -= 1
                    try:
                        doc = f.get(f"{export}/{eco}/{vid}.json")
                        if doc.status_code == 404:
                            continue
                        rec = parse_vuln(f.json(doc), product_map)
                        run.documents += 1
                        # Kept only when it touches a package we track (or one of our products).
                        touches = any((p["ecosystem"].split(":", 1)[0], p["product"]) in tracked_names
                                      for p in rec.products) or bool(set(rec.extra_keys) & set(ctx.estate))
                        if touches:
                            batch.append(rec)
                            known[vid] = rec.updated
                    except Exception as exc:  # noqa: BLE001
                        run.error(f"{eco} {vid}", exc)
                if batch:
                    ctx.emit(batch)
                if last is not None:
                    estate["watermark"] = last.isoformat()
                if complete:
                    f.remember(url, resp)
                if estate.get("watermark"):
                    marks.append(estate["watermark"])
            except Exception as exc:  # noqa: BLE001
                run.error(eco, exc)
    finally:
        run.requests = f.stats.requests
        f.http.close()
    run.state["validators"] = validators
    run.watermark = max(marks) if marks else None
    return run
