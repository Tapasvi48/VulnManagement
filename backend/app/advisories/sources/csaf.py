"""CSAF 2.0 providers and aggregators (Cisco, Siemens, Red Hat, and any OEM PSIRT that
publishes CSAF - Nokia, Ericsson, Huawei, Juniper URLs are added in the settings).

Per configured provider:
  1. provider-metadata.json (conditional GET). An aggregator.json is accepted too: its listed
     providers' metadata files are read, each inside the provider's base URLs.
  2. Every distribution:
     * a directory (`directory_url`): its changes.csv (conditional GET), and only the documents
       whose change time is after the distribution's watermark are downloaded;
     * a ROLIE feed (`rolie.feeds[].url`): only entries `updated` after the watermark.
     The first run of a distribution reads the last `initial_days` only; `max_documents` caps a
     run and the watermark moves to the last document processed, so the next run goes on.
  3. Nothing outside the provider's configured https base URLs is ever fetched - not the
     metadata's own links, not a ROLIE entry, not a redirect (fetch.within).
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone

from app.advisories import fetch
from app.advisories import normalize as nz
from app.advisories.sources.base import SourceContext, SourceRun
from app.advisories.store import AdvisoryRecord

SOURCE = "csaf"
FEED_ID = "adv_csaf"
LABEL = "CSAF providers"


# --- document parsing ------------------------------------------------------------------------


def _walk_branches(branches, path: dict, out: dict) -> None:
    for branch in branches or []:
        if not isinstance(branch, dict):
            continue
        here = dict(path)
        category = branch.get("category")
        name = str(branch.get("name") or "")
        if category == "vendor":
            here["vendor"] = name
        elif category in ("product_name", "product_family") and "product" not in here:
            here["product"] = name
        elif category == "product_name":
            here["product"] = name
        elif category in ("product_version", "product_version_range"):
            here["version"] = name
            here["range"] = category == "product_version_range"
        product = branch.get("product")
        if isinstance(product, dict) and product.get("product_id"):
            out[str(product["product_id"])] = {**here, "name": product.get("name")}
        _walk_branches(branch.get("branches"), here, out)


def product_index(tree: dict) -> dict[str, dict]:
    """product_id -> {vendor, product, version, range, name} from the product tree."""
    out: dict[str, dict] = {}
    if not isinstance(tree, dict):
        return out
    _walk_branches(tree.get("branches"), {}, out)
    for fpn in tree.get("full_product_names") or []:
        if isinstance(fpn, dict) and fpn.get("product_id"):
            out.setdefault(str(fpn["product_id"]), {"product": fpn.get("name"), "name": fpn.get("name")})
    for rel in tree.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        fpn = rel.get("full_product_name") or {}
        ref = out.get(str(rel.get("product_reference")))
        if fpn.get("product_id") and ref is not None:
            out.setdefault(str(fpn["product_id"]), {**ref, "name": fpn.get("name")})
    return out


def _note(notes, *categories) -> str | None:
    for note in notes or []:
        if isinstance(note, dict) and note.get("category") in categories and note.get("text"):
            return str(note["text"])
    return None


def parse_document(doc: dict, url: str | None = None, feed: str | None = None) -> AdvisoryRecord:
    """One CSAF 2.0 document -> one advisory. Raises ValueError on a document that is not CSAF."""
    if not isinstance(doc, dict) or not isinstance(doc.get("document"), dict):
        raise ValueError("not a CSAF document (no 'document' object)")
    d = doc["document"]
    tracking = d.get("tracking") or {}
    source_id = str(tracking.get("id") or "").strip()
    if not source_id:
        raise ValueError("CSAF document without tracking.id")
    products = product_index(doc.get("product_tree") or {})
    publisher = (d.get("publisher") or {}).get("name")
    cves: list[str] = []
    cvss_scores: list[float] = []
    severities: list[str] = []
    fixes: list[str] = []
    workarounds: list[str] = []
    exploited = False
    per_product: dict[tuple, dict] = {}

    def bucket(pid: str) -> dict | None:
        info = products.get(str(pid))
        if info is None:
            return None
        vendor = info.get("vendor") or publisher
        product = info.get("product") or info.get("name")
        if not product:
            return None
        return per_product.setdefault((vendor, product), {"vendor": vendor, "product": product,
                                                          "affected": [], "fixed": []})

    for vuln in doc.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        cve = nz.valid_cve(str(vuln.get("cve") or ""))
        if cve and cve not in cves:
            cves.append(cve)
        for score in vuln.get("scores") or []:
            for key in ("cvss_v3", "cvss_v4"):
                base = (score.get(key) or {}) if isinstance(score, dict) else {}
                if isinstance(base.get("baseScore"), (int, float)):
                    cvss_scores.append(float(base["baseScore"]))
                if base.get("baseSeverity"):
                    severities.append(nz.normalize_severity(base["baseSeverity"]))
        status = vuln.get("product_status") or {}
        for kind in ("known_affected", "first_affected", "last_affected"):
            for pid in status.get(kind) or []:
                b = bucket(pid)
                info = products.get(str(pid)) or {}
                if b is not None and info.get("version") and info["version"] not in b["affected"]:
                    b["affected"].append(info["version"])
        for kind in ("fixed", "first_fixed"):
            for pid in status.get(kind) or []:
                b = bucket(pid)
                info = products.get(str(pid)) or {}
                if b is not None and info.get("version") and info["version"] not in b["fixed"]:
                    b["fixed"].append(info["version"])
        for rem in vuln.get("remediations") or []:
            if not isinstance(rem, dict):
                continue
            text = " ".join(x for x in (rem.get("details"), rem.get("url")) if x)
            if not text:
                continue
            target = fixes if rem.get("category") in ("vendor_fix", "optional_patch") else (
                workarounds if rem.get("category") in ("workaround", "mitigation") else None)
            if target is not None and text not in target:
                target.append(text)
        for threat in vuln.get("threats") or []:
            if isinstance(threat, dict) and threat.get("category") == "exploit_status" \
                    and nz.states_exploitation(threat.get("details")):
                exploited = True
        if nz.states_exploitation(_note(vuln.get("notes"), "summary", "description", "general")):
            exploited = True
    summary = _note(d.get("notes"), "summary", "description", "general")
    if nz.states_exploitation(summary):
        exploited = True
    severity_text = (d.get("aggregate_severity") or {}).get("text") or nz.worst_severity(severities)
    link = url
    for ref in d.get("references") or []:
        if isinstance(ref, dict) and ref.get("category") == "self" and str(ref.get("url", "")).startswith("https://"):
            link = ref["url"]
            break
    return AdvisoryRecord(
        source=SOURCE, source_id=source_id, feed=feed, raw=doc, vendor=publisher,
        title=str(d.get("title") or source_id), summary=summary, severity_text=severity_text,
        cvss=max(cvss_scores) if cvss_scores else None,
        published=nz.parse_dt(tracking.get("initial_release_date")),
        updated=nz.parse_dt(tracking.get("current_release_date")),
        url=link, cves=cves, products=list(per_product.values()),
        fix="\n".join(fixes[:20]) or None, workaround="\n".join(workarounds[:20]) or None, exploited=exploited,
    )


# --- distribution reading --------------------------------------------------------------------


def parse_changes_csv(text: str) -> list[tuple[str, datetime]]:
    """changes.csv rows ("path","timestamp"), newest first in the file; malformed rows skipped."""
    out: list[tuple[str, datetime]] = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2:
            continue
        when = nz.parse_dt(row[1])
        path = row[0].strip()
        if when is None or not path.lower().endswith(".json") or ".." in path:
            continue
        out.append((path, when))
    return out


def _since(state: dict, initial_days: int) -> datetime:
    mark = nz.parse_dt(state.get("watermark"))
    return mark or datetime.now(timezone.utc) - timedelta(days=max(0, initial_days))


def _fetch_doc(f: fetch.Fetcher, url: str, feed: str) -> AdvisoryRecord:
    resp = f.get(url)
    if resp.status_code == 404:
        raise ValueError("document listed but not found (404)")
    return parse_document(f.json(resp), url=url, feed=feed)


def _read_directory(ctx: SourceContext, run: SourceRun, f: fetch.Fetcher, name: str, directory: str,
                    state: dict, budget: list[int]) -> None:
    base = directory if directory.endswith("/") else directory + "/"
    changes_url = base + "changes.csv"
    resp = f.get(changes_url, conditional=True)
    if resp.status_code == 304:
        run.not_modified += 1
        return
    if resp.status_code == 404:
        raise ValueError("changes.csv not found")
    since = _since(state, ctx.config.get("initial_days", 30))
    entries = sorted((e for e in parse_changes_csv(resp.text) if e[1] > since), key=lambda e: e[1])
    complete = True
    last = None
    batch: list[AdvisoryRecord] = []
    for path, when in entries:
        if budget[0] <= 0:
            complete = False
            break
        budget[0] -= 1
        url = fetch.resolve(base, path)
        try:
            batch.append(_fetch_doc(f, url, name))
            run.documents += 1
        except fetch.OutsideBaseError as exc:
            run.error(name, str(exc))
        except Exception as exc:  # noqa: BLE001 - a bad document is skipped and reported
            run.error(f"{name} {path}", exc)
        last = when
        if len(batch) >= 100:
            ctx.emit(batch)
            batch = []
    if batch:
        ctx.emit(batch)
    if last is not None:
        state["watermark"] = last.isoformat()
    if complete:
        # The validators only move once every listed change was read.
        f.remember(changes_url, resp)
        if entries:
            state["watermark"] = entries[-1][1].isoformat()


def _read_rolie(ctx: SourceContext, run: SourceRun, f: fetch.Fetcher, name: str, feed_url: str,
                state: dict, budget: list[int]) -> None:
    resp = f.get(feed_url, conditional=True)
    if resp.status_code == 304:
        run.not_modified += 1
        return
    if resp.status_code == 404:
        raise ValueError("ROLIE feed not found")
    data = f.json(resp)
    entries = (data.get("feed") or {}).get("entry") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError("not a ROLIE feed (no feed.entry list)")
    since = _since(state, ctx.config.get("initial_days", 30))
    wanted = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        when = nz.parse_dt(entry.get("updated") or entry.get("published"))
        href = None
        for link in entry.get("link") or []:
            if isinstance(link, dict) and link.get("rel") == "self" and str(link.get("href", "")).endswith(".json"):
                href = link["href"]
        href = href or (entry.get("content") or {}).get("src")
        if when is not None and href and when > since:
            wanted.append((when, fetch.resolve(feed_url, href)))
    wanted.sort()
    complete = True
    last = None
    batch: list[AdvisoryRecord] = []
    for when, url in wanted:
        if budget[0] <= 0:
            complete = False
            break
        budget[0] -= 1
        try:
            batch.append(_fetch_doc(f, url, name))
            run.documents += 1
        except fetch.OutsideBaseError as exc:
            run.error(name, str(exc))
        except Exception as exc:  # noqa: BLE001
            run.error(f"{name} entry", exc)
        last = when
    if batch:
        ctx.emit(batch)
    if last is not None:
        state["watermark"] = last.isoformat()
    if complete:
        f.remember(feed_url, resp)


def _distributions(meta: dict, metadata_url: str) -> tuple[list[str], list[str]]:
    dirs, feeds = [], []
    for dist in meta.get("distributions") or []:
        if not isinstance(dist, dict):
            continue
        if dist.get("directory_url"):
            dirs.append(fetch.resolve(metadata_url, str(dist["directory_url"])))
        for feed in (dist.get("rolie") or {}).get("feeds") or []:
            if isinstance(feed, dict) and feed.get("url"):
                feeds.append(fetch.resolve(metadata_url, str(feed["url"])))
    return dirs, feeds


def sync(ctx: SourceContext) -> SourceRun:
    run = SourceRun(state={"providers": dict((ctx.state or {}).get("providers") or {})})
    providers = [p for p in ctx.config.get("providers") or [] if p.get("enabled") and p.get("metadata_url")]
    validators = dict((ctx.state or {}).get("validators") or {})
    stats_total = {"requests": 0, "not_modified": 0}
    marks = []
    for provider in providers:
        name = provider["name"]
        bases = provider.get("base_urls") or []
        pstate = dict(run.state["providers"].get(name) or {})
        f = fetch.Fetcher(http=fetch.client(headers={"Accept": "application/json"}), bases=bases, validators=validators)
        budget = [int(ctx.config.get("max_documents", 300))]
        try:
            metadata_url = provider["metadata_url"]
            resp = f.get(metadata_url, conditional=True)
            if resp.status_code == 304:
                run.not_modified += 1
                dirs, feeds = pstate.get("dirs") or [], pstate.get("feeds") or []
            elif resp.status_code == 404:
                raise ValueError("provider-metadata.json not found (404)")
            else:
                meta = f.json(resp)
                if not isinstance(meta, dict):
                    raise ValueError("provider metadata is not a JSON object")
                dirs, feeds = _distributions(meta, metadata_url)
                # An aggregator lists providers; their metadata must be inside the bases too.
                for listed in meta.get("csaf_providers") or []:
                    sub_url = ((listed or {}).get("metadata") or {}).get("url")
                    if not sub_url:
                        continue
                    try:
                        sub = f.json(f.get(fetch.resolve(metadata_url, sub_url)))
                        d2, f2 = _distributions(sub if isinstance(sub, dict) else {}, sub_url)
                        dirs += d2
                        feeds += f2
                    except Exception as exc:  # noqa: BLE001
                        run.error(name, exc)
                if not dirs and not feeds:
                    raise ValueError("provider metadata lists no distribution")
                f.remember(metadata_url, resp)
            pstate["dirs"], pstate["feeds"] = dirs, feeds
            dist_state = dict(pstate.get("distributions") or {})
            for url in dirs:
                s = dict(dist_state.get(url) or {})
                try:
                    f.check(url.rstrip("/") + "/changes.csv")
                    _read_directory(ctx, run, f, name, url, s, budget)
                except Exception as exc:  # noqa: BLE001
                    run.error(name, exc)
                dist_state[url] = s
                if s.get("watermark"):
                    marks.append(s["watermark"])
            for url in feeds:
                s = dict(dist_state.get(url) or {})
                try:
                    _read_rolie(ctx, run, f, name, url, s, budget)
                except Exception as exc:  # noqa: BLE001
                    run.error(name, exc)
                dist_state[url] = s
                if s.get("watermark"):
                    marks.append(s["watermark"])
            pstate["distributions"] = dist_state
            pstate["last_documents"] = int(ctx.config.get("max_documents", 300)) - budget[0]
        except Exception as exc:  # noqa: BLE001 - one provider failing does not stop the others
            run.error(name, exc)
        finally:
            stats_total["requests"] += f.stats.requests
            stats_total["not_modified"] += f.stats.not_modified
            f.http.close()
        run.state["providers"][name] = pstate
    run.state["validators"] = validators
    run.requests = stats_total["requests"]
    run.watermark = max(marks) if marks else None
    run.details = {"providers": len(providers)}
    return run
