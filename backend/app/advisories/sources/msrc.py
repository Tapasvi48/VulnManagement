"""Microsoft MSRC CVRF API v3 (monthly security update documents).

Incremental by the month list: GET /updates lists every monthly document with its
CurrentReleaseDate; only documents that are new or whose CurrentReleaseDate moved since the
last run are downloaded (the first run takes the last `initial_months`). Each CVE in a
document becomes one advisory (source id = CVE id): title, MSRC severity, CVSS, the KB / build
that fixes it per product, and "Exploited:Yes" from the Exploit Status threat - an explicit
vendor statement of exploitation.
"""

from __future__ import annotations

from app.advisories import fetch
from app.advisories import normalize as nz
from app.advisories.sources.base import SourceContext, SourceRun
from app.advisories.store import AdvisoryRecord

SOURCE = "msrc"
FEED_ID = "adv_msrc"
LABEL = "Microsoft MSRC"
# CVRF threat types: 0 Impact, 1 Exploit Status, 3 Severity.
_EXPLOIT_STATUS, _SEVERITY = 1, 3


def _value(obj) -> str | None:
    if isinstance(obj, dict):
        return obj.get("Value")
    return obj if isinstance(obj, str) else None


def parse_document(doc: dict, month: str) -> list[AdvisoryRecord]:
    if not isinstance(doc, dict) or not isinstance(doc.get("Vulnerability"), list):
        raise ValueError("not a CVRF document (no Vulnerability list)")
    names = {}
    tree = doc.get("ProductTree") or {}
    for p in tree.get("FullProductName") or []:
        if isinstance(p, dict) and p.get("ProductID"):
            names[str(p["ProductID"])] = _value(p) or p.get("Value")
    out = []
    for v in doc["Vulnerability"]:
        if not isinstance(v, dict):
            continue
        cve = nz.valid_cve(str(v.get("CVE") or ""))
        if not cve:
            continue
        severities, exploited = [], False
        for t in v.get("Threats") or []:
            if not isinstance(t, dict):
                continue
            desc = _value(t.get("Description")) or ""
            if t.get("Type") == _EXPLOIT_STATUS and nz.states_exploitation(desc.replace(";", ". ")):
                exploited = True
            if t.get("Type") == _SEVERITY and desc:
                severities.append(nz.normalize_severity(desc))
        scores = [float(s["BaseScore"]) for s in v.get("CVSSScoreSets") or []
                  if isinstance(s, dict) and isinstance(s.get("BaseScore"), (int, float))]
        per_product: dict[str, dict] = {}
        fixes = []
        for r in v.get("Remediations") or []:
            if not isinstance(r, dict) or r.get("Type") not in (2, "Vendor Fix"):
                continue
            kb = _value(r.get("Description"))
            build = r.get("FixedBuild")
            for pid in r.get("ProductID") or []:
                name = names.get(str(pid))
                if not name:
                    continue
                entry = per_product.setdefault(name, {"vendor": "Microsoft", "product": name, "affected": [], "fixed": []})
                if build and build not in entry["fixed"]:
                    entry["fixed"].append(str(build))
            if kb and (f"KB{kb}" if kb.isdigit() else kb) not in fixes:
                fixes.append(f"KB{kb}" if kb.isdigit() else kb)
        notes = v.get("Notes") or []
        summary = next((_value(n) for n in notes if isinstance(n, dict) and n.get("Type") in (1, 2, "Description")), None)
        revisions = [nz.parse_dt(r.get("Date")) for r in v.get("RevisionHistory") or [] if isinstance(r, dict)]
        revisions = [r for r in revisions if r]
        out.append(AdvisoryRecord(
            source=SOURCE, source_id=cve, feed=month, raw=v, vendor="Microsoft",
            title=_value(v.get("Title")) or cve, summary=nz.strip_html(summary),
            severity_text=nz.worst_severity(severities), cvss=max(scores) if scores else None,
            published=min(revisions) if revisions else None, updated=max(revisions) if revisions else None,
            url=f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}", cves=[cve],
            products=list(per_product.values())[:200],
            fix=("Install " + ", ".join(fixes[:15])) if fixes else None, exploited=exploited,
        ))
    return out


def sync(ctx: SourceContext) -> SourceRun:
    cfg = ctx.config
    api = cfg.get("api_base", "https://api.msrc.microsoft.com/cvrf/v3.0").rstrip("/")
    run = SourceRun(state={"months": dict((ctx.state or {}).get("months") or {}),
                           "floor": (ctx.state or {}).get("floor")})
    validators = dict((ctx.state or {}).get("validators") or {})
    f = fetch.Fetcher(http=fetch.client(headers={"Accept": "application/json"}), bases=[api + "/"], validators=validators)
    try:
        url = f"{api}/updates"
        resp = f.get(url, conditional=True)
        if resp.status_code == 304:
            run.not_modified += 1
        else:
            data = f.json(resp)
            months = data.get("value") if isinstance(data, dict) else None
            if not isinstance(months, list):
                raise ValueError("updates answer has no value list")
            months = [m for m in months if isinstance(m, dict) and m.get("ID")]
            months.sort(key=lambda m: str(m.get("InitialReleaseDate") or ""))
            seen = run.state["months"]
            # The first run reads the last `initial_months` only; that floor is kept, so a later
            # change of the month list does not pull the older months in.
            floor = str((ctx.state or {}).get("floor") or "")
            if not seen and not floor and months:
                floor = str(months[-max(1, int(cfg.get("initial_months", 3)))].get("InitialReleaseDate") or "")
            if floor:
                months = [m for m in months if str(m.get("InitialReleaseDate") or "") >= floor]
            run.state["floor"] = floor
            all_ok = True
            for m in months:
                mid, current = str(m["ID"]), str(m.get("CurrentReleaseDate") or "")
                if seen.get(mid) == current:
                    continue
                try:
                    doc_url = f"{api}/cvrf/{mid}"
                    doc = f.get(doc_url)
                    if doc.status_code == 404:
                        continue
                    records = parse_document(f.json(doc), mid)
                    run.documents += len(records)
                    for start in range(0, len(records), 200):
                        ctx.emit(records[start:start + 200])
                    seen[mid] = current
                except Exception as exc:  # noqa: BLE001
                    all_ok = False
                    run.error(mid, exc)
            if all_ok:
                f.remember(url, resp)
            run.watermark = max((v for v in seen.values() if v), default=None)
    except Exception as exc:  # noqa: BLE001
        run.error("MSRC", exc)
    finally:
        run.requests = f.stats.requests
        f.http.close()
    run.state["validators"] = validators
    return run
