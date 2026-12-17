"""The "new this week" inbox: what the daily intel and advisory sync brought that touches the
estate (GET /api/intel/new).

An item is one CVE (or, for a scanner finding without a CVE, one vulnerability) that became
new within the window (default 7 days) by any of:
  * nvd       - NVD published it (cve_enrichment.nvd_published; NVD rows exist only for CVEs
                the estate carries);
  * kev       - CISA added it to KEV (kev_entry.date_added);
  * advisory  - a vendor advisory naming it was published / first fetched;
  * scan      - a scan found a vulnerability for the first time (vulnerability_group.first_seen_at).
and that affects the estate: a vulnerability group carries the CVE (matched by CVE), or the
KEV entry's / advisory's vendor + product is software the scans saw on the estate's hosts
(matched by vendor/product, never by IP). The latter is a CVE "not confirmed by a scan yet":
the affected count is then the hosts running the product, per LOB.

Each item carries: CVE, title, sources, severity / CVSS / EPSS / KEV, matched products, the
affected asset count per LOB, whether a scan confirmed it, the vulnerabilities and advisories
behind it, the case it is on (linked or watched), and the last targeted scan requested for it.
Computed per request over the window only (bounded), sorted newest first, keyset-paged on
(at, key); the first page is cached (app/cache.py).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import String, cast, func, or_
from sqlalchemy.dialects.postgresql import ARRAY as PG_ARRAY
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.orm import Session

from app.cache import memo
from app.models.solution_status import RESOLVED
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance

MAX_ITEMS = 5000
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "none": 5}


def _overlap(column, values: list[str]):
    return column.op("&&")(cast(pg_array([str(v) for v in values]), PG_ARRAY(String)))


def _sev_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _ts(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    return None


@memo(namespaces=("data",), ttl=600, scoped=True, copy_result=False)
def _estate_products(db: Session) -> tuple[dict, dict]:
    """(product key -> display name, product key -> {lob: hosts running it}). Keys are the
    "vendor:product" and bare product forms (app/ingestion/tenable_scan.product_match_keys).

    An aggregate over every (vulnerability, host) pair (about 1 s at 6 lakh pairs), so it is
    cached per data version and shared by every page and filter of the "new" list. Read-only
    for callers."""
    from app.ingestion.tenable_scan import product_match_keys

    from app.models.host_scan import VulnHostState

    seen = (db.query(VulnHostState.group_key.label("gk"), VulnHostState.host_asset_id.label("hid"))
            .union(db.query(VulnerabilityGroup.group_key, VulnerabilityGroupInstance.host_asset_id)
                   .join(VulnerabilityGroupInstance,
                         VulnerabilityGroupInstance.vulnerability_group_id == VulnerabilityGroup.id))
            .subquery())
    rows = (db.query(VulnerabilityGroup.oem_vendor, VulnerabilityGroup.software_product, VulnerabilityGroup.lob,
                     func.count(func.distinct(seen.c.hid)))
            .join(seen, seen.c.gk == VulnerabilityGroup.group_key)
            .filter(VulnerabilityGroup.software_product.isnot(None))
            .group_by(VulnerabilityGroup.oem_vendor, VulnerabilityGroup.software_product, VulnerabilityGroup.lob).all())
    names: dict = {}
    hosts: dict = defaultdict(lambda: defaultdict(int))
    for vendor, product, lob, n in rows:
        for key in product_match_keys(vendor, product):
            names.setdefault(key, f"{vendor} {product}".strip() if vendor and vendor.lower() not in product.lower() else product)
            # Several groups of one product in a LOB share hosts: keep the largest count.
            hosts[key][lob] = max(hosts[key][lob], int(n or 0))
    return names, {k: dict(v) for k, v in hosts.items()}


def _keys_of(vendor: str | None, product: str | None) -> set[str]:
    from app.ingestion.tenable_scan import product_match_keys

    return product_match_keys(vendor, product) if product else set()


def collect(db: Session, days: int = 7) -> list[dict]:
    from app.models.advisory import Advisory, AdvisoryVulnerability
    from app.models.remediation_case import RemediationCase, RemediationCaseVulnerability, TargetedScan
    from app.models.threat_intel import CveEnrichment, EpssCache, KevEntry

    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    items: dict[str, dict] = {}

    def item(key: str, cve: str | None) -> dict:
        return items.setdefault(key, {
            "key": key, "cve": cve, "title": None, "sources": [], "at": None, "severity": None, "cvss": None,
            "epss": None, "kev": False, "products": set(), "group_ids": set(), "advisories": {},
            "product_keys": set(),
        })

    def mark(entry: dict, source: str, at) -> None:
        if source not in entry["sources"]:
            entry["sources"].append(source)
        at = _ts(at)
        if at and (entry["at"] is None or at > entry["at"]):
            entry["at"] = at

    # NVD: newly published CVEs the estate carries.
    for cve, published, score in (db.query(CveEnrichment.cve_id, CveEnrichment.nvd_published, CveEnrichment.cvss_v3_score)
                                  .filter(CveEnrichment.nvd_published >= since).limit(MAX_ITEMS)):
        e = item(cve, cve)
        mark(e, "nvd", published)
        e["cvss"] = score
    # KEV: added in the window.
    kev_rows = (db.query(KevEntry).filter(or_(KevEntry.date_added >= since.date(),
                                              (KevEntry.date_added.is_(None)) & (KevEntry.added_at >= since)))
                .limit(MAX_ITEMS).all())
    for k in kev_rows:
        e = item(k.cve_id, k.cve_id)
        mark(e, "kev", k.date_added or k.added_at)
        e["kev"] = True
        e["title"] = e["title"] or k.vulnerability_name
        e["product_keys"] |= _keys_of(k.vendor_project, k.product)
    # Advisories published (or first seen) in the window.
    adv_at = func.coalesce(Advisory.published, Advisory.created_at)
    advisories = db.query(Advisory).filter(adv_at >= since).order_by(adv_at.desc()).limit(MAX_ITEMS).all()
    linked = defaultdict(set)
    if advisories:
        for aid, gid in (db.query(AdvisoryVulnerability.advisory_id, AdvisoryVulnerability.vulnerability_group_id)
                         .filter(AdvisoryVulnerability.advisory_id.in_([a.id for a in advisories]))):
            linked[aid].add(gid)
    for a in advisories:
        info = {"id": str(a.id), "source": a.source, "source_id": a.source_id, "vendor": a.vendor, "title": a.title,
                "url": a.url, "severity": a.severity}
        keys = set(a.product_keys or [])
        targets = [(c, c) for c in (a.cves or [])] or [(f"advisory:{a.id}", None)]
        for key, cve in targets:
            e = item(key, cve)
            mark(e, f"advisory:{a.vendor or a.source}", a.published or a.created_at)
            e["advisories"][str(a.id)] = info
            e["title"] = e["title"] or a.title
            e["severity"] = e["severity"] or a.severity
            e["cvss"] = e["cvss"] if e["cvss"] is not None else a.cvss
            e["kev"] = e["kev"] or bool(a.exploited)
            e["product_keys"] |= keys
            e["group_ids"] |= linked.get(a.id, set())
    # Vulnerabilities a scan found for the first time.
    new_groups = (db.query(VulnerabilityGroup).filter(VulnerabilityGroup.first_seen_at >= since)
                  .order_by(VulnerabilityGroup.first_seen_at.desc()).limit(MAX_ITEMS).all())
    for g in new_groups:
        cves = [c.upper() for c in g.cve_list or []]
        for key, cve in ([(c, c) for c in cves] or [(f"vuln:{g.id}", None)]):
            e = item(key, cve)
            mark(e, "scan", g.first_seen_at)
            e["group_ids"].add(g.id)

    # Estate match by CVE.
    cves = sorted({e["cve"] for e in items.values() if e["cve"]})
    groups_by_cve: dict = defaultdict(list)
    all_groups: dict = {}
    if cves:
        for g in db.query(VulnerabilityGroup).filter(_overlap(VulnerabilityGroup.cve_list, cves)).all():
            all_groups[g.id] = g
            for c in g.cve_list or []:
                groups_by_cve[c.upper()].append(g)
    extra = {gid for e in items.values() for gid in e["group_ids"]} - set(all_groups)
    if extra:
        for g in db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id.in_(list(extra))).all():
            all_groups[g.id] = g
    names, product_hosts = _estate_products(db)
    epss = dict(db.query(EpssCache.cve_id, EpssCache.score).filter(EpssCache.cve_id.in_(cves))) if cves else {}
    kev_all = {c for (c,) in db.query(KevEntry.cve_id).filter(KevEntry.cve_id.in_(cves))} if cves else set()
    enrich = dict(db.query(CveEnrichment.cve_id, CveEnrichment.cvss_v3_score).filter(CveEnrichment.cve_id.in_(cves))) if cves else {}

    # Cases: linked by vulnerability, or watching the CVE.
    case_by_group: dict = {}
    if all_groups:
        for gid, cid, num, title, status in (
                db.query(RemediationCaseVulnerability.vulnerability_group_id, RemediationCase.id, RemediationCase.number,
                         RemediationCase.title, RemediationCase.status)
                .join(RemediationCase, RemediationCase.id == RemediationCaseVulnerability.case_id)
                .filter(RemediationCaseVulnerability.vulnerability_group_id.in_(list(all_groups)))):
            case_by_group.setdefault(gid, {"id": str(cid), "ref": f"CASE-{num:04d}", "title": title, "status": status})
    case_by_cve: dict = {}
    if cves:
        for c in db.query(RemediationCase).filter(_overlap(RemediationCase.watch_cves, cves)).all():
            for w in c.watch_cves or []:
                case_by_cve.setdefault(w, {"id": str(c.id), "ref": c.ref, "title": c.title, "status": c.status})
    # Last targeted scan per CVE / vulnerability.
    scan_by_cve: dict = {}
    scan_by_group: dict = {}
    scans = (db.query(TargetedScan).filter(TargetedScan.requested_at >= since - timedelta(days=30))
             .order_by(TargetedScan.requested_at.desc()).limit(2000).all())
    for s in scans:
        info = {"id": str(s.id), "status": s.status, "source": s.source, "lob": s.lob,
                "requested_at": s.requested_at.isoformat() if s.requested_at else None, "targets": s.target_count}
        for c in s.cve_ids or []:
            scan_by_cve.setdefault(c, info)
        if s.vulnerability_group_id:
            scan_by_group.setdefault(s.vulnerability_group_id, info)

    out = []
    for e in items.values():
        groups = list({g.id: g for g in ([all_groups[i] for i in e["group_ids"] if i in all_groups]
                                         + groups_by_cve.get(e["cve"] or "", []))}.values())
        by_lob: dict = defaultdict(int)
        open_groups = [g for g in groups if g.solution_status != RESOLVED and (g.open_host_count or 0) > 0]
        for g in open_groups:
            by_lob[g.lob] += int(g.open_host_count or 0)
        matched_keys = {k for k in e["product_keys"] if k in product_hosts}
        basis = "scan" if open_groups else None
        if not open_groups and matched_keys:
            basis = "product"
            for k in matched_keys:
                for lob, n in product_hosts[k].items():
                    by_lob[lob] = max(by_lob[lob], n)
        if not groups and not matched_keys:
            continue  # nothing in the estate is affected
        products = {f"{g.oem_vendor + ' ' if g.oem_vendor and g.software_product and g.oem_vendor.lower() not in g.software_product.lower() else ''}{g.software_product}"
                    for g in groups if g.software_product}
        products |= {names[k] for k in matched_keys}
        severity = e["severity"]
        if groups:
            best = min((g.priority_bucket or g.max_severity or "none" for g in groups), key=lambda s: _RANK.get(s, 9))
            severity = best if _RANK.get(best, 9) < _RANK.get(severity or "none", 9) else severity
        cvss = e["cvss"] if e["cvss"] is not None else enrich.get(e["cve"])
        severity = severity or _sev_from_cvss(cvss)
        case = next((case_by_group[g.id] for g in groups if g.id in case_by_group), None) or case_by_cve.get(e["cve"] or "")
        scan = scan_by_cve.get(e["cve"] or "") or next((scan_by_group[g.id] for g in groups if g.id in scan_by_group), None)
        last_seen = max((g.last_seen_at for g in groups if g.last_seen_at), default=None)
        out.append({
            "key": e["key"], "cve": e["cve"],
            "title": e["title"] or (groups[0].vulnerability_name if groups else e["cve"]),
            "sources": e["sources"], "at": e["at"].isoformat() if e["at"] else None,
            "severity": severity, "cvss": cvss, "epss": epss.get(e["cve"]) if e["cve"] else None,
            "kev": bool(e["kev"] or (e["cve"] in kev_all) or any(g.is_kev for g in groups)),
            "products": sorted(p for p in products if p),
            "affected": {"total": sum(by_lob.values()), "by_lob": dict(sorted(by_lob.items())), "basis": basis},
            "confirmed": bool(open_groups),
            "vulnerability_ids": [str(g.id) for g in sorted(groups, key=lambda g: -(g.risk_score or 0))][:50],
            "lobs": sorted({g.lob for g in groups} | set(by_lob)),
            "advisories": list(e["advisories"].values())[:10],
            "case": case, "scan": scan,
            "last_seen_at": last_seen.isoformat() if last_seen else None,
        })
    out.sort(key=lambda i: (i["at"] or "", i["key"]), reverse=True)
    return out


def page(items: list[dict], *, source: str = "", lob: str = "", confirmed: str = "", kev: str = "",
         severity: str = "", has_case: str = "", search: str = "", after: str | None = None,
         limit: int = 100) -> dict:
    def keep(i: dict) -> bool:
        if source and not any(s == source or s.startswith(source + ":") for s in i["sources"]):
            return False
        if lob and lob not in i["lobs"]:
            return False
        if confirmed in ("yes", "no") and i["confirmed"] != (confirmed == "yes"):
            return False
        if kev == "yes" and not i["kev"]:
            return False
        if severity and (i["severity"] or "") not in {s.strip().lower() for s in severity.split(",")}:
            return False
        if has_case in ("yes", "no") and bool(i["case"]) != (has_case == "yes"):
            return False
        if search:
            text = " ".join([i["cve"] or "", i["title"] or "", *i["products"],
                             *[a.get("source_id") or "" for a in i["advisories"]]]).lower()
            if search.strip().lower() not in text:
                return False
        return True

    rows = [i for i in items if keep(i)]
    counts = {
        "total": len(rows), "confirmed": sum(1 for i in rows if i["confirmed"]),
        "unconfirmed": sum(1 for i in rows if not i["confirmed"]), "kev": sum(1 for i in rows if i["kev"]),
        "with_case": sum(1 for i in rows if i["case"]),
        "by_source": {s: sum(1 for i in rows if any(x == s or x.startswith(s + ":") for x in i["sources"]))
                      for s in ("nvd", "kev", "advisory", "scan")},
    }
    if after:
        at, _, key = after.partition("|")
        rows = [i for i in rows if ((i["at"] or ""), i["key"]) < (at, key)]
    chunk = rows[:limit]
    more = len(rows) > limit
    return {"counts": counts, "items": chunk,
            "next_cursor": f"{chunk[-1]['at'] or ''}|{chunk[-1]['key']}" if more and chunk else None}
