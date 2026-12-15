"""Vendor advisories: list / detail, sync (all sources or one), source status and settings.

GET  /api/advisories                 filters: vendor, product, cve, severity, source, matched
                                     (yes/no: linked to a vulnerability in my estate), exploited,
                                     since (published on/after), search; keyset paging with
                                     `after` = the previous page's next_cursor. First page cached.
GET  /api/advisories/{id}            one advisory with its products, fixed versions and the
                                     vulnerabilities it is linked to (LOB scope applies).
POST /api/advisories/sync            admin: sync every enabled source in the background.
POST /api/advisories/sync/{source}   admin: one source (csaf, osv, ghsa, msrc, rss, crowdstrike).
GET  /api/advisories/sync/status     the job, polled.
GET  /api/advisories/sources         per-source status (last success, error, watermark, counts).
GET  /api/advisories/settings        per-source settings; the GitHub token is never returned.
PUT  /api/advisories/settings        admin: change settings / set or clear the GitHub token.
"""

from __future__ import annotations

import base64
import uuid
from datetime import date, datetime, time, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import and_, func, or_
from sqlalchemy.orm import Session

from app import net_guard
from app.advisories import config as adv_config
from app.advisories import normalize as nz
from app.advisories import sync as adv_sync
from app.api.deps import get_db
from app.db.session import SessionLocal
from app.models.advisory import ADVISORY_SOURCES, SOURCE_LABELS, Advisory, AdvisoryVulnerability
from app.models.solution_status import RESOLVED
from app.models.vulnerability_group import VulnerabilityGroup

router = APIRouter(prefix="/api/advisories", tags=["advisories"])


def _admin(action: str) -> None:
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(status_code=403, detail=f"Only an admin can {action}")


def _encode(published: datetime | None, ident: uuid.UUID) -> str:
    raw = f"{published.isoformat() if published else ''}|{ident}"
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _decode(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        when, ident = raw.split("|", 1)
        return datetime.fromisoformat(when), uuid.UUID(ident)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail="Invalid cursor") from exc


def _matches(db: Session, ids: list[uuid.UUID]) -> dict[uuid.UUID, dict]:
    """Per advisory: linked vulnerabilities, open ones and open hosts - within the LOB scope."""
    if not ids:
        return {}
    rows = (
        db.query(AdvisoryVulnerability.advisory_id, func.count(VulnerabilityGroup.id),
                 func.count(VulnerabilityGroup.id).filter(VulnerabilityGroup.solution_status != RESOLVED),
                 func.coalesce(func.sum(VulnerabilityGroup.open_host_count).filter(
                     VulnerabilityGroup.solution_status != RESOLVED), 0),
                 func.array_agg(func.distinct(VulnerabilityGroup.lob)))
        .join(VulnerabilityGroup, VulnerabilityGroup.id == AdvisoryVulnerability.vulnerability_group_id)
        .filter(AdvisoryVulnerability.advisory_id.in_(ids)).group_by(AdvisoryVulnerability.advisory_id).all()
    )
    return {r[0]: {"vulnerabilities": r[1], "open_vulnerabilities": r[2], "open_hosts": int(r[3] or 0),
                   "lobs": sorted(x for x in (r[4] or []) if x)} for r in rows}


def _fixed_versions(a: Advisory) -> list[str]:
    out: list[str] = []
    for p in a.products or []:
        for v in p.get("fixed") or []:
            label = f"{p.get('product')} {v}".strip()
            if label not in out:
                out.append(label)
    return out[:30]


def _summary(a: Advisory, m: dict | None) -> dict:
    m = m or {}
    return {
        "id": str(a.id), "source": a.source, "source_label": SOURCE_LABELS.get(a.source, a.source),
        "source_id": a.source_id, "feed": a.feed, "vendor": a.vendor, "title": a.title,
        "severity": a.severity, "severity_text": a.severity_text, "cvss": a.cvss,
        "published": a.published.isoformat() if a.published else None,
        "updated": a.updated.isoformat() if a.updated else None, "url": a.url, "cves": list(a.cves or []),
        "products": sorted({p.get("product") for p in a.products or [] if p.get("product")})[:20],
        "fixed_versions": _fixed_versions(a), "exploited": bool(a.exploited),
        "has_fix": bool(a.fix or _fixed_versions(a)), "has_workaround": bool(a.workaround),
        "matched": bool(m.get("vulnerabilities")), "matched_vulnerabilities": m.get("vulnerabilities", 0),
        "matched_open_vulnerabilities": m.get("open_vulnerabilities", 0),
        "matched_assets": m.get("open_hosts", 0), "matched_lobs": m.get("lobs", []),
    }


@router.get("")
def list_advisories(
    vendor: str = "", product: str = "", cve: str = "", severity: str = "", source: str = "",
    matched: str = "", exploited: str = "", since: date | None = None, search: str = "",
    after: str = "", limit: int = Query(default=50, ge=1, le=500), db: Session = Depends(get_db),
) -> dict:
    q = db.query(Advisory)
    if vendor:
        keys = [k for k in (nz.vendor_key(v) for v in vendor.split(",")) if k]
        q = q.filter(Advisory.vendor_key.in_(keys)) if keys else q
    if product:
        like = f"%{product.strip()}%"
        pk = nz.product_key(product)
        q = q.filter(or_(Advisory.title.ilike(like), func.array_to_string(Advisory.product_keys, " ").ilike(f"%{pk or product}%")))
    if cve:
        cves = [c for c in (nz.valid_cve(x) for x in cve.split(",")) if c]
        if not cves:
            raise HTTPException(status_code=422, detail="cve must be CVE ids such as CVE-2024-4577")
        q = q.filter(Advisory.cves.overlap(cves))
    if severity:
        q = q.filter(Advisory.severity.in_([s.strip().lower() for s in severity.split(",") if s.strip()]))
    if source:
        q = q.filter(Advisory.source.in_([s.strip() for s in source.split(",") if s.strip()]))
    if exploited in ("yes", "true", "1"):
        q = q.filter(Advisory.exploited.is_(True))
    if since:
        q = q.filter(Advisory.published >= datetime.combine(since, time.min, tzinfo=timezone.utc))
    if search:
        like = f"%{search.strip()}%"
        q = q.filter(or_(Advisory.title.ilike(like), Advisory.source_id.ilike(like), Advisory.vendor.ilike(like),
                         func.array_to_string(Advisory.cves, " ").ilike(like)))
    if matched in ("yes", "no", "true", "false"):
        linked = (db.query(AdvisoryVulnerability.advisory_id)
                  .join(VulnerabilityGroup, VulnerabilityGroup.id == AdvisoryVulnerability.vulnerability_group_id))
        cond = Advisory.id.in_(linked.scalar_subquery())
        q = q.filter(cond if matched in ("yes", "true") else ~cond)
    total = q.count()
    by_severity = dict(q.with_entities(Advisory.severity, func.count(Advisory.id)).group_by(Advisory.severity).all())
    page = q
    if after:
        when, ident = _decode(after)
        page = page.filter(or_(Advisory.published < when, and_(Advisory.published == when, Advisory.id < ident)))
    rows = page.order_by(Advisory.published.desc().nullslast(), Advisory.id.desc()).limit(limit + 1).all()
    more = len(rows) > limit
    rows = rows[:limit]
    m = _matches(db, [a.id for a in rows])
    vendors = [v for (v,) in db.query(Advisory.vendor).filter(Advisory.vendor.isnot(None))
               .group_by(Advisory.vendor).order_by(func.count(Advisory.id).desc()).limit(50)]
    return {
        "total": total,
        "counts": {s: by_severity.get(s, 0) for s in ("critical", "high", "medium", "low", "none")}
        | {"unrated": by_severity.get(None, 0)},
        "vendors": vendors,
        "sources": [{"source": s, "label": SOURCE_LABELS[s]} for s in ADVISORY_SOURCES],
        "items": [_summary(a, m.get(a.id)) for a in rows],
        "next_cursor": _encode(rows[-1].published, rows[-1].id) if more and rows else None,
    }


class SyncIn(BaseModel):
    sources: list[str] | None = None


def _start(background: BackgroundTasks, db: Session, sources: list[str] | None) -> dict:
    _admin("sync the advisory sources")
    if not adv_config.master_enabled(db):
        raise HTTPException(status_code=409, detail="Vendor advisories are turned off. Turn them on to sync.")
    wanted = sources or adv_sync.enabled_sources(db)
    unknown = [s for s in wanted if s not in adv_sync.ADAPTERS]
    if unknown:
        raise HTTPException(status_code=404, detail=f"Unknown advisory source: {', '.join(unknown)}")
    if net_guard.offline():
        # Offline installations still build CrowdStrike's advisories from the local data.
        wanted = [s for s in wanted if not adv_sync._needs_network(s)]
        if not wanted:
            raise HTTPException(status_code=409, detail="Public threat intel is offline on this installation (PUBLIC_INTEL_OFFLINE).")
    if not wanted:
        raise HTTPException(status_code=409, detail="No advisory source is enabled")
    if adv_sync.is_running(db):
        raise HTTPException(status_code=409, detail="An advisory sync is already running")
    job = adv_sync.start_job(db, wanted, "manual")
    background.add_task(adv_sync.run_job, SessionLocal, wanted, "manual")
    return job


@router.post("/sync", status_code=202)
def sync_all(background: BackgroundTasks, payload: SyncIn | None = None, db: Session = Depends(get_db)) -> dict:
    return _start(background, db, payload.sources if payload else None)


@router.get("/sync/status")
def sync_status(db: Session = Depends(get_db)) -> dict:
    return adv_sync.get_progress(db) or {"status": "idle"}


@router.post("/sync/{source}", status_code=202)
def sync_one(source: str, background: BackgroundTasks, db: Session = Depends(get_db)) -> dict:
    if source not in adv_sync.ADAPTERS:
        raise HTTPException(status_code=404, detail=f"Unknown advisory source: {source}")
    return _start(background, db, [source])


@router.get("/sources")
def sources(db: Session = Depends(get_db)) -> dict:
    return adv_sync.status(db)


class SettingsIn(BaseModel):
    csaf: dict | None = None
    osv: dict | None = None
    ghsa: dict | None = None
    msrc: dict | None = None
    rss: dict | None = None
    crowdstrike: dict | None = None
    # The one switch for every advisory source.
    master_enabled: bool | None = None
    # Write-only. "" clears the stored token.
    github_token: str | None = None


def _settings_out(db: Session) -> dict:
    return {**adv_config.get_config(db), "master_enabled": adv_config.master_enabled(db),
            "github_token": adv_config.github_token_status(db)}


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)) -> dict:
    return _settings_out(db)


@router.put("/settings")
def put_settings(payload: SettingsIn, db: Session = Depends(get_db)) -> dict:
    _admin("change the advisory sources")
    data = payload.model_dump(exclude_unset=True)
    token = data.pop("github_token", None)
    master = data.pop("master_enabled", None)
    try:
        adv_config.set_config(db, {k: v for k, v in data.items() if v is not None})
    except (adv_config.ConfigError, ValueError, TypeError, KeyError) as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc) or "Invalid advisory settings") from exc
    if token is not None:
        adv_config.set_github_token(db, token)
    if master is not None:
        adv_config.set_master_enabled(db, master)
    db.commit()
    return _settings_out(db)


@router.get("/{advisory_id}")
def get_advisory(advisory_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    a = db.get(Advisory, advisory_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Advisory not found")
    out = _summary(a, _matches(db, [a.id]).get(a.id))
    links = (
        db.query(VulnerabilityGroup, AdvisoryVulnerability.match_kind)
        .join(AdvisoryVulnerability, AdvisoryVulnerability.vulnerability_group_id == VulnerabilityGroup.id)
        .filter(AdvisoryVulnerability.advisory_id == a.id)
        .order_by(VulnerabilityGroup.risk_score.desc().nullslast()).limit(500).all()
    )
    from app.models.remediation_case import RemediationCase, RemediationCaseAdvisory

    cases = (db.query(RemediationCase).join(RemediationCaseAdvisory, RemediationCaseAdvisory.case_id == RemediationCase.id)
             .filter(RemediationCaseAdvisory.advisory_id == a.id).all())
    out.update({
        "summary": a.summary, "fix": a.fix, "workaround": a.workaround, "product_details": a.products or [],
        "vulnerability_items": [
            {"id": str(g.id), "vulnerability_name": g.vulnerability_name, "lob": g.lob, "node_type": g.node_type,
             "software_product": g.software_product, "software_version": g.software_version,
             "risk_score": g.risk_score, "priority_bucket": g.priority_bucket, "solution_status": g.solution_status,
             "open_hosts": g.open_host_count if g.solution_status != RESOLVED else 0, "match_kind": kind,
             "cves": list(g.cve_list or [])}
            for g, kind in links
        ],
        "cases": [{"id": str(c.id), "ref": c.ref, "title": c.title, "status": c.status} for c in cases],
    })
    return out


def advisories_for_group(db: Session, group: VulnerabilityGroup) -> list[dict]:
    """The vendor-confirmed fix information shown on a vulnerability (its breakdown and detail)."""
    rows = (db.query(Advisory, AdvisoryVulnerability.match_kind)
            .join(AdvisoryVulnerability, AdvisoryVulnerability.advisory_id == Advisory.id)
            .filter(AdvisoryVulnerability.vulnerability_group_id == group.id)
            .order_by(Advisory.published.desc().nullslast()).limit(20).all())
    out = []
    for a, kind in rows:
        out.append({"id": str(a.id), "source": a.source, "source_id": a.source_id, "vendor": a.vendor, "title": a.title,
                    "url": a.url, "severity": a.severity, "published": a.published.isoformat() if a.published else None,
                    "fixed_versions": _fixed_versions(a), "fix": (a.fix or "")[:2000] or None,
                    "workaround": (a.workaround or "")[:2000] or None, "exploited": bool(a.exploited),
                    "match_kind": kind})
    return out
