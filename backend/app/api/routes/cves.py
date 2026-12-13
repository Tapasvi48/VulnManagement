"""Unique CVEs: one row per CVE ID across the estate, with what carries it and how bad it is.

The "CVEs" tab of the Vulnerabilities page. A CVE can sit behind several unique
vulnerabilities (the same flaw on two node types, or in two LOBs), so its row rolls them up:
highest priority, worst exploit facts, total open hosts, and the vulnerabilities themselves.
"""

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.host_scan import VulnHostState
from app.models.risk_context import TelecomIntelEntry
from app.models.solution_status import RESOLVED
from app.models.threat_intel import CrowdStrikeCve
from app.models.vulnerability_group import VulnerabilityGroup

router = APIRouter(prefix="/api/cves", tags=["cves"])

_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class CveVuln(BaseModel):
    id: uuid.UUID
    vulnerability_name: str
    node_type: str
    lob: str
    priority_bucket: str | None
    risk_score: float | None
    solution_status: str
    hosts_open: int


class CveRow(BaseModel):
    cve_id: str
    priority_bucket: str | None  # highest across its vulnerabilities
    max_risk_score: float | None
    open: bool
    vulnerabilities: int
    vulnerabilities_open: int
    hosts_open: int
    cvss_v3: float | None
    epss_score: float | None
    is_kev: bool
    exprt_rating: str | None
    # The rating that scored: CrowdStrike ExPRT, else the public rating.
    rating: str | None = None
    rating_source: str | None = None  # crowdstrike | public
    exploit_status: str | None
    telecom_campaign: str | None
    lobs: list[str]
    node_types: list[str]
    first_seen_at: datetime | None
    items: list[CveVuln]


class CveList(BaseModel):
    total: int
    open: int
    items: list[CveRow]


@router.get("", response_model=CveList)
def list_cves(lob: str = "", search: str = "", open_only: bool = False, priority: str = "", rating: str = "",
              kev_only: bool = False, limit: int = Query(default=100, ge=1, le=5000), offset: int = Query(default=0, ge=0), db: Session = Depends(get_db)) -> CveList:
    """One row per CVE across the vulnerabilities carrying it. Reads columns only (no score
    breakdown JSON, no per-host rows - open hosts come from open_host_count), filters and
    pages on the server so lakhs of vulnerabilities stay cheap."""
    from types import SimpleNamespace

    VG = VulnerabilityGroup
    query = db.query(
        VG.id, VG.vulnerability_name, VG.node_type, VG.lob, VG.priority_bucket, VG.risk_score, VG.solution_status,
        VG.cve_list, VG.max_cvss_v3, VG.epss_score, VG.is_kev, VG.first_seen_at, VG.open_host_count, VG.host_count,
        VG.rating_source, VG.score_breakdown["cve_profile"]["rating"].astext.label("public_rating"),
    ).filter(func.cardinality(VG.cve_list) > 0)
    if lob:
        query = query.filter(VG.lob == lob)
    groups = [SimpleNamespace(**row._mapping) for row in query.all()]

    by_cve: dict[str, list] = {}
    for g in groups:
        for cve in {c.upper() for c in g.cve_list}:
            by_cve.setdefault(cve, []).append(g)
    cve_ids = list(by_cve)
    cs, ti = {}, {}
    for start in range(0, len(cve_ids), 5000):
        chunk = cve_ids[start:start + 5000]
        cs.update({r.cve_id: r for r in db.query(CrowdStrikeCve).filter(CrowdStrikeCve.cve_id.in_(chunk)).all()})
        ti.update({r.cve_id: r for r in db.query(TelecomIntelEntry).filter(
            TelecomIntelEntry.cve_id.in_(chunk), TelecomIntelEntry.is_active.is_(True)).all()})
    from app.prioritization.crowdstrike_client import EXPLOIT_STATUS_LABELS

    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    rows: list[CveRow] = []
    needle = search.strip().lower()
    for cve, gs in by_cve.items():
        open_gs = [g for g in gs if g.solution_status != RESOLVED]
        if open_only and not open_gs:
            continue
        if needle and needle not in cve.lower() and not any(needle in g.vulnerability_name.lower() for g in gs):
            continue
        cs_row = cs.get(cve)
        if kev_only and not (any(g.is_kev for g in gs) or (cs_row and cs_row.is_cisa_kev)):
            continue
        exprt = cs_row.exprt_rating if cs_row else None
        public = [g.public_rating for g in gs if g.rating_source == "public" and g.public_rating]
        cve_rating = exprt or (min(public, key=lambda r: order.index(r) if r in order else 9) if public else None)
        if rating and cve_rating != rating:
            continue
        ranked = sorted(gs, key=lambda g: (_RANK.get(g.priority_bucket or "", 9), -(g.risk_score or 0)))
        bucket = next((g.priority_bucket for g in ranked if g.solution_status != RESOLVED), None) or ranked[0].priority_bucket
        is_open = bool(open_gs)
        shown_bucket = (bucket or "unscored") if is_open else "resolved"
        if priority and shown_bucket != priority:
            continue
        cvss = [g.max_cvss_v3 for g in gs if g.max_cvss_v3 is not None]
        epss = [g.epss_score for g in gs if g.epss_score is not None]
        firsts = [g.first_seen_at for g in gs if g.first_seen_at]
        rows.append(CveRow(
            rating=cve_rating,
            rating_source="crowdstrike" if exprt else ("public" if cve_rating else None),
            cve_id=cve,
            priority_bucket=bucket,
            max_risk_score=max((g.risk_score for g in gs if g.risk_score is not None), default=None),
            open=is_open,
            vulnerabilities=len(gs),
            vulnerabilities_open=len(open_gs),
            hosts_open=sum((g.open_host_count or 0) for g in open_gs),
            cvss_v3=max(cvss) if cvss else (cs_row.base_score if cs_row else None),
            epss_score=max(epss) if epss else None,
            is_kev=any(g.is_kev for g in gs) or bool(cs_row and cs_row.is_cisa_kev),
            exprt_rating=exprt,
            exploit_status=EXPLOIT_STATUS_LABELS.get(cs_row.exploit_status) if cs_row and cs_row.exploit_status is not None else None,
            telecom_campaign=ti[cve].campaign if cve in ti else None,
            lobs=sorted({g.lob for g in gs}),
            node_types=sorted({g.node_type for g in gs}),
            first_seen_at=min(firsts) if firsts else None,
            items=[CveVuln(id=g.id, vulnerability_name=g.vulnerability_name, node_type=g.node_type, lob=g.lob,
                           priority_bucket=g.priority_bucket, risk_score=g.risk_score,
                           solution_status=g.solution_status,
                           hosts_open=(g.open_host_count or 0) if g.solution_status != RESOLVED else 0)
                   for g in ranked[:50]],
        ))
    rows.sort(key=lambda r: (not r.open, _RANK.get(r.priority_bucket or "", 9), -(r.max_risk_score or 0), -r.hosts_open, r.cve_id))
    limit = max(1, min(1000, limit))
    return CveList(total=len(rows), open=sum(1 for r in rows if r.open), items=rows[offset:offset + limit])
