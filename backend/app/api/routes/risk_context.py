"""Telecom intel (campaign CVE watchlist + weak-configuration patterns) and compensating
controls - the two pieces of prioritization context an analyst maintains by hand."""

import uuid
from datetime import date

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.models.risk_context import CompensatingControl, TelecomIntelEntry
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import controls as controls_mod
from app.prioritization import telecom_intel
from app.prioritization.telecom_catalog import TelecomCatalog
from app.schemas.risk_context import (
    ControlIn,
    ControlOptionsOut,
    ControlOut,
    ControlScope,
    TelecomIntelIn,
    TelecomIntelListOut,
    TelecomIntelOut,
    WeaknessPatternOut,
)
from app.settings_store import get_telecom_profile

router = APIRouter(prefix="/api", tags=["risk-context"])


# --- telecom intel -----------------------------------------------------------


@router.get("/telecom-intel", response_model=TelecomIntelListOut)
def list_telecom_intel(db: Session = Depends(get_db)) -> TelecomIntelListOut:
    telecom_intel.ensure_seeded(db)
    groups = db.query(VulnerabilityGroup.cve_list, VulnerabilityGroup.vulnerability_name).all()
    cve_counts: dict[str, int] = {}
    for cve_list, _name in groups:
        for cve in {c.upper() for c in (cve_list or [])}:
            cve_counts[cve] = cve_counts.get(cve, 0) + 1
    entries = db.query(TelecomIntelEntry).order_by(TelecomIntelEntry.cve_id.desc()).all()
    return TelecomIntelListOut(
        entries=[
            TelecomIntelOut.model_validate(e).model_copy(
                update={"affected_vulnerabilities": cve_counts.get(e.cve_id, 0)}
            )
            for e in entries
        ],
        patterns=[
            WeaknessPatternOut(
                id=p.id,
                label=p.label,
                why=p.why,
                affected_vulnerabilities=sum(1 for _c, name in groups if p.regex.search(name or "")),
            )
            for p in telecom_intel.WEAKNESS_PATTERNS
        ],
    )


@router.put("/telecom-intel", response_model=TelecomIntelOut)
def upsert_telecom_intel(payload: TelecomIntelIn, db: Session = Depends(get_db)) -> TelecomIntelOut:
    cve_id = payload.cve_id.strip().upper()
    if not telecom_intel._CVE_RE.fullmatch(cve_id):
        raise HTTPException(status_code=400, detail="Not a CVE identifier (expected CVE-YYYY-NNNN).")
    entry = db.get(TelecomIntelEntry, cve_id)
    if entry is None:
        entry = TelecomIntelEntry(cve_id=cve_id, origin="manual")
        db.add(entry)
    for key in ("campaign", "source", "url", "note"):
        setattr(entry, key, (getattr(payload, key) or "").strip() or None)
    entry.is_active = payload.is_active
    db.commit()
    db.refresh(entry)
    return TelecomIntelOut.model_validate(entry)


@router.delete("/telecom-intel/{cve_id}", status_code=204)
def delete_telecom_intel(cve_id: str, db: Session = Depends(get_db)) -> None:
    entry = db.get(TelecomIntelEntry, cve_id.strip().upper())
    if entry is None:
        raise HTTPException(status_code=404, detail="Not found")
    if entry.origin == "seed":
        # Deleting a seed row would only make ensure_seeded put it back; switching it off
        # is what "remove" means for those.
        entry.is_active = False
    else:
        db.delete(entry)
    db.commit()


@router.post("/telecom-intel/import", response_model=TelecomIntelListOut)
async def import_telecom_intel(
    file: UploadFile = File(...), db: Session = Depends(get_db)
) -> TelecomIntelListOut:
    try:
        telecom_intel.import_csv(db, await file.read())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return list_telecom_intel(db)


# --- compensating controls ---------------------------------------------------


def _facts_for_groups(db: Session) -> list[tuple[controls_mod.FindingFacts, int]]:
    """The facts a control's scope can match, once per distinct (node type, LOB, CVEs, name)
    with how many vulnerabilities share them - grouped in SQL, not one object per row."""
    from sqlalchemy import func

    G = VulnerabilityGroup
    return [
        (
            controls_mod.FindingFacts(
                node_types={node_type} if node_type else set(),
                lobs={lob} if lob else set(),
                cves=set(cves or []),
                plugin_ids=set(),
                vulnerability_name=name,
            ),
            n,
        )
        for node_type, lob, cves, name, n in db.query(G.node_type, G.lob, G.cve_list, G.vulnerability_name, func.count())
        .group_by(G.node_type, G.lob, G.cve_list, G.vulnerability_name)
    ]


def _control_out(
    control: CompensatingControl, facts: list[tuple[controls_mod.FindingFacts, int]], catalog: TelecomCatalog
) -> ControlOut:
    scope = controls_mod.normalize_scope(control.scope)
    # Plugin-id scoping needs the raw findings, which this count does not load; such a
    # control's count reflects its other scope fields only.
    countable = {k: v for k, v in scope.items() if k != "plugin_ids"}
    return ControlOut(
        id=control.id,
        name=control.name,
        description=control.description,
        reduction_pct=control.reduction_pct,
        scope=ControlScope(**scope),
        is_active=control.is_active,
        review_by=control.review_by,
        expired=bool(control.review_by and control.review_by < date.today()),
        covered_vulnerabilities=sum(
            n for f, n in facts if controls_mod.control_matches(countable, f, catalog)
        ),
    )


@router.get("/compensating-controls", response_model=list[ControlOut])
def list_controls(db: Session = Depends(get_db)) -> list[ControlOut]:
    controls = db.query(CompensatingControl).order_by(CompensatingControl.name).all()
    if not controls:  # nothing to count: do not read the estate
        return []
    facts = _facts_for_groups(db)
    catalog = TelecomCatalog(get_telecom_profile(db))
    return [_control_out(c, facts, catalog) for c in controls]


@router.get("/compensating-controls/options", response_model=ControlOptionsOut)
def control_options(db: Session = Depends(get_db)) -> ControlOptionsOut:
    node_types = sorted(
        {r[0] for r in db.query(HostAsset.node_type).distinct().all() if r[0]}
        | {r[0] for r in db.query(VulnerabilityGroup.node_type).distinct().all() if r[0]}
    )
    lobs = sorted({r[0] for r in db.query(LineOfBusiness.name).all() if r[0]})
    return ControlOptionsOut(node_types=node_types, lobs=lobs)


def _apply(control: CompensatingControl, payload: ControlIn) -> None:
    scope = controls_mod.normalize_scope(payload.scope.model_dump())
    if not scope:
        raise HTTPException(
            status_code=400,
            detail="Say what the control covers: at least one node type, LOB, CVE, plugin ID or name.",
        )
    control.name = payload.name.strip()
    control.description = (payload.description or "").strip() or None
    control.reduction_pct = payload.reduction_pct
    control.scope = scope
    control.is_active = payload.is_active
    control.review_by = payload.review_by


@router.post("/compensating-controls", response_model=ControlOut, status_code=201)
def create_control(payload: ControlIn, db: Session = Depends(get_db)) -> ControlOut:
    control = CompensatingControl()
    _apply(control, payload)
    db.add(control)
    db.commit()
    db.refresh(control)
    return _control_out(control, _facts_for_groups(db), TelecomCatalog(get_telecom_profile(db)))


@router.put("/compensating-controls/{control_id}", response_model=ControlOut)
def update_control(
    control_id: uuid.UUID, payload: ControlIn, db: Session = Depends(get_db)
) -> ControlOut:
    control = db.get(CompensatingControl, control_id)
    if control is None:
        raise HTTPException(status_code=404, detail="Not found")
    _apply(control, payload)
    db.commit()
    db.refresh(control)
    return _control_out(control, _facts_for_groups(db), TelecomCatalog(get_telecom_profile(db)))


@router.delete("/compensating-controls/{control_id}", status_code=204)
def delete_control(control_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    control = db.get(CompensatingControl, control_id)
    if control is None:
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(control)
    db.commit()


# --- compensating controls: template + bulk import ------------------------------------

CONTROL_COLUMNS = (
    ("name", "Control Name", "Required. Unique - re-importing updates the control with this name"),
    ("reduction_pct", "Lowers Score By (%)", "5-90. How much the control reduces the risk score"),
    ("node_types", "Node Types", "Comma-separated, e.g. HSS, STP (catalog names or your inventory names)"),
    ("lobs", "Line of Business", "Comma-separated LOB names"),
    ("cves", "CVE IDs", "Comma-separated"),
    ("plugin_ids", "Plugin IDs", "Comma-separated Nessus plugin IDs"),
    ("name_contains", "Vulnerability Name Contains", "Text in the finding name, e.g. Telnet"),
    ("review_by", "Review By", "YYYY-MM-DD. After this date the control stops applying until renewed"),
    ("description", "Why It Lowers The Risk", "e.g. Signalling firewall blocks SS7 from interconnect"),
)


@router.get("/compensating-controls/template")
def control_template():
    import io

    from fastapi.responses import Response
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    wb = Workbook()
    ws = wb.active
    ws.title = "Controls"
    ws.append([label for _k, label, _h in CONTROL_COLUMNS])
    ws.append(["Signalling firewall in front of STP/DRA", 30, "STP, DRA", "", "", "", "", "2027-06-30",
               "SS7/Diameter firewall filters interconnect traffic"])
    ws.append(["Telnet restricted to jump hosts", 40, "", "Core", "", "", "Telnet", "2027-03-31",
               "ACL allows telnet only from the PAM jump servers"])
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F2937")
    for i, (_k, label, _h) in enumerate(CONTROL_COLUMNS, start=1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = max(16, len(label) + 4)
    guide = wb.create_sheet("How to fill")
    guide.append(["Column", "What to enter"])
    for _k, label, help_text in CONTROL_COLUMNS:
        guide.append([label, help_text])
    guide.append([])
    guide.append(["Fill at least one of Node Types, Line of Business, CVE IDs, Plugin IDs or Vulnerability "
                  "Name Contains. Every filled column must match; values within a column are OR."])
    guide.column_dimensions["A"].width = 30
    guide.column_dimensions["B"].width = 100
    buf = io.BytesIO()
    wb.save(buf)
    return Response(
        content=buf.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="compensating-controls-template.xlsx"'},
    )


@router.post("/compensating-controls/import")
async def import_controls(file: UploadFile = File(...), db: Session = Depends(get_db)) -> dict:
    """Upserts controls by name from the template (or any sheet with the same headers)."""
    from datetime import datetime as _dt

    from app.remediation.exceptions import _norm_header, read_table

    try:
        headers, rows = read_table(await file.read(), file.filename or "")
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Could not read the file ({type(exc).__name__}).") from exc
    by_norm = {_norm_header(h): h for h in headers}
    column = {k: by_norm.get(_norm_header(label)) or by_norm.get(_norm_header(k)) for k, label, _h in CONTROL_COLUMNS}
    if not column["name"]:
        raise HTTPException(status_code=400, detail="No 'Control Name' column - use the template headers.")
    result = {"created": 0, "updated": 0, "skipped": 0, "errors": []}
    for index, row in enumerate(rows, start=2):
        def cell(key):
            col = column[key]
            value = row.get(col) if col else None
            return "" if value is None else str(value).strip()
        name = cell("name")
        try:
            pct = int(float(cell("reduction_pct") or 20))
            if not 5 <= pct <= 90:
                raise ValueError("Lowers Score By must be 5-90")
            review = cell("review_by")
            review_by = _dt.strptime(review[:10], "%Y-%m-%d").date() if review else None
            scope = controls_mod.normalize_scope({
                "node_types": cell("node_types"), "lobs": cell("lobs"), "cves": cell("cves"),
                "plugin_ids": cell("plugin_ids"), "name_contains": cell("name_contains"),
            })
            if not name:
                raise ValueError("missing Control Name")
            if not scope:
                raise ValueError("does not say what it covers")
        except ValueError as exc:
            result["skipped"] += 1
            result["errors"].append(f"Row {index}: {exc}")
            continue
        control = db.query(CompensatingControl).filter(CompensatingControl.name == name).one_or_none()
        result["updated" if control else "created"] += 1
        if control is None:
            control = CompensatingControl(name=name)
            db.add(control)
        control.reduction_pct = pct
        control.scope = scope
        control.review_by = review_by
        control.description = cell("description") or control.description
        control.is_active = True
    db.commit()
    return result
