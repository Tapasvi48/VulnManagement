import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.api.routes.scans import delete_scan_data
from app.models.inventory_import import InventoryImport
from app.models.sbom import SbomSnapshot
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.models.host_asset import HostAsset
from app.reports.lob_report import render_lob_report
from app.schemas.lobs import (
    LineOfBusinessCreate,
    LineOfBusinessOut,
    LineOfBusinessUpdate,
)

router = APIRouter(prefix="/api/lobs", tags=["lobs"])


@router.get("", response_model=list[LineOfBusinessOut])
def list_lobs(
    include_inactive: bool = False, db: Session = Depends(get_db)
) -> list[LineOfBusinessOut]:
    query = db.query(LineOfBusiness)
    if not include_inactive:
        query = query.filter(LineOfBusiness.is_active.is_(True))
    lobs = query.order_by(LineOfBusiness.sort_order.asc(), LineOfBusiness.name.asc()).all()
    return [LineOfBusinessOut.model_validate(lob) for lob in lobs]


@router.post("", response_model=LineOfBusinessOut, status_code=201)
def create_lob(
    payload: LineOfBusinessCreate, db: Session = Depends(get_db)
) -> LineOfBusinessOut:
    existing = (
        db.query(LineOfBusiness)
        .filter(LineOfBusiness.name == payload.name)
        .one_or_none()
    )
    if existing is not None:
        raise HTTPException(status_code=400, detail="A LOB with this name already exists")

    lob = LineOfBusiness(
        name=payload.name,
        description=payload.description,
        sort_order=payload.sort_order,
        owner_email=(payload.owner_email or "").strip() or None,
        tenable_repository=(payload.tenable_repository or "").strip() or None,
    )
    db.add(lob)
    db.commit()
    db.refresh(lob)
    return LineOfBusinessOut.model_validate(lob)


@router.get("/{lob_id}", response_model=LineOfBusinessOut)
def get_lob(lob_id: uuid.UUID, db: Session = Depends(get_db)) -> LineOfBusinessOut:
    lob = db.get(LineOfBusiness, lob_id)
    if lob is None:
        raise HTTPException(status_code=404, detail="LOB not found")
    return LineOfBusinessOut.model_validate(lob)


@router.patch("/{lob_id}", response_model=LineOfBusinessOut)
def update_lob(
    lob_id: uuid.UUID, payload: LineOfBusinessUpdate, db: Session = Depends(get_db)
) -> LineOfBusinessOut:
    lob = db.get(LineOfBusiness, lob_id)
    if lob is None:
        raise HTTPException(status_code=404, detail="LOB not found")

    updates = payload.model_dump(exclude_unset=True)
    if "name" in updates and updates["name"] is not None:
        new_name = updates["name"].strip()
        if not new_name:
            raise HTTPException(status_code=400, detail="name must not be blank")
        clash = (
            db.query(LineOfBusiness)
            .filter(LineOfBusiness.name == new_name, LineOfBusiness.id != lob_id)
            .one_or_none()
        )
        if clash is not None:
            raise HTTPException(status_code=400, detail="A LOB with this name already exists")
        if new_name != lob.name and _holds_data(db, lob):
            # Vulnerabilities, assets, tickets and per-host state store the LOB by name (and
            # group keys embed it): renaming only this row would orphan all of them.
            raise HTTPException(
                status_code=409,
                detail="This LOB already holds scans or assets; renaming it is not supported. "
                       "Change its description, or create a new LOB and re-import.",
            )
        updates["name"] = new_name

    for key, value in updates.items():
        setattr(lob, key, value)

    db.commit()
    db.refresh(lob)
    return LineOfBusinessOut.model_validate(lob)


@router.delete("/{lob_id}", status_code=204)
def delete_lob(lob_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    """Hard-deletes a LOB and everything under it: scans, findings, inventory imports, and
    vulnerability groups. Irreversible - the frontend gates this behind a strong confirm.

    For routine removal, prefer deactivating the LOB (PATCH is_active=false) instead - this
    is only for actually wiping a LOB's data.
    """
    lob = db.get(LineOfBusiness, lob_id)
    if lob is None:
        raise HTTPException(status_code=404, detail="LOB not found")

    for scan_import in db.query(ScanImport).filter(ScanImport.lob_id == lob_id).all():
        delete_scan_data(db, scan_import)

    for inv in db.query(InventoryImport).filter(InventoryImport.lob_id == lob_id).all():
        storage_path = inv.storage_path
        db.delete(inv)
        db.commit()
        Path(storage_path).unlink(missing_ok=True)

    stale_group_ids = [
        row[0]
        for row in db.query(VulnerabilityGroup.id).filter(VulnerabilityGroup.lob == lob.name).all()
    ]
    if stale_group_ids:
        db.query(VulnerabilityGroupInstance).filter(
            VulnerabilityGroupInstance.vulnerability_group_id.in_(stale_group_ids)
        ).delete(synchronize_session=False)
        db.query(VulnerabilityGroup).filter(
            VulnerabilityGroup.id.in_(stale_group_ids)
        ).delete(synchronize_session=False)
        db.commit()

    # Assets of this LOB: nothing backs them now. Their per-host state goes with them.
    from app.ingestion.host_cleanup import prune_orphan_hosts

    lob_name = lob.name
    db.delete(lob)
    db.commit()
    prune_orphan_hosts(db, lob_name)


@router.get("/{lob_id}/report.pdf")
def download_lob_report(lob_id: uuid.UUID, db: Session = Depends(get_db)) -> Response:
    """Generate and stream a PDF vulnerability report for one LOB, live from current data.

    Not persisted anywhere - built on request so it always reflects the latest prioritization
    rather than a stale snapshot. A LOB with no groups still produces a valid (near-empty)
    report rather than a 404, which is the honest answer to "report on a clean LOB".
    """
    lob = db.get(LineOfBusiness, lob_id)
    if lob is None:
        raise HTTPException(status_code=404, detail="Line of business not found")

    groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.lob == lob.name).all()
    total_hosts = db.query(HostAsset).filter(HostAsset.lob == lob.name).count()

    pdf = render_lob_report(lob_name=lob.name, groups=groups, total_hosts=total_hosts)
    filename = f"vulnerability-report-{lob.name.replace(' ', '_')}.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _holds_data(db: Session, lob: LineOfBusiness) -> bool:
    from app.models.host_asset import HostAsset
    from app.models.scan_import import ScanImport
    from app.models.vulnerability_group import VulnerabilityGroup

    return bool(
        db.query(ScanImport.id).filter(ScanImport.lob_id == lob.id).first()
        or db.query(SbomSnapshot.id).filter(SbomSnapshot.lob_id == lob.id).first()
        or db.query(HostAsset.id).filter(HostAsset.lob == lob.name).first()
        or db.query(VulnerabilityGroup.id).filter(VulnerabilityGroup.lob == lob.name).first()
    )
