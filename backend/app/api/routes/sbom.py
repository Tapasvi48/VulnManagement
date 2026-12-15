"""Preview vendor files and store immutable, business-unit scoped SBOM releases."""
import hashlib
import json
import uuid
import zipfile
from xml.etree.ElementTree import ParseError

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.db.lob_scope import get_scoped
from app.ingestion.sbom import parse
from app.models.line_of_business import LineOfBusiness
from app.models.sbom import SbomSnapshot

router = APIRouter(prefix="/api/sbom", tags=["sbom"])
MAX_BYTES = 32 * 1024 * 1024


def metadata(row):
    return dict(id=row.id, lob_id=row.lob_id, product=row.product, release=row.release,
                filename=row.filename, uploaded_at=row.uploaded_at, **row.summary)


@router.get("")
def snapshots(db: Session = Depends(get_db)):
    rows = db.query(SbomSnapshot).order_by(SbomSnapshot.uploaded_at.desc(), SbomSnapshot.id)
    return [metadata(row) for row in rows]


@router.get("/{snapshot_id}")
def detail(snapshot_id: uuid.UUID, db: Session = Depends(get_db)):
    row = get_scoped(db, SbomSnapshot, snapshot_id)
    if row is None:
        raise HTTPException(404, "SBOM not found.")
    return {**metadata(row), "components": row.components}


@router.post("")
def upload(file: UploadFile = File(...), selected: str = Form(""), mapping: str = Form("{}"),
           save: bool = Form(False), lob_id: uuid.UUID | None = Form(None),
           product: str = Form("", max_length=200), release: str = Form("", max_length=100),
           accept_skips: bool = Form(False), db: Session = Depends(get_db)):
    product, release = product.strip(), release.strip()
    if save:
        lob = get_scoped(db, LineOfBusiness, lob_id) if lob_id else None
        if lob is None or not lob.is_active:
            raise HTTPException(422, "Choose an active business unit.")
        if not product or not release:
            raise HTTPException(422, "Enter a product and release.")
    raw = file.file.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise HTTPException(413, "The file exceeds 32 MB. Split it by product or release.")
    filename = (file.filename or "components.json")[:512]
    try:
        report, components = parse(raw, filename, selected, json.loads(mapping))
    except json.JSONDecodeError as exc:
        raise HTTPException(422, f"Invalid JSON at line {exc.lineno}, column {exc.colno}.") from exc
    except (ValueError, ParseError, zipfile.BadZipFile, RecursionError, UnicodeError, RuntimeError) as exc:
        raise HTTPException(422, f"Cannot read SBOM. {str(exc)[:250]}") from exc
    if not save:
        return {**report, "sample": components[:5]}
    if not components:
        raise HTTPException(422, "Map the component name or package URL before saving.")
    if report["skipped"] and not accept_skips:
        raise HTTPException(422, "Review the rows missing names before saving.")
    summary = {k: v for k, v in report.items() if k not in {"columns", "choices"}}
    digest = hashlib.sha256(json.dumps(components, sort_keys=True).encode()).hexdigest()
    key = dict(lob_id=lob_id, product=product, release=release, digest=digest)
    statement = insert(SbomSnapshot).values(**key, filename=filename, summary=summary, components=components)
    saved = db.scalar(statement.on_conflict_do_nothing(constraint="uq_sbom_snapshot").returning(SbomSnapshot.id))
    row = db.query(SbomSnapshot).filter_by(**key).one()
    result = {**metadata(row), "duplicate": saved is None}
    db.commit()
    return result
