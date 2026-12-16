import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.finding import NormalizedFinding
from app.models.sop_rule import SopRule
from app.models.vulnerability_group import VulnerabilityGroup
from app.schemas.sop_rules import SopRuleCreate, SopRuleOut, SopRuleUpdate

router = APIRouter(prefix="/api/sop-rules", tags=["sop-rules"])


def _override_counts(db: Session) -> dict[str, int]:
    """rule name -> findings whose severity this rule has already overridden.

    Keyed by name because that is what ingestion stamps on the finding
    (app/ingestion/pipeline.py). Renaming a rule therefore resets its count — the older
    findings still carry the old name, which is the honest record of what ran.
    """
    return {
        name: count
        for name, count in db.query(
            NormalizedFinding.sop_rule_name, func.count(NormalizedFinding.id)
        )
        .filter(NormalizedFinding.sop_rule_name.isnot(None))
        .group_by(NormalizedFinding.sop_rule_name)
        .all()
    }


def _definition(rule: SopRule) -> dict:
    """What a score reads of a rule (the name and rationale are quoted in the explanation)."""
    return {"match_type": rule.match_type, "match_value": rule.match_value, "is_active": rule.is_active,
            "priority": rule.priority, "priority_bucket": rule.priority_bucket, "name": rule.name,
            "rationale": rule.rationale}


def _rescore(db: Session, before: dict | None, after: dict | None, rule_id=None, extra_keys=()) -> None:
    """A rule save takes effect on the priorities at once (only the vulnerabilities its old or
    new definition can match are rescored; big sets go to the background worker)."""
    from app.prioritization.pipeline import rescore_after_sop_change

    rescore_after_sop_change(db, before, after, rule_id, extra_keys=extra_keys)


@router.get("", response_model=list[SopRuleOut])
def list_sop_rules(db: Session = Depends(get_db)) -> list[SopRuleOut]:
    rules = db.query(SopRule).order_by(SopRule.priority.asc(), SopRule.created_at.asc()).all()
    counts = _override_counts(db)
    out = []
    for rule in rules:
        item = SopRuleOut.model_validate(rule)
        item.matched_finding_count = counts.get(rule.name, 0)
        out.append(item)
    return out


@router.post("", response_model=SopRuleOut, status_code=201)
def create_sop_rule(payload: SopRuleCreate, db: Session = Depends(get_db)) -> SopRuleOut:
    rule = SopRule(**payload.model_dump())
    db.add(rule)
    db.commit()
    db.refresh(rule)
    if rule.is_active:
        _rescore(db, None, _definition(rule))
        db.refresh(rule)
    return SopRuleOut.model_validate(rule)


@router.patch("/{rule_id}", response_model=SopRuleOut)
def update_sop_rule(
    rule_id: uuid.UUID, payload: SopRuleUpdate, db: Session = Depends(get_db)
) -> SopRuleOut:
    rule = db.get(SopRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="SOP rule not found")

    before = _definition(rule)
    updates = payload.model_dump(exclude_unset=True)
    for key, value in updates.items():
        setattr(rule, key, value)

    db.commit()
    db.refresh(rule)
    if before != _definition(rule):
        _rescore(db, before, _definition(rule), rule.id)
        db.refresh(rule)
    return SopRuleOut.model_validate(rule)


@router.delete("/{rule_id}", status_code=204)
def delete_sop_rule(rule_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    rule = db.get(SopRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="SOP rule not found")

    before = _definition(rule)
    # Vulnerabilities this rule was applied to point at it (a plain foreign key): deleting a
    # rule that had ever matched failed with an integrity error. Detach them, then rescore
    # them without it.
    applied = {r[0] for r in db.query(VulnerabilityGroup.dedup_key).filter(
        VulnerabilityGroup.sop_rule_id == rule_id).distinct()}
    db.query(VulnerabilityGroup).filter(VulnerabilityGroup.sop_rule_id == rule_id).update(
        {VulnerabilityGroup.sop_rule_id: None}, synchronize_session=False)
    db.delete(rule)
    db.commit()
    _rescore(db, before, None, extra_keys=applied)
