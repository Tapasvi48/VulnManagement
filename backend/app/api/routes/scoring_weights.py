"""Read/write the deterministic scoring weights, plus a live preview.

The preview endpoint exists so the settings page can answer "what would this weight change do?"
without a reprioritize run - it scores a hypothetical finding through exactly the same
app/prioritization/scoring.py code path the real pipeline uses, so what the page shows is what
the estate will get.
"""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.prioritization import scoring
from app.schemas.scoring_weights import (
    EvidenceTierMeta,
    ScoreContributionOut,
    ScorePreviewIn,
    ScorePreviewOut,
    ScoringConfigBody,
    ScoringConfigOut,
    SignalMeta,
)
from app.settings_store import get_scoring_config, set_scoring_config

router = APIRouter(prefix="/api/scoring", tags=["scoring"])


def _config_out(config: dict) -> ScoringConfigOut:
    return ScoringConfigOut(
        **config,
        signals=[
            SignalMeta(
                key=key,
                label=scoring.SIGNAL_LABELS[key],
                help=scoring.SIGNAL_HELP[key],
            )
            for key in scoring.SIGNAL_KEYS
        ],
        evidence_tier_meta=[
            EvidenceTierMeta(key=key, label=scoring.EVIDENCE_TIER_LABELS[key])
            for key in scoring.EVIDENCE_TIER_KEYS
        ],
        default_weights=dict(scoring.DEFAULT_WEIGHTS),
        default_no_evidence_weights=dict(scoring.DEFAULT_NO_EVIDENCE_WEIGHTS),
        default_evidence_tiers=dict(scoring.DEFAULT_EVIDENCE_TIERS),
        default_thresholds=dict(scoring.DEFAULT_BUCKET_THRESHOLDS),
        public_rating_rules=[{"rating": r, "rule": text} for r, text in scoring.PUBLIC_RATING_RULES],
    )


@router.get("/config", response_model=ScoringConfigOut)
def get_config(db: Session = Depends(get_db)) -> ScoringConfigOut:
    return _config_out(get_scoring_config(db))


@router.put("/config", response_model=ScoringConfigOut)
def update_config(
    payload: ScoringConfigBody, db: Session = Depends(get_db)
) -> ScoringConfigOut:
    """Merges the submitted slice over the stored config, so a single panel can save alone.

    Values are normalized on the way in (app/settings_store.py::set_scoring_config), so an
    out-of-range weight or an unknown key can never reach the scorer.
    """
    current = get_scoring_config(db)
    submitted = payload.model_dump(exclude_unset=True)
    merged = {**current, **{k: v for k, v in submitted.items() if v is not None}}
    set_scoring_config(db, merged)
    after = get_scoring_config(db)
    if after != current:
        # A weight or threshold applies to every score: rescore now (only moved scores are
        # written). Before, a save changed nothing until someone ran Re-prioritize, so the
        # list, the buckets and "How this risk is scored" disagreed with the new settings.
        from app.prioritization.pipeline import rescore_after_settings_change

        rescore_after_settings_change(db, label="Rescoring after a scoring weights change")
    return _config_out(after)


@router.post("/preview", response_model=ScorePreviewOut)
def preview_score(payload: ScorePreviewIn, db: Session = Depends(get_db)) -> ScorePreviewOut:
    """Scores a hypothetical finding against the saved config, or against weights supplied in
    the body when the page is previewing unsaved edits."""
    config = get_scoring_config(db)
    result = scoring.compute_score(
        scoring.ScoreInput(
            epss_score=payload.epss_score,
            epss_percentile=payload.epss_percentile,
            cvss_v3=payload.cvss_v3,
            node_criticality=payload.node_criticality,
            exprt_rating=payload.exprt_rating,
            host_count=payload.host_count,
            control_reduction=payload.control_reduction,
            evidence={e for e in payload.evidence if e in scoring.EVIDENCE_TIER_KEYS},
        ),
        weights=payload.weights if payload.weights is not None else config["weights"],
        no_evidence_weights=(
            payload.no_evidence_weights
            if payload.no_evidence_weights is not None
            else config["no_evidence_weights"]
        ),
        evidence_tiers=config["evidence_tiers"],
        thresholds=config["thresholds"],
        options={
            **config["options"],
            # Unsaved enabled_signals overrides the saved set so the page can preview a toggle
            # before committing it. compute_score normalizes the list again on the way in.
            **({"enabled_signals": payload.enabled_signals}
               if payload.enabled_signals is not None else {}),
        },
    )
    return ScorePreviewOut(
        score=result.score,
        bucket=result.bucket,
        evidence_tier=result.evidence_tier,
        evidence_strength=round(result.evidence_strength, 3),
        weights_used=result.weights_used,
        contributions=[
            ScoreContributionOut(
                key=c.key,
                label=c.label,
                weight=round(c.weight, 2),
                normalized=round(c.normalized, 4),
                points=round(c.points, 2),
                detail=c.detail,
            )
            for c in result.contributions
        ],
    )
