"""Scheduler hook for the API importers (called from app/remediation/scheduler.py's integrations
step): each enabled importer pulls when its interval has passed since its last run."""

from __future__ import annotations

import logging

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


def importers_sync_if_due(db: Session) -> dict:
    """{source: state} for each importer that ran. One failing importer never stops another."""
    from app.ingestion.importers import qualys, rapid7, tenable_io

    ran = {}
    for module in (qualys, rapid7, tenable_io):
        try:
            state = module.sync_if_due(db)
        except Exception:  # noqa: BLE001 - sync() records its own failures; this is a last resort
            logger.exception("%s scheduled sync crashed", module.PRODUCT)
            db.rollback()
            continue
        if state is not None:
            ran[module.SOURCE] = state.get("status")
    return ran
