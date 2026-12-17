"""One-off after upgrading to migration 0063_tsc: recompute first seen / last seen from the scan
data for everything imported before (see app/remediation/seen_backfill.py for the steps).

    cd backend && DATABASE_URL=... python scripts/backfill_scan_dates.py

Safe to run again; run it while no scan import is running. Prints what it changed and how
long each step took.
"""

import json
import logging
import os
import sys
from pathlib import Path

os.environ.setdefault("DISABLE_BACKGROUND_JOBS", "1")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    import app.models  # noqa: F401 - registers every mapper
    from app.db.session import SessionLocal
    from app.remediation.seen_backfill import backfill_scan_dates

    db = SessionLocal()
    try:
        print(json.dumps(backfill_scan_dates(db), indent=2, default=str))
    finally:
        db.close()


if __name__ == "__main__":
    main()
