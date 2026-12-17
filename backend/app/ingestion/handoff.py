"""The hand-off from an upload to prioritization: rescore only the vulnerabilities (dedup
keys) the upload touched.

prioritize_dedup_keys is called with at most RESCORE_CALL_KEYS keys at a time. An inventory
that reclassifies a LOB's scanned hosts touches lakhs of keys (every old and new
node-type split), and one call with all of them failed on a query that lists every key as
a bind parameter (the driver's limit is 65,535) - the upload completed, but nothing was
rescored. Progress is reported across the calls as one run.
"""

from __future__ import annotations

from typing import Callable

from sqlalchemy.orm import Session

RESCORE_CALL_KEYS = 20000


def rescore_keys(
    db: Session,
    keys,
    *,
    session_factory: Callable[[], Session] | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
    label: str = "Scoring vulnerabilities",
    force: bool = False,
    **extra,
) -> bool:
    """Scores the vulnerabilities with these dedup keys. Returns False if scoring stopped
    before the end (the rest is picked up by the next run, as prioritize_dedup_keys says).

    With automatic prioritization off (app/prioritization/queue.py, the default) nothing is
    scored: the keys join the pending queue for the next manual run (``force=True`` scores
    anyway - an explicit admin action)."""
    from app.prioritization.pipeline import prioritize_dedup_keys
    from app.prioritization.queue import auto_enabled, queue_keys

    ordered = sorted(set(keys or ()))
    total = len(ordered)
    if not total:
        return True
    if not force and not auto_enabled(db):
        queue_keys(db, ordered)
        return True
    for start in range(0, total, RESCORE_CALL_KEYS):
        part = set(ordered[start:start + RESCORE_CALL_KEYS])
        callback = None
        if progress_cb is not None:
            def callback(done: int, _part_total: int, _base: int = start) -> None:
                progress_cb(_base + done, total)
        kwargs = {"progress_cb": callback, "label": label, **extra}
        if session_factory is not None:
            kwargs["session_factory"] = session_factory
        if not prioritize_dedup_keys(db, part, **kwargs):
            return False
    return True
