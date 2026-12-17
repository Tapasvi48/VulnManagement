"""Regroups as background jobs (app/jobs.py), with progress:

* :func:`start_rebuild` - LOBs regrouped in full after their dedup rule changed
  (POST /api/settings/dedup-rules/rebuild), one LOB at a time under its heavy-job lock;
* :func:`start_host_regroup` - a few assets regrouped after an edit or a bulk rename of an
  inventory value (regroup_hosts: only their findings move).

Neither scores: the dedup keys they touched go to the prioritization hand-off
(app/ingestion/handoff.py), which queues them while automatic prioritization is off.
"""

from __future__ import annotations

import logging

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.jobs import JobContext, start_job
from app.models.background_job import BackgroundJob
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport

logger = logging.getLogger(__name__)

KIND_REGROUP = "regroup"


def _hand_off(db: Session, keys: set[str]) -> None:
    """Queues the keys that still have a vulnerability somewhere (a key the rule change
    retired everywhere has nothing left to score)."""
    from sqlalchemy import String, bindparam, text
    from sqlalchemy.dialects.postgresql import ARRAY

    from app.prioritization.queue import queue_keys

    ordered = sorted(keys or ())
    live: set[str] = set()
    stmt = text("SELECT DISTINCT dedup_key FROM vulnerability_group WHERE dedup_key = ANY(:keys)").bindparams(
        bindparam("keys", type_=ARRAY(String)))
    for start in range(0, len(ordered), 20000):
        live |= {r[0] for r in db.execute(stmt, {"keys": ordered[start:start + 20000]})}
    if live:
        queue_keys(db, live)


def _fingerprints(db: Session, lob_name: str) -> dict[str, frozenset]:
    """{dedup_key: what its groups of this LOB are made of} - to queue for scoring only the
    keys a regroup actually changed (a rebuild under the same rule changes none)."""
    from sqlalchemy import text

    out: dict[str, set] = {}
    for key, group_key, hosts, severity, cves in db.execute(text(
            "SELECT dedup_key, group_key, host_count, max_severity, cve_list FROM vulnerability_group "
            "WHERE lob = :lob"), {"lob": lob_name}):
        out.setdefault(key, set()).add((group_key, hosts, severity, tuple(cves or ())))
    return {k: frozenset(v) for k, v in out.items()}


def start_rebuild(db: Session, lob_ids: list) -> BackgroundJob:
    """One job that regroups these LOBs in full, in order. Cancel takes effect between LOBs
    (a LOB's regroup is never left half done)."""
    from app.grouping.pipeline import regroup_lob
    from app.ingestion.jobs import lob_job_lock

    lobs = [(lob.id, lob.name) for lob in db.query(LineOfBusiness).filter(LineOfBusiness.id.in_(list(lob_ids)))]
    lobs.sort(key=lambda x: x[1].lower())
    names = ", ".join(n for _, n in lobs[:3]) + (f" and {len(lobs) - 3} more" if len(lobs) > 3 else "")
    label = f"Rebuilding vulnerability groups: {names or 'nothing to rebuild'}"

    def work(ctx: JobContext) -> dict:
        totals = dict(
            ctx.db.query(ScanImport.lob_id, func.coalesce(func.sum(ScanImport.finding_count), 0))
            .filter(ScanImport.lob_id.in_([i for i, _ in lobs])).group_by(ScanImport.lob_id).all()
        ) if lobs else {}
        total = int(sum(totals.values()))
        base = 0
        touched_all: set[str] = set()
        per_lob: list[dict] = []
        ctx.progress("regrouping", 0, total, detail=f"{len(lobs)} line(s) of business", force=True)
        for n, (lob_id, name) in enumerate(lobs, 1):
            ctx.check_cancel()
            lob_total = int(totals.get(lob_id) or 0)

            def report(stage: str, done: int, _total: int, _base=base, _name=name, _n=n) -> None:
                if stage == "grouping":
                    ctx.progress("regrouping", _base + min(done, lob_total), total,
                                 detail=f"{_name} ({_n} of {len(lobs)}): grouping findings")
                else:
                    ctx.progress("regrouping", _base + lob_total, total,
                                 detail=f"{_name} ({_n} of {len(lobs)}): {stage}")

            def queued() -> None:
                ctx.progress("queued", base, total, detail=f"{name}: waiting for an import of this line of business",
                             force=True)

            with lob_job_lock(ctx.db, str(lob_id), on_wait=queued):
                before = _fingerprints(ctx.db, name)
                touched = regroup_lob(ctx.db, lob_id, on_progress=report)
                after = _fingerprints(ctx.db, name)
            # Only what changed waits for scoring: a key that appeared, went or whose groups
            # changed (hosts, severity, CVEs). A rebuild under an unchanged rule queues nothing.
            touched = {k for k in touched | set(before) | set(after) if before.get(k) != after.get(k)}
            _hand_off(ctx.db, touched)
            touched_all |= touched
            base += lob_total
            per_lob.append({"lob_id": str(lob_id), "lob": name, "touched_dedup_keys": len(touched)})
            ctx.progress("regrouping", base, total, detail=f"{name} done", force=True)
        return {"lobs": per_lob, "touched_dedup_keys": len(touched_all)}

    return start_job(db, KIND_REGROUP, label, work, lob_id=lobs[0][0] if len(lobs) == 1 else None,
                     params={"lob_ids": [str(i) for i, _ in lobs]})


def start_host_regroup(db: Session, lob_id, host_ids, label: str, *, kind: str = KIND_REGROUP,
                       result: dict | None = None) -> BackgroundJob:
    """Regroups these assets' findings of their LOB as a job (regroup_hosts)."""
    from app.grouping.pipeline import regroup_hosts
    from app.ingestion.handoff import rescore_keys

    ids = list(dict.fromkeys(host_ids or ()))

    def work(ctx: JobContext) -> dict:
        def report(stage: str, done: int, total: int) -> None:
            ctx.progress("regrouping", done, total, detail=f"{len(ids):,} asset(s): {stage}")

        ctx.progress("regrouping", 0, 0, detail=f"{len(ids):,} asset(s)", force=True)
        touched = regroup_hosts(ctx.db, lob_id, ids, on_progress=report)
        rescore_keys(ctx.db, touched)  # queued unless automatic prioritization is on
        return {**(result or {}), "hosts": len(ids), "touched_dedup_keys": len(touched)}

    return start_job(db, kind, label, work, lob_id=lob_id, lob_lock_key=str(lob_id) if lob_id else "unassigned",
                     params={"hosts": len(ids)})
