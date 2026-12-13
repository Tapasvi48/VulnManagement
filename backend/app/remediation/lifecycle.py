"""Open / fixed, per host and per vulnerability, worked out from scan history.

The unit of truth is a (vulnerability, host) pair. Its state is replayed from every scan of
that host, oldest first:

  * the scan reports it                       -> open (last seen = that scan)
  * the scan does not report it, and the scan -> fixed at that scan's time
    is a full, comparable look at the host
  * otherwise                                 -> unchanged

"Full" is host_scan.complete: a .nessus result, or a CSV that kept the scan-information
plugin. A filtered CSV proves nothing by omission. "Comparable" means two things:
  * the scan was not uncredentialed when the detection was credentialed - an
    unauthenticated rescan cannot see local checks;
  * the scan ran the same scan policy as the one that last detected it. A discovery,
    compliance or single-family scan of the same host is complete in itself but never ran
    the check, so it must not close the finding. (Off with the remediation policy's
    close_across_policies; unknown policies - CSV - are not compared.)

A vulnerability is then:
  * resolved automatically ("not_seen_in_scan") when every one of its hosts is fixed,
  * reopened when a scan after its closure reports it on any host,
  * dated from its earliest detection (first_seen_at) - so regrouping or a re-import never
    restarts its deadline,
  * counted on its open hosts only (host_count).

Replaying is deterministic, so it is also how state survives a regroup: rebuild_lob() can be
run at any time and gives the same answer.
"""

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_scan import HostScan, VulnHostState
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.solution_status import DEFAULT_SOLUTION_STATUS, RESOLVED
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.db.lob_scope import unscoped_fn

logger = logging.getLogger(__name__)

OPEN = "open"
FIXED = "fixed"


def _lob_name(db: Session, lob_id) -> str:
    if lob_id is None:
        return "Unassigned"
    lob = db.get(LineOfBusiness, lob_id)
    return lob.name if lob is not None else "Unassigned"


def _scan_time(scan: ScanImport) -> datetime:
    return scan.scan_timestamp or scan.uploaded_at or datetime.now(timezone.utc)


def rebuild_lob(db: Session, lob_name: str) -> dict:
    """Replays every scan of a LOB into vuln_host_state. Returns counts for logging/tests."""
    from app.remediation import deadlines

    across_policies = deadlines.get_policy(db)["close_across_policies"]
    lob_ids = [r[0] for r in db.query(LineOfBusiness.id).filter(LineOfBusiness.name == lob_name).all()]
    scan_q = db.query(ScanImport)
    scans = (
        scan_q.filter(ScanImport.lob_id.in_(lob_ids)).all()
        if lob_ids
        else scan_q.filter(ScanImport.lob_id.is_(None)).all()
    )
    scan_by_id = {s.id: s for s in scans}
    if not scans:
        db.query(VulnHostState).filter(VulnHostState.lob == lob_name).delete(synchronize_session=False)
        db.commit()
        return {"pairs": 0}

    # Observations: (host, scan) -> time, complete, credentialed, group keys found.
    observations: dict[tuple, dict] = {}
    for hs in db.query(HostScan).filter(HostScan.scan_import_id.in_(scan_by_id)).all():
        observations[(hs.host_asset_id, hs.scan_import_id)] = {
            "time": hs.scan_ended_at or hs.scan_started_at or _scan_time(scan_by_id[hs.scan_import_id]),
            "complete": bool(hs.complete),
            "credentialed": hs.credentialed,
            "policy": scan_by_id[hs.scan_import_id].policy_name,
            "found": set(),
        }
    rows = (
        db.query(RawFinding.host_asset_id, RawFinding.scan_import_id, VulnerabilityGroup.group_key)
        .join(NormalizedFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .join(VulnerabilityGroupInstance, VulnerabilityGroupInstance.normalized_finding_id == NormalizedFinding.id)
        .join(VulnerabilityGroup, VulnerabilityGroup.id == VulnerabilityGroupInstance.vulnerability_group_id)
        .filter(RawFinding.scan_import_id.in_(scan_by_id), VulnerabilityGroup.lob == lob_name)
        .all()
    )
    for host_id, scan_id, group_key in rows:
        obs = observations.get((host_id, scan_id))
        if obs is None:
            # Scans ingested before host_scan existed: known only through their findings,
            # so treated as partial - they open findings but never close them.
            obs = observations[(host_id, scan_id)] = {
                "time": _scan_time(scan_by_id[scan_id]), "complete": False,
                "credentialed": None, "policy": scan_by_id[scan_id].policy_name, "found": set(),
            }
        obs["found"].add(group_key)

    by_host: dict = {}
    for (host_id, scan_id), obs in observations.items():
        by_host.setdefault(host_id, []).append((obs["time"], str(scan_id), scan_id, obs))

    states: dict[tuple, dict] = {}
    for host_id, timeline in by_host.items():
        timeline.sort(key=lambda t: (t[0], t[1]))
        host_states: dict[str, dict] = {}  # this host's pairs only - no estate-wide scan
        for when, _sid, scan_id, obs in timeline:
            for key in obs["found"]:
                st = host_states.get(key)
                if st is None:
                    host_states[key] = {
                        "status": OPEN, "first": when, "last": when, "fixed": None,
                        "fixed_by": None, "cred": obs["credentialed"], "reopened": 0,
                        "policy": obs["policy"],
                    }
                    continue
                if st["status"] == FIXED:
                    st["reopened"] += 1
                st.update(status=OPEN, last=max(st["last"], when), fixed=None, fixed_by=None)
                if obs["credentialed"] is not None:
                    st["cred"] = obs["credentialed"]
                if obs["policy"]:
                    st["policy"] = obs["policy"]
            if not obs["complete"]:
                continue
            for key, st in host_states.items():
                if st["status"] != OPEN or key in obs["found"] or when < st["last"]:
                    continue
                if st["cred"] is True and obs["credentialed"] is False:
                    continue  # an unauthenticated look cannot confirm a local-check fix
                if (not across_policies and st["policy"] and obs["policy"]
                        and st["policy"] != obs["policy"]):
                    continue  # a different scan policy may never have run this check
                st.update(status=FIXED, fixed=when, fixed_by=scan_id)
        for key, st in host_states.items():
            states[(key, host_id)] = st

    import uuid

    from sqlalchemy import insert

    db.query(VulnHostState).filter(VulnHostState.lob == lob_name).delete(synchronize_session=False)
    # Bulk insert: a LOB can have lakhs of (vulnerability, host) pairs.
    payload = [
        {"id": uuid.uuid4(), "lob": lob_name, "group_key": key, "host_asset_id": host_id, "status": st["status"],
         "first_seen_at": st["first"], "last_seen_at": st["last"], "fixed_at": st["fixed"],
         "fixed_by_scan_id": st["fixed_by"], "times_reopened": st["reopened"]}
        for (key, host_id), st in states.items()
    ]
    for start in range(0, len(payload), 5000):
        db.execute(insert(VulnHostState.__table__), payload[start:start + 5000])
    db.flush()
    return {"pairs": len(states), "open": sum(1 for s in states.values() if s["status"] == OPEN)}


def apply_lifecycle(db: Session, lob_name: str, *, auto_close: bool | None = None) -> dict:
    """Writes first/last seen, open host count, auto-close and reopen onto the LOB's groups."""
    from app.remediation import deadlines

    if auto_close is None:
        auto_close = deadlines.get_policy(db)["auto_close"]
    pairs: dict[str, list] = {}
    for st in db.query(VulnHostState.group_key, VulnHostState.status, VulnHostState.first_seen_at,
                       VulnHostState.last_seen_at, VulnHostState.fixed_at).filter(VulnHostState.lob == lob_name):
        pairs.setdefault(st.group_key, []).append(st)

    result = {"closed": 0, "reopened": 0}
    for group in db.query(VulnerabilityGroup).filter(VulnerabilityGroup.lob == lob_name).all():
        states = pairs.get(group.group_key, [])
        if not states:
            continue
        open_states = [s for s in states if s.status == OPEN]
        firsts = [s.first_seen_at for s in states if s.first_seen_at]
        lasts = [s.last_seen_at for s in states if s.last_seen_at]
        if firsts:
            group.first_seen_at = min(firsts)
        group.host_count = len(open_states) if open_states else len(states)

        if open_states and group.solution_status == RESOLVED:
            latest = max(s.last_seen_at for s in open_states if s.last_seen_at) if lasts else None
            if group.closed_reason == "not_seen_in_scan" or (
                latest and group.resolved_at and latest > group.resolved_at
            ):
                deadlines.set_status(
                    db, group, DEFAULT_SOLUTION_STATUS, actor="system",
                    reason=f"reported again on {len(open_states)} host(s)",
                )
                deadlines.log_event(
                    db, group, "reopened",
                    f"Reopened — a later scan found it again on {len(open_states)} host(s).", "system",
                )
                result["reopened"] += 1
        elif not open_states and auto_close and group.solution_status != RESOLVED:
            fixed_at = max(s.fixed_at for s in states if s.fixed_at)
            deadlines.set_status(
                db, group, RESOLVED, actor="system", closed_reason="not_seen_in_scan",
                reason=f"fixed on all {len(states)} host(s)", now=fixed_at,
            )
            deadlines.log_event(
                db, group, "auto_closed",
                f"Closed automatically — rescans no longer report it on any of its "
                f"{len(states)} host(s).",
                "system",
            )
            result["closed"] += 1
    db.commit()
    return result


@unscoped_fn
def refresh_after_scan(db: Session, scan_import_id) -> dict:
    """Run after a scan is ingested and grouped."""
    scan = db.get(ScanImport, scan_import_id)
    if scan is None:
        return {}
    lob = _lob_name(db, scan.lob_id)
    rebuild_lob(db, lob)
    return apply_lifecycle(db, lob)


@unscoped_fn
def refresh_lob(db: Session, lob_name: str) -> dict:
    rebuild_lob(db, lob_name)
    return apply_lifecycle(db, lob_name)
