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
  * last seen at its latest detection on any host (last_seen_at),
  * counted on its open hosts only (host_count).

Replaying is deterministic, so it is also how state survives a regroup: rebuild_lob() can be
run at any time and gives the same answer.

Dates come from the scan data, never from the upload or "now":
  * a host's place in its timeline is when the scanner was on it (host_scan: HOST_START /
    HOST_END, a CSV's latest "Last Observed", else the scan's own time) - so a result
    imported out of order (older than results already imported) is replayed in its place:
    it cannot reopen what a later scan fixed, nor move last seen backwards;
  * a pair's first_seen_at = the earliest of the scanner's "First Discovered" for it and the
    first scan that reported it; last_seen_at = the latest of the scanner's "Last Observed"
    (else that scan's time) over the scans that reported it; fixed_at / fixed_by_scan_id =
    the scan that no longer reported it;
  * a vulnerability's first_seen_at / last_seen_at = min / max over its pairs (apply_lifecycle).
"""

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import String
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


def rebuild_lob(db: Session, lob_name: str, host_ids: list | None = None) -> dict:
    """Replays every scan of a LOB into vuln_host_state. Returns counts for logging/tests.

    With `host_ids`, only those hosts' pairs are replayed and rewritten (each host's
    timeline is independent of the others', so the rest of the LOB stays as it is)."""
    from sqlalchemy import any_, bindparam
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    from app.remediation import deadlines

    only = bindparam("only_hosts", list(host_ids), type_=ARRAY(PG_UUID(as_uuid=True))) if host_ids is not None else None

    def _state_rows():
        q = db.query(VulnHostState).filter(VulnHostState.lob == lob_name)
        return q.filter(VulnHostState.host_asset_id == any_(only)) if only is not None else q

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
        _state_rows().delete(synchronize_session=False)
        db.commit()
        return {"pairs": 0}

    # Observations: (host, scan) -> time, complete, credentialed, group keys found.
    observations: dict[tuple, dict] = {}
    host_scans = db.query(HostScan).filter(HostScan.scan_import_id.in_(scan_by_id))
    if only is not None:
        host_scans = host_scans.filter(HostScan.host_asset_id == any_(only))
    for hs in host_scans.all():
        observations[(hs.host_asset_id, hs.scan_import_id)] = {
            "time": hs.scan_ended_at or hs.scan_started_at or _scan_time(scan_by_id[hs.scan_import_id]),
            "complete": bool(hs.complete),
            "credentialed": hs.credentialed,
            "policy": scan_by_id[hs.scan_import_id].policy_name,
            "found": set(),
        }
    # Streamed through a server-side cursor on the driver (plain tuples), with each group_key
    # string kept once: a LOB's replay reads lakhs of rows, and an ORM row plus a fresh string
    # per row was most of a large regroup's lifecycle time and peak memory.
    rows_sql = (
        "SELECT r.host_asset_id, r.scan_import_id, g.group_key, r.first_discovered_at, r.last_observed_at "
        "FROM raw_finding r "
        "JOIN normalized_finding n ON n.raw_finding_id = r.id "
        "JOIN vulnerability_group_instance i ON i.normalized_finding_id = n.id "
        "JOIN vulnerability_group g ON g.id = i.vulnerability_group_id "
        "WHERE r.scan_import_id = ANY(%(scans)s) AND g.lob = %(lob)s"
        + (" AND r.host_asset_id = ANY(%(hosts)s)" if host_ids is not None else "")
    )
    interned: dict[str, str] = {}
    db.flush()
    reader = db.connection().connection.driver_connection.cursor(name=f"replay_{uuid.uuid4().hex}")
    reader.itersize = 50000
    reader.execute(rows_sql, {"scans": list(scan_by_id), "lob": lob_name,
                              "hosts": list(host_ids) if host_ids is not None else None})
    for host_id, scan_id, group_key, discovered, observed in reader:
        group_key = interned.setdefault(group_key, group_key)
        obs = observations.get((host_id, scan_id))
        if obs is None:
            # Scans ingested before host_scan existed: known only through their findings,
            # so treated as partial - they open findings but never close them.
            obs = observations[(host_id, scan_id)] = {
                "time": _scan_time(scan_by_id[scan_id]), "complete": False,
                "credentialed": None, "policy": scan_by_id[scan_id].policy_name, "found": set(),
            }
        obs["found"].add(group_key)
        if discovered is not None or observed is not None:
            # The scanner's own dates (sparse: a .nessus has none), earliest / latest per pair.
            dates = obs.setdefault("dates", {})
            prev = dates.get(group_key)
            if prev is not None:
                discovered = min((d for d in (prev[0], discovered) if d is not None), default=None)
                observed = max((d for d in (prev[1], observed) if d is not None), default=None)
            dates[group_key] = (discovered, observed)

    reader.close()
    by_host: dict = {}
    for (host_id, scan_id), obs in observations.items():
        by_host.setdefault(host_id, []).append((obs["time"], str(scan_id), scan_id, obs))

    states: dict[tuple, dict] = {}
    for host_id, timeline in by_host.items():
        timeline.sort(key=lambda t: (t[0], t[1]))
        host_states: dict[str, dict] = {}  # this host's pairs only - no estate-wide scan
        for when, _sid, scan_id, obs in timeline:
            dates = obs.get("dates") or {}
            for key in obs["found"]:
                discovered, observed = dates.get(key, (None, None))
                first = min(when, discovered) if discovered is not None else when
                last = observed if observed is not None else when
                st = host_states.get(key)
                if st is None:
                    # "seen" (the detecting scan's time) orders the replay; "last" is the date shown.
                    host_states[key] = {
                        "status": OPEN, "first": first, "last": last, "seen": when, "fixed": None,
                        "fixed_by": None, "cred": obs["credentialed"], "reopened": 0,
                        "policy": obs["policy"],
                    }
                    continue
                if st["status"] == FIXED:
                    st["reopened"] += 1
                st.update(status=OPEN, first=min(st["first"], first), last=max(st["last"], last),
                          seen=max(st["seen"], when), fixed=None, fixed_by=None)
                if obs["credentialed"] is not None:
                    st["cred"] = obs["credentialed"]
                if obs["policy"]:
                    st["policy"] = obs["policy"]
            if not obs["complete"]:
                continue
            for key, st in host_states.items():
                if st["status"] != OPEN or key in obs["found"] or when < st["seen"]:
                    continue
                if st["cred"] is True and obs["credentialed"] is False:
                    continue  # an unauthenticated look cannot confirm a local-check fix
                if (not across_policies and st["policy"] and obs["policy"]
                        and st["policy"] != obs["policy"]):
                    continue  # a different scan policy may never have run this check
                st.update(status=FIXED, fixed=when, fixed_by=scan_id)
        for key, st in host_states.items():
            states[(key, host_id)] = st

    _state_rows().delete(synchronize_session=False)
    _copy_states(db, lob_name, states)
    db.flush()
    return {"pairs": len(states), "open": sum(1 for s in states.values() if s["status"] == OPEN)}


_STATE_COLUMNS = (
    ("id", "uuid"), ("lob", "varchar"), ("group_key", "varchar"), ("host_asset_id", "uuid"), ("status", "varchar"),
    ("first_seen_at", "timestamptz"), ("last_seen_at", "timestamptz"), ("fixed_at", "timestamptz"),
    ("fixed_by_scan_id", "uuid"), ("times_reopened", "int4"), ("last_credentialed", "bool"),
    ("last_policy", "varchar"), ("replayed", "bool"),
)


def _copy_states(db: Session, lob_name: str, states: dict) -> None:
    """The replayed pairs, written with COPY (a LOB can have lakhs of them: executemany of
    5,000-row batches was most of a large regroup's lifecycle time). Time-ordered ids keep
    the primary-key index appending. replayed marks what the next scan needs to continue
    the replay incrementally (see apply_scan)."""
    if not states:
        return
    from app import cache
    from app.ingestion.ids import uuid7

    db.flush()
    conn = db.connection().connection.driver_connection
    cols = ", ".join(c for c, _t in _STATE_COLUMNS)
    with conn.cursor() as cur:
        with cur.copy(f"COPY vuln_host_state ({cols}) FROM STDIN") as copy:
            copy.set_types([t for _c, t in _STATE_COLUMNS])
            for (key, host_id), st in states.items():
                copy.write_row((
                    uuid7(), lob_name, key, host_id, st["status"], st["first"], st["last"], st["fixed"],
                    st["fixed_by"], st["reopened"], st["cred"], st["policy"], True,
                ))
    cache.mark_dirty(db, "data")  # COPY bypasses the ORM's write tracking


def apply_lifecycle(db: Session, lob_name: str, *, auto_close: bool | None = None, group_keys=None) -> dict:
    """Writes first/last seen, open host count, auto-close and reopen onto the LOB's groups
    (or, with `group_keys`, onto those groups only).

    The per-host pairs are summed in SQL (one row per vulnerability), not loaded: a LOB can
    hold lakhs of pairs. Dates and host counts are written by one set-based UPDATE, and only
    on groups whose values change; only the groups that close or reopen are loaded, for the
    status change and its event log (loading every group of the LOB and flushing them one
    UPDATE each was most of a large regroup's lifecycle time)."""
    from sqlalchemy import String as _Str, bindparam, text
    from sqlalchemy.dialects.postgresql import ARRAY

    from app import cache
    from app.remediation import deadlines

    if auto_close is None:
        auto_close = deadlines.get_policy(db)["auto_close"]
    result = {"closed": 0, "reopened": 0}
    keys = sorted(group_keys) if group_keys is not None else None
    if keys is not None and not keys:
        db.commit()
        return result
    db.flush()  # pending ORM changes first: the statements below read and write the same rows
    params: dict = {"lob": lob_name, "resolved": RESOLVED, "auto_close": bool(auto_close)}
    only = ""
    bind = []
    if keys is not None:
        only = " AND group_key = ANY(:only_keys)"
        params["only_keys"] = keys
        bind = [bindparam("only_keys", type_=ARRAY(_Str))]
    agg = (
        "SELECT group_key, count(*) AS n_all, count(*) FILTER (WHERE status = 'open') AS n_open, "
        "min(first_seen_at) AS first, max(last_seen_at) AS last, "
        "max(last_seen_at) FILTER (WHERE status = 'open') AS latest_open, "
        "max(fixed_at) AS latest_fixed FROM vuln_host_state WHERE lob = :lob" + only + " GROUP BY group_key"
    )
    # Dates are the per-host states' (scan-derived), never now(): a rescan that did not
    # report it leaves last seen where the last report put it.
    updated = db.execute(text(
        "UPDATE vulnerability_group g SET first_seen_at = coalesce(a.first, g.first_seen_at), "
        "host_count = CASE WHEN a.n_open > 0 THEN a.n_open ELSE a.n_all END, "
        "last_seen_at = coalesce(a.last, g.last_seen_at) "
        f"FROM ({agg}) a WHERE g.lob = :lob AND g.group_key = a.group_key "
        "AND ((a.first IS NOT NULL AND g.first_seen_at IS DISTINCT FROM a.first) "
        "     OR (a.last IS NOT NULL AND g.last_seen_at IS DISTINCT FROM a.last) "
        "     OR g.host_count IS DISTINCT FROM CASE WHEN a.n_open > 0 THEN a.n_open ELSE a.n_all END) "
        "RETURNING g.id"
    ).bindparams(*bind), params).all()
    if updated:
        cache.mark_dirty(db, "data")
        # A group this session already holds re-reads what was just written.
        changed_ids = {r[0] for r in updated}
        for obj in list(db.identity_map.values()):
            if isinstance(obj, VulnerabilityGroup) and obj.id in changed_ids:
                db.expire(obj, ["first_seen_at", "host_count", "last_seen_at"])

    # Groups that close (fixed on every host) or reopen (open again on some host).
    candidates = db.execute(text(
        "SELECT g.id, a.n_all, a.n_open, a.latest_open, a.latest_fixed FROM vulnerability_group g "
        f"JOIN ({agg}) a ON a.group_key = g.group_key WHERE g.lob = :lob AND ("
        "(a.n_open > 0 AND g.solution_status = :resolved) "
        "OR (:auto_close AND a.n_open = 0 AND g.solution_status IS DISTINCT FROM :resolved))"
    ).bindparams(*bind), params).all()
    G = VulnerabilityGroup
    for start in range(0, len(candidates), 2000):
        part = candidates[start:start + 2000]
        loaded = {g.id: g for g in db.query(G).filter(G.id.in_([r[0] for r in part]))}
        for gid, n_all, n_open, latest_open, latest_fixed in part:
            group = loaded.get(gid)
            if group is None:
                continue
            if n_open and group.solution_status == RESOLVED:
                if group.closed_reason == "not_seen_in_scan" or (
                    latest_open and group.resolved_at and latest_open > group.resolved_at
                ):
                    deadlines.set_status(
                        db, group, DEFAULT_SOLUTION_STATUS, actor="system",
                        reason=f"reported again on {n_open} host(s)",
                    )
                    deadlines.log_event(
                        db, group, "reopened",
                        f"Reopened — a later scan found it again on {n_open} host(s).", "system",
                    )
                    result["reopened"] += 1
            elif not n_open and auto_close and group.solution_status != RESOLVED:
                deadlines.set_status(
                    db, group, RESOLVED, actor="system", closed_reason="not_seen_in_scan",
                    reason=f"fixed on all {n_all} host(s)", now=latest_fixed,
                )
                deadlines.log_event(
                    db, group, "auto_closed",
                    f"Closed automatically — rescans no longer report it on any of its "
                    f"{n_all} host(s).",
                    "system",
                )
                result["closed"] += 1
        db.flush()
    db.commit()
    return result


def _incremental_blocker(db: Session, scan: ScanImport, lob_name: str, lob_scan_ids) -> str | None:
    """Why this scan cannot be applied on top of the stored state (None = it can).

    Applying one scan to the state equals replaying the whole history only when the stored
    state came from a replay that recorded each pair's last credentialed flag and policy, and
    when this scan is the newest look at every host it covers (an older scan imported late
    changes history in the middle, which only a replay gets right)."""
    from sqlalchemy import and_, exists, func, select, tuple_

    S = VulnHostState
    if db.query(S.id).filter(S.lob == lob_name, S.replayed.is_(False)).first() is not None:
        return "state predates incremental replay"
    hs, other = HostScan, HostScan.__table__.alias("other_hs")
    other_scan = ScanImport.__table__.alias("other_scan")
    this_time = func.coalesce(hs.scan_ended_at, hs.scan_started_at, _sql_scan_time(ScanImport))
    other_time = func.coalesce(other.c.scan_ended_at, other.c.scan_started_at,
                               func.coalesce(other_scan.c.scan_timestamp, other_scan.c.uploaded_at))
    later = (
        db.query(hs.id)
        .join(ScanImport, ScanImport.id == hs.scan_import_id)
        .join(other, and_(other.c.host_asset_id == hs.host_asset_id, other.c.scan_import_id != hs.scan_import_id))
        .join(other_scan, other_scan.c.id == other.c.scan_import_id)
        .filter(hs.scan_import_id == scan.id, other.c.scan_import_id.in_(lob_scan_ids))
        .filter(tuple_(other_time, func.cast(other.c.scan_import_id, String)) >
                tuple_(this_time, func.cast(hs.scan_import_id, String)))
        .first()
    )
    if later is not None:
        return LATER_SCAN
    # Scans from before host_scan existed are only known through their findings.
    legacy = (
        db.query(RawFinding.id)
        .filter(RawFinding.scan_import_id.in_(lob_scan_ids), RawFinding.scan_import_id != scan.id)
        .filter(RawFinding.host_asset_id.in_(select(hs.host_asset_id).where(hs.scan_import_id == scan.id)))
        .filter(~exists().where(and_(HostScan.host_asset_id == RawFinding.host_asset_id,
                                     HostScan.scan_import_id == RawFinding.scan_import_id)))
        .first()
    )
    if legacy is not None:
        return "a host was seen by a scan without host records"
    return None


LATER_SCAN = "a host has a later scan"


def _scan_host_ids(db: Session, scan_id) -> list:
    """The hosts a scan covered: its host_scan records, and any host it reported findings on."""
    from sqlalchemy import text

    return [r[0] for r in db.execute(text(
        "SELECT host_asset_id FROM host_scan WHERE scan_import_id = :s "
        "UNION SELECT DISTINCT host_asset_id FROM raw_finding WHERE scan_import_id = :s "
        "AND host_asset_id IS NOT NULL"), {"s": scan_id})]


def replay_scan_hosts(db: Session, scan: ScanImport, lob_name: str) -> dict:
    """A scan that is not the newest look at its hosts (a result imported out of order) is
    put in its place in time by replaying the timelines of the hosts it covered - only those:
    each host's timeline is independent, so the rest of the LOB is already right. Returns the
    group_keys whose open host set changed."""
    from sqlalchemy import bindparam, text
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    hosts = _scan_host_ids(db, scan.id)
    if not hosts:
        return {"hosts": 0, "changed": set()}
    open_pairs = (
        "SELECT group_key, host_asset_id FROM vuln_host_state "
        "WHERE lob = :lob AND status = 'open' AND host_asset_id = ANY(:hosts)"
    )
    bind = bindparam("hosts", type_=ARRAY(PG_UUID(as_uuid=True)))
    params = {"lob": lob_name, "hosts": hosts}
    db.flush()
    db.execute(text("DROP TABLE IF EXISTS _replay_before"))
    db.execute(text(f"CREATE TEMP TABLE _replay_before ON COMMIT DROP AS {open_pairs}").bindparams(bind), params)
    rebuild_lob(db, lob_name, host_ids=hosts)
    changed = {r[0] for r in db.execute(text(
        f"SELECT DISTINCT coalesce(a.group_key, b.group_key) FROM ({open_pairs}) a "
        "FULL JOIN _replay_before b ON b.group_key = a.group_key AND b.host_asset_id = a.host_asset_id "
        "WHERE a.group_key IS NULL OR b.group_key IS NULL").bindparams(bind), params)}
    db.execute(text("DROP TABLE IF EXISTS _replay_before"))
    return {"hosts": len(hosts), "changed": changed}


def _sql_scan_time(scan_table):
    from sqlalchemy import func

    return func.coalesce(scan_table.scan_timestamp, scan_table.uploaded_at)


def apply_scan(db: Session, scan: ScanImport, lob_name: str) -> dict:
    """Advances vuln_host_state by one scan, in SQL, instead of replaying the LOB's history.

    The same rules as rebuild_lob, applied to the newest observation of each host:
      * a pair the scan reports opens (new pair), stays open (last seen moves) or reopens;
      * on a complete host scan, an open pair it does not report is fixed at the scan's time
        - unless the detection was credentialed and this look was not, or (without
        close_across_policies) the two ran different scan policies.
    Pairs whose row would not change are not written. Returns the group_keys whose open
    host set changed (opened, reopened or fixed)."""
    from sqlalchemy import text

    from app.remediation import deadlines

    across = bool(deadlines.get_policy(db)["close_across_policies"])
    params = {"scan": scan.id, "lob": lob_name, "policy": scan.policy_name or None,
              "scan_time": _scan_time(scan), "across": across}
    db.execute(text("DROP TABLE IF EXISTS _scan_obs; DROP TABLE IF EXISTS _scan_found"))
    db.execute(text(
        "CREATE TEMP TABLE _scan_obs ON COMMIT DROP AS "
        "SELECT host_asset_id, coalesce(scan_ended_at, scan_started_at, :scan_time) AS t, "
        "coalesce(complete, false) AS complete, credentialed AS cred "
        "FROM host_scan WHERE scan_import_id = :scan"
    ), params)
    db.execute(text("ALTER TABLE _scan_obs ADD PRIMARY KEY (host_asset_id)"))
    db.execute(text(
        "CREATE TEMP TABLE _scan_found ON COMMIT DROP AS "
        "SELECT g.group_key, r.host_asset_id, min(r.first_discovered_at) AS discovered, "
        "max(r.last_observed_at) AS observed FROM raw_finding r "
        "JOIN normalized_finding n ON n.raw_finding_id = r.id "
        "JOIN vulnerability_group_instance i ON i.normalized_finding_id = n.id "
        "JOIN vulnerability_group g ON g.id = i.vulnerability_group_id "
        "WHERE r.scan_import_id = :scan AND g.lob = :lob GROUP BY g.group_key, r.host_asset_id"
    ), params)
    db.execute(text("ALTER TABLE _scan_found ADD PRIMARY KEY (group_key, host_asset_id)"))
    # A host this scan reported without a host record is a partial look (as in rebuild_lob):
    # it opens what it found and closes nothing.
    db.execute(text(
        "INSERT INTO _scan_obs SELECT DISTINCT f.host_asset_id, CAST(:scan_time AS timestamptz), false, "
        "CAST(NULL AS boolean) FROM _scan_found f "
        "WHERE NOT EXISTS (SELECT 1 FROM _scan_obs o WHERE o.host_asset_id = f.host_asset_id)"
    ), params)
    db.execute(text("ANALYZE _scan_obs; ANALYZE _scan_found"))

    changed: set[str] = set()
    changed |= {r[0] for r in db.execute(text(
        "SELECT DISTINCT v.group_key FROM vuln_host_state v JOIN _scan_found f "
        "ON f.group_key = v.group_key AND f.host_asset_id = v.host_asset_id WHERE v.status = 'fixed'"
    ))}
    inserted = db.execute(text(
        "INSERT INTO vuln_host_state AS v (id, lob, group_key, host_asset_id, status, first_seen_at, "
        "last_seen_at, fixed_at, fixed_by_scan_id, times_reopened, last_credentialed, last_policy, replayed, "
        "updated_at) "
        "SELECT gen_random_uuid(), :lob, f.group_key, f.host_asset_id, 'open', least(o.t, f.discovered), "
        "coalesce(f.observed, o.t), NULL, NULL, 0, o.cred, "
        "CAST(:policy AS varchar), true, now() FROM _scan_found f JOIN _scan_obs o USING (host_asset_id) "
        "ON CONFLICT (group_key, host_asset_id) DO UPDATE SET "
        "times_reopened = v.times_reopened + CASE WHEN v.status = 'fixed' THEN 1 ELSE 0 END, "
        "status = 'open', last_seen_at = greatest(v.last_seen_at, excluded.last_seen_at), "
        "first_seen_at = least(v.first_seen_at, excluded.first_seen_at), "
        "fixed_at = NULL, fixed_by_scan_id = NULL, "
        "last_credentialed = coalesce(excluded.last_credentialed, v.last_credentialed), "
        "last_policy = coalesce(nullif(excluded.last_policy, ''), v.last_policy), updated_at = now() "
        "WHERE v.status <> 'open' OR v.last_seen_at IS NULL OR v.last_seen_at < excluded.last_seen_at "
        "OR v.first_seen_at IS NULL OR v.first_seen_at > excluded.first_seen_at "
        "OR (excluded.last_credentialed IS NOT NULL AND v.last_credentialed IS DISTINCT FROM excluded.last_credentialed) "
        "OR (nullif(excluded.last_policy, '') IS NOT NULL AND v.last_policy IS DISTINCT FROM excluded.last_policy) "
        "RETURNING v.group_key, (xmax = 0) AS inserted"
    ), params).all()
    changed |= {key for key, was_insert in inserted if was_insert}
    closed = db.execute(text(
        "UPDATE vuln_host_state v SET status = 'fixed', fixed_at = o.t, fixed_by_scan_id = :scan, "
        "updated_at = now() FROM _scan_obs o "
        "WHERE v.lob = :lob AND v.host_asset_id = o.host_asset_id AND o.complete AND v.status = 'open' "
        "AND o.t >= v.last_seen_at "
        "AND NOT (v.last_credentialed IS TRUE AND o.cred IS FALSE) "
        "AND (:across OR nullif(v.last_policy, '') IS NULL OR CAST(:policy AS varchar) IS NULL "
        "     OR v.last_policy = CAST(:policy AS varchar)) "
        "AND NOT EXISTS (SELECT 1 FROM _scan_found f WHERE f.group_key = v.group_key "
        "                AND f.host_asset_id = v.host_asset_id) "
        "RETURNING v.group_key"
    ), params).all()
    changed |= {r[0] for r in closed}
    db.flush()
    return {"pairs_written": len(inserted) + len(closed), "closed_pairs": len(closed), "changed": changed}


@unscoped_fn
def refresh_after_scan(db: Session, scan_import_id, *, before_full_replay=None, incremental: bool = True) -> dict:
    """Run after a scan is ingested and grouped.

    Returns apply_lifecycle's counts plus "changed": the group_keys whose open host set
    changed (incremental path), or None after a full replay - then "before" holds what
    before_full_replay() returned just before the replay, for the caller to diff."""
    scan = db.get(ScanImport, scan_import_id)
    if scan is None:
        return {}
    lob = _lob_name(db, scan.lob_id)
    lob_ids = [r[0] for r in db.query(LineOfBusiness.id).filter(LineOfBusiness.name == lob).all()]
    scan_ids = [r[0] for r in db.query(ScanImport.id).filter(
        ScanImport.lob_id.in_(lob_ids) if lob_ids else ScanImport.lob_id.is_(None))]
    blocker = _incremental_blocker(db, scan, lob, scan_ids) if incremental else "full replay asked"
    before = None
    if blocker is None:
        applied = apply_scan(db, scan, lob)
        changed = applied["changed"]
        logger.info("Scan %s applied incrementally to %s: %d pair(s) written, %d fixed",
                    scan_import_id, lob, applied["pairs_written"], applied["closed_pairs"])
    elif blocker == LATER_SCAN:
        # Imported out of order: older than a look some of its hosts already have. Their
        # timelines are replayed by scan time, so it neither reopens what a later scan
        # fixed nor moves last seen back.
        replayed = replay_scan_hosts(db, scan, lob)
        changed = replayed["changed"]
        logger.info("Scan %s is older than later scans of its hosts: replayed %d host(s) of %s",
                    scan_import_id, replayed["hosts"], lob)
    else:
        logger.info("Replaying %s in full after scan %s (%s)", lob, scan_import_id, blocker)
        before = before_full_replay() if before_full_replay is not None else None
        rebuild_lob(db, lob)
        changed = None
    result = apply_lifecycle(db, lob)
    result["changed"] = changed
    result["before"] = before
    return result


@unscoped_fn
def refresh_lob(db: Session, lob_name: str) -> dict:
    rebuild_lob(db, lob_name)
    return apply_lifecycle(db, lob_name)


def refresh_hosts(db: Session, lob_name: str, host_ids, group_keys) -> dict:
    """refresh_lob for a few hosts whose findings moved between groups (regroup_hosts):
    their pairs are replayed, and the groups they left or joined get their dates, host
    counts and open / closed state again."""
    rebuild_lob(db, lob_name, host_ids=list(host_ids))
    return apply_lifecycle(db, lob_name, group_keys=set(group_keys))
