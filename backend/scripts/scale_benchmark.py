"""Load-test harness for the ingestion pipeline and the list / dashboard endpoints.

Runs against its OWN database (default vuln_scale on the same server), never the demo one:

    python scripts/scale_benchmark.py reset                      # (re)create vuln_scale at alembic head
    python scripts/scale_benchmark.py import /tmp/scale/x.nessus --lob "Core Network"
    python scripts/scale_benchmark.py api /tmp/scale/x.nessus --lob "Core Network" --port 8077
    python scripts/scale_benchmark.py endpoints --port 8077      # against a server already running
    python scripts/scale_benchmark.py size

`import` is the CLI path (what scripts/seed_demo.py and the Tenable.sc / CrowdStrike pulls
do): it creates the scan_import row and runs app.ingestion.pipeline.run_ingestion in this
process, reporting wall time per stage and the process's peak RSS. `api` starts uvicorn
on --port against the scale database, uploads the file as multipart (streamed from disk),
polls the scan until it is complete, reports the server's peak RSS, then times the main
list endpoints. Public intel feeds are kept offline (PUBLIC_INTEL_OFFLINE=1) so the
numbers measure this code, not the internet.

Results are printed and appended as JSON lines to --results (default /tmp/scale/results.jsonl).
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import subprocess
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent
sys.path.insert(0, str(BACKEND))

DEFAULT_DB = "vuln_scale"
SERVER = "postgresql+psycopg://vuln:vuln@127.0.0.1:5432"


def _db_url(name: str) -> str:
    return f"{SERVER}/{name}"


def _env(db: str) -> dict:
    env = dict(os.environ)
    env.update(
        DATABASE_URL=_db_url(db), PUBLIC_INTEL_OFFLINE="1", DISABLE_BACKGROUND_JOBS="1",
        AUTH_DISABLED="1", UPLOAD_DIR=os.environ.get("UPLOAD_DIR", "/tmp/scale/uploads"),
    )
    return env


def _record(results: str, row: dict) -> None:
    print(json.dumps(row, indent=2, default=str))
    Path(results).parent.mkdir(parents=True, exist_ok=True)
    with open(results, "a") as f:
        f.write(json.dumps(row, default=str) + "\n")


# --------------------------------------------------------------------------- reset / size
def cmd_reset(args) -> None:
    import psycopg

    if args.db in ("vuln_platform", "vuln_platform_test"):
        sys.exit("refusing to reset the application or test database")
    with psycopg.connect(f"postgresql://vuln:vuln@127.0.0.1:5432/postgres", autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{args.db}" WITH (FORCE)')
        conn.execute(f'CREATE DATABASE "{args.db}"')
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, env=_env(args.db),
                   check=True, capture_output=True)
    print(f"{args.db} recreated at alembic head")


def db_size(db: str) -> dict:
    import psycopg

    with psycopg.connect(f"postgresql://vuln:vuln@127.0.0.1:5432/{db}") as conn:
        total = conn.execute("SELECT pg_database_size(current_database())").fetchone()[0]
        tables = conn.execute(
            "SELECT relname, pg_total_relation_size(c.oid), reltuples::bigint FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r' "
            "ORDER BY 2 DESC LIMIT 8"
        ).fetchall()
    return {"db_mb": round(total / 1e6), "tables": {t: {"mb": round(s / 1e6), "rows~": r} for t, s, r in tables}}


def cmd_size(args) -> None:
    print(json.dumps(db_size(args.db), indent=2))


# --------------------------------------------------------------------------- CLI import path
def _ensure_lob(db, name: str):
    from app.models.line_of_business import LineOfBusiness

    lob = db.query(LineOfBusiness).filter(LineOfBusiness.name == name).one_or_none()
    if lob is None:
        lob = LineOfBusiness(name=name)
        db.add(lob)
        db.commit()
    return lob


class _Timer:
    """Accumulates wall time per stage by wrapping functions (works on any version of the
    pipeline; the new one also reports its own stage timings)."""

    def __init__(self):
        self.t: dict[str, float] = {}

    def add(self, stage: str, dt: float) -> None:
        self.t[stage] = self.t.get(stage, 0.0) + dt

    def wrap(self, owner, attr: str, stage: str) -> None:
        if not hasattr(owner, attr):
            return
        fn = getattr(owner, attr)
        timer = self

        def wrapped(*a, **k):
            t0 = time.perf_counter()
            try:
                return fn(*a, **k)
            finally:
                timer.add(stage, time.perf_counter() - t0)

        setattr(owner, attr, wrapped)

    def wrap_iter(self, owner, attr: str, stage: str) -> None:
        fn = getattr(owner, attr)
        timer = self

        def wrapped(*a, **k):
            it = iter(fn(*a, **k))
            while True:
                t0 = time.perf_counter()
                try:
                    item = next(it)
                except StopIteration:
                    timer.add(stage, time.perf_counter() - t0)
                    return
                timer.add(stage, time.perf_counter() - t0)
                yield item

        setattr(owner, attr, wrapped)


def cmd_import(args) -> None:
    os.environ.update(_env(args.db))
    import logging

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(name)s %(message)s")
    from app.db.session import SessionLocal
    from app.ingestion import pipeline as ing
    from app.models.scan_import import ScanImport

    timer = _Timer()
    legacy = not hasattr(ing, "LAST_STAGE_TIMINGS")
    if legacy:
        import app.grouping.pipeline as grp
        import app.ingestion.asset_identity as ai
        import app.prioritization.pipeline as prio
        import app.remediation.lifecycle as life
        import app.remediation.ticketing as tick

        for key in list(ing._PARSERS):
            original = ing._PARSERS[key]
            holder = type("H", (), {"f": staticmethod(original)})
            timer.wrap_iter(holder, "f", "parse")
            ing._PARSERS[key] = holder.f
        timer.wrap(ing, "_flush_batch", "insert+normalize")
        timer.wrap(ai.AssetResolver, "resolve", "host_matching")
        timer.wrap(ai.AssetResolver, "__init__", "host_matching")
        timer.wrap(ai.HostScanRecorder, "flush", "host_scan_records")
        timer.wrap(ing, "group_scan_findings", "grouping")
        timer.wrap(life, "refresh_after_scan", "lifecycle")
        timer.wrap(tick, "refresh_verification", "ticket_verification")
        timer.wrap(prio, "prioritize_dedup_keys", "scoring")

    fmt = args.format or {".nessus": "nessus_xml", ".csv": "tenable_csv", ".xlsx": "tenable_xlsx"}[Path(args.file).suffix]
    db = SessionLocal()
    lob = _ensure_lob(db, args.lob)
    scan_id = uuid.uuid4()
    db.add(ScanImport(id=scan_id, lob_id=lob.id, filename=Path(args.file).name, file_format=fmt,
                      storage_path=args.file, status="pending"))
    db.commit()
    db.close()

    t0 = time.perf_counter()
    ing.run_ingestion(scan_id, args.file, SessionLocal)
    wall = time.perf_counter() - t0

    db = SessionLocal()
    scan = db.get(ScanImport, scan_id)
    stages = dict(getattr(ing, "LAST_STAGE_TIMINGS", {}) or {}) or {k: round(v, 1) for k, v in timer.t.items()}
    row = {
        "mode": "import", "file": args.file, "lob": args.lob, "status": scan.status, "error": scan.error_message,
        "findings": scan.finding_count, "hosts": scan.host_count, "groups": scan.groups_total,
        "groups_scored": scan.groups_prioritized, "wall_s": round(wall, 1), "stages_s": stages,
        "peak_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024),
        **db_size(args.db), "label": args.label,
    }
    db.close()
    _record(args.results, row)


# --------------------------------------------------------------------------- API path
def _start_server(args) -> subprocess.Popen:
    log = open(args.server_log, "w")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(args.port), "--log-level", "warning"],
        cwd=BACKEND, env=_env(args.db), stdout=log, stderr=subprocess.STDOUT,
    )
    import httpx

    for _ in range(120):
        try:
            if httpx.get(f"http://127.0.0.1:{args.port}/api/health", timeout=2).status_code == 200:
                return proc
        except Exception:
            pass
        time.sleep(0.5)
    proc.kill()
    sys.exit(f"server did not start, see {args.server_log}")


def _rss_mb(pid: int) -> dict:
    out = {}
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(("VmHWM", "VmRSS")):
                out[line.split(":")[0]] = round(int(line.split()[1]) / 1024)
    except OSError:
        pass
    return out


def cmd_api(args) -> None:
    import httpx

    proc = _start_server(args) if not args.no_server else None
    base = f"http://127.0.0.1:{args.port}"
    try:
        client = httpx.Client(base_url=base, timeout=600)
        lobs = client.get("/api/lobs").json()
        lob = next((x for x in lobs if x["name"] == args.lob), None)
        if lob is None:
            lob = client.post("/api/lobs", json={"name": args.lob}).json()
        t0 = time.perf_counter()
        with open(args.file, "rb") as fh:
            r = client.post("/api/scans/upload", data={"lob_id": lob["id"]},
                            files={"file": (Path(args.file).name, fh, "application/octet-stream")})
        upload_s = time.perf_counter() - t0
        r.raise_for_status()
        scan = r.json()
        seen: dict[str, float] = {}
        peak = 0
        while True:
            s = client.get(f"/api/scans/{scan['id']}").json()
            now = time.perf_counter() - t0
            seen.setdefault(s["status"], round(now, 1))
            if proc is not None:
                peak = max(peak, _rss_mb(proc.pid).get("VmRSS", 0))
            if s["status"] in ("failed",) or (
                s["status"] == "complete" and s.get("groups_prioritized") is not None
                and (s.get("groups_prioritized") or 0) >= (s.get("groups_total") or 0)
            ):
                break
            if now > args.max_seconds:
                s["status"] = f"timeout ({s['status']})"
                break
            time.sleep(1)
        wall = time.perf_counter() - t0
        row = {
            "mode": "api", "file": args.file, "lob": args.lob, "status": s["status"], "error": s.get("error_message"),
            "findings": s.get("finding_count"), "hosts": s.get("host_count"), "groups": s.get("groups_total"),
            "groups_scored": s.get("groups_prioritized"), "upload_request_s": round(upload_s, 1),
            "wall_s": round(wall, 1), "status_first_seen_s": seen,
            "server_peak_rss_mb": _rss_mb(proc.pid).get("VmHWM") if proc else None, "sampled_peak_rss_mb": peak,
            **db_size(args.db), "label": args.label,
        }
        if not args.skip_endpoints:
            row["endpoints_ms"] = time_endpoints(client)
        _record(args.results, row)
    finally:
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=30)


def time_endpoints(client, repeat: int = 3, only=None) -> dict:
    """Median wall time (ms) of the main list / dashboard endpoints at this volume."""
    lob = (client.get("/api/lobs").json() or [{}])[0].get("name", "")
    vulns = client.get("/api/vulnerabilities", params={"limit": 1}).json()
    host_page = client.get("/api/hosts", params={"limit": 1}).json()
    calls = {
        "vulns_page1": ("/api/vulnerabilities", {"limit": 100}),
        "vulns_filtered": ("/api/vulnerabilities", {"limit": 100, "severity": "critical", "lob": lob,
                                                  "cf": json.dumps({"cve": {"text": "CVE-2019"}})}),
        "vulns_search": ("/api/vulnerabilities", {"limit": 100, "search": "openssh"}),
        "vulns_deep_page": ("/api/vulnerabilities", {"limit": 100, "offset": max(0, (vulns.get("total") or 0) - 200)}),
        "vulns_counts": ("/api/vulnerabilities/counts", {}),
        "vulns_facets_severity": ("/api/vulnerabilities/facets", {"column": "severity"}),
        "prioritized_queue": ("/api/vulnerabilities", {"limit": 100, "tab": "prioritized"}),
        "findings_page1": ("/api/findings", {"limit": 100}),
        "findings_filtered": ("/api/findings", {"limit": 100, "severity": "high", "search": "10.0.1"}),
        "findings_deep_page": ("/api/findings", {"limit": 100, "offset": 500000}),
        "hosts_page1": ("/api/hosts", {"limit": 100}),
        "hosts_search": ("/api/hosts", {"limit": 100, "search": "node001"}),
        "hosts_deep_page": ("/api/hosts", {"limit": 100, "offset": max(0, (host_page.get("total") or 0) - 200)}),
        "dashboard_summary": ("/api/dashboard/summary", {}),
        "dashboard_metrics": ("/api/dashboard/metrics", {}),
        "dashboard_breakdown": ("/api/dashboard/breakdown", {"group_by": "node_type"}),
        "dashboard_activity": ("/api/dashboard/activity", {}),
        "dashboard_net_prioritization": ("/api/dashboard/net-prioritization", {}),
        "dashboard_aging": ("/api/dashboard/aging", {}),
        "dashboard_ciso": ("/api/dashboard/ciso", {}),
        "analytics": ("/api/analytics", {}),
        "remediation_deadlines": ("/api/remediation/deadlines", {}),
        "export_csv": ("/api/vulnerabilities/export.csv", {}),
        "findings_export_csv": ("/api/findings/export.csv", {}),
    }
    out: dict = {}
    for name, (path, params) in calls.items():
        if only and name not in only:
            continue
        n = repeat if not name.endswith("csv") else 1

        def timed(headers):
            t0 = time.perf_counter()
            try:
                r = client.get(path, params=params, timeout=600, headers=headers)
                return (time.perf_counter() - t0) * 1000, r.status_code, len(r.content), r.headers
            except Exception as exc:  # noqa: BLE001
                return (time.perf_counter() - t0) * 1000, type(exc).__name__, 0, {}

        # Cold: every cache emptied first (response bodies and the in-process memos such as
        # the host ranking and LOB scope), so the route computes from Postgres alone.
        client.post("/api/system/cache/clear")
        cold_ms, status, size, _h = timed({"Cache-Control": "no-cache"})
        # Recompute: the response cache bypassed, the inner memos warm (what a request costs
        # right after another endpoint warmed the shared pieces).
        rec = sorted(timed({"Cache-Control": "no-cache"}) for _ in range(n))
        ms = rec[len(rec) // 2][0]
        row = {"cold_ms": round(cold_ms), "ms": round(ms), "status": status, "kb": round(size / 1024)}
        # Warm: served from the response cache where the endpoint is cached.
        warm = sorted(timed({}) for _ in range(n))
        row["warm_ms"] = round(warm[len(warm) // 2][0], 1)
        row["x_cache"] = warm[-1][3].get("x-cache") if warm[-1][3] else None
        etag = warm[-1][3].get("etag") if warm[-1][3] else None
        if etag:
            t304 = timed({"If-None-Match": etag})
            row["etag_304_ms"] = round(t304[0], 1) if t304[1] == 304 else f"status {t304[1]}"
        out[name] = row
    return out


def cmd_endpoints(args) -> None:
    import httpx

    proc = _start_server(args) if not args.no_server else None
    try:
        client = httpx.Client(base_url=f"http://127.0.0.1:{args.port}", timeout=600)
        row = {"mode": "endpoints", "endpoints_ms": time_endpoints(client, args.repeat), "label": args.label,
               **db_size(args.db)}
        if proc is not None:
            row["server_peak_rss_mb"] = _rss_mb(proc.pid).get("VmHWM")
        _record(args.results, row)
    finally:
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=30)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--results", default="/tmp/scale/results.jsonl")
    ap.add_argument("--label", default="")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("reset")
    sub.add_parser("size")
    p = sub.add_parser("import")
    p.add_argument("file")
    p.add_argument("--lob", default="Core Network")
    p.add_argument("--format", default=None)
    p.add_argument("--verbose", action="store_true")
    for name in ("api", "endpoints"):
        p = sub.add_parser(name)
        if name == "api":
            p.add_argument("file")
            p.add_argument("--lob", default="Core Network")
            p.add_argument("--max-seconds", type=int, default=7200)
            p.add_argument("--skip-endpoints", action="store_true")
        p.add_argument("--repeat", type=int, default=3)
        p.add_argument("--port", type=int, default=8077)
        p.add_argument("--no-server", action="store_true", help="use a server already running on --port")
        p.add_argument("--server-log", default="/tmp/scale/server.log")
    args = ap.parse_args()
    {"reset": cmd_reset, "size": cmd_size, "import": cmd_import, "api": cmd_api, "endpoints": cmd_endpoints}[args.cmd](args)


if __name__ == "__main__":
    main()
