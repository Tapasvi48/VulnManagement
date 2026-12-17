"""Benchmark: a full CrowdStrike Spotlight ingestion against a large fake Falcon tenant.

    python scripts/bench_crowdstrike_spotlight.py --detections 450000 --hosts 30000
    python scripts/bench_crowdstrike_spotlight.py --detections 450000 --deep-cap 200000
    python scripts/bench_crowdstrike_spotlight.py --detections 450000 --latency 0.02

The fake (tests/falcon_fake.py) is an httpx MockTransport, so nothing leaves the machine. What
is measured is crowdstrike_spotlight.ingest() from the first API call to the per-LOB files
being ready - fetch, map, write - with run_ingestion replaced by a stub that counts the file
(the database pipeline has its own benchmark, scripts/scale_benchmark.py) and the rescore
hooks stubbed. Each run is a fresh process; peak RSS is reported net of the fake's own
memory (measured right after the fake is built).

Completeness is checked against the fake: every open detection id must be in the files
exactly once, and hosts without one must be present as scanned-clean markers.

Needs a migrated database (default: DATABASE_URL, else vuln_platform_cs on localhost).
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "tests"))

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://vuln:vuln@localhost:5432/vuln_platform_cs")
os.environ.setdefault("DISABLE_BACKGROUND_JOBS", "1")
os.environ.setdefault("PUBLIC_INTEL_OFFLINE", "1")


def _rss_mb() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def run(args) -> dict:
    import app.models  # noqa: F401
    import app.ingestion.pipeline as pipeline
    import app.prioritization.pipeline as prio
    from app.config import settings
    from app.db.session import SessionLocal
    from app.ingestion import crowdstrike_spotlight as spotlight
    from app.models.app_setting import AppSetting
    from app.models.line_of_business import LineOfBusiness
    from app.models.scan_import import ScanImport
    from app.settings_store import set_secret
    from falcon_fake import FalconEstate

    estate = FalconEstate(args.detections, args.hosts, deep_cap=args.deep_cap, latency=args.latency,
                          throttle_every=args.throttle_every, expire_after_every=args.expire_every,
                          fail_every=args.fail_every, token_ttl_requests=args.token_ttl, mbps=args.mbps)
    estate.install()
    base_rss = _rss_mb()

    upload = Path(args.workdir)
    upload.mkdir(parents=True, exist_ok=True)
    settings.upload_dir = str(upload)
    counted: dict = {"files": [], "lines": 0}

    def fake_run_ingestion(scan_id, path, factory):
        lines = 0
        with open(path, encoding="utf-8") as fh:
            for _ in fh:
                lines += 1
        counted["files"].append(path)
        counted["lines"] += lines
        s = factory()
        try:
            scan = s.get(ScanImport, scan_id)
            scan.status, scan.finding_count, scan.host_count = "complete", lines, 0
            s.commit()
        finally:
            s.close()

    pipeline.run_ingestion = fake_run_ingestion
    for name in ("rescore_hosts", "rescore_for_cves"):
        if hasattr(prio, name):
            setattr(prio, name, lambda *a, **k: 0)

    db = SessionLocal()
    lob = db.query(LineOfBusiness).filter_by(name="CS Bench").one_or_none()
    if lob is None:
        lob = LineOfBusiness(name="CS Bench")
        db.add(lob)
        db.commit()
    set_secret(db, "crowdstrike_client_id", "id-1234567890")
    set_secret(db, "crowdstrike_client_secret", "s3cr3t-value-abcdef")
    for key in (spotlight.INGEST_STATE_KEY, spotlight.COVERAGE_KEY):
        row = db.get(AppSetting, key)
        if row is not None:
            db.delete(row)
    db.commit()
    spotlight.set_settings(db, {"default_lob_id": str(lob.id), **({"max_rows": args.max_rows} if args.max_rows is not None else {}),
                               **({"workers": args.workers} if args.workers is not None else {})})

    t0 = time.perf_counter()
    state = spotlight.ingest(db)
    wall = time.perf_counter() - t0
    peak = _rss_mb()
    db.close()

    # Completeness against the fake.
    want = estate.open_ids()
    got: dict[str, int] = {}
    markers = 0
    for path in counted["files"]:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                row = json.loads(line)
                if row.get("host_only"):
                    markers += 1
                    continue
                sid = (row.get("raw_row") or {}).get("spotlight_id")
                got[sid] = got.get(sid, 0) + 1
        os.unlink(path)
    missing = len(want - set(got))
    dupes = sum(1 for v in got.values() if v > 1)
    hosts_with = {s.rsplit("_", 1)[0] for s in want}
    return {
        "detections": args.detections, "hosts": args.hosts, "deep_cap": args.deep_cap, "latency": args.latency, "mbps": args.mbps,
        "wall_s": round(wall, 1), "peak_rss_mb": round(peak, 0), "rss_over_fake_mb": round(peak - base_rss, 0),
        "requests": sum(estate.requests.values()), "requests_by_path": estate.requests,
        "mb_received": round(estate.bytes_out / 1e6, 0), "tokens": estate.tokens_issued,
        "fetch_s": state.get("fetch_seconds"), "windows": state.get("windows"), "restarts": state.get("query_restarts"),
        "token_restarts": state.get("token_restarts"), "short_queries": state.get("short_queries"), "complete": state.get("complete"),
        "status": state.get("status"), "error": state.get("error"), "notes": state.get("notes"),
        "open_detections": len(want), "written": len(got), "missing": missing, "duplicated": dupes,
        "clean_markers": markers, "hosts_without_detections": args.hosts - len(hosts_with),
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--detections", type=int, default=450000)
    p.add_argument("--hosts", type=int, default=30000)
    p.add_argument("--deep-cap", type=int, default=None)
    p.add_argument("--latency", type=float, default=0.0)
    p.add_argument("--mbps", type=float, default=None, help="per-connection throughput to model")
    p.add_argument("--throttle-every", type=int, default=None)
    p.add_argument("--expire-every", type=int, default=None)
    p.add_argument("--fail-every", type=int, default=None)
    p.add_argument("--token-ttl", type=int, default=None)
    p.add_argument("--max-rows", type=int, default=None)
    p.add_argument("--workers", type=int, default=None)
    p.add_argument("--workdir", default="/tmp/cs_bench")
    p.add_argument("--label", default="")
    p.add_argument("--results", default="/tmp/cs_bench/results.jsonl")
    p.add_argument("--child", action="store_true")
    args = p.parse_args()
    if args.child:
        print(json.dumps(run(args)))
        return
    cmd = [sys.executable, "-I", str(Path(__file__).resolve()), "--child", *sys.argv[1:]]
    out = subprocess.run(cmd, capture_output=True, text=True, env=os.environ.copy())
    if out.returncode:
        sys.stderr.write(out.stderr[-4000:])
        raise SystemExit(out.returncode)
    result = json.loads(out.stdout.strip().splitlines()[-1])
    result["label"] = args.label
    print(json.dumps(result, indent=2))
    Path(args.results).parent.mkdir(parents=True, exist_ok=True)
    with open(args.results, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
