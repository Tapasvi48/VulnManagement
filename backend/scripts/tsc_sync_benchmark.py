"""Tenable.sc sync, end to end, against a fake Tenable.sc (no network): N large .nessus results
of overlapping host sets, served zipped with a simulated report-generation time and link
speed, pulled by the sync and run through the real ingestion into a scratch database.

    DATABASE_URL=postgresql+psycopg://vuln:vuln@localhost:5432/vuln_platform_tsc_bench \
      python scripts/tsc_sync_benchmark.py --mode new --results 4 --hosts 1000 --per-host 50

--mode old loads app/ingestion/tenable_sc.py as it was at --old-rev (git show), so before and
after run the same ingestion on the same data; only the sync differs. Each run starts from
empty tables. --route ip makes LOB routing use an ip_range rule (download + host scan before
the import) instead of a repository rule. Prints one JSON line.
"""

import argparse
import json
import os
import random
import resource
import subprocess
import sys
import time
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("DISABLE_BACKGROUND_JOBS", "1")
os.environ.setdefault("PUBLIC_INTEL_OFFLINE", "1")
os.environ.setdefault("CACHE_SHARED_VERSION", "0")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

PLUGIN_TEXT = ("The remote host is affected by a vulnerability in a bundled library. An attacker could "
               "exploit this to execute arbitrary code or cause a denial of service. ") * 2


def make_nessus(index: int, hosts: int, per_host: int, finished: datetime) -> str:
    """Hosts [index*hosts/2, index*hosts/2 + hosts): consecutive results overlap by half. A few
    plugins per host change from one result to the next (fixed / new)."""
    rnd = random.Random(index)
    start = index * hosts // 2
    when = finished.strftime("%a %b %d %H:%M:%S %Y")
    parts = ['<?xml version="1.0"?><NessusClientData_v2><Policy><policyName>Full credentialed</policyName>'
             '</Policy><Report name="bench">']
    for h in range(start, start + hosts):
        ip = f"10.{(h >> 16) & 255}.{(h >> 8) & 255}.{h & 255}"
        parts.append(f'<ReportHost name="{ip}"><HostProperties><tag name="HOST_START">{when}</tag>'
                     f'<tag name="HOST_END">{when}</tag><tag name="Credentialed_Scan">true</tag>'
                     f'<tag name="host-ip">{ip}</tag><tag name="host-fqdn">h{h}.bench</tag></HostProperties>')
        plugins = {(h * 7 + k * 13) % 600 for k in range(per_host)}
        drop = set(rnd.sample(sorted(plugins), max(1, per_host // 10)))
        for p in sorted(plugins - drop) + [600 + rnd.randrange(50) for _ in range(len(drop))]:
            parts.append(
                f'<ReportItem port="443" svc_name="www" protocol="tcp" severity="{1 + p % 4}" pluginID="{100000 + p}" '
                f'pluginName="Bench vulnerability {p}"><description>{PLUGIN_TEXT}</description>'
                f'<solution>Upgrade to the latest version.</solution><cvss3_base_score>{5 + p % 5}.5</cvss3_base_score>'
                f'<cve>CVE-2024-{10000 + p}</cve><plugin_output>Installed version : 1.{p % 9}.{h % 7}\n'
                f'Fixed version : 1.{p % 9 + 1}.0\nPath : /usr/lib/lib{p}.so</plugin_output></ReportItem>')
        parts.append("</ReportHost>")
    parts.append("</Report></NessusClientData_v2>")
    return "".join(parts)


def load_old(rev: str):
    src = subprocess.run(["git", "show", f"{rev}:backend/app/ingestion/tenable_sc.py"], check=True,
                         capture_output=True, text=True, cwd=Path(__file__).resolve().parents[2]).stdout
    module = types.ModuleType("tenable_sc_old")
    module.__file__ = "tenable_sc_old.py"
    exec(compile(src, "tenable_sc_old.py", "exec"), module.__dict__)
    return module


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("old", "new"), required=True)
    ap.add_argument("--old-rev", default="a800db0")
    ap.add_argument("--results", type=int, default=4)
    ap.add_argument("--hosts", type=int, default=1000)
    ap.add_argument("--per-host", type=int, default=50)
    ap.add_argument("--gen-delay", type=float, default=8.0, help="seconds Tenable.sc takes to build a result")
    ap.add_argument("--mbps", type=float, default=10.0, help="link speed, MB/s")
    ap.add_argument("--route", choices=("repository", "ip"), default="repository")
    ap.add_argument("--no-scoring", action="store_true", help="skip the post-import scoring hand-off")
    args = ap.parse_args()

    from sqlalchemy import create_engine, text

    from app.config import settings
    from app.db.base import Base
    import app.models  # noqa: F401
    from app.db.session import SessionLocal
    from app.models.line_of_business import LineOfBusiness
    from app.models.scan_import import ScanImport
    from tests.tsc_fake import FakeTenableSc

    url = settings.database_url
    assert url.rsplit("/", 1)[-1].startswith("vuln_platform_tsc_bench"), "use a scratch database"
    admin = url.rsplit("/", 1)[0].replace("postgresql+psycopg://", "postgresql://") + "/postgres"
    import psycopg

    name = url.rsplit("/", 1)[-1]
    with psycopg.connect(admin, autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone():
            conn.execute(f'CREATE DATABASE "{name}"')
    engine = create_engine(url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    if args.no_scoring:
        import app.ingestion.handoff as handoff

        handoff.rescore_keys = lambda *a, **k: 0

    upload = Path(f"/tmp/tsc_bench_{args.mode}")
    if upload.exists():
        import shutil

        shutil.rmtree(upload)
    settings.upload_dir = str(upload)

    now = datetime.now(timezone.utc)
    fake = FakeTenableSc(delay=args.gen_delay, bytes_per_second=args.mbps * 1e6)
    t = time.perf_counter()
    sizes = []
    for i in range(args.results):
        finished = now - timedelta(days=args.results - i, hours=1)
        body = make_nessus(i, args.hosts, args.per_host, finished)
        sizes.append(len(body))
        # Listed newest first, as Tenable.sc does.
        fake.results.insert(0, {"id": str(100 + i), "name": f"Core bench {i}", "status": "Completed",
                                "finishTime": str(int(finished.timestamp())),
                                "createdTime": str(int((finished - timedelta(hours=2)).timestamp())),
                                "repository": {"id": "1", "name": "Core-Repo"}, "nessus": body})
    for r in fake.results:
        fake._payload(r)
    gen_seconds = time.perf_counter() - t

    tsc = load_old(args.old_rev) if args.mode == "old" else __import__("app.ingestion.tenable_sc", fromlist=["x"])
    tsc._client = fake.client
    db = SessionLocal()
    lob = LineOfBusiness(name="Core")
    db.add(lob)
    db.commit()
    rule = ({"field": "repository", "value": "Core-Repo", "lob_id": str(lob.id)} if args.route == "repository"
            else {"field": "ip_range", "value": "10.0.0.0/8", "lob_id": str(lob.id)})
    tsc.set_settings(db, {"base_url": "https://sc.example", "rules": [rule]})

    t = time.perf_counter()
    state = tsc.sync(db)
    first = time.perf_counter() - t
    t = time.perf_counter()
    again = tsc.sync(db)
    second = time.perf_counter() - t
    db.expire_all()
    findings = sum(s.finding_count or 0 for s in db.query(ScanImport).all())
    with engine.connect() as conn:
        open_pairs = conn.execute(text("SELECT count(*) FILTER (WHERE status = 'open'), "
                                       "count(*) FILTER (WHERE status = 'fixed') FROM vuln_host_state")).one()
    print(json.dumps({
        "mode": args.mode, "route": args.route, "results": args.results, "hosts_per_result": args.hosts,
        "findings_total": findings, "nessus_mb_each": round(sizes[0] / 1e6, 1),
        "zipped_mb_each": round(len(fake._payloads["100"]) / 1e6, 2),
        "gen_delay_s": args.gen_delay, "link_mb_s": args.mbps, "status": state.get("status"),
        "imported": len(state.get("imported") or []), "failed": state.get("failed"),
        "first_sync_s": round(first, 1), "second_sync_s": round(second, 2),
        "second_imported": len(again.get("imported") or []), "downloads": len(fake.downloads),
        "peak_concurrent_downloads": fake.peak, "open_pairs": open_pairs[0], "fixed_pairs": open_pairs[1],
        "max_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024),
        "data_gen_s": round(gen_seconds, 1),
    }))


if __name__ == "__main__":
    main()
