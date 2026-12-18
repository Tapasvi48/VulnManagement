"""Regression tests: nuclei findings reach the database through the scan path (host-error skip root cause), and
claimed (third-party-only) ports are listed with their state but never counted / probed as open.
    python -m unittest discover -s easm/tests -t .
"""
import json
import subprocess
import unittest
from unittest import mock

from app.easm import db, scanner
from tests.easm import test_scan_pipeline as tsp

setUpModule = tsp.setUpModule
tearDownModule = tsp.tearDownModule

IP = "45.33.32.156"
NUCLEI_LINE = json.dumps({"template-id": "apache-mod-negotiation-listing", "matched-at": f"http://{IP}:80/",
                          "info": {"name": "Apache mod_negotiation Listing", "severity": "low"}})
SKIP_LOG = ("\x1b[34mINF\x1b[0m] Skipped 45.33.32.156:80 from target list as found unresponsive permanently: "
            "cause=\"i/o timeout\" address=45.33.32.156:80\n")


def _fake_nuclei(stderr="", lines=(NUCLEI_LINE,), seen=None):
    """A stand-in for _run_cancellable that writes nuclei's -o file the way the real binary does."""
    def run(cmd, timeout, cancel_event=None, **kw):
        if seen is not None:
            seen["cmd"] = list(cmd)
            with open(cmd[cmd.index("-list") + 1]) as fh:
                seen["targets"] = fh.read().split()
        with open(cmd[cmd.index("-o") + 1], "w") as fh:
            fh.write("\n".join(lines) + "\n")
        return subprocess.CompletedProcess(cmd, 0, "", stderr)
    return run


class NucleiRunTests(unittest.TestCase):
    def setUp(self):
        self.p = [mock.patch.object(scanner, "have", return_value=True),
                  mock.patch.object(scanner.sources, "nuclei_templates", return_value="/t")]
        for p in self.p:
            p.start()

    def tearDown(self):
        for p in self.p:
            p.stop()

    def test_cmd_raises_host_error_budget(self):
        cmd = scanner.nuclei_cmd("/x.txt", "/x.out")
        self.assertGreaterEqual(int(cmd[cmd.index("-mhe") + 1]), 100)   # default 30 dropped live hosts under load
        self.assertNotIn("-silent", cmd)      # the skip notices must reach stderr
        self.assertEqual(cmd[cmd.index("-o") + 1], "/x.out")

    def test_skipped_targets_parsed_through_ansi(self):
        self.assertEqual(scanner.nuclei_skipped_targets(SKIP_LOG * 2), [f"{IP}:80"])
        self.assertEqual(scanner.nuclei_skipped_targets(""), [])

    def test_skip_makes_run_partial_not_clean(self):
        st = {}
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei(SKIP_LOG, lines=())):
            out = scanner._run_nuclei(IP, [{"port": 80, "service": "http", "proto": "tcp"}], lambda m: None, status=st)
        self.assertEqual(out, [])
        self.assertEqual(st["status"], "partial")
        self.assertEqual(st["skipped"], [f"{IP}:80"])

    def test_skipped_ports_read_from_bare_targets_urls_and_ipv6(self):
        # a partial run suppresses closure per port, so the port must come out of whichever target form nuclei named
        self.assertEqual(scanner.skipped_port_set([f"{IP}:22", f"https://{IP}:22/karma.js", f"{IP}:9929"]), {22, 9929})
        self.assertEqual(scanner.skipped_port_set(["[2001:db8::1]:80"]), {80})
        self.assertEqual(scanner.skipped_port_set(["[2001:db8::1]", "nonsense", "", f"http://{IP}/path"]), set())

    def test_crawled_static_assets_are_not_nuclei_targets(self):
        crawled = [f"http://{IP}:80", f"http://{IP}:80/site.css", f"http://{IP}:80/shared/js/nst.js?v=2",
                   f"http://{IP}:80/login.php?a=1", f"http://{IP}:80/login.php?a=2", "http://evil.example/x.php"]
        seen = {}
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei(seen=seen)):
            scanner._run_nuclei(IP, [{"port": 80, "service": "http", "proto": "tcp"}], lambda m: None,
                                extra_urls=crawled, status={})
        self.assertEqual(seen["targets"], [f"http://{IP}:80", f"http://{IP}:80/login.php?a=1"])
        self.assertEqual(len(scanner.nuclei_crawl_targets([f"http://{IP}/p{i}" for i in range(99)])), scanner.NUCLEI_CRAWL_CAP)

    def test_timeout_keeps_findings_already_printed(self):
        def run(cmd, timeout, cancel_event=None, **kw):
            raise subprocess.TimeoutExpired(cmd, timeout, output=NUCLEI_LINE + "\n")
        st = {}
        with mock.patch.object(scanner, "_run_cancellable", side_effect=run):
            out = scanner._run_nuclei(IP, [{"port": 80, "service": "http", "proto": "tcp"}], lambda m: None, status=st)
        self.assertEqual(st["status"], "timeout")
        self.assertEqual([v["vuln_id"] for v in out], ["apache-mod-negotiation-listing"])

    def test_claimed_ports_are_not_nuclei_targets(self):
        seen = {}
        ports = [{"port": 80, "service": "http", "proto": "tcp", "source": "internetdb+nmap"},
                 {"port": 31337, "service": "", "proto": "tcp", "source": "internetdb"}]
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei(seen=seen)):
            out = scanner._run_nuclei(IP, ports, lambda m: None, status={})
        self.assertEqual(seen["targets"], [f"http://{IP}:80"])
        self.assertEqual([v["vuln_id"] for v in out], ["apache-mod-negotiation-listing"])


class NucleiScanPathTests(tsp.WorkerIntegrationTests):
    """The full worker: nuclei output must land in the vulns table (it never did on the dev scanner)."""

    def setUp(self):
        super().setUp()
        db.set_settings({"nuclei_enabled": "1"})
        self.p2 = [mock.patch.object(scanner, "have", side_effect=lambda t: t in ("nmap", "nuclei")),
                   mock.patch.object(scanner.sources, "nuclei_templates", return_value="/t")]
        for p in self.p2:
            p.start()

    def tearDown(self):
        for p in self.p2:
            p.stop()
        super().tearDown()

    def _detail(self, value, ports, profile, s, phase, cancel_event=None, retries=1, errors=None):
        rec = super()._detail(value, ports, profile, s, phase, cancel_event, retries, errors)
        for r in rec.values():
            for p in r["ports"]:
                p["service"] = "http" if p["port"] == 80 else "ssh"
        return rec

    def test_nuclei_findings_are_stored(self):
        tid = self.add_target(IP)
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei()):
            r = self.scan(tid)
        self.assertEqual(r["status"], "ok", r["message"])
        row = db.one("SELECT source, port FROM vulns WHERE vuln_id='apache-mod-negotiation-listing'")
        self.assertIsNotNone(row, "nuclei finding was not stored by the scan path")
        self.assertEqual((row["source"], row["port"]), ("nuclei", 80))

    def test_skipped_run_is_reported_and_closes_nothing(self):
        tid = self.add_target(IP)
        db.set_settings({"deep_recheck_hours": "0"})   # every scan must reach nuclei: this tests a dying engine, not the skip
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei()):
            self.scan(tid)
        for _ in range(3):   # beyond port_close_misses: a dropped target must never mark the finding fixed
            with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei(SKIP_LOG, lines=())):
                r = self.scan(tid)
            self.assertIn("nuclei gave up on 1 target", r["message"])
        self.assertEqual(db.one("SELECT status FROM vulns WHERE vuln_id='apache-mod-negotiation-listing'")["status"], "open")

    def test_a_partial_run_still_sets_the_deep_baseline(self):
        """Nuclei finishing but skipping one target is a completed pass for the rest of the host: it must be allowed
        to set the fingerprint the next scan skips on. Treating it as a failure meant a host that drops the same
        port every time (scanme :22 under load) re-ran nuclei + crawl + web/TLS on every scan, forever."""
        tid = self.add_target(IP)
        db.set_settings({"deep_recheck_hours": "12"})
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei(SKIP_LOG, lines=())):
            self.scan(tid)
        seen = {}
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei(seen=seen)):
            self.scan(tid)
        self.assertNotIn("nuclei", " ".join(seen.get("cmd", [])), "a partial pass did not count as a baseline")

    def test_incremental_skip_skips_the_engine_and_keeps_the_finding_open(self):
        """An unchanged host inside deep_recheck_hours: nuclei is not invoked at all, its finding stays open, and the
        scan is not called DEGRADED — the skip is the operator's policy, not an engine failing."""
        tid = self.add_target(IP)
        db.set_settings({"deep_recheck_hours": "12"})
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei()):
            r = self.scan(tid)
        self.assertEqual(r["status"], "ok", r["message"])
        seen = {}
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei(seen=seen)):
            r2 = self.scan(tid)
        self.assertNotIn("nuclei", " ".join(seen.get("cmd", [])), "nuclei ran on an unchanged host")
        self.assertNotIn("DEGRADED", r2["message"], r2["message"])
        self.assertIn("slow engines skipped", r2["message"])
        self.assertEqual(db.one("SELECT status FROM vulns WHERE vuln_id='apache-mod-negotiation-listing'")["status"], "open")

    def test_a_new_service_ends_the_skip(self):
        tid = self.add_target(IP)
        db.set_settings({"deep_recheck_hours": "12"})
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei()):
            self.scan(tid)
        self.open_ports = {22, 80, 8080}   # a service the last deep pass never saw
        seen = {}
        with mock.patch.object(scanner, "_run_cancellable", side_effect=_fake_nuclei(seen=seen)):
            r = self.scan(tid)
        self.assertIn("-list", seen.get("cmd", []), "nuclei skipped although the services changed")
        self.assertNotIn("slow engines skipped", r["message"])


class ClaimedPortApiTests(tsp.ApiValidationTests):
    """Host detail and /ports return claimed ports with their state; they are never counted as open."""

    def _seed(self):
        c = db.get_conn()
        c.execute("INSERT INTO hosts(ip, up) VALUES (?, 1)", (IP,))
        for port, state, src in ((22, "open", "nmap"), (31337, "claimed", "internetdb"), (9999, "unverified", "masscan")):
            c.execute("INSERT INTO ports(ip, port, proto, state, source) VALUES (?,?, 'tcp', ?, ?)", (IP, port, state, src))
        c.commit()

    def test_host_detail_lists_claimed_with_state(self):
        self._seed()
        r = self.client.get(f"/api/easm/host/{IP}")
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual({p["port"]: p["state"] for p in d["ports"]}, {22: "open", 31337: "claimed", 9999: "unverified"})
        self.assertEqual(d["port_counts"]["open"], 1)
        self.assertEqual(d["port_counts"]["claimed"], 1)

    def test_ports_state_filter(self):
        self._seed()
        get = lambda q: sorted(r["port"] for r in self.client.get("/api/easm/ports?" + q).json()["rows"])
        self.assertEqual(get(""), [22])                     # default stays open-only
        self.assertEqual(get("state=claimed"), [31337])
        self.assertEqual(get("state=live"), [22, 9999, 31337])
        self.assertEqual(get("state=open|unverified"), [22, 9999])
        self.assertEqual(get(f"state=live&ip={IP}"), [22, 9999, 31337])
        row = self.client.get("/api/easm/ports?state=claimed").json()["rows"][0]
        self.assertEqual(row["state"], "claimed")


# the inherited test methods of the reused base classes are already run by their own module
for _cls in (NucleiScanPathTests, ClaimedPortApiTests):
    for _n in [n for n in dir(_cls) if n.startswith("test_") and n not in _cls.__dict__]:
        setattr(_cls, _n, None)

if __name__ == "__main__":
    unittest.main()
