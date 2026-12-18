"""Scan-pipeline correctness tests: job registry races, closure-after-N-misses, honest evidence, scope guard,
scheduler back-off, API input validation. Standard library + FastAPI's TestClient only; every test runs against a
throw-away SQLite file, never the live database. Run:
    python -m unittest discover -s easm/tests -t .
"""
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from unittest import mock

from app.easm import db, evidence, scanner

_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-test-")
    _ORIG_DB = db.DB_PATH
    _use_fresh_db()


def tearDownModule():
    _close_conn()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close_conn():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _use_fresh_db():
    _close_conn()
    db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
    db._FERNET["checked"] = False
    db.init_db()


class DBTestCase(unittest.TestCase):
    def setUp(self):
        _use_fresh_db()
        self.c = db.get_conn()
        self.s = db.get_settings()
        self.s.update({"alert_new_port": "1", "alert_new_vuln": "1", "alert_new_host": "1",
                       "alert_min_vuln_severity": "low", "port_close_misses": "2"})
        # alerts must never leave the test process
        self._notify = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self._notify.start()

    def tearDown(self):
        self._notify.stop()

    def add_target(self, value="45.33.32.156", **kw):
        cur = self.c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
                             " VALUES (?,?,?,?,?,?,?,?)",
                             (value, db.parse_scope(value)[0], value, kw.get("authorized", 1), kw.get("enabled", 1),
                              kw.get("schedule_minutes", 60), 1024, db.iso()))
        self.c.commit()
        return cur.lastrowid

    def port(self, ip, port, source="nmap", **kw):
        return {"port": port, "proto": kw.get("proto", "tcp"), "service": kw.get("service", "http"),
                "product": "", "version": kw.get("version", ""), "source": source, "tls": kw.get("tls")}

    def apply(self, scan_id, ip, ports=(), vulns=(), web=(), partial=False, first=False, **kw):
        rec = {"ports": [dict(p) for p in ports], "vulns": [dict(v) for v in vulns],
               "web": [dict(w) for w in web], "hostname": kw.pop("hostname", "")}
        return scanner._apply_host(scan_id, ip, rec, self.s, first, partial=partial, target_id=kw.pop("target_id", 1), **kw)

    def state(self, ip, port, proto="tcp"):
        r = db.one("SELECT state, miss_count FROM ports WHERE ip=? AND port=? AND proto=?", (ip, port, proto))
        return r and r["state"]

    def changes(self, kind):
        return db.one("SELECT COUNT(*) n FROM changes WHERE kind=?", (kind,))["n"]


# ------------------------------------------------------------------ evidence
class EvidenceClassTests(DBTestCase):
    def test_discovery_only_is_unverified_and_corroborated_is_active(self):
        self.assertEqual(evidence.classify("masscan"), "unverified")
        self.assertEqual(evidence.classify("masscan+naabu"), "unverified")
        self.assertEqual(evidence.classify("masscan+internetdb"), "active")
        self.assertEqual(evidence.classify("nmap-udp"), "active")
        self.assertEqual(evidence.classify("internetdb+crtsh"), "passive")

    def test_sql_clause_agrees_with_classify(self):
        samples = ["masscan", "masscan+internetdb", "nmap", "nmap-udp", "internetdb", "", "simulated", "naabu+nmap",
                   "crtsh+masscan", "nuclei+internetdb"]
        for i, src in enumerate(samples):
            self.c.execute("INSERT INTO ports(ip, port, proto, source, state) VALUES (?,?,?,?, 'open')", ("10.0.0.1", i + 1, "tcp", src))
        for kind in ("active", "passive", "unverified"):
            sql, prm = evidence.clause("source", kind)
            got = {r["source"] for r in db.rows(f"SELECT source FROM ports WHERE {sql}", prm)}
            want = {s for s in samples if evidence.classify(s) == kind}
            self.assertEqual(got, want, kind)
        counted = {r["source"] for r in db.rows(f"SELECT source FROM ports WHERE {evidence.counted_sql('source')}")}
        self.assertEqual(counted, {s for s in samples if evidence.classify(s) == "active"})

    def test_only_measured_findings_alert(self):
        """A VirusTotal vendor count or a simulated claim is a lead, not a finding we measured: it becomes a change
        row but never pages a human. An active engine's finding is the only one that raises an alert."""
        def alert(ip):
            return db.one("SELECT title FROM alerts WHERE kind='new_vuln' AND ip=? ORDER BY id DESC LIMIT 1", (ip,))

        def claim(vid, source, port=0):
            return {"port": port, "vuln_id": vid, "name": vid, "severity": "high", "cvss": 7, "source": source}

        self.apply(1, "203.0.113.9", [], [claim("CVE-2020-1111", "virustotal")])
        self.assertIsNone(alert("203.0.113.9"))
        self.assertEqual(self.changes("new_vuln"), 1)   # still visible in the deviation feed
        self.apply(2, "203.0.113.10", [], [claim("CVE-2020-2222", "simulated")])
        self.assertIsNone(alert("203.0.113.10"))
        ip = "203.0.113.11"
        self.apply(3, ip, [self.port(ip, 80)], [claim("CVE-2020-3333", "nuclei", 80)])
        self.assertIn("CVE-2020-3333", alert(ip)["title"])


# ------------------------------------------------------------------ scope parsing
class ScopeParsingTests(unittest.TestCase):
    def test_reversed_range_rejected(self):
        self.assertIsNone(db.parse_scope("10.0.0.9-10.0.0.1")[0])
        self.assertEqual(db.parse_scope("10.0.0.1-9")[2], 9)

    def test_hostname_cannot_start_with_dash(self):
        for bad in ("-iL.com", "-oX.example.com", "a..b.com", "x-.com"):
            self.assertIsNone(db.parse_scope(bad)[0], bad)
        self.assertEqual(db.parse_scope("scanme.nmap.org")[0], "host")


# ------------------------------------------------------------------ job registry / concurrency
class JobRegistryTests(DBTestCase):
    def setUp(self):
        super().setUp()
        self.release = threading.Event()
        self._w = mock.patch.object(scanner, "_worker", side_effect=self._blocking_worker)
        self._w.start()
        with scanner._JOBS_LOCK:
            scanner.JOBS.clear()

    def tearDown(self):
        self.release.set()
        for _ in range(100):
            if not scanner.any_running():
                break
            time.sleep(0.02)
        self._w.stop()
        super().tearDown()

    def _blocking_worker(self, job, *a):
        job["target_id"] = 999   # the real worker overwrites target_id with the seed it is on
        self.release.wait(5)
        job.update(running=False)

    def test_same_target_never_runs_twice_even_when_racing(self):
        tid = self.add_target()
        results = []
        barrier = threading.Barrier(8)

        def go():
            barrier.wait()
            results.append(scanner.run_scan(tid))
        ths = [threading.Thread(target=go) for _ in range(8)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        self.assertEqual(sum(1 for r in results if r is not None), 1)

    def test_all_seeds_job_conflicts_with_per_seed_job(self):
        tid = self.add_target()
        self.assertIsNotNone(scanner.run_scan(None))
        self.assertIsNone(scanner.run_scan(tid))   # scope_target_id (None) is used, not the mutated target_id
        self.assertIn("already being scanned", scanner.refusal_reason(tid))

    def test_capacity_cap(self):
        db.set_settings({"max_concurrent_scans": "2"})
        ids = [self.add_target(f"45.33.32.{i}") for i in (1, 2, 3)]
        self.assertIsNotNone(scanner.run_scan(ids[0]))
        self.assertIsNotNone(scanner.run_scan(ids[1]))
        self.assertIsNone(scanner.run_scan(ids[2]))
        self.assertIn("queue is full", scanner.refusal_reason(ids[2]))

    def test_job_released_when_worker_crashes_before_its_try(self):
        self._w.stop()
        with mock.patch.object(scanner, "_worker", side_effect=RuntimeError("db locked")):
            jid = scanner.run_scan(self.add_target())
            for _ in range(100):
                if not scanner.JOBS[jid]["running"]:
                    break
                time.sleep(0.01)
            self.assertFalse(scanner.JOBS[jid]["running"])
        self._w.start()

    def test_snapshot_is_safe_while_registry_changes(self):
        stop = threading.Event()

        def churn():
            while not stop.is_set():
                with scanner._JOBS_LOCK:
                    scanner._new_job("x", "full")
                    for k in list(scanner.JOBS)[:-5]:
                        scanner.JOBS[k]["running"] = False
        th = threading.Thread(target=churn)
        th.start()
        try:
            for _ in range(2000):
                scanner.any_running()
                scanner.jobs_snapshot()
        finally:
            stop.set()
            th.join()
            with scanner._JOBS_LOCK:
                for j in scanner.JOBS.values():
                    j["running"] = False


# ------------------------------------------------------------------ diff / closure logic
class ApplyHostTests(DBTestCase):
    IP = "45.33.32.156"

    def test_port_closes_only_after_n_consecutive_misses(self):
        self.apply(1, self.IP, [self.port(self.IP, 80), self.port(self.IP, 22, service="ssh")], first=True)
        self.apply(2, self.IP, [self.port(self.IP, 80)])
        self.assertEqual(self.state(self.IP, 22), "open")          # one miss: still open
        self.apply(3, self.IP, [self.port(self.IP, 80), self.port(self.IP, 22, service="ssh")])
        self.apply(4, self.IP, [self.port(self.IP, 80)])
        self.assertEqual(self.state(self.IP, 22), "open")          # the re-sighting reset the counter
        self.apply(5, self.IP, [self.port(self.IP, 80)])
        self.assertEqual(self.state(self.IP, 22), "closed")        # two consecutive misses: closed
        self.assertEqual(self.changes("closed_port"), 1)

    def test_failed_verification_never_closes(self):
        self.apply(1, self.IP, [self.port(self.IP, 22)], first=True)
        for sid in (2, 3, 4):
            self.apply(sid, self.IP, [self.port(self.IP, 80)], close_ports=False)
        self.assertEqual(self.state(self.IP, 22), "open")

    def test_partial_apply_never_closes(self):
        self.apply(1, self.IP, [self.port(self.IP, 22)], first=True)
        for sid in (2, 3, 4):
            self.apply(sid, self.IP, [self.port(self.IP, 80)], partial=True)
        self.assertEqual(self.state(self.IP, 22), "open")

    def test_unverified_port_raises_nothing_and_confirmation_raises_once(self):
        self.apply(1, self.IP, [self.port(self.IP, 80)], first=True)
        self.apply(2, self.IP, [self.port(self.IP, 8080, source="masscan")], partial=True)
        self.assertEqual(self.state(self.IP, 8080), "unverified")
        self.assertEqual(self.changes("new_port"), 0)
        self.apply(2, self.IP, [self.port(self.IP, 8080, source="nmap")], partial=True)
        self.apply(2, self.IP, [self.port(self.IP, 80), self.port(self.IP, 8080, source="nmap")])
        self.assertEqual(self.state(self.IP, 8080), "open")
        self.assertEqual(self.changes("new_port"), 1)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM alerts WHERE kind='new_port'")["n"], 1)

    def test_udp_port_not_closed_without_udp_probe(self):
        self.apply(1, self.IP, [self.port(self.IP, 161, proto="udp", source="nmap-udp")], first=True)
        for sid in (2, 3):
            self.apply(sid, self.IP, [self.port(self.IP, 80)], udp_probed=False)
        self.assertEqual(self.state(self.IP, 161, "udp"), "open")
        for sid in (4, 5):
            self.apply(sid, self.IP, [self.port(self.IP, 80)], udp_probed=True)
        self.assertEqual(self.state(self.IP, 161, "udp"), "closed")

    def _vuln(self, vid="CVE-2021-41773", port=80, source="nuclei", sev="high"):
        return {"port": port, "vuln_id": vid, "name": "x", "severity": sev, "cvss": 7, "source": source}

    def test_vuln_fixed_after_n_misses_only_when_engine_ran(self):
        ran = {"nmap", "nuclei"}
        self.apply(1, self.IP, [self.port(self.IP, 80)], [self._vuln()], first=True, ran_engines=ran)
        self.apply(2, self.IP, [self.port(self.IP, 80)], ran_engines={"nmap"})       # nuclei did not run
        self.apply(3, self.IP, [self.port(self.IP, 80)], ran_engines={"nmap"})
        st = lambda: db.one("SELECT status FROM vulns WHERE vuln_id='CVE-2021-41773'")["status"]
        self.assertEqual(st(), "open")
        self.apply(4, self.IP, [self.port(self.IP, 80)], ran_engines=ran, failed_engines={"nuclei"})  # nuclei timed out
        self.apply(5, self.IP, [self.port(self.IP, 80)], ran_engines=ran, failed_engines={"nuclei"})
        self.assertEqual(st(), "open")
        self.apply(6, self.IP, [self.port(self.IP, 80)], ran_engines=ran)
        self.assertEqual(st(), "open")
        self.apply(7, self.IP, [self.port(self.IP, 80)], ran_engines=ran)
        self.assertEqual(st(), "fixed")

    def test_a_target_nuclei_gave_up_on_is_never_called_fixed(self):
        # a finished nuclei run that skipped :22 under load still measured :80, so closure is per port, not per host
        ran = {"nmap", "nuclei"}
        self.apply(1, self.IP, [self.port(self.IP, 80), self.port(self.IP, 22, service="ssh")],
                   [self._vuln(), self._vuln(vid="CVE-2017-16074", port=22)], first=True, ran_engines=ran)
        st = lambda vid: db.one("SELECT status FROM vulns WHERE vuln_id=?", (vid,))["status"]
        for sid in (2, 3):
            self.apply(sid, self.IP, [self.port(self.IP, 80), self.port(self.IP, 22, service="ssh")],
                       ran_engines=ran, nuclei_skipped={22})
        self.assertEqual(st("CVE-2021-41773"), "fixed")
        self.assertEqual(st("CVE-2017-16074"), "open")

    def test_accepted_finding_is_not_reopened_or_auto_fixed(self):
        self.apply(1, self.IP, [self.port(self.IP, 80)], [self._vuln()], first=True)
        self.c.execute("UPDATE vulns SET status='accepted'")
        self.apply(2, self.IP, [self.port(self.IP, 80)], [self._vuln()])
        self.assertEqual(db.one("SELECT status FROM vulns")["status"], "accepted")
        for sid in (3, 4, 5):
            self.apply(sid, self.IP, [self.port(self.IP, 80)], ran_engines={"nuclei", "nmap"})
        self.assertEqual(db.one("SELECT status FROM vulns")["status"], "accepted")

    def test_accepted_status_survives_restart(self):
        self.apply(1, self.IP, [self.port(self.IP, 80)], [self._vuln()], first=True)
        self.c.execute("UPDATE vulns SET status='accepted'")
        self.c.commit()
        db.init_db()
        self.assertEqual(db.one("SELECT status FROM vulns")["status"], "accepted")

    def test_fixed_finding_coming_back_is_a_change(self):
        self.apply(1, self.IP, [self.port(self.IP, 80)], [self._vuln()], first=True)
        self.c.execute("UPDATE vulns SET status='fixed'")
        self.apply(2, self.IP, [self.port(self.IP, 80)], [self._vuln()])
        self.assertEqual(db.one("SELECT status FROM vulns")["status"], "open")
        self.assertEqual(self.changes("vuln_reopened"), 1)

    def test_cve_ids_dedupe_across_engines_and_ports(self):
        self.apply(1, self.IP, [self.port(self.IP, 80, source="internetdb")],
                   [self._vuln(port=0, source="internetdb")], first=True)
        self.apply(2, self.IP, [self.port(self.IP, 80)], [self._vuln(vid="cve-2021-41773", source="nuclei")], partial=True)
        rows = db.rows("SELECT vuln_id, port, source FROM vulns")
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0]["vuln_id"], "CVE-2021-41773")
        self.assertEqual(rows[0]["port"], 80)
        self.assertEqual(set(evidence.tokens(rows[0]["source"])), {"internetdb", "nuclei"})

    def test_telecom_finding_not_duplicated_across_progressive_applies(self):
        rec = {"ports": [self.port(self.IP, 3868, service="diameter")], "vulns": [], "web": []}
        for _ in range(3):
            scanner._apply_host(1, self.IP, rec, self.s, True, partial=True, target_id=1)
        self.assertEqual(sum(1 for v in rec["vulns"] if v["vuln_id"].startswith("telco-exposure")), 1)

    def test_cert_expiry_is_a_change_not_an_alert(self):
        """Certificate expiry is context, not one of the three deviations that page a human (new port, measured
        vulnerability, host offline). It appears once in the change feed and never on partial applies."""
        p = self.port(self.IP, 443, service="https", tls={"days_left": 5})
        self.apply(1, self.IP, [self.port(self.IP, 80)], first=True)
        self.apply(2, self.IP, [p], partial=True)
        self.apply(2, self.IP, [p])
        self.apply(3, self.IP, [p])
        self.assertEqual(db.one("SELECT COUNT(*) n FROM alerts WHERE kind='cert_expiring'")["n"], 0)
        self.assertEqual(self.changes("cert_expiring"), 1)

    def test_hostname_not_blanked_and_passive_does_not_revive_host(self):
        self.apply(1, self.IP, [self.port(self.IP, 80)], first=True, hostname="scanme.nmap.org")
        self.apply(2, self.IP, [self.port(self.IP, 80)])
        self.assertEqual(db.one("SELECT hostname FROM hosts")["hostname"], "scanme.nmap.org")
        self.c.execute("UPDATE hosts SET up=0, miss_count=2")
        self.apply(3, self.IP, [self.port(self.IP, 80, source="internetdb")], partial=True)
        h = db.one("SELECT up, miss_count FROM hosts")
        self.assertEqual((h["up"], h["miss_count"]), (0, 2))
        self.apply(4, self.IP, [self.port(self.IP, 80, source="nmap")], partial=True)
        self.assertEqual(db.one("SELECT up FROM hosts")["up"], 1)

    def test_open_ports_counts_confirmed_only(self):
        self.apply(1, self.IP, [self.port(self.IP, 80), self.port(self.IP, 9999, source="masscan")], first=True)
        self.assertEqual(db.one("SELECT open_ports FROM hosts")["open_ports"], 1)

    def test_lean_web_record_does_not_blank_measured_detail(self):
        # measured on 45.33.32.156: BBOT returned a web row with no title / server / tech and the upsert wrote the
        # blanks over what httpx and whatweb had measured two minutes earlier
        rich = {"port": 80, "scheme": "http", "status": 200, "title": "Go ahead and ScanMe!", "server": "Apache/2.4.7",
                "tech": ["Apache HTTP Server:2.4.7"], "headers": {"server": "Apache/2.4.7"}, "missing_headers": ["HSTS"],
                "tls_grade": "A+", "cdn": "", "waf": "", "source": "httpx+whatweb"}
        lean = {"port": 80, "scheme": "http", "status": None, "title": "", "server": "", "tech": [],
                "cdn": "", "waf": "", "source": "bbot_active"}
        self.apply(1, self.IP, web=[rich])
        self.apply(2, self.IP, web=[lean])
        w = db.one("SELECT title, server, tech, status, tls_grade, source FROM web WHERE ip=? AND port=80", (self.IP,))
        self.assertEqual((w["title"], w["server"], w["status"], w["tls_grade"]),
                         ("Go ahead and ScanMe!", "Apache/2.4.7", 200, "A+"))
        self.assertEqual(json.loads(w["tech"]), ["Apache HTTP Server:2.4.7"])
        self.assertIn("bbot_active", w["source"])      # the engine that also looked is still recorded


class WebFingerprintClosureTests(DBTestCase):
    """`web` is a table of live measurements, not of history: a page that stopped answering must leave the counts."""

    IP = "45.33.32.156"
    PROBED = {"nmap", "httpx"}

    def _web(self, port=80, status=200, source="httpx"):
        return {"port": port, "scheme": "http", "status": status, "title": "Go ahead and ScanMe!",
                "server": "Apache/2.4.7", "tech": [], "headers": {}, "missing_headers": [],
                "tls_grade": None, "cdn": "", "waf": "", "source": source}

    def row(self, port=80):
        return db.one("SELECT miss_count FROM web WHERE ip=? AND port=?", (self.IP, port))

    def test_a_page_that_stops_answering_stops_counting(self):
        self.apply(1, self.IP, [self.port(self.IP, 80)], web=[self._web()], first=True)
        self.apply(2, self.IP, [self.port(self.IP, 80)], ran_engines=self.PROBED)
        self.assertEqual(self.row()["miss_count"], 1)          # one lost request is not a closed site
        self.apply(3, self.IP, [self.port(self.IP, 80)], ran_engines=self.PROBED)
        self.assertIsNone(self.row())                          # two authoritative silences: it is gone

    def test_answering_again_resets_the_age(self):
        self.apply(1, self.IP, [self.port(self.IP, 80)], web=[self._web()], first=True)
        self.apply(2, self.IP, [self.port(self.IP, 80)], ran_engines=self.PROBED)
        self.apply(3, self.IP, [self.port(self.IP, 80)], web=[self._web()], ran_engines=self.PROBED)
        self.assertEqual(self.row()["miss_count"], 0)
        self.apply(4, self.IP, [self.port(self.IP, 80)], ran_engines=self.PROBED)
        self.apply(5, self.IP, [self.port(self.IP, 80)], ran_engines=self.PROBED)
        self.assertIsNone(self.row())

    def test_silence_from_a_scan_that_never_asked_keeps_the_page(self):
        # the deep-pass skip records httpx as not-answered, and a fast-only scan never ran it at all
        self.apply(1, self.IP, [self.port(self.IP, 80)], web=[self._web()], first=True)
        for sid in (2, 3, 4):
            self.apply(sid, self.IP, [self.port(self.IP, 80)], ran_engines={"nmap"})
        self.apply(5, self.IP, [self.port(self.IP, 80)], ran_engines=self.PROBED, failed_engines={"httpx"})
        self.assertEqual(self.row()["miss_count"], 0)

    def test_a_closed_port_takes_its_page_with_it(self):
        self.apply(1, self.IP, [self.port(self.IP, 80), self.port(self.IP, 22, service="ssh")],
                   web=[self._web()], first=True)
        self.apply(2, self.IP, [self.port(self.IP, 22, service="ssh")], ran_engines=self.PROBED)
        self.assertIsNotNone(self.row())
        self.apply(3, self.IP, [self.port(self.IP, 22, service="ssh")], ran_engines=self.PROBED)
        self.assertEqual(self.state(self.IP, 80), "closed")
        self.assertIsNone(self.row())

    def test_a_url_nobody_answered_is_not_stored_as_a_web_service(self):
        self.apply(1, self.IP, [self.port(self.IP, 80)], web=[self._web(status=None)], first=True)
        self.assertIsNone(self.row())


# ------------------------------------------------------------------ parsers / scope guard helpers
class ParserTests(unittest.TestCase):
    def test_nmap_timedout_host_is_flagged(self):
        xml = ('<nmaprun><host timedout="true"><status state="up"/><address addr="45.33.32.156" addrtype="ipv4"/>'
               '<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>')
        out = scanner._parse_nmap(xml)
        self.assertTrue(out["45.33.32.156"]["timedout"])
        self.assertTrue(scanner._nmap_xml_complete(xml))
        self.assertFalse(scanner._nmap_xml_complete(xml[:-12]))
        self.assertFalse(scanner._nmap_xml_complete(""))

    def test_nmap_detail_reports_failed_run(self):
        errs = []
        fake = mock.Mock(stdout="<nmaprun><host>", stderr="boom", returncode=1)
        with mock.patch.object(scanner, "_run_cancellable", return_value=fake):
            scanner._nmap_detail("45.33.32.156", {22}, "standard", {"os_detect_enabled": "0"}, lambda m: None, errors=errs)
        self.assertEqual(errs, ["45.33.32.156"])

    def test_nuclei_safety_tags_and_cve_normalisation(self):
        for tag in ("dos", "fuzz", "intrusive", "default-login", "brute"):
            self.assertIn(tag, scanner.NUCLEI_EXCLUDE_TAGS.split(","))
        line = json.dumps({"template-id": "cve-2021-41773", "matched-at": "http://1.2.3.4:80/x",
                           "info": {"name": "Apache traversal", "severity": "high", "classification": {"cvss-score": 7.5}}})
        line2 = json.dumps({"template-id": "apache-rce", "matched-at": "1.2.3.4:443",
                            "info": {"severity": "critical", "classification": {"cve-id": ["CVE-2021-42013"]}}})
        out = scanner._parse_nuclei_jsonl(line + "\nnot json\n" + line2)
        self.assertEqual([v["vuln_id"] for v in out], ["CVE-2021-41773", "CVE-2021-42013"])
        self.assertEqual([v["port"] for v in out], [80, 443])

    def test_nuclei_reports_timeout_not_zero_findings(self):
        st = {}
        with mock.patch.object(scanner, "have", return_value=True), \
             mock.patch.object(scanner.sources, "nuclei_templates", return_value=True), \
             mock.patch.object(scanner, "_run_cancellable", side_effect=scanner.subprocess.TimeoutExpired("nuclei", 300)):
            out = scanner._run_nuclei("45.33.32.156", [{"port": 80, "service": "http"}], lambda m: None, status=st)
        self.assertEqual(out, [])
        self.assertEqual(st["status"], "timeout")

    def test_crawled_urls_limited_to_scanned_host(self):
        urls = ["http://45.33.32.156:80/a", "https://evil.example.com/x", "http://169.254.169.254/latest",
                "http://45.33.32.156/b", "45.33.32.156:22"]
        self.assertEqual(scanner._same_host_urls("45.33.32.156", urls),
                         ["http://45.33.32.156:80/a", "http://45.33.32.156/b", "45.33.32.156:22"])

    def test_cdncheck_parse(self):
        txt = "104.16.1.1 [cdn] [cloudflare]\n52.1.1.1 [cloud] [aws]\n1.1.1.1 [waf] [akamai]\n"
        self.assertEqual(scanner.parse_cdncheck(txt), {"104.16.1.1": "cloudflare", "1.1.1.1": "akamai"})
        coloured = "104.16.0.1 \x1b[33m[waf]\x1b[0m \x1b[93m[cloudflare]\x1b[0m\n"
        self.assertEqual(scanner.parse_cdncheck(coloured), {"104.16.0.1": "cloudflare"})


class ExclusionTests(unittest.TestCase):
    def test_settings_and_attribution(self):
        ex = scanner.Exclusions({"scan_exclusions": "10.0.0.0/24, 192.168.1.5 172.16.0.1-172.16.0.9"},
                                attributed=["45.33.32.157"])
        for ip in ("10.0.0.7", "192.168.1.5", "172.16.0.4", "45.33.32.157"):
            self.assertTrue(ex.excluded(ip), ip)
        for ip in ("10.0.1.1", "45.33.32.156", "172.16.0.10"):
            self.assertFalse(ex.excluded(ip), ip)
        self.assertEqual(ex.filter(["10.0.0.1", "45.33.32.156"]), ["45.33.32.156"])
        self.assertNotIn("-", ex.tool_list(ranges=False))
        self.assertIn("172.16.0.1-172.16.0.9", ex.tool_list())

    def test_discovery_passes_exclude_to_masscan_and_drops_results(self):
        ex = scanner.Exclusions({"scan_exclusions": "45.33.32.157"}, attributed=[])
        seen = {}

        def fake_run(cmd, timeout, cancel_event=None, **kw):
            seen["cmd"] = cmd
            return mock.Mock(stdout="open tcp 22 45.33.32.156 0\nopen tcp 80 45.33.32.157 0\n", stderr="", returncode=0)
        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "masscan"), \
             mock.patch.object(scanner, "_run_cancellable", side_effect=fake_run):
            found, _ = scanner._fast_discover("45.33.32.156/31", "standard",
                                              {"tcp_discovery_engine": "masscan", "discovery_shard_ips": "0"},
                                              lambda m: None, ports=[22, 80], exclude=ex)
        self.assertIn("--exclude", seen["cmd"])
        self.assertEqual(set(found), {"45.33.32.156"})

    def test_masscan_only_pipeline_still_resolves_host_names(self):
        """masscan drops every host name, so a masscan-only setting would sweep nothing for a domain seed and the
        scan finished with 0 ports / 0 hosts. A resolver lane must be added for the names."""
        seen = []

        def fake_run(cmd, timeout, cancel_event=None, **kw):
            seen.append(cmd[0])
            if cmd[0] == "naabu":
                return mock.Mock(stdout="45.33.32.156:22\n", stderr="", returncode=0)
            return mock.Mock(stdout="", stderr="", returncode=0)
        with mock.patch.object(scanner, "have", side_effect=lambda t: t in ("masscan", "naabu")), \
             mock.patch.object(scanner, "_run_cancellable", side_effect=fake_run):
            found, src = scanner._fast_discover("scanme.nmap.org", "standard",
                                                 {"tcp_discovery_engine": "masscan", "discovery_shard_ips": "0"},
                                                 lambda m: None, ports=[22])
        self.assertIn("naabu", seen)
        self.assertIn("naabu", src)
        self.assertEqual(found, {"45.33.32.156": {22: {"naabu"}}})

    def test_discovery_failure_is_reported_not_silent(self):
        errs = []
        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "masscan"), \
             mock.patch.object(scanner, "_run_cancellable",
                               return_value=mock.Mock(stdout="", stderr="FAIL: permission denied", returncode=1)), \
             mock.patch.object(scanner.time, "sleep"):
            found, _ = scanner._fast_discover("45.33.32.156", "standard", {"tcp_discovery_engine": "masscan"},
                                              lambda m: None, ports=[22], errors=errs)
        self.assertEqual(found, {})
        self.assertTrue(errs and "masscan" in errs[0])

    def test_half_finished_sweep_keeps_partial_output_but_fails_the_lane(self):
        """A lane cut off mid-sweep prints the ports it reached and is silent about the rest. Keep that partial
        output, but record the failure so the caller marks the sweep non-authoritative and never closes findings
        from the ports the lane did not reach."""
        errs = []
        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "masscan"), \
             mock.patch.object(scanner, "_run_cancellable",
                               return_value=mock.Mock(stdout="open tcp 22 45.33.32.156 0\n", stderr="Killed", returncode=137)), \
             mock.patch.object(scanner.time, "sleep"):
            found, _ = scanner._fast_discover("45.33.32.156", "standard", {"tcp_discovery_engine": "masscan"},
                                              lambda m: None, ports=[22], errors=errs)
        self.assertEqual(found, {"45.33.32.156": {22: {"masscan"}}})
        self.assertTrue(errs and "rc=137" in errs[0])

    def test_discovery_cancel_is_not_swallowed(self):
        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "masscan"), \
             mock.patch.object(scanner, "_run_cancellable", side_effect=scanner.ScanCancelled("x")):
            with self.assertRaises(scanner.ScanCancelled):
                scanner._fast_discover("45.33.32.156", "standard", {"tcp_discovery_engine": "masscan"},
                                       lambda m: None, ports=[22])


# ------------------------------------------------------------------ scheduler
class SchedulerTests(DBTestCase):
    def test_failed_attempt_backs_off_for_the_interval(self):
        tid = self.add_target(schedule_minutes=60)
        self.assertEqual([t["id"] for t in scanner.due_targets()], [tid])     # never scanned → due
        # a scan that errored before stamping last_scan_at still counts as an attempt
        self.c.execute("INSERT INTO scans(target_id, status, started_at, trigger) VALUES (?, 'error', ?, 'scheduled')",
                       (tid, db.iso(db.now() - timedelta(minutes=5))))
        self.c.commit()
        self.assertEqual(scanner.due_targets(), [])
        self.assertEqual([t["id"] for t in scanner.due_targets(db.now() + timedelta(minutes=61))], [tid])

    def test_disabled_and_unscheduled_targets_never_due(self):
        self.add_target("45.33.32.1", enabled=0)
        self.add_target("45.33.32.2", schedule_minutes=0)
        self.assertEqual(scanner.due_targets(), [])

    def test_busy_target_does_not_stop_the_pass(self):
        a = self.add_target("45.33.32.1")
        b = self.add_target("45.33.32.2")
        calls = []

        def fake_run(tid, **kw):
            calls.append(tid)
            return None if tid == a else 42
        with mock.patch.object(scanner, "run_scan", side_effect=fake_run), \
             mock.patch.object(scanner, "jobs_snapshot", return_value=[]):
            started = scanner.scheduler_tick()
        self.assertEqual(calls, [a, b])
        self.assertEqual(started, [42])

    def test_scheduler_starts_once(self):
        with mock.patch.object(scanner.threading, "Thread") as th:
            scanner._SCHED["started"] = False
            scanner.start_scheduler()
            scanner.start_scheduler()
            self.assertEqual(th.call_count, 1)
        scanner._SCHED["started"] = False


# ------------------------------------------------------------------ API validation
class ApiValidationTests(DBTestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from app.easm import server
        cls.server = server
        # every /api/ call now needs a session or the automation bearer token (which acts as admin)
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "pipeline-test-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer pipeline-test-token"})   # no `with`: startup (scheduler) is not run

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def test_settings_rejects_bad_numbers_and_keeps_good_ones(self):
        r = self.client.put("/api/easm/settings", json={"rate_limit": "abc"})
        self.assertEqual(r.status_code, 400)
        r = self.client.put("/api/easm/settings", json={"max_concurrent_scans": "999"})
        self.assertEqual(r.status_code, 400)
        r = self.client.put("/api/easm/settings", json={"scan_exclusions": "10.0.0.0/8, -oX"})
        self.assertEqual(r.status_code, 400)
        r = self.client.put("/api/easm/settings", json={"rate_limit": "2000", "nmap_enabled": "true",
                                                       "scan_exclusions": "10.0.0.0/8 192.168.0.1"})
        self.assertEqual(r.status_code, 200, r.text)
        s = db.get_settings()
        self.assertEqual((s["rate_limit"], s["nmap_enabled"], s["scan_exclusions"]), ("2000", "1", "10.0.0.0/8,192.168.0.1"))

    def test_settings_bad_field_is_atomic(self):
        before = db.get_settings()["rate_limit"]
        r = self.client.put("/api/easm/settings", json={"rate_limit": "3000", "fast_rate": "-5"})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(db.get_settings()["rate_limit"], before)

    def test_target_validation(self):
        r = self.client.post("/api/easm/targets", json={"value": "45.33.32.156", "schedule_minutes": "abc", "autoscan": False})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/easm/targets", json={"value": "10.0.0.9-10.0.0.1", "autoscan": False})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/easm/targets", json={"value": "45.33.32.156", "autoscan": False, "owner": "x" * 500})
        self.assertEqual(r.status_code, 200, r.text)
        tid = r.json()["id"]
        self.assertEqual(len(db.one("SELECT owner FROM targets WHERE id=?", (tid,))["owner"]), 120)
        self.assertEqual(self.client.put(f"/api/easm/targets/{tid}", json={"max_ips": -5}).status_code, 400)
        self.assertEqual(self.client.put(f"/api/easm/targets/{tid}", json={"enabled": "maybe"}).status_code, 400)
        self.assertEqual(self.client.put(f"/api/easm/targets/{tid}", json={"enabled": False}).status_code, 200)
        self.assertEqual(db.one("SELECT enabled FROM targets WHERE id=?", (tid,))["enabled"], 0)
        self.assertEqual(self.client.put("/api/easm/targets/99999", json={"label": "x"}).status_code, 404)
        # a disabled seed cannot be scanned; a junk target id is a 400, not a 500
        self.assertEqual(self.client.post("/api/easm/scan", json={"target_id": tid}).status_code, 400)
        self.assertEqual(self.client.post("/api/easm/scan", json={"target_id": "abc"}).status_code, 400)
        self.assertEqual(self.client.post("/api/easm/scan", json={"ips": "1.2.3.4"}).status_code, 400)

    def test_an_on_demand_deep_scan_is_refused_before_it_wastes_a_run(self):
        """Asking for `mode: nessus` used to start a job whose deep phase then did nothing, because the API only
        checked the switch and the URL while the run also needs credentials. Both now ask one question."""
        tid = self.client.post("/api/easm/targets", json={"value": "45.33.32.156", "autoscan": False}).json()["id"]
        r = self.client.post("/api/easm/scan", json={"target_id": tid, "mode": "nessus"})
        self.assertEqual((r.status_code, r.json()["detail"].startswith("Nessus is turned off")), (400, True))
        db.set_settings({"nessus_enabled": "1", "nessus_url": ""})
        r = self.client.post("/api/easm/scan", json={"target_id": tid, "mode": "nessus"})
        self.assertEqual((r.status_code, r.json()["detail"].startswith("Nessus has no URL")), (400, True))
        db.set_settings({"nessus_url": "https://nessus:8834"})
        r = self.client.post("/api/easm/scan", json={"target_id": tid, "mode": "nessus"})
        self.assertEqual((r.status_code, "credentials" in r.json()["detail"]), (400, True))
        db.set_settings({"nessus_user": "scanner", "nessus_pass": "secret"})
        with mock.patch.object(scanner, "run_scan", return_value=7) as run:
            r = self.client.post("/api/easm/scan", json={"target_id": tid, "mode": "nessus"})
        self.assertEqual((r.status_code, r.json().get("job_id")), (200, 7))
        self.assertEqual(run.call_args.kwargs["mode"], "nessus")

    def test_vuln_and_alert_status_validation(self):
        self.c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status) VALUES ('1.2.3.4', 80, 'x', 'x', 'high', 'nmap', 'open')")
        self.c.execute("INSERT INTO alerts(at, kind, severity, ip, title, status) VALUES (?, 'new_port', 'high', '1.2.3.4', 't', 'open')", (db.iso(),))
        self.c.commit()
        vid = db.one("SELECT id FROM vulns")["id"]
        aid = db.one("SELECT id FROM alerts")["id"]
        for st in ("accepted", "in-progress", "fixed", "open"):
            r = self.client.put(f"/api/easm/vulns/{vid}", json={"status": st})
            self.assertEqual(r.status_code, 200, st)
            self.assertEqual(db.one("SELECT status FROM vulns")["status"], st)
        self.assertEqual(self.client.put(f"/api/easm/vulns/{vid}", json={"status": "bogus"}).status_code, 400)
        self.assertEqual(self.client.put("/api/easm/vulns/99999", json={"status": "open"}).status_code, 404)
        self.assertEqual(self.client.put(f"/api/easm/alerts/{aid}", json={"status": "ack"}).status_code, 200)
        self.assertEqual(self.client.put(f"/api/easm/alerts/{aid}", json={"status": "closed"}).status_code, 400)  # remark required
        self.assertEqual(self.client.put(f"/api/easm/alerts/{aid}", json={"status": "closed", "remark": "fp"}).status_code, 200)
        self.assertEqual(self.client.put(f"/api/easm/alerts/{aid}", json={"status": "nope"}).status_code, 400)

    def test_artifact_paths_confined_to_data_dir(self):
        secret = os.path.join(os.path.dirname(db.DB_PATH), "secret.key")
        self.c.execute("INSERT INTO page_shots(url, html_path) VALUES ('http://x/', ?)", (secret,))
        self.c.execute("INSERT INTO page_shots(url, html_path) VALUES ('http://y/', ?)",
                       (os.path.join(os.path.dirname(db.DB_PATH), "mirror", "..", "secret.key"),))
        self.c.execute("INSERT INTO web(ip, port, snapshot_path) VALUES ('1.2.3.4', 80, '/etc/passwd')")
        self.c.commit()
        self.assertEqual(self.client.get("/api/easm/page-html", params={"url": "http://x/"}).status_code, 404)
        self.assertEqual(self.client.get("/api/easm/page-html", params={"url": "http://y/"}).status_code, 404)
        self.assertEqual(self.client.get("/api/easm/web/snapshot", params={"ip": "1.2.3.4", "port": 80}).status_code, 404)

    def test_paging_junk_and_cap(self):
        r = self.client.get("/api/easm/hosts", params={"size": "abc", "page": "-3"})
        self.assertEqual(r.status_code, 200)
        r = self.client.get("/api/easm/hosts", params={"size": "5000"})
        self.assertEqual(r.json()["size"], 5000)
        self.assertIn("total", r.json())

    def test_host_watchlist_and_asset_aggregates(self):
        self.c.execute("""INSERT INTO hosts(ip, ip_num, target_id, up, risk, first_seen, last_seen)
                          VALUES ('10.1.2.3', ?, 1, 1, 90, ?, ?)""",
                       (int(__import__("ipaddress").ip_address("10.1.2.3")), db.iso(), db.iso()))
        self.c.execute("""INSERT INTO ports(ip, port, proto, service, state, risk, first_seen, last_seen)
                          VALUES ('10.1.2.3', 3389, 'tcp', 'rdp', 'open', 90, ?, ?)""", (db.iso(), db.iso()))
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, last_seen)
                          VALUES ('10.1.2.3', 3389, 'CVE-1', 'bad', 'critical', 'nmap', 'open', ?)""", (db.iso(),))
        self.c.commit()
        r = self.client.get("/api/easm/hosts", params={"ip": "10.1.2.3"})
        self.assertEqual(r.status_code, 200, r.text)
        row = r.json()["rows"][0]
        self.assertEqual((row["vulns"], row["vulns_critical"], row["critical_ports"], row["new_ports_7d"]), (1, 1, 1, 1))
        self.assertEqual(self.client.get("/api/easm/hosts", params={"watched": "1"}).json()["total"], 0)
        r = self.client.put("/api/easm/hosts/10.1.2.3/watch", json={"watched": True})
        self.assertEqual((r.status_code, r.json()["watched"]), (200, True))
        self.assertEqual(self.client.get("/api/easm/hosts", params={"watched": "1"}).json()["total"], 1)
        self.assertEqual(self.client.get("/api/easm/hosts", params={"critical": "1"}).json()["total"], 1)
        self.assertEqual(self.client.put("/api/easm/hosts/10.9.9.9/watch", json={"watched": True}).status_code, 404)

    def test_scan_artifacts_are_recorded_and_filterable(self):
        self.c.execute("""INSERT INTO scans(target_id,scope,kind,profile,status,started_at,finished_at)
                          VALUES (1,'10.0.0.0/24','full','standard','ok',?,?)""", (db.iso(), db.iso()))
        sid = self.c.execute("SELECT last_insert_rowid()").fetchone()[0]
        self.c.execute("""INSERT INTO scan_artifacts(scan_id,job_id,target_id,ip,phase,tool,command,exit_code,
                          duration_ms,bytes_out,truncated,timed_out,cancelled,output,created_at)
                          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (sid, 9, 1, "10.0.0.5", "fast", "nmap", "nmap -sV 10.0.0.5", 0, 1200, 22, 0, 0, 0,
                        "80/tcp open http", db.iso()))
        self.c.execute("""INSERT INTO scan_artifacts(scan_id,job_id,target_id,ip,phase,tool,command,exit_code,
                          duration_ms,bytes_out,truncated,timed_out,cancelled,output,created_at)
                          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (sid, 9, 1, "10.0.0.6", "active", "nuclei", "nuclei -u https://10.0.0.6", 2, 800, 12, 0, 0, 0,
                        "template error", db.iso()))
        self.c.commit()
        r = self.client.get("/api/easm/scan/artifacts", params={"scan_id": sid})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(r.json()["rows"]), 2)
        r = self.client.get("/api/easm/scan/artifacts", params={"scan_id": sid, "tool": "nmap"})
        self.assertEqual([x["tool"] for x in r.json()["rows"]], ["nmap"])
        r = self.client.get("/api/easm/scan/artifacts", params={"scan_id": sid, "q": "template"})
        self.assertEqual([x["tool"] for x in r.json()["rows"]], ["nuclei"])
        self.assertEqual(self.client.get("/api/easm/scan/artifacts").status_code, 400)

    def test_the_artifact_response_carries_a_bounded_output(self):
        """A command may hold artifact_max_kb of stored tail; the API must not hand a whole scan's worth of it over in
        one body. The row keeps its exit code, duration and byte count, and says the text was shortened."""
        self.c.execute("""INSERT INTO scans(target_id,scope,kind,profile,status,started_at,finished_at)
                          VALUES (1,'10.0.0.0/24','full','standard','ok',?,?)""", (db.iso(), db.iso()))
        sid = self.c.execute("SELECT last_insert_rowid()").fetchone()[0]
        big = ("x" * 40000) + "\nEND OF LOG"
        for i in range(4):
            self.c.execute("""INSERT INTO scan_artifacts(scan_id,job_id,target_id,ip,phase,tool,command,exit_code,
                              duration_ms,bytes_out,truncated,timed_out,cancelled,output,created_at)
                              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (sid, 9, 1, "10.0.0.%d" % i, "active", "nmap", "nmap 10.0.0.%d" % i, 0, 500,
                            len(big), 1, 0, 0, big, db.iso()))
        self.c.commit()
        rows = self.client.get("/api/easm/scan/artifacts", params={"scan_id": sid}).json()["rows"]
        self.assertEqual(len(rows), 4)
        for r in rows:
            self.assertLessEqual(len(r["output"]), 16 * 1024)
            self.assertTrue(r["output_clipped"])
            self.assertEqual(r["bytes_out"], len(big))          # the stored size is still reported
            self.assertEqual(r["exit_code"], 0)
        self.assertTrue(rows[0]["output"].endswith("END OF LOG"), "the tail, not the head, survives")

    def test_a_command_becomes_a_live_and_durable_artifact(self):
        with scanner._JOBS_LOCK:
            job = scanner._new_job("artifact test", "full", None)
        try:
            started = time.time()
            proc = scanner._run_cancellable(["echo", "hello", "10.9.8.7"], 5, job["cancel_event"])
            self.assertEqual(proc.returncode, 0)
            self.assertGreaterEqual(time.time(), started)
            live = job.get("artifacts") or []
            self.assertEqual(len(live), 1)
            self.assertEqual(live[0]["tool"], "echo")
            self.assertEqual(live[0]["ip"], "10.9.8.7")
            self.assertIn("hello", live[0]["output"])
            r = self.client.get("/api/easm/scan/artifacts", params={"job_id": job["job_id"]})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertTrue(r.json()["live"])
            row = db.one("SELECT * FROM scan_artifacts WHERE job_id=?", (job["job_id"],))
            self.assertIsNotNone(row)
            self.assertEqual(row["tool"], "echo")
            self.assertIn("hello", row["output"])
        finally:
            with scanner._JOBS_LOCK:
                scanner.JOBS.pop(job["job_id"], None)


# ------------------------------------------------------------------ whole worker, tools mocked (no packets sent)
class WorkerIntegrationTests(DBTestCase):
    IP = "45.33.32.156"

    def setUp(self):
        super().setUp()
        db.set_settings({"passive_enabled": "0", "udp_enabled": "0", "katana_enabled": "0", "enrich_enabled": "0",
                         "snapshot_enabled": "0", "mirror_enabled": "0", "nuclei_enabled": "0", "cdncheck_enabled": "0",
                         "nmap_enabled": "1", "port_close_misses": "2", "alert_new_host": "1"})
        self.open_ports = {22, 80}
        self.disc_fail = False
        self.verify_fail = False
        self.patches = [
            mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"),
            mock.patch.object(scanner, "_fast_discover", side_effect=self._disc),
            mock.patch.object(scanner, "_nmap_detail", side_effect=self._detail),
            mock.patch.object(scanner, "cached_call", return_value={}),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        super().tearDown()

    def _disc(self, value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
        if self.disc_fail:
            errors.append("masscan: boom")
            return {}, "masscan"
        if exclude and exclude.excluded(self.IP):
            return {}, "masscan"
        return ({self.IP: {p: {"masscan"} for p in self.open_ports}} if self.open_ports else {}), "masscan"

    def _detail(self, value, ports, profile, s, phase, cancel_event=None, retries=1, errors=None):
        if self.verify_fail:
            errors.append(value)
            return {}
        live = [p for p in ports if p in self.open_ports]
        if not live:
            return {}
        return {self.IP: {"hostname": "", "os_guess": "", "vulns": [],
                          "ports": [{"port": p, "proto": "tcp", "service": "x", "product": "", "version": "", "source": "nmap"} for p in live]}}

    def scan(self, tid, mode="full"):
        with scanner._JOBS_LOCK:
            job = scanner._new_job("t", mode, tid)
        scanner._worker(job, tid, None, "manual", mode, [], False)
        return db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1")

    def test_closure_host_down_and_failure_honesty(self):
        tid = self.add_target(self.IP)
        r = self.scan(tid)
        self.assertEqual(r["status"], "ok", r["message"])
        self.assertEqual(self.state(self.IP, 22), "open")
        self.assertEqual(self.changes("new_port"), 0)            # first scan of the seed = silent baseline
        self.open_ports = {80}
        self.scan(tid)
        self.assertEqual(self.state(self.IP, 22), "open")        # one miss
        self.verify_fail = True
        r = self.scan(tid)
        self.assertIn("DEGRADED", r["message"])
        self.assertEqual(self.state(self.IP, 22), "open")        # a failed verify is not a miss
        self.verify_fail = False
        self.scan(tid)
        self.assertEqual(self.state(self.IP, 22), "closed")      # second real miss
        # host down: discovery failure proves nothing; two silent scans mark it offline and close its ports
        self.open_ports = set()
        self.disc_fail = True
        self.scan(tid)
        self.assertEqual(db.one("SELECT up FROM hosts")["up"], 1)
        self.disc_fail = False
        self.scan(tid)
        self.assertEqual(db.one("SELECT up FROM hosts")["up"], 1)
        self.scan(tid)
        self.assertEqual(db.one("SELECT up FROM hosts")["up"], 0)
        self.assertEqual(self.changes("host_down"), 1)
        self.assertEqual(self.state(self.IP, 80), "closed")

    def test_new_seed_on_populated_db_is_silent_baseline(self):
        other = self.add_target("45.33.32.1")
        self.c.execute("INSERT INTO hosts(ip, target_id, up) VALUES ('45.33.32.1', ?, 1)", (other,))
        self.c.execute("INSERT INTO ports(ip, port, proto, state, source) VALUES ('45.33.32.1', 443, 'tcp', 'open', 'nmap')")
        self.c.commit()
        tid = self.add_target(self.IP)
        self.scan(tid)
        self.assertEqual(self.changes("new_port"), 0)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM alerts")["n"], 0)

    def test_a_seed_gets_active_phases_whatever_the_retired_authorized_column_says(self):
        # Nothing in the console sets `targets.authorized`, so honouring it reduced whole scans to passive lookups
        # with no way to fix it from the UI. Only scan_exclusions hold packets back now.
        tid = self.add_target(self.IP, authorized=0)
        r = self.scan(tid)
        self.assertGreater(scanner._nmap_detail.call_count, 0)
        self.assertEqual(self.state(self.IP, 22), "open")
        self.assertNotIn("not authorised", r["message"])

    def test_excluded_seeds_get_no_packets(self):
        db.set_settings({"scan_exclusions": self.IP})
        tid = self.add_target(self.IP)
        self.scan(tid)
        self.assertEqual(scanner._nmap_detail.call_count, 0)
        self.assertIsNone(self.state(self.IP, 22))

    def test_cancel_marks_scan_cancelled(self):
        tid = self.add_target(self.IP)
        with scanner._JOBS_LOCK:
            job = scanner._new_job("t", "full", tid)
        job["cancel_event"].set()
        job["cancel_requested"] = True
        scanner._worker(job, tid, None, "manual", "full", [], False)
        self.assertEqual(db.one("SELECT status FROM scans ORDER BY id DESC LIMIT 1")["status"], "cancelled")
        self.assertFalse(job["running"])

    def test_settings_run_the_deep_pass_on_a_seeds_first_scan(self):
        """`first_scan_deep` was a switch with nothing behind it: the deep engine only ran when the operator
        ticked 'Include deep scan'. Now a seed's first scan reaches the engine by itself."""
        db.set_settings({"nessus_enabled": "1", "nessus_url": "https://nessus:8834",
                         "nessus_user": "scanner", "nessus_pass": "secret",
                         "deep_scan_engine": "nessus", "first_scan_deep": "1", "deep_scan_biweekly": "0"})
        tid = self.add_target(self.IP)
        with mock.patch.object(scanner.sources, "nessus_run", return_value=({}, None)) as run:
            r = self.scan(tid)
        self.assertEqual(run.call_count, 1, "the first scan never reached the configured deep engine")
        self.assertIn("Automatic deep scan (first scan of this seed)", r["message"])
        # the second scan of the same seed is not a first scan, so the cadence rule alone decides
        with mock.patch.object(scanner.sources, "nessus_run", return_value=({}, None)) as run2:
            r2 = self.scan(tid)
        self.assertEqual(run2.call_count, 0, "the deep engine ran again with no rule asking for it")
        self.assertNotIn("Automatic deep scan", r2["message"])

    def test_a_clean_deep_pass_keeps_the_seed_current(self):
        """`deep_scan_biweekly` stamped the seed only when the engine RETURNED findings. A deep pass that found
        nothing — the good news — left the seed 'due' forever, so the next scan (and the one after it) re-ran
        Nessus. The cadence is stamped on the completed pass itself."""
        db.set_settings({"nessus_enabled": "1", "nessus_url": "https://nessus:8834",
                         "nessus_user": "scanner", "nessus_pass": "secret",
                         "deep_scan_engine": "nessus", "first_scan_deep": "0", "deep_scan_biweekly": "1"})
        tid = self.add_target(self.IP)
        self.c.execute("INSERT INTO scans(target_id, scope, kind, profile, status, started_at)"
                       " VALUES (?,?,'full','standard','ok',?)", (tid, self.IP, db.iso()))
        self.c.commit()
        with mock.patch.object(scanner.sources, "nessus_run", return_value=({}, None)):
            self.scan(tid)
        self.assertTrue(db.one("SELECT last_deep_scan_at t FROM targets WHERE id=?", (tid,))["t"],
                        "a deep scan that found nothing left the seed permanently due")
        with mock.patch.object(scanner.sources, "nessus_run", return_value=({}, None)) as run:
            r = self.scan(tid)
        self.assertEqual(run.call_count, 0, "the second scan re-ran a deep pass the first one just completed")
        self.assertNotIn("Automatic deep scan", r["message"])
        # a failed engine leaves the seed due — the pass did not happen
        self.c.execute("UPDATE targets SET last_deep_scan_at=NULL WHERE id=?", (tid,))
        self.c.commit()
        with mock.patch.object(scanner.sources, "nessus_run", return_value=({}, "connection refused")):
            self.scan(tid)
        self.assertIsNone(db.one("SELECT last_deep_scan_at t FROM targets WHERE id=?", (tid,))["t"])

    def test_a_cancelled_deep_engine_cancels_the_scan_and_stays_due(self):
        """A deep engine that stopped because the operator cancelled is not a completed pass. It used to report
        'no findings', so the run finished as ok and the seed was stamped current — twice over: the stop looked like
        success, and the operator's cancel never reached the scanner's own queue."""
        db.set_settings({"nessus_enabled": "1", "nessus_url": "https://nessus:8834",
                         "nessus_user": "scanner", "nessus_pass": "secret",
                         "deep_scan_engine": "nessus", "first_scan_deep": "1", "deep_scan_biweekly": "1"})
        tid = self.add_target(self.IP)
        with mock.patch.object(scanner.sources, "nessus_run",
                               return_value=({}, scanner.sources.CANCELLED)) as run:
            r = self.scan(tid)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(r["status"], "cancelled")
        self.assertIsNone(db.one("SELECT last_deep_scan_at t FROM targets WHERE id=?", (tid,))["t"],
                          "a stopped deep pass was stamped as if it had completed")

    def test_the_deep_engines_are_handed_the_scan_cancel_event(self):
        """The engine polls a scanner of its own for as long as a whole scan; without the event it cannot be stopped."""
        db.set_settings({"nessus_enabled": "1", "nessus_url": "https://nessus:8834",
                         "nessus_user": "scanner", "nessus_pass": "secret",
                         "deep_scan_engine": "nessus,openvas", "first_scan_deep": "1", "deep_scan_biweekly": "0"})
        tid = self.add_target(self.IP)
        seen = {}

        def spy(s, ips, phase=None, timeout=None, cancel=None):
            seen["cancel"] = cancel
            return {}, scanner.sources.CANCELLED

        db.set_settings({"openvas_enabled": "1", "openvas_user": "gvm", "openvas_pass": "p",
                         "openvas_host": "10.0.0.9"})
        with mock.patch.object(scanner.sources, "nessus_run", side_effect=spy), \
             mock.patch.object(scanner.sources, "openvas_run", side_effect=spy):
            self.scan(tid)
        self.assertIsInstance(seen.get("cancel"), threading.Event,
                              "the deep engine got no way to notice a cancel")


if __name__ == "__main__":
    unittest.main()


class ClaimedPortStateTests(unittest.TestCase):
    """A port only a third-party database claims is 'claimed' — never counted as an open (measured) port."""

    def test_port_state_separates_claims_from_measurements(self):
        self.assertEqual(scanner._port_state("internetdb"), "claimed")
        self.assertEqual(scanner._port_state("alienvault+internetdb"), "claimed")
        self.assertEqual(scanner._port_state("nmap"), "open")
        self.assertEqual(scanner._port_state("internetdb+nmap"), "open")
        # our sweep plus an independent database is corroborated, so it is measured
        self.assertEqual(scanner._port_state("masscan+internetdb"), "open")
        self.assertEqual(scanner._port_state("masscan"), "unverified")

    def test_startup_migration_moves_existing_passive_ports_to_claimed(self):
        import sqlite3
        tmp = tempfile.mkdtemp(prefix="easm-claim-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "easm.db")
        c = sqlite3.connect(path)
        c.execute("CREATE TABLE ports(ip, port, proto, state, source, miss_count)")
        for port, state, src in ((1, "open", "internetdb"), (2, "open", "masscan+internetdb"), (3, "open", "nmap")):
            c.execute("INSERT INTO ports(ip,port,proto,state,source,miss_count) VALUES ('10.0.0.1',?,'tcp',?,?,0)", (port, state, src))
        c.commit()
        c.close()
        # the same statement init_db runs at start-up
        sql, prm = evidence.clause("source", "passive")
        c = sqlite3.connect(path)
        c.execute(f"UPDATE ports SET state='claimed' WHERE state='open' AND {sql}", prm)
        got = dict(c.execute("SELECT port, state FROM ports").fetchall())
        c.close()
        self.assertEqual(got, {1: "claimed", 2: "open", 3: "open"})


class DatabaseBackupTests(unittest.TestCase):
    """backup_database writes a readable copy and keeps only the newest N copies."""

    def test_backup_is_readable_and_prunes_old_copies(self):
        import sqlite3
        tmp = tempfile.mkdtemp(prefix="easm-backup-")
        self.addCleanup(shutil.rmtree, tmp, True)
        src = os.path.join(tmp, "easm.db")
        c = sqlite3.connect(src)
        c.execute("CREATE TABLE t(x)")
        c.execute("INSERT INTO t VALUES (42)")
        c.commit()
        c.close()
        with mock.patch.object(db, "DB_PATH", src):
            made = []
            for _ in range(3):
                made.append(db.backup_database(keep=2))
                time.sleep(1.1)  # file names carry a one-second timestamp
            kept = sorted(os.listdir(os.path.join(tmp, "backups")))
        self.assertEqual(len(kept), 2, kept)
        self.assertNotIn(os.path.basename(made[0]), kept)  # the oldest copy was pruned
        copy = sqlite3.connect(os.path.join(tmp, "backups", kept[-1]))
        self.assertEqual(copy.execute("SELECT x FROM t").fetchone()[0], 42)
        copy.close()


class SeedOverlapAndAsnChoiceTests(DBTestCase):
    """Adding a seed that is already covered is refused; an ASN adds and scans only the subnets the user picked."""

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from app.easm import server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "pipeline-test-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer pipeline-test-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def add(self, value, **extra):
        return self.client.post("/api/easm/targets", json={"value": value, "autoscan": False, **extra})

    def test_ip_inside_existing_subnet_is_refused(self):
        self.assertEqual(self.add("198.51.100.0/24").status_code, 200)
        r = self.add("198.51.100.7")
        self.assertEqual(r.status_code, 409)
        self.assertIn("already added", r.json()["detail"])
        self.assertIn("198.51.100.0/24", r.json()["detail"])
        self.assertEqual(self.add("198.51.100.0/24").status_code, 409)          # the same subnet again
        self.assertEqual(self.add("198.51.100.10-198.51.100.20").status_code, 409)  # a range inside it

    def test_bigger_range_needs_confirmation(self):
        self.assertEqual(self.add("203.0.113.5").status_code, 200)
        r = self.add("203.0.113.0/24")
        self.assertEqual(r.status_code, 409)
        self.assertTrue(r.json()["detail"].startswith("Overlaps existing seeds"))
        self.assertEqual(self.add("203.0.113.0/24", confirm_overlap=True).status_code, 200)

    def test_same_host_name_is_refused(self):
        self.assertEqual(self.add("shop.example.com").status_code, 200)
        self.assertEqual(self.add("SHOP.example.com").status_code, 409)

    def test_asn_returns_choices_then_adds_and_scans_only_picked(self):
        from app.easm import enrich
        announced = ["192.0.2.0/24", "198.18.0.0/24", "198.19.0.0/24"]
        started = []
        with mock.patch.object(enrich, "asn_cidrs", return_value=announced), \
             mock.patch.object(scanner, "run_scan", side_effect=lambda tid, *a, **k: started.append(tid) or 1):
            r = self.client.post("/api/easm/targets", json={"value": "asn:64496"})
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertTrue(body["choose"])
            self.assertEqual([p["cidr"] for p in body["prefixes"]], announced)
            self.assertEqual(db.one("SELECT COUNT(*) n FROM targets WHERE value IN (?,?,?)", tuple(announced))["n"], 0)
            self.assertEqual(started, [])                                       # nothing scanned before the choice
            r = self.client.post("/api/easm/targets", json={"value": "AS64496", "cidrs": ["192.0.2.0/24", "198.18.0.0/24", "10.9.9.0/24"],
                                                            "scan": ["198.18.0.0/24"]})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["cidrs"], 2)                              # a subnet the ASN does not announce is ignored
            self.assertEqual(r.json()["scans_started"], 1)
            added = {x["value"] for x in db.rows("SELECT value FROM targets WHERE note LIKE 'Expanded from AS64496%'")}
            self.assertEqual(added, {"192.0.2.0/24", "198.18.0.0/24"})
            self.assertEqual(len(started), 1)
            again = self.client.post("/api/easm/targets", json={"value": "AS64496"}).json()
            covered = {p["cidr"]: p["covered_by"] for p in again["prefixes"]}
            self.assertTrue(covered["192.0.2.0/24"])
            self.assertEqual(covered["198.19.0.0/24"], "")


class PageShotsMergeTests(DBTestCase):
    """One page per (ip, port, path): the IP-addressed screenshot and the name-addressed HTML merge; styles/scripts
    are never pages; a page the latest scan of its service did not see again is marked stale."""

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from app.easm import server
        cls.server = server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "pipeline-test-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer pipeline-test-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def test_merge_skip_assets_and_stale(self):
        c = db.get_conn()
        ins = ("INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id, html_path, size, content_type) "
               "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
        c.execute(ins, ("http://192.0.2.10:80", "192.0.2.10", 80, "a.png", "Home", 200, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", 5, None, None, None))
        c.execute(ins, ("http://www.example.com:80/", "192.0.2.10", 80, None, "Home", 200, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", 5, "/x.html.gz", 900, "text/html"))
        c.execute(ins, ("http://192.0.2.10:80/site.css", "192.0.2.10", 80, "b.png", "", 200, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", 5, None, None, None))
        c.execute(ins, ("http://www.example.com:80/old/", "192.0.2.10", 80, None, "Old", 200, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", 3, "/o.html.gz", 50, "text/html"))
        c.commit()
        d = self.client.get("/api/easm/page-shots").json()
        by_path = {r["path"]: r for r in d["rows"] if r["ip"] == "192.0.2.10"}
        self.assertEqual(set(by_path), {"/", "/old"})                 # the stylesheet is not a page
        home = by_path["/"]
        self.assertEqual(home["file"], "a.png")
        self.assertEqual(home["html_url"], "http://www.example.com:80/")
        self.assertEqual(home["host"], "www.example.com")
        self.assertFalse(home["stale"])
        self.assertTrue(by_path["/old"]["stale"])                     # scan 3 found it, the latest scan (5) did not
        self.assertEqual(self.server._prune_page_assets(), 1)
        self.assertIsNone(db.one("SELECT 1 FROM page_shots WHERE url LIKE '%site.css'"))


class DeepPassSkipTests(DBTestCase):
    """The repeat-scan speed-up: a host whose services are unchanged skips the slow engines — and that skip must
    never read as "those engines looked and found nothing"."""
    IP = "203.0.113.9"

    def host(self, fp="", hours_ago=0):
        when = db.iso(db.now() - timedelta(hours=hours_ago))
        db.get_conn().execute(
            """INSERT OR REPLACE INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen, deep_fp, deep_at)
               VALUES (?,?,1,1,?,?,?,?)""",
            (self.IP, db.ip_to_num(self.IP), when, when, fp, when))
        db.get_conn().commit()

    def test_fingerprint_is_order_free_and_banner_sensitive(self):
        a = scanner.deep_fingerprint([{"port": 80, "service": "http"}, {"port": 22, "service": "ssh"}])
        b = scanner.deep_fingerprint([{"port": 22, "service": "ssh"}, {"port": 80, "service": "http"}])
        self.assertEqual(a, b)
        self.assertNotEqual(a, scanner.deep_fingerprint([{"port": 80, "service": "http", "version": "2.4.59"}]))
        self.assertEqual("", scanner.deep_fingerprint([{"port": 53, "proto": "udp"}]))   # no TCP services: nothing to key on

    def test_skip_only_an_identical_recent_service_set(self):
        self.s.update({"deep_recheck_hours": "12"})
        fp = scanner.deep_fingerprint([{"port": 80, "service": "http"}])
        self.host(fp, hours_ago=2)
        self.assertEqual(scanner._slow_pass_due(self.IP, fp, self.s), (False, "2h old, services unchanged"))
        self.assertTrue(scanner._slow_pass_due(self.IP, "other", self.s)[0])       # services changed
        self.host(fp, hours_ago=13)
        self.assertTrue(scanner._slow_pass_due(self.IP, fp, self.s)[0])            # out of the window
        self.s["deep_recheck_hours"] = "0"
        self.host(fp, hours_ago=0)
        self.assertTrue(scanner._slow_pass_due(self.IP, fp, self.s)[0])            # 0 = deep-scan every time

    def test_a_skipped_deep_pass_does_not_fix_the_findings_it_ran(self):
        ran = {"nmap", "nuclei", "httpx"}
        vuln = {"port": 80, "vuln_id": "CVE-2021-41773", "name": "x", "severity": "high", "cvss": 7, "source": "nuclei"}
        self.apply(1, self.IP, [self.port(self.IP, 80)], [vuln], first=True, ran_engines=ran)
        skipped = scanner._DEEP_ENGINES
        for sid in (2, 3, 4):
            self.apply(sid, self.IP, [self.port(self.IP, 80)], ran_engines=ran, failed_engines=skipped)
        self.assertEqual(db.one("SELECT status FROM vulns WHERE vuln_id='CVE-2021-41773'")["status"], "open")
        self.apply(5, self.IP, [self.port(self.IP, 80)], ran_engines=ran)
        self.apply(6, self.IP, [self.port(self.IP, 80)], ran_engines=ran)
        self.assertEqual(db.one("SELECT status FROM vulns WHERE vuln_id='CVE-2021-41773'")["status"], "fixed")


class DeepScanCadenceTests(DBTestCase):
    """When Settings is allowed to run Nessus/OpenVAS by itself — the rule the scan worker asks before it spends
    the operator's scanner licence on a pass nobody asked for."""

    def setUp(self):
        super().setUp()
        self.s.update({"nessus_enabled": "1", "nessus_url": "https://nessus:8834",
                       "nessus_user": "scanner", "nessus_pass": "secret",
                       "deep_scan_engine": "nessus",
                       "first_scan_deep": "1", "deep_scan_biweekly": "1"})

    def scanned(self, tid, days_ago=0, status="ok"):
        cur = self.c.execute("INSERT INTO scans(target_id, scope, kind, profile, status, started_at) VALUES (?,?,'full','standard',?,?)",
                             (tid, "x", status, db.iso(db.now() - timedelta(days=days_ago))))
        self.c.commit()
        return cur.lastrowid

    def deeped(self, tid, days_ago=0):
        self.c.execute("UPDATE targets SET last_deep_scan_at=? WHERE id=?",
                       (db.iso(db.now() - timedelta(days=days_ago)), tid))
        self.c.commit()

    def test_the_engine_setting_is_read_as_a_list_of_engines(self):
        self.assertEqual(scanner.deep_engine_set({"deep_scan_engine": "nessus,openvas"}), {"nessus", "openvas"})
        self.assertEqual(scanner.deep_engine_set({"deep_scan_engine": " nessus, openvas "}), {"nessus", "openvas"})
        self.assertEqual(scanner.deep_engine_set({"deep_scan_engine": "off"}), set())
        self.assertEqual(scanner.deep_engine_set({}), {"openvas"})   # the shipped default

    def test_only_a_configured_engine_can_run(self):
        self.assertEqual(scanner.deep_engines_to_run({"nessus"}, self.s), [("nessus", "Nessus")])
        self.assertEqual(scanner.deep_engines_to_run({"nessus"}, {**self.s, "nessus_enabled": "0"}), [])
        self.assertEqual(scanner.deep_engines_to_run({"nessus"}, {**self.s, "nessus_url": ""}), [])
        # an engine that cannot authenticate is not runnable — the keys are as much "configured" as the URL
        self.assertEqual(scanner.deep_engines_to_run({"nessus"}, {**self.s, "nessus_user": "", "nessus_pass": ""}), [])
        self.assertEqual(scanner.deep_engines_to_run({"nessus"}, {**self.s, "nessus_user": "", "nessus_pass": "",
                                                                 "nessus_access_key": "a", "nessus_secret_key": "s"}),
                         [("nessus", "Nessus")])
        self.assertEqual(scanner.deep_engines_to_run({"openvas"}, {**self.s, "deep_scan_engine": "openvas",
                                                                  "openvas_enabled": "1", "openvas_user": "gvm"}), [])
        self.assertEqual(scanner.deep_engines_to_run({"openvas", "nessus"}, {**self.s, "openvas_enabled": "1",
                                                                              "openvas_user": "gvm", "openvas_pass": "p"}),
                         [("openvas", "OpenVAS"), ("nessus", "Nessus")])

    def test_the_blocker_says_what_to_fix(self):
        """The scan's skip note and the API's refusal both quote these strings, so each one has to name the missing
        thing — "not configured" on a card that shows Nessus as connected is not actionable."""
        self.assertEqual(scanner.deep_engine_blockers({"nessus"}, self.s), {})
        self.assertEqual(scanner.deep_engine_blockers({"nessus"}, {**self.s, "nessus_enabled": "0"}),
                         {"nessus": "is turned off"})
        self.assertEqual(scanner.deep_engine_blockers({"nessus"}, {**self.s, "nessus_url": ""}),
                         {"nessus": "has no URL"})
        self.assertEqual(scanner.deep_engine_blockers({"nessus"}, {**self.s, "nessus_user": "", "nessus_pass": ""}),
                         {"nessus": "has no credentials (user/password or access/secret key)"})
        self.assertEqual(scanner.deep_engine_blockers({"openvas"}, {**self.s, "openvas_enabled": "1",
                                                                   "openvas_user": "gvm", "openvas_pass": "p"}), {})
        self.assertEqual(scanner.deep_engine_blockers({"openvas"}, {**self.s, "openvas_host": ""}),
                         {"openvas": "has no GVM host (Connectors → OpenVAS)"})
        self.assertEqual(scanner.deep_engine_blockers({"Qualys"}, self.s), {"Qualys": "is not a known deep engine"})
        # an engine Settings did not ask about is not reported as blocked
        self.assertEqual(scanner.deep_engine_blockers({"nessus"}, {**self.s, "openvas_enabled": "0"}), {})

    def test_the_shipped_defaults_launch_nothing(self):
        """A fresh install ships `openvas_enabled=1` with no Greenbone credentials and both cadence switches on.
        The automatic pass must not spend a doomed attempt — and a `… skipped` note — on every scan of every seed."""
        tid = self.add_target()
        self.assertIsNone(scanner._auto_deep_reason([tid], dict(db.DEFAULT_SETTINGS)))

    def test_first_scan_of_a_seed_asks_for_the_deep_pass(self):
        s = {**self.s, "deep_scan_biweekly": "0"}
        tid = self.add_target()
        self.assertEqual(scanner._auto_deep_reason([tid], s), "first scan of this seed")
        self.scanned(tid, status="cancelled")
        self.assertEqual(scanner._auto_deep_reason([tid], s),
                         "first scan of this seed")            # a cancelled run measured nothing
        sid = self.scanned(tid)
        self.assertIsNone(scanner._auto_deep_reason([tid], s))          # the seed has been scanned
        self.assertEqual(scanner._auto_deep_reason([tid], s, sid),      # that row is THIS run, not evidence
                         "first scan of this seed")

    def test_biweekly_uses_the_last_deep_stamp_not_the_last_scan(self):
        s = {**self.s, "first_scan_deep": "0"}
        tid = self.add_target()
        self.scanned(tid)
        self.assertIn("no deep scan of this seed in 14 days", scanner._auto_deep_reason([tid], s))
        self.deeped(tid, days_ago=3)
        self.assertIsNone(scanner._auto_deep_reason([tid], s))
        self.deeped(tid, days_ago=15)
        self.assertIn("no deep scan of this seed in 14 days", scanner._auto_deep_reason([tid], s))

    def test_nothing_is_automatic_without_an_engine(self):
        tid = self.add_target()
        bare = {"deep_scan_engine": "off", "nessus_enabled": "0", "openvas_enabled": "0",
                "first_scan_deep": "1", "deep_scan_biweekly": "1"}
        self.assertIsNone(scanner._auto_deep_reason([tid], bare))
        self.assertIsNone(scanner._auto_deep_reason([tid], {**self.s, "nessus_enabled": "0"}))
        self.assertIsNone(scanner._auto_deep_reason([tid], {**self.s, "nessus_url": ""}))

    def test_both_toggles_off_never_runs_the_deep_scan(self):
        tid = self.add_target()
        self.assertIsNone(scanner._auto_deep_reason([tid], {**self.s, "first_scan_deep": "0", "deep_scan_biweekly": "0"}))


class AlertDeliveryLedgerTests(DBTestCase):
    """Every raised alert records one row per delivery channel, and the status has to say why a channel stayed quiet:
    a URL that is configured but switched off on the Connectors page is not the same fact as no URL at all."""

    IP = "203.0.113.77"

    def test_the_ledger_covers_every_channel_with_its_own_reason(self):
        db.set_settings({"teams_webhook_url": "https://outlook.office.com/webhook/x", "notify_teams": "0",
                         "splunk_hec_url": "https://splunk:8088", "splunk_hec_token": "hec"})
        with mock.patch.object(scanner.notify, "dispatch", return_value={"splunk": (True, "HTTP 200")}) as d:
            scanner._raise_alert("new_port", "high", self.IP, 8443, "Port opened", "8443/tcp", None)
        self.assertEqual(d.call_args[0][0], "new_port")        # dispatch is asked, and only Teams stayed quiet
        rows = {r["channel"]: (r["status"], r["detail"]) for r in db.rows("SELECT channel, status, detail FROM alert_delivery")}
        self.assertEqual(rows["webhook"][0], "not_configured")
        self.assertEqual(rows["teams"], ("off", "Switched off on the Connectors page"))
        self.assertEqual(rows["splunk"][0], "sent")

    def test_a_ready_channel_that_fails_is_recorded_as_failed(self):
        db.set_settings({"webhook_url": "https://hook/x"})
        with mock.patch.object(scanner.notify, "dispatch", return_value={"webhook": (False, "HTTP 403: forbidden")}):
            scanner._raise_alert("new_host", "medium", self.IP, None, "Host appeared", "", None)
        r = db.one("SELECT status, detail FROM alert_delivery WHERE channel='webhook'")
        self.assertEqual((r["status"], r["detail"]), ("failed", "HTTP 403: forbidden"))
