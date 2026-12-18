"""Core logic tests. Standard library only: run with
    python -m unittest discover -s easm/tests -t .
from the repository root (or inside the container with `python -m pytest tests/easm/test_core`)."""
import subprocess
import unittest
from datetime import timedelta
from unittest import mock

from app.easm import db, enrich, evidence, scanner, sources


class ScopeTests(unittest.TestCase):
    def test_accepts_ip_cidr_host(self):
        self.assertEqual(db.parse_scope("45.33.32.156")[0], "ip")
        self.assertEqual(db.parse_scope("10.0.0.0/24")[0], "cidr")
        self.assertEqual(db.parse_scope("scanme.nmap.org")[0], "host")

    def test_rejects_option_and_shell_injection(self):
        for bad in ["-oN /tmp/x", "--script=evil", "a b.com", "$(id).example.com", "203.0.113.1; rm -rf /"]:
            self.assertIsNone(db.parse_scope(bad)[0], bad)


class EvidenceTests(unittest.TestCase):
    def test_active_engine_is_confirmed(self):
        self.assertEqual(evidence.classify("nmap+internetdb"), "active")

    def test_passive_only_is_not_confirmed(self):
        self.assertEqual(evidence.classify("internetdb"), "passive")

    def test_discovery_only_is_unverified_bucket_not_confirmed(self):
        self.assertNotEqual(evidence.classify("masscan"), "passive")

    def test_tokens_are_deduplicated(self):
        self.assertEqual(evidence.tokens("internetdb+internetdb+nmap"), ["internetdb", "nmap"])

    def test_counted_sql_is_valid_sql(self):
        db.init_db()          # get_conn opens the file but does not create the schema
        conn = db.get_conn()
        conn.execute("SELECT COUNT(*) FROM vulns WHERE " + evidence.counted_sql("source")).fetchone()


class HashAndUrlTests(unittest.TestCase):
    def test_murmur3_reference_vectors(self):
        self.assertEqual(enrich._murmur3_32(b""), 0)
        self.assertEqual(enrich._murmur3_32(b"hello"), 613153351)

    def test_norm_url_drops_default_port_and_trailing_slash(self):
        self.assertEqual(enrich._norm_url("http://Example.com:80/a/"), "http://example.com/a")
        self.assertEqual(enrich._norm_url("https://example.com:443/"), "https://example.com/")

    def test_link_extraction_finds_hrefs_and_srcs(self):
        html = '<a href="/about">x</a><img src="logo.png"><a href="#top">t</a>'
        found = [m.group(1) for m in enrich._LINK_RE.finditer(html)]
        self.assertIn("/about", found)
        self.assertIn("logo.png", found)


class NiktoParsingTests(unittest.TestCase):
    """Nikto writes its own failures into the same array as its findings."""

    def test_engine_failure_is_not_a_finding(self):
        data = [{"vulnerabilities": [
            {"id": "FAIL", "msg": "Unable to connect to 45.33.32.156:80."},
            {"id": "20016", "msg": "Could not retrieve a favicon for the site"},
            {"id": "-1", "msg": "Connection refused to 45.33.32.156:80."},
            {"id": "20005", "msg": "X-Frame-Options header is not included"},
            {"id": "9999", "msg": "Suggested security header missing - Content-Security-Policy"},
            {"id": "8002", "msg": "OSVDB-8002: /server-status: Apache server-status interface is enabled"},
        ]}]
        msgs = [v["msg"] for v in enrich.nikto_items(data)]
        self.assertEqual(len(msgs), 2, msgs)                     # the two real findings
        self.assertTrue(any("server-status" in m for m in msgs))

    def test_single_object_and_empty_msg(self):
        self.assertEqual([v["msg"] for v in enrich.nikto_items({"vulnerabilities": [{"id": "1", "msg": "  "}]})], [])
        self.assertEqual(len(enrich.nikto_items([{"vulnerabilities": [{"id": "7", "msg": "Admin console found"}]}])), 1)


class EngineFailureAccountingTests(unittest.TestCase):
    """`_run` returns "" both for "looked and found nothing" and for "never answered". The scanner closes an old
    finding only on the first, so an engine that died has to be named — including when it dies inside the per-host
    thread pool, where a plain module global would land the failure on whichever host owns that worker."""

    IP = "45.33.32.156"

    def _rec(self):
        return {"ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "", "version": ""}]}

    def test_a_timeout_names_the_engine_that_died(self):
        sink = set()
        enrich._engine_sink.set(sink)
        with mock.patch.object(enrich.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1)):
            self.assertEqual(enrich._run(["/opt/sslscan/sslscan", "--xml=-", f"{self.IP}:443"]), "")
        enrich._engine_sink.set(None)
        self.assertEqual(sink, {"sslscan"})

    def test_an_unparsable_binary_names_no_engine(self):
        sink = set()
        enrich._engine_sink.set(sink)
        with mock.patch.object(enrich.subprocess, "run", side_effect=OSError("no such file")):
            self.assertEqual(enrich._run(["/usr/bin/curl", "http://x"]), "")
        enrich._engine_sink.set(None)
        self.assertEqual(sink, set())

    def test_an_installed_binary_maps_to_its_engine_token(self):
        self.assertEqual(enrich._engine_token("/usr/local/bin/testssl.sh"), "testssl")
        self.assertEqual(enrich._engine_token("/opt/nikto/program/nikto.pl"), "nikto")
        self.assertIsNone(enrich._engine_token("/usr/bin/curl"))

    def test_a_pooled_probe_that_times_out_is_recorded_for_its_host(self):
        def timeout_nikto(ip, port, scheme):
            enrich._run(["/opt/nikto/program/nikto.pl", "-h", f"{scheme}://{ip}:{port}"])
            return []
        with mock.patch.object(enrich, "httpx_probe", return_value=([{"port": 80, "scheme": "http", "status": 200}], [])), \
             mock.patch.object(enrich, "nikto_probe", side_effect=timeout_nikto), \
             mock.patch.object(enrich.sources, "tool_exe", return_value=None), \
             mock.patch.object(enrich.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1)):
            out = enrich.enrich_host(self.IP, self._rec(), {"nikto_enabled": "1"}, "", allow_shot=False)
        self.assertEqual(out["failed"], {"nikto"})

    def test_a_pooled_probe_that_crashes_names_every_engine_of_its_job(self):
        with mock.patch.object(enrich, "httpx_probe", return_value=([{"port": 80, "scheme": "http", "status": 200}], [])), \
             mock.patch.object(enrich, "nikto_probe", side_effect=RuntimeError("boom")), \
             mock.patch.object(enrich.sources, "tool_exe", return_value=None):
            out = enrich.enrich_host(self.IP, self._rec(), {"nikto_enabled": "1"}, "", allow_shot=False)
        self.assertEqual(out["failed"], {"nikto"})
        with mock.patch.object(enrich, "tls_probe", side_effect=RuntimeError("boom")):
            rec = {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": ""}]}
            out = enrich.enrich_host(self.IP, rec, {"tlsx_enabled": "1"}, "", allow_shot=False)
        self.assertEqual(out["failed"], {"tlsx", "sslscan", "testssl"})

    def test_a_host_with_answering_engines_reports_no_failure(self):
        with mock.patch.object(enrich, "httpx_probe", return_value=([{"port": 80, "scheme": "http", "status": 200}], [])), \
             mock.patch.object(enrich, "nikto_probe", return_value=[]), \
             mock.patch.object(enrich.sources, "tool_exe", return_value=None):
            out = enrich.enrich_host(self.IP, self._rec(), {}, "", allow_shot=False)
        self.assertEqual(out["failed"], set())


class TestsslParsingTests(unittest.TestCase):
    """testssl.sh writes its own failures into the same JSON array as its findings, and grades them with its own
    words rather than low/medium/high/critical."""

    def test_engine_failure_and_negative_results_are_not_findings(self):
        data = [{"id": "scanProblem", "severity": "FATAL", "finding": "Can't connect to '45.33.32.156:443' ..."},
                {"id": "sni", "severity": "OK", "finding": "Service available"},
                {"id": "header_csp", "severity": "MISSING (NOT Gratuity)", "finding": ""},
                {"id": "P219", "severity": "HIGH", "finding": "Heartbleed (CVE-2014-0160) vulnerable"},
                {"id": "P077", "severity": "FPR", "finding": "Possible downgrade to export-strong cipher"},
                {"id": "P001", "severity": "WARN", "finding": "SSLv3 enabled"},
                {"id": "P004", "severity": "MEDIUM", "finding": "service is NOT vulnerable to 1.2.3"},
                "junk", None]
        rows = enrich.testssl_items(data, "45.33.32.156", 443)
        self.assertEqual([r["vuln_id"] for r in rows], ["testssl-p219", "testssl-p077", "testssl-p001"])
        self.assertEqual([r["severity"] for r in rows], ["high", "info", "info"])
        self.assertEqual(rows[1]["name"], "Possible downgrade to export-strong cipher")

    def test_a_timeout_is_recorded_as_an_engine_that_never_answered(self):
        sink = set()
        enrich._engine_sink.set(sink)
        with mock.patch.object(enrich.sources, "tool_exe", return_value="/opt/testssl/testssl.sh"), \
             mock.patch.object(enrich.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1)):
            self.assertEqual(enrich.testssl_probe("45.33.32.156", 443), [])
        enrich._engine_sink.set(None)
        self.assertEqual(sink, {"testssl"})


class LeakIXParsingTests(unittest.TestCase):
    def test_a_row_without_a_leak_type_is_not_a_finding(self):
        leaks = [{"port": 3306, "leak": {}},
                 {"port": 6379, "leak": {"severity": "high"}},
                 {"port": 9200, "leak": {"type": "elasticsearch_dump", "severity": "critical", "dataset": "es"}}]
        rows = sources._leakix_leaks("203.0.113.5", leaks)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["severity"], "critical")
        self.assertEqual(rows[0]["vuln_id"], "LEAKIX-elasticsearch_dump-9200")
        self.assertEqual(evidence.classify(rows[0]["source"]), "passive")

    def test_an_unmodelled_severity_is_unknown_not_medium(self):
        rows = sources._leakix_leaks("203.0.113.5", [{"port": "abc", "leak": {"type": "exposed_config", "severity": "potentially-bad"}}])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["severity"], "unknown")
        self.assertEqual(rows[0]["port"], 0)


class ScanLogicTests(unittest.TestCase):
    def test_os_keeps_the_stronger_claim(self):
        self.assertEqual(db.better_os("Linux 3.13 on Ubuntu 14.04", "nessus", "Ubuntu", "banner"),
                         ("Linux 3.13 on Ubuntu 14.04", "nessus"))
        self.assertEqual(db.better_os("Ubuntu", "banner", "Ubuntu 14.04", "nmap"), ("Ubuntu 14.04", "nmap"))

    def test_discovery_only_port_is_unverified(self):
        self.assertEqual(scanner._port_state("masscan"), "unverified")
        self.assertEqual(scanner._port_state("masscan+nmap"), "open")

    def test_sweep_age(self):
        s = {"full_sweep_days": "30"}
        fresh = db.iso(db.now() - timedelta(days=1))
        stale = db.iso(db.now() - timedelta(days=40))
        self.assertTrue(scanner._fresh(fresh, s))
        self.assertFalse(scanner._fresh(stale, s))
        self.assertFalse(scanner._fresh(None, s))

    def test_top_ports_contain_common_ports(self):
        top = scanner.top_tcp_ports(1000)
        self.assertIn(80, top)
        self.assertIn(22, top)
        self.assertLessEqual(len(top), 1000)


class SecretTests(unittest.TestCase):
    def test_seal_and_open_round_trip(self):
        sealed = db._seal("api-key-123")
        self.assertTrue(sealed.startswith("enc:"))
        self.assertNotIn("api-key-123", sealed)
        self.assertEqual(db._open(sealed), "api-key-123")

    def test_plain_legacy_value_is_read_as_is(self):
        self.assertEqual(db._open("plain"), "plain")


if __name__ == "__main__":
    unittest.main()
