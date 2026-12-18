"""Version-matched CVEs from nmap NSE (vulners / ssl-heartbleed / smb-protocols), one row per weakness across engines
(VULN_ALIASES + merge_duplicate_findings), CVSS backfill and the stored VirusTotal verdict. Throw-away SQLite, no network.
Run:
    python -m unittest discover -s easm/tests -t .
"""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from app.easm import db, scanner, sources

_TMP = None
_ORIG_DB = None

NMAP_XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="198.51.100.7" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49"/>
<script id="vulners" output="..."><table key="cpe:/a:apache:http_server:2.4.49">
  <table><elem key="id">CVE-2021-41773</elem><elem key="cvss">7.5</elem><elem key="type">cve</elem><elem key="is_exploit">true</elem></table>
  <table><elem key="id">CVE-2021-42013</elem><elem key="cvss">9.8</elem><elem key="type">cve</elem><elem key="is_exploit">false</elem></table>
  <table><elem key="id">PACKETSTORM:164418</elem><elem key="cvss">7.5</elem><elem key="type">packetstorm</elem><elem key="is_exploit">true</elem></table>
</table></script>
<script id="ssl-heartbleed" output="VULNERABLE: The Heartbleed Bug ..."/>
</port>
<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/>
<script id="smb-protocols" output="dialects: NT LM 0.12 (SMBv1) [dangerous, but default] 2:0:2"/></port>
</ports></host></nmaprun>"""


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-vuln-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


class NseParsing(unittest.TestCase):
    def test_vulners_heartbleed_smbv1(self):
        rec = scanner._parse_nmap(NMAP_XML)["198.51.100.7"]
        ids = [v["vuln_id"] for v in rec["vulns"]]
        # only CVE-typed vulners entries; the public exploit ranks first even with the lower score
        self.assertEqual(ids[:2], ["CVE-2021-41773", "CVE-2021-42013"])
        self.assertNotIn("PACKETSTORM:164418", ids)
        v = rec["vulns"][0]
        self.assertEqual((v["port"], v["cvss"], v["severity"], v["source"]), (443, 7.5, "high", "nmap-vulners"))
        self.assertTrue(v["info"]["exploit_public"])
        self.assertIn("Apache httpd 2.4.49", v["name"])
        self.assertIn("CVE-2014-0160", ids)
        self.assertIn("smbv1-enabled", ids)
        self.assertEqual(next(x for x in rec["vulns"] if x["vuln_id"] == "smbv1-enabled")["port"], 445)

    def test_command_runs_scripts_in_one_list(self):
        s = {"nmap_vuln_scripts": "1", "vulners_min_cvss": "5", "os_detect_enabled": "0"}
        cmd = scanner._nmap_detail_cmd("198.51.100.7", [443], "standard", s)
        self.assertEqual(cmd.count("--script"), 1)   # one list: the command shows every script
        scripts = cmd[cmd.index("--script") + 1].split(",")
        self.assertEqual(scripts[0], "default")
        self.assertTrue({"vulners", "ssl-heartbleed", "smb-protocols"} <= set(scripts))
        self.assertEqual(cmd[cmd.index("--script-args") + 1], "vulners.mincvss=5")
        self.assertNotIn("-sC", cmd)
        off = scanner._nmap_detail_cmd("198.51.100.7", [443], "standard", {**s, "nmap_vuln_scripts": "0"})
        self.assertNotIn("vulners", off[off.index("--script") + 1])
        self.assertNotIn("--script-args", off)


class MergeRecords(unittest.TestCase):
    def test_a_confirming_engine_is_kept_on_a_passive_cve(self):
        dst = {"ports": [], "vulns": [{"vuln_id": "CVE-2022-22720", "port": 0, "severity": "critical", "cvss": 9.8, "source": "internetdb", "epss": 0.28}]}
        scanner._merge_rec(dst, {"ports": [], "vulns": [{"vuln_id": "CVE-2022-22720", "port": 80, "severity": "critical", "cvss": 9.8,
                                                        "source": "nmap-vulners", "kev": 0, "epss": 0}]})
        self.assertEqual(len(dst["vulns"]), 1)
        v = dst["vulns"][0]
        self.assertEqual(v["port"], 80)
        self.assertEqual(set(v["source"].split("+")), {"internetdb", "nmap-vulners"})
        self.assertEqual(v["epss"], 0.28)

    def test_the_more_severe_report_wins_but_keeps_both_sources(self):
        dst = {"ports": [], "vulns": [{"vuln_id": "x-check", "port": 22, "severity": "low", "cvss": 2.6, "source": "nuclei"}]}
        scanner._merge_rec(dst, {"ports": [], "vulns": [{"vuln_id": "x-check", "port": 22, "severity": "medium", "cvss": 4.3, "source": "nessus"}]})
        v = dst["vulns"][0]
        self.assertEqual((v["severity"], v["cvss"]), ("medium", 4.3))
        self.assertEqual(set(v["source"].split("+")), {"nuclei", "nessus"})


class MergePortless(unittest.TestCase):
    def test_a_portless_claim_after_placement_is_the_same_finding(self):
        dst = {"ports": [], "vulns": [{"vuln_id": "CVE-2017-9798", "port": 80, "severity": "high", "cvss": 7.5, "source": "nmap-vulners"}]}
        scanner._merge_rec(dst, {"ports": [], "vulns": [{"vuln_id": "CVE-2017-9798", "port": 0, "severity": "high", "cvss": 7.5, "source": "internetdb"}]})
        self.assertEqual(len(dst["vulns"]), 1)
        self.assertEqual(dst["vulns"][0]["port"], 80)
        self.assertEqual(set(dst["vulns"][0]["source"].split("+")), {"internetdb", "nmap-vulners"})


class ArtifactText(unittest.TestCase):
    def test_progress_lines_fold_and_stderr_cannot_push_out_the_result(self):
        err = "Starting masscan\n" + "\n".join("rate:  0.00-kpps, 100.00% done, found=3" for _ in range(20000))
        out = "#masscan\nopen tcp 22 198.51.100.7 1\nopen tcp 80 198.51.100.7 1\n# end"
        text, nbytes, truncated = scanner._artifact_text(out, err, 4096)
        self.assertIn("open tcp 22 198.51.100.7", text)
        self.assertIn("19999 earlier progress lines folded", text)
        self.assertLess(len(text), 4096)
        # a huge stderr is cut to a quarter of the cap; stdout keeps the rest
        text, _, truncated = scanner._artifact_text("x" * 100, "e" * 50000, 4096)
        self.assertTrue(truncated)
        self.assertIn("x" * 100, text)


class ArtifactSwitch(unittest.TestCase):
    def test_recording_off_stores_nothing(self):
        job = {"scan_id": None, "artifacts": []}
        with mock.patch.object(scanner.db, "get_settings", return_value={"artifacts_enabled": "0"}), \
             mock.patch.object(scanner.jobctx, "current", return_value=job), \
             mock.patch.object(scanner.jobctx, "current_cancel", return_value=None):
            scanner._record_artifact(["nmap", "-sV", "198.51.100.7"], time.time(), 0, "out", "")
        self.assertEqual(job["artifacts"], [])
        with mock.patch.object(scanner.db, "get_settings", return_value={"artifacts_enabled": "1", "artifact_max_kb": "0"}), \
             mock.patch.object(scanner.jobctx, "current", return_value=job), \
             mock.patch.object(scanner.jobctx, "current_cancel", return_value=None):
            scanner._record_artifact(["nmap", "-sV", "198.51.100.7"], time.time(), 0, "out", "")
        self.assertEqual(len(job["artifacts"]), 1)   # on: the live view gets it


class FindingsDB(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()

    def vuln(self, vid, source, sev="medium", port=22, **kw):
        cols = {"ip": "198.51.100.7", "port": port, "vuln_id": vid, "name": vid, "severity": sev, "cvss": 0, "source": source,
                "info": "{}", "status": "open", "first_seen": "2026-10-01T00:00:00Z", "last_seen": "2026-10-20T00:00:00Z", **kw}
        self.c.execute(f"INSERT INTO vulns({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", list(cols.values()))
        self.c.commit()

    def test_alias_ids_normalise(self):
        self.assertEqual(scanner._norm_vuln_id("nessus-71049"), "ssh-weak-mac-algo")
        self.assertEqual(scanner._norm_vuln_id("cve-2021-41773"), "CVE-2021-41773")
        self.assertEqual(scanner._norm_vuln_id("ssh-cbc-mode-ciphers"), "CVE-2008-5161")
        self.assertEqual(scanner._norm_vuln_id("nessus-99999"), "nessus-99999")

    def test_merge_keeps_one_row_with_both_sources_and_the_remark(self):
        for col in ("ticket_key", "ticket_url", "ticket_status"):   # added by the ticketing module on a live database
            try:
                self.c.execute(f"ALTER TABLE vulns ADD COLUMN {col} TEXT")
            except Exception:  # noqa: BLE001
                pass
        self.vuln("ssh-weak-mac-algo", "nuclei", "low")
        self.vuln("nessus-71049", "nessus", "medium", remark="vendor appliance, accepted", ticket_key="SEC-12")
        self.vuln("nessus-153953", "nessus")            # no canonical row yet: renamed in place
        self.assertEqual(scanner.merge_duplicate_findings(), 2)
        rows = db.rows("SELECT vuln_id, source, severity, remark, ticket_key FROM vulns ORDER BY vuln_id")
        self.assertEqual([r["vuln_id"] for r in rows], ["ssh-weak-mac-algo", "ssh-weakkey-exchange-algo"])
        mac = rows[0]
        self.assertEqual(set(mac["source"].split("+")), {"nessus", "nuclei"})
        self.assertEqual(mac["severity"], "medium")      # the worse of the two
        self.assertEqual((mac["remark"], mac["ticket_key"]), ("vendor appliance, accepted", "SEC-12"))
        self.assertEqual(scanner.merge_duplicate_findings(), 0)   # idempotent

    def test_portless_duplicate_of_a_placed_finding_folds_into_it(self):
        self.vuln("CVE-2017-9798", "internetdb+nmap-vulners", "high", port=80)
        self.vuln("CVE-2017-9798", "internetdb", "high", port=0)
        self.assertEqual(scanner.merge_duplicate_findings(), 1)
        rows = db.rows("SELECT port, source FROM vulns WHERE vuln_id='CVE-2017-9798'")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["port"], 80)
        self.assertEqual(set(rows[0]["source"].split("+")), {"internetdb", "nmap-vulners"})

    def test_backfill_scores_unscored_cves(self):
        self.vuln("CVE-2021-41773", "internetdb", "unknown", port=0)
        self.vuln("CVE-2099-0001", "internetdb", "unknown", port=0)
        fake = {"CVE-2021-41773": {"kev": 1, "epss": 0.97, "cvss": 7.5, "severity": "high", "description": "Path traversal", "remediation": "Upgrade"},
                "CVE-2099-0001": {"kev": 0, "epss": 0, "cvss": None, "severity": None, "description": None}}
        with mock.patch.object(sources, "_kev_epss_nvd", return_value=fake):
            self.assertEqual(sources.backfill_cves({}), 1)
        r = db.one("SELECT cvss, severity, kev, epss, name, remediation FROM vulns WHERE vuln_id='CVE-2021-41773'")
        self.assertEqual((r["cvss"], r["severity"], r["kev"], r["name"], r["remediation"]), (7.5, "high", 1, "Path traversal", "Upgrade"))
        self.assertEqual(db.one("SELECT cvss FROM vulns WHERE vuln_id='CVE-2099-0001'")["cvss"], 0)

    def test_virustotal_verdict_is_stored_flagged_or_not(self):
        clean = {"malicious": 0, "suspicious": 0, "harmless": 61, "undetected": 33, "reputation": 0, "link": "https://vt/x"}
        db.save_intel(self.c, "198.51.100.7", {"virustotal": clean})
        self.c.commit()
        got = db.intel_for(["198.51.100.7", "198.51.100.8"])
        self.assertEqual(set(got), {"198.51.100.7"})
        self.assertEqual(got["198.51.100.7"]["virustotal"]["harmless"], 61)
        db.save_intel(self.c, "198.51.100.7", {"virustotal": {**clean, "malicious": 3}})   # refresh overwrites
        self.c.commit()
        self.assertEqual(db.one("SELECT malicious FROM threat_intel WHERE ip='198.51.100.7'")["malicious"], 3)

    def test_passive_lookup_keeps_unflagged_vt_record(self):
        clean = {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 20, "reputation": 0, "flagged": [], "tags": []}
        with mock.patch.object(sources, "virustotal_ip", return_value=(clean, None)), \
             mock.patch.object(sources, "cached_call", side_effect=lambda ns, k, ttl, fn, *a, **kw: fn()):
            out = sources.passive_lookup("198.51.100.7", {"vt_key": "test", "passive_sources": "virustotal"}, sources=["virustotal"])
        self.assertEqual(out["intel"]["virustotal"]["harmless"], 70)
        self.assertFalse([v for v in out["vulns"] if v["source"] == "virustotal"])   # no finding when nobody flags it


if __name__ == "__main__":
    unittest.main()
