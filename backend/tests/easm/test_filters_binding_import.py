"""Vulnerability column filters (each value on its own, on the server), seeds pinned to a scanner, deleting a seed
stops its scans, the scanner-export import templates and the editable nmap port lists."""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from fastapi import HTTPException

from app.easm import db, remote, scanner, server

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-filters-")
    _ORIG = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


class Base(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"f-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        c = db.get_conn()
        self.tid = c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
                             " VALUES ('seed','ip','203.0.113.5',1,1,0,16,?)", (db.iso(),)).lastrowid
        c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, hostname, first_seen, last_seen) VALUES ('203.0.113.5', ?, ?, 1, 'edge.example', ?, ?)",
                  (db.ip_to_num("203.0.113.5"), self.tid, db.iso(), db.iso()))
        rows = [  # port, id, severity, source, status, kev, epss, category, cvss
            (80, "CVE-2021-41773", "critical", "nmap-vulners", "open", 1, 0.9, "Known CVE", 9.8),
            (443, "CVE-2023-0001", "high", "nessus", "in-progress", 0, 0.6, "Nessus", 7.5),
            (443, "weak-tls", "medium", "testssl", "fixed", 0, 0.0, "TLS", 5.0),
            (22, "CVE-2018-15473", "medium", "internetdb", "open", 0, 0.1, "Known CVE", 5.3),
        ]
        for port, vid, sev, src, st, kev, epss, cat, cvss in rows:
            c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, kev, epss, category, first_seen, last_seen)
                         VALUES ('203.0.113.5',?,?,?,?,?,?,?,?,?,?,?,?)""", (port, vid, vid, sev, cvss, src, st, kev, epss, cat, db.iso(), db.iso()))
        c.commit()

    def vulns(self, **q):
        req = mock.MagicMock()
        req.query_params = {"evidence": "", **q}
        return server.vulns(req)


class VulnFilters(Base):
    def test_status_values_are_separate_and_combinable(self):
        self.assertEqual(self.vulns(status="open")["total"], 2)
        self.assertEqual(self.vulns(status="in-progress")["total"], 1)
        self.assertEqual(self.vulns(status="open|fixed")["total"], 3)
        self.assertEqual(self.vulns(status="all")["total"], 4)

    def test_each_column_filters_on_its_own_values(self):
        self.assertEqual({r["vuln_id"] for r in self.vulns(status="all", exploit="kev")["rows"]}, {"CVE-2021-41773"})
        self.assertEqual({r["vuln_id"] for r in self.vulns(status="all", exploit="likely")["rows"]}, {"CVE-2023-0001"})
        self.assertEqual(self.vulns(status="all", exploit="no")["total"], 2)
        self.assertEqual(self.vulns(status="all", category="TLS|Nessus")["total"], 2)
        self.assertEqual(self.vulns(status="all", source="nessus|testssl")["total"], 2)
        self.assertEqual(self.vulns(status="all", asset="edge.example")["total"], 4)
        self.assertEqual(self.vulns(status="all", asset="198.51.100")["total"], 0)

    def test_severity_tiles_follow_every_other_filter(self):
        d = self.vulns(status="all", source="nessus|testssl", severity="high")
        self.assertEqual(d["total"], 1)
        self.assertEqual((d["counts"]["total"], d["counts"]["high"], d["counts"]["medium"]), (2, 1, 1))


class SeedPinnedToScanner(Base):
    def setUp(self):
        super().setUp()
        self.node, _tok = remote.create_node("probe-a", "tester")

    def test_a_pinned_seed_is_scanned_by_its_scanner(self):
        server.edit_target(self.tid, {"scanner_id": self.node["id"]})
        jid = scanner.run_scan(self.tid, None, trigger="manual", mode="full", policy="ondemand")
        self.assertLess(jid, 0)
        self.assertEqual(db.one("SELECT node_id FROM remote_jobs WHERE id=?", (-jid,))["node_id"], self.node["id"])
        self.assertFalse([j for j in scanner.jobs_snapshot() if j.get("running")])

    def test_unknown_scanner_is_refused_and_empty_unpins(self):
        with self.assertRaises(HTTPException):
            server.edit_target(self.tid, {"scanner_id": 9999})
        server.edit_target(self.tid, {"scanner_id": self.node["id"]})
        server.edit_target(self.tid, {"scanner_id": ""})
        self.assertIsNone(db.one("SELECT scanner_id FROM targets WHERE id=?", (self.tid,))["scanner_id"])

    def test_deleting_a_seed_cancels_its_queued_scan_and_drops_a_late_result(self):
        server.edit_target(self.tid, {"scanner_id": self.node["id"]})
        rid = -scanner.run_scan(self.tid, None, trigger="manual", mode="full", policy="ondemand")
        out = server.del_target(self.tid)
        self.assertEqual(out["stopped_scans"], 1)
        self.assertEqual(db.one("SELECT status FROM remote_jobs WHERE id=?", (rid,))["status"], "cancelled")
        self.assertIsNone(db.one("SELECT 1 FROM targets WHERE id=?", (self.tid,)))

    def test_a_late_upload_for_a_deleted_seed_recreates_nothing(self):
        server.edit_target(self.tid, {"scanner_id": self.node["id"]})
        rid = -scanner.run_scan(self.tid, None, trigger="manual", mode="full", policy="ondemand")
        db.get_conn().execute("UPDATE remote_jobs SET status='running' WHERE id=?", (rid,))
        db.get_conn().execute("DELETE FROM targets WHERE id=?", (self.tid,))
        db.get_conn().execute("DELETE FROM hosts")
        db.get_conn().commit()
        res = remote.finish(self.node, rid, {"ok": True, "payload": {"hosts": [{"ip": "203.0.113.5"}], "ports": [], "vulns": []}})
        self.assertTrue(res.get("discarded"))
        self.assertIsNone(db.one("SELECT 1 FROM hosts WHERE ip='203.0.113.5'"))


class ImportTemplates(Base):
    def imp(self, fmt, text):
        return server.import_nessus({"format": fmt, "csv": text})

    def test_qualys_report_with_preamble(self):
        text = '"Report","x"\n\n"IP","QID","Title","Severity","Port","CVE ID","CVSS Base","Solution"\n' \
               '"198.51.100.7","38170","Cert mismatch","3","443","","5.0","Fix"\n"198.51.100.7","1","Info only","1","0","","0",""\n'
        r = self.imp("qualys-csv", text)
        self.assertEqual((r["findings"], r["informational_skipped"]), (1, 1))
        self.assertEqual(db.one("SELECT source, severity FROM vulns WHERE vuln_id='qualys-38170'")["source"], "qualys")

    def test_nessus_xml_keeps_the_cve(self):
        x = ('<NessusClientData_v2><Report><ReportHost name="198.51.100.8"><ReportItem port="443" severity="4" pluginID="1" '
             'pluginName="RCE"><cve>CVE-2022-0001</cve><cvss3_base_score>9.8</cvss3_base_score></ReportItem></ReportHost></Report></NessusClientData_v2>')
        self.assertEqual(self.imp("nessus-xml", x)["findings"], 1)
        self.assertEqual(db.one("SELECT severity FROM vulns WHERE vuln_id='CVE-2022-0001'")["severity"], "critical")

    def test_openvas_csv_and_a_mismatched_template(self):
        o = "IP,Port,CVSS,Severity,NVT Name,NVT OID,CVEs\n198.51.100.9,22,5.3,Medium,Weak SSH,1.3.6.1.4.1.25623.1.0.1,\n"
        self.assertEqual(self.imp("openvas-csv", o)["findings"], 1)
        with self.assertRaises(HTTPException):
            self.imp("qualys-csv", "no,header\n1,2\n")
        with self.assertRaises(HTTPException):
            self.imp("made-up", o)


class PortLists(Base):
    def test_port_list_parsing_and_override(self):
        self.assertEqual(scanner.port_list("22, 80-82 junk 70000"), [22, 80, 81, 82])
        self.assertEqual(scanner.tcp_major_ports({"tcp_major_ports": ""}), list(scanner.TCP_MAJOR_PORTS))
        self.assertEqual(scanner.udp_major_ports({"udp_major_ports": "53,161"}), [53, 161])
        self.assertEqual(server._validate_setting("udp_major_ports", "161, 53, 53"), "53,161")
        with self.assertRaises(HTTPException):
            server._validate_setting("tcp_major_ports", "none")
        self.assertIn("-p 53,161", " ".join(scanner._nmap_udp_cmd("198.51.100.1", {"udp_major_ports": "53,161"})[0]))


class RangeFullSweep(Base):
    def sweep(self, one_stage_max, known_ip=None):
        """Run a full scan of 45.33.32.0/30 where no host answers a top port; return (top-port calls, full calls)."""
        db.set_settings({"full_sweep_one_stage_max": str(one_stage_max)})
        c = db.get_conn()
        tid = c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
                        " VALUES ('range','cidr','45.33.32.0/30',1,1,0,16,?)", (db.iso(),)).lastrowid
        if known_ip:
            c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen) VALUES (?, ?, ?, 1, ?, ?)",
                      (known_ip, db.ip_to_num(known_ip), tid, db.iso(), db.iso()))
        c.commit()
        top, full = [], []

        def fake_disc(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
            if ports is None:          # all 65,535 ports
                full.append(value)
                return {"45.33.32.2": {30000: {"masscan"}}}, []
            top.append(value)
            return {}, []              # no host answers a top port
        with mock.patch.object(scanner, "have", side_effect=lambda t: t in ("nmap", "masscan")), \
             mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", return_value={}), \
             mock.patch.object(scanner, "_nmap_udp", return_value={}), \
             mock.patch.object(scanner, "_run_nuclei", return_value=({}, set())), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch.object(scanner.enrich, "enrich_host", return_value={"ports": [], "vulns": [], "web": [], "failed": set()}), \
             mock.patch.object(scanner.enrich, "mirror_site"), \
             mock.patch.object(scanner.sources, "passive_many", return_value=[]), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner.notify, "dispatch", return_value={}):
            job = scanner._new_job("t", "full", tid)
            scanner._worker(job, tid, None, "manual", "full", [], False, "ondemand")
        return top, full

    def test_a_small_range_gets_one_full_pass_over_every_address(self):
        """Up to full_sweep_one_stage_max addresses: no top-port stage that could skip a host listening only on 30000."""
        top, full = self.sweep(256)
        self.assertEqual(top, [])
        self.assertEqual(len(full), 1)
        self.assertEqual(set(full[0].split()), {"45.33.32.1", "45.33.32.2"})   # the range's usable addresses, every port

    def test_a_large_range_still_sweeps_the_hosts_it_already_knows(self):
        """Above the limit it is two-stage; a known host with no top port open must still get the full sweep."""
        top, full = self.sweep(1, known_ip="45.33.32.2")
        self.assertTrue(top)
        self.assertTrue(any("45.33.32.2" in v.split() for v in full), full)


if __name__ == "__main__":
    unittest.main()
