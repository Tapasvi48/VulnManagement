"""BBOT engine tests: parse a recorded BBOT 3.0.2 `--json` run (passive subdomain-enum against scanme.nmap.org,
tests/fixtures/bbot_scanme_passive.jsonl) plus synthetic active-module events. No BBOT binary or network needed:
    python -m pytest tests/easm/test_bbot_engine"""
import json
import os
import unittest
from unittest import mock

from app.easm import bbot_engine, db, evidence, scanner
from tests.easm import test_scan_pipeline as tsp

setUpModule = tsp.setUpModule
tearDownModule = tsp.tearDownModule

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "bbot_scanme_passive.jsonl")
SEED_IP = "45.33.32.156"


def _recorded():
    with open(FIX, encoding="utf-8") as fh:
        return fh.read().splitlines()


def _ev(etype, data=None, data_json=None, module="", dist=0, host="", resolved=(), port=None, tags=(), **kw):
    e = {"type": etype, "id": f"{etype}:x", "scope_distance": dist, "module": module, "tags": list(tags),
         "resolved_hosts": list(resolved)}
    if data is not None:
        e["data"] = data
    if data_json is not None:
        e["data_json"] = data_json
    if host:
        e["host"] = host
    if port is not None:
        e["port"] = port
    e.update(kw)
    return json.dumps(e)


class EvidenceTokenTests(unittest.TestCase):
    def test_passive_module_is_passive(self):
        self.assertEqual(evidence.bbot_token("shodan_idb"), "bbot")
        self.assertEqual(evidence.classify("bbot"), "passive")

    def test_unknown_module_is_never_claimed_active(self):
        self.assertEqual(evidence.bbot_token("some_future_module"), "bbot")
        self.assertEqual(evidence.bbot_token(""), "bbot")

    def test_active_probe_is_active(self):
        self.assertEqual(evidence.bbot_token("http"), "bbot_active")
        self.assertEqual(evidence.classify("bbot_active"), "active")

    def test_portscan_is_discovery_only(self):
        self.assertEqual(evidence.bbot_token("portscan"), "bbot_portscan")
        self.assertEqual(evidence.classify("bbot_portscan"), "unverified")
        self.assertEqual(scanner._port_state("bbot_portscan"), "unverified")
        self.assertEqual(scanner._port_state("bbot"), "claimed")
        self.assertEqual(scanner._port_state("bbot_portscan+nmap"), "open")


class RecordedRunTests(unittest.TestCase):
    """The recorded passive run: Shodan-derived ports/CPEs/CVEs, the seed's DNS records, an ASN one hop out."""

    @classmethod
    def setUpClass(cls):
        cls.p = bbot_engine.parse_events(_recorded())

    def test_seed_dns_name_and_addresses(self):
        self.assertIn("scanme.nmap.org", self.p["subdomains"])
        self.assertIn(SEED_IP, self.p["subdomains"]["scanme.nmap.org"]["ips"])
        self.assertIn({"host": "scanme.nmap.org", "type": "A", "value": SEED_IP}, self.p["dns"])

    def test_open_ports_are_passive_claims(self):
        ports = {port: v for (host, port), v in self.p["ports"].items() if host == "scanme.nmap.org"}
        self.assertEqual(set(ports), {22, 80, 123, 31337})
        for v in ports.values():
            self.assertEqual(v["tokens"], ["bbot"])   # shodan_idb: a database claim, not our measurement

    def test_records_map_to_seed_ip_only(self):
        recs, skipped = bbot_engine.to_records(self.p, in_seed=lambda ip: ip == SEED_IP)
        self.assertEqual(set(recs), {SEED_IP})
        self.assertIn("2600:3c01::f03c:91ff:fe18:bb2f", skipped)  # resolved but not inside the seed
        r = recs[SEED_IP]
        self.assertEqual(r["hostname"], "scanme.nmap.org")
        self.assertEqual({p["port"] for p in r["ports"]}, {22, 80, 123, 31337})
        self.assertTrue(all(scanner._port_state(p["source"]) == "claimed" for p in r["ports"]))
        self.assertEqual(r["web"], [])   # no web record is invented from passive data

    def test_shodan_cve_listing_becves_stay_unrated(self):
        cves = [v for v in self.p["vulns"] if v["vuln_id"].startswith("CVE-")]
        self.assertGreater(len(cves), 10)
        top = next(v for v in cves if v["vuln_id"] == "CVE-2017-3167")
        # a passive database never touched the host, so it cannot rate THIS host: the claim is stored unrated, with
        # the database's own numbers kept as information rather than as the finding's severity
        self.assertEqual(top["severity"], "unknown")
        self.assertEqual(top["cvss"], 0.0)
        self.assertEqual(top["category"], "Known CVE (passive intel)")
        self.assertEqual(top["info"]["database_severity"], "critical")
        self.assertAlmostEqual(top["info"]["database_cvss"], 9.8)
        self.assertEqual(evidence.classify(top["token"]), "passive")

    def test_asn_labels_address_but_is_not_an_asset(self):
        asn = [ip for ip, r in self.p["ips"].items() if r.get("asn")]
        self.assertTrue(asn)
        self.assertEqual(self.p["ips"][asn[0]]["asn"], "AS63949")
        self.assertNotIn("AS63949", self.p["subdomains"])

    def test_technologies_kept_as_events(self):
        techs = {t["technology"] for t in self.p["tech"]}
        self.assertIn("cpe:/a:apache:http_server:2.4.7", techs)
        self.assertTrue(any(e["type"] == "TECHNOLOGY" for e in self.p["events"]))


class SyntheticActiveTests(unittest.TestCase):
    def setUp(self):
        lines = [
            _ev("DNS_NAME", "www.example.com", module="crt", host="www.example.com", resolved=["203.0.113.5"],
                dns_children={"A": ["203.0.113.5"], "CNAME": ["edge.cdn.example.net"]}),
            _ev("DNS_NAME", "evil.other.net", module="crt", dist=1, host="evil.other.net"),   # out of scope
            _ev("OPEN_TCP_PORT", "www.example.com:443", module="portscan", host="www.example.com", port=443,
                resolved=["203.0.113.5"]),
            _ev("PROTOCOL", data_json={"host": "www.example.com", "port": 443, "protocol": "HTTPS"},
                module="fingerprintx", host="www.example.com"),
            _ev("URL", "https://www.example.com/", module="http", host="www.example.com",
                resolved=["203.0.113.5"], tags=["status-200", "cdn-cloudflare"]),
            _ev("TECHNOLOGY", data_json={"host": "www.example.com", "technology": "nginx",
                                         "url": "https://www.example.com/"}, module="http", host="www.example.com"),
            _ev("VULNERABILITY", data_json={"host": "www.example.com", "severity": "HIGH",
                                            "description": "Exposed .git directory", "url": "https://www.example.com/.git/"},
                module="git", host="www.example.com"),
            _ev("FINDING", data_json={"host": "www.example.com", "description": "Login page found"},
                module="hunt", host="www.example.com"),
            _ev("EMAIL_ADDRESS", "Admin@Example.com", module="emailformat"),
            _ev("STORAGE_BUCKET", data_json={"name": "example-assets", "url": "https://example-assets.s3.amazonaws.com"},
                module="bucket_amazon", host="example-assets.s3.amazonaws.com"),
            _ev("URL_UNVERIFIED", "https://www.example.com/old", module="wayback"),
            "not json at all",
        ]
        self.p = bbot_engine.parse_events(lines)

    def test_out_of_scope_dropped(self):
        self.assertNotIn("evil.other.net", self.p["subdomains"])
        self.assertEqual(self.p["out_of_scope"], 1)
        self.assertEqual(self.p["unverified_urls"], 1)

    def test_active_port_web_and_vulns(self):
        recs, _ = bbot_engine.to_records(self.p, in_seed=lambda ip: ip == "203.0.113.5")
        r = recs["203.0.113.5"]
        port = r["ports"][0]
        self.assertEqual((port["port"], port["service"]), (443, "https"))
        self.assertEqual(scanner._port_state(port["source"]), "open")   # portscan + fingerprintx measured it
        w = r["web"][0]
        self.assertEqual((w["port"], w["scheme"], w["status"], w["cdn"], w["tech"]), (443, "https", 200, "cloudflare", ["nginx"]))
        self.assertEqual(evidence.classify(w["source"]), "active")
        sev = {v["name"]: v["severity"] for v in r["vulns"]}
        self.assertEqual(sev["Exposed .git directory"], "high")
        self.assertEqual(sev["Login page found"], "info")
        self.assertTrue(all(v["vuln_id"].startswith("bbot-") for v in r["vulns"]))

    def test_exclusions_drop_addresses(self):
        recs, skipped = bbot_engine.to_records(self.p, in_seed=lambda ip: True, excluded=lambda ip: ip == "203.0.113.5")
        self.assertEqual(recs, {})
        self.assertIn("203.0.113.5", skipped)

    def test_emails_dns_and_unmapped_types(self):
        self.assertEqual(self.p["emails"], {"admin@example.com": "emailformat"})
        self.assertIn({"host": "www.example.com", "type": "CNAME", "value": "edge.cdn.example.net"}, self.p["dns"])
        self.assertTrue(any(e["type"] == "STORAGE_BUCKET" and e["evidence"] == "active" for e in self.p["events"]))

    def test_url_event_without_a_url_is_dropped(self):
        # measured on 45.33.32.156: BBOT's http module emitted URL with data=None, which became a web row on port 80
        # with no host and the literal string "None" in the recon table
        p = bbot_engine.parse_events([
            _ev("URL", None, module="http", host="www.example.com", resolved=["203.0.113.5"], tags=["status-200"]),
            _ev("URL", None, data_json={"url": "http://www.example.com/"}, module="http", host="www.example.com",
                resolved=["203.0.113.5"], tags=["status-200"]),
        ])
        self.assertEqual([("www.example.com", 80)], list(p["web"]))     # the URL-less event was dropped, this one kept
        self.assertEqual(p["web"][("www.example.com", 80)]["url"], "http://www.example.com/")
        self.assertTrue(all(e["data"] != "None" for e in p["events"]))


class CommandTests(unittest.TestCase):
    def test_passive_by_default(self):
        cmd = bbot_engine.build_cmd("scanme.nmap.org", {}, False, "/tmp/o", "n")
        self.assertIn("-rf", cmd)
        self.assertEqual(cmd[cmd.index("-rf") + 1], "passive")
        self.assertEqual(cmd[cmd.index("-p") + 1], "subdomain-enum")
        self.assertIn("--json", cmd)
        self.assertIn("portscan", cmd[cmd.index("-em"):])

    def test_active_only_when_allowed(self):
        cmd = bbot_engine.build_cmd("scanme.nmap.org", {"bbot_preset": "web"}, True, "/tmp/o", "n")
        self.assertNotIn("-rf", cmd)

    def test_curated_profile_passive_when_active_is_off(self):
        cmd = bbot_engine.build_cmd("x.com", {"bbot_preset": "aether-free"}, False, "/o", "n")
        self.assertNotIn("-p", cmd)                       # the curated profile is a module list, not a BBOT preset
        mods = cmd[cmd.index("-m") + 1:cmd.index("-ef")]
        self.assertIn("azure_tenant", mods)
        self.assertNotIn("baddns", mods)                  # active modules are not even requested without bbot_active
        self.assertEqual(cmd[cmd.index("-rf") + 1], "passive")
        ef = cmd[cmd.index("-ef") + 1:]
        self.assertEqual(cmd.count("-ef"), 1)             # one flag: a second -ef would replace the first
        for flag in ("invasive", "loud", "active"):
            self.assertIn(flag, ef)

    def test_curated_profile_adds_safe_active_modules_when_allowed(self):
        # the covering engines are switched off here, or their modules would be dropped as duplicates (see
        # test_modules_covered_by_an_enabled_engine_are_dropped)
        s = {"bbot_preset": "aether-free", "takeover_enabled": "0", "tlsx_enabled": "0", "sslscan_enabled": "0",
             "testssl_enabled": "0"}
        cmd = bbot_engine.build_cmd("x.com", s, True, "/o", "n")
        self.assertNotIn("-rf", cmd)
        mods = cmd[cmd.index("-m") + 1:cmd.index("-ef")]
        self.assertIn("baddns", mods)
        self.assertIn("badsecrets", mods)
        ef = cmd[cmd.index("-ef") + 1:]
        self.assertIn("invasive", ef)
        self.assertIn("loud", ef)
        self.assertNotIn("active", ef)
        for never in ("lightfuzz", "legba", "medusa", "dnsbrute", "portscan", "nuclei"):
            self.assertNotIn(never, mods)

    def test_modules_covered_by_an_enabled_engine_are_dropped(self):
        kept, dropped = bbot_engine.extra_modules({"bbot_preset": "aether-free"}, allow_active=True)
        for dup in ("crt_db", "myssl", "sslcert", "baddns", "baddns_direct", "baddns_zone"):
            self.assertIn(dup, dropped)                    # crt.sh / subfinder, the TLS engines, the takeover check
            self.assertNotIn(dup, kept)
        for extra in ("subdomaincenter", "azure_tenant", "badsecrets", "google_playstore"):
            self.assertIn(extra, kept)                     # nothing else in the pipeline produces these
        self.assertIn("crt.sh / subfinder", dropped["crt_db"])

    def test_a_module_comes_back_when_its_covering_engine_is_off(self):
        off = {"subfinder_enabled": "0", "amass_enabled": "0", "passive_sources": "internetdb"}
        _kept, dropped = bbot_engine.extra_modules(off, allow_active=False)
        self.assertNotIn("crt_db", dropped)                # nobody else queries certificate transparency now
        kept2, dropped2 = bbot_engine.extra_modules({**off, "passive_sources": "internetdb,crtsh"}, False)
        self.assertIn("crt_db", dropped2)
        self.assertNotIn("crt_db", kept2)

    def test_a_user_module_is_never_dropped_as_a_duplicate(self):
        cmd = bbot_engine.build_cmd("x.com", {"bbot_preset": "aether-free", "bbot_modules": "crt_db"}, False, "/o", "n")
        self.assertIn("crt_db", cmd)                        # an explicit request beats the overlap rule

    def test_preset_paths_and_flags_rejected(self):
        cmd = bbot_engine.build_cmd("x.com", {"bbot_preset": "../../etc/evil.yml,--force,subdomain-enum"}, False, "/o", "n")
        i = cmd.index("-p")
        self.assertEqual(cmd[i + 1], "subdomain-enum")
        self.assertNotIn("--force", cmd)

    def test_blacklist_from_exclusions(self):
        ex = scanner.Exclusions({"scan_exclusions": "10.0.0.0/30, 10.0.1.1-10.0.1.2"}, attributed=["198.51.100.7"])
        bl = bbot_engine.blacklist(ex, ["partner.example.com"])
        self.assertIn("10.0.0.0/30", bl)
        self.assertIn("10.0.1.1/32", bl)
        self.assertIn("198.51.100.7", bl)
        self.assertIn("partner.example.com", bl)
        cmd = bbot_engine.build_cmd("x.com", {}, False, "/o", "n", bl)
        self.assertIn("-b", cmd)

    def test_eligibility(self):
        self.assertEqual(bbot_engine.eligible({"value": "scanme.nmap.org"})[0], "scanme.nmap.org")
        # measured on 45.33.32.156: 23 s of BBOT returned 1 port, 1 web record and 4 events, all already known —
        # its sources are keyed by domain name, so an address seed is pure cost
        self.assertIsNone(bbot_engine.eligible({"value": SEED_IP})[0])
        self.assertIn("domain name", bbot_engine.eligible({"value": SEED_IP})[1])
        self.assertIsNone(bbot_engine.eligible({"value": "10.0.0.0/16"})[0])
        self.assertIsNone(bbot_engine.eligible({"value": "10.0.0.1-10.0.0.9"})[0])


class PipelineStepTests(tsp.DBTestCase):
    """What the scan does with one BBOT run: a budget cut is a note, a broken engine is a degradation, and an
    address seed never reaches BBOT at all. run_seed is stubbed — no BBOT binary, no network."""

    def setUp(self):
        super().setUp()
        self.p = [mock.patch.object(bbot_engine, "exe", return_value="/opt/bbot/bin/bbot"),
                  mock.patch.object(bbot_engine, "attributed_out_hosts", return_value=[])]
        for p in self.p:
            p.start()

    def tearDown(self):
        for p in self.p:
            p.stop()
        super().tearDown()

    def _step(self, value, s=None, run_seed=None):
        tid = self.add_target(value, authorized=1)
        kind = db.parse_scope(value)[0]
        by_target = {tid: ({"value": value, "kind": kind, "authorized": 1}, [])}
        s = s or dict(self.s, bbot_preset="aether-free")
        if run_seed is None:
            def run_seed(*a, **kw):
                return bbot_engine.parse_events([]), "", 0, []
        with mock.patch.object(bbot_engine, "run_seed", side_effect=run_seed):
            return bbot_engine.pipeline_step(by_target, s, None, 1, lambda ip: tid,
                                             lambda ip, r: None, lambda ip, partial=False: None,
                                             lambda t, f, sc=None: 0)

    def test_budget_cut_is_a_note_not_a_degradation(self):
        def timed_out(*a, **kw):
            return bbot_engine.parse_events([]), "bbot timed out after 180s (partial results kept)", 180, []
        notes, ran, errors = self._step("airtel.com", run_seed=timed_out)
        self.assertEqual(errors, [], "a budget cut must not make the scan DEGRADED")
        self.assertIn("budget", " | ".join(notes))
        self.assertIn("bbot", ran)          # it did answer, with what it got round to
        self.assertIsNone(db.one("SELECT 1 FROM scan_engine_failures WHERE engine='bbot'"))

    def test_a_broken_engine_still_degrades(self):
        def boom(*a, **kw):
            return bbot_engine.parse_events([]), "bbot exited 1: no such option", 0, []
        notes, ran, errors = self._step("airtel.com", run_seed=boom)
        self.assertTrue(errors and "bbot exited" in errors[0])
        self.assertNotIn("bbot", ran)
        self.assertEqual(db.one("SELECT status FROM scan_engine_failures WHERE engine='bbot'")["status"], "failed")

    def test_an_address_seed_is_skipped_before_any_run(self):
        seen = []

        def spy(*a, **kw):
            seen.append(a)
            return bbot_engine.parse_events([]), "", 0, []
        notes, _ran, errors = self._step(SEED_IP, run_seed=spy)
        self.assertEqual(seen, [], "BBOT ran on an address seed")
        self.assertIn("BBOT skipped", " | ".join(notes))
        self.assertEqual(errors, [])

    def test_the_drop_is_reported_to_the_scan(self):
        s = dict(self.s, bbot_preset="aether-free", passive_sources="crtsh,internetdb")
        notes, _ran, _err = self._step("airtel.com", s=s)
        joined = " | ".join(notes)
        self.assertIn("BBOT modules not run, already covered", joined)
        for m in ("crt_db", "myssl"):        # the two crt.sh mirrors in the passive profile
            self.assertIn(m, joined)
        self.assertNotIn("baddns", joined)   # an active module is not "dropped" when passive-only never asked for it
        keep, dropped = bbot_engine.extra_modules(s)
        self.assertIn("azure_tenant", keep)
        self.assertIn("crt_db", dropped)


if __name__ == "__main__":
    unittest.main()