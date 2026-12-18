"""Attribution engine tests: pivots, scoring, exclusions and the review queue. Uses a throw-away SQLite file;
RDAP and PTR lookups are mocked, so nothing leaves the test process.
    python -m unittest discover -s easm/tests -t .
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from app.easm import attribution, db

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-attr-test-")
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


REG = {"example.com": {"org": "Example Corp", "email": "dns@example.com"},
       "example-shop.net": {"org": "Example Corp", "email": "dns@example.com"}}


def fake_rdap(domain, lookup=False):
    return REG.get(attribution.registrable(domain), {})


class HelperTests(unittest.TestCase):
    def test_registrable(self):
        self.assertEqual(attribution.registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(attribution.registrable("*.www.Example.com."), "example.com")
        self.assertEqual(attribution.registrable("203.0.113.1"), "")
        self.assertEqual(attribution.registrable("not a host"), "")

    def test_providers(self):
        self.assertTrue(attribution.is_provider("ns1.cloudflare.com"))
        self.assertTrue(attribution.is_provider("ns-12.awsdns-01.org"))
        self.assertFalse(attribution.is_provider("ns1.example-dns.org"))

    def test_score_is_noisy_or_over_pivot_types(self):
        r = [{"pivot": "cert_san", "weight": 0.55}, {"pivot": "cert_san", "weight": 0.55}, {"pivot": "rdap_email", "weight": 0.8}]
        self.assertEqual(attribution.score(r), 91)          # 1 - 0.45*0.2, the repeated pivot counted once
        self.assertEqual(attribution.confidence(91), "high")
        self.assertEqual(attribution.confidence(50), "medium")
        self.assertEqual(attribution.confidence(10), "low")

    def test_split_ips(self):
        self.assertEqual(attribution.split_ips("1.1.1.1, 2.2.2.2"), ["1.1.1.1", "2.2.2.2"])
        self.assertEqual(attribution.split_ips('["1.1.1.1"]'), ["1.1.1.1"])
        self.assertEqual(attribution.split_ips(None), [])


class EngineTests(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        attribution.ensure()
        c = self.c = db.get_conn()
        t = db.iso()
        c.execute("INSERT INTO targets(id, label, kind, value, authorized, enabled, schedule_minutes, created_at) VALUES (1,'ex','host','example.com',1,1,60,?)", (t,))
        c.execute("INSERT INTO targets(id, label, kind, value, authorized, enabled, schedule_minutes, created_at) VALUES (2,'net','cidr','198.51.100.0/24',1,1,60,?)", (t,))
        c.execute("INSERT INTO hosts(ip, target_id, hostname, up) VALUES ('203.0.113.10', 1, 'web.example.com', 1)")
        tls = {"subject": "example.com", "sans": ["example.com", "www.example.com", "example-shop.net", "*.cdn.cloudflare.net"], "org": "Example Corp"}
        c.execute("INSERT INTO ports(ip, port, proto, state, tls) VALUES ('203.0.113.10', 443, 'tcp', 'open', ?)", (json.dumps(tls),))
        c.execute("INSERT INTO web(ip, port, url, favicon_hash) VALUES ('203.0.113.10', 443, 'https://example.com/', 12345)")
        # a host under another seed: same favicon, and another with the same certificate organisation
        c.execute("INSERT INTO hosts(ip, target_id, hostname, up) VALUES ('198.51.100.7', 2, 'portal.example-portal.com', 1)")
        c.execute("INSERT INTO web(ip, port, url, favicon_hash) VALUES ('198.51.100.7', 443, 'https://portal.example-portal.com/', 12345)")
        c.execute("INSERT INTO hosts(ip, target_id, up) VALUES ('198.51.100.8', 2, 1)")
        c.execute("INSERT INTO ports(ip, port, proto, state, tls) VALUES ('198.51.100.8', 443, 'tcp', 'open', ?)",
                  (json.dumps({"subject": "exampleapps.com", "org": "Example Corp, Inc."}),))
        # DNS: self-managed NS shared with another domain, a provider NS that must be ignored, a name outside scope
        for host, typ, val in (("example.com", "NS", "ns1.example-dns.org"), ("example.com", "NS", "ns1.cloudflare.com"),
                               ("example.com", "MX", "10 mail.example.com."), ("api.example.com", "A", "192.0.2.55"),
                               ("www.example.com", "A", "203.0.113.10")):
            c.execute("INSERT INTO dns_records(target_id, host, type, value) VALUES (1,?,?,?)", (host, typ, val))
        c.execute("INSERT INTO dns_records(target_id, host, type, value) VALUES (2,'brandx.io','NS','ns1.example-dns.org')")
        c.execute("INSERT INTO dns_records(target_id, host, type, value) VALUES (2,'unrelated.io','NS','ns1.cloudflare.com')")
        c.execute("INSERT INTO identities(target_id, value, type, source) VALUES (1,'security@example-group.com','email','web page')")
        c.execute("INSERT INTO identities(target_id, value, type, source) VALUES (1,'someone@gmail.com','email','web page')")
        c.commit()
        self._r = mock.patch.object(attribution, "_rdap_registrant", side_effect=fake_rdap)
        self._r.start()

    def tearDown(self):
        self._r.stop()

    def cands(self, **kw):
        return {(x["kind"], x["value"]): x for x in attribution.propose(1, **kw)}

    def pivots(self, c):
        return {r["pivot"] for r in c["reasons"]}

    def test_pivots(self):
        cs = self.cands()
        shop = cs[("domain", "example-shop.net")]
        self.assertTrue({"cert_san", "rdap_email", "rdap_org"} <= self.pivots(shop))
        self.assertEqual(shop["confidence"], "high")
        self.assertIn("favicon", self.pivots(cs[("domain", "example-portal.com")]))
        self.assertIn("cert_org", self.pivots(cs[("domain", "exampleapps.com")]))
        self.assertIn("ns", self.pivots(cs[("domain", "brandx.io")]))
        self.assertIn("ns_self", self.pivots(cs[("domain", "example-dns.org")]))
        self.assertIn("dns_resolution", self.pivots(cs[("ip", "192.0.2.55")]))
        self.assertIn("email_domain", self.pivots(cs[("domain", "example-group.com")]))
        for c in cs.values():
            self.assertTrue(c["reasons"])
            self.assertTrue(0 < c["score"] <= 100)

    def test_exclusions(self):
        cs = self.cands()
        keys = {v for _, v in cs}
        for never in ("example.com", "cloudflare.net", "cloudflare.com", "unrelated.io", "gmail.com",
                      "198.51.100.7", "198.51.100.8", "203.0.113.10"):
            self.assertNotIn(never, keys)

    def test_sorted_best_first(self):
        scores = [x["score"] for x in attribution.propose(1)]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_shared_certificate_is_weak(self):
        sans = [f"tenant{i}.com" for i in range(40)] + ["example.com"]
        self.c.execute("UPDATE ports SET tls=? WHERE ip='203.0.113.10'", (json.dumps({"subject": "cdn", "sans": sans}),))
        self.c.commit()
        c = self.cands()[("domain", "tenant3.com")]
        self.assertEqual(self.pivots(c), {"cert_san_shared"})
        self.assertEqual(c["confidence"], "low")

    def test_resolution_through_cdn_cname_is_weak(self):
        self.c.execute("INSERT INTO dns_records(target_id, host, type, value) VALUES (1,'cdn.example.com','CNAME','cdn.example.com.edgekey.net.')")
        self.c.execute("INSERT INTO dns_records(target_id, host, type, value) VALUES (1,'cdn.example.com','A','192.0.2.77')")
        self.c.commit()
        c = self.cands()[("ip", "192.0.2.77")]
        self.assertEqual(self.pivots(c), {"dns_resolution_cdn"})
        self.assertEqual(c["confidence"], "low")

    def test_lookup_off_sends_nothing(self):
        with mock.patch.object(attribution, "_ptr") as ptr, mock.patch("socket.gethostbyaddr") as gh:
            self.cands()
        ptr.assert_not_called()
        gh.assert_not_called()

    def test_ptr_used_only_with_lookup(self):
        with mock.patch.object(attribution, "_ptr", return_value="api.example.com") as ptr:
            c = self.cands(lookup=True)[("ip", "192.0.2.55")]
        ptr.assert_called()
        self.assertIn("rdns", self.pivots(c))

    def test_queue_and_review(self):
        res = attribution.run(1)
        self.assertGreater(res["new"], 0)
        q = attribution.queue()
        self.assertEqual(q["counts"]["pending"], res["proposed"])
        n_targets = db.one("SELECT COUNT(*) n FROM targets")["n"]
        shop = next(r for r in q["rows"] if r["value"] == "example-shop.net")
        ip = next(r for r in q["rows"] if r["value"] == "192.0.2.55")

        # a decision alone never adds a seed
        out = attribution.review(ip["id"], "third-party")
        self.assertFalse(out["seed_created"])
        with self.assertRaises(ValueError):
            attribution.review(ip["id"], "out-of-scope", create_seed=True)
        out = attribution.review(shop["id"], "owned")
        self.assertIsNone(out["target_id"])
        self.assertEqual(db.one("SELECT COUNT(*) n FROM targets")["n"], n_targets)

        # explicit create: authorised, no repeat schedule, no scan started
        from app.easm import scanner
        with mock.patch.object(scanner, "run_scan") as rs:
            out = attribution.review(shop["id"], "owned", create_seed=True, reviewer="alice")
        rs.assert_not_called()
        t = db.one("SELECT * FROM targets WHERE id=?", (out["target_id"],))
        self.assertEqual((t["value"], t["kind"], t["authorized"], t["schedule_minutes"]), ("example-shop.net", "host", 1, 0))
        self.assertEqual(out["candidate"]["reviewed_by"], "alice")

        # re-running keeps decisions and refreshes evidence only
        again = attribution.run(1)
        self.assertEqual(again["new"], 0)
        self.assertEqual(db.one("SELECT status FROM attribution_candidates WHERE id=?", (ip["id"],))["status"], "third-party")
        self.assertEqual(db.one("SELECT status FROM attribution_candidates WHERE id=?", (shop["id"],))["status"], "owned")

    def test_routes(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        app = FastAPI()
        app.include_router(attribution.router)
        cl = TestClient(app)
        r = cl.post("/api/easm/attribution/run", json={"seed_id": 1})
        self.assertEqual(r.status_code, 200)
        self.assertGreater(r.json()["proposed"], 0)
        rows = cl.get("/api/easm/attribution/candidates").json()["rows"]
        cid = rows[0]["id"]
        self.assertEqual(cl.post(f"/api/easm/attribution/candidates/{cid}", json={"status": "owned", "create_seed": True}).status_code, 400)
        self.assertEqual(cl.post(f"/api/easm/attribution/candidates/{cid}", json={"status": "bogus"}).status_code, 400)
        self.assertEqual(cl.post("/api/easm/attribution/candidates/99999", json={"status": "owned"}).status_code, 404)
        ok = cl.post(f"/api/easm/attribution/candidates/{cid}", json={"status": "owned", "create_seed": True, "confirm": True})
        self.assertEqual(ok.status_code, 200)
        self.assertTrue(ok.json()["seed_created"])
        self.assertEqual(cl.post("/api/easm/attribution/run", json={"seed_id": 999}).status_code, 404)


if __name__ == "__main__":
    unittest.main()
