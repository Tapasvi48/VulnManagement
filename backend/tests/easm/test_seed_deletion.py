"""Deleting a seed (easm/server.py `del_target`). Everything that describes only the removed seed has to go with it:
host/port/vuln/web evidence, the identity table and BBOT's raw event log (both keyed by target_id), and the
attribution queue, which keys on the seed and would otherwise keep asking the operator to review an organisation
they deleted. `hosts.ip` is unique, so the surviving seed's evidence must never be touched. Throw-away SQLite only.
Run:
    python -m unittest discover -s easm/tests -t .
"""
import os
import shutil
import tempfile
import time
import unittest

from app.easm import attribution, bbot_engine, db, server

_TMP = None
_ORIG_DB = None

MINE = "203.0.113.11"       # the address belonging to the seed being deleted
THEIRS = "203.0.113.10"     # the other seed's address


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-delseed-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _close_conn()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close_conn():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


class SeedDeletionTests(unittest.TestCase):
    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db.init_db()
        bbot_engine.ensure_schema()
        attribution.ensure()
        self.c = db.get_conn()
        self.mine = self.seed(MINE)
        self.theirs = self.seed(THEIRS)
        for ip, tid in ((MINE, self.mine), (THEIRS, self.theirs)):
            self.c.execute("INSERT INTO hosts(ip, target_id, up) VALUES (?,?,1)", (ip, tid))
            self.c.execute("INSERT INTO ports(ip, port, proto, state, source) VALUES (?,80,'tcp','open','nmap')", (ip,))
            self.c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, source)"
                           " VALUES (?,80,'CVE-2020-0001','Old','high','nuclei')", (ip,))
            self.c.execute("INSERT INTO web(ip, port, scheme, url, status, source) VALUES (?,80,'http',?,'200','httpx')",
                           (ip, f"http://{ip}/"))
            self.c.execute("INSERT INTO identities(target_id, value, type, source) VALUES (?,?,'email','bbot')", (tid, f"who@{ip}"))
            self.c.execute("INSERT INTO bbot_events(target_id, type, data) VALUES (?, 'IP_ADDRESS', ?)", (tid, ip))
            self.c.execute("INSERT INTO attribution_candidates(seed_id, kind, value) VALUES (?, 'ip', ?)", (tid, ip))
        self.c.commit()

    def tearDown(self):
        _close_conn()

    def seed(self, value):
        cur = self.c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, created_at)"
                             " VALUES (?,'ip',?,1,1,60,?)", (value, value, db.iso()))
        self.c.commit()
        return cur.lastrowid

    def n(self, sql, *prm):
        return self.c.execute(sql, prm).fetchone()[0]

    def test_the_seed_and_its_own_rows_all_go(self):
        server.del_target(self.mine)
        self.assertIsNone(db.one("SELECT id FROM targets WHERE id=?", (self.mine,)))
        for t, col in (("hosts", "target_id"), ("identities", "target_id"), ("bbot_events", "target_id"),
                       ("attribution_candidates", "seed_id")):
            self.assertEqual(self.n(f"SELECT COUNT(*) FROM {t} WHERE {col}=?", self.mine), 0, t)
        for t in ("ports", "vulns", "web"):
            self.assertEqual(self.n(f"SELECT COUNT(*) FROM {t} WHERE ip=?", MINE), 0, t)

    def test_the_surviving_seed_keeps_its_surface(self):
        """The point of keying the sweep on the deleted seed: removing one organisation must not blank out an
        address another seed still claims."""
        server.del_target(self.mine)
        self.assertEqual(self.n("SELECT COUNT(*) FROM hosts WHERE ip=?", THEIRS), 1)
        for t in ("ports", "vulns", "web"):
            self.assertEqual(self.n(f"SELECT COUNT(*) FROM {t} WHERE ip=?", THEIRS), 1, t)
        self.assertEqual(self.n("SELECT COUNT(*) FROM identities WHERE target_id=?", self.theirs), 1)
        self.assertEqual(self.n("SELECT COUNT(*) FROM bbot_events WHERE target_id=?", self.theirs), 1)
        self.assertEqual(self.n("SELECT COUNT(*) FROM attribution_candidates WHERE seed_id=?", self.theirs), 1)

    def test_tables_the_seed_never_touched_are_left_alone(self):
        """A seed added with no scan and no queue entry is still deletable — the sweep has to tolerate tables that
        hold nothing for it, and a DB predating those tables."""
        tid = self.seed("203.0.113.99")
        self.assertEqual(server.del_target(tid)["ok"], True)
        self.assertIsNone(db.one("SELECT id FROM targets WHERE id=?", (tid,)))

    def test_a_deleted_seed_leaves_nothing_behind_in_the_counts(self):
        server.del_target(self.mine)
        self.assertEqual(self.n("SELECT COUNT(*) FROM attribution_candidates"), 1)
        self.assertEqual(self.n("SELECT COUNT(*) FROM bbot_events"), 1)
        self.assertEqual(self.n("SELECT COUNT(*) FROM identities"), 1)


if __name__ == "__main__":
    unittest.main()
