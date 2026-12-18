"""Sign-in, roles, CSRF and audit-log tests (easm/auth.py). Every test runs against a throw-away SQLite file.
Run:  python -m unittest discover -s easm/tests -t ."""
import io
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from app.easm import auth, db

_TMP = None
_ORIG_DB = None
PW = "correct-horse-battery"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-auth-test-")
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


def _fresh_db():
    _close()
    db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
    db._FERNET["checked"] = False
    db.init_db()


class HashingTests(unittest.TestCase):
    def test_hash_roundtrip_and_salt(self):
        h1, h2 = auth.hash_password(PW), auth.hash_password(PW)
        self.assertTrue(h1.startswith("scrypt$"))
        self.assertNotIn(PW, h1)
        self.assertNotEqual(h1, h2)                       # per-password random salt
        self.assertTrue(auth.verify_password(PW, h1))
        self.assertTrue(auth.verify_password(PW, h2))
        self.assertFalse(auth.verify_password(PW + "x", h1))
        self.assertFalse(auth.verify_password("", h1))

    def test_garbage_and_tampered_hashes_fail_closed(self):
        for bad in ("", None, "plain", "md5$abc", "scrypt$1$2$3$!!$!!", "scrypt$1048577000$8$1$AAAA$AAAA"):
            self.assertFalse(auth.verify_password(PW, bad), bad)
        h = auth.hash_password(PW).split("$")
        h[-1] = h[-1][:-4] + ("AAAA" if not h[-1].endswith("AAAA") else "BBBB")
        self.assertFalse(auth.verify_password(PW, "$".join(h)))

    def test_password_policy(self):
        self.assertIsNotNone(auth.password_problem("short"))
        self.assertIsNotNone(auth.password_problem("alice-alice", "Alice-Alice"))
        self.assertIsNone(auth.password_problem(PW, "alice"))


class RolePolicyTests(unittest.TestCase):
    def test_required_role(self):
        r = auth.required_role
        self.assertIsNone(r("GET", "/"))
        self.assertIsNone(r("GET", "/static/app.js"))
        self.assertIsNone(r("POST", "/api/easm/auth/login"))
        self.assertIsNone(r("GET", "/api/easm/health"))
        self.assertEqual(r("GET", "/api/easm/overview"), "viewer")
        self.assertEqual(r("GET", "/shots/x.png"), "viewer")
        self.assertEqual(r("GET", "/openapi.json"), "viewer")
        self.assertEqual(r("POST", "/api/easm/scan"), "admin")
        self.assertEqual(r("PUT", "/api/easm/vulns/3"), "admin")
        self.assertEqual(r("POST", "/api/easm/targets"), "admin")
        self.assertEqual(r("DELETE", "/api/easm/targets/3"), "admin")
        self.assertEqual(r("PUT", "/api/easm/settings"), "admin")
        self.assertEqual(r("POST", "/api/easm/connectors/test/nessus"), "admin")
        self.assertEqual(r("POST", "/api/easm/notify/test"), "admin")
        self.assertEqual(r("GET", "/api/easm/audit"), "admin")
        self.assertEqual(r("GET", "/api/easm/auth/users"), "admin")
        self.assertEqual(r("POST", "/api/easm/auth/logout"), "viewer")
        self.assertEqual(r("POST", "/api/easm/brand-new-endpoint"), "admin")   # every write needs admin


class EditionTests(unittest.TestCase):
    def test_production_edition_hides_query_automation_and_labs(self):
        with mock.patch.dict(os.environ, {"EASM_EDITION": "production", "EASM_HIDE_MODULES": ""}):
            hidden = auth.hidden_modules()
        for m in ("workspace", "savedqueries", "referencelists", "workflows", "vector", "anomaly"):
            self.assertIn(m, hidden)
        self.assertNotIn("ai", hidden)
        with mock.patch.dict(os.environ, {"EASM_EDITION": "", "EASM_HIDE_MODULES": "recon, Identities"}):
            self.assertEqual(auth.hidden_modules(), ["identities", "recon"])
        with mock.patch.dict(os.environ, {"EASM_EDITION": "", "EASM_HIDE_MODULES": ""}):
            self.assertEqual(auth.hidden_modules(), [])


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        _fresh_db()

    def test_generated_password_printed_once_and_must_change(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"EASM_ADMIN_USER": "root-admin", "EASM_ADMIN_PASSWORD": ""}):
            self.assertEqual(auth.bootstrap(out), "root-admin")
            again = io.StringIO()
            self.assertIsNone(auth.bootstrap(again))      # users exist → nothing created, nothing printed
        self.assertEqual(again.getvalue(), "")
        u = auth.get_user("root-admin")
        self.assertEqual((u["role"], u["must_change"]), ("admin", 1))
        line = [l for l in out.getvalue().splitlines() if "One-time password:" in l][0]
        pw = line.split("One-time password:")[1].strip()
        self.assertGreaterEqual(len(pw), 16)
        self.assertTrue(auth.verify_password(pw, u["password_hash"]))
        self.assertNotIn(pw, u["password_hash"])

    def test_env_password_used_without_forced_change(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"EASM_ADMIN_USER": "", "EASM_ADMIN_PASSWORD": PW}):
            auth.bootstrap(out)
        u = auth.get_user("admin")
        self.assertEqual(u["must_change"], 0)
        self.assertTrue(auth.verify_password(PW, u["password_hash"]))
        self.assertNotIn(PW, out.getvalue())


class ApiAuthBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from app.easm import server
        cls.TestClient = TestClient
        cls.app = server.app

    def setUp(self):
        _fresh_db()
        auth.reset_rate_limits()
        self._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "", "EASM_COOKIE_SECURE": "auto"})
        self._env.start()
        auth.create_user("alice", PW, "admin", must_change=False)
        auth.create_user("anna", PW, "admin", must_change=False)
        auth.create_user("victor", PW, "viewer", must_change=False)

    def tearDown(self):
        self._env.stop()

    def client(self):
        return self.TestClient(self.app)   # no `with`: the scheduler is not started

    def login(self, username, password=PW):
        c = self.client()
        r = c.post("/api/easm/auth/login", json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        c.headers["X-CSRF-Token"] = c.cookies.get(auth.CSRF_COOKIE)
        return c


class LoginTests(ApiAuthBase):
    def test_api_needs_sign_in_but_shell_and_health_do_not(self):
        c = self.client()
        self.assertEqual(c.get("/api/easm/overview").status_code, 401)
        self.assertEqual(c.get("/api/easm/auth/me").status_code, 401)
        self.assertEqual(c.get("/api/easm/health").status_code, 200)

    def test_login_sets_hardened_cookies_and_me_works(self):
        c = self.client()
        r = c.post("/api/easm/auth/login", json={"username": "ALICE", "password": PW})   # user names are case-insensitive
        self.assertEqual(r.status_code, 200, r.text)
        cookies = r.headers.get_list("set-cookie")
        sess = [h for h in cookies if h.startswith(auth.SESSION_COOKIE + "=")][0].lower()
        self.assertIn("httponly", sess)
        self.assertIn("samesite=strict", sess)
        self.assertIn("max-age=", sess)
        csrf = [h for h in cookies if h.startswith(auth.CSRF_COOKIE + "=")][0].lower()
        self.assertNotIn("httponly", csrf)                 # the page must read it to echo it back
        token = c.cookies.get(auth.SESSION_COOKIE)
        self.assertIsNone(db.one("SELECT 1 FROM sessions WHERE id=?", (token,)))   # only the hash is stored
        me = c.get("/api/easm/auth/me").json()
        self.assertEqual((me["username"], me["role"]), ("alice", "admin"))
        self.assertEqual(c.get("/api/easm/overview").status_code, 200)

    def test_wrong_password_and_unknown_user(self):
        c = self.client()
        self.assertEqual(c.post("/api/easm/auth/login", json={"username": "alice", "password": "nope-nope-nope"}).status_code, 401)
        self.assertEqual(c.post("/api/easm/auth/login", json={"username": "mallory", "password": PW}).status_code, 401)
        self.assertIsNone(c.cookies.get(auth.SESSION_COOKIE))

    def test_disabled_user_cannot_sign_in(self):
        db.get_conn().execute("UPDATE users SET disabled=1 WHERE username='anna'")
        db.get_conn().commit()
        self.assertEqual(self.client().post("/api/easm/auth/login", json={"username": "anna", "password": PW}).status_code, 401)

    def test_rate_limit_locks_after_repeated_failures(self):
        c = self.client()
        with mock.patch.dict(os.environ, {"EASM_LOGIN_MAX_FAILS": "3"}):
            for _ in range(3):
                self.assertEqual(c.post("/api/easm/auth/login", json={"username": "anna", "password": "bad-password-x"}).status_code, 401)
            r = c.post("/api/easm/auth/login", json={"username": "anna", "password": PW})   # even the right password
            self.assertEqual(r.status_code, 429)
            self.assertGreater(int(r.headers["retry-after"]), 0)
            self.assertEqual(c.post("/api/easm/auth/login", json={"username": "alice", "password": PW}).status_code, 200)

    def test_logout_ends_the_session(self):
        c = self.login("victor")
        token = c.cookies.get(auth.SESSION_COOKIE)
        self.assertEqual(c.post("/api/easm/auth/logout").status_code, 200)
        c2 = self.client()
        c2.cookies.set(auth.SESSION_COOKIE, token)
        self.assertEqual(c2.get("/api/easm/overview").status_code, 401)

    def test_expired_and_idle_sessions_are_refused(self):
        c = self.login("victor")
        db.get_conn().execute("UPDATE sessions SET expires_at=?", (time.time() - 1,))
        db.get_conn().commit()
        self.assertEqual(c.get("/api/easm/overview").status_code, 401)
        c = self.login("victor")
        db.get_conn().execute("UPDATE sessions SET last_seen=?", (time.time() - auth.idle_seconds() - 5,))
        db.get_conn().commit()
        self.assertEqual(c.get("/api/easm/overview").status_code, 401)

    def test_forced_password_change(self):
        auth.create_user("newbie", "temporary-pass-1", "viewer", must_change=True)
        c = self.login("newbie", "temporary-pass-1")
        r = c.get("/api/easm/overview")
        self.assertEqual((r.status_code, r.json()["code"]), (403, "password_change_required"))
        self.assertTrue(c.get("/api/easm/auth/me").json()["must_change"])
        # a refused write is still a write attempt: it belongs in the audit log
        self.assertEqual(c.post("/api/easm/targets", json={"label": "x", "value": "10.0.0.1"}).status_code, 403)
        refused = db.one("SELECT status, detail FROM audit_log WHERE actor='newbie' AND method='POST' ORDER BY id DESC LIMIT 1")
        self.assertEqual(refused["status"], 403)
        self.assertIn("must change password", refused["detail"])
        self.assertEqual(c.post("/api/easm/auth/password", json={"current": "wrong-one-xx", "new": PW}).status_code, 400)
        self.assertEqual(c.post("/api/easm/auth/password", json={"current": "temporary-pass-1", "new": "short"}).status_code, 400)
        self.assertEqual(c.post("/api/easm/auth/password", json={"current": "temporary-pass-1", "new": PW}).status_code, 200)
        self.assertEqual(c.get("/api/easm/overview").status_code, 200)
        self.assertEqual(self.client().post("/api/easm/auth/login", json={"username": "newbie", "password": "temporary-pass-1"}).status_code, 401)


class RoleEnforcementTests(ApiAuthBase):
    def test_viewer_is_read_only(self):
        c = self.login("victor")
        self.assertEqual(c.get("/api/easm/overview").status_code, 200)
        self.assertEqual(c.get("/api/easm/settings").status_code, 200)
        r = c.post("/api/easm/tags", json={"name": "x"})
        self.assertEqual((r.status_code, r.json()["code"]), (403, "forbidden"))
        self.assertEqual(c.post("/api/easm/scan", json={"target_id": 1}).status_code, 403)
        self.assertEqual(c.get("/api/easm/audit").status_code, 403)

    def test_only_viewer_and_admin_roles_exist(self):
        self.assertEqual(auth.ROLES, ("viewer", "admin"))
        with self.assertRaises(ValueError):
            auth.create_user("old-style", PW, "analyst", must_change=False)
        # an account left over from the retired analyst role is migrated to viewer, never to admin
        db.get_conn().execute("UPDATE users SET role='analyst' WHERE username='victor'")
        auth.init_schema(db.get_conn())
        self.assertEqual(auth.get_user("victor")["role"], "viewer")
        c = self.login("victor")
        self.assertEqual(c.post("/api/easm/tags", json={"name": "triage"}).status_code, 403)
        self.assertEqual(c.post("/api/easm/targets", json={"value": "45.33.32.156", "autoscan": False}).status_code, 403)

    def test_admin_can_administer(self):
        c = self.login("alice")
        self.assertEqual(c.put("/api/easm/settings", json={"rate_limit": "2000"}).status_code, 200)
        tid = c.post("/api/easm/targets", json={"value": "45.33.32.157", "autoscan": False}).json()["id"]
        self.assertEqual(c.delete(f"/api/easm/targets/{tid}").status_code, 200)
        self.assertEqual(c.get("/api/easm/audit").status_code, 200)

    def test_role_change_applies_immediately(self):
        c = self.login("anna")
        self.assertEqual(c.post("/api/easm/tags", json={"name": "a"}).status_code, 200)
        admin = self.login("alice")
        uid = auth.get_user("anna")["id"]
        self.assertEqual(admin.put(f"/api/easm/auth/users/{uid}", json={"role": "viewer"}).status_code, 200)
        self.assertEqual(c.post("/api/easm/tags", json={"name": "b"}).status_code, 403)

    def test_bearer_token_for_automation(self):
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN": "auto-token-123"}):
            c = self.client()
            self.assertEqual(c.get("/api/easm/overview", headers={"Authorization": "Bearer wrong"}).status_code, 401)
            h = {"Authorization": "Bearer auto-token-123"}
            self.assertEqual(c.get("/api/easm/overview", headers=h).status_code, 200)
            self.assertEqual(c.put("/api/easm/settings", json={"rate_limit": "2000"}, headers=h).status_code, 200)   # no CSRF needed
            with mock.patch.dict(os.environ, {"EASM_API_TOKEN_ROLE": "viewer"}):
                self.assertEqual(c.post("/api/easm/tags", json={"name": "t"}, headers=h).status_code, 403)

    def test_user_admin_guards(self):
        c = self.login("alice")
        self.assertEqual(c.post("/api/easm/auth/users", json={"username": "carol", "role": "analyst"}).status_code, 400)
        r = c.post("/api/easm/auth/users", json={"username": "carol", "role": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)
        temp = r.json()["password"]
        self.assertEqual(self.client().post("/api/easm/auth/login", json={"username": "carol", "password": temp}).status_code, 200)
        self.assertEqual(c.post("/api/easm/auth/users", json={"username": "carol", "role": "viewer"}).status_code, 400)
        self.assertEqual(c.post("/api/easm/auth/users", json={"username": "bad name!", "role": "viewer"}).status_code, 400)
        self.assertEqual(c.post("/api/easm/auth/users", json={"username": "dave", "role": "root"}).status_code, 400)
        anna = auth.get_user("anna")["id"]                 # leave alice as the only admin
        self.assertEqual(c.put(f"/api/easm/auth/users/{anna}", json={"role": "viewer"}).status_code, 200)
        me = auth.get_user("alice")["id"]
        self.assertEqual(c.delete(f"/api/easm/auth/users/{me}").status_code, 400)
        self.assertEqual(c.put(f"/api/easm/auth/users/{me}", json={"role": "viewer"}).status_code, 400)   # last admin
        self.assertEqual(c.put(f"/api/easm/auth/users/{me}", json={"disabled": True}).status_code, 400)
        carol = auth.get_user("carol")["id"]
        self.assertEqual(c.delete(f"/api/easm/auth/users/{carol}").status_code, 200)
        self.assertIsNone(auth.get_user("carol"))


class CsrfTests(ApiAuthBase):
    def test_session_writes_need_matching_token(self):
        c = self.login("anna")
        good = c.headers.pop("X-CSRF-Token")
        r = c.post("/api/easm/tags", json={"name": "a"})
        self.assertEqual((r.status_code, r.json()["code"]), (403, "csrf"))
        self.assertEqual(c.post("/api/easm/tags", json={"name": "a"}, headers={"X-CSRF-Token": "forged"}).status_code, 403)
        self.assertEqual(c.post("/api/easm/tags", json={"name": "a"}, headers={"X-CSRF-Token": good}).status_code, 200)
        # GETs never need it
        self.assertEqual(c.get("/api/easm/overview").status_code, 200)

    def test_token_must_belong_to_this_session(self):
        a, b = self.login("anna"), self.login("alice")
        other = b.cookies.get(auth.CSRF_COOKIE)
        a.cookies.set(auth.CSRF_COOKIE, other)           # attacker plants a cookie+header pair from another session
        self.assertEqual(a.post("/api/easm/tags", json={"name": "a"}, headers={"X-CSRF-Token": other}).status_code, 403)

    def test_cross_origin_write_refused(self):
        c = self.login("anna")
        self.assertEqual(c.post("/api/easm/tags", json={"name": "a"}, headers={"Origin": "https://evil.example"}).status_code, 403)
        self.assertEqual(c.post("/api/easm/tags", json={"name": "a"}, headers={"Origin": "http://testserver"}).status_code, 200)
        r = self.client().post("/api/easm/auth/login", json={"username": "anna", "password": PW}, headers={"Origin": "https://evil.example"})
        self.assertEqual(r.status_code, 403)


class AuditTests(ApiAuthBase):
    def test_writes_are_recorded_with_who_what_target_ip(self):
        c = self.login("anna")
        r = c.post("/api/easm/targets", json={"value": "45.33.32.158", "autoscan": False, "created_by": "someone-else"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(db.one("SELECT created_by FROM targets WHERE id=?", (r.json()["id"],))["created_by"], "anna")
        row = db.one("SELECT * FROM audit_log WHERE action='POST /api/easm/targets' ORDER BY id DESC")
        self.assertEqual((row["actor"], row["role"], row["via"], row["status"], row["target"]), ("anna", "admin", "session", 200, "45.33.32.158"))
        self.assertTrue(row["ip"])
        self.assertTrue(row["at"].endswith("Z"))
        c.put("/api/easm/vulns/999999", json={"status": "open"})
        row = db.one("SELECT * FROM audit_log ORDER BY id DESC")
        self.assertEqual((row["action"], row["target"], row["status"]), ("PUT /api/easm/vulns/{vid}", "vid=999999", 404))

    def test_denied_writes_and_logins_are_recorded(self):
        self.client().post("/api/easm/auth/login", json={"username": "victor", "password": "bad-password-x"})
        c = self.login("victor")
        c.put("/api/easm/settings", json={"rate_limit": "1"})
        rows = db.rows("SELECT actor, action, status, detail FROM audit_log ORDER BY id")
        self.assertIn(("victor", "login", 401), [(r["actor"], r["action"], r["status"]) for r in rows])
        self.assertIn(("victor", "login", 200), [(r["actor"], r["action"], r["status"]) for r in rows])
        denied = rows[-1]
        self.assertEqual((denied["actor"], denied["action"], denied["status"]), ("victor", "PUT /api/easm/settings", 403))
        self.assertNotIn("rate_limit", denied["detail"] or "")    # request bodies (which may hold secrets) are not logged

    def test_reads_are_not_audited_and_admin_can_query(self):
        c = self.login("alice")
        before = db.one("SELECT COUNT(*) n FROM audit_log")["n"]
        c.get("/api/easm/overview")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM audit_log")["n"], before)
        data = c.get("/api/easm/audit", params={"q": "alice"}).json()
        self.assertGreaterEqual(data["total"], 1)
        self.assertTrue(all("alice" in (r["actor"] + r["target"]) for r in data["rows"]))


if __name__ == "__main__":
    unittest.main()
