"""Startup smoke test: FastAPI import order silently allows a route function to shadow a module name, which
breaks the handler at runtime while every other test still passes. This runs the real startup handler against a
throw-away database with only the background schedulers mocked, so a crash like
`'function' object has no attribute 'ensure'` fails here instead of in production.
Run:  python -m unittest discover -s easm/tests -t ."""
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from app.easm import db


class StartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="easm-startup-test-")
        cls.orig_db = db.DB_PATH
        db.DB_PATH = os.path.join(cls.tmp, "easm.db")

    def setUp(self):
        """Every test gets its own database: auth.bootstrap() prints the one-time admin password only when it
        creates the admin, so a shared file would make that assertion depend on which test ran first."""
        self.case_tmp = tempfile.mkdtemp(prefix="easm-startup-case-")
        self.close_conn()
        db.DB_PATH = os.path.join(self.case_tmp, "easm.db")

    def tearDown(self):
        self.close_conn()
        shutil.rmtree(self.case_tmp, ignore_errors=True)

    @staticmethod
    def close_conn():
        conn = getattr(db._local, "conn", None)
        if conn is not None:
            conn.close()
            db._local.conn = None

    @classmethod
    def tearDownClass(cls):
        cls.close_conn()
        db.DB_PATH = cls.orig_db
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_startup_handler_runs(self):
        from app.easm import integrations, scanner, server

        with mock.patch.object(scanner, "start_scheduler") as scan_sched, \
                mock.patch.object(integrations, "start_scheduler") as int_sched, \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:   # keep the generated password out of CI logs
            server._startup()
            scan_sched.assert_called_once()
            int_sched.assert_called_once()
        self.assertIn("admin", out.getvalue())

    def test_module_names_used_at_startup_are_modules(self):
        from app.easm import integrations, server

        self.assertTrue(hasattr(integrations, "ensure"))
        self.assertIsNot(server.integrations, server.integrations_status)
        self.assertIs(server.integrations, integrations)

    def test_an_older_database_comes_up_clean(self):
        """Retired config must not survive the upgrade: a settings row nothing reads is still returned by the
        settings API, and a campaign access key is a plaintext credential no engine uses."""
        from app.easm import server

        db.init_db()
        c = db.get_conn()
        c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('scan_profile', 'thorough')")
        c.execute("""INSERT INTO pentest_campaigns(name, technique, access_key, steps)
                     VALUES ('old','web-injection','AKIAlegitsecret','[]')""")
        c.commit()
        with mock.patch.object(server.scanner, "start_scheduler"), mock.patch.object(server.integrations, "start_scheduler"), \
                mock.patch("sys.stdout", new_callable=io.StringIO):
            server._startup()
        self.assertIsNone(db.one("SELECT value FROM settings WHERE key='scan_profile'"))
        self.assertNotIn("scan_profile", db.get_settings())
        self.assertEqual(db.one("SELECT access_key FROM pentest_campaigns WHERE name='old'")["access_key"], "")


if __name__ == "__main__":
    unittest.main()
