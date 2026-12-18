"""Outside-integration tests: Jira / ServiceNow tickets, SIEM push (Splunk HEC + webhook), inventory export, summary
report, connector self-tests. Every outbound call goes through integrations._http, which is mocked — nothing leaves
the test process. Each test runs on a throw-away SQLite file.
    python -m unittest discover -s easm/tests -t .
"""
import hashlib
import hmac
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from app.easm import db, integrations, notify

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-int-test-")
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


class FakeHTTP:
    """Records every call; answers from a list of (status, data) or a function(method, url, body, kw)."""

    def __init__(self, answers=None, fn=None):
        self.calls, self.answers, self.fn = [], list(answers or []), fn

    def __call__(self, method, url, body=None, headers=None, auth=None, verify=True, timeout=15):
        self.calls.append({"method": method, "url": url, "body": body, "headers": headers or {}, "auth": auth, "verify": verify})
        if self.fn:
            return self.fn(method, url, body)
        return self.answers.pop(0) if self.answers else (200, {})


class Base(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        integrations.ensure()
        self.c = db.get_conn()
        self.export_dir = os.path.join(_TMP, f"exports-{time.time_ns()}")
        self._env = mock.patch.dict(os.environ, {"EASM_EXPORT_DIR": self.export_dir})
        self._env.start()

    def tearDown(self):
        self._env.stop()

    def vuln(self, sev="critical", source="nmap", vid="CVE-2024-0001", ip="203.0.113.5"):
        cur = self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen)
                                VALUES (?,?,?,?,?,?,?, 'open', ?, ?)""", (ip, 443, vid, f"Test {vid}", sev, 9.8, source, db.iso(), db.iso()))
        self.c.commit()
        return cur.lastrowid

    def change(self, kind="new_port"):
        cur = self.c.execute("INSERT INTO changes(at, ip, port, kind, severity, detail) VALUES (?,?,?,?,?,?)",
                             (db.iso(), "203.0.113.5", 8443, kind, "medium", "port 8443 opened"))
        self.c.commit()
        return cur.lastrowid

    def settings(self, **kw):
        db.set_settings(kw)
        return db.get_settings()


class JiraTests(Base):
    def s(self):
        return self.settings(jira_enabled="1", jira_url="https://jira.test.invalid", jira_email="sec@corp.test",
                             jira_token="tok-123", jira_project="SEC")

    def test_create_stores_key_and_link_on_finding(self):
        s = self.s()
        vid = self.vuln()
        http = FakeHTTP([(201, {"id": "10001", "key": "SEC-7", "self": "x"})])
        with mock.patch.object(integrations, "_http", http):
            res = integrations.create_ticket("vuln", vid, s=s)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ticket"]["ticket_key"], "SEC-7")
        call = http.calls[0]
        self.assertEqual(call["url"], "https://jira.test.invalid/rest/api/2/issue")
        self.assertEqual(call["auth"], ("sec@corp.test", "tok-123"))
        self.assertEqual(call["body"]["fields"]["project"]["key"], "SEC")
        self.assertIn("CVE-2024-0001", call["body"]["fields"]["summary"])
        row = db.one("SELECT ticket_key, ticket_url FROM vulns WHERE id=?", (vid,))
        self.assertEqual(row["ticket_key"], "SEC-7")
        self.assertEqual(row["ticket_url"], "https://jira.test.invalid/browse/SEC-7")

    def test_second_request_returns_existing_ticket_without_calling_jira(self):
        s = self.s()
        vid = self.vuln()
        http = FakeHTTP([(201, {"id": "1", "key": "SEC-1"})])
        with mock.patch.object(integrations, "_http", http):
            integrations.create_ticket("vuln", vid, s=s)
            res = integrations.create_ticket("vuln", vid, s=s)
        self.assertTrue(res["existing"])
        self.assertEqual(len(http.calls), 1)

    def test_failed_create_records_error_and_can_be_retried(self):
        s = self.s()
        vid = self.vuln()
        http = FakeHTTP([(400, {"errorMessages": [], "errors": {"project": "project is required"}}), (201, {"id": "2", "key": "SEC-2"})])
        with mock.patch.object(integrations, "_http", http):
            bad = integrations.create_ticket("vuln", vid, s=s)
            good = integrations.create_ticket("vuln", vid, s=s)
        self.assertFalse(bad["ok"])
        self.assertIn("project is required", bad["detail"])
        self.assertTrue(good["ok"])
        self.assertEqual(good["ticket"]["ticket_key"], "SEC-2")
        self.assertIsNone(good["ticket"]["error"])

    def test_bearer_token_when_no_email(self):
        s = self.settings(jira_enabled="1", jira_url="https://jira.test.invalid", jira_email="", jira_token="pat", jira_project="SEC")
        http = FakeHTTP([(201, {"id": "1", "key": "SEC-3"})])
        with mock.patch.object(integrations, "_http", http):
            integrations.create_ticket("vuln", self.vuln(), s=s)
        self.assertEqual(http.calls[0]["headers"]["Authorization"], "Bearer pat")

    def test_status_sync(self):
        s = self.s()
        vid = self.vuln()
        with mock.patch.object(integrations, "_http", FakeHTTP([(201, {"id": "1", "key": "SEC-9"})])):
            integrations.create_ticket("vuln", vid, s=s)
        with mock.patch.object(integrations, "_http", FakeHTTP([(200, {"fields": {"status": {"name": "Done"}}})])):
            out = integrations.sync_tickets(s=s)
        self.assertEqual(out["synced"], 1)
        self.assertEqual(out["changed"], 1)
        self.assertEqual(db.one("SELECT ticket_status FROM vulns WHERE id=?", (vid,))["ticket_status"], "Done")

    def test_alert_ticket(self):
        s = self.s()
        cur = self.c.execute("INSERT INTO alerts(at, kind, severity, ip, port, title, detail) VALUES (?,?,?,?,?,?,?)",
                             (db.iso(), "new_port", "high", "203.0.113.5", 3389, "New open port 3389", "RDP exposed"))
        self.c.commit()
        with mock.patch.object(integrations, "_http", FakeHTTP([(201, {"id": "1", "key": "SEC-4"})])):
            res = integrations.create_ticket("alert", cur.lastrowid, s=s)
        self.assertTrue(res["ok"])
        self.assertEqual(db.one("SELECT ticket_key FROM alerts WHERE id=?", (cur.lastrowid,))["ticket_key"], "SEC-4")

    def test_disabled_system_refused(self):
        s = self.settings(jira_enabled="0")
        with mock.patch.object(integrations, "_http", FakeHTTP()) as http:
            res = integrations.create_ticket("vuln", self.vuln(), "jira", s=s)
        self.assertFalse(res["ok"])
        self.assertEqual(http.calls, [])

    def test_self_test_states_what_it_proved(self):
        self.assertEqual(integrations.self_test("jira", self.settings(jira_url=""))["proves"], "unconfigured")
        s = self.s()
        with mock.patch.object(integrations, "_http", FakeHTTP([(401, "Unauthorized")])):
            r = integrations.self_test("jira", s)
        self.assertFalse(r["ok"])
        self.assertIn("authentication rejected", r["detail"])
        with mock.patch.object(integrations, "_http", FakeHTTP([(200, {"displayName": "Sec Bot"}), (200, {"key": "SEC"})])):
            r = integrations.self_test("jira", s)
        self.assertTrue(r["ok"])
        self.assertEqual(r["proves"], "connected")
        self.assertIn("Sec Bot", r["detail"])


class ServiceNowTests(Base):
    def s(self, **kw):
        return self.settings(servicenow_enabled="1", servicenow_url="https://sn.test.invalid", servicenow_user="svc",
                             servicenow_pass="pw", servicenow_table="incident", **kw)

    def test_create_and_sync(self):
        s = self.s()
        vid = self.vuln(sev="high")
        http = FakeHTTP([(201, {"result": {"sys_id": "abc123", "number": "INC0010001", "state": "1"}})])
        with mock.patch.object(integrations, "_http", http):
            res = integrations.create_ticket("vuln", vid, "servicenow", s=s)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ticket"]["ticket_key"], "INC0010001")
        self.assertIn("sys_id=abc123", res["ticket"]["url"])
        body = http.calls[0]["body"]
        self.assertEqual((body["urgency"], body["impact"]), ("1", "2"))
        self.assertEqual(body["correlation_id"], f"aether-easm-vuln-{vid}")
        with mock.patch.object(integrations, "_http", FakeHTTP([(200, {"result": {"state": "6", "number": "INC0010001"}})])) as h2:
            integrations.sync_tickets(s=s)
        self.assertIn("/api/now/table/incident/abc123", h2.calls[0]["url"])
        self.assertEqual(db.one("SELECT ticket_status FROM vulns WHERE id=?", (vid,))["ticket_status"], "Resolved")

    def test_bad_table_name_is_rejected_before_any_call(self):
        s = self.s()
        s["servicenow_table"] = "incident/../sys_user"
        with mock.patch.object(integrations, "_http", FakeHTTP()) as http:
            r = integrations.self_test("servicenow", s)
        self.assertFalse(r["ok"])
        self.assertEqual(http.calls, [])


class AutoRuleTests(Base):
    def test_backlog_is_never_ticketed_and_only_new_confirmed_severe_findings_are(self):
        s = self.settings(jira_enabled="1", jira_url="https://jira.test.invalid", jira_token="t", jira_project="SEC",
                          ticket_auto_enabled="1", ticket_auto_system="jira", ticket_auto_min_severity="high")
        self.vuln(vid="CVE-OLD-1")                                     # backlog
        http = FakeHTTP(fn=lambda m, u, b: (201, {"id": "1", "key": f"SEC-{len(http.calls)}"}))
        with mock.patch.object(integrations, "_http", http):
            first = integrations.auto_ticket_tick(s)
            self.assertEqual(http.calls, [])
            self.assertIn("started_at", first)
            crit = self.vuln(vid="CVE-NEW-CRIT")
            self.vuln(vid="CVE-NEW-LOW", sev="low")
            self.vuln(vid="CVE-NEW-PASSIVE", source="internetdb")      # a passive claim is not a confirmed finding
            out = integrations.auto_ticket_tick(s)
            self.assertEqual(out["created"], 1)
            again = integrations.auto_ticket_tick(s)
        self.assertEqual(again["created"], 0)
        self.assertEqual(len(http.calls), 1)
        t = db.one("SELECT * FROM tickets")
        self.assertEqual((t["ref_id"], t["auto"]), (crit, 1))

    def test_rule_off_does_nothing(self):
        with mock.patch.object(integrations, "_http", FakeHTTP()) as http:
            self.assertIn("skipped", integrations.auto_ticket_tick(self.settings(ticket_auto_enabled="0")))
        self.assertEqual(http.calls, [])


class SiemTests(Base):
    def s(self, **kw):
        return self.settings(siem_splunk_enabled="1", splunk_hec_url="https://splunk.test.invalid:8088",
                             splunk_hec_token="hec-tok", splunk_index="easm", **kw)

    def test_hec_push_sends_new_events_once(self):
        s = self.s()
        self.change()
        http = FakeHTTP()
        with mock.patch.object(integrations, "_http", http):
            init = integrations.siem_push(s)
            self.assertEqual(init["splunk"]["sent"], 0)                # first run starts from now
            self.change()
            self.vuln()
            out = integrations.siem_push(s)
            again = integrations.siem_push(s)
        self.assertEqual(out["splunk"]["sent"], 2)
        self.assertEqual(again["splunk"]["sent"], 0)
        call = http.calls[0]
        self.assertEqual(call["url"], "https://splunk.test.invalid:8088/services/collector/event")
        self.assertEqual(call["headers"]["Authorization"], "Splunk hec-tok")
        events = [json.loads(x) for x in call["body"].decode().splitlines()]
        self.assertEqual({e["sourcetype"] for e in events}, {"easm:change", "easm:finding"})
        self.assertTrue(all(e["index"] == "easm" for e in events))
        finding = next(e for e in events if e["sourcetype"] == "easm:finding")["event"]
        self.assertEqual(finding["evidence"], "active")

    def test_failed_push_keeps_cursor(self):
        s = self.s()
        with mock.patch.object(integrations, "_http", FakeHTTP()):
            integrations.siem_push(s)
        self.change()
        with mock.patch.object(integrations, "_http", FakeHTTP([(503, "busy")])):
            bad = integrations.siem_push(s)
        self.assertFalse(bad["splunk"]["ok"])
        with mock.patch.object(integrations, "_http", FakeHTTP()):
            good = integrations.siem_push(s)
        self.assertEqual(good["splunk"]["sent"], 1)

    def test_webhook_is_hmac_signed(self):
        s = self.settings(siem_webhook_enabled="1", siem_webhook_url="https://hook.test.invalid/x", siem_webhook_secret="k3y")
        http = FakeHTTP()
        with mock.patch.object(integrations, "_http", http):
            r = integrations.self_test("siem_webhook", s)
        self.assertTrue(r["ok"])
        self.assertEqual(r["proves"], "delivered")
        body = http.calls[0]["body"]
        sig = hmac.new(b"k3y", body, hashlib.sha256).hexdigest()
        self.assertEqual(http.calls[0]["headers"]["X-EASM-Signature"], f"sha256={sig}")
        self.assertEqual(json.loads(body)["events"][0]["type"], "test")

    def test_no_destination(self):
        self.assertIn("skipped", integrations.siem_push(self.settings(siem_splunk_enabled="0", siem_webhook_enabled="0")))


class ExportAndReportTests(Base):
    def test_csv_export_written_and_formula_safe(self):
        self.c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES ('e','host','example.com',?)", (db.iso(),))
        self.c.execute("INSERT INTO hosts(ip, target_id, hostname, up, risk) VALUES ('203.0.113.5', 1, '=cmd|calc', 1, 50)")
        self.c.execute("INSERT INTO subdomains(target_id, host, ips, source) VALUES (1, 'www.example.com', '203.0.113.5,203.0.113.6', 'crtsh')")
        self.c.commit()
        res = integrations.export_inventory(fmt="both")
        self.assertEqual(len(res["files"]), 3)
        hosts_csv = next(f for f in res["files"] if "hosts" in f)
        with open(os.path.join(self.export_dir, hosts_csv)) as fh:
            txt = fh.read()
        self.assertIn("'=cmd|calc", txt)
        js = next(f for f in res["files"] if f.endswith(".json"))
        with open(os.path.join(self.export_dir, js)) as fh:
            data = json.load(fh)
        sub = next(d for d in data["domains"] if d["name"] == "www.example.com")
        self.assertEqual(sub["ips"], "203.0.113.5, 203.0.113.6")
        self.assertEqual(len(integrations.list_exports()), 3)

    def test_export_path_rejects_traversal(self):
        self.assertIsNone(integrations.export_path("../easm.db"))
        self.assertIsNone(integrations.export_path("easm-inventory-hosts-20260101T000000Z.csv/../../x"))

    def test_retention(self):
        for _ in range(3):
            integrations.export_inventory(fmt="json", keep=2)
            time.sleep(1.05)
        self.assertEqual(len(integrations.list_exports()), 2)

    def test_report_needs_a_channel_and_uses_notify(self):
        ok, detail = integrations.send_report(self.settings(webhook_url="", teams_webhook_url="", splunk_hec_url=""))
        self.assertFalse(ok)
        self.assertIn("No delivery channel", detail)
        self.vuln()
        s = self.settings(webhook_url="https://hook.test.invalid/w", report_hours="168")
        with mock.patch.object(integrations.notify, "dispatch", return_value={"webhook": (True, "HTTP 200")}) as d:
            ok, detail = integrations.send_report(s)
        self.assertTrue(ok)
        args = d.call_args[0]
        self.assertEqual(args[0], "report")
        self.assertIn("1 critical", args[5])

    def test_scheduler_tick_runs_due_jobs_once(self):
        s = self.settings(export_enabled="1", export_hours="24", export_format="csv")
        ran = integrations.tick(s)
        self.assertTrue(ran["export"]["ok"])
        self.assertEqual(integrations.tick(s), {})               # not due again for 24h
        self.assertEqual(db.one("SELECT COUNT(*) n FROM integration_runs WHERE job='export'")["n"], 1)


class SecretTests(Base):
    def test_integration_credentials_are_secret_and_sealed(self):
        for k in ("jira_token", "servicenow_pass", "siem_webhook_url", "siem_webhook_secret"):
            self.assertIn(k, db.SECRET_SETTINGS)
        db.set_settings({"jira_token": "super-secret"})
        raw = self.c.execute("SELECT value FROM settings WHERE key='jira_token'").fetchone()[0]
        self.assertTrue(raw.startswith("enc:"))
        self.assertEqual(db.get_settings()["jira_token"], "super-secret")


class RouteTests(Base):
    def test_routes(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        app = FastAPI()
        app.include_router(integrations.router)
        cl = TestClient(app)
        self.settings(jira_enabled="1", jira_url="https://jira.test.invalid", jira_token="t", jira_project="SEC")
        vid = self.vuln()
        self.assertEqual(cl.post("/api/easm/tickets", json={"ref_kind": "vuln", "ref_id": "x"}).status_code, 400)
        self.assertEqual(cl.post("/api/easm/tickets", json={"ref_kind": "vuln", "ref_id": 9999}).status_code, 404)
        with mock.patch.object(integrations, "_http", FakeHTTP([(201, {"id": "1", "key": "SEC-5"})])):
            r = cl.post("/api/easm/tickets", json={"ref_kind": "vuln", "ref_id": vid})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(cl.get(f"/api/easm/tickets?ref_kind=vuln&ref_id={vid}").json()["rows"][0]["ticket_key"], "SEC-5")
        self.assertEqual(cl.get("/api/easm/exports/..%2Feasm.db").status_code, 404)
        self.assertIn("text", cl.get("/api/easm/report/preview?hours=24").json())
        self.assertIn("ticketing", cl.get("/api/easm/integrations/status").json())


class AlertDeliveryTests(Base):
    """The Connectors page gives Teams and Splunk an on/off switch next to the URL. Delivery used to look only at the
    URL, so switching a channel off changed what the card showed and nothing else — alerts kept posting to it."""

    def test_a_configured_and_switched_on_channel_is_used(self):
        s = self.settings(teams_webhook_url="https://outlook.test.invalid/hook")
        self.assertEqual(notify.channel_state(s, "teams"), "ready")
        with mock.patch.object(notify, "_post", return_value=(True, "HTTP 200")) as p:
            res = notify.dispatch("new_port", "high", "203.0.113.5", 443, "Port opened", "8443/tcp")
        self.assertEqual(list(res), ["teams"])
        self.assertIn("outlook.test.invalid", p.call_args[0][0])

    def test_switching_a_channel_off_stops_it_receiving(self):
        s = self.settings(teams_webhook_url="https://outlook.test.invalid/hook", notify_teams="0",
                          splunk_hec_url="https://splunk.test.invalid:8088", splunk_hec_token="hec", notify_splunk="0",
                          webhook_url="https://hook.test.invalid/w")
        self.assertEqual(notify.channel_state(s, "teams"), "off")
        self.assertEqual(notify.channel_state(s, "splunk"), "off")
        self.assertEqual(notify.channels(s), ["webhook"])        # the generic webhook card has no switch: a URL is on
        with mock.patch.object(notify, "_post", return_value=(True, "HTTP 200")) as p:
            res = notify.dispatch("new_port", "high", "203.0.113.5", 443, "Port opened", "8443/tcp")
        self.assertEqual(sorted(res), ["webhook"])
        self.assertEqual(p.call_count, 1)

    def test_a_channel_missing_half_of_its_settings_is_not_configured(self):
        s = self.settings(splunk_hec_url="https://splunk.test.invalid:8088")
        self.assertEqual(notify.channel_state(s, "splunk"), "not_configured")
        self.assertEqual(notify.channels(s), [])

    def test_the_test_button_still_answers_for_a_switched_off_channel(self):
        """Test proves the wiring, so an operator can verify a channel before switching it on."""
        s = self.settings(teams_webhook_url="https://outlook.test.invalid/hook", notify_teams="0")
        with mock.patch.object(notify, "_post", return_value=(True, "HTTP 202")) as p:
            ok, detail = notify.test("teams", s)
        self.assertTrue(ok)
        self.assertEqual(p.call_count, 1)

    def test_the_summary_report_blames_the_switch_not_the_url(self):
        s = self.settings(teams_webhook_url="https://outlook.test.invalid/hook", notify_teams="0")
        ok, detail = integrations.send_report(s)
        self.assertFalse(ok)
        self.assertIn("switched off", detail)
        self.assertNotIn("No delivery channel", detail)


if __name__ == "__main__":
    unittest.main()
