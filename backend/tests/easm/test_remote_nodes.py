"""Remote scanner nodes: token auth, queue/dispatch, result ingest, baseline diff and cooperative cancellation."""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from app.easm import db, remote, scanner

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-remote-")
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


class RemoteTestCase(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"remote-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        s = db.get_settings()
        s.update({"alert_new_port": "1", "alert_new_vuln": "1", "alert_min_vuln_severity": "low",
                  "port_close_misses": "2"})
        db.set_settings(s)
        self._notify = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self._notify.start()
        cur = db.get_conn().execute(
            "INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
            " VALUES ('seed','cidr','203.0.113.0/30',1,1,0,16,?)", (db.iso(),))
        db.get_conn().commit()
        self.tid = cur.lastrowid
        self.node, self.token = remote.create_node("probe-a", "tester")
        self.auth = remote.authenticate_node(self.node["id"], self.token)

    def tearDown(self):
        self._notify.stop()

    def target(self):
        return db.one("SELECT * FROM targets WHERE id=?", (self.tid,))

    def claim(self):
        rid, sid = remote.dispatch(self.node["id"], self.target(), mode="full")
        job = remote.next_job(self.auth, {}, "127.0.0.1")
        self.assertEqual(job["id"], rid)
        return rid, sid

    def payload(self, ports, vulns=(), hosts=None):
        return {
            "scan": {"status": "ok", "message": "measured"},
            "hosts": hosts if hosts is not None else [{"ip": "203.0.113.1", "hostname": "edge"}],
            "ports": [{"ip": "203.0.113.1", "port": p, "proto": "tcp", "service": "https", "source": "nmap"} for p in ports],
            "vulns": list(vulns),
            "web": [],
            "ran_engines": ["nmap", "nuclei", "passive"],
            "close_vulns": True, "close_ports": True, "udp_probed": False,
        }

    def finish(self, rid, body):
        return remote.finish(self.auth, rid, body)

    def test_token_is_hashed_and_authenticated(self):
        self.assertNotEqual(self.node["token_hash"], self.token)
        self.assertIsNone(remote.authenticate_node(self.node["id"], "wrong"))
        self.assertNotIn("token_hash", remote.list_nodes()[0])

    def test_baseline_is_silent_then_new_port_alerts(self):
        rid, sid = self.claim()
        res = self.finish(rid, {"ok": True, "payload": self.payload([22, 80])})
        self.assertEqual(res["status"], "ok")
        self.assertEqual(db.one("SELECT status FROM scans WHERE id=?", (sid,))["status"], "ok")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM alerts")["n"], 0)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes")["n"], 0)

        rid2, sid2 = self.claim()
        self.finish(rid2, {"ok": True, "payload": self.payload([22, 80, 443])})
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes WHERE kind='new_port'")["n"], 1)
        alert = db.one("SELECT kind, title FROM alerts ORDER BY id DESC LIMIT 1")
        self.assertEqual(alert["kind"], "new_port")
        self.assertIn("443", alert["title"])

    def test_cancelled_result_stores_but_never_alerts(self):
        rid, _sid = self.claim()
        self.finish(rid, {"ok": True, "payload": self.payload([22])})
        rid2, sid2 = self.claim()
        self.finish(rid2, {"ok": True, "cancelled": True, "payload": self.payload([22, 443])})
        self.assertEqual(db.one("SELECT status FROM scans WHERE id=?", (sid2,))["status"], "cancelled")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM alerts")["n"], 0)
        # partial results are still visible
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE port=443")["n"], 1)

    def test_queued_job_can_be_cancelled_and_never_claimed(self):
        rid, sid = remote.dispatch(self.node["id"], self.target(), mode="full")
        self.assertEqual(remote.cancel(rid), "queued")
        self.assertEqual(db.one("SELECT status FROM scans WHERE id=?", (sid,))["status"], "cancelled")
        self.assertIsNone(remote.next_job(self.auth, {}))

    def test_active_job_cancel_is_cooperative_and_idempotent_upload(self):
        rid, sid = self.claim()
        self.assertEqual(remote.cancel(rid), "running")
        self.assertTrue(remote.progress(self.auth, rid, {"phase": "ports", "ports": 2}))
        res = self.finish(rid, {"ok": True, "payload": self.payload([22])})
        self.assertEqual(res["status"], "cancelled")
        dup = self.finish(rid, {"ok": True, "payload": self.payload([22])})
        self.assertTrue(dup.get("duplicate"))
        self.assertEqual(db.one("SELECT COUNT(*) n FROM hosts")["n"], 1)

    def test_status_view_uses_negative_job_id(self):
        rid, sid = remote.dispatch(self.node["id"], self.target(), mode="full")
        views = remote.remote_views()
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0]["job_id"], -rid)
        self.assertTrue(views[0]["running"])
        self.assertEqual(views[0]["scan_id"], sid)
        self.assertIn("probe-a", views[0]["node"])


    def test_remote_scan_marks_missing_host_offline_after_misses(self):
        rid, _sid = self.claim()
        self.finish(rid, {"ok": True, "payload": self.payload([22])})
        for _ in range(2):
            rid2, _sid2 = self.claim()
            self.finish(rid2, {"ok": True, "payload": self.payload([], hosts=[])})
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip='203.0.113.1'")["up"], 0)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM alerts WHERE kind='host_down'")["n"], 1)

    def test_delete_refuses_active_job(self):
        remote.dispatch(self.node["id"], self.target(), mode="full")
        with self.assertRaises(ValueError):
            remote.delete_node(self.node["id"])

    def test_a_passive_claim_arrives_as_a_claim_not_as_an_open_port(self):
        """A local scan stores an internetdb port as `claimed`. Dropping claims from the upload made the same seed
        look port-less on a remote scan, and re-labelling them as measurements would invent open ports."""
        rid, _sid = self.claim()
        body = self.payload([80])
        body["ports"].append({"ip": "203.0.113.1", "port": 22, "proto": "tcp", "service": "ssh", "source": "internetdb"})
        self.finish(rid, {"ok": True, "payload": body})
        self.assertEqual(db.one("SELECT state FROM ports WHERE port=80")["state"], "open")
        self.assertEqual(db.one("SELECT state FROM ports WHERE port=22")["state"], "claimed")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"], 1)

    def test_the_worker_uploads_claims_as_well_as_measurements(self):
        from app.easm import agent
        c = db.get_conn()
        sid = c.execute("INSERT INTO scans(target_id, scope, kind, status, started_at) VALUES (?,?,'full','ok',?)",
                        (self.tid, "203.0.113.0/30", db.iso())).lastrowid
        c.execute("INSERT INTO hosts(ip, target_id, up, last_scan_id) VALUES ('203.0.113.1', ?, 1, ?)", (self.tid, sid))
        for port, state, src in ((80, "open", "nmap"), (22, "claimed", "internetdb"), (443, "unverified", "masscan"),
                                 (3306, "closed", "nmap")):
            c.execute("INSERT INTO ports(ip, port, proto, state, source, last_scan_id) VALUES (?,?,'tcp',?,?,?)",
                      ("203.0.113.1", port, state, src, sid))
        c.commit()
        got = {p["port"] for p in agent._collect(self.tid, sid)["ports"]}
        self.assertEqual({80, 22, 443}, got)     # a closed port is history, not an observation to re-ingest

    def test_the_dispatched_target_carries_no_scanning_permission(self):
        rid, _sid = self.claim()
        row = db.one("SELECT * FROM remote_jobs WHERE id=?", (rid,))
        self.assertNotIn("authorized", remote._target_of(row))

    def test_the_worker_note_is_appended_once(self):
        rid, sid = self.claim()
        p = self.payload([22])
        p["scan"] = {"status": "ok", "message": "Baseline captured · 3 sub-domains of scanme.nmap.org"}
        self.finish(rid, {"ok": True, "payload": p})
        msg = db.one("SELECT message FROM scans WHERE id=?", (sid,))["message"]
        self.assertEqual(msg.count("Baseline captured"), 1)
        self.assertIn("3 sub-domains", msg)

    # ---- gaps closed on 28 Oct ----
    def test_missing_payload_fails_the_job_cleanly(self):
        rid, sid = self.claim()
        res = self.finish(rid, {"ok": True, "payload": {"scan": {"status": "ok"}}})
        self.assertFalse(res["ok"])
        self.assertEqual(db.one("SELECT status FROM remote_jobs WHERE id=?", (rid,))["status"], "error")
        self.assertEqual(db.one("SELECT status FROM scans WHERE id=?", (sid,))["status"], "error")

    def test_disabled_seed_is_never_claimed(self):
        rid, _sid = remote.dispatch(self.node["id"], self.target(), mode="full")
        db.get_conn().execute("UPDATE targets SET enabled=0 WHERE id=?", (self.tid,))
        db.get_conn().commit()
        self.assertIsNone(remote.next_job(self.auth, {}, "127.0.0.1"))
        row = db.one("SELECT status, message FROM remote_jobs WHERE id=?", (rid,))
        self.assertEqual(row["status"], "error")
        self.assertIn("disabled", row["message"])

    def test_queued_job_expires_after_the_ttl(self):
        rid, sid = remote.dispatch(self.node["id"], self.target(), mode="full")
        from datetime import timedelta
        db.get_conn().execute("UPDATE remote_jobs SET created_at=? WHERE id=?",
                              (db.iso(db.now() - timedelta(seconds=remote.QUEUE_TTL_SECONDS + 60)), rid))
        db.get_conn().commit()
        remote.sweep_stale()
        row = db.one("SELECT status, message FROM remote_jobs WHERE id=?", (rid,))
        self.assertEqual(row["status"], "error")
        self.assertIn("No scanner picked this scan up", row["message"])
        self.assertEqual(db.one("SELECT status FROM scans WHERE id=?", (sid,))["status"], "error")

    def test_queued_and_running_jobs_show_in_the_status_view(self):
        remote.dispatch(self.node["id"], self.target(), mode="full")
        views = remote.remote_views()
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0]["phase"], "waiting for scanner")
        self.assertTrue(views[0]["job_id"] < 0)

    def test_token_rotation_invalidates_the_old_token(self):
        node, new = remote.rotate_token(self.node["id"])
        self.assertIsNone(remote.authenticate_node(self.node["id"], self.token))
        self.assertIsNotNone(remote.authenticate_node(self.node["id"], new))
        self.assertTrue(node["token_rotated_at"])
        self.assertIsNone(remote.rotate_token(99999))

    def test_tools_and_hostname_are_recorded_from_the_heartbeat(self):
        remote.next_job(self.auth, {"version": "1.2", "hostname": "probe-host", "tools": ["nmap", "nuclei"]}, "10.0.0.5")
        row = [r for r in remote.list_nodes() if r["id"] == self.node["id"]][0]
        self.assertEqual(row["tools"], ["nmap", "nuclei"])
        self.assertEqual(row["hostname"], "probe-host")

    def test_late_result_after_a_heartbeat_gap_is_ingested(self):
        rid, sid = self.claim()
        db.get_conn().execute("UPDATE remote_jobs SET status='error', message=? WHERE id=?", (remote.STALE_MESSAGE, rid))
        db.get_conn().commit()
        res = self.finish(rid, {"ok": True, "payload": self.payload([22, 443])})
        self.assertTrue(res["ok"])
        self.assertEqual(db.one("SELECT status FROM remote_jobs WHERE id=?", (rid,))["status"], "done")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE ip='203.0.113.1'")["n"], 2)
        # a second, retried upload is still a no-op
        self.assertTrue(self.finish(rid, {"ok": True, "payload": self.payload([22, 443])}).get("duplicate"))

    def test_finished_history_is_pruned_per_scanner(self):
        for _ in range(4):
            rid, _sid = self.claim()
            self.finish(rid, {"ok": True, "payload": self.payload([22])})
        self.assertEqual(remote.prune_finished(keep=2), 2)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM remote_jobs")["n"], 2)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM scans")["n"], 4)   # the scans themselves stay

    def test_deleting_a_scanner_removes_its_job_history(self):
        rid, _sid = self.claim()
        self.finish(rid, {"ok": True, "payload": self.payload([22])})
        self.assertTrue(remote.delete_node(self.node["id"]))
        self.assertEqual(db.one("SELECT COUNT(*) n FROM remote_jobs")["n"], 0)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports")["n"], 1)   # measured inventory is kept

    def test_large_result_is_capped_not_rejected(self):
        rid, sid = self.claim()
        body = {"ok": True, "payload": {**self.payload(list(range(1, 2001))),
                                        "artifacts": [{"tool": "nmap", "command": f"nmap {i}", "output": "x" * 20000} for i in range(3500)]}}
        res = self.finish(rid, body)
        self.assertTrue(res["ok"])
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE ip='203.0.113.1'")["n"], 2000)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM scan_artifacts WHERE scan_id=?", (sid,))["n"], remote.MAX_ARTIFACTS)
        self.assertLessEqual(db.one("SELECT MAX(LENGTH(output)) n FROM scan_artifacts")["n"], remote.OUTPUT_TAIL)


class DeleteDataWithRemoteJob(RemoteTestCase):
    def test_delete_data_refuses_while_a_remote_job_is_queued(self):
        from fastapi import HTTPException
        from app.easm import server
        remote.dispatch(self.node["id"], self.target(), mode="full")
        with self.assertRaises(HTTPException) as cm:
            server.delete_scan_data(mock.MagicMock(), confirm="DELETE")
        self.assertEqual(cm.exception.status_code, 409)


class DeployFiles(RemoteTestCase):
    def deploy(self, base):
        from app.easm import server
        req = mock.MagicMock(); req.base_url = base + "/"
        with mock.patch.dict(os.environ, {"EASM_PUBLIC_URL": "", "EASM_SCANNER_IMAGE": "reg.example/aether-easm:1.2"}):
            return server._node_deploy(req, self.node, "tok-secret")

    def test_localhost_console_is_reached_through_the_docker_host(self):
        base, docker, python, env, env_name, warn, compose = self.deploy("http://127.0.0.1:8770")
        self.assertIn("EASM_CENTRAL_URL=http://host.docker.internal:8770", env)
        self.assertIn(f"EASM_NODE_ID={self.node['id']}", env)
        self.assertIn("EASM_NODE_TOKEN=tok-secret", env)
        self.assertEqual(warn, "")
        self.assertIn("image: reg.example/aether-easm:1.2", compose)
        self.assertIn(f"env_file: {env_name}", compose)
        self.assertIn("--health", compose)
        self.assertNotIn("tok-secret", compose + docker + python)   # the token lives only in the env file

    def test_remote_console_keeps_its_url_and_warns_on_plain_http(self):
        _b, _d, _p, env, _n, warn, _c = self.deploy("http://aether.corp:8770")
        self.assertIn("EASM_CENTRAL_URL=http://aether.corp:8770", env)
        self.assertIn("HTTP", warn)
        _b, _d, _p, env, _n, warn, _c = self.deploy("https://aether.corp")
        self.assertIn("EASM_CENTRAL_URL=https://aether.corp", env)
        self.assertEqual(warn, "")

    def test_ping_records_contact_without_claiming_a_scan(self):
        from app.easm import server
        remote.dispatch(self.node["id"], self.target(), mode="full")
        req = mock.MagicMock(); req.headers = {"authorization": "Bearer " + self.token}
        with mock.patch.object(server, "_require_node", return_value=self.node), \
             mock.patch.object(server.auth, "client_ip", return_value="10.0.0.9"):
            out = server.node_ping(req, self.node["id"], {"hostname": "probe-1", "tools": ["nmap"], "version": "t"})
        self.assertTrue(out["ok"])
        self.assertEqual(out["queued"], 1)
        n = [r for r in remote.list_nodes() if r["id"] == self.node["id"]][0]
        self.assertTrue(n["online"])
        self.assertEqual(n["hostname"], "probe-1")
        self.assertEqual(n["queued"], 1)               # still queued: ping never claims

    def test_ping_path_is_a_node_agent_route(self):
        from app.easm import auth
        self.assertTrue(auth._NODE_AGENT_RX.match("/api/easm/nodes/3/ping"))
        self.assertFalse(auth._NODE_AGENT_RX.match("/api/easm/nodes/3/rotate"))


class RemoteOnlyConsole(RemoteTestCase):
    def setUp(self):
        super().setUp()
        self._env = mock.patch.dict(os.environ, {"EASM_SCAN_MODE": "remote"})
        self._env.start()
        self.addCleanup(self._env.stop)
        db.set_settings({"default_scanner_id": ""})

    def test_scan_now_is_queued_on_a_scanner_not_run_here(self):
        jid = scanner.run_scan(self.target()["id"], None, trigger="manual", mode="full", policy="ondemand")
        self.assertIsNotNone(jid)
        self.assertLess(jid, 0)                                   # a remote job, not a local thread
        job = db.one("SELECT * FROM remote_jobs WHERE id=?", (-jid,))
        self.assertEqual((job["node_id"], job["status"]), (self.node["id"], "queued"))
        self.assertFalse([j for j in scanner.jobs_snapshot() if j.get("running")])

    def test_scheduled_scan_keeps_its_trigger_and_policy(self):
        jid = scanner.run_scan(self.target()["id"], trigger="scheduled", policy="weekly")
        job = db.one("SELECT * FROM remote_jobs WHERE id=?", (-jid,))
        self.assertEqual(job["policy"], "weekly")
        self.assertEqual(db.one("SELECT trigger FROM scans WHERE id=?", (job["scan_id"],))["trigger"], "scheduled")

    def test_default_scanner_wins_and_no_scanner_refuses_clearly(self):
        other, _tok = remote.create_node("probe-b", "tester")
        db.set_settings({"default_scanner_id": str(other["id"])})
        self.assertEqual(remote.pick_node()["id"], other["id"])
        db.get_conn().execute("DELETE FROM scanner_nodes"); db.get_conn().commit()
        tid = self.target()["id"]
        self.assertIsNone(scanner.run_scan(tid, None, trigger="manual"))
        self.assertIn("No remote scanner", scanner.refusal_reason(tid))

    def test_connectors_report_the_tools_scanners_have(self):
        from app.easm import server
        remote.touch(self.auth, {"tools": ["nmap", "nuclei"], "hostname": "probe"}, "127.0.0.1")
        st = server._scan_tool_status()
        self.assertTrue(st["nmap"]["found"])
        self.assertIn("probe-a", st["nmap"]["path"])
        self.assertFalse(st["katana"]["found"])

    def test_the_worker_itself_still_scans_locally(self):
        with mock.patch.object(scanner, "_run_remote") as rr, mock.patch.object(scanner.threading.Thread, "start"):
            jid = scanner.run_scan(self.target()["id"], None, trigger="remote", mode="passive")
        rr.assert_not_called()
        self.assertGreater(jid, 0)                                # a local job on the worker
        scanner.JOBS[jid]["running"] = False                       # its thread never started: release the seed


class AgentHealth(unittest.TestCase):
    def test_health_follows_the_heartbeat_file(self):
        from app.easm import agent
        with mock.patch.object(agent.db, "DB_PATH", os.path.join(_TMP, "hb", "agent.db")):
            os.makedirs(os.path.join(_TMP, "hb"), exist_ok=True)
            self.assertEqual(agent.health(), 1)        # never reached the console
            agent._beat()
            self.assertEqual(agent.health(), 0)
            with open(agent._heartbeat_path(), "w") as fh:
                fh.write(str(int(time.time()) - 3600))
            self.assertEqual(agent.health(), 1)        # stale


class AgentUpload(unittest.TestCase):
    def test_backoff_then_save_on_rejected_token(self):
        from app.easm import agent
        calls = []
        def fake_post(*a, **kw):
            calls.append(1)
            raise RuntimeError("HTTP 401: Invalid scanner token")
        with mock.patch.object(agent, "_post", side_effect=fake_post), mock.patch.object(agent.db, "DB_PATH", os.path.join(_TMP, "agent.db")):
            out = agent.upload("http://c", 1, "t", 7, {"ok": True}, sleep=lambda s: None)
        self.assertEqual(len(calls), 1)            # a rejected token is not retried
        self.assertTrue(out.startswith("saved:"))
        self.assertTrue(os.path.exists(out[6:]))

    def test_transient_failures_retry_with_growing_delay(self):
        from app.easm import agent
        n = {"i": 0}
        def flaky(*a, **kw):
            n["i"] += 1
            if n["i"] < 4:
                raise RuntimeError("HTTP 502: bad gateway")
            return {"status": "ok"}
        delays = []
        with mock.patch.object(agent, "_post", side_effect=flaky):
            self.assertEqual(agent.upload("http://c", 1, "t", 8, {"ok": True}, sleep=delays.append), "uploaded")
        self.assertEqual(delays, [15, 30, 60])


if __name__ == "__main__":
    unittest.main()
