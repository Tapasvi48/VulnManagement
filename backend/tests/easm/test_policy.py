"""Scan policies (easm/policy.py): validation, storage, how a policy narrows the pipeline, the scheduler handing a
due seed the weekly policy, and GET / PUT /api/easm/policies. Throw-away SQLite only. Run:
    python -m unittest discover -s easm/tests -t .
"""
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from app.easm import auth, db, policy, scanner

_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-policy-test-")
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


class PolicyDB(unittest.TestCase):
    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()

    def add_target(self, value="45.33.32.156", **kw):
        cols = {"label": value, "value": value, "kind": "ip", "enabled": 1, "authorized": 1, "schedule_minutes": 1440,
                "max_ips": 256, "created_at": db.iso(), **kw}
        cur = self.c.execute(f"INSERT INTO targets({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", list(cols.values()))
        self.c.commit()
        return cur.lastrowid

    def add_scan(self, tid, ago_days, policy_=None, kind="full", status="ok", asset_ips="[]"):
        self.c.execute("INSERT INTO scans(target_id, kind, status, started_at, trigger, policy, asset_ips) VALUES (?,?,?,?,?,?,?)",
                       (tid, kind, status, db.iso(db.now() - timedelta(days=ago_days)), "scheduled", policy_, asset_ips))
        self.c.commit()

    def set_last(self, tid, days, col="last_scan_at"):
        self.c.execute(f"UPDATE targets SET {col}=? WHERE id=?", (db.iso(db.now() - timedelta(days=days)), tid))
        self.c.commit()


# ------------------------------------------------------------------ validation
class ValidationTests(unittest.TestCase):
    def test_defaults_are_valid_and_match_the_brief(self):
        for cad, pol in policy.DEFAULTS.items():
            ok, errs = policy.validate(pol)
            self.assertEqual(errs, [], cad)
        d = policy.DEFAULTS
        # on-demand is a seed's first look (and every Scan now): the complete picture — all ports on the live hosts,
        # every passive source, every web / TLS tool, crawl, screenshots, and a deep scan when one is due
        self.assertEqual(d["ondemand"]["ports"], "full")
        self.assertEqual(d["ondemand"]["engines"], ["masscan"])
        self.assertEqual(d["ondemand"]["passive"], list(policy.PASSIVE_TOOLS))
        self.assertEqual(d["ondemand"]["web"], list(policy.DEFAULT_WEB_TOOLS))   # whatweb is opt-in (httpx -td covers it)
        self.assertNotIn("whatweb", d["ondemand"]["web"])
        self.assertTrue(all(d["ondemand"][k] for k in policy.BOOL_STEPS if k != "bbot"))
        self.assertEqual(d["ondemand"]["deep"], "due")
        # weekly: everything, with an automatic sweep (top ports; full 65,535 when the seed is due) and a deep scan
        # when Settings says one is due. A weekly full sweep does not scale to a million-address seed.
        self.assertEqual(d["weekly"]["ports"], "full")   # the weekly delta uses the same full coverage
        self.assertEqual(d["weekly"]["passive"], list(policy.PASSIVE_TOOLS))
        self.assertEqual(d["weekly"]["web"], list(policy.DEFAULT_WEB_TOOLS))
        self.assertTrue(all(d["weekly"][k] for k in policy.BOOL_STEPS if k != "bbot"))
        self.assertEqual(d["weekly"]["deep"], "due")
        # BBOT is off in every default: it is the one engine an operator opts into
        self.assertFalse(any(p["bbot"] for p in d.values()))

    def test_types_and_unknown_keys_are_refused(self):
        base = dict(policy.DEFAULTS["weekly"])
        for bad, msg in ((dict(base, udp="yes"), "udp must be true or false"),
                         (dict(base, ports="half"), "ports must be one of"),
                         (dict(base, deep="sometimes"), "deep must be one of"),
                         (dict(base, web=["httpx", "sqlmap"]), "web must be a list"),
                         (dict(base, passive=["internetdb", "shodan-ui"]), "passive must be a list"),
                         (dict(base, engines="masscan"), "engines must be a list"),
                         (dict(base, exploit=True), "unknown step: exploit")):
            ok, errs = policy.validate(bad)
            self.assertIsNone(ok)
            self.assertTrue(any(msg in e for e in errs), (bad, errs))
        partial = dict(base)
        del partial["nuclei"]
        self.assertIn("missing step: nuclei", policy.validate(partial)[1])

    def test_dependencies(self):
        base = dict(policy.DEFAULTS["weekly"])
        _ok, errs = policy.validate(dict(base, verify=False))
        self.assertTrue(any("needs nmap verification" in e for e in errs))
        _ok, errs = policy.validate(dict(base, ports="off"))
        self.assertTrue(any("needs a port sweep" in e for e in errs))
        # a sweep with no engine would probe nothing at all
        _ok, errs = policy.validate(dict(base, engines=[]))
        self.assertTrue(any("needs a discovery engine" in e for e in errs))
        nothing = {k: False for k in policy.BOOL_STEPS}
        _ok, errs = policy.validate(dict(nothing, passive=[], engines=[], ports="off", web=[], deep="off"))
        self.assertTrue(any("passive recon or a port sweep" in e for e in errs))
        # passive-only is a legal policy: nothing sent to the target
        ok, errs = policy.validate(dict(nothing, passive=["internetdb"], engines=[], ports="off", web=[], deep="off"))
        self.assertEqual(errs, [])
        self.assertEqual(ok["passive"], ["internetdb"])

    def test_tool_steps_are_ordered_and_deduped(self):
        ok, _ = policy.validate(dict(policy.DEFAULTS["weekly"], web=["nikto", "httpx", "httpx"],
                                      passive=["dnsx", "dnsx", "crtsh"], engines=["naabu", "masscan"]))
        self.assertEqual(ok["web"], ["httpx", "nikto"])
        self.assertEqual(ok["passive"], ["crtsh", "dnsx"])
        self.assertEqual(ok["engines"], ["masscan", "naabu"])   # canonical order, no duplicates

    def test_summary_reads_plainly(self):
        s = policy.summary("ondemand", dict(policy.DEFAULTS["ondemand"], ports="top", passive=["internetdb", "crtsh", "subfinder", "dnsx", "takeover"],
                                            web=["httpx", "tlsx"], udp=False), {"warm_top_ports": "1000"})
        self.assertTrue(s.startswith("Scan now: passive recon (InternetDB, crt.sh, subfinder, dnsx, Takeover check), "
                                     "a top-1000 port sweep with masscan"), s)
        self.assertIn("web / TLS (httpx, tlsx)", s)
        self.assertNotIn("UDP", s)
        self.assertIn("full 65,535-port sweep of the live hosts", policy.summary("ondemand", policy.DEFAULTS["ondemand"]))
        self.assertNotIn("nuclei", policy.summary("ondemand", dict(policy.DEFAULTS["ondemand"], nuclei=False)))
        full = policy.summary("weekly", policy.DEFAULTS["weekly"])
        self.assertTrue(full.startswith("Every week: "), full)
        self.assertIn("full 65,535-port sweep", full)
        self.assertIn("a deep scan when one is due", full)


# ------------------------------------------------------------------ storage
class StorageTests(PolicyDB):
    def test_defaults_until_saved_then_partial_merge(self):
        self.assertEqual(policy.get_all(), policy.DEFAULTS)
        saved, errs = policy.save({"ondemand": {"udp": False}}, who="alice")
        self.assertEqual(errs, {})
        self.assertFalse(saved["ondemand"]["udp"])
        self.assertEqual(saved["ondemand"]["ports"], "full")          # the rest kept
        self.assertEqual(saved["weekly"], policy.DEFAULTS["weekly"])
        self.assertEqual(policy.meta()["ondemand"]["updated_by"], "alice")

    def test_one_bad_policy_writes_nothing(self):
        _saved, errs = policy.save({"ondemand": {"udp": False}, "weekly": {"verify": False}})
        self.assertIn("weekly", errs)
        self.assertTrue(policy.get("ondemand")["udp"])   # the valid half was not written either
        _saved, errs = policy.save({"hourly": {}})
        self.assertIn("hourly", errs)
        self.assertIn("unknown policy", errs["hourly"][0])

    def test_corrupt_row_falls_back_to_default(self):
        self.c.execute("INSERT INTO scan_policies(cadence, steps) VALUES ('weekly', '{not json')")
        self.c.commit()
        self.assertEqual(policy.get("weekly"), policy.DEFAULTS["weekly"])

    def test_the_old_four_cadence_rows_are_ignored(self):
        """Policies saved before the two-policy model still sit in the table. They must not resurrect a cadence the
        scheduler no longer runs, and a legacy row's `passive: true` boolean means every passive tool."""
        import json as _json
        legacy = dict(policy.DEFAULTS["ondemand"])
        del legacy["engines"]
        legacy["passive"] = True
        self.c.execute("INSERT INTO scan_policies(cadence, steps, updated_at) VALUES (?,?,?)",
                       ("monthly", _json.dumps(legacy), db.iso()))
        self.c.execute("INSERT INTO scan_policies(cadence, steps, updated_at) VALUES (?,?,?)",
                       ("ondemand", _json.dumps(legacy), db.iso()))
        self.c.commit()
        got = policy.get_all()
        self.assertEqual(set(got), set(policy.CADENCES))
        self.assertEqual(got["ondemand"]["passive"], list(policy.PASSIVE_TOOLS))
        self.assertEqual(got["ondemand"]["engines"], ["masscan"])   # the default fills the step the old policy lacked


# ------------------------------------------------------------------ which policy a scan runs
class PolicyChoiceTests(PolicyDB):
    def test_every_scheduled_scan_runs_the_weekly_policy(self):
        """There is no tier to work out any more: a scheduled scan is the recurring one, so it gets the thorough
        policy. An operator who wants a lighter recurring pass edits that policy."""
        s = db.get_settings()
        tid = self.add_target()
        self.assertEqual(policy.cadence_for({"id": tid}, s), "weekly")
        self.add_scan(tid, 1, policy_="weekly")
        self.set_last(tid, 1, "last_full_sweep_at")
        self.assertEqual(policy.cadence_for({"id": tid}, s), "weekly")


# ------------------------------------------------------------------ applying a policy to one scan
class EffectiveSettingsTests(unittest.TestCase):
    S = {"passive_enabled": "1", "fast_enabled": "1", "active_enabled": "1", "udp_enabled": "1", "katana_enabled": "1",
         "nuclei_enabled": "1", "enrich_enabled": "1", "mirror_enabled": "1", "snapshot_enabled": "1",
         "screenshot_enabled": "1", "bbot_enabled": "0", "subfinder_enabled": "1", "dnsx_enabled": "1",
         "takeover_enabled": "1", "amass_enabled": "0", "passive_sources": "internetdb,crtsh,alienvault,virustotal",
         "osint_wappalyzer_enabled": "1", **{f"{t}_enabled": "1" for t in policy.WEB_TOOLS}}

    def test_ondemand_is_the_complete_first_scan(self):
        e = policy.effective_settings(self.S, policy.DEFAULTS["ondemand"])
        for k in ("passive_enabled", "fast_enabled", "active_enabled", "enrich_enabled", "udp_enabled", "katana_enabled",
                  "mirror_enabled", "screenshot_enabled", "snapshot_enabled", "nuclei_enabled", "subfinder_enabled",
                  "dnsx_enabled", "takeover_enabled", "osint_wappalyzer_enabled", *[f"{t}_enabled" for t in policy.DEFAULT_WEB_TOOLS]):
            self.assertEqual(e[k], "1", k)
        self.assertEqual(e["whatweb_enabled"], "0")   # opt-in: httpx -td identifies the stack already
        self.assertEqual(e["bbot_enabled"], "0")
        self.assertEqual((e["policy_sweep"], e["policy_deep"], e["policy_identity"]), ("full", "due", "1"))
        # a narrowed on-demand policy still narrows: the keyless OSINT sources follow the "osint" passive tool
        narrow = policy.effective_settings(self.S, dict(policy.DEFAULTS["ondemand"], passive=["internetdb"]))
        self.assertEqual(narrow["osint_wappalyzer_enabled"], "0")

    def test_passive_tools_narrow_the_source_list_not_just_the_flag(self):
        """Dropping "reputation" must drop the five reputation feeds from the source list, and keeping internetdb
        must keep it — otherwise the policy says one thing and the passive phase runs another."""
        e = policy.effective_settings(self.S, dict(policy.DEFAULTS["ondemand"],
                                                   passive=["internetdb", "subfinder", "dnsx"]))
        self.assertEqual(e["passive_sources"], "internetdb")
        self.assertEqual(e["subfinder_enabled"], "1")
        e = policy.effective_settings(self.S, dict(policy.DEFAULTS["ondemand"],
                                                   passive=["internetdb", "crtsh", "reputation"]))
        # the policy names the feeds itself — not a leftover Settings list — so all five reputation feeds come back
        self.assertEqual(e["passive_sources"], "internetdb,crtsh," + ",".join(policy.REPUTATION_TOKENS))
        self.assertEqual(e["subfinder_enabled"], "0")
        self.assertEqual(e["dnsx_enabled"], "0")

    def test_the_discovery_engine_choice_reaches_the_sweep(self):
        get = lambda eng: policy.effective_settings(self.S, dict(policy.DEFAULTS["weekly"], engines=list(eng)))["tcp_discovery_engine"]
        self.assertEqual(get(("masscan",)), "masscan")
        self.assertEqual(get(("naabu",)), "naabu")
        self.assertEqual(get(("masscan", "naabu")), "both")

    def test_the_full_sweep_is_a_setting_the_pipeline_reads(self):
        self.assertEqual(policy.effective_settings(self.S, dict(policy.DEFAULTS["weekly"], ports="auto"))["policy_sweep"], "auto")
        self.assertEqual(policy.effective_settings(self.S, policy.DEFAULTS["weekly"])["policy_sweep"], "full")
        self.assertEqual(policy.effective_settings(self.S, policy.DEFAULTS["ondemand"])["policy_sweep"], "full")
        self.assertEqual(policy.effective_settings(self.S, dict(policy.DEFAULTS["weekly"], ports="full"))["policy_sweep"], "full")

    def test_the_policy_decides_not_a_stale_settings_switch(self):
        """Settings lost its per-tool switches; a value an older Settings page left behind must neither block a tool
        the policy runs nor run one the policy leaves off."""
        e = policy.effective_settings(dict(self.S, nikto_enabled="0", bbot_enabled="0"), dict(policy.DEFAULTS["weekly"], bbot=True))
        self.assertEqual(e["nikto_enabled"], "1")
        self.assertEqual(e["bbot_enabled"], "1")
        e = policy.effective_settings(dict(self.S, bbot_enabled="1", nikto_enabled="1"), dict(policy.DEFAULTS["weekly"], web=["httpx"]))
        self.assertEqual(e["bbot_enabled"], "0")      # off in every default policy
        self.assertEqual(e["nikto_enabled"], "0")

    def test_no_web_tools_means_no_enrichment_phase(self):
        e = policy.effective_settings(self.S, dict(policy.DEFAULTS["ondemand"], web=[]))
        self.assertEqual(e["enrich_enabled"], "0")


# ------------------------------------------------------------------ the scheduler and the weekly pass
class SchedulerTests(PolicyDB):
    def test_weekly_schedule_makes_every_seed_due_after_seven_days(self):
        """With the weekly switch on, a seed with no repeat interval of its own is re-scanned 7 days after its last
        scan; with it off, only seeds that asked for a schedule are ever scheduled."""
        own = self.add_target("45.33.32.1", schedule_minutes=1440)
        quiet = self.add_target("45.33.32.2", schedule_minutes=0)
        self.set_last(own, 1)
        self.set_last(quiet, 8)
        db.set_settings({"weekly_scan_enabled": "0"})
        self.assertEqual([t["id"] for t in scanner.due_targets()], [])
        db.set_settings({"weekly_scan_enabled": "1"})
        self.assertEqual([t["id"] for t in scanner.due_targets()], [quiet])
        self.set_last(quiet, 6)
        self.assertEqual([t["id"] for t in scanner.due_targets()], [])
        self.set_last(own, 2)          # its own daily interval, not the weekly one
        self.assertEqual([t["id"] for t in scanner.due_targets()], [own])

    def test_scheduler_tick_is_still_off_when_both_switches_are_off(self):
        """`auto_scan_minutes` alone used to gate the tick; the weekly schedule has to be able to drive it too."""
        tid = self.add_target("45.33.32.1", schedule_minutes=0)
        self.set_last(tid, 30)
        db.set_settings({"auto_scan_minutes": "0", "weekly_scan_enabled": "0"})
        with mock.patch.object(scanner, "run_scan") as run, mock.patch.object(scanner, "jobs_snapshot", return_value=[]):
            self.assertEqual(scanner.scheduler_tick(), [])
            run.assert_not_called()
        db.set_settings({"weekly_scan_enabled": "1"})
        calls = []
        with mock.patch.object(scanner, "run_scan", side_effect=lambda tid, **kw: calls.append((tid, kw.get("policy"))) or 7), \
             mock.patch.object(scanner, "jobs_snapshot", return_value=[]):
            scanner.scheduler_tick()
        self.assertEqual(calls, [(tid, "weekly")])

    def test_worker_applies_the_policy(self):
        """A scan that runs the on-demand policy narrows the pipeline: no UDP / crawl / mirror, a top sweep, the
        cheap web tools only — and its scans row records the policy."""
        tid = self.add_target()
        saved, errs = policy.save({"ondemand": {"nuclei": False, "ports": "top", "udp": False, "katana": False,
                                                "mirror": False, "web": ["httpx", "tlsx"]}}, who="t")
        self.assertEqual(errs, {})
        seen = {}

        def fake_disc(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
            seen.setdefault("ports", []).append(ports)
            return {"45.33.32.156": {80: {"masscan"}}}, []
        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), \
             mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", return_value={"45.33.32.156": {"ports": [
                 {"port": 80, "proto": "tcp", "service": "http", "product": "", "version": "", "source": "nmap"}], "vulns": []}}), \
             mock.patch.object(scanner, "_nmap_udp") as udp, \
             mock.patch.object(scanner, "_run_nuclei") as nuc, \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch.object(scanner.enrich, "enrich_host", return_value={"ports": [], "vulns": [], "web": [], "failed": set()}) as enr, \
             mock.patch.object(scanner.enrich, "mirror_site") as mir, \
             mock.patch.object(scanner.sources, "passive_many", return_value=[]), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner.notify, "dispatch", return_value={}):
            self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
            self.c.execute("INSERT INTO hosts(ip, target_id, up, full_sweep_at) VALUES ('45.33.32.156', ?, 1, ?)", (tid, db.iso()))
            self.c.commit()
            job = scanner._new_job("t", "full", tid)
            scanner._worker(job, tid, None, "scheduled", "full", [], False, "ondemand")
        # the sweep is fixed: a saved "top" reads as the full 65,535-port sweep (no top-port list is handed to masscan)
        self.assertTrue(seen["ports"])
        self.assertIsNone(seen["ports"][-1])
        self.assertEqual(policy.get("ondemand")["ports"], "full")
        udp.assert_not_called()
        nuc.assert_not_called()
        mir.assert_not_called()
        self.assertEqual(enr.call_count, 1)                # httpx / tlsx still run on the web service
        self.assertEqual(enr.call_args[0][2]["nikto_enabled"], "0")
        row = db.one("SELECT policy, status FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 1", (tid,))
        self.assertEqual((row["policy"], row["status"]), ("ondemand", "ok"))
        # a pass without nuclei is not a deep pass: the fingerprint that lets a later scan skip nuclei is not stamped
        self.assertFalse((db.one("SELECT deep_fp FROM hosts WHERE ip='45.33.32.156'") or {}).get("deep_fp"))

    def _run_full(self, passive_many):
        tid = self.add_target()
        calls = {"disc_thread": None, "verify": []}

        def fake_disc(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
            calls["disc_thread"] = scanner.threading.current_thread().name
            return {"45.33.32.156": {80: {"masscan"}}}, []

        def fake_detail(ip, pset, *a, **kw):
            calls["verify"].append(set(pset))
            return {ip: {"ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "", "version": "", "source": "nmap"}], "vulns": []}}
        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), \
             mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", side_effect=fake_detail), \
             mock.patch.object(scanner, "_nmap_udp", return_value={}), \
             mock.patch.object(scanner, "_run_nuclei", return_value=[]), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch.object(scanner.enrich, "enrich_host", return_value={"ports": [], "vulns": [], "web": [], "failed": set()}), \
             mock.patch.object(scanner.enrich, "mirror_site", return_value={}), \
             mock.patch.object(scanner.enrich, "page_snapshot", return_value=None), \
             mock.patch.object(scanner.sources, "passive_many", side_effect=passive_many), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner.notify, "dispatch", return_value={}):
            job = scanner._new_job("t", "full", tid)
            scanner._worker(job, tid, None, "manual", "full", [], False)
        return tid, calls, job

    def test_passive_lookups_run_beside_the_sweep_and_feed_verification(self):
        seen = {}

        def passive_many(ips, s):
            seen["thread"] = scanner.threading.current_thread().name
            time.sleep(0.2)   # slower than the (mocked) sweep: verification must still wait for it
            for ip in ips:
                yield ip, {"ports": [{"port": 8080, "proto": "tcp", "service": "http", "source": "internetdb"}], "vulns": []}
        tid, calls, job = self._run_full(passive_many)
        self.assertNotEqual(seen["thread"], calls["disc_thread"])   # side by side, not in series
        self.assertIn("easm-side", seen["thread"])
        self.assertTrue(calls["verify"] and {80, 8080} <= calls["verify"][0])   # the passive claim was verified
        row = db.one("SELECT status FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 1", (tid,))
        self.assertEqual(row["status"], "ok")

    def test_a_failed_passive_pass_still_fails_the_scan(self):
        def passive_many(ips, s):
            raise RuntimeError("internetdb exploded")
            yield  # noqa: unreachable — makes this a generator
        tid, _calls, _job = self._run_full(passive_many)
        row = db.one("SELECT status, message FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 1", (tid,))
        self.assertEqual(row["status"], "error")
        self.assertIn("internetdb exploded", row["message"])

    def test_a_policy_only_narrows_a_full_scan(self):
        """A scan started with "Scan now" runs the on-demand policy; a passive or fast run has no steps for a
        policy to remove, so it carries none."""
        tid = self.add_target()
        with mock.patch.object(scanner.threading, "Thread") as th:
            jid = scanner.run_scan(tid, trigger="manual", mode="passive", policy="ondemand")
            self.assertIsNotNone(jid)
            self.assertIsNone(th.call_args.kwargs["args"][-1])
            scanner.JOBS.pop(jid, None)
            jid = scanner.run_scan(tid, trigger="manual", mode="full", policy="ondemand")
            self.assertEqual(th.call_args.kwargs["args"][-1], "ondemand")
            scanner.JOBS.pop(jid, None)


# ------------------------------------------------------------------ API
class ApiTests(PolicyDB):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from app.easm import server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "policy-test-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer policy-test-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def test_get_lists_policies_steps_and_seeds(self):
        tid = self.add_target()
        self.add_scan(tid, 2, status="error")     # a failed attempt: no last_scan_at, but the scheduler waits on it
        d = self.client.get("/api/easm/policies").json()
        self.assertEqual([c["key"] for c in d["cadences"]], list(policy.CADENCES))
        self.assertEqual([s["key"] for s in d["steps"]], list(policy.STEP_KEYS))
        self.assertEqual(d["policies"], policy.DEFAULTS)
        self.assertTrue(d["summaries"]["ondemand"].startswith("Scan now:"))
        self.assertTrue(d["summaries"]["weekly"].startswith("Every week:"))
        self.assertEqual(len(d["seeds"]), 1)
        seed = d["seeds"][0]
        self.assertEqual({k: seed[k] for k in ("id", "value", "label", "schedule_minutes")},
                         {"id": tid, "value": "45.33.32.156", "label": "45.33.32.156", "schedule_minutes": 1440})
        self.assertIsNone(seed["last_scan_at"])
        self.assertTrue(seed["last_attempt"])     # what the UI counts "next run" from
        self.assertFalse(d["weekly_enabled"])

    def test_put_validates_and_saves(self):
        r = self.client.put("/api/easm/policies", json={"policies": {"ondemand": {"katana": True}}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["policies"]["ondemand"]["katana"])
        self.assertEqual(r.json()["meta"]["ondemand"]["updated_by"], "api-token")
        self.assertTrue(policy.get("ondemand")["katana"])
        for body, msg in (({"policies": {"weekly": {"verify": False}}}, "needs nmap verification"),
                          ({"policies": {"weekly": {"ports": 65535}}}, "ports must be one of"),
                          ({"policies": {"monthly": {}}}, "unknown policy"),
                          ({"policies": {"ondemand": {"rm": True}}}, "unknown step"),
                          ({}, "send {policies")):
            r = self.client.put("/api/easm/policies", json=body)
            self.assertEqual(r.status_code, 400, body)
            self.assertIn(msg, r.json()["detail"])
        self.assertTrue(policy.get("ondemand")["katana"])   # refused writes changed nothing

    def test_the_weekly_switch_is_the_schedules_setting(self):
        """The schedule for the recurring pass lives on the Weekly policy: one request turns the scheduler on."""
        r = self.client.put("/api/easm/policies", json={"weekly_enabled": True})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["weekly_enabled"])
        self.assertEqual(db.get_settings()["weekly_scan_enabled"], "1")
        self.assertTrue(self.client.put("/api/easm/policies", json={"weekly_enabled": False}).status_code == 200)
        self.assertEqual(db.get_settings()["weekly_scan_enabled"], "0")

    def test_edit_is_admin_only(self):
        self.assertEqual(auth.required_role("PUT", "/api/easm/policies"), "admin")
        self.assertEqual(auth.required_role("GET", "/api/easm/policies"), "viewer")
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN_ROLE": "analyst"}):
            r = self.client.put("/api/easm/policies", json={"policies": {"ondemand": {"udp": False}}})
            self.assertEqual(r.status_code, 403)
            self.assertEqual(self.client.get("/api/easm/policies").status_code, 200)
        self.assertTrue(policy.get("ondemand")["udp"])   # the analyst's change (UDP off) was refused, default kept


if __name__ == "__main__":
    unittest.main()
