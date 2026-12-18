"""Deep-engine cancellation (easm/sources.py): when the operator stops a scan, Nessus and OpenVAS must have their
own remote task stopped and come back as `sources.CANCELLED` — never as "no findings", which the worker would read
as a completed clean pass and stamp the seed's deep cadence for two weeks. No network, no Nessus, no GVM: every
engine call is a recorder. Run:
    python -m unittest discover -s easm/tests -t .
"""
import sys
import threading
import types
import unittest
from unittest import mock

from app.easm import sources


class CallRecorder:
    """Stands in for sources._nessus_call: answers (method, path) from `responses` and records what was asked.

    A pattern ending in `$` matches by prefix, so ("/scans/77/hosts/$") covers every per-host detail call."""

    def __init__(self, responses, on_call=None):
        self.calls = []
        self.responses = responses
        self.on_call = on_call

    def __call__(self, s, path, method="GET", body=None, timeout=20):
        self.calls.append((method, path))
        if self.on_call:
            self.on_call(method, path)
        for (m, p), resp in self.responses:
            if m == method and (p == path or (p.endswith("$") and path.startswith(p[:-1]))):
                return resp, ""
        return {}, ""

    def asked(self, method, path):
        return (method, path) in self.calls

    def count(self, method, prefix):
        return len([1 for (m, p) in self.calls if m == method and p.startswith(prefix)])


NESSUS_OK = {"ok": True, "nessus_type": "Essentials", "templates": [{"id": 1, "name": "Basic"}], "policies": []}
SETTINGS = {"nessus_enabled": "1", "nessus_url": "https://nessus:8834", "nessus_user": "scanner",
            "nessus_pass": "secret", "nessus_policy": ""}
IPS = ["45.33.32.156", "45.33.32.157"]
CREATED = (("POST", "/scans"), {"scan": {"id": 77}})
RUNNING = (("GET", "/scans/77"), {"info": {"status": "running"}})
HOSTS = (("GET", "/scans/77"), {"info": {"status": "completed"},
                                "hosts": [{"host_id": 1, "hostname": "45.33.32.156"}]})
HOST_DETAIL = (("GET", "/scans/77/hosts/$"), {"info": {"host-ip": "45.33.32.156", "operating-system": "Ubuntu 22.04"},
                                              "vulnerabilities": []})


class NessusCancelTests(unittest.TestCase):
    def _run(self, responses, ev, on_call=None, cancel=...):
        rec = CallRecorder(responses, on_call)
        kwargs = {} if cancel is ... else {"cancel": cancel}
        with mock.patch.object(sources, "nessus_status", return_value=dict(NESSUS_OK)), \
             mock.patch.object(sources, "_nessus_call", rec), \
             mock.patch.object(sources.time, "sleep"):
            out, err = sources.nessus_run(SETTINGS, IPS, **kwargs)
        self.assertEqual(rec.count("POST", "/scans/77/launch"), 1, "the test never launched a scan")
        return out, err, rec

    def test_stopping_during_the_poll_kills_the_remote_scan(self):
        """A cancel that lands while Nessus is working must POST /scans/<id>/stop: without it the engine keeps
        probing the targets for the rest of its 30-minute deadline with nobody reading the result."""
        ev = threading.Event()

        def on_call(method, path):
            if (method, path) == ("GET", "/scans/77"):
                ev.set()          # the operator presses Stop while the first poll is out

        out, err, rec = self._run([CREATED, RUNNING], ev, on_call, cancel=ev)
        self.assertEqual((out, err), ({}, sources.CANCELLED))
        self.assertTrue(rec.asked("POST", "/scans/77/stop"), "the Nessus task was left running")
        self.assertEqual(rec.count("GET", "/scans/77"), 1, "kept polling after the cancel")

    def test_a_cancel_never_reads_as_a_clean_pass(self):
        """The poll loop can break on 'completed' with a cancel already pressed. Those results are still there, but
        importing them would tell the worker the operator got the deep pass they asked to stop."""
        ev = threading.Event()

        def on_call(method, path):
            if (method, path) == ("GET", "/scans/77"):
                ev.set()

        out, err, rec = self._run([CREATED, HOSTS, HOST_DETAIL], ev, on_call, cancel=ev)
        self.assertEqual((out, err), ({}, sources.CANCELLED))
        self.assertEqual(rec.count("GET", "/scans/77/hosts/"), 0, "imported a scan the operator stopped")

    def test_the_import_fallback_honours_the_cancel(self):
        """Where Nessus refuses to launch scans over the API, findings are imported from scans run in the UI. That
        walk over completed scans must stop too, not read itself to the deadline."""
        ev = threading.Event()
        ev.set()
        rec = CallRecorder([(("GET", "/scans"), {"scans": [
            {"id": 9, "status": "completed", "last_modification_date": 2},
            {"id": 8, "status": "completed", "last_modification_date": 1}]})])
        with mock.patch.object(sources, "nessus_status", return_value=dict(NESSUS_OK, api_blocked=True)), \
             mock.patch.object(sources, "_nessus_call", rec), \
             mock.patch.object(sources.time, "sleep"):
            out, err = sources.nessus_run(SETTINGS, IPS, cancel=ev)
        self.assertEqual((out, err), ({}, sources.CANCELLED))
        self.assertEqual(rec.count("GET", "/scans/"), 0, "read a completed scan after the cancel")

    def test_results_are_not_walked_host_by_host_after_a_cancel(self):
        """Reading one scan costs an API call per host; a cancel must stop that walk rather than finish it."""
        ev = threading.Event()

        def on_call(method, path):
            if path == "/scans/77/hosts/1":
                ev.set()

        rec = CallRecorder([(("GET", "/scans/77"), {"info": {"status": "completed"}, "hosts": [
            {"host_id": 1, "hostname": "45.33.32.156"},
            {"host_id": 2, "hostname": "45.33.32.157"},
            {"host_id": 3, "hostname": "45.33.32.158"}]}),
            (("GET", "/scans/77/hosts/$"), {"info": {"host-ip": "45.33.32.156"}, "vulnerabilities": []})], on_call)
        merged = {}
        with mock.patch.object(sources, "_nessus_call", rec):
            any_host, matched, _budget = sources._nessus_read_scan(SETTINGS, 77, set(IPS), merged, cancel=ev)
        self.assertTrue(any_host)
        self.assertEqual(rec.count("GET", "/scans/77/hosts/"), 1, "kept reading hosts after the cancel")
        self.assertEqual(set(merged), {"45.33.32.156"}, "folded in a host read after the cancel")
        self.assertTrue(matched)

    def test_no_cancel_event_changes_nothing(self):
        """`cancel` is optional: an ordinary deep pass still launches, polls, reads, and returns its findings."""
        out, err, rec = self._run([CREATED, HOSTS, HOST_DETAIL], None, cancel=None)
        self.assertEqual(err, "")
        self.assertFalse(rec.asked("POST", "/scans/77/stop"))
        self.assertIn("45.33.32.156", out)
        self.assertEqual(out["45.33.32.156"]["os"], "Ubuntu 22.04")


class FakeGmp:
    """The GMP calls openvas_run makes. `arm_on` is the Nth get_task that presses the cancel button for us."""

    def __init__(self, ev=None, arm_on=1, statuses=("Running",), report=None):
        self.calls = []
        self.ev, self.arm_on = ev, arm_on
        self.statuses = list(statuses)
        self.report = report

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def authenticate(self, user, pw):
        self.calls.append(("authenticate", user))

    def get_scan_configs(self):
        return '<scan_configs><config id="cfg-1"><name>Full and fast</name></config></scan_configs>'

    def get_scanners(self):
        return '<scanners><scanner id="scan-1"><name>OpenVAS Scanner</name></scanner></scanners>'

    def create_target(self, name=None, hosts=None, port_range=None):
        self.calls.append(("create_target", tuple(hosts)))
        return '<target id="tgt-1"><id>tgt-1</id></target>'

    def create_task(self, name=None, config_id=None, target_id=None, scanner_id=None):
        self.calls.append(("create_task", name))
        return '<task id="task-1"><id>task-1</id></task>'

    def start_task(self, task_id):
        self.calls.append(("start_task", task_id))
        return '<start_task_response id="task-1"/>'

    def get_task(self, task_id):
        self.calls.append(("get_task", task_id))
        n = self.count("get_task")
        status = self.statuses[min(n - 1, len(self.statuses) - 1)]
        if self.ev is not None and n == self.arm_on:
            self.ev.set()
        rep = "<last_report><report id=\"rep-1\"/></last_report>" if self.report and status == "Done" else ""
        return f'<get_tasks_response><task id="{task_id}"><status>{status}</status>{rep}</task></get_tasks_response>'

    def stop_task(self, task_id):
        self.calls.append(("stop_task", task_id))
        return '<stop_task_response/>'

    def get_report(self, report_id, details=True, filter_string=None):
        self.calls.append(("get_report", report_id))
        return '<get_reports_response><report id="rep-1"/></get_reports_response>'

    def count(self, name):
        return len([1 for c in self.calls if c[0] == name])


OPENVAS_SETTINGS = {"openvas_enabled": "1", "openvas_host": "10.0.0.9", "openvas_port": "9390",
                    "openvas_user": "gvm", "openvas_pass": "secret", "openvas_config": ""}


def fake_gvm_package(gmp):
    """Patch sys.modules so openvas_run's in-function `from gvm.protocols.gmp import Gmp` gets the fake."""
    mods = {name: types.ModuleType(name) for name in ("gvm", "gvm.connections", "gvm.protocols", "gvm.protocols.gmp")}
    for m in mods.values():
        m.__path__ = []
    mods["gvm.connections"].TLSConnection = lambda **kw: ("connection", kw)
    mods["gvm.protocols.gmp"].Gmp = lambda *a, **kw: gmp
    mods["gvm"].connections = mods["gvm.connections"]
    mods["gvm"].protocols = mods["gvm.protocols"]
    mods["gvm.protocols"].gmp = mods["gvm.protocols.gmp"]
    return mock.patch.dict(sys.modules, mods)


class OpenvasCancelTests(unittest.TestCase):
    def _run(self, gmp, ev):
        with fake_gvm_package(gmp), mock.patch.object(sources.time, "sleep"):
            return sources.openvas_run(OPENVAS_SETTINGS, IPS, cancel=ev)

    def test_stopping_during_the_poll_kills_the_gvm_task(self):
        ev = threading.Event()
        gmp = FakeGmp(ev=ev, arm_on=1)
        out, err = self._run(gmp, ev)
        self.assertEqual((out, err), ({}, sources.CANCELLED))
        self.assertIn(("stop_task", "task-1"), gmp.calls, "the Greenbone task was left scanning")
        self.assertEqual(len([c for c in gmp.calls if c[0] == "get_task"]), 1, "polled after the cancel")

    def test_a_task_that_finished_after_the_cancel_is_not_imported(self):
        """GVM can reach Done in the same breath as the cancel; the report is then nobody's business."""
        ev = threading.Event()
        gmp = FakeGmp(ev=ev, arm_on=1, statuses=("Done",), report=True)
        out, err = self._run(gmp, ev)
        self.assertEqual((out, err), ({}, sources.CANCELLED))
        self.assertNotIn("get_report", [c[0] for c in gmp.calls], "imported a report the operator cancelled")

    def test_an_uncancelled_run_still_reads_its_report(self):
        gmp = FakeGmp(statuses=("Done",), report=True)
        out, err = self._run(gmp, None)
        self.assertEqual(err, "")
        self.assertEqual(out, {})
        self.assertIn(("get_report", "rep-1"), gmp.calls)


if __name__ == "__main__":
    unittest.main()
