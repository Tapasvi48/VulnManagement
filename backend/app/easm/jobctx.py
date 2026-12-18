"""Which scan job the current thread is working for.

Every external command a scan runs is recorded as an artifact of *that* scan. The scan pipeline fans out across many
thread pools (targets, deep workers, web enrichment, OSINT), so a single module-level "current job" variable got
overwritten by whichever thread ran last — two concurrent scans, or the parallel deep workers of one, could file a
command under the wrong run, and commands run from pool threads were not attributed at all.

`set_job()` marks the scan worker thread, and `JobPool` (a drop-in ThreadPoolExecutor) hands that job to every task it
runs, so `current()` answers correctly anywhere below a scan, however deep the pools nest."""
import threading
from concurrent.futures import ThreadPoolExecutor as _BaseExecutor

_TL = threading.local()


def current():
    """The scan job dict this thread works for, or None outside a scan."""
    return getattr(_TL, "job", None)


def set_job(job):
    _TL.job = job


def current_cancel():
    return getattr(_TL, "cancel", None)


def set_cancel(ev):
    _TL.cancel = ev


class JobPool(_BaseExecutor):
    """ThreadPoolExecutor whose tasks run with the submitting thread's job (and cancel event) set."""

    def submit(self, fn, /, *args, **kwargs):
        job, cancel = current(), current_cancel()

        def run(*a, **kw):
            prev_job, prev_cancel = current(), current_cancel()
            _TL.job, _TL.cancel = job, cancel
            try:
                return fn(*a, **kw)
            finally:
                _TL.job, _TL.cancel = prev_job, prev_cancel
        return super().submit(run, *args, **kwargs)
