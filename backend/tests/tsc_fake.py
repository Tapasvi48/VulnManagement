"""A fake Tenable.sc for tests and the sync benchmark: an httpx.MockTransport that serves the
scan result list (filtered by time window, like the real API) and zipped .nessus downloads,
optionally slowed down to a given bandwidth / generation time, and records what was asked."""

from __future__ import annotations

import io
import threading
import time
import zipfile
from datetime import datetime, timezone

import httpx


class FakeTenableSc:
    def __init__(self, results: list[dict] | None = None, *, delay: float = 0.0, bytes_per_second: float = 0.0,
                 zipped: bool = True, fail_downloads: set[str] | None = None):
        # Each result: {"id", "name", "status", "finishTime", "createdTime", "repository", "nessus": str|bytes}
        self.results = list(results or [])
        self.delay = delay
        self.bytes_per_second = bytes_per_second
        self.zipped = zipped
        self.fail_downloads = set(fail_downloads or ())
        self.list_calls: list[tuple[int, int]] = []
        self.downloads: list[str] = []
        self.active = 0
        self.peak = 0
        self._lock = threading.Lock()
        self._payloads: dict[str, bytes] = {}

    def add(self, rid, name, finished: datetime, nessus, *, status="Completed", repository="Core-Repo",
            created: datetime | None = None) -> dict:
        result = {"id": str(rid), "name": name, "status": status,
                  "finishTime": str(int(finished.timestamp())) if status == "Completed" else "0",
                  "createdTime": str(int((created or finished).timestamp())),
                  "repository": {"id": "1", "name": repository}, "nessus": nessus}
        self.results.append(result)
        return result

    def _payload(self, result: dict) -> bytes:
        rid = result["id"]
        if rid not in self._payloads:
            body = result["nessus"].encode() if isinstance(result["nessus"], str) else result["nessus"]
            if self.zipped:
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr(f"{rid}.nessus", body)
                body = buf.getvalue()
            self._payloads[rid] = body
        return self._payloads[rid]

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == "/rest/scanResult":
            start = int(request.url.params.get("startTime", "0"))
            end = int(request.url.params.get("endTime", str(2**31)))
            self.list_calls.append((start, end))
            usable = [{k: v for k, v in r.items() if k != "nessus"} for r in self.results
                      if start <= int(r.get("createdTime") or r.get("finishTime") or 0) < end]
            return httpx.Response(200, json={"response": {"usable": usable, "manageable": []}, "error_code": 0})
        if request.method == "GET" and path == "/rest/repository":
            return httpx.Response(200, json={"response": [{"id": "1", "name": "Core-Repo"}], "error_code": 0})
        if request.method == "POST" and path.startswith("/rest/scanResult/") and path.endswith("/download"):
            rid = path.split("/")[3]
            with self._lock:
                self.downloads.append(path)
                self.active += 1
                self.peak = max(self.peak, self.active)
            try:
                if rid in self.fail_downloads:
                    return httpx.Response(500, json={"error_code": 1, "error_msg": "boom"})
                result = next(r for r in self.results if r["id"] == rid)
                body = self._payload(result)
                if self.delay:
                    time.sleep(self.delay)  # the server building the file
                if self.bytes_per_second:
                    time.sleep(len(body) / self.bytes_per_second)
                return httpx.Response(200, content=body)
            finally:
                with self._lock:
                    self.active -= 1
        return httpx.Response(404, json={"error_code": 404, "error_msg": "not found"})

    def client(self, *_a) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler), base_url="https://sc.example")


def ts(dt: datetime) -> int:
    return int(dt.replace(tzinfo=dt.tzinfo or timezone.utc).timestamp())
