"""A fake CrowdStrike Falcon tenant for tests and scripts/bench_crowdstrike_spotlight.py.

The estate is generated from an index, never stored: detection i lives on host i % hosts, has
CVE number (i * 7919) % cves, and is created at a time that never decreases with i - so
sorting by created_timestamp is sorting by i, with ties (several detections in one second,
and one large block of `tie_block` detections sharing a single second, as a sensor's first
scan does). Every `closed_every`-th detection is closed. Some timestamps carry milliseconds.

It speaks the parts of the API the integration uses, and enforces their limits:
  * POST /oauth2/token; tokens can be expired after `token_ttl_requests` requests (401).
  * GET /devices/queries/devices-scroll/v1 (limit <= 5000, offset token) and
    POST /devices/entities/devices/v2.
  * GET /spotlight/queries/vulnerabilities/v1 (limit <= 400, after token) and
    GET /spotlight/entities/vulnerabilities/v2 (ids <= 400) - the old ingestion path.
  * GET /spotlight/combined/vulnerabilities/v1 (limit <= 5000, after token, sort, facet).
  * A small FQL subset: status:['a','b'] / status:'a', aid:['..'], cve.id:['..'],
    created_timestamp / updated_timestamp with >, >=, <, <=; terms joined by '+'.
Server behaviour that can be switched on: `deep_cap` (no `after` token once a query has
been paged that deep - the deep-paging limit; with `cap_total` the reported total is capped
too, so the cut-off cannot be told from the total), `expire_after_every` (every n-th request that
carries an `after` token fails with 400 as an expired token), `throttle_every` (every n-th
request answers 429 with X-RateLimit-RetryAfter), `fail_every` (503), `latency` (seconds of
sleep per request) and `mbps` (per-connection throughput), to model the network.
"""

from __future__ import annotations

import bisect
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl

import httpx

DEVICE_QUERY = "/devices/queries/devices-scroll/v1"
DEVICE_ENTITY = "/devices/entities/devices/v2"
VULN_QUERY = "/spotlight/queries/vulnerabilities/v1"
VULN_ENTITY = "/spotlight/entities/vulnerabilities/v2"
VULN_COMBINED = "/spotlight/combined/vulnerabilities/v1"

BASE = datetime(2025, 1, 1, tzinfo=timezone.utc)
_REAL_CLIENT = httpx.Client  # install() may run more than once in a test
_TERM = re.compile(r"^([a-z_.]+):(>=|<=|>|<|!)?(.*)$")
DESCRIPTION = ("A flaw in the parsing of crafted input allows a remote, unauthenticated attacker to "
               "execute arbitrary code in the context of the affected service. Successful "
               "exploitation requires network access to the listening port. ") * 2


def _ts(moment: datetime, ms: bool) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S") + (".250Z" if ms else "Z")


def _parse_ts(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


class FalconEstate:
    def __init__(self, detections: int, hosts: int, cves: int = 3000, per_second: int = 7,
                 tie_block: int = 3000, closed_every: int = 40, deep_cap: int | None = None,
                 expire_after_every: int | None = None, throttle_every: int | None = None,
                 fail_every: int | None = None, latency: float = 0.0, token_ttl_requests: int | None = None,
                 mbps: float | None = None, cap_total: bool = False,
                 client_secret: str = "s3cr3t-value-abcdef"):
        self.n, self.hosts, self.cves = detections, hosts, cves
        self.per_second, self.tie_block, self.closed_every = per_second, tie_block, closed_every
        self.tie_start = detections // 4
        self.deep_cap, self.expire_after_every = deep_cap, expire_after_every
        self.throttle_every, self.fail_every, self.latency = throttle_every, fail_every, latency
        self.token_ttl_requests = token_ttl_requests
        self.mbps = mbps
        self.cap_total = cap_total  # report total as min(total, deep_cap), as a capped search does
        self.client_secret = client_secret
        self.closed_extra: set[int] = set()  # closed since the estate was built
        self.bumped: dict[int, datetime] = {}  # updated_timestamp moved by a later change
        self.lock = threading.Lock()
        self.requests: dict[str, int] = {}
        self.bytes_out = 0
        self.tokens_issued = 0
        self._token_uses = 0
        self._token = ""
        self._counter = 0
        self._after_counter = 0
        self._seconds = [self._second(i) for i in range(detections)]  # monotone, for bisect
        self._cache: dict = {}  # (filter, sort) -> matching indices; cleared on any change

    def close(self, i: int, when: datetime) -> None:
        """Falcon closes detection i (its updated_timestamp moves to `when`)."""
        self.closed_extra.add(i)
        self.bumped[i] = when
        self._cache.clear()

    def bump(self, i: int, when: datetime) -> None:
        self.bumped[i] = when
        self._cache.clear()

    # --- the estate ------------------------------------------------------------------------

    def _second(self, i: int) -> int:
        """Seconds after BASE; ~137 s between groups of per_second detections (an estate of
        4.5 lakh spans about 100 days), and one block of tie_block sharing a single second."""
        if i < self.tie_start:
            return i // self.per_second * 137
        if i < self.tie_start + self.tie_block:
            return self.tie_start // self.per_second * 137 + 1
        return (i - self.tie_block) // self.per_second * 137 + 2

    def aid(self, h: int) -> str:
        return f"{h:032x}"

    def created(self, i: int) -> datetime:
        return BASE + timedelta(seconds=self._seconds[i], milliseconds=250 if self._seconds[i] // 137 % 2 else 0)

    def updated(self, i: int) -> datetime:
        return self.bumped.get(i) or self.created(i) + timedelta(days=1)

    def status(self, i: int) -> str:
        if i in self.closed_extra or (self.closed_every and i % self.closed_every == 0):
            return "closed"
        return "reopen" if i % 97 == 1 else "open"

    def cve_id(self, i: int) -> str:
        return f"CVE-2024-{10000 + (i * 7919) % self.cves}"

    def open_ids(self) -> set[str]:
        return {self.det_id(i) for i in range(self.n) if self.status(i) != "closed"}

    def det_id(self, i: int) -> str:
        return f"{self.aid(i % self.hosts)}_{i}"

    def device(self, h: int) -> dict:
        return {"device_id": self.aid(h), "hostname": f"host{h:05d}", "machine_domain": "corp.example",
                "local_ip": f"10.{h // 65536 % 256}.{h // 256 % 256}.{h % 256}",
                "mac_address": f"aa-bb-{h // 65536 % 256:02x}-{h // 256 % 256:02x}-{h % 256:02x}-01",
                "platform_name": "Linux" if h % 3 else "Windows", "os_version": "RHEL 9.2" if h % 3 else "Windows Server 2022",
                "last_seen": "2026-12-16T10:00:00Z", "first_seen": "2024-01-01T00:00:00Z", "agent_version": "7.10",
                "status": "normal", "tags": ["SensorGroupingTags/prod"], "groups": ["g1"],
                "system_manufacturer": "Dell Inc.", "product_type_desc": "Server", "kernel_version": "5.14"}

    def detection(self, i: int, facets: set[str]) -> dict:
        h = i % self.hosts
        n = (i * 7919) % self.cves
        status = self.status(i)
        created = self.created(i)
        row = {"id": self.det_id(i), "cid": "cid0", "aid": self.aid(h), "vulnerability_id": self.cve_id(i),
               "status": status, "created_timestamp": _ts(created, created.microsecond > 0),
               "updated_timestamp": _ts(self.updated(i), False),
               "apps": [{"product_name_version": f"OpenSSL 3.0.{n % 12}", "product_name_normalized": "OpenSSL",
                         "vendor_normalized": "OpenSSL", "sub_status": status,
                         "remediation": {"ids": [f"rem{n % 50}"]}}],
               "suppression_info": {"is_suppressed": i % 501 == 0, **({"reason": "ACCEPT_RISK"} if i % 501 == 0 else {})}}
        if status == "closed":
            row["closed_timestamp"] = _ts(self.updated(i), False)
        if "cve" in facets:
            row["cve"] = {"id": self.cve_id(i), "base_score": 5.0 + n % 50 / 10, "severity": ("CRITICAL", "HIGH", "MEDIUM", "LOW")[n % 4],
                          "exprt_rating": ("CRITICAL", "HIGH", "MEDIUM", "LOW")[n % 4 - 1 if n % 4 else 0],
                          "exploit_status": (0, 30, 60, 90)[n % 4], "remediation_level": "O",
                          "cisa_info": {"is_cisa_kev": n % 25 == 0, **({"due_date": "2025-03-01T00:00:00Z"} if n % 25 == 0 else {})},
                          "published_date": "2024-06-01T00:00:00Z", "spotlight_published_date": "2024-06-02T00:00:00Z",
                          "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "description": DESCRIPTION,
                          "references": [f"https://nvd.example/{n}"], "actors": ["LIGHTBASIN"] if n % 101 == 0 else []}
        if "host_info" in facets:
            row["host_info"] = {"hostname": f"host{h:05d}", "local_ip": f"10.{h // 65536 % 256}.{h // 256 % 256}.{h % 256}",
                                "machine_domain": "corp.example", "os_version": "RHEL 9.2" if h % 3 else "Windows Server 2022",
                                "platform": "Linux" if h % 3 else "Windows", "groups": [{"id": "g1", "name": "Core"}],
                                "tags": ["SensorGroupingTags/prod"], "internet_exposure": "Yes" if h % 10 == 0 else "No",
                                "asset_criticality": ("Critical", "High", "Noncritical", "Unassigned")[h % 4],
                                "managed_by": "Falcon sensor", "entity_id": f"ent{h}", "product_type_desc": "Server"}
        if "remediation" in facets:
            row["remediation"] = {"entities": [{"id": f"rem{n % 50}", "title": f"Update OpenSSL to version 3.0.{12 + n % 3}",
                                                "action": f"Update OpenSSL to version 3.0.{12 + n % 3}",
                                                "link": "https://openssl.example/news"}]}
        return row

    # --- FQL ---------------------------------------------------------------------------------

    def _matches(self, fql: str):
        """Indices matching a filter, in created order. created_timestamp bounds are applied by
        bisection on the rest of the filter's (cached) result - created never decreases with i -
        so the count probes the client makes cost nothing."""
        terms = [t for t in fql.split("+") if t]
        rest = [t for t in terms if not t.startswith("created_timestamp:")]
        bounds = [t for t in terms if t.startswith("created_timestamp:")]
        key = ("rest", "+".join(rest))
        base = self._cache.get(key)
        if base is None:
            base = self._filter(rest)
            self._cache[key] = base
        lo, hi = 0, len(base)
        for term in bounds:
            field, op, value = _TERM.match(term).groups()
            moment = _parse_ts(value.strip("'"))
            if op == ">=":
                lo = max(lo, bisect.bisect_left(base, moment, key=self.created))
            elif op == ">":
                lo = max(lo, bisect.bisect_right(base, moment, key=self.created))
            elif op == "<":
                hi = min(hi, bisect.bisect_left(base, moment, key=self.created))
            elif op == "<=":
                hi = min(hi, bisect.bisect_right(base, moment, key=self.created))
            else:
                raise AssertionError(term)
        return base[lo:hi] if lo < hi else []

    def _filter(self, terms: list[str]) -> list[int]:
        preds = []
        candidates = None
        for term in terms:
            m = _TERM.match(term)
            assert m, f"unparsed FQL term {term!r}"
            field, op, value = m.groups()
            if value.startswith("["):
                values = {v.strip().strip("'") for v in value[1:-1].split(",") if v.strip()}
            else:
                values = {value.strip("'")}
            if field == "status":
                if op == "!":
                    preds.append(lambda i, v=values: self.status(i) not in v)
                else:
                    preds.append(lambda i, v=values: self.status(i) in v)
            elif field == "aid":
                hosts = sorted(int(a, 16) for a in values)
                idx = sorted(i for h in hosts for i in range(h, self.n, self.hosts))
                candidates = idx if candidates is None else sorted(set(candidates) & set(idx))
            elif field == "cve.id":
                preds.append(lambda i, v=values: self.cve_id(i) in v)
            elif field == "updated_timestamp":
                moment = _parse_ts(next(iter(values)))
                ops = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b, "<=": lambda a, b: a <= b}
                preds.append(lambda i, t=moment, f=ops[op]: f(self.updated(i), t))
            else:
                raise AssertionError(f"unsupported FQL field {field}")
        pool = candidates if candidates is not None else range(self.n)
        return [i for i in pool if all(p(i) for p in preds)]

    # --- HTTP --------------------------------------------------------------------------------

    def _count(self, path: str) -> int:
        self.requests[path] = self.requests.get(path, 0) + 1
        self._counter += 1
        return self._counter

    def _json(self, status: int, body: dict, headers: dict | None = None) -> httpx.Response:
        data = json.dumps(body).encode()
        self.bytes_out += len(data)
        return httpx.Response(status, content=data, headers={"content-type": "application/json", **(headers or {})})

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Runs in the calling thread: the modelled network time (latency, then the body at
        `mbps` per connection) is slept outside the lock, so parallel requests overlap it."""
        with self.lock:
            resp = self._handle(request)
        wait = self.latency + (len(resp.content) * 8 / (self.mbps * 1e6) if self.mbps else 0.0)
        if wait:
            time.sleep(wait)
        return resp

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        n = self._count(path)
        params = parse_qsl(request.url.query.decode() if isinstance(request.url.query, bytes) else request.url.query)
        q: dict[str, list[str]] = {}
        for k, v in params:
            q.setdefault(k, []).append(v)
        if path == "/oauth2/token":
            assert self.client_secret.encode() in request.content
            self.tokens_issued += 1
            self._token = f"tok{self.tokens_issued}"
            self._token_uses = 0
            return self._json(201, {"access_token": self._token, "expires_in": 1799})
        if request.headers.get("Authorization") != f"Bearer {self._token}":
            return self._json(401, {"errors": [{"code": 401, "message": "access denied, invalid bearer token"}]})
        self._token_uses += 1
        if self.token_ttl_requests and self._token_uses > self.token_ttl_requests:
            self._token = "expired"
            return self._json(401, {"errors": [{"code": 401, "message": "access denied, invalid bearer token"}]})
        if self.throttle_every and n % self.throttle_every == 0:
            return self._json(429, {"errors": [{"message": "API rate limit exceeded."}]},
                              {"X-RateLimit-RetryAfter": str(int(time.time())), "X-RateLimit-Remaining": "0"})
        if self.fail_every and n % self.fail_every == 0:
            return self._json(503, {"errors": [{"message": "service unavailable"}]})
        if path == DEVICE_QUERY:
            limit = int(q.get("limit", ["100"])[0])
            assert limit <= 5000
            start = int(q.get("offset", ["0"])[0] or 0)
            ids = [self.aid(h) for h in range(start, min(self.hosts, start + limit))]
            nxt = start + limit
            return self._json(200, {"resources": ids, "meta": {"pagination": {
                "total": self.hosts, "offset": str(nxt) if nxt < self.hosts else ""}}})
        if path == DEVICE_ENTITY:
            ids = json.loads(request.content)["ids"]
            assert len(ids) <= 5000
            return self._json(200, {"resources": [self.device(int(a, 16)) for a in ids]})
        if path in (VULN_QUERY, VULN_COMBINED):
            limit = int(q.get("limit", ["100"])[0])
            assert limit <= (400 if path == VULN_QUERY else 5000), limit
            fql = q["filter"][0]
            sort = (q.get("sort") or [""])[0]
            after = (q.get("after") or [""])[0]
            if after:
                self._after_counter += 1
                if self.expire_after_every and self._after_counter % self.expire_after_every == 0:
                    return self._json(400, {"errors": [{"code": 400, "message": "invalid after token"}]})
            if sort.startswith("updated_timestamp"):
                idx = self._cache.get((fql, sort))
                if idx is None:
                    idx = sorted(self._matches(fql), key=lambda i: (self.updated(i), i))
                    self._cache[(fql, sort)] = idx
            else:
                idx = self._matches(fql)  # created order
            if sort.endswith("|desc"):
                idx = idx[::-1]
            start = int(after.split(":")[1]) if after else 0
            stop = start + limit if self.deep_cap is None else min(start + limit, self.deep_cap)
            page = idx[start:stop]
            end = start + len(page)
            more = end < len(idx) and (self.deep_cap is None or end < self.deep_cap)
            total = min(len(idx), self.deep_cap) if self.cap_total and self.deep_cap else len(idx)
            meta = {"pagination": {"limit": limit, "total": total, **({"after": f"t:{end}"} if more else {})}}
            if path == VULN_QUERY:
                return self._json(200, {"resources": [self.det_id(i) for i in page], "meta": meta})
            facets = set(q.get("facet") or [])
            return self._json(200, {"resources": [self.detection(i, facets) for i in page], "meta": meta})
        if path == VULN_ENTITY:
            ids = q.get("ids") or []
            assert len(ids) <= 400
            rows = [self.detection(int(i.rsplit("_", 1)[1]), {"cve", "host_info", "remediation"}) for i in ids]
            return self._json(200, {"resources": rows})
        return self._json(404, {"errors": [{"message": "no such path"}]})

    def install(self, monkeypatch=None):
        """Routes every httpx.Client made from now on to this fake (monkeypatch for tests)."""
        def factory(**kw):
            return _REAL_CLIENT(transport=httpx.MockTransport(self.handler), **kw)

        if monkeypatch is not None:
            monkeypatch.setattr(httpx, "Client", factory)
        else:
            httpx.Client = factory  # type: ignore[misc]
        return self
