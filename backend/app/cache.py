"""Small cache layer: a pluggable key/value backend plus data-version invalidation.

Backends
--------
* ``MemoryBackend`` (default): in-process, thread-safe, TTL per entry, LRU eviction bounded by
  entry count and by approximate bytes.
* ``RedisBackend``: used only when ``REDIS_URL`` is set *and* the ``redis`` module happens to be
  importable. Values are pickled; TTL is Redis's own. Not required by anything.

Invalidation: data versions
---------------------------
Nothing is invalidated by key. Every cache key embeds the current *versions* of the namespaces
the value depends on, so a write simply moves the version on and every older entry becomes
unreachable (it ages out of the LRU / TTL). Three namespaces:

* ``data``     - findings, groups, hosts, per-host state, tickets, exceptions, risk context ...
* ``intel``    - KEV / EPSS / NVD / exploit / CrowdStrike / telecom intel rows
* ``settings`` - app settings, SOP rules, field definitions, scoring / criticality config

A namespace's version moves when a database transaction that wrote one of its tables commits
(or rolls back after writing). Writes are detected automatically from SQLAlchemy session
events: ORM flushes, ORM DML (``update()/delete()/insert()``) and ``text()`` DML. The two places
that write with COPY on the raw driver connection call ``mark_dirty`` themselves.

Each version is two numbers:

* a process-local counter, bumped synchronously in the writing thread at flush / DML time and
  again at commit or rollback - so within one process (the API and the background jobs it runs)
  a cached value is never served after the commit that changed its inputs;
* a shared counter (Postgres sequences ``cache_version_<ns>``), bumped right *after* the
  commit, so other processes (a CLI import, a second API worker) see the change on their next
  version read. It is read once per HTTP request (one tiny query) and at most every
  ``CACHE_VERSION_POLL_SECONDS`` (default 0.5 s) elsewhere.

Bumping after the commit (never before) is what makes the shared counter safe: a reader that
sees the new version also sees the committed data.

A session holding uncommitted writes neither reads nor fills function caches (``memo``), so a
value computed from data another session cannot see yet is never shared.
"""

from __future__ import annotations

import contextvars
import copy
import functools
import hashlib
import logging
import os
import pickle
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from typing import Any

from sqlalchemy import event
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import TextClause

logger = logging.getLogger(__name__)

NAMESPACES = ("data", "intel", "settings")

# Tables whose writes never affect a cached read: auth rows (the LOB scope is part of every
# key, read from the signed-in user directly) and lookup telemetry written during scoring.
_IGNORED_TABLES = frozenset({
    "app_user", "intel_lookup", "crowdstrike_lookup", "intel_miss", "alembic_version",
    # Job progress rows and the manual-prioritization queue (app/jobs.py): no cached read uses them.
    "background_job", "rescore_pending",
})
_INTEL_TABLES = frozenset({
    "epss_cache", "epss_history", "kev_entry", "exploit_ref", "greynoise_cache", "cve_enrichment",
    "poc_github_cache", "poc_ref_cache", "circl_cache", "crowdstrike_cve", "telecom_intel_entry",
    "scanner_kb_entry", "rlsa_cve_cache", "intel_feed_status", "advisory",
})
_SETTINGS_TABLES = frozenset({
    "app_setting", "sop_rule", "vuln_field_definition", "email_template", "contact_type",
    "ticket_status_option", "compensating_control",
})
# app_setting rows that are job progress / sync bookkeeping, rewritten every few seconds while a
# job runs. They feed no cached read, so writing them must not throw every cache away.
_VOLATILE_SETTING = re.compile(r"(_progress|_state|_cancel_requested|_last_error|_heartbeat|_last_run)$")


def namespace_of(table: str | None) -> str | None:
    if not table:
        return "data"
    if table in _IGNORED_TABLES:
        return None
    if table in _INTEL_TABLES:
        return "intel"
    if table in _SETTINGS_TABLES:
        return "settings"
    return "data"


# --------------------------------------------------------------------------------- backends
class MemoryBackend:
    """Thread-safe TTL + LRU map. Size is approximate (pickled size for bytes-like and large
    values is not measured; ``size`` is what the caller passes, else 1 KB)."""

    name = "memory"

    def __init__(self, max_entries: int = 5000, max_bytes: int = 256 * 1024 * 1024):
        self.max_entries, self.max_bytes = max_entries, max_bytes
        self._data: OrderedDict[str, tuple[float, Any, int]] = OrderedDict()
        self._bytes = 0
        self._lock = threading.Lock()

    def get(self, key: str) -> tuple[bool, Any]:
        with self._lock:
            hit = self._data.get(key)
            if hit is None:
                return False, None
            expires, value, _size = hit
            if expires < time.monotonic():
                self._drop(key)
                return False, None
            self._data.move_to_end(key)
            return True, value

    def set(self, key: str, value: Any, ttl: float, size: int = 1024) -> None:
        with self._lock:
            if key in self._data:
                self._drop(key)
            self._data[key] = (time.monotonic() + ttl, value, size)
            self._bytes += size
            while self._data and (len(self._data) > self.max_entries or self._bytes > self.max_bytes):
                self._drop(next(iter(self._data)))

    def _drop(self, key: str) -> None:
        _e, _v, size = self._data.pop(key)
        self._bytes -= size

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._bytes = 0

    def info(self) -> dict:
        with self._lock:
            return {"entries": len(self._data), "approx_mb": round(self._bytes / 1e6, 1),
                    "max_entries": self.max_entries, "max_mb": round(self.max_bytes / 1e6)}


class RedisBackend:
    """Shared cache in Redis (several API workers / machines). Only built when REDIS_URL is set
    and the redis client is installed; any Redis error degrades to a miss, never a failure."""

    name = "redis"

    def __init__(self, url: str, prefix: str = "vmcache:"):
        import redis  # noqa: PLC0415 - optional dependency

        self._r = redis.Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5)
        self.prefix = prefix

    def get(self, key: str) -> tuple[bool, Any]:
        try:
            raw = self._r.get(self.prefix + key)
        except Exception:  # noqa: BLE001
            return False, None
        return (False, None) if raw is None else (True, pickle.loads(raw))

    def set(self, key: str, value: Any, ttl: float, size: int = 0) -> None:
        try:
            self._r.setex(self.prefix + key, max(1, int(ttl)), pickle.dumps(value, protocol=pickle.HIGHEST_PROTOCOL))
        except Exception:  # noqa: BLE001
            pass

    def clear(self) -> None:
        try:
            for k in self._r.scan_iter(self.prefix + "*", count=1000):
                self._r.delete(k)
        except Exception:  # noqa: BLE001
            pass

    def info(self) -> dict:
        return {"prefix": self.prefix}


def _make_backend():
    url = os.environ.get("REDIS_URL", "").strip()
    if url:
        try:
            backend = RedisBackend(url)
            logger.info("Cache backend: Redis")
            return backend
        except Exception:  # noqa: BLE001 - redis not installed or unreachable: stay in process
            logger.warning("REDIS_URL is set but the redis client is unavailable; using the in-process cache")
    return MemoryBackend(
        max_entries=int(os.environ.get("CACHE_MAX_ENTRIES", "5000")),
        max_bytes=int(float(os.environ.get("CACHE_MAX_MB", "256")) * 1024 * 1024),
    )


backend = _make_backend()
_stats = {"hits": 0, "misses": 0, "sets": 0, "bypass": 0, "not_modified": 0}


def enabled() -> bool:
    return os.environ.get("CACHE_DISABLED", "").lower() not in ("1", "true", "yes")


# --------------------------------------------------------------------------------- versions
_local = {ns: 0 for ns in NAMESPACES}
_local_lock = threading.Lock()
_shared_engine = None  # set by configure(); None = single-process (local counters only)
_shared_ok = True
_shared_memo: tuple[float, tuple[int, ...]] = (0.0, (0,) * len(NAMESPACES))
_POLL = float(os.environ.get("CACHE_VERSION_POLL_SECONDS", "0.5"))
_request_versions: contextvars.ContextVar[tuple[int, ...] | None] = contextvars.ContextVar(
    "cache_request_versions", default=None
)


def configure(engine) -> None:
    """Use `engine` for the shared (cross-process) version counters. Without it (tests, or
    CACHE_SHARED_VERSION=0) only the process-local counters are used."""
    global _shared_engine
    if os.environ.get("CACHE_SHARED_VERSION", "1").lower() in ("0", "false", "no"):
        _shared_engine = None
        return
    _shared_engine = engine


def _read_shared() -> tuple[int, ...]:
    global _shared_ok
    if _shared_engine is None or not _shared_ok:
        return (0,) * len(NAMESPACES)
    try:
        with _shared_engine.connect() as conn:
            row = conn.exec_driver_sql(
                "SELECT " + ", ".join(f"(SELECT last_value FROM cache_version_{ns})" for ns in NAMESPACES)
            ).one()
            conn.rollback()
        return tuple(int(v) for v in row)
    except Exception:  # noqa: BLE001 - not migrated yet: work single-process
        _shared_ok = False
        logger.warning("Shared cache versions unavailable (run alembic upgrade); caching per process only")
        return (0,) * len(NAMESPACES)


def shared_versions(fresh: bool = False) -> tuple[int, ...]:
    """The shared counters: this request's snapshot if one was taken, else polled."""
    global _shared_memo
    snap = _request_versions.get()
    if snap is not None and not fresh:
        return snap
    now = time.monotonic()
    if fresh or now - _shared_memo[0] >= _POLL:
        _shared_memo = (now, _read_shared())
    return _shared_memo[1]


def begin_request_snapshot() -> contextvars.Token:
    """Read the shared versions once for this request (the HTTP cache middleware calls it)."""
    return _request_versions.set(shared_versions(fresh=True))


def end_request_snapshot(token: contextvars.Token) -> None:
    _request_versions.reset(token)


def versions(namespaces: Iterable[str] = NAMESPACES) -> tuple:
    shared = dict(zip(NAMESPACES, shared_versions()))
    return tuple((ns, shared[ns], _local[ns]) for ns in namespaces)


def bump_local(namespaces: Iterable[str]) -> None:
    with _local_lock:
        for ns in namespaces:
            _local[ns] += 1


def _bump_shared(namespaces: set[str], bind) -> None:
    from sqlalchemy.engine import Engine

    if _shared_engine is None or not _shared_ok or not isinstance(bind, Engine):
        return
    try:
        with bind.connect() as conn:
            conn.exec_driver_sql("SELECT " + ", ".join(f"nextval('cache_version_{ns}')" for ns in sorted(namespaces)))
            conn.commit()
    except Exception:  # noqa: BLE001 - never fail a commit over a cache counter
        logger.debug("shared cache version bump failed", exc_info=True)


def mark_dirty(db: Session, *namespaces: str) -> None:
    """Record that `db` wrote to these namespaces outside the ORM (COPY on the raw connection)."""
    ns = set(namespaces or ("data",))
    db.info.setdefault("_cache_dirty", set()).update(ns)
    bump_local(ns)


def session_has_writes(db: Session) -> bool:
    return bool(db.info.get("_cache_dirty")) or bool(db.new or db.dirty or db.deleted)


# ------------------------------------------------------------------------- session events
def _object_namespace(obj) -> str | None:
    table = getattr(obj, "__tablename__", None)
    if table == "app_setting" and _VOLATILE_SETTING.search(str(getattr(obj, "key", "") or "")):
        return None
    return namespace_of(table)


@event.listens_for(Session, "after_flush")
def _after_flush(session: Session, _ctx) -> None:
    ns = set()
    for obj in (*session.new, *session.dirty, *session.deleted):
        n = _object_namespace(obj)
        if n:
            ns.add(n)
    if ns:
        mark_dirty(session, *ns)


_DML = re.compile(
    r"^\s*(?:with\b.*?\)\s*)?(insert\s+into|update|delete\s+from|truncate(?:\s+table)?|copy|merge\s+into)\s+(?:only\s+)?\"?([a-z_][a-z0-9_]*)",
    re.IGNORECASE | re.DOTALL,
)


@event.listens_for(Session, "do_orm_execute")
def _on_execute(state) -> None:
    if state.is_select:
        return
    stmt = state.statement
    tables: list[str | None] = []
    if getattr(state, "is_insert", False) or state.is_update or state.is_delete:
        table = getattr(stmt, "table", None)
        tables.append(getattr(table, "name", None))
    elif isinstance(stmt, TextClause):
        sql = stmt.text
        head = sql.lstrip()[:12].lower()
        if head.startswith(("select", "analyze", "set ", "show", "explain", "vacuum", "lock")):
            return
        m = _DML.match(sql)
        tables.append(m.group(2).lower() if m else None)
    else:
        return
    ns = {namespace_of(t) for t in tables} - {None}
    if ns:
        mark_dirty(state.session, *ns)


@event.listens_for(Session, "after_commit")
def _after_commit(session: Session) -> None:
    ns = session.info.pop("_cache_dirty", None)
    if ns:
        bump_local(ns)
        try:
            bind = session.get_bind()
        except Exception:  # noqa: BLE001
            bind = None
        _bump_shared(ns, bind)


@event.listens_for(Session, "after_rollback")
def _after_rollback(session: Session) -> None:
    ns = session.info.pop("_cache_dirty", None)
    if ns:
        bump_local(ns)  # values computed from the rolled-back state are dropped too


# ----------------------------------------------------------------------------- the API
def _scope_key() -> str:
    try:
        from app.db.lob_scope import active_scope

        scope = active_scope()
    except Exception:  # noqa: BLE001
        return "?"
    return "*" if scope is None else ",".join(sorted(scope))


def make_key(*parts) -> str:
    raw = repr(parts).encode()
    return hashlib.blake2b(raw, digest_size=20).hexdigest()


def get(key: str) -> tuple[bool, Any]:
    if not enabled():
        return False, None
    found, value = backend.get(key)
    _stats["hits" if found else "misses"] += 1
    return found, value


def put(key: str, value: Any, ttl: float, size: int = 1024) -> None:
    if not enabled():
        return
    backend.set(key, value, ttl, size)
    _stats["sets"] += 1


def clear() -> None:
    backend.clear()


def stats() -> dict:
    total = _stats["hits"] + _stats["misses"]
    return {
        "backend": backend.name, "enabled": enabled(), **_stats,
        "hit_rate": round(_stats["hits"] / total, 3) if total else None,
        "versions": {ns: {"shared": s, "local": l} for ns, s, l in versions()},
        **backend.info(),
    }


_inflight: dict[str, list] = {}
_inflight_guard = threading.Lock()


class _inflight_lock:
    """A per-key lock shared by the threads computing that key, dropped when the last leaves."""

    def __init__(self, key: str):
        self.key = key

    def __enter__(self):
        with _inflight_guard:
            entry = _inflight.get(self.key)
            if entry is None:
                entry = _inflight[self.key] = [threading.RLock(), 0]
            entry[1] += 1
        self.entry = entry
        entry[0].acquire()
        return self

    def __exit__(self, *exc):
        self.entry[0].release()
        with _inflight_guard:
            self.entry[1] -= 1
            if self.entry[1] == 0 and _inflight.get(self.key) is self.entry:
                del _inflight[self.key]
        return False


def memo(
    namespaces: Iterable[str] = ("settings",),
    ttl: float = 300.0,
    scoped: bool = False,
    copy_result: bool = True,
) -> Callable:
    """Cache a function whose first argument is a Session. The key is the function, the other
    arguments, the versions of `namespaces` (and the caller's LOB scope with scoped=True).

    Returns a deep copy by default, so callers may mutate what they get. A session with
    uncommitted writes bypasses the cache (it may be reading its own pending changes)."""
    deps = tuple(namespaces)

    def deco(fn: Callable) -> Callable:
        name = f"{fn.__module__}.{fn.__qualname__}"

        @functools.wraps(fn)
        def wrapper(db, *args, **kwargs):
            if not enabled() or (isinstance(db, Session) and session_has_writes(db)):
                _stats["bypass"] += 1
                return fn(db, *args, **kwargs)
            key = make_key("memo", name, args, sorted(kwargs.items()), versions(deps),
                           _scope_key() if scoped else "")
            found, value = get(key)
            if not found:
                # Single flight: concurrent callers of the same key (the console's parallel
                # page requests right after an import) wait for the first one's result
                # instead of each running the same expensive aggregate at once.
                with _inflight_lock(key):
                    found, value = get(key)
                    if not found:
                        value = fn(db, *args, **kwargs)
                        put(key, value, ttl)
            return copy.deepcopy(value) if copy_result else value

        wrapper.uncached = fn  # type: ignore[attr-defined]
        return wrapper

    return deco


def per_item(
    db: Session,
    name: str,
    items: Iterable[str],
    loader: Callable[[list[str]], dict],
    namespaces: Iterable[str] = ("intel",),
    ttl: float = 900.0,
) -> dict:
    """Bulk read with a per-item cache: `loader(missing)` is called once with every item not
    cached under the current versions, and returns {item: value} (absent items are cached as
    absent too). Used for per-CVE intel during scoring: one bulk query per chunk for the CVEs
    not seen yet, none for the rest."""
    items = list(dict.fromkeys(items))
    if not enabled() or session_has_writes(db):
        _stats["bypass"] += 1
        return loader(items)
    ver = versions(tuple(namespaces))
    out: dict = {}
    missing: list[str] = []
    keys = {}
    for item in items:
        key = keys[item] = make_key("item", name, item, ver)
        found, value = backend.get(key)
        if found:
            _stats["hits"] += 1
            if not (isinstance(value, str) and value == _ABSENT_MARK):
                out[item] = value
        else:
            _stats["misses"] += 1
            missing.append(item)
    if missing:
        loaded = loader(missing)
        for item in missing:
            value = loaded.get(item, _ABSENT)
            backend.set(keys[item], _ABSENT_MARK if value is _ABSENT else value, ttl, 256)
            if value is not _ABSENT:
                out[item] = value
    return out


_ABSENT = object()
_ABSENT_MARK = "__cache_absent__"


# ----------------------------------------------------------------------- HTTP response cache
# GET endpoints whose whole JSON body is cached (aggregates and first pages). Each rule is
# (path regex, ttl seconds, only when these query params are absent or zero).
_BODY_RULES: list[tuple[re.Pattern, float, tuple[str, ...]]] = [
    (re.compile(r"^/api/dashboard/"), 300, ()),
    (re.compile(r"^/api/analytics(/options)?$"), 300, ()),
    (re.compile(r"^/api/vulnerabilities/(counts|facets)$"), 300, ()),
    (re.compile(r"^/api/vulnerabilities$"), 120, ("offset", "cursor")),  # first page / queue
    (re.compile(r"^/api/(findings|hosts)$"), 120, ("offset", "after")),  # first pages
    (re.compile(r"^/api/(findings|hosts)/facets$"), 300, ()),
    (re.compile(r"^/api/remediation/deadlines$"), 300, ()),
    (re.compile(r"^/api/cves$"), 300, ("offset",)),
    (re.compile(r"^/api/lobs$"), 300, ()),
    (re.compile(r"^/api/lobs/[^/]+$"), 300, ()),
    (re.compile(r"^/api/advisories$"), 300, ("after",)),  # first page
    (re.compile(r"^/api/cases$"), 120, ("after",)),  # first page
    (re.compile(r"^/api/cases/by-vendor$"), 120, ()),
    (re.compile(r"^/api/intel/new$"), 300, ("after",)),  # first page
]
# Big read endpoints that get an ETag (and 304 on If-None-Match) without caching the body.
_ETAG_RULES: list[tuple[re.Pattern, float]] = [
    (re.compile(r"^/api/vulnerabilities(/export\.csv)?$"), 120),
    (re.compile(r"^/api/(findings|hosts|cves)$"), 120),
    (re.compile(r"^/api/hosts/[^/]+$"), 120),
    (re.compile(r"^/api/vulnerabilities/[0-9a-f-]{36}$"), 120),
    (re.compile(r"^/api/(advisories|cases)$"), 120),
    (re.compile(r"^/api/advisories/[0-9a-f-]{36}$"), 300),
]
MAX_BODY_BYTES = int(float(os.environ.get("CACHE_MAX_BODY_MB", "4")) * 1024 * 1024)


def _rule_for(path: str, query: dict[str, list[str]]):
    for rx, ttl, zero_only in _BODY_RULES:
        if rx.match(path):
            if any(v not in ("", "0") for p in zero_only for v in query.get(p, [])):
                break  # a later page: ETag only
            return "body", ttl
    for rx, ttl in _ETAG_RULES:
        if rx.match(path):
            return "etag", ttl
    return None, 0


class ResponseCacheMiddleware:
    """ASGI middleware (inside the sign-in middleware, so the user and LOB scope are known).

    * Whitelisted aggregate GETs: the response body is cached under
      (path, sorted query, LOB scope, data versions); a hit is served without touching the
      route. Only 200 JSON bodies up to CACHE_MAX_BODY_MB are kept.
    * Those and the big list endpoints carry ETag = hash of the same key plus a time bucket of
      the TTL (so time-relative fields such as "days open" refresh); If-None-Match answers 304
      before any query runs.
    * ``Cache-Control: no-cache`` on the request bypasses the cache (it still fills it).
    Every handled response says ``X-Cache: HIT|MISS|BYPASS``.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in ("GET", "HEAD") or not enabled():
            return await self.app(scope, receive, send)
        path = scope["path"]
        from urllib.parse import parse_qs

        query = parse_qs(scope.get("query_string", b"").decode("latin-1"), keep_blank_values=True)
        kind, ttl = _rule_for(path, query)
        if kind is None:
            return await self.app(scope, receive, send)

        token = begin_request_snapshot()
        try:
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            no_cache = "no-cache" in headers.get("cache-control", "").lower()
            bucket = int(time.time() // ttl) if ttl else 0
            key = make_key("http", path, sorted((k, tuple(v)) for k, v in query.items()), _scope_key(), versions())
            etag = f'W/"{key[:24]}{bucket:x}"'
            if not no_cache and etag in [t.strip() for t in headers.get("if-none-match", "").split(",")]:
                _stats["not_modified"] += 1
                await send({"type": "http.response.start", "status": 304,
                            "headers": [(b"etag", etag.encode()), (b"x-cache", b"HIT")]})
                await send({"type": "http.response.body", "body": b""})
                return
            if kind == "body" and not no_cache:
                found, entry = get(key)
                if found:
                    status, hdrs, body = entry
                    await send({"type": "http.response.start", "status": status,
                                "headers": hdrs + [(b"etag", etag.encode()), (b"x-cache", b"HIT")]})
                    await send({"type": "http.response.body", "body": body if scope["method"] == "GET" else b""})
                    return
            elif no_cache:
                _stats["bypass"] += 1

            captured: dict = {"status": 0, "headers": [], "chunks": [], "size": 0, "keep": kind == "body"}

            async def send_wrapper(message):
                if message["type"] == "http.response.start":
                    captured["status"] = message["status"]
                    hdrs = [(k, v) for k, v in message.get("headers", []) if k.lower() not in (b"etag",)]
                    captured["headers"] = hdrs
                    if message["status"] == 200:
                        hdrs = hdrs + [(b"etag", etag.encode()),
                                       (b"x-cache", b"BYPASS" if no_cache else b"MISS")]
                    message = {**message, "headers": hdrs}
                    ctype = dict((k.lower(), v) for k, v in captured["headers"]).get(b"content-type", b"")
                    if message["status"] != 200 or not ctype.startswith(b"application/json"):
                        captured["keep"] = False
                elif message["type"] == "http.response.body" and captured["keep"]:
                    body = message.get("body", b"")
                    captured["size"] += len(body)
                    if captured["size"] > MAX_BODY_BYTES:
                        captured["keep"], captured["chunks"] = False, []
                    else:
                        captured["chunks"].append(body)
                    if not message.get("more_body") and captured["keep"]:
                        hdrs = [(k, v) for k, v in captured["headers"] if k.lower() != b"content-length"]
                        body_all = b"".join(captured["chunks"])
                        hdrs.append((b"content-length", str(len(body_all)).encode()))
                        put(key, (200, hdrs, body_all), ttl, len(body_all) + 512)
                await send(message)

            await self.app(scope, receive, send_wrapper)
        finally:
            end_request_snapshot(token)


def reset_for_tests() -> None:
    """Empty the cache and the counters (tests run each case in a rolled-back transaction, so
    versions alone cannot tell one test's data from the next one's)."""
    clear()
    for k in _stats:
        _stats[k] = 0
    bump_local(NAMESPACES)


__all__ = [
    "MemoryBackend", "RedisBackend", "backend", "configure", "versions", "bump_local", "mark_dirty",
    "memo", "per_item", "get", "put", "clear", "stats", "ResponseCacheMiddleware", "reset_for_tests",
    "namespace_of",
]
