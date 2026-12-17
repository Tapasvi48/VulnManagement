"""Read-path behaviour added in the perf pass: clear 503s for database timeouts, the
single-flight memo, the exception register's SQL counts and the scan-dated dashboard."""

import threading
import time

import pytest
from fastapi import APIRouter
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeout


def _route(client, path, exc):
    router = APIRouter()

    @router.get(path)
    def boom():
        raise exc

    client.app.include_router(router)


def test_statement_timeout_is_a_clear_503(client):
    from psycopg import errors as pg_errors

    _route(client, "/api/_test/slow", OperationalError(
        "SELECT 1", {}, pg_errors.QueryCanceled("canceling statement due to statement timeout")))
    r = client.get("/api/_test/slow")
    assert r.status_code == 503
    assert r.json()["error"] == "statement_timeout"
    assert "took longer than" in r.json()["detail"]
    assert r.headers.get("retry-after")


def test_pool_exhaustion_is_a_clear_503(client):
    _route(client, "/api/_test/busy", PoolTimeout("QueuePool limit reached"))
    r = client.get("/api/_test/busy")
    assert r.status_code == 503
    assert r.json()["error"] == "database_busy"


def test_memo_is_single_flight(db):
    """Concurrent callers of the same memoized function under the same versions compute it once."""
    from app import cache

    calls = []

    @cache.memo(namespaces=("data",), ttl=60)
    def slow(_db, arg):
        calls.append(arg)
        time.sleep(0.3)
        return {"arg": arg}

    cache.clear()
    out = []
    threads = [threading.Thread(target=lambda: out.append(slow(None, 7))) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert out == [{"arg": 7}] * 5
    assert calls == [7]


def test_memo_single_flight_does_not_swallow_errors(db):
    from app import cache

    calls = []

    @cache.memo(namespaces=("data",), ttl=60)
    def failing(_db):
        calls.append(1)
        raise ValueError("boom")

    cache.clear()
    for _ in range(2):
        with pytest.raises(ValueError):
            failing(None)
    assert len(calls) == 2  # a failure is not cached
