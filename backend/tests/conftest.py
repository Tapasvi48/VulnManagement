"""Test fixtures. Tests run inside the backend container against a separate
`vuln_platform_test` database on the same Postgres service - sqlite is not an option
because the schema uses ARRAY and JSONB throughout.

Tables are built with Base.metadata.create_all, not Alembic: migrations are verified
separately through the pure functions they call (see tests/test_solution_status.py).
Each test runs inside a transaction that is rolled back, so tests never see each other.
"""

import os

os.environ.setdefault("DISABLE_BACKGROUND_JOBS", "1")  # no startup/scheduler threads in tests
os.environ.setdefault("AUTH_DISABLED", "1")  # auth has its own tests; the rest exercise the API directly
# One process, one rolled-back transaction per test: the cache's per-process counters are all
# it needs (the shared counters live in the application database, which tests never touch).
os.environ.setdefault("CACHE_SHARED_VERSION", "0")
# External ASM (app/easm) keeps its own SQLite file: tests get a throw-away one
import tempfile as _tempfile  # noqa: E402

os.environ.setdefault("EASM_DB_PATH", os.path.join(_tempfile.mkdtemp(prefix="easm-tests-"), "easm.db"))


import os
from collections.abc import Generator

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import get_db
from app.config import settings
from app.db.base import Base

import app.models  # noqa: F401  - registers every mapper on Base.metadata

# Imported last: `import app.models` above binds the local name `app` to the
# `app` package module, so `app` (the FastAPI instance) must be (re)bound after it
# or app.dependency_overrides would silently target the package, not the instance.
from app.main import app

# Tests never touch the application database (the one DATABASE_URL names, which a running API
# and the demo seed use): they build and drop their own, `vuln_platform_test` on the same server
# by default, or the one TEST_DATABASE_URL names.
_explicit = os.environ.get("TEST_DATABASE_URL", "").strip()
TEST_DB_NAME = _explicit.rsplit("/", 1)[-1].split("?")[0] if _explicit else "vuln_platform_test"
if TEST_DB_NAME == settings.database_url.rsplit("/", 1)[-1].split("?")[0]:
    raise RuntimeError(
        f"Refusing to run tests against {TEST_DB_NAME!r}: it is the application database and the "
        "test session drops every table. Point TEST_DATABASE_URL at another database."
    )


def _test_database_url() -> str:
    if _explicit:
        return _explicit
    base = settings.database_url.rsplit("/", 1)[0]
    return f"{base}/{TEST_DB_NAME}"


def _create_test_database() -> None:
    """CREATE DATABASE cannot run inside a transaction, so use a raw autocommit
    connection to the maintenance database."""
    admin_dsn = _test_database_url().replace("postgresql+psycopg://", "postgresql://")
    admin_dsn = admin_dsn.rsplit("/", 1)[0] + "/postgres"
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        exists = conn.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (TEST_DB_NAME,)
        ).fetchone()
        if not exists:
            conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')


@pytest.fixture(scope="session")
def engine():
    _create_test_database()
    eng = create_engine(_test_database_url(), pool_pre_ping=True)
    Base.metadata.drop_all(eng)
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def db(engine) -> Generator[Session, None, None]:
    # Every test starts with an empty cache: versions are per process, and each test's data is
    # rolled back, so a value cached by one test could otherwise match the next one's key.
    from app import cache

    cache.reset_for_tests()
    connection = engine.connect()
    transaction = connection.begin()
    # create_savepoint: the code under test commits and rolls back (a failed sync rolls back
    # before recording its state). Without savepoints a rollback() there would end the outer
    # transaction, and everything the test committed afterwards would persist into the test
    # database and leak into later tests.
    session = sessionmaker(
        bind=connection, autoflush=False, autocommit=False, join_transaction_mode="create_savepoint"
    )()
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def _no_rescore_threads(monkeypatch):
    """A CrowdStrike sync rescores what it touched on worker threads with the app's own
    session factory - outside the test transaction. Tests that need it call it directly."""
    monkeypatch.setattr("app.prioritization.pipeline.rescore_for_cves", lambda *a, **k: 0)


@pytest.fixture()
def auto_prioritize(db):
    """Automatic prioritization on: imports, edits, regroups and feed refreshes score what they
    touched, as before the manual-only default (off: they queue it in rescore_pending and an
    admin runs prioritization). Tests of the automatic flows use this explicitly."""
    from app.settings_store import set_auto_prioritize

    set_auto_prioritize(db, True)
    yield
