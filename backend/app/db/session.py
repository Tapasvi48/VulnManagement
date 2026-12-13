import contextvars
from collections.abc import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings

# The pool has to cover the scoring session, the background jobs (ingestion, intel refresh,
# schedulers) and the API's request handlers at once. Sized from settings (DB_POOL_SIZE, 0 =
# max(10, ai_scoring_workers + 5)), with overflow for bursts; connections are recycled every
# DB_POOL_RECYCLE_SECONDS so a long-lived process does not hold server-side state forever.
engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_size=settings.db_pool_size or max(10, settings.ai_scoring_workers + 5),
    max_overflow=settings.db_max_overflow,
    pool_timeout=settings.db_pool_timeout_seconds,
    pool_recycle=settings.db_pool_recycle_seconds,
    connect_args={} if settings.db_jit else {"options": "-c jit=off"},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

from app import cache as _cache  # noqa: E402

_cache.configure(engine)

# Set by the HTTP middleware for GET requests (not exports): the next transaction a session
# opens in that request gets SET LOCAL statement_timeout. Background jobs run in their own
# threads/contexts and never see it.
api_read_timeout_ms: contextvars.ContextVar[int] = contextvars.ContextVar("api_read_timeout_ms", default=0)


@event.listens_for(Session, "after_begin")
def _api_read_timeout(session, _transaction, connection) -> None:
    ms = api_read_timeout_ms.get()
    if ms > 0 and not connection.in_nested_transaction():
        connection.exec_driver_sql(
            f"SET LOCAL statement_timeout = {int(ms)}; SET LOCAL work_mem = '{int(settings.api_work_mem_mb)}MB'"
        )


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
