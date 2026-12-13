"""Shared cache-version counters (see app/cache.py). Plain sequences: nextval never blocks a
writer and never takes part in its transaction, and app/cache.py only calls it after the
writing transaction has committed."""

from sqlalchemy import Sequence

from app.db.base import Base

CACHE_VERSION_SEQUENCES = [
    Sequence(f"cache_version_{ns}", metadata=Base.metadata) for ns in ("data", "intel", "settings")
]
