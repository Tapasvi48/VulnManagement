"""Small fail-open cache for external intelligence lookups: Redis when reachable, otherwise a SQLite file beside
the app DB (the Docker image ships no Redis, so without this fallback nothing was ever cached there)."""
import json
import os
import sqlite3
import threading
import time

_client = None
_lock = threading.Lock()
_sq_lock = threading.Lock()
_sq_path = None


def _enc(value):
    """JSON-encode a cached result. Sets/tuples become lists: str() of a set would be cached as text, and a later
    cache hit would hand back a *string* that callers iterate character by character (single-letter subdomains)."""
    def _default(o):
        if isinstance(o, (set, frozenset, tuple)):
            return sorted(o, key=str) if isinstance(o, (set, frozenset)) else list(o)
        return str(o)
    return json.dumps(value, separators=(",", ":"), default=_default)


def _sqlite():
    """Lazily open the fallback cache DB (one table: key → JSON value + expiry). Returns a connection or None."""
    global _sq_path
    try:
        if _sq_path is None:
            base = os.environ.get("EASM_DB_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "easm.db")
            os.makedirs(os.path.dirname(base), exist_ok=True)
            _sq_path = os.path.join(os.path.dirname(base), "intel_cache.db")
        c = sqlite3.connect(_sq_path, timeout=5)
        c.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, exp REAL NOT NULL)")
        return c
    except sqlite3.Error:
        return None


def _sq_get(key):
    with _sq_lock:
        c = _sqlite()
        if c is None:
            return None, False
        try:
            row = c.execute("SELECT v, exp FROM kv WHERE k=?", (key,)).fetchone()
            if row and row[1] > time.time():
                return json.loads(row[0]), True
            return None, False
        except (sqlite3.Error, ValueError):
            return None, False
        finally:
            c.close()


def _sq_set(key, value, ttl):
    with _sq_lock:
        c = _sqlite()
        if c is None:
            return
        try:
            c.execute("INSERT INTO kv(k, v, exp) VALUES (?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v, exp=excluded.exp",
                      (key, _enc(value), time.time() + int(ttl)))
            c.commit()
        except sqlite3.Error:
            pass
        finally:
            c.close()


def _redis():
    global _client
    if _client is not None:
        return _client
    with _lock:
        if _client is not None:
            return _client
        try:
            import redis
            client = redis.Redis.from_url(os.environ.get("EASM_REDIS_URL", "redis://127.0.0.1:6379/0"),
                                         socket_connect_timeout=0.2, socket_timeout=0.4,
                                         decode_responses=True)
            client.ping()
            _client = client
        except Exception:
            _client = False
    return _client if _client is not False else None


def _cacheable(result):
    """Never cache a failure: loaders return (data, error) pairs, and caching (None, "rate limited") would pin a
    transient error for the whole TTL."""
    if isinstance(result, (list, tuple)) and len(result) == 2 and result[0] is None and result[1]:
        return False
    return result is not None


def peek(namespace, key):
    """The cached value for a key, or None when nothing is cached. Lets a caller tell 'already looked this up'
    apart from 'this needs a rate-limited request' without spending either."""
    client = _redis()
    cache_key = f"easm:{namespace}:{key}"
    if client:
        try:
            value = client.get(cache_key)
            return json.loads(value) if value is not None else None
        except Exception:  # noqa: BLE001
            return None
    value, hit = _sq_get(cache_key)
    return value if hit else None


def cached_call(namespace, key, ttl, loader, neg_ttl=0):
    """Return a cached JSON-compatible result or load it; cache outages never block the request.

    `neg_ttl` > 0 also caches a (None, error) failure for that many seconds — for answers that will not change on a
    retry (a registry that does not know the name), so a page does not pay the same failed round trip on every load."""
    client = _redis()
    cache_key = f"easm:{namespace}:{key}"
    if client:
        try:
            value = client.get(cache_key)
            if value is not None:
                return json.loads(value)
        except Exception:
            pass
    else:
        value, hit = _sq_get(cache_key)
        if hit:
            return value
    result = loader()
    keep = ttl if _cacheable(result) else (neg_ttl if neg_ttl and result is not None else 0)
    if keep:
        if client:
            try:
                client.setex(cache_key, int(keep), _enc(result))
            except Exception:
                pass
        else:
            _sq_set(cache_key, result, keep)
    return result


def cache_get(namespace, key):
    """Read-only lookup (no loader): returns (value, hit). Used for cache-only enrichment on the hot path."""
    client = _redis()
    cache_key = f"easm:{namespace}:{key}"
    if client:
        try:
            value = client.get(cache_key)
            return (json.loads(value), True) if value is not None else (None, False)
        except Exception:
            return None, False
    return _sq_get(cache_key)
