"""app/cache.py: the in-process backend, version-based invalidation from session events,
memo / per_item, and the HTTP response cache with ETag / 304."""

import sys
import time

from app import cache
from app.models.line_of_business import LineOfBusiness
from app.settings_store import get_scoring_config, set_setting


def test_memory_backend_lru_and_ttl():
    b = cache.MemoryBackend(max_entries=2)
    b.set("a", 1, ttl=60)
    b.set("b", 2, ttl=60)
    assert b.get("a") == (True, 1)  # a is now the most recently used
    b.set("c", 3, ttl=60)  # evicts b, the least recently used
    assert b.get("b") == (False, None)
    assert b.get("a") == (True, 1) and b.get("c") == (True, 3)
    b.set("d", 4, ttl=0.01)
    time.sleep(0.02)
    assert b.get("d") == (False, None)


def test_memory_backend_byte_budget():
    b = cache.MemoryBackend(max_entries=100, max_bytes=3000)
    for i in range(5):
        b.set(str(i), i, ttl=60, size=1000)
    assert b.info()["entries"] == 3


def test_redis_url_without_the_module_falls_back_to_memory(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
    monkeypatch.setitem(sys.modules, "redis", None)  # import redis -> ImportError
    assert isinstance(cache._make_backend(), cache.MemoryBackend)


def test_commit_bumps_the_data_version_and_settings_change_bumps_settings(db):
    before = dict((ns, local) for ns, _s, local in cache.versions())
    db.add(LineOfBusiness(name="Cache LOB"))
    db.commit()
    mid = dict((ns, local) for ns, _s, local in cache.versions())
    assert mid["data"] > before["data"]
    assert mid["settings"] == before["settings"]
    set_setting(db, "sla_policy", {"critical": 7})
    db.commit()
    after = dict((ns, local) for ns, _s, local in cache.versions())
    assert after["settings"] > mid["settings"]


def test_progress_settings_do_not_invalidate(db):
    before = cache.versions()
    set_setting(db, "reprioritize_progress", {"done": 1})
    db.commit()
    assert cache.versions() == before


def test_memo_returns_copies_and_is_invalidated_by_a_settings_write(db):
    first = get_scoring_config(db)
    first["options"]["prioritize_threshold"] = -1  # a caller mutating its copy
    assert get_scoring_config(db)["options"]["prioritize_threshold"] != -1
    hits = cache.stats()["hits"]
    get_scoring_config(db)
    assert cache.stats()["hits"] == hits + 1

    from app.models.app_setting import AppSetting

    cfg = get_scoring_config(db)
    cfg["options"]["prioritize_threshold"] = 42
    row = db.get(AppSetting, "scoring_config")
    if row is None:
        db.add(AppSetting(key="scoring_config", value=cfg))
    else:
        row.value = cfg
    db.flush()
    # Flushed but uncommitted: the session must read its own change, not the cached value.
    assert cache.session_has_writes(db)
    assert get_scoring_config(db)["options"]["prioritize_threshold"] == 42
    db.commit()
    assert get_scoring_config(db)["options"]["prioritize_threshold"] == 42


def test_per_item_loads_only_missing_items(db):
    calls = []

    def loader(items):
        calls.append(sorted(items))
        return {i: i.lower() for i in items if i != "CVE-NONE"}

    assert cache.per_item(db, "t", ["CVE-A", "CVE-B", "CVE-NONE"], loader) == {"CVE-A": "cve-a", "CVE-B": "cve-b"}
    assert cache.per_item(db, "t", ["CVE-A", "CVE-C", "CVE-NONE"], loader) == {"CVE-A": "cve-a", "CVE-C": "cve-c"}
    assert calls == [["CVE-A", "CVE-B", "CVE-NONE"], ["CVE-C"]]
    cache.mark_dirty(db, "intel")  # e.g. an EPSS COPY
    db.commit()
    cache.per_item(db, "t", ["CVE-A"], loader)
    assert calls[-1] == ["CVE-A"]


def test_response_cache_hit_etag_304_and_invalidation(client, db):
    first = client.get("/api/vulnerabilities/counts")
    assert first.status_code == 200 and first.headers["x-cache"] == "MISS"
    etag = first.headers["etag"]

    second = client.get("/api/vulnerabilities/counts")
    assert second.headers["x-cache"] == "HIT" and second.json() == first.json()

    not_modified = client.get("/api/vulnerabilities/counts", headers={"If-None-Match": etag})
    assert not_modified.status_code == 304 and not_modified.content == b""

    bypass = client.get("/api/vulnerabilities/counts", headers={"Cache-Control": "no-cache"})
    assert bypass.headers["x-cache"] == "BYPASS"

    db.add(LineOfBusiness(name="Invalidates"))
    db.commit()
    after = client.get("/api/vulnerabilities/counts", headers={"If-None-Match": etag})
    assert after.status_code == 200 and after.headers["etag"] != etag and after.headers["x-cache"] == "MISS"


def test_deep_pages_are_not_body_cached_but_carry_an_etag(client):
    r = client.get("/api/findings", params={"offset": 100})
    assert r.status_code == 200 and "etag" in r.headers
    r2 = client.get("/api/findings", params={"offset": 100})
    assert r2.headers["x-cache"] == "MISS"
    assert client.get("/api/findings", params={"offset": 100},
                      headers={"If-None-Match": r.headers["etag"]}).status_code == 304


def test_cache_admin_endpoints(client):
    client.get("/api/vulnerabilities/counts")
    stats = client.get("/api/system/cache").json()
    assert stats["backend"] == "memory" and stats["entries"] >= 1
    assert client.post("/api/system/cache/clear").status_code == 200
    assert client.get("/api/system/cache").json()["entries"] == 0
