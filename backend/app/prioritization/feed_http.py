"""HTTP plumbing shared by the threat-intel feeds and the scanner importers.

* request(): one call with retries and exponential back-off on network errors, 429 and 5xx,
  honouring a server's Retry-After (seconds or an HTTP date, capped so a hostile or broken
  header cannot park a worker for hours), and passing conditional-GET validators through.
  Statuses the caller handles itself (304 Not Modified, 404 for "no record") come back as
  responses instead of exceptions.
* RateLimiter: a sliding-window budget ("at most N calls in any P seconds"), thread-safe -
  NVD's documented limits are exactly this shape (5 / 30 s keyless, 50 / 30 s with a key).

Every wait goes through the module-level _sleep so tests switch the waiting off.
"""

from __future__ import annotations

import random
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
# Never wait longer than this on one Retry-After.
MAX_RETRY_AFTER = 300.0


def _sleep(seconds: float) -> None:  # replaced in tests
    if seconds > 0:
        time.sleep(seconds)


def retry_after_seconds(resp: httpx.Response | None) -> float | None:
    """Seconds the server asked us to wait (Retry-After: <seconds> | <HTTP date>, or Qualys's
    X-RateLimit-ToWait-Sec), or None."""
    if resp is None:
        return None
    value = (resp.headers.get("Retry-After") or resp.headers.get("X-RateLimit-ToWait-Sec") or "").strip()
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


@dataclass
class CallStats:
    """Counters a feed can surface on its status row."""

    requests: int = 0
    retries: int = 0
    throttled: int = 0  # 429 / rate-limit answers seen
    waited_seconds: float = 0.0
    not_modified: int = 0


class RateLimiter:
    """At most `calls` acquisitions in any `period` seconds (sliding window)."""

    def __init__(self, calls: int, period: float, clock=time.monotonic):
        self.calls = max(1, int(calls))
        self.period = float(period)
        self._clock = clock
        self._stamps: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> float:
        """Blocks until a call is allowed; returns the seconds waited."""
        waited = 0.0
        while True:
            with self._lock:
                now = self._clock()
                while self._stamps and now - self._stamps[0] >= self.period:
                    self._stamps.popleft()
                if len(self._stamps) < self.calls:
                    self._stamps.append(now)
                    return waited
                wait = self.period - (now - self._stamps[0]) + 0.01
            _sleep(wait)
            waited += wait

    def reset(self) -> None:
        with self._lock:
            self._stamps.clear()


def backoff(attempt: int, base: float = 1.0, cap: float = 60.0) -> float:
    """Exponential back-off with jitter: base * 2^attempt, +-20 %, at most cap."""
    delay = min(cap, base * (2 ** attempt))
    return delay * (0.8 + 0.4 * random.random())


def request(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    attempts: int = 4,
    retry_statuses: frozenset[int] | set[int] = RETRY_STATUSES,
    passthrough: tuple[int, ...] = (304, 404),
    base_delay: float = 1.0,
    max_delay: float = 60.0,
    limiter: RateLimiter | None = None,
    stats: CallStats | None = None,
    hint_required: frozenset[int] | set[int] = frozenset(),
    **kwargs,
) -> httpx.Response:
    """One HTTP call with retries. Returns the response for 2xx and `passthrough` statuses;
    raises httpx.HTTPStatusError for anything else once the attempts are used up, and the
    last transport error when the host never answered. A status in `hint_required` is only
    retried when the server sent a Retry-After (NVD's rolling window: an immediate retry
    without one is throttled again)."""
    last_exc: Exception | None = None
    for attempt in range(max(1, attempts)):
        if limiter is not None:
            waited = limiter.acquire()
            if stats is not None:
                stats.waited_seconds += waited
        if stats is not None:
            stats.requests += 1
            if attempt:
                stats.retries += 1
        try:
            resp = client.request(method, url, **kwargs)
        except httpx.TransportError as exc:
            last_exc = exc
            if attempt + 1 >= attempts:
                raise
            delay = backoff(attempt, base_delay, max_delay)
            if stats is not None:
                stats.waited_seconds += delay
            _sleep(delay)
            continue
        if resp.status_code in passthrough or resp.is_success:
            if stats is not None and resp.status_code == 304:
                stats.not_modified += 1
            return resp
        hinted = retry_after_seconds(resp)
        if (resp.status_code in retry_statuses and attempt + 1 < attempts
                and (resp.status_code not in hint_required or hinted is not None)):
            if resp.status_code in (403, 429) and stats is not None:
                stats.throttled += 1
            delay = min(MAX_RETRY_AFTER, hinted) if hinted is not None else backoff(attempt, base_delay, max_delay)
            if stats is not None:
                stats.waited_seconds += delay
            _sleep(delay)
            continue
        if resp.status_code in (403, 429) and stats is not None:
            stats.throttled += 1
        resp.raise_for_status()
        return resp  # pragma: no cover - raise_for_status raised
    if last_exc is not None:  # pragma: no cover - loop always returns or raises
        raise last_exc
    raise RuntimeError("request() made no attempt")  # pragma: no cover


def conditional_headers(etag: str | None, last_modified: str | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    return headers


def validators(resp: httpx.Response) -> tuple[str | None, str | None]:
    """(ETag, Last-Modified) of a response, for the next conditional GET."""
    return resp.headers.get("ETag") or None, (resp.headers.get("Last-Modified") or None)
