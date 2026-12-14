"""HTTP for the advisory adapters: every call goes through feed_http.request (retries,
Retry-After, conditional GET), every URL is https and checked against the bases the source may
read (a CSAF provider's configured base URLs, an API's own base), and nothing is read while
public intel is offline."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from app import net_guard
from app.prioritization import feed_http

USER_AGENT = "TelecomSec-VM advisory sync"
MAX_DOCUMENT_BYTES = 25 * 1024 * 1024
_REDIRECTS = (301, 302, 303, 307, 308)


class OutsideBaseError(ValueError):
    """A URL outside the bases the source is allowed to read. Never fetched."""


class OfflineError(RuntimeError):
    pass


def within(url: str, bases: list[str]) -> bool:
    """True when `url` is https and starts with one of `bases` (same host, path under the
    base's path). A base "https://host/a/" allows https://host/a/... only."""
    try:
        target = urlsplit(url)
    except ValueError:
        return False
    if target.scheme != "https" or target.username or target.password or "@" in target.netloc:
        return False
    for base in bases or []:
        b = urlsplit(base)
        if b.scheme != "https" or (b.hostname or "").lower() != (target.hostname or "").lower():
            continue
        if (b.port or 443) != (target.port or 443):
            continue
        prefix = b.path if b.path.endswith("/") else b.path + "/"
        if prefix == "/" or target.path.startswith(prefix) or target.path == b.path:
            return True
    return False


def resolve(base_url: str, href: str) -> str:
    return urljoin(base_url, href)


def client(headers: dict | None = None, timeout: float = 60.0) -> httpx.Client:
    return httpx.Client(timeout=timeout, follow_redirects=False,
                        headers={"User-Agent": USER_AGENT, **(headers or {})})


@dataclass
class Fetcher:
    """One source's HTTP session: the allowed bases, conditional-GET validators per URL (kept
    in the feed status details between runs) and call counters."""

    http: httpx.Client
    bases: list[str]
    validators: dict = field(default_factory=dict)
    stats: feed_http.CallStats = field(default_factory=feed_http.CallStats)
    fetched: list[str] = field(default_factory=list)

    def check(self, url: str) -> str:
        if not within(url, self.bases):
            raise OutsideBaseError(f"{urlsplit(url).netloc or url[:60]} is outside the configured base URLs")
        return url

    def get(self, url: str, *, conditional: bool = False, headers: dict | None = None,
            passthrough: tuple[int, ...] = (304, 404), **kwargs) -> httpx.Response:
        if net_guard.offline():
            raise OfflineError("public intel is offline (PUBLIC_INTEL_OFFLINE)")
        self.check(url)
        h = dict(headers or {})
        if conditional:
            v = self.validators.get(url) or {}
            h.update(feed_http.conditional_headers(v.get("etag"), v.get("last_modified")))
        target = url
        for _hop in range(4):
            resp = feed_http.request(self.http, "GET", target, headers=h, stats=self.stats,
                                     passthrough=tuple(passthrough) + _REDIRECTS, **kwargs)
            self.fetched.append(target)
            if resp.status_code not in _REDIRECTS:
                break
            # A redirect is followed only while it stays inside the allowed bases.
            target = self.check(resolve(target, resp.headers.get("Location", "")))
        else:
            raise ValueError("too many redirects")
        if len(resp.content) > MAX_DOCUMENT_BYTES:
            raise ValueError(f"document larger than {MAX_DOCUMENT_BYTES // 1024 // 1024} MB")
        return resp

    def post(self, url: str, body) -> httpx.Response:
        if net_guard.offline():
            raise OfflineError("public intel is offline (PUBLIC_INTEL_OFFLINE)")
        self.check(url)
        resp = feed_http.request(self.http, "POST", url, json=body, stats=self.stats, passthrough=())
        self.fetched.append(url)
        return resp

    def remember(self, url: str, resp: httpx.Response) -> None:
        etag, last_modified = feed_http.validators(resp)
        if etag or last_modified:
            self.validators[url] = {"etag": etag, "last_modified": last_modified}

    @staticmethod
    def json(resp: httpx.Response):
        try:
            return json.loads(resp.content)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"not valid JSON ({exc.__class__.__name__})") from exc
