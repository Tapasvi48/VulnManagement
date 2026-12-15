"""Connectivity diagnostics (app/connectivity.py, /api/system/connectivity*).

Never touches the internet: a local HTTPS server signed by a throwaway "Zscaler Root CA", a
local proxy that either refuses CONNECT (403) or tunnels, and a patched resolver for DNS
failures. Certificate checks stay on throughout - the trusted case trusts the test root.
"""
import select
import shutil
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app import connectivity as conn
from app import net_guard

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl CLI")


def _run(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki_conn")
    (d / "ca.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Zscaler Root CA\nO=Zscaler Inc.\n"
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
    _run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
         "-config", "ca.cnf", cwd=d)
    (d / "srv.ext").write_text("basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
                               "extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n")
    _run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=localhost", cwd=d)
    _run("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem",
         "-days", "2", "-extfile", "srv.ext", cwd=d)
    return d


@pytest.fixture(scope="module")
def https_server(pki):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b"{}"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    class Quiet(HTTPServer):
        def handle_error(self, request, client_address):  # the diagnostic handshake hangs up
            pass

    server = Quiet(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pki / "srv.pem"), str(pki / "srv.key"))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


def _proxy(mode: str):
    """A tiny HTTP proxy: mode "403" refuses every CONNECT, "tunnel" pipes it through."""
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(8)
    seen: list[bytes] = []

    def pipe(a, b):
        try:
            while True:
                r, _, _ = select.select([a, b], [], [], 5)
                if not r:
                    return
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (b if s is a else a).sendall(data)
        except OSError:
            pass
        finally:
            a.close()
            b.close()

    def serve():
        while True:
            try:
                c, _ = lsock.accept()
            except OSError:
                return
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = c.recv(4096)
                if not chunk:
                    break
                data += chunk
            seen.append(data)
            if mode == "403":
                c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                c.close()
                continue
            target = data.split(b" ")[1].decode()
            host, port = target.rsplit(":", 1)
            up = socket.create_connection((host, int(port)), timeout=5)
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            threading.Thread(target=pipe, args=(c, up), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return lsock, seen


@pytest.fixture
def no_proxy_env(monkeypatch):
    for var in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy",
                "all_proxy", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE", raising=False)


def _trusting(pki) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(pki / "ca.pem"))
    return ctx


def _untrusting() -> ssl.SSLContext:
    import certifi

    return ssl.create_default_context(cafile=certifi.where())


def _steps(result):
    return {s["step"]: s for s in result["steps"]}


def test_reachable_reports_every_step_with_the_certificate_chain(pki, https_server, no_proxy_env):
    r = conn.probe(f"https://localhost:{https_server}/feed.json", ctx=_trusting(pki), public=False)
    assert r["ok"] is True, r
    steps = _steps(r)
    assert set(steps) >= {"dns", "tcp", "tls", "http"}
    assert "127.0.0.1" in steps["dns"]["detail"] and steps["http"]["status"] == 200
    assert all(isinstance(s["ms"], int) for s in r["steps"])
    assert r["certificate"]["trusted"] is True
    assert r["certificate"]["chain"][0]["issuer_cn"] == "Zscaler Root CA"
    assert r["reason"] == "Reachable (HTTP 200)." and r["proxy"] is None


def test_untrusted_proxy_root_is_named_and_verification_stays_on(pki, https_server, no_proxy_env):
    r = conn.probe(f"https://localhost:{https_server}/", ctx=_untrusting(), public=False)
    assert r["ok"] is False and r["failed_step"] == "tls"
    assert r["reason"].startswith("Certificate not trusted: issued by Zscaler Root CA (Zscaler is re-signing HTTPS)")
    assert "Add root certificate" in r["reason"] and "certmgr.msc" in r["reason"]
    assert r["certificate"]["trusted"] is False
    assert r["certificate"]["chain"][-1]["issuer_cn"] == "Zscaler Root CA"
    assert "http" not in _steps(r)  # no request was sent over an untrusted connection


def test_dns_failure_in_plain_words(monkeypatch, no_proxy_env):
    def fail(*a, **k):
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(conn, "_getaddrinfo", fail)
    r = conn.probe("https://feeds.invalid/x.json", public=False)
    assert r["ok"] is False and r["failed_step"] == "dns"
    assert r["reason"].startswith("DNS failed: feeds.invalid does not resolve")


def test_proxy_403_is_blocked_by_proxy_and_credentials_are_masked(monkeypatch, no_proxy_env):
    lsock, seen = _proxy("403")
    port = lsock.getsockname()[1]
    try:
        monkeypatch.setenv("HTTPS_PROXY", f"http://alice:s3cret@127.0.0.1:{port}")
        r = conn.probe("https://www.cisco.com/.well-known/csaf/provider-metadata.json", public=False)
    finally:
        lsock.close()
    assert r["ok"] is False and r["failed_step"] == "proxy_connect"
    assert r["reason"].startswith("Blocked by proxy (403)")
    assert r["proxy"] == f"http://***:***@127.0.0.1:{port}"
    assert "s3cret" not in str(r)
    assert seen and seen[0].startswith(b"CONNECT www.cisco.com:443 HTTP/1.1")
    assert b"Proxy-Authorization: Basic" in seen[0]


def test_tunnel_through_a_proxy_and_no_proxy_bypass(pki, https_server, monkeypatch, no_proxy_env):
    lsock, seen = _proxy("tunnel")
    try:
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{lsock.getsockname()[1]}")
        r = conn.probe(f"https://localhost:{https_server}/", ctx=_trusting(pki), public=False)
        assert r["ok"] is True, r
        steps = _steps(r)
        assert steps["proxy_connect"]["status"] == 200 and "resolved by the proxy" in steps["dns"]["detail"]
        assert len(seen) >= 2  # the raw tunnel test and the real httpx request both used the proxy
        monkeypatch.setenv("NO_PROXY", "localhost")
        assert net_guard.proxy_for(f"https://localhost:{https_server}/") is None
    finally:
        lsock.close()


def test_offline_mode_is_reported_without_a_call(monkeypatch, no_proxy_env):
    monkeypatch.setenv("PUBLIC_INTEL_OFFLINE", "1")
    monkeypatch.setattr(conn, "_getaddrinfo", lambda *a, **k: pytest.fail("must not resolve"))
    r = conn.probe("https://www.cisa.gov/feed.json")
    assert r["failed_step"] == "offline" and r["reason"].startswith("Offline mode on")


def test_skipped_host_note_and_the_test_resets_it(monkeypatch, no_proxy_env):
    import httpx

    host = "gitlab.com"
    net_guard.reset(host)
    req = httpx.Request("GET", f"https://{host}/x")
    for _ in range(net_guard.FAILURES_TO_TRIP):
        net_guard._failed(host, httpx.ConnectError("boom", request=req))
    note = conn.guard_note(host)
    assert note["down"] and note["note"].startswith("Skipped: marked unreachable after 3 failures")
    assert "retry at" in note["note"]

    def fail(*a, **k):
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(conn, "_getaddrinfo", fail)
    conn.probe(f"https://{host}/x")
    assert conn.guard_note(host) is None  # the test forgot the mark and really tried
    for _ in range(net_guard.FAILURES_TO_TRIP):
        net_guard._failed(host, httpx.ConnectError("boom", request=req))
    conn.reset_all()
    assert net_guard.host_state(host) is None


def test_api_lists_every_source_with_its_url_and_tests_one(client, monkeypatch, no_proxy_env):
    calls = []

    def fake_probe(url, **kw):
        calls.append(url)
        return {"url": url, "ok": False, "reason": "DNS failed: x", "failed_step": "dns", "steps": [],
                "proxy": None, "certificate": None, "tested_at": "now", "host": "x", "port": 443}

    monkeypatch.setattr(conn, "probe", fake_probe)
    body = client.get("/api/system/connectivity").json()
    urls = {s["id"]: s["test_url"] for s in body["sources"]}
    assert urls["exploitdb"].startswith("https://gitlab.com/")
    assert urls["metasploit"].startswith("https://raw.githubusercontent.com/")
    assert urls["nuclei"].startswith("https://raw.githubusercontent.com/")
    assert urls["github_poc"].endswith("/2021/CVE-2021-44228.json")
    assert urls["msrc"] == "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
    assert urls["csaf:Cisco"].startswith("https://www.cisco.com/")
    assert all(u.startswith("https://") for u in urls.values())
    assert {"https_proxy", "no_proxy", "note"} <= set(body["proxy"]) and "os_trust_store" in body["trust"]

    r = client.post("/api/system/connectivity/test", json={"source": "nvd"})
    assert r.status_code == 200 and len(r.json()["results"]) == 1 and calls == [urls["nvd"]]
    assert client.get("/api/system/connectivity").json()["sources"][[s["id"] for s in body["sources"]].index("nvd")]["last_test"]["reason"] == "DNS failed: x"
    assert client.post("/api/system/connectivity/test", json={"source": "nope"}).status_code == 404
    assert client.post("/api/system/connectivity/reset").status_code == 200
