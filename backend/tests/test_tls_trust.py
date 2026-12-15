"""Certificate trust behind a TLS-inspecting proxy (Zscaler and the like).

A local HTTPS server presents a certificate signed by a throwaway root CA that, like
Zscaler's, does not mark Basic Constraints critical. Default httpx clients must trust it once
the root is dropped into the extra-CA folder, still verify everything else, and never turn
verification off.
"""
import os
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from app import net_guard

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl CLI")


def _run(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    (d / "ca.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Test Proxy Root CA\n"
        # Like Zscaler's root: CA:TRUE but not critical, which Python 3.13's strict mode rejects.
        "[v3_ca]\nbasicConstraints=CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
    )
    _run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
         "-days", "2", "-config", "ca.cnf", cwd=d)
    (d / "srv.ext").write_text(
        "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n"
    )
    _run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr",
         "-subj", "/CN=localhost", cwd=d)
    _run("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
         "-out", "srv.pem", "-days", "2", "-extfile", "srv.ext", cwd=d)
    _run("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der", cwd=d)
    return d


@pytest.fixture(scope="module")
def https_url(pki):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pki / "srv.pem"), str(pki / "srv.key"))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"https://localhost:{server.server_address[1]}/"
    server.shutdown()


@pytest.fixture
def trust(monkeypatch, tmp_path):
    """Isolated trust settings: no extra-CA folder unless the test adds one."""
    empty = tmp_path / "none"
    empty.mkdir()
    for var in ("EXTRA_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "SSL_STRICT_X509",
                "SSL_USE_OS_TRUST_STORE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("EXTRA_CA_DIR", str(empty))
    monkeypatch.setattr(net_guard, "_candidate_ca_files", _only_env_dir(net_guard._candidate_ca_files))

    def reset():
        net_guard._ssl_ctx = None
        net_guard.install_trust()

    yield reset
    net_guard._ssl_ctx = None


def _only_env_dir(original):
    """Ignore the repository's own certs/ folder and /certs, so a developer's real proxy root
    cannot make the 'untrusted' cases pass."""
    def wrapped():
        keep = []
        extra_dir = os.path.realpath(os.environ.get("EXTRA_CA_DIR", ""))
        for f in original():
            if os.path.dirname(os.path.realpath(f)) == extra_dir or f in (
                os.environ.get("EXTRA_CA_BUNDLE"), os.environ.get("SSL_CERT_FILE")):
                keep.append(f)
        return keep
    return wrapped


def test_unknown_root_is_still_rejected(trust, https_url):
    trust()
    with pytest.raises(httpx.ConnectError) as err:
        httpx.get(https_url, timeout=5)
    assert net_guard.is_cert_error(err.value)


@pytest.mark.parametrize("os_store", ["1", "0"])
def test_root_in_the_certs_folder_is_trusted_by_default_clients(trust, https_url, pki, monkeypatch, tmp_path, os_store):
    monkeypatch.setenv("SSL_USE_OS_TRUST_STORE", os_store)
    folder = tmp_path / "certs"
    folder.mkdir()
    shutil.copy(pki / "ca.pem", folder / "zscaler-root.pem")
    monkeypatch.setenv("EXTRA_CA_DIR", str(folder))
    trust()
    assert httpx.get(https_url, timeout=5).json() == {"ok": True}
    with httpx.Client(timeout=5) as client:
        assert client.get(https_url).status_code == 200
    info = net_guard.trust_info()
    assert info["extra_certificates"] == ["zscaler-root.pem"]
    assert info["strict_x509"] is False


def test_windows_der_export_is_accepted(trust, https_url, pki, monkeypatch, tmp_path):
    folder = tmp_path / "certs"
    folder.mkdir()
    shutil.copy(pki / "ca.der", folder / "ZscalerRootCertificate.cer")
    monkeypatch.setenv("EXTRA_CA_DIR", str(folder))
    trust()
    assert httpx.get(https_url, timeout=5).status_code == 200


def test_bundle_file_from_env(trust, https_url, pki, monkeypatch):
    monkeypatch.setenv("EXTRA_CA_BUNDLE", str(pki / "ca.pem"))
    trust()
    assert httpx.get(https_url, timeout=5).status_code == 200


@pytest.mark.parametrize("os_store", ["1", "0"])
def test_strict_mode_is_what_rejects_proxy_roots(trust, https_url, pki, monkeypatch, os_store):
    monkeypatch.setenv("SSL_USE_OS_TRUST_STORE", os_store)
    if not getattr(ssl, "VERIFY_X509_STRICT", 0):
        pytest.skip("no strict X.509 flag in this Python")
    monkeypatch.setenv("EXTRA_CA_BUNDLE", str(pki / "ca.pem"))
    monkeypatch.setenv("SSL_STRICT_X509", "1")
    trust()
    with pytest.raises(httpx.ConnectError):
        httpx.get(https_url, timeout=5)


def test_host_name_is_still_checked(trust, https_url, pki, monkeypatch):
    monkeypatch.setenv("EXTRA_CA_BUNDLE", str(pki / "ca.pem"))
    trust()
    ctx = net_guard.ssl_context()
    assert ctx.check_hostname is True and ctx.verify_mode == ssl.CERT_REQUIRED
    wrong_name = https_url.replace("localhost", "127.0.0.2")
    with pytest.raises(httpx.HTTPError):
        httpx.get(wrong_name, timeout=5)


def test_explicit_verify_false_is_left_alone(trust, https_url):
    """An admin's per-integration 'do not verify' (self-signed internal Tenable.sc) still works;
    the patch only replaces the default verify=True."""
    trust()
    assert httpx.get(https_url, timeout=5, verify=False).status_code == 200


def test_os_trust_store_used_when_truststore_is_installed(trust):
    pytest.importorskip("truststore")
    trust()
    assert net_guard.trust_info()["os_trust_store"] is True


def test_cert_failure_on_a_public_feed_gives_the_fix(monkeypatch):
    monkeypatch.delenv("PUBLIC_INTEL_OFFLINE", raising=False)
    net_guard._state.clear()
    exc = httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate")
    net_guard._failed("www.cisa.gov", exc)
    row = next(r for r in net_guard.status() if r["host"] == "www.cisa.gov")
    assert "Zscaler" in row["last_error"] and "certs/README.md" in row["last_error"]
    net_guard._state.clear()


def test_uploaded_root_is_trusted_at_once_by_clients_already_open(trust, https_url, pki, monkeypatch, tmp_path):
    """Add root certificate on the connectivity panel: no restart, and a client created before
    the upload trusts the new root too (they share one context). The file is kept."""
    monkeypatch.setattr(net_guard, "_upload_dir", lambda: str(tmp_path / "uploaded"))
    trust()
    with httpx.Client(timeout=5) as client:
        with pytest.raises(httpx.ConnectError):
            client.get(https_url)
        net_guard._state["www.cisa.gov"] = {"down_until": 9e12}
        added = net_guard.add_root_certificate((pki / "ca.der").read_bytes(), "Zscaler Root CA.cer")
        assert "Test Proxy Root CA" in added["subject"]
        assert client.get(https_url).json() == {"ok": True}
    assert not net_guard._state  # the "unreachable" marks are cleared so feeds retry now
    saved = list((tmp_path / "uploaded").iterdir())
    assert len(saved) == 1 and saved[0].name.startswith("uploaded-Zscaler-Root-CA-")
    assert saved[0].name in net_guard.trust_info()["extra_certificates"]


def test_upload_rejects_a_server_certificate_and_junk(trust, pki, monkeypatch, tmp_path):
    monkeypatch.setattr(net_guard, "_upload_dir", lambda: str(tmp_path / "uploaded"))
    trust()
    with pytest.raises(ValueError):
        net_guard.add_root_certificate(b"not a certificate", "x.cer")
    with pytest.raises(ValueError, match="no CA certificate"):
        net_guard.add_root_certificate((pki / "srv.pem").read_bytes(), "server.pem")
    assert not (tmp_path / "uploaded").exists()


def test_windows_store_roots_are_read_without_truststore(trust, https_url, pki, monkeypatch):
    """On Windows the ROOT store is read with the standard library, so an IT-installed proxy
    root works even where truststore is not installed."""
    import sys

    der = (pki / "ca.der").read_bytes()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ssl, "enum_certificates", lambda store: [(der, "x509_asn", True)] if store == "ROOT" else [], raising=False)
    monkeypatch.setitem(sys.modules, "truststore", None)  # import fails
    trust()
    assert net_guard.trust_info()["os_certificates"] == 1
    assert httpx.get(https_url, timeout=5).json() == {"ok": True}
