"""Audit fixes for two integrations that had no tests: Active Directory / LDAP sign-in
(app/auth.py, routes/auth_routes.py) and SMTP email (app/notifications/email_sender.py).
ldap3 and smtplib are replaced by fakes; nothing leaves the process."""

import smtplib
import ssl

import ldap3
import pytest

from app import auth
from app.config import settings
from app.models.user import User
from app.notifications import email_sender
from app.settings_store import set_setting


class FakeLdap:
    def __init__(self, accept=("jdoe@corp.local",), start_tls_ok=True):
        self.accept, self.start_tls_ok = accept, start_tls_ok
        self.servers, self.binds, self.events = [], [], []
        fake = self

        class Server:
            def __init__(self, url, use_ssl=False, tls=None, connect_timeout=None):
                fake.servers.append({"url": url, "use_ssl": use_ssl, "validate": tls.validate})

        class Connection:
            def __init__(self, server, user=None, password=None, receive_timeout=None):
                self.user, self.password = user, password

            def open(self):
                fake.events.append("open")

            def start_tls(self):
                fake.events.append("start_tls")
                return fake.start_tls_ok

            def bind(self):
                fake.events.append("bind")
                fake.binds.append(self.user)
                return self.user in fake.accept and self.password == "right"

            def unbind(self):
                fake.events.append("unbind")

        self.Server, self.Connection = Server, Connection


@pytest.fixture()
def ad(db, monkeypatch):
    fake = FakeLdap()
    monkeypatch.setattr(ldap3, "Server", fake.Server)
    monkeypatch.setattr(ldap3, "Connection", fake.Connection)
    set_setting(db, auth.LDAP_SETTINGS_KEY, {"enabled": True, "server_url": "ldap://dc01.corp.local",
                                            "bind_template": "{username}@corp.local", "allowed_domain": "corp.local"})
    db.flush()
    return fake


def test_ldap_binds_over_starttls_with_certificate_checks(db, ad):
    assert auth.ldap_authenticate(db, "jdoe", "right") == (True, "ok")
    assert ad.servers == [{"url": "ldap://dc01.corp.local", "use_ssl": False, "validate": ssl.CERT_REQUIRED}]
    assert ad.events[:3] == ["open", "start_tls", "bind"]
    assert auth.ldap_authenticate(db, "CORP\\jdoe", "right")[0] and auth.ldap_authenticate(db, "jdoe@corp.local", "right")[0]
    assert auth.ldap_authenticate(db, "jdoe", "wrong") == (False, "Active Directory rejected the user name or password.")


def test_ldap_refuses_injection_foreign_domains_empty_passwords_and_failed_starttls(db, ad):
    assert auth.ldap_authenticate(db, "jdoe", "") == (False, "Enter your password.")
    for name in ("jdoe,OU=Admins", "*", "jdoe)(cn=*", "", "a=b"):
        ok, message = auth.ldap_authenticate(db, name, "right")
        assert not ok and message == "Enter your Active Directory user name."
    assert auth.ldap_authenticate(db, "jdoe@evil.example", "right") == (False, "Only corp.local accounts can sign in here.")
    assert ad.binds == []  # none of these reached the directory
    ad.start_tls_ok = False
    ok, message = auth.ldap_authenticate(db, "jdoe", "right")
    assert not ok and "StartTLS" in message and "bind" not in ad.events


def test_ldap_dn_template_escapes_the_name():
    cfg = {"bind_template": "CN={username},OU=Staff,DC=corp,DC=local", "allowed_domain": ""}
    assert auth.ldap_principal(cfg, "o'neil") == "CN=o'neil,OU=Staff,DC=corp,DC=local"
    assert auth.ldap_principal(cfg, "jdoe$") == "CN=jdoe$,OU=Staff,DC=corp,DC=local"


def test_ldaps_skips_starttls(db, ad):
    set_setting(db, auth.LDAP_SETTINGS_KEY, {"enabled": True, "server_url": "ldaps://dc01.corp.local:636",
                                            "bind_template": "{username}@corp.local"})
    assert auth.ldap_authenticate(db, "jdoe", "right")[0]
    assert ad.servers[-1]["use_ssl"] is True and "start_tls" not in ad.events


def test_ad_sign_in_never_opens_a_local_account(client, db, ad):
    db.add(User(email="jdoe@corp.local", name="Local admin", role="admin", auth_source="local",
                password_hash=auth.hash_password("Local-Passw0rd!")))
    db.flush()
    resp = client.post("/api/auth/login", json={"email": "jdoe@corp.local", "password": "right", "method": "ldap"})
    assert resp.status_code == 403 and "password" in resp.json()["detail"]


def test_ad_sign_in_creates_an_ldap_user_with_the_default_role(client, db, ad):
    resp = client.post("/api/auth/login", json={"email": "jdoe", "password": "right", "method": "ldap"})
    assert resp.status_code == 200, resp.text
    user = db.query(User).filter_by(email="jdoe@corp.local").one()
    assert (user.auth_source, user.role) == ("ldap", "viewer")


# --- SMTP ----------------------------------------------------------------------------------------


class FakeSmtp:
    def __init__(self):
        self.calls = []
        fake = self

        class Client:
            def __init__(self, host, port, timeout=None, context=None):
                fake.calls.append(("connect", type(self).__name__, host, port, context is not None))

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def starttls(self, context=None):
                fake.calls.append(("starttls", context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname))

            def login(self, user, password):
                fake.calls.append(("login", user))

            def send_message(self, message):
                fake.calls.append(("send", message["To"], message["Cc"]))

        class SMTP(Client):
            pass

        class SMTP_SSL(Client):  # noqa: N801 - smtplib's name
            pass

        self.SMTP, self.SMTP_SSL = SMTP, SMTP_SSL


@pytest.fixture()
def smtp(monkeypatch):
    fake = FakeSmtp()
    monkeypatch.setattr(smtplib, "SMTP", fake.SMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", fake.SMTP_SSL)
    monkeypatch.setattr(settings, "smtp_host", "smtp.corp.example")
    monkeypatch.setattr(settings, "smtp_user", "notifier")
    monkeypatch.setattr(settings, "smtp_password", "not-a-real-password")
    monkeypatch.setattr(settings, "smtp_from_address", "vm@corp.example")
    monkeypatch.setattr(settings, "smtp_use_tls", True)
    return fake


def test_smtp_starttls_verifies_the_certificate(smtp, monkeypatch):
    monkeypatch.setattr(settings, "smtp_port", 587)
    email_sender.send_notification_email(to_addresses=["a@corp.example", "a@corp.example"], cc=["b@corp.example"],
                                         subject="s", body="b")
    assert smtp.calls == [("connect", "SMTP", "smtp.corp.example", 587, False), ("starttls", True),
                          ("login", "notifier"), ("send", "a@corp.example", "b@corp.example")]


def test_smtp_port_465_uses_implicit_tls(smtp, monkeypatch):
    monkeypatch.setattr(settings, "smtp_port", 465)
    email_sender.send_notification_email(to_address="a@corp.example", subject="s", body="b", html_body="<p>b</p>")
    assert smtp.calls[0] == ("connect", "SMTP_SSL", "smtp.corp.example", 465, True)
    assert not [c for c in smtp.calls if c[0] == "starttls"]


def test_smtp_never_sends_the_password_in_clear(smtp, monkeypatch):
    monkeypatch.setattr(settings, "smtp_port", 25)
    monkeypatch.setattr(settings, "smtp_use_tls", False)
    with pytest.raises(email_sender.EmailSendError, match="without TLS"):
        email_sender.send_notification_email(to_address="a@corp.example", subject="s", body="b")
    assert not [c for c in smtp.calls if c[0] in ("login", "send")]
    monkeypatch.setattr(settings, "smtp_user", "")  # an open internal relay: fine without TLS
    email_sender.send_notification_email(to_address="a@corp.example", subject="s", body="b")
    assert smtp.calls[-1][0] == "send"


def test_smtp_errors_are_wrapped(smtp, monkeypatch):
    def refuse(*a, **k):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(smtplib, "SMTP", refuse)
    monkeypatch.setattr(settings, "smtp_port", 587)
    with pytest.raises(email_sender.EmailSendError, match="ConnectionRefusedError"):
        email_sender.send_notification_email(to_address="a@corp.example", subject="s", body="b")
    monkeypatch.setattr(settings, "smtp_host", "")
    with pytest.raises(email_sender.EmailSendError, match="not configured"):
        email_sender.send_notification_email(to_address="a@corp.example", subject="s", body="b")


# --- ticket status sync: batched reads instead of one request per ticket ---------------------

import json as _json
from datetime import datetime, timedelta, timezone

import httpx

from app.integrations import servicenow as sn
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import exceptions as exc_mod
from app.remediation import external_tickets as ext
from app.remediation import ticketing
from app.remediation.jira_client import JiraClient


def test_jira_statuses_are_read_in_batches_and_a_rejected_batch_falls_back(monkeypatch):
    calls = []

    def fake_request(method, url, **kw):
        calls.append((method, url, kw.get("params")))
        req = httpx.Request(method, url)
        if url.endswith("/search/jql"):
            keys = kw["params"]["jql"][len("key in ("):-1].split(",")
            if "VULN-1" in keys:  # Jira fails the whole JQL when one key no longer exists
                return httpx.Response(400, json={"errorMessages": ["An issue with key 'VULN-1' does not exist"]},
                                      request=req)
            return httpx.Response(200, json={"issues": [{"key": k, "fields": {"status": {"name": "In Progress"}}}
                                                        for k in keys], "isLast": True}, request=req)
        if "/issue/" in url:
            return httpx.Response(200, json={"fields": {"status": {"name": "Done"}}}, request=req)
        return httpx.Response(404, request=req)

    monkeypatch.setattr(httpx, "request", fake_request)
    client = JiraClient("https://acme.atlassian.net", "svc@acme.test", "token-value")
    keys = [f"VULN-{n}" for n in range(1, 251)] + ["not a key"]
    found = client.statuses(keys)
    searches = [c for c in calls if c[1].endswith("/search/jql")]
    # 3 batches of <=100; the batch holding the deleted VULN-1 is halved until it is alone.
    assert 3 < len(searches) < 25 and all(c[2]["fields"] == "summary,status" for c in searches)
    assert len(found) == 249 and found["VULN-99"] == "In Progress" and "VULN-1" not in found

    tracker = ext.JiraTracker.__new__(ext.JiraTracker)
    tracker.client, tracker._error = client, __import__("app.remediation.jira_client", fromlist=["x"]).JiraError
    tracker.prefetch(["VULN-200", "VULN-1"])
    before = len(calls)
    assert tracker.fetch("VULN-200")[0] == "In Progress" and len(calls) == before  # from the batch
    assert tracker.fetch("VULN-1")[0] == "Done" and len(calls) == before + 1     # fallback GET


SN_ID = "0123456789abcdef0123456789abcd{:02x}"


def test_servicenow_states_are_read_in_batches(db):
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.path == "/api/now/table/incident":
            query = request.url.params["sysparm_query"]
            ids = query[len("sys_idIN"):].split(",")
            return httpx.Response(200, json={"result": [
                {"sys_id": {"value": i, "display_value": i}, "state": {"value": "2", "display_value": "In Progress"}}
                for i in ids if i != SN_ID.format(5)]})
        return httpx.Response(200, json={"result": {"sys_id": {"value": SN_ID.format(5)},
                                                    "state": {"value": "6", "display_value": "Resolved"}}})

    client = sn.ServiceNowClient("https://acme-test.service-now.com", username="svc", password="pw-value",
                                 transport=httpx.MockTransport(handler))
    tracker = ext.ServiceNowTracker(db, client=client)
    ids = [SN_ID.format(n) for n in range(150)]
    tracker.prefetch(ids + ["../../etc"])
    assert len(seen) == 2  # 150 records, 100 per query; the malformed id never leaves
    assert seen[0].url.params["sysparm_limit"] == "100"
    assert tracker.fetch(ids[7]) == ("2", "in_progress") and len(seen) == 2
    assert tracker.fetch(ids[5])[1] == "resolved" and len(seen) == 3  # not in the batch: own GET


def test_sync_system_prefetches_once_for_all_linked_tickets(db):
    group = VulnerabilityGroup(dedup_key="dk-batch", group_key="dk-batch::Core", node_type="MME",
                               vulnerability_name="Batch me", lob="Core", max_severity="high",
                               priority_bucket="high", risk_score=70.0)
    db.add(group)
    db.flush()
    for n in range(3):
        t = ticketing.create(db, [group.id], f"Ticket {n}")
        t.external_system, t.external_id, t.external_status = "servicenow", SN_ID.format(n), "2"
        t.status = "in_progress"
    db.commit()

    class Tracker:
        system = "servicenow"
        prefetched: list = []

        def prefetch(self, ids):
            self.prefetched.append(sorted(ids))

        def fetch(self, external_id):
            return "2", "in_progress"

        def push(self, *a, **k):
            raise AssertionError("aligned tickets are not pushed")

    tracker = Tracker()
    state = ext.sync_system(db, "servicenow", tracker=tracker)
    assert state["aligned"] == 3 and tracker.prefetched == [[SN_ID.format(n) for n in range(3)]]


class _SnowTable:
    def __init__(self, rows):
        self.rows, self.queries = rows, []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, path, params=None):
        self.queries.append(params.get("sysparm_query"))
        offset = int(params["sysparm_offset"])
        page = self.rows[offset: offset + int(params["sysparm_limit"])]
        return httpx.Response(200, json={"result": page}, request=httpx.Request("GET", "https://x" + path))


def test_servicenow_exceptions_sync_reads_only_changes_between_full_reads(db, monkeypatch):
    rows = [{"sys_id": "1", "number": "RITM001", "short_description": "SSL", "state": "Approved",
             "u_cves": "CVE-2016-2183", "expiry_date": "2099-01-01"}]
    exc_mod.set_snow_settings(db, {"instance_url": "https://x.service-now.com", "username": "u", "table": "u_sod",
                                   "query": "active=true",
                                   "field_map": {"reference": "number", "title": "short_description",
                                                 "status": "state", "cves": "u_cves", "expires_at": "expiry_date"}})
    table = _SnowTable(rows)
    monkeypatch.setattr(exc_mod, "_snow_client", lambda _db: (table, exc_mod.get_snow_settings(db)))

    first = exc_mod.snow_sync(db)
    assert first["mode"] == "full" and table.queries[-1] == "active=true"
    second = exc_mod.snow_sync(db)
    assert second["mode"] == "incremental" and second["full_sync_at"] == first["full_sync_at"]
    since = (datetime.fromisoformat(first["watermark"]) - timedelta(days=1)).astimezone(timezone.utc)
    assert table.queries[-1] == f"active=true^sys_updated_on>={since:%Y-%m-%d %H:%M:%S}"

    # A failed run keeps the watermark, so the next run still covers the gap.
    monkeypatch.setattr(exc_mod, "_snow_client", lambda _db: (_ for _ in ()).throw(ValueError("down")))
    failed = exc_mod.snow_sync(db)
    assert failed["status"] == "failed" and failed["watermark"] == second["watermark"]
    monkeypatch.setattr(exc_mod, "_snow_client", lambda _db: (table, exc_mod.get_snow_settings(db)))
    assert exc_mod.snow_sync(db)["mode"] == "incremental"

    # Forced, a changed query, or an old full read: everything again.
    assert exc_mod.snow_sync(db, full=True)["mode"] == "full"
    exc_mod.set_snow_settings(db, {"query": "active=true^u_type=sod"})
    assert exc_mod.snow_sync(db)["mode"] == "full"
    state = exc_mod.get_setting_json(db, exc_mod.SNOW_STATE_KEY)
    state["full_sync_at"] = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    exc_mod.set_setting(db, exc_mod.SNOW_STATE_KEY, state)
    assert exc_mod.snow_sync(db)["mode"] == "full"
    assert db.query(exc_mod.RiskException).count() == 1
