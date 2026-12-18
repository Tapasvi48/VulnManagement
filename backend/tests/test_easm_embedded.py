"""External ASM inside the console: its API is served by the console, behind the console sign-in and roles, and
reads asset context (LOB, owner, EDR, open findings) from the console inventory."""

import pytest

from app.easm import console_link, embedded
from app.models.host_asset import HostAsset
from app.models.vulnerability_group import VulnerabilityGroup

PW = "Str0ngPassw0rd"


@pytest.fixture()
def auth_on(monkeypatch):
    monkeypatch.setenv("AUTH_DISABLED", "")


class _Shared:
    """The test transaction's session, handed to the context provider without closing it."""

    def __init__(self, s):
        self._s = s

    def __getattr__(self, name):
        return getattr(self._s, name)

    def close(self):
        pass


@pytest.fixture()
def console_ctx(db):
    old = console_link.PROVIDER
    console_link.install(embedded.ConsoleContext(lambda: _Shared(db)))
    yield
    console_link.install(old)


def _login(client, email):
    r = client.post("/api/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_easm_api_is_served_by_the_console(client):
    assert client.get("/api/easm/health").json() == {"ok": True}
    me = client.get("/api/easm/auth/me").json()
    assert me["embedded"] is True and me["role"] == "admin"
    r = client.get("/api/easm/overview")
    assert r.status_code == 200, r.text
    assert client.get("/api/easm/targets").status_code == 200
    # the standalone sign-in is gone: the console signs people in
    assert client.post("/api/easm/auth/login", json={"username": "a", "password": "b"}).status_code in (404, 405)


def test_console_roles_guard_easm(client, auth_on):
    client.post("/api/auth/setup", json={"name": "Admin", "email": "a@x.io", "password": PW})
    admin = _login(client, "a@x.io")
    for email, role, org in (("an@x.io", "analyst", None), ("v@x.io", "viewer", None),
                             ("e@ericsson.com", "oem", "Ericsson")):
        r = client.post("/api/users", headers=admin,
                        json={"email": email, "name": email, "role": role, "organization": org, "password": PW})
        assert r.status_code == 201, r.text
    analyst, viewer, oem = _login(client, "an@x.io"), _login(client, "v@x.io"), _login(client, "e@ericsson.com")

    assert client.get("/api/easm/overview").status_code == 401           # no token
    assert client.get("/api/easm/health").status_code == 200             # liveness stays open
    assert client.get("/api/easm/overview", headers=viewer).status_code == 200
    assert client.get("/api/easm/overview", headers=oem).status_code == 403
    assert client.get("/api/easm/auth/me", headers=analyst).json()["username"] == "an@x.io"

    target = {"value": "203.0.113.10", "label": "edge"}
    assert client.post("/api/easm/targets", headers=viewer, json=target).status_code == 403
    r = client.post("/api/easm/targets", headers=analyst, json=target)
    assert r.status_code in (200, 201), r.text
    # analysts run the program; settings, connectors and the audit log stay with admins
    assert client.put("/api/easm/settings", headers=analyst, json={}).status_code == 403
    assert client.get("/api/easm/audit", headers=analyst).status_code == 403
    audit = client.get("/api/easm/audit", headers=admin)
    assert audit.status_code == 200
    assert any(row.get("actor") == "an@x.io" for row in audit.json().get("rows", []))


def test_easm_role_mapping():
    assert embedded.easm_role("admin", "PUT", "/api/easm/settings") == "admin"
    assert embedded.easm_role("analyst", "PUT", "/api/easm/settings") is None
    assert embedded.easm_role("analyst", "DELETE", "/api/easm/targets/4") is None
    assert embedded.easm_role("analyst", "POST", "/api/easm/scan") == "admin"
    assert embedded.easm_role("viewer", "GET", "/api/easm/hosts") == "viewer"
    assert embedded.easm_role("oem", "GET", "/api/easm/hosts") is None
    assert embedded.is_public("POST", "/api/easm/nodes/3/next")
    assert not embedded.is_public("GET", "/api/easm/nodes")


def test_console_inventory_is_the_asset_context(db, console_ctx):
    h = HostAsset(host_key="edge-01", host_ip="203.0.113.10", host_fqdn="edge-01.example.com", lob="Retail",
                  owner="Net team", node_type="Firewall", internet_exposed=True, edr_installed=True,
                  edr_details={"device_id": "abc"}, support_org="MSP One")
    db.add(h)
    db.flush()
    g = VulnerabilityGroup(dedup_key="openssl", group_key="openssl::Retail", node_type="Firewall",
                           vulnerability_name="OpenSSL", lob="Retail", max_severity="Critical", priority_bucket="high")
    db.add(g)
    db.flush()
    from app.models.finding import NormalizedFinding, RawFinding
    from app.models.scan_import import ScanImport
    from app.models.vulnerability_group import VulnerabilityGroupInstance

    scan = ScanImport(filename="s.nessus", file_format="nessus_xml", storage_path="/dev/null", status="complete")
    db.add(scan)
    db.flush()
    raw = RawFinding(scan_import_id=scan.id, host_asset_id=h.id, plugin_id="1", plugin_name="OpenSSL",
                     severity=4, cve_list=[], raw_row={})
    db.add(raw)
    db.flush()
    nf = NormalizedFinding(raw_finding_id=raw.id, vulnerability_name="OpenSSL", normalized_severity="critical")
    db.add(nf)
    db.flush()
    db.add(VulnerabilityGroupInstance(vulnerability_group_id=g.id, normalized_finding_id=nf.id, host_asset_id=h.id))
    db.flush()

    ctx = console_link.PROVIDER.assets(["203.0.113.10", "198.51.100.7"])
    row = ctx["203.0.113.10"]
    assert row["lobs"] == "Retail" and row["msps"] == "MSP One" and row["owner"] == "Net team"
    assert row["edr_status"] == "installed" and row["exposed"] == 1 and row["crit"] == 1
    assert "198.51.100.7" not in ctx
    assert console_link.PROVIDER.known_ips(["203.0.113.10", "198.51.100.7"]) == {"203.0.113.10"}
    assert console_link.PROVIDER.summary()["counts"]["assets"]["n"] >= 1

