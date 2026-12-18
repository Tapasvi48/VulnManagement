"""External ASM inside the console: its API is served by the console, behind the console sign-in and roles, and
reads asset context (LOB, owner, EDR, open findings) from the console inventory."""

import pytest

from tests import easm_offline  # noqa: F401  (EASM code never reaches the internet in tests)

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



# ------------------------------------------------------------------ External ASM -> Vulnerability Management
@pytest.fixture()
def easm_seeded():
    from app.easm import db as edb

    c = edb.get_conn()
    for t in ("vulns", "ports", "hosts", "targets"):
        c.execute(f"DELETE FROM {t}")
    c.execute("INSERT INTO targets(id, label, kind, value, lob) VALUES (901, 'Edge', 'cidr', '198.51.100.0/24', 'Retail')")
    rows = [("198.51.100.10", 901, None), ("198.51.100.11", 901, None), ("198.51.100.12", None, None)]
    for ip, tid, lob in rows:
        c.execute("INSERT INTO hosts(ip, target_id, hostname, up, lob) VALUES (?,?,?,1,?)", (ip, tid, f"h{ip[-2:]}.example.net", lob))
    c.execute("INSERT INTO ports(ip, port, proto, service, state) VALUES ('198.51.100.10', 443, 'tcp', 'https', 'open')")
    vulns = [("198.51.100.10", 443, "CVE-2023-4966", "Citrix Bleed", "critical", 9.4, "open", 1),
             ("198.51.100.10", 443, "weak-tls", "Weak TLS ciphers", "low", None, "open", 0),
             ("198.51.100.11", 22, "CVE-2024-6387", "regreSSHion", "high", 8.1, "open", 0),
             ("198.51.100.11", 80, "fixed-one", "Old issue", "high", None, "fixed", 0),
             ("198.51.100.12", 80, "CVE-2021-41773", "Apache path traversal", "critical", 9.8, "open", 0)]
    for ip, port, vid, name, sev, cvss, st, kev in vulns:
        c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, kev, first_seen, last_seen) "
                  "VALUES (?,?,?,?,?,?,'nuclei',?,?,'2026-12-01','2026-12-17')", (ip, port, vid, name, sev, cvss, st, kev))
    yield
    for t in ("vulns", "ports", "hosts", "targets"):
        c.execute(f"DELETE FROM {t}")


@pytest.fixture()
def vm_pipeline(db, monkeypatch, tmp_path):
    from sqlalchemy.orm import sessionmaker

    from app.config import settings as app_settings
    from app.easm import vm_link
    import app.prioritization.pipeline as prio

    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: True)
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: [])
    monkeypatch.setattr(app_settings, "upload_dir", str(tmp_path))
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    monkeypatch.setattr(vm_link, "SESSION_FACTORY", lambda: factory())
    yield


def test_easm_findings_push_into_vulnerability_management(client, db, easm_seeded, vm_pipeline):
    from app.models.finding import NormalizedFinding
    from app.models.line_of_business import LineOfBusiness
    from app.models.scan_import import ScanImport

    retail, core = LineOfBusiness(name="Retail"), LineOfBusiness(name="Core")
    db.add_all([retail, core])
    db.flush()
    # .11 is in the console inventory under Core: the inventory wins over the seed's LOB
    db.add(HostAsset(lob="Core", host_ip="198.51.100.11", host_key="198.51.100.11"))
    db.commit()

    # off by default
    assert client.post("/api/easm/vm/push").status_code == 409
    prev = client.get("/api/easm/vm/preview").json()
    assert prev["findings"] == 2 and prev["unmatched"] == 1  # .12 has no LOB; the low and the fixed one are left out
    lobs = {x["lob"]: x for x in prev["lobs"]}
    assert lobs["Retail"]["findings"] == 1 and lobs["Core"]["findings"] == 1
    assert prev["via"]["inventory"] == 1

    r = client.put("/api/easm/vm/push", json={"enabled": True, "min_severity": "high", "default_lob": str(retail.id)})
    assert r.status_code == 200, r.text
    prev = client.get("/api/easm/vm/preview").json()
    assert prev["unmatched"] == 0 and prev["findings"] == 3

    r = client.post("/api/easm/vm/push")
    assert r.status_code == 200, r.text
    job = r.json()["job"]
    assert job["status"] == "complete", job
    assert job["result"]["findings"] == 3 and len(job["result"]["imports"]) == 2
    imports = db.query(ScanImport).filter(ScanImport.source == "easm").all()
    assert len(imports) == 2 and all(i.status == "complete" for i in imports), [(i.status, i.error_message) for i in imports]
    names = {f.vulnerability_name for f in db.query(NormalizedFinding).all()}
    assert any("Citrix Bleed" in (n or "") for n in names)
    assert client.get("/api/easm/vm/push").json()["config"]["last"]["findings"] == 3


def test_shared_easm_configuration_round_trips(client):
    r = client.put("/api/easm/config/queries", json={"value": [{"id": "q1", "name": "Open RDP"}]})
    assert r.status_code == 200, r.text
    got = client.get("/api/easm/config").json()["values"]["queries"]
    assert got["value"] == [{"id": "q1", "name": "Open RDP"}]
    assert client.put("/api/easm/config/nope", json={"value": 1}).status_code == 404
