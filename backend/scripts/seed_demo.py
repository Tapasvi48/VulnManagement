"""Demo data for TelecomSec: an operator estate with findings, scores, tickets and exceptions.

Run against a migrated database (safe to run again - every step checks what is already there):

    cd backend
    export DATABASE_URL=postgresql+psycopg://vuln:vuln@127.0.0.1:5432/vuln_platform
    /home/user/venv/bin/python -m alembic upgrade head
    DEMO_ADMIN_PASSWORD='...' /home/user/venv/bin/python scripts/seed_demo.py

What it creates
  * the first admin, admin@telecomsec.local - password from DEMO_ADMIN_PASSWORD, or a random
    one printed once (only when the account is created). Three more accounts for the role
    demos: analyst (LOB scope Core Network + Radio Access), viewer, and an OEM portal user
    for Ericsson; they get DEMO_USER_PASSWORD, or the admin password.
  * LOBs Core Network, Radio Access, Enterprise IT, Cloud Platform, Billing & BSS (the four
    placeholder LOBs a fresh migration creates are deactivated while they hold no data).
  * 144 assets from scripts/fixtures/inventory_*.csv, imported through the real inventory
    path (upload -> column mapping -> match): node types, OEMs, owners, internet exposure,
    EDR agent, host type / hypervisor. IPs are reused across LOBs, and a VM shares its KVM
    host's IP - each stays its own asset.
  * Two scans per LOB built from scripts/fixtures/vuln_catalog.csv - a baseline ~95 days ago
    and a current one 3 days ago - ingested through the real scan pipeline (.nessus; the
    current Billing & BSS scan is a Tenable CSV export). Fixed findings auto-close, ageing and
    SLA breaches are real.
  * Offline threat intel for the catalog's CVEs (scripts/fixtures/demo_intel.csv): EPSS,
    CISA KEV, exploit sources and a few CrowdStrike ExPRT ratings, so scoring needs no
    network. Run the API with PUBLIC_INTEL_OFFLINE=1 to keep it that way.
  * An SOP rule, compensating controls, exceptions (one per-vulnerability, one CVE-wide),
    contacts and tickets (one assigned to the Ericsson OEM portal).
  * A few vendor advisories (Cisco, Red Hat, GitHub, OSV, MSRC, Fortinet) linked to the estate,
    and one manual remediation case watching a PHP CVE no scan has found yet.

Nothing here calls Jira, ServiceNow, CrowdStrike or Teams.
"""

import csv
import hashlib
import io
import os
import secrets
import string
import sys
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from sqlalchemy import func  # noqa: E402

from app import auth  # noqa: E402
from app.config import settings  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402

import app.models  # noqa: E402,F401 - registers every mapper

from app.models.contact import Contact  # noqa: E402
from app.models.host_asset import HostAsset  # noqa: E402
from app.models.inventory_import import InventoryImport  # noqa: E402
from app.models.line_of_business import LineOfBusiness  # noqa: E402
from app.models.risk_context import CompensatingControl, RiskException  # noqa: E402
from app.models.scan_import import ScanImport  # noqa: E402
from app.models.sop_rule import SopRule  # noqa: E402
from app.models.template import VulnFieldDefinition  # noqa: E402
from app.models.threat_intel import CrowdStrikeCve, EpssCache, ExploitRef, KevEntry  # noqa: E402
from app.models.ticket import Ticket  # noqa: E402
from app.models.user import User  # noqa: E402
from app.models.vulnerability_group import VulnerabilityGroup  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ADMIN_EMAIL = "admin@telecomsec.local"
LOBS = [
    ("core", "Core Network", "EPC / 5GC, IMS, signalling and the IP core."),
    ("ran", "Radio Access", "eNodeB / gNodeB, security gateways, cell-site transport."),
    ("it", "Enterprise IT", "Corporate IT: directory, mail, endpoints, web."),
    ("cloud", "Cloud Platform", "NFVI / Kubernetes hosting the virtual network functions."),
    ("bss", "Billing & BSS", "Charging, billing, CRM and self-care."),
]
MIGRATION_PLACEHOLDER_LOBS = ("Corporate IT", "Manufacturing / OT", "Retail", "Cloud / Infrastructure")
NOT_SCANNED = {"hss-03", "gnb-007", "it-ws-spare", "k8s-node-07", "crm-04"}
POLICY = "Telecom Credentialed Audit"
SCAN_DAYS_AGO = {"baseline": 95, "current": 3}


def log(msg: str) -> None:
    print(msg, flush=True)


def _h(*parts) -> int:
    return int(hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:8], 16) % 100


def _strong_password() -> str:
    alphabet = string.ascii_letters + string.digits
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(16))
        if auth.password_problem(pw) is None:
            return pw


# --- fixtures -------------------------------------------------------------------------------

def read_csv(name: str) -> list[dict]:
    with (FIXTURES / name).open(newline="") as fh:
        return list(csv.DictReader(fh))


def catalog() -> list[dict]:
    rows = read_csv("vuln_catalog.csv")
    for r in rows:
        r["cve_list"] = [c for c in (r["cves"] or "").split(";") if c]
        r["tags"] = set(r["applies"].split())
    return rows


def inventory(slug: str) -> list[dict]:
    return read_csv(f"inventory_{slug}.csv")


def findings_for(host: dict, vulns: list[dict], phase: str) -> list[dict]:
    """Deterministic: which catalog entries the scan reports on this host in this phase.
    The current scan drops ~25% of the baseline (fixed) and adds a few new ones."""
    tags = set(host["Profile"].split())
    name = host["FQDN"]
    applicable = [v for v in vulns if v["tags"] & tags or "any" in v["tags"]]
    baseline = [v for v in applicable if _h(name, v["plugin_id"], "b") < 40 or "any" in v["tags"]]
    if phase == "baseline":
        return baseline
    kept = [v for v in baseline if _h(name, v["plugin_id"], "fix") >= 25]
    new = [v for v in applicable if v not in baseline and _h(name, v["plugin_id"], "new") < 30]
    return kept + new


def nessus_xml(slug: str, hosts: list[dict], vulns: list[dict], phase: str, when: datetime) -> str:
    out = io.StringIO()
    out.write('<?xml version="1.0" ?>\n<NessusClientData_v2>\n')
    out.write(f"<Policy><policyName>{POLICY}</policyName></Policy>\n")
    out.write(f'<Report name="{escape(slug)} {phase}">\n')
    for i, host in enumerate(hosts):
        start = when + timedelta(minutes=2 * i)
        out.write(f'<ReportHost name="{escape(host["IP Address"])}"><HostProperties>\n')
        tags = {
            "host-ip": host["IP Address"], "host-fqdn": host["FQDN"], "mac-address": host["MAC Address"],
            "operating-system": host["OS"] or "", "Credentialed_Scan": "true",
            "HOST_START_TIMESTAMP": str(int(start.timestamp())),
            "HOST_END_TIMESTAMP": str(int((start + timedelta(minutes=9)).timestamp())),
        }
        for k, v in tags.items():
            if v:
                out.write(f'<tag name="{k}">{escape(v)}</tag>\n')
        out.write("</HostProperties>\n")
        for v in findings_for(host, vulns, phase):
            out.write(
                f'<ReportItem port="{v["port"]}" svc_name="{escape(v["svc"])}" protocol="{v["protocol"]}" '
                f'severity="{v["severity"]}" pluginID="{v["plugin_id"]}" pluginName="{escape(v["name"])}" '
                f'pluginFamily="{escape(v["family"])}">\n'
            )
            if v["cvss3"]:
                out.write(f"<cvss3_base_score>{v['cvss3']}</cvss3_base_score>\n")
            for cve in v["cve_list"]:
                out.write(f"<cve>{cve}</cve>\n")
            out.write(f"<description>{escape(v['name'])} was detected on the remote host.</description>\n")
            out.write(f"<solution>{escape(v['solution'])}</solution>\n")
            out.write(f"<plugin_output>Detected on {escape(host['FQDN'])} ({escape(v['svc'])}/{v['port']}).</plugin_output>\n")
            out.write("</ReportItem>\n")
        out.write("</ReportHost>\n")
    out.write("</Report>\n</NessusClientData_v2>\n")
    return out.getvalue()


def tenable_csv(hosts: list[dict], vulns: list[dict], phase: str) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Plugin ID", "CVE", "CVSS v3.0 Base Score", "Risk", "Host", "DNS Name", "MAC Address", "Protocol",
                "Port", "Name", "Description", "Solution", "Plugin Output", "Severity"])
    risk = {"0": "None", "1": "Low", "2": "Medium", "3": "High", "4": "Critical"}
    for host in hosts:
        for v in findings_for(host, vulns, phase):
            cves = v["cve_list"] or [""]
            for cve in cves:  # a Tenable export repeats the row per CVE
                w.writerow([v["plugin_id"], cve, v["cvss3"], risk[v["severity"]], host["IP Address"], host["FQDN"],
                            host["MAC Address"], v["protocol"], v["port"], v["name"],
                            f"{v['name']} was detected on the remote host.", v["solution"],
                            f"Detected on {host['FQDN']}.", v["severity"]])
    return out.getvalue()


# --- steps ----------------------------------------------------------------------------------

def ensure_users(db) -> None:
    admin = db.query(User).filter(User.email == ADMIN_EMAIL).first()
    password = os.environ.get("DEMO_ADMIN_PASSWORD") or ""
    if admin is None:
        if password and auth.password_problem(password):
            sys.exit(f"DEMO_ADMIN_PASSWORD rejected: {auth.password_problem(password)}")
        generated = not password
        password = password or _strong_password()
        db.add(User(email=ADMIN_EMAIL, name="Demo Admin", role="admin", password_hash=auth.hash_password(password)))
        db.commit()
        log(f"Created admin {ADMIN_EMAIL}" + (f" with generated password: {password}" if generated else ""))
    else:
        log(f"Admin {ADMIN_EMAIL} exists - left unchanged")
    others = [
        ("analyst@telecomsec.local", "Core Analyst", "analyst", None, ["Core Network", "Radio Access"]),
        ("viewer@telecomsec.local", "Audit Viewer", "viewer", None, []),
        ("partner@ericsson.example", "Ericsson PSIRT", "oem", "Ericsson", []),
    ]
    user_password = os.environ.get("DEMO_USER_PASSWORD") or (password if admin is None else "")
    for email, name, role, org, scope in others:
        if db.query(User.id).filter(User.email == email).first():
            continue
        db.add(User(email=email, name=name, role=role, organization=org, lob_scope=scope,
                    password_hash=auth.hash_password(user_password) if user_password else None))
        log(f"Created {role} {email}" + ("" if user_password else " (no password - set one in Users)"))
    db.commit()


def ensure_lobs(db) -> dict[str, LineOfBusiness]:
    out = {}
    for order, (slug, name, desc) in enumerate(LOBS):
        lob = db.query(LineOfBusiness).filter(LineOfBusiness.name == name).first()
        if lob is None:
            lob = LineOfBusiness(name=name, description=desc, sort_order=order, is_active=True)
            db.add(lob)
            db.commit()
            log(f"Created LOB {name}")
        out[slug] = lob
    for name in MIGRATION_PLACEHOLDER_LOBS:
        lob = db.query(LineOfBusiness).filter(LineOfBusiness.name == name).first()
        if lob is None or not lob.is_active:
            continue
        in_use = db.query(ScanImport.id).filter(ScanImport.lob_id == lob.id).first() or \
            db.query(HostAsset.id).filter(HostAsset.lob == name).first()
        if not in_use:
            lob.is_active = False
            log(f"Deactivated empty placeholder LOB {name}")
    db.commit()
    return out


def ensure_template_fields(db) -> None:
    from app.models.template import SOURCE_INVENTORY

    wanted = [("host_type", "Host Type"), ("hypervisor", "Hypervisor"), ("environment", "Environment"),
              ("site", "Site")]
    top = db.query(func.max(VulnFieldDefinition.sort_order)).scalar() or 0
    for i, (key, label) in enumerate(wanted, start=1):
        if db.query(VulnFieldDefinition.id).filter(VulnFieldDefinition.field_key == key).first():
            continue
        db.add(VulnFieldDefinition(field_key=key, label=label, field_type="text", options=[], is_required=False,
                                   is_system=False, source=SOURCE_INVENTORY, sort_order=top + i))
    db.commit()


def ensure_intel(db) -> None:
    """Fresh-dated cache rows, so scoring reads them instead of calling the feeds."""
    now = datetime.now(timezone.utc)
    rows = read_csv("demo_intel.csv")
    for r in rows:
        cve = r["cve"]
        epss = db.get(EpssCache, cve) or EpssCache(cve_id=cve)
        epss.score, epss.percentile, epss.fetched_at = float(r["epss"]), float(r["percentile"]), now
        db.merge(epss)
        if r["kev"] == "yes" and db.get(KevEntry, cve) is None:
            db.add(KevEntry(cve_id=cve, added_at=now))
        sources = [s for s in r["exploit_sources"].split(";") if s]
        if sources:
            ref = db.get(ExploitRef, cve) or ExploitRef(cve_id=cve)
            ref.exploit_sources = sources
            ref.exploit_links = {s: [] for s in sources}
            ref.in_vulncheck_kev = r["kev"] == "yes"
            ref.refreshed_at = now
            db.merge(ref)
        if r["exprt_rating"]:
            cs = db.get(CrowdStrikeCve, cve) or CrowdStrikeCve(cve_id=cve)
            cs.exprt_rating = r["exprt_rating"]
            cs.exploit_status = int(r["cs_exploit_status"] or 0)
            cs.is_cisa_kev = r["kev"] == "yes"
            cs.actors = []
            cs.source = "demo"
            db.merge(cs)
    # The KEV "last refreshed" marker is the newest added_at - keep it fresh on every run.
    db.query(KevEntry).filter(KevEntry.cve_id.in_([r["cve"] for r in rows])).update(
        {KevEntry.added_at: now}, synchronize_session=False)
    db.commit()
    from app.prioritization import telecom_intel

    telecom_intel.ensure_seeded(db)
    log(f"Threat intel cached for {len(rows)} CVEs (offline)")


def _upload_dir() -> Path:
    upload_dir = Path(settings.upload_dir)
    try:
        upload_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        upload_dir = BACKEND / ".demo_uploads"
        upload_dir.mkdir(parents=True, exist_ok=True)
    return upload_dir


def ingest_scans(db, lobs: dict, factory=SessionLocal, upload_dir: Path | None = None) -> None:
    from app.ingestion.pipeline import run_ingestion

    vulns = catalog()
    upload_dir = upload_dir or _upload_dir()
    now = datetime.now(timezone.utc)
    for phase in ("baseline", "current"):
        for slug, lob in lobs.items():
            ref = f"demo:{slug}:{phase}"
            existing = db.query(ScanImport).filter(ScanImport.external_ref == ref).first()
            if existing is not None and existing.status == "complete":
                continue
            if existing is not None:  # an earlier run died mid-way: redo it
                from app.api.routes.scans import delete_scan_data

                delete_scan_data(db, existing)
            hosts = [h for h in inventory(slug) if h["FQDN"].split(".")[0] not in NOT_SCANNED]
            when = now - timedelta(days=SCAN_DAYS_AGO[phase])
            as_csv = slug == "bss" and phase == "current"
            scan_id = uuid.uuid4()
            suffix = ".csv" if as_csv else ".nessus"
            path = upload_dir / f"{scan_id}{suffix}"
            path.write_text(tenable_csv(hosts, vulns, phase) if as_csv else nessus_xml(slug, hosts, vulns, phase, when))
            db.add(ScanImport(
                id=scan_id, lob_id=lob.id, filename=f"{slug}-{phase}-{when:%Y%m%d}{suffix}",
                file_format="tenable_csv" if as_csv else "nessus_xml", storage_path=str(path), status="pending",
                scan_timestamp=when, external_ref=ref, policy_name=POLICY,
            ))
            db.commit()
            run_ingestion(scan_id, str(path), factory)
            db.expire_all()
            scan = db.get(ScanImport, scan_id)
            log(f"Scan {scan.filename}: {scan.status}, {scan.finding_count} findings on {scan.host_count} hosts"
                + (f" - {scan.error_message}" if scan.status == "failed" else ""))


def import_inventory(db, lobs: dict, factory=SessionLocal, upload_dir: Path | None = None) -> None:
    from app.ingestion.inventory_matcher import run_inventory_match
    from app.ingestion.inventory_parser import parse_inventory

    mapping = {
        "host_id_column": "FQDN", "host_id_field": "fqdn",
        "field_map": {
            "node_type": "Node Type", "owner": "Owner", "criticality": "Criticality",
            "internet_exposed": "Internet Facing", "edr_installed": "EDR Agent",
            "hardware_make_oem": "OEM", "host_type": "Host Type", "hypervisor": "Hypervisor",
            "environment": "Environment", "site": "Site",
        },
    }
    upload_dir = upload_dir or _upload_dir()
    for slug, lob in lobs.items():
        filename = f"inventory_{slug}.csv"
        existing = db.query(InventoryImport).filter(
            InventoryImport.lob_id == lob.id, InventoryImport.filename == filename).first()
        if existing is not None and existing.status == "complete":
            continue
        contents = (FIXTURES / filename).read_bytes()
        columns, rows = parse_inventory(contents, "csv")
        if existing is None:
            inv_id = uuid.uuid4()
            path = upload_dir / f"inventory_{inv_id}.csv"
            path.write_bytes(contents)
            existing = InventoryImport(id=inv_id, lob_id=lob.id, filename=filename, file_format="csv",
                                       storage_path=str(path), status="awaiting_mapping",
                                       detected_columns=columns, row_count=len(rows))
            db.add(existing)
        existing.column_mapping = mapping
        existing.status = "matching"
        db.commit()
        run_inventory_match(existing.id, factory)
        db.expire_all()
        inv = db.get(InventoryImport, existing.id)
        log(f"Inventory {filename}: {inv.status}, {inv.matched_count} matched to scans, "
            f"{inv.unmatched_count} not scanned yet" + (f" - {inv.error_message}" if inv.error_message else ""))


def rescore_all(db) -> None:
    from app.prioritization.pipeline import prioritize_dedup_keys

    keys = {k for (k,) in db.query(VulnerabilityGroup.dedup_key).distinct().all()}
    prioritize_dedup_keys(db, keys)
    log(f"Scored {len(keys)} unique vulnerabilities")


def ensure_context(db) -> None:
    from app.remediation.exceptions import refresh_exception_flags

    if not db.query(SopRule.id).filter(SopRule.name == "Demo: Telnet on network elements").first():
        db.add(SopRule(name="Demo: Telnet on network elements", match_type="vulnerability_name_contains",
                       match_value="Unencrypted Telnet Server", priority_bucket="high", priority=50,
                       rationale="House policy: cleartext admin on a network element is a High.", is_active=True))
    controls = [
        ("Signalling firewall in front of Diameter / GTP", 30,
         {"node_types": ["DRA", "UPF", "PCRF"], "name_contains": "Exposed"}),
        ("RAN management VRF - no route from corporate IT", 20, {"lobs": ["Radio Access"]}),
    ]
    for name, pct, scope in controls:
        if not db.query(CompensatingControl.id).filter(CompensatingControl.name == name).first():
            db.add(CompensatingControl(name=name, reduction_pct=pct, scope=scope, is_active=True,
                                       review_by=date.today() + timedelta(days=180),
                                       description="Seeded by scripts/seed_demo.py"))
    db.commit()

    now = datetime.now(timezone.utc)
    if not db.query(RiskException.id).filter(RiskException.reference == "SOD-2026-0142").first():
        db.add(RiskException(
            reference="SOD-2026-0142", title="Legacy jQuery on the corporate web tier", status="approved",
            reason="Front-end rebuild scheduled for Q2; WAF rule blocks the XSS payloads.",
            approver="CISO Office", requested_by="Digital", approved_at=now - timedelta(days=20),
            expires_at=now + timedelta(days=90), scope={"cves": ["CVE-2020-11022"], "lobs": ["Enterprise IT"]},
            source="manual"))
    if not db.query(RiskException.id).filter(RiskException.reference == "SOD-2026-0157").first():
        target = (db.query(VulnerabilityGroup)
                  .filter(VulnerabilityGroup.lob == "Radio Access",
                          VulnerabilityGroup.vulnerability_name.ilike("%TLS Version 1.0%")).first())
        if target is not None:
            db.add(RiskException(
                reference="SOD-2026-0157", title="TLS 1.0 on legacy eNodeB O&M", status="approved",
                reason="Vendor (Ericsson) has no TLS 1.2 build for this hardware; nodes are swapped in 2027.",
                approver="Head of RAN", requested_by="RAN Ops", approved_at=now - timedelta(days=5),
                expires_at=now + timedelta(days=180), scope={"group_keys": [target.group_key]}, source="manual"))
    db.commit()
    refresh_exception_flags(db)

    for name, email, team in [("Core Ops on-call", "core-ops@telecomsec.local", "Core Ops"),
                              ("RAN Ops", "ran-ops@telecomsec.local", "RAN Ops"),
                              ("Ericsson PSIRT", "psirt@ericsson.example", "Ericsson")]:
        if not db.query(Contact.id).filter(Contact.email == email).first():
            try:
                db.add(Contact(name=name, email=email))
                db.commit()
            except Exception:  # noqa: BLE001 - contacts are optional demo garnish
                db.rollback()
    log("SOP rule, compensating controls, exceptions and contacts in place")


def ensure_tickets(db) -> None:
    from app.remediation import ticketing

    seeded = db.query(Ticket).filter(Ticket.notes.ilike("%seed_demo%")).all()
    if seeded:
        # Databases seeded before tickets had an organization: share the Ericsson one again.
        for t in seeded:
            if t.assignee == "Ericsson" and not t.organization:
                t.organization = "Ericsson"
        db.commit()
        return
    plans = [
        ("Core Network", "Patch Cisco IOS XE web UI on the packet core", "Packet Core", "%IOS XE%", None),
        ("Core Network", "Upgrade Log4j on HSS / CSCF application servers", "Ericsson", "%Log4j%", "Ericsson"),
        ("Cloud Platform", "Patch F5 BIG-IP iControl REST", "Cloud Ops", "%BIG-IP%", None),
        ("Enterprise IT", "Remove SMBv1 / apply MS17-010 on servers", "IT Infrastructure", "%MS17-010%", None),
    ]
    for lob, title, assignee, pattern, organization in plans:
        groups = (db.query(VulnerabilityGroup)
                  .filter(VulnerabilityGroup.lob == lob, VulnerabilityGroup.vulnerability_name.ilike(pattern),
                          VulnerabilityGroup.solution_status != "resolved").all())
        if not groups:
            continue
        ticket = ticketing.create(db, [g.id for g in groups], title, assignee,
                                  date.today() + timedelta(days=14), "Raised by seed_demo.py", None,
                                  organization=organization)
        db.commit()
        log(f"Ticket {ticket.ref}: {title} ({len(groups)} vulnerabilities, {assignee})")


def ensure_advisories(db) -> None:
    """A few vendor advisories as the advisory sync would store them (no network), linked to
    the estate, and one manual case watching a PHP CVE no scan has found yet."""
    from app.advisories import store
    from app.models.advisory import Advisory
    from app.models.remediation_case import RemediationCase
    from app.remediation import cases

    now = datetime.now(timezone.utc)
    if db.query(Advisory).filter(Advisory.feed == "seed_demo").count() == 0:
        R = store.AdvisoryRecord
        records = [
            R(source="csaf", source_id="cisco-sa-iosxe-webui-privesc-j22SaA4z", feed="seed_demo", vendor="Cisco",
              title="Cisco IOS XE Software Web UI Privilege Escalation Vulnerability", raw={"seed": 1},
              summary="Cisco is aware of active exploitation of a previously unknown vulnerability in the web UI feature.",
              severity_text="Critical", cvss=10.0, published=now - timedelta(days=40), updated=now - timedelta(days=12),
              url="https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z",
              cves=["CVE-2023-20198", "CVE-2023-20273"],
              products=[{"vendor": "Cisco", "product": "IOS XE Software", "affected": ["17.9.3"], "fixed": ["17.9.4a"]}],
              fix="Upgrade to 17.9.4a, 17.6.6a, 17.3.8a or later.", workaround="Disable the HTTP Server feature (no ip http server).",
              exploited=True),
            R(source="csaf", source_id="RHSA-2024:4312", feed="seed_demo", vendor="Red Hat",
              title="Important: openssh security update", raw={"seed": 2}, severity_text="Important", cvss=8.1,
              published=now - timedelta(days=30), updated=now - timedelta(days=30),
              url="https://access.redhat.com/errata/RHSA-2024:4312", cves=["CVE-2024-6387"],
              products=[{"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 9", "affected": ["<8.7p1-38.el9_4.1"],
                         "fixed": ["openssh-8.7p1-38.el9_4.1"]}],
              fix="Update openssh to 8.7p1-38.el9_4.1."),
            R(source="ghsa", source_id="GHSA-jfh8-c2jp-5v3q", feed="seed_demo", vendor="Maven",
              title="Remote code injection in Log4j", raw={"seed": 3}, severity_text="Critical", cvss=10.0,
              published=now - timedelta(days=60), updated=now - timedelta(days=20),
              url="https://github.com/advisories/GHSA-jfh8-c2jp-5v3q", cves=["CVE-2021-44228"],
              products=[{"vendor": "Maven", "product": "org.apache.logging.log4j:log4j-core",
                         "affected": [">=2.0-beta9 <2.15.0"], "fixed": ["2.15.0"]}],
              fix="org.apache.logging.log4j:log4j-core 2.15.0", exploited=True),
            R(source="osv", source_id="DEMO-PHP-2026-0001", feed="seed_demo", vendor="Packagist",
              title="PHP CGI argument injection (demo record)", raw={"seed": 4}, severity_text="Critical", cvss=9.8,
              published=now - timedelta(days=5), updated=now - timedelta(days=2),
              url=None, cves=["CVE-2026-41207"],
              products=[{"vendor": "Packagist", "product": "php/php-src", "affected": [">=8.3.0 <8.3.15"], "fixed": ["8.3.15"],
                         "estate_key": "php:php"}],
              extra_keys=["php:php"], fix="php/php-src 8.3.15"),
            R(source="msrc", source_id="CVE-2017-0144", feed="seed_demo", vendor="Microsoft",
              title="Windows SMB Remote Code Execution Vulnerability", raw={"seed": 5}, severity_text="Critical",
              cvss=8.1, published=now - timedelta(days=90), updated=now - timedelta(days=90),
              url="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2017-0144", cves=["CVE-2017-0144"],
              products=[{"vendor": "Microsoft", "product": "Windows Server 2016", "affected": [], "fixed": []}],
              fix="Install KB4013429", exploited=True),
            R(source="rss", source_id="FG-IR-24-015", feed="seed_demo", vendor="Fortinet",
              title="FortiOS out-of-bound write in sslvpnd", raw={"seed": 6}, severity_text="Critical", cvss=9.6,
              published=now - timedelta(days=9), updated=now - timedelta(days=9),
              url="https://www.fortiguard.com/psirt/FG-IR-24-015", cves=["CVE-2024-21762"],
              summary="This is potentially being exploited in the wild.", exploited=True),
        ]
        res = store.upsert(db, records)
        links = store.link(db, res.changed)
        db.commit()
        log(f"Advisories: {len(res.created)} seeded, linked by CVE {links['cve']}, by product {links['product']}")
    if db.query(RemediationCase).filter(RemediationCase.description.ilike("%seed_demo%")).count() == 0:
        case = cases.create(db, title="PHP 8.3 CGI argument injection - watch the estate", description="Raised by seed_demo.py",
                            cve_ids=["CVE-2026-41207"], vendor="The PHP Group", product="PHP", lob="Billing & BSS",
                            priority="high", owner="BSS Platform", due_date=date.today() + timedelta(days=21))
        log(f"Case {case.ref}: {case.title} (watching {len(case.watch_cves)} CVE)")


def summary(db) -> None:
    from app.vulnerability_groups import listing
    from app.settings_store import get_scoring_config

    q = db.query(VulnerabilityGroup)
    counts = listing.tab_counts(q, get_scoring_config(db)["options"]["prioritize_threshold"])
    log("")
    log(f"Assets: {db.query(HostAsset).count()}  Vulnerabilities: {counts['ranked']}  "
        f"Prioritized: {counts['prioritized']}  KEV/exploited: {counts['kev']}  "
        f"Excepted: {counts['excepted']}  Tickets: {db.query(Ticket).count()}")
    top = (q.filter(VulnerabilityGroup.risk_score.isnot(None))
           .order_by(VulnerabilityGroup.risk_score.desc()).limit(5).all())
    for g in top:
        log(f"  {g.risk_score:5.1f} {g.priority_bucket:<8} {g.lob:<15} {g.node_type:<14} {g.vulnerability_name[:60]}")
    return counts


def seed(db, factory=SessionLocal, upload_dir: Path | None = None, only: tuple[str, ...] | None = None) -> dict:
    """The whole seed against `db`. `factory` opens the sessions ingestion and inventory
    matching use (tests pass one bound to their transaction); `only` limits the scanned and
    inventoried LOBs by slug (core, ran, it, cloud, bss) - all five LOBs are still created."""
    ensure_users(db)
    lobs = ensure_lobs(db)
    ensure_template_fields(db)
    ensure_intel(db)
    data_lobs = {k: v for k, v in lobs.items() if only is None or k in only}
    ingest_scans(db, data_lobs, factory, upload_dir)
    import_inventory(db, data_lobs, factory, upload_dir)
    ensure_context(db)
    rescore_all(db)
    ensure_tickets(db)
    ensure_advisories(db)
    return summary(db)


def main() -> None:
    # Never reach out while seeding: scoring reads the cached intel seeded above, and the
    # public-intel guard turns any feed call into an immediate, logged failure.
    os.environ.setdefault("PUBLIC_INTEL_OFFLINE", "1")
    from app import net_guard

    net_guard.install()
    db = SessionLocal()
    try:
        seed(db)
    finally:
        db.close()


if __name__ == "__main__":
    main()
