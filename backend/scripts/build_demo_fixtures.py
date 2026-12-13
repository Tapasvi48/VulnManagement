"""Regenerates scripts/fixtures/inventory_*.csv - the demo asset inventory, one file per LOB.

The files are committed; run this only to change the demo estate:

    /home/user/venv/bin/python scripts/build_demo_fixtures.py

Deliberate edge cases (the domain rules the platform must hold):
  * the same private IP in two LOBs belongs to two different machines (Core Network and Radio
    Access reuse 10.10.1.x; Enterprise IT and Billing & BSS reuse 172.16.20.x);
  * in Cloud Platform a VM shares its KVM host's management IP (kvm-host-01 / vnf-epdg-01);
  * a few inventory rows have never been scanned yet.
"""

import csv
from pathlib import Path

OUT = Path(__file__).parent / "fixtures"
COLUMNS = ["FQDN", "IP Address", "MAC Address", "Node Type", "OEM", "Owner", "Criticality",
           "Internet Facing", "EDR Agent", "Host Type", "Hypervisor", "Environment", "Site", "OS", "Profile"]

# (lob slug, domain) ; profile drives which vulnerabilities the demo scan reports.
LOBS = {
    "core": ("Core Network", "core.telecomsec.local"),
    "ran": ("Radio Access", "ran.telecomsec.local"),
    "it": ("Enterprise IT", "corp.telecomsec.local"),
    "cloud": ("Cloud Platform", "cloud.telecomsec.local"),
    "bss": ("Billing & BSS", "bss.telecomsec.local"),
}


def mac(lob_index: int, n: int) -> str:
    return f"00:50:56:{lob_index:02x}:{(n >> 8) & 0xff:02x}:{n & 0xff:02x}"


def build() -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {k: [] for k in LOBS}
    counters = {k: 0 for k in LOBS}

    def add(lob, name, ip, node_type, oem, owner, profile, *, exposed="No", edr="No", host_type="Bare metal",
            hypervisor="", env="Production", site="DC-North", os_name="", criticality=""):
        counters[lob] += 1
        idx = list(LOBS).index(lob) + 1
        out[lob].append({
            "FQDN": f"{name}.{LOBS[lob][1]}", "IP Address": ip, "MAC Address": mac(idx, counters[lob]),
            "Node Type": node_type, "OEM": oem, "Owner": owner, "Criticality": criticality,
            "Internet Facing": exposed, "EDR Agent": edr, "Host Type": host_type, "Hypervisor": hypervisor,
            "Environment": env, "Site": site, "OS": os_name, "Profile": profile,
        })

    # --- Core Network (30) -------------------------------------------------------------
    c = "core"
    for i in (1, 2):
        add(c, f"hss-0{i}", f"10.10.1.{10 + i}", "HSS", "Ericsson", "Core Ops", "linux java",
            os_name="SUSE Linux Enterprise 15", site=f"DC-{'North' if i == 1 else 'South'}")
    for i in (1, 2):
        add(c, f"mme-0{i}", f"10.10.1.{20 + i}", "MME", "Nokia", "Core Ops", "linux netelement")
    for i in (1, 2):
        add(c, f"amf-0{i}", f"10.10.2.{10 + i}", "AMF", "Nokia", "5G Core", "linux k8s", host_type="Container host")
    for i in (1, 2):
        add(c, f"smf-0{i}", f"10.10.2.{20 + i}", "SMF", "Nokia", "5G Core", "linux k8s", host_type="Container host")
    for i in (1, 2, 3):
        add(c, f"upf-0{i}", f"10.10.3.{10 + i}", "UPF", "Cisco", "Packet Core", "cisco netelement gtp")
    for i in (1, 2):
        add(c, f"dra-0{i}", f"10.10.4.{10 + i}", "DRA", "Oracle", "Signalling", "linux diameter")
    add(c, "stp-01", "10.10.4.21", "STP", "Oracle", "Signalling", "linux netelement")
    add(c, "sepp-01", "10.10.4.31", "SEPP", "Ericsson", "Signalling", "linux tls diameter", exposed="Yes")
    for i in (1, 2, 3):
        add(c, f"cscf-0{i}", f"10.10.5.{10 + i}", "CSCF", "Ericsson", "IMS", "linux java tls")
    add(c, "tas-01", "10.10.5.21", "TAS", "Ericsson", "IMS", "linux java")
    for i in (1, 2, 3):
        add(c, f"core-rtr-0{i}", f"10.10.0.{i}", "Core router", "Juniper", "IP Transport", "juniper netelement")
    add(c, "rr-01", "10.10.0.10", "Route reflector", "Cisco", "IP Transport", "cisco netelement netelement_rw")
    for i in (1, 2):
        add(c, f"core-fw-0{i}", f"10.10.0.{20 + i}", "Firewall", "Palo Alto", "Security Ops", "paloalto tls",
            exposed="Yes")
    for i in (1, 2):
        add(c, f"dns-0{i}", f"10.10.6.{10 + i}", "DNS", "ISC", "Core Ops", "linux", edr="Yes",
            os_name="Red Hat Enterprise Linux 8")
    for i in (1, 2):
        add(c, f"core-ems-0{i}", f"10.10.7.{10 + i}", "EMS", "Ericsson", "NOC", "linux java web", edr="Yes",
            os_name="Red Hat Enterprise Linux 7")
    add(c, "core-jump-01", "10.10.7.30", "Jump host", "Microsoft", "NOC", "windows", edr="Yes",
        os_name="Windows Server 2019")
    add(c, "hss-03", "10.10.1.13", "HSS", "Ericsson", "Core Ops", "linux java", os_name="SUSE Linux Enterprise 15",
        site="DC-West")  # in inventory, not scanned yet

    # --- Radio Access (30) - reuses 10.10.1.x from Core for its cell-site management --------
    r = "ran"
    vendors = ["Ericsson", "Nokia", "Huawei"]
    for i in range(1, 9):
        ip = f"10.10.1.{10 + i}" if i <= 3 else f"10.20.1.{10 + i}"  # 10.10.1.11-13 also exist in Core
        add(r, f"enb-{i:03d}", ip, "eNodeB", vendors[i % 3], "RAN Ops", "netelement tls",
            site=f"Cell-{100 + i}")
    for i in range(1, 7):
        add(r, f"gnb-{i:03d}", f"10.20.2.{10 + i}", "gNodeB", vendors[(i + 1) % 3], "RAN Ops", "netelement tls",
            site=f"Cell-{200 + i}")
    for i in (1, 2):
        add(r, f"segw-0{i}", f"10.20.0.{10 + i}", "Security gateway", "Nokia", "RAN Ops", "netelement tls",
            exposed="Yes")
    add(r, "rnc-01", "10.20.0.30", "RNC", "Ericsson", "RAN Ops", "netelement")
    for i in range(1, 5):
        add(r, f"csr-0{i}", f"10.20.3.{i}", "Cell-site router", "Cisco", "IP Transport", "cisco netelement")
    add(r, "ric-01", "10.20.4.10", "RIC", "Nokia", "RAN Automation", "linux k8s", host_type="Container host")
    for i in (1, 2):
        add(r, f"ran-ems-0{i}", f"10.20.5.{10 + i}", "EMS", vendors[i % 3], "NOC", "linux java web", edr="Yes",
            os_name="Red Hat Enterprise Linux 8")
    add(r, "ptp-gm-01", "10.20.6.10", "Timing", "Microchip", "IP Transport", "netelement")
    for i in (1, 2):
        add(r, f"mw-link-0{i}", f"10.20.7.{10 + i}", "Microwave", "Ericsson", "IP Transport", "netelement")
    for i in (1, 2, 3):
        add(r, f"agg-rtr-0{i}", f"10.20.8.{i}", "Aggregation router", "Juniper", "IP Transport",
            "juniper netelement")
    add(r, "gnb-007", "10.20.2.17", "gNodeB", "Ericsson", "RAN Ops", "netelement", site="Cell-207")  # not scanned

    # --- Enterprise IT (32) -----------------------------------------------------------------
    t = "it"
    for i in (1, 2):
        add(t, f"dc-0{i}", f"172.16.10.{10 + i}", "Active Directory", "Microsoft", "IT Infrastructure",
            "windows", edr="Yes", os_name="Windows Server 2016")
    add(t, "mail-01", "172.16.10.30", "Mail server", "Microsoft", "IT Infrastructure", "windows exchange",
        exposed="Yes", edr="Yes", os_name="Windows Server 2016")
    for i in (1, 2, 3):
        add(t, f"web-0{i}", f"172.16.20.{10 + i}", "Web server", "Apache", "Digital", "linux web tls",
            exposed="Yes", edr="Yes" if i != 3 else "No", os_name="Ubuntu 20.04")
    for i in (1, 2):
        add(t, f"db-0{i}", f"172.16.30.{10 + i}", "Database", "PostgreSQL", "Data Platform", "linux database",
            edr="Yes", os_name="Red Hat Enterprise Linux 8")
    for i in range(1, 13):
        add(t, f"ws-{i:03d}", f"172.16.100.{10 + i}", "Workstation", "Dell", "End User Computing",
            "windows" + (" windows_old" if i in (4, 9) else ""), edr="Yes" if i not in (4, 9) else "No",
            host_type="Endpoint", os_name="Windows 10" if i not in (4, 9) else "Windows 7",
            criticality="Low" if i > 10 else "")
    for i in (1, 2):
        add(t, f"fs-0{i}", f"172.16.40.{10 + i}", "Server", "Microsoft", "IT Infrastructure", "windows",
            edr="Yes", os_name="Windows Server 2012 R2")
    add(t, "it-jump-01", "172.16.50.10", "Jump host", "Microsoft", "IT Infrastructure", "windows windows_old",
        edr="Yes", os_name="Windows Server 2008 R2")
    add(t, "siem-01", "172.16.50.20", "SIEM", "Splunk", "Security Ops", "linux web", edr="Yes",
        os_name="Red Hat Enterprise Linux 8")
    add(t, "backup-01", "172.16.50.30", "Backup server", "Veeam", "IT Infrastructure", "windows", edr="Yes",
        os_name="Windows Server 2019")
    for i in (1, 2):
        add(t, f"vpn-0{i}", f"172.16.0.{10 + i}", "Firewall", "Fortinet", "Security Ops", "fortinet tls",
            exposed="Yes")
    add(t, "it-ws-spare", "172.16.100.99", "Workstation", "Dell", "End User Computing", "windows",
        host_type="Endpoint", os_name="Windows 11")  # not scanned
    add(t, "printer-01", "172.16.110.10", "Printer", "HP", "End User Computing", "netelement tls",
        host_type="Endpoint")
    add(t, "it-ws-013", "172.16.100.23", "Workstation", "Dell", "End User Computing", "windows", edr="Yes",
        host_type="Endpoint", os_name="Windows 11")

    # --- Cloud Platform (30) - vnf-epdg-01 runs on kvm-host-01 and shares its IP -------------
    k = "cloud"
    for i in range(1, 5):
        add(k, f"kvm-host-0{i}", f"10.40.0.{10 + i}", "NFVI", "Red Hat", "Cloud Ops", "linux bmc", edr="Yes",
            host_type="KVM host", os_name="Red Hat Enterprise Linux 9")
    add(k, "vnf-epdg-01", "10.40.0.11", "ePDG", "Nokia", "Packet Core", "linux java tls gtp",
        host_type="Virtual machine", hypervisor="kvm-host-01.cloud.telecomsec.local", exposed="Yes",
        os_name="Red Hat Enterprise Linux 8")
    for i in (2, 3):
        add(k, f"vnf-pcrf-0{i}", f"10.40.1.{10 + i}", "PCRF", "Oracle", "Policy & Charging", "linux java",
            host_type="Virtual machine", hypervisor=f"kvm-host-0{i}.cloud.telecomsec.local",
            os_name="Oracle Linux 8")
    for i in range(1, 7):
        add(k, f"k8s-node-0{i}", f"10.40.2.{10 + i}", "Kubernetes", "Red Hat", "Cloud Ops", "linux k8s cache",
            edr="Yes" if i <= 4 else "No", host_type="Virtual machine",
            hypervisor=f"kvm-host-0{(i % 4) + 1}.cloud.telecomsec.local", os_name="Red Hat CoreOS 4.14")
    add(k, "nfvo-01", "10.40.3.10", "NFVO", "Ericsson", "Cloud Ops", "linux java web", edr="Yes",
        host_type="Virtual machine", hypervisor="kvm-host-04.cloud.telecomsec.local", os_name="Ubuntu 22.04")
    add(k, "vcenter-01", "10.40.3.20", "VIM", "VMware", "Cloud Ops", "vcenter linux", host_type="Virtual machine",
        hypervisor="kvm-host-02.cloud.telecomsec.local", os_name="VMware Photon OS 3")
    for i in (1, 2):
        add(k, f"ceph-0{i}", f"10.40.4.{10 + i}", "Storage", "Red Hat", "Cloud Ops", "linux", edr="Yes",
            os_name="Red Hat Enterprise Linux 9")
    for i in (1, 2):
        add(k, f"lb-0{i}", f"10.40.5.{10 + i}", "Load balancer", "F5", "Cloud Ops", "f5 tls", exposed="Yes")
    add(k, "adc-01", "10.40.5.20", "Load balancer", "Citrix", "Cloud Ops", "adc tls", exposed="Yes")
    for i in range(1, 5):
        add(k, f"bmc-kvm-0{i}", f"10.40.9.{10 + i}", "BMC", "HPE", "Cloud Ops", "bmc netelement",
            host_type="Bare metal")
    add(k, "redis-01", "10.40.6.10", "Cache", "Redis", "Cloud Ops", "linux cache", host_type="Virtual machine",
        hypervisor="kvm-host-03.cloud.telecomsec.local", os_name="Debian 10")
    add(k, "k8s-node-07", "10.40.2.17", "Kubernetes", "Red Hat", "Cloud Ops", "linux k8s", edr="Yes",
        host_type="Virtual machine", hypervisor="kvm-host-01.cloud.telecomsec.local")  # not scanned

    # --- Billing & BSS (28) - reuses 172.16.20.x from Enterprise IT ------------------------
    b = "bss"
    for i in (1, 2):
        add(b, f"ocs-0{i}", f"172.16.20.{10 + i}", "OCS", "Ericsson", "Charging", "linux java",
            os_name="Red Hat Enterprise Linux 7")  # 172.16.20.11/12 are web servers in Enterprise IT
    for i in (1, 2):
        add(b, f"pcrf-0{i}", f"172.16.21.{10 + i}", "PCRF", "Oracle", "Policy & Charging", "linux java diameter",
            os_name="Oracle Linux 7")
    for i in (1, 2, 3):
        add(b, f"billing-app-0{i}", f"172.16.22.{10 + i}", "Billing", "Oracle", "Billing", "linux weblogic java",
            edr="Yes", os_name="Oracle Linux 8")
    add(b, "mediation-01", "172.16.22.30", "Mediation", "Amdocs", "Billing", "linux java", edr="Yes",
        os_name="Red Hat Enterprise Linux 8")
    for i in (1, 2, 3):
        add(b, f"crm-0{i}", f"172.16.23.{10 + i}", "CRM", "Salesforce", "Customer Care", "linux web java tls",
            exposed="Yes" if i == 1 else "No", edr="Yes", os_name="Ubuntu 20.04")
    for i in (1, 2, 3):
        add(b, f"bss-db-0{i}", f"172.16.24.{10 + i}", "Database", "PostgreSQL", "Data Platform",
            "linux database", edr="Yes" if i != 3 else "No", os_name="Red Hat Enterprise Linux 8")
    for i in (1, 2):
        add(b, f"selfcare-0{i}", f"172.16.25.{10 + i}", "Self-care portal", "In-house", "Digital",
            "linux web java tls", exposed="Yes", edr="Yes", os_name="Ubuntu 22.04")
    add(b, "provisioning-01", "172.16.26.10", "Provisioning", "Ericsson", "Charging", "linux java",
        os_name="SUSE Linux Enterprise 12")
    for i in (1, 2):
        add(b, f"esb-0{i}", f"172.16.27.{10 + i}", "Server", "Red Hat", "Integration", "linux java", edr="Yes",
            os_name="Red Hat Enterprise Linux 8")
    for i in (1, 2):
        add(b, f"bss-fw-0{i}", f"172.16.28.{i}", "Firewall", "Fortinet", "Security Ops", "fortinet tls")
    add(b, "bss-jump-01", "172.16.29.10", "Jump host", "Microsoft", "Billing", "windows", edr="Yes",
        os_name="Windows Server 2019")
    for i in (1, 2):
        add(b, f"usage-etl-0{i}", f"172.16.30.{20 + i}", "Server", "In-house", "Billing", "linux", edr="Yes",
            os_name="Red Hat Enterprise Linux 9")
    add(b, "ocs-03", "172.16.20.13", "OCS", "Ericsson", "Charging", "linux java")  # same IP as web-03 in IT
    add(b, "crm-04", "172.16.23.14", "CRM", "Salesforce", "Customer Care", "linux web")  # not scanned
    return out


def main() -> None:
    OUT.mkdir(exist_ok=True)
    total = 0
    for lob, rows in build().items():
        path = OUT / f"inventory_{lob}.csv"
        with path.open("w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        total += len(rows)
        print(f"{path.name}: {len(rows)} hosts")
    print(f"total {total}")


if __name__ == "__main__":
    main()
