"""Generates a large, realistic scan report for load testing (see docs/scalability.md).

    python scripts/gen_scale_fixture.py --findings 1000000 --hosts 20000 --out /tmp/scale
    python scripts/gen_scale_fixture.py --findings 1000000 --format csv --split-lobs --out /tmp/scale
    python scripts/gen_scale_fixture.py --findings 1000000 --variant rescan --out /tmp/scale

The estate is modelled the way a telecom operator's really is:

* hosts are spread over 5 lines of business (LOBs), each scanned by its own scanner;
* every LOB uses the SAME private address plan, so one IP is a different machine in each
  LOB (duplicate IPs across LOBs), and inside a LOB about a third of the IPs are shared by
  a KVM host and one of its VMs (same IP, different FQDN / MAC) - the reason assets are
  matched on LOB + device identity and never on IP alone;
* ~8,000 distinct plugins, most carrying CVEs (~8,000 distinct CVEs), popularity skewed
  (a few plugins sit on most hosts, most plugins on a handful), with informational results
  (scan information 19506, service detection, OS identification) mixed in at ~30 %;
* every host carries the Nessus Scan Information plugin (19506) and HOST_START/HOST_END,
  credentialed-scan and OS tags, like a real .nessus file.

Output is written incrementally (never held in memory), so a 1,000,000-finding file
(~1.2 GB of XML) takes a minute or two and a few tens of MB of RAM.

--variant rescan writes the same estate a week later with --fixed-pct of the open findings
gone (fixed) and --new-pct new ones, for measuring an incremental rescan; --variant same
writes the identical result as base two weeks after it (after a rescan, it is the third scan;
--days-later sets the offset).

Fixtures belong under /tmp (or any scratch directory), never in the repository.
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import sys
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape, quoteattr

LOBS = ["Core Network", "RAN", "IT Enterprise", "Billing BSS", "IMS Voice"]
LOB_SLUG = {"Core Network": "core", "RAN": "ran", "IT Enterprise": "it", "Billing BSS": "bss", "IMS Voice": "ims"}
FAMILIES = [
    "General", "Misc.", "Web Servers", "Windows", "Red Hat Local Security Checks", "Ubuntu Local Security Checks",
    "Service detection", "Firewalls", "CISCO", "Junos Local Security Checks", "Databases", "SNMP",
    "Settings", "Denial of Service", "Gain a shell remotely", "Huawei Local Security Checks",
]
PRODUCTS = [
    ("openbsd", "openssh", "8.{}p1"), ("apache", "http_server", "2.4.{}"), ("cisco", "ios_xe", "17.{}.1"),
    ("juniper", "junos", "21.{}R1"), ("oracle", "mysql", "8.0.{}"), ("openssl", "openssl", "1.1.1{}"),
    ("microsoft", "windows_server_2019", "10.0.{}"), ("huawei", "vrp", "8.{}"), ("nginx", "nginx", "1.2{}.0"),
    ("postgresql", "postgresql", "13.{}"), ("vmware", "esxi", "7.0.{}"), ("redhat", "enterprise_linux", "8.{}"),
]
OSES = ["Linux Kernel 4.18 on Red Hat Enterprise Linux 8", "Microsoft Windows Server 2019", "Cisco IOS XE 17.3",
        "Juniper Junos OS 21.2", "Ubuntu 20.04", "VMware ESXi 7.0", "Huawei VRP V800R012"]
INFO_PLUGINS = [  # (id, name, family) - present on (almost) every host, severity 0
    ("19506", "Nessus Scan Information", "Settings"),
    ("11219", "Nessus SYN scanner", "Port scanners"),
    ("22964", "Service Detection", "Service detection"),
    ("11936", "OS Identification", "General"),
    ("45590", "Common Platform Enumeration (CPE)", "General"),
    ("10287", "Traceroute Information", "General"),
    ("54615", "Device Type", "General"),
]
WORDS = ("remote host affected version vulnerability allows attacker execute arbitrary code denial service "
         "memory corruption buffer overflow authentication bypass privilege escalation information disclosure "
         "crafted request improper input validation component package update vendor advisory").split()


def _sentence(rng: random.Random, n: int) -> str:
    return " ".join(rng.choice(WORDS) for _ in range(n)).capitalize() + "."


class Estate:
    """Plugins and hosts, generated deterministically from the seed."""

    def __init__(self, findings: int, hosts: int, plugins: int, seed: int):
        rng = random.Random(seed)
        self.findings, self.n_hosts = findings, hosts
        # --- plugins ------------------------------------------------------------------
        self.plugins = []
        cve_pool = [f"CVE-{2014 + (i % 12)}-{10000 + i}" for i in range(plugins)]
        rng.shuffle(cve_pool)
        cve_cursor = 0
        for i in range(plugins):
            pid = str(100000 + i)
            r = rng.random()
            sev = 0 if r < 0.12 else 1 if r < 0.25 else 2 if r < 0.62 else 3 if r < 0.90 else 4
            vendor, product, ver = PRODUCTS[i % len(PRODUCTS)]
            cves: list[str] = []
            if sev > 0:
                for _ in range(rng.choice((1, 1, 1, 2, 3))):
                    cves.append(cve_pool[cve_cursor % len(cve_pool)])
                    cve_cursor += 1
            cvss3 = None if sev == 0 else round(min(10.0, {1: 2.0, 2: 4.3, 3: 7.0, 4: 9.0}[sev] + rng.random() * 1.0), 1)
            cvss2 = None if sev == 0 else round(min(10.0, (cvss3 or 5) - rng.random()), 1)
            version = ver.format(rng.randint(0, 9))
            self.plugins.append({
                "id": pid,
                "name": f"{product.replace('_', ' ').title()} < {version} Multiple Vulnerabilities ({pid})",
                "family": FAMILIES[i % len(FAMILIES)],
                "severity": sev,
                "cves": cves,
                "cvss3": cvss3,
                "cvss2": cvss2,
                "description": " ".join(_sentence(rng, 14) for _ in range(rng.randint(3, 6))),
                "solution": f"Upgrade {product} to version {version} or later. " + _sentence(rng, 8),
                "synopsis": _sentence(rng, 9),
                "cpe": f"cpe:/a:{vendor}:{product}:{version}" if rng.random() < 0.35 else None,
                "exploit": rng.random() < 0.18 if sev >= 2 else False,
                "port": rng.choice((22, 80, 443, 161, 3306, 5432, 8443, 830, 0)),
            })
        # Popularity: Zipf-like weights, so a few plugins are everywhere and most are rare.
        self.weights = [1.0 / (rank + 3) ** 0.9 for rank in range(plugins)]
        rng.shuffle(self.weights)
        self.cum = []
        total = 0.0
        for w in self.weights:
            total += w
            self.cum.append(total)
        # --- hosts --------------------------------------------------------------------
        per_lob = hosts // len(LOBS)
        # The address plan every LOB reuses: ~2/3 as many IPs as hosts, so about a third of
        # a LOB's IPs carry two machines (a KVM host and its VM).
        ip_pool = [f"10.{(i // 250) % 250}.{i % 250 + 1}.{(i * 7) % 250 + 1}" for i in range(int(per_lob * 0.67) + 1)]
        self.hosts = []
        for i in range(hosts):
            lob = LOBS[min(i // per_lob, len(LOBS) - 1)] if per_lob else LOBS[0]
            j = i % per_lob if per_lob else i
            ip = ip_pool[j % len(ip_pool)]
            vm = j >= len(ip_pool)  # the second machine on a shared IP
            slug = LOB_SLUG[lob]
            name = f"{'vm' if vm else 'node'}{j:05d}"
            self.hosts.append({
                "lob": lob,
                "ip": ip,
                "fqdn": f"{name}.{slug}.telco.example",
                "netbios": name.upper(),
                "mac": "02:%02x:%02x:%02x:%02x:%02x" % (LOBS.index(lob), (j >> 16) & 255, (j >> 8) & 255, j & 255, 1 if vm else 0),
                "uuid": f"{LOBS.index(lob):02d}{j:06d}-0000-4000-8000-{i:012d}",
                "os": OSES[(i * 31) % len(OSES)],
                "cred": (i % 10) != 0,
            })
        # Findings per host: varied (10..~150) but summing exactly to `findings`.
        weights = [rng.lognormvariate(0, 0.6) for _ in range(hosts)]
        scale = findings / sum(weights)
        counts = [max(len(INFO_PLUGINS) + 1, int(w * scale)) for w in weights]
        diff = findings - sum(counts)
        k = 0
        while diff != 0:
            idx = k % hosts
            if diff > 0:
                counts[idx] += 1
                diff -= 1
            elif counts[idx] > len(INFO_PLUGINS) + 1:
                counts[idx] -= 1
                diff += 1
            k += 1
        self.counts = counts
        self.seed = seed

    def host_items(self, h: int, variant: str, fixed_pct: float, new_pct: float) -> list[tuple[dict, int]]:
        """(plugin, port) pairs for host h. The base set is a function of (seed, h) only, so
        a rescan sees the same findings except the ones it deliberately changes."""
        import bisect

        rng = random.Random(self.seed * 1_000_003 + h)
        count = self.counts[h]
        items: list[tuple[dict, int]] = []
        info = [p for p in INFO_PLUGINS]
        for pid, name, family in info:
            items.append(({"id": pid, "name": name, "family": family, "severity": 0, "cves": [], "cvss3": None,
                           "cvss2": None, "description": f"{name} for this host.", "solution": "n/a",
                           "synopsis": name, "cpe": None, "exploit": False, "port": 0}, 0))
        chosen: set[int] = set()
        total = self.cum[-1]
        while len(items) < count:
            idx = bisect.bisect_left(self.cum, rng.random() * total)
            idx = min(idx, len(self.plugins) - 1)
            if idx in chosen:
                # The same check on a second port (SSL on 443 and 8443) is a separate finding.
                if rng.random() < 0.05:
                    items.append((self.plugins[idx], 8443))
                continue
            chosen.add(idx)
            items.append((self.plugins[idx], self.plugins[idx]["port"]))
        items = items[:count]
        if variant == "rescan":
            vr = random.Random(self.seed * 7_000_003 + h)
            kept = [it for it in items if it[0]["id"] in ("19506",) or it[0]["severity"] == 0 or vr.random() >= fixed_pct]
            n_new = sum(1 for _ in items if vr.random() < new_pct)
            extra = 0
            while extra < n_new:
                idx = vr.randrange(len(self.plugins))
                if idx in chosen:
                    continue
                chosen.add(idx)
                kept.append((self.plugins[idx], self.plugins[idx]["port"]))
                extra += 1
            items = kept
        return items


def _when(base: datetime, h: int) -> tuple[datetime, datetime]:
    start = base + timedelta(seconds=(h * 13) % 36000)
    return start, start + timedelta(seconds=120 + h % 900)


def write_nessus(estate: Estate, path: str, hosts: list[int], variant: str, fixed_pct: float, new_pct: float,
                 base: datetime) -> int:
    n = 0
    with open(path, "w", encoding="utf-8", buffering=1 << 20) as f:
        f.write('<?xml version="1.0" ?>\n<NessusClientData_v2>\n<Policy><policyName>Telco Full Audit</policyName>'
                "<Preferences><ServerPreferences><preference><name>scan_name</name><value>Scale test</value>"
                "</preference></ServerPreferences></Preferences></Policy>\n<Report name=\"Scale test\">\n")
        for h in hosts:
            host = estate.hosts[h]
            start, end = _when(base, h)
            f.write(f'<ReportHost name="{host["ip"]}"><HostProperties>\n')
            tags = (
                ("HOST_END", end.strftime("%a %b %d %H:%M:%S %Y")), ("HOST_END_TIMESTAMP", str(int(end.timestamp()))),
                ("operating-system", host["os"]), ("mac-address", host["mac"]), ("host-fqdn", host["fqdn"]),
                ("netbios-name", host["netbios"]), ("host-ip", host["ip"]),
                *((("host-uuid", host["uuid"]),) if h % 2 == 0 else ()),  # agent-scanned half
                ("Credentialed_Scan", "true" if host["cred"] else "false"),
                ("HOST_START", start.strftime("%a %b %d %H:%M:%S %Y")), ("HOST_START_TIMESTAMP", str(int(start.timestamp()))),
            )
            for name, value in tags:
                f.write(f'<tag name="{name}">{escape(value)}</tag>\n')
            f.write("</HostProperties>\n")
            for plugin, port in estate.host_items(h, variant, fixed_pct, new_pct):
                sev = plugin["severity"]
                risk = ("None", "Low", "Medium", "High", "Critical")[sev]
                f.write(
                    f'<ReportItem port="{port}" svc_name="general" protocol="tcp" severity="{sev}" '
                    f'pluginID="{plugin["id"]}" pluginName={quoteattr(plugin["name"])} pluginFamily={quoteattr(plugin["family"])}>\n'
                    f"<description>{escape(plugin['description'])}</description>\n"
                    f"<solution>{escape(plugin['solution'])}</solution>\n"
                    f"<synopsis>{escape(plugin['synopsis'])}</synopsis>\n"
                    f"<risk_factor>{risk}</risk_factor>\n"
                )
                if plugin["id"] == "19506":
                    output = (f"Nessus version : 10.6.1\nScan name : Scale test\nCredentialed checks : "
                              f"{'yes' if host['cred'] else 'no'}\nScan duration : {120 + h % 900} sec\n")
                elif plugin["cpe"]:
                    output = f"  Installed package : {plugin['cpe']}\n  Path : /usr/sbin\n"
                else:
                    output = f"  Remote banner on port {port} : {plugin['name'][:40]}\n"
                f.write(f"<plugin_output>{escape(output)}</plugin_output>\n")
                if plugin["cvss3"] is not None:
                    f.write(f"<cvss3_base_score>{plugin['cvss3']}</cvss3_base_score>\n")
                if plugin["cvss2"] is not None:
                    f.write(f"<cvss_base_score>{plugin['cvss2']}</cvss_base_score>\n")
                if plugin["exploit"]:
                    f.write("<exploit_available>true</exploit_available>\n")
                for cve in plugin["cves"]:
                    f.write(f"<cve>{cve}</cve>\n")
                f.write("</ReportItem>\n")
                n += 1
            f.write("</ReportHost>\n")
        f.write("</Report>\n</NessusClientData_v2>\n")
    return n


CSV_HEADERS = ["Plugin", "Plugin Name", "Family", "Severity", "IP Address", "Protocol", "Port", "Exploit?",
               "Repository", "MAC Address", "DNS Name", "NetBIOS Name", "Plugin Text", "Synopsis", "Description",
               "Solution", "Risk Factor", "CVSS V2 Base Score", "CVSS V3 Base Score", "CVE",
               "Vulnerability Priority Rating", "First Discovered", "Last Observed"]


def write_csv(estate: Estate, path: str, hosts: list[int], variant: str, fixed_pct: float, new_pct: float,
              base: datetime) -> int:
    n = 0
    sev_text = ("Info", "Low", "Medium", "High", "Critical")
    with open(path, "w", encoding="utf-8", newline="", buffering=1 << 20) as f:
        w = csv.writer(f)
        w.writerow(CSV_HEADERS)
        for h in hosts:
            host = estate.hosts[h]
            _start, end = _when(base, h)
            seen = end.strftime("%b %d, %Y %H:%M:%S UTC")
            for plugin, port in estate.host_items(h, variant, fixed_pct, new_pct):
                sev = plugin["severity"]
                if plugin["id"] == "19506":
                    output = f"Credentialed checks : {'yes' if host['cred'] else 'no'}"
                elif plugin["cpe"]:
                    output = f"Installed package : {plugin['cpe']}"
                else:
                    output = f"Remote banner on port {port}"
                w.writerow([
                    plugin["id"], plugin["name"], plugin["family"], sev_text[sev], host["ip"], "TCP", port,
                    "Yes" if plugin["exploit"] else "No", f"{host['lob']} repository", host["mac"], host["fqdn"],
                    host["netbios"], output, plugin["synopsis"], plugin["description"], plugin["solution"],
                    ("None", "Low", "Medium", "High", "Critical")[sev], plugin["cvss2"] or "", plugin["cvss3"] or "",
                    ",".join(plugin["cves"]), "" if sev < 2 else round((plugin["cvss3"] or 5) * 0.9, 1), seen, seen,
                ])
                n += 1
    return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--findings", type=int, default=1_000_000)
    ap.add_argument("--hosts", type=int, default=20_000)
    ap.add_argument("--plugins", type=int, default=8_000)
    ap.add_argument("--format", choices=("nessus", "csv"), default="nessus")
    ap.add_argument("--split-lobs", action="store_true", help="one file per LOB instead of one report")
    ap.add_argument("--variant", choices=("base", "rescan", "same"), default="base")
    ap.add_argument("--fixed-pct", type=float, default=0.05)
    ap.add_argument("--new-pct", type=float, default=0.01)
    ap.add_argument("--days-later", type=int, default=None, help="scan time offset of a variant (default 7 / 14)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="/tmp/scale")
    ap.add_argument("--name", default=None, help="file name stem (default derived from the options)")
    args = ap.parse_args(argv)

    out = os.path.abspath(args.out)
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if out == repo or out.startswith(repo + os.sep):
        print("Refusing to write fixtures inside the repository; use /tmp.", file=sys.stderr)
        return 2
    os.makedirs(out, exist_ok=True)
    estate = Estate(args.findings, args.hosts, args.plugins, args.seed)
    base = datetime(2026, 11, 2, 1, 0, tzinfo=timezone.utc)
    if args.variant != "base":
        base += timedelta(days=args.days_later if args.days_later is not None
                          else 7 if args.variant == "rescan" else 14)
    ext = ".nessus" if args.format == "nessus" else ".csv"
    writer = write_nessus if args.format == "nessus" else write_csv
    stem = args.name or f"scale_{args.findings}_{args.variant}"
    groups = (
        [(LOB_SLUG[lob], [i for i, h in enumerate(estate.hosts) if h["lob"] == lob]) for lob in LOBS]
        if args.split_lobs else [("all", list(range(len(estate.hosts))))]
    )
    total = 0
    for slug, hosts in groups:
        path = os.path.join(out, f"{stem}_{slug}{ext}" if args.split_lobs else f"{stem}{ext}")
        n = writer(estate, path, hosts, args.variant, args.fixed_pct, args.new_pct, base)
        total += n
        print(f"{path}: {n} findings, {len(hosts)} hosts, {os.path.getsize(path) / 1e6:.0f} MB")
    print(f"total {total} findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
