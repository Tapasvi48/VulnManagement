/**
 * Vendor advisories (Vulnerabilities → Advisories). Live mode reads GET /api/advisories (CSAF
 * providers, OSV.dev, GitHub, MSRC and PSIRT RSS feeds synced by the backend); demo mode shows the
 * seed below, matched to the demo estate by CVE.
 */
import { createSlice } from "./store";
import { daysAgo } from "./rng";

export type AdvisorySource = "csaf" | "osv" | "ghsa" | "msrc" | "rss" | "crowdstrike";
export const ADVISORY_SOURCE_LABEL: Record<AdvisorySource, string> = {
  csaf: "CSAF", osv: "OSV.dev", ghsa: "GitHub", msrc: "Microsoft MSRC", rss: "PSIRT feed", crowdstrike: "CrowdStrike",
};
export type AdvisorySeverity = "critical" | "high" | "medium" | "low";
export interface AdvisoryProduct { product: string; affected: string[]; fixed: string[] }
export interface Advisory {
  id: string;
  liveId?: string;
  source: AdvisorySource;
  sourceId: string;
  vendor: string;
  title: string;
  severity: AdvisorySeverity;
  cvss?: number;
  published: string;
  url?: string;
  cves: string[];
  products: AdvisoryProduct[];
  summary?: string;
  fix?: string;
  workaround?: string;
  exploited: boolean;
  /** Live mode: the backend's match counts. Demo: computed from the demo estate. */
  matchedVulns?: number;
  matchedAssets?: number;
}

type Seed = [source: AdvisorySource, sourceId: string, vendor: string, title: string, severity: AdvisorySeverity, cvss: number, days: number,
  cves: string[], product: string, affected: string, fixed: string, exploited: boolean, fix: string, workaround?: string, url?: string];

const SEED: Seed[] = [
  ["csaf", "cisco-sa-iosxe-webui-privesc-j22SaA4z", "Cisco", "Cisco IOS XE Software Web UI Privilege Escalation", "critical", 10.0, 420, ["CVE-2023-20198", "CVE-2023-20273"], "IOS XE", "17.9.1–17.9.4", "17.9.4a", true, "Upgrade to 17.9.4a, 17.6.6a, 17.3.8a or later.", "Disable the HTTP Server feature (no ip http server).", "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z"],
  ["csaf", "cisco-sa-nxos-cmd-injection-xD9OhyOP", "Cisco", "Cisco NX-OS Software CLI Command Injection", "medium", 6.0, 160, ["CVE-2024-20399"], "NX-OS", "9.3, 10.2, 10.3", "10.4(3)", true, "Upgrade NX-OS to a fixed release.", "Restrict CLI access to trusted administrators."],
  ["csaf", "cisco-sa-asaftd-websrvs-dos-X8gNucD2", "Cisco", "Cisco ASA and FTD Web Services Denial of Service", "high", 8.6, 240, ["CVE-2024-20353"], "Adaptive Security Appliance", "9.16–9.20", "9.20.2.10", true, "Upgrade ASA / FTD to a fixed release."],
  ["csaf", "cisco-sa-ise-unauth-rce-ZAd2GnJ6", "Cisco", "Cisco ISE Unauthenticated Remote Code Execution", "critical", 10.0, 40, ["CVE-2025-20281", "CVE-2025-20282"], "Identity Services Engine", "3.3, 3.4", "3.4 Patch 2", false, "Apply ISE 3.3 Patch 6 or 3.4 Patch 2."],
  ["csaf", "cisco-sa-http2-reset-d8Kf32vZ", "Cisco", "HTTP/2 Rapid Reset Attack Affecting Cisco Products", "high", 7.5, 400, ["CVE-2023-44487"], "Multiple products", "see advisory", "see advisory", true, "Apply the fixed release listed per product."],
  ["rss", "EPSIRT-2024-0612", "Ericsson", "Ericsson Packet Core Gateway: OpenSSH regreSSHion", "high", 8.1, 150, ["CVE-2024-6387"], "Packet Core Gateway", "1.28–1.31", "1.31.2", false, "Install EPG 1.31.2 or the OpenSSH 9.8p1 hotfix.", "Set LoginGraceTime 0 on the management interface."],
  ["rss", "EPSIRT-2024-0907", "Ericsson", "Ericsson Network Manager: Apache Tomcat partial PUT", "critical", 9.8, 70, ["CVE-2025-24813"], "Ericsson Network Manager", "23.4, 24.1", "24.2", false, "Upgrade ENM to 24.2."],
  ["rss", "EPSIRT-2023-1102", "Ericsson", "Ericsson Cloud Core: HTTP/2 rapid reset", "high", 7.5, 380, ["CVE-2023-44487"], "Cloud Core Data-Storage Manager", "1.9–1.12", "1.13", false, "Upgrade CCDM to 1.13; rate limit RST_STREAM."],
  ["rss", "EPSIRT-2024-0318", "Ericsson", "Ericsson Packet Core Controller: xz-utils backdoor not exploitable", "low", 3.1, 260, ["CVE-2024-3094"], "Packet Core Controller", "none", "n/a", false, "No action: liblzma 5.6.x was never shipped."],
  ["csaf", "NSA-2024-0042", "Nokia", "Nokia NetAct: Log4j2 JNDI remote code execution", "critical", 10.0, 210, ["CVE-2021-44228"], "NetAct", "22", "22 FP2209", true, "Install NetAct 22 FP2209 or the Log4j 2.17.1 correction."],
  ["csaf", "NSA-2024-0117", "Nokia", "Nokia SR OS: OpenSSL infinite loop in BN_mod_sqrt", "high", 7.5, 330, ["CVE-2022-0778"], "SR OS", "22.2–22.10", "23.3.R1", false, "Upgrade SR OS to 23.3.R1."],
  ["csaf", "NSA-2025-0009", "Nokia", "Nokia AirScale BTS: Linux kernel nf_tables privilege escalation", "high", 7.8, 55, ["CVE-2024-1086"], "AirScale BTS", "SBTS23R2", "SBTS24R1", false, "Install SBTS24R1."],
  ["csaf", "NSA-2025-0021", "Nokia", "Nokia Cloud Mobile Gateway: PHP-CGI argument injection", "critical", 9.8, 18, ["CVE-2024-4577"], "Cloud Mobile Gateway", "24.3", "24.7", true, "Upgrade CMG to 24.7 (PHP 8.3.8)."],
  ["rss", "JSA75729", "Juniper", "Junos OS: J-Web PHP external variable modification chain", "critical", 9.8, 470, ["CVE-2023-36844", "CVE-2023-36845", "CVE-2023-36846", "CVE-2023-36847"], "Junos OS", "20.4–23.2", "23.2R1-S1", true, "Upgrade Junos OS to a fixed release.", "Disable J-Web or restrict it to trusted hosts.", "https://supportportal.juniper.net/JSA72300"],
  ["rss", "JSA83126", "Juniper", "Session Smart Router: API authentication bypass", "critical", 10.0, 165, ["CVE-2024-2973"], "Session Smart Router", "5.6–6.2", "6.2.5-sts", false, "Upgrade SSR to 5.6.15, 6.1.9-lts or 6.2.5-sts."],
  ["rss", "JSA88100", "Juniper", "Junos OS Evolved: OpenSSH regreSSHion", "high", 8.1, 140, ["CVE-2024-6387"], "Junos OS Evolved", "22.4–24.2", "24.2R2", false, "Upgrade to a fixed release.", "Restrict SSH to trusted networks."],
  ["rss", "FG-IR-24-015", "Fortinet", "FortiOS out-of-bound write in sslvpnd", "critical", 9.8, 300, ["CVE-2024-21762"], "FortiOS", "6.0–7.4.2", "7.4.3", true, "Upgrade FortiOS to 7.4.3 or later.", "Disable SSL VPN.", "https://www.fortiguard.com/psirt/FG-IR-24-015"],
  ["rss", "FG-IR-24-423", "Fortinet", "FortiManager missing authentication in fgfmsd (FortiJump)", "critical", 9.8, 50, ["CVE-2024-47575"], "FortiManager", "6.2–7.6.0", "7.4.5", true, "Upgrade FortiManager to 7.4.5 or 7.6.1.", "Block unknown devices from registering (set fgfm-deny-unknown enable)."],
  ["rss", "FG-IR-23-097", "Fortinet", "FortiOS heap buffer overflow in sslvpn pre-authentication", "critical", 9.8, 520, ["CVE-2023-27997"], "FortiOS", "6.0–7.2.4", "7.2.5", true, "Upgrade FortiOS to a fixed release."],
  ["csaf", "RHSA-2024:4312", "Red Hat", "Important: openssh security update", "high", 8.1, 160, ["CVE-2024-6387"], "Red Hat Enterprise Linux 9", "openssh < 8.7p1-38.el9_4.1", "8.7p1-38.el9_4.1", false, "Update openssh.", undefined, "https://access.redhat.com/errata/RHSA-2024:4312"],
  ["csaf", "RHSA-2024:1530", "Red Hat", "Important: kernel security update (nf_tables)", "high", 7.8, 250, ["CVE-2024-1086"], "Red Hat Enterprise Linux 9", "kernel < 5.14.0-362.24.1", "5.14.0-362.24.1.el9_3", true, "Update the kernel and reboot."],
  ["csaf", "RHSA-2023:0946", "Red Hat", "Important: openssl security update", "high", 7.4, 600, ["CVE-2023-0286"], "Red Hat Enterprise Linux 9", "openssl < 3.0.7-6", "3.0.7-6.el9_1", false, "Update openssl."],
  ["csaf", "RHSA-2024:2066", "Red Hat", "Important: httpd security update", "critical", 9.1, 120, ["CVE-2024-38475"], "Red Hat Enterprise Linux 8", "httpd < 2.4.37-65", "2.4.37-65.module+el8.10", true, "Update httpd."],
  ["osv", "GHSA-3qgc-jrrr-25jv", "Packagist", "PHP-CGI OS command injection on Windows", "critical", 9.8, 190, ["CVE-2024-4577"], "php/php-src", ">=8.3.0 <8.3.8", "8.3.8", true, "Upgrade PHP to 8.3.8 / 8.2.20 / 8.1.29."],
  ["osv", "GHSA-9pqp-7h25-4f32", "Packagist", "PHP-CGI parameter injection bypass (CVE-2024-4577 regression)", "critical", 9.4, 60, ["CVE-2024-8926"], "php/php-src", ">=8.3.0 <8.3.12", "8.3.12", false, "Upgrade PHP to 8.3.12 / 8.2.24 / 8.1.30."],
  ["osv", "GHSA-94p6-54jq-9mwp", "Packagist", "PHP-CGI force-redirect configuration bypass", "high", 7.5, 60, ["CVE-2024-8927"], "php/php-src", ">=8.3.0 <8.3.12", "8.3.12", false, "Upgrade PHP to 8.3.12."],
  ["osv", "GHSA-5hqh-c84r-qjcv", "Packagist", "PHP filter bypass in FILTER_SANITIZE (demo)", "medium", 5.3, 8, ["CVE-2024-11236"], "php/php-src", ">=8.3.0 <8.3.14", "8.3.14", false, "Upgrade PHP to 8.3.14."],
  ["osv", "PYSEC-2023-74", "PyPI", "CPython urllib.parse blocklist bypass", "high", 7.5, 560, ["CVE-2023-24329"], "cpython", "<3.11.4", "3.11.4", false, "Upgrade Python to 3.11.4."],
  ["ghsa", "GHSA-36p3-wjmg-h94x", "Maven", "Remote code execution in Spring Framework (Spring4Shell)", "critical", 9.8, 900, ["CVE-2022-22965"], "org.springframework:spring-beans", "<5.3.18", "5.3.18", true, "Upgrade Spring Framework to 5.3.18 / 5.2.20.", undefined, "https://github.com/advisories/GHSA-36p3-wjmg-h94x"],
  ["ghsa", "GHSA-jfh8-c2jp-5v3q", "Maven", "Remote code injection in Log4j", "critical", 10.0, 1100, ["CVE-2021-44228"], "org.apache.logging.log4j:log4j-core", ">=2.0-beta9 <2.15.0", "2.15.0", true, "Upgrade log4j-core to 2.17.1.", undefined, "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"],
  ["ghsa", "GHSA-599f-7c49-w659", "Maven", "Arbitrary code execution in Apache Commons Text", "critical", 9.8, 780, ["CVE-2022-42889"], "org.apache.commons:commons-text", ">=1.5 <1.10.0", "1.10.0", false, "Upgrade commons-text to 1.10.0.", undefined, "https://github.com/advisories/GHSA-599f-7c49-w659"],
  ["ghsa", "GHSA-2j39-qcjm-428w", "Maven", "Apache Struts file upload path traversal", "critical", 9.8, 360, ["CVE-2023-50164"], "org.apache.struts:struts2-core", "<6.3.0.2", "6.3.0.2", true, "Upgrade Struts to 6.3.0.2."],
  ["ghsa", "GHSA-v778-237x-gjrc", "Go", "golang.org/x/crypto misuse of ServerConfig.PublicKeyCallback", "critical", 9.1, 100, ["CVE-2024-45337"], "golang.org/x/crypto", "<0.31.0", "0.31.0", false, "Upgrade golang.org/x/crypto to 0.31.0."],
  ["msrc", "CVE-2024-38063", "Microsoft", "Windows TCP/IP Remote Code Execution Vulnerability", "critical", 9.8, 125, ["CVE-2024-38063"], "Windows Server 2022", "all", "KB5041160", false, "Install KB5041160.", "Disable IPv6 where it is not used.", "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38063"],
  ["msrc", "CVE-2024-43451", "Microsoft", "NTLM Hash Disclosure Spoofing Vulnerability", "medium", 6.5, 30, ["CVE-2024-43451"], "Windows 11", "all", "KB5046617", true, "Install the November 2024 cumulative update."],
  ["msrc", "CVE-2025-21298", "Microsoft", "Windows OLE Remote Code Execution Vulnerability", "critical", 9.8, 20, ["CVE-2025-21298"], "Windows Server 2022", "all", "KB5049983", false, "Install KB5049983.", "Read email in plain text."],
  ["msrc", "CVE-2024-30088", "Microsoft", "Windows Kernel Elevation of Privilege Vulnerability", "high", 7.0, 180, ["CVE-2024-30088"], "Windows 10", "all", "KB5039211", true, "Install the June 2024 cumulative update."],
  ["msrc", "CVE-2024-49113", "Microsoft", "Windows LDAP Denial of Service Vulnerability", "high", 7.5, 25, ["CVE-2024-49113"], "Windows Server 2019", "all", "KB5048661", false, "Install the December 2024 cumulative update."],
  ["msrc", "CVE-2024-43461", "Microsoft", "Windows MSHTML Platform Spoofing Vulnerability", "high", 8.8, 95, ["CVE-2024-43461"], "Windows Server 2016", "all", "KB5043051", true, "Install the September 2024 cumulative update."],
  ["rss", "PAN-SA-2024-0015", "Palo Alto Networks", "PAN-OS: OS command injection in GlobalProtect", "critical", 10.0, 230, ["CVE-2024-3400"], "PAN-OS", "10.2, 11.0, 11.1", "11.1.2-h3", true, "Upgrade to a fixed hotfix release.", undefined, "https://security.paloaltonetworks.com/CVE-2024-3400"],
  // Published this week (demo "New this week" inbox): one matched by CVE to a case, two only by product.
  ["osv", "GHSA-7xq2-php-fpm-status", "Packagist", "PHP-FPM status page heap buffer overflow", "high", 8.1, 2, ["CVE-2026-10211"], "PHP", ">=8.3.0 <8.3.29", "8.3.29", false, "Upgrade PHP to 8.3.29 / 8.4.16.", "Disable pm.status_path on internet-facing pools."],
  ["csaf", "cisco-sa-iosxe-snmp-dos-Kq7tW2", "Cisco", "Cisco IOS XE Software SNMP Denial of Service", "high", 7.7, 4, ["CVE-2026-20119"], "IOS XE", "17.9–17.15", "17.15.3", false, "Upgrade IOS XE to 17.15.3 or later.", "Restrict SNMP to the management VRF with an ACL."],
  ["rss", "EPSIRT-2026-1207", "Ericsson", "Ericsson RAN OSS images: OpenSSH regreSSHion correction package", "high", 8.1, 3, ["CVE-2024-6387"], "RAN OSS", "23.Q4–24.Q3", "24.Q4", false, "Install the 24.Q4 correction package."],
  ["rss", "JSA96011", "Juniper", "Junos OS: rpd crash on malformed BGP update", "high", 7.5, 1, ["CVE-2026-21905"], "Junos OS", "22.4–24.4", "24.4R2", true, "Upgrade Junos OS to 24.4R2.", "Enable BGP error tolerance."],
  ["rss", "F5-K23605346", "F5", "BIG-IP iControl REST authentication bypass", "critical", 9.8, 950, ["CVE-2022-1388"], "BIG-IP", "13.1–16.1", "17.0.0", true, "Upgrade BIG-IP; restrict iControl REST to the management network."],
];

export function seedAdvisories(): Advisory[] {
  return SEED.map((s, i) => ({
    id: `adv-${i + 1}`, source: s[0], sourceId: s[1], vendor: s[2], title: s[3], severity: s[4], cvss: s[5], published: daysAgo(s[6]),
    cves: s[7], products: [{ product: s[8], affected: s[9] ? [s[9]] : [], fixed: s[10] ? [s[10]] : [] }], exploited: s[11], fix: s[12],
    workaround: s[13], url: s[14],
    summary: s[11] ? `${s[2]} is aware of exploitation of this vulnerability in the wild.` : undefined,
  }));
}

/** Live mode reads the backend (Vulnerabilities → Advisories); the demo seed never shows there. */
export const advisoriesSlice = createSlice<Advisory[]>("advisories", seedAdvisories, { persist: false, live: () => [] });
