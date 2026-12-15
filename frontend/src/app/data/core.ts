/**
 * Core domain: vulnerabilities, raw findings, assets, remediation cases, tickets, ownership,
 * risk configuration and users. Seeded deterministically; edits persist in the browser.
 */
import { createSlice, isLiveMode, uid } from "./store";
import { mulberry32, pick, int, chance, sample, daysAgo, daysFromNow, DAY, NOW } from "./rng";
import { useSyncExternalStore } from "react";
import {
  adjustmentWeight, assetCritPinsSlice, buildCritIndex, critAdjustmentsSlice, noteCritBaseline, nodeTypePolicySlice, nodeTypesSlice,
  resolveCriticality, slaOverridesSlice, slaSlice, CRIT_SOURCE_LABEL, type CritResolution,
} from "./governance";

/* ============================== types ============================== */
export type Severity = "Critical" | "High" | "Medium" | "Low";
export type Source = "CrowdStrike" | "Qualys" | "SentinelOne" | "Tenable.io" | "Wiz" | "Tenable.sc";
export const SOURCES: Source[] = ["CrowdStrike", "Qualys", "SentinelOne", "Tenable.io", "Wiz", "Tenable.sc"];
export type VulnStatus = "open" | "in_progress" | "resolved";
export type VulnResolution = "patched" | "risk_accepted" | "not_exploitable" | "false_positive" | "mitigated";
export type SolutionStatus = "solution_available" | "solution_not_available" | "resolved";

export interface Vulnerability {
  id: string;            // "uv-0001"
  cve: string;           // CVE id, or a scanner plugin id when there is no CVE
  title: string;
  description: string;
  vendor: string;
  product: string;
  cvss: number;          // base score 0-10
  impact: number;        // CVSS impact subscore 0-6
  epss: number;          // 0-1 probability
  kev: boolean;          // CISA KEV listed
  exploitMaturity: "Weaponized" | "PoC" | "Unproven";
  cwe: string;
  severity: Severity;
  sources: Source[];
  assetIds: string[];
  findingsCount: number;
  firstSeen: string;
  lastSeen: string;
  status: VulnStatus;
  resolution?: VulnResolution;
  solutionStatus: SolutionStatus;
  fix: string;           // remediation guidance
  caseId?: string;
  ticketIds: string[];
  assignee?: string;
  lob: string;
  tags: string[];
  /** Live mode only: the backend's own score (0–100), bucket and factor breakdown for this unified vulnerability. */
  live?: LiveVulnInfo;
}

/** What the backend says about a unified vulnerability (VulnerabilityGroup) beyond the console's fields. */
export interface LiveVulnInfo {
  /** Deterministic weighted score 0–100, null until the first prioritization run. */
  score: number | null;
  bucket: string | null;
  source: string;
  rationale: string | null;
  nodeType: string;
  owner: string | null;
  hostCount: number;
  solutionStatus: string;
  breakdown: Record<string, unknown>;
  exploitSources: string[];
  groupKey: string;
  cves: string[];
  /** Every distinct inventory value the vulnerability's hosts carry, by template field (domain_name, msp, oem, node_name, custom fields...). */
  fieldValues?: Record<string, string[]>;
  /** Host ids are loaded from the detail endpoint; false until then. */
  hostsLoaded: boolean;
  /** The analyst's own tags (the backend keeps system tags such as KEV apart); undefined on older backends. */
  userTags?: string[];
  /** An approved, unexpired exception covers it (from the remediation deadlines register). */
  exception?: { ref: string; expiresAt: string | null; approver: string | null } | null;
}

export interface Finding {
  id: string;
  vulnId: string;
  assetId: string;
  source: Source;
  pluginId: string;
  port?: number;
  detectedAt: string;
  state: "open" | "fixed";
}

export type AssetClass = "UnifiedDevice" | "UnifiedIdentity" | "UnifiedVulnerability" | "SBOM";
export interface Asset {
  id: string;
  displayName: string;
  class: "UnifiedDevice" | "UnifiedIdentity";
  type: string;              // "unified_entity" in the table, plus kind
  kind: string;              // server, workstation, container, network-element, user, service_account, ...
  sources: Source[] | string[];
  os?: string;
  osVersion?: string;
  hostname?: string;
  /** DNS name (FQDN) when it differs from the hostname (live mode). */
  domainName?: string;
  ip?: string;
  mac?: string;
  deviceId?: string;
  encrypted: "Encrypted" | "Not encrypted" | "Unknown";
  protected: "Protected" | "Unprotected";
  managed: "Managed" | "Unmanaged";
  public: boolean;           // internet exposed
  criticality: 1 | 2 | 3 | 4 | 5;
  lob: string;
  ou: string;                // org unit id
  owner?: string;
  region: string;
  environment: "prod" | "uat" | "dev";
  nodeType?: string;
  oem?: string;
  /** The MSP / partner that maintains the node (inventory field support_org); undefined = OEM rule or internal. */
  supportOrg?: string;
  /** EDR agent on the device (CrowdStrike Falcon, SentinelOne, Defender). Identities leave it undefined. */
  edrInstalled?: boolean;
  edrProduct?: string;
  /** CrowdStrike sensor record for this asset (live mode). */
  edrDetails?: { status?: string; sensor_state?: string; last_seen?: string | null; sensor_version?: string; reduced_functionality?: boolean; prevention_policy?: string; agent_id?: string; synced_at?: string; machine_domain?: string; site_name?: string; ou?: string[] | string; manufacturer?: string; model?: string; kernel_version?: string; provision_status?: string; filesystem_containment?: string; host_groups?: number; os_version?: string; platform_name?: string; hostname?: string; external_ip?: string; local_ip?: string };
  /** How the device runs: a VM and the KVM host under it can share one management IP. */
  hostType?: "Virtual machine" | "KVM host" | "Bare metal" | "Container host" | "Cloud instance" | "Endpoint";
  hypervisorId?: string;     // asset id of the KVM host for a VM
  /** Key the platform unifies on: LOB + stable device id (agent id, serial, cloud instance id). Never the IP,
   *  because telco LOBs reuse private ranges and a VM can share its host's management IP. */
  identityKey?: string;
  lastSeen: string;
  tags: string[];
  /** Inventory columns outside the seven template fields, under the file's own headers (live). */
  inventoryAttributes?: Record<string, string>;
  /** The inventory file that last described the asset, and when it was uploaded (live). */
  inventorySource?: { filename: string; uploadedAt: string | null };
  /** Node name from the inventory (template field). */
  nodeName?: string;
  /** In an inventory upload of its line of business (live; undefined when unknown). */
  inInventory?: boolean;
  /** A vulnerability on it is past the product's security end of life (Tenable). */
  endOfLife?: boolean;
  // identity fields
  email?: string;
  mfa?: boolean;
  privileged?: boolean;
  nhi?: boolean;
  nhiType?: string;
  aiPlatform?: string;
}

export type CasePriority = "Critical" | "High" | "Medium" | "Low";
export type CaseStatus = "open" | "awaiting_verification" | "resolved";
export type ClosureReason = "patched" | "compensating_control" | "accepted_risk" | "false_positive";
export interface RemediationCase {
  id: string;              // "CASE-1001"
  title: string;           // "Patch Spring Framework (Spring4Shell)"
  product: string;
  vulnIds: string[];
  assetIds: string[];
  priority: CasePriority;
  riskReduction: number;   // 0-100 points of portfolio risk removed if closed
  status: CaseStatus;
  closureReason?: ClosureReason;
  ou: string;
  owner?: string;
  createdAt: string;
  dueDate: string;
  steps: string[];
  /** How the case came to be: created by hand, or from a vendor advisory. A case holds many tickets
   *  (one per responsible party: OEM / MSP, or internal); they link back with Ticket.caseId. */
  origin?: CaseOrigin;
  /** CVE ids the case watches: a later scan that finds one on the case's product / LOB links it. */
  watchCves?: string[];
  lob?: string;
  vendor?: string;
  description?: string;
  advisoryIds?: string[];
  /** Backend id (live mode); `id` is the backend's CASE-0001 ref. */
  liveId?: string;
}
export type CaseOrigin = "manual" | "advisory";
export const CASE_ORIGIN_LABEL: Record<CaseOrigin, string> = { manual: "Manual", advisory: "Advisory" };

export type TicketStatus = "To Do" | "In Progress" | "Waiting on vendor" | "In Review" | "Done";
export interface TicketComment { id: string; author: string; at: string; body: string }
export interface TicketEvent { id: string; at: string; actor: string; text: string }
export interface Ticket {
  id: string;              // "VMT-142"
  title: string;
  descriptionHtml: string;
  workflowId: string;
  status: TicketStatus;
  resolution?: string;     // Jira resolution name when Done
  priority: "Highest" | "High" | "Medium" | "Low";
  assignee?: string;
  reporter: string;
  caseId?: string;
  vulnIds: string[];
  assetIds: string[];
  lob: string;
  organization?: string;   // OEM / MSP partner the ticket is assigned to
  /** Responsible party when the ticket came from splitting a case: the organization, or "internal". */
  party?: string;
  /** Vulnerability x asset pairs fixed / in scope (from the backend, or computed from findings in demo mode). */
  fixed?: number;
  total?: number;
  createdAt: string;
  updatedAt: string;
  dueDate?: string;
  comments: TicketComment[];
  events: TicketEvent[];
  /** Live mode: the backend ticket id (the console id is the ticket's reference, e.g. TKT-0012). */
  liveId?: string;
  externalSystem?: string | null;
  externalRef?: string | null;
  externalUrl?: string | null;
  externalStatus?: string | null;
}

export interface TicketWorkflow {
  id: string;
  name: string;            // "UVM Test"
  system: "Jira" | "ServiceNow" | "Internal";
  project: string;         // "VMT"
  issueType: string;       // "Task"
  defaultAssignee?: string;
  createdAt: string;
}

export interface OrgUnit {
  id: string;
  name: string;
  type: "Team" | "Integration" | "Account" | "Business unit";
  assetCount: number;
  ownerEmail?: string;
  additionalOwners: string[];
  workflowId?: string;
}

export interface RiskConfig {
  impactWeight: number;          // 0-1, likelihood weight = 1 - impactWeight
  kevEnabled: boolean;
  kevFloor: number;              // 0-1
  exposedMultiplier: number;     // 1.0-1.5
  criticalityMultipliers: Record<string, number>; // "1".."5"
  controlDiscount: number;       // 0-0.5 discount when EDR runs on every affected device
  contextCap: number;            // 1.5
  threshold: number;             // 0-1 prioritization threshold (shown as 0-100)
  planThresholds: { critical: number; high: number; medium: number }; // SD
  ownershipNamespace: OrgUnit["type"];
  /** Threat boost by exploit maturity: threat × (1 + boost). */
  maturityBoost: { Weaponized: number; PoC: number; Unproven: number };
  /** Criticality comes from the node type registry (true) or only from the asset's own value (false). */
  useNodeTypes: boolean;
  /** More affected assets → more risk: 1 + max × min(1, ln(n) / ln(cap)). */
  blastRadius: { enabled: boolean; max: number; cap: number };
  /** Environment weight of the most production-like affected asset. */
  envWeights: { prod: number; uat: number; dev: number };
  /** Optional per-LOB multiplier, keyed by LOB name (missing = ×1.00). */
  lobWeights: Record<string, number>;
  /** Discount while an approved, unexpired risk exception covers the vulnerability. */
  exceptionDiscount: number;
  /** Boost when an open vulnerability is older than its severity's SLA. */
  slaEnabled: boolean;
  slaBoost: number;
  /** Compress scores above 80 so they approach 100 instead of capping (keeps the worst ranked). */
  softCeiling: boolean;
}

export type Role = "admin" | "analyst" | "viewer" | "oem" | "msp";
export interface User {
  id: string;
  name: string;
  email: string;
  role: Role;
  organization?: string;
  lobScope: string[];
  authSource: "local" | "ldap" | "sso";
  active: boolean;
  lastLogin?: string;
}

export interface Lob {
  id: string;
  name: string;
  description: string;
  owner: string;
  tenableRepository?: string;
  createdAt: string;
  color: string;
}

export interface AppNotification { id: string; title: string; body: string; at: string; read: boolean; link?: string; tone: "crit" | "high" | "info" | "low" }
export interface ActivityItem { id: string; at: string; actor: string; text: string; link?: string }

/* ============================== catalog ============================== */
type CveSeed = [cve: string, title: string, vendor: string, product: string, cvss: number, impact: number, epss: number, kev: boolean, cwe: string, fix: string];
const CVE_CATALOG: CveSeed[] = [
  ["CVE-2022-22965", "Spring Framework RCE via data binding on JDK 9+ (Spring4Shell)", "VMware", "Spring Framework", 9.8, 5.9, 0.974, true, "CWE-94", "Upgrade Spring Framework to 5.3.18 / 5.2.20 or later"],
  ["CVE-2024-22243", "Spring Framework open redirect / SSRF via UriComponentsBuilder", "VMware", "Spring Framework", 8.1, 5.2, 0.012, false, "CWE-601", "Upgrade Spring Framework to 6.1.4 / 5.3.33 or later"],
  ["CVE-2023-34362", "MOVEit Transfer SQL injection allowing unauthenticated access", "Progress", "MOVEit Transfer", 9.8, 5.9, 0.971, true, "CWE-89", "Apply the vendor patch for MOVEit Transfer 2023.0.1+"],
  ["CVE-2023-46604", "Apache ActiveMQ OpenWire protocol remote code execution", "Apache", "ActiveMQ", 9.8, 5.9, 0.968, true, "CWE-502", "Upgrade Apache ActiveMQ to 5.18.3 or later"],
  ["CVE-2024-4577", "PHP-CGI argument injection on Windows", "PHP Group", "PHP", 9.8, 5.9, 0.932, true, "CWE-78", "Upgrade PHP to 8.3.8 / 8.2.20 / 8.1.29"],
  ["CVE-2021-44228", "Apache Log4j2 JNDI remote code execution (Log4Shell)", "Apache", "Log4j", 10.0, 6.0, 0.975, true, "CWE-502", "Upgrade Log4j2 to 2.17.1 or later"],
  ["CVE-2023-50164", "Apache Struts file upload path traversal leading to RCE", "Apache", "Struts", 9.8, 5.9, 0.884, true, "CWE-552", "Upgrade Struts to 6.3.0.2 or 2.5.33"],
  ["CVE-2023-38545", "curl SOCKS5 heap buffer overflow", "curl", "libcurl", 9.8, 5.9, 0.416, false, "CWE-787", "Upgrade curl/libcurl to 8.4.0"],
  ["CVE-2008-4250", "Windows Server service RPC remote code execution (MS08-067)", "Microsoft", "Windows Server", 9.8, 5.9, 0.975, true, "CWE-94", "Apply MS08-067 or decommission legacy host"],
  ["CVE-2024-21887", "Ivanti Connect Secure command injection", "Ivanti", "Connect Secure", 9.1, 5.9, 0.912, true, "CWE-77", "Apply Ivanti ICS 22.6R2.2 and run integrity checker"],
  ["CVE-2023-22515", "Confluence Data Center broken access control", "Atlassian", "Confluence", 9.8, 5.9, 0.890, true, "CWE-20", "Upgrade Confluence to 8.3.3 / 8.4.3 / 8.5.2"],
  ["CVE-2023-22518", "Confluence improper authorization leading to data loss", "Atlassian", "Confluence", 9.1, 5.2, 0.958, true, "CWE-863", "Upgrade Confluence to 7.19.16 / 8.3.4 / 8.4.4"],
  ["CVE-2024-43461", "Windows MSHTML platform spoofing", "Microsoft", "Windows", 8.8, 5.9, 0.621, true, "CWE-451", "Apply September 2024 cumulative update"],
  ["CVE-2024-7971", "Chrome V8 type confusion", "Google", "Chrome", 8.8, 5.9, 0.449, true, "CWE-843", "Update Chrome to 128.0.6613.84"],
  ["CVE-2024-6387", "OpenSSH signal handler race condition (regreSSHion)", "OpenBSD", "OpenSSH", 8.1, 5.9, 0.387, false, "CWE-362", "Upgrade OpenSSH to 9.8p1"],
  ["CVE-2024-43451", "NTLM hash disclosure spoofing", "Microsoft", "Windows", 6.5, 3.6, 0.543, true, "CWE-73", "Apply November 2024 cumulative update"],
  ["CVE-2024-3400", "PAN-OS GlobalProtect command injection", "Palo Alto Networks", "PAN-OS", 10.0, 6.0, 0.957, true, "CWE-77", "Upgrade PAN-OS to a fixed hotfix release"],
  ["CVE-2023-4966", "Citrix NetScaler session token leak (Citrix Bleed)", "Citrix", "NetScaler ADC", 9.4, 5.8, 0.968, true, "CWE-119", "Upgrade NetScaler and kill active sessions"],
  ["CVE-2023-20198", "Cisco IOS XE web UI privilege escalation", "Cisco", "IOS XE", 10.0, 6.0, 0.942, true, "CWE-269", "Upgrade IOS XE and disable HTTP server"],
  ["CVE-2024-20399", "Cisco NX-OS CLI command injection", "Cisco", "NX-OS", 6.7, 5.9, 0.021, true, "CWE-78", "Upgrade NX-OS to a fixed release"],
  ["CVE-2023-44487", "HTTP/2 rapid reset denial of service", "Multiple", "HTTP/2 servers", 7.5, 3.6, 0.818, true, "CWE-400", "Apply vendor patches and rate limit RST_STREAM"],
  ["CVE-2024-21762", "FortiOS SSL VPN out-of-bounds write", "Fortinet", "FortiOS", 9.8, 5.9, 0.927, true, "CWE-787", "Upgrade FortiOS to 7.4.3 or later"],
  ["CVE-2024-1709", "ConnectWise ScreenConnect authentication bypass", "ConnectWise", "ScreenConnect", 10.0, 6.0, 0.958, true, "CWE-288", "Upgrade ScreenConnect to 23.9.8"],
  ["CVE-2023-27997", "FortiOS SSL-VPN heap overflow (XORtigate)", "Fortinet", "FortiOS", 9.8, 5.9, 0.901, true, "CWE-122", "Upgrade FortiOS to a fixed release"],
  ["CVE-2024-23897", "Jenkins CLI arbitrary file read", "Jenkins", "Jenkins", 9.8, 5.9, 0.973, true, "CWE-27", "Upgrade Jenkins to 2.442 / LTS 2.426.3"],
  ["CVE-2024-27198", "TeamCity authentication bypass", "JetBrains", "TeamCity", 9.8, 5.9, 0.970, true, "CWE-288", "Upgrade TeamCity to 2023.11.4"],
  ["CVE-2023-36884", "Office and Windows HTML remote code execution", "Microsoft", "Office", 8.8, 5.9, 0.935, true, "CWE-362", "Apply July 2023 Office updates"],
  ["CVE-2025-21298", "Windows OLE remote code execution", "Microsoft", "Windows", 9.8, 5.9, 0.112, false, "CWE-416", "Apply January 2025 cumulative update"],
  ["CVE-2025-24813", "Apache Tomcat partial PUT remote code execution", "Apache", "Tomcat", 9.8, 5.9, 0.921, true, "CWE-502", "Upgrade Tomcat to 11.0.3 / 10.1.35 / 9.0.99"],
  ["CVE-2025-21418", ".NET and Visual Studio remote code execution", "Microsoft", ".NET", 7.5, 5.9, 0.062, false, "CWE-122", "Update .NET runtime to the February 2025 release"],
  ["CVE-2023-4863", "libwebp heap buffer overflow", "Google", "libwebp", 8.8, 5.9, 0.502, true, "CWE-787", "Update libwebp to 1.3.2 and dependent browsers"],
  ["CVE-2023-38831", "WinRAR code execution when opening archive", "RARLAB", "WinRAR", 7.8, 5.9, 0.938, true, "CWE-351", "Upgrade WinRAR to 6.23"],
  ["CVE-2024-38063", "Windows TCP/IP IPv6 remote code execution", "Microsoft", "Windows", 9.8, 5.9, 0.083, false, "CWE-191", "Apply August 2024 cumulative update"],
  ["CVE-2024-49113", "Windows LDAP denial of service (LDAPNightmare)", "Microsoft", "Windows Server", 7.5, 3.6, 0.210, false, "CWE-190", "Apply December 2024 cumulative update"],
  ["CVE-2022-1388", "F5 BIG-IP iControl REST authentication bypass", "F5", "BIG-IP", 9.8, 5.9, 0.975, true, "CWE-306", "Upgrade BIG-IP and restrict iControl REST"],
  ["CVE-2021-26855", "Exchange Server SSRF (ProxyLogon)", "Microsoft", "Exchange Server", 9.8, 5.9, 0.975, true, "CWE-918", "Apply the March 2021 Exchange security update"],
  ["CVE-2022-41040", "Exchange Server SSRF (ProxyNotShell)", "Microsoft", "Exchange Server", 8.8, 5.9, 0.970, true, "CWE-918", "Apply the November 2022 Exchange SU"],
  ["CVE-2023-48795", "SSH prefix truncation attack (Terrapin)", "Multiple", "SSH implementations", 5.9, 3.6, 0.512, false, "CWE-354", "Upgrade SSH server and client libraries"],
  ["CVE-2022-0778", "OpenSSL infinite loop in BN_mod_sqrt", "OpenSSL", "OpenSSL", 7.5, 3.6, 0.034, false, "CWE-835", "Upgrade OpenSSL to 1.1.1n / 3.0.2"],
  ["CVE-2023-0286", "OpenSSL X.400 address type confusion", "OpenSSL", "OpenSSL", 7.4, 5.2, 0.006, false, "CWE-843", "Upgrade OpenSSL to 3.0.8 / 1.1.1t"],
  ["CVE-2024-3094", "XZ Utils backdoor in liblzma", "Tukaani", "xz-utils", 10.0, 6.0, 0.844, false, "CWE-506", "Downgrade xz-utils to 5.4.6"],
  ["CVE-2023-32233", "Linux kernel netfilter use-after-free", "Linux", "Kernel", 7.8, 5.9, 0.012, false, "CWE-416", "Upgrade the kernel package and reboot"],
  ["CVE-2024-1086", "Linux kernel nf_tables use-after-free privilege escalation", "Linux", "Kernel", 7.8, 5.9, 0.124, true, "CWE-416", "Upgrade the kernel to a fixed build"],
  ["CVE-2022-2068", "OpenSSL c_rehash command injection", "OpenSSL", "OpenSSL", 9.8, 5.9, 0.020, false, "CWE-78", "Upgrade OpenSSL to 1.1.1p / 3.0.4"],
  ["CVE-2023-25690", "Apache HTTP Server request smuggling", "Apache", "HTTP Server", 9.8, 5.9, 0.205, false, "CWE-444", "Upgrade httpd to 2.4.56"],
  ["CVE-2024-38475", "Apache HTTP Server mod_rewrite escaping flaw", "Apache", "HTTP Server", 9.1, 5.2, 0.920, true, "CWE-116", "Upgrade httpd to 2.4.60"],
  ["CVE-2022-42889", "Apache Commons Text interpolation RCE (Text4Shell)", "Apache", "Commons Text", 9.8, 5.9, 0.970, false, "CWE-94", "Upgrade commons-text to 1.10.0"],
  ["CVE-2023-24329", "Python urllib.parse URL blocklist bypass", "Python", "CPython", 7.5, 3.6, 0.009, false, "CWE-20", "Upgrade Python to 3.11.4"],
  ["CVE-2024-45337", "golang.org/x/crypto ssh authorization bypass", "Go", "x/crypto", 9.1, 5.2, 0.034, false, "CWE-863", "Upgrade golang.org/x/crypto to 0.31.0"],
  ["CVE-2023-44981", "Apache ZooKeeper SASL authorization bypass", "Apache", "ZooKeeper", 9.1, 5.2, 0.062, false, "CWE-639", "Upgrade ZooKeeper to 3.9.1"],
  ["CVE-2024-36401", "GeoServer OGC filter remote code execution", "OSGeo", "GeoServer", 9.8, 5.9, 0.965, true, "CWE-95", "Upgrade GeoServer to 2.25.2"],
  ["CVE-2023-3519", "NetScaler ADC unauthenticated remote code execution", "Citrix", "NetScaler ADC", 9.8, 5.9, 0.913, true, "CWE-94", "Upgrade NetScaler to 13.1-49.13"],
  ["CVE-2022-26134", "Confluence OGNL injection remote code execution", "Atlassian", "Confluence", 9.8, 5.9, 0.975, true, "CWE-917", "Upgrade Confluence to 7.18.1"],
  ["CVE-2023-29357", "SharePoint Server elevation of privilege", "Microsoft", "SharePoint", 9.8, 5.9, 0.884, true, "CWE-303", "Apply June 2023 SharePoint security update"],
  ["CVE-2024-30088", "Windows kernel elevation of privilege", "Microsoft", "Windows", 7.0, 5.9, 0.051, true, "CWE-367", "Apply June 2024 cumulative update"],
  ["CVE-2022-47966", "ManageEngine unauthenticated RCE via SAML", "Zoho", "ManageEngine", 9.8, 5.9, 0.974, true, "CWE-20", "Upgrade ManageEngine products to fixed builds"],
  ["CVE-2023-35078", "Ivanti EPMM authentication bypass", "Ivanti", "EPMM", 9.8, 5.9, 0.960, true, "CWE-287", "Upgrade EPMM to 11.10.0.2"],
  ["CVE-2024-0012", "PAN-OS management interface authentication bypass", "Palo Alto Networks", "PAN-OS", 9.3, 5.9, 0.944, true, "CWE-306", "Restrict management interface; upgrade PAN-OS"],
  ["CVE-2024-47575", "FortiManager missing authentication (FortiJump)", "Fortinet", "FortiManager", 9.8, 5.9, 0.630, true, "CWE-306", "Upgrade FortiManager to 7.4.5"],
  ["CVE-2024-5910", "Expedition missing authentication", "Palo Alto Networks", "Expedition", 9.3, 5.9, 0.410, true, "CWE-306", "Upgrade Expedition to 1.2.92"],
];
const GENERIC: [title: string, vendor: string, product: string, cvss: number, cwe: string, fix: string][] = [
  ["TLS server supports weak cipher suites", "Multiple", "TLS", 5.3, "CWE-326", "Disable CBC and 3DES suites; prefer TLS 1.3"],
  ["SSL certificate expired", "Multiple", "TLS", 5.3, "CWE-298", "Renew the certificate"],
  ["SMB signing not required", "Microsoft", "Windows", 5.3, "CWE-347", "Require SMB signing via Group Policy"],
  ["SNMP agent default community name (public)", "Multiple", "SNMP", 7.5, "CWE-1188", "Change community strings or move to SNMPv3"],
  ["Telnet server enabled", "Multiple", "Telnet", 6.5, "CWE-319", "Disable Telnet; use SSH"],
  ["NTP mode 6 query amplification", "Multiple", "NTP", 5.3, "CWE-406", "Restrict NTP mode 6 queries"],
  ["Unsupported operating system", "Multiple", "OS", 10.0, "CWE-1104", "Upgrade or isolate end-of-life host"],
  ["HTTP TRACE method enabled", "Multiple", "Web server", 5.3, "CWE-693", "Disable the TRACE method"],
  ["jQuery < 3.5.0 cross-site scripting", "OpenJS", "jQuery", 6.1, "CWE-79", "Upgrade jQuery to 3.5.0+"],
  ["SSH weak MAC algorithms enabled", "Multiple", "SSH", 2.6, "CWE-327", "Disable MD5 and 96-bit MACs"],
  ["DNS server recursive query cache poisoning", "Multiple", "DNS", 5.0, "CWE-350", "Disable recursion for external clients"],
  ["IPMI v2.0 password hash disclosure", "Multiple", "IPMI", 7.5, "CWE-200", "Restrict IPMI to management VLAN"],
  ["Diameter interface exposed without IPsec", "Multiple", "Diameter", 7.4, "CWE-319", "Enforce IPsec on S6a/Gx interfaces"],
  ["GTP-C endpoint accepts unauthenticated Create Session", "Multiple", "GTP", 8.2, "CWE-306", "Deploy GTP firewall rules on S5/S8"],
  ["SS7 MAP SendRoutingInfo exposed", "Multiple", "SS7", 7.1, "CWE-284", "Filter MAP SRI-SM at the STP"],
];

export const LOBS_SEED: Lob[] = [
  { id: "lob-core", name: "Core Network", description: "Packet core, IMS and signalling elements", owner: "priya.nair@telecomsec.io", tenableRepository: "core-repo", createdAt: daysAgo(300), color: "#0f766e" },
  { id: "lob-ran", name: "Radio Access", description: "RAN controllers, baseband and OSS", owner: "dan.okafor@telecomsec.io", tenableRepository: "ran-repo", createdAt: daysAgo(280), color: "#6d5ce7" },
  { id: "lob-it", name: "Enterprise IT", description: "Corporate endpoints, identity and collaboration", owner: "maria.lopez@telecomsec.io", tenableRepository: "it-repo", createdAt: daysAgo(250), color: "#2563eb" },
  { id: "lob-cloud", name: "Cloud Platform", description: "AWS and Kubernetes workloads", owner: "sam.chen@telecomsec.io", createdAt: daysAgo(200), color: "#ea580c" },
  { id: "lob-bss", name: "Billing & BSS", description: "Charging, billing and customer care systems", owner: "lena.hoffmann@telecomsec.io", createdAt: daysAgo(180), color: "#db2777" },
  { id: "lob-cm", name: "Capital Markets", description: "Trading, settlement and market data", owner: "raj.torres@telecomsec.io", createdAt: daysAgo(150), color: "#16a34a" },
];

export const PEOPLE = [
  ["Tapasvi Arora", "tapasvi@telecomsec.io"], ["Priya Nair", "priya.nair@telecomsec.io"], ["Dan Okafor", "dan.okafor@telecomsec.io"],
  ["Maria Lopez", "maria.lopez@telecomsec.io"], ["Sam Chen", "sam.chen@telecomsec.io"], ["Lena Hoffmann", "lena.hoffmann@telecomsec.io"],
  ["Raj Torres", "raj.torres@telecomsec.io"], ["Ava Brooks", "ava.brooks@telecomsec.io"], ["Kenji Watanabe", "kenji.watanabe@telecomsec.io"],
  ["Noah Fischer", "noah.fischer@telecomsec.io"], ["Zara Ahmed", "zara.ahmed@telecomsec.io"], ["Leo Martins", "leo.martins@telecomsec.io"],
] as const;
/**
 * Display name for an email. Demo mode: the seeded people. Live mode: the backend's users (never a
 * demo person); falls back to the email itself.
 */
export const personName = (email?: string) => {
  if (!email) return "Unassigned";
  if (isLiveMode()) return usersSlice.get().find((u) => u.email.toLowerCase() === email.toLowerCase())?.name || email;
  return PEOPLE.find((p) => p[1] === email)?.[0] ?? usersSlice.get().find((u) => u.email === email)?.name ?? email;
};
/** People for pickers as [name, email]: demo mode the seeded people; live mode the backend's active internal users. */
export function people(): readonly (readonly [string, string])[] {
  if (!isLiveMode()) return PEOPLE;
  return peopleOf(usersSlice.get());
}
let peopleMemo: { users: User[]; out: (readonly [string, string])[] } | undefined;
function peopleOf(users: User[]) {
  if (peopleMemo?.users === users) return peopleMemo.out;
  const out = users.filter((u) => u.active !== false && u.role !== "oem" && u.role !== "msp").map((u) => [u.name || u.email, u.email] as const);
  peopleMemo = { users, out };
  return out;
}
/** Hook form of people(): re-renders when the live user list loads. */
export function usePeople(): readonly (readonly [string, string])[] {
  const users = usersSlice.use();
  return isLiveMode() ? peopleOf(users) : PEOPLE;
}
/** The signed-in user's email (the actor of local changes); demo: the demo admin. */
export const currentUser = () => sessionSlice.get().userEmail || "system";
export const initials = (name: string) => name.split(/[\s.@]+/).filter(Boolean).slice(0, 2).map((s) => s[0]!.toUpperCase()).join("");

const OU_SEED: Omit<OrgUnit, "assetCount">[] = [
  { id: "ou-packet-core", name: "Packet Core Ops", type: "Team", ownerEmail: "priya.nair@telecomsec.io", additionalOwners: ["kenji.watanabe@telecomsec.io"], workflowId: "wf-uvm" },
  { id: "ou-ran-eng", name: "RAN Engineering", type: "Team", ownerEmail: "dan.okafor@telecomsec.io", additionalOwners: [], workflowId: "wf-uvm" },
  { id: "ou-workplace", name: "Workplace IT", type: "Team", ownerEmail: "maria.lopez@telecomsec.io", additionalOwners: ["zara.ahmed@telecomsec.io"], workflowId: "wf-snow" },
  { id: "ou-platform", name: "Platform SRE", type: "Team", ownerEmail: "sam.chen@telecomsec.io", additionalOwners: [], workflowId: "wf-uvm" },
  { id: "ou-bss-apps", name: "BSS Applications", type: "Team", ownerEmail: "lena.hoffmann@telecomsec.io", additionalOwners: [], workflowId: "wf-bss" },
  { id: "ou-trading", name: "Trading Technology", type: "Team", ownerEmail: "raj.torres@telecomsec.io", additionalOwners: ["leo.martins@telecomsec.io"], workflowId: "wf-uvm" },
  { id: "ou-netsec", name: "Network Security", type: "Team", additionalOwners: [] },
  { id: "ou-int-crowdstrike", name: "CrowdStrike", type: "Integration", additionalOwners: [] },
  { id: "ou-int-wiz", name: "Wiz", type: "Integration", ownerEmail: "sam.chen@telecomsec.io", additionalOwners: [], workflowId: "wf-uvm" },
  { id: "ou-int-tenable", name: "Tenable.io", type: "Integration", additionalOwners: [] },
  { id: "ou-aws-prod", name: "aws-prod (412938…)", type: "Account", ownerEmail: "sam.chen@telecomsec.io", additionalOwners: [], workflowId: "wf-uvm" },
  { id: "ou-aws-uat", name: "aws-uat (998214…)", type: "Account", additionalOwners: [] },
  { id: "ou-bu-network", name: "Network", type: "Business unit", ownerEmail: "priya.nair@telecomsec.io", additionalOwners: [], workflowId: "wf-uvm" },
  { id: "ou-bu-corporate", name: "Corporate", type: "Business unit", ownerEmail: "maria.lopez@telecomsec.io", additionalOwners: [], workflowId: "wf-snow" },
];
/** The owner org unit of a LOB (demo LOBs; live LOBs have none). */
export function ouForLob(name: string | undefined): string {
  if (isLiveMode()) return "";
  const lob = LOBS_SEED.find((l) => l.name === name);
  return (lob && LOB_OU[lob.id]) ?? "";
}
/** Partner organizations (OEM / MSP) that work tickets in the partner portal. */
export const PARTNER_ORGS = ["Ericsson (OEM)", "Nokia (OEM)", "Accenture (MSP)"];
/** Asset OEM -> the partner organization that maintains its nodes (demo ownership rules). */
export const PARTNER_OEM: Record<string, string> = { Ericsson: "Ericsson (OEM)", Nokia: "Nokia (OEM)" };
export const INTERNAL_PARTY = "internal";
/** Who fixes this node: its support organization, else the OEM's partner organization, else internal (the LOB owner). */
export function assetParty(a: Pick<Asset, "supportOrg" | "oem">): string {
  if (a.supportOrg) return a.supportOrg;
  // Live mode: only the backend's ownership rules (support organization) name a partner.
  if (isLiveMode()) return INTERNAL_PARTY;
  const oem = Object.keys(PARTNER_OEM).find((k) => (a.oem ?? "").toLowerCase().includes(k.toLowerCase()));
  return oem ? PARTNER_OEM[oem] : INTERNAL_PARTY;
}
export const partyLabel = (p: string | undefined) => (!p || p === INTERNAL_PARTY ? "Internal" : p);
const LOB_OU: Record<string, string> = { "lob-core": "ou-packet-core", "lob-ran": "ou-ran-eng", "lob-it": "ou-workplace", "lob-cloud": "ou-platform", "lob-bss": "ou-bss-apps", "lob-cm": "ou-trading" };

/* ============================== generation ============================== */
interface World {
  assets: Asset[]; vulns: Vulnerability[]; findings: Finding[]; cases: RemediationCase[]; tickets: Ticket[]; ous: OrgUnit[];
}

function hex(r: () => number, n: number) { let s = ""; for (let i = 0; i < n; i++) s += Math.floor(r() * 16).toString(16); return s; }

/** Fills node type, OEM, EDR, host type and the unification key for every device, and makes IPs overlap
 *  the way they do in a telco estate (same private IP in two LOBs; a VM sharing its KVM host's IP). */
function enrichDevices(r: () => number, out: Asset[]) {
  const generic: Record<string, { nodeType: string[]; oem: string[] }> = {
    "lob-it": { nodeType: ["Workstation", "Laptop", "Domain controller", "Mail server", "File server"], oem: ["Dell", "HP", "Lenovo", "Apple"] },
    "lob-cloud": { nodeType: ["K8s node", "Ingress", "CI runner", "Cloud VM"], oem: ["AWS", "VMware", "Red Hat"] },
    "lob-bss": { nodeType: ["Billing", "Charging", "CRM", "Mediation"], oem: ["Amdocs", "Oracle", "Netcracker", "Ericsson"] },
    "lob-cm": { nodeType: ["Trading", "Market data", "Settlement", "Risk engine"], oem: ["Dell", "HPE", "Cisco"] },
  };
  const lobId = (name: string) => LOBS_SEED.find((l) => l.name === name)?.id ?? "";
  const devices = out.filter((a) => a.class === "UnifiedDevice");
  for (const a of devices) {
    const g = generic[lobId(a.lob)];
    if (!a.nodeType && g) a.nodeType = pick(r, g.nodeType);
    if (!a.oem && g) a.oem = pick(r, g.oem);
    if (a.lob === "Enterprise IT") a.supportOrg = "Accenture (MSP)"; // workplace IT is run by the MSP
    const srcs = a.sources as string[];
    const edr = srcs.includes("CrowdStrike") ? "CrowdStrike Falcon" : srcs.includes("SentinelOne") ? "SentinelOne" : chance(r, 0.35) ? "Microsoft Defender" : undefined;
    a.edrInstalled = !!edr; a.edrProduct = edr;
    a.protected = edr ? "Protected" : "Unprotected";
    a.hostType = a.kind === "workstation" ? "Endpoint" : a.deviceId?.startsWith("arn:") ? "Cloud instance" : a.kind === "container-host" ? "Container host"
      : a.kind === "network-element" ? (chance(r, 0.55) ? "Virtual machine" : chance(r, 0.5) ? "KVM host" : "Bare metal") : chance(r, 0.6) ? "Virtual machine" : "Bare metal";
  }
  // VMs on a KVM host in the same LOB share the host's management IP
  for (const lob of new Set(devices.map((d) => d.lob))) {
    const hosts = devices.filter((d) => d.lob === lob && d.hostType === "KVM host");
    if (!hosts.length) continue;
    for (const vm of devices.filter((d) => d.lob === lob && d.hostType === "Virtual machine")) {
      const h = pick(r, hosts); vm.hypervisorId = h.id;
      if (chance(r, 0.35)) vm.ip = h.ip;
    }
  }
  // the same private IP reused in different lines of business
  for (let i = 0; i < 30 && devices.length; i++) {
    const a = pick(r, devices), b = pick(r, devices);
    if (a.lob !== b.lob && !b.deviceId?.startsWith("arn:")) b.ip = a.ip;
  }
  for (const a of devices) a.identityKey = `${lobId(a.lob) || a.lob}:${a.deviceId ?? a.hostname ?? a.id}`;
}

function genAssets(r: () => number): Asset[] {
  const out: Asset[] = [];
  const kinds: { lob: string; prefix: string[]; kind: string; os: [string, string][]; nodeType?: string[]; oem?: string[] }[] = [
    { lob: "lob-core", prefix: ["mme", "sgw", "pgw", "hss", "pcrf", "ims-cscf", "amf", "smf", "upf", "dra"], kind: "network-element", os: [["Linux", "RHEL 8.6"], ["Linux", "SLES 15 SP4"], ["Linux", "Wind River 9"]], nodeType: ["MME", "SGW", "PGW", "HSS", "PCRF", "IMS", "AMF", "SMF", "UPF", "DRA"], oem: ["Ericsson", "Nokia", "Huawei", "Cisco"] },
    { lob: "lob-ran", prefix: ["enb-ctrl", "gnb-cu", "oss-ran", "son-srv", "bbu-mgr"], kind: "network-element", os: [["Linux", "RHEL 7.9"], ["Linux", "Ubuntu 20.04"]], nodeType: ["eNodeB", "gNodeB CU", "OSS", "SON", "BBU"], oem: ["Ericsson", "Nokia", "Samsung"] },
    { lob: "lob-it", prefix: ["wks", "lt", "exch", "dc", "sp", "file"], kind: "workstation", os: [["Windows", "Windows 11 23H2"], ["Windows", "Windows 10 22H2"], ["Windows", "Windows Server 2019"], ["macOS", "macOS 14.4"]] },
    { lob: "lob-cloud", prefix: ["ip-10-42", "eks-node", "k8s-ingress", "ci-runner", "build-agent"], kind: "server", os: [["Linux", "Amazon Linux 2023"], ["Linux", "Ubuntu 22.04"], ["Linux", "Bottlerocket 1.19"]] },
    { lob: "lob-bss", prefix: ["prod-billing", "prod-charging", "crm-app", "mediation", "uat-billing"], kind: "server", os: [["Linux", "RHEL 8.8"], ["Windows", "Windows Server 2016"], ["Linux", "Oracle Linux 8"]] },
    { lob: "lob-cm", prefix: ["prod-trade-blotter", "prod-market-data-feed", "uat-settlement", "prod-risk-engine", "prod-wire-validator"], kind: "server", os: [["Linux", "RHEL 9.2"], ["Windows", "Windows Server 2022"]] },
  ];
  const regions = ["us-east-1", "us-west-2", "eu-west-1", "ap-south-1", "dc-mumbai", "dc-frankfurt"];
  let n = 0;
  for (const k of kinds) {
    const count = k.lob === "lob-cloud" ? 70 : k.lob === "lob-it" ? 60 : 42;
    for (let i = 0; i < count; i++) {
      n++;
      const p = pick(r, k.prefix);
      const env = p.startsWith("uat") ? "uat" : chance(r, 0.8) ? "prod" : pick(r, ["uat", "dev"] as const);
      const name = p === "ip-10-42" ? `ip-10-42-${int(r, 60, 200)}-${int(r, 1, 254)}` : `${p}-${String(int(r, 1, 40)).padStart(2, "0")}${k.kind === "workstation" ? "" : ""}`;
      const [os, osVersion] = pick(r, k.os);
      const ip = `10.${int(r, 10, 60)}.${int(r, 0, 255)}.${int(r, 1, 254)}`;
      const isCloud = k.lob === "lob-cloud";
      const exposed = chance(r, isCloud ? 0.22 : k.lob === "lob-core" ? 0.08 : 0.12);
      const crit = (k.lob === "lob-core" || k.lob === "lob-cm" ? int(r, 3, 5) : int(r, 1, 4)) as Asset["criticality"];
      out.push({
        id: `as-${String(n).padStart(4, "0")}`,
        displayName: name,
        class: "UnifiedDevice",
        type: "unified_entity",
        kind: k.kind === "server" && name.startsWith("eks") ? "container-host" : k.kind,
        sources: sample(r, isCloud ? ["Wiz", "CrowdStrike", "Tenable.io"] : k.lob === "lob-it" ? ["CrowdStrike", "SentinelOne", "Qualys"] : ["Tenable.sc", "Tenable.io", "Qualys", "CrowdStrike"], int(r, 1, 3)) as Source[],
        os, osVersion,
        hostname: name,
        ip,
        mac: `0e:${hex(r, 2)}:${hex(r, 2)}:${hex(r, 2)}:${hex(r, 2)}:${hex(r, 2)}`,
        deviceId: isCloud ? `arn:aws:ec2:${pick(r, regions.slice(0, 4))}:412938${int(r, 100000, 999999)}:instance/i-0${hex(r, 16)}` : `dev-${hex(r, 12)}`,
        encrypted: pick(r, ["Encrypted", "Unknown", "Unknown", "Not encrypted"] as const),
        protected: chance(r, 0.82) ? "Protected" : "Unprotected",
        managed: chance(r, 0.88) ? "Managed" : "Unmanaged",
        public: exposed,
        criticality: crit,
        lob: LOBS_SEED.find((l) => l.id === k.lob)!.name,
        ou: LOB_OU[k.lob],
        owner: LOBS_SEED.find((l) => l.id === k.lob)!.owner,
        region: isCloud ? pick(r, regions.slice(0, 4)) : pick(r, regions),
        environment: env as Asset["environment"],
        nodeType: k.nodeType ? pick(r, k.nodeType) : undefined,
        oem: k.oem ? pick(r, k.oem) : undefined,
        lastSeen: daysAgo(r() * 6),
        tags: [env, ...(exposed ? ["internet-facing"] : []), ...(crit >= 5 ? ["crown-jewel"] : [])],
      });
    }
  }
  enrichDevices(r, out);
  // identities, including non-human identities (NHIs) used by AI-ASM
  const nhiTypes = ["bot", "bot", "service_account", "service_account", "secret", "service_role", "service_linked_role", "oauth_app", "credential", "other"];
  const aiPlatforms = ["Anthropic", "AWS SageMaker", "Foqal Agent", "Intercom", "OpenAI", "AWS Bedrock", "Cursor"];
  for (let i = 0; i < 40; i++) {
    n++;
    const [name, email] = PEOPLE[i % PEOPLE.length];
    const alias = i < PEOPLE.length ? email : `${email.split("@")[0]}.${i}@telecomsec.io`;
    out.push({
      id: `as-${String(n).padStart(4, "0")}`, displayName: i < PEOPLE.length ? name : `${name} (${i})`, class: "UnifiedIdentity", type: "unified_entity", kind: "user",
      sources: sample(r, ["Okta", "Azure AD", "Google Workspace"], int(r, 1, 2)), encrypted: "Unknown", protected: "Protected", managed: "Managed", public: false,
      criticality: (chance(r, 0.2) ? 5 : int(r, 2, 4)) as Asset["criticality"], lob: pick(r, LOBS_SEED).name, ou: pick(r, Object.values(LOB_OU)), region: "global", environment: "prod",
      lastSeen: daysAgo(r() * 3), tags: [], email: alias, mfa: chance(r, 0.86), privileged: chance(r, 0.18), nhi: false,
    });
  }
  for (let i = 0; i < 60; i++) {
    n++;
    const t = pick(r, nhiTypes);
    const ai = chance(r, 0.6) ? pick(r, aiPlatforms) : undefined;
    out.push({
      id: `as-${String(n).padStart(4, "0")}`, displayName: `${t.replace(/_/g, "-")}-${ai ? ai.toLowerCase().replace(/\s+/g, "-") + "-" : ""}${hex(r, 4)}`, class: "UnifiedIdentity", type: "unified_entity", kind: t,
      sources: [pick(r, ["AWS IAM", "GitHub", "Okta", "Azure AD"])], encrypted: "Unknown", protected: chance(r, 0.6) ? "Protected" : "Unprotected", managed: chance(r, 0.7) ? "Managed" : "Unmanaged", public: chance(r, 0.1),
      criticality: int(r, 2, 5) as Asset["criticality"], lob: pick(r, LOBS_SEED).name, ou: pick(r, Object.values(LOB_OU)), region: "global", environment: "prod",
      lastSeen: daysAgo(r() * 10), tags: ai ? ["ai"] : [], nhi: true, nhiType: t, aiPlatform: ai, privileged: chance(r, 0.35), mfa: false,
    });
  }
  return out;
}

function sevFromCvss(c: number): Severity { return c >= 9 ? "Critical" : c >= 7 ? "High" : c >= 4 ? "Medium" : "Low"; }

function genWorld(): World {
  const r = mulberry32(20261212);
  const assets = genAssets(r);
  const devices = assets.filter((a) => a.class === "UnifiedDevice");
  const vulns: Vulnerability[] = [];
  const findings: Finding[] = [];
  let vn = 0, fn = 0;
  const addVuln = (cve: string, title: string, vendor: string, product: string, cvss: number, impact: number, epss: number, kev: boolean, cwe: string, fix: string, spread: number) => {
    vn++;
    const targetLob = pick(r, LOBS_SEED);
    const pool = chance(r, 0.6) ? devices.filter((d) => d.lob === targetLob.name) : devices;
    const affected = sample(r, pool, Math.max(1, Math.min(pool.length, spread)));
    const sources = new Set<Source>();
    const first = int(r, 3, 240);
    for (const a of affected) {
      const srcs = sample(r, a.sources as Source[], int(r, 1, Math.min(2, a.sources.length)));
      for (const s of srcs) {
        sources.add(s);
        fn++;
        findings.push({ id: `fd-${fn}`, vulnId: `uv-${String(vn).padStart(4, "0")}`, assetId: a.id, source: s, pluginId: String(int(r, 10000, 210000)), port: chance(r, 0.6) ? pick(r, [22, 80, 443, 445, 3389, 8080, 8443, 2123, 3868, 161]) : undefined, detectedAt: daysAgo(int(r, 0, first)), state: "open" });
      }
    }
    const statusRoll = r();
    const status: VulnStatus = statusRoll < 0.12 ? "resolved" : statusRoll < 0.3 ? "in_progress" : "open";
    vulns.push({
      id: `uv-${String(vn).padStart(4, "0")}`, cve, title, vendor, product, cvss, impact, epss, kev, cwe, fix,
      description: `${title}. ${vendor} ${product} is affected. An attacker who can reach the vulnerable service may ${cvss >= 9 ? "execute arbitrary code or take full control of the host" : cvss >= 7 ? "gain elevated access or read sensitive data" : "degrade the confidentiality or integrity of the service"}.`,
      exploitMaturity: kev ? "Weaponized" : epss > 0.3 ? "PoC" : "Unproven",
      severity: sevFromCvss(cvss), sources: [...sources], assetIds: affected.map((a) => a.id),
      findingsCount: findings.filter((f) => f.vulnId === `uv-${String(vn).padStart(4, "0")}`).length,
      firstSeen: daysAgo(first), lastSeen: daysAgo(r() * 3),
      status, resolution: status === "resolved" ? pick(r, ["patched", "patched", "mitigated", "risk_accepted", "false_positive"] as const) : undefined,
      solutionStatus: status === "resolved" ? "resolved" : chance(r, 0.78) ? "solution_available" : "solution_not_available",
      ticketIds: [], lob: affected[0]?.lob ?? targetLob.name, tags: [],
      assignee: chance(r, 0.4) ? pick(r, PEOPLE)[1] : undefined,
    });
  };
  for (const c of CVE_CATALOG) addVuln(c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], int(r, 2, c[4] >= 9 ? 26 : 14));
  for (let i = 0; i < 70; i++) {
    const g = pick(r, GENERIC);
    const cvss = Math.max(1.5, Math.min(10, +(g[3] + (r() - 0.5) * 1.4).toFixed(1)));
    const hasCve = chance(r, 0.55);
    const cve = hasCve ? `CVE-${pick(r, [2019, 2020, 2021, 2022, 2023, 2024])}-${int(r, 1000, 49999)}` : `PLUGIN-${int(r, 10000, 199999)}`;
    addVuln(cve, g[0], g[1], g[2], cvss, +(cvss * 0.6).toFixed(1), +(r() * (cvss > 7 ? 0.2 : 0.05)).toFixed(3), false, g[4], g[5], int(r, 1, 18));
  }

  // remediation cases: made by people (no case is generated per product). A case is one problem across the
  // estate; it holds one ticket per responsible party (OEM / MSP) per LOB, plus an internal ticket for the
  // nodes nobody else maintains. The seed below retargets a few vulnerabilities so each case covers
  // realistic nodes, with a separate generator so the rest of the demo data stays the same.
  const cr = mulberry32(4242);
  const lobName = (id: string) => LOBS_SEED.find((l) => l.id === id)!.name;
  const devicesOf = (lobId: string, f: (a: Asset) => boolean = () => true) => devices.filter((d) => d.lob === lobName(lobId) && f(d));
  const takeFrom = (lobId: string, n: number, f?: (a: Asset) => boolean) => sample(cr, devicesOf(lobId, f), n);
  const isOem = (name: string) => (a: Asset) => (a.oem ?? "").toLowerCase().includes(name.toLowerCase());
  const extraVuln = (cve: string, title: string, vendor: string, product: string, cvss: number, epss: number, kev: boolean, cwe: string, fix: string): Vulnerability => {
    vn++;
    const v: Vulnerability = {
      id: `uv-${String(vn).padStart(4, "0")}`, cve, title, vendor, product, cvss, impact: +(cvss * 0.6).toFixed(1), epss, kev, cwe, fix,
      description: `${title}. ${vendor} ${product} is affected; see the vendor's security advisory for the affected releases.`,
      exploitMaturity: kev ? "Weaponized" : epss > 0.3 ? "PoC" : "Unproven", severity: sevFromCvss(cvss), sources: [], assetIds: [], findingsCount: 0,
      firstSeen: daysAgo(int(cr, 3, 12)), lastSeen: daysAgo(cr()), status: "open", solutionStatus: "solution_available", ticketIds: [], lob: "", tags: ["vendor-advisory"],
    };
    vulns.push(v);
    return v;
  };
  /** Point a vulnerability at exactly these assets (findings rebuilt to match). */
  const retarget = (v: Vulnerability, targets: Asset[]) => {
    for (let i = findings.length - 1; i >= 0; i--) if (findings[i].vulnId === v.id) findings.splice(i, 1);
    const srcs = new Set<Source>();
    for (const a of targets) {
      const s = pick(cr, a.sources as Source[]) ?? ("Tenable.sc" as Source);
      srcs.add(s); fn++;
      findings.push({ id: `fd-${fn}`, vulnId: v.id, assetId: a.id, source: s, pluginId: String(int(cr, 10000, 210000)), detectedAt: daysAgo(int(cr, 1, 20)), state: "open" });
    }
    v.assetIds = targets.map((a) => a.id); v.sources = [...srcs]; v.findingsCount = targets.length;
    v.lob = targets[0]?.lob ?? v.lob; v.status = "open"; v.resolution = undefined; v.solutionStatus = "solution_available";
  };
  const byCve = (cve: string) => vulns.find((v) => v.cve === cve)!;
  // Nodes maintained by a partner. Juniper edge routers: a few Core and Cloud devices become Junos PE / edge routers.
  const junosCore = takeFrom("lob-core", 3, (a) => !a.oem || a.oem === "Cisco");
  const junosCloud = takeFrom("lob-cloud", 2);
  junosCore.forEach((a) => { a.oem = "Juniper"; a.nodeType = "PE router"; });
  junosCloud.forEach((a) => { a.oem = "Juniper"; a.nodeType = "Edge router"; a.supportOrg = "Accenture (MSP)"; });

  const php = byCve("CVE-2024-4577");
  retarget(php, [...takeFrom("lob-core", 3, isOem("Ericsson")), ...takeFrom("lob-core", 2, isOem("Nokia")), ...takeFrom("lob-it", 3), ...takeFrom("lob-bss", 2, (a) => !isOem("Ericsson")(a))]);
  const ssh = byCve("CVE-2024-6387");
  retarget(ssh, [...takeFrom("lob-ran", 3, isOem("Ericsson")), ...takeFrom("lob-ran", 3, isOem("Nokia")), ...takeFrom("lob-cloud", 3, (a) => !a.supportOrg)]);
  const iosxe = byCve("CVE-2023-20198");
  retarget(iosxe, [...takeFrom("lob-core", 3, isOem("Cisco")), ...takeFrom("lob-cm", 2, isOem("Cisco"))]);
  const eriRan = extraVuln("ERICSSON-PSIRT-2025-017", "Ericsson RAN Compute baseband management interface privilege escalation", "Ericsson", "RAN Compute", 8.8, 0.041, false, "CWE-269", "Install the RAN Compute software correction package from the advisory");
  const nokRan = extraVuln("NOKIA-PSA-2025-0233", "Nokia AirScale gNB web management authentication bypass", "Nokia", "AirScale", 9.1, 0.026, false, "CWE-287", "Upgrade AirScale SW to the fixed release named in the advisory");
  retarget(eriRan, takeFrom("lob-ran", 4, isOem("Ericsson")));
  retarget(nokRan, takeFrom("lob-ran", 3, isOem("Nokia")));
  const log4j = byCve("CVE-2021-44228");
  retarget(log4j, [...takeFrom("lob-bss", 3, isOem("Ericsson")), ...takeFrom("lob-cloud", 3, (a) => !a.supportOrg), ...takeFrom("lob-it", 2)]);
  const junos = extraVuln("CVE-2024-21591", "Juniper Junos OS J-Web out-of-bounds write", "Juniper Networks", "Junos OS", 9.8, 0.061, false, "CWE-787", "Upgrade Junos OS to a fixed release or disable J-Web");
  retarget(junos, [...junosCore, ...junosCloud]);

  interface CaseSeed { title: string; vulns: Vulnerability[]; product: string; vendor: string; origin: CaseOrigin; description: string; age: number; due: number;
    /** Ticket status per party (first match wins; default In Progress). */ progress: Record<string, TicketStatus> }
  const seeds: CaseSeed[] = [
    { title: "PHP-CGI argument injection across the estate (CVE-2024-4577)", vulns: [php], product: "PHP", vendor: "PHP Group", origin: "manual", age: 9, due: 12,
      description: "PHP-CGI argument injection is exploited in the wild. Ericsson and Nokia patch their OAM web GUIs, Accenture the workplace servers, BSS patches its own hosts.",
      progress: { "Ericsson (OEM)": "Waiting on vendor", "Nokia (OEM)": "In Progress", "Accenture (MSP)": "In Review", internal: "To Do" } },
    { title: "OpenSSH regreSSHion on RAN OSS and cloud hosts (CVE-2024-6387)", vulns: [ssh], product: "OpenSSH", vendor: "OpenBSD", origin: "manual", age: 21, due: 4,
      description: "Signal handler race in sshd. The RAN OEMs ship OpenSSH in their OSS images; Platform SRE upgrades the cloud hosts.",
      progress: { "Ericsson (OEM)": "In Progress", "Nokia (OEM)": "Waiting on vendor", internal: "Done" } },
    { title: "Cisco IOS XE web UI advisory (CVE-2023-20198)", vulns: [iosxe], product: "IOS XE", vendor: "Cisco", origin: "advisory", age: 30, due: -3,
      description: "Cisco PSIRT advisory: privilege escalation through the IOS XE web UI. Upgrade and disable the HTTP server on every affected router.",
      progress: { "Core Network": "In Progress", "Capital Markets": "To Do" } },
    { title: "Ericsson and Nokia RAN security advisories (December)", vulns: [eriRan, nokRan], product: "RAN", vendor: "Ericsson, Nokia", origin: "advisory", age: 4, due: 26,
      description: "Two OEM advisories for RAN management interfaces. Each OEM delivers and installs its correction package on its own nodes.",
      progress: { "Ericsson (OEM)": "To Do", "Nokia (OEM)": "In Progress" } },
    { title: "Log4Shell remnants in BSS and cloud workloads (CVE-2021-44228)", vulns: [log4j], product: "Log4j", vendor: "Apache", origin: "manual", age: 75, due: -20,
      description: "Old Log4j 2 jars found by the last scans. Ericsson patches the charging nodes it maintains; the cloud and IT hosts are patched in house and by Accenture.",
      progress: { "Ericsson (OEM)": "Done", "Accenture (MSP)": "Done", internal: "Done" } },
    { title: "Juniper Junos J-Web advisory on edge routers (CVE-2024-21591)", vulns: [junos], product: "Junos OS", vendor: "Juniper Networks", origin: "advisory", age: 12, due: 9,
      description: "Juniper advisory for J-Web. Network engineering upgrades the core PE routers; Accenture runs the cloud edge routers.",
      progress: { "Accenture (MSP)": "Done", internal: "In Review" } },
  ];
  const cases: RemediationCase[] = [];
  const tickets: Ticket[] = [];
  let cn = 1000, tn = 120;
  const assetById = new Map(assets.map((a) => [a.id, a]));
  for (const s of seeds) {
    cn++;
    const id = `CASE-${cn}`;
    const assetIds = [...new Set(s.vulns.flatMap((v) => v.assetIds))];
    const maxCvss = Math.max(...s.vulns.map((v) => v.cvss));
    const lobs = [...new Set(assetIds.map((a) => assetById.get(a)!.lob))];
    const ouId = ouForLob(lobs[0]);
    const created = daysAgo(s.age);
    const c: RemediationCase = {
      id, title: s.title, product: s.product, vendor: s.vendor, vulnIds: s.vulns.map((v) => v.id), assetIds, origin: s.origin, description: s.description,
      priority: maxCvss >= 9.5 ? "Critical" : maxCvss >= 8.5 ? "High" : maxCvss >= 6 ? "Medium" : "Low",
      riskReduction: Math.round(assetIds.length * maxCvss * (s.vulns.some((v) => v.kev) ? 1.6 : 1) * 10) / 10,
      status: "open", ou: ouId, owner: OU_SEED.find((o) => o.id === ouId)?.ownerEmail ?? "tapasvi@telecomsec.io",
      lob: lobs.length === 1 ? lobs[0] : undefined, watchCves: s.vulns.filter((v) => v.cve.startsWith("CVE-")).map((v) => v.cve),
      createdAt: created, dueDate: daysFromNow(s.due),
      steps: [s.vulns[0].fix, "Each responsible party validates the fix on one node in its lab or UAT", `Roll out to the ${assetIds.length} affected nodes`, "Rescan to confirm the vulnerability is closed"],
    };
    // one ticket per (party, LOB)
    const groups = new Map<string, { party: string; lob: string; assets: Asset[] }>();
    for (const aid of assetIds) {
      const a = assetById.get(aid)!;
      const party = assetParty(a);
      const key = `${party}|${a.lob}`;
      if (!groups.has(key)) groups.set(key, { party, lob: a.lob, assets: [] });
      groups.get(key)!.assets.push(a);
    }
    let allDone = true;
    for (const g of groups.values()) {
      tn++;
      const tAssets = g.assets.map((a) => a.id);
      const tVulns = s.vulns.filter((v) => v.assetIds.some((x) => tAssets.includes(x))).map((v) => v.id);
      const st: TicketStatus = s.progress[g.party] ?? s.progress[g.lob] ?? "In Progress";
      if (st !== "Done") allDone = false;
      const label = g.party === INTERNAL_PARTY ? "Internal" : g.party;
      const lobOwner = LOBS_SEED.find((l) => l.name === g.lob)?.owner;
      const vendor = g.party !== INTERNAL_PARTY;
      const tCreated = daysAgo(Math.max(0.5, s.age - 1));
      const t: Ticket = {
        id: `VMT-${tn}`, title: `${id} · ${label}: ${s.title}${groups.size > 2 && !vendor ? ` (${g.lob})` : ""}`,
        descriptionHtml: `<p><strong>${label}${vendor ? "" : ` (${g.lob})`}: nodes in scope (${g.assets.length})</strong></p><ul>${g.assets.map((a) => `<li><p>${a.displayName}${a.oem ? ` · ${a.oem}` : ""}</p></li>`).join("")}</ul><p><strong>Remediation</strong></p><ol>${c.steps.map((x) => `<li><p>${x}</p></li>`).join("")}</ol>`,
        workflowId: g.lob === "Enterprise IT" ? "wf-snow" : g.lob === "Billing & BSS" ? "wf-bss" : "wf-uvm", status: st, resolution: st === "Done" ? "Fixed" : undefined,
        priority: c.priority === "Critical" ? "Highest" : (c.priority as Ticket["priority"]), assignee: vendor ? undefined : lobOwner, reporter: "tapasvi@telecomsec.io",
        caseId: id, vulnIds: tVulns, assetIds: tAssets, lob: g.lob, organization: vendor ? g.party : undefined, party: g.party,
        createdAt: tCreated, updatedAt: daysAgo(Math.max(0.2, s.age / 4)), dueDate: c.dueDate,
        comments: vendor && st !== "To Do" ? [{ id: uid("c"), author: g.party, at: daysAgo(Math.max(0.3, s.age / 3)), body: st === "Waiting on vendor" ? "Fix is in the next correction package; lab validation is booked." : st === "Done" ? "Rolled out in the agreed change window." : "Patch released; install guide attached to the advisory." }] : [],
        events: [
          { id: uid("e"), at: tCreated, actor: "tapasvi@telecomsec.io", text: `created by splitting ${id} into tickets per responsible party` },
          ...(vendor ? [{ id: uid("e"), at: tCreated, actor: "system", text: `shared with ${g.party} in the partner portal` }] : lobOwner ? [{ id: uid("e"), at: tCreated, actor: "system", text: `assigned to ${personName(lobOwner)}` }] : []),
          ...(st !== "To Do" ? [{ id: uid("e"), at: daysAgo(Math.max(0.2, s.age / 3)), actor: vendor ? g.party : lobOwner ?? "system", text: `moved to ${st}` }] : []),
        ],
      };
      // what the party has fixed so far
      const fixedShare = st === "Done" || st === "In Review" ? 1 : st === "In Progress" ? 0.4 : st === "Waiting on vendor" ? 0.2 : 0;
      const pairs = findings.filter((f) => tVulns.includes(f.vulnId) && tAssets.includes(f.assetId));
      pairs.slice(0, Math.round(pairs.length * fixedShare)).forEach((f) => { f.state = "fixed"; });
      tickets.push(t);
      s.vulns.forEach((v) => { if (tVulns.includes(v.id)) v.ticketIds.push(t.id); });
    }
    if (allDone) { c.status = "resolved"; c.closureReason = "patched"; }
    else if ([...groups.values()].every((g) => ["Done", "In Review"].includes(s.progress[g.party] ?? s.progress[g.lob] ?? ""))) c.status = "awaiting_verification";
    s.vulns.forEach((v) => {
      v.caseId = id;
      v.status = c.status === "resolved" ? "resolved" : "in_progress";
      if (c.status === "resolved") { v.resolution = "patched"; v.solutionStatus = "resolved"; }
    });
    cases.push(c);
  }
  cases.sort((a, b) => b.riskReduction - a.riskReduction);

  // A few tickets raised straight from a vulnerability, without a case.
  const statuses: TicketStatus[] = ["To Do", "In Progress", "In Progress", "Waiting on vendor", "In Review", "Done"];
  const loose = vulns.filter((v) => !v.caseId && v.status !== "resolved").sort((a, b) => b.cvss - a.cvss || a.id.localeCompare(b.id)).slice(0, 10);
  for (const v of loose) {
    tn++;
    const st = pick(cr, statuses);
    const assignee = pick(cr, PEOPLE)[1];
    const created = daysAgo(int(cr, 1, 60));
    const affected = v.assetIds.map((id) => assetById.get(id)!.displayName);
    const t: Ticket = {
      id: `VMT-${tn}`, title: `${v.fix.split(/ to | and |;/)[0]} (${v.cve})`,
      descriptionHtml: `<p><strong>Affected assets (${affected.length})</strong></p><ul>${affected.slice(0, 40).map((a) => `<li><p>${a}</p></li>`).join("")}</ul><p><strong>Remediation</strong></p><p>${v.fix}</p>`,
      workflowId: pick(cr, ["wf-uvm", "wf-uvm", "wf-snow", "wf-bss"]), status: st, resolution: st === "Done" ? "Patched" : undefined,
      priority: v.severity === "Critical" ? "Highest" : v.severity === "High" ? "High" : "Medium", assignee, reporter: "tapasvi@telecomsec.io",
      vulnIds: [v.id], assetIds: v.assetIds, lob: v.lob, createdAt: created, updatedAt: daysAgo(int(cr, 0, 5)), dueDate: daysFromNow(int(cr, -5, 40)),
      comments: [], events: [
        { id: uid("e"), at: created, actor: "tapasvi@telecomsec.io", text: `created the ticket for ${v.cve}` },
        { id: uid("e"), at: created, actor: "system", text: `assigned to ${personName(assignee)}` },
        ...(st !== "To Do" ? [{ id: uid("e"), at: daysAgo(int(cr, 0, 10)), actor: assignee, text: `moved to ${st}` }] : []),
      ],
    };
    tickets.push(t);
    v.ticketIds.push(t.id);
    v.status = "in_progress";
  }

  const ous: OrgUnit[] = OU_SEED.map((o) => ({
    ...o,
    assetCount: o.type === "Team" ? assets.filter((a) => a.ou === o.id).length : o.type === "Integration" ? assets.filter((a) => (a.sources as string[]).some((s) => o.name.startsWith(s.split(".")[0]))).length : int(r, 40, 180),
  }));
  return { assets, vulns, findings, cases, tickets, ous };
}

let world: World | undefined;
const W = () => (world ??= genWorld());

/* ============================== slices ============================== */
// Demo seed v3: cases are manual and split into tickets per responsible party. Browsers that kept the
// previous seed (one generated case per product, one ticket per case) start the remediation data over.
try {
  const KEY = "tsuvm.v2.demoSeed";
  if (window.localStorage.getItem(KEY) !== "3") {
    for (const k of ["vulns", "cases", "tickets", "rmCaseEvents", "rmCaseSteps", "rmPartnerSeedV2", "rmPartnerProgress", "rmVendorUpdates", "rmAttachments"]) window.localStorage.removeItem(`tsuvm.v2.${k}`);
    window.localStorage.setItem(KEY, "3");
  }
} catch { /* no storage (SSR, private mode) */ }
// Backend slices (live/sync.ts LIVE_SEEDS) say `live: () => []` too; sync supplies their live seed.
export const assetsSlice = createSlice<Asset[]>("assets", () => W().assets, { persist: false, live: () => [] });
export const findingsSlice = createSlice<Finding[]>("findings", () => W().findings, { persist: false, live: () => [] });
export const vulnsSlice = createSlice<Vulnerability[]>("vulns", () => W().vulns, { live: () => [] });
export const casesSlice = createSlice<RemediationCase[]>("cases", () => W().cases, { live: () => [] });
export const ticketsSlice = createSlice<Ticket[]>("tickets", () => W().tickets, { live: () => [] });
/** Org units (ownership routing): live mode starts with none; the user adds their own. */
export const ousSlice = createSlice<OrgUnit[]>("ous", () => W().ous, { live: () => [] });
export const lobsSlice = createSlice<Lob[]>("lobs", () => LOBS_SEED, { live: () => [] });

export const workflowsSlice = createSlice<TicketWorkflow[]>("workflows", () => [
  { id: "wf-uvm", name: "UVM Test", system: "Jira", project: "VMT", issueType: "Task", createdAt: daysAgo(120) },
  { id: "wf-snow", name: "Workplace IT incidents", system: "ServiceNow", project: "VULN", issueType: "Incident", createdAt: daysAgo(90) },
  { id: "wf-bss", name: "BSS change requests", system: "Jira", project: "BSSCR", issueType: "Change", createdAt: daysAgo(40) },
  { id: "wf-internal", name: "Internal tracker", system: "Internal", project: "INT", issueType: "Ticket", createdAt: daysAgo(300) },
], { live: () => [] });

export const DEFAULT_RISK: RiskConfig = {
  impactWeight: 0.4, kevEnabled: true, kevFloor: 0.75, exposedMultiplier: 1.2,
  criticalityMultipliers: { "1": 0.6, "2": 0.75, "3": 0.9, "4": 1.0, "5": 1.1 },
  controlDiscount: 0.15, contextCap: 1.5, threshold: 0.6,
  planThresholds: { critical: 1.5, high: 0.5, medium: -0.5 }, ownershipNamespace: "Team",
  maturityBoost: { Weaponized: 0.15, PoC: 0.05, Unproven: -0.1 },
  useNodeTypes: true,
  blastRadius: { enabled: true, max: 0.15, cap: 40 },
  envWeights: { prod: 1, uat: 0.8, dev: 0.6 },
  lobWeights: {},
  exceptionDiscount: 0.2,
  slaEnabled: true, slaBoost: 0.08, softCeiling: true,
};
/** Saved config merged over the defaults, so configs saved before a field existed keep working. */
export function withRiskDefaults(saved?: Partial<RiskConfig> | null): RiskConfig {
  // "advancedWeightRules" was retired: its rules became the vendor & site adjustments of node types.
  const { advancedWeightRules: _retired, ...s } = (saved ?? {}) as Partial<RiskConfig> & { advancedWeightRules?: boolean };
  return {
    ...DEFAULT_RISK, ...s,
    criticalityMultipliers: { ...DEFAULT_RISK.criticalityMultipliers, ...(s.criticalityMultipliers ?? {}) },
    planThresholds: { ...DEFAULT_RISK.planThresholds, ...(s.planThresholds ?? {}) },
    maturityBoost: { ...DEFAULT_RISK.maturityBoost, ...(s.maturityBoost ?? {}) },
    blastRadius: { ...DEFAULT_RISK.blastRadius, ...(s.blastRadius ?? {}) },
    envWeights: { ...DEFAULT_RISK.envWeights, ...(s.envWeights ?? {}) },
    lobWeights: { ...(s.lobWeights ?? {}) },
  };
}
// v3 key: seeded from a config saved under the old key (merged over the new defaults).
export const riskSlice = createSlice<RiskConfig>("risk.v3", () => {
  let old: Partial<RiskConfig> | undefined;
  try { const raw = window.localStorage.getItem("tsuvm.v2.risk"); old = raw ? JSON.parse(raw) : undefined; } catch { /* no storage */ }
  return withRiskDefaults(old);
}, { live: () => ({ ...DEFAULT_RISK }) });

export const usersSlice = createSlice<User[]>("users", () => [
  ...PEOPLE.map(([name, email], i) => ({ id: `u-${i + 1}`, name, email, role: (i === 0 ? "admin" : i < 4 ? "analyst" : i < 9 ? "analyst" : "viewer") as Role, lobScope: i > 3 && i < 9 ? [LOBS_SEED[(i - 3) % 6].name] : [], authSource: (i % 3 === 0 ? "sso" : i % 3 === 1 ? "ldap" : "local") as User["authSource"], active: i !== 11, lastLogin: daysAgo(i * 0.7) })),
  { id: "u-oem-1", name: "Ericsson PSIRT", email: "psirt@ericsson.example", role: "oem", organization: "Ericsson (OEM)", lobScope: [], authSource: "local", active: true, lastLogin: daysAgo(2) },
  { id: "u-oem-2", name: "Nokia Support", email: "support@nokia.example", role: "oem", organization: "Nokia (OEM)", lobScope: [], authSource: "local", active: true, lastLogin: daysAgo(6) },
  { id: "u-msp-1", name: "Accenture SOC", email: "soc@accenture.example", role: "msp", organization: "Accenture (MSP)", lobScope: [], authSource: "local", active: true, lastLogin: daysAgo(1) },
], { live: () => [] });

export const notificationsSlice = createSlice<AppNotification[]>("notifications", () => [
  { id: "n1", title: "New KEV entry matches 14 assets", body: "CVE-2025-24813 (Apache Tomcat) was added to the CISA KEV catalog.", at: daysAgo(0.05), read: false, link: "/vulnerabilities", tone: "crit" },
  { id: "n2", title: "VMT-124 moved to In Review", body: "Priya Nair marked the FortiOS upgrade ready for verification.", at: daysAgo(0.3), read: false, link: "/remediation/tickets", tone: "info" },
  { id: "n3", title: "Wiz sync finished", body: "1,412 findings ingested, 38 new unique vulnerabilities.", at: daysAgo(0.8), read: false, link: "/integrations", tone: "low" },
  { id: "n4", title: "3 cases are past their due date", body: "Packet Core Ops owns 2 of them.", at: daysAgo(1.2), read: true, link: "/remediation", tone: "high" },
  { id: "n5", title: "Alert rule fired: Internet-exposed critical", body: "6 new matches since yesterday.", at: daysAgo(1.9), read: true, link: "/alerts", tone: "crit" },
], { live: () => [] });
export const activitySlice = createSlice<ActivityItem[]>("activity", () => [
  { id: "a1", at: daysAgo(0.02), actor: "system", text: "Rescored 132 vulnerabilities after the EPSS daily update" },
  { id: "a2", at: daysAgo(0.2), actor: "priya.nair@telecomsec.io", text: "moved VMT-124 to In Review" },
  { id: "a3", at: daysAgo(0.6), actor: "system", text: "Wiz sync finished: 1,412 findings" },
  { id: "a4", at: daysAgo(1.1), actor: "tapasvi@telecomsec.io", text: "raised the KEV floor to 0.90" },
  { id: "a5", at: daysAgo(1.6), actor: "sam.chen@telecomsec.io", text: "accepted risk on SSH weak MAC algorithms (12 assets)" },
], { live: () => [] });
export function logActivity(text: string, actor = currentUser(), link?: string) {
  activitySlice.set((l) => [{ id: uid("a"), at: new Date().toISOString(), actor, text, link }, ...l].slice(0, 200));
}

/** The signed-in demo user and the role they are viewing as (admin by default). */
export const sessionSlice = createSlice<{ userEmail: string; viewAs: Role; organization?: string; /** Live mode: the signed-in user's display name and LOB scope. */ userName?: string; lobScope?: string[]; live?: boolean }>("session", () => ({ userEmail: "tapasvi@telecomsec.io", viewAs: "admin" }), { live: () => ({ userEmail: "", viewAs: "viewer" as Role, live: true }) });

/* ============================== risk ============================== */
/**
 * One line of a score explanation. `effect` is how many points (0–100 scale) the factor added (+) or
 * removed (−), applying the factors in the order listed; the effects add up to the final score.
 */
export interface RiskFactor { key: string; label: string; value: string; effect: number; layer: "threat" | "context" | "controls" | "time" }
export interface RiskBreakdown {
  threat: number; context: number; controls: number; risk: number; prioritized: boolean;
  criticality: number; exposed: boolean; kevFloorApplied: boolean; passingControls: number;
  /** Impact/likelihood blend before exploit maturity and the KEV floor. */
  threatBase: number;
  maturity: Vulnerability["exploitMaturity"];
  maturityBoost: number;
  /** Where the dominant asset's criticality came from (node type, OEM override, asset override…). */
  criticalitySource: string;
  nodeType?: string;
  /** The affected asset with the highest context (criticality × weight × exposure × environment). */
  dominantAssetId?: string;
  /** Node type business-impact weight × vendor & site adjustments, for the dominant asset. */
  businessWeight: number;
  affectedAssets: number;
  blastFactor: number;
  environment: "prod" | "uat" | "dev" | "none";
  envFactor: number;
  lobWeight: number;
  contextCapped: boolean;
  edrAll: boolean;
  exception: boolean;
  /** Time layer multiplier (SLA breach boost). */
  time: number;
  ageDays: number;
  slaDays: number;
  slaBreached: boolean;
  factors: RiskFactor[];
}

/* ---- inputs that live outside the risk config: node types, adjustments, SLA, exceptions ---- */
export interface ExceptionLike { vulnIds: string[]; status: string; expiresAt: string }
interface ExceptionSource { get: () => ExceptionLike[]; subscribe: (fn: () => void) => () => void }
let excSource: ExceptionSource | undefined;
const EMPTY_EXC: ExceptionLike[] = [];
/** The remediation exceptions slice is registered at startup (by the settings area) so that core
 *  does not import the remediation module. Approved, unexpired exceptions discount the score. */
export function registerExceptionSource(src: ExceptionSource) { excSource = src; ctxCache = undefined; scoredCache = undefined; }
const excSnapshot = () => excSource?.get() ?? EMPTY_EXC;
const excSubscribe = (fn: () => void) => excSource?.subscribe(fn) ?? (() => {});

export interface ScoreContext {
  crit: ReturnType<typeof buildCritIndex>;
  adjustments: ReturnType<typeof critAdjustmentsSlice.get>;
  sla: ReturnType<typeof slaSlice.get>;
  slaByLob: Map<string, ReturnType<typeof slaOverridesSlice.get>[number]>;
  exceptions: Set<string>;
  assetInfo: WeakMap<Asset, { res: CritResolution; adj: number }>;
}
let ctxCache: { deps: unknown[]; ctx: ScoreContext } | undefined;
/** Shared scoring inputs, rebuilt only when one of the underlying slices changes. */
export function getScoreContext(): ScoreContext {
  noteCritBaseline(assetsSlice.get());
  const deps: unknown[] = [nodeTypesSlice.get(), nodeTypePolicySlice.get(), assetCritPinsSlice.get(), critAdjustmentsSlice.get(), slaSlice.get(), slaOverridesSlice.get(), excSnapshot()];
  if (ctxCache && ctxCache.deps.every((d, i) => d === deps[i])) return ctxCache.ctx;
  const now = Date.now();
  const exceptions = new Set<string>();
  for (const e of excSnapshot()) if (e.status === "approved" && new Date(e.expiresAt).getTime() > now) e.vulnIds.forEach((id) => exceptions.add(id));
  const ctx: ScoreContext = {
    crit: buildCritIndex(nodeTypesSlice.get(), nodeTypePolicySlice.get(), assetCritPinsSlice.get()),
    adjustments: critAdjustmentsSlice.get(), sla: slaSlice.get(),
    slaByLob: new Map(slaOverridesSlice.get().map((o) => [o.lob, o])),
    exceptions, assetInfo: new WeakMap(),
  };
  ctxCache = { deps, ctx };
  return ctx;
}
function infoOf(a: Asset, ctx: ScoreContext) {
  let i = ctx.assetInfo.get(a);
  if (!i) { i = { res: resolveCriticality(a, ctx.crit), adj: adjustmentWeight(a, ctx.adjustments) }; ctx.assetInfo.set(a, i); }
  return i;
}
/** Effective criticality and business weight of an asset under a risk configuration. */
export function assetCriticality(a: Asset, cfg: RiskConfig = riskSlice.get(), ctx: ScoreContext = getScoreContext()) {
  const { res, adj } = infoOf(a, ctx);
  const useNt = cfg.useNodeTypes !== false;
  const level = useNt ? res.level : a.criticality;
  const typeWeight = useNt ? res.typeWeight : 1;
  /** Vendor & site adjustments (part of the node type business-impact model). */
  const adjWeight = adj;
  return {
    level, typeWeight, adjWeight, businessWeight: Math.round(typeWeight * adjWeight * 100) / 100,
    source: useNt ? res.source : "own", sourceLabel: useNt ? CRIT_SOURCE_LABEL[res.source] : "Asset's own value",
    nodeType: res.nodeType, classified: res.classified,
  };
}
export function slaDaysFor(v: Vulnerability, ctx: ScoreContext = getScoreContext()): number {
  const o = ctx.slaByLob.get(v.lob) ?? ctx.sla;
  return v.severity === "Critical" ? o.critical : v.severity === "High" ? o.high : v.severity === "Medium" ? o.medium : o.low;
}

/** Above the knee, scores approach 100 smoothly instead of piling up at 100, so the worst stay ranked. */
export const SOFT_KNEE = 0.8;
const SOFT_SCALE = 0.6;
export function softCeil(raw: number): number {
  if (raw <= SOFT_KNEE) return Math.max(0, raw);
  return SOFT_KNEE + (1 - SOFT_KNEE) * (1 - Math.exp(-(raw - SOFT_KNEE) / SOFT_SCALE));
}
const ENV_LABEL = { prod: "Production", uat: "UAT", dev: "Development", none: "No assets" } as const;
const pctStr = (x: number) => `${Math.round(x * 100)}%`;
const mult = (x: number) => `×${x.toFixed(2)}`;
const signedPct = (x: number) => (x === 0 ? "no boost" : `${x > 0 ? "+" : "−"}${Math.round(Math.abs(x) * 100)}%`);

/**
 * Four-layer risk, kept 0–1 internally (screens show it out of 100):
 *   threat   = impact/likelihood blend × (1 + exploit-maturity boost), raised to the KEV floor
 *   context  = criticality × business weight × exposure × blast radius × environment × LOB, capped
 *   controls = (1 − EDR discount) × (1 − exception discount)
 *   time     = 1 + SLA-breach boost
 *   risk     = threat × context × controls × time, softly compressed above 80 (or capped at 100)
 */
export function scoreVuln(v: Vulnerability, assetsById: Map<string, Asset>, cfgIn: RiskConfig, ctx: ScoreContext = getScoreContext()): RiskBreakdown {
  const cfg = cfgIn.maturityBoost && cfgIn.envWeights && cfgIn.blastRadius ? cfgIn : withRiskDefaults(cfgIn);
  const factors: RiskFactor[] = [];
  let shown = 0; // running score in points, as already attributed
  const step = (key: string, label: string, value: string, layer: RiskFactor["layer"], running: number) => {
    const pts = Math.round(running * 100);
    factors.push({ key, label, value, effect: pts - shown, layer });
    shown = pts;
  };

  /* threat */
  const impactNorm = Math.min(1, v.impact / 6);
  const threatBase = cfg.impactWeight * impactNorm + (1 - cfg.impactWeight) * v.epss;
  step("threat", "Impact and likelihood", `impact ${v.impact.toFixed(1)}/6 · EPSS ${pctStr(v.epss)} (${pctStr(cfg.impactWeight)} / ${pctStr(1 - cfg.impactWeight)})`, "threat", threatBase);
  const maturityBoost = cfg.maturityBoost[v.exploitMaturity] ?? 0;
  let threat = Math.max(0, Math.min(1, threatBase * (1 + maturityBoost)));
  step("maturity", "Exploit maturity", `${v.exploitMaturity} · ${signedPct(maturityBoost)}`, "threat", threat);
  let kevFloorApplied = false;
  if (cfg.kevEnabled && v.kev && threat < cfg.kevFloor) { threat = cfg.kevFloor; kevFloorApplied = true; }
  step("kev", "CISA KEV", !v.kev ? "Not listed" : !cfg.kevEnabled ? "Listed · floor off" : kevFloorApplied ? `Listed · raised to the floor of ${Math.round(cfg.kevFloor * 100)}` : "Listed · already above the floor", "threat", threat);

  /* context: each affected asset gets criticality × business weight × exposure × environment; the
     asset with the highest product drives the score (it is the one an attacker would go for). */
  let n = 0, devices = 0, edrDevices = 0, exposedCount = 0;
  let best: { ac: ReturnType<typeof assetCriticality>; a: Asset; crit: number; exp: number; env: number; total: number } | undefined;
  for (const id of v.assetIds) {
    const a = assetsById.get(id); if (!a) continue;
    n++;
    if (a.public) exposedCount++;
    if (a.class === "UnifiedDevice") { devices++; if (a.edrInstalled ?? a.protected === "Protected") edrDevices++; }
    const ac = assetCriticality(a, cfg, ctx);
    const crit = cfg.criticalityMultipliers[String(ac.level)] ?? 1;
    const exp = a.public ? cfg.exposedMultiplier : 1;
    const env = cfg.envWeights[a.environment] ?? 1;
    const total = crit * ac.businessWeight * exp * env;
    if (!best || total > best.total || (total === best.total && ac.level > best.ac.level)) best = { ac, a, crit, exp, env, total };
  }
  const exposed = exposedCount > 0;
  const criticality = best?.ac.level ?? 1;
  const critMult = best?.crit ?? 1;
  const businessWeight = best?.ac.businessWeight ?? 1;
  const expMult = best?.exp ?? 1;
  const envFactor = best?.env ?? 1;
  const env: RiskBreakdown["environment"] = best?.a.environment ?? "none";
  const blastFactor = cfg.blastRadius.enabled && n > 1 ? 1 + cfg.blastRadius.max * Math.min(1, Math.log(n) / Math.log(Math.max(2, cfg.blastRadius.cap))) : 1;
  const lobWeight = cfg.lobWeights[v.lob] ?? 1;
  const who = best ? ` on ${best.a.displayName}` : "";
  let run = threat;
  run *= critMult;
  step("criticality", "Asset criticality", best ? `Level ${criticality}${who} · ${best.ac.sourceLabel}${best.ac.nodeType ? ` (${best.ac.nodeType})` : ""} · ${mult(critMult)}` : "No affected assets found", "context", run);
  run *= businessWeight;
  step("weight", "Business-impact weight", best ? `${mult(businessWeight)}${best.ac.adjWeight !== 1 ? ` (node type ${mult(best.ac.typeWeight)} · vendor & site ${mult(best.ac.adjWeight)})` : best.ac.classified || !best.ac.nodeType ? "" : " (unclassified node type)"}` : "—", "context", run);
  run *= expMult;
  const otherExposed = exposedCount - (best?.a.public ? 1 : 0);
  step("exposure", "Internet exposure", best?.a.public ? `Exposed · ${mult(expMult)}` : `Not exposed${otherExposed > 0 ? ` (${otherExposed} other affected asset${otherExposed === 1 ? " is" : "s are"})` : ""}`, "context", run);
  run *= envFactor;
  step("environment", "Environment", `${ENV_LABEL[env]}${envFactor !== 1 ? ` · ${mult(envFactor)}` : ""}`, "context", run);
  run *= blastFactor;
  step("blast", "Blast radius", `${n} affected asset${n === 1 ? "" : "s"}${blastFactor !== 1 ? ` · ${mult(blastFactor)}` : ""}`, "context", run);
  run *= lobWeight;
  step("lob", "Line of business", `${v.lob}${lobWeight !== 1 ? ` · ${mult(lobWeight)}` : ""}`, "context", run);
  const contextRaw = critMult * businessWeight * expMult * envFactor * blastFactor * lobWeight;
  const contextCapped = contextRaw > cfg.contextCap;
  const context = Math.min(cfg.contextCap, contextRaw);
  if (contextCapped) { run = threat * context; step("cap", "Context cap", `Capped at ${mult(cfg.contextCap)} (was ${mult(contextRaw)})`, "context", run); }

  /* controls */
  const edrAll = devices > 0 && edrDevices === devices;
  const edrMult = edrAll ? 1 - cfg.controlDiscount : 1;
  run *= edrMult;
  step("edr", "EDR coverage", devices === 0 ? "No devices affected" : edrAll ? `EDR on all ${devices} device${devices === 1 ? "" : "s"} · −${pctStr(cfg.controlDiscount)}` : `EDR missing on ${devices - edrDevices} of ${devices}`, "controls", run);
  const exception = ctx.exceptions.has(v.id);
  const excMult = exception ? 1 - cfg.exceptionDiscount : 1;
  run *= excMult;
  step("exception", "Risk exception", exception ? `Approved exception active · −${pctStr(cfg.exceptionDiscount)}` : "None", "controls", run);
  const controls = edrMult * excMult;
  const passingControls = (edrAll ? 1 : 0) + (exception ? 1 : 0);

  /* time */
  const ageDays = Math.max(0, Math.floor((NOW - new Date(v.firstSeen).getTime()) / DAY));
  const slaDays = slaDaysFor(v, ctx);
  const slaBreached = v.status !== "resolved" && ageDays > slaDays;
  const time = cfg.slaEnabled && slaBreached ? 1 + cfg.slaBoost : 1;
  run *= time;
  step("sla", "Age vs SLA", `${ageDays} days open · ${v.severity} SLA ${slaDays} days${slaBreached ? (cfg.slaEnabled ? ` · breached, +${pctStr(cfg.slaBoost)}` : " · breached (boost off)") : ""}`, "time", run);

  const raw = threat * context * controls * time;
  const risk = cfg.softCeiling ? softCeil(raw) : Math.min(1, raw);
  if (risk !== raw) step("ceiling", cfg.softCeiling ? "Soft ceiling" : "Score ceiling", cfg.softCeiling ? `${Math.round(raw * 100)} compressed to ${Math.round(risk * 100)} (scores above ${SOFT_KNEE * 100} approach 100)` : `${Math.round(raw * 100)} capped at 100`, "time", risk);

  return {
    threat, context, controls, risk, prioritized: risk >= cfg.threshold, criticality, exposed, kevFloorApplied, passingControls,
    threatBase, maturity: v.exploitMaturity, maturityBoost, criticalitySource: best?.ac.sourceLabel ?? "—", nodeType: best?.ac.nodeType, businessWeight, dominantAssetId: best?.a.id,
    affectedAssets: n, blastFactor, environment: env, envFactor, lobWeight, contextCapped, edrAll, exception,
    time, ageDays, slaDays, slaBreached, factors,
  };
}

export type ScoredVuln = Vulnerability & { score: RiskBreakdown };

const LIVE_LAYER: Record<string, RiskFactor["layer"]> = {
  exposure_adj: "context", edr: "controls",
  exploit: "threat", exploitability: "threat", epss: "threat", cvss: "threat", kev: "threat", exprt: "threat", cve_risk: "threat", evidence: "threat", threat: "threat", intel: "threat",
  node: "context", node_criticality: "context", criticality: "context", host_count: "context", hosts: "context", exposure: "context", blast: "context", lob: "context",
  control: "controls", controls: "controls", compensating: "controls", exception: "controls",
  age: "time", sla: "time",
};
const liveLayer = (key: string): RiskFactor["layer"] => LIVE_LAYER[key] ?? LIVE_LAYER[key.split("_")[0]] ?? (/control/.test(key) ? "controls" : /node|host|asset|crit/.test(key) ? "context" : /age|sla|time/.test(key) ? "time" : "threat");
/**
 * Live mode: the backend's score is the score. The local model still supplies the context fields the
 * screens show (criticality, exposure, EDR), but risk, the prioritized flag and the factor list come
 * from the backend's weighted signals (each signal's points out of 100).
 */
function liveBreakdown(v: Vulnerability, local: RiskBreakdown, cfg: RiskConfig): RiskBreakdown {
  const live = v.live!;
  const factors = liveFactors(live);
  const risk = Math.max(0, Math.min(1, (live.score ?? 0) / 100));
  const threatPts = factors.filter((f) => f.layer === "threat").reduce((s2, f) => s2 + f.effect, 0);
  const bd = live.breakdown as { base_score?: number; node_criticality?: { value: number; source: string }; context?: { exposed_hosts?: number; edr_hosts?: number; affected_hosts?: number; sla_breached?: boolean; age_days?: number } };
  const nc = bd.node_criticality;
  const ctx = bd.context;
  const base = typeof bd.base_score === "number" && bd.base_score > 0 ? bd.base_score : undefined;
  return {
    ...local,
    risk,
    // Same rule as the backend's prioritized tab: at or above the threshold, still open, not excepted.
    prioritized: live.score !== null && risk >= cfg.threshold && v.status !== "resolved" && !live.exception,
    threat: Math.max(0, Math.min(1, threatPts / 100)),
    context: base && live.score !== null ? live.score / base : 1,
    controls: 1,
    time: 1,
    criticality: nc ? Math.max(1, Math.min(5, Math.ceil(nc.value / 2))) : local.criticality,
    criticalitySource: nc ? `${nc.source.replace(/_/g, " ")} · ${nc.value}/10` : local.criticalitySource,
    nodeType: live.nodeType || local.nodeType,
    exposed: ctx?.exposed_hosts !== undefined ? ctx.exposed_hosts > 0 : local.exposed,
    edrAll: ctx?.edr_hosts !== undefined && ctx.affected_hosts ? ctx.edr_hosts >= ctx.affected_hosts : local.edrAll,
    slaBreached: ctx?.sla_breached ?? local.slaBreached,
    ageDays: ctx?.age_days ?? local.ageDays,
    affectedAssets: Math.max(local.affectedAssets, live.hostCount),
    factors,
  };
}
/**
 * The backend's score as factor lines in points: each weighted signal's points (they add up to the
 * base score), then each applied adjustment (exposure, EDR, controls, SLA…) as the points its
 * multiplier added or removed, then the 0–100 cap.
 */
export function liveFactors(live: LiveVulnInfo): RiskFactor[] {
  const bd = live.breakdown as { contributions?: { key: string; label: string; points: number; detail: string; weight: number }[]; base_score?: number; adjustments?: { key: string; label: string; detail: string; factor: number; applied: boolean }[] };
  const factors: RiskFactor[] = [];
  let running = 0;
  for (const c of bd.contributions ?? []) { factors.push({ key: c.key, label: c.label, value: c.detail || `${Math.round(c.points)} of ${Math.round(c.weight)} points`, effect: c.points, layer: liveLayer(c.key) }); running += c.points; }
  if (typeof bd.base_score === "number") running = bd.base_score;
  for (const a of bd.adjustments ?? []) {
    if (!a.applied || a.factor === 1) { factors.push({ key: a.key, label: a.label, value: a.detail, effect: 0, layer: liveLayer(a.key) }); continue; }
    const next = running * a.factor;
    factors.push({ key: a.key, label: a.label, value: `${a.detail} · ×${a.factor.toFixed(2)}`, effect: next - running, layer: liveLayer(a.key) });
    running = next;
  }
  if (live.score !== null && factors.length && Math.abs(running - live.score) >= 0.5) {
    factors.push({ key: "cap", label: running > live.score ? "Score ceiling" : "Rounding", value: `${Math.round(running)} → ${Math.round(live.score)}`, effect: live.score - running, layer: "time" });
  }
  if (live.score === null) factors.push({ key: "unscored", label: "Not scored yet", value: "Run prioritization on the backend to score it", effect: 0, layer: "threat" });
  return factors;
}
let scoredCache: { v: unknown; a: unknown; c: unknown; x: unknown; out: ScoredVuln[] } | undefined;
export function scoreAll(vulns: Vulnerability[], assets: Asset[], cfg: RiskConfig): ScoredVuln[] {
  noteCritBaseline(assets);
  const ctx = getScoreContext();
  if (scoredCache && scoredCache.v === vulns && scoredCache.a === assets && scoredCache.c === cfg && scoredCache.x === ctx) return scoredCache.out;
  const byId = assetMapFor(assets);
  const out = vulns.map((v) => ({ ...v, score: v.live ? liveBreakdown(v, scoreVuln(v, byId, cfg, ctx), cfg) : scoreVuln(v, byId, cfg, ctx) }));
  scoredCache = { v: vulns, a: assets, c: cfg, x: ctx, out };
  return out;
}
/** Hook: every vulnerability with its live risk score under the current configuration. Re-renders when
 *  the risk config, node types, vendor & site adjustments, SLA policy or exceptions change. */
export function useScoredVulns(): ScoredVuln[] {
  const v = vulnsSlice.use(); const a = assetsSlice.use(); const c = riskSlice.use();
  nodeTypesSlice.use(); nodeTypePolicySlice.use(); assetCritPinsSlice.use(); critAdjustmentsSlice.use(); slaSlice.use(); slaOverridesSlice.use();
  useSyncExternalStore(excSubscribe, excSnapshot, excSnapshot);
  return scoreAll(v, a, c);
}
export function useAssetMap(): Map<string, Asset> {
  const a = assetsSlice.use();
  return assetMapFor(a);
}
let amCache: { a: Asset[]; m: Map<string, Asset> } | undefined;
function assetMapFor(a: Asset[]) { if (amCache?.a === a) return amCache.m; const m = new Map(a.map((x) => [x.id, x])); amCache = { a, m }; return m; }

/** Overall portfolio risk 0-10: weighted mean of the top-decile open risk scores. */
export function portfolioRisk(scored: ScoredVuln[]) {
  const open = scored.filter((v) => v.status !== "resolved").map((v) => v.score.risk).sort((a, b) => b - a);
  if (!open.length) return 0;
  const top = open.slice(0, Math.max(5, Math.ceil(open.length * 0.1)));
  return Math.round((top.reduce((s, x) => s + x, 0) / top.length) * 100) / 10;
}
/** The same portfolio risk on the 0–100 scale every screen uses. */
export function portfolioRisk100(scored: ScoredVuln[]) { return Math.round(portfolioRisk(scored) * 10); }

/* ============================== formatting ============================== */
export function ago(iso?: string) {
  if (!iso) return "—";
  const d = (NOW - new Date(iso).getTime()) / DAY;
  const abs = Math.abs(d);
  const fut = d < 0;
  const s = abs < 1 / 24 ? `${Math.max(1, Math.round(abs * 1440))} min` : abs < 1 ? `${Math.round(abs * 24)} hours` : abs < 30 ? `${Math.round(abs)} day${Math.round(abs) === 1 ? "" : "s"}` : abs < 365 ? `${Math.round(abs / 30)} month${Math.round(abs / 30) === 1 ? "" : "s"}` : `${Math.round(abs / 365)} year${Math.round(abs / 365) === 1 ? "" : "s"}`;
  return fut ? `in ${s}` : `${s} ago`;
}
export function fmtDate(iso?: string) {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}
export function compact(n: number) {
  return n >= 1000 ? `${(n / 1000).toFixed(n >= 10000 ? 0 : 1).replace(/\.0$/, "")}K` : String(n);
}
export const SEV_ORDER: Record<Severity, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 };
export const RESOLUTION_LABEL: Record<VulnResolution, string> = { patched: "Patched", risk_accepted: "Risk accepted", not_exploitable: "Not exploitable", false_positive: "False positive", mitigated: "Mitigated" };
export const STATUS_LABEL: Record<VulnStatus, string> = { open: "Open", in_progress: "In progress", resolved: "Resolved" };
export const CASE_STATUS_LABEL: Record<CaseStatus, string> = { open: "Open", awaiting_verification: "Awaiting verification", resolved: "Resolved" };
export const CLOSURE_LABEL: Record<ClosureReason, string> = { patched: "Patched", compensating_control: "Compensating control in place", accepted_risk: "Accepted risk", false_positive: "False positive" };

/** Risk is kept as 0–1 internally; every screen shows it as a score out of 100. */
export function riskPct(r: number): number { return Math.round(Math.max(0, Math.min(1, r)) * 100 + 1e-9); } // epsilon: 0.565*100 is 56.4999…
export function fmtRisk(r: number): string { return String(riskPct(r)); }
