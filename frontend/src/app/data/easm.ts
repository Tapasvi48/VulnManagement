/**
 * External ASM data layer (owner: easm area).
 *
 * Modelled on the Aether EASM SQLite schema (easm/db.py): targets (seeds), scans + phases + command artifacts,
 * engine failures, remote scanner nodes, hosts, ports, web services, TLS certificates, findings (vulns), baseline +
 * changes, alerts + delivery, sub-domains, DNS records, takeovers, identities, leaked credentials, remediation actions,
 * attribution candidates, validation campaigns, scan policies and settings.
 *
 * Demo mode (no EASM server URL): deterministic seed data in slices, with a scan simulator.
 * Connected mode: live/easm.ts maps the real /api/easm routes onto these types (pages/easm/store.ts picks the source).
 *
 * Host identity is (surface, LOB, IP) for internal seeds and the IP for external ones. Console assets are linked by
 * IP *within the host's LOB*; assets are never merged by IP, and an IP that maps to several assets is shown as ambiguous.
 */
import { createSlice, isLiveMode, uid } from "./store";
import { mulberry32, pick, int, chance, sample, NOW, DAY, daysAgo, daysFromNow, type Rng } from "./rng";
import { assetsSlice, lobsSlice, LOBS_SEED, type Asset, type Lob } from "./core";

/* =========================================================================================== types */
export type EaSev = "critical" | "high" | "medium" | "low" | "info";
export const SEVS: EaSev[] = ["critical", "high", "medium", "low", "info"];
export const SEV_RANK: Record<EaSev, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
export type TargetKind = "cidr" | "range" | "ip" | "host" | "domain" | "asn";
export type ScanProfile = "fast" | "standard" | "thorough";
export type ScanMode = "passive" | "fast" | "full" | "nessus" | "openvas";

export interface EaTarget {
  id: string; label: string; kind: TargetKind; value: string; owner: string; lob: string; tags: string[];
  enabled: boolean; scheduleMinutes: number; maxIps: number; profile: ScanProfile; surface: "external" | "internal";
  scannerId?: string; note: string; createdAt: string; createdBy: string; scopeSize: number;
  lastScanAt?: string; lastScanId?: string; lastScanStatus?: string; expandedFrom?: string;
  /** Rapid7-style seed state: an allowed seed is scanned; a blocked seed is kept (with a reason) and never receives packets. */
  status?: "allowed" | "blocked"; blockReason?: string; source?: "manual" | "attribution" | "asn" | "import" | "api";
}
export interface ScanPhase { key: PhaseKey; label: string; status: "pending" | "running" | "done" | "skipped" | "failed"; engines: string[]; durationMs?: number; found?: number }
export interface ScanLog { at: string; phase: PhaseKey; level: "info" | "warn" | "error"; text: string }
export interface ScanArtifact { id: string; phase: PhaseKey; tool: string; command: string; exitCode: number; durationMs: number; bytesOut: number; truncated: boolean; timedOut: boolean; output: string; ip?: string }
export interface EaScan {
  id: string; num: number; targetId?: string; scope: string; mode: ScanMode; deep: boolean; policy: "ondemand" | "weekly";
  trigger: "manual" | "schedule" | "seed-added" | "weekly" | "remote";
  status: "queued" | "running" | "completed" | "failed" | "cancelled"; startedAt: string; finishedAt?: string;
  progress: number; phases: ScanPhase[]; ipsTotal: number; ipsUp: number; portsFound: number; vulnsFound: number; changes: number;
  nodeId: string; message: string; skipped: { engine: string; reason: string }[]; logs: ScanLog[]; artifacts: ScanArtifact[]; assetIps?: string[];
}
export interface EngineFailure { id: string; scanId: string; targetId?: string; ip: string; engine: string; error: string; status: "failed" | "retrying" | "resolved"; attempts: number; at: string }
export interface ScannerNode {
  id: string; name: string; status: "online" | "busy" | "offline"; version: string; lastSeen?: string; lastIp?: string; tokenHint: string;
  createdAt: string; createdBy: string; queue: number; site: string; note: string; builtIn?: boolean; os: string; cpu: number; maxConcurrent: number;
}
export interface HostIntel {
  vt?: { malicious: number; suspicious: number; harmless: number; undetected: number; at: string };
  internetdb?: { ports: number[]; cpes: string[]; tags: string[]; vulns: string[] };
  rdap?: { netname: string; handle: string; registry: string; range: string; abuse: string; updated: string };
  bgp?: { prefix: string; asn: string; holder: string; peers: number; visible: boolean };
}
export type TestingStatus = "approved" | "not-reviewed" | "rejected" | "not-approved" | "saas" | "unknown";
export type Validation = "validated" | "likely" | "unvalidated" | "false-positive";
export type Attribution = "owned" | "third-party" | "out-of-scope" | "unverified";
export interface EaHost {
  id: string; ip: string; targetId: string; surface: "external" | "internal"; hostname: string; os: string; up: boolean;
  firstSeen: string; lastSeen: string; risk: number; asn: string; asnHolder: string; netname: string; country: string; org: string;
  cloud?: string; cdn?: string; watched: boolean; owner?: string; lob?: string; tags: string[]; attribution: Attribution; intel: HostIntel; role: string;
  testing?: TestingStatus; criticality?: number;
}
export interface EaPort {
  id: string; hostId: string; ip: string; port: number; proto: "tcp" | "udp" | "sctp"; service: string; product: string; version: string;
  state: "open" | "closed"; firstSeen: string; lastSeen: string; baselined: boolean; risk: number; banner?: string; tls?: boolean; title?: string;
}
export interface EaWeb {
  id: string; hostId: string; ip: string; port: number; scheme: "http" | "https"; url: string; status: number; title: string; server: string;
  tech: string[]; headers: string[]; missingHeaders: string[]; tlsGrade?: Grade; cdn?: string; waf?: string; shot: number; shotFile?: string; firstSeen: string; lastSeen: string;
  pages: { url: string; title: string; status: number }[]; api?: boolean; login?: boolean;
}
export type Grade = "A+" | "A" | "B" | "C" | "D" | "F";
export interface EaCert {
  id: string; hostId: string; ip: string; port: number; cn: string; sans: string[]; issuer: string; notBefore: string; notAfter: string;
  grade: Grade; protocols: string[]; keyAlg: string; sigAlg: string; selfSigned: boolean; weakCiphers: string[]; serial: string;
}
export const CATEGORIES = ["Outdated software", "Weak cryptography", "Security headers", "Information disclosure", "Misconfiguration", "Exposed service/interface", "Subdomain takeover"] as const;
export type Category = typeof CATEGORIES[number];
export type Triage = "open" | "in-progress" | "accepted" | "false-positive" | "fixed";
export interface EaFinding {
  id: string; hostId: string; ip: string; port?: number; vulnId: string; name: string; severity: EaSev; cvss: number; epss: number; kev: boolean;
  category: Category; engines: string[]; verdict: "Active" | "Passive"; status: Triage; baselined: boolean; firstSeen: string; lastSeen: string;
  evidence: { matched: string; request?: string; response?: string; output: string }; remediation: string; remark?: string; ticketId?: string;
  telco?: string; cwe?: string; references: string[];
  validation?: Validation; validationLog?: { at: string; by: string; text: string }[]; exploit?: "Weaponized" | "PoC" | "Unproven"; owner?: string; dueAt?: string; pushedAt?: string;
}
export type ChangeKind = "new_port" | "closed_port" | "service_change" | "new_host" | "host_down" | "new_vuln" | "fixed_vuln" | "cert_expiry" | "new_subdomain" | "new_cert";
export interface EaChange { id: string; at: string; hostId?: string; ip: string; port?: number; kind: ChangeKind; severity: EaSev; detail: string; before?: string; after?: string; scanId?: string; acknowledged: boolean }
export interface AlertDelivery { channel: string; status: "sent" | "failed" | "skipped"; detail: string }
export interface EaAlert { id: string; at: string; kind: ChangeKind; severity: EaSev; hostId?: string; ip: string; port?: number; title: string; detail: string; status: "open" | "ack" | "closed"; changeId?: string; ackedAt?: string; remark?: string; delivery: AlertDelivery[] }
export interface EaChannel { id: string; kind: "webhook" | "teams" | "splunk"; name: string; url: string; enabled: boolean; minSeverity: EaSev; token?: string; index?: string; sourcetype?: string; verifyTls: boolean; lastTest?: { at: string; ok: boolean; detail: string } }
export interface EaDomain { id: string; domain: string; targetId?: string; registrar: string; created: string; expires: string; nameservers: string[]; status: string[]; dnssec: boolean; lob: string; registrant?: string; spf?: string; dmarc?: string; testing?: TestingStatus }
export interface EaSubdomain { id: string; host: string; domainId: string; ips: string[]; source: string[]; cname?: string; firstSeen: string; lastSeen: string; attribution: Attribution; live: boolean; testing?: TestingStatus }
export interface EaDns { id: string; host: string; type: "A" | "AAAA" | "CNAME" | "MX" | "TXT" | "NS"; value: string; lastSeen: string }
export interface EaTakeover { id: string; host: string; cname: string; service: string; severity: EaSev; fingerprint: "confirmed" | "likely" | "dns-only"; confidence: "high" | "medium" | "low"; state: "open" | "acknowledged" | "resolved" | "ignored"; evidence: string; firstSeen: string; lastSeen: string }
export interface AttributionCandidate { id: string; kind: "domain" | "ip" | "netblock" | "subdomain"; value: string; reason: string; signals: string[]; confidence: number; seed: string; status: "pending" | "accepted" | "rejected"; proposedAt: string; lob?: string }
export interface EaIdentity { id: string; value: string; type: "email" | "account"; source: string; context: string; privileged: boolean; firstSeen: string; domain: string }
export interface LeakedCred { id: string; account: string; domain: string; source: string; breachDate: string; firstSeen: string; status?: "new" | "reset" | "ignored"; privileged?: boolean; exposure?: "plaintext" | "hash" | "cookie" | "unknown" }
export interface ReconEvent { id: string; type: "CODE_REPOSITORY" | "STORAGE_BUCKET" | "SOCIAL" | "MOBILE_APP" | "AZURE_TENANT" | "EMAIL_ADDRESS" | "DNS_NAME_SISTER"; value: string; source: string; at: string; note: string }
export interface RemediationItem { sig: string; owner: string; status: "open" | "in-progress" | "done"; dueAt?: string; note: string; updatedAt: string }
export interface Campaign {
  id: string; name: string; technique: string; target: string; mode: "Fully Automated" | "Step-by-step"; region: string; timeoutMinutes: number;
  status: "ready" | "running" | "completed" | "stopped"; progress: number; stepIndex: number; steps: { label: string; status: "pending" | "done" | "blocked" | "running"; note?: string }[];
  findings: number; createdAt: string; lastRunAt?: string;
}
export interface SavedQuery { id: string; name: string; type: QueryType; conditions: QueryCond[]; by: string; shipped?: boolean; lastRun?: string }
export type QueryType = "Hosts" | "Services" | "Web apps" | "Certificates" | "Findings" | "Subdomains";
export interface QueryCond { field: string; op: "is" | "is not" | "contains" | ">=" | "<=" | "in list" | "not in list"; value: string }
export interface RefList { id: string; name: string; type: "IP" | "Port" | "Domain" | "Text"; values: string[]; description: string; updatedAt: string }
export interface Workflow { id: string; name: string; description: string; types: QueryType[]; action: "ticket" | "notify" | "tag" | "owner" | "rescan"; param: string; enabled: boolean; shipped?: boolean; runs: { at: string; items: number; detail: string }[] }
export interface AuditEntry { id: string; at: string; actor: string; action: string; target: string; ok: boolean }
export interface Snapshot { at: string; score: number; hosts: number; services: number; web: number; open: number; critical: number; kev: number; certsExpiring: number; telco: number }

/* =========================================================================================== phases & engines */
export type PhaseKey = "discovery" | "ports" | "services" | "web" | "tls" | "vulns" | "screenshots";
export const PHASES: { key: PhaseKey; label: string; engines: string[]; what: string }[] = [
  { key: "discovery", label: "Discovery", engines: ["internetdb", "crtsh", "subfinder", "dnsx"], what: "Passive lookups and sub-domain enumeration; no packets to the target." },
  { key: "ports", label: "Port sweep", engines: ["masscan", "naabu"], what: "SYN sweep of top ports, with a full 65,535 sweep when the seed is due for one." },
  { key: "services", label: "Service ID", engines: ["nmap"], what: "nmap -sV on swept ports plus major/telecom ports; UDP pass on the telecom set." },
  { key: "web", label: "Web", engines: ["httpx", "katana", "wafw00f"], what: "Status, title, tech fingerprint, security headers, CDN/WAF, crawl." },
  { key: "tls", label: "TLS", engines: ["tlsx", "sslscan", "testssl"], what: "Certificates, protocol versions, cipher suites and grade." },
  { key: "vulns", label: "Vulnerabilities", engines: ["nuclei", "nmap-vulners", "nikto"], what: "Non-intrusive templates, version-matched CVEs, safe web checks; deep scan when due." },
  { key: "screenshots", label: "Screenshots", engines: ["httpx-screenshot"], what: "Landing-page screenshots and an HTML mirror of each web service." },
];
export const ALL_ENGINES = ["internetdb", "crtsh", "subfinder", "dnsx", "masscan", "naabu", "nmap", "httpx", "katana", "wafw00f", "tlsx", "sslscan", "testssl", "nuclei", "nmap-vulners", "nikto", "openvas", "httpx-screenshot"];

/* =========================================================================================== telecom knowledge */
export interface TelcoRule { key: string; short: string; plane: string; element: string; severity: EaSev; risk: string; guidance: string; ports?: { port: number; proto: "tcp" | "udp" | "sctp" }[]; match?: RegExp }
/** Telecom signalling, OAM and management interfaces that should never be reachable from the internet.
 *  The guidance text is our own summary of operator-community practice (GSMA FS-series style). */
export const TELCO: TelcoRule[] = [
  { key: "ss7", short: "SS7 / SIGTRAN", plane: "Signalling", element: "STP / signalling gateway", severity: "critical", ports: [{ port: 2905, proto: "sctp" }, { port: 2905, proto: "tcp" }, { port: 14001, proto: "sctp" }, { port: 3565, proto: "sctp" }],
    risk: "SIGTRAN (M3UA/SUA/M2PA) carries SS7 MAP traffic. Reachable from the internet it allows location tracking, SMS interception and fraud against subscribers.",
    guidance: "Keep SIGTRAN links on dedicated signalling transport (private interconnect or IPX) only, filter at the STP with an SS7 firewall, and allow only known peer point codes (the intent of GSMA FS.11)." },
  { key: "diameter", short: "Diameter", plane: "Signalling", element: "HSS / PCRF / DRA", severity: "critical", ports: [{ port: 3868, proto: "tcp" }, { port: 3868, proto: "sctp" }, { port: 5868, proto: "tcp" }],
    risk: "Diameter (S6a, Gx, Gy) authenticates subscribers and sets policy and charging. An open listener invites spoofed requests and denial of service on the core.",
    guidance: "Terminate roaming Diameter on an edge agent (DEA) behind a signalling firewall, require IPsec/TLS to known peers, and never expose HSS/PCRF directly (FS.19 intent)." },
  { key: "gtp", short: "GTP-C / GTP-U", plane: "Mobile core", element: "SGW / PGW / UPF", severity: "critical", ports: [{ port: 2123, proto: "udp" }, { port: 2152, proto: "udp" }, { port: 3386, proto: "udp" }],
    risk: "GTP control and user plane tunnels carry session set-up and subscriber traffic. Exposure allows session hijack, tunnel injection and DoS of packet core nodes.",
    guidance: "Only allow GTP from roaming partners over GRX/IPX, place a GTP firewall on S5/S8 and drop GTP at the internet edge (FS.20 intent)." },
  { key: "pfcp", short: "PFCP", plane: "Mobile core", element: "SMF / UPF (CUPS, 5G)", severity: "critical", ports: [{ port: 8805, proto: "udp" }],
    risk: "PFCP (N4/Sx) lets the control plane program the user plane. A reachable UPF can be told to drop, mirror or redirect subscriber sessions.",
    guidance: "N4 belongs on an isolated transport network between SMF and UPF; block 8805/udp everywhere else and authenticate peers." },
  { key: "ngap", short: "S1-AP / NG-AP", plane: "RAN backhaul", element: "MME / AMF", severity: "critical", ports: [{ port: 36412, proto: "sctp" }, { port: 38412, proto: "sctp" }],
    risk: "S1-MME and N2 carry RAN-to-core signalling. Reachable endpoints let an attacker pose as a base station.",
    guidance: "Carry backhaul in IPsec tunnels to a security gateway (SEG); never route S1/N2 to the public internet." },
  { key: "sip", short: "SIP", plane: "Voice / IMS", element: "P-CSCF / SBC", severity: "high", ports: [{ port: 5060, proto: "udp" }, { port: 5060, proto: "tcp" }, { port: 5061, proto: "tcp" }],
    risk: "Open SIP endpoints are scanned constantly for extension enumeration, registration hijack and toll fraud.",
    guidance: "Expose SIP only through a hardened SBC with rate limits, topology hiding and allow-lists for trunk peers; prefer SIP over TLS." },
  { key: "smpp", short: "SMPP", plane: "Messaging", element: "SMSC / SMS gateway", severity: "high", ports: [{ port: 2775, proto: "tcp" }],
    risk: "SMPP binds submit SMS at scale; a reachable SMSC is used for spam, smishing and grey-route fraud.",
    guidance: "Restrict binds to contracted aggregators by source IP and TLS, with per-account throughput limits." },
  { key: "mgw", short: "H.248 / MGCP", plane: "Voice / IMS", element: "Media gateway controller", severity: "high", ports: [{ port: 2944, proto: "tcp" }, { port: 2427, proto: "udp" }],
    risk: "Media gateway control can tear down or redirect voice calls.", guidance: "Keep gateway control on the private voice core network." },
  { key: "radius", short: "RADIUS", plane: "AAA", element: "AAA server", severity: "high", ports: [{ port: 1812, proto: "udp" }, { port: 1813, proto: "udp" }],
    risk: "RADIUS uses shared secrets over UDP; exposure enables secret brute force and accounting tampering.", guidance: "Restrict to NAS/BNG peers, move to RadSec (RADIUS over TLS) for untrusted paths." },
  { key: "tr069", short: "TR-069 / CWMP", plane: "OAM", element: "ACS (CPE management)", severity: "high", ports: [{ port: 7547, proto: "tcp" }],
    risk: "The auto-configuration server can push firmware and config to every customer router; an exposed ACS or CPE listener is a mass-compromise path.",
    guidance: "Serve CWMP over HTTPS with mutual authentication, restrict to the CPE address pools and never expose the ACS admin UI." },
  { key: "netconf", short: "NETCONF", plane: "OAM", element: "Network element", severity: "high", ports: [{ port: 830, proto: "tcp" }],
    risk: "NETCONF changes network-element configuration directly.", guidance: "OAM interfaces belong on an out-of-band management network reachable only from jump hosts." },
  { key: "snmp", short: "SNMP", plane: "OAM", element: "NMS / network element", severity: "high", ports: [{ port: 161, proto: "udp" }, { port: 162, proto: "udp" }],
    risk: "SNMP v1/v2c uses clear-text community strings; 'public' often reveals full topology and sometimes allows writes.", guidance: "Use SNMPv3 with authPriv, filter to the NMS, and remove default communities." },
  { key: "bgp", short: "BGP", plane: "Routing", element: "PE / border router", severity: "high", ports: [{ port: 179, proto: "tcp" }],
    risk: "A BGP listener open to anyone invites session resets and route-injection attempts.", guidance: "Allow TCP/179 only from configured neighbours, use TCP-AO/MD5 and GTSM." },
  { key: "bmc", short: "BMC (iLO / iDRAC / IPMI)", plane: "Out-of-band", element: "Server BMC", severity: "critical", ports: [{ port: 623, proto: "udp" }], match: /\b(ilo|idrac|ipmi|bmc|supermicro|xclarity)\b/i,
    risk: "Baseboard controllers give full hardware control (power, console, virtual media). IPMI 2.0 leaks password hashes by design.",
    guidance: "BMCs must sit on a dedicated management VLAN with no internet route; disable IPMI-over-LAN where not needed." },
  { key: "ems", short: "Vendor EMS / OSS console", plane: "OAM", element: "Element / network manager", severity: "high", match: /\b(enm|netact|imaster|u2000|u2020|netnumen|element manager|oss-rc|nfm-p)\b/i,
    risk: "Element managers control thousands of RAN and core nodes; a reachable login page is a single credential away from network-wide impact.",
    guidance: "Publish EMS/OSS only through VPN or zero-trust access with MFA, never directly on the internet." },
];
export function telcoClassify(port: number, proto: string, service = "", product = "", title = ""): TelcoRule | undefined {
  const text = `${service} ${product} ${title}`;
  return TELCO.find((t) => t.ports?.some((p) => p.port === port && (p.proto === proto || (p.proto === "sctp" && proto === "tcp")))) ?? TELCO.find((t) => t.match && t.match.test(text));
}

/* =========================================================================================== scope parsing */
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
export const ipNum = (ip: string) => ip.split(".").reduce((a, o) => a * 256 + Number(o), 0);
export const numIp = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
export const hostIdFor = (ip: string, internalLob?: string) => (internalLob ? `h-${internalLob}-` : "h-") + ip.replace(/[^0-9a-fA-F]/g, "-");
export interface ParsedScope { kind?: TargetKind; size: number; error?: string; span?: [number, number]; normalized: string }
export function parseScope(raw: string): ParsedScope {
  const v = raw.trim();
  if (!v) return { size: 0, error: "Enter an IP, CIDR, range, host name, domain or ASN", normalized: v };
  if (v.length > 260) return { size: 0, error: "Too long (260 characters max)", normalized: v };
  const asn = v.match(/^as(?:n:?)?\s*(\d{1,10})$/i);
  if (asn) return { kind: "asn", size: 0, normalized: `AS${asn[1]}` };
  const cidr = v.match(/^([\d.]+)\/(\d{1,2})$/);
  if (cidr) {
    if (!IPV4.test(cidr[1])) return { size: 0, error: "Not a valid IPv4 network address", normalized: v };
    const bits = Number(cidr[2]);
    if (bits > 32) return { size: 0, error: "Prefix length must be 0–32", normalized: v };
    const size = 2 ** (32 - bits);
    const start = Math.floor(ipNum(cidr[1]) / size) * size;
    if (start !== ipNum(cidr[1])) return { size: 0, error: `Host bits set — did you mean ${numIp(start)}/${bits}?`, normalized: v };
    return { kind: "cidr", size, span: [start, start + size - 1], normalized: v };
  }
  const range = v.match(/^([\d.]+)\s*-\s*([\d.]+)$/);
  if (range) {
    const a = range[1]; let b = range[2];
    if (!IPV4.test(a)) return { size: 0, error: "Range start is not a valid IPv4 address", normalized: v };
    if (/^\d{1,3}$/.test(b)) b = a.split(".").slice(0, 3).join(".") + "." + b;
    if (!IPV4.test(b)) return { size: 0, error: "Range end is not a valid IPv4 address", normalized: v };
    const s = ipNum(a), e = ipNum(b);
    if (e < s) return { size: 0, error: "Range end is before its start", normalized: v };
    return { kind: "range", size: e - s + 1, span: [s, e], normalized: `${a}-${b}` };
  }
  if (IPV4.test(v)) return { kind: "ip", size: 1, span: [ipNum(v), ipNum(v)], normalized: v };
  if (/^[0-9a-f:]+(\/\d{1,3})?$/i.test(v) && v.includes(":")) {
    const bits = Number(v.split("/")[1] ?? 128);
    return bits >= 128 ? { kind: "ip", size: 1, normalized: v.toLowerCase() } : { kind: "cidr", size: bits >= 112 ? 2 ** (128 - bits) : Number.MAX_SAFE_INTEGER, normalized: v.toLowerCase() };
  }
  if (/^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(v)) {
    const labels = v.toLowerCase().split(".");
    const twoPartTld = /^(co|com|net|org|gov|ac)\.[a-z]{2}$/.test(labels.slice(-2).join("."));
    return { kind: labels.length === 2 || (twoPartTld && labels.length === 3) ? "domain" : "host", size: 1, normalized: v.toLowerCase() };
  }
  return { size: 0, error: "Not a valid IP, CIDR, range, host name, domain or ASN", normalized: v };
}
/** Existing seeds that already cover all of `value`, and seeds that lie inside it. Internal seeds only collide within their LOB
 *  (lines of business reuse private ranges). */
export function scopeOverlap(value: string, surface: "external" | "internal", lob: string, targets: EaTarget[], ignoreId?: string) {
  const p = parseScope(value);
  const covering: EaTarget[] = [], inside: EaTarget[] = [];
  for (const t of targets) {
    if (t.id === ignoreId || t.surface !== surface || (surface === "internal" && t.lob !== lob)) continue;
    if (!p.span) { if (t.value.toLowerCase() === p.normalized.toLowerCase()) covering.push(t); continue; }
    const ts = parseScope(t.value).span;
    if (!ts) continue;
    if (ts[0] <= p.span[0] && p.span[1] <= ts[1]) covering.push(t);
    else if (p.span[0] <= ts[0] && ts[1] <= p.span[1]) inside.push(t);
  }
  return { covering, inside };
}
/** Announced prefixes for an ASN (demo: deterministic; connected: the server's /targets returns `choose`). */
export function asnPrefixes(asn: string): { cidr: string; addresses: number }[] {
  const n = Number(asn.replace(/\D/g, "")) || 1;
  const r = mulberry32(n);
  const bases = ["192.0.2", "198.51.100", "203.0.113"];
  return Array.from({ length: 3 + (n % 4) }, (_, i) => {
    const bits = pick(r, [24, 25, 26, 27]);
    const size = 2 ** (32 - bits);
    const base = bases[i % 3];
    const start = Math.floor((int(r, 0, 255 - size + 1)) / size) * size;
    return { cidr: `${base}.${start}/${bits}`, addresses: size };
  }).filter((x, i, a) => a.findIndex((y) => y.cidr === x.cidr) === i);
}
export const SCHEDULES: { value: number; label: string }[] = [
  { value: 0, label: "Manual only" }, { value: 60, label: "Hourly" }, { value: 360, label: "Every 6 hours" }, { value: 720, label: "Every 12 hours" },
  { value: 1440, label: "Daily" }, { value: 4320, label: "Every 3 days" }, { value: 10080, label: "Weekly" }, { value: 20160, label: "Every 2 weeks" }, { value: 43200, label: "Monthly" },
];
export const scheduleLabel = (m: number) => SCHEDULES.find((s) => s.value === m)?.label ?? (m ? `Every ${m} min` : "Manual only");
/** LOBs EASM hosts and seeds belong to: the demo LOBs, or (live mode) the backend's. */
export const eaLobs = (): Lob[] => (isLiveMode() ? lobsSlice.get() : LOBS_SEED);
/** Default LOB for a new seed or target: demo the IT LOB; live the first live LOB (or none). */
export const defaultEaLob = (): string => (isLiveMode() ? eaLobs()[0]?.id ?? "" : "lob-it");
export const lobName = (id?: string) => eaLobs().find((l) => l.id === id)?.name ?? (id || "Unassigned");
export const lobColor = (id?: string) => eaLobs().find((l) => l.id === id)?.color ?? "var(--ink-4)";

/* =========================================================================================== seed */
const minsAgo = (m: number) => new Date(NOW - m * 60_000).toISOString();

interface PortTpl { port: number; proto: "tcp" | "udp" | "sctp"; service: string; product: string; version: string; tls?: boolean; title?: string }
const ROLE_PORTS: Record<string, PortTpl[][]> = {
  "web-edge": [[{ port: 80, proto: "tcp", service: "http", product: "nginx", version: "1.18.0" }, { port: 443, proto: "tcp", service: "https", product: "nginx", version: "1.18.0", tls: true }],
    [{ port: 80, proto: "tcp", service: "http", product: "nginx", version: "1.25.3" }, { port: 443, proto: "tcp", service: "https", product: "nginx", version: "1.25.3", tls: true }],
    [{ port: 443, proto: "tcp", service: "https", product: "Apache httpd", version: "2.4.49", tls: true }, { port: 80, proto: "tcp", service: "http", product: "Apache httpd", version: "2.4.49" }],
    [{ port: 443, proto: "tcp", service: "https", product: "Microsoft IIS httpd", version: "8.5", tls: true }]],
  vpn: [[{ port: 443, proto: "tcp", service: "https", product: "Fortinet FortiOS SSL VPN", version: "7.0.11", tls: true, title: "FortiGate SSL VPN" }, { port: 500, proto: "udp", service: "isakmp", product: "IKE", version: "v2" }],
    [{ port: 443, proto: "tcp", service: "https", product: "Ivanti Connect Secure", version: "22.3R1", tls: true, title: "Ivanti Connect Secure" }],
    [{ port: 443, proto: "tcp", service: "https", product: "Citrix NetScaler ADC", version: "13.1-48.47", tls: true, title: "Citrix Gateway" }]],
  mail: [[{ port: 25, proto: "tcp", service: "smtp", product: "Exim smtpd", version: "4.92" }, { port: 587, proto: "tcp", service: "submission", product: "Exim smtpd", version: "4.92" }, { port: 993, proto: "tcp", service: "imaps", product: "Dovecot", version: "2.3.16", tls: true }],
    [{ port: 443, proto: "tcp", service: "https", product: "Microsoft Exchange OWA", version: "15.1.2308", tls: true, title: "Outlook Web App" }, { port: 25, proto: "tcp", service: "smtp", product: "Microsoft ESMTP", version: "15.1" }]],
  dns: [[{ port: 53, proto: "udp", service: "domain", product: "ISC BIND", version: "9.11.4" }, { port: 53, proto: "tcp", service: "domain", product: "ISC BIND", version: "9.11.4" }]],
  sbc: [[{ port: 5060, proto: "udp", service: "sip", product: "Oracle SBC", version: "SCZ9.1" }, { port: 5061, proto: "tcp", service: "sip-tls", product: "Oracle SBC", version: "SCZ9.1", tls: true }, { port: 443, proto: "tcp", service: "https", product: "Oracle SBC web GUI", version: "9.1", tls: true, title: "Session Border Controller" }]],
  pgw: [[{ port: 3868, proto: "tcp", service: "diameter", product: "Diameter peer", version: "RFC 6733" }, { port: 2123, proto: "udp", service: "gtp-c", product: "GTPv2-C", version: "Rel-15" }, { port: 2152, proto: "udp", service: "gtp-u", product: "GTP-U", version: "v1" }, { port: 22, proto: "tcp", service: "ssh", product: "OpenSSH", version: "7.4" }]],
  stp: [[{ port: 2905, proto: "sctp", service: "m3ua", product: "SIGTRAN M3UA", version: "RFC 4666" }, { port: 22, proto: "tcp", service: "ssh", product: "OpenSSH", version: "8.0" }]],
  upf: [[{ port: 8805, proto: "udp", service: "pfcp", product: "PFCP", version: "Rel-16" }, { port: 2152, proto: "udp", service: "gtp-u", product: "GTP-U", version: "v1" }]],
  smsc: [[{ port: 2775, proto: "tcp", service: "smpp", product: "SMPP server", version: "3.4" }, { port: 443, proto: "tcp", service: "https", product: "Apache Tomcat", version: "9.0.31", tls: true, title: "SMS Gateway Portal" }]],
  oss: [[{ port: 443, proto: "tcp", service: "https", product: "JBoss EAP", version: "7.2", tls: true, title: "Ericsson ENM - Log in" }, { port: 22, proto: "tcp", service: "ssh", product: "OpenSSH", version: "7.4" }, { port: 161, proto: "udp", service: "snmp", product: "net-snmp", version: "5.7.2" }],
    [{ port: 443, proto: "tcp", service: "https", product: "Apache httpd", version: "2.4.37", tls: true, title: "Nokia NetAct" }, { port: 830, proto: "tcp", service: "netconf-ssh", product: "NETCONF", version: "1.1" }],
    [{ port: 8443, proto: "tcp", service: "https-alt", product: "Jetty", version: "9.4.43", tls: true, title: "iMaster NCE login" }, { port: 161, proto: "udp", service: "snmp", product: "SNMP agent", version: "v2c" }]],
  bmc: [[{ port: 443, proto: "tcp", service: "https", product: "HPE iLO 5", version: "2.44", tls: true, title: "iLO 5 - Login" }, { port: 623, proto: "udp", service: "asf-rmcp", product: "IPMI", version: "2.0" }],
    [{ port: 443, proto: "tcp", service: "https", product: "Dell iDRAC9", version: "4.40", tls: true, title: "iDRAC9 - Login" }]],
  acs: [[{ port: 7547, proto: "tcp", service: "cwmp", product: "GenieACS CWMP", version: "1.2.8" }, { port: 443, proto: "tcp", service: "https", product: "nginx", version: "1.20.1", tls: true, title: "ACS Management" }]],
  k8s: [[{ port: 6443, proto: "tcp", service: "https", product: "Kubernetes API server", version: "1.24.6", tls: true }, { port: 443, proto: "tcp", service: "https", product: "ingress-nginx", version: "1.9.4", tls: true }, { port: 10250, proto: "tcp", service: "https", product: "kubelet", version: "1.24.6", tls: true }]],
  db: [[{ port: 6379, proto: "tcp", service: "redis", product: "Redis key-value store", version: "6.0.9" }], [{ port: 9200, proto: "tcp", service: "http", product: "Elasticsearch REST API", version: "7.10.2" }], [{ port: 3306, proto: "tcp", service: "mysql", product: "MySQL", version: "5.7.33" }]],
  admin: [[{ port: 3389, proto: "tcp", service: "ms-wbt-server", product: "Microsoft Terminal Services", version: "10.0" }], [{ port: 23, proto: "tcp", service: "telnet", product: "Cisco telnetd", version: "IOS" }, { port: 22, proto: "tcp", service: "ssh", product: "Cisco SSH", version: "1.99" }]],
  apps: [[{ port: 443, proto: "tcp", service: "https", product: "Grafana", version: "8.3.0", tls: true, title: "Grafana" }], [{ port: 8080, proto: "tcp", service: "http-proxy", product: "Jenkins", version: "2.426.2", title: "Dashboard [Jenkins]" }], [{ port: 443, proto: "tcp", service: "https", product: "Atlassian Confluence", version: "8.3.2", tls: true, title: "Confluence" }]],
  bgp: [[{ port: 179, proto: "tcp", service: "bgp", product: "Juniper BGP", version: "Junos 20.4" }, { port: 22, proto: "tcp", service: "ssh", product: "OpenSSH", version: "7.5" }, { port: 161, proto: "udp", service: "snmp", product: "Juniper SNMP", version: "v2c" }]],
  "web-modern": [[{ port: 443, proto: "tcp", service: "https", product: "cloudflare", version: "", tls: true }, { port: 80, proto: "tcp", service: "http", product: "cloudflare", version: "" }]],
};
interface KnownVuln { id: string; name: string; sev: EaSev; cvss: number; epss: number; kev: boolean; match: RegExp; fix: string; cwe?: string }
const KNOWN: KnownVuln[] = [
  { id: "CVE-2021-41773", name: "Apache httpd 2.4.49 path traversal and RCE", sev: "critical", cvss: 9.8, epss: 0.975, kev: true, match: /Apache httpd 2\.4\.49/, fix: "Upgrade Apache httpd to 2.4.51 or later and set 'Require all denied' on the filesystem root.", cwe: "CWE-22" },
  { id: "CVE-2023-27997", name: "FortiOS SSL-VPN heap overflow (XORtigate)", sev: "critical", cvss: 9.8, epss: 0.72, kev: true, match: /FortiOS SSL VPN 7\.0\.11/, fix: "Upgrade FortiOS to 7.0.12 / 7.2.5 or later, or disable SSL-VPN.", cwe: "CWE-122" },
  { id: "CVE-2024-21887", name: "Ivanti Connect Secure command injection", sev: "critical", cvss: 9.1, epss: 0.974, kev: true, match: /Ivanti Connect Secure/, fix: "Apply Ivanti's patched release, run the integrity checker and rotate credentials.", cwe: "CWE-77" },
  { id: "CVE-2023-4966", name: "Citrix NetScaler session token leak (Citrix Bleed)", sev: "critical", cvss: 9.4, epss: 0.96, kev: true, match: /Citrix NetScaler ADC 13\.1-48/, fix: "Upgrade NetScaler to 13.1-49.15 or later and kill all active sessions.", cwe: "CWE-119" },
  { id: "CVE-2019-10149", name: "Exim 4.87–4.91 remote command execution", sev: "critical", cvss: 9.8, epss: 0.97, kev: true, match: /Exim smtpd 4\.9[0-2]/, fix: "Upgrade Exim to the current release.", cwe: "CWE-20" },
  { id: "CVE-2021-34473", name: "Exchange ProxyShell pre-auth path confusion", sev: "critical", cvss: 9.8, epss: 0.973, kev: true, match: /Exchange OWA 15\.1\.2308/, fix: "Install the latest Exchange cumulative and security updates.", cwe: "CWE-918" },
  { id: "CVE-2021-43798", name: "Grafana 8.x plugin directory traversal", sev: "high", cvss: 7.5, epss: 0.97, kev: true, match: /Grafana 8\.3\.0/, fix: "Upgrade Grafana to 8.3.1 or later.", cwe: "CWE-22" },
  { id: "CVE-2024-23897", name: "Jenkins CLI arbitrary file read", sev: "critical", cvss: 9.8, epss: 0.97, kev: true, match: /Jenkins 2\.426\.2/, fix: "Upgrade Jenkins to 2.442 / LTS 2.426.3 and disable the CLI if unused.", cwe: "CWE-88" },
  { id: "CVE-2023-22515", name: "Confluence broken access control (admin creation)", sev: "critical", cvss: 10, epss: 0.97, kev: true, match: /Confluence 8\.3\.2/, fix: "Upgrade Confluence Data Center/Server to a fixed version and audit admin accounts.", cwe: "CWE-20" },
  { id: "CVE-2021-23017", name: "nginx resolver off-by-one", sev: "high", cvss: 7.7, epss: 0.03, kev: false, match: /nginx 1\.(18|20)\./, fix: "Upgrade nginx to 1.20.1 / 1.21.0 or later.", cwe: "CWE-193" },
  { id: "CVE-2023-38408", name: "OpenSSH ssh-agent PKCS#11 remote code execution", sev: "high", cvss: 9.8, epss: 0.08, kev: false, match: /OpenSSH (7\.[0-9]|8\.0)/, fix: "Upgrade OpenSSH to 9.3p2 or later.", cwe: "CWE-428" },
  { id: "CVE-2020-1938", name: "Apache Tomcat AJP file read (Ghostcat)", sev: "critical", cvss: 9.8, epss: 0.97, kev: true, match: /Tomcat 9\.0\.31/, fix: "Upgrade Tomcat to 9.0.31+ with AJP disabled or bound to localhost.", cwe: "CWE-269" },
  { id: "CVE-2020-8616", name: "BIND resolver amplification (NXNSAttack)", sev: "high", cvss: 8.6, epss: 0.02, kev: false, match: /BIND 9\.11/, fix: "Upgrade BIND to a supported 9.18+ release.", cwe: "CWE-400" },
  { id: "CVE-2022-0543", name: "Redis Lua sandbox escape", sev: "critical", cvss: 10, epss: 0.97, kev: true, match: /Redis key-value store 6\.0/, fix: "Upgrade Redis, require AUTH and bind to private interfaces.", cwe: "CWE-862" },
  { id: "CVE-2022-3602", name: "Kubernetes API server version past support", sev: "medium", cvss: 5.3, epss: 0.01, kev: false, match: /Kubernetes API server 1\.24/, fix: "Upgrade the cluster to a supported minor version and restrict API server access.", cwe: "CWE-1104" },
];
const SAN_HOSTS = ["www", "portal", "api", "vpn", "mail", "owa", "status", "my", "selfcare", "pay", "partners", "sbc", "ems", "noc", "grafana", "ci", "wiki", "acs", "sso", "cdn"];

interface World {
  targets: EaTarget[]; scans: EaScan[]; failures: EngineFailure[]; nodes: ScannerNode[]; hosts: EaHost[]; ports: EaPort[]; web: EaWeb[]; certs: EaCert[];
  findings: EaFinding[]; changes: EaChange[]; alerts: EaAlert[]; channels: EaChannel[]; domains: EaDomain[]; subdomains: EaSubdomain[]; dns: EaDns[];
  takeovers: EaTakeover[]; candidates: AttributionCandidate[]; identities: EaIdentity[]; leaked: LeakedCred[]; recon: ReconEvent[];
  campaigns: Campaign[]; history: Snapshot[]; audit: AuditEntry[];
}

function genWorld(): World {
  const r = mulberry32(64511);
  const T = (id: string, label: string, kind: TargetKind, value: string, lob: string, owner: string, sched: number, profile: ScanProfile, extra: Partial<EaTarget> = {}): EaTarget => ({
    id, label, kind, value, lob, owner, tags: [], enabled: true, scheduleMinutes: sched, maxIps: 1024, profile, surface: "external", note: "", createdAt: daysAgo(int(r, 60, 240)),
    createdBy: owner, scopeSize: Math.max(1, parseScope(value).size), ...extra,
  });
  const targets: EaTarget[] = [
    T("tg-edge", "Corporate edge", "cidr", "203.0.113.0/26", "lob-it", "maria.lopez@telecomsec.io", 10080, "standard", { tags: ["perimeter", "corp"] }),
    T("tg-core", "Mobile core peering", "cidr", "198.51.100.0/27", "lob-core", "priya.nair@telecomsec.io", 1440, "thorough", { tags: ["gi-sgi", "roaming"], note: "Gi/SGi and roaming edge. Signalling must not be reachable from here." }),
    T("tg-ran", "RAN OSS DMZ", "range", "198.51.100.64-198.51.100.95", "lob-ran", "dan.okafor@telecomsec.io", 1440, "standard", { tags: ["oss"], scannerId: "sn-fra" }),
    T("tg-cloud", "Cloud ingress", "cidr", "192.0.2.0/27", "lob-cloud", "sam.chen@telecomsec.io", 360, "standard", { tags: ["aws", "k8s"] }),
    T("tg-pay", "Billing portal", "host", "pay.telecomsec.example", "lob-bss", "lena.hoffmann@telecomsec.io", 1440, "thorough", { tags: ["pci"] }),
    T("tg-dom", "telecomsec.example", "domain", "telecomsec.example", "lob-it", "maria.lopez@telecomsec.io", 10080, "standard", { tags: ["brand"] }),
    T("tg-dom2", "mytelco.example", "domain", "mytelco.example", "lob-bss", "lena.hoffmann@telecomsec.io", 10080, "standard", { tags: ["brand", "selfcare"] }),
    T("tg-trade", "Trading gateway", "ip", "192.0.2.200", "lob-cm", "raj.torres@telecomsec.io", 720, "thorough", { tags: ["fix"] }),
    T("tg-asn", "AS64500 · 203.0.113.128/27", "cidr", "203.0.113.128/27", "lob-core", "kenji.watanabe@telecomsec.io", 10080, "fast", { expandedFrom: "AS64500", note: "Expanded from AS64500 via asnmap" }),
    T("tg-icore", "Core OAM VRF (internal)", "cidr", "10.0.0.0/10", "lob-core", "priya.nair@telecomsec.io", 1440, "standard", { surface: "internal", scannerId: "sn-mum", maxIps: 4096, note: "Swept from the Mumbai scanner. Core LOB address plan; ranges are reused by other LOBs." }),
    T("tg-icloud", "Cloud VPC (internal)", "cidr", "10.0.0.0/10", "lob-cloud", "sam.chen@telecomsec.io", 1440, "fast", { surface: "internal", scannerId: "sn-mum", maxIps: 4096, note: "Same private range as the core VRF, different LOB." }),
    T("tg-lab", "Lab range (paused)", "cidr", "192.0.2.128/28", "lob-it", "noah.fischer@telecomsec.io", 0, "fast", { enabled: false, note: "Paused while the lab is rebuilt." }),
  ];

  const nodes: ScannerNode[] = [
    { id: "local", name: "Console (local)", status: "online", version: "2.9.0", lastSeen: minsAgo(0), lastIp: "127.0.0.1", tokenHint: "—", createdAt: daysAgo(400), createdBy: "system", queue: 0, site: "Console host", note: "Runs scans in the console's own worker pool.", builtIn: true, os: "Linux", cpu: 8, maxConcurrent: 3 },
    { id: "sn-mum", name: "mumbai-dc-01", status: "online", version: "2.9.0", lastSeen: minsAgo(1), lastIp: "10.20.4.11", tokenHint: "…k3Qa", createdAt: daysAgo(120), createdBy: "priya.nair@telecomsec.io", queue: 1, site: "DC Mumbai (internal)", note: "Internal sweeps for core and cloud VRFs.", os: "Ubuntu 22.04", cpu: 16, maxConcurrent: 4 },
    { id: "sn-fra", name: "frankfurt-dmz-02", status: "busy", version: "2.8.3", lastSeen: minsAgo(0), lastIp: "198.51.100.250", tokenHint: "…Zr7m", createdAt: daysAgo(90), createdBy: "dan.okafor@telecomsec.io", queue: 2, site: "DC Frankfurt DMZ", note: "Close to the RAN OSS DMZ.", os: "RHEL 9.3", cpu: 8, maxConcurrent: 2 },
    { id: "sn-aws", name: "aws-us-east-edge", status: "offline", version: "2.6.1", lastSeen: daysAgo(3.2), lastIp: "192.0.2.30", tokenHint: "…p0Lx", createdAt: daysAgo(200), createdBy: "sam.chen@telecomsec.io", queue: 0, site: "AWS us-east-1", note: "Instance stopped for cost review.", os: "Amazon Linux 2023", cpu: 4, maxConcurrent: 2 },
  ];

  // ---------------------------------------------------------------- hosts
  const hosts: EaHost[] = [], ports: EaPort[] = [], web: EaWeb[] = [], certs: EaCert[] = [], findings: EaFinding[] = [];
  const geo: Record<string, { asn: string; holder: string; netname: string; country: string; org: string; cloud?: string }> = {
    "tg-edge": { asn: "AS64500", holder: "TelecomSec Networks", netname: "TSEC-CORP-EDGE", country: "IN", org: "TelecomSec Ltd" },
    "tg-core": { asn: "AS64500", holder: "TelecomSec Networks", netname: "TSEC-MOBILE-GI", country: "IN", org: "TelecomSec Ltd" },
    "tg-ran": { asn: "AS64501", holder: "TelecomSec Europe", netname: "TSEC-EU-DMZ", country: "DE", org: "TelecomSec GmbH" },
    "tg-cloud": { asn: "AS64502", holder: "Example Cloud Inc.", netname: "EXCLOUD-USE1", country: "US", org: "Example Cloud Inc.", cloud: "AWS" },
    "tg-trade": { asn: "AS64502", holder: "Example Cloud Inc.", netname: "EXCLOUD-USE1", country: "US", org: "Example Cloud Inc.", cloud: "AWS" },
    "tg-asn": { asn: "AS64500", holder: "TelecomSec Networks", netname: "TSEC-PEERING", country: "IN", org: "TelecomSec Ltd" },
  };
  const plan: [string, string, number, string[]][] = [
    ["tg-edge", "203.0.113", 0, ["web-edge", "web-edge", "web-edge", "vpn", "vpn", "mail", "mail", "dns", "dns", "apps", "apps", "admin", "web-edge", "web-modern", "apps", "db"]],
    ["tg-core", "198.51.100", 0, ["sbc", "sbc", "pgw", "stp", "upf", "smsc", "bgp", "admin", "web-edge", "dns"]],
    ["tg-ran", "198.51.100", 64, ["oss", "oss", "oss", "bmc", "bmc", "admin", "web-edge", "acs"]],
    ["tg-cloud", "192.0.2", 0, ["k8s", "web-modern", "web-modern", "web-edge", "db", "db", "apps", "web-edge", "web-modern", "k8s", "web-edge", "apps"]],
    ["tg-trade", "192.0.2", 200, ["web-edge"]],
    ["tg-asn", "203.0.113", 128, ["bgp", "dns", "web-edge", "admin"]],
  ];
  const hostnamesUsed = new Set<string>();
  const nameFor = (role: string, tid: string) => {
    const base: Record<string, string[]> = {
      "web-edge": ["www", "portal", "status", "partners", "my"], vpn: ["vpn", "remote", "sslvpn"], mail: ["mail", "owa", "smtp"], dns: ["ns1", "ns2"], apps: ["grafana", "ci", "wiki"],
      admin: ["jump", "rtr-mgmt"], "web-modern": ["cdn", "app", "static"], db: ["es-logs", "cache", "db-reporting"], sbc: ["sbc1", "sbc2"], pgw: ["pgw-gi"], stp: ["stp-sig"], upf: ["upf-n6"],
      smsc: ["smsgw"], bgp: ["pe1-border", "pe2-border"], oss: ["enm", "netact", "nce"], bmc: ["ilo-r12", "idrac-r07"], acs: ["acs"], k8s: ["k8s-api", "k8s-api-b"],
    };
    const dom = tid === "tg-cloud" || tid === "tg-trade" ? "mytelco.example" : "telecomsec.example";
    for (const b of base[role] ?? ["host"]) { const n = `${b}.${dom}`; if (!hostnamesUsed.has(n)) { hostnamesUsed.add(n); return n; } }
    const n = `${pick(r, base[role] ?? ["host"])}-${int(r, 2, 9)}.${dom}`; hostnamesUsed.add(n); return n;
  };
  let pseq = 0, fseq = 0;
  const addFinding = (h: EaHost, f: Omit<EaFinding, "id" | "hostId" | "ip" | "status" | "baselined" | "firstSeen" | "lastSeen" | "verdict" | "references"> & { references?: string[]; status?: Triage }) => {
    const first = daysAgo(int(r, 1, 80));
    const passive = f.engines.every((e) => ["internetdb", "crtsh", "shodan"].includes(e));
    const status: Triage = f.status ?? (chance(r, 0.1) ? "in-progress" : chance(r, 0.06) ? "accepted" : chance(r, 0.05) ? "fixed" : "open");
    findings.push({
      references: f.vulnId.startsWith("CVE-") ? [`https://nvd.nist.gov/vuln/detail/${f.vulnId}`] : [], ...f, id: `f-${++fseq}`, hostId: h.id, ip: h.ip, status, verdict: passive ? "Passive" : "Active",
      baselined: chance(r, 0.6), firstSeen: first, lastSeen: status === "fixed" ? daysAgo(int(r, 3, 12)) : daysAgo(r() * 1.5),
      remark: status === "accepted" ? "Compensating control: reachable only from partner allow-list." : undefined,
    });
  };
  const pushHost = (tid: string, ip: string, role: string, surface: "external" | "internal", lobForId?: string, hostname?: string, os?: string): EaHost => {
    const g = geo[tid] ?? { asn: "—", holder: "Private", netname: "RFC1918", country: "—", org: "Internal" };
    const h: EaHost = {
      id: hostIdFor(ip, surface === "internal" ? lobForId : undefined), ip, targetId: tid, surface, hostname: hostname ?? nameFor(role, tid),
      os: os ?? pick(r, ["Linux 4.x–5.x", "Linux 3.x", "FreeBSD 13", "Windows Server 2019", "Cisco IOS", "Junos OS", "Embedded (BMC)", "—"]),
      up: chance(r, 0.95), firstSeen: daysAgo(int(r, 20, 300)), lastSeen: daysAgo(r() * 1.2), risk: 0, asn: g.asn, asnHolder: g.holder, netname: g.netname, country: g.country, org: g.org,
      cloud: g.cloud, cdn: role === "web-modern" ? "Cloudflare" : undefined, watched: false, tags: [], attribution: role === "web-modern" ? "third-party" : chance(r, 0.9) ? "owned" : "unverified",
      role, intel: {},
    };
    if (surface === "external") {
      const mal = role === "admin" || role === "db" ? int(r, 0, 3) : chance(r, 0.08) ? 1 : 0;
      h.intel = {
        vt: { malicious: mal, suspicious: chance(r, 0.15) ? 1 : 0, harmless: int(r, 60, 70), undetected: int(r, 20, 28), at: daysAgo(r() * 4) },
        rdap: { netname: g.netname, handle: `NET-${ip.split(".").slice(0, 3).join("-")}-0`, registry: g.country === "US" ? "ARIN" : g.country === "DE" ? "RIPE NCC" : "APNIC", range: `${ip.split(".").slice(0, 3).join(".")}.0 - ${ip.split(".").slice(0, 3).join(".")}.255`, abuse: `abuse@${g.org.toLowerCase().replace(/[^a-z]/g, "")}.example`, updated: daysAgo(int(r, 30, 600)) },
        bgp: { prefix: `${ip.split(".").slice(0, 3).join(".")}.0/24`, asn: g.asn, holder: g.holder, peers: int(r, 3, 40), visible: true },
      };
    }
    hosts.push(h);
    return h;
  };
  const addPorts = (h: EaHost, tpls: PortTpl[]) => {
    for (const p of tpls) {
      const id = `p-${++pseq}`;
      const telco = telcoClassify(p.port, p.proto, p.service, p.product, p.title);
      const risky = telco ? 85 : [3389, 23, 6379, 9200, 3306, 6443, 10250].includes(p.port) ? 75 : p.port === 22 ? 35 : p.port === 25 ? 30 : 15;
      ports.push({ id, hostId: h.id, ip: h.ip, port: p.port, proto: p.proto, service: p.service, product: p.product, version: p.version, state: "open", firstSeen: daysAgo(int(r, 5, 200)), lastSeen: h.lastSeen,
        baselined: chance(r, 0.82), risk: risky, tls: p.tls, title: p.title, banner: `${p.product}${p.version ? " " + p.version : ""}` });
      const prod = `${p.product} ${p.version}`;
      for (const k of KNOWN) if (k.match.test(prod)) addFinding(h, { port: p.port, vulnId: k.id, name: k.name, severity: k.sev, cvss: k.cvss, epss: k.epss, kev: k.kev, category: "Outdated software", engines: k.kev ? ["nuclei", "nmap-vulners"] : ["nmap-vulners"], cwe: k.cwe,
        evidence: { matched: `${p.tls ? "https" : p.service}://${h.hostname}:${p.port}`, output: `[${k.id}] [${k.kev ? "network" : "version"}] [${k.sev}] ${h.ip}:${p.port} ${p.product} ${p.version}`, request: k.kev ? `GET / HTTP/1.1\r\nHost: ${h.hostname}\r\nUser-Agent: Aether-EASM` : undefined, response: k.kev ? `HTTP/1.1 200 OK\r\nServer: ${p.product}/${p.version}` : undefined },
        remediation: k.fix });
      if (telco && h.surface === "external") addFinding(h, { port: p.port, vulnId: `telco-${telco.key}`, name: `${telco.short} reachable from the internet (${p.port}/${p.proto})`, severity: telco.severity, cvss: telco.severity === "critical" ? 9.1 : 7.5, epss: 0, kev: false, category: "Exposed service/interface",
        engines: p.proto === "udp" || p.proto === "sctp" ? ["nmap"] : ["masscan", "nmap"], telco: telco.key, evidence: { matched: `${h.ip}:${p.port}/${p.proto}`, output: `${p.port}/${p.proto} open  ${p.service}  ${p.product} ${p.version}`.trim() }, remediation: telco.guidance });
      if (!telco && [3389, 23, 6379, 9200, 3306, 6443, 10250].includes(p.port)) addFinding(h, { port: p.port, vulnId: `exposed-${p.service}`, name: `${p.product} exposed to the internet`, severity: p.port === 23 || p.port === 6379 || p.port === 10250 ? "high" : "medium", cvss: p.port === 23 ? 7.5 : 6.5, epss: 0.02, kev: false,
        category: "Exposed service/interface", engines: ["masscan", "nmap"], evidence: { matched: `${h.ip}:${p.port}/tcp`, output: `${p.port}/tcp open ${p.service} ${p.product} ${p.version}` }, remediation: "Remove the public listener or restrict it to a VPN / allow-list; administrative and data services should never face the internet." });
      if (p.service === "snmp") addFinding(h, { port: p.port, vulnId: "snmp-public-community", name: "SNMP agent answers the default 'public' community", severity: "high", cvss: 7.5, epss: 0.05, kev: false, category: "Misconfiguration", engines: ["nmap"], cwe: "CWE-1188",
        evidence: { matched: `${h.ip}:161/udp`, output: "snmp-info: enterprise: net-snmp; sysDescr: Linux oss 3.10.0" }, remediation: "Remove v1/v2c communities and move to SNMPv3 authPriv restricted to the NMS." });
      if (p.service === "domain" && p.proto === "udp") addFinding(h, { port: 53, vulnId: "dns-open-resolver", name: "DNS server answers recursive queries for anyone", severity: "medium", cvss: 5.8, epss: 0.01, kev: false, category: "Misconfiguration", engines: ["nmap"],
        evidence: { matched: `${h.ip}:53/udp`, output: "dns-recursion: Recursion appears to be enabled" }, remediation: "Disable recursion for external clients or restrict it to your own ranges." });
      if (p.tls || p.service === "https") {
        const sevGrade: Grade = /2\.4\.49|IIS|Tomcat|iLO|iDRAC|NetAct|JBoss|GenieACS|ENM/.test(prod + (p.title ?? "")) ? pick(r, ["C", "D", "F"] as Grade[]) : pick(r, ["A+", "A", "A", "B"] as Grade[]);
        const protocols = sevGrade === "F" || sevGrade === "D" ? ["TLSv1.0", "TLSv1.1", "TLSv1.2"] : sevGrade === "C" ? ["TLSv1.1", "TLSv1.2"] : ["TLSv1.2", "TLSv1.3"];
        const days = sevGrade === "F" ? int(r, -20, -1) : chance(r, 0.2) ? int(r, 2, 28) : int(r, 35, 380);
        const self = /iLO|iDRAC|JBoss|Jetty|kubelet|Kubernetes/.test(prod);
        const cn = h.hostname;
        const cert: EaCert = { id: `c-${id}`, hostId: h.id, ip: h.ip, port: p.port, cn, sans: [cn, ...sample(r, SAN_HOSTS, int(r, 0, 3)).map((s) => `${s}.${cn.split(".").slice(-2).join(".")}`)].filter((x, i, a) => a.indexOf(x) === i),
          issuer: self ? `CN=${cn} (self-signed)` : pick(r, ["Let's Encrypt R3", "DigiCert TLS RSA SHA256 2020 CA1", "Sectigo RSA Domain Validation", "GlobalSign GCC R3 DV TLS CA 2020", "Amazon RSA 2048 M02"]),
          notBefore: daysAgo(int(r, 60, 360)), notAfter: daysFromNow(days), grade: sevGrade, protocols, keyAlg: sevGrade === "F" ? "RSA 1024" : pick(r, ["RSA 2048", "ECDSA P-256", "RSA 4096"]),
          sigAlg: sevGrade === "F" ? "sha1WithRSAEncryption" : "sha256WithRSAEncryption", selfSigned: self, weakCiphers: protocols.includes("TLSv1.0") ? ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA"] : protocols.includes("TLSv1.1") ? ["TLS_RSA_WITH_AES_128_CBC_SHA"] : [],
          serial: Array.from({ length: 8 }, () => int(r, 16, 255).toString(16)).join(":") };
        certs.push(cert);
        if (protocols.includes("TLSv1.0")) addFinding(h, { port: p.port, vulnId: "tls-legacy-protocols", name: "TLS 1.0 / 1.1 enabled", severity: "medium", cvss: 5.9, epss: 0.01, kev: false, category: "Weak cryptography", engines: ["testssl", "sslscan"], cwe: "CWE-327",
          evidence: { matched: `${h.hostname}:${p.port}`, output: "TLS 1.0 offered (deprecated)\nTLS 1.1 offered (deprecated)" }, remediation: "Disable TLS 1.0 and 1.1; offer TLS 1.2 with AEAD ciphers and TLS 1.3." });
        if (cert.weakCiphers.length) addFinding(h, { port: p.port, vulnId: "tls-weak-ciphers", name: `Weak cipher suites offered (${cert.weakCiphers[0].replace("TLS_RSA_WITH_", "")})`, severity: cert.weakCiphers.some((c) => /RC4|3DES/.test(c)) ? "medium" : "low", cvss: 5.3, epss: 0.01, kev: false, category: "Weak cryptography", engines: ["sslscan"],
          evidence: { matched: `${h.hostname}:${p.port}`, output: cert.weakCiphers.map((c) => `Accepted  ${c}`).join("\n") }, remediation: "Remove CBC/3DES/RC4 suites; prefer ECDHE with AES-GCM or ChaCha20-Poly1305." });
        if (days < 0) addFinding(h, { port: p.port, vulnId: "tls-expired-cert", name: "TLS certificate expired", severity: "high", cvss: 7.4, epss: 0, kev: false, category: "Weak cryptography", engines: ["tlsx"], evidence: { matched: `${cn}:${p.port}`, output: `not_after: ${cert.notAfter.slice(0, 10)} (expired ${-days} days ago)` }, remediation: "Renew the certificate and automate renewal (ACME)." });
        if (self) addFinding(h, { port: p.port, vulnId: "tls-self-signed", name: "Self-signed certificate on a public service", severity: "low", cvss: 3.7, epss: 0, kev: false, category: "Weak cryptography", engines: ["tlsx"], evidence: { matched: `${cn}:${p.port}`, output: `issuer == subject: CN=${cn}` }, remediation: "Use a certificate from a trusted CA, or remove the service from the internet." });
        if (cert.sigAlg.startsWith("sha1")) addFinding(h, { port: p.port, vulnId: "tls-sha1-signature", name: "Certificate signed with SHA-1 and a 1024-bit key", severity: "medium", cvss: 5.9, epss: 0, kev: false, category: "Weak cryptography", engines: ["tlsx"], evidence: { matched: `${cn}:${p.port}`, output: "sig_alg: sha1WithRSAEncryption, key: RSA 1024" }, remediation: "Reissue with SHA-256 and RSA 2048+ or ECDSA." });
      }
      if (["http", "https", "https-alt", "http-proxy"].includes(p.service)) {
        const scheme = p.tls || p.service.startsWith("https") ? "https" : "http";
        const allHdrs = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"];
        const modern = /cloudflare|1\.25|ingress/.test(prod);
        const missing = modern ? sample(r, allHdrs.slice(1), int(r, 0, 1)) : sample(r, scheme === "http" ? allHdrs.slice(1) : allHdrs, int(r, 2, 5));
        const tech = [p.product.replace(/ httpd| REST API| key-value store/g, ""), ...(p.version ? [] : []), ...sample(r, ["jQuery 1.12.4", "Bootstrap 3.3.7", "React", "PHP 7.4.3", "Java", "Spring", "Angular 8", "OpenResty", "Varnish", "HSTS"], int(r, 0, 3))];
        const title = p.title ?? pick(r, ["Welcome", "TelecomSec | Home", "Sign in", "403 Forbidden", "Index of /", "API Gateway", "My Account", "Status"]);
        const w: EaWeb = { id: `w-${id}`, hostId: h.id, ip: h.ip, port: p.port, scheme, url: `${scheme}://${h.hostname}${(scheme === "https" && p.port === 443) || (scheme === "http" && p.port === 80) ? "" : ":" + p.port}/`,
          status: title === "403 Forbidden" ? 403 : title === "Sign in" || /Login|Log in|login/.test(title) ? 200 : pick(r, [200, 200, 200, 301, 302]), title, server: `${p.product}${p.version ? "/" + p.version : ""}`, tech: tech.filter((x, i, a) => x && a.indexOf(x) === i),
          headers: allHdrs.filter((x) => !missing.includes(x)), missingHeaders: missing, tlsGrade: scheme === "https" ? certs[certs.length - 1]?.grade : undefined, cdn: h.cdn, waf: h.cdn ? "Cloudflare" : chance(r, 0.15) ? "F5 BIG-IP ASM" : undefined,
          shot: int(r, 0, 5), firstSeen: daysAgo(int(r, 5, 200)), lastSeen: h.lastSeen, api: /API|api/.test(title + h.hostname), pages: [] };
        w.pages = [w.url, w.url + "login", w.url + "assets/app.js", ...(chance(r, 0.4) ? [w.url + "api/v1/health"] : [])].map((u, i) => ({ url: u, title: i === 0 ? title : i === 1 ? "Sign in" : u.endsWith(".js") ? "app.js" : "health", status: 200 }));
        web.push(w);
        if (missing.length >= 2) addFinding(h, { port: p.port, vulnId: "http-missing-security-headers", name: `Missing security headers (${missing.length})`, severity: missing.includes("Strict-Transport-Security") && scheme === "https" ? "low" : "info", cvss: missing.includes("Strict-Transport-Security") ? 3.1 : 0, epss: 0, kev: false, category: "Security headers", engines: ["httpx"],
          evidence: { matched: w.url, request: `HEAD / HTTP/1.1\r\nHost: ${h.hostname}`, response: `HTTP/1.1 ${w.status}\r\nServer: ${w.server}`, output: missing.map((m) => `missing: ${m}`).join("\n") }, remediation: `Add ${missing.join(", ")} at the web server or CDN.` });
        if (p.version && !modern) addFinding(h, { port: p.port, vulnId: "http-server-version-banner", name: "Server version disclosed in response headers", severity: "info", cvss: 0, epss: 0, kev: false, category: "Information disclosure", engines: ["httpx"], evidence: { matched: w.url, output: `Server: ${w.server}` }, remediation: "Suppress version details (server_tokens off / ServerSignature Off)." });
        if (title === "Index of /") addFinding(h, { port: p.port, vulnId: "http-directory-listing", name: "Directory listing enabled", severity: "medium", cvss: 5.3, epss: 0.01, kev: false, category: "Information disclosure", engines: ["nuclei", "nikto"], evidence: { matched: w.url, output: "<title>Index of /</title>" }, remediation: "Disable autoindex / directory browsing." });
        if (chance(r, 0.06)) addFinding(h, { port: p.port, vulnId: "git-config-exposure", name: "Exposed .git directory", severity: "high", cvss: 7.5, epss: 0.02, kev: false, category: "Information disclosure", engines: ["nuclei"], evidence: { matched: w.url + ".git/config", request: `GET /.git/config HTTP/1.1\r\nHost: ${h.hostname}`, response: "HTTP/1.1 200 OK\r\n\r\n[core]\n\trepositoryformatversion = 0", output: "[git-config] [http] [high]" }, remediation: "Remove the .git directory from the web root and rotate any secrets in its history." });
        if (chance(r, 0.08) && !modern) addFinding(h, { port: p.port, vulnId: "http-trace-enabled", name: "HTTP TRACE method enabled", severity: "low", cvss: 3.7, epss: 0, kev: false, category: "Misconfiguration", engines: ["nikto"], evidence: { matched: w.url, output: "+ OSVDB-877: HTTP TRACE method is active" }, remediation: "Disable TRACE (TraceEnable off)." });
      }
    }
    const telcoRule = tpls.map((p) => telcoClassify(p.port, p.proto, p.service, p.product, p.title)).find(Boolean);
    if (telcoRule?.key === "bmc" || telcoRule?.key === "ems") {
      const p = tpls[0];
      if (h.surface === "external" && !findings.some((f) => f.hostId === h.id && f.telco === telcoRule.key)) addFinding(h, { port: p.port, vulnId: `telco-${telcoRule.key}`, name: `${telcoRule.short} login page reachable from the internet`, severity: telcoRule.severity, cvss: 8.8, epss: 0, kev: false, category: "Exposed service/interface", engines: ["httpx"], telco: telcoRule.key,
        evidence: { matched: `https://${h.hostname}:${p.port}/`, output: `title: ${p.title}` }, remediation: telcoRule.guidance });
    }
  };
  for (const [tid, prefix, start, roles] of plan) {
    const used = new Set<number>();
    roles.forEach((role, i) => {
      let o = start + 1 + (tid === "tg-trade" ? 0 : int(r, 0, 25));
      while (used.has(o)) o++;
      used.add(o);
      const ip = `${prefix}.${tid === "tg-trade" ? 200 : o}`;
      const h = pushHost(tid, ip, role, "external");
      addPorts(h, ROLE_PORTS[role][i % ROLE_PORTS[role].length]);
    });
  }
  // the billing portal host seed resolves to an IP inside the cloud seed: both seeds report the same host
  const payHost = hosts.find((h) => h.targetId === "tg-cloud" && h.role === "web-edge");
  if (payHost) { payHost.hostname = "pay.telecomsec.example"; web.filter((w) => w.hostId === payHost.id).forEach((w) => { w.url = w.url.replace(/\/\/[^/:]+/, "//pay.telecomsec.example"); w.title = "Pay your bill | TelecomSec"; }); }

  // ---------------------------------------------------------------- internal hosts from console assets (by LOB)
  const assets: Asset[] = assetsSlice.get().filter((a) => a.class === "UnifiedDevice" && a.ip);
  const lobNameToId = (n: string) => eaLobs().find((l) => l.name === n)?.id ?? "";
  const internalFor = (tid: string, lobId: string, n: number) => {
    const inLob = assets.filter((a) => lobNameToId(a.lob) === lobId);
    const picks: Asset[] = [];
    const shared = inLob.find((a) => a.hostType === "Virtual machine" && inLob.some((b) => b.id !== a.id && b.ip === a.ip));
    if (shared) picks.push(shared);
    const crossLob = inLob.find((a) => assets.some((b) => b.ip === a.ip && lobNameToId(b.lob) !== lobId) && !picks.includes(a));
    if (crossLob) picks.push(crossLob);
    for (const a of inLob) { if (picks.length >= n) break; if (!picks.some((p) => p.ip === a.ip)) picks.push(a); }
    for (const a of picks) {
      if (hosts.some((h) => h.id === hostIdFor(a.ip!, lobId))) continue;
      const role = lobId === "lob-core" ? pick(r, ["admin", "bmc", "oss", "bgp"]) : pick(r, ["k8s", "db", "admin"]);
      const h = pushHost(tid, a.ip!, role, "internal", lobId, a.hostname ?? a.displayName, a.os ? `${a.os} ${a.osVersion ?? ""}`.trim() : undefined);
      h.lob = lobId;
      addPorts(h, ROLE_PORTS[role][0]);
    }
  };
  internalFor("tg-icore", "lob-core", 8);
  internalFor("tg-icloud", "lob-cloud", 6);

  // host risk 0–100 from its open findings and exposure
  for (const h of hosts) {
    const fs = findings.filter((f) => f.hostId === h.id && f.status !== "fixed" && f.status !== "false-positive");
    const base = fs.reduce((s, f) => s + (f.severity === "critical" ? 22 : f.severity === "high" ? 11 : f.severity === "medium" ? 4 : 1) + (f.kev ? 12 : 0), 0);
    const open = ports.filter((p) => p.hostId === h.id).length;
    h.risk = Math.min(100, Math.round(base + open * 2 + (h.surface === "external" ? 6 : 0)));
    if (h.risk >= 70 && chance(r, 0.5)) h.watched = true;
    h.tags = [...(h.risk >= 80 ? ["priority"] : []), ...(h.cloud ? ["cloud"] : []), ...(findings.some((f) => f.hostId === h.id && f.telco) ? ["telecom"] : [])];
    if (h.surface === "external") h.intel.internetdb = { ports: ports.filter((p) => p.hostId === h.id && p.proto === "tcp").map((p) => p.port), cpes: ports.filter((p) => p.hostId === h.id).slice(0, 3).map((p) => `cpe:/a:${p.product.toLowerCase().split(" ")[0]}:${p.product.toLowerCase().split(" ").slice(-1)[0]}:${p.version}`), tags: h.cloud ? ["cloud"] : h.cdn ? ["cdn"] : [], vulns: findings.filter((f) => f.hostId === h.id && f.vulnId.startsWith("CVE-")).map((f) => f.vulnId) };
  }

  // ---------------------------------------------------------------- domains, subdomains, DNS, takeovers
  const domains: EaDomain[] = [
    { id: "d-1", domain: "telecomsec.example", targetId: "tg-dom", registrar: "Example Registrar, Inc.", created: daysAgo(4100), expires: daysFromNow(212), nameservers: ["ns1.telecomsec.example", "ns2.telecomsec.example"], status: ["clientTransferProhibited", "clientDeleteProhibited"], dnssec: true, lob: "lob-it" },
    { id: "d-2", domain: "mytelco.example", targetId: "tg-dom2", registrar: "Example Registrar, Inc.", created: daysAgo(2300), expires: daysFromNow(26), nameservers: ["a.ns.example-dns.net", "b.ns.example-dns.net"], status: ["clientTransferProhibited"], dnssec: false, lob: "lob-bss" },
    { id: "d-3", domain: "telecomsec-promo.example", registrar: "Budget Names LLC", created: daysAgo(400), expires: daysFromNow(-12), nameservers: ["ns.parking.example"], status: ["redemptionPeriod"], dnssec: false, lob: "lob-it" },
  ];
  const subdomains: EaSubdomain[] = [], dns: EaDns[] = [];
  let sseq = 0;
  for (const h of hosts.filter((x) => x.surface === "external")) {
    const dom = domains.find((d) => h.hostname.endsWith("." + d.domain));
    if (!dom) continue;
    subdomains.push({ id: `s-${++sseq}`, host: h.hostname, domainId: dom.id, ips: [h.ip], source: sample(r, ["subfinder", "crtsh", "certspotter", "dnsx", "wayback"], int(r, 1, 3)), firstSeen: h.firstSeen, lastSeen: h.lastSeen, attribution: h.attribution, live: h.up });
    dns.push({ id: `dn-${sseq}`, host: h.hostname, type: "A", value: h.ip, lastSeen: h.lastSeen });
  }
  const dangling: [string, string, string, EaTakeover["fingerprint"]][] = [
    ["promo.telecomsec.example", "telecomsec-promo.azurewebsites.net", "Azure App Service", "confirmed"],
    ["assets-old.mytelco.example", "mytelco-assets-old.s3.amazonaws.com", "AWS S3", "confirmed"],
    ["docs.telecomsec.example", "telecomsec.github.io", "GitHub Pages", "likely"],
    ["shop.mytelco.example", "mytelco-shop.myshopify.com", "Shopify", "dns-only"],
    ["careers.telecomsec.example", "telecomsec-careers.herokuapp.com", "Heroku", "likely"],
  ];
  const takeovers: EaTakeover[] = dangling.map(([host, cname, service, fp], i) => ({
    id: `to-${i + 1}`, host, cname, service, severity: fp === "confirmed" ? "high" : fp === "likely" ? "medium" : "low", fingerprint: fp, confidence: fp === "confirmed" ? "high" : fp === "likely" ? "medium" : "low",
    state: i === 3 ? "acknowledged" : "open", evidence: fp === "confirmed" ? `CNAME → ${cname}; HTTP 404 body matches the unclaimed-resource fingerprint for ${service}.` : fp === "likely" ? `CNAME → ${cname}; NXDOMAIN on the target; HTTP probe inconclusive.` : `CNAME → ${cname}; target resolves; no fingerprint match yet.`,
    firstSeen: daysAgo(int(r, 2, 60)), lastSeen: daysAgo(r()),
  }));
  for (const t of takeovers) {
    const dom = domains.find((d) => t.host.endsWith("." + d.domain))!;
    subdomains.push({ id: `s-${++sseq}`, host: t.host, domainId: dom.id, ips: [], source: ["subfinder", "dnsx"], cname: t.cname, firstSeen: t.firstSeen, lastSeen: t.lastSeen, attribution: "owned", live: false });
    dns.push({ id: `dn-c${sseq}`, host: t.host, type: "CNAME", value: t.cname, lastSeen: t.lastSeen });
  }
  for (const d of domains) {
    d.nameservers.forEach((ns, i) => dns.push({ id: `dn-ns-${d.id}-${i}`, host: d.domain, type: "NS", value: ns, lastSeen: daysAgo(1) }));
    dns.push({ id: `dn-mx-${d.id}`, host: d.domain, type: "MX", value: `10 mail.${d.domain}`, lastSeen: daysAgo(1) });
    dns.push({ id: `dn-txt-${d.id}`, host: d.domain, type: "TXT", value: d.id === "d-2" ? "v=spf1 include:_spf.example-mail.net ~all" : "v=spf1 ip4:203.0.113.0/26 -all", lastSeen: daysAgo(1) });
    if (d.id === "d-1") dns.push({ id: `dn-dmarc`, host: `_dmarc.${d.domain}`, type: "TXT", value: "v=DMARC1; p=quarantine; rua=mailto:dmarc@telecomsec.example", lastSeen: daysAgo(1) });
  }
  // takeover findings (category Subdomain takeover)
  for (const t of takeovers.filter((x) => x.fingerprint !== "dns-only")) {
    const host = hosts.find((h) => h.hostname.endsWith(t.host.split(".").slice(-2).join("."))) ?? hosts[0];
    findings.push({ id: `f-${++fseq}`, hostId: host.id, ip: "—", vulnId: `takeover-${t.service.toLowerCase().replace(/\W+/g, "-")}`, name: `Subdomain takeover: ${t.host} → ${t.service}`, severity: t.severity, cvss: t.severity === "high" ? 8.1 : 6.5, epss: 0, kev: false,
      category: "Subdomain takeover", engines: ["dnsx", "takeover-check"], verdict: "Passive", status: "open", baselined: false, firstSeen: t.firstSeen, lastSeen: t.lastSeen,
      evidence: { matched: t.host, output: t.evidence }, remediation: `Remove the dangling CNAME for ${t.host} or re-claim the ${t.service} resource.`, references: [] });
  }

  const candidates: AttributionCandidate[] = [
    { id: "ac-1", kind: "domain", value: "telecomsec-careers.example", reason: "Same registrant organisation and name servers as telecomsec.example", signals: ["RDAP registrant", "NS overlap"], confidence: 86, seed: "telecomsec.example", status: "pending", proposedAt: daysAgo(2), lob: "lob-it" },
    { id: "ac-2", kind: "subdomain", value: "legacy-billing.mytelco.example", reason: "Listed in the SAN of the billing portal certificate", signals: ["Certificate SAN"], confidence: 92, seed: "Billing portal", status: "pending", proposedAt: daysAgo(1), lob: "lob-bss" },
    { id: "ac-3", kind: "ip", value: "203.0.113.77", reason: "Serves the same favicon hash as portal.telecomsec.example", signals: ["Favicon hash", "Certificate CN"], confidence: 71, seed: "Corporate edge", status: "pending", proposedAt: daysAgo(3), lob: "lob-it" },
    { id: "ac-4", kind: "netblock", value: "198.51.100.128/26", reason: "Announced by AS64500 and not covered by any seed", signals: ["BGP origin AS64500"], confidence: 64, seed: "AS64500", status: "pending", proposedAt: daysAgo(5), lob: "lob-core" },
    { id: "ac-5", kind: "domain", value: "telecomsec-support.example", reason: "Matching Google site-verification TXT and web analytics id", signals: ["TXT verification", "Analytics id"], confidence: 58, seed: "telecomsec.example", status: "pending", proposedAt: daysAgo(6) },
    { id: "ac-6", kind: "domain", value: "telecom-sec.example", reason: "Look-alike name registered 9 days ago, different registrant", signals: ["Typosquat"], confidence: 22, seed: "telecomsec.example", status: "rejected", proposedAt: daysAgo(9) },
    { id: "ac-7", kind: "subdomain", value: "vpn2.telecomsec.example", reason: "Found in certificate transparency, resolves into the corporate edge seed", signals: ["crt.sh", "In-scope IP"], confidence: 95, seed: "Corporate edge", status: "accepted", proposedAt: daysAgo(14), lob: "lob-it" },
  ];
  const idSrc = ["theHarvester", "Certificate SAN", "BBOT emails", "Breach import"];
  const identities: EaIdentity[] = ["noc", "security", "admin", "priya.nair", "dan.okafor", "billing", "postmaster", "careers", "maria.lopez", "devops", "root", "sam.chen"].map((n, i) => ({
    id: `id-${i}`, value: `${n}@${i % 4 === 3 ? "mytelco.example" : "telecomsec.example"}`, type: "email", source: pick(r, idSrc), context: pick(r, ["Public web page", "PGP key server", "GitHub commit", "Certificate SAN", "Paste site"]),
    privileged: ["admin", "root", "postmaster", "security", "devops", "noc"].includes(n), firstSeen: daysAgo(int(r, 3, 200)), domain: i % 4 === 3 ? "mytelco.example" : "telecomsec.example",
  }));
  const leaked: LeakedCred[] = [
    { id: "lc-1", account: "priya.nair@telecomsec.example", domain: "telecomsec.example", source: "Collection #1", breachDate: "2019-01-07", firstSeen: daysAgo(120) },
    { id: "lc-2", account: "billing@mytelco.example", domain: "mytelco.example", source: "Combolist 2023-11", breachDate: "2023-11-14", firstSeen: daysAgo(40) },
    { id: "lc-3", account: "devops@telecomsec.example", domain: "telecomsec.example", source: "Stealer log (RedLine)", breachDate: "2024-08-02", firstSeen: daysAgo(12) },
    { id: "lc-4", account: "noc@telecomsec.example", domain: "telecomsec.example", source: "Combolist 2023-11", breachDate: "2023-11-14", firstSeen: daysAgo(40) },
  ];
  const recon: ReconEvent[] = [
    { id: "re-1", type: "CODE_REPOSITORY", value: "github.com/telecomsec-example/oss-scripts", source: "bbot:github_org", at: daysAgo(4), note: "Public repo with Ansible inventories that name OSS hosts." },
    { id: "re-2", type: "STORAGE_BUCKET", value: "s3://telecomsec-cdr-archive", source: "bbot:bucket_amazon", at: daysAgo(6), note: "Bucket name exists; listing denied." },
    { id: "re-3", type: "STORAGE_BUCKET", value: "https://tsecbackup.blob.core.windows.net", source: "bbot:bucket_azure", at: daysAgo(11), note: "Container 'public' allows anonymous listing." },
    { id: "re-4", type: "MOBILE_APP", value: "com.mytelco.selfcare (Android)", source: "bbot:google_playstore", at: daysAgo(20), note: "App references api.mytelco.example." },
    { id: "re-5", type: "AZURE_TENANT", value: "telecomsec.onmicrosoft.example", source: "bbot:azure_tenant", at: daysAgo(30), note: "Tenant with federated domains telecomsec.example and mytelco.example." },
    { id: "re-6", type: "DNS_NAME_SISTER", value: "telecomsec.example.net", source: "bbot:sister_domain", at: daysAgo(15), note: "Sister TLD, same registrant." },
    { id: "re-7", type: "SOCIAL", value: "linkedin.com/company/telecomsec-example", source: "bbot:social", at: daysAgo(40), note: "Employee names used for e-mail pattern guessing." },
  ];

  // ---------------------------------------------------------------- scans + history
  const scans: EaScan[] = [];
  let num = 1200;
  const extTargets = targets.filter((t) => t.enabled);
  for (let d = 13; d >= 0; d--) {
    for (const t of extTargets) {
      if (t.scheduleMinutes > 1440 * 3 && d % 7 !== 0) continue;
      if (t.scheduleMinutes === 10080 && d % 7 !== 0) continue;
      if (t.scheduleMinutes >= 1440 && t.scheduleMinutes < 4320 && d % 1 !== 0) continue;
      if (t.scheduleMinutes === 0) continue;
      const failed = chance(r, 0.05), cancelled = !failed && chance(r, 0.03);
      const started = NOW - d * DAY - int(r, 1, 20) * 3_600_000;
      const dur = int(r, 4, 55) * 60_000;
      const hs = hosts.filter((h) => h.targetId === t.id);
      scans.push(mkScan({ num: ++num, t, startedAt: started, dur, status: failed ? "failed" : cancelled ? "cancelled" : "completed", trigger: d % 7 === 0 && t.scheduleMinutes === 10080 ? "weekly" : "schedule", hosts: hs.length, ports: ports.filter((p) => hs.some((h) => h.id === p.hostId)).length, vulns: findings.filter((f) => hs.some((h) => h.id === f.hostId)).length, r }));
    }
  }
  // one live scan on the cloud seed, one queued on the Frankfurt scanner
  const cloudHosts = hosts.filter((h) => h.targetId === "tg-cloud");
  const live = mkScan({ num: ++num, t: targets.find((t) => t.id === "tg-cloud")!, startedAt: NOW - 7 * 60_000, dur: 0, status: "running", trigger: "manual", hosts: cloudHosts.length, ports: 0, vulns: 0, r });
  scans.push(live);
  const queued = mkScan({ num: ++num, t: targets.find((t) => t.id === "tg-ran")!, startedAt: NOW - 60_000, dur: 0, status: "queued", trigger: "schedule", hosts: 0, ports: 0, vulns: 0, r });
  scans.push(queued);
  for (const t of targets) {
    const last = [...scans].reverse().find((s) => s.targetId === t.id && s.status !== "queued");
    if (last) { t.lastScanAt = last.finishedAt ?? last.startedAt; t.lastScanId = last.id; t.lastScanStatus = last.status; }
  }
  const failures: EngineFailure[] = [
    { id: "ef-1", scanId: scans[scans.length - 5].id, targetId: "tg-edge", ip: "203.0.113.14", engine: "virustotal", error: "HTTP 429: quota exceeded (4 lookups/min on the free tier)", status: "failed", attempts: 2, at: daysAgo(0.4) },
    { id: "ef-2", scanId: scans[scans.length - 8].id, targetId: "tg-core", ip: "198.51.100.9", engine: "testssl", error: "Timed out after 120 s on 5061/tcp (SIP over TLS did not complete the handshake)", status: "failed", attempts: 1, at: daysAgo(1.1) },
    { id: "ef-3", scanId: scans[scans.length - 9].id, targetId: "tg-ran", ip: "198.51.100.71", engine: "nuclei", error: "Template update failed: network unreachable from frankfurt-dmz-02", status: "retrying", attempts: 3, at: daysAgo(1.6) },
    { id: "ef-4", scanId: scans[scans.length - 12].id, targetId: "tg-cloud", ip: "192.0.2.12", engine: "abuseipdb", error: "No API key configured", status: "resolved", attempts: 1, at: daysAgo(3) },
  ];

  // ---------------------------------------------------------------- changes + alerts
  const changes: EaChange[] = [];
  let cseq = 0;
  const ch = (dAgo: number, h: EaHost | undefined, kind: ChangeKind, severity: EaSev, detail: string, port?: number, before?: string, after?: string) => {
    if (!h) return;
    changes.push({ id: `ch-${++cseq}`, at: daysAgo(dAgo), hostId: h.id, ip: h.ip, port, kind, severity, detail, before, after, scanId: scans[Math.max(0, scans.length - 3 - Math.floor(dAgo))].id, acknowledged: dAgo > 6 && chance(r, 0.7) });
  };
  const ext = hosts.filter((h) => h.surface === "external");
  for (const p of ports.filter((x) => !x.baselined).slice(0, 22)) {
    const h = hosts.find((x) => x.id === p.hostId);
    const t = telcoClassify(p.port, p.proto, p.service, p.product, p.title);
    ch(r() * 20, h, "new_port", t ? "critical" : p.risk >= 70 ? "high" : "medium", `New open port ${p.port}/${p.proto} (${p.service}${p.product ? ", " + p.product : ""})`, p.port, "closed", `open · ${p.product} ${p.version}`.trim());
  }
  for (let i = 0; i < 6 && ext.length; i++) { const h = pick(r, ext); ch(r() * 25, h, "closed_port", "info", `Port ${pick(r, [8080, 8443, 21, 3000, 9090])}/tcp closed`, undefined, "open", "closed"); }
  const versioned = ports.filter((x) => x.version);
  for (let i = 0; i < 5 && versioned.length; i++) { const p = pick(r, versioned); const h = hosts.find((x) => x.id === p.hostId); ch(r() * 25, h, "service_change", "low", `${p.product} changed version on ${p.port}/${p.proto}`, p.port, `${p.product} ${p.version.replace(/\d+$/, (m) => String(Math.max(0, Number(m) - 1)))}`, `${p.product} ${p.version}`); }
  for (const h of ext.filter((x) => new Date(x.firstSeen).getTime() > NOW - 30 * DAY).slice(0, 5)) ch((NOW - new Date(h.firstSeen).getTime()) / DAY, h, "new_host", "medium", `New live host ${h.ip} (${h.hostname})`);
  for (const h of ext.filter((x) => !x.up).slice(0, 3)) ch(r() * 4, h, "host_down", "low", `${h.ip} stopped answering`, undefined, "up", "down");
  for (const f of findings.filter((x) => !x.baselined && x.severity !== "info").slice(0, 18)) ch((NOW - new Date(f.firstSeen).getTime()) / DAY % 28, hosts.find((h) => h.id === f.hostId), "new_vuln", f.severity, `New finding: ${f.name}`, f.port);
  for (const f of findings.filter((x) => x.status === "fixed").slice(0, 5)) ch(r() * 12, hosts.find((h) => h.id === f.hostId), "fixed_vuln", "info", `Finding no longer detected: ${f.name}`, f.port, "open", "fixed");
  for (const c of certs.filter((x) => new Date(x.notAfter).getTime() < NOW + 30 * DAY).slice(0, 8)) {
    const days = Math.round((new Date(c.notAfter).getTime() - NOW) / DAY);
    ch(r() * 3, hosts.find((h) => h.id === c.hostId), "cert_expiry", days < 0 ? "high" : days < 8 ? "high" : "medium", days < 0 ? `Certificate for ${c.cn} expired ${-days} days ago` : `Certificate for ${c.cn} expires in ${days} days`, c.port);
  }
  for (const s of subdomains.slice(-4)) ch(r() * 10, hosts[0], "new_subdomain", "low", `New sub-domain ${s.host}${s.cname ? " (CNAME " + s.cname + ")" : ""}`);
  for (const c of changes) if (c.kind === "new_subdomain") { c.ip = "—"; c.hostId = undefined; }
  changes.sort((a, b) => b.at.localeCompare(a.at));
  const channelsForDelivery = ["webhook", "teams", "splunk"];
  const alerts: EaAlert[] = changes.filter((c) => SEV_RANK[c.severity] >= 3).slice(0, 30).map((c, i) => ({
    id: `al-${i + 1}`, at: c.at, kind: c.kind, severity: c.severity, hostId: c.hostId, ip: c.ip, port: c.port,
    title: c.kind === "new_port" ? `New open port on ${c.ip}` : c.kind === "new_vuln" ? c.detail.replace("New finding: ", "") : c.kind === "cert_expiry" ? "Certificate expiring" : c.kind === "new_host" ? "New host on the surface" : c.detail,
    detail: c.detail, status: c.acknowledged ? (chance(r, 0.5) ? "closed" : "ack") : "open", changeId: c.id, ackedAt: c.acknowledged ? c.at : undefined, remark: c.acknowledged && chance(r, 0.5) ? "Expected — change ticket CHG-" + int(r, 1000, 9999) : undefined,
    delivery: channelsForDelivery.map((ch2) => ({ channel: ch2, status: ch2 === "splunk" && i % 9 === 4 ? "failed" : "sent", detail: ch2 === "splunk" && i % 9 === 4 ? "HTTP 503 from HEC endpoint" : ch2 === "teams" ? "200 OK" : ch2 === "splunk" ? "Success (code 0)" : "200 ok" })) as AlertDelivery[],
  }));

  const channels: EaChannel[] = [
    { id: "chn-webhook", kind: "webhook", name: "SecOps webhook (Slack-compatible)", url: "https://hooks.example.com/easm/secops", enabled: true, minSeverity: "medium", verifyTls: true, lastTest: { at: daysAgo(2), ok: true, detail: "200 ok in 412 ms" } },
    { id: "chn-teams", kind: "teams", name: "Teams · #attack-surface", url: "https://teams.example.com/webhook/attack-surface", enabled: true, minSeverity: "high", verifyTls: true, lastTest: { at: daysAgo(9), ok: true, detail: "200 OK in 655 ms" } },
    { id: "chn-splunk", kind: "splunk", name: "Splunk HEC (SOC)", url: "https://splunk.example.com:8088", enabled: true, minSeverity: "low", token: "", index: "easm", sourcetype: "easm:alert", verifyTls: false, lastTest: { at: daysAgo(1), ok: false, detail: "HTTP 503 Server is busy" } },
  ];

  const campaigns: Campaign[] = [
    { id: "cp-1", name: "Signalling reachability — core peering", technique: "telecom-signalling", target: "Mobile core peering", mode: "Fully Automated", region: "auto", timeoutMinutes: 120, status: "completed", progress: 100, stepIndex: 4,
      steps: TECHNIQUES[0].steps.map((s) => ({ label: s, status: "done" as const })), findings: 4, createdAt: daysAgo(10), lastRunAt: daysAgo(1) },
    { id: "cp-2", name: "KEV edge devices", technique: "kev-edge", target: "Corporate edge", mode: "Fully Automated", region: "auto", timeoutMinutes: 60, status: "running", progress: 50, stepIndex: 2,
      steps: TECHNIQUES[1].steps.map((s, i) => ({ label: s, status: i < 2 ? "done" as const : i === 2 ? "running" as const : "pending" as const })), findings: 3, createdAt: daysAgo(2), lastRunAt: daysAgo(0.1) },
    { id: "cp-3", name: "Dangling DNS chain", technique: "takeover-chain", target: "telecomsec.example", mode: "Step-by-step", region: "auto", timeoutMinutes: 30, status: "ready", progress: 0, stepIndex: -1,
      steps: TECHNIQUES[2].steps.map((s) => ({ label: s, status: "pending" as const })), findings: 0, createdAt: daysAgo(0.5) },
  ];

  const audit: AuditEntry[] = [
    ["priya.nair@telecomsec.io", "Edited seed", "Mobile core peering"], ["sam.chen@telecomsec.io", "Started scan", "Cloud ingress"], ["maria.lopez@telecomsec.io", "Accepted risk", "tls-legacy-protocols on 203.0.113.9"],
    ["dan.okafor@telecomsec.io", "Rotated scanner token", "frankfurt-dmz-02"], ["tapasvi@telecomsec.io", "Changed settings", "alert_min_vuln_severity → medium"], ["lena.hoffmann@telecomsec.io", "Added seed", "pay.telecomsec.example"],
    ["tapasvi@telecomsec.io", "Accepted baseline", "All seeds"], ["kenji.watanabe@telecomsec.io", "Expanded ASN", "AS64500 → 1 subnet"],
  ].map(([actor, action, target], i) => ({ id: `au-${i}`, at: daysAgo(i * 1.3 + 0.2), actor, action, target, ok: true }));

  // weekly snapshots of the surface (for sparklines and scan-to-scan deltas); the live point is computed from data
  const history: Snapshot[] = Array.from({ length: 12 }, (_, i) => {
    const k = 11 - i, drift = k * 0.9;
    return { at: daysAgo(k * 7 + 1), score: Math.round(58 + i * 1.1 + (r() * 4 - 2)), hosts: Math.round(62 - drift + r() * 3), services: Math.round(190 - drift * 3 + r() * 8), web: Math.round(44 - drift + r() * 2),
      open: Math.round(150 + drift * 3 + r() * 10), critical: Math.round(26 + drift * 0.8 + r() * 3), kev: Math.round(13 + drift * 0.4 + r() * 2), certsExpiring: int(r, 6, 13), telco: Math.round(14 + drift * 0.3 + r() * 2) };
  });

  return { targets, scans, failures, nodes, hosts, ports, web, certs, findings, changes, alerts, channels, domains, subdomains, dns, takeovers, candidates, identities, leaked, recon, campaigns, history, audit };
}

/* =========================================================================================== scan builder & simulator */
const CMD: Record<PhaseKey, (ip: string, scope: string) => [string, string][]> = {
  discovery: (ip, scope) => [["internetdb", `GET https://internetdb.shodan.io/${ip}`], ["crtsh", `GET https://crt.sh/?q=%25.${scope.includes(".") && !/^\d/.test(scope) ? scope : "telecomsec.example"}&output=json`], ["subfinder", `subfinder -d telecomsec.example -silent -all`]],
  ports: (_ip, scope) => [["masscan", `masscan ${scope} -p1-65535 --rate 3000 --wait 5 -oJ -`]],
  services: (ip) => [["nmap", `nmap -sV -Pn --version-light -p 22,80,443,2905,3868,5060,8443 ${ip} -oX -`], ["nmap", `nmap -sU -Pn -p 53,161,500,2123,2152,5060,8805 ${ip}`]],
  web: (ip) => [["httpx", `httpx -u ${ip} -sc -title -td -server -cdn -fr -json`], ["katana", `katana -u https://${ip} -d 2 -jc -silent`]],
  tls: (ip) => [["tlsx", `tlsx -u ${ip}:443 -san -cn -so -tv -json`], ["testssl", `testssl.sh --fast --quiet --jsonfile - ${ip}:443`]],
  vulns: (ip) => [["nuclei", `nuclei -u https://${ip} -severity critical,high,medium -etags intrusive,dos -jsonl`], ["nikto", `nikto -h ${ip} -Tuning 123b -maxtime 300s`]],
  screenshots: (ip) => [["httpx-screenshot", `httpx -u https://${ip} -screenshot -system-chrome`]],
};
function mkScan(o: { num: number; t: EaTarget; startedAt: number; dur: number; status: EaScan["status"]; trigger: EaScan["trigger"]; hosts: number; ports: number; vulns: number; r: Rng }): EaScan {
  const { t, r } = o;
  const running = o.status === "running", queued = o.status === "queued";
  const curIdx = running ? 3 : -1;
  const ip = t.kind === "cidr" || t.kind === "range" ? t.value.split(/[/-]/)[0].replace(/\.0$/, ".1") : t.value;
  const skipped: EaScan["skipped"] = [];
  if (t.profile === "fast") skipped.push({ engine: "katana", reason: "Not in the policy's fast profile" }, { engine: "testssl", reason: "Fast profile runs tlsx only" });
  skipped.push({ engine: "naabu", reason: "Policy uses masscan alone (naabu halves each engine's rate)" });
  if (t.kind === "ip" || t.kind === "host") skipped.push({ engine: "subfinder", reason: "Seed is not a domain" });
  if (o.trigger !== "weekly") skipped.push({ engine: "openvas", reason: "Deep scan not due (next in 9 days)" });
  if (t.surface === "internal") skipped.push({ engine: "internetdb", reason: "Internal surface: passive internet sources do not apply" });
  const phases: ScanPhase[] = PHASES.map((p, i) => ({
    key: p.key, label: p.label, engines: p.engines.filter((e) => !skipped.some((s) => s.engine === e)),
    status: queued ? "pending" : o.status === "failed" && i === 4 ? "failed" : o.status === "failed" && i > 4 ? "skipped" : o.status === "cancelled" && i >= 3 ? "skipped" : running ? (i < curIdx ? "done" : i === curIdx ? "running" : "pending") : "done",
    durationMs: queued || (running && i >= curIdx) ? undefined : int(r, 8, 240) * 1000, found: i === 1 ? o.ports : i === 5 ? o.vulns : i === 0 ? o.hosts : undefined,
  }));
  const logs: ScanLog[] = [], artifacts: ScanArtifact[] = [];
  let at = o.startedAt;
  for (const ph of phases) {
    if (ph.status === "pending") break;
    for (const [tool, command] of CMD[ph.key](ip, t.value)) {
      if (skipped.some((s) => s.engine === tool)) continue;
      at += int(r, 5, 90) * 1000;
      logs.push({ at: new Date(at).toISOString(), phase: ph.key, level: "info", text: `${tool}: ${command}` });
      const failedHere = ph.status === "failed" && tool === "testssl";
      artifacts.push({ id: `ar-${o.num}-${artifacts.length}`, phase: ph.key, tool, command, exitCode: failedHere ? 124 : 0, durationMs: int(r, 300, 90000), bytesOut: int(r, 200, 60000), truncated: chance(r, 0.1), timedOut: failedHere, ip,
        output: failedHere ? "Fatal error: TLS handshake did not complete within 120 s" : tool === "masscan" ? `Discovered open port 443/tcp on ${ip}\nDiscovered open port 22/tcp on ${ip}` : tool === "nmap" ? `PORT     STATE SERVICE  VERSION\n22/tcp   open  ssh      OpenSSH 7.4\n443/tcp  open  ssl/http nginx 1.18.0` : tool === "httpx" ? `https://${ip} [200] [Welcome] [nginx/1.18.0] [jQuery:1.12.4]` : tool === "nuclei" ? `[CVE-2021-23017] [network] [high] ${ip}:443` : "ok" });
      if (ph.status === "failed" && tool === "testssl") logs.push({ at: new Date(at).toISOString(), phase: ph.key, level: "error", text: "testssl timed out after 120 s; scan stopped" });
    }
    if (ph.status === "done") logs.push({ at: new Date(at).toISOString(), phase: ph.key, level: "info", text: `${ph.label} complete${ph.found !== undefined ? ` — ${ph.found} found` : ""}` });
  }
  for (const s of skipped) logs.push({ at: new Date(o.startedAt + 2000).toISOString(), phase: "discovery", level: "warn", text: `Skipped ${s.engine}: ${s.reason}` });
  logs.sort((a, b) => a.at.localeCompare(b.at));
  const done = o.status === "completed" || o.status === "failed" || o.status === "cancelled";
  return {
    id: `sc-${o.num}`, num: o.num, targetId: t.id, scope: t.value, mode: t.profile === "fast" ? "fast" : "full", deep: o.trigger === "weekly", policy: o.trigger === "weekly" ? "weekly" : "ondemand", trigger: o.trigger,
    status: o.status, startedAt: new Date(o.startedAt).toISOString(), finishedAt: done ? new Date(o.startedAt + o.dur).toISOString() : undefined,
    progress: done ? 100 : running ? 52 : 0, phases, ipsTotal: Math.min(t.scopeSize, t.maxIps), ipsUp: o.hosts, portsFound: o.ports, vulnsFound: o.vulns, changes: done ? int(r, 0, 6) : 0,
    nodeId: t.scannerId ?? "local", message: o.status === "failed" ? "testssl timed out; partial results kept" : o.status === "cancelled" ? "Cancelled by user" : running ? "Fingerprinting web services" : queued ? "Waiting for a free slot on the scanner" : "Completed",
    skipped, logs, artifacts,
  };
}

/** Start a scan in demo mode. Returns the scan. */
export function startDemoScan(o: { targetId?: string; mode: ScanMode; deep: boolean; nodeId?: string; assetIps?: string[]; trigger?: EaScan["trigger"] }): EaScan {
  const targets = targetsSlice.get();
  const t = targets.find((x) => x.id === o.targetId) ?? targets.find((x) => x.enabled)!;
  const num = Math.max(1000, ...scansSlice.get().map((s) => s.num)) + 1;
  const scan = mkScan({ num, t, startedAt: Date.now(), dur: 0, status: "queued", trigger: o.trigger ?? "manual", hosts: 0, ports: 0, vulns: 0, r: mulberry32(num) });
  scan.mode = o.mode; scan.deep = o.deep; scan.nodeId = o.nodeId || t.scannerId || "local"; scan.assetIps = o.assetIps;
  if (o.deep) scan.skipped = scan.skipped.filter((s) => s.engine !== "openvas");
  if (o.mode === "passive") scan.phases.forEach((p) => { if (p.key !== "discovery") p.status = "skipped"; });
  if (o.mode === "fast") scan.phases.forEach((p) => { if (["web", "tls", "vulns", "screenshots"].includes(p.key)) p.status = "skipped"; });
  scan.logs = [{ at: new Date().toISOString(), phase: "discovery", level: "info", text: `Queued ${o.mode} scan of ${t.label} (${t.value})${o.assetIps?.length ? ` limited to ${o.assetIps.length} asset(s)` : ""} on ${nodesSlice.get().find((n) => n.id === scan.nodeId)?.name ?? "local"}` },
    ...scan.skipped.map((s) => ({ at: new Date().toISOString(), phase: "discovery" as PhaseKey, level: "warn" as const, text: `Skipped ${s.engine}: ${s.reason}` }))];
  scan.message = "Queued";
  scansSlice.set((l) => [...l, scan]);
  targetsSlice.set((l) => l.map((x) => (x.id === t.id ? { ...x, lastScanStatus: "queued", lastScanId: scan.id } : x)));
  return scan;
}

/** Advance every running/queued demo scan one step. Called by a timer while an EASM page is open. */
export function tickDemoScans() {
  const list = scansSlice.get();
  if (!list.some((s) => s.status === "running" || s.status === "queued")) return;
  const finished: EaScan[] = [];
  const next = list.map((s) => {
    if (s.status === "queued") return { ...s, status: "running" as const, message: "Starting discovery", logs: [...s.logs, { at: new Date().toISOString(), phase: "discovery" as PhaseKey, level: "info" as const, text: "Scanner picked up the job" }], phases: s.phases.map((p, i) => (i === 0 && p.status === "pending" ? { ...p, status: "running" as const } : p)) };
    if (s.status !== "running") return s;
    const phases = s.phases.map((p) => ({ ...p }));
    const cur = phases.findIndex((p) => p.status === "running");
    const logs = [...s.logs];
    const artifacts = [...s.artifacts];
    let { portsFound, vulnsFound, ipsUp } = s;
    if (cur === -1) {
      const firstPending = phases.findIndex((p) => p.status === "pending");
      if (firstPending === -1) return s;
      phases[firstPending].status = "running";
    } else {
      const ph = phases[cur];
      const ip = s.scope.split(/[/-]/)[0];
      for (const [tool, command] of CMD[ph.key](ip, s.scope)) {
        if (s.skipped.some((x) => x.engine === tool)) continue;
        logs.push({ at: new Date().toISOString(), phase: ph.key, level: "info", text: `${tool}: ${command}` });
        artifacts.push({ id: uid("ar"), phase: ph.key, tool, command, exitCode: 0, durationMs: 1200 + Math.round(Math.random() * 8000), bytesOut: 2048, truncated: false, timedOut: false, output: "ok", ip });
      }
      const hs = hostsSlice.get().filter((h) => h.targetId === s.targetId);
      if (ph.key === "discovery") { ipsUp = hs.length; ph.found = hs.length; }
      if (ph.key === "ports") { portsFound = portsSlice.get().filter((p) => hs.some((h) => h.id === p.hostId)).length; ph.found = portsFound; }
      if (ph.key === "vulns") { vulnsFound = findingsSlice.get().filter((f) => hs.some((h) => h.id === f.hostId)).length; ph.found = vulnsFound; }
      ph.status = "done"; ph.durationMs = 1500 + Math.round(Math.random() * 3000);
      logs.push({ at: new Date().toISOString(), phase: ph.key, level: "info", text: `${ph.label} complete${ph.found !== undefined ? ` — ${ph.found} found` : ""}` });
      const nxt = phases.findIndex((p, i) => i > cur && p.status === "pending");
      if (nxt !== -1) phases[nxt].status = "running";
    }
    const counted = phases.filter((p) => p.status !== "skipped");
    const progress = Math.round((counted.filter((p) => p.status === "done").length / Math.max(1, counted.length)) * 100);
    const running = phases.find((p) => p.status === "running");
    const done = !running && !phases.some((p) => p.status === "pending");
    const ns: EaScan = { ...s, phases, logs, artifacts, portsFound, vulnsFound, ipsUp, progress: done ? 100 : progress, status: done ? "completed" : "running", message: done ? "Completed" : `${running?.label ?? ""}…`, finishedAt: done ? new Date().toISOString() : undefined };
    if (done) finished.push(ns);
    return ns;
  });
  scansSlice.set(next);
  for (const s of finished) {
    const hs = hostsSlice.get().filter((h) => h.targetId === s.targetId);
    const nowIso = new Date().toISOString();
    hostsSlice.set((l) => l.map((h) => (h.targetId === s.targetId ? { ...h, lastSeen: nowIso } : h)));
    targetsSlice.set((l) => l.map((t) => (t.id === s.targetId ? { ...t, lastScanAt: nowIso, lastScanId: s.id, lastScanStatus: "completed" } : t)));
    // one drift event per completed demo scan so the change feed visibly moves
    const h = hs[s.num % Math.max(1, hs.length)];
    if (h) {
      const c: EaChange = { id: uid("ch"), at: nowIso, hostId: h.id, ip: h.ip, port: 8443, kind: "new_port", severity: "medium", detail: `New open port 8443/tcp (https-alt) seen by scan #${s.num}`, before: "closed", after: "open · https-alt", scanId: s.id, acknowledged: false };
      changesSlice.set((l) => [c, ...l]);
      if (settingsSlice.get().alert_new_port) alertsSlice.set((l) => [{ id: uid("al"), at: nowIso, kind: c.kind, severity: c.severity, hostId: h.id, ip: h.ip, port: 8443, title: `New open port on ${h.ip}`, detail: c.detail, status: "open", changeId: c.id, delivery: channelsSlice.get().filter((x) => x.enabled && SEV_RANK[c.severity] >= SEV_RANK[x.minSeverity]).map((x) => ({ channel: x.kind, status: "sent", detail: "Delivered (demo)" })) }, ...l]);
      scansSlice.set((l) => l.map((x) => (x.id === s.id ? { ...x, changes: 1 } : x)));
    }
    logEa("Scan completed", `#${s.num} ${s.scope}`, "scanner");
  }
}

/* =========================================================================================== slices */
let WORLD: World2 | null = null;
const W = (): World2 => (WORLD ??= extendWorld(genWorld()));
export const targetsSlice = createSlice<EaTarget[]>("easm3.targets", () => W().targets, { live: () => [] });
export const scansSlice = createSlice<EaScan[]>("easm3.scans", () => W().scans, { live: () => [] });
export const failuresSlice = createSlice<EngineFailure[]>("easm3.failures", () => W().failures, { live: () => [] });
export const nodesSlice = createSlice<ScannerNode[]>("easm3.nodes", () => W().nodes, { live: () => [] });
export const hostsSlice = createSlice<EaHost[]>("easm3.hosts", () => W().hosts, { live: () => [] });
export const portsSlice = createSlice<EaPort[]>("easm3.ports", () => W().ports, { live: () => [] });
export const webSlice = createSlice<EaWeb[]>("easm3.web", () => W().web, { live: () => [] });
export const certsSlice = createSlice<EaCert[]>("easm3.certs", () => W().certs, { live: () => [] });
export const findingsSlice = createSlice<EaFinding[]>("easm3.findings", () => W().findings, { live: () => [] });
export const changesSlice = createSlice<EaChange[]>("easm3.changes", () => W().changes, { live: () => [] });
export const alertsSlice = createSlice<EaAlert[]>("easm3.alerts", () => W().alerts, { live: () => [] });
export const channelsSlice = createSlice<EaChannel[]>("easm3.channels", () => W().channels, { live: () => [] });
export const domainsSlice = createSlice<EaDomain[]>("easm3.domains", () => W().domains, { live: () => [] });
export const subdomainsSlice = createSlice<EaSubdomain[]>("easm3.subdomains", () => W().subdomains, { live: () => [] });
export const dnsSlice = createSlice<EaDns[]>("easm3.dns", () => W().dns, { live: () => [] });
export const takeoversSlice = createSlice<EaTakeover[]>("easm3.takeovers", () => W().takeovers, { live: () => [] });
export const candidatesSlice = createSlice<AttributionCandidate[]>("easm3.candidates", () => W().candidates, { live: () => [] });
export const identitiesSlice = createSlice<EaIdentity[]>("easm3.identities", () => W().identities, { live: () => [] });
export const leakedSlice = createSlice<LeakedCred[]>("easm3.leaked", () => W().leaked, { live: () => [] });
export const reconSlice = createSlice<ReconEvent[]>("easm3.recon", () => W().recon, { live: () => [] });
export const campaignsSlice = createSlice<Campaign[]>("easm3.campaigns", () => W().campaigns, { live: () => [] });
export const historySlice = createSlice<Snapshot[]>("easm3.history", () => W().history, { live: () => [] });
export const auditSlice = createSlice<AuditEntry[]>("easm3.audit", () => W().audit, { live: () => [] });
export const remediationSlice = createSlice<Record<string, RemediationItem>>("easm3.remediation", () => ({}), { live: () => ({}) });
/** Live mode: no baseline until someone accepts the current state. */
export const baselineSlice = createSlice<{ at: string; by: string }>("easm3.baseline", () => ({ at: daysAgo(21), by: "tapasvi@telecomsec.io" }), { live: () => ({ at: "", by: "" }) });
export const tagLibrarySlice = createSlice<string[]>("easm3.tags", () => ["priority", "telecom", "cloud", "pci", "decommission", "shadow-it", "partner"], { live: "seed" });

export function logEa(action: string, target: string, actor = "tapasvi@telecomsec.io", ok = true) {
  auditSlice.set((l) => [{ id: uid("au"), at: new Date().toISOString(), actor, action, target, ok }, ...l].slice(0, 500));
}

/* ---------------------------------------------------------------- techniques (validation campaigns) */
export const TECHNIQUES: { key: string; label: string; what: string; steps: string[] }[] = [
  { key: "telecom-signalling", label: "Telecom signalling reachability", what: "Confirms which signalling planes (SIGTRAN, Diameter, GTP, PFCP, SIP) answer from the internet, using scan evidence only.", steps: ["Collect telecom-plane ports from the last scans", "Confirm listener answers (handshake only)", "Map to network element and LOB", "Rank by plane severity", "Raise findings + notify owners"] },
  { key: "kev-edge", label: "KEV on edge devices", what: "Chains a CISA KEV-listed version on a VPN, gateway or mail edge to the exposed login surface — no exploitation.", steps: ["List KEV CVEs on external services", "Confirm version from banner + template", "Check login surface and MFA hints", "Correlate with console asset and EDR", "Open priority findings"] },
  { key: "takeover-chain", label: "Dangling DNS chain", what: "Follows CNAMEs to third-party services and confirms the unclaimed fingerprint.", steps: ["Resolve CNAME chains", "Match provider fingerprints", "HTTP probe candidate", "Assess cookie / CSP scope of parent domain", "Raise takeover findings"] },
  { key: "mgmt-plane", label: "Management plane exposure", what: "Finds BMC, EMS/OSS and NETCONF/SNMP surfaces and checks for default credentials hints (no login attempts).", steps: ["Find management fingerprints", "Check TLS and certificate ownership", "Look for default-credential banners", "Map to asset owner", "Raise findings"] },
];

/* ---------------------------------------------------------------- settings */
export interface SettingDef { key: string; group: string; label: string; help: string; type: "bool" | "number" | "text" | "select" | "secret"; options?: string[]; min?: number; max?: number; def: string | number | boolean }
export const SETTINGS: SettingDef[] = [
  { key: "auto_scan", group: "Pipeline", label: "Background scheduler", help: "Run each seed when its own repeat interval is due.", type: "bool", def: true },
  { key: "weekly_scan_enabled", group: "Pipeline", label: "Weekly scan policy", help: "Re-scan every enabled seed 7 days after its last scan.", type: "bool", def: false },
  { key: "passive_enabled", group: "Pipeline", label: "Passive phase", help: "Internet databases first; no packets to the target.", type: "bool", def: true },
  { key: "fast_enabled", group: "Pipeline", label: "Fast discovery", help: "SYN sweep with masscan / naabu before verification.", type: "bool", def: true },
  { key: "active_enabled", group: "Pipeline", label: "Active verification", help: "nmap service/version scan and nuclei templates.", type: "bool", def: true },
  { key: "udp_enabled", group: "Pipeline", label: "UDP pass", help: "nmap -sU on the major and telecom UDP ports (DNS, SNMP, IKE, SIP, GTP, PFCP).", type: "bool", def: true },
  { key: "os_detect_enabled", group: "Pipeline", label: "OS / device fingerprint", help: "nmap -O on live hosts during verification.", type: "bool", def: true },
  { key: "full_sweep_days", group: "Pipeline", label: "Full 65,535-port sweep every (days)", help: "Other scans sweep the top ports plus everything known open.", type: "number", min: 1, max: 90, def: 30 },
  { key: "deep_recheck_hours", group: "Pipeline", label: "Slow-engine recheck (hours)", help: "Unchanged hosts get nuclei / web / screenshots this often; 0 = every scan.", type: "number", min: 0, max: 168, def: 12 },
  { key: "port_close_misses", group: "Pipeline", label: "Misses before a port closes", help: "Consecutive authoritative scans a port or finding must be missing before it is closed / fixed.", type: "number", min: 1, max: 5, def: 2 },
  { key: "tcp_discovery_engine", group: "Engines", label: "TCP discovery engine", help: "masscan is the fastest raw SYN sweep; both double-check at half the rate each.", type: "select", options: ["masscan", "naabu", "both"], def: "masscan" },
  { key: "nmap_enabled", group: "Engines", label: "nmap", help: "Without nmap the active phase is skipped, never simulated.", type: "bool", def: true },
  { key: "nuclei_enabled", group: "Engines", label: "nuclei", help: "Non-intrusive templates on web and network services.", type: "bool", def: true },
  { key: "nuclei_template_days", group: "Engines", label: "nuclei template refresh (days)", help: "How often detection templates are refreshed.", type: "number", min: 1, max: 30, def: 7 },
  { key: "httpx_enabled", group: "Engines", label: "httpx", help: "Status, title, tech, CDN, security headers.", type: "bool", def: true },
  { key: "tlsx_enabled", group: "Engines", label: "tlsx", help: "Certificate facts on TLS ports.", type: "bool", def: true },
  { key: "sslscan_enabled", group: "Engines", label: "sslscan", help: "Protocol / cipher audit, Heartbleed.", type: "bool", def: true },
  { key: "testssl_enabled", group: "Engines", label: "testssl.sh", help: "Fast protocol and cipher checks on the first TLS port per host.", type: "bool", def: true },
  { key: "nikto_enabled", group: "Engines", label: "nikto", help: "Bounded safe web checks on up to two web ports per host.", type: "bool", def: true },
  { key: "katana_enabled", group: "Engines", label: "katana crawl", help: "Crawl live web services and feed endpoints to nuclei.", type: "bool", def: true },
  { key: "screenshot_enabled", group: "Engines", label: "Screenshots", help: "Landing-page screenshot of each web service.", type: "bool", def: true },
  { key: "takeover_enabled", group: "Engines", label: "Takeover check", help: "Check resolved CNAMEs for dangling third-party services.", type: "bool", def: true },
  { key: "bbot_enabled", group: "Engines", label: "BBOT recursive recon", help: "Slow; finds code repos, buckets, sister domains and apps.", type: "bool", def: false },
  { key: "deep_scan_engine", group: "Engines", label: "Deep scan engine", help: "Nessus / OpenVAS deep vulnerability scan driven by policy.", type: "select", options: ["off", "openvas", "nessus", "nessus,openvas"], def: "openvas" },
  { key: "first_scan_deep", group: "Engines", label: "Deep scan on a seed's first scan", help: "", type: "bool", def: true },
  { key: "deep_scan_biweekly", group: "Engines", label: "Deep scan every 14 days", help: "", type: "bool", def: true },
  { key: "passive_sources", group: "Passive & OSINT", label: "Passive sources", help: "Comma list of per-IP passive lookups.", type: "text", def: "internetdb,crtsh,alienvault,virustotal,abuseipdb,leakix,urlhaus" },
  { key: "subfinder_enabled", group: "Passive & OSINT", label: "subfinder", help: "Passive sub-domain discovery for domain seeds.", type: "bool", def: true },
  { key: "amass_enabled", group: "Passive & OSINT", label: "OWASP Amass", help: "Additional passive enumeration (slow).", type: "bool", def: false },
  { key: "asnmap_enabled", group: "Passive & OSINT", label: "Expand ASN / org seeds", help: "Propose announced CIDRs for an ASN seed before scanning.", type: "bool", def: true },
  { key: "theharvester_enabled", group: "Passive & OSINT", label: "theHarvester", help: "Sub-domains and e-mail identities for domain seeds.", type: "bool", def: false },
  { key: "vt_key", group: "Passive & OSINT", label: "VirusTotal API key", help: "Free v3 key enables IP reputation.", type: "secret", def: "" },
  { key: "otx_key", group: "Passive & OSINT", label: "AlienVault OTX key", help: "Required for OTX passive DNS.", type: "secret", def: "" },
  { key: "securitytrails_key", group: "Passive & OSINT", label: "SecurityTrails key", help: "", type: "secret", def: "" },
  { key: "pdcp_key", group: "Passive & OSINT", label: "ProjectDiscovery Cloud key", help: "Needed for asnmap organisation lookups.", type: "secret", def: "" },
  { key: "max_scope", group: "Limits", label: "Largest seed (addresses)", help: "A seed bigger than this is refused; split it or raise the limit.", type: "number", min: 1, max: 16777216, def: 16777216 },
  { key: "discovery_shard_ips", group: "Limits", label: "Shard size (addresses)", help: "Split a range seed larger than this into shards swept in parallel; 0 = never.", type: "number", min: 0, max: 1048576, def: 65536 },
  { key: "fast_rate", group: "Limits", label: "Discovery rate (packets/s)", help: "masscan / naabu packet rate.", type: "number", min: 100, max: 100000, def: 3000 },
  { key: "rate_limit", group: "Limits", label: "nmap --min-rate cap", help: "Packets per second for verification.", type: "number", min: 10, max: 10000, def: 1000 },
  { key: "host_timeout", group: "Limits", label: "Host timeout (s)", help: "Give up on a filtered host instead of hanging.", type: "number", min: 30, max: 3600, def: 420 },
  { key: "max_concurrent_scans", group: "Limits", label: "Concurrent scans", help: "Scans the console runs at once.", type: "number", min: 1, max: 16, def: 3 },
  { key: "max_tool_procs", group: "Limits", label: "Concurrent heavy tools", help: "Process-wide cap on nmap / masscan / nuclei.", type: "number", min: 1, max: 64, def: 12 },
  { key: "screenshot_cap", group: "Limits", label: "Screenshots per scan", help: "", type: "number", min: 0, max: 1000, def: 60 },
  { key: "scan_exclusions", group: "Limits", label: "Never scan (exclusions)", help: "IPs, CIDRs or ranges that never receive packets, whatever the seed says.", type: "text", def: "198.51.100.254, 203.0.113.62" },
  { key: "alert_new_port", group: "Alerts", label: "Alert on new open port", help: "", type: "bool", def: true },
  { key: "alert_new_vuln", group: "Alerts", label: "Alert on new finding", help: "", type: "bool", def: true },
  { key: "alert_new_host", group: "Alerts", label: "Alert on new / returning / offline host", help: "", type: "bool", def: true },
  { key: "alert_new_subdomain", group: "Alerts", label: "Alert on new sub-domain", help: "", type: "bool", def: true },
  { key: "alert_min_vuln_severity", group: "Alerts", label: "Lowest finding severity that alerts", help: "", type: "select", options: ["critical", "high", "medium", "low"], def: "medium" },
  { key: "alert_cert_days", group: "Alerts", label: "Warn before certificate expiry (days)", help: "", type: "number", min: 1, max: 120, def: 30 },
  { key: "ticket_auto_enabled", group: "Integrations", label: "Auto-ticket new confirmed findings", help: "Creates a ticket for each new finding at or above the severity below.", type: "bool", def: false },
  { key: "ticket_auto_min_severity", group: "Integrations", label: "Auto-ticket minimum severity", help: "", type: "select", options: ["critical", "high", "medium"], def: "critical" },
  { key: "siem_splunk_enabled", group: "Integrations", label: "Push changes + findings to Splunk", help: "Uses the Splunk HEC channel.", type: "bool", def: false },
  { key: "siem_push_minutes", group: "Integrations", label: "SIEM push interval (minutes)", help: "", type: "number", min: 5, max: 1440, def: 15 },
  { key: "export_enabled", group: "Integrations", label: "Scheduled inventory export", help: "Writes CSV/JSON exports on the server.", type: "bool", def: false },
  { key: "export_hours", group: "Integrations", label: "Export every (hours)", help: "", type: "number", min: 1, max: 720, def: 24 },
  { key: "report_enabled", group: "Integrations", label: "Scheduled summary report", help: "Sent through the alert channels.", type: "bool", def: false },
  { key: "report_hours", group: "Integrations", label: "Report every (hours)", help: "", type: "number", min: 24, max: 720, def: 168 },
  { key: "artifacts_enabled", group: "Artifacts", label: "Record scan commands", help: "Keep every command a scan ran with exit code and output tail.", type: "bool", def: true },
  { key: "artifact_max_kb", group: "Artifacts", label: "Output tail per command (KB)", help: "", type: "number", min: 0, max: 1024, def: 64 },
  { key: "artifact_retention_days", group: "Artifacts", label: "Keep artifacts (days)", help: "", type: "number", min: 1, max: 365, def: 30 },
];
export type SettingsMap = Record<string, string | number | boolean>;
export const settingsSlice = createSlice<SettingsMap>("easm3.settings", () => Object.fromEntries(SETTINGS.map((s) => [s.key, s.def])), { live: "seed" });

/* ---------------------------------------------------------------- scan policies */
export interface PolicyStep { key: string; label: string; type: "bool" | "tools" | "ports" | "deep"; tools?: string[]; what: string }
export const POLICY_STEPS: PolicyStep[] = [
  { key: "passive", label: "Passive recon", type: "tools", tools: ["internetdb", "crtsh", "reputation", "subfinder", "dnsx", "takeover", "osint"], what: "No packets to the target: InternetDB, crt.sh, reputation feeds, sub-domains, takeover check, OSINT sources." },
  { key: "ports", label: "Port sweep", type: "ports", what: "Top ports, automatic (full sweep when due) or all 65,535 on live hosts." },
  { key: "engines", label: "Discovery engine", type: "tools", tools: ["masscan", "naabu"], what: "masscan alone is fastest; adding naabu double-checks at half rate each." },
  { key: "verify", label: "nmap verification", type: "bool", what: "Service/version on swept + major + known ports, safe NSE (vulners, Heartbleed, SMBv1)." },
  { key: "udp", label: "UDP", type: "bool", what: "UDP probe of DNS, SNMP, IKE, SIP, GTP, PFCP, RADIUS." },
  { key: "katana", label: "Katana crawl", type: "bool", what: "Crawl each web service for extra pages to test." },
  { key: "nuclei", label: "nuclei", type: "bool", what: "Non-intrusive templates on web and network services." },
  { key: "web", label: "Web / TLS", type: "tools", tools: ["httpx", "tlsx", "sslscan", "testssl", "nikto", "whatweb", "wafw00f"], what: "Fingerprint, TLS audit and safe web checks." },
  { key: "mirror", label: "Mirror & screenshots", type: "bool", what: "Landing-page snapshot, HTML mirror and page screenshots." },
  { key: "identity", label: "Identity", type: "bool", what: "ASN / whois owner for hosts that lack it." },
  { key: "bbot", label: "BBOT", type: "bool", what: "Optional recursive recon (slow)." },
  { key: "deep", label: "Deep scan", type: "deep", what: "Off · when due · every run of this policy." },
];
export type PolicyValue = boolean | string | string[];
export type Policy = Record<string, PolicyValue>;
const POLICY_DEFAULT: Policy = { passive: ["internetdb", "crtsh", "reputation", "subfinder", "dnsx", "takeover", "osint"], ports: "full", engines: ["masscan"], verify: true, udp: true, katana: true, nuclei: true, web: ["httpx", "tlsx", "sslscan", "testssl", "nikto", "wafw00f"], mirror: true, identity: true, bbot: false, deep: "due" };
export const policiesSlice = createSlice<{ ondemand: Policy; weekly: Policy; updatedAt: string; updatedBy: string }>("easm3.policies", () => ({ ondemand: { ...POLICY_DEFAULT }, weekly: { ...POLICY_DEFAULT, ports: "auto" }, updatedAt: daysAgo(12), updatedBy: "tapasvi@telecomsec.io" }), { live: () => ({ ondemand: { ...POLICY_DEFAULT }, weekly: { ...POLICY_DEFAULT, ports: "auto" }, updatedAt: "", updatedBy: "" }) });
export const POLICY_DEFAULTS = POLICY_DEFAULT;

/* ---------------------------------------------------------------- queries, lists, workflows */
const seedEaQueries = (): SavedQuery[] => [
  { id: "q-1", name: "Telecom signalling on the internet", type: "Services", conditions: [{ field: "telecom", op: "is", value: "yes" }, { field: "surface", op: "is", value: "external" }], by: "system", shipped: true },
  { id: "q-2", name: "Remote admin exposed (RDP / Telnet / SSH)", type: "Services", conditions: [{ field: "port", op: "in list", value: "Remote admin ports" }], by: "system", shipped: true },
  { id: "q-3", name: "KEV findings still open", type: "Findings", conditions: [{ field: "kev", op: "is", value: "yes" }, { field: "status", op: "is", value: "open" }], by: "system", shipped: true },
  { id: "q-4", name: "Certificates expiring in 30 days", type: "Certificates", conditions: [{ field: "days_left", op: "<=", value: "30" }], by: "system", shipped: true },
  { id: "q-5", name: "Web apps missing HSTS", type: "Web apps", conditions: [{ field: "missing_header", op: "contains", value: "Strict-Transport-Security" }], by: "system", shipped: true },
  { id: "q-6", name: "Core LOB hosts with risk ≥ 70", type: "Hosts", conditions: [{ field: "lob", op: "is", value: "lob-core" }, { field: "risk", op: ">=", value: "70" }], by: "priya.nair@telecomsec.io" },
];
/** Live mode: the built-in queries only. */
export const savedQueriesSlice = createSlice<SavedQuery[]>("easm3.queries", seedEaQueries, { live: () => seedEaQueries().filter((q) => q.shipped) });
const seedRefLists = (): RefList[] => [
  { id: "rl-1", name: "Remote admin ports", type: "Port", values: ["22", "23", "3389", "5900", "5985"], description: "Ports that should only be reachable through the bastion.", updatedAt: daysAgo(30) },
  { id: "rl-2", name: "Approved CDN edges", type: "IP", values: ["192.0.2.3", "192.0.2.4", "192.0.2.9"], description: "Third-party edges we accept as fronting our apps.", updatedAt: daysAgo(12) },
  { id: "rl-3", name: "Roaming partner signalling peers", type: "IP", values: ["198.51.100.200", "198.51.100.201"], description: "The only sources allowed to reach SIGTRAN / Diameter.", updatedAt: daysAgo(60) },
  { id: "rl-4", name: "Brand domains", type: "Domain", values: ["telecomsec.example", "mytelco.example"], description: "Registered brand domains.", updatedAt: daysAgo(90) },
];
/** Live mode: only the generic port list (the demo IPs and domains are an example operator's). */
export const refListsSlice = createSlice<RefList[]>("easm3.reflists", seedRefLists, { live: () => seedRefLists().filter((l) => l.type === "Port").map((l) => ({ ...l, updatedAt: new Date().toISOString() })) });
const seedEaWorkflows = (): Workflow[] => [
  { id: "wf-1", name: "Ticket new KEV findings", description: "Creates a remediation ticket for every open KEV finding without one.", types: ["Findings"], action: "ticket", param: "High", enabled: true, shipped: true, runs: [{ at: daysAgo(2), items: 3, detail: "3 tickets created" }] },
  { id: "wf-2", name: "Notify SOC on telecom exposure", description: "Sends telecom-plane exposures to the SecOps webhook.", types: ["Services"], action: "notify", param: "chn-webhook", enabled: true, shipped: true, runs: [] },
  { id: "wf-3", name: "Tag shadow IT", description: "Tags hosts that are not linked to a console asset as shadow-it.", types: ["Hosts"], action: "tag", param: "shadow-it", enabled: false, runs: [] },
  { id: "wf-4", name: "Re-scan hosts with changed services", description: "Starts a scan of hosts whose service versions changed.", types: ["Hosts"], action: "rescan", param: "full", enabled: true, runs: [{ at: daysAgo(5), items: 2, detail: "2 hosts queued" }] },
];
/** Live mode: the built-in workflows, never run. */
export const workflowsSlice = createSlice<Workflow[]>("easm3.workflows", seedEaWorkflows, { live: () => seedEaWorkflows().filter((w) => w.shipped).map((w) => ({ ...w, runs: [] })) });

/* =========================================================================================== derived analytics */
export const daysLeft = (iso: string) => Math.round((new Date(iso).getTime() - Date.now()) / DAY);
export const isOpen = (f: EaFinding) => f.status === "open" || f.status === "in-progress";
export function surfaceScore(findings: EaFinding[], certs: EaCert[], takeovers: EaTakeover[], ports: EaPort[], hosts: EaHost[], leaked: LeakedCred[] = []) {
  const ext = new Set(hosts.filter((h) => h.surface === "external").map((h) => h.id));
  const telco = findings.filter((f) => isOpen(f) && f.telco && ext.has(f.hostId)).length;
  const { score, grade } = scoreBreakdown(findings, certs, takeovers, ports, hosts, leaked);
  return { score, grade, telco };
}
/** Priority used for the KEV-first fix list: KEV first, then EPSS × CVSS, exposure and asset criticality. */
export function priorityOf(f: EaFinding, h?: EaHost) {
  return (f.kev ? 100 : 0) + f.cvss * 4 + f.epss * 30 + (f.telco ? 18 : 0) + (h?.surface === "external" ? 6 : 0) + SEV_RANK[f.severity] * 3;
}
export function remediationSig(f: EaFinding) { return `${f.vulnId}`; }

/* ---------------------------------------------------------------- console asset linking (IP + LOB, never merged) */
export interface AssetLink { state: "linked" | "ambiguous" | "unlinked"; lob?: string; matches: Asset[]; elsewhere: Asset[] }
export function linkAssets(host: EaHost, targetLob: string | undefined, assets: Asset[]): AssetLink {
  const lob = host.lob ?? targetLob;
  const lobN = eaLobs().find((l) => l.id === lob)?.name;
  const same = assets.filter((a) => a.class === "UnifiedDevice" && a.ip === host.ip);
  const matches = same.filter((a) => a.lob === lobN);
  const elsewhere = same.filter((a) => a.lob !== lobN);
  return { state: matches.length === 1 ? "linked" : matches.length > 1 ? "ambiguous" : "unlinked", lob, matches, elsewhere };
}


/* =========================================================================================== rebuild: extended model
 * Everything below extends the scan-derived world with what an operator needs on top of raw scan data: testing status,
 * cloud resources, finding validation, attack paths, alert rules, exposure policies, reports, tickets, saved views,
 * pushes to the vulnerability module and a 90-day daily history. All of it is optional on the server side: in connected
 * mode these collections are kept locally (see live/easm.ts) unless the server has a matching route. */
export interface CloudResource {
  id: string; provider: "AWS" | "Azure" | "Google Cloud" | "Cloudflare"; kind: "Storage bucket" | "Load balancer" | "CDN distribution" | "Kubernetes API" | "Function URL" | "Database endpoint" | "VM public IP" | "Tenant";
  name: string; account: string; region: string; public: boolean; sanctioned: boolean; lob: string; hostId?: string; ip?: string; url?: string;
  firstSeen: string; lastSeen: string; risk: number; issue?: string; source: string;
}
export interface PathStep { label: string; tactic: string; technique: string; evidence: string; findingId?: string; hostId?: string; kind: "entry" | "pivot" | "impact" }
export interface AttackPath {
  id: string; name: string; summary: string; steps: PathStep[]; impact: string; score: number; likelihood: "high" | "medium" | "low";
  status: "open" | "validating" | "validated" | "mitigated"; lob: string; campaignId?: string; firstSeen: string; breakAt: number; fix: string;
}
export type RuleTrigger = "new_port" | "new_host" | "new_vuln" | "kev" | "telco" | "takeover" | "cert_expiry" | "new_subdomain" | "leaked_cred" | "policy";
export interface AlertRule { id: string; name: string; trigger: RuleTrigger; minSeverity: EaSev; lob: string; channels: string[]; enabled: boolean; throttleMin: number; fired: number; lastFired?: string; createTicket: boolean; shipped?: boolean }
export interface ExposurePolicy { id: string; name: string; framework: "PCI DSS 4.0" | "ISO 27001" | "NIS2" | "GSMA FS.11" | "CIS" | "Internal"; control: string; description: string; check: PolicyCheck; severity: EaSev; enabled: boolean; lob: string }
export type PolicyCheck = "no_telco_internet" | "no_remote_admin" | "tls_modern" | "cert_valid" | "hsts" | "no_kev" | "no_takeover" | "dmarc_enforced" | "no_public_bucket" | "no_db_internet" | "mgmt_not_public" | "no_file_sharing";
export interface ReportDef { id: string; name: string; kind: "executive" | "technical" | "delta" | "telecom" | "compliance"; scope: string; schedule: "none" | "daily" | "weekly" | "monthly"; recipients: string[]; format: "PDF" | "HTML" | "CSV"; lastRun?: string; createdBy: string }
export interface ReportRun { id: string; reportId: string; at: string; by: string; status: "ready" | "failed" | "sent"; pages: number; detail: string }
export interface EaTicket { id: string; system: "jira" | "servicenow"; key: string; url: string; refKind: "finding" | "takeover" | "host" | "path"; refId: string; title: string; severity: EaSev; status: "Open" | "In Progress" | "Resolved" | "Closed"; createdAt: string; syncedAt: string; auto: boolean; assignee?: string; error?: string }
export type AssetType = "domain" | "subdomain" | "ip" | "netblock" | "asn" | "cloud" | "webapp" | "service" | "technology" | "certificate";
export interface SavedView { id: string; type: AssetType; name: string; q: string; filters: Record<string, string[]>; locked?: boolean; by: string; createdAt: string }
export interface VmPush { id: string; at: string; by: string; findingIds: string[]; created: number; updated: number; mode: "demo" | "live"; detail: string }
export interface DailyPoint { at: string; score: number; assets: number; exposures: number; critical: number; kev: number; newAssets: number; fixed: number }
export interface Integration { id: "jira" | "servicenow" | "teams" | "vm" | "splunk" | "webhook"; enabled: boolean; url: string; project?: string; user?: string; token?: string; extra?: Record<string, string>; lastTest?: { at: string; ok: boolean; detail: string } }

interface World2 extends World {
  cloud: CloudResource[]; paths: AttackPath[]; rules: AlertRule[]; exposurePolicies: ExposurePolicy[]; reports: ReportDef[]; reportRuns: ReportRun[];
  tickets: EaTicket[]; views: SavedView[]; daily: DailyPoint[];
}

const ROLE_CRIT: Record<string, number> = { stp: 5, pgw: 5, upf: 5, sbc: 5, smsc: 4, bgp: 5, oss: 4, bmc: 4, acs: 4, admin: 4, db: 4, k8s: 4, vpn: 4, mail: 3, dns: 4, "web-edge": 3, apps: 2, "web-modern": 2 };

function extendWorld(w: World): World2 {
  const r = mulberry32(90210);
  const tmap = new Map(w.targets.map((t) => [t.id, t]));
  for (const t of w.targets) { t.status = t.id === "tg-lab" ? "blocked" : "allowed"; t.blockReason = t.id === "tg-lab" ? "Lab rebuild — no scanning until the change window closes" : undefined; t.source = t.expandedFrom ? "asn" : "manual"; }
  for (const h of w.hosts) {
    h.criticality = ROLE_CRIT[h.role] ?? 3;
    h.testing = h.attribution === "third-party" ? "saas" : h.attribution === "unverified" ? "not-reviewed" : h.attribution === "out-of-scope" ? "not-approved" : "approved";
    if (h.surface === "external" && !h.owner) h.owner = tmap.get(h.targetId)?.owner;
  }
  for (const s of w.subdomains) s.testing = s.cname && !s.live ? "not-reviewed" : s.attribution === "third-party" ? "saas" : "approved";
  w.domains[0].registrant = "TelecomSec Ltd"; w.domains[0].spf = "-all"; w.domains[0].dmarc = "quarantine";
  w.domains[1].registrant = "TelecomSec Ltd"; w.domains[1].spf = "~all"; w.domains[1].dmarc = "none";
  w.domains[2].registrant = "Redacted for privacy"; w.domains[2].spf = "missing"; w.domains[2].dmarc = "missing";
  w.domains.forEach((d) => (d.testing = d.id === "d-3" ? "not-reviewed" : "approved"));
  for (const x of w.web) x.login = /sign in|log ?in|login|vpn|owa|ilo|idrac|enm|netact|grafana|jenkins/i.test(x.title + x.server + x.url);
  w.leaked.forEach((l, i) => { l.status = i === 0 ? "reset" : "new"; l.privileged = /devops|noc|admin|root/.test(l.account); l.exposure = /stealer/i.test(l.source) ? "cookie" : /combolist/i.test(l.source) ? "plaintext" : "hash"; });
  w.leaked.push(
    { id: "lc-5", account: "svc-oss-backup@telecomsec.example", domain: "telecomsec.example", source: "Stealer log (Lumma)", breachDate: daysAgo(9).slice(0, 10), firstSeen: daysAgo(6), status: "new", privileged: true, exposure: "cookie" },
    { id: "lc-6", account: "lena.hoffmann@mytelco.example", domain: "mytelco.example", source: "Paste site", breachDate: daysAgo(70).slice(0, 10), firstSeen: daysAgo(65), status: "ignored", privileged: false, exposure: "hash" },
  );

  // findings: validation state, exploit maturity, owner and due date (SLA by severity)
  const SLA: Record<EaSev, number> = { critical: 7, high: 30, medium: 90, low: 180, info: 365 };
  for (const f of w.findings) {
    const h = w.hosts.find((x) => x.id === f.hostId);
    f.exploit = f.kev ? "Weaponized" : f.epss >= 0.1 || /git-config|directory-listing|snmp-public/.test(f.vulnId) ? "PoC" : "Unproven";
    f.validation = f.status === "false-positive" ? "false-positive" : f.kev || f.telco || f.category === "Subdomain takeover" && f.name.includes("Azure") ? "validated" : f.verdict === "Active" ? "likely" : "unvalidated";
    f.validationLog = f.validation === "validated" ? [{ at: f.lastSeen, by: f.kev ? "nuclei (network template)" : "nmap handshake", text: f.kev ? "Version and a safe template response both match; no exploit was attempted." : "Listener answered the protocol handshake from an internet vantage point." }] : [];
    f.owner = h?.owner ?? tmap.get(h?.targetId ?? "")?.owner;
    f.dueAt = new Date(new Date(f.firstSeen).getTime() + SLA[f.severity] * DAY).toISOString();
  }

  // cloud resources (sanctioned accounts vs unknown ones = shadow IT)
  const cloudHosts = w.hosts.filter((h) => h.cloud);
  const C = (provider: CloudResource["provider"], kind: CloudResource["kind"], name: string, account: string, region: string, pub: boolean, sanctioned: boolean, lob: string, risk: number, issue?: string, h?: EaHost, url?: string): CloudResource =>
    ({ id: `cl-${name.replace(/\W+/g, "-")}`, provider, kind, name, account, region, public: pub, sanctioned, lob, hostId: h?.id, ip: h?.ip, url, firstSeen: daysAgo(int(r, 10, 300)), lastSeen: daysAgo(r()), risk, issue, source: sanctioned ? `${provider} connector` : "Passive DNS + bucket enumeration" });
  const cloud: CloudResource[] = [
    C("AWS", "Load balancer", "selfcare-prod-alb", "111122223333 (prod)", "us-east-1", true, true, "lob-bss", 35, undefined, cloudHosts[1], "https://app.mytelco.example"),
    C("AWS", "Kubernetes API", "eks-digital-prod", "111122223333 (prod)", "us-east-1", true, true, "lob-cloud", 82, "API server endpoint is public (0.0.0.0/0)", cloudHosts.find((h) => h.role === "k8s")),
    C("AWS", "Storage bucket", "telecomsec-cdr-archive", "111122223333 (prod)", "eu-central-1", false, true, "lob-core", 20, undefined, undefined, "s3://telecomsec-cdr-archive"),
    C("AWS", "Storage bucket", "mytelco-assets-old", "unknown", "us-east-1", true, false, "lob-bss", 88, "Bucket deleted but still referenced by a CNAME — takeover risk", undefined, "s3://mytelco-assets-old"),
    C("AWS", "Function URL", "otp-relay-lambda", "444455556666 (marketing)", "eu-west-1", true, false, "lob-it", 64, "Unauthenticated function URL; account not onboarded", undefined, "https://abc123.lambda-url.eu-west-1.on.aws"),
    C("AWS", "Database endpoint", "reporting-rds", "111122223333 (prod)", "us-east-1", true, true, "lob-cloud", 71, "Publicly accessible flag set", cloudHosts.find((h) => h.role === "db")),
    C("Azure", "Storage bucket", "tsecbackup/public", "Sub: Corp-IT", "westeurope", true, false, "lob-it", 90, "Container allows anonymous listing"),
    C("Azure", "Tenant", "telecomsec.onmicrosoft.example", "Tenant", "global", true, true, "lob-it", 10),
    C("Azure", "VM public IP", "promo-app-svc", "Sub: Marketing (unknown owner)", "northeurope", true, false, "lob-it", 76, "App Service deleted; DNS still points to it"),
    C("Google Cloud", "Load balancer", "partner-api-gw", "tsec-partners", "europe-west3", true, true, "lob-core", 42, undefined, undefined, "https://partners.telecomsec.example"),
    C("Google Cloud", "Storage bucket", "tsec-ml-training", "tsec-analytics-sandbox", "us-central1", true, false, "lob-cloud", 58, "Project not in the asset register"),
    C("Cloudflare", "CDN distribution", "www.telecomsec.example", "TelecomSec account", "global", true, true, "lob-it", 12, undefined, w.hosts.find((h) => h.cdn), "https://www.telecomsec.example"),
    C("Cloudflare", "CDN distribution", "static.mytelco.example", "TelecomSec account", "global", true, true, "lob-bss", 15),
  ];

  // attack paths, chained from real findings in the world
  const F = (pred: (f: EaFinding) => boolean) => w.findings.find((f) => pred(f) && isOpen(f));
  const H = (id?: string) => w.hosts.find((h) => h.id === id);
  const paths: AttackPath[] = [];
  const P = (id: string, name: string, summary: string, steps: PathStep[], impact: string, score: number, status: AttackPath["status"], lob: string, fix: string, breakAt: number, campaignId?: string) =>
    paths.push({ id, name, summary, steps, impact, score, likelihood: score >= 80 ? "high" : score >= 55 ? "medium" : "low", status, lob, fix, breakAt, campaignId, firstSeen: daysAgo(int(r, 2, 40)) });
  const kevVpn = F((f) => f.kev && /vpn|sslvpn|remote/.test(H(f.hostId)?.hostname ?? "")) ?? F((f) => f.kev);
  if (kevVpn) P("ap-1", "KEV on remote-access edge → internal network", "A CISA KEV version on the VPN edge is reachable from the internet; leaked staff credentials make post-exploitation sign-in likely.", [
    { kind: "entry", label: `${kevVpn.name}`, tactic: "Initial Access", technique: "T1190 Exploit Public-Facing Application", evidence: kevVpn.evidence.output, findingId: kevVpn.id, hostId: kevVpn.hostId },
    { kind: "pivot", label: "Valid accounts from a stealer log (devops@)", tactic: "Credential Access", technique: "T1078 Valid Accounts", evidence: "devops@telecomsec.example appears in a 2024 stealer log with session cookies." },
    { kind: "pivot", label: "VPN pool routes to the OSS management VRF", tactic: "Lateral Movement", technique: "T1133 External Remote Services", evidence: "VPN split-tunnel config lists 10.0.0.0/10." },
    { kind: "impact", label: "Control of RAN element managers", tactic: "Impact", technique: "T1565 Data Manipulation", evidence: "ENM / NetAct reachable from the VPN pool." },
  ], "Network-wide RAN configuration change", 94, "validated", "lob-it", "Patch the VPN appliance to the fixed release and force a credential reset for the leaked accounts.", 0, "cp-2");
  const sig = F((f) => f.telco === "ss7" || f.telco === "diameter") ?? F((f) => !!f.telco);
  if (sig) P("ap-2", "Signalling interface exposed to the internet", "A signalling listener answers from the internet instead of only from roaming partners.", [
    { kind: "entry", label: sig.name, tactic: "Initial Access", technique: "T1190 Exploit Public-Facing Application", evidence: sig.evidence.output, findingId: sig.id, hostId: sig.hostId },
    { kind: "pivot", label: "Unfiltered message types (no signalling firewall rule)", tactic: "Discovery", technique: "T1046 Network Service Discovery", evidence: "Partner allow-list missing on the border ACL (GSMA FS.11 category 1)." },
    { kind: "impact", label: "Subscriber location tracking and SMS interception", tactic: "Collection", technique: "T1430 Location Tracking", evidence: "Category 1–3 messages would be processed without origin checks." },
  ], "Subscriber privacy and fraud", 88, "open", "lob-core", "Restrict the listener to the roaming-partner reference list and enable signalling-firewall screening.", 0, "cp-1");
  const to = w.takeovers.find((t) => t.fingerprint === "confirmed");
  if (to) P("ap-3", `Dangling CNAME ${to.host} → session theft`, "An unclaimed third-party resource can be registered by anyone and served under the brand domain.", [
    { kind: "entry", label: `Claim ${to.cname}`, tactic: "Resource Development", technique: "T1584.001 Compromise Infrastructure: Domains", evidence: to.evidence },
    { kind: "pivot", label: "Serve content on a trusted sub-domain", tactic: "Initial Access", technique: "T1566.002 Phishing: Link", evidence: "Parent domain cookies are scoped to .telecomsec.example." },
    { kind: "impact", label: "Customer credential and session theft", tactic: "Credential Access", technique: "T1539 Steal Web Session Cookie", evidence: "Self-care portal sets a domain-wide session cookie." },
  ], "Customer account takeover", 81, "validating", "lob-it", "Delete the dangling CNAME, then scope session cookies to the exact host.", 0, "cp-3");
  const k8s = F((f) => f.vulnId === "exposed-kubernetes" || /Kubernetes|kubelet/i.test(f.name));
  if (k8s) P("ap-4", "Public Kubernetes API → cloud account", "The cluster API answers from the internet and the cluster runs with a node role that can read secrets.", [
    { kind: "entry", label: k8s.name, tactic: "Initial Access", technique: "T1133 External Remote Services", evidence: k8s.evidence.output, findingId: k8s.id, hostId: k8s.hostId },
    { kind: "pivot", label: "Anonymous discovery endpoints enabled", tactic: "Discovery", technique: "T1613 Container and Resource Discovery", evidence: "/version and /api answer without a token." },
    { kind: "impact", label: "Read workload secrets (billing DB credentials)", tactic: "Credential Access", technique: "T1552.007 Container API", evidence: "Cloud inventory: eks-digital-prod endpoint public." },
  ], "Billing data exposure", 72, "open", "lob-cloud", "Make the EKS endpoint private or restrict it to the corporate egress ranges.", 0);
  const bmc = F((f) => f.telco === "bmc");
  if (bmc) P("ap-5", "Server management controller on the internet", "An out-of-band controller login page is public; these controllers carry KEV history and default-credential risk.", [
    { kind: "entry", label: bmc.name, tactic: "Initial Access", technique: "T1078.001 Default Accounts", evidence: bmc.evidence.output, findingId: bmc.id, hostId: bmc.hostId },
    { kind: "impact", label: "Power and console control of the OSS server", tactic: "Impact", technique: "T1529 System Shutdown/Reboot", evidence: "Controller manages the RAN OSS DMZ server." },
  ], "OSS outage", 67, "open", "lob-ran", "Move the controller to the management VLAN and remove the public NAT.", 0);
  const git = F((f) => f.vulnId === "git-config-exposure");
  if (git) P("ap-6", "Exposed .git → secrets in history", "The web root serves the repository metadata, so the full history (and any committed secrets) can be cloned.", [
    { kind: "entry", label: git.name, tactic: "Reconnaissance", technique: "T1593.003 Code Repositories", evidence: git.evidence.output, findingId: git.id, hostId: git.hostId },
    { kind: "impact", label: "API keys and DB passwords from commit history", tactic: "Credential Access", technique: "T1552.001 Credentials In Files", evidence: "Public repo github.com/telecomsec-example/oss-scripts shows the same layout." },
  ], "Credential disclosure", 58, "mitigated", "lob-it", "Block /.git at the web server and rotate anything ever committed.", 0);

  const rules: AlertRule[] = [
    { id: "ar-1", name: "Telecom plane reachable from the internet", trigger: "telco", minSeverity: "high", lob: "", channels: ["chn-teams", "chn-webhook"], enabled: true, throttleMin: 0, fired: 6, lastFired: daysAgo(1.2), createTicket: true, shipped: true },
    { id: "ar-2", name: "New KEV finding", trigger: "kev", minSeverity: "high", lob: "", channels: ["chn-teams", "chn-splunk"], enabled: true, throttleMin: 0, fired: 4, lastFired: daysAgo(3), createTicket: true, shipped: true },
    { id: "ar-3", name: "New open port on a seed", trigger: "new_port", minSeverity: "medium", lob: "", channels: ["chn-webhook"], enabled: true, throttleMin: 60, fired: 22, lastFired: daysAgo(0.3), createTicket: false, shipped: true },
    { id: "ar-4", name: "Subdomain takeover candidate", trigger: "takeover", minSeverity: "medium", lob: "", channels: ["chn-teams"], enabled: true, throttleMin: 0, fired: 3, lastFired: daysAgo(4), createTicket: true },
    { id: "ar-5", name: "Certificates expiring (billing)", trigger: "cert_expiry", minSeverity: "medium", lob: "lob-bss", channels: ["chn-webhook"], enabled: true, throttleMin: 1440, fired: 9, lastFired: daysAgo(0.8), createTicket: false },
    { id: "ar-6", name: "Leaked staff credential", trigger: "leaked_cred", minSeverity: "high", lob: "", channels: ["chn-teams"], enabled: true, throttleMin: 0, fired: 2, lastFired: daysAgo(6), createTicket: true },
    { id: "ar-7", name: "New sub-domain", trigger: "new_subdomain", minSeverity: "low", lob: "", channels: ["chn-splunk"], enabled: false, throttleMin: 240, fired: 0, createTicket: false },
  ];
  const exposurePolicies: ExposurePolicy[] = [
    { id: "ep-1", name: "No signalling or user-plane interfaces on the internet", framework: "GSMA FS.11", control: "Cat. 1 screening", description: "SIGTRAN, Diameter, GTP-C/U, PFCP and SIP trunks only answer roaming and interconnect partners.", check: "no_telco_internet", severity: "critical", enabled: true, lob: "" },
    { id: "ep-2", name: "No remote administration exposed", framework: "CIS", control: "12.2", description: "RDP, Telnet, VNC and WinRM are never internet-facing; SSH only on bastions.", check: "no_remote_admin", severity: "high", enabled: true, lob: "" },
    { id: "ep-3", name: "Strong TLS on public services", framework: "PCI DSS 4.0", control: "4.2.1", description: "Only TLS 1.2+ with strong ciphers on services that carry customer data.", check: "tls_modern", severity: "high", enabled: true, lob: "" },
    { id: "ep-4", name: "Valid certificates", framework: "ISO 27001", control: "A.8.24", description: "No expired, self-signed or SHA-1 certificates on internet services.", check: "cert_valid", severity: "medium", enabled: true, lob: "" },
    { id: "ep-5", name: "HSTS on HTTPS web apps", framework: "Internal", control: "WEB-03", description: "Every HTTPS application sends Strict-Transport-Security.", check: "hsts", severity: "low", enabled: true, lob: "" },
    { id: "ep-6", name: "No known-exploited vulnerabilities", framework: "NIS2", control: "Art. 21(2)(e)", description: "Nothing on the external surface carries a CISA KEV-listed CVE.", check: "no_kev", severity: "critical", enabled: true, lob: "" },
    { id: "ep-7", name: "No dangling DNS", framework: "Internal", control: "DNS-02", description: "Every CNAME to a third-party service points to a claimed resource.", check: "no_takeover", severity: "high", enabled: true, lob: "" },
    { id: "ep-8", name: "DMARC enforced on brand domains", framework: "NIS2", control: "Art. 21(2)(j)", description: "DMARC policy is quarantine or reject.", check: "dmarc_enforced", severity: "medium", enabled: true, lob: "" },
    { id: "ep-9", name: "No public storage buckets", framework: "ISO 27001", control: "A.8.3", description: "Buckets and containers never allow anonymous listing.", check: "no_public_bucket", severity: "high", enabled: true, lob: "" },
    { id: "ep-10", name: "No databases on the internet", framework: "PCI DSS 4.0", control: "1.4.4", description: "Data stores (Redis, Elasticsearch, MySQL, PostgreSQL, MongoDB) are not internet-facing.", check: "no_db_internet", severity: "high", enabled: true, lob: "" },
    { id: "ep-11", name: "Network-element management not public", framework: "GSMA FS.11", control: "OAM separation", description: "EMS/OSS, BMC and NETCONF/SNMP management stays on the OAM network.", check: "mgmt_not_public", severity: "high", enabled: true, lob: "" },
    { id: "ep-12", name: "No file sharing on the internet", framework: "CIS", control: "4.8", description: "FTP, TFTP, SMB, NFS, rsync and portmapper are never internet-facing.", check: "no_file_sharing", severity: "high", enabled: true, lob: "" },
  ];
  const reports: ReportDef[] = [
    { id: "rp-1", name: "Weekly attack-surface summary", kind: "executive", scope: "All seeds", schedule: "weekly", recipients: ["ciso-office@telecomsec.example"], format: "PDF", lastRun: daysAgo(2), createdBy: "maria.lopez@telecomsec.io" },
    { id: "rp-2", name: "Telecom exposure (GSMA FS.11)", kind: "telecom", scope: "Mobile core peering, RAN OSS DMZ", schedule: "monthly", recipients: ["core-security@telecomsec.example"], format: "PDF", lastRun: daysAgo(12), createdBy: "priya.nair@telecomsec.io" },
    { id: "rp-3", name: "Changes since last week", kind: "delta", scope: "All seeds", schedule: "weekly", recipients: ["soc@telecomsec.example"], format: "HTML", lastRun: daysAgo(2), createdBy: "tapasvi@telecomsec.io" },
    { id: "rp-4", name: "PCI DSS external scope", kind: "compliance", scope: "Billing portal", schedule: "monthly", recipients: ["pci@telecomsec.example"], format: "PDF", lastRun: daysAgo(20), createdBy: "lena.hoffmann@telecomsec.io" },
    { id: "rp-5", name: "Technical findings export", kind: "technical", scope: "All seeds", schedule: "none", recipients: [], format: "CSV", createdBy: "sam.chen@telecomsec.io" },
  ];
  const reportRuns: ReportRun[] = reports.filter((x) => x.lastRun).flatMap((x, i) => [0, 1, 2].map((k) => ({ id: `rr-${x.id}-${k}`, reportId: x.id, at: daysAgo((x.schedule === "monthly" ? 30 : 7) * k + (i % 3) + 2), by: k ? "scheduler" : x.createdBy, status: (i === 2 && k === 1 ? "failed" : x.recipients.length ? "sent" : "ready") as ReportRun["status"], pages: x.kind === "executive" ? 6 : 14 + k, detail: i === 2 && k === 1 ? "SMTP relay refused the attachment size" : x.recipients.length ? `Sent to ${x.recipients.join(", ")}` : "Ready to download" })));
  const tickets: EaTicket[] = [];
  const kevs = w.findings.filter((f) => f.kev && isOpen(f)).slice(0, 4);
  kevs.forEach((f, i) => { const key = i % 2 ? `INC00${41230 + i}` : `SECOPS-${812 + i}`; const sys = i % 2 ? "servicenow" : "jira"; f.ticketId = key;
    tickets.push({ id: `tk-${i}`, system: sys, key, url: sys === "jira" ? `https://jira.example.com/browse/${key}` : `https://servicenow.example.com/nav_to.do?uri=incident.do?sysparm_query=number=${key}`, refKind: "finding", refId: f.id, title: f.name, severity: f.severity, status: i === 0 ? "In Progress" : "Open", createdAt: daysAgo(4 - i), syncedAt: daysAgo(0.2), auto: i > 1, assignee: f.owner }); });
  const tk = w.takeovers[0];
  tickets.push({ id: "tk-to", system: "jira", key: "SECOPS-830", url: "https://jira.example.com/browse/SECOPS-830", refKind: "takeover", refId: tk.id, title: `Dangling CNAME ${tk.host}`, severity: tk.severity, status: "Open", createdAt: daysAgo(1), syncedAt: daysAgo(0.2), auto: true });
  const views: SavedView[] = [
    { id: "sv-1", type: "ip", name: "Watchlist", q: "", filters: { watch: ["yes"] }, locked: true, by: "system", createdAt: daysAgo(300) },
    { id: "sv-2", type: "ip", name: "High risk (70+)", q: "risk>=70", filters: {}, locked: true, by: "system", createdAt: daysAgo(300) },
    { id: "sv-3", type: "ip", name: "Not linked to an asset", q: "", filters: { link: ["unlinked"] }, locked: true, by: "system", createdAt: daysAgo(300) },
    { id: "sv-4", type: "service", name: "Telecom planes", q: "", filters: { telco: ["yes"] }, locked: true, by: "system", createdAt: daysAgo(300) },
    { id: "sv-5", type: "service", name: "Remote admin", q: "port:22,23,3389,5900", filters: {}, locked: true, by: "system", createdAt: daysAgo(300) },
    { id: "sv-6", type: "certificate", name: "Expiring in 30 days", q: "", filters: { expiry: ["30"] }, locked: true, by: "system", createdAt: daysAgo(300) },
    { id: "sv-7", type: "webapp", name: "Login pages", q: "", filters: { login: ["yes"] }, locked: true, by: "system", createdAt: daysAgo(300) },
    { id: "sv-8", type: "subdomain", name: "Dangling CNAMEs", q: "", filters: { live: ["no"] }, locked: true, by: "system", createdAt: daysAgo(300) },
    { id: "sv-9", type: "ip", name: "Core LOB · external", q: "", filters: { lob: ["lob-core"], surface: ["external"] }, by: "priya.nair@telecomsec.io", createdAt: daysAgo(20) },
  ];
  // 90 days of daily points that end at today's real values
  const openNow = w.findings.filter(isOpen);
  const end = { score: surfaceScore(w.findings, w.certs, w.takeovers, w.ports, w.hosts, w.leaked).score, assets: w.hosts.length + w.subdomains.length + w.web.length, exposures: openNow.length, critical: openNow.filter((f) => f.severity === "critical").length, kev: openNow.filter((f) => f.kev).length };
  const daily: DailyPoint[] = Array.from({ length: 90 }, (_, i) => {
    const k = 89 - i, f = k / 89, wob = Math.sin(i / 5) * 1.5;
    return { at: daysAgo(k), score: Math.max(0, Math.min(100, Math.round(end.score - 14 * f + wob + (r() * 2 - 1)))), assets: Math.round(end.assets * (1 - 0.12 * f) + r() * 2), exposures: Math.round(end.exposures * (1 + 0.35 * f) + wob), critical: Math.max(0, Math.round(end.critical * (1 + 0.5 * f) + (r() * 2 - 1))), kev: Math.max(0, Math.round(end.kev * (1 + 0.4 * f))), newAssets: chance(r, 0.35) ? int(r, 1, 4) : 0, fixed: chance(r, 0.4) ? int(r, 1, 5) : 0 };
  });
  daily[89] = { ...daily[89], ...end };
  return { ...w, cloud, paths, rules, exposurePolicies, reports, reportRuns, tickets, views, daily };
}

export const cloudSlice = createSlice<CloudResource[]>("easm3.cloud", () => W().cloud, { live: () => [] });
export const pathsSlice = createSlice<AttackPath[]>("easm3.paths", () => W().paths, { live: () => [] });
export const rulesSlice = createSlice<AlertRule[]>("easm3.rules", () => W().rules, { live: () => [] });
export const exposurePoliciesSlice = createSlice<ExposurePolicy[]>("easm3.exposurePolicies", () => W().exposurePolicies, { live: () => [] });
export const reportsSlice = createSlice<ReportDef[]>("easm3.reports", () => W().reports, { live: () => [] });
export const reportRunsSlice = createSlice<ReportRun[]>("easm3.reportRuns", () => W().reportRuns, { live: () => [] });
export const eaTicketsSlice = createSlice<EaTicket[]>("easm3.tickets", () => W().tickets, { live: () => [] });
export const viewsSlice = createSlice<SavedView[]>("easm3.views", () => W().views, { live: () => [] });
export const dailySlice = createSlice<DailyPoint[]>("easm3.daily", () => W().daily, { live: () => [] });
export const vmPushSlice = createSlice<VmPush[]>("easm3.vmpush", () => [], { live: () => [] });
const seedEaIntegrations = (): Integration[] => [
  { id: "jira", enabled: true, url: "https://jira.example.com", project: "SECOPS", user: "easm-bot@telecomsec.io", token: "", extra: { issueType: "Bug", priorityMap: "critical=Highest,high=High,medium=Medium,low=Low" }, lastTest: { at: daysAgo(3), ok: true, detail: "Authenticated as easm-bot · project SECOPS" } },
  { id: "servicenow", enabled: true, url: "https://servicenow.example.com", project: "incident", user: "svc_easm", token: "", extra: { assignmentGroup: "Network Security" }, lastTest: { at: daysAgo(3), ok: true, detail: "Table API reachable · incident" } },
  { id: "teams", enabled: true, url: "https://teams.example.com/webhook/attack-surface", extra: {}, lastTest: { at: daysAgo(9), ok: true, detail: "200 OK in 655 ms" } },
  { id: "vm", enabled: true, url: "", extra: { lob: "lob-it", minSeverity: "medium", auto: "off" } },
  { id: "splunk", enabled: true, url: "https://splunk.example.com:8088", extra: { index: "easm", sourcetype: "easm:alert" }, lastTest: { at: daysAgo(1), ok: false, detail: "HTTP 503 Server is busy" } },
  { id: "webhook", enabled: true, url: "https://hooks.example.com/easm/secops", extra: {} },
];
/** Live mode: the same integrations, switched off and not configured. */
export const integrationsSlice = createSlice<Integration[]>("easm3.integrations", seedEaIntegrations,
  { live: () => seedEaIntegrations().map((x) => ({ id: x.id, enabled: false, url: "", ...(x.project !== undefined ? { project: "" } : {}), ...(x.user !== undefined ? { user: "" } : {}), ...(x.token !== undefined ? { token: "" } : {}), extra: {} })) });

/* ---------------------------------------------------------------- derived: score breakdown, priority, aggregates */
export interface ScoreFactor { key: string; label: string; count: number; points: number; to: string }
/** Exposure score 0–100 (higher is safer) with the penalties that explain it. */
export function scoreBreakdown(findings: EaFinding[], certs: EaCert[], takeovers: EaTakeover[], ports: EaPort[], hosts: EaHost[], leaked: LeakedCred[] = []): { score: number; grade: string; factors: ScoreFactor[] } {
  const ext = new Set(hosts.filter((h) => h.surface === "external").map((h) => h.id));
  const open = findings.filter(isOpen);
  // Each kind of problem has a ceiling and its penalty approaches it with diminishing returns, so one noisy category
  // cannot zero the score by itself, and fixing the first items of a category moves the score the most.
  const f = (key: string, label: string, count: number, per: number, to: string, cap: number): ScoreFactor => ({ key, label, count, points: Math.round(cap * (1 - Math.exp((-count * per) / cap))), to });
  const factors = [
    f("kev", "Known-exploited (KEV) findings", open.filter((x) => x.kev).length, 2.8, "/easm/exposures?kev=1", 18),
    f("crit", "Critical findings", open.filter((x) => x.severity === "critical" && !x.kev).length, 1.6, "/easm/exposures?sev=critical", 12),
    f("high", "High findings", open.filter((x) => x.severity === "high" && !x.kev).length, 0.6, "/easm/exposures?sev=high", 10),
    f("telco", "Telecom planes on the internet", open.filter((x) => x.telco && ext.has(x.hostId)).length, 0.6, "/easm/exposures?tab=telecom", 10),
    f("takeover", "Open takeover candidates", takeovers.filter((t) => t.state === "open").length, 1.5, "/easm/exposures?tab=takeover", 7),
    f("expired", "Expired certificates", certs.filter((c) => daysLeft(c.notAfter) < 0).length, 1.2, "/easm/assets?type=certificate&expiry=expired", 5),
    f("risky", "Risky open ports", ports.filter((p) => p.risk >= 70 && ext.has(p.hostId)).length, 0.15, "/easm/assets?type=service&risky=1", 5),
    f("medium", "Medium / low findings", open.filter((x) => (x.severity === "medium" || x.severity === "low") && !x.kev).length, 0.1, "/easm/exposures?sev=medium,low", 4),
    f("leaked", "Unreset leaked credentials", leaked.filter((l) => l.status === "new").length, 0.8, "/easm/shadow?tab=leaked", 7),
  ].filter((x) => x.count > 0 && x.points > 0).sort((a, b) => b.points - a.points);
  const score = Math.max(0, Math.min(100, Math.round(100 - factors.reduce((s, x) => s + x.points, 0))));
  return { score, grade: score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F", factors };
}
export interface PriorityFactor { label: string; points: number }
/** Explainable priority 0–100 for an exposure: severity, exploitation, exposure, asset criticality and validation. */
export function findingPriority(f: EaFinding, h?: EaHost): { score: number; factors: PriorityFactor[] } {
  const fs: PriorityFactor[] = [];
  fs.push({ label: `Severity ${f.severity}${f.cvss ? ` (CVSS ${f.cvss.toFixed(1)})` : ""}`, points: Math.round((f.cvss || SEV_RANK[f.severity] * 1.8) * 3.2) });
  if (f.kev) fs.push({ label: "Listed in CISA KEV", points: 22 });
  else if (f.epss >= 0.1) fs.push({ label: `EPSS ${(f.epss * 100).toFixed(0)}%`, points: Math.round(f.epss * 20) });
  if (f.exploit === "PoC" && !f.kev) fs.push({ label: "Public proof of concept", points: 5 });
  if (h?.surface === "external") fs.push({ label: "Internet-facing", points: 8 });
  if (f.telco) fs.push({ label: "Telecom plane exposure", points: 12 });
  if (h?.criticality) fs.push({ label: `Asset criticality ${h.criticality}/5`, points: (h.criticality - 3) * 3 });
  if (f.validation === "validated") fs.push({ label: "Validated reachable", points: 6 });
  if (f.validation === "unvalidated") fs.push({ label: "Not yet validated (passive)", points: -4 });
  if (f.status === "accepted") fs.push({ label: "Risk accepted", points: -25 });
  const score = Math.max(0, Math.min(100, fs.reduce((s, x) => s + x.points, 0)));
  return { score, factors: fs.filter((x) => x.points !== 0) };
}
export interface TechRow { id: string; name: string; vendor?: string; category: string; versions: string[]; hosts: string[]; services: number; webapps: number; findings: number; kev: number; outdated: boolean }
const TECH_CAT: [RegExp, string][] = [[/nginx|apache|iis|httpd|tomcat|jetty|openresty|varnish|envoy|caddy/i, "Web server"], [/openssh|dropbear/i, "Remote access"], [/fortios|pulse|ivanti|globalprotect|citrix|netscaler|anyconnect|vpn/i, "VPN / edge"],
  [/exchange|postfix|exim|smtp/i, "Mail"], [/bind|dnsmasq|powerdns|unbound/i, "DNS"], [/redis|elastic|mysql|postgres|mongo/i, "Data store"], [/kubernetes|kubelet|k8s|docker/i, "Container platform"],
  [/react|angular|jquery|bootstrap|vue/i, "Frontend library"], [/php|java|spring|node|\.net/i, "Language / framework"], [/cloudflare|akamai|cloudfront/i, "CDN"], [/ericsson|nokia|huawei|zte|samsung|mavenir|oracle|amdocs|kamailio|opensips|sbc|diameter|sigtran|gtp/i, "Telecom"], [/ilo|idrac|xclarity|bmc/i, "Server management"], [/grafana|jenkins|confluence|jira|gitlab/i, "DevOps / tools"]];
const TECH_ALIAS: Record<string, string> = { apache: "Apache httpd", "apache http server": "Apache httpd", httpd: "Apache httpd", iis: "Microsoft IIS", "microsoft-iis": "Microsoft IIS", "microsoft iis httpd": "Microsoft IIS", openssh: "OpenSSH" };
export function technologies(ports: EaPort[], web: EaWeb[], findings: EaFinding[]): TechRow[] {
  const m = new Map<string, TechRow>();
  const where = new Map<string, Set<string>>(); // tech id -> "hostId:port" it runs on
  const add = (raw: string, version: string, hostId: string, port: number, kind: "svc" | "web") => {
    const base = raw.replace(/\s+\d[\w.\-]*$/, "").trim();
    const name = TECH_ALIAS[base.toLowerCase()] ?? base;
    if (!name || name === "—" || name.length < 2) return;
    const id = name.toLowerCase();
    const t = m.get(id) ?? { id, name, category: TECH_CAT.find(([re]) => re.test(name))?.[1] ?? "Other", versions: [], hosts: [], services: 0, webapps: 0, findings: 0, kev: 0, outdated: false };
    if (version && !t.versions.includes(version)) t.versions.push(version);
    if (!t.hosts.includes(hostId)) t.hosts.push(hostId);
    if (kind === "svc") t.services++; else t.webapps++;
    m.set(id, t);
    const w = where.get(id) ?? new Set<string>(); w.add(`${hostId}:${port}`); where.set(id, w);
  };
  for (const p of ports) if (p.state === "open" && p.product) add(p.product, p.version, p.hostId, p.port, "svc");
  for (const w of web) for (const t of w.tech) { const mm = t.match(/^(.*?)[ /]v?(\d[\w.]*)$/); add(mm ? mm[1] : t, mm ? mm[2] : "", w.hostId, w.port, "web"); }
  for (const t of m.values()) {
    // A finding belongs to a technology when it is on a host:port where that technology runs and names it.
    const on = where.get(t.id) ?? new Set<string>();
    const token = new RegExp(`\\b${t.name.split(" ")[0].replace(/[^\w]/g, "")}`, "i");
    const fs = findings.filter((f) => isOpen(f) && (f.category === "Outdated software" || f.kev) && (f.port === undefined || f.port === null ? t.hosts.includes(f.hostId) : on.has(`${f.hostId}:${f.port}`)) && token.test(`${f.name} ${f.evidence.output}`));
    t.findings = fs.length; t.kev = fs.filter((f) => f.kev).length; t.outdated = fs.length > 0;
  }
  return [...m.values()].sort((a, b) => b.kev - a.kev || b.findings - a.findings || b.hosts.length - a.hosts.length);
}
export interface NetblockRow { id: string; cidr: string; asn: string; holder: string; netname: string; country: string; hosts: string[]; ports: number; risk: number; seed?: string; registry: string }
export function netblocks(hosts: EaHost[], ports: EaPort[], targets: EaTarget[]): NetblockRow[] {
  const m = new Map<string, NetblockRow>();
  for (const h of hosts.filter((x) => x.surface === "external")) {
    const cidr = h.intel.bgp?.prefix ?? `${h.ip.split(".").slice(0, 3).join(".")}.0/24`;
    const n = m.get(cidr) ?? { id: cidr, cidr, asn: h.asn, holder: h.asnHolder, netname: h.netname, country: h.country, hosts: [], ports: 0, risk: 0, registry: h.intel.rdap?.registry ?? "—", seed: targets.find((t) => t.id === h.targetId)?.label };
    n.hosts.push(h.id); n.ports += ports.filter((p) => p.hostId === h.id).length; n.risk = Math.max(n.risk, h.risk);
    m.set(cidr, n);
  }
  return [...m.values()].sort((a, b) => b.risk - a.risk);
}
export interface AsnRow { id: string; asn: string; holder: string; country: string; prefixes: string[]; hosts: string[]; risk: number; seeded: boolean }
export function asns(hosts: EaHost[], targets: EaTarget[]): AsnRow[] {
  const m = new Map<string, AsnRow>();
  for (const h of hosts.filter((x) => x.surface === "external" && x.asn && x.asn !== "—")) {
    const a = m.get(h.asn) ?? { id: h.asn, asn: h.asn, holder: h.asnHolder, country: h.country, prefixes: [], hosts: [], risk: 0, seeded: targets.some((t) => t.expandedFrom === h.asn || t.value === h.asn) };
    const pre = h.intel.bgp?.prefix; if (pre && !a.prefixes.includes(pre)) a.prefixes.push(pre);
    a.hosts.push(h.id); a.risk = Math.max(a.risk, h.risk); m.set(h.asn, a);
  }
  return [...m.values()];
}
/** Exposure-policy evaluation: which assets break each policy right now. */
export function evaluatePolicy(p: ExposurePolicy, d: { findings: EaFinding[]; ports: EaPort[]; certs: EaCert[]; web: EaWeb[]; hosts: EaHost[]; takeovers: EaTakeover[]; domains: EaDomain[]; cloud: CloudResource[] }): { id: string; label: string; hostId?: string }[] {
  const ext = new Set(d.hosts.filter((h) => h.surface === "external" && (!p.lob || h.lob === p.lob || !h.lob)).map((h) => h.id));
  const fx = (pred: (f: EaFinding) => boolean) => d.findings.filter((f) => isOpen(f) && ext.has(f.hostId) && pred(f)).map((f) => ({ id: f.id, label: `${f.ip}${f.port ? ":" + f.port : ""} · ${f.name}`, hostId: f.hostId }));
  const px = (pred: (x: EaPort) => boolean) => d.ports.filter((x) => x.state === "open" && ext.has(x.hostId) && pred(x)).map((x) => ({ id: x.id, label: `${x.ip}:${x.port}/${x.proto} · ${x.product || x.service}`, hostId: x.hostId }));
  switch (p.check) {
    case "no_telco_internet": return fx((f) => !!f.telco && !["bmc", "ems"].includes(f.telco));
    case "mgmt_not_public": return fx((f) => f.telco === "bmc" || f.telco === "ems" || f.vulnId === "snmp-public-community");
    case "no_remote_admin": return px((x) => [23, 3389, 5900, 5985].includes(x.port));
    case "no_db_internet": return px((x) => [6379, 9200, 3306, 5432, 27017].includes(x.port));
    case "no_file_sharing": return px((x) => [21, 69, 111, 139, 445, 873, 2049].includes(x.port));
    case "tls_modern": return d.certs.filter((c) => ext.has(c.hostId) && c.protocols.some((v) => v === "TLSv1.0" || v === "TLSv1.1")).map((c) => ({ id: c.id, label: `${c.cn}:${c.port} · ${c.protocols.join(", ")}`, hostId: c.hostId }));
    case "cert_valid": return d.certs.filter((c) => ext.has(c.hostId) && (daysLeft(c.notAfter) < 0 || c.selfSigned || c.sigAlg.startsWith("sha1"))).map((c) => ({ id: c.id, label: `${c.cn}:${c.port} · ${daysLeft(c.notAfter) < 0 ? "expired" : c.selfSigned ? "self-signed" : "SHA-1"}`, hostId: c.hostId }));
    case "hsts": return d.web.filter((w) => ext.has(w.hostId) && w.scheme === "https" && w.missingHeaders.includes("Strict-Transport-Security")).map((w) => ({ id: w.id, label: w.url, hostId: w.hostId }));
    case "no_kev": return fx((f) => f.kev);
    case "no_takeover": return d.takeovers.filter((t) => t.state === "open").map((t) => ({ id: t.id, label: `${t.host} → ${t.service}` }));
    case "dmarc_enforced": return d.domains.filter((x) => !["quarantine", "reject"].includes(x.dmarc ?? "")).map((x) => ({ id: x.id, label: `${x.domain} · DMARC ${x.dmarc ?? "unknown"}` }));
    case "no_public_bucket": return d.cloud.filter((c) => c.kind === "Storage bucket" && c.public).map((c) => ({ id: c.id, label: `${c.provider} · ${c.name}` }));
  }
}
export const dateOnly = (iso: string) => iso.slice(0, 10);
