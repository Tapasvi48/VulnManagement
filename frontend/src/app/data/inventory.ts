/**
 * OWNER: inventory area. Telco network inventory: network elements (nodes) with many IP interfaces,
 * lifecycle from planned to archived, the security acceptance gate, ServiceNow change requests, the
 * VA scanner's observations and the CMDB, and inventory uploads.
 *
 * Nodes link to UnifiedDevice assets by asset id (never by IP: telco LOBs reuse private ranges, a VM can
 * share its KVM host's management IP and a cluster shares a VIP). Seeded deterministically from the
 * device inventory in core.ts.
 */
import { createSlice, isLiveMode, uid } from "./store";
import { mulberry32, pick, int, chance, daysAgo, DAY, NOW } from "./rng";
import { assetsSlice, lobsSlice, LOBS_SEED, type Asset, type Vulnerability } from "./core";
import { nodeTypeKey, type CritLevel, type NodeTypeDef, type NodeTypePolicy } from "./governance";
import { backendBase, backendFetch } from "./platform";

/* ================================================================== telco knowledge catalog */
export type Domain = "4G EPC" | "5G Core" | "IMS / Voice" | "2G/3G CS" | "Signalling" | "RAN" | "OSS/BSS" | "Transport & IT";
export const DOMAINS: Domain[] = ["4G EPC", "5G Core", "IMS / Voice", "2G/3G CS", "Signalling", "RAN", "OSS/BSS", "Transport & IT"];
export type Plane = "oam" | "signalling" | "userplane" | "charging" | "li" | "oob" | "vip" | "integration" | "other";
export const PLANE_LABEL: Record<Plane, string> = {
  oam: "OAM / management", signalling: "Signalling", userplane: "User plane / bearer", charging: "Charging",
  li: "Lawful intercept", oob: "ILO / BMC (out of band)", vip: "Cluster VIP", integration: "NBI / SBI integration", other: "Other",
};
export const PLANE_TONE: Record<Plane, string> = {
  oam: "accent", signalling: "violet", userplane: "info", charging: "pink", li: "crit", oob: "high", vip: "med", integration: "neutral", other: "neutral",
};
export interface NfInterface { name: string; proto: string; port: string }
export interface NfType {
  key: string;            // inventory node type, e.g. "MME", "P-CSCF"
  full: string;
  domain: Domain;
  registryName?: string;  // name in the node type registry when it differs (P-CSCF -> IMS)
  what: string;
  defaultCrit: CritLevel;
  critWhy: string;
  interfaces: NfInterface[];
  exposures: string[];
  guidance: string[];
  refs: string[];
  edrSupported: boolean;  // a host EDR agent can run on it (Linux/Windows VNF or server)
  template: [Plane, string][]; // typical IP interfaces
}

const OAM: [Plane, string] = ["oam", "OAM"];
const ILO: [Plane, string] = ["oob", "iLO / BMC"];
export const NF_CATALOG: NfType[] = [
  /* ---------------- 4G EPC */
  { key: "MME", full: "Mobility Management Entity", domain: "4G EPC", what: "Control-plane anchor of LTE: attach, authentication with the HSS, tracking-area updates, paging and bearer set-up towards the SGW.", defaultCrit: 5, critWhy: "Losing an MME pool stops attach and paging for every subscriber in its tracking areas; it also holds NAS security context.",
    interfaces: [{ name: "S1-MME", proto: "SCTP / S1AP", port: "36412" }, { name: "S6a", proto: "Diameter", port: "3868" }, { name: "S11", proto: "GTP-C v2", port: "2123" }, { name: "S10 / Gn", proto: "GTP-C", port: "2123" }, { name: "SGs", proto: "SCTP / SGsAP", port: "29118" }, { name: "OAM", proto: "SSH, SNMP, NETCONF", port: "22, 161, 830" }],
    exposures: ["Diameter S6a reachable from the roaming exchange without an edge agent", "GTP-C S10/S11 accepting messages from unexpected peers", "Vendor OAM web UI on the signalling VLAN"],
    guidance: ["Keep S1-MME on a dedicated RAN-facing VRF with SCTP peer allow-lists", "Front S6a with a DEA that filters by origin realm and application id", "Scan the OAM address, not the SCTP signalling address, which does not answer TCP probes"],
    refs: ["3GPP TS 33.116 (SCAS MME)", "GSMA FS.19 Diameter interconnect security", "GSMA FS.20 GTP security", "GSMA NESAS"], edrSupported: true,
    template: [OAM, ["signalling", "S1-MME (SCTP)"], ["signalling", "S6a Diameter"], ["signalling", "S11 GTP-C"], ILO] },
  { key: "SGW", full: "Serving Gateway", domain: "4G EPC", what: "User-plane anchor for mobility between eNodeBs; relays GTP-U between the RAN and the PGW.", defaultCrit: 4, critWhy: "Carries live subscriber traffic; redundancy in the pool usually limits an outage to a re-attach storm.",
    interfaces: [{ name: "S1-U", proto: "GTP-U", port: "2152" }, { name: "S11", proto: "GTP-C v2", port: "2123" }, { name: "S5/S8", proto: "GTP-C / GTP-U", port: "2123, 2152" }, { name: "OAM", proto: "SSH, SNMP", port: "22, 161" }],
    exposures: ["GTP-U tunnel injection from a compromised cell site", "S8 reachable from roaming partners without a GTP firewall"],
    guidance: ["Separate S1-U and S5/S8 into their own VRFs", "Apply GTP firewall filtering on S8 as in GSMA FS.20"],
    refs: ["GSMA FS.20 GTP security", "3GPP TS 33.210 (NDS/IP)"], edrSupported: true,
    template: [OAM, ["signalling", "S11/S5 GTP-C"], ["userplane", "S1-U GTP-U"], ["userplane", "S5-U GTP-U"]] },
  { key: "PGW", full: "Packet Data Network Gateway", domain: "4G EPC", what: "Gateway between the mobile network and the internet or enterprise APNs; IP address allocation, policy enforcement and charging triggers.", defaultCrit: 5, critWhy: "Every data session leaves through it and it is the internet-facing edge of the core (SGi).",
    interfaces: [{ name: "SGi", proto: "IP", port: "-" }, { name: "S5/S8", proto: "GTP-C / GTP-U", port: "2123, 2152" }, { name: "Gx", proto: "Diameter", port: "3868" }, { name: "Gy / Gz", proto: "Diameter / GTP'", port: "3868, 3386" }, { name: "RADIUS", proto: "RADIUS", port: "1812, 1813" }],
    exposures: ["SGi side reachable from the internet (management daemons bound to all interfaces)", "Gy/Gx Diameter without TLS or IPsec", "LI X-interfaces mixed with OAM"],
    guidance: ["Bind OAM services only to the OAM VRF", "Protect Gx/Gy with IPsec or TLS between core sites", "Keep the LI interface out of every scan list"],
    refs: ["3GPP TS 33.250 (SCAS PGW)", "GSMA FS.20 GTP security", "3GPP TS 33.126/33.127 (lawful interception)"], edrSupported: true,
    template: [OAM, ["signalling", "S5/S8 GTP-C"], ["signalling", "Gx Diameter"], ["userplane", "SGi"], ["charging", "Gy / Gz"], ["li", "X1/X2/X3 LI"]] },
  { key: "HSS", full: "Home Subscriber Server", domain: "4G EPC", what: "Subscriber database for LTE and IMS: profiles, authentication vectors and the Ki-derived keys.", defaultCrit: 5, critWhy: "Holds subscriber identities and authentication material; a breach is a reportable data incident and an outage blocks attach and VoLTE.",
    interfaces: [{ name: "S6a", proto: "Diameter", port: "3868" }, { name: "Cx / Sh", proto: "Diameter", port: "3868" }, { name: "Provisioning", proto: "SOAP / LDAP", port: "443, 636" }],
    exposures: ["Diameter Insert-Subscriber-Data or location queries accepted from the interconnect", "Provisioning interface reachable from the IT network"],
    guidance: ["Only accept S6a through the DEA", "Restrict provisioning to the BSS integration VRF", "Treat backups as subscriber data"],
    refs: ["GSMA FS.19 Diameter interconnect security", "GSMA NESAS"], edrSupported: true,
    template: [OAM, ["signalling", "S6a Diameter"], ["signalling", "Cx/Sh Diameter"], ["integration", "Provisioning (LDAP)"], ILO] },
  { key: "PCRF", full: "Policy and Charging Rules Function", domain: "4G EPC", what: "Decides QoS and charging rules per session and pushes them to the PGW over Gx.", defaultCrit: 4, critWhy: "Policy outage degrades service and can bypass fair-use or charging rules.",
    interfaces: [{ name: "Gx", proto: "Diameter", port: "3868" }, { name: "Rx", proto: "Diameter", port: "3868" }, { name: "Sd / Sy", proto: "Diameter", port: "3868" }],
    exposures: ["Rx reachable from IMS application servers outside the trust zone"], guidance: ["Use Diameter peer tables with explicit hosts", "Monitor Gx for unexpected Re-Auth requests"],
    refs: ["GSMA FS.19 Diameter interconnect security"], edrSupported: true,
    template: [OAM, ["signalling", "Gx Diameter"], ["signalling", "Rx Diameter"]] },
  { key: "DRA", full: "Diameter Routing / Edge Agent (DRA/DEA)", domain: "Signalling", what: "Routes Diameter between core functions and, at the roaming edge (DEA), between operators through the IPX.", defaultCrit: 5, critWhy: "The DEA is the operator's Diameter firewall; a compromise or outage exposes HSS/PCRF to roaming partners or cuts roaming.",
    interfaces: [{ name: "Diameter", proto: "Diameter over SCTP/TCP", port: "3868" }, { name: "Diameter TLS", proto: "Diameter / TLS", port: "5868" }],
    exposures: ["Location tracking and subscriber DoS through S6a messages from the IPX", "Spoofed origin realms"],
    guidance: ["Enable category 1-3 filtering per GSMA FS.19", "Log and rate-limit by origin realm", "Scan the OAM IP; the Diameter IP sits behind the IPX firewall"],
    refs: ["GSMA FS.19 Diameter interconnect security", "GSMA IR.88"], edrSupported: true,
    template: [OAM, ["signalling", "Diameter internal"], ["signalling", "Diameter IPX edge"], ["vip", "Diameter VIP"]] },
  /* ---------------- 5G core */
  { key: "AMF", full: "Access and Mobility Management Function", domain: "5G Core", what: "5G successor of the MME: registration, connection and mobility management for 5G SA.", defaultCrit: 5, critWhy: "Every 5G SA registration passes through it; outage stops 5G service in its region.",
    interfaces: [{ name: "N2", proto: "SCTP / NGAP", port: "38412" }, { name: "N1", proto: "NAS (via N2)", port: "-" }, { name: "SBI", proto: "HTTP/2 + TLS", port: "443" }],
    exposures: ["SBI served without mutual TLS", "NGAP reachable from outside the RAN VRF"], guidance: ["Enforce mTLS and OAuth2 tokens from the NRF on SBI", "Scan the OAM and SBI addresses from the core scan zone"],
    refs: ["3GPP TS 33.512 (SCAS AMF)", "3GPP TS 33.501 (5G security)", "GSMA NESAS"], edrSupported: true,
    template: [OAM, ["signalling", "N2 NGAP (SCTP)"], ["signalling", "SBI HTTP/2"], ILO] },
  { key: "SMF", full: "Session Management Function", domain: "5G Core", what: "Sets up PDU sessions, allocates UE IPs and controls the UPF over PFCP.", defaultCrit: 5, critWhy: "Controls every 5G data session and the UPF fleet.",
    interfaces: [{ name: "N4", proto: "PFCP", port: "8805" }, { name: "SBI", proto: "HTTP/2 + TLS", port: "443" }, { name: "N40 / Gy", proto: "HTTP/2 / Diameter", port: "443, 3868" }],
    exposures: ["PFCP accepting session modification from unauthorised peers"], guidance: ["Restrict N4 to known UPF addresses", "Protect N4 with IPsec between sites"],
    refs: ["3GPP TS 33.515 (SCAS SMF)", "3GPP TS 33.501"], edrSupported: true,
    template: [OAM, ["signalling", "N4 PFCP"], ["signalling", "SBI HTTP/2"], ["charging", "N40 charging"]] },
  { key: "UPF", full: "User Plane Function", domain: "5G Core", what: "Forwards 5G user traffic (N3 from the RAN, N6 to data networks), often distributed to edge sites.", defaultCrit: 5, critWhy: "Carries subscriber traffic; edge UPFs sit in less protected sites.",
    interfaces: [{ name: "N3", proto: "GTP-U", port: "2152" }, { name: "N4", proto: "PFCP", port: "8805" }, { name: "N6", proto: "IP", port: "-" }, { name: "N9", proto: "GTP-U", port: "2152" }],
    exposures: ["N6 side exposed to the internet", "GTP-U injection from the transport network"], guidance: ["Apply GTP-U filtering at the edge", "Scan the OAM address; N3/N6 do not answer management probes"],
    refs: ["3GPP TS 33.513 (SCAS UPF)", "GSMA FS.20 GTP security"], edrSupported: true,
    template: [OAM, ["signalling", "N4 PFCP"], ["userplane", "N3 GTP-U"], ["userplane", "N6 data network"], ["li", "LI X3"]] },
  { key: "NRF", full: "Network Repository Function", domain: "5G Core", what: "Service registry of the 5G core: NFs register and discover each other, and the NRF issues OAuth2 access tokens.", defaultCrit: 5, critWhy: "A compromised NRF can redirect any NF-to-NF call or mint tokens for the whole core.",
    interfaces: [{ name: "Nnrf", proto: "HTTP/2 + TLS", port: "443" }], exposures: ["Unauthenticated NF registration", "Token endpoint reachable from outside the core"],
    guidance: ["Require mTLS for registration", "Keep the token signing keys in an HSM"], refs: ["3GPP TS 33.518 (SCAS NRF)", "3GPP TS 33.501"], edrSupported: true,
    template: [OAM, ["signalling", "Nnrf SBI"], ["vip", "SBI VIP"]] },
  { key: "AUSF", full: "Authentication Server Function", domain: "5G Core", what: "Runs 5G-AKA / EAP-AKA' authentication on behalf of the home network.", defaultCrit: 5, critWhy: "Part of the subscriber authentication chain.",
    interfaces: [{ name: "Nausf", proto: "HTTP/2 + TLS", port: "443" }], exposures: ["SBI without client authentication"], guidance: ["mTLS plus NRF-issued tokens"], refs: ["3GPP TS 33.516 (SCAS AUSF)"], edrSupported: true,
    template: [OAM, ["signalling", "Nausf SBI"]] },
  { key: "UDM", full: "Unified Data Management", domain: "5G Core", what: "5G subscriber data and credential management (the HSS of 5G), including SUCI de-concealment.", defaultCrit: 5, critWhy: "Holds subscriber identities and the home-network private key used to de-conceal SUCI.",
    interfaces: [{ name: "Nudm", proto: "HTTP/2 + TLS", port: "443" }, { name: "UDR", proto: "HTTP/2 / LDAP", port: "443, 636" }], exposures: ["Key material on disk outside an HSM"], guidance: ["Keep the SUCI private key in an HSM", "Encrypt UDR replication"], refs: ["3GPP TS 33.514 (SCAS UDM)"], edrSupported: true,
    template: [OAM, ["signalling", "Nudm SBI"], ["integration", "UDR replication"]] },
  { key: "PCF", full: "Policy Control Function", domain: "5G Core", what: "5G policy decisions for sessions, access and UE policies (successor of the PCRF).", defaultCrit: 4, critWhy: "Policy outage degrades QoS and slice isolation.",
    interfaces: [{ name: "Npcf", proto: "HTTP/2 + TLS", port: "443" }, { name: "Rx (interworking)", proto: "Diameter", port: "3868" }], exposures: ["Policy manipulation via unauthenticated SBI"], guidance: ["mTLS and token checks on every SBI consumer"], refs: ["3GPP TS 33.501"], edrSupported: true,
    template: [OAM, ["signalling", "Npcf SBI"]] },
  { key: "NSSF", full: "Network Slice Selection Function", domain: "5G Core", what: "Chooses which network slice instance serves a UE.", defaultCrit: 3, critWhy: "Mis-selection breaks slice isolation but traffic still flows on the default slice.",
    interfaces: [{ name: "Nnssf", proto: "HTTP/2 + TLS", port: "443" }], exposures: ["Slice information disclosure"], guidance: ["Restrict consumers to the AMF set"], refs: ["3GPP TS 33.501"], edrSupported: true,
    template: [OAM, ["signalling", "Nnssf SBI"]] },
  { key: "SEPP", full: "Security Edge Protection Proxy", domain: "5G Core", what: "The 5G roaming edge: protects SBI messages between operators (N32) with TLS or PRINS.", defaultCrit: 5, critWhy: "The only 5G entry point for roaming partners; equivalent of the DEA and STP firewall for 5G.",
    interfaces: [{ name: "N32-c / N32-f", proto: "HTTP/2 + TLS / PRINS", port: "443" }], exposures: ["Misconfigured N32 allowing any partner certificate"], guidance: ["Pin partner certificates", "Filter messages per GSMA FS.36"], refs: ["3GPP TS 33.517 (SCAS SEPP)", "GSMA FS.36 5G interconnect security"], edrSupported: true,
    template: [OAM, ["signalling", "N32 roaming edge"], ["signalling", "Internal SBI"]] },
  /* ---------------- IMS / voice */
  { key: "P-CSCF", full: "Proxy Call Session Control Function", domain: "IMS / Voice", registryName: "IMS", what: "First SIP hop for VoLTE/VoWiFi handsets; IPsec towards the UE and QoS via Rx.", defaultCrit: 4, critWhy: "Customer-facing VoLTE entry point; emergency calls depend on it.",
    interfaces: [{ name: "Gm", proto: "SIP / IPsec", port: "5060, 5061" }, { name: "Rx", proto: "Diameter", port: "3868" }, { name: "Mw", proto: "SIP", port: "5060" }],
    exposures: ["SIP flooding and malformed SIP from handsets", "VoWiFi ePDG path from the internet"], guidance: ["Rate-limit REGISTER", "Keep the OAM IP off the SIP VLAN"], refs: ["3GPP TS 33.203 (IMS access security)", "GSMA NESAS"], edrSupported: true,
    template: [OAM, ["signalling", "Gm SIP"], ["signalling", "Rx Diameter"], ["vip", "SIP VIP"]] },
  { key: "S-CSCF", full: "Serving Call Session Control Function", domain: "IMS / Voice", registryName: "IMS", what: "IMS session control and registrar; downloads profiles from the HSS over Cx.", defaultCrit: 4, critWhy: "Registration and call control for all IMS users.",
    interfaces: [{ name: "Mw", proto: "SIP", port: "5060" }, { name: "Cx", proto: "Diameter", port: "3868" }, { name: "ISC", proto: "SIP", port: "5060" }], exposures: ["Cx Diameter without peer filtering"], guidance: ["Diameter peers only via DRA"], refs: ["3GPP TS 33.203"], edrSupported: true,
    template: [OAM, ["signalling", "Mw/ISC SIP"], ["signalling", "Cx Diameter"]] },
  { key: "I-CSCF", full: "Interrogating Call Session Control Function", domain: "IMS / Voice", registryName: "IMS", what: "Entry point into the home IMS from other networks; queries the HSS to pick the S-CSCF.", defaultCrit: 4, critWhy: "Interconnect-facing; topology hiding depends on it.",
    interfaces: [{ name: "Mw", proto: "SIP", port: "5060" }, { name: "Cx", proto: "Diameter", port: "3868" }], exposures: ["Topology disclosure through SIP headers"], guidance: ["Enable topology hiding"], refs: ["3GPP TS 33.203"], edrSupported: true,
    template: [OAM, ["signalling", "Mw SIP"], ["signalling", "Cx Diameter"]] },
  { key: "TAS", full: "Telephony Application Server", domain: "IMS / Voice", registryName: "IMS", what: "Supplementary services for VoLTE: call forwarding, barring, conferencing.", defaultCrit: 4, critWhy: "Fraud exposure (call forwarding abuse) and service impact.",
    interfaces: [{ name: "ISC", proto: "SIP", port: "5060" }, { name: "Sh", proto: "Diameter", port: "3868" }, { name: "Ut", proto: "XCAP / HTTPS", port: "443" }], exposures: ["Ut/XCAP reachable from handsets without strong authentication (call-forward fraud)"], guidance: ["Authenticate Ut via GBA or the IMS AKA path"], refs: ["3GPP TS 33.222"], edrSupported: true,
    template: [OAM, ["signalling", "ISC SIP"], ["signalling", "Sh Diameter"], ["integration", "Ut XCAP"]] },
  { key: "SBC", full: "Session Border Controller", domain: "IMS / Voice", what: "Edge for SIP interconnect and access: topology hiding, media anchoring, transcoding.", defaultCrit: 5, critWhy: "Internet/interconnect-facing voice edge; toll fraud and DoS target.",
    interfaces: [{ name: "SIP", proto: "SIP / TLS", port: "5060, 5061" }, { name: "Media", proto: "RTP / SRTP", port: "10000-60000" }, { name: "OAM", proto: "SSH, HTTPS, SNMP", port: "22, 443, 161" }],
    exposures: ["Management web UI exposed on the peering side", "SIP scanning and toll fraud"], guidance: ["Separate peering, access and OAM realms", "Scan the OAM IP; the media IPs are not scan targets"], refs: ["GSMA IR.92", "GSMA NESAS"], edrSupported: false,
    template: [OAM, ["signalling", "SIP peering"], ["signalling", "SIP access"], ["userplane", "RTP media"], ILO] },
  /* ---------------- 2G/3G CS and signalling */
  { key: "MSC/MSS", full: "Mobile Switching Centre / MSC Server", domain: "2G/3G CS", what: "Circuit-switched call control for 2G/3G voice and SMS; MSS splits control from the media gateway.", defaultCrit: 4, critWhy: "Voice and SMS for legacy devices; sunset programmes reduce it over time.",
    interfaces: [{ name: "MAP / CAP", proto: "SS7 over SIGTRAN M3UA", port: "2905" }, { name: "Mc", proto: "H.248 / Megaco", port: "2944, 2945" }, { name: "Nc", proto: "SIP-I / BICC", port: "5060" }], exposures: ["SS7 MAP abuse (location, SMS interception)"], guidance: ["Filter MAP at the STP per GSMA FS.11"], refs: ["GSMA FS.11 SS7 interconnect security"], edrSupported: false,
    template: [OAM, ["signalling", "SIGTRAN M3UA"], ["signalling", "H.248 Mc"]] },
  { key: "MGW", full: "Media Gateway", domain: "2G/3G CS", what: "Converts and switches voice media for the MSC server (TDM, IP, ATM).", defaultCrit: 3, critWhy: "Media only; controlled by the MSS.",
    interfaces: [{ name: "Mc", proto: "H.248", port: "2944, 2945" }, { name: "Nb", proto: "RTP", port: "dynamic" }], exposures: ["H.248 control from unexpected peers"], guidance: ["Allow-list MSS peers"], refs: ["3GPP TS 33.210"], edrSupported: false,
    template: [OAM, ["signalling", "H.248 Mc"], ["userplane", "Nb RTP"]] },
  { key: "HLR", full: "Home Location Register", domain: "2G/3G CS", what: "Legacy subscriber database for 2G/3G, queried over MAP.", defaultCrit: 5, critWhy: "Subscriber identities and authentication triplets/quintets.",
    interfaces: [{ name: "MAP", proto: "SS7 over SIGTRAN", port: "2905" }, { name: "Provisioning", proto: "MML / SOAP", port: "443" }], exposures: ["SendRoutingInfo and AnyTimeInterrogation from the interconnect"], guidance: ["Category 1-3 MAP filtering at the STP"], refs: ["GSMA FS.11 SS7 interconnect security"], edrSupported: false,
    template: [OAM, ["signalling", "MAP SIGTRAN"], ["integration", "Provisioning"]] },
  { key: "STP", full: "Signalling Transfer Point", domain: "Signalling", what: "Routes SS7/SIGTRAN signalling between switches, HLRs and international carriers; usually hosts the SS7 firewall.", defaultCrit: 5, critWhy: "International SS7 gateway; the control point against location tracking and SMS interception.",
    interfaces: [{ name: "M3UA", proto: "SIGTRAN / SCTP", port: "2905" }, { name: "SUA", proto: "SIGTRAN / SCTP", port: "14001" }, { name: "TDM links", proto: "MTP", port: "-" }],
    exposures: ["Category 1/2/3 MAP messages accepted from the interconnect", "Global title spoofing"], guidance: ["Run an SS7 firewall per GSMA FS.11", "Monitor GT screening hit counts"], refs: ["GSMA FS.11 SS7 interconnect security", "GSMA FS.07"], edrSupported: false,
    template: [OAM, ["signalling", "M3UA international"], ["signalling", "M3UA national"]] },
  /* ---------------- RAN */
  { key: "eNodeB", full: "LTE base station", domain: "RAN", what: "LTE radio site controller; connects to MMEs over S1 and neighbours over X2.", defaultCrit: 3, critWhy: "One site per node; many sites give geographic redundancy.",
    interfaces: [{ name: "S1", proto: "SCTP / GTP-U", port: "36412, 2152" }, { name: "X2", proto: "SCTP", port: "36422" }, { name: "OAM", proto: "NETCONF, SSH", port: "830, 22" }], exposures: ["Physical access at cell sites", "OAM reachable from the transport network without IPsec"], guidance: ["IPsec on backhaul via a security gateway", "Scan via the NAT'd OAM address the security gateway exposes"], refs: ["3GPP TS 33.216 (SCAS eNodeB)", "GSMA NESAS"], edrSupported: false,
    template: [OAM, ["signalling", "S1/X2"], ["userplane", "S1-U GTP-U"]] },
  { key: "gNodeB CU", full: "5G gNodeB Central Unit", domain: "RAN", what: "Upper RAN layers (RRC, PDCP) for many 5G distributed units, often virtualised in an edge data centre.", defaultCrit: 4, critWhy: "One CU controls many radio sites.",
    interfaces: [{ name: "N2", proto: "SCTP / NGAP", port: "38412" }, { name: "N3", proto: "GTP-U", port: "2152" }, { name: "F1", proto: "SCTP / F1AP", port: "38472" }, { name: "Xn", proto: "SCTP", port: "38422" }], exposures: ["Edge DC with weaker physical controls"], guidance: ["IPsec on F1 and N2/N3", "EDR on the CU host where the vendor supports it"], refs: ["3GPP TS 33.511 (SCAS gNB)", "GSMA NESAS"], edrSupported: true,
    template: [OAM, ["signalling", "N2/Xn SCTP"], ["signalling", "F1-C"], ["userplane", "N3 GTP-U"], ILO] },
  { key: "gNodeB DU", full: "5G gNodeB Distributed Unit", domain: "RAN", what: "Lower RAN layers at the cell site, connected to its CU over F1.", defaultCrit: 3, critWhy: "Single site impact.",
    interfaces: [{ name: "F1", proto: "SCTP / GTP-U", port: "38472, 2152" }], exposures: ["Physical access"], guidance: ["Secure boot and IPsec on F1"], refs: ["3GPP TS 33.511"], edrSupported: false, template: [OAM, ["signalling", "F1"]] },
  { key: "BBU", full: "Baseband unit manager", domain: "RAN", what: "Manages baseband boards and radio units for a cluster of sites.", defaultCrit: 3, critWhy: "Regional radio capacity; redundant.",
    interfaces: [{ name: "OAM", proto: "NETCONF, SSH", port: "830, 22" }, { name: "CPRI/eCPRI", proto: "eCPRI", port: "-" }], exposures: ["Default vendor accounts on field units"], guidance: ["Change default credentials before go-live"], refs: ["GSMA NESAS"], edrSupported: true, template: [OAM, ["signalling", "S1/X2"]] },
  { key: "SON", full: "Self-Organising Network server", domain: "RAN", what: "Optimises neighbour relations and parameters across the RAN through the OSS.", defaultCrit: 2, critWhy: "Optimisation only; the network keeps running without it.",
    interfaces: [{ name: "NBI to OSS", proto: "REST / CORBA", port: "443" }], exposures: ["Write access to RAN parameters through OSS credentials"], guidance: ["Scope its OSS account to optimisation tasks"], refs: ["GSMA NESAS"], edrSupported: true, template: [OAM, ["integration", "OSS NBI"]] },
  { key: "RNC", full: "Radio Network Controller (3G)", domain: "RAN", what: "Controls 3G NodeBs; being retired with 3G sunset.", defaultCrit: 3, critWhy: "Legacy 3G coverage; sunset reduces criticality.",
    interfaces: [{ name: "Iu-CS / Iu-PS", proto: "SIGTRAN / GTP-U", port: "2905, 2152" }, { name: "Iub", proto: "IP / ATM", port: "-" }], exposures: ["End-of-support software"], guidance: ["Isolate during sunset; keep scanning the OAM IP until non-live"], refs: ["GSMA NESAS"], edrSupported: false, template: [OAM, ["signalling", "Iu-CS SIGTRAN"], ["userplane", "Iu-PS GTP-U"]] },
  { key: "BSC", full: "Base Station Controller (2G)", domain: "RAN", what: "Controls 2G base stations for voice and SMS.", defaultCrit: 3, critWhy: "2G is still used for voice fallback and M2M in many circles.",
    interfaces: [{ name: "A", proto: "SIGTRAN", port: "2905" }, { name: "Abis", proto: "IP / TDM", port: "-" }], exposures: ["End-of-support software", "Weak A5 ciphers on the air interface"], guidance: ["Plan sunset; segregate OAM"], refs: ["GSMA NESAS"], edrSupported: false, template: [OAM, ["signalling", "A-interface SIGTRAN"]] },
  /* ---------------- OSS / BSS */
  { key: "OSS", full: "Operations Support System (RAN/Core OSS)", domain: "OSS/BSS", what: "Vendor OSS that configures, monitors and upgrades thousands of network elements; northbound to the operator's umbrella systems.", defaultCrit: 4, critWhy: "Holds privileged credentials to every managed element: compromise of the OSS is compromise of the network.",
    interfaces: [{ name: "Southbound", proto: "NETCONF, SSH, SNMP, SFTP", port: "830, 22, 161, 22" }, { name: "Northbound", proto: "REST, CORBA, SNMP traps", port: "443, 683, 162" }, { name: "GUI", proto: "HTTPS", port: "443" }],
    exposures: ["Many IPs per node: the OEM usually declares the GUI IP, but vulnerabilities sit on the southbound, DB and iLO addresses", "Shared service accounts"], guidance: ["Scan every OSS interface from the zone that can reach it", "Vault the southbound credentials"],
    refs: ["GSMA NESAS", "3GPP TS 33.117 (generic SCAS catalogue)"], edrSupported: true,
    template: [OAM, ["integration", "Northbound REST/CORBA"], ["integration", "Southbound to EMS 1"], ["integration", "Southbound to EMS 2"], ["integration", "Southbound to EMS 3"], ["other", "Database cluster"], ["other", "Backup network"], ILO, ["vip", "GUI cluster VIP"], ["other", "Syslog / NTP relay"], ["integration", "FM/PM file transfer"], ["oob", "Storage controller"]] },
  { key: "NMS/EMS", full: "Network / Element Management System", domain: "OSS/BSS", what: "Element manager for one vendor domain (transport, microwave, packet core).", defaultCrit: 4, critWhy: "Privileged access to its managed elements.",
    interfaces: [{ name: "Southbound", proto: "SNMP, SSH, NETCONF", port: "161, 22, 830" }, { name: "GUI", proto: "HTTPS", port: "443" }], exposures: ["Default SNMP communities", "Unpatched Java application servers"], guidance: ["SNMPv3 only", "Vault credentials"], refs: ["GSMA NESAS"], edrSupported: true,
    template: [OAM, ["integration", "Southbound"], ["integration", "Northbound"], ILO] },
  { key: "BSS Billing", full: "Billing and rating", domain: "OSS/BSS", registryName: "Billing", what: "Invoice runs, rating and bill presentment.", defaultCrit: 4, critWhy: "Revenue and customer personal data.",
    interfaces: [{ name: "App", proto: "HTTPS", port: "443" }, { name: "DB", proto: "Oracle Net", port: "1521" }], exposures: ["Personal data in reports and extracts"], guidance: ["EDR and database activity monitoring"], refs: ["ISO/IEC 27001 controls"], edrSupported: true,
    template: [OAM, ["integration", "Application"], ["other", "Database"]] },
  { key: "OCS", full: "Online Charging System", domain: "OSS/BSS", registryName: "Charging", what: "Real-time charging for prepaid voice, SMS and data (Gy/Ro/N40).", defaultCrit: 5, critWhy: "An outage stops prepaid service immediately.",
    interfaces: [{ name: "Gy / Ro", proto: "Diameter", port: "3868" }, { name: "N40 / Nchf", proto: "HTTP/2", port: "443" }], exposures: ["Charging bypass through manipulated Diameter"], guidance: ["Diameter peers only from PGW/SMF"], refs: ["GSMA FS.19"], edrSupported: true,
    template: [OAM, ["charging", "Gy/Ro Diameter"], ["charging", "Nchf SBI"]] },
  { key: "CRM", full: "Customer relationship management", domain: "OSS/BSS", what: "Customer care and order capture.", defaultCrit: 3, critWhy: "Customer personal data; SIM-swap fraud starts here.", interfaces: [{ name: "App", proto: "HTTPS", port: "443" }], exposures: ["SIM-swap workflow abuse"], guidance: ["Strong agent authentication"], refs: ["ISO/IEC 27001 controls"], edrSupported: true,
    template: [OAM, ["integration", "Application"]] },
  { key: "Mediation", full: "Mediation", domain: "OSS/BSS", what: "Collects and normalises CDRs from network elements for billing.", defaultCrit: 3, critWhy: "Revenue assurance; CDRs carry location data.", interfaces: [{ name: "CDR collection", proto: "SFTP / GTP'", port: "22, 3386" }], exposures: ["CDR files on shared storage"], guidance: ["Encrypt CDR transfer"], refs: ["3GPP TS 32.297"], edrSupported: true,
    template: [OAM, ["charging", "CDR collection"]] },
  /* ---------------- transport & IT */
  { key: "Router", full: "IP/MPLS router (PE/P)", domain: "Transport & IT", what: "Core and edge routing for the mobile backhaul and the packet core VRFs.", defaultCrit: 4, critWhy: "Carries every VRF; a misconfiguration leaks one VRF into another.",
    interfaces: [{ name: "BGP", proto: "BGP", port: "179" }, { name: "OAM", proto: "SSH, SNMP, NETCONF", port: "22, 161, 830" }], exposures: ["Management plane reachable from customer VRFs"], guidance: ["Management via the OOB VRF only", "Scan the loopback/OAM address"], refs: ["NIST SP 800-189"], edrSupported: false,
    template: [OAM, ["other", "Loopback0"], ["oob", "Console server"]] },
  { key: "Switch", full: "Data centre switch", domain: "Transport & IT", what: "Leaf/spine switching for the NFVI.", defaultCrit: 3, critWhy: "Redundant fabric.", interfaces: [{ name: "OAM", proto: "SSH, SNMP", port: "22, 161" }], exposures: ["Default SNMP communities"], guidance: ["SNMPv3, AAA via TACACS+"], refs: ["CIS benchmarks"], edrSupported: false,
    template: [OAM, ["oob", "Console server"]] },
  { key: "Firewall", full: "Firewall / security gateway", domain: "Transport & IT", what: "Perimeter, Gi/SGi and inter-zone firewalls, and IPsec security gateways for RAN backhaul.", defaultCrit: 5, critWhy: "Enforces the zoning every other control relies on; KEV-listed firewall flaws are common.",
    interfaces: [{ name: "Management", proto: "HTTPS, SSH", port: "443, 22" }, { name: "IPsec", proto: "IKEv2 / ESP", port: "500, 4500" }], exposures: ["Management interface on the internet", "VPN portal vulnerabilities"], guidance: ["Management from the OOB network only", "Patch KEV advisories within days"], refs: ["CISA KEV", "NIST SP 800-41"], edrSupported: false,
    template: [OAM, ["other", "Outside"], ["other", "Inside"], ["vip", "HA VIP"]] },
  { key: "Load balancer", full: "Application delivery controller", domain: "Transport & IT", what: "Load balancing for portals, SBI and BSS applications.", defaultCrit: 4, critWhy: "Front door for customer portals.", interfaces: [{ name: "Management", proto: "HTTPS, SSH", port: "443, 22" }], exposures: ["Management UI vulnerabilities"], guidance: ["Restrict self-IPs to management services"], refs: ["CISA KEV"], edrSupported: false,
    template: [OAM, ["vip", "Virtual server VIP"], ["other", "Self IP"]] },
  { key: "DNS/DHCP", full: "DNS / DHCP / IPAM", domain: "Transport & IT", what: "Name resolution for the core (including EPC/5GC DNS for APN/NF discovery) and address management.", defaultCrit: 4, critWhy: "APN and S-NAPTR resolution fail without it.", interfaces: [{ name: "DNS", proto: "UDP/TCP", port: "53" }, { name: "DHCP", proto: "UDP", port: "67, 68" }], exposures: ["Open recursion", "Zone transfer to anyone"], guidance: ["Disable recursion for external clients"], refs: ["GSMA IR.67"], edrSupported: true,
    template: [OAM, ["other", "DNS service"]] },
  { key: "ILO/BMC", full: "Server baseboard management controller", domain: "Transport & IT", what: "Out-of-band management of the physical servers under VNFs (HPE iLO, Dell iDRAC, Huawei iBMC).", defaultCrit: 4, critWhy: "Full control of the host below the hypervisor; often forgotten in scan lists.", interfaces: [{ name: "Redfish / web", proto: "HTTPS", port: "443" }, { name: "IPMI", proto: "IPMI over LAN", port: "623" }], exposures: ["IPMI 2.0 hash disclosure", "Default passwords"], guidance: ["Separate OOB VLAN", "Disable IPMI over LAN"], refs: ["NIST SP 800-193"], edrSupported: false,
    template: [["oob", "BMC"]] },
];
export const NF_BY_KEY = new Map(NF_CATALOG.map((t) => [t.key.toLowerCase(), t]));
export const nfOf = (key?: string) => (key ? NF_BY_KEY.get(key.toLowerCase()) : undefined);

/* ================================================================== model */
export type IpSource = "oem" | "scanner" | "both" | "cmdb";
export const SOURCE_LABEL: Record<IpSource, string> = { oem: "OEM-declared", scanner: "Scanner-observed", both: "OEM + scanner", cmdb: "CMDB" };
export interface NodeInterface {
  id: string;
  ip: string;            // the address the OEM / inventory declares
  plane: Plane;
  label: string;         // "S6a Diameter", "N3 GTP-U"…
  vrf: string;
  vlan?: number;
  source: IpSource;
  scanTarget: boolean;   // the VA scanner should target this interface
  scanIp?: string;       // address the scanner actually hits (NAT, OAM)… defaults to ip
  lastScanned?: string;  // last time the VA scanner saw the scan IP
  note?: string;
}
export type LifecycleState = "planned" | "received" | "integration" | "security_acceptance" | "live" | "maintenance" | "decom_requested" | "non_live" | "archived";
export const STATES: { value: LifecycleState; label: string; short: string; tone: string; hint: string }[] = [
  { value: "planned", label: "Planned", short: "Planned", tone: "neutral", hint: "In the rollout plan; no hardware or software delivered yet" },
  { value: "received", label: "Received from OEM", short: "Received", tone: "neutral", hint: "Delivered by the OEM with its declared inventory and IP plan" },
  { value: "integration", label: "Integration (pre-prod)", short: "Integration", tone: "info", hint: "Being integrated and tested in pre-production" },
  { value: "security_acceptance", label: "Security acceptance", short: "Sec. acceptance", tone: "violet", hint: "Security gate: VA scan, hardening, credentials, EDR, logging" },
  { value: "live", label: "Live (in service)", short: "Live", tone: "low", hint: "Carrying traffic; in every scan target list" },
  { value: "maintenance", label: "Change / maintenance", short: "Maintenance", tone: "med", hint: "In service under an approved change window" },
  { value: "decom_requested", label: "Decommission requested", short: "Decom requested", tone: "high", hint: "Traffic being migrated; still scanned until non-live" },
  { value: "non_live", label: "Non-live (decommissioned)", short: "Non-live", tone: "crit", hint: "Out of service; dropped from scan targets, findings out of scope" },
  { value: "archived", label: "Archived", short: "Archived", tone: "neutral", hint: "Record kept for audit only" },
];
export const stateOf = (s: LifecycleState) => STATES.find((x) => x.value === s)!;
export const NEXT_STATES: Record<LifecycleState, LifecycleState[]> = {
  planned: ["received", "archived"],
  received: ["integration", "planned"],
  integration: ["security_acceptance", "received"],
  security_acceptance: ["live", "integration"],
  live: ["maintenance", "decom_requested"],
  maintenance: ["live", "decom_requested"],
  decom_requested: ["non_live", "live"],
  non_live: ["archived", "integration"],
  archived: [],
};
/** States whose scan IPs belong in the VA scanner's target list. */
export const SCAN_SCOPE: LifecycleState[] = ["security_acceptance", "live", "maintenance", "decom_requested"];
export const IN_SERVICE: LifecycleState[] = ["live", "maintenance", "decom_requested"];

export interface ChangeRequest {
  number: string;        // CHG0031234
  type: "Normal" | "Standard" | "Emergency";
  short: string;
  from?: LifecycleState; to?: LifecycleState;
  state: "New" | "Assess" | "Scheduled" | "Implement" | "Review" | "Closed";
  at: string; by: string;
  via: "simulated" | "backend";
  externalUrl?: string;
  error?: string;
}
export type GateKey = "va_scan" | "no_crit_kev" | "edr" | "hardening" | "default_creds" | "oem_patch" | "siem_logging";
export const GATE_ITEMS: { key: GateKey; label: string; hint: string; auto: boolean }[] = [
  { key: "va_scan", label: "VA scan done on every scan IP", hint: "Each scan-target interface seen by the VA scanner in the last 30 days", auto: true },
  { key: "no_crit_kev", label: "No open Critical or KEV vulnerabilities", hint: "Read from the linked assets' open findings", auto: true },
  { key: "edr", label: "EDR installed where supported", hint: "Linked hosts report an EDR agent; appliances and PNFs are not applicable", auto: true },
  { key: "hardening", label: "Hardening baseline applied", hint: "OEM hardening guide / CIS baseline checklist signed off", auto: false },
  { key: "default_creds", label: "Default credentials changed", hint: "OEM default and factory accounts disabled or rotated, stored in the vault", auto: false },
  { key: "oem_patch", label: "OEM patch level current", hint: "Software release matches the OEM's recommended release", auto: false },
  { key: "siem_logging", label: "Logging to SIEM", hint: "Syslog / audit logs received by the SIEM", auto: false },
];
export interface GateItemState { done: boolean; by?: string; at?: string; note?: string }
export interface NodeEvent { id: string; at: string; actor: string; text: string; kind: "lifecycle" | "ip" | "gate" | "import" | "edit" | "change" | "vuln" }
export interface NetworkNode {
  id: string;
  name: string;           // MUMNM-MME-01
  hostname: string;
  serial: string;
  nodeType: string;       // NF_CATALOG key, or a new type from an upload
  vendor: string;
  model: string;
  swRelease: string;
  recommendedRelease?: string;
  lob: string;
  site: string; dataCenter: string; region: string; circle: string; plmn: string;
  cluster?: string;
  virtualization: "VNF" | "CNF" | "PNF";
  kvmHost?: string;
  ownerTeam: string; ownerEmail: string;
  oemContact: string; oemEmail: string;
  critPin?: CritLevel; critNote?: string;
  state: LifecycleState; stateSince: string;
  snowCi?: string;        // ServiceNow CMDB CI sys_id
  changes: ChangeRequest[];
  assetIds: string[];
  interfaces: NodeInterface[];
  gate: Partial<Record<GateKey, GateItemState>>;
  gateOverride?: { by: string; at: string; justification: string };
  vulnScope?: { outOfScopeAt: string; by: string }; // findings marked out of scope when non-live
  history: NodeEvent[];
  createdAt: string; updatedAt: string;
  origin: "seed" | "upload" | "manual" | "scanner";
}
export interface ScanObservation {
  id: string; ip: string; hostname?: string; serial?: string; scanner: string; repository: string; lob: string;
  lastSeen: string; os?: string; openPorts: number[]; status: "new" | "ignored";
}
export interface CmdbCi { sysId: string; name: string; ip: string; className: string; lob: string; operationalStatus: "Operational" | "Non-Operational" | "Retired"; updatedAt: string }
export interface IpDecision { ip: string; decision: "allowed" | "fixed"; note: string; by: string; at: string }
export interface OemRequest { id: string; nodeId: string; ip?: string; kind: "ip_correction" | "missing_oam" | "typo"; note: string; to: string; at: string; by: string; status: "requested" | "answered" }
export interface UploadRecord {
  id: string; fileName: string; format: "csv" | "json" | "xlsx" | "paste"; rows: number; created: number; updated: number; skipped: number;
  newTypes: string[]; issues: number; lob: string; at: string; by: string; status: "imported" | "rejected"; note?: string;
}

/* ================================================================== reference data */
export const LOB_CODE: Record<string, string> = { "Core Network": "CORE", "Radio Access": "RAN", "Billing & BSS": "BSS", "Enterprise IT": "IT", "Cloud Platform": "CLOUD", "Capital Markets": "CM" };
export const LOB_SCANNER: Record<string, { scanner: string; repository: string }> = {
  "Core Network": { scanner: "Tenable.sc", repository: "core-repo" }, "Radio Access": { scanner: "Tenable.sc", repository: "ran-repo" },
  "Billing & BSS": { scanner: "Qualys", repository: "bss-scan-zone" }, "Enterprise IT": { scanner: "Qualys", repository: "it-scan-zone" },
  "Cloud Platform": { scanner: "Tenable.io", repository: "cloud" }, "Capital Markets": { scanner: "Qualys", repository: "cm-scan-zone" },
};
export const scannerFor = (lob: string) => LOB_SCANNER[lob] ?? { scanner: "Tenable.sc", repository: "default" };
export const SITES = [
  { code: "MUMNM", site: "MUM-NM-DC1", dc: "Navi Mumbai DC1", region: "West", circle: "Mumbai", plmn: "404-91" },
  { code: "PUNHJ", site: "PUN-HJ-DC2", dc: "Pune Hinjewadi DC2", region: "West", circle: "Maharashtra & Goa", plmn: "404-92" },
  { code: "DELOK", site: "DEL-OK-DC1", dc: "Delhi Okhla DC1", region: "North", circle: "Delhi NCR", plmn: "404-93" },
  { code: "NOIDA", site: "NOI-62-DC3", dc: "Noida Sector 62 DC3", region: "North", circle: "UP West", plmn: "404-94" },
  { code: "BLRWF", site: "BLR-WF-DC1", dc: "Bengaluru Whitefield DC1", region: "South", circle: "Karnataka", plmn: "404-95" },
  { code: "CHNAM", site: "CHN-AM-DC2", dc: "Chennai Ambattur DC2", region: "South", circle: "Tamil Nadu", plmn: "404-96" },
  { code: "KOLSL", site: "KOL-SL-DC1", dc: "Kolkata Salt Lake DC1", region: "East", circle: "Kolkata", plmn: "404-97" },
  { code: "AHMGC", site: "AHM-GC-DC1", dc: "Ahmedabad GIFT City DC1", region: "West", circle: "Gujarat", plmn: "404-98" },
];
export const TEAM_OF: Record<string, { team: string; email: string }> = {
  "Core Network": { team: "Packet Core Ops", email: "priya.nair@telecomsec.io" },
  "Radio Access": { team: "RAN Engineering", email: "dan.okafor@telecomsec.io" },
  "Billing & BSS": { team: "BSS Applications", email: "lena.hoffmann@telecomsec.io" },
  "Enterprise IT": { team: "Workplace IT", email: "maria.lopez@telecomsec.io" },
  "Cloud Platform": { team: "Platform SRE", email: "sam.chen@telecomsec.io" },
  "Capital Markets": { team: "Trading Technology", email: "raj.torres@telecomsec.io" },
};
/**
 * The team and contact that own new nodes of a LOB. Demo mode: the demo teams. Live mode: the LOB's
 * own owner from the backend (no demo team or person).
 */
export function teamOf(lob: string): { team: string; email: string } {
  if (!isLiveMode()) return TEAM_OF[lob] ?? TEAM_OF["Core Network"];
  const l = lobsSlice.get().find((x) => x.name === lob);
  return { team: l?.name ?? lob, email: l?.owner ?? "" };
}
const MODELS: Record<string, Record<string, string>> = {
  Ericsson: { MME: "SGSN-MME (vSGSN-MME)", SGW: "PCC vEPG", PGW: "PCC vEPG", HSS: "HSS-FE", PCRF: "SAPC", AMF: "PCC (AMF)", SMF: "PCC (SMF)", UPF: "PCG (UPF)", DRA: "DSC", "gNodeB CU": "RAN Compute vCU", eNodeB: "Baseband 5216", OSS: "ENM", "NMS/EMS": "ENM", "P-CSCF": "vIMS CSCF", "S-CSCF": "vIMS CSCF", "I-CSCF": "vIMS CSCF", TAS: "MTAS", "MSC/MSS": "MSC-S Blade Cluster", MGW: "M-MGw", HLR: "HLR-FE", RNC: "RNC 8200", BSC: "BSC 8200", NRF: "CCRC (NRF)", AUSF: "CCDM (AUSF)", UDM: "CCDM (UDM)", PCF: "CCPC (PCF)", NSSF: "CCRC (NSSF)", SEPP: "SC (SEPP)", STP: "vSTP", OCS: "Charging System", "BSS Billing": "Billing", BBU: "Baseband 6630", SON: "Expert Analytics SON" },
  Nokia: { MME: "CMM", SGW: "CMG", PGW: "CMG", HSS: "Registers (HSS)", PCRF: "PCRF", AMF: "CMM (AMF)", SMF: "CMG (SMF)", UPF: "CMG (UPF)", DRA: "Signaling Director", eNodeB: "AirScale eNB", "gNodeB CU": "AirScale CU", OSS: "NetAct", "NMS/EMS": "NSP", "P-CSCF": "IMS CFX", "S-CSCF": "IMS CFX", "I-CSCF": "IMS CFX", TAS: "TAS", "MSC/MSS": "Open MSS", HLR: "Registers (HLR)", RNC: "mcRNC", BSC: "mcBSC", NRF: "NRF", UDM: "Registers (UDM)", AUSF: "Registers (AUSF)", PCF: "PCF", Router: "7750 SR", SEPP: "SEPP", BBU: "AirScale System Module", SON: "Eden-NET" },
  Huawei: { MME: "USN9810", SGW: "UGW9811", PGW: "UGW9811", HSS: "HSS9860", PCRF: "UPCF", AMF: "UNC (AMF)", SMF: "UNC (SMF)", UPF: "UDG (UPF)", DRA: "USCDB DRA", eNodeB: "BTS3900", "gNodeB CU": "BTS5900", OSS: "iMaster MAE", "NMS/EMS": "U2020", "MSC/MSS": "MSOFTX3000", MGW: "UMG8900", BSC: "BSC6910", RNC: "BSC6910 UMTS", "P-CSCF": "CSC3300", "S-CSCF": "CSC3300", "I-CSCF": "CSC3300", TAS: "ATS9900", BBU: "BBU5900", SON: "SingleSON" },
  Cisco: { MME: "StarOS MME (ASR 5500)", SGW: "StarOS S-GW", PGW: "StarOS P-GW", PCRF: "Policy Suite", AMF: "Ultra Cloud Core AMF", SMF: "Ultra Cloud Core SMF", UPF: "Ultra Cloud Core UPF", DRA: "DRA (CPS)", Router: "ASR 9000", Switch: "Nexus 9300", Firewall: "Firepower 4100", "NMS/EMS": "EPNM", HSS: "HSS (USP)", "P-CSCF": "StarOS P-CSCF", "S-CSCF": "IMS S-CSCF", "I-CSCF": "IMS I-CSCF", TAS: "Unified CM TAS" },
  Samsung: { eNodeB: "LTE eNB", "gNodeB CU": "vCU", "gNodeB DU": "vDU", OSS: "USM", BBU: "LTE BBU", SON: "Samsung SON" },
  ZTE: { OSS: "NetNumen U31", BSC: "ZXUR 9000", "NMS/EMS": "ZENIC ONE" },
  Oracle: { STP: "EAGLE", DRA: "DSR", SBC: "Acme Packet 6300", NRF: "5G NRF", SEPP: "5G SEPP", "BSS Billing": "BRM", OCS: "OCS" },
  Mavenir: { SBC: "SBC", "P-CSCF": "vIMS", TAS: "TAS", AMF: "MAVcore AMF", SMF: "MAVcore SMF", UPF: "MAVcore UPF" },
  Amdocs: { "BSS Billing": "Amdocs Billing", OCS: "Amdocs Charging", CRM: "Amdocs CES" },
  Netcracker: { "BSS Billing": "Revenue Management", CRM: "Customer Management", Mediation: "Mediation" },
  Juniper: { Router: "MX960", Switch: "QFX5120", Firewall: "SRX5800" },
  "Palo Alto": { Firewall: "PA-5450" }, Fortinet: { Firewall: "FortiGate 3700F" }, F5: { "Load balancer": "BIG-IP i10800" }, Infoblox: { "DNS/DHCP": "Trinzic 2215" }, Ribbon: { SBC: "SBC 7000" },
};
const RELEASES: Record<string, string[]> = {
  Ericsson: ["22.Q4", "23.Q2", "23.Q4", "24.Q2"], Nokia: ["22.8", "23.5", "23.11", "24.5"], Huawei: ["V100R021C10", "V100R022C00", "V100R023C10"],
  Cisco: ["21.26.4", "21.28.2", "2024.02"], Samsung: ["22A", "23A", "24A"], ZTE: ["V7.22", "V7.23"], Oracle: ["46.9", "47.1", "23.4"], Mavenir: ["5.3", "6.1"],
  Amdocs: ["11.2", "12.0"], Netcracker: ["2022.3", "2023.4"], Juniper: ["22.4R3", "23.4R1"], "Palo Alto": ["10.2.9", "11.1.3"], Fortinet: ["7.2.8", "7.4.3"], F5: ["16.1.4", "17.1.1"], Infoblox: ["9.0.3", "9.0.4"], Ribbon: ["11.1", "12.1"],
};
export const modelFor = (vendor: string, type: string) => MODELS[vendor]?.[type] ?? `${vendor} ${type}`;
export const releasesFor = (vendor: string) => RELEASES[vendor] ?? ["1.0", "1.1"];

/* ================================================================== IP helpers */
export function isIpv4(s: string) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());
  return !!m && m.slice(1).every((x) => Number(x) <= 255 && String(Number(x)) === x);
}
export function ipNum(s: string) { return s.split(".").reduce((n, o) => n * 256 + (Number(o) || 0), 0); }
export const scanIpOf = (i: NodeInterface) => i.scanIp?.trim() || i.ip;
export function vrfFor(lob: string, plane: Plane) {
  const c = LOB_CODE[lob] ?? "SHARED";
  switch (plane) {
    case "oam": case "integration": return `${c}-OAM`;
    case "signalling": return `${c}-SIG`;
    case "userplane": return `${c}-UP`;
    case "charging": return "CHG";
    case "li": return "LI-RESTRICTED";
    case "oob": return "OOB-MGMT";
    case "vip": return `${c}-SIG`;
    default: return `${c}-OAM`;
  }
}

/* ================================================================== seed */
interface Seed { nodes: NetworkNode[]; obs: ScanObservation[]; cmdb: CmdbCi[] }
const CORE_MAP: Record<string, string[]> = { IMS: ["P-CSCF", "S-CSCF", "I-CSCF", "TAS"] };
const BSS_MAP: Record<string, string> = { Billing: "BSS Billing", Charging: "OCS", CRM: "CRM", Mediation: "Mediation" };
const SYNTH: [type: string, count: number, lob: string, vendors: string[], states: LifecycleState[]][] = [
  ["STP", 3, "Core Network", ["Oracle", "Ericsson"], ["live"]],
  ["SBC", 4, "Core Network", ["Oracle", "Ribbon", "Mavenir"], ["live", "live", "live", "integration"]],
  ["MSC/MSS", 3, "Core Network", ["Ericsson", "Nokia", "Huawei"], ["live", "decom_requested", "non_live"]],
  ["MGW", 3, "Core Network", ["Ericsson", "Huawei"], ["live", "non_live", "archived"]],
  ["HLR", 2, "Core Network", ["Ericsson", "Nokia"], ["live", "decom_requested"]],
  ["RNC", 2, "Radio Access", ["Ericsson", "Nokia"], ["decom_requested", "non_live"]],
  ["BSC", 3, "Radio Access", ["Ericsson", "Huawei", "ZTE"], ["live", "live", "non_live"]],
  ["NRF", 2, "Core Network", ["Ericsson", "Oracle"], ["security_acceptance", "integration"]],
  ["AUSF", 2, "Core Network", ["Ericsson", "Nokia"], ["security_acceptance", "received"]],
  ["UDM", 2, "Core Network", ["Ericsson", "Nokia"], ["security_acceptance", "received"]],
  ["PCF", 2, "Core Network", ["Ericsson", "Nokia"], ["integration", "planned"]],
  ["NSSF", 1, "Core Network", ["Ericsson"], ["planned"]],
  ["SEPP", 2, "Core Network", ["Oracle", "Nokia"], ["security_acceptance", "planned"]],
  ["NMS/EMS", 3, "Radio Access", ["Ericsson", "Huawei", "Cisco"], ["live", "live", "maintenance"]],
  ["DNS/DHCP", 2, "Core Network", ["Infoblox"], ["live", "live"]],
  ["Firewall", 3, "Core Network", ["Palo Alto", "Fortinet", "Juniper"], ["live", "live", "maintenance"]],
  ["Router", 3, "Core Network", ["Juniper", "Cisco", "Nokia"], ["live", "live", "live"]],
  ["Switch", 2, "Core Network", ["Cisco", "Juniper"], ["live", "live"]],
  ["Load balancer", 2, "Billing & BSS", ["F5"], ["live", "live"]],
  ["OSS", 2, "Radio Access", ["ZTE", "Samsung"], ["live", "received"]],
];
const OUR_CHG_START = 31120;
const PEOPLE_OPS = ["priya.nair@telecomsec.io", "dan.okafor@telecomsec.io", "kenji.watanabe@telecomsec.io", "tapasvi@telecomsec.io", "lena.hoffmann@telecomsec.io"];

function hex(r: () => number, n: number) { let s = ""; for (let i = 0; i < n; i++) s += Math.floor(r() * 16).toString(16).toUpperCase(); return s; }

function genSeed(): Seed {
  const r = mulberry32(4041991);
  const assets = assetsSlice.get();
  const devices = assets.filter((a) => a.class === "UnifiedDevice");
  const used = new Set<string>(devices.map((d) => d.ip ?? ""));
  const freshIp = (a: number, b?: number) => {
    for (;;) { const ip = `${a}.${b ?? int(r, 0, 255)}.${int(r, 0, 255)}.${int(r, 2, 250)}`; if (!used.has(ip)) { used.add(ip); return ip; } }
  };
  const planeIp = (lob: string, plane: Plane) => {
    const lobOct = { "Core Network": 21, "Radio Access": 22, "Billing & BSS": 23 }[lob] ?? 24;
    switch (plane) {
      case "signalling": return freshIp(172, int(r, 16, 23));
      case "userplane": return freshIp(100, int(r, 64, 70));
      case "charging": return freshIp(172, int(r, 24, 27));
      case "li": return freshIp(192, 168);
      case "oob": return freshIp(10, 250);
      case "vip": return freshIp(172, int(r, 28, 30));
      default: return freshIp(10, lobOct);
    }
  };
  let chg = OUR_CHG_START;
  const nextChg = () => `CHG00${++chg}`;
  const nodes: NetworkNode[] = [];
  const obs: ScanObservation[] = [];
  const cmdb: CmdbCi[] = [];
  const typeCount = new Map<string, number>();

  const mkNode = (type: string, lob: string, vendor: string, state: LifecycleState, device?: Asset): NetworkNode => {
    const nf = nfOf(type);
    const site = pick(r, SITES);
    const n = (typeCount.get(type) ?? 0) + 1; typeCount.set(type, n);
    const code = type.replace(/[^A-Za-z0-9]/g, "").toUpperCase().slice(0, 6);
    const name = `${site.code}-${code}-${String(n).padStart(2, "0")}`;
    const virt: NetworkNode["virtualization"] = device?.hostType === "Bare metal" || device?.hostType === "KVM host" ? "PNF"
      : ["Router", "Switch", "Firewall", "Load balancer", "STP", "BSC", "MGW", "gNodeB DU", "eNodeB"].includes(type) ? "PNF"
      : ["AMF", "SMF", "UPF", "NRF", "AUSF", "UDM", "PCF", "NSSF", "SEPP"].includes(type) ? "CNF" : "VNF";
    const rels = releasesFor(vendor);
    const rel = chance(r, 0.55) ? rels[rels.length - 1] : pick(r, rels);
    const team = TEAM_OF[lob] ?? TEAM_OF["Core Network"];
    const transport = ["Router", "Switch", "Firewall", "Load balancer", "DNS/DHCP"].includes(type);
    const age = state === "planned" ? int(r, 2, 30) : state === "received" ? int(r, 10, 50) : state === "integration" || state === "security_acceptance" ? int(r, 20, 90) : int(r, 200, 1400);
    const created = daysAgo(age);
    const host = device?.hypervisorId ? assets.find((a) => a.id === device.hypervisorId) : undefined;
    const node: NetworkNode = {
      id: `ne-${String(nodes.length + 1).padStart(4, "0")}`, name, hostname: device?.hostname ?? name.toLowerCase(),
      serial: device?.deviceId && !device.deviceId.startsWith("arn:") ? device.deviceId.toUpperCase().replace("DEV-", `${vendor.slice(0, 2).toUpperCase()}`) : `${vendor.slice(0, 2).toUpperCase()}${hex(r, 10)}`,
      nodeType: type, vendor, model: modelFor(vendor, type), swRelease: rel, recommendedRelease: rels[rels.length - 1],
      lob, site: site.site, dataCenter: site.dc, region: site.region, circle: site.circle, plmn: site.plmn,
      virtualization: virt, kvmHost: virt !== "PNF" ? (host?.hostname ?? (chance(r, 0.7) ? `${site.code.toLowerCase()}-kvm-${String(int(r, 1, 24)).padStart(2, "0")}` : undefined)) : undefined,
      ownerTeam: transport ? "IP Transport & Security" : team.team, ownerEmail: transport ? "kenji.watanabe@telecomsec.io" : team.email,
      oemContact: `${vendor} TAC / PSIRT`, oemEmail: `psirt@${vendor.toLowerCase().replace(/[^a-z]/g, "")}.example`,
      state, stateSince: daysAgo(Math.min(age, int(r, 3, 120))),
      snowCi: state === "planned" ? undefined : `${hex(r, 8)}${hex(r, 24)}`.toLowerCase(),
      changes: [], assetIds: device ? [device.id] : [], interfaces: [], gate: {}, history: [],
      createdAt: created, updatedAt: daysAgo(int(r, 0, 20)), origin: "seed",
    };
    // interfaces
    const tmpl = (nf?.template ?? [["oam", "OAM"]] as [Plane, string][]).slice();
    let chosen = tmpl;
    if (type === "OSS") chosen = tmpl.slice(0, int(r, 6, Math.min(12, tmpl.length)));
    else if (tmpl.length > 2) chosen = tmpl.filter((t, i) => i < 2 || t[0] === "li" || chance(r, 0.8));
    if (virt === "PNF" && !chosen.some((t) => t[0] === "oob") && !transport && chance(r, 0.6)) chosen.push(["oob", "iLO / BMC"]);
    const inScope = SCAN_SCOPE.includes(state);
    const seen = (d = device) => (d ? d.lastSeen : daysAgo(r() * 6));
    for (const [plane, label] of chosen) {
      const isOam = plane === "oam";
      const ip = isOam && device?.ip ? device.ip : planeIp(lob, plane);
      const scanTarget = isOam || plane === "oob" || (plane === "integration" && type === "OSS") || (type === "OSS" && plane === "other" && label.startsWith("Database"));
      const iface: NodeInterface = {
        id: `if-${node.id.slice(3)}-${node.interfaces.length + 1}`, ip, plane, label, vrf: vrfFor(lob, plane), vlan: int(r, 100, 3999),
        source: isOam && device ? "both" : "oem", scanTarget: plane === "li" ? false : scanTarget,
      };
      if (plane === "li") iface.note = "Restricted: lawful intercept interface. Never scanned; access via the LI team only.";
      if (inScope && iface.scanTarget && (device || chance(r, 0.62))) { iface.lastScanned = isOam ? seen() : daysAgo(r() * 20); if (!device) iface.source = "both"; }
      node.interfaces.push(iface);
    }
    // OEM declared the signalling IP only: OAM was found by the scanner
    if (device && chance(r, 0.12)) {
      const oam = node.interfaces.find((i) => i.plane === "oam")!;
      oam.source = "scanner"; oam.note = "Not in the OEM's declared IP list; discovered by the VA scanner.";
      const sig = node.interfaces.find((i) => i.plane === "signalling");
      if (sig) sig.note = "OEM declared this signalling IP as the node address; SCTP/Diameter does not answer the VA scanner, so the scan IP is the OAM address.";
    }
    // RAN elements behind the security gateway: scanned through a NAT'd address
    if (lob === "Radio Access" && (type === "eNodeB" || type === "gNodeB CU" || type === "BBU") && chance(r, 0.45)) {
      const oam = node.interfaces.find((i) => i.plane === "oam")!;
      oam.scanIp = `10.200.${int(r, 0, 63)}.${int(r, 2, 250)}`;
      oam.note = "Behind the RAN security gateway: the VA scanner reaches it through the NAT'd address.";
    }
    // lifecycle history and change requests
    const ev = (daysBack: number, text: string, kind: NodeEvent["kind"] = "lifecycle", actor = pick(r, PEOPLE_OPS)) => node.history.push({ id: uid("ev"), at: daysAgo(daysBack), actor, text, kind });
    ev(age, `Record created from the ${vendor} delivery inventory`, "import", "system");
    const order = STATES.map((s) => s.value);
    const reached = order.indexOf(state);
    const path: LifecycleState[] = ["planned", "received", "integration", "security_acceptance", "live", "decom_requested", "non_live", "archived"];
    let t = age;
    for (let i = 1; i < path.length && order.indexOf(path[i]) <= reached; i++) {
      if (path[i] === "decom_requested" && !["decom_requested", "non_live", "archived"].includes(state)) break;
      t = Math.max(1, t - int(r, 3, Math.max(4, Math.floor(age / 6))));
      const to = path[i];
      const ch: ChangeRequest = { number: nextChg(), type: to === "live" || to === "non_live" ? "Normal" : "Standard", short: `${name}: ${stateOf(path[i - 1]).short} → ${stateOf(to).short}`, from: path[i - 1], to, state: "Closed", at: daysAgo(t), by: pick(r, PEOPLE_OPS), via: "simulated" };
      node.changes.push(ch);
      ev(t, `${stateOf(path[i - 1]).label} → ${stateOf(to).label} (${ch.number})`);
    }
    if (state === "maintenance") {
      const ch: ChangeRequest = { number: nextChg(), type: "Normal", short: `${name}: software upgrade to ${rels[rels.length - 1]}`, from: "live", to: "maintenance", state: "Implement", at: daysAgo(2), by: pick(r, PEOPLE_OPS), via: "simulated" };
      node.changes.push(ch); ev(2, `Live → Change / maintenance (${ch.number})`);
    }
    if (node.changes.length && !["live", "non_live", "archived"].includes(state)) node.changes[node.changes.length - 1].state = pick(r, ["Scheduled", "Implement", "Review"] as const);
    // gate
    const past = order.indexOf(state) >= order.indexOf("live");
    for (const g of GATE_ITEMS) if (!g.auto && (past || (state === "security_acceptance" && chance(r, 0.55)))) node.gate[g.key] = { done: past ? chance(r, 0.93) : true, by: pick(r, PEOPLE_OPS), at: daysAgo(Math.max(1, t)) };
    if (past && chance(r, 0.12)) node.gateOverride = { by: "priya.nair@telecomsec.io", at: daysAgo(t), justification: "Emergency capacity go-live approved by CAB; open hardening items tracked in the follow-up change." };
    node.history.sort((a, b) => b.at.localeCompare(a.at));
    nodes.push(node);
    return node;
  };

  // 1. network elements in core and RAN, one node per device
  for (const d of devices.filter((a) => a.kind === "network-element")) {
    const nt = d.nodeType ?? "OSS";
    const type = CORE_MAP[nt] ? pick(r, CORE_MAP[nt]) : nt;
    const roll = r();
    const state: LifecycleState = roll < 0.74 ? "live" : roll < 0.83 ? "maintenance" : roll < 0.89 ? "security_acceptance" : roll < 0.95 ? "decom_requested" : "integration";
    mkNode(type, d.lob, d.oem ?? "Ericsson", state, d);
  }
  // 2. BSS systems
  for (const d of devices.filter((a) => a.lob === "Billing & BSS").slice(0, 24)) {
    mkNode(BSS_MAP[d.nodeType ?? "Billing"] ?? "BSS Billing", d.lob, d.oem ?? "Amdocs", chance(r, 0.85) ? "live" : "maintenance", d);
  }
  // 3. nodes the device inventory does not know (legacy, 5G SA rollout, transport)
  for (const [type, count, lob, vendors, states] of SYNTH) for (let i = 0; i < count; i++) mkNode(type, lob, vendors[i % vendors.length], states[i % states.length]);

  // clusters: pools that share a VIP
  const pools = new Map<string, NetworkNode[]>();
  for (const n of nodes) if (["MME", "P-CSCF", "DRA", "SBC", "STP", "OCS"].includes(n.nodeType) && n.lob !== "Radio Access") {
    const k = `${n.nodeType}|${n.region}`; pools.set(k, [...(pools.get(k) ?? []), n]);
  }
  for (const [k, list] of pools) {
    if (list.length < 2) continue;
    const [type, region] = k.split("|");
    const cl = `${type.replace(/[^A-Za-z]/g, "")}-POOL-${region.toUpperCase()}`;
    const vip = planeIp(list[0].lob, "vip");
    for (const n of list.slice(0, 3)) {
      n.cluster = cl;
      const existing = n.interfaces.find((i) => i.plane === "vip");
      if (existing) { existing.ip = vip; existing.label = `${cl} VIP`; }
      else n.interfaces.push({ id: `if-${n.id.slice(3)}-${n.interfaces.length + 1}`, ip: vip, plane: "vip", label: `${cl} VIP`, vrf: vrfFor(n.lob, "vip"), vlan: 300, source: "oem", scanTarget: false, note: "Shared by every member of the pool; the scanner reaches whichever member owns it." });
    }
  }
  // conflicts: unrelated nodes in the same VRF with the same signalling IP (OEM handed out the same address twice)
  const sigNodes = nodes.filter((n) => n.lob === "Core Network" && n.interfaces.some((i) => i.plane === "signalling") && !n.cluster);
  for (let i = 0; i < 4 && sigNodes.length > 10; i++) {
    const a = sigNodes[(i * 7 + 3) % sigNodes.length], b = sigNodes[(i * 7 + 11) % sigNodes.length];
    if (a === b) continue;
    const ia = a.interfaces.find((x) => x.plane === "signalling")!, ib = b.interfaces.find((x) => x.plane === "signalling")!;
    ib.ip = ia.ip; ib.vrf = ia.vrf; ib.source = "both"; ia.source = "both";
  }
  // the same private address reused by another LOB in its own VRF (allowed, but needs scan context)
  const bss = nodes.filter((n) => n.lob === "Billing & BSS");
  const ranInt = nodes.filter((n) => n.lob === "Radio Access" && n.interfaces.some((i) => i.plane === "integration" || i.plane === "other"));
  for (let i = 0; i < 6 && i < bss.length && i < ranInt.length; i++) {
    const src = bss[(i * 3) % bss.length].interfaces.find((x) => x.plane === "oam")!;
    const dst = ranInt[(i * 4 + 1) % ranInt.length].interfaces.find((x) => x.plane === "integration" || x.plane === "other")!;
    dst.ip = src.ip;
  }
  // OEM typos: the declared OAM IP of a node is another node's address; the scanner saw it elsewhere
  const live = nodes.filter((n) => n.state === "live" && n.assetIds.length && n.lob === "Radio Access");
  const typos: NetworkNode[] = [];
  for (let i = 0; i < 4 && live.length > 20; i++) {
    const a = live[(i * 5 + 2) % live.length], b = live[(i * 5 + 9) % live.length];
    if (a === b || typos.includes(a)) continue;
    const oa = a.interfaces.find((x) => x.plane === "oam")!, ob = b.interfaces.find((x) => x.plane === "oam")!;
    const real = oa.ip;
    oa.ip = ob.ip; oa.vrf = ob.vrf; oa.source = "oem"; oa.lastScanned = undefined; oa.scanIp = undefined;
    oa.note = "OEM delivery sheet lists this address; the scanner has never answered for this node here.";
    typos.push(a);
    obs.push({ id: `ob-t${i}`, ip: real, hostname: a.hostname, serial: a.serial, ...scannerFor(a.lob), lob: a.lob, lastSeen: daysAgo(r() * 4), os: "Linux", openPorts: [22, 830, 443], status: "new" });
  }
  // stale OEM IPs: the node moved, the scanner sees it at a new address (IP mismatch)
  const movers = nodes.filter((n) => n.state === "live" && n.assetIds.length && n.lob === "Core Network" && !n.cluster).slice(5, 11);
  for (const n of movers) {
    const oam = n.interfaces.find((x) => x.plane === "oam")!;
    oam.lastScanned = undefined; oam.source = "oem"; oam.scanIp = undefined;
    obs.push({ id: `ob-m${n.id}`, ip: freshIp(10, 21), hostname: n.hostname, serial: n.serial, ...scannerFor(n.lob), lob: n.lob, lastSeen: daysAgo(r() * 3), os: "Linux", openPorts: [22, 161, 443], status: "new" });
  }
  // what the VA scanner sees for every scanned interface
  for (const n of nodes) for (const i of n.interfaces) if (i.lastScanned) {
    const d = n.assetIds[0] ? assets.find((a) => a.id === n.assetIds[0]) : undefined;
    obs.push({ id: `ob-${i.id}`, ip: scanIpOf(i), hostname: i.plane === "oam" ? n.hostname : undefined, serial: i.plane === "oam" ? n.serial : undefined, ...scannerFor(n.lob), lob: n.lob, lastSeen: i.lastScanned, os: d?.osVersion ?? (n.virtualization === "PNF" ? "Embedded" : "Linux"), openPorts: i.plane === "oob" ? [443, 623] : [22, 161, 443], status: "new" });
  }
  // decommissioned nodes that still answer
  for (const n of nodes.filter((x) => x.state === "non_live").slice(0, 2)) {
    const oam = n.interfaces.find((x) => x.plane === "oam")!;
    obs.push({ id: `ob-z${n.id}`, ip: oam.ip, hostname: n.hostname, ...scannerFor(n.lob), lob: n.lob, lastSeen: daysAgo(1 + r() * 4), os: "Linux", openPorts: [22, 80], status: "new" });
  }
  // shadow hosts: seen by the scanner, in no inventory
  const shadow = ["lab-epg-03", "vmw-esx-14", "tmp-ems-test", "", "pcrf-poc-02", "", "jump-oam-07", "", "kvm-spare-21", "ilo-rack12-u07", "", "smf-trial-01", "", "dbg-mme-tap"];
  shadow.forEach((h, i) => {
    const lob = i % 3 === 0 ? "Radio Access" : "Core Network";
    obs.push({ id: `ob-s${i}`, ip: freshIp(10, lob === "Core Network" ? 21 : 22), hostname: h || undefined, ...scannerFor(lob), lob, lastSeen: daysAgo(r() * 12), os: pick(r, ["Linux", "VMware ESXi 7.0", "Embedded", "Windows Server 2016"]), openPorts: pick(r, [[22, 443], [22, 80, 8080], [623, 443], [3389], [22, 2123, 3868]]), status: "new" });
  });
  // ServiceNow CMDB CIs
  for (const n of nodes) {
    if (!n.snowCi) continue;
    if (chance(r, 0.04)) { n.snowCi = undefined; continue; } // never registered in the CMDB
    if (chance(r, 0.04)) continue;                           // linked to a CI that was deleted
    const oam = n.interfaces.find((x) => x.plane === "oam");
    const stale = chance(r, 0.08);
    cmdb.push({
      sysId: n.snowCi, name: n.name, ip: stale ? freshIp(10, 9) : oam?.ip ?? "", lob: n.lob,
      className: ["Router", "Switch", "Firewall", "Load balancer"].includes(n.nodeType) ? "cmdb_ci_ip_router" : n.virtualization === "PNF" ? "cmdb_ci_netgear" : "cmdb_ci_vnf_instance",
      operationalStatus: IN_SERVICE.includes(n.state) || n.state === "security_acceptance" ? "Operational" : n.state === "archived" ? "Retired" : "Non-Operational",
      updatedAt: daysAgo(int(r, 1, 200)),
    });
  }
  return { nodes, obs, cmdb };
}
let seedCache: Seed | undefined;
const S = () => (seedCache ??= genSeed());

/* ================================================================== slices */
// Live mode: the inventory starts empty; nodes come from the user's own uploads.
export const inventoryNodesSlice = createSlice<NetworkNode[]>("inventory.nodes", () => S().nodes, { live: () => [] });
export const scanObsSlice = createSlice<ScanObservation[]>("inventory.scanObs", () => S().obs, { live: () => [] });
export const cmdbSlice = createSlice<CmdbCi[]>("inventory.cmdb", () => S().cmdb, { live: () => [] });
export const ipDecisionsSlice = createSlice<IpDecision[]>("inventory.ipDecisions", () => [], { live: () => [] });
export const oemRequestsSlice = createSlice<OemRequest[]>("inventory.oemRequests", () => [], { live: () => [] });
export const uploadsSlice = createSlice<UploadRecord[]>("inventory.uploads", () => [
  { id: "up-1", fileName: "Ericsson_PCC_delivery_W38.csv", format: "csv", rows: 18, created: 4, updated: 14, skipped: 0, newTypes: [], issues: 2, lob: "Core Network", at: daysAgo(41), by: "priya.nair@telecomsec.io", status: "imported" },
  { id: "up-2", fileName: "Nokia_NetAct_NE_export.xlsx", format: "xlsx", rows: 0, created: 0, updated: 0, skipped: 0, newTypes: [], issues: 1, lob: "Radio Access", at: daysAgo(27), by: "dan.okafor@telecomsec.io", status: "rejected", note: "Excel content is not read in the browser: save the sheet as CSV and upload again." },
  { id: "up-3", fileName: "5GSA_wave1_NF_list.json", format: "json", rows: 9, created: 9, updated: 0, skipped: 0, newTypes: ["NRF", "SEPP"], issues: 0, lob: "Core Network", at: daysAgo(12), by: "tapasvi@telecomsec.io", status: "imported" },
], { live: () => [] });

/* ================================================================== mutations */
export function patchNode(id: string, fn: (n: NetworkNode) => NetworkNode) {
  inventoryNodesSlice.set((l) => l.map((n) => (n.id === id ? { ...fn(n), updatedAt: new Date().toISOString() } : n)));
}
export function nodeEvent(text: string, kind: NodeEvent["kind"], actor: string): NodeEvent {
  return { id: uid("ev"), at: new Date().toISOString(), actor, text, kind };
}
export function nextChangeNumber(): string {
  let max = OUR_CHG_START;
  for (const n of inventoryNodesSlice.get()) for (const c of n.changes) { const v = Number(c.number.replace(/\D/g, "")); if (v > max) max = v; }
  return `CHG00${max + 1}`;
}

/**
 * Raise the ServiceNow change for a lifecycle transition. With no backend connected the change request
 * is simulated locally. With a backend, the platform's ticket route is called with external_system
 * "servicenow" (routes/tickets.py → app/remediation/external_tickets.py); any failure comes back as text.
 */
export async function raiseChange(node: NetworkNode, from: LifecycleState, to: LifecycleState, note: string, by: string, type: ChangeRequest["type"] = "Normal"): Promise<ChangeRequest> {
  const short = `${node.name}: ${stateOf(from).short} → ${stateOf(to).short}`;
  const base: ChangeRequest = { number: nextChangeNumber(), type, short, from, to, state: to === "live" || to === "non_live" ? "Implement" : "New", at: new Date().toISOString(), by, via: "simulated" };
  if (!backendBase()) return base;
  const res = await backendFetch<{ ref?: string; external_ref?: string; external_url?: string; external_error?: string }>("/api/tickets", {
    method: "POST",
    body: { vulnerability_ids: [], title: `[Inventory] ${short}`, notes: `${note}\nNode ${node.name} (${node.nodeType}, ${node.vendor}), LOB ${node.lob}, CI ${node.snowCi ?? "none"}.`, external_system: "servicenow" },
  });
  if (!res.ok) return { ...base, error: res.error ?? "ServiceNow call failed" };
  if (res.data?.external_error) return { ...base, error: `ServiceNow: ${res.data.external_error}` };
  return { ...base, number: res.data?.external_ref || base.number, via: "backend", externalUrl: res.data?.external_url };
}

/* ================================================================== derived: criticality */
export type NodeCritSource = "pinned" | "oem-override" | "node-type" | "lob-default" | "fallback";
export const NODE_CRIT_SOURCE_LABEL: Record<NodeCritSource, string> = {
  pinned: "Pinned on this node", "oem-override": "OEM override in the node type registry", "node-type": "Node type registry",
  "lob-default": "LOB default (type not classified)", fallback: "Fallback (type not classified)",
};
export interface NodeCrit { level: CritLevel; source: NodeCritSource; registryName: string; classified: boolean; def?: NodeTypeDef; catalogLevel?: CritLevel }
export function nodeCriticality(n: NetworkNode, types: NodeTypeDef[], policy: NodeTypePolicy): NodeCrit {
  const nf = nfOf(n.nodeType);
  const registryName = nf?.registryName ?? n.nodeType;
  const def = types.find((t) => nodeTypeKey(t.name) === nodeTypeKey(registryName));
  const base = { registryName, classified: !!def, def, catalogLevel: nf?.defaultCrit };
  if (n.critPin) return { ...base, level: n.critPin, source: "pinned" };
  if (def) {
    const o = def.oemOverrides.find((x) => x.oem.toLowerCase() === n.vendor.toLowerCase());
    if (o) return { ...base, level: o.criticality, source: "oem-override" };
    return { ...base, level: def.criticality, source: "node-type" };
  }
  const ld = policy.lobDefaults[n.lob];
  if (ld) return { ...base, level: ld, source: "lob-default" };
  return { ...base, level: policy.fallback, source: "fallback" };
}

/* ================================================================== derived: scanning & gate */
const D30 = 30 * DAY;
export const recentlyScanned = (i: NodeInterface, now = NOW) => !!i.lastScanned && now - new Date(i.lastScanned).getTime() <= D30;
export const scanTargets = (n: NetworkNode) => n.interfaces.filter((i) => i.scanTarget && i.plane !== "li");
export const nodeScanned = (n: NetworkNode) => scanTargets(n).some((i) => recentlyScanned(i));
export function coverage(nodes: NetworkNode[]) {
  const scope = nodes.filter((n) => IN_SERVICE.includes(n.state));
  const covered = scope.filter(nodeScanned).length;
  return { scope: scope.length, covered, pct: scope.length ? Math.round((covered / scope.length) * 100) : 100 };
}
export interface VulnLite { id: string; severity: Vulnerability["severity"]; kev: boolean; status: Vulnerability["status"]; assetIds: string[] }
export type GateStatus = "pass" | "fail" | "na" | "manual";
export interface GateResult { key: GateKey; label: string; hint: string; status: GateStatus; detail: string; auto: boolean; state?: GateItemState }
export function evalGate(n: NetworkNode, vulns: VulnLite[], assetsById: Map<string, Asset>): { items: GateResult[]; passed: boolean; open: number } {
  const items: GateResult[] = GATE_ITEMS.map((g) => {
    const st = n.gate[g.key];
    const manualPass = st?.done ? { status: "manual" as GateStatus, detail: `Signed off by ${st.by?.split("@")[0] ?? "someone"}${st.note ? `: ${st.note}` : ""}` } : undefined;
    let status: GateStatus = "fail", detail = "";
    switch (g.key) {
      case "va_scan": {
        const t = scanTargets(n); const ok = t.filter((i) => recentlyScanned(i)).length;
        if (!t.length) { status = "fail"; detail = "No interface is marked as a scan target"; }
        else if (ok === t.length) { status = "pass"; detail = `All ${t.length} scan IP${t.length === 1 ? "" : "s"} seen by the VA scanner in 30 days`; }
        else { status = "fail"; detail = `${t.length - ok} of ${t.length} scan IPs not seen by the VA scanner in 30 days`; }
        break;
      }
      case "no_crit_kev": {
        if (!n.assetIds.length) { status = "fail"; detail = "No linked asset yet: findings cannot be read until the first scan is linked"; break; }
        const ids = new Set(n.assetIds);
        const bad = vulns.filter((v) => v.status !== "resolved" && (v.severity === "Critical" || v.kev) && v.assetIds.some((a) => ids.has(a)));
        status = bad.length ? "fail" : "pass"; detail = bad.length ? `${bad.length} open Critical/KEV vulnerabilit${bad.length === 1 ? "y" : "ies"} on linked assets` : "No open Critical or KEV findings on linked assets";
        break;
      }
      case "edr": {
        const nf = nfOf(n.nodeType);
        if (n.virtualization === "PNF" || nf?.edrSupported === false) { status = "na"; detail = "Appliance / PNF: host EDR not supported by the OEM"; break; }
        const linked = n.assetIds.map((id) => assetsById.get(id)).filter(Boolean) as Asset[];
        if (!linked.length) { status = "fail"; detail = "No linked host to read the EDR status from"; break; }
        const missing = linked.filter((a) => !a.edrInstalled);
        status = missing.length ? "fail" : "pass"; detail = missing.length ? `${missing.length} linked host without EDR` : `EDR: ${linked.map((a) => a.edrProduct).filter(Boolean).join(", ")}`;
        break;
      }
      case "oem_patch": {
        if (n.recommendedRelease && n.swRelease === n.recommendedRelease) { status = "pass"; detail = `Release ${n.swRelease} is the OEM's recommended release`; }
        else { status = "fail"; detail = `Running ${n.swRelease}; OEM recommends ${n.recommendedRelease ?? "a newer release"}`; }
        break;
      }
      default: status = "fail"; detail = "Not signed off yet";
    }
    if (status === "fail" && manualPass) ({ status, detail } = manualPass);
    return { key: g.key, label: g.label, hint: g.hint, auto: g.auto, status, detail, state: st };
  });
  const open = items.filter((i) => i.status === "fail").length;
  return { items, passed: open === 0, open };
}

/* ================================================================== derived: IP plan / duplicates */
export interface IpUse { ip: string; node: NetworkNode; iface: NodeInterface; viaScan: boolean }
export type DupKind = "cluster_vip" | "hypervisor" | "cross_vrf" | "oem_typo" | "conflict";
export const DUP_INFO: Record<DupKind, { label: string; tone: string; level: "ok" | "warn" | "error"; explain: string }> = {
  cluster_vip: { label: "Shared cluster VIP", tone: "info", level: "ok", explain: "Members of one pool share a virtual IP. Allowed: the scanner reaches whichever member owns the VIP, so scan the members' own OAM IPs too." },
  hypervisor: { label: "VM shares KVM host IP", tone: "info", level: "ok", explain: "A VNF answers on its KVM host's management address. Allowed, but findings on this IP belong to the host and the VM: keep them as separate assets and scan both scan IPs." },
  cross_vrf: { label: "Cross-LOB / VRF reuse", tone: "med", level: "warn", explain: "The same private address exists in separate VRFs (different LOBs or planes). Allowed by design, but the VA scanner must scan it from the right scan zone, or a finding lands on the wrong node." },
  oem_typo: { label: "OEM typo suspected", tone: "high", level: "error", explain: "An OEM-declared address that the scanner has never seen equals another node's address in the same VRF. Most likely a typing error in the OEM's delivery sheet: request a correction." },
  conflict: { label: "Conflict in the same VRF", tone: "crit", level: "error", explain: "Two unrelated nodes claim the same address in the same VRF. Only one can answer: fix the IP plan or the VRF assignment." },
};
export interface DupGroup { ip: string; uses: IpUse[]; kind: DupKind; vrfs: string[]; decision?: IpDecision }
export function ipIndex(nodes: NetworkNode[]): Map<string, IpUse[]> {
  const m = new Map<string, IpUse[]>();
  for (const n of nodes) {
    if (n.state === "archived") continue;
    for (const i of n.interfaces) {
      const add = (ip: string, viaScan: boolean) => { const l = m.get(ip) ?? []; l.push({ ip, node: n, iface: i, viaScan }); m.set(ip, l); };
      add(i.ip, false);
    }
  }
  return m;
}
function related(a: NetworkNode, b: NetworkNode, assetsById: Map<string, Asset>) {
  const aa = a.assetIds.map((id) => assetsById.get(id)).filter(Boolean) as Asset[];
  const bb = b.assetIds.map((id) => assetsById.get(id)).filter(Boolean) as Asset[];
  return aa.some((x) => bb.some((y) => x.hypervisorId === y.id || y.hypervisorId === x.id || (x.hypervisorId && x.hypervisorId === y.hypervisorId)));
}
export function duplicates(nodes: NetworkNode[], assetsById: Map<string, Asset>, decisions: IpDecision[]): DupGroup[] {
  const dec = new Map(decisions.map((d) => [d.ip, d]));
  const out: DupGroup[] = [];
  for (const [ip, uses] of ipIndex(nodes)) {
    const nodeIds = new Set(uses.map((u) => u.node.id));
    if (nodeIds.size < 2) continue;
    const vrfs = [...new Set(uses.map((u) => u.iface.vrf))];
    let kind: DupKind;
    const sameVrfPairs: [IpUse, IpUse][] = [];
    for (let i = 0; i < uses.length; i++) for (let j = i + 1; j < uses.length; j++) if (uses[i].iface.vrf === uses[j].iface.vrf && uses[i].node.id !== uses[j].node.id) sameVrfPairs.push([uses[i], uses[j]]);
    if (uses.every((u) => u.iface.plane === "vip") && new Set(uses.map((u) => u.node.cluster ?? "-")).size === 1 && uses[0].node.cluster) kind = "cluster_vip";
    else if (!sameVrfPairs.length) kind = "cross_vrf";
    else if (sameVrfPairs.every(([a, b]) => related(a.node, b.node, assetsById))) kind = "hypervisor";
    else if (sameVrfPairs.some(([a, b]) => (a.iface.source === "oem" && !a.iface.lastScanned) || (b.iface.source === "oem" && !b.iface.lastScanned))) kind = "oem_typo";
    else kind = "conflict";
    out.push({ ip, uses, kind, vrfs, decision: dec.get(ip) });
  }
  const rank: Record<DupKind, number> = { conflict: 0, oem_typo: 1, cross_vrf: 2, hypervisor: 3, cluster_vip: 4 };
  return out.sort((a, b) => rank[a.kind] - rank[b.kind] || ipNum(a.ip) - ipNum(b.ip));
}
/** Duplicate groups that still need someone to look at them (not allowed by design and no decision). */
export const needsAction = (g: DupGroup) => DUP_INFO[g.kind].level !== "ok" && !g.decision;

/* ================================================================== derived: reconciliation */
export type ReconBucket = "matched" | "oem_only" | "scanner_only" | "mismatch";
export const BUCKET_INFO: Record<ReconBucket, { label: string; tone: string; explain: string }> = {
  matched: { label: "Matched", tone: "low", explain: "Declared in the inventory and seen by the VA scanner at the scan IP, in the same LOB scan zone." },
  oem_only: { label: "OEM-only", tone: "high", explain: "Declared by the OEM but never seen by the scanner: a scan coverage gap." },
  scanner_only: { label: "Scanner-only", tone: "violet", explain: "Seen by the scanner but in no inventory record: a shadow asset or an unknown node." },
  mismatch: { label: "IP mismatch", tone: "crit", explain: "The scanner sees the node (same hostname or serial) at another IP: update the scan IP." },
};
export type CmdbStatus = "match" | "ip_differs" | "missing" | "retired";
export interface ReconRow { id: string; bucket: ReconBucket; node?: NetworkNode; iface?: NodeInterface; obs?: ScanObservation; cmdb?: CmdbCi; cmdbStatus: CmdbStatus; note?: string }
export function reconcile(nodes: NetworkNode[], obsList: ScanObservation[], cmdb: CmdbCi[]): ReconRow[] {
  const byIp = new Map<string, ScanObservation[]>();
  const byHost = new Map<string, ScanObservation[]>();
  for (const o of obsList) {
    if (o.status === "ignored") continue;
    const k = `${o.lob}|${o.ip}`; byIp.set(k, [...(byIp.get(k) ?? []), o]);
    for (const h of [o.hostname, o.serial]) if (h) { const hk = h.toLowerCase(); byHost.set(hk, [...(byHost.get(hk) ?? []), o]); }
  }
  const cmdbById = new Map(cmdb.map((c) => [c.sysId, c]));
  const used = new Set<string>();
  const rows: ReconRow[] = [];
  const cmdbOf = (n: NetworkNode, ip?: string): { cmdb?: CmdbCi; cmdbStatus: CmdbStatus } => {
    const c = n.snowCi ? cmdbById.get(n.snowCi) : undefined;
    if (!c) return { cmdbStatus: "missing" };
    if (c.operationalStatus === "Retired") return { cmdb: c, cmdbStatus: "retired" };
    return { cmdb: c, cmdbStatus: !ip || c.ip === ip ? "match" : "ip_differs" };
  };
  for (const n of nodes) {
    if (!SCAN_SCOPE.includes(n.state)) continue;
    const targets = scanTargets(n);
    const unmatched: NodeInterface[] = [];
    let any = false;
    for (const i of targets) {
      const hit = (byIp.get(`${n.lob}|${scanIpOf(i)}`) ?? []).find((o) => !used.has(o.id));
      if (hit) { used.add(hit.id); any = true; rows.push({ id: `m-${i.id}`, bucket: "matched", node: n, iface: i, obs: hit, ...cmdbOf(n, i.plane === "oam" ? i.ip : undefined) }); }
      else unmatched.push(i);
    }
    if (!unmatched.length) continue;
    const moved = [n.hostname, n.serial].flatMap((h) => byHost.get(h.toLowerCase()) ?? []).find((o) => !used.has(o.id) && o.lob === n.lob);
    const oamU = unmatched.find((i) => i.plane === "oam") ?? (any ? undefined : unmatched[0]);
    if (moved && oamU) {
      used.add(moved.id);
      const oam = oamU;
      rows.push({ id: `x-${n.id}`, bucket: "mismatch", node: n, iface: oam, obs: moved, ...cmdbOf(n, oam.ip), note: `Scanner sees ${moved.hostname === n.hostname ? "this hostname" : "this serial"} at ${moved.ip}; inventory declares ${oam.ip}. Set the scan IP to ${moved.ip}.` });
      unmatched.splice(unmatched.indexOf(oam), 1);
    }
    for (const i of unmatched) rows.push({ id: `o-${i.id}`, bucket: "oem_only", node: n, iface: i, ...cmdbOf(n, i.plane === "oam" ? i.ip : undefined), note: i.lastScanned ? `Last scanned ${Math.round((NOW - new Date(i.lastScanned).getTime()) / DAY)} days ago` : "Never scanned" });
  }
  const offline = nodes.filter((n) => !SCAN_SCOPE.includes(n.state));
  for (const o of obsList) {
    if (used.has(o.id) || o.status === "ignored") continue;
    const host = o.hostname?.toLowerCase();
    const dormant = offline.find((n) => (host && n.hostname.toLowerCase() === host) || n.interfaces.some((i) => i.ip === o.ip && n.lob === o.lob));
    rows.push({ id: `s-${o.id}`, bucket: "scanner_only", obs: o, node: dormant, cmdbStatus: "missing",
      note: dormant ? `Matches ${dormant.name}, which is ${stateOf(dormant.state).label.toLowerCase()}: it still answers on the network` : o.hostname ? "Hostname not in the inventory" : "No hostname resolved: unknown node" });
  }
  return rows;
}

/* ================================================================== scan target export */
export function scanTargetRows(nodes: NetworkNode[], filter?: { lob?: string; scanner?: string }) {
  const out: Record<string, string>[] = [];
  for (const n of nodes) {
    if (!SCAN_SCOPE.includes(n.state)) continue;
    if (filter?.lob && n.lob !== filter.lob) continue;
    const sc = scannerFor(n.lob);
    if (filter?.scanner && sc.scanner !== filter.scanner) continue;
    for (const i of scanTargets(n)) out.push({ scanner: sc.scanner, repository: sc.repository, lob: n.lob, node: n.name, node_type: n.nodeType, vendor: n.vendor, scan_ip: scanIpOf(i), declared_ip: i.ip, plane: PLANE_LABEL[i.plane], interface: i.label, vrf: i.vrf, state: stateOf(n.state).short });
  }
  return out;
}
export { LOBS_SEED };
