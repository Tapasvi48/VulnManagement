/** Uploads (/inventory/uploads): OEM inventory files → column mapping → validated preview → import with a diff. */
import { isLiveMode } from "../../data/store";
import { useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { ago, lobsSlice, logActivity } from "../../data/core";
import { nodeTypeKey, nodeTypesSlice } from "../../data/governance";
import {
  NF_CATALOG, PLANE_LABEL, SITES, STATES, teamOf, inventoryNodesSlice, isIpv4, modelFor, nfOf, nodeEvent, releasesFor, uploadsSlice, vrfFor,
  type LifecycleState, type NetworkNode, type NodeInterface, type Plane, type UploadRecord,
} from "../../data/inventory";
import { Icon } from "../../ui/icons";
import { Badge, Callout, Card, DataTable, EmptyState, Field, PageHeader, Seg, Select, copyText, cx, useToast, type Column } from "../../ui/kit";
import { PlaneTag, TypeChip, VendorChip, shortName, useMe } from "./common";
import { readXlsxRows } from "../../data/xlsxLite";
import { ImportPanel } from "../../live/ImportPanel";

/* ================================================================== parsing */
function parseCsv(text: string): string[][] {
  const first = text.split(/\r?\n/, 1)[0] ?? "";
  const delim = [",", ";", "\t", "|"].map((d) => [d, first.split(d).length] as const).sort((a, b) => b[1] - a[1])[0][0];
  const rows: string[][] = [];
  let row: string[] = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') q = false; else cell += c;
    } else if (c === '"') q = true;
    else if (c === delim) { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(cell); rows.push(row); row = []; cell = ""; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.map((r) => r.map((x) => x.trim())).filter((r) => r.some((x) => x));
}
function parseJson(text: string): { headers: string[]; rows: string[][] } {
  const data = JSON.parse(text);
  const list: Record<string, unknown>[] = Array.isArray(data) ? data : Array.isArray(data?.nodes) ? data.nodes : Array.isArray(data?.elements) ? data.elements : [];
  const flat: Record<string, string>[] = [];
  for (const o of list) {
    const base: Record<string, string> = {};
    for (const [k, v] of Object.entries(o)) if (v === null || typeof v !== "object") base[k] = String(v ?? "");
    const ifs = (o.interfaces ?? o.ips) as unknown;
    if (Array.isArray(ifs) && ifs.length) for (const i of ifs) flat.push({ ...base, ...(typeof i === "string" ? { ip: i } : Object.fromEntries(Object.entries(i as object).map(([k, v]) => [k, String(v ?? "")]))) });
    else flat.push(base);
  }
  const headers = [...new Set(flat.flatMap((r) => Object.keys(r)))];
  return { headers, rows: flat.map((r) => headers.map((h) => r[h] ?? "")) };
}

/* ================================================================== mapping */
type Target = "" | "name" | "hostname" | "nodeType" | "vendor" | "model" | "swRelease" | "lob" | "site" | "circle" | "serial" | "cluster" | "virtualization"
  | "ip_oam" | "ip_signalling" | "ip_userplane" | "ip_charging" | "ip_li" | "ip_oob" | "ip_vip" | "ip_integration" | "ip" | "plane" | "ifLabel" | "vrf" | "vlan" | "scanIp";
const TARGETS: { value: Target; label: string; group: string; syn: string[] }[] = [
  { value: "name", label: "Node name", group: "Node", syn: ["nename", "nodename", "node", "name", "elementname", "managedelement", "ne", "neid", "nfname"] },
  { value: "hostname", label: "Hostname", group: "Node", syn: ["hostname", "host", "fqdn", "dnsname"] },
  { value: "nodeType", label: "Node type", group: "Node", syn: ["netype", "nodetype", "type", "nftype", "elementtype", "producttype", "function", "nf"] },
  { value: "vendor", label: "OEM / vendor", group: "Node", syn: ["vendor", "oem", "manufacturer", "make", "supplier"] },
  { value: "model", label: "Model", group: "Node", syn: ["model", "product", "hwmodel", "platform", "netypeversion"] },
  { value: "swRelease", label: "Software release", group: "Node", syn: ["swversion", "softwareversion", "release", "swrelease", "version", "sw", "swload"] },
  { value: "lob", label: "Line of business", group: "Node", syn: ["lob", "lineofbusiness", "businessunit"] },
  { value: "site", label: "Site / data centre", group: "Node", syn: ["siteid", "site", "sitename", "datacenter", "datacentre", "dc", "location"] },
  { value: "circle", label: "Circle / state", group: "Node", syn: ["circle", "state", "telecomcircle"] },
  { value: "serial", label: "Serial number", group: "Node", syn: ["serial", "serialnumber", "sn", "serialno"] },
  { value: "cluster", label: "Cluster / pool", group: "Node", syn: ["cluster", "pool", "poolname"] },
  { value: "virtualization", label: "Virtualization (VNF/CNF/PNF)", group: "Node", syn: ["virtualization", "virtualisation", "vnfcnf", "deployment", "nftypevirt"] },
  { value: "ip_oam", label: "OAM IP", group: "IP columns (one per plane)", syn: ["oamip", "managementip", "mgmtip", "omip", "neip", "oam", "mgmt", "managementaddress"] },
  { value: "ip_signalling", label: "Signalling IP", group: "IP columns (one per plane)", syn: ["signallingip", "signalingip", "sigip", "s1mmeip", "diameterip", "sctpip", "sigtranip", "signalling", "controlplaneip", "cpip"] },
  { value: "ip_userplane", label: "User plane IP", group: "IP columns (one per plane)", syn: ["userplaneip", "upip", "bearerip", "s1uip", "n3ip", "giip", "sgiip", "userplane", "trafficip"] },
  { value: "ip_charging", label: "Charging IP", group: "IP columns (one per plane)", syn: ["chargingip", "gyip", "cdrip", "billingip"] },
  { value: "ip_li", label: "Lawful intercept IP", group: "IP columns (one per plane)", syn: ["liip", "lawfulinterceptip", "x1ip", "lawfulintercept"] },
  { value: "ip_oob", label: "ILO / BMC IP", group: "IP columns (one per plane)", syn: ["iloip", "bmcip", "idracip", "oobip", "ipmiip", "ilo", "bmc", "outofbandip"] },
  { value: "ip_vip", label: "Cluster VIP", group: "IP columns (one per plane)", syn: ["vip", "vipip", "clustervip", "virtualip", "floatingip"] },
  { value: "ip_integration", label: "NBI / SBI IP", group: "IP columns (one per plane)", syn: ["nbiip", "northboundip", "southboundip", "integrationip", "sbiip"] },
  { value: "ip", label: "IP address (one row per interface)", group: "One row per interface", syn: ["ip", "ipaddress", "address", "ipv4", "interfaceip"] },
  { value: "plane", label: "Plane / purpose", group: "One row per interface", syn: ["plane", "purpose", "interfacetype", "iftype", "role", "usage", "traffictype"] },
  { value: "ifLabel", label: "Interface name", group: "One row per interface", syn: ["interface", "interfacename", "ifname", "port", "referencepoint"] },
  { value: "vrf", label: "VRF", group: "One row per interface", syn: ["vrf", "vpn", "routinginstance", "vrfname"] },
  { value: "vlan", label: "VLAN", group: "One row per interface", syn: ["vlan", "vlanid"] },
  { value: "scanIp", label: "Scan IP (NAT / scanner address)", group: "One row per interface", syn: ["scanip", "natip", "scannerip", "scantarget"] },
];
const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
function autoMap(headers: string[]): Target[] {
  const used = new Set<Target>();
  return headers.map((h) => {
    const n = norm(h);
    const t = TARGETS.find((t) => !used.has(t.value) && t.syn.includes(n)) ?? TARGETS.find((t) => !used.has(t.value) && t.syn.some((s) => s.length > 3 && n.includes(s)));
    if (t) used.add(t.value);
    return t?.value ?? "";
  });
}
const PLANE_FROM: [RegExp, Plane][] = [
  [/li\b|lawful|x1|x2|x3/i, "li"], [/ilo|bmc|idrac|ipmi|oob|out.?of.?band/i, "oob"], [/vip|virtual ip|floating/i, "vip"],
  [/oam|mgmt|manage|o&m|\bom\b/i, "oam"], [/charg|gy|ro\b|cdr|n40/i, "charging"], [/user|bearer|s1-?u|n3|n6|n9|\bgi\b|sgi|gtp-?u/i, "userplane"],
  [/sig|diameter|s6a|sctp|ss7|sigtran|gx|s1-?mme|n2|gtp-?c|sip|pfcp|n4|sbi/i, "signalling"], [/nbi|north|south|integr/i, "integration"],
];
const planeOf = (s: string): Plane => PLANE_FROM.find(([re]) => re.test(s))?.[1] ?? "other";
const TYPE_ALIAS: Record<string, string> = {
  vmme: "MME", sgsnmme: "MME", mme: "MME", sgw: "SGW", sgw2: "SGW", pgw: "PGW", epg: "PGW", pgwc: "PGW", ggsn: "PGW", hss: "HSS", hssfe: "HSS", pcrf: "PCRF", sapc: "PCRF",
  dra: "DRA", dea: "DRA", dsc: "DRA", dradea: "DRA", amf: "AMF", smf: "SMF", upf: "UPF", nrf: "NRF", ausf: "AUSF", udm: "UDM", pcf: "PCF", nssf: "NSSF", sepp: "SEPP",
  pcscf: "P-CSCF", scscf: "S-CSCF", icscf: "I-CSCF", cscf: "S-CSCF", tas: "TAS", mtas: "TAS", sbc: "SBC", msc: "MSC/MSS", mss: "MSC/MSS", mscs: "MSC/MSS", mscmss: "MSC/MSS", mgw: "MGW", mmgw: "MGW",
  hlr: "HLR", stp: "STP", vstp: "STP", enb: "eNodeB", enodeb: "eNodeB", gnbcu: "gNodeB CU", gnodebcu: "gNodeB CU", cu: "gNodeB CU", vcu: "gNodeB CU", gnbdu: "gNodeB DU", gnodebdu: "gNodeB DU", du: "gNodeB DU",
  bbu: "BBU", son: "SON", rnc: "RNC", bsc: "BSC", oss: "OSS", enm: "OSS", netact: "OSS", u2020: "OSS", mae: "OSS", nms: "NMS/EMS", ems: "NMS/EMS", nmsems: "NMS/EMS",
  billing: "BSS Billing", bssbilling: "BSS Billing", bss: "BSS Billing", ocs: "OCS", charging: "OCS", chf: "OCS", crm: "CRM", mediation: "Mediation",
  router: "Router", pe: "Router", switch: "Switch", firewall: "Firewall", fw: "Firewall", segw: "Firewall", lb: "Load balancer", loadbalancer: "Load balancer", adc: "Load balancer",
  dns: "DNS/DHCP", dhcp: "DNS/DHCP", dnsdhcp: "DNS/DHCP", ilo: "ILO/BMC", bmc: "ILO/BMC", ilobmc: "ILO/BMC",
};
const normType = (raw: string) => TYPE_ALIAS[norm(raw)] ?? nfOf(raw)?.key ?? raw.trim();

/* ================================================================== preview model */
interface PIface { ip: string; plane: Plane; label: string; vrf?: string; vlan?: number; scanIp?: string }
interface PRow {
  key: string; line: number[]; name: string; hostname?: string; nodeType: string; rawType?: string; vendor?: string; model?: string; swRelease?: string; lob?: string; site?: string; circle?: string; serial?: string; cluster?: string; virtualization?: NetworkNode["virtualization"];
  ifaces: PIface[]; errors: string[]; warnings: string[]; existing?: NetworkNode; newType: boolean; changes: string[]; addIfaces: PIface[];
}

function buildPreview(rows: string[][], map: Target[], defaultLob: string, nodes: NetworkNode[], registry: Set<string>): PRow[] {
  const col = (t: Target) => map.indexOf(t);
  const get = (r: string[], t: Target) => { const i = col(t); return i >= 0 ? (r[i] ?? "").trim() : ""; };
  const long = col("ip") >= 0;
  const byName = new Map<string, PRow>();
  rows.forEach((r, idx) => {
    const name = get(r, "name") || get(r, "hostname");
    const key = (name || `row-${idx + 2}`).toLowerCase();
    let p = byName.get(key);
    if (!p) {
      const rawType = get(r, "nodeType");
      const virt = get(r, "virtualization").toUpperCase();
      p = { key, line: [], name, hostname: get(r, "hostname") || undefined, nodeType: rawType ? normType(rawType) : "", rawType: rawType || undefined, vendor: get(r, "vendor") || undefined, model: get(r, "model") || undefined,
        swRelease: get(r, "swRelease") || undefined, lob: get(r, "lob") || undefined, site: get(r, "site") || undefined, circle: get(r, "circle") || undefined, serial: get(r, "serial") || undefined, cluster: get(r, "cluster") || undefined,
        virtualization: virt.includes("CNF") ? "CNF" : virt.includes("PNF") || virt.includes("PHYS") ? "PNF" : virt.includes("VNF") ? "VNF" : undefined,
        ifaces: [], errors: [], warnings: [], newType: false, changes: [], addIfaces: [] };
      byName.set(key, p);
    }
    p.line.push(idx + 2);
    const add = (cell: string, plane: Plane, label: string, extra: Partial<PIface> = {}) => {
      for (const ip of cell.split(/[\s;,/]+/).map((x) => x.trim()).filter(Boolean)) {
        if (!isIpv4(ip)) { p!.errors.push(`Line ${idx + 2}: "${ip}" is not a valid IPv4 address (${label})`); continue; }
        if (!p!.ifaces.some((x) => x.ip === ip && x.plane === plane)) p!.ifaces.push({ ip, plane, label, ...extra });
      }
    };
    if (long) {
      const planeTxt = get(r, "plane") || get(r, "ifLabel");
      const plane = planeTxt ? planeOf(planeTxt) : "oam";
      const scan = get(r, "scanIp");
      if (scan && !isIpv4(scan)) p.errors.push(`Line ${idx + 2}: scan IP "${scan}" is not a valid IPv4 address`);
      add(get(r, "ip"), plane, get(r, "ifLabel") || PLANE_LABEL[plane].split(" / ")[0], { vrf: get(r, "vrf") || undefined, vlan: Number(get(r, "vlan")) || undefined, scanIp: scan && isIpv4(scan) ? scan : undefined });
    }
    const wide: [Target, Plane, string][] = [["ip_oam", "oam", "OAM"], ["ip_signalling", "signalling", "Signalling"], ["ip_userplane", "userplane", "User plane"], ["ip_charging", "charging", "Charging"], ["ip_li", "li", "LI"], ["ip_oob", "oob", "iLO / BMC"], ["ip_vip", "vip", "Cluster VIP"], ["ip_integration", "integration", "NBI / SBI"]];
    for (const [t, plane, label] of wide) { const v = get(r, t); if (v) add(v, plane, label); }
  });
  // checks
  const fileIps = new Map<string, string[]>();
  for (const p of byName.values()) for (const i of p.ifaces) fileIps.set(i.ip, [...(fileIps.get(i.ip) ?? []), p.name]);
  const invIps = new Map<string, { n: NetworkNode; i: NodeInterface }[]>();
  for (const n of nodes) for (const i of n.interfaces) invIps.set(i.ip, [...(invIps.get(i.ip) ?? []), { n, i }]);
  const out = [...byName.values()];
  for (const p of out) {
    if (!p.name) p.errors.push(`Line ${p.line[0]}: no node name or hostname`);
    p.existing = nodes.find((n) => n.name.toLowerCase() === p.name.toLowerCase() || (p.hostname && n.hostname.toLowerCase() === p.hostname.toLowerCase()) || (p.serial && n.serial && n.serial.toLowerCase() === p.serial.toLowerCase()));
    p.lob = p.existing?.lob ?? (p.lob || defaultLob);
    if (!p.nodeType && !p.existing) p.errors.push("No node type");
    if (p.nodeType && !nfOf(p.nodeType)) { p.newType = !registry.has(nodeTypeKey(p.nodeType)); if (p.newType) p.warnings.push(`New node type "${p.nodeType}": classify it in the node type registry`); }
    if (!p.ifaces.length && !p.existing) p.warnings.push("No IP address: the node cannot be scanned");
    else if (p.ifaces.length && !p.ifaces.some((i) => i.plane === "oam") && !p.existing?.interfaces.some((i) => i.plane === "oam")) p.warnings.push("No OAM IP: signalling addresses do not answer the VA scanner; set a scan IP after import");
    for (const i of p.ifaces) {
      const inFile = (fileIps.get(i.ip) ?? []).filter((x) => x !== p.name);
      if (inFile.length && i.plane !== "vip") p.warnings.push(`${i.ip} also used by ${[...new Set(inFile)].join(", ")} in this file`);
      const inv = (invIps.get(i.ip) ?? []).filter((x) => x.n.id !== p.existing?.id);
      if (inv.length) {
        const vrf = i.vrf ?? vrfFor(p.lob!, i.plane);
        const same = inv.filter((x) => x.i.vrf === vrf);
        p.warnings.push(same.length ? `${i.ip} already on ${same.map((x) => x.n.name).join(", ")} in VRF ${vrf}: possible conflict or OEM typo` : `${i.ip} exists in another VRF (${[...new Set(inv.map((x) => x.i.vrf))].join(", ")}): allowed, needs scan context`);
      }
    }
    if (p.existing) {
      const e = p.existing;
      const cmp: [string, string | undefined, string][] = [["node type", p.nodeType || undefined, e.nodeType], ["vendor", p.vendor, e.vendor], ["model", p.model, e.model], ["release", p.swRelease, e.swRelease], ["site", p.site && SITES.some((s) => s.site === p.site) ? p.site : undefined, e.site], ["serial", p.serial, e.serial], ["cluster", p.cluster, e.cluster ?? ""]];
      for (const [k, v, old] of cmp) if (v && v !== old) p.changes.push(`${k}: ${old || "—"} → ${v}`);
      p.addIfaces = p.ifaces.filter((i) => !e.interfaces.some((x) => x.ip === i.ip && x.plane === i.plane));
    } else p.addIfaces = p.ifaces;
  }
  return out;
}

/* ================================================================== samples / templates */
const WIDE_TEMPLATE = `NE Name,NE Type,Vendor,Model,SW Version,Site ID,Circle,Serial Number,OAM IP,Signalling IP,User Plane IP,Charging IP,ILO IP,Cluster VIP
MUMNM-AMF-11,AMF,Ericsson,PCC (AMF),24.Q2,MUM-NM-DC1,Mumbai,ER7731AF01,10.21.40.11,172.18.40.11,,,10.250.40.11,
MUMNM-UPF-21,UPF,Nokia,CMG (UPF),24.5,MUM-NM-DC1,Mumbai,NK90UPF021,10.21.40.21,172.18.40.21,100.66.40.21,,,`;
const LONG_TEMPLATE = `Node Name,Node Type,Vendor,Site ID,IP Address,Plane,Interface,VRF,VLAN,Scan IP
BLRWF-OSS-19,OSS,Nokia,BLR-WF-DC1,10.22.50.5,OAM,GUI,RAN-OAM,210,
BLRWF-OSS-19,OSS,Nokia,BLR-WF-DC1,10.22.51.5,Southbound,Southbound to EMS 1,RAN-OAM,211,
BLRWF-OSS-19,OSS,Nokia,BLR-WF-DC1,10.250.50.5,iLO,iLO / BMC,OOB-MGMT,900,
BLRWF-ENB-77,eNodeB,Nokia,BLR-WF-DC1,10.22.60.77,OAM,OAM,RAN-OAM,220,10.200.60.77`;
/* Live mode shows the column layout with placeholder values only (no sample network). */
const wideTemplate = () => isLiveMode() ? `${WIDE_TEMPLATE.split("\n")[0]}
SITE1-AMF-01,AMF,<vendor>,<model>,<release>,SITE-1,<region>,<serial>,10.0.0.11,10.0.1.11,,,10.0.9.11,` : WIDE_TEMPLATE;
const longTemplate = () => isLiveMode() ? `${LONG_TEMPLATE.split("\n")[0]}
SITE1-OSS-01,OSS,<vendor>,SITE-1,10.0.0.5,OAM,GUI,OAM,210,
SITE1-OSS-01,OSS,<vendor>,SITE-1,10.0.9.5,iLO,iLO / BMC,OOB-MGMT,900,` : LONG_TEMPLATE;
function sampleCsv(nodes: NetworkNode[]) {
  const mme = nodes.find((n) => n.nodeType === "MME") ?? nodes[0];
  const oss = nodes.find((n) => n.nodeType === "OSS") ?? nodes[1];
  const taken = nodes.find((n) => n.lob === "Core Network" && n.interfaces.some((i) => i.plane === "oam"))!.interfaces.find((i) => i.plane === "oam")!.ip;
  return `NE Name;NE Type;Vendor;Model;SW Version;Site ID;OAM IP;Signalling IP;User Plane IP;ILO IP
${mme.name};vMME;${mme.vendor};${mme.model};${releasesFor(mme.vendor).slice(-1)[0]};${mme.site};${mme.interfaces.find((i) => i.plane === "oam")?.ip ?? ""};172.19.200.14;;10.250.200.14
${oss.name};ENM;${oss.vendor};${oss.model};${oss.swRelease};${oss.site};${oss.interfaces.find((i) => i.plane === "oam")?.ip ?? ""};;;10.250.200.15
DELOK-AMF-07;AMF;Ericsson;PCC (AMF);24.Q2;DEL-OK-DC1;10.21.200.7;172.18.200.7;;10.250.200.7
DELOK-SMF-07;SMF;Ericsson;PCC (SMF);24.Q2;DEL-OK-DC1;10.21.200.8;172.18.200.8;;
DELOK-UPF-07;UPF;Ericsson;PCG (UPF);24.Q2;DEL-OK-DC1;${taken};172.18.200.9;100.66.200.9;
DELOK-NWDAF-01;NWDAF;Ericsson;CCRC (NWDAF);24.Q2;DEL-OK-DC1;10.21.200.10;;;
DELOK-SEPP-03;SEPP;Oracle;5G SEPP;23.4;DEL-OK-DC1;10.21.200.311;172.18.200.11;;
DELOK-CHF-02;CHF;Ericsson;Charging System;24.Q2;DEL-OK-DC1;10.21.200.12;;;
DELOK-NEF-01;NEF;Nokia;NEF;24.5;DEL-OK-DC1;;172.18.200.13;;`;
}

/* ================================================================== page */
type Step = "upload" | "map" | "preview" | "done";
interface Loaded { fileName: string; format: UploadRecord["format"]; headers: string[]; rows: string[][] }
interface Result { created: NetworkNode[]; updated: { node: NetworkNode; changes: string[]; ifaces: number }[]; skipped: PRow[]; newTypes: string[]; ifaces: number }

const UPLOAD_SUB = "Inventories (CSV / Excel) enrich the hosts of a line of business: map the template fields (IP, Domain name, Node type, Node name, OEM, MSP, OS / software version) to your columns; the rest of the sheet is not imported. Scans add vulnerabilities.";

/** Live mode: the shared upload flow (choose file, map the template fields, import with real progress). */
function LiveUploadsPage() {
  return (
    <div className="page iv-page">
      <PageHeader title="Uploads" crumbs={[{ label: "Network inventory", to: "/inventory" }]} />
      <ImportPanel defaultKind="inventory" title="Upload an asset inventory or a scan" sub={UPLOAD_SUB} />
      <div className="muted small" style={{ marginTop: 12 }}>Every import of a line of business is listed in its workspace, under Imports &amp; mapping; scans are also under <Link className="link" to="/vulnerabilities/imports">Scan imports</Link>.</div>
    </div>
  );
}

export function UploadsPage() {
  return isLiveMode() ? <LiveUploadsPage /> : <DemoUploadsPage />;
}

/** The demo: the same upload flow as live mode (read in the browser, simulated import), and the network
 *  element importer (OEM files with an IP column per plane) one click away. */
function DemoUploadsPage() {
  const [mode, setMode] = useState<"assets" | "network">("assets");
  const switcher = <Seg size="sm" value={mode} onChange={setMode} options={[{ value: "assets", label: "Asset inventory & scans" }, { value: "network", label: "Network elements (per-plane IPs)" }]} />;
  if (mode === "network") return <LocalUploadsPage switcher={switcher} />;
  return (
    <div className="page iv-page">
      <PageHeader title="Uploads" crumbs={[{ label: "Network inventory", to: "/inventory" }]} actions={switcher} />
      <ImportPanel defaultKind="inventory" title="Upload an asset inventory or a scan" sub={UPLOAD_SUB} />
      <div className="muted small" style={{ marginTop: 12 }}>Every import of a line of business is listed in its workspace, under Imports &amp; mapping; all of them under <Link className="link" to="/vulnerabilities/imports">Scan imports</Link>.</div>
    </div>
  );
}

function LocalUploadsPage({ switcher }: { switcher?: ReactNode }) {
  const nodes = inventoryNodesSlice.use();
  const uploads = uploadsSlice.use();
  const lobs = lobsSlice.use();
  const registry = nodeTypesSlice.use();
  const me = useMe();
  const toast = useToast();
  const fileRef = useRef<HTMLInputElement>(null);
  const [step, setStep] = useState<Step>("upload");
  const [over, setOver] = useState(false);
  const [paste, setPaste] = useState("");
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [map, setMap] = useState<Target[]>([]);
  const [defaultLob, setDefaultLob] = useState("Core Network");
  const [newState, setNewState] = useState<LifecycleState>("received");
  const [onlyIssues, setOnlyIssues] = useState(false);
  const [result, setResult] = useState<Result | null>(null);
  const [rejected, setRejected] = useState<string | null>(null);
  const [tpl, setTpl] = useState<"wide" | "long">("wide");

  const regSet = useMemo(() => new Set(registry.map((t) => nodeTypeKey(t.name))), [registry]);
  const preview = useMemo(() => (loaded && step !== "upload" ? buildPreview(loaded.rows, map, defaultLob, nodes, regSet) : []), [loaded, map, defaultLob, nodes, regSet, step]);

  const load = (l: Loaded) => {
    if (!l.headers.length || !l.rows.length) { toast("No rows found in the file", "alert"); return; }
    setLoaded(l); setMap(autoMap(l.headers)); setRejected(null); setStep("map");
  };
  const readText = (fileName: string, text: string, format: UploadRecord["format"]) => {
    try {
      if (format === "json") { const j = parseJson(text); load({ fileName, format, headers: j.headers, rows: j.rows }); }
      else { const all = parseCsv(text); load({ fileName, format, headers: all[0] ?? [], rows: all.slice(1) }); }
    } catch (e) { toast(`Could not read ${fileName}: ${e instanceof Error ? e.message : String(e)}`, "alert"); }
  };
  const onFile = (f: File | undefined) => {
    if (!f) return;
    const ext = f.name.toLowerCase().split(".").pop();
    if (ext === "xlsx") {
      // Read the workbook's first sheet in the browser where it can; otherwise ask for a CSV.
      void readXlsxRows(f, 5001).then((all) => {
        if (all && all.length) { setRejected(null); load({ fileName: f.name, format: "xlsx", headers: all[0] ?? [], rows: all.slice(1) }); return; }
        const rec: UploadRecord = { id: `up-${Date.now().toString(36)}`, fileName: f.name, format: "xlsx", rows: 0, created: 0, updated: 0, skipped: 0, newTypes: [], issues: 1, lob: defaultLob, at: new Date().toISOString(), by: me, status: "rejected", note: all ? "The workbook's first sheet is empty." : "This browser cannot read the workbook: save the sheet as CSV (UTF-8) and upload again." };
        uploadsSlice.set((l) => [rec, ...l]);
        setRejected(f.name);
      });
      return;
    }
    if (ext === "xls") {
      const rec: UploadRecord = { id: `up-${Date.now().toString(36)}`, fileName: f.name, format: "xlsx", rows: 0, created: 0, updated: 0, skipped: 0, newTypes: [], issues: 1, lob: defaultLob, at: new Date().toISOString(), by: me, status: "rejected", note: "Excel content is not read in the browser: save the sheet as CSV (UTF-8) and upload again." };
      uploadsSlice.set((l) => [rec, ...l]);
      setRejected(f.name); return;
    }
    if (ext !== "csv" && ext !== "json" && ext !== "txt") { toast("Use a .csv, .json or .xlsx file", "alert"); return; }
    const r = new FileReader();
    r.onload = () => readText(f.name, String(r.result ?? ""), ext === "json" ? "json" : "csv");
    r.onerror = () => toast(`Could not read ${f.name}`, "alert");
    r.readAsText(f);
  };
  const reset = () => { setStep("upload"); setLoaded(null); setMap([]); setResult(null); setPaste(""); if (fileRef.current) fileRef.current.value = ""; };

  const errors = preview.filter((p) => p.errors.length);
  const valid = preview.filter((p) => !p.errors.length);
  const newTypes = [...new Set(valid.filter((p) => p.newType).map((p) => p.nodeType))];
  const mappedName = map.includes("name") || map.includes("hostname");
  const mappedIp = map.some((m) => m.startsWith("ip"));

  const doImport = () => {
    if (!loaded) return;
    const now = new Date().toISOString();
    let num = Math.max(0, ...nodes.map((n) => Number(n.id.slice(3)) || 0));
    const created: NetworkNode[] = [];
    const updated: Result["updated"] = [];
    let ifCount = 0;
    const mkIf = (nodeId: string, idx: number, lob: string, i: PIface): NodeInterface => ({ id: `if-${nodeId.slice(3)}-${idx}-${Date.now().toString(36)}`, ip: i.ip, plane: i.plane, label: i.label, vrf: i.vrf ?? vrfFor(lob, i.plane), vlan: i.vlan, source: "oem", scanTarget: i.plane === "oam" || i.plane === "oob", scanIp: i.scanIp });
    const changes = new Map<string, NetworkNode>();
    for (const p of valid) {
      if (p.existing) {
        const e = changes.get(p.existing.id) ?? p.existing;
        const site = p.site ? SITES.find((s) => s.site === p.site) : undefined;
        const add = p.addIfaces.map((i, k) => mkIf(e.id, e.interfaces.length + k + 1, e.lob, i));
        ifCount += add.length;
        if (!p.changes.length && !add.length) continue;
        const next: NetworkNode = { ...e, nodeType: p.nodeType || e.nodeType, vendor: p.vendor ?? e.vendor, model: p.model ?? e.model, swRelease: p.swRelease ?? e.swRelease, serial: p.serial ?? e.serial, cluster: p.cluster ?? e.cluster,
          ...(site ? { site: site.site, dataCenter: site.dc, region: site.region, circle: site.circle, plmn: site.plmn } : {}),
          interfaces: [...e.interfaces, ...add], updatedAt: now,
          history: [nodeEvent(`Updated from upload ${loaded.fileName}: ${[...p.changes, add.length ? `${add.length} interface${add.length === 1 ? "" : "s"} added` : ""].filter(Boolean).join("; ")}`, "import", me), ...e.history] };
        changes.set(e.id, next);
        updated.push({ node: next, changes: p.changes, ifaces: add.length });
      } else {
        num++;
        const id = `ne-${String(num).padStart(4, "0")}`;
        const lob = lobs.some((l) => l.name === p.lob) ? p.lob! : defaultLob;
        const site = SITES.find((s) => s.site === p.site) ?? SITES.find((s) => s.circle === p.circle) ?? SITES[num % SITES.length];
        const vendor = p.vendor ?? "Unknown";
        const rels = releasesFor(vendor);
        const team = teamOf(lob);
        const n: NetworkNode = {
          id, name: p.name, hostname: p.hostname ?? p.name.toLowerCase(), serial: p.serial ?? "", nodeType: p.nodeType, vendor, model: p.model ?? modelFor(vendor, p.nodeType), swRelease: p.swRelease ?? "unknown", recommendedRelease: rels[rels.length - 1],
          lob, site: site.site, dataCenter: site.dc, region: site.region, circle: site.circle, plmn: site.plmn, cluster: p.cluster,
          virtualization: p.virtualization ?? (["AMF", "SMF", "UPF", "NRF", "AUSF", "UDM", "PCF", "NSSF", "SEPP"].includes(p.nodeType) ? "CNF" : "VNF"),
          ownerTeam: team.team, ownerEmail: team.email, oemContact: `${vendor} TAC / PSIRT`, oemEmail: `psirt@${vendor.toLowerCase().replace(/[^a-z]/g, "") || "oem"}.example`,
          state: newState, stateSince: now, changes: [], assetIds: [], gate: {}, createdAt: now, updatedAt: now, origin: "upload",
          interfaces: p.addIfaces.map((i, k) => mkIf(id, k + 1, lob, i)),
          history: [nodeEvent(`Created from upload ${loaded.fileName} (line ${p.line.join(", ")})`, "import", me)],
        };
        ifCount += n.interfaces.length;
        created.push(n);
      }
    }
    inventoryNodesSlice.set((l) => [...created, ...l.map((n) => changes.get(n.id) ?? n)]);
    const rec: UploadRecord = { id: `up-${Date.now().toString(36)}`, fileName: loaded.fileName, format: loaded.format, rows: loaded.rows.length, created: created.length, updated: updated.length, skipped: errors.length, newTypes, issues: preview.reduce((s, p) => s + p.errors.length + p.warnings.length, 0), lob: defaultLob, at: now, by: me, status: "imported" };
    uploadsSlice.set((l) => [rec, ...l]);
    logActivity(`imported inventory ${loaded.fileName}: ${created.length} new, ${updated.length} updated`, me, "/inventory/uploads");
    setResult({ created, updated, skipped: errors, newTypes, ifaces: ifCount });
    setStep("done");
    toast(`Imported: ${created.length} new, ${updated.length} updated`);
  };

  const steps: { v: Step; l: string }[] = [{ v: "upload", l: "Upload" }, { v: "map", l: "Map columns" }, { v: "preview", l: "Preview & validate" }, { v: "done", l: "Import" }];
  const si = steps.findIndex((s) => s.v === step);
  const histCols: Column<UploadRecord>[] = [
    { key: "file", header: "File", sort: (u) => u.fileName, render: (u) => <span className="row" style={{ gap: 6, maxWidth: 300 }}><Icon name="file" size={15} /><span className="ellipsis" title={u.fileName}>{u.fileName}</span></span> },
    { key: "fmt", header: "Format", render: (u) => <span className="tag mono xs">{u.format}</span> },
    { key: "status", header: "Status", render: (u) => u.status === "imported" ? <Badge tone="low">Imported</Badge> : <span title={u.note}><Badge tone="crit">Rejected</Badge></span> },
    { key: "rows", header: "Rows", align: "right", render: (u) => <span className="mono">{u.rows}</span> },
    { key: "res", header: "Result", render: (u) => u.status === "imported" ? <span className="small">{u.created} new · {u.updated} updated{u.skipped ? ` · ${u.skipped} skipped` : ""}</span> : <span className="small muted ellipsis" style={{ maxWidth: 260, display: "inline-block" }} title={u.note}>{u.note}</span> },
    { key: "types", header: "New types", render: (u) => u.newTypes.length ? <span className="row" style={{ gap: 4 }}>{u.newTypes.slice(0, 3).map((t) => <span key={t} className="tag xs">{t}</span>)}</span> : <span className="faint">—</span> },
    { key: "lob", header: "Default LOB", render: (u) => u.lob },
    { key: "by", header: "By", render: (u) => shortName(u.by) },
    { key: "at", header: "When", sort: (u) => u.at, render: (u) => <span className="small">{ago(u.at)}</span> },
  ];
  const pcols: Column<PRow>[] = [
    { key: "st", header: "", render: (p) => p.errors.length ? <span className="badge tone-crit">Error</span> : p.existing ? <span className="badge tone-info">Update</span> : <span className="badge tone-low">New</span> },
    { key: "name", header: "Node", sort: (p) => p.name, render: (p) => <div style={{ maxWidth: 200 }}><div className="strong ellipsis" title={p.name}>{p.name || <span className="iv-issue">missing</span>}</div><div className="muted xs">line {p.line.join(", ")}</div></div> },
    { key: "type", header: "Node type", render: (p) => p.nodeType ? <span className="row" style={{ gap: 4 }}><TypeChip type={p.nodeType} plain />{p.rawType && p.rawType !== p.nodeType && <span className="faint xs">from "{p.rawType}"</span>}</span> : <span className="faint">—</span> },
    { key: "vendor", header: "Vendor", render: (p) => (p.vendor ? <VendorChip vendor={p.vendor} size={14} /> : <span className="faint">—</span>) },
    { key: "ips", header: "IPs", render: (p) => <span className="row" style={{ gap: 4, maxWidth: 300, overflow: "hidden" }}>{p.ifaces.slice(0, 3).map((i) => <span key={i.ip + i.plane} className="row" style={{ gap: 3 }} title={`${PLANE_LABEL[i.plane]} ${i.label}`}><PlaneTag plane={i.plane} /><span className="mono xs">{i.ip}</span></span>)}{p.ifaces.length > 3 && <span className="faint xs">+{p.ifaces.length - 3}</span>}</span> },
    { key: "diff", header: "Change", render: (p) => p.existing ? <span className="small ellipsis" style={{ maxWidth: 220, display: "inline-block" }} title={[...p.changes, `${p.addIfaces.length} new interfaces`].join("; ")}>{p.changes.length ? p.changes.join("; ") : "no field change"}{p.addIfaces.length ? ` · +${p.addIfaces.length} IP` : ""}</span> : <span className="small">{p.addIfaces.length} interface{p.addIfaces.length === 1 ? "" : "s"}</span> },
    { key: "issues", header: "Validation", render: (p) => (
      <div style={{ maxWidth: 380 }}>
        {p.errors.map((e, i) => <div key={i} className="xs iv-issue ellipsis" title={e}>{e}</div>)}
        {p.warnings.map((w, i) => <div key={i} className="xs iv-warnc ellipsis" title={w}>{w}</div>)}
        {!p.errors.length && !p.warnings.length && <span className="xs muted">OK</span>}
      </div>
    ) },
  ];

  return (
    <div className="page iv-page">
      <PageHeader title="Uploads" crumbs={[{ label: "Network inventory", to: "/inventory" }]} actions={<>{switcher}{step !== "upload" ? <button className="btn" onClick={reset}><Icon name="reset" size={16} />Start over</button> : null}</>} />
      <div className="iv-steps">{steps.map((s, i) => <span key={s.v} className={cx("iv-step", i === si && "on", i < si && "done")}><span className="n">{i < si ? <Icon name="check" size={11} /> : i + 1}</span>{s.l}</span>)}</div>

      {step === "upload" && (
        <div className="grid g2">
          <Card title="Upload an OEM inventory" sub="CSV, JSON or Excel (.xlsx, first sheet) is read in your browser.">
            <div className="col" style={{ gap: 12 }}>
              <div className={cx("iv-drop", over && "over")} onClick={() => fileRef.current?.click()} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); onFile(e.dataTransfer.files?.[0]); }}>
                <Icon name="upload" size={26} />
                <div className="strong" style={{ color: "var(--ink)" }}>Drop a file or click to choose</div>
                <div className="small">.csv, .json, .xlsx · wide (IP column per plane) or one row per interface</div>
                <input ref={fileRef} type="file" accept=".csv,.json,.txt,.xlsx,.xls" style={{ display: "none" }} onChange={(e) => onFile(e.target.files?.[0])} />
              </div>
              {rejected && <Callout tone="warn" icon="alert" title={`${rejected} was not read`}>This Excel file could not be read here (old .xls format, an empty first sheet, or a browser without unzip support). In Excel use File → Save As → CSV UTF-8 and upload the CSV. The attempt is in the upload history.</Callout>}
              <div className="grid g2">
                <Field label="Default line of business" hint="Used when the file has no LOB column"><Select value={defaultLob} onChange={setDefaultLob} options={lobs.map((l) => l.name)} /></Field>
                <Field label="State for new nodes"><Select value={newState} onChange={(v) => setNewState(v as LifecycleState)} options={STATES.slice(0, 4).map((s) => ({ value: s.value, label: s.label }))} /></Field>
              </div>
              <Field label="Or paste CSV"><textarea className="textarea mono" style={{ minHeight: 90, fontSize: 12 }} value={paste} onChange={(e) => setPaste(e.target.value)} placeholder="NE Name,NE Type,Vendor,OAM IP,…" /></Field>
              <div className="row wrap">
                <button className="btn primary" disabled={!paste.trim()} onClick={() => readText("pasted.csv", paste, "paste")}>Read pasted CSV</button>
                <span className="spacer" />
                {!isLiveMode() && <button className="btn sm" onClick={() => readText("OEM_delivery_sample.csv", sampleCsv(nodes), "csv")}><Icon name="file" size={14} />Load OEM sample</button>}
                {!isLiveMode() && <button className="btn sm" onClick={() => readText("per_interface_sample.csv", LONG_TEMPLATE, "csv")}><Icon name="file" size={14} />Per-interface sample</button>}
              </div>
            </div>
          </Card>
          <Card title="Template" sub="Copy the header row into your OEM sheet" actions={<Seg size="sm" value={tpl} onChange={setTpl} options={[{ value: "wide", label: "IP column per plane" }, { value: "long", label: "One row per interface" }]} />}>
            <div className="col" style={{ gap: 10 }}>
              <div className="codeblock" style={{ fontSize: 11.5, maxHeight: 190, overflow: "auto", whiteSpace: "pre" }}>{tpl === "wide" ? wideTemplate() : longTemplate()}</div>
              <div className="row"><button className="btn sm" onClick={async () => toast((await copyText(tpl === "wide" ? wideTemplate() : longTemplate())) ? "Template copied" : "The browser blocked clipboard access")}><Icon name="copy" size={14} />Copy template</button><span className="muted xs">Several IPs in one cell: separate with ; or space</span></div>
              <div className="small" style={{ color: "var(--ink-2)" }}>
                Recognised OEM export headers include <span className="mono">NE Name</span>, <span className="mono">NE Type</span>, <span className="mono">Vendor</span>, <span className="mono">Site ID</span>, <span className="mono">SW Version</span>, <span className="mono">OAM IP</span>, <span className="mono">Signalling IP</span>, <span className="mono">User Plane IP</span>, <span className="mono">ILO IP</span>, <span className="mono">VIP</span>. Types such as vMME, EPG, ENM or DEA are normalised to the telco catalog; anything else is flagged as a new node type.
              </div>
              <div className="muted xs">Nodes are matched to existing records by name, hostname or serial, never by IP. Existing interfaces are kept; new ones are added.</div>
            </div>
          </Card>
        </div>
      )}

      {step === "map" && loaded && (
        <Card title={`Map columns · ${loaded.fileName}`} sub={`${loaded.headers.length} columns · ${loaded.rows.length} rows · highlighted columns were recognised automatically`}
          actions={<><button className="btn sm" onClick={() => setMap(autoMap(loaded.headers))}>Auto-detect again</button><button className="btn sm primary" disabled={!mappedName || !mappedIp} onClick={() => setStep("preview")}>Preview<Icon name="arrowRight" size={14} /></button></>}>
          <div className="col" style={{ gap: 12 }}>
            {(!mappedName || !mappedIp) && <Callout tone="warn" icon="info">Map at least a node name (or hostname) column and one IP column.</Callout>}
            <div className="iv-map">
              {loaded.headers.map((h, i) => {
                const auto = autoMap(loaded.headers)[i] === map[i] && !!map[i];
                return (
                  <div key={i} className={cx("iv-map-item", auto && "auto")}>
                    <div className="h" title={h}>{h || `Column ${i + 1}`}</div>
                    <div className="s" title={loaded.rows.slice(0, 3).map((r) => r[i]).join(" · ")}>e.g. {loaded.rows.slice(0, 3).map((r) => r[i]).filter(Boolean).join(" · ") || "empty"}</div>
                    <select className="select sm" value={map[i] ?? ""} onChange={(e) => { const m = map.slice(); const v = e.target.value as Target; if (v) m.forEach((x, k) => { if (x === v && k !== i) m[k] = ""; }); m[i] = v; setMap(m); }}>
                      <option value="">Ignore</option>
                      {[...new Set(TARGETS.map((t) => t.group))].map((g) => <optgroup key={g} label={g}>{TARGETS.filter((t) => t.group === g).map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}</optgroup>)}
                    </select>
                  </div>
                );
              })}
            </div>
            <div className="muted small">{map.includes("ip") ? "Mode: one row per interface (rows with the same node name are combined)." : "Mode: one row per node with an IP column per plane."}</div>
          </div>
        </Card>
      )}

      {step === "preview" && loaded && (
        <>
          <div className="iv-kpis" style={{ gridTemplateColumns: "repeat(5, minmax(0,1fr))" }}>
            <div className="card kpi"><div><div className="val num">{valid.filter((p) => !p.existing).length}</div><div className="lbl">New nodes</div></div></div>
            <div className="card kpi"><div><div className="val num">{valid.filter((p) => p.existing).length}</div><div className="lbl">Updates to existing nodes</div></div></div>
            <div className="card kpi"><div><div className="val num">{valid.reduce((s, p) => s + p.addIfaces.length, 0)}</div><div className="lbl">Interfaces to add</div></div></div>
            <div className="card kpi"><div><div className={cx("val num", errors.length > 0 && "iv-issue")}>{errors.length}</div><div className="lbl">Rows with errors (skipped)</div></div></div>
            <div className="card kpi"><div><div className={cx("val num", newTypes.length > 0 && "iv-warnc")}>{newTypes.length}</div><div className="lbl">New node types</div></div></div>
          </div>
          {newTypes.length > 0 && <Callout tone="warn" icon="info" title="New node types to classify">{newTypes.join(", ")} are not in the telco catalog or the node type registry. They import with the LOB default criticality until someone classifies them. <Link className="link" to="/configure/node-types">Open node types</Link></Callout>}
          <div className="iv-toolbar">
            <label className="row small" style={{ gap: 6, cursor: "pointer" }}><input type="checkbox" className="checkbox" checked={onlyIssues} onChange={(e) => setOnlyIssues(e.target.checked)} />Only rows with issues</label>
            <span className="spacer" />
            <button className="btn" onClick={() => setStep("map")}><Icon name="arrowLeft" size={15} />Mapping</button>
            <button className="btn primary" disabled={!valid.length} onClick={doImport}>Import {valid.length} node{valid.length === 1 ? "" : "s"}</button>
          </div>
          <DataTable rows={onlyIssues ? preview.filter((p) => p.errors.length || p.warnings.length) : preview} columns={pcols} rowKey={(p) => p.key} pageSize={20}
            empty={<EmptyState icon="checkCircle" title="No issues" body="Every row passed validation." />} />
        </>
      )}

      {step === "done" && result && (
        <Card title="Import complete" sub={`${loaded?.fileName} · ${result.ifaces} interfaces written`} actions={<button className="btn sm primary" onClick={reset}>Upload another</button>}>
          <div className="col" style={{ gap: 14 }}>
            <div className="row wrap" style={{ gap: 8 }}><Badge tone="low">{result.created.length} created</Badge><Badge tone="info">{result.updated.length} updated</Badge>{result.skipped.length > 0 && <Badge tone="crit">{result.skipped.length} skipped</Badge>}{result.newTypes.length > 0 && <Badge tone="high">{result.newTypes.length} new node types</Badge>}</div>
            {result.created.length > 0 && <div><div className="section-label" style={{ marginBottom: 6 }}>Created ({stateOf_(newState)})</div><div className="row wrap" style={{ gap: 6 }}>{result.created.map((n) => <Link key={n.id} to={`/inventory/nodes/${n.id}`} className="tag">{n.name} · {n.nodeType}</Link>)}</div></div>}
            {result.updated.length > 0 && <div><div className="section-label" style={{ marginBottom: 6 }}>Updated</div>{result.updated.map((u) => <div key={u.node.id} className="list-row" style={{ cursor: "default" }}><Link to={`/inventory/nodes/${u.node.id}`} className="strong">{u.node.name}</Link><span className="muted small grow ellipsis">{[...u.changes, u.ifaces ? `+${u.ifaces} interface${u.ifaces === 1 ? "" : "s"}` : ""].filter(Boolean).join(" · ") || "no change"}</span></div>)}</div>}
            {result.skipped.length > 0 && <div><div className="section-label" style={{ marginBottom: 6 }}>Skipped</div>{result.skipped.map((p) => <div key={p.key} className="small"><b>{p.name || `line ${p.line[0]}`}</b>: <span className="iv-issue">{p.errors.join("; ")}</span></div>)}</div>}
            {result.newTypes.length > 0 && <Callout tone="warn" icon="info">Classify {result.newTypes.join(", ")} in <Link className="link" to="/configure/node-types">Node types</Link> so they get the right criticality.</Callout>}
            <div className="row"><Link className="btn" to="/inventory/ip-plan">Review the IP plan</Link><Link className="btn" to="/inventory/lifecycle">Open lifecycle</Link></div>
          </div>
        </Card>
      )}

      <Card title="Upload history" sub="Every upload attempt, kept for audit">
        <div style={{ margin: "0 -20px -18px" }}>
          <DataTable rows={uploads} columns={histCols} rowKey={(u) => u.id} initialSort={{ key: "at", dir: "desc" }} pageSize={10} empty={<EmptyState icon="upload" title="No uploads yet" />} />
        </div>
      </Card>
      <div className="muted xs">Supported node types: {NF_CATALOG.length} in the telco catalog. See <Link className="link" to="/inventory/knowledge">Telco knowledge</Link>.</div>
    </div>
  );
}
const stateOf_ = (s: LifecycleState) => STATES.find((x) => x.value === s)?.label ?? s;
