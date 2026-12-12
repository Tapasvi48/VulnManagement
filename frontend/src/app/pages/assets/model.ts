/**
 * Entity model shared by the asset explorer, smart classes and the query console.
 * Assets and vulnerabilities are flattened into plain records with computed fields
 * (vulnerability counts, live risk) so one evaluator can filter all of them.
 */
import { useMemo } from "react";
import { assetsSlice, ousSlice, riskSlice, scoreAll, vulnsSlice, lobsSlice, riskPct, SEV_ORDER, type Asset, type ScoredVuln, type Severity } from "../../data/core";

export type EntityClass = "UnifiedDevice" | "UnifiedIdentity" | "UnifiedVulnerability";
export type Rec = Record<string, unknown> & { id: string; _class: EntityClass; displayName: string };

export interface PropDef {
  key: string;
  label: string;
  type: "string" | "number" | "boolean" | "enum" | "date" | "list";
  classes: EntityClass[];
  /** For string enums that read as booleans ("Managed"/"Unmanaged"): the truthy value. */
  truthy?: string;
  /** Labels for boolean values in chips and cells. */
  boolLabels?: [string, string];
}

const D: EntityClass[] = ["UnifiedDevice"];
const I: EntityClass[] = ["UnifiedIdentity"];
const DI: EntityClass[] = ["UnifiedDevice", "UnifiedIdentity"];
const V: EntityClass[] = ["UnifiedVulnerability"];
const ALL: EntityClass[] = ["UnifiedDevice", "UnifiedIdentity", "UnifiedVulnerability"];

export const PROPS: PropDef[] = [
  { key: "displayName", label: "displayName", type: "string", classes: ALL },
  { key: "_class", label: "_class", type: "enum", classes: ALL },
  { key: "_type", label: "_type", type: "enum", classes: ALL },
  { key: "kind", label: "kind", type: "enum", classes: DI },
  { key: "protected", label: "protected", type: "enum", classes: DI, truthy: "Protected" },
  { key: "encrypted", label: "encrypted", type: "enum", classes: DI, truthy: "Encrypted" },
  { key: "managed", label: "managed", type: "enum", classes: DI, truthy: "Managed" },
  { key: "deviceId", label: "deviceId", type: "string", classes: D },
  { key: "hostname", label: "hostname", type: "string", classes: D },
  { key: "public", label: "public", type: "boolean", classes: DI, boolLabels: ["Public", "Not Public"] },
  { key: "macAddress", label: "macAddress", type: "string", classes: D },
  { key: "ip", label: "ipAddress", type: "string", classes: D },
  { key: "os", label: "os", type: "enum", classes: D },
  { key: "osVersion", label: "osVersion", type: "enum", classes: D },
  { key: "email", label: "email", type: "string", classes: I },
  { key: "mfa", label: "mfa", type: "boolean", classes: I, boolLabels: ["Enabled", "Disabled"] },
  { key: "privileged", label: "privileged", type: "boolean", classes: I },
  { key: "nhi", label: "nhi", type: "boolean", classes: I, boolLabels: ["Non-human", "Human"] },
  { key: "nhiType", label: "nhiType", type: "enum", classes: I },
  { key: "aiPlatform", label: "aiPlatform", type: "enum", classes: I },
  { key: "lob", label: "lob", type: "enum", classes: ALL },
  { key: "owner", label: "owner", type: "enum", classes: DI },
  { key: "ouName", label: "ownerOrgUnit", type: "enum", classes: DI },
  { key: "criticality", label: "criticality", type: "number", classes: DI },
  { key: "environment", label: "environment", type: "enum", classes: DI },
  { key: "region", label: "region", type: "enum", classes: DI },
  { key: "nodeType", label: "nodeType", type: "enum", classes: D },
  { key: "oem", label: "oem", type: "enum", classes: D },
  { key: "edrInstalled", label: "edrInstalled", type: "boolean", classes: D, boolLabels: ["Installed", "Not installed"] },
  { key: "edrProduct", label: "edrProduct", type: "enum", classes: D },
  { key: "hostType", label: "hostType", type: "enum", classes: D },
  { key: "hypervisorName", label: "hypervisor", type: "string", classes: D },
  { key: "identityKey", label: "identityKey", type: "string", classes: D },
  { key: "sharedIpCount", label: "sharedIpCount", type: "number", classes: D },
  { key: "sources", label: "sourceIntegration", type: "list", classes: ALL },
  { key: "tags", label: "tags", type: "list", classes: ALL },
  { key: "vulnCount", label: "vulnCount", type: "number", classes: D },
  { key: "openVulnCount", label: "openVulnCount", type: "number", classes: D },
  { key: "criticalVulnCount", label: "criticalVulnCount", type: "number", classes: D },
  { key: "kevCount", label: "kevCount", type: "number", classes: D },
  { key: "highVulnCount", label: "highVulnCount", type: "number", classes: D },
  { key: "topVuln", label: "riskiestVuln", type: "string", classes: D },
  { key: "maxRisk", label: "maxRisk", type: "number", classes: D },
  { key: "lastSeen", label: "lastSeen", type: "date", classes: ALL },
  // vulnerabilities
  { key: "cve", label: "cve", type: "string", classes: V },
  { key: "title", label: "title", type: "string", classes: V },
  { key: "severity", label: "severity", type: "enum", classes: V },
  { key: "cvss", label: "cvss", type: "number", classes: V },
  { key: "epss", label: "epss", type: "number", classes: V },
  { key: "risk", label: "risk", type: "number", classes: V },
  { key: "prioritized", label: "prioritized", type: "boolean", classes: V },
  { key: "kev", label: "kev", type: "boolean", classes: V },
  { key: "status", label: "status", type: "enum", classes: V },
  { key: "exploitMaturity", label: "exploitMaturity", type: "enum", classes: V },
  { key: "vendor", label: "vendor", type: "enum", classes: V },
  { key: "product", label: "product", type: "enum", classes: V },
  { key: "cwe", label: "cwe", type: "enum", classes: V },
  { key: "assetCount", label: "assetCount", type: "number", classes: V },
  { key: "findingsCount", label: "findingsCount", type: "number", classes: V },
  { key: "solutionStatus", label: "solutionStatus", type: "enum", classes: V },
  { key: "firstSeen", label: "firstSeen", type: "date", classes: V },
];
export const PROP_BY_KEY = new Map(PROPS.map((p) => [p.key, p]));

/** Lower-cased aliases accepted by the query language and rule builder. */
const ALIASES: Record<string, string> = {
  name: "displayName", displayname: "displayName", class: "_class", type: "_type", ipaddress: "ip", ip: "ip", mac: "macAddress", macaddress: "macAddress",
  host: "hostname", lineofbusiness: "lob", businessunit: "lob", source: "sources", sourceintegration: "sources", integration: "sources", tag: "tags",
  orgunit: "ouName", owner_org_unit: "ouName", ownerorgunit: "ouName", internetfacing: "public", exposed: "public", ai: "aiPlatform", platform: "aiPlatform",
  vulns: "vulnCount", openvulns: "openVulnCount", criticalvulns: "criticalVulnCount", kevs: "kevCount", env: "environment", score: "risk", assets: "assetCount",
  edr: "edrInstalled", hasedr: "edrInstalled", edrinstalled: "edrInstalled", edrproduct: "edrProduct", hosttype: "hostType", hypervisor: "hypervisorName", kvmhost: "hypervisorName",
  identitykey: "identityKey", sharedip: "sharedIpCount", sharedips: "sharedIpCount", highvulns: "highVulnCount", riskiestvuln: "topVuln", topvuln: "topVuln", nodetype: "nodeType", vendor: "vendor",
};
export function resolveProp(name: string): string | undefined {
  const n = name.trim();
  if (PROP_BY_KEY.has(n)) return n;
  const low = n.toLowerCase();
  const direct = PROPS.find((p) => p.key.toLowerCase() === low || p.label.toLowerCase() === low);
  if (direct) return direct.key;
  return ALIASES[low.replace(/[\s_-]/g, "")] ?? ALIASES[low];
}

export const CLASS_ICON: Record<string, string> = { UnifiedDevice: "server", UnifiedIdentity: "user", UnifiedVulnerability: "bug", LineOfBusiness: "building", SbomComponent: "package" };
export const CLASS_COLOR: Record<string, string> = { UnifiedDevice: "#4f46e5", UnifiedIdentity: "#0f766e", UnifiedVulnerability: "#dc2626", LineOfBusiness: "#ea580c", SbomComponent: "#a16207" };

export function assetRecord(a: Asset, vulns: ScoredVuln[], ouNames: Map<string, string>, ctx?: { names: Map<string, string>; ipCount: Map<string, number> }): Rec {
  let open = 0, crit = 0, high = 0, kev = 0, maxRisk = 0;
  let top: ScoredVuln | undefined;
  for (const v of vulns) {
    if (v.status !== "resolved") {
      open++; if (v.severity === "Critical") crit++; if (v.severity === "High") high++; if (v.kev) kev++;
      if (!top || v.score.risk > top.score.risk) top = v;
      if (v.score.risk > maxRisk) maxRisk = v.score.risk;
    }
  }
  const dev = a.class === "UnifiedDevice";
  return {
    id: a.id, _class: a.class, _type: a.type, displayName: a.displayName, kind: a.kind,
    protected: a.protected, encrypted: a.encrypted, managed: a.managed, deviceId: a.deviceId, hostname: a.hostname, public: a.public,
    macAddress: a.mac, ip: a.ip, os: a.os, osVersion: a.osVersion, email: a.email, mfa: a.mfa, privileged: a.privileged, nhi: a.nhi, nhiType: a.nhiType, aiPlatform: a.aiPlatform,
    lob: a.lob, owner: a.owner, ou: a.ou, ouName: ouNames.get(a.ou) ?? a.ou, criticality: a.criticality, environment: a.environment, region: a.region, nodeType: a.nodeType, oem: a.oem,
    edrInstalled: dev ? !!a.edrInstalled : undefined, edrProduct: dev ? a.edrProduct : undefined, hostType: a.hostType, hypervisorId: a.hypervisorId,
    hypervisorName: a.hypervisorId ? ctx?.names.get(a.hypervisorId) ?? a.hypervisorId : undefined, identityKey: a.identityKey,
    sharedIpCount: dev ? (a.ip ? Math.max(0, (ctx?.ipCount.get(a.ip) ?? 1) - 1) : 0) : undefined,
    sources: a.sources as string[], tags: a.tags,
    vulnCount: dev ? vulns.length : undefined, openVulnCount: dev ? open : undefined, criticalVulnCount: dev ? crit : undefined, highVulnCount: dev ? high : undefined, kevCount: dev ? kev : undefined,
    topVuln: top?.cve, topVulnId: top?.id, topVulnSeverity: top?.severity, maxRisk: dev ? riskPct(maxRisk) : undefined, lastSeen: a.lastSeen,
  };
}
export function vulnRecord(v: ScoredVuln): Rec {
  return {
    id: v.id, _class: "UnifiedVulnerability", _type: "unified_entity", displayName: v.cve, cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss, epss: v.epss,
    risk: riskPct(v.score.risk), prioritized: v.score.prioritized, kev: v.kev, status: v.status, exploitMaturity: v.exploitMaturity, vendor: v.vendor, product: v.product, cwe: v.cwe,
    assetCount: v.assetIds.length, findingsCount: v.findingsCount, solutionStatus: v.solutionStatus, lob: v.lob, sources: v.sources, tags: v.tags, firstSeen: v.firstSeen, lastSeen: v.lastSeen,
  };
}

export interface Graphable {
  records: Rec[];
  byId: Map<string, Rec>;
  vulnsByAsset: Map<string, ScoredVuln[]>;
  scored: ScoredVuln[];
  assets: Asset[];
}
let cache: { a: unknown; s: unknown; ou: unknown; out: Graphable } | undefined;
export function buildEntities(assets: Asset[], scored: ScoredVuln[], ouNames: Map<string, string>, ousRef: unknown): Graphable {
  if (cache && cache.a === assets && cache.s === scored && cache.ou === ousRef) return cache.out;
  const vulnsByAsset = new Map<string, ScoredVuln[]>();
  for (const v of scored) for (const id of v.assetIds) { const l = vulnsByAsset.get(id); if (l) l.push(v); else vulnsByAsset.set(id, [v]); }
  const names = new Map(assets.map((a) => [a.id, a.displayName]));
  const ipCount = new Map<string, number>();
  for (const a of assets) if (a.class === "UnifiedDevice" && a.ip) ipCount.set(a.ip, (ipCount.get(a.ip) ?? 0) + 1);
  const records: Rec[] = [...assets.map((a) => assetRecord(a, vulnsByAsset.get(a.id) ?? [], ouNames, { names, ipCount })), ...scored.map(vulnRecord)];
  const out = { records, byId: new Map(records.map((r) => [r.id, r])), vulnsByAsset, scored, assets };
  cache = { a: assets, s: scored, ou: ousRef, out };
  return out;
}

/** Hook: every asset and vulnerability as a flat record, recomputed when data or risk config changes. */
export function useEntities(): Graphable {
  const assets = assetsSlice.use();
  const vulns = vulnsSlice.use();
  const cfg = riskSlice.use();
  const ous = ousSlice.use();
  const scored = scoreAll(vulns, assets, cfg);
  const ouNames = useMemo(() => new Map(ous.map((o) => [o.id, o.name])), [ous]);
  return buildEntities(assets, scored, ouNames, ous);
}

/* ------------------------------------------------------------------ values */
export function fmtValue(key: string, v: unknown): string {
  if (v === undefined || v === null || v === "") return "";
  const p = PROP_BY_KEY.get(key);
  if (typeof v === "boolean") return p?.boolLabels ? (v ? p.boolLabels[0] : p.boolLabels[1]) : v ? "Yes" : "No";
  if (Array.isArray(v)) return v.join(", ");
  return String(v);
}
/** Values a chip filter compares against (one per array element). */
export function chipValues(key: string, r: Rec): string[] {
  const v = r[key];
  if (v === undefined || v === null || v === "") return ["(none)"];
  if (Array.isArray(v)) return v.length ? v.map(String) : ["(none)"];
  return [fmtValue(key, v)];
}

/* ------------------------------------------------------------------ comparison */
export type Op = "=" | "!=" | ">" | ">=" | "<" | "<=" | "~=" | "exists" | "missing";
export type Val = string | number | boolean | null;

const sevRank = (s: unknown) => { const t = String(s).toLowerCase(); return SEV_ORDER[(t.charAt(0).toUpperCase() + t.slice(1)) as Severity] ?? 0; };

function coerce(key: string, field: unknown, value: Val): [unknown, Val] {
  const p = PROP_BY_KEY.get(key);
  if (key === "severity" && value !== null) return [sevRank(field), sevRank(value)];
  if (typeof value === "boolean" && typeof field === "string" && p?.truthy) return [field === p.truthy, value];
  if (typeof value === "string" && typeof field === "boolean") {
    const lv = value.toLowerCase();
    if (lv === "true" || lv === "yes" || (p?.boolLabels && lv === p.boolLabels[0].toLowerCase())) return [field, true];
    if (lv === "false" || lv === "no" || (p?.boolLabels && lv === p.boolLabels[1].toLowerCase())) return [field, false];
  }
  if (typeof value === "string" && typeof field === "number" && value.trim() !== "" && !isNaN(Number(value))) return [field, Number(value)];
  if (typeof value === "number" && typeof field === "string" && !isNaN(Number(field)) && field !== "") return [Number(field), value];
  if (p?.type === "date" && typeof field === "string" && typeof value === "number") {
    // numeric date comparisons mean "days ago"
    return [(Date.now() - new Date(field).getTime()) / 86_400_000, value];
  }
  return [field, value];
}

function cmpOne(key: string, field: unknown, op: Op, value: Val): boolean {
  if (op === "exists") return !(field === undefined || field === null || field === "" || (Array.isArray(field) && field.length === 0));
  if (op === "missing") return field === undefined || field === null || field === "" || (Array.isArray(field) && field.length === 0);
  if (value === null) {
    const empty = field === undefined || field === null || field === "";
    return op === "=" ? empty : op === "!=" ? !empty : false;
  }
  if (field === undefined || field === null) return op === "!=";
  const [f, v] = coerce(key, field, value);
  if (op === "~=") return String(f).toLowerCase().includes(String(v).toLowerCase());
  if (typeof f === "string" && typeof v === "string") {
    const a = f.toLowerCase(), b = v.toLowerCase();
    if (op === "=") return a === b;
    if (op === "!=") return a !== b;
    return op === ">" ? a > b : op === ">=" ? a >= b : op === "<" ? a < b : a <= b;
  }
  if (op === "=") return f === v;
  if (op === "!=") return f !== v;
  const x = Number(f), y = Number(v);
  if (isNaN(x) || isNaN(y)) return false;
  return op === ">" ? x > y : op === ">=" ? x >= y : op === "<" ? x < y : x <= y;
}

/** Risk is shown and queried out of 100. A fraction such as 0.8 (the old 0-1 scale) still works: it reads as 80. */
const RISK_KEYS = new Set(["risk", "maxRisk"]);
export function compare(r: Rec, key: string, op: Op, value: Val): boolean {
  if (RISK_KEYS.has(key) && typeof value === "number" && value > 0 && value < 1) value = Math.round(value * 100);
  if (RISK_KEYS.has(key) && typeof value === "string" && /^0?\.\d+$/.test(value.trim())) value = Math.round(Number(value) * 100);
  const field = r[key];
  if (Array.isArray(field) && op !== "exists" && op !== "missing") {
    if (op === "!=") return !field.some((f) => cmpOne(key, f, "=", value));
    return field.some((f) => cmpOne(key, f, op, value));
  }
  return cmpOne(key, field, op, value);
}

/** Parse a rule-builder text value into a typed value. */
export function parseVal(s: string): Val {
  const t = s.trim();
  if (t === "") return "";
  if (/^null$/i.test(t)) return null;
  if (/^true$/i.test(t)) return true;
  if (/^false$/i.test(t)) return false;
  if (/^-?\d+(\.\d+)?$/.test(t)) return Number(t);
  return t.replace(/^['"]|['"]$/g, "");
}

/* ------------------------------------------------------------------ relationships */
export interface GNode { id: string; label: string; cls: string; ref?: string }
export interface GEdge { a: string; b: string; label: string }

/** Relationship graph for a set of records: assets ↔ vulnerabilities ↔ owners, LOBs and KVM hosts. Capped. Never links assets by IP. */
export function relationshipGraph(seed: Rec[], g: Graphable, cap = 60): { nodes: GNode[]; edges: GEdge[] } {
  const nodes = new Map<string, GNode>();
  const edges: GEdge[] = [];
  const lobs = lobsSlice.get();
  const identityByEmail = new Map<string, Rec>();
  for (const r of g.records) if (r._class === "UnifiedIdentity" && r.email && !r.nhi) identityByEmail.set(String(r.email), r);
  const add = (n: GNode) => { if (!nodes.has(n.id)) { if (nodes.size >= cap) return false; nodes.set(n.id, n); } return true; };
  const addEdge = (a: string, b: string, label: string) => { if (nodes.has(a) && nodes.has(b) && !edges.some((e) => e.a === a && e.b === b)) edges.push({ a, b, label }); };
  const primary = seed.slice(0, Math.max(6, Math.floor(cap * 0.4)));
  for (const r of primary) add({ id: r.id, label: r.displayName, cls: r._class, ref: r.id });
  for (const r of primary) {
    if (r._class === "UnifiedDevice") {
      const vs = (g.vulnsByAsset.get(r.id) ?? []).filter((v) => v.status !== "resolved").sort((x, y) => y.score.risk - x.score.risk).slice(0, 3);
      for (const v of vs) if (add({ id: v.id, label: v.cve, cls: "UnifiedVulnerability", ref: v.id })) addEdge(r.id, v.id, "HAS");
    } else if (r._class === "UnifiedVulnerability") {
      const v = g.scored.find((x) => x.id === r.id);
      for (const aid of (v?.assetIds ?? []).slice(0, 4)) { const a = g.byId.get(aid); if (a && add({ id: a.id, label: a.displayName, cls: a._class, ref: a.id })) addEdge(a.id, r.id, "HAS"); }
    }
  }
  for (const n of [...nodes.values()]) {
    const r = g.byId.get(n.id);
    if (!r || r._class === "UnifiedVulnerability") continue;
    if (r._class === "UnifiedDevice" && r.hypervisorId) {
      const h = g.byId.get(String(r.hypervisorId));
      if (h && add({ id: h.id, label: h.displayName, cls: h._class, ref: h.id })) addEdge(r.id, h.id, "RUNS_ON");
    }
    if (r._class === "UnifiedDevice" && r.hostType === "KVM host" && primary.some((p) => p.id === r.id)) {
      const vms = g.records.filter((x) => x.hypervisorId === r.id).slice(0, 4);
      for (const vm of vms) if (add({ id: vm.id, label: vm.displayName, cls: vm._class, ref: vm.id })) addEdge(vm.id, r.id, "RUNS_ON");
    }
    if (r._class === "UnifiedDevice" && r.owner) {
      const idn = identityByEmail.get(String(r.owner));
      if (idn && add({ id: idn.id, label: idn.displayName, cls: "UnifiedIdentity", ref: idn.id })) addEdge(idn.id, r.id, "OWNS");
    }
    const lob = lobs.find((l) => l.name === r.lob);
    if (lob && add({ id: lob.id, label: lob.name, cls: "LineOfBusiness", ref: lob.id })) addEdge(lob.id, r.id, "CONTAINS");
  }
  return { nodes: [...nodes.values()], edges };
}

/* ------------------------------------------------------------------ shared IPs (never merged) */
export interface SharedIpReason { label: string; detail: string; kind: "lob" | "kvm" | "device" }
/** Why asset `b` reports the same IP as asset `a` but stays a separate entity. */
export function sharedIpReason(a: Rec, b: Rec, nameOf: (id: string) => string): SharedIpReason {
  if (a.lob !== b.lob) return { kind: "lob", label: "IP reused in another line of business", detail: `${b.lob} uses the same private range as ${a.lob}` };
  if (a.hypervisorId && a.hypervisorId === b.id) return { kind: "kvm", label: "VM sharing its KVM host's IP", detail: `${a.displayName} runs on KVM host ${b.displayName} and answers on its management IP` };
  if (b.hypervisorId && b.hypervisorId === a.id) return { kind: "kvm", label: "VM sharing its KVM host's IP", detail: `${b.displayName} is a VM on this KVM host and answers on its management IP` };
  if (a.hypervisorId && a.hypervisorId === b.hypervisorId) return { kind: "kvm", label: "VMs on the same KVM host", detail: `Both run on ${nameOf(String(a.hypervisorId))} and use its management IP` };
  return { kind: "device", label: "Different device identity", detail: "Same IP, but a different device ID, so the platform keeps two entities" };
}

export interface SharedIpGroup { ip: string; members: Rec[]; lobs: string[]; reasons: SharedIpReason["kind"][] }
/** IPs reported by more than one device, grouped by IP. Used to explain why those assets are not merged. */
export function sharedIpGroups(g: Graphable): SharedIpGroup[] {
  const byIp = new Map<string, Rec[]>();
  for (const r of g.records) if (r._class === "UnifiedDevice" && r.ip) { const k = String(r.ip); const l = byIp.get(k); if (l) l.push(r); else byIp.set(k, [r]); }
  const nameOf = (id: string) => g.byId.get(id)?.displayName ?? id;
  const out: SharedIpGroup[] = [];
  for (const [ip, members] of byIp) {
    if (members.length < 2) continue;
    const reasons = new Set<SharedIpReason["kind"]>();
    for (let i = 1; i < members.length; i++) for (let j = 0; j < i; j++) reasons.add(sharedIpReason(members[j], members[i], nameOf).kind);
    // KVM hosts first, then their VMs, then the rest
    members.sort((x, y) => (x.hostType === "KVM host" ? 0 : 1) - (y.hostType === "KVM host" ? 0 : 1) || String(x.lob).localeCompare(String(y.lob)) || x.displayName.localeCompare(y.displayName));
    out.push({ ip, members, lobs: [...new Set(members.map((m) => String(m.lob)))], reasons: [...reasons] });
  }
  return out.sort((a, b) => b.members.length - a.members.length || a.ip.localeCompare(b.ip, undefined, { numeric: true }));
}
