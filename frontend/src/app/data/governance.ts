/**
 * OWNER: settings area. Governance data: contacts, contact types, email templates, SOP rules,
 * unified (dedup) rules, template fields, node criticality rules, SLA policy, notification channels.
 * The settings area extends the seeds; the types and slice names below are the contract.
 */
import { createSlice, isLiveMode } from "./store";
import type { Asset, Severity, Vulnerability } from "./core";

export interface ContactType { id: string; name: string; description: string; color: string }
export interface Contact {
  id: string; name: string; email: string; phone?: string; organization: string;
  typeId: string;            // ContactType id
  lobs: string[];            // LOB names this contact covers
  role: string;              // e.g. "Escalation manager"
  isPrimary: boolean;
}
export interface SlaPolicy { critical: number; high: number; medium: number; low: number; reminderDays: number; escalateAfterDays: number }

export const contactTypesSlice = createSlice<ContactType[]>("contactTypes", () => [
  { id: "ct-oem", name: "OEM vendor", description: "Equipment manufacturer support or PSIRT", color: "#6d5ce7" },
  { id: "ct-msp", name: "Managed service provider", description: "Outsourced operations partner", color: "#ea580c" },
  { id: "ct-owner", name: "Asset owner", description: "Internal owner accountable for the asset", color: "#0f766e" },
  { id: "ct-esc", name: "Escalation", description: "Contacted when an SLA is breached", color: "#dc2626" },
], { live: "seed" });
export const contactsSlice = createSlice<Contact[]>("contacts", () => [
  { id: "co-1", name: "Ericsson PSIRT", email: "psirt@ericsson.example", organization: "Ericsson", typeId: "ct-oem", lobs: ["Core Network", "Radio Access"], role: "Vendor security response", isPrimary: true },
  { id: "co-2", name: "Nokia Care", email: "care@nokia.example", organization: "Nokia", typeId: "ct-oem", lobs: ["Radio Access"], role: "Support desk", isPrimary: true },
  { id: "co-3", name: "Accenture SOC", email: "soc@accenture.example", organization: "Accenture", typeId: "ct-msp", lobs: ["Enterprise IT", "Billing & BSS"], role: "Operations", isPrimary: true },
  { id: "co-4", name: "Priya Nair", email: "priya.nair@telecomsec.io", organization: "TelecomSec", typeId: "ct-owner", lobs: ["Core Network"], role: "Head of packet core", isPrimary: true },
  { id: "co-5", name: "Raj Torres", email: "raj.torres@telecomsec.io", organization: "TelecomSec", typeId: "ct-owner", lobs: ["Capital Markets"], role: "Trading technology lead", isPrimary: true },
  { id: "co-6", name: "Lena Hoffmann", email: "lena.hoffmann@telecomsec.io", organization: "TelecomSec", typeId: "ct-esc", lobs: ["Billing & BSS"], role: "Escalation manager", isPrimary: false },
], { live: () => [] });
export const slaSlice = createSlice<SlaPolicy>("sla", () => ({ critical: 15, high: 30, medium: 60, low: 120, reminderDays: 3, escalateAfterDays: 7 }), { live: "seed" });

/* ======================================================================================
 * Extended governance model (settings area). Everything below is additive: the contract
 * exports above keep their names and shapes.
 * ====================================================================================== */

const iso = (daysBack: number) => new Date(Date.now() - daysBack * 86_400_000).toISOString();

/* ---------------------------------------------------------------- SOP rules */
export type SopField = "nodeType" | "oem" | "cvss" | "epss" | "kev" | "lob" | "title" | "exposed";
export type SopOp = "is" | "is_not" | "gte" | "lte" | "contains";
export interface SopCondition { field: SopField; op: SopOp; value: string }
export type SopActionType = "set_priority" | "add_score" | "set_sla";
export interface SopAction { type: SopActionType; priority?: Severity; score?: number; slaDays?: number }
export interface SopRule {
  id: string; name: string; order: number; enabled: boolean;
  match: "all" | "any"; conditions: SopCondition[]; action: SopAction;
  rationale: string; updatedAt: string; updatedBy: string;
}
export const SOP_FIELDS: { value: SopField; label: string; kind: "text" | "number" | "bool" }[] = [
  { value: "nodeType", label: "Node type", kind: "text" },
  { value: "oem", label: "OEM", kind: "text" },
  { value: "lob", label: "Line of business", kind: "text" },
  { value: "cvss", label: "CVSS score", kind: "number" },
  { value: "epss", label: "EPSS probability", kind: "number" },
  { value: "kev", label: "KEV listed", kind: "bool" },
  { value: "exposed", label: "Internet exposed", kind: "bool" },
  { value: "title", label: "Title", kind: "text" },
];
export const SOP_OPS: Record<"text" | "number" | "bool", { value: SopOp; label: string }[]> = {
  text: [{ value: "is", label: "is" }, { value: "is_not", label: "is not" }, { value: "contains", label: "contains" }],
  number: [{ value: "gte", label: "≥" }, { value: "lte", label: "≤" }],
  bool: [{ value: "is", label: "is" }],
};
export const sopRulesSlice = createSlice<SopRule[]>("sopRules", () => [
  { id: "sop-1", name: "Signalling core on KEV is always critical", order: 1, enabled: true, match: "all",
    conditions: [{ field: "lob", op: "is", value: "Core Network" }, { field: "kev", op: "is", value: "true" }],
    action: { type: "set_priority", priority: "Critical" }, rationale: "Outage of HSS/MME takes subscribers offline; regulator reporting applies.", updatedAt: iso(12), updatedBy: "priya.nair@telecomsec.io" },
  { id: "sop-2", name: "HSS nodes get a risk bump", order: 2, enabled: true, match: "all",
    conditions: [{ field: "nodeType", op: "is", value: "HSS" }, { field: "cvss", op: "gte", value: "7" }],
    action: { type: "add_score", score: 0.1 }, rationale: "Subscriber database; credentials and keys at rest.", updatedAt: iso(20), updatedBy: "tapasvi@telecomsec.io" },
  { id: "sop-3", name: "Ericsson PSIRT advisories — 10-day SLA", order: 3, enabled: true, match: "all",
    conditions: [{ field: "oem", op: "is", value: "Ericsson" }, { field: "cvss", op: "gte", value: "9" }],
    action: { type: "set_sla", slaDays: 10 }, rationale: "Contracted vendor turnaround for critical advisories.", updatedAt: iso(33), updatedBy: "dan.okafor@telecomsec.io" },
  { id: "sop-4", name: "Telecom protocol exposures are high", order: 4, enabled: true, match: "any",
    conditions: [{ field: "title", op: "contains", value: "Diameter" }, { field: "title", op: "contains", value: "GTP" }, { field: "title", op: "contains", value: "SS7" }],
    action: { type: "set_priority", priority: "High" }, rationale: "Interconnect abuse is actively exploited against operators.", updatedAt: iso(45), updatedBy: "priya.nair@telecomsec.io" },
  { id: "sop-5", name: "Low EPSS on lab assets", order: 5, enabled: false, match: "all",
    conditions: [{ field: "epss", op: "lte", value: "0.01" }, { field: "exposed", op: "is", value: "false" }],
    action: { type: "set_priority", priority: "Low" }, rationale: "Draft: demote unlikely-to-be-exploited internal issues.", updatedAt: iso(3), updatedBy: "sam.chen@telecomsec.io" },
], { live: () => [] }); // live mode: the backend's SOP rules (Settings → SOP rules)

/** Does a SOP rule match this vulnerability (looking at its affected assets)? */
export function sopMatches(rule: SopRule, v: Vulnerability, assetsById: Map<string, Asset>): boolean {
  if (!rule.conditions.length) return false;
  const assets = v.assetIds.map((id) => assetsById.get(id)).filter(Boolean) as Asset[];
  const test = (c: SopCondition): boolean => {
    const val = c.value.trim().toLowerCase();
    const textTest = (subject: string[]) => {
      const s = subject.map((x) => x.toLowerCase());
      if (c.op === "is") return s.includes(val);
      if (c.op === "is_not") return !s.includes(val);
      return s.some((x) => x.includes(val));
    };
    const numTest = (n: number) => (c.op === "gte" ? n >= Number(c.value) : n <= Number(c.value));
    switch (c.field) {
      case "nodeType": return textTest(assets.map((a) => a.nodeType ?? ""));
      case "oem": return textTest(assets.map((a) => a.oem ?? ""));
      case "lob": return textTest([v.lob]);
      case "title": return textTest([v.title]);
      case "cvss": return numTest(v.cvss);
      case "epss": return numTest(v.epss);
      case "kev": return v.kev === (val === "true");
      case "exposed": return assets.some((a) => a.public) === (val === "true");
    }
  };
  return rule.match === "all" ? rule.conditions.every(test) : rule.conditions.some(test);
}

/* ---------------------------------------------------------------- unified (dedup) rules */
export type DedupKey = "plugin" | "cve" | "nodeType" | "oem" | "lob" | "asset" | "port" | "source" | "product";
export const DEDUP_KEYS: { value: DedupKey; label: string; hint: string }[] = [
  { value: "plugin", label: "Scanner plugin / CVE", hint: "The detection identity reported by the scanner" },
  { value: "product", label: "Vendor product", hint: "Affected software product" },
  { value: "nodeType", label: "Node type", hint: "Inventory node type, e.g. HSS, MME" },
  { value: "oem", label: "OEM", hint: "Equipment manufacturer" },
  { value: "lob", label: "Line of business", hint: "LOB of the affected asset" },
  { value: "asset", label: "Asset", hint: "One row per host" },
  { value: "port", label: "Port", hint: "Listening port of the finding" },
  { value: "source", label: "Source", hint: "Scanner or EDR that reported it" },
];
export type UnifiedScope = "network" | "it" | "all";
export const UNIFIED_SCOPES: { value: UnifiedScope; label: string }[] = [
  { value: "network", label: "Network elements (assets with a node type)" }, { value: "it", label: "IT and cloud assets (no node type)" }, { value: "all", label: "All assets" },
];
export interface UnifiedRule { id: string; name: string; description: string; scope: UnifiedScope; keys: DedupKey[]; enabled: boolean; order: number; updatedAt: string }
export const unifiedRulesSlice = createSlice<UnifiedRule[]>("unifiedRules", () => [
  { id: "ur-1", name: "Network elements by plugin, node type and OEM", description: "Same plugin on the same node type from the same OEM becomes one vulnerability per LOB — the way OEM advisories are patched.", scope: "network", keys: ["plugin", "nodeType", "oem", "lob"], enabled: true, order: 1, updatedAt: iso(14) },
  { id: "ur-2", name: "IT estate by plugin and LOB", description: "Endpoint and server findings collapse per plugin within a line of business.", scope: "it", keys: ["plugin", "lob"], enabled: true, order: 2, updatedAt: iso(40) },
  { id: "ur-3", name: "Per host (no collapse)", description: "Keep one row per plugin per asset. Useful for audits.", scope: "all", keys: ["plugin", "asset"], enabled: false, order: 3, updatedAt: iso(90) },
], { live: "seed" });

/* ---------------------------------------------------------------- vendor & site adjustments
 * Part of the node type business-impact model: a few cross-cutting adjustments that multiply the node
 * type's weight for every asset of one vendor, at one site or on one platform. They replace the former
 * free-form "advanced weight rules" (the enabled ones were carried over unchanged, so scores stay the same).
 */
export type AdjustmentKind = "vendor" | "site" | "platform";
export const ADJUSTMENT_KINDS: { value: AdjustmentKind; label: string; field: "oem" | "region" | "kind"; hint: string }[] = [
  { value: "vendor", label: "Vendor (OEM)", field: "oem", hint: "Supply-chain programmes, e.g. a high-risk vendor under the 5G security toolbox, or concentration on one vendor" },
  { value: "site", label: "Site / region", field: "region", hint: "Data-residency or physical-site obligations, e.g. EU subscriber data held in one data centre" },
  { value: "platform", label: "Platform", field: "kind", hint: "How the asset runs, e.g. immutable container hosts rebuilt on every deploy" },
];
export interface CritAdjustment { id: string; kind: AdjustmentKind; match: string; weight: number; reason: string; enabled: boolean; updatedAt: string }
const ADJ_FROM_RULES: Record<string, AdjustmentKind> = { oem: "vendor", region: "site", kind: "platform" };
export const critAdjustmentsSlice = createSlice<CritAdjustment[]>("critAdjustments", () => {
  // Carry over enabled vendor / region / kind rules saved under the old weight-rules key.
  try {
    const raw = window.localStorage.getItem("tsuvm.v2.nodeCriticality.v3");
    const old = raw ? (JSON.parse(raw) as { id: string; field: string; value: string; weight: number; note: string; enabled: boolean; updatedAt: string }[]) : undefined;
    if (old?.length) {
      const kept = old.filter((r) => ADJ_FROM_RULES[r.field]).map((r) => ({ id: r.id, kind: ADJ_FROM_RULES[r.field], match: r.value, weight: r.weight, reason: r.note, enabled: r.enabled, updatedAt: r.updatedAt }));
      if (kept.length) return kept;
    }
  } catch { /* no storage */ }
  return [
    { id: "adj-1", kind: "vendor", match: "Huawei", weight: 1.15, reason: "High-risk vendor programme (5G security toolbox): extra assurance on every box", enabled: true, updatedAt: iso(25) },
    { id: "adj-2", kind: "vendor", match: "Ericsson", weight: 1.05, reason: "Concentration risk: largest share of the packet core, one advisory hits many nodes", enabled: true, updatedAt: iso(25) },
    { id: "adj-3", kind: "site", match: "dc-frankfurt", weight: 1.05, reason: "EU subscriber data residency (GDPR)", enabled: true, updatedAt: iso(32) },
    { id: "adj-4", kind: "platform", match: "container-host", weight: 0.9, reason: "Immutable nodes, replaced on every deploy", enabled: true, updatedAt: iso(18) },
  ];
}, { live: () => [] });
/** Combined vendor & site adjustment for an asset (product of the enabled matching adjustments). */
export function adjustmentWeight(a: Asset, list: CritAdjustment[]): number {
  let w = 1;
  for (const r of list) {
    if (!r.enabled) continue;
    const field = ADJUSTMENT_KINDS.find((k) => k.value === r.kind)?.field;
    const v = field ? a[field] : undefined;
    if (typeof v === "string" && v.toLowerCase() === r.match.trim().toLowerCase()) w *= r.weight;
  }
  return Math.round(w * 100) / 100;
}
export function adjustmentsFor(a: Asset, list: CritAdjustment[]): CritAdjustment[] {
  return list.filter((r) => { if (!r.enabled) return false; const f = ADJUSTMENT_KINDS.find((k) => k.value === r.kind)?.field; const v = f ? a[f] : undefined; return typeof v === "string" && v.toLowerCase() === r.match.trim().toLowerCase(); });
}

/* ---------------------------------------------------------------- template fields */
export type TemplateFieldType = "text" | "number" | "select" | "date";
export interface TemplateField {
  id: string; entity: "vulnerability" | "asset"; key: string; label: string; type: TemplateFieldType;
  options: string[]; required: boolean; description: string; system: boolean; showInTable: boolean; createdAt: string;
}
const seedTemplateFields = (): TemplateField[] => [
  { id: "tf-1", entity: "asset", key: "node_type", label: "Node type", type: "select", options: ["MME", "SGW", "PGW", "HSS", "PCRF", "IMS", "AMF", "SMF", "UPF", "DRA", "eNodeB", "gNodeB CU", "OSS", "SON", "BBU"], required: false, description: "Telecom network function of the element. Read by node criticality and SOP rules.", system: true, showInTable: true, createdAt: iso(300) },
  { id: "tf-2", entity: "asset", key: "oem", label: "OEM", type: "select", options: ["Ericsson", "Nokia", "Huawei", "Cisco", "Samsung"], required: false, description: "Equipment manufacturer.", system: true, showInTable: true, createdAt: iso(300) },
  { id: "tf-3", entity: "asset", key: "msp", label: "Managed service provider", type: "select", options: ["Accenture", "TCS", "In-house"], required: false, description: "Who operates the asset day to day.", system: false, showInTable: false, createdAt: iso(120) },
  { id: "tf-4", entity: "asset", key: "site_code", label: "Site code", type: "text", options: [], required: false, description: "Physical site or data-centre code.", system: false, showInTable: false, createdAt: iso(80) },
  { id: "tf-5", entity: "vulnerability", key: "change_ticket", label: "Change ticket", type: "text", options: [], required: false, description: "CAB change reference for the fix window.", system: false, showInTable: true, createdAt: iso(60) },
  { id: "tf-6", entity: "vulnerability", key: "maintenance_window", label: "Maintenance window", type: "date", options: [], required: false, description: "Next agreed patch window.", system: false, showInTable: false, createdAt: iso(44) },
  { id: "tf-7", entity: "vulnerability", key: "business_impact", label: "Business impact", type: "select", options: ["Subscriber-facing", "Internal", "Regulatory"], required: true, description: "Used in executive reporting.", system: false, showInTable: true, createdAt: iso(30) },
  { id: "tf-8", entity: "vulnerability", key: "solution_status", label: "Solution status", type: "select", options: ["Solution available", "No solution", "Resolved"], required: false, description: "Whether the vendor ships a fix.", system: true, showInTable: true, createdAt: iso(300) },
];
/** Live mode: only the built-in fields (no demo custom fields or organization names among the choices). */
const liveTemplateFields = (): TemplateField[] => seedTemplateFields().filter((f) => f.system);
export const templateFieldsSlice = createSlice<TemplateField[]>("templateFields", seedTemplateFields, { live: liveTemplateFields });

/* ---------------------------------------------------------------- email templates */
/** Kinds of record an email can be about (the SendEmailModal context kinds). */
export type RecordKind = "vuln" | "case" | "ticket" | "asset" | "lob" | "node" | "exception" | "alert";
export const RECORD_KINDS: { value: RecordKind; label: string; plural: string; icon: string }[] = [
  { value: "vuln", label: "Vulnerability", plural: "Vulnerabilities", icon: "bug" },
  { value: "case", label: "Remediation case", plural: "Cases", icon: "wrench" },
  { value: "ticket", label: "Ticket", plural: "Tickets", icon: "ticket" },
  { value: "asset", label: "Asset", plural: "Assets", icon: "server" },
  { value: "node", label: "Network node", plural: "Network nodes", icon: "cpu" },
  { value: "lob", label: "Line of business", plural: "Lines of business", icon: "building" },
  { value: "exception", label: "Risk exception", plural: "Exceptions", icon: "shield" },
  { value: "alert", label: "Alert", plural: "Alerts", icon: "bell" },
];
export const kindLabel = (k: RecordKind) => RECORD_KINDS.find((x) => x.value === k)?.label ?? k;

export interface MergeField { key: string; label: string; sample: string; group: RecordKind | "general"; desc: string; list?: boolean }
/**
 * Merge fields by record type. Every field is filled from the record the email is about; fields of a
 * related record (e.g. the case's top vulnerability) are filled when the relation exists.
 */
export const MERGE_FIELDS: MergeField[] = [
  // general
  { key: "recipient_name", group: "general", label: "Recipient name", sample: "Priya", desc: "First name of the first To recipient" },
  { key: "sender_name", group: "general", label: "Sender name", sample: "Tapasvi Arora", desc: "The signed-in user who sends the email" },
  { key: "today", group: "general", label: "Today", sample: "12 Dec 2026", desc: "Date the email is sent" },
  { key: "owner", group: "general", label: "Owner", sample: "Priya Nair", desc: "Owner of the record (case or ticket owner, asset owner, LOB owner…)" },
  { key: "owner_email", group: "general", label: "Owner email", sample: "priya.nair@telecomsec.io", desc: "Email address of the owner" },
  { key: "lob", group: "general", label: "Line of business", sample: "Core Network", desc: "Line of business of the record" },
  { key: "link", group: "general", label: "Console link", sample: "https://console.telecomsec.io/vulnerabilities/uv-0017", desc: "Plain-text link that opens the record in the console" },
  // vulnerability
  { key: "cve", group: "vuln", label: "CVE", sample: "CVE-2024-3400", desc: "CVE id, or the scanner plugin id when there is no CVE" },
  { key: "title", group: "vuln", label: "Vulnerability title", sample: "PAN-OS GlobalProtect command injection", desc: "Short title of the vulnerability" },
  { key: "severity", group: "vuln", label: "Severity", sample: "Critical", desc: "Critical, High, Medium or Low" },
  { key: "cvss", group: "vuln", label: "CVSS", sample: "10.0", desc: "CVSS base score, 0–10" },
  { key: "epss", group: "vuln", label: "EPSS", sample: "96%", desc: "Probability of exploitation in the next 30 days" },
  { key: "kev", group: "vuln", label: "KEV listed", sample: "Yes", desc: "Whether CISA lists it as known exploited" },
  { key: "risk_score", group: "vuln", label: "Risk score (out of 100)", sample: "94", desc: "Live risk score under the current risk configuration" },
  { key: "asset_count", group: "vuln", label: "Affected asset count", sample: "14", desc: "Number of affected assets" },
  { key: "asset", group: "vuln", label: "First affected asset", sample: "pgw-07", desc: "Name of the highest-context affected asset" },
  { key: "affected_assets", group: "vuln", label: "Affected assets (list)", sample: "- pgw-07 (10.20.1.7)\n- pgw-08 (10.20.1.8)", desc: "Bulleted list of up to 15 affected assets", list: true },
  { key: "fix", group: "vuln", label: "Remediation", sample: "Upgrade PAN-OS to a fixed hotfix release", desc: "Recommended fix" },
  { key: "first_seen", group: "vuln", label: "First seen", sample: "2 Nov 2026", desc: "When the vulnerability was first detected" },
  // case
  { key: "case_id", group: "case", label: "Case id", sample: "CASE-1042", desc: "Remediation case id" },
  { key: "case_title", group: "case", label: "Case title", sample: "Patch PAN-OS GlobalProtect", desc: "Title of the remediation case" },
  { key: "priority", group: "case", label: "Priority", sample: "Critical", desc: "Case priority" },
  { key: "case_status", group: "case", label: "Case status", sample: "Open", desc: "Open, awaiting verification or resolved" },
  { key: "due_date", group: "case", label: "Due date", sample: "15 Jan 2027", desc: "SLA due date of the case or ticket" },
  { key: "days_left", group: "case", label: "Days left", sample: "3", desc: "Days until the due date (0 when overdue)" },
  { key: "days_overdue", group: "case", label: "Days overdue", sample: "0", desc: "Days past the due date (0 when not overdue)" },
  { key: "cves", group: "case", label: "CVEs (list)", sample: "- CVE-2024-3400\n- CVE-2024-0012", desc: "Bulleted list of the CVEs in the case", list: true },
  { key: "steps", group: "case", label: "Remediation steps (list)", sample: "1. Download the hotfix\n2. Apply during the change window", desc: "Numbered remediation steps", list: true },
  { key: "risk_reduction", group: "case", label: "Risk reduction", sample: "38", desc: "Portfolio risk points removed when the case closes" },
  // ticket
  { key: "ticket_id", group: "ticket", label: "Ticket id", sample: "VMT-142", desc: "Jira, ServiceNow or internal ticket key" },
  { key: "ticket_title", group: "ticket", label: "Ticket title", sample: "[Critical] Patch PAN-OS GlobalProtect", desc: "Ticket summary" },
  { key: "ticket_status", group: "ticket", label: "Ticket status", sample: "In Review", desc: "Current ticket status" },
  { key: "ticket_system", group: "ticket", label: "Ticketing system", sample: "Jira", desc: "Jira, ServiceNow or Internal" },
  { key: "assignee", group: "ticket", label: "Assignee", sample: "Dan Okafor", desc: "Ticket assignee" },
  { key: "partner", group: "ticket", label: "Partner organisation", sample: "Ericsson (OEM)", desc: "OEM or MSP the ticket is assigned to" },
  { key: "last_comment", group: "ticket", label: "Last comment", sample: "Hotfix scheduled for Saturday.", desc: "Most recent ticket comment" },
  // asset
  { key: "asset_name", group: "asset", label: "Asset name", sample: "pgw-07", desc: "Display name of the asset" },
  { key: "ip", group: "asset", label: "IP address", sample: "10.20.1.7", desc: "Primary IP address" },
  { key: "node_type", group: "asset", label: "Node type", sample: "PGW", desc: "Node type of the asset or node" },
  { key: "oem", group: "asset", label: "OEM", sample: "Nokia", desc: "Equipment manufacturer" },
  { key: "criticality", group: "asset", label: "Criticality", sample: "5 · Crown jewel", desc: "Effective criticality level" },
  { key: "environment", group: "asset", label: "Environment", sample: "prod", desc: "prod, uat or dev" },
  { key: "open_vulns", group: "asset", label: "Open vulnerabilities", sample: "7", desc: "Open vulnerabilities on the asset, node or LOB" },
  { key: "top_vulns", group: "asset", label: "Top vulnerabilities (list)", sample: "- CVE-2024-3400 · risk 94\n- CVE-2023-4966 · risk 88", desc: "Up to 5 highest-risk open vulnerabilities", list: true },
  // node
  { key: "node_name", group: "node", label: "Node name", sample: "MUMNM-MME-01", desc: "Inventory name of the network node" },
  { key: "site", group: "node", label: "Site", sample: "Mumbai NM", desc: "Site and data centre" },
  { key: "sw_release", group: "node", label: "Software release", sample: "21.Q3", desc: "Running software release" },
  { key: "recommended_release", group: "node", label: "Recommended release", sample: "22.Q1", desc: "Vendor-recommended release, when known" },
  // lob
  { key: "lob_owner", group: "lob", label: "LOB owner", sample: "Priya Nair", desc: "Owner of the line of business" },
  { key: "prioritized_count", group: "lob", label: "Prioritized count", sample: "12", desc: "Open vulnerabilities at or above the prioritization threshold" },
  { key: "critical_count", group: "lob", label: "Critical count", sample: "5", desc: "Open critical vulnerabilities" },
  { key: "overdue_cases", group: "lob", label: "Overdue cases", sample: "2", desc: "Open cases past their due date" },
  // exception
  { key: "exception_id", group: "exception", label: "Exception id", sample: "EXC-2004", desc: "Risk exception id" },
  { key: "exception_title", group: "exception", label: "Exception title", sample: "Defer OpenSSH upgrade on lab hosts", desc: "Title of the exception" },
  { key: "exception_status", group: "exception", label: "Exception status", sample: "Requested", desc: "Requested, approved, rejected or expired" },
  { key: "justification", group: "exception", label: "Justification", sample: "Vendor fix ships in Q1.", desc: "Why the exception was requested" },
  { key: "compensating_control", group: "exception", label: "Compensating control", sample: "Management VLAN only", desc: "Control in place meanwhile" },
  { key: "requester", group: "exception", label: "Requested by", sample: "Sam Chen", desc: "Who asked for the exception" },
  { key: "approver", group: "exception", label: "Approver", sample: "Priya Nair", desc: "Who decides" },
  { key: "expires", group: "exception", label: "Expires", sample: "31 Mar 2027", desc: "Expiry date" },
  { key: "decision_note", group: "exception", label: "Decision note", sample: "Approved until the Q1 window.", desc: "Approver's note" },
  // alert
  { key: "alert_title", group: "alert", label: "Alert title", sample: "Internet-exposed critical", desc: "Alert title" },
  { key: "alert_severity", group: "alert", label: "Alert severity", sample: "Critical", desc: "Alert severity" },
  { key: "alert_matches", group: "alert", label: "Matches", sample: "6", desc: "Assets and vulnerabilities matched" },
];
export const MERGE_KEYS = new Set(MERGE_FIELDS.map((f) => f.key));
/** Live mode: neutral example values (the demo's samples name demo people and partners). */
const LIVE_SAMPLES: Record<string, string> = {
  recipient_name: "Alex", sender_name: "Your name", owner: "Alex Morgan", owner_email: "owner@example.com", lob: "Your line of business",
  link: "https://console.example.com/vulnerabilities/uv-0017", assignee: "Alex Morgan", partner: "Vendor (OEM)", requester: "Alex Morgan",
  approver: "Sam Taylor", lob_owner: "Alex Morgan", node_name: "NODE-01", site: "Site A",
};
/** Example value of a merge field, as shown in the template editor. */
export const mergeSample = (f: MergeField) => (isLiveMode() ? LIVE_SAMPLES[f.key] ?? f.sample : f.sample);
export const mergeTokens = (t: string) => [...t.matchAll(/\{\{\s*([a-z_]+)\s*\}\}/g)].map((m) => m[1]);

export type EmailEvent =
  | "kev_match" | "case_created" | "sla_reminder" | "sla_breach" | "ticket_status" | "exception_request" | "exception_decision"
  | "partner_update" | "weekly_digest" | "manual"
  // older events, still accepted on saved templates
  | "ticket_created" | "exception_expiring" | "oem_advisory";
export const EMAIL_EVENTS: { value: EmailEvent; label: string; kind: RecordKind; desc: string }[] = [
  { value: "kev_match", label: "New KEV match", kind: "vuln", desc: "A vulnerability on your assets is added to the CISA KEV catalog" },
  { value: "case_created", label: "Case assigned", kind: "case", desc: "A remediation case is assigned to an org unit owner" },
  { value: "sla_reminder", label: "SLA reminder", kind: "case", desc: "A case is approaching its due date" },
  { value: "sla_breach", label: "SLA breach", kind: "case", desc: "A case passed its due date" },
  { value: "ticket_status", label: "Ticket status change", kind: "ticket", desc: "A linked ticket changes status" },
  { value: "exception_request", label: "Exception approval request", kind: "exception", desc: "Someone asks to accept a risk" },
  { value: "exception_decision", label: "Exception decision", kind: "exception", desc: "An exception is approved or rejected" },
  { value: "partner_update", label: "Partner update request", kind: "ticket", desc: "Ask an OEM or MSP for a fix date or status" },
  { value: "weekly_digest", label: "Weekly digest", kind: "lob", desc: "Weekly summary per line of business" },
  { value: "manual", label: "Manual email", kind: "vuln", desc: "Only sent by hand from a record" },
  { value: "ticket_created", label: "Ticket created", kind: "ticket", desc: "A ticket is raised" },
  { value: "exception_expiring", label: "Exception expiring", kind: "exception", desc: "An exception ends within 7 days" },
  { value: "oem_advisory", label: "OEM advisory request", kind: "vuln", desc: "Ask a vendor PSIRT about a fix" },
];
export const eventKind = (e: EmailEvent): RecordKind => EMAIL_EVENTS.find((x) => x.value === e)?.kind ?? "vuln";
export interface EmailTemplate {
  id: string; name: string; event: EmailEvent; subject: string; body: string; enabled: boolean;
  contactTypeIds: string[]; lobs: string[]; updatedAt: string; lastSentAt?: string;
  /** Record kind the template is written for; defaults to the event's kind. */
  kind?: RecordKind;
  /** Send to the record's owner (and the org unit's additional owners in CC). */
  toOwner?: boolean;
}
export const templateKind = (t: Pick<EmailTemplate, "kind" | "event">): RecordKind => t.kind ?? eventKind(t.event);
const SIGN = "\n\n— TelecomSec vulnerability management";
// v2 key: the richer seed below, plus any templates the user created under the old key.
function keepOldTemplates(seed: EmailTemplate[]): EmailTemplate[] {
  try {
    const raw = window.localStorage.getItem("tsuvm.v2.emailTemplates");
    const old = raw ? (JSON.parse(raw) as EmailTemplate[]) : [];
    const ids = new Set(["et-1", "et-2", "et-3", "et-4", "et-5", ...seed.map((t) => t.id)]);
    return [...seed, ...old.filter((t) => !ids.has(t.id))];
  } catch { return seed; }
}
const seedEmailTemplates = (): EmailTemplate[] => [
  { id: "et-kev", name: "New KEV match", event: "kev_match", kind: "vuln", enabled: true, toOwner: true, contactTypeIds: ["ct-owner"], lobs: [], updatedAt: iso(6), lastSentAt: iso(0.05),
    subject: "[KEV] {{cve}} is actively exploited and affects {{asset_count}} of your assets",
    body: "Hi {{recipient_name}},\n\nCISA added {{cve}} ({{title}}) to the Known Exploited Vulnerabilities catalog. It affects {{asset_count}} assets in {{lob}}:\n\n{{affected_assets}}\n\nRisk score: {{risk_score}}/100 · CVSS {{cvss}} · EPSS {{epss}}\nRecommended fix: {{fix}}\n\nOpen it in the console: {{link}}" + SIGN },
  { id: "et-1", name: "Case assigned to owner", event: "case_created", kind: "case", enabled: true, toOwner: true, contactTypeIds: ["ct-owner"], lobs: [], updatedAt: iso(9), lastSentAt: iso(0.4),
    subject: "[{{priority}}] {{case_id}}: {{case_title}} on {{asset_count}} assets",
    body: "Hi {{recipient_name}},\n\nA remediation case has been assigned to your team.\n\nCase: {{case_id}} — {{case_title}}\nPriority: {{priority}} · due {{due_date}} ({{days_left}} days left)\nVulnerabilities:\n{{cves}}\nAffected assets ({{asset_count}}):\n{{affected_assets}}\n\nSteps:\n{{steps}}\n\nOpen the case: {{link}}" + SIGN },
  { id: "et-2", name: "SLA reminder", event: "sla_reminder", kind: "case", enabled: true, toOwner: true, contactTypeIds: ["ct-owner"], lobs: [], updatedAt: iso(30), lastSentAt: iso(1),
    subject: "Reminder: {{case_id}} is due on {{due_date}}",
    body: "Hi {{recipient_name}},\n\n{{case_id}} ({{case_title}}) is due on {{due_date}} — {{days_left}} days left.\nIt covers {{asset_count}} assets in {{lob}}, highest risk {{risk_score}}/100.\nIf the fix needs a maintenance window, raise the change now so it lands before the deadline.\n\n{{link}}" + SIGN },
  { id: "et-3", name: "SLA breach escalation", event: "sla_breach", kind: "case", enabled: true, toOwner: true, contactTypeIds: ["ct-esc", "ct-owner"], lobs: [], updatedAt: iso(30), lastSentAt: iso(2),
    subject: "Escalation: {{case_id}} is {{days_overdue}} days overdue",
    body: "Hello,\n\n{{case_id}} ({{case_title}}) in {{lob}} passed its due date ({{due_date}}) and is now {{days_overdue}} days overdue.\nOwner: {{owner}} · priority {{priority}} · risk {{risk_score}}/100\n\nPlease agree a recovery date or record an exception.\n\n{{link}}" + SIGN },
  { id: "et-ticket", name: "Ticket status change", event: "ticket_status", kind: "ticket", enabled: true, toOwner: true, contactTypeIds: ["ct-owner"], lobs: [], updatedAt: iso(14), lastSentAt: iso(0.3),
    subject: "{{ticket_id}} moved to {{ticket_status}}",
    body: "Hi {{recipient_name}},\n\n{{ticket_id}} ({{ticket_title}}) in {{ticket_system}} is now {{ticket_status}}.\nAssignee: {{assignee}} · due {{due_date}}\nLast comment: {{last_comment}}\n\n{{link}}" + SIGN },
  { id: "et-exc-req", name: "Exception approval request", event: "exception_request", kind: "exception", enabled: true, toOwner: false, contactTypeIds: [], lobs: [], updatedAt: iso(21), lastSentAt: iso(3),
    subject: "Approval needed: {{exception_id}} {{exception_title}}",
    body: "Hi {{recipient_name}},\n\n{{requester}} asks to accept the risk below until {{expires}}.\n\nException: {{exception_id}} — {{exception_title}}\nJustification: {{justification}}\nCompensating control: {{compensating_control}}\nAffected assets ({{asset_count}}):\n{{affected_assets}}\n\nApprove or reject it in the console: {{link}}" + SIGN },
  { id: "et-exc-dec", name: "Exception decision", event: "exception_decision", kind: "exception", enabled: true, toOwner: false, contactTypeIds: [], lobs: [], updatedAt: iso(21),
    subject: "{{exception_id}} was {{exception_status}}",
    body: "Hi {{recipient_name}},\n\n{{approver}} {{exception_status}} {{exception_id}} ({{exception_title}}).\nNote: {{decision_note}}\nValid until: {{expires}}\n\n{{link}}" + SIGN },
  { id: "et-4", name: "Partner update request", event: "partner_update", kind: "ticket", enabled: true, toOwner: false, contactTypeIds: ["ct-oem", "ct-msp"], lobs: ["Core Network", "Radio Access"], updatedAt: iso(50),
    subject: "Status request: {{ticket_id}} {{ticket_title}}",
    body: "Dear {{partner}} team,\n\nWe are tracking {{ticket_id}} ({{ticket_title}}) with you, due {{due_date}}. It affects {{asset_count}} of your network elements:\n\n{{affected_assets}}\n\nPlease confirm whether a fixed software release or a mitigation is available, and the planned date.\n\nKind regards,\n{{sender_name}}" + SIGN },
  { id: "et-oem", name: "OEM advisory request", event: "oem_advisory", kind: "vuln", enabled: true, toOwner: false, contactTypeIds: ["ct-oem"], lobs: ["Core Network", "Radio Access"], updatedAt: iso(50),
    subject: "Request for fix availability: {{cve}}",
    body: "Dear PSIRT team,\n\nOur scanners report {{cve}} ({{title}}) on {{asset_count}} of your network elements, for example:\n\n{{affected_assets}}\n\nPlease confirm whether a fixed software release or a mitigation is available, and the planned date.\n\nKind regards,\n{{sender_name}}" + SIGN },
  { id: "et-5", name: "Weekly digest", event: "weekly_digest", kind: "lob", enabled: false, toOwner: true, contactTypeIds: ["ct-owner"], lobs: [], updatedAt: iso(70),
    subject: "Weekly vulnerability digest — {{lob}}",
    body: "Hi {{recipient_name}},\n\nThis week in {{lob}}: {{open_vulns}} open vulnerabilities, {{prioritized_count}} prioritized, {{critical_count}} critical, {{overdue_cases}} overdue cases.\n\nHighest risk right now:\n{{top_vulns}}\n\n{{link}}" + SIGN },
  { id: "et-node", name: "Node patch request", event: "manual", kind: "node", enabled: true, toOwner: true, contactTypeIds: ["ct-oem"], lobs: [], updatedAt: iso(12),
    subject: "Patch request for {{node_name}} ({{node_type}}, {{oem}})",
    body: "Hello,\n\n{{node_name}} at {{site}} runs {{sw_release}}; the recommended release is {{recommended_release}}.\nIt has {{open_vulns}} open vulnerabilities, the worst being:\n{{top_vulns}}\n\nPlease propose a maintenance window.\n\n{{link}}" + SIGN },
  { id: "et-asset", name: "Asset owner heads-up", event: "manual", kind: "asset", enabled: true, toOwner: true, contactTypeIds: [], lobs: [], updatedAt: iso(15),
    subject: "{{asset_name}} has {{open_vulns}} open vulnerabilities",
    body: "Hi {{recipient_name}},\n\n{{asset_name}} ({{ip}}, {{node_type}}, criticality {{criticality}}) has {{open_vulns}} open vulnerabilities:\n{{top_vulns}}\n\n{{link}}" + SIGN },
  { id: "et-alert", name: "Alert forwarded", event: "manual", kind: "alert", enabled: true, toOwner: false, contactTypeIds: [], lobs: [], updatedAt: iso(11),
    subject: "[{{alert_severity}}] {{alert_title}} — {{alert_matches}} matches",
    body: "Hi {{recipient_name}},\n\nThe alert \"{{alert_title}}\" has {{alert_matches}} matches. Affected assets:\n{{affected_assets}}\n\n{{link}}" + SIGN },
];
/** Live mode: the same templates, never sent, not limited to demo lines of business. */
const liveEmailTemplates = (): EmailTemplate[] => seedEmailTemplates().map(({ lastSentAt: _sent, ...t }) => ({ ...t, lobs: [] }));
export const emailTemplatesSlice = createSlice<EmailTemplate[]>("emailTemplates.v2", () => keepOldTemplates(seedEmailTemplates()), { live: liveEmailTemplates });
/** Replace merge fields; unknown fields stay as written. */
export function renderMerge(text: string, values: Record<string, string> = Object.fromEntries(MERGE_FIELDS.map((f) => [f.key, mergeSample(f)]))) {
  return text.replace(/\{\{\s*([a-z_]+)\s*\}\}/g, (m, k: string) => values[k] ?? m);
}

/* ---------------------------------------------------------------- SLA overrides per LOB */
export interface SlaOverride { id: string; lob: string; critical: number; high: number; medium: number; low: number; note: string }
export const DEFAULT_SLA: SlaPolicy = { critical: 15, high: 30, medium: 60, low: 120, reminderDays: 3, escalateAfterDays: 7 };
export const slaOverridesSlice = createSlice<SlaOverride[]>("slaOverrides", () => [
  { id: "so-1", lob: "Capital Markets", critical: 7, high: 15, medium: 45, low: 90, note: "Regulator-facing trading systems" },
  { id: "so-2", lob: "Radio Access", critical: 30, high: 60, medium: 90, low: 180, note: "Vendor release cadence; field rollout needed" },
], { live: () => [] });

/* ======================================================================================
 * Node type registry (settings area): how critical each kind of network element or host is.
 *
 * Each node type is assessed on seven business-impact factors (subscribers affected, service impact,
 * data sensitivity, regulatory exposure, network exposure, resilience, revenue). A weighted sum gives
 * a 0–100 business-impact score; the score sets the criticality level (1–5) and the business-impact
 * weight used by risk scoring. A manual level override (with a reason) can replace the computed level.
 *
 * Effective asset criticality (read by risk scoring) is resolved in this order:
 *   1. the asset's own criticality, when it was explicitly set — pinned on the Node types page,
 *      or changed on the asset itself (asset drawer, bulk edit, inventory import);
 *   2. the node type's per-OEM override for the asset's OEM;
 *   3. the node type's level (computed from its factors, or its manual override);
 *   4. for a node type the registry has never seen ("New — not classified"): the default level of
 *      the asset's line of business, else the fallback level (3);
 *   5. identities and assets without a node type keep their own criticality.
 * The node type's weight (×1.00 for an unclassified type) times any matching vendor & site
 * adjustments gives the asset's business weight.
 * ====================================================================================== */
export type CritLevel = 1 | 2 | 3 | 4 | 5;
export const CRIT_LEVELS: { value: CritLevel; label: string; hint: string }[] = [
  { value: 1, label: "Minimal", hint: "Lab, spare or decommissioning — outage has no customer impact" },
  { value: 2, label: "Low", hint: "Internal convenience systems; easy to rebuild" },
  { value: 3, label: "Moderate", hint: "Business service with redundancy or a manual workaround" },
  { value: 4, label: "High", hint: "Customer-facing or revenue service; outage is reportable internally" },
  { value: 5, label: "Crown jewel", hint: "Subscriber data, signalling or regulated trading; outage is reportable externally" },
];
export const critLabel = (l: number) => CRIT_LEVELS.find((x) => x.value === l)?.label ?? String(l);

/* ---------------------------------------------------------------- business-impact factors */
export type NodeFactorKey = "subscribers" | "service" | "data" | "regulatory" | "exposure" | "resilience" | "revenue";
export interface NodeFactorOption { label: string; points: number; short: string }
export interface NodeFactorDef { key: NodeFactorKey; label: string; question: string; weight: number; options: NodeFactorOption[] }
/** Weights add up to 100; each option scores 0–100 points. */
export const NODE_FACTORS: NodeFactorDef[] = [
  { key: "subscribers", label: "Subscriber impact", weight: 25, question: "How many subscribers or users lose service if one node of this type fails or is compromised?",
    options: [{ label: "None", short: "no subscribers", points: 0 }, { label: "Fewer than 10K", short: "<10K subscribers", points: 25 }, { label: "10K – 100K", short: "10K–100K subscribers", points: 50 }, { label: "100K – 1M", short: "100K–1M subscribers", points: 75 }, { label: "More than 1M", short: ">1M subscribers", points: 100 }] },
  { key: "service", label: "Service impact", weight: 25, question: "What happens to customer services when it is down?",
    options: [{ label: "No customer service", short: "no service impact", points: 0 }, { label: "Internal operations only", short: "internal operations only", points: 30 }, { label: "Degrades a customer service", short: "degrades a customer service", points: 65 }, { label: "Core voice / data / trading outage", short: "core service outage", points: 100 }] },
  { key: "data", label: "Data sensitivity", weight: 20, question: "What is the most sensitive data it holds or processes?",
    options: [{ label: "None", short: "no sensitive data", points: 0 }, { label: "Network secrets (configs, device credentials)", short: "network secrets", points: 40 }, { label: "Billing / financial records", short: "billing / financial data", points: 55 }, { label: "Subscriber PII / CPNI", short: "subscriber PII / CPNI", points: 70 }, { label: "Location or call records", short: "location / call records", points: 85 }, { label: "Authentication secrets (Ki/OPc, directory) or lawful intercept", short: "authentication secrets (Ki/OPc) or lawful intercept", points: 100 }] },
  { key: "regulatory", label: "Regulatory exposure", weight: 10, question: "Which obligations apply if it is breached or down?",
    options: [{ label: "None", short: "no regulatory exposure", points: 0 }, { label: "Privacy law (DPDP / GDPR)", short: "privacy law (DPDP / GDPR)", points: 50 }, { label: "Sector rules (telecom security, licence, market rules)", short: "telecom security / licence rules", points: 75 }, { label: "Lawful intercept or emergency services", short: "lawful intercept / emergency services", points: 100 }] },
  { key: "exposure", label: "Network exposure", weight: 10, question: "Who can reach it?",
    options: [{ label: "Isolated / out-of-band", short: "isolated", points: 0 }, { label: "Internal network", short: "internal only", points: 30 }, { label: "Partner-facing (OEM, MSP access)", short: "partner-facing", points: 60 }, { label: "Internet, interconnect or roaming", short: "internet / interconnect-facing", points: 100 }] },
  { key: "resilience", label: "Redundancy", weight: 5, question: "How well does the service survive losing this node?",
    options: [{ label: "Geo-redundant", short: "geo-redundant", points: 0 }, { label: "N+1 in one site", short: "N+1 in one site", points: 50 }, { label: "Single point of failure", short: "single point of failure", points: 100 }] },
  { key: "revenue", label: "Revenue impact", weight: 5, question: "How directly does an outage cost revenue?",
    options: [{ label: "None", short: "no revenue impact", points: 0 }, { label: "Indirect", short: "indirect revenue impact", points: 30 }, { label: "Direct revenue loss", short: "direct revenue loss", points: 70 }, { label: "Stops revenue (charging, trading)", short: "stops revenue", points: 100 }] },
];
export type NodeFactors = Record<NodeFactorKey, number>; // option index per factor
/** Score bands for the computed level (on the rounded 0–100 score). */
export const LEVEL_BANDS: { level: CritLevel; min: number }[] = [{ level: 5, min: 68 }, { level: 4, min: 50 }, { level: 3, min: 38 }, { level: 2, min: 21 }, { level: 1, min: 0 }];
/** Business-impact weight = ×0.60 + score × 0.0085, rounded to 0.05 (×0.60 at 0, ×1.45 at 100). */
export const WEIGHT_BASE = 0.6, WEIGHT_PER_POINT = 0.0085;
export const weightForScore = (score: number) => Math.round((WEIGHT_BASE + WEIGHT_PER_POINT * score) * 20) / 20;
export interface FactorContribution { key: NodeFactorKey; label: string; option: string; short: string; points: number; weight: number; contribution: number }
export interface NodeAssessment { score: number; scoreExact: number; computedLevel: CritLevel; level: CritLevel; weight: number; floor?: string; overridden: boolean; contributions: FactorContribution[]; why: string }
const clampIdx = (f: NodeFactorDef, i: number | undefined) => Math.max(0, Math.min(f.options.length - 1, Math.round(i ?? 0)));
/** Turn factor answers into a business-impact score, level and weight (pure; shown on the page). */
export function assessNode(factors: NodeFactors, override?: { level: CritLevel; reason: string }): NodeAssessment {
  const contributions = NODE_FACTORS.map((f) => {
    const o = f.options[clampIdx(f, factors[f.key])];
    return { key: f.key, label: f.label, option: o.label, short: o.short, points: o.points, weight: f.weight, contribution: (f.weight * o.points) / 100 };
  });
  const scoreExact = contributions.reduce((s, c) => s + c.contribution, 0);
  const score = Math.round(scoreExact);
  let computedLevel = (LEVEL_BANDS.find((b) => score >= b.min)?.level ?? 1) as CritLevel;
  let floor: string | undefined;
  if (clampIdx(NODE_FACTORS[2], factors.data) === NODE_FACTORS[2].options.length - 1 && computedLevel < 5) { computedLevel = 5; floor = "Holds authentication secrets or lawful-intercept data, so it is never below level 5"; }
  const level = override?.level ?? computedLevel;
  const top = contributions.filter((c) => c.points >= 65).sort((a, b) => b.contribution - a.contribution).slice(0, 3).map((c) => c.short);
  const why = override
    ? `Level ${level} set manually: ${override.reason || "no reason given"} (factors give ${computedLevel})`
    : `Level ${level} (${critLabel(level)}): ${floor ? `${NODE_FACTORS[2].options[NODE_FACTORS[2].options.length - 1].short}; ` : ""}${top.length ? top.join(", ") : "no high-impact factor"} · score ${score}/100`;
  return { score, scoreExact, computedLevel, level, weight: weightForScore(scoreExact), floor, overridden: !!override, contributions, why };
}
/** Neutral starting answers for a type nobody has assessed. */
export const DEFAULT_FACTORS: NodeFactors = { subscribers: 1, service: 2, data: 1, regulatory: 1, exposure: 1, resilience: 1, revenue: 1 };
const fv = (v: [number, number, number, number, number, number, number]): NodeFactors =>
  ({ subscribers: v[0], service: v[1], data: v[2], regulatory: v[3], exposure: v[4], resilience: v[5], revenue: v[6] });

export interface OemOverride { oem: string; criticality: CritLevel; note?: string }
export interface NodeTypeDef {
  id: string;
  name: string;               // matched case-insensitively against Asset.nodeType
  lob: string;                // LOB name the type belongs to (grouping)
  /** Effective level (computed from `factors`, or `override`). Kept in sync by withAssessment(). */
  criticality: CritLevel;
  /** Effective business-impact weight from the factor score. Kept in sync by withAssessment(). */
  impactWeight: number;
  description: string;
  oemOverrides: OemOverride[];
  origin: "catalog" | "manual" | "classified";
  updatedAt: string;
  updatedBy: string;
  /** Business-impact answers (option index per factor). */
  factors?: NodeFactors;
  /** Manual level override with its reason; the weight still follows the factors. */
  override?: { level: CritLevel; reason: string };
  /** 0–100 business-impact score (derived). */
  impactScore?: number;
}
export interface NodeTypePolicy {
  lobDefaults: Record<string, CritLevel>; // LOB name -> level for unclassified node types
  fallback: CritLevel;                     // when the LOB has no default
}
export const nodeTypeKey = (name?: string) => (name ?? "").trim().toLowerCase();
/** Recompute the derived level, weight and score of a node type from its factors and override. */
export function withAssessment(d: NodeTypeDef): NodeTypeDef {
  if (!d.factors) return d;
  const a = assessNode(d.factors, d.override);
  return { ...d, criticality: a.level, impactWeight: a.weight, impactScore: a.score };
}

type NtSeed = [lob: string, name: string, factors: NodeFactors, desc: string, overrides?: OemOverride[]];
// Factor answers per type: [subscribers, service, data, regulatory, exposure, redundancy, revenue]
const NT_SEED: NtSeed[] = [
  ["Core Network", "HSS", fv([3, 3, 5, 3, 1, 0, 2]), "Home subscriber server: subscriber profiles, SIM keys (Ki/OPc) and authentication vectors"],
  ["Core Network", "MME", fv([3, 3, 4, 3, 1, 1, 1]), "Mobility management; an outage drops attach and emergency calls for the whole pool area"],
  ["Core Network", "PGW", fv([3, 2, 3, 3, 3, 0, 2]), "Packet gateway to the internet and enterprise APNs; lawful-intercept point"],
  ["Core Network", "DRA", fv([3, 2, 3, 2, 3, 1, 1]), "Diameter routing agent at the roaming interconnect edge"],
  ["Core Network", "SGW", fv([2, 2, 3, 2, 1, 1, 1]), "Serving gateway for user-plane traffic; sessions move to the pool on failure"],
  ["Core Network", "PCRF", fv([2, 2, 3, 1, 1, 0, 2]), "Policy and charging rules", [{ oem: "Huawei", criticality: 5, note: "Restricted-vendor monitoring programme" }]],
  ["Core Network", "IMS", fv([2, 2, 3, 3, 2, 1, 2]), "VoLTE and emergency calling; voice falls back to 2G/3G, outages are regulator-reportable"],
  ["Radio Access", "gNodeB CU", fv([2, 2, 4, 1, 1, 1, 1]), "5G central unit controlling many radio sites"],
  ["Radio Access", "OSS", fv([3, 1, 1, 2, 2, 1, 0]), "Radio operations support; holds credentials to every site, OEM remote access"],
  ["Radio Access", "eNodeB", fv([1, 2, 3, 1, 1, 1, 1]), "LTE base station; neighbouring cells cover most of an outage", [{ oem: "Samsung", criticality: 2, note: "Pilot cluster only, no live subscribers" }]],
  ["Radio Access", "BBU", fv([1, 2, 1, 2, 1, 1, 1]), "Baseband unit manager"],
  ["Radio Access", "SON", fv([0, 1, 1, 2, 2, 1, 1]), "Self-organising network optimiser; read-mostly, vendor-hosted"],
  ["Enterprise IT", "Domain controller", fv([2, 3, 5, 2, 2, 2, 2]), "Active Directory; compromise means every Windows host and admin account"],
  ["Enterprise IT", "Mail server", fv([2, 2, 3, 1, 3, 0, 1]), "Exchange and mail relays, including customer correspondence"],
  ["Enterprise IT", "File server", fv([2, 1, 3, 1, 1, 1, 0]), "Departmental shares"],
  ["Enterprise IT", "Workstation", fv([1, 1, 1, 1, 2, 1, 0]), "Staff desktops"],
  ["Enterprise IT", "Laptop", fv([1, 1, 1, 0, 3, 1, 0]), "Staff laptops"],
  ["Cloud Platform", "Ingress", fv([3, 2, 3, 1, 3, 0, 1]), "Public load balancers and Kubernetes ingress"],
  ["Cloud Platform", "K8s node", fv([2, 2, 1, 1, 1, 0, 1]), "EKS worker nodes"],
  ["Cloud Platform", "Cloud VM", fv([2, 2, 1, 1, 1, 1, 1]), "General-purpose EC2 workloads"],
  ["Billing & BSS", "Charging", fv([4, 3, 2, 2, 1, 0, 3]), "Online charging; an outage stops prepaid service"],
  ["Billing & BSS", "Billing", fv([4, 1, 3, 2, 1, 1, 3]), "Invoice runs and rating"],
  ["Billing & BSS", "CRM", fv([2, 1, 3, 1, 2, 1, 1]), "Customer care; personal data"],
  ["Capital Markets", "Trading", fv([3, 3, 2, 2, 3, 1, 3]), "Order entry and blotter; trading-hours SLA"],
  ["Capital Markets", "Settlement", fv([3, 3, 2, 2, 1, 0, 3]), "Settlement and wire validation"],
  ["Capital Markets", "Market data", fv([2, 2, 1, 2, 3, 0, 2]), "Real-time market data feeds"],
  ["Capital Markets", "Risk engine", fv([1, 3, 2, 2, 1, 1, 1]), "Intraday risk calculation; trading halts without it"],
];
/** Suggested answers for node types the registry does not hold yet (5G SA core, IMS edge, IT tooling). */
export const NODE_PRESETS: Record<string, { factors: NodeFactors; description: string }> = {
  amf: { factors: fv([3, 3, 4, 3, 1, 1, 1]), description: "5G access and mobility management; attach and emergency registration" },
  smf: { factors: fv([3, 2, 3, 3, 1, 1, 2]), description: "5G session management; lawful-intercept control point" },
  upf: { factors: fv([3, 3, 3, 3, 3, 0, 2]), description: "5G user-plane function towards the internet" },
  udm: { factors: fv([4, 3, 5, 3, 1, 0, 2]), description: "Unified data management: subscriber data and SIM credentials" },
  ausf: { factors: fv([4, 3, 5, 2, 1, 0, 1]), description: "Authentication server function: 5G AKA with SIM keys" },
  nrf: { factors: fv([3, 3, 1, 2, 1, 0, 1]), description: "NF repository; every 5G core function discovers peers through it" },
  pcf: { factors: fv([2, 2, 3, 1, 1, 0, 2]), description: "5G policy control" },
  smsc: { factors: fv([3, 2, 4, 2, 3, 1, 2]), description: "SMS centre; one-time passwords and message content" },
  stp: { factors: fv([4, 3, 4, 2, 3, 0, 1]), description: "SS7 signalling transfer point at the interconnect" },
  sbc: { factors: fv([3, 2, 3, 3, 3, 0, 2]), description: "Session border controller for SIP interconnect" },
  "li mediation": { factors: fv([1, 1, 5, 3, 1, 1, 0]), description: "Lawful-intercept mediation function" },
  mediation: { factors: fv([3, 1, 4, 2, 1, 1, 2]), description: "Usage mediation: call and data records into billing" },
  "ci runner": { factors: fv([0, 1, 1, 0, 2, 1, 0]), description: "Build runners; hold deployment credentials" },
};
export function presetFor(name: string) { return NODE_PRESETS[nodeTypeKey(name)]; }

// AMF, SMF, UPF (new 5G standalone core), CI runner and Mediation are deliberately not in the seed:
// they show up as "New — not classified" until someone classifies them (with a suggested preset).
function seedNodeTypes(): NodeTypeDef[] {
  return NT_SEED.map(([lob, name, factors, description, oemOverrides], i) => withAssessment({
    id: `nt-${i + 1}`, name, lob, criticality: 3, impactWeight: 1, description, oemOverrides: oemOverrides ?? [], origin: "catalog", factors,
    updatedAt: iso(40 + (i % 9) * 6), updatedBy: i % 3 === 0 ? "priya.nair@telecomsec.io" : "tapasvi@telecomsec.io",
  }));
}
// v2 key: types saved under the old key (bare level and weight) are migrated: catalog types get their
// factors, and a level that differs from what the factors give is kept as a manual override.
export const nodeTypesSlice = createSlice<NodeTypeDef[]>("nodeTypes.v2", () => {
  const seed = seedNodeTypes();
  let old: NodeTypeDef[] | undefined;
  try { const raw = window.localStorage.getItem("tsuvm.v2.nodeTypes"); old = raw ? JSON.parse(raw) : undefined; } catch { /* no storage */ }
  if (!old?.length) return seed;
  const byName = new Map(seed.map((t) => [nodeTypeKey(t.name), t]));
  return old.map((t) => {
    const cat = byName.get(nodeTypeKey(t.name));
    const factors = t.factors ?? cat?.factors ?? presetFor(t.name)?.factors ?? { ...DEFAULT_FACTORS };
    const computed = assessNode(factors).level;
    const override = t.override ?? (computed !== t.criticality ? { level: t.criticality, reason: "Level kept from the previous registry" } : undefined);
    return withAssessment({ ...t, factors, override });
  });
}, { live: () => seedNodeTypes().map((t) => ({ ...t, updatedBy: "" })) }); // live: the generic catalog, edited by nobody yet
export const DEFAULT_NODE_POLICY: NodeTypePolicy = {
  lobDefaults: { "Core Network": 4, "Radio Access": 3, "Enterprise IT": 2, "Cloud Platform": 3, "Billing & BSS": 3, "Capital Markets": 4 },
  fallback: 3,
};
export const nodeTypePolicySlice = createSlice<NodeTypePolicy>("nodeTypePolicy", () => ({ ...DEFAULT_NODE_POLICY, lobDefaults: { ...DEFAULT_NODE_POLICY.lobDefaults } }),
  { live: () => ({ lobDefaults: {}, fallback: DEFAULT_NODE_POLICY.fallback }) }); // live LOBs are the backend's: no demo LOB defaults


/** Criticality pinned on a single asset from the Node types page (wins over the node type). */
export interface AssetCritPin { assetId: string; criticality: CritLevel; note: string; at: string; by: string }
export const assetCritPinsSlice = createSlice<AssetCritPin[]>("assetCritPins", () => [], { live: () => [] });

/** First-seen criticality of every asset (the imported value). An asset whose criticality later
 *  differs from it was set explicitly by someone in the console. Assets are not persisted, so the
 *  baseline is the imported inventory on every load. */
const critBaseline = new Map<string, number>();
export function noteCritBaseline(assets: Asset[]) {
  for (const a of assets) if (!critBaseline.has(a.id)) critBaseline.set(a.id, a.criticality);
}
export function critBaselineOf(assetId: string): number | undefined { return critBaseline.get(assetId); }

export type CritSource = "pinned" | "asset" | "oem-override" | "node-type" | "lob-default" | "fallback" | "own";
export const CRIT_SOURCE_LABEL: Record<CritSource, string> = {
  pinned: "Pinned on the asset", asset: "Set on the asset", "oem-override": "OEM override", "node-type": "Node type",
  "lob-default": "LOB default (new node type)", fallback: "Fallback (new node type)", own: "Asset's own value",
};
export interface CritResolution { level: CritLevel; source: CritSource; nodeType?: string; classified: boolean; typeWeight: number; def?: NodeTypeDef }
export interface CritIndex { byName: Map<string, NodeTypeDef>; policy: NodeTypePolicy; pins: Map<string, CritLevel> }
export function buildCritIndex(types: NodeTypeDef[], policy: NodeTypePolicy, pins: AssetCritPin[]): CritIndex {
  return { byName: new Map(types.map((t) => [nodeTypeKey(t.name), t])), policy, pins: new Map(pins.map((p) => [p.assetId, p.criticality])) };
}
const clampLevel = (n: number) => Math.max(1, Math.min(5, Math.round(n))) as CritLevel;
/** Effective criticality of one asset (see the precedence above). */
export function resolveCriticality(a: Asset, idx: CritIndex): CritResolution {
  const nt = a.nodeType?.trim();
  const def = nt ? idx.byName.get(nodeTypeKey(nt)) : undefined;
  const typeWeight = def ? def.impactWeight : 1;
  const base = { nodeType: nt || undefined, classified: !!def, typeWeight, def };
  const pin = idx.pins.get(a.id);
  if (pin) return { ...base, level: pin, source: "pinned" };
  if (!nt) return { ...base, level: clampLevel(a.criticality), source: "own" };
  const b = critBaseline.get(a.id);
  if (b !== undefined && b !== a.criticality) return { ...base, level: clampLevel(a.criticality), source: "asset" };
  if (def) {
    const o = a.oem ? def.oemOverrides.find((x) => x.oem.toLowerCase() === a.oem!.toLowerCase()) : undefined;
    if (o) return { ...base, level: o.criticality, source: "oem-override" };
    return { ...base, level: def.criticality, source: "node-type" };
  }
  const ld = idx.policy.lobDefaults[a.lob];
  if (ld) return { ...base, level: ld, source: "lob-default" };
  return { ...base, level: idx.policy.fallback, source: "fallback" };
}
