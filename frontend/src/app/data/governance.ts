/**
 * OWNER: settings area. Governance data: contacts, contact types, email templates, SOP rules,
 * unified (dedup) rules, template fields, node criticality rules, SLA policy, notification channels.
 * The settings area extends the seeds; the types and slice names below are the contract.
 */
import { createSlice } from "./store";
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
]);
export const contactsSlice = createSlice<Contact[]>("contacts", () => [
  { id: "co-1", name: "Ericsson PSIRT", email: "psirt@ericsson.example", organization: "Ericsson", typeId: "ct-oem", lobs: ["Core Network", "Radio Access"], role: "Vendor security response", isPrimary: true },
  { id: "co-2", name: "Nokia Care", email: "care@nokia.example", organization: "Nokia", typeId: "ct-oem", lobs: ["Radio Access"], role: "Support desk", isPrimary: true },
  { id: "co-3", name: "Accenture SOC", email: "soc@accenture.example", organization: "Accenture", typeId: "ct-msp", lobs: ["Enterprise IT", "Billing & BSS"], role: "Operations", isPrimary: true },
  { id: "co-4", name: "Priya Nair", email: "priya.nair@telecomsec.io", organization: "TelecomSec", typeId: "ct-owner", lobs: ["Core Network"], role: "Head of packet core", isPrimary: true },
  { id: "co-5", name: "Raj Torres", email: "raj.torres@telecomsec.io", organization: "TelecomSec", typeId: "ct-owner", lobs: ["Capital Markets"], role: "Trading technology lead", isPrimary: true },
  { id: "co-6", name: "Lena Hoffmann", email: "lena.hoffmann@telecomsec.io", organization: "TelecomSec", typeId: "ct-esc", lobs: ["Billing & BSS"], role: "Escalation manager", isPrimary: false },
]);
export const slaSlice = createSlice<SlaPolicy>("sla", () => ({ critical: 15, high: 30, medium: 60, low: 120, reminderDays: 3, escalateAfterDays: 7 }));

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
]);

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
]);

/* ---------------------------------------------------------------- node criticality */
export type CritField = "nodeType" | "oem" | "lob" | "kind" | "environment" | "region";
export const CRIT_FIELDS: { value: CritField; label: string }[] = [
  { value: "nodeType", label: "Node type" }, { value: "oem", label: "OEM" }, { value: "lob", label: "Line of business" },
  { value: "kind", label: "Asset kind" }, { value: "environment", label: "Environment" }, { value: "region", label: "Region" },
];
export interface NodeCriticalityRule { id: string; field: CritField; value: string; weight: number; note: string; enabled: boolean; updatedAt: string }
// Advanced weight rules refine the node type's business weight for one inventory value. Levels and
// per-node-type weights live in the node type registry below; these seeds only cover cross-cutting values.
export const nodeCriticalitySlice = createSlice<NodeCriticalityRule[]>("nodeCriticality.v3", () => [
  { id: "nc-1", field: "oem", value: "Huawei", weight: 1.15, note: "Restricted-vendor monitoring programme", enabled: true, updatedAt: iso(25) },
  { id: "nc-2", field: "oem", value: "Ericsson", weight: 1.05, note: "Largest share of the packet core: one advisory hits many nodes", enabled: true, updatedAt: iso(25) },
  { id: "nc-3", field: "region", value: "dc-frankfurt", weight: 1.05, note: "EU subscriber data residency (GDPR)", enabled: true, updatedAt: iso(32) },
  { id: "nc-4", field: "kind", value: "container-host", weight: 0.9, note: "Immutable nodes, replaced on every deploy", enabled: true, updatedAt: iso(18) },
  { id: "nc-5", field: "nodeType", value: "SON", weight: 0.9, note: "Draft: now covered by the SON node type (level 2, ×0.90)", enabled: false, updatedAt: iso(5) },
]);
/** Combined criticality weight for an asset (product of enabled matching rules). */
export function nodeWeight(a: Asset, rules: NodeCriticalityRule[]): number {
  let w = 1;
  for (const r of rules) {
    if (!r.enabled) continue;
    const v = (a as unknown as Record<string, unknown>)[r.field];
    if (typeof v === "string" && v.toLowerCase() === r.value.toLowerCase()) w *= r.weight;
  }
  return Math.round(w * 100) / 100;
}

/* ---------------------------------------------------------------- template fields */
export type TemplateFieldType = "text" | "number" | "select" | "date";
export interface TemplateField {
  id: string; entity: "vulnerability" | "asset"; key: string; label: string; type: TemplateFieldType;
  options: string[]; required: boolean; description: string; system: boolean; showInTable: boolean; createdAt: string;
}
export const templateFieldsSlice = createSlice<TemplateField[]>("templateFields", () => [
  { id: "tf-1", entity: "asset", key: "node_type", label: "Node type", type: "select", options: ["MME", "SGW", "PGW", "HSS", "PCRF", "IMS", "AMF", "SMF", "UPF", "DRA", "eNodeB", "gNodeB CU", "OSS", "SON", "BBU"], required: false, description: "Telecom network function of the element. Read by node criticality and SOP rules.", system: true, showInTable: true, createdAt: iso(300) },
  { id: "tf-2", entity: "asset", key: "oem", label: "OEM", type: "select", options: ["Ericsson", "Nokia", "Huawei", "Cisco", "Samsung"], required: false, description: "Equipment manufacturer.", system: true, showInTable: true, createdAt: iso(300) },
  { id: "tf-3", entity: "asset", key: "msp", label: "Managed service provider", type: "select", options: ["Accenture", "TCS", "In-house"], required: false, description: "Who operates the asset day to day.", system: false, showInTable: false, createdAt: iso(120) },
  { id: "tf-4", entity: "asset", key: "site_code", label: "Site code", type: "text", options: [], required: false, description: "Physical site or data-centre code.", system: false, showInTable: false, createdAt: iso(80) },
  { id: "tf-5", entity: "vulnerability", key: "change_ticket", label: "Change ticket", type: "text", options: [], required: false, description: "CAB change reference for the fix window.", system: false, showInTable: true, createdAt: iso(60) },
  { id: "tf-6", entity: "vulnerability", key: "maintenance_window", label: "Maintenance window", type: "date", options: [], required: false, description: "Next agreed patch window.", system: false, showInTable: false, createdAt: iso(44) },
  { id: "tf-7", entity: "vulnerability", key: "business_impact", label: "Business impact", type: "select", options: ["Subscriber-facing", "Internal", "Regulatory"], required: true, description: "Used in executive reporting.", system: false, showInTable: true, createdAt: iso(30) },
  { id: "tf-8", entity: "vulnerability", key: "solution_status", label: "Solution status", type: "select", options: ["Solution available", "No solution", "Resolved"], required: false, description: "Whether the vendor ships a fix.", system: true, showInTable: true, createdAt: iso(300) },
]);

/* ---------------------------------------------------------------- email templates */
export const MERGE_FIELDS: { key: string; label: string; sample: string }[] = [
  { key: "cve", label: "CVE", sample: "CVE-2024-3400" },
  { key: "title", label: "Vulnerability title", sample: "PAN-OS GlobalProtect command injection" },
  { key: "severity", label: "Severity", sample: "Critical" },
  { key: "risk_score", label: "Risk score (out of 100)", sample: "94" },
  { key: "asset", label: "Asset", sample: "pgw-07" },
  { key: "asset_count", label: "Affected assets", sample: "14" },
  { key: "lob", label: "Line of business", sample: "Core Network" },
  { key: "owner", label: "Owner", sample: "Priya Nair" },
  { key: "due_date", label: "Due date", sample: "15 Jan 2027" },
  { key: "days_overdue", label: "Days overdue", sample: "3" },
  { key: "case_id", label: "Case", sample: "CASE-1042" },
  { key: "ticket_id", label: "Ticket", sample: "VMT-142" },
  { key: "fix", label: "Remediation", sample: "Upgrade PAN-OS to a fixed hotfix release" },
  { key: "link", label: "Console link", sample: "https://console.telecomsec.io/vulnerabilities/uv-0017" },
];
export type EmailEvent = "case_created" | "sla_reminder" | "sla_breach" | "ticket_created" | "exception_expiring" | "weekly_digest" | "oem_advisory";
export const EMAIL_EVENTS: { value: EmailEvent; label: string }[] = [
  { value: "case_created", label: "Case assigned" }, { value: "ticket_created", label: "Ticket created" },
  { value: "sla_reminder", label: "SLA reminder" }, { value: "sla_breach", label: "SLA breached" },
  { value: "exception_expiring", label: "Exception expiring" }, { value: "oem_advisory", label: "OEM advisory request" },
  { value: "weekly_digest", label: "Weekly digest" },
];
export interface EmailTemplate {
  id: string; name: string; event: EmailEvent; subject: string; body: string; enabled: boolean;
  contactTypeIds: string[]; lobs: string[]; updatedAt: string; lastSentAt?: string;
}
export const emailTemplatesSlice = createSlice<EmailTemplate[]>("emailTemplates", () => [
  { id: "et-1", name: "Case assigned to owner", event: "case_created", enabled: true, contactTypeIds: ["ct-owner"], lobs: [], updatedAt: iso(9), lastSentAt: iso(0.4),
    subject: "[{{severity}}] {{case_id}}: {{title}} on {{asset_count}} assets",
    body: "Hi {{owner}},\n\nA remediation case has been assigned to your team.\n\nVulnerability: {{cve}} — {{title}}\nRisk score: {{risk_score}}/100\nAffected assets: {{asset_count}} (e.g. {{asset}})\nLine of business: {{lob}}\nDue date: {{due_date}}\n\nRecommended fix: {{fix}}\n\nOpen the case: {{link}}\n\n— TelecomSec vulnerability management" },
  { id: "et-2", name: "SLA reminder", event: "sla_reminder", enabled: true, contactTypeIds: ["ct-owner"], lobs: [], updatedAt: iso(30), lastSentAt: iso(1),
    subject: "Reminder: {{cve}} is due on {{due_date}}",
    body: "Hi {{owner}},\n\n{{cve}} ({{title}}) on {{asset}} is due on {{due_date}}.\nIf the fix needs a maintenance window, raise the change now so it lands before the deadline.\n\n{{link}}" },
  { id: "et-3", name: "SLA breach escalation", event: "sla_breach", enabled: true, contactTypeIds: ["ct-esc", "ct-owner"], lobs: [], updatedAt: iso(30), lastSentAt: iso(2),
    subject: "Escalation: {{case_id}} is {{days_overdue}} days overdue",
    body: "Hello,\n\n{{case_id}} for {{cve}} in {{lob}} passed its due date ({{due_date}}) and is now {{days_overdue}} days overdue.\nOwner: {{owner}}\n\nPlease agree a recovery date or record an exception.\n\n{{link}}" },
  { id: "et-4", name: "OEM advisory request", event: "oem_advisory", enabled: true, contactTypeIds: ["ct-oem"], lobs: ["Core Network", "Radio Access"], updatedAt: iso(50),
    subject: "Request for fix availability: {{cve}}",
    body: "Dear PSIRT team,\n\nOur scanners report {{cve}} ({{title}}) on {{asset_count}} of your network elements, e.g. {{asset}}.\nPlease confirm whether a fixed software release or a mitigation is available, and the planned date.\n\nKind regards,\nTelecomSec vulnerability management" },
  { id: "et-5", name: "Weekly digest", event: "weekly_digest", enabled: false, contactTypeIds: ["ct-owner"], lobs: [], updatedAt: iso(70),
    subject: "Your weekly vulnerability digest — {{lob}}",
    body: "Hi {{owner}},\n\nHere is this week's summary for {{lob}}. The highest-risk open item is {{cve}} (risk {{risk_score}}/100).\n\n{{link}}" },
]);
export function renderMerge(text: string, values: Record<string, string> = Object.fromEntries(MERGE_FIELDS.map((f) => [f.key, f.sample]))) {
  return text.replace(/\{\{\s*([a-z_]+)\s*\}\}/g, (m, k: string) => values[k] ?? m);
}

/* ---------------------------------------------------------------- SLA overrides per LOB */
export interface SlaOverride { id: string; lob: string; critical: number; high: number; medium: number; low: number; note: string }
export const DEFAULT_SLA: SlaPolicy = { critical: 15, high: 30, medium: 60, low: 120, reminderDays: 3, escalateAfterDays: 7 };
export const slaOverridesSlice = createSlice<SlaOverride[]>("slaOverrides", () => [
  { id: "so-1", lob: "Capital Markets", critical: 7, high: 15, medium: 45, low: 90, note: "Regulator-facing trading systems" },
  { id: "so-2", lob: "Radio Access", critical: 30, high: 60, medium: 90, low: 180, note: "Vendor release cadence; field rollout needed" },
]);

/* ======================================================================================
 * Node type registry (settings area): how a node type's criticality is marked.
 *
 * Effective asset criticality (read by risk scoring) is resolved in this order:
 *   1. the asset's own criticality, when it was explicitly set — pinned on the Node types page,
 *      or changed on the asset itself (asset drawer, bulk edit, inventory import);
 *   2. the node type's per-OEM override for the asset's OEM;
 *   3. the node type's level in the registry;
 *   4. for a node type the registry has never seen ("New — not classified"): the default level of
 *      the asset's line of business, else the fallback level (3);
 *   5. identities and assets without a node type keep their own criticality.
 * The node type's business-impact weight (×1.00 for an unclassified type) is multiplied by any
 * enabled advanced weight rules (nodeCriticalitySlice) to give the asset's business weight.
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

export interface OemOverride { oem: string; criticality: CritLevel; note?: string }
export interface NodeTypeDef {
  id: string;
  name: string;               // matched case-insensitively against Asset.nodeType
  lob: string;                // LOB name the type belongs to (grouping)
  criticality: CritLevel;
  impactWeight: number;       // business-impact weight ×0.50 – ×1.50
  description: string;
  oemOverrides: OemOverride[];
  origin: "catalog" | "manual" | "classified";
  updatedAt: string;
  updatedBy: string;
}
export interface NodeTypePolicy {
  lobDefaults: Record<string, CritLevel>; // LOB name -> level for unclassified node types
  fallback: CritLevel;                     // when the LOB has no default
}
export const nodeTypeKey = (name?: string) => (name ?? "").trim().toLowerCase();

const NT_SEED: [lob: string, name: string, level: CritLevel, weight: number, desc: string, overrides?: OemOverride[]][] = [
  ["Core Network", "HSS", 5, 1.3, "Home subscriber server: subscriber profiles, keys and authentication vectors"],
  ["Core Network", "MME", 5, 1.25, "Mobility management; an outage drops attach for the whole tracking area"],
  ["Core Network", "PGW", 5, 1.2, "Packet gateway to the internet and enterprise APNs"],
  ["Core Network", "DRA", 5, 1.2, "Diameter routing agent at the roaming interconnect edge"],
  ["Core Network", "SGW", 4, 1.1, "Serving gateway for user-plane traffic"],
  ["Core Network", "PCRF", 4, 1.05, "Policy and charging rules", [{ oem: "Huawei", criticality: 5, note: "Restricted-vendor monitoring programme" }]],
  ["Core Network", "IMS", 4, 1.15, "VoLTE and emergency calling; regulator-reportable outages"],
  ["Radio Access", "gNodeB CU", 4, 1.1, "5G central unit controlling many radio sites"],
  ["Radio Access", "OSS", 4, 1.05, "Radio operations support; holds credentials to every site"],
  ["Radio Access", "eNodeB", 3, 1.0, "LTE base station controller", [{ oem: "Samsung", criticality: 2, note: "Pilot cluster only, no live subscribers" }]],
  ["Radio Access", "BBU", 3, 1.0, "Baseband unit manager"],
  ["Radio Access", "SON", 2, 0.9, "Self-organising network optimiser; read-mostly"],
  ["Enterprise IT", "Domain controller", 5, 1.3, "Active Directory; compromise means every Windows host"],
  ["Enterprise IT", "Mail server", 4, 1.1, "Exchange and mail relays"],
  ["Enterprise IT", "File server", 3, 1.0, "Departmental shares"],
  ["Enterprise IT", "Workstation", 2, 0.9, "Staff desktops"],
  ["Enterprise IT", "Laptop", 2, 0.9, "Staff laptops"],
  ["Cloud Platform", "Ingress", 4, 1.15, "Public load balancers and Kubernetes ingress"],
  ["Cloud Platform", "K8s node", 3, 1.0, "EKS worker nodes"],
  ["Cloud Platform", "Cloud VM", 3, 1.0, "General-purpose EC2 workloads"],
  ["Billing & BSS", "Charging", 5, 1.25, "Online charging; an outage stops prepaid service"],
  ["Billing & BSS", "Billing", 4, 1.15, "Invoice runs and rating"],
  ["Billing & BSS", "CRM", 3, 1.0, "Customer care; personal data"],
  ["Capital Markets", "Trading", 5, 1.3, "Order entry and blotter; trading-hours SLA"],
  ["Capital Markets", "Settlement", 5, 1.2, "Settlement and wire validation"],
  ["Capital Markets", "Market data", 4, 1.1, "Real-time market data feeds"],
  ["Capital Markets", "Risk engine", 4, 1.1, "Intraday risk calculation"],
];
// AMF, SMF, UPF (new 5G standalone core), CI runner and Mediation are deliberately not in the seed:
// they show up as "New — not classified" until someone classifies them.
export const nodeTypesSlice = createSlice<NodeTypeDef[]>("nodeTypes", () => NT_SEED.map(([lob, name, criticality, impactWeight, description, oemOverrides], i) => ({
  id: `nt-${i + 1}`, name, lob, criticality, impactWeight, description, oemOverrides: oemOverrides ?? [], origin: "catalog",
  updatedAt: iso(40 + (i % 9) * 6), updatedBy: i % 3 === 0 ? "priya.nair@telecomsec.io" : "tapasvi@telecomsec.io",
})));
export const DEFAULT_NODE_POLICY: NodeTypePolicy = {
  lobDefaults: { "Core Network": 4, "Radio Access": 3, "Enterprise IT": 2, "Cloud Platform": 3, "Billing & BSS": 3, "Capital Markets": 4 },
  fallback: 3,
};
export const nodeTypePolicySlice = createSlice<NodeTypePolicy>("nodeTypePolicy", () => ({ ...DEFAULT_NODE_POLICY, lobDefaults: { ...DEFAULT_NODE_POLICY.lobDefaults } }));

/** Criticality pinned on a single asset from the Node types page (wins over the node type). */
export interface AssetCritPin { assetId: string; criticality: CritLevel; note: string; at: string; by: string }
export const assetCritPinsSlice = createSlice<AssetCritPin[]>("assetCritPins", () => []);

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
