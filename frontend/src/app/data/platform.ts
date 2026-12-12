/**
 * OWNER: platform area. Alerts and alert rules, compliance frameworks, integrations, and the
 * small query language (FIND … WITH … THAT …) used by rules and compliance evidence.
 */
import { createSlice, uid } from "./store";
import { assetsSlice, vulnsSlice, casesSlice, findingsSlice, ticketsSlice, workflowsSlice, notificationsSlice, logActivity, type Asset, type Vulnerability, type RemediationCase, type Ticket } from "./core";
import { mulberry32, pick, int, chance, daysAgo, DAY, NOW } from "./rng";

/* =========================================================================================
   Query language
   FIND <Class> [WITH <cond> [AND|OR <cond>]…] [THAT <verb> <Class> [WITH …]]
   Classes: UnifiedDevice, UnifiedIdentity, Asset, UnifiedVulnerability, RemediationCase
   Conditions: field (= != > < >= <= ~=) value   value: 'text' | 123 | true | false | date.now [- N days]
   ========================================================================================= */
export type QClass = "UnifiedDevice" | "UnifiedIdentity" | "Asset" | "UnifiedVulnerability" | "RemediationCase";
export const Q_CLASSES: QClass[] = ["UnifiedDevice", "UnifiedIdentity", "Asset", "UnifiedVulnerability", "RemediationCase"];
export interface QueryCtx { assets: Asset[]; vulns: Vulnerability[]; cases: RemediationCase[] }
export interface QueryResult { ok: true; cls: QClass; count: number; ids: string[]; assetIds: string[]; vulnIds: string[]; caseIds: string[] }
export interface QueryError { ok: false; error: string }

type Op = "=" | "!=" | ">" | "<" | ">=" | "<=" | "~=";
interface Cond { field: string; op: Op; value: string | number | boolean | null }
interface Clause { cls: QClass; groups: Cond[][] } // OR of AND-groups

function hashNum(s: string) { let h = 2166136261; for (const ch of s) { h ^= ch.charCodeAt(0); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967296; }
/** Virtual field: days since an identity's credential was last rotated (deterministic per id). */
export function lastRotated(a: Asset) { return new Date(NOW - Math.round(5 + hashNum(a.id) * 360) * DAY).toISOString(); }

function parseValue(raw: string): Cond["value"] {
  const t = raw.trim();
  if (/^'.*'$|^".*"$/.test(t)) return t.slice(1, -1);
  if (t === "true") return true;
  if (t === "false") return false;
  if (t === "null" || t === "undefined") return null;
  const dm = t.match(/^date\.now(?:\s*([-+])\s*(\d+(?:\.\d+)?)\s*(day|days|hour|hours|week|weeks)?)?$/i);
  if (dm) {
    const n = dm[2] ? Number(dm[2]) * (/week/i.test(dm[3] ?? "") ? 7 : /hour/i.test(dm[3] ?? "") ? 1 / 24 : 1) : 0;
    return NOW + (dm[1] === "+" ? 1 : -1) * n * DAY;
  }
  if (/^-?\d+(\.\d+)?$/.test(t)) return Number(t);
  return t;
}
function parseConds(s: string): Cond[][] {
  return s.split(/\s+OR\s+/i).map((grp) => grp.split(/\s+AND\s+/i).map((c) => {
    const m = c.trim().match(/^([A-Za-z_][\w.]*)\s*(!=|>=|<=|~=|=|>|<)\s*(.+)$/);
    if (!m) throw new Error(`Cannot read condition "${c.trim()}"`);
    return { field: m[1], op: m[2] as Op, value: parseValue(m[3]) };
  }));
}
function parseClass(s: string): QClass {
  const c = Q_CLASSES.find((k) => k.toLowerCase() === s.trim().toLowerCase());
  if (!c) throw new Error(`Unknown class "${s.trim()}". Use ${Q_CLASSES.join(", ")}`);
  return c;
}
function parseClause(s: string): Clause {
  const m = s.trim().match(/^(\w+)(?:\s+WITH\s+([\s\S]+))?$/i);
  if (!m) throw new Error("Expected a class name, optionally followed by WITH conditions");
  return { cls: parseClass(m[1]), groups: m[2] ? parseConds(m[2]) : [] };
}
export function parseQuery(q: string): { main: Clause; rel?: Clause } {
  const text = q.replace(/\s+/g, " ").trim();
  const m = text.match(/^FIND\s+([\s\S]+?)(?:\s+THAT\s+(?:HAS|AFFECTS|RELATES TO|IMPACTS|EXPLOITS|OWNS)\s+([\s\S]+))?$/i);
  if (!m) throw new Error("Queries start with FIND, e.g. FIND UnifiedDevice WITH public = true");
  return { main: parseClause(m[1]), rel: m[2] ? parseClause(m[2]) : undefined };
}

function fieldOf(rec: Record<string, unknown>, field: string): unknown {
  if (field === "lastRotated" && "nhi" in rec) return lastRotated(rec as unknown as Asset);
  if (field === "assetCount" && Array.isArray(rec.assetIds)) return (rec.assetIds as unknown[]).length;
  return field.split(".").reduce<unknown>((o, k) => (o && typeof o === "object" ? (o as Record<string, unknown>)[k] : undefined), rec);
}
function cmp(actual: unknown, op: Op, value: Cond["value"]): boolean {
  if (Array.isArray(actual)) {
    const has = actual.some((x) => String(x).toLowerCase() === String(value).toLowerCase());
    if (op === "=") return has;
    if (op === "!=") return !has;
    if (op === "~=") return actual.some((x) => String(x).toLowerCase().includes(String(value).toLowerCase()));
    return false;
  }
  if (value === null) return op === "=" ? actual == null : op === "!=" ? actual != null : false;
  let a: unknown = actual;
  if (typeof value === "number" && typeof a === "string" && /^\d{4}-\d\d-\d\d/.test(a)) a = new Date(a).getTime();
  if (op === "~=") return String(a ?? "").toLowerCase().includes(String(value).toLowerCase());
  if (typeof value === "boolean") { const b = a === true || a === "true"; return op === "=" ? b === value : op === "!=" ? b !== value : false; }
  if (op === "=") return typeof value === "string" ? String(a ?? "").toLowerCase() === value.toLowerCase() : a === value;
  if (op === "!=") return typeof value === "string" ? String(a ?? "").toLowerCase() !== value.toLowerCase() : a !== value;
  if (a == null) return false;
  const x = typeof value === "number" ? Number(a) : String(a);
  const y = value as number | string;
  return op === ">" ? x > y : op === "<" ? x < y : op === ">=" ? x >= y : x <= y;
}
function matches(rec: unknown, groups: Cond[][]) {
  if (!groups.length) return true;
  const r = rec as Record<string, unknown>;
  return groups.some((g) => g.every((c) => cmp(fieldOf(r, c.field), c.op, c.value)));
}
function pool(cls: QClass, ctx: QueryCtx): { id: string }[] {
  switch (cls) {
    case "UnifiedDevice": return ctx.assets.filter((a) => a.class === "UnifiedDevice");
    case "UnifiedIdentity": return ctx.assets.filter((a) => a.class === "UnifiedIdentity");
    case "Asset": return ctx.assets;
    case "UnifiedVulnerability": return ctx.vulns;
    case "RemediationCase": return ctx.cases;
  }
}
const isAssetCls = (c: QClass) => c === "UnifiedDevice" || c === "UnifiedIdentity" || c === "Asset";

/** Evaluate a query against the live data. Never throws. */
export function runQuery(q: string, ctx: QueryCtx): QueryResult | QueryError {
  try {
    const { main, rel } = parseQuery(q);
    let primary = pool(main.cls, ctx).filter((r) => matches(r, main.groups));
    const related = new Set<string>();
    if (rel) {
      const relSet = pool(rel.cls, ctx).filter((r) => matches(r, rel.groups));
      const relIds = new Set(relSet.map((r) => r.id));
      const linked = (p: { id: string }): string[] => {
        const pr = p as unknown as Record<string, unknown>;
        if (isAssetCls(main.cls) && (rel.cls === "UnifiedVulnerability" || rel.cls === "RemediationCase"))
          return relSet.filter((r) => ((r as unknown as { assetIds: string[] }).assetIds).includes(p.id)).map((r) => r.id);
        if ((main.cls === "UnifiedVulnerability" || main.cls === "RemediationCase") && isAssetCls(rel.cls))
          return (pr.assetIds as string[]).filter((id) => relIds.has(id));
        if (main.cls === "UnifiedVulnerability" && rel.cls === "RemediationCase") return pr.caseId && relIds.has(pr.caseId as string) ? [pr.caseId as string] : [];
        if (main.cls === "RemediationCase" && rel.cls === "UnifiedVulnerability") return (pr.vulnIds as string[]).filter((id) => relIds.has(id));
        throw new Error(`No relationship between ${main.cls} and ${rel.cls}`);
      };
      primary = primary.filter((p) => { const l = linked(p); l.forEach((x) => related.add(x)); return l.length > 0; });
    }
    const ids = primary.map((r) => r.id);
    const assetIds = new Set<string>(), vulnIds = new Set<string>(), caseIds = new Set<string>();
    const add = (cls: QClass, list: string[]) => list.forEach((id) => (isAssetCls(cls) ? assetIds : cls === "UnifiedVulnerability" ? vulnIds : caseIds).add(id));
    add(main.cls, ids);
    if (rel) add(rel.cls, [...related]);
    if (main.cls === "RemediationCase" && !rel) primary.forEach((c) => { const rc = c as RemediationCase; rc.vulnIds.forEach((v) => vulnIds.add(v)); rc.assetIds.forEach((a) => assetIds.add(a)); });
    if (main.cls === "UnifiedVulnerability" && !rel) primary.forEach((v) => (v as Vulnerability).assetIds.forEach((a) => assetIds.add(a)));
    return { ok: true, cls: main.cls, count: ids.length, ids, assetIds: [...assetIds], vulnIds: [...vulnIds], caseIds: [...caseIds] };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}
export function currentCtx(): QueryCtx { return { assets: assetsSlice.get(), vulns: vulnsSlice.get(), cases: casesSlice.get() }; }
/** Hook: live query context; memoize results on it. */
export function useQueryCtx(): QueryCtx {
  const assets = assetsSlice.use(); const vulns = vulnsSlice.use(); const cases = casesSlice.use();
  return ctxFor(assets, vulns, cases);
}
let ctxCache: QueryCtx | undefined;
function ctxFor(assets: Asset[], vulns: Vulnerability[], cases: RemediationCase[]) {
  if (ctxCache && ctxCache.assets === assets && ctxCache.vulns === vulns && ctxCache.cases === cases) return ctxCache;
  ctxCache = { assets, vulns, cases };
  return ctxCache;
}
const qCache = new Map<string, { ctx: QueryCtx; r: QueryResult | QueryError }>();
export function cachedQuery(q: string, ctx: QueryCtx) {
  const hit = qCache.get(q);
  if (hit && hit.ctx === ctx) return hit.r;
  const r = runQuery(q, ctx);
  qCache.set(q, { ctx, r });
  return r;
}

/* =========================================================================================
   Alerts
   ========================================================================================= */
export type AlertSeverity = "Critical" | "High" | "Medium" | "Low" | "Info";
export const ALERT_SEVERITIES: AlertSeverity[] = ["Critical", "High", "Medium", "Low", "Info"];
export type Schedule = "hourly" | "daily" | "weekly";
export interface RuleActions { emails: string[]; slackChannel?: string; ticketWorkflowId?: string }
export interface AlertRule {
  id: string; name: string; description: string; query: string; severity: AlertSeverity; schedule: Schedule;
  enabled: boolean; templateId?: string; lastEvaluated?: string; matchCount: number; actions: RuleActions;
  createdAt: string; createdBy: string; history: { at: string; count: number }[];
}
export type AlertStatus = "open" | "acknowledged" | "dismissed";
export interface AlertEvent { id: string; at: string; actor: string; text: string }
export interface Alert {
  id: string; ruleId: string; title: string; severity: AlertSeverity; status: AlertStatus;
  assetIds: string[]; vulnIds: string[]; firstSeen: string; lastSeen: string; snoozedUntil?: string;
  ticketId?: string; acknowledgedBy?: string; events: AlertEvent[];
}

export interface RuleTemplate { id: string; name: string; description: string; query: string; severity: AlertSeverity; schedule: Schedule; icon: string; category: string }
export const RULE_TEMPLATES: RuleTemplate[] = [
  { id: "tpl-kev-exposed", name: "Internet-exposed asset with a KEV vulnerability", category: "Exposure", icon: "globe", severity: "Critical", schedule: "hourly",
    description: "Devices reachable from the internet that carry an open vulnerability listed in the CISA KEV catalog.",
    query: "FIND UnifiedDevice WITH public = true THAT HAS UnifiedVulnerability WITH kev = true AND status != 'resolved'" },
  { id: "tpl-unprotected", name: "Unprotected device", category: "Endpoint", icon: "shield", severity: "High", schedule: "daily",
    description: "Production devices with no EDR or endpoint protection agent reporting in.",
    query: "FIND UnifiedDevice WITH protected = 'Unprotected' AND environment = 'prod'" },
  { id: "tpl-no-mfa", name: "Identity without MFA", category: "Identity", icon: "user", severity: "High", schedule: "daily",
    description: "Human identities that can sign in without multi-factor authentication.",
    query: "FIND UnifiedIdentity WITH nhi = false AND mfa = false" },
  { id: "tpl-nhi-rotation", name: "Privileged NHI not rotated", category: "Identity", icon: "key", severity: "High", schedule: "daily",
    description: "Privileged non-human identities whose credentials have not been rotated in 90 days.",
    query: "FIND UnifiedIdentity WITH nhi = true AND privileged = true AND lastRotated < date.now - 90 days" },
  { id: "tpl-crown-jewel", name: "New critical on crown jewel", category: "Vulnerability", icon: "star", severity: "Critical", schedule: "hourly",
    description: "Critical vulnerabilities first seen in the last 30 days on criticality-5 assets.",
    query: "FIND UnifiedVulnerability WITH severity = 'Critical' AND status != 'resolved' AND firstSeen > date.now - 30 days THAT AFFECTS UnifiedDevice WITH criticality = 5" },
  { id: "tpl-sla-breach", name: "SLA breach on critical case", category: "Remediation", icon: "clock", severity: "Critical", schedule: "daily",
    description: "Critical remediation cases that are still open past their due date.",
    query: "FIND RemediationCase WITH priority = 'Critical' AND status != 'resolved' AND dueDate < date.now" },
  { id: "tpl-unencrypted", name: "Unencrypted production server", category: "Endpoint", icon: "lock", severity: "Medium", schedule: "weekly",
    description: "Production devices that report disk encryption as off.",
    query: "FIND UnifiedDevice WITH encrypted = 'Not encrypted' AND environment = 'prod'" },
  { id: "tpl-ai-public", name: "Internet-exposed AI identity", category: "AI ASM", icon: "bot", severity: "High", schedule: "daily",
    description: "Non-human identities tied to an AI platform that are reachable from the internet.",
    query: "FIND UnifiedIdentity WITH nhi = true AND aiPlatform != null AND public = true" },
];

const ME = "tapasvi@telecomsec.io";

function seedRules(): AlertRule[] {
  const ctx = currentCtx();
  const mk = (t: RuleTemplate, i: number, extra: Partial<AlertRule> = {}): AlertRule => {
    const r = runQuery(t.query, ctx);
    const count = r.ok ? r.count : 0;
    return {
      id: `rule-${i + 1}`, name: t.name, description: t.description, query: t.query, severity: t.severity, schedule: t.schedule, enabled: true,
      templateId: t.id, lastEvaluated: daysAgo(t.schedule === "hourly" ? 0.03 + i * 0.01 : 0.4 + i * 0.1), matchCount: count,
      actions: { emails: ["secops@telecomsec.io"], slackChannel: "#vuln-alerts" }, createdAt: daysAgo(90 - i * 9), createdBy: i % 2 ? "priya.nair@telecomsec.io" : ME,
      history: Array.from({ length: 14 }, (_, d) => ({ at: daysAgo(13 - d), count: Math.max(0, Math.round(count * (0.7 + 0.3 * Math.sin(d + i)) + (d > 10 ? 0 : -1))) })),
      ...extra,
    };
  };
  return [
    mk(RULE_TEMPLATES[0], 0, { actions: { emails: ["secops@telecomsec.io", "priya.nair@telecomsec.io"], slackChannel: "#vuln-alerts", ticketWorkflowId: "wf-uvm" } }),
    mk(RULE_TEMPLATES[4], 1),
    mk(RULE_TEMPLATES[5], 2, { actions: { emails: ["lena.hoffmann@telecomsec.io"], slackChannel: "#remediation" } }),
    mk(RULE_TEMPLATES[1], 3, { actions: { emails: ["maria.lopez@telecomsec.io"] } }),
    mk(RULE_TEMPLATES[2], 4, { actions: { emails: ["iam-team@telecomsec.io"], slackChannel: "#iam" } }),
    mk(RULE_TEMPLATES[3], 5, { actions: { emails: ["iam-team@telecomsec.io"], slackChannel: "#ai-asm" } }),
    mk(RULE_TEMPLATES[6], 6, { enabled: false }),
  ];
}

function seedAlerts(rules: AlertRule[]): Alert[] {
  const ctx = currentCtx();
  const r = mulberry32(77);
  const out: Alert[] = [];
  rules.forEach((rule, i) => {
    const res = runQuery(rule.query, ctx);
    if (!res.ok || !res.count || !rule.enabled) return;
    const first = daysAgo(2 + i * 3.3);
    const status: AlertStatus = i === 3 ? "acknowledged" : "open";
    out.push({
      id: `ALR-${2401 + i}`, ruleId: rule.id, title: rule.name, severity: rule.severity, status,
      assetIds: res.assetIds.slice(0, 200), vulnIds: res.vulnIds.slice(0, 200), firstSeen: first, lastSeen: rule.lastEvaluated ?? daysAgo(0.1),
      acknowledgedBy: status === "acknowledged" ? "maria.lopez@telecomsec.io" : undefined,
      snoozedUntil: i === 2 ? new Date(NOW + 2 * DAY).toISOString() : undefined,
      events: [
        { id: uid("ev"), at: first, actor: "system", text: `Rule matched ${res.count} ${res.cls === "UnifiedVulnerability" ? "vulnerabilities" : res.cls === "RemediationCase" ? "cases" : "entities"}` },
        ...(status === "acknowledged" ? [{ id: uid("ev"), at: daysAgo(1), actor: "maria.lopez@telecomsec.io", text: "acknowledged the alert" }] : []),
        ...(i === 2 ? [{ id: uid("ev"), at: daysAgo(0.5), actor: "lena.hoffmann@telecomsec.io", text: "snoozed for 3 days" }] : []),
      ],
    });
  });
  // a few historical alerts
  const histNames = [
    ["Spike in new critical findings", "High"], ["Expired TLS certificate on edge", "Medium"], ["Telnet enabled on network element", "High"],
    ["Default SNMP community on core router", "High"], ["Unmanaged device joined prod VLAN", "Medium"],
  ] as const;
  const devices = ctx.assets.filter((a) => a.class === "UnifiedDevice");
  histNames.forEach(([t, sev], k) => {
    const assets = Array.from({ length: int(r, 1, 6) }, () => pick(r, devices).id);
    const first = daysAgo(int(r, 8, 40));
    const dismissed = k % 2 === 0;
    out.push({
      id: `ALR-${2380 + k}`, ruleId: "", title: t, severity: sev, status: dismissed ? "dismissed" : "acknowledged",
      assetIds: [...new Set(assets)], vulnIds: chance(r, 0.6) ? [pick(r, ctx.vulns).id] : [], firstSeen: first, lastSeen: daysAgo(int(r, 3, 7)),
      acknowledgedBy: dismissed ? undefined : "sam.chen@telecomsec.io",
      events: [{ id: uid("ev"), at: first, actor: "system", text: "Alert raised by a rule that has since been deleted" }, { id: uid("ev"), at: daysAgo(3), actor: "sam.chen@telecomsec.io", text: dismissed ? "dismissed the alert: expected behaviour" : "acknowledged the alert" }],
    });
  });
  return out;
}

export const alertRulesSlice = createSlice<AlertRule[]>("platform.alertRules", seedRules);
export const alertsSlice = createSlice<Alert[]>("platform.alerts", () => seedAlerts(alertRulesSlice.get()));

export function nextAlertId() {
  const n = Math.max(2400, ...alertsSlice.get().map((a) => Number(a.id.split("-")[1]) || 0)) + 1;
  return `ALR-${n}`;
}
export function addAlertEvent(id: string, text: string, actor = ME) {
  alertsSlice.set((l) => l.map((a) => (a.id === id ? { ...a, events: [...a.events, { id: uid("ev"), at: new Date().toISOString(), actor, text }] } : a)));
}

/** Evaluate a rule now: updates counts, raises or refreshes its alert and fires the rule's actions. */
export function evaluateRule(ruleId: string): { ok: boolean; count: number; error?: string; alertId?: string; ticketId?: string; isNew?: boolean } {
  const rule = alertRulesSlice.get().find((r) => r.id === ruleId);
  if (!rule) return { ok: false, count: 0, error: "Rule not found" };
  const res = runQuery(rule.query, currentCtx());
  const now = new Date().toISOString();
  if (!res.ok) return { ok: false, count: 0, error: res.error };
  alertRulesSlice.set((l) => l.map((r) => (r.id === ruleId ? { ...r, matchCount: res.count, lastEvaluated: now, history: [...r.history.slice(-29), { at: now, count: res.count }] } : r)));
  if (!res.count) return { ok: true, count: 0 };
  const existing = alertsSlice.get().find((a) => a.ruleId === ruleId && a.status !== "dismissed");
  let alertId = existing?.id;
  let isNew = false;
  if (existing) {
    alertsSlice.set((l) => l.map((a) => (a.id === existing.id ? { ...a, assetIds: res.assetIds.slice(0, 200), vulnIds: res.vulnIds.slice(0, 200), lastSeen: now, severity: rule.severity, title: rule.name, events: [...a.events, { id: uid("ev"), at: now, actor: "system", text: `Re-evaluated: ${res.count} matches` }] } : a)));
  } else {
    isNew = true;
    alertId = nextAlertId();
    const a: Alert = { id: alertId, ruleId, title: rule.name, severity: rule.severity, status: "open", assetIds: res.assetIds.slice(0, 200), vulnIds: res.vulnIds.slice(0, 200), firstSeen: now, lastSeen: now, events: [{ id: uid("ev"), at: now, actor: "system", text: `Rule matched ${res.count} entities` }] };
    alertsSlice.set((l) => [a, ...l]);
  }
  // actions
  const via = [rule.actions.emails.length ? `email to ${rule.actions.emails.length}` : "", rule.actions.slackChannel ? `Slack ${rule.actions.slackChannel}` : ""].filter(Boolean).join(" and ");
  if (isNew && via) {
    notificationsSlice.set((l) => [{ id: uid("n"), title: `Alert rule fired: ${rule.name}`, body: `${res.count} matches. Notified via ${via}.`, at: now, read: false, link: "/alerts", tone: rule.severity === "Critical" ? "crit" : rule.severity === "High" ? "high" : "info" }, ...l]);
  }
  let ticketId: string | undefined;
  if (isNew && rule.actions.ticketWorkflowId && alertId) {
    ticketId = createTicketForAlert(alertId, rule.actions.ticketWorkflowId, res.vulnIds, res.assetIds);
  }
  logActivity(`ran alert rule "${rule.name}": ${res.count} matches`, ME, "/alerts/rules");
  return { ok: true, count: res.count, alertId, ticketId, isNew };
}

/** Raise a ticket in the given workflow for an alert (rule action). */
export function createTicketForAlert(alertId: string, workflowId: string, vulnIds: string[], assetIds: string[]): string {
  const alert = alertsSlice.get().find((a) => a.id === alertId);
  const wf = workflowsSlice.get().find((w) => w.id === workflowId);
  const prefix = wf?.project ?? "VMT";
  const n = Math.max(100, ...ticketsSlice.get().filter((t) => t.id.startsWith(prefix + "-")).map((t) => Number(t.id.split("-")[1]) || 0)) + 1;
  const id = `${prefix}-${n}`;
  const assets = assetsSlice.get();
  const names = assetIds.slice(0, 30).map((x) => assets.find((a) => a.id === x)?.displayName ?? x);
  const now = new Date().toISOString();
  const t: Ticket = {
    id, title: `[Alert ${alertId}] ${alert?.title ?? "Alert"}`, workflowId, status: "To Do", priority: alert?.severity === "Critical" ? "Highest" : alert?.severity === "High" ? "High" : "Medium",
    descriptionHtml: `<p>Raised automatically by the alert rule <strong>${alert?.title ?? ""}</strong>.</p><p><strong>Affected assets (${assetIds.length})</strong></p><ul>${names.map((x) => `<li><p>${x}</p></li>`).join("")}</ul>`,
    reporter: ME, vulnIds: vulnIds.slice(0, 50), assetIds: assetIds.slice(0, 50), lob: assets.find((a) => a.id === assetIds[0])?.lob ?? "Core Network",
    createdAt: now, updatedAt: now, comments: [], events: [{ id: uid("e"), at: now, actor: "system", text: `created from alert ${alertId}` }],
  };
  ticketsSlice.set((l) => [t, ...l]);
  alertsSlice.set((l) => l.map((a) => (a.id === alertId ? { ...a, ticketId: id, events: [...a.events, { id: uid("ev"), at: now, actor: "system", text: `created ticket ${id}` }] } : a)));
  return id;
}

/* =========================================================================================
   Compliance
   ========================================================================================= */
export type ReqStatus = "pass" | "fail" | "unknown" | "na";
export const REQ_STATUS_LABEL: Record<ReqStatus, string> = { pass: "Pass", fail: "Fail", unknown: "Unknown", na: "Not applicable" };
export type ReqPriority = "P1" | "P2" | "P3";
export interface Evidence { id: string; at: string; by: string; note: string; fileName?: string }
export interface Requirement {
  id: string; code: string; title: string; description: string; section: string;
  /** Evidence query; when `auto` is on the status follows the query result. */
  query?: string; expect?: "none" | "some"; auto: boolean; status: ReqStatus;
  priority?: ReqPriority; ai?: boolean; notes: string; evidence: Evidence[]; reviewedAt?: string; reviewedBy?: string;
}
export interface Framework {
  id: string; name: string; short: string; description: string; version: string; owner: string; lastReview: string; category: string;
  sections: string[]; requirements: Requirement[];
}

type R = [code: string, title: string, description: string, query?: string, expect?: "none" | "some", opts?: { ai?: boolean; p?: ReqPriority; s?: ReqStatus }];
const Q = {
  inventory: "FIND UnifiedDevice",
  unmanaged: "FIND UnifiedDevice WITH managed = 'Unmanaged'",
  identities: "FIND UnifiedIdentity",
  unprotected: "FIND UnifiedDevice WITH protected = 'Unprotected'",
  unprotectedProd: "FIND UnifiedDevice WITH protected = 'Unprotected' AND environment = 'prod'",
  unencrypted: "FIND UnifiedDevice WITH encrypted = 'Not encrypted'",
  noMfa: "FIND UnifiedIdentity WITH nhi = false AND mfa = false",
  privNoMfa: "FIND UnifiedIdentity WITH nhi = false AND privileged = true AND mfa = false",
  kevOpen: "FIND UnifiedVulnerability WITH kev = true AND status = 'open'",
  kevExposed: "FIND UnifiedDevice WITH public = true THAT HAS UnifiedVulnerability WITH kev = true AND status != 'resolved'",
  critOld: "FIND UnifiedVulnerability WITH severity = 'Critical' AND status != 'resolved' AND firstSeen < date.now - 30 days",
  highOld: "FIND UnifiedVulnerability WITH severity = 'High' AND status != 'resolved' AND firstSeen < date.now - 90 days",
  eol: "FIND UnifiedVulnerability WITH title ~= 'Unsupported operating system' AND status != 'resolved'",
  telnet: "FIND UnifiedVulnerability WITH title ~= 'Telnet' AND status != 'resolved'",
  snmp: "FIND UnifiedVulnerability WITH title ~= 'SNMP' AND status != 'resolved'",
  tls: "FIND UnifiedVulnerability WITH title ~= 'TLS' AND status != 'resolved'",
  ssh: "FIND UnifiedVulnerability WITH title ~= 'SSH' AND status != 'resolved'",
  signalling: "FIND UnifiedVulnerability WITH title ~= 'GTP' AND status != 'resolved' OR title ~= 'Diameter' AND status != 'resolved' OR title ~= 'SS7' AND status != 'resolved'",
  slaBreach: "FIND RemediationCase WITH status != 'resolved' AND dueDate < date.now",
  critCaseBreach: "FIND RemediationCase WITH priority = 'Critical' AND status != 'resolved' AND dueDate < date.now",
  exposed: "FIND UnifiedDevice WITH public = true",
  scanned: "FIND UnifiedVulnerability",
  nhi: "FIND UnifiedIdentity WITH nhi = true",
  nhiUnmanaged: "FIND UnifiedIdentity WITH nhi = true AND managed = 'Unmanaged'",
  nhiPrivRot: "FIND UnifiedIdentity WITH nhi = true AND privileged = true AND lastRotated < date.now - 90 days",
  aiPriv: "FIND UnifiedIdentity WITH nhi = true AND aiPlatform != null AND privileged = true",
  aiPublic: "FIND UnifiedIdentity WITH nhi = true AND aiPlatform != null AND public = true",
  aiUnprot: "FIND UnifiedIdentity WITH nhi = true AND aiPlatform != null AND protected = 'Unprotected'",
  secrets: "FIND UnifiedIdentity WITH nhiType = 'secret' AND lastRotated < date.now - 180 days",
  oauth: "FIND UnifiedIdentity WITH nhiType = 'oauth_app' AND privileged = true",
  crownCrit: "FIND UnifiedVulnerability WITH severity = 'Critical' AND status != 'resolved' THAT AFFECTS UnifiedDevice WITH criticality = 5",
};

const FW_SEED: { id: string; name: string; short: string; version: string; category: string; owner: string; description: string; scope?: string; sections: [string, R[]][] }[] = [
  { id: "ai-asm-nhi", name: "AI Attack Surface Management (AI-ASM) — NHI Governance Framework", short: "AI-ASM NHI", version: "1.0", category: "AI security", owner: "zara.ahmed@telecomsec.io",
    description: "Governance controls for non-human identities used by AI agents, copilots and model platforms.",
    sections: [
      ["Inventory", [
        ["NHI-1.1", "Maintain an inventory of non-human identities", "Every service account, bot, OAuth app, role and secret used by AI workloads is discovered and attributed to an owner.", Q.nhi, "some", { ai: true, p: "P2" }],
        ["NHI-1.2", "All AI NHIs are managed", "AI platform identities are provisioned through the identity governance process; no shadow credentials.", Q.nhiUnmanaged, "none", { ai: true, p: "P1" }],
      ]],
      ["Least privilege", [
        ["NHI-2.1", "AI identities do not hold standing privileged access", "Privileged scopes for AI agents are granted just-in-time and expire.", Q.aiPriv, "none", { ai: true, p: "P1" }],
        ["NHI-2.2", "OAuth apps request minimum scopes", "Third-party AI OAuth apps with admin consent are reviewed quarterly.", Q.oauth, "none", { ai: true, p: "P2" }],
      ]],
      ["Credential hygiene", [
        ["NHI-3.1", "Privileged NHI credentials rotate within 90 days", "Keys and tokens for privileged non-human identities are rotated at least every 90 days.", Q.nhiPrivRot, "none", { ai: true, p: "P1" }],
        ["NHI-3.2", "Static secrets rotate within 180 days", "Long-lived secrets used by AI pipelines are rotated or replaced by workload identity.", Q.secrets, "none", { ai: true, p: "P2" }],
      ]],
      ["Exposure", [
        ["NHI-4.1", "AI identities are not reachable from the internet", "Endpoints that accept AI identity credentials are not exposed without an allow list.", Q.aiPublic, "none", { ai: true, p: "P1" }],
        ["NHI-4.2", "AI workloads are protected by runtime controls", "Hosts running AI agents report an EDR or runtime protection sensor.", Q.aiUnprot, "none", { ai: true, p: "P3" }],
        ["NHI-4.4", "AI agent actions are attributable to a human owner", "Every AI agent identity has a named human sponsor recorded in the inventory.", undefined, undefined, { ai: true, s: "pass" }],
        ["NHI-4.3", "Prompt and data-flow logging is enabled", "Requests from AI agents to data stores are logged and retained for 12 months.", undefined, undefined, { ai: true, s: "unknown" }],
      ]],
    ] },
  { id: "cis-v8", name: "CIS Critical Security Controls v8", short: "CIS v8", version: "8.0", category: "Security baseline", owner: "tapasvi@telecomsec.io",
    description: "The CIS Controls Implementation Group 2 safeguards, mapped to asset and vulnerability data.",
    sections: [
      ["1. Inventory and Control of Enterprise Assets", [
        ["1.1", "Establish and maintain a detailed enterprise asset inventory", "Maintain an accurate, up-to-date inventory of all enterprise assets with the potential to store or process data.", Q.inventory, "some"],
        ["1.2", "Address unauthorized assets", "Ensure that a process exists to address unauthorized (unmanaged) assets on a weekly basis.", Q.unmanaged, "none", { p: "P2" }],
      ]],
      ["3. Data Protection", [
        ["3.6", "Encrypt data on end-user devices", "Encrypt data on end-user devices containing sensitive data.", Q.unencrypted, "none", { p: "P3" }],
        ["3.10", "Encrypt sensitive data in transit", "Encrypt sensitive data in transit using TLS 1.2 or later with strong cipher suites.", Q.tls, "none", { p: "P3" }],
      ]],
      ["4. Secure Configuration", [
        ["4.1", "Establish and maintain a secure configuration process", "Document secure configuration baselines for enterprise assets and software.", undefined, undefined, { s: "pass" }],
        ["4.8", "Uninstall or disable unnecessary services", "Disable services such as Telnet and default SNMP communities on enterprise assets.", Q.telnet, "none", { p: "P2" }],
      ]],
      ["5. Account Management", [
        ["5.4", "Restrict administrator privileges to dedicated accounts", "Privileged accounts are separate from day-to-day accounts and require MFA.", Q.privNoMfa, "none", { p: "P1", ai: true }],
        ["5.5", "Establish and maintain an inventory of service accounts", "Service accounts are inventoried with owner, purpose and review date.", Q.nhi, "some", { ai: true }],
      ]],
      ["6. Access Control Management", [
        ["6.3", "Require MFA for externally-exposed applications", "Enforce MFA on all externally-exposed enterprise or third-party applications.", Q.noMfa, "none", { p: "P1" }],
        ["6.5", "Require MFA for administrative access", "Require MFA for all administrative access accounts.", Q.privNoMfa, "none", { p: "P1" }],
      ]],
      ["7. Continuous Vulnerability Management", [
        ["7.1", "Establish a vulnerability management process", "A documented process with owners, SLAs and exception handling exists and is reviewed annually.", undefined, undefined, { s: "pass" }],
        ["7.5", "Perform automated vulnerability scans of internal assets", "Scan internal enterprise assets at least quarterly with authenticated scans.", Q.scanned, "some"],
        ["7.7", "Remediate detected vulnerabilities", "Remediate detected vulnerabilities within the documented SLA.", Q.slaBreach, "none", { p: "P1" }],
      ]],
      ["14. Security Awareness", [
        ["14.1", "Establish and maintain a security awareness program", "Workforce members complete security awareness training at hire and annually.", undefined, undefined, { s: "pass" }],
        ["14.2", "Train workforce to recognize social engineering", "Phishing simulations run quarterly with targeted follow-up training.", undefined, undefined, { s: "pass" }],
      ]],
      ["10. Malware Defenses", [
        ["10.1", "Deploy and maintain anti-malware software", "Deploy and maintain anti-malware or EDR on all enterprise assets.", Q.unprotected, "none", { p: "P2" }],
      ]],
    ] },
  { id: "nist-csf-2", name: "NIST Cybersecurity Framework 2.0", short: "NIST CSF 2.0", version: "2.0", category: "Risk framework", owner: "priya.nair@telecomsec.io",
    description: "Govern, Identify, Protect, Detect, Respond and Recover outcomes with linked evidence.",
    sections: [
      ["GV — Govern", [
        ["GV.RM-01", "Risk management objectives are established", "Risk appetite and tolerance statements are approved by leadership.", undefined, undefined, { s: "pass" }],
        ["GV.OC-01", "Organizational mission is understood", "The organizational mission is understood and informs cybersecurity risk management.", undefined, undefined, { s: "pass" }],
        ["GV.RR-02", "Roles and responsibilities are established", "Cybersecurity roles, responsibilities and authorities are established and communicated.", undefined, undefined, { s: "pass" }],
        ["GV.SC-07", "Supplier risks are understood and managed", "OEM and MSP partners have remediation SLAs and a named escalation contact.", undefined, undefined, { s: "unknown" }],
      ]],
      ["ID — Identify", [
        ["ID.AM-01", "Inventories of hardware are maintained", "Hardware managed by the organization is inventoried.", Q.inventory, "some"],
        ["ID.AM-02", "Inventories of software and services are maintained", "Software, services and systems, including non-human identities, are inventoried.", Q.nhi, "some", { ai: true }],
        ["ID.RA-01", "Vulnerabilities in assets are identified and recorded", "Vulnerabilities are identified, validated and recorded.", Q.scanned, "some"],
        ["ID.RA-08", "Processes for receiving and responding to disclosures exist", "KEV-listed vulnerabilities are triaged within 48 hours.", Q.kevOpen, "none", { p: "P1" }],
      ]],
      ["PR — Protect", [
        ["PR.AA-01", "Identities and credentials are managed", "Identities and credentials for authorized users, services and hardware are managed.", Q.nhiPrivRot, "none", { ai: true, p: "P1" }],
        ["PR.AA-03", "Users, services and hardware are authenticated", "Human users authenticate with phishing-resistant MFA.", Q.noMfa, "none", { p: "P1" }],
        ["PR.DS-01", "Data at rest is protected", "Confidentiality and integrity of data at rest are protected.", Q.unencrypted, "none", { p: "P3" }],
        ["PR.PS-02", "Software is maintained, replaced and removed", "End-of-life operating systems are replaced or isolated.", Q.eol, "none", { p: "P2" }],
      ]],
      ["DE — Detect", [
        ["DE.CM-09", "Computing hardware and software are monitored", "EDR sensors report from all production hosts.", Q.unprotectedProd, "none", { p: "P2" }],
      ]],
      ["RS — Respond", [
        ["RS.MI-02", "Incidents are eradicated", "Critical remediation cases close within the SLA.", Q.critCaseBreach, "none", { p: "P1" }],
      ]],
    ] },
  { id: "iso-27001-2022", name: "ISO/IEC 27001:2022 Annex A", short: "ISO 27001", version: "2022", category: "Certification", owner: "maria.lopez@telecomsec.io",
    description: "Annex A controls in scope for the TelecomSec ISMS certification.",
    sections: [
      ["A.5 Organizational controls", [
        ["A.5.9", "Inventory of information and other associated assets", "An inventory of information and associated assets, including owners, is maintained.", Q.inventory, "some"],
        ["A.5.15", "Access control", "Rules to control physical and logical access are established based on business requirements.", undefined, undefined, { s: "pass" }],
        ["A.5.17", "Authentication information", "Allocation and management of authentication information is controlled.", Q.nhiPrivRot, "none", { ai: true, p: "P2" }],
        ["A.5.1", "Policies for information security", "An information security policy and topic-specific policies are approved, published and reviewed.", undefined, undefined, { s: "pass" }],
        ["A.5.24", "Incident management planning and preparation", "Roles and procedures for managing security incidents are defined and exercised.", undefined, undefined, { s: "pass" }],
        ["A.5.30", "ICT readiness for business continuity", "ICT continuity is planned, implemented and tested against business continuity objectives.", undefined, undefined, { s: "pass" }],
        ["A.5.23", "Information security for use of cloud services", "Processes for acquisition, use and exit from cloud services are established.", undefined, undefined, { s: "unknown" }],
      ]],
      ["A.8 Technological controls", [
        ["A.8.1", "User end point devices", "Information stored on, processed by or accessible via user end point devices is protected.", Q.unencrypted, "none", { p: "P3" }],
        ["A.8.2", "Privileged access rights", "The allocation and use of privileged access rights is restricted and managed.", Q.aiPriv, "none", { ai: true, p: "P1" }],
        ["A.8.5", "Secure authentication", "Secure authentication technologies and procedures are implemented.", Q.noMfa, "none", { p: "P1" }],
        ["A.8.7", "Protection against malware", "Protection against malware is implemented and supported by user awareness.", Q.unprotected, "none", { p: "P2" }],
        ["A.8.8", "Management of technical vulnerabilities", "Information about technical vulnerabilities is obtained, exposure evaluated and measures taken.", Q.critOld, "none", { p: "P1" }],
        ["A.8.20", "Networks security", "Networks and network devices are secured, managed and controlled.", Q.signalling, "none", { p: "P2" }],
        ["A.8.24", "Use of cryptography", "Rules for the effective use of cryptography are defined and implemented.", Q.tls, "none", { p: "P3" }],
      ]],
    ] },
  { id: "pci-dss-4", name: "PCI DSS v4.0", short: "PCI DSS", version: "4.0", category: "Regulatory", owner: "lena.hoffmann@telecomsec.io", scope: "Billing & BSS",
    description: "Requirements for the cardholder data environment of Billing & BSS.",
    sections: [
      ["Req 2 — Secure configurations", [
        ["2.2.4", "Only necessary services are enabled", "Only necessary services, protocols and daemons are enabled; insecure services are disabled.", Q.telnet, "none", { p: "P2" }],
        ["2.2.7", "Non-console administrative access is encrypted", "All non-console administrative access is encrypted using strong cryptography.", Q.ssh, "none", { p: "P3" }],
      ]],
      ["Req 12 — Policies and programs", [
        ["12.1.1", "Information security policy is established", "An overall information security policy is established, published, maintained and disseminated.", undefined, undefined, { s: "pass" }],
        ["12.6.1", "Security awareness program", "A formal security awareness program makes all personnel aware of the security policy.", undefined, undefined, { s: "pass" }],
        ["12.10.1", "Incident response plan exists", "An incident response plan exists and is ready to be activated in the event of a suspected breach.", undefined, undefined, { s: "pass" }],
      ]],
      ["Req 5 — Anti-malware", [
        ["5.2.1", "Anti-malware is deployed on all system components", "An anti-malware solution is deployed on all system components except those evaluated as not at risk.", Q.unprotected, "none", { p: "P2" }],
      ]],
      ["Req 6 — Secure systems and software", [
        ["6.3.1", "Security vulnerabilities are identified and managed", "New vulnerabilities are identified using reputable sources and assigned a risk ranking.", Q.scanned, "some"],
        ["6.3.3", "Critical patches are installed within one month", "Critical or high security patches are installed within one month of release.", Q.critOld, "none", { p: "P1" }],
      ]],
      ["Req 8 — Identify and authenticate", [
        ["8.4.2", "MFA for all access into the CDE", "MFA is implemented for all non-console access into the cardholder data environment.", Q.noMfa, "none", { p: "P1" }],
        ["8.6.3", "Passwords for system accounts are protected and rotated", "Passwords and passphrases for application and system accounts are changed periodically.", Q.nhiPrivRot, "none", { ai: true, p: "P1" }],
      ]],
      ["Req 11 — Test security regularly", [
        ["11.3.1", "Internal vulnerability scans are performed quarterly", "High-risk and critical vulnerabilities are resolved and rescans confirm it.", Q.kevOpen, "none", { p: "P1" }],
        ["11.3.2", "External vulnerability scans are performed quarterly", "An ASV performs external scans; internet-exposed KEV findings are resolved.", Q.kevExposed, "none", { p: "P1" }],
      ]],
    ] },
  { id: "soc2", name: "SOC 2 — Trust Services Criteria", short: "SOC 2", version: "2017 (rev. 2022)", category: "Attestation", owner: "sam.chen@telecomsec.io", scope: "Cloud Platform",
    description: "Security, availability and confidentiality criteria for the Cloud Platform attestation.",
    sections: [
      ["CC6 — Logical and physical access", [
        ["CC6.1", "Logical access security software and infrastructure", "The entity implements logical access security measures to protect against threats.", Q.noMfa, "none", { p: "P1" }],
        ["CC6.2", "User registration and authorization", "Prior to issuing credentials, the entity registers and authorizes new users and services.", Q.nhiUnmanaged, "none", { ai: true, p: "P2" }],
        ["CC6.3", "Role-based access and least privilege", "The entity authorizes, modifies or removes access based on roles and least privilege.", Q.aiPriv, "none", { ai: true, p: "P2" }],
        ["CC6.8", "Prevent or detect unauthorized software", "Controls prevent or detect the introduction of unauthorized or malicious software.", Q.unprotectedProd, "none", { p: "P2" }],
      ]],
      ["CC7 — System operations", [
        ["CC7.1", "Detection of configuration changes and vulnerabilities", "The entity uses detection and monitoring procedures to identify vulnerabilities.", Q.scanned, "some"],
        ["CC7.2", "Monitoring of system components", "System components are monitored for anomalies indicative of malicious acts.", undefined, undefined, { s: "pass" }],
        ["CC7.4", "Incident response", "The entity responds to identified security incidents by executing a defined program.", undefined, undefined, { s: "pass" }],
      ]],
      ["CC8 — Change management", [
        ["CC8.1", "Changes are authorized, tested and approved", "Patches to production follow the change advisory process.", undefined, undefined, { s: "pass" }],
      ]],
    ] },
  { id: "dora", name: "DORA — Digital Operational Resilience Act (EU) 2022", short: "DORA", version: "2022/2554", category: "Regulatory", owner: "raj.torres@telecomsec.io", scope: "Capital Markets",
    description: "ICT risk management obligations for the Capital Markets line of business.",
    sections: [
      ["Art. 8 — Identification", [
        ["Art. 8(1)", "Identify and classify ICT-supported business functions and assets", "All ICT assets supporting critical functions are identified, classified and documented.", Q.inventory, "some"],
        ["Art. 8(7)", "Assess ICT third-party dependencies", "Dependencies on ICT third-party service providers, including AI services, are mapped.", Q.nhi, "some", { ai: true }],
      ]],
      ["Art. 9 — Protection and prevention", [
        ["Art. 9(2)", "Ensure security of means of transfer of data", "ICT solutions ensure the resilience, continuity and availability of ICT systems.", Q.tls, "none", { p: "P3" }],
        ["Art. 9(4)(c)", "Strong authentication mechanisms", "Implement policies that limit access to ICT assets and use strong authentication.", Q.privNoMfa, "none", { p: "P1", ai: true }],
        ["Art. 9(4)(e)", "Patching and updates", "Documented policies for patches and updates are implemented.", Q.crownCrit, "none", { p: "P1" }],
      ]],
      ["Art. 10 — Detection", [
        ["Art. 10(1)", "Detect anomalous activities", "Mechanisms promptly detect anomalous activities, including ICT network performance issues.", Q.unprotectedProd, "none", { p: "P2" }],
      ]],
      ["Art. 11 — Response and recovery", [
        ["Art. 11(1)", "ICT business continuity policy", "A comprehensive ICT business continuity policy is in place and tested annually.", undefined, undefined, { s: "pass" }],
        ["Art. 12(1)", "Backup policies and restoration", "Backup policies specify scope and frequency; restoration is tested.", undefined, undefined, { s: "pass" }],
      ]],
      ["Art. 25 — Testing", [
        ["Art. 25(1)", "Vulnerability assessments and scans", "The digital operational resilience testing programme includes vulnerability assessments.", Q.scanned, "some"],
      ]],
    ] },
  { id: "gsma-nesas", name: "GSMA NESAS / 3GPP SCAS", short: "NESAS / SCAS", version: "NESAS 2.0 · TS 33.117", category: "Telecom", owner: "dan.okafor@telecomsec.io", scope: "Core Network",
    description: "Network equipment security assurance for 4G/5G core and RAN elements (3GPP TS 33.117 and node-specific SCAS).",
    sections: [
      ["TS 33.117 §4.2.3 — Protecting data and information", [
        ["4.2.3.2.2", "Protect data in transfer", "Network product management and signalling interfaces use TLS or IPsec.", Q.signalling, "none", { p: "P1" }],
        ["4.2.3.4.4", "Authentication attempt policy", "Brute-force protection is enforced on all management interfaces.", undefined, undefined, { s: "unknown" }],
      ]],
      ["TS 33.117 §4.3 — Technical baseline", [
        ["4.3.2.1", "Unused functions are disabled", "Unused services such as Telnet and FTP are disabled on network functions.", Q.telnet, "none", { p: "P2" }],
        ["4.3.2.4", "No unused software", "Unsupported or end-of-life software is removed from network products.", Q.eol, "none", { p: "P2" }],
        ["4.3.2.6", "SNMP default credentials are changed", "Default SNMP community strings are removed; SNMPv3 with authPriv is used.", Q.snmp, "none", { p: "P2" }],
      ]],
      ["TS 33.117 §4.2.4 — Logging", [
        ["4.2.3.6.1", "Security event logging", "Security events are logged with timestamp, source and outcome.", undefined, undefined, { s: "pass" }],
        ["4.2.3.6.2", "Log transfer to a centralized storage", "Security logs are forwarded to central storage over a protected channel.", undefined, undefined, { s: "pass" }],
      ]],
      ["Node SCAS — MME / AMF / SMF / UPF", [
        ["33.512-4.2", "AMF NAS integrity protection", "NAS signalling integrity algorithm selection follows the configured priority list.", undefined, undefined, { s: "pass" }],
        ["33.513-4.2", "UPF user-plane confidentiality on N3", "User-plane traffic on N3 is protected with IPsec.", undefined, undefined, { s: "na" }],
        ["NESAS-VC", "Vendor vulnerability remediation within agreed SLA", "OEM-supplied network elements receive patches for critical vulnerabilities within the agreed SLA.", Q.critOld, "none", { p: "P1" }],
      ]],
    ] },
];

/** Restrict a query's main clause to one line of business (frameworks scoped to part of the estate). */
function scopeQuery(q: string, lob: string): string {
  if (/^FIND\s+RemediationCase/i.test(q)) return q;
  const cond = `lob = '${lob}'`;
  const [main, rel] = q.split(/\s+(?=THAT\s)/);
  const scoped = /\sWITH\s/i.test(main) ? main.split(/\s+OR\s+/).map((g) => `${g} AND ${cond}`).join(" OR ") : `${main} WITH ${cond}`;
  return rel ? `${scoped} ${rel}` : scoped;
}

function seedFrameworks(): Framework[] {
  const r = mulberry32(4242);
  return FW_SEED.map((f, fi) => {
    const reqs: Requirement[] = [];
    f.sections.forEach(([section, list]) => list.forEach(([code, title, description, query, expect, o]) => {
      reqs.push({
        id: `${f.id}-${code.replace(/[^A-Za-z0-9]+/g, "-").replace(/-+$/, "").toLowerCase()}`, code, title, description, section,
        query: query && f.scope ? scopeQuery(query, f.scope) : query, expect, auto: !!query, status: o?.s ?? "unknown", priority: o?.p, ai: o?.ai, notes: "",
        evidence: chance(r, 0.35) ? [{ id: uid("evd"), at: daysAgo(int(r, 5, 80)), by: f.owner, note: pick(r, ["Screenshot of the policy page from the GRC tool.", "Quarterly access review sign-off.", "Change ticket CHG-4471 with CAB approval.", "Scanner coverage report exported from Tenable.sc.", "Vendor attestation letter."]), fileName: chance(r, 0.5) ? pick(r, ["access-review-q3.pdf", "policy-v4.docx", "coverage-report.csv", "cab-minutes.pdf"]) : undefined }] : [],
        reviewedAt: chance(r, 0.55) ? daysAgo(int(r, 3, 120)) : undefined, reviewedBy: f.owner,
      });
    }));
    return { id: f.id, name: f.name, short: f.short, description: f.description, version: f.version, category: f.category, owner: f.owner, lastReview: daysAgo(6 + fi * 9), sections: f.sections.map((s) => s[0]), requirements: reqs };
  });
}
export const frameworksSlice = createSlice<Framework[]>("platform.frameworks", seedFrameworks);

/** Effective status: follows the evidence query when `auto` is on. */
export function reqStatus(req: Requirement, ctx: QueryCtx): { status: ReqStatus; count?: number; error?: string } {
  if (!req.query) return { status: req.status };
  const r = cachedQuery(req.query, ctx);
  if (!r.ok) return { status: req.auto ? "unknown" : req.status, error: r.error };
  if (!req.auto) return { status: req.status, count: r.count };
  const pass = req.expect === "some" ? r.count > 0 : r.count === 0;
  return { status: pass ? "pass" : "fail", count: r.count };
}
export function frameworkStats(f: Framework, ctx: QueryCtx) {
  const st = f.requirements.map((q) => ({ q, ...reqStatus(q, ctx) }));
  const applicable = st.filter((s) => s.status !== "na");
  const pass = st.filter((s) => s.status === "pass").length;
  const fail = st.filter((s) => s.status === "fail").length;
  const unknown = st.filter((s) => s.status === "unknown").length;
  return { total: f.requirements.length, applicable: applicable.length, pass, fail, unknown, na: st.length - applicable.length, pct: applicable.length ? Math.round((pass / applicable.length) * 100) : 0, rows: st };
}

/* =========================================================================================
   Integrations
   ========================================================================================= */
export interface IntegrationDef { id: string; name: string; category: string; vendor: string; color: string; description: string; classes: string[]; fields: { key: string; label: string; secret?: boolean; placeholder?: string }[]; regions?: string[] }
export const INTEGRATION_CATEGORIES = ["Vulnerability scanners", "EDR", "Cloud", "Identity", "Ticketing", "Code", "Threat intel", "Messaging"];
const KEY = (l = "API key") => ({ key: "apiKey", label: l, secret: true, placeholder: "••••••••••••••••" });
export const INTEGRATIONS: IntegrationDef[] = [
  { id: "tenable-io", name: "Tenable.io", vendor: "Tenable", category: "Vulnerability scanners", color: "#0b5bd3", description: "Cloud vulnerability scanning and agent findings.", classes: ["UnifiedDevice", "Finding", "UnifiedVulnerability"], fields: [{ key: "accessKey", label: "Access key" }, { key: "secretKey", label: "Secret key", secret: true }], regions: ["US", "EU", "APAC"] },
  { id: "tenable-sc", name: "Tenable.sc", vendor: "Tenable", category: "Vulnerability scanners", color: "#14388f", description: "On-premises Security Center repositories and scan results.", classes: ["UnifiedDevice", "Finding"], fields: [{ key: "url", label: "Server URL", placeholder: "https://tenablesc.corp.local" }, { key: "accessKey", label: "Access key" }, { key: "secretKey", label: "Secret key", secret: true }] },
  { id: "qualys", name: "Qualys", vendor: "Qualys", category: "Vulnerability scanners", color: "#d9282f", description: "VMDR host detections and knowledge base.", classes: ["UnifiedDevice", "Finding", "UnifiedVulnerability"], fields: [{ key: "username", label: "Username" }, { key: "password", label: "Password", secret: true }], regions: ["US1", "US2", "EU1", "IN1"] },
  { id: "rapid7", name: "Rapid7", vendor: "Rapid7", category: "Vulnerability scanners", color: "#e85e26", description: "InsightVM assets and vulnerability findings.", classes: ["UnifiedDevice", "Finding"], fields: [KEY()], regions: ["us", "eu", "ap", "ca"] },
  { id: "crowdstrike", name: "CrowdStrike", vendor: "CrowdStrike", category: "EDR", color: "#e01e1e", description: "Falcon hosts, Spotlight vulnerabilities and sensor status.", classes: ["UnifiedDevice", "Finding", "UnifiedVulnerability"], fields: [{ key: "clientId", label: "Client ID" }, { key: "secret", label: "Client secret", secret: true }], regions: ["us-1", "us-2", "eu-1", "us-gov-1"] },
  { id: "sentinelone", name: "SentinelOne", vendor: "SentinelOne", category: "EDR", color: "#6b2fd9", description: "Singularity agents, application inventory and risks.", classes: ["UnifiedDevice", "Finding"], fields: [{ key: "url", label: "Console URL", placeholder: "https://usea1.sentinelone.net" }, KEY("API token")] },
  { id: "defender", name: "Microsoft Defender", vendor: "Microsoft", category: "EDR", color: "#0078d4", description: "Defender for Endpoint devices and TVM recommendations.", classes: ["UnifiedDevice", "Finding"], fields: [{ key: "tenant", label: "Tenant ID" }, { key: "clientId", label: "Application ID" }, { key: "secret", label: "Client secret", secret: true }] },
  { id: "aws", name: "AWS", vendor: "Amazon", category: "Cloud", color: "#ff9900", description: "EC2, EKS, IAM roles and Inspector findings across accounts.", classes: ["UnifiedDevice", "UnifiedIdentity", "Finding"], fields: [{ key: "roleArn", label: "Role ARN", placeholder: "arn:aws:iam::123456789012:role/ReadOnly" }, { key: "externalId", label: "External ID", secret: true }], regions: ["us-east-1", "us-west-2", "eu-west-1", "ap-south-1"] },
  { id: "azure", name: "Azure", vendor: "Microsoft", category: "Cloud", color: "#008ad7", description: "Subscriptions, VMs, AKS and managed identities.", classes: ["UnifiedDevice", "UnifiedIdentity"], fields: [{ key: "tenant", label: "Tenant ID" }, { key: "clientId", label: "Client ID" }, { key: "secret", label: "Client secret", secret: true }] },
  { id: "gcp", name: "GCP", vendor: "Google", category: "Cloud", color: "#34a853", description: "Projects, Compute Engine, GKE and service accounts.", classes: ["UnifiedDevice", "UnifiedIdentity"], fields: [{ key: "project", label: "Organization ID" }, { key: "json", label: "Service account key (JSON)", secret: true }] },
  { id: "wiz", name: "Wiz", vendor: "Wiz", category: "Cloud", color: "#2e5bff", description: "Cloud issues, vulnerabilities and toxic combinations.", classes: ["UnifiedDevice", "Finding", "UnifiedVulnerability"], fields: [{ key: "clientId", label: "Client ID" }, { key: "secret", label: "Client secret", secret: true }], regions: ["us17", "us20", "eu3"] },
  { id: "okta", name: "Okta", vendor: "Okta", category: "Identity", color: "#00297a", description: "Users, groups, MFA factors and applications.", classes: ["UnifiedIdentity"], fields: [{ key: "domain", label: "Okta domain", placeholder: "telecomsec.okta.com" }, KEY("API token")] },
  { id: "azure-ad", name: "Azure AD", vendor: "Microsoft", category: "Identity", color: "#0067b8", description: "Entra ID users, service principals and sign-in methods.", classes: ["UnifiedIdentity"], fields: [{ key: "tenant", label: "Tenant ID" }, { key: "clientId", label: "Client ID" }, { key: "secret", label: "Client secret", secret: true }] },
  { id: "google-workspace", name: "Google Workspace", vendor: "Google", category: "Identity", color: "#ea4335", description: "Users, 2-step verification and OAuth tokens.", classes: ["UnifiedIdentity"], fields: [{ key: "customer", label: "Customer ID" }, { key: "admin", label: "Admin email" }, { key: "json", label: "Service account key (JSON)", secret: true }] },
  { id: "jira", name: "Jira", vendor: "Atlassian", category: "Ticketing", color: "#0052cc", description: "Create and sync remediation tickets; map statuses to resolutions.", classes: ["Ticket"], fields: [{ key: "url", label: "Site URL", placeholder: "https://telecomsec.atlassian.net" }, { key: "email", label: "Account email" }, KEY("API token")] },
  { id: "servicenow", name: "ServiceNow", vendor: "ServiceNow", category: "Ticketing", color: "#62d84e", description: "Incidents and change requests for remediation.", classes: ["Ticket"], fields: [{ key: "url", label: "Instance URL", placeholder: "https://telecomsec.service-now.com" }, { key: "username", label: "Username" }, { key: "password", label: "Password", secret: true }] },
  { id: "github", name: "GitHub", vendor: "GitHub", category: "Code", color: "#24292f", description: "Repositories, Dependabot alerts, apps and deploy keys.", classes: ["CodeRepo", "Finding", "UnifiedIdentity"], fields: [{ key: "org", label: "Organization" }, KEY("App private key")] },
  { id: "gitlab", name: "GitLab", vendor: "GitLab", category: "Code", color: "#fc6d26", description: "Projects, dependency scanning and access tokens.", classes: ["CodeRepo", "Finding"], fields: [{ key: "url", label: "GitLab URL", placeholder: "https://gitlab.com" }, KEY("Access token")] },
  { id: "cisa-kev", name: "CISA KEV", vendor: "CISA", category: "Threat intel", color: "#1f3b70", description: "Known Exploited Vulnerabilities catalog, refreshed daily.", classes: ["ThreatIntel"], fields: [] },
  { id: "epss", name: "EPSS", vendor: "FIRST", category: "Threat intel", color: "#0e7490", description: "Exploit Prediction Scoring System probabilities, refreshed daily.", classes: ["ThreatIntel"], fields: [] },
  { id: "nvd", name: "NVD", vendor: "NIST", category: "Threat intel", color: "#334155", description: "CVE records, CVSS vectors and CWE mappings.", classes: ["ThreatIntel"], fields: [KEY("NVD API key (optional)")] },
  { id: "crowdstrike-intel", name: "CrowdStrike Intelligence", vendor: "CrowdStrike", category: "Threat intel", color: "#b91c1c", description: "Actor attribution and exploit status for CVEs.", classes: ["ThreatIntel"], fields: [{ key: "clientId", label: "Client ID" }, { key: "secret", label: "Client secret", secret: true }] },
  { id: "slack", name: "Slack", vendor: "Slack", category: "Messaging", color: "#4a154b", description: "Send alert notifications and ticket updates to channels.", classes: ["Notification"], fields: [{ key: "webhook", label: "Bot token", secret: true }] },
  { id: "teams", name: "Microsoft Teams", vendor: "Microsoft", category: "Messaging", color: "#5059c9", description: "Post alerts to Teams channels with adaptive cards.", classes: ["Notification"], fields: [{ key: "webhook", label: "Incoming webhook URL", secret: true }] },
];

export interface SyncJob { id: string; instanceId: string; startedAt: string; durationSec: number; created: number; updated: number; deleted: number; status: "success" | "partial" | "failed" | "running"; message?: string }
export interface Instance { id: string; name: string; region?: string; schedule: Schedule | "manual"; createdAt: string; createdBy: string; config: Record<string, string>; enabled: boolean }
export interface IntegrationState { id: string; connected: boolean; instances: Instance[]; jobs: SyncJob[]; lastSync?: string; settings: { ingestInformational: boolean; autoClose: boolean; tagPrefix: string; ownershipFromTags: boolean } }

const CONNECTED = ["tenable-io", "tenable-sc", "qualys", "crowdstrike", "sentinelone", "wiz", "aws", "okta", "azure-ad", "google-workspace", "jira", "servicenow", "github", "cisa-kev", "epss", "nvd", "slack"];
const SOURCE_NAME: Record<string, string> = { "tenable-io": "Tenable.io", "tenable-sc": "Tenable.sc", qualys: "Qualys", crowdstrike: "CrowdStrike", sentinelone: "SentinelOne", wiz: "Wiz", okta: "Okta", "azure-ad": "Azure AD", "google-workspace": "Google Workspace", aws: "AWS IAM", github: "GitHub" };

/** Entities by class an integration contributes, from the live data where it can be derived. */
export function entityCounts(id: string): Record<string, number> {
  const src = SOURCE_NAME[id];
  const out: Record<string, number> = {};
  const assets = assetsSlice.get();
  if (src) {
    const mine = assets.filter((a) => (a.sources as string[]).includes(src));
    const dev = mine.filter((a) => a.class === "UnifiedDevice").length, idt = mine.filter((a) => a.class === "UnifiedIdentity").length;
    if (dev) out.UnifiedDevice = dev;
    if (idt) out.UnifiedIdentity = idt;
    const f = findingsSlice.get().filter((x) => x.source === src);
    if (f.length) { out.Finding = f.length; out.UnifiedVulnerability = new Set(f.map((x) => x.vulnId)).size; }
  }
  if (id === "aws") out.UnifiedDevice = assets.filter((a) => a.deviceId?.startsWith("arn:aws")).length;
  if (id === "jira") out.Ticket = ticketsSlice.get().filter((t) => t.workflowId !== "wf-snow").length;
  if (id === "servicenow") out.Ticket = ticketsSlice.get().filter((t) => t.workflowId === "wf-snow").length;
  if (id === "github") { out.CodeRepo = 214; out.Finding = (out.Finding ?? 0) + 1180; }
  if (id === "cisa-kev") out.ThreatIntel = vulnsSlice.get().filter((v) => v.kev).length;
  if (id === "epss" || id === "nvd") out.ThreatIntel = vulnsSlice.get().filter((v) => v.cve.startsWith("CVE")).length;
  if (id === "slack") out.Notification = 1264;
  return out;
}

function seedIntegrations(): IntegrationState[] {
  const r = mulberry32(9090);
  return INTEGRATIONS.map((d) => {
    const connected = CONNECTED.includes(d.id);
    const instances: Instance[] = connected ? [{ id: `${d.id}-1`, name: d.id === "aws" ? "aws-prod (412938…)" : `${d.name} — production`, region: d.regions?.[0], schedule: d.category === "Threat intel" ? "daily" : pick(r, ["hourly", "daily"] as const), createdAt: daysAgo(int(r, 60, 400)), createdBy: pick(r, ["tapasvi@telecomsec.io", "sam.chen@telecomsec.io", "priya.nair@telecomsec.io"]), config: Object.fromEntries(d.fields.filter((f) => !f.secret).map((f) => [f.key, f.placeholder ?? `${f.key}-${int(r, 100, 999)}`])), enabled: true }] : [];
    if (d.id === "aws") instances.push({ id: "aws-2", name: "aws-uat (998214…)", region: "eu-west-1", schedule: "daily", createdAt: daysAgo(120), createdBy: "sam.chen@telecomsec.io", config: { roleArn: "arn:aws:iam::998214000000:role/ReadOnly" }, enabled: true });
    if (d.id === "tenable-sc") instances.push({ id: "tenable-sc-2", name: "Tenable.sc — Mumbai DC", schedule: "daily", createdAt: daysAgo(210), createdBy: "dan.okafor@telecomsec.io", config: { url: "https://tsc-mum.corp.local" }, enabled: true });
    const jobs: SyncJob[] = [];
    instances.forEach((inst) => {
      const step = inst.schedule === "hourly" ? 1 / 24 : 1;
      for (let k = 0; k < 12; k++) {
        const failed = chance(r, 0.06);
        jobs.push({ id: uid("job"), instanceId: inst.id, startedAt: daysAgo(0.02 + k * step + r() * 0.01), durationSec: int(r, 18, 900), created: failed ? 0 : int(r, 0, 60), updated: failed ? 0 : int(r, 40, 1500), deleted: failed ? 0 : int(r, 0, 12), status: failed ? "failed" : chance(r, 0.08) ? "partial" : "success", message: failed ? pick(r, ["401 Unauthorized: credential expired", "Rate limited by provider (429)", "Timed out after 15 minutes"]) : undefined });
      }
    });
    jobs.sort((a, b) => b.startedAt.localeCompare(a.startedAt));
    return { id: d.id, connected, instances, jobs, lastSync: jobs[0]?.startedAt, settings: { ingestInformational: false, autoClose: true, tagPrefix: d.id, ownershipFromTags: d.category === "Cloud" } };
  });
}
export const integrationsSlice = createSlice<IntegrationState[]>("platform.integrations", seedIntegrations);
export function patchIntegration(id: string, fn: (s: IntegrationState) => IntegrationState) {
  integrationsSlice.set((l) => l.map((s) => (s.id === id ? fn(s) : s)));
}

/* AI ASM helpers */
export const NHI_TYPE_COLORS: Record<string, string> = {
  bot: "#c5e15a", service_account: "#ef7d4c", secret: "#4f8a77", service_role: "#d9573f", service_linked_role: "#f2cf3b",
  oauth_app: "#4f86f7", credential: "#5b4bd6", other: "#3f3f46",
};
export const AI_PLATFORMS = ["Anthropic", "AWS SageMaker", "Foqal Agent", "Intercom", "OpenAI", "AWS Bedrock", "Cursor"];
