/**
 * OWNER: remediation area. Risk exceptions (SOD), ticket workflow helpers (create, move with the
 * Jira resolution mapping), case lifecycle helpers, partner-portal progress and SLA maths.
 */
import { createSlice, uid } from "./store";
import { DAY, NOW, daysAgo, daysFromNow } from "./rng";
import {
  casesSlice, ticketsSlice, vulnsSlice, workflowsSlice, notificationsSlice, logActivity, personName,
  type AppNotification, type CaseStatus, type ClosureReason, type RemediationCase, type Severity, type SolutionStatus,
  type Ticket, type TicketEvent, type TicketStatus, type VulnResolution, type Vulnerability,
} from "./core";
import { mappingFor } from "./settings";
import type { SlaPolicy } from "./governance";
import { completeStep } from "../shell/onboarding";

export const ME = "tapasvi@telecomsec.io";
export const TICKET_STATUSES: TicketStatus[] = ["To Do", "In Progress", "Waiting on vendor", "In Review", "Done"];
export const PARTNER_ORGS = ["Ericsson (OEM)", "Nokia (OEM)", "Accenture (MSP)"];

/* ============================== notifications ============================== */
export function notify(title: string, body: string, link?: string, tone: AppNotification["tone"] = "info") {
  notificationsSlice.set((l) => [{ id: uid("n"), title, body, at: new Date().toISOString(), read: false, link, tone }, ...l].slice(0, 80));
}

/* ============================== case events / checklist ============================== */
export const caseEventsSlice = createSlice<Record<string, TicketEvent[]>>("rmCaseEvents", () => ({}));
export const caseStepsDoneSlice = createSlice<Record<string, number[]>>("rmCaseSteps", () => ({}));

export function addCaseEvent(caseId: string, text: string, actor = ME) {
  caseEventsSlice.set((m) => ({ ...m, [caseId]: [{ id: uid("ce"), at: new Date().toISOString(), actor, text }, ...(m[caseId] ?? [])] }));
}
function addTicketEvent(t: Ticket, text: string, actor = ME): Ticket {
  const at = new Date().toISOString();
  return { ...t, updatedAt: at, events: [...t.events, { id: uid("e"), at, actor, text }] };
}
export function patchTicket(id: string, fn: (t: Ticket) => Ticket) {
  ticketsSlice.set((l) => l.map((t) => (t.id === id ? fn(t) : t)));
}
export function updateTicketField<K extends keyof Ticket>(id: string, key: K, value: Ticket[K], text: string) {
  patchTicket(id, (t) => addTicketEvent({ ...t, [key]: value }, text));
}
function patchVulns(ids: string[], fn: (v: Vulnerability) => Vulnerability) {
  const set = new Set(ids);
  vulnsSlice.set((l) => l.map((v) => (set.has(v.id) ? fn(v) : v)));
}
function patchCase(id: string, changes: Partial<RemediationCase>) {
  casesSlice.set((l) => l.map((c) => (c.id === id ? { ...c, ...changes } : c)));
}

/* ============================== tickets ============================== */
export function ticketNumber(id: string) { return Number(id.replace(/\D+/g, "")) || 0; }
export function nextTicketId(): string {
  const max = ticketsSlice.get().reduce((m, t) => Math.max(m, ticketNumber(t.id)), 120);
  return `VMT-${max + 1}`;
}
/** Key of the issue in the external tracker (Jira / ServiceNow), shown as text only. */
export function externalKey(t: Ticket): string {
  const wf = workflowsSlice.get().find((w) => w.id === t.workflowId);
  if (!wf || wf.project === "VMT") return t.id;
  return `${wf.project}-${ticketNumber(t.id) + (wf.system === "ServiceNow" ? 10400 : 300)}`;
}
export function workflowName(id: string) { return workflowsSlice.get().find((w) => w.id === id)?.name ?? id; }

export interface NewTicket {
  workflowId: string; title: string; descriptionHtml: string; assignee?: string;
  caseId?: string; vulnIds: string[]; assetIds: string[]; priority?: Ticket["priority"]; organization?: string; dueDate?: string; lob?: string;
}
export function createTicket(n: NewTicket): Ticket {
  const now = new Date().toISOString();
  const c = n.caseId ? casesSlice.get().find((x) => x.id === n.caseId) : undefined;
  const vulnIds = n.vulnIds.length ? n.vulnIds : c?.vulnIds ?? [];
  const assetIds = n.assetIds.length ? n.assetIds : c?.assetIds ?? [];
  const firstVuln = vulnsSlice.get().find((v) => vulnIds.includes(v.id));
  const t: Ticket = {
    id: nextTicketId(), title: n.title.trim() || "Untitled ticket", descriptionHtml: n.descriptionHtml, workflowId: n.workflowId,
    status: "To Do", priority: n.priority ?? (c ? (c.priority === "Critical" ? "Highest" : c.priority) as Ticket["priority"] : firstVuln?.severity === "Critical" ? "Highest" : firstVuln?.severity === "High" ? "High" : "Medium"),
    assignee: n.assignee || undefined, reporter: ME, caseId: c?.id, vulnIds, assetIds,
    lob: n.lob ?? firstVuln?.lob ?? "Core Network", organization: n.organization, createdAt: now, updatedAt: now,
    dueDate: n.dueDate ?? c?.dueDate ?? daysFromNow(30), comments: [],
    events: [
      { id: uid("e"), at: now, actor: ME, text: c ? `created the ticket from ${c.id}` : `created the ticket for ${vulnIds.length} vulnerabilit${vulnIds.length === 1 ? "y" : "ies"}` },
      ...(n.assignee ? [{ id: uid("e"), at: now, actor: "system", text: `assigned to ${personName(n.assignee)}` }] : []),
    ],
  };
  ticketsSlice.set((l) => [t, ...l]);
  if (c) { patchCase(c.id, { ticketId: t.id, status: c.status === "resolved" ? "open" : c.status }); addCaseEvent(c.id, `created ticket ${t.id} in ${workflowName(t.workflowId)}`); }
  const vset = new Set(vulnIds);
  vulnsSlice.set((l) => l.map((v) => (vset.has(v.id) ? { ...v, ticketIds: [...new Set([...v.ticketIds, t.id])], status: v.status === "resolved" ? v.status : "in_progress" } : v)));
  notify(`${t.id} created`, `${t.title}${t.assignee ? ` · assigned to ${personName(t.assignee)}` : ""}`, `/remediation/tickets/${t.id}`, "info");
  logActivity(`created ticket ${t.id}: ${t.title}`, ME, `/remediation/tickets/${t.id}`);
  completeStep("ticket");
  return t;
}

const CLOSURE_TO_RESOLUTION: Record<ClosureReason, VulnResolution> = { patched: "patched", compensating_control: "mitigated", accepted_risk: "risk_accepted", false_positive: "false_positive" };
const RESOLUTION_TO_CLOSURE: Partial<Record<VulnResolution, ClosureReason>> = { patched: "patched", mitigated: "compensating_control", risk_accepted: "accepted_risk", false_positive: "false_positive", not_exploitable: "false_positive" };

/**
 * Move a ticket to a new status. Moving to Done requires a Jira resolution; the workflow's
 * resolution mapping then sets the status of the linked vulnerabilities and the case.
 * Returns a short summary of what changed for the toast.
 */
export function moveTicket(id: string, status: TicketStatus, resolution?: string, actor = ME): string {
  const t = ticketsSlice.get().find((x) => x.id === id);
  if (!t) return "";
  if (t.status === status && status !== "Done") return "";
  let summary = `${t.id} moved to ${status}`;
  patchTicket(id, (x) => addTicketEvent({ ...x, status, resolution: status === "Done" ? resolution : undefined }, `moved to ${status}${status === "Done" && resolution ? ` with resolution ${resolution}` : ""}`, actor));
  const c = t.caseId ? casesSlice.get().find((x) => x.id === t.caseId) : undefined;
  if (status === "Done") {
    const map = mappingFor(t.workflowId).resolutions.find((r) => r.jira === resolution);
    if (map) {
      patchVulns(t.vulnIds, (v) => ({ ...v, status: map.status, resolution: map.status === "resolved" ? map.resolution : undefined, solutionStatus: map.status === "resolved" ? "resolved" : v.solutionStatus }));
      if (c) {
        if (map.status === "resolved") {
          patchCase(c.id, { status: "resolved", closureReason: (map.resolution && RESOLUTION_TO_CLOSURE[map.resolution]) ?? "patched" });
          addCaseEvent(c.id, `resolved by ${t.id} (${resolution})`, actor);
        } else {
          patchCase(c.id, { status: "awaiting_verification" });
          addCaseEvent(c.id, `moved to awaiting verification: ${t.id} closed as ${resolution}, waiting for a rescan`, actor);
        }
      }
      summary = `${t.id} done · ${t.vulnIds.length} vulnerabilit${t.vulnIds.length === 1 ? "y" : "ies"} ${map.status === "resolved" ? "resolved" : "set to in progress until rescan"}`;
    }
    notify(`${t.id} is done`, `${t.title} closed as ${resolution ?? "Done"}`, `/remediation/tickets/${t.id}`, "low");
  } else {
    if (t.status === "Done") {
      patchVulns(t.vulnIds, (v) => ({ ...v, status: "in_progress", resolution: undefined, solutionStatus: v.solutionStatus === "resolved" ? "solution_available" : v.solutionStatus }));
      if (c && c.status !== "open") { patchCase(c.id, { status: "open", closureReason: undefined }); addCaseEvent(c.id, `reopened because ${t.id} moved back to ${status}`, actor); }
    } else if (status === "In Progress") {
      patchVulns(t.vulnIds, (v) => (v.status === "open" ? { ...v, status: "in_progress" } : v));
    }
    if (status === "In Review" && c && c.status === "open") { patchCase(c.id, { status: "awaiting_verification" }); addCaseEvent(c.id, `${t.id} is in review; case awaiting verification`, actor); }
  }
  logActivity(`moved ${t.id} to ${status}${resolution ? ` (${resolution})` : ""}`, actor, `/remediation/tickets/${t.id}`);
  return summary;
}

export function addTicketComment(id: string, body: string, author = ME) {
  patchTicket(id, (t) => ({ ...t, updatedAt: new Date().toISOString(), comments: [...t.comments, { id: uid("c"), author, at: new Date().toISOString(), body }] }));
}

/* ============================== cases ============================== */
export function setCaseStatus(caseId: string, status: CaseStatus, reason?: ClosureReason, note?: string) {
  const c = casesSlice.get().find((x) => x.id === caseId);
  if (!c) return;
  if (status === "resolved") {
    const res = reason ? CLOSURE_TO_RESOLUTION[reason] : "patched";
    patchCase(caseId, { status, closureReason: reason });
    patchVulns(c.vulnIds, (v) => ({ ...v, status: "resolved", resolution: res, solutionStatus: "resolved" }));
    addCaseEvent(caseId, `closed the case as ${reason ? reason.replace(/_/g, " ") : "resolved"}${note ? ` — “${note}”` : ""}`);
    // keep the linked ticket in step: Done with the mapped Jira resolution
    const t = c.ticketId ? ticketsSlice.get().find((x) => x.id === c.ticketId) : undefined;
    if (t && t.status !== "Done") {
      const jira = mappingFor(t.workflowId).closureReasons.find((m) => m.reason === reason)?.jira ?? "Done";
      patchTicket(t.id, (x) => addTicketEvent({ ...x, status: "Done", resolution: jira }, `moved to Done (${jira}) because ${c.id} was closed`));
    }
    notify(`${c.id} closed`, `${c.title}`, `/remediation/cases/${c.id}`, "low");
    logActivity(`closed ${c.id} (${reason ?? "resolved"})`, ME, `/remediation/cases/${c.id}`);
  } else if (status === "open") {
    patchCase(caseId, { status, closureReason: undefined });
    patchVulns(c.vulnIds, (v) => (v.status === "resolved" ? { ...v, status: c.ticketId ? "in_progress" : "open", resolution: undefined, solutionStatus: "solution_available" } : v));
    addCaseEvent(caseId, note ? `reopened the case — “${note}”` : "reopened the case");
    const t = c.ticketId ? ticketsSlice.get().find((x) => x.id === c.ticketId) : undefined;
    if (t && t.status === "Done") patchTicket(t.id, (x) => addTicketEvent({ ...x, status: "To Do", resolution: undefined }, `reopened because ${c.id} was reopened`));
    logActivity(`reopened ${c.id}`, ME, `/remediation/cases/${c.id}`);
  } else {
    patchCase(caseId, { status });
    addCaseEvent(caseId, "marked the fix as deployed; awaiting verification by rescan");
    logActivity(`set ${c.id} to awaiting verification`, ME, `/remediation/cases/${c.id}`);
  }
}
export function updateCase(caseId: string, changes: Partial<RemediationCase>, text: string) {
  patchCase(caseId, changes);
  addCaseEvent(caseId, text);
  logActivity(`${text} on ${caseId}`, ME, `/remediation/cases/${caseId}`);
}

/* ============================== exceptions ============================== */
export type ExceptionStatus = "requested" | "approved" | "rejected" | "expired";
export interface RiskException {
  id: string;
  title: string;
  vulnIds: string[];
  assetIds: string[];
  justification: string;
  compensatingControl: string;
  requester: string;
  approver: string;
  status: ExceptionStatus;
  createdAt: string;
  expiresAt: string;
  decidedAt?: string;
  decisionNote?: string;
  snowId?: string;
  syncedAt?: string;
  history: TicketEvent[];
}
export const EXC_STATUS_LABEL: Record<ExceptionStatus, string> = { requested: "Requested", approved: "Approved", rejected: "Rejected", expired: "Expired" };
export const EXC_TONE: Record<ExceptionStatus, string> = { requested: "info", approved: "low", rejected: "crit", expired: "neutral" };

/** Status with expiry applied (an approved exception past its date counts as expired). */
export function exceptionStatus(e: RiskException): ExceptionStatus {
  if (e.status === "approved" && new Date(e.expiresAt).getTime() < Date.now()) return "expired";
  return e.status;
}

const EXC_SEED: [justification: string, control: string, status: ExceptionStatus, expDays: number, createdDays: number][] = [
  ["Vendor firmware for the packet core nodes is not certified yet; Ericsson ETA is Q1.", "GTP firewall rules on S5/S8 and management plane isolated to the OAM VLAN.", "approved", 64, 20],
  ["Legacy trading host is being decommissioned in the next release train.", "Host removed from the internet-facing load balancer; EDR in prevent mode.", "approved", 21, 45],
  ["Patch breaks the mediation adaptor; waiting for the BSS vendor hotfix.", "WAF virtual patch and egress allow-list on the mediation tier.", "requested", 90, 2],
  ["Scanner false positive: the library is shaded and the vulnerable class is not loaded.", "Runtime class-loading verified by the platform team.", "requested", 180, 1],
  ["Upgrade requires a maintenance window on all RAN controllers.", "SNMP restricted to the NMS subnet; monitoring for anomalous queries.", "rejected", 30, 12],
  ["Weak MAC algorithms needed by an end-of-life OSS client.", "OSS client limited to a jump host with MFA.", "expired", -4, 120],
  ["Windows Server 2016 hosts are covered by extended support from next month.", "Network segmentation and privileged access workstation only.", "approved", 9, 70],
];
export const exceptionsSlice = createSlice<RiskException[]>("rmExceptions", () => {
  const vulns = vulnsSlice.get().filter((v) => v.status !== "resolved");
  const out: RiskException[] = [];
  EXC_SEED.forEach(([justification, control, status, expDays, createdDays], i) => {
    const v = vulns[(i * 17 + 5) % vulns.length];
    if (!v) return;
    const created = daysAgo(createdDays);
    const approver = ["priya.nair@telecomsec.io", "raj.torres@telecomsec.io", "lena.hoffmann@telecomsec.io", "maria.lopez@telecomsec.io"][i % 4];
    const requester = ["sam.chen@telecomsec.io", "dan.okafor@telecomsec.io", "kenji.watanabe@telecomsec.io", "zara.ahmed@telecomsec.io"][i % 4];
    const decided = status !== "requested" ? daysAgo(Math.max(0, createdDays - 2)) : undefined;
    out.push({
      id: `EXC-${2001 + i}`, title: `${v.cve} · ${v.title}`, vulnIds: [v.id], assetIds: v.assetIds.slice(0, 12), justification, compensatingControl: control,
      requester, approver, status: status === "expired" ? "approved" : status, createdAt: created, expiresAt: daysFromNow(expDays), decidedAt: decided,
      decisionNote: status === "rejected" ? "Patch window is available next week; please remediate instead." : undefined,
      snowId: i % 3 === 2 ? undefined : `RITM00${41870 + i * 7}`, syncedAt: i % 3 === 2 ? undefined : daysAgo(Math.min(createdDays, 1.5)),
      history: [
        { id: `h${i}a`, at: created, actor: requester, text: "requested the exception" },
        ...(decided ? [{ id: `h${i}b`, at: decided, actor: approver, text: status === "rejected" ? "rejected the request" : "approved the request" }] : []),
      ],
    });
  });
  return out;
});
export function nextExceptionId() {
  const max = exceptionsSlice.get().reduce((m, e) => Math.max(m, Number(e.id.replace(/\D+/g, "")) || 0), 2000);
  return `EXC-${max + 1}`;
}
function patchException(id: string, fn: (e: RiskException) => RiskException) {
  exceptionsSlice.set((l) => l.map((e) => (e.id === id ? fn(e) : e)));
}
function excEvent(e: RiskException, text: string, actor = ME): RiskException {
  return { ...e, history: [...e.history, { id: uid("h"), at: new Date().toISOString(), actor, text }] };
}
export function requestException(x: Omit<RiskException, "id" | "status" | "createdAt" | "history" | "requester">): RiskException {
  const e: RiskException = { ...x, id: nextExceptionId(), status: "requested", requester: ME, createdAt: new Date().toISOString(), history: [{ id: uid("h"), at: new Date().toISOString(), actor: ME, text: "requested the exception" }] };
  exceptionsSlice.set((l) => [e, ...l]);
  notify(`Exception ${e.id} requested`, `${personName(e.approver)} has been asked to approve ${e.vulnIds.length} vulnerabilit${e.vulnIds.length === 1 ? "y" : "ies"}.`, "/remediation/exceptions", "info");
  logActivity(`requested risk exception ${e.id}`, ME, "/remediation/exceptions");
  return e;
}
export function decideException(id: string, decision: "approved" | "rejected" | "revoked", note?: string) {
  const e = exceptionsSlice.get().find((x) => x.id === id);
  if (!e) return;
  if (decision === "approved") {
    patchException(id, (x) => excEvent({ ...x, status: "approved", decidedAt: new Date().toISOString(), decisionNote: note }, `approved the request${note ? ` — “${note}”` : ""}`));
    patchVulns(e.vulnIds, (v) => ({ ...v, status: "resolved", resolution: "risk_accepted" }));
    notify(`Exception ${id} approved`, `Risk accepted until ${new Date(e.expiresAt).toLocaleDateString()}.`, "/remediation/exceptions", "low");
  } else if (decision === "rejected") {
    patchException(id, (x) => excEvent({ ...x, status: "rejected", decidedAt: new Date().toISOString(), decisionNote: note }, `rejected the request${note ? ` — “${note}”` : ""}`));
    notify(`Exception ${id} rejected`, note || "Remediate the vulnerabilities instead.", "/remediation/exceptions", "high");
  } else {
    patchException(id, (x) => excEvent({ ...x, status: "rejected", decisionNote: note || "Revoked", expiresAt: new Date().toISOString() }, "revoked the exception"));
    patchVulns(e.vulnIds, (v) => (v.resolution === "risk_accepted" ? { ...v, status: "open", resolution: undefined } : v));
  }
  logActivity(`${decision} risk exception ${id}`, ME, "/remediation/exceptions");
}
export function extendException(id: string, days: number) {
  patchException(id, (x) => excEvent({ ...x, expiresAt: new Date(Math.max(Date.now(), new Date(x.expiresAt).getTime()) + days * DAY).toISOString(), status: x.status === "rejected" ? x.status : "approved" }, `extended the expiry by ${days} days`));
  logActivity(`extended risk exception ${id} by ${days} days`, ME, "/remediation/exceptions");
}
export function syncServiceNow(): { created: number; updated: number } {
  let created = 0; let updated = 0;
  exceptionsSlice.set((l) => l.map((e, i) => {
    if (!e.snowId) { created++; return excEvent({ ...e, snowId: `RITM00${42100 + i * 3 + Math.floor(Math.random() * 3)}`, syncedAt: new Date().toISOString() }, "created the ServiceNow request item", "servicenow"); }
    updated++;
    return { ...e, syncedAt: new Date().toISOString() };
  }));
  logActivity(`synced risk exceptions with ServiceNow (${created} created, ${updated} updated)`, "system", "/remediation/exceptions");
  return { created, updated };
}

/* ============================== partner portal ============================== */
export interface PartnerProgress { progress: number; updatedAt: string; by: string; eta?: string }
export const partnerProgressSlice = createSlice<Record<string, PartnerProgress>>("rmPartnerProgress", () => {
  const out: Record<string, PartnerProgress> = {};
  ticketsSlice.get().filter((t) => t.organization).forEach((t, i) => {
    out[t.id] = { progress: t.status === "Done" ? 100 : t.status === "In Review" ? 90 : t.status === "Waiting on vendor" ? 40 + (i % 3) * 10 : t.status === "In Progress" ? 25 + (i % 4) * 10 : 0, updatedAt: daysAgo(1 + (i % 5)), by: "partner", eta: daysFromNow(7 + i * 3) };
  });
  return out;
});
export function partnerUpdate(ticketId: string, org: string, p: { progress: number; status?: TicketStatus; note?: string; eta?: string }) {
  const actor = `${org}`;
  partnerProgressSlice.set((m) => ({ ...m, [ticketId]: { progress: p.progress, updatedAt: new Date().toISOString(), by: actor, eta: p.eta } }));
  patchTicket(ticketId, (t) => addTicketEvent(t, `reported ${p.progress}% progress${p.eta ? `, ETA ${new Date(p.eta).toLocaleDateString()}` : ""}`, actor));
  if (p.note) addTicketComment(ticketId, p.note, actor);
  if (p.status) moveTicket(ticketId, p.status, undefined, actor);
  notify(`${org} updated ${ticketId}`, `${p.progress}% complete${p.note ? ` · ${p.note}` : ""}`, `/remediation/tickets/${ticketId}`, "info");
}
export function setSolutionStatus(ticketId: string, s: SolutionStatus, org: string) {
  const t = ticketsSlice.get().find((x) => x.id === ticketId);
  if (!t) return;
  patchVulns(t.vulnIds, (v) => (v.status === "resolved" ? v : { ...v, solutionStatus: s }));
  patchTicket(ticketId, (x) => addTicketEvent(x, `marked the solution as ${s === "solution_available" ? "available" : "not available"}`, org));
  logActivity(`${org} marked the solution for ${ticketId} as ${s === "solution_available" ? "available" : "not available"}`, "system", `/remediation/tickets/${ticketId}`);
}

/* ============================== SLA ============================== */
export function slaDays(sla: SlaPolicy, sev: Severity) {
  return sev === "Critical" ? sla.critical : sev === "High" ? sla.high : sev === "Medium" ? sla.medium : sla.low;
}
/**
 * SLA due date. The clock starts when the vulnerability entered remediation (its case was
 * opened), or at first detection when it has no case.
 */
export function slaDue(v: Vulnerability, sla: SlaPolicy, caseStart?: string) {
  const start = caseStart && caseStart > v.firstSeen ? caseStart : v.firstSeen;
  return new Date(new Date(start).getTime() + slaDays(sla, v.severity) * DAY).toISOString();
}
/** Vulnerability ids covered by an approved, unexpired exception. */
export function exceptedVulnIds(list: RiskException[]) {
  return new Set(list.filter((e) => exceptionStatus(e) === "approved").flatMap((e) => e.vulnIds));
}
/** Days until due (negative = overdue). */
export function daysLeft(iso: string) { return Math.floor((new Date(iso).getTime() - Date.now()) / DAY); }
export function dueLabel(iso?: string) {
  if (!iso) return "—";
  const d = daysLeft(iso);
  return d < 0 ? `${-d}d overdue` : d === 0 ? "Due today" : `in ${d}d`;
}
export const NOW_MS = NOW;
