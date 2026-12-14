/**
 * OWNER: remediation area. Risk exceptions (SOD), ticket workflow helpers (create, move with the
 * Jira resolution mapping), case lifecycle helpers, partner-portal progress and SLA maths.
 */
import { createSlice, uid } from "./store";
import { DAY, NOW, daysAgo, daysFromNow } from "./rng";
import {
  assetsSlice, casesSlice, sessionSlice, ticketsSlice, vulnsSlice, workflowsSlice, notificationsSlice, logActivity, personName,
  type AppNotification, type CaseStatus, type ClosureReason, type RemediationCase, type Severity, type SolutionStatus,
  type Ticket, type TicketEvent, type TicketStatus, type VulnResolution, type Vulnerability,
} from "./core";
import { mappingFor } from "./settings";
import type { SlaPolicy } from "./governance";
import { completeStep } from "../shell/onboarding";
import {
  isLive, liveCreateTicket, liveDecideException, liveExtendException, liveMoveTicket, liveRequestException, liveTicketComment, liveTicketField, reportLiveError,
} from "../live/writes";
import { liveCaseFields, liveCaseStatus } from "../live/cases";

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
  if (isLive()) { const t = ticketsSlice.get().find((x) => x.id === id); if (t) void liveTicketField(t, String(key), value); }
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
  if (isLive()) {
    // Callers that cannot wait: the placeholder is replaced by the backend's ticket (or removed on failure).
    void liveCreateTicket(n).then(({ ticket }) => ticketsSlice.set((l) => l.filter((x) => x.id !== t.id || x === ticket)), (e) => { ticketsSlice.set((l) => l.filter((x) => x.id !== t.id)); reportLiveError("Ticket not created", e); });
    return t;
  }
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
  if (isLive()) void liveMoveTicket(t, status);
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
  if (isLive()) { const t = ticketsSlice.get().find((x) => x.id === id); if (t) void liveTicketComment(t, body); }
  patchTicket(id, (t) => ({ ...t, updatedAt: new Date().toISOString(), comments: [...t.comments, { id: uid("c"), author, at: new Date().toISOString(), body }] }));
}

/* ============================== cases ============================== */
export function setCaseStatus(caseId: string, status: CaseStatus, reason?: ClosureReason, note?: string) {
  const c = casesSlice.get().find((x) => x.id === caseId);
  if (!c) return;
  if (isLive() && c.liveId) void liveCaseStatus(c, status, reason, note);
  if (status === "resolved") {
    const res = reason ? CLOSURE_TO_RESOLUTION[reason] : "patched";
    patchCase(caseId, { status, closureReason: reason });
    // Live: a rescan closes the vulnerabilities; closing the case does not.
    if (!c.liveId) patchVulns(c.vulnIds, (v) => ({ ...v, status: "resolved", resolution: res, solutionStatus: "resolved" }));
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
    if (!c.liveId) patchVulns(c.vulnIds, (v) => (v.status === "resolved" ? { ...v, status: c.ticketId ? "in_progress" : "open", resolution: undefined, solutionStatus: "solution_available" } : v));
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
  const before = casesSlice.get().find((x) => x.id === caseId);
  if (isLive() && before?.liveId) void liveCaseFields(before, changes);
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
  /** Live mode: the backend record id and where it came from (manual, upload, servicenow). */
  liveId?: string;
  liveSource?: string;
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
  if (isLive()) void liveRequestException(e, sessionSlice.get().userEmail || ME).catch((err) => { exceptionsSlice.set((l) => l.filter((x) => x.id !== e.id)); reportLiveError("Exception not requested", err); });
  notify(`Exception ${e.id} requested`, `${personName(e.approver)} has been asked to approve ${e.vulnIds.length} vulnerabilit${e.vulnIds.length === 1 ? "y" : "ies"}.`, "/remediation/exceptions", "info");
  logActivity(`requested risk exception ${e.id}`, ME, "/remediation/exceptions");
  return e;
}
export function decideException(id: string, decision: "approved" | "rejected" | "revoked", note?: string) {
  const e = exceptionsSlice.get().find((x) => x.id === id);
  if (!e) return;
  if (isLive()) void liveDecideException(id, decision, note);
  if (decision === "approved") {
    patchException(id, (x) => excEvent({ ...x, status: "approved", decidedAt: new Date().toISOString(), decisionNote: note }, `approved the request${note ? ` — “${note}”` : ""}`));
    // Live: the backend keeps the solution status; an approved exception takes the vulnerability out of the queue.
    if (!isLive()) patchVulns(e.vulnIds, (v) => ({ ...v, status: "resolved", resolution: "risk_accepted" }));
    notify(`Exception ${id} approved`, `Risk accepted until ${new Date(e.expiresAt).toLocaleDateString()}.`, "/remediation/exceptions", "low");
  } else if (decision === "rejected") {
    patchException(id, (x) => excEvent({ ...x, status: "rejected", decidedAt: new Date().toISOString(), decisionNote: note }, `rejected the request${note ? ` — “${note}”` : ""}`));
    notify(`Exception ${id} rejected`, note || "Remediate the vulnerabilities instead.", "/remediation/exceptions", "high");
  } else {
    patchException(id, (x) => excEvent({ ...x, status: "rejected", decisionNote: note || "Revoked", expiresAt: new Date().toISOString() }, "revoked the exception"));
    if (!isLive()) patchVulns(e.vulnIds, (v) => (v.resolution === "risk_accepted" ? { ...v, status: "open", resolution: undefined } : v));
  }
  logActivity(`${decision} risk exception ${id}`, ME, "/remediation/exceptions");
}
export function extendException(id: string, days: number) {
  if (isLive()) void liveExtendException(id, days);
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
/**
 * OEM / MSP partners work their tickets in the partner portal: they report progress, give a
 * vendor status per vulnerability (and for the ticket overall), comment and attach files.
 */
export type VendorStatus = "acknowledged" | "investigating" | "patch_available" | "patch_scheduled" | "workaround" | "not_affected" | "wont_fix" | "fixed";
export const VENDOR_STATUSES: VendorStatus[] = ["acknowledged", "investigating", "patch_available", "patch_scheduled", "workaround", "not_affected", "wont_fix", "fixed"];
export const VENDOR_STATUS_LABEL: Record<VendorStatus, string> = {
  acknowledged: "Acknowledged", investigating: "Investigating", patch_available: "Patch available", patch_scheduled: "Patch scheduled",
  workaround: "Workaround provided", not_affected: "Not affected", wont_fix: "Won't fix", fixed: "Fixed",
};
export const VENDOR_STATUS_TONE: Record<VendorStatus, string> = {
  acknowledged: "neutral", investigating: "info", patch_available: "accent", patch_scheduled: "violet",
  workaround: "med", not_affected: "pink", wont_fix: "crit", fixed: "low",
};
export const VENDOR_STATUS_HELP: Record<VendorStatus, string> = {
  acknowledged: "You received the request and will look into it.",
  investigating: "Your team is confirming impact and the fix.",
  patch_available: "A patch or firmware release that fixes it exists today.",
  patch_scheduled: "A fix is planned for a release; give the ETA.",
  workaround: "A configuration change or mitigation reduces the risk until a fix ships.",
  not_affected: "Your product is not affected. TelecomSec verifies before closing it as a false positive.",
  wont_fix: "No fix will be provided (e.g. end of support).",
  fixed: "The fix is deployed on the affected nodes.",
};
/** Tag set on a vulnerability while a vendor's "not affected" statement waits for internal verification. */
export const FP_PENDING_TAG = "vendor-not-affected";

export interface VendorUpdate {
  id: string;
  ticketId: string;
  /** Vulnerability the status is for; undefined = the ticket overall. */
  vulnId?: string;
  org: string;
  status: VendorStatus;
  version?: string;
  eta?: string;
  advisory?: string;
  comment?: string;
  at: string;
  by: string;
}
export interface TicketAttachment { id: string; ticketId: string; name: string; size: number; type?: string; by: string; at: string }
export interface PartnerProgress { progress: number; updatedAt: string; by: string; eta?: string; note?: string }

const PARTNER_OEM: Record<string, string> = { Ericsson: "Ericsson (OEM)", Nokia: "Nokia (OEM)" };
/**
 * Partner tickets for the demo: open internal tickets whose assets are mostly one OEM's nodes are
 * shared with that OEM, and some enterprise IT tickets with the MSP. Runs once per browser.
 */
const partnerSeedSlice = createSlice<boolean>("rmPartnerSeedV2", () => false);
function seedPartnerTickets() {
  try {
    if (partnerSeedSlice.get()) return;
    const assets = new Map(assetsSlice.get().map((a) => [a.id, a]));
    const counts: Record<string, number> = {};
    ticketsSlice.get().forEach((t) => { if (t.organization) counts[t.organization] = (counts[t.organization] ?? 0) + 1; });
    let changed = false;
    const next = ticketsSlice.get().map((t, i) => {
      if (t.organization || t.status === "Done") return t;
      const oems: Record<string, number> = {};
      t.assetIds.forEach((id) => { const o = assets.get(id)?.oem; if (o) oems[o] = (oems[o] ?? 0) + 1; });
      const top = Object.entries(oems).sort((a, b) => b[1] - a[1])[0]?.[0];
      let org = top ? PARTNER_OEM[top] : undefined;
      if (!org && (/IT|Enterprise|Cloud/i.test(t.lob)) && i % 2 === 0) org = "Accenture (MSP)";
      if (!org || (counts[org] ?? 0) >= 6) return t;
      counts[org] = (counts[org] ?? 0) + 1;
      changed = true;
      return { ...t, organization: org, events: [...t.events, { id: uid("e"), at: t.createdAt, actor: ME, text: `shared with ${org} in the partner portal` }] };
    });
    if (changed) ticketsSlice.set(next);
    partnerSeedSlice.set(true);
  } catch { /* storage unavailable: keep the seed as is */ }
}
seedPartnerTickets();

export const partnerProgressSlice = createSlice<Record<string, PartnerProgress>>("rmPartnerProgress", () => {
  const out: Record<string, PartnerProgress> = {};
  ticketsSlice.get().filter((t) => t.organization).forEach((t, i) => {
    out[t.id] = { progress: t.status === "Done" ? 100 : t.status === "In Review" ? 90 : t.status === "Waiting on vendor" ? 40 + (i % 3) * 10 : t.status === "In Progress" ? 25 + (i % 4) * 10 : 0, updatedAt: daysAgo(1 + (i % 5)), by: t.organization!, eta: daysFromNow(7 + i * 3) };
  });
  return out;
});

const VERSIONS: Record<string, string[]> = {
  "Ericsson (OEM)": ["Cloud Core 1.14 CP3", "vEPG 3.21 EP2", "CCDM 1.12.4", "PCC 1.30 HF1"],
  "Nokia (OEM)": ["Cloud Mobile Gateway 23.10 R2", "NetAct 22 FP2304", "TAS 21.8 SP3", "SR OS 23.10.R4"],
  "Accenture (MSP)": ["Ansible playbook rel-2025.11", "Golden image 2025-11", "WSUS ring 2", "Intune baseline v14"],
};
export const vendorUpdatesSlice = createSlice<VendorUpdate[]>("rmVendorUpdates", () => {
  const out: VendorUpdate[] = [];
  ticketsSlice.get().filter((t) => t.organization).forEach((t, i) => {
    const org = t.organization!;
    const vers = VERSIONS[org] ?? VERSIONS["Accenture (MSP)"];
    const base: VendorStatus = t.status === "Done" || t.status === "In Review" ? "fixed" : t.status === "Waiting on vendor" ? "patch_scheduled" : t.status === "In Progress" ? "patch_available" : "acknowledged";
    if (t.status === "To Do" && i % 2 === 0) return; // not picked up yet
    const at = daysAgo(1 + (i % 6));
    out.push({ id: uid("vu"), ticketId: t.id, org, status: base, version: base === "acknowledged" ? undefined : vers[i % vers.length], eta: base === "patch_scheduled" ? daysFromNow(10 + i * 2) : undefined,
      advisory: org.includes("OEM") ? `${org.startsWith("Ericsson") ? "PSIRT" : "NSA"}-2025-${String(310 + i * 7).padStart(4, "0")}` : undefined,
      comment: base === "patch_scheduled" ? "Fix is in the next correction package; lab validation is booked." : base === "patch_available" ? "Patch released; install guide attached to the advisory." : base === "fixed" ? "Rolled out in the agreed change window." : "Request received; triaging impact on your release.", at, by: org });
    t.vulnIds.slice(0, 6).forEach((vid, j) => {
      const st: VendorStatus = j === 2 && base !== "acknowledged" ? "workaround" : j === 4 && base !== "fixed" ? "investigating" : base;
      out.push({ id: uid("vu"), ticketId: t.id, vulnId: vid, org, status: st, version: st === "patch_available" || st === "patch_scheduled" || st === "fixed" ? vers[(i + j) % vers.length] : undefined,
        eta: st === "patch_scheduled" ? daysFromNow(10 + i * 2 + j) : undefined, comment: st === "workaround" ? "Restrict the management interface to the OAM VLAN until the fix ships." : undefined, at: daysAgo(1 + (i % 6) + j * 0.3), by: org });
    });
  });
  return out;
});
export const attachmentsSlice = createSlice<TicketAttachment[]>("rmAttachments", () => {
  const out: TicketAttachment[] = [];
  ticketsSlice.get().filter((t) => t.organization && t.status !== "To Do").forEach((t, i) => {
    const org = t.organization!;
    if (i % 2 === 1) return;
    out.push({ id: uid("at"), ticketId: t.id, name: org.includes("OEM") ? `${org.split(" ")[0]}_security_advisory_${t.id}.pdf` : `change_plan_${t.id}.docx`, size: 182_000 + i * 23_517, type: org.includes("OEM") ? "application/pdf" : "application/msword", by: org, at: daysAgo(2 + (i % 4)) });
  });
  return out;
});

/** Latest vendor update per vulnerability (key = vulnId) and for the ticket overall (key = ""). */
export function latestVendor(updates: VendorUpdate[], ticketId: string): Map<string, VendorUpdate> {
  const m = new Map<string, VendorUpdate>();
  for (const u of updates) {
    if (u.ticketId !== ticketId) continue;
    const k = u.vulnId ?? "";
    const cur = m.get(k);
    if (!cur || u.at >= cur.at) m.set(k, u);
  }
  return m;
}
/** Latest vendor status for a vulnerability across all tickets. */
export function latestVendorForVuln(updates: VendorUpdate[], vulnId: string): VendorUpdate | undefined {
  let best: VendorUpdate | undefined;
  for (const u of updates) if (u.vulnId === vulnId && (!best || u.at >= best.at)) best = u;
  return best;
}

export interface VendorInput { status: VendorStatus; version?: string; eta?: string; advisory?: string; comment?: string }
function applyVendorToVuln(v: Vulnerability, s: VendorStatus): Vulnerability {
  if (v.status === "resolved") return v;
  const tags = v.tags.filter((t) => t !== FP_PENDING_TAG);
  if (s === "not_affected") return { ...v, tags: [...tags, FP_PENDING_TAG] };
  if (s === "patch_available" || s === "patch_scheduled" || s === "fixed" || s === "workaround") return { ...v, tags, solutionStatus: "solution_available" };
  if (s === "wont_fix") return { ...v, tags, solutionStatus: "solution_not_available" };
  return { ...v, tags };
}
/**
 * Record vendor statuses. `vulnIds` empty = the ticket overall; `all` also sets the ticket-level
 * status. Each saved status updates the vulnerability's solution status (see applyVendorToVuln).
 */
export function setVendorStatus(ticketId: string, org: string, vulnIds: string[], input: VendorInput, opts: { overall?: boolean; actor?: string } = {}) {
  const t = ticketsSlice.get().find((x) => x.id === ticketId);
  if (!t) return;
  const actor = opts.actor ?? org;
  const at = new Date().toISOString();
  const clean = { status: input.status, version: input.version?.trim() || undefined, eta: input.eta || undefined, advisory: input.advisory?.trim() || undefined, comment: input.comment?.trim() || undefined };
  const entries: VendorUpdate[] = [];
  if (opts.overall || vulnIds.length === 0) entries.push({ id: uid("vu"), ticketId, org, ...clean, at, by: actor });
  vulnIds.forEach((vid) => entries.push({ id: uid("vu"), ticketId, vulnId: vid, org, ...clean, at, by: actor }));
  vendorUpdatesSlice.set((l) => [...l, ...entries]);
  if (vulnIds.length) {
    const byId = new Map(vulnIds.map((id) => [id, true]));
    vulnsSlice.set((l) => l.map((v) => (byId.has(v.id) ? applyVendorToVuln(v, clean.status) : v)));
  }
  const label = VENDOR_STATUS_LABEL[clean.status];
  const vulns = vulnsSlice.get();
  const what = vulnIds.length === 0 ? "the ticket" : vulnIds.length === 1 ? (vulns.find((v) => v.id === vulnIds[0])?.cve ?? "1 vulnerability") : `${vulnIds.length} vulnerabilities`;
  const extra = [clean.version && `version ${clean.version}`, clean.eta && `ETA ${new Date(clean.eta).toLocaleDateString()}`, clean.advisory && `advisory ${clean.advisory}`].filter(Boolean).join(", ");
  patchTicket(ticketId, (x) => addTicketEvent(x, `set vendor status “${label}” for ${what}${extra ? ` (${extra})` : ""}`, actor));
  if (clean.comment) addTicketComment(ticketId, `[${label}] ${clean.comment}`, actor);
  if (clean.status === "not_affected" && vulnIds.length) notify(`${org}: not affected on ${ticketId}`, `${what} flagged as not affected; verify and close as false positive.`, `/remediation/tickets/${ticketId}`, "high");
  else notify(`${org} updated ${ticketId}`, `Vendor status: ${label} for ${what}`, `/remediation/tickets/${ticketId}`, "info");
  logActivity(`${org} set vendor status “${label}” for ${what} on ${ticketId}`, actor, `/remediation/tickets/${ticketId}`);
}
/** Internal: confirm or reject a vendor's "not affected" statement. */
export function verifyNotAffected(ticketId: string, vulnId: string, confirm: boolean) {
  vulnsSlice.set((l) => l.map((v) => {
    if (v.id !== vulnId) return v;
    const tags = v.tags.filter((t) => t !== FP_PENDING_TAG);
    return confirm ? { ...v, tags, status: "resolved", resolution: "false_positive", solutionStatus: "resolved" } : { ...v, tags };
  }));
  const cve = vulnsSlice.get().find((v) => v.id === vulnId)?.cve ?? vulnId;
  patchTicket(ticketId, (x) => addTicketEvent(x, confirm ? `verified the vendor's not-affected statement and closed ${cve} as a false positive` : `rejected the vendor's not-affected statement for ${cve}`));
  logActivity(confirm ? `closed ${cve} as a false positive (vendor not affected)` : `rejected the not-affected statement for ${cve}`, ME, `/remediation/tickets/${ticketId}`);
}

export function partnerUpdate(ticketId: string, org: string, p: { progress?: number; status?: TicketStatus; note?: string; eta?: string }) {
  const actor = `${org}`;
  const at = new Date().toISOString();
  const prev = partnerProgressSlice.get()[ticketId];
  const pct = p.progress == null ? prev?.progress ?? 0 : Math.max(0, Math.min(100, Math.round(p.progress)));
  const note = p.note?.trim() || undefined;
  if (note || p.eta || p.progress != null) {
    partnerProgressSlice.set((m) => ({ ...m, [ticketId]: { progress: pct, updatedAt: at, by: actor, eta: p.eta ?? prev?.eta, note: note ?? prev?.note } }));
  }
  if (note || p.eta) {
    patchTicket(ticketId, (t) => addTicketEvent({ ...t, progressNote: note ?? (t as Ticket & { progressNote?: string }).progressNote, progressAt: at } as Ticket,
      `posted an update${p.eta ? ` (ETA ${new Date(p.eta).toLocaleDateString()})` : ""}${note ? `: “${note}”` : ""}`, actor));
  }
  if (p.status) moveTicket(ticketId, p.status, undefined, actor);
  const what = [p.status && `moved to ${p.status}`, note].filter(Boolean).join(" · ");
  if (what) {
    notify(`${org} updated ${ticketId}`, what, `/remediation/tickets/${ticketId}`, "info");
    logActivity(`${org} updated ${ticketId}${p.status ? ` (${p.status})` : ""}`, actor, `/remediation/tickets/${ticketId}`);
  }
}
/**
 * How far a ticket is: how many of its vulnerabilities are fixed. Counted from the data (a rescan
 * that no longer finds it, or an accepted closure), never a percentage someone types in.
 */
export interface TicketFix { fixed: number; total: number; pct: number }
export function ticketFixOf(t: Ticket, statusOf: (vulnId: string) => string | undefined): TicketFix {
  const total = t.vulnIds.length;
  const fixed = t.status === "Done" ? total : t.vulnIds.filter((id) => statusOf(id) === "resolved").length;
  return { fixed, total, pct: total ? Math.round((fixed / total) * 100) : t.status === "Done" ? 100 : 0 };
}
/** Hook form of ticketFixOf, reading the current vulnerability statuses. */
export function useTicketFix(): (t: Ticket) => TicketFix {
  const vulns = vulnsSlice.use();
  const status = new Map(vulns.map((v) => [v.id, v.status as string]));
  return (t) => ticketFixOf(t, (id) => status.get(id));
}
export function addAttachment(ticketId: string, file: { name: string; size: number; type?: string }, by: string) {
  const a: TicketAttachment = { id: uid("at"), ticketId, name: file.name, size: file.size, type: file.type || undefined, by, at: new Date().toISOString() };
  attachmentsSlice.set((l) => [...l, a]);
  patchTicket(ticketId, (x) => addTicketEvent(x, `attached ${file.name}`, by));
  logActivity(`attached ${file.name} to ${ticketId}`, by, `/remediation/tickets/${ticketId}`);
  return a;
}
export function removeAttachment(id: string, by: string) {
  const a = attachmentsSlice.get().find((x) => x.id === id);
  if (!a) return;
  attachmentsSlice.set((l) => l.filter((x) => x.id !== id));
  patchTicket(a.ticketId, (x) => addTicketEvent(x, `removed the attachment ${a.name}`, by));
}
export function fmtBytes(n: number) {
  return n >= 1_048_576 ? `${(n / 1_048_576).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} B`;
}
export function setSolutionStatus(ticketId: string, s: SolutionStatus, org: string) {
  const t = ticketsSlice.get().find((x) => x.id === ticketId);
  if (!t) return;
  patchVulns(t.vulnIds, (v) => (v.status === "resolved" ? v : { ...v, solutionStatus: s }));
  patchTicket(ticketId, (x) => addTicketEvent(x, `marked the solution as ${s === "solution_available" ? "available" : "not available"}`, org));
  logActivity(`${org} marked the solution for ${ticketId} as ${s === "solution_available" ? "available" : "not available"}`, "system", `/remediation/tickets/${ticketId}`);
}

/** Risk reduction of a case on a 0–100 scale (saturating, so large cases approach 100). */
export function caseRiskReduction(raw: number) { return Math.max(0, Math.min(100, Math.round(100 * (1 - Math.exp(-raw / 400))))); }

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
