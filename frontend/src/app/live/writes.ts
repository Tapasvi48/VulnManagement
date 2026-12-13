/**
 * Live mode write-through. The console's own helpers (assignVulns, setVulnStatus, moveTicket,
 * requestException…) update the screen at once; in live mode they also call these, which write
 * to the backend, re-read what changed, and report a failure with the server's own message
 * (and undo the optimistic change by re-reading).
 */
import { ticketsSlice, vulnsSlice, type Ticket, type VulnStatus } from "../data/core";
import { exceptionsSlice, type NewTicket, type RiskException } from "../data/remediation";
import * as api from "./api";
import { LIVE_WORKFLOWS, mapTicket, solutionStatusFor, TICKET_TO_API } from "./map";
import { isLive, liveDataSlice, loadDetails, loadExceptions, loadTicketDetails, loadTickets, refreshVulns, setLiveData, loadScans, loadControls, loadPolicy, loadSop, loadScoring, loadJira, loadTelecom, loadVulns, loadCounts, loadDashboard } from "./sync";

export { isLive };
export const LIVE_ERROR_EVENT = "tsuvm-live-error";
export const LIVE_INFO_EVENT = "tsuvm-live-info";
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
export function reportLiveError(what: string, e: unknown) {
  const detail = `${what}: ${errText(e)}`;
  try { window.dispatchEvent(new CustomEvent(LIVE_ERROR_EVENT, { detail })); } catch { /* no window (tests) */ }
  return detail;
}
function info(text: string) { try { window.dispatchEvent(new CustomEvent(LIVE_INFO_EVENT, { detail: text })); } catch { /* no window */ } }

/* ------------------------------------------------------------------ vulnerabilities */
/** Assign (or unassign) vulnerabilities on the backend. */
export async function liveAssign(ids: string[], email: string | undefined) {
  try {
    if (ids.length === 1) await api.vulns.update(ids[0], { assignee: email ?? null });
    else await api.vulns.bulk(ids, { assignee: email ?? null });
  } catch (e) { reportLiveError("Assignment not saved", e); }
  await refreshVulns(ids);
}
/** Status change → backend solution status (resolved / solution available / no remark). */
export async function liveSetStatus(ids: string[], status: VulnStatus) {
  const byId = new Map(vulnsSlice.get().map((v) => [v.id, v]));
  try {
    // One bulk call per target solution status.
    const groups = new Map<string, string[]>();
    for (const id of ids) { const s = solutionStatusFor(status, byId.get(id)?.live?.solutionStatus); groups.set(s, [...(groups.get(s) ?? []), id]); }
    for (const [s, list] of groups) {
      if (list.length === 1) await api.vulns.update(list[0], { solution_status: s });
      else await api.vulns.bulk(list, { solution_status: s });
    }
  } catch (e) { reportLiveError("Status not saved", e); }
  await refreshVulns(ids);
}
/** Set the backend solution status directly (solution_available, solution_not_available, no_remark, resolved). */
export async function liveSetSolutionStatus(ids: string[], solution_status: string) {
  try { await api.vulns.bulk(ids, { solution_status }); } catch (e) { reportLiveError("Solution status not saved", e); }
  await refreshVulns(ids);
}

/* ------------------------------------------------------------------ tickets */
const systemOf = (workflowId: string): "jira" | "servicenow" | null => (workflowId === LIVE_WORKFLOWS.jira ? "jira" : workflowId === LIVE_WORKFLOWS.servicenow ? "servicenow" : null);
const htmlText = (html: string) => html.replace(/<br\s*\/?>/gi, "\n").replace(/<\/p>/gi, "\n").replace(/<[^>]+>/g, "").replace(/&nbsp;/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&").trim();

/**
 * Create a remediation ticket on the backend (and in Jira / ServiceNow when that workflow is picked).
 * Throws with the server's message; a tracker failure is returned in `externalError` (the ticket exists).
 */
export async function liveCreateTicket(n: NewTicket): Promise<{ ticket: Ticket; externalError?: string }> {
  if (!n.vulnIds.length) throw new Error("Pick at least one vulnerability: backend tickets are raised for vulnerabilities");
  const created = await api.tickets.create({
    vulnerability_ids: n.vulnIds, title: n.title.trim(), assignee: n.assignee ?? null, due_date: n.dueDate ? n.dueDate.slice(0, 10) : null,
    notes: htmlText(n.descriptionHtml) || null, external_system: systemOf(n.workflowId),
  });
  const ticket = mapTicket(created);
  ticketsSlice.set((l) => [ticket, ...l.filter((t) => t.liveId !== created.id)]);
  void loadTicketDetails([created.id]);
  void refreshVulns(n.vulnIds);
  return { ticket, externalError: created.external_error };
}
export async function liveMoveTicket(t: Ticket, status: Ticket["status"]) {
  if (!t.liveId) return;
  try { const d = await api.tickets.update(t.liveId, { status: TICKET_TO_API[status] }); ticketsSlice.set((l) => l.map((x) => (x.liveId === d.id ? mapTicket(d, x) : x))); }
  catch (e) { reportLiveError(`${t.id} not moved`, e); await loadTicketDetails([t.liveId]); }
  void refreshVulns(t.vulnIds);
}
export async function liveTicketComment(t: Ticket, body: string) {
  if (!t.liveId) return;
  try { const d = await api.tickets.update(t.liveId, { comment: body }); ticketsSlice.set((l) => l.map((x) => (x.liveId === d.id ? mapTicket(d, x) : x))); }
  catch (e) { reportLiveError("Comment not saved", e); }
}
export async function liveTicketField(t: Ticket, key: string, value: unknown) {
  if (!t.liveId) return;
  const p: Parameters<typeof api.tickets.update>[1] = {};
  if (key === "assignee") p.assignee = (value as string | undefined) ?? null;
  else if (key === "dueDate") p.due_date = value ? String(value).slice(0, 10) : null;
  else if (key === "title") p.title = String(value ?? "");
  else return; // the backend has no field for it (priority, organization…): stays local
  try { const d = await api.tickets.update(t.liveId, p); ticketsSlice.set((l) => l.map((x) => (x.liveId === d.id ? mapTicket(d, x) : x))); }
  catch (e) { reportLiveError("Ticket not updated", e); await loadTicketDetails([t.liveId]); }
}
/** Raise an existing ticket in Jira or ServiceNow (the backend talks to the tracker). */
export async function livePushTicket(t: Ticket, system: "jira" | "servicenow") {
  if (!t.liveId) throw new Error("Not a backend ticket");
  const d = await api.tickets.pushExternal(t.liveId, system);
  ticketsSlice.set((l) => l.map((x) => (x.liveId === d.id ? mapTicket(d, x) : x)));
  return d;
}
/** Two-way status sync of one linked ticket with its tracker. */
export async function liveSyncTicket(t: Ticket) {
  if (!t.liveId) throw new Error("Not a backend ticket");
  const out = await api.tickets.syncExternal(t.liveId);
  await loadTicketDetails([t.liveId]);
  return out;
}

/* ------------------------------------------------------------------ exceptions */
function scopeFor(vulnIds: string[]) {
  const vs = vulnsSlice.get().filter((v) => vulnIds.includes(v.id));
  const cves = [...new Set(vs.flatMap((v) => v.live?.cves ?? []))];
  return {
    cves,
    // Without a CVE the exception is scoped by name; LOB and node type narrow it to these vulnerabilities.
    name_contains: cves.length ? "" : vs.length === 1 ? vs[0].title : "",
    lobs: [...new Set(vs.map((v) => v.lob).filter(Boolean))],
    node_types: [...new Set(vs.map((v) => v.live?.nodeType ?? "").filter(Boolean))],
  };
}
let excSeq = 0;
/** Request (pending) a risk exception for vulnerabilities. Throws with the server's message. */
export async function liveRequestException(x: Pick<RiskException, "title" | "vulnIds" | "justification" | "compensatingControl" | "approver" | "expiresAt">, requester: string): Promise<RiskException> {
  const scope = scopeFor(x.vulnIds);
  if (!scope.cves.length && !scope.name_contains) throw new Error("These vulnerabilities have no CVE; request the exception for one vulnerability at a time");
  const reference = `EXC-${new Date().toISOString().slice(2, 10).replace(/-/g, "")}-${(Date.now() % 100000).toString().padStart(5, "0")}${++excSeq}`;
  const rec = await api.exceptions.save({
    reference, title: x.title, status: "pending", reason: [x.justification, x.compensatingControl && `Compensating control: ${x.compensatingControl}`].filter(Boolean).join("\n"),
    approver: x.approver || null, requested_by: requester || null, expires_at: x.expiresAt, ...scope,
  });
  await loadExceptions();
  return exceptionsSlice.get().find((e) => e.liveId === rec.id) ?? { ...x, id: rec.reference, assetIds: [], requester, status: "requested", createdAt: new Date().toISOString(), history: [], liveId: rec.id };
}
/** Approve, reject or revoke (withdraw) an exception; the scope stays as recorded. */
export async function liveDecideException(id: string, decision: "approved" | "rejected" | "revoked", note?: string) {
  const rec = exceptionRecord(id);
  if (!rec) return reportLiveError("Exception not found on the backend", id);
  try {
    await api.exceptions.save({
      reference: rec.reference, title: rec.title, status: decision === "revoked" ? "withdrawn" : decision,
      reason: note ? [rec.reason, `${decision}: ${note}`].filter(Boolean).join("\n") : rec.reason, approver: rec.approver, requested_by: rec.requested_by,
      expires_at: decision === "revoked" ? new Date().toISOString() : rec.expires_at, ...scopeOf(rec),
    });
  } catch (e) { reportLiveError(`${id} not ${decision}`, e); }
  await loadExceptions();
  void loadVulns().then(() => loadCounts());
}
export async function liveExtendException(id: string, days: number) {
  const rec = exceptionRecord(id);
  if (!rec) return;
  const base = Math.max(Date.now(), rec.expires_at ? new Date(rec.expires_at).getTime() : Date.now());
  try { await api.exceptions.save({ reference: rec.reference, title: rec.title, status: rec.status === "rejected" ? rec.status : "approved", reason: rec.reason, approver: rec.approver, requested_by: rec.requested_by, expires_at: new Date(base + days * 86_400_000).toISOString(), ...scopeOf(rec) }); }
  catch (e) { reportLiveError(`${id} not extended`, e); }
  await loadExceptions();
}
function scopeOf(r: api.RiskExceptionRecord) {
  const s = r.scope ?? {};
  return { cves: s.cves ?? [], plugin_ids: s.plugin_ids ?? [], name_contains: s.name_contains ?? "", hosts: s.hosts ?? [], node_types: s.node_types ?? [], lobs: s.lobs ?? [] };
}
function exceptionRecord(id: string): api.RiskExceptionRecord | undefined {
  return (liveDataSlice.get().exceptions ?? []).find((r) => r.reference === id || r.id === id);
}

/* ------------------------------------------------------------------ scans */
export async function liveUploadScan(file: File, lobId: string) {
  const s = await api.scans.upload(file, file.name, lobId);
  await loadScans();
  return s;
}
/** Poll one scan job until it finishes (or `tries` run out), refreshing the data when it does. */
export async function pollScan(id: string, onUpdate: (s: api.ScanImport) => void, tries = 120) {
  for (let i = 0; i < tries; i++) {
    const s = await api.scans.get(id);
    onUpdate(s);
    if (!/pending|processing|running|queued|uploaded|parsing/i.test(s.status)) {
      await loadScans();
      if (/complete|done|success|processed/i.test(s.status)) { info(`${s.filename}: ${s.finding_count} findings imported`); void reloadVulnData(); }
      return s;
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  return undefined;
}
export async function reloadVulnData() {
  const { loadAll } = await import("./sync");
  await loadAll();
}

/* ------------------------------------------------------------------ settings */
export async function liveSaveScoring(p: api.ScoringConfigUpdate) { const c = await api.scoring.save(p); setLiveData({ scoring: c }); await loadScoring(); return c; }
export async function liveSavePolicy(p: api.RemediationPolicy) { const c = await api.policy.save(p); await loadPolicy(); return c; }
export async function liveSaveSop(p: api.SopRuleCreate, id?: string) { const r = id ? await api.sop.update(id, p) : await api.sop.create(p); await loadSop(); return r; }
export async function liveDeleteSop(id: string) { await api.sop.remove(id); await loadSop(); }
export async function liveSaveStatusMap(m: Record<string, string>) { const j = await api.jira.saveStatusMap(m); await loadJira(); return j; }
export async function liveSaveTelecom(p: api.TelecomProfileUpdate) { const t = await api.scoring.saveTelecom(p); setLiveData({ telecom: t }); return t; }
export async function liveSaveControl(p: api.CompensatingControlInput, id?: string) { const c = await api.controls.save(p, id); await loadControls(); return c; }
export async function liveDeleteControl(id: string) { await api.controls.remove(id); await loadControls(); }
/** Re-score every vulnerability on the backend and follow the run until it ends. */
export async function liveReprioritize(onProgress?: (s: api.ReprioritizeStatus) => void) {
  let s = await api.vulns.reprioritize();
  setLiveData({ reprioritize: s });
  for (let i = 0; i < 400 && s.status === "running"; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    s = await api.vulns.reprioritizeStatus();
    setLiveData({ reprioritize: s });
    onProgress?.(s);
  }
  await loadVulns(); void loadCounts(); void loadDashboard(); void loadTelecom();
  void loadDetails(); // scores that moved need their breakdown again
  return s;
}
export { loadTickets };

/* ------------------------------------------------------------------ lines of business */
/** Create or rename a line of business on the backend (owner, colour and repository stay in this browser). */
export async function liveSaveLob(p: { name: string; description: string }, id?: string) {
  const l = id ? await api.lobs.update(id, p) : await api.lobs.create(p);
  await reloadVulnData(); // a rename moves vulnerabilities and hosts with it
  return l;
}
/** Retire a line of business: deactivated on the backend, its scans, hosts and vulnerabilities are kept. */
export async function liveDeleteLob(id: string) {
  await api.lobs.update(id, { is_active: false });
  await reloadVulnData();
}
