/**
 * Live mode write-through. The console's own helpers (assignVulns, setVulnStatus, moveTicket,
 * requestException…) update the screen at once; in live mode they also call these, which write
 * to the backend, re-read what changed, and report a failure with the server's own message
 * (and undo the optimistic change by re-reading).
 */
import { assetsSlice, ticketsSlice, vulnsSlice, type Asset, type Ticket, type VulnStatus } from "../data/core";
import { exceptionsSlice, type NewTicket, type RiskException } from "../data/remediation";
import { refreshPrioritization, trackJob } from "./jobs";
import * as api from "./api";
import { LIVE_WORKFLOWS, mapAsset, mapTicket, mapVuln, orgName, PRIO_TO_API, solutionStatusFor, TICKET_TO_API } from "./map";
import { isLive, liveDataSlice, loadDetails, notesOf, setNotes, loadExceptions, loadTicketDetails, loadTickets, refreshVulns, setLiveData, loadScans, loadControls, loadPolicy, loadSop, loadScoring, loadJira, loadTelecom, loadVulns, loadCounts, loadDashboard } from "./sync";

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

/** Add an analyst note: stored on the backend as a tracking note, then the vulnerability's notes are re-read. */
export async function liveAddNote(id: string, body: string) {
  try { const t = await api.vulns.addNote(id, body); setNotes(id, notesOf(id, t.events ?? [])); }
  catch (e) { reportLiveError("Note not saved", e); }
}
/**
 * Save a vulnerability's tags. The backend keeps system tags (KEV, scanner tags…) itself; the
 * console sends the analyst's own tags only (everything shown that is not a system tag).
 * Returns false when the backend has no analyst tags (older version): the tags stay in this browser.
 */
export async function liveSetTags(id: string, tags: string[], before: string[]): Promise<boolean> {
  const v = vulnsSlice.get().find((x) => x.id === id);
  if (!v?.live || v.live.userTags === undefined) return false;
  const system = before.filter((t) => !v.live!.userTags!.includes(t));
  const user = tags.filter((t) => !system.includes(t));
  try {
    const g = await api.vulns.update(id, { tags: user });
    vulnsSlice.set((l) => l.map((x) => (x.id === id ? mapVuln(g, x) : x)));
  } catch (e) { reportLiveError("Tags not saved", e); await refreshVulns([id]); }
  return true;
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
  const org = orgName(n.organization) || null;
  let created = await api.tickets.create({
    vulnerability_ids: n.vulnIds, title: n.title.trim(), assignee: n.assignee ?? null, due_date: n.dueDate ? n.dueDate.slice(0, 10) : null,
    notes: htmlText(n.descriptionHtml) || null, external_system: systemOf(n.workflowId), organization: org,
  });
  // Older backends have no organization field and share a ticket with a partner by its assignee.
  if (org && !("organization" in created) && (created.assignee ?? "").toLowerCase() !== org.toLowerCase()) {
    created = { ...created, ...(await api.tickets.update(created.id, { assignee: org })) };
  }
  if (n.priority && PRIO_TO_API[n.priority] !== created.priority) {
    try { created = { ...created, ...(await api.tickets.update(created.id, { priority: PRIO_TO_API[n.priority] })) }; } catch (e) { reportLiveError("Priority not saved", e); }
  }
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
  else if (key === "priority") p.priority = PRIO_TO_API[value as Ticket["priority"]];
  else if (key === "organization") p.organization = orgName(value as string | undefined) || null;
  else return; // the backend has no field for it: stays local
  try {
    let d = await api.tickets.update(t.liveId, p);
    // Older backends ignore `organization`: share by assignee instead (what their portal keys on).
    if ("organization" in p && !("organization" in d)) d = await api.tickets.update(t.liveId, { assignee: p.organization ?? null });
    ticketsSlice.set((l) => l.map((x) => (x.liveId === d.id ? mapTicket(d, x) : x)));
  }
  catch (e) { reportLiveError("Ticket not updated", e); await loadTicketDetails([t.liveId]); }
}
/** Delete a ticket (admins; newer backends only). */
export async function liveDeleteTicket(t: Ticket) {
  if (!t.liveId) throw new Error("Not a backend ticket");
  await api.tickets.remove(t.liveId);
  ticketsSlice.set((l) => l.filter((x) => x.liveId !== t.liveId));
  void refreshVulns(t.vulnIds);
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
/**
 * Request (pending) a risk exception for exactly these vulnerabilities (`vulnerability_ids`, stored
 * as their group keys). Older backends without that scope get CVE + LOB + node type instead, which
 * can also cover other vulnerabilities with the same CVE. Throws with the server's message.
 */
export async function liveRequestException(x: Pick<RiskException, "title" | "vulnIds" | "justification" | "compensatingControl" | "approver" | "expiresAt">, requester: string): Promise<RiskException> {
  if (!x.vulnIds.length) throw new Error("Pick at least one vulnerability");
  const reference = `EXC-${new Date().toISOString().slice(2, 10).replace(/-/g, "")}-${(Date.now() % 100000).toString().padStart(5, "0")}${++excSeq}`;
  const base = {
    reference, title: x.title, status: "pending", reason: [x.justification, x.compensatingControl && `Compensating control: ${x.compensatingControl}`].filter(Boolean).join("\n"),
    approver: x.approver || null, requested_by: requester || null, expires_at: x.expiresAt,
  };
  let rec: api.RiskExceptionRecord | undefined;
  try { rec = await api.exceptions.save({ ...base, vulnerability_ids: x.vulnIds }); }
  catch (e) { if (!(e instanceof api.LiveError && e.status === 400)) throw e; } // older backend: no scope given
  if (!rec || !(rec.scope?.group_keys ?? []).length) {
    // The backend ignored vulnerability_ids (older version): scope by CVE / name, LOB and node type.
    const scope = scopeFor(x.vulnIds);
    if (!scope.cves.length && !scope.name_contains) throw new Error("These vulnerabilities have no CVE; request the exception for one vulnerability at a time");
    rec = await api.exceptions.save({ ...base, ...scope });
  }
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

/* ------------------------------------------------------------------ assets */
/** Console criticality (1–5) → the backend's criticality label. */
export const CRIT_TO_API: Record<number, string> = { 5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info" };
/** Asset fields the backend stores (and scores on); everything else an edit touches stays in this browser. */
const HOST_FIELDS: (keyof Asset)[] = ["criticality", "nodeType", "owner", "public", "edrInstalled"];
export function hostPatchOf(changes: Partial<Asset>): { patch: api.HostPatch; localOnly: string[] } {
  const patch: api.HostPatch = {};
  if (changes.criticality !== undefined) patch.criticality = CRIT_TO_API[changes.criticality] ?? null;
  if ("nodeType" in changes) patch.node_type = changes.nodeType || null;
  if ("owner" in changes) patch.owner = changes.owner || null;
  if (changes.public !== undefined) patch.internet_exposed = changes.public;
  if (changes.edrInstalled !== undefined) patch.edr_installed = changes.edrInstalled;
  const localOnly = Object.keys(changes).filter((k) => !HOST_FIELDS.includes(k as keyof Asset));
  return { patch, localOnly };
}
/**
 * Save an asset edit (one asset or a selection) on the backend. A change to a deduplication field
 * regroups the asset's vulnerabilities in a background job (followed in the top bar); their scores
 * wait for the next prioritization run. The queue is re-read after it. Fields with no backend
 * column (LOB move, org unit, tags…) stay in this browser; the result names them.
 */
export async function liveSaveAssets(ids: string[], changes: Partial<Asset>): Promise<{ saved: number; failed: number; localOnly: string[] }> {
  const { patch, localOnly } = hostPatchOf(changes);
  if (!Object.keys(patch).length) return { saved: 0, failed: 0, localOnly };
  let saved = 0; let failed = 0; let lastErr: unknown;
  const updated = new Map<string, Asset>();
  for (const id of ids) {
    try {
      const h = await api.hosts.update(id, patch);
      updated.set(id, mapAsset(h)); saved++;
      if (h.regroup_job_id) trackJob(h.regroup_job_id);
    } catch (e) { failed++; lastErr = e; }
  }
  // Keep the local-only fields the edit (or earlier edits) set; take the backend's for the rest.
  // (hypervisorId is already resolved to an asset id on the loaded list, so it is kept as is.)
  assetsSlice.set((l) => l.map((a) => {
    const u = updated.get(a.id);
    return u ? { ...u, ou: a.ou, tags: a.tags, hypervisorId: a.hypervisorId } : a;
  }));
  if (failed) reportLiveError(`${failed} of ${ids.length} asset${ids.length === 1 ? "" : "s"} not saved`, lastErr);
  if (saved) { await loadVulns(); void loadCounts(); void loadDashboard(); void loadDetails(); void refreshPrioritization(); }
  return { saved, failed, localOnly };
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
/** Create or edit a line of business on the backend (name, description, owner, Tenable repository; the colour stays in this browser). */
export async function liveSaveLob(p: { name: string; description: string; owner_email?: string | null; tenable_repository?: string | null }, id?: string) {
  const l = id ? await api.lobs.update(id, p) : await api.lobs.create(p);
  await reloadVulnData(); // a rename moves vulnerabilities and hosts with it
  return l;
}
/** Retire a line of business: deactivated on the backend, its scans, hosts and vulnerabilities are kept. */
export async function liveDeleteLob(id: string) {
  await api.lobs.update(id, { is_active: false });
  await reloadVulnData();
}
