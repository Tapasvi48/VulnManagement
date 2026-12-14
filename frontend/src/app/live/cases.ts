/**
 * Live mode remediation cases: GET/POST/PATCH /api/cases mapped onto the console's
 * RemediationCase (id = the backend's CASE-0001 ref, liveId = its uuid). The console keeps three
 * case states; the backend's in progress reads as open and closed as resolved.
 */
import { casesSlice, ouForLob, vulnsSlice, type CasePriority, type CaseStatus, type ClosureReason, type RemediationCase } from "../data/core";
import { caseEventsSlice } from "../data/remediation";
import * as api from "./api";
import { reportLiveError } from "./writes";

const PRIO: Record<string, CasePriority> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const STATUS: Record<api.ApiCaseStatus, CaseStatus> = {
  open: "open", in_progress: "open", awaiting_verification: "awaiting_verification", resolved: "resolved", closed: "resolved",
};
const CLOSURE_FROM_API: Record<string, ClosureReason> = {
  patched: "patched", mitigated: "compensating_control", accepted_risk: "accepted_risk", false_positive: "false_positive",
};
const CLOSURE_TO_API: Record<ClosureReason, { status: api.ApiCaseStatus; reason: string }> = {
  patched: { status: "resolved", reason: "patched" },
  compensating_control: { status: "closed", reason: "mitigated" },
  accepted_risk: { status: "closed", reason: "accepted_risk" },
  false_positive: { status: "closed", reason: "false_positive" },
};

export function mapCase(c: api.ApiCase | api.ApiCaseDetail, prev?: RemediationCase): RemediationCase {
  const d = c as api.ApiCaseDetail;
  const vulnIds = Array.isArray(d.vulnerability_items) ? d.vulnerability_items.map((v) => v.id) : prev?.vulnIds ?? [];
  const byId = new Map(vulnsSlice.get().map((v) => [v.id, v]));
  const assetIds = [...new Set(vulnIds.flatMap((id) => byId.get(id)?.assetIds ?? []))];
  const created = c.created_at ?? new Date().toISOString();
  return {
    id: c.ref,
    liveId: c.id,
    title: c.title,
    product: c.product ?? c.vendor ?? "",
    vendor: c.vendor ?? undefined,
    vulnIds,
    assetIds,
    priority: PRIO[c.priority ?? ""] ?? prev?.priority ?? "Medium",
    riskReduction: Math.round((c.hosts_open || assetIds.length) * ((c.max_risk ?? 0) / 10) * 10) / 10,
    status: STATUS[c.status] ?? "open",
    closureReason: c.closure_reason ? CLOSURE_FROM_API[c.closure_reason] : undefined,
    ou: ouForLob(c.lob ?? undefined),
    owner: c.owner ?? undefined,
    ticketId: Array.isArray(d.ticket_items) && d.ticket_items[0] ? d.ticket_items[0].ref : prev?.ticketId,
    createdAt: created,
    dueDate: c.due_date ? new Date(`${c.due_date}T12:00:00Z`).toISOString() : created,
    steps: prev?.steps ?? [],
    origin: c.origin === "advisory" ? "advisory" : "manual",
    watchCves: c.watch_cves,
    lob: c.lob ?? undefined,
    description: c.description ?? undefined,
    advisoryIds: Array.isArray(d.advisory_items) ? d.advisory_items.map((a) => a.id) : prev?.advisoryIds,
  };
}

function eventsOf(d: api.ApiCaseDetail) {
  return d.events.map((e, i) => ({ id: `${d.id}-${i}`, at: e.at ?? d.created_at ?? new Date().toISOString(), actor: e.actor || "system", text: e.detail }));
}

/** Every case, then each one's detail (linked vulnerabilities, events). */
export async function loadCases(): Promise<number> {
  const list = await api.cases.all();
  const prev = new Map(casesSlice.get().map((c) => [c.liveId, c]));
  casesSlice.set(list.map((c) => mapCase(c, prev.get(c.id))));
  const details = await Promise.all(list.slice(0, 300).map((c) => api.cases.detail(c.id).catch(() => undefined)));
  const got = new Map(details.filter((d): d is api.ApiCaseDetail => !!d).map((d) => [d.id, d]));
  casesSlice.set((l) => l.map((c) => { const d = c.liveId ? got.get(c.liveId) : undefined; return d ? mapCase(d, c) : c; }));
  caseEventsSlice.set((m) => { const next = { ...m }; for (const d of got.values()) next[d.ref] = eventsOf(d); return next; });
  return list.length;
}

export async function liveCreateCase(p: api.CaseCreateInput): Promise<RemediationCase> {
  const d = await api.cases.create(p);
  const c = mapCase(d);
  casesSlice.set((l) => [c, ...l.filter((x) => x.liveId !== d.id)]);
  caseEventsSlice.set((m) => ({ ...m, [d.ref]: eventsOf(d) }));
  return c;
}

async function reread(c: RemediationCase) {
  if (!c.liveId) return;
  const d = await api.cases.detail(c.liveId);
  casesSlice.set((l) => l.map((x) => (x.liveId === d.id ? mapCase(d, x) : x)));
  caseEventsSlice.set((m) => ({ ...m, [d.ref]: eventsOf(d) }));
}

export async function liveCaseStatus(c: RemediationCase, status: CaseStatus, reason?: ClosureReason, note?: string) {
  if (!c.liveId) return;
  try {
    if (status === "resolved") {
      const r = CLOSURE_TO_API[reason ?? "patched"];
      await api.cases.update(c.liveId, { status: r.status, closure_reason: r.reason, comment: note });
    } else {
      await api.cases.update(c.liveId, { status: status === "open" ? "open" : "awaiting_verification", comment: note });
    }
  } catch (e) { reportLiveError(`${c.id} not updated`, e); }
  await reread(c).catch(() => undefined);
}

export async function liveCaseFields(c: RemediationCase, changes: Partial<RemediationCase>) {
  if (!c.liveId) return;
  const p: Parameters<typeof api.cases.update>[1] = {};
  if ("owner" in changes) p.owner = changes.owner ?? null;
  if (changes.priority) p.priority = changes.priority.toLowerCase();
  if (changes.dueDate) p.due_date = changes.dueDate.slice(0, 10);
  if (changes.title) p.title = changes.title;
  if (changes.watchCves) p.watch_cves = changes.watchCves;
  if (!Object.keys(p).length) return;
  try { await api.cases.update(c.liveId, p); } catch (e) { reportLiveError(`${c.id} not updated`, e); }
  await reread(c).catch(() => undefined);
}
