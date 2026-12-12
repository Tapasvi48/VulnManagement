/**
 * OWNER: vulnerabilities area. Analyst notes on vulnerabilities and small helpers that change
 * vulnerability state (assignment, status) so every screen records the change the same way.
 */
import { createSlice, uid } from "./store";
import {
  vulnsSlice, logActivity, personName, RESOLUTION_LABEL, STATUS_LABEL,
  type Source, type Vulnerability, type VulnResolution, type VulnStatus,
} from "./core";

export interface VulnNote { id: string; vulnId: string; author: string; at: string; body: string }

export const vulnNotesSlice = createSlice<VulnNote[]>("vuln-notes", () => [
  { id: "vn-1", vulnId: "uv-0001", author: "priya.nair@telecomsec.io", at: new Date(Date.now() - 2 * 86_400_000).toISOString(), body: "Confirmed the vulnerable data-binding path on the internet-facing market data feed. The vendor patch is staged in UAT for the next change window." },
  { id: "vn-2", vulnId: "uv-0006", author: "sam.chen@telecomsec.io", at: new Date(Date.now() - 5 * 86_400_000).toISOString(), body: "Log4j is only present in the archived build agents; the running services were rebuilt last quarter." },
]);

export const ME = "tapasvi@telecomsec.io";

export const SOURCE_COLOR: Record<Source, string> = {
  CrowdStrike: "#e11d48",
  Qualys: "#dc2626",
  SentinelOne: "#7c3aed",
  "Tenable.io": "#0284c7",
  "Tenable.sc": "#1d4ed8",
  Wiz: "#2563eb",
};

function label(ids: string[]) {
  const list = vulnsSlice.get();
  if (ids.length === 1) { const v = list.find((x) => x.id === ids[0]); return v ? v.cve : "1 vulnerability"; }
  return `${ids.length} vulnerabilities`;
}

/** Assign (or unassign, with undefined) a set of vulnerabilities. */
export function assignVulns(ids: string[], email: string | undefined) {
  const set = new Set(ids);
  vulnsSlice.set((l) => l.map((v) => (set.has(v.id) ? { ...v, assignee: email } : v)));
  logActivity(email ? `assigned ${label(ids)} to ${personName(email)}` : `unassigned ${label(ids)}`, ME, ids.length === 1 ? `/vulnerabilities/${ids[0]}` : "/vulnerabilities");
}

/** Change status. A resolution is required when the status is resolved. */
export function setVulnStatus(ids: string[], status: VulnStatus, resolution?: VulnResolution) {
  const set = new Set(ids);
  vulnsSlice.set((l) => l.map((v): Vulnerability => {
    if (!set.has(v.id)) return v;
    if (status === "resolved") return { ...v, status, resolution, solutionStatus: "resolved", lastSeen: v.lastSeen };
    return { ...v, status, resolution: undefined, solutionStatus: v.solutionStatus === "resolved" ? "solution_available" : v.solutionStatus };
  }));
  const what = status === "resolved" && resolution ? `${STATUS_LABEL[status]} (${RESOLUTION_LABEL[resolution]})` : STATUS_LABEL[status];
  logActivity(`set ${label(ids)} to ${what}`, ME, ids.length === 1 ? `/vulnerabilities/${ids[0]}` : "/vulnerabilities");
}

export function addVulnNote(vulnId: string, body: string) {
  vulnNotesSlice.set((l) => [{ id: uid("vn"), vulnId, author: ME, at: new Date().toISOString(), body }, ...l]);
}

export function setVulnTags(id: string, tags: string[]) {
  vulnsSlice.set((l) => l.map((v) => (v.id === id ? { ...v, tags } : v)));
}

/** Link a newly created ticket to the vulnerabilities it covers (idempotent). */
export function linkTicket(ticketId: string, vulnIds: string[]) {
  const set = new Set(vulnIds);
  vulnsSlice.set((l) => l.map((v) => (set.has(v.id) && !v.ticketIds.includes(ticketId) ? { ...v, ticketIds: [...v.ticketIds, ticketId] } : v)));
}
