/**
 * OWNER: vulnerabilities area. Analyst notes on vulnerabilities and small helpers that change
 * vulnerability state (assignment, status) so every screen records the change the same way.
 */
import { createSlice, uid } from "./store";
import {
  vulnsSlice, sessionSlice, logActivity, personName, riskPct, RESOLUTION_LABEL, STATUS_LABEL,
  type Source, type Vulnerability, type VulnResolution, type VulnStatus,
} from "./core";
import { isLive, liveAddNote, liveAssign, liveSetStatus, liveSetTags, reportLiveError } from "../live/writes";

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
  if (isLive()) void liveAssign(ids, email);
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
  if (isLive()) void liveSetStatus(ids, status);
  const what = status === "resolved" && resolution ? `${STATUS_LABEL[status]} (${RESOLUTION_LABEL[resolution]})` : STATUS_LABEL[status];
  logActivity(`set ${label(ids)} to ${what}`, ME, ids.length === 1 ? `/vulnerabilities/${ids[0]}` : "/vulnerabilities");
}

export function addVulnNote(vulnId: string, body: string) {
  vulnNotesSlice.set((l) => [{ id: uid("vn"), vulnId, author: sessionSlice.get().userEmail || ME, at: new Date().toISOString(), body }, ...l]);
  // Live mode: saved as a tracking note on the backend; the notes are then re-read from it.
  if (isLive()) void liveAddNote(vulnId, body);
}

export function setVulnTags(id: string, tags: string[]) {
  const before = vulnsSlice.get().find((v) => v.id === id)?.tags ?? [];
  vulnsSlice.set((l) => l.map((v) => (v.id === id ? { ...v, tags } : v)));
  if (isLive()) void liveSetTags(id, tags, before).then((saved) => { if (!saved) reportLiveError("Tags kept in this browser only", "this backend has no analyst tags"); });
}

/** Link a newly created ticket to the vulnerabilities it covers (idempotent). */
export function linkTicket(ticketId: string, vulnIds: string[]) {
  const set = new Set(vulnIds);
  vulnsSlice.set((l) => l.map((v) => (set.has(v.id) && !v.ticketIds.includes(ticketId) ? { ...v, ticketIds: [...v.ticketIds, ticketId] } : v)));
}

/* ------------------------------------------------------------------ risk out of 100 */
/** Overall portfolio risk 0–100: mean of the top-decile open risk scores (at least 5). */
export function portfolioRiskPct(scored: { status: VulnStatus; score: { risk: number } }[]): number {
  const open = scored.filter((v) => v.status !== "resolved").map((v) => v.score.risk).sort((a, b) => b - a);
  if (!open.length) return 0;
  const top = open.slice(0, Math.max(5, Math.ceil(open.length * 0.1)));
  return riskPct(top.reduce((s, x) => s + x, 0) / top.length);
}

/* ------------------------------------------------------------------ trend ranges */
export type TrendGranularity = "day" | "week" | "month" | "year";
export type RangePreset = "this-month" | "last-month" | "last-3-months" | "this-year" | "last-year" | "last-12-months" | "all-time" | "custom";
export const RANGE_PRESETS: { value: RangePreset; label: string; granularity: TrendGranularity }[] = [
  { value: "this-month", label: "This month", granularity: "day" },
  { value: "last-month", label: "Last month", granularity: "day" },
  { value: "last-3-months", label: "Last 3 months", granularity: "week" },
  { value: "this-year", label: "This year", granularity: "month" },
  { value: "last-year", label: "Last year", granularity: "month" },
  { value: "last-12-months", label: "Last 12 months", granularity: "month" },
  { value: "all-time", label: "All time", granularity: "month" },
];

/** "YYYY-MM-DD" in local time, for <input type="date">. */
export function toDateInput(t: number): string {
  const d = new Date(t);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}
/** Parse "YYYY-MM-DD" as local midnight (or end of that day with `end`). NaN when invalid. */
export function fromDateInput(s: string, end = false): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) return NaN;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  return end ? d.getTime() + 86_400_000 - 1 : d.getTime();
}

/** [from, to] in epoch ms for a preset, relative to `now`; `earliest` is used by "All time". */
export function presetRange(p: RangePreset, now: number, earliest: number): [number, number] {
  const d = new Date(now);
  const y = d.getFullYear(), m = d.getMonth();
  switch (p) {
    case "this-month": return [new Date(y, m, 1).getTime(), now];
    case "last-month": return [new Date(y, m - 1, 1).getTime(), new Date(y, m, 1).getTime() - 1];
    case "last-3-months": return [new Date(y, m - 3, d.getDate()).getTime(), now];
    case "this-year": return [new Date(y, 0, 1).getTime(), now];
    case "last-year": return [new Date(y - 1, 0, 1).getTime(), new Date(y, 0, 1).getTime() - 1];
    case "last-12-months": return [new Date(y - 1, m, d.getDate()).getTime(), now];
    case "all-time": return [earliest, now];
    default: return [new Date(y, m, 1).getTime(), now];
  }
}

/** Last millisecond of the bucket that starts at `start`. */
export function bucketEnd(start: number, g: TrendGranularity): number {
  const d = new Date(start);
  if (g === "day") d.setDate(d.getDate() + 1);
  else if (g === "week") d.setDate(d.getDate() + 7);
  else if (g === "month") d.setMonth(d.getMonth() + 1);
  else d.setFullYear(d.getFullYear() + 1);
  return d.getTime() - 1;
}

export function fmtDay(t: number): string {
  return new Date(t).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}
