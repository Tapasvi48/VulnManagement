/**
 * Live mode data adapter: loads the backend into the console's slices (mapped to the console's
 * own types, see map.ts) and keeps the backend-only data (scoring weights, SLA policy, SOP rules,
 * Jira mapping, dashboard numbers…) in `liveDataSlice`. Each resource has a load state with the
 * real error text, which the pages show (LiveStatus in ui.tsx).
 */
import { createSlice, setLiveMode, isLiveMode } from "../data/store";
import {
  DEFAULT_RISK, assetsSlice, casesSlice, findingsSlice, lobsSlice, riskSlice, sessionSlice, ticketsSlice, usersSlice, vulnsSlice, workflowsSlice,
  type Finding, type Role, type Ticket, type TicketWorkflow, type Vulnerability,
} from "../data/core";
import { exceptionsSlice } from "../data/remediation";
import { slaSlice } from "../data/governance";
import { vulnNotesSlice, type VulnNote } from "../data/vulns";
import { backendBase } from "../data/platform";
import * as api from "./api";
import { findingsOf, linkHypervisors, LIVE_WORKFLOWS, mapAsset, mapException, mapLob, mapTicket, mapUser, mapVuln } from "./map";

/* ------------------------------------------------------------------ mode */
/** Live mode = a backend URL is configured (connection settings, or VITE_API_BASE_URL at build time). */
export function isLive(): boolean { return !!backendBase(); }

const now = () => new Date().toISOString();
const LIVE_WF: TicketWorkflow[] = [
  { id: LIVE_WORKFLOWS.internal, name: "Remediation tickets", system: "Internal", project: "TKT", issueType: "Ticket", createdAt: now() },
  { id: LIVE_WORKFLOWS.jira, name: "Jira", system: "Jira", project: "Jira", issueType: "Task", createdAt: now() },
  { id: LIVE_WORKFLOWS.servicenow, name: "ServiceNow", system: "ServiceNow", project: "ServiceNow", issueType: "Incident", createdAt: now() },
];

/** Slices whose data comes from the backend: empty until loaded and never saved to localStorage. */
const LIVE_SEEDS: Record<string, () => unknown> = {
  vulns: () => [], assets: () => [], findings: () => [], tickets: () => [], lobs: () => [], users: () => [], cases: () => [],
  rmExceptions: () => [], notifications: () => [], activity: () => [], workflows: () => LIVE_WF,
  // Notes are the backend's tracking notes, loaded per vulnerability (ensureDetail / loadNotes).
  "vuln-notes": () => [],
  session: () => ({ userEmail: "", viewAs: "viewer" as Role, live: true }),
  // Read from the backend (threshold, SLA days) so the local copies are not saved over the demo's.
  "risk.v3": () => ({ ...DEFAULT_RISK }),
  sla: () => ({ critical: 15, high: 30, medium: 60, low: 120, reminderDays: 3, escalateAfterDays: 7 }),
};
/** Switch the store before anything renders. Returns whether the console runs live. */
export function initMode(): boolean {
  const live = isLive();
  if (live !== isLiveMode()) setLiveMode(live, LIVE_SEEDS);
  return live;
}

/* ------------------------------------------------------------------ load state */
export type Resource =
  | "lobs" | "vulns" | "details" | "assets" | "findings" | "tickets" | "exceptions" | "controls" | "policy" | "scoring" | "telecom"
  | "sop" | "jira" | "dashboard" | "scans" | "users" | "counts" | "cases";
export interface LoadState { state: "idle" | "loading" | "ready" | "error"; error?: string; at?: string; total?: number; note?: string }
export const liveStatusSlice = createSlice<Partial<Record<Resource, LoadState>>>("live.status", () => ({}), { persist: false, live: "shared" });

export interface LiveData {
  user?: api.AuthUser;
  scoring?: api.ScoringConfig;
  telecom?: api.TelecomProfile;
  policy?: api.RemediationPolicy;
  sop?: api.SopRule[];
  jira?: api.JiraSettings;
  controls?: api.CompensatingControl[];
  exceptions?: api.RiskExceptionRecord[];
  metrics?: api.DashboardMetrics;
  ciso?: api.CisoOverview;
  /** Scan-dated posture (newer backends; absent on older ones). */
  scanMetrics?: api.ScanMetrics;
  scans?: api.ScanImport[];
  counts?: api.VulnerabilityCounts;
  rawFindings?: { total: number; items: api.ApiFinding[] };
  apiLobs?: api.LineOfBusiness[];
  reprioritize?: api.ReprioritizeStatus;
  /** How the whole asset estate splits (GET /api/hosts/counts) - the totals pages show. */
  hostCounts?: api.HostCounts;
  /** Backend SLA deadline per unified vulnerability id. */
  deadlines?: Record<string, { due: string | null; state: string; slaDays: number | null }>;
  /** How many unified vulnerabilities the backend holds (the browser keeps the top VULN_CAP). */
  vulnTotal?: number;
}
export const liveDataSlice = createSlice<LiveData>("live.data", () => ({}), { persist: false, live: "shared" });
export const setLiveData = (p: Partial<LiveData>) => liveDataSlice.set((d) => ({ ...d, ...p }));

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
function mark(r: Resource, s: LoadState) { liveStatusSlice.set((m) => ({ ...m, [r]: s })); }

/** Run one resource load, recording loading / ready / error (with the server's message). */
export async function track<T>(r: Resource, fn: () => Promise<T>, total?: (x: T) => number | undefined): Promise<T | undefined> {
  mark(r, { ...(liveStatusSlice.get()[r] ?? {}), state: "loading", error: undefined });
  try {
    const out = await fn();
    mark(r, { state: "ready", at: now(), total: total?.(out) });
    return out;
  } catch (e) {
    mark(r, { state: "error", error: errText(e), at: now() });
    return undefined;
  }
}

/* ------------------------------------------------------------------ session */
export function applyUser(u: api.AuthUser) {
  setLiveData({ user: u });
  sessionSlice.set({ userEmail: u.email, userName: u.name, viewAs: u.role as Role, organization: u.organization ?? undefined, lobScope: u.lob_scope ?? [], live: true });
}

/* ------------------------------------------------------------------ loaders */
export async function loadLobs() {
  return track("lobs", async () => {
    const list = await api.lobs.list();
    setLiveData({ apiLobs: list });
    const prev = new Map(lobsSlice.get().map((l) => [l.id, l]));
    lobsSlice.set(list.map((l, i) => mapLob(l, i, prev.get(l.id))));
    return list;
  }, (x) => x.length);
}

export async function loadScoring() {
  return track("scoring", async () => {
    const cfg = await api.scoring.config();
    setLiveData({ scoring: cfg });
    // The backend's prioritize threshold (0–100) is the console's threshold.
    riskSlice.set((r) => ({ ...r, threshold: Math.max(0, Math.min(1, (cfg.options?.prioritize_threshold ?? 60) / 100)) }));
    return cfg;
  });
}

/** Unified vulnerabilities held in the browser: the top VULN_CAP in the backend's priority order
 *  (bucket, then risk score). Beyond that the Unified / Prioritized tabs fetch what a search or
 *  filter matches from the backend (loadMatchingVulns), and totals come from /counts. Each row
 *  carries a slim breakdown; the full one (contributions) is fetched when a vulnerability is
 *  opened (ensureDetail). Loading every row with its full breakdown took minutes at lakhs. */
export const VULN_CAP = 5000;
type LiveRow = api.UniqueVulnerability & api.LiveRowExtras;
/** The rows' own deadline fields (newer backends) as the deadlines map; null when they have none. */
function deadlinesOf(items: LiveRow[]): LiveData["deadlines"] | null {
  if (!items.length || !("deadline_state" in items[0])) return null;
  return Object.fromEntries(items.map((g) => [g.id, { due: g.due_at ?? null, state: g.deadline_state ?? "unscored", slaDays: g.sla_days ?? null }]));
}
let rowDeadlines = false;
export async function loadVulns() {
  return track("vulns", async () => {
    const { items, total } = await api.vulns.all({}, VULN_CAP);
    const prev = new Map(vulnsSlice.get().map((v) => [v.id, v]));
    vulnsSlice.set(items.map((g) => mapVuln(g, prev.get(g.id))));
    const dl = deadlinesOf(items);
    rowDeadlines = !!dl;
    setLiveData(dl ? { vulnTotal: total, deadlines: dl } : { vulnTotal: total });
    return { total, n: items.length };
  }, (x) => x.total);
}

/** Make sure the rows a search / filter matches are in the browser, also beyond the top
 *  VULN_CAP: one request (500 rows) to the backend, the rows not yet held are added. */
export async function loadMatchingVulns(f: api.UniqueVulnerabilityFilters): Promise<{ total: number; added: number }> {
  const { items, total } = await api.vulns.list(f, 500, 0);
  const have = new Set(vulnsSlice.get().map((v) => v.id));
  const fresh = items.filter((g) => !have.has(g.id));
  if (fresh.length) {
    vulnsSlice.set((l) => [...l, ...fresh.map((g) => mapVuln(g))]);
    const dl = deadlinesOf(fresh);
    if (dl) liveDataSlice.set((d) => ({ ...d, deadlines: { ...(d.deadlines ?? {}), ...dl } }));
  }
  return { total, added: fresh.length };
}

export async function loadCounts() {
  return track("counts", async () => { const c = await api.vulns.counts(); setLiveData({ counts: c }); return c; });
}

/** Assets held in the browser for the vulnerability views, LOB pages and dashboards: every asset
 *  that has a vulnerability (whatever the estate's size), then the others up to 20,000. The asset
 *  list itself pages the whole estate on the backend (LiveAssets), and the totals come from
 *  GET /api/hosts/counts - an 80,000-asset inventory is never loaded into the page. */
export const ASSET_BROWSER_CAP = 20000;
export async function loadAssets() {
  return track("assets", async () => {
    const counts = await api.hosts.counts().catch(() => undefined);
    if (!counts) { // an older backend: no counts, no has_vulns filter - the ranked list as before
      const { items, total } = await api.hosts.all();
      assetsSlice.set(linkHypervisors(items.map(mapAsset)));
      return total;
    }
    setLiveData({ hostCounts: counts });
    const withVulns = await api.hosts.all({ has_vulns: "yes", attributes: "false" }, 200000);
    let items = withVulns.items;
    const total = counts?.total ?? withVulns.total;
    if (items.length < ASSET_BROWSER_CAP && total > items.length) {
      const rest = await api.hosts.all({ has_vulns: "no", attributes: "false" }, ASSET_BROWSER_CAP - items.length);
      items = [...items, ...rest.items];
    }
    assetsSlice.set(linkHypervisors(items.map(mapAsset)));
    return total;
  }, (x) => x);
}
export async function loadHostCounts() {
  try { setLiveData({ hostCounts: await api.hosts.counts() }); } catch { /* keeps the last counts */ }
}

export async function loadTickets() {
  return track("tickets", async () => {
    const list = await api.tickets.list();
    const prev = new Map(ticketsSlice.get().map((t) => [t.liveId, t]));
    const mapped = list.items.map((t) => mapTicket(t, prev.get(t.id)));
    ticketsSlice.set(mapped);
    linkTicketsToVulns(mapped);
    return list.total;
  }, (x) => x);
}

/** Ticket details carry the linked vulnerabilities and the event log. */
export async function loadTicketDetails(ids?: string[]) {
  const list = ticketsSlice.get().filter((t) => t.liveId && (!ids || ids.includes(t.liveId)));
  await pool(list, 6, async (t) => {
    try {
      const d = await api.tickets.detail(t.liveId!);
      ticketsSlice.set((l) => l.map((x) => (x.liveId === d.id ? mapTicket(d, x) : x)));
    } catch { /* the list row stays */ }
  });
  linkTicketsToVulns(ticketsSlice.get());
}
function linkTicketsToVulns(ts: Ticket[]) {
  const byVuln = new Map<string, string[]>();
  for (const t of ts) for (const v of t.vulnIds) byVuln.set(v, [...(byVuln.get(v) ?? []), t.id]);
  vulnsSlice.set((l) => l.map((v) => { const ids = byVuln.get(v.id) ?? []; return ids.join() === v.ticketIds.join() ? v : { ...v, ticketIds: ids }; }));
}

export async function loadExceptions() {
  return track("exceptions", async () => {
    // Newer backends put each row's due date and exception flag on the list rows (loadVulns), so
    // only the exceptions in force are read from the register (for their approver). Older ones:
    // the whole register, as before.
    const [list, dl] = await Promise.all([api.exceptions.list(), api.policy.allDeadlines(rowDeadlines ? { state: "exception" } : {})]);
    if (rowDeadlines) {
      const mine = Object.fromEntries(dl.items.map((t) => [t.group_id, { due: t.due_at, state: t.state, slaDays: t.sla_days }]));
      liveDataSlice.set((d) => ({ ...d, exceptions: list, deadlines: { ...(d.deadlines ?? {}), ...mine } }));
    } else {
      setLiveData({ exceptions: list, deadlines: Object.fromEntries(dl.items.map((t) => [t.group_id, { due: t.due_at, state: t.state, slaDays: t.sla_days }])) });
    }
    const inForce = new Map(dl.items.filter((t) => t.state === "exception").map((t) => [t.group_id, { ref: t.exception_ref ?? "", expiresAt: t.exception_expires_at, approver: t.exception_approver }]));
    vulnsSlice.set((l) => l.map((v) => {
      if (!v.live) return v;
      const e = inForce.get(v.id) ?? null;
      return (v.live.exception?.ref ?? null) === (e?.ref ?? null) ? v : { ...v, live: { ...v.live, exception: e } };
    }));
    exceptionsSlice.set(list.map((r) => mapException(r, vulnsSlice.get())));
    return list.length;
  }, (x) => x);
}

export const loadControls = () => track("controls", async () => { const c = await api.controls.list(); setLiveData({ controls: c }); return c.length; }, (x) => x);
export const loadPolicy = () => track("policy", async () => {
  const p = await api.policy.get();
  setLiveData({ policy: p });
  const d = p.sla_days ?? {};
  slaSlice.set((s) => ({ ...s, critical: d.critical ?? s.critical, high: d.high ?? s.high, medium: d.medium ?? s.medium, low: d.low ?? s.low, reminderDays: p.followup_interval_days ?? s.reminderDays }));
  return p;
});
export const loadTelecom = () => track("telecom", async () => { const t = await api.scoring.telecom(); setLiveData({ telecom: t }); return t.entries.length; }, (x) => x);
export const loadSop = () => track("sop", async () => { const s = await api.sop.list(); setLiveData({ sop: s }); return s.length; }, (x) => x);
export const loadJira = () => track("jira", async () => { const j = await api.jira.settings(); setLiveData({ jira: j }); return j; });
export const loadScans = () => track("scans", async () => {
  const s = await api.scans.list();
  setLiveData({ scans: s });
  // Imports still running (started before a reload, or in another tab) are followed to their end.
  if (typeof window !== "undefined") void import("./imports").then((m) => m.resumeActive(s as api.LiveScanImport[])).catch(() => undefined);
  return s.length;
}, (x) => x);
export const loadDashboard = () => track("dashboard", async () => {
  const [metrics, ciso, scanMetrics] = await Promise.all([api.dashboard.metrics(), api.dashboard.ciso("lob"),
    // An older backend has no scan-dated metrics: the panel is simply left out.
    api.dashboard.scanMetrics().catch((e) => { if (e instanceof api.LiveError && e.status === 404) return undefined; throw e; })]);
  setLiveData({ metrics, ciso, scanMetrics });
  return metrics;
});
export const loadUsers = () => track("users", async () => {
  const role = liveDataSlice.get().user?.role;
  if (role !== "admin") return 0; // user management is admin-only on the backend
  const list = await api.auth.users();
  usersSlice.set(list.map(mapUser));
  return list.length;
}, (x) => x);
export const loadRawFindings = () => track("findings", async () => {
  const r = await api.findings.list(500, 0);
  setLiveData({ rawFindings: r });
  return r.total;
}, (x) => x);

/**
 * Unified vulnerability details: each finding (host, plugin, port, state), the scanner text and the
 * full breakdown. Newer backends serve them in bulk (`POST /api/vulnerabilities/details`, 500 a
 * request: the whole seed in two requests); older ones only per vulnerability, fetched a few at a time.
 */
/** Details fetched up front (the top of the queue); any other one is fetched when it is opened. */
export const DETAIL_CAP = 500;
const BULK_DETAILS = 250;
/** null until the first bulk call says whether the backend has it. */
let bulkDetails: boolean | null = null;
async function fetchDetails(ids: string[]): Promise<{ got: api.UniqueVulnerabilityDetail[]; failed: number; lastErr: string }> {
  const got: api.UniqueVulnerabilityDetail[] = [];
  let failed = 0; let lastErr = "";
  if (bulkDetails !== false && ids.length) {
    const chunks: string[][] = [];
    for (let i = 0; i < ids.length; i += BULK_DETAILS) chunks.push(ids.slice(i, i + BULK_DETAILS));
    try {
      const out = await Promise.all(chunks.map((c) => api.vulns.details(c)));
      bulkDetails = true;
      out.forEach((r) => got.push(...r.items));
      return { got, failed: 0, lastErr: "" };
    } catch (e) {
      // 404 / 405: an older backend without the bulk route; fall back to one call per vulnerability.
      if (!(e instanceof api.LiveError) || (e.status !== 404 && e.status !== 405)) throw e;
      bulkDetails = false;
    }
  }
  await pool(ids, 8, async (id) => {
    try { got.push(await api.vulns.detail(id)); } catch (e) { failed++; lastErr = errText(e); }
  });
  return { got, failed, lastErr };
}

export async function loadDetails(ids?: string[]) {
  return track("details", async () => {
    const want = (ids ?? vulnsSlice.get().filter((v) => !v.live?.hostsLoaded).map((v) => v.id)).slice(0, DETAIL_CAP);
    const { got: list, failed, lastErr } = await fetchDetails(want);
    const prevById = new Map(vulnsSlice.get().map((v) => [v.id, v]));
    const got = new Map<string, Vulnerability>();
    const found: Finding[] = [];
    for (const d of list) { got.set(d.id, mapVuln(d, prevById.get(d.id))); found.push(...findingsOf(d)); }
    vulnsSlice.set((l) => l.map((v) => got.get(v.id) ?? v));
    const touched = new Set(got.keys());
    findingsSlice.set((l) => [...l.filter((f) => !touched.has(f.vulnId)), ...found]);
    if (failed && !got.size) throw new Error(lastErr);
    return got.size;
  }, (x) => x);
}

/** Remediation cases (GET /api/cases); an older backend without the route shows none. */
export const loadCasesTracked = () => track("cases", async () => {
  const { loadCases } = await import("./cases");
  try { return await loadCases(); } catch (e) { if (e instanceof api.LiveError && e.status === 404) return 0; throw e; }
}, (x) => x);

async function pool<T>(items: T[], n: number, fn: (x: T) => Promise<void>) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) await fn(items[i++]); }));
}

let loading: Promise<void> | undefined;
let again: Promise<void> | undefined;
/** Load everything the console shows. Safe to call again (Refresh): a call during a load runs once more after it, so it sees every write made before it. */
export function loadAll(): Promise<void> {
  if (loading) return (again ??= loading.then(() => { again = undefined; return loadAll(); }));
  loading = (async () => {
    // Imports still running in any visible LOB (started before a reload, or elsewhere) are followed again.
    if (typeof window !== "undefined") void import("./imports").then((m) => m.resumeImports()).catch(() => undefined);
    // Everything that does not need the LOBs and scoring settings starts at once; the lists that
    // map onto them wait only for those two small reads.
    const base = Promise.all([loadLobs(), loadScoring()]);
    const side = Promise.all([loadCounts(), loadPolicy(), loadControls(), loadTelecom(), loadSop(), loadJira(), loadDashboard(), loadScans(), loadUsers()]);
    const tickets = Promise.all([loadTickets(), loadCasesTracked()]);
    await base;
    await Promise.all([loadVulns(), loadAssets(), loadRawFindings()]);
    await tickets;
    linkTicketsToVulns(ticketsSlice.get()); // the vulnerabilities may have arrived after the tickets
    await Promise.all([loadExceptions(), side]);
    // Findings of the top of the queue and ticket details (linked vulnerabilities, event log) fill
    // in afterwards; the pages are usable before.
    void loadDetails();
    void loadTicketDetails().then(() => {
      // Exceptions' covered vulnerabilities, against the rows now held (no request).
      const list = liveDataSlice.get().exceptions;
      if (list) exceptionsSlice.set(list.map((r) => mapException(r, vulnsSlice.get())));
    });
  })().finally(() => { loading = undefined; });
  return loading;
}

/** After a write: re-read the vulnerabilities touched (list fields + detail) and the numbers. */
export async function refreshVulns(ids: string[]) {
  try {
    const { got } = await fetchDetails(ids.slice(0, 500));
    const byId = new Map(got.map((d) => [d.id, d]));
    vulnsSlice.set((l) => l.map((v) => { const d = byId.get(v.id); return d ? mapVuln(d, v) : v; }));
    if (got.length) findingsSlice.set((l) => [...l.filter((f) => !byId.has(f.vulnId)), ...got.flatMap(findingsOf)]);
  } catch { /* keep the optimistic value; the write's own error was reported */ }
  void loadCounts();
  void loadDashboard();
}

/** Forget everything loaded (sign-out). */
export function clearLive() {
  for (const k of [vulnsSlice, assetsSlice, findingsSlice, ticketsSlice, lobsSlice, usersSlice, exceptionsSlice, casesSlice]) (k as { reset(): void }).reset();
  liveDataSlice.reset();
  liveStatusSlice.reset();
  sessionSlice.reset();
  workflowsSlice.reset();
  vulnNotesSlice.reset();
  notesLoaded.clear();
}

/** The analyst notes of one vulnerability: its tracking events of kind "note". */
export function notesOf(id: string, events: { id: string; kind: string; detail: string; actor: string; created_at: string }[]): VulnNote[] {
  return events.filter((e) => e.kind === "note").map((e) => ({ id: e.id, vulnId: id, author: e.actor || "system", at: e.created_at, body: e.detail }));
}
export function setNotes(id: string, notes: VulnNote[]) {
  vulnNotesSlice.set((l) => [...notes.sort((a, b) => b.at.localeCompare(a.at)), ...l.filter((n) => n.vulnId !== id)]);
}
export async function loadNotes(id: string) {
  const t = await api.vulns.tracking(id);
  setNotes(id, notesOf(id, t.events ?? []));
}

/** Make sure one vulnerability has its hosts, findings and full score breakdown (drawer / detail page). */
const detailInFlight = new Set<string>();
const notesLoaded = new Set<string>();
export async function ensureDetail(id: string) {
  const v = vulnsSlice.get().find((x) => x.id === id);
  if (isLive() && v?.live && !notesLoaded.has(id)) {
    notesLoaded.add(id);
    loadNotes(id).catch((e) => { notesLoaded.delete(id); window.dispatchEvent(new CustomEvent("tsuvm-live-error", { detail: `Could not load the notes of ${v.title}: ${errText(e)}` })); });
  }
  if (!isLive() || !v?.live || v.live.hostsLoaded || detailInFlight.has(id)) return;
  detailInFlight.add(id);
  try {
    const d = await api.vulns.detail(id);
    vulnsSlice.set((l) => l.map((x) => (x.id === id ? mapVuln(d, x) : x)));
    const fs = findingsOf(d);
    findingsSlice.set((l) => [...l.filter((f) => f.vulnId !== id), ...fs]);
  } catch (e) {
    window.dispatchEvent(new CustomEvent("tsuvm-live-error", { detail: `Could not load the details of ${v.title}: ${errText(e)}` }));
  } finally { detailInFlight.delete(id); }
}
