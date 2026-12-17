/**
 * Background jobs (GET /api/jobs): regrouping after a dedup rule change, a field value rename or an
 * asset edit, and prioritization runs. One poller for the whole console - every page and the top
 * bar read the same list:
 *
 *   - GET /api/jobs?active=1 every 2 s while something runs, every 15 s otherwise.
 *   - A job started here (`trackJob(id)` with the id a POST returned) is read at once, so its
 *     progress shows before the next poll.
 *   - A job that leaves the active list is read once more for its final state (complete, failed,
 *     cancelled) and kept for the session, so a page can say how it ended.
 *   - When a regroup, rename or prioritize job completes, the vulnerability data on screen is reloaded.
 *
 * The prioritization status (GET /api/prioritization/status) is polled the same way.
 * These reads run in the background: the shell's loading bar does not show them.
 */
import { useEffect, useSyncExternalStore } from "react";
import * as api from "./api";
import { inBackground } from "../data/platform";
import { isLive, loadCounts, loadDashboard, loadDetails, loadVulns } from "./sync";

type Listener = () => void;
interface JobsState { active: api.Job[]; byId: Record<string, api.Job>; finished: string[]; error: string | null; ready: boolean }

let state: JobsState = { active: [], byId: {}, finished: [], error: null, ready: false };
const listeners = new Set<Listener>();
const emit = () => listeners.forEach((l) => l());
const set = (p: Partial<JobsState>) => { state = { ...state, ...p }; emit(); };

export const isActiveJob = (j: api.Job | null | undefined) => !!j && (j.status === "queued" || j.status === "running");
/** Kinds whose end changes what the vulnerability views show. */
const RELOADS = /^(regroup|rename|prioritize|rebuild|dedup)/;
const JOBS_EVENT = "vx:jobs-changed";

/** Jobs started from this console: their end reloads the data on screen even when no poll saw them running. */
const watched = new Set<string>();
let timer: number | null = null;
let users = 0;
let inflight = false;

async function poll() {
  if (inflight || !isLive()) return;
  inflight = true;
  try {
    const { items } = await inBackground(() => api.jobs.list({ active: true, limit: 50 }));
    const before = new Set(state.active.map((j) => j.id));
    const byId = { ...state.byId };
    for (const j of items) byId[j.id] = j;
    set({ active: items, byId, error: null, ready: true });
    // Jobs that just left the active list: read their final state once.
    const gone = [...before].filter((id) => !items.some((j) => j.id === id));
    await Promise.all(gone.map((id) => refreshJob(id)));
  } catch (e) {
    set({ error: e instanceof Error ? e.message : String(e), ready: true });
  } finally {
    inflight = false;
    schedule();
  }
}
function schedule() {
  if (timer !== null) window.clearTimeout(timer);
  timer = null;
  if (!users) return;
  const running = state.active.length > 0 || Object.values(state.byId).some(isActiveJob);
  timer = window.setTimeout(() => void poll(), running ? 2000 : 15000);
}

/** Read one job now (after starting it, or when it left the active list). */
export async function refreshJob(id: string): Promise<api.Job | null> {
  try {
    const j = await inBackground(() => api.jobs.get(id));
    const prev = state.byId[id];
    const byId = { ...state.byId, [id]: j };
    const finished = !isActiveJob(j) && !state.finished.includes(id) ? [id, ...state.finished].slice(0, 30) : state.finished;
    const active = isActiveJob(j)
      ? (state.active.some((x) => x.id === id) ? state.active.map((x) => (x.id === id ? j : x)) : [j, ...state.active])
      : state.active.filter((x) => x.id !== id);
    set({ byId, finished, active });
    // It ended while we followed it (seen running, or started here): not an old job read for display.
    const justEnded = !isActiveJob(j) && (prev ? isActiveJob(prev) : watched.has(id));
    if (justEnded) {
      watched.delete(id);
      if (j.status === "complete" && RELOADS.test(j.kind)) { void loadVulns(); void loadCounts(); void loadDashboard(); void loadDetails(); }
      window.dispatchEvent(new CustomEvent(JOBS_EVENT, { detail: j }));
    }
    return j;
  } catch {
    return null;
  }
}

/** Follow a job the console just started (the id a POST returned); polling speeds up at once. */
export function trackJob(id: string | null | undefined) {
  if (!id) return;
  watched.add(id);
  void refreshJob(id).then(() => schedule());
}

export async function cancelJob(id: string) {
  const j = await api.jobs.cancel(id);
  set({ byId: { ...state.byId, [id]: j } });
  void refreshJob(id);
  return j;
}

function subscribe(l: Listener) {
  listeners.add(l);
  users++;
  if (users === 1) void poll();
  return () => {
    listeners.delete(l);
    users--;
    if (!users && timer !== null) { window.clearTimeout(timer); timer = null; }
  };
}
const snapshot = () => state;

/** Every job the console knows: the active ones (newest first) and those that ended this session. */
export function useJobs(): JobsState {
  return useSyncExternalStore(subscribe, snapshot, snapshot);
}
/** One job by id (null until read); a running one is followed by the poll. */
export function useJob(id: string | null | undefined): api.Job | null {
  const s = useJobs();
  useEffect(() => { if (id && !s.byId[id]) void refreshJob(id).then(() => schedule()); }, [id]); // eslint-disable-line react-hooks/exhaustive-deps
  return id ? s.byId[id] ?? null : null;
}
/** The newest active job of these kinds (optionally of one LOB), else null. */
export function useActiveJob(kinds: RegExp, lobId?: string | null): api.Job | null {
  const s = useJobs();
  return s.active.find((j) => kinds.test(j.kind) && (lobId === undefined || j.lob_id === lobId)) ?? null;
}
/** Run `fn` when a job ends (complete, failed or cancelled). */
export function useJobEnded(fn: (j: api.Job) => void) {
  useEffect(() => {
    const h = (e: Event) => fn((e as CustomEvent<api.Job>).detail);
    window.addEventListener(JOBS_EVENT, h);
    return () => window.removeEventListener(JOBS_EVENT, h);
  }); // eslint-disable-line react-hooks/exhaustive-deps
}

/** 0–100 from the job's own percent, else done / total; null when it gives neither. */
export function jobPercent(j: api.Job): number | null {
  if (j.status === "complete") return 100;
  const p = j.progress;
  if (p?.percent != null && Number.isFinite(p.percent)) return Math.max(0, Math.min(100, p.percent));
  if (p?.total) return Math.max(0, Math.min(100, (p.done / p.total) * 100));
  return null;
}
export const JOB_KIND_LABEL: Record<string, string> = {
  regroup: "Regrouping vulnerabilities", prioritize: "Prioritizing", rename: "Renaming a field value",
};
export const jobTitle = (j: api.Job) => j.label || JOB_KIND_LABEL[j.kind] || j.kind;

/* ------------------------------------------------------------------ prioritization status */
interface PrioState { status: api.PrioritizationStatus | null; error: string | null }
let prio: PrioState = { status: null, error: null };
const prioListeners = new Set<Listener>();
let prioTimer: number | null = null;
let prioUsers = 0;

export async function refreshPrioritization(): Promise<api.PrioritizationStatus | null> {
  if (!isLive()) return null;
  try {
    const s = await inBackground(() => api.prioritization.status());
    prio = { status: s, error: null };
    if (s.job) {
      const prev = state.byId[s.job.id];
      if (!prev || prev.status !== s.job.status || prev.progress?.done !== s.job.progress?.done) set({ byId: { ...state.byId, [s.job.id]: s.job } });
      if (prev && isActiveJob(prev) && !isActiveJob(s.job)) void refreshJob(s.job.id);
    }
  } catch (e) {
    prio = { ...prio, error: e instanceof Error ? e.message : String(e) };
  }
  prioListeners.forEach((l) => l());
  schedulePrio();
  return prio.status;
}
function schedulePrio() {
  if (prioTimer !== null) window.clearTimeout(prioTimer);
  prioTimer = null;
  if (!prioUsers) return;
  const running = isActiveJob(prio.status?.job) || state.active.some((j) => j.kind === "prioritize");
  prioTimer = window.setTimeout(() => void refreshPrioritization(), running ? 2500 : 20000);
}
function subscribePrio(l: Listener) {
  prioListeners.add(l);
  prioUsers++;
  if (prioUsers === 1) void refreshPrioritization();
  return () => {
    prioListeners.delete(l);
    prioUsers--;
    if (!prioUsers && prioTimer !== null) { window.clearTimeout(prioTimer); prioTimer = null; }
  };
}
const prioSnapshot = () => prio;
export function usePrioritizationStatus(): PrioState {
  return useSyncExternalStore(subscribePrio, prioSnapshot, prioSnapshot);
}
/** Start a prioritization run and follow its job. */
export async function startPrioritization(scope: "pending" | "all", lobId: string | null = null) {
  const r = await api.prioritization.run(scope, lobId);
  trackJob(r.job_id);
  void refreshPrioritization();
  return r;
}
export async function setAutoPrioritize(on: boolean) {
  const s = await api.prioritization.setAuto(on);
  prio = { status: s, error: null };
  prioListeners.forEach((l) => l());
  return s;
}
