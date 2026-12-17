/**
 * Scan and inventory imports, followed from the first byte to the end of the job: the upload's
 * real progress (XMLHttpRequest), then the backend job's stages (reading the file, matching
 * hosts, deduplicating, scoring) with rows read of the total. The polling lives here, at module
 * level, so it goes on when the user leaves the page.
 *
 * A refresh does not lose an import: when the console starts (live mode, after sign-in) it reads
 * GET /api/imports/jobs - the scans and inventories still running in every line of business the
 * user sees, and those ended in the last hours - and follows the running ones again. An upload
 * cut off by the refresh (its bytes never all reached the backend, so there is no job) shows as
 * "Upload interrupted"; the browser warns before leaving only while bytes are being sent.
 *
 * When a job ends the bell gets one notification ("Scan X imported: N findings..." or "failed:
 * reason") - once, also when it ended while the page was reloading, never again for old jobs -
 * a toast shows, and the vulnerabilities, assets, LOB pages and dashboard are re-read.
 */
import { createSlice } from "../data/store";
import { notificationsSlice, type AppNotification, type Asset } from "../data/core";
import * as api from "./api";
import { inBackground } from "../data/platform";
import { LIVE_ERROR_EVENT, LIVE_INFO_EVENT } from "./writes";

export type ImportKind = "scan" | "inventory";
export interface ImportJob {
  key: string; kind: ImportKind; id?: string; lobId: string; filename: string; size: number;
  phase: "uploading" | "processing" | "done" | "failed";
  /** 0–100, real bytes sent. */
  uploadPct: number;
  stage?: string; percent?: number; rows?: number; rowsTotal?: number | null; findings?: number; skipped?: number | null;
  scored?: number; toScore?: number; grouped?: number; groupedVulns?: number; unique?: number | null; prioritized?: number | null; hosts?: number | null;
  inventoryStats?: api.InventoryProgress | null;
  matched?: number; unmatched?: number; status?: string; error?: string; note?: string;
  startedAt: string; finishedAt?: string;
  /** The LOB's name as the backend gave it (jobs picked up after a refresh). */
  lobName?: string;
  /** Cut off: the upload by a refresh, or the job by a backend restart. */
  interrupted?: boolean;
  /** The backend can continue / re-apply it (POST .../resume). */
  resumable?: boolean;
  /** Bytes sent so far and when the upload started (speed and time left). */
  sentBytes?: number; uploadStartMs?: number;
  /** How long the upload took (shown on the done "Uploading" step). */
  uploadSec?: number;
  /** The file is being sent before its kind and mapping are chosen (the staged upload). */
  staging?: boolean;
  /** Seconds each backend stage took (progress.stage_seconds). */
  stageSeconds?: Record<string, number>;
}
export const importJobsSlice = createSlice<ImportJob[]>("live.importJobs", () => [], { persist: false, live: "shared" });

/** The backend's job stages, in order, with what each does. */
export const SCAN_STAGES: { key: string; label: string }[] = [
  { key: "uploading", label: "Uploading" },
  { key: "parsing", label: "Reading the file" },
  { key: "inserting", label: "Matching hosts, writing findings" },
  { key: "grouping", label: "Unifying findings into vulnerabilities" },
  { key: "lifecycle", label: "Updating open / fixed state" },
  { key: "scoring", label: "Scoring (only with auto-prioritize on)" },
  { key: "done", label: "Done" },
];
export const INVENTORY_STAGES: { key: string; label: string }[] = [
  { key: "uploading", label: "Uploading" },
  { key: "reading", label: "Reading the file" },
  { key: "matching", label: "Matching rows to assets" },
  { key: "writing", label: "Saving assets and inventory rows" },
  { key: "regrouping", label: "Regrouping vulnerabilities" },
  { key: "scoring", label: "Scoring (only with auto-prioritize on)" },
  { key: "done", label: "Done" },
];
const WAITING = /^(queued|uploaded|pending)$/;
export function stageIndex(job: ImportJob): number {
  const list = job.kind === "scan" ? SCAN_STAGES : INVENTORY_STAGES;
  if (job.phase === "uploading") return 0;
  if (job.phase === "done") return list.length - 1;
  const st = WAITING.test(job.stage ?? "") ? list[1]!.key : job.stage ?? "";
  const i = list.findIndex((s) => s.key === st);
  return i < 0 ? 1 : i;
}
/** The backend's own timing keys behind each step of the checklist. */
const STAGE_TIMERS: Record<string, string[]> = {
  parsing: ["parse", "setup"], inserting: ["insert+normalize", "host_matching", "host_scan_records"], grouping: ["grouping", "analyze"],
  lifecycle: ["lifecycle"], scoring: ["scoring"], reading: ["reading"], matching: ["matching"], writing: ["writing"], regrouping: ["regrouping"],
};
/** Seconds a finished step took, as the backend measured it (null when it did not say). */
export function stageDuration(job: ImportJob, key: string): number | null {
  const s = job.stageSeconds;
  if (!s) return null;
  const parts = (STAGE_TIMERS[key] ?? [key]).map((k) => s[k]).filter((v): v is number => typeof v === "number");
  return parts.length ? parts.reduce((a, b) => a + b, 0) : null;
}
/** What the job is doing now, in words. */
export function stageLabel(job: ImportJob): string {
  if (job.phase === "uploading" && job.uploadPct >= 100) return job.staging ? "Reading preview and counting rows" : "Saving file";
  if (job.stage === "saving" && job.phase === "processing") return "Checking rows and saving the inventory";
  if (job.phase === "uploading") return job.staging ? "Uploading the file" : "Uploading";
  if (job.phase === "done") return "Done";
  if (job.phase === "failed") return job.interrupted ? "Interrupted" : "Failed";
  if (job.stage === "queued") return "Waiting for another import of this line of business";
  if (job.stage === "uploaded" || job.stage === "pending") return "Starting";
  if (job.kind === "scan" && job.stage === "grouping" && job.grouped != null && job.findings)
    return `Unifying findings into vulnerabilities: ${Math.min(job.grouped, job.findings).toLocaleString()} of ${job.findings.toLocaleString()}${job.groupedVulns ? `, ${job.groupedVulns.toLocaleString()} vulnerabilities so far` : ""}`;
  if (job.kind === "scan" && job.stage === "scoring" && job.toScore)
    return `Prioritizing: ${Math.min(job.scored ?? 0, job.toScore).toLocaleString()} of ${job.toScore.toLocaleString()} vulnerabilities scored`;
  const list = job.kind === "scan" ? SCAN_STAGES : INVENTORY_STAGES;
  return list[stageIndex(job)]?.label ?? job.stage ?? "Working";
}
/** Whether the job has a percent to show (older backends give none for inventories; a queued job is only waiting). */
export function hasPercent(job: ImportJob): boolean {
  if (job.phase === "uploading") return job.uploadPct < 100;
  return job.phase !== "processing" || (job.percent != null && !WAITING.test(job.stage ?? ""));
}
/** Overall 0–100: the upload is the first 10 %, the job the rest. */
export function overallPct(job: ImportJob): number {
  if (job.phase === "done") return 100;
  if (job.phase === "uploading") return job.staging ? job.uploadPct : job.uploadPct * 0.1;
  return 10 + Math.max(0, Math.min(100, job.percent ?? 0)) * 0.9;
}
/** Seconds since the job started (to its end once it ended). */
export function elapsedSec(job: ImportJob, now = Date.now()): number {
  const start = Date.parse(job.startedAt);
  const end = job.finishedAt ? Date.parse(job.finishedAt) : now;
  return Number.isFinite(start) && Number.isFinite(end) ? Math.max(0, Math.round((end - start) / 1000)) : 0;
}
export function fmtElapsed(sec: number): string {
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  return h ? `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}` : `${m}:${String(s).padStart(2, "0")}`;
}
export const isRunning = (j: ImportJob) => j.phase === "uploading" || j.phase === "processing";

/** Upload speed (bytes/s) and seconds left, from the bytes sent so far; null until measurable. */
export function uploadRate(job: ImportJob, now = Date.now()): { bps: number; left: number } | null {
  if (job.phase !== "uploading" || !job.uploadStartMs || !job.sentBytes || !job.size) return null;
  const sec = (now - job.uploadStartMs) / 1000;
  if (sec < 0.4) return null;
  const bps = job.sentBytes / sec;
  return bps > 0 ? { bps, left: Math.max(0, (job.size - job.sentBytes) / bps) } : null;
}
export const fmtBytes = (n: number) => (n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(2)} GB` : n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} B`);
export function fmtLeft(sec: number): string {
  if (sec < 1) return "less than a second left";
  if (sec < 60) return `${Math.ceil(sec)} s left`;
  return `${Math.floor(sec / 60)} min ${Math.ceil(sec % 60)} s left`;
}
/** "12.4 of 20.1 MB · 4.2 MB/s · 3 s left" while bytes are sent. */
export function uploadLine(job: ImportJob, now = Date.now()): string {
  if (job.phase !== "uploading" || !job.size) return "";
  if (job.uploadPct >= 100) return `${fmtBytes(job.size)} sent`;
  const sent = job.sentBytes ?? (job.size * job.uploadPct) / 100;
  const mb = (n: number) => (n / (1 << 20)).toFixed(1);
  const head = job.size >= 1 << 20 ? `${mb(sent)} of ${mb(job.size)} MB` : `${fmtBytes(sent)} of ${fmtBytes(job.size)}`;
  const rate = uploadRate(job, now);
  return rate ? `${head} · ${fmtBytes(rate.bps)}/s · ${fmtLeft(rate.left)}` : head;
}

/**
 * Send a file once, as soon as it is chosen: the backend stores it (POST /api/imports/uploads,
 * raw body) and answers with its preview. The mapping and the import then refer to it by id -
 * the file is never sent a second time. While the bytes go, a job shows in the top bar's pill.
 */
export async function stageFile(file: File, lobId: string, kind: "auto" | ImportKind, o: { sheet?: string | null; headerRow?: number | null } = {},
  signal?: AbortSignal, onProgress?: (job: ImportJob) => void): Promise<{ staged: api.StagedUpload; uploadSec: number }> {
  const key = `stage-${Date.now()}-${++seq}`;
  const startMs = Date.now();
  add({ key, kind: kind === "auto" ? (/\.(nessus|xml)$/i.test(file.name) ? "scan" : "inventory") : kind, lobId, filename: file.name, size: file.size,
    phase: "uploading", uploadPct: 0, sentBytes: 0, uploadStartMs: startMs, startedAt: new Date(startMs).toISOString(), staging: true });
  onProgress?.(get(key)!);
  let transferMs: number | undefined;
  try {
    const staged = await api.imports.stage(file, { kind, sheet: o.sheet, headerRow: o.headerRow }, (sent, total) => {
      const pct = total ? Math.min(100, sent / total * 100) : file.size ? Math.min(99, sent / file.size * 100) : 0;
      if (pct >= 100) transferMs ??= Date.now() - startMs;
      patch(key, { uploadPct: pct, sentBytes: pct >= 100 ? file.size : sent });
      const j = get(key);
      if (j && onProgress) onProgress(j);
    }, signal);
    return { staged, uploadSec: (transferMs ?? Date.now() - startMs) / 1000 };
  } finally {
    importJobsSlice.set((l) => l.filter((j) => j.key !== key));
  }
}

const SCAN_ACTIVE = /^(pending|queued|parsing|normalizing|deduping)$/;
const INV_ACTIVE = /^(queued|matching)$/;
export const UPLOAD_INTERRUPTED = "Upload interrupted – upload the file again.";
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
let seq = 0;
const polling = new Set<string>();

function patch(key: string, p: Partial<ImportJob>) {
  importJobsSlice.set((l) => l.map((j) => (j.key === key ? { ...j, ...p } : j)));
}
function get(key: string) { return importJobsSlice.get().find((j) => j.key === key); }
function add(job: ImportJob) {
  guardUnload();
  importJobsSlice.set((l) => [job, ...l.filter((j) => j.key !== job.key)].slice(0, 30));
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** A notification in the bell and a toast - once per id: a job's end is never announced twice. */
function notify(title: string, body: string, tone: AppNotification["tone"], link: string, id = `imp-${Date.now()}-${++seq}`) {
  if (notificationsSlice.get().some((n) => n.id === id)) return;
  notificationsSlice.set((l) => [{ id, title, body, at: new Date().toISOString(), read: false, link, tone }, ...l].slice(0, 100));
  try { window.dispatchEvent(new CustomEvent(tone === "crit" ? LIVE_ERROR_EVENT : LIVE_INFO_EVENT, { detail: `${title}: ${body}` })); } catch { /* no window */ }
}

async function refreshAfter(kind: ImportKind) {
  const { loadScans } = await import("./sync");
  if (kind === "scan") void loadScans();
  const { reloadVulnData } = await import("./writes");
  // An upload queues its vulnerabilities for prioritization (manual by default): show the new count.
  const { refreshPrioritization } = await import("./jobs");
  void refreshPrioritization();
  await reloadVulnData();
}

/* ------------------------------------------------------------------ what survives a refresh */
const UPLOADS_KEY = "tsuvm.v2.live.importUploads";
const WATCH_KEY = "tsuvm.v2.live.importWatch";
interface PendingUpload { kind: ImportKind; lobId: string; filename: string; size: number; startedAt: string; beat: number }
function readJson<T>(k: string, fallback: T): T {
  try { const raw = window.localStorage.getItem(k); return raw ? (JSON.parse(raw) as T) : fallback; } catch { return fallback; }
}
function writeJson(k: string, v: unknown) { try { window.localStorage.setItem(k, JSON.stringify(v)); } catch { /* storage full or blocked */ } }

/** Uploads whose bytes are being sent by this tab; their heartbeat tells another tab (or this one
 *  after a reload) whether they are still going. */
let beatTimer: ReturnType<typeof setInterval> | undefined;
function rememberUpload(job: ImportJob) {
  if (typeof window === "undefined") return;
  const all = readJson<Record<string, PendingUpload>>(UPLOADS_KEY, {});
  all[job.key] = { kind: job.kind, lobId: job.lobId, filename: job.filename, size: job.size, startedAt: job.startedAt, beat: Date.now() };
  writeJson(UPLOADS_KEY, all);
  beatTimer ??= setInterval(() => {
    const mine = importJobsSlice.get().filter((j) => j.phase === "uploading").map((j) => j.key);
    const cur = readJson<Record<string, PendingUpload>>(UPLOADS_KEY, {});
    for (const k of mine) if (cur[k]) cur[k]!.beat = Date.now();
    writeJson(UPLOADS_KEY, cur);
    if (!mine.length) { clearInterval(beatTimer); beatTimer = undefined; }
  }, 2000);
}
function forgetUpload(key: string) {
  if (typeof window === "undefined") return;
  const all = readJson<Record<string, PendingUpload>>(UPLOADS_KEY, {});
  if (all[key]) { delete all[key]; writeJson(UPLOADS_KEY, all); }
}
/** Jobs whose end this browser still has to announce (kept across a reload). */
function watch(id: string) {
  if (typeof window === "undefined") return;
  const l = readJson<string[]>(WATCH_KEY, []);
  if (!l.includes(id)) writeJson(WATCH_KEY, [id, ...l].slice(0, 50));
}
function unwatch(id: string) {
  if (typeof window === "undefined") return;
  writeJson(WATCH_KEY, readJson<string[]>(WATCH_KEY, []).filter((x) => x !== id));
}

/** The browser asks before leaving only while a file's bytes are being sent: a running job goes
 *  on in the backend and is picked up again after a reload. */
let unloadWatching = false;
let unloadOn = false;
const onBeforeUnload = (e: BeforeUnloadEvent) => { e.preventDefault(); e.returnValue = ""; return ""; };
function guardUnload() {
  if (unloadWatching || typeof window === "undefined") return;
  unloadWatching = true;
  importJobsSlice.subscribe(() => {
    const uploading = importJobsSlice.get().some((j) => j.phase === "uploading" && !j.key.startsWith("demo-"));
    if (uploading === unloadOn) return;
    unloadOn = uploading;
    if (uploading) window.addEventListener("beforeunload", onBeforeUnload);
    else window.removeEventListener("beforeunload", onBeforeUnload);
  });
}

/* ------------------------------------------------------------------ scans */
function fromScan(s: api.LiveScanImport): Partial<ImportJob> {
  const p = s.progress ?? {};
  return {
    id: s.id, status: s.status, stage: p.stage ?? s.status, percent: p.percent ?? undefined, rows: p.rows ?? undefined, rowsTotal: p.rows_total ?? null,
    findings: p.findings ?? s.finding_count, skipped: p.skipped_rows ?? null, scored: p.scored, toScore: p.to_score,
    grouped: (p as { grouped?: number }).grouped, groupedVulns: (p as { vulnerabilities?: number }).vulnerabilities,
    unique: s.groups_total, prioritized: s.groups_prioritized, hosts: s.host_count ?? null, note: s.status === "complete" ? s.error_message ?? undefined : undefined,
    stageSeconds: p.stage_seconds ?? undefined,
  };
}

/** Upload a scan file for a LOB and follow it to the end. Resolves once the upload is accepted (or refused). */
export async function startScanImport(file: File, lobId: string, opts: api.ImportOptions = {}, uploaded?: { uploadSec: number; startedAt: string }): Promise<ImportJob> {
  const key = `scan-${Date.now()}-${++seq}`;
  const staged = !!opts.uploadId;
  const job: ImportJob = { key, kind: "scan", lobId, filename: file.name, size: file.size, phase: "uploading", uploadPct: staged ? 100 : 0,
    sentBytes: staged ? file.size : 0, uploadStartMs: Date.now(), uploadSec: uploaded?.uploadSec, startedAt: uploaded?.startedAt ?? new Date().toISOString() };
  add(job);
  if (!staged) rememberUpload(job);
  try {
    const s = await api.scans.uploadWithProgress(file, lobId, opts, (sent, total) => patch(key, { uploadPct: total ? Math.min(100, (sent / total) * 100) : 100, sentBytes: total ? sent : file.size }));
    if (!staged) patch(key, { uploadSec: (Date.now() - (get(key)?.uploadStartMs ?? Date.now())) / 1000 });
    forgetUpload(key);
    patch(key, { ...fromScan(s), phase: "processing", uploadPct: 100 });
    watch(s.id);
    void pollScan(key, s.id);
    void import("./sync").then((m) => m.loadScans()).catch(() => undefined); // the history shows it at once
  } catch (e) {
    forgetUpload(key);
    const error = errText(e);
    patch(key, { phase: "failed", error, finishedAt: new Date().toISOString() });
    notify(`Scan ${file.name} failed`, error, "crit", "/vulnerabilities/imports");
  }
  return get(key)!;
}

/** Follow a scan job started elsewhere (another tab, before a reload). */
export function trackScan(s: api.LiveScanImport) {
  if (polling.has(s.id) || importJobsSlice.get().some((j) => j.id === s.id && isRunning(j))) return;
  const key = importJobsSlice.get().find((j) => j.id === s.id)?.key ?? `scan-${s.id}`;
  add({ key, kind: "scan", lobId: s.lob_id ?? "", filename: s.filename, size: 0, phase: "processing", uploadPct: 100, startedAt: s.uploaded_at, ...fromScan(s) });
  watch(s.id);
  void pollScan(key, s.id);
}

async function pollScan(key: string, id: string) {
  if (polling.has(id)) return;
  polling.add(id);
  let failures = 0;
  let sawComplete = false;
  const started = Date.now();
  try {
    await sleep(300);
    while (Date.now() - started < 12 * 3600_000) {
      if (!get(key)) return; // cleared
      let s: api.LiveScanImport;
      try { s = await inBackground(() => api.scans.job(id)); failures = 0; }
      catch (e) {
        if (++failures >= 20) { patch(key, { phase: "failed", error: `Lost track of the import: ${errText(e)}` }); return; }
        await sleep(Math.min(15000, 1000 * failures)); continue;
      }
      patch(key, { ...fromScan(s), phase: "processing" });
      const stage = s.progress?.stage;
      if (s.status === "complete" && !sawComplete) {
        // The findings and unique vulnerabilities are visible already; scoring follows.
        sawComplete = true;
        if (stage !== "done") void refreshAfter("scan");
      }
      if (s.status === "complete" && (stage === "done" || !stage)) {
        patch(key, { phase: "done", percent: 100, finishedAt: s.finished_at ?? new Date().toISOString() });
        unwatch(id);
        notifyScanEnd(s);
        await refreshAfter("scan");
        return;
      }
      if (!SCAN_ACTIVE.test(s.status) && s.status !== "complete") {
        const error = s.error_message || `The import ended with status ${s.status}`;
        patch(key, { phase: "failed", error, interrupted: s.status === "interrupted", resumable: true, finishedAt: s.finished_at ?? new Date().toISOString() });
        unwatch(id);
        notifyScanEnd(s);
        const { loadScans } = await import("./sync");
        void loadScans();
        return;
      }
      await sleep(Date.now() - started < 60_000 ? 1000 : 2500);
    }
  } finally { polling.delete(id); }
}
function notifyScanEnd(s: { id: string; filename: string; status: string; error_message?: string | null; finding_count?: number | null; groups_total?: number | null; groups_prioritized?: number | null }) {
  if (s.status === "complete") {
    const note = s.error_message ? ` (${s.error_message})` : "";
    notify(`Scan ${s.filename} imported`, `${(s.finding_count ?? 0).toLocaleString()} findings, ${(s.groups_total ?? 0).toLocaleString()} unique vulnerabilities, ${(s.groups_prioritized ?? 0).toLocaleString()} prioritized${note}`, "low", "/vulnerabilities", `import:scan:${s.id}`);
  } else {
    notify(`Scan ${s.filename} ${s.status === "failed" ? "failed" : s.status}`, s.error_message || `The import ended with status ${s.status}`, "crit", "/vulnerabilities/imports", `import:scan:${s.id}`);
  }
}

/** After the scan list loads: follow every job still running (so its notification still arrives),
 *  and add to the bell the imports that ended while this browser was away (from the backend's
 *  GET /api/system/notifications, last 24 h), once each. */
export function resumeActive(scans: api.LiveScanImport[]) {
  for (const s of scans) if (SCAN_ACTIVE.test(s.status) || (s.status === "complete" && s.progress?.stage === "scoring")) trackScan(s);
  void syncFinished();
}
let synced = 0;
async function syncFinished() {
  if (Date.now() - synced < 60_000) return;
  synced = Date.now();
  try {
    const r = await api.dashboard.notifications();
    const have = new Set(notificationsSlice.get().map((n) => n.id));
    const add = r.items.filter((i) => (i.source as string) === "imports" && i.level !== "info" && !have.has(i.id) && !polling.has(i.id.split(":")[2] ?? ""));
    if (!add.length) return;
    notificationsSlice.set((l) => [...add.map((i): AppNotification => ({
      id: i.id, title: i.title, body: i.detail ?? "", at: i.at ?? new Date().toISOString(), read: false, link: i.action_path ?? undefined,
      tone: i.level === "success" ? "low" : i.level === "error" ? "crit" : "high",
    })), ...l].sort((a, b) => b.at.localeCompare(a.at)).slice(0, 100));
  } catch { /* the bell keeps what it has */ }
}

/* ------------------------------------------------------------------ inventory */
function fromInventory(r: api.InventoryImportRecord): Partial<ImportJob> {
  const p = r.progress ?? {};
  return {
    inventoryStats: p, id: r.id, status: r.status, stage: p.stage ?? r.status, percent: p.percent ?? undefined, rows: p.rows ?? undefined,
    rowsTotal: p.rows_total ?? r.row_count ?? null, scored: p.scored, toScore: p.to_score, matched: r.matched_count, unmatched: r.unmatched_count,
    stageSeconds: p.stage_seconds ?? undefined,
  };
}

/** Upload an inventory for a LOB with its column mapping and follow the match to the end. */
export async function startInventoryImport(file: File, lobId: string, opts: api.ImportOptions = {}, uploaded?: { uploadSec: number; startedAt: string }, onStart?: (key: string) => void): Promise<ImportJob> {
  const key = `inv-${Date.now()}-${++seq}`;
  const staged = !!opts.uploadId;
  const job: ImportJob = { key, kind: "inventory", lobId, filename: file.name, size: file.size, phase: staged ? "processing" : "uploading", stage: staged ? "saving" : undefined, uploadPct: staged ? 100 : 0,
    sentBytes: staged ? file.size : 0, uploadStartMs: Date.now(), uploadSec: uploaded?.uploadSec, startedAt: uploaded?.startedAt ?? new Date().toISOString() };
  add(job);
  onStart?.(key);
  if (!staged) rememberUpload(job);
  try {
    const send = (options: api.ImportOptions) => api.inventory.upload(lobId, file, options, (sent, total) => {
      if (!options.uploadId) patch(key, { uploadPct: total ? Math.min(100, sent / total * 100) : 100, sentBytes: sent });
    });
    let r: api.InventoryImportRecord;
    try { r = await send(opts); }
    catch (e) {
      // A staged file can expire or live on another worker. Only retry a definitive missing-stage response.
      if (!staged || !(e instanceof api.LiveError) || e.status !== 404 || !/upload is no longer here/i.test(e.message)) throw e;
      patch(key, { phase: "uploading", stage: undefined, uploadPct: 0, sentBytes: 0, uploadStartMs: Date.now() });
      r = await send({ ...opts, uploadId: undefined });
    }
    if (!staged) patch(key, { uploadSec: (Date.now() - (get(key)?.uploadStartMs ?? Date.now())) / 1000 });
    forgetUpload(key);
    patch(key, { ...fromInventory(r), phase: "processing", uploadPct: 100 });
    watch(r.id);
    void pollInventory(key, r.id);
  } catch (e) {
    forgetUpload(key);
    const error = errText(e);
    patch(key, { phase: "failed", error, finishedAt: new Date().toISOString() });
    notify(`Inventory ${file.name} failed`, error, "crit", `/lobs/${lobId}?tab=imports`);
  }
  return get(key)!;
}
/** Follow an inventory match (after apply-mapping on an earlier upload). */
export function trackInventory(r: api.InventoryImportRecord) {
  const key = importJobsSlice.get().find((j) => j.id === r.id)?.key ?? `inv-${r.id}`;
  add({ key, kind: "inventory", lobId: r.lob_id, filename: r.filename, size: 0, phase: "processing", uploadPct: 100, startedAt: new Date().toISOString(), ...fromInventory(r) });
  watch(r.id);
  void pollInventory(key, r.id);
}

async function pollInventory(key: string, id: string) {
  if (polling.has(id)) return;
  polling.add(id);
  let failures = 0;
  const started = Date.now();
  try {
    await sleep(300);
    while (Date.now() - started < 6 * 3600_000) {
      if (!get(key)) return;
      let r: api.InventoryImportRecord;
      try { r = await inBackground(() => api.inventory.get(id, false)); failures = 0; }
      catch (e) {
        if (++failures >= 20) { patch(key, { phase: "failed", error: `Lost track of the import: ${errText(e)}` }); return; }
        await sleep(Math.min(15000, 1000 * failures)); continue;
      }
      patch(key, fromInventory(r));
      const finishedAt = r.finished_at ?? new Date().toISOString();
      if (r.status === "complete") {
        patch(key, { phase: "done", percent: 100, finishedAt, note: r.error_message ?? undefined });
        unwatch(id);
        notifyInventoryEnd(r);
        await refreshAfter("inventory");
        return;
      }
      if (r.status === "awaiting_mapping") {
        patch(key, { phase: "done", finishedAt, note: "Uploaded; map its columns to apply it." });
        unwatch(id);
        return;
      }
      if (!INV_ACTIVE.test(r.status)) {
        const error = r.error_message || "The inventory match failed";
        patch(key, { phase: "failed", error, interrupted: !!r.progress?.interrupted, resumable: true, finishedAt });
        unwatch(id);
        notifyInventoryEnd(r);
        return;
      }
      await sleep(Date.now() - started < 60_000 ? 1000 : 2500);
    }
  } finally { polling.delete(id); }
}
function notifyInventoryEnd(r: { progress?: api.InventoryProgress | null; id: string; lob_id: string | null; filename: string; status: string; error_message?: string | null; row_count?: number | null; matched_count?: number | null; unmatched_count?: number | null }) {
  const link = r.lob_id ? `/lobs/${r.lob_id}?tab=imports` : "/vulnerabilities/imports";
  if (r.status === "complete") {
    const stats = r.progress;
    const result = stats?.distinct_assets != null
      ? `${stats.distinct_assets.toLocaleString()} distinct assets from ${(r.row_count ?? 0).toLocaleString()} rows`
      : `${(r.row_count ?? 0).toLocaleString()} rows read`;
    notify(`Inventory ${r.filename} applied`, [result, r.error_message].filter(Boolean).join(". "), "low", link, `import:inventory:${r.id}`);
  } else {
    notify(`Inventory ${r.filename} failed`, r.error_message || "The inventory match failed", "crit", link, `import:inventory:${r.id}`);
  }
}

/* ------------------------------------------------------------------ after a reload */
function fromRecord(r: api.ImportJobRecord): ImportJob {
  const ended = !r.active;
  const ok = r.status === "complete" || r.status === "awaiting_mapping";
  return {
    inventoryStats: r.kind === "inventory" ? r.progress : undefined,
    key: `${r.kind === "scan" ? "scan" : "inv"}-${r.id}`, kind: r.kind, id: r.id, lobId: r.lob_id ?? "", lobName: r.lob_name ?? undefined, filename: r.filename, size: 0,
    phase: !ended ? "processing" : ok ? "done" : "failed", uploadPct: 100, status: r.status, stage: r.stage ?? r.status,
    percent: r.percent ?? undefined, rows: r.rows ?? undefined, rowsTotal: r.rows_total ?? null,
    findings: r.findings ?? undefined, hosts: r.hosts ?? null, unique: r.unique ?? null, prioritized: r.prioritized ?? null,
    scored: r.scored ?? undefined, toScore: r.to_score ?? undefined, matched: r.matched ?? undefined, unmatched: r.unmatched ?? undefined,
    error: ended && !ok ? r.error_message || `The import ended with status ${r.status}` : undefined,
    note: ended && ok ? (r.status === "awaiting_mapping" ? "Uploaded; map its columns to apply it." : r.error_message ?? undefined) : undefined,
    interrupted: r.status === "interrupted" || (ended && !ok && /restart/i.test(r.error_message ?? "")),
    resumable: ended && !ok,
    startedAt: r.uploaded_at, finishedAt: ended ? r.finished_at ?? undefined : undefined,
  };
}

let resumedAt = 0;
/**
 * At start (live mode, signed in) and on "Reload data": picks up the imports of every line of
 * business the user sees - follows those still running, lists those ended in the last day, marks
 * uploads that a reload cut off, and announces (once) the ends this browser was waiting for.
 */
export async function resumeImports(): Promise<void> {
  if (typeof window === "undefined" || Date.now() - resumedAt < 5000) return;
  resumedAt = Date.now();
  let items: api.ImportJobRecord[] | null = null;
  try { items = (await inBackground(() => api.imports.jobs(24))).items ?? []; } catch { /* older backend: the scan list still resumes scans */ }
  recoverInterruptedUploads(items ?? []);
  if (!items) return;
  const watched = new Set(readJson<string[]>(WATCH_KEY, []));
  for (const r of [...items].reverse()) { // oldest first, so the newest ends on top
    const known = importJobsSlice.get().find((j) => j.id === r.id);
    if (r.active) {
      if (polling.has(r.id)) continue;
      const job = fromRecord(r);
      if (known) patch(known.key, { ...job, key: known.key, startedAt: known.startedAt, size: known.size || job.size });
      else add(job);
      watch(r.id);
      const key = known?.key ?? job.key;
      if (r.kind === "scan") void pollScan(key, r.id); else void pollInventory(key, r.id);
      continue;
    }
    if (!known) add(fromRecord(r));
    if (watched.has(r.id)) {
      // Ended while the page was reloading: announce it now, once.
      unwatch(r.id);
      if (r.kind === "scan") notifyScanEnd({ id: r.id, filename: r.filename, status: r.status, error_message: r.error_message, finding_count: r.findings, groups_total: r.unique, groups_prioritized: r.prioritized });
      else notifyInventoryEnd({ progress: r.progress, id: r.id, lob_id: r.lob_id, filename: r.filename, status: r.status, error_message: r.error_message, row_count: r.rows_total, matched_count: r.matched, unmatched_count: r.unmatched });
      void refreshAfter(r.kind);
    }
  }
  void syncFinished();
}

/** Uploads a reload (or a closed tab) cut off before the backend had the whole file: no job was
 *  made, so they show as interrupted - unless the backend did make the job after all. */
function recoverInterruptedUploads(items: api.ImportJobRecord[]) {
  const all = readJson<Record<string, PendingUpload>>(UPLOADS_KEY, {});
  const mine = new Set(importJobsSlice.get().filter((j) => j.phase === "uploading").map((j) => j.key));
  let changed = false;
  for (const [key, u] of Object.entries(all)) {
    if (mine.has(key) || Date.now() - u.beat < 8000) continue; // still being sent, here or in another tab
    delete all[key];
    changed = true;
    const since = Date.parse(u.startedAt) - 5000;
    const made = items.some((r) => r.kind === u.kind && r.filename === u.filename && (r.lob_id ?? "") === u.lobId && Date.parse(r.uploaded_at) >= since);
    if (made) continue;
    add({ key, kind: u.kind, lobId: u.lobId, filename: u.filename, size: u.size, phase: "failed", uploadPct: 0, startedAt: u.startedAt,
      finishedAt: new Date(u.beat).toISOString(), interrupted: true, error: UPLOAD_INTERRUPTED });
    notify(`${u.kind === "scan" ? "Scan" : "Inventory"} ${u.filename} was not uploaded`, UPLOAD_INTERRUPTED, "high",
      u.kind === "scan" ? "/vulnerabilities/imports" : `/lobs/${u.lobId}?tab=imports`, `import:upload:${key}`);
  }
  if (changed) writeJson(UPLOADS_KEY, all);
}

/** Continue a failed or interrupted job in the backend (scan: from the rows it committed;
 *  inventory: applied again with its stored mapping) and follow it. */
export async function resumeJob(job: ImportJob, file?: File): Promise<void> {
  if (!job.id) return;
  let restoring = !!file;
  try {
    if (job.kind === "scan") {
      const s = await api.scans.resume(job.id);
      patch(job.key, { ...fromScan(s), phase: "processing", error: undefined, interrupted: false, resumable: false, finishedAt: undefined, startedAt: new Date().toISOString() });
      watch(s.id);
      void pollScan(job.key, s.id);
    } else {
      if (file) {
        patch(job.key, { phase: "uploading", size: file.size, sentBytes: 0, uploadPct: 0, uploadStartMs: Date.now(),
          startedAt: new Date().toISOString(), finishedAt: undefined, error: undefined });
        const replacement = await api.inventory.replaceFile(job.id, file, (sent, total) =>
          patch(job.key, { uploadPct: total ? Math.min(100, sent / total * 100) : 100, sentBytes: sent }));
        restoring = false;
        const cm = replacement.column_mapping;
        const required = cm.fields ? Object.values(cm.fields) : [cm.host_id_column, ...Object.values(cm.field_map ?? {})];
        if (!required.some(Boolean) || required.some((col) => col && !replacement.detected_columns.includes(col))) {
          patch(job.key, { ...fromInventory(replacement), phase: "done", resumable: false,
            note: "File restored. Review the changed columns in the business unit’s mapping screen.", finishedAt: new Date().toISOString() });
          return;
        }
        patch(job.key, { phase: "processing", stage: "pending", uploadPct: 100, percent: undefined });
      }
      const r = await api.inventory.resume(job.id);
      patch(job.key, { ...fromInventory(r), phase: "processing", error: undefined, interrupted: false, resumable: false, finishedAt: undefined, startedAt: new Date().toISOString() });
      watch(r.id);
      void pollInventory(job.key, r.id);
    }
  } catch (e) {
    patch(job.key, { phase: "failed", finishedAt: new Date().toISOString(), error: restoring ? `No source file restored. ${errText(e)}` : `Could not resume: ${errText(e)}` });
  }
}

/** Forget finished jobs (the panel's "Clear"). */
export function clearFinished() { importJobsSlice.set((l) => l.filter(isRunning)); }

/* ------------------------------------------------------------------ demo (no backend) */
/**
 * The demo's import: the same job, stages and result as live mode, simulated in the browser from
 * the rows already read. A scan adds an upload record with its host and finding counts; an
 * inventory writes the mapped template fields (node type, OEM, MSP, OS / software version) onto
 * the line of business's assets it matches - by node name, then domain name, the IP only when one
 * asset of the LOB has it and its name does not say otherwise.
 */
export function simulateImport(file: File, lob: { id: string; name: string }, kind: ImportKind, table: { columns: string[]; rows: string[][]; format: "csv" | "xlsx" | "nessus" },
  fields: Record<string, string>): ImportJob {
  const key = `demo-${kind}-${Date.now()}-${++seq}`;
  const total = table.rows.length;
  add({ key, kind, lobId: lob.id, filename: file.name, size: file.size, phase: "uploading", uploadPct: 0, rowsTotal: total, startedAt: new Date().toISOString() });
  const stages = kind === "scan" ? ["parsing", "inserting", "grouping", "lifecycle", "scoring"] : ["matching"];
  let t = 0;
  const timer = setInterval(() => {
    t += 1;
    const j = get(key);
    if (!j) { clearInterval(timer); return; }
    if (j.phase === "uploading") {
      const pct = Math.min(100, j.uploadPct + 34);
      patch(key, pct >= 100 ? { uploadPct: 100, phase: "processing", stage: stages[0], percent: 0, rows: 0 } : { uploadPct: pct });
      return;
    }
    const percent = Math.min(100, (j.percent ?? 0) + (kind === "scan" ? 9 : 20));
    const stage = stages[Math.min(stages.length - 1, Math.floor((percent / 100) * stages.length))];
    patch(key, { percent, stage, rows: Math.round((Math.min(100, percent * 2) / 100) * total) });
    if (percent >= 100 || t > 60) { clearInterval(timer); void finishDemo(key, lob, kind, table, fields); }
  }, 260);
  return get(key)!;
}

async function finishDemo(key: string, lob: { id: string; name: string }, kind: ImportKind, table: { columns: string[]; rows: string[][]; format: "csv" | "xlsx" | "nessus" }, fields: Record<string, string>) {
  const [{ assetsSlice, logActivity, sessionSlice }, { uploadsSlice }, { uid }] = await Promise.all([import("../data/core"), import("../data/assets"), import("../data/store")]);
  const job = get(key);
  if (!job) return;
  const col = (k: string) => (fields[k] ? table.columns.indexOf(fields[k]!) : -1);
  const val = (r: string[], k: string) => { const i = col(k); return i >= 0 ? (r[i] ?? "").trim() : ""; };
  const now = new Date().toISOString();
  const base = { id: uid("up"), lobId: lob.id, fileName: job.filename, format: table.format, sizeBytes: job.size, uploadedAt: now, uploadedBy: sessionSlice.get().userEmail };
  if (kind === "scan") {
    const hosts = new Set(table.rows.map((r) => val(r, "host") || val(r, "fqdn")).filter(Boolean)).size || (table.format === "nessus" ? 1 : 0);
    const unique = new Set(table.rows.map((r) => val(r, "plugin_id") || val(r, "plugin_name")).filter(Boolean)).size;
    const findings = table.rows.length;
    uploadsSlice.set((l) => [{ ...base, kind: "scan" as const, status: "completed" as const, hosts, findings, newVulns: unique }, ...l]);
    patch(key, { phase: "done", stage: "done", percent: 100, rows: findings, findings, unique, prioritized: unique, hosts, finishedAt: now });
    logActivity(`imported scan ${job.filename} to ${lob.name}: ${findings} findings`, undefined, `/lobs/${lob.id}?tab=imports`);
    notify(`Scan ${job.filename} imported`, `${findings.toLocaleString()} findings, ${unique.toLocaleString()} unique vulnerabilities, ${unique.toLocaleString()} prioritized`, "low", "/vulnerabilities", `import:demo:${key}`);
    return;
  }
  const assets = assetsSlice.get().filter((a) => a.class === "UnifiedDevice" && a.lob === lob.name);
  const short = (s: string) => (/^\d+\.\d+\.\d+\.\d+$/.test(s) ? s : s.split(".")[0]!);
  const namesOf = (a: (typeof assets)[number]) => { const n = [a.hostname, a.displayName].filter(Boolean).map((x) => x!.toLowerCase()); return new Set([...n, ...n.map(short)]); };
  const updates = new Map<string, Partial<Asset>>();
  let matched = 0;
  for (const r of table.rows) {
    const name = val(r, "node_name").toLowerCase(), dom = val(r, "domain_name").toLowerCase(), ip = val(r, "ip");
    const rowNames = [name, dom].filter(Boolean).flatMap((n) => [n, short(n)]);
    let hits = name ? assets.filter((a) => namesOf(a).has(name) || namesOf(a).has(short(name))) : [];
    if (!hits.length && dom) hits = assets.filter((a) => namesOf(a).has(dom));
    if (!hits.length && ip) hits = assets.filter((a) => a.ip === ip && (!rowNames.length || rowNames.some((n) => namesOf(a).has(n))));
    if (hits.length !== 1) continue;
    matched++;
    const ch: Partial<Asset> = {};
    for (const [k, prop] of [["node_type", "nodeType"], ["oem", "oem"], ["msp", "supportOrg"], ["os_version", "osVersion"]] as const) { const v = val(r, k); if (v) ch[prop] = v; }
    updates.set(hits[0]!.id, ch);
  }
  assetsSlice.set((l) => l.map((a) => (updates.has(a.id) ? { ...a, ...updates.get(a.id) } : a)));
  const unmatched = table.rows.length - matched;
  uploadsSlice.set((l) => [{ ...base, kind: "inventory" as const, status: "mapped" as const, hosts: table.rows.length, findings: 0, newVulns: 0, columns: table.columns, rows: table.rows.slice(0, 500), matched }, ...l]);
  patch(key, { phase: "done", stage: "done", status: "complete", percent: 100, rows: table.rows.length, matched, unmatched, finishedAt: now,
    note: unmatched ? `${unmatched} row${unmatched === 1 ? "" : "s"} name no asset of ${lob.name} yet; with the backend they become assets that wait for their first scan.` : undefined });
  logActivity(`imported inventory ${job.filename} to ${lob.name}: ${updates.size} assets updated`, undefined, `/lobs/${lob.id}?tab=imports`);
  notify(`Inventory ${job.filename} applied`, `${table.rows.length.toLocaleString()} rows: ${matched.toLocaleString()} matched assets, ${unmatched.toLocaleString()} not in ${lob.name} yet`, "low", `/lobs/${lob.id}?tab=assets`, `import:demo:${key}`);
}
