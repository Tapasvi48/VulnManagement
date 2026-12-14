/**
 * Scan and inventory imports in live mode, followed from the first byte to the end of the job:
 * the upload's real progress (XMLHttpRequest), then the backend job's stages (reading the file,
 * matching hosts, deduplicating, scoring) with rows read of the total. The polling lives here,
 * at module level, so it goes on when the user leaves the page; when a job ends the bell gets a
 * notification ("Scan X imported: N findings, M unique vulnerabilities, K prioritized" or
 * "failed: reason"), a toast shows, and the vulnerabilities, assets, LOB pages and dashboard are
 * re-read so the results show at once.
 */
import { createSlice } from "../data/store";
import { notificationsSlice, type AppNotification, type Asset } from "../data/core";
import * as api from "./api";
import { LIVE_ERROR_EVENT, LIVE_INFO_EVENT } from "./writes";

export type ImportKind = "scan" | "inventory";
export interface ImportJob {
  key: string; kind: ImportKind; id?: string; lobId: string; filename: string; size: number;
  phase: "uploading" | "processing" | "done" | "failed";
  /** 0–100, real bytes sent. */
  uploadPct: number;
  stage?: string; percent?: number; rows?: number; rowsTotal?: number | null; findings?: number; skipped?: number | null;
  scored?: number; toScore?: number; unique?: number | null; prioritized?: number | null; hosts?: number | null;
  matched?: number; unmatched?: number; status?: string; error?: string; note?: string;
  startedAt: string; finishedAt?: string;
}
export const importJobsSlice = createSlice<ImportJob[]>("live.importJobs", () => [], { persist: false, live: "shared" });

/** The backend's job stages, in order, with what each does. */
export const SCAN_STAGES: { key: string; label: string }[] = [
  { key: "uploading", label: "Uploading" },
  { key: "parsing", label: "Reading the file" },
  { key: "inserting", label: "Matching hosts, writing findings" },
  { key: "grouping", label: "Deduplicating into unique vulnerabilities" },
  { key: "lifecycle", label: "Updating open / fixed state" },
  { key: "scoring", label: "Scoring" },
  { key: "done", label: "Done" },
];
export const INVENTORY_STAGES: { key: string; label: string }[] = [
  { key: "uploading", label: "Uploading" },
  { key: "matching", label: "Matching rows to assets, regrouping, rescoring" },
  { key: "done", label: "Done" },
];
export function stageIndex(job: ImportJob): number {
  const list = job.kind === "scan" ? SCAN_STAGES : INVENTORY_STAGES;
  if (job.phase === "uploading") return 0;
  if (job.phase === "done") return list.length - 1;
  const st = job.stage === "queued" || job.stage === "uploaded" ? "parsing" : job.stage ?? "";
  const i = list.findIndex((s) => s.key === st);
  return i < 0 ? 1 : i;
}
/** Overall 0–100: the upload is the first 10 %, the job the rest. */
export function overallPct(job: ImportJob): number {
  if (job.phase === "done") return 100;
  if (job.phase === "uploading") return job.uploadPct * 0.1;
  if (job.kind === "inventory") return 55;
  return 10 + (job.percent ?? 0) * 0.9;
}

const ACTIVE = /^(pending|queued|parsing|normalizing|deduping)$/;
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
let seq = 0;
const polling = new Set<string>();

function patch(key: string, p: Partial<ImportJob>) {
  importJobsSlice.set((l) => l.map((j) => (j.key === key ? { ...j, ...p } : j)));
}
function get(key: string) { return importJobsSlice.get().find((j) => j.key === key); }
function add(job: ImportJob) { importJobsSlice.set((l) => [job, ...l.filter((j) => j.key !== job.key)].slice(0, 30)); }
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function notify(title: string, body: string, tone: AppNotification["tone"], link: string, id = `imp-${Date.now()}-${++seq}`) {
  notificationsSlice.set((l) => [{ id, title, body, at: new Date().toISOString(), read: false, link, tone }, ...l.filter((n) => n.id !== id)].slice(0, 100));
  try { window.dispatchEvent(new CustomEvent(tone === "crit" ? LIVE_ERROR_EVENT : LIVE_INFO_EVENT, { detail: `${title}: ${body}` })); } catch { /* no window */ }
}

async function refreshAfter(kind: ImportKind) {
  const { loadScans } = await import("./sync");
  if (kind === "scan") void loadScans();
  const { reloadVulnData } = await import("./writes");
  await reloadVulnData();
}

/* ------------------------------------------------------------------ scans */
function fromScan(s: api.LiveScanImport): Partial<ImportJob> {
  const p = s.progress ?? {};
  return {
    id: s.id, status: s.status, stage: p.stage ?? s.status, percent: p.percent ?? undefined, rows: p.rows ?? undefined, rowsTotal: p.rows_total ?? null,
    findings: p.findings ?? s.finding_count, skipped: p.skipped_rows ?? null, scored: p.scored, toScore: p.to_score,
    unique: s.groups_total, prioritized: s.groups_prioritized, hosts: s.host_count ?? null, note: s.status === "complete" ? s.error_message ?? undefined : undefined,
  };
}

/** Upload a scan file for a LOB and follow it to the end. Resolves once the upload is accepted (or refused). */
export async function startScanImport(file: File, lobId: string, opts: api.ImportOptions = {}): Promise<ImportJob> {
  const key = `scan-${Date.now()}-${++seq}`;
  add({ key, kind: "scan", lobId, filename: file.name, size: file.size, phase: "uploading", uploadPct: 0, startedAt: new Date().toISOString() });
  try {
    const s = await api.scans.uploadWithProgress(file, lobId, opts, (sent, total) => patch(key, { uploadPct: total ? Math.min(100, (sent / total) * 100) : 100 }));
    patch(key, { ...fromScan(s), phase: "processing", uploadPct: 100 });
    void pollScan(key, s.id);
    void import("./sync").then((m) => m.loadScans()).catch(() => undefined); // the history shows it at once
  } catch (e) {
    const error = errText(e);
    patch(key, { phase: "failed", error, finishedAt: new Date().toISOString() });
    notify(`Scan ${file.name} failed`, error, "crit", "/vulnerabilities/imports");
  }
  return get(key)!;
}

/** Follow a scan job started elsewhere (another tab, before a reload). */
export function trackScan(s: api.LiveScanImport) {
  if (polling.has(s.id) || importJobsSlice.get().some((j) => j.id === s.id && j.phase !== "failed")) return;
  const key = `scan-${s.id}`;
  add({ key, kind: "scan", lobId: s.lob_id ?? "", filename: s.filename, size: 0, phase: "processing", uploadPct: 100, startedAt: s.uploaded_at, ...fromScan(s) });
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
      let s: api.LiveScanImport;
      try { s = await api.scans.job(id); failures = 0; }
      catch (e) {
        if (++failures >= 20) { patch(key, { phase: "failed", error: `Lost track of the import: ${errText(e)}` }); return; }
        await sleep(Math.min(15000, 1000 * failures)); continue;
      }
      patch(key, fromScan(s));
      const stage = s.progress?.stage;
      if (s.status === "complete" && !sawComplete) {
        // The findings and unique vulnerabilities are visible already; scoring follows.
        sawComplete = true;
        if (stage !== "done") void refreshAfter("scan");
      }
      if (s.status === "complete" && (stage === "done" || !stage)) {
        patch(key, { phase: "done", finishedAt: new Date().toISOString() });
        const note = s.error_message ? ` (${s.error_message})` : "";
        notify(`Scan ${s.filename} imported`, `${s.finding_count.toLocaleString()} findings, ${(s.groups_total ?? 0).toLocaleString()} unique vulnerabilities, ${(s.groups_prioritized ?? 0).toLocaleString()} prioritized${note}`, "low", "/vulnerabilities", `import:scan:${s.id}`);
        await refreshAfter("scan");
        return;
      }
      if (!ACTIVE.test(s.status) && s.status !== "complete") {
        const error = s.error_message || `The import ended with status ${s.status}`;
        patch(key, { phase: "failed", error, finishedAt: new Date().toISOString() });
        notify(`Scan ${s.filename} ${s.status === "failed" ? "failed" : s.status}`, error, "crit", "/vulnerabilities/imports", `import:scan:${s.id}`);
        const { loadScans } = await import("./sync");
        void loadScans();
        return;
      }
      await sleep(Date.now() - started < 60_000 ? 1000 : 2500);
    }
  } finally { polling.delete(id); }
}

/** After the scan list loads: follow every job still running (so its notification still arrives),
 *  and add to the bell the imports that ended while this browser was away (from the backend's
 *  GET /api/system/notifications, last 24 h), once each. */
export function resumeActive(scans: api.LiveScanImport[]) {
  for (const s of scans) if (ACTIVE.test(s.status) || (s.status === "complete" && (s as api.LiveScanImport).progress?.stage === "scoring")) trackScan(s);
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
/** Upload an inventory for a LOB with its column mapping and follow the match to the end. */
export async function startInventoryImport(file: File, lobId: string, opts: api.ImportOptions = {}): Promise<ImportJob> {
  const key = `inv-${Date.now()}-${++seq}`;
  add({ key, kind: "inventory", lobId, filename: file.name, size: file.size, phase: "uploading", uploadPct: 0, startedAt: new Date().toISOString() });
  try {
    const r = await api.inventory.upload(lobId, file, opts, (sent, total) => patch(key, { uploadPct: total ? Math.min(100, (sent / total) * 100) : 100 }));
    patch(key, { id: r.id, status: r.status, stage: r.status, rowsTotal: r.row_count, phase: "processing", uploadPct: 100 });
    void pollInventory(key, r.id);
  } catch (e) {
    const error = errText(e);
    patch(key, { phase: "failed", error, finishedAt: new Date().toISOString() });
    notify(`Inventory ${file.name} failed`, error, "crit", `/lobs/${lobId}?tab=imports`);
  }
  return get(key)!;
}
/** Follow an inventory match (after apply-mapping on an earlier upload). */
export function trackInventory(r: api.InventoryImportRecord) {
  const key = `inv-${r.id}`;
  add({ key, kind: "inventory", id: r.id, lobId: r.lob_id, filename: r.filename, size: 0, phase: "processing", uploadPct: 100, status: r.status, stage: r.status, rowsTotal: r.row_count, startedAt: new Date().toISOString() });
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
      let r: api.InventoryImportRecord;
      try { r = await api.inventory.get(id); failures = 0; }
      catch (e) {
        if (++failures >= 20) { patch(key, { phase: "failed", error: `Lost track of the import: ${errText(e)}` }); return; }
        await sleep(Math.min(15000, 1000 * failures)); continue;
      }
      patch(key, { status: r.status, stage: r.status, rowsTotal: r.row_count, matched: r.matched_count, unmatched: r.unmatched_count });
      const link = `/lobs/${r.lob_id}?tab=imports`;
      if (r.status === "complete") {
        patch(key, { phase: "done", finishedAt: new Date().toISOString(), note: r.error_message ?? undefined });
        notify(`Inventory ${r.filename} applied`, `${r.row_count.toLocaleString()} rows: ${r.matched_count.toLocaleString()} matched scanned hosts, ${r.unmatched_count.toLocaleString()} not scanned yet${r.error_message ? `. ${r.error_message}` : ""}`, "low", link, `import:inventory:${r.id}`);
        await refreshAfter("inventory");
        return;
      }
      if (r.status === "awaiting_mapping") {
        patch(key, { phase: "done", finishedAt: new Date().toISOString(), note: "Uploaded; map its columns to apply it." });
        return;
      }
      if (r.status === "failed") {
        const error = r.error_message || "The inventory match failed";
        patch(key, { phase: "failed", error, finishedAt: new Date().toISOString() });
        notify(`Inventory ${r.filename} failed`, error, "crit", link, `import:inventory:${r.id}`);
        return;
      }
      await sleep(1200);
    }
  } finally { polling.delete(id); }
}

/** Forget finished jobs (the panel's "Clear"). */
export function clearFinished() { importJobsSlice.set((l) => l.filter((j) => j.phase === "uploading" || j.phase === "processing")); }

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
