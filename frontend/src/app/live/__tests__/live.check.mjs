#!/usr/bin/env node
/**
 * Live adapter check: signs in to a running backend and exercises every adapter function of the
 * console's live mode (src/app/live) against it, asserting the mapped data.
 *
 *   cd frontend
 *   LIVE_API=http://127.0.0.1:8001 LIVE_EMAIL=<admin email> LIVE_PASSWORD=<password> \
 *     node src/app/live/__tests__/live.check.mjs
 *   (LIVE_ONLY=<regex> runs sign-in, the full load and the matching checks only.)
 *
 * Needs a seeded backend (backend/scripts/seed_demo.py) and an admin account. The modules are
 * loaded through Vite (ssrLoadModule) so the check runs the exact TypeScript the console ships.
 * What it writes it undoes where the API allows: statuses and assignees are restored, the test
 * exception, SOP rule, compensating control, scan, LOB, tags, asset context and "[console check]"
 * tickets are removed (tickets are moved to verified instead on backends without a ticket delete).
 * Tracking notes cannot be deleted: each run adds one "Console check note" to one vulnerability.
 * Three helper accounts (console-temp@, console-partner-check@, console-analyst-check@) are created
 * or reset, then disabled again. It also renders every console route in live mode (server-side,
 * react-dom/server) and finally checks that the demo mode still works with no backend.
 */
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import path from "node:path";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../..");
const API = (process.env.LIVE_API || "http://127.0.0.1:8001").replace(/\/+$/, "");
const EMAIL = process.env.LIVE_EMAIL;
const PASSWORD = process.env.LIVE_PASSWORD;
if (!EMAIL || !PASSWORD) { console.error("Set LIVE_EMAIL and LIVE_PASSWORD (an admin account on the backend)."); process.exit(2); }

/* ---------------------------------------------------------------- browser shims */
const store = {};
const listeners = {};
globalThis.window = globalThis;
globalThis.localStorage = { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } };
globalThis.location = { hash: "", href: "http://localhost/", reload() {} };
globalThis.addEventListener = (t, f) => { (listeners[t] ??= []).push(f); };
globalThis.removeEventListener = (t, f) => { listeners[t] = (listeners[t] ?? []).filter((x) => x !== f); };
globalThis.dispatchEvent = (e) => { (listeners[e.type] ?? []).forEach((f) => f(e)); return true; };
globalThis.CustomEvent ??= class extends Event { constructor(t, o) { super(t); this.detail = o?.detail; } };
globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
globalThis.document = { body: {}, documentElement: { dataset: {}, setAttribute() {}, style: {} }, getElementById: () => null, querySelector: () => null, addEventListener() {}, removeEventListener() {} };

/* ---------------------------------------------------------------- tiny test runner */
let passed = 0; const failures = [];
const checks = [];
function check(name, fn) { checks.push([name, fn]); }
function assert(cond, msg) { if (!cond) throw new Error(msg); }
function eq(a, b, msg) { if (a !== b) throw new Error(`${msg}: expected ${JSON.stringify(b)}, got ${JSON.stringify(a)}`); }
async function rejects(p, re, msg) {
  try { await p; } catch (e) { if (re && !re.test(String(e.message))) throw new Error(`${msg}: wrong error "${e.message}"`); return e; }
  throw new Error(`${msg}: expected an error`);
}
const pw = () => `Ck${randomBytes(9).toString("base64url")}9z`;

/* ---------------------------------------------------------------- load the console modules */
const req = createRequire(path.join(ROOT, "package.json"));
// Server rendering has no DOM to portal into: render portals (modals, drawers, popovers) in place.
req("react-dom").createPortal = (c) => c;
const { createServer } = await import(path.join(ROOT, "node_modules/vite/dist/node/index.js"));
const server = await createServer({ root: ROOT, configFile: false, server: { middlewareMode: true, hmr: false }, appType: "custom", logLevel: "error", optimizeDeps: { noDiscovery: true, include: [] } });
void req;
const load = (p) => server.ssrLoadModule(p);
const platform = await load("/src/app/data/platform.ts");
const store_ = await load("/src/app/data/store.ts");
const core = await load("/src/app/data/core.ts");
const remediation = await load("/src/app/data/remediation.ts");
const governance = await load("/src/app/data/governance.ts");
const api = await load("/src/app/live/api.ts");
const map = await load("/src/app/live/map.ts");
const sync = await load("/src/app/live/sync.ts");
const writes = await load("/src/app/live/writes.ts");
const vulnsMod = await load("/src/app/data/vulns.ts");

platform.backendSlice.set({ baseUrl: API, timeoutSec: 60 });
const ctx = {};

/* ================================================================ session */
check("live mode switches on with a backend URL", () => {
  eq(sync.initMode(), true, "initMode");
  eq(store_.isLiveMode(), true, "store live mode");
  eq(core.vulnsSlice.get().length, 0, "vulns start empty in live mode (no demo data)");
  eq(core.workflowsSlice.get().length, 3, "live workflows");
});
check("auth status: sign-in required, no setup", async () => {
  const s = await api.auth.status();
  eq(s.setup_required, false, "setup_required");
  eq(s.auth_enabled, true, "auth_enabled");
  eq(s.user, null, "no user before sign-in");
});
check("wrong password is refused with the server's message", async () => {
  await rejects(api.auth.login({ email: EMAIL, password: "Wrong-password-1", method: "local" }), /Email or password is not right/, "bad login");
});
check("sign in, keep the token, signed-in user and role", async () => {
  const r = await api.auth.login({ email: EMAIL, password: PASSWORD, method: "local" });
  assert(r.token, "token");
  platform.setBackendToken(r.token);
  eq(store["tsuvm.live.token"], r.token, "token kept in this browser");
  const s = await api.auth.status();
  eq(s.user?.email, EMAIL.toLowerCase(), "status user");
  eq(s.user?.role, "admin", "admin role");
  sync.applyUser(s.user);
  eq(core.sessionSlice.get().userEmail, EMAIL.toLowerCase(), "session email");
  eq(core.sessionSlice.get().viewAs, "admin", "session role");
  ctx.user = s.user;
});

/* ================================================================ full load */
check("loadAll: every resource loads without an error", async () => {
  const t0 = Date.now();
  await sync.loadAll();
  const st = sync.liveStatusSlice.get();
  const bad = Object.entries(st).filter(([, s]) => s.state !== "ready");
  assert(!bad.length, `not ready: ${bad.map(([k, s]) => `${k}=${s.state} ${s.error ?? ""}`).join("; ")}`);
  for (const r of ["lobs", "vulns", "details", "assets", "findings", "tickets", "exceptions", "controls", "policy", "scoring", "telecom", "sop", "jira", "dashboard", "scans", "users", "counts"]) assert(st[r]?.state === "ready", `${r} loaded`);
  ctx.loadMs = Date.now() - t0;
});

/* ================================================================ LOBs */
check("LOBs mapped (id, name, colour)", async () => {
  const apiLobs = await api.lobs.list();
  const lobs = core.lobsSlice.get();
  eq(lobs.length, apiLobs.length, "lob count");
  for (const l of lobs) { assert(l.id && l.name && /^#/.test(l.color), `lob ${l.name}`); }
  assert(lobs.some((l) => l.name === "Core Network"), "Core Network present");
});

/* ================================================================ vulnerabilities + prioritization */
check("unified vulnerabilities: every group loaded and mapped", async () => {
  const first = await api.vulns.list({}, 1, 0);
  const vs = core.vulnsSlice.get();
  eq(vs.length, first.total, "vuln count equals the API total");
  const ids = new Set(vs.map((v) => v.id));
  eq(ids.size, vs.length, "unique ids");
  for (const v of vs) {
    assert(["Critical", "High", "Medium", "Low"].includes(v.severity), `severity ${v.severity}`);
    assert(["open", "in_progress", "resolved"].includes(v.status), `status ${v.status}`);
    assert(v.live && (v.live.score === null || (v.live.score >= 0 && v.live.score <= 100)), `score 0-100 for ${v.id}`);
    assert(v.title && v.lob, "title and lob");
  }
  const g = first.items[0];
  const m = vs.find((v) => v.id === g.id);
  // The list rows are slim (no factor contributions): the full breakdown comes with the details
  // of the top of the queue (loadDetails, after the first load) or when a vulnerability is opened.
  if ("deadline_state" in g) eq(sync.liveDataSlice.get().deadlines[g.id]?.state, g.deadline_state, "deadline from the list row");
  if (Array.isArray(g.host_ids)) {
    // The list row names its hosts: the console has them without the per-vulnerability detail call.
    const fromList = map.mapVuln(g);
    eq(fromList.assetIds.slice().sort().join(), g.host_ids.slice().sort().join(), "hosts from the list row");
    eq(fromList.assetIds.length, g.host_count, "one host id per affected host");
  }
  eq(m.title, g.vulnerability_name, "title");
  eq(m.live.score, g.risk_score, "backend score kept as is");
  eq(m.kev, g.is_kev, "kev");
  eq(m.lob, g.lob, "lob");
  eq(m.status, map.statusOf(g.solution_status, g.assignee), "status mapping");
});
check("score breakdown: backend score on 0–100, factors add up to it", async () => {
  await sync.loadDetails(); // runs in the background after loadAll
  const scored = core.scoreAll(core.vulnsSlice.get(), core.assetsSlice.get(), core.riskSlice.get());
  const withBd = scored.filter((v) => v.live.score !== null && v.live.hostsLoaded && (v.live.breakdown.contributions ?? []).length);
  assert(withBd.length > 50, `breakdowns loaded for most vulnerabilities (${withBd.length})`);
  for (const v of withBd) {
    eq(core.riskPct(v.score.risk), Math.round(v.live.score), `risk shown out of 100 for ${v.id}`);
    const sum = v.score.factors.reduce((s, f) => s + f.effect, 0);
    assert(Math.abs(sum - v.live.score) < 1, `factors add up to the score for ${v.title}: ${sum.toFixed(2)} vs ${v.live.score}`);
  }
  ctx.scored = scored;
});
check("prioritized queue matches the backend (threshold and counts)", async () => {
  const counts = await api.vulns.counts();
  const thr = counts.prioritize_threshold;
  eq(Math.round(core.riskSlice.get().threshold * 100), Math.round(thr), "console threshold = backend prioritize_threshold");
  const pri = ctx.scored.filter((v) => v.score.prioritized);
  eq(pri.length, counts.prioritized, "prioritized count");
  const list = await api.vulns.all({ tab: "prioritized" });
  const want = new Set(list.items.map((x) => x.id));
  for (const v of pri) assert(want.has(v.id), `prioritized ${v.id} is in the backend's prioritized tab`);
  eq(ctx.scored.filter((v) => v.kev || v.live.exploitSources.length).length, counts.kev, "known-exploited count");
  eq(ctx.scored.filter((v) => v.live.exception).length, counts.excepted, "excepted count");
  eq(ctx.scored.filter((v) => v.status !== "resolved").length, counts.unresolved, "unresolved count");
  ctx.threshold = thr;
});
check("filters: severity, LOB, search, tab", async () => {
  const crit = await api.vulns.all({ severity: "critical" });
  assert(crit.items.length > 0 && crit.items.every((g) => g.max_severity === "critical"), "severity filter");
  eq(crit.items.length, core.vulnsSlice.get().filter((v) => v.severity === "Critical").length, "severity filter count");
  const lob = core.lobsSlice.get()[0].name;
  const byLob = await api.vulns.all({ lob });
  eq(byLob.total, core.vulnsSlice.get().filter((v) => v.lob === lob).length, `LOB filter (${lob}) matches the mapped list`);
  const s = await api.vulns.list({ search: "CVE-2024-3400" }, 50, 0);
  assert(s.items.every((g) => g.cve_list.includes("CVE-2024-3400") || g.vulnerability_name.includes("CVE-2024-3400")), "search");
  const kev = await api.vulns.all({ tab: "kev" });
  assert(kev.items.every((g) => g.is_kev || g.exploit_sources.length), "known-exploited tab");
});
check("detail: affected hosts, findings and description", async () => {
  const v = core.vulnsSlice.get().find((x) => x.live.hostCount > 1) ?? core.vulnsSlice.get()[0];
  const d = await api.vulns.detail(v.id);
  const m = map.mapVuln(d, v);
  eq(m.assetIds.length, d.hosts.length, "asset ids from hosts");
  assert(m.live.hostsLoaded, "hostsLoaded");
  const assets = new Set(core.assetsSlice.get().map((a) => a.id));
  for (const id of m.assetIds) assert(assets.has(id), `host ${id} is a loaded asset`);
  const fs = map.findingsOf(d);
  eq(fs.length, (d.occurrences ?? []).length, "one finding per occurrence");
  for (const f of fs) { eq(f.vulnId, v.id, "finding vuln"); assert(assets.has(f.assetId), "finding asset"); }
  const loaded = core.findingsSlice.get();
  assert(loaded.length > 0 && loaded.every((f) => assets.has(f.assetId)), "findings slice points at loaded assets");
});
check("SLA deadlines from the backend register", () => {
  const d = sync.liveDataSlice.get().deadlines;
  eq(Object.keys(d).length, core.vulnsSlice.get().length, "one deadline row per vulnerability");
  const ciso = sync.liveDataSlice.get().ciso;
  // Only comparable when the browser holds the whole estate (it keeps the top VULN_CAP).
  if ((sync.liveDataSlice.get().vulnTotal ?? 0) <= core.vulnsSlice.get().length) eq(Object.values(d).filter((x) => x.state === "overdue").length, ciso.overdue, "overdue = CISO overdue");
  eq(Object.values(d).filter((x) => x.state === "exception").length, core.vulnsSlice.get().filter((v) => v.live.exception).length, "excepted rows");
});
check("drawer / detail: ensureDetail fetches one vulnerability on demand", async () => {
  const v = core.vulnsSlice.get().find((x) => x.live.hostCount > 0);
  core.vulnsSlice.set((l) => l.map((x) => (x.id === v.id ? { ...x, assetIds: [], live: { ...x.live, hostsLoaded: false } } : x)));
  await sync.ensureDetail(v.id);
  const after = core.vulnsSlice.get().find((x) => x.id === v.id);
  assert(after.live.hostsLoaded && after.assetIds.length > 0, "hosts loaded again");
});
check("export: the current view as CSV", async () => {
  const csv = await api.vulns.exportCsv({ tab: "prioritized" });
  assert(typeof csv === "string" && csv.split("\n")[0].includes(","), "csv header");
  const rows = csv.trim().split("\n").length - 1;
  eq(rows, ctx.scored.filter((v) => v.score.prioritized).length, "one CSV row per prioritized vulnerability");
});

/* ================================================================ writes on vulnerabilities */
check("status change writes the solution status and maps back", async () => {
  const v = core.vulnsSlice.get().find((x) => x.live.solutionStatus === "no_remark" && !x.assignee);
  assert(v, "an open vulnerability with no remark");
  ctx.v1 = v;
  vulnsMod.setVulnStatus([v.id], "in_progress");
  await writes.liveSetStatus([v.id], "in_progress"); // the helper fires it in the background; await one directly
  const d = await api.vulns.detail(v.id);
  eq(d.solution_status, "solution_available", "backend solution status");
  eq(core.vulnsSlice.get().find((x) => x.id === v.id).status, "in_progress", "console status after re-read");
  await writes.liveSetStatus([v.id], "resolved");
  eq((await api.vulns.detail(v.id)).solution_status, "resolved", "resolved");
  eq(core.vulnsSlice.get().find((x) => x.id === v.id).status, "resolved", "console resolved");
  await writes.liveSetSolutionStatus([v.id], "no_remark");
  eq((await api.vulns.detail(v.id)).solution_status, "no_remark", "restored");
});
check("assign and unassign", async () => {
  const v = ctx.v1;
  await writes.liveAssign([v.id], ctx.user.email);
  eq((await api.vulns.detail(v.id)).assignee, ctx.user.email, "assigned on the backend");
  eq(core.vulnsSlice.get().find((x) => x.id === v.id).assignee, ctx.user.email, "assigned in the console");
  await writes.liveAssign([v.id], undefined);
  eq((await api.vulns.detail(v.id)).assignee, null, "unassigned");
});
check("bulk actions on several vulnerabilities", async () => {
  const two = core.vulnsSlice.get().filter((x) => x.live.solutionStatus === "no_remark" && !x.assignee).slice(0, 2);
  eq(two.length, 2, "two candidates");
  await writes.liveSetStatus(two.map((x) => x.id), "in_progress");
  for (const x of two) eq((await api.vulns.detail(x.id)).solution_status, "solution_available", "bulk status");
  await writes.liveSetSolutionStatus(two.map((x) => x.id), "no_remark");
  for (const x of two) eq((await api.vulns.detail(x.id)).solution_status, "no_remark", "bulk restore");
});
check("a write the backend refuses reports the server's message", async () => {
  let got = "";
  const on = (e) => { got = e.detail; };
  addEventListener(writes.LIVE_ERROR_EVENT, on);
  await writes.liveSetSolutionStatus([ctx.v1.id], "not-a-status");
  removeEventListener(writes.LIVE_ERROR_EVENT, on);
  assert(/HTTP 4\d\d/.test(got), `error reported (${got})`);
});

/* ================================================================ assets */
check("tags and notes: saved on the backend, system tags kept", async () => {
  const v = core.vulnsSlice.get().find((x) => x.status !== "resolved" && x.tags.length > 0) ?? core.vulnsSlice.get()[0];
  if (v.live.userTags === undefined) { console.log("       (backend without analyst tags: skipped)"); return; }
  const before = v.tags.slice();
  vulnsMod.setVulnTags(v.id, [...before, "console-check"]);
  await settled();
  for (let i = 0; i < 50 && !(core.vulnsSlice.get().find((x) => x.id === v.id).live.userTags ?? []).includes("console-check"); i++) await new Promise((r) => setTimeout(r, 100));
  let d = await api.vulns.detail(v.id);
  assert(d.tags.includes("console-check") && d.user_tags.includes("console-check"), "analyst tag saved");
  for (const t of before) assert(d.tags.includes(t), `tag ${t} kept`);
  const after = core.vulnsSlice.get().find((x) => x.id === v.id);
  vulnsMod.setVulnTags(v.id, after.tags.filter((t) => t !== "console-check"));
  for (let i = 0; i < 50 && (core.vulnsSlice.get().find((x) => x.id === v.id).live.userTags ?? []).includes("console-check"); i++) await new Promise((r) => setTimeout(r, 100));
  d = await api.vulns.detail(v.id);
  assert(!d.tags.includes("console-check"), "analyst tag removed");
  eq(d.tags.slice().sort().join(), before.slice().sort().join(), "tags back to what they were");
  // Notes: a tracking note on the backend, re-read into the console's notes.
  const body = `Console check note ${Date.now().toString(36)}`;
  await writes.liveAddNote(v.id, body);
  const t = await api.vulns.tracking(v.id);
  assert(t.events.some((e) => e.kind === "note" && e.detail === body), "note saved as a tracking note");
  assert(vulnsMod.vulnNotesSlice.get().some((n) => n.vulnId === v.id && n.body === body), "note shown");
  sync.setNotes(v.id, []);
  await sync.loadNotes(v.id);
  assert(vulnsMod.vulnNotesSlice.get().some((n) => n.vulnId === v.id && n.body === body), "notes load from the backend");
});
check("assets: every host, node type / OEM / LOB / EDR, never merged by IP", async () => {
  const hosts = await api.hosts.all();
  const assets = core.assetsSlice.get();
  eq(assets.length, hosts.total, "asset count = host count");
  eq(new Set(assets.map((a) => a.id)).size, assets.length, "unique ids");
  eq(new Set(assets.map((a) => a.identityKey)).size, assets.length, "unique identity keys (LOB + device id)");
  const byIp = new Map();
  for (const a of assets) if (a.ip) byIp.set(`${a.lob}|${a.ip}`, [...(byIp.get(`${a.lob}|${a.ip}`) ?? []), a]);
  const shared = [...byIp.values()].filter((l) => l.length > 1);
  assert(shared.length >= 1, "the seed has a VM sharing its KVM host's IP: both stay separate assets");
  const ipAcrossLobs = new Map();
  for (const a of assets) if (a.ip) ipAcrossLobs.set(a.ip, new Set([...(ipAcrossLobs.get(a.ip) ?? []), a.lob]));
  assert([...ipAcrossLobs.values()].some((s) => s.size > 1), "an IP reused across LOBs stays separate assets");
  const h = hosts.items.find((x) => x.node_type && x.custom_fields?.hardware_make_oem);
  const a = assets.find((x) => x.id === h.id);
  eq(a.nodeType, h.node_type, "node type");
  eq(a.oem, h.custom_fields.hardware_make_oem, "OEM");
  eq(a.lob, h.lob, "LOB");
  assert(typeof a.edrInstalled === "boolean", "EDR known");
  assert(assets.some((x) => x.hostType === "Virtual machine" && x.hypervisorId && assets.find((k) => k.id === x.hypervisorId)?.hostType === "KVM host"), "VM linked to its KVM host by name within the LOB");
  assert(assets.filter((x) => x.public).length > 0, "internet exposure mapped");
});
check("asset detail and criticality write", async () => {
  const a = core.assetsSlice.get()[0];
  const d = await api.hosts.detail(a.id);
  eq(d.id, a.id, "detail");
  const prev = d.criticality;
  const upd = await api.hosts.setCriticality(a.id, "high");
  eq(upd.criticality, "high", "criticality saved");
  await api.hosts.setCriticality(a.id, prev);
});
check("asset context edit from the console: saved, rescored, local-only fields named", async () => {
  // A host with open vulnerabilities, so the rescore shows in the queue.
  const v = core.vulnsSlice.get().find((x) => x.status !== "resolved" && x.live.score !== null && x.assetIds.length === 1);
  assert(v, "an open vulnerability on one host");
  const a = core.assetsSlice.get().find((x) => x.id === v.assetIds[0]);
  const before = await api.hosts.detail(a.id);
  const scoreBefore = v.live.score;
  const target = before.node_criticality >= 6 ? 1 : 5; // move it the other way so the score must change
  const r = await writes.liveSaveAssets([a.id], { criticality: target, tags: [...a.tags, "check"] });
  eq(r.saved, 1, "saved"); eq(r.failed, 0, "no failure");
  assert(r.localOnly.includes("tags"), "tags named as local only");
  const after = await api.hosts.detail(a.id);
  eq(after.criticality, writes.CRIT_TO_API[target], "backend criticality");
  eq(core.assetsSlice.get().find((x) => x.id === a.id).criticality, target, "console criticality re-read from the backend");
  const v2 = core.vulnsSlice.get().find((x) => x.id === v.id);
  const fresh = await api.vulns.detail(v.id);
  eq(v2.live.score, fresh.risk_score, "console shows the rescored score");
  assert(fresh.risk_score !== scoreBefore, `score moved after the criticality change (${scoreBefore} -> ${fresh.risk_score})`);
  // Restore every field exactly (criticality may have been unset).
  await api.hosts.update(a.id, { criticality: before.criticality });
  const restored = await writes.liveSaveAssets([a.id], { owner: before.owner ?? undefined });
  eq(restored.saved, 1, "owner write");
  eq((await api.hosts.detail(a.id)).criticality, before.criticality, "criticality restored");
  eq((await api.vulns.detail(v.id)).risk_score, scoreBefore, "score restored");
  const none = await writes.liveSaveAssets([a.id], { lob: "Elsewhere" });
  eq(none.saved, 0, "a LOB move is not sent to the backend"); assert(none.localOnly.includes("lob"), "LOB move named as local only");
});

/* ================================================================ raw findings, scans and imports */
check("raw findings page", async () => {
  const f = sync.liveDataSlice.get().rawFindings;
  assert(f && f.total > 0 && f.items.length > 0, "raw findings");
  assert(f.items.every((x) => x.vulnerability_name), "named");
});
check("upload a scan file and follow the job (temporary LOB, removed after)", async () => {
  const lob = await writes.liveSaveLob({ name: `Console check ${Date.now().toString(36)}`, description: "Temporary LOB for the console live check", owner_email: ctx.user.email, tenable_repository: "Console check repository" });
  ctx.tmpLob = lob;
  assert(core.lobsSlice.get().some((l) => l.id === lob.id), "new LOB shown");
  if ("owner_email" in lob) {
    const shown = core.lobsSlice.get().find((l) => l.id === lob.id);
    eq(shown.owner, ctx.user.email, "LOB owner saved and shown");
    eq(shown.tenableRepository, "Console check repository", "Tenable repository saved and shown");
  }
  const renamed = await writes.liveSaveLob({ name: `${lob.name} renamed`, description: "Temporary" }, lob.id);
  eq(core.lobsSlice.get().find((l) => l.id === lob.id).name, renamed.name, "LOB renamed");
  const csv = "Plugin ID,Name,Host,DNS Name,Risk,CVE\n990001,Console check finding,192.0.2.10,check-01.example.invalid,High,CVE-2021-44228\n";
  const job = await writes.liveUploadScan(new File([csv], "console-check.csv", { type: "text/csv" }), lob.id);
  assert(job.id && job.lob_id === lob.id, "scan job created");
  const done = await writes.pollScan(job.id, () => {}, 60);
  assert(done, "job finished");
  assert(!/fail|error/i.test(done.status), `job status ${done.status}: ${done.error_message ?? ""}`);
  assert(sync.liveDataSlice.get().scans.some((s) => s.id === job.id), "listed in scans");
  ctx.scan = done;
});
check("delete the test scan, retire and remove the LOB", async () => {
  await api.scans.remove(ctx.scan.id);
  assert(!(await api.scans.list()).some((s) => s.id === ctx.scan.id), "scan removed");
  await writes.liveDeleteLob(ctx.tmpLob.id);
  assert(!core.lobsSlice.get().some((l) => l.id === ctx.tmpLob.id), "deactivated LOB no longer listed");
  await api.lobs.remove(ctx.tmpLob.id); // the check's own LOB: wipe it for good
});

/* ================================================================ tickets */
check("tickets mapped with their vulnerabilities", async () => {
  const list = await api.tickets.list();
  const ts = core.ticketsSlice.get();
  eq(ts.length, list.items.length, "ticket count");
  for (const t of ts) { assert(t.liveId && t.id, "ref + id"); assert(["To Do", "In Progress", "Waiting on vendor", "In Review", "Done"].includes(t.status), `status ${t.status}`); }
  const withV = ts.find((t) => t.vulnIds.length);
  assert(withV, "a ticket with linked vulnerabilities");
  const v = core.vulnsSlice.get().find((x) => x.id === withV.vulnIds[0]);
  assert(v.ticketIds.includes(withV.id), "vulnerability links back to the ticket");
});
check("create a ticket, move it, comment, sync status", async () => {
  const v = core.vulnsSlice.get().find((x) => x.status !== "resolved" && !x.ticketIds.length);
  const { ticket } = await writes.liveCreateTicket({ workflowId: map.LIVE_WORKFLOWS.internal, title: "[console check] live adapter ticket", descriptionHtml: "<p>Created by live.check.mjs</p>", vulnIds: [v.id], assetIds: [] });
  assert(ticket.liveId && /\d/.test(ticket.id), "created with a reference");
  ctx.ticket = ticket;
  const t1 = core.ticketsSlice.get().find((x) => x.liveId === ticket.liveId);
  await writes.liveMoveTicket(t1, "In Progress");
  eq((await api.tickets.detail(ticket.liveId)).status, "in_progress", "moved on the backend");
  eq(core.ticketsSlice.get().find((x) => x.liveId === ticket.liveId).status, "In Progress", "moved in the console");
  await writes.liveTicketComment(t1, "Console check comment");
  const d = await api.tickets.detail(ticket.liveId);
  assert(d.events.some((e) => e.kind === "comment" && e.detail.includes("Console check comment")), "comment saved");
  assert(core.ticketsSlice.get().find((x) => x.liveId === ticket.liveId).comments.some((c) => c.body.includes("Console check comment")), "comment shown");
  await writes.liveTicketField(t1, "assignee", ctx.user.email);
  eq((await api.tickets.detail(ticket.liveId)).assignee, ctx.user.email, "ticket assignee");
  await writes.liveTicketField(t1, "priority", "Highest");
  eq((await api.tickets.detail(ticket.liveId)).priority, "critical", "priority saved (Highest = critical)");
  eq(core.ticketsSlice.get().find((x) => x.liveId === ticket.liveId).priority, "Highest", "priority shown");
  await writes.liveTicketField(t1, "organization", "Ericsson (OEM)");
  const shared = await api.tickets.detail(ticket.liveId);
  if ("organization" in shared) eq(shared.organization, "Ericsson", "shared with the partner organization");
  else eq(shared.assignee, "Ericsson", "older backend: shared by assignee");
  eq(core.ticketsSlice.get().find((x) => x.liveId === ticket.liveId).organization, "Ericsson (OEM)", "partner shown in the console's form");
  ctx.ticketShared = true;
  // No real Jira / ServiceNow here: the backend must answer with a clear configuration error, not hang.
  const e1 = await rejects(writes.livePushTicket(t1, "jira"), /HTTP (400|502)/, "push to Jira without configuration");
  assert(e1.message.length > 20, "readable tracker error");
  await rejects(writes.liveSyncTicket(t1), /not linked/i, "sync of an unlinked ticket");
  await writes.liveMoveTicket(core.ticketsSlice.get().find((x) => x.liveId === ticket.liveId), "In Review");
  eq((await api.tickets.detail(ticket.liveId)).status, "resolved", "In Review = resolved, awaiting rescan");
});

/* ================================================================ exceptions */
check("exception: request (pending) for exactly the chosen vulnerability → approve → withdraw, then remove", async () => {
  // A CVE that several unified vulnerabilities share: the request must cover only the one picked.
  const byCve = new Map();
  for (const x of core.vulnsSlice.get()) for (const c of x.live.cves ?? []) byCve.set(c, [...(byCve.get(c) ?? []), x]);
  const shared = [...byCve.values()].find((l) => l.length > 1 && l.some((x) => x.status !== "resolved" && x.live.score !== null && !x.live.exception));
  const v = shared ? shared.find((x) => x.status !== "resolved" && x.live.score !== null && !x.live.exception) : core.vulnsSlice.get().find((x) => x.status !== "resolved" && x.live.score !== null && !x.live.exception);
  const before = v.live.score;
  const e = await writes.liveRequestException({ title: "[console check] exception", vulnIds: [v.id], justification: "Live adapter check", compensatingControl: "None", approver: ctx.user.email, expiresAt: new Date(Date.now() + 20 * 86400000).toISOString() }, ctx.user.email);
  const rec = sync.liveDataSlice.get().exceptions.find((r) => r.reference === e.id);
  eq(rec.status, "pending", "pending on the backend");
  eq(core.vulnsSlice.get() && remediation.exceptionsSlice.get().find((x) => x.id === e.id).status, "requested", "requested in the console");
  assert(remediation.exceptionsSlice.get().find((x) => x.id === e.id).vulnIds.includes(v.id), "covers the vulnerability");
  eq((rec.scope.group_keys ?? []).join(), v.live.groupKey, "scoped to the vulnerability itself (group key)");
  if (shared) {
    const covered = remediation.exceptionsSlice.get().find((x) => x.id === e.id).vulnIds;
    for (const o of shared) if (o.live.groupKey !== v.live.groupKey) assert(!covered.includes(o.id), `does not cover ${o.id}, which only shares the CVE`);
  }
  await writes.liveDecideException(e.id, "approved", "ok");
  const rec2 = sync.liveDataSlice.get().exceptions.find((r) => r.reference === e.id);
  eq(rec2.status, "approved", "approved");
  assert(rec2.in_force, "in force");
  eq(remediation.exceptionsSlice.get().find((x) => x.id === e.id).status, "approved", "console approved");
  await sync.loadVulns();
  const ex = core.scoreAll(core.vulnsSlice.get(), core.assetsSlice.get(), core.riskSlice.get()).find((x) => x.id === v.id);
  eq(ex.live.exception?.ref, e.id, "the vulnerability shows the exception in force");
  eq(ex.score.prioritized, false, "an excepted vulnerability leaves the prioritized queue");
  await writes.liveExtendException(e.id, 10);
  const rec3 = sync.liveDataSlice.get().exceptions.find((r) => r.reference === e.id);
  assert(new Date(rec3.expires_at).getTime() > new Date(rec2.expires_at).getTime(), "extended");
  await writes.liveDecideException(e.id, "revoked");
  eq(sync.liveDataSlice.get().exceptions.find((r) => r.reference === e.id).status, "withdrawn", "withdrawn");
  await sync.loadVulns();
  eq(core.vulnsSlice.get().find((x) => x.id === v.id).live.exception, null, "no exception after the withdrawal");
  await api.exceptions.remove(rec.id);
  await sync.loadExceptions();
  assert(!remediation.exceptionsSlice.get().some((x) => x.id === e.id), "removed");
  void before;
});
check("exception request with no vulnerability is refused clearly", async () => {
  await rejects(writes.liveRequestException({ title: "x", vulnIds: [], justification: "", compensatingControl: "", approver: "", expiresAt: new Date(Date.now() + 86400000).toISOString() }, ""), /at least one vulnerability/, "empty scope");
});

/* ================================================================ compensating controls */
check("compensating control: create, list, delete", async () => {
  const opts = await api.controls.options();
  const c = await writes.liveSaveControl({ name: "[console check] control", description: "temporary", reduction_pct: 10, scope: { node_types: opts.node_types.slice(0, 1), lobs: [], cves: [], plugin_ids: [], name_contains: "" }, is_active: false, review_by: null });
  assert(sync.liveDataSlice.get().controls.some((x) => x.id === c.id), "listed");
  await writes.liveDeleteControl(c.id);
  assert(!sync.liveDataSlice.get().controls.some((x) => x.id === c.id), "deleted");
});

/* ================================================================ SLA, scoring, node types, SOP, Jira */
check("SLA policy: read into the console, save round-trips", async () => {
  const p = sync.liveDataSlice.get().policy;
  eq(governance.slaSlice.get().critical, p.sla_days.critical, "console SLA critical = backend");
  eq(governance.slaSlice.get().high, p.sla_days.high, "console SLA high = backend");
  const saved = await writes.liveSavePolicy(p);
  eq(JSON.stringify(saved.sla_days), JSON.stringify(p.sla_days), "unchanged after save");
});
check("risk configuration (scoring weights): save round-trips, threshold follows", async () => {
  const c = sync.liveDataSlice.get().scoring;
  assert(Object.keys(c.weights).length >= 2 && c.signals.length >= 2, "weights and signals");
  const thr = c.options.prioritize_threshold;
  const next = await writes.liveSaveScoring({ options: { prioritize_threshold: thr === 60 ? 61 : 60 } });
  eq(Math.round(core.riskSlice.get().threshold * 100), Math.round(next.options.prioritize_threshold), "threshold applied");
  await writes.liveSaveScoring({ options: { prioritize_threshold: thr } });
  eq(Math.round(core.riskSlice.get().threshold * 100), Math.round(thr), "threshold restored");
  const pv = await api.scoring.preview({ cvss_v3: 9.8, epss_score: 0.9, node_criticality: 9, exprt_rating: "CRITICAL", host_count: 3 });
  assert(pv.score >= 0 && pv.score <= 100 && pv.contributions.length, "preview score 0-100");
});
check("node types / telecom criticality from business-impact factors", () => {
  const t = sync.liveDataSlice.get().telecom;
  assert(t.entries.length > 5 && t.factors.length >= 3, "catalog entries and factors");
  const e = t.entries[0];
  assert(e.criticality >= 1 && e.criticality <= 10 && Object.keys(e.factors).length, "entry criticality and factors");
  assert(t.inventory.length > 0, "inventory node types");
});
check("SOP rules: create, update, delete", async () => {
  const r = await writes.liveSaveSop({ name: "[console check] rule", match_type: "vulnerability_name_contains", match_value: "console-check-never-matches", priority_bucket: "high", rationale: "check", is_active: false, priority: 999 });
  assert(sync.liveDataSlice.get().sop.some((x) => x.id === r.id), "created");
  await writes.liveSaveSop({ name: "[console check] rule", match_type: "vulnerability_name_contains", match_value: "console-check-never-matches", priority_bucket: "medium", rationale: "check 2", is_active: false, priority: 999 }, r.id);
  eq(sync.liveDataSlice.get().sop.find((x) => x.id === r.id).priority_bucket, "medium", "updated");
  await writes.liveDeleteSop(r.id);
  assert(!sync.liveDataSlice.get().sop.some((x) => x.id === r.id), "deleted");
});
check("Jira status mapping: save round-trips (no token sent)", async () => {
  const j = sync.liveDataSlice.get().jira;
  const saved = await writes.liveSaveStatusMap(j.status_map);
  eq(JSON.stringify(saved.status_map), JSON.stringify(j.status_map), "status map unchanged");
  eq(saved.token.configured, j.token.configured, "token untouched");
});

/* ================================================================ threat-intel feeds */
check("threat intel feeds: status shape, job poll, refresh interval round-trips", async () => {
  const s = await api.intel.status();
  eq(s.feeds.map((f) => f.feed).join(","), "cisa_kev,epss,nvd", "feeds");
  assert(s.feeds.every((f) => typeof f.cached_count === "number" && typeof f.ok === "boolean"), "feed fields");
  assert(["idle", "running", "complete", "failed"].includes(s.job.status), `job status ${s.job.status}`);
  eq((await api.intel.refreshStatus()).status, s.job.status, "refresh/status = status.job");
  const before = s.interval_hours;
  eq((await api.intel.setInterval(before === 12 ? 6 : 12)).intel_refresh_interval_hours, before === 12 ? 6 : 12, "interval saved");
  await api.intel.setInterval(before);
  eq((await api.intel.status()).interval_hours, before, "interval restored");
});

/* ================================================================ dashboard */
check("dashboard and trend numbers", async () => {
  const d = sync.liveDataSlice.get();
  eq(d.metrics.total_groups, core.vulnsSlice.get().length, "total groups = loaded vulnerabilities");
  eq(d.metrics.total_open, core.vulnsSlice.get().filter((v) => v.status !== "resolved").length, "open");
  assert(Array.isArray(d.ciso.trend) && d.ciso.trend.length > 0, "weekly trend");
  assert(d.metrics.lob_rows.length > 0, "per-LOB rows");
});
check("re-prioritize run on the backend finishes and keeps scores 0-100", async () => {
  const s = await writes.liveReprioritize();
  assert(["complete", "idle"].includes(s.status), `run status ${s.status} ${s.error ?? ""}`);
  assert(core.vulnsSlice.get().every((v) => v.live.score === null || (v.live.score >= 0 && v.live.score <= 100)), "scores 0-100");
});

/* ================================================================ every screen renders on live data (server-side render) */
const React = req("react");
const { renderToString } = req("react-dom/server");
const appMod = await load("/src/app/App.tsx");
const liveUi = await load("/src/app/live/ui.tsx");
const gate = await load("/src/app/live/LiveGate.tsx");
const portalMod = await load("/src/app/live/Portal.tsx");
const kit = await load("/src/app/ui/kit.tsx");
const h = React.createElement;
/** "/a/b?x=1&y=2" → the console's hash route "#a--b---x-is-1-and-y-is-2" (inverse of hashToPath). */
function toHash(p) {
  const [pathPart, q] = p.split("?");
  const segs = pathPart.replace(/^\//, "").split("/").filter(Boolean).join("--");
  return segs || q ? `#${segs}${q ? `---${q.split("&").map((kv) => kv.replace("=", "-is-")).join("-and-")}` : ""}` : "";
}
/** Render one element, failing on a thrown error or a React error logged while rendering. */
function render(el) {
  const errors = [];
  const orig = console.error;
  console.error = (...a) => { const m = a.map(String).join(" "); if (!/useLayoutEffect does nothing on the server/.test(m)) errors.push(m.slice(0, 300)); };
  // React separates adjacent text nodes with <!-- --> in server output; drop them so text can be matched.
  try { const html = renderToString(el).replace(/<!-- -->/g, ""); return { html, errors }; } finally { console.error = orig; }
}
function routePaths() {
  const v = core.vulnsSlice.get().find((x) => x.assetIds.length > 0 && x.status !== "resolved");
  const a = core.assetsSlice.get().find((x) => x.hypervisorId) ?? core.assetsSlice.get()[0];
  const t = core.ticketsSlice.get()[0];
  const lob = core.lobsSlice.get()[0];
  const first = (mod, slice) => mod[slice]?.get()?.[0]?.id ?? "unknown";
  return [
    "/", "/search",
    ...["", "?tab=vulnerabilities", "?tab=unified", "?tab=prioritized", "?tab=remediation", "?tab=trends"].map((q) => `/vulnerabilities${q}`),
    "/vulnerabilities/imports", `/vulnerabilities/${v.id}`, "/vulnerabilities/not-a-vulnerability",
    "/remediation", "/remediation/tickets", `/remediation/tickets/${t.id}`, "/remediation/tickets/TKT-NOPE", "/remediation/exceptions", "/remediation/deadlines",
    "/remediation/cases", "/remediation/cases/unknown", "/remediation/portal",
    "/assets", "/assets/devices", `/assets/devices?id=${a.id}`, "/assets/identities", "/assets/vulnerabilities", `/assets/vulnerabilities?vuln=${v.id}`, "/assets/sbom", "/assets/smart-classes",
    `/assets/smart-classes/${first(assetsData, "smartClassesSlice")}`,
    "/lobs", ...["overview", "vulnerabilities", "assets", "contacts", "uploads", "mapping"].map((tb) => `/lobs/${lob.id}?tab=${tb}`), "/lobs/unknown",
    ...["", "/risk", "/sla", "/sop-rules", "/node-types", "/node-criticality", "/jira", "/users", "/contacts", "/contact-types", "/email-log", "/email-templates",
      "/notification-center", "/notifications", "/ownership", "/template-fields", "/unified-rules", "/intel-feeds"].map((x) => `/configure${x}`),
    "/integrations", `/integrations/${first(platformData, "integrationsSlice")}`, "/compliance", `/compliance/${first(platformData, "frameworksSlice")}`,
    "/attack-surface", "/alerts", "/alerts/rules", "/ai-asm", "/onboarding",
    "/insights", `/insights/${first(insightsData, "dashboardsSlice")}`,
    "/inventory", "/inventory/nodes", `/inventory/nodes/${first(inventoryData, "inventoryNodesSlice")}`, "/inventory/ip-plan", "/inventory/knowledge", "/inventory/lifecycle", "/inventory/reconciliation", "/inventory/uploads",
    "/easm", ...["alerts", "certificates", "changes", "domains", "explore", "findings", "hosts", "policies", "reports", "scanners", "scans", "scope", "services", "settings", "validation", "web"].map((x) => `/easm/${x}`),
  ];
}
const assetsData = await load("/src/app/data/assets.ts");
const platformData = await load("/src/app/data/platform.ts");
const insightsData = await load("/src/app/data/insights.ts");
const inventoryData = await load("/src/app/data/inventory.ts");
function renderRoute(p, session) {
  location.hash = toHash(p);
  return render(h(liveUi.LiveSessionCtx.Provider, { value: session }, h(appMod.ConsoleRoutes)));
}
/** Wait for background reloads started by earlier writes to settle. */
async function settled(maxMs = 60000) {
  const t0 = Date.now();
  while (Object.values(sync.liveStatusSlice.get()).some((x) => x.state === "loading") && Date.now() - t0 < maxMs) await new Promise((r) => setTimeout(r, 200));
}
check("every console route renders on live data (SSR), with its live / local-only state", async () => {
  await settled();
  const session = { user: ctx.user, authEnabled: true, signOut() {}, refresh() {} };
  const bad = [];
  const paths = routePaths();
  for (const p of paths) {
    let r;
    try { r = renderRoute(p, session); } catch (e) { bad.push(`${p}: threw ${e.message.split("\n")[0]}`); continue; }
    if (r.errors.length) bad.push(`${p}: ${r.errors[0]}`);
    if (r.html.length < 400) bad.push(`${p}: almost empty (${r.html.length} chars)`);
    const cover = liveUi.coverageOf(p.split("?")[0]);
    if ("local" in cover || /tab=(contacts|uploads|mapping)/.test(p)) { if (!r.html.includes("Local only")) bad.push(`${p}: local screen without the "Local only" label`); }
    else {
      if (r.html.includes("Could not load")) bad.push(`${p}: shows a load error`);
      if (r.html.includes("from the backend…")) bad.push(`${p}: still loading after loadAll`);
      if (r.html.includes("Local only") && /^\/(vulnerabilities|remediation\/tickets)$/.test(p)) bad.push(`${p}: live screen labelled local only`);
    }
    if (/^\/vulnerabilities\/(?!imports|not-a)/.test(p)) {
      const v = core.vulnsSlice.get().find((x) => p.endsWith(x.id));
      if (!r.html.includes(v.title.slice(0, 30).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#x27;"))) bad.push(`${p}: title not shown`);
      if (!r.html.includes("/100")) bad.push(`${p}: no 0-100 score`);
    }
  }
  assert(!bad.length, `${bad.length} of ${paths.length} routes failed:\n       ${bad.join("\n       ")}`);
  ctx.routes = paths.length;
  ctx.summary = `${core.vulnsSlice.get().length} vulnerabilities, ${core.assetsSlice.get().length} assets, ${core.findingsSlice.get().length} findings, ${core.ticketsSlice.get().length} tickets`;
});
check("load, error (with the server's text) and empty states show on live screens", () => {
  const session = { user: ctx.user, authEnabled: true, signOut() {}, refresh() {} };
  const keep = sync.liveStatusSlice.get();
  try {
    sync.liveStatusSlice.set({ ...keep, vulns: { state: "error", error: "HTTP 503 from /api/vulnerabilities: database unavailable" } });
    let r = renderRoute("/vulnerabilities", session);
    assert(r.html.includes("Could not load") && r.html.includes("database unavailable") && r.html.includes("Retry"), "error banner with the server's message and a retry");
    sync.liveStatusSlice.set({ ...keep, tickets: { state: "loading" } });
    r = renderRoute("/remediation/tickets", session);
    assert(r.html.includes("Loading tickets from the backend"), "loading banner");
    sync.liveStatusSlice.set({ ...keep, tickets: { state: "ready", total: 0 } });
    r = renderRoute("/remediation/tickets", session);
    assert(r.html.includes("No tickets yet."), "empty state");
    sync.liveStatusSlice.set({ ...keep, vulns: { state: "ready", total: 0 } });
    r = renderRoute("/vulnerabilities", session);
    assert(r.html.includes("No vulnerabilities yet.") && r.html.includes("Scan imports"), "empty queue points at scan imports");
  } finally { sync.liveStatusSlice.set(keep); }
});
check("the shell shows the signed-in user, role and LOB scope", () => {
  const analyst = { id: "x", email: "analyst@example.invalid", name: "Ana Lyst", role: "analyst", lob_scope: ["Core Network", "Radio Access"], organization: null, external: false, auth_source: "local", is_active: true, must_change_password: false };
  sync.applyUser(analyst);
  try {
    const { html } = renderRoute("/", { user: analyst, authEnabled: true, signOut() {}, refresh() {} });
    assert(html.includes("Account: Ana Lyst, Analyst, LOB scope Core Network, Radio Access"), "account button names the user, role and LOB scope");
  } finally { sync.applyUser(ctx.user); }
  const { html } = renderRoute("/", { user: ctx.user, authEnabled: true, signOut() {}, refresh() {} });
  assert(html.includes(`Account: ${ctx.user.name}, Admin, all lines of business`), "admin account button");
});
check("sign-in screens render: first-run setup, local / AD sign-in, forced password change, session ended", () => {
  const wrap = (el) => render(h(kit.ToastProvider, null, el));
  const noop = () => {};
  const setup = wrap(h(gate.SetupScreen, { onDone: noop }));
  assert(setup.html.includes("Create the admin account") && !setup.errors.length, "setup screen");
  const login = wrap(h(gate.LoginScreen, { ldap: true, onDone: noop, note: "Your session ended. Sign in again." }));
  assert(login.html.includes("Active Directory") && login.html.includes("Your session ended") && !login.errors.length, "sign-in with AD and the 401 note");
  const local = wrap(h(gate.LoginScreen, { ldap: false, onDone: noop }));
  assert(!local.html.includes("Active Directory"), "no AD switch when LDAP is off");
  const pwd = wrap(h(gate.PasswordScreen, { onDone: noop }));
  assert(pwd.html.includes("Set your password") && !pwd.errors.length, "forced password change");
  const checking = render(h(gate.LiveGate, { console: () => h("div", null, "CONSOLE"), portal: () => h("div", null, "PORTAL") }));
  assert(checking.html.includes("Connecting to") && !checking.html.includes("CONSOLE"), "nothing of the console before the backend answered");
});
check("partner portal renders for an OEM user (and nothing of the console)", () => {
  const partner = { id: "p", email: "p@ericsson.example", name: "Partner", role: "oem", organization: "Ericsson", lob_scope: [], external: true, auth_source: "local", is_active: true, must_change_password: false };
  const { html, errors } = render(h(liveUi.LiveSessionCtx.Provider, { value: { user: partner, authEnabled: true, signOut() {}, refresh() {} } }, h(kit.ToastProvider, null, h(portalMod.LivePortal))));
  assert(!errors.length, errors[0]);
  assert(html.includes("Ericsson") || html.includes("Partner"), "partner identity shown");
  assert(!html.includes("Vulnerabilities</a>"), "no console navigation");
});

/* ================================================================ users: forced password change, partner portal */
async function upsertUser(email, role, organization) {
  const temp = pw();
  const users = await api.auth.users();
  const u = users.find((x) => x.email === email);
  if (u) await api.call("PATCH", `/api/users/${u.id}`, { body: { password: temp, is_active: true, role, organization } });
  else await api.call("POST", "/api/users", { body: { email, name: email.split("@")[0], role, organization, password: temp } });
  return temp;
}
async function asUser(email, password, fn) {
  const admin = platform.getBackendToken();
  try {
    const r = await api.auth.login({ email, password, method: "local" });
    platform.setBackendToken(r.token);
    return await fn(r.user);
  } finally { platform.setBackendToken(admin); }
}
check("forced password change for a new account", async () => {
  const email = "console-temp@telecomsec.local";
  const temp = await upsertUser(email, "viewer");
  await asUser(email, temp, async (u) => {
    eq(u.must_change_password, true, "must change password");
    const s = await api.auth.status();
    eq(s.user.must_change_password, true, "status says so");
    await rejects(api.auth.changePassword({ new_password: "short" }), /10|characters/, "weak password refused");
    await api.auth.changePassword({ new_password: pw() });
    eq((await api.auth.status()).user.must_change_password, false, "changed");
    await rejects(api.vulns.update(ctx.v1.id, { assignee: "x" }), /HTTP 403/, "viewer cannot write");
  });
  const u = (await api.auth.users()).find((x) => x.email === email);
  await api.call("PATCH", `/api/users/${u.id}`, { body: { is_active: false } });
});
check("OEM partner sees the portal only", async () => {
  const email = "console-partner-check@ericsson.example";
  const temp = await upsertUser(email, "oem", "Ericsson");
  await asUser(email, temp, async () => {
    await api.auth.changePassword({ new_password: pw() });
    const s = await api.auth.status();
    eq(s.user.external, true, "external user → partner portal");
    const t = await api.portal.tickets();
    eq(t.organization, "Ericsson", "own organization");
    if (ctx.ticketShared) assert(t.items.some((x) => x.id === ctx.ticket.liveId), "the ticket the console shared with Ericsson is on Ericsson's portal");
    await rejects(api.vulns.list({}, 1, 0), /HTTP 403/, "no access to the console API");
    if (t.items[0]) {
      const d = await api.portal.ticket(t.items[0].id);
      assert(Array.isArray(d.vulnerability_items), "portal ticket detail");
    }
  });
  const u = (await api.auth.users()).find((x) => x.email === email);
  await api.call("PATCH", `/api/users/${u.id}`, { body: { is_active: false } });
});
check("401 drops the token and signs out", async () => {
  const keep = platform.getBackendToken();
  let fired = 0;
  const on = () => { fired++; };
  addEventListener(platform.SIGNED_OUT_EVENT, on);
  platform.setBackendToken("not-a-valid-token");
  await rejects(api.vulns.list({}, 1, 0), /HTTP 401/, "401");
  removeEventListener(platform.SIGNED_OUT_EVENT, on);
  eq(fired, 1, "signed-out event");
  eq(platform.hasBackendToken(), false, "token dropped");
  eq(store["tsuvm.live.token"], undefined, "token removed from storage");
  platform.setBackendToken(keep);
});
check("tickets from the check are deleted (or closed on backends without delete)", async () => {
  const mine = (await api.tickets.list({ search: "[console check]" })).items.filter((x) => x.title.startsWith("[console check]"));
  for (const x of mine) {
    try {
      await writes.liveDeleteTicket(core.ticketsSlice.get().find((t) => t.liveId === x.id) ?? { liveId: x.id, vulnIds: [] });
    } catch (e) {
      if (!(e instanceof api.LiveError) || ![404, 405].includes(e.status)) throw e;
      // No delete route: leave it closed so it does not sit in anyone's queue.
      await api.tickets.update(x.id, { status: "verified", comment: "Closed by the console live check" }).catch(() => {});
    }
  }
  const left = (await api.tickets.list({ search: "[console check]" })).items.filter((x) => x.title.startsWith("[console check]") && x.status !== "verified");
  eq(left.length, 0, "no open check ticket left");
});

check("LOB-scoped analyst: loads without errors and sees only their lines of business", async () => {
  const email = "console-analyst-check@telecomsec.local";
  const scope = ["Core Network"];
  const temp = pw();
  const users = await api.auth.users();
  const u0 = users.find((x) => x.email === email);
  if (u0) await api.call("PATCH", `/api/users/${u0.id}`, { body: { password: temp, is_active: true, role: "analyst", lob_scope: scope } });
  else await api.call("POST", "/api/users", { body: { email, name: "Console analyst check", role: "analyst", lob_scope: scope, password: temp } });
  const admin = platform.getBackendToken();
  try {
    platform.setBackendToken((await api.auth.login({ email, password: temp, method: "local" })).token);
    await api.auth.changePassword({ new_password: pw() });
    const s = await api.auth.status();
    sync.clearLive();
    sync.applyUser(s.user);
    eq(core.sessionSlice.get().lobScope.join(), scope.join(), "session LOB scope");
    await sync.loadAll();
    const st = sync.liveStatusSlice.get();
    const bad = Object.entries(st).filter(([, x]) => x.state !== "ready");
    assert(!bad.length, `not ready for an analyst: ${bad.map(([k, x]) => `${k}=${x.state} ${x.error ?? ""}`).join("; ")}`);
    eq(core.lobsSlice.get().map((l) => l.name).join(), scope.join(), "only the scoped LOB is listed");
    assert(core.vulnsSlice.get().length > 0 && core.vulnsSlice.get().every((v) => scope.includes(v.lob)), "only scoped vulnerabilities");
    assert(core.assetsSlice.get().length > 0 && core.assetsSlice.get().every((a) => scope.includes(a.lob)), "only scoped assets");
    eq(core.usersSlice.get().length, 0, "user management is not loaded for an analyst");
    const counts = sync.liveDataSlice.get().counts;
    eq(core.vulnsSlice.get().filter((v) => v.status !== "resolved").length, counts.unresolved, "scoped counts match");
    const session = { user: s.user, authEnabled: true, signOut() {}, refresh() {} };
    for (const p of ["/", "/vulnerabilities?tab=prioritized", "/assets/devices", "/lobs", "/remediation/tickets", "/remediation/exceptions", "/configure/risk"]) {
      const r = renderRoute(p, session);
      assert(!r.errors.length && !r.html.includes("Could not load"), `${p} renders for the analyst`);
    }
  } finally {
    platform.setBackendToken(admin);
    const u = (await api.auth.users()).find((x) => x.email === email);
    if (u) await api.call("PATCH", `/api/users/${u.id}`, { body: { is_active: false } });
  }
});
check("with no backend configured the console is the demo again (seeded data, no sign-in)", () => {
  platform.backendSlice.set({ baseUrl: "", timeoutSec: 15, forceDemo: true });
  eq(sync.initMode(), false, "demo mode");
  eq(store_.isLiveMode(), false, "store demo mode");
  assert(core.vulnsSlice.get().length > 100 && !core.vulnsSlice.get().some((v) => v.live), "seeded demo vulnerabilities, no backend fields");
  const { html, errors } = renderRoute("/vulnerabilities?tab=prioritized", null);
  assert(!errors.length, errors[0]);
  assert(!html.includes("Local only") && !html.includes("from the backend"), "no live-mode banners in the demo");
  const home = render(h(appMod.ConsoleApp));
  assert(!home.html.includes("Sign in") && !home.html.includes("Connecting to"), "no sign-in in the demo");
});

/* ---------------------------------------------------------------- run */
// LIVE_ONLY=<regex> runs the sign-in and load checks plus the matching ones (for iterating on one area).
const only = process.env.LIVE_ONLY ? new RegExp(process.env.LIVE_ONLY, "i") : null;
for (const [name, fn] of checks.filter(([n], i) => !only || i < 5 || only.test(n))) {
  const t0 = Date.now();
  try { await fn(); passed++; console.log(`  ok   ${name} (${Date.now() - t0} ms)`); }
  catch (e) { failures.push([name, e]); console.log(`  FAIL ${name}\n       ${e.message}`); }
}
console.log(`\n${passed} passed, ${failures.length} failed · full load ${ctx.loadMs ?? "?"} ms · ${ctx.routes ?? 0} routes rendered · ${ctx.summary ?? ""}`);
await server.close();
process.exit(failures.length ? 1 : 0);
