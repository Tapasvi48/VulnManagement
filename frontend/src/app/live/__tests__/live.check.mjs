#!/usr/bin/env node
/**
 * Live adapter check: signs in to a running backend and exercises every adapter function of the
 * console's live mode (src/app/live) against it, asserting the mapped data.
 *
 *   cd frontend
 *   LIVE_API=http://127.0.0.1:8001 LIVE_EMAIL=<admin email> LIVE_PASSWORD=<password> \
 *     node src/app/live/__tests__/live.check.mjs
 *
 * Needs a seeded backend (backend/scripts/seed_demo.py) and an admin account. The modules are
 * loaded through Vite (ssrLoadModule) so the check runs the exact TypeScript the console ships.
 * What it writes it undoes where the API allows: statuses and assignees are restored, the test
 * exception, SOP rule, compensating control, scan and LOB are deleted. Tickets have no delete
 * route, so each run leaves one "[console check]" ticket (moved to verified). Two helper accounts
 * (console-temp@ / console-partner-check@) are created or reset, then disabled again.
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
  eq(m.title, g.vulnerability_name, "title");
  eq(m.live.score, g.risk_score, "backend score kept as is");
  eq(m.kev, g.is_kev, "kev");
  eq(m.lob, g.lob, "lob");
  eq(m.status, map.statusOf(g.solution_status, g.assignee), "status mapping");
});
check("score breakdown: backend score on 0–100, factors add up to it", () => {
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
  eq(Object.values(d).filter((x) => x.state === "overdue").length, ciso.overdue, "overdue = CISO overdue");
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

/* ================================================================ raw findings, scans and imports */
check("raw findings page", async () => {
  const f = sync.liveDataSlice.get().rawFindings;
  assert(f && f.total > 0 && f.items.length > 0, "raw findings");
  assert(f.items.every((x) => x.vulnerability_name), "named");
});
check("upload a scan file and follow the job (temporary LOB, removed after)", async () => {
  const lob = await writes.liveSaveLob({ name: `Console check ${Date.now().toString(36)}`, description: "Temporary LOB for the console live check" });
  ctx.tmpLob = lob;
  assert(core.lobsSlice.get().some((l) => l.id === lob.id), "new LOB shown");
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
  // No real Jira / ServiceNow here: the backend must answer with a clear configuration error, not hang.
  const e1 = await rejects(writes.livePushTicket(t1, "jira"), /HTTP (400|502)/, "push to Jira without configuration");
  assert(e1.message.length > 20, "readable tracker error");
  await rejects(writes.liveSyncTicket(t1), /not linked/i, "sync of an unlinked ticket");
  await writes.liveMoveTicket(core.ticketsSlice.get().find((x) => x.liveId === ticket.liveId), "In Review");
  eq((await api.tickets.detail(ticket.liveId)).status, "resolved", "In Review = resolved, awaiting rescan");
});

/* ================================================================ exceptions */
check("exception: request (pending) → approve → withdraw, then remove", async () => {
  const v = core.vulnsSlice.get().find((x) => x.status !== "resolved" && (x.live.cves ?? []).length && x.live.score !== null);
  const before = v.live.score;
  const e = await writes.liveRequestException({ title: "[console check] exception", vulnIds: [v.id], justification: "Live adapter check", compensatingControl: "None", approver: ctx.user.email, expiresAt: new Date(Date.now() + 20 * 86400000).toISOString() }, ctx.user.email);
  const rec = sync.liveDataSlice.get().exceptions.find((r) => r.reference === e.id);
  eq(rec.status, "pending", "pending on the backend");
  eq(core.vulnsSlice.get() && remediation.exceptionsSlice.get().find((x) => x.id === e.id).status, "requested", "requested in the console");
  assert(remediation.exceptionsSlice.get().find((x) => x.id === e.id).vulnIds.includes(v.id), "covers the vulnerability");
  await writes.liveDecideException(e.id, "approved", "ok");
  const rec2 = sync.liveDataSlice.get().exceptions.find((r) => r.reference === e.id);
  eq(rec2.status, "approved", "approved");
  assert(rec2.in_force, "in force");
  eq(remediation.exceptionsSlice.get().find((x) => x.id === e.id).status, "approved", "console approved");
  await writes.liveExtendException(e.id, 10);
  const rec3 = sync.liveDataSlice.get().exceptions.find((r) => r.reference === e.id);
  assert(new Date(rec3.expires_at).getTime() > new Date(rec2.expires_at).getTime(), "extended");
  await writes.liveDecideException(e.id, "revoked");
  eq(sync.liveDataSlice.get().exceptions.find((r) => r.reference === e.id).status, "withdrawn", "withdrawn");
  await api.exceptions.remove(rec.id);
  await sync.loadExceptions();
  assert(!remediation.exceptionsSlice.get().some((x) => x.id === e.id), "removed");
  void before;
});
check("exception request without CVE or name is refused clearly", async () => {
  await rejects(writes.liveRequestException({ title: "x", vulnIds: [], justification: "", compensatingControl: "", approver: "", expiresAt: new Date(Date.now() + 86400000).toISOString() }, ""), /no CVE/, "empty scope");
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
check("ticket from the check moved to verified-ready state", async () => {
  // Leave the check's ticket closed so it does not sit in anyone's queue.
  const t = core.ticketsSlice.get().find((x) => x.liveId === ctx.ticket?.liveId);
  if (t) await api.tickets.update(t.liveId, { status: "verified", comment: "Closed by the console live check" }).catch(() => {});
});

/* ---------------------------------------------------------------- run */
for (const [name, fn] of checks) {
  const t0 = Date.now();
  try { await fn(); passed++; console.log(`  ok   ${name} (${Date.now() - t0} ms)`); }
  catch (e) { failures.push([name, e]); console.log(`  FAIL ${name}\n       ${e.message}`); }
}
console.log(`\n${passed} passed, ${failures.length} failed · full load ${ctx.loadMs ?? "?"} ms · ${core.vulnsSlice.get().length} vulnerabilities, ${core.assetsSlice.get().length} assets, ${core.findingsSlice.get().length} findings, ${core.ticketsSlice.get().length} tickets`);
await server.close();
process.exit(failures.length ? 1 : 0);
