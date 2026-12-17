#!/usr/bin/env node
/**
 * Contract check, no backend needed: the console's client functions for background jobs, per-LOB
 * deduplication rules, manual prioritization, inventory field values, summaries, template field
 * edits and asset edits are called against a mock fetch that answers in the shapes of the core/ui
 * API contract (method, path, query and body are asserted); the jobs store is driven through a
 * job's life; and the new components are rendered server-side (react-dom/server) to catch render
 * errors. Effects do not run server-side, so pages render their loading state.
 *
 *   cd frontend && node src/app/live/__tests__/contract.check.mjs
 */
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import path from "node:path";
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../..");
const store = {}; const listeners = {};
globalThis.window = globalThis;
globalThis.localStorage = { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } };
globalThis.location = { hash: "", href: "http://localhost/", reload() {} };
globalThis.addEventListener = (t, f) => { (listeners[t] ??= []).push(f); };
globalThis.removeEventListener = (t, f) => { listeners[t] = (listeners[t] ?? []).filter((x) => x !== f); };
globalThis.dispatchEvent = (e) => { (listeners[e.type] ?? []).forEach((f) => f(e)); return true; };
globalThis.CustomEvent ??= class extends Event { constructor(t, o) { super(t); this.detail = o?.detail; } };
globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
globalThis.document = { body: {}, documentElement: { dataset: {}, setAttribute() {}, style: {} }, getElementById: () => null, querySelector: () => null, addEventListener() {}, removeEventListener() {} };

const calls = [];
const JOB = (over = {}) => ({ id: "j1", kind: "regroup", label: "Regrouping Core", status: "running", progress: { stage: "regrouping", done: 50, total: 200, percent: null, detail: null }, lob_id: "L1", created_at: "2026-12-17T10:00:00Z", started_at: "2026-12-17T10:00:01Z", finished_at: null, error: null, result: null, ...over });
let jobState = JOB();
const routes = [
  ["GET", /^\/api\/jobs\?/, () => ({ items: jobState.status === "running" ? [jobState] : [] })],
  ["GET", /^\/api\/jobs\/j1$/, () => jobState],
  ["GET", /^\/api\/jobs\/j2$/, () => JOB({ id: "j2", kind: "prioritize", status: "complete" })],
  ["POST", /^\/api\/jobs\/j1\/cancel$/, () => ({ ...jobState, status: "running" })],
  ["GET", /^\/api\/settings\/dedup-rules$/, () => ({ default: { terms: [["domain_name"], ["node_type", "node_type_2"]] }, per_lob: {}, fields: [{ key: "domain_name", label: "Domain", source: "inventory" }, { key: "node_type", label: "Node type", source: "scan" }, { key: "node_type_2", label: "Node type 2", source: "custom" }, { key: "attr:Site", label: "Site", source: "attribute" }], stale_lobs: ["L1"] })],
  ["PUT", /^\/api\/settings\/dedup-rules$/, (b) => ({ ...b, fields: [], stale_lobs: Object.keys(b.per_lob) })],
  ["POST", /^\/api\/settings\/dedup-rules\/rebuild$/, () => ({ job_id: "j1" })],
  ["GET", /^\/api\/prioritization\/status$/, () => ({ auto_prioritize: false, pending_keys: 1234, unscored_groups: 5, job: null })],
  ["PUT", /^\/api\/prioritization\/settings$/, (b) => ({ auto_prioritize: b.auto_prioritize, pending_keys: 1234, unscored_groups: 5, job: null })],
  ["POST", /^\/api\/prioritization\/run$/, () => ({ job_id: "j1" })],
  ["GET", /^\/api\/lobs\/L1\/field-values\?field=node_type$/, () => ({ field: "node_type", label: "Node type", values: [{ value: "MME", hosts: 3, open_vulnerabilities: 9 }, { value: null, hosts: 2, open_vulnerabilities: 1 }] })],
  ["POST", /^\/api\/lobs\/L1\/field-values\/rename$/, () => ({ hosts_changed: 2, job_id: "j1" })],
  ["GET", /^\/api\/vulnerabilities\/summary\?/, () => ({ group_by: "node_type", label: "Node type", total_rows: 1, rows: [{ value: "MME", vulnerabilities: 4, open_instances: 10, hosts: 3, by_severity: { critical: 1, high: 2, medium: 1, low: 0 }, by_priority: { critical: 0, high: 1, medium: 1, low: 0, unscored: 2 } }], fields: [] })],
  ["PATCH", /^\/api\/imports\/templates\/inventory\/fields\/oem$/, () => ({ inventory: [], scan: [] })],
  ["PATCH", /^\/api\/hosts\/H1$/, (b) => ({ id: "H1", ...b, regroup_job_id: "j1" })],
  ["GET", /^\/api\/vulnerabilities(\?|$)/, () => ({ total: 0, items: [] })],
  ["GET", /.*/, () => ({})],
];
globalThis.fetch = async (url, init = {}) => {
  const p = url.replace("http://mock", "");
  const method = init.method ?? "GET";
  const body = init.body ? JSON.parse(init.body) : undefined;
  calls.push({ method, path: p, body });
  const r = routes.find(([m, re]) => m === method && re.test(p));
  const data = r ? r[2](body) : { detail: "not found" };
  return { ok: !!r, status: r ? 200 : 404, statusText: "", text: async () => JSON.stringify(data) };
};

const req = createRequire(path.join(ROOT, "package.json"));
req("react-dom").createPortal = (c) => c;
const { createServer } = await import(path.join(ROOT, "node_modules/vite/dist/node/index.js"));
const server = await createServer({ root: ROOT, configFile: false, server: { middlewareMode: true, hmr: false }, appType: "custom", logLevel: "error", optimizeDeps: { noDiscovery: true, include: [] } });
const load = (p) => server.ssrLoadModule(p);
const platform = await load("/src/app/data/platform.ts");
platform.backendSlice.set({ baseUrl: "http://mock", timeoutSec: 5 });
const api = await load("/src/app/live/api.ts");
const jobs = await load("/src/app/live/jobs.ts");
let fails = 0, passed = 0;
const ok = (c, m) => { if (c) passed++; else { fails++; console.log("FAIL", m); } };
const last = () => calls[calls.length - 1];

await api.jobs.list({ active: true, kind: "regroup" });
ok(last().path === "/api/jobs?active=1&kind=regroup&limit=20", `jobs.list path ${last().path}`);
await api.jobs.cancel("j1"); ok(last().method === "POST" && last().path === "/api/jobs/j1/cancel", "cancel");
const rules = await api.dedupRules.get(); ok(rules.stale_lobs[0] === "L1", "rules get");
await api.dedupRules.save({ default: { terms: [["domain_name"]] }, per_lob: { L2: { terms: [["oem"]] } } });
ok(last().method === "PUT" && last().body.per_lob.L2.terms[0][0] === "oem", "rules save body");
await api.dedupRules.rebuild(null); ok(last().body.lob_ids === null, "rebuild null");
await api.dedupRules.rebuild(["L1"]); ok(last().body.lob_ids[0] === "L1", "rebuild ids");
await api.prioritization.setAuto(true); ok(last().body.auto_prioritize === true && last().path === "/api/prioritization/settings", "auto");
await api.prioritization.run("pending"); ok(last().body.scope === "pending" && last().body.lob_id === null, "run pending");
await api.prioritization.run("all", "L1"); ok(last().body.scope === "all" && last().body.lob_id === "L1", "run lob");
const fv = await api.fieldValues.list("L1", "node_type"); ok(fv.values.length === 2, "field values");
await api.fieldValues.rename("L1", { field: "node_type", from: null, to: "MME" }); ok(last().body.from === null && last().body.to === "MME", "rename body");
await api.vulns.summary({ group_by: "attr:Site", lob: "L1", status: "open", limit: 50, offset: 0 });
ok(last().path === "/api/vulnerabilities/summary?group_by=attr%3ASite&lob=L1&status=open&limit=50&offset=0", `summary ${last().path}`);
await api.imports.patchInventoryField("oem", { hidden: true }); ok(last().method === "PATCH" && last().body.hidden === true, "template patch");
const h = await api.hosts.update("H1", { node_type: null, custom_fields: { site: "X" } }); ok(h.regroup_job_id === "j1" && last().body.node_type === null, "host patch");

// jobs store: track, end, reload event
let ended = null; globalThis.addEventListener("vx:jobs-changed", (e) => { ended = e.detail; });
jobState = JOB();
await jobs.refreshJob("j1");
ok(jobs.jobPercent(jobState) === 25, "percent from done/total");
jobState = JOB({ status: "complete", finished_at: "x", result: { hosts: 2, groups: 3 } });
await jobs.refreshJob("j1");
ok(ended && ended.status === "complete", "end event");
ok(calls.some((c) => c.path.startsWith("/api/vulnerabilities?")), "reloaded vulns after complete");
ended = null; const before = calls.length;
await jobs.refreshJob("j2");
ok(ended === null && !calls.slice(before).some((c) => c.path.startsWith("/api/vulnerabilities?")), "an old job read for display reloads nothing");
const pr = await jobs.refreshPrioritization(); ok(pr.pending_keys === 1234, "prio status");

// renders
const React = req("react"); const { renderToString } = req("react-dom/server"); const h_ = React.createElement;
const { MemoryRouter } = req("react-router-dom");
const kit = await load("/src/app/ui/kit.tsx");
const ui = await load("/src/app/live/ui.tsx");
const S = await load("/src/app/live/SettingsPages.tsx");
const J = await load("/src/app/live/JobsUI.tsx");
const P = await load("/src/app/live/PrioritizeIndicator.tsx");
const Sm = await load("/src/app/live/Summary.tsx");
const IF = await load("/src/app/live/InventoryFields.tsx");
const LA = await load("/src/app/live/LiveAssets.tsx");
const session = { user: { role: "admin", name: "A", email: "a@x" } };
const wrap = (el) => h_(MemoryRouter, null, h_(kit.ToastProvider, null, h_(ui.LiveSessionCtx.Provider, { value: session }, el)));
function render(name, el, must = []) {
  const errs = []; const orig = console.error;
  console.error = (...a) => { const m = a.map(String).join(" "); if (!/useLayoutEffect/.test(m)) errs.push(m.slice(0, 300)); };
  try {
    const html = renderToString(wrap(el)).replace(/<!-- -->/g, "");
    ok(!errs.length, `${name}: ${errs.join(" | ")}`);
    for (const t of must) ok(html.includes(t), `${name}: missing "${t}"`);
    return html;
  } catch (e) { ok(false, `${name} threw: ${e.stack?.slice(0, 600)}`); } finally { console.error = orig; }
}
const fields = rules.fields;
render("rule editor", h_(S.DedupRuleEditor, { rule: { terms: [["domain_name"], ["node_type", "node_type_2"], ["gone"]] }, fields, onChange() {} }), ["Term 2", "or, if blank", "Node type 2", "unknown", "Add a term"]);
ok(S.rulePreview({ terms: [["domain_name"], ["node_type", "node_type_2"]] }, (k) => fields.find((f) => f.key === k)?.label ?? k) === "vulnerability + Domain AND (Node type OR Node type 2)", "preview");
ok(S.rulePreview({ terms: [] }, (k) => k) === "vulnerability only", "empty preview");
render("job progress", h_(J.JobProgress, { job: JOB() }), ["Regrouping Core", "50 of 200", "25%", "Cancel"]);
render("job failed", h_(J.JobProgress, { job: JOB({ status: "failed", error: "boom" }) }), ["boom", "Failed"]);
render("prio controls", h_(P.PrioritizationControls, {}), ["1,234", "Prioritize pending", "Reprioritize all", "Auto-prioritize off"]);
render("prio bar", h_(P.PendingPrioritizationBar, {}), ["1,234"]);
render("prio indicator", h_(P.PrioritizeIndicator, {}), ["1,234 to prioritize"]);
render("jobs indicator", h_(J.JobsIndicator, {}));
render("unified page", h_(S.LiveUnifiedPage, {}), ["the deduplication rules"]);
render("template page", h_(S.LiveTemplateFieldsPage, {}), ["the template fields"]);
render("risk page", h_(S.LiveRiskPage, {}));
render("summary", h_(Sm.SummaryBy, { lob: { id: "L1", name: "Core" }, defaultGroupBy: "node_type" }), ["Summary by"]);
render("field values", h_(IF.FieldValuesPanel, { lobId: "L1", lobName: "Core" }), ["Values of"]);
render("host modal", h_(IF.HostFieldsModal, { host: { id: "H1", node_type: "MME", oem: null, custom_fields: { node_name: "n1" } }, onClose() {}, onSaved() {} }), ["Inventory fields of n1", "Node type", "MSP"]);
render("inline edit", h_(IF.InlineFieldEdit, { value: "MME", label: "Node type", display: "MME", onSave: async () => {} }), ["Edit Node type"]);
render("live assets", h_(LA.LiveAssets, { lob: "Core" }));
console.log(`${passed} passed, ${fails} failed`);
await server.close();
process.exit(fails ? 1 : 0);
