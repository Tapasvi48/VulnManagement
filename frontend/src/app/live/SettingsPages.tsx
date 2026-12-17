/**
 * Live mode settings screens: each one reads and writes the backend's own configuration
 * (risk scoring weights and thresholds, compensating controls, SLA policy, SOP rules,
 * node types / telecom criticality, the Jira status mapping, users). The demo keeps the
 * console's in-browser settings pages; these replace them when a backend is connected.
 */
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Badge, Field, Modal, PageHeader, Popover, Seg, Select, Toggle } from "../ui/kit";
import { Icon } from "../ui/icons";
import { PageLoading, Spinner, useToast, cx } from "../ui/kit";
import { liveDataSlice, loadControls, loadTelecom, loadUsers } from "./sync";
import {
  liveDeleteControl, liveDeleteSop, liveSaveControl, liveSavePolicy, liveSaveScoring, liveSaveSop,
  liveSaveStatusMap, liveSaveTelecom, reloadVulnData,
} from "./writes";
import * as api from "./api";
import { useLiveSession } from "./ui";
import { PrioritizationControls } from "./PrioritizeIndicator";
import { JobProgress } from "./JobsUI";
import { isActiveJob, trackJob, useActiveJob, useJob, useJobEnded } from "./jobs";
import type { CompensatingControlInput, RemediationPolicy, ScoringConfig, SopRuleCreate, AuthUser } from "../../api/client";

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const BUCKETS = ["critical", "high", "medium", "low"] as const;
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

function useRole() { return useLiveSession()?.user?.role; }
/** Every settings page sits under Settings, like the demo's settings frame. */
const SETTINGS_CRUMBS = [{ label: "Settings", to: "/configure/risk" }];
/** Saves with a busy flag; success and the server's error text go to a toast. */
function useSaver() {
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const run = async (key: string, fn: () => Promise<unknown>, ok?: string) => {
    setBusy(key);
    try { await fn(); if (ok) toast(ok, "checkCircle"); return true; } catch (e) { toast(msg(e), "alert"); return false; } finally { setBusy(null); }
  };
  return { busy, run };
}
function Panel({ title, sub, actions, children }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="lv-panel">
      <div className="lv-panel-head"><h3>{title}</h3><span className="spacer" />{actions}</div>
      {sub && <div className="muted small" style={{ marginTop: -6 }}>{sub}</div>}
      {children}
    </section>
  );
}
function Num({ label, help, value, onChange, min, max, step = 1, disabled }: { label: string; help?: string; value: number; onChange: (n: number) => void; min?: number; max?: number; step?: number; disabled?: boolean }) {
  return (
    <label>{label}
      <input className="input" type="number" value={Number.isFinite(value) ? value : ""} min={min} max={max} step={step} disabled={disabled}
        onChange={(e) => onChange(e.target.value === "" ? NaN : Number(e.target.value))} />
      {help && <span className="help">{help}</span>}
    </label>
  );
}
/** A page's own load state: a spinner line while loading, the server's error with a Retry. */
function Loading({ what, compact }: { what: string; compact?: boolean }) {
  return <PageLoading compact={compact} label={`Loading ${what} from the backend…`} />;
}
function LoadError({ what, error, retry }: { what: string; error: string; retry: () => void }) {
  return (
    <div className="lv-status error" role="alert">
      <Icon name="alert" size={16} className="lv-status-ico" />
      <span className="lv-status-msg"><b>Could not load {what}.</b> {error}</span>
      <button className="btn sm" onClick={retry}><Icon name="refresh" size={14} /> Retry</button>
    </div>
  );
}
const ReadOnlyNote = ({ role }: { role?: string }) => (role === "admin" ? null : <div className="lv-status"><Icon name="info" size={15} /><span className="lv-status-msg">Only an admin can change these settings; you can review them.</span></div>);

/* =================================================================== risk scoring */
export function LiveRiskPage() {
  const cfg = liveDataSlice.useSelect((d) => d.scoring);
  const counts = liveDataSlice.useSelect((d) => d.counts);
  const role = useRole();
  const admin = role === "admin";
  const { busy, run: save } = useSaver();
  const [draft, setDraft] = useState<ScoringConfig | null>(() => (cfg ? structuredClone(cfg) : null));
  useEffect(() => { if (cfg) setDraft(structuredClone(cfg)); }, [cfg]);
  if (!cfg || !draft) return <div className="page"><PageHeader title="Risk configuration" crumbs={SETTINGS_CRUMBS} /></div>;
  const enabled = new Set(draft.options.enabled_signals);
  const total = draft.signals.reduce((s, x) => s + (enabled.has(x.key) ? draft.weights[x.key] ?? 0 : 0), 0);
  const dirty = JSON.stringify(draft) !== JSON.stringify(cfg);
  const setW = (k: string, n: number) => setDraft({ ...draft, weights: { ...draft.weights, [k]: n } });
  const setO = <K extends keyof ScoringConfig["options"]>(k: K, v: ScoringConfig["options"][K]) => setDraft({ ...draft, options: { ...draft.options, [k]: v } });
  const toggle = (k: string) => setO("enabled_signals", enabled.has(k) ? draft.options.enabled_signals.filter((x) => x !== k) : [...draft.options.enabled_signals, k]);
  return (
    <div className="page">
      <PageHeader title="Risk configuration" crumbs={SETTINGS_CRUMBS} actions={admin && <>
        <button className="btn" disabled={!dirty || !!busy} onClick={() => setDraft(structuredClone(cfg))}>Discard</button>
        <button className="btn primary" disabled={!dirty || !!busy} onClick={() => void save("save", () => liveSaveScoring({ weights: draft.weights, thresholds: draft.thresholds, options: draft.options }), "Scoring saved. Run “Reprioritize all” to apply it to every vulnerability.")}>{busy === "save" ? <><Spinner size="sm" />Saving…</> : "Save"}</button>
      </>} />
      <ReadOnlyNote role={role} />
      <Panel title="Run prioritization" sub="Prioritization is manual: uploads, deduplication and field corrections queue vulnerabilities, and their scores change when you run it here (or from the Prioritize button in the top bar).">
        <PrioritizationControls />
      </Panel>
      <Panel title="Prioritization" sub="A unified vulnerability is prioritized when its risk score (0–100) is at or above the threshold, it is still open and no approved exception covers it.">
        <div className="lv-grid">
          <Num label="Prioritize at score ≥" help="0–100" value={draft.options.prioritize_threshold} min={0} max={100} onChange={(n) => setO("prioritize_threshold", n)} disabled={!admin} />
          {BUCKETS.slice(0, 3).map((b) => <Num key={b} label={`${cap(b)} bucket from`} help="Score at or above" value={draft.thresholds[b] ?? NaN} min={0} max={100} onChange={(n) => setDraft({ ...draft, thresholds: { ...draft.thresholds, [b]: n } })} disabled={!admin} />)}
          <Num label="Host count cap" help="Hosts at which the spread signal maxes out" value={draft.options.host_count_cap} min={1} onChange={(n) => setO("host_count_cap", n)} disabled={!admin} />
          <Num label="Max control reduction" help="Fraction compensating controls may take off (0–0.9)" value={draft.options.max_control_reduction} min={0} max={0.9} step={0.05} onChange={(n) => setO("max_control_reduction", n)} disabled={!admin} />
          <Num label="Critical node floor" help="Node criticality (1–10) that floors exploited vulns at Critical; 0 = off" value={draft.options.critical_node_floor} min={0} max={10} onChange={(n) => setO("critical_node_floor", n)} disabled={!admin} />
        </div>
        <div className="col" style={{ gap: 6, marginTop: 4 }}>
          <label className="row" style={{ gap: 8, alignItems: "center" }}>
            <input type="checkbox" className="checkbox" checked={draft.options.score_caps_enabled ?? true} disabled={!admin} onChange={(e) => setO("score_caps_enabled", e.target.checked)} />
            <b>Cap the score by threat rating</b>
            <span className="faint xs">Node criticality and blast radius amplify a threat; they cannot carry a low threat to High. Exploit floors and SOP rules still raise a bucket.</span>
          </label>
          <div className="lv-grid">
            <Num label="Informational: at most" help="Default 20 - never leaves Low" value={draft.options.score_cap_info ?? 20} min={0} max={100} onChange={(n) => setO("score_cap_info", n)} disabled={!admin || draft.options.score_caps_enabled === false} />
            <Num label="Low threat: at most" help="Default 45 - can reach Medium, never High" value={draft.options.score_cap_low ?? 45} min={0} max={100} onChange={(n) => setO("score_cap_low", n)} disabled={!admin || draft.options.score_caps_enabled === false} />
            <Num label="Medium threat: at most" help="Default 75 - can reach High, never Critical" value={draft.options.score_cap_medium ?? 75} min={0} max={100} onChange={(n) => setO("score_cap_medium", n)} disabled={!admin || draft.options.score_caps_enabled === false} />
          </div>
          {([["Informational", draft.options.score_cap_info ?? 20, "medium", "Medium"], ["Low", draft.options.score_cap_low ?? 45, "high", "High"],
            ["Medium", draft.options.score_cap_medium ?? 75, "critical", "Critical"]] as const).map(([l, v, bucket, name]) =>
            draft.options.score_caps_enabled !== false && v > 0 && v >= (draft.thresholds[bucket] ?? 100)
              ? <div key={l} className="small" style={{ color: "var(--high)" }}><Icon name="alert" size={12} /> With a cap of {v}, {l.toLowerCase()} threats can reach {name} (bucket starts at {draft.thresholds[bucket]}).</div> : null)}
        </div>
        {counts && <div className="faint small">Now: {counts.prioritized.toLocaleString()} prioritized of {counts.ranked.toLocaleString()} unique vulnerabilities · {counts.unscored} not scored yet</div>}
      </Panel>
      <Panel title="Signal weights" sub={<>Each signal contributes weight × its normalized value; the weights of the signals in use add up to <b className={cx(Math.abs(total - 100) > 0.5 && "tone-crit")}>{Math.round(total * 10) / 10}</b> (the backend normalizes to 100).</>}>
        <table className="lv-table">
          <thead><tr><th style={{ width: 40 }}>On</th><th>Signal</th><th style={{ width: 120 }}>Weight</th><th style={{ width: 90 }}>Default</th></tr></thead>
          <tbody>
            {draft.signals.map((s) => (
              <tr key={s.key}>
                <td><input type="checkbox" className="checkbox" checked={enabled.has(s.key)} disabled={!admin} onChange={() => toggle(s.key)} aria-label={`Use ${s.label}`} /></td>
                <td><b>{s.label}</b><div className="faint xs">{s.help}</div></td>
                <td><input className="input sm" type="number" min={0} max={100} value={draft.weights[s.key] ?? 0} disabled={!admin || !enabled.has(s.key)} onChange={(e) => setW(s.key, Number(e.target.value))} aria-label={`${s.label} weight`} /></td>
                <td className="faint">{draft.default_weights[s.key] ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {admin && <div><button className="btn sm" onClick={() => setDraft({ ...draft, weights: { ...draft.default_weights }, thresholds: { ...draft.default_thresholds } })}>Restore defaults</button></div>}
      </Panel>
      <LiveControlsPanel />
    </div>
  );
}

/* =================================================================== compensating controls */
const EMPTY_CONTROL: CompensatingControlInput = { name: "", description: "", reduction_pct: 20, scope: { node_types: [], lobs: [], cves: [], plugin_ids: [], name_contains: "" }, is_active: true, review_by: null };
const list = (s: string) => s.split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
export function LiveControlsPanel() {
  const controls = liveDataSlice.useSelect((d) => d.controls) ?? [];
  const role = useRole();
  const canEdit = role === "admin" || role === "analyst";
  const { busy, run } = useSaver();
  const [edit, setEdit] = useState<{ id?: string; c: CompensatingControlInput } | null>(null);
  const [opts, setOpts] = useState<{ node_types: string[]; lobs: string[] }>({ node_types: [], lobs: [] });
  useEffect(() => { if (edit && !opts.lobs.length) api.controls.options().then(setOpts, () => undefined); }, [edit, opts.lobs.length]);
  const c = edit?.c;
  const setC = (p: Partial<CompensatingControlInput>) => edit && setEdit({ ...edit, c: { ...edit.c, ...p } });
  const setScope = (p: Partial<CompensatingControlInput["scope"]>) => c && setC({ scope: { ...c.scope, ...p } });
  return (
    <Panel title="Compensating controls" sub="A control in force lowers the score of the vulnerabilities in its scope by its reduction (capped by Max control reduction)."
      actions={canEdit && !edit && <button className="btn sm" onClick={() => setEdit({ c: structuredClone(EMPTY_CONTROL) })}><Icon name="plus" size={14} /> Add control</button>}>
      {edit && c && (
        <div className="lv-panel" style={{ margin: 0, background: "var(--surface-2)" }}>
          <div className="lv-grid">
            <label>Name<input className="input" value={c.name} onChange={(e) => setC({ name: e.target.value })} placeholder="e.g. WAF virtual patch" /></label>
            <Num label="Reduction %" value={c.reduction_pct} min={0} max={90} onChange={(n) => setC({ reduction_pct: n })} />
            <label>Review by<input className="input" type="date" value={c.review_by?.slice(0, 10) ?? ""} onChange={(e) => setC({ review_by: e.target.value || null })} /></label>
            <label>Active<select className="select" value={c.is_active ? "1" : "0"} onChange={(e) => setC({ is_active: e.target.value === "1" })}><option value="1">In force</option><option value="0">Off</option></select></label>
            <label>Lines of business<select className="select" multiple value={c.scope.lobs} onChange={(e) => setScope({ lobs: [...e.target.selectedOptions].map((o) => o.value) })} style={{ minHeight: 70 }}>{opts.lobs.map((l) => <option key={l}>{l}</option>)}</select><span className="help">None picked: every LOB</span></label>
            <label>Node types<select className="select" multiple value={c.scope.node_types} onChange={(e) => setScope({ node_types: [...e.target.selectedOptions].map((o) => o.value) })} style={{ minHeight: 70 }}>{opts.node_types.map((l) => <option key={l}>{l}</option>)}</select></label>
            <label>CVEs<input className="input" value={c.scope.cves.join(", ")} onChange={(e) => setScope({ cves: list(e.target.value) })} placeholder="CVE-2024-3400, …" /></label>
            <label>Name contains<input className="input" value={c.scope.name_contains} onChange={(e) => setScope({ name_contains: e.target.value })} /></label>
          </div>
          <label className="small">Description<textarea className="textarea" style={{ minHeight: 60 }} value={c.description ?? ""} onChange={(e) => setC({ description: e.target.value })} /></label>
          <div className="row" style={{ gap: 8 }}>
            <button className="btn primary sm" disabled={!c.name.trim() || !!busy} onClick={() => void run("save", () => liveSaveControl(c, edit.id), `Control ${c.name} saved`).then((ok) => ok && setEdit(null))}>{busy === "save" ? <><Spinner size="sm" />Saving…</> : "Save control"}</button>
            <button className="btn sm" onClick={() => setEdit(null)}>Cancel</button>
          </div>
        </div>
      )}
      {controls.length === 0 ? <div className="faint small">No compensating controls recorded.</div> : (
        <table className="lv-table">
          <thead><tr><th>Control</th><th>Reduction</th><th>Scope</th><th>Covers</th><th>State</th><th /></tr></thead>
          <tbody>{controls.map((x) => (
            <tr key={x.id}>
              <td><b>{x.name}</b>{x.description && <div className="faint xs">{x.description}</div>}</td>
              <td>{x.reduction_pct}%</td>
              <td className="small">{[x.scope.lobs.join(", "), x.scope.node_types.join(", "), x.scope.cves.join(", "), x.scope.name_contains && `“${x.scope.name_contains}”`].filter(Boolean).join(" · ") || "Everything"}</td>
              <td>{x.covered_vulnerabilities}</td>
              <td>{x.expired ? <span className="badge tone-high">Review overdue</span> : x.is_active ? <span className="badge tone-low">In force</span> : <span className="badge tone-neutral">Off</span>}</td>
              <td style={{ whiteSpace: "nowrap" }}>{canEdit && <>
                <button className="icon-btn" title="Edit" aria-label={`Edit ${x.name}`} onClick={() => setEdit({ id: x.id, c: { name: x.name, description: x.description, reduction_pct: x.reduction_pct, scope: x.scope, is_active: x.is_active, review_by: x.review_by } })}><Icon name="pencil" size={14} /></button>
                <button className="icon-btn" title="Delete" aria-label={`Delete ${x.name}`} onClick={() => window.confirm(`Delete the control ${x.name}?`) && void run("del", () => liveDeleteControl(x.id), "Control deleted")}><Icon name="trash" size={14} /></button>
              </>}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
      <div><button className="btn sm ghost" onClick={() => void loadControls()}><Icon name="refresh" size={13} /> Reload</button></div>
    </Panel>
  );
}

/* =================================================================== SLA policy */
/** Why an SLA policy cannot be saved, or null when it can. */
function slaProblem(d: RemediationPolicy): string | null {
  for (const b of BUCKETS) { const n = d.sla_days[b]; if (!Number.isInteger(n) || n < 1) return `${cap(b)}: days must be a whole number of at least 1.`; }
  if (!Number.isFinite(d.critical_node_threshold) || d.critical_node_threshold < 1 || d.critical_node_threshold > 10) return "Critical node from: a node criticality from 1 to 10.";
  if (!Number.isFinite(d.critical_node_factor) || d.critical_node_factor <= 0 || d.critical_node_factor > 1) return "SLA factor on critical nodes: more than 0, at most 1.";
  if (!Number.isInteger(d.due_soon_days) || d.due_soon_days < 1) return "Due soon within: whole days, at least 1.";
  if (!Number.isInteger(d.followup_interval_days) || d.followup_interval_days < 1) return "Follow up every: whole days, at least 1.";
  return null;
}
export function LiveSlaPage() {
  const policy = liveDataSlice.useSelect((d) => d.policy);
  const role = useRole();
  const admin = role === "admin";
  const { busy, run } = useSaver();
  const [d, setD] = useState<RemediationPolicy | null>(() => (policy ? structuredClone(policy) : null));
  useEffect(() => { if (policy) setD(structuredClone(policy)); }, [policy]);
  // Loading / errors: the route banner above (resource "policy").
  if (!d || !policy) return <div className="page"><PageHeader title="SLA policy" crumbs={SETTINGS_CRUMBS} /></div>;
  const dirty = JSON.stringify(d) !== JSON.stringify(policy);
  const problem = slaProblem(d);
  // The backend's rule (remediation/deadlines.py): on a critical node, max(1, round(days × factor)).
  const onCritical = (days: number) => Math.max(1, Math.round(days * d.critical_node_factor));
  return (
    <div className="page">
      <PageHeader title="SLA policy" crumbs={SETTINGS_CRUMBS} actions={admin && <>
        {dirty && <button className="btn" disabled={!!busy} onClick={() => setD(structuredClone(policy))}>Discard changes</button>}
        <button className="btn primary" disabled={!dirty || !!problem || !!busy} title={problem ?? undefined} onClick={() => void run("save", () => liveSavePolicy(d), "SLA policy saved")}>{busy ? <><Spinner size="sm" />Saving…</> : "Save"}</button>
      </>} />
      <ReadOnlyNote role={role} />
      {dirty && problem && <div className="lv-status error" role="alert"><Icon name="alert" size={16} className="lv-status-ico" /><span className="lv-status-msg"><b>Not saved yet.</b> {problem}</span></div>}
      <Panel title="Days to remediate, by priority" sub="The clock starts when a vulnerability is first seen. The Deadlines page, overdue counts and follow-ups use these.">
        <div className="lv-grid">
          {BUCKETS.map((b) => <Num key={b} label={cap(b)} help="days" value={d.sla_days[b] ?? NaN} min={1} onChange={(n) => setD({ ...d, sla_days: { ...d.sla_days, [b]: n } })} disabled={!admin} />)}
        </div>
      </Panel>
      <Panel title="Critical nodes and follow-up" sub="A vulnerability on a node whose criticality is at or above the threshold gets a shorter deadline.">
        <div className="lv-grid">
          <Num label="Critical node from" help="Node criticality 1–10" value={d.critical_node_threshold} min={1} max={10} onChange={(n) => setD({ ...d, critical_node_threshold: n })} disabled={!admin} />
          <Num label="SLA factor on critical nodes" help="0.5 halves the days" value={d.critical_node_factor} min={0.1} max={1} step={0.05} onChange={(n) => setD({ ...d, critical_node_factor: n })} disabled={!admin} />
          <Num label="Due soon within" help="days" value={d.due_soon_days} min={1} onChange={(n) => setD({ ...d, due_soon_days: n })} disabled={!admin} />
          <Num label="Follow up every" help="days" value={d.followup_interval_days} min={1} onChange={(n) => setD({ ...d, followup_interval_days: n })} disabled={!admin} />
          <label>Auto-close when a rescan no longer finds it<select className="select" value={d.auto_close ? "1" : "0"} disabled={!admin} onChange={(e) => setD({ ...d, auto_close: e.target.value === "1" })}><option value="1">On</option><option value="0">Off</option></select></label>
          <label>Close across scan policies<select className="select" value={d.close_across_policies ? "1" : "0"} disabled={!admin} onChange={(e) => setD({ ...d, close_across_policies: e.target.value === "1" })}><option value="1">On</option><option value="0">Off</option></select></label>
        </div>
      </Panel>
      {!problem && (
        <Panel title="Resulting deadlines" sub="Days from first seen, as the backend will compute them with the values above.">
          <table className="lv-table">
            <thead><tr><th>Priority</th><th>Any node</th><th>Critical node (criticality ≥ {d.critical_node_threshold})</th></tr></thead>
            <tbody>{BUCKETS.map((b) => (
              <tr key={b}><td><b>{cap(b)}</b></td><td>{d.sla_days[b]} days</td><td>{onCritical(d.sla_days[b])} days</td></tr>
            ))}</tbody>
          </table>
        </Panel>
      )}
    </div>
  );
}

/* =================================================================== SOP rules */
const MATCH: Record<string, string> = { vulnerability_name_contains: "Name contains", cve: "CVE", plugin_id: "Plugin ID", cpe_product: "CPE product" };
const EMPTY_SOP: SopRuleCreate = { name: "", match_type: "vulnerability_name_contains", match_value: "", priority_bucket: "high", rationale: "", is_active: true, priority: 100 };
export function LiveSopPage() {
  const rules = liveDataSlice.useSelect((d) => d.sop) ?? [];
  const role = useRole();
  const canEdit = role === "admin" || role === "analyst";
  const { busy, run } = useSaver();
  const [edit, setEdit] = useState<{ id?: string; r: SopRuleCreate } | null>(null);
  const r = edit?.r;
  const setR = (p: Partial<SopRuleCreate>) => edit && setEdit({ ...edit, r: { ...edit.r, ...p } });
  return (
    <div className="page">
      <PageHeader title="SOP rules" crumbs={SETTINGS_CRUMBS} actions={canEdit && !edit && <button className="btn primary" onClick={() => setEdit({ r: { ...EMPTY_SOP } })}><Icon name="plus" size={14} /> Add rule</button>} />
      <Panel title="Severity overrides at ingestion" sub="A matching finding is re-rated to the rule's severity when a scan is imported (lower priority number wins). Existing findings change at the next import.">
        {edit && r && (
          <div className="lv-panel" style={{ margin: 0, background: "var(--surface-2)" }}>
            <div className="lv-grid">
              <label>Name<input className="input" value={r.name} onChange={(e) => setR({ name: e.target.value })} /></label>
              <label>Match<select className="select" value={r.match_type} onChange={(e) => setR({ match_type: e.target.value })}>{Object.entries(MATCH).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
              <label>Value<input className="input" value={r.match_value} onChange={(e) => setR({ match_value: e.target.value })} /></label>
              <label>Set severity to<select className="select" value={r.priority_bucket} onChange={(e) => setR({ priority_bucket: e.target.value })}>{BUCKETS.map((b) => <option key={b} value={b}>{cap(b)}</option>)}</select></label>
              <Num label="Priority" help="Lower runs first" value={r.priority} min={0} onChange={(n) => setR({ priority: n })} />
              <label>Active<select className="select" value={r.is_active ? "1" : "0"} onChange={(e) => setR({ is_active: e.target.value === "1" })}><option value="1">On</option><option value="0">Off</option></select></label>
            </div>
            <label className="small">Rationale<textarea className="textarea" style={{ minHeight: 60 }} value={r.rationale ?? ""} onChange={(e) => setR({ rationale: e.target.value })} /></label>
            <div className="row" style={{ gap: 8 }}>
              <button className="btn primary sm" disabled={!r.name.trim() || !r.match_value.trim() || !!busy} onClick={() => void run("save", () => liveSaveSop(r, edit.id), `Rule ${r.name} saved`).then((ok) => ok && setEdit(null))}>{busy === "save" ? <><Spinner size="sm" />Saving…</> : "Save rule"}</button>
              <button className="btn sm" onClick={() => setEdit(null)}>Cancel</button>
            </div>
          </div>
        )}
        {rules.length === 0 ? <div className="faint small">No SOP rules yet.{canEdit ? " Add one to rate matching findings the same way on every import." : ""}</div> : (
          <table className="lv-table">
            <thead><tr><th>Rule</th><th>Match</th><th>Severity</th><th>Priority</th><th>Re-rated</th><th>State</th><th /></tr></thead>
            <tbody>{[...rules].sort((a, b) => a.priority - b.priority).map((x) => (
              <tr key={x.id}>
                <td><b>{x.name}</b>{x.rationale && <div className="faint xs">{x.rationale}</div>}</td>
                <td className="small">{MATCH[x.match_type] ?? x.match_type}: <span className="mono">{x.match_value}</span></td>
                <td>{cap(x.priority_bucket)}</td>
                <td>{x.priority}</td>
                <td>{x.matched_finding_count}</td>
                <td>{x.is_active ? <span className="badge tone-low">On</span> : <span className="badge tone-neutral">Off</span>}</td>
                <td style={{ whiteSpace: "nowrap" }}>{canEdit && <>
                  <button className="icon-btn" title="Edit" aria-label={`Edit ${x.name}`} onClick={() => setEdit({ id: x.id, r: { name: x.name, match_type: x.match_type, match_value: x.match_value, priority_bucket: x.priority_bucket, rationale: x.rationale, is_active: x.is_active, priority: x.priority } })}><Icon name="pencil" size={14} /></button>
                  <button className="icon-btn" title="Delete" aria-label={`Delete ${x.name}`} onClick={() => window.confirm(`Delete the rule ${x.name}?`) && void run("del", () => liveDeleteSop(x.id), "Rule deleted")}><Icon name="trash" size={14} /></button>
                </>}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Panel>
    </div>
  );
}

/* =================================================================== node types / telecom criticality */
/* =================================================================== node types (telecom criticality) */
type InvRow = api.TelecomProfile["inventory"][number];
const FACTOR_ORDER = ["service_impact", "data_sensitivity", "exposure", "control_reach", "regulatory"];

/** Same formula as the backend (telecom_catalog.criticality_from_factors). */
function levelFrom(factors: Record<string, number>, weights: Record<string, number>, peakShare: number) {
  const total = FACTOR_ORDER.reduce((a, k) => a + (weights[k] ?? 0), 0);
  if (total <= 0) return 5;
  const sc = (k: string) => (Math.max(1, Math.min(5, factors[k] ?? 3)) - 1) / 4;
  const avg = FACTOR_ORDER.reduce((a, k) => a + (weights[k] ?? 0) * sc(k), 0) / total;
  const peak = Math.max(...FACTOR_ORDER.filter((k) => (weights[k] ?? 0) > 0).map(sc));
  return Math.max(1, Math.min(10, Math.round(1 + 9 * ((1 - peakShare) * avg + peakShare * peak))));
}
const bandOf = (l: number) => (l >= 9 ? { key: "crit", label: "Critical" } : l >= 7 ? { key: "high", label: "High" } : l >= 4 ? { key: "med", label: "Medium" } : { key: "low", label: "Low" });
function LevelPill({ level, big }: { level: number; big?: boolean }) {
  const b = bandOf(level);
  return <span className={cx("nt-pill", `nt-${b.key}`, big && "big")} title={`${b.label} (${level}/10)`}>{level}</span>;
}
/** Token similarity of two node type names (0..1): "MME-POOL-2" vs "MME POOL 3" is high. */
function nameSimilarity(a: string, b: string) {
  const tok = (x: string) => x.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim().split(" ").map((t) => t.replace(/\d+$/, "")).filter(Boolean);
  const ta = tok(a), tb = tok(b);
  if (!ta.length || !tb.length) return 0;
  const sa = new Set(ta), sb = new Set(tb);
  const inter = [...sa].filter((t) => sb.has(t)).length;
  return inter / Math.max(sa.size, sb.size);
}
function downloadBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
const rescoreToast = (toast: ReturnType<typeof useToast>, r: { hosts: number; vulnerabilities: number; background: boolean } | null | undefined) => {
  if (r) toast(r.background ? `Rescoring ${r.vulnerabilities.toLocaleString()} vulnerabilities on ${r.hosts.toLocaleString()} assets in the background` : `${r.vulnerabilities.toLocaleString()} vulnerabilities on ${r.hosts.toLocaleString()} assets rescored`, "checkCircle");
};

export function LiveNodeTypesPage() {
  const t = liveDataSlice.useSelect((d) => d.telecom);
  const role = useRole();
  const admin = role === "admin";
  const { busy, run } = useSaver();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [show, setShow] = useState<"all" | "none" | "rated" | "catalog">("all");
  const [picked, setPicked] = useState<string | null>(null);
  const [weights, setWeights] = useState<Record<string, number>>({});
  const [catQ, setCatQ] = useState("");
  const [catOpen, setCatOpen] = useState(false);
  const [howOpen, setHowOpen] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  useEffect(() => { if (t) setWeights(Object.fromEntries(t.factors.map((f) => [f.key, f.weight]))); }, [t]);
  const all = t?.inventory ?? [];
  const inv = useMemo(() => all.filter((r) => {
    if (q && !r.value.toLowerCase().includes(q.toLowerCase()) && !(r.entry_name ?? "").toLowerCase().includes(q.toLowerCase())) return false;
    if (show === "none") return r.match === "none" && !r.rated;
    if (show === "rated") return !!r.rated;
    if (show === "catalog") return !r.rated && r.match !== "none";
    return true;
  }), [all, q, show]);
  const current = all.find((r) => r.value === picked) ?? inv[0] ?? null;
  if (!t) return <div className="page"><PageHeader title="Node types" crumbs={SETTINGS_CRUMBS} /></div>;

  const bands = { crit: 0, high: 0, med: 0, low: 0 } as Record<string, number>;
  for (const r of all) bands[bandOf(r.effective_criticality).key] += 1;
  const unmapped = all.filter((r) => r.match === "none" && !r.rated).length;
  const rated = all.filter((r) => r.rated).length;
  const wDirty = t.factors.some((f) => weights[f.key] !== f.weight);
  const totalW = t.factors.reduce((a, f) => a + (weights[f.key] ?? f.weight), 0) || 1;

  const download = () => void run("dl", async () => {
    downloadBlob(await api.scoring.telecomWorkbook(), `node-criticality-${new Date().toISOString().slice(0, 10)}.xlsx`);
  }, "Workbook downloaded");
  const uploadFile = (file: File) => void run("ul", async () => {
    const r = await api.scoring.importTelecomWorkbook(file);
    await loadTelecom();
    rescoreToast(toast, r.rescore);
    void reloadVulnData();
    if (r.errors.length) toast(`${r.errors.length} row${r.errors.length === 1 ? "" : "s"} skipped: ${r.errors.slice(0, 2).join("; ")}`, "alert");
    toast(`Workbook applied: ${r.rated} rated, ${r.mapped} mapped, ${r.overrides} fixed levels, ${r.unchanged} unchanged`, "checkCircle");
  });

  return (
    <div className="page nt-page">
      <PageHeader title="Node types" crumbs={SETTINGS_CRUMBS} actions={<>
        <button className="btn" disabled={!!busy} onClick={download}>{busy === "dl" ? <><Spinner size="sm" />Preparing…</> : <><Icon name="download" size={14} />Download Excel</>}</button>
        {admin && <>
          <button className="btn" disabled={!!busy} onClick={() => fileRef.current?.click()}>{busy === "ul" ? <><Spinner size="sm" />Applying…</> : <><Icon name="upload" size={14} />Upload Excel</>}</button>
          <input ref={fileRef} type="file" accept=".xlsx" hidden onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) uploadFile(f); }} />
          <button className="btn ghost" disabled={!!busy} onClick={() => void run("toggle", () => liveSaveTelecom({ enabled: !t.enabled }), t.enabled ? "Telecom criticality off" : "Telecom criticality on")}>{t.enabled ? "Turn off" : "Turn on"}</button>
        </>}
      </>} />
      <ReadOnlyNote role={role} />
      {!t.enabled && <div className="nt-banner">Telecom criticality is off, so every node type scores the default {t.default_weight}/10. Turn it on to use the ratings below.</div>}

      <div className="nt-summary">
        <div className="nt-summary-text">
          <b>{all.length.toLocaleString()} node types</b>
          <span>{(all.length - unmapped - rated).toLocaleString()} matched by name</span>
          <span>{rated.toLocaleString()} set by you</span>
          {unmapped > 0 ? <button className={cx("nt-need", show === "none" && "on")} onClick={() => setShow(show === "none" ? "all" : "none")}><Icon name="alert" size={13} />{unmapped} need a look</button>
            : all.length > 0 ? <span className="nt-ok"><Icon name="checkCircle" size={13} />All matched</span> : null}
        </div>
        {all.length > 0 && <div className="nt-bandbar" aria-label="Node types by level">
          {(["crit", "high", "med", "low"] as const).map((k) => bands[k] > 0 && (
            <span key={k} className={`nt-${k}`} style={{ flexGrow: bands[k] }} title={`${{ crit: "Critical", high: "High", med: "Medium", low: "Low" }[k]}: ${bands[k]}`}>{bands[k]}</span>
          ))}
        </div>}
      </div>

      <div className="nt-layout">
        <aside className="nt-list">
          <div className="nt-list-head">
            <input className="input" placeholder={`Search ${all.length} node types`} value={q} onChange={(e) => setQ(e.target.value)} />
            <Seg size="sm" value={show} onChange={setShow} options={[{ value: "all", label: "All" }, { value: "none", label: "Need a look" }, { value: "rated", label: "Set by you" }]} />
          </div>
          <div className="nt-list-body">
            {[...inv].sort((a, b) => Number(a.match !== "none" || !!a.rated) - Number(b.match !== "none" || !!b.rated) || b.host_count - a.host_count).map((r) => (
              <button key={r.value} className={cx("nt-item", current?.value === r.value && "on")} onClick={() => setPicked(r.value)}>
                <LevelPill level={r.effective_criticality} />
                <span className="nt-item-main">
                  <span className="nt-item-name">{r.value}</span>
                  <span className={cx("nt-item-sub", r.match === "none" && !r.rated && r.rule_weight == null && "warn")}>{r.rule_weight != null ? `Fixed level ${r.rule_weight}` : r.rated ? "Set by you" : r.entry_name ? `→ ${r.entry_name}` : "No match: pick one"}</span>
                </span>
                <span className="nt-item-n" title="Assets">{r.host_count.toLocaleString()}</span>
              </button>
            ))}
            {inv.length === 0 && <div className="faint small" style={{ padding: 14 }}>{all.length ? "No node type matches." : "No node types yet. Upload an inventory with a Node type column."}</div>}
          </div>
        </aside>
        <section className="nt-editor">
          {current ? <NodeTypeEditor key={current.value + ":" + (current.rated ? "r" : "c") + current.effective_criticality} row={current} profile={t} admin={admin}
            onSaved={(next) => setPicked(next)} /> : <div className="faint small" style={{ padding: 20 }}>Pick a node type on the left.</div>}
        </section>
      </div>

      <Panel title="How the level is calculated" sub="Each node type is rated 1 to 5 on five questions. The level (1 to 10) blends the weighted average with the highest single rating, so a node that is extreme on one question still ranks high."
        actions={<button className="btn sm ghost" onClick={() => setHowOpen(!howOpen)}>{howOpen ? "Hide" : "Show weights and definitions"}</button>}>
        {howOpen && <>
          <table className="lv-table nt-guide">
            <thead><tr><th style={{ width: 190 }}>Question</th><th style={{ width: 90 }}>Weight</th>{[1, 2, 3, 4, 5].map((n) => <th key={n}>{n}</th>)}</tr></thead>
            <tbody>{t.factors.map((f) => (
              <tr key={f.key}>
                <td><b>{f.label}</b></td>
                <td><input className="input sm" type="number" min={0} step={1} value={weights[f.key] ?? f.weight} disabled={!admin} style={{ width: 64 }}
                  onChange={(e) => setWeights({ ...weights, [f.key]: Math.max(0, Number(e.target.value) || 0) })} />
                  <div className="faint xs">{Math.round((100 * (weights[f.key] ?? f.weight)) / totalW)}%</div></td>
                {(f.levels ?? []).map((l, i) => <td key={i} className="small">{l}</td>)}
              </tr>
            ))}</tbody>
          </table>
          <div className="row" style={{ gap: 10, marginTop: 10, alignItems: "center" }}>
            <span className="mono small faint">{t.formula}</span>
            <div className="spacer" />
            {admin && <button className="btn primary sm" disabled={!wDirty || !!busy} onClick={() => void run("w", async () => { const s = await liveSaveTelecom({ factor_weights: weights }); rescoreToast(toast, s.rescore); void reloadVulnData(); }, "Weights saved")}>Save weights</button>}
          </div>
          <div className="faint xs" style={{ marginTop: 8 }}>Based on how outages are sized for telecom incident reporting (subscribers affected) and the environmental questions used by CVSS, SSVC, Tenable asset criticality and Qualys asset criticality, rewritten for network elements.</div>
        </>}
      </Panel>

      <FieldLevelsPanel profile={t} admin={admin} />

      <Panel title="Telecom catalog" sub={`${t.entries.length} kinds of network element with default ratings. Inventory names are matched to these automatically; pick "Same as" on a node type to choose one by hand.`}
        actions={<button className="btn sm ghost" onClick={() => setCatOpen(!catOpen)}>{catOpen ? "Hide" : "Show catalog"}</button>}>
        {catOpen && <>
          <input className="input sm" placeholder="Search the catalog" value={catQ} onChange={(e) => setCatQ(e.target.value)} style={{ width: 260, marginBottom: 10 }} />
          {[...new Set(t.entries.map((e) => e.domain))].sort().map((dom) => {
            const items = t.entries.filter((e) => e.domain === dom && (!catQ || (e.name + " " + e.aliases.join(" ")).toLowerCase().includes(catQ.toLowerCase()))).sort((a, b) => b.criticality - a.criticality);
            if (!items.length) return null;
            return (
              <div key={dom} className="nt-cat">
                <div className="nt-cat-h">{dom}</div>
                {items.map((e) => (
                  <div key={e.id} className="nt-cat-row">
                    <LevelPill level={e.criticality} />
                    <div className="grow">
                      <b>{e.name}</b>
                      <div className="faint xs">{e.rationale}</div>
                    </div>
                    <div className="nt-bars" title={t.factors.map((f) => `${f.label}: ${e.factors[f.key]}`).join("\n")}>
                      {t.factors.map((f) => <span key={f.key} className="nt-bar"><i style={{ height: `${(e.factors[f.key] ?? 0) * 20}%` }} /></span>)}
                    </div>
                  </div>
                ))}
              </div>
            );
          })}
        </>}
      </Panel>
    </div>
  );
}

const FIELD_LEVELS: { n: number | null; label: string; band: string }[] = [
  { n: null, label: "Default", band: "none" }, { n: 3, label: "Low", band: "low" }, { n: 5, label: "Medium", band: "med" },
  { n: 8, label: "High", band: "high" }, { n: 10, label: "Critical", band: "crit" },
];

/** A level for every asset with a given OEM, MSP or line of business: one field at a time,
 *  each value picked from Default / Low / Medium / High / Critical. */
function FieldLevelsPanel({ profile, admin }: { profile: api.TelecomProfile; admin: boolean }) {
  const fields = (profile.rule_fields ?? []).filter((f) => f.values.length > 0);
  const [tab, setTab] = useState<string>(fields[0]?.field_key ?? "");
  const [q, setQ] = useState("");
  const [edits, setEdits] = useState<Record<string, Record<string, number | null>>>({});
  const { busy, run } = useSaver();
  const toast = useToast();
  useEffect(() => { setEdits({}); }, [profile]);
  const field = fields.find((f) => f.field_key === tab) ?? fields[0];
  const dirty = Object.values(edits).some((r) => Object.keys(r).length > 0);
  const changed = Object.values(edits).reduce((a, r) => a + Object.keys(r).length, 0);
  const save = () => void run("fr", async () => {
    const s = await liveSaveTelecom({ field_rules: edits });
    rescoreToast(toast, s.rescore);
    void reloadVulnData();
  }, "Levels saved");
  return (
    <Panel title="Criticality by OEM, MSP and line of business"
      sub="Set a level for every asset with a given value. If several apply, the highest wins. A level set on the asset itself always wins."
      actions={admin && dirty && <div className="row" style={{ gap: 8 }}>
        <button className="btn sm ghost" disabled={!!busy} onClick={() => setEdits({})}>Discard</button>
        <button className="btn primary sm" disabled={!!busy} onClick={save}>{busy === "fr" ? <><Spinner size="sm" />Saving…</> : `Save ${changed} change${changed === 1 ? "" : "s"}`}</button>
      </div>}>
      {!field ? <div className="faint small">No OEM, MSP or line of business values yet. They come from the inventory upload.</div> : <>
        <div className="row wrap" style={{ gap: 10, marginBottom: 10 }}>
          <Seg size="sm" value={field.field_key} onChange={(v) => { setTab(v); setQ(""); }} options={fields.map((f) => ({ value: f.field_key, label: `${f.label} (${f.values.length})` }))} />
          {field.values.length > 8 && <input className="input sm" placeholder={`Search ${field.label}`} value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 220 }} />}
        </div>
        <div className="fl-list">
          {[...field.values].filter((v) => !q || v.value.toLowerCase().includes(q.toLowerCase())).sort((a, b) => b.host_count - a.host_count).map((v) => {
            const mine = edits[field.field_key] ?? {};
            const cur = v.value in mine ? mine[v.value] : v.weight;
            const standard = FIELD_LEVELS.some((l) => l.n === cur);
            const set = (n: number | null) => {
              const next = { ...mine };
              if (n === v.weight) delete next[v.value]; else next[v.value] = n;
              setEdits({ ...edits, [field.field_key]: next });
            };
            return (
              <div key={v.value} className={cx("fl-row", v.value in mine && "edited")}>
                <div className="fl-name"><b title={v.value}>{v.value}</b><span>{v.host_count.toLocaleString()} asset{v.host_count === 1 ? "" : "s"}</span></div>
                <div className="fl-levels" role="radiogroup" aria-label={`Level for ${v.value}`}>
                  {FIELD_LEVELS.map((l) => (
                    <button key={l.label} type="button" role="radio" aria-checked={cur === l.n} disabled={!admin}
                      className={cx("fl-lv", `fl-${l.band}`, cur === l.n && "on")} onClick={() => set(l.n)}
                      title={l.n == null ? "No level from this value" : `Level ${l.n} of 10`}>{l.label}</button>
                  ))}
                  {!standard && cur != null && <span className="fl-custom" title="Set to a level outside the presets">Level {cur}</span>}
                </div>
              </div>
            );
          })}
        </div>
      </>}
    </Panel>
  );
}

/** Rates one inventory node type: "Same as" a catalog type or another node type, or its own
 * 1-5 answers on each question, with the level updating as you click. */
function NodeTypeEditor({ row, profile, admin, onSaved }: { row: InvRow; profile: api.TelecomProfile; admin: boolean; onSaved: (next: string | null) => void }) {
  const entries = profile.entries;
  const byId = useMemo(() => new Map(entries.map((e) => [e.id, e])), [entries]);
  const startEntry = !row.rated && row.entry_id ? byId.get(row.entry_id) : undefined;
  const [sameAs, setSameAs] = useState<string>(startEntry ? `e:${startEntry.id}` : "");
  const [f, setF] = useState<Record<string, number>>(() => Object.fromEntries(FACTOR_ORDER.map((k) => [k, row.factors?.[k] ?? startEntry?.factors[k] ?? 3])));
  const [fixed, setFixed] = useState<string>(row.rule_weight != null ? String(row.rule_weight) : "");
  const [alsoFor, setAlsoFor] = useState<string[]>([]);
  const [tune, setTune] = useState<boolean>(!!row.rated || row.match === "none" || row.rule_weight != null);
  const { busy, run } = useSaver();
  const toast = useToast();
  const weights = Object.fromEntries(profile.factors.map((x) => [x.key, x.weight]));
  const level = levelFrom(f, weights, profile.peak_share);
  const fixedN = fixed === "" ? null : Math.max(1, Math.min(10, Math.round(Number(fixed)) || 1));
  const effective = fixedN ?? level;
  const band = bandOf(effective);

  const pickedEntry = sameAs.startsWith("e:") ? byId.get(sameAs.slice(2)) : undefined;
  const pickSameAs = (v: string) => {
    setSameAs(v);
    if (v.startsWith("e:")) { const e = byId.get(v.slice(2)); if (e) setF({ ...e.factors }); }
    else if (v.startsWith("n:")) { const other = profile.inventory.find((r) => r.value === v.slice(2)); if (other?.factors) setF({ ...other.factors }); }
  };
  const setFactor = (k: string, n: number) => {
    if (!admin) return;
    const next = { ...f, [k]: n };
    setF(next);
    // Changing an answer makes it this node type's own rating.
    if (pickedEntry && FACTOR_ORDER.some((x) => next[x] !== pickedEntry.factors[x])) setSameAs("");
  };
  const matchesEntry = !!pickedEntry && FACTOR_ORDER.every((k) => f[k] === pickedEntry.factors[k]);

  // Node types whose names look like this one and that have no ratings of their own yet.
  const similar = useMemo(() => profile.inventory
    .filter((r) => r.value !== row.value && !r.rated && r.rule_weight == null)
    .map((r) => ({ r, s: nameSimilarity(row.value, r.value) }))
    .filter((x) => x.s >= 0.5).sort((a, b) => b.s - a.s).slice(0, 8).map((x) => x.r), [profile.inventory, row.value]);
  const ratedOthers = profile.inventory.filter((r) => r.rated && r.value !== row.value);
  const suggestions = row.suggestions ?? [];
  const hosts = row.host_count + similar.filter((r) => alsoFor.includes(r.value)).reduce((a, r) => a + r.host_count, 0);

  const save = () => void run("save", async () => {
    const targets = [row.value, ...alsoFor];
    const payload: api.TelecomProfileUpdate = {};
    if (matchesEntry && pickedEntry) {
      payload.mappings = Object.fromEntries(targets.map((v) => [v, pickedEntry.id]));
      payload.node_type_factors = Object.fromEntries(targets.filter((v) => v === row.value ? row.rated : false).map((v) => [v, null]));
    } else {
      payload.node_type_factors = Object.fromEntries(targets.map((v) => [v, f]));
    }
    // Sent every time: a rating save clears a fixed level unless the save sets one.
    payload.node_type_rules = { [row.value]: fixedN };
    const saved = await liveSaveTelecom(payload);
    rescoreToast(toast, saved.rescore);
    void reloadVulnData();
    // Move on to the next node type that still has no rating of its own.
    const next = saved.inventory.find((r) => !r.rated && r.match === "none" && !targets.includes(r.value))
      ?? saved.inventory.find((r) => !r.rated && !targets.includes(r.value));
    onSaved(next?.value ?? row.value);
  }, `${row.value}${alsoFor.length ? ` and ${alsoFor.length} similar` : ""} set to ${effective}/10`);
  const reset = () => void run("reset", async () => {
    const saved = await liveSaveTelecom({ node_type_factors: { [row.value]: null }, mappings: { [row.value]: null }, ...(row.rule_weight != null ? { node_type_rules: { [row.value]: null } } : {}) });
    rescoreToast(toast, saved.rescore);
    void reloadVulnData();
    onSaved(row.value);
  }, `${row.value} back to the catalog`);

  return (
    <div className="nt-ed">
      <div className="nt-ed-head">
        <div className="grow">
          <div className="nt-ed-title">{row.value}</div>
          <div className="faint small">{row.host_count.toLocaleString()} asset{row.host_count === 1 ? "" : "s"} · {row.rated ? "rated by you" : row.match === "manual" ? `mapped by hand to ${row.entry_name}` : row.match === "auto" ? `matched by name to ${row.entry_name}` : "no catalog match yet"}</div>
        </div>
        <div className={cx("nt-level", `nt-${band.key}`)}>
          <span className="nt-level-n">{effective}</span><span className="nt-level-of">/10</span>
          <span className="nt-level-l">{band.label}{fixedN != null ? " · fixed" : ""}</span>
        </div>
      </div>

      <div className="nt-sameas">
        <label className="small strong-ish">{row.match === "auto" && !row.rated ? "Matched by name to" : "Same as"}</label>
        <select className="select" value={sameAs} disabled={!admin} onChange={(e) => pickSameAs(e.target.value)}>
          <option value="">Rate it on its own (answers below)</option>
          {suggestions.length > 0 && <optgroup label="Suggested from the name">
            {suggestions.map((s) => <option key={"s" + s.id} value={`e:${s.id}`}>{s.name} ({s.criticality}/10)</option>)}
          </optgroup>}
          {ratedOthers.length > 0 && <optgroup label="Copy the ratings of another node type">
            {ratedOthers.map((r) => <option key={"n" + r.value} value={`n:${r.value}`}>{r.value} ({r.effective_criticality}/10)</option>)}
          </optgroup>}
          {[...new Set(entries.map((e) => e.domain))].sort().map((d) => (
            <optgroup key={d} label={d}>{entries.filter((e) => e.domain === d && !e.id.startsWith("custom_nt_")).map((e) => <option key={e.id} value={`e:${e.id}`}>{e.name} ({e.criticality}/10)</option>)}</optgroup>
          ))}
        </select>
        {pickedEntry && <div className="faint xs">{pickedEntry.rationale}</div>}
      </div>

      <button type="button" className="nt-tune" onClick={() => setTune(!tune)} aria-expanded={tune}>
        <Icon name={tune ? "chevronDown" : "chevronRight"} size={14} />
        {tune ? "Hide the five ratings" : "Adjust the five ratings"}
        <span className="nt-mini">{profile.factors.map((x) => <i key={x.key} className={`s${f[x.key] ?? 3}`} title={`${x.label}: ${f[x.key] ?? 3}/5`} />)}</span>
      </button>
      {tune && <>
      <div className="nt-qs">
        {profile.factors.map((x) => {
          const v = f[x.key] ?? 3;
          const levels = x.levels ?? [];
          return (
            <div key={x.key} className="nt-q">
              <div className="nt-q-h"><b>{x.label}</b><span className="faint xs">{Math.round((100 * x.weight) / (profile.factors.reduce((a, y) => a + y.weight, 0) || 1))}% weight</span></div>
              <div className="nt-scale" role="radiogroup" aria-label={x.label}>
                {[1, 2, 3, 4, 5].map((n) => (
                  <button key={n} type="button" role="radio" aria-checked={v === n} disabled={!admin} title={levels[n - 1]}
                    className={cx("nt-step", v === n && "on", `s${n}`)} onClick={() => setFactor(x.key, n)}>{n}</button>
                ))}
              </div>
              <div className="nt-q-def">{levels[v - 1] ?? x.help}</div>
            </div>
          );
        })}
      </div>

      <label className="row small" style={{ gap: 8, alignItems: "center" }}>Fixed level
        <input className="input sm" type="number" min={1} max={10} placeholder="—" value={fixed} disabled={!admin} style={{ width: 64 }} onChange={(e) => setFixed(e.target.value)} />
        <span className="faint xs">optional, wins over the ratings</span>
      </label>
      </>}

      <div className="nt-ed-foot">
        {similar.length > 0 && admin && (
          <div className="nt-similar">
            <span className="small">Same node under another name? Apply this to:</span>
            {similar.map((r) => (
              <button key={r.value} type="button" className={cx("chip", alsoFor.includes(r.value) && "on")}
                onClick={() => setAlsoFor(alsoFor.includes(r.value) ? alsoFor.filter((x) => x !== r.value) : [...alsoFor, r.value])}>
                {alsoFor.includes(r.value) ? "✓ " : "+ "}{r.value} <span className="faint xs">{r.host_count}</span>
              </button>
            ))}
          </div>
        )}
        {admin && <div className="row" style={{ gap: 8 }}>
          <button className="btn primary" disabled={!!busy} onClick={save}>{busy === "save" ? <><Spinner size="sm" />Saving…</> : `Save for ${hosts.toLocaleString()} asset${hosts === 1 ? "" : "s"}`}</button>
          {(row.rated || row.match === "manual" || row.rule_weight != null) && <button className="btn" disabled={!!busy} onClick={reset}>Back to the catalog</button>}
        </div>}
      </div>
    </div>
  );
}

/* =================================================================== Jira status mapping */
const TICKET_KEYS: Record<string, string> = { open: "To Do", in_progress: "In Progress", waiting_vendor: "Waiting on vendor", resolved: "In Review (resolved, awaiting rescan)", verified: "Done (verified)" };
export function LiveJiraPage() {
  const j = liveDataSlice.useSelect((d) => d.jira);
  const role = useRole();
  const admin = role === "admin";
  const { busy, run } = useSaver();
  const [rows, setRows] = useState<[string, string][]>(() => Object.entries(j?.status_map ?? {}));
  useEffect(() => { if (j) setRows(Object.entries(j.status_map)); }, [j]);
  if (!j) return <div className="page"><PageHeader title="Jira status mapping" crumbs={SETTINGS_CRUMBS} /></div>;
  const clean = Object.fromEntries(rows.filter(([k, v]) => k.trim() && v).map(([k, v]) => [k.trim().toLowerCase(), v]));
  const dirty = JSON.stringify(clean) !== JSON.stringify(j.status_map);
  return (
    <div className="page">
      <PageHeader title="Jira status mapping" crumbs={SETTINGS_CRUMBS} actions={admin && <button className="btn primary" disabled={!dirty || !!busy} onClick={() => void run("save", () => liveSaveStatusMap(clean), "Status mapping saved")}>{busy ? <><Spinner size="sm" />Saving…</> : "Save mapping"}</button>} />
      <ReadOnlyNote role={role} />
      <Panel title="Connection" sub="The backend talks to Jira; the API token is set on the backend and never sent to the browser.">
        <div className="lv-grid">
          <label>Server<span className="mono small">{j.server || "Not set"}</span></label>
          <label>Project<span className="mono small">{j.project_key || "—"} · {j.issue_type}</span></label>
          <label>API token<span>{j.token.configured ? `Configured${j.token.hint ? ` (…${j.token.hint})` : ""}` : "Not configured"}</span></label>
          <label>Linked issues<span>{j.linked_issues}</span></label>
          <label>Sync every<span>{Math.round(j.sync_interval_seconds / 60)} min</span></label>
        </div>
        {!j.token.configured && <div className="faint small">Until Jira is configured on the backend, raising a ticket in Jira answers with the backend's configuration error.</div>}
      </Panel>
      <Panel title="Status mapping" sub="Which ticket status a Jira status moves a linked ticket to when it syncs. Unmapped names fall back to the standard Jira workflow (To Do, In Progress, Done).">
        <table className="lv-table">
          <thead><tr><th>Jira status</th><th>Ticket status</th><th /></tr></thead>
          <tbody>
            {rows.map(([k, v], i) => (
              <tr key={i}>
                <td><input className="input sm" value={k} disabled={!admin} onChange={(e) => setRows(rows.map((r, n) => (n === i ? [e.target.value, r[1]] : r)))} placeholder="e.g. Awaiting vendor" aria-label="Jira status" /></td>
                <td><select className="select sm" value={v} disabled={!admin} onChange={(e) => setRows(rows.map((r, n) => (n === i ? [r[0], e.target.value] : r)))} aria-label="Ticket status">
                  <option value="">Select…</option>{Object.entries(TICKET_KEYS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></td>
                <td>{admin && <button className="icon-btn" aria-label="Remove" onClick={() => setRows(rows.filter((_, n) => n !== i))}><Icon name="x" size={14} /></button>}</td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan={3} className="faint small">No custom mapping: the standard Jira workflow names are used.</td></tr>}
          </tbody>
        </table>
        {admin && <div><button className="btn sm" onClick={() => setRows([...rows, ["", ""]])}><Icon name="plus" size={14} /> Add mapping</button></div>}
      </Panel>
    </div>
  );
}

/* =================================================================== users */
const ROLES: [AuthUser["role"], string][] = [["admin", "Admin"], ["analyst", "Analyst"], ["viewer", "Viewer"], ["oem", "OEM partner"], ["msp", "MSP partner"]];
export function LiveUsersPage() {
  const role = useRole();
  const me = useLiveSession()?.user;
  const lobs = liveDataSlice.useSelect((d) => d.apiLobs) ?? [];
  const { busy, run } = useSaver();
  const [users, setUsers] = useState<AuthUser[] | null>(null);
  const [error, setError] = useState("");
  const [add, setAdd] = useState<{ email: string; name: string; role: AuthUser["role"]; organization: string; lob: string; password: string } | null>(null);
  const reload = () => api.auth.users().then((u) => { setUsers(u); setError(""); void loadUsers(); }, (e) => setError(msg(e)));
  useEffect(() => { if (role === "admin") void reload(); }, [role]); // eslint-disable-line react-hooks/exhaustive-deps
  if (role !== "admin") {
    return <div className="page"><PageHeader title="Users & roles" crumbs={SETTINGS_CRUMBS} /><div className="lv-status"><Icon name="info" size={15} /><span className="lv-status-msg">Only an admin manages users. You are signed in as {me?.email} ({me?.role_label ?? me?.role}).</span></div></div>;
  }
  const patch = (u: AuthUser, p: Parameters<typeof api.auth.updateUser>[1], ok: string) => void run(u.id, () => api.auth.updateUser(u.id, p).then(reload), ok);
  return (
    <div className="page">
      <PageHeader title="Users & roles" crumbs={SETTINGS_CRUMBS} actions={!add && <button className="btn primary" onClick={() => setAdd({ email: "", name: "", role: "analyst", organization: "", lob: "", password: "" })}><Icon name="plus" size={14} /> Add user</button>} />
      {error && <LoadError what="users" error={error} retry={() => void reload()} />}
      {add && (
        <Panel title="New user" sub="With a temporary password the user must change it at first sign-in. Without one, the account signs in through Active Directory.">
          <div className="lv-grid">
            <label>Email<input className="input" type="email" value={add.email} onChange={(e) => setAdd({ ...add, email: e.target.value })} /></label>
            <label>Name<input className="input" value={add.name} onChange={(e) => setAdd({ ...add, name: e.target.value })} /></label>
            <label>Role<select className="select" value={add.role} onChange={(e) => setAdd({ ...add, role: e.target.value as AuthUser["role"] })}>{ROLES.map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
            {(add.role === "oem" || add.role === "msp") && <label>Organization<input className="input" value={add.organization} onChange={(e) => setAdd({ ...add, organization: e.target.value })} placeholder="Name tickets are assigned to" /></label>}
            {(add.role === "analyst" || add.role === "viewer") && <label>LOB scope<select className="select" value={add.lob} onChange={(e) => setAdd({ ...add, lob: e.target.value })}><option value="">All lines of business</option>{lobs.map((l) => <option key={l.id} value={l.name}>{l.name}</option>)}</select></label>}
            <label>Temporary password<input className="input" type="password" autoComplete="new-password" value={add.password} onChange={(e) => setAdd({ ...add, password: e.target.value })} /><span className="help">Optional · at least 10 characters</span></label>
          </div>
          <div className="row" style={{ gap: 8 }}>
            <button className="btn primary sm" disabled={!add.email.includes("@") || !!busy} onClick={() => void run("add", () => api.auth.createUser({ email: add.email, name: add.name || add.email, role: add.role, organization: add.organization || null, lob_scope: add.lob ? [add.lob] : null, password: add.password || undefined }).then(reload), `${add.email} added`).then((ok) => ok && setAdd(null))}>{busy === "add" ? <><Spinner size="sm" />Adding…</> : "Add user"}</button>
            <button className="btn sm" onClick={() => setAdd(null)}>Cancel</button>
          </div>
        </Panel>
      )}
      <Panel title="Accounts" sub="Admins manage everything; analysts work the queue; viewers read. OEM and MSP accounts see only the partner portal with the tickets assigned to their organization.">
        {!users ? (error ? <div className="faint small">No accounts to show.</div> : <Loading what="users" compact />) : (
          <table className="lv-table">
            <thead><tr><th>User</th><th>Role</th><th>Scope</th><th>Sign-in</th><th>Last sign-in</th><th>State</th></tr></thead>
            <tbody>{users.map((u) => (
              <tr key={u.id}>
                <td><b>{u.name}</b><div className="faint xs">{u.email}</div></td>
                <td><select className="select sm" value={u.role} disabled={u.id === me?.id || busy === u.id} onChange={(e) => patch(u, { role: e.target.value }, `${u.email} is now ${e.target.value}`)} aria-label={`Role of ${u.email}`}>{ROLES.map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></td>
                <td className="small">{u.external ? u.organization : u.lob_scope.length ? u.lob_scope.join(", ") : "All LOBs"}</td>
                <td className="small">{u.auth_source === "ldap" ? "Active Directory" : "Local"}{u.must_change_password ? " · must change password" : ""}</td>
                <td className="small">{u.last_login_at ? new Date(u.last_login_at).toLocaleString() : "Never"}</td>
                <td><button className={cx("btn sm", !u.is_active && "primary")} disabled={u.id === me?.id || busy === u.id} onClick={() => patch(u, { is_active: !u.is_active }, `${u.email} ${u.is_active ? "disabled" : "enabled"}`)}>{u.is_active ? "Disable" : "Enable"}</button></td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Panel>
    </div>
  );
}

/* =================================================================== Unified rules (dedup rules per LOB) */
/** The field picker's groups, in order (GET /api/settings/dedup-rules `fields[].source`). */
const DEDUP_SOURCES: { source: string; label: string }[] = [
  { source: "scan", label: "From the scan" },
  { source: "inventory", label: "Inventory template" },
  { source: "custom", label: "Your fields" },
  { source: "attribute", label: "Extra inventory columns" },
];
const dedupSourceLabel = (src: string) => DEDUP_SOURCES.find((g) => g.source === src)?.label ?? "Other";
/** Drop blank keys and empty terms (the backend refuses an empty term). */
const cleanRule = (r: api.DedupRule): api.DedupRule => ({ terms: r.terms.map((t) => t.filter(Boolean)).filter((t) => t.length > 0) });
const cleanPerLob = (m: Record<string, api.DedupRule>) => Object.fromEntries(Object.entries(m).map(([k, r]) => [k, cleanRule(r)]));
/** Unsaved edits: the drafts (cleaned, keys sorted) differ from what the backend returned. */
function rulesDirty(d: api.DedupRule, perLob: Record<string, api.DedupRule>, saved: api.DedupRules): boolean {
  const norm = (def: api.DedupRule, m: Record<string, api.DedupRule>) => JSON.stringify([cleanRule(def), Object.keys(m).sort().map((k) => [k, cleanRule(m[k])])]);
  return norm(d, perLob) !== norm(saved.default, saved.per_lob);
}
/** `vulnerability + domain AND (node type OR node type 2) AND (OEM vendor OR OEM application)` */
export function rulePreview(rule: api.DedupRule, labelOf: (k: string) => string): string {
  const terms = cleanRule(rule).terms;
  if (!terms.length) return "vulnerability only";
  return `vulnerability + ${terms.map((t) => (t.length > 1 ? `(${t.map(labelOf).join(" OR ")})` : labelOf(t[0]))).join(" AND ")}`;
}

/** A searchable list of fields grouped by where they come from; fields already in the rule are greyed out. */
function DedupFieldPicker({ fields, used, label, icon = "plus", onPick, primary }: { fields: api.DedupFieldOption[]; used: Set<string>; label: string; icon?: string; onPick: (key: string) => void; primary?: boolean }) {
  const [q, setQ] = useState("");
  const match = (f: api.DedupFieldOption) => !q || `${f.label} ${f.key}`.toLowerCase().includes(q.toLowerCase());
  const groups = [...DEDUP_SOURCES.map((g) => g.source), ...new Set(fields.map((f) => f.source).filter((s) => !DEDUP_SOURCES.some((g) => g.source === s)))];
  return (
    <Popover width={300} trigger={({ toggle }) => <button type="button" className={cx("btn xs", primary ? "" : "ghost", "dr-add")} onClick={toggle}><Icon name={icon} size={12} />{label}</button>}>
      {(close) => (
        <div className="dr-picker">
          <input className="input sm" autoFocus placeholder="Find a field…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Find a field" />
          {groups.map((src) => {
            const list = fields.filter((f) => f.source === src && match(f));
            if (!list.length) return null;
            return (
              <div key={src}>
                <div className="section-label">{dedupSourceLabel(src)}</div>
                {list.map((f) => (
                  <button key={f.key} type="button" className="menu-item" disabled={used.has(f.key)} title={used.has(f.key) ? "Already in this rule" : f.key}
                    onClick={() => { onPick(f.key); setQ(""); close(); }}>
                    <span className="grow ellipsis">{f.label}</span>{used.has(f.key) && <span className="faint xs">in use</span>}
                  </button>
                ))}
              </div>
            );
          })}
          {!fields.some(match) && <div className="muted small" style={{ padding: "6px 8px" }}>No field matches.</div>}
        </div>
      )}
    </Popover>
  );
}

/** The expression: AND-ed terms, each an ordered "or, if blank" list of fields (chips: move, remove, add a fallback). */
export function DedupRuleEditor({ rule, fields, onChange, readOnly }: { rule: api.DedupRule; fields: api.DedupFieldOption[]; onChange: (r: api.DedupRule) => void; readOnly?: boolean }) {
  const byKey = new Map(fields.map((f) => [f.key, f]));
  const used = new Set(rule.terms.flat());
  const setTerms = (terms: string[][]) => onChange({ terms: terms.filter((t) => t.length > 0) });
  const move = (ti: number, ki: number, d: -1 | 1) => setTerms(rule.terms.map((t, i) => {
    if (i !== ti) return t;
    const n = [...t]; [n[ki], n[ki + d]] = [n[ki + d], n[ki]]; return n;
  }));
  const remove = (ti: number, ki: number) => setTerms(rule.terms.map((t, i) => (i === ti ? t.filter((_, j) => j !== ki) : t)));
  const addFallback = (ti: number, k: string) => setTerms(rule.terms.map((t, i) => (i === ti ? [...t, k] : t)));
  const moveTerm = (ti: number, d: -1 | 1) => { const n = [...rule.terms]; [n[ti], n[ti + d]] = [n[ti + d], n[ti]]; setTerms(n); };
  return (
    <div className="dr-terms">
      <div className="dr-term fixed"><span className="dr-term-n">Always</span><span className="dr-chip fixed">Vulnerability<small>name / plugin</small></span></div>
      {rule.terms.map((term, ti) => (
        <div key={ti} className="dr-term-wrap">
          <div className="dr-and">AND</div>
          <div className="dr-term">
            <span className="dr-term-n">Term {ti + 1}</span>
            {term.map((k, ki) => {
              const f = byKey.get(k);
              return (
                <span key={k} className="dr-chip-wrap">
                  {ki > 0 && <span className="dr-or" title="Used only when every field before it is blank">or, if blank</span>}
                  <span className={cx("dr-chip", !f && "unknown")} title={f ? `${dedupSourceLabel(f.source)} · ${k}` : `${k} is not a known field any more: remove it`}>
                    <span className="ellipsis">{f?.label ?? k}</span>
                    <small>{f ? dedupSourceLabel(f.source) : "unknown"}</small>
                    {!readOnly && <span className="dr-chip-acts">
                      <button type="button" disabled={ki === 0} onClick={() => move(ti, ki, -1)} aria-label={`Try ${f?.label ?? k} earlier`} title="Try earlier"><Icon name="chevronLeft" size={12} /></button>
                      <button type="button" disabled={ki === term.length - 1} onClick={() => move(ti, ki, 1)} aria-label={`Try ${f?.label ?? k} later`} title="Try later"><Icon name="chevronRight" size={12} /></button>
                      <button type="button" onClick={() => remove(ti, ki)} aria-label={`Remove ${f?.label ?? k}`} title="Remove"><Icon name="x" size={12} /></button>
                    </span>}
                  </span>
                </span>
              );
            })}
            {!readOnly && <DedupFieldPicker fields={fields} used={used} label="or, if blank…" onPick={(k) => addFallback(ti, k)} />}
            <span className="spacer" />
            {!readOnly && <span className="dr-term-acts">
              <button type="button" className="icon-btn sm" disabled={ti === 0} onClick={() => moveTerm(ti, -1)} aria-label={`Move term ${ti + 1} up`}><Icon name="chevronUp" size={13} /></button>
              <button type="button" className="icon-btn sm" disabled={ti === rule.terms.length - 1} onClick={() => moveTerm(ti, 1)} aria-label={`Move term ${ti + 1} down`}><Icon name="chevronDown" size={13} /></button>
              <button type="button" className="icon-btn sm" onClick={() => setTerms(rule.terms.filter((_, i) => i !== ti))} aria-label={`Remove term ${ti + 1}`}><Icon name="trash" size={13} /></button>
            </span>}
          </div>
        </div>
      ))}
      {!readOnly && <div className="dr-term-wrap"><div className="dr-and muted">AND</div><DedupFieldPicker primary fields={fields} used={used} label="Add a term" onPick={(k) => setTerms([...rule.terms, [k]])} /></div>}
    </div>
  );
}

export function LiveUnifiedPage() {
  const role = useRole();
  const admin = role === "admin";
  const toast = useToast();
  const { busy, run } = useSaver();
  const apiLobs = liveDataSlice.useSelect((d) => d.apiLobs) as api.LiveLob[] | undefined;
  const [data, setData] = useState<api.DedupRules | null>(null);
  const [draftDefault, setDraftDefault] = useState<api.DedupRule>({ terms: [] });
  const [draftLob, setDraftLob] = useState<Record<string, api.DedupRule>>({});
  const [scope, setScope] = useState<string>("default");
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [rebuildAsk, setRebuildAsk] = useState<string[] | null | undefined>(undefined);
  const [jobId, setJobId] = useState<string | null>(null);
  const job = useJob(jobId);
  const otherJob = useActiveJob(/^regroup/);
  const fill = (d: api.DedupRules) => { setData(d); setDraftDefault(structuredClone(d.default)); setDraftLob(structuredClone(d.per_lob)); };
  useEffect(() => {
    let alive = true;
    api.dedupRules.get().then((d) => { if (alive) { fill(d); setError(null); } }).catch((e) => { if (alive) setError(msg(e)); });
    return () => { alive = false; };
  }, [attempt]);
  // A rebuild that ended changes which LOBs are stale.
  useJobEnded((j) => { if (/^regroup/.test(j.kind)) api.dedupRules.get().then((d) => setData((cur) => (cur ? { ...cur, stale_lobs: d.stale_lobs } : d))).catch(() => undefined); });

  const head = <PageHeader title="Unified rules" crumbs={SETTINGS_CRUMBS} actions={admin && data && <>
    <button className="btn" disabled={!!busy} onClick={() => { fill(data); }}>Discard</button>
    <button className="btn primary" disabled={!!busy || !rulesDirty(draftDefault, draftLob, data)}
      onClick={() => void run("save", async () => {
        const next = await api.dedupRules.save({ default: cleanRule(draftDefault), per_lob: cleanPerLob(draftLob) });
        fill(next);
        if (next.stale_lobs.length) toast(`${next.stale_lobs.length} line${next.stale_lobs.length === 1 ? "" : "s"} of business need a rebuild to use the new rule`, "info");
      }, "Deduplication rules saved")}>{busy === "save" ? <><Spinner size="sm" />Saving…</> : "Save rules"}</button>
  </>} />;
  if (error) return <div className="page">{head}<LoadError what="the deduplication rules" error={error} retry={() => { setError(null); setAttempt((n) => n + 1); }} /></div>;
  if (!data) return <div className="page">{head}<Loading what="the deduplication rules" /></div>;

  const fields = data.fields;
  const labelOf = (k: string) => fields.find((f) => f.key === k)?.label ?? k;
  const lobs = (apiLobs ?? []).filter((l) => l.is_active !== false);
  const lobName = (id: string) => lobs.find((l) => l.id === id)?.name ?? apiLobs?.find((l) => l.id === id)?.name ?? "A line of business";
  const dirty = rulesDirty(draftDefault, draftLob, data);
  const isLob = scope !== "default";
  const override = isLob ? draftLob[scope] : undefined;
  const rule = isLob ? override ?? draftDefault : draftDefault;
  const setRule = (r: api.DedupRule) => (isLob ? setDraftLob((m) => ({ ...m, [scope]: r })) : setDraftDefault(r));
  const stale = data.stale_lobs;
  const running = job && isActiveJob(job) ? job : otherJob;
  const shownJob = running ?? job;
  const startRebuild = (ids: string[] | null) => void run("rebuild", async () => {
    const r = await api.dedupRules.rebuild(ids);
    setJobId(r.job_id); trackJob(r.job_id); setRebuildAsk(undefined);
  }, "Regrouping started");
  const askLabel = (ids: string[] | null) => (ids === null ? (stale.length ? `the ${stale.length} line${stale.length === 1 ? "" : "s"} of business that need it` : "every line of business") : ids.length === 1 ? lobName(ids[0]) : `${ids.length} lines of business`);

  return (
    <div className="page">
      {head}
      <ReadOnlyNote role={role} />
      <Panel title="Deduplication rule" sub="Raw scanner findings with the same vulnerability and the same values of the rule's terms become one unified vulnerability. Each line of business uses the default rule unless it has its own."
        actions={<Select<string> size="sm" ariaLabel="Rule for" value={scope} onChange={setScope} options={[
          { value: "default", label: "Default rule (every line of business)" },
          ...lobs.map((l) => ({ value: l.id, label: `${l.name} · ${draftLob[l.id] ? "own rule" : "uses default"}${stale.includes(l.id) ? " · needs rebuild" : ""}` })),
        ]} />}>
        <div className="card flat pad col" style={{ gap: 6 }}>
          <div className="row" style={{ gap: 8 }}>
            <div className="section-label grow" style={{ margin: 0 }}>{isLob ? `${lobName(scope)}: ${override ? "its own rule" : "uses the default rule"}` : "Default rule"}</div>
            {isLob && stale.includes(scope) && <Badge tone="amber">Needs rebuild</Badge>}
          </div>
          <code className="dr-preview">{rulePreview(rule, labelOf)}</code>
          <div className="faint xs">“OR” means fallback: the first field with a value is used, the next only when it is blank. When every field of a term is blank, the term is skipped, so the vulnerability still deduplicates on the terms that have values (and always on the vulnerability itself).</div>
        </div>
        {isLob && !override ? (
          <div className="row wrap" style={{ gap: 10, alignItems: "center" }}>
            <span className="muted small">{lobName(scope)} uses the default rule. Give it its own when its inventory fills different fields.</span>
            {admin && <button className="btn sm" onClick={() => setDraftLob((m) => ({ ...m, [scope]: structuredClone(draftDefault) }))}><Icon name="plus" size={13} /> Give it its own rule</button>}
          </div>
        ) : (
          <>
            <DedupRuleEditor rule={rule} fields={fields} onChange={setRule} readOnly={!admin} />
            {isLob && admin && <div><button className="btn sm ghost" onClick={() => setDraftLob((m) => { const n = { ...m }; delete n[scope]; return n; })}>Use the default rule instead</button></div>}
          </>
        )}
        <div className="faint small">Saving changes the rule only; existing vulnerabilities are regrouped when you rebuild below, in the background. Rebuilding never changes scores: run prioritization afterwards.{dirty ? " You have unsaved changes." : ""}</div>
      </Panel>

      <Panel title="Rebuild" sub="Regroups the existing vulnerabilities of a line of business with its current rule."
        actions={admin && <button className="btn" disabled={!!busy || dirty || !!(running && isActiveJob(running))} title={dirty ? "Save the rules first" : undefined} onClick={() => setRebuildAsk(null)}>
          {busy === "rebuild" || (running && isActiveJob(running)) ? <Spinner size="sm" /> : <Icon name="refresh" size={14} />} {stale.length ? `Rebuild ${stale.length} stale` : "Rebuild all"}</button>}>
        {stale.length ? (
          <table className="lv-table">
            <thead><tr><th>Line of business</th><th>Rule</th><th style={{ width: 120 }} /></tr></thead>
            <tbody>{stale.map((id) => (
              <tr key={id}>
                <td><b>{lobName(id)}</b> <Badge tone="amber">Needs rebuild</Badge></td>
                <td className="small mono ellipsis" style={{ maxWidth: 480 }} title={rulePreview(data.per_lob[id] ?? data.default, labelOf)}>{rulePreview(data.per_lob[id] ?? data.default, labelOf)}</td>
                <td style={{ textAlign: "right" }}>{admin && <button className="btn sm" disabled={!!busy || dirty || !!(running && isActiveJob(running))} onClick={() => setRebuildAsk([id])}>Rebuild</button>}</td>
              </tr>
            ))}</tbody>
          </table>
        ) : <div className="muted small"><Icon name="checkCircle" size={13} /> Every line of business is grouped with its current rule.</div>}
        {shownJob && <JobProgress job={shownJob} canCancel={admin} />}
      </Panel>

      <Modal open={rebuildAsk !== undefined} onClose={() => setRebuildAsk(undefined)} title="Rebuild the vulnerability groups?"
        footer={<><span className="spacer" /><button className="btn" onClick={() => setRebuildAsk(undefined)}>Cancel</button><button className="btn primary" disabled={!!busy} onClick={() => startRebuild(rebuildAsk ?? null)}>{busy === "rebuild" ? <><Spinner size="sm" />Starting…</> : "Rebuild"}</button></>}>
        <p className="muted" style={{ margin: 0 }}>Regroups the vulnerabilities of {rebuildAsk !== undefined ? askLabel(rebuildAsk) : ""} with the saved rule, in the background (progress shows here and in the top bar). Scores are not recalculated: the regrouped vulnerabilities wait for the next prioritization run.</p>
      </Modal>
    </div>
  );
}

/* =================================================================== Template fields */
const FIELD_TYPES = ["text", "number", "date", "select", "multiselect"] as const;
const SOURCE_LABEL: Record<string, string> = { scan: "Nessus scan template", inventory: "Inventory template", workflow: "Workflow", legacy: "Legacy" };
const SOURCE_ORDER = ["scan", "inventory", "workflow", "legacy"];
const slugify = (s: string) => s.toLowerCase().trim().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40);

/** The two upload templates (inventory and scan) an uploaded file is mapped against: each field
 *  with the column names it is looked for under, edited here and tried before the built-in guesses.
 *  Inventory fields can also be renamed (built-ins reset to their default name), hidden (all but the
 *  fields that identify an asset) and, for your own fields, removed. */
function UploadTemplatesPanel({ canEdit, admin, onAddField, onRemoveField, version, defs, onChanged }: {
  canEdit: boolean; admin: boolean; onAddField: () => void; onRemoveField: (d: api.VulnFieldDefinition) => void; version: number;
  defs: api.VulnFieldDefinition[]; onChanged: () => void;
}) {
  const { busy, run } = useSaver();
  const [kind, setKind] = useState<"inventory" | "scan">("inventory");
  const [tpl, setTpl] = useState<api.UploadTemplates | null>(null);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<{ key: string; label: string } | null>(null);
  const fill = (t: api.UploadTemplates, k: "inventory" | "scan") => setDraft(Object.fromEntries(t[k].map((f) => [f.key, (f.aliases ?? []).join(", ")])));
  const [attempt, setAttempt] = useState(0);
  useEffect(() => { api.imports.templates().then((t) => { setTpl(t); fill(t, kind); setError(null); }).catch((e) => setError(msg(e))); }, [version, attempt]); // eslint-disable-line react-hooks/exhaustive-deps
  if (error) return <Panel title="Upload templates"><LoadError what="the upload templates" error={error} retry={() => { setError(null); setAttempt((n) => n + 1); }} /></Panel>;
  if (!tpl) return <Panel title="Upload templates"><Loading what="the upload templates" compact /></Panel>;
  const rows = tpl[kind];
  const inv = kind === "inventory";
  const split = (v: string) => v.split(",").map((x) => x.trim()).filter(Boolean);
  const dirty = rows.some((f) => (f.aliases ?? []).join(", ") !== split(draft[f.key] ?? "").join(", "));
  const defOf = (key: string) => defs.find((d) => d.field_key === key && d.source === "inventory") ?? defs.find((d) => d.field_key === key && !d.is_system);
  const custom = (f: api.UploadTemplateField) => f.removable ?? !f.builtin;
  const save = () => void run("tpl", async () => {
    const aliases = Object.fromEntries(rows.map((f) => [f.key, split(draft[f.key] ?? "")]).filter(([, v]) => (v as string[]).length));
    const t = await api.imports.saveTemplate(kind, aliases as Record<string, string[]>);
    setTpl(t); fill(t, kind);
  }, `${inv ? "Inventory" : "Scan"} template saved`);
  /** Built-ins are renamed through the template; your own fields through their definition. */
  const rename = (f: api.UploadTemplateField, label: string) => void run(`lbl-${f.key}`, async () => {
    if (custom(f)) {
      const d = defOf(f.key);
      if (!d) throw new Error(`${f.label} has no field definition to rename; reload the page.`);
      await api.templates.update(d.id, { label });
      onChanged();
    } else {
      const t = await api.imports.patchInventoryField(f.key, { label });
      setTpl(t);
    }
    setRenaming(null);
  }, `Renamed to “${label}”`);
  const setHidden = (f: api.UploadTemplateField, hidden: boolean) => void run(`hid-${f.key}`, async () => {
    const t = await api.imports.patchInventoryField(f.key, { hidden });
    setTpl(t);
  }, `${f.label} ${hidden ? "hidden" : "shown"}`);
  return (
    <Panel title="Upload templates" sub="Every uploaded file is mapped against one of these. Type the column names your files use for each field (comma separated): they are matched first, then the usual names. You can still change any column on the upload screen."
      actions={<>
        <Seg value={kind} onChange={(k) => { setKind(k); fill(tpl, k); setRenaming(null); }} options={[{ value: "inventory", label: `Inventory (${tpl.inventory.length})` }, { value: "scan", label: `Scan (${tpl.scan.length})` }]} />
        {admin && inv && <button className="btn" onClick={onAddField}><Icon name="plus" size={15} /> Add field</button>}
        {canEdit && <button className="btn primary" disabled={!dirty || !!busy} onClick={save}>{busy === "tpl" ? <><Spinner size="sm" />Saving…</> : "Save template"}</button>}
      </>}>
      <table className="lv-table">
        <thead><tr>
          <th style={{ width: "30%" }}>Field</th><th>Column names in your files</th><th style={{ width: 150 }}>Type</th>
          {inv && <th style={{ width: 90 }}>Shown</th>}{inv && <th style={{ width: 70 }} />}
        </tr></thead>
        <tbody>
          {rows.map((f) => {
            const renamed = inv && !!f.default_label && f.label !== f.default_label;
            const editing = renaming?.key === f.key;
            const d = inv && custom(f) ? defOf(f.key) : undefined;
            return (
              <tr key={f.key} className={cx(f.hidden && "tf-hidden")}>
                <td>
                  {editing ? (
                    <div className="row" style={{ gap: 6 }}>
                      <input className="input sm" autoFocus value={renaming.label} aria-label={`New name for ${f.label}`} style={{ flex: 1, minWidth: 0 }}
                        onChange={(e) => setRenaming({ key: f.key, label: e.target.value })}
                        onKeyDown={(e) => { if (e.key === "Enter" && renaming.label.trim()) rename(f, renaming.label.trim()); if (e.key === "Escape") setRenaming(null); }} />
                      <button className="btn sm primary" disabled={!renaming.label.trim() || renaming.label.trim() === f.label || !!busy} onClick={() => rename(f, renaming.label.trim())}>Save</button>
                      <button className="btn sm ghost" onClick={() => setRenaming(null)}>Cancel</button>
                    </div>
                  ) : (
                    <div className="tf-label">
                      <b>{f.label}</b>
                      {inv && admin && <button className="icon-btn sm" aria-label={`Rename ${f.label}`} title="Rename" onClick={() => setRenaming({ key: f.key, label: f.label })}><Icon name="pencil" size={13} /></button>}
                      {f.hidden && <Badge>Hidden</Badge>}
                    </div>
                  )}
                  {renamed && !editing && <div className="faint xs">Default name: {f.default_label}{admin && <> · <button className="link xs" disabled={!!busy} onClick={() => rename(f, f.default_label!)}>Reset</button></>}</div>}
                  {f.hint && !editing && <div className="faint xs">{f.hint}</div>}
                </td>
                <td>
                  <input className="input sm" style={{ width: "100%" }} disabled={!canEdit} aria-label={`Column names for ${f.label}`}
                    placeholder={f.builtin ? "Usual names are already recognised" : `e.g. ${f.label}`}
                    value={draft[f.key] ?? ""} onChange={(e) => setDraft((x) => ({ ...x, [f.key]: e.target.value }))} />
                </td>
                <td>{f.identifier ? <Badge tone="blue">Identifies the asset</Badge> : f.required ? <Badge tone="blue">Needed</Badge> : f.builtin ? <Badge>Built-in</Badge> : <Badge tone="violet">Your field</Badge>}</td>
                {inv && <td>{f.identifier ? <span className="faint xs" title="Fields that identify an asset are always used">Always</span>
                  : custom(f) ? <span className="faint xs" title="Remove your own field instead of hiding it">—</span>
                    : <Toggle label={`Show ${f.label}`} on={!f.hidden} disabled={!admin || busy === `hid-${f.key}`} onChange={(v) => setHidden(f, !v)} />}</td>}
                {inv && <td style={{ textAlign: "right" }}>{admin && custom(f) && (
                  <button className="icon-btn sm" aria-label={`Remove ${f.label}`} title={d ? "Remove this field" : "No field definition found for it"} disabled={!d} onClick={() => d && onRemoveField(d)}><Icon name="trash" size={14} /></button>
                )}</td>}
              </tr>
            );
          })}
        </tbody>
      </table>
      {inv && <div className="faint small" style={{ marginTop: 8 }}>Your own inventory fields are kept on each asset, shown in its details and can be used in deduplication rules and summaries. A hidden built-in field is left out of new uploads; values already on assets are kept. Renaming changes the name shown everywhere, not the stored values.</div>}
    </Panel>
  );
}

export function LiveTemplateFieldsPage() {
  const role = useRole();
  const admin = role === "admin";
  const { busy, run } = useSaver();
  const [fields, setFields] = useState<api.VulnFieldDefinition[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [edit, setEdit] = useState<api.VulnFieldDefinition | "new" | null>(null);
  const [del, setDel] = useState<api.VulnFieldDefinition | null>(null);
  const [tplVersion, setTplVersion] = useState(0);
  const load = () => api.templates.list().then((f) => { setFields(f); setError(null); setTplVersion((v) => v + 1); }).catch((e) => setError(msg(e)));
  useEffect(() => { void load(); }, []);
  if (error) return <div className="page"><PageHeader title="Template fields" crumbs={SETTINGS_CRUMBS} /><LoadError what="the template fields" error={error} retry={() => { setError(null); void load(); }} /></div>;
  if (fields === null) return <div className="page"><PageHeader title="Template fields" crumbs={SETTINGS_CRUMBS} /><Loading what="the template fields" /></div>;
  const groups = SOURCE_ORDER.map((src) => ({ src, rows: fields.filter((f) => f.source === src).sort((a, b) => a.sort_order - b.sort_order || a.label.localeCompare(b.label)) })).filter((g) => g.rows.length > 0);
  const toggleRequired = (f: api.VulnFieldDefinition, v: boolean) => void run(`req-${f.id}`, async () => { await api.templates.update(f.id, { is_required: v }); await load(); }, `${f.label} ${v ? "required" : "optional"}`);
  return (
    <div className="page">
      <PageHeader title="Template fields" crumbs={SETTINGS_CRUMBS} actions={admin && <button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={15} /> New field</button>} />
      <ReadOnlyNote role={role} />
      <UploadTemplatesPanel canEdit={role === "admin" || role === "analyst"} admin={admin} onAddField={() => setEdit("new")} onRemoveField={setDel} version={tplVersion} defs={fields} onChanged={() => void load()} />
      <Panel title="All fields" sub="Nessus scan columns are fixed by the scanner export (names cannot be renamed) - reorder or hide them. Inventory fields are remapped on every upload and can be extended.">
        {groups.map((g) => (
          <div key={g.src} style={{ marginBottom: 18 }}>
            <div className="section-label" style={{ display: "flex", gap: 8, alignItems: "center" }}>{SOURCE_LABEL[g.src] ?? g.src}<Badge>{g.rows.length}</Badge></div>
            <table className="lv-table">
              <thead><tr><th>Field</th><th>Type</th><th>Options</th><th style={{ width: 96 }}>Required</th><th style={{ width: 80 }} /></tr></thead>
              <tbody>
                {g.rows.map((f) => (
                  <tr key={f.id}>
                    <td><b>{f.label}</b>{f.is_system && <span style={{ marginLeft: 6 }}><Badge tone="violet">System</Badge></span>}<div className="mono faint xs">{f.field_key}</div></td>
                    <td>{f.field_type}</td>
                    <td className="small">{f.options.length ? f.options.join(", ") : <span className="faint">—</span>}</td>
                    <td><Toggle label={`Required: ${f.label}`} on={f.is_required} disabled={!admin || busy === `req-${f.id}`} onChange={(v) => toggleRequired(f, v)} /></td>
                    <td className="row" style={{ gap: 4, justifyContent: "flex-end" }}>
                      {admin && <button className="icon-btn sm" aria-label={`Edit ${f.label}`} onClick={() => setEdit(f)}><Icon name="pencil" size={14} /></button>}
                      {admin && <button className="icon-btn sm" aria-label={`Delete ${f.label}`} onClick={() => setDel(f)}><Icon name="trash" size={14} /></button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
      </Panel>
      {edit && <FieldEditor f={edit === "new" ? undefined : edit} existing={fields} onClose={() => setEdit(null)}
        onSave={async (payload, id) => {
          const ok = await run("field", async () => {
            if (id) await api.templates.update(id, payload);
            else await api.templates.create(payload as api.VulnFieldDefinitionCreate);
            await load();
          }, id ? "Field saved" : "Field added");
          if (ok) setEdit(null);
        }} />}
      <Modal open={!!del} onClose={() => setDel(null)} title={`Delete “${del?.label}”?`}
        footer={<><span className="spacer" /><button className="btn" onClick={() => setDel(null)}>Cancel</button><button className="btn primary" disabled={!!busy} onClick={() => { if (!del) return; void run("del", async () => { await api.templates.remove(del.id); await load(); setDel(null); }, "Field deleted"); }}>Delete field</button></>}>
        <p className="muted" style={{ margin: 0 }}>Values stored in this field on existing records are removed. Inventory imports that map a column to it will skip that column.</p>
      </Modal>
    </div>
  );
}

function FieldEditor({ f, existing, onClose, onSave }: {
  f?: api.VulnFieldDefinition; existing: api.VulnFieldDefinition[];
  onClose: () => void;
  onSave: (payload: api.VulnFieldDefinitionUpdate | api.VulnFieldDefinitionCreate, id?: string) => void;
}) {
  const [label, setLabel] = useState(f?.label ?? "");
  const [key, setKey] = useState(f?.field_key ?? "");
  const [type, setType] = useState<string>(f?.field_type ?? "text");
  const [options, setOptions] = useState<string[]>(f?.options ?? []);
  const [opt, setOpt] = useState("");
  const [required, setRequired] = useState(f?.is_required ?? false);
  const [touched, setTouched] = useState(!!f);
  const dupKey = !f && existing.some((x) => x.field_key === key);
  const keyValid = /^[a-z][a-z0-9_]*$/.test(key) && !dupKey;
  const labelLocked = !!f && f.source === "scan";
  const valid = label.trim() && keyValid && (type !== "select" || options.length > 0);
  const addOpt = () => { const o = opt.trim(); if (o && !options.includes(o)) setOptions([...options, o]); setOpt(""); };
  const submit = () => {
    if (f) onSave({ label: labelLocked ? undefined : label.trim(), options, is_required: required }, f.id);
    else onSave({ field_key: key, label: label.trim(), field_type: type, options, is_required: required }, undefined);
  };
  return (
    <Modal open onClose={onClose} title={f ? "Edit field" : "New inventory field"}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!valid} onClick={submit}>{f ? "Save" : "Add field"}</button></>}>
      <div className="grid g2">
        <Field label="Label"><input className="input" autoFocus value={label} disabled={labelLocked} onChange={(e) => { setLabel(e.target.value); if (!touched) setKey(slugify(e.target.value)); }} placeholder="e.g. MSP" /></Field>
        <Field label="Key" hint={dupKey ? "Another field already uses this key." : labelLocked ? "Scanner columns keep their fixed name." : "Lowercase, digits and _."}>
          <input className="input mono" value={key} disabled={!!f} onChange={(e) => { setTouched(true); setKey(slugify(e.target.value)); }} placeholder="msp" />
        </Field>
      </div>
      <Field label="Type"><Select<string> value={type} disabled={!!f} onChange={setType} options={FIELD_TYPES.map((t) => ({ value: t, label: t }))} /></Field>
      {type === "select" && (
        <Field label="Options" hint={options.length ? `${options.length} options` : "Add at least one option."}>
          <div className="row"><input className="input" value={opt} onChange={(e) => setOpt(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addOpt(); } }} placeholder="Type an option and press Enter" /><button className="btn" onClick={addOpt} disabled={!opt.trim()}>Add</button></div>
          {options.length > 0 && <div className="st-chips">{options.map((o) => <span key={o} className="st-chip">{o}<button type="button" aria-label={`Remove ${o}`} onClick={() => setOptions(options.filter((x) => x !== o))}><Icon name="x" size={12} /></button></span>)}</div>}
        </Field>
      )}
      <label className="row" style={{ gap: 8, fontWeight: 500 }}><Toggle label="Required" on={required} onChange={setRequired} /> Required</label>
    </Modal>
  );
}
