/**
 * Configuration forms for the four focus integrations (Jira, ServiceNow, CrowdStrike, Microsoft Teams)
 * and the optional backend connection. Field names follow the FastAPI routes in backend/app/api/routes:
 * jira_settings.py, exceptions.py (ServiceNow), crowdstrike.py. Without a backend URL every action runs
 * as a clearly labelled simulation.
 */
import { Fragment, useEffect, useMemo, useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { Card, Field, Select, Seg, Toggle, Badge, Tag, Modal, Callout, Slider, useToast, cx } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { assetsSlice, casesSlice, ousSlice, ticketsSlice, useScoredVulns, useAssetMap, ago, fmtDate, personName, riskPct, type CasePriority } from "../../data/core";
import { uid } from "../../data/store";
import {
  backendSlice, backendFetch, backendTimeoutSec, DEFAULT_BACKEND_TIMEOUT_SEC, backendBase, checkBackend, setBackendToken, hasBackendToken, isBackendUrl, DEMO_NOTE,
  focusConfigSlice, patchFocus, setPendingSecret, peekPendingSecret, takePendingSecret, maskHint, jiraPayload, snowPayload, csPayload,
  BACKEND_ROUTES, summarizeSync, patchIntegration, CS_CLOUDS, JIRA_PRIORITIES, CASE_PRIORITIES, JIRA_SOURCE_FIELDS, JIRA_TARGET_FIELDS, JIRA_STATUS_FALLBACK, SNOW_VULN_STATUS,
  type FocusId, type FocusConfigs, type SecretStatus, type JiraConfig, type SnowConfig, type CsConfig, type CsCloud, type TeamsConfig, type TeamsEvents, type SyncJob, type SnowTable,
} from "../../data/platform";
import { completeStep } from "../../shell/onboarding";
import { RiskPill } from "./common";

/* ------------------------------------------------------------------ backend connection */
export function useBackend() { const b = backendSlice.use(); return { ...b, connected: !!b.baseUrl.trim() }; }

export function ModeBadge() {
  const b = useBackend();
  return b.connected
    ? <span className="pf-mode live" title={b.baseUrl}><Icon name="plug" size={12} /> Backend: <span className="ellipsis" style={{ maxWidth: 220 }}>{b.baseUrl.replace(/^https?:\/\//, "")}</span></span>
    : <span className="pf-mode demo"><Icon name="info" size={12} /> {DEMO_NOTE}</span>;
}

export function BackendModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const b = backendSlice.use();
  const toast = useToast();
  const [url, setUrl] = useState(b.baseUrl);
  const [timeout, setTimeoutSec] = useState(String(backendTimeoutSec()));
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<{ ok: boolean; detail: string } | null>(null);
  useEffect(() => { if (open) { setUrl(b.baseUrl); setTimeoutSec(String(backendTimeoutSec())); setRes(null); setToken(""); } }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const bad = url.trim() && !isBackendUrl(url);
  const apply = () => { backendSlice.set((x) => ({ ...x, baseUrl: url.trim().replace(/\/+$/, ""), forceDemo: url.trim() ? false : x.forceDemo, timeoutSec: Math.min(300, Math.max(2, Number(timeout) || DEFAULT_BACKEND_TIMEOUT_SEC)) })); if (token.trim()) setBackendToken(token); };
  /** Switching between demo and live data (or to another backend) starts the console over. */
  const restartIfModeChanged = (before: string) => { if (backendBase() !== before) setTimeout(() => { try { window.location.reload(); } catch { /* not in a browser */ } }, 600); };
  const check = async () => {
    apply(); setBusy(true); setRes(null);
    const r = await checkBackend();
    setBusy(false);
    setRes(r.demo ? { ok: false, detail: "Enter a backend URL first." } : { ok: r.ok, detail: r.ok ? `GET /api/health answered "${(r.data as { status?: string })?.status ?? "ok"}" in ${r.ms} ms.` : r.error ?? "Failed" });
  };
  return (
    <Modal open={open} onClose={onClose} title="Backend connection" footer={<>
      {backendBase() && <button className="btn" onClick={() => { const before = backendBase(); backendSlice.set((x) => ({ ...x, baseUrl: "", forceDemo: true, lastCheck: undefined })); setBackendToken(""); toast("Disconnected: back to demo mode", "info"); onClose(); restartIfModeChanged(before); }}>Use demo mode</button>}
      <div className="spacer" />
      <button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn primary" disabled={!!bad} onClick={() => { const before = backendBase(); apply(); toast(url.trim() ? "Backend URL saved: the console signs in to it and loads live data" : "Demo mode: no backend connected", "plug"); onClose(); restartIfModeChanged(before); }}>Save</button>
    </>}>
      <p className="muted small" style={{ margin: 0 }}>Point the console at a running TelecomSec API to run it on live data: you sign in, and vulnerabilities, prioritization, assets, tickets, exceptions and settings are read from and saved to the backend. Leave it empty to keep the in-browser demo.</p>
      <Field label="API base URL" hint={bad ? <span style={{ color: "var(--crit)" }}>Use an http:// or https:// URL, e.g. http://localhost:8000</span> : "The FastAPI server, e.g. http://localhost:8000. It must allow this page's origin (CORS_ORIGINS)."}>
        <input className="input mono" value={url} placeholder="http://localhost:8000" onChange={(e) => setUrl(e.target.value)} spellCheck={false} />
      </Field>
      <div className="grid g2">
        <Field label="Request timeout (seconds)"><input className="input" type="number" min={2} max={300} value={timeout} onChange={(e) => setTimeoutSec(e.target.value)} /></Field>
        <Field label="Session token (optional)" hint={hasBackendToken() ? "A token is set for this browser session." : "Not needed: the console signs in itself. Kept in this browser until sign-out."}>
          <input className="input mono" type="password" autoComplete="off" value={token} placeholder={hasBackendToken() ? "••••••••" : "Bearer token"} onChange={(e) => setToken(e.target.value)} />
        </Field>
      </div>
      <div className="row" style={{ gap: 10 }}>
        <button className="btn" disabled={busy || !url.trim() || !!bad} onClick={check}>{busy ? <span className="pf-spin" /> : <Icon name="zap" size={16} />} Check /api/health</button>
        {b.lastCheck && !res && <span className="small muted">Last check {ago(b.lastCheck.at)}: {b.lastCheck.ok ? "healthy" : "failed"}</span>}
      </div>
      {res && <Result ok={res.ok} title={res.ok ? "Backend reachable" : "Backend not reachable"} detail={res.detail} />}
    </Modal>
  );
}

export function BackendCard() {
  const b = useBackend();
  const [open, setOpen] = useState(false);
  return (
    <Card pad>
      <div className="row wrap" style={{ gap: 14 }}>
        <span className={cx("ico", b.connected ? "tone-low" : "tone-med")} style={{ width: 40, height: 40, borderRadius: 11, display: "grid", placeItems: "center", flex: "none" }}><Icon name={b.connected ? "plug" : "info"} size={20} /></span>
        <div className="grow" style={{ minWidth: 220 }}>
          <div className="row" style={{ gap: 8 }}><span className="strong">Backend connection</span><ModeBadge /></div>
          <div className="small muted" style={{ marginTop: 2 }}>
            {b.connected
              ? <>Test connection and Sync now on Jira, ServiceNow and CrowdStrike call <span className="mono">{b.baseUrl}</span>{b.lastCheck ? <> · last health check {ago(b.lastCheck.at)}: <b style={{ color: b.lastCheck.ok ? "var(--low)" : "var(--crit)" }}>{b.lastCheck.ok ? "healthy" : "failed"}</b></> : null}.</>
              : <>Every connection test and sync is simulated in your browser. Add the API base URL of a running backend to use the real integrations.</>}
          </div>
        </div>
        <button className="btn" onClick={() => setOpen(true)}><Icon name="settings" size={16} /> {b.connected ? "Change" : "Connect a backend"}</button>
      </div>
      <BackendModal open={open} onClose={() => setOpen(false)} />
    </Card>
  );
}

function Result({ ok, title, detail, demo }: { ok: boolean; title: ReactNode; detail?: ReactNode; demo?: boolean }) {
  return (
    <div className={cx("pf-result", ok ? "ok" : "fail")} role="status">
      <Icon name={ok ? "checkCircle" : "triangle"} size={18} style={{ color: ok ? "var(--low)" : "var(--crit)", flex: "none", marginTop: 1 }} />
      <div className="txt grow"><div className="strong">{title}{demo && <span className="pf-mode demo" style={{ marginLeft: 8, height: 20 }}>Simulated</span>}</div>{detail && <div className="muted" style={{ marginTop: 2 }}>{detail}</div>}</div>
    </div>
  );
}

/* ------------------------------------------------------------------ actions (test / sync) */
export interface ActionResult { ok: boolean; detail: string; demo: boolean; at: string }
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

function demoCheck(id: FocusId, c: FocusConfigs): { ok: boolean; detail: string } {
  const miss: string[] = [];
  if (id === "jira") {
    const j = c.jira;
    if (!/^https:\/\//i.test(j.server)) miss.push("Site URL must start with https://");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(j.email)) miss.push("Account email is not valid");
    if (!j.token.configured) miss.push("API token is not set");
    if (!/^[A-Z][A-Z0-9_]+$/.test(j.projectKey)) miss.push("Project key must be upper case, e.g. VMT");
    return miss.length ? { ok: false, detail: miss.join("; ") } : { ok: true, detail: `Simulated: GET ${j.server}/rest/api/3/myself as ${j.email} succeeded; project ${j.projectKey} accepts issue type ${j.issueType}.` };
  }
  if (id === "servicenow") {
    const s = c.servicenow;
    if (!/^https:\/\//i.test(s.instanceUrl)) miss.push("Instance URL must start with https://");
    if (!s.username.trim()) miss.push("Username is required");
    if (!s.password.configured) miss.push("Password is not set");
    if (s.authType === "oauth" && (!s.clientId.trim() || !s.clientSecret.configured)) miss.push("OAuth needs a client ID and secret");
    return miss.length ? { ok: false, detail: miss.join("; ") } : { ok: true, detail: `Simulated: GET ${s.instanceUrl}/api/now/table/${s.table}?sysparm_limit=1 returned 1 record; state, assignment_group and short_description are present.` };
  }
  if (id === "crowdstrike") {
    const k = c.crowdstrike;
    if (!k.clientId.configured || !k.clientSecret.configured) miss.push("API client ID and secret are required");
    if (!k.spotlight && !k.hosts) miss.push("Turn on Spotlight vulnerabilities or host coverage");
    return miss.length ? { ok: false, detail: miss.join("; ") } : { ok: true, detail: `Simulated: OAuth2 token from ${CS_CLOUDS[k.cloud]} issued; scopes ${[k.spotlight && "Vulnerabilities: Read", k.hosts && "Hosts: Read", k.intel && "Intel: Read"].filter(Boolean).join(", ")} verified.` };
  }
  const t = c.teams;
  if (!t.url.configured) miss.push(`${t.mode === "webhook" ? "Incoming webhook" : "Workflows"} URL is not set`);
  if (!t.channel.trim()) miss.push("Channel name is required");
  return miss.length ? { ok: false, detail: miss.join("; ") } : { ok: true, detail: `Simulated: the ${t.mode === "webhook" ? "incoming webhook" : "Workflows flow"} accepted a test card for ${t.channel}.` };
}

/** Test the saved configuration: the backend's POST …/test when connected, else a labelled simulation. */
export async function testConnection(id: FocusId): Promise<ActionResult> {
  const at = new Date().toISOString();
  const route = BACKEND_ROUTES[id].test;
  if (backendBase() && route) {
    const r = await backendFetch<{ ok: boolean; detail: string }>(route, { method: "POST" });
    if (!r.ok) return { ok: false, detail: r.error ?? "Request failed", demo: false, at };
    return { ok: !!r.data?.ok, detail: r.data?.detail ?? "No detail returned", demo: false, at };
  }
  await wait(900);
  const d = demoCheck(id, focusConfigSlice.get());
  const note = backendBase() && !route ? "The backend has no Microsoft Teams route yet, so this test is simulated. " : `${DEMO_NOTE}. `;
  return { ...d, detail: note + d.detail, demo: true, at };
}

/** Run a sync through the backend and record it as a job. Returns undefined when no backend route applies. */
export async function backendSync(id: FocusId, instanceId: string): Promise<{ job: SyncJob; error?: string } | undefined> {
  const route = BACKEND_ROUTES[id].sync;
  if (!backendBase() || !route) return undefined;
  const started = Date.now();
  const body = id === "crowdstrike" ? { full: focusConfigSlice.get().crowdstrike.fullSync } : undefined;
  const r = await backendFetch(route, { method: "POST", body });
  const durationSec = Math.max(1, Math.round((Date.now() - started) / 1000));
  if (!r.ok) {
    const job: SyncJob = { id: uid("job"), instanceId, startedAt: new Date(started).toISOString(), durationSec, created: 0, updated: 0, deleted: 0, status: "failed", message: r.error };
    patchIntegration(id, (x) => ({ ...x, jobs: [job, ...x.jobs] }));
    return { job, error: r.error };
  }
  const s = summarizeSync(id, r.data);
  const job: SyncJob = { id: uid("job"), instanceId, startedAt: new Date(started).toISOString(), durationSec, created: s.created, updated: s.updated, deleted: s.deleted, status: s.status === "running" ? "success" : s.status, message: `Backend: ${s.message}` };
  patchIntegration(id, (x) => ({ ...x, jobs: [job, ...x.jobs], lastSync: new Date().toISOString() }));
  return { job, error: s.status === "failed" ? s.message : undefined };
}

/* ------------------------------------------------------------------ building blocks */
function Section({ title, sub, children, actions }: { title: ReactNode; sub?: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return <Card title={title} sub={sub} actions={actions}><div className="col" style={{ gap: 16 }}>{children}</div></Card>;
}
function ToggleRow({ label, hint, on, onChange }: { label: ReactNode; hint?: ReactNode; on: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="row" style={{ gap: 16, alignItems: "flex-start" }}>
      <div className="grow" style={{ minWidth: 0 }}><div className="strong small">{label}</div>{hint && <div className="xs muted" style={{ marginTop: 2 }}>{hint}</div>}</div>
      <Toggle on={on} label={typeof label === "string" ? label : undefined} onChange={onChange} />
    </div>
  );
}

/** Write-only secret: shows {configured, hint}; a typed value stays in memory until saved. */
function SecretField({ label, hint, status, pendingKey, onChange, placeholder }: { label: string; hint?: ReactNode; status: SecretStatus; pendingKey: string; onChange: (s: SecretStatus) => void; placeholder?: string }) {
  const [editing, setEditing] = useState(!status.configured);
  const [value, setValue] = useState(peekPendingSecret(pendingKey) ?? "");
  const [reveal, setReveal] = useState(false);
  useEffect(() => { if (!peekPendingSecret(pendingKey)) { setValue(""); setEditing(!status.configured); } }, [status.configured, status.hint, pendingKey]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <Field label={label} hint={hint}>
      {editing ? (
        <div className="row" style={{ gap: 6 }}>
          <input className="input mono" type={reveal ? "text" : "password"} autoComplete="new-password" spellCheck={false} placeholder={placeholder ?? "Paste the value"} value={value}
            onChange={(e) => { const v = e.target.value; setValue(v); setPendingSecret(pendingKey, v.trim()); onChange(v.trim() ? { configured: true, hint: maskHint(v.trim()), source: "pending" } : { configured: false }); }} />
          <button type="button" className="icon-btn" aria-label={reveal ? "Hide value" : "Show value"} title={reveal ? "Hide" : "Show"} onClick={() => setReveal(!reveal)}><Icon name={reveal ? "eye" : "lock"} size={16} /></button>
          {status.configured && status.source !== "pending" && <button type="button" className="btn sm" onClick={() => { setEditing(false); setValue(""); setPendingSecret(pendingKey, ""); }}>Cancel</button>}
        </div>
      ) : (
        <div className="pf-secret">
          <Icon name="lock" size={14} style={{ color: "var(--ink-3)", flex: "none" }} />
          <span className="grow small ellipsis">Stored <span className="mono">{status.hint ?? "••••••••"}</span>{status.source && status.source !== "pending" && <span className="faint"> · {status.source === "demo" ? "demo value" : status.source === "db" ? "saved on the backend" : status.source === "env" ? "from the backend environment" : status.source}</span>}</span>
          <button type="button" className="btn sm" onClick={() => setEditing(true)}>Replace</button>
          <button type="button" className="btn sm ghost" onClick={() => { setPendingSecret(pendingKey, ""); onChange({ configured: false }); setEditing(true); }}>Clear</button>
        </div>
      )}
    </Field>
  );
}

/** Shared draft/save/test/pull plumbing for each form. */
function useDraft<K extends FocusId>(id: K) {
  const all = focusConfigSlice.use();
  const saved = all[id];
  const [d, setD] = useState<FocusConfigs[K]>(saved);
  const [busy, setBusy] = useState<"" | "save" | "test" | "pull">("");
  const [result, setResult] = useState<{ ok: boolean; title: string; detail: string; demo: boolean } | null>(null);
  useEffect(() => setD(saved), [saved]);
  const dirty = JSON.stringify(d) !== JSON.stringify(saved);
  return { d, setD, saved, dirty, busy, setBusy, result, setResult };
}

function FormFooter({ id, dirty, busy, onSave, onDiscard, onTest, onPull, extra }: { id: FocusId; dirty: boolean; busy: string; onSave: () => void; onDiscard: () => void; onTest: () => void; onPull?: () => void; extra?: ReactNode }) {
  const b = useBackend();
  const hasRoute = !!BACKEND_ROUTES[id].settings;
  return (
    <div className="row wrap" style={{ gap: 8 }}>
      <button className="btn" disabled={!!busy} onClick={onTest} title={dirty ? "Tests the saved configuration; save first to include your changes" : undefined}>{busy === "test" ? <span className="pf-spin" /> : <Icon name="zap" size={16} />} Test connection</button>
      {b.connected && hasRoute && onPull && <button className="btn ghost" disabled={!!busy} onClick={onPull}>{busy === "pull" ? <span className="pf-spin" /> : <Icon name="download" size={16} />} Load from backend</button>}
      {extra}
      <div className="spacer" />
      {dirty && <span className="xs muted">Unsaved changes</span>}
      <button className="btn" disabled={!dirty || !!busy} onClick={onDiscard}>Discard</button>
      <button className="btn primary" disabled={!dirty || !!busy} onClick={onSave}>{busy === "save" ? <span className="pf-spin" style={{ borderTopColor: "var(--primary-ink)" }} /> : <Icon name="check" size={16} />} {b.connected && hasRoute ? "Save to backend" : "Save"}</button>
    </div>
  );
}

/** Save locally; when a backend is connected also PUT the backend settings route. */
async function saveFocus<K extends FocusId>(id: K, d: FocusConfigs[K]): Promise<{ ok: boolean; detail: string; demo: boolean; next: FocusConfigs[K] }> {
  const route = BACKEND_ROUTES[id].settings;
  const keys: Record<FocusId, [string, string][]> = {
    jira: [["jira.token", "token"]], servicenow: [["servicenow.password", "password"], ["servicenow.clientSecret", "clientSecret"]],
    crowdstrike: [["crowdstrike.clientId", "clientId"], ["crowdstrike.clientSecret", "clientSecret"]], teams: [["teams.url", "url"]],
  };
  const fixSources = (x: FocusConfigs[K], src: string): FocusConfigs[K] => {
    const o = { ...(x as unknown as Record<string, unknown>) };
    keys[id].forEach(([, f]) => { const st = o[f] as SecretStatus; if (st?.source === "pending") o[f] = { ...st, source: src }; });
    return o as unknown as FocusConfigs[K];
  };
  if (backendBase() && route) {
    let body: unknown;
    if (id === "jira") body = { ...jiraPayload(d as JiraConfig), ...(!(d as JiraConfig).token.configured ? { clear_api_token: true } : {}) };
    else if (id === "servicenow") body = { ...snowPayload(d as SnowConfig), ...(!(d as SnowConfig).password.configured ? { clear_password: true } : {}) };
    else body = { ...csPayload(d as CsConfig), ...(!(d as CsConfig).clientId.configured && !(d as CsConfig).clientSecret.configured ? { clear_credentials: true } : {}) };
    keys[id].forEach(([k]) => takePendingSecret(k));
    const r = await backendFetch<Record<string, unknown>>(route, { method: "PUT", body });
    let next = fixSources(d, "db");
    if (r.ok && r.data) next = mergeFromBackend(id, next, r.data);
    patchFocus(id, () => next);
    return r.ok ? { ok: true, detail: `Saved to ${backendBase()}${route}.`, demo: false, next } : { ok: false, detail: `Saved in the console only. The backend rejected it: ${r.error}`, demo: false, next };
  }
  keys[id].forEach(([k]) => takePendingSecret(k)); // demo: never keep a typed secret
  const next = fixSources(d, "demo");
  patchFocus(id, () => next);
  return { ok: true, detail: backendBase() ? "The backend has no route for this integration yet; saved in the console." : `${DEMO_NOTE}. Saved in this browser; secrets are kept only as a masked hint.`, demo: true, next };
}

type KeyStatus = { configured?: boolean; hint?: string | null; source?: string };
const ks = (x: unknown): SecretStatus | undefined => { const k = x as KeyStatus | undefined; return k && typeof k === "object" && "configured" in k ? { configured: !!k.configured, hint: k.hint ?? undefined, source: k.source === "none" ? undefined : k.source } : undefined; };
function mergeFromBackend<K extends FocusId>(id: K, cur: FocusConfigs[K], data: Record<string, unknown>): FocusConfigs[K] {
  const str = (k: string) => (typeof data[k] === "string" ? (data[k] as string) : undefined);
  if (id === "jira") {
    const c = cur as JiraConfig;
    return { ...c, server: str("server") ?? c.server, email: str("email") ?? c.email, projectKey: str("project_key") ?? c.projectKey, issueType: str("issue_type") ?? c.issueType,
      syncIntervalSec: typeof data.sync_interval_seconds === "number" ? (data.sync_interval_seconds as number) : c.syncIntervalSec, channel: data.channel === "email" ? "email" : data.channel === "jira" ? "jira" : c.channel, token: ks(data.token) ?? c.token } as FocusConfigs[K];
  }
  if (id === "servicenow") {
    const c = cur as SnowConfig;
    const table = str("table");
    return { ...c, instanceUrl: str("instance_url") ?? c.instanceUrl, username: str("username") ?? c.username, table: table === "incident" || table === "sn_vul_vulnerable_item" ? table : c.table, query: str("query") ?? c.query,
      intervalHours: typeof data.interval_hours === "number" ? (data.interval_hours as number) : c.intervalHours, enabled: typeof data.enabled === "boolean" ? (data.enabled as boolean) : c.enabled, password: ks(data.password) ?? c.password } as FocusConfigs[K];
  }
  if (id === "crowdstrike") {
    const c = cur as CsConfig;
    const base = str("api_base");
    const cloud = (Object.entries(CS_CLOUDS).find(([, u]) => u === base)?.[0] as CsCloud | undefined) ?? c.cloud;
    return { ...c, cloud, clientId: ks(data.client_id) ?? c.clientId, clientSecret: ks(data.client_secret) ?? c.clientSecret, intel: typeof data.use_intel_api === "boolean" ? (data.use_intel_api as boolean) : c.intel,
      telecomActors: Array.isArray(data.telecom_actors) ? (data.telecom_actors as string[]).join(", ") : c.telecomActors } as FocusConfigs[K];
  }
  return cur;
}

function useFormActions<K extends FocusId>(id: K, st: ReturnType<typeof useDraft<K>>, label: string) {
  const toast = useToast();
  const save = async () => {
    st.setBusy("save");
    const r = await saveFocus(id, st.d);
    st.setBusy("");
    st.setResult({ ok: r.ok, title: r.ok ? `${label} settings saved` : "Backend did not accept the settings", detail: r.detail, demo: r.demo });
    toast(r.ok ? `${label} settings saved${r.demo ? " (demo mode)" : " to the backend"}` : "Saved locally; the backend rejected it", r.ok ? "check" : "info");
    if (id === "jira" || id === "servicenow") completeStep("jira");
  };
  const test = async () => {
    st.setBusy("test");
    const r = await testConnection(id);
    st.setBusy("");
    st.setResult({ ok: r.ok, title: r.ok ? "Connection works" : "Connection failed", detail: r.detail, demo: r.demo });
    toast(r.ok ? `${label}: connection works${r.demo ? " (simulated)" : ""}` : `${label}: connection failed`, r.ok ? "checkCircle" : "info");
  };
  const pull = async () => {
    const route = BACKEND_ROUTES[id].settings; if (!route) return;
    st.setBusy("pull");
    const r = await backendFetch<Record<string, unknown>>(route);
    st.setBusy("");
    if (!r.ok || !r.data) { st.setResult({ ok: false, title: "Could not load the backend settings", detail: r.error ?? "Empty response", demo: false }); return; }
    st.setD(mergeFromBackend(id, st.d, r.data));
    st.setResult({ ok: true, title: "Loaded from the backend", detail: "Review the values and save to keep them. Secrets are shown only as masked hints.", demo: false });
  };
  return { save, test, pull, discard: () => { st.setD(st.saved); st.setResult(null); } };
}

/* ================================================================== Jira */
function JiraForm() {
  const st = useDraft("jira");
  const { d, setD } = st;
  const a = useFormActions("jira", st, "Jira");
  const nav = useNavigate();
  const cases = casesSlice.use();
  const allTickets = ticketsSlice.use();
  const casesWithTickets = useMemo(() => new Set(allTickets.map((t) => t.caseId).filter(Boolean)), [allTickets]);
  const assetMap = useAssetMap();
  const set = (p: Partial<JiraConfig>) => setD({ ...d, ...p });
  const rank = (p: CasePriority) => CASE_PRIORITIES.length - CASE_PRIORITIES.indexOf(p);
  const qualifying = cases.filter((c) => c.status !== "resolved" && rank(c.priority) >= rank(d.autoCreateMin));
  const withTicket = qualifying.filter((c) => casesWithTickets.has(c.id)).length;
  const sample = [...cases].filter((c) => c.status !== "resolved").sort((x, y) => rank(y.priority) - rank(x.priority) || y.riskReduction - x.riskReduction)[0];
  const sampleAsset = sample ? assetMap.get(sample.assetIds[0]) : undefined;
  const comp = d.componentsFrom === "fixed" ? d.componentsFixed || "—" : d.componentsFrom === "lob" ? sampleAsset?.lob ?? "—" : sampleAsset?.nodeType ?? "—";
  const labels = d.labels.split(",").map((x) => x.trim()).filter(Boolean);
  const keyOk = /^[A-Z][A-Z0-9_]+$/.test(d.projectKey);
  const urlOk = /^https:\/\//i.test(d.server);

  return (
    <div className="pf-cfg">
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <Section title="Connection" sub="Atlassian Cloud REST API v3. The account email and API token are sent as HTTP Basic auth.">
          <div className="grid g2">
            <Field label="Site URL" hint={!urlOk ? <span style={{ color: "var(--crit)" }}>Must start with https://</span> : "Your Jira Cloud or Data Center base URL."}><input className="input mono" value={d.server} onChange={(e) => set({ server: e.target.value })} placeholder="https://your-site.atlassian.net" spellCheck={false} /></Field>
            <Field label="Account email or user"><input className="input" value={d.email} onChange={(e) => set({ email: e.target.value })} placeholder="vm-bot@your-company.com" autoComplete="off" /></Field>
          </div>
          <SecretField label="API token" pendingKey="jira.token" status={d.token} onChange={(token) => set({ token })} hint="Create one at id.atlassian.com → Security → API tokens. Write-only: it is never shown again." />
          <div className="grid g3">
            <Field label="Project key" hint={!keyOk ? <span style={{ color: "var(--crit)" }}>Upper case letters, e.g. VMT</span> : undefined}><input className="input mono" value={d.projectKey} onChange={(e) => set({ projectKey: e.target.value.toUpperCase() })} placeholder="VMT" /></Field>
            <Field label="Issue type"><Select value={d.issueType} onChange={(v) => set({ issueType: v })} options={[...new Set(["Task", "Bug", "Vulnerability", "Story", "Incident", d.issueType])]} /></Field>
            <Field label="Remediation channel" info="Backend setting remediation_channel: where new remediation tickets go.">
              <Seg value={d.channel} onChange={(v) => set({ channel: v })} options={[{ value: "jira", label: "Jira" }, { value: "email", label: "Email" }]} />
            </Field>
          </div>
        </Section>

        <Section title="Ticket creation and sync">
          <ToggleRow label="Create tickets automatically for cases at or above priority" on={d.autoCreate} onChange={(v) => set({ autoCreate: v })}
            hint={d.autoCreate ? <>{qualifying.length} open cases qualify now; {withTicket} already have a ticket, so the next sync creates {qualifying.length - withTicket}.</> : "Tickets are only created when someone sends a case to Jira."} />
          <div className="grid g2">
            <Field label="Minimum case priority"><Select value={d.autoCreateMin} disabled={!d.autoCreate} onChange={(v) => set({ autoCreateMin: v as CasePriority })} options={CASE_PRIORITIES.map((p) => ({ value: p, label: p === "Low" ? "Low (every case)" : `${p} and above` }))} /></Field>
            <Field label="Sync interval" hint="Issues are created and statuses reconciled in both directions on this interval (minimum 30 seconds).">
              <Select value={String(d.syncIntervalSec)} onChange={(v) => set({ syncIntervalSec: Number(v) })} options={[...new Set([60, 300, 900, 1800, 3600, d.syncIntervalSec])].sort((x, y) => x - y).map((s) => ({ value: String(s), label: s < 60 ? `${s} seconds` : s < 3600 ? `${s / 60} minutes` : `${s / 3600} hour${s === 3600 ? "" : "s"}` }))} />
            </Field>
          </div>
        </Section>

        <Section title="Field mapping" sub="What goes into each Jira field when a case becomes an issue." actions={<button className="btn sm" onClick={() => set({ fieldMap: [...d.fieldMap, { id: uid("f"), source: "Affected asset count", jiraField: "customfield_10033 (Assets)", transform: "Number" }] })}><Icon name="plus" size={13} /> Add mapping</button>}>
          <div className="pf-mtable">
            <table>
              <thead><tr><th>TelecomSec value</th><th>Jira field</th><th>How it is written</th><th /></tr></thead>
              <tbody>
                {d.fieldMap.map((r, i) => (
                  <tr key={r.id}>
                    <td><Select size="sm" value={r.source} onChange={(v) => set({ fieldMap: d.fieldMap.map((x, k) => (k === i ? { ...x, source: v } : x)) })} options={[...new Set([...JIRA_SOURCE_FIELDS, r.source])]} /></td>
                    <td><Select size="sm" value={r.jiraField} onChange={(v) => set({ fieldMap: d.fieldMap.map((x, k) => (k === i ? { ...x, jiraField: v } : x)) })} options={[...new Set([...JIRA_TARGET_FIELDS, r.jiraField])]} /></td>
                    <td><input className="input sm" value={r.transform} onChange={(e) => set({ fieldMap: d.fieldMap.map((x, k) => (k === i ? { ...x, transform: e.target.value } : x)) })} /></td>
                    <td style={{ width: 40 }}><button className="icon-btn sm" aria-label="Remove mapping" onClick={() => set({ fieldMap: d.fieldMap.filter((_, k) => k !== i) })}><Icon name="trash" size={14} /></button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="grid g2" style={{ alignItems: "start" }}>
            <div className="col" style={{ gap: 8 }}>
              <div className="section-label">Priority</div>
              <div className="pf-mtable">
                <table>
                  <thead><tr><th>Case priority</th><th>Jira priority</th></tr></thead>
                  <tbody>{CASE_PRIORITIES.map((p) => (
                    <tr key={p}><td className="strong">{p}</td><td><Select size="sm" value={d.priorityMap[p]} onChange={(v) => set({ priorityMap: { ...d.priorityMap, [p]: v } })} options={JIRA_PRIORITIES} /></td></tr>
                  ))}</tbody>
                </table>
              </div>
            </div>
            <div className="col" style={{ gap: 14 }}>
              <Field label="Labels" hint="Comma separated. lob-<name> and kev are added automatically when they apply.">
                <input className="input" value={d.labels} onChange={(e) => set({ labels: e.target.value })} placeholder="telecomsec, vulnerability" />
              </Field>
              <Field label="Components">
                <Seg size="sm" value={d.componentsFrom} onChange={(v) => set({ componentsFrom: v })} options={[{ value: "lob", label: "Line of business" }, { value: "nodeType", label: "Node type" }, { value: "fixed", label: "Fixed" }]} />
                {d.componentsFrom === "fixed" && <input className="input" style={{ marginTop: 8 }} value={d.componentsFixed} onChange={(e) => set({ componentsFixed: e.target.value })} placeholder="Security" />}
              </Field>
            </div>
          </div>
        </Section>

        <Section title="Status mapping" sub="Jira statuses move the linked vulnerabilities and cases; local status changes fire the matching Jira transition."
          actions={<button className="btn sm" onClick={() => nav("/configure/jira")}>Edit status mapping <Icon name="arrowRight" size={13} /></button>}>
          <div className="pf-mtable">
            <table>
              <thead><tr><th>Jira status</th><th>Ticket and vulnerability status</th></tr></thead>
              <tbody>{JIRA_STATUS_FALLBACK.map(([j, v]) => <tr key={j}><td className="mono small">{j}</td><td>{v}</td></tr>)}</tbody>
            </table>
          </div>
          <div className="xs muted">This is the built-in fallback. Statuses mapped on the Jira mapping page (resolution, closure reason, vulnerability status) always win.</div>
        </Section>

        <FormFooter id="jira" dirty={st.dirty} busy={st.busy} onSave={a.save} onDiscard={a.discard} onTest={a.test} onPull={a.pull} />
        {st.result && <Result ok={st.result.ok} title={st.result.title} detail={st.result.detail} demo={st.result.demo} />}
      </div>

      <div className="pf-cfg-side">
        <Card title="Issue preview" sub={sample ? `From ${sample.id}, the top open case` : "No open case to preview"}>
          {sample ? (
            <div className="pf-tcard">
              <div className="bar" style={{ background: "#0052cc" }} />
              <div className="bd">
                <div className="xs muted mono">{d.projectKey || "KEY"}-NEW · {d.issueType}</div>
                <div className="strong small" style={{ overflowWrap: "anywhere" }}>[{sample.priority}] {sample.title}</div>
                <dl className="facts">
                  <dt>Priority</dt><dd>{d.priorityMap[sample.priority]}</dd>
                  <dt>Labels</dt><dd className="row wrap" style={{ gap: 4 }}>{[...labels, sampleAsset ? `lob-${sampleAsset.lob.toLowerCase().replace(/[^a-z0-9]+/g, "-")}` : ""].filter(Boolean).map((l) => <Tag key={l}>{l}</Tag>)}</dd>
                  <dt>Components</dt><dd>{comp}</dd>
                  <dt>Due date</dt><dd>{fmtDate(sample.dueDate)}</dd>
                  <dt>Assignee</dt><dd>{sample.owner ? personName(sample.owner) : "Unassigned"}</dd>
                  <dt>Assets</dt><dd>{sample.assetIds.length}</dd>
                </dl>
              </div>
            </div>
          ) : <div className="muted small">Cases appear here once vulnerabilities are prioritized.</div>}
        </Card>
        <BackendHint id="jira" />
      </div>
    </div>
  );
}

function BackendHint({ id }: { id: FocusId }) {
  const b = useBackend();
  const r = BACKEND_ROUTES[id];
  return (
    <Card title="Where this runs" actions={<ModeBadge />}>
      {r.settings ? (
        <div className="col small" style={{ gap: 6 }}>
          <div className="muted">{b.connected ? "These buttons call the backend:" : "With a backend connected these buttons call:"}</div>
          <div className="mono xs" style={{ overflowWrap: "anywhere" }}>PUT {r.settings}</div>
          <div className="mono xs">POST {r.test}</div>
          <div className="mono xs">POST {r.sync}</div>
          {!b.connected && <div className="xs muted" style={{ marginTop: 4 }}>Add the API base URL on the Integrations page to switch from the simulation.</div>}
        </div>
      ) : <div className="small muted">The backend has no route for this integration yet. Saving keeps the settings in the console and test messages are simulated.</div>}
    </Card>
  );
}

/* ================================================================== ServiceNow */
function SnowForm() {
  const st = useDraft("servicenow");
  const { d, setD } = st;
  const a = useFormActions("servicenow", st, "ServiceNow");
  const b = useBackend();
  const ous = ousSlice.use();
  const set = (p: Partial<SnowConfig>) => setD({ ...d, ...p });
  const states = d.stateMap[d.table];
  const groupSuggestions = ["Vulnerability Management", "Network Operations", "Packet Core Ops", "RAN Engineering", "Cloud Platform SRE", "Workplace IT", "BSS Applications", "Trading Infrastructure"];
  const urlOk = /^https:\/\//i.test(d.instanceUrl);
  const mapped = ous.filter((o) => d.assignmentGroups[o.id]?.trim()).length;

  return (
    <div className="pf-cfg">
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <Section title="Connection" sub="Table API (/api/now/table). Use an integration user with read and write access to the target table.">
          <Field label="Instance URL" hint={!urlOk ? <span style={{ color: "var(--crit)" }}>Must start with https://</span> : !/service-now\.com/i.test(d.instanceUrl) ? "Custom domain: make sure it points at your instance." : undefined}>
            <input className="input mono" value={d.instanceUrl} onChange={(e) => set({ instanceUrl: e.target.value })} placeholder="https://your-instance.service-now.com" spellCheck={false} />
          </Field>
          <Field label="Authentication">
            <Seg value={d.authType} onChange={(v) => set({ authType: v })} options={[{ value: "basic", label: "Basic auth" }, { value: "oauth", label: "OAuth 2.0" }]} />
          </Field>
          <div className="grid g2">
            <Field label="Username"><input className="input" value={d.username} onChange={(e) => set({ username: e.target.value })} autoComplete="off" placeholder="svc_telecomsec" /></Field>
            <SecretField label="Password" pendingKey="servicenow.password" status={d.password} onChange={(password) => set({ password })} />
          </div>
          {d.authType === "oauth" && (
            <>
              <div className="grid g2">
                <Field label="OAuth client ID" hint="From System OAuth → Application Registry."><input className="input mono" value={d.clientId} onChange={(e) => set({ clientId: e.target.value })} autoComplete="off" /></Field>
                <SecretField label="OAuth client secret" pendingKey="servicenow.clientSecret" status={d.clientSecret} onChange={(clientSecret) => set({ clientSecret })} />
              </div>
              {b.connected && <Callout tone="warn" icon="info">The backend currently signs in to ServiceNow with basic auth (user and password). The OAuth client is kept in the console until the backend supports it.</Callout>}
            </>
          )}
        </Section>

        <Section title="Target table">
          <div className="grid g2">
            {([["incident", "Incident", "incident", "Works on every instance. One incident per remediation case."], ["sn_vul_vulnerable_item", "Vulnerable item", "sn_vul_vulnerable_item", "Needs Vulnerability Response. One vulnerable item per finding, grouped by case."]] as [SnowTable, string, string, string][]).map(([v, l, t, h]) => (
              <button key={v} type="button" className={cx("pf-choice", d.table === v && "on")} onClick={() => set({ table: v })}>
                <span className="dot" />
                <span style={{ minWidth: 0 }}><span className="strong small">{l}</span> <span className="mono xs muted">{t}</span><span className="xs muted" style={{ display: "block", marginTop: 2 }}>{h}</span></span>
              </button>
            ))}
          </div>
          <div className="grid g2">
            <Field label="Encoded query" hint="Filters the records read back on sync."><input className="input mono" value={d.query} onChange={(e) => set({ query: e.target.value })} placeholder="active=true" spellCheck={false} /></Field>
            <Field label="Sync every"><Select value={String(d.intervalHours)} onChange={(v) => set({ intervalHours: Number(v) })} options={[1, 2, 4, 8, 12, 24].map((h) => ({ value: String(h), label: `${h} hour${h === 1 ? "" : "s"}` }))} /></Field>
          </div>
          <ToggleRow label="Scheduled sync enabled" hint="Off keeps the connection but only syncs when you press Sync now." on={d.enabled} onChange={(v) => set({ enabled: v })} />
        </Section>

        <Section title="Assignment group per org unit" sub={`${mapped} of ${ous.length} org units mapped; the rest use the default group.`}
          actions={<button className="btn sm" onClick={() => set({ assignmentGroups: Object.fromEntries(ous.map((o) => [o.id, d.assignmentGroups[o.id] || o.name])) })}><Icon name="sparkle" size={13} /> Fill from org unit names</button>}>
          <Field label="Default assignment group"><input className="input" value={d.defaultGroup} onChange={(e) => set({ defaultGroup: e.target.value })} list="pf-snow-groups" /></Field>
          <datalist id="pf-snow-groups">{groupSuggestions.map((g) => <option key={g} value={g} />)}</datalist>
          <div className="pf-mtable" style={{ maxHeight: 320, overflowY: "auto" }}>
            <table>
              <thead><tr><th>Org unit</th><th>Type</th><th>Assignment group</th></tr></thead>
              <tbody>{ous.map((o) => (
                <tr key={o.id}>
                  <td className="strong" style={{ maxWidth: 220 }}><span className="ellipsis" style={{ display: "block" }} title={o.name}>{o.name}</span></td>
                  <td className="muted small">{o.type}</td>
                  <td><input className="input sm" list="pf-snow-groups" value={d.assignmentGroups[o.id] ?? ""} placeholder={d.defaultGroup || "Default group"} onChange={(e) => set({ assignmentGroups: { ...d.assignmentGroups, [o.id]: e.target.value } })} /></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </Section>

        <Section title="State mapping" sub={`How ${d.table === "incident" ? "incident" : "vulnerable item"} states move the linked vulnerabilities.`}>
          <div className="pf-mtable">
            <table>
              <thead><tr><th>ServiceNow state</th><th>Value</th><th>Vulnerability status</th></tr></thead>
              <tbody>{states.map((s, i) => (
                <tr key={s.state}>
                  <td className="strong">{s.label}</td>
                  <td className="mono small muted">{s.state}</td>
                  <td><Select size="sm" value={s.vulnStatus} onChange={(v) => set({ stateMap: { ...d.stateMap, [d.table]: states.map((x, k) => (k === i ? { ...x, vulnStatus: v as typeof s.vulnStatus } : x)) } })} options={SNOW_VULN_STATUS} /></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </Section>

        <FormFooter id="servicenow" dirty={st.dirty} busy={st.busy} onSave={a.save} onDiscard={a.discard} onTest={a.test} onPull={a.pull} />
        {st.result && <Result ok={st.result.ok} title={st.result.title} detail={st.result.detail} demo={st.result.demo} />}
      </div>
      <div className="pf-cfg-side">
        <Card title="Record preview" sub="What a new record carries">
          <div className="pf-tcard">
            <div className="bar" style={{ background: "#62d84e" }} />
            <div className="bd">
              <div className="xs muted mono">{d.table} · new</div>
              <dl className="facts">
                <dt>short_description</dt><dd>[Critical] Patch the PGW firmware (CVE list)</dd>
                <dt>assignment_group</dt><dd>{Object.values(d.assignmentGroups).find((g) => g?.trim()) || d.defaultGroup || "—"}</dd>
                <dt>state</dt><dd>{states[0]?.label} ({states[0]?.state})</dd>
                <dt>urgency</dt><dd>1 - High</dd>
              </dl>
            </div>
          </div>
        </Card>
        <BackendHint id="servicenow" />
      </div>
    </div>
  );
}

/* ================================================================== CrowdStrike */
function CsForm() {
  const st = useDraft("crowdstrike");
  const { d, setD } = st;
  const a = useFormActions("crowdstrike", st, "CrowdStrike");
  const nav = useNavigate();
  const assets = assetsSlice.use();
  const set = (p: Partial<CsConfig>) => setD({ ...d, ...p });
  const devices = assets.filter((x) => x.class === "UnifiedDevice");
  const falcon = devices.filter((x) => x.edrProduct === "CrowdStrike Falcon").length;
  const csSrc = devices.filter((x) => (x.sources as string[]).includes("CrowdStrike")).length;

  return (
    <div className="pf-cfg">
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <Section title="API client" sub="Falcon console → Support and resources → API clients and keys. Scopes: Vulnerabilities: Read (Spotlight), Hosts: Read (sensor coverage), Intel: Read (optional).">
          <Field label="Cloud region">
            <div className="row wrap" style={{ gap: 10 }}>
              <Seg value={d.cloud} onChange={(v) => set({ cloud: v })} options={(Object.keys(CS_CLOUDS) as CsCloud[]).map((c) => ({ value: c, label: c }))} />
              <span className="mono xs muted ellipsis" style={{ minWidth: 0 }}>{CS_CLOUDS[d.cloud]}</span>
            </div>
          </Field>
          <div className="grid g2">
            <SecretField label="Client ID" pendingKey="crowdstrike.clientId" status={d.clientId} onChange={(clientId) => set({ clientId })} />
            <SecretField label="Client secret" pendingKey="crowdstrike.clientSecret" status={d.clientSecret} onChange={(clientSecret) => set({ clientSecret })} />
          </div>
        </Section>
        <Section title="What to import">
          <ToggleRow label="Spotlight vulnerabilities" hint="Findings, ExPRT rating, exploit status and remediation per host. Feeds the unified vulnerabilities." on={d.spotlight} onChange={(v) => set({ spotlight: v })} />
          <ToggleRow label="Hosts and Falcon sensor coverage" hint={<>Host inventory and sensor status. Feeds <a className="link" onClick={() => nav("/attack-surface?tab=edr")}>EDR & control coverage</a>.</>} on={d.hosts} onChange={(v) => set({ hosts: v })} />
          <ToggleRow label="Falcon Intelligence lookup" hint="Looks up CVEs Spotlight has not seen on a sensor host (needs Intel: Read)." on={d.intel} onChange={(v) => set({ intel: v })} />
          <Field label="Telecom adversary watchlist" hint="Comma separated. CVEs used by these actors earn the telecom threat-actor evidence tier.">
            <input className="input" value={d.telecomActors} onChange={(e) => set({ telecomActors: e.target.value })} />
          </Field>
          {d.telecomActors.trim() && <div className="row wrap" style={{ gap: 6 }}>{d.telecomActors.split(",").map((x) => x.trim()).filter(Boolean).map((x) => <Tag key={x}>{x}</Tag>)}</div>}
        </Section>
        <Section title="Sync schedule">
          <Seg value={d.schedule} onChange={(v) => set({ schedule: v })} options={[{ value: "hourly", label: "Hourly" }, { value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }, { value: "manual", label: "Manual only" }]} />
          <ToggleRow label="Full refresh on the next sync" hint="Look up every scan CVE again instead of only those not refreshed in the last day." on={d.fullSync} onChange={(v) => set({ fullSync: v })} />
        </Section>
        <FormFooter id="crowdstrike" dirty={st.dirty} busy={st.busy} onSave={a.save} onDiscard={a.discard} onTest={a.test} onPull={a.pull} />
        {st.result && <Result ok={st.result.ok} title={st.result.title} detail={st.result.detail} demo={st.result.demo} />}
      </div>
      <div className="pf-cfg-side">
        <Card title="Coverage from Falcon">
          <div className="col" style={{ gap: 10 }}>
            <div className="row small"><span className="grow">Devices with a Falcon sensor</span><b className="num">{falcon}</b></div>
            <div className="row small"><span className="grow">Devices seen by CrowdStrike</span><b className="num">{csSrc}</b></div>
            <div className="row small"><span className="grow">Share of all devices</span><b className="num">{Math.round((falcon / Math.max(1, devices.length)) * 100)}%</b></div>
            <button className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => nav("/attack-surface?tab=edr")}>Open EDR coverage <Icon name="arrowRight" size={13} /></button>
          </div>
        </Card>
        <BackendHint id="crowdstrike" />
      </div>
    </div>
  );
}

/* ================================================================== Microsoft Teams */
const EVENT_META: { key: keyof TeamsEvents; label: string; hint: string; color: string }[] = [
  { key: "kev", label: "New KEV match", hint: "A vulnerability on your assets is added to the CISA KEV catalog.", color: "var(--crit)" },
  { key: "critical", label: "Critical prioritized vulnerability", hint: "A vulnerability crosses the risk threshold below.", color: "var(--high)" },
  { key: "sla", label: "SLA breach", hint: "A remediation case passes its due date.", color: "var(--med)" },
  { key: "ticket", label: "Ticket status change", hint: "A Jira or ServiceNow ticket moves to another status.", color: "var(--info)" },
];
function TeamsForm() {
  const st = useDraft("teams");
  const { d, setD } = st;
  const a = useFormActions("teams", st, "Microsoft Teams");
  const toast = useToast();
  const b = useBackend();
  const scored = useScoredVulns();
  const cases = casesSlice.use();
  const tickets = ticketsSlice.use();
  const [preview, setPreview] = useState<keyof TeamsEvents>("kev");
  const [sending, setSending] = useState(false);
  const set = (p: Partial<TeamsConfig>) => setD({ ...d, ...p });
  const urlKind = d.mode === "webhook" ? "Incoming webhook URL" : "Workflows (Power Automate) URL";

  const card = useMemo(() => {
    const open = scored.filter((v) => v.status !== "resolved");
    if (preview === "kev") {
      const v = [...open].filter((x) => x.kev).sort((x, y) => y.score.risk - x.score.risk)[0];
      return v ? { title: `New KEV match: ${v.cve}`, sub: v.title, facts: [["Assets", String(v.assetIds.length)], ["Risk", `${riskPct(v.score.risk)}/100`], ["CVSS", v.cvss.toFixed(1)], ["LOB", v.lob]], link: `/vulnerabilities/${v.id}`, risk: v.score.risk } : null;
    }
    if (preview === "critical") {
      const v = [...open].filter((x) => riskPct(x.score.risk) >= d.minRiskPct).sort((x, y) => y.score.risk - x.score.risk)[0];
      return v ? { title: `Critical prioritized vulnerability: risk ${riskPct(v.score.risk)}/100`, sub: `${v.cve} · ${v.title}`, facts: [["Assets", String(v.assetIds.length)], ["Severity", v.severity], ["EPSS", `${Math.round(v.epss * 100)}%`], ["KEV", v.kev ? "Yes" : "No"]], link: `/vulnerabilities/${v.id}`, risk: v.score.risk } : null;
    }
    if (preview === "sla") {
      const late = cases.filter((c) => c.status !== "resolved" && Date.parse(c.dueDate) < Date.now());
      const c = late[0];
      return c ? { title: `SLA breach: ${late.length} case${late.length === 1 ? "" : "s"} past due`, sub: `${c.id} · ${c.title}`, facts: [["Priority", c.priority], ["Due", fmtDate(c.dueDate)], ["Owner", c.owner ? personName(c.owner) : "Unassigned"], ["Assets", String(c.assetIds.length)]], link: `/remediation/cases/${c.id}` } : null;
    }
    const t = [...tickets].sort((x, y) => y.updatedAt.localeCompare(x.updatedAt))[0];
    return t ? { title: `Ticket ${t.id} moved to ${t.status}`, sub: t.title, facts: [["Priority", t.priority], ["Assignee", t.assignee ? personName(t.assignee) : "Unassigned"], ["Updated", ago(t.updatedAt)], ["Assets", String(t.assetIds.length)]], link: `/remediation/tickets/${t.id}` } : null;
  }, [preview, scored, cases, tickets, d.minRiskPct]);

  const sendTest = async () => {
    if (!st.saved.url.configured) { toast(`Save a ${urlKind.toLowerCase()} first`, "info"); return; }
    setSending(true);
    await new Promise((r) => setTimeout(r, 700));
    const title = card?.title ?? "Test message from TelecomSec";
    focusConfigSlice.set((c) => ({ ...c, teams: { ...c.teams, sent: [{ id: uid("tm"), at: new Date().toISOString(), event: "test" as const, title: `Test: ${title}`, mode: "demo" as const, ok: true, detail: b.connected ? "The backend has no Teams route yet; simulated." : DEMO_NOTE }, ...c.teams.sent].slice(0, 50) } }));
    setSending(false);
    toast(`Test message simulated for ${st.saved.channel}`, "send");
  };

  return (
    <div className="pf-cfg">
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <Section title="Connection" sub="Messages are posted as adaptive cards.">
          <div className="grid g2">
            {([["workflow", "Workflows (Power Automate)", "Recommended. In Teams: channel → Workflows → “Post to a channel when a webhook request is received”."], ["webhook", "Incoming webhook", "Legacy Office 365 connector. Microsoft is retiring these; prefer Workflows."]] as ["workflow" | "webhook", string, string][]).map(([v, l, h]) => (
              <button key={v} type="button" className={cx("pf-choice", d.mode === v && "on")} onClick={() => set({ mode: v })}>
                <span className="dot" />
                <span style={{ minWidth: 0 }}><span className="strong small">{l}</span><span className="xs muted" style={{ display: "block", marginTop: 2 }}>{h}</span></span>
              </button>
            ))}
          </div>
          <SecretField label={urlKind} pendingKey="teams.url" status={d.url} onChange={(url) => set({ url })} placeholder={d.mode === "webhook" ? "https://<tenant>.webhook.office.com/webhookb2/…" : "https://<region>.logic.azure.com/workflows/…"}
            hint="The URL carries its own signature, so it is treated like a password: stored masked and never shown again." />
          <div className="grid g2">
            <Field label="Channel name" hint="For your reference and the message footer."><input className="input" value={d.channel} onChange={(e) => set({ channel: e.target.value })} placeholder="Security / Vulnerability alerts" /></Field>
            <Field label="Mention (optional)" hint="Added to critical messages."><input className="input" value={d.mention} onChange={(e) => set({ mention: e.target.value })} placeholder="@VM on-call" /></Field>
          </div>
        </Section>

        <Section title="Events that post" sub="Each event posts once when it first happens. Alert rules can also post here (Alerts → Rules → Post to Microsoft Teams).">
          {EVENT_META.map((e) => (
            <div key={e.key} className="pf-eventrow">
              <span className="status-dot" style={{ background: e.color, marginTop: 7 }} />
              <div className="grow" style={{ minWidth: 0 }}>
                <div className="strong small">{e.label}</div>
                <div className="xs muted">{e.hint}</div>
                {e.key === "critical" && d.events.critical && (
                  <div className="row" style={{ gap: 12, marginTop: 10, maxWidth: 420 }}>
                    <span className="xs muted" style={{ whiteSpace: "nowrap" }}>Risk at least</span>
                    <Slider value={d.minRiskPct} min={0} max={100} step={5} onChange={(v) => set({ minRiskPct: v })} label="Minimum risk out of 100" />
                    <span className="mono strong small" style={{ minWidth: 52, textAlign: "right" }}>{d.minRiskPct}/100</span>
                  </div>
                )}
              </div>
              <button className="btn sm ghost" onClick={() => setPreview(e.key)}>Preview</button>
              <Toggle on={d.events[e.key]} label={e.label} onChange={(v) => set({ events: { ...d.events, [e.key]: v } })} />
            </div>
          ))}
        </Section>

        <FormFooter id="teams" dirty={st.dirty} busy={st.busy} onSave={a.save} onDiscard={a.discard} onTest={a.test}
          extra={<button className="btn" disabled={sending || !!st.busy} onClick={sendTest}>{sending ? <span className="pf-spin" /> : <Icon name="send" size={16} />} Send test message</button>} />
        {st.result && <Result ok={st.result.ok} title={st.result.title} detail={st.result.detail} demo={st.result.demo} />}

        <Card title="Recent messages" sub={`${d.sent.length} posted to ${st.saved.channel || "the channel"}`} actions={d.sent.length > 0 ? <button className="btn sm ghost" onClick={() => { patchFocus("teams", (c) => ({ ...c, sent: [] })); toast("Message log cleared", "trash"); }}>Clear log</button> : undefined}>
          {!d.sent.length && <div className="muted small">Nothing posted yet. Send a test message to check the card.</div>}
          {d.sent.slice(0, 8).map((m) => (
            <div key={m.id} className="row small" style={{ gap: 10, padding: "8px 0", borderBottom: "1px solid var(--line)" }}>
              <Icon name={m.ok ? "checkCircle" : "triangle"} size={15} style={{ color: m.ok ? "var(--low)" : "var(--crit)", flex: "none" }} />
              <span className="grow ellipsis" title={m.title}>{m.title}</span>
              <Badge tone={m.event === "test" ? "neutral" : "info"}>{m.event === "test" ? "Test" : EVENT_META.find((e) => e.key === m.event)?.label ?? m.event}</Badge>
              {m.mode === "demo" && <span className="xs faint">simulated</span>}
              <span className="xs faint" style={{ whiteSpace: "nowrap", minWidth: 80, textAlign: "right" }}>{ago(m.at)}</span>
            </div>
          ))}
        </Card>
      </div>

      <div className="pf-cfg-side">
        <Card title="Message preview" sub={EVENT_META.find((e) => e.key === preview)?.label} actions={
          <select className="select sm" style={{ width: 150 }} value={preview} onChange={(e) => setPreview(e.target.value as keyof TeamsEvents)} aria-label="Preview event">
            {EVENT_META.map((e) => <option key={e.key} value={e.key}>{e.label}</option>)}
          </select>
        }>
          {card ? (
            <div className="pf-tcard">
              <div className="bar" style={{ background: EVENT_META.find((e) => e.key === preview)?.color }} />
              <div className="bd">
                <div className="row xs muted" style={{ gap: 6 }}><span className="pf-mono sm" style={{ background: "#5059c9", width: 20, height: 20, borderRadius: 5, fontSize: 9 }}>TS</span>TelecomSec · {st.saved.channel || "channel"}</div>
                <div className="strong small" style={{ overflowWrap: "anywhere" }}>{card.title}</div>
                <div className="xs muted" style={{ overflowWrap: "anywhere" }}>{card.sub}</div>
                {"risk" in card && card.risk !== undefined && <div><RiskPill risk={card.risk} /></div>}
                <dl className="facts">{card.facts.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>
                {(preview === "kev" || preview === "critical") && d.mention && <div className="xs" style={{ color: "var(--violet)" }}>{d.mention}</div>}
                <div className="acts"><span>Open in TelecomSec</span><span>Acknowledge</span></div>
              </div>
            </div>
          ) : <div className="muted small">No live data for this event right now.</div>}
          {!d.events[preview] && <div className="xs muted" style={{ marginTop: 8 }}>This event is switched off, so it will not post.</div>}
        </Card>
        <BackendHint id="teams" />
      </div>
    </div>
  );
}

export function FocusConfigPanel({ id }: { id: FocusId }) {
  if (id === "jira") return <JiraForm />;
  if (id === "servicenow") return <SnowForm />;
  if (id === "crowdstrike") return <CsForm />;
  return <TeamsForm />;
}

/** Copy values typed in the connect wizard into the focus configuration. */
export function applyWizard(id: FocusId, values: Record<string, string>, region?: string, schedule?: string) {
  const sec = (key: string, v?: string) => { if (!v?.trim()) return undefined; setPendingSecret(key, v.trim()); const s: SecretStatus = { configured: true, hint: maskHint(v.trim()), source: "pending" }; return s; };
  const c = focusConfigSlice.get();
  let next: FocusConfigs[FocusId];
  if (id === "jira") next = { ...c.jira, server: values.url || c.jira.server, email: values.email || c.jira.email, projectKey: (values.projectKey || c.jira.projectKey).toUpperCase(), token: sec("jira.token", values.apiToken) ?? c.jira.token };
  else if (id === "servicenow") next = { ...c.servicenow, instanceUrl: values.url || c.servicenow.instanceUrl, username: values.username || c.servicenow.username, password: sec("servicenow.password", values.password) ?? c.servicenow.password };
  else if (id === "crowdstrike") next = { ...c.crowdstrike, cloud: (region as CsCloud) in CS_CLOUDS ? (region as CsCloud) : c.crowdstrike.cloud, schedule: (schedule as CsConfig["schedule"]) ?? c.crowdstrike.schedule, clientId: sec("crowdstrike.clientId", values.clientId) ?? c.crowdstrike.clientId, clientSecret: sec("crowdstrike.clientSecret", values.secret) ?? c.crowdstrike.clientSecret };
  else next = { ...c.teams, channel: values.channel || c.teams.channel, url: sec("teams.url", values.webhook) ?? c.teams.url };
  return saveFocus(id, next);
}
