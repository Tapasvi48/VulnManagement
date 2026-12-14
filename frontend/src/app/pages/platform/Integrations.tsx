import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import {
  PageHeader, Card, Kpi, Seg, SearchInput, FilterChip, Modal, Field, Select, Toggle, Tabs, Badge, Tag, EmptyState, ConfirmDialog, Progress, DataTable, StatusDot,
  useToast, copyText, toCsv, type Column,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { ago, fmtDate, personName, assetsSlice, compact } from "../../data/core";
import { uid } from "../../data/store";
import {
  integrationsSlice, patchIntegration, entityCounts, INTEGRATIONS, INTEGRATION_CATEGORIES,
  isFocus, backendBase, BACKEND_ROUTES, DEMO_NOTE, focusConfigSlice,
  type IntegrationDef, type IntegrationState, type SyncJob, type Instance, type Schedule,
} from "../../data/platform";
import { completeStep } from "../../shell/onboarding";
import { Monogram, RowMenu } from "./common";
import { TargetedScanSettingsCard } from "../../components/TargetedScanSettings";
import { BackendCard, ModeBadge, FocusConfigPanel, testConnection, backendSync, applyWizard, type ActionResult } from "./IntegrationConfig";

const ME = "tapasvi@telecomsec.io";
const defOf = (id: string) => INTEGRATIONS.find((d) => d.id === id);
const total = (o: Record<string, number>) => Object.values(o).reduce((s, x) => s + x, 0);
function fmtDur(s: number) { return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`; }

function useEntityCounts() {
  const assets = assetsSlice.use();
  return useMemo(() => Object.fromEntries(INTEGRATIONS.map((d) => [d.id, entityCounts(d.id)])), [assets]); // eslint-disable-line react-hooks/exhaustive-deps
}

export function IntegrationsPage() {
  const states = integrationsSlice.use();
  const nav = useNavigate();
  const toast = useToast();
  const counts = useEntityCounts();
  const [q, setQ] = useState("");
  const [show, setShow] = useState<"all" | "connected" | "available">("all");
  const [cats, setCats] = useState<string[]>([]);
  const [wizard, setWizard] = useState<IntegrationDef | null>(null);
  const st = (id: string) => states.find((s) => s.id === id)!;

  const list = INTEGRATIONS.filter((d) => {
    const s = st(d.id);
    return (!cats.length || cats.includes(d.category)) &&
      (show === "all" || (show === "connected" ? s?.connected : !s?.connected)) &&
      (!q || `${d.name} ${d.vendor} ${d.category} ${d.description}`.toLowerCase().includes(q.toLowerCase()));
  });
  const connected = states.filter((s) => s.connected);
  const ingested = connected.reduce((sum, s) => sum + (s.connected ? total(counts[s.id] ?? {}) : 0), 0);
  const failed24 = connected.flatMap((s) => s.jobs).filter((j) => j.status === "failed" && Date.now() - new Date(j.startedAt).getTime() < 86400000).length;
  const lastSync = connected.map((s) => s.lastSync).filter(Boolean).sort().pop();

  return (
    <div className="page pf-page">
      <PageHeader title="Integrations" actions={
        <button className="btn" onClick={async () => {
          const ok = await copyText(toCsv(INTEGRATIONS.map((d) => ({ integration: d.name, category: d.category, connected: st(d.id).connected ? "yes" : "no", instances: st(d.id).instances.length, lastSync: st(d.id).lastSync ?? "", entities: st(d.id).connected ? total(counts[d.id] ?? {}) : 0 }))));
          toast(ok ? "Copied integration list as CSV" : "Clipboard is not available here", ok ? "copy" : "info");
        }}><Icon name="copy" size={16} /> Copy as CSV</button>
      } />
      <div className="grid g4">
        <Kpi value={`${connected.length} / ${INTEGRATIONS.length}`} label="Integrations connected" icon="plug" tone="accent" onClick={() => setShow("connected")} />
        <Kpi value={compact(ingested)} label="Entities ingested" icon="database" tone="info" />
        <Kpi value={lastSync ? ago(lastSync) : "—"} label="Last sync" icon="refresh" tone="low" />
        <Kpi value={failed24} label="Failed jobs, last 24 hours" icon="triangle" tone={failed24 ? "crit" : "neutral"} />
      </div>

      <BackendCard />

      <div className="row wrap" style={{ gap: 10 }}>
        <Seg value={show} onChange={setShow} options={[{ value: "all", label: "All" }, { value: "connected", label: `Connected (${connected.length})` }, { value: "available", label: "Not connected" }]} />
        <div className="spacer" />
        <SearchInput value={q} onChange={setQ} placeholder="Search integrations" />
        <FilterChip label="Category" options={INTEGRATION_CATEGORIES.map((c) => ({ value: c, label: c, count: INTEGRATIONS.filter((d) => d.category === c).length }))} selected={cats} onChange={setCats} />
      </div>

      {INTEGRATION_CATEGORIES.map((cat) => {
        const items = list.filter((d) => d.category === cat);
        if (!items.length) return null;
        return (
          <section key={cat} className="col" style={{ gap: 10 }}>
            <div className="row"><h3 style={{ fontSize: 15 }}>{cat}</h3><span className="muted small">{items.filter((d) => st(d.id).connected).length} of {items.length} connected</span></div>
            <div className="pf-int-grid">
              {items.map((d) => {
                const s = st(d.id);
                const ent = total(counts[d.id] ?? {});
                const failed = s.jobs[0]?.status === "failed";
                return (
                  <div key={d.id} className="card hover pf-int" onClick={() => nav(`/integrations/${d.id}`)} role="link" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && nav(`/integrations/${d.id}`)}>
                    <div className="row" style={{ gap: 12 }}>
                      <Monogram name={d.name} color={d.color} />
                      <div className="grow" style={{ minWidth: 0 }}>
                        <div className="strong ellipsis">{d.name}</div>
                        <div className="xs muted">{d.vendor}</div>
                      </div>
                      {s.connected ? <Badge tone={failed ? "crit" : "low"}>{failed ? "Sync failed" : "Connected"}</Badge> : <Badge outline>Not connected</Badge>}
                    </div>
                    <div className="desc">{d.description}</div>
                    <div className="foot">
                      {s.connected ? (
                        <>
                          <Icon name="refresh" size={13} /> {s.lastSync ? ago(s.lastSync) : "Never"}
                          <span>·</span><span className="num">{compact(ent)}</span> entities
                          {s.instances.length > 1 && <><span>·</span>{s.instances.length} instances</>}
                          <div className="spacer" />
                          <span className="link small">Manage</span>
                        </>
                      ) : (
                        <>
                          <span>{d.classes.join(", ")}</span>
                          <div className="spacer" />
                          <button className="btn sm primary" onClick={(e) => { e.stopPropagation(); setWizard(d); }}><Icon name="plus" size={12} /> Connect</button>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        );
      })}
      {!list.length && <Card pad><EmptyState icon="plug" title="No integrations match" body="Clear the search or filters." /></Card>}

      {wizard && <ConnectWizard def={wizard} onClose={() => setWizard(null)} onDone={() => nav(`/integrations/${wizard.id}`)} />}
    </div>
  );
}

/* ------------------------------------------------------------------ connect wizard */
export function ConnectWizard({ def, onClose, onDone, addInstance }: { def: IntegrationDef; onClose: () => void; onDone?: () => void; addInstance?: boolean }) {
  const toast = useToast();
  const state = integrationsSlice.use().find((s) => s.id === def.id)!;
  const [step, setStep] = useState<1 | 2>(1);
  const [name, setName] = useState(addInstance ? `${def.name} — ${state.instances.length + 1}` : `${def.name} — production`);
  const [values, setValues] = useState<Record<string, string>>({});
  const [reveal, setReveal] = useState<Record<string, boolean>>({});
  const [region, setRegion] = useState(def.regions?.[0] ?? "");
  const [schedule, setSchedule] = useState<Schedule>(def.category === "Threat intel" ? "daily" : "hourly");
  const [test, setTest] = useState<"idle" | "running" | "ok">("idle");
  const [checks, setChecks] = useState(0);
  const timer = useRef<number[]>([]);
  useEffect(() => () => timer.current.forEach(clearTimeout), []);
  const requiredMissing = def.fields.filter((f) => !f.label.includes("optional") && !values[f.key]?.trim());
  const preview = total(entityCounts(def.id)) || 120;
  const CHECKS = ["Reached the endpoint", "Authenticated with the credentials", "Read permissions verified", `Found ${preview.toLocaleString()} entities to import`];

  const runTest = () => {
    setTest("running"); setChecks(0);
    CHECKS.forEach((_, i) => timer.current.push(window.setTimeout(() => { setChecks(i + 1); if (i === CHECKS.length - 1) setTest("ok"); }, 450 * (i + 1))));
  };
  const finish = () => {
    const now = new Date().toISOString();
    const inst: Instance = { id: uid(def.id), name: name.trim() || def.name, region: region || undefined, schedule, createdAt: now, createdBy: ME, config: Object.fromEntries(def.fields.filter((f) => !f.secret).map((f) => [f.key, values[f.key] ?? ""])), enabled: true };
    const job: SyncJob = { id: uid("job"), instanceId: inst.id, startedAt: now, durationSec: 34 + Math.round(Math.random() * 90), created: preview, updated: 0, deleted: 0, status: "success" };
    patchIntegration(def.id, (s) => ({ ...s, connected: true, instances: [...s.instances, inst], jobs: [job, ...s.jobs], lastSync: now }));
    completeStep("connect");
    if (isFocus(def.id) && !addInstance) void applyWizard(def.id, values, region, schedule);
    toast(addInstance ? `Instance “${inst.name}” added` : `${def.name} connected · first sync finished`, "plug");
    onClose(); onDone?.();
  };

  return (
    <Modal open onClose={onClose} title={<span className="row" style={{ gap: 12 }}><Monogram name={def.name} color={def.color} size="sm" />{addInstance ? `Add a ${def.name} instance` : `Connect ${def.name}`}</span>}
      footer={<>
        {step === 2 && <button className="btn" onClick={() => { setStep(1); setTest("idle"); }}>Back</button>}
        <div className="spacer" />
        <button className="btn" onClick={onClose}>Cancel</button>
        {step === 1
          ? <button className="btn primary" disabled={requiredMissing.length > 0 || !name.trim()} onClick={() => setStep(2)}>Continue</button>
          : <button className="btn primary" disabled={test !== "ok"} onClick={finish}>{addInstance ? "Add instance" : "Connect and sync"}</button>}
      </>}>
      <div className="pf-steps">
        <span className={`st ${step === 1 ? "on" : ""}`}><b>{step > 1 ? <Icon name="check" size={12} /> : 1}</b>Configure</span><span className="line" />
        <span className={`st ${step === 2 ? "on" : ""}`}><b>2</b>Test connection</span><span className="line" />
        <span className="st"><b>3</b>Sync</span>
      </div>
      {step === 1 ? (
        <>
          <p className="muted small">{def.description} Credentials are stored encrypted and only used for read-only API calls.</p>
          <Field label="Instance name" hint="Shown in sync history and on entities this instance creates."><input className="input" value={name} onChange={(e) => setName(e.target.value)} /></Field>
          {def.fields.length === 0 && <div className="callout ok"><Icon name="checkCircle" size={18} /><div className="small">This feed is public. No credentials are needed.</div></div>}
          {def.fields.map((f) => (
            <Field key={f.key} label={f.label}>
              <div className="row" style={{ gap: 6 }}>
                <input className="input mono" type={f.secret && !reveal[f.key] ? "password" : "text"} autoComplete="off" placeholder={f.secret ? "••••••••••••••••" : f.placeholder} value={values[f.key] ?? ""} onChange={(e) => setValues({ ...values, [f.key]: e.target.value })} />
                {f.secret && <button type="button" className="icon-btn" aria-label={reveal[f.key] ? "Hide" : "Show"} onClick={() => setReveal({ ...reveal, [f.key]: !reveal[f.key] })}><Icon name={reveal[f.key] ? "eye" : "lock"} size={16} /></button>}
              </div>
            </Field>
          ))}
          <div className="grid g2">
            {def.regions && <Field label="Region"><Select value={region} onChange={setRegion} options={def.regions} /></Field>}
            <Field label="Sync schedule"><Seg value={schedule} onChange={setSchedule} options={[{ value: "hourly", label: "Hourly" }, { value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }]} /></Field>
          </div>
        </>
      ) : (
        <>
          <div className="kv"><dt>Instance</dt><dd>{name}</dd>{region && <><dt>Region</dt><dd>{region}</dd></>}<dt>Schedule</dt><dd style={{ textTransform: "capitalize" }}>{schedule}</dd></div>
          <div className="card flat col" style={{ padding: 14, gap: 10 }}>
            {CHECKS.map((c, i) => (
              <div key={c} className="row small" style={{ gap: 10, color: i < checks ? "var(--ink)" : "var(--ink-4)" }}>
                {i < checks ? <Icon name="checkCircle" size={16} style={{ color: "var(--low)" }} /> : test === "running" && i === checks ? <span className="pf-spin" /> : <Icon name="dot" size={16} />}
                {c}
              </div>
            ))}
          </div>
          {test === "idle" && <button className="btn primary" style={{ alignSelf: "flex-start" }} onClick={runTest}><Icon name="zap" size={16} /> Test connection</button>}
          {test === "running" && <div className="row small muted"><span className="pf-spin" /> Testing the connection…</div>}
          {test === "ok" && <div className="callout ok"><Icon name="checkCircle" size={18} /><div className="small"><b>Connection works.</b> The first sync starts when you continue.</div></div>}
          {isFocus(def.id) && <div className="xs muted">This check is simulated ({DEMO_NOTE.toLowerCase()}). After connecting, the Configuration tab tests the real {def.name} {backendBase() ? "through your backend" : "once a backend is connected"}.</div>}
        </>
      )}
    </Modal>
  );
}

/* ------------------------------------------------------------------ detail */
export function IntegrationDetailPage() {
  const { integrationId } = useParams();
  const def = defOf(integrationId ?? "");
  const state = integrationsSlice.use().find((s) => s.id === integrationId);
  const nav = useNavigate();
  if (!def || !state) {
    return (
      <div className="page">
        <PageHeader title="Integration not found" crumbs={[{ label: "Integrations", to: "/integrations" }]} />
        <Card pad><EmptyState icon="plug" title="This integration does not exist" action={<button className="btn" onClick={() => nav("/integrations")}>Back to integrations</button>} /></Card>
      </div>
    );
  }
  return <IntegrationDetail def={def} s={state} />;
}

function IntegrationDetail({ def, s }: { def: IntegrationDef; s: IntegrationState }) {
  const toast = useToast();
  const nav = useNavigate();
  const counts = useEntityCounts()[def.id] ?? {};
  const focus = isFocus(def.id) ? def.id : null;
  const [tab, setTab] = useState<"config" | "overview" | "instances" | "jobs" | "settings">(focus ? "config" : "overview");
  const [testing, setTesting] = useState(false);
  const [testRes, setTestRes] = useState<ActionResult | null>(null);
  const runHeaderTest = async () => {
    if (!focus) return;
    setTesting(true);
    const r = await testConnection(focus);
    setTesting(false); setTestRes(r);
    if (focus === "teams" && r.ok) focusConfigSlice.set((c) => ({ ...c, teams: { ...c.teams, sent: [{ id: uid("tm"), at: r.at, event: "test" as const, title: "Test: TelecomSec connection check", mode: r.demo ? "demo" as const : "backend" as const, ok: true, detail: r.detail }, ...c.teams.sent].slice(0, 50) } }));
    toast(r.ok ? `${def.name}: ${focus === "teams" ? "test message sent" : "connection works"}${r.demo ? " (simulated)" : ""}` : `${def.name}: ${r.detail}`, r.ok ? "checkCircle" : "info");
  };
  const [wizard, setWizard] = useState<"connect" | "instance" | null>(null);
  const [disconnect, setDisconnect] = useState(false);
  const [removeInst, setRemoveInst] = useState<Instance | null>(null);
  const [sync, setSync] = useState<{ p: number; inst: string } | null>(null);
  const [settings, setSettings] = useState(s.settings);
  const iv = useRef<number>();
  useEffect(() => () => { clearInterval(iv.current); clearTimeout(iv.current); }, []);
  useEffect(() => setSettings(s.settings), [s.settings]);

  const startSync = async (instanceId?: string) => {
    const inst = instanceId ?? s.instances.find((i) => i.enabled)?.id ?? s.instances[0]?.id;
    if (!inst || sync) return;
    if (focus && backendBase() && BACKEND_ROUTES[focus].sync) {
      setSync({ p: 35, inst });
      const r = await backendSync(focus, inst);
      setSync(null);
      if (r) toast(r.error ? `${def.name} sync failed: ${r.error}` : `${def.name} sync finished through the backend · ${r.job.created} created, ${r.job.updated} updated`, r.error ? "info" : "refresh");
      return;
    }
    const started = Date.now();
    let p = 0;
    setSync({ p: 0, inst });
    clearInterval(iv.current);
    iv.current = window.setInterval(() => {
      p = Math.min(100, p + 6 + Math.random() * 12);
      setSync({ p, inst });
      if (p < 100) return;
      clearInterval(iv.current);
      const ent = total(counts) || 100;
      const job: SyncJob = { id: uid("job"), instanceId: inst, startedAt: new Date(started).toISOString(), durationSec: Math.max(3, Math.round((Date.now() - started) / 1000)), created: Math.round(Math.random() * 12), updated: Math.round(ent * (0.3 + Math.random() * 0.4)), deleted: Math.round(Math.random() * 4), status: "success", message: focus ? DEMO_NOTE : undefined };
      patchIntegration(def.id, (x) => ({ ...x, jobs: [job, ...x.jobs], lastSync: new Date().toISOString() }));
      iv.current = window.setTimeout(() => { setSync(null); toast(`${def.name} sync finished · ${job.updated.toLocaleString()} entities updated${focus ? " (demo mode)" : ""}`, "refresh"); }, 400);
    }, 260);
  };

  const instName = (id: string) => s.instances.find((i) => i.id === id)?.name ?? "Removed instance";
  const jobs = s.jobs;
  const okRate = jobs.length ? Math.round((jobs.filter((j) => j.status === "success").length / jobs.length) * 100) : 0;
  const maxCount = Math.max(1, ...Object.values(counts));

  const jobCols: Column<SyncJob>[] = [
    { key: "time", header: "Started", sort: (j) => j.startedAt, render: (j) => <span title={fmtDate(j.startedAt)}>{ago(j.startedAt)}</span> },
    { key: "inst", header: "Instance", render: (j) => <span className="muted">{instName(j.instanceId)}</span> },
    { key: "dur", header: "Duration", sort: (j) => j.durationSec, render: (j) => <span className="mono small">{fmtDur(j.durationSec)}</span> },
    { key: "c", header: "Created", align: "right", sort: (j) => j.created, render: (j) => <span className="num" style={{ color: j.created ? "var(--low)" : "var(--ink-4)" }}>+{j.created}</span> },
    { key: "u", header: "Updated", align: "right", sort: (j) => j.updated, render: (j) => <span className="num">{j.updated.toLocaleString()}</span> },
    { key: "d", header: "Deleted", align: "right", sort: (j) => j.deleted, render: (j) => <span className="num" style={{ color: j.deleted ? "var(--crit)" : "var(--ink-4)" }}>−{j.deleted}</span> },
    { key: "st", header: "Status", sort: (j) => j.status, render: (j) => (
      <span className="row" style={{ gap: 6 }}>
        <Badge tone={j.status === "success" ? "low" : j.status === "partial" ? "med" : "crit"}>{j.status === "success" ? "Success" : j.status === "partial" ? "Partial" : "Failed"}</Badge>
        {j.message && <span className="xs muted ellipsis" style={{ maxWidth: 240 }}>{j.message}</span>}
      </span>
    ) },
  ];

  return (
    <div className="page pf-page">
      <PageHeader title={def.name} crumbs={[{ label: "Integrations", to: "/integrations" }]} actions={s.connected ? <>
        {!focus && <button className="btn" onClick={() => setWizard("instance")}><Icon name="plus" size={16} /> Add instance</button>}
        {focus && <button className="btn" disabled={testing} onClick={runHeaderTest}>{testing ? <span className="pf-spin" /> : <Icon name={focus === "teams" ? "send" : "zap"} size={16} />} {focus === "teams" ? "Send test message" : "Test connection"}</button>}
        {focus !== "teams" && <button className="btn primary" disabled={!!sync} onClick={() => void startSync()}>{sync ? <span className="pf-spin" style={{ borderTopColor: "var(--primary-ink)" }} /> : <Icon name="refresh" size={16} />} Sync now</button>}
        <RowMenu items={[
          { label: "Copy job history as CSV", icon: "copy", onClick: async () => { const ok = await copyText(toCsv(jobs.map((j) => ({ started: j.startedAt, instance: instName(j.instanceId), durationSec: j.durationSec, created: j.created, updated: j.updated, deleted: j.deleted, status: j.status, message: j.message ?? "" })))); toast(ok ? "Copied job history" : "Clipboard is not available here", ok ? "copy" : "info"); } },
          ...(focus ? [{ label: "Add instance", icon: "plus" as const, onClick: () => setWizard("instance") }] : []),
          { sep: true, label: "" },
          { label: "Disconnect", icon: "x", danger: true, onClick: () => setDisconnect(true) },
        ]} />
      </> : <button className="btn primary" onClick={() => setWizard("connect")}><Icon name="plus" size={16} /> Connect {def.name}</button>} />

      <Card pad>
        <div className="row" style={{ gap: 16, alignItems: "flex-start", flexWrap: "wrap" }}>
          <Monogram name={def.name} color={def.color} size="lg" />
          <div className="grow" style={{ minWidth: 240 }}>
            <div className="row wrap" style={{ gap: 10 }}><h2 style={{ fontSize: 20 }}>{def.name}</h2>{s.connected ? <Badge tone="low"><StatusDot color="var(--low)" /> Connected</Badge> : <Badge outline>Not connected</Badge>}{focus && <ModeBadge />}</div>
            <p className="muted" style={{ marginTop: 4 }}>{def.description}</p>
            <div className="row wrap" style={{ gap: 6, marginTop: 10 }}><Tag>{def.category}</Tag><Tag>{def.vendor}</Tag>{def.classes.map((c) => <Tag key={c} className="class">{c}</Tag>)}</div>
          </div>
          {s.connected && (
            <div className="grid g4" style={{ gap: 10, minWidth: 0, flex: "1 1 420px" }}>
              {[["Entities", compact(total(counts))], ["Instances", s.instances.length], ["Last sync", s.lastSync ? ago(s.lastSync) : "Never"], ["Success rate", `${okRate}%`]].map(([l, v]) => (
                <div key={String(l)} className="card flat" style={{ padding: "10px 12px" }}><div className="strong num" style={{ fontSize: 18 }}>{v}</div><div className="xs muted">{l}</div></div>
              ))}
            </div>
          )}
        </div>
        {sync && (
          <div className="col" style={{ gap: 6, marginTop: 16 }}>
            <div className="row small"><span className="pf-spin" /> <span className="grow">Syncing {instName(sync.inst)}… {sync.p < 30 ? "fetching entities" : sync.p < 70 ? "normalizing and deduplicating" : "updating the graph"}</span><span className="num muted">{Math.round(sync.p)}%</span></div>
            <Progress value={sync.p} color="var(--ink)" />
          </div>
        )}
        {testRes && (
          <div className={`pf-result ${testRes.ok ? "ok" : "fail"}`} style={{ marginTop: 14 }} role="status">
            <Icon name={testRes.ok ? "checkCircle" : "triangle"} size={18} style={{ color: testRes.ok ? "var(--low)" : "var(--crit)", flex: "none", marginTop: 1 }} />
            <div className="txt grow"><div className="strong">{testRes.ok ? (focus === "teams" ? "Test message posted" : "Connection works") : "Connection failed"}{testRes.demo && <span className="pf-mode demo" style={{ marginLeft: 8, height: 20 }}>Simulated</span>}</div><div className="muted">{testRes.detail}</div></div>
            <button className="icon-btn sm" aria-label="Dismiss" onClick={() => setTestRes(null)}><Icon name="x" size={14} /></button>
          </div>
        )}
      </Card>

      {!s.connected ? (
        <Card pad><EmptyState icon="plug" title={`${def.name} is not connected`} body={`Connect it to import ${def.classes.join(", ")} entities on a schedule.`} action={<button className="btn primary" onClick={() => setWizard("connect")}>Connect {def.name}</button>} /></Card>
      ) : (
        <>
          <Tabs value={tab} onChange={setTab} tabs={[...(focus ? [{ value: "config" as const, label: "Configuration" }] : []), { value: "overview", label: "Overview" }, { value: "instances", label: "Instances", count: s.instances.length }, { value: "jobs", label: "Sync jobs", count: jobs.length }, { value: "settings", label: "Settings" }]} />
          {tab === "config" && focus && <FocusConfigPanel id={focus} />}
          {tab === "overview" && (
            <div className="grid g2">
              <Card title="Entities by class" sub="What this integration contributes to the unified graph">
                {Object.keys(counts).length === 0 && <div className="muted small">No entities yet.</div>}
                <div className="col" style={{ gap: 12 }}>
                  {Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([cls, n]) => (
                    <div key={cls} className="col" style={{ gap: 4 }}>
                      <div className="row small"><span className="grow strong">{cls}</span><span className="num">{n.toLocaleString()}</span></div>
                      <Progress value={(n / maxCount) * 100} color={def.color} />
                    </div>
                  ))}
                </div>
              </Card>
              <Card title="Recent sync jobs" actions={<button className="btn sm ghost" onClick={() => setTab("jobs")}>All jobs <Icon name="arrowRight" size={14} /></button>}>
                {jobs.slice(0, 6).map((j) => (
                  <div key={j.id} className="row small" style={{ padding: "8px 0", borderBottom: "1px solid var(--line)", gap: 10 }}>
                    <StatusDot color={j.status === "success" ? "var(--low)" : j.status === "partial" ? "var(--med)" : "var(--crit)"} />
                    <span className="grow ellipsis">{instName(j.instanceId)}</span>
                    <span className="muted num">+{j.created} · ~{j.updated} · −{j.deleted}</span>
                    <span className="faint" style={{ minWidth: 90, textAlign: "right" }}>{ago(j.startedAt)}</span>
                  </div>
                ))}
                {!jobs.length && <div className="muted small">No sync jobs yet.</div>}
              </Card>
            </div>
          )}
          {tab === "instances" && (
            <div className="card flat" style={{ overflowX: "auto" }}>
              <table className="tbl" style={{ minWidth: 820 }}>
                <thead><tr><th>Instance</th><th>Region</th><th>Schedule</th><th>Created</th><th>Last job</th><th>Enabled</th><th /></tr></thead>
                <tbody>
                  {s.instances.map((i) => {
                    const last = jobs.find((j) => j.instanceId === i.id);
                    return (
                      <tr key={i.id}>
                        <td style={{ maxWidth: 280 }}><div className="strong ellipsis" title={i.name}>{i.name}</div><div className="xs muted mono ellipsis" title={Object.values(i.config).filter(Boolean)[0] ?? i.id}>{Object.values(i.config).filter(Boolean)[0] ?? i.id}</div></td>
                        <td>{i.region ?? <span className="faint">—</span>}</td>
                        <td><Select size="sm" style={{ width: 120 }} value={i.schedule} onChange={(v) => { patchIntegration(def.id, (x) => ({ ...x, instances: x.instances.map((y) => y.id === i.id ? { ...y, schedule: v as Instance["schedule"] } : y) })); toast(`Schedule set to ${v}`); }} options={[{ value: "hourly", label: "Hourly" }, { value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }, { value: "manual", label: "Manual" }]} /></td>
                        <td className="muted">{fmtDate(i.createdAt)} · {personName(i.createdBy)}</td>
                        <td>{last ? <span className="row" style={{ gap: 6 }}><StatusDot color={last.status === "failed" ? "var(--crit)" : "var(--low)"} />{ago(last.startedAt)}</span> : <span className="faint">Never</span>}</td>
                        <td><Toggle on={i.enabled} label={`Enable ${i.name}`} onChange={(v) => { patchIntegration(def.id, (x) => ({ ...x, instances: x.instances.map((y) => y.id === i.id ? { ...y, enabled: v } : y) })); toast(v ? "Instance enabled" : "Instance paused"); }} /></td>
                        <td style={{ textAlign: "right" }}>
                          <span className="row" style={{ gap: 4, justifyContent: "flex-end" }}>
                            <button className="btn sm" disabled={!!sync || !i.enabled} onClick={() => startSync(i.id)}><Icon name="refresh" size={12} /> Sync</button>
                            <button className="icon-btn sm" aria-label="Remove instance" onClick={() => setRemoveInst(i)}><Icon name="trash" size={14} /></button>
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {tab === "jobs" && <DataTable rows={jobs} columns={jobCols} rowKey={(j) => j.id} pageSize={15} initialSort={{ key: "time", dir: "desc" }} />}
          {tab === "settings" && (
            <Card pad style={{ maxWidth: 760 }}>
              <div className="col" style={{ gap: 18 }}>
                {([
                  ["ingestInformational", "Ingest informational findings", "Import findings with no CVSS score or an informational severity."],
                  ["autoClose", "Close findings the source no longer reports", "When a finding disappears from two consecutive syncs it is marked fixed."],
                  ["ownershipFromTags", "Derive ownership from source tags", "Map owner and team tags from the source onto org units."],
                ] as const).map(([k, label, hint]) => (
                  <div key={k} className="row" style={{ gap: 16, alignItems: "flex-start" }}>
                    <div className="grow"><div className="strong">{label}</div><div className="small muted">{hint}</div></div>
                    <Toggle on={settings[k]} label={label} onChange={(v) => setSettings({ ...settings, [k]: v })} />
                  </div>
                ))}
                <Field label="Tag prefix" hint="Added to every entity this integration creates, e.g. tenable:repo=core."><input className="input" style={{ maxWidth: 320 }} value={settings.tagPrefix} onChange={(e) => setSettings({ ...settings, tagPrefix: e.target.value })} /></Field>
                <div className="row"><div className="spacer" />
                  <button className="btn" disabled={JSON.stringify(settings) === JSON.stringify(s.settings)} onClick={() => setSettings(s.settings)}>Discard</button>
                  <button className="btn primary" disabled={JSON.stringify(settings) === JSON.stringify(s.settings)} onClick={() => { patchIntegration(def.id, (x) => ({ ...x, settings })); toast("Settings saved"); }}>Save settings</button>
                </div>
              </div>
            </Card>
          )}
          {tab === "settings" && (def.id === "tenable-io" || def.id === "tenable-sc") && <TargetedScanSettingsCard source={def.id === "tenable-io" ? "tenable_io" : "tenable_sc"} />}
        </>
      )}

      {wizard && <ConnectWizard def={def} addInstance={wizard === "instance"} onClose={() => setWizard(null)} />}
      <ConfirmDialog open={disconnect} onClose={() => setDisconnect(false)} danger confirmLabel="Disconnect" title={`Disconnect ${def.name}?`}
        body={<>Scheduled syncs stop and the {s.instances.length} instance{s.instances.length === 1 ? "" : "s"} and their credentials are removed. Entities already imported stay until they age out.</>}
        onConfirm={() => { clearInterval(iv.current); setSync(null); patchIntegration(def.id, (x) => ({ ...x, connected: false, instances: [], jobs: [], lastSync: undefined })); toast(`${def.name} disconnected`, "x"); nav("/integrations"); }} />
      <ConfirmDialog open={!!removeInst} onClose={() => setRemoveInst(null)} danger confirmLabel="Remove instance" title="Remove this instance?"
        body={<>“{removeInst?.name}” stops syncing and its credentials are deleted.{s.instances.length === 1 ? " This is the last instance, so the integration is disconnected." : ""}</>}
        onConfirm={() => {
          if (!removeInst) return;
          patchIntegration(def.id, (x) => { const inst = x.instances.filter((y) => y.id !== removeInst.id); return { ...x, instances: inst, connected: inst.length > 0, jobs: inst.length ? x.jobs : [], lastSync: inst.length ? x.lastSync : undefined }; });
          toast("Instance removed", "trash");
        }} />
    </div>
  );
}
