/**
 * Scans: live console (running jobs + per-seed tasks), run history with per-run detail, schedule, scan policies,
 * command artifacts, engine failures and imports of other scanners' results.
 */
import { useMemo, useState } from "react";
import { useSearchParams, useNavigate } from "react-router-dom";
import { PageHeader, DataTable, Drawer, Tabs, ConfirmDialog, SearchInput, Spinner, useToast, Progress, copyText, Seg, Toggle, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { SCHEDULES, scheduleLabel, lobName, PHASES, type EaScan, type EngineFailure, type PhaseKey, type EaTarget } from "../../data/easm";
import { reloadRemote } from "../../live/easm";
import { useColl, useEaMode, emptyNote } from "./store";
import { EaFrame } from "./frame";
import { MiniPhases, LogView, EaMenu, CopyMenu, ESelect, dateTime, fmtN, Cell, cap, LobTag } from "./common";
import { cancelScan, retryFailure, editTarget, startScan } from "./actions";
import { PolicyEditor, DeepProfiles } from "./scanpolicy";
import { ScanModal } from "./seeds";
import { ScanConsole, type SrvArtifact } from "./scanconsole";
import { ScanArtifacts, CmdTable, fromSrv, type Cmd } from "./scanartifacts";
import { ImportPanel } from "./Import";
import { OpsStats, FilterChips, Ago, useSrv, useServerSettings, saveServerSettings } from "./opsKit";

type Tab = "console" | "history" | "schedule" | "policies" | "artifacts" | "failures" | "import";
const TABS: Tab[] = ["console", "history", "schedule", "policies", "artifacts", "failures", "import"];
const STATUS_TONE: Record<EaScan["status"], string> = { running: "info", queued: "", completed: "live", failed: "bad", cancelled: "" };
const dur = (ms?: number) => (ms === undefined || Number.isNaN(ms) ? "—" : ms < 1000 ? `${Math.round(ms)} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : ms < 3600000 ? `${Math.floor(ms / 60000)} m ${Math.round((ms % 60000) / 1000)} s` : `${Math.floor(ms / 3600000)} h ${Math.round((ms % 3600000) / 60000)} m`);
const scanDur = (s: EaScan) => (s.finishedAt ? new Date(s.finishedAt).getTime() - new Date(s.startedAt).getTime() : s.status === "running" ? Date.now() - new Date(s.startedAt).getTime() : undefined);
type ChipDef = { key: string; label: string; clear: () => void };

export function ScansPage() {
  const [sp, setSp] = useSearchParams();
  const raw = sp.get("tab");
  const tab: Tab = raw === "runs" ? "history" : TABS.find((t) => t === raw) ?? "console";
  const scans = useColl("scans");
  const failures = useColl("failures").rows;
  const [newScan, setNewScan] = useState(sp.get("new") === "1");
  const setTab = (t: Tab) => setSp(t === "console" ? {} : { tab: t });
  const open = sp.get("scan");
  const shown = open ? scans.rows.find((s) => s.id === open || String(s.num) === open) : undefined;
  const running = scans.rows.filter((s) => s.status === "running" || s.status === "queued").length;
  return (
    <EaFrame wide>
      <PageHeader title="Scans" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Scans" }]} actions={<>
        <CopyMenu what="scan runs" rows={() => scans.rows.map((s) => ({ id: s.num, scope: s.scope, mode: s.mode, deep: s.deep, status: s.status, trigger: s.trigger, policy: s.policy, started: s.startedAt, finished: s.finishedAt ?? "", hosts_up: s.ipsUp, hosts_total: s.ipsTotal, ports: s.portsFound, findings: s.vulnsFound, changes: s.changes }))} />
        <button className="btn primary" onClick={() => setNewScan(true)}><Icon name="play" size={15} />New scan</button>
      </>} />
      <Tabs value={tab} onChange={setTab} tabs={[
        { value: "console", label: "Console", count: running || undefined },
        { value: "history", label: "History", count: scans.rows.length },
        { value: "schedule", label: "Schedule" },
        { value: "policies", label: "Scan policies" },
        { value: "artifacts", label: "Artifacts" },
        { value: "failures", label: "Engine failures", count: failures.filter((f) => f.status !== "resolved").length },
        { value: "import", label: "Import results" },
      ]} />
      {tab === "console" && <ScanConsole />}
      {tab === "history" && <History rows={scans.rows} loading={scans.loading} error={scans.error} onOpen={(s) => setSp({ tab: "history", scan: s.id })} />}
      {tab === "schedule" && <Schedule />}
      {tab === "policies" && <Policies />}
      {tab === "artifacts" && <ScanArtifacts />}
      {tab === "failures" && <Failures />}
      {tab === "import" && <ImportPanel />}
      {newScan && <ScanModal target={null} onClose={() => setNewScan(false)} />}
      <ScanDrawer scan={shown} onClose={() => { sp.delete("scan"); setSp(sp); }} />
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- history */
function History({ rows, loading, error, onOpen }: { rows: EaScan[]; loading: boolean; error?: string; onOpen: (s: EaScan) => void }) {
  const toast = useToast();
  const remote = useEaMode() === "remote";
  const targets = useColl("targets").rows;
  const [status, setStatus] = useState("");
  const [trigger, setTrigger] = useState("");
  const [mode, setMode] = useState("");
  const [seed, setSeed] = useState("");
  const [q, setQ] = useState("");
  const [cancel, setCancel] = useState<EaScan | null>(null);
  const list = useMemo(() => rows.filter((s) => (!status || s.status === status || (status === "running" && s.status === "queued")) && (!trigger || s.trigger === trigger) && (!mode || s.mode === mode) && (!seed || s.targetId === seed)
    && (!q || `${s.scope} ${s.num} ${s.trigger} ${s.message}`.toLowerCase().includes(q.toLowerCase()))), [rows, status, trigger, mode, seed, q]);
  const cnt = (st: EaScan["status"]) => rows.filter((s) => s.status === st).length;
  const done = rows.filter((s) => s.finishedAt);
  const avg = done.length ? done.reduce((n, s) => n + (scanDur(s) ?? 0), 0) / done.length : undefined;
  const tgt = (id?: string) => targets.find((t) => t.id === id);
  const cols: Column<EaScan>[] = [
    { key: "num", header: "Run", sort: (s) => s.num, width: 70, render: (s) => <span className="mono">#{s.num}</span> },
    { key: "scope", header: "Scope", sort: (s) => s.scope, width: 240, render: (s) => <Cell title={s.scope} sub={tgt(s.targetId)?.label}><span className="mono">{s.scope}</span></Cell> },
    { key: "mode", header: "Mode", sort: (s) => s.mode, render: (s) => <span className="tag">{s.mode}{s.deep ? " + deep" : ""}</span> },
    { key: "status", header: "Status", sort: (s) => s.status, render: (s) => <span className={`ea-pill ${STATUS_TONE[s.status]}`} title={s.message}>{s.status === "running" && <span className="ea-pulse" />}{cap(s.status)}</span> },
    { key: "prog", header: "Pipeline", width: 170, render: (s) => (s.status === "running" || s.status === "queued") ? <Progress value={s.progress} /> : <MiniPhases phases={s.phases} /> },
    { key: "trigger", header: "Trigger", sort: (s) => s.trigger, render: (s) => <span className="small">{cap(s.trigger)}{s.policy === "weekly" ? " · weekly policy" : ""}</span> },
    { key: "up", header: "Hosts up", align: "right", sort: (s) => s.ipsUp, render: (s) => <span className="mono small">{fmtN(s.ipsUp)}<span className="faint">/{fmtN(s.ipsTotal)}</span></span> },
    { key: "ports", header: "Ports", align: "right", sort: (s) => s.portsFound, render: (s) => <span className="mono small">{fmtN(s.portsFound)}</span> },
    { key: "vulns", header: "Findings", align: "right", sort: (s) => s.vulnsFound, render: (s) => <span className="mono small">{fmtN(s.vulnsFound)}</span> },
    { key: "chg", header: "Changes", align: "right", sort: (s) => s.changes, render: (s) => <span className="mono small">{fmtN(s.changes)}</span> },
    { key: "start", header: "Started", sort: (s) => s.startedAt, render: (s) => <Cell sub={dur(scanDur(s))}><Ago at={s.startedAt} /></Cell> },
    { key: "act", header: "", width: 44, render: (s) => <EaMenu items={[
      { label: "Open run", icon: "eye", onClick: () => onOpen(s) },
      { label: "Re-run this scope", icon: "play", disabled: !s.targetId, onClick: async () => { const r = await startScan({ targetId: s.targetId, mode: s.mode, deep: s.deep }); toast(r.message, r.ok ? "play" : "alert"); } },
      { label: "Cancel run", icon: "x", danger: true, disabled: !(s.status === "running" || s.status === "queued"), onClick: () => setCancel(s) },
    ]} /> },
  ];
  const chips = [
    q && { key: "q", label: `Text: ${q}`, clear: () => setQ("") },
    status && { key: "s", label: `Status: ${status}`, clear: () => setStatus("") },
    trigger && { key: "t", label: `Trigger: ${trigger}`, clear: () => setTrigger("") },
    mode && { key: "m", label: `Mode: ${mode}`, clear: () => setMode("") },
    seed && { key: "seed", label: `Seed: ${tgt(seed)?.label ?? seed}`, clear: () => setSeed("") },
  ].filter(Boolean) as ChipDef[];
  const facet = (v: string) => () => setStatus(status === v ? "" : v);
  return (
    <div className="col" style={{ gap: 12 }}>
      <OpsStats items={[
        { key: "all", label: "Runs", value: fmtN(rows.length), sub: remote ? "most recent kept in scan status" : "in this workspace", icon: "list", active: !status, onClick: () => setStatus("") },
        { key: "ok", label: "Completed", value: fmtN(cnt("completed")), tone: "good", icon: "checkCircle", active: status === "completed", onClick: facet("completed") },
        { key: "fail", label: "Failed", value: fmtN(cnt("failed")), tone: cnt("failed") ? "crit" : undefined, icon: "alert", active: status === "failed", onClick: facet("failed") },
        { key: "cxl", label: "Cancelled", value: fmtN(cnt("cancelled")), icon: "x", active: status === "cancelled", onClick: facet("cancelled") },
        { key: "run", label: "Running", value: fmtN(cnt("running") + cnt("queued")), tone: cnt("running") ? "accent" : undefined, icon: "activity", active: status === "running", onClick: facet("running") },
        { key: "avg", label: "Average duration", value: dur(avg), sub: `${fmtN(rows.reduce((n, s) => n + s.vulnsFound, 0))} findings across runs`, icon: "clock" },
      ]} />
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search scope, run # or message" />
        <ESelect value={status} onChange={setStatus} placeholder="Any status" options={["running", "queued", "completed", "failed", "cancelled"].map((v) => ({ value: v, label: cap(v) }))} />
        <ESelect value={trigger} onChange={setTrigger} placeholder="Any trigger" options={["manual", "schedule", "seed-added", "weekly", "remote"].map((v) => ({ value: v, label: cap(v) }))} />
        <ESelect value={mode} onChange={setMode} placeholder="Any mode" options={[...new Set(rows.map((s) => s.mode as string))].map((v) => ({ value: v, label: cap(v) }))} />
        <ESelect value={seed} onChange={setSeed} placeholder="Any seed" options={targets.map((t) => ({ value: t.id, label: t.label }))} style={{ maxWidth: 200 }} />
        {loading && <span className="inline-loading"><Spinner size="sm" />Loading…</span>}
        <span className="spacer" />
        {remote && <button className="btn sm" onClick={() => reloadRemote("scans")}><Icon name="refresh" size={13} />Refresh</button>}
        <CopyMenu what="filtered runs" rows={() => list.map((s) => ({ id: s.num, scope: s.scope, seed: tgt(s.targetId)?.label ?? "", mode: s.mode, status: s.status, trigger: s.trigger, started: s.startedAt, finished: s.finishedAt ?? "", hosts_up: s.ipsUp, ports: s.portsFound, findings: s.vulnsFound, changes: s.changes, message: s.message }))} />
      </div>
      <FilterChips chips={chips} onClear={() => { setQ(""); setStatus(""); setTrigger(""); setMode(""); setSeed(""); }} />
      {error && <div className="callout warn small"><Icon name="alert" size={14} /> Scan history did not load: {error}</div>}
      <DataTable rows={list} columns={cols} rowKey={(s) => s.id} onRowClick={onOpen} initialSort={{ key: "start", dir: "desc" }}
        empty={<div className="ea-empty-sm">{rows.length ? "No run matches these filters." : emptyNote({ loading, error }, "No scans yet. Start one with New scan.")}</div>} />
      {remote && rows.length >= 20 && <div className="small muted">The server returns the 20 most recent runs here. Older runs with recorded commands are listed under Artifacts.</div>}
      <ConfirmDialog open={!!cancel} title="Cancel scan?" danger confirmLabel="Cancel scan" onClose={() => setCancel(null)}
        body={<>Stops run #{cancel?.num} ({cancel?.scope}). Results gathered so far are kept; ports not re-seen are not closed by a cancelled run.</>}
        onConfirm={async () => { if (!cancel) return; const r = await cancelScan(cancel.id); toast(r.message, r.ok ? "x" : "alert"); }} />
    </div>
  );
}

/* ---------------------------------------------------------------- per-run detail */
interface SrvScanTargets { scan_id: number; run_status?: string; scope?: string; targets: { id: number; label: string; value: string; kind?: string; hosts_up: number; ports: number; vulns: number; failures: number; status: "ok" | "partial" | "error" }[] }

function ScanDrawer({ scan, onClose }: { scan?: EaScan; onClose: () => void }) {
  const toast = useToast();
  const nav = useNavigate();
  const [, setSp] = useSearchParams();
  const remote = useEaMode() === "remote";
  const live = !!scan?.id.startsWith("job-");
  const sid = scan && remote && !live ? scan.num : null;
  const tg = useSrv<SrvScanTargets>(sid ? `/scan/${sid}/targets` : null);
  const arts = useSrv<{ rows: SrvArtifact[] }>(sid ? `/scan/artifacts?scan_id=${sid}&limit=500` : null);
  const [tab, setTab] = useState<"overview" | "targets" | "commands" | "logs">("overview");
  const [phase, setPhase] = useState<PhaseKey | "">("");
  const hosts = useColl("hosts").rows;
  const failures = useColl("failures").rows;
  if (!scan) return <Drawer open={false} onClose={onClose} title="">{null}</Drawer>;
  const cmds: Cmd[] = remote ? (arts.data?.rows ?? []).map(fromSrv) : scan.artifacts.map((a) => ({ id: a.id, phase: a.phase, tool: a.tool, command: a.command, exit: a.exitCode, ms: a.durationMs, bytes: a.bytesOut, truncated: a.truncated, timedOut: a.timedOut, output: a.output, ip: a.ip, at: scan.startedAt }));
  const fails = failures.filter((f) => f.scanId === String(scan.num) || f.scanId === scan.id);
  const demoTargets = hosts.filter((h) => h.targetId === scan.targetId && h.up).slice(0, 100);
  const running = scan.status === "running" || scan.status === "queued";
  return (
    <Drawer open onClose={onClose} wide title={<>Run #{scan.num} · <span className="mono">{scan.scope}</span></>}
      sub={<span className="row wrap" style={{ gap: 6 }}><span className={`ea-pill ${STATUS_TONE[scan.status]}`}>{cap(scan.status)}</span><span>{scan.mode}{scan.deep ? " + deep" : ""} · {scan.policy === "weekly" ? "weekly" : "on-demand"} policy · {scan.trigger}</span><span title={dateTime(scan.startedAt)}>· started <Ago at={scan.startedAt} /></span></span>}
      actions={<>
        {running && <button className="btn danger" onClick={async () => { const r = await cancelScan(scan.id); toast(r.message, r.ok ? "x" : "alert"); }}><Icon name="x" size={14} />Cancel</button>}
        {live && <button className="btn" onClick={() => setSp({ tab: "artifacts", job: scan.id.slice(4) })}><Icon name="terminal" size={14} />Live commands</button>}
        {!running && scan.targetId && <button className="btn" onClick={async () => { const r = await startScan({ targetId: scan.targetId, mode: scan.mode, deep: scan.deep }); toast(r.message, r.ok ? "play" : "alert"); }}><Icon name="play" size={14} />Re-run</button>}
        <button className="btn" onClick={() => nav(`/easm/assets?q=${encodeURIComponent(scan.scope)}`)}><Icon name="server" size={14} />Assets</button>
        <button className="btn" onClick={() => { void copyText(JSON.stringify({ ...scan, artifacts: undefined, logs: undefined }, null, 2)); toast("Run copied as JSON", "copy"); }}><Icon name="copy" size={14} />Copy JSON</button>
      </>}>
      <div className="ea-mini" style={{ gridTemplateColumns: "repeat(6, minmax(0, 1fr))" }}>
        <div><div className="n">{scan.progress}%</div><div className="l">Progress</div></div>
        <div><div className="n">{fmtN(scan.ipsUp)}<span className="faint">/{fmtN(scan.ipsTotal)}</span></div><div className="l">Hosts up</div></div>
        <div><div className="n">{fmtN(scan.portsFound)}</div><div className="l">Open ports</div></div>
        <div><div className="n">{fmtN(scan.vulnsFound)}</div><div className="l">Findings</div></div>
        <div><div className="n">{fmtN(scan.changes)}</div><div className="l">Changes</div></div>
        <div><div className="n">{dur(scanDur(scan))}</div><div className="l">Duration</div></div>
      </div>
      {scan.message && <div className={`callout ${scan.status === "failed" ? "warn" : "info"} small`}><Icon name={scan.status === "failed" ? "alert" : "info"} size={14} /> {scan.message}</div>}
      {live && <div className="small muted">This run is still in progress. The Console tab shows its live phase timeline and what it has found so far.</div>}
      <Tabs value={tab} onChange={setTab} tabs={[
        { value: "overview", label: "Pipeline" },
        { value: "targets", label: "Targets", count: remote ? tg.data?.targets.length : demoTargets.length },
        { value: "commands", label: "Commands", count: remote ? arts.data?.rows.length : cmds.length },
        ...(!remote ? [{ value: "logs" as const, label: "Logs", count: scan.logs.length }] : []),
      ]} />
      {tab === "overview" && (
        <div className="col" style={{ gap: 8 }}>
          {remote ? (
            <div className="small muted">Per-phase timings are shown while a run is live (Console tab). For a finished run, the commands it ran and the per-target results are the durable record.</div>
          ) : scan.phases.map((p, i) => {
            const def = PHASES.find((x) => x.key === p.key);
            return (
              <div key={p.key} className={`ea-phase-row s-${p.status}`}>
                <span className="ea-phase-n">{i + 1}</span>
                <div className="grow minw0">
                  <div className="row"><b>{p.label}</b><span className={`ea-pill ${p.status === "done" ? "live" : p.status === "running" ? "info" : p.status === "failed" ? "bad" : ""}`}>{p.status}</span><span className="spacer" /><span className="small muted">{dur(p.durationMs)}{p.found !== undefined ? ` · ${p.found} found` : ""}</span></div>
                  <div className="small muted">{def?.what}</div>
                  <div className="row wrap" style={{ gap: 4, marginTop: 4 }}>{p.engines.map((e) => { const sk = scan.skipped.find((s) => s.engine === e); return <span key={e} className={`tag ${sk ? "ea-strike" : ""}`} title={sk?.reason}>{e}</span>; })}</div>
                </div>
                <button className="btn sm ghost" onClick={() => { setPhase(p.key); setTab("logs"); }}>Logs</button>
              </div>
            );
          })}
          {scan.skipped.length > 0 && <div className="callout warn"><Icon name="alert" size={16} /><div className="small"><b>Skipped engines</b>: their coverage is missing from this run.<ul style={{ margin: "4px 0 0 16px", padding: 0 }}>{scan.skipped.map((s) => <li key={s.engine}><span className="mono">{s.engine}</span>: {s.reason}</li>)}</ul></div></div>}
          {fails.length > 0 && (
            <div className="card"><div className="card-head"><h3>Engine failures in this run</h3><span className="ea-pill bad">{fails.length}</span></div><div className="card-body" style={{ padding: 0 }}>
              <table className="tbl"><tbody>{fails.slice(0, 20).map((f) => <tr key={f.id}><td><span className="tag">{f.engine}</span></td><td className="mono small">{f.ip}</td><td className="small ellipsis" style={{ maxWidth: 320 }} title={f.error}>{f.error}</td><td style={{ textAlign: "right" }}><button className="btn sm" disabled={f.status !== "failed"} onClick={async () => { const r = await retryFailure(f.id); toast(r.message, r.ok ? "refresh" : "alert"); }}>Retry</button></td></tr>)}</tbody></table>
            </div></div>
          )}
        </div>
      )}
      {tab === "targets" && (remote ? (
        live ? <div className="ea-empty-sm">Targets are listed once the run finishes.</div>
          : tg.loading && !tg.data ? <div className="ea-empty-sm"><Spinner size="sm" /> Loading targets…</div>
          : tg.error ? <div className="callout warn small">Could not load targets: {tg.error}</div>
          : <table className="tbl"><thead><tr><th>Target</th><th>Kind</th><th style={{ textAlign: "right" }}>Hosts up</th><th style={{ textAlign: "right" }}>Ports</th><th style={{ textAlign: "right" }}>Findings</th><th style={{ textAlign: "right" }}>Failures</th><th>Result</th></tr></thead>
            <tbody>{(tg.data?.targets ?? []).map((t) => <tr key={t.id}><td><Cell sub={<span className="mono">{t.value}</span>}>{t.label}</Cell></td><td className="small">{t.kind ?? "—"}</td><td className="mono" style={{ textAlign: "right" }}>{fmtN(t.hosts_up)}</td><td className="mono" style={{ textAlign: "right" }}>{fmtN(t.ports)}</td><td className="mono" style={{ textAlign: "right" }}>{fmtN(t.vulns)}</td><td className="mono" style={{ textAlign: "right" }}>{fmtN(t.failures)}</td>
              <td><span className={`ea-pill ${t.status === "ok" ? "live" : t.status === "partial" ? "demo" : "bad"}`}>{t.status === "ok" ? "OK" : t.status === "partial" ? "Partial" : "Error"}</span></td></tr>)}
              {!tg.data?.targets.length && <tr><td colSpan={7} className="muted small">No per-target record for this run.</td></tr>}</tbody></table>
      ) : (
        <table className="tbl"><thead><tr><th>IP</th><th>Host name</th><th>Last seen</th></tr></thead>
          <tbody>{demoTargets.map((h) => <tr key={h.id}><td className="mono">{h.ip}</td><td className="ellipsis" style={{ maxWidth: 260 }}>{h.hostname || "—"}</td><td className="small muted"><Ago at={h.lastSeen} /></td></tr>)}
            {!demoTargets.length && <tr><td colSpan={3} className="muted small">No live hosts recorded for this scope.</td></tr>}</tbody></table>
      ))}
      {tab === "commands" && (live ? <div className="ea-empty-sm">Live commands are on the Artifacts tab (Live commands above).</div>
        : remote && arts.loading && !arts.data ? <div className="ea-empty-sm"><Spinner size="sm" /> Loading commands…</div>
        : remote && arts.error ? <div className="callout warn small">Could not load commands: {arts.error}</div>
        : cmds.length ? <CmdTable rows={cmds} label={`scan-${scan.num}`} />
        : <div className="ea-empty-sm">No commands recorded for this run. Turn on recording of scan commands in Settings, Artifacts and data.</div>)}
      {tab === "logs" && (
        <>
          <div className="ea-filters"><ESelect value={phase} onChange={setPhase} placeholder="All phases" options={PHASES.map((p) => ({ value: p.key, label: p.label }))} /></div>
          <LogView logs={scan.logs} filter={phase || undefined} />
        </>
      )}
    </Drawer>
  );
}

/* ---------------------------------------------------------------- engine failures */
function Failures() {
  const toast = useToast();
  const remote = useEaMode() === "remote";
  const coll = useColl("failures");
  const list = coll.rows;
  const targets = useColl("targets").rows;
  const [st, setSt] = useState("open");
  const [engine, setEngine] = useState("");
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [bulk, setBulk] = useState(false);
  const rows = list.filter((f) => (!st || (st === "open" ? f.status !== "resolved" : f.status === st)) && (!engine || f.engine === engine) && (!q || `${f.ip} ${f.error} ${f.engine}`.toLowerCase().includes(q.toLowerCase())));
  const engines = [...new Set(list.map((f) => f.engine))].sort();
  const byEngine = engines.map((e) => ({ e, n: list.filter((f) => f.engine === e && f.status !== "resolved").length })).sort((a, b) => b.n - a.n);
  const retry = async (f: EngineFailure) => { setBusy(f.id); const r = await retryFailure(f.id); setBusy(null); toast(r.message, r.ok ? "refresh" : "alert"); };
  const retryAll = async () => {
    const todo = rows.filter((f) => f.status === "failed");
    let ok = 0; for (const f of todo) { const r = await retryFailure(f.id); if (r.ok) ok++; }
    toast(`Retried ${ok} of ${todo.length} failure(s)`, ok === todo.length ? "refresh" : "alert");
  };
  const cols: Column<EngineFailure>[] = [
    { key: "at", header: "When", sort: (f) => f.at, render: (f) => <span className="small"><Ago at={f.at} /></span> },
    { key: "engine", header: "Engine", sort: (f) => f.engine, render: (f) => <span className="tag">{f.engine}</span> },
    { key: "ip", header: "Host", sort: (f) => f.ip, render: (f) => <Cell sub={targets.find((t) => t.id === f.targetId)?.label}><span className="mono">{f.ip}</span></Cell> },
    { key: "err", header: "Error", width: 380, render: (f) => <Cell title={f.error}>{f.error}</Cell> },
    { key: "scan", header: "Run", sort: (f) => Number(f.scanId) || 0, render: (f) => f.scanId ? <span className="mono small">#{f.scanId}</span> : <span className="faint">—</span> },
    { key: "att", header: "Attempts", align: "right", sort: (f) => f.attempts, render: (f) => <span className="mono">{f.attempts}</span> },
    { key: "st", header: "Status", sort: (f) => f.status, render: (f) => <span className={`ea-pill ${f.status === "resolved" ? "live" : f.status === "retrying" ? "info" : "bad"}`}>{cap(f.status)}</span> },
    { key: "act", header: "", width: 96, render: (f) => <button className="btn sm" disabled={f.status !== "failed" || busy === f.id} onClick={(e) => { e.stopPropagation(); void retry(f); }}><Icon name="refresh" size={13} />{busy === f.id ? "Retrying…" : "Retry"}</button> },
  ];
  const open = list.filter((f) => f.status !== "resolved").length;
  const nFailed = rows.filter((f) => f.status === "failed").length;
  return (
    <div className="col" style={{ gap: 12 }}>
      <OpsStats items={[
        { key: "open", label: "Not resolved", value: fmtN(open), tone: open ? "crit" : "good", icon: "alert", active: st === "open", onClick: () => setSt("open") },
        { key: "failed", label: "Failed", value: fmtN(list.filter((f) => f.status === "failed").length), sub: "ready to retry", icon: "x", active: st === "failed", onClick: () => setSt(st === "failed" ? "" : "failed") },
        { key: "retry", label: "Retrying", value: fmtN(list.filter((f) => f.status === "retrying").length), icon: "refresh", tone: "accent", active: st === "retrying", onClick: () => setSt(st === "retrying" ? "" : "retrying") },
        { key: "hosts", label: "Hosts affected", value: fmtN(new Set(list.filter((f) => f.status !== "resolved").map((f) => f.ip)).size), icon: "server" },
        ...byEngine.slice(0, 2).filter((x) => x.n).map((x) => ({ key: `e-${x.e}`, label: `Engine: ${x.e}`, value: fmtN(x.n), sub: "open failures", icon: "wrench", active: engine === x.e, onClick: () => setEngine(engine === x.e ? "" : x.e) })),
      ]} />
      <div className="small muted">An engine that crashes, times out or is missing on a host is recorded here instead of silently dropping coverage. Retry re-runs just that engine on that host.{remote ? " The server lists failures that still need a retry." : ""}</div>
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search host, engine or error" />
        <ESelect value={st} onChange={setSt} placeholder="Any status" options={[{ value: "open", label: "Not resolved" }, { value: "failed", label: "Failed" }, { value: "retrying", label: "Retrying" }, { value: "resolved", label: "Resolved" }]} />
        <ESelect value={engine} onChange={setEngine} placeholder="Any engine" options={engines} />
        <span className="spacer" />
        <CopyMenu what="engine failures" rows={() => rows.map((f) => ({ at: f.at, engine: f.engine, ip: f.ip, run: f.scanId, attempts: f.attempts, status: f.status, error: f.error }))} />
        <button className="btn sm" disabled={!nFailed} onClick={() => setBulk(true)}><Icon name="refresh" size={13} />Retry {nFailed} shown</button>
      </div>
      <FilterChips chips={[q && { key: "q", label: `Text: ${q}`, clear: () => setQ("") }, engine && { key: "e", label: `Engine: ${engine}`, clear: () => setEngine("") }].filter(Boolean) as ChipDef[]} onClear={() => { setQ(""); setEngine(""); }} />
      <DataTable rows={rows} columns={cols} rowKey={(f) => f.id} initialSort={{ key: "at", dir: "desc" }}
        empty={<div className="ea-empty-sm">{list.length ? "No failure matches these filters." : emptyNote(coll, "No engine failures. Every engine ran on every host.")}</div>} />
      <ConfirmDialog open={bulk} title="Retry the failures shown?" confirmLabel="Retry" onClose={() => setBulk(false)}
        body={<>Re-runs {nFailed} engine(s) on their hosts. Each retry sends traffic to that host again.</>} onConfirm={() => void retryAll()} />
    </div>
  );
}

/* ---------------------------------------------------------------- schedule */
interface Due { t: EaTarget; next?: number; overdue: boolean }
function Schedule() {
  const toast = useToast();
  const targets = useColl("targets").rows;
  const set = useServerSettings();
  const auto = set.auto_scan !== false;
  const weekly = !!set.weekly_scan_enabled;
  const [saving, setSaving] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [only, setOnly] = useState<"" | "due" | "scheduled" | "manual">("");
  const now = Date.now();
  const all: Due[] = targets.map((t) => {
    if (!t.enabled || t.status === "blocked" || !t.scheduleMinutes) return { t, overdue: false };
    const last = t.lastScanAt ? new Date(t.lastScanAt).getTime() : 0;
    const next = last ? last + t.scheduleMinutes * 60000 : now;
    return { t, next, overdue: next < now - 5 * 60000 };
  });
  const rows = all.filter((r) => (!q || `${r.t.label} ${r.t.value}`.toLowerCase().includes(q.toLowerCase())) && (!only || (only === "due" ? r.overdue : only === "scheduled" ? !!r.next && !r.overdue : !r.next)));
  const days = Array.from({ length: 7 }, (_, i) => { const d = new Date(now); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() + i); return d; });
  const runsOn = (t: EaTarget, d: Date) => {
    if (!t.enabled || t.status === "blocked" || !t.scheduleMinutes) return 0;
    const last = t.lastScanAt ? new Date(t.lastScanAt).getTime() : now;
    const lo = Math.max(d.getTime(), now), hi = d.getTime() + 864e5;
    if (hi <= now) return 0;
    const step = t.scheduleMinutes * 60000;
    const first = last + Math.max(1, Math.ceil((lo - last) / step)) * step;
    return first >= hi ? 0 : Math.ceil((hi - first) / step);
  };
  const toggle = async (key: "auto_scan" | "weekly_scan_enabled", v: boolean) => {
    setSaving(key);
    const r = await saveServerSettings({ [key]: v });
    setSaving(null);
    toast(r.ok ? (key === "auto_scan" ? (v ? "Scheduler on" : "Scheduler paused: only manual scans run") : v ? "Weekly re-scan on" : "Weekly re-scan off") : r.message, r.ok ? "check" : "alert");
  };
  const repeatOpts = (m: number) => [...SCHEDULES.map((x) => ({ value: String(x.value), label: x.label })), ...(SCHEDULES.some((x) => x.value === m) ? [] : [{ value: String(m), label: scheduleLabel(m) }])];
  const cols: Column<Due>[] = [
    { key: "s", header: "Seed", sort: (r) => r.t.label, width: 240, render: (r) => <Cell sub={<span className="mono">{r.t.value}</span>}>{r.t.label}</Cell> },
    { key: "lob", header: "LOB", sort: (r) => lobName(r.t.lob), render: (r) => <LobTag id={r.t.lob} /> },
    { key: "sch", header: "Repeat", sort: (r) => r.t.scheduleMinutes || 1e9, render: (r) => <span onClick={(e) => e.stopPropagation()}><ESelect size="sm" value={String(r.t.scheduleMinutes)} onChange={async (v) => { const o = await editTarget(r.t.id, { scheduleMinutes: Number(v) }); toast(o.ok ? `${r.t.label}: ${scheduleLabel(Number(v)).toLowerCase()}` : o.message, o.ok ? "check" : "alert"); }} options={repeatOpts(r.t.scheduleMinutes)} /></span> },
    { key: "last", header: "Last run", sort: (r) => r.t.lastScanAt ?? "", render: (r) => <span className="small muted"><Ago at={r.t.lastScanAt} /></span> },
    { key: "next", header: "Next run", sort: (r) => r.next ?? 9e15, render: (r) => !r.t.enabled || r.t.status === "blocked" ? <span className="ea-pill">{r.t.status === "blocked" ? "Blocked" : "Paused"}</span> : !r.next ? <span className="faint">Manual</span> : !auto ? <span className="ea-pill" title="The background scheduler is paused">Scheduler paused</span> : r.overdue ? <span className="ea-pill demo" title="Waiting for a free scanner slot">Due now</span> : <span className="small">{dateTime(new Date(r.next).toISOString())}</span> },
    { key: "w", header: "Next 7 days", render: (r) => <span className="ea-week">{days.map((d) => { const n = runsOn(r.t, d); return <span key={d.toISOString()} className={n ? "on" : ""} title={`${d.toDateString()}: ${n} run(s)`}>{n > 1 ? n : ""}</span>; })}</span> },
    { key: "x", header: "", width: 90, render: (r) => <button className="btn sm" disabled={!r.t.enabled || r.t.status === "blocked"} onClick={async (e) => { e.stopPropagation(); const o = await startScan({ targetId: r.t.id, mode: "full", deep: false }); toast(o.message, o.ok ? "play" : "alert"); }}><Icon name="play" size={12} />Run</button> },
  ];
  const nDue = all.filter((r) => r.overdue).length, nSch = all.filter((r) => r.next && !r.overdue).length, nMan = all.filter((r) => !r.next).length;
  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="card"><div className="card-body row wrap" style={{ gap: 18 }}>
        <div className="row" style={{ gap: 8 }}><Toggle on={auto} disabled={saving === "auto_scan"} label="Background scheduler" onChange={(v) => void toggle("auto_scan", v)} /><span className="small"><b>Background scheduler</b> runs each seed when its repeat interval is due</span></div>
        <div className="row" style={{ gap: 8 }}><Toggle on={weekly} disabled={saving === "weekly_scan_enabled"} label="Weekly re-scan" onChange={(v) => void toggle("weekly_scan_enabled", v)} /><span className="small"><b>Weekly re-scan</b> of every enabled seed with the weekly scan policy</span></div>
      </div></div>
      <OpsStats items={[
        { key: "due", label: "Due now", value: nDue, sub: "waiting for a scanner slot", tone: nDue ? "warn" : undefined, icon: "clock", active: only === "due", onClick: () => setOnly(only === "due" ? "" : "due") },
        { key: "sch", label: "Scheduled", value: nSch, sub: "repeat on their own", icon: "calendar", active: only === "scheduled", onClick: () => setOnly(only === "scheduled" ? "" : "scheduled") },
        { key: "man", label: "Manual or paused", value: nMan, sub: "run only when started", icon: "minus", active: only === "manual", onClick: () => setOnly(only === "manual" ? "" : "manual") },
        { key: "wk", label: "Runs in the next 7 days", value: fmtN(all.reduce((n, r) => n + days.reduce((m, d) => m + runsOn(r.t, d), 0), 0)), sub: auto ? "from repeat intervals" : "scheduler paused", icon: "activity" },
      ]} />
      {!auto && <div className="callout warn small"><Icon name="alert" size={14} /> The scheduler is paused: no seed runs on its own until it is switched back on.</div>}
      <div className="ea-filters"><SearchInput value={q} onChange={setQ} placeholder="Search seeds" /><span className="spacer" /><CopyMenu what="schedule" rows={() => rows.map((r) => ({ seed: r.t.label, value: r.t.value, repeat: scheduleLabel(r.t.scheduleMinutes), last: r.t.lastScanAt ?? "", next: r.next ? new Date(r.next).toISOString() : "" }))} /></div>
      <DataTable rows={rows} columns={cols} rowKey={(r) => r.t.id} initialSort={{ key: "next", dir: "asc" }} empty={<div className="ea-empty-sm">{targets.length ? "No seed matches." : "No seeds yet. Add one in Discovery."}</div>} />
    </div>
  );
}

function Policies() {
  const [which, setWhich] = useState<"ondemand" | "weekly">("ondemand");
  const remote = useEaMode() === "remote";
  return (
    <div className="col" style={{ gap: 12 }}>
      <Seg size="sm" value={which} onChange={setWhich} options={[{ value: "ondemand", label: "On-demand and per-seed" }, { value: "weekly", label: "Weekly re-scan" }]} />
      <PolicyEditor key={which} which={which} />
      {remote && <DeepProfiles />}
    </div>
  );
}
