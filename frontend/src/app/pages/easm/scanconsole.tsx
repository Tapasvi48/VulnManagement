/**
 * Scans → Console: what is running now (live jobs with phase timeline, recent commands and what each scan found so far),
 * and one task row per seed (state, last result, repeat interval, pinned scanner, run / cancel). Remote mode polls
 * GET /scan/status; demo mode reads the simulated scans.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { DataTable, ConfirmDialog, Toggle, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { SCHEDULES, scheduleLabel, type EaScan, type EaTarget } from "../../data/easm";
import { easmFetch, reloadRemote } from "../../live/easm";
import { useColl, useEaMode, emptyNote } from "./store";
import { PhaseStrip, LogView, ESelect, Cell, fmtN, LobTag, cap } from "./common";
import { cancelScan, startScan, editTarget } from "./actions";
import { OpsStats, Ago, fmtSecs, useSrv } from "./opsKit";

/* ---------------------------------------------------------------- server shapes (server.py _job_view, remote.remote_views, scan_status) */
export interface SrvArtifact { id?: number; scan_id?: number | null; job_id?: number | null; target_id?: number | null; ip?: string | null; phase?: string; tool?: string; command?: string; exit_code?: number | null; duration_ms?: number | null; bytes_out?: number | null; truncated?: number | boolean; timed_out?: number | boolean; cancelled?: number | boolean; output?: string; created_at?: string; output_clipped?: boolean }
export interface SrvJob {
  job_id: number; scan_id?: number | null; target?: string; target_id?: number | null; scope_target_id?: number | null; running: boolean; phase?: string; done?: number; total?: number;
  found_ports?: number; found_vulns?: number; message?: string; started_at?: string; mode?: string; overall?: number; eta?: number | null; elapsed?: number | null;
  phase_log?: { phase: string; start: number; end: number | null }[]; artifacts?: SrvArtifact[]; artifact_count?: number;
  live?: { hosts?: number; ports?: { ip: string; port: number; proto?: string; service?: string; product?: string; version?: string; risk?: number }[]; vulns?: { ip: string; port?: number | null; vuln_id?: string; name?: string; severity?: string; kev?: number }[] };
  remote?: boolean; remote_job_id?: number; node?: string; cancel_requested?: boolean; status?: string; error?: string;
}
export interface SrvRun { id: number; target_id: number | null; scope: string; kind: string; profile?: string; status: string; started_at: string; finished_at: string | null; ips_total?: number; ips_up?: number; ports_found?: number; vulns_found?: number; changes?: number; tool?: string; message?: string; trigger?: string; policy?: string }
export interface SrvScanStatus { running?: boolean; running_count?: number; jobs?: SrvJob[]; max_concurrent?: number; runs?: SrvRun[] }

export const exitTone = (a: SrvArtifact) => (a.timed_out || a.cancelled || (a.exit_code != null && a.exit_code !== 0) ? "bad" : "ok");

function Ring({ pct }: { pct: number }) {
  const R = 19, C = 2 * Math.PI * R, v = Math.max(0, Math.min(100, pct));
  return (
    <span className="ea-ring" aria-label={`${v}% done`}>
      <svg width="44" height="44" viewBox="0 0 44 44"><circle className="bg" cx="22" cy="22" r={R} /><circle className="fg" cx="22" cy="22" r={R} strokeDasharray={C} strokeDashoffset={C * (1 - v / 100)} /></svg>
      <b>{v}%</b>
    </span>
  );
}

function PhaseTimeline({ log }: { log: NonNullable<SrvJob["phase_log"]> }) {
  const now = Date.now() / 1000;
  const parts = log.map((p) => ({ phase: p.phase, secs: Math.max(1, (p.end ?? now) - p.start), run: p.end == null }));
  const total = parts.reduce((n, p) => n + p.secs, 0) || 1;
  return (
    <div className="col" style={{ gap: 6 }}>
      <div className="ea-timeline">{parts.map((p, i) => <span key={i} className={p.run ? "run" : ""} style={{ width: `${(p.secs / total) * 100}%` }} title={`${p.phase}: ${fmtSecs(p.secs)}`} />)}</div>
      <div className="ea-timeline-l">{parts.slice(-8).map((p, i) => <span key={i}><i className={p.run ? "run" : ""} />{p.phase} · {fmtSecs(p.secs)}</span>)}</div>
    </div>
  );
}

function LiveJob({ j, onArtifacts }: { j: SrvJob; onArtifacts: (jobId: number) => void }) {
  const toast = useToast();
  const [ask, setAsk] = useState(false);
  const pct = Math.round((j.overall ?? 0) * 100);
  const arts = (j.artifacts ?? []).slice(-8).reverse();
  return (
    <div className="card ea-job">
      <div className="ea-job-top">
        <Ring pct={pct} />
        <div className="grow minw0 col" style={{ gap: 2 }}>
          <div className="row" style={{ gap: 8 }}><b className="ellipsis" title={j.target}>{j.target || "scan"}</b>{j.mode && <span className="tag">{j.mode}</span>}{j.remote && <span className="ea-pill info" title="Runs on a remote scanner">{j.node || "scanner"}</span>}{j.cancel_requested && <span className="ea-pill demo">Stopping…</span>}</div>
          <div className="small muted ellipsis" title={j.message || j.phase}>{j.phase || "starting"}{j.total ? ` · ${fmtN(j.done ?? 0)}/${fmtN(j.total)}` : ""}{j.message && j.message !== j.phase ? ` · ${j.message}` : ""}</div>
        </div>
        <div className="col small" style={{ gap: 2, textAlign: "right" }}><span>{j.eta ? `about ${fmtSecs(j.eta)} left` : "estimating…"}</span><span className="muted">running {fmtSecs(j.elapsed)}</span></div>
        <button className="btn sm" onClick={() => onArtifacts(j.job_id)} title="Commands this scan ran"><Icon name="terminal" size={13} />Commands{j.artifact_count ? ` (${fmtN(j.artifact_count)})` : ""}</button>
        <button className="btn sm danger" disabled={!!j.cancel_requested} onClick={() => setAsk(true)}><Icon name="x" size={13} />Cancel</button>
      </div>
      <div className="ea-mini" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
        <div><div className="n">{fmtN(j.live?.hosts ?? 0)}</div><div className="l">Hosts up</div></div>
        <div><div className="n">{fmtN(j.found_ports ?? 0)}</div><div className="l">Open ports</div></div>
        <div><div className="n">{fmtN(j.found_vulns ?? 0)}</div><div className="l">Findings</div></div>
        <div><div className="n">{fmtN(j.artifact_count ?? j.artifacts?.length ?? 0)}</div><div className="l">Commands run</div></div>
      </div>
      {!!j.phase_log?.length && <PhaseTimeline log={j.phase_log} />}
      <div className="ea-live-grid">
        <div className="col" style={{ gap: 4 }}>
          <span className="small strong">Recent commands</span>
          {arts.length ? <div className="ea-feed">{arts.map((a, i) => <div key={a.id ?? i}><span className={exitTone(a)}>{a.timed_out ? "timeout" : a.cancelled ? "cancel" : a.exit_code == null ? "…" : `exit ${a.exit_code}`}</span> {a.tool}: {a.command}</div>)}</div> : <div className="small faint">No command recorded yet.</div>}
        </div>
        <div className="col" style={{ gap: 4 }}>
          <span className="small strong">Found so far</span>
          {(j.live?.vulns?.length || j.live?.ports?.length) ? (
            <table className="ea-mini-tbl"><tbody>
              {(j.live?.vulns ?? []).slice(0, 5).map((v, i) => <tr key={`v${i}`}><td><span className={`sev ${v.severity ?? "info"}`} style={{ textTransform: "capitalize" }}>{v.severity}</span></td><td className="mono">{v.ip}{v.port ? `:${v.port}` : ""}</td><td className="ellipsis" style={{ maxWidth: 220 }} title={v.name}>{v.name || v.vuln_id}</td></tr>)}
              {(j.live?.ports ?? []).slice(0, 6).map((p, i) => <tr key={`p${i}`}><td className="small muted">port</td><td className="mono">{p.ip}:{p.port}/{p.proto ?? "tcp"}</td><td className="ellipsis" style={{ maxWidth: 220 }}>{[p.service, p.product, p.version].filter(Boolean).join(" ")}</td></tr>)}
            </tbody></table>
          ) : <div className="small faint">Nothing found yet.</div>}
        </div>
      </div>
      <ConfirmDialog open={ask} danger title="Cancel this scan?" confirmLabel="Cancel scan" onClose={() => setAsk(false)}
        body={<>Stops the scan of <b>{j.target}</b> at its next safe checkpoint. Results gathered so far are kept; ports not re-seen are not closed by a cancelled run.</>}
        onConfirm={async () => { const r = await cancelScan(`job-${j.job_id}`); toast(r.message, r.ok ? "x" : "alert"); }} />
    </div>
  );
}

function DemoLive({ s }: { s: EaScan }) {
  const toast = useToast();
  return (
    <div className="card ea-job">
      <div className="ea-job-top">
        <Ring pct={s.progress} />
        <div className="grow minw0"><b className="ellipsis">#{s.num} · {s.scope}</b><div className="small muted ellipsis">{s.message}</div></div>
        <button className="btn sm danger" onClick={async () => { const r = await cancelScan(s.id); toast(r.message, r.ok ? "x" : "alert"); }}><Icon name="x" size={13} />Cancel</button>
      </div>
      <PhaseStrip phases={s.phases} />
      <div className="ea-mini" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
        <div><div className="n">{s.ipsUp}</div><div className="l">Hosts up</div></div>
        <div><div className="n">{s.portsFound}</div><div className="l">Open ports</div></div>
        <div><div className="n">{s.vulnsFound}</div><div className="l">Findings</div></div>
        <div><div className="n">{s.artifacts.length}</div><div className="l">Commands run</div></div>
      </div>
      {s.logs.length > 0 && <LogView logs={s.logs.slice(-8)} />}
    </div>
  );
}

/* ---------------------------------------------------------------- per-seed task list */
type TaskState = "running" | "pending" | "scheduled" | "idle";
type LastSt = "ok" | "error" | "cancelled" | "never";
interface Task { t: EaTarget; state: TaskState; last: LastSt; jobId?: number; pct?: number; phase?: string; demoScanId?: string }
const STATE_LABEL: Record<TaskState, string> = { running: "Running", pending: "Never scanned", scheduled: "Scheduled", idle: "Manual" };
const LAST: Record<LastSt, { label: string; tone: string }> = { ok: { label: "Completed", tone: "live" }, error: { label: "Failed", tone: "bad" }, cancelled: { label: "Cancelled", tone: "" }, never: { label: "Never run", tone: "" } };
type TaskTab = "all" | "active" | "pending" | "scheduled" | "recurring" | "failed" | "completed";
const inTab = (r: Task, tab: TaskTab) => tab === "all" ? true : tab === "active" ? r.state === "running" : tab === "pending" ? r.state === "pending" : tab === "scheduled" ? r.state === "scheduled"
  : tab === "recurring" ? !!r.t.scheduleMinutes && r.t.enabled : tab === "failed" ? r.last === "error" || r.last === "cancelled" : r.last === "ok" && r.state !== "running";

const lastOf = (s?: string, at?: string): LastSt => { const x = (s ?? "").toLowerCase(); return x === "error" || x === "failed" ? "error" : x === "cancelled" ? "cancelled" : x === "ok" || x === "completed" || x === "done" ? "ok" : at ? "ok" : "never"; };

export function ScanConsole() {
  const toast = useToast();
  const mode = useEaMode();
  const remote = mode === "remote";
  const [, setSp] = useSearchParams();
  const targets = useColl("targets");
  const scans = useColl("scans");
  const nodes = useColl("nodes").rows;
  const failures = useColl("failures").rows;
  const [fast, setFast] = useState(false);
  const status = useSrv<SrvScanStatus>(remote ? "/scan/status" : null, { poll: fast ? 2500 : 10000 });
  const jobs = useMemo(() => status.data?.jobs ?? [], [status.data]);
  const live = jobs.filter((j) => j.running);
  const finished = jobs.filter((j) => !j.running).slice(0, 5);
  useEffect(() => { setFast(live.length > 0); }, [live.length]);
  // a job that finished: refresh the inventory once, so counts and history follow without a manual reload
  const prev = useRef<string>("");
  useEffect(() => {
    if (!remote) return;
    const key = live.map((j) => j.job_id).sort().join(",");
    if (prev.current && prev.current !== key && live.length < prev.current.split(",").filter(Boolean).length) reloadRemote("scans", "targets", "hosts", "ports", "findings", "changes", "failures");
    prev.current = key;
  }, [remote, live]);
  const demoLive = remote ? [] : scans.rows.filter((s) => s.status === "running" || s.status === "queued");
  const [tab, setTab] = useState<TaskTab>("all");
  const [deep, setDeep] = useState(false);
  const [node, setNode] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [all, setAll] = useState(false);

  const tasks: Task[] = useMemo(() => {
    const byTarget = new Map<string, SrvJob>();
    for (const j of live) { const tid = j.target_id ?? j.scope_target_id; if (tid) byTarget.set(String(tid), j); }
    const demoRun = new Map<string, EaScan>();
    if (!remote) for (const s of scans.rows) if ((s.status === "running" || s.status === "queued") && s.targetId) demoRun.set(s.targetId, s);
    const demoLast = new Map<string, EaScan>();
    if (!remote) for (const s of [...scans.rows].sort((a, b) => a.startedAt.localeCompare(b.startedAt))) if (s.targetId && s.status !== "running" && s.status !== "queued") demoLast.set(s.targetId, s);
    return targets.rows.map((t) => {
      const j = byTarget.get(t.id), d = demoRun.get(t.id);
      const state: TaskState = j || d ? "running" : !t.lastScanAt ? "pending" : t.scheduleMinutes && t.enabled ? "scheduled" : "idle";
      const dl = demoLast.get(t.id);
      const last = remote ? lastOf(t.lastScanStatus, t.lastScanAt) : dl ? (dl.status === "failed" ? "error" : dl.status === "cancelled" ? "cancelled" : "ok") : t.lastScanAt ? "ok" : "never";
      return { t, state, last, jobId: j?.job_id, pct: j ? Math.round((j.overall ?? 0) * 100) : d?.progress, phase: j?.phase ?? d?.message, demoScanId: d?.id };
    });
  }, [targets.rows, live, scans.rows, remote]);
  const n = (x: TaskTab) => tasks.filter((r) => inTab(r, x)).length;
  const rows = tasks.filter((r) => inTab(r, tab));
  const running = remote ? live.length : demoLive.length;
  const openFail = failures.filter((f) => f.status !== "resolved").length;

  const run = async (t?: EaTarget) => {
    setBusy(t?.id ?? "all");
    const o = await startScan({ targetId: t?.id, mode: "full", deep, nodeId: node || t?.scannerId || undefined });
    setBusy(null);
    toast(o.message, o.ok ? "play" : "alert");
    if (o.ok && remote) void status.reload();
  };
  const pin = async (t: EaTarget, v: string) => {
    if (remote) {
      const r = await easmFetch(`/targets/${encodeURIComponent(t.id)}`, { method: "PUT", body: { scanner_id: v ? Number(v) || v : null } });
      if (!r.ok) return toast(r.error ?? "Could not change the scanner", "alert");
      reloadRemote("targets");
    } else { const r = await editTarget(t.id, { scannerId: v || undefined }); if (!r.ok) return toast(r.message, "alert"); }
    toast(v ? `${t.label} now runs on ${nodes.find((x) => x.id === v)?.name ?? "that scanner"}` : `${t.label} uses the default scanner`, "check");
  };
  const repeat = async (t: EaTarget, v: number) => { const o = await editTarget(t.id, { scheduleMinutes: v }); toast(o.ok ? `${t.label}: ${scheduleLabel(v).toLowerCase()}` : o.message, o.ok ? "check" : "alert"); };
  const cancel = async (r: Task) => { const o = await cancelScan(r.jobId ? `job-${r.jobId}` : r.demoScanId ?? ""); toast(o.message, o.ok ? "x" : "alert"); if (remote) void status.reload(); };
  const nodeOpts = [{ value: "", label: remote ? "Default scanner" : "Console scanner" }, ...nodes.filter((x) => !x.builtIn).map((x) => ({ value: x.id, label: `${x.name}${x.status === "offline" ? " (offline)" : ""}` }))];

  const cols: Column<Task>[] = [
    { key: "seed", header: "Seed", sort: (r) => r.t.label.toLowerCase(), width: 240, render: (r) => <Cell sub={<span className="mono">{r.t.value}</span>}>{r.t.label}</Cell> },
    { key: "state", header: "State", sort: (r) => r.state, width: 220, render: (r) => r.state === "running"
      ? <span className="row" style={{ gap: 8 }}><Ring pct={r.pct ?? 0} /><span className="small ellipsis" style={{ maxWidth: 150 }} title={r.phase}>{r.phase || "scanning"}</span></span>
      : <span className={`ea-pill ${r.state === "scheduled" ? "info" : r.state === "pending" ? "demo" : ""}`}>{STATE_LABEL[r.state]}</span> },
    { key: "lob", header: "LOB", sort: (r) => r.t.lob, render: (r) => <LobTag id={r.t.lob} /> },
    { key: "last", header: "Last scan", sort: (r) => r.t.lastScanAt ?? "", render: (r) => <span className="col" style={{ gap: 2 }}><span className={`ea-pill ${LAST[r.last].tone}`}>{LAST[r.last].label}</span><span className="xs muted"><Ago at={r.t.lastScanAt} /></span></span> },
    { key: "rep", header: "Repeat", sort: (r) => r.t.scheduleMinutes || 1e9, render: (r) => <span onClick={(e) => e.stopPropagation()}><ESelect size="sm" value={String(r.t.scheduleMinutes)} onChange={(v) => void repeat(r.t, Number(v))} options={[...SCHEDULES.map((x) => ({ value: String(x.value), label: x.label })), ...(SCHEDULES.some((x) => x.value === r.t.scheduleMinutes) ? [] : [{ value: String(r.t.scheduleMinutes), label: scheduleLabel(r.t.scheduleMinutes) }])]} /></span> },
    { key: "node", header: "Scanner", sort: (r) => r.t.scannerId ?? "", render: (r) => <span onClick={(e) => e.stopPropagation()}><ESelect size="sm" value={r.t.scannerId && r.t.scannerId !== "local" ? r.t.scannerId : ""} onChange={(v) => void pin(r.t, v)} options={nodeOpts} style={{ maxWidth: 170 }} /></span> },
    { key: "act", header: "", width: 220, render: (r) => (
      <span className="row" style={{ gap: 6, justifyContent: "flex-end" }} onClick={(e) => e.stopPropagation()}>
        {r.state === "running"
          ? <button className="btn sm danger" onClick={() => void cancel(r)}><Icon name="x" size={12} />Cancel</button>
          : <button className="btn sm primary" disabled={!r.t.enabled || r.t.status === "blocked" || busy === r.t.id} title={!r.t.enabled ? "Seed is disabled" : r.t.status === "blocked" ? r.t.blockReason : ""} onClick={() => void run(r.t)}><Icon name="play" size={12} />{busy === r.t.id ? "Starting…" : "Run now"}</button>}
        {r.jobId ? <button className="btn sm" onClick={() => setSp({ tab: "artifacts", job: String(r.jobId) })}><Icon name="terminal" size={12} />Commands</button>
          : r.t.lastScanId ? <button className="btn sm" onClick={() => setSp({ scan: r.t.lastScanId! })}><Icon name="eye" size={12} />Last run</button> : null}
      </span>
    ) },
  ];
  return (
    <div className="col" style={{ gap: 14 }}>
      <OpsStats items={[
        { key: "active", label: "Running now", value: running, sub: remote && status.data?.max_concurrent ? `${status.data.max_concurrent} at a time on the console` : "live scans", tone: running ? "accent" : undefined, icon: "activity", active: tab === "active", onClick: () => setTab("active") },
        { key: "pending", label: "Never scanned", value: n("pending"), sub: "seeds waiting for a first scan", tone: n("pending") ? "warn" : undefined, icon: "clock", active: tab === "pending", onClick: () => setTab("pending") },
        { key: "sched", label: "Scheduled", value: n("scheduled"), sub: `${n("recurring")} seeds repeat`, icon: "calendar", active: tab === "scheduled", onClick: () => setTab("scheduled") },
        { key: "failed", label: "Last run failed", value: n("failed"), sub: "failed or cancelled", tone: n("failed") ? "crit" : "good", icon: "alert", active: tab === "failed", onClick: () => setTab("failed") },
        { key: "done", label: "Completed", value: n("completed"), sub: "last run succeeded", tone: "good", icon: "checkCircle", active: tab === "completed", onClick: () => setTab("completed") },
        { key: "eng", label: "Engine failures", value: openFail, sub: "open, retryable", tone: openFail ? "warn" : undefined, icon: "wrench", onClick: () => setSp({ tab: "failures" }) },
      ]} />
      {remote && status.error && <div className="callout warn small"><Icon name="alert" size={14} /> Live status did not load: {status.error}</div>}
      {(remote ? live.length : demoLive.length) > 0 && (
        <div className="col" style={{ gap: 10 }}>
          <div className="row"><b>Live scans</b><span className="ea-pill live"><span className="ea-pulse" />{running} running</span><span className="spacer" />{remote && <span className="small muted">Updated <Ago at={status.at} /></span>}</div>
          {remote ? live.map((j) => <LiveJob key={j.job_id} j={j} onArtifacts={(id) => setSp({ tab: "artifacts", job: String(id) })} />) : demoLive.map((s) => <DemoLive key={s.id} s={s} />)}
        </div>
      )}
      {remote && finished.length > 0 && (
        <div className="card"><div className="card-head"><h3>Recently finished</h3></div><div className="card-body" style={{ padding: 0 }}>
          <table className="tbl"><tbody>{finished.map((j) => <tr key={j.job_id}><td className="small strong">{j.target}</td><td className="small muted">{j.mode}</td><td className="small"><span className={`ea-pill ${j.error || /error|fail/i.test(j.status ?? "") ? "bad" : /cancel/i.test(j.status ?? j.phase ?? "") ? "" : "live"}`}>{cap(j.status || (j.error ? "error" : "done"))}</span></td><td className="small muted ellipsis" style={{ maxWidth: 380 }} title={j.error || j.message}>{j.error || j.message || j.phase}</td>
            <td style={{ textAlign: "right" }}>{j.scan_id ? <button className="btn sm ghost" onClick={() => setSp({ scan: String(j.scan_id) })}>Open run</button> : <button className="btn sm ghost" onClick={() => setSp({ tab: "artifacts", job: String(j.job_id) })}>Commands</button>}</td></tr>)}</tbody></table>
        </div></div>
      )}
      <div className="card">
        <div className="card-head" style={{ flexWrap: "wrap", gap: 8 }}>
          <div className="ea-seg-tabs" role="tablist">
            {(["all", "active", "pending", "scheduled", "recurring", "failed", "completed"] as TaskTab[]).map((x) => <button key={x} role="tab" aria-selected={tab === x} className={tab === x ? "on" : ""} onClick={() => setTab(x)}>{x === "pending" ? "Never scanned" : cap(x)}<span className="n">{n(x)}</span></button>)}
          </div>
          <div className="row" style={{ gap: 8 }}>
            <span className="row small" style={{ gap: 6 }} title="The full scan always runs. Turn this on to also run the deep vulnerability scan."><Toggle on={deep} onChange={setDeep} label="Include deep scan" />Deep scan</span>
            <ESelect size="sm" value={node} onChange={setNode} options={nodeOpts} style={{ maxWidth: 190 }} />
            <button className="btn sm primary" disabled={busy === "all" || !targets.rows.some((t) => t.enabled)} onClick={() => setAll(true)}><Icon name="target" size={13} />Scan all seeds</button>
          </div>
        </div>
        <DataTable rows={rows} columns={cols} rowKey={(r) => r.t.id} initialSort={{ key: "state", dir: "desc" }} pageSize={25} dense
          empty={<div className="ea-empty-sm">{targets.rows.length ? `Nothing in ${tab === "pending" ? "never scanned" : tab}.` : emptyNote(targets, "No seeds yet. Add one in Discovery & scope.")}</div>} />
      </div>
      <ConfirmDialog open={all} title="Scan every enabled seed?" confirmLabel="Start scans" onClose={() => setAll(false)}
        body={<>Starts a full scan{deep ? " with a deep scan" : ""} of {targets.rows.filter((t) => t.enabled).length} enabled seed(s){node ? ` on ${nodes.find((x) => x.id === node)?.name}` : ""}. Scans beyond the concurrency limit wait in the queue.</>}
        onConfirm={() => void run()} />
    </div>
  );
}
