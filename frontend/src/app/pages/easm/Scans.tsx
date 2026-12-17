import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, Drawer, Tabs, Field, ConfirmDialog, SearchInput, Spinner, useToast, Progress, copyText, Seg, Toggle, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { scansSlice, SCHEDULES, scheduleLabel, settingsSlice, lobName, findingsSlice, hostsSlice, PHASES, logEa, hostIdFor, CATEGORIES, type EaScan, type ScanArtifact, type EngineFailure, type EaFinding, type EaSev, type PhaseKey, type Category, type EaTarget } from "../../data/easm";
import { isRemote, easmFetch, loadRemote } from "../../live/easm";
import { useColl, emptyNote } from "./store";
import { EaFrame } from "./frame";
import { PhaseStrip, MiniPhases, LogView, EaMenu, CopyMenu, ESelect, agoShort, dateTime, fmtN, Cell, Sev, cap, LobTag } from "./common";
import { cancelScan, retryFailure, editTarget, startScan, saveSettings } from "./actions";
import { PolicyEditor } from "./scanpolicy";
import { ScanModal } from "./seeds";

type Tab = "runs" | "schedule" | "policies" | "artifacts" | "failures" | "import";
const STATUS_TONE: Record<EaScan["status"], string> = { running: "info", queued: "", completed: "live", failed: "bad", cancelled: "" };
const dur = (ms?: number) => (ms === undefined ? "—" : ms < 1000 ? `${ms} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.floor(ms / 60000)} m ${Math.round((ms % 60000) / 1000)} s`);
const scanDur = (s: EaScan) => (s.finishedAt ? new Date(s.finishedAt).getTime() - new Date(s.startedAt).getTime() : s.status === "running" ? Date.now() - new Date(s.startedAt).getTime() : undefined);

export function ScansPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["runs", "schedule", "policies", "artifacts", "failures", "import"] as Tab[]).find((t) => t === sp.get("tab")) ?? "runs") as Tab;
  const scans = useColl("scans");
  const failures = useColl("failures").rows;
  const [newScan, setNewScan] = useState(sp.get("new") === "1");
  const setTab = (t: Tab) => setSp(t === "runs" ? {} : { tab: t });
  const open = sp.get("scan");
  const shown = scans.rows.find((s) => s.id === open);
  const arts = scans.rows.reduce((n, s) => n + s.artifacts.length, 0);
  return (
    <EaFrame wide>
      <PageHeader title="Scans" crumbs={[{ label: "External ASM", to: "/easm" }]} actions={<>
        <CopyMenu what="scan runs" rows={() => scans.rows.map((s) => ({ id: s.num, scope: s.scope, mode: s.mode, status: s.status, trigger: s.trigger, node: s.nodeId, started: s.startedAt, finished: s.finishedAt ?? "", hosts_up: s.ipsUp, ports: s.portsFound, findings: s.vulnsFound, changes: s.changes }))} />
        <button className="btn primary" onClick={() => setNewScan(true)}><Icon name="play" size={15} />New scan</button>
      </>} />
      <Tabs value={tab} onChange={setTab} tabs={[
        { value: "runs", label: "Runs", count: scans.rows.length },
        { value: "schedule", label: "Schedule" },
        { value: "policies", label: "Scan policies" },
        { value: "artifacts", label: "Command trail", count: arts },
        { value: "failures", label: "Engine failures", count: failures.filter((f) => f.status !== "resolved").length },
        { value: "import", label: "Import results" },
      ]} />
      {tab === "runs" && <Runs rows={scans.rows} loading={scans.loading} error={scans.error} onOpen={(id) => setSp({ scan: id })} />}
      {tab === "schedule" && <Schedule />}
      {tab === "policies" && <Policies />}
      {tab === "artifacts" && <Artifacts scans={scans.rows} />}
      {tab === "failures" && <Failures />}
      {tab === "import" && <ImportResults />}
      {newScan && <ScanModal target={null} onClose={() => setNewScan(false)} />}
      <ScanDrawer scan={shown} onClose={() => { sp.delete("scan"); setSp(sp); }} />
    </EaFrame>
  );
}

function Runs({ rows, loading, error, onOpen }: { rows: EaScan[]; loading: boolean; error?: string; onOpen: (id: string) => void }) {
  const toast = useToast();
  const targets = useColl("targets").rows;
  const nodes = useColl("nodes").rows;
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const [cancel, setCancel] = useState<EaScan | null>(null);
  const live = rows.filter((s) => s.status === "running" || s.status === "queued");
  const list = [...rows].sort((a, b) => b.startedAt.localeCompare(a.startedAt)).filter((s) => (!status || s.status === status) && (!q || `${s.scope} ${s.num} ${s.trigger}`.toLowerCase().includes(q.toLowerCase())));
  const cols: Column<EaScan>[] = [
    { key: "num", header: "Run", sort: (s) => s.num, width: 70, render: (s) => <span className="mono">#{s.num}</span> },
    { key: "scope", header: "Scope", sort: (s) => s.scope, render: (s) => <Cell title={s.scope} sub={targets.find((t) => t.id === s.targetId)?.label}><span className="mono">{s.scope}</span></Cell>, width: 220 },
    { key: "mode", header: "Mode", sort: (s) => s.mode, render: (s) => <span className="tag">{s.mode}{s.deep ? " + deep" : ""}</span> },
    { key: "status", header: "Status", sort: (s) => s.status, render: (s) => <span className={`ea-pill ${STATUS_TONE[s.status]}`}>{s.status === "running" && <span className="ea-pulse" />}{s.status}</span> },
    { key: "prog", header: "Pipeline", width: 200, render: (s) => <div className="col" style={{ gap: 4 }}><MiniPhases phases={s.phases} />{(s.status === "running" || s.status === "queued") && <Progress value={s.progress} />}</div> },
    { key: "trigger", header: "Trigger", sort: (s) => s.trigger, render: (s) => <span className="small">{s.trigger}</span> },
    { key: "node", header: "Scanner", sort: (s) => s.nodeId, render: (s) => <span className="small">{nodes.find((n) => n.id === s.nodeId)?.name ?? s.nodeId}</span> },
    { key: "res", header: "Up / ports / findings", align: "right", sort: (s) => s.vulnsFound, render: (s) => <span className="mono small">{s.ipsUp}/{s.ipsTotal} · {s.portsFound} · {s.vulnsFound}</span> },
    { key: "start", header: "Started", sort: (s) => s.startedAt, render: (s) => <Cell sub={dur(scanDur(s))}>{agoShort(s.startedAt)}</Cell> },
    { key: "act", header: "", width: 44, render: (s) => <EaMenu items={[
      { label: "Open run", icon: "eye", onClick: () => onOpen(s.id) },
      { label: "Cancel run", icon: "x", danger: true, disabled: !(s.status === "running" || s.status === "queued"), onClick: () => setCancel(s) },
    ]} /> },
  ];
  return (
    <>
      {live.length > 0 && (
        <div className="grid g2">
          {live.map((s) => (
            <div key={s.id} className="card ea-live-scan" onClick={() => onOpen(s.id)} role="button" tabIndex={0}>
              <div className="row"><span className={`ea-pill ${STATUS_TONE[s.status]}`}>{s.status === "running" && <span className="ea-pulse" />}{s.status}</span><b className="ellipsis">#{s.num} · {s.scope}</b><span className="spacer" /><span className="mono small">{s.progress}%</span></div>
              <PhaseStrip phases={s.phases} />
              <div className="small muted ellipsis">{s.message}</div>
            </div>
          ))}
        </div>
      )}
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search scope or run #" />
        <ESelect value={status} onChange={setStatus} placeholder="Any status" options={["running", "queued", "completed", "failed", "cancelled"]} />
        {loading && <span className="inline-loading"><Spinner size="sm" />Loading…</span>}
        {error && <span className="ea-pill bad" title={error}>Load failed</span>}
      </div>
      <DataTable rows={list} columns={cols} rowKey={(s) => s.id} onRowClick={(s) => onOpen(s.id)} empty={<div className="ea-empty-sm">{rows.length ? "No run matches these filters." : emptyNote({ loading, error }, "No scans yet. Start one with Run a scan.")}</div>} />
      <ConfirmDialog open={!!cancel} title="Cancel scan?" danger confirmLabel="Cancel scan" onClose={() => setCancel(null)}
        body={<>Stops run #{cancel?.num} ({cancel?.scope}). Results gathered so far are kept; ports not re-seen are not closed by a cancelled run.</>}
        onConfirm={async () => { if (!cancel) return; const r = await cancelScan(cancel.id); toast(r.message, r.ok ? "x" : "alert"); }} />
    </>
  );
}

function ScanDrawer({ scan, onClose }: { scan?: EaScan; onClose: () => void }) {
  const toast = useToast();
  const [tab, setTab] = useState<"pipeline" | "logs" | "commands" | "hosts">("pipeline");
  const [phase, setPhase] = useState<PhaseKey | "">("");
  const hosts = useColl("hosts").rows;
  const ports = useColl("ports").rows;
  if (!scan) return <Drawer open={false} onClose={onClose} title="">{null}</Drawer>;
  const scopeHosts = hosts.filter((h) => h.targetId === scan.targetId && h.up).slice(0, 60);
  return (
    <Drawer open onClose={onClose} wide title={<>Run #{scan.num} · <span className="mono">{scan.scope}</span></>}
      sub={<span className="row wrap" style={{ gap: 6 }}><span className={`ea-pill ${STATUS_TONE[scan.status]}`}>{scan.status}</span><span>{scan.mode}{scan.deep ? " + deep" : ""} · {scan.policy} policy · {scan.trigger}</span><span>· started {dateTime(scan.startedAt)}</span></span>}
      actions={<>{(scan.status === "running" || scan.status === "queued") && <button className="btn danger" onClick={async () => { const r = await cancelScan(scan.id); toast(r.message, r.ok ? "x" : "alert"); }}><Icon name="x" size={14} />Cancel</button>}
        <button className="btn" onClick={() => { void copyText(JSON.stringify(scan, null, 2)); toast("Run copied as JSON", "copy"); }}><Icon name="copy" size={14} />Copy JSON</button></>}>
      <div className="ea-mini" style={{ gridTemplateColumns: "repeat(6, minmax(0, 1fr))" }}>
        <div><div className="n">{scan.progress}%</div><div className="l">Progress</div></div>
        <div><div className="n">{scan.ipsUp}<span className="faint">/{fmtN(scan.ipsTotal)}</span></div><div className="l">Hosts up</div></div>
        <div><div className="n">{scan.portsFound}</div><div className="l">Open ports</div></div>
        <div><div className="n">{scan.vulnsFound}</div><div className="l">Findings</div></div>
        <div><div className="n">{scan.changes}</div><div className="l">Changes</div></div>
        <div><div className="n">{dur(scanDur(scan))}</div><div className="l">Duration</div></div>
      </div>
      {scan.assetIps?.length ? <div className="small muted">Limited to {scan.assetIps.length} selected asset(s).</div> : null}
      <Tabs value={tab} onChange={setTab} tabs={[{ value: "pipeline", label: "Pipeline" }, { value: "logs", label: "Logs", count: scan.logs.length }, { value: "commands", label: "Commands", count: scan.artifacts.length }, { value: "hosts", label: "Targets", count: scopeHosts.length }]} />
      {tab === "pipeline" && (
        <div className="col" style={{ gap: 8 }}>
          {scan.phases.map((p, i) => {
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
          {scan.skipped.length > 0 && (
            <div className="callout warn"><Icon name="alert" size={16} /><div className="small"><b>Skipped engines</b> — never simulated, so their coverage is missing from this run:<ul style={{ margin: "4px 0 0 16px", padding: 0 }}>{scan.skipped.map((s) => <li key={s.engine}><span className="mono">{s.engine}</span>: {s.reason}</li>)}</ul></div></div>
          )}
        </div>
      )}
      {tab === "logs" && (
        <>
          <div className="ea-filters"><ESelect value={phase} onChange={setPhase} placeholder="All phases" options={PHASES.map((p) => ({ value: p.key, label: p.label }))} /></div>
          <LogView logs={scan.logs} filter={phase || undefined} />
        </>
      )}
      {tab === "commands" && <ArtifactList list={scan.artifacts.map((a) => ({ a, scan }))} />}
      {tab === "hosts" && (
        <table className="tbl"><thead><tr><th>IP</th><th>Host name</th><th style={{ textAlign: "right" }}>Open ports</th><th>Last seen</th></tr></thead>
          <tbody>{scopeHosts.map((h) => <tr key={h.id}><td className="mono">{h.ip}</td><td className="ellipsis" style={{ maxWidth: 260 }}>{h.hostname || "—"}</td><td className="mono" style={{ textAlign: "right" }}>{ports.filter((p) => p.hostId === h.id).length}</td><td className="small muted">{agoShort(h.lastSeen)}</td></tr>)}
            {!scopeHosts.length && <tr><td colSpan={4} className="muted small">No live hosts recorded for this scope.</td></tr>}</tbody></table>
      )}
    </Drawer>
  );
}

function ArtifactList({ list, onDelete }: { list: { a: ScanArtifact; scan: EaScan }[]; onDelete?: (a: ScanArtifact, s: EaScan) => void }) {
  const [open, setOpen] = useState<string | null>(null);
  if (!list.length) return <div className="ea-empty-sm">No commands recorded. Turn on “Record scan commands” in Settings → Artifacts.</div>;
  return (
    <div className="col" style={{ gap: 6 }}>
      {list.map(({ a, scan }) => (
        <div key={a.id} className="ea-art">
          <div className="row" style={{ cursor: "pointer" }} onClick={() => setOpen(open === a.id ? null : a.id)}>
            <Icon name={open === a.id ? "chevronDown" : "chevronRight"} size={14} />
            <span className="tag">{a.tool}</span>
            <span className={`ea-pill ${a.exitCode === 0 ? "live" : "bad"}`}>exit {a.exitCode}{a.timedOut ? " · timed out" : ""}</span>
            <span className="mono small ellipsis grow" title={a.command}>{a.command}</span>
            <span className="small muted">#{scan.num} · {a.phase} · {dur(a.durationMs)}</span>
            {onDelete && <button className="icon-btn sm" aria-label="Delete artifact" onClick={(e) => { e.stopPropagation(); onDelete(a, scan); }}><Icon name="trash" size={13} /></button>}
          </div>
          {open === a.id && <pre className="ea-pre">{a.output || "(no output)"}{a.truncated ? "\n… output truncated" : ""}</pre>}
        </div>
      ))}
    </div>
  );
}

function Artifacts({ scans }: { scans: EaScan[] }) {
  const toast = useToast();
  const [tool, setTool] = useState("");
  const [q, setQ] = useState("");
  const [wipe, setWipe] = useState(false);
  const all = useMemo(() => scans.flatMap((scan) => scan.artifacts.map((a) => ({ a, scan }))).sort((x, y) => y.scan.startedAt.localeCompare(x.scan.startedAt)), [scans]);
  const tools = [...new Set(all.map((x) => x.a.tool))].sort();
  const list = all.filter((x) => (!tool || x.a.tool === tool) && (!q || `${x.a.command} ${x.a.ip ?? ""} ${x.scan.scope}`.toLowerCase().includes(q.toLowerCase())));
  const del = async (a?: ScanArtifact, s?: EaScan) => {
    if (isRemote()) { const r = await easmFetch(a ? `/scan/artifacts/${encodeURIComponent(a.id)}` : "/scan/artifacts", { method: "DELETE" }); if (!r.ok) return toast(r.error ?? "Delete failed", "alert"); void loadRemote("scans"); }
    else scansSlice.set((l) => l.map((x) => (!a ? { ...x, artifacts: [] } : x.id === s?.id ? { ...x, artifacts: x.artifacts.filter((y) => y.id !== a.id) } : x)));
    logEa(a ? "artifact.delete" : "artifact.purge", a ? a.command.slice(0, 60) : "all");
    toast(a ? "Artifact deleted" : "All command artifacts deleted", "trash");
  };
  return (
    <>
      <div className="callout info"><Icon name="terminal" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>Every command a scan ran, with exit code, duration and the tail of its output — the audit trail for “what touched our network and how”.</div></div>
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search commands, IPs, scope" />
        <ESelect value={tool} onChange={setTool} placeholder="All tools" options={tools} />
        <span className="spacer" />
        <CopyMenu what="commands" rows={() => list.map(({ a, scan }) => ({ run: scan.num, phase: a.phase, tool: a.tool, command: a.command, exit_code: a.exitCode, duration_ms: a.durationMs, bytes: a.bytesOut, timed_out: a.timedOut }))} />
        <button className="btn danger" disabled={!all.length} onClick={() => setWipe(true)}><Icon name="trash" size={14} />Delete all</button>
      </div>
      <ArtifactList list={list.slice(0, 200)} onDelete={(a, s) => void del(a, s)} />
      {list.length > 200 && <div className="small muted">Showing 200 of {list.length}. Narrow with the filters.</div>}
      <ConfirmDialog open={wipe} title="Delete every command artifact?" danger confirmLabel="Delete all" onClose={() => setWipe(false)} body={`Deletes ${all.length} recorded commands and their output. Scan results are kept.`} onConfirm={() => void del()} />
    </>
  );
}

function Failures() {
  const toast = useToast();
  const list = useColl("failures").rows;
  const [st, setSt] = useState("open");
  const rows = list.filter((f) => !st || (st === "open" ? f.status !== "resolved" : f.status === st));
  const cols: Column<EngineFailure>[] = [
    { key: "at", header: "When", sort: (f) => f.at, render: (f) => <span className="small">{agoShort(f.at)}</span> },
    { key: "engine", header: "Engine", sort: (f) => f.engine, render: (f) => <span className="tag">{f.engine}</span> },
    { key: "ip", header: "Target", sort: (f) => f.ip, render: (f) => <span className="mono">{f.ip}</span> },
    { key: "err", header: "Error", render: (f) => <Cell title={f.error}>{f.error}</Cell>, width: 360 },
    { key: "att", header: "Attempts", align: "right", sort: (f) => f.attempts, render: (f) => <span className="mono">{f.attempts}</span> },
    { key: "st", header: "Status", sort: (f) => f.status, render: (f) => <span className={`ea-pill ${f.status === "resolved" ? "live" : f.status === "retrying" ? "info" : "bad"}`}>{f.status}</span> },
    { key: "act", header: "", width: 90, render: (f) => <button className="btn sm" disabled={f.status !== "failed"} onClick={async (e) => { e.stopPropagation(); const r = await retryFailure(f.id); toast(r.message, r.ok ? "refresh" : "alert"); }}><Icon name="refresh" size={13} />Retry</button> },
  ];
  return (
    <>
      <div className="small muted">An engine that crashes, times out or is missing on a host is recorded here instead of silently dropping coverage. Retry re-runs just that engine on that host.</div>
      <div className="ea-filters"><ESelect value={st} onChange={setSt} placeholder="All" options={[{ value: "open", label: "Not resolved" }, { value: "failed", label: "Failed" }, { value: "retrying", label: "Retrying" }, { value: "resolved", label: "Resolved" }]} /></div>
      <DataTable rows={rows} columns={cols} rowKey={(f) => f.id} initialSort={{ key: "at", dir: "desc" }} empty={<div className="ea-empty-sm">No engine failures. Every engine ran on every host.</div>} />
    </>
  );
}

/* ------------------------------------------------------------------ import */
type Fmt = "nessus" | "openvas" | "qualys" | "csv";
interface Parsed { ip: string; port?: number; name: string; vulnId: string; severity: EaSev; cvss: number; output: string; solution: string }
const sevFrom = (v: string | number): EaSev => {
  const s = String(v).toLowerCase().trim();
  if (["4", "critical", "urgent", "5"].includes(s)) return "critical";
  if (["3", "high", "serious"].includes(s)) return "high";
  if (["2", "medium", "moderate"].includes(s)) return "medium";
  if (["1", "low", "minimal"].includes(s)) return "low";
  const n = Number(s); if (!Number.isNaN(n) && n > 0) return n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium" : "low";
  return "info";
};
function parseCsvText(text: string): Record<string, string>[] {
  const rows: string[][] = []; let cur: string[] = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') q = false; else cell += c; continue; }
    if (c === '"') q = true; else if (c === ",") { cur.push(cell); cell = ""; } else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; cur.push(cell); rows.push(cur); cur = []; cell = ""; } else cell += c;
  }
  if (cell || cur.length) { cur.push(cell); rows.push(cur); }
  const head = (rows.shift() ?? []).map((h) => h.trim().toLowerCase());
  return rows.filter((r) => r.some((x) => x.trim())).map((r) => Object.fromEntries(head.map((h, i) => [h, (r[i] ?? "").trim()])));
}
const pick = (r: Record<string, string>, ...keys: string[]) => { for (const k of keys) { const v = r[k]; if (v) return v; } return ""; };
function parseImport(fmt: Fmt, text: string): { rows: Parsed[]; error?: string } {
  try {
    if (fmt === "nessus" && text.trim().startsWith("<")) {
      if (typeof DOMParser === "undefined") return { rows: [], error: "XML parsing is not available here" };
      const doc = new DOMParser().parseFromString(text, "application/xml");
      if (doc.querySelector("parsererror")) return { rows: [], error: "This is not valid .nessus XML" };
      const out: Parsed[] = [];
      doc.querySelectorAll("ReportHost").forEach((h) => {
        const ip = h.querySelector('tag[name="host-ip"]')?.textContent || h.getAttribute("name") || "";
        h.querySelectorAll("ReportItem").forEach((it) => {
          const sev = Number(it.getAttribute("severity") || 0); if (!sev) return;
          const cve = it.querySelector("cve")?.textContent;
          out.push({ ip, port: Number(it.getAttribute("port")) || undefined, name: it.getAttribute("pluginName") || "Nessus finding", vulnId: cve || `nessus-${it.getAttribute("pluginID")}`, severity: sevFrom(sev), cvss: Number(it.querySelector("cvss3_base_score")?.textContent || it.querySelector("cvss_base_score")?.textContent || 0), output: (it.querySelector("plugin_output")?.textContent || "").slice(0, 2000), solution: it.querySelector("solution")?.textContent || "" });
        });
      });
      return { rows: out };
    }
    const recs = parseCsvText(text);
    if (!recs.length) return { rows: [], error: "No rows found. The first line must be a header." };
    const rows = recs.map((r): Parsed => {
      const cve = pick(r, "cve", "cves", "cve id", "cve_id").split(/[,\s]+/)[0];
      const sev = pick(r, "risk", "severity", "threat", "level", "sev");
      return { ip: pick(r, "host", "ip", "ip address", "asset ip", "address"), port: Number(pick(r, "port").replace(/\D.*$/, "")) || undefined, name: pick(r, "name", "title", "nvt name", "vulnerability", "plugin name", "qid title") || "Imported finding", vulnId: cve || pick(r, "plugin id", "qid", "nvt oid", "id") || "imported", severity: sevFrom(sev || pick(r, "cvss", "cvss score", "cvss3 base score")), cvss: Number(pick(r, "cvss", "cvss score", "cvss v3.0 base score", "cvss3 base score", "cvss_base")) || 0, output: pick(r, "plugin output", "results", "specific result", "output", "description", "summary").slice(0, 2000), solution: pick(r, "solution", "remediation", "fix") };
    }).filter((p) => p.ip && p.severity !== "info");
    return { rows };
  } catch (e) { return { rows: [], error: e instanceof Error ? e.message : String(e) }; }
}
const CAT_FOR = (name: string): Category => /tls|ssl|cipher|crypt/i.test(name) ? "Weak cryptography" : /header|hsts|x-frame|csp/i.test(name) ? "Security headers" : /disclos|banner|version|leak/i.test(name) ? "Information disclosure" : /default|config|anonymous/i.test(name) ? "Misconfiguration" : CATEGORIES[0];

function ImportResults() {
  const toast = useToast();
  const [fmt, setFmt] = useState<Fmt>("nessus");
  const [text, setText] = useState("");
  const [name, setName] = useState("");
  const parsed = useMemo(() => (text.trim() ? parseImport(fmt, text) : { rows: [] as Parsed[] }), [fmt, text]);
  const hint: Record<Fmt, string> = { nessus: ".nessus XML export, or a Nessus CSV export (Host, Port, Name, Risk, CVE, CVSS, Plugin Output, Solution)", openvas: "OpenVAS / Greenbone CSV results (IP, Port, NVT Name, Severity, CVEs, Specific Result, Solution)", qualys: "Qualys VM CSV (IP, Port, QID Title, Severity, CVE ID, CVSS, Results, Solution)", csv: "Any CSV with ip, port, name, severity, cve, cvss, output, solution columns" };
  const onFile = (f?: File) => { if (!f) return; if (f.size > 20 * 1024 * 1024) return toast("That file is over 20 MB", "alert"); const rd = new FileReader(); rd.onload = () => { setText(String(rd.result ?? "")); setName(f.name); }; rd.readAsText(f); };
  const doImport = async () => {
    if (isRemote()) {
      const r = await easmFetch<{ imported?: number; ok?: boolean }>(fmt === "nessus" ? "/import/nessus" : "/import/nessus", { method: "POST", body: { format: fmt, filename: name || `${fmt}.csv`, content: text } });
      if (!r.ok) return toast(r.error ?? "Import failed", "alert");
      void loadRemote("findings"); void loadRemote("hosts");
      toast(`Imported ${r.data?.imported ?? parsed.rows.length} finding(s)`, "check"); setText(""); return;
    }
    const now = new Date().toISOString();
    const hosts = hostsSlice.get();
    const newHosts = [...new Set(parsed.rows.map((p) => p.ip))].filter((ip) => !hosts.some((h) => h.ip === ip && h.surface === "external"));
    hostsSlice.set((l) => [...l, ...newHosts.map((ip) => ({ id: hostIdFor(ip), ip, targetId: "", surface: "external" as const, hostname: "", os: "", up: true, firstSeen: now, lastSeen: now, risk: 40, asn: "", asnHolder: "", netname: "", country: "", org: "", watched: false, tags: ["imported"], attribution: "unverified" as const, intel: {}, role: "imported" }))]);
    const added: EaFinding[] = parsed.rows.map((p) => ({ id: `f-imp-${uid()}`, hostId: hostIdFor(p.ip), ip: p.ip, port: p.port, vulnId: p.vulnId, name: p.name, severity: p.severity, cvss: p.cvss, epss: 0, kev: false, category: CAT_FOR(p.name), engines: [fmt], verdict: "Active", status: "open", baselined: false, firstSeen: now, lastSeen: now, evidence: { matched: `${p.ip}${p.port ? ":" + p.port : ""}`, output: p.output }, remediation: p.solution || "See the scanner's solution text.", references: p.vulnId.startsWith("CVE-") ? [`https://nvd.nist.gov/vuln/detail/${p.vulnId}`] : [] }));
    findingsSlice.set((l) => [...added, ...l]);
    logEa("import", `${fmt}: ${added.length} findings`);
    toast(`Imported ${added.length} finding(s)${newHosts.length ? ` and ${newHosts.length} new host(s)` : ""}`, "check");
    setText(""); setName("");
  };
  return (
    <div className="ea-grid-2-1">
      <div className="card"><div className="card-body col" style={{ gap: 12 }}>
        <div className="row wrap"><Field label="Format"><ESelect value={fmt} onChange={(v) => setFmt(v as Fmt)} options={[{ value: "nessus", label: "Nessus (.nessus / CSV)" }, { value: "openvas", label: "OpenVAS / Greenbone CSV" }, { value: "qualys", label: "Qualys CSV" }, { value: "csv", label: "Generic CSV" }]} /></Field>
          <Field label="File"><label className="btn"><Icon name="upload" size={14} />Choose file<input type="file" hidden accept=".nessus,.xml,.csv,.txt" onChange={(e) => onFile(e.target.files?.[0])} /></label></Field>
          {name && <span className="small muted ellipsis" style={{ maxWidth: 220 }}>{name}</span>}</div>
        <Field label="…or paste the export" hint={hint[fmt]}><textarea className="textarea mono" rows={10} value={text} onChange={(e) => { setText(e.target.value); setName(""); }} placeholder={'Host,Port,Name,Risk,CVE,CVSS\n203.0.113.5,443,"Apache HTTP Server < 2.4.60",High,CVE-2024-38476,9.8'} /></Field>
        {parsed.error && <div className="callout warn"><Icon name="alert" size={16} /><div className="small">{parsed.error}</div></div>}
        <div className="row"><span className="small muted">{text.trim() ? `${parsed.rows.length} finding(s) ready (informational rows skipped)` : "Nothing loaded yet"}</span><span className="spacer" /><button className="btn primary" disabled={!parsed.rows.length} onClick={() => void doImport()}><Icon name="download" size={14} />Import {parsed.rows.length || ""} finding(s)</button></div>
      </div></div>
      <div className="card"><div className="card-head"><b>Preview</b></div><div className="card-body" style={{ padding: 0 }}>
        {parsed.rows.length ? (
          <div className="ea-tbl-scroll" style={{ maxHeight: 420 }}><table className="tbl"><thead><tr><th>Sev</th><th>Target</th><th>Finding</th></tr></thead>
            <tbody>{parsed.rows.slice(0, 50).map((p, i) => <tr key={i}><td><Sev s={p.severity} /></td><td className="mono small">{p.ip}{p.port ? `:${p.port}` : ""}</td><td className="small"><div className="ellipsis" style={{ maxWidth: 240 }} title={p.name}>{p.name}</div><div className="faint mono">{p.vulnId}</div></td></tr>)}</tbody></table></div>
        ) : <div className="ea-empty-sm">Imported findings join the inventory with the engine set to the format ({cap(fmt)}), so you can filter them in Findings.</div>}
      </div></div>
    </div>
  );
}

/* ---------------------------------------------------------------- schedule */
interface Due { t: EaTarget; next?: number; overdue: boolean }
function Schedule() {
  const toast = useToast();
  const targets = useColl("targets").rows;
  const set = settingsSlice.use();
  const auto = set.auto_scan !== false;
  const weekly = !!set.weekly_scan_enabled;
  const now = Date.now();
  const rows: Due[] = targets.map((t) => {
    if (!t.enabled || t.status === "blocked" || !t.scheduleMinutes) return { t, overdue: false };
    const last = t.lastScanAt ? new Date(t.lastScanAt).getTime() : 0;
    const next = last ? last + t.scheduleMinutes * 60000 : now;
    return { t, next, overdue: next < now - 5 * 60000 };
  });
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
  const cols: Column<Due>[] = [
    { key: "s", header: "Seed", sort: (r) => r.t.label, render: (r) => <Cell sub={<span className="mono">{r.t.value}</span>}>{r.t.label}</Cell>, width: 240 },
    { key: "lob", header: "LOB", sort: (r) => lobName(r.t.lob), render: (r) => <LobTag id={r.t.lob} /> },
    { key: "sch", header: "Repeat", sort: (r) => r.t.scheduleMinutes || 1e9, render: (r) => <span onClick={(e) => e.stopPropagation()}><ESelect size="sm" value={String(r.t.scheduleMinutes)} onChange={async (v) => { const o = await editTarget(r.t.id, { scheduleMinutes: Number(v) }); toast(o.ok ? `${r.t.label}: ${scheduleLabel(Number(v)).toLowerCase()}` : o.message, o.ok ? "check" : "alert"); }} options={SCHEDULES.map((x) => ({ value: String(x.value), label: x.label }))} /></span> },
    { key: "last", header: "Last run", sort: (r) => r.t.lastScanAt ?? "", render: (r) => <span className="small muted">{agoShort(r.t.lastScanAt)}</span> },
    { key: "next", header: "Next run", sort: (r) => r.next ?? 9e15, render: (r) => !r.t.enabled || r.t.status === "blocked" ? <span className="ea-pill">{r.t.status === "blocked" ? "Blocked" : "Paused"}</span> : !r.next ? <span className="faint">Manual</span> : r.overdue ? <span className="ea-pill demo" title="Waiting for a free scanner slot">Due now</span> : <span className="small">{dateTime(new Date(r.next).toISOString())}</span> },
    { key: "w", header: "Next 7 days", render: (r) => <span className="ea-week">{days.map((d) => { const n = runsOn(r.t, d); return <span key={d.toISOString()} className={n ? "on" : ""} title={`${d.toDateString()}: ${n} run(s)`}>{n > 1 ? n : ""}</span>; })}</span> },
    { key: "x", header: "", width: 90, render: (r) => <button className="btn sm" disabled={!r.t.enabled || r.t.status === "blocked"} onClick={async (e) => { e.stopPropagation(); const o = await startScan({ targetId: r.t.id, mode: "full", deep: false }); toast(o.message, o.ok ? "play" : "alert"); }}><Icon name="play" size={12} />Run</button> },
  ];
  return (
    <>
      <div className="card"><div className="card-body row wrap" style={{ gap: 18 }}>
        <div className="row" style={{ gap: 8 }}><Toggle on={auto} label="Background scheduler" onChange={async (v) => { const r = await saveSettings({ auto_scan: v }); toast(r.ok ? (v ? "Scheduler on" : "Scheduler paused — only manual scans run") : r.message, r.ok ? "check" : "alert"); }} /><span className="small"><b>Background scheduler</b> runs each seed when its repeat interval is due</span></div>
        <div className="row" style={{ gap: 8 }}><Toggle on={weekly} label="Weekly policy" onChange={async (v) => { const r = await saveSettings({ weekly_scan_enabled: v }); toast(r.message, r.ok ? "check" : "alert"); }} /><span className="small"><b>Weekly re-scan</b> of every enabled seed with the weekly scan policy</span></div>
        <span className="spacer" />
        <span className="small muted">{rows.filter((r) => r.overdue).length} due now · {rows.filter((r) => r.next && !r.overdue).length} scheduled · {rows.filter((r) => !r.next).length} manual or paused</span>
      </div></div>
      {!auto && <div className="callout warn small"><Icon name="alert" size={14} /> The scheduler is paused: no seed runs on its own until it is switched back on.</div>}
      <DataTable rows={rows} columns={cols} rowKey={(r) => r.t.id} initialSort={{ key: "next", dir: "asc" }} empty={<div className="ea-empty-sm">No seeds yet. Add one in Discovery.</div>} />
    </>
  );
}
function Policies() {
  const [which, setWhich] = useState<"ondemand" | "weekly">("ondemand");
  return (
    <>
      <Seg size="sm" value={which} onChange={setWhich} options={[{ value: "ondemand", label: "On-demand & per-seed" }, { value: "weekly", label: "Weekly re-scan" }]} />
      <PolicyEditor key={which} which={which} />
    </>
  );
}
