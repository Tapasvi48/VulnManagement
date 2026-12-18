/**
 * Scans → Artifacts: the exact commands each run executed, with exit codes, durations and the raw output tails.
 * Remote: runs from GET /scan/artifacts/runs, commands from GET /scan/artifacts?scan_id|job_id, deletes (admin) via
 * DELETE /scan/artifacts?scan_id= and DELETE /scan/artifacts/{id}. Demo: the simulated scans' artifacts.
 */
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { DataTable, ConfirmDialog, SearchInput, Spinner, useToast, copyText, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { easmFetch, easmFileUrl } from "../../live/easm";
import { useColl, useEaMode } from "./store";
import { ESelect, fmtN, cap } from "./common";
import { OpsStats, Ago, FilterChips, fmtBytes, useSrv } from "./opsKit";
import { exitTone, type SrvArtifact } from "./scanconsole";

interface SrvArtRun { scan_id: number; job_id?: number | null; n: number; tools: string[]; errors: number; first_at?: string; last_at?: string; ms?: number | null; scope?: string | null; status?: string | null; policy?: string | null; trigger?: string | null }
export interface Cmd { id: string; numId?: number; phase: string; tool: string; command: string; exit?: number | null; ms?: number | null; bytes?: number | null; truncated?: boolean; timedOut?: boolean; cancelled?: boolean; output: string; ip?: string | null; at?: string; clipped?: boolean }

export const fromSrv = (a: SrvArtifact, i: number): Cmd => ({ id: String(a.id ?? `live-${i}`), numId: a.id, phase: a.phase ?? "", tool: a.tool ?? "", command: a.command ?? "", exit: a.exit_code, ms: a.duration_ms, bytes: a.bytes_out,
  truncated: !!a.truncated, timedOut: !!a.timed_out, cancelled: !!a.cancelled, output: a.output ?? "", ip: a.ip, at: a.created_at, clipped: !!a.output_clipped });
const bad = (c: Cmd) => exitTone({ exit_code: c.exit, timed_out: c.timedOut, cancelled: c.cancelled }) === "bad";
const ms = (v?: number | null) => (v == null ? "—" : v < 1000 ? `${v} ms` : v < 60000 ? `${(v / 1000).toFixed(1)} s` : `${Math.round(v / 60000)} min`);

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = document.createElement("a"); a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function CmdTable({ rows, onDelete, label }: { rows: Cmd[]; onDelete?: (c: Cmd) => void; label: string }) {
  const toast = useToast();
  const [open, setOpen] = useState<string | null>(null);
  const cols: Column<Cmd>[] = [
    { key: "st", header: "", width: 70, sort: (c) => (bad(c) ? 0 : 1), render: (c) => <span className={`ea-pill ${bad(c) ? "bad" : "live"}`}>{c.timedOut ? "Timeout" : c.cancelled ? "Cancel" : c.exit == null ? "—" : `exit ${c.exit}`}</span> },
    { key: "phase", header: "Phase", sort: (c) => c.phase, width: 120, render: (c) => <span className="small">{c.phase}</span> },
    { key: "tool", header: "Tool", sort: (c) => c.tool, width: 110, render: (c) => <span className="tag">{c.tool}</span> },
    { key: "cmd", header: "Command", sort: (c) => c.command, render: (c) => <span className="mono small ellipsis" style={{ display: "block", maxWidth: 520 }} title={c.command}>{c.command}</span> },
    { key: "ip", header: "Host", sort: (c) => c.ip ?? "", width: 120, render: (c) => <span className="mono small">{c.ip ?? "—"}</span> },
    { key: "ms", header: "Took", sort: (c) => c.ms ?? 0, align: "right", width: 80, render: (c) => <span className="small">{ms(c.ms)}</span> },
    { key: "out", header: "Output", sort: (c) => c.bytes ?? 0, align: "right", width: 90, render: (c) => <span className="small" title={c.truncated ? "Output was capped when stored" : ""}>{c.bytes == null ? "—" : fmtBytes(c.bytes)}{c.truncated ? " capped" : ""}</span> },
    { key: "at", header: "When", sort: (c) => c.at ?? "", width: 90, render: (c) => <span className="small muted"><Ago at={c.at} /></span> },
  ];
  const cur = rows.find((r) => r.id === open);
  return (
    <div className="col" style={{ gap: 10 }}>
      <DataTable rows={rows} columns={cols} rowKey={(c) => c.id} onRowClick={(c) => setOpen(open === c.id ? null : c.id)} pageSize={50} dense maxHeight={420}
        empty={<div className="ea-empty-sm">No command matches.</div>} />
      {cur && (
        <div className="card">
          <div className="card-head" style={{ gap: 8 }}>
            <h3 className="grow minw0 ellipsis mono small" title={cur.command}>{cur.tool} · {cur.phase}</h3>
            <button className="btn sm" onClick={() => { copyText(cur.command); toast("Command copied", "copy"); }}><Icon name="copy" size={12} />Copy command</button>
            <button className="btn sm" onClick={() => { copyText(cur.output); toast("Output copied", "copy"); }}><Icon name="copy" size={12} />Copy output</button>
            <button className="btn sm" onClick={() => download(`${label}-${cur.tool}-${cur.id}.txt`, `$ ${cur.command}\n\n${cur.output}`)}><Icon name="download" size={12} />Download</button>
            {onDelete && cur.numId != null && <button className="btn sm danger" onClick={() => onDelete(cur)}><Icon name="trash" size={12} />Delete</button>}
            <button className="icon-btn" aria-label="Close output" onClick={() => setOpen(null)}><Icon name="x" size={14} /></button>
          </div>
          <div className="card-body col" style={{ gap: 8 }}>
            <pre className="ea-pre mono small" style={{ whiteSpace: "pre-wrap" }}>$ {cur.command}</pre>
            {(cur.truncated || cur.clipped) && <div className="small muted">{cur.clipped ? "Showing the tail of the output; the full stored copy is in the raw download." : "This output was capped when it was stored."}</div>}
            <pre className="ea-pre mono small" style={{ maxHeight: 420, overflow: "auto" }}>{cur.output || "(no output)"}</pre>
          </div>
        </div>
      )}
    </div>
  );
}

function filterCmds(rows: Cmd[], q: string, tool: string, onlyBad: boolean) {
  const s = q.trim().toLowerCase();
  return rows.filter((c) => (!tool || c.tool === tool) && (!onlyBad || bad(c)) && (!s || c.command.toLowerCase().includes(s) || (c.ip ?? "").includes(s) || c.output.toLowerCase().includes(s)));
}

function RemoteArtifacts() {
  const toast = useToast();
  const [sp, setSp] = useSearchParams();
  const job = sp.get("job");
  const runs = useSrv<{ rows: SrvArtRun[] }>("/scan/artifacts/runs?limit=200");
  const runRows = runs.data?.rows ?? [];
  const [sel, setSel] = useState<string>(sp.get("run") ?? "");
  const scanId = job ? "" : sel || (runRows[0] ? String(runRows[0].scan_id) : "");
  const [q, setQ] = useState("");
  const [tool, setTool] = useState("");
  const [onlyBad, setOnlyBad] = useState(false);
  const path = job ? `/scan/artifacts?job_id=${encodeURIComponent(job)}&limit=1000` : scanId ? `/scan/artifacts?scan_id=${encodeURIComponent(scanId)}&limit=1000` : null;
  const cmds = useSrv<{ rows: SrvArtifact[]; live: SrvArtifact[] }>(path, { poll: job ? 4000 : undefined });
  const all = useMemo(() => {
    const d = cmds.data; if (!d) return [] as Cmd[];
    const seen = new Set(d.rows.map((r) => r.id));
    return [...d.rows, ...(d.live ?? []).filter((r) => r.id == null || !seen.has(r.id)).reverse()].map(fromSrv);
  }, [cmds.data]);
  const rows = filterCmds(all, q, tool, onlyBad);
  const tools = [...new Set(all.map((c) => c.tool).filter(Boolean))].sort();
  const run = runRows.find((r) => String(r.scan_id) === scanId);
  const [del, setDel] = useState<{ kind: "run" | "cmd"; cmd?: Cmd } | null>(null);
  const label = job ? `job-${job}` : `scan-${scanId}`;
  const errs = all.filter(bad).length;

  const doDelete = async () => {
    if (!del) return;
    const r = del.kind === "cmd" ? await easmFetch(`/scan/artifacts/${del.cmd!.numId}`, { method: "DELETE" })
      : await easmFetch(`/scan/artifacts?${job ? `job_id=${encodeURIComponent(job)}` : `scan_id=${encodeURIComponent(scanId)}`}`, { method: "DELETE" });
    if (!r.ok) { toast(r.status === 403 ? "Only an admin can delete scan evidence" : r.error ?? "Delete failed", "alert"); return; }
    const n = (r.data as { deleted?: number } | undefined)?.deleted;
    toast(del.kind === "cmd" ? "Command deleted" : `Deleted ${fmtN(n ?? 0)} recorded commands`, "trash");
    if (del.kind === "run") { setSel(""); if (job) setSp({ tab: "artifacts" }); void runs.reload(); }
    void cmds.reload();
  };

  return (
    <div className="ea-split">
      <div className="card" style={{ minWidth: 0 }}>
        <div className="card-head"><h3>Runs with commands</h3>{runs.loading && <Spinner size="sm" />}</div>
        <div className="ea-runlist">
          {job && <button className="on"><b>Live job {job}</b><span className="small muted">commands while it runs</span></button>}
          {runRows.map((r) => (
            <button key={r.scan_id} className={!job && String(r.scan_id) === scanId ? "on" : ""} onClick={() => { setSel(String(r.scan_id)); if (job) setSp({ tab: "artifacts" }); }}>
              <span className="row" style={{ gap: 6 }}><b>#{r.scan_id}</b><span className="ellipsis grow" title={r.scope ?? ""}>{r.scope ?? "removed run"}</span>{r.errors > 0 && <span className="ea-pill bad">{r.errors}</span>}</span>
              <span className="small muted">{fmtN(r.n)} commands · {r.status ? cap(r.status) : "—"} · <Ago at={r.last_at} /></span>
            </button>
          ))}
          {!runRows.length && !runs.loading && <div className="ea-empty-sm">{runs.error ? `Could not load runs: ${runs.error}` : "No scan has recorded commands yet."}</div>}
        </div>
      </div>
      <div className="col" style={{ gap: 12, minWidth: 0 }}>
        <OpsStats items={[
          { key: "n", label: "Commands", value: fmtN(all.length), sub: run ? `${run.tools.length} tools` : job ? "live job" : "", icon: "terminal" },
          { key: "bad", label: "Non-zero exits", value: fmtN(errs), sub: "error, timeout or cancel", tone: errs ? "crit" : "good", icon: "alert", active: onlyBad, onClick: () => setOnlyBad(!onlyBad) },
          { key: "ms", label: "Tool time", value: ms(all.reduce((s, c) => s + (c.ms ?? 0), 0)), sub: "sum of command durations", icon: "clock" },
          { key: "out", label: "Output kept", value: fmtBytes(all.reduce((s, c) => s + (c.bytes ?? 0), 0)), sub: `${all.filter((c) => c.truncated).length} capped`, icon: "archive" },
        ]} />
        <div className="ea-filters">
          <SearchInput value={q} onChange={setQ} placeholder="Search commands, hosts and output" />
          <ESelect size="sm" value={tool} onChange={setTool} options={[{ value: "", label: "All tools" }, ...tools.map((t) => ({ value: t, label: t }))]} />
          <span className="spacer" />
          {path && <a className="btn sm" href={easmFileUrl(path)} target="_blank" rel="noreferrer"><Icon name="download" size={12} />Raw JSON</a>}
          <button className="btn sm" disabled={!all.length} onClick={() => download(`${label}-commands.txt`, all.map((c) => `# ${c.phase} · ${c.tool} · ${c.exit == null ? "" : `exit ${c.exit}`} · ${c.at ?? ""}\n$ ${c.command}\n${c.output}\n`).join("\n"))}><Icon name="download" size={12} />Download all</button>
          <button className="btn sm danger" disabled={!path || !all.length} onClick={() => setDel({ kind: "run" })}><Icon name="trash" size={12} />Delete run's commands</button>
        </div>
        <FilterChips chips={[q && { key: "q", label: `Text: ${q}`, clear: () => setQ("") }, tool && { key: "t", label: `Tool: ${tool}`, clear: () => setTool("") }, onlyBad && { key: "b", label: "Non-zero exits", clear: () => setOnlyBad(false) }].filter(Boolean) as { key: string; label: string; clear: () => void }[]}
          onClear={() => { setQ(""); setTool(""); setOnlyBad(false); }} />
        {cmds.error ? <div className="callout warn small">Could not load commands: {cmds.error}</div>
          : cmds.loading && !cmds.data ? <div className="ea-empty-sm"><Spinner size="sm" /> Loading commands…</div>
          : !path ? <div className="ea-empty-sm">Pick a run on the left.</div>
          : <CmdTable rows={rows} label={label} onDelete={(c) => setDel({ kind: "cmd", cmd: c })} />}
      </div>
      <ConfirmDialog open={!!del} danger onClose={() => setDel(null)} confirmLabel="Delete"
        title={del?.kind === "cmd" ? "Delete this command record?" : `Delete every recorded command of ${job ? `job ${job}` : `run #${scanId}`}?`}
        body={del?.kind === "cmd" ? <>Removes the stored command and its output. The scan's findings stay.</> : <>Removes {fmtN(all.length)} recorded commands and their outputs. The scan's hosts, ports and findings stay. This cannot be undone.</>}
        onConfirm={() => void doDelete()} />
    </div>
  );
}

function DemoArtifacts() {
  const scans = useColl("scans").rows;
  const [sp] = useSearchParams();
  const withArts = scans.filter((s) => s.artifacts.length).sort((a, b) => b.startedAt.localeCompare(a.startedAt));
  const [sel, setSel] = useState(sp.get("run") ?? "");
  const cur = withArts.find((s) => s.id === sel || String(s.num) === sel) ?? withArts[0];
  const [q, setQ] = useState(""); const [tool, setTool] = useState(""); const [onlyBad, setOnlyBad] = useState(false);
  const all: Cmd[] = (cur?.artifacts ?? []).map((a) => ({ id: a.id, phase: a.phase, tool: a.tool, command: a.command, exit: a.exitCode, ms: a.durationMs, bytes: a.bytesOut, truncated: a.truncated, timedOut: a.timedOut, output: a.output, ip: a.ip, at: cur?.startedAt }));
  const tools = [...new Set(all.map((c) => c.tool))].sort();
  return (
    <div className="ea-split">
      <div className="card" style={{ minWidth: 0 }}>
        <div className="card-head"><h3>Runs with commands</h3></div>
        <div className="ea-runlist">
          {withArts.map((s) => <button key={s.id} className={cur?.id === s.id ? "on" : ""} onClick={() => setSel(s.id)}><span className="row" style={{ gap: 6 }}><b>#{s.num}</b><span className="ellipsis grow">{s.scope}</span></span><span className="small muted">{s.artifacts.length} commands · {cap(s.status)} · <Ago at={s.startedAt} /></span></button>)}
          {!withArts.length && <div className="ea-empty-sm">No scan has recorded commands yet.</div>}
        </div>
      </div>
      <div className="col" style={{ gap: 12, minWidth: 0 }}>
        <div className="ea-filters">
          <SearchInput value={q} onChange={setQ} placeholder="Search commands, hosts and output" />
          <ESelect size="sm" value={tool} onChange={setTool} options={[{ value: "", label: "All tools" }, ...tools.map((t) => ({ value: t, label: t }))]} />
          <button className={`btn sm ${onlyBad ? "primary" : ""}`} onClick={() => setOnlyBad(!onlyBad)}>Non-zero exits</button>
        </div>
        {cur ? <CmdTable rows={filterCmds(all, q, tool, onlyBad)} label={`scan-${cur.num}`} /> : <div className="ea-empty-sm">Pick a run on the left.</div>}
      </div>
    </div>
  );
}

export function ScanArtifacts() {
  return useEaMode() === "remote" ? <RemoteArtifacts /> : <DemoArtifacts />;
}
