/**
 * Push to Vulnerability Management: open external findings are imported into the console's vulnerability module, one
 * import per line of business; findings fixed here close there on the next push.
 * Routes: GET/PUT/POST /api/easm/vm/push, GET /api/easm/vm/preview, and the console's GET /api/jobs/{id} for progress.
 */
import { useCallback, useEffect, useState, type CSSProperties } from "react";
import { Modal, Toggle, Field, Progress, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { backendFetch } from "../../data/platform";
import { easmFetch, isRemote, reloadRemote } from "../../live/easm";
import { ESelect, fmtN, cap, dateTime, agoShort } from "./common";
import { useInterval } from "./riskkit";

type Sev = "info" | "low" | "medium" | "high" | "critical";
interface VmLast { at: string; trigger: string; hosts: number; findings: number; unmatched: number; imports: number; failed: number }
interface VmConfig { enabled: boolean; auto: boolean; min_severity: Sev; include_accepted: boolean; default_lob: string; last: VmLast | null }
export interface VmJob {
  id: string; kind?: string; label?: string; status: "queued" | "running" | "complete" | "failed" | "cancelled";
  progress: { stage: string; done: number; total: number; percent?: number | null; detail?: string | null };
  result?: VmResult | null; error?: string | null; created_at?: string; finished_at?: string | null;
}
interface VmImport { scan_import_id?: string; name?: string; status?: string; findings?: number; hosts?: number; error?: string | null; lob?: string }
interface VmResult { hosts?: number; findings?: number; unmatched?: number; imports?: VmImport[]; at?: string; trigger?: string; lobs?: VmPreview["lobs"] }
interface VmStatus { config: VmConfig; lobs: { id: string; name: string }[]; job: VmJob | null }
interface VmPreview { lobs: { lob_id: string; lob: string; hosts: number; findings: number }[]; hosts: number; findings: number; unmatched: number; unmatched_sample: string[]; via: { inventory: number; asset: number; default: number }; min_severity: string }

const SEVS: Sev[] = ["critical", "high", "medium", "low", "info"];
const ENDED = ["complete", "failed", "cancelled"];
export const VM_PUSH_WHAT = "Open external findings are imported into Vulnerability Management per line of business (from the console inventory, the asset or seed LOB, or the default LOB), and fixed ones close there on the next push.";

export function VmPushModal({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const remote = isRemote();
  const [st, setSt] = useState<VmStatus | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [pv, setPv] = useState<VmPreview | null>(null);
  const [pvErr, setPvErr] = useState<string | null>(null);
  const [pvBusy, setPvBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [denied, setDenied] = useState(false);
  const [starting, setStarting] = useState(false);
  const [job, setJob] = useState<VmJob | null>(null);

  const load = useCallback(async () => {
    const r = await easmFetch<VmStatus>("/vm/push");
    if (!r.ok || !r.data) { setErr(r.error ?? "Could not read the push settings"); return; }
    setErr(null); setSt(r.data);
    if (r.data.job) setJob(r.data.job);
  }, []);
  const preview = useCallback(async () => {
    setPvBusy(true);
    const r = await easmFetch<VmPreview>("/vm/preview");
    setPvBusy(false);
    if (!r.ok || !r.data) { setPvErr(r.error ?? "Preview failed"); return; }
    setPvErr(null); setPv(r.data);
  }, []);
  useEffect(() => { if (remote) { void load(); void preview(); } }, [remote, load, preview]);

  const running = !!job && !ENDED.includes(job.status);
  useInterval(async () => {
    if (!job) return;
    const r = await backendFetch<VmJob>(`/api/jobs/${encodeURIComponent(job.id)}`, { background: true });
    if (!r.ok || !r.data) return;
    setJob(r.data);
    if (ENDED.includes(r.data.status)) {
      if (r.data.status === "complete") { toast("Push to Vulnerability Management finished", "check"); reloadRemote("findings"); }
      else toast(r.data.error || `The push ${r.data.status}`, "alert");
      void load();
    }
  }, 2000, running);

  const save = async (c: Partial<Omit<VmConfig, "last">>) => {
    if (!st) return;
    setSaving(true);
    const r = await easmFetch<{ ok: boolean; config: VmConfig }>("/vm/push", { method: "PUT", body: c });
    setSaving(false);
    if (r.status === 403) { setDenied(true); toast("Only an admin can change this", "alert"); return; }
    if (!r.ok) { toast(r.error ?? "Save failed", "alert"); return; }
    if (r.data?.config) setSt({ ...st, config: r.data.config });
    toast("Push settings saved", "check");
    if ("min_severity" in c || "include_accepted" in c || "default_lob" in c) void preview();
  };
  const start = async () => {
    setStarting(true);
    const r = await easmFetch<{ ok: boolean; job: VmJob }>("/vm/push", { method: "POST" });
    setStarting(false);
    if (!r.ok || !r.data?.job) { toast(r.error ?? "Could not start the push", "alert"); if (r.status === 409) void load(); return; }
    setJob(r.data.job);
    toast("Push started", "upload");
  };

  const cfg = st?.config;
  const res = job?.status === "complete" ? job.result ?? null : null;
  const pct = job ? (job.progress.percent ?? (job.progress.total ? Math.round((job.progress.done / job.progress.total) * 100) : running ? 0 : 100)) : 0;
  return (
    <Modal open onClose={onClose} size="wide" title="Push to Vulnerability Management"
      footer={<><span className="small muted">{cfg?.last ? <>Last push {agoShort(cfg.last.at)} ({cfg.last.trigger}): {fmtN(cfg.last.findings)} findings on {fmtN(cfg.last.hosts)} hosts{cfg.last.failed ? `, ${cfg.last.failed} import(s) failed` : ""}</> : remote && cfg ? "Never pushed" : ""}</span>
        <div className="spacer" /><button className="btn" onClick={onClose}>Close</button>
        {remote && <button className="btn primary" disabled={!cfg?.enabled || running || starting || !st} title={cfg && !cfg.enabled ? "Turn the push on first" : undefined} onClick={() => void start()}><Icon name="upload" size={14} />{running ? "Pushing…" : starting ? "Starting…" : "Push now"}</button>}</>}>
      <div className="ea-rk-vm">
        <div className="ea-rk-note">{VM_PUSH_WHAT}</div>
        {!remote && <div className="callout info small"><Icon name="info" size={14} /> Available with the console backend. In demo mode, select exposures and use "Push to Vulnerabilities" in the bulk bar.</div>}
        {remote && err && <div className="callout warn small"><Icon name="alert" size={14} /> {err} <button className="btn sm" onClick={() => void load()}>Retry</button></div>}
        {remote && !st && !err && <div className="small muted">Loading…</div>}
        {cfg && st && (
          <>
            {denied && <div className="callout info small"><Icon name="lock" size={14} /> Only an admin can change these settings.</div>}
            <div className="grid g2" style={{ gap: 12 }}>
              <Field label="Push">
                <div className="col" style={{ gap: 8 }}>
                  <label className="row small" style={{ gap: 8 }}><Toggle on={cfg.enabled} disabled={saving} label="Push on" onChange={(v) => void save({ enabled: v })} />Push to Vulnerability Management</label>
                  <label className="row small" style={{ gap: 8 }}><Toggle on={cfg.auto} disabled={saving || !cfg.enabled} label="After each scan" onChange={(v) => void save({ auto: v })} />Push automatically after each scan</label>
                  <label className="row small" style={{ gap: 8 }}><Toggle on={cfg.include_accepted} disabled={saving} label="Include accepted" onChange={(v) => void save({ include_accepted: v })} />Include risk-accepted findings</label>
                </div>
              </Field>
              <div className="col" style={{ gap: 10 }}>
                <Field label="Lowest severity pushed"><ESelect value={cfg.min_severity} disabled={saving} onChange={(v) => void save({ min_severity: v as Sev })} options={SEVS.map((s) => ({ value: s, label: cap(s) }))} /></Field>
                <Field label="Default line of business" hint="Used when neither the console inventory nor the asset or seed names one. Without it, such hosts are not pushed.">
                  <ESelect value={cfg.default_lob} disabled={saving} placeholder="None (skip unmatched hosts)" onChange={(v) => void save({ default_lob: v })} options={[{ value: "", label: "None (skip unmatched hosts)" }, ...st.lobs.map((l) => ({ value: l.id, label: l.name }))]} />
                </Field>
              </div>
            </div>
          </>
        )}
        {job && (
          <div className="card"><div className="card-body col" style={{ gap: 8 }}>
            <div className="row" style={{ gap: 8 }}>
              <b className="small">{running ? "Pushing" : job.status === "complete" ? "Push finished" : `Push ${job.status}`}</b>
              <span className={`ea-pill ${job.status === "complete" ? "live" : job.status === "failed" ? "bad" : "info"}`}>{job.status}</span>
              <span className="small muted">{job.progress.stage}{job.progress.detail ? ` · ${job.progress.detail}` : ""}{job.progress.total ? ` · ${job.progress.done}/${job.progress.total} LOBs` : ""}</span>
              <span className="spacer" />{job.finished_at && <span className="xs muted" title={dateTime(job.finished_at)}>{agoShort(job.finished_at)}</span>}
            </div>
            <Progress value={pct} indeterminate={running && !job.progress.total} />
            {job.error && <div className="small" style={{ color: "var(--crit)" }}>{job.error}</div>}
            {res?.imports && (
              <table className="ea-rk-vm-tbl"><thead><tr><th>Line of business</th><th>Import</th><th>Status</th><th className="n">Hosts</th><th className="n">Findings</th></tr></thead>
                <tbody>{res.imports.map((i, n) => (
                  <tr key={i.scan_import_id ?? n}><td>{i.lob ?? "—"}</td><td className="small ellipsis" title={i.name}>{i.name ?? "—"}</td>
                    <td><span className={`ea-pill ${i.status === "complete" ? "live" : "bad"}`} title={i.error ?? undefined}>{i.status ?? "—"}</span></td>
                    <td className="n">{fmtN(i.hosts ?? 0)}</td><td className="n">{fmtN(i.findings ?? 0)}</td></tr>
                ))}{!res.imports.length && <tr><td colSpan={5} className="small muted">Nothing matched the push rules, so no import was made.</td></tr>}</tbody></table>
            )}
          </div></div>
        )}
        {remote && (
          <div className="card"><div className="card-head"><h3>What the next push sends</h3><span className="spacer" /><button className="btn sm" disabled={pvBusy} onClick={() => void preview()}><Icon name="refresh" size={13} />{pvBusy ? "Checking…" : "Refresh"}</button></div>
            <div className="card-body col" style={{ gap: 10 }}>
              {pvErr && <div className="small" style={{ color: "var(--crit)" }}>{pvErr}</div>}
              {!pv && !pvErr && <div className="small muted">Loading…</div>}
              {pv && <>
                <div className="ea-rk-vm-grid">
                  <div className="ea-rk-kpi"><span className="l">Findings</span><span className="v">{fmtN(pv.findings)}</span><span className="s">{cap(pv.min_severity)} and above</span></div>
                  <div className="ea-rk-kpi"><span className="l">Hosts</span><span className="v">{fmtN(pv.hosts)}</span><span className="s">in {pv.lobs.length} LOB{pv.lobs.length === 1 ? "" : "s"}</span></div>
                  <div className="ea-rk-kpi"><span className="l">LOB found by</span><span className="v" style={{ fontSize: 15 }}>{fmtN(pv.via.inventory)} / {fmtN(pv.via.asset)} / {fmtN(pv.via.default)}</span><span className="s">inventory / asset or seed / default</span></div>
                  <div className="ea-rk-kpi" style={{ "--tone": pv.unmatched ? "var(--high)" : "transparent" } as CSSProperties}><span className="l">Hosts skipped</span><span className="v">{fmtN(pv.unmatched)}</span><span className="s">no line of business</span></div>
                </div>
                {pv.lobs.length > 0 && <table className="ea-rk-vm-tbl"><thead><tr><th>Line of business</th><th className="n">Hosts</th><th className="n">Findings</th></tr></thead>
                  <tbody>{pv.lobs.map((l) => <tr key={l.lob_id}><td>{l.lob}</td><td className="n">{fmtN(l.hosts)}</td><td className="n">{fmtN(l.findings)}</td></tr>)}</tbody></table>}
                {pv.unmatched > 0 && <div className="small muted">Skipped hosts include {pv.unmatched_sample.slice(0, 8).join(", ")}{pv.unmatched > 8 ? "…" : ""}. Set a default line of business or give these assets a LOB to include them.</div>}
              </>}
            </div></div>
        )}
      </div>
    </Modal>
  );
}
