import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon } from "../uvm/Icon";
import { Toggle, Tone } from "../uvm/kit";
import {
  getTenableSc,
  getTenableScOptions,
  listLobs,
  saveTenableSc,
  syncTenableSc,
  testTenableSc,
  type TenableRule,
} from "../../api/client";

/**
 * Tenable Security Center — pull finished scan results automatically.
 *
 * Each pulled result goes through the same import as an upload: assets matched on scanner
 * UUID, FQDN, NetBIOS, MAC, then IP within the LOB; per-host history; close on rescan.
 * Routing rules say which LOB a result belongs to (each domain has its own scanner /
 * repository); a result no rule matches is skipped and listed, never guessed.
 */
export function TenableScPanel() {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ["tenable-sc"],
    queryFn: getTenableSc,
    refetchInterval: (q) => (q.state.data?.state?.running ? 3000 : false),
  });
  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs() });
  const s = query.data;
  const [form, setForm] = useState({ base_url: "", access_key: "", secret_key: "", verify_tls: true, enabled: false, interval_hours: 6, lookback_days: 14, initial_history_days: 0, max_concurrent_downloads: 3 });
  const [rules, setRules] = useState<TenableRule[]>([]);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [opts, setOpts] = useState<{ repositories: { id: string; name: string }[]; recent_scans: string[] } | null>(null);

  useEffect(() => {
    if (!s) return;
    setForm({ base_url: s.base_url, access_key: "", secret_key: "", verify_tls: s.verify_tls, enabled: s.enabled, interval_hours: s.interval_hours, lookback_days: s.lookback_days, initial_history_days: s.initial_history_days ?? 0, max_concurrent_downloads: s.max_concurrent_downloads ?? 3 });
    setRules(s.rules);
  }, [s]);

  const fail = (e: any) => setMessage({ ok: false, text: e?.response?.data?.detail ?? "Request failed" });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["tenable-sc"] });
  const save = useMutation({
    mutationFn: () => saveTenableSc({ ...form, access_key: form.access_key || undefined, secret_key: form.secret_key || undefined, rules }),
    onSuccess: () => { setMessage({ ok: true, text: "Saved" }); refresh(); },
    onError: fail,
  });
  const test = useMutation({ mutationFn: testTenableSc, onSuccess: (r) => setMessage({ ok: r.ok, text: r.detail }), onError: fail });
  const load = useMutation({ mutationFn: getTenableScOptions, onSuccess: setOpts, onError: fail });
  const sync = useMutation({ mutationFn: syncTenableSc, onSuccess: refresh, onError: fail });

  if (!s) return <div className="panel panel-p sub">Loading…</div>;
  const lobs = lobsQuery.data ?? [];
  const running = !!s.state?.running;
  const results = s.state?.results ?? [];
  const firstSync = !s.state?.listed_through;
  const setRule = (i: number, patch: Partial<TenableRule>) => setRules(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)));

  return (
    <>
      <div className="panel panel-p stack">
        <div className="row">
          <span className="h2 grow">Connection</span>
          <Toggle checked={form.enabled} label="Pull automatically" onChange={(v) => setForm({ ...form, enabled: v })} />
          <span className="sub">every</span>
          <input className="input input-sm num" style={{ width: 60 }} type="number" min={1} max={168} aria-label="Interval hours" value={form.interval_hours} onChange={(e) => setForm({ ...form, interval_hours: Number(e.target.value) })} />
          <span className="sub">h</span>
        </div>
        <div className="grid3">
          <div className="field"><label htmlFor="tsc-url">Security Center URL</label><input id="tsc-url" className="input" placeholder="https://sc.example.local" value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} /></div>
          <div className="field"><label htmlFor="tsc-ak">Access key</label><input id="tsc-ak" className="input num" autoComplete="off" placeholder={s.access_key.configured ? `set, ends ${s.access_key.hint}` : ""} value={form.access_key} onChange={(e) => setForm({ ...form, access_key: e.target.value })} /></div>
          <div className="field"><label htmlFor="tsc-sk">Secret key</label><input id="tsc-sk" className="input num" type="password" autoComplete="new-password" placeholder={s.secret_key.configured ? `set, ends ${s.secret_key.hint}` : ""} value={form.secret_key} onChange={(e) => setForm({ ...form, secret_key: e.target.value })} /></div>
        </div>
        <div className="row wrap">
          <label className="row" style={{ gap: 8, fontSize: 13 }}><Toggle checked={form.verify_tls} label="Verify TLS certificate" onChange={(v) => setForm({ ...form, verify_tls: v })} /> Verify TLS certificate</label>
          <span className="sub right">First sync: history of</span>
          <input className="input input-sm num" style={{ width: 64 }} type="number" min={0} max={3650} aria-label="Initial history days" title="0 = every result Security Center holds" value={form.initial_history_days} onChange={(e) => setForm({ ...form, initial_history_days: Number(e.target.value) })} />
          <span className="sub">days (0 = all) · later syncs re-check</span>
          <input className="input input-sm num" style={{ width: 64 }} type="number" min={1} max={365} aria-label="Lookback days" value={form.lookback_days} onChange={(e) => setForm({ ...form, lookback_days: Number(e.target.value) })} />
          <span className="sub">days · parallel downloads</span>
          <input className="input input-sm num" style={{ width: 52 }} type="number" min={1} max={8} aria-label="Parallel downloads" value={form.max_concurrent_downloads} onChange={(e) => setForm({ ...form, max_concurrent_downloads: Number(e.target.value) })} />
        </div>
        <div className="sub">
          {firstSync
            ? "The first sync imports every completed result in that history, oldest first; each host's open / fixed state is rebuilt in scan order."
            : `Results listed up to ${new Date(s.state!.listed_through!).toLocaleString()}; the next sync takes everything after that not yet imported.`}
        </div>
      </div>

      <div className="panel panel-p stack">
        <div className="row">
          <div className="grow"><span className="h2">Which LOB a scan belongs to</span><div className="sub">Repository and scan-name rules first; then the LOB whose IP ranges hold most of the scanned hosts. Unmatched results are skipped.</div></div>
          <button className="btn btn-ghost btn-sm" disabled={load.isPending} onClick={() => load.mutate()}>{load.isPending ? "Loading…" : "Load from Security Center"}</button>
          <button className="btn btn-sm" onClick={() => setRules([...rules, { field: "repository", value: "", lob_id: lobs[0]?.id ?? "" }])}><Icon name="plus" size={14} /> Rule</button>
        </div>
        {rules.length === 0 && <div className="empty" style={{ padding: 14 }}>No rules yet — nothing will be imported.</div>}
        {rules.map((rule, i) => (
          <div key={i} className="row">
            <span className="sub" style={{ width: 18 }}>{i + 1}</span>
            <select className="input input-sm" style={{ width: 170 }} aria-label="Match on" value={rule.field} onChange={(e) => setRule(i, { field: e.target.value as TenableRule["field"] })}>
              <option value="repository">Repository is</option>
              <option value="scan_name">Scan name contains</option>
              <option value="ip_range">Host IPs in range</option>
            </select>
            <input className="input input-sm grow" aria-label="Value" list={`tsc-${rule.field}`} placeholder={rule.field === "ip_range" ? "10.10.0.0/16, 10.20.0.0/16" : ""} value={rule.value} onChange={(e) => setRule(i, { value: e.target.value })} />
            <span className="sub">→</span>
            <select className="input input-sm" style={{ width: 220 }} aria-label="LOB" value={rule.lob_id} onChange={(e) => setRule(i, { lob_id: e.target.value })}>
              {lobs.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
            </select>
            <button aria-label="Remove rule" onClick={() => setRules(rules.filter((_, j) => j !== i))}><Icon name="trash" size={15} /></button>
          </div>
        ))}
        <datalist id="tsc-repository">{(opts?.repositories ?? []).map((r) => <option key={r.id} value={r.name} />)}</datalist>
        <datalist id="tsc-scan_name">{(opts?.recent_scans ?? []).map((n) => <option key={n} value={n} />)}</datalist>
      </div>

      <div className="panel panel-p row wrap">
        <span className="sub grow" style={{ color: message ? (message.ok ? "#5fae86" : "#fca5a5") : undefined }}>
          {message?.text ?? (running ? `Sync running… ${s.state?.done ?? 0} of ${s.state?.total ?? "?"} result(s)${s.state?.current_import ? ` · importing ${s.state.current_import.name ?? s.state.current_import.id}${s.state.current_import.percent != null ? ` (${Math.round(s.state.current_import.percent)}%)` : ""}` : ""}` : s.state?.stale ? "The last sync stopped without finishing (restart) — Sync now continues it." : s.state?.status === "failed" ? `Last sync failed: ${s.state.error}` : s.state?.finished_at ? `Last sync ${new Date(s.state.finished_at).toLocaleString()}: ${s.state.imported?.length ?? 0} imported, ${s.state.skipped?.length ?? 0} skipped` : "Never synced")}
        </span>
        <button className="btn" disabled={test.isPending} onClick={() => test.mutate()}>{test.isPending ? "Testing…" : "Test"}</button>
        <button className="btn" disabled={running || sync.isPending} onClick={() => sync.mutate()}>{running ? "Syncing…" : "Sync now"}</button>
        <button className="btn btn-primary" disabled={save.isPending} onClick={() => save.mutate()}>Save</button>
      </div>

      {results.length > 0 && (running || results.some((r) => r.stage === "failed")) && (
        <div className="tablewrap">
          <div className="tbar"><span className="h2 grow">This sync</span><span className="sub">{s.state?.done ?? 0} / {s.state?.total ?? results.length}</span></div>
          <table>
            <thead><tr><th style={{ textAlign: "left" }}>Result</th><th>Finished</th><th>Stage</th><th>Downloaded</th><th>Findings</th></tr></thead>
            <tbody>
              {results.slice(-50).map((r) => (
                <tr key={r.id}>
                  <td style={{ padding: "8px 14px" }}>{r.name ?? r.id}{r.resumed ? <span className="sub"> · resumed</span> : null}{r.error ? <div className="sub" style={{ color: "#fca5a5" }}>{r.error}</div> : null}</td>
                  <td className="num" style={{ textAlign: "center" }}>{r.finish_time ? new Date(r.finish_time).toLocaleString() : "—"}</td>
                  <td style={{ textAlign: "center" }}><Tone tone={r.stage === "complete" ? "low" : r.stage === "failed" ? "crit" : r.stage === "skipped" ? "med" : "info"}>{r.stage}</Tone></td>
                  <td className="num" style={{ textAlign: "center" }}>{r.bytes ? `${(r.bytes / 1e6).toFixed(1)} MB` : "—"}</td>
                  <td className="num" style={{ textAlign: "center" }}>{r.findings ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {(s.state?.skipped?.length ?? 0) > 0 && (
        <details className="fold">
          <summary>Skipped — no LOB rule matched <span className="sub right" style={{ fontWeight: 400 }}>{s.state!.skipped!.length}</span></summary>
          <div className="body">{s.state!.skipped!.map((r) => <div key={r.id} className="sub">{r.name}</div>)}</div>
        </details>
      )}

      {s.recent_imports.length > 0 && (
        <div className="tablewrap">
          <div className="tbar"><span className="h2">Recently pulled</span></div>
          <table>
            <thead><tr><th style={{ textAlign: "left" }}>Scan</th><th>Scanned</th><th>Hosts</th><th>Findings</th><th>Status</th></tr></thead>
            <tbody>
              {s.recent_imports.map((r) => (
                <tr key={r.id}>
                  <td style={{ padding: "8px 14px" }}>{r.name}</td>
                  <td className="num" style={{ textAlign: "center" }}>{r.scan_time ? new Date(r.scan_time).toLocaleString() : "—"}</td>
                  <td className="num" style={{ textAlign: "center" }}>{r.hosts}</td>
                  <td className="num" style={{ textAlign: "center" }}>{r.findings}</td>
                  <td style={{ textAlign: "center" }}><Tone tone={r.status === "complete" ? "low" : r.status === "failed" ? "crit" : "info"}>{r.status}</Tone></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
