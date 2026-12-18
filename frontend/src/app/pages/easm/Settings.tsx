import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, Toggle, ConfirmDialog, DataTable, SearchInput, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { personName } from "../../data/core";
import { rulesSlice, exposurePoliciesSlice, reportsSlice, reportRunsSlice, eaTicketsSlice, viewsSlice, integrationsSlice, vmPushSlice, cloudSlice, pathsSlice, dailySlice, SETTINGS, settingsSlice, logEa, tagLibrarySlice, auditSlice, scansSlice, failuresSlice, hostsSlice, targetsSlice, portsSlice, webSlice, certsSlice, findingsSlice, changesSlice, alertsSlice, channelsSlice, domainsSlice, subdomainsSlice, dnsSlice, takeoversSlice, candidatesSlice, identitiesSlice, leakedSlice, reconSlice, campaignsSlice, historySlice, nodesSlice, remediationSlice, baselineSlice, policiesSlice, savedQueriesSlice, refListsSlice, workflowsSlice, type SettingDef, type AuditEntry } from "../../data/easm";
import { easmConnSlice, remoteSlice, checkEasm, loadRemote, reloadAll, isRemote, easmFetch, REMOTE, type RemoteKey } from "../../live/easm";
import { EaFrame } from "./frame";
import { ESelect, CopyMenu, agoShort, dateTime, fmtN, Brand } from "./common";
import { saveSettings, overlaySlice } from "./actions";

type Tab = "server" | "pipeline" | "engines" | "osint" | "limits" | "connectors" | "data" | "tags" | "audit";
const TABS: { value: Tab; label: string; group?: string }[] = [
  { value: "server", label: "Service" },
  { value: "pipeline", label: "Pipeline", group: "Pipeline" },
  { value: "engines", label: "Engines", group: "Engines" },
  { value: "osint", label: "Passive & OSINT", group: "Passive & OSINT" },
  { value: "limits", label: "Limits & exclusions", group: "Limits" },
  { value: "connectors", label: "Connectors" },
  { value: "data", label: "Artifacts & data", group: "Artifacts" },
  { value: "tags", label: "Tags" },
  { value: "audit", label: "Audit log" },
];

/** One setting row: label + help on the left, the right control for its type on the right. */
export function SettingRow({ def, value, onChange }: { def: SettingDef; value: string | number | boolean | undefined; onChange: (v: string | number | boolean) => void }) {
  const v = value ?? def.def;
  let ctl;
  if (def.type === "bool") ctl = <Toggle on={!!v} onChange={(x) => onChange(x)} label={def.label} />;
  else if (def.type === "select") ctl = <ESelect value={String(v)} onChange={(x) => onChange(x)} options={def.options ?? []} style={{ width: "100%" }} />;
  else if (def.type === "number") {
    const n = Number(v);
    const bad = Number.isNaN(n) || (def.min !== undefined && n < def.min) || (def.max !== undefined && n > def.max);
    ctl = <span className="col" style={{ gap: 2, width: "100%", alignItems: "flex-end" }}>
      <input className="input" type="number" style={{ width: "100%", textAlign: "right", borderColor: bad ? "var(--crit)" : undefined }} value={String(v)} min={def.min} max={def.max} onChange={(e) => onChange(e.target.value === "" ? "" : Number(e.target.value))} aria-label={def.label} />
      {bad && <span className="xs" style={{ color: "var(--crit)" }}>{def.min ?? 0}–{fmtN(def.max ?? 0)}</span>}
    </span>;
  } else if (def.type === "secret") ctl = <input className="input" type="password" autoComplete="off" style={{ width: "100%" }} placeholder={v ? "•••••• (set — type to replace)" : "Not set"} value={typeof v === "string" && v !== "(set)" ? v : ""} onChange={(e) => onChange(e.target.value)} aria-label={def.label} />;
  else ctl = <input className="input" style={{ width: "100%" }} value={String(v)} maxLength={2000} onChange={(e) => onChange(e.target.value)} aria-label={def.label} />;
  return (
    <div className="ea-set">
      <div className="col minw0" style={{ gap: 2 }}><span className="strong small">{def.label}</span>{def.help && <span className="h">{def.help}</span>}</div>
      <div className="ctl">{ctl}</div>
    </div>
  );
}

function validDraft(draft: Record<string, string | number | boolean>) {
  for (const [k, v] of Object.entries(draft)) {
    const d = SETTINGS.find((s) => s.key === k);
    if (d?.type === "number") { const n = Number(v); if (v === "" || Number.isNaN(n) || (d.min !== undefined && n < d.min) || (d.max !== undefined && n > d.max)) return `${d.label} must be between ${d.min} and ${fmtN(d.max ?? 0)}`; }
  }
  return null;
}

function GroupSettings({ groups }: { groups: string[] }) {
  const toast = useToast();
  const s = settingsSlice.use();
  const [draft, setDraft] = useState<Record<string, string | number | boolean>>({});
  const dirty = Object.keys(draft).length > 0;
  const err = validDraft(draft);
  const save = async () => {
    if (err) return toast(err, "alert");
    // secrets are never kept in the browser in clear: demo mode stores a "(set)" marker only
    const out = Object.fromEntries(Object.entries(draft).map(([k, v]) => [k, SETTINGS.find((d) => d.key === k)?.type === "secret" && !isRemote() && v ? "(set)" : v]));
    const r = await saveSettings(out);
    toast(r.message, r.ok ? "check" : "alert");
    if (r.ok) setDraft({});
  };
  return (
    <div className="card">
      <div className="card-head">
        <h3>{groups.join(" · ")}</h3>
        <div className="row">
          {dirty && <span className="small muted">{Object.keys(draft).length} unsaved change(s)</span>}
          <button className="btn sm" disabled={!dirty} onClick={() => setDraft({})}>Discard</button>
          <button className="btn sm primary" disabled={!dirty || !!err} onClick={() => void save()}>Save</button>
        </div>
      </div>
      <div className="card-body">
        {groups.map((g) => (
          <div key={g} className="col" style={{ gap: 0 }}>
            {groups.length > 1 && <div className="section-label" style={{ margin: "8px 0 4px" }}>{g}</div>}
            {SETTINGS.filter((d) => d.group === g).map((d) => <SettingRow key={d.key} def={d} value={d.key in draft ? draft[d.key] : s[d.key]} onChange={(v) => setDraft((x) => ({ ...x, [d.key]: v }))} />)}
          </div>
        ))}
        {err && <div className="small" style={{ color: "var(--crit)", paddingTop: 8 }}>{err}</div>}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- service status */
function ServerTab() {
  const toast = useToast();
  const conn = easmConnSlice.use();
  const remote = remoteSlice.use();
  const [busy, setBusy] = useState(false);
  const live = isRemote();
  const keys = Object.keys(REMOTE) as RemoteKey[];
  const chk = conn.lastCheck;
  return (
    <div className="ea-grid-2-1">
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        {!live && (
          <div className="callout info"><Icon name="flag" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>
            <b>Demo mode.</b> The console is not connected to its backend, so External ASM shows sample data for an example operator and scans are simulated in the browser.
          </div></div>
        )}
        {live && (
          <div className="card">
            <div className="card-head"><h3>External ASM service</h3><span className={`ea-pill ${chk?.ok ? "live" : chk ? "bad" : ""}`}>{chk ? (chk.ok ? "Running" : "Not answering") : "Not checked"}</span></div>
            <div className="card-body col" style={{ gap: 12 }}>
              <dl className="ea-kv">
                <dt>Runs in</dt><dd>The console backend</dd>
                <dt>Scans run</dt><dd>{chk?.scanMode === "remote" ? "On registered scanners" : "In the console (passive sources, plus any tools installed)"}</dd>
                <dt>Your access</dt><dd>{chk?.role === "admin" ? "Full" : chk?.role ? "Read only" : "—"}</dd>
                {chk?.version && <><dt>Version</dt><dd className="mono">{chk.version}</dd></>}
              </dl>
              <div className="row wrap">
                <button className="btn" disabled={busy} onClick={async () => { setBusy(true); const r = await checkEasm(); setBusy(false); toast(r.ok ? "External ASM is running" : r.error ?? "Failed", r.ok ? "check" : "alert"); }}><Icon name="activity" size={14} />Check now</button>
                <span className="spacer" />
                {chk && <span className="small muted ellipsis" style={{ maxWidth: 420 }} title={chk.detail}>{chk.detail} · {agoShort(chk.at)}</span>}
              </div>
            </div>
          </div>
        )}
        {live && (
          <div className="card">
            <div className="card-head"><h3>Data sources</h3><button className="btn sm" onClick={() => reloadAll()}><Icon name="refresh" size={13} />Reload all</button></div>
            <div className="card-body" style={{ padding: 0 }}>
              <div className="ea-tbl-scroll"><table className="tbl">
                <thead><tr><th>Collection</th><th>Route</th><th>Rows</th><th>Status</th><th>Loaded</th><th /></tr></thead>
                <tbody>{keys.map((k) => { const st = remote[k]; return (
                  <tr key={k}><td className="strong">{k}</td><td className="mono small">/api/easm{REMOTE[k].path.split("?")[0]}</td><td className="mono">{st?.rows ? fmtN(st.rows.length) : "—"}</td>
                    <td>{st?.loading ? <span className="ea-pill info">loading</span> : st?.error ? <span className="ea-pill bad" title={st.error}>error</span> : st ? <span className="ea-pill live">ok</span> : <span className="ea-pill">not loaded</span>}{st?.error && <div className="xs ellipsis" style={{ color: "var(--crit)", maxWidth: 320 }} title={st.error}>{st.error}</div>}</td>
                    <td className="small muted">{agoShort(st?.at)}</td><td><button className="btn sm ghost" onClick={() => void loadRemote(k)}>Load</button></td></tr>
                ); })}</tbody>
              </table></div>
            </div>
          </div>
        )}
      </div>
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <div className="card"><div className="card-head"><h3>How it works</h3></div><div className="card-body col small" style={{ gap: 8, color: "var(--ink-2)" }}>
          <div>External ASM is part of the console. Its data and API (<span className="mono">/api/easm</span>) sit behind the console sign-in, and your console role decides what you can do: viewers read, analysts run scans and triage, admins also change settings, connectors and scanners.</div>
          <div>Hosts that are also in the console inventory show their line of business, owner and EDR status, and external exposures can be sent to Vulnerability Management.</div>
          <div>For the full scanning tool chain (nmap, nuclei, httpx and others), register a scanner in Scanners and run it with the easm-scanner service.</div>
        </div></div>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- audit log (server) */
interface SrvAudit { id: number; at: string; actor: string; role?: string; action: string; target: string; ip?: string; status: number; detail?: string }
function ServerAudit() {
  const [q, setQ] = useState("");
  const [res, setRes] = useState("");
  const [page, setPage] = useState(1);
  const [data, setData] = useState<{ rows: SrvAudit[]; total: number; error?: string; loading: boolean }>({ rows: [], total: 0, loading: true });
  useEffect(() => {
    let off = false;
    setData((d) => ({ ...d, loading: true }));
    const t = setTimeout(async () => {
      const p = new URLSearchParams({ page: String(page), size: "100", q, status: res });
      const r = await easmFetch<{ rows: SrvAudit[]; total: number }>(`/audit?${p}`);
      if (!off) setData(r.ok && r.data ? { rows: r.data.rows, total: r.data.total, loading: false } : { rows: [], total: 0, loading: false, error: r.error });
    }, 250);
    return () => { off = true; clearTimeout(t); };
  }, [q, res, page]);
  const cols: Column<SrvAudit>[] = [
    { key: "at", header: "When", render: (a) => <span className="small" title={dateTime(a.at)}>{agoShort(a.at)}</span>, width: 110 },
    { key: "actor", header: "Who", render: (a) => <span className="ea-cell" title={a.actor}>{a.actor}{a.role ? <span className="muted xs"> · {a.role}</span> : null}</span> },
    { key: "action", header: "Action", render: (a) => <span className="ea-cell">{a.action}</span> },
    { key: "target", header: "Target", render: (a) => <span className="ea-cell" title={a.detail || a.target}>{a.target}</span>, width: 360 },
    { key: "ok", header: "Result", render: (a) => <span className={`ea-pill ${a.status < 400 ? "live" : "bad"}`}>{a.status < 400 ? "ok" : a.status === 403 ? "denied" : "failed"}</span> },
  ];
  const pages = Math.max(1, Math.ceil(data.total / 100));
  return (
    <>
      <div className="ea-filters">
        <SearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="Who, action, target" />
        <ESelect value={res} onChange={(v) => { setRes(v); setPage(1); }} placeholder="Any result" options={[{ value: "ok", label: "Succeeded" }, { value: "denied", label: "Denied or failed" }]} />
        <span className="spacer" />
        <span className="small muted">{data.loading ? "Loading…" : `${fmtN(data.total)} entries`}</span>
        <button className="btn sm ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
        <span className="small">{page} / {pages}</span>
        <button className="btn sm ghost" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</button>
      </div>
      <DataTable rows={data.rows} columns={cols} rowKey={(a) => String(a.id)} empty={<div className="ea-empty-sm">{data.error ? `Could not load the audit log: ${data.error}` : data.loading ? "Loading…" : "No audit entries match."}</div>} />
    </>
  );
}

/* ---------------------------------------------------------------- connectors */
const CONNECTORS: { key: string; name: string; brand: string; what: string; setting?: string; enable?: string }[] = [
  { key: "virustotal", name: "VirusTotal", brand: "VirusTotal", what: "IP reputation verdicts for external hosts.", setting: "vt_key" },
  { key: "otx", name: "AlienVault OTX", brand: "AlienVault", what: "Passive DNS and pulses.", setting: "otx_key" },
  { key: "securitytrails", name: "SecurityTrails", brand: "SecurityTrails", what: "Historical DNS and sub-domains.", setting: "securitytrails_key" },
  { key: "pdcp", name: "ProjectDiscovery Cloud", brand: "ProjectDiscovery", what: "asnmap organisation lookups for ASN seeds.", setting: "pdcp_key" },
  { key: "internetdb", name: "Shodan InternetDB", brand: "Shodan", what: "Keyless open-port and CPE lookups (passive)." },
  { key: "crtsh", name: "crt.sh", brand: "crt.sh", what: "Certificate transparency for sub-domain discovery (keyless)." },
  { key: "nessus", name: "Tenable Nessus", brand: "Tenable", what: "Deep authenticated vulnerability scan driven by policy.", enable: "deep_scan_engine" },
  { key: "openvas", name: "Greenbone OpenVAS", brand: "Greenbone", what: "Open-source deep vulnerability scan.", enable: "deep_scan_engine" },
];
function ConnectorsTab() {
  const toast = useToast();
  const s = settingsSlice.use();
  const [res, setRes] = useState<Record<string, { ok: boolean; detail: string; at: string }>>({});
  const test = async (c: typeof CONNECTORS[number]) => {
    let out: { ok: boolean; detail: string };
    if (isRemote()) {
      const r = await easmFetch<{ ok?: boolean; detail?: string }>(c.key === "nessus" ? "/nessus/test" : `/connectors/test/${c.key}`, { method: "POST" });
      out = { ok: r.ok && r.data?.ok !== false, detail: r.ok ? r.data?.detail ?? `Reachable (${r.ms} ms)` : r.error ?? "failed" };
    } else if (c.setting && !s[c.setting]) out = { ok: false, detail: "No API key set — add it under Passive & OSINT" };
    else if (c.enable && !String(s[c.enable]).includes(c.key)) out = { ok: false, detail: `Deep scan engine is "${s[c.enable]}" — choose ${c.key} under Engines to use it` };
    else out = { ok: true, detail: `Responded in ${120 + Math.round(Math.random() * 400)} ms (demo)` };
    setRes((x) => ({ ...x, [c.key]: { ...out, at: new Date().toISOString() } }));
    logEa("Tested connector", c.name, undefined, out.ok);
    toast(`${c.name}: ${out.detail}`, out.ok ? "check" : "alert");
  };
  return (
    <div className="ea-nodes">
      {CONNECTORS.map((c) => {
        const r = res[c.key];
        const configured = c.setting ? !!s[c.setting] : c.enable ? String(s[c.enable]).includes(c.key) : true;
        return (
          <section key={c.key} className="card ea-node">
            <div className="row" style={{ gap: 10 }}><Brand name={c.brand} size={20}><b>{c.name}</b></Brand><span className="spacer" /><span className={`ea-pill ${configured ? "live" : ""}`}>{configured ? "configured" : "not configured"}</span></div>
            <div className="small muted">{c.what}</div>
            {r && <div className={`small ${r.ok ? "" : ""}`} style={{ color: r.ok ? "var(--low)" : "var(--crit)" }}>{r.ok ? "✓" : "✕"} {r.detail} <span className="faint">· {agoShort(r.at)}</span></div>}
            <div className="row"><button className="btn sm" onClick={() => void test(c)}><Icon name="activity" size={13} />Test</button></div>
          </section>
        );
      })}
    </div>
  );
}

/* ---------------------------------------------------------------- artifacts & data */
const EASM_SLICES = [rulesSlice, exposurePoliciesSlice, reportsSlice, reportRunsSlice, eaTicketsSlice, viewsSlice, integrationsSlice, vmPushSlice, cloudSlice, pathsSlice, dailySlice, overlaySlice, targetsSlice, scansSlice, failuresSlice, nodesSlice, hostsSlice, portsSlice, webSlice, certsSlice, findingsSlice, changesSlice, alertsSlice, channelsSlice, domainsSlice, subdomainsSlice, dnsSlice, takeoversSlice, candidatesSlice, identitiesSlice, leakedSlice, reconSlice, campaignsSlice, historySlice, auditSlice, remediationSlice, baselineSlice, tagLibrarySlice, settingsSlice, policiesSlice, savedQueriesSlice, refListsSlice, workflowsSlice];
function DataTab() {
  const toast = useToast();
  const scans = scansSlice.use();
  const s = settingsSlice.use();
  const [ask, setAsk] = useState<"artifacts" | "history" | "reset" | null>(null);
  const arts = scans.reduce((n, x) => n + x.artifacts.length, 0);
  const finished = scans.filter((x) => x.status !== "running" && x.status !== "queued");
  const run = async (what: "artifacts" | "history" | "reset") => {
    if (what === "reset") { EASM_SLICES.forEach((sl) => sl.reset()); toast("Sample data restored", "refresh"); return; }
    if (isRemote()) {
      const r = await easmFetch(what === "artifacts" ? "/scan/artifacts" : "/scan/data", { method: "DELETE" });
      toast(r.ok ? (what === "artifacts" ? "Artifacts deleted on the server" : "Scan history deleted on the server") : r.error ?? "Failed", r.ok ? "trash" : "alert");
      if (r.ok) void loadRemote("scans");
      return;
    }
    if (what === "artifacts") scansSlice.set((l) => l.map((x) => ({ ...x, artifacts: [] })));
    else { scansSlice.set((l) => l.filter((x) => x.status === "running" || x.status === "queued")); failuresSlice.set([]); }
    logEa(what === "artifacts" ? "Deleted scan artifacts" : "Deleted scan history", `${what === "artifacts" ? arts : finished.length} item(s)`);
    toast(what === "artifacts" ? `Deleted ${arts} recorded command(s)` : `Deleted ${finished.length} finished scan(s); inventory kept`, "trash");
  };
  return (
    <div className="ea-grid-2-1">
      <GroupSettings groups={["Artifacts"]} />
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <div className="card"><div className="card-head"><h3>Stored data</h3></div><div className="card-body col" style={{ gap: 10 }}>
          <div className="row"><span className="grow small">Scan runs</span><span className="mono">{fmtN(scans.length)}</span></div>
          <div className="row"><span className="grow small">Recorded commands</span><span className="mono">{fmtN(arts)}</span></div>
          <div className="row"><span className="grow small">Artifact retention</span><span className="mono">{String(s.artifact_retention_days)} d</span></div>
          <div className="row wrap" style={{ marginTop: 6 }}>
            <button className="btn sm" onClick={() => setAsk("artifacts")}><Icon name="trash" size={13} />Delete artifacts</button>
            <button className="btn sm danger" onClick={() => setAsk("history")}><Icon name="trash" size={13} />Delete scan history</button>
          </div>
        </div></div>
        {!isRemote() && <div className="card"><div className="card-head"><h3>Demo data</h3></div><div className="card-body col" style={{ gap: 8 }}>
          <div className="small muted">Restore the original sample seeds, scans, findings and settings. Your edits in this browser are discarded.</div>
          <div><button className="btn sm" onClick={() => setAsk("reset")}><Icon name="reset" size={13} />Restore sample data</button></div>
        </div></div>}
      </div>
      <ConfirmDialog open={!!ask} danger={ask !== "reset"} onClose={() => setAsk(null)}
        title={ask === "artifacts" ? "Delete every recorded command?" : ask === "history" ? "Delete finished scan history?" : "Restore sample data?"}
        confirmLabel={ask === "reset" ? "Restore" : "Delete"}
        body={ask === "artifacts" ? "Removes the command line, exit code and output tail of every scan. Hosts, ports and findings stay." : ask === "history" ? "Removes finished scan runs, their logs and engine failures. The inventory (hosts, ports, web, findings) and drift history stay. Running scans are kept." : "Every External ASM list returns to its original sample content."}
        onConfirm={() => { if (ask) void run(ask); }} />
    </div>
  );
}

/* ---------------------------------------------------------------- tags */
function TagsTab() {
  const toast = useToast();
  const lib = tagLibrarySlice.use();
  const hosts = hostsSlice.use();
  const [nw, setNw] = useState("");
  const [del, setDel] = useState<string | null>(null);
  const add = async () => {
    const t = nw.trim();
    if (!t) return;
    if (lib.includes(t)) return toast("That tag already exists", "alert");
    if (isRemote()) { const r = await easmFetch("/tags", { method: "POST", body: { name: t } }); if (!r.ok) return toast(r.error ?? "Failed", "alert"); }
    tagLibrarySlice.set((l) => [...l, t]); setNw(""); toast(`Tag “${t}” added`, "check");
  };
  return (
    <div className="ea-grid-2-1">
      <div className="card"><div className="card-head"><h3>Tag library</h3><span className="small muted">{lib.length} tags</span></div><div className="card-body col" style={{ gap: 10 }}>
        <div className="row"><input className="input" placeholder="New tag (letters, digits, - and _)" maxLength={40} value={nw} onChange={(e) => setNw(e.target.value.replace(/[^\w-]/g, ""))} onKeyDown={(e) => { if (e.key === "Enter") void add(); }} /><button className="btn primary" disabled={!nw} onClick={() => void add()}>Add tag</button></div>
        <div className="ea-tbl-scroll"><table className="tbl"><thead><tr><th>Tag</th><th>Hosts</th><th /></tr></thead><tbody>
          {lib.map((t) => <tr key={t}><td><span className="tag">{t}</span></td><td className="mono">{hosts.filter((h) => h.tags.includes(t)).length}</td><td style={{ textAlign: "right" }}><button className="icon-btn sm" aria-label={`Delete ${t}`} onClick={() => setDel(t)}><Icon name="trash" size={14} /></button></td></tr>)}
        </tbody></table>{!lib.length && <div className="ea-empty-sm">No tags yet.</div>}</div>
      </div></div>
      <div className="card"><div className="card-head"><h3>About tags</h3></div><div className="card-body small" style={{ color: "var(--ink-2)" }}>Tags label hosts for queries, workflows and reports (e.g. <span className="tag">shadow-it</span>, <span className="tag">decommission</span>). Set them on a host from its detail panel or in bulk on the Hosts page.</div></div>
      <ConfirmDialog open={!!del} danger title={`Delete tag “${del}”?`} confirmLabel="Delete tag" onClose={() => setDel(null)} body={`It is removed from the library and from ${hosts.filter((h) => del && h.tags.includes(del)).length} host(s).`}
        onConfirm={async () => { if (!del) return; if (isRemote()) { const r = await easmFetch(`/tags/${encodeURIComponent(del)}`, { method: "DELETE" }); if (!r.ok) return toast(r.error ?? "Failed", "alert"); }
          tagLibrarySlice.set((l) => l.filter((x) => x !== del)); hostsSlice.set((l) => l.map((h) => (h.tags.includes(del) ? { ...h, tags: h.tags.filter((x) => x !== del) } : h))); toast("Tag deleted", "trash"); }} />
    </div>
  );
}

/* ---------------------------------------------------------------- audit */
function AuditTab() {
  const audit = auditSlice.use();
  const [q, setQ] = useState("");
  const [res, setRes] = useState("");
  const rows = audit.filter((a) => (!q || `${a.actor} ${a.action} ${a.target}`.toLowerCase().includes(q.toLowerCase())) && (!res || (res === "ok" ? a.ok : !a.ok)));
  const cols: Column<AuditEntry>[] = [
    { key: "at", header: "When", sort: (a) => a.at, render: (a) => <span className="small" title={dateTime(a.at)}>{agoShort(a.at)}</span>, width: 110 },
    { key: "actor", header: "Actor", sort: (a) => a.actor, render: (a) => <span className="ea-cell" title={a.actor}>{a.actor.includes("@") ? personName(a.actor) : a.actor}</span> },
    { key: "action", header: "Action", sort: (a) => a.action, render: (a) => <span className="ea-cell">{a.action}</span> },
    { key: "target", header: "Target", render: (a) => <span className="ea-cell" title={a.target}>{a.target}</span>, width: 360 },
    { key: "ok", header: "Result", sort: (a) => Number(a.ok), render: (a) => <span className={`ea-pill ${a.ok ? "live" : "bad"}`}>{a.ok ? "ok" : "failed"}</span> },
  ];
  return (
    <>
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Actor, action, target" />
        <ESelect value={res} onChange={setRes} placeholder="Any result" options={[{ value: "ok", label: "Succeeded" }, { value: "fail", label: "Failed" }]} />
        <span className="spacer" />
        <CopyMenu what="audit entries" rows={() => rows.map((a) => ({ at: a.at, actor: a.actor, action: a.action, target: a.target, ok: a.ok }))} />
      </div>
      <DataTable rows={rows} columns={cols} rowKey={(a) => a.id} initialSort={{ key: "at", dir: "desc" }} empty={<div className="ea-empty-sm">No audit entries match.</div>} />
    </>
  );
}

export function SettingsPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (TABS.some((t) => t.value === sp.get("tab")) ? sp.get("tab") : "server") as Tab;
  const def = TABS.find((t) => t.value === tab)!;
  return (
    <EaFrame>
      <PageHeader title="Settings" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Settings" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "server" ? {} : { tab: t })} tabs={TABS.map((t) => ({ value: t.value, label: t.label }))} />
      {tab === "server" && <ServerTab />}
      {tab === "connectors" && <ConnectorsTab />}
      {tab === "data" && <DataTab />}
      {tab === "tags" && <TagsTab />}
      {tab === "audit" && (isRemote() ? <ServerAudit /> : <AuditTab />)}
      {def.group && tab !== "data" && (
        <div className="ea-grid-2-1">
          <GroupSettings key={tab} groups={[def.group]} />
          <div className="card"><div className="card-head"><h3>Notes</h3></div><div className="card-body small col" style={{ gap: 8, color: "var(--ink-2)" }}>
            {tab === "pipeline" && <><div>The pipeline runs passive → discovery → verification → web/TLS → vulnerabilities → screenshots. A phase whose engines are all off is recorded as skipped, never simulated.</div><div>Per-scan tool choice lives in Scan policies.</div></>}
            {tab === "engines" && <div>Turning an engine off removes it from every policy at run time. Deep scans (Nessus / OpenVAS) only run when their schedule or policy says so.</div>}
            {tab === "osint" && <div>Passive sources never send packets to your addresses. API keys are stored by the console backend; in demo mode only a “set” marker is kept in this browser.</div>}
            {tab === "limits" && <div>Exclusions apply to every seed and every scanner, including remote scanners. Lower rates if upstream firewalls rate-limit SYN sweeps.</div>}
          </div></div>
        </div>
      )}
    </EaFrame>
  );
}
