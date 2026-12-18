import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, Toggle, ConfirmDialog, DataTable, SearchInput, Modal, Field, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { personName } from "../../data/core";
import { rulesSlice, exposurePoliciesSlice, reportsSlice, reportRunsSlice, eaTicketsSlice, viewsSlice, integrationsSlice, vmPushSlice, cloudSlice, pathsSlice, dailySlice, SETTINGS, settingsSlice, logEa, tagLibrarySlice, auditSlice, scansSlice, failuresSlice, hostsSlice, targetsSlice, portsSlice, webSlice, certsSlice, findingsSlice, changesSlice, alertsSlice, channelsSlice, domainsSlice, subdomainsSlice, dnsSlice, takeoversSlice, candidatesSlice, identitiesSlice, leakedSlice, reconSlice, campaignsSlice, historySlice, nodesSlice, remediationSlice, baselineSlice, policiesSlice, savedQueriesSlice, refListsSlice, workflowsSlice, type SettingDef, type AuditEntry } from "../../data/easm";
import { easmConnSlice, remoteSlice, checkEasm, loadRemote, reloadAll, isRemote, easmFetch, REMOTE, type RemoteKey } from "../../live/easm";
import { EaFrame } from "./frame";
import { ESelect, CopyMenu, agoShort, dateTime, fmtN, Brand } from "./common";
import { overlaySlice } from "./actions";
import { OpsStats, Ago, useServerSettings, loadServerSettings, saveServerSettings } from "./opsKit";

type Tab = "server" | "pipeline" | "engines" | "osint" | "limits" | "integrations" | "connectors" | "data" | "tags" | "audit";
const TABS: { value: Tab; label: string; group?: string }[] = [
  { value: "server", label: "Service" },
  { value: "pipeline", label: "Pipeline", group: "Pipeline" },
  { value: "engines", label: "Engines", group: "Engines" },
  { value: "osint", label: "Passive and OSINT", group: "Passive & OSINT" },
  { value: "limits", label: "Limits and exclusions", group: "Limits" },
  { value: "integrations", label: "Integrations", group: "Integrations" },
  { value: "connectors", label: "Connectors" },
  { value: "data", label: "Artifacts and data", group: "Artifacts" },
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
  const s = useServerSettings();
  const [draft, setDraft] = useState<Record<string, string | number | boolean>>({});
  const [busy, setBusy] = useState(false);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const dirty = Object.keys(draft).length > 0;
  const err = validDraft(draft);
  useEffect(() => { if (isRemote()) void loadServerSettings(true).then((r) => setLoadErr(r.ok ? null : ("error" in r && r.error) || "Settings did not load")); }, []);
  const save = async () => {
    if (err) return toast(err, "alert");
    // a secret left empty keeps the stored one; in demo mode only a "(set)" marker is kept in the browser
    const out: Record<string, string | number | boolean> = {};
    for (const [k, v] of Object.entries(draft)) {
      const secret = SETTINGS.find((d) => d.key === k)?.type === "secret";
      if (secret && (v === "" || v === "(set)")) continue;
      out[k] = secret && !isRemote() ? "(set)" : v;
    }
    if (!Object.keys(out).length) { setDraft({}); return; }
    setBusy(true);
    const r = await saveServerSettings(out);
    setBusy(false);
    toast(r.ok ? `Saved ${Object.keys(out).length} setting(s)` : r.message, r.ok ? "check" : "alert");
    if (r.ok) setDraft({});
  };
  return (
    <div className="card">
      <div className="card-head">
        <h3>{groups.join(" · ")}</h3>
        <div className="row">
          {dirty && <span className="small muted">{Object.keys(draft).length} unsaved change(s)</span>}
          <button className="btn sm" disabled={!dirty || busy} onClick={() => setDraft({})}>Discard</button>
          <button className="btn sm primary" disabled={!dirty || !!err || busy} onClick={() => void save()}>{busy ? "Saving…" : "Save"}</button>
        </div>
      </div>
      <div className="card-body">
        {loadErr && <div className="callout warn small" style={{ marginBottom: 8 }}><Icon name="alert" size={14} /> {/403|admin/i.test(loadErr) ? "Only an admin can read and change these settings. Values shown may be defaults." : `Settings did not load from the server: ${loadErr}`}</div>}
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
/** Each entry's `test` is the server's own name for it on POST /connectors/test/{name}; `setting` is the key that holds
 *  its credential (secret settings come back from the server as a "set" marker only). */
const CONNECTORS: { test: string; name: string; brand: string; what: string; group: string; setting?: string; enable?: string }[] = [
  { test: "virustotal", name: "VirusTotal", brand: "VirusTotal", group: "Threat intelligence", what: "IP reputation verdicts for external hosts.", setting: "vt_key" },
  { test: "alienvault", name: "AlienVault OTX", brand: "AlienVault", group: "Threat intelligence", what: "Passive DNS and threat pulses.", setting: "otx_key" },
  { test: "abuseipdb", name: "AbuseIPDB", brand: "AbuseIPDB", group: "Threat intelligence", what: "Abuse reports per IP address.", setting: "abuseipdb_key" },
  { test: "leakix", name: "LeakIX", brand: "LeakIX", group: "Threat intelligence", what: "Exposed services and leaks seen on the internet.", setting: "leakix_key" },
  { test: "urlhaus", name: "URLhaus", brand: "URLhaus", group: "Threat intelligence", what: "Known malware-hosting URLs." },
  { test: "kev", name: "CISA KEV", brand: "CISA", group: "Vulnerability data", what: "Known-exploited vulnerabilities catalogue (keyless)." },
  { test: "epss", name: "FIRST EPSS", brand: "FIRST", group: "Vulnerability data", what: "Exploit prediction scores (keyless)." },
  { test: "nvd", name: "NVD", brand: "NIST", group: "Vulnerability data", what: "CVE details and CVSS scores." },
  { test: "internetdb", name: "Shodan InternetDB", brand: "Shodan", group: "Passive discovery", what: "Keyless open-port and CPE lookups." },
  { test: "crtsh", name: "crt.sh", brand: "crt.sh", group: "Passive discovery", what: "Certificate transparency for sub-domain discovery (keyless)." },
  { test: "securitytrails_key", name: "SecurityTrails", brand: "SecurityTrails", group: "Passive discovery", what: "Historical DNS and sub-domains.", setting: "securitytrails_key" },
  { test: "chaos_key", name: "Chaos", brand: "ProjectDiscovery", group: "Passive discovery", what: "Sub-domain dataset.", setting: "chaos_key" },
  { test: "urlscan_key", name: "urlscan.io", brand: "urlscan", group: "Passive discovery", what: "Sub-domains and pages seen by urlscan.", setting: "urlscan_key" },
  { test: "rdap", name: "RDAP", brand: "RDAP", group: "Passive discovery", what: "Network ownership and abuse contacts (keyless)." },
  { test: "nessus", name: "Tenable Nessus", brand: "Tenable", group: "Deep scanners", what: "Deep vulnerability scan driven by a policy.", enable: "deep_scan_engine" },
  { test: "openvas", name: "Greenbone OpenVAS", brand: "Greenbone", group: "Deep scanners", what: "Open-source deep vulnerability scan.", enable: "deep_scan_engine" },
];
interface TestRes { ok: boolean; detail: string; at: string; proves?: string }
const PROVES: Record<string, string> = { answered: "the source answered", connected: "signed in", delivered: "a sample arrived", binary: "tool installed", "binary-off": "installed but switched off", unconfigured: "not configured", unreachable: "not reachable" };
function ConnectorsTab() {
  const toast = useToast();
  const s = useServerSettings();
  const [res, setRes] = useState<Record<string, TestRes>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const [q, setQ] = useState("");
  const configured = (c: typeof CONNECTORS[number]) => (c.setting ? !!s[c.setting] : c.enable ? String(s[c.enable] ?? "").includes(c.test) : true);
  const test = async (c: typeof CONNECTORS[number]): Promise<TestRes> => {
    let out: TestRes;
    if (isRemote()) {
      const r = await easmFetch<{ ok?: boolean; detail?: string; proves?: string }>(`/connectors/test/${c.test}`, { method: "POST", timeoutSec: 60 });
      out = { ok: r.ok && r.data?.ok !== false, detail: r.ok ? r.data?.detail || `Answered in ${r.ms} ms` : r.status === 403 ? "Only an admin can test connectors" : r.error ?? "Test failed", at: new Date().toISOString(), proves: r.data?.proves };
    } else if (c.setting && !s[c.setting]) out = { ok: false, detail: "No API key set. Add it under Passive and OSINT.", at: new Date().toISOString() };
    else out = { ok: true, detail: "Demo: no request is sent", at: new Date().toISOString() };
    setRes((x) => ({ ...x, [c.test]: out }));
    logEa("Tested connector", c.name, undefined, out.ok);
    return out;
  };
  const one = async (c: typeof CONNECTORS[number]) => { setBusy(c.test); const o = await test(c); setBusy(null); toast(`${c.name}: ${o.detail}`, o.ok ? "check" : "alert"); };
  const runAll = async () => {
    setBusy("all");
    let ok = 0; const list = CONNECTORS.filter(configured);
    for (const c of list) { if ((await test(c)).ok) ok++; }
    setBusy(null);
    toast(`${ok} of ${list.length} configured connectors passed`, ok === list.length ? "check" : "alert");
  };
  const shown = CONNECTORS.filter((c) => !q || `${c.name} ${c.what} ${c.group}`.toLowerCase().includes(q.toLowerCase()));
  const groups = [...new Set(shown.map((c) => c.group))];
  const tested = Object.values(res);
  return (
    <div className="col" style={{ gap: 12 }}>
      <OpsStats items={[
        { key: "cfg", label: "Configured", value: CONNECTORS.filter(configured).length, sub: `of ${CONNECTORS.length} connectors`, icon: "plug" },
        { key: "ok", label: "Passed", value: tested.filter((r) => r.ok).length, sub: "tested in this session", tone: "good", icon: "checkCircle" },
        { key: "bad", label: "Failing", value: tested.filter((r) => !r.ok).length, tone: tested.some((r) => !r.ok) ? "crit" : undefined, icon: "alert" },
      ]} />
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search connectors" />
        <span className="spacer" />
        <span className="small muted">Ticketing and SIEM connections are on the Integrations page. Keys are set under Passive and OSINT.</span>
        <button className="btn sm" disabled={busy !== null} onClick={() => setAll(true)}><Icon name="activity" size={13} />{busy === "all" ? "Testing…" : "Test all configured"}</button>
      </div>
      {groups.map((g) => (
        <div key={g} className="col" style={{ gap: 8 }}>
          <div className="section-label">{g}</div>
          <div className="ea-nodes">
            {shown.filter((c) => c.group === g).map((c) => {
              const r = res[c.test];
              const on = configured(c);
              return (
                <section key={c.test} className="card ea-node">
                  <div className="row" style={{ gap: 10 }}><Brand name={c.brand} size={20}><b>{c.name}</b></Brand><span className="spacer" /><span className={`ea-pill ${on ? "live" : ""}`}>{on ? (c.setting ? "Key set" : c.enable ? "In use" : "Keyless") : c.enable ? "Not selected" : "No key"}</span></div>
                  <div className="small muted">{c.what}</div>
                  {r && <div className="small" style={{ color: r.ok ? "var(--low)" : "var(--crit)" }}><b>{r.ok ? "Passed" : "Failed"}</b>{r.proves && PROVES[r.proves] ? ` (${PROVES[r.proves]})` : ""}: {r.detail} <span className="faint">· <Ago at={r.at} /></span></div>}
                  <div className="row"><button className="btn sm" disabled={busy !== null} onClick={() => void one(c)}><Icon name="activity" size={13} />{busy === c.test ? "Testing…" : "Test"}</button></div>
                </section>
              );
            })}
          </div>
        </div>
      ))}
      <ConfirmDialog open={all} title="Test every configured connector?" confirmLabel="Run tests" onClose={() => setAll(false)}
        body={<>Runs {CONNECTORS.filter(configured).length} live checks one after another from the server. Each check queries the service about a reserved test domain or address, never about your own assets, and may count against an API quota.</>}
        onConfirm={() => void runAll()} />
    </div>
  );
}

/* ---------------------------------------------------------------- artifacts & data */
const EASM_SLICES = [rulesSlice, exposurePoliciesSlice, reportsSlice, reportRunsSlice, eaTicketsSlice, viewsSlice, integrationsSlice, vmPushSlice, cloudSlice, pathsSlice, dailySlice, overlaySlice, targetsSlice, scansSlice, failuresSlice, nodesSlice, hostsSlice, portsSlice, webSlice, certsSlice, findingsSlice, changesSlice, alertsSlice, channelsSlice, domainsSlice, subdomainsSlice, dnsSlice, takeoversSlice, candidatesSlice, identitiesSlice, leakedSlice, reconSlice, campaignsSlice, historySlice, auditSlice, remediationSlice, baselineSlice, tagLibrarySlice, settingsSlice, policiesSlice, savedQueriesSlice, refListsSlice, workflowsSlice];
interface ArtRun { scan_id: number; n: number; errors: number; last_at?: string; scope?: string | null; status?: string | null }
type DataAsk = "artifacts" | "wipe" | "reset" | { run: ArtRun };
function DataTab() {
  const toast = useToast();
  const remote = isRemote();
  const scans = scansSlice.use();
  const s = useServerSettings();
  const [ask, setAsk] = useState<DataAsk | null>(null);
  const [typed, setTyped] = useState("");
  const [keepSeeds, setKeepSeeds] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [runs, setRuns] = useState<{ rows: ArtRun[]; error?: string; loading: boolean }>({ rows: [], loading: remote });
  const loadRuns = async () => {
    if (!remote) return;
    setRuns((x) => ({ ...x, loading: true }));
    const r = await easmFetch<{ rows: ArtRun[] }>("/scan/artifacts/runs?limit=500");
    setRuns(r.ok && r.data ? { rows: r.data.rows, loading: false } : { rows: [], loading: false, error: r.error });
  };
  useEffect(() => { void loadRuns(); }, [remote]); // eslint-disable-line react-hooks/exhaustive-deps
  const arts = remote ? runs.rows.reduce((n, r) => n + r.n, 0) : scans.reduce((n, x) => n + x.artifacts.length, 0);
  const finished = scans.filter((x) => x.status !== "running" && x.status !== "queued");
  const running = scans.some((x) => x.status === "running" || x.status === "queued");
  const denied = (st: number) => (st === 403 ? "Only an admin can delete scan evidence" : null);

  const deleteRun = async (run: ArtRun) => {
    setBusy(`run-${run.scan_id}`);
    const r = await easmFetch<{ deleted?: number }>(`/scan/artifacts?scan_id=${run.scan_id}`, { method: "DELETE" });
    setBusy(null);
    if (!r.ok) return toast(denied(r.status) ?? r.error ?? "Delete failed", "alert");
    logEa("Deleted scan artifacts", `run #${run.scan_id}: ${r.data?.deleted ?? 0} command(s)`);
    toast(`Deleted ${fmtN(r.data?.deleted ?? 0)} recorded command(s) of run #${run.scan_id}`, "trash");
    void loadRuns();
  };
  const deleteAllArtifacts = async () => {
    if (!remote) {
      scansSlice.set((l) => l.map((x) => ({ ...x, artifacts: [] })));
      logEa("Deleted scan artifacts", `${arts} item(s)`);
      return toast(`Deleted ${fmtN(arts)} recorded command(s)`, "trash");
    }
    setBusy("artifacts");
    let n = 0, failed = 0, msg = "";
    for (const run of runs.rows) {
      const r = await easmFetch<{ deleted?: number }>(`/scan/artifacts?scan_id=${run.scan_id}`, { method: "DELETE", background: true });
      if (r.ok) n += r.data?.deleted ?? 0; else { failed++; msg = denied(r.status) ?? r.error ?? "failed"; if (r.status === 403) break; }
    }
    setBusy(null);
    logEa("Deleted scan artifacts", `${n} command(s) from ${runs.rows.length - failed} run(s)`, undefined, !failed);
    toast(failed ? `Deleted ${fmtN(n)} command(s); ${failed} run(s) not deleted: ${msg}` : `Deleted ${fmtN(n)} recorded command(s)`, failed ? "alert" : "trash");
    void loadRuns();
  };
  const wipe = async () => {
    if (!remote) {
      scansSlice.set((l) => l.filter((x) => x.status === "running" || x.status === "queued")); failuresSlice.set([]);
      logEa("Deleted scan history", `${finished.length} item(s)`);
      return toast(`Deleted ${finished.length} finished scan(s); inventory kept in the demo`, "trash");
    }
    setBusy("wipe");
    const r = await easmFetch<{ deleted?: Record<string, number> }>(`/scan/data?confirm=DELETE&keep_targets=${keepSeeds ? "true" : "false"}`, { method: "DELETE", timeoutSec: 300 });
    setBusy(null);
    if (!r.ok) return toast(r.status === 409 ? "A scan is running or queued. Stop it first." : denied(r.status) ?? r.error ?? "Delete failed", "alert");
    const total = Object.values(r.data?.deleted ?? {}).reduce((a, b) => a + b, 0);
    logEa("Deleted all scan data", `${total} row(s)${keepSeeds ? ", seeds kept" : ", seeds removed"}`);
    toast(`Deleted ${fmtN(total)} stored row(s)${keepSeeds ? "; seeds and settings kept" : "; seeds removed"}`, "trash");
    reloadAll(); void loadRuns();
  };
  const runCols: Column<ArtRun>[] = [
    { key: "id", header: "Run", sort: (r) => r.scan_id, width: 70, render: (r) => <span className="mono">#{r.scan_id}</span> },
    { key: "scope", header: "Scope", sort: (r) => r.scope ?? "", render: (r) => <span className="small ellipsis" style={{ display: "block", maxWidth: 220 }} title={r.scope ?? ""}>{r.scope ?? "removed run"}</span> },
    { key: "n", header: "Commands", align: "right", sort: (r) => r.n, render: (r) => <span className="mono small">{fmtN(r.n)}</span> },
    { key: "at", header: "Last", sort: (r) => r.last_at ?? "", render: (r) => <span className="small muted"><Ago at={r.last_at} /></span> },
    { key: "x", header: "", width: 44, render: (r) => <button className="icon-btn sm" aria-label={`Delete commands of run ${r.scan_id}`} disabled={busy !== null} onClick={() => setAsk({ run: r })}><Icon name="trash" size={13} /></button> },
  ];
  const close = () => { setAsk(null); setTyped(""); };
  return (
    <div className="ea-grid-2-1">
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <GroupSettings groups={["Artifacts"]} />
        {remote && (
          <div className="card"><div className="card-head"><h3>Recorded commands by run</h3><button className="btn sm" onClick={() => void loadRuns()}><Icon name="refresh" size={12} />Refresh</button></div><div className="card-body" style={{ padding: 0 }}>
            {runs.error ? <div className="ea-empty-sm">Could not load runs: {runs.error}</div>
              : <DataTable rows={runs.rows} columns={runCols} rowKey={(r) => String(r.scan_id)} initialSort={{ key: "id", dir: "desc" }} pageSize={10} dense empty={<div className="ea-empty-sm">{runs.loading ? "Loading…" : "No recorded commands."}</div>} />}
          </div></div>
        )}
      </div>
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <div className="card"><div className="card-head"><h3>Stored data</h3></div><div className="card-body col" style={{ gap: 10 }}>
          <div className="row"><span className="grow small">Scan runs {remote ? "(recent)" : ""}</span><span className="mono">{fmtN(scans.length)}</span></div>
          <div className="row"><span className="grow small">Recorded commands</span><span className="mono">{runs.loading ? "…" : fmtN(arts)}</span></div>
          {remote && <div className="row"><span className="grow small">Runs with commands</span><span className="mono">{fmtN(runs.rows.length)}</span></div>}
          <div className="row"><span className="grow small">Artifact retention</span><span className="mono">{String(s.artifact_retention_days ?? "—")} d</span></div>
          <div className="row wrap" style={{ marginTop: 6, gap: 8 }}>
            <button className="btn sm" disabled={!arts || busy !== null} onClick={() => setAsk("artifacts")}><Icon name="trash" size={13} />{busy === "artifacts" ? "Deleting…" : "Delete all recorded commands"}</button>
            <button className="btn sm danger" disabled={busy !== null} onClick={() => setAsk("wipe")}><Icon name="trash" size={13} />{busy === "wipe" ? "Deleting…" : remote ? "Delete all scan data" : "Delete scan history"}</button>
          </div>
          {remote && running && <div className="small muted">A scan is running; the server refuses to delete scan data until it ends.</div>}
        </div></div>
        {!remote && <div className="card"><div className="card-head"><h3>Demo data</h3></div><div className="card-body col" style={{ gap: 8 }}>
          <div className="small muted">Restore the original sample seeds, scans, findings and settings. Your edits in this browser are discarded.</div>
          <div><button className="btn sm" onClick={() => setAsk("reset")}><Icon name="reset" size={13} />Restore sample data</button></div>
        </div></div>}
      </div>
      <ConfirmDialog open={ask === "artifacts" || ask === "reset" || (!!ask && typeof ask === "object")} danger={ask !== "reset"} onClose={close}
        title={ask === "artifacts" ? "Delete every recorded command?" : ask === "reset" ? "Restore sample data?" : typeof ask === "object" && ask ? `Delete the commands of run #${ask.run.scan_id}?` : ""}
        confirmLabel={ask === "reset" ? "Restore" : "Delete"}
        body={ask === "artifacts" ? <>Removes the command line, exit code and output of {fmtN(arts)} recorded command(s){remote ? ` across ${fmtN(runs.rows.length)} run(s)` : ""}. Hosts, ports and findings stay. This cannot be undone.</> : ask === "reset" ? "Every External ASM list returns to its original sample content." : typeof ask === "object" && ask ? <>Removes {fmtN(ask.run.n)} recorded command(s) of this run. Its findings stay.</> : null}
        onConfirm={() => { if (ask === "artifacts") void deleteAllArtifacts(); else if (ask === "reset") { EASM_SLICES.forEach((sl) => sl.reset()); toast("Sample data restored", "refresh"); } else if (ask && typeof ask === "object") void deleteRun(ask.run); }} />
      <Modal open={ask === "wipe"} onClose={close} size="small" title={remote ? "Delete all scan data?" : "Delete finished scan history?"}
        footer={<><div className="spacer" /><button className="btn" onClick={close}>Cancel</button><button className="btn danger" disabled={remote && typed !== "DELETE"} onClick={() => { close(); void wipe(); }}>Delete</button></>}>
        {remote ? <div className="col" style={{ gap: 10 }}>
          <div className="callout warn small"><Icon name="alert" size={14} /> This removes every result scans produced on the server: hosts, ports, web services, findings, changes, alerts, sub-domains, takeovers, screenshots, recorded commands and engine failures. Settings and connectors stay. It cannot be undone.</div>
          <label className="row small" style={{ gap: 8 }}><input type="checkbox" className="checkbox" checked={keepSeeds} onChange={(e) => setKeepSeeds(e.target.checked)} />Keep the seed list</label>
          <Field label="Type DELETE to confirm"><input className="input mono" value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus /></Field>
        </div> : <div className="small">Removes finished scan runs, their logs and engine failures from this demo. The inventory stays. Running scans are kept.</div>}
      </Modal>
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
            {tab === "integrations" && <div>Schedules for SIEM pushes, automatic tickets, exports and the summary report. Connection details for Jira, ServiceNow and Splunk are on the Integrations page.</div>}
          </div></div>
        </div>
      )}
    </EaFrame>
  );
}
