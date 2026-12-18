import { useEffect, useMemo, useState } from "react";
import { Toggle, useToast, Seg, Spinner, Field } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { personName, currentUser } from "../../data/core";
import { policiesSlice, POLICY_STEPS, POLICY_DEFAULTS, logEa, type Policy, type PolicyValue } from "../../data/easm";
import { isRemote, easmFetch } from "../../live/easm";
import { useEaMode } from "./store";
import { agoShort, ESelect } from "./common";
import { useSrv, saveServerSettings, Ago, srvIso } from "./opsKit";

type Cadence = "ondemand" | "weekly";

/* ---------------------------------------------------------------- server shapes (backend/app/easm/policy.py overview + server.get_policies) */
interface SrvStep { key: string; label: string; type: "bool" | "tools" | "ports" | "deep"; tools?: string[]; tool_labels?: Record<string, string>; sub_of?: string; what: string }
interface SrvToolState { state: "ok" | "warn" | "fail"; label: string; note?: string; where?: string; test?: string; tested?: { ok: boolean; detail: string; at: string } | null }
interface SrvCmd { tool: string; cmd: string; kind?: string; note?: string }
export interface SrvPolicies {
  cadences: { key: Cadence; label: string; note: string }[];
  steps: SrvStep[];
  policies: Record<Cadence, Policy>;
  defaults: Record<Cadence, Policy>;
  summaries?: Record<Cadence, string>;
  meta?: Partial<Record<Cadence, { updated_at?: string; updated_by?: string }>>;
  weekly_enabled?: boolean;
  commands?: Record<Cadence, Record<string, SrvCmd[]>>;
  remote_only?: boolean;
  scanners?: { id: number; name: string; online: boolean }[];
  tool_status?: Record<string, SrvToolState>;
  deep_profile?: { nessus?: string; openvas?: string; engine?: string };
}
interface SrvDeepProfiles { nessus: { current: string; live: boolean; error: string; options: string[] }; openvas: { current: string; live: boolean; error: string; options: string[] }; engine: string }

/** Policy editor: the server's own policies (GET/PUT /policies) in remote mode, the local sample policy in demo mode. */
export function PolicyEditor({ which }: { which: Cadence }) {
  return useEaMode() === "remote" ? <ServerPolicy which={which} /> : <DemoPolicy which={which} />;
}

/* ---------------------------------------------------------------- remote */
function ServerPolicy({ which }: { which: Cadence }) {
  const toast = useToast();
  const srv = useSrv<SrvPolicies>("/policies");
  const [draft, setDraft] = useState<Policy | null>(null);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);
  const [showCmds, setShowCmds] = useState(false);
  const stored = srv.data?.policies?.[which];
  useEffect(() => { if (stored) setDraft({ ...stored }); }, [stored]);
  if (srv.loading && !srv.data) return <div className="ea-empty-sm"><Spinner size="sm" /> Loading scan policies…</div>;
  if (srv.error && !srv.data) return <div className="callout warn small"><Icon name="alert" size={14} /> Could not load scan policies: {srv.error} <button className="btn sm" onClick={() => void srv.reload()}>Retry</button></div>;
  if (!srv.data || !draft || !stored) return null;
  const d = srv.data;
  const dirty = JSON.stringify(draft) !== JSON.stringify(stored);
  const set = (k: string, v: PolicyValue) => setDraft((x) => ({ ...(x ?? {}), [k]: v }));
  const meta = d.meta?.[which];
  const main = d.steps.filter((x) => !x.sub_of);
  const save = async () => {
    setBusy(true);
    const r = await easmFetch<SrvPolicies>("/policies", { method: "PUT", body: { policies: { [which]: draft } } });
    setBusy(false);
    if (!r.ok) return toast(r.error ?? "Save failed", "alert");
    void srv.reload();
    logEa("policy.save", which); toast("Scan policy saved. The next run uses it.", "check");
  };
  const test = async (name: string) => {
    setTesting(name);
    const r = await easmFetch<{ ok?: boolean; detail?: string }>(`/connectors/test/${encodeURIComponent(name)}`, { method: "POST" });
    setTesting(null);
    toast(`${name}: ${r.ok ? r.data?.detail ?? "answered" : r.error ?? "failed"}`, r.ok && r.data?.ok !== false ? "check" : "alert");
    void srv.reload();
  };
  const toolDot = (t: string) => {
    const st = d.tool_status?.[t];
    if (!st) return null;
    return <span className={`ea-tool-state ${st.state}`} title={`${st.label}${st.note ? ` · ${st.note}` : ""}`} />;
  };
  const weeklyToggle = async (v: boolean) => {
    const r = await easmFetch("/policies", { method: "PUT", body: { weekly_enabled: v } });
    if (!r.ok) return toast(r.error ?? "Failed", "alert");
    void srv.reload(); toast(v ? "Weekly re-scan on" : "Weekly re-scan off", "check");
  };
  const failing = Object.entries(d.tool_status ?? {}).filter(([k, s]) => !k.startsWith("_") && s && s.state === "fail");
  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="row wrap">
        <span className="small muted">{d.cadences.find((c) => c.key === which)?.note} {meta?.updated_at ? <>Last changed <Ago at={srvIso(meta.updated_at)} /> by {meta.updated_by || "an admin"}.</> : "Using the default policy."}</span>
        <span className="spacer" />
        {which === "weekly" && <span className="row small" style={{ gap: 6 }}><Toggle on={!!d.weekly_enabled} onChange={(v) => void weeklyToggle(v)} label="Weekly re-scan" />Weekly re-scan on</span>}
        <button className="btn" onClick={() => setDraft({ ...d.defaults[which] })}><Icon name="reset" size={14} />Defaults</button>
        <button className="btn" disabled={!dirty || busy} onClick={() => setDraft({ ...stored })}>Discard</button>
        <button className="btn primary" disabled={!dirty || busy} onClick={() => void save()}><Icon name="check" size={14} />{busy ? "Saving…" : "Save policy"}</button>
      </div>
      {d.summaries?.[which] && <div className="callout info small"><Icon name="info" size={14} /> {d.summaries[which]}</div>}
      {d.remote_only && <div className="small muted">Scans run on registered scanners. Tool states reflect what the online scanners reported{d.scanners?.length ? ` (${d.scanners.filter((s) => s.online).length} of ${d.scanners.length} online)` : ""}.</div>}
      {failing.length > 0 && <div className="callout warn small"><Icon name="alert" size={14} /> {failing.length} tool(s) or source(s) are not ready: {failing.slice(0, 6).map(([k]) => k).join(", ")}{failing.length > 6 ? "…" : ""}. A step whose tools are missing is skipped, never simulated.</div>}
      <div className="col" style={{ gap: 8 }}>
        {d.steps.map((s) => {
          const v = draft[s.key];
          const on = s.type === "tools" ? Array.isArray(v) && v.length > 0 : s.type === "bool" ? !!v : v !== "off";
          const cmds = d.commands?.[which]?.[s.key] ?? [];
          return (
            <div key={s.key} className={`ea-pol-step ${on ? "" : "off"} ${s.sub_of ? "sub" : ""}`}>
              {!s.sub_of && <span className="ea-phase-n">{main.indexOf(s) + 1}</span>}
              <div className="grow minw0 col" style={{ gap: 4 }}>
                <div className="row"><b>{s.label}</b>{s.type === "bool" && toolDot(s.key === "verify" ? "nmap" : s.key)}<span className="spacer" />{s.type === "bool" && <Toggle on={!!v} onChange={(x) => set(s.key, x)} label={s.label} />}</div>
                <div className="small muted">{s.what}</div>
                {s.type === "tools" && (
                  <div className="row wrap" style={{ gap: 6 }}>
                    {(s.tools ?? []).map((t) => {
                      const sel = Array.isArray(v) && v.includes(t);
                      const st = d.tool_status?.[t];
                      return (
                        <span key={t} className="row" style={{ gap: 2 }}>
                          <button className={`ea-chipt ${sel ? "on" : ""}`} onClick={() => set(s.key, sel ? (v as string[]).filter((x) => x !== t) : [...(Array.isArray(v) ? v : []), t])} title={st ? `${st.label}${st.note ? ` · ${st.note}` : ""}` : undefined}>
                            {sel && <Icon name="check" size={12} />}{toolDot(t)}{s.tool_labels?.[t] ?? t}
                          </button>
                          {st && st.state !== "ok" && st.test && <button className="icon-btn sm" aria-label={`Test ${t}`} title={`Test ${t}`} disabled={testing === st.test} onClick={() => void test(st.test!)}><Icon name={testing === st.test ? "refresh" : "activity"} size={12} /></button>}
                        </span>
                      );
                    })}
                  </div>
                )}
                {s.type === "ports" && <div><Seg size="sm" value={String(v === "off" ? "off" : "full")} onChange={(x) => set(s.key, x)} options={[{ value: "off", label: "Off (passive only)" }, { value: "full", label: "All 65,535 on live hosts" }]} /></div>}
                {s.type === "deep" && <div><Seg size="sm" value={String(v ?? "due")} onChange={(x) => set(s.key, x)} options={[{ value: "off", label: "Off" }, { value: "due", label: "When due" }, { value: "on", label: "Every run" }]} /></div>}
                {showCmds && cmds.length > 0 && <pre className="ea-pre" style={{ margin: 0 }}>{cmds.map((c) => `${c.cmd}${c.note ? `   # ${c.note}` : ""}`).join("\n")}</pre>}
              </div>
            </div>
          );
        })}
      </div>
      <div className="row"><label className="row small" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={showCmds} onChange={(e) => setShowCmds(e.target.checked)} />Show the commands each step runs (saved policy)</label></div>
      <DeepProfiles engine={d.deep_profile?.engine} />
    </div>
  );
}

/** Nessus / OpenVAS profile pickers (GET /deep/profiles), saved to the settings nessus_policy / openvas_config / deep_scan_engine. */
export function DeepProfiles({ engine }: { engine?: string }) {
  const toast = useToast();
  const prof = useSrv<SrvDeepProfiles>("/deep/profiles");
  const [nessus, setNessus] = useState("");
  const [openvas, setOpenvas] = useState("");
  const [eng, setEng] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (prof.data) { setNessus(prof.data.nessus?.current ?? ""); setOpenvas(prof.data.openvas?.current ?? ""); setEng(prof.data.engine || engine || "off"); } }, [prof.data, engine]);
  const opts = (o: string[] | undefined, cur: string) => [...new Set([...(cur ? [cur] : []), ...(o ?? [])])].map((x) => ({ value: x, label: x }));
  const p = prof.data;
  const dirty = !!p && (nessus !== (p.nessus?.current ?? "") || openvas !== (p.openvas?.current ?? "") || eng !== (p.engine || "off"));
  const save = async () => {
    setBusy(true);
    const r = await saveServerSettings({ nessus_policy: nessus, openvas_config: openvas, deep_scan_engine: eng });
    setBusy(false);
    toast(r.ok ? "Deep scan profiles saved" : r.message, r.ok ? "check" : "alert");
    if (r.ok) void prof.reload();
  };
  const hint = (x?: { live: boolean; error: string }, who = "") => (x?.live ? `Read live from ${who}.` : x?.error ? `Standard names (${who}: ${x.error})` : "Standard names; the scanner resolves the name.");
  return (
    <div className="card">
      <div className="card-head"><h3>Deep scan engine and profiles</h3>
        <div className="row"><button className="btn sm" disabled={prof.loading} onClick={() => void prof.reload()}><Icon name="refresh" size={13} />Refresh lists</button><button className="btn sm primary" disabled={!dirty || busy} onClick={() => void save()}>{busy ? "Saving…" : "Save"}</button></div></div>
      <div className="card-body col" style={{ gap: 10 }}>
        {!p ? <div className="small muted">{prof.error ? `Could not read the deep scan profiles: ${prof.error}` : "Loading profiles…"}</div> : (
          <div className="grid g3">
            <Field label="Engine" hint="Which deep scanner the deep scan step uses."><ESelect value={eng} onChange={setEng} options={[{ value: "off", label: "Off" }, { value: "nessus", label: "Nessus" }, { value: "openvas", label: "OpenVAS" }, { value: "nessus,openvas", label: "Both" }]} /></Field>
            <Field label="Nessus policy or template" hint={hint(p.nessus, "Nessus")}><ESelect value={nessus} onChange={setNessus} placeholder="Server default" options={opts(p.nessus?.options, nessus)} /></Field>
            <Field label="OpenVAS scan config" hint={hint(p.openvas, "OpenVAS")}><ESelect value={openvas} onChange={setOpenvas} options={opts(p.openvas?.options, openvas)} /></Field>
          </div>
        )}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- demo */
function DemoPolicy({ which }: { which: Cadence }) {
  const toast = useToast();
  const all = policiesSlice.use();
  const [draft, setDraft] = useState<Policy>(() => ({ ...all[which] }));
  const dirty = useMemo(() => JSON.stringify(draft) !== JSON.stringify(all[which]), [draft, all, which]);
  const set = (k: string, v: PolicyValue) => setDraft((d) => ({ ...d, [k]: v }));
  const save = async () => {
    if (isRemote()) { const r = await easmFetch("/policies", { method: "PUT", body: { policies: { [which]: draft } } }); if (!r.ok) return toast(r.error ?? "Save failed", "alert"); }
    policiesSlice.set((p) => ({ ...p, [which]: draft, updatedAt: new Date().toISOString(), updatedBy: currentUser() }));
    logEa("policy.save", which); toast("Scan policy saved. The next run uses it.", "check");
  };
  return (
    <>
      <div className="row wrap">
        <span className="small muted">{which === "ondemand" ? "Used by Scan now, seed-added and scheduled per-seed runs." : "Used by the weekly re-scan of every enabled seed."} Last changed {agoShort(all.updatedAt)} by {personName(all.updatedBy)}.</span>
        <span className="spacer" />
        <button className="btn" onClick={() => setDraft({ ...POLICY_DEFAULTS, ...(which === "weekly" ? { ports: "auto" } : {}) })}><Icon name="reset" size={14} />Defaults</button>
        <button className="btn" disabled={!dirty} onClick={() => setDraft({ ...all[which] })}>Discard</button>
        <button className="btn primary" disabled={!dirty} onClick={() => void save()}><Icon name="check" size={14} />Save policy</button>
      </div>
      <div className="col" style={{ gap: 8 }}>
        {POLICY_STEPS.map((s, i) => {
          const v = draft[s.key];
          const on = s.type === "tools" ? Array.isArray(v) && v.length > 0 : s.type === "bool" ? !!v : s.type === "deep" ? v !== "off" : true;
          return (
            <div key={s.key} className={`ea-pol-step ${on ? "" : "off"}`}>
              <span className="ea-phase-n">{i + 1}</span>
              <div className="grow minw0 col" style={{ gap: 4 }}>
                <div className="row"><b>{s.label}</b><span className="spacer" />{s.type === "bool" && <Toggle on={!!v} onChange={(x) => set(s.key, x)} label={s.label} />}</div>
                <div className="small muted">{s.what}</div>
                {s.type === "tools" && <div className="row wrap" style={{ gap: 6 }}>{(s.tools ?? []).map((t) => { const sel = Array.isArray(v) && v.includes(t); return <button key={t} className={`ea-chipt ${sel ? "on" : ""}`} onClick={() => set(s.key, sel ? (v as string[]).filter((x) => x !== t) : [...(Array.isArray(v) ? v : []), t])}>{sel && <Icon name="check" size={12} />}{t}</button>; })}</div>}
                {s.type === "ports" && <div><Seg size="sm" value={String(v ?? "top")} onChange={(x) => set(s.key, x)} options={[{ value: "top", label: "Top 1000" }, { value: "auto", label: "Automatic" }, { value: "full", label: "All 65,535" }]} /></div>}
                {s.type === "deep" && <div><Seg size="sm" value={String(v ?? "due")} onChange={(x) => set(s.key, x)} options={[{ value: "off", label: "Off" }, { value: "due", label: "When due" }, { value: "always", label: "Every run" }]} /></div>}
              </div>
            </div>
          );
        })}
      </div>
      <div className="card"><div className="card-head"><h3>Deep scan engine and profiles</h3></div><div className="card-body small muted">Nessus and OpenVAS profiles are read from your scanners when the console backend is connected.</div></div>
    </>
  );
}
