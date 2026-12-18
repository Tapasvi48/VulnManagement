/**
 * Alerts & policies: the alert inbox, alert rules, exposure policies, delivery channels and scheduled jobs.
 * Remote: GET /alerts (collection), PUT /alerts/{id}, POST /alerts/ack-all, GET / PUT /settings (channels and delivery,
 * admin only), POST /notify/test, POST /report/send, /siem/push, /tickets/sync, /exports/run.
 * Rules and exposure policies are console configuration shared with the team (saved automatically).
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, Tabs, SearchInput, Modal, Field, Toggle, ConfirmDialog, Drawer, PageLoading, FilterChip, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { rulesSlice, exposurePoliciesSlice, channelsSlice, settingsSlice, SETTINGS, SEV_RANK, SEVS, logEa, type EaAlert, type EaChannel, type EaSev, type SettingDef } from "../../data/easm";
import { isRemote, easmFetch } from "../../live/easm";
import { useColl, useEaMode } from "./store";
import { EaFrame } from "./frame";
import { BrandIcon } from "../../ui/brands";
import { Sev, ESelect, EaMenu, CopyMenu, ChipX, agoShort, dateTime, openHost, cap, IpLink, Cell, fmtN, SEV_COLOR } from "./common";
import { setAlertStatus, ackAllAlerts, testChannel, saveSettings, deliveryFor } from "./actions";
import { kindMeta } from "./Changes";
import { RulesTab, PoliciesTab } from "./alerting";
import { SettingRow } from "./Settings";
import { RkKpis, TriageModal, Ago, within } from "./riskkit";

type Tab = "alerts" | "rules" | "policies" | "channels" | "delivery";
const KIND_LABEL: Record<EaChannel["kind"], string> = { webhook: "Webhook", teams: "Microsoft Teams", splunk: "Splunk HEC" };
const MASK = "********";
const ADMIN_ONLY = "Only an admin can view or change alert channels and delivery settings.";

/** Server settings for the channel and delivery tabs (remote only). GET /settings; a 403 means the role can't read them. */
function useServerSettings() {
  const remote = useEaMode() === "remote";
  const [st, setSt] = useState<{ s: Record<string, unknown> | null; loading: boolean; error?: string; denied?: boolean }>({ s: null, loading: remote });
  const load = useCallback(async () => {
    setSt((x) => ({ ...x, loading: true, error: undefined }));
    const r = await easmFetch<Record<string, unknown>>("/settings");
    if (r.ok && r.data) setSt({ s: r.data, loading: false });
    else setSt({ s: null, loading: false, error: r.error ?? "Could not load settings", denied: r.status === 403 });
  }, []);
  useEffect(() => { if (remote) void load(); }, [remote, load]);
  /** PUT /settings with the changed keys only; the server answers with the full (masked) settings. */
  const save = async (patch: Record<string, string>): Promise<{ ok: boolean; message: string }> => {
    const r = await easmFetch<Record<string, unknown>>("/settings", { method: "PUT", body: patch });
    if (!r.ok) return { ok: false, message: r.status === 403 ? `${ADMIN_ONLY} (${r.error ?? "forbidden"})` : r.error ?? "Save failed" };
    if (r.data) setSt({ s: r.data, loading: false });
    return { ok: true, message: "Saved on the server" };
  };
  return { remote, ...st, reload: load, save };
}

export function AlertsPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["alerts", "rules", "policies", "channels", "delivery"] as Tab[]).find((t) => t === sp.get("tab")) ?? "alerts") as Tab;
  const alerts = useColl("alerts").rows;
  const channels = channelsSlice.use();
  const rules = rulesSlice.use();
  const pols = exposurePoliciesSlice.use();
  const remote = useEaMode() === "remote";
  return (
    <EaFrame wide>
      <PageHeader title="Alerts & policies" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Alerts" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "alerts" ? {} : { tab: t })} tabs={[
        { value: "alerts", label: "Alerts", count: alerts.filter((a) => a.status === "open").length },
        { value: "rules", label: "Alert rules", count: rules.filter((r) => r.enabled).length },
        { value: "policies", label: "Exposure policies", count: pols.filter((p) => p.enabled).length },
        { value: "channels", label: "Channels", count: remote ? undefined : channels.length },
        { value: "delivery", label: "Delivery & jobs" },
      ]} />
      {tab === "alerts" && <AlertList />}
      {tab === "rules" && <><div className="small muted">Rules are console settings shared with your team and saved as you change them.</div><RulesTab /></>}
      {tab === "policies" && <PoliciesTab />}
      {tab === "channels" && (remote ? <ServerChannels /> : <Channels />)}
      {tab === "delivery" && <Delivery />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- inbox */
type AStatus = "open" | "ack" | "closed";
function AlertList() {
  const toast = useToast();
  const aC = useColl("alerts");
  const [sp, setSp] = useSearchParams();
  const st = sp.get("st") ?? "open";
  const [q, setQ] = useState("");
  const [sev, setSev] = useState<string[]>([]);
  const [kinds, setKinds] = useState<string[]>([]);
  const [failed, setFailed] = useState(false);
  const [recent, setRecent] = useState(false);
  const [sel, setSel] = useState<string[]>([]);
  const [triage, setTriage] = useState<{ ids: string[]; to: AStatus } | null>(null);
  const [open, setOpen] = useState<EaAlert | null>(null);
  const [ackAll, setAckAll] = useState(false);
  const [busy, setBusy] = useState(false);
  const all = aC.rows;
  const hasFail = (a: EaAlert) => a.delivery.some((d) => d.status === "failed");
  const rows = useMemo(() => all.filter((a) => (st === "all" || a.status === st) && (!sev.length || sev.includes(a.severity)) && (!kinds.length || kinds.includes(a.kind))
    && (!failed || hasFail(a)) && (!recent || within(a.at, 1))
    && (!q || `${a.title} ${a.detail} ${a.ip} ${a.remark ?? ""}`.toLowerCase().includes(q.toLowerCase()))), [all, st, sev, kinds, failed, recent, q]);
  useEffect(() => setSel([]), [st, sev, kinds, failed, recent, q]);
  const setSt = (v: string) => { const n = new URLSearchParams(sp); if (v === "open") n.delete("st"); else n.set("st", v); setSp(n, { replace: true }); };
  const openRows = all.filter((a) => a.status === "open");
  const kindCounts = useMemo(() => { const m = new Map<string, number>(); for (const a of all) m.set(a.kind, (m.get(a.kind) ?? 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1]); }, [all]);
  /** Direct state change. Closing needs a remark on the server, so it always goes through the modal. */
  const move = async (ids: string[], to: AStatus, remark?: string) => {
    setBusy(true);
    const r = await setAlertStatus(ids, to, remark || undefined);
    setBusy(false);
    toast(r.ok ? `${ids.length} alert(s) ${to === "ack" ? "acknowledged" : to === "closed" ? "closed" : "reopened"}` : r.message, r.ok ? "check" : "alert");
    if (r.ok) { setSel([]); setOpen(null); aC.reload(); }
    return r.ok;
  };
  const cols: Column<EaAlert>[] = [
    { key: "sev", header: "Severity", sort: (a) => SEV_RANK[a.severity], render: (a) => <Sev s={a.severity} /> },
    { key: "title", header: "Alert", sort: (a) => a.title, width: 380, render: (a) => { const k = kindMeta(a.kind); return <Cell sub={a.detail} title={`${a.title}\n${a.detail}`}><span className="row" style={{ gap: 6 }}><Icon name={k.icon} size={13} style={{ color: k.tone }} />{a.title}{a.remark && <span title={`Remark: ${a.remark}`}><Icon name="message" size={12} style={{ color: "var(--ink-3)" }} /></span>}</span></Cell>; } },
    { key: "ip", header: "Asset", sort: (a) => a.ip, render: (a) => <span><IpLink host={a.hostId} ip={a.ip} />{a.port ? <span className="mono small faint">:{a.port}</span> : null}</span> },
    { key: "del", header: "Delivered to", render: (a) => <span className="row wrap" style={{ gap: 4 }}>{a.delivery.length ? a.delivery.map((d, i) => <span key={i} className={`ea-pill ${d.status === "sent" ? "live" : d.status === "failed" ? "bad" : ""}`} title={d.detail} style={{ height: 18 }}>{d.channel}</span>) : <span className="faint small">in-app only</span>}</span> },
    { key: "st", header: "Status", sort: (a) => a.status, render: (a) => <span className={`ea-pill ${a.status === "open" ? "bad" : a.status === "ack" ? "info" : ""}`}>{a.status === "ack" ? "acknowledged" : a.status}</span> },
    { key: "at", header: "Raised", sort: (a) => a.at, render: (a) => <Ago iso={a.at} /> },
    { key: "act", header: "", width: 44, render: (a) => <EaMenu items={[
      { label: "Details & delivery", icon: "eye", onClick: () => setOpen(a) },
      { label: "Acknowledge", icon: "check", disabled: a.status !== "open" || busy, onClick: () => void move([a.id], "ack") },
      { label: "Close…", icon: "checkCircle", disabled: a.status === "closed", onClick: () => setTriage({ ids: [a.id], to: "closed" }) },
      { label: "Reopen", icon: "reset", disabled: a.status === "open" || busy, onClick: () => void move([a.id], "open") },
    ]} /> },
  ];
  const kpiActive = [st === "open" && !sev.length && !failed && !recent ? "open" : "", sev.length === 1 ? sev[0] : "", failed ? "failed" : "", recent ? "d1" : "", st === "ack" ? "ack" : ""].filter(Boolean);
  return (
    <>
      <RkKpis active={kpiActive} onPick={(k) => {
        if (k === "open") { setSt("open"); setSev([]); setFailed(false); setRecent(false); }
        else if (k === "critical" || k === "high") { setSt("open"); setSev(sev.length === 1 && sev[0] === k ? [] : [k]); }
        else if (k === "ack") setSt(st === "ack" ? "open" : "ack");
        else if (k === "d1") setRecent(!recent);
        else if (k === "failed") { setFailed(!failed); if (!failed) setSt("all"); }
      }} items={[
        { key: "open", label: "Open", value: fmtN(openRows.length), tone: "var(--high)" },
        { key: "critical", label: "Critical open", value: fmtN(openRows.filter((a) => a.severity === "critical").length), tone: "var(--crit)" },
        { key: "high", label: "High open", value: fmtN(openRows.filter((a) => a.severity === "high").length), tone: "var(--high)" },
        { key: "d1", label: "Raised in 24 hours", value: fmtN(all.filter((a) => within(a.at, 1)).length), tone: "var(--info)" },
        { key: "ack", label: "Acknowledged", value: fmtN(all.filter((a) => a.status === "ack").length), tone: "var(--info)" },
        { key: "failed", label: "Delivery failed", value: fmtN(all.filter(hasFail).length), tone: "var(--crit)", sub: "at least one channel", title: "Alerts that one or more channels did not accept" },
      ]} />
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Alert, detail, IP, remark" />
        <ESelect value={st} onChange={setSt} options={[{ value: "open", label: "Open" }, { value: "ack", label: "Acknowledged" }, { value: "closed", label: "Closed" }, { value: "all", label: "Any status" }]} />
        <FilterChip label="Severity" options={SEVS.map((s) => ({ value: s, label: cap(s), count: all.filter((a) => a.severity === s).length }))} selected={sev} onChange={setSev} />
        <FilterChip label="Kind" searchable options={kindCounts.map(([k, n]) => ({ value: k, label: kindMeta(k).label, count: n }))} selected={kinds} onChange={setKinds} />
        {(q || sev.length || kinds.length || failed || recent || st !== "open") ? <ChipX label="Clear all" onClear={() => { setQ(""); setSev([]); setKinds([]); setFailed(false); setRecent(false); setSt("open"); }} /> : null}
        {aC.error && <span className="ea-pill bad" title={aC.error}>Load failed</span>}
        <span className="spacer" />
        <CopyMenu what="alerts" rows={() => rows.map((a) => ({ id: a.id, at: a.at, severity: a.severity, kind: a.kind, title: a.title, detail: a.detail, ip: a.ip, port: a.port ?? "", status: a.status, remark: a.remark ?? "", delivered: a.delivery.map((d) => `${d.channel}:${d.status}`).join(" ") }))} />
        <button className="btn" disabled={!openRows.length || busy} onClick={() => setAckAll(true)}><Icon name="check" size={14} />Acknowledge all ({fmtN(openRows.length)})</button>
      </div>
      {sel.length > 0 && (
        <div className="ea-bulk"><span className="strong">{sel.length} selected</span>
          <button className="btn sm" disabled={busy} onClick={() => setTriage({ ids: sel, to: "ack" })}><Icon name="check" size={13} />Acknowledge</button>
          <button className="btn sm" disabled={busy} onClick={() => setTriage({ ids: sel, to: "closed" })}><Icon name="checkCircle" size={13} />Close…</button>
          <button className="btn sm" disabled={busy} onClick={() => void move(sel, "open")}><Icon name="reset" size={13} />Reopen</button>
          <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button></div>
      )}
      {aC.loading && !all.length ? <div className="card"><PageLoading compact label="Loading alerts…" /></div> : (
        <DataTable rows={rows} columns={cols} rowKey={(a) => a.id} onRowClick={(a) => setOpen(a)} selectable selected={sel} onSelectedChange={setSel} initialSort={{ key: "at", dir: "desc" }} pageSize={100}
          empty={<div className="ea-empty-sm">{aC.error ? `The alerts did not load: ${aC.error}` : all.length ? "No alert matches these filters." : "No alerts yet. They are raised when a scan finds something that differs from the baseline."}</div>} />
      )}
      {triage && <TriageModal<"x"> title={`${triage.to === "ack" ? "Acknowledge" : "Close"} ${triage.ids.length} alert(s)`} states={[]} initial="x" need={() => triage.to === "closed"}
        hint={triage.to === "closed" ? "Say why it is closed. The remark is kept on each alert." : "Optional. The remark is kept on each alert."}
        onSubmit={async (_s, rm) => move(triage.ids, triage.to, rm)} onClose={() => setTriage(null)} />}
      <ConfirmDialog open={ackAll} title="Acknowledge every open alert?" confirmLabel="Acknowledge all" onClose={() => setAckAll(false)} body={`${fmtN(openRows.length)} open alert(s) move to acknowledged. They stay in the list and can be reopened.`}
        onConfirm={async () => { setBusy(true); const r = await ackAllAlerts(); setBusy(false); toast(r.message, r.ok ? "check" : "alert"); if (r.ok) aC.reload(); }} />
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open?.title ?? ""} sub={open ? `${kindMeta(open.kind).label} · ${dateTime(open.at)}` : undefined}
        actions={open ? <>{open.hostId && <button className="btn" onClick={() => openHost(open.hostId!)}><Icon name="server" size={14} />Open host</button>}
          {open.status === "open" && <button className="btn" disabled={busy} onClick={() => void move([open.id], "ack")}><Icon name="check" size={14} />Acknowledge</button>}
          {open.status !== "closed" ? <button className="btn primary" onClick={() => setTriage({ ids: [open.id], to: "closed" })}><Icon name="checkCircle" size={14} />Close…</button> : <button className="btn" disabled={busy} onClick={() => void move([open.id], "open")}><Icon name="reset" size={14} />Reopen</button>}</> : undefined}>
        {open && <>
          <div className="row" style={{ gap: 8 }}><Sev s={open.severity} /><span className={`ea-pill ${open.status === "open" ? "bad" : "info"}`}>{open.status === "ack" ? "acknowledged" : open.status}</span><span className="mono small">{open.ip}{open.port ? `:${open.port}` : ""}</span>{open.ackedAt && open.status !== "open" && <span className="small muted">updated {agoShort(open.ackedAt)}</span>}</div>
          <div className="small" style={{ color: "var(--ink-2)" }}>{open.detail}</div>
          {open.remark && <div className="callout info"><Icon name="message" size={16} /><div className="small"><b>Remark.</b> {open.remark}</div></div>}
          <div className="ea-sec"><h4><Icon name="send" size={15} />Delivery</h4>
            {open.delivery.length ? <table className="tbl"><thead><tr><th>Channel</th><th>Result</th><th>Detail</th></tr></thead><tbody>{open.delivery.map((d, i) => <tr key={i}><td>{d.channel}</td><td><span className={`ea-pill ${d.status === "sent" ? "live" : d.status === "failed" ? "bad" : ""}`}>{d.status}</span></td><td className="small">{d.detail}</td></tr>)}</tbody></table> : <div className="small muted">Not sent outside the console: no channel was switched on when it was raised.</div>}
          </div>
          <div className="small"><Link className="ea-linkbtn" style={{ color: "var(--accent)" }} to={`/easm/changes?status=all&asset=${encodeURIComponent(open.ip)}`}>See every event on {open.ip}</Link></div>
        </>}
      </Drawer>
    </>
  );
}

/* ---------------------------------------------------------------- channels: server (remote) */
interface SrvChannel { kind: EaChannel["kind"]; urlKey: string; switchKey?: string; what: string }
const SRV_CHANNELS: SrvChannel[] = [
  { kind: "webhook", urlKey: "webhook_url", what: "Posts each alert as JSON (Slack-compatible) to the URL. It is on whenever a URL is set." },
  { kind: "teams", urlKey: "teams_webhook_url", switchKey: "notify_teams", what: "Posts each alert to a Teams channel through its incoming webhook." },
  { kind: "splunk", urlKey: "splunk_hec_url", switchKey: "notify_splunk", what: "Sends each alert to a Splunk HTTP event collector." },
];
const truthy = (v: unknown) => v === true || v === "1" || v === 1 || v === "true";
function ServerChannels() {
  const toast = useToast();
  const ss = useServerSettings();
  const [edit, setEdit] = useState<SrvChannel | null>(null);
  const [clear, setClear] = useState<SrvChannel | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [tests, setTests] = useState<Record<string, { ok: boolean; detail: string; at: string }>>({});
  if (ss.loading && !ss.s) return <div className="card"><PageLoading compact label="Loading channels…" /></div>;
  if (!ss.s) return <div className="callout warn"><Icon name="lock" size={18} /><div className="small">{ss.denied ? ADMIN_ONLY : `The channel settings did not load: ${ss.error}`} {!ss.denied && <button className="btn sm" onClick={() => void ss.reload()}>Retry</button>}</div></div>;
  const s = ss.s;
  const configured = (c: SrvChannel) => !!s[c.urlKey] && (c.kind !== "splunk" || !!s.splunk_hec_token);
  const on = (c: SrvChannel) => configured(c) && (!c.switchKey || truthy(s[c.switchKey]));
  const put = async (key: string, patch: Record<string, string>, msg: string) => { setBusy(key); const r = await ss.save(patch); setBusy(null); toast(r.ok ? msg : r.message, r.ok ? "check" : "alert"); return r.ok; };
  const test = async (c: SrvChannel) => {
    setBusy(`t-${c.kind}`);
    const r = await easmFetch<{ ok?: boolean; detail?: string }>("/notify/test", { method: "POST", body: { channel: c.kind } });
    setBusy(null);
    const res = { ok: r.ok && r.data?.ok !== false, detail: r.ok ? r.data?.detail ?? "Delivered" : r.error ?? "Failed", at: new Date().toISOString() };
    setTests((t) => ({ ...t, [c.kind]: res }));
    toast(res.ok ? `Test sent to ${KIND_LABEL[c.kind]}` : res.detail, res.ok ? "send" : "alert");
  };
  return (
    <>
      <div className="row"><span className="small muted">Every alert the server raises goes to each channel that is set up and switched on. Which alerts are raised is set under Delivery & jobs. Test sends a clearly labelled sample alert.</span><span className="spacer" /><button className="btn sm" disabled={ss.loading} onClick={() => void ss.reload()}><Icon name="refresh" size={13} />Reload</button></div>
      <div className="ea-nodes">
        {SRV_CHANNELS.map((c) => {
          const t = tests[c.kind];
          return (
            <div key={c.kind} className="card ea-node">
              <div className="row">
                <span className="ea-node-ic">{c.kind === "webhook" ? <Icon name="link" size={18} /> : <BrandIcon name={c.kind === "splunk" ? "Splunk" : "Microsoft Teams"} size={20} />}</span>
                <div className="grow minw0"><b className="ellipsis" style={{ display: "block" }}>{KIND_LABEL[c.kind]}</b><span className="small muted">{configured(c) ? (on(c) ? "Sending alerts" : "Set up, switched off") : "Not set up"}</span></div>
                {c.switchKey && <Toggle on={truthy(s[c.switchKey])} disabled={!configured(c) || busy === c.kind} label="Send alerts" onChange={(v) => void put(c.kind, { [c.switchKey!]: v ? "1" : "0" }, v ? `${KIND_LABEL[c.kind]} switched on` : `${KIND_LABEL[c.kind]} switched off`)} />}
                <EaMenu items={[{ label: configured(c) ? "Edit" : "Set up", icon: "pencil", onClick: () => setEdit(c) }, { label: "Remove", icon: "trash", danger: true, disabled: !configured(c), onClick: () => setClear(c) }]} />
              </div>
              <div className="ea-kv">
                <span>Endpoint</span><b className="mono small">{s[c.urlKey] ? (s[c.urlKey] === MASK ? "set (hidden)" : String(s[c.urlKey])) : "—"}</b>
                {c.kind === "splunk" && <><span>Index / sourcetype</span><b className="mono small">{String(s.splunk_index || "main")} / {String(s.splunk_sourcetype || "easm:alert")}</b><span>Token</span><b>{s.splunk_hec_token ? "set (hidden)" : <span style={{ color: "var(--crit)" }}>missing</span>}</b><span>Verify TLS</span><b>{truthy(s.splunk_verify) ? "Yes" : <span style={{ color: "var(--high)" }}>No</span>}</b></>}
                <span>Last test</span><b>{t ? <span style={{ color: t.ok ? "var(--low)" : "var(--crit)" }}>{t.ok ? "OK" : "Failed"} · {agoShort(t.at)}</span> : "not tested here"}</b>
              </div>
              {t && !t.ok && <div className="small" style={{ color: "var(--crit)" }}>{t.detail}</div>}
              <div className="xs muted">{c.what}</div>
              <div className="row"><button className="btn sm" disabled={!configured(c) || !!busy} onClick={() => void test(c)}><Icon name="send" size={13} />{busy === `t-${c.kind}` ? "Sending…" : "Send test"}</button></div>
            </div>
          );
        })}
      </div>
      {edit && <ServerChannelModal ch={edit} s={s} onClose={() => setEdit(null)} onSave={async (patch) => { const ok = await put(edit.kind, patch, `${KIND_LABEL[edit.kind]} saved. Send a test to check it.`); if (ok) setEdit(null); }} />}
      <ConfirmDialog open={!!clear} danger title={`Remove ${clear ? KIND_LABEL[clear.kind] : ""}?`} confirmLabel="Remove" onClose={() => setClear(null)}
        body="Alerts stop going to this channel. Past delivery records stay on the alerts."
        onConfirm={() => { if (!clear) return; void put(clear.kind, clear.kind === "splunk" ? { splunk_hec_url: "", splunk_hec_token: "" } : { [clear.urlKey]: "" }, `${KIND_LABEL[clear.kind]} removed`); }} />
    </>
  );
}
function ServerChannelModal({ ch, s, onClose, onSave }: { ch: SrvChannel; s: Record<string, unknown>; onClose: () => void; onSave: (patch: Record<string, string>) => Promise<void> }) {
  const secretUrl = ch.kind !== "splunk";
  const [url, setUrl] = useState(secretUrl ? "" : String(s[ch.urlKey] ?? ""));
  const [token, setToken] = useState("");
  const [index, setIndex] = useState(String(s.splunk_index ?? "main"));
  const [stype, setStype] = useState(String(s.splunk_sourcetype ?? "easm:alert"));
  const [verify, setVerify] = useState(truthy(s.splunk_verify));
  const [busy, setBusy] = useState(false);
  const hasUrl = !!s[ch.urlKey];
  const urlBad = url && !/^https?:\/\/[^\s/]+/i.test(url);
  const err = urlBad ? "The endpoint must be a full URL starting with https://" : !url && !hasUrl ? "Enter the endpoint" : ch.kind === "splunk" && !token && !s.splunk_hec_token ? "Splunk HEC needs a token" : null;
  const save = async () => {
    const p: Record<string, string> = {};
    if (url) p[ch.urlKey] = url;
    if (ch.kind === "splunk") { if (token) p.splunk_hec_token = token; p.splunk_index = index.trim() || "main"; p.splunk_sourcetype = stype.trim() || "easm:alert"; p.splunk_verify = verify ? "1" : "0"; }
    if (ch.switchKey && !hasUrl) p[ch.switchKey] = "1";
    setBusy(true); await onSave(p); setBusy(false);
  };
  return (
    <Modal open onClose={onClose} title={`${hasUrl ? "Edit" : "Set up"} ${KIND_LABEL[ch.kind]}`} footer={<><span className="small" style={{ color: "var(--crit)" }}>{url || token ? err : ""}</span><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!!err || busy} onClick={() => void save()}>{busy ? "Saving…" : "Save"}</button></>}>
      <Field label={ch.kind === "splunk" ? "HEC endpoint" : ch.kind === "teams" ? "Teams incoming webhook URL" : "Webhook URL"} hint={secretUrl && hasUrl ? "A URL is set. It carries a token, so it is not shown; type a new one to replace it." : ch.kind === "splunk" ? "e.g. https://splunk.example:8088" : undefined}>
        <input className="input mono" value={url} onChange={(e) => setUrl(e.target.value.trim())} placeholder={secretUrl && hasUrl ? "Leave empty to keep the current URL" : "https://"} autoComplete="off" /></Field>
      {ch.kind === "splunk" && <>
        <Field label="HEC token" hint={s.splunk_hec_token ? "A token is set. Type a new one to replace it." : undefined}><input className="input mono" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value.trim())} placeholder={s.splunk_hec_token ? "Leave empty to keep the current token" : ""} /></Field>
        <div className="grid g2">
          <Field label="Index"><input className="input mono" value={index} onChange={(e) => setIndex(e.target.value)} placeholder="main" /></Field>
          <Field label="Sourcetype"><input className="input mono" value={stype} onChange={(e) => setStype(e.target.value)} placeholder="easm:alert" /></Field>
        </div>
        <div className="row"><Toggle on={verify} onChange={setVerify} label="Verify TLS" /><span className="small">Verify the collector's certificate</span></div>
      </>}
    </Modal>
  );
}

/* ---------------------------------------------------------------- channels: console (demo) */
function Channels() {
  const toast = useToast();
  const channels = channelsSlice.use();
  const [edit, setEdit] = useState<EaChannel | "new" | null>(null);
  const [del, setDel] = useState<EaChannel | null>(null);
  const [testing, setTesting] = useState<string | null>(null);
  const test = async (c: EaChannel) => { setTesting(c.id); const r = await testChannel(c); setTesting(null); toast(r.message, r.ok ? "send" : "alert"); };
  return (
    <>
      <div className="row"><span className="small muted">Alerts at or above a channel's minimum severity are pushed to it as they are raised. Test sends a clearly labelled sample alert.</span><span className="spacer" /><button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={15} />Add channel</button></div>
      {!channels.length && <div className="card"><div className="ea-empty-sm">No channel yet. Alerts stay in the console until you add one.</div></div>}
      <div className="ea-nodes">
        {channels.map((c) => (
          <div key={c.id} className="card ea-node">
            <div className="row">
              <span className="ea-node-ic">{c.kind === "webhook" ? <Icon name="link" size={18} /> : <BrandIcon name={c.kind === "splunk" ? "Splunk" : "Microsoft Teams"} size={20} />}</span>
              <div className="grow minw0"><b className="ellipsis" style={{ display: "block" }}>{c.name}</b><span className="small muted">{KIND_LABEL[c.kind]}</span></div>
              <Toggle on={c.enabled} label="Enabled" onChange={(v) => { channelsSlice.set((l) => l.map((x) => (x.id === c.id ? { ...x, enabled: v } : x))); toast(v ? `${c.name} switched on` : `${c.name} paused`); }} />
              <EaMenu items={[{ label: "Edit", icon: "pencil", onClick: () => setEdit(c) }, { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(c) }]} />
            </div>
            <div className="ea-kv">
              <span>Endpoint</span><b className="mono small ellipsis" title={c.url}>{c.url || "—"}</b>
              <span>Minimum severity</span><b>{cap(c.minSeverity)}</b>
              {c.kind === "splunk" && <><span>Index / sourcetype</span><b className="mono small">{c.index || "main"} / {c.sourcetype || "easm:alert"}</b><span>Token</span><b>{c.token ? "set (hidden)" : <span style={{ color: "var(--crit)" }}>missing</span>}</b></>}
              <span>Verify TLS</span><b>{c.verifyTls ? "Yes" : <span style={{ color: "var(--high)" }}>No</span>}</b>
              <span>Last test</span><b>{c.lastTest ? <span style={{ color: c.lastTest.ok ? "var(--low)" : "var(--crit)" }}>{c.lastTest.ok ? "OK" : "Failed"} · {agoShort(c.lastTest.at)}</span> : "never"}</b>
            </div>
            {c.lastTest && !c.lastTest.ok && <div className="small" style={{ color: "var(--crit)" }}>{c.lastTest.detail}</div>}
            <div className="row"><button className="btn sm" disabled={testing === c.id} onClick={() => void test(c)}><Icon name="send" size={13} />{testing === c.id ? "Sending…" : "Send test"}</button><span className="small muted">Critical alerts go to {deliveryFor("critical").length} channel(s)</span></div>
          </div>
        ))}
      </div>
      {edit && <ChannelModal ch={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
      <ConfirmDialog open={!!del} title="Delete channel?" danger confirmLabel="Delete channel" onClose={() => setDel(null)} body={`${del?.name} stops receiving alerts. Past delivery records stay on the alerts.`} onConfirm={() => { if (!del) return; channelsSlice.set((l) => l.filter((x) => x.id !== del.id)); logEa("channel.delete", del.name); toast("Channel deleted", "trash"); }} />
    </>
  );
}

function ChannelModal({ ch, onClose }: { ch: EaChannel | null; onClose: () => void }) {
  const toast = useToast();
  const [c, setC] = useState<EaChannel>(ch ?? { id: `chn-${uid().slice(0, 6)}`, kind: "webhook", name: "", url: "", enabled: true, minSeverity: "high", verifyTls: true });
  const set = <K extends keyof EaChannel>(k: K, v: EaChannel[K]) => setC((x) => ({ ...x, [k]: v }));
  const err = !c.name.trim() ? "Name the channel" : !/^https:\/\/[^\s/]+/i.test(c.url) ? "The endpoint must be an https:// URL" : c.kind === "splunk" && !c.token ? "Splunk HEC needs a token" : null;
  const save = () => {
    channelsSlice.set((l) => (ch ? l.map((x) => (x.id === c.id ? c : x)) : [...l, c]));
    logEa(ch ? "channel.update" : "channel.create", c.name); toast(ch ? "Channel saved" : "Channel added. Send a test to check it.", "check"); onClose();
  };
  return (
    <Modal open onClose={onClose} title={ch ? `Edit ${ch.name}` : "Add alert channel"} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!!err} onClick={save}>Save channel</button></>}>
      <div className="grid g2">
        <Field label="Type"><ESelect value={c.kind} disabled={!!ch} onChange={(v) => set("kind", v as EaChannel["kind"])} options={(Object.keys(KIND_LABEL) as EaChannel["kind"][]).map((k) => ({ value: k, label: KIND_LABEL[k] }))} /></Field>
        <Field label="Name"><input className="input" value={c.name} onChange={(e) => set("name", e.target.value)} placeholder="SecOps webhook" /></Field>
      </div>
      <Field label={c.kind === "splunk" ? "HEC endpoint" : c.kind === "teams" ? "Teams incoming webhook URL" : "Webhook URL"} hint={c.url && err?.includes("https") ? err : c.kind === "splunk" ? "e.g. https://splunk.example:8088/services/collector/event" : undefined}>
        <input className="input mono" value={c.url} onChange={(e) => set("url", e.target.value.trim())} placeholder="https://" /></Field>
      {c.kind === "splunk" && <div className="grid g2">
        <Field label="HEC token" hint="Stored with the channel; never shown again."><input className="input mono" type="password" autoComplete="off" value={c.token ?? ""} onChange={(e) => set("token", e.target.value.trim())} /></Field>
        <Field label="Index"><input className="input mono" value={c.index ?? ""} onChange={(e) => set("index", e.target.value)} placeholder="main" /></Field>
        <Field label="Sourcetype"><input className="input mono" value={c.sourcetype ?? ""} onChange={(e) => set("sourcetype", e.target.value)} placeholder="easm:alert" /></Field>
      </div>}
      <div className="grid g2">
        <Field label="Minimum severity"><ESelect value={c.minSeverity} onChange={(v) => set("minSeverity", v as EaSev)} options={SEVS.map((s) => ({ value: s, label: cap(s) }))} /></Field>
        <Field label="Options"><div className="col" style={{ gap: 6 }}><div className="row"><Toggle on={c.verifyTls} onChange={(v) => set("verifyTls", v)} label="Verify TLS" /><span className="small">Verify the endpoint's certificate</span></div><div className="row"><Toggle on={c.enabled} onChange={(v) => set("enabled", v)} label="Enabled" /><span className="small">Enabled</span></div></div></Field>
      </div>
    </Modal>
  );
}

/* ---------------------------------------------------------------- delivery & jobs */
/** Server values are strings; the setting rows want booleans and numbers. */
function fromServer(d: SettingDef, v: unknown): string | number | boolean | undefined {
  if (v === undefined || v === null) return undefined;
  if (d.type === "bool") return truthy(v);
  if (d.type === "number") return Number(v);
  return String(v);
}
function Delivery() {
  const toast = useToast();
  const local = settingsSlice.use();
  const ss = useServerSettings();
  const [draft, setDraft] = useState<Record<string, string | number | boolean>>({});
  const [saving, setSaving] = useState(false);
  const [running, setRunning] = useState<string | null>(null);
  const defs = SETTINGS.filter((d) => d.group === "Alerts" || d.group === "Integrations");
  const dirty = Object.keys(draft).length > 0;
  const value = (d: SettingDef) => (d.key in draft ? draft[d.key] : ss.remote ? fromServer(d, ss.s?.[d.key]) : local[d.key]);
  const save = async () => {
    setSaving(true);
    const r = ss.remote
      ? await ss.save(Object.fromEntries(Object.entries(draft).map(([k, v]) => [k, typeof v === "boolean" ? (v ? "1" : "0") : String(v)])))
      : await saveSettings(draft);
    setSaving(false);
    toast(r.ok ? "Settings saved" : r.message, r.ok ? "check" : "alert");
    if (r.ok) setDraft({});
  };
  const run = async (what: "report" | "export" | "siem" | "tickets") => {
    setRunning(what);
    if (isRemote()) {
      const path = what === "report" ? "/report/send" : what === "export" ? "/exports/run" : what === "siem" ? "/siem/push" : "/tickets/sync";
      const r = await easmFetch<{ detail?: string; message?: string }>(path, { method: "POST" });
      setRunning(null);
      return toast(r.ok ? r.data?.detail ?? r.data?.message ?? "Done on the server" : r.error ?? "Failed", r.ok ? "check" : "alert");
    }
    setRunning(null);
    const msg = { report: `Summary report sent to ${deliveryFor("info").length} channel(s) (demo)`, export: "Inventory export written on the server (demo)", siem: local.siem_splunk_enabled ? "Pushed changes and findings to Splunk HEC (demo)" : "Switch on the Splunk push first", tickets: "Ticket states synced (demo)" }[what];
    logEa(`run.${what}`, "manual"); toast(msg, "check");
  };
  const denied = ss.remote && !ss.s && !ss.loading;
  return (
    <div className="ea-grid-2-1">
      <div className="card"><div className="card-head"><h3>Which alerts are raised</h3><div className="row"><button className="btn sm" disabled={!dirty || saving} onClick={() => setDraft({})}>Discard</button><button className="btn sm primary" disabled={!dirty || saving || denied} onClick={() => void save()}>{saving ? "Saving…" : "Save"}</button></div></div>
        <div className="card-body">
          {ss.remote && ss.loading && !ss.s && <PageLoading compact label="Loading settings…" />}
          {denied && <div className="callout warn"><Icon name="lock" size={16} /><div className="small">{ss.denied ? ADMIN_ONLY : `The settings did not load: ${ss.error}`}</div></div>}
          {(!ss.remote || ss.s) && ["Alerts", "Integrations"].map((g) => <div key={g} className="col" style={{ gap: 0 }}><div className="section-label" style={{ margin: "8px 0 4px" }}>{g}</div>{defs.filter((d) => d.group === g).map((d) => <SettingRow key={d.key} def={d} value={value(d)} onChange={(v) => setDraft((x) => ({ ...x, [d.key]: v }))} />)}</div>)}
        </div></div>
      <div className="card"><div className="card-head"><h3>Run now</h3></div><div className="card-body col" style={{ gap: 10 }}>
        <button className="btn" disabled={!!running} onClick={() => void run("report")}><Icon name="send" size={14} />{running === "report" ? "Sending…" : "Send summary report"}</button>
        <button className="btn" disabled={!!running} onClick={() => void run("siem")}><Icon name="database" size={14} />{running === "siem" ? "Pushing…" : "Push to SIEM"}</button>
        <button className="btn" disabled={!!running} onClick={() => void run("tickets")}><Icon name="ticket" size={14} />{running === "tickets" ? "Syncing…" : "Sync ticket status"}</button>
        <button className="btn" disabled={!!running} onClick={() => void run("export")}><Icon name="archive" size={14} />{running === "export" ? "Exporting…" : "Run scheduled export"}</button>
        <div className="small muted">Scheduled jobs run on the server; these buttons run them once now.</div>
        <div className="ea-rk-note small"><span className="status-dot" style={{ background: SEV_COLOR.critical }} /> Alerts that a channel refused show as delivery failed in the inbox.</div>
      </div></div>
    </div>
  );
}
