import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, Tabs, SearchInput, Modal, Field, Toggle, ConfirmDialog, Drawer, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { rulesSlice, exposurePoliciesSlice, channelsSlice, settingsSlice, SETTINGS, SEV_RANK, logEa, type EaAlert, type EaChannel, type EaSev } from "../../data/easm";
import { isRemote, easmFetch } from "../../live/easm";
import { useColl } from "./store";
import { EaFrame } from "./frame";
import { BrandIcon } from "../../ui/brands";
import { Sev, ESelect, EaMenu, CopyMenu, ChipX, agoShort, dateTime, openHost, cap, IpLink, Cell } from "./common";
import { RemarkModal } from "./drawers";
import { setAlertStatus, ackAllAlerts, testChannel, saveSettings, deliveryFor } from "./actions";
import { KIND } from "./Changes";
import { RulesTab, PoliciesTab } from "./alerting";
import { SettingRow } from "./Settings";

type Tab = "alerts" | "rules" | "policies" | "channels" | "delivery";
const KIND_LABEL: Record<EaChannel["kind"], string> = { webhook: "Webhook", teams: "Microsoft Teams", splunk: "Splunk HEC" };

export function AlertsPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["alerts", "rules", "policies", "channels", "delivery"] as Tab[]).find((t) => t === sp.get("tab")) ?? "alerts") as Tab;
  const alerts = useColl("alerts").rows;
  const channels = channelsSlice.use();
  const rules = rulesSlice.use();
  const pols = exposurePoliciesSlice.use();
  return (
    <EaFrame wide>
      <PageHeader title="Alerts & policies" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Alerts" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "alerts" ? {} : { tab: t })} tabs={[
        { value: "alerts", label: "Alerts", count: alerts.filter((a) => a.status === "open").length },
        { value: "rules", label: "Alert rules", count: rules.filter((r) => r.enabled).length },
        { value: "policies", label: "Exposure policies", count: pols.filter((p) => p.enabled).length },
        { value: "channels", label: "Channels", count: channels.length },
        { value: "delivery", label: "Delivery & jobs" },
      ]} />
      {tab === "alerts" && <AlertList />}
      {tab === "rules" && <RulesTab />}
      {tab === "policies" && <PoliciesTab />}
      {tab === "channels" && <Channels />}
      {tab === "delivery" && <Rules />}
    </EaFrame>
  );
}

function AlertList() {
  const toast = useToast();
  const aC = useColl("alerts");
  const [q, setQ] = useState("");
  const [st, setSt] = useState("open");
  const [sev, setSev] = useState("");
  const [sel, setSel] = useState<string[]>([]);
  const [remark, setRemark] = useState<"ack" | "closed" | null>(null);
  const [open, setOpen] = useState<EaAlert | null>(null);
  const [ackAll, setAckAll] = useState(false);
  const rows = aC.rows.filter((a) => (!st || a.status === st) && (!sev || a.severity === sev) && (!q || `${a.title} ${a.detail} ${a.ip}`.toLowerCase().includes(q.toLowerCase())));
  const cols: Column<EaAlert>[] = [
    { key: "sev", header: "Severity", sort: (a) => SEV_RANK[a.severity], render: (a) => <Sev s={a.severity} /> },
    { key: "title", header: "Alert", sort: (a) => a.title, width: 380, render: (a) => <Cell sub={a.detail} title={`${a.title}\n${a.detail}`}><span className="row" style={{ gap: 6 }}><Icon name={KIND[a.kind]?.icon ?? "bell"} size={13} style={{ color: KIND[a.kind]?.tone }} />{a.title}</span></Cell> },
    { key: "ip", header: "Asset", sort: (a) => a.ip, render: (a) => <span><IpLink host={a.hostId} ip={a.ip} />{a.port ? <span className="mono small faint">:{a.port}</span> : null}</span> },
    { key: "del", header: "Delivered to", render: (a) => <span className="row wrap" style={{ gap: 4 }}>{a.delivery.length ? a.delivery.map((d, i) => <span key={i} className={`ea-pill ${d.status === "sent" ? "live" : d.status === "failed" ? "bad" : ""}`} title={d.detail} style={{ height: 18 }}>{d.channel}</span>) : <span className="faint small">in-app only</span>}</span> },
    { key: "st", header: "Status", sort: (a) => a.status, render: (a) => <span className={`ea-pill ${a.status === "open" ? "bad" : a.status === "ack" ? "info" : ""}`}>{a.status === "ack" ? "acknowledged" : a.status}</span> },
    { key: "at", header: "Raised", sort: (a) => a.at, render: (a) => <span className="small" title={dateTime(a.at)}>{agoShort(a.at)}</span> },
    { key: "act", header: "", width: 44, render: (a) => <EaMenu items={[
      { label: "Details & delivery", icon: "eye", onClick: () => setOpen(a) },
      { label: "Acknowledge", icon: "check", disabled: a.status !== "open", onClick: async () => { const r = await setAlertStatus([a.id], "ack"); toast(r.message); } },
      { label: "Close", icon: "checkCircle", disabled: a.status === "closed", onClick: async () => { const r = await setAlertStatus([a.id], "closed"); toast(r.message); } },
      { label: "Reopen", icon: "reset", disabled: a.status === "open", onClick: async () => { const r = await setAlertStatus([a.id], "open"); toast(r.message); } },
    ]} /> },
  ];
  const openN = aC.rows.filter((a) => a.status === "open").length;
  return (
    <>
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Alert, detail, IP" />
        <ESelect value={st} onChange={setSt} placeholder="Any status" options={[{ value: "open", label: "Open" }, { value: "ack", label: "Acknowledged" }, { value: "closed", label: "Closed" }]} />
        <ESelect value={sev} onChange={setSev} placeholder="Any severity" options={["critical", "high", "medium", "low", "info"]} />
        {(q || sev || st !== "open") && <ChipX label="Reset" onClear={() => { setQ(""); setSev(""); setSt("open"); }} />}
        {aC.error && <span className="ea-pill bad" title={aC.error}>Load failed</span>}
        <span className="spacer" />
        <CopyMenu what="alerts" rows={() => rows.map((a) => ({ at: a.at, severity: a.severity, kind: a.kind, title: a.title, detail: a.detail, ip: a.ip, port: a.port ?? "", status: a.status, remark: a.remark ?? "", delivered: a.delivery.map((d) => `${d.channel}:${d.status}`).join(" ") }))} />
        <button className="btn" disabled={!openN} onClick={() => setAckAll(true)}><Icon name="check" size={14} />Acknowledge all ({openN})</button>
      </div>
      {sel.length > 0 && (
        <div className="bulkbar"><b>{sel.length} selected</b>
          <button className="btn sm" onClick={() => setRemark("ack")}><Icon name="check" size={13} />Acknowledge</button>
          <button className="btn sm" onClick={() => setRemark("closed")}><Icon name="checkCircle" size={13} />Close</button>
          <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button></div>
      )}
      <DataTable rows={rows} columns={cols} rowKey={(a) => a.id} onRowClick={(a) => setOpen(a)} selectable selected={sel} onSelectedChange={setSel} initialSort={{ key: "at", dir: "desc" }} empty={<div className="ea-empty-sm">No alerts in this view.</div>} />
      {remark && <RemarkModal title={`${remark === "ack" ? "Acknowledge" : "Close"} ${sel.length} alert(s)`} label="Remark (optional, kept on each alert)" onSubmit={async (rm) => { const r = await setAlertStatus(sel, remark, rm); toast(r.message); setSel([]); }} onClose={() => setRemark(null)} />}
      <ConfirmDialog open={ackAll} title="Acknowledge every open alert?" confirmLabel="Acknowledge all" onClose={() => setAckAll(false)} body={`${openN} open alert(s) move to acknowledged. They stay in the list and can be reopened.`} onConfirm={async () => { const r = await ackAllAlerts(); toast(r.message, r.ok ? "check" : "alert"); }} />
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open?.title ?? ""} sub={open ? `${KIND[open.kind]?.label ?? open.kind} · ${dateTime(open.at)}` : undefined}
        actions={open ? <>{open.hostId && <button className="btn" onClick={() => openHost(open.hostId!)}><Icon name="server" size={14} />Open host</button>}{open.status === "open" && <button className="btn primary" onClick={async () => { const r = await setAlertStatus([open.id], "ack"); toast(r.message); setOpen(null); }}><Icon name="check" size={14} />Acknowledge</button>}</> : undefined}>
        {open && <>
          <div className="row" style={{ gap: 8 }}><Sev s={open.severity} /><span className={`ea-pill ${open.status === "open" ? "bad" : "info"}`}>{open.status}</span><span className="mono small">{open.ip}{open.port ? `:${open.port}` : ""}</span></div>
          <div className="small" style={{ color: "var(--ink-2)" }}>{open.detail}</div>
          {open.remark && <div className="callout info"><Icon name="message" size={16} /><div className="small"><b>Remark.</b> {open.remark}</div></div>}
          <div className="ea-sec"><h4><Icon name="send" size={15} />Delivery</h4>
            {open.delivery.length ? <table className="tbl"><thead><tr><th>Channel</th><th>Result</th><th>Detail</th></tr></thead><tbody>{open.delivery.map((d, i) => <tr key={i}><td>{d.channel}</td><td><span className={`ea-pill ${d.status === "sent" ? "live" : d.status === "failed" ? "bad" : ""}`}>{d.status}</span></td><td className="small">{d.detail}</td></tr>)}</tbody></table> : <div className="small muted">Not sent outside the console — no enabled channel matched its severity.</div>}
          </div>
        </>}
      </Drawer>
    </>
  );
}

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
      <div className="ea-nodes">
        {channels.map((c) => (
          <div key={c.id} className="card ea-node">
            <div className="row">
              <span className="ea-node-ic">{c.kind === "webhook" ? <Icon name="link" size={18} /> : <BrandIcon name={c.kind === "splunk" ? "Splunk" : "Microsoft Teams"} size={20} />}</span>
              <div className="grow minw0"><b className="ellipsis" style={{ display: "block" }}>{c.name}</b><span className="small muted">{KIND_LABEL[c.kind]}</span></div>
              <Toggle on={c.enabled} label="Enabled" onChange={(v) => { channelsSlice.set((l) => l.map((x) => (x.id === c.id ? { ...x, enabled: v } : x))); toast(v ? `${c.name} enabled` : `${c.name} paused`); }} />
              <EaMenu items={[{ label: "Edit", icon: "pencil", onClick: () => setEdit(c) }, { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(c) }]} />
            </div>
            <div className="ea-kv">
              <span>Endpoint</span><b className="mono small ellipsis" title={c.url}>{c.url || "—"}</b>
              <span>Minimum severity</span><b>{cap(c.minSeverity)}</b>
              {c.kind === "splunk" && <><span>Index / sourcetype</span><b className="mono small">{c.index || "main"} / {c.sourcetype || "easm:alert"}</b><span>Token</span><b className="mono">{c.token ? "••••" + c.token.slice(-4) : <span style={{ color: "var(--crit)" }}>missing</span>}</b></>}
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
  const save = async () => {
    if (isRemote()) {
      const map: Record<string, string> = c.kind === "splunk" ? { splunk_hec_url: c.url, splunk_hec_token: c.token ?? "", splunk_index: c.index ?? "", splunk_sourcetype: c.sourcetype ?? "", splunk_verify_tls: c.verifyTls ? "1" : "0" } : c.kind === "teams" ? { teams_webhook: c.url } : { webhook_url: c.url };
      const r = await easmFetch("/settings", { method: "PUT", body: { ...map, alert_min_severity: c.minSeverity } });
      if (!r.ok) return toast(r.error ?? "Save failed", "alert");
    }
    channelsSlice.set((l) => (ch ? l.map((x) => (x.id === c.id ? c : x)) : [...l, c]));
    logEa(ch ? "channel.update" : "channel.create", c.name); toast(ch ? "Channel saved" : "Channel added — send a test to check it", "check"); onClose();
  };
  return (
    <Modal open onClose={onClose} title={ch ? `Edit ${ch.name}` : "Add alert channel"} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!!err} onClick={() => void save()}>Save channel</button></>}>
      <div className="grid g2">
        <Field label="Type"><ESelect value={c.kind} disabled={!!ch} onChange={(v) => set("kind", v as EaChannel["kind"])} options={(Object.keys(KIND_LABEL) as EaChannel["kind"][]).map((k) => ({ value: k, label: KIND_LABEL[k] }))} /></Field>
        <Field label="Name"><input className="input" value={c.name} onChange={(e) => set("name", e.target.value)} placeholder="SecOps webhook" /></Field>
      </div>
      <Field label={c.kind === "splunk" ? "HEC endpoint" : c.kind === "teams" ? "Teams incoming webhook URL" : "Webhook URL"} hint={c.url && err?.includes("https") ? err : c.kind === "splunk" ? "e.g. https://splunk.example:8088/services/collector/event" : undefined}>
        <input className="input mono" value={c.url} onChange={(e) => set("url", e.target.value.trim())} placeholder="https://" /></Field>
      {c.kind === "splunk" && <div className="grid g2">
        <Field label="HEC token" hint="Stored with the channel; shown masked."><input className="input mono" type="password" autoComplete="off" value={c.token ?? ""} onChange={(e) => set("token", e.target.value.trim())} /></Field>
        <Field label="Index"><input className="input mono" value={c.index ?? ""} onChange={(e) => set("index", e.target.value)} placeholder="main" /></Field>
        <Field label="Sourcetype"><input className="input mono" value={c.sourcetype ?? ""} onChange={(e) => set("sourcetype", e.target.value)} placeholder="easm:alert" /></Field>
      </div>}
      <div className="grid g2">
        <Field label="Minimum severity"><ESelect value={c.minSeverity} onChange={(v) => set("minSeverity", v as EaSev)} options={(["critical", "high", "medium", "low", "info"] as EaSev[]).map((s) => ({ value: s, label: cap(s) }))} /></Field>
        <Field label="Options"><div className="col" style={{ gap: 6 }}><div className="row"><Toggle on={c.verifyTls} onChange={(v) => set("verifyTls", v)} label="Verify TLS" /><span className="small">Verify the endpoint's certificate</span></div><div className="row"><Toggle on={c.enabled} onChange={(v) => set("enabled", v)} label="Enabled" /><span className="small">Enabled</span></div></div></Field>
      </div>
    </Modal>
  );
}

function Rules() {
  const toast = useToast();
  const s = settingsSlice.use();
  const [draft, setDraft] = useState<Record<string, string | number | boolean>>({});
  const defs = SETTINGS.filter((d) => d.group === "Alerts" || d.group === "Integrations");
  const dirty = Object.keys(draft).length > 0;
  const run = async (what: "report" | "export" | "siem" | "tickets") => {
    if (isRemote()) {
      const path = what === "report" ? "/report/send" : what === "export" ? "/exports/run" : what === "siem" ? "/siem/push" : "/tickets/sync";
      const r = await easmFetch(path, { method: "POST" });
      return toast(r.ok ? "Started on the server" : r.error ?? "Failed", r.ok ? "check" : "alert");
    }
    const msg = { report: `Summary report sent to ${deliveryFor("info").length} channel(s) (demo)`, export: "Inventory export written on the server (demo) — use Copy as CSV on any page to take data now", siem: s.siem_splunk_enabled ? "Pushed changes and findings to Splunk HEC (demo)" : "Turn on the Splunk push first", tickets: "Ticket states synced (demo)" }[what];
    logEa(`run.${what}`, "manual"); toast(msg, "check");
  };
  return (
    <div className="ea-grid-2-1">
      <div className="card"><div className="card-head"><h3>Alert rules & integrations</h3><div className="row"><button className="btn sm" disabled={!dirty} onClick={() => setDraft({})}>Discard</button><button className="btn sm primary" disabled={!dirty} onClick={async () => { const r = await saveSettings(draft); toast(r.message, r.ok ? "check" : "alert"); if (r.ok) setDraft({}); }}>Save</button></div></div>
        <div className="card-body">{["Alerts", "Integrations"].map((g) => <div key={g} className="col" style={{ gap: 0 }}><div className="section-label" style={{ margin: "8px 0 4px" }}>{g}</div>{defs.filter((d) => d.group === g).map((d) => <SettingRow key={d.key} def={d} value={d.key in draft ? draft[d.key] : s[d.key]} onChange={(v) => setDraft((x) => ({ ...x, [d.key]: v }))} />)}</div>)}</div></div>
      <div className="card"><div className="card-head"><h3>Run now</h3></div><div className="card-body col" style={{ gap: 10 }}>
        <button className="btn" onClick={() => void run("report")}><Icon name="send" size={14} />Send summary report</button>
        <button className="btn" onClick={() => void run("siem")}><Icon name="database" size={14} />Push to SIEM</button>
        <button className="btn" onClick={() => void run("tickets")}><Icon name="ticket" size={14} />Sync ticket status</button>
        <button className="btn" onClick={() => void run("export")}><Icon name="archive" size={14} />Run scheduled export</button>
        <div className="small muted">Scheduled jobs run on the EASM server; these buttons run them once now.</div>
      </div></div>
    </div>
  );
}
