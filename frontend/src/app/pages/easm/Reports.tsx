/**
 * Reports: team-shared report definitions, the server's summary report (GET /report/preview, POST /report/send),
 * inventory exports (GET /export/{kind}, GET /exports, POST /exports/run, GET /exports/{name}), the live assessment
 * and run history (this console's runs plus the server's own report deliveries from GET /integrations/runs).
 */
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, DataTable, Modal, Field, ConfirmDialog, Seg, Toggle, Spinner, SearchInput, useToast, copyText, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { personName, currentUser } from "../../data/core";
import { reportsSlice, reportRunsSlice, logEa, isOpen, type ReportDef, type ReportRun, type EaSev } from "../../data/easm";
import { easmFetch, easmFileUrl } from "../../live/easm";
import { useColl, useEaMode } from "./store";
import { EaFrame } from "./frame";
import { ESelect, EaMenu, CopyMenu, dateTime, cap, fmtN, SEV_COLOR } from "./common";
import { runReport } from "./actions";
import { AssessmentView } from "./assessment";
import { OpsStats, Ago, SharedNote, fmtBytes, srvIso, useSrv, useServerSettings, saveServerSettings } from "./opsKit";

type Tab = "library" | "summary" | "exports" | "preview" | "history";
const TABS: Tab[] = ["library", "summary", "exports", "preview", "history"];
const KIND_LABEL: Record<ReportDef["kind"], string> = { executive: "Executive summary", technical: "Technical findings", delta: "Changes (delta)", telecom: "Telecom exposure", compliance: "Compliance evidence" };
const KIND_ICON: Record<ReportDef["kind"], string> = { executive: "trending", technical: "bug", delta: "activity", telecom: "wifi", compliance: "shieldCheck" };
const SEVS: EaSev[] = ["critical", "high", "medium", "low", "info"];
interface SrvRun { id: number; job: string; at: string; ok: number | boolean; detail: string }
interface SrvReport { period_hours: number; since: string; generated: string; seeds: number; hosts_up: number; open_ports: number; open_findings: Record<string, number>; new_findings: Record<string, number>; changes: Record<string, number>; open_alerts: number; scans: number; tickets_opened: number; top_hosts: { ip: string; hostname?: string; risk: number; open_ports: number }[]; attribution_pending?: number }
interface SrvExport { name: string; size: number; at: string }

/** Send the server's summary report through the alert channels, and record it in this console's run history. */
async function sendSummary(r?: ReportDef): Promise<{ ok: boolean; message: string }> {
  const res = await easmFetch<{ ok?: boolean; detail?: string }>("/report/send", { method: "POST" });
  const ok = res.ok && res.data?.ok !== false;
  const detail = res.ok ? res.data?.detail || (ok ? "Delivered" : "Not delivered") : res.status === 403 ? "Only an admin can send the summary report" : res.error ?? "Send failed";
  reportRunsSlice.set((l): ReportRun[] => [{ id: uid("rr"), reportId: r?.id ?? "summary", at: new Date().toISOString(), by: currentUser(), status: ok ? "sent" as const : "failed" as const, pages: 0, detail: `Summary through the alert channels: ${detail}` }, ...l].slice(0, 200));
  logEa("Sent summary report", detail);
  return { ok, message: ok ? `Summary sent: ${detail}` : detail };
}

export function ReportsPage() {
  const [sp, setSp] = useSearchParams();
  const tab: Tab = TABS.find((t) => t === sp.get("tab")) ?? "library";
  const remote = useEaMode() === "remote";
  const reports = reportsSlice.use();
  const runs = reportRunsSlice.use();
  const srvRuns = useSrv<{ rows: SrvRun[] }>(remote ? "/integrations/runs?job=report&limit=50" : null);
  const exportsList = useSrv<{ rows: SrvExport[]; dir?: string }>(remote ? "/exports" : null);
  const set = useServerSettings();
  const openId = sp.get("report");
  const rep = reports.find((r) => r.id === openId);
  const lastDelivery = srvRuns.data?.rows[0];
  const go = (t: Tab) => setSp(t === "library" ? {} : { tab: t });
  return (
    <EaFrame wide>
      <PageHeader title="Reports" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Reports" }]} />
      <OpsStats items={[
        { key: "defs", label: "Saved reports", value: reports.length, sub: `${reports.filter((r) => r.schedule !== "none").length} with a schedule`, icon: "file", active: tab === "library", onClick: () => go("library") },
        { key: "sum", label: "Summary report", value: set.report_enabled ? "Scheduled" : "On demand", sub: set.report_enabled ? `every ${Math.round(Number(set.report_hours || 168) / 24)} day(s)` : "not sent on its own", tone: set.report_enabled ? "good" : undefined, icon: "send", active: tab === "summary", onClick: () => go("summary") },
        { key: "last", label: "Last delivery", value: lastDelivery ? (lastDelivery.ok ? "Delivered" : "Failed") : remote ? "None yet" : "—", sub: lastDelivery ? <Ago at={srvIso(lastDelivery.at)} /> : "server summary report", tone: lastDelivery ? (lastDelivery.ok ? "good" : "crit") : undefined, icon: "mail", active: tab === "history", onClick: () => go("history") },
        { key: "exp", label: "Export files kept", value: remote ? fmtN(exportsList.data?.rows.length ?? 0) : "—", sub: set.export_enabled ? `scheduled every ${set.export_hours ?? 24} h` : "no schedule", icon: "download", active: tab === "exports", onClick: () => go("exports") },
        { key: "runs", label: "Runs from this console", value: runs.length, sub: runs[0] ? <Ago at={runs[0].at} prefix="latest " /> : "none yet", icon: "activity" },
      ]} />
      <Tabs value={tab} onChange={go} tabs={[
        { value: "library", label: "Report library", count: reports.length },
        { value: "summary", label: "Summary report" },
        { value: "exports", label: "Exports" },
        { value: "preview", label: "Live assessment" },
        { value: "history", label: "Run history", count: runs.length + (srvRuns.data?.rows.length ?? 0) },
      ]} />
      {tab === "library" && <Library onOpen={(r) => setSp({ tab: "preview", report: r.id })} />}
      {tab === "summary" && <Summary />}
      {tab === "exports" && <Exports list={exportsList.data?.rows ?? []} dir={exportsList.data?.dir} loading={exportsList.loading} error={exportsList.error} reload={exportsList.reload} />}
      {tab === "preview" && <AssessmentView key={openId ?? "live"} title={rep ? rep.name : "External attack surface assessment"} />}
      {tab === "history" && <History srv={srvRuns.data?.rows ?? []} srvError={srvRuns.error} onOpen={(r) => setSp({ tab: "preview", report: r.reportId })} />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- library */
function Library({ onOpen }: { onOpen: (r: ReportDef) => void }) {
  const toast = useToast();
  const remote = useEaMode() === "remote";
  const reports = reportsSlice.use();
  const runs = reportRunsSlice.use();
  const [edit, setEdit] = useState<ReportDef | "new" | null>(null);
  const [del, setDel] = useState<ReportDef | null>(null);
  const [send, setSend] = useState<ReportDef | null>(null);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const shown = reports.filter((r) => !q || `${r.name} ${r.scope} ${KIND_LABEL[r.kind]} ${r.recipients.join(" ")}`.toLowerCase().includes(q.toLowerCase()));
  const generate = async (r: ReportDef) => { const o = await runReport(r, false); toast(o.message, o.ok ? "check" : "alert"); if (o.ok) onOpen(r); };
  const doSend = async (r: ReportDef) => {
    setBusy(r.id);
    const o = remote ? await sendSummary(r) : await runReport(r, true);
    setBusy(null);
    toast(o.message, o.ok ? "send" : "alert");
  };
  return (
    <div className="col" style={{ gap: 12 }}>
      <SharedNote keys={["reports"]} what="report definitions" />
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search reports" />
        <span className="spacer" />
        <CopyMenu what="report definitions" rows={() => shown.map((r) => ({ name: r.name, type: KIND_LABEL[r.kind], format: r.format, scope: r.scope, schedule: r.schedule, recipients: r.recipients.join(" "), last_run: r.lastRun ?? "" }))} />
        <button className="btn sm primary" onClick={() => setEdit("new")}><Icon name="plus" size={13} />New report</button>
      </div>
      {remote && <div className="small muted">Open a report to build it from today's data and print or save it. Send now delivers the server's summary report through the alert channels set up under Integrations; the server does not e-mail report definitions on their own schedule.</div>}
      <div className="ea-reports">
        {shown.map((r) => {
          const last = runs.find((x) => x.reportId === r.id);
          return (
            <section key={r.id} className="card ea-report-card">
              <div className="card-body col" style={{ gap: 10 }}>
                <div className="row" style={{ gap: 10 }}>
                  <span className="ea-kp-ic"><Icon name={KIND_ICON[r.kind]} size={16} /></span>
                  <div className="col grow minw0" style={{ gap: 2 }}><b className="ellipsis" title={r.name}>{r.name}</b><span className="xs muted">{KIND_LABEL[r.kind]} · {r.format}</span></div>
                  <EaMenu items={[
                    { label: "Open preview", icon: "eye", onClick: () => onOpen(r) },
                    { label: "Generate now", icon: "play", onClick: () => void generate(r) },
                    { label: remote ? "Send summary now" : "Send now", icon: "send", onClick: () => setSend(r), disabled: !remote && !r.recipients.length },
                    { label: "Edit", icon: "pencil", onClick: () => setEdit(r) },
                    { label: "Duplicate", icon: "copy", onClick: () => { reportsSlice.set((l) => [...l, { ...r, id: uid("rp"), name: `${r.name} (copy)`, createdBy: currentUser(), lastRun: undefined }]); toast("Report duplicated", "copy"); } },
                    { sep: true, label: "" },
                    { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(r) },
                  ]} />
                </div>
                <div className="ea-kv">
                  <div className="r"><span className="k">Scope</span><span className="v">{r.scope}</span></div>
                  <div className="r"><span className="k">Schedule</span><span className="v">{r.schedule === "none" ? "On demand" : cap(r.schedule)}</span></div>
                  <div className="r"><span className="k">Recipients</span><span className="v ellipsis" title={r.recipients.join(", ")}>{r.recipients.join(", ") || <span className="faint">none</span>}</span></div>
                  <div className="r"><span className="k">Owner</span><span className="v">{personName(r.createdBy)}</span></div>
                  <div className="r"><span className="k">Last run</span><span className="v">{last ? <><span className={`ea-pill ${last.status === "failed" ? "bad" : "live"}`}>{cap(last.status)}</span> <span className="small muted"><Ago at={last.at} /></span></> : <span className="faint">never</span>}</span></div>
                </div>
                <div className="row" style={{ gap: 6 }}>
                  <button className="btn sm" onClick={() => onOpen(r)}><Icon name="eye" size={13} />Preview</button>
                  <button className="btn sm" disabled={busy === r.id || (!remote && !r.recipients.length)} title={!remote && !r.recipients.length ? "Add a recipient first" : ""} onClick={() => setSend(r)}><Icon name="send" size={13} />{busy === r.id ? "Sending…" : remote ? "Send summary" : "Send now"}</button>
                </div>
              </div>
            </section>
          );
        })}
        {!shown.length && <div className="card"><div className="ea-empty-sm">{reports.length ? "No report matches." : "No saved reports. The live assessment and the summary report are always available."}</div></div>}
      </div>
      {edit && <ReportModal report={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
      <ConfirmDialog open={!!send} title={remote ? "Send the summary report now?" : `Send “${send?.name}” now?`} confirmLabel="Send" onClose={() => setSend(null)}
        body={remote ? <>Delivers the server's summary of the last {send?.kind === "delta" ? "7 days" : "reporting period"} through every alert channel that is switched on (webhook, Teams, Splunk). It goes to those channels, not to the recipients listed on this definition.</> : <>Sends to {send?.recipients.join(", ")}.</>}
        onConfirm={() => { if (send) void doSend(send); }} />
      <ConfirmDialog open={!!del} danger title="Delete report?" confirmLabel="Delete" body={`“${del?.name}” is removed for everyone on your team. Its run history in this console is removed too.`} onClose={() => setDel(null)}
        onConfirm={() => { if (!del) return; reportsSlice.set((l) => l.filter((x) => x.id !== del.id)); reportRunsSlice.set((l) => l.filter((x) => x.reportId !== del.id)); logEa("Deleted report", del.name); toast("Report deleted", "trash"); }} />
    </div>
  );
}

function ReportModal({ report, onClose }: { report: ReportDef | null; onClose: () => void }) {
  const toast = useToast();
  const [d, setD] = useState<ReportDef>(report ?? { id: uid("rp"), name: "", kind: "executive", scope: "All seeds", schedule: "none", recipients: [], format: "PDF", createdBy: currentUser() });
  const [rcpt, setRcpt] = useState(d.recipients.join(", "));
  const set = (c: Partial<ReportDef>) => setD((x) => ({ ...x, ...c }));
  const emails = rcpt.split(/[,;\s]+/).map((x) => x.trim()).filter(Boolean);
  const bad = emails.filter((e) => !/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(e));
  const dup = reportsSlice.get().some((x) => x.id !== d.id && x.name.toLowerCase() === d.name.trim().toLowerCase());
  const save = () => {
    if (!d.name.trim()) return toast("Name the report", "alert");
    if (dup) return toast("Another report has this name", "alert");
    if (bad.length) return toast(`Not an e-mail address: ${bad[0]}`, "alert");
    const v = { ...d, name: d.name.trim(), recipients: emails };
    reportsSlice.set((l) => (report ? l.map((x) => (x.id === report.id ? v : x)) : [...l, v]));
    logEa(report ? "Edited report" : "Created report", v.name); toast("Report saved", "check"); onClose();
  };
  return (
    <Modal open onClose={onClose} title={report ? "Edit report" : "New report"} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!d.name.trim() || dup || bad.length > 0} onClick={save}>Save</button></>}>
      <Field label="Name" hint={dup ? "Another report has this name" : undefined}><input className="input" value={d.name} maxLength={120} onChange={(e) => set({ name: e.target.value })} placeholder="e.g. Monthly board summary" autoFocus /></Field>
      <div className="grid g2">
        <Field label="Type"><ESelect value={d.kind} onChange={(v) => set({ kind: v as ReportDef["kind"] })} options={(Object.keys(KIND_LABEL) as ReportDef["kind"][]).map((k) => ({ value: k, label: KIND_LABEL[k] }))} /></Field>
        <Field label="Format"><ESelect value={d.format} onChange={(v) => set({ format: v as ReportDef["format"] })} options={["PDF", "HTML", "CSV"]} /></Field>
        <Field label="Schedule" hint="A reminder for your team of how often this is produced."><ESelect value={d.schedule} onChange={(v) => set({ schedule: v as ReportDef["schedule"] })} options={[{ value: "none", label: "On demand" }, { value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }, { value: "monthly", label: "Monthly" }]} /></Field>
        <Field label="Scope"><input className="input" value={d.scope} maxLength={120} onChange={(e) => set({ scope: e.target.value })} placeholder="All seeds" /></Field>
      </div>
      <Field label="Recipients" hint="E-mail addresses, separated by commas"><input className="input" value={rcpt} onChange={(e) => setRcpt(e.target.value)} placeholder="ciso-office@example.com" /></Field>
      {bad.length > 0 && <div className="small" style={{ color: "var(--crit)" }}>Not an e-mail address: {bad.join(", ")}</div>}
      <SharedNote keys={["reports"]} what="report definitions" />
    </Modal>
  );
}

/* ---------------------------------------------------------------- summary report */
function SevBars({ by, title }: { by: Record<string, number>; title: string }) {
  const max = Math.max(1, ...SEVS.map((s) => by[s] ?? 0));
  return (
    <div className="col" style={{ gap: 6 }}>
      <span className="small strong">{title}</span>
      <div className="ea-sevbars">{SEVS.map((s) => <div key={s} className="r"><span>{cap(s)}</span><span className="b"><span style={{ width: `${((by[s] ?? 0) / max) * 100}%`, background: SEV_COLOR[s] }} /></span><b className="mono" style={{ textAlign: "right" }}>{fmtN(by[s] ?? 0)}</b></div>)}</div>
    </div>
  );
}

function demoReport(hours: number, d: { hosts: { up: boolean; ip: string; hostname: string; risk: number; id: string }[]; ports: { hostId: string }[]; findings: { severity: EaSev; firstSeen: string; status: string; hostId: string }[]; changes: { at: string; kind: string }[]; scans: { startedAt: string }[]; targets: { enabled: boolean }[] }): SrvReport {
  const since = new Date(Date.now() - hours * 3600e3).toISOString();
  const count = <T,>(l: T[], key: (x: T) => string) => l.reduce<Record<string, number>>((m, x) => { const k = key(x); m[k] = (m[k] ?? 0) + 1; return m; }, {});
  const open = d.findings.filter((f) => isOpen(f as never));
  return { period_hours: hours, since, generated: new Date().toISOString(), seeds: d.targets.filter((t) => t.enabled).length, hosts_up: d.hosts.filter((h) => h.up).length, open_ports: d.ports.length,
    open_findings: count(open, (f) => f.severity), new_findings: count(d.findings.filter((f) => f.firstSeen >= since), (f) => f.severity), changes: count(d.changes.filter((c) => c.at >= since), (c) => c.kind),
    open_alerts: 0, scans: d.scans.filter((s) => s.startedAt >= since).length, tickets_opened: 0,
    top_hosts: [...d.hosts].filter((h) => h.up).sort((a, b) => b.risk - a.risk).slice(0, 5).map((h) => ({ ip: h.ip, hostname: h.hostname, risk: h.risk, open_ports: d.ports.filter((p) => p.hostId === h.id).length })) };
}

function Summary() {
  const toast = useToast();
  const remote = useEaMode() === "remote";
  const set = useServerSettings();
  const [hours, setHours] = useState(String(set.report_hours || 168));
  const prev = useSrv<{ report: SrvReport; text: string }>(remote ? `/report/preview?hours=${hours}` : null);
  const hosts = useColl("hosts").rows, ports = useColl("ports").rows, findings = useColl("findings").rows, changes = useColl("changes").rows, scans = useColl("scans").rows, targets = useColl("targets").rows;
  const demo = useMemo(() => (remote ? undefined : demoReport(Number(hours), { hosts, ports, findings, changes, scans, targets })), [remote, hours, hosts, ports, findings, changes, scans, targets]);
  const rep = remote ? prev.data?.report : demo;
  const [ask, setAsk] = useState(false);
  const [sending, setSending] = useState(false);
  const total = (m?: Record<string, number>) => Object.values(m ?? {}).reduce((a, b) => a + b, 0);
  const saveSched = async (c: Record<string, string | number | boolean>) => { const r = await saveServerSettings(c); toast(r.ok ? "Summary schedule saved" : r.message, r.ok ? "check" : "alert"); };
  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="card"><div className="card-body row wrap" style={{ gap: 16 }}>
        <div className="row" style={{ gap: 8 }}><Toggle on={!!set.report_enabled} label="Scheduled summary report" onChange={(v) => void saveSched({ report_enabled: v })} /><span className="small"><b>Send on a schedule</b> through the alert channels</span></div>
        <Field label="Every"><ESelect size="sm" value={String(set.report_hours || 168)} onChange={(v) => void saveSched({ report_hours: Number(v) })} options={[{ value: "24", label: "Day" }, { value: "168", label: "Week" }, { value: "336", label: "Two weeks" }, { value: "720", label: "30 days" }]} /></Field>
        <span className="spacer" />
        <Seg size="sm" value={hours} onChange={setHours} options={[{ value: "24", label: "24 h" }, { value: "168", label: "7 days" }, { value: "720", label: "30 days" }]} />
        {remote && <button className="btn sm" onClick={() => void prev.reload()}><Icon name="refresh" size={13} />Refresh</button>}
        <button className="btn sm" disabled={!prev.data?.text} onClick={() => { void copyText(prev.data?.text ?? ""); toast("Summary text copied", "copy"); }}><Icon name="copy" size={13} />Copy text</button>
        <button className="btn sm primary" disabled={!remote || sending} title={remote ? "" : "Needs the console backend"} onClick={() => setAsk(true)}><Icon name="send" size={13} />{sending ? "Sending…" : "Send now"}</button>
      </div></div>
      {remote && prev.error && <div className="callout warn small"><Icon name="alert" size={14} /> The summary did not load: {prev.error}</div>}
      {!rep ? <div className="ea-empty-sm">{prev.loading ? <><Spinner size="sm" /> Building the summary…</> : "No summary yet."}</div> : (
        <>
          <OpsStats items={[
            { key: "seeds", label: "Seeds", value: fmtN(rep.seeds), icon: "target" },
            { key: "up", label: "Hosts up", value: fmtN(rep.hosts_up), icon: "server" },
            { key: "ports", label: "Open ports", value: fmtN(rep.open_ports), icon: "plug" },
            { key: "open", label: "Open findings", value: fmtN(total(rep.open_findings)), sub: `${fmtN(rep.open_findings.critical ?? 0)} critical`, tone: rep.open_findings.critical ? "crit" : undefined, icon: "alert" },
            { key: "new", label: "New in period", value: fmtN(total(rep.new_findings)), sub: `${fmtN(rep.scans)} scans · ${fmtN(rep.tickets_opened)} tickets`, icon: "sparkle" },
            { key: "alerts", label: "Open alerts", value: fmtN(rep.open_alerts), sub: rep.attribution_pending ? `${fmtN(rep.attribution_pending)} attributions to review` : undefined, icon: "bell" },
          ]} />
          <div className="ea-grid-2-1">
            <div className="card"><div className="card-head"><h3>Findings</h3><span className="small muted">since <span title={dateTime(srvIso(rep.since))}>{dateTime(srvIso(rep.since))}</span></span></div><div className="card-body grid g2" style={{ gap: 18 }}>
              <SevBars by={rep.open_findings} title="Open now" /><SevBars by={rep.new_findings} title="New in period" />
            </div></div>
            <div className="card"><div className="card-head"><h3>Changes in period</h3></div><div className="card-body">
              {Object.keys(rep.changes).length ? <table className="tbl"><tbody>{Object.entries(rep.changes).sort((a, b) => b[1] - a[1]).map(([k, n]) => <tr key={k}><td className="small">{cap(k.replace(/_/g, " "))}</td><td className="mono" style={{ textAlign: "right" }}>{fmtN(n)}</td></tr>)}</tbody></table> : <div className="ea-empty-sm">No changes in this period.</div>}
            </div></div>
          </div>
          <div className="card"><div className="card-head"><h3>Riskiest hosts</h3></div><div className="card-body" style={{ padding: 0 }}>
            <table className="tbl"><thead><tr><th>Host</th><th>Name</th><th>Risk</th><th style={{ textAlign: "right" }}>Open ports</th></tr></thead>
              <tbody>{rep.top_hosts.map((h) => <tr key={h.ip}><td className="mono">{h.ip}</td><td className="small ellipsis" style={{ maxWidth: 280 }}>{h.hostname || "—"}</td><td><span className="row" style={{ gap: 6 }}><span className="ea-sevbars" style={{ width: 120 }}><span className="b"><span style={{ width: `${Math.min(100, h.risk)}%`, background: h.risk >= 80 ? "var(--crit)" : h.risk >= 60 ? "var(--high)" : h.risk >= 40 ? "var(--med)" : "var(--low)" }} /></span></span><b className="mono small">{h.risk}</b></span></td><td className="mono" style={{ textAlign: "right" }}>{h.open_ports}</td></tr>)}
                {!rep.top_hosts.length && <tr><td colSpan={4} className="muted small">No live hosts.</td></tr>}</tbody></table>
          </div></div>
          {remote && prev.data?.text && <div className="card"><div className="card-head"><h3>Message text</h3><span className="small muted">exactly what the channels receive</span></div><div className="card-body"><pre className="ea-rep-pre">{prev.data.text}</pre></div></div>}
          {!remote && <div className="small muted">Demo workspace: the summary is built from sample data. With the console backend it is built by the server and can be sent through the alert channels.</div>}
        </>
      )}
      <ConfirmDialog open={ask} title="Send the summary report now?" confirmLabel="Send" onClose={() => setAsk(false)}
        body={<>Delivers the server's summary through every alert channel that is switched on (webhook, Teams, Splunk). The server uses its own reporting period ({Math.round(Number(set.report_hours || 168) / 24)} day(s)), not the period picked above.</>}
        onConfirm={async () => { setSending(true); const o = await sendSummary(); setSending(false); toast(o.message, o.ok ? "send" : "alert"); }} />
    </div>
  );
}

/* ---------------------------------------------------------------- exports */
const KINDS: { kind: "vulns" | "hosts" | "ports" | "web"; label: string; what: string }[] = [
  { kind: "vulns", label: "Findings", what: "every finding with severity, evidence and status" },
  { kind: "hosts", label: "Hosts", what: "every host with risk, ownership and attribution" },
  { kind: "ports", label: "Ports and services", what: "every open port with service and version" },
  { kind: "web", label: "Web applications", what: "every web endpoint with title, server and headers" },
];
function Exports({ list, dir, loading, error, reload }: { list: SrvExport[]; dir?: string; loading: boolean; error?: string; reload: () => Promise<void> }) {
  const toast = useToast();
  const remote = useEaMode() === "remote";
  const set = useServerSettings();
  const hosts = useColl("hosts").rows, ports = useColl("ports").rows, findings = useColl("findings").rows, web = useColl("web").rows;
  const [fmt, setFmt] = useState<"csv" | "json" | "both">((["csv", "json", "both"].includes(String(set.export_format)) ? set.export_format : "csv") as "csv" | "json" | "both");
  const [running, setRunning] = useState(false);
  const [q, setQ] = useState("");
  const runNow = async () => {
    setRunning(true);
    const r = await easmFetch<{ ok?: boolean; detail?: string }>("/exports/run", { method: "POST", body: { format: fmt }, timeoutSec: 300 });
    setRunning(false);
    if (!r.ok) return toast(r.status === 403 ? "Only an admin can run the server export" : r.error ?? "Export failed", "alert");
    toast(r.data?.detail || "Export written", r.data?.ok === false ? "alert" : "check");
    void reload();
  };
  const saveSched = async (c: Record<string, string | number | boolean>) => { const r = await saveServerSettings(c); toast(r.ok ? "Export schedule saved" : r.message, r.ok ? "check" : "alert"); };
  const demoRows = { vulns: findings, hosts, ports, web } as Record<string, unknown[]>;
  const cols: Column<SrvExport>[] = [
    { key: "name", header: "File", sort: (e) => e.name, render: (e) => <span className="mono small">{e.name}</span> },
    { key: "size", header: "Size", align: "right", sort: (e) => e.size, render: (e) => <span className="mono small">{fmtBytes(e.size)}</span> },
    { key: "at", header: "Written", sort: (e) => e.at, render: (e) => <span className="small"><Ago at={srvIso(e.at)} /></span> },
    { key: "dl", header: "", width: 110, render: (e) => <a className="btn sm" href={easmFileUrl(`/exports/${encodeURIComponent(e.name)}`)} target="_blank" rel="noreferrer" onClick={(ev) => ev.stopPropagation()}><Icon name="download" size={12} />Download</a> },
  ];
  const files = list.filter((e) => !q || e.name.toLowerCase().includes(q.toLowerCase()));
  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="card"><div className="card-head"><h3>Download now</h3><span className="small muted">{remote ? "built by the server from the current inventory" : "sample data from this workspace"}</span></div>
        <div className="card-body" style={{ padding: 0 }}><table className="tbl"><tbody>
          {KINDS.map((k) => <tr key={k.kind}><td><b className="small">{k.label}</b><div className="xs muted">{k.what}</div></td>
            <td style={{ textAlign: "right" }}>{remote ? <span className="row" style={{ gap: 6, justifyContent: "flex-end" }}>
              <a className="btn sm" href={easmFileUrl(`/export/${k.kind}?fmt=csv`)} target="_blank" rel="noreferrer"><Icon name="download" size={12} />CSV</a>
              <a className="btn sm" href={easmFileUrl(`/export/${k.kind}?fmt=json`)} target="_blank" rel="noreferrer"><Icon name="download" size={12} />JSON</a>
            </span> : <CopyMenu what={k.label.toLowerCase()} rows={() => (demoRows[k.kind] as Record<string, unknown>[]).map((r) => Object.fromEntries(Object.entries(r).map(([a, b]) => [a, typeof b === "object" ? JSON.stringify(b) : b])))} />}</td></tr>)}
        </tbody></table></div></div>
      {remote && (
        <div className="card">
          <div className="card-head" style={{ flexWrap: "wrap", gap: 10 }}>
            <h3>Scheduled exports on the server</h3>
            <span className="row small" style={{ gap: 6 }}><Toggle on={!!set.export_enabled} label="Scheduled export" onChange={(v) => void saveSched({ export_enabled: v })} />Write on a schedule</span>
            <Field label="Every (hours)"><ESelect size="sm" value={String(set.export_hours || 24)} onChange={(v) => void saveSched({ export_hours: Number(v) })} options={["6", "12", "24", "48", "168"].map((v) => ({ value: v, label: v }))} /></Field>
            <Field label="Format"><ESelect size="sm" value={fmt} onChange={(v) => { setFmt(v); void saveSched({ export_format: v }); }} options={[{ value: "csv", label: "CSV" }, { value: "json", label: "JSON" }, { value: "both", label: "Both" }]} /></Field>
            <span className="spacer" />
            <button className="btn sm primary" disabled={running} onClick={() => void runNow()}><Icon name="play" size={12} />{running ? "Writing…" : "Write export now"}</button>
          </div>
          <div className="card-body col" style={{ gap: 10 }}>
            {dir && <div className="small muted">Files are written to <span className="mono">{dir}</span> on the server; older files are pruned automatically.</div>}
            {error && <div className="callout warn small">{error}</div>}
            <div className="ea-filters"><SearchInput value={q} onChange={setQ} placeholder="Search file names" />{loading && <Spinner size="sm" />}<span className="spacer" /><button className="btn sm" onClick={() => void reload()}><Icon name="refresh" size={12} />Refresh</button></div>
            <DataTable rows={files} columns={cols} rowKey={(e) => e.name} initialSort={{ key: "at", dir: "desc" }} dense empty={<div className="ea-empty-sm">No export files yet. Write one now or switch on the schedule.</div>} />
          </div>
        </div>
      )}
    </div>
  );
}

/* ---------------------------------------------------------------- history */
interface HistRow { id: string; at: string; source: "console" | "server"; name: string; status: "ready" | "failed" | "sent"; detail: string; by: string; reportId?: string }
function History({ srv, srvError, onOpen }: { srv: SrvRun[]; srvError?: string; onOpen: (r: ReportRun) => void }) {
  const runs = reportRunsSlice.use();
  const reports = reportsSlice.use();
  const [st, setSt] = useState("");
  const name = (id: string) => id === "summary" ? "Summary report" : reports.find((r) => r.id === id)?.name ?? "Deleted report";
  const rows: HistRow[] = [
    ...runs.map((r): HistRow => ({ id: r.id, at: r.at, source: "console", name: name(r.reportId), status: r.status, detail: r.detail, by: r.by === "scheduler" ? "Scheduler" : personName(r.by), reportId: r.reportId })),
    ...srv.map((r): HistRow => ({ id: `s-${r.id}`, at: srvIso(r.at), source: "server", name: "Summary report", status: r.ok ? "sent" : "failed", detail: r.detail, by: "Server" })),
  ].filter((r) => !st || r.status === st);
  const cols: Column<HistRow>[] = [
    { key: "at", header: "When", sort: (r) => r.at, render: (r) => <span className="small"><Ago at={r.at} /></span> },
    { key: "r", header: "Report", sort: (r) => r.name, render: (r) => <span className="small strong">{r.name}</span> },
    { key: "src", header: "Source", sort: (r) => r.source, render: (r) => <span className="tag">{r.source === "server" ? "Server" : "This console"}</span> },
    { key: "s", header: "Result", sort: (r) => r.status, render: (r) => <span className={`ea-pill ${r.status === "failed" ? "bad" : r.status === "sent" ? "live" : "info"}`}>{cap(r.status)}</span> },
    { key: "d", header: "Detail", render: (r) => <span className="small muted ellipsis" style={{ display: "block", maxWidth: 460 }} title={r.detail}>{r.detail}</span> },
    { key: "by", header: "By", sort: (r) => r.by, render: (r) => <span className="small">{r.by}</span> },
  ];
  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="ea-filters">
        <ESelect value={st} onChange={setSt} placeholder="Any result" options={[{ value: "sent", label: "Sent" }, { value: "ready", label: "Generated" }, { value: "failed", label: "Failed" }]} />
        <span className="spacer" />
        <CopyMenu what="report runs" rows={() => rows.map((r) => ({ at: r.at, report: r.name, source: r.source, result: r.status, detail: r.detail, by: r.by }))} />
      </div>
      {srvError && <div className="callout warn small">Server deliveries did not load: {srvError}</div>}
      <DataTable rows={rows} columns={cols} rowKey={(r) => r.id} onRowClick={(r) => { if (r.reportId && r.reportId !== "summary") onOpen({ id: r.id, reportId: r.reportId, at: r.at, by: r.by, status: r.status, pages: 0, detail: r.detail }); }} initialSort={{ key: "at", dir: "desc" }}
        empty={<div className="ea-empty-sm">No report has run yet.</div>} />
    </div>
  );
}
