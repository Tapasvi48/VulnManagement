import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, DataTable, Modal, Field, ConfirmDialog, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { personName } from "../../data/core";
import { reportsSlice, reportRunsSlice, logEa, type ReportDef, type ReportRun } from "../../data/easm";
import { EaFrame } from "./frame";
import { ESelect, EaMenu, agoShort, dateTime, cap } from "./common";
import { runReport } from "./actions";
import { AssessmentView } from "./assessment";

type Tab = "library" | "preview" | "history";
const KIND_LABEL: Record<ReportDef["kind"], string> = { executive: "Executive summary", technical: "Technical findings", delta: "Changes (delta)", telecom: "Telecom exposure", compliance: "Compliance evidence" };
const KIND_ICON: Record<ReportDef["kind"], string> = { executive: "trending", technical: "bug", delta: "activity", telecom: "wifi", compliance: "shieldCheck" };
const ME = "tapasvi@telecomsec.io";

export function ReportsPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["library", "preview", "history"] as Tab[]).find((t) => t === sp.get("tab")) ?? "library") as Tab;
  const reports = reportsSlice.use();
  const runs = reportRunsSlice.use();
  const openId = sp.get("report");
  const rep = reports.find((r) => r.id === openId);
  return (
    <EaFrame wide>
      <PageHeader title="Reports" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Reports" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "library" ? {} : { tab: t })} tabs={[
        { value: "library", label: "Report library", count: reports.length },
        { value: "preview", label: "Live assessment" },
        { value: "history", label: "Run history", count: runs.length },
      ]} />
      {tab === "library" && <Library onOpen={(r) => setSp({ tab: "preview", report: r.id })} />}
      {tab === "preview" && <AssessmentView key={openId ?? "live"} title={rep ? rep.name : "External attack surface assessment"} />}
      {tab === "history" && <History onOpen={(r) => setSp({ tab: "preview", report: r.reportId })} />}
    </EaFrame>
  );
}

function Library({ onOpen }: { onOpen: (r: ReportDef) => void }) {
  const toast = useToast();
  const reports = reportsSlice.use();
  const runs = reportRunsSlice.use();
  const [edit, setEdit] = useState<ReportDef | "new" | null>(null);
  const [del, setDel] = useState<ReportDef | null>(null);
  const run = async (r: ReportDef, send: boolean) => { const o = await runReport(r, send); toast(o.message, o.ok ? (send ? "send" : "check") : "alert"); };
  return (
    <>
      <div className="row"><span className="small muted">Saved reports run on their schedule and land in the recipients' inbox; open one to see it built from today's data.</span><span className="spacer" />
        <button className="btn sm primary" onClick={() => setEdit("new")}><Icon name="plus" size={13} />New report</button></div>
      <div className="ea-reports">
        {reports.map((r) => {
          const last = runs.find((x) => x.reportId === r.id);
          return (
            <section key={r.id} className="card ea-report-card">
              <div className="card-body col" style={{ gap: 10 }}>
                <div className="row" style={{ gap: 10 }}>
                  <span className="ea-kp-ic"><Icon name={KIND_ICON[r.kind]} size={16} /></span>
                  <div className="col grow minw0" style={{ gap: 2 }}><b className="ellipsis" title={r.name}>{r.name}</b><span className="xs muted">{KIND_LABEL[r.kind]} · {r.format}</span></div>
                  <EaMenu items={[
                    { label: "Open preview", icon: "eye", onClick: () => onOpen(r) },
                    { label: "Generate now", icon: "play", onClick: () => void run(r, false) },
                    { label: "Send now", icon: "send", onClick: () => void run(r, true), disabled: !r.recipients.length },
                    { label: "Edit", icon: "pencil", onClick: () => setEdit(r) },
                    { sep: true, label: "" },
                    { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(r) },
                  ]} />
                </div>
                <div className="ea-kv">
                  <div className="r"><span className="k">Scope</span><span className="v">{r.scope}</span></div>
                  <div className="r"><span className="k">Schedule</span><span className="v">{r.schedule === "none" ? "On demand" : cap(r.schedule)}</span></div>
                  <div className="r"><span className="k">Recipients</span><span className="v ellipsis" title={r.recipients.join(", ")}>{r.recipients.join(", ") || <span className="faint">none</span>}</span></div>
                  <div className="r"><span className="k">Last run</span><span className="v">{last ? <><span className={`ea-pill ${last.status === "failed" ? "bad" : "live"}`}>{cap(last.status)}</span> <span className="small muted">{agoShort(last.at)}</span></> : <span className="faint">never</span>}</span></div>
                </div>
                <div className="row" style={{ gap: 6 }}>
                  <button className="btn sm" onClick={() => onOpen(r)}><Icon name="eye" size={13} />Preview</button>
                  <button className="btn sm" onClick={() => void run(r, true)} disabled={!r.recipients.length} title={r.recipients.length ? "" : "Add a recipient first"}><Icon name="send" size={13} />Send now</button>
                </div>
              </div>
            </section>
          );
        })}
        {!reports.length && <div className="card"><div className="ea-empty-sm">No saved reports. The live assessment is always available.</div></div>}
      </div>
      {edit && <ReportModal report={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
      <ConfirmDialog open={!!del} danger title="Delete report?" confirmLabel="Delete" body={`“${del?.name}” stops being generated. Its run history is removed too.`} onClose={() => setDel(null)}
        onConfirm={() => { if (!del) return; reportsSlice.set((l) => l.filter((x) => x.id !== del.id)); reportRunsSlice.set((l) => l.filter((x) => x.reportId !== del.id)); logEa("Deleted report", del.name); toast("Report deleted", "trash"); }} />
    </>
  );
}

function ReportModal({ report, onClose }: { report: ReportDef | null; onClose: () => void }) {
  const toast = useToast();
  const [d, setD] = useState<ReportDef>(report ?? { id: uid("rp"), name: "", kind: "executive", scope: "All seeds", schedule: "weekly", recipients: [], format: "PDF", createdBy: ME });
  const [rcpt, setRcpt] = useState(d.recipients.join(", "));
  const set = (c: Partial<ReportDef>) => setD((x) => ({ ...x, ...c }));
  const emails = rcpt.split(/[,;\s]+/).map((x) => x.trim()).filter(Boolean);
  const bad = emails.filter((e) => !/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(e));
  const save = () => {
    if (!d.name.trim()) return toast("Name the report", "alert");
    if (bad.length) return toast(`Not an e-mail address: ${bad[0]}`, "alert");
    const v = { ...d, name: d.name.trim(), recipients: emails };
    reportsSlice.set((l) => (report ? l.map((x) => (x.id === report.id ? v : x)) : [...l, v]));
    logEa(report ? "Edited report" : "Created report", v.name); toast("Report saved", "check"); onClose();
  };
  return (
    <Modal open onClose={onClose} title={report ? "Edit report" : "New report"} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={save}>Save</button></>}>
      <Field label="Name"><input className="input" value={d.name} maxLength={120} onChange={(e) => set({ name: e.target.value })} placeholder="e.g. Monthly board summary" autoFocus /></Field>
      <div className="grid g2">
        <Field label="Type"><ESelect value={d.kind} onChange={(v) => set({ kind: v as ReportDef["kind"] })} options={(Object.keys(KIND_LABEL) as ReportDef["kind"][]).map((k) => ({ value: k, label: KIND_LABEL[k] }))} /></Field>
        <Field label="Format"><ESelect value={d.format} onChange={(v) => set({ format: v as ReportDef["format"] })} options={["PDF", "HTML", "CSV"]} /></Field>
        <Field label="Schedule"><ESelect value={d.schedule} onChange={(v) => set({ schedule: v as ReportDef["schedule"] })} options={[{ value: "none", label: "On demand" }, { value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }, { value: "monthly", label: "Monthly" }]} /></Field>
        <Field label="Scope"><input className="input" value={d.scope} maxLength={120} onChange={(e) => set({ scope: e.target.value })} placeholder="All seeds" /></Field>
      </div>
      <Field label="Recipients" hint="E-mail addresses, separated by commas"><input className="input" value={rcpt} onChange={(e) => setRcpt(e.target.value)} placeholder="ciso-office@example.com" /></Field>
      {bad.length > 0 && <div className="small" style={{ color: "var(--crit)" }}>Not an e-mail address: {bad.join(", ")}</div>}
    </Modal>
  );
}

function History({ onOpen }: { onOpen: (r: ReportRun) => void }) {
  const runs = reportRunsSlice.use();
  const reports = reportsSlice.use();
  const name = (id: string) => reports.find((r) => r.id === id)?.name ?? "Deleted report";
  const cols: Column<ReportRun>[] = [
    { key: "at", header: "When", sort: (r) => r.at, render: (r) => <span className="small">{dateTime(r.at)}</span> },
    { key: "r", header: "Report", sort: (r) => name(r.reportId), render: (r) => <span className="small strong">{name(r.reportId)}</span> },
    { key: "s", header: "Result", sort: (r) => r.status, render: (r) => <span className={`ea-pill ${r.status === "failed" ? "bad" : r.status === "sent" ? "live" : "info"}`}>{cap(r.status)}</span> },
    { key: "d", header: "Detail", render: (r) => <span className="small muted ellipsis" title={r.detail}>{r.detail}</span> },
    { key: "p", header: "Pages", align: "right", sort: (r) => r.pages, render: (r) => <span className="mono small">{r.pages || "—"}</span> },
    { key: "by", header: "By", sort: (r) => r.by, render: (r) => <span className="small">{r.by === "scheduler" ? "Scheduler" : personName(r.by)}</span> },
  ];
  return <DataTable rows={runs} columns={cols} rowKey={(r) => r.id} onRowClick={onOpen} initialSort={{ key: "at", dir: "desc" }} empty={<div className="ea-empty-sm">No report has run yet.</div>} />;
}
