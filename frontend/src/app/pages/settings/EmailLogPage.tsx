/** Sent mail log (/configure/email-log): every email sent from templates, tests and “Send email”. */
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ago, fmtDate } from "../../data/core";
import { isLiveMode } from "../../data/store";
import { kindLabel } from "../../data/governance";
import { MAIL_STATUS_LABEL, recordPath, sentMailSlice, type MailStatus, type SentMail } from "../../data/notifications";
import { Icon } from "../../ui/icons";
import { Badge, DataTable, Drawer, FilterChip, Kpi, SearchInput, copyText, toCsv, useToast, type Column } from "../../ui/kit";
import { SendEmailModal } from "../../components/SendEmailModal";
import { SettingsFrame } from "./common";

const TONE: Record<MailStatus, string> = { sent_demo: "info", sent: "low", failed: "crit" };

export function EmailLogPage() {
  const mails = sentMailSlice.use();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<string[]>([]);
  const [tpl, setTpl] = useState<string[]>([]);
  const [kind, setKind] = useState<string[]>([]);
  const [open, setOpen] = useState<SentMail | null>(null);
  const [compose, setCompose] = useState(false);

  const shown = useMemo(() => mails.filter((m) =>
    (!status.length || status.includes(m.status) || (status.includes("test") && m.test))
    && (!tpl.length || tpl.includes(m.templateName))
    && (!kind.length || (m.record && kind.includes(m.record.kind)))
    && (!q || `${m.subject} ${m.to.join(" ")} ${m.cc.join(" ")} ${m.record?.label ?? ""} ${m.templateName}`.toLowerCase().includes(q.toLowerCase()))), [mails, status, tpl, kind, q]);
  const week = mails.filter((m) => Date.now() - Date.parse(m.at) < 7 * 864e5);
  const failed = mails.filter((m) => m.status === "failed").length;

  const cols: Column<SentMail>[] = [
    { key: "at", header: "Time", width: 120, sort: (m) => m.at, render: (m) => <span className="small" title={fmtDate(m.at)}>{ago(m.at)}</span> },
    { key: "tpl", header: "Template", width: 180, sort: (m) => m.templateName, render: (m) => <span className="ellipsis small" style={{ display: "block", maxWidth: 180 }}>{m.templateName}{m.test && <span className="faint"> · test</span>}</span> },
    { key: "to", header: "To", width: 220, render: (m) => <span className="ellipsis small" style={{ display: "block", maxWidth: 220 }} title={[...m.to, ...m.cc].join(", ")}>{m.to[0]}{m.to.length + m.cc.length > 1 && <span className="faint"> +{m.to.length + m.cc.length - 1}</span>}</span> },
    { key: "subject", header: "Subject", sort: (m) => m.subject, render: (m) => <span className="ellipsis strong small" style={{ display: "block", maxWidth: 420 }} title={m.subject}>{m.subject}</span> },
    { key: "record", header: "Record", width: 170, render: (m) => m.record ? <span className="ellipsis small" style={{ display: "block", maxWidth: 170 }} title={m.record.label}><span className="faint">{kindLabel(m.record.kind)} · </span>{m.record.label.split(" · ")[0]}</span> : <span className="faint small">—</span> },
    { key: "status", header: "Status", width: 120, sort: (m) => m.status, render: (m) => <Badge tone={TONE[m.status]}>{MAIL_STATUS_LABEL[m.status]}</Badge> },
  ];
  const csv = () => {
    copyText(toCsv(shown.map((m) => ({ time: m.at, template: m.templateName, to: m.to.join("; "), cc: m.cc.join("; "), subject: m.subject, record: m.record?.label ?? "", status: MAIL_STATUS_LABEL[m.status], test: m.test ? "yes" : "", detail: m.detail ?? "" }))));
    toast(`Copied ${shown.length} rows as CSV`, "copy");
  };

  return (
    <SettingsFrame id="email-log" wide title="Sent mail log"
      sub={isLiveMode() ? "Every email composed from a template, a test or “Send email” on a record in this browser. Messages are recorded here; this console does not contact a mail server." : "Every email sent from a template, a test or “Send email” on a record. In demo mode messages are recorded here and no mail server is contacted."}
      actions={<>
        <button className="btn" onClick={csv}><Icon name="copy" size={15} /> Copy as CSV</button>
        <Link className="btn" to="/configure/email-templates"><Icon name="file" size={15} /> Templates</Link>
        <button className="btn primary" onClick={() => setCompose(true)}><Icon name="send" size={15} /> Compose</button>
      </>}>
      <div className="grid g4">
        <Kpi value={mails.length} label="Emails logged" icon="mail" />
        <Kpi value={week.length} label="Last 7 days" icon="calendar" />
        <Kpi value={mails.filter((m) => m.test).length} label="Tests" icon="send" />
        <Kpi value={failed} label="Failed" icon="alert" tone={failed ? "crit" : "neutral"} onClick={failed ? () => setStatus(["failed"]) : undefined} />
      </div>
      <DataTable rows={shown} columns={cols} rowKey={(m) => m.id} onRowClick={setOpen} initialSort={{ key: "at", dir: "desc" }} pageSize={20}
        toolbar={<div className="row wrap" style={{ gap: 8 }}>
          <SearchInput value={q} onChange={setQ} placeholder="Search subject, recipient, record" style={{ width: 280 }} />
          <FilterChip label="Status" selected={status} onChange={setStatus} options={[...(Object.keys(MAIL_STATUS_LABEL) as MailStatus[]).map((s) => ({ value: s, label: MAIL_STATUS_LABEL[s], count: mails.filter((m) => m.status === s).length })), { value: "test", label: "Tests only", count: mails.filter((m) => m.test).length }]} />
          <FilterChip label="Template" selected={tpl} onChange={setTpl} searchable options={[...new Set(mails.map((m) => m.templateName))].map((n) => ({ value: n, label: n, count: mails.filter((m) => m.templateName === n).length }))} />
          <FilterChip label="Record type" selected={kind} onChange={setKind} options={[...new Set(mails.flatMap((m) => (m.record ? [m.record.kind] : [])))].map((k) => ({ value: k, label: kindLabel(k) }))} />
          {(status.length > 0 || tpl.length > 0 || kind.length > 0 || q) && <button className="btn sm ghost" onClick={() => { setStatus([]); setTpl([]); setKind([]); setQ(""); }}>Clear</button>}
        </div>}
        empty={<div className="muted small" style={{ padding: 24, textAlign: "center" }}>No emails match these filters.</div>} />

      <Drawer open={!!open} onClose={() => setOpen(null)} wide title={open?.subject ?? ""} sub={open ? `${open.templateName} · ${fmtDate(open.at)}` : undefined}
        actions={open?.record ? <Link className="btn" to={recordPath(open.record.kind, open.record.id)} onClick={() => setOpen(null)}><Icon name="arrowUpRight" size={15} /> Open {kindLabel(open.record.kind).toLowerCase()}</Link> : undefined}>
        {open && (
          <div className="col" style={{ gap: 14 }}>
            <div className="row wrap" style={{ gap: 8 }}><Badge tone={TONE[open.status]}>{MAIL_STATUS_LABEL[open.status]}</Badge>{open.test && <Badge>Test</Badge>}<span className="muted small">Sent by {open.by}</span></div>
            {open.detail && <div className={open.status === "failed" ? "st-bad small" : "muted small"}><Icon name={open.status === "failed" ? "alert" : "info"} size={14} /> {open.detail}</div>}
            <div className="st-mail">
              <div className="mh">
                <span>To</span><span style={{ overflowWrap: "anywhere" }}>{open.to.join(", ")}</span>
                {open.cc.length > 0 && <><span>CC</span><span style={{ overflowWrap: "anywhere" }}>{open.cc.join(", ")}</span></>}
                <span>Subject</span><span className="strong" style={{ overflowWrap: "anywhere" }}>{open.subject}</span>
                {open.attachments.length > 0 && <><span>Files</span><span>{open.attachments.join(", ")}</span></>}
              </div>
              <div className="mb" style={{ overflowWrap: "anywhere" }}>{open.body}</div>
            </div>
          </div>
        )}
      </Drawer>
      <SendEmailModal open={compose} onClose={() => setCompose(false)} />
    </SettingsFrame>
  );
}
