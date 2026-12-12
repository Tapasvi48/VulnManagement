/** Small building blocks shared by the remediation pages. */
import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Badge, Modal, cx } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { CASE_STATUS_LABEL, ago, fmtDate, personName, type CaseStatus, type Ticket, type TicketEvent, type TicketStatus } from "../../data/core";
import { JIRA_RESOLUTIONS, mappingFor } from "../../data/settings";
import { daysLeft } from "../../data/remediation";
import { STATUS_LABEL, RESOLUTION_LABEL } from "../../data/core";

export const CASE_TONE: Record<CaseStatus, string> = { open: "info", awaiting_verification: "violet", resolved: "low" };
export function CaseStatusBadge({ status }: { status: CaseStatus }) {
  return <Badge tone={CASE_TONE[status]}>{CASE_STATUS_LABEL[status]}</Badge>;
}

export const TICKET_TONE: Record<TicketStatus, string> = { "To Do": "neutral", "In Progress": "info", "Waiting on vendor": "high", "In Review": "violet", Done: "low" };
export const TICKET_DOT: Record<TicketStatus, string> = { "To Do": "var(--ink-4)", "In Progress": "var(--info)", "Waiting on vendor": "var(--high)", "In Review": "var(--violet)", Done: "var(--low)" };
export function TicketStatusBadge({ status }: { status: TicketStatus }) {
  return <Badge tone={TICKET_TONE[status]}>{status}</Badge>;
}

const PRIO_COLOR: Record<string, string> = { Highest: "var(--crit)", Critical: "var(--crit)", High: "var(--high)", Medium: "#d4a106", Low: "var(--low)" };
export function Priority({ value }: { value: string }) {
  return <span className="rm-prio"><i style={{ background: PRIO_COLOR[value] ?? "var(--ink-4)" }} />{value}</span>;
}
export const PRIO_RANK: Record<string, number> = { Highest: 5, Critical: 4, High: 3, Medium: 2, Low: 1 };

export function Due({ iso, done }: { iso?: string; done?: boolean }) {
  if (!iso) return <span className="faint">—</span>;
  const d = daysLeft(iso);
  if (done) return <span className="muted">{fmtDate(iso)}</span>;
  return (
    <span className="col" style={{ gap: 0 }}>
      <span className={cx(d < 0 && "rm-overdue", d >= 0 && d <= 7 && "rm-soon")}>{fmtDate(iso)}</span>
      <span className={cx("xs", d < 0 ? "rm-overdue" : "faint")}>{d < 0 ? `${-d} day${d === -1 ? "" : "s"} overdue` : d === 0 ? "due today" : `in ${d} day${d === 1 ? "" : "s"}`}</span>
    </span>
  );
}

export function Timeline({ events, empty = "No activity yet." }: { events: (TicketEvent & { icon?: string })[]; empty?: string }) {
  if (!events.length) return <div className="muted small">{empty}</div>;
  return (
    <div className="rm-timeline">
      {events.map((e) => (
        <div key={e.id} className="rm-tl">
          <span className="ic"><Icon name={e.icon ?? (e.text.startsWith("moved") ? "arrowRight" : e.text.startsWith("created") ? "plus" : e.text.includes("assign") ? "user" : e.text.includes("comment") ? "message" : "activity")} size={13} /></span>
          <div className="body">
            <div><b>{e.actor === "system" ? "System" : e.actor.includes("@") ? personName(e.actor) : e.actor}</b> {e.text}</div>
            <div className="faint xs" title={new Date(e.at).toLocaleString()}>{ago(e.at)}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

export function TicketLink({ id }: { id?: string }) {
  if (!id) return <span className="faint">—</span>;
  return <Link className="rm-idlink" to={`/remediation/tickets/${id}`} onClick={(e) => e.stopPropagation()}>{id}</Link>;
}
export function CaseLink({ id }: { id?: string }) {
  if (!id) return <span className="faint">—</span>;
  return <Link className="rm-idlink" to={`/remediation/cases/${id}`} onClick={(e) => e.stopPropagation()}>{id}</Link>;
}

/** Asks for the Jira resolution when a ticket moves to Done and previews the mapped effect. */
export function ResolveDialog({ ticket, open, onClose, onConfirm }: { ticket: Ticket | null; open: boolean; onClose: () => void; onConfirm: (resolution: string) => void }) {
  const [res, setRes] = useState("Fixed");
  useEffect(() => { if (open) setRes("Fixed"); }, [open]);
  if (!ticket) return null;
  const mapping = mappingFor(ticket.workflowId).resolutions;
  const m = mapping.find((x) => x.jira === res);
  return (
    <Modal open={open} onClose={onClose} title={`Resolve ${ticket.id}`} size="small"
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={() => onConfirm(res)}>Move to Done</button></>}>
      <div className="muted">{ticket.title}</div>
      <div className="field">
        <label>Jira resolution</label>
        <select className="select" value={res} onChange={(e) => setRes(e.target.value)}>
          {JIRA_RESOLUTIONS.map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
      </div>
      <div className="card flat pad" style={{ background: "var(--surface-2)" }}>
        <div className="section-label" style={{ marginBottom: 6 }}>Effect from the status mapping</div>
        {m ? (
          <div className="small">
            {ticket.vulnIds.length} linked vulnerabilit{ticket.vulnIds.length === 1 ? "y" : "ies"} → <b>{STATUS_LABEL[m.status]}</b>
            {m.resolution && <> as <b>{RESOLUTION_LABEL[m.resolution]}</b></>}.{" "}
            {ticket.caseId && <>Case {ticket.caseId} → <b>{m.status === "resolved" ? "Resolved" : "Awaiting verification"}</b>.</>}
          </div>
        ) : (
          <div className="small muted">“{res}” is not mapped for this workflow, so vulnerability statuses stay as they are. <Link to="/configure/jira" className="link" onClick={onClose}>Edit mapping</Link></div>
        )}
      </div>
    </Modal>
  );
}

export function Section({ title, actions, children }: { title: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="card">
      <div className="card-head"><div className="grow rm-section-title">{title}</div>{actions}</div>
      <div className="card-body">{children}</div>
    </section>
  );
}
