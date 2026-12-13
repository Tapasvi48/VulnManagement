/** Small building blocks shared by the remediation pages. */
import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Badge, Modal, Popover, cx } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { CASE_STATUS_LABEL, ago, fmtDate, personName, riskPct, type CaseStatus, type Ticket, type TicketEvent, type TicketStatus } from "../../data/core";
import { JIRA_RESOLUTIONS, mappingFor } from "../../data/settings";
import { daysLeft } from "../../data/remediation";
import { usersSlice } from "../../data/core";
import { contactsSlice } from "../../data/governance";
import { BrandIcon } from "../../ui/brands";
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

const PRIO_COLOR: Record<string, string> = { Highest: "var(--crit)", Critical: "var(--crit)", High: "var(--high)", Medium: "var(--med-strong)", Low: "var(--low)" };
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
        <select className="select rm-sel" value={res} onChange={(e) => setRes(e.target.value)}>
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

/**
 * Row / card "more" menu built on the kit Popover: it renders in a portal, joins the shared
 * overlay layer stack (so it always sits above the drawer or modal it was opened from), flips
 * near the viewport edges and closes on outside click and Escape. Clicks inside never bubble to
 * a clickable card or row underneath.
 */
export function FloatingMenu({ trigger, children, width = 220, label = "More actions" }: { trigger?: ReactNode; children: (close: () => void) => ReactNode; width?: number; label?: string }) {
  return (
    <span className="rm-menu-anchor" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
      <Popover align="right" width={width} trigger={({ open, toggle }) => (
        <button type="button" className={cx("icon-btn sm", open && "on")} aria-label={label} aria-haspopup="menu" aria-expanded={open}
          onClick={(e) => { e.stopPropagation(); toggle(); }}>
          {trigger ?? <Icon name="moreH" size={15} />}
        </button>
      )}>
        {(close) => <div role="menu" onClick={(e) => e.stopPropagation()}>{children(close)}</div>}
      </Popover>
    </span>
  );
}

/** Risk shown out of 100 with a small bar (risk is 0–1 internally). */
export function RiskScore({ value, width = 56, showMax }: { value: number; width?: number; showMax?: boolean }) {
  const p = riskPct(value);
  const c = p >= 80 ? "var(--crit)" : p >= 60 ? "var(--high)" : p >= 40 ? "var(--med)" : "var(--low)";
  return (
    <span className="row" style={{ gap: 8 }} title={`Risk ${p} out of 100`}>
      <span className="progress" style={{ width, flex: "none" }}><div style={{ width: `${p}%`, background: c }} /></span>
      <span className="mono small num strong" style={{ minWidth: 22 }}>{p}{showMax && <span className="faint" style={{ fontWeight: 400 }}>/100</span>}</span>
    </span>
  );
}
/** Points out of 100 with a bar (for case risk reduction). */
export function ScoreBar({ value, width = 56, title }: { value: number; width?: number; title?: string }) {
  const c = value >= 80 ? "var(--crit)" : value >= 60 ? "var(--high)" : value >= 40 ? "var(--med)" : "var(--low)";
  return (
    <span className="row" style={{ gap: 8, justifyContent: "flex-end" }} title={title ?? `${value} out of 100`}>
      <span className="progress" style={{ width, flex: "none" }}><div style={{ width: `${value}%`, background: c }} /></span>
      <span className="mono small num strong" style={{ minWidth: 22, textAlign: "right" }}>{value}</span>
    </span>
  );
}
/** Compact progress bar with a percentage, for lists and board cards. */
export function FixProgress({ fix, width }: { fix: { fixed: number; total: number; pct: number }; width?: number | string }) {
  return <ProgressMini value={fix.pct} width={width} label={`${fix.fixed}/${fix.total}`} title={`${fix.fixed} of ${fix.total} vulnerabilities fixed`} />;
}
/** Compact progress bar with a percentage, for lists and board cards. */
export function ProgressMini({ value, width, label, title }: { value: number; width?: number | string; label?: string; title?: string }) {
  const v = Math.max(0, Math.min(100, Math.round(value)));
  return (
    <span className="rm-pmini" style={{ width }} title={title ?? `${v}% complete`}>
      <span className="progress grow"><div style={{ width: `${v}%`, background: v >= 100 ? "var(--low)" : undefined }} /></span>
      <span className="mono xs strong">{label ?? `${v}%`}</span>
    </span>
  );
}

/** "Ericsson (OEM)" → "Ericsson": the company name used for its brand mark. */
export function orgBrand(org: string | undefined): string { return (org ?? "").replace(/\s*\((OEM|MSP)\)\s*$/i, "").trim(); }
/** Partner organization name with its company icon. */
export function OrgName({ org, size = 16, className }: { org: string; size?: number; className?: string }) {
  return <span className={cx("row", className)} style={{ gap: 6, flexWrap: "nowrap", minWidth: 0 }} title={org}><BrandIcon name={orgBrand(org)} size={size} /><span className="ellipsis">{org}</span></span>;
}
/** Tracker system (Jira / ServiceNow / Internal) with its icon. */
export function SystemName({ system, size = 14 }: { system?: string; size?: number }) {
  if (!system) return null;
  return <span className="row" style={{ gap: 5, flexWrap: "nowrap", display: "inline-flex" }}>{system === "Internal" ? <Icon name="ticket" size={size} /> : <BrandIcon name={system} size={size} />}<span>{system}</span></span>;
}
/** Email addresses of a partner organization: its portal users and its contacts. */
export function partnerEmails(org: string | undefined): string[] {
  if (!org) return [];
  const base = orgBrand(org).toLowerCase();
  const out = [
    ...usersSlice.get().filter((u) => u.active && (u.organization === org || orgBrand(u.organization).toLowerCase() === base)).map((u) => u.email),
    ...contactsSlice.get().filter((c) => c.organization.toLowerCase() === base).map((c) => c.email),
  ];
  return [...new Set(out)];
}
