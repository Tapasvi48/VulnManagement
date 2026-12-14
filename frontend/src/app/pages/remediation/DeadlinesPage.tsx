import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { casesSlice, vulnsSlice, personName, fmtDate, logActivity, type Severity, type Vulnerability, currentUser } from "../../data/core";
import { slaSlice } from "../../data/governance";
import { slaDue, slaDays, daysLeft, notify, exceptionsSlice, exceptedVulnIds } from "../../data/remediation";
import { Avatar, Card, CvssPill, DataTable, Kpi, Modal, PageHeader, SearchInput, SeverityBadge, Tabs, copyText, toCsv, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { VulnDrawer } from "../../components/VulnDrawer";
import { CaseLink, Section, TicketLink } from "./shared";
import { isLive, liveDataSlice } from "../../live/sync";

type Group = "overdue" | "week" | "later";
type Row = Vulnerability & { due: string; left: number; owner: string; group: Group };
const SEVS: Severity[] = ["Critical", "High", "Medium", "Low"];
const COLORS: Record<Group, string> = { overdue: "var(--crit)", week: "var(--high)", later: "var(--low)" };

function Gauge({ value }: { value: number }) {
  const r = 54; const c = 2 * Math.PI * r;
  const color = value >= 90 ? "var(--low)" : value >= 70 ? "var(--med-strong)" : "var(--crit)";
  return (
    <div className="rm-gauge">
      <svg width="132" height="132" viewBox="0 0 132 132" aria-hidden="true">
        <circle cx="66" cy="66" r={r} fill="none" stroke="var(--surface-3)" strokeWidth="12" />
        <circle cx="66" cy="66" r={r} fill="none" stroke={color} strokeWidth="12" strokeLinecap="round" strokeDasharray={`${(value / 100) * c} ${c}`} transform="rotate(-90 66 66)" />
      </svg>
      <div className="lbl"><div><div className="mono strong" style={{ fontSize: 26 }}>{value}%</div><div className="faint xs">within SLA</div></div></div>
    </div>
  );
}

export function DeadlinesPage() {
  const toast = useToast();
  const vulns = vulnsSlice.use();
  const cases = casesSlice.use();
  const sla = slaSlice.use();
  const exceptions = exceptionsSlice.use();
  const excepted = useMemo(() => exceptedVulnIds(exceptions), [exceptions]);
  const [tab, setTab] = useState<Group>("overdue");
  const [q, setQ] = useState("");
  const [remind, setRemind] = useState<{ groups: Group[]; owner?: string } | null>(null);
  const [vulnId, setVulnId] = useState<string | null>(null);

  const caseById = useMemo(() => new Map(cases.map((c) => [c.id, c])), [cases]);
  const live = isLive();
  const dl = liveDataSlice.useSelect((d) => d.deadlines);
  // Live: the backend's due dates (SLA by priority, shortened on critical nodes) and its exception state.
  const rows: Row[] = useMemo(() => vulns.filter((v) => v.status !== "resolved" && (live ? !!dl?.[v.id]?.due && dl[v.id].state !== "exception" && dl[v.id].state !== "resolved" : !excepted.has(v.id))).map((v) => {
    const due = live ? dl![v.id].due! : slaDue(v, sla, v.caseId ? caseById.get(v.caseId)?.createdAt : undefined); const left = daysLeft(due);
    const owner = (v.caseId && caseById.get(v.caseId)?.owner) || v.assignee || "unassigned";
    return { ...v, due, left, owner, group: left < 0 ? "overdue" : left <= 7 ? "week" : "later" } as Row;
  }), [vulns, sla, caseById, excepted, live, dl]);
  const resolved = vulns.filter((v) => v.status === "resolved").length;
  const by = (g: Group) => rows.filter((r) => r.group === g);
  const compliance = rows.length ? Math.round(((rows.length - by("overdue").length) / rows.length) * 100) : 100;

  const owners = useMemo(() => {
    const m = new Map<string, Record<Group, number>>();
    rows.forEach((r) => { const o = m.get(r.owner) ?? { overdue: 0, week: 0, later: 0 }; o[r.group]++; m.set(r.owner, o); });
    return [...m.entries()].map(([owner, g]) => ({ owner, ...g, total: g.overdue + g.week + g.later })).sort((a, b) => b.overdue - a.overdue || b.total - a.total);
  }, [rows]);
  const maxTotal = Math.max(1, ...owners.map((o) => o.total));

  const shown = by(tab).filter((r) => !q.trim() || `${r.cve} ${r.title} ${personName(r.owner)}`.toLowerCase().includes(q.trim().toLowerCase()));
  const cols: Column<Row>[] = [
    { key: "cve", header: "Vulnerability", render: (r) => <div className="col" style={{ gap: 0, maxWidth: 340 }}><span className="mono small strong">{r.cve}</span><span className="faint xs ellipsis">{r.title}</span></div>, sort: (r) => r.cve },
    { key: "sev", header: "Severity", render: (r) => <SeverityBadge severity={r.severity} />, sort: (r) => r.cvss },
    { key: "cvss", header: "CVSS", render: (r) => <CvssPill score={r.cvss} />, sort: (r) => r.cvss },
    { key: "owner", header: "Owner", render: (r) => (r.owner === "unassigned" ? <span className="faint small">Unassigned</span> : <span className="row" style={{ gap: 6 }}><Avatar name={personName(r.owner)} size="sm" /><span className="small">{personName(r.owner)}</span></span>), sort: (r) => personName(r.owner) },
    { key: "case", header: "Case", render: (r) => <CaseLink id={r.caseId} />, sort: (r) => r.caseId ?? "" },
    { key: "ticket", header: "Ticket", render: (r) => <TicketLink id={r.ticketIds[r.ticketIds.length - 1]} /> },
    { key: "first", header: "First seen", render: (r) => <span className="small muted">{fmtDate(r.firstSeen)}</span>, sort: (r) => r.firstSeen },
    { key: "sla", header: "SLA", render: (r) => <span className="small">{slaDays(sla, r.severity)} days</span>, sort: (r) => slaDays(sla, r.severity) },
    { key: "due", header: "Due", render: (r) => <span className="col" style={{ gap: 0 }}><span className="small">{fmtDate(r.due)}</span><span className={`xs ${r.left < 0 ? "rm-overdue" : r.left <= 7 ? "rm-soon" : "faint"}`}>{r.left < 0 ? `${-r.left}d overdue` : r.left === 0 ? "today" : `in ${r.left}d`}</span></span>, sort: (r) => r.left },
  ];

  const recipients = (groups: Group[], owner?: string) => owners.filter((o) => (!owner || o.owner === owner) && o.owner !== "unassigned" && groups.some((g) => o[g] > 0));
  const sendReminders = () => {
    if (!remind) return;
    const list = recipients(remind.groups, remind.owner);
    const vulnCount = list.reduce((s, o) => s + remind.groups.reduce((x, g) => x + o[g], 0), 0);
    const what = remind.groups.map((g) => (g === "overdue" ? "overdue" : g === "week" ? "due this week" : "later")).join(" and ");
    logActivity(`sent SLA reminders to ${list.length} owner${list.length === 1 ? "" : "s"} for ${vulnCount} ${what} vulnerabilities`, currentUser(), "/remediation/deadlines");
    notify("SLA reminders sent", `${list.length} owner${list.length === 1 ? "" : "s"} reminded about ${vulnCount} ${what} vulnerabilities.`, "/remediation/deadlines", "info");
    toast(`Reminders sent to ${list.length} owner${list.length === 1 ? "" : "s"} (${vulnCount} vulnerabilities)`, "send");
    setRemind(null);
  };
  const remindList = remind ? recipients(remind.groups, remind.owner) : [];

  return (
    <div className="page rm-page">
      <PageHeader title="SLA deadlines" crumbs={[{ label: "Remediation", to: "/remediation" }]} actions={<>
        <button className="btn sm" onClick={() => copyText(toCsv(shown.map((r) => ({ cve: r.cve, title: r.title, severity: r.severity, owner: r.owner, case: r.caseId ?? "", firstSeen: r.firstSeen.slice(0, 10), due: r.due.slice(0, 10), daysLeft: r.left })))).then((ok) => toast(ok ? `Copied ${shown.length} rows as CSV` : "Clipboard is blocked in this frame"))}><Icon name="copy" size={14} /> Copy as CSV</button>
        <Link className="btn sm" to="/configure/sla"><Icon name="settings" size={14} /> SLA policy</Link>
        <button className="btn sm primary" onClick={() => setRemind({ groups: ["overdue", "week"] })}><Icon name="send" size={14} /> Send reminders</button>
      </>} />

      <div className="grid" style={{ gridTemplateColumns: "minmax(0, 1.1fr) minmax(0, 2fr)" }}>
        <Card pad>
          <div className="row" style={{ gap: 20, alignItems: "center" }}>
            <Gauge value={compliance} />
            <div className="col" style={{ gap: 6 }}>
              <div className="strong" style={{ fontSize: 15 }}>SLA compliance</div>
              <div className="muted small">{rows.length - by("overdue").length} of {rows.length} open vulnerabilities are inside their remediation window. {resolved} already resolved{excepted.size ? <>, {excepted.size} covered by an <Link className="link" to="/remediation/exceptions">approved exception</Link></> : null}.</div>
              <div className="faint xs">The clock starts when a vulnerability's case is opened, or at first detection when it has no case.</div>
              <div className="faint xs">Reminders go out {sla.reminderDays} days before the due date; escalation after {sla.escalateAfterDays} days overdue.</div>
            </div>
          </div>
        </Card>
        <div className="grid g3">
          <Kpi value={by("overdue").length} label="Overdue" icon="alert" tone="crit" onClick={() => setTab("overdue")} meta={`${owners.filter((o) => o.overdue > 0).length} owners affected`} />
          <Kpi value={by("week").length} label="Due this week" icon="calendar" tone="high" onClick={() => setTab("week")} meta="Next 7 days" />
          <Kpi value={by("later").length} label="Later" icon="clock" tone="low" onClick={() => setTab("later")} meta="More than 7 days left" />
        </div>
      </div>

      <div className="grid" style={{ gridTemplateColumns: "minmax(0, 2fr) minmax(0, 1fr)" }}>
        <Section title="By owner" actions={<div className="rm-legend"><span><i style={{ background: COLORS.overdue }} />Overdue</span><span><i style={{ background: COLORS.week }} />This week</span><span><i style={{ background: COLORS.later }} />Later</span></div>}>
          {owners.slice(0, 10).map((o) => (
            <div key={o.owner} className="rm-ownerbar">
              <span className="row" style={{ gap: 8, minWidth: 0 }}>{o.owner === "unassigned" ? <span className="avatar sm" style={{ background: "var(--surface-3)", color: "var(--ink-4)" }}>?</span> : <Avatar name={personName(o.owner)} size="sm" />}<span className="ellipsis">{o.owner === "unassigned" ? "Unassigned" : personName(o.owner)}</span></span>
              <div className="rm-stack" style={{ width: `${Math.max(8, (o.total / maxTotal) * 100)}%` }} title={`${o.overdue} overdue · ${o.week} this week · ${o.later} later`}>
                {(["overdue", "week", "later"] as Group[]).map((g) => o[g] > 0 && <span key={g} style={{ width: `${(o[g] / o.total) * 100}%`, background: COLORS[g] }} />)}
              </div>
              <span className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                <span className="mono small">{o.overdue}<span className="faint">/{o.total}</span></span>
                {o.owner !== "unassigned" && (o.overdue > 0 || o.week > 0) && <button className="icon-btn sm" title={`Remind ${personName(o.owner)}`} onClick={() => setRemind({ groups: ["overdue", "week"], owner: o.owner })}><Icon name="send" size={13} /></button>}
              </span>
            </div>
          ))}
          {owners.length === 0 && <div className="muted small">Nothing open. Every vulnerability is resolved.</div>}
        </Section>
        <Section title="Policy by severity" actions={<Link className="btn sm ghost" to="/configure/sla">Edit</Link>}>
          <table className="tbl">
            <thead><tr><th>Severity</th><th style={{ textAlign: "right" }}>SLA</th><th style={{ textAlign: "right" }}>Open</th><th style={{ textAlign: "right" }}>Overdue</th><th style={{ textAlign: "right" }}>In SLA</th></tr></thead>
            <tbody>
              {SEVS.map((s) => {
                const open = rows.filter((r) => r.severity === s); const od = open.filter((r) => r.group === "overdue").length;
                return (
                  <tr key={s}>
                    <td><SeverityBadge severity={s} /></td>
                    <td className="num" style={{ textAlign: "right" }}>{slaDays(sla, s)}d</td>
                    <td className="num" style={{ textAlign: "right" }}>{open.length}</td>
                    <td className="num" style={{ textAlign: "right", color: od ? "var(--crit)" : undefined }}>{od}</td>
                    <td className="mono small" style={{ textAlign: "right" }}>{open.length ? Math.round(((open.length - od) / open.length) * 100) : 100}%</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Section>
      </div>

      <Tabs value={tab} onChange={setTab} tabs={[
        { value: "overdue", label: "Overdue", count: by("overdue").length },
        { value: "week", label: "Due this week", count: by("week").length },
        { value: "later", label: "Later", count: by("later").length },
      ]} />
      <DataTable rows={shown} columns={cols} rowKey={(r) => r.id} onRowClick={(r) => setVulnId(r.id)} initialSort={{ key: "due", dir: "asc" }}
        toolbar={<><SearchInput value={q} onChange={setQ} placeholder="Search CVE, title or owner" /><span className="spacer" /><button className="btn sm" onClick={() => setRemind({ groups: [tab] })} disabled={!shown.length}><Icon name="send" size={14} /> Remind owners in this list</button></>}
        empty={<div className="empty"><div className="ico"><Icon name="checkCircle" size={22} /></div><div className="strong" style={{ color: "var(--ink)" }}>Nothing in this group</div><div>{tab === "overdue" ? "No vulnerability is past its SLA." : "No vulnerabilities fall in this window."}</div></div>} />

      <Modal open={!!remind} onClose={() => setRemind(null)} title="Send SLA reminders" size="small"
        footer={<><div className="spacer" /><button className="btn" onClick={() => setRemind(null)}>Cancel</button><button className="btn primary" disabled={!remindList.length} onClick={sendReminders}><Icon name="send" size={14} /> Send {remindList.length} reminder{remindList.length === 1 ? "" : "s"}</button></>}>
        {remind && (
          <>
            {!remind.owner && (
              <div className="col" style={{ gap: 6 }}>
                {(["overdue", "week", "later"] as Group[]).map((g) => (
                  <label key={g} className="row small" style={{ cursor: "pointer" }}>
                    <input type="checkbox" className="checkbox" checked={remind.groups.includes(g)} onChange={() => setRemind({ ...remind, groups: remind.groups.includes(g) ? remind.groups.filter((x) => x !== g) : [...remind.groups, g] })} />
                    {g === "overdue" ? "Overdue" : g === "week" ? "Due this week" : "Later"} <span className="faint">({by(g).length})</span>
                  </label>
                ))}
              </div>
            )}
            <div className="muted small">Each owner gets one email listing their vulnerabilities, due dates and linked tickets.</div>
            <div className="card flat" style={{ maxHeight: 220, overflow: "auto" }}>
              {remindList.map((o) => (
                <div key={o.owner} className="row small" style={{ padding: "8px 12px", borderBottom: "1px solid var(--line)" }}>
                  <Avatar name={personName(o.owner)} size="sm" /><span className="grow">{personName(o.owner)}</span>
                  <span className="faint">{remind.groups.reduce((s, g) => s + o[g], 0)} vulns</span>
                </div>
              ))}
              {remindList.length === 0 && <div className="muted small" style={{ padding: 12 }}>No assigned owners in the selected groups.</div>}
            </div>
          </>
        )}
      </Modal>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
    </div>
  );
}
