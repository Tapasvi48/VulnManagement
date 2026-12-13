import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ticketsSlice, workflowsSlice, personName, ago, type Ticket, type TicketStatus } from "../../data/core";
import { moveTicket, externalKey, latestVendor, partnerProgressSlice, vendorUpdatesSlice, PARTNER_ORGS, TICKET_STATUSES, VENDOR_STATUSES, VENDOR_STATUS_LABEL, daysLeft } from "../../data/remediation";
import {
  Avatar, DataTable, FilterChip, Kpi, PageHeader, SearchInput, Seg, Tag, copyText, cx, toCsv, useLocalState, useToast, type Column,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { BrandIcon } from "../../ui/brands";
import { CaseLink, Due, FloatingMenu, orgBrand, Priority, PRIO_RANK, ProgressMini, ResolveDialog, TICKET_DOT, TicketStatusBadge } from "./shared";
import { VendorBadge } from "./vendor";

function StatusMenu({ t, onMove }: { t: Ticket; onMove: (t: Ticket, s: TicketStatus) => void }) {
  return (
    <FloatingMenu width={210} label={`Change status of ${t.id}`}>
      {(close) => (
        <>
          <div className="subnav-group" style={{ padding: "4px 10px 6px" }}>Move {t.id} to</div>
          {TICKET_STATUSES.map((s) => (
            <button key={s} className="menu-item" disabled={s === t.status} onClick={(e) => { e.stopPropagation(); close(); onMove(t, s); }}>
              <span className="status-dot" style={{ background: TICKET_DOT[s] }} /> <span className="grow">{s}</span>{s === t.status && <Icon name="check" size={14} />}
            </button>
          ))}
        </>
      )}
    </FloatingMenu>
  );
}

export function TicketsPage() {
  const nav = useNavigate();
  const toast = useToast();
  const [params] = useSearchParams();
  const tickets = ticketsSlice.use();
  const workflows = workflowsSlice.use();
  const progress = partnerProgressSlice.use();
  const updates = vendorUpdatesSlice.use();
  const [vstat, setVstat] = useState<string[]>([]);
  const [view, setView] = useLocalState<"board" | "list">("rm.tickets.view", "board");
  const [q, setQ] = useState("");
  const [wf, setWf] = useState<string[]>([]);
  const [assignee, setAssignee] = useState<string[]>([]);
  const [prio, setPrio] = useState<string[]>([]);
  const [org, setOrg] = useState<string[]>(params.get("org") ? [params.get("org")!] : []);
  const [hideDone, setHideDone] = useState(false);
  const [dragId, setDragId] = useState<string | null>(null);
  const [over, setOver] = useState<TicketStatus | null>(null);
  const [resolving, setResolving] = useState<Ticket | null>(null);
  const [creating, setCreating] = useState(false);

  const overallMap = useMemo(() => {
    const m = new Map<string, string>();
    tickets.forEach((t) => { const u = latestVendor(updates, t.id).get(""); if (u) m.set(t.id, u.status); });
    return m;
  }, [tickets, updates]);
  const overallOf = (t: Ticket) => overallMap.get(t.id) as (typeof VENDOR_STATUSES)[number] | undefined;
  const pctOf = (t: Ticket) => (t.status === "Done" ? 100 : progress[t.id]?.progress);
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return tickets.filter((t) => (!vstat.length || vstat.includes(overallMap.get(t.id) ?? "none")) &&
      (!wf.length || wf.includes(t.workflowId)) && (!assignee.length || assignee.includes(t.assignee ?? "none")) && (!prio.length || prio.includes(t.priority)) &&
      (!org.length || org.includes(t.organization ?? "none")) && (!hideDone || t.status !== "Done") &&
      (!s || t.id.toLowerCase().includes(s) || t.title.toLowerCase().includes(s) || (t.caseId ?? "").toLowerCase().includes(s)));
  }, [tickets, q, wf, assignee, prio, org, hideDone, vstat, overallMap]);

  const move = (t: Ticket, s: TicketStatus) => {
    if (s === t.status) return;
    if (s === "Done") { setResolving(t); return; }
    const msg = moveTicket(t.id, s);
    if (msg) toast(msg, "arrowRight");
  };
  const wfName = (id: string) => workflows.find((w) => w.id === id)?.name ?? id;
  const wfSystem = (id: string) => workflows.find((w) => w.id === id)?.system;
  const open = tickets.filter((t) => t.status !== "Done");
  const count = (pred: (t: Ticket) => boolean) => tickets.filter(pred).length;
  const assignees = [...new Set(tickets.map((t) => t.assignee ?? "none"))];

  const cols: Column<Ticket>[] = [
    { key: "id", header: "Key", width: 90, render: (t) => <span className="mono small strong">{t.id}</span>, sort: (t) => Number(t.id.replace(/\D/g, "")) },
    { key: "title", header: "Summary", render: (t) => <div className="col" style={{ gap: 0, maxWidth: 380 }}><span className="ellipsis strong" title={t.title}>{t.title}</span><span className="faint xs row" style={{ gap: 5, flexWrap: "nowrap" }}>{wfSystem(t.workflowId) && wfSystem(t.workflowId) !== "Internal" && <BrandIcon name={wfSystem(t.workflowId)!} size={12} />}<span className="ellipsis">{wfName(t.workflowId)} · {externalKey(t)}</span></span></div>, sort: (t) => t.title },
    { key: "status", header: "Status", render: (t) => <span className="row" style={{ gap: 4 }}><TicketStatusBadge status={t.status} />{t.resolution && <span className="faint xs">{t.resolution}</span>}</span>, sort: (t) => TICKET_STATUSES.indexOf(t.status) },
    { key: "priority", header: "Priority", render: (t) => <Priority value={t.priority} />, sort: (t) => PRIO_RANK[t.priority] },
    { key: "assignee", header: "Assignee", render: (t) => (t.assignee ? <span className="row" style={{ gap: 6 }}><Avatar name={personName(t.assignee)} size="sm" /><span className="small">{personName(t.assignee)}</span></span> : <span className="faint small">Unassigned</span>), sort: (t) => personName(t.assignee) },
    { key: "org", header: "Partner", render: (t) => (t.organization ? <Tag tone={t.organization.includes("MSP") ? "high" : "violet"}><span className="row" style={{ gap: 5, flexWrap: "nowrap" }}><BrandIcon name={orgBrand(t.organization)} size={13} />{t.organization}</span></Tag> : <span className="faint">—</span>), sort: (t) => t.organization ?? "" },
    { key: "progress", header: "Progress", render: (t) => (t.organization || progress[t.id] ? <ProgressMini value={pctOf(t) ?? 0} width={110} /> : <span className="faint">—</span>), sort: (t) => pctOf(t) ?? -1 },
    { key: "vendor", header: "Vendor status", render: (t) => (overallOf(t) ? <VendorBadge status={overallOf(t)} /> : <span className="faint">—</span>), sort: (t) => overallMap.get(t.id) ?? "" },
    { key: "case", header: "Case", render: (t) => <CaseLink id={t.caseId} />, sort: (t) => t.caseId ?? "" },
    { key: "due", header: "Due", render: (t) => <Due iso={t.dueDate} done={t.status === "Done"} />, sort: (t) => t.dueDate ?? "" },
    { key: "updated", header: "Updated", render: (t) => <span className="muted small">{ago(t.updatedAt)}</span>, sort: (t) => t.updatedAt },
    { key: "menu", header: "", width: 40, render: (t) => <StatusMenu t={t} onMove={move} /> },
  ];

  const filters = (
    <>
      <SearchInput value={q} onChange={setQ} placeholder="Search tickets" />
      <FilterChip label="Workflow" selected={wf} onChange={setWf} options={workflows.map((w) => ({ value: w.id, label: `${w.name} (${w.system})`, count: count((t) => t.workflowId === w.id) }))} />
      <FilterChip label="Assignee" selected={assignee} onChange={setAssignee} options={assignees.map((a) => ({ value: a, label: a === "none" ? "Unassigned" : personName(a), count: count((t) => (t.assignee ?? "none") === a) }))} />
      <FilterChip label="Priority" selected={prio} onChange={setPrio} options={["Highest", "High", "Medium", "Low"].map((p) => ({ value: p, label: p, count: count((t) => t.priority === p) }))} />
      <FilterChip label="Partner organization" selected={org} onChange={setOrg} options={[...PARTNER_ORGS, "none"].map((o) => ({ value: o, label: o === "none" ? "Internal (no partner)" : o, count: count((t) => (t.organization ?? "none") === o) }))} />
      <FilterChip label="Vendor status" selected={vstat} onChange={setVstat} options={[...VENDOR_STATUSES, "none"].map((v) => ({ value: v, label: v === "none" ? "No vendor status" : VENDOR_STATUS_LABEL[v as (typeof VENDOR_STATUSES)[number]], count: tickets.filter((t) => (overallMap.get(t.id) ?? "none") === v).length }))} />
      <button className={cx("fchip", hideDone && "active")} onClick={() => setHideDone(!hideDone)}><Icon name="eye" size={14} /> Hide done</button>
      {(wf.length > 0 || assignee.length > 0 || prio.length > 0 || org.length > 0 || vstat.length > 0 || q || hideDone) && <button className="btn ghost sm" onClick={() => { setWf([]); setAssignee([]); setPrio([]); setOrg([]); setVstat([]); setQ(""); setHideDone(false); }}>Clear all</button>}
    </>
  );

  return (
    <div className="page rm-page">
      <PageHeader title="Tickets" crumbs={[{ label: "Remediation", to: "/remediation" }]} actions={<>
        <button className="btn sm" onClick={() => copyText(toCsv(rows.map((t) => ({ key: t.id, external: externalKey(t), title: t.title, status: t.status, resolution: t.resolution ?? "", priority: t.priority, assignee: t.assignee ?? "", partner: t.organization ?? "", case: t.caseId ?? "", due: t.dueDate?.slice(0, 10) ?? "" })))).then((ok) => toast(ok ? `Copied ${rows.length} tickets as CSV` : "Clipboard is blocked in this frame"))}><Icon name="copy" size={14} /> Copy as CSV</button>
        <button className="btn sm primary" onClick={() => setCreating(true)}><Icon name="plus" size={14} /> New ticket</button>
      </>} />
      <div className="grid g4">
        <Kpi value={open.length} label="Open tickets" icon="ticket" tone="info" meta={`${count((t) => t.status === "In Progress")} in progress`} />
        <Kpi value={count((t) => t.status === "Waiting on vendor")} label="Waiting on vendor" icon="clock" tone="high" meta="OEM fixes and hotfixes" />
        <Kpi value={open.filter((t) => t.dueDate && daysLeft(t.dueDate) < 0).length} label="Past due" icon="alert" tone="crit" meta="Open tickets past their due date" />
        <Kpi value={count((t) => t.status === "Done")} label="Done" icon="checkCircle" tone="low" meta={`${count((t) => !!t.organization && t.status !== "Done")} open with partners`} />
      </div>
      <div className="row wrap" style={{ gap: 8 }}>
        <Seg value={view} onChange={setView} options={[{ value: "board", label: <span className="row" style={{ gap: 6 }}><Icon name="kanban" size={15} /> Board</span> }, { value: "list", label: <span className="row" style={{ gap: 6 }}><Icon name="list" size={15} /> List</span> }]} />
        {view === "board" && <div className="rm-filters">{filters}</div>}
      </div>

      {view === "list" ? (
        <DataTable rows={rows} columns={cols} rowKey={(t) => t.id} onRowClick={(t) => nav(`/remediation/tickets/${t.id}`)} initialSort={{ key: "updated", dir: "desc" }} toolbar={filters} />
      ) : (
        <div className="rm-board">
          {TICKET_STATUSES.map((s) => {
            const col = rows.filter((t) => t.status === s).sort((a, b) => PRIO_RANK[b.priority] - PRIO_RANK[a.priority] || b.updatedAt.localeCompare(a.updatedAt));
            return (
              <div key={s} className={cx("rm-col", over === s && dragId && "over")}
                onDragOver={(e) => { e.preventDefault(); e.dataTransfer.dropEffect = "move"; if (over !== s) setOver(s); }}
                onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setOver(null); }}
                onDrop={(e) => { e.preventDefault(); const id = e.dataTransfer.getData("text/plain") || dragId; setOver(null); setDragId(null); const t = tickets.find((x) => x.id === id); if (t) move(t, s); }}>
                <div className="rm-col-head"><span className="status-dot" style={{ background: TICKET_DOT[s] }} />{s}<span className="chip-count">{col.length}</span></div>
                <div className="rm-col-body">
                  {col.map((t) => (
                    <div key={t.id} className={cx("rm-card", dragId === t.id && "dragging")} draggable
                      onDragStart={(e) => { e.dataTransfer.setData("text/plain", t.id); e.dataTransfer.effectAllowed = "move"; setDragId(t.id); }}
                      onDragEnd={() => { setDragId(null); setOver(null); }}
                      onClick={() => nav(`/remediation/tickets/${t.id}`)} role="button" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && nav(`/remediation/tickets/${t.id}`)}>
                      <div className="row" style={{ gap: 6 }}>
                        <span className="mono xs strong">{t.id}</span>
                        {t.caseId && <span className="faint xs">· {t.caseId}</span>}
                        <span className="spacer" />
                        <StatusMenu t={t} onMove={move} />
                      </div>
                      <div className="t" title={t.title}>{t.title}</div>
                      {(t.organization || overallOf(t)) && <div className="rm-meta">{t.organization && <Tag tone={t.organization.includes("MSP") ? "high" : "violet"}><span className="row" style={{ gap: 5, flexWrap: "nowrap" }}><BrandIcon name={orgBrand(t.organization)} size={13} />{t.organization}</span></Tag>}{overallOf(t) && <VendorBadge status={overallOf(t)} />}</div>}
                      {(t.organization || progress[t.id]) && <ProgressMini value={pctOf(t) ?? 0} width="100%" />}
                      <div className="row" style={{ gap: 8 }}>
                        <Priority value={t.priority} />
                        <span className="spacer" />
                        {t.dueDate && t.status !== "Done" && <span className={cx("xs", daysLeft(t.dueDate) < 0 ? "rm-overdue" : "faint")}><Icon name="clock" size={11} style={{ verticalAlign: -1 }} /> {daysLeft(t.dueDate) < 0 ? `${-daysLeft(t.dueDate)}d late` : `${daysLeft(t.dueDate)}d`}</span>}
                        {t.resolution && <span className="faint xs">{t.resolution}</span>}
                        {t.comments.length > 0 && <span className="faint xs row" style={{ gap: 2 }}><Icon name="message" size={12} />{t.comments.length}</span>}
                        {t.assignee ? <Avatar name={personName(t.assignee)} size="sm" /> : <span className="avatar sm" title="Unassigned" style={{ background: "var(--surface-3)", color: "var(--ink-4)" }}>?</span>}
                      </div>
                    </div>
                  ))}
                  {col.length === 0 && <div className="rm-col-empty">{dragId ? "Drop here" : "No tickets"}</div>}
                </div>
              </div>
            );
          })}
        </div>
      )}
      <ResolveDialog ticket={resolving} open={!!resolving} onClose={() => setResolving(null)} onConfirm={(res) => { const msg = moveTicket(resolving!.id, "Done", res); toast(msg, "checkCircle"); setResolving(null); }} />
      <CreateTicketModal open={creating} onClose={() => setCreating(false)} defaultTitle="" onCreated={(t) => nav(`/remediation/tickets/${t.id}`)} />
    </div>
  );
}
