/**
 * Vendor buckets (/remediation/vendors): one bucket per partner organization (OEM / MSP) with every
 * case in which it holds a ticket, and that ticket's status, due date and progress. Vendors work
 * only on their own tickets; a case holds one ticket per responsible party.
 *
 * Live mode reads GET /api/cases/by-vendor; demo mode groups the seeded case tickets.
 */
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  casesSlice, findingsSlice, ticketsSlice, vulnsSlice, partyLabel, INTERNAL_PARTY, CASE_STATUS_LABEL,
  type CaseStatus, type TicketStatus,
} from "../../data/core";
import { daysLeft, ticketProgress } from "../../data/remediation";
import { usePartnerOrgs } from "../../data/partners";
import { Callout, Card, DataTable, EmptyState, Kpi, PageHeader, SearchInput, Seg, Tag, cx, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { isLive } from "../../live/writes";
import { consoleOrg, TICKET_FROM_API } from "../../live/map";
import * as api from "../../live/api";
import { Due, Priority, ProgressMini, TicketStatusBadge } from "./shared";

interface BucketItem {
  caseId: string; caseTitle: string; caseStatus: string; priority?: string; product?: string;
  ticketId: string; status: TicketStatus; lob?: string; due?: string; overdue: boolean; fixed: number; total: number; vulnsOpen: number;
}
interface Bucket { org: string; kind: "vendor" | "internal"; cases: number; openTickets: number; overdue: number; vulnsOpen: number; hosts: number; items: BucketItem[] }

const kindTag = (org: string) => (org === INTERNAL_PARTY ? <Tag>Internal</Tag> : <Tag tone={org.includes("MSP") ? "high" : "violet"}>{org.includes("MSP") ? "MSP" : "OEM"}</Tag>);

function fromApi(b: api.ApiVendorBucket): Bucket {
  const org = b.kind === "internal" ? INTERNAL_PARTY : consoleOrg(b.organization) ?? b.organization;
  return {
    org, kind: b.kind, cases: b.cases, openTickets: b.open_tickets, overdue: b.overdue, vulnsOpen: b.vulnerabilities_open, hosts: b.hosts_open,
    items: b.items.map((x) => ({
      caseId: x.case.ref, caseTitle: x.case.title, caseStatus: x.case.status_label, priority: x.case.priority ? x.case.priority.charAt(0).toUpperCase() + x.case.priority.slice(1) : undefined,
      product: x.case.product ?? undefined, ticketId: x.ticket.ref, status: TICKET_FROM_API[x.ticket.status as api.ApiTicketStatus] ?? "To Do",
      lob: x.ticket.lob ?? undefined, due: x.ticket.due_date ? new Date(`${x.ticket.due_date}T12:00:00Z`).toISOString() : undefined, overdue: x.ticket.overdue,
      fixed: x.ticket.fixed, total: x.ticket.total, vulnsOpen: x.ticket.vulnerabilities_open,
    })),
  };
}

export function VendorsPage() {
  const partners = usePartnerOrgs();
  const live = isLive();
  const [params, setParams] = useSearchParams();
  const cases = casesSlice.use();
  const tickets = ticketsSlice.use();
  const findings = findingsSlice.use();
  const vulns = vulnsSlice.use();
  const [scope, setScope] = useState<"vendors" | "all">("vendors");
  const [closed, setClosed] = useState(false);
  const [q, setQ] = useState("");
  const [liveRows, setLiveRows] = useState<Bucket[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const focus = params.get("org");
  const [open, setOpen] = useState<Set<string>>(() => new Set(focus ? [focus] : []));
  useEffect(() => { if (focus) setOpen((s) => new Set([...s, focus])); }, [focus]);

  useEffect(() => {
    if (!live) return;
    let alive = true;
    setLiveRows(null);
    api.cases.byVendor({ include_internal: scope === "all", include_closed: closed })
      .then((r) => { if (alive) { setLiveRows(r.items.map(fromApi)); setErr(null); } })
      .catch((e) => { if (alive) setErr(e instanceof Error ? e.message : String(e)); });
    return () => { alive = false; };
  }, [live, scope, closed]);

  const demoRows = useMemo<Bucket[]>(() => {
    if (live) return [];
    const caseById = new Map(cases.map((c) => [c.id, c]));
    const vulnStatus = new Map(vulns.map((v) => [v.id, v.status]));
    const m = new Map<string, Bucket>();
    for (const t of tickets) {
      if (!t.caseId) continue;
      const c = caseById.get(t.caseId);
      if (!c || (!closed && c.status === "resolved")) continue;
      const org = t.party ?? (t.organization || INTERNAL_PARTY);
      if (org === INTERNAL_PARTY && scope !== "all") continue;
      let b = m.get(org);
      if (!b) { b = { org, kind: org === INTERNAL_PARTY ? "internal" : "vendor", cases: 0, openTickets: 0, overdue: 0, vulnsOpen: 0, hosts: 0, items: [] }; m.set(org, b); }
      const p = ticketProgress(t, findings);
      const isOpen = t.status !== "Done";
      const overdue = isOpen && !!t.dueDate && daysLeft(t.dueDate) < 0;
      const vo = isOpen ? t.vulnIds.filter((id) => vulnStatus.get(id) !== "resolved").length : 0;
      b.items.push({ caseId: c.id, caseTitle: c.title, caseStatus: CASE_STATUS_LABEL[c.status as CaseStatus], priority: c.priority, product: c.product,
        ticketId: t.id, status: t.status, lob: t.lob, due: t.dueDate, overdue, fixed: p.fixed, total: p.total, vulnsOpen: vo });
      if (isOpen) { b.openTickets++; b.vulnsOpen += vo; b.hosts += t.assetIds.length; }
      if (overdue) b.overdue++;
    }
    for (const b of m.values()) b.cases = new Set(b.items.map((x) => x.caseId)).size;
    // partners with no ticket yet still get an (empty) bucket
    for (const org of partners) if (!m.has(org)) m.set(org, { org, kind: "vendor", cases: 0, openTickets: 0, overdue: 0, vulnsOpen: 0, hosts: 0, items: [] });
    return [...m.values()];
  }, [live, cases, tickets, findings, vulns, scope, closed, partners]);

  const rows = (live ? liveRows ?? [] : demoRows)
    .filter((b) => !q.trim() || partyLabel(b.org).toLowerCase().includes(q.trim().toLowerCase()) || b.items.some((x) => `${x.caseId} ${x.caseTitle} ${x.product ?? ""}`.toLowerCase().includes(q.trim().toLowerCase())))
    .sort((a, b) => Number(a.kind === "internal") - Number(b.kind === "internal") || b.overdue - a.overdue || b.openTickets - a.openTickets || a.org.localeCompare(b.org));
  const all = live ? liveRows ?? [] : demoRows;
  const tot = all.reduce((t, b) => ({ open: t.open + b.openTickets, overdue: t.overdue + b.overdue, vulnsOpen: t.vulnsOpen + b.vulnsOpen }), { open: 0, overdue: 0, vulnsOpen: 0 });
  const toggle = (org: string) => setOpen((s) => { const n = new Set(s); if (n.has(org)) n.delete(org); else n.add(org); return n; });

  const cols: Column<BucketItem>[] = [
    { key: "case", header: "Case", sort: (x) => x.caseId, render: (x) => <div className="col" style={{ gap: 0, minWidth: 0, maxWidth: 420 }}><Link className="mono small strong" to={`/remediation/cases/${x.caseId}`} onClick={(e) => e.stopPropagation()}>{x.caseId}</Link><span className="faint xs ellipsis" title={x.caseTitle}>{x.caseTitle}</span></div> },
    { key: "prio", header: "Priority", width: 100, sort: (x) => x.priority ?? "", render: (x) => (x.priority ? <Priority value={x.priority} /> : <span className="faint">—</span>) },
    { key: "ticket", header: "Ticket", width: 110, sort: (x) => x.ticketId, render: (x) => <Link className="mono small" to={`/remediation/tickets/${x.ticketId}`} onClick={(e) => e.stopPropagation()}>{x.ticketId}</Link> },
    { key: "lob", header: "LOB", width: 140, sort: (x) => x.lob ?? "", render: (x) => <span className="small muted">{x.lob ?? "—"}</span> },
    { key: "status", header: "Status", width: 150, sort: (x) => x.status, render: (x) => <TicketStatusBadge status={x.status} /> },
    { key: "prog", header: "Fixed", width: 150, sort: (x) => (x.total ? x.fixed / x.total : 0), render: (x) => (x.total ? <ProgressMini value={(x.fixed / x.total) * 100} width={120} label={`${x.fixed}/${x.total}`} /> : <span className="faint">—</span>) },
    { key: "due", header: "Due", width: 120, sort: (x) => x.due ?? "", render: (x) => <Due iso={x.due} done={x.status === "Done"} /> },
  ];

  return (
    <div className="page rm-page">
      <PageHeader title="Vendor buckets" crumbs={[{ label: "Remediation", to: "/remediation" }]}
        actions={<>
          <Seg size="sm" value={scope} onChange={setScope} options={[{ value: "vendors", label: "Vendors" }, { value: "all", label: "Vendors + internal" }]} />
          <Seg size="sm" value={closed ? "all" : "open"} onChange={(v) => setClosed(v === "all")} options={[{ value: "open", label: "Open cases" }, { value: "all", label: "Incl. resolved" }]} />
        </>} />
      {err && <Callout tone="warn" title="Could not load the vendor buckets">{err}</Callout>}
      <div className="grid g4">
        <Kpi value={all.filter((b) => b.kind === "vendor").length} label="Vendors" icon="building" />
        <Kpi value={tot.open} label="Open tickets" icon="ticket" />
        <Kpi value={tot.overdue} label="Overdue" icon="clock" tone={tot.overdue ? "crit" : "neutral"} />
        <Kpi value={tot.vulnsOpen} label="Open vulnerabilities on tickets" icon="shield" />
      </div>
      <div className="row" style={{ gap: 8 }}>
        <SearchInput value={q} onChange={setQ} placeholder="Vendor, case or product" style={{ width: 280 }} />
        <span className="spacer" />
        <span className="faint xs">A case holds one ticket per vendor; each vendor works only on its own.</span>
      </div>
      {live && liveRows === null && !err && <div className="lv-status"><span className="lv-spin" /><span className="lv-status-msg">Loading vendor buckets…</span></div>}
      {(!live || liveRows !== null) && rows.length === 0 && <Card pad><EmptyState icon="building" title="No vendor holds a ticket yet" body="Split a case into vendor tickets and each OEM or MSP gets its bucket here." action={<Link className="btn" to="/remediation/cases">Open cases</Link>} /></Card>}
      <div className="col" style={{ gap: 10 }}>
        {rows.map((b) => {
          const isOpen = open.has(b.org);
          const fixed = b.items.reduce((n, x) => n + x.fixed, 0), total = b.items.reduce((n, x) => n + x.total, 0);
          return (
            <Card key={b.org}>
              <button className={cx("row", "rm-bucket-head")} style={{ width: "100%", gap: 12, padding: "12px 16px", textAlign: "left", flexWrap: "wrap", background: "none", border: 0, cursor: "pointer" }}
                aria-expanded={isOpen} onClick={() => { toggle(b.org); if (focus) setParams({}, { replace: true }); }}>
                <Icon name={isOpen ? "chevronDown" : "chevronRight"} size={14} />
                <span className="strong">{partyLabel(b.org)}</span>{kindTag(b.org)}
                <span className="spacer" />
                <span className="small"><b>{b.cases}</b> <span className="muted">case{b.cases === 1 ? "" : "s"}</span></span>
                <span className="small"><b>{b.openTickets}</b> <span className="muted">open ticket{b.openTickets === 1 ? "" : "s"}</span></span>
                <span className="small" style={{ color: b.overdue ? "var(--crit)" : undefined }}><b>{b.overdue}</b> <span className={b.overdue ? undefined : "muted"}>overdue</span></span>
                <span className="small"><b>{b.vulnsOpen}</b> <span className="muted">vulns open</span></span>
                {total > 0 && <ProgressMini value={(fixed / total) * 100} width={130} label={`fixed ${fixed}/${total}`} />}
                {b.kind === "vendor" && <Link className="btn sm ghost" to="/remediation/portal" onClick={(e) => e.stopPropagation()} title="What the vendor sees in the partner portal">Portal</Link>}
              </button>
              {isOpen && (
                <div style={{ padding: "0 16px 14px" }}>
                  {b.items.length === 0 ? <div className="muted small">No case tickets for {partyLabel(b.org)}.</div>
                    : <DataTable rows={b.items} columns={cols} rowKey={(x) => x.ticketId} dense pageSize={10} initialSort={{ key: "due", dir: "asc" }} />}
                </div>
              )}
            </Card>
          );
        })}
      </div>
    </div>
  );
}
