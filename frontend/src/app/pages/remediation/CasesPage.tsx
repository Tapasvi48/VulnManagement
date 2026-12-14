import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  casesSlice, ousSlice, vulnsSlice, lobsSlice, ticketsSlice, findingsSlice, CASE_ORIGIN_LABEL, CASE_STATUS_LABEL, personName, partyLabel, useScoredVulns,
  type RemediationCase, type CaseStatus, type CaseOrigin, type Ticket,
} from "../../data/core";
import { caseOrigin, unseenWatch } from "../../data/cases";
import { NewCaseModal } from "../../components/NewCaseModal";
import { caseRiskReduction, daysLeft, ticketProgress, updateCase } from "../../data/remediation";
import {
  Avatar, DataTable, FilterChip, Kpi, Modal, PageHeader, SearchInput, Tag, copyText, toCsv, useToast, type Column,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { CaseStatusBadge, Due, Priority, PRIO_RANK, RiskScore, ScoreBar } from "./shared";

export function useCaseLob() {
  const vulns = vulnsSlice.use();
  return useMemo(() => {
    const m = new Map(vulns.map((v) => [v.id, v.lob]));
    return (c: RemediationCase) => m.get(c.vulnIds[0]) ?? c.lob ?? "—";
  }, [vulns]);
}

export function CasesPage() {
  const nav = useNavigate();
  const toast = useToast();
  const [params] = useSearchParams();
  const cases = casesSlice.use();
  const ous = ousSlice.use();
  const lobs = lobsSlice.use();
  const lobOf = useCaseLob();
  const scored = useScoredVulns();
  const vulnById = useMemo(() => new Map(scored.map((v) => [v.id, v])), [scored]);
  const [newOpen, setNewOpen] = useState(params.get("new") === "1");
  useEffect(() => { if (params.get("new") === "1") setNewOpen(true); }, [params]);
  const [origin, setOrigin] = useState<string[]>([]);
  const tickets = ticketsSlice.use();
  const findings = findingsSlice.use();
  /** Each case's tickets (one per responsible party per LOB once split) and their combined progress. */
  const ticketsOf = useMemo(() => {
    const m = new Map<string, Ticket[]>();
    for (const t of tickets) if (t.caseId) m.set(t.caseId, [...(m.get(t.caseId) ?? []), t]);
    return (c: RemediationCase) => m.get(c.id) ?? [];
  }, [tickets]);
  const progressOf = useMemo(() => {
    const cache = new Map<string, { fixed: number; total: number }>();
    return (c: RemediationCase) => {
      let p = cache.get(c.id);
      if (!p) { p = ticketsOf(c).reduce((acc, t) => { const x = ticketProgress(t, findings); return { fixed: acc.fixed + x.fixed, total: acc.total + x.total }; }, { fixed: 0, total: 0 }); cache.set(c.id, p); }
      return p;
    };
  }, [ticketsOf, findings]);
  const riskOf = useMemo(() => {
    const m = new Map(scored.map((v) => [v.id, v]));
    const cache = new Map<string, number>();
    return (c: RemediationCase) => {
      let r = cache.get(c.id);
      if (r === undefined) { r = c.vulnIds.reduce((mx, id) => { const v = m.get(id); return v && v.status !== "resolved" ? Math.max(mx, v.score.risk) : mx; }, 0); cache.set(c.id, r); }
      return r;
    };
  }, [scored]);
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<string[]>(params.get("status") ? [params.get("status")!] : ["open", "awaiting_verification"]);
  const [prio, setPrio] = useState<string[]>([]);
  const [ou, setOu] = useState<string[]>([]);
  const [lob, setLob] = useState<string[]>([]);
  const [overdueOnly, setOverdueOnly] = useState(params.get("overdue") === "1");
  const [sel, setSel] = useState<string[]>([]);
  const [reassign, setReassign] = useState(false);
  const [targetOu, setTargetOu] = useState("");

  const ouName = (id: string) => ous.find((o) => o.id === id)?.name ?? id;
  const active = cases.filter((c) => c.status !== "resolved");
  const overdue = active.filter((c) => daysLeft(c.dueDate) < 0);
  const kpis = {
    open: cases.filter((c) => c.status === "open").length,
    awaiting: cases.filter((c) => c.status === "awaiting_verification").length,
    overdue: overdue.length,
    rr: active.length ? Math.round(active.reduce((s, c) => s + caseRiskReduction(c.riskReduction), 0) / active.length) : 0,
    highRisk: active.filter((c) => riskOf(c) >= 0.6).length,
  };

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return cases.filter((c) =>
      (!status.length || status.includes(c.status)) && (!prio.length || prio.includes(c.priority)) && (!ou.length || ou.includes(c.ou)) &&
      (!lob.length || lob.includes(lobOf(c))) && (!overdueOnly || (c.status !== "resolved" && daysLeft(c.dueDate) < 0)) &&
      (!origin.length || origin.includes(caseOrigin(c))) &&
      (!s || c.id.toLowerCase().includes(s) || c.title.toLowerCase().includes(s) || c.product.toLowerCase().includes(s) || ticketsOf(c).some((t) => t.id.toLowerCase().includes(s) || partyLabel(t.party ?? t.organization).toLowerCase().includes(s)) || (c.watchCves ?? []).some((x) => x.toLowerCase().includes(s))));
  }, [cases, q, status, prio, ou, lob, overdueOnly, lobOf, origin, ticketsOf]);

  const count = (pred: (c: RemediationCase) => boolean) => cases.filter(pred).length;
  const cols: Column<RemediationCase>[] = [
    { key: "id", header: "Case", width: 100, render: (c) => <span className="mono small">{c.id}</span>, sort: (c) => c.id },
    { key: "title", header: "Title", render: (c) => { const unseen = unseenWatch(c, vulnById); return <div className="col" style={{ gap: 0, maxWidth: 360 }}><span className="strong ellipsis" title={c.title}>{c.title}</span><span className="faint xs ellipsis">{c.product} · {lobOf(c)}</span>{unseen.length > 0 && <span className="xs ellipsis" style={{ color: "var(--info)" }} title={unseen.join(", ")}><Icon name="eye" size={12} /> Watching {unseen.length} CVE{unseen.length === 1 ? "" : "s"} not yet seen</span>}</div>; }, sort: (c) => c.title },
    { key: "origin", header: "Source", render: (c) => <Tag tone={caseOrigin(c) === "advisory" ? "info" : undefined}>{CASE_ORIGIN_LABEL[caseOrigin(c)]}</Tag>, sort: (c) => caseOrigin(c) },
    { key: "priority", header: "Priority", render: (c) => <Priority value={c.priority} />, sort: (c) => PRIO_RANK[c.priority] },
    { key: "vulns", header: "Vulns", align: "right", render: (c) => <span className="num">{c.vulnIds.length}</span>, sort: (c) => c.vulnIds.length },
    { key: "assets", header: "Assets", align: "right", render: (c) => <span className="num">{c.assetIds.length}</span>, sort: (c) => c.assetIds.length },
    { key: "risk", header: "Risk", render: (c) => (c.status === "resolved" ? <span className="faint small">—</span> : <RiskScore value={riskOf(c)} width={44} />), sort: (c) => (c.status === "resolved" ? -1 : riskOf(c)) },
    { key: "rr", header: "Risk reduction", align: "right", render: (c) => <ScoreBar value={caseRiskReduction(c.riskReduction)} width={44} title={`Closing this case removes ${caseRiskReduction(c.riskReduction)} of 100 risk points`} />, sort: (c) => c.riskReduction },
    { key: "owner", header: "Owner", render: (c) => <span className="row" style={{ gap: 8 }}>{c.owner ? <Avatar name={personName(c.owner)} size="sm" /> : <span className="avatar sm" style={{ background: "var(--surface-3)", color: "var(--ink-4)" }}>?</span>}<span className="col" style={{ gap: 0 }}><span className="small">{ouName(c.ou)}</span><span className="faint xs">{c.owner ? personName(c.owner) : "No owner"}</span></span></span>, sort: (c) => ouName(c.ou) },
    { key: "due", header: "Due date", render: (c) => <Due iso={c.dueDate} done={c.status === "resolved"} />, sort: (c) => c.dueDate },
    { key: "status", header: "Status", render: (c) => <CaseStatusBadge status={c.status} />, sort: (c) => c.status },
    { key: "tickets", header: "Tickets", render: (c) => {
      const ts = ticketsOf(c);
      if (!ts.length) return <span className="faint small">None yet</span>;
      const p = progressOf(c);
      const parties = [...new Set(ts.map((t) => partyLabel(t.party ?? t.organization)))];
      return <span className="col" style={{ gap: 0 }} title={ts.map((t) => `${t.id} · ${partyLabel(t.party ?? t.organization)} · ${t.status}`).join("\n")}><span className="small">{ts.length} · {parties.slice(0, 3).join(", ")}{parties.length > 3 ? ` +${parties.length - 3}` : ""}</span>{p.total > 0 && <span className="faint xs">fixed {p.fixed}/{p.total}</span>}</span>;
    }, sort: (c) => ticketsOf(c).length },
  ];

  const csv = () => copyText(toCsv(rows.map((c) => ({ id: c.id, title: c.title, priority: c.priority, vulns: c.vulnIds.length, assets: c.assetIds.length, risk: Math.round(riskOf(c) * 100), riskReduction: caseRiskReduction(c.riskReduction), ownerOU: ouName(c.ou), owner: c.owner ?? "", due: c.dueDate.slice(0, 10), status: CASE_STATUS_LABEL[c.status], tickets: ticketsOf(c).map((t) => `${t.id} (${partyLabel(t.party ?? t.organization)})`).join("; ") })))).then((ok) => toast(ok ? `Copied ${rows.length} cases as CSV` : "Clipboard is blocked in this frame", ok ? "copy" : "alert"));

  return (
    <div className="page rm-page">
      <PageHeader title="Cases" crumbs={[{ label: "Remediation" }]} actions={<><button className="btn sm" onClick={csv}><Icon name="copy" size={14} /> Copy as CSV</button><button className="btn sm primary" onClick={() => setNewOpen(true)}><Icon name="plus" size={14} /> New case</button></>} />
      <div className="grid g4">
        <Kpi value={kpis.open} label="Open cases" icon="folderOpen" tone="info" onClick={() => { setStatus(["open"]); setOverdueOnly(false); }} meta="One problem each, split into vendor tickets" />
        <Kpi value={kpis.awaiting} label="Awaiting verification" icon="refresh" tone="violet" onClick={() => { setStatus(["awaiting_verification"]); setOverdueOnly(false); }} meta="Fix deployed, waiting for rescan" />
        <Kpi value={kpis.overdue} label="Overdue" icon="clock" tone="crit" onClick={() => { setStatus([]); setOverdueOnly(true); }} meta="Past their due date" />
        <Kpi value={<>{kpis.rr}<span className="faint" style={{ fontSize: 15, fontWeight: 500 }}>/100</span></>} label="Avg. risk reduction per case" icon="trending" tone="low" meta={`${kpis.highRisk} of ${active.length} unresolved cases carry risk ≥ 60`} />
      </div>
      <DataTable
        rows={rows} columns={cols} rowKey={(c) => c.id} onRowClick={(c) => nav(`/remediation/cases/${c.id}`)}
        selectable selected={sel} onSelectedChange={setSel} initialSort={{ key: "rr", dir: "desc" }}
        toolbar={
          <>
            <SearchInput value={q} onChange={setQ} placeholder="Search cases, products, tickets" />
            <FilterChip label="Status" selected={status} onChange={setStatus} options={(Object.keys(CASE_STATUS_LABEL) as CaseStatus[]).map((s) => ({ value: s, label: CASE_STATUS_LABEL[s], count: count((c) => c.status === s) }))} />
            <FilterChip label="Priority" selected={prio} onChange={setPrio} options={["Critical", "High", "Medium", "Low"].map((p) => ({ value: p, label: p, count: count((c) => c.priority === p) }))} />
            <FilterChip label="Owner org unit" selected={ou} onChange={setOu} options={ous.filter((o) => cases.some((c) => c.ou === o.id)).map((o) => ({ value: o.id, label: o.name, count: count((c) => c.ou === o.id) }))} />
            <FilterChip label="Source" selected={origin} onChange={setOrigin} options={(Object.keys(CASE_ORIGIN_LABEL) as CaseOrigin[]).map((o) => ({ value: o, label: CASE_ORIGIN_LABEL[o], count: count((c) => caseOrigin(c) === o) }))} />
            <FilterChip label="Line of business" selected={lob} onChange={setLob} options={lobs.map((l) => ({ value: l.name, label: l.name, count: count((c) => lobOf(c) === l.name) }))} />
            <button className={`fchip ${overdueOnly ? "active" : ""}`} onClick={() => setOverdueOnly(!overdueOnly)}><Icon name="clock" size={14} /> Overdue only</button>
            {(status.length > 0 || prio.length > 0 || ou.length > 0 || lob.length > 0 || origin.length > 0 || overdueOnly || q) && <button className="btn ghost sm" onClick={() => { setStatus([]); setPrio([]); setOu([]); setLob([]); setOrigin([]); setOverdueOnly(false); setQ(""); }}>Clear all</button>}
            <div className="spacer" />
            {sel.length > 0 && (
              <div className="row">
                <span className="small muted">{sel.length} selected</span>
                <button className="btn sm" onClick={() => { setTargetOu(""); setReassign(true); }}><Icon name="users" size={14} /> Reassign</button>
                <button className="btn sm" onClick={() => { sel.forEach((id) => { const c = cases.find((x) => x.id === id); if (c?.status === "open") updateCase(id, { status: "awaiting_verification" }, "marked the fix as deployed"); }); toast(`${sel.length} cases moved to awaiting verification`); setSel([]); }}><Icon name="refresh" size={14} /> Mark fix deployed</button>
              </div>
            )}
          </>
        }
        empty={<div className="empty"><div className="ico"><Icon name="checkCircle" size={22} /></div><div className="strong" style={{ color: "var(--ink)" }}>No cases match</div><div>Remove a filter or search for something else.</div></div>}
      />
      <NewCaseModal open={newOpen} onClose={() => setNewOpen(false)} onCreated={(c) => nav(`/remediation/cases/${c.id}`)} />
      <Modal open={reassign} onClose={() => setReassign(false)} title={`Reassign ${sel.length} case${sel.length === 1 ? "" : "s"}`} size="small"
        footer={<><div className="spacer" /><button className="btn" onClick={() => setReassign(false)}>Cancel</button><button className="btn primary" disabled={!targetOu} onClick={() => {
          const o = ous.find((x) => x.id === targetOu)!;
          sel.forEach((id) => updateCase(id, { ou: o.id, owner: o.ownerEmail }, `reassigned to ${o.name}`));
          toast(`${sel.length} cases reassigned to ${o.name}`); setSel([]); setReassign(false);
        }}>Reassign</button></>}>
        <div className="field">
          <label>Owner org unit</label>
          <select className="select rm-sel" value={targetOu} onChange={(e) => setTargetOu(e.target.value)}>
            <option value="">Select an org unit…</option>
            {ous.map((o) => <option key={o.id} value={o.id}>{o.name} · {o.type}{o.ownerEmail ? ` · ${personName(o.ownerEmail)}` : " · no owner"}</option>)}
          </select>
        </div>
        <div className="muted small">The case owner becomes the org unit's owner. Set org unit owners in Settings → Case ownership.</div>
      </Modal>
    </div>
  );
}
