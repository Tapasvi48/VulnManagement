/** Lifecycle (/inventory/lifecycle): kanban and table of node states, with ServiceNow-backed transitions. */
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ago, fmtDate } from "../../data/core";
import { backendSlice } from "../../data/platform";
import { NEXT_STATES, STATES, evalGate, inventoryNodesSlice, stateOf, type LifecycleState, type NetworkNode } from "../../data/inventory";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { Badge, DataTable, FilterChip, PageHeader, SearchInput, Seg, useToast, type Column } from "../../ui/kit";
import { StateBadge, TransitionModal, TypeChip, useInvCtx } from "./common";

const COL_LIMIT = 25;

export function LifecyclePage() {
  const nodes = inventoryNodesSlice.use();
  const ctx = useInvCtx();
  const nav = useNavigate();
  const toast = useToast();
  const backend = backendSlice.useSelect((b) => b.baseUrl.trim());
  const [sp] = useSearchParams();
  const focus = sp.get("state") as LifecycleState | null;
  const [view, setView] = useState<"board" | "table">(focus ? "table" : "board");
  const [q, setQ] = useState("");
  const [lobs, setLobs] = useState<string[]>([]);
  const [types, setTypes] = useState<string[]>([]);
  const [states, setStates] = useState<string[]>(focus ? [focus] : []);
  const [hideArchived, setHideArchived] = useState(true);
  const [move, setMove] = useState<{ node: NetworkNode; to: LifecycleState } | null>(null);
  const [drag, setDrag] = useState<string | null>(null);
  const [over, setOver] = useState<LifecycleState | null>(null);
  const [expanded, setExpanded] = useState<string[]>([]);

  const list = useMemo(() => {
    const ql = q.trim().toLowerCase();
    return nodes.filter((n) => (!lobs.length || lobs.includes(n.lob)) && (!types.length || types.includes(n.nodeType)) && (!states.length || states.includes(n.state))
      && (!ql || [n.name, n.hostname, n.vendor, n.nodeType].some((v) => v.toLowerCase().includes(ql))));
  }, [nodes, q, lobs, types, states]);
  const gates = useMemo(() => new Map(list.filter((n) => n.state === "security_acceptance").map((n) => [n.id, evalGate(n, ctx.vulns, ctx.assetsById)])), [list, ctx]);
  const days = (n: NetworkNode) => Math.max(0, Math.round((Date.now() - new Date(n.stateSince).getTime()) / 86400000));

  const tryMove = (n: NetworkNode, to: LifecycleState) => {
    if (n.state === to) return;
    if (!NEXT_STATES[n.state].includes(to)) { toast(`${stateOf(n.state).short} can move to ${NEXT_STATES[n.state].map((s) => stateOf(s).short).join(" or ") || "nothing"}`, "info"); return; }
    setMove({ node: n, to });
  };
  const cols = STATES.filter((s) => !(hideArchived && s.value === "archived"));

  const tcols: Column<NetworkNode>[] = [
    { key: "name", header: "Node", sort: (n) => n.name, render: (n) => <div style={{ maxWidth: 220 }}><div className="strong ellipsis" title={n.name}>{n.name}</div><div className="muted xs row" style={{ gap: 5, flexWrap: "nowrap", minWidth: 0 }}><BrandIcon name={n.vendor} size={12} /><span className="ellipsis">{n.vendor} · {n.lob}</span></div></div> },
    { key: "type", header: "Type", sort: (n) => n.nodeType, render: (n) => <span onClick={(e) => e.stopPropagation()}><TypeChip type={n.nodeType} plain /></span> },
    { key: "state", header: "State", sort: (n) => STATES.findIndex((s) => s.value === n.state), render: (n) => <StateBadge state={n.state} short /> },
    { key: "since", header: "In state", sort: (n) => days(n), render: (n) => <span className="small" title={fmtDate(n.stateSince)}>{days(n)} d</span> },
    { key: "gate", header: "Security gate", render: (n) => { const g = gates.get(n.id); return g ? (g.passed ? <Badge tone="low">Ready</Badge> : <Badge tone="violet">{g.open} open</Badge>) : n.gateOverride ? <Badge tone="high">Overridden</Badge> : <span className="faint small">—</span>; } },
    { key: "chg", header: "Latest change", render: (n) => { const c = n.changes[n.changes.length - 1]; return c ? <span className="small"><span className="mono">{c.number}</span> <span className="faint">{c.state}</span></span> : <span className="faint small">—</span>; } },
    { key: "next", header: "Move to", render: (n) => (
      <span className="row" style={{ gap: 4 }} onClick={(e) => e.stopPropagation()}>
        {NEXT_STATES[n.state].map((s) => <button key={s} className="btn sm" onClick={() => setMove({ node: n, to: s })}>{stateOf(s).short}</button>)}
      </span>
    ) },
  ];

  return (
    <div className="page iv-page">
      <PageHeader title="Lifecycle" crumbs={[{ label: "Network inventory", to: "/inventory" }]} actions={<>
        <span className="muted small">{backend ? "Transitions raise ServiceNow changes via the backend" : "Demo mode: ServiceNow changes are simulated"}</span>
        <Seg value={view} onChange={setView} options={[{ value: "board", label: "Board" }, { value: "table", label: "Table" }]} />
      </>} />
      <div className="iv-toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="Node, vendor, type" />
        <FilterChip label="LOB" options={[...new Set(nodes.map((n) => n.lob))].map((l) => ({ value: l, label: l }))} selected={lobs} onChange={setLobs} />
        <FilterChip label="Node type" options={[...new Set(nodes.map((n) => n.nodeType))].sort().map((t) => ({ value: t, label: t, count: nodes.filter((n) => n.nodeType === t).length }))} selected={types} onChange={setTypes} searchable />
        <FilterChip label="State" options={STATES.map((s) => ({ value: s.value, label: s.label, count: nodes.filter((n) => n.state === s.value).length }))} selected={states} onChange={setStates} />
        <label className="row small muted" style={{ gap: 6, cursor: "pointer" }}><input type="checkbox" className="checkbox" checked={hideArchived} onChange={(e) => setHideArchived(e.target.checked)} />Hide archived</label>
        <span className="spacer" /><span className="muted small">{view === "board" ? "Drag a card to the next stage" : `${list.length} nodes`}</span>
      </div>
      {view === "board" ? (
        <div className="iv-board">
          {cols.map((s) => {
            const items = list.filter((n) => n.state === s.value).sort((a, b) => days(b) - days(a));
            const all = expanded.includes(s.value);
            const allowedDrop = drag ? NEXT_STATES[nodes.find((n) => n.id === drag)?.state ?? "archived"].includes(s.value) : false;
            return (
              <div key={s.value} className={`iv-col ${over === s.value && allowedDrop ? "drop" : ""}`}
                onDragOver={(e) => { if (drag) { e.preventDefault(); setOver(s.value); } }} onDragLeave={() => setOver((o) => (o === s.value ? null : o))}
                onDrop={(e) => { e.preventDefault(); const n = nodes.find((x) => x.id === drag); setDrag(null); setOver(null); if (n) tryMove(n, s.value); }}>
                <div className="iv-col-head" title={s.hint}><span className={`badge tone-${s.tone}`}><span className="iv-dot" /></span><span className="grow ellipsis">{s.label}</span><span className="chip-count">{items.length}</span></div>
                <div className="iv-col-body">
                  {items.slice(0, all ? items.length : COL_LIMIT).map((n) => {
                    const g = gates.get(n.id);
                    const last = n.changes[n.changes.length - 1];
                    return (
                      <div key={n.id} className="iv-card" draggable onDragStart={() => setDrag(n.id)} onDragEnd={() => { setDrag(null); setOver(null); }} onClick={() => nav(`/inventory/nodes/${n.id}?tab=lifecycle`)}>
                        <div className="nm" title={n.name}>{n.name}</div>
                        <div className="row" style={{ gap: 6, minWidth: 0 }} onClick={(e) => e.stopPropagation()}><TypeChip type={n.nodeType} plain /><span className="muted xs ellipsis">{n.vendor}</span></div>
                        <div className="row muted xs" style={{ gap: 6 }}><span className="ellipsis grow">{n.lob}</span><span title={`Since ${fmtDate(n.stateSince)}`}>{days(n)} d</span></div>
                        {g && <div>{g.passed ? <Badge tone="low">Gate passed</Badge> : <Badge tone="violet">{g.open} gate item{g.open === 1 ? "" : "s"} open</Badge>}</div>}
                        {last && <div className="xs muted ellipsis" title={last.short}><Icon name="ticket" size={11} /> <span className="mono">{last.number}</span> · {last.state}{last.error ? " · SN failed" : ""}</div>}
                        {NEXT_STATES[n.state].length > 0 && (
                          <div className="row wrap" style={{ gap: 4 }} onClick={(e) => e.stopPropagation()}>
                            {NEXT_STATES[n.state].map((to) => <button key={to} className="btn sm" style={{ height: 24, fontSize: 11 }} onClick={() => setMove({ node: n, to })}>→ {stateOf(to).short}</button>)}
                          </div>
                        )}
                      </div>
                    );
                  })}
                  {items.length > COL_LIMIT && <button className="btn ghost sm" onClick={() => setExpanded(all ? expanded.filter((x) => x !== s.value) : [...expanded, s.value])}>{all ? "Show fewer" : `Show ${items.length - COL_LIMIT} more`}</button>}
                  {!items.length && <div className="iv-more">No nodes</div>}
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <DataTable rows={list} columns={tcols} rowKey={(n) => n.id} onRowClick={(n) => nav(`/inventory/nodes/${n.id}?tab=lifecycle`)} initialSort={{ key: "state", dir: "asc" }} pageSize={25} />
      )}
      <div className="muted small">Recent: {nodes.flatMap((n) => n.changes.map((c) => ({ c, n }))).sort((a, b) => b.c.at.localeCompare(a.c.at)).slice(0, 3).map(({ c, n }) => `${c.number} ${n.name} (${ago(c.at)})`).join(" · ")}</div>
      {move && <TransitionModal node={nodes.find((n) => n.id === move.node.id) ?? move.node} to={move.to} open={!!move} onClose={() => setMove(null)} ctx={ctx} />}
    </div>
  );
}
