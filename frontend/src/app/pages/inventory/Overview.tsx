/** Network inventory overview (/inventory). */
import { useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { lobsSlice } from "../../data/core";
import {
  BUCKET_INFO, DUP_INFO, IN_SERVICE, STATES, cmdbSlice, coverage, duplicates, evalGate, inventoryNodesSlice, ipDecisionsSlice, needsAction, nfOf, nodeScanned,
  reconcile, scanObsSlice, scanTargetRows, stateOf,
} from "../../data/inventory";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { Card, EmptyState, Kpi, PageHeader } from "../../ui/kit";
import { TypeChip, useCopyCsv, useInvCtx } from "./common";

const STATE_COLOR: Record<string, string> = { neutral: "var(--ink-4)", info: "var(--info)", violet: "var(--violet)", low: "var(--low)", med: "var(--med)", high: "var(--high)", crit: "var(--crit)" };

export function OverviewPage() {
  const nodes = inventoryNodesSlice.use();
  const obs = scanObsSlice.use();
  const cmdb = cmdbSlice.use();
  const decisions = ipDecisionsSlice.use();
  const lobs = lobsSlice.use();
  const ctx = useInvCtx();
  const nav = useNavigate();
  const copyCsv = useCopyCsv();

  const m = useMemo(() => {
    const dups = duplicates(nodes, ctx.assetsById, decisions);
    const rec = reconcile(nodes, obs, cmdb);
    const cov = coverage(nodes);
    const byState = new Map(STATES.map((s) => [s.value, nodes.filter((n) => n.state === s.value).length]));
    const pending = nodes.filter((n) => n.state === "security_acceptance").map((n) => ({ n, g: evalGate(n, ctx.vulns, ctx.assetsById) }));
    const typeCount = new Map<string, { total: number; live: number }>();
    for (const n of nodes) { const c = typeCount.get(n.nodeType) ?? { total: 0, live: 0 }; c.total++; if (IN_SERVICE.includes(n.state)) c.live++; typeCount.set(n.nodeType, c); }
    const byType = [...typeCount.entries()].sort((a, b) => b[1].total - a[1].total);
    const oem = new Map<string, number>(); for (const n of nodes) oem.set(n.vendor, (oem.get(n.vendor) ?? 0) + 1);
    const byOem = [...oem.entries()].sort((a, b) => b[1] - a[1]).map(([vendor, count]) => ({ vendor, count }));
    const byLob = lobs.map((l) => {
      const ln = nodes.filter((n) => n.lob === l.name);
      const scope = ln.filter((n) => IN_SERVICE.includes(n.state));
      return { lob: l, total: ln.length, live: scope.length, covered: scope.filter(nodeScanned).length, other: ln.length - scope.length };
    }).filter((x) => x.total);
    const recCount = (b: string) => rec.filter((r) => r.bucket === b).length;
    return { dups, rec, cov, byState, pending, byType, byOem, byLob, recCount, open: dups.filter(needsAction) };
  }, [nodes, obs, cmdb, decisions, lobs, ctx]);

  const attention = useMemo(() => {
    const out: { icon: string; tone: string; title: string; body: string; to: string }[] = [];
    for (const g of m.open.slice(0, 4)) out.push({ icon: "hash", tone: DUP_INFO[g.kind].level === "error" ? "crit" : "med", title: `${DUP_INFO[g.kind].label}: ${g.ip}`, body: g.uses.map((u) => u.node.name).filter((v, i, a) => a.indexOf(v) === i).join(", "), to: `/inventory/ip-plan?ip=${g.ip}` });
    for (const { n } of m.pending.filter((x) => x.g.passed).slice(0, 3)) out.push({ icon: "shieldCheck", tone: "low", title: `${n.name} passed the security gate`, body: "Ready to move to Live", to: `/inventory/nodes/${n.id}?tab=gate` });
    for (const { n, g } of m.pending.filter((x) => !x.g.passed).slice(0, 3)) out.push({ icon: "shield", tone: "violet", title: `${n.name}: ${g.open} gate item${g.open === 1 ? "" : "s"} open`, body: g.items.filter((i) => i.status === "fail").map((i) => i.label).slice(0, 2).join(" · "), to: `/inventory/nodes/${n.id}?tab=gate` });
    for (const r of m.rec.filter((x) => x.bucket === "mismatch").slice(0, 3)) out.push({ icon: "alert", tone: "crit", title: `${r.node!.name}: scanner sees it at ${r.obs!.ip}`, body: `Inventory declares ${r.iface!.ip}. Update the scan IP.`, to: "/inventory/reconciliation?bucket=mismatch" });
    for (const r of m.rec.filter((x) => x.bucket === "scanner_only" && x.node).slice(0, 2)) out.push({ icon: "activity", tone: "high", title: `${r.node!.name} still answers on ${r.obs!.ip}`, body: `${stateOf(r.node!.state).label}, but the ${r.obs!.scanner} scanner saw it ${Math.max(0, Math.round((Date.now() - new Date(r.obs!.lastSeen).getTime()) / 86400000))} days ago`, to: "/inventory/reconciliation?bucket=scanner_only" });
    const sh = m.recCount("scanner_only"); if (sh) out.push({ icon: "eye", tone: "violet", title: `${sh} hosts seen by the scanner are in no inventory`, body: "Shadow assets or unknown nodes to classify", to: "/inventory/reconciliation?bucket=scanner_only" });
    const stuck = nodes.filter((n) => n.state === "integration" && Date.now() - new Date(n.stateSince).getTime() > 45 * 86400000);
    for (const n of stuck.slice(0, 2)) out.push({ icon: "clock", tone: "med", title: `${n.name} in integration for ${Math.round((Date.now() - new Date(n.stateSince).getTime()) / 86400000)} days`, body: "Pre-production nodes often run with test credentials", to: `/inventory/nodes/${n.id}` });
    return out;
  }, [m, nodes]);

  const maxType = Math.max(1, ...m.byType.map(([, c]) => c.total));
  return (
    <div className="page iv-page">
      <PageHeader title="Network inventory" actions={<>
        <button className="btn" onClick={() => copyCsv(scanTargetRows(nodes), "scan targets")}><Icon name="copy" size={16} />Copy scan targets</button>
        <button className="btn" onClick={() => nav("/inventory/nodes?new=1")}><Icon name="plus" size={16} />Add node</button>
        <button className="btn primary" onClick={() => nav("/inventory/uploads")}><Icon name="upload" size={16} />Upload inventory</button>
      </>} />

      <div className="iv-kpis">
        <Kpi value={nodes.length} label="Network elements" meta={`${m.cov.scope} in service · ${new Set(nodes.map((n) => n.nodeType)).size} node types`} icon="server" tone="accent" onClick={() => nav("/inventory/nodes")} />
        <Kpi value={`${m.cov.pct}%`} label="Scan coverage" meta={`${m.cov.covered} of ${m.cov.scope} in-service nodes seen by the VA scanner in 30 days`} icon="target" tone={m.cov.pct >= 95 ? "low" : m.cov.pct >= 85 ? "med" : "crit"} onClick={() => nav("/inventory/reconciliation?bucket=oem_only")} />
        <Kpi value={m.open.length} label="IP conflicts to review" meta={`${m.dups.length} shared addresses in total`} icon="hash" tone={m.open.length ? "crit" : "low"} onClick={() => nav("/inventory/ip-plan")} />
        <Kpi value={m.recCount("mismatch") + m.recCount("oem_only") + m.recCount("scanner_only")} label="OEM vs scanner mismatches" meta={`${m.recCount("mismatch")} IP mismatch · ${m.recCount("oem_only")} OEM-only · ${m.recCount("scanner_only")} scanner-only`} icon="columns" tone="high" onClick={() => nav("/inventory/reconciliation")} />
        <Kpi value={m.pending.length} label="Pending go-live gate" meta={`${m.pending.filter((x) => x.g.passed).length} ready · ${m.pending.filter((x) => !x.g.passed).length} with open items`} icon="shieldCheck" tone="violet" onClick={() => nav("/inventory/lifecycle?state=security_acceptance")} />
        <Kpi value={m.byState.get("decom_requested") ?? 0} label="Decommissions pending" meta={`${m.byState.get("non_live") ?? 0} non-live · ${m.byState.get("archived") ?? 0} archived`} icon="archive" tone="high" onClick={() => nav("/inventory/nodes?state=decom_requested")} />
      </div>

      <Card title="Lifecycle" sub="New node to go-live to non-live. Click a stage to see its nodes." actions={<button className="btn sm" onClick={() => nav("/inventory/lifecycle")}>Open board</button>}>
        <div className="iv-strip">
          {STATES.map((s) => (
            <button key={s.value} className="iv-strip-step" title={s.hint} onClick={() => nav(`/inventory/nodes?state=${s.value}`)}>
              <span className="bar" style={{ background: STATE_COLOR[s.tone] }} />
              <span className="v">{m.byState.get(s.value) ?? 0}</span>
              <span className="l">{s.label}</span>
            </button>
          ))}
        </div>
      </Card>

      <div className="grid g3">
        <Card title="Nodes by node type" sub="Hover a type for what it does; bar = in service">
          <div className="iv-bars" style={{ maxHeight: 340, overflowY: "auto" }}>
            {m.byType.slice(0, 16).map(([t, c]) => (
              <div key={t} className="iv-bar-row" onClick={() => nav(`/inventory/nodes?type=${encodeURIComponent(t)}`)}>
                <span className="ellipsis" onClick={(e) => e.stopPropagation()}>{nfOf(t) ? <TypeChip type={t} plain /> : t}</span>
                <span className="iv-bar-track"><div style={{ width: `${(c.live / maxType) * 100}%`, background: "var(--accent)" }} /><div style={{ width: `${((c.total - c.live) / maxType) * 100}%`, background: "var(--line-2)" }} /></span>
                <span className="mono small num" style={{ textAlign: "right" }}>{c.total}</span>
              </div>
            ))}
          </div>
        </Card>
        <Card title="Nodes by OEM" sub="Vendor equipment in the inventory">
          <div style={{ height: 320 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={m.byOem} layout="vertical" margin={{ top: 4, right: 16, left: 0, bottom: 0 }}>
                <CartesianGrid horizontal={false} />
                <XAxis type="number" allowDecimals={false} tickLine={false} axisLine={false} />
                <YAxis type="category" dataKey="vendor" width={110} tickLine={false} axisLine={false} interval={0} tick={OemTick} />
                <Tooltip cursor={{ fill: "var(--surface-2)" }} contentStyle={{ color: "var(--ink)" }} />
                <Bar dataKey="count" name="Nodes" fill="var(--violet)" radius={[0, 6, 6, 0]} barSize={14} onClick={(d: { vendor?: string }) => d?.vendor && nav(`/inventory/nodes?oem=${encodeURIComponent(d.vendor)}`)} style={{ cursor: "pointer" }} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="By line of business" sub="Scan coverage of in-service nodes">
          <div className="col" style={{ gap: 14 }}>
            {m.byLob.map((x) => {
              const pct = x.live ? Math.round((x.covered / x.live) * 100) : 100;
              return (
                <div key={x.lob.id} className="col" style={{ gap: 6, cursor: "pointer" }} onClick={() => nav(`/inventory/nodes?lob=${encodeURIComponent(x.lob.name)}`)}>
                  <div className="row"><span className="status-dot" style={{ background: x.lob.color }} /><span className="strong grow ellipsis">{x.lob.name}</span><span className="muted small">{x.total} nodes</span></div>
                  <div className="iv-bar-track" style={{ height: 8 }}><div style={{ width: `${pct}%`, background: pct >= 95 ? "var(--low)" : pct >= 85 ? "var(--med)" : "var(--crit)" }} /></div>
                  <div className="row muted xs"><span>{x.covered}/{x.live} in service scanned</span><span className="spacer" /><span className="mono">{pct}%</span>{x.other > 0 && <span>· {x.other} not in service</span>}</div>
                </div>
              );
            })}
          </div>
        </Card>
      </div>

      <div className="grid g2">
        <Card title="Needs attention" sub="Conflicts, gate decisions and scanner gaps">
          {attention.length === 0 ? <EmptyState icon="checkCircle" title="Nothing needs attention" body="Every IP is explained and every in-service node is scanned." /> : (
            <div className="col" style={{ gap: 0 }}>
              {attention.slice(0, 10).map((a, i) => (
                <div key={i} className="list-row" onClick={() => nav(a.to)}>
                  <span className={`kpi-ico iv-att tone-${a.tone}`} style={{ width: 30, height: 30, borderRadius: 9, display: "grid", placeItems: "center", flex: "none" }}><Icon name={a.icon} size={15} /></span>
                  <div className="grow"><div className="strong ellipsis">{a.title}</div><div className="muted small ellipsis">{a.body}</div></div>
                  <Icon name="chevronRight" size={16} />
                </div>
              ))}
            </div>
          )}
        </Card>
        <Card title="Reconciliation at a glance" sub="OEM inventory vs VA scanner vs CMDB" actions={<button className="btn sm" onClick={() => nav("/inventory/reconciliation")}>Reconcile</button>}>
          <div className="col" style={{ gap: 12 }}>
            {(["matched", "mismatch", "oem_only", "scanner_only"] as const).map((b) => {
              const c = m.recCount(b); const tot = Math.max(1, m.rec.length);
              return (
                <div key={b} className="iv-bar-row" style={{ gridTemplateColumns: "130px minmax(0,1fr) 44px" }} onClick={() => nav(`/inventory/reconciliation?bucket=${b}`)} title={BUCKET_INFO[b].explain}>
                  <span className={`badge tone-${BUCKET_INFO[b].tone}`} style={{ justifySelf: "start" }}>{BUCKET_INFO[b].label}</span>
                  <span className="iv-bar-track"><div style={{ width: `${(c / tot) * 100}%`, background: `var(--${BUCKET_INFO[b].tone === "violet" ? "violet" : BUCKET_INFO[b].tone})` }} /></span>
                  <span className="mono small num" style={{ textAlign: "right" }}>{c}</span>
                </div>
              );
            })}
            <div className="muted small">{cmdb.length} ServiceNow CIs · {nodes.filter((n) => !n.snowCi && n.state !== "planned").length} delivered nodes without a CMDB CI · {obs.length} scanner observations</div>
          </div>
        </Card>
      </div>
    </div>
  );
}

/** Y-axis tick for the OEM chart: company icon and name. */
function OemTick({ x, y, payload }: { x?: number; y?: number; payload?: { value: string } }) {
  const v = payload?.value ?? "";
  return (
    <foreignObject x={(x ?? 0) - 106} y={(y ?? 0) - 10} width={102} height={20}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "flex-end", gap: 5, height: 20, fontSize: 12, color: "var(--ink-3)", whiteSpace: "nowrap", overflow: "hidden" }} title={v}>
        <BrandIcon name={v} size={14} /><span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{v}</span>
      </div>
    </foreignObject>
  );
}
