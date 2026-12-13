/** Node detail (/inventory/nodes/:nodeId): summary, interfaces & IPs, vulnerabilities, lifecycle, gate, history. */
import { useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ago, assetsSlice, fmtDate, fmtRisk, logActivity, riskPct, useScoredVulns, vulnsSlice, type Asset } from "../../data/core";
import { CRIT_LEVELS, critLabel } from "../../data/governance";
import {
  DUP_INFO, GATE_ITEMS, NEXT_STATES, NODE_CRIT_SOURCE_LABEL, PLANE_LABEL, SCAN_SCOPE, STATES, cmdbSlice, duplicates, evalGate, inventoryNodesSlice, ipDecisionsSlice,
  nfOf, nodeEvent, patchNode, recentlyScanned, scanIpOf, scanObsSlice, scanTargetRows, scannerFor, stateOf,
  type ChangeRequest, type GateKey, type LifecycleState, type NetworkNode, type NodeInterface,
} from "../../data/inventory";
import { Icon } from "../../ui/icons";
import { BrandIcon, hasBrand } from "../../ui/brands";
import { SendEmailModal } from "../../components/SendEmailModal";
import { AssetDrawer } from "../../components/AssetDrawer";
import { VulnDrawer } from "../../components/VulnDrawer";
import {
  Badge, Callout, Card, ConfirmDialog, CvssPill, EmptyState, Field, Menu, Modal, PageHeader, SearchInput, Select, SeverityBadge, Tabs, useToast,
} from "../../ui/kit";
import {
  CritBadge, GateList, InterfaceModal, NfCard, OemRequestModal, VendorChip, PlaneTag, SourceTag, StateBadge, TransitionModal, TypeChip, shortName, useCopyCsv, useInvCtx, useMe,
} from "./common";

type Tab = "summary" | "ips" | "vulns" | "lifecycle" | "gate" | "history";

export function NodeDetailPage() {
  const { nodeId } = useParams();
  const nodes = inventoryNodesSlice.use();
  const node = nodes.find((n) => n.id === nodeId);
  const nav = useNavigate();
  if (!node) {
    return (
      <div className="page iv-page">
        <PageHeader title="Node not found" crumbs={[{ label: "Network inventory", to: "/inventory" }, { label: "Nodes", to: "/inventory/nodes" }]} />
        <EmptyState icon="server" title="This node is not in the inventory" body="It may have been deleted or the link is out of date." action={<button className="btn primary" onClick={() => nav("/inventory/nodes")}>Back to nodes</button>} />
      </div>
    );
  }
  return <NodeDetail node={node} nodes={nodes} />;
}

function NodeDetail({ node, nodes }: { node: NetworkNode; nodes: NetworkNode[] }) {
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") as Tab) || "summary";
  const setTab = (t: Tab) => { const p = new URLSearchParams(sp); p.set("tab", t); setSp(p, { replace: true }); };
  const ctx = useInvCtx();
  const me = useMe();
  const toast = useToast();
  const nav = useNavigate();
  const copyCsv = useCopyCsv();
  const decisions = ipDecisionsSlice.use();
  const scored = useScoredVulns();
  const [moveTo, setMoveTo] = useState<LifecycleState | null>(null);
  const [editing, setEditing] = useState(false);
  const [oemReq, setOemReq] = useState(false);
  const [email, setEmail] = useState<null | "oem" | "owner">(null);
  const [del, setDel] = useState(false);

  const crit = ctx.crit(node);
  const gate = useMemo(() => evalGate(node, ctx.vulns, ctx.assetsById), [node, ctx]);
  const dupByIp = useMemo(() => {
    const m = new Map<string, ReturnType<typeof duplicates>[number]>();
    for (const g of duplicates(nodes, ctx.assetsById, decisions)) if (g.uses.some((u) => u.node.id === node.id)) m.set(g.ip, g);
    return m;
  }, [nodes, ctx.assetsById, decisions, node.id]);
  const ids = new Set(node.assetIds);
  const vulns = scored.filter((v) => v.assetIds.some((a) => ids.has(a)));
  const openVulns = vulns.filter((v) => v.status !== "resolved");
  const next = NEXT_STATES[node.state];
  const forward = (s: LifecycleState) => STATES.findIndex((x) => x.value === s) > STATES.findIndex((x) => x.value === node.state);

  return (
    <div className="page iv-page">
      <PageHeader title={node.name} crumbs={[{ label: "Network inventory", to: "/inventory" }, { label: "Nodes", to: "/inventory/nodes" }]} actions={<>
        {next.slice(0, 2).map((s) => (
          <button key={s} className={`btn ${forward(s) && s !== "non_live" && s !== "archived" ? "primary" : ""}`} onClick={() => setMoveTo(s)}>
            {forward(s) ? <Icon name="arrowRight" size={15} /> : <Icon name="arrowLeft" size={15} />}{stateOf(s).short}
          </button>
        ))}
        <button className="btn" onClick={() => setEmail("owner")}><Icon name="mail" size={15} /> Send email</button>
        <Menu items={[
          { label: "Edit node", icon: "pencil", onClick: () => setEditing(true) },
          { label: "Copy scan targets", icon: "copy", onClick: () => copyCsv(scanTargetRows([node]), "scan targets") },
          { label: "Request OEM correction", icon: "mail", onClick: () => setOemReq(true) },
          { label: `Email ${node.vendor} support`, icon: "send", onClick: () => setEmail("oem") },
          { label: "Open in assets", icon: "server", disabled: !node.assetIds.length, onClick: () => nav(`/assets?id=${node.assetIds[0]}`) },
          { sep: true, label: "" },
          { label: "Delete node", icon: "trash", danger: true, onClick: () => setDel(true) },
        ]} />
      </>} />

      <div className="card pad iv-hero">
        <div className={`iv-hero-ico${hasBrand(node.vendor) ? " brand" : ""}`}>{hasBrand(node.vendor) ? <BrandIcon name={node.vendor} size={30} title={node.vendor} /> : <Icon name="server" size={24} />}</div>
        <div className="grow" style={{ minWidth: 0 }}>
          <div className="row wrap" style={{ gap: 10 }}>
            <h1>{node.name}</h1><StateBadge state={node.state} /><CritBadge crit={crit} />
            {gate.passed || !SCAN_SCOPE.includes(node.state) ? null : node.state === "security_acceptance" && <Badge tone="violet">{gate.open} gate item{gate.open === 1 ? "" : "s"} open</Badge>}
            {[...dupByIp.values()].some((g) => DUP_INFO[g.kind].level === "error" && !g.decision) && <Badge tone="crit">IP conflict</Badge>}
          </div>
          <div className="row wrap muted" style={{ gap: 8, marginTop: 6 }}>
            <TypeChip type={node.nodeType} /><span>·</span><span className="row" style={{ gap: 6, display: "inline-flex" }}><BrandIcon name={node.vendor} size={14} />{node.vendor} {node.model}</span><span>·</span><span className="mono small">{node.swRelease}</span><span>·</span><span>{node.lob}</span><span>·</span><span>{node.site}</span>
          </div>
        </div>
      </div>

      <Tabs value={tab} onChange={setTab} tabs={[
        { value: "summary", label: "Summary" },
        { value: "ips", label: "Interfaces & IPs", count: node.interfaces.length },
        { value: "vulns", label: "Vulnerabilities", count: openVulns.length },
        { value: "lifecycle", label: "Lifecycle & changes", count: node.changes.length },
        { value: "gate", label: "Security gate", count: gate.open || undefined },
        { value: "history", label: "History" },
      ]} />

      {tab === "summary" && <Summary node={node} crit={crit} gate={gate} openVulns={openVulns.length} dupCount={dupByIp.size} onTab={setTab} />}
      {tab === "ips" && <Interfaces node={node} dupByIp={dupByIp} />}
      {tab === "vulns" && <Vulns node={node} vulns={vulns} />}
      {tab === "lifecycle" && <Lifecycle node={node} onMove={setMoveTo} />}
      {tab === "gate" && (
        <div className="col" style={{ gap: 16 }}>
          {node.state === "security_acceptance" && (gate.passed
            ? <Callout tone="ok" icon="shieldCheck" title="Security gate passed">Every check is green. Moving to Live raises the go-live change in ServiceNow.<div style={{ marginTop: 8 }}><button className="btn primary sm" onClick={() => setMoveTo("live")}>Move to Live</button></div></Callout>
            : <Callout tone="warn" icon="shield" title={`${gate.open} item${gate.open === 1 ? "" : "s"} block go-live`}>Fix them, sign them off with evidence, or override with a justification when moving to Live.</Callout>)}
          {node.gateOverride && <Callout tone="warn" icon="alert" title={`Gate overridden by ${shortName(node.gateOverride.by)} on ${fmtDate(node.gateOverride.at)}`}>{node.gateOverride.justification}</Callout>}
          <Card title="Go-live security acceptance" sub="Automatic checks read the scanner, the linked assets and the node's release; checklist items are signed off by the integration lead">
            <GateList items={gate.items} onToggle={(key: GateKey, done) => {
              patchNode(node.id, (n) => ({ ...n, gate: { ...n.gate, [key]: done ? { done: true, by: me, at: new Date().toISOString() } : { done: false } }, history: [nodeEvent(`${done ? "Signed off" : "Withdrew sign-off for"} "${GATE_ITEMS.find((g) => g.key === key)!.label}"`, "gate", me), ...n.history] }));
              toast(done ? "Signed off" : "Sign-off withdrawn");
            }} />
          </Card>
        </div>
      )}
      {tab === "history" && (
        <Card title="History" sub="Every change to this record">
          <div className="iv-timeline">
            {node.history.map((e) => (
              <div key={e.id} className="iv-tl-item"><span className={`iv-tl-dot ${e.kind}`} /><div style={{ minWidth: 0 }}><div style={{ overflowWrap: "anywhere" }}>{e.text}</div><div className="muted xs">{e.actor === "system" ? "System" : shortName(e.actor)}</div></div><span className="muted xs" title={fmtDate(e.at)}>{ago(e.at)}</span></div>
            ))}
            {!node.history.length && <EmptyState icon="clock" title="No history yet" />}
          </div>
        </Card>
      )}

      <TransitionModal node={node} to={moveTo} open={!!moveTo} onClose={() => setMoveTo(null)} ctx={ctx} />
      <EditNodeModal node={node} open={editing} onClose={() => setEditing(false)} />
      <OemRequestModal nodes={[node]} open={oemReq} onClose={() => setOemReq(false)} />
      <SendEmailModal open={!!email} onClose={() => setEmail(null)} context={{ kind: "node", id: node.id }} defaultTo={email === "oem" ? [node.oemEmail].filter(Boolean) : [node.ownerEmail].filter(Boolean)} />
      <ConfirmDialog open={del} onClose={() => setDel(false)} danger title={`Delete ${node.name}?`} confirmLabel="Delete node"
        body={<>The inventory record, its {node.interfaces.length} interfaces and history are removed. Linked assets and vulnerabilities are not touched. Prefer moving the node to Non-live or Archived to keep an audit trail.</>}
        onConfirm={() => { inventoryNodesSlice.set((l) => l.filter((n) => n.id !== node.id)); logActivity(`deleted network element ${node.name} from the inventory`, me); toast(`${node.name} deleted`); nav("/inventory/nodes"); }} />
    </div>
  );
}

/* ================================================================== summary */
function Summary({ node, crit, gate, openVulns, dupCount, onTab }: { node: NetworkNode; crit: ReturnType<ReturnType<typeof useInvCtx>["crit"]>; gate: ReturnType<typeof evalGate>; openVulns: number; dupCount: number; onTab: (t: Tab) => void }) {
  const assets = assetsSlice.use();
  const cmdb = cmdbSlice.use();
  const me = useMe();
  const toast = useToast();
  const [assetId, setAssetId] = useState<string | null>(null);
  const [linking, setLinking] = useState(false);
  const linked = node.assetIds.map((id) => assets.find((a) => a.id === id)).filter(Boolean) as Asset[];
  const ci = node.snowCi ? cmdb.find((c) => c.sysId === node.snowCi) : undefined;
  const sc = scannerFor(node.lob);
  const targets = node.interfaces.filter((i) => i.scanTarget && i.plane !== "li");
  const fact = (k: string, v: React.ReactNode, title?: string) => <div className="iv-fact"><div className="k">{k}</div><div className="v" title={title ?? (typeof v === "string" ? v : undefined)}>{v || <span className="faint">—</span>}</div></div>;
  return (
    <div className="grid" style={{ gridTemplateColumns: "minmax(0, 2fr) minmax(0, 1fr)" }}>
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <Card title="Network element">
          <div className="iv-facts">
            {fact("Hostname", <span className="mono">{node.hostname}</span>, node.hostname)}
            {fact("Serial", <span className="mono">{node.serial}</span>, node.serial)}
            {fact("Node type", <TypeChip type={node.nodeType} plain />)}
            {fact("OEM / vendor", <VendorChip vendor={node.vendor} />, node.vendor)}
            {fact("Model", node.model)}
            {fact("Software release", <span className="mono">{node.swRelease}{node.recommendedRelease && node.recommendedRelease !== node.swRelease && <span className="iv-warnc"> → {node.recommendedRelease}</span>}</span>)}
            {fact("Line of business", node.lob)}
            {fact("Site", node.site)}
            {fact("Data centre", node.dataCenter)}
            {fact("Region / circle", `${node.region} · ${node.circle}`)}
            {fact("PLMN (MCC-MNC)", <span className="mono">{node.plmn}</span>)}
            {fact("Cluster / pool", node.cluster)}
            {fact("Virtualization", node.virtualization === "PNF" ? "PNF (physical)" : `${node.virtualization}${node.kvmHost ? ` on ${node.kvmHost}` : ""}`)}
            {fact("Owner team", node.ownerTeam)}
            {fact("Owner", shortName(node.ownerEmail))}
            {fact("OEM support", node.oemContact, `${node.oemContact} <${node.oemEmail}>`)}
          </div>
        </Card>
        <Card title="Linked assets" sub="Scanner / EDR assets that represent this node. Linked by identity, never by IP." actions={<button className="btn sm" onClick={() => setLinking(true)}><Icon name="link" size={14} />Link asset</button>}>
          {linked.length === 0 ? <EmptyState icon="link" title="No linked asset" body="Nodes before integration usually have none. Link the asset once the VA scanner or EDR reports it." /> : (
            <div className="col" style={{ gap: 0 }}>
              {linked.map((a) => (
                <div key={a.id} className="list-row" onClick={() => setAssetId(a.id)}>
                  <Icon name="server" size={16} />
                  <div className="grow"><div className="strong ellipsis">{a.displayName}</div><div className="muted xs ellipsis">{a.ip} · {a.hostType ?? a.kind} · {a.osVersion ?? a.os} · seen {ago(a.lastSeen)}</div></div>
                  {a.edrInstalled ? <Badge tone="low">EDR</Badge> : <Badge tone="neutral">No EDR</Badge>}
                  <button className="btn sm ghost" onClick={(e) => { e.stopPropagation(); patchNode(node.id, (n) => ({ ...n, assetIds: n.assetIds.filter((x) => x !== a.id), history: [nodeEvent(`Unlinked asset ${a.displayName}`, "edit", me), ...n.history] })); toast("Asset unlinked"); }}>Unlink</button>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
      <div className="col" style={{ gap: 16, minWidth: 0 }}>
        <Card title="Criticality">
          <div className="col" style={{ gap: 8 }}>
            <CritBadge crit={crit} compact />
            <div className="small" style={{ color: "var(--ink-2)" }}>Source: <b>{NODE_CRIT_SOURCE_LABEL[crit.source]}</b>{crit.classified ? <> — registry type <b>{crit.registryName}</b>{crit.def ? ` (${crit.def.lob})` : ""}</> : null}.</div>
            {!crit.classified && <Callout tone="warn" icon="info">The node type <b>{crit.registryName}</b> is not in the node type registry yet; it scores with the {crit.source === "lob-default" ? `${node.lob} LOB default` : "fallback level"}. Telco catalog suggests level {crit.catalogLevel ?? "—"}. <Link className="link" to="/configure/node-types">Classify it</Link></Callout>}
            {node.critPin && node.critNote && <div className="muted small">Pinned: {node.critNote}</div>}
          </div>
        </Card>
        <Card title="Scanning" sub={`${sc.scanner} · repository ${sc.repository}`}>
          <div className="col" style={{ gap: 6 }}>
            {targets.length === 0 && <div className="muted small">No scan target. Mark the OAM interface as the scan IP.</div>}
            {targets.map((i) => (
              <div key={i.id} className="row" style={{ gap: 8 }}>
                <span className="mono small grow ellipsis" title={i.label}>{scanIpOf(i)}{i.scanIp && <span className="faint"> (declared {i.ip})</span>}</span>
                {recentlyScanned(i) ? <Badge tone="low">{ago(i.lastScanned)}</Badge> : <Badge tone={SCAN_SCOPE.includes(node.state) ? "crit" : "neutral"}>{i.lastScanned ? `stale ${ago(i.lastScanned)}` : "never"}</Badge>}
              </div>
            ))}
            {!SCAN_SCOPE.includes(node.state) && <div className="muted xs">{stateOf(node.state).label}: not in the scan target list.</div>}
            <div className="row" style={{ marginTop: 4 }}><button className="btn sm" onClick={() => onTab("ips")}>Interfaces ({node.interfaces.length})</button>{dupCount > 0 && <Badge tone="med">{dupCount} shared IP{dupCount === 1 ? "" : "s"}</Badge>}</div>
          </div>
        </Card>
        <Card title="Status">
          <div className="kv">
            <dt>Lifecycle</dt><dd><StateBadge state={node.state} /> <span className="muted small">since {fmtDate(node.stateSince)}</span></dd>
            <dt>Security gate</dt><dd>{gate.passed ? <Badge tone="low">Passed</Badge> : <button className="link" onClick={() => onTab("gate")}>{gate.open} open</button>}{node.gateOverride && <Badge tone="high">Overridden</Badge>}</dd>
            <dt>Open vulns</dt><dd><button className="link" onClick={() => onTab("vulns")}>{openVulns}</button></dd>
            <dt>ServiceNow CI</dt><dd className="mono small">{node.snowCi ? <>{node.snowCi.slice(0, 12)}… {ci ? <Badge tone={ci.operationalStatus === "Operational" ? "low" : "neutral"}>{ci.operationalStatus}</Badge> : <Badge tone="crit">CI not found</Badge>}</> : <span className="faint">Not registered</span>}</dd>
            <dt>Last change</dt><dd className="mono small">{node.changes.slice(-1)[0]?.number ?? "—"}</dd>
          </div>
        </Card>
        {nfOf(node.nodeType) && <Card title="Telco reference"><NfCard type={node.nodeType} /></Card>}
      </div>
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
      <LinkAssetModal node={node} open={linking} onClose={() => setLinking(false)} />
    </div>
  );
}

function LinkAssetModal({ node, open, onClose }: { node: NetworkNode; open: boolean; onClose: () => void }) {
  const assets = assetsSlice.use();
  const me = useMe();
  const toast = useToast();
  const [q, setQ] = useState(node.hostname);
  const ql = q.trim().toLowerCase();
  const list = assets.filter((a) => a.class === "UnifiedDevice" && !node.assetIds.includes(a.id) && (!ql || [a.displayName, a.hostname ?? "", a.ip ?? "", a.deviceId ?? ""].some((v) => v.toLowerCase().includes(ql)))).slice(0, 40);
  return (
    <Modal open={open} onClose={onClose} title={`Link an asset to ${node.name}`} footer={<><span className="muted small">Same IP does not mean same node: check hostname and serial.</span><div className="spacer" /><button className="btn" onClick={onClose}>Done</button></>}>
      <SearchInput value={q} onChange={setQ} placeholder="Hostname, IP, device id…" style={{ width: "100%" }} autoFocus />
      <div className="col" style={{ gap: 0, maxHeight: 360, overflowY: "auto" }}>
        {list.map((a) => (
          <div key={a.id} className="list-row" onClick={() => { patchNode(node.id, (n) => ({ ...n, assetIds: [...n.assetIds, a.id], history: [nodeEvent(`Linked asset ${a.displayName} (${a.ip})`, "edit", me), ...n.history] })); toast(`Linked ${a.displayName}`); }}>
            <Icon name="server" size={16} /><div className="grow"><div className="strong ellipsis">{a.displayName}</div><div className="muted xs ellipsis">{a.lob} · {a.ip} · {a.nodeType ?? a.kind} · {a.oem ?? ""}</div></div><Icon name="plus" size={16} />
          </div>
        ))}
        {!list.length && <EmptyState title="No matching device" />}
      </div>
    </Modal>
  );
}

/* ================================================================== interfaces */
function Interfaces({ node, dupByIp }: { node: NetworkNode; dupByIp: Map<string, ReturnType<typeof duplicates>[number]> }) {
  const me = useMe();
  const toast = useToast();
  const obs = scanObsSlice.use();
  const [edit, setEdit] = useState<NodeInterface | "new" | null>(null);
  const [rm, setRm] = useState<NodeInterface | null>(null);
  const planes = [...new Set(node.interfaces.map((i) => i.plane))];
  const sc = scannerFor(node.lob);
  const setTarget = (i: NodeInterface, on: boolean) => {
    patchNode(node.id, (n) => ({ ...n, interfaces: n.interfaces.map((x) => (x.id === i.id ? { ...x, scanTarget: on } : x)), history: [nodeEvent(`${on ? "Marked" : "Unmarked"} ${i.ip} (${i.label}) as a scan target`, "ip", me), ...n.history] }));
    toast(on ? `${i.ip} is now a scan target` : `${i.ip} removed from scan targets`);
  };
  const noOam = !node.interfaces.some((i) => i.plane === "oam");
  const sigOnly = node.interfaces.some((i) => i.plane === "signalling" && i.scanTarget) && !node.interfaces.some((i) => i.plane === "oam" && i.scanTarget);
  return (
    <div className="col" style={{ gap: 12 }}>
      {(noOam || sigOnly) && <Callout tone="warn" icon="alert" title={noOam ? "No OAM address" : "Scanner targets a signalling address"}>Signalling interfaces (SCTP, Diameter, GTP) do not answer the VA scanner's TCP probes. Scan the OAM address, or set the scan IP to the NAT'd management address.</Callout>}
      <Card title="Interfaces & IPs" sub={`${node.interfaces.length} addresses on ${planes.length} planes · scanned by ${sc.scanner} (${sc.repository})`} actions={<button className="btn sm primary" onClick={() => setEdit("new")}><Icon name="plus" size={14} />Add interface</button>}>
        <div className="tbl-wrap" style={{ margin: "0 -20px -18px", borderTop: "1px solid var(--line)" }}>
          <table className="tbl">
            <thead><tr><th>Declared IP</th><th>Plane</th><th>Interface</th><th>VRF / VLAN</th><th>Source</th><th>Scan IP</th><th>Last seen by scanner</th><th>Shared</th><th style={{ textAlign: "right" }}>Actions</th></tr></thead>
            <tbody>
              {node.interfaces.map((i) => {
                const g = dupByIp.get(i.ip);
                const seen = obs.find((o) => o.ip === scanIpOf(i) && o.lob === node.lob);
                return (
                  <tr key={i.id}>
                    <td className="mono" title={i.note}>{i.ip}{i.note && <span className="faint" style={{ marginLeft: 4 }}><Icon name="info" size={12} /></span>}</td>
                    <td><PlaneTag plane={i.plane} /></td>
                    <td><span className="ellipsis" style={{ maxWidth: 180, display: "inline-block", verticalAlign: "middle" }} title={i.label}>{i.label}</span></td>
                    <td className="mono small">{i.vrf}{i.vlan ? <span className="faint"> / {i.vlan}</span> : null}</td>
                    <td><SourceTag source={i.source} /></td>
                    <td>{i.plane === "li" ? <span className="badge tone-crit"><Icon name="lock" size={11} />Restricted</span> : i.scanTarget ? <span className="mono small">{scanIpOf(i)}{i.scanIp && <span className="badge tone-info" style={{ marginLeft: 6 }}>NAT/override</span>}</span> : <span className="faint small">Not a target</span>}</td>
                    <td>{i.lastScanned ? <span className={recentlyScanned(i) ? "small" : "small iv-warnc"} title={seen ? `${seen.scanner} · ${seen.repository}` : undefined}>{ago(i.lastScanned)}</span> : <span className="faint small">{i.scanTarget ? "Never" : "—"}</span>}</td>
                    <td>{g ? <Link to={`/inventory/ip-plan?ip=${g.ip}`} title={DUP_INFO[g.kind].explain}><span className={`badge tone-${g.decision ? "low" : DUP_INFO[g.kind].tone}`}>{g.decision ? "Reviewed" : DUP_INFO[g.kind].label}</span></Link> : <span className="faint small">—</span>}</td>
                    <td style={{ textAlign: "right" }}>
                      <span className="row" style={{ gap: 4, justifyContent: "flex-end" }}>
                        {i.plane !== "li" && <button className="btn sm" onClick={() => setTarget(i, !i.scanTarget)} title={i.scanTarget ? "Remove from the scan target list" : "Add this address to the scan target list"}>{i.scanTarget ? "Unmark" : "Mark scan IP"}</button>}
                        <button className="icon-btn sm" title="Edit" onClick={() => setEdit(i)}><Icon name="pencil" size={14} /></button>
                        <button className="icon-btn sm" title="Remove" onClick={() => setRm(i)}><Icon name="trash" size={14} /></button>
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!node.interfaces.length && <EmptyState icon="hash" title="No interfaces" body="Add the OAM address first; it is what the VA scanner targets." />}
        </div>
      </Card>
      <div className="muted small">Planes: {planes.map((p) => PLANE_LABEL[p]).join(" · ")}. One node type has many IPs; only interfaces marked as scan targets go to the VA scanner, at their scan IP.</div>
      <InterfaceModal node={node} iface={edit && edit !== "new" ? edit : undefined} open={!!edit} onClose={() => setEdit(null)} />
      <ConfirmDialog open={!!rm} onClose={() => setRm(null)} danger title="Remove interface?" confirmLabel="Remove" body={rm ? <>Remove {rm.ip} ({rm.label}) from {node.name}?</> : null}
        onConfirm={() => { if (!rm) return; patchNode(node.id, (n) => ({ ...n, interfaces: n.interfaces.filter((x) => x.id !== rm.id), history: [nodeEvent(`Removed interface ${rm.label} ${rm.ip}`, "ip", me), ...n.history] })); toast("Interface removed"); }} />
    </div>
  );
}

/* ================================================================== vulnerabilities */
function Vulns({ node, vulns }: { node: NetworkNode; vulns: ReturnType<typeof useScoredVulns> }) {
  const me = useMe();
  const toast = useToast();
  const assets = assetsSlice.use();
  const nodes = inventoryNodesSlice.use();
  const [open, setOpen] = useState<string | null>(null);
  const [show, setShow] = useState<"open" | "all">("open");
  const [confirm, setConfirm] = useState(false);
  const outOfScope = node.state === "non_live" || node.state === "archived";
  const name = (id: string) => assets.find((a) => a.id === id)?.displayName ?? id;
  const list = (show === "open" ? vulns.filter((v) => v.status !== "resolved") : vulns).slice().sort((a, b) => b.score.risk - a.score.risk);
  // findings whose every affected asset belongs to a non-live node can be closed with the decommission
  const offline = new Set(nodes.filter((n) => n.state === "non_live" || n.state === "archived").flatMap((n) => n.assetIds));
  const closable = vulns.filter((v) => v.status !== "resolved" && v.assetIds.every((a) => offline.has(a)));
  const risk = vulns.filter((v) => v.status !== "resolved").reduce((m, v) => Math.max(m, v.score.risk), 0);
  if (!node.assetIds.length) return <EmptyState icon="bug" title="No linked asset" body="Vulnerabilities are read from the assets linked to this node. Link the scanner asset on the Summary tab." />;
  return (
    <div className="col" style={{ gap: 12 }}>
      {outOfScope && (
        <Callout tone="info" icon="archive" title="Out of scope: node is non-live">
          Findings on this node are reported as out of scope and its scan IPs are no longer scanned.
          {closable.length > 0 && <div style={{ marginTop: 8 }}><button className="btn sm" onClick={() => setConfirm(true)}>Resolve {closable.length} finding{closable.length === 1 ? "" : "s"} as mitigated (decommissioned)</button></div>}
          {node.vulnScope && <div className="muted small" style={{ marginTop: 6 }}>Resolved by {shortName(node.vulnScope.by)} on {fmtDate(node.vulnScope.outOfScopeAt)}</div>}
        </Callout>
      )}
      <Card title="Vulnerabilities on linked assets" sub={`${vulns.filter((v) => v.status !== "resolved").length} open · highest risk ${riskPct(risk)}/100`} actions={<div className="seg sm">{(["open", "all"] as const).map((s) => <button key={s} className={show === s ? "on" : ""} onClick={() => setShow(s)}>{s === "open" ? "Open" : "All"}</button>)}</div>}>
        <div className="tbl-wrap" style={{ margin: "0 -20px -18px", borderTop: "1px solid var(--line)", maxHeight: 520 }}>
          <table className="tbl">
            <thead><tr><th>Vulnerability</th><th>Severity</th><th>CVSS</th><th>Risk</th><th>KEV</th><th>Asset</th><th>Status</th></tr></thead>
            <tbody>
              {list.map((v) => (
                <tr key={v.id} className="clickable" onClick={() => setOpen(v.id)}>
                  <td style={{ maxWidth: 360 }}><div className="strong ellipsis" title={v.title}>{v.title}</div><div className="muted xs mono">{v.cve}</div></td>
                  <td><SeverityBadge severity={v.severity} /></td>
                  <td><CvssPill score={v.cvss} /></td>
                  <td><span className="mono strong" title="Risk out of 100">{fmtRisk(v.score.risk)}</span></td>
                  <td>{v.kev ? <Badge tone="crit">KEV</Badge> : <span className="faint">—</span>}</td>
                  <td className="small ellipsis" style={{ maxWidth: 160 }}>{v.assetIds.filter((a) => node.assetIds.includes(a)).map(name).join(", ")}</td>
                  <td>{v.status === "resolved" ? <Badge tone="low">Resolved</Badge> : outOfScope ? <Badge tone="neutral">Out of scope</Badge> : <Badge tone={v.status === "in_progress" ? "info" : "neutral"}>{v.status === "in_progress" ? "In progress" : "Open"}</Badge>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!list.length && <EmptyState icon="checkCircle" title="No open vulnerabilities" body="The linked assets have no open findings." />}
        </div>
      </Card>
      <VulnDrawer vulnId={open} onClose={() => setOpen(null)} />
      <ConfirmDialog open={confirm} onClose={() => setConfirm(false)} title="Resolve findings of the decommissioned node?" confirmLabel={`Resolve ${closable.length}`}
        body={<>This changes {closable.length} vulnerability record{closable.length === 1 ? "" : "s"} to Resolved · Mitigated. Only findings whose every affected asset belongs to a non-live node are included; shared findings stay open.</>}
        onConfirm={() => {
          const ids = new Set(closable.map((v) => v.id));
          vulnsSlice.set((l) => l.map((v) => (ids.has(v.id) ? { ...v, status: "resolved", resolution: "mitigated", tags: [...new Set([...v.tags, "decommissioned"])] } : v)));
          patchNode(node.id, (n) => ({ ...n, vulnScope: { outOfScopeAt: new Date().toISOString(), by: me }, history: [nodeEvent(`Resolved ${ids.size} findings as mitigated (node decommissioned)`, "vuln", me), ...n.history] }));
          logActivity(`resolved ${ids.size} findings of decommissioned ${node.name}`, me, `/inventory/nodes/${node.id}?tab=vulns`);
          toast(`${ids.size} findings resolved`);
        }} />
    </div>
  );
}

/* ================================================================== lifecycle */
function Lifecycle({ node, onMove }: { node: NetworkNode; onMove: (s: LifecycleState) => void }) {
  const me = useMe();
  const toast = useToast();
  const idx = STATES.findIndex((s) => s.value === node.state);
  const advance = (c: ChangeRequest) => {
    const order: ChangeRequest["state"][] = ["New", "Assess", "Scheduled", "Implement", "Review", "Closed"];
    const nx = order[Math.min(order.length - 1, order.indexOf(c.state) + 1)];
    patchNode(node.id, (n) => ({ ...n, changes: n.changes.map((x) => (x.number === c.number ? { ...x, state: nx } : x)), history: [nodeEvent(`${c.number} moved to ${nx}`, "change", me), ...n.history] }));
    toast(`${c.number} → ${nx}`);
  };
  return (
    <div className="col" style={{ gap: 16 }}>
      <Card title="Lifecycle" sub={stateOf(node.state).hint}>
        <div className="iv-states">
          {STATES.map((s, i) => <span key={s.value} className={`iv-state-pill ${i < idx ? "done" : i === idx ? "now" : ""}`} title={s.hint}>{s.short}</span>)}
        </div>
        <div className="row wrap" style={{ marginTop: 14 }}>
          <span className="muted small">Next:</span>
          {NEXT_STATES[node.state].map((s) => <button key={s} className="btn sm" onClick={() => onMove(s)}>{stateOf(s).label}</button>)}
          {!NEXT_STATES[node.state].length && <span className="faint small">Archived records do not move.</span>}
        </div>
      </Card>
      <Card title="ServiceNow change requests" sub="Every lifecycle transition raises or links a change">
        {node.changes.length === 0 ? <EmptyState icon="ticket" title="No change requests yet" body="The first transition raises one." /> : (
          <div className="tbl-wrap" style={{ margin: "0 -20px -18px", borderTop: "1px solid var(--line)" }}>
            <table className="tbl">
              <thead><tr><th>Number</th><th>Type</th><th>Short description</th><th>State</th><th>Raised</th><th>By</th><th></th></tr></thead>
              <tbody>
                {node.changes.slice().reverse().map((c) => (
                  <tr key={c.number + c.at}>
                    <td className="mono strong">{c.externalUrl ? <a className="link" href={c.externalUrl} target="_blank" rel="noreferrer">{c.number}</a> : c.number}</td>
                    <td>{c.type}</td>
                    <td style={{ maxWidth: 320 }}><div className="ellipsis" title={c.short}>{c.short}</div>{c.error && <div className="xs iv-issue ellipsis" title={c.error}>ServiceNow failed: {c.error}</div>}</td>
                    <td><Badge tone={c.state === "Closed" ? "low" : c.state === "Implement" ? "info" : "neutral"}>{c.state}</Badge> {c.via === "backend" ? <Badge tone="accent">ServiceNow</Badge> : <span className="faint xs">{c.error ? "local" : "simulated"}</span>}</td>
                    <td className="small" title={fmtDate(c.at)}>{ago(c.at)}</td>
                    <td className="small">{shortName(c.by)}</td>
                    <td style={{ textAlign: "right" }}>{c.state !== "Closed" && <button className="btn sm" onClick={() => advance(c)}>Advance</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

/* ================================================================== edit */
function EditNodeModal({ node, open, onClose }: { node: NetworkNode; open: boolean; onClose: () => void }) {
  const me = useMe();
  const toast = useToast();
  const [f, setF] = useState(node);
  const [lastKey, setLastKey] = useState("");
  const key = `${open}-${node.id}`;
  if (key !== lastKey) { setLastKey(key); setF(node); }
  const set = <K extends keyof NetworkNode>(k: K, v: NetworkNode[K]) => setF({ ...f, [k]: v });
  const save = () => {
    const changed = (["model", "swRelease", "recommendedRelease", "cluster", "kvmHost", "ownerTeam", "ownerEmail", "oemContact", "oemEmail", "snowCi", "critPin", "critNote", "hostname", "serial"] as const).filter((k) => (f[k] ?? "") !== (node[k] ?? ""));
    patchNode(node.id, () => ({ ...f, history: changed.length ? [nodeEvent(`Edited ${changed.join(", ")}`, "edit", me), ...node.history] : node.history }));
    toast("Node saved"); onClose();
  };
  const txt = (k: "model" | "swRelease" | "recommendedRelease" | "cluster" | "kvmHost" | "ownerTeam" | "ownerEmail" | "oemContact" | "oemEmail" | "snowCi" | "hostname" | "serial", label: string, mono?: boolean) => (
    <Field label={label}><input className={`input ${mono ? "mono" : ""}`} value={(f[k] as string) ?? ""} onChange={(e) => set(k, (e.target.value || undefined) as never)} /></Field>
  );
  return (
    <Modal open={open} onClose={onClose} title={`Edit ${node.name}`} size="wide" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={save}>Save</button></>}>
      <div className="grid g3">
        {txt("hostname", "Hostname", true)}{txt("serial", "Serial", true)}{txt("model", "Model")}
        {txt("swRelease", "Software release", true)}{txt("recommendedRelease", "OEM recommended release", true)}{txt("cluster", "Cluster / pool")}
        {txt("kvmHost", "KVM host")}{txt("ownerTeam", "Owner team")}{txt("ownerEmail", "Owner email")}
        {txt("oemContact", "OEM support")}{txt("oemEmail", "OEM support email")}{txt("snowCi", "ServiceNow CI sys_id", true)}
      </div>
      <div className="grid g2">
        <Field label="Criticality" hint="Default comes from the node type registry; pin only with a reason">
          <Select value={f.critPin ? String(f.critPin) : ""} onChange={(v) => set("critPin", v ? (Number(v) as NetworkNode["critPin"]) : undefined)} placeholder="From the node type registry"
            options={CRIT_LEVELS.map((c) => ({ value: String(c.value), label: `Pin: ${c.value} · ${critLabel(c.value)}` }))} />
        </Field>
        <Field label="Reason for the pin"><input className="input" value={f.critNote ?? ""} disabled={!f.critPin} onChange={(e) => set("critNote", e.target.value || undefined)} /></Field>
      </div>
    </Modal>
  );
}
