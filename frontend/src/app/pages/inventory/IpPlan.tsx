/** IP plan (/inventory/ip-plan): every address in the inventory and the duplicate review. */
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ago, logActivity } from "../../data/core";
import {
  DUP_INFO, PLANE_LABEL, SOURCE_LABEL, duplicates, inventoryNodesSlice, ipDecisionsSlice, ipNum, needsAction, nodeEvent, patchNode, recentlyScanned, scanIpOf, stateOf,
  type DupGroup, type DupKind, type IpUse, type NetworkNode, type NodeInterface, type Plane,
} from "../../data/inventory";
import { Icon } from "../../ui/icons";
import { Badge, Callout, Card, DataTable, EmptyState, Field, FilterChip, Modal, PageHeader, SearchInput, Seg, Select, Tabs, useToast, type Column } from "../../ui/kit";
import { InterfaceModal, OemRequestModal, PlaneTag, SourceTag, TypeChip, shortName, useCopyCsv, useInvCtx, useMe } from "./common";

type View = "duplicates" | "all";
type Show = "action" | "all" | "allowed";

export function IpPlanPage() {
  const nodes = inventoryNodesSlice.use();
  const decisions = ipDecisionsSlice.use();
  const ctx = useInvCtx();
  const copyCsv = useCopyCsv();
  const [sp] = useSearchParams();
  const [view, setView] = useState<View>(sp.get("view") === "all" ? "all" : "duplicates");
  const [q, setQ] = useState(sp.get("ip") ?? "");
  const [show, setShow] = useState<Show>(sp.get("ip") ? "all" : "action");
  const [kinds, setKinds] = useState<string[]>([]);
  const groups = useMemo(() => duplicates(nodes, ctx.assetsById, decisions), [nodes, ctx.assetsById, decisions]);
  const allRows = useMemo(() => nodes.filter((n) => n.state !== "archived").flatMap((n) => n.interfaces.map((i) => ({ n, i }))), [nodes]);
  const dupKind = useMemo(() => new Map(groups.map((g) => [g.ip, g])), [groups]);

  const shown = groups.filter((g) => {
    if (show === "action" && !needsAction(g)) return false;
    if (show === "allowed" && needsAction(g)) return false;
    if (kinds.length && !kinds.includes(g.kind)) return false;
    const ql = q.trim().toLowerCase();
    if (ql && !g.ip.includes(ql) && !g.uses.some((u) => u.node.name.toLowerCase().includes(ql) || u.iface.vrf.toLowerCase().includes(ql))) return false;
    return true;
  });
  const count = (k: DupKind) => groups.filter((g) => g.kind === k).length;

  return (
    <div className="page iv-page">
      <PageHeader title="IP plan" crumbs={[{ label: "Network inventory", to: "/inventory" }]} actions={<>
        <button className="btn" onClick={() => copyCsv(allRows.map(({ n, i }) => ({ ip: i.ip, scan_ip: i.scanTarget ? scanIpOf(i) : "", node: n.name, node_type: n.nodeType, lob: n.lob, plane: PLANE_LABEL[i.plane], interface: i.label, vrf: i.vrf, vlan: i.vlan ?? "", source: SOURCE_LABEL[i.source], shared: dupKind.get(i.ip) ? DUP_INFO[dupKind.get(i.ip)!.kind].label : "" })), "addresses")}><Icon name="copy" size={16} />Copy IP plan</button>
        <button className="btn" onClick={() => copyCsv(groups.map((g) => ({ ip: g.ip, type: DUP_INFO[g.kind].label, vrfs: g.vrfs.join(" "), nodes: g.uses.map((u) => u.node.name).join(" "), decision: g.decision?.decision ?? "" })), "duplicates")}><Icon name="copy" size={16} />Copy duplicates</button>
      </>} />
      <Callout tone="info" icon="info" title="Same IP does not mean same node">
        Telco networks reuse private ranges per VRF, clusters share VIPs and VNFs can answer on their KVM host's address. The inventory never merges nodes by IP: each duplicate is classified so you can allow it with scan context or fix it.
      </Callout>
      <div className="grid g6" style={{ gridTemplateColumns: "repeat(5, minmax(0, 1fr))" }}>
        {(Object.keys(DUP_INFO) as DupKind[]).map((k) => (
          <button key={k} className={`iv-bucket ${kinds.length === 1 && kinds[0] === k ? "on" : ""}`} onClick={() => { setView("duplicates"); setShow("all"); setKinds(kinds.length === 1 && kinds[0] === k ? [] : [k]); }} title={DUP_INFO[k].explain}>
            <span className={`badge tone-${DUP_INFO[k].tone}`} style={{ alignSelf: "flex-start" }}>{DUP_INFO[k].level === "ok" ? "Allowed" : DUP_INFO[k].level === "warn" ? "Needs scan context" : "Fix"}</span>
            <span className="v">{count(k)}</span>
            <span className="strong small">{DUP_INFO[k].label}</span>
          </button>
        ))}
      </div>
      <Tabs value={view} onChange={setView} tabs={[{ value: "duplicates", label: "Duplicate review", count: groups.filter(needsAction).length }, { value: "all", label: "All addresses", count: allRows.length }]} />
      {view === "duplicates" ? (
        <>
          <div className="iv-toolbar">
            <SearchInput value={q} onChange={setQ} placeholder="IP, node or VRF" />
            <Seg value={show} onChange={setShow} options={[{ value: "action", label: "Needs action" }, { value: "all", label: "All shared" }, { value: "allowed", label: "Allowed / reviewed" }]} />
            <FilterChip label="Type" options={(Object.keys(DUP_INFO) as DupKind[]).map((k) => ({ value: k, label: DUP_INFO[k].label, count: count(k) }))} selected={kinds} onChange={setKinds} />
            <span className="spacer" /><span className="muted small">{shown.length} of {groups.length} shared addresses</span>
          </div>
          {shown.length === 0 ? <Card><EmptyState icon="checkCircle" title={show === "action" ? "No duplicate needs action" : "No shared address matches"} body={show === "action" ? "Every shared IP is allowed by design or has been reviewed." : "Change the filters."} /></Card> : (
            <div className="col" style={{ gap: 12 }}>{shown.slice(0, 60).map((g) => <DupCard key={g.ip} g={g} />)}</div>
          )}
          {shown.length > 60 && <div className="muted small">Showing the first 60. Narrow with search.</div>}
        </>
      ) : <AllAddresses rows={allRows} dupKind={dupKind} />}
    </div>
  );
}

function DupCard({ g }: { g: DupGroup }) {
  const me = useMe();
  const toast = useToast();
  const [allow, setAllow] = useState(false);
  const [vrf, setVrf] = useState(false);
  const [fix, setFix] = useState<{ node: NetworkNode; iface: NodeInterface } | null>(null);
  const [pickFix, setPickFix] = useState(false);
  const [oem, setOem] = useState(false);
  const info = DUP_INFO[g.kind];
  const nodesOf = [...new Map(g.uses.map((u) => [u.node.id, u.node])).values()];
  const oemSide = g.uses.filter((u) => u.iface.source === "oem" && !u.iface.lastScanned).map((u) => u.node);
  const reopen = () => { ipDecisionsSlice.set((l) => l.filter((d) => d.ip !== g.ip)); toast(`${g.ip} reopened`); };
  return (
    <div className="iv-dup">
      <div className="iv-dup-head">
        <span className="ip">{g.ip}</span>
        <span className={`badge tone-${info.tone}`}>{info.label}</span>
        <span className="muted small">{nodesOf.length} nodes · {g.vrfs.length === 1 ? `VRF ${g.vrfs[0]}` : `${g.vrfs.length} VRFs: ${g.vrfs.join(", ")}`}</span>
        {g.decision && <Badge tone="low">{g.decision.decision === "allowed" ? "Allowed" : "Fixed"} by {shortName(g.decision.by)}</Badge>}
        <span className="spacer" />
        {g.decision ? <button className="btn sm" onClick={reopen}>Reopen</button> : <>
          {info.level !== "ok" && <button className="btn sm" onClick={() => setAllow(true)}><Icon name="check" size={14} />Mark allowed</button>}
          {info.level !== "ok" && <button className="btn sm" onClick={() => setVrf(true)}>Assign VRF</button>}
          {g.kind === "oem_typo" && <button className="btn sm" onClick={() => setOem(true)}><Icon name="mail" size={14} />Request OEM correction</button>}
          <button className="btn sm primary" onClick={() => setPickFix(true)}><Icon name="wrench" size={14} />Fix</button>
        </>}
      </div>
      <div className="iv-dup-uses">
        {g.uses.map((u) => (
          <div key={u.iface.id} className="iv-dup-use">
            <Link to={`/inventory/nodes/${u.node.id}?tab=ips`} className="strong" title={u.node.name}>{u.node.name}</Link>
            <span><TypeChip type={u.node.nodeType} plain /></span>
            <span className="row" style={{ gap: 6 }}><PlaneTag plane={u.iface.plane} /><span className="muted small ellipsis" title={u.iface.label}>{u.iface.label}</span></span>
            <span className="mono small" title={`${u.node.lob} · ${stateOf(u.node.state).label}`}>{u.iface.vrf}</span>
            <span><SourceTag source={u.iface.source} /></span>
            <span className="small muted">{u.iface.lastScanned ? `seen ${ago(u.iface.lastScanned)}` : "never scanned"}</span>
          </div>
        ))}
      </div>
      <div className="iv-explain">{info.explain}{g.decision?.note && <><br /><b>Note:</b> {g.decision.note}</>}</div>

      <AllowModal open={allow} onClose={() => setAllow(false)} g={g} onSave={(note) => {
        ipDecisionsSlice.set((l) => [{ ip: g.ip, decision: "allowed", note, by: me, at: new Date().toISOString() }, ...l.filter((d) => d.ip !== g.ip)]);
        for (const n of nodesOf) patchNode(n.id, (x) => ({ ...x, history: [nodeEvent(`Shared IP ${g.ip} marked allowed: ${note}`, "ip", me), ...x.history] }));
        logActivity(`marked shared IP ${g.ip} as allowed`, me, `/inventory/ip-plan?ip=${g.ip}`);
        toast(`${g.ip} marked allowed`);
      }} />
      <VrfModal open={vrf} onClose={() => setVrf(false)} uses={g.uses} />
      <Modal open={pickFix} onClose={() => setPickFix(false)} title={`Fix ${g.ip}`} size="small" footer={<><div className="spacer" /><button className="btn" onClick={() => setPickFix(false)}>Cancel</button></>}>
        <div className="muted small">Pick the interface whose address is wrong. You can change its IP, VRF or scan IP.</div>
        <div className="col" style={{ gap: 0 }}>
          {g.uses.map((u) => (
            <div key={u.iface.id} className="list-row" onClick={() => { setPickFix(false); setFix({ node: u.node, iface: u.iface }); }}>
              <PlaneTag plane={u.iface.plane} /><div className="grow"><div className="strong ellipsis">{u.node.name}</div><div className="muted xs ellipsis">{u.iface.label} · {u.iface.vrf} · {SOURCE_LABEL[u.iface.source]}</div></div><Icon name="pencil" size={14} />
            </div>
          ))}
        </div>
      </Modal>
      {fix && <InterfaceModal node={fix.node} iface={fix.iface} open={!!fix} onClose={() => setFix(null)} />}
      <OemRequestModal nodes={oemSide.length ? oemSide : nodesOf} open={oem} onClose={() => setOem(false)} kind="typo" ip={g.ip} />
    </div>
  );
}

function AllowModal({ open, onClose, g, onSave }: { open: boolean; onClose: () => void; g: DupGroup; onSave: (note: string) => void }) {
  const [note, setNote] = useState("");
  const [k, setK] = useState("");
  if (k !== `${open}${g.ip}`) { setK(`${open}${g.ip}`); setNote(g.kind === "cross_vrf" ? `Separate VRFs (${g.vrfs.join(", ")}); scanned from each LOB's own scan zone.` : ""); }
  return (
    <Modal open={open} onClose={onClose} title={`Allow shared IP ${g.ip}`} size="small"
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={note.trim().length < 5} onClick={() => { onSave(note.trim()); onClose(); }}>Mark allowed</button></>}>
      <div className="muted small">{DUP_INFO[g.kind].explain}</div>
      <Field label="Reason / scan context" hint="Stored with the decision and on each node's history"><textarea className="textarea" value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. BSS and RAN reuse 10.23.0.0/16 in separate VRFs; Qualys scans the BSS zone, Tenable.sc ran-repo the RAN zone." /></Field>
    </Modal>
  );
}

function VrfModal({ open, onClose, uses }: { open: boolean; onClose: () => void; uses: IpUse[] }) {
  const me = useMe();
  const toast = useToast();
  const nodes = inventoryNodesSlice.use();
  const vrfs = useMemo(() => [...new Set(nodes.flatMap((n) => n.interfaces.map((i) => i.vrf)))].sort(), [nodes]);
  const [ifId, setIfId] = useState(uses[0]?.iface.id ?? "");
  const [val, setVal] = useState("");
  const use = uses.find((u) => u.iface.id === ifId);
  return (
    <Modal open={open} onClose={onClose} title="Assign VRF" size="small"
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!use || !val.trim() || val.trim() === use.iface.vrf} onClick={() => {
        if (!use) return;
        const v = val.trim().toUpperCase();
        patchNode(use.node.id, (n) => ({ ...n, interfaces: n.interfaces.map((i) => (i.id === use.iface.id ? { ...i, vrf: v } : i)), history: [nodeEvent(`Moved ${use.iface.ip} (${use.iface.label}) from VRF ${use.iface.vrf} to ${v}`, "ip", me), ...n.history] }));
        toast(`${use.node.name}: ${use.iface.ip} now in ${v}`); onClose();
      }}>Assign</button></>}>
      <Field label="Interface"><Select value={ifId} onChange={setIfId} options={uses.map((u) => ({ value: u.iface.id, label: `${u.node.name} · ${u.iface.label} (${u.iface.vrf})` }))} /></Field>
      <Field label="VRF" hint="The routing instance the address really lives in"><input className="input mono" list="iv-vrfs2" value={val} onChange={(e) => setVal(e.target.value)} placeholder={use?.iface.vrf} /><datalist id="iv-vrfs2">{vrfs.map((v) => <option key={v} value={v} />)}</datalist></Field>
    </Modal>
  );
}

type Row = { n: NetworkNode; i: NodeInterface };
function AllAddresses({ rows, dupKind }: { rows: Row[]; dupKind: Map<string, DupGroup> }) {
  const [q, setQ] = useState("");
  const [planes, setPlanes] = useState<string[]>([]);
  const [lobs, setLobs] = useState<string[]>([]);
  const [srcs, setSrcs] = useState<string[]>([]);
  const [groupBy, setGroupBy] = useState<"vrf" | "plane" | "lob" | "none">("vrf");
  const [openG, setOpenG] = useState<string[]>([]);
  const ql = q.trim().toLowerCase();
  const list = rows.filter(({ n, i }) => (!planes.length || planes.includes(i.plane)) && (!lobs.length || lobs.includes(n.lob)) && (!srcs.length || srcs.includes(i.source))
    && (!ql || [i.ip, i.scanIp ?? "", n.name, i.label, i.vrf].some((v) => v.toLowerCase().includes(ql))));
  const cols: Column<Row>[] = [
    { key: "ip", header: "IP", sort: (r) => ipNum(r.i.ip), render: (r) => <span className="mono">{r.i.ip}</span> },
    { key: "node", header: "Node", sort: (r) => r.n.name, render: (r) => <Link to={`/inventory/nodes/${r.n.id}?tab=ips`} className="strong ellipsis" style={{ maxWidth: 200, display: "inline-block" }} title={r.n.name} onClick={(e) => e.stopPropagation()}>{r.n.name}</Link> },
    { key: "type", header: "Type", sort: (r) => r.n.nodeType, render: (r) => <TypeChip type={r.n.nodeType} plain /> },
    { key: "lob", header: "LOB", sort: (r) => r.n.lob, render: (r) => r.n.lob },
    { key: "plane", header: "Plane", sort: (r) => r.i.plane, render: (r) => <PlaneTag plane={r.i.plane} /> },
    { key: "label", header: "Interface", render: (r) => <span className="ellipsis" style={{ maxWidth: 180, display: "inline-block" }} title={r.i.label}>{r.i.label}</span> },
    { key: "vrf", header: "VRF", sort: (r) => r.i.vrf, render: (r) => <span className="mono small">{r.i.vrf}</span> },
    { key: "src", header: "Source", render: (r) => <SourceTag source={r.i.source} /> },
    { key: "scan", header: "Scan IP", render: (r) => r.i.scanTarget ? <span className={`mono small ${recentlyScanned(r.i) ? "" : "iv-warnc"}`}>{scanIpOf(r.i)}</span> : <span className="faint small">—</span> },
    { key: "dup", header: "Shared", render: (r) => { const g = dupKind.get(r.i.ip); return g ? <span className={`badge tone-${g.decision ? "low" : DUP_INFO[g.kind].tone}`}>{g.decision ? "Reviewed" : DUP_INFO[g.kind].label}</span> : null; } },
  ];
  const keyOf = (r: Row) => (groupBy === "vrf" ? r.i.vrf : groupBy === "plane" ? PLANE_LABEL[r.i.plane] : r.n.lob);
  const groups = groupBy === "none" ? [] : [...list.reduce((m, r) => m.set(keyOf(r), [...(m.get(keyOf(r)) ?? []), r]), new Map<string, Row[]>()).entries()].sort((a, b) => a[0].localeCompare(b[0]));
  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="iv-toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="IP, node, VRF, interface" />
        <FilterChip label="Plane" options={(Object.keys(PLANE_LABEL) as Plane[]).map((p) => ({ value: p, label: PLANE_LABEL[p], count: rows.filter((r) => r.i.plane === p).length }))} selected={planes} onChange={setPlanes} />
        <FilterChip label="LOB" options={[...new Set(rows.map((r) => r.n.lob))].map((l) => ({ value: l, label: l }))} selected={lobs} onChange={setLobs} />
        <FilterChip label="Source" options={Object.entries(SOURCE_LABEL).map(([v, l]) => ({ value: v, label: l }))} selected={srcs} onChange={setSrcs} />
        <span className="spacer" />
        <span className="muted small">Group by</span>
        <Seg size="sm" value={groupBy} onChange={setGroupBy} options={[{ value: "vrf", label: "VRF" }, { value: "plane", label: "Plane" }, { value: "lob", label: "LOB" }, { value: "none", label: "None" }]} />
      </div>
      {groupBy === "none" ? <DataTable rows={list} columns={cols} rowKey={(r) => r.i.id} initialSort={{ key: "ip", dir: "asc" }} pageSize={50} /> : (
        <div className="col" style={{ gap: 10 }}>
          {groups.map(([k, rs]) => {
            const open = openG.includes(k);
            const shared = rs.filter((r) => dupKind.has(r.i.ip)).length;
            const targets = rs.filter((r) => r.i.scanTarget).length;
            return (
              <div key={k} className="card flat">
                <button className="row" style={{ width: "100%", padding: "12px 16px", border: 0, background: "none", cursor: "pointer", textAlign: "left" }} onClick={() => setOpenG(open ? openG.filter((x) => x !== k) : [...openG, k])}>
                  <Icon name={open ? "chevronDown" : "chevronRight"} size={16} />
                  <span className="strong mono grow ellipsis">{k}</span>
                  <span className="muted small">{rs.length} addresses · {targets} scan targets</span>
                  {shared > 0 && <Badge tone="med">{shared} shared</Badge>}
                </button>
                {open && <div style={{ padding: "0 12px 12px" }}><DataTable rows={rs} columns={cols.filter((c) => !(groupBy === "vrf" && c.key === "vrf") && !(groupBy === "lob" && c.key === "lob") && !(groupBy === "plane" && c.key === "plane"))} rowKey={(r) => r.i.id} initialSort={{ key: "ip", dir: "asc" }} pageSize={15} dense /></div>}
              </div>
            );
          })}
          {!groups.length && <Card><EmptyState title="No address matches" /></Card>}
        </div>
      )}
    </div>
  );
}
