/** Node list (/inventory/nodes) with filters and the Add node form. */
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { lobsSlice, logActivity } from "../../data/core";
import { CRIT_LEVELS, critLabel } from "../../data/governance";
import {
  NF_CATALOG, SITES, STATES, teamOf, duplicates, inventoryNodesSlice, ipDecisionsSlice, isIpv4, modelFor, needsAction, nfOf, nodeEvent, nodeScanned, recentlyScanned,
  releasesFor, scanTargetRows, scanTargets, vrfFor, type LifecycleState, type NetworkNode,
} from "../../data/inventory";
import { ago } from "../../data/core";
import { Icon } from "../../ui/icons";
import { DataTable, Field, FilterChip, Modal, PageHeader, SearchInput, Select, useToast, type Column } from "../../ui/kit";
import { CritBadge, StateBadge, TypeChip, VendorChip, useCopyCsv, useInvCtx, useMe } from "./common";

const VENDORS = ["Ericsson", "Nokia", "Huawei", "Samsung", "ZTE", "Cisco", "Juniper", "Mavenir", "Oracle", "Amdocs", "Netcracker", "Palo Alto", "Fortinet", "F5", "Infoblox", "Ribbon"];

export function NodesPage() {
  const nodes = inventoryNodesSlice.use();
  const decisions = ipDecisionsSlice.use();
  const ctx = useInvCtx();
  const nav = useNavigate();
  const copyCsv = useCopyCsv();
  const [sp, setSp] = useSearchParams();
  const arr = (k: string) => (sp.get(k) ? sp.get(k)!.split(",") : []);
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [lob, setLob] = useState<string[]>(arr("lob"));
  const [type, setType] = useState<string[]>(arr("type"));
  const [oem, setOem] = useState<string[]>(arr("oem"));
  const [state, setState] = useState<string[]>(arr("state"));
  const [site, setSite] = useState<string[]>(arr("site"));
  const [crit, setCrit] = useState<string[]>(arr("crit"));
  const [conf, setConf] = useState<string[]>(sp.get("conflicts") ? ["yes"] : []);
  const [sel, setSel] = useState<string[]>([]);
  const [adding, setAdding] = useState(sp.get("new") === "1");

  const conflictNodes = useMemo(() => {
    const s = new Set<string>();
    for (const g of duplicates(nodes, ctx.assetsById, decisions)) if (needsAction(g)) g.uses.forEach((u) => s.add(u.node.id));
    return s;
  }, [nodes, ctx.assetsById, decisions]);

  const rows = useMemo(() => {
    const ql = q.trim().toLowerCase();
    return nodes.filter((n) => {
      if (lob.length && !lob.includes(n.lob)) return false;
      if (type.length && !type.includes(n.nodeType)) return false;
      if (oem.length && !oem.includes(n.vendor)) return false;
      if (state.length && !state.includes(n.state)) return false;
      if (site.length && !site.includes(n.site)) return false;
      if (crit.length && !crit.includes(String(ctx.crit(n).level))) return false;
      if (conf.length && conf.includes("yes") !== conflictNodes.has(n.id)) return false;
      if (ql && ![n.name, n.hostname, n.serial, n.model, n.vendor, n.nodeType, n.cluster ?? "", ...n.interfaces.flatMap((i) => [i.ip, i.scanIp ?? ""])].some((v) => v.toLowerCase().includes(ql))) return false;
      return true;
    });
  }, [nodes, q, lob, type, oem, state, site, crit, conf, conflictNodes, ctx]);

  const opts = (vals: string[]) => [...new Set(vals)].sort().map((v) => ({ value: v, label: v, count: nodes.filter((n) => [n.lob, n.nodeType, n.vendor, n.site].includes(v)).length }));
  const filtersOn = lob.length + type.length + oem.length + state.length + site.length + crit.length + conf.length > 0 || !!q;
  const clear = () => { setLob([]); setType([]); setOem([]); setState([]); setSite([]); setCrit([]); setConf([]); setQ(""); setSp({}, { replace: true }); };

  const columns: Column<NetworkNode>[] = [
    { key: "name", header: "Node", sort: (n) => n.name, render: (n) => (
      <div style={{ minWidth: 0, maxWidth: 240 }}><div className="strong ellipsis" title={n.name}>{n.name}</div><div className="muted xs ellipsis mono" title={n.hostname}>{n.hostname}</div></div>
    ) },
    { key: "type", header: "Node type", sort: (n) => n.nodeType, render: (n) => <span onClick={(e) => e.stopPropagation()}><TypeChip type={n.nodeType} /></span> },
    { key: "oem", header: "OEM / model", sort: (n) => n.vendor, render: (n) => <div style={{ maxWidth: 200, minWidth: 0 }}><VendorChip vendor={n.vendor} /><div className="muted xs ellipsis" title={`${n.model} · ${n.swRelease}`}>{n.model} · {n.swRelease}</div></div> },
    { key: "lob", header: "LOB", sort: (n) => n.lob, render: (n) => <span className="ellipsis" style={{ maxWidth: 130, display: "inline-block" }} title={n.lob}>{n.lob}</span> },
    { key: "site", header: "Site / circle", sort: (n) => n.site, render: (n) => <div><div className="mono small">{n.site}</div><div className="muted xs">{n.circle}</div></div> },
    { key: "state", header: "Lifecycle", sort: (n) => STATES.findIndex((s) => s.value === n.state), render: (n) => <StateBadge state={n.state} short /> },
    { key: "crit", header: "Criticality", sort: (n) => ctx.crit(n).level, render: (n) => <CritBadge crit={ctx.crit(n)} compact /> },
    { key: "ips", header: "IPs", align: "right", sort: (n) => n.interfaces.length, render: (n) => <span className="mono small" title={`${n.interfaces.length} interfaces, ${scanTargets(n).length} scan targets`}>{n.interfaces.length}<span className="faint"> / {scanTargets(n).length} scan</span></span> },
    { key: "scan", header: "Last scan", sort: (n) => Math.max(0, ...scanTargets(n).map((i) => (i.lastScanned ? new Date(i.lastScanned).getTime() : 0))), render: (n) => {
      const last = scanTargets(n).map((i) => i.lastScanned).filter(Boolean).sort().pop();
      if (!["live", "maintenance", "decom_requested", "security_acceptance"].includes(n.state)) return <span className="faint small">Not in scope</span>;
      return last ? <span className={nodeScanned(n) ? "small" : "small iv-warnc"}>{ago(last)}{scanTargets(n).some((i) => !recentlyScanned(i)) && nodeScanned(n) && <span className="faint"> · partial</span>}</span> : <span className="small iv-issue">Never scanned</span>;
    } },
    { key: "flags", header: "", render: (n) => conflictNodes.has(n.id) ? <span className="badge tone-crit" title="Has an IP conflict or a duplicate that needs review"><Icon name="hash" size={11} />IP</span> : null },
  ];

  return (
    <div className="page iv-page">
      <PageHeader title="Nodes" crumbs={[{ label: "Network inventory", to: "/inventory" }]} actions={<>
        <button className="btn" onClick={() => copyCsv(rows.map(toRow), "nodes")}><Icon name="copy" size={16} />Copy as CSV</button>
        <button className="btn primary" onClick={() => setAdding(true)}><Icon name="plus" size={16} />Add node</button>
      </>} />
      <div className="iv-toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="Name, hostname, IP, serial…" style={{ width: 280 }} />
        <FilterChip label="LOB" options={opts(nodes.map((n) => n.lob))} selected={lob} onChange={setLob} />
        <FilterChip label="Node type" options={opts(nodes.map((n) => n.nodeType))} selected={type} onChange={setType} searchable />
        <FilterChip label="OEM" options={opts(nodes.map((n) => n.vendor))} selected={oem} onChange={setOem} />
        <FilterChip label="State" options={STATES.map((s) => ({ value: s.value, label: s.label, count: nodes.filter((n) => n.state === s.value).length }))} selected={state} onChange={setState} />
        <FilterChip label="Site" options={opts(nodes.map((n) => n.site))} selected={site} onChange={setSite} />
        <FilterChip label="Criticality" options={CRIT_LEVELS.map((c) => ({ value: String(c.value), label: `${c.value} · ${c.label}` })).reverse()} selected={crit} onChange={setCrit} />
        <FilterChip label="IP conflicts" single options={[{ value: "yes", label: "Has conflicts", count: conflictNodes.size }, { value: "no", label: "No conflicts" }]} selected={conf} onChange={setConf} />
        {filtersOn && <button className="btn ghost sm" onClick={clear}><Icon name="x" size={14} />Clear filters</button>}
      </div>
      {sel.length > 0 && (
        <div className="bulkbar">
          <span className="strong">{sel.length} selected</span><span className="spacer" />
          <button className="btn sm" onClick={() => copyCsv(nodes.filter((n) => sel.includes(n.id)).map(toRow), "nodes")}><Icon name="copy" size={14} />Copy as CSV</button>
          <button className="btn sm" onClick={() => copyCsv(scanTargetRows(nodes.filter((n) => sel.includes(n.id))), "scan targets")}><Icon name="target" size={14} />Copy scan targets</button>
          <button className="btn sm" onClick={() => setSel([])}>Clear</button>
        </div>
      )}
      <DataTable rows={rows} columns={columns} rowKey={(n) => n.id} onRowClick={(n) => nav(`/inventory/nodes/${n.id}`)} selectable selected={sel} onSelectedChange={setSel}
        initialSort={{ key: "name", dir: "asc" }} pageSize={25} />
      <AddNodeModal open={adding} onClose={() => { setAdding(false); if (sp.get("new")) { sp.delete("new"); setSp(sp, { replace: true }); } }} />
    </div>
  );
}

function toRow(n: NetworkNode) {
  return { node: n.name, hostname: n.hostname, node_type: n.nodeType, vendor: n.vendor, model: n.model, release: n.swRelease, lob: n.lob, site: n.site, circle: n.circle, region: n.region, plmn: n.plmn, state: n.state, cluster: n.cluster ?? "", virtualization: n.virtualization, owner: n.ownerTeam, snow_ci: n.snowCi ?? "", ips: n.interfaces.map((i) => `${i.ip}(${i.plane})`).join(" ") };
}

function AddNodeModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const lobs = lobsSlice.use();
  const me = useMe();
  const toast = useToast();
  const nav = useNavigate();
  const blank = { name: "", hostname: "", type: "AMF", custom: "", vendor: "Ericsson", model: "", release: "", lob: lobs.some((l) => l.name === "Core Network") ? "Core Network" : lobs[0]?.name ?? "", site: SITES[0].site, virt: "CNF" as NetworkNode["virtualization"], oam: "", state: "planned" as LifecycleState };
  const [f, setF] = useState(blank);
  const type = f.type === "__other" ? f.custom.trim() : f.type;
  const ipOk = !f.oam || isIpv4(f.oam);
  const ok = f.name.trim() && type && ipOk;
  const create = () => {
    const site = SITES.find((s) => s.site === f.site)!;
    const nodes = inventoryNodesSlice.get();
    const id = `ne-${String(Math.max(0, ...nodes.map((n) => Number(n.id.slice(3)) || 0)) + 1).padStart(4, "0")}`;
    const team = teamOf(f.lob);
    const rels = releasesFor(f.vendor);
    const now = new Date().toISOString();
    const node: NetworkNode = {
      id, name: f.name.trim(), hostname: f.hostname.trim() || f.name.trim().toLowerCase(), serial: "", nodeType: type, vendor: f.vendor, model: f.model.trim() || modelFor(f.vendor, type),
      swRelease: f.release.trim() || rels[rels.length - 1], recommendedRelease: rels[rels.length - 1], lob: f.lob, site: site.site, dataCenter: site.dc, region: site.region, circle: site.circle, plmn: site.plmn,
      virtualization: f.virt, ownerTeam: team.team, ownerEmail: team.email, oemContact: `${f.vendor} TAC / PSIRT`, oemEmail: `psirt@${f.vendor.toLowerCase().replace(/[^a-z]/g, "")}.example`,
      state: f.state, stateSince: now, changes: [], assetIds: [], gate: {}, createdAt: now, updatedAt: now, origin: "manual",
      interfaces: f.oam ? [{ id: `if-${id.slice(3)}-1`, ip: f.oam.trim(), plane: "oam", label: "OAM", vrf: vrfFor(f.lob, "oam"), source: "oem", scanTarget: true }] : [],
      history: [nodeEvent(`Node created manually (${type}, ${f.vendor})`, "import", me)],
    };
    inventoryNodesSlice.set((l) => [node, ...l]);
    logActivity(`added network element ${node.name} to the inventory`, me, `/inventory/nodes/${id}`);
    toast(`${node.name} added`);
    setF(blank); onClose(); nav(`/inventory/nodes/${id}`);
  };
  const nf = nfOf(type);
  return (
    <Modal open={open} onClose={onClose} title="Add network element" size="wide"
      footer={<><span className="muted small">You can add more interfaces and the ServiceNow CI on the node page.</span><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!ok} onClick={create}>Add node</button></>}>
      <div className="grid g2">
        <Field label="Node name" hint="Operator naming, e.g. MUMNM-AMF-03"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} autoFocus /></Field>
        <Field label="Hostname"><input className="input mono" value={f.hostname} placeholder={f.name.toLowerCase() || "hostname"} onChange={(e) => setF({ ...f, hostname: e.target.value })} /></Field>
        <Field label="Node type" hint={nf ? `${nf.full} · default criticality ${nf.defaultCrit} (${critLabel(nf.defaultCrit)})` : f.type === "__other" ? "A new type is flagged for classification in the node type registry" : undefined}>
          <Select value={f.type} onChange={(v) => setF({ ...f, type: v, virt: ["AMF", "SMF", "UPF", "NRF", "AUSF", "UDM", "PCF", "NSSF", "SEPP"].includes(v) ? "CNF" : ["Router", "Switch", "Firewall", "STP", "eNodeB"].includes(v) ? "PNF" : "VNF" })}
            options={[...NF_CATALOG.map((t) => ({ value: t.key, label: `${t.key} — ${t.full}` })), { value: "__other", label: "Other (new node type)…" }]} />
        </Field>
        {f.type === "__other" ? <Field label="New node type name"><input className="input" value={f.custom} onChange={(e) => setF({ ...f, custom: e.target.value })} placeholder="e.g. NWDAF" /></Field> : <Field label="Virtualization"><Select value={f.virt} onChange={(v) => setF({ ...f, virt: v as NetworkNode["virtualization"] })} options={[{ value: "VNF", label: "VNF (virtual machine)" }, { value: "CNF", label: "CNF (containerised)" }, { value: "PNF", label: "PNF (physical / appliance)" }]} /></Field>}
        <Field label="OEM / vendor"><Select value={f.vendor} onChange={(v) => setF({ ...f, vendor: v })} options={VENDORS} /></Field>
        <Field label="Model"><input className="input" value={f.model} placeholder={modelFor(f.vendor, type || "node")} onChange={(e) => setF({ ...f, model: e.target.value })} /></Field>
        <Field label="Software release"><input className="input mono" value={f.release} placeholder={releasesFor(f.vendor).slice(-1)[0]} onChange={(e) => setF({ ...f, release: e.target.value })} /></Field>
        <Field label="Line of business"><Select value={f.lob} onChange={(v) => setF({ ...f, lob: v })} options={lobs.map((l) => l.name)} /></Field>
        <Field label="Site / data centre"><Select value={f.site} onChange={(v) => setF({ ...f, site: v })} options={SITES.map((s) => ({ value: s.site, label: `${s.site} · ${s.circle}` }))} /></Field>
        <Field label="Initial state"><Select value={f.state} onChange={(v) => setF({ ...f, state: v as LifecycleState })} options={STATES.slice(0, 3).map((s) => ({ value: s.value, label: s.label }))} /></Field>
        <Field label="OAM IP" hint={!ipOk ? "Not a valid IPv4 address" : "Optional; becomes the first scan target"}><input className={`input mono ${!ipOk ? "iv-bad" : ""}`} value={f.oam} onChange={(e) => setF({ ...f, oam: e.target.value })} placeholder="10.21.0.10" /></Field>
      </div>
    </Modal>
  );
}
