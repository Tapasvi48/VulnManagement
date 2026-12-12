/** Reconciliation (/inventory/reconciliation): OEM inventory vs VA scanner vs ServiceNow CMDB. */
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ago, lobsSlice, logActivity } from "../../data/core";
import {
  BUCKET_INFO, LOB_SCANNER, NF_CATALOG, SITES, STATES, TEAM_OF, cmdbSlice, inventoryNodesSlice, modelFor, nodeEvent, patchNode, reconcile, releasesFor, scanObsSlice,
  scanTargetRows, scannerFor, vrfFor, type LifecycleState, type NetworkNode, type ReconBucket, type ReconRow, type ScanObservation,
} from "../../data/inventory";
import { Icon } from "../../ui/icons";
import { ConfirmDialog, DataTable, Field, FilterChip, Modal, PageHeader, SearchInput, Select, useToast, type Column } from "../../ui/kit";
import { OemRequestModal, PlaneTag, StateBadge, TypeChip, useCopyCsv, useMe } from "./common";

const CMDB_LABEL = { match: "CI matches", ip_differs: "CI IP differs", missing: "No CI", retired: "CI retired" } as const;

export function ReconciliationPage() {
  const nodes = inventoryNodesSlice.use();
  const obs = scanObsSlice.use();
  const cmdb = cmdbSlice.use();
  const me = useMe();
  const toast = useToast();
  const nav = useNavigate();
  const copyCsv = useCopyCsv();
  const [sp] = useSearchParams();
  const [bucket, setBucket] = useState<ReconBucket | "all">((sp.get("bucket") as ReconBucket) || "all");
  const [q, setQ] = useState("");
  const [lobs, setLobs] = useState<string[]>([]);
  const [scanners, setScanners] = useState<string[]>([]);
  const [cmdbF, setCmdbF] = useState<string[]>([]);
  const [sel, setSel] = useState<string[]>([]);
  const [create, setCreate] = useState<ScanObservation[] | null>(null);
  const [oemNodes, setOemNodes] = useState<NetworkNode[] | null>(null);
  const [exporting, setExporting] = useState(false);
  const [ignore, setIgnore] = useState<ScanObservation[] | null>(null);

  const rows = useMemo(() => reconcile(nodes, obs, cmdb), [nodes, obs, cmdb]);
  const lobOf = (r: ReconRow) => r.node?.lob ?? r.obs?.lob ?? "";
  const filtered = rows.filter((r) => {
    if (bucket !== "all" && r.bucket !== bucket) return false;
    if (lobs.length && !lobs.includes(lobOf(r))) return false;
    if (scanners.length && !scanners.includes(scannerFor(lobOf(r)).scanner)) return false;
    if (cmdbF.length && !cmdbF.includes(r.cmdbStatus)) return false;
    const ql = q.trim().toLowerCase();
    if (ql && ![r.node?.name, r.node?.hostname, r.iface?.ip, r.iface?.scanIp, r.obs?.ip, r.obs?.hostname].some((v) => v?.toLowerCase().includes(ql))) return false;
    return true;
  });
  const selRows = rows.filter((r) => sel.includes(r.id));
  const count = (b: ReconBucket) => rows.filter((r) => r.bucket === b).length;

  const setScanIp = (list: ReconRow[]) => {
    const fixes = list.filter((r) => r.bucket === "mismatch" && r.node && r.iface && r.obs);
    for (const r of fixes) patchNode(r.node!.id, (n) => ({
      ...n,
      interfaces: n.interfaces.map((i) => (i.id === r.iface!.id ? { ...i, scanIp: r.obs!.ip, scanTarget: true, lastScanned: r.obs!.lastSeen, source: "both", note: `Scanner sees the node at ${r.obs!.ip}; declared ${i.ip}.` } : i)),
      history: [nodeEvent(`Scan IP of ${r.iface!.label} set to ${r.obs!.ip} (scanner saw ${r.obs!.hostname ?? "the node"} there; declared ${r.iface!.ip})`, "ip", me), ...n.history],
    }));
    if (fixes.length) { logActivity(`set the scan IP on ${fixes.length} node${fixes.length === 1 ? "" : "s"} from scanner observations`, me, "/inventory/reconciliation"); toast(`Scan IP updated on ${fixes.length} node${fixes.length === 1 ? "" : "s"}`); }
    else toast("Select IP mismatch rows to set their scan IP", "info");
    setSel([]);
  };
  const syncCmdb = (list: ReconRow[]) => {
    const fix = list.filter((r) => r.cmdbStatus === "ip_differs" && r.cmdb && r.iface);
    cmdbSlice.set((l) => l.map((c) => { const r = fix.find((x) => x.cmdb!.sysId === c.sysId); return r ? { ...c, ip: r.iface!.ip, updatedAt: new Date().toISOString() } : c; }));
    toast(fix.length ? `Updated the IP on ${fix.length} CMDB CI${fix.length === 1 ? "" : "s"}` : "No selected row has a CMDB IP difference", fix.length ? "checkCircle" : "info");
    setSel([]);
  };

  const cols: Column<ReconRow>[] = [
    { key: "bucket", header: "Result", sort: (r) => r.bucket, render: (r) => <span className={`badge tone-${BUCKET_INFO[r.bucket].tone}`}>{BUCKET_INFO[r.bucket].label}</span> },
    { key: "sources", header: "OEM · Scan · CMDB", render: (r) => (
      <span className="iv-venn">
        <span className={`iv-src ${r.iface && r.bucket !== "scanner_only" ? (r.iface.source === "scanner" ? "warn" : "on") : "off"}`} title="OEM / inventory">O</span>
        <span className={`iv-src ${r.obs ? (r.bucket === "mismatch" ? "warn" : "on") : "off"}`} title="VA scanner">S</span>
        <span className={`iv-src ${r.cmdbStatus === "match" ? "on" : r.cmdbStatus === "ip_differs" ? "warn" : "off"}`} title={CMDB_LABEL[r.cmdbStatus]}>C</span>
      </span>
    ) },
    { key: "node", header: "Inventory node", sort: (r) => r.node?.name ?? "~", render: (r) => r.node ? (
      <div style={{ maxWidth: 220 }}><div className="strong ellipsis" title={r.node.name}>{r.node.name}</div><div className="muted xs row" style={{ gap: 4 }}><TypeChip type={r.node.nodeType} plain />{r.bucket === "scanner_only" && <StateBadge state={r.node.state} short />}</div></div>
    ) : <span className="faint small">Not in inventory</span> },
    { key: "declared", header: "Declared IP", sort: (r) => r.iface?.ip ?? "", render: (r) => r.iface ? <span className="row" style={{ gap: 6 }}><span className="mono small">{r.iface.ip}</span><PlaneTag plane={r.iface.plane} /></span> : <span className="faint">—</span> },
    { key: "scanned", header: "Scanner sees", sort: (r) => r.obs?.ip ?? "", render: (r) => r.obs ? (
      <div><div className="mono small">{r.obs.ip}{r.obs.hostname && <span className="faint"> · {r.obs.hostname}</span>}</div><div className="muted xs">{r.obs.scanner} · {r.obs.repository} · {ago(r.obs.lastSeen)}</div></div>
    ) : <span className="small iv-issue">Not seen</span> },
    { key: "cmdb", header: "CMDB", sort: (r) => r.cmdbStatus, render: (r) => <span className={`badge ${r.cmdbStatus === "match" ? "tone-low" : r.cmdbStatus === "ip_differs" ? "tone-high" : "tone-neutral"}`} title={r.cmdb ? `${r.cmdb.name} · ${r.cmdb.ip} · ${r.cmdb.className}` : undefined}>{CMDB_LABEL[r.cmdbStatus]}</span> },
    { key: "note", header: "Finding", render: (r) => <span className="small ellipsis" style={{ maxWidth: 340, display: "inline-block" }} title={r.note}>{r.note ?? (r.bucket === "matched" ? "In sync" : "")}</span> },
  ];

  const kinds = new Set(selRows.map((r) => r.bucket));
  return (
    <div className="page iv-page">
      <PageHeader title="Reconciliation" crumbs={[{ label: "Network inventory", to: "/inventory" }]} actions={<>
        <button className="btn" onClick={() => copyCsv(filtered.map((r) => ({ result: BUCKET_INFO[r.bucket].label, node: r.node?.name ?? "", node_type: r.node?.nodeType ?? "", lob: lobOf(r), declared_ip: r.iface?.ip ?? "", scanner_ip: r.obs?.ip ?? "", scanner_host: r.obs?.hostname ?? "", scanner: r.obs?.scanner ?? "", cmdb: CMDB_LABEL[r.cmdbStatus], note: r.note ?? "" })), "rows")}><Icon name="copy" size={16} />Copy as CSV</button>
        <button className="btn primary" onClick={() => setExporting(true)}><Icon name="target" size={16} />Export scan target list</button>
      </>} />
      <div className="iv-buckets">
        {(["matched", "mismatch", "oem_only", "scanner_only"] as ReconBucket[]).map((b) => (
          <button key={b} className={`iv-bucket ${bucket === b ? "on" : ""}`} onClick={() => { setBucket(bucket === b ? "all" : b); setSel([]); }}>
            <span className="row"><span className={`badge tone-${BUCKET_INFO[b].tone}`}>{BUCKET_INFO[b].label}</span></span>
            <span className="v">{count(b)}</span>
            <span className="d">{BUCKET_INFO[b].explain}</span>
          </button>
        ))}
      </div>
      <div className="iv-toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="Node, hostname or IP" />
        <FilterChip label="LOB" options={[...new Set(rows.map(lobOf))].filter(Boolean).map((l) => ({ value: l, label: l, count: rows.filter((r) => lobOf(r) === l).length }))} selected={lobs} onChange={setLobs} />
        <FilterChip label="Scanner" options={[...new Set(Object.values(LOB_SCANNER).map((s) => s.scanner))].map((s) => ({ value: s, label: s }))} selected={scanners} onChange={setScanners} />
        <FilterChip label="CMDB" options={Object.entries(CMDB_LABEL).map(([v, l]) => ({ value: v, label: l, count: rows.filter((r) => r.cmdbStatus === v).length }))} selected={cmdbF} onChange={setCmdbF} />
        {bucket !== "all" && <button className="btn ghost sm" onClick={() => setBucket("all")}><Icon name="x" size={14} />{BUCKET_INFO[bucket].label}</button>}
        <span className="spacer" /><span className="muted small">{filtered.length} rows</span>
      </div>
      {sel.length > 0 && (
        <div className="bulkbar" style={{ flexWrap: "wrap" }}>
          <span className="strong">{sel.length} selected</span><span className="spacer" />
          {kinds.has("mismatch") && <button className="btn sm" onClick={() => setScanIp(selRows)}><Icon name="target" size={14} />Set scan IP</button>}
          {kinds.has("scanner_only") && <button className="btn sm" onClick={() => setCreate(selRows.filter((r) => r.bucket === "scanner_only" && !r.node).map((r) => r.obs!))}><Icon name="plus" size={14} />Create inventory record</button>}
          {kinds.has("scanner_only") && <button className="btn sm" onClick={() => setIgnore(selRows.filter((r) => r.bucket === "scanner_only").map((r) => r.obs!))}>Ignore</button>}
          {(kinds.has("mismatch") || kinds.has("oem_only")) && <button className="btn sm" onClick={() => setOemNodes([...new Map(selRows.filter((r) => r.node && r.bucket !== "scanner_only").map((r) => [r.node!.id, r.node!])).values()])}><Icon name="mail" size={14} />Request OEM correction</button>}
          {selRows.some((r) => r.cmdbStatus === "ip_differs") && <button className="btn sm" onClick={() => syncCmdb(selRows)}>Update CMDB IP</button>}
          <button className="btn sm" onClick={() => copyCsv(selRows.map((r) => ({ result: r.bucket, node: r.node?.name ?? "", declared_ip: r.iface?.ip ?? "", scanner_ip: r.obs?.ip ?? "" })), "rows")}><Icon name="copy" size={14} />Copy</button>
          <button className="btn sm" onClick={() => setSel([])}>Clear</button>
        </div>
      )}
      <DataTable rows={filtered} columns={cols} rowKey={(r) => r.id} selectable selected={sel} onSelectedChange={setSel} pageSize={25}
        onRowClick={(r) => (r.node ? nav(`/inventory/nodes/${r.node.id}?tab=ips`) : r.obs && setCreate([r.obs]))} initialSort={{ key: "bucket", dir: "desc" }} />

      <CreateFromScanModal obs={create} onClose={() => { setCreate(null); setSel([]); }} />
      <OemRequestModal nodes={oemNodes ?? []} open={!!oemNodes} onClose={() => { setOemNodes(null); setSel([]); }} kind="ip_correction" />
      <ExportModal open={exporting} onClose={() => setExporting(false)} nodes={nodes} />
      <ConfirmDialog open={!!ignore} onClose={() => setIgnore(null)} title={`Ignore ${ignore?.length ?? 0} scanner observation${ignore?.length === 1 ? "" : "s"}?`} confirmLabel="Ignore"
        body="Ignored observations no longer show as scanner-only. Use it for test equipment or scanner artefacts, not for unknown production nodes."
        onConfirm={() => { const ids = new Set((ignore ?? []).map((o) => o.id)); scanObsSlice.set((l) => l.map((o) => (ids.has(o.id) ? { ...o, status: "ignored" } : o))); toast(`${ids.size} observation${ids.size === 1 ? "" : "s"} ignored`); setSel([]); }} />
    </div>
  );
}

function CreateFromScanModal({ obs, onClose }: { obs: ScanObservation[] | null; onClose: () => void }) {
  const me = useMe();
  const toast = useToast();
  const lobs = lobsSlice.use();
  const nav = useNavigate();
  const [type, setType] = useState("OSS");
  const [vendor, setVendor] = useState("Ericsson");
  const [state, setState] = useState<LifecycleState>("live");
  const [lob, setLob] = useState("");
  const open = !!obs && obs.length > 0;
  const first = obs?.[0];
  const create = () => {
    if (!obs) return;
    const existing = inventoryNodesSlice.get();
    let num = Math.max(0, ...existing.map((n) => Number(n.id.slice(3)) || 0));
    const now = new Date().toISOString();
    const made: NetworkNode[] = obs.map((o) => {
      num++;
      const id = `ne-${String(num).padStart(4, "0")}`;
      const l = lob || o.lob;
      const site = SITES[num % SITES.length];
      const team = TEAM_OF[l] ?? TEAM_OF["Core Network"];
      const rels = releasesFor(vendor);
      const name = (o.hostname ?? `UNKNOWN-${o.ip.replace(/\./g, "-")}`).toUpperCase();
      return {
        id, name, hostname: o.hostname ?? o.ip, serial: o.serial ?? "", nodeType: type, vendor, model: modelFor(vendor, type), swRelease: "unknown", recommendedRelease: rels[rels.length - 1],
        lob: l, site: site.site, dataCenter: site.dc, region: site.region, circle: site.circle, plmn: site.plmn, virtualization: "VNF", ownerTeam: team.team, ownerEmail: team.email,
        oemContact: `${vendor} TAC / PSIRT`, oemEmail: `psirt@${vendor.toLowerCase().replace(/[^a-z]/g, "")}.example`, state, stateSince: now, changes: [], assetIds: [], gate: {},
        interfaces: [{ id: `if-${id.slice(3)}-1`, ip: o.ip, plane: "oam", label: "OAM (discovered)", vrf: vrfFor(l, "oam"), source: "scanner", scanTarget: true, lastScanned: o.lastSeen, note: `Discovered by ${o.scanner} (${o.repository}); ports ${o.openPorts.join(", ")}` }],
        history: [nodeEvent(`Created from a ${o.scanner} observation of ${o.ip}${o.hostname ? ` (${o.hostname})` : ""}: not in the OEM inventory`, "import", me)],
        createdAt: now, updatedAt: now, origin: "scanner",
      };
    });
    inventoryNodesSlice.set((l) => [...made, ...l]);
    logActivity(`created ${made.length} inventory record${made.length === 1 ? "" : "s"} from scanner-only hosts`, me, "/inventory/nodes");
    toast(`${made.length} node${made.length === 1 ? "" : "s"} created; confirm type and OEM with the owner`);
    onClose();
    if (made.length === 1) nav(`/inventory/nodes/${made[0].id}`);
  };
  return (
    <Modal open={open} onClose={onClose} title={obs && obs.length > 1 ? `Create ${obs.length} inventory records` : "Create inventory record"}
      footer={<><span className="muted small">The node starts with one OAM interface: the address the scanner saw.</span><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={create}>Create</button></>}>
      {first && obs!.length === 1 && <div className="kv"><dt>Seen at</dt><dd className="mono">{first.ip}</dd><dt>Hostname</dt><dd>{first.hostname ?? "Not resolved"}</dd><dt>Scanner</dt><dd>{first.scanner} · {first.repository}</dd><dt>OS / ports</dt><dd>{first.os ?? "—"} · {first.openPorts.join(", ")}</dd></div>}
      {obs && obs.length > 1 && <div className="muted small">{obs.map((o) => o.hostname ?? o.ip).join(", ")}</div>}
      <div className="grid g2">
        <Field label="Node type"><Select value={type} onChange={setType} options={NF_CATALOG.map((t) => ({ value: t.key, label: `${t.key} — ${t.full}` }))} /></Field>
        <Field label="OEM / vendor"><Select value={vendor} onChange={setVendor} options={["Ericsson", "Nokia", "Huawei", "Samsung", "ZTE", "Cisco", "Juniper", "Mavenir", "Oracle", "Amdocs", "VMware", "Unknown"]} /></Field>
        <Field label="Line of business" hint="Default: the LOB of the scan zone that saw it"><Select value={lob} onChange={setLob} placeholder={`Scan zone LOB (${first?.lob ?? ""})`} options={lobs.map((l) => l.name)} /></Field>
        <Field label="Lifecycle state"><Select value={state} onChange={(v) => setState(v as LifecycleState)} options={STATES.map((s) => ({ value: s.value, label: s.label }))} /></Field>
      </div>
      <div><TypeChip type={type} /></div>
    </Modal>
  );
}

function ExportModal({ open, onClose, nodes }: { open: boolean; onClose: () => void; nodes: NetworkNode[] }) {
  const copyCsv = useCopyCsv();
  const [lob, setLob] = useState("");
  const [scanner, setScanner] = useState("");
  const rows = scanTargetRows(nodes, { lob: lob || undefined, scanner: scanner || undefined });
  const groups = rows.reduce((m, r) => m.set(`${r.scanner} · ${r.repository}`, (m.get(`${r.scanner} · ${r.repository}`) ?? 0) + 1), new Map<string, number>());
  const excluded = nodes.filter((n) => ["non_live", "archived", "planned", "received", "integration"].includes(n.state)).length;
  return (
    <Modal open={open} onClose={onClose} title="Export scan target list"
      footer={<><span className="muted small">{excluded} nodes not in scope (planned, pre-prod, non-live, archived) are left out.</span><div className="spacer" /><button className="btn" onClick={onClose}>Close</button>
        <button className="btn" onClick={() => copyCsv(rows.map((r) => ({ scan_ip: r.scan_ip })), "scan IPs")}>Copy IPs only</button>
        <button className="btn primary" onClick={() => copyCsv(rows, "scan targets")}><Icon name="copy" size={16} />Copy as CSV</button></>}>
      <div className="grid g2">
        <Field label="Scanner"><Select value={scanner} onChange={setScanner} placeholder="All scanners" options={[...new Set(Object.values(LOB_SCANNER).map((s) => s.scanner))]} /></Field>
        <Field label="Line of business"><Select value={lob} onChange={setLob} placeholder="All LOBs" options={[...new Set(nodes.map((n) => n.lob))]} /></Field>
      </div>
      <div className="iv-panel">
        <div className="strong">{rows.length} scan targets</div>
        {[...groups.entries()].map(([k, c]) => <div key={k} className="row small"><span className="grow">{k}</span><span className="mono">{c}</span></div>)}
        {!rows.length && <div className="muted small">No target for this selection.</div>}
      </div>
      <div className="muted small">Each row carries the scan IP (NAT'd or OAM address where it differs from the declared IP), the declared IP, plane, VRF and the node. Lawful intercept interfaces are never exported.</div>
    </Modal>
  );
}
