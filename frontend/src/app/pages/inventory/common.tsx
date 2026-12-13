/** Shared pieces of the network inventory area. */
import { useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router-dom";
import { assetsSlice, logActivity, sessionSlice, vulnsSlice, type Asset } from "../../data/core";
import { critLabel, nodeTypePolicySlice, nodeTypesSlice } from "../../data/governance";
import { backendSlice } from "../../data/platform";
import {
  DOMAINS, GATE_ITEMS, NF_CATALOG, NODE_CRIT_SOURCE_LABEL, PLANE_LABEL, PLANE_TONE, SOURCE_LABEL, STATES, evalGate, inventoryNodesSlice, isIpv4, nfOf,
  nodeCriticality, nodeEvent, oemRequestsSlice, patchNode, raiseChange, stateOf, vrfFor,
  type ChangeRequest, type IpSource, type OemRequest, type LifecycleState, type NetworkNode, type NodeCrit, type NodeInterface, type Plane, type VulnLite,
} from "../../data/inventory";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { SendEmailModal } from "../../components/SendEmailModal";
import { Badge, Callout, Field, Modal, Select, Toggle, copyText, cx, toCsv, useToast } from "../../ui/kit";

export const useMe = () => sessionSlice.useSelect((s) => s.userEmail);
export const shortName = (email?: string) => (email ? email.split("@")[0].split(".").map((s) => s[0]?.toUpperCase() + s.slice(1)).join(" ") : "—");

/** Assets by id, light vulnerability rows and the node type registry, memoised for the inventory pages. */
export function useInvCtx() {
  const assets = assetsSlice.use();
  const vulns = vulnsSlice.use();
  const types = nodeTypesSlice.use();
  const policy = nodeTypePolicySlice.use();
  return useMemo(() => {
    const assetsById = new Map<string, Asset>(assets.map((a) => [a.id, a]));
    const vl: VulnLite[] = vulns.map((v) => ({ id: v.id, severity: v.severity, kev: v.kev, status: v.status, assetIds: v.assetIds }));
    const crit = (n: NetworkNode) => nodeCriticality(n, types, policy);
    return { assetsById, vulns: vl, crit, types, policy };
  }, [assets, vulns, types, policy]);
}
export type InvCtx = ReturnType<typeof useInvCtx>;

/* ---------------------------------------------------------------- badges */
export function StateBadge({ state, short }: { state: LifecycleState; short?: boolean }) {
  const s = stateOf(state);
  return <span className={cx("badge", `tone-${s.tone}`)} title={s.hint}><span className="iv-dot" />{short ? s.short : s.label}</span>;
}
export function CritBadge({ crit, compact }: { crit: NodeCrit; compact?: boolean }) {
  const tone = crit.level >= 5 ? "crit" : crit.level === 4 ? "high" : crit.level === 3 ? "med" : "neutral";
  return (
    <span className="row" style={{ gap: 6 }} title={`${critLabel(crit.level)} (level ${crit.level}) · source: ${NODE_CRIT_SOURCE_LABEL[crit.source]}${crit.classified ? ` (${crit.registryName})` : ""}`}>
      <span className={cx("badge", `tone-${tone}`)}>{crit.level} · {critLabel(crit.level)}</span>
      {!compact && <span className="faint xs ellipsis">{crit.source === "node-type" ? `Registry: ${crit.registryName}` : NODE_CRIT_SOURCE_LABEL[crit.source]}</span>}
    </span>
  );
}
export function PlaneTag({ plane }: { plane: Plane }) {
  return <span className={cx("badge sq", `tone-${PLANE_TONE[plane]}`)} title={PLANE_LABEL[plane]}>{plane === "li" && <Icon name="lock" size={11} />}{PLANE_LABEL[plane].split(" / ")[0].replace(" (out of band)", "")}</span>;
}
export function SourceTag({ source }: { source: IpSource }) {
  const tone = source === "both" ? "low" : source === "oem" ? "neutral" : source === "scanner" ? "violet" : "info";
  return <span className={cx("badge", `tone-${tone}`)}>{SOURCE_LABEL[source]}</span>;
}

/* ---------------------------------------------------------------- hover card (portalled: never clipped by tables) */
export function HoverCard({ children, content, width = 340 }: { children: ReactNode; content: ReactNode; width?: number }) {
  const ref = useRef<HTMLSpanElement>(null);
  const [pos, setPos] = useState<{ x: number; y: number; above: boolean } | null>(null);
  const show = () => {
    const el = ref.current; if (!el) return;
    const r = el.getBoundingClientRect();
    const above = r.bottom + 300 > window.innerHeight && r.top > 300;
    setPos({ x: Math.max(8, Math.min(r.left, window.innerWidth - width - 12)), y: above ? r.top - 8 : r.bottom + 8, above });
  };
  return (
    <span ref={ref} className="iv-hover" tabIndex={0} onMouseEnter={show} onMouseLeave={() => setPos(null)} onFocus={show} onBlur={() => setPos(null)}>
      {children}
      {pos && createPortal(<div className="iv-hovercard" role="tooltip" style={{ left: pos.x, top: pos.y, width, transform: pos.above ? "translateY(-100%)" : undefined }}>{content}</div>, document.body)}
    </span>
  );
}
/** Node type name with the telco knowledge card on hover. */
export function TypeChip({ type, plain }: { type: string; plain?: boolean }) {
  const nf = nfOf(type);
  if (!nf) return <span className="row" style={{ gap: 6 }}><span className={plain ? "" : "strong"}>{type}</span><span className="badge tone-high" title="Not in the telco catalog: classify it in the node type registry">New type</span></span>;
  return (
    <HoverCard content={<NfCard type={type} />}>
      <span className={cx("iv-type", plain && "plain")}>{nf.key}<Icon name="info" size={12} /></span>
    </HoverCard>
  );
}
export function NfCard({ type }: { type: string }) {
  const nf = nfOf(type);
  if (!nf) return null;
  return (
    <div className="col" style={{ gap: 8 }}>
      <div className="row" style={{ gap: 8 }}><span className="strong">{nf.key}</span><span className="muted small grow ellipsis">{nf.full}</span><Badge tone="neutral">{nf.domain}</Badge></div>
      <div className="small" style={{ color: "var(--ink-2)" }}>{nf.what}</div>
      <div className="row wrap" style={{ gap: 4 }}>{nf.interfaces.slice(0, 5).map((i) => <span key={i.name} className="tag mono xs" title={i.proto}>{i.name} · {i.port}</span>)}</div>
      <div className="xs muted">Default criticality {nf.defaultCrit} ({critLabel(nf.defaultCrit)}): {nf.critWhy}</div>
      <Link to={`/inventory/knowledge?type=${encodeURIComponent(nf.key)}`} className="link xs" onClick={(e) => e.stopPropagation()}>Open in Telco knowledge</Link>
    </div>
  );
}

/* ---------------------------------------------------------------- misc */
export function useCopyCsv() {
  const toast = useToast();
  return async (rows: Record<string, unknown>[], what: string) => {
    if (!rows.length) { toast("Nothing to copy", "info"); return; }
    const ok = await copyText(toCsv(rows));
    toast(ok ? `Copied ${rows.length} ${what} as CSV` : "The browser blocked clipboard access", ok ? "copy" : "alert");
  };
}
export const TYPE_OPTIONS = () => {
  const groups = DOMAINS.flatMap((d) => NF_CATALOG.filter((t) => t.domain === d).map((t) => ({ value: t.key, label: `${t.key} — ${d}` })));
  return groups;
};
export const STATE_OPTIONS = STATES.map((s) => ({ value: s.value, label: s.label }));

/* ---------------------------------------------------------------- interface editor */
export function InterfaceModal({ node, iface, open, onClose }: { node: NetworkNode; iface?: NodeInterface; open: boolean; onClose: () => void }) {
  const me = useMe();
  const toast = useToast();
  const all = inventoryNodesSlice.use();
  const init = (): NodeInterface => iface ?? { id: `if-${node.id.slice(3)}-${Date.now().toString(36)}`, ip: "", plane: "oam", label: "OAM", vrf: vrfFor(node.lob, "oam"), source: "oem", scanTarget: true };
  const [f, setF] = useState<NodeInterface>(init);
  const [lastKey, setLastKey] = useState("");
  const key = `${open}-${iface?.id ?? "new"}`;
  if (key !== lastKey) { setLastKey(key); setF(init()); }
  const vrfs = useMemo(() => [...new Set(all.flatMap((n) => n.interfaces.map((i) => i.vrf)))].sort(), [all]);
  const ipOk = isIpv4(f.ip);
  const scanOk = !f.scanIp || isIpv4(f.scanIp);
  const clash = ipOk ? all.flatMap((n) => n.interfaces.filter((i) => i.ip === f.ip && i.id !== f.id).map((i) => ({ n, i }))) : [];
  const sameVrf = clash.filter((c) => c.i.vrf === f.vrf && c.n.id !== node.id);
  const save = () => {
    const clean: NodeInterface = { ...f, ip: f.ip.trim(), scanIp: f.scanIp?.trim() || undefined, scanTarget: f.plane === "li" ? false : f.scanTarget };
    patchNode(node.id, (n) => ({
      ...n,
      interfaces: iface ? n.interfaces.map((i) => (i.id === iface.id ? clean : i)) : [...n.interfaces, clean],
      history: [nodeEvent(iface ? `Edited interface ${clean.label} (${iface.ip !== clean.ip ? `${iface.ip} → ${clean.ip}` : clean.ip}${(iface.scanIp ?? "") !== (clean.scanIp ?? "") ? `, scan IP ${clean.scanIp ?? "= declared IP"}` : ""})` : `Added interface ${clean.label} ${clean.ip} (${PLANE_LABEL[clean.plane]})`, "ip", me), ...n.history],
    }));
    logActivity(`${iface ? "edited" : "added"} interface ${clean.ip} on ${node.name}`, me, `/inventory/nodes/${node.id}`);
    toast(iface ? "Interface updated" : "Interface added");
    onClose();
  };
  return (
    <Modal open={open} onClose={onClose} title={iface ? `Edit interface · ${node.name}` : `Add interface · ${node.name}`}
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!ipOk || !scanOk || !f.label.trim()} onClick={save}>{iface ? "Save" : "Add interface"}</button></>}>
      <div className="grid g2">
        <Field label="Declared IP" hint={f.ip && !ipOk ? "Not a valid IPv4 address" : "As given by the OEM or the IP plan"}>
          <input className={cx("input mono", f.ip && !ipOk && "iv-bad")} value={f.ip} placeholder="10.21.4.17" onChange={(e) => setF({ ...f, ip: e.target.value })} autoFocus />
        </Field>
        <Field label="Plane / purpose">
          <Select value={f.plane} onChange={(v) => setF({ ...f, plane: v as Plane, vrf: vrfFor(node.lob, v as Plane), scanTarget: v === "li" ? false : f.scanTarget })} options={(Object.keys(PLANE_LABEL) as Plane[]).map((p) => ({ value: p, label: PLANE_LABEL[p] }))} />
        </Field>
        <Field label="Interface label" hint="Reference point or role, e.g. S6a Diameter, N3 GTP-U"><input className="input" value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })} /></Field>
        <Field label="VRF">
          <input className="input mono" list="iv-vrfs" value={f.vrf} onChange={(e) => setF({ ...f, vrf: e.target.value.toUpperCase() })} />
          <datalist id="iv-vrfs">{vrfs.map((v) => <option key={v} value={v} />)}</datalist>
        </Field>
        <Field label="VLAN"><input className="input mono" inputMode="numeric" value={f.vlan ?? ""} onChange={(e) => setF({ ...f, vlan: e.target.value ? Number(e.target.value.replace(/\D/g, "")) || undefined : undefined })} /></Field>
        <Field label="Source">
          <Select value={f.source} onChange={(v) => setF({ ...f, source: v as IpSource })} options={(Object.keys(SOURCE_LABEL) as IpSource[]).map((s) => ({ value: s, label: SOURCE_LABEL[s] }))} />
        </Field>
      </div>
      {f.plane === "li" ? (
        <Callout tone="warn" icon="lock" title="Lawful intercept interface">LI interfaces are restricted and never put in a scan target list. Access goes through the LI team.</Callout>
      ) : (
        <div className="iv-panel">
          <div className="row"><div className="grow"><div className="strong">VA scan target</div><div className="muted small">Include this interface in the scanner's target list for {node.lob}.</div></div><Toggle on={f.scanTarget} onChange={(v) => setF({ ...f, scanTarget: v })} label="Scan target" /></div>
          {f.scanTarget && (
            <Field label="Scan IP" hint={f.scanIp && !scanOk ? "Not a valid IPv4 address" : "Leave empty when the scanner reaches the declared IP. Set it when the scanner must use a NAT'd or OAM address."}>
              <input className={cx("input mono", f.scanIp && !scanOk && "iv-bad")} value={f.scanIp ?? ""} placeholder={f.ip || "same as declared IP"} onChange={(e) => setF({ ...f, scanIp: e.target.value })} />
            </Field>
          )}
        </div>
      )}
      <Field label="Note"><textarea className="textarea" style={{ minHeight: 60 }} value={f.note ?? ""} onChange={(e) => setF({ ...f, note: e.target.value || undefined })} /></Field>
      {sameVrf.length > 0 && <Callout tone="warn" icon="alert" title="Same IP in the same VRF">{sameVrf.map((c) => `${c.n.name} (${c.i.label})`).join(", ")} already use {f.ip} in {f.vrf}. Two unrelated nodes cannot both answer on it: check the address or the VRF.</Callout>}
      {sameVrf.length === 0 && clash.length > 0 && <Callout tone="info" icon="info">{f.ip} also exists in {[...new Set(clash.map((c) => c.i.vrf))].join(", ")} ({clash.length} interface{clash.length === 1 ? "" : "s"}). Separate VRFs are allowed; the scanner must scan it from the {node.lob} scan zone.</Callout>}
    </Modal>
  );
}

/* ---------------------------------------------------------------- lifecycle transition */
export function TransitionModal({ node, to, open, onClose, ctx }: { node: NetworkNode; to: LifecycleState | null; open: boolean; onClose: () => void; ctx: InvCtx }) {
  const me = useMe();
  const toast = useToast();
  const backend = backendSlice.useSelect((b) => b.baseUrl.trim());
  const [note, setNote] = useState("");
  const [type, setType] = useState<ChangeRequest["type"]>("Normal");
  const [override, setOverride] = useState(false);
  const [just, setJust] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [lastKey, setLastKey] = useState("");
  const key = `${open}-${node.id}-${to}`;
  if (key !== lastKey) { setLastKey(key); setNote(""); setType(to === "maintenance" ? "Normal" : to === "received" || to === "integration" ? "Standard" : "Normal"); setOverride(false); setJust(""); setErr(null); setBusy(false); }
  if (!to) return null;
  const gate = evalGate(node, ctx.vulns, ctx.assetsById);
  const needsGate = to === "live" && node.state === "security_acceptance";
  const blocked = needsGate && !gate.passed && !(override && just.trim().length >= 15);
  const leavingScope = to === "non_live";
  const go = async () => {
    setBusy(true); setErr(null);
    const ch = await raiseChange(node, node.state, to, note || `Move ${node.name} to ${stateOf(to).label}`, me, type);
    const from = node.state;
    patchNode(node.id, (n) => ({
      ...n, state: to, stateSince: new Date().toISOString(),
      changes: [...n.changes, ch],
      gateOverride: needsGate && !gate.passed ? { by: me, at: new Date().toISOString(), justification: just.trim() } : n.gateOverride,
      history: [
        nodeEvent(`${stateOf(from).label} → ${stateOf(to).label} (${ch.number}${ch.via === "backend" ? ", ServiceNow" : ""})${note ? `: ${note}` : ""}`, "lifecycle", me),
        ...(needsGate && !gate.passed ? [nodeEvent(`Security gate overridden with ${gate.open} open item${gate.open === 1 ? "" : "s"}: ${just.trim()}`, "gate", me)] : []),
        ...(ch.error ? [nodeEvent(`ServiceNow call failed, change recorded locally: ${ch.error}`, "change", "system")] : []),
        ...n.history,
      ],
    }));
    logActivity(`moved ${node.name} to ${stateOf(to).label} (${ch.number})`, me, `/inventory/nodes/${node.id}`);
    setBusy(false);
    if (ch.error) { setErr(ch.error); toast(`Moved to ${stateOf(to).short}; ServiceNow failed, ${ch.number} recorded locally`, "alert"); return; }
    toast(`${node.name} → ${stateOf(to).short} · ${ch.number}`);
    onClose();
  };
  return (
    <Modal open={open} onClose={onClose} title={`Move to ${stateOf(to).label}`} size="wide"
      footer={<>
        <span className="muted small">{backend ? <>Raises the change in ServiceNow through {backend}</> : <>Demo mode: the ServiceNow change request is simulated</>}</span>
        <div className="spacer" />
        {err ? <button className="btn primary" onClick={onClose}>Close</button> : <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className={cx("btn", leavingScope ? "danger solid" : "primary")} disabled={blocked || busy} onClick={go}>{busy ? "Raising change…" : `Raise change & move`}</button>
        </>}
      </>}>
      <div className="iv-flow"><StateBadge state={node.state} /><Icon name="arrowRight" size={16} /><StateBadge state={to} /><span className="spacer" /><span className="muted small ellipsis">{node.name} · {node.nodeType} · {node.vendor}</span></div>
      {err && <Callout tone="warn" icon="alert" title="ServiceNow did not accept the change">{err}<div className="small" style={{ marginTop: 4 }}>The node moved and the change request was recorded locally; raise it in ServiceNow by hand or retry from the node's Lifecycle tab.</div></Callout>}
      {needsGate && <GateList items={gate.items} compact />}
      {needsGate && !gate.passed && (
        <div className="iv-panel">
          <div className="row"><div className="grow"><div className="strong">Override the security gate</div><div className="muted small">{gate.open} item{gate.open === 1 ? "" : "s"} still open. Going live needs a recorded justification (CAB / risk owner).</div></div><Toggle on={override} onChange={setOverride} label="Override" /></div>
          {override && <Field label="Justification" hint="At least 15 characters; stored on the node and in the change request"><textarea className="textarea" style={{ minHeight: 70 }} value={just} onChange={(e) => setJust(e.target.value)} placeholder="e.g. Emergency capacity, CAB-2291 approved; EDR rollout tracked in CHG…" /></Field>}
        </div>
      )}
      {leavingScope && <Callout tone="warn" icon="alert" title="Node leaves service">Its scan IPs drop out of every scan target list and its findings are reported as out of scope. Vulnerability records are not changed unless you resolve them from the node's Vulnerabilities tab.</Callout>}
      {to === "live" && node.state !== "security_acceptance" && <Callout tone="info" icon="info">Returning to service from {stateOf(node.state).label.toLowerCase()}: the security gate passed earlier is kept.</Callout>}
      <div className="grid g2">
        <Field label="Change type"><Select value={type} onChange={(v) => setType(v as ChangeRequest["type"])} options={["Standard", "Normal", "Emergency"]} /></Field>
        <Field label="CMDB CI"><input className="input mono" readOnly value={node.snowCi ?? "Not registered (a CI is created with the change)"} /></Field>
      </div>
      <Field label="Change description"><textarea className="textarea" style={{ minHeight: 70 }} value={note} onChange={(e) => setNote(e.target.value)} placeholder={`Move ${node.name} to ${stateOf(to).label}`} /></Field>
    </Modal>
  );
}

export function GateList({ items, compact, onToggle }: { items: ReturnType<typeof evalGate>["items"]; compact?: boolean; onToggle?: (key: (typeof GATE_ITEMS)[number]["key"], done: boolean) => void }) {
  return (
    <div className="iv-gate">
      {items.map((g) => (
        <div key={g.key} className={cx("iv-gate-row", compact && "compact")}>
          <span className={cx("iv-gate-ico", g.status)}>{g.status === "fail" ? <Icon name="x" size={13} /> : g.status === "na" ? <Icon name="minus" size={13} /> : <Icon name="check" size={13} />}</span>
          <div className="grow" style={{ minWidth: 0 }}>
            <div className="row" style={{ gap: 6 }}><span className="strong ellipsis">{g.label}</span>{g.auto ? <span className="badge tone-neutral">Automatic</span> : <span className="badge outline">Checklist</span>}</div>
            <div className="muted small">{g.detail}</div>
          </div>
          {onToggle && g.status !== "na" && (g.status === "fail" || g.state?.done) && (
            <button className="btn sm" onClick={() => onToggle(g.key, !g.state?.done)}>{g.state?.done ? "Undo sign-off" : g.auto ? "Sign off manually" : "Mark done"}</button>
          )}
        </div>
      ))}
    </div>
  );
}

/* ---------------------------------------------------------------- OEM correction request */
export function OemRequestModal({ nodes, open, onClose, kind = "ip_correction", ip, prefill }: { nodes: NetworkNode[]; open: boolean; onClose: () => void; kind?: OemRequest["kind"]; ip?: string; prefill?: string }) {
  const me = useMe();
  const toast = useToast();
  const [note, setNote] = useState("");
  const [lastKey, setLastKey] = useState("");
  const [emailFor, setEmailFor] = useState<{ nodeId: string; to: string[] } | null>(null);
  const key = `${open}-${nodes.map((n) => n.id).join(",")}-${ip}`;
  const vendors = [...new Set(nodes.map((n) => n.vendor))];
  if (key !== lastKey) {
    setLastKey(key);
    setNote(prefill ?? (kind === "typo"
      ? `The delivered inventory lists ${ip ?? "an address"} for ${nodes.map((n) => n.name).join(", ")}, which collides with another element in the same VRF and never answers our VA scanner. Please confirm the correct address and send a corrected delivery sheet.`
      : kind === "missing_oam" ? `Please provide the OAM / management IP for ${nodes.map((n) => n.name).join(", ")}. The declared list only contains signalling addresses, which our VA scanner cannot assess.`
      : `Our VA scanner sees ${nodes.map((n) => n.name).join(", ")} at a different address from the one in your delivery inventory. Please confirm the in-service IP plan for these elements.`));
  }
  const send = (andEmail = false) => {
    if (andEmail && nodes.length) setEmailFor({ nodeId: nodes[0].id, to: [...new Set(nodes.map((n) => n.oemEmail).filter(Boolean))] });
    const at = new Date().toISOString();
    oemRequestsSlice.set((l) => [...nodes.map((n) => ({ id: `oem-${n.id}-${Date.now().toString(36)}`, nodeId: n.id, ip, kind, note, to: n.oemEmail, at, by: me, status: "requested" as const })), ...l]);
    for (const n of nodes) patchNode(n.id, (x) => ({ ...x, history: [nodeEvent(`Requested an IP correction from ${x.oemContact}${ip ? ` for ${ip}` : ""}`, "ip", me), ...x.history] }));
    logActivity(`requested OEM IP correction for ${nodes.length} node${nodes.length === 1 ? "" : "s"}`, me, "/inventory/reconciliation");
    toast(`Correction request recorded for ${vendors.join(", ")}`);
    onClose();
  };
  return (
    <>
      <Modal open={open} onClose={onClose} title={<span className="row" style={{ gap: 8 }}>{vendors.length === 1 && <BrandIcon name={vendors[0]} size={20} />}Request OEM correction</span>}
        footer={<><span className="muted small">Recorded on each node. Email the OEM now or send it through your support channel.</span><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn" disabled={!note.trim() || !nodes.length} onClick={() => send(false)}>Record only</button><button className="btn primary" disabled={!note.trim() || !nodes.length} onClick={() => send(true)}><Icon name="mail" size={15} /> Record and email</button></>}>
        <div className="kv"><dt>OEM contacts</dt><dd>{[...new Set(nodes.map((n) => `${n.oemContact} <${n.oemEmail}>`))].join(", ")}</dd><dt>Nodes</dt><dd style={{ overflowWrap: "anywhere" }}>{nodes.map((n) => n.name).join(", ")}</dd></div>
        <Field label="Request"><textarea className="textarea" style={{ minHeight: 120 }} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
      </Modal>
      <SendEmailModal open={!!emailFor} onClose={() => setEmailFor(null)} context={emailFor ? { kind: "node", id: emailFor.nodeId } : undefined} defaultTo={emailFor?.to} />
    </>
  );
}
export const NO_GATE_KEYS = GATE_ITEMS.length;

/** OEM / vendor name with its company icon. */
export function VendorChip({ vendor, size = 15 }: { vendor: string; size?: number }) {
  return <span className="row" style={{ gap: 6, flexWrap: "nowrap", minWidth: 0, display: "inline-flex", maxWidth: "100%" }} title={vendor}><BrandIcon name={vendor} size={size} /><span className="ellipsis">{vendor}</span></span>;
}
