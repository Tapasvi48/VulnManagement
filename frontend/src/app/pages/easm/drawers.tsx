import { useState } from "react";
import { Modal, Field, useToast, Badge } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { people as peopleList } from "../../data/core";
import { eaLobs } from "../../data/easm";
import { BrandIcon } from "../../ui/brands";
import { AssetDrawer } from "../../components/AssetDrawer";
import { tagLibrarySlice, lobName, isOpen, type EaHost, type EaFinding, type EaTarget, type AssetLink } from "../../data/easm";
import { eaUi, openAsset, Brand, ESelect, sevCounts, SevStack } from "./common";
import { setHostOwner, setHostTags } from "./actions";

/** Console assets for a host's IP within its LOB. Ambiguity is shown, never resolved by merging. */
export function AssetContext({ link, compact }: { link: AssetLink; compact?: boolean }) {
  const head = link.state === "linked" ? "Linked console asset" : link.state === "ambiguous" ? `IP maps to ${link.matches.length} assets in ${lobName(link.lob)}` : `No console asset at this IP in ${lobName(link.lob)}`;
  return (
    <div className={`ea-link ${link.state}`}>
      <div className="row" style={{ gap: 8 }}>
        <Icon name={link.state === "linked" ? "link" : link.state === "ambiguous" ? "alert" : "search"} size={16} />
        <span className="strong small grow">{head}</span>
        {link.state === "ambiguous" && <span className="ea-pill bad">Ambiguous</span>}
      </div>
      {link.state === "ambiguous" && !compact && <div className="small muted">These assets share the address (e.g. a VM on its KVM host's management IP). They stay separate records — pick the right one when you raise a ticket.</div>}
      {link.matches.map((a) => (
        <div key={a.id} className="ea-asset" onClick={() => openAsset(a.id)} title="Open console asset">
          <Icon name={a.kind === "network-element" ? "cpu" : "server"} size={15} />
          <span className="grow ellipsis"><span className="strong">{a.displayName}</span> <span className="muted small">{a.hostType ?? a.kind}{a.nodeType ? ` · ${a.nodeType}` : ""}</span></span>
          {a.oem && <span className="tag" title={`OEM ${a.oem}`}><Brand name={a.oem} size={12}>{a.oem}</Brand></span>}
          {a.edrInstalled ? <span className="ea-pill live" title={a.edrProduct}>{a.edrProduct ? <BrandIcon name={a.edrProduct} size={12} /> : null}EDR</span> : <span className="ea-pill bad">No EDR</span>}
          <span className="ea-pill">C{a.criticality}</span>
        </div>
      ))}
      {link.elsewhere.length > 0 && (
        <div className="small muted">
          Same IP in other LOBs (not linked): {link.elsewhere.slice(0, 4).map((a, i) => <span key={a.id}>{i > 0 && ", "}<a className="link" onClick={() => openAsset(a.id)}>{a.displayName}</a> ({a.lob})</span>)}{link.elsewhere.length > 4 && ` +${link.elsewhere.length - 4}`}
        </div>
      )}
      {link.state === "unlinked" && !compact && !link.elsewhere.length && <div className="small muted">External addresses are usually NAT or load-balancer fronts. Set an owner below, or mark the host third-party if it isn't yours.</div>}
    </div>
  );
}

export function OwnerModal({ host, target, onClose }: { host: EaHost; target?: EaTarget; onClose: () => void }) {
  const toast = useToast();
  const [owner, setOwner] = useState(host.owner ?? "");
  const [lob, setLob] = useState(host.lob ?? "");
  return (
    <Modal open onClose={onClose} title="Owner and line of business" size="small"
      footer={<><button className="btn ghost" onClick={async () => { const r = await setHostOwner(host.id, host.ip, "", ""); toast(r.message, r.ok ? "check" : "alert"); onClose(); }}>Clear override</button><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={async () => { const r = await setHostOwner(host.id, host.ip, owner, lob); toast(r.message, r.ok ? "check" : "alert"); if (r.ok) onClose(); }}>Save</button></>}>
      <div className="muted small">Empty values fall back to the seed's owner ({target?.owner || "none"}) and LOB ({lobName(target?.lob)}).{host.surface === "internal" && " Internal hosts keep their seed's LOB, because the same private IP exists in other LOBs."}</div>
      <Field label="Owner"><ESelect value={owner} onChange={setOwner} placeholder="Seed default" options={peopleList().map(([n, e]) => ({ value: e, label: n }))} /></Field>
      <Field label="Line of business"><ESelect value={lob} onChange={setLob} placeholder="Seed default" disabled={host.surface === "internal"} options={eaLobs().map((l) => ({ value: l.id, label: l.name }))} /></Field>
    </Modal>
  );
}
export function TagsModal({ host, onClose }: { host: EaHost; onClose: () => void }) {
  const toast = useToast();
  const lib = tagLibrarySlice.use();
  const [tags, setTags] = useState<string[]>(host.tags);
  const [nw, setNw] = useState("");
  const all = [...new Set([...lib, ...tags])];
  return (
    <Modal open onClose={onClose} title={`Tags · ${host.ip}`} size="small"
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={async () => { const r = await setHostTags(host.id, host.ip, tags); toast(r.message); onClose(); }}>Save tags</button></>}>
      <div className="ea-chips">
        {all.map((t) => <button key={t} className={`fchip ${tags.includes(t) ? "active" : ""}`} style={{ height: 28 }} onClick={() => setTags(tags.includes(t) ? tags.filter((x) => x !== t) : [...tags, t])}>{tags.includes(t) && <Icon name="check" size={13} />}{t}</button>)}
      </div>
      <div className="row">
        <input className="input" placeholder="New tag (letters, digits, - and _)" value={nw} maxLength={40} onChange={(e) => setNw(e.target.value.replace(/[^\w-]/g, ""))} onKeyDown={(e) => { if (e.key === "Enter" && nw) { tagLibrarySlice.set((l) => [...new Set([...l, nw])]); setTags([...new Set([...tags, nw])]); setNw(""); } }} />
        <button className="btn" disabled={!nw} onClick={() => { tagLibrarySlice.set((l) => [...new Set([...l, nw])]); setTags([...new Set([...tags, nw])]); setNw(""); }}>Add</button>
      </div>
    </Modal>
  );
}
export function SnapshotModal({ url, title, server, onClose }: { url: string; title: string; server: string; onClose: () => void }) {
  const html = `<!DOCTYPE html>\n<html lang="en">\n<head>\n  <meta charset="utf-8">\n  <title>${title}</title>\n  <meta name="generator" content="${server}">\n  <link rel="stylesheet" href="/assets/app.css">\n</head>\n<body>\n  <header class="top">${title}</header>\n  <main id="app"><!-- rendered client-side --></main>\n  <script src="/assets/app.js"></script>\n</body>\n</html>`;
  return <Modal open onClose={onClose} title="HTML snapshot" size="wide"><div className="muted small">What {url} served on the last scan, shown as text (never rendered).</div><pre className="ea-pre" style={{ maxHeight: 420 }}>{html}</pre></Modal>;
}

export function RemarkModal({ title, label, onSubmit, onClose }: { title: string; label: string; onSubmit: (remark: string) => void; onClose: () => void }) {
  const [v, setV] = useState("");
  return (
    <Modal open onClose={onClose} title={title} size="small" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={v.trim().length < 4} onClick={() => { onSubmit(v.trim()); onClose(); }}>Save</button></>}>
      <Field label={label} hint="Stored with the finding and shown in the audit trail. A risk-accepted finding is never auto-closed or auto-reopened by a scan."><textarea className="textarea" value={v} onChange={(e) => setV(e.target.value)} autoFocus maxLength={2000} /></Field>
    </Modal>
  );
}

export function AssetLayer() {
  const ui = eaUi.use();
  return <AssetDrawer assetId={ui.asset} onClose={() => eaUi.set((s) => ({ ...s, asset: null }))} />;
}
/** Severity mix for a set of findings (used in a few tables). */
export function MixCell({ list }: { list: EaFinding[] }) {
  const c = sevCounts(list.filter(isOpen));
  const tot = c.critical + c.high + c.medium + c.low + c.info;
  if (!tot) return <span className="faint">—</span>;
  return <span className="row" style={{ gap: 6 }}><span style={{ width: 60 }}><SevStack counts={c} /></span><span className="mono small">{tot}</span></span>;
}
export { Badge };
