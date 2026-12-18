import { useState, type ReactNode } from "react";
import { Modal, Field, useToast, Badge, Progress } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { people as peopleList, assetsSlice } from "../../data/core";
import { eaLobs } from "../../data/easm";
import { BrandIcon } from "../../ui/brands";
import { AssetDrawer } from "../../components/AssetDrawer";
import { tagLibrarySlice, lobName, isOpen, hostsSlice, logEa, type EaHost, type EaFinding, type EaTarget, type AssetLink, type Attribution } from "../../data/easm";
import { easmFetch, isRemote, loadRemote } from "../../live/easm";
import { eaUi, openAsset, Brand, ESelect, sevCounts, SevStack, agoShort, dateTime } from "./common";
import { setHostOwner, setHostTags } from "./actions";
import { EdrPill, HtmlView, useSavedHtml, forgetHostCtx, invalidate, type SrvConsoleAsset } from "./inv";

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
export function SnapshotModal({ url, title, server, ip, port, onClose }: { url: string; title: string; server: string; ip?: string; port?: number; onClose: () => void }) {
  const remote = isRemote();
  const saved = useSavedHtml(remote && ip && port ? { snapshot: { ip, port } } : null);
  const demoHtml = `<!DOCTYPE html>\n<html lang="en">\n<head>\n  <meta charset="utf-8">\n  <title>${title}</title>\n  <meta name="generator" content="${server}">\n  <link rel="stylesheet" href="/assets/app.css">\n</head>\n<body>\n  <header class="top">${title}</header>\n  <main id="app"><!-- rendered client-side --></main>\n  <script src="/assets/app.js"></script>\n</body>\n</html>`;
  return (
    <Modal open onClose={onClose} title="HTML snapshot" size="wide">
      <div className="muted small" style={{ marginBottom: 8 }}>What {url} served on the last scan{remote ? "" : " (sample data)"}.</div>
      {!remote ? <HtmlView html={demoHtml} height={420} />
        : saved.loading && !saved.html ? <div className="ea-empty-sm">Loading the saved page…</div>
        : saved.error ? <div className="ea-empty-sm">{saved.error.replace(/^HTTP \d+ from [^:]+: /, "")}</div>
        : saved.html !== undefined ? <HtmlView html={saved.html} height={460} /> : <div className="ea-empty-sm">No snapshot for this service yet.</div>}
    </Modal>
  );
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

/* ---------------------------------------------------------------- console context (what the console knows about the IP) */
export function ConsoleContextCard({ asset, loading, demoLink }: { asset?: SrvConsoleAsset | null; loading?: boolean; demoLink?: AssetLink }) {
  const known = assetsSlice.use();
  if (demoLink) return <AssetContext link={demoLink} />;
  if (loading && asset === undefined) return <div className="ea-empty-sm">Reading the console inventory…</div>;
  if (!asset) return (
    <div className="ea-link unlinked">
      <div className="row" style={{ gap: 8 }}><Icon name="search" size={16} /><span className="strong small grow">No console asset has this IP</span><span className="ea-pill demo">Not in inventory</span></div>
      <div className="small muted">External addresses are often NAT or load-balancer fronts. Set an owner and LOB here, or mark the host third-party if it isn't yours.</div>
    </div>
  );
  const det = typeof asset.detections === "number" ? asset.detections : asset.detections?.total;
  const cell = (k: string, v: ReactNode) => (v === undefined || v === null || v === "" ? null : <div key={k}><span className="k">{k}</span><span className="v">{v}</span></div>);
  return (
    <div className="col" style={{ gap: 8 }}>
      <div className="ea-ctx-head">
        <Icon name="link" size={16} />
        <span className="strong small grow ellipsis">{asset.name || asset.ip}</span>
        {asset.in_inventory === 0 ? <span className="ea-pill demo">Not in inventory</span> : <span className="ea-pill live">In console inventory</span>}
        <EdrPill s={(asset.edr_status || "unknown").toLowerCase()} />
        {asset.asset_id && known.some((a) => a.id === asset.asset_id) && <button className="btn sm ghost" onClick={() => openAsset(asset.asset_id!)}><Icon name="external" size={13} />Open asset</button>}
      </div>
      <div className="ea-ctx">
        {cell("LOB", asset.lobs)}
        {cell("Support org", asset.msps)}
        {cell("Owner", asset.owner)}
        {cell("Node type", asset.node_type)}
        {cell("OS", asset.os)}
        {cell("OEM", asset.oem ? <Brand name={asset.oem} size={12}>{asset.oem}</Brand> : undefined)}
        {cell("Criticality", asset.criticality)}
        {cell("Exposure", asset.exposure ? (asset.exposure === "internet" ? "Internet-exposed" : asset.exposure) : undefined)}
        {cell("EDR detail", asset.edr_detail)}
        {cell("EDR last seen", asset.edr_last_seen ? <span title={dateTime(asset.edr_last_seen)}>{agoShort(asset.edr_last_seen)}</span> : undefined)}
        {cell("Open console findings", <span><span style={{ color: asset.crit ? "var(--crit)" : undefined }}>{asset.crit ?? 0} critical</span> · <span style={{ color: asset.high ? "var(--high)" : undefined }}>{asset.high ?? 0} high</span></span>)}
        {cell("EDR detections", det)}
        {cell("Last console scan", asset.last_scan ? <span title={dateTime(asset.last_scan)}>{agoShort(asset.last_scan)}</span> : undefined)}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- bulk host writes (one reload at the end) */
type HostWrite = { path: (h: EaHost) => string; method: "PUT" | "POST"; body: (h: EaHost) => unknown; local: (h: EaHost) => Partial<EaHost> };
export async function bulkHostWrite(hosts: EaHost[], w: HostWrite, onProgress?: (done: number) => void): Promise<{ ok: number; failed: { ip: string; error: string }[] }> {
  const failed: { ip: string; error: string }[] = [];
  let ok = 0, done = 0;
  if (isRemote()) {
    const queue = [...hosts];
    const worker = async () => {
      for (let h = queue.shift(); h; h = queue.shift()) {
        const r = await easmFetch(w.path(h), { method: w.method, body: w.body(h), background: true });
        if (r.ok) ok++; else failed.push({ ip: h.ip, error: r.error ?? "failed" });
        onProgress?.(++done);
      }
    };
    await Promise.all(Array.from({ length: Math.min(4, hosts.length) }, worker));
    void loadRemote("hosts");
    invalidate("/host/", "/hosts");
    forgetHostCtx(hosts.map((h) => h.ip));
  } else {
    const byId = new Map(hosts.map((h) => [h.id, h]));
    hostsSlice.set((l) => l.map((x) => (byId.has(x.id) ? { ...x, ...w.local(x) } : x)));
    ok = hosts.length;
    onProgress?.(hosts.length);
  }
  return { ok, failed };
}
export const writeTags = (tagsFor: (h: EaHost) => string[]): HostWrite => ({ path: (h) => `/host/${encodeURIComponent(h.ip)}/tags`, method: "PUT", body: (h) => ({ tags: tagsFor(h) }), local: (h) => ({ tags: tagsFor(h) }) });
export const writeOwner = (owner: string, lob: string): HostWrite => ({ path: (h) => `/host/${encodeURIComponent(h.ip)}/owner`, method: "PUT", body: () => ({ owner, lob }), local: (h) => ({ owner: owner || undefined, lob: h.surface === "internal" ? h.lob : lob || undefined }) });
export const writeWatch = (watched: boolean): HostWrite => ({ path: (h) => `/hosts/${encodeURIComponent(h.ip)}/watch`, method: "PUT", body: () => ({ watched }), local: () => ({ watched }) });
export const writeAttribution = (attribution: Attribution): HostWrite => ({ path: () => "/attribution", method: "POST", body: (h) => ({ ip: h.ip, attribution }), local: () => ({ attribution }) });
/** Toast text for a bulk write. */
export function bulkMessage(what: string, r: { ok: number; failed: { ip: string; error: string }[] }) {
  if (!r.failed.length) return `${what}: ${r.ok} host${r.ok === 1 ? "" : "s"} updated`;
  return `${what}: ${r.ok} updated, ${r.failed.length} failed (${r.failed[0].ip}: ${r.failed[0].error.replace(/^HTTP \d+ from [^:]+: /, "")})`;
}

export function BulkTagsModal({ hosts, onClose }: { hosts: EaHost[]; onClose: () => void }) {
  const toast = useToast();
  const lib = tagLibrarySlice.use();
  const [add, setAdd] = useState<string[]>([]);
  const [remove, setRemove] = useState<string[]>([]);
  const [nw, setNw] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(0);
  const present = [...new Set(hosts.flatMap((h) => h.tags))];
  const all = [...new Set([...lib, ...present, ...add])].sort((a, b) => a.localeCompare(b));
  const addNew = () => { if (!nw) return; tagLibrarySlice.set((l) => [...new Set([...l, nw])]); setAdd((a) => [...new Set([...a, nw])]); setRemove((r) => r.filter((x) => x !== nw)); setNw(""); };
  const cycle = (t: string) => {
    if (add.includes(t)) { setAdd(add.filter((x) => x !== t)); setRemove([...remove, t]); }
    else if (remove.includes(t)) setRemove(remove.filter((x) => x !== t));
    else setAdd([...add, t]);
  };
  const save = async () => {
    setBusy(true);
    const r = await bulkHostWrite(hosts, writeTags((h) => [...new Set([...h.tags.filter((t) => !remove.includes(t)), ...add])]), setDone);
    setBusy(false);
    if (!isRemote()) logEa("Bulk tags", `${hosts.length} host(s): +${add.join(",") || "—"} −${remove.join(",") || "—"}`);
    toast(bulkMessage("Tags", r), r.failed.length ? "alert" : "check");
    if (!r.failed.length) onClose();
  };
  return (
    <Modal open onClose={onClose} title={`Tags · ${hosts.length} host${hosts.length === 1 ? "" : "s"}`} size="small"
      footer={<><div className="spacer" /><button className="btn" onClick={onClose} disabled={busy}>Cancel</button><button className="btn primary" disabled={busy || (!add.length && !remove.length)} onClick={() => void save()}>{busy ? `Saving ${done}/${hosts.length}…` : "Apply"}</button></>}>
      <div className="small muted">Click a tag once to add it to every selected host, twice to remove it from them, three times to leave it as it is.</div>
      <div className="ea-chips">
        {all.map((t) => (
          <button key={t} className={`fchip ${add.includes(t) ? "active" : ""}`} style={{ height: 28, textDecoration: remove.includes(t) ? "line-through" : undefined }} onClick={() => cycle(t)}>
            {add.includes(t) && <Icon name="plus" size={12} />}{remove.includes(t) && <Icon name="minus" size={12} />}{t}
            <span className="xs faint">{hosts.filter((h) => h.tags.includes(t)).length || ""}</span>
          </button>
        ))}
        {!all.length && <span className="small muted">No tags yet. Create one below.</span>}
      </div>
      <div className="row">
        <input className="input" placeholder="New tag (letters, digits, - and _)" value={nw} maxLength={40} onChange={(e) => setNw(e.target.value.replace(/[^\w-]/g, ""))} onKeyDown={(e) => { if (e.key === "Enter") addNew(); }} />
        <button className="btn" disabled={!nw} onClick={addNew}>Add</button>
      </div>
      {busy && <Progress value={(done / Math.max(1, hosts.length)) * 100} />}
    </Modal>
  );
}
export function BulkOwnerModal({ hosts, onClose }: { hosts: EaHost[]; onClose: () => void }) {
  const toast = useToast();
  const one = hosts.length === 1 ? hosts[0] : undefined;
  const [owner, setOwner] = useState(one?.owner ?? "");
  const [lob, setLob] = useState(one?.lob ?? "");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(0);
  const go = async (o: string, l: string) => {
    setBusy(true);
    const r = await bulkHostWrite(hosts, writeOwner(o, l), setDone);
    setBusy(false);
    if (!isRemote()) logEa("Bulk owner", `${hosts.length} host(s) → ${o || "seed default"} / ${l || "seed default"}`);
    toast(bulkMessage(o || l ? "Owner and LOB" : "Override cleared", r), r.failed.length ? "alert" : "check");
    if (!r.failed.length) onClose();
  };
  const internal = hosts.some((h) => h.surface === "internal");
  return (
    <Modal open onClose={onClose} title={`Owner and LOB · ${hosts.length} host${hosts.length === 1 ? "" : "s"}`} size="small"
      footer={<><button className="btn ghost" disabled={busy} onClick={() => void go("", "")}>Clear override</button><div className="spacer" /><button className="btn" onClick={onClose} disabled={busy}>Cancel</button>
        <button className="btn primary" disabled={busy || (!owner && !lob)} onClick={() => void go(owner, lob)}>{busy ? `Saving ${done}/${hosts.length}…` : "Save"}</button></>}>
      <div className="muted small">Empty values fall back to each host's seed owner and LOB.{internal && " Internal hosts keep their seed's LOB."}</div>
      <Field label="Owner"><ESelect value={owner} onChange={setOwner} placeholder="Seed default" options={peopleList().map(([n, e]) => ({ value: e, label: n }))} /></Field>
      <Field label="Line of business"><ESelect value={lob} onChange={setLob} placeholder="Seed default" options={eaLobs().map((l) => ({ value: l.id, label: l.name }))} /></Field>
      {busy && <Progress value={(done / Math.max(1, hosts.length)) * 100} />}
    </Modal>
  );
}
