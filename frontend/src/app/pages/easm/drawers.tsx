import { useMemo, useState } from "react";
import { Drawer, Modal, Field, useToast, copyText, Badge, Tag } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { assetsSlice, PEOPLE, LOBS_SEED, ago } from "../../data/core";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { SendEmailModal } from "../../components/SendEmailModal";
import { BrandIcon } from "../../ui/brands";
import { AssetDrawer } from "../../components/AssetDrawer";
import {
  useColl, certsSlice, tagLibrarySlice, linkAssets, telcoClassify, lobName, daysLeft, isOpen, findingsSlice, SEV_RANK,
  type EaHost, type EaFinding, type EaTarget, type AssetLink, type Triage, TELCO,
} from "../../data/easm";
import { eaUi, openFinding, openHost, openAsset, Sev, Kev, Cvss, Epss, GradeBadge, RiskMeter, TriagePill, LobTag, TelcoTag, Shot, EaMenu, Brand, vendorOf, cap, dateShort, agoShort, ESelect, sevCounts, SevStack } from "./common";
import { setHostWatch, setHostOwner, setHostTags, refreshIntel, startScan, setFindingStatus, setAttribution } from "./actions";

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

function OwnerModal({ host, target, onClose }: { host: EaHost; target?: EaTarget; onClose: () => void }) {
  const toast = useToast();
  const [owner, setOwner] = useState(host.owner ?? "");
  const [lob, setLob] = useState(host.lob ?? "");
  return (
    <Modal open onClose={onClose} title="Owner and line of business" size="small"
      footer={<><button className="btn ghost" onClick={async () => { const r = await setHostOwner(host.id, host.ip, "", ""); toast(r.message, r.ok ? "check" : "alert"); onClose(); }}>Clear override</button><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={async () => { const r = await setHostOwner(host.id, host.ip, owner, lob); toast(r.message, r.ok ? "check" : "alert"); if (r.ok) onClose(); }}>Save</button></>}>
      <div className="muted small">Empty values fall back to the seed's owner ({target?.owner || "none"}) and LOB ({lobName(target?.lob)}).{host.surface === "internal" && " Internal hosts keep their seed's LOB, because the same private IP exists in other LOBs."}</div>
      <Field label="Owner"><ESelect value={owner} onChange={setOwner} placeholder="Seed default" options={PEOPLE.map(([n, e]) => ({ value: e, label: n }))} /></Field>
      <Field label="Line of business"><ESelect value={lob} onChange={setLob} placeholder="Seed default" disabled={host.surface === "internal"} options={LOBS_SEED.map((l) => ({ value: l.id, label: l.name }))} /></Field>
    </Modal>
  );
}
function TagsModal({ host, onClose }: { host: EaHost; onClose: () => void }) {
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

export function HostDrawer() {
  const ui = eaUi.use();
  const toast = useToast();
  const hosts = useColl("hosts");
  const targets = useColl("targets");
  const ports = useColl("ports").rows;
  const web = useColl("web").rows;
  const findings = useColl("findings").rows;
  const changes = useColl("changes").rows;
  const certs = certsSlice.use();
  const assets = assetsSlice.use();
  const [modal, setModal] = useState<"owner" | "tags" | null>(null);
  const [snap, setSnap] = useState<{ url: string; title: string; server: string } | null>(null);
  const h = hosts.rows.find((x) => x.id === ui.host);
  const t = h ? targets.rows.find((x) => x.id === h.targetId) : undefined;
  const link = useMemo(() => (h ? linkAssets(h, t?.lob, assets) : null), [h, t, assets]);
  const close = () => eaUi.set((s) => ({ ...s, host: null }));
  if (!ui.host) return null;
  if (!h) return <Drawer open onClose={close} title="Host not found"><div className="muted">This host is not in the current inventory{hosts.remote ? " returned by the server" : ""}.</div></Drawer>;
  const hp = ports.filter((p) => p.hostId === h.id).sort((a, b) => a.port - b.port);
  const hw = web.filter((w) => w.hostId === h.id);
  const hc = certs.filter((c) => c.hostId === h.id);
  const hf = findings.filter((f) => f.hostId === h.id && f.ip !== "—").sort((a, b) => Number(isOpen(b)) - Number(isOpen(a)) || SEV_RANK[b.severity] - SEV_RANK[a.severity] || b.cvss - a.cvss);
  const open = hf.filter(isOpen);
  const hch = changes.filter((c) => c.hostId === h.id).slice(0, 8);
  const telco = hp.map((p) => ({ p, t: telcoClassify(p.port, p.proto, p.service, p.product, p.title) })).filter((x) => x.t);
  return (
    <>
      <Drawer open onClose={close} wide title={<span className="row" style={{ gap: 10 }}><span className="mono">{h.ip}</span>{h.watched && <Icon name="star" size={16} style={{ color: "var(--high)" }} />}</span>}
        sub={<span className="row wrap" style={{ gap: 6 }}><span className="ellipsis" style={{ maxWidth: 320 }} title={h.hostname}>{h.hostname || "no PTR / hostname"}</span>·<span>{t?.label ?? "Unknown seed"}</span>·<span className={`ea-pill ${h.surface === "internal" ? "violet" : "info"}`}>{h.surface}</span>{!h.up && <span className="ea-pill bad">down</span>}</span>}
        actions={<>
          <button className="btn sm" onClick={async () => { const r = await setHostWatch(h.id, h.ip, !h.watched); toast(r.message); }}><Icon name="star" size={14} />{h.watched ? "Unwatch" : "Watch"}</button>
          <button className="btn sm primary" onClick={async () => { const r = await startScan({ targetId: h.targetId, mode: "full", deep: false, ips: [h.ip] }); toast(r.message, r.ok ? "play" : "alert"); }}><Icon name="play" size={14} />Scan host</button>
          <EaMenu items={[
            { label: "Set owner / LOB", icon: "user", onClick: () => setModal("owner") },
            { label: "Edit tags", icon: "bookmark", onClick: () => setModal("tags") },
            { label: "Refresh reputation", icon: "refresh", onClick: async () => { const r = await refreshIntel(h.id, h.ip); toast(r.message); } },
            { sep: true, label: "" },
            ...(["owned", "third-party", "out-of-scope", "unverified"] as const).map((a) => ({ label: `Mark ${a.replace("-", " ")}`, icon: h.attribution === a ? "check" : "dot", onClick: async () => { const r = await setAttribution("host", h.id, a); toast(r.message); } })),
            { sep: true, label: "" },
            { label: "Copy host as JSON", icon: "copy", onClick: async () => { await copyText(JSON.stringify({ host: h, ports: hp, web: hw, certs: hc, findings: hf }, null, 2)); toast("Copied host JSON"); } },
          ]} />
        </>}>
        <div className="ea-mini">
          <div><div className="n"><RiskMeter v={h.risk} /></div><div className="l">Risk score</div></div>
          <div><div className="n">{hp.length}</div><div className="l">Open ports</div></div>
          <div><div className="n" style={{ color: open.some((f) => f.severity === "critical") ? "var(--crit)" : undefined }}>{open.length}</div><div className="l">Open findings{open.some((f) => f.kev) ? ` · ${open.filter((f) => f.kev).length} KEV` : ""}</div></div>
          <div><div className="n" style={{ fontSize: 14, paddingTop: 4 }}>{agoShort(h.lastSeen)}</div><div className="l">Last seen</div></div>
        </div>
        {telco.length > 0 && (
          <div className="ea-telco">
            <Icon name="wifi" size={20} style={{ color: "var(--crit)", marginTop: 2 }} />
            <div className="col grow" style={{ gap: 4 }}>
              <div className="strong">Telecom {h.surface === "external" ? "exposure" : "interface"}: {[...new Set(telco.map((x) => x.t!.short))].join(", ")}</div>
              <div className="small" style={{ color: "var(--ink-2)" }}>{telco[0].t!.risk}</div>
              <div className="small muted">{telco[0].t!.guidance}</div>
            </div>
          </div>
        )}
        <div className="ea-sec"><h4><Icon name="link" size={15} />Console asset context</h4>{link && <AssetContext link={link} />}</div>
        <div className="ea-sec">
          <h4><Icon name="info" size={15} />Details</h4>
          <dl className="ea-kv">
            <dt>Seed</dt><dd>{t ? <>{t.label} <span className="mono small muted">{t.value}</span></> : "—"}</dd>
            <dt>Line of business</dt><dd><LobTag id={h.lob ?? t?.lob} />{h.lob && h.surface === "external" && <span className="muted small"> (override)</span>}</dd>
            <dt>Owner</dt><dd>{h.owner ?? t?.owner ?? "—"}{h.owner && <span className="muted small"> (override)</span>}</dd>
            <dt>Attribution</dt><dd><span className={`ea-pill ${h.attribution === "owned" ? "live" : h.attribution === "third-party" ? "info" : h.attribution === "out-of-scope" ? "" : "demo"}`}>{h.attribution}</span></dd>
            <dt>OS / device</dt><dd>{h.os || "—"}</dd>
            <dt>Network</dt><dd>{h.asn || "—"} {h.asnHolder && <span className="muted">· {h.asnHolder}</span>} {h.netname && <span className="mono small muted">· {h.netname}</span>}</dd>
            <dt>Organisation</dt><dd>{h.org || "—"}{h.country && h.country !== "—" ? ` · ${h.country}` : ""}{h.cloud ? ` · ${h.cloud}` : ""}{h.cdn ? ` · CDN ${h.cdn}` : ""}</dd>
            <dt>First / last seen</dt><dd>{dateShort(h.firstSeen)} → {ago(h.lastSeen)}</dd>
            <dt>Tags</dt><dd><span className="ea-chips">{h.tags.length ? h.tags.map((x) => <Tag key={x}>{x}</Tag>) : <span className="faint">none</span>}</span></dd>
          </dl>
        </div>
        <div className="ea-sec">
          <h4><Icon name="plug" size={15} />Ports & services <span className="faint small">{hp.length}</span></h4>
          {hp.length ? (
            <div className="card flat ea-tbl-scroll">
              <table className="tbl"><thead><tr><th>Port</th><th>Service</th><th>Product / version</th><th>Seen</th><th /></tr></thead>
                <tbody>{hp.map((p) => (
                  <tr key={p.id}><td className="mono">{p.port}/{p.proto}</td><td>{p.service}</td><td><Brand name={vendorOf(p.product, p.title)} title={`${p.product} ${p.version}`}>{p.product} <span className="muted">{p.version}</span></Brand></td>
                    <td className="small muted">{agoShort(p.lastSeen)}{!p.baselined && <span className="ea-pill info" style={{ marginLeft: 6 }}>new</span>}</td><td><TelcoTag port={p.port} proto={p.proto} service={p.service} product={p.product} title={p.title} /></td></tr>
                ))}</tbody></table>
            </div>
          ) : <div className="ea-empty-sm">No open ports on the last scan.</div>}
        </div>
        {hw.length > 0 && (
          <div className="ea-sec">
            <h4><Icon name="globe" size={15} />Web stack</h4>
            {hw.map((w) => (
              <div key={w.id} className="row" style={{ alignItems: "flex-start", gap: 14 }}>
                <div style={{ width: 210, flex: "none" }}><Shot url={w.url} title={w.title} seed={w.shot} status={w.status} /></div>
                <div className="col grow" style={{ gap: 6, minWidth: 0 }}>
                  <a className="link ellipsis" href={w.url} target="_blank" rel="noreferrer noopener" title={w.url}>{w.url}</a>
                  <div className="small"><span className="mono">{w.status}</span> · {w.title} · <span className="muted">{w.server}</span></div>
                  <div className="ea-chips">{w.tech.map((x) => <span key={x} className="tag" title={x}><Brand name={vendorOf(x) ?? x.split(/[ :/]/)[0]}>{x}</Brand></span>)}{w.waf && <span className="ea-pill info">WAF {w.waf}</span>}{w.scheme === "https" && <GradeBadge g={w.tlsGrade} />}</div>
                  {w.missingHeaders.length > 0 && <div className="small muted">Missing headers: {w.missingHeaders.join(", ")}</div>}
                  <div><button className="btn sm" onClick={() => setSnap({ url: w.url, title: w.title, server: w.server })}><Icon name="code" size={13} />HTML snapshot</button></div>
                </div>
              </div>
            ))}
          </div>
        )}
        {hc.length > 0 && (
          <div className="ea-sec">
            <h4><Icon name="lock" size={15} />Certificates</h4>
            {hc.map((c) => { const d = daysLeft(c.notAfter); return (
              <div key={c.id} className="ea-li" style={{ cursor: "default" }}>
                <GradeBadge g={c.grade} />
                <div className="main"><div className="t1" title={c.cn}>{c.cn} <span className="muted small mono">:{c.port}</span></div><div className="t2" title={c.issuer}>{c.issuer} · {c.protocols.join(", ")} · {c.keyAlg}</div></div>
                <span className={`ea-pill ${d < 0 ? "bad" : d <= 30 ? "demo" : ""}`}>{d < 0 ? `expired ${-d}d` : `${d}d left`}</span>
              </div>
            ); })}
          </div>
        )}
        <div className="ea-sec">
          <h4><Icon name="bug" size={15} />Findings <span className="faint small">{open.length} open / {hf.length}</span></h4>
          {hf.length ? <div className="ea-list">{hf.slice(0, 30).map((f) => (
            <div key={f.id} className="ea-li" onClick={() => openFinding(f.id)}>
              <Sev s={f.severity} />
              <div className="main"><div className="t1" title={f.name}>{f.name}</div><div className="t2">{f.vulnId}{f.port ? ` · ${f.port}` : ""} · {f.category}</div></div>
              {f.kev && <Kev />}<TriagePill s={f.status} />
            </div>
          ))}</div> : <div className="ea-empty-sm">No findings on this host.</div>}
        </div>
        {h.surface === "external" && (
          <div className="ea-sec">
            <h4><Icon name="binoculars" size={15} />Passive intelligence <span className="faint small">no packets sent</span></h4>
            <div className="grid g2" style={{ gap: 12 }}>
              <div className="card pad flat">
                <div className="section-label">Reputation (VirusTotal)</div>
                {h.intel.vt ? <div className="row" style={{ marginTop: 8, gap: 12 }}><span className="mono strong" style={{ fontSize: 20, color: h.intel.vt.malicious ? "var(--crit)" : "var(--low)" }}>{h.intel.vt.malicious}/{h.intel.vt.malicious + h.intel.vt.suspicious + h.intel.vt.harmless + h.intel.vt.undetected}</span><span className="small muted">vendors flag it malicious · {h.intel.vt.suspicious} suspicious · checked {agoShort(h.intel.vt.at)}</span></div> : <div className="small muted">No verdict yet.</div>}
              </div>
              <div className="card pad flat">
                <div className="section-label">InternetDB</div>
                <div className="small" style={{ marginTop: 6 }}>Ports: <span className="mono">{h.intel.internetdb?.ports.join(", ") || "—"}</span></div>
                <div className="small ellipsis" title={h.intel.internetdb?.cpes.join(", ")}>CPEs: <span className="mono">{h.intel.internetdb?.cpes.join(", ") || "—"}</span></div>
                <div className="small">Vulns: {h.intel.internetdb?.vulns.length ? h.intel.internetdb.vulns.join(", ") : "—"}</div>
              </div>
              <div className="card pad flat">
                <div className="section-label">RDAP / whois</div>
                {h.intel.rdap ? <dl className="ea-kv" style={{ marginTop: 6, gridTemplateColumns: "90px minmax(0,1fr)" }}><dt>Netname</dt><dd className="mono small">{h.intel.rdap.netname}</dd><dt>Range</dt><dd className="mono small">{h.intel.rdap.range}</dd><dt>Registry</dt><dd>{h.intel.rdap.registry}</dd><dt>Abuse</dt><dd className="small">{h.intel.rdap.abuse}</dd></dl> : <div className="small muted">—</div>}
              </div>
              <div className="card pad flat">
                <div className="section-label">BGP</div>
                {h.intel.bgp ? <dl className="ea-kv" style={{ marginTop: 6, gridTemplateColumns: "90px minmax(0,1fr)" }}><dt>Prefix</dt><dd className="mono small">{h.intel.bgp.prefix}</dd><dt>Origin</dt><dd>{h.intel.bgp.asn} · {h.intel.bgp.holder}</dd><dt>Peers</dt><dd>{h.intel.bgp.peers} {h.intel.bgp.visible ? "(visible)" : ""}</dd></dl> : <div className="small muted">—</div>}
              </div>
            </div>
          </div>
        )}
        {hch.length > 0 && (
          <div className="ea-sec"><h4><Icon name="activity" size={15} />Recent changes</h4>
            <div className="ea-list">{hch.map((c) => <div key={c.id} className="ea-li" style={{ cursor: "default" }}><Sev s={c.severity} /><div className="main"><div className="t1" title={c.detail}>{c.detail}</div><div className="t2">{c.kind.replace("_", " ")} · {agoShort(c.at)}{c.before ? ` · ${c.before} → ${c.after}` : ""}</div></div></div>)}</div>
          </div>
        )}
      </Drawer>
      {modal === "owner" && <OwnerModal host={h} target={t} onClose={() => setModal(null)} />}
      {modal === "tags" && <TagsModal host={h} onClose={() => setModal(null)} />}
      {snap && <SnapshotModal {...snap} onClose={() => setSnap(null)} />}
    </>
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

export function FindingDrawer() {
  const ui = eaUi.use();
  const toast = useToast();
  const findings = useColl("findings").rows;
  const hosts = useColl("hosts").rows;
  const targets = useColl("targets").rows;
  const assets = assetsSlice.use();
  const [remark, setRemark] = useState<Triage | null>(null);
  const [ticket, setTicket] = useState(false);
  const [mail, setMail] = useState(false);
  const f = findings.find((x) => x.id === ui.finding);
  const h = f ? hosts.find((x) => x.id === f.hostId) : undefined;
  const t = h ? targets.find((x) => x.id === h.targetId) : undefined;
  const link = h ? linkAssets(h, t?.lob, assets) : null;
  const close = () => eaUi.set((s) => ({ ...s, finding: null }));
  if (!ui.finding) return null;
  if (!f) return <Drawer open onClose={close} title="Finding not found"><div className="muted">It may have been removed by the last scan.</div></Drawer>;
  const telco = f.telco ? TELCO.find((x) => x.key === f.telco) : undefined;
  const sameVuln = findings.filter((x) => x.vulnId === f.vulnId && x.id !== f.id && isOpen(x));
  const set = async (st: Triage, rm?: string) => { const r = await setFindingStatus([f.id], st, rm); toast(r.message, r.ok ? "check" : "alert"); };
  const asText = () => [`${f.name} (${f.vulnId})`, `Severity: ${cap(f.severity)} · CVSS ${f.cvss || "—"} · EPSS ${f.epss ? (f.epss * 100).toFixed(1) + "%" : "—"}${f.kev ? " · CISA KEV" : ""}`, `Asset: ${f.ip}${f.port ? ":" + f.port : ""} ${h?.hostname ?? ""} (${lobName(h?.lob ?? t?.lob)})`, `Category: ${f.category} · engines: ${f.engines.join(", ")}`, `Evidence: ${f.evidence.matched}\n${f.evidence.output}`, `Remediation: ${f.remediation}`].join("\n");
  const assetIds = link?.matches.map((a) => a.id) ?? [];
  return (
    <>
      <Drawer open onClose={close} wide title={f.name} sub={<span className="row wrap" style={{ gap: 6 }}><span className="mono">{f.vulnId}</span>·{h ? <button className="ea-ipl" onClick={() => openHost(h.id)}>{f.ip}{f.port ? `:${f.port}` : ""}</button> : <span className="mono">{f.evidence.matched}</span>}{h?.hostname && <span className="ellipsis" style={{ maxWidth: 260 }}>· {h.hostname}</span>}</span>}
        actions={<>
          <button className="btn sm" onClick={() => setMail(true)}><Icon name="mail" size={14} />Send email</button>
          <button className="btn sm primary" onClick={() => setTicket(true)} disabled={!!f.ticketId} title={f.ticketId ? `Ticket ${f.ticketId}` : undefined}><Icon name="ticket" size={14} />{f.ticketId ? f.ticketId : "Create ticket"}</button>
          <EaMenu items={[
            { label: "Mark in progress", icon: "clock", onClick: () => set("in-progress"), disabled: f.status === "in-progress" },
            { label: "Accept risk…", icon: "shieldCheck", onClick: () => setRemark("accepted") },
            { label: "False positive…", icon: "x", onClick: () => setRemark("false-positive") },
            { label: "Mark fixed", icon: "checkCircle", onClick: () => set("fixed") },
            { label: "Reopen", icon: "reset", onClick: () => set("open"), disabled: f.status === "open" },
            { sep: true, label: "" },
            { label: "Send email…", icon: "mail", onClick: () => setMail(true) },
            { label: "Copy as text", icon: "copy", onClick: async () => { await copyText(asText()); toast("Copied finding"); } },
          ]} />
        </>}>
        <div className="row wrap" style={{ gap: 8 }}>
          <Sev s={f.severity} /><Cvss v={f.cvss} />{f.kev && <Kev />}<TriagePill s={f.status} /><span className="tag">{f.category}</span>
          <span className="ea-pill" title={f.engines.join(", ")}>{f.verdict} · {f.engines.join(", ")}</span>{f.cwe && <span className="tag">{f.cwe}</span>}
        </div>
        <div className="ea-mini">
          <div><div className="n">{f.cvss ? f.cvss.toFixed(1) : "—"}</div><div className="l">CVSS base</div></div>
          <div><div className="n"><Epss v={f.epss} /></div><div className="l">EPSS (30-day)</div></div>
          <div><div className="n" style={{ color: f.kev ? "var(--crit)" : undefined }}>{f.kev ? "Yes" : "No"}</div><div className="l">CISA KEV</div></div>
          <div><div className="n" style={{ fontSize: 14, paddingTop: 4 }}>{agoShort(f.firstSeen)}</div><div className="l">First seen · last {agoShort(f.lastSeen)}</div></div>
        </div>
        <div className="row wrap" style={{ gap: 6 }}>
          <span className="small muted">Triage</span>
          <button className="btn sm" disabled={f.status === "in-progress"} onClick={() => set("in-progress")}><Icon name="clock" size={13} />In progress</button>
          <button className="btn sm" disabled={f.status === "accepted"} onClick={() => setRemark("accepted")}><Icon name="shieldCheck" size={13} />Accept risk</button>
          <button className="btn sm" disabled={f.status === "false-positive"} onClick={() => setRemark("false-positive")}><Icon name="x" size={13} />False positive</button>
          <button className="btn sm" disabled={f.status === "fixed"} onClick={() => set("fixed")}><Icon name="checkCircle" size={13} />Fixed</button>
          {f.status !== "open" && <button className="btn sm ghost" onClick={() => set("open")}><Icon name="reset" size={13} />Reopen</button>}
        </div>
        {f.remark && <div className="callout info"><Icon name="message" size={16} /><div className="small">{f.remark}</div></div>}
        {telco && (
          <div className="ea-telco"><Icon name="wifi" size={20} style={{ color: "var(--crit)", marginTop: 2 }} />
            <div className="col" style={{ gap: 4 }}><div className="strong">{telco.short} · {telco.plane} · {telco.element}</div><div className="small" style={{ color: "var(--ink-2)" }}>{telco.risk}</div><div className="small"><span className="strong">Guidance: </span>{telco.guidance}</div></div></div>
        )}
        <div className="ea-sec">
          <h4><Icon name="terminal" size={15} />Evidence</h4>
          <div className="small"><span className="muted">Matched at </span><span className="mono">{f.evidence.matched}</span></div>
          {f.evidence.request && <><div className="section-label">Request</div><pre className="ea-pre">{f.evidence.request}</pre></>}
          {f.evidence.response && <><div className="section-label">Response</div><pre className="ea-pre">{f.evidence.response}</pre></>}
          <div className="section-label">Tool output</div><pre className="ea-pre">{f.evidence.output || "—"}</pre>
        </div>
        <div className="ea-sec"><h4><Icon name="wrench" size={15} />Remediation</h4><div style={{ color: "var(--ink-2)" }}>{f.remediation || "No remediation text from the engine."}</div>
          {f.references.length > 0 && <div className="row wrap">{f.references.map((u) => <a key={u} className="link small" href={u} target="_blank" rel="noreferrer noopener"><Icon name="external" size={12} /> {u.replace(/^https?:\/\//, "")}</a>)}</div>}
        </div>
        {h && link && (
          <div className="ea-sec"><h4><Icon name="server" size={15} />Affected asset</h4>
            <div className="ea-li" onClick={() => openHost(h.id)}><span className="mono">{h.ip}</span><div className="main"><div className="t1">{h.hostname}</div><div className="t2">{t?.label} · {lobName(h.lob ?? t?.lob)} · risk {h.risk}/100</div></div><Icon name="chevronRight" size={16} /></div>
            <AssetContext link={link} compact />
          </div>
        )}
        {sameVuln.length > 0 && (
          <div className="ea-sec"><h4><Icon name="layers" size={15} />Same issue elsewhere <span className="faint small">{sameVuln.length}</span></h4>
            <div className="ea-list">{sameVuln.slice(0, 8).map((x) => <div key={x.id} className="ea-li" onClick={() => openFinding(x.id)}><span className="mono small">{x.ip}{x.port ? `:${x.port}` : ""}</span><div className="main" /><TriagePill s={x.status} /></div>)}</div>
          </div>
        )}
      </Drawer>
      {remark && <RemarkModal title={remark === "accepted" ? "Accept risk" : "Mark as false positive"} label={remark === "accepted" ? "Why is this risk accepted?" : "Why is this a false positive?"} onSubmit={(rm) => set(remark, rm)} onClose={() => setRemark(null)} />}
      <SendEmailModal open={mail} onClose={() => setMail(false)} context={assetIds[0] ? { kind: "asset", id: assetIds[0] } : undefined} defaultTo={[h?.owner ?? t?.owner].filter((x): x is string => !!x)} />
      <CreateTicketModal open={ticket} onClose={() => setTicket(false)} assetIds={assetIds} defaultTitle={`[EASM] ${f.name} on ${f.ip}${f.port ? ":" + f.port : ""}`}
        onCreated={(tk) => { findingsSlice.set((l) => l.map((x) => (x.id === f.id ? { ...x, ticketId: tk.id, status: x.status === "open" ? "in-progress" : x.status } : x))); toast(`Ticket ${tk.id} created`); }} />
    </>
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
