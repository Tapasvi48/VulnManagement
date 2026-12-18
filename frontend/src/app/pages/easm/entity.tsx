/**
 * The entity drawer: one panel for every asset type (IP, domain, sub-domain, web app, service, certificate, technology,
 * netblock, ASN, cloud resource) with Overview · Exposures · Relationships (graph) · History · Intel, plus the finding drawer.
 * An IP adds Services · Web · Certificates · Changes, and with the console backend reads GET /host/{ip}, /page-shots,
 * /intel/{ip} and (domains) /whois and /dns through ./hosttabs.
 */
import { useMemo, useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { Drawer, Tabs, useToast, copyText, ConfirmDialog } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { personName } from "../../data/core";
import { SendEmailModal } from "../../components/SendEmailModal";
import {
  telcoClassify, daysLeft, isOpen, findingPriority, SEV_RANK, TELCO,
  type AssetType, type EaHost, type EaFinding, type TestingStatus, type Triage, type Validation,
} from "../../data/easm";
import {
  eaUi, openEntity, openFinding, closeEntity, backEntity, Sev, Kev, Cvss, Epss, GradeBadge, RiskMeter, TriagePill, LobTag, TelcoTag, Shot, EaMenu, Brand, vendorOf, cap,
  dateShort, dateTime, agoShort, sevCounts, SevStack, TestingPill, ValidationPill, PriorityPill, ASSET_ICON, TESTING_LABEL, SEV_COLOR,
} from "./common";
import { OwnerModal, TagsModal, SnapshotModal, RemarkModal } from "./drawers";
import { useEa, type Ea } from "./store";
import { HostConsole, HostServices, HostWeb, HostCerts, HostChanges, HostHistory, HostIntel, DomainServer } from "./hosttabs";
import {
  setHostWatch, refreshIntel, startScan, setFindingStatus, setAttribution, overlaySlice, testingOf, validationOf, setTesting, validateFindings, setValidation, createTickets, pushToVm, setCloudSanctioned,
} from "./actions";

/* ---------------------------------------------------------------- resolve + relate */
export interface Node { type: AssetType | "finding" | "seed"; id: string; label: string; sub?: string; sev?: number }
const SEV_N = (list: EaFinding[]) => list.filter(isOpen).reduce((m, f) => Math.max(m, SEV_RANK[f.severity]), 0);

export function resolveEntity(ea: Ea, type: AssetType, id: string): { title: string; sub: string; exists: boolean } {
  switch (type) {
    case "ip": { const h = ea.hostById.get(id); return { title: h?.ip ?? id, sub: h ? `${h.hostname || "no PTR"} · ${h.surface}` : "", exists: !!h }; }
    case "domain": { const d = ea.domains.find((x) => x.id === id); return { title: d?.domain ?? id, sub: d ? `Registrar ${d.registrar}` : "", exists: !!d }; }
    case "subdomain": { const s = ea.subdomains.find((x) => x.id === id); return { title: s?.host ?? id, sub: s ? (s.cname ? `CNAME ${s.cname}` : s.ips.join(", ") || "no address") : "", exists: !!s }; }
    case "webapp": { const w = ea.web.find((x) => x.id === id); return { title: w?.url ?? id, sub: w ? `${w.status} · ${w.title}` : "", exists: !!w }; }
    case "service": { const p = ea.ports.find((x) => x.id === id); return { title: p ? `${p.ip}:${p.port}/${p.proto}` : id, sub: p ? `${p.service} · ${p.product} ${p.version}`.trim() : "", exists: !!p }; }
    case "certificate": { const c = ea.certs.find((x) => x.id === id); return { title: c?.cn ?? id, sub: c ? `${c.issuer} · ${daysLeft(c.notAfter) < 0 ? "expired" : `${daysLeft(c.notAfter)} days left`}` : "", exists: !!c }; }
    case "technology": { const t = ea.techs.find((x) => x.id === id); return { title: t?.name ?? id, sub: t ? `${t.category} · ${t.hosts.length} host(s)` : "", exists: !!t }; }
    case "netblock": { const n = ea.netblocks.find((x) => x.id === id); return { title: id, sub: n ? `${n.asn} · ${n.holder}` : "", exists: !!n }; }
    case "asn": { const a = ea.asns.find((x) => x.id === id); return { title: id, sub: a ? `${a.holder} · ${a.country}` : "", exists: !!a }; }
    case "cloud": { const c = ea.cloud.find((x) => x.id === id); return { title: c?.name ?? id, sub: c ? `${c.provider} ${c.kind} · ${c.account}` : "", exists: !!c }; }
  }
}
/** Hosts an entity stands on (used for findings, history and relationships). */
export function hostsOf(ea: Ea, type: AssetType, id: string): EaHost[] {
  const byIp = (ips: string[]) => ea.hosts.filter((h) => ips.includes(h.ip) && h.surface === "external");
  switch (type) {
    case "ip": return ea.hostById.get(id) ? [ea.hostById.get(id)!] : [];
    case "domain": { const d = ea.domains.find((x) => x.id === id); if (!d) return []; return ea.hosts.filter((h) => h.hostname === d.domain || h.hostname.endsWith("." + d.domain)); }
    case "subdomain": { const s = ea.subdomains.find((x) => x.id === id); return s ? [...new Set([...byIp(s.ips), ...ea.hosts.filter((h) => h.hostname === s.host)])] : []; }
    case "webapp": { const w = ea.web.find((x) => x.id === id); return w ? ea.hosts.filter((h) => h.id === w.hostId) : []; }
    case "service": { const p = ea.ports.find((x) => x.id === id); return p ? ea.hosts.filter((h) => h.id === p.hostId) : []; }
    case "certificate": { const c = ea.certs.find((x) => x.id === id); return c ? ea.hosts.filter((h) => h.id === c.hostId) : []; }
    case "technology": { const t = ea.techs.find((x) => x.id === id); return t ? ea.hosts.filter((h) => t.hosts.includes(h.id)) : []; }
    case "netblock": { const n = ea.netblocks.find((x) => x.id === id); return n ? ea.hosts.filter((h) => n.hosts.includes(h.id)) : []; }
    case "asn": { const a = ea.asns.find((x) => x.id === id); return a ? ea.hosts.filter((h) => a.hosts.includes(h.id)) : []; }
    case "cloud": { const c = ea.cloud.find((x) => x.id === id); return c?.hostId && ea.hostById.get(c.hostId) ? [ea.hostById.get(c.hostId)!] : []; }
  }
}
export function findingsOf(ea: Ea, type: AssetType, id: string): EaFinding[] {
  const hs = new Set(hostsOf(ea, type, id).map((h) => h.id));
  const on = ea.findings.filter((f) => hs.has(f.hostId));
  if (type === "service" || type === "webapp" || type === "certificate") {
    const port = type === "service" ? ea.ports.find((x) => x.id === id)?.port : type === "webapp" ? ea.web.find((x) => x.id === id)?.port : ea.certs.find((x) => x.id === id)?.port;
    return on.filter((f) => f.port === port && (type !== "certificate" || f.category === "Weak cryptography"));
  }
  if (type === "technology") { const t = ea.techs.find((x) => x.id === id); return on.filter((f) => f.category === "Outdated software" && !!t && new RegExp(t.name.split(" ")[0].replace(/[^\w]/g, ""), "i").test(f.name + f.evidence.output)); }
  if (type === "subdomain" || type === "domain") {
    const host = type === "subdomain" ? ea.subdomains.find((x) => x.id === id)?.host : ea.domains.find((x) => x.id === id)?.domain;
    const takeover = ea.findings.filter((f) => f.category === "Subdomain takeover" && host && f.name.includes(host));
    return [...on, ...takeover.filter((t) => !on.includes(t))];
  }
  return on;
}
export function relationsOf(ea: Ea, type: AssetType, id: string): Node[] {
  const out: Node[] = [];
  const push = (n: Node) => { if (!out.some((x) => x.type === n.type && x.id === n.id) && !(n.type === type && n.id === id)) out.push(n); };
  const hostNode = (h: EaHost) => push({ type: "ip", id: h.id, label: h.ip, sub: h.hostname, sev: SEV_N(ea.findings.filter((f) => f.hostId === h.id)) });
  const hs = hostsOf(ea, type, id);
  if (type !== "ip") hs.slice(0, 24).forEach(hostNode);
  if (type === "ip" || type === "subdomain" || type === "domain") {
    for (const h of hs.slice(0, type === "ip" ? 1 : 8)) {
      if (type === "ip") {
        ea.ports.filter((p) => p.hostId === h.id).forEach((p) => push({ type: "service", id: p.id, label: `${p.port}/${p.proto}`, sub: p.product || p.service, sev: SEV_N(ea.findings.filter((f) => f.hostId === h.id && f.port === p.port)) }));
        ea.web.filter((w) => w.hostId === h.id).forEach((w) => push({ type: "webapp", id: w.id, label: w.url.replace(/^https?:\/\//, ""), sub: w.title }));
        ea.certs.filter((c) => c.hostId === h.id).forEach((c) => push({ type: "certificate", id: c.id, label: c.cn, sub: `${daysLeft(c.notAfter)}d` }));
        ea.subdomains.filter((s) => s.ips.includes(h.ip) || s.host === h.hostname).forEach((s) => push({ type: "subdomain", id: s.id, label: s.host }));
        const nb = ea.netblocks.find((n) => n.hosts.includes(h.id)); if (nb) push({ type: "netblock", id: nb.id, label: nb.cidr, sub: nb.netname });
        const asn = ea.asns.find((a) => a.hosts.includes(h.id)); if (asn) push({ type: "asn", id: asn.id, label: asn.asn, sub: asn.holder });
        ea.cloud.filter((c) => c.hostId === h.id).forEach((c) => push({ type: "cloud", id: c.id, label: c.name, sub: c.kind }));
        ea.techs.filter((t) => t.hosts.includes(h.id)).slice(0, 8).forEach((t) => push({ type: "technology", id: t.id, label: t.name, sub: t.category }));
        const t = ea.targetById.get(h.targetId); if (t) push({ type: "seed", id: t.id, label: t.label, sub: t.value });
      }
    }
  }
  if (type === "domain") ea.subdomains.filter((s) => s.domainId === id).slice(0, 30).forEach((s) => push({ type: "subdomain", id: s.id, label: s.host, sub: s.cname ? "CNAME" : s.ips[0] }));
  if (type === "subdomain") { const s = ea.subdomains.find((x) => x.id === id); const d = ea.domains.find((x) => x.id === s?.domainId); if (d) push({ type: "domain", id: d.id, label: d.domain }); }
  if (type === "service" || type === "webapp" || type === "certificate") {
    const h = hs[0];
    const port = type === "service" ? ea.ports.find((x) => x.id === id)?.port : type === "webapp" ? ea.web.find((x) => x.id === id)?.port : ea.certs.find((x) => x.id === id)?.port;
    if (h) {
      ea.ports.filter((p) => p.hostId === h.id && p.port === port && type !== "service").forEach((p) => push({ type: "service", id: p.id, label: `${p.port}/${p.proto}`, sub: p.product }));
      ea.web.filter((w) => w.hostId === h.id && w.port === port && type !== "webapp").forEach((w) => push({ type: "webapp", id: w.id, label: w.url.replace(/^https?:\/\//, ""), sub: w.title }));
      ea.certs.filter((c) => c.hostId === h.id && c.port === port && type !== "certificate").forEach((c) => push({ type: "certificate", id: c.id, label: c.cn }));
      ea.techs.filter((t) => t.hosts.includes(h.id)).slice(0, 5).forEach((t) => push({ type: "technology", id: t.id, label: t.name, sub: t.category }));
    }
  }
  if (type === "netblock") { const n = ea.netblocks.find((x) => x.id === id); const a = ea.asns.find((x) => x.asn === n?.asn); if (a) push({ type: "asn", id: a.id, label: a.asn, sub: a.holder }); }
  if (type === "asn") { const a = ea.asns.find((x) => x.id === id); a?.prefixes.forEach((p) => push({ type: "netblock", id: p, label: p })); }
  findingsOf(ea, type, id).filter(isOpen).sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]).slice(0, 8).forEach((f) => push({ type: "finding", id: f.id, label: f.name, sub: f.ip, sev: SEV_RANK[f.severity] }));
  return out;
}

/* ---------------------------------------------------------------- radial relationship graph (SVG) */
const NODE_COLOR: Record<string, string> = { ip: "var(--accent)", domain: "var(--violet)", subdomain: "var(--violet)", webapp: "var(--info)", service: "var(--ink-2)", certificate: "var(--low)", technology: "var(--pink)", netblock: "var(--ink-3)", asn: "var(--ink-3)", cloud: "var(--info)", finding: "var(--crit)", seed: "var(--med)" };
const SEV_RING = ["var(--line-2)", "var(--ink-4)", "var(--low)", "var(--med)", "var(--high)", "var(--crit)"];
export function RelGraph({ center, nodes, onPick, height = 340 }: { center: { label: string; type: string }; nodes: Node[]; onPick: (n: Node) => void; height?: number }) {
  const W = 560, H = height, cx = W / 2, cy = H / 2;
  const shown = nodes.slice(0, 36);
  const groups = [...new Set(shown.map((n) => n.type))];
  const pos = shown.map((n, i) => {
    const g = groups.indexOf(n.type), inG = shown.filter((x) => x.type === n.type), k = inG.indexOf(n);
    const span = (2 * Math.PI) / Math.max(1, groups.length);
    const a = g * span + (inG.length === 1 ? span / 2 : (k / (inG.length - 1)) * span * 0.8 + span * 0.1) - Math.PI / 2;
    const ring = shown.length > 18 ? (i % 2 ? 0.92 : 0.7) : 0.82;
    return { n, x: cx + Math.cos(a) * (W / 2 - 70) * ring, y: cy + Math.sin(a) * (H / 2 - 30) * ring };
  });
  if (!shown.length) return <div className="ea-empty-sm">No related assets were discovered yet.</div>;
  return (
    <svg className="ea-relgraph" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Relationship graph">
      {pos.map((p, i) => <line key={`l${i}`} x1={cx} y1={cy} x2={p.x} y2={p.y} className="ln" />)}
      <g><circle cx={cx} cy={cy} r={24} className="center" /><text x={cx} y={cy + 40} textAnchor="middle" className="lbl strong">{center.label.length > 34 ? center.label.slice(0, 33) + "…" : center.label}</text></g>
      {pos.map((p, i) => (
        <g key={i} className="nd" onClick={() => onPick(p.n)} role="button" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onPick(p.n)}>
          <title>{`${p.n.type}: ${p.n.label}${p.n.sub ? " — " + p.n.sub : ""}`}</title>
          <circle cx={p.x} cy={p.y} r={p.n.type === "finding" ? 7 : 10} fill={NODE_COLOR[p.n.type]} stroke={SEV_RING[p.n.sev ?? 0]} strokeWidth={p.n.sev ? 3 : 1.5} />
          <text x={p.x} y={p.y + (p.y > cy ? 22 : -15)} textAnchor="middle" className="lbl">{p.n.label.length > 22 ? p.n.label.slice(0, 21) + "…" : p.n.label}</text>
        </g>
      ))}
    </svg>
  );
}
export function GraphLegend({ types }: { types: string[] }) {
  return <div className="ea-legend">{types.map((t) => <span key={t}><i style={{ background: NODE_COLOR[t] }} />{t === "ip" ? "IP" : t}</span>)}<span><i style={{ background: "transparent", border: "2px solid var(--crit)" }} />has critical</span></div>;
}

/* ---------------------------------------------------------------- small blocks */
function KV({ rows }: { rows: [ReactNode, ReactNode][] }) {
  return <div className="ea-kv">{rows.filter((r) => r[1] !== undefined && r[1] !== null && r[1] !== "").map(([k, v], i) => <div key={i} className="r"><span className="k">{k}</span><span className="v">{v}</span></div>)}</div>;
}
function Sec({ title, children, actions }: { title: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return <section className="ea-sec"><div className="ea-sec-h"><span>{title}</span><span className="spacer" />{actions}</div>{children}</section>;
}
export function FindingList({ list, empty = "No exposures on this asset." }: { list: EaFinding[]; empty?: string }) {
  const ea = useEa();
  const sorted = [...list].sort((a, b) => Number(isOpen(b)) - Number(isOpen(a)) || findingPriority(b, ea.hostById.get(b.hostId)).score - findingPriority(a, ea.hostById.get(a.hostId)).score);
  if (!sorted.length) return <div className="ea-empty-sm">{empty}</div>;
  return (
    <div className="ea-list">
      {sorted.slice(0, 60).map((f) => (
        <button key={f.id} className="ea-li" onClick={() => openFinding(f.id)}>
          <PriorityPill v={findingPriority(f, ea.hostById.get(f.hostId)).score} />
          <Sev s={f.severity} />
          <span className="grow ellipsis" style={{ textAlign: "left" }}><span className="strong">{f.name}</span> <span className="muted small mono">{f.ip}{f.port ? `:${f.port}` : ""}</span></span>
          {f.kev && <Kev />}
          <TriagePill s={f.status} />
        </button>
      ))}
    </div>
  );
}
function HistoryList({ ea, hosts }: { ea: Ea; hosts: EaHost[] }) {
  const ids = new Set(hosts.map((h) => h.id));
  const ev = ea.changes.filter((c) => c.hostId && ids.has(c.hostId)).slice(0, 80);
  if (!ev.length) return <div className="ea-empty-sm">No changes recorded since the baseline.</div>;
  return (
    <div className="ea-timeline">
      {ev.map((c) => (
        <div key={c.id} className="ea-tl">
          <span className="dot" style={{ background: SEV_COLOR[c.severity] }} />
          <div className="col minw0" style={{ gap: 2 }}>
            <span className="small"><span className="strong">{c.detail}</span></span>
            <span className="xs muted">{dateTime(c.at)} · {c.kind.replace(/_/g, " ")}{c.before ? ` · ${c.before} → ${c.after}` : ""}{c.acknowledged ? " · acknowledged" : ""}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

/* ---------------------------------------------------------------- the drawer */
export function EntityDrawer() {
  const ui = eaUi.use();
  if (!ui.entity) return null;
  return <EntityDrawerInner type={ui.entity.type} id={ui.entity.id} canBack={ui.back.length > 0} />;
}
function EntityDrawerInner({ type, id, canBack }: { type: AssetType; id: string; canBack: boolean }) {
  const ea = useEa();
  const nav = useNavigate();
  const toast = useToast();
  const ov = overlaySlice.use();
  const [tab, setTab] = useState<"overview" | "services" | "web" | "certs" | "exposures" | "changes" | "relations" | "history" | "intel">("overview");
  const [modal, setModal] = useState<"owner" | "tags" | "snapshot" | "email" | "rescan" | null>(null);
  const info = resolveEntity(ea, type, id);
  const hosts = useMemo(() => hostsOf(ea, type, id), [ea, type, id]);
  const fs = useMemo(() => findingsOf(ea, type, id), [ea, type, id]);
  const rel = useMemo(() => relationsOf(ea, type, id), [ea, type, id]);
  const h = type === "ip" ? hosts[0] : undefined;
  const open = fs.filter(isOpen);
  const counts = sevCounts(open);
  const run = async (p: Promise<{ ok: boolean; message: string }> | { ok: boolean; message: string }) => { const r = await p; toast(r.message, r.ok ? "check" : "alert"); };
  const pick = (n: Node) => { if (n.type === "finding") openFinding(n.id); else if (n.type === "seed") nav(`/easm/discovery?seed=${encodeURIComponent(n.id)}`); else openEntity(n.type, n.id); };
  const testingId = type === "ip" ? id : type === "subdomain" || type === "domain" ? id : undefined;
  const baseTesting: TestingStatus | undefined = h?.testing ?? ea.subdomains.find((x) => x.id === id)?.testing ?? ea.domains.find((x) => x.id === id)?.testing;
  const testing = testingId ? testingOf(ov, testingId, baseTesting) : undefined;
  if (!info.exists) {
    return <Drawer open onClose={closeEntity} title={info.title} sub="Not in the current inventory"><div className="ea-empty-sm">This asset is not in the inventory any more (removed by a scan, a seed change, or a server reload).</div></Drawer>;
  }
  const lob = ea.lobOf(h ?? hosts[0]);
  const owner = ea.ownerOf(h ?? hosts[0]);
  const actions = (
    <>
      {canBack && <button className="icon-btn" onClick={backEntity} aria-label="Back" title="Back"><Icon name="arrowLeft" size={16} /></button>}
      {h && <button className={`icon-btn ${h.watched ? "on" : ""}`} title={h.watched ? "Remove from watchlist" : "Add to watchlist"} aria-label="Watch" onClick={() => void run(setHostWatch(h.id, h.ip, !h.watched))}><Icon name="star" size={16} /></button>}
      <EaMenu items={[
        ...(hosts.length ? [{ label: "Re-scan now", icon: "refresh", onClick: () => setModal("rescan") }] : []),
        { label: "Show in graph", icon: "graph", onClick: () => { closeEntity(); nav(`/easm/graph?focus=${encodeURIComponent(`${type}:${id}`)}`); } },
        ...(h ? [{ label: "Owner and LOB…", icon: "user", onClick: () => setModal("owner") }, { label: "Tags…", icon: "hash", onClick: () => setModal("tags") }, { label: "Refresh reputation", icon: "shield", onClick: () => void run(refreshIntel(h.id, h.ip)) }] : []),
        ...(testingId ? [{ sep: true, label: "" }, ...(["approved", "not-reviewed", "not-approved", "saas", "rejected"] as TestingStatus[]).map((s) => ({ label: `Testing: ${TESTING_LABEL[s]}`, icon: s === testing ? "check" : "dot", onClick: () => void run(setTesting([testingId], s)) }))] : []),
        ...(h ? [{ sep: true, label: "" }, { label: "Mark owned", icon: "check", onClick: () => void run(setAttribution("host", h.id, "owned")) }, { label: "Mark third-party", icon: "building", onClick: () => void run(setAttribution("host", h.id, "third-party")) }, { label: "Mark out of scope", icon: "x", onClick: () => void run(setAttribution("host", h.id, "out-of-scope")) }] : []),
        { sep: true, label: "" },
        ...(open.length ? [{ label: `Ticket ${open.length} open exposure(s) in Jira`, icon: "ticket", onClick: () => void run(createTickets(open.map((f) => ({ refKind: "finding" as const, refId: f.id, title: f.name, severity: f.severity, owner: f.owner })), "jira")) }] : []),
        { label: "Email the owner…", icon: "mail", onClick: () => setModal("email") },
        { label: "Copy identifier", icon: "copy", onClick: () => void copyText(info.title).then((ok) => toast(ok ? "Copied" : "Clipboard blocked")) },
      ]} />
    </>
  );
  const ext = !!h && h.surface === "external";
  const tabs = [
    { value: "overview" as const, label: "Overview" },
    ...(h ? [
      { value: "services" as const, label: "Services", count: ea.ports.filter((p) => p.hostId === h.id && p.state === "open").length },
      { value: "web" as const, label: "Web", count: ea.web.filter((w) => w.hostId === h.id).length },
      { value: "certs" as const, label: "Certificates", count: ea.certs.filter((c) => c.hostId === h.id).length },
    ] : []),
    { value: "exposures" as const, label: h ? "Findings" : "Exposures", count: open.length },
    ...(h ? [{ value: "changes" as const, label: "Changes" }] : []),
    { value: "relations" as const, label: "Relationships", count: rel.length },
    { value: "history" as const, label: "History" },
    ...(ext ? [{ value: "intel" as const, label: "Intel" }] : []),
  ];
  const shownTab = tabs.some((t) => t.value === tab) ? tab : "overview";
  return (
    <Drawer open onClose={closeEntity} wide title={<span className="row" style={{ gap: 8 }}><Icon name={ASSET_ICON[type]} size={18} /><span className="ellipsis">{info.title}</span></span>} sub={info.sub} actions={actions}>
      <div className="ea-ent-head">
        {h && <RiskMeter v={h.risk} />}
        {testing && <TestingPill s={testing} />}
        {lob && <LobTag id={lob} />}
        {owner && <span className="tag" title="Owner"><Icon name="user" size={12} />{personName(owner)}</span>}
        <span className="grow" />
        {open.length ? <span className="row" style={{ gap: 6 }}><span style={{ width: 90 }}><SevStack counts={counts} /></span><span className="small mono">{open.length} open</span></span> : <span className="ea-pill live">No open exposures</span>}
      </div>
      <Tabs value={shownTab} onChange={setTab} tabs={tabs} />
      <div className="ea-ent-body">
        {shownTab === "overview" && <Overview ea={ea} type={type} id={id} hosts={hosts} onSnapshot={() => setModal("snapshot")} run={run} />}
        {shownTab === "services" && h && <HostServices h={h} />}
        {shownTab === "web" && h && <HostWeb h={h} />}
        {shownTab === "certs" && h && <HostCerts h={h} />}
        {shownTab === "exposures" && <FindingList list={fs} />}
        {shownTab === "changes" && h && <HostChanges h={h} />}
        {shownTab === "relations" && (
          <>
            <RelGraph center={{ label: info.title, type }} nodes={rel} onPick={pick} />
            <GraphLegend types={[...new Set(rel.map((n) => n.type))]} />
            <div className="ea-list" style={{ marginTop: 10 }}>
              {rel.map((n) => (
                <button key={`${n.type}-${n.id}`} className="ea-li" onClick={() => pick(n)}>
                  <span className="ea-node-dot" style={{ background: NODE_COLOR[n.type] }} />
                  <span className="xs muted" style={{ width: 80 }}>{n.type === "ip" ? "IP" : cap(n.type)}</span>
                  <span className="grow ellipsis" style={{ textAlign: "left" }}><span className="strong">{n.label}</span> {n.sub && <span className="muted small">{n.sub}</span>}</span>
                  <Icon name="chevronRight" size={14} />
                </button>
              ))}
            </div>
          </>
        )}
        {shownTab === "history" && h && <HostHistory h={h} />}
        {shownTab === "history" && !h && (
          <>
            <KV rows={[["First seen", dateShort(hosts.map((x) => x.firstSeen).sort()[0])], ["Last seen", agoShort(hosts.map((x) => x.lastSeen).sort().reverse()[0])]]} />
            <HistoryList ea={ea} hosts={hosts} />
          </>
        )}
        {shownTab === "intel" && h && <HostIntel h={h} fallback={<Intel h={h} />} />}
      </div>
      {modal === "owner" && h && <OwnerModal host={h} target={ea.targetById.get(h.targetId)} onClose={() => setModal(null)} />}
      {modal === "tags" && h && <TagsModal host={h} onClose={() => setModal(null)} />}
      {modal === "snapshot" && (() => { const w = ea.web.find((x) => x.id === id) ?? ea.web.find((x) => x.hostId === h?.id); return w ? <SnapshotModal url={w.url} title={w.title} server={w.server} ip={w.ip} port={w.port} onClose={() => setModal(null)} /> : null; })()}
      <SendEmailModal open={modal === "email"} onClose={() => setModal(null)} defaultTo={owner ? [owner] : []} />
      <ConfirmDialog open={modal === "rescan"} title={`Re-scan ${hosts.length === 1 ? hosts[0].ip : `${hosts.length} hosts`}?`} confirmLabel="Start scan"
        body={<>A full scan of {hosts.slice(0, 5).map((x) => x.ip).join(", ")}{hosts.length > 5 ? ` and ${hosts.length - 5} more` : ""} is queued on the seed's scanner. Only addresses inside an allowed seed receive packets.</>}
        onConfirm={() => void run(startScan({ targetId: hosts[0]?.targetId, mode: "full", deep: false, ips: hosts.map((x) => x.ip) }))} onClose={() => setModal(null)} />
    </Drawer>
  );
}

function Overview({ ea, type, id, hosts, onSnapshot, run }: { ea: Ea; type: AssetType; id: string; hosts: EaHost[]; onSnapshot: () => void; run: (p: Promise<{ ok: boolean; message: string }> | { ok: boolean; message: string }) => void }) {
  const nav = useNavigate();
  if (type === "ip") {
    const h = hosts[0]; const t = ea.targetById.get(h.targetId);
    const ports = ea.ports.filter((p) => p.hostId === h.id);
    return (
      <>
        <KV rows={[["Hostname", h.hostname || "—"], ["Seed", t ? <a className="link" onClick={() => nav(`/easm/discovery?seed=${t.id}`)}>{t.label}</a> : "—"], ["Surface", cap(h.surface)], ["State", h.up ? "Up" : "Not answering"], ["OS / device", h.os || "—"],
          ["Network", `${h.asn} · ${h.asnHolder}`], ["Netname", h.netname], ["Country", h.country], ["CDN / cloud", [h.cdn, h.cloud].filter(Boolean).join(" · ") || "—"], ["Attribution", cap(h.attribution.replace("-", " "))], ["Criticality", h.criticality ? `${h.criticality}/5` : undefined], ["Tags", h.tags.length ? h.tags.map((x) => <span key={x} className="tag" style={{ marginRight: 4 }}>{x}</span>) : "—"], ["First seen", dateShort(h.firstSeen)], ["Last seen", agoShort(h.lastSeen)]]} />
        <Sec title="Console context"><HostConsole h={h} /></Sec>
        <Sec title={`Open services (${ports.length})`}>
          <div className="ea-list">{ports.map((p) => (
            <button key={p.id} className="ea-li" onClick={() => openEntity("service", p.id)}>
              <span className="mono small" style={{ width: 84 }}>{p.port}/{p.proto}</span>
              <Brand name={vendorOf(p.product, p.title)}>{p.product || p.service}</Brand>
              <span className="muted small grow ellipsis" style={{ textAlign: "left" }}>{p.version}</span>
              <TelcoTag port={p.port} proto={p.proto} service={p.service} product={p.product} title={p.title} />
              {!p.baselined && <span className="ea-pill info">New</span>}
            </button>
          ))}</div>
        </Sec>
      </>
    );
  }
  if (type === "service") {
    const p = ea.ports.find((x) => x.id === id)!; const tel = telcoClassify(p.port, p.proto, p.service, p.product, p.title);
    return (
      <>
        <KV rows={[["Host", <a key="h" className="link" onClick={() => openEntity("ip", p.hostId)}>{p.ip}</a>], ["Port", `${p.port}/${p.proto}`], ["Service", p.service], ["Product", <Brand key="b" name={vendorOf(p.product)}>{p.product || "—"}</Brand>], ["Version", p.version || "—"], ["TLS", p.tls ? "Yes" : "No"], ["Banner", p.banner && <span className="mono small">{p.banner}</span>], ["Risk", <RiskMeter key="r" v={p.risk} />], ["Baselined", p.baselined ? "Yes" : "No — new since the baseline"], ["First seen", dateShort(p.firstSeen)], ["Last seen", agoShort(p.lastSeen)]]} />
        {tel && <div className="callout warn"><Icon name="wifi" size={16} /><div><b>{tel.short} · {tel.plane}</b><div className="small">{tel.risk}</div><div className="small muted" style={{ marginTop: 4 }}>{tel.guidance}</div></div></div>}
      </>
    );
  }
  if (type === "webapp") {
    const w = ea.web.find((x) => x.id === id)!;
    return (
      <>
        <div className="row" style={{ gap: 14, alignItems: "flex-start" }}>
          <div style={{ width: 240, flex: "none" }}><Shot url={w.url} title={w.title} seed={w.shot} status={w.status} file={w.shotFile} /></div>
          <KV rows={[["URL", <a key="u" className="link mono small" href={w.url} target="_blank" rel="noreferrer noopener">{w.url}</a>], ["Status", w.status], ["Title", w.title], ["Server", <Brand key="s" name={vendorOf(w.server)}>{w.server || "—"}</Brand>], ["TLS grade", <GradeBadge key="g" g={w.tlsGrade} />], ["CDN / WAF", [w.cdn, w.waf].filter(Boolean).join(" · ") || "—"], ["Login page", w.login ? "Yes" : "No"], ["API", w.api ? "Yes" : "No"]]} />
        </div>
        <Sec title="Technologies"><div className="ea-chips">{w.tech.map((t) => <span key={t} className="tag"><Brand name={vendorOf(t)}>{t}</Brand></span>)}{!w.tech.length && <span className="muted small">None fingerprinted</span>}</div></Sec>
        <Sec title="Security headers">
          <div className="ea-hdrs">{[...w.headers.map((x) => [x, true] as const), ...w.missingHeaders.map((x) => [x, false] as const)].map(([x, ok]) => <span key={x} className={`ea-pill ${ok ? "live" : "bad"}`}><Icon name={ok ? "check" : "x"} size={12} />{x}</span>)}</div>
        </Sec>
        {w.pages.length > 0 && <Sec title="Crawled pages" actions={<button className="btn sm ghost" onClick={onSnapshot}>HTML snapshot</button>}><div className="ea-list">{w.pages.map((p) => <div key={p.url} className="ea-li"><span className="mono small" style={{ width: 36 }}>{p.status}</span><span className="grow ellipsis mono small">{p.url}</span><span className="muted small">{p.title}</span></div>)}</div></Sec>}
      </>
    );
  }
  if (type === "certificate") {
    const c = ea.certs.find((x) => x.id === id)!; const d = daysLeft(c.notAfter);
    return (
      <>
        <KV rows={[["Common name", c.cn], ["Issuer", c.issuer], ["Valid from", dateShort(c.notBefore)], ["Expires", <span key="e" style={{ color: d < 0 ? "var(--crit)" : d < 30 ? "var(--high)" : undefined }}>{dateShort(c.notAfter)} ({d < 0 ? `expired ${-d} days ago` : `${d} days left`})</span>], ["Grade", <GradeBadge key="g" g={c.grade} />], ["Protocols", c.protocols.join(", ")], ["Key", c.keyAlg], ["Signature", c.sigAlg], ["Self-signed", c.selfSigned ? "Yes" : "No"], ["Serial", <span key="s" className="mono small">{c.serial}</span>], ["Served on", <a key="h" className="link" onClick={() => openEntity("ip", c.hostId)}>{c.ip}:{c.port}</a>]]} />
        <Sec title={`Subject alternative names (${c.sans.length})`}><div className="ea-chips">{c.sans.map((s) => { const sd = ea.subdomains.find((x) => x.host === s); return sd ? <button key={s} className="tag" onClick={() => openEntity("subdomain", sd.id)}>{s}</button> : <span key={s} className="tag">{s}</span>; })}</div></Sec>
        {c.weakCiphers.length > 0 && <Sec title="Weak cipher suites"><pre className="ea-pre">{c.weakCiphers.join("\n")}</pre></Sec>}
      </>
    );
  }
  if (type === "domain") {
    const d = ea.domains.find((x) => x.id === id)!; const subs = ea.subdomains.filter((s) => s.domainId === d.id); const recs = ea.dns.filter((r) => r.host === d.domain || r.host.endsWith("." + d.domain));
    return (
      <>
        <KV rows={[["Registrar", d.registrar], ["Registrant", d.registrant ?? "—"], ["Created", dateShort(d.created)], ["Expires", <span key="x" style={{ color: daysLeft(d.expires) < 30 ? "var(--crit)" : undefined }}>{dateShort(d.expires)} ({daysLeft(d.expires) < 0 ? "lapsed" : `${daysLeft(d.expires)} days`})</span>], ["Name servers", d.nameservers.join(", ") || "—"], ["DNSSEC", d.dnssec ? "Signed" : "Not signed"], ["SPF", d.spf ?? "—"], ["DMARC", d.dmarc ?? "—"], ["Status", d.status.join(", ") || "—"], ["LOB", <LobTag key="l" id={d.lob} />], ["Sub-domains", subs.length]]} />
        <DomainServer domain={d.domain} />
        {recs.length > 0 && <Sec title="DNS records"><div className="ea-list">{recs.slice(0, 40).map((r) => <div key={r.id} className="ea-li"><span className="mono small" style={{ width: 54 }}>{r.type}</span><span className="mono small ellipsis" style={{ width: 220 }}>{r.host}</span><span className="mono small grow ellipsis">{r.value}</span></div>)}</div></Sec>}
      </>
    );
  }
  if (type === "subdomain") {
    const s = ea.subdomains.find((x) => x.id === id)!; const to = ea.takeovers.find((t) => t.host === s.host);
    return (
      <>
        <KV rows={[["Host", s.host], ["Resolves to", s.ips.length ? s.ips.map((ip) => { const hh = ea.hosts.find((x) => x.ip === ip && x.surface === "external"); return hh ? <a key={ip} className="link mono small" style={{ marginRight: 8 }} onClick={() => openEntity("ip", hh.id)}>{ip}</a> : <span key={ip} className="mono small">{ip} </span>; }) : "No A/AAAA record"], ["CNAME", s.cname ?? "—"], ["Live", s.live ? "Answers" : "Not answering"], ["Attribution", cap(s.attribution.replace("-", " "))], ["Sources", s.source.join(", ")], ["First seen", dateShort(s.firstSeen)], ["Last seen", agoShort(s.lastSeen)]]} />
        {to && <div className="callout warn"><Icon name="alert" size={16} /><div><b>Takeover {to.fingerprint === "confirmed" ? "confirmed" : to.fingerprint === "likely" ? "likely" : "possible"} · {to.service}</b><div className="small">{to.evidence}</div><a className="link small" onClick={() => nav("/easm/exposures?tab=takeover")}>Open takeover risk</a></div></div>}
      </>
    );
  }
  if (type === "technology") {
    const t = ea.techs.find((x) => x.id === id)!;
    return (
      <>
        <KV rows={[["Technology", <Brand key="b" name={vendorOf(t.name) ?? t.name}>{t.name}</Brand>], ["Category", t.category], ["Versions seen", t.versions.length ? t.versions.join(", ") : "Not disclosed"], ["Hosts", t.hosts.length], ["Services", t.services], ["Web apps", t.webapps], ["Outdated-software findings", t.findings], ["KEV", t.kev ? <Kev key="k" /> : "No"]]} />
        {t.outdated && <div className="callout warn"><Icon name="alert" size={16} /><div className="small">At least one exposed instance runs a version with a known vulnerability. Upgrade every instance listed under Relationships.</div></div>}
      </>
    );
  }
  if (type === "netblock") {
    const n = ea.netblocks.find((x) => x.id === id)!;
    return <KV rows={[["CIDR", n.cidr], ["ASN", <a key="a" className="link" onClick={() => openEntity("asn", n.asn)}>{n.asn}</a>], ["Holder", n.holder], ["Netname", n.netname], ["Registry", n.registry], ["Country", n.country], ["Seed", n.seed ?? "—"], ["Live hosts", n.hosts.length], ["Open services", n.ports], ["Highest host risk", <RiskMeter key="r" v={n.risk} />]]} />;
  }
  if (type === "asn") {
    const a = ea.asns.find((x) => x.id === id)!;
    return (
      <>
        <KV rows={[["ASN", a.asn], ["Holder", a.holder], ["Country", a.country], ["Prefixes with live hosts", a.prefixes.join(", ")], ["Hosts", a.hosts.length], ["Seeded", a.seeded ? "Yes — expanded from this ASN" : "No"], ["Highest host risk", <RiskMeter key="r" v={a.risk} />]]} />
        <button className="btn sm" onClick={() => nav(`/easm/discovery?tab=asn&asn=${encodeURIComponent(a.asn)}`)}><Icon name="search" size={13} />Look up announced prefixes</button>
      </>
    );
  }
  const c = ea.cloud.find((x) => x.id === id)!;
  return (
    <>
      <KV rows={[["Provider", <Brand key="p" name={c.provider === "Google Cloud" ? "gcp" : c.provider === "AWS" ? "aws" : c.provider === "Azure" ? "azure" : "Cloudflare"}>{c.provider}</Brand>], ["Kind", c.kind], ["Account", c.account], ["Region", c.region], ["Public", c.public ? "Yes" : "No"], ["Sanctioned", c.sanctioned ? "Yes — in a managed account" : "No — shadow IT"], ["Endpoint", c.url && <span className="mono small">{c.url}</span>], ["LOB", <LobTag key="l" id={c.lob} />], ["Source", c.source], ["First seen", dateShort(c.firstSeen)], ["Risk", <RiskMeter key="r" v={c.risk} />]]} />
      {c.issue && <div className="callout warn"><Icon name="alert" size={16} /><div className="small">{c.issue}</div></div>}
      <button className="btn sm" onClick={() => run(setCloudSanctioned(c.id, !c.sanctioned))}>{c.sanctioned ? "Mark unsanctioned" : "Mark sanctioned"}</button>
    </>
  );
}

function Intel({ h }: { h: EaHost }) {
  const vt = h.intel.vt, rd = h.intel.rdap, bgp = h.intel.bgp, idb = h.intel.internetdb;
  return (
    <>
      <Sec title="Reputation (VirusTotal)">{vt ? <KV rows={[["Malicious", <span key="m" style={{ color: vt.malicious ? "var(--crit)" : undefined }}>{vt.malicious}</span>], ["Suspicious", vt.suspicious], ["Harmless", vt.harmless], ["Undetected", vt.undetected], ["Checked", agoShort(vt.at)]]} /> : <div className="ea-empty-sm">No reputation lookup yet. Add a VirusTotal key in Settings → Passive &amp; OSINT.</div>}</Sec>
      <Sec title="Registry (RDAP)">{rd ? <KV rows={[["Netname", rd.netname], ["Handle", rd.handle], ["Registry", rd.registry], ["Range", rd.range], ["Abuse contact", rd.abuse], ["Updated", dateShort(rd.updated)]]} /> : <div className="ea-empty-sm">No RDAP record.</div>}</Sec>
      <Sec title="Routing (BGP)">{bgp ? <KV rows={[["Prefix", bgp.prefix], ["Origin", `${bgp.asn} · ${bgp.holder}`], ["Peers seeing it", bgp.peers], ["Visible", bgp.visible ? "Yes" : "No"]]} /> : <div className="ea-empty-sm">No routing data.</div>}</Sec>
      <Sec title="InternetDB (passive)">{idb ? <KV rows={[["Ports", idb.ports.join(", ")], ["CPEs", idb.cpes.join(", ")], ["Tags", idb.tags.join(", ") || "—"], ["Known CVEs", idb.vulns.join(", ") || "—"]]} /> : <div className="ea-empty-sm">No passive record.</div>}</Sec>
    </>
  );
}

/* ---------------------------------------------------------------- finding drawer */
export function FindingDrawer() {
  const ui = eaUi.use();
  if (!ui.finding) return null;
  return <FindingInner id={ui.finding} />;
}
function FindingInner({ id }: { id: string }) {
  const ea = useEa();
  const toast = useToast();
  const nav = useNavigate();
  const ov = overlaySlice.use();
  const [remark, setRemark] = useState<Triage | null>(null);
  const [fp, setFp] = useState(false);
  const f = ea.findings.find((x) => x.id === id);
  const close = () => eaUi.set((s) => ({ ...s, finding: null }));
  if (!f) return <Drawer open onClose={close} title="Finding not found"><div className="ea-empty-sm">It may have been removed by a scan or a server reload.</div></Drawer>;
  const h = ea.hostById.get(f.hostId);
  const pr = findingPriority({ ...f, validation: validationOf(ov, f).v }, h);
  const val = validationOf(ov, f);
  const tk = ea.tickets.find((t) => t.refId === f.id);
  const paths = ea.paths.filter((p) => p.steps.some((s) => s.findingId === f.id));
  const telco = f.telco ? TELCO.find((t) => t.key === f.telco) : undefined;
  const run = async (p: Promise<{ ok: boolean; message: string }> | { ok: boolean; message: string }) => { const r = await p; toast(r.message, r.ok ? "check" : "alert"); };
  const setStatus = (s: Triage) => (s === "accepted" || s === "false-positive" ? setRemark(s) : void run(setFindingStatus([f.id], s)));
  return (
    <Drawer open onClose={close} wide title={<span className="row" style={{ gap: 8 }}><Sev s={f.severity} /><span className="ellipsis">{f.name}</span></span>} sub={`${f.vulnId} · ${f.category}`}
      actions={<EaMenu items={[
        { label: "Re-test (validate)", icon: "refresh", onClick: () => void run(validateFindings([f])) },
        { label: "Mark validated", icon: "checkCircle", onClick: () => void run(setValidation(f, "validated", "Confirmed by analyst")) },
        { label: "Mark false positive…", icon: "x", onClick: () => setFp(true) },
        { sep: true, label: "" },
        { label: "Create Jira ticket", icon: "ticket", disabled: !!tk, onClick: () => void run(createTickets([{ refKind: "finding", refId: f.id, title: f.name, severity: f.severity, owner: f.owner }], "jira")) },
        { label: "Create ServiceNow incident", icon: "ticket", disabled: !!tk, onClick: () => void run(createTickets([{ refKind: "finding", refId: f.id, title: f.name, severity: f.severity, owner: f.owner }], "servicenow")) },
        { label: f.pushedAt ? "Push again to Vulnerabilities" : "Push to Vulnerabilities", icon: "upload", onClick: () => void run(pushToVm([f], ea.hostById, ea.lobOf)) },
        { label: "Copy as JSON", icon: "code", onClick: () => void copyText(JSON.stringify(f, null, 2)).then((ok) => toast(ok ? "Copied" : "Clipboard blocked")) },
      ]} />}>
      <div className="ea-ent-head">
        <PriorityPill v={pr.score} />
        <ValidationPill v={val.v} />
        <TriagePill s={f.status} />
        {f.kev && <Kev />}
        {tk && <a className="tag" href={tk.url} target="_blank" rel="noreferrer noopener"><Icon name="ticket" size={12} />{tk.key} · {tk.status}</a>}
        <span className="grow" />
        <div className="ea-seg-status" role="group" aria-label="Status">
          {(["open", "in-progress", "accepted", "false-positive", "fixed"] as Triage[]).map((s) => <button key={s} className={f.status === s ? "on" : ""} onClick={() => setStatus(s)}>{s === "in-progress" ? "In progress" : s === "false-positive" ? "False positive" : cap(s)}</button>)}
        </div>
      </div>
      <div className="ea-ent-body">
        <div className="grid g2" style={{ gap: 14 }}>
          <KV rows={[["Asset", h ? <a key="h" className="link" onClick={() => openEntity("ip", h.id)}>{f.ip}{f.port ? `:${f.port}` : ""} {h.hostname && <span className="muted">({h.hostname})</span>}</a> : f.ip], ["CVSS", <Cvss key="c" v={f.cvss} />], ["EPSS", <Epss key="e" v={f.epss} />], ["Exploit maturity", f.exploit ?? "—"], ["CWE", f.cwe ?? "—"], ["Detected by", f.engines.join(", ")], ["Verdict", f.verdict], ["Owner", f.owner ? personName(f.owner) : "—"], ["LOB", <LobTag key="l" id={ea.lobOf(h)} />], ["Due (SLA)", f.dueAt ? <span key="d" style={{ color: isOpen(f) && daysLeft(f.dueAt) < 0 ? "var(--crit)" : undefined }}>{dateShort(f.dueAt)}{isOpen(f) ? ` (${daysLeft(f.dueAt) < 0 ? `${-daysLeft(f.dueAt)}d overdue` : `${daysLeft(f.dueAt)}d`})` : ""}</span> : "—"], ["First seen", dateShort(f.firstSeen)], ["Last seen", agoShort(f.lastSeen)], ["In Vulnerabilities", f.pushedAt ? `Pushed ${agoShort(f.pushedAt)}` : "Not pushed"]]} />
          <Sec title="Why this priority">
            <div className="ea-factors">{pr.factors.map((x, i) => <div key={i} className="r"><span className="grow">{x.label}</span><span className={`mono small ${x.points < 0 ? "ok" : ""}`}>{x.points > 0 ? "+" : ""}{x.points}</span></div>)}<div className="r tot"><span className="grow strong">Priority</span><span className="mono strong">{pr.score}/100</span></div></div>
          </Sec>
        </div>
        {f.remark && <div className="callout info small"><Icon name="message" size={14} /> {f.remark}</div>}
        {telco && <div className="callout warn"><Icon name="wifi" size={16} /><div><b>{telco.short} · {telco.plane}</b><div className="small">{telco.risk}</div></div></div>}
        <Sec title="Evidence" actions={<button className="btn sm ghost" onClick={() => void copyText(f.evidence.output).then((ok) => toast(ok ? "Evidence copied" : "Clipboard blocked"))}><Icon name="copy" size={13} />Copy</button>}>
          <div className="small muted" style={{ marginBottom: 6 }}>Matched at <span className="mono">{f.evidence.matched}</span></div>
          {f.evidence.request && <><div className="xs muted">Request</div><pre className="ea-pre">{f.evidence.request}</pre></>}
          {f.evidence.response && <><div className="xs muted">Response</div><pre className="ea-pre">{f.evidence.response}</pre></>}
          <div className="xs muted">Tool output</div><pre className="ea-pre">{f.evidence.output || "—"}</pre>
        </Sec>
        <Sec title="Validation" actions={<button className="btn sm" onClick={() => void run(validateFindings([f]))}><Icon name="refresh" size={13} />Re-test</button>}>
          {val.log.length ? <div className="ea-timeline">{val.log.map((l, i) => <div key={i} className="ea-tl"><span className="dot" style={{ background: "var(--accent)" }} /><div className="col" style={{ gap: 2 }}><span className="small">{l.text}</span><span className="xs muted">{dateTime(l.at)} · {l.by}</span></div></div>)}</div> : <div className="ea-empty-sm">Not validated yet. A re-test checks reachability and the detection again without exploiting anything.</div>}
        </Sec>
        <Sec title="Remediation"><div className="small" style={{ whiteSpace: "pre-wrap" }}>{f.remediation || "No guidance from the detection engine."}</div></Sec>
        {paths.length > 0 && <Sec title="Part of attack paths">{paths.map((p) => <button key={p.id} className="ea-li" onClick={() => { close(); nav(`/easm/redteam?path=${p.id}`); }}><PriorityPill v={p.score} /><span className="grow ellipsis strong" style={{ textAlign: "left" }}>{p.name}</span><Icon name="chevronRight" size={14} /></button>)}</Sec>}
        {f.references.length > 0 && <Sec title="References">{f.references.map((r) => <div key={r}><a className="link small" href={r} target="_blank" rel="noreferrer noopener">{r} <Icon name="external" size={12} /></a></div>)}</Sec>}
      </div>
      {remark && <RemarkModal title={remark === "accepted" ? "Accept the risk" : "Mark false positive"} label={remark === "accepted" ? "Why is this risk acceptable? (compensating control, expiry, approver)" : "Why is this a false positive?"} onSubmit={(r) => void run(setFindingStatus([f.id], remark, r))} onClose={() => setRemark(null)} />}
      {fp && <RemarkModal title="Mark false positive" label="What did you check?" onSubmit={(r) => { void run(setValidation(f, "false-positive" as Validation, r)); void run(setFindingStatus([f.id], "false-positive", r)); }} onClose={() => setFp(false)} />}
    </Drawer>
  );
}
