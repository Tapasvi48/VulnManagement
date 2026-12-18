/**
 * Asset inventory: one page for every asset type with a KPI strip, type tabs with counts, a search language, facet
 * filters (LOB, owner, tag, country, ASN, port, technology, risk, first seen, console inventory, EDR, reputation),
 * saved views (pre-made views are locked), column choice, bulk tag / owner / watch / attribution writes, CSV export
 * and the entity drawer. Server-only views (technologies, netblocks, DNS records, telecom exposure) read their own
 * routes when the console has a backend. Tables page at 50 rows, and every per-row lookup goes through an index
 * built once per data change, so 10k+ records stay fast.
 */
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, FilterChip, SearchInput, Modal, Field, useToast, Popover, Seg, Card, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { assetsSlice, personName, currentUser } from "../../data/core";
import { uid } from "../../data/store";
import {
  viewsSlice, telcoClassify, daysLeft, isOpen, lobName, SEV_RANK, hostIdFor, TELCO,
  type AssetType, type SavedView, type TestingStatus, type EaHost, type EaPort, type EaFinding, type EaWeb, type Attribution, type EaSev,
} from "../../data/easm";
import { EaFrame } from "./frame";
import { MixCell, BulkTagsModal, BulkOwnerModal, bulkHostWrite, bulkMessage, writeWatch, writeAttribution } from "./drawers";
import {
  openEntity, openFinding, Cell, LobTag, RiskMeter, GradeBadge, TelcoTag, TestingPill, Brand, vendorOf, dateShort, fmtN, CopyMenu, EaMenu, ChipX, Shot, Sev, BarList,
  ASSET_LABEL, ASSET_ICON, TESTING_LABEL, SEV_COLOR, cap,
} from "./common";
import { useEa, emptyNote as collNote, type Ea } from "./store";
import { overlaySlice, testingOf, setTesting, startScan, createTickets, type Overlay } from "./actions";
import { DnsTab } from "./intel";
import {
  useEaGet, useHostCtx, consoleCtx, EdrPill, InvPill, VtPill, EDR_LABEL, StatStrip, Stat, Delta, within, Ago, groupBy, ipSortKey, net24,
  type HostCtx, type SrvVt, type SrvConsoleAsset,
} from "./inv";

const TYPES: AssetType[] = ["domain", "subdomain", "ip", "netblock", "asn", "cloud", "webapp", "service", "technology", "certificate"];
type Extra = "dns" | "telecom";
const EXTRA: { t: Extra; label: string; icon: string }[] = [{ t: "dns", label: "DNS records", icon: "hash" }, { t: "telecom", label: "Telecom exposure", icon: "wifi" }];
type PageType = AssetType | Extra;
/* eslint-disable @typescript-eslint/no-explicit-any */
type Row = any;
interface Facet { key: string; label: string; get: (r: Row) => string | string[] | undefined; labelOf?: (v: string) => string; order?: string[] }
interface Cfg { rows: Row[]; key: (r: Row) => string; text: (r: Row) => string; fields: (r: Row) => Record<string, string | number | undefined>; facets: Facet[]; columns: Column<Row>[]; csv: (r: Row) => Record<string, unknown>; hostIds?: (r: Row) => string[]; testingId?: (r: Row) => string | undefined; open?: (r: Row) => void; hideCols?: string[] }
const yn = (b: boolean) => (b ? "yes" : "no");
const RISK_BANDS = ["80–100", "60–79", "40–59", "0–39"];
const riskBand = (v: number) => (v >= 80 ? RISK_BANDS[0] : v >= 60 ? RISK_BANDS[1] : v >= 40 ? RISK_BANDS[2] : RISK_BANDS[3]);
const LOB_LABEL = (v: string) => lobName(v);
const FIRST = ["7d", "30d", "90d", "older"];
const firstBand = (iso?: string) => (!iso ? "older" : within(iso, 7) ? "7d" : within(iso, 30) ? "30d" : within(iso, 90) ? "90d" : "older");
const FIRST_LABEL = (v: string) => (v === "7d" ? "Last 7 days" : v === "30d" ? "8–30 days ago" : v === "90d" ? "31–90 days ago" : "Older");
const ATTR_LABEL = (v: string) => cap(v.replace("-", " "));
const INV_LABEL = (v: string) => (v === "yes" ? "In console inventory" : v === "no" ? "Not in inventory" : "Not checked yet");
const VT_LABEL = (v: string) => (v === "flagged" ? "Flagged" : v === "clean" ? "Clean" : "Not checked");
const vtState = (vt?: SrvVt | null) => (!vt ? "unchecked" : (vt.malicious ?? 0) + (vt.suspicious ?? 0) > 0 ? "flagged" : "clean");
const TECH_CATS: [RegExp, string][] = [[/nginx|apache|iis|httpd|litespeed|caddy|openresty|tomcat|envoy|traefik|jetty|gunicorn/i, "Web server"], [/wordpress|drupal|joomla|magento|shopify|typo3|ghost/i, "CMS"],
  [/react|next\.?js|angular|vue|svelte|node\.?js|express|spring|laravel|django|flask|rails|asp\.?net|jquery|bootstrap|tailwind/i, "Framework / JS"], [/php|python|ruby|perl|java|golang|rust/i, "Language"],
  [/analytics|gtag|hotjar|matomo|segment|mixpanel/i, "Analytics"], [/cloudflare|akamai|sucuri|imperva|waf|recaptcha|hsts/i, "Security / CDN"], [/mysql|postgres|mongo|redis|elastic|oracle|mssql|mariadb/i, "Data store"],
  [/cloudfront|fastly|vercel|netlify|heroku|azure|amazon|aws|google cloud/i, "Cloud"], [/openssh|dropbear/i, "Remote access"], [/fortios|pulse|ivanti|globalprotect|citrix|netscaler|vpn/i, "VPN / edge"]];
const techCat = (name: string) => TECH_CATS.find(([re]) => re.test(name))?.[1] ?? "Other";

interface SrvTech { name: string; count: number; assets: { ip: string; port: number; scheme: string; title: string; server: string; source: string }[] }
interface SrvNetblock { netblock: string; asn: string; asn_holder: string; org: string; country: string; hosts: number; ports: number; top_risk: number }
interface SrvDomainRow { id: number; value: string; label: string; hosts?: number; ips?: string; cert_days?: number | null; registrar?: string; expiry?: string; tags?: string[]; subdomains?: number }

/* ---------------------------------------------------------------- indexes (built once per data change, not per row) */
function useIdx(ea: Ea) {
  return useMemo(() => {
    const open = ea.ports.filter((p) => p.state === "open");
    const ports = groupBy(open, (p) => p.hostId);
    const openF = groupBy(ea.findings.filter(isOpen), (f) => f.hostId);
    const openFPort = groupBy(ea.findings.filter((f) => isOpen(f) && f.port !== undefined), (f) => `${f.hostId}:${f.port}`);
    const techs = new Map<string, string[]>();
    for (const t of ea.techs) for (const h of t.hosts) { const a = techs.get(h); if (a) a.push(t.name); else techs.set(h, [t.name]); }
    const takeover = new Map(ea.takeovers.map((t) => [t.host, t]));
    const subs = new Map<string, number>();
    for (const s of ea.subdomains) subs.set(s.domainId, (subs.get(s.domainId) ?? 0) + 1);
    const hostByIp = new Map(ea.hosts.filter((h) => h.surface === "external").map((h) => [h.ip, h]));
    return { openPorts: open.length, ports, openF, openFPort, techs, takeover, subs, hostByIp };
  }, [ea.ports, ea.findings, ea.techs, ea.takeovers, ea.subdomains, ea.hosts]);
}
type Idx = ReturnType<typeof useIdx>;
const EMPTY: never[] = [];

interface Extras { ctx: (ip: string) => HostCtx | undefined; demo: boolean; assets: ReturnType<typeof assetsSlice.get>; srvTech?: SrvTech[]; srvNets?: SrvNetblock[]; srvDomains?: SrvDomainRow[]; goIpQuery: (q: string) => void }

function cfgFor(type: AssetType, ea: Ea, ov: Overlay, idx: Idx, x: Extras): Cfg {
  const tOf = (id: string) => ea.targetById.get(id);
  switch (type) {
    case "ip": {
      const asnHolder = new Map(ea.hosts.map((h) => [h.asn, h.asnHolder]));
      const rows = ea.hosts.map((h) => {
        const lob = ea.lobOf(h); const raw = x.ctx(h.ip);
        const cc = consoleCtx(h, raw, x.demo ? { lob, assets: x.assets } : undefined);
        const vt: SrvVt | null = raw?.vt ?? (h.intel.vt ? { malicious: h.intel.vt.malicious, suspicious: h.intel.vt.suspicious, harmless: h.intel.vt.harmless, undetected: h.intel.vt.undetected, fetched_at: h.intel.vt.at } : null);
        const attribution = (raw?.attribution as Attribution | undefined) ?? h.attribution;
        return { ...h, attribution, _lob: lob, _owner: ea.ownerOf(h), _f: idx.openF.get(h.id) ?? EMPTY, _ports: idx.ports.get(h.id) ?? EMPTY, _techs: idx.techs.get(h.id) ?? EMPTY, _cc: cc, _vt: vt, _testing: testingOf(ov, h.id, h.testing), _new: within(h.firstSeen, 7) };
      });
      return { rows, key: (r) => r.id, text: (r) => `${r.ip} ${r.hostname} ${r.org} ${r.asn} ${r.netname} ${r.tags.join(" ")} ${r._cc.name ?? ""}`,
        fields: (r) => ({ ip: r.ip, risk: r.risk, port: r._ports.map((p: EaPort) => p.port).join(","), lob: r._lob, seed: tOf(r.targetId)?.label, country: r.country, asn: r.asn, os: r.os, tag: r.tags.join(","), owner: r._owner, tech: r._techs.join(","), net: net24(r.ip), edr: r._cc.edr, inv: r._cc.inv, attribution: r.attribution }),
        facets: [
          { key: "lob", label: "LOB", get: (r) => r._lob, labelOf: LOB_LABEL }, { key: "owner", label: "Owner", get: (r) => r._owner, labelOf: (v) => personName(v) },
          { key: "risk", label: "Risk", get: (r) => riskBand(r.risk), order: RISK_BANDS }, { key: "inv", label: "Console inventory", get: (r) => r._cc.inv, labelOf: INV_LABEL },
          { key: "edr", label: "EDR", get: (r) => (r._cc.inv === "yes" ? r._cc.edr : undefined), labelOf: EDR_LABEL },
          { key: "new", label: "New in 7 days", get: (r) => yn(r._new) }, { key: "first", label: "First seen", get: (r) => firstBand(r.firstSeen), labelOf: FIRST_LABEL, order: FIRST },
          { key: "port", label: "Port", get: (r) => r._ports.map((p: EaPort) => String(p.port)) }, { key: "tech", label: "Technology", get: (r) => r._techs },
          { key: "tag", label: "Tag", get: (r) => r.tags }, { key: "country", label: "Country", get: (r) => r.country || undefined },
          { key: "asn", label: "ASN", get: (r) => (r.asn && r.asn !== "—" ? r.asn : undefined), labelOf: (v) => (asnHolder.get(v) ? `${v} · ${asnHolder.get(v)}` : v) },
          { key: "attribution", label: "Attribution", get: (r) => r.attribution, labelOf: ATTR_LABEL }, { key: "vt", label: "Reputation", get: (r) => vtState(r._vt), labelOf: VT_LABEL },
          { key: "testing", label: "Testing status", get: (r) => r._testing, labelOf: (v) => TESTING_LABEL[v as TestingStatus] ?? v },
          { key: "seed", label: "Seed", get: (r) => tOf(r.targetId)?.label }, { key: "surface", label: "Surface", get: (r) => r.surface }, { key: "watch", label: "Watchlist", get: (r) => yn(r.watched) },
        ],
        columns: [
          { key: "ip", header: "IP address", render: (r) => <span className="row" style={{ gap: 6 }}>{r.watched && <Icon name="star" size={12} />}<Cell mono sub={r.hostname || "no PTR"}>{r.ip}</Cell>{r._new && <span className="ea-pill info">New</span>}</span>, sort: (r) => ipSortKey(r.ip) },
          { key: "risk", header: "Risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk, width: 110 },
          { key: "exp", header: "Open exposures", render: (r) => <MixCell list={r._f} />, sort: (r) => r._f.reduce((s: number, f: EaFinding) => s + SEV_RANK[f.severity] ** 2, 0), width: 120 },
          { key: "ports", header: "Services", render: (r) => <span className="mono small ellipsis" title={r._ports.map((p: EaPort) => `${p.port}/${p.proto} ${p.product}`).join("\n")}>{r._ports.slice(0, 6).map((p: EaPort) => p.port).join(", ") || "—"}{r._ports.length > 6 ? ` +${r._ports.length - 6}` : ""}</span>, sort: (r) => r._ports.length },
          { key: "net", header: "Network", render: (r) => <Cell sub={r.netname}>{!r.asn || r.asn === "—" ? "Private" : `${r.asn} · ${r.asnHolder}`}</Cell>, sort: (r) => r.asn },
          { key: "country", header: "Country", render: (r) => <span className="small">{r.country || "—"}</span>, sort: (r) => r.country, width: 80 },
          { key: "lob", header: "LOB", render: (r) => <LobTag id={r._lob} />, sort: (r) => lobName(r._lob) },
          { key: "owner", header: "Owner", render: (r) => <span className="small ellipsis">{r._owner ? personName(r._owner) : "—"}</span>, sort: (r) => r._owner ?? "" },
          { key: "console", header: "Console", render: (r) => <span className="row" style={{ gap: 4 }}><InvPill s={r._cc.inv} />{r._cc.inv === "yes" && <EdrPill s={r._cc.edr} />}</span>, sort: (r) => `${r._cc.inv}${r._cc.edr}` },
          { key: "vt", header: "Reputation", render: (r) => <VtPill vt={r._vt} />, sort: (r) => (r._vt ? (r._vt.malicious ?? 0) + (r._vt.suspicious ?? 0) : -1) },
          { key: "attr", header: "Attribution", render: (r) => <span className={`ea-pill ${r.attribution === "owned" ? "live" : r.attribution === "unverified" ? "demo" : ""}`}>{ATTR_LABEL(r.attribution)}</span>, sort: (r) => r.attribution },
          { key: "testing", header: "Testing", render: (r) => <TestingPill s={r._testing} />, sort: (r) => r._testing },
          { key: "tags", header: "Tags", render: (r) => <span className="ea-chips" style={{ flexWrap: "nowrap" }}>{r.tags.slice(0, 3).map((t: string) => <span key={t} className="tag">{t}</span>)}{r.tags.length > 3 && <span className="xs muted">+{r.tags.length - 3}</span>}</span> },
          { key: "first", header: "First seen", render: (r) => <Ago at={r.firstSeen} />, sort: (r) => r.firstSeen },
          { key: "seen", header: "Last seen", render: (r) => <Ago at={r.lastSeen} />, sort: (r) => r.lastSeen },
        ],
        hideCols: ["testing", "first", "country"],
        csv: (r) => ({ ip: r.ip, hostname: r.hostname, surface: r.surface, risk: r.risk, lob: lobName(r._lob), owner: r._owner ?? "", asn: r.asn, org: r.org, country: r.country, ports: r._ports.map((p: EaPort) => `${p.port}/${p.proto}`).join(" "), technologies: r._techs.join(" "), open_exposures: r._f.length,
          console_inventory: r._cc.inv, edr: r._cc.edr, console_name: r._cc.name ?? "", reputation: vtState(r._vt), attribution: r.attribution, testing: r._testing, tags: r.tags.join(" "), first_seen: r.firstSeen, last_seen: r.lastSeen }),
        hostIds: (r) => [r.id], testingId: (r) => r.id };
    }
    case "service": {
      const rows = ea.ports.filter((p) => p.state === "open").map((p) => { const h = ea.hostById.get(p.hostId); return { ...p, _h: h, _lob: ea.lobOf(h), _telco: telcoClassify(p.port, p.proto, p.service, p.product, p.title), _f: idx.openFPort.get(`${p.hostId}:${p.port}`) ?? EMPTY, _new: within(p.firstSeen, 7) }; });
      return { rows, key: (r) => r.id, text: (r) => `${r.ip} ${r.port} ${r.service} ${r.product} ${r.version} ${r._h?.hostname ?? ""} ${r.banner ?? ""}`,
        fields: (r) => ({ ip: r.ip, port: r.port, proto: r.proto, risk: r.risk, tech: r.product, service: r.service, lob: r._lob, net: net24(r.ip) }),
        facets: [{ key: "port", label: "Port", get: (r) => String(r.port) }, { key: "service", label: "Service", get: (r) => r.service || undefined }, { key: "tech", label: "Product", get: (r) => r.product || undefined },
          { key: "proto", label: "Protocol", get: (r) => r.proto }, { key: "risk", label: "Risk", get: (r) => riskBand(r.risk), order: RISK_BANDS }, { key: "telco", label: "Telecom plane", get: (r) => yn(!!r._telco) },
          { key: "new", label: "New in 7 days", get: (r) => yn(r._new) }, { key: "baseline", label: "Since baseline", get: (r) => (r.baselined ? "baselined" : "new"), labelOf: (v) => (v === "new" ? "Not in baseline" : "Baselined") },
          { key: "lob", label: "LOB", get: (r) => r._lob, labelOf: LOB_LABEL }, { key: "surface", label: "Surface", get: (r) => r._h?.surface }],
        columns: [
          { key: "ep", header: "Endpoint", render: (r) => <Cell mono sub={r._h?.hostname}>{r.ip}:{r.port}/{r.proto}</Cell>, sort: (r) => `${ipSortKey(r.ip)}:${String(r.port).padStart(5, "0")}` },
          { key: "port", header: "Port", render: (r) => <span className="mono small">{r.port}</span>, sort: (r) => r.port, width: 70 },
          { key: "svc", header: "Service", render: (r) => <span className="row" style={{ gap: 6 }}><Brand name={vendorOf(r.product, r.title)}>{r.product || r.service || "—"}</Brand><span className="muted small">{r.version}</span></span>, sort: (r) => r.product },
          { key: "resp", header: "Response", render: (r) => <span className="small muted ellipsis" style={{ maxWidth: 240, display: "inline-block" }} title={r.title ?? r.banner}>{r.title ?? r.banner ?? "—"}</span> },
          { key: "plane", header: "Plane", render: (r) => <TelcoTag port={r.port} proto={r.proto} service={r.service} product={r.product} title={r.title} />, sort: (r) => (r._telco ? 1 : 0) },
          { key: "risk", header: "Risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk, width: 110 },
          { key: "exp", header: "Exposures", render: (r) => <MixCell list={r._f} />, sort: (r) => r._f.length },
          { key: "new", header: "Baseline", render: (r) => (r.baselined ? <span className="muted small">Known</span> : <span className="ea-pill info">New</span>), sort: (r) => (r.baselined ? 0 : 1) },
          { key: "lob", header: "LOB", render: (r) => <LobTag id={r._lob} />, sort: (r) => lobName(r._lob) },
          { key: "first", header: "First seen", render: (r) => <Ago at={r.firstSeen} />, sort: (r) => r.firstSeen },
          { key: "seen", header: "Last seen", render: (r) => <Ago at={r.lastSeen} />, sort: (r) => r.lastSeen },
        ],
        hideCols: ["port", "seen"],
        csv: (r) => ({ ip: r.ip, hostname: r._h?.hostname ?? "", port: r.port, proto: r.proto, service: r.service, product: r.product, version: r.version, response: r.title ?? r.banner ?? "", risk: r.risk, telecom: r._telco?.short ?? "", baselined: r.baselined, first_seen: r.firstSeen, last_seen: r.lastSeen }), hostIds: (r) => [r.hostId] };
    }
    case "webapp": {
      const rows = ea.web.map((w) => { const h = ea.hostById.get(w.hostId); return { ...w, _h: h, _lob: ea.lobOf(h), _f: idx.openFPort.get(`${w.hostId}:${w.port}`) ?? EMPTY, _new: within(w.firstSeen, 7) }; });
      return { rows, key: (r) => r.id, text: (r) => `${r.url} ${r.title} ${r.server} ${r.tech.join(" ")}`, fields: (r) => ({ ip: r.ip, port: r.port, status: r.status, tech: r.tech.join(","), grade: r.tlsGrade, lob: r._lob, server: r.server }),
        facets: [{ key: "status", label: "HTTP status", get: (r) => String(r.status) }, { key: "tech", label: "Technology", get: (r) => r.tech }, { key: "server", label: "Server", get: (r) => (r.server ? String(r.server).split("/")[0] : undefined) },
          { key: "login", label: "Login page", get: (r) => yn(!!r.login) }, { key: "grade", label: "TLS grade", get: (r) => r.tlsGrade ?? "none" }, { key: "cdn", label: "CDN / WAF", get: (r) => r.cdn ?? r.waf ?? "none" },
          { key: "hsts", label: "HSTS", get: (r) => (r.missingHeaders.includes("Strict-Transport-Security") ? "missing" : "present") }, { key: "new", label: "New in 7 days", get: (r) => yn(r._new) },
          { key: "lob", label: "LOB", get: (r) => r._lob, labelOf: LOB_LABEL }],
        columns: [
          { key: "url", header: "Application", render: (r) => <Cell sub={r.title}><span className="mono small">{r.url}</span></Cell>, sort: (r) => r.url },
          { key: "st", header: "Status", render: (r) => <span className={`mono small ${r.status >= 400 ? "muted" : ""}`}>{r.status}</span>, sort: (r) => r.status, width: 70 },
          { key: "srv", header: "Server", render: (r) => <Brand name={vendorOf(r.server)}>{r.server || "—"}</Brand>, sort: (r) => r.server },
          { key: "tech", header: "Technologies", render: (r) => <span className="ea-techs">{r.tech.slice(0, 4).map((t: string) => <Brand key={t} name={vendorOf(t)} size={13}>{t}</Brand>)}</span> },
          { key: "grade", header: "TLS", render: (r) => <GradeBadge g={r.tlsGrade} />, sort: (r) => r.tlsGrade ?? "Z", width: 60 },
          { key: "hdr", header: "Missing headers", render: (r) => <span className="mono small" title={r.missingHeaders.join("\n")}>{r.missingHeaders.length || "—"}</span>, sort: (r) => r.missingHeaders.length },
          { key: "exp", header: "Exposures", render: (r) => <MixCell list={r._f} />, sort: (r) => r._f.length },
          { key: "login", header: "Login", render: (r) => (r.login ? <span className="ea-pill demo">Login</span> : null), sort: (r) => (r.login ? 1 : 0) },
          { key: "lob", header: "LOB", render: (r) => <LobTag id={r._lob} />, sort: (r) => lobName(r._lob) },
          { key: "seen", header: "Last seen", render: (r) => <Ago at={r.lastSeen} />, sort: (r) => r.lastSeen },
        ],
        hideCols: ["lob"],
        csv: (r) => ({ url: r.url, status: r.status, title: r.title, server: r.server, tech: r.tech.join(" "), tls_grade: r.tlsGrade ?? "", missing_headers: r.missingHeaders.join(" "), cdn: r.cdn ?? "", waf: r.waf ?? "", login: !!r.login, last_seen: r.lastSeen }), hostIds: (r) => [r.hostId] };
    }
    case "certificate": {
      const rows = ea.certs.map((c) => ({ ...c, _d: daysLeft(c.notAfter), _lob: ea.lobOf(ea.hostById.get(c.hostId)) }));
      return { rows, key: (r) => r.id, text: (r) => `${r.cn} ${r.sans.join(" ")} ${r.issuer} ${r.ip}`, fields: (r) => ({ ip: r.ip, port: r.port, days: r._d, grade: r.grade, issuer: r.issuer }),
        facets: [{ key: "expiry", label: "Expiry", get: (r) => (r._d < 0 ? "expired" : r._d <= 30 ? "30" : r._d <= 90 ? "90" : "later"), labelOf: (v) => (v === "expired" ? "Expired" : v === "30" ? "≤ 30 days" : v === "90" ? "31–90 days" : "Later"), order: ["expired", "30", "90", "later"] },
          { key: "grade", label: "Grade", get: (r) => r.grade }, { key: "issuer", label: "Issuer", get: (r) => r.issuer }, { key: "self", label: "Self-signed", get: (r) => yn(r.selfSigned) },
          { key: "weak", label: "Weak protocol", get: (r) => yn(r.protocols.some((p: string) => /1\.0|1\.1|ssl/i.test(p))) }, { key: "lob", label: "LOB", get: (r) => r._lob, labelOf: LOB_LABEL }],
        columns: [
          { key: "cn", header: "Common name", render: (r) => <Cell sub={`${r.sans.length} SAN${r.sans.length === 1 ? "" : "s"} · ${r.ip}:${r.port}`}>{r.cn}</Cell>, sort: (r) => r.cn },
          { key: "exp", header: "Expires", render: (r) => <span className="small" style={{ color: r._d < 0 ? "var(--crit)" : r._d <= 30 ? "var(--high)" : undefined }}>{dateShort(r.notAfter)} · {r._d < 0 ? `expired ${-r._d}d` : `${r._d}d`}</span>, sort: (r) => r._d },
          { key: "grade", header: "Grade", render: (r) => <GradeBadge g={r.grade} />, sort: (r) => r.grade, width: 60 },
          { key: "iss", header: "Issuer", render: (r) => <Cell>{r.issuer}</Cell>, sort: (r) => r.issuer },
          { key: "proto", header: "Protocols", render: (r) => <span className="small mono">{r.protocols.join(" ")}</span> },
          { key: "key", header: "Key", render: (r) => <span className="small">{r.keyAlg}</span>, sort: (r) => r.keyAlg },
          { key: "self", header: "Self-signed", render: (r) => (r.selfSigned ? <span className="ea-pill bad">Self-signed</span> : null), sort: (r) => (r.selfSigned ? 1 : 0) },
          { key: "lob", header: "LOB", render: (r) => <LobTag id={r._lob} />, sort: (r) => lobName(r._lob) },
        ],
        csv: (r) => ({ cn: r.cn, sans: r.sans.join(" "), issuer: r.issuer, not_after: r.notAfter, days_left: r._d, grade: r.grade, protocols: r.protocols.join(" "), key: r.keyAlg, self_signed: r.selfSigned, ip: r.ip, port: r.port }), hostIds: (r) => [r.hostId] };
    }
    case "domain": {
      const srv = new Map((x.srvDomains ?? []).map((d) => [String(d.value).toLowerCase(), d]));
      const rows = ea.domains.map((d) => {
        const s = srv.get(d.domain.toLowerCase());
        const expires = d.expires || s?.expiry || "";
        return { ...d, registrar: d.registrar && d.registrar !== "—" ? d.registrar : s?.registrar || "—", expires, _subs: idx.subs.get(d.id) ?? s?.subdomains ?? 0, _exp: expires ? daysLeft(expires) : NaN, _hosts: s?.hosts, _cert: s?.cert_days ?? undefined, _tags: s?.tags ?? [], _testing: testingOf(ov, d.id, d.testing) };
      });
      return { rows, key: (r) => r.id, text: (r) => `${r.domain} ${r.registrar} ${r.registrant ?? ""}`, fields: (r) => ({ days: r._exp, registrar: r.registrar }),
        facets: [{ key: "expiry", label: "Registration", get: (r) => (Number.isNaN(r._exp) ? "unknown" : r._exp < 0 ? "lapsed" : r._exp <= 30 ? "30" : "ok"), labelOf: (v) => (v === "lapsed" ? "Lapsed" : v === "30" ? "Expires ≤ 30 days" : v === "ok" ? "Registered" : "Unknown") },
          { key: "registrar", label: "Registrar", get: (r) => r.registrar }, { key: "dmarc", label: "DMARC", get: (r) => r.dmarc ?? "unknown" }, { key: "dnssec", label: "DNSSEC", get: (r) => yn(r.dnssec) },
          { key: "testing", label: "Testing status", get: (r) => r._testing, labelOf: (v) => TESTING_LABEL[v as TestingStatus] ?? v }, { key: "lob", label: "LOB", get: (r) => r.lob || undefined, labelOf: LOB_LABEL }],
        columns: [
          { key: "d", header: "Domain", render: (r) => <span className="row" style={{ gap: 6 }}><Cell sub={r.registrant}>{r.domain}</Cell>{r._tags.map((t: string) => <span key={t} className="tag">{t}</span>)}</span>, sort: (r) => r.domain },
          { key: "subs", header: "Sub-domains", render: (r) => <span className="mono small">{fmtN(r._subs)}</span>, sort: (r) => r._subs },
          { key: "hosts", header: "Addresses", render: (r) => <span className="mono small">{r._hosts ?? "—"}</span>, sort: (r) => r._hosts ?? -1 },
          { key: "reg", header: "Registrar", render: (r) => <Cell>{r.registrar}</Cell>, sort: (r) => r.registrar },
          { key: "exp", header: "Expires", render: (r) => (Number.isNaN(r._exp) ? <span className="faint">—</span> : <span className="small" style={{ color: r._exp < 30 ? "var(--crit)" : undefined }}>{dateShort(r.expires)}{r._exp < 0 ? " · lapsed" : ` · ${r._exp}d`}</span>), sort: (r) => (Number.isNaN(r._exp) ? 99999 : r._exp) },
          { key: "cert", header: "Soonest cert", render: (r) => (r._cert === undefined || r._cert === null ? <span className="faint">—</span> : <span className="small" style={{ color: r._cert < 0 ? "var(--crit)" : r._cert <= 30 ? "var(--high)" : undefined }}>{r._cert < 0 ? `expired ${-r._cert}d` : `${r._cert}d`}</span>), sort: (r) => r._cert ?? 99999 },
          { key: "mail", header: "SPF / DMARC", render: (r) => <span className="small">{r.spf ?? "—"} / <span style={{ color: r.dmarc && !["quarantine", "reject"].includes(r.dmarc) ? "var(--high)" : undefined }}>{r.dmarc ?? "—"}</span></span> },
          { key: "sec", header: "DNSSEC", render: (r) => (r.dnssec ? <span className="ea-pill live">Signed</span> : <span className="ea-pill">Unsigned</span>), sort: (r) => (r.dnssec ? 1 : 0) },
          { key: "testing", header: "Testing", render: (r) => <TestingPill s={r._testing} />, sort: (r) => r._testing },
          { key: "lob", header: "LOB", render: (r) => <LobTag id={r.lob} />, sort: (r) => lobName(r.lob) },
        ],
        hideCols: x.demo ? ["hosts", "cert"] : ["mail", "sec"],
        csv: (r) => ({ domain: r.domain, registrar: r.registrar, registrant: r.registrant ?? "", expires: r.expires, subdomains: r._subs, addresses: r._hosts ?? "", soonest_cert_days: r._cert ?? "", spf: r.spf ?? "", dmarc: r.dmarc ?? "", dnssec: r.dnssec }), testingId: (r) => r.id };
    }
    case "subdomain": {
      const rows = ea.subdomains.map((s) => ({ ...s, _to: idx.takeover.get(s.host), _testing: testingOf(ov, s.id, s.testing), _new: within(s.firstSeen, 7) }));
      return { rows, key: (r) => r.id, text: (r) => `${r.host} ${r.cname ?? ""} ${r.ips.join(" ")} ${r.source.join(" ")}`, fields: (r) => ({ ip: r.ips.join(","), cname: r.cname }),
        facets: [{ key: "live", label: "Answers", get: (r) => yn(r.live) }, { key: "cname", label: "Record", get: (r) => (r.cname ? "CNAME" : "A/AAAA") }, { key: "takeover", label: "Takeover risk", get: (r) => (r._to ? r._to.fingerprint : "none") },
          { key: "source", label: "Source", get: (r) => r.source }, { key: "new", label: "New in 7 days", get: (r) => yn(r._new) }, { key: "first", label: "First seen", get: (r) => firstBand(r.firstSeen), labelOf: FIRST_LABEL, order: FIRST },
          { key: "attribution", label: "Attribution", get: (r) => r.attribution, labelOf: ATTR_LABEL }, { key: "testing", label: "Testing status", get: (r) => r._testing, labelOf: (v) => TESTING_LABEL[v as TestingStatus] ?? v }],
        columns: [
          { key: "h", header: "Sub-domain", render: (r) => <span className="row" style={{ gap: 6 }}><Cell sub={r.cname ? `CNAME ${r.cname}` : r.ips.join(", ") || "no address"}>{r.host}</Cell>{r._new && <span className="ea-pill info">New</span>}</span>, sort: (r) => r.host },
          { key: "live", header: "Live", render: (r) => (r.live ? <span className="ea-pill live">Answers</span> : <span className="ea-pill">Silent</span>), sort: (r) => (r.live ? 1 : 0), width: 90 },
          { key: "to", header: "Takeover", render: (r) => (r._to ? <span className={`ea-pill ${r._to.fingerprint === "confirmed" ? "bad" : "demo"}`}>{cap(r._to.fingerprint)} · {r._to.service}</span> : null), sort: (r) => (r._to ? 1 : 0) },
          { key: "src", header: "Sources", render: (r) => <span className="small muted">{r.source.join(", ")}</span> },
          { key: "testing", header: "Testing", render: (r) => <TestingPill s={r._testing} />, sort: (r) => r._testing },
          { key: "first", header: "First seen", render: (r) => <Ago at={r.firstSeen} />, sort: (r) => r.firstSeen },
          { key: "seen", header: "Last seen", render: (r) => <Ago at={r.lastSeen} />, sort: (r) => r.lastSeen },
        ],
        csv: (r) => ({ host: r.host, ips: r.ips.join(" "), cname: r.cname ?? "", live: r.live, sources: r.source.join(" "), takeover: r._to?.fingerprint ?? "", first_seen: r.firstSeen, last_seen: r.lastSeen }), testingId: (r) => r.id,
        hostIds: (r) => r.ips.map((ip: string) => idx.hostByIp.get(ip)?.id).filter(Boolean) };
    }
    case "netblock": {
      const local = new Map(ea.netblocks.map((n) => [n.cidr, n]));
      const byNet = groupBy([...idx.hostByIp.values()], (h) => net24(h.ip));
      const rows: Row[] = x.srvNets?.length
        ? x.srvNets.map((n) => { const l = local.get(n.netblock); const hosts = l?.hosts ?? (byNet.get(n.netblock) ?? []).map((h) => h.id);
          return { id: n.netblock, cidr: n.netblock, asn: n.asn, holder: n.asn_holder, netname: n.org, country: n.country, hosts, _n: n.hosts, ports: n.ports, risk: n.top_risk ?? 0, registry: l?.registry ?? "—", seed: l?.seed, _local: !!l }; })
        : ea.netblocks.map((n) => ({ ...n, _n: n.hosts.length, _local: true }));
      return { rows, key: (r) => r.id, text: (r) => `${r.cidr} ${r.asn} ${r.holder} ${r.netname}`, fields: (r) => ({ asn: r.asn, risk: r.risk, country: r.country }),
        facets: [{ key: "asn", label: "ASN", get: (r) => r.asn || undefined }, { key: "country", label: "Country", get: (r) => r.country || undefined }, { key: "risk", label: "Highest risk", get: (r) => riskBand(r.risk), order: RISK_BANDS }, { key: "registry", label: "Registry", get: (r) => (r.registry !== "—" ? r.registry : undefined) }],
        columns: [
          { key: "c", header: "Netblock", render: (r) => <Cell mono sub={r.netname}>{r.cidr}</Cell>, sort: (r) => ipSortKey(String(r.cidr).split("/")[0]) },
          { key: "asn", header: "ASN", render: (r) => <Cell sub={r.holder}>{r.asn || "—"}</Cell>, sort: (r) => r.asn },
          { key: "h", header: "Live hosts", render: (r) => <span className="mono small">{fmtN(r._n)}</span>, sort: (r) => r._n },
          { key: "p", header: "Open services", render: (r) => <span className="mono small">{fmtN(r.ports)}</span>, sort: (r) => r.ports },
          { key: "risk", header: "Highest risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk },
          { key: "reg", header: "Registry / country", render: (r) => <span className="small">{[r.registry !== "—" ? r.registry : "", r.country].filter(Boolean).join(" · ") || "—"}</span> },
          { key: "seed", header: "Seed", render: (r) => <Cell>{r.seed ?? "—"}</Cell> },
        ],
        open: (r) => (r._local ? openEntity("netblock", r.id) : x.goIpQuery(`net:${r.cidr}`)),
        csv: (r) => ({ cidr: r.cidr, asn: r.asn, holder: r.holder, netname: r.netname, country: r.country, hosts: r._n, services: r.ports, risk: r.risk }), hostIds: (r) => r.hosts };
    }
    case "asn":
      return { rows: ea.asns, key: (r) => r.id, text: (r) => `${r.asn} ${r.holder}`, fields: (r) => ({ risk: r.risk, country: r.country }),
        facets: [{ key: "seeded", label: "Seeded", get: (r) => yn(r.seeded) }, { key: "country", label: "Country", get: (r) => r.country }],
        columns: [
          { key: "a", header: "ASN", render: (r) => <Cell sub={r.holder}>{r.asn}</Cell>, sort: (r) => r.asn },
          { key: "p", header: "Prefixes with hosts", render: (r) => <span className="mono small ellipsis" title={r.prefixes.join(", ")}>{r.prefixes.slice(0, 4).join(", ") || "—"}{r.prefixes.length > 4 ? ` +${r.prefixes.length - 4}` : ""}</span> },
          { key: "h", header: "Hosts", render: (r) => <span className="mono small">{fmtN(r.hosts.length)}</span>, sort: (r) => r.hosts.length },
          { key: "risk", header: "Highest risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk },
          { key: "s", header: "Seeded", render: (r) => (r.seeded ? <span className="ea-pill live">Expanded</span> : <span className="ea-pill">Not a seed</span>) },
        ],
        csv: (r) => ({ asn: r.asn, holder: r.holder, country: r.country, prefixes: r.prefixes.join(" "), hosts: r.hosts.length }), hostIds: (r) => r.hosts };
    case "technology": {
      const local = new Map(ea.techs.map((t) => [t.name.toLowerCase(), t]));
      const rows: Row[] = [];
      const seen = new Set<string>();
      for (const s of x.srvTech ?? []) {
        const k = s.name.toLowerCase(); const l = local.get(k); seen.add(k);
        const hosts = [...new Set(s.assets.map((a) => idx.hostByIp.get(a.ip)?.id ?? hostIdFor(a.ip)))];
        rows.push({ id: l?.id ?? `srv-${k}`, name: s.name, category: l?.category && l.category !== "Other" ? l.category : techCat(s.name), versions: l?.versions ?? [], hosts, services: s.count, findings: l?.findings ?? 0, kev: l?.kev ?? 0, outdated: !!l?.outdated, _assets: s.assets, _local: !!l });
      }
      for (const t of ea.techs) if (!seen.has(t.name.toLowerCase())) rows.push({ ...t, services: t.services + t.webapps, category: t.category !== "Other" ? t.category : techCat(t.name), _local: true });
      return { rows, key: (r) => r.id, text: (r) => `${r.name} ${r.category} ${r.versions.join(" ")}`, fields: (r) => ({ tech: r.name, hosts: r.hosts.length }),
        facets: [{ key: "category", label: "Category", get: (r) => r.category }, { key: "outdated", label: "Vulnerable version", get: (r) => yn(r.outdated) }, { key: "kev", label: "KEV", get: (r) => yn(r.kev > 0) }],
        columns: [
          { key: "n", header: "Technology", render: (r) => <Brand name={vendorOf(r.name) ?? r.name}>{r.name}</Brand>, sort: (r) => r.name },
          { key: "c", header: "Category", render: (r) => <span className="small">{r.category}</span>, sort: (r) => r.category },
          { key: "v", header: "Versions", render: (r) => <span className="mono small ellipsis" title={r.versions.join(", ")}>{r.versions.slice(0, 3).join(", ") || "—"}{r.versions.length > 3 ? ` +${r.versions.length - 3}` : ""}</span> },
          { key: "h", header: "Hosts", render: (r) => <span className="mono small">{fmtN(r.hosts.length)}</span>, sort: (r) => r.hosts.length },
          { key: "s", header: "Services", render: (r) => <span className="mono small">{fmtN(r.services)}</span>, sort: (r) => r.services },
          { key: "f", header: "Vulnerable", render: (r) => (r.kev ? <span className="ea-pill bad">{r.kev} KEV</span> : r.findings ? <span className="ea-pill demo">{r.findings} finding(s)</span> : <span className="muted small">—</span>), sort: (r) => r.kev * 100 + r.findings },
        ],
        open: (r) => { if (r._local) openEntity("technology", r.id); },
        csv: (r) => ({ technology: r.name, category: r.category, versions: r.versions.join(" "), hosts: r.hosts.length, services: r.services, findings: r.findings, kev: r.kev }), hostIds: (r) => r.hosts };
    }
    case "cloud":
      return { rows: ea.cloud, key: (r) => r.id, text: (r) => `${r.name} ${r.provider} ${r.kind} ${r.account} ${r.region} ${r.url ?? ""}`, fields: (r) => ({ risk: r.risk, provider: r.provider, lob: r.lob }),
        facets: [{ key: "provider", label: "Provider", get: (r) => r.provider }, { key: "kind", label: "Kind", get: (r) => r.kind }, { key: "public", label: "Public", get: (r) => yn(r.public) }, { key: "sanctioned", label: "Sanctioned", get: (r) => yn(r.sanctioned) }, { key: "lob", label: "LOB", get: (r) => r.lob, labelOf: LOB_LABEL }],
        columns: [
          { key: "n", header: "Resource", render: (r) => <Cell sub={`${r.kind} · ${r.account}`}>{r.name}</Cell>, sort: (r) => r.name },
          { key: "p", header: "Provider", render: (r) => <Brand name={r.provider === "Google Cloud" ? "gcp" : r.provider === "AWS" ? "aws" : r.provider === "Azure" ? "azure" : "Cloudflare"}>{r.provider}</Brand>, sort: (r) => r.provider },
          { key: "reg", header: "Region", render: (r) => <span className="small">{r.region}</span> },
          { key: "pub", header: "Exposure", render: (r) => (r.public ? <span className="ea-pill demo">Public</span> : <span className="ea-pill">Private</span>) },
          { key: "s", header: "Sanctioned", render: (r) => (r.sanctioned ? <span className="ea-pill live">Managed</span> : <span className="ea-pill bad">Shadow IT</span>), sort: (r) => (r.sanctioned ? 1 : 0) },
          { key: "risk", header: "Risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk },
          { key: "i", header: "Issue", render: (r) => <Cell>{r.issue ?? "—"}</Cell> },
        ],
        csv: (r) => ({ name: r.name, provider: r.provider, kind: r.kind, account: r.account, region: r.region, public: r.public, sanctioned: r.sanctioned, risk: r.risk, issue: r.issue ?? "" }) };
  }
}

/* ---------------------------------------------------------------- search language */
const OPS = /^([a-z_]+)(:|>=|<=|>|<|=)(.+)$/i;
export function matchQuery(q: string, text: string, fields: Record<string, string | number | undefined>): boolean {
  const toks = q.match(/(?:[^\s"]+|"[^"]*")+/g) ?? [];
  return toks.every((raw) => {
    const neg = raw.startsWith("-") && raw.length > 1;
    const tok = (neg ? raw.slice(1) : raw).replace(/"/g, "");
    const m = tok.match(OPS);
    let ok: boolean;
    if (m && m[1].toLowerCase() in fields) {
      const v = fields[m[1].toLowerCase()];
      const want = m[3].toLowerCase();
      if (m[2] === ":" || m[2] === "=") ok = want.split(",").some((w) => String(v ?? "").toLowerCase().split(",").some((y) => y === w || (m[2] === ":" && y.includes(w))));
      else { const n = Number(v), w = Number(want); ok = !Number.isNaN(n) && (m[2] === ">=" ? n >= w : m[2] === "<=" ? n <= w : m[2] === ">" ? n > w : n < w); }
    } else ok = text.toLowerCase().includes(tok.toLowerCase());
    return neg ? !ok : ok;
  });
}

/* ---------------------------------------------------------------- page */
const lowerLabel = (t: AssetType) => ASSET_LABEL[t].replace(/^([A-Z])([a-z])/, (_, a: string, b: string) => a.toLowerCase() + b);
const COLL_OF: Record<AssetType, keyof Ea["colls"] | null> = { domain: "domains", subdomain: "subdomains", ip: "hosts", netblock: "hosts", asn: "hosts", cloud: null, webapp: "web", service: "ports", technology: "web", certificate: "certs" };
const PLACEHOLDER: Partial<Record<AssetType, string>> = { ip: "Search, or port:443 risk>=70 edr:missing -tag:cloud", service: "Search, or port:3868,2905 proto:sctp risk>=70", webapp: "Search, or status:200 tech:nginx", subdomain: "Search, or cname:cloudfront" };

export function AssetsPage() {
  const ea = useEa();
  const nav = useNavigate();
  const toast = useToast();
  const ov = overlaySlice.use();
  const assets = assetsSlice.use();
  const views = viewsSlice.use();
  const idx = useIdx(ea);
  const [sp, setSp] = useSearchParams();
  const raw = sp.get("type");
  const ptype: PageType = (TYPES as string[]).includes(raw ?? "") || EXTRA.some((e) => e.t === raw) ? (raw as PageType) : "ip";
  const extra = EXTRA.some((e) => e.t === ptype) ? (ptype as Extra) : null;
  const type: AssetType = extra ? "ip" : (ptype as AssetType);
  const q = sp.get("q") ?? "";
  const layout = sp.get("layout") === "gallery" && type === "webapp" ? "gallery" : "table";
  const [sel, setSel] = useState<string[]>([]);
  const [saveOpen, setSaveOpen] = useState(false);
  const [modal, setModal] = useState<"tags" | "owner" | null>(null);
  const [busy, setBusy] = useState(false);
  const [hidden, setHidden] = useState<Record<string, string[]>>({});
  const remote = ea.mode === "remote";
  const extIps = useMemo(() => ea.hosts.filter((h) => h.surface === "external").map((h) => h.ip), [ea.hosts]);
  const ctx = useHostCtx(remote ? extIps : null);
  const srvTech = useEaGet<{ rows: SrvTech[]; total: number; hosts: number }>(remote && type === "technology" && !extra ? "/technologies" : null);
  const srvNets = useEaGet<{ rows: SrvNetblock[] }>(remote && type === "netblock" && !extra ? "/netblocks" : null);
  const srvDomains = useEaGet<{ rows: SrvDomainRow[] }>(remote && type === "domain" && !extra ? "/domains" : null, 300_000);
  const goIpQuery = (qq: string) => { setSp(new URLSearchParams({ type: "ip", q: qq })); setSel([]); };
  const cfg = useMemo(() => cfgFor(type, ea, ov, idx, { ctx: ctx.get, demo: !remote, assets, srvTech: srvTech.data?.rows, srvNets: srvNets.data?.rows, srvDomains: srvDomains.data?.rows, goIpQuery }),
    // useEa() builds a new object every render; depend on the arrays it holds instead
    [type, ea.hosts, ea.ports, ea.web, ea.certs, ea.findings, ea.domains, ea.subdomains, ea.cloud, ea.techs, ea.netblocks, ea.asns, ea.targets, ov, idx, ctx.ver, remote, assets, srvTech.data, srvNets.data, srvDomains.data]); // eslint-disable-line react-hooks/exhaustive-deps
  const filters: Record<string, string[]> = {};
  for (const f of cfg.facets) { const v = sp.get(f.key); if (v) filters[f.key] = v.split(","); }
  const fkey = JSON.stringify(filters);
  const legacyRisky = sp.get("risky");
  const rows = useMemo(() => cfg.rows.filter((r) => {
    if (q && !matchQuery(q, cfg.text(r), cfg.fields(r))) return false;
    for (const f of cfg.facets) { const want = filters[f.key]; if (!want?.length) continue; const v = f.get(r); const vs = Array.isArray(v) ? v : [v ?? ""]; if (!vs.some((y) => want.includes(String(y)))) return false; }
    if (legacyRisky && type === "service" && r.risk < 70) return false;
    return true;
  }), [cfg, q, fkey, legacyRisky, type]); // eslint-disable-line react-hooks/exhaustive-deps
  const facetOpts = useMemo(() => cfg.facets.map((f) => {
    const vals = new Map<string, number>();
    for (const r of cfg.rows) { const v = f.get(r); for (const y of Array.isArray(v) ? v : [v]) if (y !== undefined && y !== "") vals.set(String(y), (vals.get(String(y)) ?? 0) + 1); }
    const list = [...vals.entries()];
    if (f.order) list.sort((a, b) => f.order!.indexOf(a[0]) - f.order!.indexOf(b[0])); else list.sort((a, b) => b[1] - a[1]);
    return { f, options: list.slice(0, 300).map(([v, n]) => ({ value: v, label: f.labelOf ? f.labelOf(v) : v === "yes" ? "Yes" : v === "no" ? "No" : v, count: n })), many: vals.size > 8 };
  }), [cfg]);
  const setParam = (k: string, v: string | null) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); if (k !== "view") n.delete("view"); setSp(n, { replace: true }); setSel([]); };
  const setType = (t: PageType) => { setSp(new URLSearchParams({ type: t }), { replace: false }); setSel([]); };
  const go = (t: AssetType, f: Record<string, string>) => { setSp(new URLSearchParams({ type: t, ...f })); setSel([]); };
  const applyView = (v: SavedView) => { const n = new URLSearchParams({ type: v.type, view: v.id }); if (v.q) n.set("q", v.q); for (const [k, vals] of Object.entries(v.filters)) n.set(k, vals.join(",")); setSp(n); setSel([]); };
  const activeView = views.find((v) => v.id === sp.get("view"));
  const typeViews = views.filter((v) => v.type === type);
  const counts: Record<AssetType, number> = { domain: ea.domains.length, subdomain: ea.subdomains.length, ip: ea.hosts.length, netblock: srvNets.data?.rows.length ?? ea.netblocks.length, asn: ea.asns.length, cloud: ea.cloud.length, webapp: ea.web.length, service: idx.openPorts, technology: Math.max(srvTech.data?.rows.length ?? 0, ea.techs.length), certificate: ea.certs.length };
  const hiddenCols = hidden[type] ?? cfg.hideCols ?? [];
  const columns = cfg.columns.map((c) => ({ ...c, hidden: hiddenCols.includes(c.key) }));
  const selSet = new Set(sel);
  const selRows = rows.filter((r) => selSet.has(cfg.key(r)));
  const run = async (p: Promise<{ ok: boolean; message: string }> | { ok: boolean; message: string }) => { setBusy(true); try { const r = await p; toast(r.message, r.ok ? "check" : "alert"); if (r.ok) setSel([]); } finally { setBusy(false); } };
  const selHostIds = [...new Set(selRows.flatMap((r) => cfg.hostIds?.(r) ?? []))];
  const selHosts = selHostIds.map((id) => ea.hostById.get(id)).filter((h): h is EaHost => !!h);
  const bulk = async (what: string, w: Parameters<typeof bulkHostWrite>[1]) => { setBusy(true); try { const r = await bulkHostWrite(selHosts, w); toast(bulkMessage(what, r), r.failed.length ? "alert" : "check"); if (!r.failed.length) setSel([]); } finally { setBusy(false); } };
  const active = Object.entries(filters).filter(([, v]) => v.length);
  const collKey = COLL_OF[type];
  const coll = collKey ? ea.colls[collKey] : undefined;
  const srvState = type === "technology" ? srvTech : type === "netblock" ? srvNets : undefined;
  const loading = (!!coll?.loading || !!srvState?.loading) && !cfg.rows.length;
  const errText = coll?.error ?? srvState?.error;
  const empty = type === "cloud" && remote ? "The EASM server has no cloud inventory route. Cloud resources show here when a cloud connector feeds them."
    : cfg.rows.length ? "Nothing matches these filters."
    : errText ? collNote({ error: errText }, "")
    : remote ? "The server returned no records of this type yet. Run a scan on a seed." : "No records of this type.";

  /* KPI tiles (whole inventory, not the filtered rows) */
  const kpi = useMemo(() => {
    const ext = ea.hosts.filter((h) => h.surface === "external");
    const ccs = ext.map((h) => consoleCtx(h, ctx.get(h.ip), remote ? undefined : { lob: ea.lobOf(h), assets }));
    const new7 = ext.filter((h) => within(h.firstSeen, 7)).length;
    const newSvc = ea.ports.filter((p) => p.state === "open" && within(p.firstSeen, 7)).length;
    return {
      ips: ext.length, new7, newSvc,
      newAll: new7 + ea.subdomains.filter((s) => within(s.firstSeen, 7)).length + newSvc,
      risky: ext.filter((h) => h.risk >= 60).length, crit: ext.filter((h) => h.risk >= 80).length,
      notInv: ccs.filter((c) => c.inv === "no").length, checked: ccs.filter((c) => c.inv !== "unknown").length,
      noEdr: ccs.filter((c) => c.inv === "yes" && c.edr === "missing").length, inInv: ccs.filter((c) => c.inv === "yes").length,
      certSoon: ea.certs.filter((c) => daysLeft(c.notAfter) <= 30).length, certExpired: ea.certs.filter((c) => daysLeft(c.notAfter) < 0).length,
    };
  }, [ea.hosts, ea.certs, ea.subdomains, ea.ports, ctx.ver, remote, assets]); // eslint-disable-line react-hooks/exhaustive-deps
  const isOn = (t: AssetType, k: string, v: string) => !extra && type === t && sp.get(k) === v;
  const telcoCount = useMemo(() => ea.findings.filter((f) => f.telco && isOpen(f)).length, [ea.findings]);

  const toolbar = (
    <div className="ea-toolbar">
      <SearchInput value={q} onChange={(v) => setParam("q", v || null)} placeholder={PLACEHOLDER[type] ?? "Search, or field:value"} style={{ width: 340 }} />
      {facetOpts.map(({ f, options, many }) => options.length > 0 && (
        <FilterChip key={f.key} label={f.label} searchable={many} options={options} selected={filters[f.key] ?? []} onChange={(v) => setParam(f.key, v.length ? v.join(",") : null)} />
      ))}
      <span className="spacer" />
      <Popover align="right" width={240} trigger={({ toggle }) => <button className="btn sm" onClick={toggle}><Icon name="columns" size={14} />Columns</button>}>
        <div className="menu-list">{cfg.columns.map((c) => <label key={c.key} className="menu-item" style={{ gap: 8 }}><input type="checkbox" checked={!hiddenCols.includes(c.key)} onChange={(e) => setHidden((h) => ({ ...h, [type]: e.target.checked ? hiddenCols.filter((y) => y !== c.key) : [...hiddenCols, c.key] }))} />{c.header}</label>)}</div>
      </Popover>
      {type === "webapp" && <div className="seg sm"><button className={layout === "table" ? "on" : ""} onClick={() => setParam("layout", null)} aria-label="Table"><Icon name="table" size={14} /></button><button className={layout === "gallery" ? "on" : ""} onClick={() => setParam("layout", "gallery")} aria-label="Screenshots"><Icon name="grid" size={14} /></button></div>}
    </div>
  );

  return (
    <EaFrame wide>
      <PageHeader title="Asset inventory" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Inventory" }]} actions={<>
        {remote && ctx.loading && <span className="small muted row" style={{ gap: 6 }}><span className="ea-pulse" />Console context {fmtN(ctx.done)} of {fmtN(ctx.total)}</span>}
        {!extra && <CopyMenu what={lowerLabel(type)} rows={() => rows.map(cfg.csv)} />}
        {!extra && <button className="btn" onClick={() => setSaveOpen(true)}><Icon name="bookmark" size={14} />Save view</button>}
        <button className="btn" onClick={() => nav("/easm/screenshots")}><Icon name="eye" size={14} />Screenshots</button>
      </>} />
      <StatStrip>
        <Stat label="External IPs" icon="cpu" value={fmtN(kpi.ips)} sub={<Delta n={kpi.new7} />} onClick={() => go("ip", {})} active={!extra && type === "ip" && !active.length && !q} />
        <Stat label="High risk (60+)" icon="alert" value={fmtN(kpi.risky)} tone={kpi.crit ? "crit" : kpi.risky ? "high" : undefined} sub={`${fmtN(kpi.crit)} at 80 or more`} onClick={() => go("ip", { risk: `${RISK_BANDS[0]},${RISK_BANDS[1]}` })} active={isOn("ip", "risk", `${RISK_BANDS[0]},${RISK_BANDS[1]}`)} />
        <Stat label="New in 7 days" icon="sparkle" value={fmtN(kpi.newAll)} tone={kpi.newAll ? "accent" : undefined} sub={`${fmtN(kpi.new7)} IPs · ${fmtN(kpi.newSvc)} services`} onClick={() => go("ip", { new: "yes" })} active={isOn("ip", "new", "yes")} />
        <Stat label="Not in console inventory" icon="search" value={fmtN(kpi.notInv)} tone={kpi.notInv ? "high" : undefined} sub={remote && kpi.checked < kpi.ips ? `${fmtN(kpi.checked)} of ${fmtN(kpi.ips)} checked` : "unknown to the CMDB"} onClick={() => go("ip", { inv: "no" })} active={isOn("ip", "inv", "no")} />
        <Stat label="No EDR" icon="shield" value={fmtN(kpi.noEdr)} tone={kpi.noEdr ? "crit" : undefined} sub={`of ${fmtN(kpi.inInv)} in inventory`} onClick={() => go("ip", { edr: "missing" })} active={isOn("ip", "edr", "missing")} />
        <Stat label="Certificates ≤ 30 days" icon="lock" value={fmtN(kpi.certSoon)} tone={kpi.certExpired ? "crit" : kpi.certSoon ? "high" : undefined} sub={`${fmtN(kpi.certExpired)} expired`} onClick={() => go("certificate", { expiry: "expired,30" })} active={isOn("certificate", "expiry", "expired,30")} />
      </StatStrip>
      <div className="ea-typestrip" role="tablist" aria-label="Asset type">
        {TYPES.map((t) => (
          <button key={t} role="tab" aria-selected={!extra && t === type} className={!extra && t === type ? "on" : ""} onClick={() => setType(t)}>
            <Icon name={ASSET_ICON[t]} size={16} /><span className="n">{fmtN(counts[t])}</span><span className="l">{ASSET_LABEL[t]}</span>
          </button>
        ))}
        {EXTRA.map((e) => (
          <button key={e.t} role="tab" aria-selected={extra === e.t} className={extra === e.t ? "on" : ""} onClick={() => setType(e.t)}>
            <Icon name={e.icon} size={16} /><span className="n">{e.t === "telecom" ? fmtN(telcoCount) : "·"}</span><span className="l">{e.label}</span>
          </button>
        ))}
      </div>
      {extra === "dns" && <DnsTab />}
      {extra === "telecom" && <TelecomTab />}
      {!extra && <>
        <div className="ea-views">
          <span className="xs muted">Views</span>
          <button className={`ea-view ${!activeView && !active.length && !q ? "on" : ""}`} onClick={() => setType(type)}>All {lowerLabel(type)}</button>
          {typeViews.map((v) => (
            <span key={v.id} className={`ea-view ${activeView?.id === v.id ? "on" : ""}`}>
              <button onClick={() => applyView(v)} title={v.locked ? "Pre-made view (locked)" : `Saved by ${personName(v.by)}`}>{v.locked && <Icon name="lock" size={11} />}{v.name}</button>
              {!v.locked && <button className="x" aria-label={`Delete view ${v.name}`} onClick={() => { viewsSlice.set((l) => l.filter((y) => y.id !== v.id)); toast("View deleted"); }}><Icon name="x" size={11} /></button>}
            </span>
          ))}
        </div>
        {(active.length > 0 || q) && (
          <div className="ea-chips">
            {q && <ChipX label={<>Search: <b>{q}</b></>} onClear={() => setParam("q", null)} />}
            {active.map(([k, v]) => { const f = cfg.facets.find((y) => y.key === k); return <ChipX key={k} label={<>{f?.label ?? k}: <b>{v.map((y) => (f?.labelOf ? f.labelOf(y) : y)).join(", ")}</b></>} onClear={() => setParam(k, null)} />; })}
            <button className="btn sm ghost" onClick={() => setType(type)}>Clear all</button>
          </div>
        )}
        {sel.length > 0 && (
          <div className="ea-bulk">
            <span className="strong">{fmtN(sel.length)} selected</span>
            {selHosts.length > 0 && <button className="btn sm" disabled={busy} onClick={() => setModal("tags")}><Icon name="hash" size={13} />Tags…</button>}
            {selHosts.length > 0 && <button className="btn sm" disabled={busy} onClick={() => setModal("owner")}><Icon name="user" size={13} />Owner and LOB…</button>}
            {type === "ip" && <EaMenu button="btn" label="Watchlist" icon="star" items={[{ label: "Add to watchlist", icon: "star", onClick: () => void bulk("Watchlist", writeWatch(true)) }, { label: "Remove from watchlist", icon: "x", onClick: () => void bulk("Watchlist", writeWatch(false)) }]} />}
            {type === "ip" && <EaMenu button="btn" label="Attribution" icon="building" items={(["owned", "third-party", "out-of-scope", "unverified"] as Attribution[]).map((a) => ({ label: `Mark ${ATTR_LABEL(a).toLowerCase()}`, onClick: () => void bulk("Attribution", writeAttribution(a)) }))} />}
            {cfg.testingId && <EaMenu button="btn" label="Testing status" icon="checkSquare" items={(["approved", "not-reviewed", "not-approved", "saas", "rejected"] as TestingStatus[]).map((s) => ({ label: TESTING_LABEL[s], onClick: () => void run(setTesting(selRows.map((r) => cfg.testingId!(r)!).filter(Boolean), s)) }))} />}
            {selHosts.length > 0 && <button className="btn sm" disabled={busy} onClick={() => void run(startScan({ targetId: selHosts[0].targetId, mode: "full", deep: false, ips: selHosts.map((h) => h.ip) }))}><Icon name="refresh" size={13} />Re-scan {fmtN(selHosts.length)} host(s)</button>}
            {selHosts.length > 0 && <button className="btn sm" disabled={busy} onClick={() => { const hs = new Set(selHostIds); const fs = ea.findings.filter((f) => hs.has(f.hostId) && isOpen(f)); void run(createTickets(fs.map((f) => ({ refKind: "finding", refId: f.id, title: f.name, severity: f.severity, owner: f.owner })), "jira")); }}><Icon name="ticket" size={13} />Ticket open exposures</button>}
            <span className="spacer" />
            {busy && <span className="ea-pulse" aria-label="Working" />}
            <button className="btn sm ghost" onClick={() => setSel([])}>Clear</button>
          </div>
        )}
        {loading ? <div className="card ea-loading"><span className="ea-pulse" /> Loading {lowerLabel(type)} from the EASM server…</div> : layout === "gallery" ? (
          <div className="card" style={{ padding: 12 }}>
            {toolbar}
            <div className="ea-gallery">
              {(rows as (EaWeb & { id: string })[]).slice(0, 120).map((w) => (
                <button key={w.id} className="ea-shotcard" onClick={() => openEntity("webapp", w.id)}>
                  <Shot url={w.url} title={w.title} seed={w.shot} status={w.status} file={w.shotFile} />
                  <div className="row small" style={{ gap: 6, marginTop: 6 }}><span className="mono ellipsis grow">{w.url.replace(/^https?:\/\//, "")}</span><GradeBadge g={w.tlsGrade} /></div>
                </button>
              ))}
              {!rows.length && <div className="ea-empty-sm">No web apps match these filters.</div>}
            </div>
            {rows.length > 120 && <div className="ea-inv-note">Showing 120 of {fmtN(rows.length)}. Narrow the filters, or open <button className="ea-link" onClick={() => nav("/easm/screenshots")}>Screenshots</button> for every crawled page.</div>}
          </div>
        ) : (
          <DataTable rows={rows} columns={columns} rowKey={cfg.key} onRowClick={(r) => (cfg.open ? cfg.open(r) : openEntity(type, cfg.key(r)))} selectable={!!(cfg.testingId || cfg.hostIds)} selected={sel} onSelectedChange={setSel} pageSize={50} toolbar={toolbar} maxHeight="calc(100vh - 420px)" dense
            initialSort={type === "ip" || type === "service" || type === "cloud" || type === "netblock" ? { key: "risk", dir: "desc" } : type === "certificate" ? { key: "exp", dir: "asc" } : type === "technology" ? { key: "h", dir: "desc" } : undefined}
            empty={<div className="ea-empty-sm">{empty}</div>}
            footerExtra={rows.length !== cfg.rows.length ? <span className="xs muted">{fmtN(cfg.rows.length - rows.length)} hidden by filters</span> : undefined} />
        )}
        {type === "technology" && selRows.length > 0 && <TechAssets picked={selRows} />}
      </>}
      {saveOpen && !extra && <SaveViewModal type={type} q={q} filters={filters} onClose={() => setSaveOpen(false)} onSaved={applyView} />}
      {modal === "tags" && <BulkTagsModal hosts={selHosts} onClose={() => setModal(null)} />}
      {modal === "owner" && <BulkOwnerModal hosts={selHosts} onClose={() => setModal(null)} />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- technologies → the services that run them */
interface TechHit { ip: string; port: number; scheme: string; title: string; server: string; techs: string[] }
function TechAssets({ picked }: { picked: Row[] }) {
  const ea = useEa();
  const [match, setMatch] = useState<"any" | "all">("any");
  const hostByIp = useMemo(() => new Map(ea.hosts.map((h) => [h.ip, h])), [ea.hosts]);
  const list = useMemo(() => {
    const by = new Map<string, TechHit>();
    for (const t of picked) {
      const stem = String(t.name).toLowerCase().split(" ")[0];
      const hs = new Set<string>(t.hosts);
      const assets: { ip: string; port: number; scheme: string; title: string; server: string }[] = t._assets ?? [
        ...ea.web.filter((w) => hs.has(w.hostId) && w.tech.some((y) => y.toLowerCase().startsWith(stem))).map((w) => ({ ip: w.ip, port: w.port, scheme: w.scheme, title: w.title, server: w.server })),
        ...ea.ports.filter((p) => p.state === "open" && hs.has(p.hostId) && p.product && p.product.toLowerCase().startsWith(stem)).map((p) => ({ ip: p.ip, port: p.port, scheme: p.proto, title: p.title ?? "", server: `${p.product} ${p.version}`.trim() })),
      ];
      for (const a of assets) { const k = `${a.ip}:${a.port}`; const e = by.get(k) ?? { ...a, techs: [] }; if (!e.techs.includes(t.name)) e.techs.push(t.name); by.set(k, e); }
    }
    return [...by.values()].filter((e) => match === "any" || e.techs.length === picked.length).sort((a, b) => ipSortKey(a.ip).localeCompare(ipSortKey(b.ip)) || a.port - b.port);
  }, [picked, match, ea.web, ea.ports]);
  const cols: Column<TechHit>[] = [
    { key: "a", header: "Asset", render: (r) => <Cell mono sub={hostByIp.get(r.ip)?.hostname}>{r.ip}:{r.port}</Cell>, sort: (r) => `${ipSortKey(r.ip)}:${String(r.port).padStart(5, "0")}` },
    { key: "t", header: "Technologies", render: (r) => <span className="ea-techs">{r.techs.map((t) => <Brand key={t} name={vendorOf(t)} size={13}>{t}</Brand>)}</span>, sort: (r) => r.techs.length },
    { key: "p", header: "Page title", render: (r) => <Cell>{r.title || "—"}</Cell>, sort: (r) => r.title },
    { key: "s", header: "Server", render: (r) => <Cell>{r.server || "—"}</Cell>, sort: (r) => r.server },
  ];
  return (
    <Card title={`Services running ${picked.length === 1 ? picked[0].name : `${picked.length} selected technologies`}`}
      actions={<>{picked.length > 1 && <Seg size="sm" value={match} onChange={setMatch} options={[{ value: "any", label: "Any of them" }, { value: "all", label: "All of them" }]} />}
        <CopyMenu what="services" rows={() => list.map((r) => ({ ip: r.ip, port: r.port, technologies: r.techs.join(" "), title: r.title, server: r.server }))} /></>}>
      <DataTable rows={list} columns={cols} rowKey={(r) => `${r.ip}:${r.port}`} onRowClick={(r) => { const h = hostByIp.get(r.ip); if (h) openEntity("ip", h.id); }} pageSize={25} dense
        empty={<div className="ea-empty-sm">{match === "all" ? "No service runs all of the selected technologies." : "No services recorded for these technologies."}</div>} />
    </Card>
  );
}

/* ---------------------------------------------------------------- telecom exposure */
interface SrvTelecom { rows: { ip: string; port: number | null; name: string; severity: string; plane: string; element: string; note: string; status: string; hostname?: string; first_seen?: string; last_seen?: string; asset?: SrvConsoleAsset | null }[]; by_plane: { plane: string; n: number; critical: number; hosts: number }[]; totals: { exposures: number; hosts: number; critical: number } }
interface TelRow { id: string; ip: string; port?: number; name: string; severity: EaSev; plane: string; element: string; note: string; hostname: string; firstSeen?: string; inv: "yes" | "no" | "unknown"; edr: string; fid?: string }
const SEVS: EaSev[] = ["critical", "high", "medium", "low", "info"];
function TelecomTab() {
  const ea = useEa();
  const remote = ea.mode === "remote";
  const g = useEaGet<SrvTelecom>(remote ? "/telecom" : null);
  const [q, setQ] = useState("");
  const [planes, setPlanes] = useState<string[]>([]);
  const rows: TelRow[] = useMemo(() => {
    if (remote) return (g.data?.rows ?? []).map((r, i) => ({ id: `${r.ip}-${r.port}-${i}`, ip: r.ip, port: r.port ?? undefined, name: r.name, severity: SEVS.includes(r.severity as EaSev) ? (r.severity as EaSev) : "info", plane: r.plane || "Other", element: r.element, note: r.note, hostname: r.hostname ?? "", firstSeen: r.first_seen, inv: r.asset ? "yes" : "no", edr: (r.asset?.edr_status || "unknown").toLowerCase() }));
    return ea.findings.filter((f) => f.telco && isOpen(f)).map((f) => { const t = TELCO.find((y) => y.key === f.telco); const h = ea.hostById.get(f.hostId); return { id: f.id, ip: f.ip, port: f.port, name: f.name, severity: f.severity, plane: t?.plane ?? "Other", element: t?.element ?? "", note: t?.risk ?? "", hostname: h?.hostname ?? "", firstSeen: f.firstSeen, inv: "unknown", edr: "unknown", fid: f.id }; });
  }, [remote, g.data, ea.findings, ea.hostById]);
  const ql = q.toLowerCase();
  const shown = rows.filter((r) => (!planes.length || planes.includes(r.plane)) && (!q || `${r.ip} ${r.name} ${r.hostname} ${r.element}`.toLowerCase().includes(ql)));
  const byPlane = [...groupBy(rows, (r) => r.plane)].map(([plane, l]) => ({ plane, n: l.length, crit: l.filter((y) => y.severity === "critical").length, hosts: new Set(l.map((y) => y.ip)).size })).sort((a, b) => b.n - a.n);
  const open = (r: TelRow) => { if (r.fid) { openFinding(r.fid); return; } const h = ea.hosts.find((y) => y.ip === r.ip && y.surface === "external"); if (h) openEntity("ip", h.id); };
  const cols: Column<TelRow>[] = [
    { key: "sev", header: "Severity", render: (r) => <Sev s={r.severity} />, sort: (r) => SEV_RANK[r.severity], width: 100 },
    { key: "ep", header: "Endpoint", render: (r) => <Cell mono sub={r.hostname}>{r.ip}{r.port ? `:${r.port}` : ""}</Cell>, sort: (r) => ipSortKey(r.ip) },
    { key: "n", header: "Interface", render: (r) => <Cell sub={r.element}>{r.name}</Cell>, sort: (r) => r.name },
    { key: "pl", header: "Plane", render: (r) => <span className="ea-pill bad"><Icon name="wifi" size={12} />{r.plane}</span>, sort: (r) => r.plane },
    { key: "c", header: "Console", render: (r) => <span className="row" style={{ gap: 4 }}><InvPill s={r.inv} />{r.inv === "yes" && <EdrPill s={r.edr} />}</span>, sort: (r) => r.inv, hidden: !remote },
    { key: "f", header: "First seen", render: (r) => <Ago at={r.firstSeen} />, sort: (r) => r.firstSeen ?? "" },
  ];
  return (
    <div className="ea-grid-2-1">
      <div className="col minw0" style={{ gap: 12 }}>
        <DataTable rows={shown} columns={cols} rowKey={(r) => r.id} onRowClick={open} initialSort={{ key: "sev", dir: "desc" }} pageSize={50} dense
          toolbar={<div className="ea-toolbar"><SearchInput value={q} onChange={setQ} placeholder="IP, interface, element" />
            <FilterChip label="Plane" options={byPlane.map((p) => ({ value: p.plane, label: p.plane, count: p.n }))} selected={planes} onChange={setPlanes} />
            <span className="spacer" /><CopyMenu what="telecom exposures" rows={() => shown.map((r) => ({ ip: r.ip, port: r.port ?? "", hostname: r.hostname, interface: r.name, element: r.element, plane: r.plane, severity: r.severity, first_seen: r.firstSeen ?? "" }))} /></div>}
          empty={<div className="ea-empty-sm">{g.error ? collNote({ error: g.error }, "") : g.loading ? "Loading…" : rows.length ? "Nothing matches." : "No telecom signalling, core or OAM interface answers from the internet."}</div>} />
      </div>
      <div className="col" style={{ gap: 12 }}>
        <Card title="By network plane" sub="Open exposures per plane; these interfaces should never face the internet" pad>
          <BarList rows={byPlane.map((p) => ({ label: p.plane, value: p.n, color: p.crit ? SEV_COLOR.critical : SEV_COLOR.high, onClick: () => setPlanes([p.plane]), title: `${p.n} exposure(s) on ${p.hosts} host(s), ${p.crit} critical` }))} />
        </Card>
        <Card title="What to do" pad><div className="small col" style={{ gap: 6, color: "var(--ink-2)" }}>
          <div>Keep signalling (SIGTRAN, Diameter, GTP-C) on private interconnects or IPX only, behind a signalling firewall with peer allow-lists.</div>
          <div>Management and OAM interfaces belong on an out-of-band network reachable over VPN, never on a public address.</div>
        </div></Card>
      </div>
    </div>
  );
}

function SaveViewModal({ type, q, filters, onClose, onSaved }: { type: AssetType; q: string; filters: Record<string, string[]>; onClose: () => void; onSaved: (v: SavedView) => void }) {
  const [name, setName] = useState("");
  const toast = useToast();
  const n = Object.values(filters).filter((v) => v.length).length + (q ? 1 : 0);
  const save = () => { const v: SavedView = { id: uid("sv"), type, name: name.trim(), q, filters, by: currentUser(), createdAt: new Date().toISOString() }; viewsSlice.set((l) => [...l, v]); toast(`View “${v.name}” saved`, "bookmark"); onSaved(v); onClose(); };
  return (
    <Modal open onClose={onClose} title={`Save a view of ${lowerLabel(type)}`} size="small" footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim()} onClick={save}>Save view</button></>}>
      <Field label="Name"><input className="input" autoFocus value={name} maxLength={60} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === "Enter" && name.trim() && save()} placeholder="e.g. Billing hosts with risk 60+" /></Field>
      <div className="small muted">{n ? `Saves the search and ${n} filter${n === 1 ? "" : "s"}.` : "No filters are set, so the view shows every record of this type."} Views are kept in this browser.</div>
    </Modal>
  );
}
