import { liveDataSlice } from "../../live/sync";
import { useMemo, useRef, useState, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, ReferenceLine } from "recharts";
import {
  PageHeader, Card, Kpi, Tabs, Seg, DataTable, Badge, Tag, SeverityBadge, SearchInput, EmptyState, Progress, FilterChip,
  useToast, copyText, toCsv, type Column,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { assetsSlice, findingsSlice, useScoredVulns, ago, fmtDate, riskPct, type Asset } from "../../data/core";
import {
  buildAttackSurface, coverageBy, coverageTrend, type ExposedAsset, type ExposedService, type TlsCert, type DomainRow, type SvcCategory, type CoverageRow,
} from "../../data/platform";
import { AiIdentityTab } from "./AiAsm";
import { BarList, RiskPill, TT, VendorName } from "./common";
import { BrandIcon } from "../../ui/brands";

type Tab = "external" | "edr" | "identity";
const TABS: { value: Tab; label: string }[] = [
  { value: "external", label: "External attack surface" },
  { value: "edr", label: "EDR & control coverage" },
  { value: "identity", label: "Identity & AI" },
];
const qs = (o: Record<string, string>) => new URLSearchParams(o).toString();
const CAT_TONE: Record<SvcCategory, string> = { Management: "crit", Signalling: "high", Database: "violet", "File sharing": "med", Web: "info", Mail: "neutral", Directory: "neutral", Other: "neutral" };
/** Clickable cell content that opens something else than the row. */
function CellLink({ to, children, title }: { to: string; children: ReactNode; title?: string }) {
  const nav = useNavigate();
  return <a className="link ellipsis" style={{ display: "inline-block", maxWidth: "100%" }} title={title} onClick={(e) => { e.stopPropagation(); nav(to); }}>{children}</a>;
}
function Copy({ rows, what }: { rows: Record<string, unknown>[]; what: string }) {
  const toast = useToast();
  return (
    <button className="btn sm" onClick={async () => { const ok = await copyText(toCsv(rows)); toast(ok ? `Copied ${rows.length} ${what} as CSV` : "Clipboard is not available here", ok ? "copy" : "info"); }}>
      <Icon name="copy" size={13} /> Copy CSV
    </button>
  );
}

export function AttackSurfacePage() {
  const [params, setParams] = useSearchParams();
  const tab = (TABS.find((t) => t.value === params.get("tab"))?.value ?? "external") as Tab;
  const setTab = (t: Tab) => { const p = new URLSearchParams(params); p.set("tab", t); setParams(p, { replace: true }); };
  const nav = useNavigate();
  return (
    <div className="page pf-page">
      <PageHeader title="Attack surface" actions={<>
        <button className="btn" onClick={() => nav("/alerts/rules")}><Icon name="bell" size={16} /> Exposure alert rules</button>
        <button className="btn" onClick={() => nav("/integrations/crowdstrike")}><Icon name="plug" size={16} /> Data sources</button>
      </>} />
      <Tabs value={tab} onChange={setTab} tabs={TABS} />
      {tab === "external" && <ExternalTab />}
      {tab === "edr" && <EdrTab />}
      {tab === "identity" && <AiIdentityTab />}
    </div>
  );
}

/* ================================================================== external */
type SvcView = "risky" | "all" | "new";
function ExternalTab() {
  const assets = assetsSlice.use();
  const findings = findingsSlice.use();
  const scored = useScoredVulns();
  const nav = useNavigate();
  const as = useMemo(() => buildAttackSurface(assets, findings, scored), [assets, findings, scored]);
  const byId = useMemo(() => new Map(as.exposed.map((e) => [e.asset.id, e])), [as]);
  const [groupBy, setGroupBy] = useState<"lob" | "nodeType" | "oem">("lob");
  const [svcView, setSvcView] = useState<SvcView>("risky");
  const [svcQ, setSvcQ] = useState("");
  const [cats, setCats] = useState<string[]>([]);
  const [certView, setCertView] = useState<"soon" | "all">("soon");
  const [domQ, setDomQ] = useState("");
  const svcRef = useRef<HTMLDivElement>(null);
  const critRef = useRef<HTMLDivElement>(null);
  const certRef = useRef<HTMLDivElement>(null);
  const scrollTo = (r: React.RefObject<HTMLDivElement>) => setTimeout(() => r.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 30);

  const since30 = Date.now() - 30 * 86400000;
  const risky = as.services.filter((s) => s.risky);
  const fresh = as.services.filter((s) => Date.parse(s.firstSeen) >= since30);
  const critAssets = as.exposed.filter((e) => e.critKev.length > 0);
  const certsSoon = as.certs.filter((c) => c.daysLeft <= 60);
  const expired = as.certs.filter((c) => c.daysLeft < 0).length;
  const in30 = as.certs.filter((c) => c.daysLeft >= 0 && c.daysLeft <= 30).length;

  const groups = useMemo(() => {
    const m = new Map<string, number>();
    as.exposed.forEach((e) => { const k = (groupBy === "lob" ? e.asset.lob : groupBy === "nodeType" ? e.asset.nodeType : e.asset.oem) ?? "Unknown"; m.set(k, (m.get(k) ?? 0) + 1); });
    return [...m.entries()].map(([key, value]) => {
      const crit = as.exposed.filter((e) => ((groupBy === "lob" ? e.asset.lob : groupBy === "nodeType" ? e.asset.nodeType : e.asset.oem) ?? "Unknown") === key && e.critKev.length).length;
      return { key, value, sub: crit ? `${crit} with Critical/KEV` : undefined };
    }).sort((a, b) => b.value - a.value);
  }, [as, groupBy]);
  const svcCounts = useMemo(() => {
    const m = new Map<string, number>();
    as.services.forEach((s) => { const k = `${s.service} · ${s.port}/${s.proto}`; m.set(k, (m.get(k) ?? 0) + 1); });
    return [...m.entries()].map(([key, value]) => ({ key, value })).sort((a, b) => b.value - a.value);
  }, [as]);

  const svcRows = as.services.filter((s) =>
    (svcView === "all" || (svcView === "risky" ? s.risky : Date.parse(s.firstSeen) >= since30)) &&
    (!cats.length || cats.includes(s.category)) &&
    (!svcQ || `${s.service} ${s.port} ${s.proto} ${byId.get(s.assetId)?.asset.displayName} ${byId.get(s.assetId)?.fqdn} ${byId.get(s.assetId)?.publicIp}`.toLowerCase().includes(svcQ.toLowerCase())));

  const svcCols: Column<ExposedService>[] = [
    { key: "asset", header: "Asset", sort: (s) => byId.get(s.assetId)?.asset.displayName ?? "", render: (s) => { const e = byId.get(s.assetId)!; return <div style={{ minWidth: 0, maxWidth: 240 }}><div className="strong ellipsis" title={e.asset.displayName}>{e.asset.displayName}</div><div className="xs muted ellipsis" title={e.fqdn}>{e.fqdn}</div></div>; } },
    { key: "ip", header: "Public IP", sort: (s) => byId.get(s.assetId)?.publicIp ?? "", render: (s) => <span className="mono small">{byId.get(s.assetId)?.publicIp}</span> },
    { key: "port", header: "Port", sort: (s) => s.port, render: (s) => <span className="mono small strong">{s.port}/{s.proto}</span> },
    { key: "svc", header: "Service", sort: (s) => s.service, render: (s) => <span className="row" style={{ gap: 6 }}>{s.service}<Badge tone={CAT_TONE[s.category]}>{s.category}</Badge></span> },
    { key: "why", header: "Exposure", sort: (s) => Number(s.risky), render: (s) => s.risky ? <span className="small ellipsis" style={{ display: "inline-block", maxWidth: 260, color: "var(--crit)" }} title={s.reason}><Icon name="triangle" size={12} /> {s.reason}</span> : <span className="faint small">Expected</span> },
    { key: "vulns", header: "Vulns on port", align: "right", sort: (s) => s.vulnIds.length, render: (s) => s.vulnIds.length ? <span className="row" style={{ gap: 6, justifyContent: "flex-end" }}>{s.worstSeverity && <SeverityBadge severity={s.worstSeverity as "Critical"} />}<CellLink to={`/vulnerabilities/${s.vulnIds[0]}`} title="Open the first vulnerability on this port">{s.vulnIds.length}</CellLink></span> : <span className="faint">—</span> },
    { key: "lob", header: "LOB", sort: (s) => byId.get(s.assetId)?.asset.lob ?? "", render: (s) => <span className="muted ellipsis" style={{ display: "inline-block", maxWidth: 140 }}>{byId.get(s.assetId)?.asset.lob}</span> },
    { key: "seen", header: "First seen", sort: (s) => s.firstSeen, render: (s) => <span className="row" style={{ gap: 6 }}><span className="muted" title={fmtDate(s.firstSeen)}>{ago(s.firstSeen)}</span>{Date.parse(s.firstSeen) >= since30 && <Badge tone="accent">New</Badge>}</span> },
  ];
  const critCols: Column<ExposedAsset>[] = [
    { key: "asset", header: "Asset", sort: (e) => e.asset.displayName, render: (e) => <div style={{ minWidth: 0, maxWidth: 220 }}><div className="strong ellipsis" title={e.asset.displayName}>{e.asset.displayName}</div><div className="xs muted row" style={{ gap: 5, flexWrap: "nowrap", minWidth: 0 }}>{e.asset.oem && <BrandIcon name={e.asset.oem} size={12} />}<span className="ellipsis">{e.asset.nodeType ?? e.asset.kind} · {e.asset.oem ?? "Unknown OEM"}</span></div></div> },
    { key: "lob", header: "LOB", sort: (e) => e.asset.lob, render: (e) => <span className="ellipsis" style={{ display: "inline-block", maxWidth: 140 }}>{e.asset.lob}</span> },
    { key: "ip", header: "Public IP", render: (e) => <span className="mono small">{e.publicIp}</span> },
    { key: "svc", header: "Open ports", sort: (e) => e.services.length, render: (e) => <span className="row" style={{ gap: 4 }}>{e.services.slice(0, 3).map((s) => <Tag key={s.port} tone={s.risky ? "crit" : undefined}>{s.port}</Tag>)}{e.services.length > 3 && <span className="xs muted">+{e.services.length - 3}</span>}</span> },
    { key: "crit", header: "Critical", align: "right", sort: (e) => e.critKev.filter((v) => v.severity === "Critical").length, render: (e) => <span className="num">{e.critKev.filter((v) => v.severity === "Critical").length}</span> },
    { key: "kev", header: "KEV", align: "right", sort: (e) => e.critKev.filter((v) => v.kev).length, render: (e) => { const n = e.critKev.filter((v) => v.kev).length; return n ? <Badge tone="crit">{n} KEV</Badge> : <span className="faint">—</span>; } },
    { key: "top", header: "Top vulnerability", render: (e) => e.topVuln ? <span style={{ display: "inline-block", maxWidth: 230 }}><CellLink to={`/vulnerabilities/${e.topVuln.id}`} title={`${e.topVuln.cve} · ${e.topVuln.title}`}><span className="mono small">{e.topVuln.cve}</span> <span className="muted small">{e.topVuln.title}</span></CellLink></span> : null },
    { key: "risk", header: "Risk", align: "right", sort: (e) => e.maxRisk, render: (e) => <RiskPill risk={e.maxRisk} /> },
  ];
  const certCols: Column<TlsCert>[] = [
    { key: "host", header: "Host", sort: (c) => c.host, render: (c) => <span className="mono small ellipsis" style={{ display: "inline-block", maxWidth: 230 }} title={c.host}>{c.host}</span> },
    { key: "issuer", header: "Issuer", sort: (c) => c.issuer, render: (c) => <span className="small ellipsis" style={{ display: "inline-block", maxWidth: 170 }} title={c.issuer}>{c.selfSigned ? "Self-signed" : c.issuer}</span> },
    { key: "exp", header: "Expires", sort: (c) => c.daysLeft, render: (c) => <span className="row" style={{ gap: 6 }}><span className="small" title={fmtDate(c.expiresAt)}>{fmtDate(c.expiresAt)}</span>{c.daysLeft < 0 ? <Badge tone="crit">Expired {-c.daysLeft} d</Badge> : c.daysLeft <= 30 ? <Badge tone="high">{c.daysLeft} d left</Badge> : c.daysLeft <= 60 ? <Badge tone="med">{c.daysLeft} d left</Badge> : <span className="xs muted">{c.daysLeft} d</span>}</span> },
  ];
  const domRows = as.domains.filter((d) => !domQ || `${d.fqdn} ${d.ip ?? ""} ${d.target ?? ""} ${d.lob ?? ""}`.toLowerCase().includes(domQ.toLowerCase()));
  const domCols: Column<DomainRow>[] = [
    { key: "fqdn", header: "Name", sort: (d) => d.fqdn, render: (d) => <span className="mono small ellipsis" style={{ display: "inline-block", maxWidth: 230 }} title={d.fqdn}>{d.fqdn}</span> },
    { key: "rec", header: "Resolves to", render: (d) => <span className="small ellipsis" style={{ display: "inline-block", maxWidth: 200 }} title={d.target ?? d.ip}><span className="faint">{d.record}</span> <span className="mono">{d.target ?? d.ip}</span></span> },
    { key: "st", header: "Status", sort: (d) => d.status, render: (d) => d.status === "dangling" ? <Badge tone="crit">Dangling: takeover risk</Badge> : d.tls && d.tls.daysLeft < 0 ? <Badge tone="high">TLS expired</Badge> : <Badge tone="low">Live</Badge> },
  ];

  const csv = () => svcRows.map((s) => { const e = byId.get(s.assetId)!; return { asset: e.asset.displayName, fqdn: e.fqdn, publicIp: e.publicIp, lob: e.asset.lob, port: s.port, protocol: s.proto, service: s.service, category: s.category, risky: s.risky ? "yes" : "no", reason: s.reason ?? "", vulnerabilities: s.vulnIds.length, firstSeen: s.firstSeen }; });

  if (!as.exposed.length) return <Card pad><EmptyState icon="globe" title="Nothing is exposed to the internet" body="No device is marked as internet-facing. Exposure comes from scanners, cloud and EDR integrations." /></Card>;

  return (
    <>
      <div className="pf-kpi-row">
        <Kpi value={as.exposed.length} label="Internet-exposed assets" icon="globe" tone="info" onClick={() => nav(`/assets/devices?${qs({ public: "1" })}`)} />
        <Kpi value={as.services.length} label="Exposed services" meta={`${new Set(as.services.map((s) => s.port)).size} distinct ports`} icon="plug" tone="accent" onClick={() => { setSvcView("all"); setCats([]); setSvcQ(""); scrollTo(svcRef); }} />
        <Kpi value={risky.length} label="Risky exposures" meta={`${new Set(risky.map((s) => s.assetId)).size} assets · management or signalling`} icon="triangle" tone="crit" onClick={() => { setSvcView("risky"); setCats([]); setSvcQ(""); scrollTo(svcRef); }} />
        <Kpi value={critAssets.length} label="Exposed with Critical/KEV" meta={`Top risk ${critAssets[0] ? riskPct(critAssets[0].maxRisk) : 0}/100`} icon="bug" tone="high" onClick={() => scrollTo(critRef)} />
        <Kpi value={expired + in30} label="Certificates expiring" meta={`${expired} expired · ${in30} within 30 days`} icon="lock" tone="med" onClick={() => { setCertView("soon"); scrollTo(certRef); }} />
        <Kpi value={fresh.length} label="New exposures, 30 days" meta={`${new Set(fresh.map((s) => s.assetId)).size} assets`} icon="activity" tone="violet" onClick={() => { setSvcView("new"); setCats([]); setSvcQ(""); scrollTo(svcRef); }} />
      </div>

      <div className="pf-split">
        <Card title="Internet-exposed assets" sub="Devices reachable from the internet. Open a bar to see them in Assets." actions={
          <Seg size="sm" value={groupBy} onChange={setGroupBy} options={[{ value: "lob", label: "LOB" }, { value: "nodeType", label: "Node type" }, { value: "oem", label: "OEM" }]} />
        }>
          <BarList rows={groups} brands={groupBy === "oem"} color="var(--info)" onPick={(k) => nav(`/assets/devices?${qs({ public: "1", [groupBy]: k })}`)} />
        </Card>
        <Card title="Exposed services" sub="Port and protocol seen open on exposed assets">
          <BarList rows={svcCounts} color="var(--ink-3)" max={9} onPick={(k) => { setSvcView("all"); setCats([]); setSvcQ(k.split(" · ")[0]); scrollTo(svcRef); }} />
        </Card>
      </div>

      <div ref={svcRef} className="pf-anchor">
        <Card title="Exposed services and ports" sub="Host → exposed service → vulnerability. Ports come from the scan findings on each asset; host-local findings (port 0) are not counted as exposure."
          actions={<Copy rows={csv()} what="exposed services" />}>
          <div className="row wrap" style={{ gap: 10, marginBottom: 12 }}>
            <Seg size="sm" value={svcView} onChange={setSvcView} options={[{ value: "risky", label: `Risky (${risky.length})` }, { value: "new", label: `New in 30 days (${fresh.length})` }, { value: "all", label: `All (${as.services.length})` }]} />
            <FilterChip label="Category" options={(["Management", "Signalling", "Database", "File sharing", "Web", "Mail", "Directory", "Other"] as SvcCategory[]).map((c) => ({ value: c, label: c, count: as.services.filter((s) => s.category === c).length })).filter((o) => o.count)} selected={cats} onChange={setCats} />
            <div className="spacer" />
            <SearchInput value={svcQ} onChange={setSvcQ} placeholder="Search asset, IP, port, service" style={{ width: 250 }} />
          </div>
          <DataTable rows={svcRows} columns={svcCols} rowKey={(s) => s.key} pageSize={10} dense initialSort={{ key: "vulns", dir: "desc" }}
            onRowClick={(s) => nav(`/assets?id=${s.assetId}`)}
            empty={<EmptyState icon="plug" title="No services match" body="Change the view, category or search." />} />
        </Card>
      </div>

      <div ref={critRef} className="pf-anchor">
        <Card title="Exposed assets with Critical or KEV vulnerabilities" sub="Fix these first: reachable from the internet and carrying a critical or known-exploited vulnerability. Risk is out of 100."
          actions={<Copy rows={critAssets.map((e) => ({ asset: e.asset.displayName, lob: e.asset.lob, nodeType: e.asset.nodeType ?? "", oem: e.asset.oem ?? "", publicIp: e.publicIp, ports: e.services.map((s) => s.port).join(" "), critical: e.critKev.filter((v) => v.severity === "Critical").length, kev: e.critKev.filter((v) => v.kev).length, topVulnerability: e.topVuln?.cve ?? "", risk: riskPct(e.maxRisk) }))} what="assets" />}>
          <DataTable rows={critAssets} columns={critCols} rowKey={(e) => e.asset.id} pageSize={8} dense initialSort={{ key: "risk", dir: "desc" }} onRowClick={(e) => nav(`/assets?id=${e.asset.id}`)}
            empty={<EmptyState icon="shieldCheck" title="No exposed asset has a Critical or KEV vulnerability" />} />
        </Card>
      </div>

      <div className="grid g2 pf-grid-top">
        <div ref={certRef} className="pf-anchor">
          <Card title="TLS certificates" sub={`${as.certs.length} certificates on exposed TLS services`} actions={<Seg size="sm" value={certView} onChange={setCertView} options={[{ value: "soon", label: `Expiring (${certsSoon.length})` }, { value: "all", label: "All" }]} />}>
            <DataTable rows={certView === "soon" ? certsSoon : as.certs} columns={certCols} rowKey={(c) => c.id} pageSize={8} dense initialSort={{ key: "exp", dir: "asc" }} onRowClick={(c) => nav(`/assets?id=${c.assetId}`)}
              empty={<EmptyState icon="lock" title="No certificate expires in the next 60 days" />} />
          </Card>
        </div>
        <Card title="Domains and subdomains" sub={`${as.domains.length} names in ${new Set(as.domains.map((d) => d.zone)).size} zones · ${as.domains.filter((d) => d.status === "dangling").length} dangling`}
          actions={<SearchInput value={domQ} onChange={setDomQ} placeholder="Search names" style={{ width: 170 }} />}>
          <DataTable rows={domRows} columns={domCols} rowKey={(d) => d.fqdn} pageSize={8} dense initialSort={{ key: "st", dir: "asc" }} onRowClick={(d) => d.assetId && nav(`/assets?id=${d.assetId}`)}
            empty={<EmptyState icon="globe" title="No names match" />} />
        </Card>
      </div>
    </>
  );
}

/* ================================================================== EDR */
type GapView = "all" | "noedr" | "unmanaged" | "exposed";
type CovBy = "lob" | "nodeType" | "oem" | "hostType";
function EdrTab() {
  const assets = assetsSlice.use();
  const scored = useScoredVulns();
  const nav = useNavigate();
  const devices = useMemo(() => assets.filter((a) => a.class === "UnifiedDevice"), [assets]);
  const humans = useMemo(() => assets.filter((a) => a.class === "UnifiedIdentity" && !a.nhi), [assets]);
  const [by, setBy] = useState<CovBy>("lob");
  const [gap, setGap] = useState<GapView>("all");
  const [q, setQ] = useState("");
  const [product, setProduct] = useState<string[]>([]);
  const gapRef = useRef<HTMLDivElement>(null);
  const scrollGap = () => setTimeout(() => gapRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 30);

  const covered = devices.filter((a) => a.edrInstalled);
  const noEdr = devices.filter((a) => !a.edrInstalled);
  // Live: the whole estate's EDR counts from the backend (the browser holds part of a large estate).
  const srv = liveDataSlice.useSelect((d) => (d.hostCounts?.edr != null ? d.hostCounts : null));
  const nDevices = srv ? srv.total : devices.length, nCovered = srv ? srv.edr ?? 0 : covered.length, nNoEdr = srv ? srv.no_edr ?? 0 : noEdr.length;
  const pct = Math.round((nCovered / Math.max(1, nDevices)) * 1000) / 10;
  const unmanaged = devices.filter((a) => a.managed === "Unmanaged");
  const exposedNoEdr = devices.filter((a) => a.public && !a.edrInstalled);
  const kvmNoEdr = devices.filter((a) => a.hostType === "KVM host" && !a.edrInstalled);
  const trend = useMemo(() => coverageTrend(devices, 12), [devices]);
  const delta = Math.round((trend[trend.length - 1].pct - trend[0].pct) * 10) / 10;
  const rows: CoverageRow[] = useMemo(() => coverageBy(devices, (a) => (by === "lob" ? a.lob : by === "nodeType" ? a.nodeType : by === "oem" ? a.oem : a.hostType)), [devices, by]);
  const products = useMemo(() => {
    const m = new Map<string, number>();
    devices.forEach((a) => m.set(a.edrProduct ?? "No EDR", (m.get(a.edrProduct ?? "No EDR") ?? 0) + 1));
    return [...m.entries()].map(([key, value]) => ({ key, value, sub: `${Math.round((value / Math.max(1, devices.length)) * 100)}%` })).sort((a, b) => (a.key === "No EDR" ? 1 : b.key === "No EDR" ? -1 : b.value - a.value));
  }, [devices]);
  const critByAsset = useMemo(() => {
    const m = new Map<string, number>();
    scored.forEach((v) => { if (v.status !== "resolved" && (v.severity === "Critical" || v.kev)) v.assetIds.forEach((id) => m.set(id, (m.get(id) ?? 0) + 1)); });
    return m;
  }, [scored]);
  const encrypted = devices.filter((a) => a.encrypted === "Encrypted").length;
  const managedN = devices.length - unmanaged.length;
  const mfa = humans.filter((a) => a.mfa).length;

  const gaps = devices.filter((a) => (!a.edrInstalled || a.managed === "Unmanaged") &&
    (gap === "all" || (gap === "noedr" ? !a.edrInstalled : gap === "unmanaged" ? a.managed === "Unmanaged" : a.public && !a.edrInstalled)) &&
    (!product.length || product.includes(a.edrProduct ?? "No EDR")) &&
    (!q || `${a.displayName} ${a.lob} ${a.nodeType ?? ""} ${a.oem ?? ""} ${a.ip ?? ""} ${a.hostType ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  const gapCols: Column<Asset>[] = [
    { key: "name", header: "Device", sort: (a) => a.displayName, render: (a) => <div style={{ minWidth: 0, maxWidth: 220 }}><div className="strong ellipsis" title={a.displayName}>{a.displayName}</div><div className="xs muted mono ellipsis">{a.ip ?? a.deviceId ?? ""}</div></div> },
    { key: "lob", header: "LOB", sort: (a) => a.lob, render: (a) => <span className="ellipsis" style={{ display: "inline-block", maxWidth: 140 }}>{a.lob}</span> },
    { key: "nt", header: "Node type", sort: (a) => a.nodeType ?? "", render: (a) => a.nodeType ?? <span className="faint">—</span> },
    { key: "oem", header: "OEM", sort: (a) => a.oem ?? "", render: (a) => (a.oem ? <VendorName name={a.oem} size={15} /> : <span className="faint">—</span>) },
    { key: "host", header: "Runs as", sort: (a) => a.hostType ?? "", render: (a) => <span className="muted">{a.hostType ?? "—"}</span> },
    { key: "edr", header: "EDR", sort: (a) => a.edrProduct ?? "", render: (a) => a.edrInstalled ? <Badge tone="low"><span className="row" style={{ gap: 5, flexWrap: "nowrap" }}>{a.edrProduct && <BrandIcon name={a.edrProduct} size={12} />}{a.edrProduct}</span></Badge> : <Badge tone="crit">No EDR</Badge> },
    { key: "mgd", header: "Managed", sort: (a) => a.managed, render: (a) => a.managed === "Managed" ? <span className="muted">Managed</span> : <Badge tone="high">Unmanaged</Badge> },
    { key: "pub", header: "Internet", sort: (a) => Number(a.public), render: (a) => a.public ? <Badge tone="crit">Exposed</Badge> : <span className="faint">—</span> },
    { key: "crit", header: "Crit/KEV vulns", align: "right", sort: (a) => critByAsset.get(a.id) ?? 0, render: (a) => <span className="num" style={{ color: critByAsset.get(a.id) ? "var(--crit)" : "var(--ink-4)" }}>{critByAsset.get(a.id) ?? 0}</span> },
  ];
  const covFilter = (k: string): Record<string, string> => ({ [by]: k, protected: "Unprotected" });

  return (
    <>
      <div className="pf-kpi-row">
        <Kpi value={`${pct}%`} label="EDR coverage" meta={`${nCovered.toLocaleString()} of ${nDevices.toLocaleString()} devices · ${delta >= 0 ? "+" : "−"}${Math.abs(delta)} pts in 12 months`} icon="shieldCheck" tone="low" onClick={() => nav(`/assets/devices?${qs({ protected: "Protected" })}`)} />
        <Kpi value={nNoEdr.toLocaleString()} label="Devices without EDR" icon="shield" tone="crit" onClick={() => { setGap("noedr"); scrollGap(); }} />
        <Kpi value={unmanaged.length} label="Unmanaged devices" icon="server" tone="high" onClick={() => { setGap("unmanaged"); scrollGap(); }} />
        <Kpi value={(srv?.exposed_no_edr ?? exposedNoEdr.length).toLocaleString()} label="Internet-exposed, no EDR" icon="globe" tone="crit" onClick={() => { setGap("exposed"); scrollGap(); }} />
        <Kpi value={kvmNoEdr.length} label="KVM hosts without EDR" meta={`${devices.filter((a) => a.hypervisorId && kvmNoEdr.some((h) => h.id === a.hypervisorId)).length} VMs run on them`} icon="cpu" tone="med" onClick={() => { setGap("noedr"); setQ("KVM host"); scrollGap(); }} />
        <Kpi value={`${Math.round((encrypted / Math.max(1, devices.length)) * 100)}%`} label="Disk encryption" meta={`${devices.length - encrypted} devices not encrypted`} icon="lock" tone="info" onClick={() => nav(`/assets/devices?${qs({ encrypted: "0" })}`)} />
      </div>

      <div className="pf-split">
        <Card title="EDR coverage trend" sub="Share of devices with an EDR sensor reporting, by month (from each sensor's first check-in)">
          <div style={{ height: 240 }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trend} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <defs><linearGradient id="pfEdr" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="var(--low)" stopOpacity={0.35} /><stop offset="100%" stopColor="var(--low)" stopOpacity={0} /></linearGradient></defs>
                <CartesianGrid stroke="var(--line)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--ink-3)" }} tickLine={false} axisLine={{ stroke: "var(--line)" }} />
                <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: "var(--ink-3)" }} tickLine={false} axisLine={false} unit="%" />
                <ReferenceLine y={95} stroke="var(--ink-4)" strokeDasharray="4 4" label={{ value: "Target 95%", fill: "var(--ink-3)", fontSize: 11, position: "insideTopRight" }} />
                <Tooltip {...TT} formatter={(v: number, _n: string, p: { payload?: { covered: number; total: number } }) => [`${v}% (${p.payload?.covered} of ${p.payload?.total})`, "Coverage"]} />
                <Area type="monotone" dataKey="pct" stroke="var(--low)" strokeWidth={2} fill="url(#pfEdr)" isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Sensors by product" sub="Pick one to list its devices below">
          <BarList rows={products} brands color="var(--low)" onPick={(k) => { setProduct([k]); setGap(k === "No EDR" ? "noedr" : "all"); scrollGap(); }} />
          <div className="col" style={{ gap: 10, marginTop: 16 }}>
            <div className="section-label">Other controls</div>
            {[
              { label: "Managed devices", n: managedN, total: devices.length, to: `/assets/devices?${qs({ managed: "Unmanaged" })}` },
              { label: "Disk encryption", n: encrypted, total: devices.length, to: `/assets/devices?${qs({ encrypted: "0" })}` },
              { label: "MFA on human identities", n: mfa, total: humans.length, to: `/assets/identities?${qs({ nhi: "0", mfa: "0" })}` },
            ].map((c) => {
              const p = Math.round((c.n / Math.max(1, c.total)) * 100);
              return (
                <div key={c.label} className="pf-barrow click" onClick={() => nav(c.to)} role="link" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && nav(c.to)} title="Open the gaps in Assets">
                  <span className="lbl ellipsis">{c.label}</span>
                  <span className="track"><Progress value={p} color={p >= 90 ? "var(--low)" : p >= 75 ? "var(--med)" : "var(--crit)"} /></span>
                  <span className="val num">{p}%</span>
                  <span className="sub xs muted">{c.total - c.n} gaps</span>
                </div>
              );
            })}
          </div>
        </Card>
      </div>

      <Card title="Coverage by" sub="Lowest coverage first. Open a row to see the devices without EDR in Assets." actions={
        <Seg size="sm" value={by} onChange={setBy} options={[{ value: "lob", label: "LOB" }, { value: "nodeType", label: "Node type" }, { value: "oem", label: "OEM" }, { value: "hostType", label: "Host type" }]} />
      }>
        <div className="tbl-wrap" style={{ maxHeight: 420 }}>
          <table className="tbl">
            <thead><tr><th>{by === "lob" ? "Line of business" : by === "nodeType" ? "Node type" : by === "oem" ? "OEM" : "Host type"}</th><th style={{ textAlign: "right" }}>Devices</th><th style={{ textAlign: "right" }}>With EDR</th><th style={{ width: "32%" }}>Coverage</th><th style={{ textAlign: "right" }}>Unmanaged</th><th style={{ textAlign: "right" }}>Exposed, no EDR</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.key} className="clickable" onClick={() => { if (by === "hostType") { setQ(r.key); setGap("noedr"); setProduct([]); scrollGap(); } else nav(`/assets/devices?${qs(covFilter(r.key))}`); }}>
                  <td className="strong" style={{ maxWidth: 240 }} title={r.key}>{by === "oem" ? <VendorName name={r.key} size={15} /> : <span className="ellipsis" style={{ display: "block" }}>{r.key}</span>}</td>
                  <td className="num" style={{ textAlign: "right" }}>{r.total}</td>
                  <td className="num" style={{ textAlign: "right" }}>{r.covered}</td>
                  <td><span className="row" style={{ gap: 10 }}><span className="grow"><Progress value={r.pct} color={r.pct >= 90 ? "var(--low)" : r.pct >= 75 ? "var(--med)" : "var(--crit)"} /></span><span className="num small strong" style={{ minWidth: 40, textAlign: "right" }}>{r.pct}%</span></span></td>
                  <td className="num" style={{ textAlign: "right", color: r.unmanaged ? "var(--high)" : "var(--ink-4)" }}>{r.unmanaged}</td>
                  <td className="num" style={{ textAlign: "right", color: r.exposedNoEdr ? "var(--crit)" : "var(--ink-4)" }}>{r.exposedNoEdr}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <div ref={gapRef} className="pf-anchor">
        <Card title="Unmanaged and unprotected devices" sub="Devices with no EDR sensor or not under management. VMs and KVM hosts are listed separately even when they share a management IP."
          actions={<Copy rows={gaps.map((a) => ({ device: a.displayName, ip: a.ip ?? "", lob: a.lob, nodeType: a.nodeType ?? "", oem: a.oem ?? "", hostType: a.hostType ?? "", edr: a.edrProduct ?? "none", managed: a.managed, internet: a.public ? "yes" : "no", critOrKevVulns: critByAsset.get(a.id) ?? 0 }))} what="devices" />}>
          <div className="row wrap" style={{ gap: 10, marginBottom: 12 }}>
            <Seg size="sm" value={gap} onChange={setGap} options={[{ value: "all", label: "All gaps" }, { value: "noedr", label: `No EDR (${noEdr.length})` }, { value: "unmanaged", label: `Unmanaged (${unmanaged.length})` }, { value: "exposed", label: `Exposed, no EDR (${exposedNoEdr.length})` }]} />
            <FilterChip label="EDR product" options={products.map((p) => ({ value: p.key, label: p.key, count: p.value }))} selected={product} onChange={setProduct} />
            <div className="spacer" />
            <SearchInput value={q} onChange={setQ} placeholder="Search device, LOB, OEM, host type" style={{ width: 250 }} />
          </div>
          <DataTable rows={gaps} columns={gapCols} rowKey={(a) => a.id} pageSize={10} dense initialSort={{ key: "crit", dir: "desc" }} onRowClick={(a) => nav(`/assets?id=${a.id}`)}
            empty={<EmptyState icon="shieldCheck" title="No gaps match" body="Every device in this view has an EDR sensor and is managed." />} />
        </Card>
      </div>
    </>
  );
}
