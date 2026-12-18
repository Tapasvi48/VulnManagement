import { useMemo, useState, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, Card, PageLoading, SearchInput, DataTable, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { SeriesChart, Donut } from "../insights/widgets";
import { EaFrame } from "./frame";
import { useEa } from "./store";
import { Sev, Kev, Epss, fmtN, CopyMenu } from "./common";
import { TrendsTab } from "./insightsTrends";
import {
  useEaGet, EaStat, EaStatStrip, Panel, Updated, ErrNote, DemoNote, RiskBarV, openIp, demoDashboards, demoPriorities, demoInsights, insightLink, dayLabel, n0, asSev, SEV_VAR,
  type SrvDashboards, type Series, type AiPriority, type AiInsight,
} from "./dashkit";

type Tab = "summary" | "vulns" | "risky" | "apps" | "fix" | "ai" | "trends";
const TABS: Tab[] = ["summary", "vulns", "risky", "apps", "fix", "ai", "trends"];
const PAL = ["var(--accent)", "var(--high)", "var(--info)", "var(--crit)", "var(--violet)", "var(--low)", "var(--pink)", "var(--ink-4)"];
const svcLink = (port: number | string) => `/easm/assets?type=service&q=${encodeURIComponent(`port:${port}`)}`;

export function InsightsPage() {
  const ea = useEa();
  const [sp, setSp] = useSearchParams();
  const tab: Tab = TABS.includes(sp.get("tab") as Tab) ? (sp.get("tab") as Tab) : "summary";
  const setTab = (t: Tab) => { const n = new URLSearchParams(sp); if (t === "summary") n.delete("tab"); else n.set("tab", t); setSp(n, { replace: true }); };
  const remote = ea.mode === "remote";
  const srv = useEaGet<SrvDashboards>("/dashboards");
  const demo = useMemo(() => (remote ? undefined : demoDashboards(ea)), [remote, ea]);
  const d = remote ? srv.data : demo;
  const S = d?.summary ?? {}, V = d?.vuln ?? {}, R = d?.risky ?? {};
  const loading = remote && !srv.data && srv.loading;
  const dashTab = tab === "summary" || tab === "vulns" || tab === "risky" || tab === "apps";
  return (
    <EaFrame wide>
      <PageHeader title="Insights" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Insights" }]} actions={<>
        {remote && <Updated at={d?.generated_at ?? srv.at} onReload={srv.reload} loading={srv.loading} />}
        <button className="btn" onClick={() => setTab("fix")}><Icon name="list" size={14} />What to fix first</button>
      </>} />
      <div className="ea-dash">
        {!remote && <DemoNote />}
        <EaStatStrip>
          <EaStat icon="cpu" label="External IPs" value={loading ? "…" : fmtN(n0(S.external_ips))} sub="Live hosts" onClick={() => setTab("summary")} active={tab === "summary"} />
          <EaStat icon="plug" label="Network services" value={loading ? "…" : fmtN(n0(S.network_services))} sub="Open ports" onClick={() => setTab("summary")} />
          <EaStat icon="globe" label="Domains and sub-domains" value={loading ? "…" : fmtN(n0(S.domains) + n0(S.subdomains))} sub={`${fmtN(n0(S.certs))} certificates`} onClick={() => setTab("apps")} active={tab === "apps"} />
          <EaStat icon="bug" label="CVEs on services" value={loading ? "…" : fmtN(n0(V.total_cves))} sub={`${fmtN(n0(V.non_std))} off ports 80 and 443`} tone={n0(V.total_cves) ? "high" : "ok"} onClick={() => setTab("vulns")} active={tab === "vulns"} />
          <EaStat icon="zap" label="Known exploited" value={loading ? "…" : fmtN(n0(V.kev))} sub="Open KEV findings" tone={n0(V.kev) ? "crit" : "ok"} onClick={() => setTab("vulns")} />
          <EaStat icon="shield" label="Risky services" value={loading ? "…" : fmtN(n0(R.total))} sub={`${fmtN(n0(R.non_ssh))} not SSH`} tone={n0(R.total) ? "high" : "ok"} onClick={() => setTab("risky")} active={tab === "risky"} />
        </EaStatStrip>
        <Tabs value={tab} onChange={setTab} tabs={[
          { value: "summary", label: "Summary" }, { value: "vulns", label: "Vulnerabilities" }, { value: "risky", label: "Risky services" }, { value: "apps", label: "Applications" },
          { value: "fix", label: "What to fix first" }, { value: "ai", label: "Insights" }, { value: "trends", label: "Trends and service levels" },
        ]} />
        {dashTab && remote && srv.error && !srv.data && <ErrNote error={srv.error} onRetry={srv.reload} />}
        {dashTab && loading ? <Card><PageLoading label="Loading the dashboards…" /></Card>
          : tab === "summary" ? <SummaryTab d={d} />
          : tab === "vulns" ? <VulnTab d={d} />
          : tab === "risky" ? <RiskyTab d={d} />
          : tab === "apps" ? <AppsTab d={d} />
          : tab === "fix" ? <FixTab />
          : tab === "ai" ? <AiInsightsTab />
          : <TrendsTab />}
        {dashTab && d?.generated_at && <div className="xs faint">Generated from passive intelligence and active scans{remote ? "" : " (sample data)"}.</div>}
      </div>
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- dashboard tabs */
function Trend({ s, label, color = "var(--accent)" }: { s?: Series; label: string; color?: string }) {
  const data = (s?.labels ?? []).map((l, i) => ({ d: dayLabel(l), v: s?.values[i] ?? 0 }));
  if (!data.length || data.every((x) => !x.v)) return <div className="ea-empty-sm">Nothing first seen in the last 30 days.</div>;
  return <SeriesChart data={data} xKey="d" height={240} legend={false} series={[{ key: "v", label, color, as: "line" }]} />;
}
function BigTile({ label, value, to, tone }: { label: string; value: number | undefined; to: string; tone?: "crit" | "high" | "info" }) {
  const nav = useNavigate();
  return <button className={`ea-btile${tone ? ` t-${tone}` : ""}`} onClick={() => nav(to)}><span className="l">{label}</span><span className="v">{fmtN(n0(value))}</span></button>;
}

function SummaryTab({ d }: { d?: SrvDashboards }) {
  const S = d?.summary ?? {};
  return (
    <div className="ea-g12">
      <div className="ea-btiles">
        <BigTile label="Total external IPs" value={S.external_ips} to="/easm/assets?type=ip" />
        <BigTile label="Total network services" value={S.network_services} to="/easm/assets?type=service" />
        <BigTile label="Total certificates" value={S.certs} to="/easm/assets?type=certificate" />
        <BigTile label="Domains and sub-domains" value={n0(S.domains) + n0(S.subdomains)} to="/easm/assets?type=subdomain" />
      </div>
      <Panel title="Network services trend" sub="Services first seen, cumulative over 30 days"><Trend s={S.trend_network_services} label="Network services" /></Panel>
    </div>
  );
}

function VulnTab({ d }: { d?: SrvDashboards }) {
  const nav = useNavigate();
  const V = d?.vuln ?? {};
  const rows = V.critical_services ?? [];
  return (
    <div className="ea-dash">
      <div className="ea-g12">
        <div className="ea-btiles">
          <BigTile label="CVEs on network services" value={V.total_cves} to="/easm/exposures?q=CVE-" tone="info" />
          <BigTile label="Services with CISA KEV" value={V.kev} to="/easm/exposures?kev=1" tone="crit" />
          <BigTile label="Off ports 80 and 443" value={V.non_std} to="/easm/exposures?q=CVE-" tone="high" />
          <BigTile label={rows.length >= 10 ? "Critical CVE services (top 10)" : "Services with critical CVEs"} value={rows.length} to="/easm/exposures?sev=critical" tone="crit" />
        </div>
        <Panel title="CVEs on services trend" sub="Findings first seen, cumulative over 30 days"><Trend s={V.trend_cves} label="CVEs" color="var(--high)" /></Panel>
      </div>
      <Panel title="Services with critical CVEs" sub="Confirmed by an active engine, highest CVSS first" pad={false}>
        {rows.length ? (
          <table className="ea-mtbl">
            <thead><tr><th style={{ paddingLeft: 18 }}>Service</th><th>CVE</th><th className="r" style={{ paddingRight: 18 }}>Max CVSS</th></tr></thead>
            <tbody>{rows.map((r, i) => {
              const ip = r.name.split("-")[0];
              return (
                <tr key={`${r.name}-${r.id}-${i}`} className="click" onClick={() => openIp(ip)}>
                  <td style={{ paddingLeft: 18 }} className="mono">{ip}{r.name.includes("-") ? <span className="muted">:{r.name.split("-").slice(1).join("-")}</span> : null}</td>
                  <td><button className="ea-ipl" onClick={(e) => { e.stopPropagation(); nav(`/easm/exposures?q=${encodeURIComponent(r.id)}`); }}>{r.id}</button></td>
                  <td className="r mono" style={{ paddingRight: 18, color: "var(--crit)", fontWeight: 600 }}>{n0(r.cvss).toFixed(1)}</td>
                </tr>
              );
            })}</tbody>
          </table>
        ) : <div className="ea-empty-sm">No critical CVE on an exposed service.</div>}
      </Panel>
    </div>
  );
}

function RiskyTab({ d }: { d?: SrvDashboards }) {
  const nav = useNavigate();
  const R = d?.risky ?? {};
  const ports = R.by_port ?? [];
  return (
    <div className="ea-dash">
      <div className="ea-g4">
        <BigTile label="Total risky services" value={R.total} to="/easm/assets?type=service&risky=1" tone="crit" />
        <BigTile label="Risky services, not SSH" value={R.non_ssh} to="/easm/assets?type=service&risky=1" tone="high" />
        <BigTile label="Database services" value={R.database} to={svcLink("3306,1433,5432,1521,6379,27017,11211")} tone="crit" />
        <BigTile label="Remote desktop services" value={R.rdp} to={svcLink("3389,5900,6000")} tone="high" />
      </div>
      <div className="ea-g2">
        <Panel title="Risky services by port" sub="Open services scored 75 or more">
          {ports.length ? (
            <div className="col" style={{ gap: 12 }}>
              <Donut items={ports.map((p, i) => ({ name: String(p.port), value: p.n, color: PAL[i % PAL.length], link: svcLink(p.port) }))} center={{ value: fmtN(n0(R.total)), label: "risky" }} size={170} onPick={nav} />
              <div className="ea-chiprow">{ports.map((p, i) => <button key={p.port} className="ea-chip" style={{ cursor: "pointer" }} onClick={() => nav(svcLink(p.port))}><span className="ea-dot" style={{ background: PAL[i % PAL.length], marginRight: 5 }} />{p.port}<span className="muted" style={{ marginLeft: 5 }}>{fmtN(p.n)}</span></button>)}</div>
            </div>
          ) : <div className="ea-empty-sm">No risky service is exposed.</div>}
        </Panel>
        <Panel title="Risky services trend" sub="Open services first seen, cumulative over 30 days"><Trend s={R.trend} label="Services" color="var(--crit)" /></Panel>
      </div>
    </div>
  );
}

function VersionBars({ title, rows }: { title: string; rows?: { label: string; n: number }[] }) {
  return (
    <Panel title={title} sub="From the HTTP server header">
      {rows?.length ? <SeriesChart data={rows.map((r) => ({ v: r.label || "unknown", n: r.n }))} xKey="v" height={190} legend={false} series={[{ key: "n", label: "Servers", color: "var(--info)", as: "bar" }]} /> : <div className="ea-empty-sm">No version seen.</div>}
    </Panel>
  );
}
function AppsTab({ d }: { d?: SrvDashboards }) {
  const nav = useNavigate();
  const A = d?.applications ?? {};
  const vs = A.version_series ?? {};
  const prov = A.providers ?? [];
  return (
    <div className="ea-dash">
      <div className="ea-g3">
        <VersionBars title="nginx versions" rows={vs.nginx} />
        <VersionBars title="Apache versions" rows={vs.apache} />
        <VersionBars title="IIS versions" rows={vs.iis} />
      </div>
      <div className="ea-g2">
        <Panel title="Server types" sub="Web servers by product" pad={false}>
          {A.server_types?.length ? (
            <table className="ea-mtbl"><thead><tr><th style={{ paddingLeft: 18 }}>Server</th><th className="r" style={{ paddingRight: 18 }}>Web apps</th></tr></thead>
              <tbody>{A.server_types.map((s) => (
                <tr key={s.name} className="click" onClick={() => nav(`/easm/assets?type=webapp&q=${encodeURIComponent(s.name)}`)}><td style={{ paddingLeft: 18 }}>{s.name}</td><td className="r" style={{ paddingRight: 18 }}>{fmtN(s.n)}</td></tr>
              ))}</tbody></table>
          ) : <div className="ea-empty-sm">No HTTP server header captured yet. Run an active scan.</div>}
        </Panel>
        <Panel title="Hosting providers" sub="Live hosts by network owner">
          {prov.length ? <Donut items={prov.map((p, i) => ({ name: p.name, value: p.n, color: PAL[i % PAL.length] }))} center={{ value: fmtN(prov.reduce((s, p) => s + p.n, 0)), label: "hosts" }} size={170} /> : <div className="ea-empty-sm">No network owner recorded.</div>}
        </Panel>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- what to fix first */
function FixTab() {
  const ea = useEa();
  const remote = ea.mode === "remote";
  const srv = useEaGet<{ rows?: AiPriority[] }>("/ai/priorities?limit=200");
  const rows = useMemo(() => (remote ? (srv.data?.rows ?? []) : demoPriorities(ea, 200)), [remote, srv.data, ea]);
  const [q, setQ] = useState("");
  const [sev, setSev] = useState("");
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return rows.filter((r) => (!s || `${r.ip} ${r.hostname} ${r.org} ${(r.drivers ?? []).join(" ")}`.toLowerCase().includes(s)) && (!sev || (sev === "kev" ? r.kev : r.max_severity === sev)));
  }, [rows, q, sev]);
  const cols: Column<AiPriority>[] = [
    { key: "rank", header: "#", width: 44, render: (r) => <span className="muted mono small">{rows.indexOf(r) + 1}</span> },
    { key: "ip", header: "Asset", sort: (r) => r.ip, render: (r) => <span className="ea-cell2"><span className="mono small strong">{r.ip}</span><span className="s ellipsis">{r.hostname || r.org || "—"}</span></span> },
    { key: "score", header: "Score", width: 120, sort: (r) => r.score, render: (r) => <RiskBarV v={r.score} w={56} /> },
    { key: "why", header: "Why it ranks", render: (r) => <span className="ea-chiprow">{(r.drivers ?? []).map((x) => <span key={x} className="ea-chip" title={x}>{x}</span>)}</span> },
    { key: "sev", header: "Worst", width: 96, sort: (r) => ["info", "low", "medium", "high", "critical"].indexOf(r.max_severity ?? "info"), render: (r) => (r.max_severity ? <Sev s={asSev(r.max_severity)} /> : <span className="faint">—</span>) },
    { key: "kev", header: "KEV", width: 60, sort: (r) => Number(r.kev), render: (r) => (r.kev ? <Kev /> : <span className="faint">—</span>) },
    { key: "epss", header: "EPSS", width: 64, sort: (r) => r.epss, render: (r) => <Epss v={r.epss} /> },
    { key: "ports", header: "Open", width: 64, align: "right", sort: (r) => r.open_ports, render: (r) => fmtN(r.open_ports) },
    { key: "risky", header: "Risky", width: 64, align: "right", sort: (r) => r.risky_ports, render: (r) => <span style={{ color: r.risky_ports ? "var(--high)" : undefined }}>{fmtN(r.risky_ports)}</span> },
  ];
  const counts = { kev: rows.filter((r) => r.kev).length, critical: rows.filter((r) => r.max_severity === "critical").length, high: rows.filter((r) => r.max_severity === "high").length };
  return (
    <div className="ea-dash">
      <div className="callout info small">Each live host gets an explainable 0 to 100 exploitability score: worst open severity, CVSS, KEV listing, EPSS, the riskiest open service, how many ports are open, internet reachability and a missing reverse DNS name. The reasons show the three biggest contributions.</div>
      {remote && srv.error && <ErrNote error={srv.error} onRetry={srv.reload} />}
      <DataTable<AiPriority>
        rows={shown} columns={cols} rowKey={(r) => r.ip} onRowClick={(r) => openIp(r.ip, ea)} pageSize={50} dense
        toolbar={<div className="ea-filters" style={{ width: "100%" }}>
          <SearchInput value={q} onChange={setQ} placeholder="Search IP, name or reason" style={{ width: 260 }} />
          {([["", `All · ${rows.length}`], ["kev", `KEV · ${counts.kev}`], ["critical", `Critical · ${counts.critical}`], ["high", `High · ${counts.high}`]] as const).map(([v, l]) => (
            <button key={v || "all"} className={`fchip${sev === v ? " active" : ""}`} onClick={() => setSev(v)}>{l}</button>
          ))}
          <span className="spacer" />
          <CopyMenu what="assets" rows={() => shown.map((r, i) => ({ rank: i + 1, ip: r.ip, hostname: r.hostname, org: r.org, score: r.score, worst: r.max_severity ?? "", kev: r.kev ? "yes" : "no", epss: r.epss, open_ports: r.open_ports, risky_ports: r.risky_ports, reasons: (r.drivers ?? []).join("; ") }))} />
        </div>}
        empty={<div className="ea-empty-sm">{remote && srv.loading ? "Loading…" : rows.length ? "No asset matches." : "No live host to rank yet."}</div>}
      />
    </div>
  );
}

/* ---------------------------------------------------------------- generated insights */
function AiInsightsTab() {
  const ea = useEa();
  const nav = useNavigate();
  const remote = ea.mode === "remote";
  const srv = useEaGet<{ rows?: AiInsight[] }>("/ai/insights");
  const rows = useMemo(() => (remote ? (srv.data?.rows ?? []) : demoInsights(ea)), [remote, srv.data, ea]);
  let body: ReactNode;
  if (remote && srv.loading && !srv.data) body = <Card><PageLoading label="Reading the surface…" /></Card>;
  else if (!rows.length) body = <Card><div className="ea-empty-big"><Icon name="sparkle" size={26} /><h3>No insights yet</h3><p className="muted">Insights appear when a scan finds something worth acting on. Every number comes from a real query, so an empty surface gives no card.</p></div></Card>;
  else body = (
    <div className="ea-insgrid">
      {rows.map((it, i) => {
        const s = asSev(it.severity);
        return (
          <button key={`${it.title}-${i}`} className="ea-ins" style={{ borderLeftColor: SEV_VAR[s] }} onClick={() => nav(insightLink(it.href))}>
            <span className="h"><Sev s={s} /><span className="t" title={it.title}>{it.title}</span>{it.metric ? <span className="m" style={{ color: SEV_VAR[s] }}>{fmtN(it.metric)}</span> : null}</span>
            <span className="b">{it.body}</span>
          </button>
        );
      })}
    </div>
  );
  return (
    <div className="ea-dash">
      <div className="row wrap" style={{ gap: 8 }}>
        <span className="small muted grow">Generated from the current scan data, most severe first. Click a card to open the matching list.</span>
        <button className="btn sm" onClick={() => nav("/easm/anomalies")}><Icon name="activity" size={13} />Anomalies</button>
        <button className="btn sm" onClick={() => nav("/easm/ai")}><Icon name="sparkle" size={13} />Ask the surface</button>
      </div>
      {remote && srv.error && <ErrNote error={srv.error} onRetry={srv.reload} />}
      {body}
    </div>
  );
}
