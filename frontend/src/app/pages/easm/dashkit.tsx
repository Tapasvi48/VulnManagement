/**
 * Shared pieces for the External ASM dashboards (Overview, Insights, Anomalies, AI center, Graph):
 * server response types for the aggregate routes, a one-shot GET hook, the KPI stat tile and a few
 * demo-mode equivalents of the server's analytics so both modes render through the same components.
 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { cx } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { easmFetch } from "../../live/easm";
import { hostIdFor, isOpen, daysLeft, SEV_RANK, type EaSev } from "../../data/easm";
import { openEntity, agoShort, dateTime, fmtN } from "./common";
import { useEaMode, type Ea } from "./store";
import "./css/dash.css";

/* ---------------------------------------------------------------- server shapes (backend/app/easm/server.py, ml.py) */
export interface EvCounts { active?: number; passive?: number; unverified?: number }
export interface SrvSurface { targets?: number; hosts?: number; open_ports?: number; vulns?: number }
export interface SrvScanRow { id: number; target_id?: number | null; scope?: string; kind?: string; profile?: string; status?: string; started_at?: string; finished_at?: string | null; ips_total?: number; ips_up?: number; ports_found?: number; vulns_found?: number; changes?: number; message?: string; trigger?: string }
export interface SrvQueueTarget { id: number; label: string; value: string; profile?: string; enabled?: number; schedule_minutes?: number; last_scan_at?: string | null; last_scan_status?: string | null; last_scan_id?: number | null; status: string; phase?: string; recurring?: boolean; overall?: number }
export interface SrvOverview {
  targets?: { n?: number | null; enabled?: number | null };
  hosts_up?: number; open_ports?: number; risky_ports?: number; web?: number; alerts_open?: number; changes_7d?: number; scanning?: boolean;
  vulns?: { total?: number | null; confirmed?: number | null; critical?: number | null; high?: number | null; medium?: number | null; low?: number | null; info?: number | null; kev?: number | null };
  evidence?: { ports?: EvCounts; vulns?: EvCounts; web?: EvCounts; hosts?: EvCounts };
  tls_stats?: { expired?: number; month?: number; quarter?: number; healthy?: number; total?: number };
  by_target?: { label: string; value: string; hosts: number; top_risk: number; ports: number }[];
  by_asn?: { asn: string; holder: string; hosts: number; top_risk: number; ports: number }[];
  by_owner?: { org: string; country: string; hosts: number; top_risk: number }[];
  categories?: { category: string; n: number }[];
  top_cves?: { vuln_id: string; name: string; severity: string; cvss: number | null; kev: number; epss: number | null; hosts: number }[];
  tls_grades?: { grade: string; n: number }[];
  telecom?: { exposures?: number | null; hosts?: number | null; critical?: number | null };
  assets?: { assets?: number; domains?: number; exposed_ips?: number; apis?: number; web?: number; shadow_it?: number | null; identities?: number };
  posture?: { score?: number; trend?: "improving" | "degrading" | "flat" | string };
  critical_feed?: { ip: string; port: number | null; name: string; severity: string; category: string; kev: number; first_seen: string }[];
  delta?: { new_ports?: number; new_vulns?: number; new_hosts?: number; closed_ports?: number; changes_7d?: number };
  surfaces?: { external?: SrvSurface; internal?: SrvSurface };
  edr?: { configured?: boolean; total?: number; protected?: number; missing?: number };
  scan_queue?: { targets?: SrvQueueTarget[]; counts?: Partial<Record<"running" | "pending" | "scheduled" | "idle" | "blocked", number>> };
  last_scan?: SrvScanRow | null;
  top_risky?: { ip: string; port: number; proto: string; service: string; product: string; version: string; risk: number }[];
  port_dist?: { port: number; service: string; n: number }[];
  scan_history?: { id: number; started_at: string; ips_up: number; ports_found: number; vulns_found: number; changes: number; status: string }[];
}
export interface Series { labels: string[]; values: number[] }
export interface SrvDashboards {
  summary?: { external_ips?: number; network_services?: number; certs?: number; domains?: number; subdomains?: number; trend_network_services?: Series };
  vuln?: { total_cves?: number; kev?: number; non_std?: number; critical_services?: { name: string; id: string; cvss: number }[]; trend_cves?: Series };
  risky?: { total?: number; non_ssh?: number; by_port?: { port: number; n: number }[]; database?: number; rdp?: number; trend?: Series };
  applications?: { versions?: { name: string; n: number }[]; providers?: { name: string; n: number }[]; server_types?: { name: string; n: number }[]; version_series?: Record<string, { label: string; n: number }[]> };
  generated_at?: string;
}
export interface SrvCoverage { rows?: Record<string, { total: number; completeness: number; correlation: number; note?: string }> }
export interface SrvContext { connected?: boolean; file?: string; tables?: string[]; counts?: Record<string, Record<string, number | null> | undefined> }
export interface AiPriority { ip: string; hostname: string; org: string; score: number; drivers: string[]; max_severity: string | null; kev: boolean; epss: number; open_ports: number; risky_ports: number }
export interface AiInsight { title: string; body: string; severity: string; metric: number; href: string }
export interface AiAnomaly {
  window_days?: number; total_changes?: number; unique_ips?: number; mean?: number; stdev?: number; threshold?: number; z_threshold?: number;
  anomalies?: { ip: string; count: number; z: number; sample_kinds: string[] }[];
  burst_days?: { day: string; count: number }[];
  severity_mix?: Record<string, number>;
  error?: string;
}
export interface AiSummary { headline?: string; risk_level?: string; score?: number; top_priorities?: AiPriority[]; insight_count?: number; open_vulns?: number; kev_count?: number; exposed_assets?: number; trending_up?: boolean; error?: string }
export interface AiFilters { severities?: string[]; kev?: boolean; ports?: number[]; category?: string | null; term?: string; raw?: string; exposed?: boolean; no_endpoint?: boolean; expiring?: boolean; risky?: boolean; admin?: boolean }
export interface AiQueryRow { id: number | string; ip: string; port: number | null; vuln_id: string; name: string; severity: string; cvss: number | null; epss: number | null; kev: number | boolean; category: string | null; status: string; hostname?: string | null; org?: string | null; host_risk?: number | null; findingId?: string }
export interface AiQuery { filters?: AiFilters; count?: number; rows?: AiQueryRow[]; error?: string }
export interface SrvGraph { targets?: { id: number; label: string; value: string; kind: string; host_count: number }[]; hosts?: { ip: string; target_id: number; risk: number; open_ports: number; hostname: string; svc: string; telco: boolean }[]; total_hosts?: number; shown?: number }

/* ---------------------------------------------------------------- one-shot GET against /api/easm */
export interface Got<T> { data?: T; loading: boolean; error?: string; at?: string; reload: () => void; enabled: boolean }
/**
 * GET `path` once in remote mode (and again on reload / every `pollSec`). In demo mode nothing is fetched and `enabled` is false.
 * A route that answers 200 with an `error` key (the AI routes do that) still sets `error`, with the data kept.
 */
export function useEaGet<T>(path: string | null, opts: { pollSec?: number } = {}): Got<T> {
  const mode = useEaMode();
  const enabled = mode === "remote" && !!path;
  const [st, setSt] = useState<{ data?: T; loading: boolean; error?: string; at?: string; key?: string }>({ loading: enabled });
  const seq = useRef(0);
  const load = useCallback(async (background: boolean) => {
    if (!enabled || !path) return;
    const my = ++seq.current;
    setSt((s) => ({ ...s, loading: true, key: path }));
    const r = await easmFetch<T>(path, { background });
    if (my !== seq.current) return;
    const errField = r.ok && r.data && typeof r.data === "object" && "error" in (r.data as object) ? String((r.data as { error?: unknown }).error ?? "") || undefined : undefined;
    setSt({ data: r.ok ? r.data : undefined, loading: false, error: r.ok ? errField : (r.error || `HTTP ${r.status}`), at: new Date().toISOString(), key: path });
  }, [enabled, path]);
  useEffect(() => {
    if (!enabled) { seq.current++; setSt({ loading: false }); return; }
    void load(false);
    if (!opts.pollSec) return;
    const t = setInterval(() => { if (document.visibilityState !== "hidden") void load(true); }, opts.pollSec * 1000);
    return () => { clearInterval(t); seq.current++; };
  }, [enabled, load, opts.pollSec]);
  const fresh = st.key === path;
  return { data: fresh ? st.data : undefined, loading: enabled && (st.loading || !fresh), error: fresh ? st.error : undefined, at: st.at, reload: () => void load(false), enabled };
}

/* ---------------------------------------------------------------- stat tiles */
export type Tone = "crit" | "high" | "med" | "ok" | "accent" | undefined;
export function EaStat({ label, value, sub, icon, tone, onClick, active, delta, title }: { label: ReactNode; value: ReactNode; sub?: ReactNode; icon?: string; tone?: Tone; onClick?: () => void; active?: boolean; delta?: { n: number; good?: "up" | "down"; label?: string }; title?: string }) {
  const Tag = onClick ? "button" : "div";
  const dGood = delta ? (delta.good === "up" ? delta.n > 0 : delta.n < 0) : false;
  return (
    <Tag className={cx("ea-stat", tone && `t-${tone}`, onClick && "click", active && "on")} onClick={onClick} title={title} aria-pressed={onClick && active !== undefined ? active : undefined}>
      <span className="ea-stat-top">{icon && <span className="ea-stat-ic"><Icon name={icon} size={14} /></span>}<span className="ea-stat-l">{label}</span></span>
      <span className="ea-stat-v">{value}</span>
      {(sub || delta) && (
        <span className="ea-stat-s">
          {delta && delta.n !== 0 && <span className={cx("ea-delta", dGood ? "good" : "bad")}>{delta.n > 0 ? "+" : "−"}{fmtN(Math.abs(delta.n))}{delta.label ? ` ${delta.label}` : ""}</span>}
          {delta && delta.n === 0 && <span className="ea-delta">no change{delta.label ? ` ${delta.label}` : ""}</span>}
          {sub && <span className="ellipsis">{sub}</span>}
        </span>
      )}
    </Tag>
  );
}
export function EaStatStrip({ children, cols }: { children: ReactNode; cols?: number }) {
  return <div className="ea-stats" style={cols ? { gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` } : undefined}>{children}</div>;
}
/** A titled panel (lighter than kit Card) with an optional link at the right of its head. */
export function Panel({ title, sub, actions, children, className, pad = true }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean }) {
  return (
    <section className={cx("card ea-panel", className)}>
      <div className="ea-panel-h"><div className="col minw0 grow" style={{ gap: 2 }}><h3 className="ellipsis">{title}</h3>{sub && <span className="xs muted ellipsis">{sub}</span>}</div>{actions}</div>
      <div className={cx("ea-panel-b", !pad && "flush")}>{children}</div>
    </section>
  );
}
export function Updated({ at, onReload, loading }: { at?: string; onReload?: () => void; loading?: boolean }) {
  return (
    <span className="row xs muted" style={{ gap: 6 }}>
      {at && <span title={dateTime(at)}>Updated {agoShort(at)}</span>}
      {onReload && <button className="icon-btn sm" onClick={onReload} disabled={loading} aria-label="Reload" title="Reload"><Icon name="refresh" size={13} /></button>}
    </span>
  );
}
export function ErrNote({ error, onRetry }: { error?: string; onRetry?: () => void }) {
  if (!error) return null;
  return (
    <div className="callout warn small row" style={{ gap: 8 }}>
      <Icon name="alert" size={14} /><span className="grow">The server did not answer this part ({error}).</span>
      {onRetry && <button className="btn sm" onClick={onRetry}>Retry</button>}
    </div>
  );
}
export function DemoNote({ children }: { children?: ReactNode }) {
  return <div className="xs faint ea-demo-note"><Icon name="info" size={12} />{children ?? "Sample data. This view reads the server's analytics when the console backend is connected."}</div>;
}

/* ---------------------------------------------------------------- small helpers */
export const n0 = (v: number | null | undefined) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
export const SEV_LIST: EaSev[] = ["critical", "high", "medium", "low", "info"];
export const asSev = (s?: string | null): EaSev => (SEV_LIST.includes(String(s ?? "").toLowerCase() as EaSev) ? (String(s).toLowerCase() as EaSev) : "info");
export const SEV_VAR: Record<EaSev, string> = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)", info: "var(--ink-4)" };
/** Risk 0-100, higher is worse. */
export const riskColor = (v: number) => (v >= 80 ? "var(--crit)" : v >= 60 ? "var(--high)" : v >= 35 ? "var(--med)" : "var(--low)");
export const riskGrade = (v: number) => (v <= 10 ? "A" : v <= 25 ? "B" : v <= 45 ? "C" : v <= 65 ? "D" : "F");
export const riskLevel = (v: number) => (v < 25 ? "Low" : v < 50 ? "Moderate" : v < 75 ? "High" : "Critical");
/** Open the IP drawer for an address (remote host ids are derived from the IP). */
export function openIp(ip: string, ea?: Ea) {
  const h = ea?.hosts.find((x) => x.ip === ip);
  openEntity("ip", h?.id ?? hostIdFor(ip));
}
export function RiskBarV({ v, w = 70 }: { v: number; w?: number }) {
  const c = riskColor(v);
  return <span className="ea-rbar" title={`Risk ${v}/100`}><span className="m" style={{ width: w }}><span style={{ width: `${Math.max(2, Math.min(100, v))}%`, background: c }} /></span><span className="v" style={{ color: c }}>{v}</span></span>;
}
export function Ago({ at }: { at?: string | null }) { return <span title={at ? dateTime(at) : undefined}>{agoShort(at ?? undefined)}</span>; }
/** "M/D" labels from _daily_series → "Mar 4". */
export function dayLabel(l: string) {
  const p = l.split("/");
  if (p.length !== 2) return l;
  const d = new Date(2000, Number(p[0]) - 1, Number(p[1]));
  return Number.isNaN(d.getTime()) ? l : d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}
/** Insight `href` (the standalone UI's hash routes) → a console page. */
export function insightLink(href: string) {
  const h = href.replace(/^#/, "");
  const MAP: Record<string, string> = { qservices: "/easm/assets?type=service&risky=1", vulns: "/easm/exposures", hosts: "/easm/assets?type=ip", telecom: "/easm/exposures?tab=telecom", assetgraph: "/easm/graph", changes: "/easm/changes", web: "/easm/assets?type=certificate&expiry=expired,30", certificates: "/easm/assets?type=certificate" };
  return MAP[h] ?? "/easm/insights";
}

/* ---------------------------------------------------------------- demo-mode equivalents of the server analytics */
const DB_PORTS = [3306, 1433, 5432, 1521, 6379, 27017, 11211, 9200, 3389, 5900, 23];
function dailySeries(dates: string[], days = 30): Series {
  const counts = new Map<string, number>();
  for (const d of dates) { const k = (d || "").slice(0, 10); if (k) counts.set(k, (counts.get(k) ?? 0) + 1); }
  const labels: string[] = [], values: number[] = [];
  let run = 0;
  const base = Date.now() - (days - 1) * 864e5;
  // like the server's _daily_series: a running total of rows first seen inside the window (starts at 0)
  for (let i = 0; i < days; i++) {
    const day = new Date(base + i * 864e5).toISOString().slice(0, 10);
    run += counts.get(day) ?? 0;
    labels.push(`${Number(day.slice(5, 7))}/${Number(day.slice(8, 10))}`);
    values.push(run);
  }
  return { labels, values };
}
export function demoDashboards(ea: Ea): SrvDashboards {
  const open = ea.ports.filter((p) => p.state === "open");
  const fo = ea.findings.filter(isOpen);
  const cves = fo.filter((f) => /^CVE-/i.test(f.vulnId));
  const risky = open.filter((p) => p.risk >= 75);
  const crit = new Map<string, { name: string; id: string; cvss: number }>();
  for (const f of fo.filter((x) => x.severity === "critical")) {
    const k = `${f.ip}-${f.port ?? ""}-${f.vulnId}`;
    const prev = crit.get(k);
    if (!prev || prev.cvss < f.cvss) crit.set(k, { name: `${f.ip}${f.port != null ? `-${f.port}` : ""}`, id: f.vulnId, cvss: f.cvss });
  }
  const byPort = new Map<number, number>(); risky.forEach((p) => byPort.set(p.port, (byPort.get(p.port) ?? 0) + 1));
  const servers = new Map<string, { n: number; versions: Map<string, number> }>();
  for (const w of ea.web) {
    if (!w.server) continue;
    const [head, tail = ""] = w.server.split("/");
    const low = head.toLowerCase();
    const name = /nginx/.test(low) ? "nginx" : /apache/.test(low) ? "Apache httpd" : /iis/.test(low) ? "Microsoft IIS httpd" : head.trim();
    const e = servers.get(name) ?? { n: 0, versions: new Map() };
    e.n++;
    const ver = tail.split(" ")[0].replace(/^[vV]/, "");
    if (ver) e.versions.set(ver, (e.versions.get(ver) ?? 0) + 1);
    servers.set(name, e);
  }
  const vs = (name: string) => [...(servers.get(name)?.versions ?? new Map<string, number>()).entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([label, n]) => ({ label, n }));
  const prov = new Map<string, number>(); ea.hosts.forEach((h) => { const k = h.asnHolder || h.org; if (k) prov.set(k, (prov.get(k) ?? 0) + 1); });
  return {
    summary: { external_ips: ea.hosts.filter((h) => h.up).length, network_services: open.length, certs: ea.certs.length, domains: ea.domains.length, subdomains: ea.subdomains.length, trend_network_services: dailySeries(open.map((p) => p.firstSeen)) },
    vuln: { total_cves: cves.length, kev: fo.filter((f) => f.kev).length, non_std: cves.filter((f) => f.port != null && f.port !== 80 && f.port !== 443).length, critical_services: [...crit.values()].sort((a, b) => b.cvss - a.cvss).slice(0, 10), trend_cves: dailySeries(ea.findings.map((f) => f.firstSeen)) },
    risky: { total: risky.length, non_ssh: risky.filter((p) => p.port !== 22).length, by_port: [...byPort.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([port, n]) => ({ port, n })), database: open.filter((p) => DB_PORTS.slice(0, 8).includes(p.port) || /mysql|mssql|postgres|oracle|redis|mongo|memcache/i.test(p.service)).length, rdp: open.filter((p) => [3389, 6000, 5900].includes(p.port) || p.service === "rdp").length, trend: dailySeries(open.map((p) => p.firstSeen)) },
    applications: {
      versions: [["nginx", "nginx"], ["apache", "Apache httpd"], ["iis", "Microsoft IIS httpd"]].map(([k, n]) => ({ name: k, n: servers.get(n)?.n ?? 0 })),
      providers: [...prov.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([name, n]) => ({ name, n })),
      server_types: [...servers.entries()].sort((a, b) => b[1].n - a[1].n).slice(0, 10).map(([name, e]) => ({ name, n: e.n })),
      version_series: { nginx: vs("nginx"), apache: vs("Apache httpd"), iis: vs("Microsoft IIS httpd") },
    },
    generated_at: new Date().toISOString(),
  };
}
const RANK_W: Record<EaSev, number> = { critical: 40, high: 25, medium: 12, low: 5, info: 2 };
const isPrivate = (ip: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.)/.test(ip);
/** The server's explainable asset priority (ml.asset_priority), computed over the demo inventory. */
export function demoPriorities(ea: Ea, limit = 25): AiPriority[] {
  const out: AiPriority[] = [];
  for (const h of ea.hosts.filter((x) => x.up)) {
    const fs = ea.findings.filter((f) => f.hostId === h.id && isOpen(f));
    const ps = ea.ports.filter((p) => p.hostId === h.id && p.state === "open");
    const feat: [number, string][] = [];
    let sev: EaSev | null = null;
    if (fs.length) {
      sev = fs.reduce<EaSev>((m, f) => (SEV_RANK[f.severity] > SEV_RANK[m] ? f.severity : m), "info");
      feat.push([RANK_W[sev], `${sev[0].toUpperCase()}${sev.slice(1)}-severity finding`]);
      const cv = Math.max(0, ...fs.map((f) => f.cvss));
      if (cv > 0) feat.push([(cv / 10) * 15, `CVSS ${cv.toFixed(1)}`]);
      if (fs.some((f) => f.kev)) feat.push([15, "Known Exploited (KEV)"]);
      const ep = Math.max(0, ...fs.map((f) => f.epss));
      if (ep > 0) feat.push([ep * 15, `EPSS ${ep.toFixed(2)}`]);
    }
    const maxRisk = Math.max(0, ...ps.map((p) => p.risk));
    if (maxRisk > 0) feat.push([Math.min(20, maxRisk / 5), `risky exposed service (risk ${maxRisk})`]);
    if (ps.length) feat.push([Math.min(8, ps.length), `${ps.length} open port${ps.length === 1 ? "" : "s"}`]);
    if (!isPrivate(h.ip)) feat.push([6, "internet-reachable (public IP)"]);
    if (!h.hostname.trim()) feat.push([4, "no endpoint identity / reverse DNS"]);
    const score = Math.max(0, Math.min(100, Math.round(feat.reduce((s, x) => s + x[0], 0))));
    out.push({ ip: h.ip, hostname: h.hostname, org: h.org, score, drivers: [...feat].sort((a, b) => b[0] - a[0]).slice(0, 3).map(([p, l]) => `${l} (+${Math.round(p * 10) / 10})`), max_severity: sev, kev: fs.some((f) => f.kev), epss: Math.max(0, ...fs.map((f) => f.epss)), open_ports: ps.length, risky_ports: ps.filter((p) => p.risk >= 75).length });
  }
  return out.sort((a, b) => b.score - a.score || b.open_ports - a.open_ports || a.ip.localeCompare(b.ip)).slice(0, limit);
}
/** ml.insights over the demo inventory: only cards whose number is above zero. */
export function demoInsights(ea: Ea): AiInsight[] {
  const cards: AiInsight[] = [];
  const pub = new Set(ea.hosts.filter((h) => h.up && !isPrivate(h.ip)).map((h) => h.id));
  const open = ea.ports.filter((p) => p.state === "open");
  const db = open.filter((p) => DB_PORTS.includes(p.port) && pub.has(p.hostId));
  if (db.length) cards.push({ title: "Datastores exposed to the internet", body: `${db.length} open endpoint${db.length === 1 ? "" : "s"} on database or remote-access ports (${[...new Set(db.map((p) => p.port))].sort((a, b) => a - b).join(", ")}) sit on public IPs.`, severity: "critical", metric: db.length, href: "#qservices" });
  const risky = open.filter((p) => p.risk >= 80).length;
  if (risky) cards.push({ title: "High-risk services facing the internet", body: `${risky} open service${risky === 1 ? "" : "s"} scored 80 or more. Each is a candidate for firewalling or removal.`, severity: "high", metric: risky, href: "#qservices" });
  const fo = ea.findings.filter(isOpen);
  const kev = fo.filter((f) => f.kev);
  if (kev.length) cards.push({ title: "Known-exploited vulnerabilities are open", body: `${kev.length} KEV finding${kev.length === 1 ? "" : "s"} across ${new Set(kev.map((f) => f.ip)).size} host(s). Patch these first.`, severity: "critical", metric: kev.length, href: "#vulns" });
  const hi = fo.filter((f) => f.severity === "critical" || f.severity === "high").length;
  if (hi) cards.push({ title: "Critical and high findings unresolved", body: `${hi} critical or high finding${hi === 1 ? "" : "s"} still open on the external attack surface.`, severity: "high", metric: hi, href: "#vulns" });
  const noName = ea.hosts.filter((h) => h.up && !h.hostname).length;
  if (noName) cards.push({ title: "Hosts with no endpoint identity", body: `${noName} live host${noName === 1 ? "" : "s"} have no reverse DNS name, so drift on them goes unnoticed.`, severity: "medium", metric: noName, href: "#hosts" });
  const tel = fo.filter((f) => f.telco);
  if (tel.length) cards.push({ title: "Telecom and signalling exposure", body: `${tel.length} telecom-protocol finding${tel.length === 1 ? "" : "s"} on ${new Set(tel.map((f) => f.ip)).size} host(s). These services must not face the internet.`, severity: "critical", metric: tel.length, href: "#telecom" });
  const top = demoPriorities(ea, 1)[0];
  if (top) cards.push({ title: "Most exploitable asset", body: `${top.ip} scores ${top.score}/100, driven by ${top.drivers[0] ?? "combined exposure"}. Start the remediation queue here.`, severity: top.score >= 60 ? "high" : "medium", metric: top.score, href: "#assetgraph" });
  const wk = Date.now() - 7 * 864e5;
  const newp = ea.changes.filter((c) => c.kind === "new_port" && new Date(c.at).getTime() >= wk).length;
  if (newp) cards.push({ title: "Surface drift: new ports", body: `${newp} new port${newp === 1 ? "" : "s"} opened in the last 7 days. Confirm which are expected, then baseline or close them.`, severity: "medium", metric: newp, href: "#changes" });
  const exp = ea.certs.filter((c) => daysLeft(c.notAfter) <= 30).length;
  if (exp) cards.push({ title: "Certificates expiring soon", body: `${exp} TLS certificate${exp === 1 ? "" : "s"} expire within 30 days or have expired.`, severity: exp >= 3 ? "high" : "medium", metric: exp, href: "#web" });
  const order: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  return cards.sort((a, b) => (order[b.severity] ?? 0) - (order[a.severity] ?? 0) || b.metric - a.metric).slice(0, 10);
}
/** ml.anomaly over the demo change stream (14 days; IP flagged above mean + 1.5 sd, burst day above mean + 2 sd). */
export function demoAnomaly(ea: Ea): AiAnomaly {
  const window = 14, cut = Date.now() - window * 864e5;
  const rows = ea.changes.filter((c) => new Date(c.at).getTime() >= cut);
  const perIp = new Map<string, number>(), perDay = new Map<string, number>(), sevMix: Record<string, number> = {}, kinds = new Map<string, Map<string, number>>();
  for (const r of rows) {
    perIp.set(r.ip, (perIp.get(r.ip) ?? 0) + 1);
    const d = r.at.slice(0, 10); perDay.set(d, (perDay.get(d) ?? 0) + 1);
    sevMix[r.severity] = (sevMix[r.severity] ?? 0) + 1;
    const k = kinds.get(r.ip) ?? new Map<string, number>(); k.set(r.kind, (k.get(r.kind) ?? 0) + 1); kinds.set(r.ip, k);
  }
  const ms = (v: number[]) => { if (!v.length) return [0, 0]; const m = v.reduce((s, x) => s + x, 0) / v.length; return [m, Math.sqrt(v.reduce((s, x) => s + (x - m) ** 2, 0) / v.length)]; };
  const [mean, sd] = ms([...perIp.values()]);
  const thr = mean + 1.5 * sd;
  const anomalies = [...perIp.entries()].filter(([, c]) => sd > 0 && c > thr).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([ip, c]) => ({ ip, count: c, z: Math.round(((c - mean) / sd) * 100) / 100, sample_kinds: [...(kinds.get(ip) ?? new Map()).entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k]) => k) }));
  const [dm, dsd] = ms([...perDay.values()]);
  const burst = [...perDay.entries()].filter(([, c]) => dsd > 0 && c > dm + 2 * dsd).sort((a, b) => a[0].localeCompare(b[0])).map(([day, count]) => ({ day, count }));
  return { window_days: window, total_changes: rows.length, unique_ips: perIp.size, mean: Math.round(mean * 100) / 100, stdev: Math.round(sd * 100) / 100, threshold: Math.round(thr * 100) / 100, z_threshold: 1.5, anomalies, burst_days: burst, severity_mix: sevMix };
}
