import { useMemo, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { PageHeader, Card, PageLoading } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { eaLobs, isOpen, daysLeft, lobName, lobColor, type EaSev } from "../../data/easm";
import { reloadAll } from "../../live/easm";
import { SeriesChart, HBars } from "../insights/widgets";
import { EaFrame } from "./frame";
import { useEa, type Ea } from "./store";
import { Sev, Kev, Spark, fmtN, agoShort, dateTime, openEntity, cap } from "./common";
import {
  useEaGet, EaStat, EaStatStrip, Panel, Updated, ErrNote, DemoNote, RiskBarV, Ago, openIp, demoPriorities, demoDashboards, n0, asSev, SEV_LIST, SEV_VAR, riskColor, riskGrade, riskLevel,
  type SrvOverview, type SrvDashboards, type SrvCoverage, type SrvContext, type AiPriority, type AiSummary,
} from "./dashkit";

const KIND_LABEL: Record<string, string> = { new_port: "New port", closed_port: "Port closed", service_change: "Service changed", new_host: "New host", host_down: "Host down", new_vuln: "New exposure", fixed_vuln: "Fixed", cert_expiry: "Certificate", new_subdomain: "New sub-domain", new_cert: "New certificate" };
const SCAN_STATUS: Record<string, [string, string]> = { ok: ["Completed", "live"], completed: ["Completed", "live"], error: ["Failed", "bad"], failed: ["Failed", "bad"], running: ["Running", "info"], queued: ["Queued", "demo"], cancelled: ["Cancelled", ""] };
const WEEK = 7 * 864e5;
const recent = (iso?: string) => !!iso && Date.now() - new Date(iso).getTime() <= WEEK;
const isPrivate = (ip: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(ip);

/** Everything the page draws, from the server's aggregates (remote) or the sample inventory (demo). */
interface Model {
  risk: number; trend: "up" | "down" | "flat"; trendNote: string; headline?: string; history: number[];
  sev: Record<EaSev, number>; open: number; kev: number; confirmed?: number; risky: number; changes7: number; alertsOpen: number;
  certs: { expired: number; month: number; quarter: number; healthy: number; total: number };
  inv: { key: string; label: string; icon: string; value: number; fresh?: number; to: string }[];
  topCves: { id: string; name: string; sev: EaSev; cvss: number; kev: boolean; hosts: number }[];
  asn: { name: string; value: number; display?: string }[];
  telecom: number; shadow: number | null; identities: number;
  evidence?: SrvOverview["evidence"];
  scanning: boolean;
}

/** ml._posture_score over the sample inventory, so both modes show the same kind of number. */
function demoRisk(ea: Ea) {
  const fo = ea.findings.filter(isOpen);
  const crit = fo.filter((f) => f.severity === "critical").length, high = fo.filter((f) => f.severity === "high").length;
  const kev = fo.filter((f) => f.kev).length, risky = ea.ports.filter((p) => p.state === "open" && p.risk >= 80).length;
  const exposed = ea.hosts.filter((h) => h.up && !isPrivate(h.ip)).length;
  const s = Math.min(40, crit * 12 + high * 5 + Math.max(0, fo.length - crit - high)) + Math.min(20, kev * 10) + Math.min(20, risky * 4) + Math.min(20, exposed);
  return Math.max(0, Math.min(100, Math.round(s)));
}

function buildModel(ea: Ea, ov?: SrvOverview, dash?: SrvDashboards, ai?: AiSummary): Model {
  const fo = ea.findings.filter(isOpen);
  const openPorts = ea.ports.filter((p) => p.state === "open");
  const fresh = {
    ip: ea.hosts.filter((h) => recent(h.firstSeen)).length,
    sub: ea.subdomains.filter((s) => recent(s.firstSeen)).length,
    svc: openPorts.filter((p) => recent(p.firstSeen)).length,
    web: ea.web.filter((w) => recent(w.firstSeen)).length,
    cert: ea.certs.filter((c) => recent(c.notBefore)).length,
  };
  const S = (ov ? dash : demoDashboards(ea))?.summary ?? {};
  const inv: Model["inv"] = [
    { key: "domain", label: "Domains", icon: "globe", value: S.domains ?? ea.domains.length, to: "/easm/assets?type=domain" },
    { key: "subdomain", label: "Sub-domains", icon: "link", value: S.subdomains ?? ea.subdomains.length, fresh: fresh.sub, to: "/easm/assets?type=subdomain" },
    { key: "ip", label: "IP addresses", icon: "cpu", value: ov?.hosts_up ?? ea.hosts.filter((h) => h.up).length, fresh: ov?.delta?.new_hosts ?? fresh.ip, to: "/easm/assets?type=ip" },
    { key: "service", label: "Open services", icon: "plug", value: ov?.open_ports ?? openPorts.length, fresh: fresh.svc, to: "/easm/assets?type=service" },
    { key: "webapp", label: "Web apps", icon: "laptop", value: ov?.web ?? ea.web.length, fresh: fresh.web, to: "/easm/assets?type=webapp" },
    { key: "certificate", label: "Certificates", icon: "lock", value: S.certs ?? ea.certs.length, fresh: fresh.cert, to: "/easm/assets?type=certificate" },
    { key: "technology", label: "Technologies", icon: "package", value: ea.techs.length, to: "/easm/assets?type=technology" },
  ];
  if (ov) {
    const v = ov.vulns ?? {};
    const sev: Record<EaSev, number> = { critical: n0(v.critical), high: n0(v.high), medium: n0(v.medium), low: n0(v.low), info: n0(v.info) };
    const t = ov.tls_stats ?? {};
    const hist = [...(ov.scan_history ?? [])].reverse();
    const trend = ov.posture?.trend === "degrading" ? "up" : ov.posture?.trend === "improving" ? "down" : "flat";
    return {
      risk: n0(ov.posture?.score), trend, trendNote: trend === "up" ? "More findings than the previous scan" : trend === "down" ? "Fewer findings than the previous scan" : "Same as the previous scan",
      headline: ai?.headline, history: hist.map((h) => n0(h.vulns_found)),
      sev, open: n0(v.total), kev: n0(v.kev), confirmed: n0(v.confirmed), risky: n0(ov.risky_ports), changes7: n0(ov.changes_7d), alertsOpen: n0(ov.alerts_open),
      certs: { expired: n0(t.expired), month: n0(t.month), quarter: n0(t.quarter), healthy: n0(t.healthy), total: n0(t.total) },
      inv,
      topCves: (ov.top_cves ?? []).map((c) => ({ id: c.vuln_id, name: c.name, sev: asSev(c.severity), cvss: n0(c.cvss), kev: !!c.kev, hosts: n0(c.hosts) })),
      asn: (ov.by_asn ?? []).map((a) => ({ name: `${a.asn} ${a.holder}`, value: n0(a.hosts), display: `${fmtN(n0(a.hosts))} · max risk ${n0(a.top_risk)}` })),
      telecom: n0(ov.telecom?.exposures), shadow: ov.assets?.shadow_it ?? null, identities: n0(ov.assets?.identities),
      evidence: ov.evidence, scanning: !!ov.scanning,
    };
  }
  const sev: Record<EaSev, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  fo.forEach((f) => sev[f.severity]++);
  const certs = { expired: 0, month: 0, quarter: 0, healthy: 0, total: ea.certs.length };
  ea.certs.forEach((c) => { const dl = daysLeft(c.notAfter); certs[dl < 0 ? "expired" : dl <= 30 ? "month" : dl <= 90 ? "quarter" : "healthy"]++; });
  const cveMap = new Map<string, Model["topCves"][number] & { ips: Set<string> }>();
  fo.filter((f) => /^CVE-/i.test(f.vulnId)).forEach((f) => {
    const e = cveMap.get(f.vulnId) ?? { id: f.vulnId, name: f.name, sev: f.severity, cvss: f.cvss, kev: f.kev, hosts: 0, ips: new Set<string>() };
    e.ips.add(f.ip); e.hosts = e.ips.size; cveMap.set(f.vulnId, e);
  });
  const SR: Record<EaSev, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const asn = new Map<string, number>(); ea.hosts.forEach((h) => { const k = `${h.asn || "—"} ${h.asnHolder || h.org || "Unknown network"}`; asn.set(k, (asn.get(k) ?? 0) + 1); });
  const risk = demoRisk(ea);
  const daily = ea.daily;
  const prev = daily.length > 8 ? 100 - daily[daily.length - 8].score : 0;
  const nowR = daily.length ? 100 - daily[daily.length - 1].score : 0;
  const trend = daily.length <= 8 ? "flat" : nowR > prev + 1 ? "up" : nowR < prev - 1 ? "down" : "flat";
  return {
    risk, trend, trendNote: trend === "flat" ? "About the same as 7 days ago" : `${trend === "up" ? "Worse" : "Better"} than 7 days ago`,
    history: daily.slice(-30).map((x) => x.exposures),
    sev, open: fo.length, kev: fo.filter((f) => f.kev).length, risky: openPorts.filter((p) => p.risk >= 80).length,
    changes7: ea.changes.filter((c) => recent(c.at)).length, alertsOpen: ea.alerts.filter((a) => a.status === "open").length,
    certs, inv,
    topCves: [...cveMap.values()].sort((a, b) => Number(b.kev) - Number(a.kev) || SR[b.sev] - SR[a.sev] || b.cvss - a.cvss).slice(0, 8),
    asn: [...asn.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([name, value]) => ({ name, value })),
    telecom: fo.filter((f) => f.telco).length, shadow: ea.cloud.filter((c) => !c.sanctioned).length + ea.hosts.filter((h) => h.attribution === "unverified").length,
    identities: ea.identities.length, scanning: ea.scans.some((s) => s.status === "running" || s.status === "queued"),
  };
}

export function OverviewPage() {
  const ea = useEa();
  const nav = useNavigate();
  const ov = useEaGet<SrvOverview>("/overview", { pollSec: 45 });
  const dash = useEaGet<SrvDashboards>("/dashboards");
  const sum = useEaGet<AiSummary>("/ai/summary");
  const pri = useEaGet<{ rows?: AiPriority[] }>("/ai/priorities?limit=8");
  const cov = useEaGet<SrvCoverage>("/model/coverage");
  const ctx = useEaGet<SrvContext>("/context");
  const remote = ea.mode === "remote";
  const m = useMemo(() => buildModel(ea, remote ? ov.data : undefined, dash.data, sum.data), [ea, remote, ov.data, dash.data, sum.data]);
  const prios = useMemo(() => (remote ? (pri.data?.rows ?? []) : demoPriorities(ea, 8)), [remote, pri.data, ea]);
  const reloadEverything = () => { ov.reload(); dash.reload(); sum.reload(); pri.reload(); cov.reload(); ctx.reload(); reloadAll(); };

  const header = (
    <PageHeader title="Attack surface overview" crumbs={[{ label: "External ASM" }]} actions={<>
      {remote && <Updated at={ov.at} onReload={reloadEverything} loading={ov.loading} />}
      <button className="btn" onClick={() => nav("/easm/insights")}><Icon name="trending" size={14} />Insights</button>
      <button className="btn" onClick={() => nav("/easm/reports")}><Icon name="file" size={14} />Reports</button>
      <button className="btn primary" onClick={() => nav("/easm/scans?new=1")}><Icon name="play" size={14} />Run a scan</button>
    </>} />
  );
  if (remote && !ov.data && ov.loading) return <EaFrame wide>{header}<Card><PageLoading label="Loading the attack surface…" /></Card></EaFrame>;
  if (remote && !ov.data && ov.error) return (
    <EaFrame wide>{header}
      <Card><div className="ea-empty-big"><Icon name="alert" size={28} /><h3>External ASM did not answer</h3><p className="muted">{ov.error}</p><button className="btn primary" onClick={reloadEverything}><Icon name="refresh" size={14} />Retry</button></div></Card>
    </EaFrame>
  );
  const nothing = remote ? !n0(ov.data?.hosts_up) && !n0(ov.data?.targets?.n) : !ea.hosts.length && !ea.loading;
  if (nothing) return (
    <EaFrame wide>{header}
      <Card><div className="ea-empty-big"><Icon name="target" size={28} /><h3>No assets yet</h3><p className="muted">Add a seed (a domain, IP range, ASN or host) and run the first scan. Discovered assets, services and exposures appear here.</p><button className="btn primary" onClick={() => nav("/easm/discovery?new=1")}><Icon name="plus" size={14} />Add a seed</button></div></Card>
    </EaFrame>
  );
  const assetsTotal = m.inv.reduce((s, i) => s + (i.key === "technology" ? 0 : i.value), 0);
  const assetsFresh = m.inv.reduce((s, i) => s + (i.fresh ?? 0), 0);
  const ch = m.sev.critical + m.sev.high;
  const certsSoon = m.certs.expired + m.certs.month;
  const sevMax = Math.max(1, ...Object.values(m.sev));

  return (
    <EaFrame wide>
      {header}
      <div className="ea-dash">
        {!remote && <DemoNote />}
        <EaStatStrip>
          <EaStat icon="layers" label="Assets" value={fmtN(assetsTotal)} sub={`${fmtN(assetsFresh)} new in 7 days`} onClick={() => nav("/easm/assets")} tone="accent" />
          <EaStat icon="bug" label="Open exposures" value={fmtN(m.open)} sub={`${fmtN(ch)} critical or high`} tone={ch ? "high" : "ok"} onClick={() => nav("/easm/exposures")} />
          <EaStat icon="zap" label="Known exploited" value={fmtN(m.kev)} sub="Listed in CISA KEV" tone={m.kev ? "crit" : "ok"} onClick={() => nav("/easm/exposures?kev=1")} />
          <EaStat icon="plug" label="High-risk services" value={fmtN(m.risky)} sub="Risk 80 or more" tone={m.risky ? "high" : "ok"} onClick={() => nav("/easm/assets?type=service&risky=1")} />
          <EaStat icon="lock" label="Certificates ≤ 30 days" value={fmtN(certsSoon)} sub={`${fmtN(m.certs.expired)} already expired`} tone={m.certs.expired ? "crit" : certsSoon ? "med" : "ok"} onClick={() => nav("/easm/assets?type=certificate&expiry=expired,30")} />
          <EaStat icon="activity" label="Changes in 7 days" value={fmtN(m.changes7)} sub={`${fmtN(m.alertsOpen)} open alerts`} onClick={() => nav("/easm/changes")} />
        </EaStatStrip>

        <div className="ea-ovhero">
          <ScorePanel m={m} remote={remote} onExplain={() => nav("/easm/insights?tab=fix")} />
          <Panel title="Attack surface inventory" sub="Everything discovered, with what is new in the last 7 days" actions={<button className="btn sm ghost" onClick={() => nav("/easm/assets")}>Inventory</button>}>
            <div className="ea-inv">
              {m.inv.map((i) => (
                <button key={i.key} className="ea-inv-t" onClick={() => nav(i.to)}>
                  <span className="k"><Icon name={i.icon} size={13} />{i.label}</span>
                  <span className="v">{fmtN(i.value)}</span>
                  <span className="n">{i.fresh !== undefined ? (i.fresh ? <><b>+{fmtN(i.fresh)}</b> in 7 days</> : "nothing new in 7 days") : " "}</span>
                </button>
              ))}
              <button className="ea-inv-t" onClick={() => nav("/easm/shadow")}>
                <span className="k"><Icon name="eye" size={13} />Shadow IT</span>
                <span className="v">{m.shadow === null ? "—" : fmtN(m.shadow)}</span>
                <span className="n">{m.shadow === null ? "Connect the console inventory" : "Not in the asset inventory"}</span>
              </button>
            </div>
            {m.evidence && (
              <div className="ea-evid" style={{ padding: "12px 0 0" }}>
                <button onClick={() => nav("/easm/assets?type=service&evidence=active")} title="Services and findings an active scan measured"><Icon name="checkCircle" size={13} style={{ color: "var(--low)" }} />Measured by our scans · <b>{fmtN(n0(m.evidence.ports?.active))}</b> services · <b>{fmtN(n0(m.evidence.vulns?.active))}</b> findings</button>
                <button onClick={() => nav("/easm/assets?type=service&evidence=passive")} title="Only claimed by a third-party database, not confirmed"><Icon name="binoculars" size={13} style={{ color: "var(--info)" }} />Claimed by databases · <b>{fmtN(n0(m.evidence.ports?.passive))}</b> services · <b>{fmtN(n0(m.evidence.vulns?.passive))}</b> findings</button>
                <span className="muted">{fmtN(n0(m.evidence.hosts?.active))} hosts proved live · {fmtN(n0(m.evidence.hosts?.passive))} known only from databases</span>
              </div>
            )}
          </Panel>
        </div>

        <div className="ea-g2">
          <Panel title="Open exposures by severity" sub={m.confirmed !== undefined ? `${fmtN(m.open)} open, ${fmtN(m.confirmed)} confirmed by an active engine` : `${fmtN(m.open)} open`} actions={<button className="btn sm ghost" onClick={() => nav("/easm/exposures")}>Exposures</button>}>
            <div className="ea-sevrows">
              {SEV_LIST.map((s) => (
                <button key={s} className="ea-sevr" onClick={() => nav(`/easm/exposures?sev=${s}`)} title={`Show ${s} exposures`}>
                  <span className="l"><span className="ea-dot" style={{ background: SEV_VAR[s] }} />{s}</span>
                  <span className="tr"><span style={{ width: `${(m.sev[s] / sevMax) * 100}%`, background: SEV_VAR[s] }} /></span>
                  <span className="n">{fmtN(m.sev[s])}</span>
                </button>
              ))}
              <button className="ea-sevr" onClick={() => nav("/easm/exposures?kev=1")} title="Show known-exploited exposures">
                <span className="l"><Icon name="zap" size={12} style={{ color: "var(--crit)" }} />KEV</span>
                <span className="tr"><span style={{ width: `${(m.kev / sevMax) * 100}%`, background: "var(--crit)" }} /></span>
                <span className="n">{fmtN(m.kev)}</span>
              </button>
            </div>
            <div className="xs muted upper" style={{ margin: "16px 0 6px" }}>Most widespread CVEs</div>
            {m.topCves.length ? (
              <table className="ea-mtbl"><thead><tr><th>CVE</th><th>Severity</th><th className="r">CVSS</th><th className="r">Hosts</th></tr></thead>
                <tbody>{m.topCves.slice(0, 6).map((c) => (
                  <tr key={c.id} className="click" onClick={() => nav(`/easm/exposures?q=${encodeURIComponent(c.id)}`)} title={c.name}>
                    <td><span className="row" style={{ gap: 6 }}><span className="mono">{c.id}</span>{c.kev && <Kev />}</span></td>
                    <td><Sev s={c.sev} /></td><td className="r mono">{c.cvss ? c.cvss.toFixed(1) : "—"}</td><td className="r">{fmtN(c.hosts)}</td>
                  </tr>
                ))}</tbody></table>
            ) : <div className="ea-empty-sm">No CVE is open on the surface.</div>}
          </Panel>
          <Panel title="Top riskiest assets" sub="Ranked by exploitability: severity, KEV, EPSS, risky services and exposure" actions={<button className="btn sm ghost" onClick={() => nav("/easm/insights?tab=fix")}>What to fix first</button>} pad={false}>
            {remote && pri.error && !prios.length ? <div style={{ padding: "0 18px 16px" }}><ErrNote error={pri.error} onRetry={pri.reload} /></div>
              : remote && pri.loading && !prios.length ? <div className="ea-empty-sm">Loading…</div>
              : prios.length ? (
                <table className="ea-mtbl"><thead><tr><th style={{ paddingLeft: 18 }}>Asset</th><th>Score</th><th>Why</th><th>Exposure</th></tr></thead>
                  <tbody>{prios.map((p) => (
                    <tr key={p.ip} className="click" onClick={() => openIp(p.ip, ea)}>
                      <td style={{ paddingLeft: 18 }}><span className="col" style={{ gap: 1 }}><span className="mono strong">{p.ip}</span><span className="xs muted ellipsis" style={{ maxWidth: 180 }}>{p.hostname || p.org || "—"}</span></span></td>
                      <td><RiskBarV v={p.score} w={54} /></td>
                      <td><span className="ea-chiprow">{(p.drivers ?? []).slice(0, 2).map((d) => <span key={d} className="ea-chip" title={d}>{d.replace(/\s*\(\+[\d.]+\)$/, "")}</span>)}</span></td>
                      <td><span className="row" style={{ gap: 4, flexWrap: "nowrap" }}>{p.max_severity && <Sev s={asSev(p.max_severity)} />}{p.kev && <Kev />}<span className="xs muted nowrap">{p.open_ports} open</span></span></td>
                    </tr>
                  ))}</tbody></table>
              ) : <div className="ea-empty-sm">No live hosts to rank yet.</div>}
          </Panel>
        </div>

        <div className="ea-g3">
          <ChangesPanel ea={ea} />
          <CertPanel m={m} ea={ea} />
          <ScanPanel ea={ea} ov={remote ? ov.data : undefined} cov={remote ? cov.data : undefined} ctx={remote ? ctx.data : undefined} covErr={cov.error} />
        </div>

        <div className="ea-g21">
          <LobPanel ea={ea} />
          <Panel title="Other risks" sub="Signals outside the vulnerability list">
            <div className="ea-list">
              <RiskRow icon="link" label="Subdomain takeover candidates" n={ea.takeovers.filter((t) => t.state === "open").length} tone="high" onClick={() => nav("/easm/exposures?tab=takeover")} />
              <RiskRow icon="wifi" label="Telecom planes exposed" n={m.telecom} tone="crit" onClick={() => nav("/easm/exposures?tab=telecom")} />
              <RiskRow icon="key" label="Leaked credentials, not reset" n={ea.leaked.filter((l) => (l.status ?? "new") === "new").length} tone="high" onClick={() => nav("/easm/shadow?tab=leaked")} />
              <RiskRow icon="eye" label="Shadow IT and unreviewed finds" n={(m.shadow ?? 0) + ea.candidates.filter((c) => c.status === "pending").length} onClick={() => nav("/easm/shadow")} />
              <RiskRow icon="target" label="Attack paths" n={ea.paths.filter((p) => p.status !== "mitigated").length} tone="high" onClick={() => nav("/easm/redteam")} />
              <RiskRow icon="bell" label="Open alerts" n={m.alertsOpen} onClick={() => nav("/easm/alerts")} />
              <RiskRow icon="users" label="Identities found" n={m.identities} onClick={() => nav("/easm/shadow")} />
            </div>
          </Panel>
        </div>

        <div className="ea-g21">
          <Panel title={remote ? "Findings per scan" : "Exposure trend"} sub={remote ? "Open ports, findings and changes reported by the last scans" : "Open exposures, critical and known-exploited, per day"}>
            <TrendChart ea={ea} ov={remote ? ov.data : undefined} />
          </Panel>
          <Panel title="Hosting networks" sub="Live hosts by ASN">
            <HBars items={m.asn.slice(0, 8)} compact empty="No network data yet" />
          </Panel>
        </div>
      </div>
    </EaFrame>
  );
}

function ScorePanel({ m, remote, onExplain }: { m: Model; remote: boolean; onExplain: () => void }) {
  const col = riskColor(m.risk), g = riskGrade(m.risk);
  const size = 132, r = size / 2 - 10, c = 2 * Math.PI * r;
  return (
    <Panel title="Exposure risk" sub="0 to 100, higher means more exposed" actions={<button className="btn sm ghost" onClick={onExplain}>Explain</button>}>
      <div className="ea-score">
        <div className="ea-score-ring" style={{ width: size, height: size }}>
          <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`Risk ${m.risk} of 100`}>
            <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--surface-3)" strokeWidth={11} />
            <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={col} strokeWidth={11} strokeLinecap="round" strokeDasharray={`${(m.risk / 100) * c} ${c}`} transform={`rotate(-90 ${size / 2} ${size / 2})`} />
          </svg>
          <div className="c"><div><b style={{ color: col }}>{m.risk}</b><span>{riskLevel(m.risk)} risk</span></div></div>
        </div>
        <div className="col grow minw0" style={{ gap: 8 }}>
          <div className="row" style={{ gap: 10 }}>
            <span className="ea-grade" style={{ color: col }} title="Grade from the risk score: A is best">{g}</span>
            <span className={`ea-trend ${m.trend}`}><Icon name={m.trend === "flat" ? "minus" : "trending"} size={13} style={m.trend === "down" ? { transform: "scaleY(-1)" } : undefined} />{m.trend === "up" ? "Rising" : m.trend === "down" ? "Falling" : "Stable"}</span>
          </div>
          <div className="xs muted">{m.trendNote}</div>
          {m.headline && <div className="ea-headline">{m.headline}</div>}
          {m.history.length > 1 && <div title={remote ? "Findings reported per scan" : "Open exposures per day"}><Spark data={m.history} height={34} color={col} /></div>}
          {m.scanning && <span className="ea-pill live" style={{ alignSelf: "flex-start" }}><span className="ea-pulse" />Scan running</span>}
        </div>
      </div>
    </Panel>
  );
}

function RiskRow({ icon, label, n, tone, onClick }: { icon: string; label: string; n: number; tone?: "crit" | "high"; onClick: () => void }) {
  return (
    <button className="ea-li" onClick={onClick}>
      <Icon name={icon} size={14} style={{ color: n && tone ? `var(--${tone})` : "var(--ink-3)" }} />
      <span className="grow small ellipsis" style={{ textAlign: "left" }}>{label}</span>
      <span className="mono small strong" style={{ color: n && tone ? `var(--${tone})` : undefined }}>{fmtN(n)}</span>
      <Icon name="chevronRight" size={13} style={{ color: "var(--ink-4)" }} />
    </button>
  );
}

function ChangesPanel({ ea }: { ea: Ea }) {
  const nav = useNavigate();
  const rows = useMemo(() => ea.changes.filter((c) => recent(c.at)).sort((a, b) => b.at.localeCompare(a.at)), [ea.changes]);
  const newAssets = rows.filter((c) => c.kind === "new_host" || c.kind === "new_subdomain" || c.kind === "new_port" || c.kind === "new_cert").length;
  const coll = ea.colls.changes;
  return (
    <Panel title="Recent changes" sub={`${fmtN(rows.length)} in 7 days · ${fmtN(newAssets)} new assets or services`} actions={<button className="btn sm ghost" onClick={() => nav("/easm/changes")}>Timeline</button>}>
      <div className="ea-list">
        {rows.slice(0, 8).map((c) => (
          <button key={c.id} className="ea-li" onClick={() => (c.ip ? openIp(c.ip, ea) : nav("/easm/changes"))} title={dateTime(c.at)}>
            <span className="ea-dot" style={{ background: SEV_VAR[c.severity] }} />
            <span className="main" style={{ textAlign: "left" }}><span className="t1 small">{KIND_LABEL[c.kind] ?? cap(String(c.kind).replace(/_/g, " "))}</span><span className="t2 mono">{c.ip}{c.port ? `:${c.port}` : ""} · {c.detail}</span></span>
            <span className="xs muted nowrap">{agoShort(c.at)}</span>
          </button>
        ))}
        {!rows.length && <div className="ea-empty-sm">{coll.error ? `Changes did not load (${coll.error}).` : coll.loading ? "Loading…" : "No changes in the last 7 days."}</div>}
      </div>
    </Panel>
  );
}

function CertPanel({ m, ea }: { m: Model; ea: Ea }) {
  const nav = useNavigate();
  const soon = useMemo(() => ea.certs.map((c) => ({ c, d: daysLeft(c.notAfter) })).filter((x) => x.d <= 30).sort((a, b) => a.d - b.d).slice(0, 5), [ea.certs]);
  const buckets: [string, number, string, string][] = [["Expired", m.certs.expired, "var(--crit)", "expired"], ["≤ 30 days", m.certs.month, "var(--high)", "30"], ["31–90 days", m.certs.quarter, "var(--med)", "90"], ["Healthy", m.certs.healthy, "var(--low)", "later"]];
  return (
    <Panel title="Certificate expiry" sub={`${fmtN(m.certs.total)} TLS certificates read`} actions={<button className="btn sm ghost" onClick={() => nav("/easm/assets?type=certificate")}>Certificates</button>}>
      <div className="ea-certbars">
        {buckets.map(([l, n, c, q]) => <button key={l} className="ea-certbar" onClick={() => nav(`/easm/assets?type=certificate&expiry=${q}`)}><span className="n" style={{ color: n ? c : undefined }}>{fmtN(n)}</span><span className="l">{l}</span></button>)}
      </div>
      <div className="ea-list" style={{ marginTop: 8 }}>
        {soon.map(({ c, d }) => (
          <button key={c.id} className="ea-li" onClick={() => openEntity("certificate", c.id)}>
            <span className="main" style={{ textAlign: "left" }}><span className="t1 small">{c.cn}</span><span className="t2 mono">{c.ip}:{c.port}</span></span>
            <span className="small mono nowrap" style={{ color: d < 0 ? "var(--crit)" : "var(--high)" }}>{d < 0 ? `expired ${-d}d` : `${d}d left`}</span>
          </button>
        ))}
        {!soon.length && <div className="ea-empty-sm">No certificate expires in the next 30 days.</div>}
      </div>
    </Panel>
  );
}

const COV_LABEL: Record<string, string> = { Machine: "Hosts with owner data", NetworkService: "Services identified", Certificate: "Certificates fully read", Vulnerability: "Findings scored", Domain: "Domains scanned" };
function CovBar({ label, pct, note, right }: { label: string; pct: number; note?: string; right: string }) {
  return (
    <div className="ea-sla" title={note}>
      <span className="row" style={{ gap: 8 }}><span className="small grow">{label}</span><span className="xs muted mono">{right}</span></span>
      <span className="ea-sla-bar"><span style={{ width: `${pct}%`, background: pct >= 90 ? "var(--low)" : pct >= 60 ? "var(--med)" : "var(--high)" }} /></span>
    </div>
  );
}
function ScanPanel({ ea, ov, cov, ctx, covErr }: { ea: Ea; ov?: SrvOverview; cov?: SrvCoverage; ctx?: SrvContext; covErr?: string }) {
  const nav = useNavigate();
  let counts: { running: number; pending: number; scheduled: number; idle: number };
  let last: { status: string; at?: string; scope: string; found: string } | null = null;
  if (ov) {
    const c = ov.scan_queue?.counts ?? {};
    counts = { running: n0(c.running), pending: n0(c.pending), scheduled: n0(c.scheduled), idle: n0(c.idle) };
    const l = ov.last_scan;
    if (l) last = { status: String(l.status ?? ""), at: (l.finished_at || l.started_at) ?? undefined, scope: l.scope || "", found: `${fmtN(n0(l.ips_up))} hosts · ${fmtN(n0(l.ports_found))} ports · ${fmtN(n0(l.vulns_found))} findings` };
  } else {
    const tgt = ea.targets;
    const running = new Set(ea.scans.filter((s) => s.status === "running" || s.status === "queued").map((s) => s.targetId));
    const scanned = new Set(ea.scans.map((s) => s.targetId));
    counts = { running: tgt.filter((t) => running.has(t.id)).length, pending: tgt.filter((t) => !scanned.has(t.id)).length, scheduled: tgt.filter((t) => !running.has(t.id) && scanned.has(t.id) && t.enabled && t.scheduleMinutes > 0).length, idle: 0 };
    counts.idle = Math.max(0, tgt.length - counts.running - counts.pending - counts.scheduled);
    const l = [...ea.scans].sort((a, b) => (b.finishedAt ?? b.startedAt).localeCompare(a.finishedAt ?? a.startedAt))[0];
    if (l) last = { status: l.status, at: l.finishedAt ?? l.startedAt, scope: ea.targetById.get(l.targetId ?? "")?.label ?? l.scope, found: "" };
  }
  const st = last ? SCAN_STATUS[last.status] ?? [cap(last.status || "unknown"), ""] : null;
  const rows = cov?.rows ? Object.keys(COV_LABEL).map((k) => ({ k, r: cov.rows?.[k] })).filter((x) => x.r && x.r.total) : [];
  const hs = ea.hosts.filter((h) => h.surface === "external");
  const withPorts = new Set(ea.ports.map((p) => p.hostId));
  const pct = (n: number) => (hs.length ? Math.round((n / hs.length) * 100) : 0);
  const demoCov = !ov ? [
    { k: "Port scanned", pct: pct(hs.filter((h) => withPorts.has(h.id)).length) },
    { k: "Reverse DNS name", pct: pct(hs.filter((h) => !!h.hostname).length) },
    { k: "Line of business known", pct: pct(hs.filter((h) => !!ea.lobOf(h)).length) },
  ] : [];
  const inv = ctx?.counts?.assets;
  return (
    <Panel title="Scan coverage" sub={`${fmtN(ov ? n0(ov.targets?.n) : ea.targets.length)} seeds`} actions={<button className="btn sm ghost" onClick={() => nav("/easm/scans")}>Scans</button>}>
      <div className="ea-certbars">
        {([["Running", counts.running, "var(--info)"], ["Never scanned", counts.pending, "var(--high)"], ["Recurring", counts.scheduled, "var(--low)"], ["Manual", counts.idle, "var(--ink-3)"]] as const).map(([l, n, c]) => (
          <button key={l} className="ea-certbar" onClick={() => nav(l === "Never scanned" ? "/easm/discovery" : "/easm/scans")}><span className="n" style={{ color: n ? c : undefined }}>{fmtN(n)}</span><span className="l">{l}</span></button>
        ))}
      </div>
      <div className="ea-kvs" style={{ marginTop: 12 }}>
        <div className="r"><span className="k">Last scan</span><span className="v">{last && st ? <span className="row" style={{ gap: 6, justifyContent: "flex-end" }}><span className={`ea-pill ${st[1]}`}>{st[0]}</span><Ago at={last.at} /></span> : "No scan yet"}</span></div>
        {last?.scope && <div className="r"><span className="k">Scope</span><span className="v mono" title={last.scope}>{last.scope}</span></div>}
        {last?.found && <div className="r"><span className="k">Found</span><span className="v" title={last.found}>{last.found}</span></div>}
        {ov?.edr?.configured && <div className="r"><span className="k">EDR coverage</span><span className="v">{fmtN(n0(ov.edr.protected))} of {fmtN(n0(ov.edr.total))} live hosts</span></div>}
        {ctx && <div className="r"><span className="k">Console inventory</span><span className="v">{ctx.connected ? (inv?.n != null ? `${fmtN(n0(inv.n))} assets` : "Connected") : "Not connected"}</span></div>}
      </div>
      <div className="col" style={{ gap: 8, marginTop: 12 }}>
        {rows.map(({ k, r }) => <CovBar key={k} label={COV_LABEL[k]} pct={r!.completeness} note={r!.note} right={`${r!.completeness}% of ${fmtN(r!.total)}`} />)}
        {demoCov.map((r) => <CovBar key={r.k} label={r.k} pct={r.pct} right={`${r.pct}%`} />)}
        {ov && covErr && <span className="xs muted">Data coverage did not load ({covErr}).</span>}
      </div>
    </Panel>
  );
}

function LobPanel({ ea }: { ea: Ea }) {
  const nav = useNavigate();
  const rows = useMemo(() => {
    const m = new Map<string, { id: string; hosts: number; svc: number; open: number; ch: number; kev: number; risk: number }>();
    const get = (id: string) => { let e = m.get(id); if (!e) { e = { id, hosts: 0, svc: 0, open: 0, ch: 0, kev: 0, risk: 0 }; m.set(id, e); } return e; };
    const lobByHost = new Map<string, string>();
    for (const h of ea.hosts) { const id = ea.lobOf(h) ?? ""; lobByHost.set(h.id, id); const e = get(id); e.hosts++; e.risk = Math.max(e.risk, h.risk); }
    for (const p of ea.ports) if (p.state === "open") get(lobByHost.get(p.hostId) ?? "").svc++;
    for (const f of ea.findings) if (isOpen(f)) { const e = get(lobByHost.get(f.hostId) ?? ""); e.open++; if (f.severity === "critical" || f.severity === "high") e.ch++; if (f.kev) e.kev++; }
    return [...m.values()].sort((a, b) => b.ch - a.ch || b.open - a.open || b.hosts - a.hosts);
  }, [ea]);
  const unnamed = eaLobs().length === 0;
  return (
    <Panel title="Attack surface by line of business" sub="Hosts, services and open exposures per LOB" pad={false}>
      {rows.length ? (
        <table className="ea-mtbl">
          <thead><tr><th style={{ paddingLeft: 18 }}>Line of business</th><th className="r">Hosts</th><th className="r">Services</th><th className="r">Open</th><th className="r">Critical + high</th><th className="r">KEV</th><th>Max host risk</th></tr></thead>
          <tbody>{rows.slice(0, 10).map((r) => (
            <tr key={r.id || "none"} className="click" onClick={() => nav(r.id ? `/easm/exposures?lob=${encodeURIComponent(r.id)}` : "/easm/exposures")}>
              <td style={{ paddingLeft: 18 }}><span className="row" style={{ gap: 6, flexWrap: "nowrap" }}><span className="ea-dot" style={{ background: r.id ? lobColor(r.id) : "var(--ink-4)" }} /><span className="ellipsis">{r.id ? lobName(r.id) : "Unassigned"}</span></span></td>
              <td className="r">{fmtN(r.hosts)}</td><td className="r">{fmtN(r.svc)}</td><td className="r">{fmtN(r.open)}</td>
              <td className="r" style={{ color: r.ch ? "var(--high)" : undefined, fontWeight: r.ch ? 600 : undefined }}>{fmtN(r.ch)}</td>
              <td className="r" style={{ color: r.kev ? "var(--crit)" : undefined }}>{fmtN(r.kev)}</td>
              <td><RiskBarV v={r.risk} w={60} /></td>
            </tr>
          ))}</tbody>
        </table>
      ) : <div className="ea-empty-sm">{ea.loading ? "Loading…" : "No hosts yet."}</div>}
      {rows.length > 0 && (unnamed || rows.every((r) => !r.id)) && <div className="xs muted" style={{ padding: "8px 18px 14px" }}>No line of business is set on the seeds yet. Set it in Discovery and scope.</div>}
    </Panel>
  );
}

function TrendChart({ ea, ov }: { ea: Ea; ov?: SrvOverview }): ReactNode {
  if (ov) {
    const hist = [...(ov.scan_history ?? [])].reverse();
    if (hist.length < 2) return <div className="ea-empty-sm">The chart fills in after a few scans.</div>;
    const data = hist.map((h) => ({ label: `#${h.id}`, ports: n0(h.ports_found), vulns: n0(h.vulns_found), changes: n0(h.changes) }));
    return <SeriesChart data={data} xKey="label" height={220} series={[{ key: "ports", label: "Open ports", color: "var(--info)", as: "bar" }, { key: "vulns", label: "Findings", color: "var(--crit)", as: "line" }, { key: "changes", label: "Changes", color: "var(--violet)", as: "line", dashed: true }]} />;
  }
  const days = ea.daily.slice(-30);
  if (days.length < 2) return <div className="ea-empty-sm">The trend fills in after the first few scans.</div>;
  const data = days.map((d) => ({ label: new Date(d.at).toLocaleDateString(undefined, { day: "numeric", month: "short" }), exposures: d.exposures, critical: d.critical, kev: d.kev }));
  return <SeriesChart data={data} xKey="label" height={220} series={[{ key: "exposures", label: "Open exposures", color: "var(--accent)", as: "area" }, { key: "critical", label: "Critical", color: "var(--crit)", as: "line" }, { key: "kev", label: "KEV", color: "var(--high)", as: "line", dashed: true }]} />;
}
