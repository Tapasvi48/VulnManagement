import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { PageHeader, Card, Seg, EmptyState, PageLoading } from "../../ui/kit";
import { SeriesChart, HBars, Donut } from "../insights/widgets";
import { eaLobs } from "../../data/easm";
import { isOpen, daysLeft, scoreBreakdown, lobColor, SEVS, type EaSev } from "../../data/easm";
import { EaFrame } from "./frame";
import { useEa } from "./store";
import { SEV_COLOR, cap, fmtN } from "./common";

const SLA: Record<EaSev, number> = { critical: 7, high: 30, medium: 90, low: 180, info: 365 };
const age = (iso: string) => Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 864e5));

export function InsightsPage() {
  const ea = useEa();
  const nav = useNavigate();
  const [range, setRange] = useState<"30" | "90">("90");
  const daily = ea.daily.slice(-Number(range));
  const open = ea.findings.filter(isOpen);
  const ext = new Set(ea.hosts.filter((h) => h.surface === "external").map((h) => h.id));

  const byLob = useMemo(() => eaLobs().map((l) => {
    const hs = ea.hosts.filter((h) => ea.lobOf(h) === l.id);
    const ids = new Set(hs.map((h) => h.id));
    const sc = scoreBreakdown(ea.findings.filter((f) => ids.has(f.hostId)), ea.certs.filter((c) => ids.has(c.hostId)), [], ea.ports.filter((p) => ids.has(p.hostId)), hs, []);
    return { l, hosts: hs.length, score: sc.score, open: ea.findings.filter((f) => ids.has(f.hostId) && isOpen(f)).length };
  }).filter((x) => x.hosts), [ea]); // eslint-disable-line react-hooks/exhaustive-deps

  const aging = [
    { name: "≤ 7 days", value: open.filter((f) => age(f.firstSeen) <= 7).length, color: "var(--low)" },
    { name: "8–30 days", value: open.filter((f) => age(f.firstSeen) > 7 && age(f.firstSeen) <= 30).length, color: "var(--med)" },
    { name: "31–90 days", value: open.filter((f) => age(f.firstSeen) > 30 && age(f.firstSeen) <= 90).length, color: "var(--high)" },
    { name: "> 90 days", value: open.filter((f) => age(f.firstSeen) > 90).length, color: "var(--crit)" },
  ];
  const sla = SEVS.filter((s) => s !== "info").map((s) => {
    const l = open.filter((f) => f.severity === s);
    const late = l.filter((f) => age(f.firstSeen) > SLA[s]).length;
    return { s, total: l.length, late, pct: l.length ? Math.round(((l.length - late) / l.length) * 100) : 100 };
  });
  const risky = useMemo(() => {
    const extOpen = ea.ports.filter((p) => p.state === "open" && ext.has(p.hostId));
    const q = (ports: number[]) => `/easm/assets?type=service&q=${encodeURIComponent("port:" + ports.join(","))}`;
    const DB = [6379, 9200, 3306, 5432, 27017, 1433, 11211], ADMIN = [3389, 23, 5900, 5985];
    return [
      { l: "Risk 70 or more", n: extOpen.filter((p) => p.risk >= 70).length, to: "/easm/assets?type=service&risky=1", hint: "Services scored 70+ by port, product and exposure" },
      { l: "Risky, not SSH", n: extOpen.filter((p) => p.risk >= 70 && p.port !== 22).length, to: "/easm/assets?type=service&risky=1", hint: "Risky services other than SSH" },
      { l: "Databases", n: extOpen.filter((p) => DB.includes(p.port)).length, to: q(DB), hint: "Redis, Elasticsearch, MySQL, PostgreSQL, MongoDB, SQL Server, Memcached" },
      { l: "Remote admin", n: extOpen.filter((p) => ADMIN.includes(p.port)).length, to: q(ADMIN), hint: "RDP, Telnet, VNC, WinRM" },
    ];
  }, [ea.ports, ext]); // eslint-disable-line react-hooks/exhaustive-deps
  const coverage = useMemo(() => {
    const hs = ea.hosts.filter((h) => h.surface === "external");
    const withPorts = new Set(ea.ports.map((p) => p.hostId)), withWeb = new Set(ea.web.map((w) => w.hostId));
    const webPorts = new Set(ea.ports.filter((p) => [80, 443, 8080, 8443].includes(p.port)).map((p) => p.hostId));
    return { total: hs.length, rows: [
      { l: "Port scanned", n: hs.filter((h) => withPorts.has(h.id)).length, t: hs.length, to: "/easm/assets?type=ip" },
      { l: "Web servers fingerprinted", n: hs.filter((h) => webPorts.has(h.id) && withWeb.has(h.id)).length, t: hs.filter((h) => webPorts.has(h.id)).length, to: "/easm/assets?type=webapp" },
      { l: "Reverse DNS name", n: hs.filter((h) => !!h.hostname).length, t: hs.length, to: "/easm/assets?type=ip" },
      { l: "Line of business known", n: hs.filter((h) => !!ea.lobOf(h)).length, t: hs.length, to: "/easm/assets?type=ip" },
      { l: "Owner assigned", n: hs.filter((h) => !!ea.ownerOf(h)).length, t: hs.length, to: "/easm/assets?type=ip" },
    ] };
  }, [ea]); // eslint-disable-line react-hooks/exhaustive-deps
  const ports = useMemo(() => {
    const m = new Map<string, number>();
    ea.ports.filter((p) => p.state === "open" && ext.has(p.hostId)).forEach((p) => m.set(`${p.port}/${p.proto}`, (m.get(`${p.port}/${p.proto}`) ?? 0) + 1));
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
  }, [ea.ports, ext]); // eslint-disable-line react-hooks/exhaustive-deps
  const cats = useMemo(() => {
    const m = new Map<string, number>(); open.forEach((f) => m.set(f.category, (m.get(f.category) ?? 0) + 1));
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [open]);
  const vulnTech = ea.techs.filter((t) => t.findings > 0).sort((a, b) => b.kev - a.kev || b.findings - a.findings).slice(0, 8);
  const providers = useMemo(() => {
    const m = new Map<string, number>(); ea.hosts.filter((h) => h.surface === "external").forEach((h) => { const k = h.cloud || h.cdn || "On-premises / ISP"; m.set(k, (m.get(k) ?? 0) + 1); });
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [ea.hosts]);
  const fixedRecent = daily.reduce((s, d) => s + d.fixed, 0);
  const newRecent = daily.reduce((s, d) => s + d.newAssets, 0);
  const pal = ["var(--accent)", "var(--violet)", "var(--info)", "var(--pink)", "var(--med)", "var(--low)", "var(--ink-3)"];

  if (!ea.hosts.length) return <EaFrame><PageHeader title="Insights" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Insights" }]} /><Card>{ea.loading ? <PageLoading label="Loading the trends from the EASM server…" /> : <EmptyState icon="trending" title="No data yet" body="Trends appear after the first discovery run." />}</Card></EaFrame>;
  return (
    <EaFrame wide>
      <PageHeader title="Insights" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Insights" }]} actions={<Seg size="sm" value={range} onChange={setRange} options={[{ value: "30", label: "30 days" }, { value: "90", label: "90 days" }]} />} />
      {daily.length < 2 && <div className="callout info small">History builds up one point per day. {ea.mode === "remote" ? "The EASM server keeps no daily snapshots, so trends start today." : ""}</div>}
      <div className="ea-grid-2-1">
        <Card title="Exposure score" sub="0–100, higher is safer. Known-exploited and telecom exposures weigh most">
          <SeriesChart data={daily.map((d) => ({ d: d.at.slice(5, 10), score: d.score }))} xKey="d" yMax={100} height={220} series={[{ key: "score", label: "Exposure score", color: "var(--accent)", as: "area" }]} />
        </Card>
        <Card title="Service levels" sub="Open exposures inside their fix window">
          <div className="col" style={{ gap: 12 }}>
            {sla.map((x) => (
              <button key={x.s} className="ea-sla" onClick={() => nav(`/easm/exposures?sev=${x.s}&overdue=1`)} title="Show overdue exposures">
                <span className="row" style={{ gap: 8 }}><span className="status-dot" style={{ background: SEV_COLOR[x.s] }} /><span className="small strong">{cap(x.s)}</span><span className="xs muted">within {SLA[x.s]} days</span><span className="spacer" /><span className="mono small">{x.pct}%</span></span>
                <span className="ea-sla-bar"><span style={{ width: `${x.pct}%`, background: x.pct >= 90 ? "var(--low)" : x.pct >= 70 ? "var(--med)" : "var(--crit)" }} /></span>
                <span className="xs muted">{x.late} of {x.total} past due</span>
              </button>
            ))}
          </div>
        </Card>
      </div>
      <div className="ea-grid-1-1">
        <Card title="Open exposures" sub={`${fmtN(fixedRecent)} fixed in the last ${range} days`}>
          <SeriesChart data={daily.map((d) => ({ d: d.at.slice(5, 10), exposures: d.exposures, critical: d.critical, kev: d.kev }))} xKey="d" height={220} series={[
            { key: "exposures", label: "All open", color: "var(--ink-3)", as: "line" }, { key: "critical", label: "Critical", color: "var(--crit)", as: "line" }, { key: "kev", label: "KEV", color: "var(--high)", as: "line", dashed: true },
          ]} />
        </Card>
        <Card title="Attack surface size" sub={`${fmtN(newRecent)} new assets in the last ${range} days`}>
          <SeriesChart data={daily.map((d) => ({ d: d.at.slice(5, 10), assets: d.assets, added: d.newAssets }))} xKey="d" height={220} series={[
            { key: "assets", label: "Assets", color: "var(--violet)", as: "area" }, { key: "added", label: "Added that day", color: "var(--info)", as: "bar" },
          ]} />
        </Card>
      </div>
      <div className="ea-grid-3">
        <Card title="By line of business" sub="Exposure score per LOB">
          <HBars items={byLob.sort((a, b) => b.score - a.score).map((x) => ({ name: x.l.name, value: x.score, color: lobColor(x.l.id), display: `${x.score} · ${x.open} open`, link: `/easm/exposures?lob=${x.l.id}` }))} max={100} onPick={nav} />
        </Card>
        <Card title="Exposure age" sub="How long open exposures have been seen">
          <Donut items={aging} center={{ value: fmtN(open.length), label: "open" }} size={150} />
        </Card>
        <Card title="Where the surface is hosted">
          <Donut items={providers.slice(0, 6).map(([k, v], i) => ({ name: k, value: v, color: pal[i % pal.length] }))} center={{ value: fmtN(ext.size), label: "external IPs" }} size={150} />
        </Card>
      </div>
      <div className="ea-grid-3">
        <Card title="Exposures by category">
          <HBars items={cats.map(([c, n]) => ({ name: c, value: n, color: "var(--accent)" }))} onPick={nav} compact />
        </Card>
        <Card title="Most exposed ports" sub="External, open">
          <HBars items={ports.map(([p, n]) => ({ name: p, value: n, color: "var(--info)", link: `/easm/assets?type=service&q=${encodeURIComponent("port:" + p.split("/")[0])}` }))} onPick={nav} compact />
        </Card>
        <Card title="Vulnerable technologies" sub="Ranked by KEV, then exposures">
          <HBars brands items={vulnTech.map((t) => ({ name: t.name, value: t.findings, color: t.kev ? "var(--crit)" : "var(--high)", display: `${t.findings}${t.kev ? ` · ${t.kev} KEV` : ""}`, link: `/easm/assets?type=technology&entity=technology:${encodeURIComponent(t.id)}` }))} onPick={nav} compact empty="No technology carries an open exposure." />
        </Card>
      </div>
      <div className="ea-grid-3">
        <Card title="Certificates by days left" sub="Public TLS certificates">
          <div className="ea-certbars">{([["Expired", (d: number) => d < 0, "var(--crit)", "expired"], ["≤ 30 days", (d: number) => d >= 0 && d <= 30, "var(--high)", "30"], ["31–90 days", (d: number) => d > 30 && d <= 90, "var(--med)", "90"], ["Later", (d: number) => d > 90, "var(--low)", "later"]] as [string, (d: number) => boolean, string, string][]).map(([l, f, c, q]) => {
            const n = ea.certs.filter((x) => ext.has(x.hostId) && f(daysLeft(x.notAfter))).length;
            return <button key={l} className="ea-certbar" onClick={() => nav(`/easm/assets?type=certificate&expiry=${q}`)}><span className="n" style={{ color: c }}>{n}</span><span className="l">{l}</span></button>;
          })}</div>
        </Card>
        <Card title="Risky services" sub="Internet-facing services that should not be public">
          <div className="ea-certbars">{risky.map((r) => (
            <button key={r.l} className="ea-certbar" onClick={() => nav(r.to)} title={r.hint}><span className="n" style={{ color: r.n ? "var(--crit)" : "var(--low)" }}>{r.n}</span><span className="l">{r.l}</span></button>
          ))}</div>
        </Card>
        <Card title="Data coverage" sub="How complete the inventory is for external hosts">
          {coverage.total ? <div className="col" style={{ gap: 10 }}>{coverage.rows.filter((r) => r.t).map((r) => { const pct = r.n / r.t; return (
            <button key={r.l} className="ea-sla" onClick={() => nav(r.to)} title={`${r.n} of ${r.t} external hosts`}>
              <span className="row" style={{ gap: 8 }}><span className="small grow">{r.l}</span><span className="xs muted mono">{r.n}/{r.t}</span></span>
              <span className="ea-sla-bar"><span style={{ width: `${Math.round(pct * 100)}%`, background: pct >= 0.9 ? "var(--low)" : pct >= 0.6 ? "var(--med)" : "var(--high)" }} /></span>
            </button>
          ); })}</div> : <div className="ea-empty-sm">No external hosts yet.</div>}
        </Card>
      </div>
      {eaLobs().length > byLob.length && <div className="xs faint">{eaLobs().length - byLob.length} line(s) of business have no host in the inventory and are not shown.</div>}
    </EaFrame>
  );
}
