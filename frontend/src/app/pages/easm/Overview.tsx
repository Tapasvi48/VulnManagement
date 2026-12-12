import { useMemo } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { PageHeader, Card, Tabs, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { LOBS_SEED } from "../../data/core";
import {
  useColl, certsSlice, historySlice, surfaceScore, priorityOf, isOpen, daysLeft, telcoClassify, CATEGORIES, SEVS, SEV_RANK, lobColor, lobName,
  type EaFinding, type Snapshot, type EaSev,
} from "../../data/easm";
import { EaFrame } from "./frame";
import { Ring, Spark, BarList, Sev, Kev, Cvss, Epss, RiskMeter, MiniPhases, openFinding, openHost, agoShort, fmtN, CAT_SLUG, SEV_COLOR, hostLob, cap, sevCounts, SevStack } from "./common";
import { startScan } from "./actions";

type Tab = "overview" | "insights";

export function OverviewPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") as Tab) || "overview";
  const nav = useNavigate();
  const toast = useToast();
  const targets = useColl("targets").rows;
  const hosts = useColl("hosts").rows;
  const ports = useColl("ports").rows;
  const web = useColl("web").rows;
  const findings = useColl("findings").rows;
  const changes = useColl("changes").rows;
  const scans = useColl("scans").rows;
  const takeovers = useColl("takeovers").rows;
  const subs = useColl("subdomains").rows;
  const domains = useColl("domains").rows;
  const certs = certsSlice.use();
  const history = historySlice.use();
  const tmap = useMemo(() => new Map(targets.map((t) => [t.id, t])), [targets]);
  const hmap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const open = useMemo(() => findings.filter(isOpen), [findings]);
  const sc = useMemo(() => surfaceScore(findings, certs, takeovers, ports, hosts), [findings, certs, takeovers, ports, hosts]);
  const live: Snapshot = { at: new Date().toISOString(), score: sc.score, hosts: hosts.filter((h) => h.up).length, services: ports.length, web: web.length, open: open.length, critical: open.filter((f) => f.severity === "critical").length, kev: open.filter((f) => f.kev).length, certsExpiring: certs.filter((c) => daysLeft(c.notAfter) <= 30).length, telco: sc.telco };
  const series = [...history, live];
  const prev = history[history.length - 1];
  const running = scans.filter((s) => s.status === "running" || s.status === "queued");

  const kpis: { key: keyof Snapshot; label: string; to: string; badUp: boolean; color: string }[] = [
    { key: "hosts", label: "Live hosts", to: "/easm/hosts", badUp: true, color: "var(--info)" },
    { key: "services", label: "Exposed services", to: "/easm/services", badUp: true, color: "var(--violet)" },
    { key: "open", label: "Open findings", to: "/easm/findings", badUp: true, color: "var(--high)" },
    { key: "kev", label: "KEV exposures", to: "/easm/findings?kev=1", badUp: true, color: "var(--crit)" },
    { key: "telco", label: "Telecom plane exposures", to: "/easm/services?tab=telecom", badUp: true, color: "var(--pink)" },
    { key: "certsExpiring", label: "Certs expiring ≤ 30 days", to: "/easm/certificates?exp=30", badUp: true, color: "var(--med)" },
  ];

  const byCat = CATEGORIES.map((c) => {
    const l = open.filter((f) => f.category === c);
    return { label: c, value: l.length, onClick: () => nav(`/easm/findings?category=${CAT_SLUG[c]}`), segs: SEVS.map((s) => ({ value: l.filter((f) => f.severity === s).length, color: SEV_COLOR[s], title: `${cap(s)}: ${l.filter((f) => f.severity === s).length}` })) };
  }).filter((r) => r.value).sort((a, b) => b.value - a.value);
  const byLob = LOBS_SEED.map((l) => {
    const hs = new Set(hosts.filter((h) => hostLob(h, tmap) === l.id).map((h) => h.id));
    const fl = open.filter((f) => hs.has(f.hostId));
    return { label: <span className="row" style={{ gap: 6 }}><span className="status-dot" style={{ background: l.color }} />{l.name}</span>, value: fl.length, title: `${hs.size} hosts`, onClick: () => nav(`/easm/findings?lob=${l.id}`), segs: SEVS.map((s) => ({ value: fl.filter((f) => f.severity === s).length, color: SEV_COLOR[s] })) };
  }).filter((r) => r.value).sort((a, b) => b.value - a.value);
  const fix = useMemo(() => open.filter((f) => f.severity !== "info").map((f) => ({ f, p: priorityOf(f, hmap.get(f.hostId)) })).sort((a, b) => b.p - a.p).slice(0, 8), [open, hmap]);
  const certBuckets = [
    { l: "Expired", n: certs.filter((c) => daysLeft(c.notAfter) < 0).length, q: "expired", c: "var(--crit)" },
    { l: "≤ 7 days", n: certs.filter((c) => { const d = daysLeft(c.notAfter); return d >= 0 && d <= 7; }).length, q: "7", c: "var(--high)" },
    { l: "≤ 30 days", n: certs.filter((c) => { const d = daysLeft(c.notAfter); return d > 7 && d <= 30; }).length, q: "30", c: "#d4a106" },
    { l: "≤ 90 days", n: certs.filter((c) => { const d = daysLeft(c.notAfter); return d > 30 && d <= 90; }).length, q: "90", c: "var(--info)" },
    { l: "Healthy", n: certs.filter((c) => daysLeft(c.notAfter) > 90).length, q: "ok", c: "var(--low)" },
  ];
  const risky = [...hosts].sort((a, b) => b.risk - a.risk).slice(0, 8);
  const telcoHosts = new Set(open.filter((f) => f.telco).map((f) => f.hostId));
  const penalties = [
    { l: "KEV-listed vulnerabilities open", n: live.kev, to: "/easm/findings?kev=1" },
    { l: "Critical findings open", n: live.critical, to: "/easm/findings?sev=critical" },
    { l: "Telecom planes reachable from the internet", n: sc.telco, to: "/easm/services?tab=telecom" },
    { l: "Dangling DNS (takeover)", n: takeovers.filter((t) => t.state === "open").length, to: "/easm/domains?tab=takeover" },
    { l: "Expired certificates", n: certBuckets[0].n, to: "/easm/certificates?exp=expired" },
  ];
  const delta = (k: keyof Snapshot) => (prev ? Number(live[k]) - Number(prev[k]) : 0);

  return (
    <EaFrame>
      <PageHeader title="External attack surface" crumbs={[{ label: "External ASM" }]} actions={<>
        <button className="btn" onClick={() => nav("/easm/reports")}><Icon name="file" size={15} />Report</button>
        <button className="btn primary" onClick={async () => { const r = await startScan({ mode: "full", deep: false }); toast(r.message, r.ok ? "play" : "alert"); }}><Icon name="play" size={15} />Scan all seeds</button>
      </>} />
      <Tabs value={tab} onChange={(v) => setSp(v === "overview" ? {} : { tab: v })} tabs={[{ value: "overview", label: "Overview" }, { value: "insights", label: "Insights" }]} />
      {tab === "insights" ? <Insights /> : (<>
        <div className="ea-hero">
          <Card className="ea-score">
            <div className="section-label">Surface health</div>
            <Ring value={sc.score} sub={`grade ${sc.grade} · out of 100`} />
            <div className="small muted">{prev ? <>{sc.score - prev.score >= 0 ? "▲" : "▼"} {Math.abs(sc.score - prev.score)} since the last weekly snapshot</> : "First snapshot"}</div>
            <div className="col" style={{ gap: 4, width: "100%" }}>
              {penalties.filter((p) => p.n).map((p) => (
                <button key={p.l} className="menu-item" style={{ padding: "5px 6px" }} onClick={() => nav(p.to)}><span className="mono strong" style={{ minWidth: 22, color: "var(--crit)" }}>{p.n}</span><span className="grow ellipsis small" title={p.l}>{p.l}</span><Icon name="chevronRight" size={14} /></button>
              ))}
            </div>
          </Card>
          <div className="col" style={{ gap: 12, minWidth: 0 }}>
            <div className="ea-kpis">
              {kpis.map((k) => {
                const d = delta(k.key);
                const tone = d === 0 ? "flat" : (d > 0) === k.badUp ? "bad" : "good";
                return (
                  <section key={k.key} className="card ea-kpi" onClick={() => nav(k.to)} role="button">
                    <div className="row"><span className="v">{fmtN(Number(live[k.key]))}</span><span className="spacer" /><span className={`d ${tone}`} title="Change since the previous scan snapshot">{d === 0 ? "no change" : `${d > 0 ? "▲" : "▼"} ${Math.abs(d)}`}</span></div>
                    <div className="l">{k.label}</div>
                    <Spark data={series.map((s) => Number(s[k.key]))} color={k.color} />
                  </section>
                );
              })}
            </div>
            {running.length > 0 && (
              <Card pad>
                <div className="row" style={{ gap: 12 }}>
                  <span className="ea-pulse" />
                  <span className="strong">{running.length} scan{running.length === 1 ? "" : "s"} in flight</span>
                  <div className="row grow" style={{ gap: 18, overflow: "hidden" }}>
                    {running.slice(0, 3).map((s) => <span key={s.id} className="row small" style={{ gap: 8, minWidth: 0 }}><span className="ellipsis" style={{ maxWidth: 160 }}>{tmap.get(s.targetId ?? "")?.label ?? s.scope}</span><MiniPhases phases={s.phases} /><span className="mono">{s.progress}%</span></span>)}
                  </div>
                  <button className="btn sm" onClick={() => nav("/easm/scans")}>Open scans</button>
                </div>
              </Card>
            )}
          </div>
        </div>

        {sc.telco > 0 && (
          <div className="ea-telco">
            <Icon name="wifi" size={22} style={{ color: "var(--crit)", marginTop: 2 }} />
            <div className="grow col" style={{ gap: 2 }}>
              <div className="strong">{sc.telco} telecom signalling or management interface{sc.telco === 1 ? " is" : "s are"} reachable from the internet on {telcoHosts.size} host{telcoHosts.size === 1 ? "" : "s"}</div>
              <div className="small" style={{ color: "var(--ink-2)" }}>SS7/SIGTRAN, Diameter, GTP, PFCP, SIP and OAM planes belong on private signalling, IPX or out-of-band networks. Each exposure is scored critical or high regardless of CVEs.</div>
            </div>
            <button className="btn sm" onClick={() => nav("/easm/services?tab=telecom")}>Review exposures</button>
          </div>
        )}

        <div className="ea-grid-2-1">
          <Card title="Fix first" sub="KEV-listed first, then exploit probability (EPSS), CVSS, telecom plane and internet exposure" actions={<button className="btn sm ghost" onClick={() => nav("/easm/reports")}>Full plan <Icon name="arrowRight" size={13} /></button>}>
            <div className="ea-list">
              {fix.map(({ f }, i) => {
                const h = hmap.get(f.hostId);
                return (
                  <div key={f.id} className="ea-li" onClick={() => openFinding(f.id)}>
                    <span className="ea-rank">{i + 1}</span>
                    <div className="main"><div className="t1" title={f.name}>{f.name}</div><div className="t2">{f.ip}{f.port ? `:${f.port}` : ""} · {h?.hostname} · {lobName(h ? hostLob(h, tmap) : undefined)}</div></div>
                    {f.kev && <Kev />}<span style={{ width: 44, textAlign: "right" }}><Epss v={f.epss} /></span><Cvss v={f.cvss} />
                  </div>
                );
              })}
              {!fix.length && <div className="ea-empty-sm">Nothing open. Nice.</div>}
            </div>
          </Card>
          <Card title="Certificates" sub={`${certs.length} observed on external TLS services`}>
            <div className="ea-certstats" style={{ gridTemplateColumns: "repeat(2, minmax(0,1fr))" }}>
              {certBuckets.map((b) => <button key={b.l} onClick={() => nav(`/easm/certificates?exp=${b.q}`)}><div className="n" style={{ color: b.c }}>{b.n}</div><div className="l">{b.l}</div></button>)}
              <button onClick={() => nav("/easm/certificates?grade=bad")}><div className="n">{certs.filter((c) => ["D", "F"].includes(c.grade)).length}</div><div className="l">Grade D or F</div></button>
            </div>
          </Card>
        </div>

        <div className="ea-grid-1-1">
          <Card title="Exposure by category" sub="Open findings, coloured by severity"><BarList rows={byCat} /></Card>
          <Card title="Exposure by line of business" sub="Open findings on hosts each LOB owns (seed or override)"><BarList rows={byLob} /></Card>
        </div>

        <div className="ea-grid-1-1">
          <Card title="Recent drift" sub="Changes against the accepted baseline" actions={<button className="btn sm ghost" onClick={() => nav("/easm/changes")}>All changes <Icon name="arrowRight" size={13} /></button>}>
            <div className="ea-list">
              {changes.slice(0, 8).map((c) => (
                <div key={c.id} className="ea-li" onClick={() => c.hostId && openHost(c.hostId)}>
                  <Sev s={c.severity} />
                  <div className="main"><div className="t1" title={c.detail}>{c.detail}</div><div className="t2">{c.kind.replace(/_/g, " ")} · {c.ip} · {agoShort(c.at)}</div></div>
                  {!c.acknowledged && <span className="ea-pill info">new</span>}
                </div>
              ))}
              {!changes.length && <div className="ea-empty-sm">No drift since the baseline.</div>}
            </div>
          </Card>
          <Card title="Riskiest hosts" actions={<button className="btn sm ghost" onClick={() => nav("/easm/hosts")}>All hosts <Icon name="arrowRight" size={13} /></button>}>
            <div className="ea-list">
              {risky.map((h) => {
                const fl = open.filter((f) => f.hostId === h.id);
                return (
                  <div key={h.id} className="ea-li" onClick={() => openHost(h.id)}>
                    <span className="mono small" style={{ width: 112, flex: "none" }}>{h.ip}</span>
                    <div className="main"><div className="t1" title={h.hostname}>{h.hostname}</div><div className="t2">{tmap.get(h.targetId)?.label} · {fl.length} open{fl.some((f) => f.kev) ? ` · ${fl.filter((f) => f.kev).length} KEV` : ""}</div></div>
                    {telcoHosts.has(h.id) && <span className="ea-pill bad">telecom</span>}
                    <RiskMeter v={h.risk} />
                  </div>
                );
              })}
            </div>
          </Card>
        </div>
        <div className="grid g4">
          {[{ l: "Seeds in scope", n: targets.length, s: `${targets.filter((t) => t.enabled).length} enabled · ${targets.filter((t) => t.surface === "internal").length} internal`, to: "/easm/scope" },
            { l: "Domains & sub-domains", n: domains.length + subs.length, s: `${takeovers.filter((t) => t.state === "open").length} takeover candidates`, to: "/easm/domains" },
            { l: "Web applications", n: web.length, s: `${web.filter((w) => w.missingHeaders.includes("Strict-Transport-Security") && w.scheme === "https").length} HTTPS without HSTS`, to: "/easm/web" },
            { l: "Scans (last 14 days)", n: scans.length, s: `${scans.filter((s) => s.status === "failed").length} failed · ${running.length} running`, to: "/easm/scans" }].map((x) => (
            <section key={x.l} className="card ea-kpi" onClick={() => nav(x.to)} role="button"><span className="v">{fmtN(x.n)}</span><span className="l">{x.l}</span><span className="small faint">{x.s}</span></section>
          ))}
        </div>
      </>)}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- Insights (summary / vulnerability / risky services / applications / coverage) */
function Insights() {
  const nav = useNavigate();
  const targets = useColl("targets").rows;
  const hosts = useColl("hosts").rows;
  const ports = useColl("ports").rows;
  const web = useColl("web").rows;
  const findings = useColl("findings").rows;
  const subs = useColl("subdomains").rows;
  const domains = useColl("domains").rows;
  const certs = certsSlice.use();
  const history = historySlice.use();
  const tmap = new Map(targets.map((t) => [t.id, t]));
  const open = findings.filter(isOpen);
  const ext = hosts.filter((h) => h.surface === "external");
  const extIds = new Set(ext.map((h) => h.id));
  const cves = open.filter((f) => f.vulnId.startsWith("CVE-"));
  const svcKey = (f: EaFinding) => `${f.ip}:${f.port}`;
  const svcCrit = [...new Map(cves.filter((f) => f.severity === "critical").map((f) => [svcKey(f), f])).values()];
  const kevSvc = new Set(open.filter((f) => f.kev).map(svcKey));
  const non80 = cves.filter((f) => f.port && ![80, 443].includes(f.port));
  const risky = ports.filter((p) => p.risk >= 60 && extIds.has(p.hostId));
  const byPort = [...risky.reduce((m, p) => m.set(`${p.port}/${p.proto} ${p.service}`, (m.get(`${p.port}/${p.proto} ${p.service}`) ?? 0) + 1), new Map<string, number>())].sort((a, b) => b[1] - a[1]).slice(0, 10);
  const dbs = ports.filter((p) => /redis|mysql|postgres|mongo|elastic|oracle|mssql|9200|6379/i.test(p.service + p.product + p.port));
  const rdp = ports.filter((p) => p.port === 3389);
  const versions = (re: RegExp) => [...web.filter((w) => re.test(w.server)).reduce((m, w) => m.set(w.server, (m.get(w.server) ?? 0) + 1), new Map<string, number>())].sort((a, b) => b[1] - a[1]);
  const providers = [...hosts.reduce((m, h) => m.set(h.cloud ?? h.cdn ?? (h.surface === "internal" ? "Internal" : "On-prem / own ASN"), (m.get(h.cloud ?? h.cdn ?? (h.surface === "internal" ? "Internal" : "On-prem / own ASN")) ?? 0) + 1), new Map<string, number>())];
  const cov = (n: number) => Math.round((n / Math.max(1, hosts.length)) * 100);
  const coverage = [
    { l: "Hosts with an owner", v: cov(hosts.filter((h) => h.owner || tmap.get(h.targetId)?.owner).length) },
    { l: "Hosts with a LOB", v: cov(hosts.filter((h) => h.lob || tmap.get(h.targetId)?.lob).length) },
    { l: "Hosts with ASN / whois", v: cov(hosts.filter((h) => h.asn && h.asn !== "—").length) },
    { l: "Hosts with services identified", v: cov(hosts.filter((h) => ports.some((p) => p.hostId === h.id && p.product)).length) },
    { l: "Hosts with passive reputation", v: cov(hosts.filter((h) => h.intel.vt).length) },
    { l: "Hosts attributed (owned / third-party)", v: cov(hosts.filter((h) => h.attribution !== "unverified").length) },
  ];
  const tile = (n: number, l: string, to: string, tone?: string) => <section className="card ea-kpi" onClick={() => nav(to)} role="button" style={tone ? { background: `color-mix(in srgb, ${tone} 10%, var(--surface))` } : undefined}><span className="v" style={tone ? { color: tone } : undefined}>{fmtN(n)}</span><span className="l">{l}</span></section>;
  const sevOf = (list: EaFinding[]) => sevCounts(list) as Record<EaSev, number>;
  return (
    <>
      <div className="section-label">Summary</div>
      <div className="grid g4">
        {tile(ext.filter((h) => h.up).length, "External IPs", "/easm/hosts")}
        {tile(ports.filter((p) => extIds.has(p.hostId)).length, "Network services", "/easm/services")}
        {tile(certs.length, "Certificates", "/easm/certificates")}
        {tile(domains.length + subs.length, "Domains & sub-domains", "/easm/domains")}
      </div>
      <Card title="Network services trend" sub="Weekly snapshots and the current scan"><div style={{ height: 70 }}><Spark data={[...history.map((h) => h.services), ports.length]} height={70} color="var(--violet)" /></div></Card>
      <div className="section-label">Vulnerabilities</div>
      <div className="grid g4">
        {tile(cves.length, "CVEs on network services", "/easm/findings?cve=1", "var(--info)")}
        {tile(kevSvc.size, "Services with CISA KEV", "/easm/findings?kev=1", "var(--crit)")}
        {tile(non80.length, "Vulnerabilities off 80/443", "/easm/findings?cve=1")}
        {tile(svcCrit.length, "Services with critical CVEs", "/easm/findings?sev=critical")}
      </div>
      <Card title="Services with critical CVEs">
        <div className="ea-tbl-scroll"><table className="tbl"><thead><tr><th>Service</th><th>CVE</th><th>Max CVSS</th><th>Host</th></tr></thead>
          <tbody>{svcCrit.slice(0, 10).map((f) => <tr key={f.id} className="clickable" onClick={() => openFinding(f.id)}><td className="mono">{f.ip}:{f.port}</td><td><span className="ea-cell" title={f.name}>{f.vulnId} · {f.name}</span></td><td><Cvss v={f.cvss} /></td><td>{hosts.find((h) => h.id === f.hostId)?.hostname}</td></tr>)}</tbody></table>
          {!svcCrit.length && <div className="ea-empty-sm">No critical CVEs on services.</div>}</div>
      </Card>
      <div className="section-label">Risky services</div>
      <div className="grid g4">
        {tile(risky.length, "Risky services", "/easm/services?risk=1", "var(--crit)")}
        {tile(risky.filter((p) => p.port !== 22).length, "Risky services other than SSH", "/easm/services?risk=1")}
        {tile(dbs.length, "Database services", "/easm/services?q=db")}
        {tile(rdp.length, "RDP services", "/easm/services?q=3389")}
      </div>
      <div className="ea-grid-1-1">
        <Card title="Risky services by port"><BarList rows={byPort.map(([l, n]) => ({ label: <span className="mono small">{l}</span>, value: n, color: "var(--crit)", onClick: () => nav(`/easm/services?q=${l.split("/")[0]}`) }))} /></Card>
        <Card title="Hosting" sub="Where the surface lives"><BarList rows={providers.map(([l, n]) => ({ label: l, value: n, color: "var(--info)" }))} /></Card>
      </div>
      <div className="section-label">Applications</div>
      <div className="grid g3">
        {[["nginx", /nginx/i], ["Apache httpd", /apache/i], ["Microsoft IIS", /iis/i]].map(([l, re]) => (
          <Card key={l as string} title={`${l} versions`}><BarList rows={versions(re as RegExp).map(([v, n]) => ({ label: <span className="mono small">{v}</span>, value: n, color: /1\.18|2\.4\.49|8\.5|1\.20/.test(v) ? "var(--high)" : "var(--low)" }))} /></Card>
        ))}
      </div>
      <div className="section-label">Data coverage</div>
      <Card sub="How complete and well-correlated the inventory is, from the rows held">
        <BarList rows={coverage.map((c) => ({ label: c.l, value: c.v, color: c.v >= 90 ? "var(--low)" : c.v >= 70 ? "#d4a106" : "var(--high)" }))} max={100} unit="%" />
      </Card>
      <Card title="Open findings by severity per seed">
        <div className="ea-tbl-scroll"><table className="tbl"><thead><tr><th>Seed</th><th>LOB</th><th style={{ width: 200 }}>Mix</th><th>Critical</th><th>High</th><th>Total</th></tr></thead>
          <tbody>{targets.map((t) => { const ids = new Set(hosts.filter((h) => h.targetId === t.id).map((h) => h.id)); const l = open.filter((f) => ids.has(f.hostId)); const c = sevOf(l); return (
            <tr key={t.id} className="clickable" onClick={() => nav(`/easm/findings?seed=${t.id}`)}><td><span className="ea-cell" title={t.label}>{t.label}</span></td><td><span className="row" style={{ gap: 6 }}><span className="status-dot" style={{ background: lobColor(t.lob) }} />{lobName(t.lob)}</span></td><td><SevStack counts={c} /></td><td className="mono">{c.critical}</td><td className="mono">{c.high}</td><td className="mono">{l.length}</td></tr>
          ); })}</tbody></table></div>
      </Card>
      <div className="small faint">Severity rank used for ordering: {SEVS.map((s) => `${s} ${SEV_RANK[s]}`).join(" · ")}. Telecom planes classified: {[...new Set(ports.map((p) => telcoClassify(p.port, p.proto, p.service, p.product, p.title)?.short).filter(Boolean))].join(", ") || "none"}.</div>
    </>
  );
}
