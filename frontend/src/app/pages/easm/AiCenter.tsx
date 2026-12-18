import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { PageHeader, Card, PageLoading, DataTable, Spinner, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { isOpen, CATEGORIES, type EaFinding } from "../../data/easm";
import { easmFetch } from "../../live/easm";
import { EaFrame } from "./frame";
import { useEa, type Ea } from "./store";
import { Sev, Kev, Epss, CopyMenu, fmtN, openFinding } from "./common";
import {
  useEaGet, Panel, Updated, ErrNote, DemoNote, RiskBarV, openIp, demoPriorities, demoInsights, asSev, riskColor, riskLevel, insightLink, SEV_VAR,
  type AiSummary, type AiQuery, type AiQueryRow, type AiFilters, type AiPriority,
} from "./dashkit";

const EXAMPLES = ["critical known-exploited findings", "exposed redis or mongodb", "risky database ports", "high severity on public hosts", "telnet", "outdated software"];
const PORT_WORDS: Record<string, number> = {
  mysql: 3306, mariadb: 3306, postgres: 5432, postgresql: 5432, redis: 6379, mongo: 27017, mongodb: 27017, elastic: 9200, elasticsearch: 9200, kibana: 5601, memcached: 11211,
  mssql: 1433, oracle: 1521, rdp: 3389, vnc: 5900, ssh: 22, telnet: 23, ftp: 21, smtp: 25, dns: 53, https: 443, http: 80, kafka: 9092, docker: 2375, kubernetes: 6443, winrm: 5985, snmp: 161, ldap: 389, smb: 445, nfs: 2049,
};
const DB_PORTS = [3306, 5432, 6379, 27017, 9200, 11211, 1433, 1521];
const STOP = new Set("show me all the find with having are is scan assets asset i want please that which what how many give let us my and or on for in to a an of at by be do does has have host hosts vuln vulns vulnerability vulnerabilities finding findings service services port ports open list tell about any get from there these those risk risky severity level issues problems currently still".split(" "));
const isPrivate = (ip: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(ip);

/** The server's plain-language parser (ml.parse_query + apply_query), run over the sample inventory in demo mode. */
function localQuery(ea: Ea, text: string): AiQuery {
  const low = text.toLowerCase();
  const f: AiFilters = { severities: [], kev: false, ports: [], category: null, term: "", raw: text, exposed: false, no_endpoint: false, expiring: false, risky: false, admin: false };
  const used: string[] = [];
  for (const s of ["critical", "high", "medium", "low"]) if (new RegExp(`\\b${s}\\b`).test(low)) { f.severities!.push(s); used.push(s); }
  for (const k of ["known exploited", "known-exploited", "actively exploited", "exploited", "kev"]) if (low.includes(k)) { f.kev = true; used.push(k); }
  for (const k of ["internet", "public", "exposed", "exposure", "external", "externally"]) if (new RegExp(`\\b${k}\\b`).test(low)) { f.exposed = true; used.push(k); }
  for (const k of ["no endpoint", "unmanaged", "agentless", "no identity"]) if (low.includes(k)) { f.no_endpoint = true; used.push(k); }
  if (/\brisky?\b/.test(low)) { f.risky = true; used.push("risky", "risk"); }
  const cat = CATEGORIES.find((c) => new RegExp(`\\b${c.split(/[\s/]/)[0].toLowerCase()}\\b`).test(low));
  if (cat) { f.category = cat; used.push(cat.toLowerCase()); }
  for (const m of low.matchAll(/port\s*[:=]?\s*(\d{1,5})/g)) f.ports!.push(Number(m[1]));
  for (const [w, p] of Object.entries(PORT_WORDS)) if (new RegExp(`\\b${w}\\b`).test(low)) { f.ports!.push(p); used.push(w); }
  if (/\b(databases?|dbs?|sql|datastore)\b/.test(low)) { f.ports!.push(...DB_PORTS); used.push("database", "databases", "db", "dbs", "sql", "datastore"); }
  const ips = low.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? [];
  for (const m of low.replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, " ").matchAll(/(?<!\w)(\d{1,5})(?!\w)/g)) { const v = Number(m[1]); if (v > 0 && v <= 65535) f.ports!.push(v); }
  f.ports = [...new Set(f.ports)];
  let rest = ` ${low.replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, " ")} `;
  for (const p of used) for (const t of p.split(/\s+/)) if (t) rest = rest.replace(new RegExp(`\\b${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "g"), " ");
  rest = rest.replace(/\b\d{1,5}\b/g, " ");
  f.term = [...new Set([...rest.split(/\s+/).filter((w) => w.length > 1 && !STOP.has(w)), ...ips])].join(" ");
  const terms = (f.term || "").split(/\s+/).filter(Boolean);
  const hostBy = new Map(ea.hosts.map((h) => [h.id, h]));
  const R: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  let rows = ea.findings.filter(isOpen).filter((x) => {
    const h = hostBy.get(x.hostId);
    if (f.severities!.length && !f.severities!.includes(x.severity)) return false;
    if (f.kev && !x.kev) return false;
    if (f.category && x.category !== f.category) return false;
    if (f.ports!.length && (x.port == null || !f.ports!.includes(x.port))) return false;
    if (f.risky && !f.severities!.length && !(x.severity === "critical" || x.severity === "high" || x.kev)) return false;
    return terms.every((t) => `${x.name} ${x.vulnId} ${h?.hostname ?? ""} ${x.ip}`.toLowerCase().includes(t));
  });
  if (f.exposed) rows = rows.filter((x) => !isPrivate(x.ip));
  if (f.no_endpoint) rows = rows.filter((x) => !hostBy.get(x.hostId)?.hostname);
  rows = rows.sort((a, b) => R[b.severity] - R[a.severity] || b.cvss - a.cvss).slice(0, 200);
  const out: AiQueryRow[] = rows.map((x: EaFinding) => { const h = hostBy.get(x.hostId); return { id: x.id, findingId: x.id, ip: x.ip, port: x.port ?? null, vuln_id: x.vulnId, name: x.name, severity: x.severity, cvss: x.cvss, epss: x.epss, kev: x.kev, category: x.category, status: x.status, hostname: h?.hostname ?? "", org: h?.org ?? "", host_risk: h?.risk ?? 0 }; });
  return { filters: f, count: out.length, rows: out };
}

function filterChips(f?: AiFilters): string[] {
  if (!f) return [];
  const c: string[] = [];
  (f.severities ?? []).forEach((s) => c.push(`severity: ${s}`));
  if (f.kev) c.push("known exploited");
  if (f.exposed) c.push("internet-facing");
  if (f.risky) c.push("risky");
  if (f.admin) c.push("admin interface");
  if (f.expiring) c.push("certificate");
  if (f.no_endpoint) c.push("no reverse DNS");
  if (f.category) c.push(`category: ${f.category}`);
  (f.ports ?? []).forEach((p) => c.push(`port ${p}`));
  if (f.term) c.push(`text: “${f.term}”`);
  return c;
}

function demoSummary(ea: Ea): AiSummary {
  const prio = demoPriorities(ea, 200);
  const fo = ea.findings.filter(isOpen);
  const crit = fo.filter((f) => f.severity === "critical").length, high = fo.filter((f) => f.severity === "high").length, kev = fo.filter((f) => f.kev).length;
  const risky = ea.ports.filter((p) => p.state === "open" && p.risk >= 80).length;
  const exposed = ea.hosts.filter((h) => h.up && !isPrivate(h.ip)).length;
  const score = Math.max(0, Math.min(100, Math.round(Math.min(40, crit * 12 + high * 5 + Math.max(0, fo.length - crit - high)) + Math.min(20, kev * 10) + Math.min(20, risky * 4) + Math.min(20, exposed))));
  const wk = Date.now() - 7 * 864e5, wk2 = Date.now() - 14 * 864e5;
  const cur = ea.changes.filter((c) => new Date(c.at).getTime() >= wk).length, prev = ea.changes.filter((c) => { const t = new Date(c.at).getTime(); return t >= wk2 && t < wk; }).length;
  const bits = [`${exposed} internet-reachable host${exposed === 1 ? "" : "s"}`, `${fo.length} open finding${fo.length === 1 ? "" : "s"}`];
  if (risky) bits.push(`${risky} high-risk service${risky === 1 ? "" : "s"} exposed`);
  if (kev) bits.push(`${kev} known-exploited`);
  return { headline: `${riskLevel(score)} risk: ${bits.join(", ")}.`, risk_level: riskLevel(score), score, top_priorities: prio.slice(0, 5), insight_count: demoInsights(ea).length, open_vulns: fo.length, kev_count: kev, exposed_assets: exposed, trending_up: cur > prev };
}

export function AiCenterPage() {
  const ea = useEa();
  const nav = useNavigate();
  const remote = ea.mode === "remote";
  const [sp, setSp] = useSearchParams();
  const srv = useEaGet<AiSummary>("/ai/summary");
  const demo = useMemo(() => (remote ? undefined : demoSummary(ea)), [remote, ea]);
  const sum = remote ? srv.data : demo;
  const [text, setText] = useState(sp.get("q") ?? "");
  const [ask, setAsk] = useState<{ q: string; busy: boolean; res?: AiQuery; error?: string }>({ q: "", busy: false });
  const [hist, setHist] = useState<string[]>([]);
  const seq = useRef(0);
  const run = async (raw: string) => {
    const q = raw.trim();
    const n = new URLSearchParams(sp); if (q) n.set("q", q); else n.delete("q"); setSp(n, { replace: true });
    if (!q) { setAsk({ q: "", busy: false }); return; }
    setText(q);
    setHist((h) => [q, ...h.filter((x) => x !== q)].slice(0, 8));
    const my = ++seq.current;
    if (!remote) { setAsk({ q, busy: false, res: localQuery(ea, q) }); return; }
    setAsk({ q, busy: true });
    const r = await easmFetch<AiQuery>(`/ai/query?q=${encodeURIComponent(q)}`);
    if (my !== seq.current) return;
    if (!r.ok) setAsk({ q, busy: false, error: r.error || `HTTP ${r.status}` });
    else setAsk({ q, busy: false, res: r.data, error: r.data?.error });
  };
  // a question in the address runs once the page has its data
  const first = useRef(false);
  useEffect(() => { if (!first.current && sp.get("q") && (!remote || !ea.loading)) { first.current = true; void run(sp.get("q") ?? ""); } }); // eslint-disable-line react-hooks/exhaustive-deps

  const known = useMemo(() => new Set(ea.findings.map((f) => f.id)), [ea.findings]);
  const rows = ask.res?.rows ?? [];
  const cols: Column<AiQueryRow>[] = [
    { key: "sev", header: "Severity", width: 100, sort: (r) => ["info", "low", "medium", "high", "critical"].indexOf(asSev(r.severity)), render: (r) => <Sev s={asSev(r.severity)} /> },
    { key: "name", header: "Finding", sort: (r) => r.name, render: (r) => <span className="ea-cell2"><span className="row" style={{ gap: 6, flexWrap: "nowrap" }}>{!!r.kev && <Kev />}<span className="ellipsis strong" title={r.name}>{r.name}</span></span><span className="s mono">{r.vuln_id}</span></span> },
    { key: "asset", header: "Asset", width: 200, sort: (r) => r.ip, render: (r) => <span className="ea-cell2"><span className="mono small">{r.ip}{r.port != null ? <span className="muted">:{r.port}</span> : null}</span><span className="s ellipsis">{r.hostname || r.org || "—"}</span></span> },
    { key: "cat", header: "Category", width: 170, sort: (r) => r.category ?? "", render: (r) => <span className="small ellipsis">{r.category || "—"}</span> },
    { key: "cvss", header: "CVSS", width: 70, align: "right", sort: (r) => r.cvss ?? 0, render: (r) => <span className="mono small">{r.cvss ? r.cvss.toFixed(1) : "—"}</span> },
    { key: "epss", header: "EPSS", width: 70, sort: (r) => r.epss ?? 0, render: (r) => <Epss v={r.epss ?? 0} /> },
    { key: "risk", header: "Host risk", width: 110, sort: (r) => r.host_risk ?? 0, render: (r) => <RiskBarV v={r.host_risk ?? 0} w={44} /> },
  ];
  const openRow = (r: AiQueryRow) => { const id = r.findingId ?? String(r.id); if (known.has(id)) openFinding(id); else openIp(r.ip, ea); };
  const score = sum?.score ?? 0, col = riskColor(score);
  const chips = filterChips(ask.res?.filters);

  return (
    <EaFrame wide>
      <PageHeader title="AI center" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "AI center" }]} actions={remote ? <Updated at={srv.at} onReload={srv.reload} loading={srv.loading} /> : undefined} />
      <div className="ea-dash">
        {!remote && <DemoNote>Sample data. Questions are answered in the browser over the sample inventory; with the console backend they go to the server.</DemoNote>}
        {remote && srv.error && <ErrNote error={srv.error} onRetry={srv.reload} />}
        {remote && srv.loading && !srv.data ? <Card><PageLoading label="Reading the attack surface…" /></Card> : (
          <Card><div className="card-body row" style={{ gap: 20, alignItems: "center", flexWrap: "wrap" }}>
            <div className="ea-score-ring" style={{ width: 104, height: 104 }}>
              <svg width={104} height={104} viewBox="0 0 104 104" role="img" aria-label={`Risk score ${score}`}><circle cx={52} cy={52} r={44} fill="none" stroke="var(--surface-3)" strokeWidth={9} /><circle cx={52} cy={52} r={44} fill="none" stroke={col} strokeWidth={9} strokeLinecap="round" strokeDasharray={`${(score / 100) * 2 * Math.PI * 44} ${2 * Math.PI * 44}`} transform="rotate(-90 52 52)" /></svg>
              <div className="c"><div><b style={{ color: col, fontSize: 26 }}>{score}</b><span>risk score</span></div></div>
            </div>
            <div className="col grow minw0" style={{ gap: 8, flexBasis: 320 }}>
              <div className="row" style={{ gap: 8 }}><Icon name="sparkle" size={18} style={{ color: "var(--violet)" }} /><b style={{ fontSize: 16 }}>Risk assessment</b><span className="ea-pill" style={{ color: col }}>{sum?.risk_level ?? riskLevel(score)}</span></div>
              <div className="ea-headline">{sum?.headline || "Run a scan to give the model evidence to reason over."}</div>
              <div className="row wrap small" style={{ gap: 18, color: "var(--ink-2)" }}>
                <span><b>{fmtN(sum?.open_vulns ?? 0)}</b> open findings</span>
                <span style={{ color: sum?.kev_count ? "var(--crit)" : undefined }}><b>{fmtN(sum?.kev_count ?? 0)}</b> known exploited</span>
                <span><b>{fmtN(sum?.exposed_assets ?? 0)}</b> internet-reachable hosts</span>
                <span className={`ea-trend ${sum?.trending_up ? "up" : "down"}`}><Icon name="trending" size={13} style={sum?.trending_up ? undefined : { transform: "scaleY(-1)" }} />{sum?.trending_up ? "Change rate rising" : "Change rate stable or falling"}</span>
              </div>
            </div>
          </div></Card>
        )}

        <div className="ea-g21">
          <Panel title="Ask about your attack surface" sub="Plain language becomes a structured query over open findings. Severity, KEV, ports, service names, categories, IPs and free text are understood.">
            <form className="ea-ask" onSubmit={(e) => { e.preventDefault(); void run(text); }}>
              <span className="wrap"><Icon name="sparkle" size={16} /><input className="inp" value={text} onChange={(e) => setText(e.target.value)} placeholder="e.g. critical known-exploited findings on public hosts" aria-label="Question" /></span>
              <button className="btn primary" type="submit" disabled={ask.busy || !text.trim()}>{ask.busy ? <Spinner size="sm" /> : <Icon name="send" size={14} />}Ask</button>
            </form>
            <div className="ea-examples" style={{ marginTop: 10 }}>{EXAMPLES.map((x) => <button key={x} type="button" onClick={() => void run(x)}>{x}</button>)}</div>
            {ask.q && (
              <div className="col" style={{ gap: 10, marginTop: 14 }}>
                {ask.error && <div className="callout warn small row" style={{ gap: 8 }}><Icon name="alert" size={14} /><span>This question could not be answered: {ask.error}{/not configured|disabled|api key|model/i.test(ask.error) ? ". An admin can set up the AI provider in External ASM settings." : ""}</span></div>}
                {ask.busy && <div className="small muted row" style={{ gap: 8 }}><Spinner size="sm" />Interpreting your question…</div>}
                {ask.res && <>
                  <div className="row wrap" style={{ gap: 6 }}>
                    <span className="xs muted">Understood as</span>
                    {chips.length ? chips.map((c) => <span key={c} className="ea-chip acc">{c}</span>) : <span className="xs muted">no structured filter, free-text search only</span>}
                    <span className="spacer" />
                    <b className="small">{fmtN(ask.res.count ?? rows.length)} finding{(ask.res.count ?? rows.length) === 1 ? "" : "s"}</b>
                    {(ask.res.count ?? 0) >= 200 && <span className="xs muted">(first 200)</span>}
                  </div>
                </>}
              </div>
            )}
          </Panel>
          <Panel title="Recent questions">
            {hist.length ? <div className="ea-hist">{hist.map((h) => <button key={h} onClick={() => void run(h)}><Icon name="clock" size={12} /><span className="ellipsis">{h}</span></button>)}</div> : <div className="ea-empty-sm">Questions you ask in this session show here.</div>}
          </Panel>
        </div>

        {ask.res && (
          <DataTable<AiQueryRow> rows={rows} columns={cols} rowKey={(r) => String(r.id)} onRowClick={openRow} pageSize={50} dense
            toolbar={<div className="ea-filters" style={{ width: "100%" }}><b className="small">Matching findings</b><span className="spacer" /><CopyMenu what="findings" rows={() => rows.map((r) => ({ severity: r.severity, kev: r.kev ? "yes" : "no", vuln_id: r.vuln_id, name: r.name, ip: r.ip, port: r.port ?? "", hostname: r.hostname ?? "", category: r.category ?? "", cvss: r.cvss ?? "", epss: r.epss ?? "", status: r.status }))} /></div>}
            empty={<div className="ea-empty-sm">No open finding matches that question. Try “critical”, “exposed”, “risky ports” or an IP address.</div>} />
        )}

        <div className="ea-g2">
          <Panel title="Fix these first" sub="The five most exploitable assets" actions={<button className="btn sm ghost" onClick={() => nav("/easm/insights?tab=fix")}>Full list</button>} pad={false}>
            {(sum?.top_priorities ?? []).length ? (
              <table className="ea-mtbl"><tbody>{(sum?.top_priorities ?? []).map((p: AiPriority) => (
                <tr key={p.ip} className="click" onClick={() => openIp(p.ip, ea)}>
                  <td style={{ paddingLeft: 18 }}><span className="col" style={{ gap: 1 }}><span className="mono strong">{p.ip}</span><span className="xs muted">{p.hostname || p.org || "—"}</span></span></td>
                  <td><RiskBarV v={p.score} w={50} /></td>
                  <td><span className="ea-chiprow">{(p.drivers ?? []).slice(0, 2).map((d) => <span key={d} className="ea-chip">{d}</span>)}</span></td>
                </tr>
              ))}</tbody></table>
            ) : <div className="ea-empty-sm">No scored asset yet.</div>}
          </Panel>
          <Panel title="More analysis">
            <div className="ea-list">
              <button className="ea-li" onClick={() => nav("/easm/insights?tab=ai")}><Icon name="sparkle" size={14} style={{ color: "var(--violet)" }} /><span className="main"><span className="t1">Generated insights</span><span className="t2">{fmtN(sum?.insight_count ?? 0)} findings about the surface, most severe first</span></span><Icon name="chevronRight" size={13} /></button>
              <button className="ea-li" onClick={() => nav("/easm/anomalies")}><Icon name="activity" size={14} style={{ color: "var(--high)" }} /><span className="main"><span className="t1">Anomalies</span><span className="t2">Hosts and days with an unusual rate of change</span></span><Icon name="chevronRight" size={13} /></button>
              <button className="ea-li" onClick={() => nav("/easm/insights?tab=fix")}><Icon name="list" size={14} style={{ color: "var(--crit)" }} /><span className="main"><span className="t1">Prioritised remediation queue</span><span className="t2">Every live host ranked by exploitability, with reasons</span></span><Icon name="chevronRight" size={13} /></button>
              <button className="ea-li" onClick={() => nav(insightLink("#qservices"))}><Icon name="plug" size={14} style={{ color: SEV_VAR.high }} /><span className="main"><span className="t1">High-risk services</span><span className="t2">Open services scored 70 or more</span></span><Icon name="chevronRight" size={13} /></button>
            </div>
          </Panel>
        </div>
      </div>
    </EaFrame>
  );
}
