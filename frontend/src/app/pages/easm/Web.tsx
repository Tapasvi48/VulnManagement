import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, Tabs, SearchInput, Card, type Column } from "../../ui/kit";
import { LOBS_SEED } from "../../data/core";
import { useColl, lobName, type EaWeb } from "../../data/easm";
import { EaFrame } from "./frame";
import { GradeBadge, LobTag, Cell, ESelect, CopyMenu, ChipX, agoShort, openHost, hostLob, Shot, BarList, fmtN, Brand, vendorOf } from "./common";
import { SnapshotModal } from "./drawers";

type Tab = "apps" | "tech" | "shots";
const HEADERS = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"];
const HSHORT: Record<string, string> = { "Strict-Transport-Security": "HSTS", "Content-Security-Policy": "CSP", "X-Frame-Options": "XFO", "X-Content-Type-Options": "XCTO", "Referrer-Policy": "Referrer", "Permissions-Policy": "Permissions" };

export function WebPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") as Tab) || "apps";
  const webC = useColl("web");
  const web = webC.rows;
  const hosts = useColl("hosts").rows;
  const targets = useColl("targets").rows;
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [tech, setTech] = useState(sp.get("tech") ?? "");
  const [missing, setMissing] = useState("");
  const [status, setStatus] = useState("");
  const [lob, setLob] = useState("");
  const [snap, setSnap] = useState<EaWeb | null>(null);
  const hmap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const tmap = useMemo(() => new Map(targets.map((t) => [t.id, t])), [targets]);
  const lobOf = (w: EaWeb) => { const h = hmap.get(w.hostId); return h ? hostLob(h, tmap) : undefined; };
  const rows = web.filter((w) => (!q || `${w.url} ${w.title} ${w.server} ${w.tech.join(" ")}`.toLowerCase().includes(q.toLowerCase())) && (!tech || w.tech.some((t) => t.toLowerCase().startsWith(tech.toLowerCase()))) && (!missing || w.missingHeaders.includes(missing)) && (!status || String(Math.floor(w.status / 100)) === status) && (!lob || lobOf(w) === lob));
  const techs = useMemo(() => { const m = new Map<string, number>(); for (const w of web) for (const t of w.tech) { const k = t.split(/[ :/]/)[0]; m.set(k, (m.get(k) ?? 0) + 1); } return [...m.entries()].sort((a, b) => b[1] - a[1]); }, [web]);
  const cols: Column<EaWeb>[] = [
    { key: "url", header: "Web service", sort: (w) => w.url, width: 300, render: (w) => <Cell sub={w.title || <span className="faint">no title</span>} title={`${w.url} — ${w.title}`}><span className="mono small">{w.url}</span>{w.api && <span className="tag" style={{ marginLeft: 6 }}>API</span>}</Cell> },
    { key: "status", header: "Status", sort: (w) => w.status, render: (w) => <span className={`ea-pill ${w.status >= 500 ? "bad" : w.status >= 400 ? "demo" : w.status >= 300 ? "info" : "live"}`}>{w.status}</span> },
    { key: "tech", header: "Technology", render: (w) => <span className="row wrap" style={{ gap: 4, maxWidth: 260 }}>{w.tech.slice(0, 4).map((t) => <span key={t} className="tag" title={t}><Brand name={vendorOf(t) ?? t.split(/[ :/]/)[0]}>{t}</Brand></span>)}{w.tech.length > 4 && <span className="small faint">+{w.tech.length - 4}</span>}</span> },
    { key: "edge", header: "Edge", sort: (w) => w.cdn ?? w.waf ?? "", render: (w) => <Cell>{[w.cdn, w.waf && `WAF: ${w.waf}`].filter(Boolean).join(" · ") || <span className="faint">direct</span>}</Cell> },
    { key: "tls", header: "TLS", sort: (w) => w.tlsGrade ?? "Z", render: (w) => (w.scheme === "https" ? <GradeBadge g={w.tlsGrade} /> : <span className="ea-pill bad">HTTP</span>) },
    { key: "hdr", header: "Security headers", sort: (w) => w.missingHeaders.length, render: (w) => <span className="ea-hdrs">{HEADERS.map((h) => <span key={h} className={w.missingHeaders.includes(h) ? "miss" : "ok"} title={`${h}: ${w.missingHeaders.includes(h) ? "missing" : "present"}`}>{HSHORT[h]}</span>)}</span> },
    { key: "lob", header: "LOB", sort: (w) => lobName(lobOf(w)), render: (w) => <LobTag id={lobOf(w)} /> },
    { key: "seen", header: "Last seen", sort: (w) => w.lastSeen, render: (w) => <span className="small">{agoShort(w.lastSeen)}</span> },
  ];
  const any = q || tech || missing || status || lob;
  const filters = (
    <div className="ea-filters">
      <SearchInput value={q} onChange={setQ} placeholder="URL, title, server, technology" />
      <ESelect value={tech} onChange={setTech} placeholder="Any technology" options={techs.slice(0, 40).map(([k, v]) => ({ value: k, label: `${k} (${v})` }))} />
      <ESelect value={missing} onChange={setMissing} placeholder="Any headers" options={HEADERS.map((h) => ({ value: h, label: `Missing ${HSHORT[h]}` }))} />
      <ESelect value={status} onChange={setStatus} placeholder="Any status" options={[{ value: "2", label: "2xx" }, { value: "3", label: "3xx redirect" }, { value: "4", label: "4xx" }, { value: "5", label: "5xx" }]} />
      <ESelect value={lob} onChange={setLob} placeholder="All LOBs" options={LOBS_SEED.map((l) => ({ value: l.id, label: l.name }))} />
      {any && <ChipX label="Clear filters" onClear={() => { setQ(""); setTech(""); setMissing(""); setStatus(""); setLob(""); }} />}
      {webC.loading && <span className="small muted">Loading…</span>}
      {webC.error && <span className="ea-pill bad" title={webC.error}>Load failed</span>}
      <span className="spacer" /><span className="small muted">{fmtN(rows.length)} of {fmtN(web.length)}</span>
    </div>
  );
  return (
    <EaFrame wide>
      <PageHeader title="Web apps" crumbs={[{ label: "External ASM", to: "/easm" }]} actions={<CopyMenu what="web services" rows={() => rows.map((w) => ({ url: w.url, status: w.status, title: w.title, server: w.server, tech: w.tech.join("; "), cdn: w.cdn ?? "", waf: w.waf ?? "", tls_grade: w.tlsGrade ?? "", missing_headers: w.missingHeaders.join("; "), lob: lobName(lobOf(w)), last_seen: w.lastSeen }))} />} />
      <Tabs value={tab} onChange={(t) => setSp(t === "apps" ? {} : { tab: t })} tabs={[{ value: "apps", label: "Web services", count: web.length }, { value: "tech", label: "Technologies", count: techs.length }, { value: "shots", label: "Screenshots" }]} />
      {tab === "apps" && <>{filters}<DataTable rows={rows} columns={cols} rowKey={(w) => w.id} onRowClick={(w) => openHost(w.hostId)} initialSort={{ key: "hdr", dir: "desc" }} /></>}
      {tab === "tech" && <Tech web={web} onPick={(t) => { setTech(t); setSp({}); }} />}
      {tab === "shots" && <>{filters}
        <div className="ea-shots">{rows.slice(0, 120).map((w) => (
          <div key={w.id} className="ea-shotcard" onClick={() => setSnap(w)} role="button" tabIndex={0}>
            <Shot url={w.url} title={w.title} seed={w.shot} status={w.status} />
            <div className="row small" style={{ gap: 6 }}><span className="ellipsis grow mono" title={w.url}>{w.url.replace(/^https?:\/\//, "")}</span><span className="faint">{w.status}</span></div>
          </div>
        ))}</div>
        {rows.length > 120 && <div className="small muted">Showing 120 of {rows.length}. Narrow with the filters.</div>}
      </>}
      {snap && <SnapshotModal url={snap.url} title={snap.title} server={snap.server} onClose={() => setSnap(null)} />}
    </EaFrame>
  );
}

function Tech({ web, onPick }: { web: EaWeb[]; onPick: (t: string) => void }) {
  const data = useMemo(() => {
    const m = new Map<string, { name: string; versions: Map<string, number>; n: number }>();
    for (const w of web) for (const t of w.tech) { const [name, ...rest] = t.split(/[ :/]/); const v = rest.join(" ") || "—"; const x = m.get(name) ?? { name, versions: new Map(), n: 0 }; x.n++; x.versions.set(v, (x.versions.get(v) ?? 0) + 1); m.set(name, x); }
    return [...m.values()].sort((a, b) => b.n - a.n);
  }, [web]);
  const hdr = HEADERS.map((h) => ({ h, n: web.filter((w) => w.missingHeaders.includes(h)).length }));
  return (
    <div className="ea-grid-2-1">
      <div className="card flat"><table className="tbl"><thead><tr><th>Technology</th><th style={{ textAlign: "right" }}>Services</th><th>Versions seen</th></tr></thead>
        <tbody>{data.map((d) => <tr key={d.name} style={{ cursor: "pointer" }} onClick={() => onPick(d.name)}><td><Brand name={vendorOf(d.name) ?? d.name}><b>{d.name}</b></Brand></td><td className="mono" style={{ textAlign: "right" }}>{d.n}</td><td className="small"><span className="row wrap" style={{ gap: 4 }}>{[...d.versions.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([v, n]) => <span key={v} className="tag mono">{v} · {n}</span>)}</span></td></tr>)}</tbody></table></div>
      <Card title="Missing security headers" sub={`Across ${web.length} web services`}>
        <BarList rows={hdr.map(({ h, n }) => ({ label: h, value: n, color: n / Math.max(1, web.length) > 0.5 ? "var(--high)" : "var(--med)" }))} max={web.length} />
      </Card>
    </div>
  );
}
