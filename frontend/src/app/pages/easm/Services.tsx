import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, Tabs, SearchInput, Card, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { LOBS_SEED } from "../../data/core";
import { useColl, telcoClassify, TELCO, lobName, isOpen, type EaPort, type TelcoRule } from "../../data/easm";
import { EaFrame } from "./frame";
import { BrandIcon } from "../../ui/brands";
import { RiskMeter, LobTag, Cell, ESelect, CopyMenu, ChipX, agoShort, openHost, hostLob, fmtN, IpLink, Sev, BarList, Brand, vendorOf } from "./common";

type Tab = "all" | "telecom" | "ports";

export function ServicesPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") as Tab) || "all";
  const portsC = useColl("ports");
  const ports = portsC.rows;
  const hosts = useColl("hosts").rows;
  const targets = useColl("targets").rows;
  const findings = useColl("findings").rows;
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [risky, setRisky] = useState(sp.get("risk") === "1");
  const [proto, setProto] = useState("");
  const [lob, setLob] = useState("");
  const [surface, setSurface] = useState("");
  const [isNew, setIsNew] = useState(false);
  const hmap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const tmap = useMemo(() => new Map(targets.map((t) => [t.id, t])), [targets]);
  const fcount = useMemo(() => { const m = new Map<string, number>(); for (const f of findings) if (isOpen(f) && f.port) { const k = `${f.hostId}|${f.port}`; m.set(k, (m.get(k) ?? 0) + 1); } return m; }, [findings]);
  const lobOf = (p: EaPort) => { const h = hmap.get(p.hostId); return h ? hostLob(h, tmap) : undefined; };
  const match = (p: EaPort) => {
    if (risky && p.risk < 70) return false;
    if (proto && p.proto !== proto) return false;
    if (lob && lobOf(p) !== lob) return false;
    if (surface && hmap.get(p.hostId)?.surface !== surface) return false;
    if (isNew && p.baselined) return false;
    if (!q) return true;
    const s = q.toLowerCase();
    if (/^\d+$/.test(s)) return String(p.port) === s;
    if (s === "db") return /sql|mongo|redis|elastic|cassandra|oracle|postgres|memcache|couch/i.test(`${p.service} ${p.product}`);
    return `${p.ip} ${p.service} ${p.product} ${p.version} ${p.banner ?? ""} ${p.title ?? ""} ${hmap.get(p.hostId)?.hostname ?? ""}`.toLowerCase().includes(s);
  };
  const rows = ports.filter(match);
  const telco = useMemo(() => ports.map((p) => ({ p, t: telcoClassify(p.port, p.proto, p.service, p.product, p.title) })).filter((x): x is { p: EaPort; t: TelcoRule } => !!x.t), [ports]);
  const cols: Column<EaPort>[] = [
    { key: "ip", header: "Host", sort: (p) => p.ip, width: 200, render: (p) => <Cell sub={hmap.get(p.hostId)?.hostname || undefined}><IpLink host={p.hostId} ip={p.ip} /></Cell> },
    { key: "port", header: "Port", sort: (p) => p.port, render: (p) => <span className="mono">{p.port}<span className="faint">/{p.proto}</span></span> },
    { key: "svc", header: "Service", sort: (p) => p.service, width: 260, render: (p) => { const t = telcoClassify(p.port, p.proto, p.service, p.product, p.title); return <Cell sub={p.banner || p.title} title={`${p.service} ${p.product} ${p.version}`}><span className="row" style={{ gap: 6 }}>{t && <span className="ea-pill bad" style={{ height: 18 }} title={t.risk}><Icon name="wifi" size={11} />{t.short}</span>}<b>{p.service}</b><span className="small row" style={{ gap: 4, minWidth: 0 }}>{vendorOf(p.product, p.title) && <BrandIcon name={vendorOf(p.product, p.title)!} size={13} />}<span className="ellipsis">{p.product} <span className="mono">{p.version}</span></span></span>{p.tls && <Icon name="lock" size={12} style={{ color: "var(--ink-3)" }} />}</span></Cell>; } },
    { key: "risk", header: "Risk", sort: (p) => p.risk, render: (p) => <RiskMeter v={p.risk} /> },
    { key: "find", header: "Findings", align: "right", sort: (p) => fcount.get(`${p.hostId}|${p.port}`) ?? 0, render: (p) => { const n = fcount.get(`${p.hostId}|${p.port}`) ?? 0; return n ? <span className="mono" style={{ color: "var(--high)" }}>{n}</span> : <span className="faint">—</span>; } },
    { key: "lob", header: "LOB", sort: (p) => lobName(lobOf(p)), render: (p) => <LobTag id={lobOf(p)} /> },
    { key: "base", header: "Baseline", sort: (p) => (p.baselined ? 1 : 0), render: (p) => (p.baselined ? <span className="small muted">baselined</span> : <span className="ea-pill info">new</span>) },
    { key: "first", header: "First seen", sort: (p) => p.firstSeen, render: (p) => <span className="small">{agoShort(p.firstSeen)}</span> },
    { key: "last", header: "Last seen", sort: (p) => p.lastSeen, render: (p) => <span className="small">{agoShort(p.lastSeen)}</span> },
  ];
  const any = q || risky || proto || lob || surface || isNew;
  return (
    <EaFrame wide>
      <PageHeader title="Services & ports" crumbs={[{ label: "External ASM", to: "/easm" }]} actions={<CopyMenu what="services" rows={() => rows.map((p) => ({ ip: p.ip, hostname: hmap.get(p.hostId)?.hostname ?? "", port: p.port, proto: p.proto, service: p.service, product: p.product, version: p.version, risk: p.risk, telecom: telcoClassify(p.port, p.proto, p.service, p.product, p.title)?.short ?? "", lob: lobName(lobOf(p)), baselined: p.baselined, first_seen: p.firstSeen, last_seen: p.lastSeen }))} />} />
      <Tabs value={tab} onChange={(t) => setSp(t === "all" ? {} : { tab: t })} tabs={[{ value: "all", label: "All services", count: ports.length }, { value: "telecom", label: "Telecom & management", count: telco.length }, { value: "ports", label: "By port" }]} />
      {tab === "all" && <>
        <div className="ea-filters">
          <SearchInput value={q} onChange={setQ} placeholder="Port, service, product, banner (try 3389 or db)" />
          <ESelect value={surface} onChange={setSurface} placeholder="Any surface" options={[{ value: "external", label: "External" }, { value: "internal", label: "Internal" }]} />
          <ESelect value={proto} onChange={setProto} placeholder="Any protocol" options={["tcp", "udp", "sctp"]} />
          <ESelect value={lob} onChange={setLob} placeholder="All LOBs" options={LOBS_SEED.map((l) => ({ value: l.id, label: l.name }))} />
          <label className="row small" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={risky} onChange={(e) => setRisky(e.target.checked)} />Risk ≥ 70</label>
          <label className="row small" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={isNew} onChange={(e) => setIsNew(e.target.checked)} />Not in baseline</label>
          {any && <ChipX label="Clear filters" onClear={() => { setQ(""); setRisky(false); setProto(""); setLob(""); setSurface(""); setIsNew(false); }} />}
          {portsC.loading && <span className="small muted">Loading…</span>}
          {portsC.error && <span className="ea-pill bad" title={portsC.error}>Load failed</span>}
          <span className="spacer" /><span className="small muted">{fmtN(rows.length)} of {fmtN(ports.length)}</span>
        </div>
        <DataTable rows={rows} columns={cols} rowKey={(p) => p.id} onRowClick={(p) => openHost(p.hostId)} initialSort={{ key: "risk", dir: "desc" }} />
      </>}
      {tab === "telecom" && <Telecom list={telco} hmap={hmap} lobOf={lobOf} />}
      {tab === "ports" && <ByPort ports={ports} onPick={(port) => { setQ(String(port)); setSp({}); }} />}
    </EaFrame>
  );
}

function Telecom({ list, hmap, lobOf }: { list: { p: EaPort; t: TelcoRule }[]; hmap: Map<string, { surface: string; hostname: string }>; lobOf: (p: EaPort) => string | undefined }) {
  const [ext, setExt] = useState("external");
  const shown = list.filter((x) => !ext || hmap.get(x.p.hostId)?.surface === ext);
  const groups = TELCO.map((r) => ({ r, items: shown.filter((x) => x.t.key === r.key) })).filter((g) => g.items.length);
  const planes = [...new Set(TELCO.map((r) => r.plane))];
  return (
    <>
      <div className="callout warn"><Icon name="wifi" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>
        Mobile-network signalling (SS7/SIGTRAN, Diameter, GTP, PFCP, SIP, SMPP) is built on trust between operators and should only be reachable from the IPX/GRX and named roaming partners, behind signalling firewalls. Management planes (BMC, EMS/OSS, NETCONF, SNMP, TR-069) control the network itself. Any of these on the public internet is treated as high risk, whatever the scanner's CVE count says.
      </div></div>
      <div className="ea-filters"><ESelect value={ext} onChange={setExt} placeholder="Internal and external" options={[{ value: "external", label: "Internet-facing only" }, { value: "internal", label: "Internal only" }]} /><span className="small muted">{shown.length} exposure(s) across {groups.length} element type(s)</span>
        <span className="spacer" /><CopyMenu what="telecom exposures" rows={() => shown.map(({ p, t }) => ({ ip: p.ip, port: p.port, proto: p.proto, element: t.element, plane: t.plane, severity: t.severity, service: p.service, product: p.product, lob: lobName(lobOf(p)) }))} /></div>
      <div className="ea-plcount">{planes.map((pl) => { const n = shown.filter((x) => x.t.plane === pl).length; return <div key={pl} className={`ea-plc ${n ? "hot" : ""}`}><b>{n}</b><span>{pl}</span></div>; })}</div>
      {groups.length === 0 && <div className="ea-empty-sm"><Icon name="checkCircle" size={18} /> No telecom or management plane found on this surface.</div>}
      {groups.map(({ r, items }) => (
        <Card key={r.key} title={<span className="row" style={{ gap: 8 }}><Sev s={r.severity} /><b>{r.element}</b><span className="tag">{r.plane}</span></span>} sub={r.short} actions={<span className="mono small">{items.length} listener(s)</span>}>
          <div className="ea-grid-1-1">
            <div className="col" style={{ gap: 8 }}>
              <div className="small"><b>Why it matters.</b> {r.risk}</div>
              <div className="small"><b>What to do.</b> {r.guidance}</div>
            </div>
            <div className="ea-tbl-scroll" style={{ maxHeight: 240 }}><table className="tbl"><thead><tr><th>Host</th><th>Port</th><th>Product</th><th>LOB</th></tr></thead>
              <tbody>{items.map(({ p }) => <tr key={p.id} style={{ cursor: "pointer" }} onClick={() => openHost(p.hostId)}><td><span className="mono small">{p.ip}</span><div className="faint small ellipsis" style={{ maxWidth: 180 }}>{hmap.get(p.hostId)?.hostname}</div></td><td className="mono small">{p.port}/{p.proto}</td><td className="small ellipsis" style={{ maxWidth: 180 }}>{p.product} {p.version}</td><td><LobTag id={lobOf(p)} /></td></tr>)}</tbody></table></div>
          </div>
        </Card>
      ))}
    </>
  );
}

function ByPort({ ports, onPick }: { ports: EaPort[]; onPick: (port: number) => void }) {
  const by = useMemo(() => { const m = new Map<string, { port: number; proto: string; n: number; svc: Map<string, number>; max: number }>(); for (const p of ports) { const k = `${p.port}/${p.proto}`; const x = m.get(k) ?? { port: p.port, proto: p.proto, n: 0, svc: new Map(), max: 0 }; x.n++; x.max = Math.max(x.max, p.risk); x.svc.set(p.product || p.service, (x.svc.get(p.product || p.service) ?? 0) + 1); m.set(k, x); } return [...m.values()].sort((a, b) => b.n - a.n); }, [ports]);
  const prods = useMemo(() => { const m = new Map<string, number>(); for (const p of ports) if (p.product) m.set(p.product, (m.get(p.product) ?? 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12); }, [ports]);
  return (
    <div className="ea-grid-2-1">
      <div className="card flat"><table className="tbl"><thead><tr><th>Port</th><th style={{ textAlign: "right" }}>Hosts</th><th>Top products</th><th style={{ textAlign: "right" }}>Max risk</th></tr></thead>
        <tbody>{by.slice(0, 60).map((x) => { const t = telcoClassify(x.port, x.proto); return (
          <tr key={`${x.port}/${x.proto}`} style={{ cursor: "pointer" }} onClick={() => onPick(x.port)}><td><span className="mono">{x.port}<span className="faint">/{x.proto}</span></span>{t && <span className="ea-pill bad" style={{ height: 18, marginLeft: 6 }}>{t.short}</span>}</td><td className="mono" style={{ textAlign: "right" }}>{x.n}</td>
            <td className="small ellipsis" style={{ maxWidth: 320 }}>{[...x.svc.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => `${k} (${v})`).join(", ")}</td><td style={{ textAlign: "right" }}><RiskMeter v={x.max} /></td></tr>); })}</tbody></table></div>
      <Card title="Products seen">
        <BarList rows={prods.map(([k, v]) => ({ label: <Brand name={vendorOf(k)}>{k}</Brand>, title: k, value: v, color: "var(--accent)" }))} />
      </Card>
    </div>
  );
}
