import { useMemo, useState } from "react";
import { useSearchParams, useNavigate } from "react-router-dom";
import { PageHeader, Tabs, SearchInput, Card, PageLoading } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { isOpen, SEV_RANK, type AssetType } from "../../data/easm";
import { EaFrame } from "./frame";
import { useEa, type Ea } from "./store";
import { RelGraph, GraphLegend, relationsOf, resolveEntity, findingsOf, hostsOf, type Node } from "./entity";
import { openEntity, openFinding, ASSET_LABEL, ASSET_ICON, SevStack, sevCounts, fmtN } from "./common";
import { SeedMap } from "./Query";
import { SurfaceMap } from "./SurfaceMap";

const TYPES: AssetType[] = ["ip", "domain", "subdomain", "webapp", "service", "certificate", "technology", "netblock", "asn", "cloud"];

/** Search candidates across every inventory type, ranked by exposure. */
function candidates(ea: Ea, q: string) {
  const s = q.trim().toLowerCase();
  const out: { type: AssetType; id: string; label: string; sub: string; w: number }[] = [];
  const sev = (hostId: string) => ea.findings.filter((f) => f.hostId === hostId && isOpen(f)).reduce((m, f) => Math.max(m, SEV_RANK[f.severity]), 0);
  const add = (type: AssetType, id: string, label: string, sub: string, w: number) => { if (!s || `${label} ${sub}`.toLowerCase().includes(s)) out.push({ type, id, label, sub, w }); };
  ea.hosts.forEach((h) => add("ip", h.id, h.ip, h.hostname || h.org, h.risk + sev(h.id) * 5));
  ea.domains.forEach((d) => add("domain", d.id, d.domain, d.registrar, 60));
  ea.subdomains.forEach((x) => add("subdomain", x.id, x.host, x.cname ? `CNAME ${x.cname}` : x.ips.join(", "), x.live ? 40 : 20));
  ea.web.forEach((w) => add("webapp", w.id, w.url, w.title, 30));
  ea.certs.forEach((c) => add("certificate", c.id, c.cn, c.issuer, 15));
  ea.techs.forEach((t) => add("technology", t.id, t.name, t.category, 10 + t.hosts.length));
  ea.netblocks.forEach((n) => add("netblock", n.id, n.cidr, n.holder, 25));
  ea.asns.forEach((a) => add("asn", a.id, a.asn, a.holder, 25));
  ea.cloud.forEach((c) => add("cloud", c.id, c.name, `${c.provider} ${c.kind}`, c.risk));
  return out.sort((a, b) => b.w - a.w).slice(0, 40);
}

export function GraphPage() {
  const [sp, setSp] = useSearchParams();
  const raw = sp.get("view");
  // ?focus=type:id (links from the entity drawer) opens the relationship explorer; the surface map is the default
  const view = raw === "seed" ? "seed" : raw === "entity" || (!raw && sp.get("focus")) ? "entity" : "map";
  const change = (v: string) => {
    if (v === "map") return setSp({ view: "map" });
    const n = new URLSearchParams(sp); n.set("view", v); if (v === "seed") n.delete("focus"); setSp(n);
  };
  return (
    <EaFrame wide>
      <PageHeader title="Asset graph" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Graph" }]} />
      <Tabs value={view} onChange={change} tabs={[{ value: "map", label: "Surface map" }, { value: "entity", label: "Explore relationships" }, { value: "seed", label: "Seed map" }]} />
      {view === "map" ? <SurfaceMap /> : view === "entity" ? <Explorer /> : <SeedMap />}
    </EaFrame>
  );
}

function Explorer() {
  const ea = useEa();
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState("");
  const [hide, setHide] = useState<string[]>([]);
  const focusRaw = sp.get("focus") ?? "";
  const [ft, ...rest] = focusRaw.split(":");
  const fid = rest.join(":");
  const fallback = useMemo(() => candidates(ea, "")[0], [ea]);
  const focus = TYPES.includes(ft as AssetType) && fid ? { type: ft as AssetType, id: fid } : fallback ? { type: fallback.type, id: fallback.id } : null;
  const [trail, setTrail] = useState<{ type: AssetType; id: string }[]>([]);
  const go = (type: AssetType, id: string) => {
    if (focus) setTrail((t) => [...t.filter((x) => !(x.type === focus.type && x.id === focus.id)), focus].slice(-6));
    const n = new URLSearchParams(sp); n.set("focus", `${type}:${id}`); setSp(n);
  };
  const pick = (n: Node) => {
    if (n.type === "finding") return openFinding(n.id);
    if (n.type === "seed") return nav("/easm/discovery");
    go(n.type, n.id);
  };
  const list = useMemo(() => candidates(ea, q), [ea, q]);
  if (!focus) return <Card>{ea.loading ? <PageLoading label="Loading the inventory…" /> : <div className="ea-empty-sm">Nothing to draw yet. Assets appear here after the first discovery run.</div>}</Card>;
  const info = resolveEntity(ea, focus.type, focus.id);
  const rel = relationsOf(ea, focus.type, focus.id);
  const nodes = rel.filter((n) => !hide.includes(n.type));
  const types = [...new Set(rel.map((n) => n.type))];
  const fs = findingsOf(ea, focus.type, focus.id).filter(isOpen);
  const hs = hostsOf(ea, focus.type, focus.id);
  return (
    <div className="ea-graphx">
      <div className="card ea-graphx-side">
        <div className="card-body col" style={{ gap: 10 }}>
          <SearchInput value={q} onChange={setQ} placeholder="Find an IP, name, certificate…" />
          <div className="ea-list ea-graphx-list">
            {list.map((c) => (
              <button key={`${c.type}:${c.id}`} className={`ea-li ${focus.type === c.type && focus.id === c.id ? "on" : ""}`} onClick={() => go(c.type, c.id)}>
                <Icon name={ASSET_ICON[c.type]} size={14} />
                <span className="main"><span className="t1 mono">{c.label}</span><span className="t2">{c.sub}</span></span>
              </button>
            ))}
            {!list.length && <div className="small muted">No match.</div>}
          </div>
        </div>
      </div>
      <div className="card minw0">
        <div className="card-head">
          <Icon name={ASSET_ICON[focus.type]} size={16} />
          <h3 className="ellipsis" title={info.title}>{info.title}</h3>
          <span className="tag">{ASSET_LABEL[focus.type].replace(/s$/, "")}</span>
          <span className="spacer" />
          <button className="btn sm" onClick={() => openEntity(focus.type, focus.id)}><Icon name="eye" size={13} />Details</button>
        </div>
        <div className="card-body col" style={{ gap: 10 }}>
          {trail.length > 0 && <div className="ea-trail">{trail.map((t, i) => <button key={i} className="ea-trail-i" onClick={() => go(t.type, t.id)}>{resolveEntity(ea, t.type, t.id).title}</button>)}<span className="ea-trail-i cur">{info.title}</span></div>}
          {!info.exists ? <div className="ea-empty-sm">This asset is no longer in the inventory.</div> : <RelGraph center={{ label: info.title, type: focus.type }} nodes={nodes} onPick={pick} height={480} />}
          <div className="row wrap" style={{ gap: 8 }}>
            <GraphLegend types={types} />
            <span className="spacer" />
            {types.map((t) => <button key={t} className={`fchip ${hide.includes(t) ? "" : "active"}`} onClick={() => setHide((h) => (h.includes(t) ? h.filter((x) => x !== t) : [...h, t]))}>{t === "ip" ? "IP" : t}</button>)}
          </div>
          <div className="xs faint">Click a node to move the graph to it. Hosts with the same IP in two lines of business are separate nodes; they are never merged by address.</div>
        </div>
      </div>
      <div className="card ea-graphx-side">
        <div className="card-head"><h3>Around this asset</h3></div>
        <div className="card-body col" style={{ gap: 12 }}>
          <div className="ea-kv">
            <div className="r"><span className="k">Hosts</span><span className="v">{fmtN(hs.length)}</span></div>
            <div className="r"><span className="k">Related assets</span><span className="v">{fmtN(rel.filter((n) => n.type !== "finding").length)}</span></div>
            <div className="r"><span className="k">Open exposures</span><span className="v">{fmtN(fs.length)}</span></div>
          </div>
          {fs.length > 0 && <SevStack counts={sevCounts(fs)} />}
          <div className="ea-list">{[...fs].sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]).slice(0, 8).map((f) => (
            <button key={f.id} className="ea-li" onClick={() => openFinding(f.id)}><span className={`ea-sevdot ${f.severity}`} /><span className="main"><span className="t1">{f.name}</span><span className="t2">{f.ip}{f.port ? `:${f.port}` : ""}</span></span></button>
          ))}</div>
          {!fs.length && <div className="small muted">No open exposure on or under this asset.</div>}
        </div>
      </div>
    </div>
  );
}
