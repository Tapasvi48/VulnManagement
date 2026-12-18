/**
 * Surface map: the whole external attack surface as one zoomable relationship map
 * (organisation → seed → domain → sub-domain → IP → service → certificate).
 * Remote mode takes seeds and the riskiest live hosts from GET /graph and hangs the inventory around them;
 * demo mode draws the sample inventory. Radial tree layout, written here (no graph library).
 */
import { useEffect, useMemo, useRef, useState, type PointerEvent as RPointerEvent } from "react";
import { useNavigate } from "react-router-dom";
import { Card, PageLoading, SearchInput, Toggle } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { isOpen, daysLeft, SEV_RANK, type AssetType, type EaSev } from "../../data/easm";
import { useEa, type Ea } from "./store";
import { ESelect, openEntity, fmtN } from "./common";
import { useEaGet, ErrNote, Updated, RiskBarV, riskColor, SEV_VAR, type SrvGraph } from "./dashkit";

type NT = "org" | "seed" | "domain" | "subdomain" | "ip" | "service" | "cert";
const TYPES: NT[] = ["seed", "domain", "subdomain", "ip", "service", "cert"];
const LABEL: Record<NT, string> = { org: "Organisation", seed: "Seeds", domain: "Domains", subdomain: "Sub-domains", ip: "IP addresses", service: "Services", cert: "Certificates" };
const ONE: Record<NT, string> = { org: "Organisation", seed: "Seed", domain: "Domain", subdomain: "Sub-domain", ip: "IP address", service: "Service", cert: "Certificate" };
const LEVEL: Record<NT, number> = { org: 0, seed: 1, domain: 2, subdomain: 3, ip: 4, service: 5, cert: 6 };
const SIZE: Record<NT, number> = { org: 15, seed: 12, domain: 9, subdomain: 6, ip: 7, service: 5, cert: 5 };
const COLOR: Record<NT, string> = { org: "var(--ink)", seed: "var(--accent)", domain: "var(--info)", subdomain: "var(--violet)", ip: "var(--ink-3)", service: "var(--ink-4)", cert: "var(--low)" };
const CAP = 600;
const PER_HOST_SVC = 6, PER_HOST_CERT = 3;

interface GNode { id: string; type: NT; label: string; sub: string; parent: string | null; risk: number; sev?: EaSev; telco?: boolean; warn?: boolean; ref?: { type: AssetType; id: string }; seed?: string }
interface Built { nodes: GNode[]; extra: [string, string][]; totals: Record<NT, number>; capped: boolean }

function nodeColor(n: GNode) {
  if (n.type === "ip") return riskColor(n.risk);
  if (n.type === "service") return n.risk >= 75 ? "var(--high)" : COLOR.service;
  if (n.type === "cert") return n.warn ? "var(--crit)" : COLOR.cert;
  if (n.type === "subdomain" && n.warn) return "var(--high)";
  return COLOR[n.type];
}

function build(ea: Ea, srv?: SrvGraph): Built {
  const totals: Record<NT, number> = { org: 1, seed: 0, domain: 0, subdomain: 0, ip: 0, service: 0, cert: 0 };
  const nodes: GNode[] = [{ id: "org", type: "org", label: "Organisation", sub: "Your external attack surface", parent: null, risk: 0 }];
  const has = new Set<string>(["org"]);
  const extra: [string, string][] = [];
  const add = (n: GNode) => { if (has.has(n.id)) return false; nodes.push(n); has.add(n.id); return true; };
  const full = () => nodes.length >= CAP;
  let capped = false;

  // seeds
  const seeds = srv?.targets ? srv.targets.map((t) => ({ id: String(t.id), label: t.label || t.value, value: t.value, n: t.host_count })) : ea.targets.filter((t) => t.enabled).map((t) => ({ id: t.id, label: t.label || t.value, value: t.value, n: 0 }));
  totals.seed = seeds.length;
  for (const s of seeds) add({ id: `s:${s.id}`, type: "seed", label: s.label, sub: s.value + (s.n ? ` · ${fmtN(s.n)} live hosts` : ""), parent: "org", risk: 0, seed: `s:${s.id}` });
  const seedOf = (tid?: string | null) => (tid && has.has(`s:${tid}`) ? `s:${tid}` : "org");

  // worst open severity per IP
  const worst = new Map<string, EaSev>(), telcoIp = new Set<string>();
  for (const f of ea.findings) if (isOpen(f)) { const w = worst.get(f.ip); if (!w || SEV_RANK[f.severity] > SEV_RANK[w]) worst.set(f.ip, f.severity); if (f.telco) telcoIp.add(f.ip); }

  // domains
  totals.domain = ea.domains.length;
  for (const d of ea.domains) { if (full()) { capped = true; break; } add({ id: `d:${d.id}`, type: "domain", label: d.domain, sub: d.registrar ? `Registrar ${d.registrar}` : "Domain", parent: seedOf(d.targetId), risk: 0, ref: { type: "domain", id: d.id } }); }

  // hosts, riskiest first (the server already ranks and caps /graph by risk)
  const hostById = new Map(ea.hosts.map((h) => [h.ip, h]));
  const hosts = srv?.hosts
    ? srv.hosts.map((h) => ({ ip: h.ip, targetId: String(h.target_id), risk: h.risk ?? 0, hostname: h.hostname ?? "", ports: h.open_ports ?? 0, svc: h.svc ?? "", telco: !!h.telco, id: hostById.get(h.ip)?.id }))
    : [...ea.hosts].filter((h) => h.up).sort((a, b) => b.risk - a.risk).map((h) => ({ ip: h.ip, targetId: h.targetId, risk: h.risk, hostname: h.hostname, ports: 0, svc: "", telco: false, id: h.id as string | undefined }));
  totals.ip = srv?.total_hosts ?? hosts.length;
  const subsByIp = new Map<string, typeof ea.subdomains>();
  for (const s of ea.subdomains) for (const ip of s.ips) { const l = subsByIp.get(ip) ?? []; l.push(s); subsByIp.set(ip, l); }
  totals.subdomain = ea.subdomains.length;
  const subNode = (s: (typeof ea.subdomains)[number]): GNode => ({ id: `sd:${s.id}`, type: "subdomain", label: s.host, sub: s.cname ? `CNAME ${s.cname}` : s.ips.join(", ") || "No address", parent: has.has(`d:${s.domainId}`) ? `d:${s.domainId}` : "org", risk: 0, warn: !!s.cname && !s.ips.length, ref: { type: "subdomain", id: s.id } });
  const ipIncluded: typeof hosts = [];
  for (const h of hosts) {
    if (nodes.length >= CAP * 0.6) { capped = true; break; }
    const subs = subsByIp.get(h.ip) ?? [];
    let parent = seedOf(h.targetId);
    if (subs.length) {
      const s = subs[0];
      add(subNode(s));
      parent = `sd:${s.id}`;
      for (const o of subs.slice(1, 4)) if (has.has(`sd:${o.id}`)) extra.push([`sd:${o.id}`, `i:${h.ip}`]);
    }
    add({ id: `i:${h.ip}`, type: "ip", label: h.ip, sub: h.hostname || "No reverse DNS", parent, risk: h.risk, sev: worst.get(h.ip), telco: h.telco || telcoIp.has(h.ip), ref: { type: "ip", id: h.id ?? `h-${h.ip.replace(/[^0-9a-fA-F]/g, "-")}` } });
    ipIncluded.push(h);
  }
  // sub-domains with no included address (dangling CNAMEs, unresolved names)
  for (const s of ea.subdomains) { if (nodes.length >= CAP * 0.75) { capped = true; break; } add(subNode(s)); }
  for (const s of ea.subdomains) for (const ip of s.ips.slice(0, 3)) if (has.has(`sd:${s.id}`) && has.has(`i:${ip}`) && nodes.find((n) => n.id === `i:${ip}`)?.parent !== `sd:${s.id}`) extra.push([`sd:${s.id}`, `i:${ip}`]);

  // services and certificates of the included hosts
  const portsByIp = new Map<string, typeof ea.ports>();
  for (const p of ea.ports) if (p.state === "open") { const l = portsByIp.get(p.ip) ?? []; l.push(p); portsByIp.set(p.ip, l); }
  const certsByIp = new Map<string, typeof ea.certs>();
  for (const c of ea.certs) { const l = certsByIp.get(c.ip) ?? []; l.push(c); certsByIp.set(c.ip, l); }
  totals.service = ea.ports.filter((p) => p.state === "open").length;
  totals.cert = ea.certs.length;
  for (const h of ipIncluded) {
    if (nodes.length >= CAP * 0.92) { capped = true; break; }
    const ps = [...(portsByIp.get(h.ip) ?? [])].sort((a, b) => b.risk - a.risk);
    if (ps.length > PER_HOST_SVC) capped = true;
    for (const p of ps.slice(0, PER_HOST_SVC)) add({ id: `p:${p.id}`, type: "service", label: `${p.port}/${p.proto}`, sub: [p.service, p.product, p.version].filter(Boolean).join(" ") || "Unknown service", parent: `i:${h.ip}`, risk: p.risk, ref: { type: "service", id: p.id } });
    if (!ps.length && h.svc) add({ id: `p:${h.ip}:top`, type: "service", label: h.svc, sub: "Riskiest service on this host", parent: `i:${h.ip}`, risk: 60 });
  }
  for (const h of ipIncluded) {
    if (full()) { capped = true; break; }
    const cs = certsByIp.get(h.ip) ?? [];
    if (cs.length > PER_HOST_CERT) capped = true;
    for (const c of cs.slice(0, PER_HOST_CERT)) {
      const svc = (portsByIp.get(h.ip) ?? []).find((p) => p.port === c.port);
      const dl = daysLeft(c.notAfter);
      add({ id: `c:${c.id}`, type: "cert", label: c.cn, sub: `${c.issuer} · ${dl < 0 ? `expired ${-dl} days ago` : `${dl} days left`}`, parent: svc && has.has(`p:${svc.id}`) ? `p:${svc.id}` : `i:${h.ip}`, risk: 0, warn: dl < 30, ref: { type: "certificate", id: c.id } });
    }
  }
  if (srv && (srv.shown ?? 0) < (srv.total_hosts ?? 0)) capped = true;
  // root seed of every node, for the seed filter
  const byId = new Map(nodes.map((n) => [n.id, n]));
  for (const n of nodes) { let p: GNode | undefined = n; while (p && p.type !== "seed" && p.parent) p = byId.get(p.parent); n.seed = p?.type === "seed" ? p.id : undefined; }
  return { nodes, extra, totals, capped };
}

interface Pos { x: number; y: number; a: number }
function layout(nodes: GNode[]): { pos: Map<string, Pos>; box: [number, number, number, number]; parent: Map<string, string | null> } {
  const ids = new Set(nodes.map((n) => n.id));
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const all = new Map<string, GNode>(byId);
  // nearest visible ancestor
  const parent = new Map<string, string | null>();
  for (const n of nodes) { let p = n.parent; while (p && !ids.has(p)) p = all.get(p)?.parent ?? null; parent.set(n.id, n.type === "org" ? null : p ?? "org"); }
  const kids = new Map<string, GNode[]>();
  for (const n of nodes) { const p = parent.get(n.id); if (p) { const l = kids.get(p) ?? []; l.push(n); kids.set(p, l); } }
  for (const l of kids.values()) l.sort((a, b) => LEVEL[a.type] - LEVEL[b.type] || b.risk - a.risk || a.label.localeCompare(b.label));
  const w = new Map<string, number>();
  const weight = (id: string): number => { const k = kids.get(id) ?? []; const v = k.length ? k.reduce((s, c) => s + weight(c.id), 0) : 1; w.set(id, v); return v; };
  weight("org");
  // ring radius per used level, wide enough for the nodes on it
  const used = [...new Set(nodes.map((n) => LEVEL[n.type]))].sort((a, b) => a - b);
  const count = new Map<number, number>(); nodes.forEach((n) => count.set(LEVEL[n.type], (count.get(LEVEL[n.type]) ?? 0) + 1));
  const radius = new Map<number, number>();
  let r = 0;
  used.forEach((lv, i) => { if (i === 0) { radius.set(lv, 0); return; } r = Math.max(r + 95, ((count.get(lv) ?? 1) * 15) / (2 * Math.PI)); radius.set(lv, r); });
  const pos = new Map<string, Pos>();
  const place = (id: string, a0: number, a1: number) => {
    const n = byId.get(id)!;
    const a = (a0 + a1) / 2, rr = radius.get(LEVEL[n.type]) ?? 0;
    pos.set(id, { x: rr * Math.cos(a), y: rr * Math.sin(a), a });
    const k = kids.get(id) ?? [];
    const tot = k.reduce((s, c) => s + (w.get(c.id) ?? 1), 0) || 1;
    let cur = a0;
    for (const c of k) { const span = ((a1 - a0) * (w.get(c.id) ?? 1)) / tot; place(c.id, cur, cur + span); cur += span; }
  };
  if (byId.has("org")) place("org", -Math.PI / 2, (3 * Math.PI) / 2);
  let x0 = -100, y0 = -100, x1 = 100, y1 = 100;
  for (const p of pos.values()) { x0 = Math.min(x0, p.x); y0 = Math.min(y0, p.y); x1 = Math.max(x1, p.x); y1 = Math.max(y1, p.y); }
  const pad = 80;
  return { pos, box: [x0 - pad, y0 - pad, x1 - x0 + 2 * pad, y1 - y0 + 2 * pad], parent };
}

export function SurfaceMap() {
  const ea = useEa();
  const nav = useNavigate();
  const remote = ea.mode === "remote";
  const srv = useEaGet<SrvGraph>("/graph");
  const [hidden, setHidden] = useState<NT[]>(["cert"]);
  const [seed, setSeed] = useState("");
  const [risky, setRisky] = useState(false);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<string | null>(null);
  const [hover, setHover] = useState<{ n: GNode; x: number; y: number } | null>(null);
  const [t, setT] = useState({ x: 0, y: 0, k: 1 });
  const svgRef = useRef<SVGSVGElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const drag = useRef<{ x: number; y: number; tx: number; ty: number; moved: boolean } | null>(null);
  const moved = useRef(false);

  const built = useMemo(() => build(ea, remote ? srv.data : undefined), [ea, remote, srv.data]);
  const visible = useMemo(() => {
    const byId = new Map(built.nodes.map((n) => [n.id, n]));
    const keepIp = (n: GNode) => !risky || n.risk >= 60 || (n.sev ? SEV_RANK[n.sev] >= SEV_RANK.high : false);
    // with "risky only", a sub-domain stays only when it leads to a kept IP
    const ipKept = new Set(built.nodes.filter((n) => n.type === "ip" && keepIp(n)).map((n) => n.id));
    const subKept = new Set<string>();
    if (risky) { for (const n of built.nodes) if (ipKept.has(n.id) && n.parent?.startsWith("sd:")) subKept.add(n.parent); for (const [a, b] of built.extra) if (ipKept.has(b)) subKept.add(a); }
    const ok = new Map<string, boolean>();
    const alive = (n: GNode): boolean => {
      if (ok.has(n.id)) return ok.get(n.id)!;
      let v = true;
      if (n.type !== "org" && hidden.includes(n.type)) v = true; // hidden types still pass their children on; drawn below
      if (seed && n.type !== "org" && n.seed !== seed) v = false;
      if (n.type === "ip" && !ipKept.has(n.id)) v = false;
      if (risky && n.type === "subdomain" && !subKept.has(n.id)) v = false;
      if (v && n.parent) { const p = byId.get(n.parent); if (p && !alive(p)) v = false; }
      ok.set(n.id, v);
      return v;
    };
    return built.nodes.filter((n) => alive(n) && (n.type === "org" || !hidden.includes(n.type)));
  }, [built, hidden, seed, risky]);
  const lay = useMemo(() => layout(visible), [visible]);
  const visIds = useMemo(() => new Set(visible.map((n) => n.id)), [visible]);
  const edges = useMemo(() => {
    const out: { a: string; b: string; extra: boolean }[] = [];
    for (const n of visible) { const p = lay.parent.get(n.id); if (p) out.push({ a: p, b: n.id, extra: false }); }
    for (const [a, b] of built.extra) if (visIds.has(a) && visIds.has(b)) out.push({ a, b, extra: true });
    return out;
  }, [visible, lay, built.extra, visIds]);
  const neighbours = useMemo(() => {
    const m = new Map<string, Set<string>>();
    for (const e of edges) { (m.get(e.a) ?? m.set(e.a, new Set()).get(e.a)!).add(e.b); (m.get(e.b) ?? m.set(e.b, new Set()).get(e.b)!).add(e.a); }
    return m;
  }, [edges]);
  const matches = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (s.length < 2) return null;
    return new Set(visible.filter((n) => n.type !== "org" && `${n.label} ${n.sub}`.toLowerCase().includes(s)).map((n) => n.id));
  }, [visible, q]);
  // what stays bright: the selection and its neighbours, or the search matches and their path to the root
  const lit = useMemo(() => {
    if (sel && visIds.has(sel)) return new Set([sel, ...(neighbours.get(sel) ?? [])]);
    if (matches) {
      const s = new Set<string>();
      for (const id of matches) { let c: string | null | undefined = id; while (c) { s.add(c); c = lay.parent.get(c); } }
      return s;
    }
    return null;
  }, [sel, visIds, neighbours, matches, lay]);

  // reset view when the drawing changes shape
  useEffect(() => { setT({ x: 0, y: 0, k: 1 }); }, [lay.box]);
  useEffect(() => { if (sel && !visIds.has(sel)) setSel(null); }, [sel, visIds]);

  // wheel zoom around the cursor (a native listener: React's wheel handler is passive and cannot stop page scroll)
  useEffect(() => {
    const el = svgRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const ctm = el.getScreenCTM();
      if (!ctm) return;
      const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(ctm.inverse());
      const f = Math.exp(-e.deltaY * 0.0015);
      setT((o) => { const k = Math.max(0.3, Math.min(8, o.k * f)); const r = k / o.k; return { k, x: p.x - (p.x - o.x) * r, y: p.y - (p.y - o.y) * r }; });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [lay.box]);

  const toUser = (cx: number, cy: number) => { const ctm = svgRef.current?.getScreenCTM(); return ctm ? new DOMPoint(cx, cy).matrixTransform(ctm.inverse()) : { x: cx, y: cy }; };
  const onDown = (e: RPointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    const p = toUser(e.clientX, e.clientY);
    drag.current = { x: p.x, y: p.y, tx: t.x, ty: t.y, moved: false };
    moved.current = false;
  };
  const onMove = (e: RPointerEvent<SVGSVGElement>) => {
    const d = drag.current;
    if (!d) return;
    const p = toUser(e.clientX, e.clientY);
    const dx = p.x - d.x, dy = p.y - d.y;
    if (!d.moved && Math.hypot(dx, dy) * (svgRef.current ? svgRef.current.clientWidth / lay.box[2] : 1) < 4) return;
    if (!d.moved) { d.moved = true; moved.current = true; svgRef.current?.setPointerCapture(e.pointerId); svgRef.current?.classList.add("drag"); setHover(null); }
    setT((o) => ({ ...o, x: d.tx + dx, y: d.ty + dy }));
  };
  const onUp = (e: RPointerEvent<SVGSVGElement>) => {
    if (drag.current?.moved) { try { svgRef.current?.releasePointerCapture(e.pointerId); } catch { /* not captured */ } }
    svgRef.current?.classList.remove("drag");
    drag.current = null;
  };
  const zoom = (f: number) => setT((o) => { const [bx, by, bw, bh] = lay.box; const cx = bx + bw / 2, cy = by + bh / 2; const k = Math.max(0.3, Math.min(8, o.k * f)); const r = k / o.k; return { k, x: cx - (cx - o.x) * r, y: cy - (cy - o.y) * r }; });
  const focusNode = (id: string, k = 2.4) => {
    const p = lay.pos.get(id); if (!p) return;
    const [bx, by, bw, bh] = lay.box;
    setT({ k, x: bx + bw / 2 - k * p.x, y: by + bh / 2 - k * p.y });
    setSel(id);
  };
  const pick = (n: GNode) => {
    if (moved.current) return;
    setSel((s) => (s === n.id ? null : n.id));
    if (n.ref) openEntity(n.ref.type, n.ref.id);
  };

  const showAll = t.k >= 1.8;
  const layer = useMemo(() => {
    const P = lay.pos;
    return (
      <>
        <g>{edges.map((e) => {
          const a = P.get(e.a), b = P.get(e.b); if (!a || !b) return null;
          const on = lit ? lit.has(e.a) && lit.has(e.b) : false;
          return <line key={`${e.a}>${e.b}`} x1={a.x} y1={a.y} x2={b.x} y2={b.y} className={`edge${on ? " hl" : lit ? " dim" : ""}`} strokeDasharray={e.extra ? "3 3" : undefined} />;
        })}</g>
        <g>{visible.map((n) => {
          const p = P.get(n.id); if (!p) return null;
          const r = SIZE[n.type] + (n.type === "ip" ? Math.round((n.risk / 100) * 4) : 0);
          const dim = lit && !lit.has(n.id);
          const label = n.type === "org" || n.type === "seed" || n.type === "domain" || showAll || (lit && lit.has(n.id) && visible.length < 400) || matches?.has(n.id) || sel === n.id;
          const outward = n.type !== "org" && Math.cos(p.a) < 0;
          return (
            <g key={n.id} className={`nd${dim ? " dim" : ""}${sel === n.id ? " sel" : ""}${matches?.has(n.id) ? " match" : ""}`} transform={`translate(${p.x.toFixed(1)},${p.y.toFixed(1)})`}
              onClick={(ev) => { ev.stopPropagation(); pick(n); }}
              onPointerEnter={(ev) => { const b = wrapRef.current?.getBoundingClientRect(); if (b) setHover({ n, x: ev.clientX - b.left, y: ev.clientY - b.top }); }}
              onPointerLeave={() => setHover((h) => (h?.n.id === n.id ? null : h))}>
              {n.telco && <circle className="ring" r={r + 4} />}
              <circle className="b" r={r} fill={nodeColor(n)} />
              {n.type === "ip" && n.sev && SEV_RANK[n.sev] >= SEV_RANK.high && <circle r={2.6} cx={r * 0.72} cy={-r * 0.72} fill={SEV_VAR[n.sev]} stroke="var(--surface)" strokeWidth={1} />}
              {n.type === "seed" && <text className="g">S</text>}
              {label && <text className={n.type === "ip" || n.type === "service" ? "m" : undefined} x={n.type === "org" ? 0 : outward ? -(r + 4) : r + 4} y={n.type === "org" ? r + 14 : 3.5} textAnchor={n.type === "org" ? "middle" : outward ? "end" : "start"}>{n.label.length > 34 ? `${n.label.slice(0, 33)}…` : n.label}</text>}
            </g>
          );
        })}</g>
      </>
    );
  }, [lay, edges, visible, lit, matches, sel, showAll]); // eslint-disable-line react-hooks/exhaustive-deps

  const selNode = sel ? visible.find((n) => n.id === sel) : undefined;
  const selKids = selNode ? visible.filter((n) => lay.parent.get(n.id) === selNode.id) : [];
  const kidsByType = TYPES.map((ty) => [ty, selKids.filter((k) => k.type === ty).length] as const).filter(([, c]) => c);
  const shownBy = (ty: NT) => built.nodes.filter((n) => n.type === ty).length;
  const topHosts = useMemo(() => visible.filter((n) => n.type === "ip").sort((a, b) => b.risk - a.risk).slice(0, 8), [visible]);
  const seeds = built.nodes.filter((n) => n.type === "seed");

  if (remote && srv.loading && !srv.data) return <Card><PageLoading label="Building the surface map…" /></Card>;
  const empty = visible.length <= 1;
  return (
    <div className="col" style={{ gap: 12 }}>
      {remote && srv.error && <ErrNote error={srv.error} onRetry={srv.reload} />}
      <div className="ea-filters">
        <SearchInput value={q} onChange={(v) => { setQ(v); setSel(null); }} placeholder="Find an IP, name, service or certificate" style={{ width: 280 }} />
        {matches && <span className="xs muted">{fmtN(matches.size)} match{matches.size === 1 ? "" : "es"}{matches.size > 0 && <> · <button className="btn sm ghost" onClick={() => focusNode([...matches][0])}>Go to first</button></>}</span>}
        <ESelect value={seed} onChange={(v) => { setSeed(v); setSel(null); }} placeholder="All seeds" options={[{ value: "", label: "All seeds" }, ...seeds.map((s) => ({ value: s.id, label: s.label }))]} />
        <Toggle on={risky} onChange={(v) => { setRisky(v); setSel(null); }} label="Risky hosts only" />
        <span className="spacer" />
        {remote && <Updated at={srv.at} onReload={() => { srv.reload(); ea.colls.hosts.reload(); }} loading={srv.loading} />}
      </div>
      <div className="ea-legend">
        {TYPES.map((ty) => (
          <button key={ty} className={hidden.includes(ty) ? "off" : ""} onClick={() => setHidden((h) => (h.includes(ty) ? h.filter((x) => x !== ty) : [...h, ty]))} aria-pressed={!hidden.includes(ty)} title={hidden.includes(ty) ? `Show ${LABEL[ty].toLowerCase()}` : `Hide ${LABEL[ty].toLowerCase()}`}>
            <span className="ea-dot" style={{ background: COLOR[ty] }} />{LABEL[ty]}<span className="n">{fmtN(shownBy(ty))}{built.totals[ty] > shownBy(ty) ? ` of ${fmtN(built.totals[ty])}` : ""}</span>
          </button>
        ))}
      </div>
      <div className="ea-map-wrap">
        <div className="ea-map" ref={wrapRef}>
          {empty ? (
            <div className="ea-empty-big" style={{ height: "100%", justifyContent: "center" }}><Icon name="graph" size={28} /><h3>Nothing to draw</h3><p className="muted">{built.nodes.length > 1 ? "Every node is filtered out. Show more types or clear the filters." : "No assets yet. Add a seed and run a scan."}</p>{built.nodes.length <= 1 && <button className="btn primary" onClick={() => nav("/easm/discovery?new=1")}><Icon name="plus" size={14} />Add a seed</button>}</div>
          ) : (
            <svg ref={svgRef} viewBox={lay.box.join(" ")} preserveAspectRatio="xMidYMid meet" onPointerDown={onDown} onPointerMove={onMove} onPointerUp={onUp} onPointerCancel={onUp} onClick={() => { if (!moved.current) setSel(null); }} role="img" aria-label="Attack surface relationship map">
              <g transform={`translate(${t.x},${t.y}) scale(${t.k})`}>{layer}</g>
            </svg>
          )}
          {hover && !drag.current && <div className="ea-map-tip" style={{ left: Math.min(hover.x + 14, (wrapRef.current?.clientWidth ?? 600) - 290), top: hover.y + 14 }}><b>{hover.n.label}</b> · {ONE[hover.n.type]}<br /><span style={{ opacity: 0.8 }}>{hover.n.sub}{hover.n.type === "ip" ? ` · risk ${hover.n.risk}` : ""}</span></div>}
          {!empty && (
            <div className="ea-map-tools">
              <button onClick={() => zoom(1.4)} title="Zoom in" aria-label="Zoom in"><Icon name="plus" size={15} /></button>
              <button onClick={() => zoom(1 / 1.4)} title="Zoom out" aria-label="Zoom out"><Icon name="minus" size={15} /></button>
              <button onClick={() => setT({ x: 0, y: 0, k: 1 })} title="Fit to screen" aria-label="Fit to screen"><Icon name="grid" size={15} /></button>
            </div>
          )}
          {!empty && <div className="ea-map-note">{fmtN(visible.length)} nodes{built.capped ? ` · capped at ${CAP}: riskiest hosts first, up to ${PER_HOST_SVC} services per host` : ""}{remote && srv.data && (srv.data.shown ?? 0) < (srv.data.total_hosts ?? 0) ? ` · server sent the top ${fmtN(srv.data.shown ?? 0)} of ${fmtN(srv.data.total_hosts ?? 0)} live hosts` : ""}. Scroll to zoom, drag to pan.</div>}
        </div>
        <div className="card">
          <div className="card-body col" style={{ gap: 12 }}>
            {selNode ? (
              <>
                <div className="row" style={{ gap: 8 }}><span className="ea-dot" style={{ background: nodeColor(selNode), width: 12, height: 12 }} /><span className="xs muted upper">{ONE[selNode.type]}</span><span className="spacer" /><button className="icon-btn sm" onClick={() => setSel(null)} aria-label="Clear selection"><Icon name="x" size={14} /></button></div>
                <div className={`strong ${selNode.type === "ip" || selNode.type === "service" ? "mono" : ""}`} style={{ overflowWrap: "anywhere" }}>{selNode.label}</div>
                <div className="small muted" style={{ overflowWrap: "anywhere" }}>{selNode.sub}</div>
                <div className="ea-kvs">
                  {selNode.type === "ip" && <div className="r"><span className="k">Risk</span><span className="v"><RiskBarV v={selNode.risk} w={60} /></span></div>}
                  {selNode.sev && <div className="r"><span className="k">Worst open exposure</span><span className="v" style={{ color: SEV_VAR[selNode.sev], textTransform: "capitalize" }}>{selNode.sev}</span></div>}
                  {selNode.telco && <div className="r"><span className="k">Telecom plane</span><span className="v" style={{ color: "var(--crit)" }}>Exposed</span></div>}
                  {lay.parent.get(selNode.id) && <div className="r"><span className="k">Under</span><span className="v">{visible.find((n) => n.id === lay.parent.get(selNode.id))?.label}</span></div>}
                  {kidsByType.map(([ty, c]) => <div key={ty} className="r"><span className="k">{LABEL[ty]}</span><span className="v">{fmtN(c)}</span></div>)}
                </div>
                <div className="row wrap" style={{ gap: 6 }}>
                  {selNode.ref && <button className="btn sm" onClick={() => openEntity(selNode.ref!.type, selNode.ref!.id)}><Icon name="eye" size={13} />Details</button>}
                  {selNode.ref && <button className="btn sm" onClick={() => nav(`/easm/graph?view=entity&focus=${encodeURIComponent(`${selNode.ref!.type}:${selNode.ref!.id}`)}`)}><Icon name="graph" size={13} />Relationships</button>}
                  {selNode.type === "seed" && <button className="btn sm" onClick={() => nav("/easm/discovery")}><Icon name="target" size={13} />Seeds</button>}
                  <button className="btn sm ghost" onClick={() => focusNode(selNode.id)}>Zoom here</button>
                </div>
              </>
            ) : (
              <>
                <b className="small">Riskiest hosts on the map</b>
                <div className="ea-list">
                  {topHosts.map((n) => (
                    <button key={n.id} className="ea-li" onClick={() => focusNode(n.id)}>
                      <span className="main" style={{ textAlign: "left" }}><span className="t1 mono small">{n.label}</span><span className="t2">{n.sub}</span></span>
                      <RiskBarV v={n.risk} w={36} />
                    </button>
                  ))}
                  {!topHosts.length && <div className="small muted">No host on the map.</div>}
                </div>
                <div className="xs muted">Click a node to open it and light up its neighbours. Dashed lines join a host to its other names. Ringed hosts expose a telecom plane; a dot marks a critical or high exposure.</div>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
