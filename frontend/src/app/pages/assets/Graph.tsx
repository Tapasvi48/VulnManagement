/** SVG relationship graph with a small deterministic force layout, pan (drag) and zoom (wheel / buttons). */
import { useMemo, useRef, useState } from "react";
import { Icon } from "../../ui/icons";
import { CLASS_COLOR, type GEdge, type GNode } from "./model";

interface P { x: number; y: number; vx: number; vy: number }
function layout(nodes: GNode[], edges: GEdge[], w: number, h: number) {
  const pos = new Map<string, P>();
  nodes.forEach((n, i) => {
    const a = (i / Math.max(1, nodes.length)) * Math.PI * 2 * 3.1;
    const r = 40 + (i % 7) * 22;
    pos.set(n.id, { x: w / 2 + Math.cos(a) * r, y: h / 2 + Math.sin(a) * r, vx: 0, vy: 0 });
  });
  const ps = nodes.map((n) => pos.get(n.id)!);
  const k = Math.sqrt((w * h) / Math.max(1, nodes.length)) * 0.62;
  for (let it = 0; it < 260; it++) {
    const t = 1 - it / 260;
    for (let i = 0; i < ps.length; i++) {
      for (let j = i + 1; j < ps.length; j++) {
        const a = ps[i], b = ps[j];
        let dx = a.x - b.x, dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 0.01) { dx = 0.1 * (i - j); dy = 0.1; d2 = 0.02; }
        const f = (k * k) / d2;
        a.vx += dx * f * 0.02; a.vy += dy * f * 0.02; b.vx -= dx * f * 0.02; b.vy -= dy * f * 0.02;
      }
    }
    for (const e of edges) {
      const a = pos.get(e.a), b = pos.get(e.b);
      if (!a || !b) continue;
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = (d - k * 0.9) * 0.04;
      a.vx += (dx / d) * f; a.vy += (dy / d) * f; b.vx -= (dx / d) * f; b.vy -= (dy / d) * f;
    }
    for (const p of ps) {
      p.vx += (w / 2 - p.x) * 0.004; p.vy += (h / 2 - p.y) * 0.004;
      const lim = 18 * t + 1;
      p.x += Math.max(-lim, Math.min(lim, p.vx)); p.y += Math.max(-lim, Math.min(lim, p.vy));
      p.vx *= 0.5; p.vy *= 0.5;
    }
  }
  // fit into the box
  const xs = ps.map((p) => p.x), ys = ps.map((p) => p.y);
  const minX = Math.min(...xs), maxX = Math.max(...xs), minY = Math.min(...ys), maxY = Math.max(...ys);
  const sx = (w - 120) / Math.max(1, maxX - minX), sy = (h - 80) / Math.max(1, maxY - minY);
  const s = Math.min(1.6, sx, sy);
  for (const p of ps) { p.x = 60 + (p.x - minX) * s + (w - 120 - (maxX - minX) * s) / 2; p.y = 40 + (p.y - minY) * s + (h - 80 - (maxY - minY) * s) / 2; }
  return pos;
}

const GLYPH: Record<string, string> = {
  UnifiedDevice: "M7 7h10v10H7z", UnifiedIdentity: "M12 8a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5zM7.5 17c.8-2 2.5-3 4.5-3s3.7 1 4.5 3",
  UnifiedVulnerability: "M12 7.5v5M12 15.5h.01", LineOfBusiness: "M8 17V9l4-2 4 2v8M11 17v-3h2v3", SbomComponent: "M7 9l5-2.5L17 9v6l-5 2.5L7 15z",
};
const LEGEND: [string, string][] = [["UnifiedDevice", "Device"], ["UnifiedIdentity", "Identity"], ["UnifiedVulnerability", "Vulnerability"], ["LineOfBusiness", "Line of business"]];

export function RelationshipGraph({ nodes, edges, height = 520, onNodeClick, focusId, compact }: { nodes: GNode[]; edges: GEdge[]; height?: number; onNodeClick?: (n: GNode) => void; focusId?: string; compact?: boolean }) {
  const W = 1000, H = Math.round((height / 520) * 560);
  const pos = useMemo(() => layout(nodes, edges, W, H), [nodes, edges, H]);
  const [view, setView] = useState({ x: 0, y: 0, z: 1 });
  const [hover, setHover] = useState<string | null>(null);
  const drag = useRef<{ x: number; y: number; vx: number; vy: number; moved: boolean } | null>(null);
  const svg = useRef<SVGSVGElement>(null);
  if (!nodes.length) return <div className="as-graph-empty muted">No entities to draw. Remove a filter to see relationships.</div>;
  const near = new Set<string>();
  if (hover) { near.add(hover); edges.forEach((e) => { if (e.a === hover) near.add(e.b); if (e.b === hover) near.add(e.a); }); }
  const zoom = (f: number) => setView((v) => ({ ...v, z: Math.max(0.4, Math.min(3, v.z * f)) }));
  const present = new Set(nodes.map((n) => n.cls));
  return (
    <div className="as-graph" style={{ height }}>
      <svg ref={svg} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMid meet" style={{ width: "100%", height: "100%", cursor: drag.current ? "grabbing" : "grab" }}
        onWheel={(e) => { zoom(e.deltaY < 0 ? 1.1 : 0.9); }}
        onMouseDown={(e) => { drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false }; }}
        onMouseMove={(e) => {
          const d = drag.current; if (!d) return;
          const rect = svg.current?.getBoundingClientRect(); const scale = rect ? W / rect.width : 1;
          const dx = (e.clientX - d.x) * scale, dy = (e.clientY - d.y) * scale;
          if (Math.abs(dx) + Math.abs(dy) > 3) d.moved = true;
          setView((v) => ({ ...v, x: d.vx + dx, y: d.vy + dy }));
        }}
        onMouseUp={() => { setTimeout(() => { drag.current = null; }, 0); }}
        onMouseLeave={() => { drag.current = null; }}>
        <g transform={`translate(${view.x + (W / 2) * (1 - view.z)} ${view.y + (H / 2) * (1 - view.z)}) scale(${view.z})`}>
          {edges.map((e, i) => {
            const a = pos.get(e.a), b = pos.get(e.b); if (!a || !b) return null;
            const dim = hover && !(near.has(e.a) && near.has(e.b));
            return (
              <g key={i} opacity={dim ? 0.15 : 1}>
                <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="as-edge" />
                {!compact && (hover ? near.has(e.a) && near.has(e.b) : nodes.length < 24) && <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 3} className="as-edge-label" textAnchor="middle">{e.label}</text>}
              </g>
            );
          })}
          {nodes.map((n) => {
            const p = pos.get(n.id)!; const c = CLASS_COLOR[n.cls] ?? "#71717a";
            const dim = hover && !near.has(n.id);
            const r = n.id === focusId ? 20 : n.cls === "LineOfBusiness" ? 17 : 14;
            return (
              <g key={n.id} transform={`translate(${p.x} ${p.y})`} opacity={dim ? 0.25 : 1} className="as-node"
                onMouseEnter={() => setHover(n.id)} onMouseLeave={() => setHover(null)}
                onClick={(e) => { e.stopPropagation(); if (!drag.current?.moved) onNodeClick?.(n); }}>
                <circle r={r + 4} fill={c} opacity={0.12} />
                <circle r={r} fill="var(--surface)" stroke={c} strokeWidth={n.id === focusId ? 3 : 2} />
                <g transform={`translate(${-12 * (r / 14)} ${-12 * (r / 14)}) scale(${r / 14})`}><path d={GLYPH[n.cls] ?? GLYPH.UnifiedDevice} fill="none" stroke={c} strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" /></g>
                <text y={r + 15} textAnchor="middle" className="as-node-label">{n.label.length > 22 ? n.label.slice(0, 21) + "…" : n.label}</text>
              </g>
            );
          })}
        </g>
      </svg>
      <div className="as-graph-tools">
        <button className="icon-btn sm" onClick={() => zoom(1.2)} aria-label="Zoom in"><Icon name="plus" size={14} /></button>
        <button className="icon-btn sm" onClick={() => zoom(1 / 1.2)} aria-label="Zoom out"><Icon name="minus" size={14} /></button>
        <button className="icon-btn sm" onClick={() => setView({ x: 0, y: 0, z: 1 })} aria-label="Reset view"><Icon name="reset" size={14} /></button>
      </div>
      {!compact && (
        <div className="as-graph-legend">
          {LEGEND.filter(([k]) => present.has(k)).map(([k, l]) => <span key={k} className="row" style={{ gap: 6 }}><span className="status-dot" style={{ background: CLASS_COLOR[k] }} />{l}</span>)}
          <span className="faint">{nodes.length} nodes · {edges.length} relationships</span>
        </div>
      )}
    </div>
  );
}
