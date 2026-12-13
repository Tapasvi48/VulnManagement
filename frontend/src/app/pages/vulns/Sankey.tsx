/**
 * Hand-drawn Sankey: each source's findings → unified (deduplicated) → prioritized → plans.
 * Heights share one scale (findings / instances), labels show the headline counts.
 */
import { useLayoutEffect, useRef, useState } from "react";
import { compact } from "../../data/core";
import { BrandIcon, hasBrand } from "../../ui/brands";

export interface SankeyData {
  sources: { name: string; findings: number }[];
  instances: number;           // unique vulnerability × asset pairs after deduplication
  unified: number;             // unique vulnerabilities
  prioritizedInstances: number;
  prioritized: number;         // prioritized vulnerabilities
  plans: number;
}

const GREEN = "#34c38f", BLUE = "#5b9cf6", PINK = "#ec4899";

function band(x0: number, y0a: number, y0b: number, x1: number, y1a: number, y1b: number) {
  const mx = (x0 + x1) / 2;
  return `M${x0},${y0a} C${mx},${y0a} ${mx},${y1a} ${x1},${y1a} L${x1},${y1b} C${mx},${y1b} ${mx},${y0b} ${x0},${y0b} Z`;
}

export function Sankey({ data, height = 300, onSource, onUnified, onPrioritized, onPlans }: {
  data: SankeyData; height?: number;
  onSource?: (name: string) => void; onUnified?: () => void; onPrioritized?: () => void; onPlans?: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(900);
  const [hover, setHover] = useState<string | null>(null);
  useLayoutEffect(() => {
    const el = ref.current; if (!el) return;
    const ro = new ResizeObserver(() => setW(Math.max(480, el.clientWidth)));
    ro.observe(el); setW(Math.max(480, el.clientWidth));
    return () => ro.disconnect();
  }, []);

  const srcs = data.sources.filter((s) => s.findings > 0);
  const total = srcs.reduce((s, x) => s + x.findings, 0) || 1;
  const padY = 14, nodeW = 14, gap = 10;
  const avail = height - padY * 2 - gap * Math.max(0, srcs.length - 1);
  const k = avail / total;
  const xU = Math.round(w * 0.42), xP = Math.round(w * 0.76);
  // left column
  let y = padY;
  const left = srcs.map((s) => { const h = Math.max(3, s.findings * k); const n = { ...s, y, h }; y += h + gap; return n; });
  const usedH = y - gap - padY;
  const offset = (height - padY * 2 - usedH) / 2;
  left.forEach((n) => { n.y += offset; });
  const hU = Math.max(6, data.instances * k);
  const yU = (height - hU) / 2;
  const hP = Math.max(4, data.prioritizedInstances * k);
  const yP = (height - hP) / 2;
  const hT = Math.max(3, hP * Math.min(1, Math.max(0.25, data.plans / Math.max(1, data.prioritized))));
  const yT = (height - hT) / 2;

  // slices of the unified node each source feeds
  let cu = yU;
  const links = left.map((n) => { const h = (n.findings / total) * hU; const l = { n, ya: cu, yb: cu + h }; cu += h; return l; });

  const dim = (key: string) => (hover && hover !== key ? 0.12 : 0.3);
  return (
    <div ref={ref} className="vx-sankey" style={{ height }}>
      <svg width={w} height={height} role="img" aria-label="Findings by source flowing into unified and prioritized vulnerabilities">
        <defs>
          <linearGradient id="vx-g-su" x1="0" x2="1"><stop offset="0" stopColor={GREEN} /><stop offset="1" stopColor={BLUE} /></linearGradient>
          <linearGradient id="vx-g-up" x1="0" x2="1"><stop offset="0" stopColor={BLUE} /><stop offset="1" stopColor={PINK} /></linearGradient>
          <linearGradient id="vx-g-pt" x1="0" x2="1"><stop offset="0" stopColor={PINK} /><stop offset="1" stopColor={PINK} stopOpacity="0" /></linearGradient>
        </defs>
        {links.map(({ n, ya, yb }) => (
          <path key={n.name} d={band(nodeW, n.y, n.y + n.h, xU, ya, yb)} fill="url(#vx-g-su)" opacity={dim(n.name)}
            onMouseEnter={() => setHover(n.name)} onMouseLeave={() => setHover(null)} style={{ cursor: onSource ? "pointer" : undefined, transition: "opacity .15s" }} onClick={() => onSource?.(n.name)}>
            <title>{`${n.name}: ${n.findings.toLocaleString()} raw findings`}</title>
          </path>
        ))}
        <path d={band(xU + nodeW, yU, yU + hU, xP, yP, yP + hP)} fill="url(#vx-g-up)" opacity={dim("up")}
          onMouseEnter={() => setHover("up")} onMouseLeave={() => setHover(null)} style={{ transition: "opacity .15s", cursor: onPrioritized ? "pointer" : undefined }} onClick={onPrioritized}>
          <title>{`${data.prioritizedInstances.toLocaleString()} of ${data.instances.toLocaleString()} vulnerable instances carry risk at or above the threshold`}</title>
        </path>
        <path d={band(xP + nodeW, yP, yP + hP, w, yT, yT + hT)} fill="url(#vx-g-pt)" opacity={dim("pt")}
          onMouseEnter={() => setHover("pt")} onMouseLeave={() => setHover(null)} style={{ transition: "opacity .15s", cursor: onPlans ? "pointer" : undefined }} onClick={onPlans}>
          <title>{`Organized into ${data.plans} remediation plans`}</title>
        </path>

        {left.map((n) => (
          <g key={n.name} style={{ cursor: onSource ? "pointer" : undefined }} onClick={() => onSource?.(n.name)} onMouseEnter={() => setHover(n.name)} onMouseLeave={() => setHover(null)}>
            <rect x={0} y={n.y} width={nodeW} height={n.h} rx={2} fill={GREEN} />
            {hasBrand(n.name) && <g transform={`translate(${nodeW + 8},${n.y + n.h / 2 - 7})`}><BrandIcon name={n.name} size={14} /></g>}
            <text x={nodeW + (hasBrand(n.name) ? 27 : 8)} y={n.y + n.h / 2} dy="0.35em" className="vx-sk-label"><tspan className="n">{compact(n.findings)}</tspan> {n.name}</text>
          </g>
        ))}
        <g style={{ cursor: onUnified ? "pointer" : undefined }} onClick={onUnified}>
          <rect x={xU} y={yU} width={nodeW} height={hU} rx={2} fill={BLUE} />
          <text x={xU + nodeW + 8} y={height / 2} dy="0.35em" className="vx-sk-label"><tspan className="n">{compact(data.unified)}</tspan> Unified</text>
          <title>{`${data.unified} unique vulnerabilities across ${data.instances.toLocaleString()} vulnerable instances`}</title>
        </g>
        <g style={{ cursor: onPrioritized ? "pointer" : undefined }} onClick={onPrioritized}>
          <rect x={xP} y={yP} width={nodeW} height={hP} rx={2} fill={PINK} />
          <text x={xP + nodeW + 8} y={height / 2} dy="0.35em" className="vx-sk-label"><tspan className="n">{compact(data.prioritized)}</tspan> Prioritized</text>
          <title>{`${data.prioritized} prioritized vulnerabilities`}</title>
        </g>
        <text x={w - 8} y={yT - 8} textAnchor="end" className="vx-sk-label faint" style={{ cursor: onPlans ? "pointer" : undefined }} onClick={onPlans}>
          <tspan className="n">{data.plans}</tspan> plans →
        </text>
      </svg>
    </div>
  );
}
