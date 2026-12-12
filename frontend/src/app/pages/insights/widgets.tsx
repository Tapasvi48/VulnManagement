/** Renderers for dashboard widgets (and the charts reused on Home). */
import { Fragment, useId, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { ResponsiveContainer, ComposedChart, Area, Bar, Line, XAxis, YAxis, CartesianGrid, Tooltip, PieChart, Pie, Cell } from "recharts";
import { Icon } from "../../ui/icons";
import { EmptyState, cx } from "../../ui/kit";
import type { WData, SeriesDef } from "./catalog";

export const tooltipProps = {
  contentStyle: { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 10, fontSize: 12, color: "var(--ink)", boxShadow: "var(--shadow-lg)", padding: "8px 10px" },
  labelStyle: { color: "var(--ink)", fontWeight: 600, marginBottom: 4 },
  itemStyle: { color: "var(--ink-2)", padding: 0 },
};
const axis = { stroke: "var(--line-2)", tickLine: false, axisLine: false, tick: { fill: "var(--ink-3)", fontSize: 11 } } as const;

export function Legend({ items }: { items: { label: string; color: string; value?: ReactNode }[] }) {
  return (
    <div className="row wrap in-legend">
      {items.map((i) => (
        <span key={i.label} className="row" style={{ gap: 6 }}>
          <span className="in-swatch" style={{ background: i.color }} />
          <span className="muted small">{i.label}</span>
          {i.value !== undefined && <span className="small strong num">{i.value}</span>}
        </span>
      ))}
    </div>
  );
}

export function SeriesChart({ data, xKey, series, stacked, yMax, unit, height = 240, legend = true }: { data: Record<string, string | number>[]; xKey: string; series: SeriesDef[]; stacked?: boolean; yMax?: number; unit?: string; height?: number; legend?: boolean }) {
  const gid = "g" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const many = data.length > 14;
  return (
    <div className="col" style={{ gap: 6 }}>
      {legend && series.length > 1 && <Legend items={series.map((s) => ({ label: s.label, color: s.color }))} />}
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={data} margin={{ top: 8, right: 8, left: -14, bottom: 0 }} barGap={2} barCategoryGap={many ? "18%" : "28%"}>
            <defs>
              {series.filter((s) => s.as === "area").map((s) => (
                <linearGradient key={s.key} id={`${gid}-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" style={{ stopColor: s.color, stopOpacity: 0.32 }} />
                  <stop offset="100%" style={{ stopColor: s.color, stopOpacity: 0.02 }} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid vertical={false} strokeDasharray="3 3" />
            <XAxis dataKey={xKey} {...axis} interval="preserveStartEnd" minTickGap={24} />
            <YAxis {...axis} width={44} domain={yMax ? [0, yMax] : [0, "auto"]} allowDecimals={!!yMax && yMax <= 10} tickFormatter={(v: number) => `${v}${unit ?? ""}`} />
            <Tooltip {...tooltipProps} cursor={series.some((s) => s.as === "bar") ? { fill: "var(--surface-2)" } : { stroke: "var(--line-2)" }} formatter={(v: number) => `${Number.isInteger(v) ? v.toLocaleString() : v.toFixed(2)}${unit ?? ""}`} />
            {series.map((s, i) => s.as === "area"
              ? <Area key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2} fill={`url(#${gid}-${s.key})`} dot={false} activeDot={{ r: 4 }} />
              : s.as === "line"
                ? <Line key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2} dot={false} activeDot={{ r: 4 }} />
                : <Bar key={s.key} dataKey={s.key} name={s.label} fill={s.color} stackId={stacked ? "s" : undefined} maxBarSize={many ? 14 : 34}
                  radius={stacked ? (i === series.length - 1 ? [4, 4, 0, 0] : [0, 0, 0, 0]) : [4, 4, 0, 0]} />)}
          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

export function Donut({ items, center, size = 168, onPick }: { items: { name: string; value: number; color: string; link?: string }[]; center: { value: string; label: string }; size?: number; onPick?: (link: string) => void }) {
  const total = items.reduce((s, i) => s + i.value, 0);
  const shown = items.filter((i) => i.value > 0);
  return (
    <div className="in-donut">
      <div style={{ width: size, height: size, position: "relative", flex: "none" }}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie data={shown.length ? shown : [{ name: "None", value: 1, color: "var(--surface-3)" }]} dataKey="value" nameKey="name" innerRadius="68%" outerRadius="100%" paddingAngle={shown.length > 1 ? 2 : 0} stroke="var(--surface)" strokeWidth={2} isAnimationActive={false}
              onClick={(d: { link?: string }) => d?.link && onPick?.(d.link)} style={{ cursor: onPick ? "pointer" : undefined }}>
              {(shown.length ? shown : [{ name: "None", value: 1, color: "var(--surface-3)" }]).map((i) => <Cell key={i.name} fill={i.color} />)}
            </Pie>
            {shown.length > 0 && <Tooltip {...tooltipProps} formatter={(v: number) => `${v.toLocaleString()} (${Math.round((v / Math.max(1, total)) * 100)}%)`} />}
          </PieChart>
        </ResponsiveContainer>
        <div className="in-donut-center">
          <div className="num strong" style={{ fontSize: 22, lineHeight: 1.1 }}>{center.value}</div>
          <div className="muted xs">{center.label}</div>
        </div>
      </div>
      <div className="col grow" style={{ gap: 2, minWidth: 0 }}>
        {items.map((i) => (
          <button key={i.name} className={cx("in-legend-row", i.link && onPick && "click")} onClick={() => i.link && onPick?.(i.link)} disabled={!i.link || !onPick}>
            <span className="in-swatch" style={{ background: i.color }} />
            <span className="grow ellipsis">{i.name}</span>
            <span className="num strong">{i.value.toLocaleString()}</span>
            <span className="muted xs num" style={{ width: 34, textAlign: "right" }}>{total ? Math.round((i.value / total) * 100) : 0}%</span>
          </button>
        ))}
      </div>
    </div>
  );
}

export function HBars({ items, max, onPick, compact }: { items: { name: string; value: number; color?: string; link?: string; display?: string }[]; max?: number; onPick?: (link: string) => void; compact?: boolean }) {
  const m = max ?? Math.max(1, ...items.map((i) => i.value));
  if (!items.length) return <EmptyState icon="kanban" title="No data yet" />;
  return (
    <div className="col" style={{ gap: compact ? 6 : 8 }}>
      {items.map((i) => (
        <button key={i.name} className={cx("in-hbar", i.link && onPick && "click")} onClick={() => i.link && onPick?.(i.link)} disabled={!i.link || !onPick}>
          <span className="in-hbar-name ellipsis" title={i.name}>{i.name}</span>
          <span className="in-hbar-track"><span style={{ width: `${Math.max(1.5, (i.value / m) * 100)}%`, background: i.color ?? "var(--accent)" }} /></span>
          <span className="in-hbar-val num">{i.display ?? i.value.toLocaleString()}</span>
        </button>
      ))}
    </div>
  );
}

/** Tiny markdown: #/##/### headings, **bold**, *italic*, `code`, [text](/route), - and 1. lists, paragraphs. */
export function Markdown({ text, onLink }: { text: string; onLink?: (to: string) => void }) {
  const inline = (s: string, key: string): ReactNode[] => {
    const out: ReactNode[] = [];
    const re = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|\[[^\]]+\]\([^)]+\))/g;
    let last = 0; let m: RegExpExecArray | null; let n = 0;
    while ((m = re.exec(s))) {
      if (m.index > last) out.push(s.slice(last, m.index));
      const t = m[0];
      const k = `${key}-${n++}`;
      if (t.startsWith("**")) out.push(<strong key={k}>{t.slice(2, -2)}</strong>);
      else if (t.startsWith("`")) out.push(<code key={k} className="in-code">{t.slice(1, -1)}</code>);
      else if (t.startsWith("[")) {
        const mm = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(t)!;
        const href = mm[2];
        if (href.startsWith("/")) out.push(<a key={k} className="link" href="#" onClick={(e) => { e.preventDefault(); onLink?.(href); }}>{mm[1]}</a>);
        else out.push(<span key={k} className="link" title={href}>{mm[1]}</span>);
      } else out.push(<em key={k}>{t.slice(1, -1)}</em>);
      last = m.index + t.length;
    }
    if (last < s.length) out.push(s.slice(last));
    return out;
  };
  const blocks: ReactNode[] = [];
  const lines = text.split("\n");
  let list: { ordered: boolean; items: string[] } | null = null;
  let para: string[] = [];
  const flushPara = () => { if (para.length) { blocks.push(<p key={`p${blocks.length}`}>{inline(para.join(" "), `p${blocks.length}`)}</p>); para = []; } };
  const flushList = () => {
    if (!list) return;
    const L = list.ordered ? "ol" : "ul";
    const k = `l${blocks.length}`;
    blocks.push(<L key={k}>{list.items.map((it, i) => <li key={i}>{inline(it, `${k}-${i}`)}</li>)}</L>);
    list = null;
  };
  for (const raw of lines) {
    const line = raw.trimEnd();
    const h = /^(#{1,3})\s+(.*)$/.exec(line);
    const ul = /^\s*[-*]\s+(.*)$/.exec(line);
    const ol = /^\s*\d+\.\s+(.*)$/.exec(line);
    if (h) { flushPara(); flushList(); const H = (["h3", "h4", "h5"] as const)[h[1].length - 1]; blocks.push(<H key={`h${blocks.length}`}>{inline(h[2], `h${blocks.length}`)}</H>); }
    else if (ul || ol) { flushPara(); const ordered = !!ol; if (list && list.ordered !== ordered) flushList(); list ??= { ordered, items: [] }; list.items.push((ul ?? ol)![1]); }
    else if (!line.trim()) { flushPara(); flushList(); }
    else { flushList(); para.push(line.trim()); }
  }
  flushPara(); flushList();
  return <div className="in-md">{blocks.length ? blocks.map((b, i) => <Fragment key={i}>{b}</Fragment>) : <p className="faint">Empty note. Edit it to add text.</p>}</div>;
}

export function KpiBody({ d }: { d: Extract<WData, { kind: "kpi" }> }) {
  return (
    <div className="row" style={{ alignItems: "flex-start", gap: 12 }}>
      <div className="grow">
        <div className="in-kpi-val num">{d.value}</div>
        {d.meta && <div className="muted small" style={{ marginTop: 6 }}>{d.meta}</div>}
        {d.delta && (
          <div className="small strong" style={{ marginTop: 6, color: d.delta.good ? "var(--low)" : "var(--crit)" }}>
            {d.delta.dir === "up" ? "▲" : "▼"} {d.delta.value}
          </div>
        )}
      </div>
      <div className={cx("in-kpi-ico", `tone-${d.tone}`)}><Icon name={d.icon} size={20} /></div>
    </div>
  );
}

export function TableBody({ d, onPick }: { d: Extract<WData, { kind: "table" }>; onPick: (to: string) => void }) {
  if (!d.rows.length) return <EmptyState icon="table" title={d.empty ?? "No rows"} />;
  return (
    <div className="tbl-wrap in-table">
      <table className="tbl">
        <thead><tr>{d.columns.map((c) => <th key={c.label} style={{ textAlign: c.align }}>{c.label}</th>)}</tr></thead>
        <tbody>
          {d.rows.map((r) => (
            <tr key={r.key} className={cx(r.link && "clickable")} onClick={() => r.link && onPick(r.link)}>
              {r.cells.map((cell, i) => <td key={i} style={{ textAlign: d.columns[i]?.align }}>{cell}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Renders any widget's computed data. */
export function WidgetBody({ d, note, height = 240, onLink }: { d: WData; note?: string; height?: number; onLink?: (to: string) => void }) {
  const nav = useNavigate();
  const go = onLink ?? ((to: string) => nav(to));
  switch (d.kind) {
    case "kpi": return <KpiBody d={d} />;
    case "series": return <SeriesChart data={d.data} xKey={d.xKey} series={d.series} stacked={d.stacked} yMax={d.yMax} unit={d.unit} height={height} />;
    case "hbar": return <HBars items={d.items} max={d.max} onPick={go} />;
    case "donut": return <Donut items={d.items} center={d.center} onPick={go} />;
    case "table": return <TableBody d={d} onPick={go} />;
    case "note": return <Markdown text={note ?? ""} onLink={go} />;
  }
}
