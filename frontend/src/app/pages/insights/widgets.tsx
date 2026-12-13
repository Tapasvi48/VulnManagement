/** Renderers for dashboard widgets (and the charts reused on Home). */
import { Fragment, useId, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { ResponsiveContainer, ComposedChart, Area, Bar, Line, XAxis, YAxis, CartesianGrid, Tooltip, PieChart, Pie, Cell } from "recharts";
import { Icon } from "../../ui/icons";
import { EmptyState, cx } from "../../ui/kit";
import { BrandIcon, hasBrand } from "../../ui/brands";
import { riskPct } from "../../data/core";
import type { WData, SeriesDef } from "./catalog";

export const tooltipProps = {
  contentStyle: { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 10, fontSize: 12, color: "var(--ink)", boxShadow: "var(--shadow-lg)", padding: "8px 10px" },
  labelStyle: { color: "var(--ink)", fontWeight: 600, marginBottom: 4 },
  itemStyle: { color: "var(--ink-2)", padding: 0 },
};
const axis = { stroke: "var(--line-2)", tickLine: false, axisLine: false, tick: { fill: "var(--ink-3)", fontSize: 11 } } as const;

export function Legend({ items }: { items: { label: string; color: string; value?: ReactNode; dashed?: boolean }[] }) {
  return (
    <div className="row wrap in-legend">
      {items.map((i) => (
        <span key={i.label} className="row" style={{ gap: 6, minWidth: 0 }}>
          <span className={cx("in-swatch", i.dashed && "dashed")} style={i.dashed ? { borderColor: i.color } : { background: i.color }} />
          <span className="muted small">{i.label}</span>
          {i.value !== undefined && <span className="small strong num">{i.value}</span>}
        </span>
      ))}
    </div>
  );
}

const compactNum = (v: number) => (Math.abs(v) >= 10000 ? `${Math.round(v / 1000)}K` : Math.abs(v) >= 1000 ? `${(v / 1000).toFixed(1).replace(/\.0$/, "")}K` : String(v));

export function SeriesChart({ data, xKey, series, stacked, yMax, unit, tipSuffix, totals, height = 240, legend = true }: { data: Record<string, string | number | null>[]; xKey: string; series: SeriesDef[]; stacked?: boolean; yMax?: number; unit?: string; tipSuffix?: string; totals?: Record<string, string>; height?: number; legend?: boolean }) {
  const gid = "g" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const many = data.length > 14;
  // long category labels (line of business, OEM) are cut on the axis; the tooltip shows them whole
  const maxChars = data.length > 8 ? 9 : data.length > 5 ? 12 : 18;
  const tick = (v: string | number) => { const s = String(v); return s.length > maxChars ? s.slice(0, maxChars - 1) + "…" : s; };
  const suffix = tipSuffix ?? unit ?? "";
  if (!data.length) return <EmptyState icon="activity" title="No data in this range" body="Widen the date range or clear a filter." />;
  return (
    <div className="col in-chart" style={{ gap: 6 }}>
      {legend && (series.length > 1 || totals) && <Legend items={series.map((s) => ({ label: s.label, color: s.color, dashed: s.dashed, value: totals?.[s.key] }))} />}
      <div style={{ height, minWidth: 0 }}>
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={data} margin={{ top: 8, right: 8, left: -10, bottom: 0 }} barGap={2} barCategoryGap={many ? "18%" : "28%"}>
            <defs>
              {series.filter((s) => s.as === "area").map((s) => (
                <linearGradient key={s.key} id={`${gid}-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" style={{ stopColor: s.color, stopOpacity: 0.32 }} />
                  <stop offset="100%" style={{ stopColor: s.color, stopOpacity: 0.02 }} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid vertical={false} strokeDasharray="3 3" stroke="var(--line)" />
            <XAxis dataKey={xKey} {...axis} interval={data.length <= 12 ? 0 : "preserveStartEnd"} minTickGap={many ? 24 : 4} tickFormatter={tick} />
            <YAxis {...axis} width={44} domain={yMax ? [0, yMax] : [0, "auto"]} allowDecimals={false} tickFormatter={(v: number) => `${compactNum(v)}${unit ?? ""}`} />
            <Tooltip {...tooltipProps} cursor={series.some((s) => s.as === "bar") ? { fill: "var(--surface-2)" } : { stroke: "var(--line-2)" }}
              formatter={(v: unknown) => (typeof v !== "number" ? "—" : `${Number.isInteger(v) ? v.toLocaleString() : v.toFixed(1)}${suffix}`)} />
            {series.map((s, i) => s.as === "area"
              ? <Area key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2} fill={`url(#${gid}-${s.key})`} dot={false} activeDot={{ r: 4 }} isAnimationActive={false} />
              : s.as === "line"
                ? <Line key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2} strokeDasharray={s.dashed ? "5 4" : undefined} dot={data.length <= 14 ? { r: 2.5, fill: s.color, strokeWidth: 0 } : false} activeDot={{ r: 4 }} connectNulls isAnimationActive={false} />
                : <Bar key={s.key} dataKey={s.key} name={s.label} fill={s.color} stackId={stacked ? "s" : undefined} maxBarSize={many ? 14 : 34} isAnimationActive={false}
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

export function HBars({ items, max, onPick, compact, empty, brands }: { items: { name: string; value: number; color?: string; link?: string; display?: string; hint?: string }[]; max?: number; onPick?: (link: string) => void; compact?: boolean; empty?: string; brands?: boolean }) {
  const m = max ?? Math.max(1, ...items.map((i) => i.value));
  if (!items.length) return <EmptyState icon="kanban" title={empty ?? "No data yet"} />;
  return (
    <div className="col" style={{ gap: compact ? 6 : 8 }}>
      {items.map((i) => (
        <button key={i.name} className={cx("in-hbar", i.link && onPick && "click")} onClick={() => i.link && onPick?.(i.link)} disabled={!i.link || !onPick} title={i.hint ?? `${i.name}: ${i.display ?? i.value.toLocaleString()}`}>
          {brands && hasBrand(i.name) ? <span className="in-hbar-name row" style={{ gap: 6, flexWrap: "nowrap" }}><BrandIcon name={i.name} size={14} /><span className="ellipsis">{i.name}</span></span> : <span className="in-hbar-name ellipsis">{i.name}</span>}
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
      <div className="grow" style={{ minWidth: 0 }}>
        <div className="in-kpi-val num">{d.value}{d.suffix && <span className="in-kpi-suffix">{d.suffix === "%" ? "%" : ` ${d.suffix}`}</span>}</div>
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
        <thead><tr>{d.columns.map((c) => <th key={c.label} style={{ textAlign: c.align, width: c.width, whiteSpace: "nowrap" }}>{c.label}</th>)}</tr></thead>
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

/** Risk out of 100 (input 0-1): a short bar and the mono score. */
export function RiskScore({ value, width = 64 }: { value: number; width?: number }) {
  const r = riskPct(value);
  const c = r >= 80 ? "var(--crit)" : r >= 60 ? "var(--high)" : r >= 40 ? "#d4a106" : "var(--low)";
  return (
    <span className="row nowrap" style={{ gap: 8 }} title={`Risk ${r} out of 100`}>
      <span className="progress" style={{ width, flex: "none" }}><div style={{ width: `${r}%`, background: c }} /></span>
      <span className="mono small num strong" style={{ minWidth: 22, textAlign: "right" }}>{r}</span>
    </span>
  );
}

/** Done and in-review share of a partner's tickets. */
export function PartnerProgress({ done, review, total }: { done: number; review: number; total: number }) {
  const p = (n: number) => (total ? (n / total) * 100 : 0);
  return (
    <span className="row nowrap" style={{ gap: 8 }} title={`${done} done, ${review} in review, ${total - done - review} open of ${total}`}>
      <span className="in-stackbar"><span style={{ width: `${p(done)}%`, background: "var(--low)" }} /><span style={{ width: `${p(review)}%`, background: "var(--violet)" }} /></span>
      <span className="small num strong" style={{ minWidth: 34, textAlign: "right" }}>{Math.round(p(done))}%</span>
    </span>
  );
}

/** Rows × columns heatmap; cell shade follows the column color and the cell's share of the max. */
export function Heatmap({ d, onPick }: { d: Extract<WData, { kind: "heatmap" }>; onPick?: (to: string) => void }) {
  if (!d.rows.length) return <EmptyState icon="grid" title={d.empty ?? "No data"} />;
  const max = Math.max(1, ...d.rows.flatMap((r) => r.cells));
  return (
    <div className="in-heat-wrap">
      <table className="in-heat">
        <thead><tr><th />{d.cols.map((c) => <th key={c.name}>{c.name}</th>)}<th className="in-heat-total">Total</th></tr></thead>
        <tbody>
          {d.rows.map((r) => (
            <tr key={r.name} className={cx(r.link && onPick && "click")} onClick={() => r.link && onPick?.(r.link)}>
              <th scope="row"><span className="ellipsis" title={r.name}>{r.name}</span></th>
              {r.cells.map((v, i) => {
                const share = v / max;
                const mix = v ? Math.round(12 + share * 78) : 0;
                return (
                  <td key={i} title={`${r.name} · ${d.cols[i].name}: ${v.toLocaleString()}`}
                    style={{ background: v ? `color-mix(in srgb, ${d.cols[i].color} ${mix}%, var(--surface))` : "var(--surface-2)", color: mix > 55 ? d.cols[i].ink ?? "#fff" : v ? "var(--ink)" : "var(--ink-4)" }}>
                    {v.toLocaleString()}
                  </td>
                );
              })}
              <td className="in-heat-total num">{r.cells.reduce((a, b) => a + b, 0).toLocaleString()}</td>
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
    case "series": return <SeriesChart data={d.data} xKey={d.xKey} series={d.series} stacked={d.stacked} yMax={d.yMax} unit={d.unit} tipSuffix={d.tipSuffix} totals={d.totals} height={height} />;
    case "hbar": return <HBars items={d.items} max={d.max} onPick={go} empty={d.empty} brands={d.brands} />;
    case "heatmap": return <Heatmap d={d} onPick={go} />;
    case "donut": return <Donut items={d.items} center={d.center} onPick={go} />;
    case "table": return <TableBody d={d} onPick={go} />;
    case "note": return <Markdown text={note ?? ""} onLink={go} />;
  }
}
