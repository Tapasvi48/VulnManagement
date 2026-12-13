/**
 * /vulnerabilities?tab=trends — how the exposure backlog moves over time: new vs closed per day, week,
 * month or year, the open backlog, time to remediate, a month-by-month view of one year and a
 * year-by-year summary. Every count is an exposure (one vulnerability on one asset).
 */
import { useMemo, useState, type ReactNode } from "react";
import { ResponsiveContainer, ComposedChart, Bar, Line, XAxis, YAxis, CartesianGrid, Tooltip, Cell } from "recharts";
import { assetsSlice, findingsSlice, vulnsSlice, lobsSlice, SEV_ORDER, type Severity } from "../../data/core";
import { getExposures, filterExposures, trend, openOn, openedBetween, closedBetween, mttr, type Exposure } from "../../data/history";
import { NOW, DAY } from "../../data/rng";
import {
  RANGE_PRESETS, presetRange, toDateInput, fromDateInput, bucketEnd, fmtDay,
  type RangePreset, type TrendGranularity,
} from "../../data/vulns";
import { Icon } from "../../ui/icons";
import { BrandIcon, hasBrand } from "../../ui/brands";
import { Card, Seg, FilterChip, DataTable, SeverityBadge, Select, EmptyState, copyText, toCsv, useToast, useLocalState, cx, type Column } from "../../ui/kit";

interface TrendState {
  preset: RangePreset; from: string; to: string; since: string; gran: TrendGranularity;
  severity: string[]; lob: string[]; oem: string[]; nodeType: string[]; kevOnly: boolean; year: number;
}
const DEFAULT_STATE: TrendState = {
  preset: "last-12-months", from: "", to: "", since: toDateInput(NOW - 90 * DAY), gran: "month",
  severity: [], lob: [], oem: [], nodeType: [], kevOnly: false, year: new Date(NOW).getFullYear(),
};
const GRANS: { value: TrendGranularity; label: string }[] = [
  { value: "day", label: "Day" }, { value: "week", label: "Week" }, { value: "month", label: "Month" }, { value: "year", label: "Year" },
];
const GRAN_NOUN: Record<TrendGranularity, string> = { day: "day", week: "week", month: "month", year: "year" };
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low"];
const COLORS = { opened: "var(--high)", closed: "var(--low)", backlog: "var(--violet)" };

const tooltipProps = {
  contentStyle: { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 10, fontSize: 12, color: "var(--ink)", boxShadow: "var(--shadow-lg)", padding: "8px 10px" },
  labelStyle: { color: "var(--ink)", fontWeight: 600, marginBottom: 4 },
  itemStyle: { color: "var(--ink-2)", padding: 0 },
  cursor: { fill: "var(--surface-3)", opacity: 0.6 },
};
const axis = { stroke: "var(--line-2)", tickLine: false, axisLine: false, tick: { fill: "var(--ink-3)", fontSize: 11 } } as const;

const n = (x: number) => x.toLocaleString();
const days = (e: Exposure) => (e.closedAt !== undefined ? Math.max(0, Math.round((e.closedAt - e.openedAt) / DAY)) : undefined);
function countBy(list: Exposure[], key: (e: Exposure) => string) {
  const m = new Map<string, number>();
  for (const e of list) m.set(key(e), (m.get(key(e)) ?? 0) + 1);
  return m;
}

type DrillRow = Exposure & { event: "Opened" | "Closed" | "Opened and closed" };
type DrillMode = "all" | "opened" | "closed";

export function Trends({ onOpenVuln }: { onOpenVuln: (vulnId: string) => void }) {
  const toast = useToast();
  const vulns = vulnsSlice.use();
  const findings = findingsSlice.use();
  const assets = assetsSlice.use();
  const lobs = lobsSlice.use();
  const [stored, setStored] = useLocalState<TrendState>("vx.trends.v1", DEFAULT_STATE);
  const st: TrendState = { ...DEFAULT_STATE, ...stored };
  const set = (p: Partial<TrendState>) => setStored({ ...st, ...p });
  const [bucket, setBucket] = useState<number | null>(null);
  const [drill, setDrill] = useState<DrillMode>("all");

  const all = useMemo(() => getExposures(), [vulns, findings, assets]); // eslint-disable-line react-hooks/exhaustive-deps
  const earliest = useMemo(() => {
    let t = NOW;
    for (const e of all) if (e.openedAt < t) t = e.openedAt;
    return Math.min(t, NOW - 30 * DAY);
  }, [all]);
  const list = useMemo(() => filterExposures(all, {
    severity: st.severity as Severity[], lob: st.lob, oem: st.oem, nodeType: st.nodeType, kevOnly: st.kevOnly,
  }), [all, st.severity, st.lob, st.oem, st.nodeType, st.kevOnly]); // eslint-disable-line react-hooks/exhaustive-deps

  /* ---------- range ---------- */
  const [from, to, rangeNote] = useMemo((): [number, number, string] => {
    if (st.preset !== "custom") { const [a, b] = presetRange(st.preset, NOW, earliest); return [a, b, ""]; }
    let a = fromDateInput(st.from), b = fromDateInput(st.to, true);
    if (Number.isNaN(a)) a = earliest;
    if (Number.isNaN(b)) b = NOW;
    if (a > b) return [Math.min(a, b), Math.max(a, b), "From was after To, so the dates were swapped."];
    return [a, Math.min(b, Math.max(NOW, a)), ""];
  }, [st.preset, st.from, st.to, earliest]);
  const presetLabel = RANGE_PRESETS.find((p) => p.value === st.preset)?.label ?? `${fmtDay(from)} – ${fmtDay(to)}`;
  const tooMany = st.gran === "day" && (to - from) / DAY > 800;

  const points = useMemo(() => trend(list, from, to, st.gran), [list, from, to, st.gran]);
  const chartData = useMemo(() => points.map((p) => ({ ...p, end: Math.min(bucketEnd(p.start, st.gran), to) })), [points, st.gran, to]);

  /* ---------- KPIs ---------- */
  const k = useMemo(() => {
    const d = new Date(NOW);
    const mStart = new Date(d.getFullYear(), d.getMonth(), 1).getTime();
    const pmStart = new Date(d.getFullYear(), d.getMonth() - 1, 1).getTime();
    const sinceT = fromDateInput(st.since);
    const since = Number.isNaN(sinceT) ? NOW - 90 * DAY : sinceT;
    const openedRange = openedBetween(list, from, to), closedRange = closedBetween(list, from, to);
    const openNow = list.filter((e) => e.closedAt === undefined || e.closedAt > NOW);
    return {
      newMonth: openedBetween(list, mStart, NOW).length,
      newPrev: openedBetween(list, pmStart, mStart - 1).length,
      closedMonth: closedBetween(list, mStart, NOW).length,
      closedPrev: closedBetween(list, pmStart, mStart - 1).length,
      since, closedSince: closedBetween(list, since, NOW).length, openedSince: openedBetween(list, since, NOW).length,
      openNow: openNow.length, openCrit: openNow.filter((e) => e.severity === "Critical").length, openKev: openNow.filter((e) => e.kev).length,
      opened: openedRange.length, closed: closedRange.length,
      mttr: mttr(list, from, to),
      mttrCrit: mttr(list.filter((e) => e.severity === "Critical"), from, to),
      backlogStart: openOn(list, from - 1), backlogEnd: openOn(list, Math.min(to, NOW)),
    };
  }, [list, from, to, st.since]);
  const net = k.opened - k.closed;
  const backlogDelta = k.backlogEnd - k.backlogStart;
  const backlogPct = k.backlogStart ? Math.round((backlogDelta / k.backlogStart) * 100) : 0;

  /* ---------- drilldown ---------- */
  const sel = bucket !== null ? chartData.find((p) => p.start === bucket) : undefined;
  const drillRows = useMemo<DrillRow[]>(() => {
    if (!sel) return [];
    const a = Math.max(sel.start, from), b = sel.end;
    const out = new Map<string, DrillRow>();
    if (drill !== "closed") for (const e of openedBetween(list, a, b)) out.set(e.id, { ...e, event: "Opened" });
    if (drill !== "opened") for (const e of closedBetween(list, a, b)) out.set(e.id, { ...e, event: out.has(e.id) ? "Opened and closed" : "Closed" });
    return [...out.values()];
  }, [sel, drill, list, from]);
  const drillCounts = useMemo(() => {
    if (!sel) return { opened: 0, closed: 0 };
    const a = Math.max(sel.start, from);
    return { opened: openedBetween(list, a, sel.end).length, closed: closedBetween(list, a, sel.end).length };
  }, [sel, list, from]);

  /* ---------- month-by-month and year-by-year ---------- */
  const years = useMemo(() => {
    const out: number[] = [];
    for (let y = new Date(NOW).getFullYear(); y >= new Date(earliest).getFullYear(); y--) out.push(y);
    return out;
  }, [earliest]);
  const year = years.includes(st.year) ? st.year : years[0];
  const monthly = useMemo(() => {
    const yStart = new Date(year, 0, 1).getTime(), yEnd = Math.min(new Date(year + 1, 0, 1).getTime() - 1, NOW);
    const pts = yStart <= NOW ? trend(list, yStart, yEnd, "month") : [];
    return MONTHS.map((label, i) => {
      const s = new Date(year, i, 1).getTime();
      const p = pts.find((x) => x.start === s);
      if (!p || s > NOW) return { label, start: s, future: true as const };
      const e = Math.min(bucketEnd(s, "month"), NOW);
      return { label, start: s, future: false as const, opened: p.opened, closed: p.closed, backlog: p.backlog, oc: p.openedCritical, cc: p.closedCritical, mttr: mttr(list, s, e) };
    });
  }, [list, year]);
  const monthTotals = monthly.reduce((t, m) => (m.future ? t : { opened: t.opened + m.opened, closed: t.closed + m.closed, oc: t.oc + m.oc, cc: t.cc + m.cc }), { opened: 0, closed: 0, oc: 0, cc: 0 });
  const yearly = useMemo(() => {
    const pts = trend(list, new Date(years[years.length - 1], 0, 1).getTime(), NOW, "year");
    return pts.map((p) => {
      const y = new Date(p.start).getFullYear();
      const e = Math.min(bucketEnd(p.start, "year"), NOW);
      return { year: y, start: p.start, ytd: y === new Date(NOW).getFullYear(), opened: p.opened, closed: p.closed, backlogStart: openOn(list, p.start - 1), backlog: p.backlog, oc: p.openedCritical, cc: p.closedCritical, mttr: mttr(list, p.start, e) };
    }).reverse();
  }, [list, years]);

  /* ---------- filter options ---------- */
  const opts = (m: Map<string, number>, order?: string[]) =>
    [...m.entries()].sort((a, b) => (order ? order.indexOf(a[0]) - order.indexOf(b[0]) : a[0] === "Unknown" ? 1 : b[0] === "Unknown" ? -1 : a[0].localeCompare(b[0])))
      .map(([value, count]) => ({ value, label: value, count }));
  const sevOpts = useMemo(() => opts(countBy(all, (e) => e.severity), SEVERITIES), [all]); // eslint-disable-line react-hooks/exhaustive-deps
  const lobOpts = useMemo(() => opts(countBy(all, (e) => e.lob), lobs.map((l) => l.name).concat([...new Set(all.map((e) => e.lob))].sort())), [all, lobs]); // eslint-disable-line react-hooks/exhaustive-deps
  const oemOpts = useMemo(() => opts(countBy(all, (e) => e.oem)), [all]); // eslint-disable-line react-hooks/exhaustive-deps
  const nodeOpts = useMemo(() => opts(countBy(all, (e) => e.nodeType)), [all]); // eslint-disable-line react-hooks/exhaustive-deps
  const filtersOn = st.severity.length + st.lob.length + st.oem.length + st.nodeType.length > 0 || st.kevOnly;

  /* ---------- actions ---------- */
  const choosePreset = (p: RangePreset) => {
    const g = RANGE_PRESETS.find((x) => x.value === p)?.granularity ?? st.gran;
    set({ preset: p, gran: g }); setBucket(null);
  };
  const setCustom = (part: "from" | "to", value: string) => {
    set({ preset: "custom", from: part === "from" ? value : toDateInput(from), to: part === "to" ? value : toDateInput(to) });
    setBucket(null);
  };
  const showRange = (a: number, b: number, g: TrendGranularity) => { set({ preset: "custom", from: toDateInput(a), to: toDateInput(b), gran: g }); setBucket(null); };
  const copy = async (rows: Record<string, unknown>[], what: string) => {
    if (!rows.length) { toast("Nothing to copy", "info"); return; }
    const ok = await copyText(toCsv(rows));
    toast(ok ? `Copied ${n(rows.length)} ${what} as CSV` : "Clipboard is blocked in this frame", ok ? "copy" : "info");
  };

  const drillCols: Column<DrillRow>[] = [
    { key: "cve", header: "CVE", render: (e) => <span className="mono small">{e.cve}</span>, sort: (e) => e.cve, width: 140 },
    { key: "title", header: "Title", render: (e) => <span className="ellipsis vx-cell" style={{ maxWidth: 260 }} title={e.title}>{e.title}</span>, sort: (e) => e.title, width: 260 },
    { key: "sev", header: "Severity", render: (e) => <SeverityBadge severity={e.severity} />, sort: (e) => SEV_ORDER[e.severity], width: 100 },
    { key: "asset", header: "Asset", render: (e) => <span className="ellipsis vx-cell" style={{ maxWidth: 190 }} title={e.assetName}>{e.assetName}</span>, sort: (e) => e.assetName, width: 190 },
    { key: "lob", header: "Line of business", render: (e) => <span className="ellipsis vx-cell muted" title={e.lob}>{e.lob}</span>, sort: (e) => e.lob, width: 140 },
    { key: "oem", header: "OEM", render: (e) => <span className="vx-cellmulti" title={e.oem}>{hasBrand(e.oem) && <BrandIcon name={e.oem} size={15} />}<span className="ellipsis">{e.oem}</span></span>, sort: (e) => e.oem, width: 100 },
    { key: "node", header: "Node type", render: (e) => <span className="ellipsis vx-cell" title={e.nodeType}>{e.nodeType}</span>, sort: (e) => e.nodeType, width: 120 },
    { key: "event", header: "In this period", render: (e) => <span className={cx("badge", e.event === "Closed" ? "tone-low" : e.event === "Opened" ? "tone-high" : "tone-violet")}>{e.event}</span>, sort: (e) => e.event, width: 140 },
    { key: "opened", header: "Opened", render: (e) => <span className="muted nowrap">{fmtDay(e.openedAt)}</span>, sort: (e) => e.openedAt, width: 120 },
    { key: "closed", header: "Closed", render: (e) => (e.closedAt !== undefined ? <span className="muted nowrap">{fmtDay(e.closedAt)}</span> : <span className="badge tone-info">Open</span>), sort: (e) => e.closedAt ?? Number.MAX_SAFE_INTEGER, width: 120 },
    { key: "ttc", header: "Days to close", render: (e) => { const d = days(e); return d === undefined ? <span className="faint">—</span> : <span className="mono small">{d}</span>; }, sort: (e) => days(e) ?? Number.MAX_SAFE_INTEGER, width: 110, align: "right" },
  ];

  return (
    <div className="col vx-trends" style={{ gap: 16 }}>
      {/* ---------- controls ---------- */}
      <section className="card vx-tctl">
        <div className="vx-tctl-row">
          <div className="vx-tctl-group">
            <span className="vx-tctl-lbl">Date range</span>
            <div className="seg sm vx-seg-wrap" role="tablist" aria-label="Date range">
              {RANGE_PRESETS.map((p) => (
                <button key={p.value} role="tab" aria-selected={st.preset === p.value} className={cx(st.preset === p.value && "on")} onClick={() => choosePreset(p.value)}>{p.label}</button>
              ))}
              <button role="tab" aria-selected={st.preset === "custom"} className={cx(st.preset === "custom" && "on")} onClick={() => setCustom("from", toDateInput(from))}>Custom</button>
            </div>
          </div>
        </div>
        <div className="vx-tctl-row">
          <label className="vx-tctl-group">
            <span className="vx-tctl-lbl">From</span>
            <input type="date" className="input sm vx-date" value={toDateInput(from)} min={toDateInput(earliest)} max={toDateInput(NOW)}
              onChange={(e) => e.target.value && setCustom("from", e.target.value)} />
          </label>
          <label className="vx-tctl-group">
            <span className="vx-tctl-lbl">To</span>
            <input type="date" className="input sm vx-date" value={toDateInput(Math.min(to, NOW))} min={toDateInput(earliest)} max={toDateInput(NOW)}
              onChange={(e) => e.target.value && setCustom("to", e.target.value)} />
          </label>
          <div className="vx-tctl-group">
            <span className="vx-tctl-lbl">Granularity</span>
            <Seg size="sm" value={st.gran} onChange={(g) => { set({ gran: g }); setBucket(null); }} options={GRANS} />
          </div>
          <label className="vx-tctl-group">
            <span className="vx-tctl-lbl">Compare from</span>
            <input type="date" className="input sm vx-date" value={st.since} min={toDateInput(earliest)} max={toDateInput(NOW)}
              onChange={(e) => e.target.value && set({ since: e.target.value })} title="Counts exposures closed since this date" />
          </label>
        </div>
        <div className="vx-tctl-row vx-tctl-filters">
          <span className="vx-tctl-lbl"><Icon name="filter" size={13} />Filters</span>
          <FilterChip label="Severity" options={sevOpts} selected={st.severity} onChange={(v) => { set({ severity: v }); setBucket(null); }} />
          <FilterChip label="Line of business" options={lobOpts} selected={st.lob} onChange={(v) => { set({ lob: v }); setBucket(null); }} />
          <FilterChip label="OEM" options={oemOpts} selected={st.oem} onChange={(v) => { set({ oem: v }); setBucket(null); }} searchable />
          <FilterChip label="Node type" options={nodeOpts} selected={st.nodeType} onChange={(v) => { set({ nodeType: v }); setBucket(null); }} searchable />
          <button className={cx("fchip", st.kevOnly && "active")} aria-pressed={st.kevOnly} onClick={() => { set({ kevOnly: !st.kevOnly }); setBucket(null); }}>
            <Icon name={st.kevOnly ? "checkSquare" : "square"} size={14} />KEV only
          </button>
          {filtersOn && <button className="btn ghost sm" onClick={() => { set({ severity: [], lob: [], oem: [], nodeType: [], kevOnly: false }); setBucket(null); }}><Icon name="x" size={13} />Clear filters</button>}
          <div className="spacer" />
          <span className="muted small nowrap">{n(list.length)} exposures in scope</span>
        </div>
        {rangeNote && <div className="vx-tctl-note small" style={{ color: "var(--high)" }}>{rangeNote}</div>}
      </section>

      {/* ---------- KPIs ---------- */}
      <div className="vx-tkpis">
        <Tile label="New this month" value={n(k.newMonth)} tone="high" meta={`${n(k.newPrev)} last month`} onClick={() => choosePreset("this-month")} />
        <Tile label="Closed this month" value={n(k.closedMonth)} tone="low" meta={`${n(k.closedPrev)} last month`} onClick={() => choosePreset("this-month")} />
        <Tile label={<>Closed since {fmtDay(k.since)}</>} value={n(k.closedSince)} tone="low" meta={`${n(k.openedSince)} opened in the same period`}
          onClick={() => showRange(k.since, NOW, (NOW - k.since) / DAY > 120 ? "month" : (NOW - k.since) / DAY > 31 ? "week" : "day")} />
        <Tile label="Open now" value={n(k.openNow)} tone="info" meta={`${n(k.openCrit)} critical · ${n(k.openKev)} KEV`} />
        <Tile label="Net change in range" value={`${net > 0 ? "+" : ""}${n(net)}`} tone={net > 0 ? "crit" : "low"}
          meta={`${n(k.opened)} opened · ${n(k.closed)} closed`} hint={net > 0 ? "Backlog grew" : net < 0 ? "Backlog shrank" : "Flat"} />
        <Tile label="Mean time to remediate" value={k.closed ? <>{k.mttr.toFixed(1)}<span className="of"> days</span></> : "—"} tone="violet"
          meta={k.closed ? `Critical ${k.mttrCrit ? `${k.mttrCrit.toFixed(1)} days` : "—"} · ${n(k.closed)} closed in range` : "Nothing closed in range"} />
        <Tile label="Backlog start → end" value={<>{n(k.backlogStart)}<span className="of"> → </span>{n(k.backlogEnd)}</>} tone={backlogDelta > 0 ? "crit" : "low"}
          meta={`${backlogDelta > 0 ? "+" : ""}${n(backlogDelta)}${k.backlogStart ? ` (${backlogDelta > 0 ? "+" : ""}${backlogPct}%)` : ""} over ${presetLabel.toLowerCase()}`} />
      </div>

      {/* ---------- chart ---------- */}
      <Card title={<span className="row" style={{ gap: 8 }}><Icon name="activity" size={16} />Opened vs closed</span>}
        sub={<>Exposures per {GRAN_NOUN[st.gran]}, {fmtDay(from)} – {fmtDay(Math.min(to, NOW))} · backlog is what was still open at the end of each {GRAN_NOUN[st.gran]}. Click a bar to list that period.</>}
        actions={<div className="row vx-legend" style={{ gap: 12 }}>
          <span><i style={{ background: COLORS.opened }} />Opened</span>
          <span><i style={{ background: COLORS.closed }} />Closed</span>
          <span><i className="line" style={{ background: COLORS.backlog }} />Backlog</span>
        </div>}>
        {tooMany && <div className="small muted" style={{ marginBottom: 8 }}>The range is long for daily buckets; the chart shows the first 800 days. Choose Week or Month to see all of it.</div>}
        {chartData.length === 0 ? (
          <EmptyState icon="activity" title="No periods in this range" body="Pick a different date range." />
        ) : (
          <div className="vx-tchart">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={chartData} margin={{ top: 8, right: 4, left: -8, bottom: 0 }}
                onClick={(s: { activeTooltipIndex?: number } | null) => {
                  const i = s?.activeTooltipIndex;
                  if (i === undefined || i === null || !chartData[i]) return;
                  setBucket(bucket === chartData[i].start ? null : chartData[i].start);
                }}>
                <CartesianGrid vertical={false} stroke="var(--line)" />
                <XAxis dataKey="label" {...axis} minTickGap={16} interval="preserveStartEnd" />
                <YAxis yAxisId="l" {...axis} width={48} allowDecimals={false} />
                <YAxis yAxisId="r" orientation="right" {...axis} width={48} allowDecimals={false} />
                <Tooltip {...tooltipProps}
                  labelFormatter={(_l, p) => { const d = p?.[0]?.payload as { start: number; end: number } | undefined; return d ? (st.gran === "day" ? fmtDay(d.start) : `${fmtDay(d.start)} – ${fmtDay(d.end)}`) : ""; }}
                  formatter={(v: number, name: string, item: { payload?: { openedCritical: number; closedCritical: number } }) => {
                    const c = name === "Opened" ? item.payload?.openedCritical : name === "Closed" ? item.payload?.closedCritical : undefined;
                    return [c !== undefined ? `${n(v)} (${n(c)} critical)` : n(v), name];
                  }} />
                <Bar yAxisId="l" dataKey="opened" name="Opened" fill={COLORS.opened} radius={[3, 3, 0, 0]} maxBarSize={28} cursor="pointer">
                  {chartData.map((p) => <Cell key={p.start} fillOpacity={bucket === null || bucket === p.start ? 0.9 : 0.3} />)}
                </Bar>
                <Bar yAxisId="l" dataKey="closed" name="Closed" fill={COLORS.closed} radius={[3, 3, 0, 0]} maxBarSize={28} cursor="pointer">
                  {chartData.map((p) => <Cell key={p.start} fillOpacity={bucket === null || bucket === p.start ? 0.9 : 0.3} />)}
                </Bar>
                <Line yAxisId="r" type="monotone" dataKey="backlog" name="Backlog" stroke={COLORS.backlog} strokeWidth={2} dot={chartData.length <= 40 ? { r: 2.5, fill: COLORS.backlog } : false} activeDot={{ r: 4 }} />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        )}
        <div className="xs faint" style={{ marginTop: 6 }}>Left axis: opened and closed exposures · right axis: open backlog.</div>
      </Card>

      {/* ---------- drilldown ---------- */}
      <Card title={sel ? <>Exposures in {st.gran === "day" ? fmtDay(sel.start) : `${fmtDay(Math.max(sel.start, from))} – ${fmtDay(sel.end)}`}</> : "Period details"}
        sub={sel ? `${n(drillCounts.opened)} opened · ${n(drillCounts.closed)} closed · backlog ${n(sel.backlog)} at the end of the period` : "Click a bar in the chart to see the exposures opened and closed in that period."}
        actions={sel ? <div className="row wrap" style={{ gap: 8 }}>
          <Seg size="sm" value={drill} onChange={setDrill} options={[
            { value: "all", label: `All (${n(new Set([...openedBetween(list, Math.max(sel.start, from), sel.end), ...closedBetween(list, Math.max(sel.start, from), sel.end)].map((e) => e.id)).size)})` },
            { value: "opened", label: `Opened (${n(drillCounts.opened)})` },
            { value: "closed", label: `Closed (${n(drillCounts.closed)})` },
          ]} />
          <button className="btn sm" onClick={() => copy(drillRows.map((e) => ({ cve: e.cve, title: e.title, severity: e.severity, asset: e.assetName, lob: e.lob, oem: e.oem, node_type: e.nodeType, event: e.event, opened: toDateInput(e.openedAt), closed: e.closedAt !== undefined ? toDateInput(e.closedAt) : "", days_to_close: days(e) ?? "" })), "exposures")}><Icon name="copy" size={13} />Copy as CSV</button>
          <button className="icon-btn sm" aria-label="Close period details" title="Clear selection" onClick={() => setBucket(null)}><Icon name="x" size={14} /></button>
        </div> : undefined}>
        {sel ? (
          <DataTable key={`${sel.start}-${drill}`} rows={drillRows} columns={drillCols} rowKey={(e) => e.id} dense pageSize={10}
            onRowClick={(e) => { if (e.vulnId) onOpenVuln(e.vulnId); else toast(`${e.cve} on ${e.assetName} was closed before the current scan window`, "info"); }}
            initialSort={{ key: "sev", dir: "desc" }}
            empty={<EmptyState icon="calendar" title="Nothing in this period" body="No exposure was opened or closed in this period with the current filters." />} />
        ) : (
          <div className="vx-tpick"><Icon name="target" size={18} /><span>Select a period in the chart above.</span></div>
        )}
      </Card>

      {/* ---------- month by month / year by year ---------- */}
      <div className="vx-tyears">
        <Card title="Month by month" sub="New, closed and open backlog for each month of the chosen year. Click a month to chart it by day."
          actions={<div className="row" style={{ gap: 8 }}>
            <Select size="sm" value={String(year)} onChange={(y) => set({ year: Number(y) })} options={years.map((y) => String(y))} style={{ width: 96 }} />
            <button className="btn sm" onClick={() => copy(monthly.filter((m) => !m.future).map((m) => m.future ? {} : ({ month: `${m.label} ${year}`, new: m.opened, closed: m.closed, net: m.opened - m.closed, backlog_end: m.backlog, critical_new: m.oc, critical_closed: m.cc, mttr_days: m.mttr ? m.mttr.toFixed(1) : "" })), "months")}><Icon name="copy" size={13} />Copy</button>
          </div>}>
          <div className="vx-tblwrap">
            <table className="tbl vx-ttbl">
              <thead><tr><th>Month</th><th className="r">New</th><th className="r">Closed</th><th className="r">Net</th><th className="r">Backlog end</th><th className="r">Critical new</th><th className="r">Critical closed</th><th className="r">MTTR (days)</th></tr></thead>
              <tbody>
                {monthly.map((m) => m.future ? (
                  <tr key={m.label} className="future"><td>{m.label}</td><td colSpan={7} className="faint xs">Not yet</td></tr>
                ) : (
                  <tr key={m.label} className="clickable" title={`Chart ${m.label} ${year} by day`} onClick={() => showRange(m.start, Math.min(bucketEnd(m.start, "month"), NOW), "day")}>
                    <td className="strong-ish">{m.label}</td>
                    <td className="r num">{n(m.opened)}</td>
                    <td className="r num">{n(m.closed)}</td>
                    <td className={cx("r num", m.opened - m.closed > 0 ? "vx-up" : m.opened - m.closed < 0 ? "vx-down" : "")}>{m.opened - m.closed > 0 ? "+" : ""}{n(m.opened - m.closed)}</td>
                    <td className="r num strong-ish">{n(m.backlog)}</td>
                    <td className="r num">{n(m.oc)}</td>
                    <td className="r num">{n(m.cc)}</td>
                    <td className="r num muted">{m.mttr ? m.mttr.toFixed(1) : "—"}</td>
                  </tr>
                ))}
              </tbody>
              <tfoot><tr><td>Total {year}</td><td className="r num">{n(monthTotals.opened)}</td><td className="r num">{n(monthTotals.closed)}</td>
                <td className={cx("r num", monthTotals.opened - monthTotals.closed > 0 ? "vx-up" : "vx-down")}>{monthTotals.opened - monthTotals.closed > 0 ? "+" : ""}{n(monthTotals.opened - monthTotals.closed)}</td>
                <td className="r num">—</td><td className="r num">{n(monthTotals.oc)}</td><td className="r num">{n(monthTotals.cc)}</td><td className="r num">—</td></tr></tfoot>
            </table>
          </div>
        </Card>

        <Card title="Year by year" sub="Click a year to chart it by month."
          actions={<button className="btn sm" onClick={() => copy(yearly.map((y) => ({ year: y.year, ytd: y.ytd ? "yes" : "no", new: y.opened, closed: y.closed, net: y.opened - y.closed, backlog_start: y.backlogStart, backlog_end: y.backlog, critical_new: y.oc, critical_closed: y.cc, mttr_days: y.mttr ? y.mttr.toFixed(1) : "" })), "years")}><Icon name="copy" size={13} />Copy</button>}>
          <div className="vx-tblwrap">
            <table className="tbl vx-ttbl">
              <thead><tr><th>Year</th><th className="r">New</th><th className="r">Closed</th><th className="r">Net</th><th className="r">Backlog start</th><th className="r">Backlog end</th><th className="r">Critical new</th><th className="r">Critical closed</th><th className="r">MTTR (days)</th></tr></thead>
              <tbody>
                {yearly.map((y) => (
                  <tr key={y.year} className={cx("clickable", y.year === year && "selected")} title={`Chart ${y.year} by month`}
                    onClick={() => { set({ preset: "custom", from: toDateInput(y.start), to: toDateInput(Math.min(bucketEnd(y.start, "year"), NOW)), gran: "month", year: y.year }); setBucket(null); }}>
                    <td className="strong-ish nowrap">{y.year}{y.ytd && <span className="faint xs"> · to date</span>}</td>
                    <td className="r num">{n(y.opened)}</td>
                    <td className="r num">{n(y.closed)}</td>
                    <td className={cx("r num", y.opened - y.closed > 0 ? "vx-up" : y.opened - y.closed < 0 ? "vx-down" : "")}>{y.opened - y.closed > 0 ? "+" : ""}{n(y.opened - y.closed)}</td>
                    <td className="r num muted">{n(y.backlogStart)}</td>
                    <td className="r num strong-ish">{n(y.backlog)}</td>
                    <td className="r num">{n(y.oc)}</td>
                    <td className="r num">{n(y.cc)}</td>
                    <td className="r num muted">{y.mttr ? y.mttr.toFixed(1) : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>
    </div>
  );
}

function Tile({ label, value, meta, tone, onClick, hint }: { label: ReactNode; value: ReactNode; meta?: ReactNode; tone: string; onClick?: () => void; hint?: string }) {
  const Tag = onClick ? "button" : "div";
  return (
    <Tag className={cx("card vx-tkpi", onClick && "clickable")} onClick={onClick} title={hint}>
      <span className="vx-tkpi-bar" style={{ background: `var(--${tone})` }} />
      <span className="vx-tkpi-lbl ellipsis">{label}</span>
      <span className="vx-tkpi-val num">{value}</span>
      {meta && <span className="vx-tkpi-meta">{meta}</span>}
    </Tag>
  );
}
