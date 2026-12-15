/**
 * Widget catalog for dashboards. Every widget is computed live from the data slices and respects the
 * dashboard's filters (date range, granularity, severity, line of business, OEM, node type). Trend
 * widgets read the shared exposure history (data/history.ts), so new/closed/backlog/MTTR agree with
 * the Vulnerabilities page. Risk is shown out of 100 everywhere.
 */
import { liveDataSlice } from "../../live/sync";
import { useMemo, type ReactNode } from "react";
import {
  assetsSlice, casesSlice, findingsSlice, lobsSlice, ticketsSlice, riskSlice, useScoredVulns, portfolioRisk, personName, fmtDate, ago, riskPct,
  SOURCES, CASE_STATUS_LABEL, SEV_ORDER, type Asset, type ScoredVuln, type RemediationCase, type Ticket, type Lob, type Finding, type Severity,
} from "../../data/core";
import { slaSlice } from "../../data/governance";
import { getExposures, filterExposures, type Exposure } from "../../data/history";
import {
  slaCompliance, ageDays, slaFor, resolveRange, flowSeries, slaSeries, mttrBetween, countOpenedBetween, countClosedBetween, countOpenAt, yoySeries,
  risk100, riskBand, riskTone, DEFAULT_FILTERS, GRANULARITY_LABEL, type DashFilters, type ResolvedRange, type FlowPoint, type SlaDays,
} from "../../data/insights";
import { SeverityBadge, Badge, Avatar } from "../../ui/kit";
import { BrandIcon } from "../../ui/brands";
import { NOW, DAY } from "../../data/rng";
import { RiskScore, PartnerProgress } from "./widgets";

export { riskBand, riskTone };

/* ============================== palette ============================== */
/** Mid-tone series colors that read on both the light and the dark surface. */
export const PAL = ["#14b8a6", "#6d5ce7", "#3b82f6", "#f97316", "#ec4899", "#eab308", "#22c55e", "#94a3b8"];
export const SEV_COLOR: Record<Severity, string> = { Critical: "var(--crit)", High: "var(--high)", Medium: "#eab308", Low: "var(--low)" };
export const OPENED_COLOR = "#f97316";
export const FIXED_COLOR = "#14b8a6";
export const RISK_COLOR = "var(--accent)";
export const GHOST_COLOR = "#94a3b8";
const SEVS: Severity[] = ["Critical", "High", "Medium", "Low"];

/* ============================== context ============================== */
/** Live mode: the whole estate's host and EDR counts from the backend (the browser holds part of a large estate). */
function srvHosts() {
  const h = liveDataSlice.get().hostCounts;
  return h && h.edr != null ? h : null;
}

export interface Ctx {
  f: DashFilters;
  range: ResolvedRange;
  /** True when severity, LOB, OEM or node type narrows the data. */
  filtered: boolean;
  scored: ScoredVuln[];
  open: ScoredVuln[];
  vulnMap: Map<string, ScoredVuln>;
  assets: Asset[];
  devices: Asset[];
  identities: Asset[];
  /** Every asset (unfiltered) for look-ups. */
  assetMap: Map<string, Asset>;
  findings: Finding[];
  cases: RemediationCase[];
  tickets: Ticket[];
  lobs: Lob[];
  sla: SlaDays;
  threshold: number;
  /** Portfolio risk out of 100. */
  risk: number;
  slaPct: number;
  exposures: Exposure[];
  openExposures: Exposure[];
  /** Range series at the dashboard granularity (cached). */
  flow: () => FlowPoint[];
}

export const hasEdr = (a: Asset) => a.edrInstalled ?? a.protected === "Protected";

export function useInsightsCtx(filters: DashFilters = DEFAULT_FILTERS): Ctx {
  const scoredAll = useScoredVulns();
  const assetsAll = assetsSlice.use();
  const findingsAll = findingsSlice.use();
  const casesAll = casesSlice.use();
  const ticketsAll = ticketsSlice.use();
  const lobsAll = lobsSlice.use();
  const sla = slaSlice.use();
  const riskCfg = riskSlice.use();
  const fKey = JSON.stringify(filters);
  return useMemo(() => {
    const f = filters;
    const range = resolveRange(f);
    const assetFilter = f.oem.length > 0 || f.nodeType.length > 0;
    const filtered = f.severity.length > 0 || f.lob.length > 0 || assetFilter;
    const assetMap = new Map(assetsAll.map((a) => [a.id, a]));
    const devices = assetsAll.filter((a) => a.class === "UnifiedDevice" && (!f.lob.length || f.lob.includes(a.lob)) && (!f.oem.length || f.oem.includes(a.oem ?? "Unknown")) && (!f.nodeType.length || f.nodeType.includes(a.nodeType ?? "Unknown")));
    const identities = assetsAll.filter((a) => a.class === "UnifiedIdentity" && (!f.lob.length || f.lob.includes(a.lob)));
    const deviceIds = new Set(devices.map((d) => d.id));
    const scored = scoredAll.filter((v) => (!f.severity.length || f.severity.includes(v.severity)) && (!f.lob.length || f.lob.includes(v.lob)) && (!assetFilter || v.assetIds.some((id) => deviceIds.has(id))));
    const vulnIds = new Set(scored.map((v) => v.id));
    const open = scored.filter((v) => v.status !== "resolved");
    const findings = filtered ? findingsAll.filter((x) => vulnIds.has(x.vulnId) && (!assetFilter || deviceIds.has(x.assetId))) : findingsAll;
    const cases = filtered ? casesAll.filter((c) => c.vulnIds.some((id) => vulnIds.has(id))) : casesAll;
    const tickets = filtered ? ticketsAll.filter((t) => t.vulnIds.some((id) => vulnIds.has(id)) && (!f.lob.length || f.lob.includes(t.lob))) : ticketsAll;
    const lobs = f.lob.length ? lobsAll.filter((l) => f.lob.includes(l.name)) : lobsAll;
    const exposures = filterExposures(getExposures(), { severity: f.severity, lob: f.lob, oem: f.oem, nodeType: f.nodeType });
    const risk = risk100(portfolioRisk(scored));
    let flowMemo: FlowPoint[] | undefined;
    return {
      f, range, filtered, scored, open, vulnMap: new Map(scored.map((v) => [v.id, v])),
      assets: [...devices, ...identities], devices, identities, assetMap, findings, cases, tickets, lobs, sla, threshold: riskCfg.threshold,
      risk, slaPct: slaCompliance(scored, sla), exposures, openExposures: exposures.filter((e) => e.closedAt === undefined),
      flow: () => (flowMemo ??= flowSeries(exposures, range.from, range.to, range.g, risk)),
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scoredAll, assetsAll, findingsAll, casesAll, ticketsAll, lobsAll, sla, riskCfg, fKey]);
}

/** Values for the dashboard filter chips, with counts of devices. */
export function useFilterOptions() {
  const assets = assetsSlice.use();
  const lobs = lobsSlice.use();
  return useMemo(() => {
    const devices = assets.filter((a) => a.class === "UnifiedDevice");
    const tally = (key: (a: Asset) => string) => {
      const m = new Map<string, number>();
      for (const d of devices) { const k = key(d); m.set(k, (m.get(k) ?? 0) + 1); }
      return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([value, count]) => ({ value, label: value, count }));
    };
    return {
      lob: lobs.map((l) => ({ value: l.name, label: l.name, count: devices.filter((d) => d.lob === l.name).length })),
      oem: tally((a) => a.oem ?? "Unknown"),
      nodeType: tally((a) => a.nodeType ?? "Unknown"),
    };
  }, [assets, lobs]);
}

/* ============================== widget data ============================== */
export interface SeriesDef { key: string; label: string; color: string; as: "area" | "line" | "bar"; dashed?: boolean }
export interface TableRow { key: string; cells: ReactNode[]; link?: string; csv: Record<string, unknown> }
export interface HeatCol { name: string; color: string; /** Text color on strong cells (dark on yellow). */ ink?: string }
export type WData =
  | { kind: "kpi"; value: string; suffix?: string; meta?: string; icon: string; tone: string; delta?: { value: string; dir: "up" | "down"; good: boolean } }
  | { kind: "series"; data: Record<string, string | number | null>[]; xKey: string; series: SeriesDef[]; stacked?: boolean; yMax?: number; unit?: string; tipSuffix?: string; totals?: Record<string, string> }
  | { kind: "hbar"; items: { name: string; value: number; color?: string; link?: string; display?: string; hint?: string }[]; max?: number; empty?: string; /** show company icons before the names */ brands?: boolean }
  | { kind: "donut"; items: { name: string; value: number; color: string; link?: string }[]; center: { value: string; label: string } }
  | { kind: "table"; columns: { label: string; align?: "left" | "right"; width?: number }[]; rows: TableRow[]; empty?: string }
  | { kind: "heatmap"; cols: HeatCol[]; rows: { name: string; link?: string; cells: number[] }[]; empty?: string }
  | { kind: "note" };

export type Visual = "kpi" | "line" | "bar" | "stacked" | "donut" | "table" | "heatmap" | "note";
export const VISUAL_LABEL: Record<Visual, string> = { kpi: "KPI", line: "Line", bar: "Bar", stacked: "Stacked bar", donut: "Donut", table: "Table", heatmap: "Heatmap", note: "Note" };
export const VISUAL_ICON: Record<Visual, string> = { kpi: "hash", line: "activity", bar: "kanban", stacked: "layers", donut: "target", table: "table", heatmap: "grid", note: "file" };
export type Category = "Vulnerabilities" | "Trends" | "Remediation" | "Assets" | "OEM & vendors" | "Identities" | "Text";
export const CATEGORIES: Category[] = ["Vulnerabilities", "Trends", "Remediation", "Assets", "OEM & vendors", "Identities", "Text"];

export interface CatalogEntry {
  id: string;
  title: string;
  description: string;
  category: Category;
  visual: Visual;
  defaultSize: 1 | 2 | 3;
  /** Route that shows the underlying records. */
  link?: string;
  /** True when the date range (and granularity) changes the widget. */
  trend?: boolean;
  /** Subtitle under the widget title; defaults to the range and granularity for trend widgets. */
  caption?: (c: Ctx) => string;
  compute: (c: Ctx) => WData;
}

/* ============================== helpers ============================== */
const count = <T,>(list: T[], key: (x: T) => string | undefined) => {
  const m = new Map<string, number>();
  for (const x of list) { const k = key(x); if (k) m.set(k, (m.get(k) ?? 0) + 1); }
  return [...m.entries()].sort((a, b) => b[1] - a[1]);
};
const fmtN = (n: number) => n.toLocaleString();
const pct = (a: number, b: number) => (b ? Math.round((a / b) * 100) : 0);
function delta(now: number, then: number, opts: { upIsGood?: boolean; abs?: boolean; unit?: string; digits?: number; note?: string } = {}) {
  const diff = opts.abs ? now - then : then === 0 ? (now === 0 ? 0 : 100) : ((now - then) / then) * 100;
  if (Math.abs(diff) < 0.05) return undefined;
  const dir: "up" | "down" = diff > 0 ? "up" : "down";
  const v = `${Math.abs(diff).toFixed(opts.digits ?? (opts.abs ? 0 : 1))}${opts.abs ? opts.unit ?? "" : "%"}${opts.note ? ` ${opts.note}` : ""}`;
  return { value: v, dir, good: opts.upIsGood ? dir === "up" : dir === "down" };
}
/** The equal-length period just before the selected range. */
const prevPeriod = (c: Ctx) => ({ from: c.range.from - (c.range.to - c.range.from), to: c.range.from - 1 });
export const shortLob = (name: string) => name.replace("Billing & BSS", "BSS").replace("Enterprise IT", "IT").replace("Cloud Platform", "Cloud").replace("Capital Markets", "Markets").replace("Radio Access", "RAN").replace("Core Network", "Core");
const rangeCaption = (c: Ctx) => `${c.range.label} · ${GRANULARITY_LABEL[c.range.g]}`;
const riskColor = (r100: number) => (r100 >= 80 ? "var(--crit)" : r100 >= 60 ? "var(--high)" : r100 >= 40 ? "#eab308" : "var(--low)");
const slaColor = (p: number) => (p >= 80 ? "var(--low)" : p >= 60 ? "#eab308" : "var(--crit)");
const ellip = (s: string, max = 360) => <span className="ellipsis in-cell" style={{ maxWidth: max }} title={s}>{s}</span>;

export function assetRisk(c: Ctx) {
  const m = new Map<string, { max: number; n: number; kev: number; crit: number }>();
  for (const v of c.open) for (const id of v.assetIds) {
    const e = m.get(id) ?? { max: 0, n: 0, kev: 0, crit: 0 };
    e.max = Math.max(e.max, v.score.risk); e.n++; if (v.kev) e.kev++; if (v.severity === "Critical") e.crit++;
    m.set(id, e);
  }
  const allowed = c.filtered ? new Set(c.assets.map((a) => a.id)) : undefined;
  return [...m.entries()].filter(([id]) => !allowed || allowed.has(id)).map(([id, e]) => ({ asset: c.assetMap.get(id)!, ...e })).filter((x) => x.asset)
    .sort((a, b) => b.max - a.max || b.n - a.n);
}
function flowRows(points: FlowPoint[], keys: (keyof FlowPoint)[], zeroAsGap: (keyof FlowPoint)[] = []) {
  return points.map((p) => {
    const row: Record<string, string | number | null> = { label: p.label };
    for (const k of keys) { const v = p[k] as number; row[k] = zeroAsGap.includes(k) && !v ? null : v; }
    return row;
  });
}
const openBy = (c: Ctx, key: (e: Exposure) => string) => count(c.openExposures, key);

export function lobRows(c: Ctx) {
  const prev = { from: c.range.from, to: c.range.to };
  return c.lobs.map((lob) => {
    const all = c.scored.filter((v) => v.lob === lob.name);
    const open = all.filter((v) => v.status !== "resolved");
    const ex = c.exposures.filter((e) => e.lob === lob.name);
    const dev = c.devices.filter((d) => d.lob === lob.name);
    const opened = countOpenedBetween(ex, prev.from, prev.to), closed = countClosedBetween(ex, prev.from, prev.to);
    return {
      lob, open: open.length, critical: open.filter((v) => v.severity === "Critical").length, kev: open.filter((v) => v.kev).length,
      sla: slaCompliance(all, c.sla), prioritized: open.filter((v) => v.score.prioritized).length,
      breaches: open.filter((v) => ageDays(v) > slaFor(v, c.sla)).length,
      risk: risk100(portfolioRisk(all)), mttr: mttrBetween(ex, prev.from, prev.to), opened, closed,
      edr: pct(dev.filter(hasEdr).length, dev.length), devices: dev.length,
    };
  }).sort((a, b) => b.risk - a.risk || b.critical - a.critical || b.open - a.open);
}

/** Tickets touching each OEM's devices. */
function oemTickets(c: Ctx) {
  const m = new Map<string, Ticket[]>();
  for (const t of c.tickets) {
    const oems = new Set(t.assetIds.map((id) => c.assetMap.get(id)?.oem).filter((x): x is string => !!x));
    for (const o of oems) m.set(o, [...(m.get(o) ?? []), t]);
  }
  return m;
}
/** Days from ticket creation to its first status move; undefined while it has not moved. */
function firstResponseDays(t: Ticket) {
  const ev = t.events.find((e) => e.text.startsWith("moved to"));
  if (!ev) return undefined;
  return Math.max(0.2, (new Date(ev.at).getTime() - new Date(t.createdAt).getTime()) / DAY);
}

/* ============================== catalog ============================== */
export const CATALOG: CatalogEntry[] = [
  /* ---------- KPIs ---------- */
  {
    id: "kpi-risk", title: "Overall risk score", description: "Portfolio risk out of 100, from the top decile of open risk scores.", category: "Vulnerabilities", visual: "kpi", defaultSize: 1, link: "/vulnerabilities?tab=prioritized", trend: true,
    caption: (c) => `Change since ${c.range.fromLabel}`,
    compute: (c) => ({ kind: "kpi", value: String(c.risk), suffix: "/100", meta: `${riskBand(c.risk)} risk · prioritized at risk ≥ ${riskPct(c.threshold)}`, icon: "hash", tone: riskTone(c.risk), delta: delta(c.risk, c.flow()[0]?.risk ?? c.risk, { abs: true, unit: " pts", note: `since ${c.range.fromLabel}` }) }),
  },
  {
    id: "kpi-open-vulns", title: "Open vulnerabilities", description: "Unique vulnerabilities that are open or in progress, with their open instances.", category: "Vulnerabilities", visual: "kpi", defaultSize: 1, link: "/vulnerabilities", trend: true,
    caption: (c) => `Instances change since ${c.range.fromLabel}`,
    compute: (c) => ({ kind: "kpi", value: fmtN(c.open.length), meta: `${fmtN(c.openExposures.length)} open instances · ${c.open.filter((v) => v.score.prioritized).length} prioritized`, icon: "alert", tone: "crit", delta: delta(c.openExposures.length, countOpenAt(c.exposures, c.range.from), { note: "instances" }) }),
  },
  {
    id: "kpi-backlog", title: "Open instances", description: "Vulnerable instances (a vulnerability on one asset) open right now.", category: "Trends", visual: "kpi", defaultSize: 1, link: "/vulnerabilities?tab=unified", trend: true,
    caption: (c) => `Change since ${c.range.fromLabel}`,
    compute: (c) => { const o = c.openExposures; return { kind: "kpi", value: fmtN(o.length), meta: `${fmtN(o.filter((e) => e.severity === "Critical").length)} critical · ${fmtN(o.filter((e) => e.kev).length)} KEV`, icon: "layers", tone: "violet", delta: delta(o.length, countOpenAt(c.exposures, c.range.from), { note: `since ${c.range.fromLabel}` }) }; },
  },
  {
    id: "kpi-new-range", title: "New in range", description: "Vulnerable instances first seen in the selected date range, against the period before.", category: "Trends", visual: "kpi", defaultSize: 1, link: "/vulnerabilities", trend: true,
    caption: (c) => c.range.label,
    compute: (c) => {
      const n = countOpenedBetween(c.exposures, c.range.from, c.range.to);
      const p = prevPeriod(c);
      const crit = c.flow().reduce((s, x) => s + x.openedCritical, 0);
      return { kind: "kpi", value: fmtN(n), meta: `${fmtN(crit)} critical · ${(n / Math.max(1, c.range.days)).toFixed(1)} per day`, icon: "plus", tone: "high", delta: delta(n, countOpenedBetween(c.exposures, p.from, p.to), { note: "vs previous period" }) };
    },
  },
  {
    id: "kpi-closed-since", title: "Closed since date", description: "Vulnerable instances closed since the start of the selected date range.", category: "Trends", visual: "kpi", defaultSize: 1, link: "/vulnerabilities", trend: true,
    caption: (c) => `Since ${c.range.fromLabel}`,
    compute: (c) => {
      const closed = countClosedBetween(c.exposures, c.range.from, c.range.to);
      const opened = countOpenedBetween(c.exposures, c.range.from, c.range.to);
      const p = prevPeriod(c);
      return { kind: "kpi", value: fmtN(closed), meta: `${fmtN(opened)} new · net ${opened - closed > 0 ? "+" : ""}${fmtN(opened - closed)} backlog`, icon: "checkCircle", tone: "low", delta: delta(closed, countClosedBetween(c.exposures, p.from, p.to), { upIsGood: true, note: "vs previous period" }) };
    },
  },
  {
    id: "kpi-kev-open", title: "KEV vulnerabilities open", description: "Open vulnerabilities listed in the CISA Known Exploited catalog.", category: "Vulnerabilities", visual: "kpi", defaultSize: 1, link: "/vulnerabilities?tab=prioritized&kev=1",
    compute: (c) => { const k = c.open.filter((v) => v.kev); return { kind: "kpi", value: fmtN(k.length), meta: `${k.filter((v) => v.score.exposed).length} on internet-facing assets`, icon: "bolt", tone: "high" }; },
  },
  {
    id: "kpi-exposed-critical", title: "Internet-exposed critical count", description: "Open critical vulnerabilities on at least one internet-facing asset.", category: "Vulnerabilities", visual: "kpi", defaultSize: 1, link: "/vulnerabilities?tab=prioritized",
    compute: (c) => { const x = c.open.filter((v) => v.severity === "Critical" && v.score.exposed); return { kind: "kpi", value: fmtN(x.length), meta: `${new Set(x.flatMap((v) => v.assetIds.filter((id) => c.assetMap.get(id)?.public))).size} exposed assets affected`, icon: "globe", tone: "crit" }; },
  },
  {
    id: "kpi-overdue-cases", title: "Overdue cases", description: "Remediation cases past their due date.", category: "Remediation", visual: "kpi", defaultSize: 1, link: "/remediation/deadlines",
    compute: (c) => {
      const active = c.cases.filter((x) => x.status !== "resolved");
      const over = active.filter((x) => new Date(x.dueDate).getTime() < NOW).length;
      const soon = active.filter((x) => { const t = new Date(x.dueDate).getTime(); return t >= NOW && t < NOW + 7 * DAY; }).length;
      return { kind: "kpi", value: fmtN(over), meta: `${soon} due in the next 7 days`, icon: "clock", tone: over ? "high" : "low" };
    },
  },
  {
    id: "kpi-mttr", title: "Mean time to remediate", description: "Average days from first seen to closed, for instances closed in the date range.", category: "Remediation", visual: "kpi", defaultSize: 1, link: "/remediation", trend: true,
    caption: (c) => `Closed in ${c.range.label.toLowerCase()}`,
    compute: (c) => {
      const m = mttrBetween(c.exposures, c.range.from, c.range.to);
      const p = prevPeriod(c);
      const n = countClosedBetween(c.exposures, c.range.from, c.range.to);
      return { kind: "kpi", value: m ? m.toFixed(1) : "—", suffix: m ? "days" : undefined, meta: `Across ${fmtN(n)} closed instances`, icon: "activity", tone: "info", delta: m ? delta(m, mttrBetween(c.exposures, p.from, p.to), { abs: true, unit: "d", digits: 1, note: "vs previous period" }) : undefined };
    },
  },
  {
    id: "kpi-sla", title: "SLA compliance", description: "Open vulnerabilities still inside their severity SLA.", category: "Remediation", visual: "kpi", defaultSize: 1, link: "/remediation/deadlines",
    compute: (c) => ({ kind: "kpi", value: c.slaPct.toFixed(1), suffix: "%", meta: `Critical ${c.sla.critical}d · High ${c.sla.high}d · Medium ${c.sla.medium}d`, icon: "shieldCheck", tone: c.slaPct >= 80 ? "low" : c.slaPct >= 60 ? "med" : "crit" }),
  },
  {
    id: "kpi-assets", title: "Devices in inventory", description: "Unified devices across every connected source.", category: "Assets", visual: "kpi", defaultSize: 1, link: "/assets/devices",
    compute: (c) => { const h = srvHosts(); return h
      ? { kind: "kpi", value: fmtN(h.total), meta: `${pct(h.edr ?? 0, h.total)}% with EDR · ${fmtN(h.internet_exposed ?? 0)} internet-facing`, icon: "server", tone: "accent" }
      : { kind: "kpi", value: fmtN(c.devices.length), meta: `${pct(c.devices.filter((d) => d.managed === "Managed").length, c.devices.length)}% managed · ${pct(c.devices.filter(hasEdr).length, c.devices.length)}% with EDR`, icon: "server", tone: "accent" }; },
  },
  {
    id: "kpi-unprotected", title: "Devices without EDR", description: "Devices with no EDR agent installed or reporting.", category: "Assets", visual: "kpi", defaultSize: 1, link: "/assets/devices",
    compute: (c) => { const h = srvHosts(); if (h) return { kind: "kpi", value: fmtN(h.no_edr ?? 0), meta: `${fmtN(h.exposed_no_edr ?? 0)} of them internet-facing · ${pct(h.edr ?? 0, h.total)}% coverage`, icon: "shield", tone: "high" };
      const u = c.devices.filter((d) => !hasEdr(d)); return { kind: "kpi", value: fmtN(u.length), meta: `${u.filter((d) => d.public).length} of them internet-facing · ${100 - pct(u.length, c.devices.length)}% coverage`, icon: "shield", tone: "high" }; },
  },
  {
    id: "kpi-exposed-assets", title: "Internet-exposed devices", description: "Devices reachable from the internet.", category: "Assets", visual: "kpi", defaultSize: 1, link: "/assets/devices",
    compute: (c) => { const h = srvHosts(); if (h) return { kind: "kpi", value: fmtN(h.internet_exposed ?? 0), meta: `${fmtN(h.exposed_no_edr ?? 0)} without EDR`, icon: "globe", tone: "pink" };
      const e = c.devices.filter((d) => d.public); return { kind: "kpi", value: fmtN(e.length), meta: `${e.filter((d) => d.criticality >= 4).length} high-criticality · ${e.filter((d) => !hasEdr(d)).length} without EDR`, icon: "globe", tone: "pink" }; },
  },
  {
    id: "kpi-no-mfa", title: "Identities without MFA", description: "Human identities with no MFA factor enrolled.", category: "Identities", visual: "kpi", defaultSize: 1, link: "/assets/identities",
    compute: (c) => { const h = c.identities.filter((i) => !i.nhi); const n = h.filter((i) => !i.mfa); return { kind: "kpi", value: fmtN(n.length), meta: `${pct(n.length, h.length)}% of ${h.length} people · ${n.filter((i) => i.privileged).length} privileged`, icon: "key", tone: n.length ? "crit" : "low" }; },
  },
  {
    id: "kpi-privileged", title: "Privileged identities", description: "Human and non-human identities with admin rights.", category: "Identities", visual: "kpi", defaultSize: 1, link: "/assets/identities",
    compute: (c) => { const p = c.identities.filter((i) => i.privileged); return { kind: "kpi", value: fmtN(p.length), meta: `${p.filter((i) => i.nhi).length} non-human`, icon: "lock", tone: "violet" }; },
  },
  {
    id: "kpi-nhi", title: "Non-human identities", description: "Service accounts, bots, secrets and AI agents.", category: "Identities", visual: "kpi", defaultSize: 1, link: "/ai-asm",
    compute: (c) => { const n = c.identities.filter((i) => i.nhi); return { kind: "kpi", value: fmtN(n.length), meta: `${n.filter((i) => i.aiPlatform).length} AI agents · ${n.filter((i) => i.managed !== "Managed").length} unmanaged`, icon: "bot", tone: "info" }; },
  },

  /* ---------- trends ---------- */
  {
    id: "line-risk", title: "Risk score trend", description: "Portfolio risk out of 100 per bucket, ending at today's live score.", category: "Trends", visual: "line", defaultSize: 2, link: "/vulnerabilities?tab=prioritized", trend: true,
    compute: (c) => { const s: SeriesDef[] = [{ key: "risk", label: "Risk score (/100)", color: RISK_COLOR, as: "area" }]; return { kind: "series", data: flowRows(c.flow(), ["risk"]), xKey: "label", series: s, yMax: 100, tipSuffix: "/100" }; },
  },
  {
    id: "line-opened-fixed", title: "New vs closed", description: "Vulnerable instances first seen and closed in each bucket of the selected granularity.", category: "Trends", visual: "bar", defaultSize: 2, link: "/vulnerabilities", trend: true,
    compute: (c) => {
      const pts = c.flow();
      const s: SeriesDef[] = [{ key: "opened", label: "New", color: OPENED_COLOR, as: "bar" }, { key: "closed", label: "Closed", color: FIXED_COLOR, as: "bar" }];
      return { kind: "series", data: flowRows(pts, ["opened", "closed"]), xKey: "label", series: s, totals: { opened: fmtN(pts.reduce((a, p) => a + p.opened, 0)), closed: fmtN(pts.reduce((a, p) => a + p.closed, 0)) } };
    },
  },
  {
    id: "bar-new-closed-month", title: "New vs closed by month", description: "Vulnerable instances first seen and closed in each calendar month of the range.", category: "Trends", visual: "bar", defaultSize: 2, link: "/vulnerabilities", trend: true,
    caption: (c) => `${c.range.label} · monthly`,
    compute: (c) => {
      const from = c.range.days < 60 ? new Date(new Date(c.range.to).getFullYear(), new Date(c.range.to).getMonth() - 2, 1).getTime() : c.range.from;
      const pts = flowSeries(c.exposures, from, c.range.to, "month", c.risk);
      const s: SeriesDef[] = [{ key: "opened", label: "New", color: OPENED_COLOR, as: "bar" }, { key: "closed", label: "Closed", color: FIXED_COLOR, as: "bar" }];
      return { kind: "series", data: flowRows(pts, ["opened", "closed"]), xKey: "label", series: s, totals: { opened: fmtN(pts.reduce((a, p) => a + p.opened, 0)), closed: fmtN(pts.reduce((a, p) => a + p.closed, 0)) } };
    },
  },
  {
    id: "line-backlog", title: "Backlog over time", description: "Open vulnerable instances at the end of each bucket, with the critical share.", category: "Trends", visual: "line", defaultSize: 2, link: "/vulnerabilities", trend: true,
    compute: (c) => { const s: SeriesDef[] = [{ key: "backlog", label: "Open instances", color: PAL[1], as: "area" }, { key: "backlogCritical", label: "Critical", color: "var(--crit)", as: "line" }]; return { kind: "series", data: flowRows(c.flow(), ["backlog", "backlogCritical"]), xKey: "label", series: s }; },
  },
  {
    id: "line-mttr", title: "MTTR trend", description: "Mean days to close, for instances closed in each bucket.", category: "Trends", visual: "line", defaultSize: 2, link: "/remediation", trend: true,
    compute: (c) => { const s: SeriesDef[] = [{ key: "mttr", label: "MTTR (days)", color: PAL[2], as: "line" }]; return { kind: "series", data: flowRows(c.flow(), ["mttr"], ["mttr"]), xKey: "label", series: s, unit: "d" }; },
  },
  {
    id: "line-sla", title: "SLA compliance trend", description: "Share of open instances inside their severity SLA at the end of each bucket.", category: "Trends", visual: "line", defaultSize: 2, link: "/remediation/deadlines", trend: true,
    compute: (c) => {
      const pts = c.flow();
      const vals = slaSeries(c.exposures, pts, c.sla);
      const s: SeriesDef[] = [{ key: "sla", label: "Inside SLA %", color: PAL[6], as: "line" }];
      return { kind: "series", data: pts.map((p, i) => ({ label: p.label, sla: vals[i] })), xKey: "label", series: s, yMax: 100, unit: "%" };
    },
  },
  {
    id: "yoy", title: "Year over year comparison", description: "New and closed instances per month this year, against the same months last year.", category: "Trends", visual: "bar", defaultSize: 3, link: "/vulnerabilities",
    caption: () => { const y = new Date(NOW).getFullYear(); return `${y} vs ${y - 1} · monthly`; },
    compute: (c) => {
      const { year, points } = yoySeries(c.exposures);
      const sum = (k: "newThis" | "newLast" | "closedThis" | "closedLast") => fmtN(points.reduce((a, p) => a + (p[k] ?? 0), 0));
      const s: SeriesDef[] = [
        { key: "newThis", label: `New ${year}`, color: OPENED_COLOR, as: "bar" },
        { key: "newLast", label: `New ${year - 1}`, color: GHOST_COLOR, as: "bar" },
        { key: "closedThis", label: `Closed ${year}`, color: FIXED_COLOR, as: "line" },
        { key: "closedLast", label: `Closed ${year - 1}`, color: PAL[1], as: "line", dashed: true },
      ];
      return { kind: "series", data: points as unknown as Record<string, string | number | null>[], xKey: "month", series: s, totals: { newThis: sum("newThis"), newLast: sum("newLast"), closedThis: sum("closedThis"), closedLast: sum("closedLast") } };
    },
  },

  /* ---------- vulnerabilities ---------- */
  {
    id: "donut-sev", title: "Open vulnerabilities by severity", description: "Severity mix of open vulnerabilities.", category: "Vulnerabilities", visual: "donut", defaultSize: 1, link: "/vulnerabilities",
    compute: (c) => ({ kind: "donut", center: { value: fmtN(c.open.length), label: "open" }, items: SEVS.map((s) => ({ name: s, value: c.open.filter((v) => v.severity === s).length, color: SEV_COLOR[s], link: "/vulnerabilities" })) }),
  },
  {
    id: "bar-source", title: "Findings by source", description: "Raw findings ingested from each scanner or EDR.", category: "Vulnerabilities", visual: "bar", defaultSize: 1, link: "/integrations",
    compute: (c) => ({ kind: "hbar", brands: true, items: SOURCES.map((s, i) => ({ name: s, value: c.findings.filter((f) => f.source === s).length, color: PAL[i % PAL.length], link: "/integrations" })).sort((a, b) => b.value - a.value) }),
  },
  {
    id: "heat-lob-sev", title: "Open by LOB × severity", description: "Heatmap of open vulnerabilities per line of business and severity.", category: "Vulnerabilities", visual: "heatmap", defaultSize: 2, link: "/lobs",
    compute: (c) => ({
      kind: "heatmap", cols: SEVS.map((s) => ({ name: s, color: SEV_COLOR[s], ink: s === "Medium" ? "#2a2104" : undefined })),
      rows: c.lobs.map((l) => ({ name: l.name, link: `/lobs/${l.id}`, cells: SEVS.map((s) => c.open.filter((v) => v.lob === l.name && v.severity === s).length) })).sort((a, b) => b.cells[0] - a.cells[0] || b.cells[1] - a.cells[1]),
      empty: "No lines of business match the filters.",
    }),
  },
  {
    id: "stacked-lob-sev", title: "Open vulnerabilities by line of business", description: "Open vulnerabilities per line of business, stacked by severity.", category: "Vulnerabilities", visual: "stacked", defaultSize: 2, link: "/lobs",
    compute: (c) => ({
      kind: "series", stacked: true, xKey: "lob",
      series: SEVS.map((s) => ({ key: s, label: s, color: SEV_COLOR[s], as: "bar" as const })),
      data: c.lobs.map((l) => { const row: Record<string, string | number> = { lob: shortLob(l.name) }; for (const s of SEVS) row[s] = c.open.filter((v) => v.lob === l.name && v.severity === s).length; return row; }),
    }),
  },
  {
    id: "bar-age", title: "Open vulnerability age", description: "How long open vulnerabilities have been seen.", category: "Vulnerabilities", visual: "bar", defaultSize: 1, link: "/remediation/deadlines",
    compute: (c) => {
      const b = [["0-30d", -1, 30], ["31-60d", 30, 60], ["61-90d", 60, 90], ["91-180d", 90, 180], ["180d+", 180, 1e9]] as const;
      const s: SeriesDef[] = [{ key: "count", label: "Open vulnerabilities", color: PAL[1], as: "bar" }];
      return { kind: "series", xKey: "age", series: s, data: b.map(([l, lo, hi]) => ({ age: l, count: c.open.filter((v) => { const a = ageDays(v); return a > lo && a <= hi; }).length })) };
    },
  },
  {
    id: "table-top-risk", title: "Top 10 riskiest vulnerabilities", description: "The ten open vulnerabilities with the highest risk score out of 100.", category: "Vulnerabilities", visual: "table", defaultSize: 3, link: "/vulnerabilities?tab=prioritized",
    compute: (c) => ({
      kind: "table", columns: [{ label: "#", width: 36 }, { label: "Vulnerability" }, { label: "CVE" }, { label: "Severity" }, { label: "Assets", align: "right" }, { label: "Risk /100", width: 130 }],
      rows: c.open.slice().sort((a, b) => b.score.risk - a.score.risk).slice(0, 10).map((v, i) => ({
        key: v.id, link: `/vulnerabilities/${v.id}`,
        cells: [<span className="in-rank num">{i + 1}</span>, <span className="row" style={{ gap: 6, minWidth: 0 }}>{ellip(v.title, 320)}{v.kev && <Badge tone="high">KEV</Badge>}</span>, <span className="mono small nowrap">{v.cve}</span>, <SeverityBadge severity={v.severity} />, <span className="num">{v.assetIds.length}</span>, <RiskScore value={v.score.risk} />],
        csv: { rank: i + 1, cve: v.cve, title: v.title, severity: v.severity, assets: v.assetIds.length, risk: riskPct(v.score.risk), kev: v.kev },
      })),
      empty: "No open vulnerabilities match the filters.",
    }),
  },
  {
    id: "table-top-vulns", title: "Top prioritized vulnerabilities", description: "Highest-risk open vulnerabilities at or above the prioritization threshold.", category: "Vulnerabilities", visual: "table", defaultSize: 3, link: "/vulnerabilities?tab=prioritized",
    caption: (c) => `Risk ≥ ${riskPct(c.threshold)} out of 100`,
    compute: (c) => ({
      kind: "table", columns: [{ label: "Vulnerability" }, { label: "CVE" }, { label: "Severity" }, { label: "Assets", align: "right" }, { label: "Risk /100", width: 130 }],
      rows: c.open.filter((v) => v.score.prioritized).sort((a, b) => b.score.risk - a.score.risk).slice(0, 8).map((v) => ({
        key: v.id, link: `/vulnerabilities/${v.id}`,
        cells: [ellip(v.title), <span className="mono small nowrap">{v.cve}</span>, <SeverityBadge severity={v.severity} />, <span className="num">{v.assetIds.length}</span>, <RiskScore value={v.score.risk} />],
        csv: { cve: v.cve, title: v.title, severity: v.severity, assets: v.assetIds.length, risk: riskPct(v.score.risk), kev: v.kev },
      })),
      empty: `Nothing is at or above risk ${riskPct(c.threshold)}.`,
    }),
  },

  /* ---------- remediation ---------- */
  {
    id: "donut-case-status", title: "Cases by status", description: "Remediation cases by workflow status.", category: "Remediation", visual: "donut", defaultSize: 1, link: "/remediation",
    compute: (c) => ({ kind: "donut", center: { value: fmtN(c.cases.length), label: "cases" }, items: (["open", "awaiting_verification", "resolved"] as const).map((s, i) => ({ name: CASE_STATUS_LABEL[s], value: c.cases.filter((x) => x.status === s).length, color: [PAL[3], PAL[1], PAL[0]][i], link: "/remediation" })) }),
  },
  {
    id: "bar-ticket-assignee", title: "Tickets by assignee", description: "Open tickets per assignee.", category: "Remediation", visual: "bar", defaultSize: 2, link: "/remediation/tickets",
    compute: (c) => ({ kind: "hbar", empty: "No open tickets.", items: count(c.tickets.filter((t) => t.status !== "Done"), (t) => personName(t.assignee)).slice(0, 8).map(([n, v], i) => ({ name: n, value: v, color: n === "Unassigned" ? PAL[7] : PAL[i % 6], link: "/remediation/tickets" })) }),
  },
  {
    id: "bar-ticket-status", title: "Tickets by status", description: "Tickets in each workflow status.", category: "Remediation", visual: "bar", defaultSize: 1, link: "/remediation/tickets",
    compute: (c) => {
      const st = ["To Do", "In Progress", "Waiting on vendor", "In Review", "Done"];
      const s: SeriesDef[] = [{ key: "count", label: "Tickets", color: PAL[2], as: "bar" }];
      return { kind: "series", xKey: "status", series: s, data: st.map((x) => ({ status: x.replace("Waiting on vendor", "Vendor"), count: c.tickets.filter((t) => t.status === x).length })) };
    },
  },
  {
    id: "table-cases-due", title: "Cases due next", description: "Open cases ordered by due date, overdue first.", category: "Remediation", visual: "table", defaultSize: 3, link: "/remediation/deadlines",
    compute: (c) => ({
      kind: "table", columns: [{ label: "Case" }, { label: "Title" }, { label: "Owner" }, { label: "Priority" }, { label: "Due" }, { label: "Risk reduction", align: "right" }],
      rows: c.cases.filter((x) => x.status !== "resolved").sort((a, b) => a.dueDate.localeCompare(b.dueDate)).slice(0, 8).map((x) => {
        const overdue = new Date(x.dueDate).getTime() < NOW;
        return {
          key: x.id, link: `/remediation/cases/${x.id}`,
          cells: [<span className="mono small nowrap">{x.id}</span>, ellip(x.title, 300), <span className="row nowrap" style={{ gap: 6 }}><Avatar name={personName(x.owner)} size="sm" />{personName(x.owner)}</span>, <SeverityBadge severity={x.priority} />, <span className="nowrap" style={{ color: overdue ? "var(--crit)" : undefined, fontWeight: overdue ? 600 : undefined }}>{overdue ? `Overdue ${ago(x.dueDate).replace(" ago", "")}` : fmtDate(x.dueDate)}</span>, <span className="mono num">{Math.round(x.riskReduction).toLocaleString()} pts</span>],
          csv: { id: x.id, title: x.title, owner: personName(x.owner), priority: x.priority, due: x.dueDate.slice(0, 10), riskReduction: x.riskReduction },
        };
      }),
      empty: "No open cases.",
    }),
  },
  {
    id: "bar-sla-lob", title: "SLA compliance by LOB", description: "Share of each line of business's open vulnerabilities inside SLA.", category: "Remediation", visual: "bar", defaultSize: 2, link: "/lobs",
    compute: (c) => ({
      kind: "hbar", max: 100,
      items: c.lobs.map((l) => { const p = slaCompliance(c.scored.filter((v) => v.lob === l.name), c.sla); return { name: l.name, value: p, display: `${p.toFixed(1)}%`, color: slaColor(p), link: `/lobs/${l.id}` }; }).sort((a, b) => a.value - b.value),
    }),
  },
  {
    id: "bar-sla-breach-lob", title: "SLA breaches by LOB", description: "Open vulnerabilities past their severity SLA, per line of business and severity.", category: "Remediation", visual: "stacked", defaultSize: 2, link: "/remediation/deadlines",
    compute: (c) => {
      const breached = c.open.filter((v) => ageDays(v) > slaFor(v, c.sla));
      return {
        kind: "series", stacked: true, xKey: "lob",
        series: SEVS.map((s) => ({ key: s, label: s, color: SEV_COLOR[s], as: "bar" as const })),
        data: c.lobs.map((l) => { const row: Record<string, string | number> = { lob: shortLob(l.name) }; for (const s of SEVS) row[s] = breached.filter((v) => v.lob === l.name && v.severity === s).length; return row; }),
        totals: Object.fromEntries(SEVS.map((s) => [s, fmtN(breached.filter((v) => v.severity === s).length)])),
      };
    },
  },
  {
    id: "bar-risk-lob", title: "Risk by line of business", description: "Portfolio risk out of 100 for each line of business.", category: "Remediation", visual: "bar", defaultSize: 1, link: "/lobs",
    compute: (c) => ({
      kind: "hbar", max: 100,
      items: c.lobs.map((l) => { const r = risk100(portfolioRisk(c.scored.filter((v) => v.lob === l.name))); return { name: l.name, value: r, display: `${r}`, color: riskColor(r), link: `/lobs/${l.id}`, hint: `${l.name}: risk ${r}/100 (${riskBand(r).toLowerCase()})` }; }).sort((a, b) => b.value - a.value),
    }),
  },
  {
    id: "table-lob", title: "Line of business posture", description: "Open, critical, KEV and SLA compliance per line of business.", category: "Remediation", visual: "table", defaultSize: 3, link: "/lobs",
    compute: (c) => ({
      kind: "table", columns: [{ label: "Line of business" }, { label: "Risk /100", width: 120 }, { label: "Open", align: "right" }, { label: "Critical", align: "right" }, { label: "KEV", align: "right" }, { label: "SLA compliance", align: "right" }],
      rows: lobRows(c).map((r) => ({ key: r.lob.id, link: `/lobs/${r.lob.id}`, cells: [ellip(r.lob.name, 240), <RiskScore value={r.risk / 100} />, fmtN(r.open), fmtN(r.critical), fmtN(r.kev), `${r.sla.toFixed(1)}%`], csv: { lob: r.lob.name, risk: r.risk, open: r.open, critical: r.critical, kev: r.kev, sla: r.sla } })),
    }),
  },
  {
    id: "table-lob-scorecard", title: "LOB scorecard", description: "Risk, open, critical, KEV, SLA, MTTR, EDR coverage and new vs closed per line of business.", category: "Remediation", visual: "table", defaultSize: 3, link: "/lobs", trend: true,
    caption: (c) => `MTTR and new vs closed for ${c.range.label.toLowerCase()}`,
    compute: (c) => ({
      kind: "table",
      columns: [{ label: "Line of business" }, { label: "Risk /100", width: 120 }, { label: "Open", align: "right" }, { label: "Critical", align: "right" }, { label: "KEV", align: "right" }, { label: "SLA", align: "right" }, { label: "Breaches", align: "right" }, { label: "MTTR", align: "right" }, { label: "EDR", align: "right" }, { label: "New / closed", align: "right" }],
      rows: lobRows(c).map((r) => ({
        key: r.lob.id, link: `/lobs/${r.lob.id}`,
        cells: [<span className="row" style={{ gap: 8, minWidth: 0 }}><span className="status-dot" style={{ background: r.lob.color }} />{ellip(r.lob.name, 200)}</span>, <RiskScore value={r.risk / 100} />, fmtN(r.open),
          <span style={{ color: r.critical ? "var(--crit)" : undefined, fontWeight: r.critical ? 600 : undefined }}>{fmtN(r.critical)}</span>, fmtN(r.kev),
          <span style={{ color: slaColor(r.sla), fontWeight: 600 }}>{r.sla.toFixed(0)}%</span>, fmtN(r.breaches), r.mttr ? `${r.mttr.toFixed(1)}d` : "—",
          <span style={{ color: r.edr >= 90 ? "var(--low)" : r.edr >= 70 ? undefined : "var(--crit)" }}>{r.devices ? `${r.edr}%` : "—"}</span>,
          <span className="nowrap"><span style={{ color: OPENED_COLOR }}>+{fmtN(r.opened)}</span> / <span style={{ color: FIXED_COLOR }}>−{fmtN(r.closed)}</span></span>],
        csv: { lob: r.lob.name, risk: r.risk, open: r.open, critical: r.critical, kev: r.kev, slaPct: r.sla, slaBreaches: r.breaches, mttrDays: r.mttr, edrCoveragePct: r.edr, newInRange: r.opened, closedInRange: r.closed },
      })),
      empty: "No lines of business match the filters.",
    }),
  },
  {
    id: "table-partner", title: "Partner (OEM/MSP) ticket progress", description: "Tickets assigned to OEM and MSP partners and how far each partner has got.", category: "OEM & vendors", visual: "table", defaultSize: 3, link: "/remediation/portal",
    compute: (c) => {
      const by = new Map<string, Ticket[]>();
      for (const t of c.tickets) if (t.organization) by.set(t.organization, [...(by.get(t.organization) ?? []), t]);
      return {
        kind: "table", columns: [{ label: "Partner" }, { label: "Tickets", align: "right" }, { label: "Waiting on vendor", align: "right" }, { label: "Overdue", align: "right" }, { label: "Progress", width: 170 }],
        rows: [...by.entries()].sort((a, b) => b[1].length - a[1].length).map(([org, ts]) => {
          const done = ts.filter((t) => t.status === "Done").length;
          const inReview = ts.filter((t) => t.status === "In Review").length;
          const overdue = ts.filter((t) => t.status !== "Done" && t.dueDate && new Date(t.dueDate).getTime() < NOW).length;
          return {
            key: org, link: "/remediation/portal",
            cells: [<span className="row" style={{ gap: 8, minWidth: 0 }}><Badge tone={org.includes("MSP") ? "violet" : "info"}>{org.includes("MSP") ? "MSP" : "OEM"}</Badge><BrandIcon name={org.replace(/ \((OEM|MSP)\)$/, "")} size={15} />{ellip(org.replace(/ \((OEM|MSP)\)$/, ""), 200)}</span>, fmtN(ts.length),
              fmtN(ts.filter((t) => t.status === "Waiting on vendor").length), <span style={{ color: overdue ? "var(--crit)" : undefined, fontWeight: overdue ? 600 : undefined }}>{overdue}</span>,
              <PartnerProgress done={done} review={inReview} total={ts.length} />],
            csv: { partner: org, tickets: ts.length, done, inReview, waitingOnVendor: ts.filter((t) => t.status === "Waiting on vendor").length, overdue },
          };
        }),
        empty: "No tickets are assigned to an OEM or MSP partner.",
      };
    },
  },

  /* ---------- OEM & vendors ---------- */
  {
    id: "bar-open-oem", title: "Open by OEM", description: "Open vulnerable instances on each OEM's devices.", category: "OEM & vendors", visual: "bar", defaultSize: 2, link: "/assets/devices",
    compute: (c) => ({ kind: "hbar", brands: true, empty: "No open instances match the filters.", items: openBy(c, (e) => e.oem).slice(0, 10).map(([n, v], i) => ({ name: n, value: v, color: PAL[i % PAL.length], link: "/assets/devices", hint: `${n}: ${fmtN(v)} open instances` })) }),
  },
  {
    id: "donut-patch", title: "Patch availability", description: "Open vulnerabilities with and without a vendor fix available.", category: "OEM & vendors", visual: "donut", defaultSize: 1, link: "/vulnerabilities?tab=remediation",
    compute: (c) => {
      const yes = c.open.filter((v) => v.solutionStatus === "solution_available").length;
      return { kind: "donut", center: { value: `${pct(yes, c.open.length)}%`, label: "patchable" }, items: [
        { name: "Patch available", value: yes, color: FIXED_COLOR, link: "/vulnerabilities?tab=remediation" },
        { name: "No patch yet", value: c.open.length - yes, color: OPENED_COLOR, link: "/vulnerabilities" },
      ] };
    },
  },
  {
    id: "stacked-patch-oem", title: "Patch availability by OEM", description: "Open instances per OEM, split by whether the vendor has shipped a fix.", category: "OEM & vendors", visual: "stacked", defaultSize: 2, link: "/vulnerabilities?tab=remediation",
    compute: (c) => {
      const m = new Map<string, { yes: number; no: number }>();
      for (const e of c.openExposures) {
        const v = e.vulnId ? c.vulnMap.get(e.vulnId) : undefined;
        const x = m.get(e.oem) ?? { yes: 0, no: 0 };
        if (v?.solutionStatus === "solution_available") x.yes++; else x.no++;
        m.set(e.oem, x);
      }
      return {
        kind: "series", stacked: true, xKey: "oem",
        series: [{ key: "Patch available", label: "Patch available", color: FIXED_COLOR, as: "bar" }, { key: "No patch yet", label: "No patch yet", color: OPENED_COLOR, as: "bar" }],
        data: [...m.entries()].sort((a, b) => b[1].yes + b[1].no - a[1].yes - a[1].no).slice(0, 10).map(([oem, x]) => ({ oem, "Patch available": x.yes, "No patch yet": x.no })),
      };
    },
  },
  {
    id: "bar-mttr-oem", title: "MTTR by OEM", description: "Mean days to close instances on each OEM's devices, for the date range.", category: "OEM & vendors", visual: "bar", defaultSize: 1, link: "/remediation", trend: true,
    caption: (c) => `Closed in ${c.range.label.toLowerCase()}`,
    compute: (c) => {
      const m = new Map<string, Exposure[]>();
      for (const e of c.exposures) if (e.closedAt !== undefined && e.closedAt >= c.range.from && e.closedAt <= c.range.to) m.set(e.oem, [...(m.get(e.oem) ?? []), e]);
      const items = [...m.entries()].map(([oem, list]) => ({ oem, d: mttrBetween(list, c.range.from, c.range.to), n: list.length })).sort((a, b) => b.d - a.d).slice(0, 10);
      const max = Math.max(1, ...items.map((i) => i.d));
      return { kind: "hbar", brands: true, max, empty: "Nothing was closed in this range.", items: items.map((i) => ({ name: i.oem, value: i.d, display: `${i.d.toFixed(1)}d`, color: i.d > 60 ? "var(--crit)" : i.d > 30 ? "var(--high)" : FIXED_COLOR, hint: `${i.oem}: ${i.d.toFixed(1)} days across ${i.n} closed instances` })) };
    },
  },
  {
    id: "table-vendor-response", title: "Vendor response", description: "Tickets touching each OEM's devices: first response time, vendor waits and completion.", category: "OEM & vendors", visual: "table", defaultSize: 2, link: "/remediation/tickets",
    compute: (c) => {
      const rows = [...oemTickets(c).entries()].map(([oem, ts]) => {
        const resp = ts.map(firstResponseDays).filter((x): x is number => x !== undefined);
        const avg = resp.length ? resp.reduce((a, b) => a + b, 0) / resp.length : undefined;
        return { oem, ts, avg, waiting: ts.filter((t) => t.status === "Waiting on vendor").length, done: ts.filter((t) => t.status === "Done").length, pending: ts.length - resp.length };
      }).sort((a, b) => (b.avg ?? 999) - (a.avg ?? 999));
      return {
        kind: "table", columns: [{ label: "OEM" }, { label: "Tickets", align: "right" }, { label: "First response", align: "right" }, { label: "Waiting on vendor", align: "right" }, { label: "Done", align: "right" }],
        rows: rows.map((r) => ({
          key: r.oem, link: "/remediation/tickets",
          cells: [<span className="row" style={{ gap: 6, minWidth: 0, flexWrap: "nowrap" }}><BrandIcon name={r.oem} size={15} />{ellip(r.oem, 200)}</span>, fmtN(r.ts.length),
            r.avg === undefined ? <span className="faint">No response yet</span> : <span style={{ color: r.avg > 7 ? "var(--crit)" : r.avg > 3 ? "var(--high)" : "var(--low)", fontWeight: 600 }}>{r.avg.toFixed(1)}d</span>,
            <span style={{ color: r.waiting ? "var(--high)" : undefined }}>{r.waiting}</span>, `${pct(r.done, r.ts.length)}%`],
          csv: { oem: r.oem, tickets: r.ts.length, avgFirstResponseDays: r.avg?.toFixed(1) ?? "", waitingOnVendor: r.waiting, donePct: pct(r.done, r.ts.length), notYetResponded: r.pending },
        })),
        empty: "No tickets touch devices that match the filters.",
      };
    },
  },
  {
    id: "table-oem-scorecard", title: "OEM scorecard", description: "Devices, open and critical instances, KEV, patch availability, MTTR and open tickets per OEM.", category: "OEM & vendors", visual: "table", defaultSize: 3, link: "/assets/devices", trend: true,
    caption: (c) => `MTTR for ${c.range.label.toLowerCase()}`,
    compute: (c) => {
      const tix = oemTickets(c);
      const devBy = count(c.devices, (d) => d.oem ?? "Unknown");
      const rows = devBy.map(([oem, n]) => {
        const ex = c.exposures.filter((e) => e.oem === oem);
        const open = ex.filter((e) => e.closedAt === undefined);
        const patch = open.filter((e) => e.vulnId && c.vulnMap.get(e.vulnId)?.solutionStatus === "solution_available").length;
        return { oem, devices: n, open: open.length, crit: open.filter((e) => e.severity === "Critical").length, kev: open.filter((e) => e.kev).length, patch: pct(patch, open.length), mttr: mttrBetween(ex, c.range.from, c.range.to), tickets: (tix.get(oem) ?? []).filter((t) => t.status !== "Done").length };
      }).sort((a, b) => b.open - a.open).slice(0, 12);
      return {
        kind: "table", columns: [{ label: "OEM" }, { label: "Devices", align: "right" }, { label: "Open", align: "right" }, { label: "Critical", align: "right" }, { label: "KEV", align: "right" }, { label: "Patch available", align: "right" }, { label: "MTTR", align: "right" }, { label: "Open tickets", align: "right" }],
        rows: rows.map((r) => ({
          key: r.oem, link: "/assets/devices",
          cells: [<span className="strong">{ellip(r.oem, 200)}</span>, fmtN(r.devices), fmtN(r.open), <span style={{ color: r.crit ? "var(--crit)" : undefined, fontWeight: r.crit ? 600 : undefined }}>{fmtN(r.crit)}</span>, fmtN(r.kev),
            r.open ? <span style={{ color: r.patch >= 75 ? "var(--low)" : r.patch >= 50 ? undefined : "var(--high)" }}>{r.patch}%</span> : "—", r.mttr ? `${r.mttr.toFixed(1)}d` : "—", fmtN(r.tickets)],
          csv: { oem: r.oem, devices: r.devices, openInstances: r.open, critical: r.crit, kev: r.kev, patchAvailablePct: r.patch, mttrDays: r.mttr, openTickets: r.tickets },
        })),
        empty: "No devices match the filters.",
      };
    },
  },

  /* ---------- assets ---------- */
  {
    id: "bar-open-nodetype", title: "Open by node type", description: "Open vulnerable instances per node type (MME, gNodeB, Billing, K8s node…).", category: "Assets", visual: "bar", defaultSize: 2, link: "/assets/devices",
    compute: (c) => ({ kind: "hbar", empty: "No open instances match the filters.", items: openBy(c, (e) => e.nodeType).slice(0, 12).map(([n, v], i) => ({ name: n, value: v, color: PAL[i % PAL.length], link: "/assets/devices", hint: `${n}: ${fmtN(v)} open instances` })) }),
  },
  {
    id: "bar-os", title: "Assets by OS", description: "Devices grouped by operating system version.", category: "Assets", visual: "bar", defaultSize: 2, link: "/assets/devices",
    compute: (c) => ({ kind: "hbar", items: count(c.devices, (d) => d.osVersion ?? d.os ?? "Unknown").slice(0, 9).map(([n, v], i) => ({ name: n, value: v, color: PAL[i % PAL.length], link: "/assets/devices" })) }),
  },
  {
    id: "donut-env", title: "Devices by environment", description: "Production, UAT and development devices.", category: "Assets", visual: "donut", defaultSize: 1, link: "/assets/devices",
    compute: (c) => ({ kind: "donut", center: { value: fmtN(c.devices.length), label: "devices" }, items: (["prod", "uat", "dev"] as const).map((e, i) => ({ name: e === "prod" ? "Production" : e === "uat" ? "UAT" : "Development", value: c.devices.filter((d) => d.environment === e).length, color: [PAL[0], PAL[1], PAL[5]][i], link: "/assets/devices" })) }),
  },
  {
    id: "donut-hosttype", title: "Devices by host type", description: "Virtual machines, KVM hosts, bare metal, container hosts, cloud instances and endpoints.", category: "Assets", visual: "donut", defaultSize: 1, link: "/assets/devices",
    compute: (c) => ({ kind: "donut", center: { value: fmtN(c.devices.length), label: "devices" }, items: count(c.devices, (d) => d.hostType ?? "Unknown").map(([n, v], i) => ({ name: n, value: v, color: PAL[i % PAL.length], link: "/assets/devices" })) }),
  },
  {
    id: "stacked-coverage", title: "EDR coverage by LOB", description: "Share of each line of business's devices with an EDR agent installed.", category: "Assets", visual: "bar", defaultSize: 2, link: "/assets/devices",
    compute: (c) => ({
      kind: "hbar", max: 100, empty: "No devices match the filters.",
      items: c.lobs.map((l) => { const d = c.devices.filter((x) => x.lob === l.name); const p = pct(d.filter(hasEdr).length, d.length); return { name: l.name, value: p, display: d.length ? `${p}%` : "—", color: p >= 90 ? "var(--low)" : p >= 70 ? "#eab308" : "var(--crit)", link: `/lobs/${l.id}`, hint: `${l.name}: ${d.filter(hasEdr).length} of ${d.length} devices have EDR` }; }).sort((a, b) => a.value - b.value),
    }),
  },
  {
    id: "table-exposed-crit-assets", title: "Internet-exposed assets with critical vulns", description: "Internet-facing devices carrying at least one open critical vulnerability.", category: "Assets", visual: "table", defaultSize: 3, link: "/assets/devices",
    compute: (c) => {
      const rows = assetRisk(c).filter((x) => x.asset.public && x.crit > 0);
      return {
        kind: "table", columns: [{ label: "Asset" }, { label: "Line of business" }, { label: "Node type" }, { label: "OEM" }, { label: "EDR" }, { label: "Critical", align: "right" }, { label: "KEV", align: "right" }, { label: "Max risk /100", width: 130 }],
        rows: rows.slice(0, 10).map((x) => ({
          key: x.asset.id, link: `/assets?id=${x.asset.id}`,
          cells: [<span className="strong">{ellip(x.asset.displayName, 220)}</span>, ellip(x.asset.lob, 160), ellip(x.asset.nodeType ?? "—", 140), ellip(x.asset.oem ?? "—", 120),
            hasEdr(x.asset) ? <Badge tone="low">{x.asset.edrProduct ?? "Installed"}</Badge> : <Badge tone="crit">Missing</Badge>,
            <span className="num" style={{ color: "var(--crit)", fontWeight: 600 }}>{x.crit}</span>, <span className="num">{x.kev}</span>, <RiskScore value={x.max} />],
          csv: { asset: x.asset.displayName, ip: x.asset.ip ?? "", lob: x.asset.lob, nodeType: x.asset.nodeType ?? "", oem: x.asset.oem ?? "", edr: hasEdr(x.asset), critical: x.crit, kev: x.kev, maxRisk: riskPct(x.max) },
        })),
        empty: "No internet-facing device has an open critical vulnerability.",
      };
    },
  },
  {
    id: "table-risky-assets", title: "Top risky assets", description: "Assets carrying the highest open risk.", category: "Assets", visual: "table", defaultSize: 3, link: "/assets",
    compute: (c) => ({
      kind: "table", columns: [{ label: "Asset" }, { label: "Line of business" }, { label: "OS" }, { label: "Open vulns", align: "right" }, { label: "KEV", align: "right" }, { label: "Max risk /100", width: 130 }],
      rows: assetRisk(c).slice(0, 8).map((x) => ({
        key: x.asset.id, link: `/assets?id=${x.asset.id}`,
        cells: [<span className="row" style={{ gap: 6, minWidth: 0 }}><span className="strong">{ellip(x.asset.displayName, 220)}</span>{x.asset.public && <Badge tone="pink">Internet-facing</Badge>}</span>, ellip(x.asset.lob, 160), <span className="muted">{ellip(x.asset.osVersion ?? "—", 140)}</span>, <span className="num">{x.n}</span>, <span className="num">{x.kev}</span>, <RiskScore value={x.max} />],
        csv: { asset: x.asset.displayName, lob: x.asset.lob, os: x.asset.osVersion ?? "", openVulns: x.n, kev: x.kev, maxRisk: riskPct(x.max), internetFacing: x.asset.public },
      })),
      empty: "No asset carries open risk.",
    }),
  },

  /* ---------- identities ---------- */
  {
    id: "donut-nhi-type", title: "Non-human identities by type", description: "Bots, service accounts, secrets, roles and OAuth apps.", category: "Identities", visual: "donut", defaultSize: 1, link: "/ai-asm",
    compute: (c) => { const n = c.identities.filter((i) => i.nhi); return { kind: "donut", center: { value: fmtN(n.length), label: "NHIs" }, items: count(n, (i) => (i.nhiType ?? "other").replace(/_/g, " ")).map(([k, v], i) => ({ name: (k[0].toUpperCase() + k.slice(1)).replace("Oauth", "OAuth"), value: v, color: PAL[i % PAL.length], link: "/ai-asm" })) }; },
  },
  {
    id: "bar-ai-platform", title: "AI agents by platform", description: "Non-human identities tied to an AI platform.", category: "Identities", visual: "bar", defaultSize: 2, link: "/ai-asm",
    compute: (c) => ({ kind: "hbar", empty: "No AI agents found.", items: count(c.identities.filter((i) => i.aiPlatform), (i) => i.aiPlatform).map(([n, v], i) => ({ name: n, value: v, color: PAL[i % PAL.length], link: "/ai-asm" })) }),
  },
  {
    id: "table-no-mfa", title: "People without MFA", description: "People with no MFA factor, privileged first.", category: "Identities", visual: "table", defaultSize: 3, link: "/assets/identities",
    compute: (c) => ({
      kind: "table", columns: [{ label: "Identity" }, { label: "Email" }, { label: "Line of business" }, { label: "Privileged" }, { label: "Last seen" }],
      rows: c.identities.filter((i) => !i.nhi && !i.mfa).sort((a, b) => Number(!!b.privileged) - Number(!!a.privileged)).slice(0, 10).map((i) => ({
        key: i.id, link: `/assets?id=${i.id}`,
        cells: [<span className="row nowrap" style={{ gap: 6 }}><Avatar name={i.displayName} size="sm" />{i.displayName}</span>, <span className="muted">{ellip(i.email ?? "—", 240)}</span>, ellip(i.lob, 160), i.privileged ? <Badge tone="crit">Privileged</Badge> : <span className="faint">No</span>, <span className="muted nowrap">{ago(i.lastSeen)}</span>],
        csv: { name: i.displayName, email: i.email, lob: i.lob, privileged: !!i.privileged, lastSeen: i.lastSeen },
      })),
      empty: "Every person has MFA enrolled.",
    }),
  },

  /* ---------- text ---------- */
  {
    id: "note", title: "Markdown note", description: "Headings, bold text, lists and links to explain a dashboard.", category: "Text", visual: "note", defaultSize: 1,
    compute: () => ({ kind: "note" }),
  },
];
export const CATALOG_BY_ID = new Map(CATALOG.map((e) => [e.id, e]));

/** Subtitle shown under a widget title. */
export function captionFor(e: CatalogEntry, c: Ctx): string | undefined {
  if (e.caption) return e.caption(c);
  return e.trend ? rangeCaption(c) : undefined;
}

/** Flat rows for "Copy as CSV". */
export function toRows(d: WData, title: string): Record<string, unknown>[] {
  switch (d.kind) {
    case "kpi": return [{ metric: title, value: `${d.value}${d.suffix && d.suffix !== "days" ? d.suffix : d.suffix ? " days" : ""}`, detail: d.meta ?? "" }];
    case "series": return d.data;
    case "hbar": return d.items.map((i) => ({ name: i.name, value: i.display ?? i.value }));
    case "donut": return d.items.map((i) => ({ name: i.name, value: i.value }));
    case "table": return d.rows.map((r) => r.csv);
    case "heatmap": return d.rows.map((r) => ({ name: r.name, ...Object.fromEntries(d.cols.map((c, i) => [c.name, r.cells[i]])) }));
    default: return [];
  }
}
export const sevSort = (a: Severity, b: Severity) => SEV_ORDER[b] - SEV_ORDER[a];
export { slaFor };
