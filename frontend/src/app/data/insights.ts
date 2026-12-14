/**
 * Dashboards (insights) data: saved dashboards with their widget layout and dashboard-level filters,
 * plus the trend maths used by Home and the dashboards. Every trend reads the shared exposure
 * history in ./history (one record per vulnerability on an asset), so "new", "closed", backlog and
 * MTTR agree with the Vulnerabilities page. Risk is kept 0–1 / 0–10 internally and shown out of 100.
 */
import { createSlice, uid } from "./store";
import { DAY, NOW, daysAgo } from "./rng";
import { currentUser, logActivity, type Vulnerability, type Severity } from "./core";
import { bucketStart, bucketLabel, type Exposure, type Granularity } from "./history";

/* ============================== filters ============================== */
export type RangePreset = "7d" | "30d" | "90d" | "6m" | "12m" | "ytd" | "24m" | "custom";
/** Kept for older imports: a dashboard's time range is now a preset. */
export type TimeRange = RangePreset;
export const RANGE_PRESETS: { value: RangePreset; label: string }[] = [
  { value: "7d", label: "Last 7 days" },
  { value: "30d", label: "Last 30 days" },
  { value: "90d", label: "Last 90 days" },
  { value: "6m", label: "Last 6 months" },
  { value: "12m", label: "Last 12 months" },
  { value: "ytd", label: "Year to date" },
  { value: "24m", label: "Last 24 months" },
  { value: "custom", label: "Custom range" },
];
export type GranularityOpt = "auto" | Granularity;
export const GRANULARITY_LABEL: Record<Granularity, string> = { day: "daily", week: "weekly", month: "monthly", year: "yearly" };

export interface DashFilters {
  preset: RangePreset;
  /** yyyy-mm-dd, used when preset is "custom". */
  from?: string;
  to?: string;
  granularity: GranularityOpt;
  severity: Severity[];
  lob: string[];
  oem: string[];
  nodeType: string[];
}
export const DEFAULT_FILTERS: DashFilters = { preset: "30d", granularity: "auto", severity: [], lob: [], oem: [], nodeType: [] };

export interface ResolvedRange {
  from: number;
  to: number;
  g: Granularity;
  days: number;
  /** "Last 30 days" or "3 Mar 2026 – 12 Dec 2026". */
  label: string;
  /** "3 Mar 2026". */
  fromLabel: string;
}

const startOfDay = (t: number) => { const d = new Date(t); return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime(); };
const addMonths = (t: number, n: number) => { const d = new Date(startOfDay(t)); d.setMonth(d.getMonth() + n); return d.getTime(); };
export const fmtDay = (t: number) => new Date(t).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
export const isoDay = (t: number) => { const d = new Date(t); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
const parseDay = (s?: string) => { if (!s) return undefined; const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s); return m ? new Date(+m[1], +m[2] - 1, +m[3]).getTime() : undefined; };

/** Turns dashboard filters into concrete timestamps and a bucket size. */
export function resolveRange(f: DashFilters): ResolvedRange {
  const today = startOfDay(NOW);
  let from: number; let to = NOW;
  switch (f.preset) {
    case "7d": from = today - 6 * DAY; break;
    case "30d": from = today - 29 * DAY; break;
    case "90d": from = today - 89 * DAY; break;
    case "6m": from = addMonths(NOW, -6); break;
    case "12m": from = addMonths(NOW, -12); break;
    case "ytd": from = new Date(new Date(NOW).getFullYear(), 0, 1).getTime(); break;
    case "24m": from = addMonths(NOW, -24); break;
    default: {
      from = parseDay(f.from) ?? today - 29 * DAY;
      const t = parseDay(f.to);
      to = t !== undefined ? Math.min(NOW, t + DAY - 1) : NOW;
      if (from > to) from = startOfDay(to);
    }
  }
  const days = Math.max(1, Math.round((to - from) / DAY));
  let g: Granularity = f.granularity === "auto"
    ? (days <= 31 ? "day" : days <= 190 ? "week" : days <= 1100 ? "month" : "year")
    : f.granularity;
  if (g === "day" && days > 800) g = "week";
  const preset = RANGE_PRESETS.find((p) => p.value === f.preset);
  const label = f.preset !== "custom" && preset ? preset.label : `${fmtDay(from)} – ${fmtDay(to)}`;
  return { from, to, g, days, label, fromLabel: fmtDay(from) };
}

/* ============================== dashboards ============================== */
export type WidgetSize = 1 | 2 | 3;

export interface DashWidget {
  id: string;
  /** Catalog id (see pages/insights/catalog.tsx). */
  type: string;
  title: string;
  size: WidgetSize;
  /** Markdown body for note widgets. */
  note?: string;
}
export interface Dashboard {
  id: string;
  name: string;
  description: string;
  widgets: DashWidget[];
  starred: boolean;
  owner: string;
  /** Legacy time range (before dashboard filters); read through dashFilters(). */
  range?: RangePreset;
  filters?: DashFilters;
  template?: string;
  createdAt: string;
  updatedAt: string;
}
/** A dashboard's filters with defaults filled in (older saved dashboards only had a range). */
export function dashFilters(d: Pick<Dashboard, "range" | "filters">): DashFilters {
  return { ...DEFAULT_FILTERS, ...(d.range ? { preset: d.range } : {}), ...(d.filters ?? {}) };
}

type WidgetDef = Omit<DashWidget, "id">;
export interface DashboardTemplate { id: string; name: string; description: string; icon: string; widgets: WidgetDef[]; filters?: Partial<DashFilters> }

const w = (type: string, title: string, size: WidgetSize, note?: string): WidgetDef => ({ type, title, size, ...(note ? { note } : {}) });

export const DASHBOARD_TEMPLATES: DashboardTemplate[] = [
  {
    id: "vuln-overview", name: "Vulnerability overview", icon: "alert",
    description: "Open exposure across every scanner: severity mix, sources, lines of business and the riskiest items.",
    widgets: [
      w("kpi-open-vulns", "Open vulnerabilities", 1),
      w("kpi-kev-open", "KEV vulnerabilities open", 1),
      w("kpi-exposed-critical", "Internet-exposed critical", 1),
      w("line-opened-fixed", "New vs closed", 2),
      w("donut-sev", "Open vulnerabilities by severity", 1),
      w("heat-lob-sev", "Open by LOB × severity", 2),
      w("bar-source", "Findings by source", 1),
      w("table-top-risk", "Top 10 riskiest vulnerabilities", 3),
      w("bar-age", "Open vulnerability age", 1),
      w("line-backlog", "Backlog over time", 2),
    ],
  },
  {
    id: "exec-summary", name: "Executive summary", icon: "trending",
    description: "A one-page posture read-out for leadership: risk, SLA and time to remediate.",
    filters: { preset: "90d" },
    widgets: [
      w("note", "About this dashboard", 3, "## Weekly security posture\nThis page is shared with the **CISO staff meeting** every Monday.\n\n- Risk score is out of **100**: the weighted mean of the top 10% of open risk scores.\n- SLA compliance counts open vulnerabilities still inside their severity SLA.\n- New, closed and MTTR count vulnerable instances (a vulnerability on one asset), the same as the [Vulnerabilities](/vulnerabilities) page.\n- Ask the vulnerability team in #vuln-mgmt for drill-downs."),
      w("kpi-risk", "Overall risk score", 1),
      w("kpi-sla", "SLA compliance", 1),
      w("kpi-mttr", "Mean time to remediate", 1),
      w("line-risk", "Risk score trend", 2),
      w("donut-sev", "Open vulnerabilities by severity", 1),
      w("bar-sla-lob", "SLA compliance by line of business", 3),
    ],
  },
  {
    id: "vuln-trends", name: "Vulnerability trends", icon: "activity",
    description: "New, closed and open vulnerable instances by month and year, with backlog, MTTR and a year-over-year view.",
    filters: { preset: "12m", granularity: "month" },
    widgets: [
      w("kpi-new-range", "New in range", 1),
      w("kpi-closed-since", "Closed since date", 1),
      w("kpi-mttr", "Mean time to remediate", 1),
      w("bar-new-closed-month", "New vs closed by month", 2),
      w("kpi-backlog", "Open instances", 1),
      w("line-backlog", "Backlog over time", 2),
      w("line-mttr", "MTTR trend", 1),
      w("yoy", "Year over year comparison", 3),
      w("line-opened-fixed", "New vs closed (selected granularity)", 3),
    ],
  },
  {
    id: "attack-surface", name: "Attack surface overview", icon: "globe",
    description: "What the internet can reach, which devices lack EDR, and where the critical exposure sits by node type.",
    widgets: [
      w("kpi-exposed-assets", "Internet-exposed devices", 1),
      w("kpi-unprotected", "Devices without EDR", 1),
      w("kpi-exposed-critical", "Internet-exposed critical", 1),
      w("table-exposed-crit-assets", "Internet-exposed assets with critical vulns", 3),
      w("bar-open-nodetype", "Open by node type", 2),
      w("donut-hosttype", "Devices by host type", 1),
      w("stacked-coverage", "EDR coverage by LOB", 2),
      w("donut-env", "Devices by environment", 1),
    ],
  },
  {
    id: "oem-performance", name: "OEM & vendor performance", icon: "building",
    description: "Open vulnerabilities per OEM, vendor response on tickets, patch availability and time to remediate by OEM.",
    filters: { preset: "12m" },
    widgets: [
      w("table-oem-scorecard", "OEM scorecard", 3),
      w("bar-open-oem", "Open by OEM", 2),
      w("donut-patch", "Patch availability", 1),
      w("stacked-patch-oem", "Patch availability by OEM", 2),
      w("bar-mttr-oem", "MTTR by OEM", 1),
      w("table-vendor-response", "Vendor response", 2),
      w("table-partner", "Partner (OEM/MSP) ticket progress", 1),
    ],
  },
  {
    id: "lob-scorecard", name: "LOB scorecard", icon: "layers",
    description: "Risk, open exposure, SLA, MTTR and EDR coverage for every line of business, side by side.",
    filters: { preset: "90d" },
    widgets: [
      w("table-lob-scorecard", "LOB scorecard", 3),
      w("bar-risk-lob", "Risk by line of business", 1),
      w("heat-lob-sev", "Open by LOB × severity", 2),
      w("bar-sla-breach-lob", "SLA breaches by LOB", 2),
      w("stacked-coverage", "EDR coverage by LOB", 1),
      w("bar-sla-lob", "SLA compliance by LOB", 3),
    ],
  },
  {
    id: "remediation-sla", name: "Remediation SLA", icon: "clock",
    description: "Deadlines, case flow and ticket workload for the remediation program.",
    widgets: [
      w("kpi-overdue-cases", "Overdue cases", 1),
      w("kpi-mttr", "Mean time to remediate", 1),
      w("kpi-sla", "SLA compliance", 1),
      w("line-mttr", "MTTR trend", 2),
      w("donut-case-status", "Cases by status", 1),
      w("bar-ticket-assignee", "Tickets by assignee", 2),
      w("bar-ticket-status", "Tickets by status", 1),
      w("table-partner", "Partner (OEM/MSP) ticket progress", 3),
      w("table-cases-due", "Cases due next", 3),
    ],
  },
  {
    id: "asset-coverage", name: "Asset coverage", icon: "server",
    description: "Inventory, EDR protection and internet exposure for devices across the estate.",
    widgets: [
      w("kpi-assets", "Devices in inventory", 1),
      w("kpi-unprotected", "Devices without EDR", 1),
      w("kpi-exposed-assets", "Internet-exposed devices", 1),
      w("bar-os", "Assets by OS", 2),
      w("donut-env", "Devices by environment", 1),
      w("stacked-coverage", "EDR coverage by line of business", 1),
      w("bar-open-oem", "Open by OEM", 2),
      w("table-risky-assets", "Top risky assets", 3),
    ],
  },
  {
    id: "identity-hygiene", name: "Identity hygiene", icon: "users",
    description: "MFA gaps, privileged accounts and non-human identities, including AI agents.",
    widgets: [
      w("kpi-no-mfa", "Identities without MFA", 1),
      w("kpi-privileged", "Privileged identities", 1),
      w("kpi-nhi", "Non-human identities", 1),
      w("donut-nhi-type", "Non-human identities by type", 1),
      w("bar-ai-platform", "AI agents by platform", 2),
      w("table-no-mfa", "Human identities without MFA", 3),
    ],
  },
];

const withIds = (defs: WidgetDef[]): DashWidget[] => defs.map((d, i) => ({ ...d, id: `w${i + 1}-${d.type}` }));
const SEED_META: Record<string, { owner: string; starred: boolean; created: number; edited: number }> = {
  "vuln-overview": { owner: "tapasvi@telecomsec.io", starred: true, created: 120, edited: 0.2 },
  "exec-summary": { owner: "tapasvi@telecomsec.io", starred: true, created: 103, edited: 2 },
  "vuln-trends": { owner: "tapasvi@telecomsec.io", starred: true, created: 30, edited: 0.6 },
  "attack-surface": { owner: "sam.chen@telecomsec.io", starred: false, created: 26, edited: 3 },
  "oem-performance": { owner: "maria.lopez@telecomsec.io", starred: false, created: 21, edited: 4 },
  "lob-scorecard": { owner: "tapasvi@telecomsec.io", starred: false, created: 18, edited: 1.5 },
  "remediation-sla": { owner: "tapasvi@telecomsec.io", starred: false, created: 86, edited: 5 },
  "asset-coverage": { owner: "sam.chen@telecomsec.io", starred: false, created: 69, edited: 11 },
  "identity-hygiene": { owner: "maria.lopez@telecomsec.io", starred: false, created: 52, edited: 19 },
};
function seedDashboard(t: DashboardTemplate): Dashboard {
  const m = SEED_META[t.id] ?? { owner: "tapasvi@telecomsec.io", starred: false, created: 30, edited: 3 };
  return {
    id: t.id, name: t.name, description: t.description, widgets: withIds(t.widgets),
    starred: m.starred, owner: m.owner, filters: { ...DEFAULT_FILTERS, ...(t.filters ?? {}) }, template: t.id,
    createdAt: daysAgo(m.created), updatedAt: daysAgo(m.edited),
  };
}

/** Live mode: the same dashboard templates (their widgets read the live data), owned by nobody yet. */
export const dashboardsSlice = createSlice<Dashboard[]>("insights.dashboards", () => DASHBOARD_TEMPLATES.map(seedDashboard),
  { live: () => DASHBOARD_TEMPLATES.map((t) => ({ ...seedDashboard(t), owner: "", createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() })) });

/**
 * One-time upgrade for dashboards saved before round 2: adds the newly seeded dashboards and
 * refreshes seeded dashboards whose layout the user never changed. User-made dashboards are kept.
 */
const SEED_VERSION = 2;
const metaSlice = createSlice<{ seedVersion: number }>("insights.meta", () => ({ seedVersion: 0 }), { live: "shared" });
try {
  if (metaSlice.get().seedVersion < SEED_VERSION) {
    dashboardsSlice.set((list) => {
      const ids = new Set(list.map((d) => d.id));
      const upgraded = list.map((d) => {
        const t = DASHBOARD_TEMPLATES.find((x) => x.id === d.id);
        const untouched = t && d.widgets.length && d.widgets.every((x) => /^w\d+-/.test(x.id));
        return untouched ? { ...seedDashboard(t!), starred: d.starred } : { ...d, filters: dashFilters(d), range: undefined };
      });
      const added = DASHBOARD_TEMPLATES.filter((t) => !ids.has(t.id)).map(seedDashboard);
      return [...upgraded, ...added];
    });
    metaSlice.set({ seedVersion: SEED_VERSION });
  }
} catch { /* storage unavailable: the seed is already current */ }

const touch = (d: Dashboard): Dashboard => ({ ...d, updatedAt: new Date().toISOString() });
function patchDash(id: string, f: (d: Dashboard) => Dashboard) {
  dashboardsSlice.set((l) => l.map((d) => (d.id === id ? f(d) : d)));
}

export function createDashboard(input: { name: string; description: string; templateId?: string; owner?: string }): Dashboard {
  const tpl = DASHBOARD_TEMPLATES.find((t) => t.id === input.templateId);
  const d: Dashboard = {
    id: uid("dash"), name: input.name.trim() || "Untitled dashboard", description: input.description.trim(),
    widgets: tpl ? tpl.widgets.map((x) => ({ ...x, id: uid("w") })) : [],
    starred: false, owner: input.owner ?? currentUser(), filters: { ...DEFAULT_FILTERS, ...(tpl?.filters ?? {}) }, template: tpl?.id,
    createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  };
  dashboardsSlice.set((l) => [d, ...l]);
  logActivity(`created dashboard "${d.name}"`, undefined, `/insights/${d.id}`);
  return d;
}
export function duplicateDashboard(id: string): Dashboard | undefined {
  const src = dashboardsSlice.get().find((d) => d.id === id);
  if (!src) return undefined;
  const d: Dashboard = {
    ...src, id: uid("dash"), name: `${src.name} (copy)`, starred: false, owner: currentUser(), filters: dashFilters(src), range: undefined,
    widgets: src.widgets.map((x) => ({ ...x, id: uid("w") })), createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  };
  dashboardsSlice.set((l) => { const i = l.findIndex((x) => x.id === id); const c = l.slice(); c.splice(i + 1, 0, d); return c; });
  logActivity(`duplicated dashboard "${src.name}"`, undefined, `/insights/${d.id}`);
  return d;
}
export function deleteDashboard(id: string) {
  const d = dashboardsSlice.get().find((x) => x.id === id);
  dashboardsSlice.set((l) => l.filter((x) => x.id !== id));
  if (d) logActivity(`deleted dashboard "${d.name}"`);
}
export function updateDashboard(id: string, changes: Partial<Pick<Dashboard, "name" | "description">>) {
  patchDash(id, (d) => touch({ ...d, ...changes }));
}
/** Filters are a view setting: saving them does not count as an edit. */
export function setDashFilters(id: string, f: DashFilters) {
  patchDash(id, (d) => ({ ...d, filters: f, range: undefined }));
}
export function toggleStar(id: string) {
  // starring is personal and does not count as an edit
  patchDash(id, (d) => ({ ...d, starred: !d.starred }));
}
export function addWidget(id: string, def: WidgetDef): DashWidget {
  const wd: DashWidget = { ...def, id: uid("w") };
  patchDash(id, (d) => touch({ ...d, widgets: [...d.widgets, wd] }));
  return wd;
}
export function updateWidget(id: string, widgetId: string, changes: Partial<WidgetDef>) {
  patchDash(id, (d) => touch({ ...d, widgets: d.widgets.map((x) => (x.id === widgetId ? { ...x, ...changes } : x)) }));
}
export function moveWidget(id: string, widgetId: string, dir: -1 | 1) {
  patchDash(id, (d) => {
    const i = d.widgets.findIndex((x) => x.id === widgetId);
    const j = i + dir;
    if (i < 0 || j < 0 || j >= d.widgets.length) return d;
    const c = d.widgets.slice();
    [c[i], c[j]] = [c[j], c[i]];
    return touch({ ...d, widgets: c });
  });
}
export function removeWidget(id: string, widgetId: string) {
  patchDash(id, (d) => touch({ ...d, widgets: d.widgets.filter((x) => x.id !== widgetId) }));
}

/* ============================== snapshot metrics ============================== */
/** Age of an open vulnerability in days. */
export const ageDays = (v: Vulnerability) => Math.max(0, (NOW - new Date(v.firstSeen).getTime()) / DAY);
export interface SlaDays { critical: number; high: number; medium: number; low: number }
export const slaFor = (v: { severity: Severity }, sla: SlaDays) => sla[v.severity.toLowerCase() as keyof SlaDays] ?? 60;
/** Share (0-100) of open vulnerabilities still inside their severity SLA. */
export function slaCompliance(vulns: Vulnerability[], sla: SlaDays) {
  const open = vulns.filter((v) => v.status !== "resolved");
  if (!open.length) return 100;
  return Math.round((open.filter((v) => ageDays(v) <= slaFor(v, sla)).length / open.length) * 1000) / 10;
}
/** portfolioRisk() is 0-10; screens show it out of 100. */
export const risk100 = (portfolio: number) => Math.round(Math.max(0, Math.min(10, portfolio)) * 10);
/** Band for a 0-100 risk score. */
export function riskBand(r100: number) { return r100 >= 80 ? "Critical" : r100 >= 60 ? "High" : r100 >= 40 ? "Moderate" : "Low"; }
export const riskTone = (r100: number) => (r100 >= 80 ? "crit" : r100 >= 60 ? "high" : r100 >= 40 ? "med" : "low");

/* ============================== exposure trends ============================== */
export interface FlowPoint {
  start: number;
  end: number;
  label: string;
  opened: number;
  closed: number;
  openedCritical: number;
  closedCritical: number;
  /** Open instances at the end of the bucket. */
  backlog: number;
  backlogCritical: number;
  /** Mean days to close for instances closed in the bucket (0 when none closed). */
  mttr: number;
  /** Portfolio risk out of 100 at the end of the bucket (scaled from today's live score). */
  risk: number;
}

function nextBucket(t: number, g: Granularity): number {
  const d = new Date(t);
  if (g === "day") d.setDate(d.getDate() + 1);
  else if (g === "week") d.setDate(d.getDate() + 7);
  else if (g === "month") d.setMonth(d.getMonth() + 1);
  else d.setFullYear(d.getFullYear() + 1);
  return d.getTime();
}

const SEV_WEIGHT: Record<Severity, number> = { Critical: 8, High: 4, Medium: 1.5, Low: 0.4 };
interface Index {
  opens: number[]; closes: number[]; opensC: number[]; closesC: number[];
  closeTtr: number[];     // prefix sums of time-to-close, aligned with closes
  openW: number[]; closeW: number[]; // prefix sums of severity weight
  closesW: number[];      // close times sorted for the weight prefix
}
const indexCache = new WeakMap<Exposure[], Index>();
function indexOf(list: Exposure[]): Index {
  const hit = indexCache.get(list);
  if (hit) return hit;
  const opens = list.map((e) => [e.openedAt, SEV_WEIGHT[e.severity] + (e.kev ? 3 : 0)] as const).sort((a, b) => a[0] - b[0]);
  const closed = list.filter((e) => e.closedAt !== undefined).map((e) => [e.closedAt!, e.closedAt! - e.openedAt, SEV_WEIGHT[e.severity] + (e.kev ? 3 : 0)] as const).sort((a, b) => a[0] - b[0]);
  const prefix = (xs: readonly number[]) => { const out = [0]; for (const x of xs) out.push(out[out.length - 1] + x); return out; };
  const idx: Index = {
    opens: opens.map((x) => x[0]),
    closes: closed.map((x) => x[0]),
    opensC: list.filter((e) => e.severity === "Critical").map((e) => e.openedAt).sort((a, b) => a - b),
    closesC: list.filter((e) => e.severity === "Critical" && e.closedAt !== undefined).map((e) => e.closedAt!).sort((a, b) => a - b),
    closeTtr: prefix(closed.map((x) => x[1])),
    openW: prefix(opens.map((x) => x[1])),
    closeW: prefix(closed.map((x) => x[2])),
    closesW: closed.map((x) => x[0]),
  };
  indexCache.set(list, idx);
  return idx;
}
/** Number of sorted values ≤ t. */
function upto(arr: number[], t: number) {
  let lo = 0, hi = arr.length;
  while (lo < hi) { const m = (lo + hi) >> 1; if (arr[m] <= t) lo = m + 1; else hi = m; }
  return lo;
}

const flowCache = new WeakMap<Exposure[], Map<string, FlowPoint[]>>();
/**
 * New, closed, backlog, MTTR and risk per bucket between `from` and `to`. Same counting rules as
 * history.trend(), computed with sorted indexes so long daily ranges stay instant.
 * `liveRisk100` anchors the risk series: today's point equals the live portfolio score.
 */
export function flowSeries(list: Exposure[], from: number, to: number, g: Granularity, liveRisk100: number): FlowPoint[] {
  const key = `${from}|${to}|${g}|${liveRisk100}`;
  let per = flowCache.get(list);
  const hit = per?.get(key);
  if (hit) return hit;
  const ix = indexOf(list);
  const weightAt = (t: number) => ix.openW[upto(ix.opens, t)] - ix.closeW[upto(ix.closesW, t)];
  const wNow = weightAt(NOW);
  const out: FlowPoint[] = [];
  for (let s = bucketStart(from, g); s <= to && out.length < 800; s = nextBucket(s, g)) {
    const e = Math.min(nextBucket(s, g) - 1, NOW);
    const lo = Math.max(s, from) - 1;
    const o = upto(ix.opens, e) - upto(ix.opens, lo);
    const c0 = upto(ix.closes, lo), c1 = upto(ix.closes, e);
    const ttr = ix.closeTtr[c1] - ix.closeTtr[c0];
    const ratio = wNow > 0 ? weightAt(e) / wNow : 1;
    out.push({
      start: s, end: e, label: bucketLabel(s, g),
      opened: o, closed: c1 - c0,
      openedCritical: upto(ix.opensC, e) - upto(ix.opensC, lo),
      closedCritical: upto(ix.closesC, e) - upto(ix.closesC, lo),
      backlog: upto(ix.opens, e) - upto(ix.closes, e),
      backlogCritical: upto(ix.opensC, e) - upto(ix.closesC, e),
      mttr: c1 > c0 ? Math.round((ttr / (c1 - c0) / DAY) * 10) / 10 : 0,
      risk: Math.round(Math.max(0, Math.min(100, liveRisk100 * Math.pow(Math.max(0, ratio), 0.4)))),
    });
  }
  if (!per) { per = new Map(); flowCache.set(list, per); }
  if (per.size > 40) per.clear();
  per.set(key, out);
  return out;
}

/** Share (0-100) of instances open at the end of each bucket that were still inside their severity SLA. */
export function slaSeries(list: Exposure[], points: FlowPoint[], sla: SlaDays): number[] {
  return points.map((p) => {
    let open = 0, ok = 0;
    for (const e of list) {
      if (e.openedAt > p.end || (e.closedAt !== undefined && e.closedAt <= p.end)) continue;
      open++;
      if ((p.end - e.openedAt) / DAY <= sla[e.severity.toLowerCase() as keyof SlaDays]) ok++;
    }
    return open ? Math.round((ok / open) * 1000) / 10 : 100;
  });
}

/** Mean days to close for instances closed between from and to. */
export function mttrBetween(list: Exposure[], from: number, to: number): number {
  let n = 0, sum = 0;
  for (const e of list) if (e.closedAt !== undefined && e.closedAt >= from && e.closedAt <= to) { n++; sum += e.closedAt - e.openedAt; }
  return n ? Math.round((sum / n / DAY) * 10) / 10 : 0;
}
export const countOpenedBetween = (list: Exposure[], from: number, to: number) => { const ix = indexOf(list); return upto(ix.opens, to) - upto(ix.opens, from - 1); };
export const countClosedBetween = (list: Exposure[], from: number, to: number) => { const ix = indexOf(list); return upto(ix.closes, to) - upto(ix.closes, from - 1); };
export const countOpenAt = (list: Exposure[], t: number) => { const ix = indexOf(list); return upto(ix.opens, t) - upto(ix.closes, t); };

export interface YoyPoint { month: string; newThis: number | null; newLast: number; closedThis: number | null; closedLast: number }
/** New and closed instances per calendar month, this year against last year. */
export function yoySeries(list: Exposure[]): { year: number; points: YoyPoint[] } {
  const now = new Date(NOW);
  const year = now.getFullYear();
  const points: YoyPoint[] = [];
  for (let m = 0; m < 12; m++) {
    const s0 = new Date(year - 1, m, 1).getTime(), e0 = new Date(year - 1, m + 1, 1).getTime() - 1;
    const s1 = new Date(year, m, 1).getTime(), e1 = new Date(year, m + 1, 1).getTime() - 1;
    const future = s1 > NOW;
    points.push({
      month: new Date(year, m, 1).toLocaleDateString(undefined, { month: "short" }),
      newLast: countOpenedBetween(list, s0, e0), closedLast: countClosedBetween(list, s0, e0),
      newThis: future ? null : countOpenedBetween(list, s1, Math.min(e1, NOW)),
      closedThis: future ? null : countClosedBetween(list, s1, Math.min(e1, NOW)),
    });
  }
  return { year, points };
}

/** Calendar-month figures for Home's "This month" strip. */
export function monthFigures(list: Exposure[]) {
  const d = new Date(NOW);
  const thisStart = new Date(d.getFullYear(), d.getMonth(), 1).getTime();
  const lastStart = new Date(d.getFullYear(), d.getMonth() - 1, 1).getTime();
  const lastSamePoint = Math.min(thisStart - 1, new Date(d.getFullYear(), d.getMonth() - 1, d.getDate(), 23, 59, 59).getTime());
  const opened = countOpenedBetween(list, thisStart, NOW);
  const closed = countClosedBetween(list, thisStart, NOW);
  return {
    thisStart, lastStart,
    opened, closed, net: opened - closed,
    openedLastToDate: countOpenedBetween(list, lastStart, lastSamePoint),
    closedLastToDate: countClosedBetween(list, lastStart, lastSamePoint),
    openedLastMonth: countOpenedBetween(list, lastStart, thisStart - 1),
    closedLastMonth: countClosedBetween(list, lastStart, thisStart - 1),
    closedSinceLastStart: countClosedBetween(list, lastStart, NOW),
    openNow: countOpenAt(list, NOW),
    openAtMonthStart: countOpenAt(list, thisStart - 1),
  };
}
