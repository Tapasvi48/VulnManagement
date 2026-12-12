/**
 * Dashboards (insights) data: saved dashboards with their widget layout, plus the deterministic
 * synthetic history used by trend charts on Home and in dashboards. Histories always end at the
 * live value computed from the other slices, so trends stay consistent with today's numbers.
 */
import { createSlice, uid } from "./store";
import { mulberry32, DAY, NOW, daysAgo } from "./rng";
import { logActivity, type Vulnerability, type Severity } from "./core";

/* ============================== dashboards ============================== */
export type WidgetSize = 1 | 2 | 3;
export type TimeRange = "7d" | "30d" | "90d";
export const RANGE_DAYS: Record<TimeRange, number> = { "7d": 7, "30d": 30, "90d": 90 };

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
  range: TimeRange;
  template?: string;
  createdAt: string;
  updatedAt: string;
}

type WidgetDef = Omit<DashWidget, "id">;
export interface DashboardTemplate { id: string; name: string; description: string; icon: string; widgets: WidgetDef[] }

const w = (type: string, title: string, size: WidgetSize, note?: string): WidgetDef => ({ type, title, size, ...(note ? { note } : {}) });

export const DASHBOARD_TEMPLATES: DashboardTemplate[] = [
  {
    id: "vuln-overview", name: "Vulnerability overview", icon: "alert",
    description: "Open exposure across every scanner: severity mix, sources, lines of business and the riskiest items.",
    widgets: [
      w("kpi-open-vulns", "Open vulnerabilities", 1),
      w("kpi-kev-open", "KEV vulnerabilities open", 1),
      w("kpi-exposed-critical", "Internet-exposed critical", 1),
      w("line-opened-fixed", "Opened vs fixed", 2),
      w("donut-sev", "Open vulnerabilities by severity", 1),
      w("stacked-lob-sev", "Open vulnerabilities by line of business", 2),
      w("bar-source", "Findings by source", 1),
      w("table-top-vulns", "Top prioritized vulnerabilities", 3),
      w("bar-age", "Open vulnerability age", 1),
      w("line-backlog", "Open backlog", 2),
    ],
  },
  {
    id: "exec-summary", name: "Executive summary", icon: "trending",
    description: "A one-page posture read-out for leadership: risk, SLA and time to remediate.",
    widgets: [
      w("note", "About this dashboard", 3, "## Weekly security posture\nThis page is shared with the **CISO staff meeting** every Monday.\n\n- Risk score is the weighted mean of the top 10% of open risk scores (0-10).\n- SLA compliance counts open vulnerabilities still inside their severity SLA.\n- Ask the vulnerability team in #vuln-mgmt for drill-downs."),
      w("kpi-risk", "Overall risk score", 1),
      w("kpi-sla", "SLA compliance", 1),
      w("kpi-mttr", "Mean time to remediate", 1),
      w("line-risk", "Risk score trend", 2),
      w("donut-sev", "Open vulnerabilities by severity", 1),
      w("bar-sla-lob", "SLA compliance by line of business", 3),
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
      w("table-cases-due", "Cases due next", 3),
    ],
  },
  {
    id: "asset-coverage", name: "Asset coverage", icon: "server",
    description: "Inventory, EDR protection and internet exposure for devices across the estate.",
    widgets: [
      w("kpi-assets", "Devices in inventory", 1),
      w("kpi-unprotected", "Unprotected devices", 1),
      w("kpi-exposed-assets", "Internet-exposed devices", 1),
      w("bar-os", "Assets by OS", 2),
      w("donut-env", "Devices by environment", 1),
      w("stacked-coverage", "EDR coverage by line of business", 3),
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

export const dashboardsSlice = createSlice<Dashboard[]>("insights.dashboards", () =>
  DASHBOARD_TEMPLATES.map((t, i) => ({
    id: t.id, name: t.name, description: t.description, widgets: withIds(t.widgets),
    starred: i < 2, owner: i === 3 ? "sam.chen@telecomsec.io" : i === 4 ? "maria.lopez@telecomsec.io" : "tapasvi@telecomsec.io",
    range: "30d", template: t.id, createdAt: daysAgo(120 - i * 17), updatedAt: daysAgo([0.2, 2, 5, 11, 19][i] ?? 3),
  })),
);

const touch = (d: Dashboard): Dashboard => ({ ...d, updatedAt: new Date().toISOString() });
function patchDash(id: string, f: (d: Dashboard) => Dashboard) {
  dashboardsSlice.set((l) => l.map((d) => (d.id === id ? f(d) : d)));
}

export function createDashboard(input: { name: string; description: string; templateId?: string; owner?: string }): Dashboard {
  const tpl = DASHBOARD_TEMPLATES.find((t) => t.id === input.templateId);
  const d: Dashboard = {
    id: uid("dash"), name: input.name.trim() || "Untitled dashboard", description: input.description.trim(),
    widgets: tpl ? tpl.widgets.map((x) => ({ ...x, id: uid("w") })) : [],
    starred: false, owner: input.owner ?? "tapasvi@telecomsec.io", range: "30d", template: tpl?.id,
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
    ...src, id: uid("dash"), name: `${src.name} (copy)`, starred: false, owner: "tapasvi@telecomsec.io",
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
export function updateDashboard(id: string, changes: Partial<Pick<Dashboard, "name" | "description" | "range">>) {
  patchDash(id, (d) => touch({ ...d, ...changes }));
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

/* ============================== derived metrics ============================== */
/** Stable 0-1 hash of a string (FNV-1a). */
export function hash01(s: string) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return ((h >>> 0) % 100000) / 100000;
}
const TTR_BAND: Record<Severity, [number, number]> = { Critical: [6, 22], High: [12, 38], Medium: [24, 64], Low: [35, 95] };
/** Days a resolved vulnerability took to fix (deterministic per vulnerability, capped by its age). */
export function daysToFix(v: Vulnerability) {
  const [lo, hi] = TTR_BAND[v.severity];
  const age = Math.max(1, (NOW - new Date(v.firstSeen).getTime()) / DAY);
  return Math.max(1, Math.min(age, lo + hash01(v.id) * (hi - lo)));
}
/** Mean time to remediate in days across resolved vulnerabilities (0 when none are resolved). */
export function mttr(vulns: Vulnerability[]) {
  const done = vulns.filter((v) => v.status === "resolved");
  if (!done.length) return 0;
  return Math.round((done.reduce((s, v) => s + daysToFix(v), 0) / done.length) * 10) / 10;
}
/** Age of an open vulnerability in days. */
export const ageDays = (v: Vulnerability) => Math.max(0, (NOW - new Date(v.firstSeen).getTime()) / DAY);
export interface SlaDays { critical: number; high: number; medium: number; low: number }
export const slaFor = (v: Vulnerability, sla: SlaDays) => sla[v.severity.toLowerCase() as keyof SlaDays] ?? 60;
/** Share (0-100) of open vulnerabilities still inside their severity SLA. */
export function slaCompliance(vulns: Vulnerability[], sla: SlaDays) {
  const open = vulns.filter((v) => v.status !== "resolved");
  if (!open.length) return 100;
  return Math.round((open.filter((v) => ageDays(v) <= slaFor(v, sla)).length / open.length) * 1000) / 10;
}

/* ============================== synthetic history ============================== */
export interface HistoryPoint {
  date: string;      // ISO day
  label: string;     // "Dec 3"
  risk: number;      // portfolio risk 0-10
  opened: number;    // vulnerabilities opened that day
  fixed: number;     // vulnerabilities fixed that day
  backlog: number;   // open vulnerabilities at end of day
  mttr: number;      // rolling mean time to remediate (days)
  sla: number;       // SLA compliance %
}
const dayLabel = (t: number) => new Date(t).toLocaleDateString(undefined, { month: "short", day: "numeric" });

let histCache: { key: string; out: HistoryPoint[] } | undefined;
/**
 * 90 days of daily history ending today at the live values. Shape is seeded, so it is identical
 * on every load; only the endpoint moves when the live numbers change.
 */
export function history(live: { risk: number; backlog: number; mttr: number; sla: number }): HistoryPoint[] {
  const key = `${live.risk}|${live.backlog}|${live.mttr}|${live.sla}`;
  if (histCache?.key === key) return histCache.out;
  const days = 90;
  const r = mulberry32(90210);
  const base = Math.max(2, live.backlog / 40);
  const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));
  // where each level stood 90 days ago; the series bridges from there to today's live value
  const past = {
    risk: clamp(live.risk >= 9.3 ? live.risk - 1.4 : live.risk + 0.9, 0.5, 10),
    mttr: Math.max(3, (live.mttr || 24) * 1.25),
    sla: clamp(live.sla < 50 ? live.sla + 12 : live.sla - 8, 0, 100),
  };
  const pts: HistoryPoint[] = [];
  let backlog = live.backlog;
  let nr = 0, nm = 0, ns = 0; // mean-reverting noise, zero today
  for (let i = 0; i < days; i++) {
    const t = NOW - i * DAY;
    const f = i / (days - 1);
    const dow = new Date(t).getDay();
    const weekend = dow === 0 || dow === 6 ? 0.45 : 1;
    const opened = Math.round(base * weekend * (0.55 + r() * 0.9) + (r() < 0.06 ? base * 2.5 : 0));
    const fixed = Math.round(base * weekend * (0.6 + r() * 0.85) * (1 + 0.25 * (1 - f)));
    const risk = clamp(live.risk + (past.risk - live.risk) * f + nr, 0.5, 10);
    const m = Math.max(1, (live.mttr || 24) + (past.mttr - (live.mttr || 24)) * f + nm);
    const sla = clamp(live.sla + (past.sla - live.sla) * f + ns, 0, 100);
    pts.push({ date: new Date(t).toISOString().slice(0, 10), label: dayLabel(t), risk: Math.round(risk * 100) / 100, opened, fixed, backlog: Math.max(0, Math.round(backlog)), mttr: Math.round(m * 10) / 10, sla: Math.round(sla * 10) / 10 });
    backlog = backlog - opened + fixed;
    nr = nr * 0.82 + (r() - 0.5) * 0.32 + (opened > base * 2.4 ? 0.3 : 0);
    nm = nm * 0.85 + (r() - 0.5) * 1.6;
    ns = ns * 0.85 + (r() - 0.5) * 2.2;
  }
  const out = pts.reverse();
  histCache = { key, out };
  return out;
}
/** Group daily points into weeks (sums for counts, last value for levels). */
export function weekly(points: HistoryPoint[]): HistoryPoint[] {
  const out: HistoryPoint[] = [];
  for (let i = points.length; i > 0; i -= 7) {
    const chunk = points.slice(Math.max(0, i - 7), i);
    const last = chunk[chunk.length - 1];
    out.unshift({ ...last, label: `Wk of ${chunk[0].label}`, opened: chunk.reduce((s, p) => s + p.opened, 0), fixed: chunk.reduce((s, p) => s + p.fixed, 0) });
  }
  return out;
}
/** History for a range: daily for 7d/30d, weekly buckets for 90d when `bucket` is set. */
export function historyFor(live: Parameters<typeof history>[0], range: TimeRange, bucket = false) {
  const h = history(live).slice(-RANGE_DAYS[range]);
  return bucket && range === "90d" ? weekly(h) : h;
}
