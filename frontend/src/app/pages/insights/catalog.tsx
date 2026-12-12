/**
 * Widget catalog for dashboards. Every widget is computed live from the data slices; trend
 * widgets read the synthetic history that ends at today's live values.
 */
import { useMemo, type ReactNode } from "react";
import {
  assetsSlice, casesSlice, findingsSlice, lobsSlice, ticketsSlice, useScoredVulns, portfolioRisk, personName, fmtDate, ago,
  SOURCES, CASE_STATUS_LABEL, SEV_ORDER, type Asset, type ScoredVuln, type RemediationCase, type Ticket, type Lob, type Finding, type Severity,
} from "../../data/core";
import { slaSlice } from "../../data/governance";
import { mttr, slaCompliance, historyFor, ageDays, slaFor, RANGE_DAYS, type TimeRange, type HistoryPoint, type SlaDays } from "../../data/insights";
import { SeverityBadge, RiskBar, Badge, Avatar } from "../../ui/kit";
import { NOW, DAY } from "../../data/rng";

/* ============================== palette ============================== */
/** Mid-tone series colors that read on both the light and the dark surface. */
export const PAL = ["#14b8a6", "#6d5ce7", "#3b82f6", "#f97316", "#ec4899", "#eab308", "#22c55e", "#94a3b8"];
export const SEV_COLOR: Record<Severity, string> = { Critical: "var(--crit)", High: "var(--high)", Medium: "#eab308", Low: "var(--low)" };
export const OPENED_COLOR = "#f97316";
export const FIXED_COLOR = "#14b8a6";
export const RISK_COLOR = "var(--accent)";

/* ============================== context ============================== */
export interface Ctx {
  scored: ScoredVuln[];
  open: ScoredVuln[];
  assets: Asset[];
  devices: Asset[];
  identities: Asset[];
  assetMap: Map<string, Asset>;
  findings: Finding[];
  cases: RemediationCase[];
  tickets: Ticket[];
  lobs: Lob[];
  sla: SlaDays;
  risk: number;
  mttr: number;
  slaPct: number;
  live: { risk: number; backlog: number; mttr: number; sla: number };
}

export function useInsightsCtx(): Ctx {
  const scored = useScoredVulns();
  const assets = assetsSlice.use();
  const findings = findingsSlice.use();
  const cases = casesSlice.use();
  const tickets = ticketsSlice.use();
  const lobs = lobsSlice.use();
  const sla = slaSlice.use();
  return useMemo(() => {
    const open = scored.filter((v) => v.status !== "resolved");
    const risk = portfolioRisk(scored);
    const m = mttr(scored);
    const slaPct = slaCompliance(scored, sla);
    return {
      scored, open, assets, findings, cases, tickets, lobs, sla, risk, mttr: m, slaPct,
      devices: assets.filter((a) => a.class === "UnifiedDevice"),
      identities: assets.filter((a) => a.class === "UnifiedIdentity"),
      assetMap: new Map(assets.map((a) => [a.id, a])),
      live: { risk, backlog: open.length, mttr: m, sla: slaPct },
    };
  }, [scored, assets, findings, cases, tickets, lobs, sla]);
}

/* ============================== widget data ============================== */
export interface SeriesDef { key: string; label: string; color: string; as: "area" | "line" | "bar" }
export interface TableRow { key: string; cells: ReactNode[]; link?: string; csv: Record<string, unknown> }
export type WData =
  | { kind: "kpi"; value: string; meta?: string; icon: string; tone: string; delta?: { value: string; dir: "up" | "down"; good: boolean } }
  | { kind: "series"; data: Record<string, string | number>[]; xKey: string; series: SeriesDef[]; stacked?: boolean; yMax?: number; unit?: string }
  | { kind: "hbar"; items: { name: string; value: number; color?: string; link?: string; display?: string }[]; max?: number }
  | { kind: "donut"; items: { name: string; value: number; color: string; link?: string }[]; center: { value: string; label: string } }
  | { kind: "table"; columns: { label: string; align?: "left" | "right" }[]; rows: TableRow[]; empty?: string }
  | { kind: "note" };

export type Visual = "kpi" | "line" | "bar" | "stacked" | "donut" | "table" | "note";
export const VISUAL_LABEL: Record<Visual, string> = { kpi: "KPI", line: "Line", bar: "Bar", stacked: "Stacked bar", donut: "Donut", table: "Table", note: "Note" };
export const VISUAL_ICON: Record<Visual, string> = { kpi: "hash", line: "activity", bar: "kanban", stacked: "layers", donut: "target", table: "table", note: "file" };
export type Category = "Vulnerabilities" | "Remediation" | "Assets" | "Identities" | "Trends" | "Text";
export const CATEGORIES: Category[] = ["Vulnerabilities", "Remediation", "Assets", "Identities", "Trends", "Text"];

export interface CatalogEntry {
  id: string;
  title: string;
  description: string;
  category: Category;
  visual: Visual;
  defaultSize: 1 | 2 | 3;
  /** Route that shows the underlying records. */
  link?: string;
  /** True when the time range changes the widget. */
  trend?: boolean;
  compute: (c: Ctx, range: TimeRange) => WData;
}

/* ============================== helpers ============================== */
const count = <T,>(list: T[], key: (x: T) => string | undefined) => {
  const m = new Map<string, number>();
  for (const x of list) { const k = key(x); if (k) m.set(k, (m.get(k) ?? 0) + 1); }
  return [...m.entries()].sort((a, b) => b[1] - a[1]);
};
const fmtN = (n: number) => n.toLocaleString();
const pctDelta = (now: number, then: number) => (then === 0 ? 0 : ((now - then) / then) * 100);
function deltaOf(now: number, then: number, opts: { upIsGood?: boolean; abs?: boolean; unit?: string; digits?: number; range?: TimeRange } = {}) {
  const diff = opts.abs ? now - then : pctDelta(now, then);
  if (Math.abs(diff) < 0.05) return undefined;
  const dir: "up" | "down" = diff > 0 ? "up" : "down";
  const v = `${Math.abs(diff).toFixed(opts.digits ?? 1)}${opts.abs ? opts.unit ?? "" : "%"}${opts.range ? ` vs ${RANGE_DAYS[opts.range]}d ago` : ""}`;
  return { value: v, dir, good: opts.upIsGood ? dir === "up" : dir === "down" };
}
const hist = (c: Ctx, range: TimeRange, bucket = false) => historyFor(c.live, range, bucket);
const startOf = (c: Ctx, range: TimeRange) => hist(c, range)[0];
const shortLob = (name: string) => name.replace("Billing & BSS", "BSS").replace("Enterprise IT", "IT").replace("Cloud Platform", "Cloud").replace("Capital Markets", "Markets").replace("Radio Access", "RAN").replace("Core Network", "Core");
export function riskBand(r: number) { return r >= 8 ? "Critical" : r >= 6 ? "High" : r >= 4 ? "Moderate" : "Low"; }
export function assetRisk(c: Ctx) {
  const m = new Map<string, { max: number; n: number; kev: number }>();
  for (const v of c.open) for (const id of v.assetIds) {
    const e = m.get(id) ?? { max: 0, n: 0, kev: 0 };
    e.max = Math.max(e.max, v.score.risk); e.n++; if (v.kev) e.kev++;
    m.set(id, e);
  }
  return [...m.entries()].map(([id, e]) => ({ asset: c.assetMap.get(id)!, ...e })).filter((x) => x.asset)
    .sort((a, b) => b.max - a.max || b.n - a.n);
}
export function seriesFromHistory(h: HistoryPoint[], keys: SeriesDef[]) {
  return h.map((p) => { const row: Record<string, string | number> = { label: p.label }; for (const k of keys) row[k.key] = p[k.key as keyof HistoryPoint] as number; return row; });
}

/* ============================== catalog ============================== */
export const CATALOG: CatalogEntry[] = [
  /* ---------- KPIs ---------- */
  {
    id: "kpi-risk", title: "Overall risk score", description: "Portfolio risk 0-10 from the top decile of open risk scores.", category: "Vulnerabilities", visual: "kpi", defaultSize: 1, link: "/vulnerabilities?tab=prioritized", trend: true,
    compute: (c, r) => ({ kind: "kpi", value: c.risk.toFixed(1), meta: `${riskBand(c.risk)} risk · 0-10 scale`, icon: "hash", tone: c.risk >= 8 ? "crit" : c.risk >= 6 ? "high" : "accent", delta: deltaOf(c.risk, startOf(c, r).risk, { abs: true, digits: 1, range: r }) }),
  },
  {
    id: "kpi-open-vulns", title: "Open vulnerabilities", description: "Unique vulnerabilities that are open or in progress.", category: "Vulnerabilities", visual: "kpi", defaultSize: 1, link: "/vulnerabilities", trend: true,
    compute: (c, r) => ({ kind: "kpi", value: fmtN(c.open.length), meta: `${c.open.filter((v) => v.score.prioritized).length} prioritized`, icon: "alert", tone: "crit", delta: deltaOf(c.open.length, startOf(c, r).backlog, { range: r }) }),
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
    id: "kpi-mttr", title: "Mean time to remediate", description: "Average days from first seen to fixed for resolved vulnerabilities.", category: "Remediation", visual: "kpi", defaultSize: 1, link: "/remediation", trend: true,
    compute: (c, r) => ({ kind: "kpi", value: `${c.mttr.toFixed(1)}d`, meta: `Across ${c.scored.filter((v) => v.status === "resolved").length} resolved vulnerabilities`, icon: "activity", tone: "info", delta: deltaOf(c.mttr, startOf(c, r).mttr, { abs: true, unit: "d", range: r }) }),
  },
  {
    id: "kpi-sla", title: "SLA compliance", description: "Open vulnerabilities still inside their severity SLA.", category: "Remediation", visual: "kpi", defaultSize: 1, link: "/remediation/deadlines", trend: true,
    compute: (c, r) => ({ kind: "kpi", value: `${c.slaPct.toFixed(1)}%`, meta: `Critical ${c.sla.critical}d · High ${c.sla.high}d · Medium ${c.sla.medium}d`, icon: "shieldCheck", tone: c.slaPct >= 80 ? "low" : c.slaPct >= 60 ? "med" : "crit", delta: deltaOf(c.slaPct, startOf(c, r).sla, { abs: true, unit: " pts", upIsGood: true, range: r }) }),
  },
  {
    id: "kpi-assets", title: "Devices in inventory", description: "Unified devices across every connected source.", category: "Assets", visual: "kpi", defaultSize: 1, link: "/assets/devices",
    compute: (c) => ({ kind: "kpi", value: fmtN(c.devices.length), meta: `${Math.round((c.devices.filter((d) => d.managed === "Managed").length / Math.max(1, c.devices.length)) * 100)}% managed`, icon: "server", tone: "accent" }),
  },
  {
    id: "kpi-unprotected", title: "Unprotected devices", description: "Devices with no EDR agent reporting.", category: "Assets", visual: "kpi", defaultSize: 1, link: "/assets/devices",
    compute: (c) => { const u = c.devices.filter((d) => d.protected !== "Protected"); return { kind: "kpi", value: fmtN(u.length), meta: `${u.filter((d) => d.public).length} of them internet-facing`, icon: "shield", tone: "high" }; },
  },
  {
    id: "kpi-exposed-assets", title: "Internet-exposed devices", description: "Devices reachable from the internet.", category: "Assets", visual: "kpi", defaultSize: 1, link: "/assets/devices",
    compute: (c) => { const e = c.devices.filter((d) => d.public); return { kind: "kpi", value: fmtN(e.length), meta: `${e.filter((d) => d.criticality >= 4).length} high-criticality`, icon: "globe", tone: "pink" }; },
  },
  {
    id: "kpi-no-mfa", title: "Identities without MFA", description: "Human identities with no MFA factor enrolled.", category: "Identities", visual: "kpi", defaultSize: 1, link: "/assets/identities",
    compute: (c) => { const h = c.identities.filter((i) => !i.nhi); const n = h.filter((i) => !i.mfa); return { kind: "kpi", value: fmtN(n.length), meta: `${Math.round((n.length / Math.max(1, h.length)) * 100)}% of ${h.length} people · ${n.filter((i) => i.privileged).length} privileged`, icon: "key", tone: n.length ? "crit" : "low" }; },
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
    id: "line-risk", title: "Risk score trend", description: "Daily portfolio risk score (0-10).", category: "Trends", visual: "line", defaultSize: 2, link: "/vulnerabilities?tab=prioritized", trend: true,
    compute: (c, r) => { const s: SeriesDef[] = [{ key: "risk", label: "Risk score", color: RISK_COLOR, as: "area" }]; return { kind: "series", data: seriesFromHistory(hist(c, r), s), xKey: "label", series: s, yMax: 10 }; },
  },
  {
    id: "line-opened-fixed", title: "Opened vs fixed", description: "Vulnerabilities opened and fixed per day (weekly at 90 days).", category: "Trends", visual: "bar", defaultSize: 2, link: "/vulnerabilities", trend: true,
    compute: (c, r) => { const s: SeriesDef[] = [{ key: "opened", label: "Opened", color: OPENED_COLOR, as: "bar" }, { key: "fixed", label: "Fixed", color: FIXED_COLOR, as: "bar" }]; return { kind: "series", data: seriesFromHistory(hist(c, r, true), s), xKey: "label", series: s }; },
  },
  {
    id: "line-backlog", title: "Open backlog", description: "Open vulnerabilities at the end of each day.", category: "Trends", visual: "line", defaultSize: 2, link: "/vulnerabilities", trend: true,
    compute: (c, r) => { const s: SeriesDef[] = [{ key: "backlog", label: "Open vulnerabilities", color: PAL[1], as: "area" }]; return { kind: "series", data: seriesFromHistory(hist(c, r), s), xKey: "label", series: s }; },
  },
  {
    id: "line-mttr", title: "MTTR trend", description: "Rolling mean time to remediate, in days.", category: "Trends", visual: "line", defaultSize: 2, link: "/remediation", trend: true,
    compute: (c, r) => { const s: SeriesDef[] = [{ key: "mttr", label: "MTTR (days)", color: PAL[2], as: "line" }]; return { kind: "series", data: seriesFromHistory(hist(c, r), s), xKey: "label", series: s, unit: "d" }; },
  },
  {
    id: "line-sla", title: "SLA compliance trend", description: "Share of open vulnerabilities inside SLA, per day.", category: "Trends", visual: "line", defaultSize: 2, link: "/remediation/deadlines", trend: true,
    compute: (c, r) => { const s: SeriesDef[] = [{ key: "sla", label: "SLA compliance %", color: PAL[6], as: "line" }]; return { kind: "series", data: seriesFromHistory(hist(c, r), s), xKey: "label", series: s, yMax: 100, unit: "%" }; },
  },

  /* ---------- vulnerabilities ---------- */
  {
    id: "donut-sev", title: "Open vulnerabilities by severity", description: "Severity mix of open vulnerabilities.", category: "Vulnerabilities", visual: "donut", defaultSize: 1, link: "/vulnerabilities",
    compute: (c) => ({ kind: "donut", center: { value: fmtN(c.open.length), label: "open" }, items: (["Critical", "High", "Medium", "Low"] as Severity[]).map((s) => ({ name: s, value: c.open.filter((v) => v.severity === s).length, color: SEV_COLOR[s], link: "/vulnerabilities" })) }),
  },
  {
    id: "bar-source", title: "Findings by source", description: "Raw findings ingested from each scanner or EDR.", category: "Vulnerabilities", visual: "bar", defaultSize: 1, link: "/integrations",
    compute: (c) => ({ kind: "hbar", items: SOURCES.map((s, i) => ({ name: s, value: c.findings.filter((f) => f.source === s).length, color: PAL[i % PAL.length], link: "/integrations" })).sort((a, b) => b.value - a.value) }),
  },
  {
    id: "stacked-lob-sev", title: "Open vulnerabilities by line of business", description: "Open vulnerabilities per line of business, stacked by severity.", category: "Vulnerabilities", visual: "stacked", defaultSize: 2, link: "/lobs",
    compute: (c) => ({
      kind: "series", stacked: true, xKey: "lob",
      series: (["Critical", "High", "Medium", "Low"] as Severity[]).map((s) => ({ key: s, label: s, color: SEV_COLOR[s], as: "bar" as const })),
      data: c.lobs.map((l) => { const row: Record<string, string | number> = { lob: shortLob(l.name) }; for (const s of ["Critical", "High", "Medium", "Low"] as Severity[]) row[s] = c.open.filter((v) => v.lob === l.name && v.severity === s).length; return row; }),
    }),
  },
  {
    id: "bar-age", title: "Open vulnerability age", description: "How long open vulnerabilities have been seen.", category: "Vulnerabilities", visual: "bar", defaultSize: 1, link: "/remediation/deadlines",
    compute: (c) => {
      const b = [["0-30d", 0, 30], ["31-60d", 30, 60], ["61-90d", 60, 90], ["91-180d", 90, 180], ["180d+", 180, 1e9]] as const;
      const s: SeriesDef[] = [{ key: "count", label: "Open vulnerabilities", color: PAL[1], as: "bar" }];
      return { kind: "series", xKey: "age", series: s, data: b.map(([l, lo, hi]) => ({ age: l, count: c.open.filter((v) => { const a = ageDays(v); return a > lo && a <= hi; }).length })) };
    },
  },
  {
    id: "table-top-vulns", title: "Top prioritized vulnerabilities", description: "Highest-risk open vulnerabilities above the prioritization threshold.", category: "Vulnerabilities", visual: "table", defaultSize: 3, link: "/vulnerabilities?tab=prioritized",
    compute: (c) => ({
      kind: "table", columns: [{ label: "Vulnerability" }, { label: "CVE" }, { label: "Severity" }, { label: "Assets", align: "right" }, { label: "Risk" }],
      rows: c.open.filter((v) => v.score.prioritized).sort((a, b) => b.score.risk - a.score.risk).slice(0, 8).map((v) => ({
        key: v.id, link: `/vulnerabilities/${v.id}`,
        cells: [<span className="ellipsis" style={{ display: "inline-block", maxWidth: 360 }}>{v.title}</span>, <span className="mono small">{v.cve}</span>, <SeverityBadge severity={v.severity} />, <span className="num">{v.assetIds.length}</span>, <RiskBar value={v.score.risk} width={60} />],
        csv: { cve: v.cve, title: v.title, severity: v.severity, assets: v.assetIds.length, risk: v.score.risk.toFixed(2), kev: v.kev },
      })),
      empty: "Nothing is above the prioritization threshold.",
    }),
  },

  /* ---------- remediation ---------- */
  {
    id: "donut-case-status", title: "Cases by status", description: "Remediation cases by workflow status.", category: "Remediation", visual: "donut", defaultSize: 1, link: "/remediation",
    compute: (c) => ({ kind: "donut", center: { value: fmtN(c.cases.length), label: "cases" }, items: (["open", "awaiting_verification", "resolved"] as const).map((s, i) => ({ name: CASE_STATUS_LABEL[s], value: c.cases.filter((x) => x.status === s).length, color: [PAL[3], PAL[1], PAL[0]][i], link: "/remediation" })) }),
  },
  {
    id: "bar-ticket-assignee", title: "Tickets by assignee", description: "Open tickets per assignee.", category: "Remediation", visual: "bar", defaultSize: 2, link: "/remediation/tickets",
    compute: (c) => ({ kind: "hbar", items: count(c.tickets.filter((t) => t.status !== "Done"), (t) => personName(t.assignee)).slice(0, 8).map(([n, v], i) => ({ name: n, value: v, color: n === "Unassigned" ? PAL[7] : PAL[i % 6], link: "/remediation/tickets" })) }),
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
          cells: [<span className="mono small">{x.id}</span>, <span className="ellipsis" style={{ display: "inline-block", maxWidth: 320 }}>{x.title}</span>, <span className="row" style={{ gap: 6 }}><Avatar name={personName(x.owner)} size="sm" />{personName(x.owner)}</span>, <SeverityBadge severity={x.priority} />, <span style={{ color: overdue ? "var(--crit)" : undefined, fontWeight: overdue ? 600 : undefined }}>{overdue ? `Overdue ${ago(x.dueDate).replace(" ago", "")}` : fmtDate(x.dueDate)}</span>, <span className="mono num">{Math.round(x.riskReduction).toLocaleString()}</span>],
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
      items: c.lobs.map((l) => { const p = slaCompliance(c.scored.filter((v) => v.lob === l.name), c.sla); return { name: l.name, value: p, display: `${p.toFixed(1)}%`, color: p >= 80 ? "var(--low)" : p >= 60 ? "#eab308" : "var(--crit)", link: `/lobs/${l.id}` }; }).sort((a, b) => a.value - b.value),
    }),
  },
  {
    id: "table-lob", title: "Line of business posture", description: "Open, critical, KEV and SLA compliance per line of business.", category: "Remediation", visual: "table", defaultSize: 3, link: "/lobs",
    compute: (c) => ({
      kind: "table", columns: [{ label: "Line of business" }, { label: "Open", align: "right" }, { label: "Critical", align: "right" }, { label: "KEV", align: "right" }, { label: "SLA compliance", align: "right" }],
      rows: lobRows(c).map((r) => ({ key: r.lob.id, link: `/lobs/${r.lob.id}`, cells: [r.lob.name, fmtN(r.open), fmtN(r.critical), fmtN(r.kev), `${r.sla.toFixed(1)}%`], csv: { lob: r.lob.name, open: r.open, critical: r.critical, kev: r.kev, sla: r.sla } })),
    }),
  },

  /* ---------- assets ---------- */
  {
    id: "bar-os", title: "Assets by OS", description: "Devices grouped by operating system version.", category: "Assets", visual: "bar", defaultSize: 2, link: "/assets/devices",
    compute: (c) => ({ kind: "hbar", items: count(c.devices, (d) => d.osVersion ?? d.os ?? "Unknown").slice(0, 9).map(([n, v], i) => ({ name: n, value: v, color: PAL[i % PAL.length], link: "/assets/devices" })) }),
  },
  {
    id: "donut-env", title: "Devices by environment", description: "Production, UAT and development devices.", category: "Assets", visual: "donut", defaultSize: 1, link: "/assets/devices",
    compute: (c) => ({ kind: "donut", center: { value: fmtN(c.devices.length), label: "devices" }, items: (["prod", "uat", "dev"] as const).map((e, i) => ({ name: e === "prod" ? "Production" : e === "uat" ? "UAT" : "Development", value: c.devices.filter((d) => d.environment === e).length, color: [PAL[0], PAL[1], PAL[5]][i], link: "/assets/devices" })) }),
  },
  {
    id: "stacked-coverage", title: "EDR coverage by LOB", description: "Protected versus unprotected devices for each line of business.", category: "Assets", visual: "stacked", defaultSize: 2, link: "/assets/devices",
    compute: (c) => ({
      kind: "series", stacked: true, xKey: "lob",
      series: [{ key: "Protected", label: "Protected", color: FIXED_COLOR, as: "bar" }, { key: "Unprotected", label: "Unprotected", color: OPENED_COLOR, as: "bar" }],
      data: c.lobs.map((l) => { const d = c.devices.filter((x) => x.lob === l.name); return { lob: shortLob(l.name), Protected: d.filter((x) => x.protected === "Protected").length, Unprotected: d.filter((x) => x.protected !== "Protected").length }; }),
    }),
  },
  {
    id: "table-risky-assets", title: "Top risky assets", description: "Assets carrying the highest open risk.", category: "Assets", visual: "table", defaultSize: 3, link: "/assets",
    compute: (c) => ({
      kind: "table", columns: [{ label: "Asset" }, { label: "Line of business" }, { label: "OS" }, { label: "Open vulns", align: "right" }, { label: "KEV", align: "right" }, { label: "Max risk" }],
      rows: assetRisk(c).slice(0, 8).map((x) => ({
        key: x.asset.id, link: `/assets?id=${x.asset.id}`,
        cells: [<span className="row" style={{ gap: 6 }}><span className="strong">{x.asset.displayName}</span>{x.asset.public && <Badge tone="pink">Internet-facing</Badge>}</span>, x.asset.lob, <span className="muted">{x.asset.osVersion ?? "—"}</span>, <span className="num">{x.n}</span>, <span className="num">{x.kev}</span>, <RiskBar value={x.max} width={60} />],
        csv: { asset: x.asset.displayName, lob: x.asset.lob, os: x.asset.osVersion ?? "", openVulns: x.n, kev: x.kev, maxRisk: x.max.toFixed(2), internetFacing: x.asset.public },
      })),
    }),
  },

  /* ---------- identities ---------- */
  {
    id: "donut-nhi-type", title: "Non-human identities by type", description: "Bots, service accounts, secrets, roles and OAuth apps.", category: "Identities", visual: "donut", defaultSize: 1, link: "/ai-asm",
    compute: (c) => { const n = c.identities.filter((i) => i.nhi); return { kind: "donut", center: { value: fmtN(n.length), label: "NHIs" }, items: count(n, (i) => (i.nhiType ?? "other").replace(/_/g, " ")).map(([k, v], i) => ({ name: (k[0].toUpperCase() + k.slice(1)).replace("Oauth", "OAuth"), value: v, color: PAL[i % PAL.length], link: "/ai-asm" })) }; },
  },
  {
    id: "bar-ai-platform", title: "AI agents by platform", description: "Non-human identities tied to an AI platform.", category: "Identities", visual: "bar", defaultSize: 2, link: "/ai-asm",
    compute: (c) => ({ kind: "hbar", items: count(c.identities.filter((i) => i.aiPlatform), (i) => i.aiPlatform).map(([n, v], i) => ({ name: n, value: v, color: PAL[i % PAL.length], link: "/ai-asm" })) }),
  },
  {
    id: "table-no-mfa", title: "People without MFA", description: "People with no MFA factor, privileged first.", category: "Identities", visual: "table", defaultSize: 3, link: "/assets/identities",
    compute: (c) => ({
      kind: "table", columns: [{ label: "Identity" }, { label: "Email" }, { label: "Line of business" }, { label: "Privileged" }, { label: "Last seen" }],
      rows: c.identities.filter((i) => !i.nhi && !i.mfa).sort((a, b) => Number(!!b.privileged) - Number(!!a.privileged)).slice(0, 10).map((i) => ({
        key: i.id, link: `/assets?id=${i.id}`,
        cells: [<span className="row" style={{ gap: 6 }}><Avatar name={i.displayName} size="sm" />{i.displayName}</span>, <span className="muted">{i.email}</span>, i.lob, i.privileged ? <Badge tone="crit">Privileged</Badge> : <span className="faint">No</span>, <span className="muted">{ago(i.lastSeen)}</span>],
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

export function lobRows(c: Ctx) {
  return c.lobs.map((lob) => {
    const all = c.scored.filter((v) => v.lob === lob.name);
    const open = all.filter((v) => v.status !== "resolved");
    return { lob, open: open.length, critical: open.filter((v) => v.severity === "Critical").length, kev: open.filter((v) => v.kev).length, sla: slaCompliance(all, c.sla), prioritized: open.filter((v) => v.score.prioritized).length };
  }).sort((a, b) => b.critical - a.critical || b.open - a.open);
}

/** Flat rows for "Copy as CSV". */
export function toRows(d: WData, title: string): Record<string, unknown>[] {
  switch (d.kind) {
    case "kpi": return [{ metric: title, value: d.value, detail: d.meta ?? "" }];
    case "series": return d.data;
    case "hbar": case "donut": return d.items.map((i) => ({ name: i.name, value: i.value }));
    case "table": return d.rows.map((r) => r.csv);
    default: return [];
  }
}
export const sevSort = (a: Severity, b: Severity) => SEV_ORDER[b] - SEV_ORDER[a];
export { slaFor };
