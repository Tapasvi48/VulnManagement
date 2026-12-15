/**
 * Lines of business: the numbers every LOB screen shows, computed once from the same slices the rest
 * of the console uses (demo: seeded slices; live: the backend's vulnerabilities, hosts, tickets and
 * SLA deadlines mapped into those slices by src/app/live).
 *
 * Domain rules kept here: assets belong to a LOB by their own `lob` field (never matched by IP),
 * risk is shown out of 100.
 */
import { useMemo } from "react";
import {
  assetsSlice, lobsSlice, PEOPLE, riskPct, sessionSlice, ticketsSlice, usersSlice, useScoredVulns,
  type Lob, type ScoredVuln, type Severity, type Ticket,
} from "../../../data/core";
import { slaOverridesSlice, slaSlice, type SlaOverride, type SlaPolicy } from "../../../data/governance";
import { filterExposures, getExposures, trend } from "../../../data/history";
import { NOW } from "../../../data/rng";
import { isLiveMode } from "../../../data/store";
import { liveDataSlice } from "../../../live/sync";

export const SEVS: Severity[] = ["Critical", "High", "Medium", "Low"];
export const DAY = 86_400_000;

/* ------------------------------------------------------------------ SLA */
export interface SlaDays { critical: number; high: number; medium: number; low: number }
/** The SLA a LOB runs on: its own override (demo, Settings › SLA), else the global policy. */
export interface LobSla extends SlaDays { source: "override" | "global" | "backend"; note?: string }

export function slaDays(sev: Severity, sla: SlaDays) {
  return sev === "Critical" ? sla.critical : sev === "High" ? sla.high : sev === "Medium" ? sla.medium : sla.low;
}
/** First seen + the severity's SLA days. */
export function dueDate(v: ScoredVuln, sla: SlaDays) {
  return new Date(new Date(v.firstSeen).getTime() + slaDays(v.severity, sla) * DAY);
}
export function lobSla(lobName: string, global: SlaPolicy, overrides: SlaOverride[], live: boolean): LobSla {
  // Live: the backend's remediation policy is the policy (per-LOB overrides stay a demo feature).
  if (live) return { critical: global.critical, high: global.high, medium: global.medium, low: global.low, source: "backend" };
  const o = overrides.find((x) => x.lob === lobName);
  return o ? { critical: o.critical, high: o.high, medium: o.medium, low: o.low, source: "override", note: o.note } : { critical: global.critical, high: global.high, medium: global.medium, low: global.low, source: "global" };
}

type Deadlines = Record<string, { due: string | null; state: string; slaDays: number | null }> | undefined;
/** When a vulnerability falls due: the backend's deadline in live mode (null while an exception holds), else first seen + SLA. */
export function dueOf(v: ScoredVuln, sla: SlaDays, deadlines: Deadlines): Date | null {
  const d = deadlines?.[v.id];
  if (d) {
    if (d.state === "exception") return null;
    if (d.due) return new Date(d.due);
  }
  return dueDate(v, sla);
}

/* ------------------------------------------------------------------ stats */
export interface LobStats {
  lob: Lob; assetIds: Set<string>; assets: number; devices: number; vulns: ScoredVuln[]; open: ScoredVuln[]; bySev: Record<Severity, number>; kev: number;
  /** % of open vulnerabilities still inside their SLA. */
  sla: number;
  /** Open vulnerabilities past their SLA (SLA breaches). */
  overdue: number;
  /** Open vulnerabilities falling due in the next 7 days. */
  dueSoon: number;
  /** 0-100: mean live risk of the ten riskiest open vulnerabilities. */
  risk: number;
  /** % of devices with an EDR agent. */
  edrCoverage: number;
  /** Devices with a working EDR agent, and without one (whole LOB in live mode). */
  edrDevices: number;
  noEdr: number;
  nodeTypes: [string, number][];
  oems: [string, number][];
  /** Open vulnerabilities above the prioritization threshold. */
  prioritized: number;
  inProgress: number;
  resolved: number;
  /** Open critical and high vulnerabilities, riskiest first. */
  top: ScoredVuln[];
  /** Open exposures (vulnerability × asset) at the end of each of the last 12 months, oldest first. */
  trend: number[];
  /** Change of the open backlog over the last month. */
  trendDelta: number;
  /** Open tickets for this line of business. */
  openTickets: number;
  tickets: Ticket[];
  slaPolicy: LobSla;
  /** When each open vulnerability falls due (null: an exception holds it). */
  due: Map<string, Date | null>;
}

export function riskBand(r: number): { label: string; tone: "crit" | "high" | "med" | "low" } {
  return r >= 80 ? { label: "Critical", tone: "crit" } : r >= 60 ? { label: "High", tone: "high" } : r >= 40 ? { label: "Moderate", tone: "med" } : { label: "Low", tone: "low" };
}
export function riskTone(r: number) { return r >= 80 ? "var(--crit)" : r >= 60 ? "var(--high)" : r >= 40 ? "var(--med-strong)" : "var(--low)"; }

const OPEN_TICKET = (t: Ticket) => t.status !== "Done";

export function useLobStats(): LobStats[] {
  const lobs = lobsSlice.use();
  const assets = assetsSlice.use();
  const scored = useScoredVulns();
  const sla = slaSlice.use();
  const overrides = slaOverridesSlice.use();
  const tickets = ticketsSlice.use();
  const live = liveDataSlice.use();
  return useMemo(() => {
    const isLive = isLiveMode();
    const exposures = getExposures();
    const liveHosts = isLive && live.hostCounts ? new Map(live.hostCounts.by_lob.map((b) => [b.lob ?? "Unassigned", b.count])) : null;
    // Live: EDR figures for the whole LOB come from the backend, never from the part of the estate held in the browser.
    const liveEdr = isLive && live.hostCounts ? new Map(live.hostCounts.by_lob.filter((b) => b.edr != null).map((b) => [b.lob ?? "Unassigned", b])) : null;
    const from = new Date(NOW); from.setMonth(from.getMonth() - 11);
    return lobs.map((lob) => {
      const mine = assets.filter((a) => a.lob === lob.name);
      const ids = new Set(mine.map((a) => a.id));
      // In live mode a vulnerability belongs to its group's LOB even when its hosts are not in the loaded asset list
      // (a scan-only LOB, or hosts past the first page).
      const vulns = scored.filter((v) => (isLive && v.lob === lob.name) || v.assetIds.some((id) => ids.has(id)) || (v.lob === lob.name && v.assetIds.length === 0));
      const open = vulns.filter((v) => v.status !== "resolved");
      const policy = lobSla(lob.name, sla, overrides, isLive);
      const bySev: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
      const due = new Map<string, Date | null>();
      let within = 0, soon = 0;
      for (const v of open) {
        bySev[v.severity]++;
        const d = dueOf(v, policy, live.deadlines);
        due.set(v.id, d);
        if (!d || d.getTime() >= Date.now()) within++;
        if (d && d.getTime() >= Date.now() && d.getTime() < Date.now() + 7 * DAY) soon++;
      }
      const topRisk = open.map((v) => v.score.risk).sort((a, b) => b - a).slice(0, 10);
      const devs = mine.filter((a) => a.class === "UnifiedDevice");
      const nt = new Map<string, number>(), oem = new Map<string, number>();
      for (const a of devs) {
        const k = a.nodeType ?? a.kind; nt.set(k, (nt.get(k) ?? 0) + 1);
        const o = a.oem || "Unknown"; oem.set(o, (oem.get(o) ?? 0) + 1);
      }
      const pts = trend(filterExposures(exposures, { lob: [lob.name] }), from.getTime(), NOW, "month").map((p) => p.backlog);
      const lobTickets = tickets.filter((t) => t.lob === lob.name);
      return {
        // Live: the whole LOB's host count from the backend (the browser holds part of a large estate).
        lob, assetIds: ids, assets: Math.max(mine.length, liveHosts?.get(lob.name) ?? 0), devices: Math.max(devs.length, liveHosts?.get(lob.name) ?? 0), vulns, open, bySev, kev: open.filter((v) => v.kev).length,
        sla: open.length ? Math.round((within / open.length) * 100) : 100, overdue: open.length - within, dueSoon: soon,
        risk: topRisk.length ? riskPct(topRisk.reduce((s, x) => s + x, 0) / topRisk.length) : 0,
        ...(() => {
          const srv = liveEdr?.get(lob.name);
          if (srv) return { edrCoverage: srv.count ? Math.round(((srv.edr ?? 0) / srv.count) * 100) : 0, edrDevices: srv.edr ?? 0, noEdr: srv.no_edr ?? srv.count - (srv.edr ?? 0) };
          const withEdr = devs.filter((a) => a.edrInstalled).length;
          return { edrCoverage: devs.length ? Math.round((withEdr / devs.length) * 100) : 0, edrDevices: withEdr, noEdr: devs.length - withEdr };
        })(),
        nodeTypes: [...nt.entries()].sort((a, b) => b[1] - a[1]),
        oems: [...oem.entries()].sort((a, b) => b[1] - a[1]),
        prioritized: open.filter((v) => v.score.prioritized).length,
        inProgress: open.filter((v) => v.status === "in_progress").length,
        resolved: vulns.length - open.length,
        top: open.filter((v) => v.severity === "Critical" || v.severity === "High").sort((a, b) => b.score.risk - a.score.risk),
        trend: pts,
        trendDelta: pts.length >= 2 ? pts[pts.length - 1] - pts[pts.length - 2] : 0,
        openTickets: lobTickets.filter(OPEN_TICKET).length,
        tickets: lobTickets,
        slaPolicy: policy,
        due,
      };
    });
  }, [lobs, assets, scored, sla, overrides, tickets, live.deadlines, live.hostCounts]);
}

/* ------------------------------------------------------------------ comparison matrix */
export interface MatrixRow { key: string; label: string; lobId?: string; color?: string; cells: Record<Severity, number>; kev: number; overdue: number; total: number }

/** Open vulnerabilities per row (line of business, or node type) and severity. A vulnerability counts once per row it touches. */
export function severityMatrix(stats: LobStats[], by: "lob" | "nodeType", lobFilter?: string): MatrixRow[] {
  const byAsset = new Map(assetsSlice.get().map((a) => [a.id, a]));
  const rows = new Map<string, MatrixRow & { seen: Set<string> }>();
  const row = (key: string, label: string, extra?: Partial<MatrixRow>) => {
    let r = rows.get(key);
    if (!r) { r = { key, label, cells: { Critical: 0, High: 0, Medium: 0, Low: 0 }, kev: 0, overdue: 0, total: 0, seen: new Set(), ...extra }; rows.set(key, r); }
    return r;
  };
  const add = (r: MatrixRow & { seen: Set<string> }, v: ScoredVuln, late: boolean) => {
    if (r.seen.has(v.id)) return;
    r.seen.add(v.id); r.cells[v.severity]++; r.total++; if (v.kev) r.kev++; if (late) r.overdue++;
  };
  for (const s of stats) {
    if (lobFilter && s.lob.id !== lobFilter) continue;
    for (const v of s.open) {
      const d = s.due.get(v.id);
      const late = !!d && d.getTime() < Date.now();
      if (by === "lob") { add(row(s.lob.id, s.lob.name, { lobId: s.lob.id, color: s.lob.color }), v, late); continue; }
      const types = new Set(v.assetIds.filter((id) => s.assetIds.has(id)).map((id) => byAsset.get(id)?.nodeType).filter(Boolean) as string[]);
      if (!types.size) types.add(v.live?.nodeType || "Unclassified");
      for (const t of types) add(row(t, t), v, late);
    }
  }
  return [...rows.values()].map(({ seen: _s, ...r }) => r)
    .sort((a, b) => b.cells.Critical - a.cells.Critical || b.cells.High - a.cells.High || b.total - a.total || a.label.localeCompare(b.label));
}

/* ------------------------------------------------------------------ owners */
/** Who can own a line of business: live, the backend's users (admins see them all) plus the signed-in user and the current owner; demo, the people directory. */
export function useOwnerOptions(current?: string): { value: string; label: string }[] {
  const users = usersSlice.use();
  const me = sessionSlice.use();
  if (!isLiveMode()) return PEOPLE.map(([n, e]) => ({ value: e, label: n }));
  const m = new Map<string, string>();
  for (const u of users) if (u.active !== false && u.role !== "oem" && u.role !== "msp") m.set(u.email, u.name);
  if (me.userEmail) m.set(me.userEmail, me.userName || me.userEmail);
  if (current && !m.has(current)) m.set(current, current);
  return [...m.entries()].map(([value, label]) => ({ value, label }));
}

/* ------------------------------------------------------------------ CSV export */
const esc = (v: unknown) => { const s = v == null ? "" : String(v); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
export function csvText(rows: Record<string, unknown>[]) {
  if (!rows.length) return "";
  const keys = Object.keys(rows[0]);
  return [keys.join(","), ...rows.map((r) => keys.map((k) => esc(r[k])).join(","))].join("\n");
}
/** Save rows as a .csv download; where the page cannot download (sandboxed viewer), copy them instead. Resolves what happened. */
export async function exportCsv(name: string, rows: Record<string, unknown>[]): Promise<"downloaded" | "copied" | "failed" | "empty"> {
  if (!rows.length) return "empty";
  const text = csvText(rows);
  try {
    const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
    const a = document.createElement("a");
    a.href = url; a.download = `${name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    return "downloaded";
  } catch {
    try { await navigator.clipboard.writeText(text); return "copied"; } catch { return "failed"; }
  }
}
export function exportMessage(r: Awaited<ReturnType<typeof exportCsv>>, n: number, what: string): [string, string] {
  return r === "downloaded" ? [`Exported ${n.toLocaleString()} ${what}`, "download"] : r === "copied" ? [`Copied ${n.toLocaleString()} ${what} as CSV (downloads are blocked here)`, "copy"]
    : r === "empty" ? [`No ${what} to export`, "info"] : ["Export is blocked here", "alert"];
}
export function summaryRow(s: LobStats) {
  return {
    line_of_business: s.lob.name, owner: s.lob.owner, risk_100: s.risk, open: s.open.length, critical: s.bySev.Critical, high: s.bySev.High, medium: s.bySev.Medium, low: s.bySev.Low,
    prioritized: s.prioritized, kev: s.kev, sla_breaches: s.overdue, sla_compliance_pct: s.sla, edr_coverage_pct: s.edrCoverage, assets: s.assets, devices: s.devices,
    open_tickets: s.openTickets, top_node_types: s.nodeTypes.slice(0, 3).map(([k, n]) => `${k} (${n})`).join("; "),
  };
}

/** What "Create ticket" on a line of business starts from: its prioritized open vulnerabilities, else its open critical and high (50 at most). */
export function ticketSeed(s: LobStats): { vulnIds: string[]; assetIds: string[]; title: string } {
  const pri = s.open.filter((v) => v.score.prioritized).sort((a, b) => b.score.risk - a.score.risk);
  const list = (pri.length ? pri : s.top).slice(0, 50);
  const assetIds = [...new Set(list.flatMap((v) => v.assetIds.filter((id) => s.assetIds.has(id))))];
  const what = pri.length ? "prioritized" : "critical and high";
  return { vulnIds: list.map((v) => v.id), assetIds, title: list.length ? `${s.lob.name}: remediate ${list.length} ${what} vulnerabilit${list.length === 1 ? "y" : "ies"}` : `${s.lob.name}: remediation` };
}
