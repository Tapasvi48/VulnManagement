/**
 * Vulnerability history: one record per vulnerability-on-asset (an "exposure"), with the day it was
 * opened and, if fixed, the day it was closed. Covers the last 24 months so dashboards can show new vs
 * closed by day, week, month or year, and the open backlog on any past date.
 *
 * Today's open exposures come from the live findings, so "open now" matches the Vulnerabilities page;
 * closed history before that is generated deterministically.
 */
import { assetsSlice, findingsSlice, vulnsSlice, type Severity } from "./core";
import { mulberry32, pick, chance, int, NOW, DAY } from "./rng";
import { isLiveMode } from "./store";

export interface Exposure {
  id: string;
  vulnId?: string;          // set for exposures that are still live
  cve: string;
  title: string;
  severity: Severity;
  cvss: number;
  kev: boolean;
  assetId?: string;
  assetName: string;
  lob: string;
  oem: string;
  nodeType: string;
  openedAt: number;         // epoch ms
  closedAt?: number;        // epoch ms, undefined while open
}

export type Granularity = "day" | "week" | "month" | "year";

let cache: { key: unknown; out: Exposure[] } | undefined;

/** Every exposure, live ones first. Recomputed only when vulns, findings or assets change. */
export function getExposures(): Exposure[] {
  const vulns = vulnsSlice.get(), findings = findingsSlice.get(), assets = assetsSlice.get();
  const key = [vulns, findings, assets];
  if (cache && (cache.key as unknown[]).every((k, i) => k === key[i])) return cache.out;
  const byAsset = new Map(assets.map((a) => [a.id, a]));
  const byVuln = new Map(vulns.map((v) => [v.id, v]));
  const out: Exposure[] = [];
  const seen = new Set<string>();
  // live exposures: one per vuln + asset pair
  for (const f of findings) {
    const k = f.vulnId + "|" + f.assetId;
    if (seen.has(k)) continue;
    seen.add(k);
    const v = byVuln.get(f.vulnId), a = byAsset.get(f.assetId);
    if (!v || !a) continue;
    const open = v.status !== "resolved" && f.state === "open";
    const openedAt = Date.parse(v.firstSeen) || NOW - 30 * DAY;
    out.push({
      id: "ex-" + k, vulnId: v.id, cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss, kev: v.kev,
      assetId: a.id, assetName: a.displayName, lob: a.lob, oem: a.oem ?? "Unknown", nodeType: a.nodeType ?? "Unknown",
      openedAt, closedAt: open ? undefined : Math.min(NOW, Math.max(openedAt + DAY, Date.parse(v.lastSeen) || NOW)),
    });
  }
  // closed history over the last 24 months, shaped like the live estate
  const r = mulberry32(4242);
  // Live mode: only what the backend reported; no synthetic history.
  const template = out.length && !isLiveMode() ? out : [];
  const sevWeights: Severity[] = ["Critical", "High", "High", "Medium", "Medium", "Medium", "Low", "Low"];
  for (let i = 0; i < 5200 && template.length; i++) {
    const t = pick(r, template);
    const monthsBack = Math.pow(r(), 0.8) * 24;          // a bit more recent history than old
    const openedAt = NOW - Math.round(monthsBack * 30.4 * DAY) - int(r, 0, DAY);
    const sev = chance(r, 0.6) ? t.severity : pick(r, sevWeights);
    const ttr = (sev === "Critical" ? int(r, 3, 40) : sev === "High" ? int(r, 7, 75) : int(r, 15, 160)) * DAY;
    const closedAt = openedAt + ttr;
    if (closedAt >= NOW) continue;                        // still-open work is represented by live findings
    out.push({
      id: "eh-" + i, cve: t.cve, title: t.title, severity: sev, cvss: t.cvss, kev: t.kev && chance(r, 0.5),
      assetName: t.assetName, lob: t.lob, oem: t.oem, nodeType: t.nodeType, openedAt, closedAt,
    });
  }
  cache = { key, out };
  return out;
}

export interface ExposureFilter { severity?: Severity[]; lob?: string[]; oem?: string[]; nodeType?: string[]; kevOnly?: boolean }

export function filterExposures(list: Exposure[], f: ExposureFilter): Exposure[] {
  return list.filter((e) =>
    (!f.severity?.length || f.severity.includes(e.severity)) &&
    (!f.lob?.length || f.lob.includes(e.lob)) &&
    (!f.oem?.length || f.oem.includes(e.oem)) &&
    (!f.nodeType?.length || f.nodeType.includes(e.nodeType)) &&
    (!f.kevOnly || e.kev));
}

/** Start of the bucket that holds `t`, in local time. */
export function bucketStart(t: number, g: Granularity): number {
  const d = new Date(t);
  if (g === "day") return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  if (g === "week") { const s = new Date(d.getFullYear(), d.getMonth(), d.getDate()); s.setDate(s.getDate() - ((s.getDay() + 6) % 7)); return s.getTime(); }
  if (g === "month") return new Date(d.getFullYear(), d.getMonth(), 1).getTime();
  return new Date(d.getFullYear(), 0, 1).getTime();
}
function nextBucket(t: number, g: Granularity): number {
  const d = new Date(t);
  if (g === "day") d.setDate(d.getDate() + 1);
  else if (g === "week") d.setDate(d.getDate() + 7);
  else if (g === "month") d.setMonth(d.getMonth() + 1);
  else d.setFullYear(d.getFullYear() + 1);
  return d.getTime();
}
export function bucketLabel(t: number, g: Granularity): string {
  const d = new Date(t);
  if (g === "year") return String(d.getFullYear());
  if (g === "month") return d.toLocaleDateString(undefined, { month: "short", year: "2-digit" });
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

export interface TrendPoint { start: number; label: string; opened: number; closed: number; backlog: number; openedCritical: number; closedCritical: number }

/** New, closed and open-at-end-of-bucket counts for each bucket between `from` and `to`. */
export function trend(list: Exposure[], from: number, to: number, g: Granularity): TrendPoint[] {
  const pts: TrendPoint[] = [];
  for (let s = bucketStart(from, g); s <= to && pts.length < 800; s = nextBucket(s, g)) {
    pts.push({ start: s, label: bucketLabel(s, g), opened: 0, closed: 0, backlog: 0, openedCritical: 0, closedCritical: 0 });
  }
  if (!pts.length) return pts;
  const idx = new Map(pts.map((p, i) => [p.start, i]));
  for (const e of list) {
    const oi = idx.get(bucketStart(e.openedAt, g));
    if (oi !== undefined) { pts[oi].opened++; if (e.severity === "Critical") pts[oi].openedCritical++; }
    if (e.closedAt !== undefined) {
      const ci = idx.get(bucketStart(e.closedAt, g));
      if (ci !== undefined) { pts[ci].closed++; if (e.severity === "Critical") pts[ci].closedCritical++; }
    }
  }
  for (const p of pts) p.backlog = openOn(list, Math.min(nextBucket(p.start, g) - 1, NOW));
  return pts;
}

/** How many exposures were open at moment `t`. */
export function openOn(list: Exposure[], t: number): number {
  let n = 0;
  for (const e of list) if (e.openedAt <= t && (e.closedAt === undefined || e.closedAt > t)) n++;
  return n;
}
export function openedBetween(list: Exposure[], from: number, to: number): Exposure[] { return list.filter((e) => e.openedAt >= from && e.openedAt <= to); }
export function closedBetween(list: Exposure[], from: number, to: number): Exposure[] { return list.filter((e) => e.closedAt !== undefined && e.closedAt >= from && e.closedAt <= to); }
/** Mean days to close, for exposures closed in the range. */
export function mttr(list: Exposure[], from: number, to: number): number {
  const c = closedBetween(list, from, to);
  return c.length ? c.reduce((s, e) => s + (e.closedAt! - e.openedAt), 0) / c.length / DAY : 0;
}
