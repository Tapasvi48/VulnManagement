/**
 * "New this week" (/vulnerabilities/new): vulnerabilities that are new in the last N days and touch
 * the estate. A CVE counts when a scan found it for the first time, when it was added to KEV, or
 * when a vendor advisory published in the window names it (matched by CVE on existing
 * vulnerabilities, else by vendor product against what the estate runs; never by IP).
 *
 * Live mode reads GET /api/intel/new; demo mode builds the same items from the seeded
 * vulnerabilities and advisories.
 */
import type { Asset, RemediationCase, Vulnerability } from "./core";
import type { Advisory } from "./advisories";
import { lastScan, type TargetedScan } from "./scans";
import type * as api from "../live/api";

export type InboxSource = "nvd" | "kev" | "advisory" | "scan";
export const INBOX_SOURCE_LABEL: Record<InboxSource, string> = { nvd: "NVD", kev: "CISA KEV", advisory: "Advisory", scan: "Scan" };
/** The backend names advisory sources "advisory:<vendor>". */
export const sourceKind = (s: string): InboxSource => (s.startsWith("advisory") ? "advisory" : (s as InboxSource));

export interface InboxAdvisory { id: string; liveId?: string; source: string; sourceId: string; title: string; vendor?: string; product?: string; url?: string; severity?: string }
export interface InboxItem {
  key: string;
  cve?: string;
  title: string;
  sources: InboxSource[];
  /** When it became new: first seen by a scan, KEV date or advisory publication. */
  at: string;
  severity?: string;
  cvss?: number;
  epss?: number;
  kev: boolean;
  vendor?: string;
  products: string[];
  /** Affected hosts per LOB: hosts with the finding (scan) or, before any scan found it, hosts running the product. */
  affected: { total: number; byLob: Record<string, number>; basis: "scan" | "product" | "none" };
  /** A scan has found it on at least one host. */
  confirmed: boolean;
  vulnIds: string[];
  advisories: InboxAdvisory[];
  case?: { id: string; title: string; status: string };
  scan?: { at: string; status: string; lob?: string; message?: string };
  lastSeen?: string;
}

const DAY = 86_400_000;
const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "");
const cap = (s?: string | null) => (s ? s.charAt(0).toUpperCase() + s.slice(1).toLowerCase() : undefined);

function byLob(assetIds: string[], assets: Map<string, Asset>): Record<string, number> {
  const m: Record<string, number> = {};
  for (const id of new Set(assetIds)) { const a = assets.get(id); if (a) m[a.lob] = (m[a.lob] ?? 0) + 1; }
  return m;
}

/** Vulnerabilities on the products an advisory names (the hosts that run it), when none carries its CVEs. */
function productMatch(a: Advisory, vulns: Vulnerability[]): Vulnerability[] {
  const names = a.products.map((p) => norm(p.product)).filter((p) => p.length > 2);
  return vulns.filter((v) => {
    const p = norm(v.product);
    return p.length > 2 && names.some((n) => n === p || n.includes(p) || p.includes(n));
  });
}

export function demoInbox(days: number, vulns: Vulnerability[], advisories: Advisory[], assetList: Asset[], cases: RemediationCase[], scans: TargetedScan[], now = Date.now()): InboxItem[] {
  const cutoff = new Date(now - days * DAY).toISOString();
  const assets = new Map(assetList.map((a) => [a.id, a]));
  const items = new Map<string, InboxItem>();
  const add = (key: string, base: () => InboxItem) => items.get(key) ?? (items.set(key, base()), items.get(key)!);
  const fromVuln = (v: Vulnerability, at: string): InboxItem => ({
    key: `cve:${v.cve}`, cve: v.cve.startsWith("CVE-") ? v.cve : undefined, title: v.title, sources: [], at, severity: v.severity, cvss: v.cvss, epss: v.epss, kev: v.kev,
    vendor: v.vendor, products: v.product ? [v.product] : [], affected: { total: 0, byLob: {}, basis: "none" }, confirmed: false, vulnIds: [], advisories: [], lastSeen: v.lastSeen,
  });
  const attach = (it: InboxItem, vs: Vulnerability[]) => {
    const open = vs.filter((v) => v.status !== "resolved");
    it.vulnIds = [...new Set([...it.vulnIds, ...vs.map((v) => v.id)])];
    const ids = open.flatMap((v) => v.assetIds);
    if (ids.length) { it.affected = { total: new Set(ids).size, byLob: byLob(ids, assets), basis: "scan" }; it.confirmed = true; }
    for (const v of vs) if (!it.lastSeen || v.lastSeen > it.lastSeen) it.lastSeen = v.lastSeen;
  };

  // 1. first found by a scan in the window
  for (const v of vulns) {
    if (v.firstSeen < cutoff || v.status === "resolved") continue;
    const it = add(`cve:${v.cve}`, () => fromVuln(v, v.firstSeen));
    if (!it.sources.includes("scan")) it.sources.push("scan");
    if (v.kev && !it.sources.includes("kev")) it.sources.push("kev");
    attach(it, vulns.filter((x) => x.cve === v.cve));
  }
  // 2. advisories published in the window that touch the estate
  for (const a of advisories) {
    if (a.published < cutoff) continue;
    const adv: InboxAdvisory = { id: a.id, liveId: a.liveId, source: a.source, sourceId: a.sourceId, title: a.title, vendor: a.vendor, product: a.products[0]?.product, url: a.url, severity: a.severity };
    const cves = a.cves.length ? a.cves : [""];
    for (const cve of cves) {
      const byCve = cve ? vulns.filter((v) => v.cve === cve) : [];
      const prod = byCve.length ? [] : productMatch(a, vulns);
      if (!byCve.length && !prod.length) continue; // not in the estate
      const key = cve ? `cve:${cve}` : `adv:${a.id}`;
      const it = add(key, () => byCve.length ? fromVuln(byCve[0], a.published) : {
        key, cve: cve || undefined, title: a.title, sources: [], at: a.published, severity: cap(a.severity), cvss: a.cvss, kev: false, vendor: a.vendor,
        products: [...new Set(prod.map((v) => v.product))], affected: { total: 0, byLob: {}, basis: "none" }, confirmed: false, vulnIds: [], advisories: [],
      });
      if (!it.sources.includes("advisory")) it.sources.push("advisory");
      if (cve && !byCve.length && !it.sources.includes("nvd")) it.sources.unshift("nvd");
      if (!it.advisories.some((x) => x.id === a.id)) it.advisories.push(adv);
      if (a.published > it.at) it.at = a.published;
      if (byCve.length) attach(it, byCve);
      else {
        const ids = prod.filter((v) => v.status !== "resolved").flatMap((v) => v.assetIds);
        it.affected = { total: new Set(ids).size, byLob: byLob(ids, assets), basis: ids.length ? "product" : "none" };
      }
    }
  }
  // linked case and scan
  for (const it of items.values()) {
    const c = cases.find((x) => x.vulnIds.some((id) => it.vulnIds.includes(id)) || (!!it.cve && (x.watchCves ?? []).includes(it.cve)));
    if (c) it.case = { id: c.id, title: c.title, status: c.status };
    const s = lastScan(scans, { itemKey: it.key, cve: it.cve, caseId: undefined });
    if (s) it.scan = { at: s.requestedAt, status: s.status, lob: s.lob, message: s.message };
  }
  return [...items.values()].sort((a, b) => b.at.localeCompare(a.at));
}

export function inboxFromApi(x: api.ApiNewItem): InboxItem {
  const basis = x.affected.basis;
  return {
    key: x.key, cve: x.cve ?? undefined, title: x.title, sources: [...new Set(x.sources.map(sourceKind))], at: x.at, severity: cap(x.severity), cvss: x.cvss ?? undefined,
    epss: x.epss ?? undefined, kev: x.kev, vendor: x.advisories[0]?.vendor ?? undefined, products: x.products,
    affected: { total: x.affected.total, byLob: x.affected.by_lob, basis: basis ?? "none" }, confirmed: x.confirmed, vulnIds: x.vulnerability_ids,
    advisories: x.advisories.map((a) => ({ id: a.id, liveId: a.id, source: a.source, sourceId: a.source_id || a.id, title: a.title, vendor: a.vendor ?? undefined, url: a.url ?? undefined, severity: a.severity ?? undefined })),
    case: x.case ? { id: x.case.ref, title: x.case.title, status: x.case.status } : undefined,
    scan: x.scan ? { at: x.scan.requested_at ?? x.at, status: x.scan.status, lob: x.scan.lob ?? undefined, message: x.scan.message ?? undefined } : undefined,
    lastSeen: x.last_seen_at ?? undefined,
  };
}
