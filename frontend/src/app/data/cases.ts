/**
 * Manual remediation cases: created from selected vulnerabilities, from CVE ids to watch (a new
 * PHP CVE no scan has found yet) or from a vendor advisory. Demo mode writes casesSlice; live
 * mode POSTs /api/cases (live/cases.ts). A watched CVE that a later scan finds on the case's
 * product / LOB is linked to the case (backend: after every ingestion; demo: on creation).
 */
import {
  casesSlice, logActivity, ouForLob, vulnsSlice,
  type CaseOrigin, type CasePriority, type RemediationCase, type Vulnerability, currentUser,
} from "./core";
import { addCaseEvent } from "./remediation";
import { isLive } from "../live/writes";
import { liveCreateCase } from "../live/cases";

export const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;

/** Free text → CVE ids (upper case, de-duplicated) and the tokens that are not CVE ids. */
export function parseCves(text: string): { cves: string[]; invalid: string[] } {
  const cves: string[] = [];
  const invalid: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    const t = raw.trim().toUpperCase();
    if (!t) continue;
    if (CVE_ID_RE.test(t)) { if (!cves.includes(t)) cves.push(t); } else invalid.push(raw.trim());
  }
  return { cves, invalid };
}

export function caseOrigin(c: RemediationCase): CaseOrigin { return c.origin ?? "manual"; }

/** Watched CVEs that no vulnerability on the case carries yet. */
export function unseenWatch(c: RemediationCase, byId: Map<string, Vulnerability>): string[] {
  if (!c.watchCves?.length) return [];
  const seen = new Set(c.vulnIds.flatMap((id) => { const v = byId.get(id); return v ? [v.cve.toUpperCase()] : []; }));
  return c.watchCves.filter((cve) => !seen.has(cve));
}

export interface NewCaseInput {
  title: string;
  product?: string;
  vendor?: string;
  lob?: string;
  priority: CasePriority;
  owner?: string;
  dueDate: string; // yyyy-mm-dd
  vulnIds: string[];
  cves: string[];
  advisory?: { id: string; liveId?: string; sourceId: string };
  description?: string;
}

function nextCaseId(): string {
  const max = casesSlice.get().reduce((m, c) => Math.max(m, Number(c.id.replace(/\D+/g, "")) || 0), 1000);
  return `CASE-${max + 1}`;
}

const RANK: Record<CasePriority, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 };

/** Demo: vulnerabilities already carrying a watched CVE on the case's product / LOB. */
function watchedMatches(input: NewCaseInput, vulns: Vulnerability[]): Vulnerability[] {
  if (!input.cves.length) return [];
  const want = new Set(input.cves);
  const product = input.product?.trim().toLowerCase();
  return vulns.filter((v) => want.has(v.cve.toUpperCase()) && (!input.lob || v.lob === input.lob)
    && (!product || v.product.toLowerCase().includes(product) || v.title.toLowerCase().includes(product)));
}

export async function createManualCase(input: NewCaseInput): Promise<RemediationCase> {
  const origin: CaseOrigin = input.advisory ? "advisory" : "manual";
  if (isLive()) {
    return liveCreateCase({
      title: input.title, description: input.description || null, vulnerability_ids: input.vulnIds.length ? input.vulnIds : undefined,
      cve_ids: input.cves.length ? input.cves : undefined, advisory_id: input.advisory?.liveId, vendor: input.vendor || null,
      product: input.product || null, lob: input.lob || null, priority: input.priority.toLowerCase(), owner: input.owner || null,
      due_date: input.dueDate || null,
    });
  }
  const vulns = vulnsSlice.get();
  const picked = vulns.filter((v) => input.vulnIds.includes(v.id));
  const watched = watchedMatches(input, vulns).filter((v) => !input.vulnIds.includes(v.id));
  const all = [...picked, ...watched];
  const id = nextCaseId();
  const lob = input.lob || (new Set(all.map((v) => v.lob)).size === 1 ? all[0].lob : undefined);
  const c: RemediationCase = {
    id, title: input.title.trim(), product: input.product?.trim() || all[0]?.product || input.vendor || "—", vendor: input.vendor?.trim() || undefined,
    vulnIds: all.map((v) => v.id), assetIds: [...new Set(all.flatMap((v) => v.assetIds))], priority: input.priority,
    riskReduction: Math.round([...new Set(all.flatMap((v) => v.assetIds))].length * Math.max(0, ...all.map((v) => v.cvss)) * 10) / 10,
    status: "open", ou: ouForLob(lob), owner: input.owner?.trim() || undefined, createdAt: new Date().toISOString(),
    dueDate: new Date(`${input.dueDate}T12:00:00Z`).toISOString(),
    steps: all[0]?.fix ? [all[0].fix, "Rescan to confirm the vulnerability is closed"] : ["Confirm which assets run the affected version", "Apply the vendor fix", "Rescan to confirm"],
    origin, watchCves: input.cves, lob, description: input.description?.trim() || undefined,
    advisoryIds: input.advisory ? [input.advisory.id] : undefined,
  };
  casesSlice.set((l) => [c, ...l]);
  if (all.length) vulnsSlice.set((l) => l.map((v) => (c.vulnIds.includes(v.id) && !v.caseId ? { ...v, caseId: id } : v)));
  addCaseEvent(id, `opened the case${input.advisory ? ` from ${input.advisory.sourceId}` : ""}`);
  if (input.cves.length) addCaseEvent(id, `watching ${input.cves.length} CVE${input.cves.length === 1 ? "" : "s"}: ${input.cves.slice(0, 6).join(", ")}${watched.length ? ` (${watched.length} already found)` : ""}`);
  logActivity(`opened ${id}`, currentUser(), `/remediation/cases/${id}`);
  return c;
}

/** Highest severity of the given vulnerabilities (default High). */
export function priorityOf(vulns: Vulnerability[]): CasePriority {
  return vulns.map((v) => v.severity as CasePriority).sort((a, b) => RANK[a] - RANK[b])[0] ?? "High";
}
