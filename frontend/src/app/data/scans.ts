/**
 * Targeted Tenable scans: rescan only the hosts that carry a CVE (or, when no host is known to
 * carry it yet, the hosts that run the affected product) with the LOB's dedicated Tenable.io scan
 * (alt_targets) or Tenable.sc scan / policy (ipList). Off until an admin turns it on in the Tenable
 * integration settings. Demo mode records the request locally; live mode calls /api/scans/targeted.
 */
import { createSlice, uid } from "./store";
import { assetsSlice, casesSlice, lobsSlice, vulnsSlice, logActivity, type Asset, currentUser } from "./core";
import { addCaseEvent } from "./remediation";
import { isLive } from "../live/writes";
import * as api from "../live/api";

export type ScanSource = "tenable_io" | "tenable_sc";
export const SCAN_SOURCE_LABEL: Record<ScanSource, string> = { tenable_io: "Tenable.io", tenable_sc: "Tenable.sc" };
export type TargetedScanSettings = api.TargetedScanSettings;

export const targetedScanSettingsSlice = createSlice<TargetedScanSettings>("targetedScanSettings", () => ({
  enabled: false, default_source: "tenable_io", max_targets: 512,
  lobs: [
    { lob: "Core Network", tenable_io_scan_id: "", tenable_sc_scan_id: "1042", tenable_sc_policy_id: "", tenable_sc_repository_id: "" },
    { lob: "Radio Access", tenable_io_scan_id: "", tenable_sc_scan_id: "1043", tenable_sc_policy_id: "", tenable_sc_repository_id: "" },
    { lob: "Cloud Platform", tenable_io_scan_id: "311", tenable_sc_scan_id: "", tenable_sc_policy_id: "", tenable_sc_repository_id: "" },
  ],
}), { live: () => ({ enabled: false, default_source: "tenable_io", max_targets: 512, lobs: [] }) }); // live: read from the backend

export interface TargetedScan {
  id: string;
  requestedAt: string;
  requestedBy: string;
  source: ScanSource;
  lob: string;
  status: "launched" | "failed" | "not_sent";
  cves: string[];
  basis: "affected" | "product";
  targets: string[];
  caseId?: string;
  vulnIds: string[];
  /** "New this week" item key the scan was asked from. */
  itemKey?: string;
  remoteRef?: string;
  message?: string;
}
export const targetedScansSlice = createSlice<TargetedScan[]>("targetedScans", () => [], { live: () => [] });

export interface ScanRequest {
  lob: string;
  source?: ScanSource;
  cves: string[];
  caseId?: string;
  /** Backend id of the case (live). */
  caseLiveId?: string;
  vulnIds?: string[];
  /** Backend vulnerability group id (live; one vulnerability). */
  vulnLiveId?: string;
  advisoryId?: string;
  product?: string;
  vendor?: string;
  itemKey?: string;
}

const address = (a: Asset) => a.hostname || a.ip || a.displayName;

/** Demo target resolution, as the backend does it: hosts with the CVE open in that LOB, else the LOB's hosts running the product. */
export function resolveTargets(r: Pick<ScanRequest, "lob" | "cves" | "vulnIds" | "product">): { targets: string[]; basis: "affected" | "product" } {
  const vulns = vulnsSlice.get();
  const assets = new Map(assetsSlice.get().map((a) => [a.id, a]));
  const cves = new Set(r.cves.map((c) => c.toUpperCase()));
  const hit = vulns.filter((v) => (r.vulnIds?.includes(v.id) || cves.has(v.cve.toUpperCase())) && v.status !== "resolved");
  const inLob = (ids: string[]) => ids.map((id) => assets.get(id)).filter((a): a is Asset => !!a && a.lob === r.lob);
  let hosts = inLob(hit.flatMap((v) => v.assetIds));
  let basis: "affected" | "product" = "affected";
  if (!hosts.length && r.product) {
    const p = r.product.toLowerCase();
    hosts = inLob(vulns.filter((v) => v.product.toLowerCase() === p || v.product.toLowerCase().includes(p)).flatMap((v) => v.assetIds));
    basis = "product";
  }
  const targets = [...new Set(hosts.map(address))].sort();
  return { targets, basis };
}

/** LOBs worth scanning for these CVEs / vulnerabilities / product, with the number of hosts in each. */
export function scanLobs(r: Pick<ScanRequest, "cves" | "vulnIds" | "product">): { lob: string; hosts: number; basis: "affected" | "product" }[] {
  return lobsSlice.get().map((l) => ({ lob: l.name, ...resolveTargets({ ...r, lob: l.name }) }))
    .filter((x) => x.targets.length).map((x) => ({ lob: x.lob, hosts: x.targets.length, basis: x.basis }));
}

function scanFromApi(s: api.ApiTargetedScan, r: ScanRequest): TargetedScan {
  return {
    id: s.id, requestedAt: s.requested_at ?? new Date().toISOString(), requestedBy: s.requested_by ?? "you", source: s.source,
    lob: s.lob ?? r.lob, status: (s.status === "launched" || s.status === "not_sent" ? s.status : "failed"), cves: s.cve_ids,
    basis: s.target_basis, targets: s.targets, caseId: r.caseId, vulnIds: r.vulnIds ?? [], itemKey: r.itemKey,
    remoteRef: s.remote_ref ?? undefined, message: s.message ?? undefined,
  };
}

/** Ask Tenable to rescan the hosts for one LOB. Throws with the reason when nothing is sent (off, no scan id, nothing to scan). */
export async function requestTargetedScan(r: ScanRequest, actor = currentUser()): Promise<TargetedScan> {
  let scan: TargetedScan;
  if (isLive()) {
    const s = await api.targetedScans.launch({
      lob: r.lob, source: r.source ?? null, cve_ids: r.cves, case_id: r.caseLiveId ?? null, vulnerability_group_id: r.vulnLiveId ?? null,
      advisory_id: r.advisoryId ?? null, product: r.product ?? null, vendor: r.vendor ?? null,
    });
    scan = scanFromApi(s, r);
  } else {
    const cfg = targetedScanSettingsSlice.get();
    if (!cfg.enabled) throw new Error("Targeted scans are off. Turn on “Allow targeted scans” in the Tenable integration settings.");
    const source = r.source ?? cfg.default_source;
    const lc = cfg.lobs.find((l) => l.lob.toLowerCase() === r.lob.toLowerCase());
    if (source === "tenable_io" && !lc?.tenable_io_scan_id) throw new Error(`No Tenable.io targeted scan id is set for ${r.lob} (Tenable integration settings).`);
    if (source === "tenable_sc" && !lc?.tenable_sc_scan_id && !lc?.tenable_sc_policy_id) throw new Error(`No Tenable.sc targeted scan or policy id is set for ${r.lob} (Tenable integration settings).`);
    const { targets, basis } = resolveTargets(r);
    if (!targets.length) throw new Error(`No host in ${r.lob} is known to carry ${r.cves.slice(0, 3).join(", ") || "it"} or to run the affected product - nothing to scan.`);
    if (targets.length > cfg.max_targets) throw new Error(`${targets.length} hosts is more than the ${cfg.max_targets} a targeted scan may cover; use the LOB's regular scan.`);
    scan = {
      id: uid("ts"), requestedAt: new Date().toISOString(), requestedBy: actor, source, lob: r.lob, status: "launched", cves: r.cves, basis, targets,
      caseId: r.caseId, vulnIds: r.vulnIds ?? [], itemKey: r.itemKey, remoteRef: source === "tenable_io" ? `scan-${uid("u").slice(-8)}` : String(5000 + targetedScansSlice.get().length),
      message: "Demo mode: nothing is sent to Tenable.",
    };
  }
  targetedScansSlice.set((l) => [scan, ...l].slice(0, 300));
  const what = `${SCAN_SOURCE_LABEL[scan.source]} scan of ${scan.targets.length} ${scan.basis === "affected" ? "affected" : "product"} host${scan.targets.length === 1 ? "" : "s"} in ${scan.lob}`;
  if (r.caseId && !isLive()) addCaseEvent(r.caseId, `requested a targeted ${what}`, actor);
  if (r.caseId && isLive()) {
    const c = casesSlice.get().find((x) => x.id === r.caseId);
    if (c) { const { refreshLiveCase } = await import("../live/cases"); await refreshLiveCase(c).catch(() => undefined); }
  }
  logActivity(`requested a targeted ${what}`, actor, r.caseId ? `/remediation/cases/${r.caseId}` : "/vulnerabilities/new");
  return scan;
}

/** The newest scan for a case, a vulnerability or an inbox item. */
export function lastScan(scans: TargetedScan[], f: { caseId?: string; vulnId?: string; itemKey?: string; cve?: string }): TargetedScan | undefined {
  return scans.find((s) => (f.caseId && s.caseId === f.caseId) || (f.vulnId && s.vulnIds.includes(f.vulnId)) || (f.itemKey && s.itemKey === f.itemKey) || (f.cve && s.cves.includes(f.cve)));
}

/** Live: read the targeted scan settings (admins and analysts may read; only admins save). */
export async function loadTargetedScanSettings(): Promise<TargetedScanSettings> {
  const s = await api.targetedScans.settings();
  targetedScanSettingsSlice.set(s);
  return s;
}

/** Save the targeted scan settings (live: PUT /api/scans/targeted/settings; demo: local). */
export async function saveTargetedScanSettings(s: TargetedScanSettings): Promise<TargetedScanSettings> {
  const clean: TargetedScanSettings = { ...s, lobs: s.lobs.filter((l) => l.lob.trim()).map((l) => ({ ...l, lob: l.lob.trim() })) };
  const saved = isLive() ? await api.targetedScans.saveSettings(clean) : clean;
  targetedScanSettingsSlice.set(saved);
  return saved;
}
