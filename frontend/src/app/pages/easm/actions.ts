/**
 * Actions that work in both modes: demo (slices) and connected (real /api/easm routes, then reload the list).
 * Every action resolves to { ok, message } so pages can toast the real outcome.
 */
import { uid } from "../../data/store";
import {
  targetsSlice, scansSlice, findingsSlice, alertsSlice, changesSlice, hostsSlice, portsSlice, takeoversSlice, candidatesSlice, channelsSlice, baselineSlice, nodesSlice, settingsSlice,
  webSlice, certsSlice, failuresSlice, logEa, parseScope, scopeOverlap, startDemoScan, asnPrefixes, SEV_RANK,
  type EaTarget, type Triage, type ScanMode, type EaChannel, type Attribution, type EaTakeover,
} from "../../data/easm";
import { easmFetch, isRemote, loadRemote, type RemoteKey } from "../../live/easm";

export interface Outcome<T = unknown> { ok: boolean; message: string; data?: T }
const ok = <T,>(message: string, data?: T): Outcome<T> => ({ ok: true, message, data });
const fail = (message: string): Outcome<never> => ({ ok: false, message });
const reload = (...ks: RemoteKey[]) => ks.forEach((k) => void loadRemote(k));

export interface TargetInput { label: string; value: string; owner: string; lob: string; tags: string[]; scheduleMinutes: number; maxIps: number; profile: EaTarget["profile"]; surface: EaTarget["surface"]; scannerId?: string; note: string; autoscan: boolean; confirmOverlap?: boolean; cidrs?: string[]; scan?: string[] }

/** Add a seed. An ASN first returns the announced prefixes to choose from (`data.choose`). */
export async function addTarget(inp: TargetInput): Promise<Outcome<{ choose?: { cidr: string; addresses: number; coveredBy: string }[]; asn?: string }>> {
  const p = parseScope(inp.value);
  if (p.error) return fail(p.error);
  if (isRemote()) {
    const r = await easmFetch<{ ok: boolean; choose?: boolean; asn?: string; prefixes?: { cidr: string; addresses: number; covered_by: string }[]; id?: number; scan_started?: boolean; cidrs?: number; skipped?: string[]; scans_started?: number }>("/targets", {
      method: "POST", body: { value: p.normalized, label: inp.label || p.normalized, owner: inp.owner, lob: inp.lob, tags: inp.tags.join(","), schedule_minutes: inp.scheduleMinutes, max_ips: inp.maxIps, surface: inp.surface, scanner_id: inp.scannerId || undefined, note: inp.note, autoscan: inp.autoscan, confirm_overlap: inp.confirmOverlap, cidrs: inp.cidrs, scan: inp.scan },
    });
    if (!r.ok) return fail(r.error ?? "Could not add the seed");
    if (r.data?.choose) return ok(`${r.data.asn} announces ${r.data.prefixes?.length ?? 0} prefixes`, { asn: r.data.asn, choose: (r.data.prefixes ?? []).map((x) => ({ cidr: x.cidr, addresses: x.addresses, coveredBy: x.covered_by })) });
    reload("targets", "scans");
    return ok(r.data?.cidrs !== undefined ? `Added ${r.data.cidrs} subnet(s)${r.data.skipped?.length ? `, skipped ${r.data.skipped.length} already covered` : ""}` : `Seed added${r.data?.scan_started ? " — first scan started" : ""}`);
  }
  const targets = targetsSlice.get();
  const max = Number(settingsSlice.get().max_scope) || 16777216;
  if (p.kind === "asn") {
    const prefixes = asnPrefixes(p.normalized);
    if (!inp.cidrs) return ok(`${p.normalized} announces ${prefixes.length} prefixes`, { asn: p.normalized, choose: prefixes.map((x) => ({ ...x, coveredBy: (() => { const c = scopeOverlap(x.cidr, inp.surface, inp.lob, targets).covering[0]; return c ? `${c.label} (${c.value})` : ""; })() })) });
    if (!inp.cidrs.length) return fail(`Choose at least one subnet announced by ${p.normalized}`);
    let added = 0; const skipped: string[] = []; let scans = 0;
    for (const cidr of inp.cidrs) {
      if (scopeOverlap(cidr, inp.surface, inp.lob, targetsSlice.get()).covering.length) { skipped.push(cidr); continue; }
      const t = mkTarget({ ...inp, value: cidr, label: `${p.normalized} · ${cidr}`, note: `Expanded from ${p.normalized} via asnmap` }, "cidr", parseScope(cidr).size);
      t.expandedFrom = p.normalized;
      targetsSlice.set((l) => [t, ...l]); added++;
      if (inp.scan?.includes(cidr)) { startDemoScan({ targetId: t.id, mode: "full", deep: false, trigger: "seed-added" }); scans++; }
    }
    logEa("Expanded ASN", `${p.normalized} → ${added} subnet(s)`);
    return ok(`Added ${added} subnet(s)${skipped.length ? `, skipped ${skipped.length} already covered` : ""}${scans ? `, ${scans} scan(s) started` : ""}`);
  }
  if (p.size > max) return fail(`Scope too large (${p.size.toLocaleString()} addresses, limit ${max.toLocaleString()}). Split it or raise the limit in Settings.`);
  const { covering, inside } = scopeOverlap(p.normalized, inp.surface, inp.lob, targets);
  if (covering.length) return fail(`${p.normalized} is already covered by seed “${covering[0].label}” (${covering[0].value})${covering[0].enabled ? "" : " — disabled"}.`);
  if (inside.length && !inp.confirmOverlap) return { ok: false, message: `OVERLAP:${inside.map((t) => t.value).join(", ")}` };
  const t = mkTarget(inp, p.kind!, p.size);
  targetsSlice.set((l) => [t, ...l]);
  logEa("Added seed", `${t.label} (${t.value})`);
  if (inp.autoscan) startDemoScan({ targetId: t.id, mode: "full", deep: false, trigger: "seed-added" });
  return ok(`Seed added${inp.autoscan ? " — first scan queued" : ""}`);
}
function mkTarget(inp: TargetInput, kind: EaTarget["kind"], size: number): EaTarget {
  return { id: uid("tg"), label: inp.label || inp.value, kind, value: parseScope(inp.value).normalized, owner: inp.owner, lob: inp.lob, tags: inp.tags, enabled: true, scheduleMinutes: inp.scheduleMinutes, maxIps: inp.maxIps, profile: inp.profile, surface: inp.surface, scannerId: inp.scannerId || undefined, note: inp.note, createdAt: new Date().toISOString(), createdBy: currentUser(), scopeSize: Math.max(1, size) };
}
export async function editTarget(id: string, changes: Partial<EaTarget>): Promise<Outcome> {
  if (isRemote()) {
    const body: Record<string, unknown> = {};
    const map: Record<string, string> = { label: "label", owner: "owner", lob: "lob", enabled: "enabled", scheduleMinutes: "schedule_minutes", maxIps: "max_ips", profile: "profile", note: "note", surface: "surface", scannerId: "scanner_id" };
    for (const [k, v] of Object.entries(changes)) if (map[k]) body[map[k]] = typeof v === "boolean" ? (v ? 1 : 0) : v;
    if (changes.tags) body.tags = changes.tags.join(",");
    const r = await easmFetch(`/targets/${encodeURIComponent(id)}`, { method: "PUT", body });
    if (!r.ok) return fail(r.error ?? "Save failed");
    reload("targets");
    return ok("Seed saved");
  }
  targetsSlice.set((l) => l.map((t) => (t.id === id ? { ...t, ...changes } : t)));
  logEa("Edited seed", targetsSlice.get().find((t) => t.id === id)?.label ?? id);
  return ok("Seed saved");
}
export async function deleteTarget(id: string): Promise<Outcome> {
  const t = targetsSlice.get().find((x) => x.id === id);
  if (isRemote()) {
    const r = await easmFetch(`/targets/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (!r.ok) return fail(r.error ?? "Delete failed");
    reload("targets", "hosts", "ports", "findings");
    return ok("Seed and its results deleted");
  }
  const hostIds = new Set(hostsSlice.get().filter((h) => h.targetId === id).map((h) => h.id));
  targetsSlice.set((l) => l.filter((x) => x.id !== id));
  hostsSlice.set((l) => l.filter((h) => !hostIds.has(h.id)));
  portsSlice.set((l) => l.filter((p) => !hostIds.has(p.hostId)));
  webSlice.set((l) => l.filter((p) => !hostIds.has(p.hostId)));
  certsSlice.set((l) => l.filter((p) => !hostIds.has(p.hostId)));
  findingsSlice.set((l) => l.filter((f) => !hostIds.has(f.hostId)));
  logEa("Deleted seed", t ? `${t.label} (${t.value})` : id);
  return ok(`Deleted ${t?.label ?? "seed"} and ${hostIds.size} host(s)`);
}
export async function startScan(o: { targetId?: string; mode: ScanMode; deep: boolean; nodeId?: string; ips?: string[] }): Promise<Outcome> {
  if (isRemote()) {
    const r = await easmFetch<{ message?: string; job_id?: number }>("/scan", { method: "POST", body: { target_id: o.targetId ? Number(o.targetId) || o.targetId : undefined, mode: o.mode, deep: o.deep, node_id: o.nodeId && o.nodeId !== "local" ? Number(o.nodeId) || o.nodeId : undefined, ips: o.ips } });
    if (!r.ok) return fail(r.error ?? "Could not start the scan");
    reload("scans", "targets");
    return ok(r.data?.message ?? "Scan started");
  }
  const t = targetsSlice.get().find((x) => x.id === o.targetId);
  if (t && !t.enabled) return fail("That seed is disabled — enable it before scanning");
  if (!t && !targetsSlice.get().some((x) => x.enabled)) return fail("No enabled seed to scan");
  if (o.nodeId && o.nodeId !== "local" && nodesSlice.get().find((n) => n.id === o.nodeId)?.status === "offline") return fail("That scanner is offline — pick another or start it");
  const targets = t ? [t] : targetsSlice.get().filter((x) => x.enabled);
  for (const x of targets) startDemoScan({ targetId: x.id, mode: o.mode, deep: o.deep, nodeId: o.nodeId, assetIps: o.ips });
  logEa("Started scan", t ? t.label : `All seeds (${targets.length})`);
  return ok(targets.length > 1 ? `${targets.length} scans queued` : `Scan queued for ${targets[0].label}`);
}
export async function cancelScan(id: string): Promise<Outcome> {
  if (isRemote()) {
    const jid = id.startsWith("job-") ? id.slice(4) : id;
    const r = await easmFetch(`/scan/${encodeURIComponent(jid)}/cancel`, { method: "POST" });
    if (!r.ok) return fail(r.error ?? "Cancel failed");
    reload("scans");
    return ok("Cancellation requested");
  }
  scansSlice.set((l) => l.map((s) => (s.id === id ? { ...s, status: "cancelled", message: "Cancelled by user", finishedAt: new Date().toISOString(), phases: s.phases.map((p) => (p.status === "running" || p.status === "pending" ? { ...p, status: "skipped" } : p)), logs: [...s.logs, { at: new Date().toISOString(), phase: s.phases.find((p) => p.status === "running")?.key ?? "discovery", level: "warn", text: "Cancelled by user; partial results kept" }] } : s)));
  return ok("Scan cancelled; partial results kept");
}
export async function retryFailure(id: string): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/scan/engine-failures/${encodeURIComponent(id)}/retry`, { method: "POST" }); return r.ok ? ok("Retry queued") : fail(r.error ?? "Retry failed"); }
  failuresSlice.set((l) => l.map((f) => (f.id === id ? { ...f, status: "retrying", attempts: f.attempts + 1, at: new Date().toISOString() } : f)));
  setTimeout(() => failuresSlice.set((l) => l.map((f) => (f.id === id ? { ...f, status: /key|quota/i.test(f.error) ? "failed" : "resolved" } : f))), 2500);
  return ok("Retry queued");
}
export async function setFindingStatus(ids: string[], status: Triage, remark?: string): Promise<Outcome> {
  if (isRemote()) {
    const st = status === "false-positive" ? "accepted" : status;
    const rm = status === "false-positive" ? `False positive: ${remark ?? ""}` : remark;
    const r = ids.length === 1 ? await easmFetch(`/vulns/${encodeURIComponent(ids[0])}`, { method: "PUT", body: { status: st, remark: rm } }) : await easmFetch("/vulns/bulk", { method: "POST", body: { ids: ids.map(Number), status: st, remark: rm } });
    if (!r.ok) return fail(r.error ?? "Update failed");
    reload("findings");
    return ok(`${ids.length} finding(s) updated`);
  }
  const set = new Set(ids);
  findingsSlice.set((l) => l.map((f) => (set.has(f.id) ? { ...f, status, remark: remark ?? f.remark, lastSeen: status === "fixed" ? new Date().toISOString() : f.lastSeen } : f)));
  logEa(status === "accepted" ? "Accepted risk" : status === "false-positive" ? "Marked false positive" : `Set finding ${status}`, `${ids.length} finding(s)`);
  return ok(`${ids.length} finding${ids.length === 1 ? "" : "s"} → ${status.replace("-", " ")}`);
}
export async function setAlertStatus(ids: string[], status: "open" | "ack" | "closed", remark?: string): Promise<Outcome> {
  if (isRemote()) {
    for (const id of ids) { const r = await easmFetch(`/alerts/${encodeURIComponent(id)}`, { method: "PUT", body: { status, remark } }); if (!r.ok) return fail(r.error ?? "Update failed"); }
    reload("alerts");
    return ok(`${ids.length} alert(s) updated`);
  }
  const set = new Set(ids);
  alertsSlice.set((l) => l.map((a) => (set.has(a.id) ? { ...a, status, remark: remark || a.remark, ackedAt: status === "open" ? undefined : new Date().toISOString() } : a)));
  return ok(`${ids.length} alert${ids.length === 1 ? "" : "s"} ${status === "ack" ? "acknowledged" : status === "closed" ? "closed" : "reopened"}`);
}
export async function ackAllAlerts(): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch("/alerts/ack-all", { method: "POST" }); if (!r.ok) return fail(r.error ?? "Failed"); reload("alerts"); return ok("All open alerts acknowledged"); }
  const n = alertsSlice.get().filter((a) => a.status === "open").length;
  alertsSlice.set((l) => l.map((a) => (a.status === "open" ? { ...a, status: "ack", ackedAt: new Date().toISOString() } : a)));
  return ok(`${n} alert(s) acknowledged`);
}
export async function acceptBaseline(): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch("/baseline/accept", { method: "POST" }); if (!r.ok) return fail(r.error ?? "Failed"); reload("changes", "ports", "findings"); return ok("Baseline accepted — current state is the new known-good"); }
  portsSlice.set((l) => l.map((p) => ({ ...p, baselined: true })));
  findingsSlice.set((l) => l.map((f) => ({ ...f, baselined: true })));
  changesSlice.set((l) => l.map((c) => ({ ...c, acknowledged: true })));
  baselineSlice.set({ at: new Date().toISOString(), by: currentUser() });
  logEa("Accepted baseline", "All seeds");
  return ok("Baseline accepted — current state is the new known-good");
}
export async function setHostWatch(id: string, ip: string, watched: boolean): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/hosts/${encodeURIComponent(ip)}/watch`, { method: "PUT", body: { watched } }); if (!r.ok) return fail(r.error ?? "Failed"); reload("hosts"); }
  else hostsSlice.set((l) => l.map((h) => (h.id === id ? { ...h, watched } : h)));
  return ok(watched ? "Added to watchlist" : "Removed from watchlist");
}
export async function setHostOwner(id: string, ip: string, owner: string, lob: string): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/host/${encodeURIComponent(ip)}/owner`, { method: "PUT", body: { owner, lob } }); if (!r.ok) return fail(r.error ?? "Failed"); reload("hosts"); return ok("Owner saved"); }
  hostsSlice.set((l) => l.map((h) => (h.id === id ? { ...h, owner: owner || undefined, lob: h.surface === "internal" ? h.lob : lob || undefined } : h)));
  logEa("Set host owner", `${ip} → ${owner || "seed default"}`);
  return ok(owner || lob ? "Owner saved" : "Override cleared — falls back to the seed's owner");
}
export async function setHostTags(id: string, ip: string, tags: string[]): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/host/${encodeURIComponent(ip)}/tags`, { method: "PUT", body: { tags } }); if (!r.ok) return fail(r.error ?? "Failed"); reload("hosts"); return ok("Tags saved"); }
  hostsSlice.set((l) => l.map((h) => (h.id === id ? { ...h, tags } : h)));
  return ok("Tags saved");
}
export async function refreshIntel(id: string, ip: string): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/host/${encodeURIComponent(ip)}/intel`, { method: "POST" }); if (!r.ok) return fail(r.error ?? "Lookup failed"); reload("hosts"); return ok("Reputation refreshed"); }
  hostsSlice.set((l) => l.map((h) => (h.id === id && h.intel.vt ? { ...h, intel: { ...h.intel, vt: { ...h.intel.vt, at: new Date().toISOString() } } } : h)));
  return ok("Reputation refreshed (passive lookup; the address itself is never contacted)");
}
export async function setAttribution(kind: "host" | "subdomain", key: string, value: Attribution): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch("/attribution", { method: "POST", body: { [kind === "host" ? "ip" : "host"]: key, attribution: value } }); if (!r.ok) return fail(r.error ?? "Failed"); reload(kind === "host" ? "hosts" : "subdomains"); return ok("Attribution saved"); }
  if (kind === "host") hostsSlice.set((l) => l.map((h) => (h.id === key ? { ...h, attribution: value } : h)));
  return ok(`Marked ${value.replace("-", " ")}`);
}
export async function setTakeoverState(id: string, state: EaTakeover["state"]): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/takeovers/${encodeURIComponent(id)}`, { method: "POST", body: { state } }); if (!r.ok) return fail(r.error ?? "Failed"); reload("takeovers"); return ok(`Takeover ${state}`); }
  takeoversSlice.set((l) => l.map((t) => (t.id === id ? { ...t, state } : t)));
  return ok(`Takeover candidate ${state}`);
}
export async function decideCandidate(id: string, status: "accepted" | "rejected"): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/attribution/candidates/${encodeURIComponent(id)}`, { method: "POST", body: { status: status === "accepted" ? "owned" : "out-of-scope" } }); if (!r.ok) return fail(r.error ?? "Failed"); }
  candidatesSlice.set((l) => l.map((c) => (c.id === id ? { ...c, status } : c)));
  return ok(status === "accepted" ? "Accepted — added to the inventory for the next scan" : "Rejected");
}
/** Send one sample alert to a channel so the settings can prove it works. */
export async function testChannel(c: EaChannel): Promise<Outcome> {
  if (isRemote()) {
    const r = await easmFetch<{ ok?: boolean; detail?: string }>("/notify/test", { method: "POST", body: { channel: c.kind } });
    const res = { at: new Date().toISOString(), ok: r.ok && r.data?.ok !== false, detail: r.ok ? r.data?.detail ?? `Delivered (${r.ms} ms)` : r.error ?? "failed" };
    channelsSlice.set((l) => l.map((x) => (x.id === c.id ? { ...x, lastTest: res } : x)));
    return res.ok ? ok(`Test sent to ${c.name}`) : fail(res.detail);
  }
  let detail = "", good = true;
  if (!/^https:\/\/[^\s/]+/i.test(c.url)) { good = false; detail = "URL must start with https://"; }
  else if (c.kind === "splunk" && !c.token) { good = false; detail = "HEC token is required"; }
  else if (!c.enabled) { good = false; detail = "Channel is switched off"; }
  else detail = `Delivered sample alert (demo) in ${180 + Math.round(Math.random() * 500)} ms`;
  channelsSlice.set((l) => l.map((x) => (x.id === c.id ? { ...x, lastTest: { at: new Date().toISOString(), ok: good, detail } } : x)));
  return good ? ok(`Test sent to ${c.name}`) : fail(detail);
}
export async function saveSettings(changes: Record<string, string | number | boolean>): Promise<Outcome> {
  if (isRemote()) {
    const body = Object.fromEntries(Object.entries(changes).map(([k, v]) => [k, typeof v === "boolean" ? (v ? "1" : "0") : String(v)]));
    const r = await easmFetch("/settings", { method: "PUT", body });
    if (!r.ok) return fail(r.error ?? "Save failed");
  }
  settingsSlice.set((s) => ({ ...s, ...changes }));
  logEa("Changed settings", Object.keys(changes).join(", "));
  return ok("Settings saved");
}
export function deliveryFor(sev: keyof typeof SEV_RANK) {
  return channelsSlice.get().filter((c) => c.enabled && SEV_RANK[sev] >= SEV_RANK[c.minSeverity]).map((c) => c.name);
}

/* =========================================================================================== rebuild: new actions */
import { createSlice } from "../../data/store";
import {
  eaTicketsSlice, leakedSlice, cloudSlice, pathsSlice, reportRunsSlice, reportsSlice, campaignsSlice, vmPushSlice, integrationsSlice, TECHNIQUES, linkAssets, lobName,
  type TestingStatus, type Validation, type EaFinding, type EaHost, type EaTicket, type LeakedCred, type AttackPath, type Campaign, type ReportDef,
} from "../../data/easm";
import { vulnsSlice, assetsSlice, type Vulnerability, type Severity, currentUser } from "../../data/core";
import { eaLobs } from "../../data/easm";
import { isLive as consoleLive, liveUploadScan } from "../../live/writes";

/** Analyst decisions the server has no column for (testing status, validation verdicts) are kept here in both modes. */
export interface Overlay { testing: Record<string, TestingStatus>; validation: Record<string, { v: Validation; log: { at: string; by: string; text: string }[] }> }
export const overlaySlice = createSlice<Overlay>("easm3.overlay", () => ({ testing: {}, validation: {} }), { live: () => ({ testing: {}, validation: {} }) });
export const testingOf = (o: Overlay, id: string, base?: TestingStatus): TestingStatus => o.testing[id] ?? base ?? "unknown";
export const validationOf = (o: Overlay, f: EaFinding) => o.validation[f.id] ?? { v: f.validation ?? "unvalidated", log: f.validationLog ?? [] };

export function setTesting(ids: string[], status: TestingStatus): Outcome {
  overlaySlice.set((o) => ({ ...o, testing: { ...o.testing, ...Object.fromEntries(ids.map((id) => [id, status])) } }));
  logEa("Changed testing status", `${ids.length} asset(s) → ${status}`);
  return ok(`${ids.length} asset${ids.length === 1 ? "" : "s"} marked ${status.replace("-", " ")}`);
}

/** Re-test a finding: demo simulates a targeted re-check; connected mode queues a scan of that address. */
export async function validateFindings(list: EaFinding[]): Promise<Outcome> {
  if (!list.length) return fail("Nothing selected");
  if (isRemote()) {
    const ips = [...new Set(list.map((f) => f.ip).filter((ip) => ip && ip !== "—"))];
    const r = await easmFetch<{ message?: string }>("/scan", { method: "POST", body: { mode: "full", ips } });
    if (!r.ok) return fail(r.error ?? "Could not queue the re-test");
    const at = new Date().toISOString();
    overlaySlice.set((o) => ({ ...o, validation: { ...o.validation, ...Object.fromEntries(list.map((f) => [f.id, { v: (o.validation[f.id]?.v ?? f.validation ?? "unvalidated") as Validation, log: [...(o.validation[f.id]?.log ?? f.validationLog ?? []), { at, by: currentUser(), text: `Re-test queued on the EASM server (${r.data?.message ?? "scan"})` }] }])) } }));
    reload("scans");
    return ok(`Re-test queued for ${ips.length} address(es); verdicts update when the scan finishes`);
  }
  const at = new Date().toISOString();
  overlaySlice.set((o) => ({ ...o, validation: { ...o.validation, ...Object.fromEntries(list.map((f) => {
    const v: Validation = f.status === "fixed" ? "unvalidated" : f.kev || f.telco || f.verdict === "Active" ? "validated" : "likely";
    const text = v === "validated" ? `Re-tested from 2 vantage points: ${f.port ? `port ${f.port} answered and ` : ""}the detection matched again.` : "Passive evidence only; the service did not return a version banner.";
    return [f.id, { v, log: [...(o.validation[f.id]?.log ?? f.validationLog ?? []), { at, by: "validation engine", text }] }];
  })) } }));
  logEa("Validated findings", `${list.length} finding(s)`);
  return ok(`${list.length} finding${list.length === 1 ? "" : "s"} re-tested`);
}
export function setValidation(f: EaFinding, v: Validation, note: string): Outcome {
  overlaySlice.set((o) => ({ ...o, validation: { ...o.validation, [f.id]: { v, log: [...(o.validation[f.id]?.log ?? f.validationLog ?? []), { at: new Date().toISOString(), by: currentUser(), text: note || `Marked ${v}` }] } } }));
  return ok(`Marked ${v.replace("-", " ")}`);
}

/** Create Jira / ServiceNow tickets. Connected mode goes through the server's own ticketing integration. */
export async function createTickets(items: { refKind: EaTicket["refKind"]; refId: string; title: string; severity: EaFinding["severity"]; owner?: string }[], system: EaTicket["system"]): Promise<Outcome> {
  if (!items.length) return fail("Nothing selected");
  if (isRemote()) {
    let made = 0; const errs: string[] = [];
    for (const it of items) {
      const r = await easmFetch<{ ok: boolean; ticket?: { ticket_key?: string }; detail?: string }>("/tickets", { method: "POST", body: { ref_kind: it.refKind === "takeover" ? "takeover" : "vuln", ref_id: Number(it.refId), system } });
      if (r.ok) made++; else errs.push(r.error ?? "failed");
    }
    reload("tickets", "findings");
    return made ? ok(`${made} ${system === "jira" ? "Jira" : "ServiceNow"} ticket(s) created${errs.length ? `, ${errs.length} failed` : ""}`) : fail(errs[0] ?? "No ticket created");
  }
  const integ = integrationsSlice.get().find((i) => i.id === system);
  if (!integ?.enabled) return fail(`${system === "jira" ? "Jira" : "ServiceNow"} is not enabled — set it up in Integrations`);
  const existing = eaTicketsSlice.get();
  const fresh = items.filter((it) => !existing.some((t) => t.refId === it.refId && t.refKind === it.refKind && t.status !== "Closed"));
  let n = existing.length;
  const made: EaTicket[] = fresh.map((it) => {
    const key = system === "jira" ? `${integ.project ?? "SECOPS"}-${900 + ++n}` : `INC00${41300 + ++n}`;
    return { id: uid("tk"), system, key, url: system === "jira" ? `${integ.url}/browse/${key}` : `${integ.url}/nav_to.do?uri=incident.do?sysparm_query=number=${key}`, refKind: it.refKind, refId: it.refId, title: it.title, severity: it.severity, status: "Open", createdAt: new Date().toISOString(), syncedAt: new Date().toISOString(), auto: false, assignee: it.owner };
  });
  eaTicketsSlice.set((l) => [...made, ...l]);
  const ids = new Map(made.map((t) => [t.refId, t.key]));
  findingsSlice.set((l) => l.map((f) => (ids.has(f.id) ? { ...f, ticketId: ids.get(f.id), status: f.status === "open" ? "in-progress" : f.status } : f)));
  logEa("Created tickets", `${made.length} in ${system}`);
  const skipped = items.length - fresh.length;
  return made.length ? ok(`${made.length} ticket${made.length === 1 ? "" : "s"} created${skipped ? `, ${skipped} already ticketed` : ""}`) : fail("Every selected item already has an open ticket");
}
export async function syncTickets(): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch<{ synced?: number }>("/tickets/sync", { method: "POST", body: {} }); if (!r.ok) return fail(r.error ?? "Sync failed"); reload("tickets"); return ok(`Synced ${r.data?.synced ?? ""} ticket(s)`.replace("  ", " ")); }
  const now = new Date().toISOString();
  eaTicketsSlice.set((l) => l.map((t, i) => ({ ...t, syncedAt: now, status: t.status === "Open" && i % 3 === 1 ? "In Progress" : t.status })));
  return ok("Ticket status synced from Jira and ServiceNow");
}

const SEV_TO_CONSOLE: Record<string, Severity> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Low" };
/** Nessus-style CSV the console's scan import understands (Plugin ID, CVE, CVSS v3.0 Base Score, Risk, Host, Protocol, Port, Name, …). */
export function findingsToNessusCsv(list: EaFinding[], hostById: Map<string, EaHost>) {
  const esc = (v: unknown) => { const s = String(v ?? ""); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  const head = ["Plugin ID", "CVE", "CVSS v3.0 Base Score", "Risk", "Host", "Protocol", "Port", "Name", "Synopsis", "Description", "Solution", "Plugin Output", "FQDN", "See Also"];
  const rows = list.map((f) => [f.vulnId.replace(/\W+/g, "-"), f.vulnId.startsWith("CVE-") ? f.vulnId : "", f.cvss || "", f.severity === "info" ? "None" : f.severity[0].toUpperCase() + f.severity.slice(1), f.ip, "tcp", f.port ?? 0, f.name, f.name,
    `${f.category} found by external attack surface scanning (${f.engines.join(", ")}).${f.kev ? " Listed in CISA KEV." : ""}`, f.remediation, f.evidence.output.slice(0, 2000), hostById.get(f.hostId)?.hostname ?? "", f.references.join(" ")]);
  return [head, ...rows].map((r) => r.map(esc).join(",")).join("\n");
}
/** Push confirmed exposures into the vulnerability module. Assets are matched by IP inside the LOB only — never by IP alone. */
export async function pushToVm(list: EaFinding[], hostById: Map<string, EaHost>, lobFor: (h?: EaHost) => string | undefined): Promise<Outcome> {
  const items = list.filter((f) => f.ip && f.ip !== "—" && f.status !== "fixed" && f.status !== "false-positive");
  if (!items.length) return fail("Only open findings on an address can be pushed");
  const at = new Date().toISOString();
  if (consoleLive()) {
    const lob = integrationsSlice.get().find((i) => i.id === "vm")?.extra?.lob || lobFor(hostById.get(items[0].hostId)) || "";
    try {
      const file = new File([findingsToNessusCsv(items, hostById)], `easm-exposures-${at.slice(0, 10)}.csv`, { type: "text/csv" });
      await liveUploadScan(file, lob);
    } catch (e) { return fail(`The vulnerability module refused the import: ${e instanceof Error ? e.message : String(e)}`); }
    vmPushSlice.set((l) => [{ id: uid("vp"), at, by: currentUser(), findingIds: items.map((f) => f.id), created: items.length, updated: 0, mode: "live", detail: `Uploaded as a scan import to ${lobName(lob)}` }, ...l]);
    findingsSlice.set((l) => l.map((f) => (items.some((x) => x.id === f.id) ? { ...f, pushedAt: at } : f)));
    return ok(`${items.length} exposure(s) sent to the vulnerability module as a scan import`);
  }
  const assets = assetsSlice.get();
  let created = 0, updated = 0, ambiguous = 0;
  const vulns = vulnsSlice.get().slice();
  for (const f of items) {
    const h = hostById.get(f.hostId);
    const lob = lobFor(h);
    const link = h ? linkAssets(h, lob, assets) : undefined;
    if (link?.state === "ambiguous") ambiguous++;
    const assetIds = link?.state === "linked" ? link.matches.map((a) => a.id) : [];
    const key = f.vulnId.startsWith("CVE-") ? f.vulnId : `EASM-${f.vulnId}`;
    const lobN = eaLobs().find((l) => l.id === lob)?.name ?? "Unassigned";
    const i = vulns.findIndex((v) => v.cve === key && v.lob === lobN);
    if (i >= 0) { const v = vulns[i]; vulns[i] = { ...v, assetIds: [...new Set([...v.assetIds, ...assetIds])], findingsCount: v.findingsCount + 1, lastSeen: at, tags: [...new Set([...v.tags, "easm"])] }; updated++; continue; }
    const v: Vulnerability = { id: uid("uv"), cve: key, title: f.name, description: `${f.category} on ${f.ip}${f.port ? ":" + f.port : ""}${h?.hostname ? ` (${h.hostname})` : ""}. Found by external attack surface scanning.`, vendor: "", product: "",
      cvss: f.cvss, impact: Math.min(6, f.cvss * 0.6), epss: f.epss, kev: f.kev, exploitMaturity: f.exploit ?? "Unproven", cwe: f.cwe ?? "", severity: SEV_TO_CONSOLE[f.severity], sources: [], assetIds, findingsCount: 1,
      firstSeen: f.firstSeen, lastSeen: at, status: "open", solutionStatus: f.remediation ? "solution_available" : "solution_not_available", fix: f.remediation, ticketIds: [], lob: lobN, tags: ["easm", "external"] };
    vulns.unshift(v); created++;
  }
  vulnsSlice.set(vulns);
  findingsSlice.set((l) => l.map((f) => (items.some((x) => x.id === f.id) ? { ...f, pushedAt: at } : f)));
  vmPushSlice.set((l) => [{ id: uid("vp"), at, by: currentUser(), findingIds: items.map((f) => f.id), created, updated, mode: "demo", detail: `${created} new, ${updated} merged by CVE within the LOB${ambiguous ? `; ${ambiguous} left unlinked because the IP matches several assets in that LOB` : ""}` }, ...l]);
  logEa("Pushed to vulnerability module", `${items.length} finding(s)`);
  return ok(`${created} new and ${updated} updated in Vulnerabilities${ambiguous ? ` · ${ambiguous} not linked (ambiguous IP)` : ""}`);
}

export function setLeakedStatus(ids: string[], status: NonNullable<LeakedCred["status"]>): Outcome {
  leakedSlice.set((l) => l.map((x) => (ids.includes(x.id) ? { ...x, status } : x)));
  return ok(`${ids.length} credential${ids.length === 1 ? "" : "s"} marked ${status}`);
}
export async function importLeaked(text: string): Promise<Outcome> {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const recs = lines.map((l) => l.split(/[,;:\t]/)[0].trim()).filter((a) => /@/.test(a));
  if (!recs.length) return fail("No e-mail accounts found. One account per line; anything after the first comma or colon is ignored (passwords are never stored).");
  if (isRemote()) { const r = await easmFetch<{ imported?: number }>("/leaked/import", { method: "POST", body: { csv: recs.join("\n") } }); if (!r.ok) return fail(r.error ?? "Import failed"); reload("leaked"); return ok(`${r.data?.imported ?? recs.length} account(s) imported`); }
  const now = new Date().toISOString();
  leakedSlice.set((l) => [...recs.filter((a) => !l.some((x) => x.account === a)).map((a): LeakedCred => ({ id: uid("lc"), account: a, domain: a.split("@")[1], source: "Manual import", breachDate: now.slice(0, 10), firstSeen: now, status: "new", privileged: /admin|root|svc|devops|noc/.test(a), exposure: "unknown" })), ...l]);
  return ok(`${recs.length} account(s) imported — passwords were discarded`);
}
export function setCloudSanctioned(id: string, sanctioned: boolean): Outcome {
  cloudSlice.set((l) => l.map((c) => (c.id === id ? { ...c, sanctioned } : c)));
  return ok(sanctioned ? "Marked sanctioned — moved out of shadow IT" : "Marked unsanctioned");
}
export function setPathStatus(id: string, status: AttackPath["status"]): Outcome {
  pathsSlice.set((l) => l.map((p) => (p.id === id ? { ...p, status } : p)));
  return ok(`Attack path ${status}`);
}

/* ---------------------------------------------------------------- validation campaigns (server: /pentest) */
export async function createCampaign(c: { name: string; technique: string; target: string; mode: Campaign["mode"]; timeoutMinutes: number }): Promise<Outcome<string>> {
  if (!c.name.trim()) return fail("Name the campaign");
  if (isRemote()) { const r = await easmFetch<{ id: number }>("/pentest", { method: "POST", body: { name: c.name, technique: c.technique, target: c.target, mode: c.mode, region: "auto", timeout_minutes: c.timeoutMinutes } }); if (!r.ok) return fail(r.error ?? "Could not create"); reload("campaigns"); return ok("Campaign created", String(r.data?.id ?? "")); }
  const t = TECHNIQUES.find((x) => x.key === c.technique);
  if (!t) return fail("Unknown technique");
  const id = uid("cp");
  campaignsSlice.set((l) => [{ id, name: c.name, technique: c.technique, target: c.target, mode: c.mode, region: "auto", timeoutMinutes: c.timeoutMinutes, status: "ready", progress: 0, stepIndex: -1, steps: t.steps.map((s) => ({ label: s, status: "pending" })), findings: 0, createdAt: new Date().toISOString() }, ...l]);
  logEa("Created validation campaign", c.name);
  return ok("Campaign created", id);
}
const timers = new Map<string, ReturnType<typeof setInterval>>();
export async function runCampaign(id: string): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/pentest/${encodeURIComponent(id)}/run`, { method: "POST" }); if (!r.ok) return fail(r.error ?? "Could not start"); reload("campaigns"); return ok("Campaign started on the server"); }
  const c = campaignsSlice.get().find((x) => x.id === id);
  if (!c) return fail("Campaign not found");
  const advance = () => campaignsSlice.set((l) => l.map((x) => {
    if (x.id !== id || x.status !== "running") return x;
    const i = x.steps.findIndex((s) => s.status !== "done");
    if (i === -1) { clearInterval(timers.get(id)); timers.delete(id); return { ...x, status: "completed", progress: 100, stepIndex: x.steps.length - 1 }; }
    const steps = x.steps.map((s, k) => (k === i ? { ...s, status: (s.status === "running" ? "done" : "running") as "done" | "running", note: s.status === "running" ? "Evidence recorded" : undefined } : s));
    const done = steps.filter((s) => s.status === "done").length;
    const nextIdx = steps.findIndex((s) => s.status !== "done");
    return { ...x, steps, stepIndex: nextIdx === -1 ? x.steps.length - 1 : nextIdx, progress: Math.round((done / steps.length) * 100), findings: x.findings + (steps[i].status === "done" && i === steps.length - 2 ? 2 : 0), status: nextIdx === -1 ? "completed" : "running" };
  }));
  campaignsSlice.set((l) => l.map((x) => (x.id === id ? { ...x, status: "running", lastRunAt: new Date().toISOString(), progress: x.status === "completed" ? 0 : x.progress, steps: x.status === "completed" ? x.steps.map((s) => ({ ...s, status: "pending" as const, note: undefined })) : x.steps } : x)));
  clearInterval(timers.get(id));
  if (c.mode === "Fully Automated") timers.set(id, setInterval(advance, 1500)); else advance();
  logEa("Ran validation campaign", c.name);
  return ok(c.mode === "Fully Automated" ? "Campaign running" : "Step started — run the next step when ready");
}
export async function stepCampaign(id: string): Promise<Outcome> {
  if (isRemote()) return runCampaign(id);
  campaignsSlice.set((l) => l.map((x) => {
    if (x.id !== id) return x;
    const i = x.steps.findIndex((s) => s.status !== "done");
    if (i === -1) return { ...x, status: "completed", progress: 100 };
    const steps = x.steps.map((s, k) => (k === i ? { ...s, status: "done" as const, note: "Evidence recorded" } : k === i + 1 ? { ...s, status: "running" as const } : s));
    const done = steps.filter((s) => s.status === "done").length;
    return { ...x, steps, stepIndex: Math.min(i + 1, steps.length - 1), progress: Math.round((done / steps.length) * 100), status: done === steps.length ? "completed" : "running" };
  }));
  return ok("Step completed");
}
export async function stopCampaign(id: string): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/pentest/${encodeURIComponent(id)}/stop`, { method: "POST" }); if (!r.ok) return fail(r.error ?? "Could not stop"); reload("campaigns"); return ok("Stop requested"); }
  clearInterval(timers.get(id)); timers.delete(id);
  campaignsSlice.set((l) => l.map((x) => (x.id === id ? { ...x, status: "stopped", steps: x.steps.map((s) => (s.status === "running" ? { ...s, status: "blocked" as const, note: "Stopped by user" } : s)) } : x)));
  return ok("Campaign stopped");
}
export async function deleteCampaign(id: string): Promise<Outcome> {
  if (isRemote()) { const r = await easmFetch(`/pentest/${encodeURIComponent(id)}`, { method: "DELETE" }); if (!r.ok) return fail(r.error ?? "Delete failed"); reload("campaigns"); return ok("Campaign deleted"); }
  clearInterval(timers.get(id)); timers.delete(id);
  campaignsSlice.set((l) => l.filter((x) => x.id !== id));
  return ok("Campaign deleted");
}

/* ---------------------------------------------------------------- reports */
export async function runReport(r: ReportDef, send: boolean): Promise<Outcome> {
  const at = new Date().toISOString();
  if (isRemote() && send) {
    const res = await easmFetch<{ ok?: boolean; detail?: string }>("/report/send", { method: "POST", body: { hours: r.kind === "delta" ? 168 : 720 } });
    if (!res.ok) { reportRunsSlice.set((l) => [{ id: uid("rr"), reportId: r.id, at, by: currentUser(), status: "failed", pages: 0, detail: res.error ?? "failed" }, ...l]); return fail(res.error ?? "Send failed"); }
  }
  if (send && !r.recipients.length) return fail("Add at least one recipient to send this report");
  reportRunsSlice.set((l) => [{ id: uid("rr"), reportId: r.id, at, by: currentUser(), status: send ? "sent" : "ready", pages: r.kind === "executive" ? 6 : 14, detail: send ? `Sent to ${r.recipients.join(", ")}` : "Generated — open it to print or save as PDF" }, ...l]);
  reportsSlice.set((l) => l.map((x) => (x.id === r.id ? { ...x, lastRun: at } : x)));
  return ok(send ? `Report sent to ${r.recipients.length} recipient(s)` : "Report generated");
}
