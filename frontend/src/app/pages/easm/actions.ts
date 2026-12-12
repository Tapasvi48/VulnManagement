/**
 * Actions that work in both modes: demo (slices) and connected (real /api/easm routes, then reload the list).
 * Every action resolves to { ok, message } so pages can toast the real outcome.
 */
import { uid } from "../../data/store";
import {
  targetsSlice, scansSlice, findingsSlice, alertsSlice, changesSlice, hostsSlice, portsSlice, takeoversSlice, candidatesSlice, channelsSlice, baselineSlice, nodesSlice, settingsSlice,
  webSlice, certsSlice, failuresSlice, easmFetch, isRemote, loadRemote, logEa, parseScope, scopeOverlap, startDemoScan, asnPrefixes, SEV_RANK,
  type EaTarget, type Triage, type ScanMode, type EaChannel, type Attribution, type EaTakeover, type CollKey,
} from "../../data/easm";

export interface Outcome<T = unknown> { ok: boolean; message: string; data?: T }
const ok = <T,>(message: string, data?: T): Outcome<T> => ({ ok: true, message, data });
const fail = (message: string): Outcome<never> => ({ ok: false, message });
const reload = (...ks: CollKey[]) => ks.forEach((k) => void loadRemote(k));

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
  return { id: uid("tg"), label: inp.label || inp.value, kind, value: parseScope(inp.value).normalized, owner: inp.owner, lob: inp.lob, tags: inp.tags, enabled: true, scheduleMinutes: inp.scheduleMinutes, maxIps: inp.maxIps, profile: inp.profile, surface: inp.surface, scannerId: inp.scannerId || undefined, note: inp.note, createdAt: new Date().toISOString(), createdBy: "tapasvi@telecomsec.io", scopeSize: Math.max(1, size) };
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
  baselineSlice.set({ at: new Date().toISOString(), by: "tapasvi@telecomsec.io" });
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
  if (isRemote()) { const r = await easmFetch(`/attribution/candidates/${encodeURIComponent(id)}`, { method: "POST", body: { status } }); if (!r.ok) return fail(r.error ?? "Failed"); }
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
