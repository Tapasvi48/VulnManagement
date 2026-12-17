/**
 * Live adapter for the EASM server (edr-automate/easm, FastAPI, every route under /api/easm).
 *
 * Auth: the server accepts `Authorization: Bearer <EASM_API_TOKEN>` or its own session cookie (`easm_session`, with the
 * CSRF double-submit header `X-CSRF-Token` = `easm_csrf` cookie on writes). The token is kept in memory for this tab only.
 * The server has no CORS middleware: the console must reach it on the same origin (reverse proxy `/api/easm`) or through a
 * proxy that adds CORS headers. A blocked request is reported with that hint.
 *
 * The row interfaces below are typed from server.py / db.py (column names as the server returns them). Mappers turn them
 * into the console's EASM types (data/easm.ts), so pages never see server shapes.
 */
import { createSlice } from "../data/store";
import { trackRequest } from "../data/platform";
import {
  PHASES, CATEGORIES, SEVS, hostIdFor,
  type EaSev, type Category, type Triage, type TargetKind, type ScanProfile, type ScanMode, type Attribution, type Grade, type ChangeKind,
  type EaTarget, type EaHost, type EaPort, type EaWeb, type EaCert, type EaFinding, type EaChange, type EaAlert, type EaScan, type ScannerNode,
  type EaTakeover, type EaSubdomain, type EaDomain, type LeakedCred, type EaIdentity, type ReconEvent, type AttributionCandidate, type EngineFailure,
  type Campaign, type EaTicket,
} from "../data/easm";

/* ---------------------------------------------------------------- connection */
export interface EasmConn { baseUrl: string; timeoutSec: number; lastCheck?: { at: string; ok: boolean; detail: string; user?: string; role?: string; version?: string }; lastSync?: string }
export const easmConnSlice = createSlice<EasmConn>("easm3.conn", () => ({ baseUrl: "", timeoutSec: 15 }), { live: "shared" });
/** Console live mode without an EASM server: the user may look at sample data for this session only. */
export const easmSampleSlice = createSlice<boolean>("easm3.sample", () => false, { persist: false, live: "shared" });
let easmToken = "";
export function setEasmToken(t: string) { easmToken = t.trim(); }
export const hasEasmToken = () => !!easmToken;
export const easmBase = () => easmConnSlice.get().baseUrl.trim().replace(/\/+$/, "");
export const isRemote = () => !!easmBase();

function cookie(name: string) {
  try { return document.cookie.split("; ").find((c) => c.startsWith(name + "="))?.slice(name.length + 1) ?? ""; } catch { return ""; }
}
export interface EaResult<T = unknown> { ok: boolean; status: number; data?: T; error?: string; ms?: number }
export async function easmFetch<T = unknown>(path: string, init: { method?: string; body?: unknown; raw?: boolean } = {}): Promise<EaResult<T>> {
  const base = easmBase();
  if (!base) return { ok: false, status: 0, error: "No EASM server is connected" };
  if (!/^https?:\/\/[^\s/]+/i.test(base)) return { ok: false, status: 0, error: `"${base}" is not an http(s) URL` };
  const { timeoutSec } = easmConnSlice.get();
  const ctrl = new AbortController();
  const started = Date.now();
  const timer = setTimeout(() => ctrl.abort(), Math.max(1, timeoutSec) * 1000);
  const method = init.method ?? "GET";
  const done = trackRequest(); // the shell's loading bar
  try {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    if (easmToken) headers.Authorization = `Bearer ${easmToken}`;
    else if (method !== "GET") { const csrf = cookie("easm_csrf"); if (csrf) headers["X-CSRF-Token"] = csrf; }
    const res = await fetch(base + "/api/easm" + path, { method, headers, body: init.body !== undefined ? JSON.stringify(init.body) : undefined, signal: ctrl.signal, credentials: "include" });
    const text = await res.text();
    let data: unknown;
    try { data = text ? JSON.parse(text) : undefined; } catch { data = text; }
    const ms = Date.now() - started;
    if (!res.ok) {
      const d = data && typeof data === "object" && "detail" in (data as object) ? (data as { detail: unknown }).detail : data;
      const msg = res.status === 401 ? "Not signed in: add an API token (EASM_API_TOKEN) or sign in to the EASM server in this browser" : res.status === 403 ? "Your EASM role cannot do this (admin needed)" : typeof d === "string" ? d.slice(0, 300) : JSON.stringify(d ?? res.statusText).slice(0, 300);
      return { ok: false, status: res.status, data: data as T, ms, error: `HTTP ${res.status} from /api/easm${path}: ${msg}` };
    }
    return { ok: true, status: res.status, data: data as T, ms };
  } catch (e) {
    const aborted = e instanceof DOMException && e.name === "AbortError";
    return { ok: false, status: 0, ms: Date.now() - started, error: aborted ? `Timed out after ${timeoutSec}s waiting for ${base}/api/easm${path}` : `${e instanceof Error ? e.message : String(e)} (${base}/api/easm${path}). Check the URL, that the server is running, and that it is reachable from this origin (same-origin proxy or CORS).` };
  } finally { clearTimeout(timer); done(); }
}

/* ---------------------------------------------------------------- server rows (typed from server.py / db.py) */
export interface SrvHealth { ok?: boolean; status?: string; version?: string; db?: string }
export interface SrvMe { user?: { email?: string; name?: string; role?: "admin" | "viewer" }; email?: string; role?: string; hidden_modules?: string[]; scan_mode?: string }
export interface Paged<T> { rows: T[]; total?: number; page?: number; size?: number }
export interface SrvTarget { id: number; label: string; kind: string; value: string; owner: string; tags: string; authorized: number; enabled: number; schedule_minutes: number; max_ips: number; surface: string; profile: string; note: string; created_at: string; last_scan_at?: string; last_scan_id?: number; lob?: string; created_by?: string; scanner_id?: number | null; scope_size?: number; last_scan_status?: string; last_scan_finished?: string }
export interface SrvHost { ip: string; target_id: number; hostname: string; os_guess: string; up: number; first_seen: string; last_seen: string; open_ports: number; risk: number; asn: string; asn_holder: string; netname: string; country: string; org: string; watched: number; owner?: string; lob?: string; attribution?: string; cdn?: string; tags?: string | string[]; vulns?: number; vulns_critical?: number; vulns_high?: number; critical_ports?: number; new_ports_7d?: number; last_change_at?: string; vt?: { malicious?: number; suspicious?: number; harmless?: number; undetected?: number; at?: string } }
export interface SrvPort { ip: string; port: number; proto: string; service: string; product: string; version: string; extrainfo: string; state: string; tls: string | Record<string, unknown> | null; http: string | Record<string, unknown> | null; risk: number; baselined: number; first_seen: string; last_seen: string; source?: string; hostname?: string }
export interface SrvWeb { ip: string; port: number; scheme: string; url: string; status: number; title: string; server: string; tech: string | string[]; headers: string | Record<string, string> | string[]; missing_headers: string | string[]; tls_grade: string; cdn: string; waf: string; screenshot?: string; first_seen: string; last_seen: string; hostname?: string }
export interface SrvVuln { id: number; ip: string; port: number | null; vuln_id: string; name: string; severity: string; cvss: number | null; source: string; info: string | Record<string, unknown>; status: string; baselined: number; first_seen: string; last_seen: string; category: string; kev: number; epss: number | null; remediation: string; ticket_key?: string; ticket_url?: string; ticket_status?: string; remark?: string }
export interface SrvChange { id: number; at: string; ip: string; port: number | null; kind: string; severity: string; detail: string; scan_id: number; acknowledged: number; remark?: string }
export interface SrvAlert { id: number; at: string; kind: string; severity: string; ip: string; port: number | null; title: string; detail: string; status: string; change_id?: number; acked_at?: string; remark?: string; delivery?: { channel: string; status: string; detail: string }[] }
export interface SrvScanRun { id: number; target_id: number | null; scope: string; kind: string; profile: string; status: string; started_at: string; finished_at: string | null; ips_total: number; ips_up: number; ports_found: number; vulns_found: number; changes: number; tool: string; message: string; trigger: string; policy?: string }
export interface SrvScanJob { job_id: number; scan_id?: number; target?: string; scope?: string; running: boolean; phase?: string; total?: number; done?: number; message?: string; started_at?: string; found_ports?: number; found_vulns?: number }
export interface SrvScanStatus { runs?: SrvScanRun[]; jobs?: SrvScanJob[] }
export interface SrvNode { id: number; name: string; token_hint: string; created_at: string; created_by: string; last_seen_at: string | null; last_ip: string | null; version: string | null; status: string; note: string; tools?: string; hostname?: string; queued?: number }
export interface SrvTakeover { id: number; target_id: number; host: string; cname: string; service: string; severity: string; status: string; confidence: string; state: string; evidence: string | Record<string, unknown>; first_seen: string; last_seen: string }
export interface SrvSubdomain { target_id: number; host: string; ips: string; source: string; first_seen: string; last_seen: string; attribution?: string }
export interface SrvDomain { domain?: string; value?: string; host?: string; target_id?: number; registrar?: string; created?: string; expires?: string; domain_expiry?: string; nameservers?: string | string[]; dnssec?: number | boolean; lob?: string }
export interface SrvLeaked { id: number; account: string; domain: string; source: string; breach_date: string; first_seen: string }
export interface SrvIdentity { name: string; type: string; source: string; first_seen: string; last_seen?: string }
export interface SrvRecon { target_id: number; seed: string; type: string; data: string; host: string; module: string; evidence: string; tags: string; detail: string; first_seen?: string }
export interface SrvCandidate { id: number; seed_id: number; kind: string; value: string; score: number; confidence: string; reasons: string | string[]; status: string; first_seen: string; last_seen: string; reviewed_at?: string; reviewed_by?: string; note?: string }
export interface SrvFailure { id: number; scan_id: number; target_id: number; ip: string; engine: string; error: string; status: string; attempts: number; created_at: string; updated_at: string; scope?: string }
export interface SrvCampaign { id: number; name: string; technique: string; target: string; mode: string; region: string; timeout_minutes: number; status: string; progress: number; step_index: number; steps: string | { label: string; status: string; note?: string }[]; findings: number; created_at: string; updated_at: string; last_run_at?: string }
export interface SrvTicket { id: number; system: string; ref_kind: string; ref_id: string; ticket_key: string; url: string; status: string; title: string; severity: string; auto: number; error?: string; created_at: string; synced_at?: string }

/* ---------------------------------------------------------------- mappers */
const rowsOf = <T,>(d: unknown): T[] => (Array.isArray(d) ? (d as T[]) : d && typeof d === "object" && Array.isArray((d as Paged<T>).rows) ? (d as Paged<T>).rows : []);
const str = (v: unknown, f = "") => (v == null ? f : String(v));
const num = (v: unknown, f = 0) => (v == null || v === "" || Number.isNaN(Number(v)) ? f : Number(v));
const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : str(v).split(",").map((x) => x.trim()).filter(Boolean));
const obj = (v: unknown): Record<string, unknown> => { if (v && typeof v === "object" && !Array.isArray(v)) return v as Record<string, unknown>; try { const o = JSON.parse(str(v) || "{}"); return o && typeof o === "object" ? o : {}; } catch { return {}; } };
const sev = (v: unknown): EaSev => { const s = str(v).toLowerCase(); return (SEVS as string[]).includes(s) ? (s as EaSev) : "info"; };
const iso = (v: unknown) => { const s = str(v); if (!s) return ""; return /[zZ]|[+-]\d\d:?\d\d$/.test(s) ? s : s.replace(" ", "T") + "Z"; };
function cat(v: unknown, vid: string, port?: number | null): Category {
  const c = str(v);
  if ((CATEGORIES as readonly string[]).includes(c)) return c as Category;
  if (/takeover/i.test(c + vid)) return "Subdomain takeover";
  if (/tls|ssl|cipher|cert|crypto/i.test(c + vid)) return "Weak cryptography";
  if (/header/i.test(c + vid)) return "Security headers";
  if (/disclos|exposure|banner|listing|info/i.test(c)) return "Information disclosure";
  if (/telecom|exposed|service/i.test(c) || (port && [23, 3389, 6379, 9200].includes(port))) return "Exposed service/interface";
  if (/^CVE-/i.test(vid) || /outdated|end-of-life|eol/i.test(c)) return "Outdated software";
  return "Misconfiguration";
}
const triage = (s: string, remark?: string): Triage => (/^false/i.test(remark ?? "") ? "false-positive" : (["open", "in-progress", "accepted", "fixed"].includes(s) ? s : s === "closed" ? "fixed" : "open") as Triage);
const grade = (g: unknown): Grade | undefined => (["A+", "A", "B", "C", "D", "F"].includes(str(g)) ? (str(g) as Grade) : undefined);

export const mapTarget = (t: SrvTarget): EaTarget => ({
  id: str(t.id), label: str(t.label || t.value), kind: (str(t.kind) || "ip") as TargetKind, value: str(t.value), owner: str(t.owner), lob: str(t.lob), tags: list(t.tags),
  enabled: !!num(t.enabled, 1), scheduleMinutes: num(t.schedule_minutes), maxIps: num(t.max_ips, 1024), profile: (str(t.profile) || "standard") as ScanProfile, surface: t.surface === "internal" ? "internal" : "external",
  scannerId: t.scanner_id ? str(t.scanner_id) : undefined, note: str(t.note), createdAt: iso(t.created_at), createdBy: str(t.created_by), scopeSize: num(t.scope_size, 1),
  lastScanAt: iso(t.last_scan_finished ?? t.last_scan_at) || undefined, lastScanId: t.last_scan_id ? str(t.last_scan_id) : undefined, lastScanStatus: t.last_scan_status ?? undefined,
  status: num(t.authorized, 1) ? "allowed" : "blocked", blockReason: num(t.authorized, 1) ? undefined : "Not authorised for active scanning on the server", source: "api",
});
export const mapHost = (h: SrvHost): EaHost => ({
  id: hostIdFor(str(h.ip)), ip: str(h.ip), targetId: str(h.target_id), surface: "external", hostname: str(h.hostname), os: str(h.os_guess), up: !!num(h.up, 1), firstSeen: iso(h.first_seen), lastSeen: iso(h.last_seen),
  risk: Math.min(100, num(h.risk)), asn: str(h.asn), asnHolder: str(h.asn_holder), netname: str(h.netname), country: str(h.country), org: str(h.org), cdn: h.cdn || undefined, watched: !!num(h.watched), owner: h.owner || undefined, lob: h.lob || undefined,
  tags: list(h.tags), attribution: (["owned", "third-party", "out-of-scope", "unverified"].includes(str(h.attribution)) ? h.attribution : "owned") as Attribution,
  intel: h.vt ? { vt: { malicious: num(h.vt.malicious), suspicious: num(h.vt.suspicious), harmless: num(h.vt.harmless), undetected: num(h.vt.undetected), at: iso(h.vt.at) } } : {}, role: "",
  testing: h.attribution === "third-party" ? "saas" : h.attribution === "unverified" ? "not-reviewed" : "approved",
});
export const mapPort = (p: SrvPort, i: number): EaPort => {
  const tls = obj(p.tls), http = obj(p.http);
  return { id: `rp-${p.ip}-${p.port}-${p.proto}-${i}`, hostId: hostIdFor(str(p.ip)), ip: str(p.ip), port: num(p.port), proto: (["tcp", "udp", "sctp"].includes(str(p.proto)) ? p.proto : "tcp") as EaPort["proto"], service: str(p.service), product: str(p.product), version: str(p.version),
    state: p.state === "closed" ? "closed" : "open", firstSeen: iso(p.first_seen), lastSeen: iso(p.last_seen), baselined: !!num(p.baselined), risk: Math.min(100, num(p.risk)), tls: Object.keys(tls).length > 0, title: http.title ? str(http.title) : undefined, banner: str(p.extrainfo) || undefined };
};
/** The server keeps certificate facts in ports.tls (tlsx JSON); one certificate per TLS port. */
export const certFromPort = (p: SrvPort, i: number): EaCert | null => {
  const t = obj(p.tls);
  if (!Object.keys(t).length) return null;
  const cn = str(t.subject_cn ?? t.cn ?? t.host ?? p.hostname ?? p.ip);
  const versions = list(t.tls_versions ?? t.versions ?? t.tls_version);
  return { id: `rc-${p.ip}-${p.port}-${i}`, hostId: hostIdFor(str(p.ip)), ip: str(p.ip), port: num(p.port), cn, sans: list(t.subject_an ?? t.sans), issuer: str(t.issuer_cn ?? t.issuer_org ?? t.issuer, "—"),
    notBefore: iso(t.not_before), notAfter: iso(t.not_after) || new Date(Date.now() + 365 * 86400000).toISOString(), grade: grade(t.grade) ?? (versions.some((v) => /1\.0|1\.1/.test(v)) ? "C" : "A"), protocols: versions,
    keyAlg: str(t.key_alg ?? t.public_key_algorithm, "—"), sigAlg: str(t.sig_alg ?? t.signature_algorithm, "—"), selfSigned: !!t.self_signed, weakCiphers: list(t.weak_ciphers), serial: str(t.serial, "—") };
};
export const mapWeb = (w: SrvWeb, i: number): EaWeb => {
  const hdr = w.headers && typeof w.headers === "object" && !Array.isArray(w.headers) ? Object.keys(w.headers) : list(w.headers);
  return { id: `rw-${w.ip}-${w.port}-${i}`, hostId: hostIdFor(str(w.ip)), ip: str(w.ip), port: num(w.port), scheme: w.scheme === "http" ? "http" : "https", url: str(w.url), status: num(w.status), title: str(w.title), server: str(w.server),
    tech: list(w.tech), headers: hdr, missingHeaders: list(w.missing_headers), tlsGrade: grade(w.tls_grade), cdn: w.cdn || undefined, waf: w.waf || undefined, shot: i % 6, firstSeen: iso(w.first_seen), lastSeen: iso(w.last_seen), pages: [],
    login: /sign in|log ?in|login/i.test(str(w.title)) };
};
export const mapVuln = (v: SrvVuln): EaFinding => {
  const info = obj(v.info); const vid = str(v.vuln_id);
  const engines = list(str(v.source).replace(/[+ ]/g, ","));
  return { id: str(v.id), hostId: hostIdFor(str(v.ip)), ip: str(v.ip), port: v.port ?? undefined, vulnId: vid, name: str(v.name || vid), severity: sev(v.severity), cvss: num(v.cvss), epss: num(v.epss), kev: !!num(v.kev),
    category: cat(v.category, vid, v.port), engines, verdict: /internetdb|passive|shodan/i.test(str(v.source)) ? "Passive" : "Active", status: triage(str(v.status), v.remark), baselined: !!num(v.baselined),
    firstSeen: iso(v.first_seen), lastSeen: iso(v.last_seen), evidence: { matched: str(info.matched_at ?? info.url ?? `${v.ip}:${v.port ?? ""}`), output: str(info.output ?? info.extracted ?? (typeof v.info === "string" ? v.info : JSON.stringify(info))).slice(0, 4000), request: info.request ? str(info.request) : undefined, response: info.response ? str(info.response) : undefined },
    remediation: str(v.remediation), remark: v.remark || undefined, ticketId: v.ticket_key || undefined, telco: /telecom/i.test(str(v.category)) ? vid : undefined, references: vid.startsWith("CVE-") ? [`https://nvd.nist.gov/vuln/detail/${vid}`] : [],
    exploit: num(v.kev) ? "Weaponized" : num(v.epss) >= 0.1 ? "PoC" : "Unproven", validation: /^false/i.test(v.remark ?? "") ? "false-positive" : num(v.kev) ? "validated" : /internetdb|passive/i.test(str(v.source)) ? "unvalidated" : "likely" };
};
const CHANGE_KINDS: ChangeKind[] = ["new_port", "closed_port", "service_change", "new_host", "host_down", "new_vuln", "fixed_vuln", "cert_expiry", "new_subdomain", "new_cert"];
const kind = (k: unknown): ChangeKind => (CHANGE_KINDS.includes(str(k) as ChangeKind) ? (str(k) as ChangeKind) : /vuln/.test(str(k)) ? "new_vuln" : /host/.test(str(k)) ? "new_host" : /sub/.test(str(k)) ? "new_subdomain" : /cert/.test(str(k)) ? "cert_expiry" : "new_port");
export const mapChange = (c: SrvChange): EaChange => ({ id: str(c.id), at: iso(c.at), hostId: c.ip ? hostIdFor(str(c.ip)) : undefined, ip: str(c.ip, "—"), port: c.port ?? undefined, kind: kind(c.kind), severity: sev(c.severity), detail: str(c.detail), scanId: str(c.scan_id), acknowledged: !!num(c.acknowledged) });
export const mapAlert = (a: SrvAlert): EaAlert => ({ id: str(a.id), at: iso(a.at), kind: kind(a.kind), severity: sev(a.severity), hostId: a.ip ? hostIdFor(str(a.ip)) : undefined, ip: str(a.ip, "—"), port: a.port ?? undefined, title: str(a.title), detail: str(a.detail),
  status: (["open", "ack", "closed"].includes(str(a.status)) ? a.status : "open") as EaAlert["status"], changeId: a.change_id ? str(a.change_id) : undefined, ackedAt: iso(a.acked_at) || undefined, remark: a.remark || undefined,
  delivery: (a.delivery ?? []).map((d) => ({ channel: str(d.channel), status: (["sent", "failed", "skipped"].includes(str(d.status)) ? d.status : "sent") as "sent", detail: str(d.detail) })) });
const scanStatus = (s: string): EaScan["status"] => (["running", "completed", "failed", "cancelled", "queued"].includes(s) ? (s as EaScan["status"]) : /done|finish|ok/.test(s) ? "completed" : /error/.test(s) ? "failed" : "completed");
export function mapScans(d: SrvScanStatus | SrvScanRun[] | undefined): EaScan[] {
  const o = (Array.isArray(d) ? { runs: d } : d ?? {}) as SrvScanStatus;
  const fromRun = (s: Partial<SrvScanRun> & { id: number | string }): EaScan => ({
    id: str(s.id), num: num(s.id), targetId: s.target_id ? str(s.target_id) : undefined, scope: str(s.scope), mode: (["passive", "fast", "full", "nessus", "openvas"].includes(str(s.kind)) ? s.kind : "full") as ScanMode, deep: /deep|openvas|nessus/.test(str(s.tool)),
    policy: s.policy === "weekly" ? "weekly" : "ondemand", trigger: (["manual", "schedule", "seed-added", "weekly", "remote"].includes(str(s.trigger)) ? s.trigger : "manual") as EaScan["trigger"],
    status: scanStatus(str(s.status)), startedAt: iso(s.started_at), finishedAt: iso(s.finished_at) || undefined, progress: s.finished_at ? 100 : 50,
    phases: PHASES.map((p) => ({ key: p.key, label: p.label, status: s.finished_at ? "done" : "pending", engines: p.engines })), ipsTotal: num(s.ips_total), ipsUp: num(s.ips_up), portsFound: num(s.ports_found), vulnsFound: num(s.vulns_found), changes: num(s.changes),
    nodeId: "local", message: str(s.message), skipped: [], logs: [], artifacts: [] });
  const live = (o.jobs ?? []).filter((j) => j.running).map((j): EaScan => {
    const total = num(j.total, 1), done = num(j.done);
    const idx = Math.max(0, PHASES.findIndex((p) => str(j.phase).toLowerCase().includes(p.key.slice(0, 4))));
    return { ...fromRun({ id: j.scan_id ?? j.job_id, scope: j.target ?? j.scope, status: "running", started_at: j.started_at }), id: `job-${j.job_id}`, status: "running", progress: Math.round((done / Math.max(1, total)) * 100), message: str(j.message || j.phase),
      phases: PHASES.map((p, i) => ({ key: p.key, label: p.label, engines: p.engines, status: i < idx ? "done" : i === idx ? "running" : "pending" })), portsFound: num(j.found_ports), vulnsFound: num(j.found_vulns) };
  });
  return [...(o.runs ?? []).map(fromRun), ...live];
}
export const mapNode = (n: SrvNode): ScannerNode => ({ id: str(n.id), name: str(n.name), status: (["online", "busy", "offline"].includes(str(n.status)) ? n.status : "offline") as ScannerNode["status"], version: str(n.version, "—"), lastSeen: iso(n.last_seen_at) || undefined, lastIp: n.last_ip ?? undefined,
  tokenHint: str(n.token_hint, "—"), createdAt: iso(n.created_at), createdBy: str(n.created_by), queue: num(n.queued), site: str(n.hostname || n.note), note: str(n.note), os: "—", cpu: 0, maxConcurrent: 1 });
export const mapTakeover = (t: SrvTakeover): EaTakeover => ({ id: str(t.id), host: str(t.host), cname: str(t.cname), service: str(t.service), severity: sev(t.severity), fingerprint: /confirm|vulnerable/.test(str(t.status)) ? "confirmed" : /likely/.test(str(t.status)) ? "likely" : "dns-only",
  confidence: (["high", "medium", "low"].includes(str(t.confidence)) ? t.confidence : "low") as EaTakeover["confidence"], state: (["open", "acknowledged", "resolved", "ignored"].includes(str(t.state)) ? t.state : "open") as EaTakeover["state"],
  evidence: typeof t.evidence === "string" ? t.evidence : JSON.stringify(t.evidence ?? ""), firstSeen: iso(t.first_seen), lastSeen: iso(t.last_seen) });
export const mapSubdomain = (s: SrvSubdomain, i: number): EaSubdomain => ({ id: `rs-${i}`, host: str(s.host), domainId: str(s.target_id), ips: list(s.ips), source: list(s.source), firstSeen: iso(s.first_seen), lastSeen: iso(s.last_seen),
  attribution: (["owned", "third-party", "out-of-scope", "unverified"].includes(str(s.attribution)) ? s.attribution : "owned") as Attribution, live: list(s.ips).length > 0, testing: "approved" });
export const mapDomain = (x: SrvDomain, i: number): EaDomain => ({ id: `rd-${i}`, domain: str(x.domain || x.value || x.host), targetId: x.target_id ? str(x.target_id) : undefined, registrar: str(x.registrar, "—"), created: iso(x.created), expires: iso(x.expires || x.domain_expiry), nameservers: list(x.nameservers), status: [], dnssec: !!x.dnssec, lob: str(x.lob) });
export const mapLeaked = (l: SrvLeaked): LeakedCred => ({ id: str(l.id), account: str(l.account), domain: str(l.domain), source: str(l.source), breachDate: str(l.breach_date), firstSeen: iso(l.first_seen), status: "new", privileged: /admin|root|svc|devops|noc/i.test(str(l.account)), exposure: "unknown" });
export const mapIdentity = (x: SrvIdentity, i: number): EaIdentity => ({ id: `ri-${i}`, value: str(x.name), type: /mail/i.test(str(x.type)) || str(x.name).includes("@") ? "email" : "account", source: str(x.source), context: str(x.type), privileged: /admin|root|postmaster|security|devops|noc/i.test(str(x.name)), firstSeen: iso(x.first_seen), domain: str(x.name).split("@")[1] ?? "" });
const RECON_TYPES = ["CODE_REPOSITORY", "STORAGE_BUCKET", "SOCIAL", "MOBILE_APP", "AZURE_TENANT", "EMAIL_ADDRESS", "DNS_NAME_SISTER"];
export const mapRecon = (e: SrvRecon, i: number): ReconEvent => ({ id: `rr-${i}`, type: (RECON_TYPES.includes(str(e.type)) ? e.type : "DNS_NAME_SISTER") as ReconEvent["type"], value: str(e.data || e.host), source: `bbot:${str(e.module)}`, at: iso(e.first_seen), note: str(e.detail || e.evidence) });
export const mapCandidate = (c: SrvCandidate): AttributionCandidate => ({ id: str(c.id), kind: (["domain", "ip", "netblock", "subdomain"].includes(str(c.kind)) ? c.kind : "domain") as AttributionCandidate["kind"], value: str(c.value), reason: list(c.reasons).join("; "), signals: list(c.reasons),
  confidence: Math.round(num(c.score) <= 1 ? num(c.score) * 100 : num(c.score)), seed: str(c.seed_id), status: (["pending", "accepted", "rejected"].includes(str(c.status)) ? c.status : "pending") as AttributionCandidate["status"], proposedAt: iso(c.first_seen) });
export const mapFailure = (f: SrvFailure): EngineFailure => ({ id: str(f.id), scanId: str(f.scan_id), targetId: str(f.target_id), ip: str(f.ip), engine: str(f.engine), error: str(f.error), status: (["failed", "retrying", "resolved"].includes(str(f.status)) ? f.status : "failed") as EngineFailure["status"], attempts: num(f.attempts), at: iso(f.updated_at || f.created_at) });
export const mapCampaign = (c: SrvCampaign): Campaign => {
  const steps = Array.isArray(c.steps) ? c.steps : (() => { try { return JSON.parse(str(c.steps) || "[]"); } catch { return []; } })() as { label: string; status: string; note?: string }[] | string[];
  return { id: str(c.id), name: str(c.name), technique: str(c.technique), target: str(c.target), mode: c.mode === "Step-by-step" ? "Step-by-step" : "Fully Automated", region: str(c.region, "auto"), timeoutMinutes: num(c.timeout_minutes, 60),
    status: (["ready", "running", "completed", "stopped"].includes(str(c.status)) ? c.status : "ready") as Campaign["status"], progress: num(c.progress), stepIndex: num(c.step_index, -1),
    steps: steps.map((s) => (typeof s === "string" ? { label: s, status: "pending" as const } : { label: str(s.label), status: (["pending", "done", "blocked", "running"].includes(s.status) ? s.status : "pending") as "pending", note: s.note })), findings: num(c.findings), createdAt: iso(c.created_at), lastRunAt: iso(c.last_run_at) || undefined };
};
export const mapTicket = (t: SrvTicket): EaTicket => ({ id: str(t.id), system: t.system === "servicenow" ? "servicenow" : "jira", key: str(t.ticket_key), url: str(t.url), refKind: (["finding", "takeover", "host"].includes(t.ref_kind) ? t.ref_kind : "finding") as EaTicket["refKind"], refId: str(t.ref_id), title: str(t.title), severity: sev(t.severity),
  status: (/progress/i.test(t.status) ? "In Progress" : /resolv|done/i.test(t.status) ? "Resolved" : /clos/i.test(t.status) ? "Closed" : "Open"), createdAt: iso(t.created_at), syncedAt: iso(t.synced_at), auto: !!num(t.auto), error: t.error || undefined });

/* ---------------------------------------------------------------- collections */
type Coll<T> = { path: string; map: (d: unknown) => T[] };
const C = <S, T>(path: string, f: (row: S, i: number) => T | null): Coll<T> => ({ path, map: (d) => rowsOf<S>(d).map(f).filter((x): x is T => x !== null) });
export const REMOTE = {
  targets: C<SrvTarget, EaTarget>("/targets", mapTarget),
  hosts: C<SrvHost, EaHost>("/hosts?size=5000", mapHost),
  ports: C<SrvPort, EaPort>("/ports?state=open&size=10000", mapPort),
  certs: C<SrvPort, EaCert>("/ports?state=open&size=10000", certFromPort),
  web: C<SrvWeb, EaWeb>("/web?size=5000", mapWeb),
  findings: C<SrvVuln, EaFinding>("/vulns?status=all&size=10000", mapVuln),
  changes: C<SrvChange, EaChange>("/changes?size=2000", mapChange),
  alerts: C<SrvAlert, EaAlert>("/alerts?size=2000", mapAlert),
  scans: { path: "/scan/status", map: (d: unknown) => mapScans(d as SrvScanStatus) } as Coll<EaScan>,
  nodes: C<SrvNode, ScannerNode>("/nodes", mapNode),
  takeovers: C<SrvTakeover, EaTakeover>("/takeovers", mapTakeover),
  subdomains: C<SrvSubdomain, EaSubdomain>("/subdomains", mapSubdomain),
  domains: C<SrvDomain, EaDomain>("/domains", mapDomain),
  leaked: C<SrvLeaked, LeakedCred>("/leaked?size=2000", mapLeaked),
  identities: C<SrvIdentity, EaIdentity>("/identities", mapIdentity),
  recon: C<SrvRecon, ReconEvent>("/recon/events?size=1000", mapRecon),
  candidates: C<SrvCandidate, AttributionCandidate>("/attribution/candidates", mapCandidate),
  failures: C<SrvFailure, EngineFailure>("/scan/engine-failures", mapFailure),
  campaigns: C<SrvCampaign, Campaign>("/pentest", mapCampaign),
  tickets: C<SrvTicket, EaTicket>("/tickets", mapTicket),
};
export type RemoteKey = keyof typeof REMOTE;
export type RemoteRow<K extends RemoteKey> = ReturnType<(typeof REMOTE)[K]["map"]>[number];
export interface RemoteState { rows?: unknown[]; error?: string; loading?: boolean; at?: string; base?: string }
export const remoteSlice = createSlice<Record<string, RemoteState>>("easm3.remote", () => ({}), { persist: false, live: "shared" });
const inflight = new Map<string, Promise<void>>();
export function loadRemote(k: RemoteKey): Promise<void> {
  const cur = inflight.get(k);
  if (cur) return cur;
  const base = easmBase();
  remoteSlice.set((s) => ({ ...s, [k]: { ...s[k], loading: true, base } }));
  const p = (async () => {
    const res = await easmFetch(REMOTE[k].path);
    let rows: unknown[] | undefined; let error = res.ok ? undefined : res.error;
    if (res.ok) { try { rows = REMOTE[k].map(res.data); } catch (e) { error = `Could not read the ${k} response: ${e instanceof Error ? e.message : String(e)}`; } }
    remoteSlice.set((s) => ({ ...s, [k]: { rows: rows ?? (s[k]?.base === base ? s[k]?.rows : undefined) ?? [], error, loading: false, at: new Date().toISOString(), base } }));
    if (res.ok) easmConnSlice.set((c) => ({ ...c, lastSync: new Date().toISOString() }));
  })().finally(() => inflight.delete(k));
  inflight.set(k, p);
  return p;
}
export function reloadRemote(...ks: RemoteKey[]) { ks.forEach((k) => { if (remoteSlice.get()[k]) void loadRemote(k); }); }
export function reloadAll() { (Object.keys(REMOTE) as RemoteKey[]).forEach((k) => { if (remoteSlice.get()[k]) void loadRemote(k); }); }
export function forgetRemote() { remoteSlice.set({}); }

/** Health and identity check used by Settings → Server. */
export async function checkEasm() {
  const h = await easmFetch<SrvHealth>("/health");
  let me: SrvMe | undefined;
  if (h.ok) { const m = await easmFetch<SrvMe>("/auth/me"); if (m.ok) me = m.data; }
  const user = me?.user?.email ?? me?.email;
  const role = me?.user?.role ?? me?.role;
  const detail = h.ok ? `Healthy${h.data?.version ? " · v" + h.data.version : ""} (${h.ms} ms)${user ? ` · signed in as ${user}${role ? ` (${role})` : ""}` : " · not signed in (reads may be refused)"}` : h.error ?? "failed";
  easmConnSlice.set((c) => ({ ...c, lastCheck: { at: new Date().toISOString(), ok: h.ok, detail, user, role, version: h.data?.version } }));
  return h;
}
