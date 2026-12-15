/**
 * Backend shapes → the console's own types, so every page keeps working on live data.
 *
 * Domain rules kept here:
 *  - Assets are never merged or matched by IP alone. A host is keyed by its backend id; its
 *    identity key is LOB + a stable device id (scanner agent id, FQDN or NetBIOS name), and the
 *    IP is only a fallback inside the same LOB, together with the backend id.
 *  - Risk is shown out of 100; the backend's 0–100 score is used as is (stored 0–1 internally).
 */
import type {
  Asset, Finding, Lob, Ticket, TicketStatus, User, Vulnerability, VulnStatus, Severity, Source, SolutionStatus, VulnResolution, Role, LiveVulnInfo,
} from "../data/core";
import type { RiskException, ExceptionStatus } from "../data/remediation";
import type {
  AssetSummary, AuthUser, LiveLob, LiveRowExtras, RiskExceptionRecord, UniqueVulnerability, UniqueVulnerabilityDetail, ApiTicket, ApiTicketDetail, ApiTicketStatus, ApiTicketPriority,
} from "./api";
import { partnerOrgs } from "../data/partners";

const SEV: Record<string, Severity> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Low", informational: "Low" };
export const severityOf = (s?: string | null): Severity => SEV[(s ?? "").toLowerCase()] ?? "Low";

const LOB_COLORS = ["#0f766e", "#6d5ce7", "#2563eb", "#ea580c", "#db2777", "#16a34a", "#b45309", "#0891b2", "#7c3aed", "#be123c"];

/* ------------------------------------------------------------------ LOBs */
export function mapLob(l: LiveLob, i: number, prev?: Lob): Lob {
  return {
    id: l.id, name: l.name, description: l.description ?? "", owner: l.owner_email ?? prev?.owner ?? "",
    tenableRepository: l.tenable_repository ?? prev?.tenableRepository, createdAt: l.created_at,
    // The backend keeps no colour: keep the one picked in this browser, else a palette colour.
    color: prev?.color ?? LOB_COLORS[i % LOB_COLORS.length],
  };
}

/* ------------------------------------------------------------------ users */
export function mapUser(u: AuthUser): User {
  return {
    id: u.id, name: u.name, email: u.email, role: u.role as Role, organization: u.organization ?? undefined, lobScope: u.lob_scope ?? [],
    authSource: u.auth_source, active: u.is_active, lastLogin: u.last_login_at ?? undefined,
  };
}

/* ------------------------------------------------------------------ vulnerabilities */
/**
 * Console status from the backend's solution status: resolved → resolved; a rollout pending
 * ("solution available") or an assignee → in progress; otherwise open.
 */
export function statusOf(solutionStatus: string, assignee?: string | null): VulnStatus {
  if (solutionStatus === "resolved") return "resolved";
  if (solutionStatus === "solution_available" || assignee) return "in_progress";
  return "open";
}
/** The backend solution status a console status change writes. */
export function solutionStatusFor(status: VulnStatus, current?: string): string {
  if (status === "resolved") return "resolved";
  if (status === "in_progress") return "solution_available";
  return current && current !== "resolved" && current !== "solution_available" ? current : "no_remark";
}
function consoleSolution(s: string): SolutionStatus {
  return s === "resolved" ? "resolved" : s === "solution_available" ? "solution_available" : "solution_not_available";
}

const SOURCE_NAME: Record<string, Source> = { "Tenable.sc": "Tenable.sc", "Tenable Nessus": "Tenable.io", "CrowdStrike Falcon": "CrowdStrike", CrowdStrike: "CrowdStrike" };
function sourcesOf(list: string[] | undefined): Source[] {
  const out = (list ?? []).map((s) => SOURCE_NAME[s] ?? (s as Source));
  return out.length ? [...new Set(out)] : ["Tenable.sc"];
}

function maturityOf(g: UniqueVulnerability): Vulnerability["exploitMaturity"] {
  const tier = String(g.score_breakdown?.evidence_tier ?? "").toLowerCase();
  if (g.is_kev || /wild|weapon|active|kev/.test(tier)) return "Weaponized";
  if ((g.exploit_sources ?? []).length || /poc|public|exploit/.test(tier)) return "PoC";
  return "Unproven";
}

/** An in-force exception from the row (exception_ref / exception_expires_at), else what the deadlines register said. */
function exceptionOf(g: UniqueVulnerability, prev?: Vulnerability): LiveVulnInfo["exception"] {
  const x = g as UniqueVulnerability & { exception_ref?: string | null; exception_expires_at?: string | null };
  if (!("exception_ref" in x)) return prev?.live?.exception ?? null;
  if (!x.exception_ref || (x.exception_expires_at && new Date(x.exception_expires_at).getTime() <= Date.now())) return null;
  return { ref: x.exception_ref, expiresAt: x.exception_expires_at ?? null, approver: prev?.live?.exception?.approver ?? null };
}

export function mapVuln(g: (UniqueVulnerability | UniqueVulnerabilityDetail) & LiveRowExtras, prev?: Vulnerability): Vulnerability {
  const d = g as UniqueVulnerabilityDetail;
  const cvss = g.max_cvss_v3 ?? g.max_cvss_v2 ?? 0;
  const hostsLoaded = Array.isArray(d.hosts);
  // The list endpoint's score_breakdown is partial (no contributions). Keep the detail's full breakdown
  // while the score is unchanged; when the score moved (re-prioritized), the detail is fetched again.
  const bdIn = (g.score_breakdown ?? {}) as Record<string, unknown>;
  const keepPrev = !Array.isArray(bdIn.contributions) && !!prev?.live && prev.live.score === g.risk_score && Array.isArray((prev.live.breakdown as Record<string, unknown>).contributions);
  const status = statusOf(g.solution_status, g.assignee);
  const description = d.details?.description ?? d.details?.synopsis ?? prev?.description ?? "";
  const fix = g.remediation?.summary ?? d.details?.solution ?? prev?.fix ?? "";
  return {
    id: g.id,
    cve: g.cve_list?.[0] ?? (d.details?.plugin_ids?.[0] ? `Plugin ${d.details.plugin_ids[0]}` : prev?.cve ?? "No CVE"),
    title: g.vulnerability_name,
    description,
    vendor: g.oem_vendor ?? "",
    product: g.software_product ?? "",
    cvss,
    // The backend keeps no CVSS impact subscore; approximate it from the base score for the local views.
    impact: Math.round(Math.min(6, cvss * 0.6) * 10) / 10,
    epss: g.epss_score ?? 0,
    kev: !!g.is_kev,
    exploitMaturity: maturityOf(g),
    cwe: g.cwe_ids?.[0] ?? "",
    severity: severityOf(g.max_severity),
    sources: sourcesOf(g.sources),
    // Hosts: the detail's list, else the list row's host_ids (newer backends), else what was loaded before.
    assetIds: hostsLoaded ? d.hosts.map((h) => h.id) : Array.isArray(g.host_ids) ? g.host_ids : prev?.assetIds ?? [],
    findingsCount: g.finding_count ?? g.host_count ?? 0,
    firstSeen: g.first_seen_at,
    lastSeen: g.last_seen_at,
    status,
    resolution: status === "resolved" ? (prev?.status === "resolved" ? prev.resolution : undefined) ?? "patched" : undefined,
    solutionStatus: consoleSolution(g.solution_status),
    fix,
    ticketIds: prev?.ticketIds ?? [],
    assignee: g.assignee ?? undefined,
    lob: g.lob,
    tags: g.tags ?? [],
    caseId: undefined,
    live: {
      score: g.risk_score, bucket: g.priority_bucket, source: g.priority_source, rationale: g.priority_rationale,
      nodeType: g.node_type, owner: g.owner, hostCount: g.host_count, solutionStatus: g.solution_status,
      breakdown: keepPrev ? prev!.live!.breakdown : bdIn, exploitSources: g.exploit_sources ?? [],
      groupKey: g.group_key, cves: g.cve_list ?? [],
      fieldValues: (g as { custom_field_values?: Record<string, string[]> }).custom_field_values ?? prev?.live?.fieldValues ?? {},
      // The detail (occurrences, description) stays valid until a scan touches the vulnerability.
      hostsLoaded: hostsLoaded || (!!prev?.live?.hostsLoaded && prev.lastSeen === g.last_seen_at && prev.live.hostCount === g.host_count && (keepPrev || Array.isArray(bdIn.contributions))),
      exception: exceptionOf(g, prev),
      userTags: Array.isArray(g.user_tags) ? g.user_tags : prev?.live?.userTags,
    },
  };
}

/** Findings of one unified vulnerability, from its detail's occurrences (exact host and plugin per finding). */
export function findingsOf(d: UniqueVulnerabilityDetail): Finding[] {
  const src = sourcesOf(d.sources)[0];
  return (d.occurrences ?? []).map((o, i) => ({
    id: `${d.id}:${o.host_id}:${o.plugin_id ?? ""}:${o.port ?? ""}:${i}`,
    vulnId: d.id, assetId: o.host_id, source: src, pluginId: o.plugin_id ?? "",
    port: o.port && /^\d+$/.test(o.port) && o.port !== "0" ? Number(o.port) : undefined,
    detectedAt: o.last_observed ?? o.scan_date ?? d.last_seen_at, state: o.state === "fixed" ? "fixed" : "open",
  }));
}

/* ------------------------------------------------------------------ assets */
const pickField = (cf: Record<string, unknown>, keys: string[]): string | undefined => {
  for (const k of Object.keys(cf)) {
    const norm = k.toLowerCase().replace(/[^a-z]/g, "");
    if (keys.includes(norm)) { const v = cf[k]; if (v !== null && v !== undefined && String(v).trim() !== "") return String(v).trim(); }
  }
  return undefined;
};
const truthy = (v?: string) => (v === undefined ? undefined : /^(y|yes|true|1|installed|present|on|protected|enabled)$/i.test(v) ? true : /^(n|no|false|0|missing|absent|off|none|unprotected|disabled)$/i.test(v) ? false : undefined);

/** The device identity the platform unifies on: LOB + a stable device id, never the IP alone. */
export function identityKey(h: Pick<AssetSummary, "id" | "lob" | "scanner_uuid" | "host_fqdn" | "netbios_name" | "host_ip">): string {
  const lob = (h.lob ?? "unassigned").toLowerCase();
  if (h.scanner_uuid) return `${lob}|agent:${h.scanner_uuid.toLowerCase()}`;
  if (h.host_fqdn) return `${lob}|fqdn:${h.host_fqdn.toLowerCase()}`;
  if (h.netbios_name) return `${lob}|netbios:${h.netbios_name.toLowerCase()}`;
  // IP only as a last resort, and never on its own: the backend host id keeps two devices that share it apart.
  return `${lob}|host:${h.id}${h.host_ip ? `@${h.host_ip}` : ""}`;
}

export function critLevelOf(h: AssetSummary): Asset["criticality"] {
  if (typeof h.node_criticality === "number") return Math.max(1, Math.min(5, Math.ceil(h.node_criticality / 2))) as Asset["criticality"];
  const m: Record<string, Asset["criticality"]> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  return m[(h.criticality ?? "").toLowerCase()] ?? 3;
}

export function mapAsset(h: AssetSummary): Asset {
  const cf = (h.custom_fields ?? {}) as Record<string, unknown>;
  const x = h as AssetSummary & { in_inventory?: boolean | null; internet_exposed?: boolean | null; edr_installed?: boolean | null; edr_details?: Asset["edrDetails"] | null; oem?: string | null; software_version?: string | null; support_org?: string | null; hypervisor?: string | null; host_type?: string | null; environment?: string | null };
  const oem = x.oem ?? pickField(cf, ["oem", "vendor", "oemvendor", "hardwarevendor", "hardwaremakeoem", "hardwaremake", "manufacturer", "make"]);
  const edrRaw = pickField(cf, ["edr", "edrinstalled", "edrstatus", "edragent", "agent", "crowdstrike", "falcon"]);
  const edrProduct = pickField(cf, ["edrproduct", "edrname", "edrvendor"]);
  const edrInstalled = typeof x.edr_installed === "boolean" ? x.edr_installed : truthy(edrRaw) ?? (edrProduct ? true : undefined);
  const env = (x.environment ?? pickField(cf, ["environment", "env", "stage"]) ?? "prod").toLowerCase();
  const exposedRaw = pickField(cf, ["internetfacing", "internetexposed", "exposed", "exposure", "public", "dmz"]);
  const hostTypeRaw = (x.host_type ?? pickField(cf, ["hosttype", "platform", "virtualization", "devicetype"]) ?? "").toLowerCase();
  const hostType: Asset["hostType"] = /kvm|hypervisor|esx/.test(hostTypeRaw) ? "KVM host" : /vm|virtual/.test(hostTypeRaw) ? "Virtual machine" : /container|k8s|kube/.test(hostTypeRaw) ? "Container host" : /cloud|ec2|azure|gcp/.test(hostTypeRaw) ? "Cloud instance" : /bare|physical/.test(hostTypeRaw) ? "Bare metal" : /endpoint|laptop|workstation|desktop/.test(hostTypeRaw) ? "Endpoint" : undefined;
  // The hostname (inventory node name, else NetBIOS name, else the first label of the DNS name) is
  // the asset's name; the domain name and IP are shown beside it.
  const isIp = (v: string) => /^[0-9.]+$|:/.test(v);
  const nodeName = typeof cf.node_name === "string" && cf.node_name.trim() ? cf.node_name.trim() : undefined;
  const shortFqdn = h.host_fqdn && !isIp(h.host_fqdn) ? h.host_fqdn.split(".")[0] : h.host_fqdn ?? undefined;
  const hostName = nodeName ?? h.netbios_name ?? shortFqdn ?? undefined;
  const name = hostName ?? h.host_ip ?? h.id;
  const y = h as AssetSummary & { inventory_attributes?: Record<string, string>; inventory_source?: { filename: string; uploaded_at: string | null } | null; end_of_life?: boolean };
  return {
    id: h.id,
    displayName: name,
    class: "UnifiedDevice",
    type: "unified_entity",
    kind: h.node_type ? "network-element" : "server",
    sources: h.scan_count ? ["Tenable.sc"] : [],
    os: h.operating_system ?? undefined,
    // The inventory's "OS / software version" (template field), else the scanner's OS.
    osVersion: x.software_version ?? undefined,
    hostname: hostName,
    domainName: h.host_fqdn && h.host_fqdn !== hostName ? h.host_fqdn : undefined,
    ip: h.host_ip ?? undefined,
    mac: h.mac_address ?? undefined,
    deviceId: h.scanner_uuid ?? undefined,
    encrypted: "Unknown",
    protected: edrInstalled ? "Protected" : "Unprotected",
    managed: h.scanner_uuid || h.last_credentialed ? "Managed" : "Unmanaged",
    public: typeof x.internet_exposed === "boolean" ? x.internet_exposed : truthy(exposedRaw) ?? (exposedRaw ? /internet|external|public|dmz/i.test(exposedRaw) : false),
    criticality: critLevelOf(h),
    lob: h.lob ?? "Unassigned",
    ou: "",
    owner: h.owner ?? undefined,
    region: pickField(cf, ["region", "site", "location", "datacenter", "circle"]) ?? "—",
    environment: env.startsWith("uat") || env.startsWith("stag") || env.startsWith("test") ? "uat" : env.startsWith("dev") ? "dev" : "prod",
    nodeType: h.node_type ?? undefined,
    oem,
    supportOrg: x.support_org ?? undefined,
    edrInstalled,
    edrDetails: x.edr_details ?? undefined,
    edrProduct: edrProduct ?? (x.edr_details ? "CrowdStrike" : undefined) ?? (edrInstalled ? edrRaw && !truthy(edrRaw) ? edrRaw : "EDR" : undefined),
    hostType,
    // The KVM host's name (resolved to its asset id within the same LOB by linkHypervisors).
    hypervisorId: x.hypervisor ?? pickField(cf, ["hypervisor", "kvmhost", "parenthost", "host"]) ?? undefined,
    identityKey: identityKey(h),
    lastSeen: h.last_scanned_at ?? new Date().toISOString(),
    // Seen in a scan, absent from the LOB's inventory (the backend says so when the LOB has one).
    tags: x.in_inventory === false ? ["not-in-inventory"] : [],
    inventoryAttributes: y.inventory_attributes && Object.keys(y.inventory_attributes).length ? y.inventory_attributes : undefined,
    inventorySource: y.inventory_source ? { filename: y.inventory_source.filename, uploadedAt: y.inventory_source.uploaded_at } : undefined,
    nodeName: typeof cf.node_name === "string" ? cf.node_name : undefined,
    inInventory: typeof x.in_inventory === "boolean" ? x.in_inventory : undefined,
    endOfLife: y.end_of_life || undefined,
  };
}

/**
 * A VM names its KVM host by hostname; resolve it to that host's asset id inside the same LOB
 * (never by IP: the VM and its host often share one).
 */
export function linkHypervisors(assets: Asset[]): Asset[] {
  const byName = new Map<string, string>();
  for (const a of assets) if (a.hostname) byName.set(`${a.lob}|${a.hostname.toLowerCase()}`, a.id);
  return assets.map((a) => {
    if (!a.hypervisorId) return a;
    const id = byName.get(`${a.lob}|${a.hypervisorId.toLowerCase()}`);
    return { ...a, hypervisorId: id ?? undefined };
  });
}

/* ------------------------------------------------------------------ tickets */
export const TICKET_FROM_API: Record<ApiTicketStatus, TicketStatus> = {
  open: "To Do", in_progress: "In Progress", waiting_vendor: "Waiting on vendor", resolved: "In Review", verified: "Done",
};
export const TICKET_TO_API: Record<TicketStatus, ApiTicketStatus> = {
  "To Do": "open", "In Progress": "in_progress", "Waiting on vendor": "waiting_vendor", "In Review": "resolved", Done: "verified",
};
export const LIVE_WORKFLOWS = { internal: "wf-live-internal", jira: "wf-live-jira", servicenow: "wf-live-snow" } as const;
const PRIO: Record<string, Ticket["priority"]> = { critical: "Highest", high: "High", medium: "Medium", low: "Low" };
export const PRIO_TO_API: Record<Ticket["priority"], ApiTicketPriority> = { Highest: "critical", High: "high", Medium: "medium", Low: "low" };
/** "Ericsson (OEM)" → "Ericsson": the backend keys partner sharing on the organization name. */
export const orgName = (o?: string | null) => (o ?? "").replace(/\s*\((OEM|MSP)\)$/, "").trim();
/** The backend's organization name in the console's form: the known partner entry whose name matches (in live mode the
 *  partner list comes from the live data itself, so this keeps the backend's spelling), else the name as given. */
export function consoleOrg(o?: string | null): string | undefined {
  const n = orgName(o);
  if (!n) return undefined;
  return partnerOrgs().find((x) => orgName(x).toLowerCase() === n.toLowerCase()) ?? n;
}
const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export function mapTicket(t: ApiTicket | ApiTicketDetail, prev?: Ticket): Ticket {
  const d = t as ApiTicketDetail;
  const events = Array.isArray(d.events)
    ? d.events.map((e, i) => ({ id: `${t.id}:e${i}`, at: e.at ?? t.created_at ?? new Date().toISOString(), actor: e.actor || "system", text: e.detail || e.kind }))
    : prev?.events ?? [];
  const comments = Array.isArray(d.events)
    ? d.events.filter((e) => e.kind === "comment").map((e, i) => ({ id: `${t.id}:c${i}`, author: e.actor || "system", at: e.at ?? "", body: e.detail }))
    : prev?.comments ?? [];
  const sys = (t.external_system ?? "").toLowerCase();
  return {
    id: t.ref,
    liveId: t.id,
    title: t.title,
    descriptionHtml: t.notes ? `<p>${esc(t.notes)}</p>` : prev?.descriptionHtml ?? "",
    workflowId: sys === "jira" ? LIVE_WORKFLOWS.jira : sys === "servicenow" ? LIVE_WORKFLOWS.servicenow : LIVE_WORKFLOWS.internal,
    status: TICKET_FROM_API[t.status] ?? "To Do",
    resolution: t.status === "verified" ? "Verified" : t.status === "resolved" ? "Fixed, awaiting rescan" : undefined,
    priority: PRIO[(t.priority ?? "").toLowerCase()] ?? "Medium",
    assignee: t.assignee ?? undefined,
    // Newer backends store the partner organization; older ones shared a ticket by making the organization its assignee.
    organization: "organization" in t ? consoleOrg(t.organization) : prev?.organization ?? (t.assignee && !t.assignee.includes("@") && partnerOrgs().some((x) => orgName(x).toLowerCase() === t.assignee!.toLowerCase()) ? consoleOrg(t.assignee) : undefined),
    reporter: prev?.reporter ?? "system",
    caseId: t.case_ref ?? prev?.caseId,
    party: t.party ? (t.party === "internal" ? "internal" : consoleOrg(t.party)) : prev?.party,
    fixed: prev?.fixed,
    total: prev?.total,
    vulnIds: Array.isArray(d.vulnerability_items) ? d.vulnerability_items.map((v) => v.id) : prev?.vulnIds ?? [],
    assetIds: prev?.assetIds ?? [],
    lob: t.lob ?? "",
    createdAt: t.created_at ?? new Date().toISOString(),
    updatedAt: t.updated_at ?? t.created_at ?? new Date().toISOString(),
    dueDate: t.due_date ?? undefined,
    comments,
    events,
    externalSystem: t.external_system ?? null,
    externalRef: t.external_ref ?? null,
    externalUrl: t.external_url ?? null,
    externalStatus: t.external_status ?? null,
  };
}

/* ------------------------------------------------------------------ exceptions */
export function excStatusOf(r: RiskExceptionRecord): ExceptionStatus {
  if (r.status === "pending") return "requested";
  if (r.status === "rejected" || r.status === "withdrawn") return "rejected";
  if (r.status === "approved" && r.expires_at && new Date(r.expires_at).getTime() < Date.now()) return "expired";
  return "approved";
}

/** Which loaded vulnerabilities an exception covers, from its scope (group keys, CVEs, node types, LOBs, name). */
export function coveredVulnIds(r: RiskExceptionRecord, vulns: Vulnerability[]): string[] {
  const s = r.scope ?? {};
  const keys = new Set(s.group_keys ?? []);
  const cves = new Set((s.cves ?? []).map((c) => c.toUpperCase()));
  const nts = new Set((s.node_types ?? []).map((x) => x.toLowerCase()));
  const lobs = new Set((s.lobs ?? []).map((x) => x.toLowerCase()));
  const name = (s.name_contains ?? "").toLowerCase();
  const hasMatcher = cves.size > 0 || !!name || (s.plugin_ids ?? []).length > 0;
  return vulns.filter((v) => {
    if (v.live && keys.has(v.live.groupKey)) return true;
    if (!hasMatcher) return false;
    if (cves.size && !(v.live?.cves ?? [v.cve]).some((c) => cves.has(c.toUpperCase()))) return false;
    if (name && !v.title.toLowerCase().includes(name)) return false;
    if (nts.size && !nts.has((v.live?.nodeType ?? "").toLowerCase())) return false;
    if (lobs.size && !lobs.has(v.lob.toLowerCase())) return false;
    return true;
  }).map((v) => v.id);
}

export function mapException(r: RiskExceptionRecord, vulns: Vulnerability[]): RiskException {
  const created = r.valid_from ?? r.updated_at ?? r.approved_at ?? new Date().toISOString();
  const status = excStatusOf(r);
  return {
    id: r.reference,
    title: r.title ?? r.reference,
    vulnIds: coveredVulnIds(r, vulns),
    assetIds: [],
    justification: r.reason ?? "",
    compensatingControl: "",
    requester: r.requested_by ?? "",
    approver: r.approver ?? "",
    status: status === "expired" ? "approved" : status,
    createdAt: created,
    expiresAt: r.expires_at ?? new Date(Date.now() + 3650 * 86_400_000).toISOString(),
    decidedAt: r.approved_at ?? undefined,
    snowId: r.source === "servicenow" ? r.reference : undefined,
    liveId: r.id,
    liveSource: r.source,
    history: [
      { id: `${r.id}:h0`, at: created, actor: r.requested_by || r.source, text: r.source === "servicenow" ? "synced from ServiceNow" : r.source === "upload" ? "imported from the SOD register" : "requested the exception" },
      ...(r.approved_at ? [{ id: `${r.id}:h1`, at: r.approved_at, actor: r.approver ?? "approver", text: "approved the request" }] : []),
    ],
  };
}

/** Resolution shown for a resolved vulnerability; the backend records only "resolved". */
export const DEFAULT_RESOLUTION: VulnResolution = "patched";
