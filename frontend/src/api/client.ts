import axios from "axios";

export const apiClient = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || "http://localhost:8000",
});

// --- session ------------------------------------------------------------------------------
const TOKEN_KEY = "vm_token";
export function getToken(): string | null {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
}
export function setToken(token: string | null) {
  try { if (token) localStorage.setItem(TOKEN_KEY, token); else localStorage.removeItem(TOKEN_KEY); } catch { /* private mode */ }
}
apiClient.interceptors.request.use((config) => {
  const token = getToken();
  if (token) config.headers.set("Authorization", `Bearer ${token}`);
  return config;
});
apiClient.interceptors.response.use(undefined, (error) => {
  // A lapsed or revoked session: drop it and let the sign-in screen take over.
  if (error?.response?.status === 401 && !String(error.config?.url ?? "").includes("/api/auth/")) {
    setToken(null);
    window.dispatchEvent(new Event("vm-signed-out"));
  }
  return Promise.reject(error);
});

export interface AuthUser {
  id: string; email: string; name: string; role: "admin" | "analyst" | "viewer" | "oem" | "msp"; role_label: string;
  organization: string | null; lob_scope: string[]; auth_source: "local" | "ldap"; is_active: boolean;
  must_change_password: boolean; external: boolean; last_login_at: string | null;
}
export interface AuthStatus { setup_required: boolean; auth_enabled: boolean; ldap_enabled: boolean; user: AuthUser | null }

export async function getAuthStatus(): Promise<AuthStatus> {
  const { data } = await apiClient.get<AuthStatus>("/api/auth/status");
  return data;
}
export async function setupAdmin(p: { name: string; email: string; password: string }): Promise<{ token: string; user: AuthUser }> {
  const { data } = await apiClient.post("/api/auth/setup", p);
  return data;
}
export async function login(p: { email: string; password: string; method: "local" | "ldap" }): Promise<{ token: string; user: AuthUser }> {
  const { data } = await apiClient.post("/api/auth/login", p);
  return data;
}
export async function changePassword(p: { current_password?: string; new_password: string }) {
  const { data } = await apiClient.post("/api/auth/change-password", p);
  return data;
}
export async function listUsers(): Promise<AuthUser[]> {
  const { data } = await apiClient.get<AuthUser[]>("/api/users");
  return data;
}
export async function createUser(p: { email: string; name: string; role: string; organization?: string; password?: string }): Promise<AuthUser> {
  const { data } = await apiClient.post<AuthUser>("/api/users", p);
  return data;
}
export async function updateUser(id: string, p: Partial<{ name: string; role: string; organization: string; is_active: boolean; password: string }>): Promise<AuthUser> {
  const { data } = await apiClient.patch<AuthUser>(`/api/users/${id}`, p);
  return data;
}
export interface LdapSettings { enabled: boolean; server_url: string; bind_template: string; default_role: string; allowed_domain: string; verify_tls: boolean }
export async function getLdapSettings(): Promise<LdapSettings> {
  const { data } = await apiClient.get<LdapSettings>("/api/auth/ldap");
  return data;
}
export async function saveLdapSettings(p: Partial<LdapSettings>): Promise<LdapSettings> {
  const { data } = await apiClient.put<LdapSettings>("/api/auth/ldap", p);
  return data;
}
export async function testLdap(p: { username: string; password: string }): Promise<{ ok: boolean; detail: string }> {
  const { data } = await apiClient.post("/api/auth/ldap/test", p);
  return data;
}
export async function portalTickets(status = ""): Promise<{ organization: string; counts: Record<string, number>; items: TicketSummary[] }> {
  const { data } = await apiClient.get("/api/portal/tickets", { params: { status: status || undefined } });
  return data;
}
export type PortalTicketDetail = Omit<TicketDetail, "vulnerability_items"> & {
  vulnerability_items: (TicketDetail["vulnerability_items"][number] & { hosts: string[]; cves: string[] })[];
};
export async function portalTicket(id: string): Promise<PortalTicketDetail> {
  const { data } = await apiClient.get(`/api/portal/tickets/${id}`);
  return data;
}
export async function portalUpdateTicket(id: string, p: { status?: string; comment?: string }) {
  const { data } = await apiClient.patch(`/api/portal/tickets/${id}`, p);
  return data;
}
export async function portalUpdateVulnerability(id: string, solution_status: string) {
  const { data } = await apiClient.patch(`/api/portal/vulnerabilities/${id}`, { solution_status });
  return data;
}

export interface ScanImport {
  id: string;
  lob_id: string | null;
  filename: string;
  file_format: string;
  status: string;
  error_message: string | null;
  finding_count: number;
  groups_total: number | null;
  groups_prioritized: number | null;
  uploaded_at: string;
}

export interface Finding {
  id: string;
  host_ip: string | null;
  host_fqdn: string | null;
  mac_address: string | null;
  vulnerability_name: string;
  normalized_severity: string;
  /** SOP rule that overrode the scanner severity at ingestion, and the badge copy for the
   *  Raw findings table. severity_overridden true means normalized_severity is the rule's
   *  target bucket and original_normalized_severity is the pre-override value. */
  sop_rule_name: string | null;
  severity_overridden: boolean;
  original_normalized_severity: string | null;
  cvss_v3_score: number | null;
  cvss_v2_score: number | null;
  vpr_score: number | null;
  exploit_available: boolean | null;
  primary_cve: string | null;
  oem_vendor: string | null;
  software_product: string | null;
  software_version: string | null;
  // Remaining default scan-template fields. Some are real raw_finding columns, the rest are
  // read back out of raw_row by the API - see backend/app/schemas/findings.py.
  plugin_id: string | null;
  plugin_name: string | null;
  protocol: string | null;
  port: string | null;
  plugin_output: string | null;
  description: string | null;
  /** "Steps to Remediate" in the scan template. */
  solution: string | null;
  cpe: string | null;
  cve_list: string[];
  exploit_ease: string | null;
  cvss_v2_temporal_score: number | null;
  cvss_v3_temporal_score: number | null;
  cvss_v2_vector: string | null;
  cvss_v3_vector: string | null;
  // Inventory-sourced classification stamped onto the host by the inventory match.
  node_type: string | null;
  owner: string | null;
  lob: string | null;
  /** Every other inventory template field, keyed by field_key (host_asset.custom_fields). */
  host_custom_fields: Record<string, unknown>;
  raw_row: Record<string, unknown>;
}

export interface FindingListResponse {
  total: number;
  items: Finding[];
}

/** One weighted signal's contribution to a group's risk score. */
export interface SignalContribution {
  key: string;
  label: string;
  /** Points available to this signal under the current weights. */
  weight: number;
  /** 0..1 — how much of that weight this finding earned. */
  normalized: number;
  points: number;
  /** The raw value behind the number, e.g. "In CISA KEV catalog", "percentile 1.000". */
  detail: string;
}

/** AI-generated remediation for one group. Empty object until generated. */
export interface Remediation {
  fix_availability?: "fix_available" | "mitigation_only" | "no_fix_known" | "unknown";
  /** First release containing the fix, when the model knows it. */
  fixed_version?: string | null;
  summary?: string;
  steps?: string[];
  caveats?: string | null;
  confidence?: "high" | "medium" | "low";
  /** Where a human should confirm this — a source name, never a fabricated URL. */
  verify_at?: string | null;
  /** Which inputs produced it: model_knowledge, scanner_solution, and later web_search. */
  sources_used?: string[];
}

export interface ScoreBreakdown {
  score?: number;
  bucket?: string;
  contributions?: SignalContribution[];
  evidence_tier?: string | null;
  evidence_strength?: number;
  /** Score before compensating controls, and the fraction they removed. */
  base_score?: number;
  control_reduction?: number;
  compensating_controls?: { id: string; name: string; reduction_pct: number }[];
  /** What the CVE's own rating is made of. */
  cve_profile?: {
    rating?: string;
    rating_source?: "crowdstrike" | "public";
    rating_facts?: string[];
    is_kev?: boolean;
    cves?: string[];
    source: "crowdstrike" | "public" | "exprt" | "epss_cvss";
    exprt_rating: string | null;
    exploit_status_label: string | null;
    cvss_v3: number | null;
    epss_score: number | null;
    epss_percentile: number | null;
    vector: string | null;
    vector_summary: string | null;
    vector_metrics: { key: string; label: string; value: string; code: string }[];
  };
  node_criticality?: {
    value: number;
    source: string;
    reason: string;
    catalog_entry: {
      id: string; name: string; domain: string; rationale: string;
      factors?: Record<string, number>; criticality?: number;
    } | null;
    factor_weights?: Record<string, number>;
    peak_share?: number;
  };
  /** Every piece of exploit evidence found; `used` marks the one that scored. */
  evidence?: { tier: string; label: string; strength: number; used: boolean }[];
  exploit_sources?: string[];
  exploit_links?: Record<string, string[]>;
  crowdstrike?: {
    covered_cves: string[];
    exprt_rating?: string | null;
    exploit_status_label?: string | null;
    is_cisa_kev?: boolean;
    actors: string[];
    telecom_actors: string[];
    remediation: { title?: string; action?: string }[];
    vendor_advisory?: string[];
    references?: string[];
    description?: string | null;
  };
  telecom_intel?: {
    campaign: { cve_id: string; campaign: string | null; source: string | null; url: string | null }[];
    weaknesses: { id: string; label: string; why: string }[];
  };
}

export interface UniqueVulnerability {
  id: string;
  dedup_key: string;
  group_key: string;
  node_type: string;
  vulnerability_name: string;
  oem_vendor: string | null;
  software_product: string | null;
  software_version: string | null;
  lob: string;
  owner: string | null;
  max_severity: string;
  max_cvss_v3: number | null;
  max_cvss_v2: number | null;
  cve_list: string[];
  cwe_ids: string[];
  epss_score: number | null;
  is_kev: boolean;
  priority_bucket: string | null;
  priority_source: string;
  priority_rationale: string | null;
  /** Deterministic 0-100 weighted score from the signals on Settings → Scoring. Always
   *  populated after a prioritization run, unlike ai_risk_score. */
  risk_score: number | null;
  ai_risk_score: number | null;
  /** The per-signal arithmetic behind risk_score — what the reader needs to answer "why
   *  is this scored 88?" rather than being asked to trust the number. */
  score_breakdown: ScoreBreakdown;
  exploit_sources: string[];
  exploit_links: Record<string, string[]>;
  tags: string[];
  solution_status: string;
  assignee?: string | null;
  custom_fields: Record<string, unknown>;
  host_count: number;
  first_seen_at: string;
  last_seen_at: string;
  has_conflicting_status: boolean;
  // True when at least one of this group's hosts was not matched by any inventory row.
  not_in_inventory: boolean;
  /**
   * Every DISTINCT inventory value the group's hosts carry, keyed by template field
   * (node_type and owner included, though the match promotes those to real host columns).
   *
   * `custom_fields` above holds only the FIRST contributing host's value. Deduplication is
   * on node type + software vendor + vulnerability name, so one unified row routinely spans
   * several hardware OEMs, owners or domains — render from this, not from custom_fields,
   * anywhere the value is presented as the row's own.
   */
  custom_field_values: Record<string, string[]>;
  /** Scanner products behind this group's findings, e.g. ["Tenable Nessus"]. */
  sources: string[];
  /** How many raw findings collapsed into this one unified row. host_count answers "how
   *  much estate is affected"; this answers "how much scanner noise deduplication removed". */
  finding_count: number;
  remediation: Remediation;
  remediation_generated_at: string | null;
}

export interface HostSummary {
  id: string;
  host_ip: string | null;
  host_fqdn: string | null;
  netbios_name: string | null;
  node_type: string | null;
  lob: string | null;
  owner: string | null;
}

export interface NotificationLog {
  id: string;
  recipient: string;
  subject: string;
  status: string;
  error_message: string | null;
  sent_at: string;
}

export interface VulnerabilityDetails {
  plugin_ids: string[];
  synopsis: string | null;
  description: string | null;
  solution: string | null;
  see_also: string[];
  plugin_family: string | null;
  exploit_ease: string | null;
  ports: string[];
  first_discovered: string | null;
  last_observed: string | null;
  vuln_publication_date: string | null;
  patch_publication_date: string | null;
  remarks: string[];
  // The rest of a Tenable.sc export (newer backends).
  risk_factor?: string | null;
  stig_severity?: string | null;
  vpr_score?: number | null;
  exploit_available?: boolean | null;
  exploit_frameworks?: string[];
  cvss_v3_vector?: string | null;
  cvss_v2_vector?: string | null;
  cvss_v3_temporal_score?: number | null;
  cpe?: string[];
  bid?: string[];
  cross_references?: string[];
  check_type?: string | null;
  plugin_version?: string | null;
  plugin_publication_date?: string | null;
  plugin_modification_date?: string | null;
  patch_age_days?: number | null;
  security_eol_date?: string | null;
  end_of_life?: boolean;
  accept_risk_comments?: string[];
  recast_risk_comments?: string[];
  repositories?: string[];
  crowdstrike?: {
    cve_id: string;
    exprt_rating: string | null;
    exploit_status: string | null;
    is_cisa_kev: boolean;
    actors: string[];
    remediation: { title: string | null; action: string | null; link: string | null; vendor_url?: string | null }[];
    vendor_advisory: string[];
    base_score: number | null;
    synced_at: string | null;
    severity?: string | null;
    vector?: string | null;
    references?: string[];
    sensor_hosts?: number | null;
    published_date?: string | null;
    cisa_due_date?: string | null;
    remediation_level?: string | null;
    exploitability_score?: number | null;
    impact_score?: number | null;
    cwes?: string[];
    types?: string[];
    products?: string[];
    spotlight_published?: string | null;
    exploit_sources?: string[];
  }[];
}

export interface VulnerabilityOccurrence {
  host_id: string;
  host: string;
  host_ip: string | null;
  host_fqdn: string | null;
  node_type: string | null;
  port: string | null;
  protocol: string | null;
  plugin_id: string | null;
  plugin_output: string | null;
  state: "open" | "fixed" | null;
  repository?: string | null;
  accept_risk_comment?: string | null;
  recast_risk_comment?: string | null;
  last_observed: string | null;
  scan_date: string | null;
}

export interface UniqueVulnerabilityDetail extends UniqueVulnerability {
  hosts: HostSummary[];
  last_notification: NotificationLog | null;
  details?: VulnerabilityDetails;
  occurrences?: VulnerabilityOccurrence[];
}

export interface UniqueVulnerabilityListResponse {
  total: number;
  items: UniqueVulnerability[];
}

export interface UniqueVulnerabilityFilters {
  severity?: string;
  owner?: string;
  lob?: string;
  node_type?: string;
  priority_bucket?: string;
  solution_status?: string;
  tag?: string[];
  search?: string;
  /** ranked (default) | prioritized | kev | unresolved - the server picks the rows. */
  tab?: string;
  /** Column filters as JSON: {"column": {"text": "...", "values": [...]}}. */
  cf?: string;
}

export interface UniqueVulnerabilityUpdate {
  solution_status?: string;
  assignee?: string | null;
}

export async function bulkUpdateVulnerabilities(ids: string[], patch: { solution_status?: string; assignee?: string | null }): Promise<{ updated: number; changed: number }> {
  const { data } = await apiClient.post("/api/vulnerabilities/bulk", { ids, ...patch });
  return data;
}

/** URL of the current view as CSV (same filters and tab as the table). */
export function vulnerabilitiesCsvUrl(params: Record<string, string | undefined>): string {
  const q = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => { if (v) q.set(k, v); });
  const token = getToken();
  if (token) q.set("token", token);
  return `${apiClient.defaults.baseURL ?? ""}/api/vulnerabilities/export.csv?${q.toString()}`;
}

export const SOLUTION_STATUS_OPTIONS = [
  { value: "solution_available", label: "Solution available – rollout pending" },
  { value: "solution_not_available", label: "Solution not available" },
  { value: "no_remark", label: "No remark" },
  { value: "resolved", label: "Resolved" },
] as const;

export interface VulnFieldDefinition {
  id: string;
  field_key: string;
  label: string;
  field_type: string;
  options: string[];
  is_required: boolean;
  is_system: boolean;
  /**
   * Where the value comes from:
   *  - "scan"      parsed from the scanner export; the name is fixed and cannot be renamed
   *  - "inventory" mapped from the uploaded inventory, remapped on every upload
   *  - "workflow"  set inside the platform (status, owner)
   *  - "legacy"    predates the canonical template; kept for data, pending admin review
   */
  source: "scan" | "inventory" | "workflow" | "legacy";
  sort_order: number;
}

export const FIELD_SOURCE_LABEL: Record<VulnFieldDefinition["source"], string> = {
  scan: "From scan",
  inventory: "From inventory",
  workflow: "Platform",
  legacy: "Legacy",
};

export interface VulnFieldDefinitionCreate {
  field_key: string;
  label: string;
  field_type: string;
  options?: string[];
  is_required?: boolean;
  sort_order?: number;
}

export interface VulnFieldDefinitionUpdate {
  label?: string;
  options?: string[];
  is_required?: boolean;
  sort_order?: number;
}

export interface SopRule {
  id: string;
  name: string;
  match_type: string;
  match_value: string;
  /**
   * The severity a matching finding is re-rated to. Named `priority_bucket` for the column
   * it has always been stored in; what it actually sets is normalized_severity at ingestion
   * (backend/app/ingestion/pipeline.py), which is why the UI calls it a severity.
   */
  priority_bucket: string;
  rationale: string | null;
  is_active: boolean;
  priority: number;
  created_at: string;
  updated_at: string;
  /** Findings this rule has already re-rated, across the uploads done so far. */
  matched_finding_count: number;
}

export type SopRuleCreate = Omit<
  SopRule,
  "id" | "created_at" | "updated_at" | "matched_finding_count"
>;
export type SopRuleUpdate = Partial<SopRuleCreate>;

export interface CountBucket {
  key: string;
  count: number;
}

export interface ConflictingGroupRow {
  group_id: string;
  dedup_key: string;
  vulnerability_name: string;
  lob: string;
  owner: string | null;
  solution_status: string;
}

export interface DashboardSummary {
  total_groups: number;
  total_raw_findings: number;
  by_severity: CountBucket[];
  by_priority_bucket: CountBucket[];
  by_owner: CountBucket[];
  by_lob: CountBucket[];
  by_node_type: CountBucket[];
  by_solution_status: CountBucket[];
  conflicting_status: ConflictingGroupRow[];
  conflicting_total?: number;
}

export interface DashboardActivity {
  new_groups: number;
  new_groups_by_severity: CountBucket[];
  remediated: number;
  new_lobs: number;
  new_hosts: number;
  new_scans: number;
  new_notifications: number;
  total_groups: number;
  total_raw_findings: number;
  total_hosts: number;
  total_lobs: number;
  total_by_severity: CountBucket[];
}

/** One field the home page can slice its metrics by - see /api/dashboard/dimensions. */
export interface DimensionOption {
  field_key: string;
  label: string;
  /** "column" = a first-class group column, "inventory" = a mapped template field,
   *  "custom" = a custom_fields key with no field definition behind it yet. */
  source: "column" | "inventory" | "custom";
}

export interface DimensionRow {
  key: string;
  total: number;
  open: number;
  remediated: number;
  open_critical: number;
  open_high: number;
  net_risk_score: number;
  /** Groups the model has actually scored — the deterministic score always covers 100%. */
  ai_scored: number;
  ranked: number;
}

export interface DimensionBreakdown {
  field_key: string;
  label: string;
  rows: DimensionRow[];
  /** Values the row limit folded off the end, so the UI can say what it is not showing. */
  truncated: number;
}

export interface DashboardMetrics {
  total_groups: number;
  total_open: number;
  total_remediated: number;
  total_hosts: number;
  total_lobs: number;
  hosts_with_open: number;
  open_critical: number;
  open_high: number;
  open_by_severity: CountBucket[];
  open_by_priority: CountBucket[];
  by_solution_status: CountBucket[];
  top_lob: DimensionRow | null;
  lob_rows: DimensionRow[];
}

export async function uploadScan(file: File, lobId: string): Promise<ScanImport> {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("lob_id", lobId);
  const { data } = await apiClient.post<ScanImport>("/api/scans/upload", formData);
  return data;
}

export async function listScans(lobId?: string): Promise<ScanImport[]> {
  const { data } = await apiClient.get<ScanImport[]>("/api/scans", {
    params: lobId ? { lob_id: lobId } : {},
  });
  return data;
}

export async function deleteScan(scanId: string): Promise<void> {
  await apiClient.delete(`/api/scans/${scanId}`);
}

export async function listFindings(
  limit = 100,
  offset = 0,
  lob?: string,
  extra: { search?: string; severity?: string; cf?: string } = {}
): Promise<FindingListResponse> {
  const { data } = await apiClient.get<FindingListResponse>("/api/findings", {
    params: { limit, offset, ...(lob ? { lob } : {}), ...extra },
  });
  return data;
}

export type Facet = { value: string; count: number };

export async function getVulnerabilityFacets(column: string, params: Record<string, unknown>): Promise<Facet[]> {
  const { data } = await apiClient.get<Facet[]>("/api/vulnerabilities/facets", { params: { ...params, column } });
  return data;
}

export async function getFindingFacets(column: string, params: Record<string, unknown>): Promise<Facet[]> {
  const { data } = await apiClient.get<Facet[]>("/api/findings/facets", { params: { ...params, column } });
  return data;
}

export interface VulnerabilityCounts {
  ranked: number;
  prioritized: number;
  kev: number;
  unresolved: number;
  unscored: number;
  top_score: number | null;
  prioritize_threshold: number;
}

export async function getVulnerabilityCounts(params: Record<string, unknown>): Promise<VulnerabilityCounts> {
  const { data } = await apiClient.get<VulnerabilityCounts>("/api/vulnerabilities/counts", { params });
  return data;
}

/** Loads every page of a list endpoint (500 per request, the API maximum) up to `cap`
 *  rows, so a client-side table is not silently cut at the first 500. */
export async function fetchAllPages<T>(
  fetchPage: (limit: number, offset: number) => Promise<{ total: number; items: T[] }>,
  cap = 50000
): Promise<{ total: number; items: T[] }> {
  const first = await fetchPage(500, 0);
  const items = [...first.items];
  const want = Math.min(first.total, cap);
  const offsets: number[] = [];
  for (let off = 500; off < want; off += 500) offsets.push(off);
  // A few requests at a time: fast, without flooding the backend.
  for (let i = 0; i < offsets.length; i += 4) {
    const pages = await Promise.all(offsets.slice(i, i + 4).map((off) => fetchPage(500, off)));
    pages.forEach((p) => items.push(...p.items));
  }
  return { total: first.total, items: items.slice(0, want) };
}

export async function listUniqueVulnerabilities(
  filters: UniqueVulnerabilityFilters = {},
  limit = 100,
  offset = 0
): Promise<UniqueVulnerabilityListResponse> {
  const { data } = await apiClient.get<UniqueVulnerabilityListResponse>(
    "/api/vulnerabilities",
    { params: { ...filters, limit, offset } }
  );
  return data;
}

export async function getUniqueVulnerability(id: string): Promise<UniqueVulnerabilityDetail> {
  const { data } = await apiClient.get<UniqueVulnerabilityDetail>(
    `/api/vulnerabilities/${id}`
  );
  return data;
}

/** Generate and persist AI remediation for one group.
 *
 * Synchronous and slow — one LLM call, minutes on a local model — so callers must show a
 * pending state rather than assuming this returns promptly. */

export async function updateUniqueVulnerability(
  id: string,
  patch: UniqueVulnerabilityUpdate
): Promise<UniqueVulnerability> {
  const { data } = await apiClient.patch<UniqueVulnerability>(
    `/api/vulnerabilities/${id}`,
    patch
  );
  return data;
}

export interface ReprioritizeStatus {
  status: "idle" | "running" | "complete" | "cancelled" | "failed";
  total: number;
  done: number;
  started_at: string | null;
  finished_at: string | null;
  /** Why a `failed` run failed, as "ExceptionType: message". */
  error?: string | null;
  /** The LOB this run was scoped to, or null for the whole estate. */
  lob?: string | null;
}

export interface PriorityPreview {
  priority_bucket: string;
  priority_source: string;
  priority_rationale: string;
  exploit_sources: string[];
  exploit_links: Record<string, string[]>;
  tags: string[];
  epss_score: number | null;
  is_kev: boolean;
  ai_risk_score: number | null;
}

/** Starts a prioritization run. Pass a LOB name to scope it; omit for the whole estate.
 *  The run is BY dedup_key, which is shared across LOBs, so a scoped run also refreshes
 *  groups elsewhere that share those keys — see run_reprioritize_all. */
export async function reprioritizeAll(lob?: string): Promise<ReprioritizeStatus> {
  const { data } = await apiClient.post<ReprioritizeStatus>(
    "/api/vulnerabilities/reprioritize",
    null,
    { params: lob ? { lob } : {} }
  );
  return data;
}

export async function getReprioritizeStatus(): Promise<ReprioritizeStatus> {
  const { data } = await apiClient.get<ReprioritizeStatus>(
    "/api/vulnerabilities/reprioritize/status"
  );
  return data;
}

export async function stopPrioritization(): Promise<void> {
  await apiClient.post("/api/vulnerabilities/reprioritize/stop");
}

export async function previewPriority(groupId: string): Promise<PriorityPreview> {
  const { data } = await apiClient.post<PriorityPreview>(
    `/api/vulnerabilities/${groupId}/preview-priority`
  );
  return data;
}

/** One instrumented call in a scoring trace — see backend app/prioritization/trace.py.
 *  `params` is what the call was given, `result` a summary of what it returned; the AI step's
 *  result additionally carries `prompt`, `raw_response`, `options`, `model`, `base_url`. */
export interface TraceStep {
  name: string;
  category: "feed" | "ai" | "compute";
  params: Record<string, unknown>;
  result: Record<string, unknown>;
  elapsed_ms: number;
}

export interface PriorityTrace extends PriorityPreview {
  group_id: string;
  vulnerability_name: string;
  risk_score: number | null;
  score_breakdown: ScoreBreakdown | null;
  cwe_ids: string[];
  total_elapsed_ms: number;
  steps: TraceStep[];
}

/** Scores one vulnerability through the real pipeline (feeds → AI) WITHOUT persisting, and
 *  returns the full call trace. Synchronous and makes one live model call, so it can take
 *  1–2 minutes — hence the generous timeout (the global axios client sets none). */
export async function previewPriorityTrace(groupId: string): Promise<PriorityTrace> {
  const { data } = await apiClient.post<PriorityTrace>(
    `/api/vulnerabilities/${groupId}/preview-priority-trace`,
    null,
    { timeout: 300_000 }
  );
  return data;
}

export interface BatchScoreResult extends PriorityPreview {
  group_id: string;
  vulnerability_name: string;
  host_count: number;
  node_type: string;
  max_severity: string | null;
  criticality_weight: number | null;
  // Present only when reprioritizeBatch was called with rank=true.
  ai_rank: number | null;
  ai_rank_rationale: string | null;
  rank_source: "ai" | "heuristic" | null;
}

export async function reprioritizeBatch(
  groupIds: string[],
  rank = false
): Promise<BatchScoreResult[]> {
  const { data } = await apiClient.post<BatchScoreResult[]>(
    "/api/vulnerabilities/reprioritize-batch",
    { group_ids: groupIds, rank }
  );
  return data;
}

export interface RankTestStatus {
  status: "idle" | "running" | "complete" | "failed" | "cancelled";
  phase?: "scoring" | "ranking";
  total?: number;
  done?: number;
  started_at?: string;
  finished_at?: string;
  error?: string;
  rank_source?: "ai" | "heuristic";
  results?: BatchScoreResult[];
}

// Starts the Prioritization Test batch as a background job (scoring every selected group,
// then one AI ranking pass). Poll getRankTestStatus for progress and, finally, results.


export interface PrioritizationTiers {
  sop: boolean;
  public_exploit: boolean;
  ai_reasoning: boolean;
}

export async function getPrioritizationTiers(): Promise<PrioritizationTiers> {
  const { data } = await apiClient.get<PrioritizationTiers>(
    "/api/settings/prioritization-tiers"
  );
  return data;
}

export async function updatePrioritizationTiers(
  tiers: PrioritizationTiers
): Promise<PrioritizationTiers> {
  const { data } = await apiClient.put<PrioritizationTiers>(
    "/api/settings/prioritization-tiers",
    tiers
  );
  return data;
}

/** Criticality rules keyed by inventory field value: {field_key: {value: weight}}, weights 1-10. */
export type CriticalityRules = Record<string, Record<string, number>>;

export interface NodeCriticalitySettings {
  rules: CriticalityRules;
  /** What an unmatched value scores (the Node criticality page's "5, average" default). */
  default_weight: number;
}

export interface CriticalityValue {
  value: string;
  host_count: number;
  /** Current weight for this value, or null when unset (scores default_weight). */
  weight: number | null;
  /** What the telecom catalog rates this value (node types only) and the entry it matched.
   *  This is what the value scores when no explicit weight is set. Null = no match. */
  catalog_weight?: number | null;
  catalog_entry?: string | null;
}

export interface CriticalityField {
  field_key: string;
  label: string;
  values: CriticalityValue[];
}

export interface NodeCriticalityValues {
  fields: CriticalityField[];
}

export async function getNodeCriticality(): Promise<NodeCriticalitySettings> {
  const { data } = await apiClient.get<NodeCriticalitySettings>("/api/settings/node-criticality");
  return data;
}

export async function updateNodeCriticality(
  rules: CriticalityRules
): Promise<NodeCriticalitySettings> {
  const { data } = await apiClient.put<NodeCriticalitySettings>("/api/settings/node-criticality", {
    rules,
  });
  return data;
}

export async function getNodeCriticalityValues(): Promise<NodeCriticalityValues> {
  const { data } = await apiClient.get<NodeCriticalityValues>(
    "/api/settings/node-criticality/values"
  );
  return data;
}

export async function getDashboardSummary(lob?: string): Promise<DashboardSummary> {
  const { data } = await apiClient.get<DashboardSummary>("/api/dashboard/summary", {
    params: lob ? { lob } : {},
  });
  return data;
}

export async function getDashboardActivity(days = 7): Promise<DashboardActivity> {
  const { data } = await apiClient.get<DashboardActivity>("/api/dashboard/activity", {
    params: { days },
  });
  return data;
}

export interface SourceCount {
  source: string;
  count: number;
}

export interface AiBackfillStatus {
  status: "idle" | "running" | "complete" | "cancelled" | "failed";
  total: number;
  /** Attempts, not successes — the ai_scored/fell_back pair is the real outcome. */
  done: number;
  ai_scored: number;
  fell_back: number;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  note: string | null;
  rank_source: string | null;
}

export interface PrioritizationCoverage {
  total_groups: number;
  scored: number;
  unscored: number;
  ai_scored: number;
  ai_pending: number;
  ranked: number;
  /** Model calls a backfill would make — one per dedup_key, not per group. */
  pending_dedup_keys: number;
  by_source: SourceCount[];
  blocked_reason: string | null;
  backfill: AiBackfillStatus;
}



/** One line in the notification centre — see backend/app/api/routes/system.py. */
export interface SystemNotification {
  id: string;
  level: "error" | "warning" | "success" | "info";
  title: string;
  detail: string | null;
  source: "ranking" | "model" | "feeds" | "email" | "imports";
  at: string | null;
  action_path: string | null;
  action_label: string | null;
  /** 0..1 for an in-flight job; null for everything else. */
  progress: number | null;
  progress_label: string | null;
}

export interface SystemNotifications {
  items: SystemNotification[];
  error_count: number;
  warning_count: number;
  running: boolean;
}

export interface AttackSurfaceVuln {
  id: string;
  vulnerability_name: string;
  max_severity: string;
  priority_bucket: string | null;
  is_kev: boolean;
  risk_score: number | null;
  cve_list: string[];
}

export interface AttackSurfaceService {
  /** Null for the host-local bucket (is_local true). */
  port: number | null;
  protocol: string | null;
  service: string;
  is_local: boolean;
  vulnerabilities: AttackSurfaceVuln[];
}

export interface AttackSurface {
  host_id: string;
  host_name: string;
  lob: string | null;
  node_type: string | null;
  owner: string | null;
  criticality: string | null;
  services: AttackSurfaceService[];
}

export async function getAttackSurface(hostId: string): Promise<AttackSurface> {
  const { data } = await apiClient.get<AttackSurface>(`/api/hosts/${hostId}/attack-surface`);
  return data;
}

export async function getSystemNotifications(): Promise<SystemNotifications> {
  const { data } = await apiClient.get<SystemNotifications>("/api/system/notifications");
  return data;
}

export async function getDashboardMetrics(lob?: string): Promise<DashboardMetrics> {
  const { data } = await apiClient.get<DashboardMetrics>("/api/dashboard/metrics", {
    params: lob ? { lob } : {},
  });
  return data;
}

export async function listDashboardDimensions(): Promise<DimensionOption[]> {
  const { data } = await apiClient.get<DimensionOption[]>("/api/dashboard/dimensions");
  return data;
}

export async function getDashboardDimension(
  fieldKey: string,
  lob?: string,
  limit = 12
): Promise<DimensionBreakdown> {
  const { data } = await apiClient.get<DimensionBreakdown>("/api/dashboard/dimension", {
    params: { field_key: fieldKey, limit, ...(lob ? { lob } : {}) },
  });
  return data;
}

// ---------------------------------------------------------------------------
// Assets (hosts, reverse of vulnerabilities: one host -> many vulnerabilities)
// ---------------------------------------------------------------------------

export interface AssetSummary {
  id: string;
  host_ip: string | null;
  host_fqdn: string | null;
  netbios_name: string | null;
  node_type: string | null;
  owner: string | null;
  lob: string | null;
  /** Analyst-assigned per-asset criticality: critical|high|medium|low|info. */
  criticality: string | null;
  /**
   * Every inventory template field except node_type/owner, which the inventory match
   * promotes to real host columns. Keyed by the template's field_key.
   */
  custom_fields: Record<string, unknown>;
  severity_counts: CountBucket[];
  /** Effective node criticality 1-10 used by scoring, and where it came from. */
  node_criticality?: number | null;
  node_criticality_source?: "asset_label" | "rule" | "telecom_catalog" | "default" | null;
  node_criticality_reason?: string | null;
  scanner_uuid?: string | null;
  mac_address?: string | null;
  operating_system?: string | null;
  /** When a scan last covered this asset, and whether that scan was credentialed. */
  last_scanned_at?: string | null;
  last_credentialed?: boolean | null;
  scan_count?: number;
}

export interface AssetListResponse {
  total: number;
  items: AssetSummary[];
}

export interface AssetDetail extends AssetSummary {
  vulnerability_groups: UniqueVulnerability[];
}

export interface AssetFilters {
  lob?: string;
  node_type?: string;
  owner?: string;
  criticality?: string;
  search?: string;
  /** "yes" = scanned at least once, "no" = only known from an inventory. */
  scanned?: string;
  /** Column filters as JSON. */
  cf?: string;
}

export async function getHostFacets(column: string, params: Record<string, unknown>): Promise<{ value: string; count: number }[]> {
  const { data } = await apiClient.get("/api/hosts/facets", { params: { ...params, column } });
  return data;
}

export async function listHosts(
  filters: AssetFilters,
  limit = 100,
  offset = 0
): Promise<AssetListResponse> {
  const { data } = await apiClient.get<AssetListResponse>("/api/hosts", {
    params: { ...filters, limit, offset },
  });
  return data;
}

export async function getHost(id: string): Promise<AssetDetail> {
  const { data } = await apiClient.get<AssetDetail>(`/api/hosts/${id}`);
  return data;
}

export const ASSET_CRITICALITY_LEVELS = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
] as const;

/** PATCHes the per-asset criticality on the inventory hosts table. */
export async function updateHostCriticality(
  id: string,
  criticality: string | null
): Promise<AssetSummary> {
  const { data } = await apiClient.patch<AssetSummary>(`/api/hosts/${id}`, {
    criticality,
  });
  return data;
}

export interface BreakdownRow {
  key: string;
  total: number;
  statuses: CountBucket[];
}

export interface DashboardBreakdown {
  lob: string | null;
  group_by: string;
  status_dimension: string;
  rows: BreakdownRow[];
}

export async function getDashboardBreakdown(params: {
  group_by: string;
  lob?: string;
  status_dimension?: string;
}): Promise<DashboardBreakdown> {
  const { data } = await apiClient.get<DashboardBreakdown>("/api/dashboard/breakdown", {
    params,
  });
  return data;
}

// ---------------------------------------------------------------------------
// Contacts + Email templates
// ---------------------------------------------------------------------------

export interface ScopeFilters {
  [fieldKey: string]: string[];
}

export interface Contact {
  id: string;
  name: string;
  email: string;
  role: string | null;
  contact_type_id: string | null;
  contact_type_name: string | null;
  lob_id: string | null;
  lob_name: string | null;
  scope_mode: string;
  scope_lob_id: string | null;
  scope_filters: ScopeFilters;
  created_at: string;
}

export interface ContactCreate {
  name: string;
  email: string;
  role?: string | null;
  contact_type_id?: string | null;
  lob_id?: string | null;
  scope_mode?: string;
  scope_lob_id?: string | null;
  scope_filters?: ScopeFilters;
}

export type ContactUpdate = Partial<ContactCreate>;

export interface EmailTemplate {
  id: string;
  name: string;
  subject: string;
  body: string;
  lob_id: string | null;
  lob_name: string | null;
  scope_mode: string;
  scope_lob_id: string | null;
  scope_filters: ScopeFilters;
  to_contact_ids: string[];
  cc_contact_ids: string[];
  created_at: string;
  updated_at: string;
}

export interface EmailTemplateCreate {
  name: string;
  subject: string;
  body: string;
  scope_mode?: string;
  scope_lob_id?: string | null;
  scope_filters?: ScopeFilters;
  to_contact_ids?: string[];
  cc_contact_ids?: string[];
}

export type EmailTemplateUpdate = Partial<EmailTemplateCreate>;

export interface ScopeField {
  field_key: string;
  label: string;
  source: "group" | "inventory" | "scan";
  values: string[];
}

export interface DigestGroupRow {
  vulnerability_name: string;
  max_severity: string;
  host_count: number;
  lob: string;
  owner: string | null;
}

export interface DigestRecipient {
  id: string;
  name: string;
  email: string;
  role: string | null;
  lob_name: string | null;
  group_count: number;
}

export interface EmailTemplatePreview {
  group_count: number;
  total_count: number;
  severity_breakdown: CountBucket[];
  sample_groups: DigestGroupRow[];
  rendered_subject: string;
  rendered_html: string;
  to_recipients: DigestRecipient[];
  cc_recipients: DigestRecipient[];
}

export interface ScopeCountRequest {
  scope_mode: string;
  scope_lob_id: string | null;
  scope_filters: ScopeFilters;
}

export interface ScopeCountResult {
  matched_count: number;
  total_count: number;
  severity_breakdown: CountBucket[];
}

export interface SendFailure {
  recipient: string;
  error: string;
}

export interface SendResult {
  sent: number;
  failed: SendFailure[];
}

export async function listContacts(lobId?: string): Promise<Contact[]> {
  const { data } = await apiClient.get<Contact[]>("/api/contacts", {
    params: lobId ? { lob_id: lobId } : {},
  });
  return data;
}

export async function createContact(payload: ContactCreate): Promise<Contact> {
  const { data } = await apiClient.post<Contact>("/api/contacts", payload);
  return data;
}

export async function updateContact(
  id: string,
  payload: ContactUpdate
): Promise<Contact> {
  const { data } = await apiClient.patch<Contact>(`/api/contacts/${id}`, payload);
  return data;
}

export async function deleteContact(id: string): Promise<void> {
  await apiClient.delete(`/api/contacts/${id}`);
}

export interface ContactType {
  id: string;
  key: string;
  label: string;
  scope: string;
  is_builtin: boolean;
  created_at: string;
  in_use: number;
}

export interface ContactTypeCreate {
  key: string;
  label: string;
  scope: string;
}

export type ContactTypeUpdate = Partial<Pick<ContactType, "label" | "scope">>;

export async function listContactTypes(): Promise<ContactType[]> {
  const { data } = await apiClient.get<ContactType[]>("/api/contact-types");
  return data;
}

export async function createContactType(payload: ContactTypeCreate): Promise<ContactType> {
  const { data } = await apiClient.post<ContactType>("/api/contact-types", payload);
  return data;
}

export async function updateContactType(
  id: string,
  payload: ContactTypeUpdate
): Promise<ContactType> {
  const { data } = await apiClient.patch<ContactType>(`/api/contact-types/${id}`, payload);
  return data;
}

export async function deleteContactType(id: string): Promise<void> {
  await apiClient.delete(`/api/contact-types/${id}`);
}

export async function listEmailTemplates(lobId?: string): Promise<EmailTemplate[]> {
  const { data } = await apiClient.get<EmailTemplate[]>("/api/email-templates", {
    params: lobId ? { lob_id: lobId } : {},
  });
  return data;
}

export async function createEmailTemplate(
  payload: EmailTemplateCreate
): Promise<EmailTemplate> {
  const { data } = await apiClient.post<EmailTemplate>("/api/email-templates", payload);
  return data;
}

export async function updateEmailTemplate(
  id: string,
  payload: EmailTemplateUpdate
): Promise<EmailTemplate> {
  const { data } = await apiClient.patch<EmailTemplate>(
    `/api/email-templates/${id}`,
    payload
  );
  return data;
}

export async function deleteEmailTemplate(id: string): Promise<void> {
  await apiClient.delete(`/api/email-templates/${id}`);
}

export async function listScopeFields(): Promise<ScopeField[]> {
  const { data } = await apiClient.get<ScopeField[]>("/api/email-templates/fields");
  return data;
}

export async function scopeCount(payload: ScopeCountRequest): Promise<ScopeCountResult> {
  const { data } = await apiClient.post<ScopeCountResult>(
    "/api/email-templates/scope-count",
    payload
  );
  return data;
}

export async function previewEmailTemplate(id: string): Promise<EmailTemplatePreview> {
  const { data } = await apiClient.post<EmailTemplatePreview>(
    `/api/email-templates/${id}/preview`
  );
  return data;
}

export async function sendEmailTemplate(id: string): Promise<SendResult> {
  const { data } = await apiClient.post<SendResult>(`/api/email-templates/${id}/send`);
  return data;
}

// ---------------------------------------------------------------------------
// Lines of Business
// ---------------------------------------------------------------------------

export interface LineOfBusiness {
  id: string;
  name: string;
  description: string | null;
  is_active: boolean;
  sort_order: number;
  created_at: string;
}

export interface LineOfBusinessCreate {
  name: string;
  description?: string | null;
  sort_order?: number;
}

export interface LineOfBusinessUpdate {
  name?: string;
  description?: string | null;
  is_active?: boolean;
  sort_order?: number;
}

export async function listLobs(includeInactive = false): Promise<LineOfBusiness[]> {
  const { data } = await apiClient.get<LineOfBusiness[]>("/api/lobs", {
    params: { include_inactive: includeInactive },
  });
  return data;
}

export async function getLob(id: string): Promise<LineOfBusiness> {
  const { data } = await apiClient.get<LineOfBusiness>(`/api/lobs/${id}`);
  return data;
}

export async function createLob(payload: LineOfBusinessCreate): Promise<LineOfBusiness> {
  const { data } = await apiClient.post<LineOfBusiness>("/api/lobs", payload);
  return data;
}

export async function deleteLob(id: string): Promise<void> {
  await apiClient.delete(`/api/lobs/${id}`);
}

export async function updateLob(
  id: string,
  patch: LineOfBusinessUpdate
): Promise<LineOfBusiness> {
  const { data } = await apiClient.patch<LineOfBusiness>(`/api/lobs/${id}`, patch);
  return data;
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

export interface InventoryImport {
  progress?: { stage?: string; percent?: number; rows?: number; rows_total?: number } | null;
  id: string;
  lob_id: string;
  filename: string;
  file_format: string;
  status: string;
  detected_columns: string[];
  /** The applied ColumnMapping, or {} before the mapping step has been run. Note the
   *  field_map inside it is keyed by TEMPLATE FIELD, valued by inventory column. */
  column_mapping: Partial<ColumnMapping>;
  row_count: number;
  matched_count: number;
  unmatched_count: number;
  error_message: string | null;
  uploaded_at: string;
}

export interface InventoryUpload extends InventoryImport {
  sample_rows: Record<string, string>[];
}

export interface ColumnMapping {
  host_id_column: string;
  host_id_field: "fqdn" | "ip" | "netbios";
  field_map: Record<string, string>;
}

export interface InventoryRecord {
  id: string;
  host_identifier: string | null;
  matched_host_asset_id: string | null;
  row: Record<string, string>;
  mapped_fields: Record<string, string>;
  severity_counts: CountBucket[];
}

export async function uploadInventory(
  lobId: string,
  file: File,
  progress?: (percent: number) => void
): Promise<InventoryUpload> {
  const formData = new FormData();
  formData.append("file", file);
  const { data } = await apiClient.post<InventoryUpload>(
    `/api/lobs/${lobId}/inventory/upload`,
    formData,
    { onUploadProgress: ({ loaded, total }) => progress?.(Math.min(100, 100 * loaded / (total || file.size || 1))) }
  );
  return data;
}

export async function listInventory(lobId: string): Promise<InventoryImport[]> {
  const { data } = await apiClient.get<InventoryImport[]>(`/api/lobs/${lobId}/inventory`);
  return data;
}

export async function deleteInventory(inventoryId: string): Promise<void> {
  await apiClient.delete(`/api/inventory/${inventoryId}`);
}

export async function applyInventoryMapping(
  inventoryId: string,
  mapping: ColumnMapping
): Promise<InventoryImport> {
  const { data } = await apiClient.post<InventoryImport>(
    `/api/inventory/${inventoryId}/apply-mapping`,
    mapping
  );
  return data;
}

/** Returns the import plus a sample of its rows, so the mapping form can be reopened for
 *  any import — not only the one just uploaded. */
export async function getInventory(inventoryId: string): Promise<InventoryUpload> {
  const { data } = await apiClient.get<InventoryUpload>(`/api/inventory/${inventoryId}`);
  return data;
}

export async function listInventoryRecords(
  inventoryId: string,
  matched?: boolean
): Promise<InventoryRecord[]> {
  const { data } = await apiClient.get<InventoryRecord[]>(
    `/api/inventory/${inventoryId}/records`,
    { params: matched === undefined ? {} : { matched } }
  );
  return data;
}

// Hosts that appeared in this LOB's scans but were NOT matched by any inventory row -
// the reverse view of InventoryRecord.matched_host_asset_id.
export interface UnmatchedScanHost {
  id: string;
  host_ip: string | null;
  host_fqdn: string | null;
  netbios_name: string | null;
  severity_counts: CountBucket[];
}

export async function listUnmatchedScanHosts(lobId: string): Promise<UnmatchedScanHost[]> {
  const { data } = await apiClient.get<UnmatchedScanHost[]>(
    `/api/lobs/${lobId}/inventory/unmatched-scan-hosts`
  );
  return data;
}

// ---------------------------------------------------------------------------
// AI settings (Ollama)
// ---------------------------------------------------------------------------

export interface AiSettings {
  ai_provider: string;
  ai_model: string;
  ollama_base_url: string;
  last_error: string | null;
  last_error_at: string | null;
}

export interface AiTestResult {
  ok: boolean;
  detail: string;
  model_count: number;
}

export async function getAiSettings(): Promise<AiSettings> {
  const { data } = await apiClient.get<AiSettings>("/api/ai/settings");
  return data;
}

export async function updateAiSettings(patch: Partial<AiSettings>): Promise<AiSettings> {
  const { data } = await apiClient.put<AiSettings>("/api/ai/settings", patch);
  return data;
}

export async function listAiModels(): Promise<string[]> {
  const { data } = await apiClient.get<{ models: string[] }>("/api/ai/models");
  return data.models;
}

export async function testAiConnection(): Promise<AiTestResult> {
  const { data } = await apiClient.post<AiTestResult>("/api/ai/test");
  return data;
}

// ---------------------------------------------------------------------------
// Grouping settings (dedup fields)
// ---------------------------------------------------------------------------

export async function getDedupFields(): Promise<string[]> {
  const { data } = await apiClient.get<{ dedup_fields: string[] }>(
    "/api/settings/dedup-fields"
  );
  return data.dedup_fields;
}

export async function updateDedupFields(fields: string[]): Promise<string[]> {
  const { data } = await apiClient.put<{ dedup_fields: string[] }>(
    "/api/settings/dedup-fields",
    { dedup_fields: fields }
  );
  return data.dedup_fields;
}

export async function rebuildGroups(): Promise<{ touched_dedup_keys: number }> {
  const { data } = await apiClient.post<{ touched_dedup_keys: number }>(
    "/api/settings/dedup-fields/rebuild"
  );
  return data;
}

export async function listTemplateFields(): Promise<VulnFieldDefinition[]> {
  const { data } = await apiClient.get<VulnFieldDefinition[]>("/api/templates/fields");
  return data;
}

export async function createTemplateField(
  payload: VulnFieldDefinitionCreate
): Promise<VulnFieldDefinition> {
  const { data } = await apiClient.post<VulnFieldDefinition>("/api/templates/fields", payload);
  return data;
}

export async function updateTemplateField(
  id: string,
  patch: VulnFieldDefinitionUpdate
): Promise<VulnFieldDefinition> {
  const { data } = await apiClient.patch<VulnFieldDefinition>(
    `/api/templates/fields/${id}`,
    patch
  );
  return data;
}

export async function deleteTemplateField(id: string): Promise<void> {
  await apiClient.delete(`/api/templates/fields/${id}`);
}

export async function listSopRules(): Promise<SopRule[]> {
  const { data } = await apiClient.get<SopRule[]>("/api/sop-rules");
  return data;
}

export async function createSopRule(payload: SopRuleCreate): Promise<SopRule> {
  const { data } = await apiClient.post<SopRule>("/api/sop-rules", payload);
  return data;
}

export async function updateSopRule(id: string, patch: SopRuleUpdate): Promise<SopRule> {
  const { data } = await apiClient.patch<SopRule>(`/api/sop-rules/${id}`, patch);
  return data;
}

export async function deleteSopRule(id: string): Promise<void> {
  await apiClient.delete(`/api/sop-rules/${id}`);
}

// --- Risk scoring weights -------------------------------------------------
// Mirrors backend/app/schemas/scoring_weights.py. Labels, help text and defaults come from
// the server so the page never hardcodes numbers that live in scoring.py.

export interface SignalMeta {
  key: string;
  label: string;
  help: string;
}

export interface EvidenceTierMeta {
  key: string;
  label: string;
}

export interface ScoringOptions {
  host_count_cap: number;
  use_epss_percentile: boolean;
  redistribute_when_no_evidence: boolean;
  sop_mode: "adjust" | "override";
  sop_max_bucket_shift: number;
  /** Which signals take part in the score; a disabled signal contributes 0 regardless of
   *  its weight (the on/off switches on the Scoring page). */
  enabled_signals: string[];
  /** Risk score at or above which a vulnerability is "prioritized" on the LOB page. */
  prioritize_threshold: number;
  /** Node criticality (1-10) at or above which a vulnerability exploited in the wild is
   *  floored at Critical instead of High. 0 = off. */
  critical_node_floor: number;
  /** Without an ExPRT rating, CVE risk = share x EPSS + (1 - share) x CVSS. */
  fallback_epss_share: number;
  /** The most compensating controls may take off a score, as a fraction (0-0.9). */
  max_control_reduction: number;
  /** Signals the saved enabled_signals list knew about - round-tripped, never edited. */
  known_signals?: string[];
  /** Threat caps: the most a finding may score for its threat rating, whatever node
   *  criticality / blast radius / exposure add. 0 switches one cap off. */
  score_caps_enabled?: boolean;
  score_cap_info?: number;
  score_cap_low?: number;
  score_cap_medium?: number;
}

export interface ScoringConfig {
  weights: Record<string, number>;
  no_evidence_weights: Record<string, number>;
  evidence_tiers: Record<string, number>;
  thresholds: Record<string, number>;
  options: ScoringOptions;
  signals: SignalMeta[];
  evidence_tier_meta: EvidenceTierMeta[];
  default_weights: Record<string, number>;
  default_no_evidence_weights: Record<string, number>;
  default_evidence_tiers: Record<string, number>;
  default_thresholds: Record<string, number>;
  public_rating_rules?: { rating: string; rule: string }[];
}

export interface ScoringConfigUpdate {
  weights?: Record<string, number>;
  no_evidence_weights?: Record<string, number>;
  evidence_tiers?: Record<string, number>;
  thresholds?: Record<string, number>;
  options?: Partial<ScoringOptions>;
}

export interface ScoreContribution {
  key: string;
  label: string;
  weight: number;
  normalized: number;
  points: number;
  detail: string;
}

export interface ScorePreviewRequest {
  epss_score?: number | null;
  epss_percentile?: number | null;
  cvss_v3?: number | null;
  node_criticality?: number | null;
  /** CRITICAL | HIGH | MEDIUM | LOW, or null for "CrowdStrike has no rating". */
  exprt_rating?: string | null;
  host_count?: number;
  control_reduction?: number;
  evidence?: string[];
  weights?: Record<string, number>;
  no_evidence_weights?: Record<string, number>;
  /** Unsaved per-signal on/off state, so the preview reflects a toggle before it is saved. */
  enabled_signals?: string[];
}

export interface ScorePreview {
  score: number;
  bucket: string;
  evidence_tier: string | null;
  evidence_strength: number;
  weights_used: Record<string, number>;
  contributions: ScoreContribution[];
}

export async function getScoringConfig(): Promise<ScoringConfig> {
  const { data } = await apiClient.get<ScoringConfig>("/api/scoring/config");
  return data;
}

export async function updateScoringConfig(
  patch: ScoringConfigUpdate
): Promise<ScoringConfig> {
  const { data } = await apiClient.put<ScoringConfig>("/api/scoring/config", patch);
  return data;
}

export async function previewScore(
  payload: ScorePreviewRequest
): Promise<ScorePreview> {
  const { data } = await apiClient.post<ScorePreview>("/api/scoring/preview", payload);
  return data;
}

// --- Exploitability / threat-intel settings -------------------------------
// Mirrors backend/app/schemas/exploit_settings.py. API keys are write-only: the server
// only ever sends back {configured, hint, source}, never the key, so the UI must treat a
// blank key field as "leave unchanged" and clear via the explicit clear_* flags.

export interface ApiKeyStatus {
  configured: boolean;
  hint: string | null;
  source: "db" | "env" | "none";
}

export interface ExploitIntelSettings {
  vulncheck_key: ApiKeyStatus;
  greynoise_key: ApiKeyStatus;
  nvd_key?: ApiKeyStatus | null;
  exploitdb_csv_url: string;
  metasploit_modules_url: string;
  nuclei_templates_url: string;
  github_poc_url: string;
  vulncheck_kev_url: string;
  greynoise_api_base: string;
  kev_feed_url: string;
  epss_api_base: string;
  nvd_api_base: string;
  circl_api_base: string;
  epss_cache_ttl_hours: number;
  kev_cache_ttl_hours: number;
  exploit_ref_cache_ttl_hours: number;
  greynoise_cache_ttl_hours: number;
  github_poc_cache_ttl_hours: number;
  circl_cache_ttl_hours: number;
}

export interface ExploitIntelSettingsUpdate {
  vulncheck_api_key?: string;
  greynoise_api_key?: string;
  clear_vulncheck_api_key?: boolean;
  clear_greynoise_api_key?: boolean;
  nvd_api_key?: string;
  clear_nvd_api_key?: boolean;
  exploitdb_csv_url?: string;
  metasploit_modules_url?: string;
  nuclei_templates_url?: string;
  github_poc_url?: string;
  vulncheck_kev_url?: string;
  greynoise_api_base?: string;
  kev_feed_url?: string;
  epss_api_base?: string;
  nvd_api_base?: string;
  circl_api_base?: string;
  epss_cache_ttl_hours?: number;
  kev_cache_ttl_hours?: number;
  exploit_ref_cache_ttl_hours?: number;
  greynoise_cache_ttl_hours?: number;
  github_poc_cache_ttl_hours?: number;
  circl_cache_ttl_hours?: number;
}

export type IntelSourceId =
  | "cisa_kev"
  | "vulncheck_kev"
  | "exploitdb"
  | "metasploit"
  | "nuclei"
  | "github_poc"
  | "nvd_poc"
  | "nvd"
  | "circl"
  | "greynoise"
  | "epss";

export interface IntelSourceStatus {
  id: IntelSourceId;
  label: string;
  description: string;
  url: string | null;
  requires_key: boolean;
  key_configured: boolean;
  key_source: string | null;
  enabled: boolean;
  cached_entries: number | null;
  last_refreshed_at: string | null;
  unique_cves_searched: number;
  hits: number;
  misses: number;
}

export interface ExploitTestResult {
  ok: boolean;
  detail: string;
  count: number;
}

export async function getExploitIntelSettings(): Promise<ExploitIntelSettings> {
  const { data } = await apiClient.get<ExploitIntelSettings>(
    "/api/exploit-intel/settings"
  );
  return data;
}

export async function updateExploitIntelSettings(
  patch: ExploitIntelSettingsUpdate
): Promise<ExploitIntelSettings> {
  const { data } = await apiClient.put<ExploitIntelSettings>(
    "/api/exploit-intel/settings",
    patch
  );
  return data;
}

export async function listIntelSources(): Promise<IntelSourceStatus[]> {
  const { data } = await apiClient.get<{ sources: IntelSourceStatus[] }>(
    "/api/exploit-intel/sources"
  );
  return data.sources;
}

export async function testIntelSource(
  sourceId: IntelSourceId
): Promise<ExploitTestResult> {
  const { data } = await apiClient.post<ExploitTestResult>(
    `/api/exploit-intel/test/${sourceId}`
  );
  return data;
}

// --- Telecom node criticality catalog --------------------------------------
// Mirrors backend/app/schemas/grouping_settings.py (Telecom*). The method and every rating
// come from the server; telecomCriticality() below repeats the formula only so an unsaved
// edit can show its effect immediately.

export interface TelecomFactor {
  key: string;
  label: string;
  help: string;
  weight: number;
  default_weight: number;
  /** What ratings 1..5 mean for this factor, in telecom terms. */
  levels?: string[];
}

export interface TelecomMatchedValue {
  value: string;
  host_count: number;
  overridden_by_rule: boolean;
}

export interface TelecomEntry {
  id: string;
  name: string;
  domain: string;
  aliases: string[];
  factors: Record<string, number>;
  default_factors: Record<string, number> | null;
  rationale: string;
  criticality: number;
  builtin: boolean;
  overridden: boolean;
  matched_values: TelecomMatchedValue[];
}

export interface TelecomInventoryRow {
  value: string;
  host_count: number;
  match: "manual" | "auto" | "none";
  entry_id: string | null;
  entry_name: string | null;
  catalog_criticality: number | null;
  /** Explicit 1-10 override for this exact value; wins over the catalog. */
  rule_weight: number | null;
  effective_criticality: number;
  suggestions: { id: string; name: string; criticality: number }[];
  /** The 1-5 ratings behind the catalog level, and whether they were set for this node type. */
  factors?: Record<string, number> | null;
  rated?: boolean;
}

export interface TelecomProfile {
  enabled: boolean;
  inventory: TelecomInventoryRow[];
  factors: TelecomFactor[];
  entries: TelecomEntry[];
  unmatched_values: TelecomMatchedValue[];
  default_weight: number;
  peak_share: number;
  default_peak_share: number;
  formula: string;
  /** Criticality by an asset column other than node type (OEM, MSP, LOB): each value with its host count and rule. */
  rule_fields?: { field_key: string; label: string; values: { value: string; host_count: number; weight: number | null }[] }[];
  /** Set on a save that changed a rule: the assets and vulnerabilities rescored at once. */
  rescore?: { hosts: number; vulnerabilities: number; background: boolean } | null;
}

export interface TelecomCustomEntry {
  id?: string | null;
  name: string;
  domain: string;
  aliases: string[];
  factors: Record<string, number>;
  rationale: string;
}

export interface TelecomProfileUpdate {
  enabled?: boolean;
  factor_weights?: Record<string, number>;
  peak_share?: number;
  /** {inventory value: entry id}; null removes a manual mapping. */
  mappings?: Record<string, string | null>;
  /** {inventory value: 1-10}; null removes the override. */
  node_type_rules?: Record<string, number | null>;
  /** {field key (oem, support_org, lob): {value: 1-10 or null to remove}}. */
  field_rules?: Record<string, Record<string, number | null>>;
  custom_entries?: TelecomCustomEntry[];
  factor_overrides?: Record<string, Record<string, number>>;
  /** {node type: {factor key: 1-5}}; null goes back to the catalog's ratings. */
  node_type_factors?: Record<string, Record<string, number> | null>;
}

export interface TelecomResolve {
  node_type: string;
  matched: boolean;
  entry_id: string | null;
  entry_name: string | null;
  criticality: number;
  reason: string;
}

export async function getTelecomProfile(): Promise<TelecomProfile> {
  const { data } = await apiClient.get<TelecomProfile>("/api/settings/telecom-criticality");
  return data;
}

export async function updateTelecomProfile(
  payload: TelecomProfileUpdate
): Promise<TelecomProfile> {
  const { data } = await apiClient.put<TelecomProfile>(
    "/api/settings/telecom-criticality",
    payload
  );
  return data;
}

export async function resolveTelecomNodeType(nodeType: string): Promise<TelecomResolve> {
  const { data } = await apiClient.get<TelecomResolve>(
    "/api/settings/telecom-criticality/resolve",
    { params: { node_type: nodeType } }
  );
  return data;
}

/** Same arithmetic as backend telecom_catalog.criticality_from_factors. */
export function telecomCriticality(
  factors: Record<string, number>,
  weights: Record<string, number>,
  peakShare: number
): number {
  const keys = Object.keys(weights);
  const total = keys.reduce((sum, key) => sum + (weights[key] ?? 0), 0);
  if (total <= 0) return 5;
  const scaled = (key: string) => (Math.min(5, Math.max(1, factors[key] ?? 3)) - 1) / 4;
  const average = keys.reduce((sum, key) => sum + weights[key] * scaled(key), 0) / total;
  const peak = Math.max(...keys.filter((key) => weights[key] > 0).map(scaled));
  const blended = (1 - peakShare) * average + peakShare * peak;
  // Python's round() is banker's rounding; a .5 boundary differing by one is corrected the
  // moment the profile is saved and the server's numbers come back.
  return Math.min(10, Math.max(1, Math.round(1 + 9 * blended)));
}

// --- CrowdStrike Falcon ------------------------------------------------------
// Mirrors backend/app/schemas/crowdstrike.py. The API client ID and secret are write-only,
// exactly like the feed API keys above.

export interface CrowdStrikeSettings {
  api_base: string;
  client_id: ApiKeyStatus;
  client_secret: ApiKeyStatus;
  use_intel_api: boolean;
  telecom_actors: string[];
  default_telecom_actors: string[];
}

export interface CrowdStrikeSettingsUpdate {
  api_base?: string;
  client_id?: string;
  client_secret?: string;
  clear_credentials?: boolean;
  use_intel_api?: boolean;
  telecom_actors?: string[];
}

export interface CrowdStrikeSyncState {
  status: "running" | "complete" | "failed";
  started_at?: string | null;
  finished_at?: string | null;
  cves_written?: number;
  scan_cves?: number;
  scan_cves_covered?: number;
  mode?: "incremental" | "full";
  crowdstrike_rated?: number;
  sent_to_public?: number;
  rescored?: number;
  to_look_up?: number;
  looked_up?: number;
  targeted_cves?: number;
  intel_cves?: number;
  notes?: string[];
  error?: string;
}

export interface CrowdStrikeStatus {
  configured: boolean;
  sync: CrowdStrikeSyncState | null;
  total_cves: number;
  by_exprt: Record<string, number>;
  actively_used: number;
  cisa_kev: number;
  with_actors: number;
  telecom_actor_cves: number;
  last_synced_at: string | null;
  scan_cves: number;
  scan_cves_covered: number;
}

export interface CrowdStrikeCve {
  cve_id: string;
  exprt_rating: string | null;
  exploit_status: number | null;
  exploit_status_label: string | null;
  base_score: number | null;
  severity: string | null;
  is_cisa_kev: boolean;
  actors: string[];
  telecom_actors: string[];
  description: string | null;
  remediation: { title?: string; action?: string; reference?: string; link?: string }[];
  vendor_advisory: string[];
  references: string[];
  sensor_host_count: number;
  source: string;
  synced_at: string | null;
  in_scans: boolean;
}

export async function getCrowdStrikeSettings(): Promise<CrowdStrikeSettings> {
  const { data } = await apiClient.get<CrowdStrikeSettings>("/api/crowdstrike/settings");
  return data;
}

export async function updateCrowdStrikeSettings(
  payload: CrowdStrikeSettingsUpdate
): Promise<CrowdStrikeSettings> {
  const { data } = await apiClient.put<CrowdStrikeSettings>("/api/crowdstrike/settings", payload);
  return data;
}

export async function testCrowdStrike(): Promise<ExploitTestResult> {
  const { data } = await apiClient.post<ExploitTestResult>("/api/crowdstrike/test");
  return data;
}

export async function getCrowdStrikeStatus(): Promise<CrowdStrikeStatus> {
  const { data } = await apiClient.get<CrowdStrikeStatus>("/api/crowdstrike/status");
  return data;
}

export async function startCrowdStrikeSync(full: boolean): Promise<CrowdStrikeStatus> {
  const { data } = await apiClient.post<CrowdStrikeStatus>("/api/crowdstrike/sync", { full });
  return data;
}

export async function importCrowdStrikeCsv(file: File): Promise<CrowdStrikeStatus> {
  const formData = new FormData();
  formData.append("file", file);
  const { data } = await apiClient.post<CrowdStrikeStatus>("/api/crowdstrike/import", formData);
  return data;
}

export async function listCrowdStrikeCves(params: {
  search?: string;
  exprt?: string;
  in_scans_only?: boolean;
  limit?: number;
  offset?: number;
}): Promise<{ total: number; items: CrowdStrikeCve[] }> {
  const { data } = await apiClient.get<{ total: number; items: CrowdStrikeCve[] }>(
    "/api/crowdstrike/cves",
    { params }
  );
  return data;
}

// --- Telecom intel & compensating controls -----------------------------------
// Mirrors backend/app/schemas/risk_context.py.

export interface TelecomIntelEntry {
  cve_id: string;
  campaign: string | null;
  source: string | null;
  url: string | null;
  note: string | null;
  origin: "seed" | "manual" | "import";
  is_active: boolean;
  affected_vulnerabilities: number;
}

export interface WeaknessPattern {
  id: string;
  label: string;
  why: string;
  affected_vulnerabilities: number;
}

export interface TelecomIntel {
  entries: TelecomIntelEntry[];
  patterns: WeaknessPattern[];
}

export async function getTelecomIntel(): Promise<TelecomIntel> {
  const { data } = await apiClient.get<TelecomIntel>("/api/telecom-intel");
  return data;
}

export async function saveTelecomIntel(
  entry: Partial<TelecomIntelEntry> & { cve_id: string }
): Promise<TelecomIntelEntry> {
  const { data } = await apiClient.put<TelecomIntelEntry>("/api/telecom-intel", entry);
  return data;
}

export async function deleteTelecomIntel(cveId: string): Promise<void> {
  await apiClient.delete(`/api/telecom-intel/${cveId}`);
}

export async function importTelecomIntel(file: File): Promise<TelecomIntel> {
  const formData = new FormData();
  formData.append("file", file);
  const { data } = await apiClient.post<TelecomIntel>("/api/telecom-intel/import", formData);
  return data;
}

export interface ControlScope {
  node_types: string[];
  lobs: string[];
  cves: string[];
  plugin_ids: string[];
  name_contains: string;
}

export interface CompensatingControl {
  id: string;
  name: string;
  description: string | null;
  reduction_pct: number;
  scope: ControlScope;
  is_active: boolean;
  review_by: string | null;
  expired: boolean;
  covered_vulnerabilities: number;
}

export type CompensatingControlInput = Omit<
  CompensatingControl,
  "id" | "expired" | "covered_vulnerabilities"
>;

export async function listControls(): Promise<CompensatingControl[]> {
  const { data } = await apiClient.get<CompensatingControl[]>("/api/compensating-controls");
  return data;
}

export async function getControlOptions(): Promise<{ node_types: string[]; lobs: string[] }> {
  const { data } = await apiClient.get("/api/compensating-controls/options");
  return data;
}

export async function saveControl(
  payload: CompensatingControlInput,
  id?: string
): Promise<CompensatingControl> {
  const { data } = id
    ? await apiClient.put<CompensatingControl>(`/api/compensating-controls/${id}`, payload)
    : await apiClient.post<CompensatingControl>("/api/compensating-controls", payload);
  return data;
}

export async function deleteControl(id: string): Promise<void> {
  await apiClient.delete(`/api/compensating-controls/${id}`);
}

// --- Remediation tracking & CISO overview ------------------------------------
// Mirrors backend/app/schemas/tracking.py.

export interface RemediationPolicy {
  sla_days: Record<string, number>;
  critical_node_threshold: number;
  critical_node_factor: number;
  due_soon_days: number;
  followup_interval_days: number;
  auto_close: boolean;
  close_across_policies: boolean;
}

export type DeadlineState = "overdue" | "due_soon" | "on_track" | "exception" | "resolved" | "unscored";

export interface Tracking {
  group_id: string;
  solution_status: string;
  state: DeadlineState;
  sla_days: number | null;
  due_at: string | null;
  days_left: number | null;
  age_days: number;
  first_seen_at: string | null;
  resolved_at: string | null;
  closed_reason: string | null;
  vendor_name: string | null;
  vendor_case_ref: string | null;
  next_followup_at: string | null;
  last_followup_at: string | null;
  followup_count: number;
  exception_id?: string | null;
  exception_ref: string | null;
  exception_reason: string | null;
  exception_approver: string | null;
  exception_expires_at: string | null;
  hosts_open?: number;
  hosts_fixed?: number;
}

export interface VulnEvent {
  id: string;
  kind: string;
  detail: string;
  actor: string;
  created_at: string;
}

export interface TrackingDetail extends Tracking {
  events: VulnEvent[];
}

export interface DeadlineRow extends Tracking {
  vulnerability_name: string;
  node_type: string;
  lob: string;
  owner: string | null;
  priority_bucket: string | null;
  risk_score: number | null;
  host_count: number;
  cve_list: string[];
}

export interface DeadlineList {
  counts: Record<DeadlineState, number>;
  status_counts: Record<string, number>;
  total: number;
  items: DeadlineRow[];
  lobs?: string[];
  node_types?: string[];
}

export interface CisoBreakdownRow {
  key: string;
  open: number;
  critical: number;
  high: number;
  overdue: number;
  exceptions: number;
  rollout_pending: number;
  no_solution: number;
  no_remark: number;
  new_this_month: number;
  closed_this_week: number;
  remediated_this_month: number;
  hosts_fixed_this_month: number;
  unique_cves: number;
}

export interface CisoOverview {
  as_of: string;
  open_total: number;
  open_by_priority: Record<string, number>;
  unique_cves_open: number;
  closed_this_week: number;
  closed_this_month: number;
  auto_closed_this_month: number;
  remediated_this_week: number;
  remediated_this_month: number;
  verified_this_month: number;
  hosts_fixed_this_week: number;
  hosts_fixed_this_month: number;
  remediation_rate: number | null;
  exception_records: number;
  exceptions_expiring_30d: number;
  new_this_week: number;
  new_this_month: number;
  new_unique_cves_this_month: number;
  overdue: number;
  due_soon: number;
  within_sla: number;
  exceptions: number;
  status_counts: Record<string, number>;
  open_instances: number;
  open_instances_by_priority: Record<string, number>;
  cves_by_priority: Record<string, number>;
  exploited_open: number;
  assets_total: number;
  assets_stale_30d: number;
  assets_uncredentialed: number;
  mean_days_to_close: number | null;
  trend: { week_start: string; opened: number; closed: number; hosts_fixed: number }[];
  dimension: string;
  dimensions: { key: string; label: string }[];
  breakdown: CisoBreakdownRow[];
}

export async function getRemediationPolicy(): Promise<RemediationPolicy> {
  const { data } = await apiClient.get<RemediationPolicy>("/api/remediation-policy");
  return data;
}

export async function updateRemediationPolicy(policy: RemediationPolicy): Promise<RemediationPolicy> {
  const { data } = await apiClient.put<RemediationPolicy>("/api/remediation-policy", policy);
  return data;
}

export async function runFollowups(): Promise<{ followups: number }> {
  const { data } = await apiClient.post("/api/remediation/followups/run");
  return data;
}

export async function listDeadlines(params: {
  state?: string;
  lob?: string;
  status?: string;
  search?: string;
  priority?: string;
  node_type?: string;
  limit?: number;
  offset?: number;
}): Promise<DeadlineList> {
  const { data } = await apiClient.get<DeadlineList>("/api/remediation/deadlines", { params });
  return data;
}

export async function getTracking(groupId: string): Promise<TrackingDetail> {
  const { data } = await apiClient.get<TrackingDetail>(`/api/vulnerabilities/${groupId}/tracking`);
  return data;
}

export async function updateTracking(
  groupId: string,
  patch: {
    solution_status?: string;
    vendor_name?: string;
    vendor_case_ref?: string;
    next_followup_at?: string | null;
    note?: string;
  }
): Promise<TrackingDetail> {
  const { data } = await apiClient.patch<TrackingDetail>(
    `/api/vulnerabilities/${groupId}/tracking`,
    patch
  );
  return data;
}

export async function setException(
  groupId: string,
  payload: { reference: string; reason?: string; approver?: string; expires_at?: string | null }
): Promise<TrackingDetail> {
  const { data } = await apiClient.put<TrackingDetail>(
    `/api/vulnerabilities/${groupId}/exception`,
    payload
  );
  return data;
}

export async function removeException(groupId: string): Promise<TrackingDetail> {
  const { data } = await apiClient.delete<TrackingDetail>(`/api/vulnerabilities/${groupId}/exception`);
  return data;
}

export async function getCisoOverview(by: string, lob?: string): Promise<CisoOverview> {
  const { data } = await apiClient.get<CisoOverview>("/api/dashboard/ciso", {
    params: { by, ...(lob ? { lob } : {}) },
  });
  return data;
}

// --- Scan history, exceptions register, Tenable.sc -------------------------------

export interface HostScan {
  id: string;
  scan_import_id: string;
  scan_name: string | null;
  scan_source: string | null;
  scan_started_at: string | null;
  scan_ended_at: string | null;
  credentialed: boolean | null;
  complete: boolean;
  ip: string | null;
  fqdn: string | null;
  finding_count: number;
}

export async function getHostScans(hostId: string): Promise<HostScan[]> {
  const { data } = await apiClient.get<HostScan[]>(`/api/hosts/${hostId}/scans`);
  return data;
}

export interface RiskExceptionRecord {
  id: string;
  reference: string;
  title: string | null;
  status: "approved" | "pending" | "rejected" | "withdrawn";
  reason: string | null;
  approver: string | null;
  requested_by: string | null;
  approved_at: string | null;
  valid_from: string | null;
  expires_at: string | null;
  scope: {
    cves?: string[];
    plugin_ids?: string[];
    name_contains?: string;
    hosts?: string[];
    node_types?: string[];
    lobs?: string[];
    group_keys?: string[];
  };
  source: "manual" | "upload" | "servicenow";
  in_force: boolean;
  expiring_soon: boolean;
  covered_vulnerabilities: number;
  updated_at: string | null;
}

export interface RiskExceptionInput {
  reference: string;
  title?: string | null;
  status?: string;
  reason?: string | null;
  approver?: string | null;
  requested_by?: string | null;
  expires_at?: string | null;
  cves?: string[];
  plugin_ids?: string[];
  name_contains?: string;
  hosts?: string[];
  node_types?: string[];
  lobs?: string[];
}

export interface TemplateField {
  key: string;
  label: string;
  required: boolean;
  help: string;
}

export interface ImportPreview {
  columns: string[];
  rows: number;
  sample: Record<string, string>[];
  suggested_mapping: Record<string, string>;
}

export interface ImportResult {
  created: number;
  updated: number;
  skipped: number;
  errors: string[];
}

export const EXCEPTION_TEMPLATE_URL = `${apiClient.defaults.baseURL}/api/exceptions/template`;

export async function listExceptions(): Promise<RiskExceptionRecord[]> {
  const { data } = await apiClient.get<RiskExceptionRecord[]>("/api/exceptions");
  return data;
}

export async function saveExceptionRecord(payload: RiskExceptionInput): Promise<RiskExceptionRecord> {
  const { data } = await apiClient.put<RiskExceptionRecord>("/api/exceptions", payload);
  return data;
}

export async function deleteExceptionRecord(id: string): Promise<void> {
  await apiClient.delete(`/api/exceptions/${id}`);
}

export async function getExceptionFields(): Promise<TemplateField[]> {
  const { data } = await apiClient.get<TemplateField[]>("/api/exceptions/fields");
  return data;
}

export async function previewExceptionImport(file: File): Promise<ImportPreview> {
  const form = new FormData();
  form.append("file", file);
  const { data } = await apiClient.post<ImportPreview>("/api/exceptions/import/preview", form);
  return data;
}

export async function runExceptionImport(file: File, mapping: Record<string, string>): Promise<ImportResult> {
  const form = new FormData();
  form.append("file", file);
  form.append("mapping", JSON.stringify(mapping));
  const { data } = await apiClient.post<ImportResult>("/api/exceptions/import", form);
  return data;
}

export interface ServiceNowSettings {
  instance_url: string;
  username: string;
  password: ApiKeyStatus;
  table: string;
  query: string;
  field_map: Record<string, string>;
  interval_hours: number;
  enabled: boolean;
  last_sync: (ImportResult & { status: string; records?: number; error?: string; finished_at?: string }) | null;
}

export async function getServiceNow(): Promise<ServiceNowSettings> {
  const { data } = await apiClient.get<ServiceNowSettings>("/api/exceptions/servicenow");
  return data;
}

export async function saveServiceNow(
  payload: Partial<Omit<ServiceNowSettings, "password" | "last_sync">> & { password?: string; clear_password?: boolean }
): Promise<ServiceNowSettings> {
  const { data } = await apiClient.put<ServiceNowSettings>("/api/exceptions/servicenow", payload);
  return data;
}

export async function testServiceNow(): Promise<ExploitTestResult> {
  const { data } = await apiClient.post<ExploitTestResult>("/api/exceptions/servicenow/test");
  return data;
}

export async function syncServiceNow(): Promise<Record<string, unknown>> {
  const { data } = await apiClient.post("/api/exceptions/servicenow/sync");
  return data;
}

export interface TenableRule {
  field: "repository" | "scan_name" | "ip_range";
  value: string;
  lob_id: string;
}

export interface TenableScSettings {
  base_url: string;
  verify_tls: boolean;
  enabled: boolean;
  interval_hours: number;
  /** Later syncs re-list this many days before the previous listing's end. */
  lookback_days: number;
  /** The first sync takes this many days of history; 0 = all of it. */
  initial_history_days: number;
  window_days: number;
  max_concurrent_downloads: number;
  rules: TenableRule[];
  access_key: ApiKeyStatus;
  secret_key: ApiKeyStatus;
  state: {
    status: string;
    /** The run is alive (status running with a recent heartbeat). */
    running?: boolean;
    stale?: boolean;
    phase?: string;
    started_at?: string;
    finished_at?: string;
    listed_through?: string;
    total?: number;
    done?: number;
    error?: string;
    results?: TenableScResultProgress[];
    current_import?: { id: string; name?: string; status: string; stage?: string; percent?: number; rows?: number; findings?: number };
    imported?: { id: string; name: string; lob: string; findings: number; hosts: number }[];
    skipped?: { id: string; name: string; reason: string }[];
    failed?: { id: string; name: string; error?: string }[];
  } | null;
  recent_imports: { id: string; name: string; status: string; findings: number; hosts: number; scan_time: string | null; imported_at: string | null }[];
}

export interface TenableScResultProgress {
  id: string;
  name?: string;
  stage: "queued" | "downloading" | "downloaded" | "importing" | "complete" | "failed" | "skipped";
  finish_time?: string | null;
  bytes?: number;
  findings?: number;
  hosts?: number;
  lob?: string;
  error?: string;
  reason?: string;
  resumed?: boolean;
}

export async function getTenableSc(): Promise<TenableScSettings> {
  const { data } = await apiClient.get<TenableScSettings>("/api/tenable-sc/settings");
  return data;
}

export async function saveTenableSc(
  payload: Partial<Pick<TenableScSettings, "base_url" | "verify_tls" | "enabled" | "interval_hours" | "lookback_days" | "initial_history_days" | "max_concurrent_downloads" | "rules">> & {
    access_key?: string;
    secret_key?: string;
    clear_keys?: boolean;
  }
): Promise<TenableScSettings> {
  const { data } = await apiClient.put<TenableScSettings>("/api/tenable-sc/settings", payload);
  return data;
}

export async function testTenableSc(): Promise<ExploitTestResult> {
  const { data } = await apiClient.post<ExploitTestResult>("/api/tenable-sc/test");
  return data;
}

export async function getTenableScOptions(): Promise<{ repositories: { id: string; name: string }[]; recent_scans: string[] }> {
  const { data } = await apiClient.get("/api/tenable-sc/options");
  return data;
}

export async function syncTenableSc(): Promise<void> {
  await apiClient.post("/api/tenable-sc/sync");
}

export const CATALOG_EXPORT_URL = (format: "xlsx" | "csv") =>
  `${apiClient.defaults.baseURL}/api/settings/telecom-criticality/export?format=${format}`;

// --- Analytics ------------------------------------------------------------------
// Mirrors backend/app/api/routes/analytics.py.

export type AnalyticsMeasure = "open" | "new" | "remediated";
export type AnalyticsUnit = "vulnerabilities" | "unique" | "cves";
export type AnalyticsSplit = "none" | "priority" | "status" | "lob" | "oem_vendor" | "node_type";

export interface AnalyticsQuery {
  measure: AnalyticsMeasure;
  unit: AnalyticsUnit;
  date_from: string;
  date_to: string;
  interval: "auto" | "day" | "week" | "month";
  split_by: AnalyticsSplit;
  priority?: string[];
  status?: string[];
  lob?: string[];
  oem_vendor?: string[];
  node_type?: string[];
}

export interface AnalyticsResult {
  measure: AnalyticsMeasure;
  unit: AnalyticsUnit;
  interval: "day" | "week" | "month";
  date_from: string;
  date_to: string;
  split_by: AnalyticsSplit;
  series_keys: string[];
  points: { period_start: string; period_end: string; values: Record<string, number>; total: number }[];
  totals: Record<AnalyticsUnit, number>;
  by_series: Record<string, number>;
}

export interface AnalyticsOptions {
  priority: string[];
  status: { value: string; label: string }[];
  lob: string[];
  oem_vendor: string[];
  node_type: string[];
}

export async function getAnalytics(q: AnalyticsQuery): Promise<AnalyticsResult> {
  const { data } = await apiClient.get<AnalyticsResult>("/api/analytics", {
    params: q,
    paramsSerializer: { indexes: null },
  });
  return data;
}

export async function getAnalyticsOptions(): Promise<AnalyticsOptions> {
  const { data } = await apiClient.get<AnalyticsOptions>("/api/analytics/options");
  return data;
}

export const CONTROLS_TEMPLATE_URL = `${apiClient.defaults.baseURL}/api/compensating-controls/template`;

export async function importControls(file: File): Promise<ImportResult> {
  const form = new FormData();
  form.append("file", file);
  const { data } = await apiClient.post<ImportResult>("/api/compensating-controls/import", form);
  return data;
}

// --- Unique CVEs ---------------------------------------------------------------------

export interface CveVuln {
  id: string;
  vulnerability_name: string;
  node_type: string;
  lob: string;
  priority_bucket: string | null;
  risk_score: number | null;
  solution_status: string;
  hosts_open: number;
}

export interface CveRow {
  cve_id: string;
  priority_bucket: string | null;
  max_risk_score: number | null;
  open: boolean;
  vulnerabilities: number;
  vulnerabilities_open: number;
  hosts_open: number;
  cvss_v3: number | null;
  epss_score: number | null;
  is_kev: boolean;
  exprt_rating: string | null;
  rating: string | null;
  rating_source: "crowdstrike" | "public" | null;
  exploit_status: string | null;
  telecom_campaign: string | null;
  lobs: string[];
  node_types: string[];
  first_seen_at: string | null;
  items: CveVuln[];
}

export async function listCves(params: {
  lob?: string; search?: string; open_only?: boolean; priority?: string; rating?: string; kev_only?: boolean; limit?: number; offset?: number;
}): Promise<{ total: number; open: number; items: CveRow[] }> {
  const { data } = await apiClient.get("/api/cves", { params });
  return data;
}

export async function importNodeCriticality(file: File): Promise<{
  mapped: number; unmapped: number; overrides: number; custom_ratings: number; unchanged: number; errors: string[];
}> {
  const form = new FormData();
  form.append("file", file);
  const { data } = await apiClient.post("/api/settings/telecom-criticality/import", form);
  return data;
}

export interface ScoringCoverage {
  total: number;
  scored: number;
  unscored: number;
  by_source: { crowdstrike: number; public: number };
  public_sources: { host: string; reachable: boolean; last_ok: string | null; last_error: string | null; last_error_at: string | null }[];
}

export async function getScoringCoverage(): Promise<ScoringCoverage> {
  const { data } = await apiClient.get<ScoringCoverage>("/api/system/scoring-coverage");
  return data;
}

export async function startIntelSync(full = false): Promise<{ started: boolean; crowdstrike?: boolean; detail: string }> {
  const { data } = await apiClient.post("/api/system/intel-sync", null, { params: { full } });
  return data;
}

export async function getPublicSsl(): Promise<{ verify: boolean }> {
  const { data } = await apiClient.get("/api/system/public-ssl");
  return data;
}

export async function setPublicSsl(verify: boolean): Promise<{ verify: boolean }> {
  const { data } = await apiClient.put("/api/system/public-ssl", { verify });
  return data;
}

// ---------------------------------------------------------------------------
// Remediation tickets
// ---------------------------------------------------------------------------

export type TicketStatus = "open" | "in_progress" | "waiting_vendor" | "resolved" | "verified";

export interface TicketSummary {
  id: string;
  ref: string;
  title: string;
  status: TicketStatus;
  status_label: string;
  priority: string | null;
  assignee: string | null;
  due_date: string | null;
  overdue: boolean;
  lob: string | null;
  external_ref: string | null;
  notes: string | null;
  vulnerabilities: number;
  vulnerabilities_open: number;
  hosts_open: number;
  created_at: string | null;
  updated_at: string | null;
  resolved_at: string | null;
  verified_at: string | null;
}

export interface TicketDetail extends TicketSummary {
  vulnerability_items: {
    id: string; vulnerability_name: string; node_type: string; lob: string; priority_bucket: string | null;
    risk_score: number | null; solution_status: string; open_hosts: number;
  }[];
  events: { kind: string; detail: string; actor: string; at: string | null }[];
}

export interface TicketList {
  total: number;
  counts: Record<string, number>;
  assignees: string[];
  items: TicketSummary[];
}

export async function listTickets(params: { status?: string; assignee?: string; search?: string; lob?: string; limit?: number; offset?: number }): Promise<TicketList> {
  const { data } = await apiClient.get<TicketList>("/api/tickets", { params });
  return data;
}

export async function getTicket(id: string): Promise<TicketDetail> {
  const { data } = await apiClient.get<TicketDetail>(`/api/tickets/${id}`);
  return data;
}

export async function createTicket(payload: { vulnerability_ids: string[]; title?: string; assignee?: string; due_date?: string; notes?: string; external_ref?: string }): Promise<TicketSummary> {
  const { data } = await apiClient.post<TicketSummary>("/api/tickets", payload);
  return data;
}

export async function updateTicket(id: string, patch: { status?: TicketStatus; comment?: string; assignee?: string | null; due_date?: string | null; title?: string; external_ref?: string }): Promise<TicketDetail> {
  const { data } = await apiClient.patch<TicketDetail>(`/api/tickets/${id}`, patch);
  return data;
}

export async function ticketsForVulnerability(groupId: string): Promise<{ id: string; ref: string; title: string; status: TicketStatus; status_label: string; assignee: string | null }[]> {
  const { data } = await apiClient.get(`/api/tickets/for-vulnerability/${groupId}`);
  return data;
}

export interface JiraSettings {
  server: string; email: string; project_key: string; issue_type: string; sync_interval_seconds: number;
  channel: string; token: ApiKeyStatus; linked_issues: number; status_map: Record<string, string>;
  last_sync: Record<string, unknown> | null;
}
export type JiraSettingsUpdate = Partial<Omit<JiraSettings, "token" | "linked_issues" | "last_sync">> & {
  api_token?: string; clear_api_token?: boolean;
};
export interface JiraLinkedIssue {
  ticket_id: string; vulnerability_name: string; lob: string; current_status_key: string;
  priority_bucket: string | null; jira_issue_key: string | null; jira_issue_url: string | null;
  jira_last_status: string | null; first_sent_at: string | null;
}
export interface JiraTestResult { ok: boolean; detail: string }
export type JiraSyncResult = Record<"tickets" | "contacts" | "created" | "pushed" | "pulled" | "errors", number>;
export const getJiraSettings = async () => (await apiClient.get<JiraSettings>("/api/jira/settings")).data;
export const updateJiraSettings = async (patch: JiraSettingsUpdate) =>
  (await apiClient.put<JiraSettings>("/api/jira/settings", patch)).data;
export const getJiraLinkedIssues = async () => (await apiClient.get<JiraLinkedIssue[]>("/api/jira/linked")).data;
export const testJiraConnection = async () => (await apiClient.post<JiraTestResult>("/api/jira/test")).data;
export const syncJiraIssues = async () => (await apiClient.post<JiraSyncResult>("/api/jira/sync")).data;
