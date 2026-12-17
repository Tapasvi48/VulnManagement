/**
 * Live mode API: thin, typed wrappers over the FastAPI routes the console uses. Every call goes
 * through backendFetch (base URL from the backend connection or VITE_API_BASE_URL, bearer token,
 * timeout, 401 → sign-out) and throws a LiveError carrying the server's own error text.
 * Shapes mirror src/api/client.ts (the classic app), which is the reference for every endpoint.
 */
import { backendBase, backendFetch, backendUpload, getBackendToken, trackRequest } from "../data/platform";
import type {
  AuthStatus, AuthUser, UniqueVulnerability, UniqueVulnerabilityDetail, UniqueVulnerabilityFilters, VulnerabilityCounts,
  AssetSummary, AssetDetail, LineOfBusiness, ScanImport, Finding as ApiFinding, FindingListResponse, TicketSummary, TicketDetail,
  TicketList, RiskExceptionRecord, RiskExceptionInput, CompensatingControl, CompensatingControlInput, RemediationPolicy,
  TrackingDetail, ScoringConfig, ScoringConfigUpdate, ScorePreview, ScorePreviewRequest, TelecomProfile, TelecomProfileUpdate,
  SopRule, SopRuleCreate, SopRuleUpdate, DashboardMetrics, CisoOverview, DeadlineList, ReprioritizeStatus, PriorityPreview,
  NodeCriticalitySettings, PrioritizationTiers, SystemNotifications, AttackSurface, PortalTicketDetail,
} from "../../api/client";

export type {
  AuthStatus, AuthUser, UniqueVulnerability, UniqueVulnerabilityDetail, UniqueVulnerabilityFilters, AssetSummary, AssetDetail, LineOfBusiness, ScanImport, ApiFinding,
  TicketSummary, TicketDetail, RiskExceptionRecord, RiskExceptionInput, CompensatingControl, CompensatingControlInput, RemediationPolicy,
  TrackingDetail, ScoringConfig, ScoringConfigUpdate, ScorePreview, ScorePreviewRequest, TelecomProfile, TelecomProfileUpdate, SopRule,
  SopRuleCreate, SopRuleUpdate, DashboardMetrics, CisoOverview, DeadlineList, ReprioritizeStatus, VulnerabilityCounts, PortalTicketDetail,
};

/** List / detail row fields the backend added for the console (not in the classic client's types). */
export interface LiveRowExtras {
  host_ids?: string[]; open_host_ids?: string[]; user_tags?: string[]; open_host_count?: number;
  exception_ref?: string | null; exception_expires_at?: string | null;
  /** Remediation deadline on list rows (newer backends): SLA days, due date and register state. */
  sla_days?: number | null; due_at?: string | null; deadline_state?: string | null;
}
/** LOB fields the backend added for the console. */
export type LiveLob = LineOfBusiness & { owner_email?: string | null; tenable_repository?: string | null };
export interface LobInput { name?: string; description?: string | null; is_active?: boolean; owner_email?: string | null; tenable_repository?: string | null }

export class LiveError extends Error {
  status: number;
  constructor(message: string, status: number) { super(message); this.status = status; this.name = "LiveError"; }
}

type Query = Record<string, string | number | boolean | string[] | null | undefined>;
function qs(q?: Query): string {
  if (!q) return "";
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => p.append(k, x)); else p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export async function call<T>(method: string, path: string, opts: { body?: unknown; query?: Query; timeoutSec?: number } = {}): Promise<T> {
  const r = await backendFetch<T>(path + qs(opts.query), { method, body: opts.body, timeoutSec: opts.timeoutSec });
  if (r.demo) throw new LiveError("No backend connected", 0);
  if (!r.ok) throw new LiveError(r.error ?? `HTTP ${r.status} from ${path}`, r.status);
  return r.data as T;
}
const get = <T>(path: string, query?: Query) => call<T>("GET", path, { query });

/** Every page of a list endpoint (500 per request, the API maximum), up to `cap` rows. */
export async function allPages<T>(page: (limit: number, offset: number) => Promise<{ total: number; items: T[] }>, cap = 20000): Promise<{ total: number; items: T[] }> {
  const first = await page(500, 0);
  const items = [...first.items];
  const want = Math.min(first.total, cap);
  for (let off = 500; off < want; off += 2000) {
    const batch = await Promise.all([0, 500, 1000, 1500].map((d) => off + d).filter((o) => o < want).map((o) => page(500, o)));
    batch.forEach((b) => items.push(...b.items));
  }
  return { total: first.total, items: items.slice(0, want) };
}

/* ------------------------------------------------------------------ auth */
export const auth = {
  status: () => get<AuthStatus>("/api/auth/status"),
  setup: (p: { name: string; email: string; password: string }) => call<{ token: string; user: AuthUser }>("POST", "/api/auth/setup", { body: p }),
  login: (p: { email: string; password: string; method: "local" | "ldap" }) => call<{ token: string; user: AuthUser }>("POST", "/api/auth/login", { body: p }),
  changePassword: (p: { current_password?: string; new_password: string }) => call<unknown>("POST", "/api/auth/change-password", { body: p }),
  users: () => get<AuthUser[]>("/api/users"),
  createUser: (p: { email: string; name: string; role: string; organization?: string | null; lob_scope?: string[] | null; password?: string }) => call<AuthUser>("POST", "/api/users", { body: p }),
  updateUser: (id: string, p: Partial<{ name: string; role: string; organization: string; lob_scope: string[]; is_active: boolean; password: string }>) => call<AuthUser>("PATCH", `/api/users/${id}`, { body: p }),
};

/* ------------------------------------------------------------------ vulnerabilities (unified groups) */
export interface BulkResult { updated: number; changed: number }
export interface ScoringProgress {
  status: "idle" | "running" | "complete" | "cancelled" | "failed" | "interrupted";
  label?: string; phase?: string; done?: number; total?: number; started_at?: string; updated_at?: string;
  queue?: { running: boolean; queued: number };
  reprioritize?: ReprioritizeStatus | null;
}

export const vulns = {
  list: (f: UniqueVulnerabilityFilters & { breakdown?: "full" } = {}, limit = 500, offset = 0) => get<{ total: number; items: (UniqueVulnerability & LiveRowExtras)[] }>("/api/vulnerabilities", { ...f, limit, offset }),
  /** Every row; `breakdown: "full"` asks for the complete score breakdown (contributions) on each row (newer backends). */
  all: (f: UniqueVulnerabilityFilters & { breakdown?: "full" } = {}, cap = 20000) => allPages((l, o) => vulns.list(f, l, o), cap),
  counts: (f: UniqueVulnerabilityFilters = {}) => get<VulnerabilityCounts>("/api/vulnerabilities/counts", { ...f }),
  detail: (id: string) => get<UniqueVulnerabilityDetail>(`/api/vulnerabilities/${id}`),
  /** Up to 500 details in one request (hosts, occurrences, scanner text, full breakdown; no plugin output). Newer backends; older ones answer 404/405. */
  details: (ids: string[]) => call<{ items: (UniqueVulnerabilityDetail & LiveRowExtras)[] }>("POST", "/api/vulnerabilities/details", { body: { ids }, timeoutSec: 120 }),
  /** `tags` replaces the analyst's own tags (system tags such as KEV are kept by the backend). */
  update: (id: string, patch: { solution_status?: string; assignee?: string | null; tags?: string[] }) => call<UniqueVulnerability & LiveRowExtras>("PATCH", `/api/vulnerabilities/${id}`, { body: patch }),
  bulk: (ids: string[], patch: { solution_status?: string; assignee?: string | null }) => call<BulkResult>("POST", "/api/vulnerabilities/bulk", { body: { ids, ...patch } }),
  /** Vulnerabilities summed by one field (LOB, node type, OEM, domain, severity, priority, status, your fields, `attr:<header>`), paged. */
  summary: (q: SummaryQuery) => get<VulnSummary>("/api/vulnerabilities/summary", { ...q }),
  /** The current view as CSV text (same filters and tab as the table). */
  exportCsv: (f: UniqueVulnerabilityFilters = {}) => call<string>("GET", "/api/vulnerabilities/export.csv", { query: { ...f } }),
  reprioritize: (lob?: string) => call<ReprioritizeStatus>("POST", "/api/vulnerabilities/reprioritize", { query: { lob } }),
  reprioritizeStatus: () => get<ReprioritizeStatus>("/api/vulnerabilities/reprioritize/status"),
  stopPrioritization: () => call<void>("POST", "/api/vulnerabilities/reprioritize/stop"),
  /** The latest background scoring run (upload, intel sync, rescore), with the queued intel lookups. */
  scoringProgress: () => get<ScoringProgress>("/api/system/scoring-progress"),
  previewPriority: (id: string) => call<PriorityPreview>("POST", `/api/vulnerabilities/${id}/preview-priority`, { timeoutSec: 120 }),
  tracking: (id: string) => get<TrackingDetail>(`/api/vulnerabilities/${id}/tracking`),
  /** Add an analyst note to a vulnerability's activity (stored as a tracking event of kind "note"). */
  addNote: (id: string, note: string) => call<TrackingDetail>("PATCH", `/api/vulnerabilities/${id}/tracking`, { body: { note } }),
  setException: (id: string, p: { reference: string; reason?: string; approver?: string; expires_at?: string | null }) => call<TrackingDetail>("PUT", `/api/vulnerabilities/${id}/exception`, { body: p }),
  removeException: (id: string) => call<TrackingDetail>("DELETE", `/api/vulnerabilities/${id}/exception`),
};

/* ------------------------------------------------------------------ assets */
/** A host row as newer backends return it: the inventory columns kept as they were in the file. */
export type LiveHost = AssetSummary & {
  in_inventory?: boolean | null; oem?: string | null; support_org?: string | null; software_version?: string | null;
  internet_exposed?: boolean | null; edr_installed?: boolean | null; responsible_party?: string | null;
  inventory_attributes?: Record<string, string>;
  inventory_source?: { import_id: string; filename: string; uploaded_at: string | null } | null;
  end_of_life?: boolean;
};
/** GET /api/hosts/counts: how the whole estate splits (every asset, not a page of it). */
export interface HostCounts {
  total: number; scanned: number; not_scanned: number; in_inventory: number; not_in_inventory: number; with_vulns: number; without_vulns: number;
  edr?: number; no_edr?: number; crowdstrike?: number; internet_exposed?: number; exposed_no_edr?: number;
  by_lob: { lob: string | null; count: number; edr?: number; no_edr?: number; crowdstrike?: number; internet_exposed?: number }[];
}
/** Server-side paging of the asset list: filters, sort and an inventory column as `attr:<header>`. */
export interface HostQuery {
  lob?: string; search?: string; scanned?: "yes" | "no"; has_vulns?: "yes" | "no"; in_inventory?: "yes" | "no"; node_type?: string;
  cf?: string; sort?: string; dir?: "asc" | "desc"; attributes?: boolean;
}
export interface HostPatch {
  criticality?: string | null; node_type?: string | null; owner?: string | null; internet_exposed?: boolean | null; edr_installed?: boolean | null;
  /** Inventory template fields kept on the asset (blank = null). */
  oem?: string | null; support_org?: string | null; software_version?: string | null;
  /** Your own inventory fields (template field key → value; null clears it). */
  custom_fields?: Record<string, string | null>;
}
/** PATCH /api/hosts/{id}: the host, and the background regroup it started when a dedup field changed. */
export type HostPatchResult = LiveHost & { regroup_job_id?: string | null };
export const hosts = {
  list: (f: Record<string, string> = {}, limit = 500, offset = 0) => get<{ total: number; items: AssetSummary[] }>("/api/hosts", { ...f, limit, offset }),
  all: (f: Record<string, string> = {}, cap = 20000) => allPages((l, o) => hosts.list(f, l, o), cap),
  /** One page of the asset list, filtered and sorted by the backend (the whole estate, any size). */
  page: (q: HostQuery, limit = 50, offset = 0) => get<{ total: number; items: LiveHost[] }>("/api/hosts", { ...q, attributes: q.attributes === false ? false : undefined, limit, offset }),
  counts: (lob?: string) => get<HostCounts>("/api/hosts/counts", { lob }),
  /** The inventory columns kept on assets (original headers) and how many assets carry each. */
  attributeColumns: (lob?: string) => get<{ key: string; count: number }[]>("/api/hosts/attribute-columns", { lob }),
  facets: (column: string, q: HostQuery = {}) => get<{ value: string; count: number }[]>("/api/hosts/facets", { column, lob: q.lob, scanned: q.scanned, has_vulns: q.has_vulns, in_inventory: q.in_inventory, search: q.search, cf: q.cf }),
  liveDetail: (id: string) => get<LiveHost & { vulnerability_groups: UniqueVulnerability[] }>(`/api/hosts/${id}`),
  detail: (id: string) => get<AssetDetail>(`/api/hosts/${id}`),
  setCriticality: (id: string, criticality: string | null) => call<AssetSummary>("PATCH", `/api/hosts/${id}`, { body: { criticality } }),
  /** Edit the asset's context and inventory fields (criticality, node type, OEM, MSP, version, your fields…). A change to a
   *  deduplication field regroups the asset's vulnerabilities in a background job (`regroup_job_id`); nothing is rescored. */
  update: (id: string, p: HostPatch) => call<HostPatchResult>("PATCH", `/api/hosts/${id}`, { body: p }),
  attackSurface: (id: string) => get<AttackSurface>(`/api/hosts/${id}/attack-surface`),
};

/* ------------------------------------------------------------------ LOBs */
export const lobs = {
  list: (includeInactive = false) => get<LiveLob[]>("/api/lobs", { include_inactive: includeInactive }),
  create: (p: LobInput & { name: string }) => call<LiveLob>("POST", "/api/lobs", { body: p }),
  update: (id: string, p: LobInput) => call<LiveLob>("PATCH", `/api/lobs/${id}`, { body: p }),
  remove: (id: string) => call<void>("DELETE", `/api/lobs/${id}`),
};

/* ------------------------------------------------------------------ findings, scans and imports */
export const findings = {
  list: (limit = 500, offset = 0, q: { lob?: string; search?: string; severity?: string } = {}) => get<FindingListResponse>("/api/findings", { limit, offset, ...q }),
};
export const scans = {
  list: (lobId?: string) => get<ScanImport[]>("/api/scans", { lob_id: lobId }),
  get: (id: string) => get<ScanImport>(`/api/scans/${id}`),
  upload: (file: Blob, filename: string, lobId: string) => {
    const form = new FormData();
    form.append("file", file, filename);
    form.append("lob_id", lobId);
    return call<ScanImport>("POST", "/api/scans/upload", { body: form, timeoutSec: 300 });
  },
  remove: (id: string) => call<void>("DELETE", `/api/scans/${id}`),
  /** Upload with real upload progress; `opts` carry the preview's column mapping, sheet and header row (CSV / Excel). */
  uploadWithProgress: (file: File, lobId: string, opts: ImportOptions, onProgress?: (sent: number, total: number) => void) => {
    const form = new FormData();
    if (!opts.uploadId) form.append("file", file, file.name);
    form.append("lob_id", lobId);
    appendOptions(form, opts);
    return upload<LiveScanImport>("/api/scans/upload", form, onProgress);
  },
  job: (id: string) => get<LiveScanImport>(`/api/scans/${id}`),
  /** Continue a failed or interrupted import from the rows it had committed. */
  resume: (id: string) => callDetail<LiveScanImport>("POST", `/api/scans/${id}/resume`),
};

/* ------------------------------------------------------------------ import preview, column mapping, inventory */
/** A scan job as the backend reports it while it runs (stage, rows, percent…). */
export interface ScanProgress {
  stage?: string; percent?: number; rows?: number; rows_total?: number | null; findings?: number; skipped_rows?: number | null;
  scored?: number; to_score?: number; bytes_read?: number; bytes_total?: number; waiting_for?: string; stage_seconds?: Record<string, number>;
  import_options?: { mapping?: Record<string, string>; sheet?: string; header_row?: number };
}
export type LiveScanImport = ScanImport & { progress?: ScanProgress | null; host_count?: number | null; started_at?: string | null; finished_at?: string | null };
export interface ImportField { key: string; label: string; group?: string; required?: "host" | "vuln" }
export interface ImportPreview {
  kind: "scan" | "inventory"; kind_guess: "scan" | "inventory"; format: string; mappable: boolean;
  sheets: string[]; sheet: string | null; header_row: number | null; columns: string[]; rows: string[][]; total_rows: number | null;
  notes: string[]; encoding?: string | null; delimiter?: string | null;
  scan: { fields: ImportField[]; mapping: Record<string, string>; guessed?: Record<string, string>; problems: string[]; profile?: string | null };
  inventory: {
    fields: ImportField[]; mapping: Record<string, string>; guessed?: Record<string, string>; problems: string[];
    /** Field-first mapping (newer backends): the seven template fields and {field: column}. */
    template?: UploadTemplateField[];
    template_mapping?: Record<string, string>; template_guessed?: Record<string, string>; template_problems?: string[];
    /** The saved mapping applied automatically (its columns are all in the file). */
    profile?: string | null;
  } | null;
}
/** `mapping` = {column: field} (scans, older inventory shape); `fields` = {template field: column} (inventory). */
export interface ImportOptions { mapping?: Record<string, string>; fields?: Record<string, string>; sheet?: string | null; headerRow?: number | null;
  /** A file already sent with imports.stage: the import uses it, nothing is uploaded again. */
  uploadId?: string | null }
/** POST /api/imports/uploads: the file, stored once, and its preview read from the stored copy. */
export interface StagedUpload {
  upload_id: string; filename: string; size: number; format: string; receive_seconds?: number;
  preview: ImportPreview | null; preview_error: string | null;
}
/** A saved mapping: `mapping` {column: field} for scans, `fields` {template field: column} for inventories. */
export interface ImportProfile { mapping?: Record<string, string>; fields?: Record<string, string>; sheet?: string; header_row?: number }
export interface InventoryImportRecord {
  id: string; lob_id: string; filename: string; file_format: string; status: string; detected_columns: string[];
  column_mapping: { host_id_column?: string; host_id_field?: string; field_map?: Record<string, string>; fields?: Record<string, string>; sheet?: string; header_row?: number };
  row_count: number; matched_count: number; unmatched_count: number; error_message: string | null; uploaded_at: string; sheets?: string[]; file_missing?: boolean; sample_rows?: Record<string, string>[];
  /** Newer backends: the job's stage (queued, reading, matching, regrouping, scoring, done, failed), percent and rows. */
  progress?: InventoryProgress | null; started_at?: string | null; finished_at?: string | null;
}
export interface InventoryProgress {
  distinct_assets?: number; applied_rows?: number; repeated_rows?: number; missing_ids?: number; ambiguous_rows?: number;
  stage?: string; percent?: number; rows?: number; rows_total?: number | null; scored?: number; to_score?: number;
  regrouped?: boolean; rescored?: number; hosts_changed?: number; interrupted?: boolean; stage_seconds?: Record<string, number>;
}
/** One scan or inventory import as GET /api/imports/jobs lists it (running ones, and those ended in the last hours). */
export interface ImportJobRecord {
  progress?: InventoryProgress | null;
  kind: "scan" | "inventory"; id: string; lob_id: string | null; lob_name: string | null; filename: string; status: string;
  stage: string | null; percent: number | null; active: boolean; rows: number | null; rows_total: number | null;
  findings?: number | null; hosts?: number | null; unique?: number | null; prioritized?: number | null; scored?: number | null; to_score?: number | null;
  matched?: number | null; unmatched?: number | null; error_message: string | null;
  uploaded_at: string; started_at: string | null; finished_at: string | null;
}
function appendOptions(form: FormData, o: ImportOptions) {
  if (o.uploadId) form.append("upload_id", o.uploadId);
  if (o.fields) form.append("fields", JSON.stringify(o.fields));
  else if (o.mapping) form.append("mapping", JSON.stringify(o.mapping));
  if (o.sheet) form.append("sheet", o.sheet);
  if (o.headerRow) form.append("header_row", String(o.headerRow));
}
/** Multipart POST with upload progress; throws a LiveError with the server's own message (its `detail`). */
async function upload<T>(path: string, form: FormData, onProgress?: (sent: number, total: number) => void): Promise<T> {
  const r = await backendUpload<T>(path, form, onProgress);
  if (r.demo) throw new LiveError("No backend connected", 0);
  if (!r.ok) throw new LiveError(r.detail ?? r.error ?? `HTTP ${r.status} from ${path}`, r.status);
  return r.data as T;
}
/** Like `call`, but the error message is the server's `detail` alone (shown as is in the upload panel). */
async function callDetail<T>(method: string, path: string, body?: unknown, timeoutSec = 300): Promise<T> {
  const r = await backendFetch<T>(path, { method, body, timeoutSec });
  if (r.demo) throw new LiveError("No backend connected", 0);
  if (!r.ok) {
    const d = r.data as unknown;
    const detail = d && typeof d === "object" && "detail" in (d as object) && typeof (d as { detail: unknown }).detail === "string" ? (d as { detail: string }).detail : undefined;
    throw new LiveError(detail ?? r.error ?? `HTTP ${r.status} from ${path}`, r.status);
  }
  return r.data as T;
}
/** A field of an upload template (GET /api/imports/templates) and the column names it is looked for under. */
export interface UploadTemplateField {
  key: string; label: string; hint?: string; identifier?: boolean; builtin?: boolean; aliases?: string[]; required?: string | null;
  /** Inventory fields (newer backends): the built-in label, whether the field can be deleted (your own fields) and whether it is hidden. */
  default_label?: string; removable?: boolean; hidden?: boolean;
}
export interface UploadTemplates { inventory: UploadTemplateField[]; scan: UploadTemplateField[] }
export const imports = {
  templates: () => get<UploadTemplates>("/api/imports/templates"),
  saveTemplate: (kind: "scan" | "inventory", aliases: Record<string, string[]>) => callDetail<UploadTemplates>("PUT", `/api/imports/templates/${kind}`, { aliases }),
  /** Rename a built-in inventory field or hide / show it (identifier fields cannot be hidden). Your own fields are renamed with templates.update. */
  patchInventoryField: (key: string, p: { label?: string; hidden?: boolean }) =>
    callDetail<UploadTemplates>("PATCH", `/api/imports/templates/inventory/fields/${encodeURIComponent(key)}`, p),
  /** Send a file once (raw body, real progress), stored by the backend for 24 h; the answer
   *  carries its preview. Preview again and import by `upload_id` - the file is not sent again. */
  stage: async (file: File, o: { kind?: "auto" | "scan" | "inventory"; sheet?: string | null; headerRow?: number | null } = {},
    onProgress?: (sent: number, total: number) => void, signal?: AbortSignal): Promise<StagedUpload> => {
    const q = qs({ filename: file.name, kind: o.kind ?? "auto", sheet: o.sheet ?? undefined, header_row: o.headerRow ?? undefined });
    const r = await backendUpload<StagedUpload>(`/api/imports/uploads${q}`, file, onProgress, 3600, signal);
    if (r.demo) throw new LiveError("No backend connected", 0);
    if (!r.ok) throw new LiveError(r.aborted ? "Upload cancelled" : r.detail ?? r.error ?? "Upload failed", r.status);
    return r.data as StagedUpload;
  },
  /** Drop a staged upload that will not be imported (file removed or replaced). */
  discard: (uploadId: string) => call<void>("DELETE", `/api/imports/uploads/${uploadId}`),
  preview: (file: File | { uploadId: string }, o: ImportOptions & { kind?: "auto" | "scan" | "inventory" } = {}) => {
    const form = new FormData();
    if (file instanceof File) form.append("file", file, file.name); else form.append("upload_id", file.uploadId);
    form.append("kind", o.kind ?? "auto");
    appendOptions(form, o);
    return callDetail<ImportPreview>("POST", "/api/imports/preview", form);
  },
  profiles: (kind: "scan" | "inventory") => get<{ kind: string; profiles: Record<string, ImportProfile> }>("/api/imports/profiles", { kind }),
  saveProfile: (kind: "scan" | "inventory", name: string, p: ImportProfile) => callDetail<ImportProfile>("PUT", `/api/imports/profiles/${kind}/${encodeURIComponent(name)}`, p),
  deleteProfile: (kind: "scan" | "inventory", name: string) => call<void>("DELETE", `/api/imports/profiles/${kind}/${encodeURIComponent(name)}`),
  /** Running imports (scans and inventories, every LOB the user sees) and those ended in the last `sinceHours`. */
  jobs: (sinceHours = 24) => get<{ items: ImportJobRecord[]; server_time?: string }>("/api/imports/jobs", { since_hours: sinceHours }),
};
export const inventory = {
  list: (lobId: string) => get<InventoryImportRecord[]>(`/api/lobs/${lobId}/inventory`),
  /** `sample: false` (polling) skips re-reading the file for its first rows. */
  get: (id: string, sample = true, sheet?: string) => call<InventoryImportRecord>("GET", `/api/inventory/${id}`, {
    query: sample ? { sheet } : { sample: false }, timeoutSec: sheet ? 300 : 30,
  }),
  /** Apply an inventory again with its stored mapping (after a failure or an interrupted job). */
  resume: (id: string) => callDetail<InventoryImportRecord>("POST", `/api/inventory/${id}/resume`),
  /** With `opts.fields` ({template field: column}) the inventory is matched at once; without, it waits for apply-mapping. */
  upload: (lobId: string, file: File, opts: ImportOptions, onProgress?: (sent: number, total: number) => void) => {
    const form = new FormData();
    if (!opts.uploadId) form.append("file", file, file.name);
    appendOptions(form, opts);
    return upload<InventoryImportRecord>(`/api/lobs/${lobId}/inventory/upload`, form, onProgress);
  },
  /** `{fields}` = {template field: column} (the seven inventory fields), or the older host identifier shape. */
  applyMapping: (id: string, m: { fields: Record<string, string>; sheet?: string; header_row?: number } | { host_id_column: string; host_id_field: string; field_map: Record<string, string> }) => callDetail<InventoryImportRecord>("POST", `/api/inventory/${id}/apply-mapping`, m),
  /** Send the file again for an import whose stored copy is gone; the row and its mapping are kept. */
  replaceFile: (id: string, file: File, onProgress?: (sent: number, total: number) => void) => {
    const form = new FormData();
    form.append("file", file, file.name);
    return upload<InventoryImportRecord>(`/api/inventory/${id}/file`, form, onProgress);
  },
  remove: (id: string) => call<void>("DELETE", `/api/inventory/${id}`),
};

/* ------------------------------------------------------------------ tickets */
export type ApiTicketStatus = "open" | "in_progress" | "waiting_vendor" | "resolved" | "verified";
export type ApiTicket = TicketSummary & { external_system?: string | null; external_url?: string | null; external_status?: string | null; external_synced_at?: string | null; external_error?: string; /** Partner organization it is shared with (newer backends; older ones share by assignee). */ organization?: string | null;
  /** The case it belongs to and its responsible party there (newer backends). */ case_ref?: string | null; party?: string | null };
/** What a two-way sync did: aligned (both agree), pushed (ours sent), pulled (theirs applied) or unchanged. */
export interface SyncResult { outcome: string; changed: boolean; from: string; to: string; external_status: string | null }
export type ApiTicketPriority = "critical" | "high" | "medium" | "low";
export type ApiTicketDetail = TicketDetail & ApiTicket;
export const tickets = {
  list: (p: { status?: string; lob?: string; search?: string; limit?: number; offset?: number } = {}) => get<TicketList & { items: ApiTicket[] }>("/api/tickets", { limit: 500, ...p }),
  detail: (id: string) => get<ApiTicketDetail>(`/api/tickets/${id}`),
  create: (p: { vulnerability_ids: string[]; title?: string; assignee?: string | null; due_date?: string | null; notes?: string | null; external_system?: "jira" | "servicenow" | null; organization?: string | null }) =>
    call<ApiTicket>("POST", "/api/tickets", { body: p }),
  update: (id: string, p: { status?: ApiTicketStatus; comment?: string; assignee?: string | null; due_date?: string | null; title?: string; priority?: ApiTicketPriority; organization?: string | null }) => call<ApiTicketDetail>("PATCH", `/api/tickets/${id}`, { body: p }),
  /** Admins only (newer backends). */
  remove: (id: string) => call<void>("DELETE", `/api/tickets/${id}`),
  /** Raise the ticket in Jira or ServiceNow and link it. */
  pushExternal: (id: string, system: "jira" | "servicenow") => call<ApiTicketDetail>("POST", `/api/tickets/${id}/external`, { body: { system }, timeoutSec: 60 }),
  syncExternal: (id: string) => call<ApiTicketDetail & { sync_outcome?: string; sync_result?: SyncResult }>("POST", `/api/tickets/${id}/external/sync`, { timeoutSec: 60 }),
  forVulnerability: (groupId: string) => get<{ id: string; ref: string; title: string; status: string }[]>(`/api/tickets/for-vulnerability/${groupId}`),
};

/* ------------------------------------------------------------------ exceptions, controls, SLA */
export const exceptions = {
  list: () => get<RiskExceptionRecord[]>("/api/exceptions"),
  /** `vulnerability_ids` scopes the exception to exactly those vulnerabilities (stored as their group keys). */
  save: (p: RiskExceptionInput & { vulnerability_ids?: string[] }) => call<RiskExceptionRecord>("PUT", "/api/exceptions", { body: p }),
  remove: (id: string) => call<void>("DELETE", `/api/exceptions/${id}`),
};
export const controls = {
  list: () => get<CompensatingControl[]>("/api/compensating-controls"),
  options: () => get<{ node_types: string[]; lobs: string[] }>("/api/compensating-controls/options"),
  save: (p: CompensatingControlInput, id?: string) => (id ? call<CompensatingControl>("PUT", `/api/compensating-controls/${id}`, { body: p }) : call<CompensatingControl>("POST", "/api/compensating-controls", { body: p })),
  remove: (id: string) => call<void>("DELETE", `/api/compensating-controls/${id}`),
};
export const policy = {
  get: () => get<RemediationPolicy>("/api/remediation-policy"),
  save: (p: RemediationPolicy) => call<RemediationPolicy>("PUT", "/api/remediation-policy", { body: p }),
  deadlines: (q: { state?: string; lob?: string; limit?: number; offset?: number } = {}) => get<DeadlineList>("/api/remediation/deadlines", { limit: 200, ...q }),
  /** Every row of the deadlines register (paged). */
  allDeadlines: (q: { state?: string; lob?: string } = {}) => allPages((limit, offset) => policy.deadlines({ ...q, limit, offset })),
};

/* ------------------------------------------------------------------ scoring and criticality */
export const scoring = {
  config: () => get<ScoringConfig>("/api/scoring/config"),
  save: (p: ScoringConfigUpdate) => call<ScoringConfig>("PUT", "/api/scoring/config", { body: p }),
  preview: (p: ScorePreviewRequest) => call<ScorePreview>("POST", "/api/scoring/preview", { body: p }),
  tiers: () => get<PrioritizationTiers>("/api/settings/prioritization-tiers"),
  nodeCriticality: () => get<NodeCriticalitySettings>("/api/settings/node-criticality"),
  telecom: () => get<TelecomProfile>("/api/settings/telecom-criticality"),
  saveTelecom: (p: TelecomProfileUpdate) => call<TelecomProfile>("PUT", "/api/settings/telecom-criticality", { body: p }),
  /** The node criticality workbook (.xlsx with dropdowns). */
  telecomWorkbook: () => downloadBinary("/api/settings/telecom-criticality/export?format=xlsx"),
  importTelecomWorkbook: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return upload<TelecomImportResult>("/api/settings/telecom-criticality/import", form);
  },
};
export interface TelecomImportResult {
  mapped: number; rated: number; unmapped: number; overrides: number; unchanged: number; errors: string[];
  rescore?: { hosts: number; vulnerabilities: number; background: boolean } | null;
}
/** GET a file from the backend as a Blob (signed-in). */
export async function downloadBinary(path: string): Promise<Blob> {
  const headers: Record<string, string> = {};
  const token = getBackendToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const done = trackRequest();
  try {
    const res = await fetch(backendBase() + path, { headers });
    if (!res.ok) throw new LiveError(`HTTP ${res.status} from ${path}`, res.status);
    return await res.blob();
  } finally { done(); }
}
export const sop = {
  list: () => get<SopRule[]>("/api/sop-rules"),
  create: (p: SopRuleCreate) => call<SopRule>("POST", "/api/sop-rules", { body: p }),
  update: (id: string, p: SopRuleUpdate) => call<SopRule>("PATCH", `/api/sop-rules/${id}`, { body: p }),
  remove: (id: string) => call<void>("DELETE", `/api/sop-rules/${id}`),
};
export interface JiraSettings {
  server: string; email: string; project_key: string; issue_type: string; sync_interval_seconds: number; channel: string;
  token: { configured: boolean; hint: string | null; source: string }; linked_issues: number; status_map: Record<string, string>; last_sync: Record<string, unknown> | null;
}
export const jira = {
  settings: () => get<JiraSettings>("/api/jira/settings"),
  /** Only the status mapping is written from the console; the token is never sent. */
  saveStatusMap: (status_map: Record<string, string>) => call<JiraSettings>("PUT", "/api/jira/settings", { body: { status_map } }),
};

/* ------------------------------------------------------------------ dashboard */
/** GET /api/dashboard/scan-metrics: the estate by the scanner's own dates (first found / confirmed
 *  fixed per vulnerability and host), never the upload time. */
export interface ScanMetrics {
  as_of: string; lob: string | null; days: number; last_scan_at: string | null;
  open_instances: number; open_critical: number; open_high: number; new_instances: number; fixed_instances: number;
  reopened_open: number; mttr_days: number | null; mttr_median_days: number | null; fixed_last_90d: number;
  open_unique: number; new_unique: number; fixed_unique: number; hosts_with_open: number;
  by_severity: { severity: string; open: number; new: number; fixed: number; mttr_days: number | null }[];
  ageing: { key: string; label: string; open: number; critical: number; high: number }[];
  trend: { week_start: string; new: number; fixed: number; open: number }[];
  top_oem: { key: string; open: number; critical: number; high: number; hosts: number }[];
  top_node_type: { key: string; open: number; critical: number; high: number; hosts: number }[];
}
export const dashboard = {
  metrics: (lob?: string) => get<DashboardMetrics>("/api/dashboard/metrics", { lob }),
  scanMetrics: (days = 30, lob?: string) => get<ScanMetrics>("/api/dashboard/scan-metrics", { days, lob }),
  ciso: (by = "lob", lob?: string) => get<CisoOverview>("/api/dashboard/ciso", { by, lob }),
  notifications: () => get<SystemNotifications>("/api/system/notifications"),
};

/* ------------------------------------------------------------------ OEM / MSP portal */
export const portal = {
  tickets: (status = "") => get<{ organization: string; counts: Record<string, number>; items: TicketSummary[] }>("/api/portal/tickets", { status }),
  ticket: (id: string) => get<PortalTicketDetail>(`/api/portal/tickets/${id}`),
  updateTicket: (id: string, p: { status?: string; comment?: string }) => call<unknown>("PATCH", `/api/portal/tickets/${id}`, { body: p }),
  updateVulnerability: (id: string, solution_status: string) => call<unknown>("PATCH", `/api/portal/vulnerabilities/${id}`, { body: { solution_status } }),
};

export type ApiFindingT = ApiFinding;

/* ------------------------------------------------------------------ threat-intel feeds */
/** One public feed the scheduled intel refresh pulls (GET /api/intel/status). */
export interface IntelFeedStatus {
  feed: "cisa_kev" | "epss" | "nvd" | string;
  label: string;
  description: string;
  last_attempt_at: string | null;
  last_success_at: string | null;
  /** Hours since the last successful pull; null when it never worked. */
  age_hours: number | null;
  last_error: string | null;
  /** The latest attempt worked (it may still carry a partial-failure note in last_error). */
  ok: boolean;
  /** Items the feed returned on its last successful pull. */
  item_count: number;
  /** Rows held in the local cache behind the feed. */
  cached_count: number;
  cves_changed: number;
  vulns_rescored: number;
  duration_seconds: number | null;
  /** The URL the feed calls, its host and the connectivity-test source id. */
  url?: string | null; host?: string | null; source_id?: string | null;
  /** When the host is skipped as unreachable: until when, and the reason in plain words. */
  retry_at?: string | null; guard_note?: string | null;
}
/** The refresh job, polled like the reprioritize job. status: idle (never ran) | running | complete | failed. */
export interface IntelRefreshJob {
  status: "idle" | "running" | "complete" | "failed" | string;
  trigger: "manual" | "scheduled" | null;
  phase: string | null;
  started_at: string | null;
  finished_at: string | null;
  updated_at: string | null;
  error: string | null;
  open_cves: number | null;
  summary: { open_cves?: number; kev_changed?: string[]; epss_changed?: number; nvd_changed?: number; cves_changed?: number; vulns_rescored?: number } | null;
}
export interface IntelStatus {
  offline: boolean;
  interval_hours: number;
  next_run_at: string | null;
  job: IntelRefreshJob;
  feeds: IntelFeedStatus[];
}
export interface ApiKeyStatus { configured: boolean; hint?: string | null; source?: string | null }
export const intel = {
  status: () => get<IntelStatus>("/api/intel/status"),
  /** Admin only. Starts a refresh in the background; 409 while one runs or when public intel is offline. */
  refresh: () => call<IntelRefreshJob>("POST", "/api/intel/refresh"),
  refreshStatus: () => get<IntelRefreshJob>("/api/intel/refresh/status"),
  /** API keys for the prioritization feeds. The backend never returns a key, only whether one is
   *  stored and its masked hint; a blank field keeps what is stored. */
  keys: () => get<{ nvd_key?: ApiKeyStatus | null; vulncheck_key: ApiKeyStatus; greynoise_key: ApiKeyStatus }>("/api/exploit-intel/settings"),
  setKeys: (p: { nvd_api_key?: string; vulncheck_api_key?: string; greynoise_api_key?: string; clear_nvd_api_key?: boolean; clear_vulncheck_api_key?: boolean; clear_greynoise_api_key?: boolean }) =>
    callDetail<{ nvd_key?: ApiKeyStatus | null; vulncheck_key: ApiKeyStatus; greynoise_key: ApiKeyStatus }>("PUT", "/api/exploit-intel/settings", p),
  /** Hours between scheduled refreshes (0 = off); stored with the exploit-intel feed settings. */
  setInterval: (hours: number) => call<{ intel_refresh_interval_hours: number }>("PUT", "/api/exploit-intel/settings", { body: { intel_refresh_interval_hours: hours } }),
  /** Admin only. Every prioritization source in one run; 409 while one runs. */
  syncAll: () => call<SyncAllState>("POST", "/api/intel/sync-all"),
  syncAllStatus: () => get<SyncAllState>("/api/intel/sync-all/status"),
};

export type SyncSourceStatus = "pending" | "running" | "success" | "warning" | "failed" | "skipped";
export interface SyncAllSource { key: string; label: string; description: string; status: SyncSourceStatus; message: string | null; items: number | null; finished_at: string | null }
export interface SyncAllState {
  status: "never" | "running" | "complete" | "partial" | "failed";
  started_at?: string | null;
  finished_at?: string | null;
  phase?: string | null;
  error?: string | null;
  counts?: Partial<Record<"success" | "warning" | "failed" | "skipped", number>>;
  sources: SyncAllSource[];
}

/* ------------------------------------------------------------------ new CVEs without intel */
export interface NewCveStatus {
  pending_cves: number;
  running: boolean;
  refresh_running: boolean;
  offline: boolean;
  last_run_at: string | null;
  last_success_at: string | null;
  last_result: "ok" | "partial" | "failed" | null;
  last_error: string | null;
  last_warning: string | null;
  last_cves: number;
  last_cves_changed: number;
  last_note?: string | null;
}
export const newCves = {
  status: () => get<NewCveStatus>("/api/intel/new-cves/status"),
  /** Admin only. 409 when public intel is offline. */
  run: () => call<{ pending_cves: number; started: boolean }>("POST", "/api/intel/new-cves"),
};

/* ------------------------------------------------------------------ certificate trust (TLS-inspecting proxies) */
export interface TlsTrust { os_trust_store: boolean; os_certificates?: number; extra_certificates: string[]; skipped_files: string[]; strict_x509: boolean }
export interface PublicSsl { verify: boolean; trust?: TlsTrust }
export const publicSsl = { get: () => get<PublicSsl>("/api/system/public-ssl"),
  set: (verify: boolean) => call<PublicSsl>("PUT", "/api/system/public-ssl", { body: { verify } }),
};

/* ------------------------------------------------------------------ connectivity diagnostics (app/connectivity.py) */
export interface ConnStep { step: "dns" | "tcp" | "proxy_dns" | "proxy_tcp" | "proxy_connect" | "tls" | "http" | string; ok: boolean; ms: number; detail: string; status?: number;
  chain?: { subject: string; issuer: string; subject_cn: string; issuer_cn: string; not_after?: string }[] }
export interface ConnResult {
  id?: string; name?: string; url: string; host: string; port: number; proxy: string | null; ok: boolean; reason: string;
  failed_step: string | null; steps: ConnStep[]; tested_at: string; duration_ms?: number;
  certificate: { trusted: boolean; chain: NonNullable<ConnStep["chain"]> } | null;
}
export interface ConnSource {
  id: string; name: string; group: "intel" | "exploit" | "advisory" | "integration" | string; url: string; test_url: string; role: string;
  sync: string | null; public: boolean; host: string; proxy: string | null;
  guard: { down: boolean; retry_at: string | null; fails: number; last_error: string | null; note: string | null } | null;
  last_test: ConnResult | null;
}
export interface ProxySummary { https_proxy: string | null; http_proxy: string | null; all_proxy: string | null; no_proxy: string | null; note: string }
export interface ConnOverview { offline: boolean; proxy: ProxySummary; trust: TlsTrust; verify: boolean; sources: ConnSource[] }
export const connectivity = {
  overview: () => get<ConnOverview>("/api/system/connectivity"),
  /** Admin only. One source, or every source when `source` is omitted. */
  test: (source?: string) => call<{ results: ConnResult[]; proxy: ProxySummary; trust: TlsTrust }>("POST", "/api/system/connectivity/test", { body: source ? { source } : {}, timeoutSec: 120 }),
  reset: () => call<ConnOverview>("POST", "/api/system/connectivity/reset"),
  /** Trust one more root CA (Zscaler, VPN or company root); takes effect at once. */
  addCertificate: (file: File) => {
    const form = new FormData();
    form.append("file", file, file.name);
    return call<{ subject: string; file: string; certificates: number; trust: TlsTrust }>("POST", "/api/system/connectivity/certificates", { body: form });
  },
};

/* ------------------------------------------------------------------ CrowdStrike Falcon (Spotlight / ExPRT) */
export interface CsSyncState { status: "running" | "complete" | "failed" | string; started_at?: string | null; finished_at?: string | null; cves_written?: number; error?: string; notes?: string[] }
export interface CsStatus {
  configured: boolean; sync: CsSyncState | null; total_cves: number; by_exprt: Record<string, number>; actively_used: number; cisa_kev: number;
  with_actors: number; telecom_actor_cves: number; last_synced_at: string | null; scan_cves: number; scan_cves_covered: number;
  /** Sensor hosts matched to assets (Sync now reads them first). */
  hosts?: { status: string; error?: string; finished_at?: string; sensor_hosts?: number; sensor_hosts_seen_recently?: number; assets_total?: number;
    assets_with_sensor?: number; assets_without_sensor?: number; coverage_percent?: number | null; sensors_not_in_inventory?: number;
    contained?: number; stale_sensors?: number; platforms?: Record<string, number> } | null;
  /** Last Spotlight findings import and its settings (a LOB must be chosen for it to run). */
  ingest?: { status: string; error?: string; finished_at?: string; detections?: number; sensor_hosts?: number; notes?: string[];
    imports?: { lob: string; findings: number; hosts: number; status: string }[];
    /** While running: hosts, detections, saving, importing. */
    phase?: string; importing?: string; requests?: number;
    /** full or incremental; complete=false: some detections could not be read, so nothing was closed. */
    mode?: string; complete?: boolean; changed_hosts?: number | null; closed_detections?: number | null;
    cves_written?: number; assets_updated?: number } | null;
  ingest_settings?: { default_lob_id: string; enabled: boolean; interval_hours: number; max_rows?: number; workers?: number } | null;
}
export const crowdstrike = {
  status: () => get<CsStatus>("/api/crowdstrike/status"),
  test: () => call<{ ok: boolean; detail: string }>("POST", "/api/crowdstrike/test", { timeoutSec: 60 }),
  sync: (full = false) => call<CsStatus>("POST", "/api/crowdstrike/sync", { body: { full } }),
  saveIngest: (p: { default_lob_id?: string; enabled?: boolean }) => call<unknown>("PUT", "/api/crowdstrike/ingest", { body: p }),
};
/** Advisory sync of one source (csaf, msrc, osv, ghsa, rss). Admin only. */
export const advisorySyncOne = (source: string) => call<unknown>("POST", `/api/advisories/sync/${encodeURIComponent(source)}`);

/* ------------------------------------------------------------------ vendor advisories */
export interface ApiAdvisory {
  id: string; source: "csaf" | "osv" | "ghsa" | "msrc" | "rss" | string; source_label?: string; source_id: string;
  vendor: string | null; title: string; severity: string | null; severity_text: string | null; cvss: number | null;
  published: string | null; updated: string | null; url: string | null; cves: string[]; exploited: boolean;
  products: string[]; fixed_versions: string[]; has_fix: boolean; has_workaround: boolean; matched: boolean;
  matched_vulnerabilities: number; matched_open_vulnerabilities: number; matched_assets: number; matched_lobs: string[];
}
export interface ApiAdvisoryDetail extends ApiAdvisory {
  summary: string | null; fix: string | null; workaround: string | null;
  product_details: { vendor?: string; product?: string; affected?: string[]; fixed?: string[] }[];
  vulnerability_items: { id: string; vulnerability_name: string; lob: string | null; node_type: string; software_product: string | null;
    software_version: string | null; risk_score: number | null; priority_bucket: string | null; solution_status: string; open_hosts: number;
    match_kind: "cve" | "product"; cves: string[] }[];
  cases: { id: string; ref: string; title: string; status: string }[];
}
export interface AdvisoryList { total: number; counts: Record<string, number>; vendors: string[]; sources: string[]; items: ApiAdvisory[]; next_cursor: string | null }
export interface AdvisoryFeed { name: string; url: string; vendor: string | null }
export interface AdvisorySourceStatus {
  configured?: boolean;
  source: string; feed: string; label: string; enabled: boolean; interval_hours: number; last_attempt_at: string | null;
  last_success_at: string | null; last_error: string | null; ok: boolean; item_count: number; next_run_at: string | null;
  needs_network?: boolean; advisories?: number;
}
export const advisories = {
  settings: () => get<{ rss: { feeds: AdvisoryFeed[] }; master_enabled?: boolean; github_token?: ApiKeyStatus }>("/api/advisories/settings"),
  /** Admin: the master switch, a source's settings or the GitHub token ("" clears it). */
  putSettings: (body: { master_enabled?: boolean; github_token?: string } & Record<string, unknown>) =>
    callDetail<{ master_enabled?: boolean; github_token?: ApiKeyStatus }>("PUT", "/api/advisories/settings", body),
  updateSource: (source: string, values: { enabled: boolean; interval_hours?: number; feeds?: AdvisoryFeed[] }) =>
    callDetail<unknown>("PUT", "/api/advisories/settings", { [source]: values }),
  list: (q: { vendor?: string; product?: string; cve?: string; severity?: string; source?: string; matched?: "yes" | "no"; exploited?: "yes"; since?: string; search?: string; after?: string; limit?: number } = {}) =>
    get<AdvisoryList>("/api/advisories", { limit: 200, ...q }),
  detail: (id: string) => get<ApiAdvisoryDetail>(`/api/advisories/${id}`),
  sources: () => get<{ offline: boolean; master_enabled?: boolean; job: { status: string; phase?: string; error?: string | null } | null; sources: AdvisorySourceStatus[]; github_token?: ApiKeyStatus }>("/api/advisories/sources"),
  /** Admin only. Runs every enabled source (or the given ones) in the background. */
  sync: (sources?: string[]) => call<unknown>("POST", "/api/advisories/sync", { body: sources ? { sources } : {} }),
};

/* ------------------------------------------------------------------ remediation cases */
export type ApiCaseStatus = "open" | "in_progress" | "awaiting_verification" | "resolved" | "closed";
export interface ApiCase {
  id: string; ref: string; title: string; description: string | null; status: ApiCaseStatus; status_label: string;
  closure_reason: string | null; priority: "critical" | "high" | "medium" | "low" | null; lob: string | null; owner: string | null;
  vendor: string | null; product: string | null; due_date: string | null; overdue: boolean; origin: "manual" | "advisory";
  watch_cves: string[]; watch_unseen: string[]; vulnerabilities: number; vulnerabilities_open: number; hosts_open: number;
  max_risk: number | null; tickets: number; created_by: string | null; created_at: string | null; updated_at: string | null;
}
export interface ApiCaseDetail extends ApiCase {
  vulnerability_items: { id: string; vulnerability_name: string; lob: string | null; cves: string[]; risk_score: number | null;
    priority_bucket: string | null; solution_status: string; open_hosts: number; added_by: string }[];
  ticket_items: { id: string; ref: string; title: string; status: string; organization?: string | null; party?: string | null; lob?: string | null;
    due_date?: string | null; overdue?: boolean; vulnerabilities_open?: number; hosts_open?: number; fixed?: number; total?: number }[];
  scans?: ApiTargetedScan[];
  advisory_items: { id: string; source: string; source_id: string; title: string; severity: string | null }[];
  events: { kind: string; detail: string; actor: string | null; at: string | null }[];
}
export interface CaseCreateInput {
  title?: string; description?: string | null; vulnerability_ids?: string[]; cve_ids?: string[]; advisory_id?: string;
  vendor?: string | null; product?: string | null; lob?: string | null; priority?: string | null; owner?: string | null; due_date?: string | null;
}
export const cases = {
  list: (q: { status?: string; lob?: string; priority?: string; search?: string; watching?: "yes"; after?: number; limit?: number } = {}) =>
    get<{ total: number; counts: Record<string, number>; owners: string[]; items: ApiCase[]; next_cursor: number | null }>("/api/cases", { limit: 500, ...q }),
  /** Every case (keyset pages of 500). */
  all: async () => {
    const out: ApiCase[] = [];
    let after: number | undefined;
    for (let i = 0; i < 40; i++) {
      const page = await cases.list({ after, limit: 500 });
      out.push(...page.items);
      if (page.next_cursor == null) break;
      after = page.next_cursor;
    }
    return out;
  },
  detail: (id: string) => get<ApiCaseDetail>(`/api/cases/${id}`),
  create: (p: CaseCreateInput) => call<ApiCaseDetail>("POST", "/api/cases", { body: p }),
  update: (id: string, p: { status?: ApiCaseStatus; closure_reason?: string | null; comment?: string; owner?: string | null; due_date?: string | null; priority?: string; title?: string; watch_cves?: string[] }) =>
    call<ApiCaseDetail>("PATCH", `/api/cases/${id}`, { body: p }),
  addVulnerabilities: (id: string, ids: string[]) => call<{ added: number }>("POST", `/api/cases/${id}/vulnerabilities`, { body: { ids } }),
  removeVulnerability: (id: string, groupId: string) => call<{ removed: number }>("DELETE", `/api/cases/${id}/vulnerabilities/${groupId}`),
  createTicket: (id: string, p: { title?: string; assignee?: string | null; due_date?: string | null; notes?: string | null } = {}) =>
    call<ApiTicket & { case_ref: string }>("POST", `/api/cases/${id}/tickets`, { body: p }),
  /** Preview of the case split into one ticket per responsible party (OEM / MSP / internal) per LOB. */
  splitPreview: (id: string) => get<ApiSplitPlan>(`/api/cases/${id}/split-tickets`),
  split: (id: string, p: { parties?: string[]; external_system?: "jira" | "servicenow" | null } = {}) =>
    call<{ created: { id: string; ref: string; party: string; lob: string | null }[]; updated: { id: string; ref: string; party: string; added_pairs: number }[];
      external_errors: Record<string, string>; case: ApiCaseDetail }>("POST", `/api/cases/${id}/split-tickets`, { body: p }),
  byVendor: (q: { include_internal?: boolean; include_closed?: boolean } = {}) => get<{ items: ApiVendorBucket[]; total: number }>("/api/cases/by-vendor", q),
  ownershipRules: () => get<{ rules: ApiOwnershipRule[] }>("/api/cases/ownership-rules"),
  setOwnershipRules: (rules: ApiOwnershipRule[]) => call<{ rules: ApiOwnershipRule[] }>("PUT", "/api/cases/ownership-rules", { body: { rules } }),
};
export interface ApiSplitParty {
  party: string; kind: "vendor" | "internal"; lob: string | null; organization: string | null; assignee: string | null;
  assets: number; vulnerabilities: number; pairs: number; new_pairs: number; new_vulnerabilities: number;
  action: "create" | "add" | "none"; ticket: { id: string; ref: string; status: string } | null;
}
export interface ApiSplitPlan { parties: ApiSplitParty[]; to_create: number; to_update: number }
export interface ApiOwnershipRule { field: "oem" | "node_type" | "lob"; value: string; organization: string; lob?: string | null }
export interface ApiVendorBucket {
  organization: string; kind: "vendor" | "internal"; cases: number; open_tickets: number; overdue: number; vulnerabilities_open: number; hosts_open: number;
  items: { case: { id: string; ref: string; title: string; status: string; status_label: string; priority: string | null; lob: string | null; product: string | null };
    ticket: { id: string; ref: string; status: string; status_label: string; lob: string | null; due_date: string | null; overdue: boolean;
      vulnerabilities_open: number; hosts_open: number; fixed: number; total: number } }[];
}

/* ------------------------------------------------------------------ new this week, targeted scans */
export interface ApiNewItem {
  key: string; cve: string | null; title: string; /** "nvd", "kev", "scan" or "advisory:<vendor>". */ sources: string[]; at: string;
  severity: string | null; cvss: number | null; epss: number | null; kev: boolean; products: string[];
  affected: { total: number; by_lob: Record<string, number>; basis: "scan" | "product" | "none" | null }; confirmed: boolean;
  vulnerability_ids: string[]; lobs: string[]; advisories: { id: string; source: string; source_id?: string | null; title: string; vendor: string | null; url?: string | null; severity?: string | null }[];
  case: { id: string; ref: string; title: string; status: string } | null; scan: ApiTargetedScan | null; last_seen_at: string | null;
}
export interface ApiNewPage {
  days: number; counts: Record<string, number>; items: ApiNewItem[]; next_cursor: string | null;
  sync: { offline: boolean; intel_interval_hours: number; intel_next_run_at: string | null; intel_last_success_at: string | null; advisory_intervals: Record<string, number> };
}
export interface ApiTargetedScan {
  id: string; source: "tenable_io" | "tenable_sc"; lob: string | null; status: "launched" | "failed" | "not_sent" | string; cve_ids: string[];
  advisory_id: string | null; vulnerability_group_id: string | null; case_id: string | null; target_basis: "affected" | "product";
  target_count: number; targets: string[]; remote_scan_id: string | null; remote_ref: string | null; message: string | null;
  requested_by: string | null; requested_at: string | null; launched_at: string | null;
}
export interface TargetedScanSettings {
  enabled: boolean; default_source: "tenable_io" | "tenable_sc"; max_targets: number;
  lobs: { lob: string; tenable_io_scan_id?: string | null; tenable_sc_scan_id?: string | null; tenable_sc_policy_id?: string | null; tenable_sc_repository_id?: string | null }[];
}
export const inbox = {
  list: (q: { days?: number; source?: string; lob?: string; confirmed?: "yes" | "no"; kev?: "yes"; severity?: string; has_case?: "yes" | "no"; search?: string; after?: string; limit?: number } = {}) =>
    get<ApiNewPage>("/api/intel/new", { limit: 200, ...q }),
};
export const targetedScans = {
  settings: () => get<TargetedScanSettings>("/api/scans/targeted/settings"),
  saveSettings: (p: Partial<TargetedScanSettings>) => call<TargetedScanSettings>("PUT", "/api/scans/targeted/settings", { body: p }),
  launch: (p: { lob?: string | null; source?: string | null; cve_ids?: string[]; advisory_id?: string | null; vulnerability_group_id?: string | null; case_id?: string | null; product?: string | null; vendor?: string | null }) =>
    call<ApiTargetedScan>("POST", "/api/scans/targeted", { body: p, timeoutSec: 60 }),
  list: (q: { lob?: string; status?: string; case_id?: string; vulnerability_group_id?: string; advisory_id?: string; cve?: string; limit?: number } = {}) =>
    get<{ items: ApiTargetedScan[] }>("/api/scans/targeted", q),
};

/* ------------------------------------------------------------------ unified rules (dedup fields) */
/** Deduplication keys that decide which raw findings collapse into one vulnerability group. */
export const dedup = {
  get: () => get<{ dedup_fields: string[] }>("/api/settings/dedup-fields").then((r) => r.dedup_fields),
  save: (fields: string[]) =>
    call<{ dedup_fields: string[] }>("PUT", "/api/settings/dedup-fields", { body: { dedup_fields: fields } }).then((r) => r.dedup_fields),
  /** Platform-wide regroup against the saved keys. Discards manual status edits on existing groups. */
  rebuild: () => call<{ touched_dedup_keys: number }>("POST", "/api/settings/dedup-fields/rebuild", { timeoutSec: 180 }),
};

/* ------------------------------------------------------------------ background jobs (regroup, prioritize, rename…) */
export type JobStatus = "queued" | "running" | "complete" | "failed" | "cancelled";
export interface JobProgress { stage: string; done: number; total: number; percent: number | null; detail: string | null }
export interface Job {
  id: string; kind: "regroup" | "prioritize" | "rename" | string; label: string; status: JobStatus; progress: JobProgress;
  lob_id: string | null; created_at: string; started_at: string | null; finished_at: string | null; error: string | null;
  result: Record<string, unknown> | null;
}
export const jobs = {
  /** Newest first; `active` = queued or running only. */
  list: (q: { active?: boolean; kind?: string; limit?: number } = {}) =>
    get<{ items: Job[] }>("/api/jobs", { active: q.active ? 1 : undefined, kind: q.kind, limit: q.limit ?? 20 }),
  get: (id: string) => get<Job>(`/api/jobs/${id}`),
  /** Best effort: the job stops between batches. */
  cancel: (id: string) => call<Job>("POST", `/api/jobs/${id}/cancel`),
};

/* ------------------------------------------------------------------ deduplication rules (per line of business) */
/** AND of terms; each term is an ordered OR-fallback list of field keys (the first field with a value is used).
 *  Vulnerability name is always part of the identity and is never listed. */
export interface DedupRule { terms: string[][] }
export type DedupFieldSource = "scan" | "inventory" | "custom" | "attribute";
export interface DedupFieldOption { key: string; label: string; source: DedupFieldSource | string }
export interface DedupRules {
  default: DedupRule; per_lob: Record<string, DedupRule>; fields: DedupFieldOption[];
  /** LOBs whose rule changed since they were last regrouped. */
  stale_lobs: string[];
}
export const dedupRules = {
  get: () => get<DedupRules>("/api/settings/dedup-rules"),
  /** A LOB absent from `per_lob` uses the default. 400 on an unknown field or an empty term. Does not regroup. */
  save: (p: { default: DedupRule; per_lob: Record<string, DedupRule> }) => callDetail<DedupRules>("PUT", "/api/settings/dedup-rules", p),
  /** Regroup these LOBs (null = every stale one, or all when none is stale) in a background job; never scores. */
  rebuild: (lobIds: string[] | null) => callDetail<{ job_id: string }>("POST", "/api/settings/dedup-rules/rebuild", { lob_ids: lobIds }),
};

/* ------------------------------------------------------------------ prioritization (manual by default) */
export interface PrioritizationStatus {
  auto_prioritize: boolean;
  /** Vulnerabilities queued for scoring (new, regrouped or edited since the last run). */
  pending_keys: number;
  unscored_groups: number;
  /** The running prioritization job, or the most recent one. */
  job: Job | null;
}
export const prioritization = {
  status: () => get<PrioritizationStatus>("/api/prioritization/status"),
  setAuto: (auto_prioritize: boolean) => callDetail<PrioritizationStatus>("PUT", "/api/prioritization/settings", { auto_prioritize }),
  run: (scope: "pending" | "all", lobId: string | null = null) => callDetail<{ job_id: string }>("POST", "/api/prioritization/run", { scope, lob_id: lobId }),
};

/* ------------------------------------------------------------------ inventory field values per LOB (summary + rename) */
export interface FieldValueRow { value: string | null; hosts: number; open_vulnerabilities: number }
export interface FieldValues { field: string; label: string; values: FieldValueRow[] }
export const fieldValues = {
  list: (lobId: string, field: string) => get<FieldValues>(`/api/lobs/${lobId}/field-values`, { field }),
  /** `from: null` fills the blanks. The assets are regrouped in a background job (no scoring). */
  rename: (lobId: string, p: { field: string; from: string | null; to: string }) =>
    callDetail<{ hosts_changed: number; job_id: string | null }>("POST", `/api/lobs/${lobId}/field-values/rename`, p),
};

/* ------------------------------------------------------------------ summaries */
export interface SummaryQuery { group_by: string; lob?: string; status?: "open" | "all"; limit?: number; offset?: number }
export interface SummaryRow {
  value: string | null;
  /** Distinct unified vulnerabilities. */ vulnerabilities: number;
  /** Open host × vulnerability pairs. */ open_instances: number;
  hosts: number;
  by_severity: { critical: number; high: number; medium: number; low: number };
  by_priority: { critical: number; high: number; medium: number; low: number; unscored: number };
}
export interface VulnSummary { group_by: string; label: string; total_rows: number; rows: SummaryRow[]; fields: DedupFieldOption[] }

/* ------------------------------------------------------------------ template fields */
/** One column definition (GET /api/templates/fields). `source`: scan | inventory | workflow | legacy. */
export interface VulnFieldDefinition {
  id: string;
  field_key: string;
  label: string;
  field_type: string;
  options: string[];
  is_required: boolean;
  is_system: boolean;
  source: string;
  sort_order: number;
}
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
export const templates = {
  list: () => get<VulnFieldDefinition[]>("/api/templates/fields"),
  create: (p: VulnFieldDefinitionCreate) => call<VulnFieldDefinition>("POST", "/api/templates/fields", { body: p }),
  update: (id: string, p: VulnFieldDefinitionUpdate) => call<VulnFieldDefinition>("PATCH", `/api/templates/fields/${id}`, { body: p }),
  remove: (id: string) => call<void>("DELETE", `/api/templates/fields/${id}`),
};

export interface BomComponent {
  name: string; version: string; group: string; supplier: string; ecosystem: string;
  purl: string; license: string; reference: string;
}
interface BomStats {
  format: string; selected: string; count: number; rows: number; duplicates: number; skipped: number;
  skipped_rows: number[]; missing_version: number; missing_license: number; mapping: Record<string, string>;
}
export interface BomPreview extends BomStats {
  columns: Record<string, string>; choices: string[]; sample: BomComponent[];
}
export interface BomSnapshot extends BomStats {
  id: string; lob_id: string; product: string; release: string; filename: string; uploaded_at: string;
}
export const sbom = {
  list: () => get<BomSnapshot[]>("/api/sbom"),
  read: (id: string) => callDetail<BomSnapshot & { components: BomComponent[] }>("GET", `/api/sbom/${id}`),
  preview: (form: FormData) => upload<BomPreview>("/api/sbom", form),
  save: (form: FormData) => upload<BomSnapshot & { duplicate: boolean }>("/api/sbom", form),
};
