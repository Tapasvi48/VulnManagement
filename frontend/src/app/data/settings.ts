/**
 * OWNER: settings area. Jira status mapping per ticketing workflow, and notification channels.
 * Other areas read jiraMappingSlice (e.g. ticket status changes apply these effects).
 */
import { createSlice } from "./store";
import type { CaseStatus, ClosureReason, Role, VulnResolution, VulnStatus } from "./core";

export interface ResolutionMap { id: string; jira: string; status: VulnStatus; resolution?: VulnResolution; custom?: boolean }
export interface ClosureMap { reason: ClosureReason; jira: string }
export interface CaseStatusMap { status: CaseStatus; jira?: string }
export interface JiraMapping { resolutions: ResolutionMap[]; closureReasons: ClosureMap[]; caseStatuses: CaseStatusMap[] }

export const JIRA_RESOLUTIONS = ["Fixed", "Patched", "Done", "Won't Do", "Accepted Risk", "Not Exploitable", "False Positive", "Mitigated", "Duplicate", "Cannot Reproduce"];
export const JIRA_STATUSES = ["To Do", "In Progress", "Waiting on vendor", "In Review", "Done"];

export const defaultMapping = (): JiraMapping => ({
  resolutions: [
    { id: "r1", jira: "Fixed", status: "in_progress" },
    { id: "r2", jira: "Patched", status: "in_progress" },
    { id: "r3", jira: "Done", status: "in_progress" },
    { id: "r4", jira: "Won't Do", status: "resolved", resolution: "risk_accepted" },
    { id: "r5", jira: "Accepted Risk", status: "resolved", resolution: "risk_accepted", custom: true },
    { id: "r6", jira: "Not Exploitable", status: "resolved", resolution: "not_exploitable" },
    { id: "r7", jira: "False Positive", status: "resolved", resolution: "false_positive" },
    { id: "r8", jira: "Mitigated", status: "resolved", resolution: "mitigated" },
  ],
  closureReasons: [
    { reason: "patched", jira: "Patched" },
    { reason: "compensating_control", jira: "Mitigated" },
    { reason: "accepted_risk", jira: "Won't Do" },
    { reason: "false_positive", jira: "False Positive" },
  ],
  caseStatuses: [
    { status: "open", jira: "In Progress" },
    { status: "resolved", jira: "Done" },
    { status: "awaiting_verification" },
  ],
});

/** Keyed by TicketWorkflow id. */
export const jiraMappingSlice = createSlice<Record<string, JiraMapping>>("jiraMapping", () => ({
  "wf-uvm": defaultMapping(), "wf-bss": defaultMapping(), "wf-snow": defaultMapping(), "wf-internal": defaultMapping(),
}), { live: () => ({}) }); // live workflows use the default mapping until edited
export function mappingFor(workflowId: string): JiraMapping {
  return jiraMappingSlice.get()[workflowId] ?? defaultMapping();
}

/* ======================================================================================
 * Notification channels and authentication settings (settings area).
 * ====================================================================================== */

export type NotifyEventId =
  | "kev_match" | "case_created" | "sla_reminder" | "case_overdue" | "ticket_status" | "exception_request" | "exception_decision"
  | "exception_expiring" | "partner_update" | "alert_fired" | "sync_failure" | "weekly_digest";
export type NotifyKind = "vuln" | "case" | "ticket" | "asset" | "lob" | "node" | "exception" | "alert";
export const NOTIFY_EVENTS: { id: NotifyEventId; label: string; desc: string; kind?: NotifyKind; template?: string; severity: boolean }[] = [
  { id: "kev_match", label: "New KEV match", desc: "A vulnerability on one of your assets is added to the CISA KEV catalog", kind: "vuln", template: "kev_match", severity: true },
  { id: "alert_fired", label: "Alert rule fired", desc: "An alert rule has new matches", kind: "alert", severity: true },
  { id: "case_created", label: "Case assigned", desc: "A remediation case is created for an org unit you own", kind: "case", template: "case_created", severity: true },
  { id: "sla_reminder", label: "SLA reminder", desc: "A case is approaching its due date", kind: "case", template: "sla_reminder", severity: true },
  { id: "case_overdue", label: "SLA breach", desc: "A case passes its SLA due date", kind: "case", template: "sla_breach", severity: true },
  { id: "ticket_status", label: "Ticket status change", desc: "A linked Jira or ServiceNow ticket changes status", kind: "ticket", template: "ticket_status", severity: true },
  { id: "exception_request", label: "Exception approval request", desc: "Someone asks to accept a risk and needs a decision", kind: "exception", template: "exception_request", severity: false },
  { id: "exception_decision", label: "Exception decision", desc: "An exception is approved or rejected", kind: "exception", template: "exception_decision", severity: false },
  { id: "exception_expiring", label: "Exception expiring", desc: "A risk exception ends within 7 days", kind: "exception", severity: false },
  { id: "partner_update", label: "Partner update", desc: "An OEM or MSP partner updates or is asked about a ticket", kind: "ticket", template: "partner_update", severity: true },
  { id: "sync_failure", label: "Integration sync failure", desc: "A scanner or ticketing sync fails or is delayed", severity: false },
  { id: "weekly_digest", label: "Weekly digest", desc: "Summary per line of business on the digest schedule", kind: "lob", template: "weekly_digest", severity: false },
];
export interface ChannelPrefs { inapp: boolean; email: boolean; slack: boolean; teams: boolean }
export type SeverityGate = "Any" | "Low" | "Medium" | "High" | "Critical";
export interface NotifyRule {
  enabled: boolean;
  channels: ChannelPrefs;
  /** Who receives it: the record's owner, the org unit's additional owners (CC), the LOB's contacts, named users. */
  recipients: { owner: boolean; cc: boolean; lobContacts: boolean; users: string[] };
  minSeverity: SeverityGate;
  delivery: "immediate" | "digest";
  /** Hold non-critical deliveries during quiet hours (in-app still records them). */
  quietHours: boolean;
}
export interface NotificationSettings {
  digest: { frequency: "off" | "daily" | "weekly"; day: string; time: string; recipients: string[]; includeSections: string[] };
  email: { enabled: boolean; fromName: string; replyTo: string };
  slack: { enabled: boolean; webhook: string; channel: string };
  quietHours: { enabled: boolean; from: string; to: string; criticalBypass: boolean };
  rules: Record<NotifyEventId, NotifyRule>;
}
const rule = (ch: Partial<ChannelPrefs>, r: Partial<NotifyRule["recipients"]> = {}, minSeverity: SeverityGate = "Any", delivery: NotifyRule["delivery"] = "immediate", enabled = true): NotifyRule => ({
  enabled, channels: { inapp: true, email: false, slack: false, teams: false, ...ch },
  recipients: { owner: true, cc: false, lobContacts: false, users: [], ...r }, minSeverity, delivery, quietHours: true,
});
export const DEFAULT_RULES: Record<NotifyEventId, NotifyRule> = {
  kev_match: rule({ email: true, slack: true, teams: true }, { cc: true, users: ["tapasvi@telecomsec.io"] }, "High"),
  alert_fired: rule({ slack: true, teams: true }, { users: ["tapasvi@telecomsec.io"] }, "High"),
  case_created: rule({ email: true }, { cc: true }, "Any"),
  sla_reminder: rule({ email: true }, {}, "Medium"),
  case_overdue: rule({ email: true, slack: true, teams: true }, { cc: true, lobContacts: true }, "High"),
  ticket_status: rule({}, {}, "Any"),
  exception_request: rule({ email: true }, { owner: false, users: ["priya.nair@telecomsec.io"] }),
  exception_decision: rule({ email: true }, {}),
  exception_expiring: rule({ email: true }, {}, "Any", "digest"),
  partner_update: rule({ email: true }, { lobContacts: true }, "Any"),
  sync_failure: rule({ email: true, slack: true }, { owner: false, users: ["tapasvi@telecomsec.io"] }),
  weekly_digest: rule({ email: true }, { owner: true }, "Any", "digest", false),
};
// v2 key: per-event rules. Channel switches saved under the old key are carried over.
/** Live mode: the same channel defaults with no named recipients, sender address or webhook. */
function liveNotifySettings(): NotificationSettings {
  const rules = Object.fromEntries(Object.entries(DEFAULT_RULES).map(([k, r]) => [k, { ...r, channels: { ...r.channels }, recipients: { ...r.recipients, users: [] as string[] } }])) as unknown as Record<NotifyEventId, NotifyRule>;
  return {
    digest: { frequency: "weekly", day: "Mon", time: "08:00", recipients: [], includeSections: ["risk", "kev", "overdue", "tickets"] },
    email: { enabled: true, fromName: "Vulnerability management", replyTo: "" },
    slack: { enabled: false, webhook: "", channel: "" },
    quietHours: { enabled: false, from: "20:00", to: "07:00", criticalBypass: true },
    rules,
  };
}
export const notifySettingsSlice = createSlice<NotificationSettings>("notifySettings.v2", () => {
  type Old = { digest?: NotificationSettings["digest"]; email?: NotificationSettings["email"]; slack?: NotificationSettings["slack"]; quietHours?: { enabled: boolean; from: string; to: string }; events?: Partial<Record<NotifyEventId, ChannelPrefs>> };
  let old: Old | undefined;
  try { const raw = window.localStorage.getItem("tsuvm.v2.notifySettings"); old = raw ? JSON.parse(raw) : undefined; } catch { /* no storage */ }
  const rules = Object.fromEntries(Object.entries(DEFAULT_RULES).map(([k, r]) => {
    const ch = old?.events?.[k as NotifyEventId];
    return [k, ch ? { ...r, channels: { ...ch } } : { ...r, channels: { ...r.channels }, recipients: { ...r.recipients, users: [...r.recipients.users] } }];
  })) as Record<NotifyEventId, NotifyRule>;
  return {
    digest: old?.digest ?? { frequency: "weekly", day: "Mon", time: "08:00", recipients: ["tapasvi@telecomsec.io", "priya.nair@telecomsec.io"], includeSections: ["risk", "kev", "overdue", "tickets"] },
    email: old?.email ?? { enabled: true, fromName: "TelecomSec UVM", replyTo: "vuln-mgmt@telecomsec.io" },
    slack: old?.slack ?? { enabled: true, webhook: "https://hooks.slack.com/services/T000/B000/XXXXXXXX", channel: "#vuln-alerts" },
    quietHours: { enabled: false, from: "20:00", to: "07:00", criticalBypass: true, ...(old?.quietHours ?? {}) },
    rules,
  };
}, { live: liveNotifySettings });

export interface AuthSettings {
  localLogin: boolean; mfaRequired: boolean; sessionHours: number;
  ldap: { enabled: boolean; url: string; bindDn: string; baseDn: string; userFilter: string; groupAttr: string; startTls: boolean; groupRoleMap: { group: string; role: Role }[]; lastTest?: { at: string; ok: boolean; message: string } };
  sso: { enabled: boolean; protocol: "SAML" | "OIDC"; issuer: string; ssoUrl: string; clientId: string; certFingerprint: string; defaultRole: Role; jit: boolean; lastTest?: { at: string; ok: boolean; message: string } };
}
export const authSettingsSlice = createSlice<AuthSettings>("authSettings", () => ({
  localLogin: true, mfaRequired: true, sessionHours: 12,
  ldap: { enabled: true, url: "ldaps://ad.telecomsec.local:636", bindDn: "CN=svc-uvm,OU=Service Accounts,DC=telecomsec,DC=local", baseDn: "DC=telecomsec,DC=local", userFilter: "(&(objectClass=user)(sAMAccountName={username}))", groupAttr: "memberOf", startTls: false,
    groupRoleMap: [{ group: "UVM-Admins", role: "admin" }, { group: "SecOps-Analysts", role: "analyst" }, { group: "Network-Engineering", role: "viewer" }] },
  sso: { enabled: true, protocol: "SAML", issuer: "https://sts.telecomsec.io/adfs/services/trust", ssoUrl: "https://sts.telecomsec.io/adfs/ls/", clientId: "uvm-console", certFingerprint: "3F:9A:1C:7D:E2:44:0B:91:6A:55:C8:20:73:BE:19:0D:AA:4F:62:E8", defaultRole: "viewer", jit: true },
}), {
  // Live mode: nothing configured (the backend's own sign-in settings apply).
  live: () => ({
    localLogin: true, mfaRequired: false, sessionHours: 12,
    ldap: { enabled: false, url: "", bindDn: "", baseDn: "", userFilter: "(&(objectClass=user)(sAMAccountName={username}))", groupAttr: "memberOf", startTls: false, groupRoleMap: [] },
    sso: { enabled: false, protocol: "SAML", issuer: "", ssoUrl: "", clientId: "", certFingerprint: "", defaultRole: "viewer", jit: false },
  }),
});
