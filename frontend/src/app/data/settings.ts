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
}));
export function mappingFor(workflowId: string): JiraMapping {
  return jiraMappingSlice.get()[workflowId] ?? defaultMapping();
}

/* ======================================================================================
 * Notification channels and authentication settings (settings area).
 * ====================================================================================== */

export type NotifyEventId = "kev_match" | "case_overdue" | "ticket_status" | "sync_failure" | "case_created" | "exception_expiring" | "alert_fired" | "sla_reminder";
export const NOTIFY_EVENTS: { id: NotifyEventId; label: string; desc: string }[] = [
  { id: "kev_match", label: "New KEV match", desc: "A vulnerability on one of your assets is added to the CISA KEV catalog" },
  { id: "alert_fired", label: "Alert rule fired", desc: "An alert rule has new matches" },
  { id: "case_created", label: "Case assigned", desc: "A remediation case is created for an org unit you own" },
  { id: "sla_reminder", label: "SLA reminder", desc: "A case or ticket is approaching its due date" },
  { id: "case_overdue", label: "Case overdue", desc: "A case passes its SLA due date" },
  { id: "ticket_status", label: "Ticket status change", desc: "A linked Jira or ServiceNow ticket changes status" },
  { id: "exception_expiring", label: "Exception expiring", desc: "A risk exception ends within 7 days" },
  { id: "sync_failure", label: "Integration sync failure", desc: "A scanner or ticketing sync fails or is delayed" },
];
export interface ChannelPrefs { inapp: boolean; email: boolean; slack: boolean; teams: boolean }
export interface NotificationSettings {
  digest: { frequency: "off" | "daily" | "weekly"; day: string; time: string; recipients: string[]; includeSections: string[] };
  email: { enabled: boolean; fromName: string; replyTo: string };
  slack: { enabled: boolean; webhook: string; channel: string };
  teams: { enabled: boolean; webhook: string };
  quietHours: { enabled: boolean; from: string; to: string };
  events: Record<NotifyEventId, ChannelPrefs>;
}
export const notifySettingsSlice = createSlice<NotificationSettings>("notifySettings", () => ({
  digest: { frequency: "weekly", day: "Mon", time: "08:00", recipients: ["tapasvi@telecomsec.io", "priya.nair@telecomsec.io"], includeSections: ["risk", "kev", "overdue", "tickets"] },
  email: { enabled: true, fromName: "TelecomSec UVM", replyTo: "vuln-mgmt@telecomsec.io" },
  slack: { enabled: true, webhook: "https://hooks.slack.com/services/T000/B000/XXXXXXXX", channel: "#vuln-alerts" },
  teams: { enabled: false, webhook: "" },
  quietHours: { enabled: false, from: "20:00", to: "07:00" },
  events: {
    kev_match: { inapp: true, email: true, slack: true, teams: false },
    alert_fired: { inapp: true, email: false, slack: true, teams: false },
    case_created: { inapp: true, email: true, slack: false, teams: false },
    sla_reminder: { inapp: true, email: true, slack: false, teams: false },
    case_overdue: { inapp: true, email: true, slack: true, teams: false },
    ticket_status: { inapp: true, email: false, slack: false, teams: false },
    exception_expiring: { inapp: true, email: true, slack: false, teams: false },
    sync_failure: { inapp: true, email: true, slack: true, teams: false },
  },
}));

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
}));
