/**
 * OWNER: settings area. Email and notification runtime: merge-field values from real records,
 * the sent-mail log, the notification log, and sending (demo mode unless a backend can take it).
 * Other areas use it through components/SendEmailModal.
 */
import { createSlice, isLiveMode, uid } from "./store";
import {
  activitySlice, assetCriticality, assetsSlice, casesSlice, fmtDate, lobsSlice, logActivity, notificationsSlice, ousSlice, personName, riskPct,
  riskSlice, scoreAll, sessionSlice, ticketsSlice, usersSlice, vulnsSlice, workflowsSlice, people,
  type AppNotification, type Asset, type ScoredVuln, type Severity,
} from "./core";
import {
  MERGE_FIELDS, MERGE_KEYS, contactTypesSlice, contactsSlice, critLabel, emailTemplatesSlice, mergeTokens, renderMerge, templateKind, kindLabel,
  type EmailTemplate, type RecordKind,
} from "./governance";
import { exceptionStatus, exceptionsSlice } from "./remediation";
import { alertsSlice, backendBase, backendFetch, focusConfigSlice, integrationsSlice } from "./platform";
import { inventoryNodesSlice } from "./inventory";
import { NOTIFY_EVENTS, notifySettingsSlice, type ChannelPrefs, type NotifyEventId } from "./settings";

export const CONSOLE_URL = "https://console.telecomsec.io";
/** Base of console links in emails: the demo's address, or (live mode) where this console runs. */
export function consoleUrl(): string {
  if (!isLiveMode()) return CONSOLE_URL;
  try { return window.location.origin && window.location.origin !== "null" ? window.location.origin : ""; } catch { return ""; }
}
const DAY = 86_400_000;
const ago = (d: number) => new Date(Date.now() - d * DAY).toISOString();

/* ================================================================== records */
export interface RecordRef { kind: RecordKind; id: string; label: string }
export interface RecordOption { id: string; label: string; sub: string }

function scored(): ScoredVuln[] { return scoreAll(vulnsSlice.get(), assetsSlice.get(), riskSlice.get()); }
const shortDate = (iso?: string) => (iso ? fmtDate(iso) : "—");
const firstName = (email?: string) => (email ? personName(email).split(" ")[0] : "");
const bullet = (l: string[], max = 15) => (l.length ? l.slice(0, max).map((x) => `- ${x}`).join("\n") + (l.length > max ? `\n- … and ${l.length - max} more` : "") : "- none");
const assetLine = (a: Asset) => `${a.displayName}${a.ip ? ` (${a.ip})` : ""}${a.nodeType ? ` · ${a.nodeType}` : ""}`;

export function recordPath(kind: RecordKind, id: string): string {
  switch (kind) {
    case "vuln": return `/vulnerabilities/${id}`;
    case "case": return `/remediation/cases/${id}`;
    case "ticket": return `/remediation/tickets/${id}`;
    case "asset": return `/assets?id=${id}`;
    case "lob": return `/lobs/${id}`;
    case "node": return inventoryNodesSlice.get().some((n) => n.id === id) ? `/inventory/nodes/${id}` : `/assets?id=${id}`;
    case "exception": return "/remediation/exceptions";
    case "alert": return "/alerts";
  }
}

/** Records of one kind for the record pickers, most relevant first. */
export function listRecords(kind: RecordKind, limit = 300): RecordOption[] {
  switch (kind) {
    case "vuln": return scored().filter((v) => v.status !== "resolved").sort((a, b) => b.score.risk - a.score.risk).slice(0, limit)
      .map((v) => ({ id: v.id, label: `${v.cve} · ${v.title}`, sub: `Risk ${riskPct(v.score.risk)} · ${v.severity} · ${v.assetIds.length} assets · ${v.lob}` }));
    case "case": return casesSlice.get().slice().sort((a, b) => Number(a.status === "resolved") - Number(b.status === "resolved") || a.dueDate.localeCompare(b.dueDate)).slice(0, limit)
      .map((c) => ({ id: c.id, label: `${c.id} · ${c.title}`, sub: `${c.priority} · due ${shortDate(c.dueDate)} · ${c.owner ? personName(c.owner) : "no owner"}` }));
    case "ticket": return ticketsSlice.get().slice().sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, limit)
      .map((t) => ({ id: t.id, label: `${t.id} · ${t.title}`, sub: `${t.status} · ${t.assignee ? personName(t.assignee) : "unassigned"}${t.organization ? ` · ${t.organization}` : ""}` }));
    case "asset": return assetsSlice.get().filter((a) => a.class === "UnifiedDevice").slice(0, limit)
      .map((a) => ({ id: a.id, label: a.displayName, sub: `${a.nodeType ?? a.kind} · ${a.ip ?? "no IP"} · ${a.lob}` }));
    case "node": return inventoryNodesSlice.get().slice(0, limit).map((n) => ({ id: n.id, label: n.name, sub: `${n.nodeType} · ${n.vendor} · ${n.site}` }));
    case "lob": return lobsSlice.get().map((l) => ({ id: l.id, label: l.name, sub: `Owner ${personName(l.owner)}` }));
    case "exception": return exceptionsSlice.get().slice(0, limit).map((e) => ({ id: e.id, label: `${e.id} · ${e.title}`, sub: `${exceptionStatus(e)} · expires ${shortDate(e.expiresAt)}` }));
    case "alert": return alertsSlice.get().slice(0, limit).map((a) => ({ id: a.id, label: `${a.id} · ${a.title}`, sub: `${a.severity} · ${a.status} · ${a.assetIds.length} assets` }));
  }
}
export function recordLabel(kind: RecordKind, id: string): string {
  return listRecords(kind, 100000).find((r) => r.id === id)?.label ?? id;
}

/**
 * Merge values for one record. Fields that do not apply are left out, so the renderer can tell
 * "not available for this record" apart from a value.
 */
export function mergeValues(kind: RecordKind, id: string, opts: { to?: string[] } = {}): Record<string, string> {
  const me = sessionSlice.get().userEmail;
  const out: Record<string, string> = {
    sender_name: personName(me), today: fmtDate(new Date().toISOString()),
    recipient_name: opts.to?.[0] ? firstName(opts.to[0]) || opts.to[0].split("@")[0] : "there",
    link: `${consoleUrl()}${recordPath(kind, id)}`,
  };
  const sv = scored();
  const vById = new Map(sv.map((v) => [v.id, v]));
  const aById = new Map(assetsSlice.get().map((a) => [a.id, a]));
  const setOwner = (email?: string) => { if (email) { out.owner = personName(email); out.owner_email = email; } };
  const fillVuln = (v?: ScoredVuln) => {
    if (!v) return;
    Object.assign(out, {
      cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss.toFixed(1), epss: `${Math.round(v.epss * 100)}%`, kev: v.kev ? "Yes" : "No",
      risk_score: String(riskPct(v.score.risk)), fix: v.fix, first_seen: shortDate(v.firstSeen), lob: v.lob,
    });
  };
  const fillAssets = (ids: string[]) => {
    const list = ids.map((x) => aById.get(x)).filter(Boolean) as Asset[];
    out.asset_count = String(ids.length);
    if (list[0]) out.asset = list[0].displayName;
    out.affected_assets = bullet(list.map(assetLine));
  };
  const topVulns = (pred: (v: ScoredVuln) => boolean) => {
    const l = sv.filter((v) => v.status !== "resolved" && pred(v)).sort((a, b) => b.score.risk - a.score.risk);
    out.open_vulns = String(l.length);
    out.top_vulns = bullet(l.slice(0, 5).map((v) => `${v.cve} · ${v.title} · risk ${riskPct(v.score.risk)}`), 5);
    return l;
  };
  const due = (iso?: string) => {
    if (!iso) return;
    const d = Math.ceil((new Date(iso).getTime() - Date.now()) / DAY);
    out.due_date = shortDate(iso); out.days_left = String(Math.max(0, d)); out.days_overdue = String(Math.max(0, -d));
  };
  const fillCase = (cid?: string) => {
    const c = cid ? casesSlice.get().find((x) => x.id === cid) : undefined;
    if (!c) return;
    const vs = c.vulnIds.map((x) => vById.get(x)).filter(Boolean) as ScoredVuln[];
    const top = vs.slice().sort((a, b) => b.score.risk - a.score.risk)[0];
    fillVuln(top);
    Object.assign(out, {
      case_id: c.id, case_title: c.title, priority: c.priority, case_status: c.status.replace(/_/g, " "), risk_reduction: String(Math.round(c.riskReduction)),
      cves: bullet(vs.map((v) => `${v.cve} · ${v.title}`)), steps: c.steps.length ? c.steps.map((s, i) => `${i + 1}. ${s}`).join("\n") : "1. See the case in the console",
    });
    if (top) out.lob = top.lob;
    fillAssets(c.assetIds); due(c.dueDate); setOwner(c.owner);
  };

  switch (kind) {
    case "vuln": {
      const v = vById.get(id); fillVuln(v);
      if (v) { fillAssets(v.assetIds); setOwner(v.assignee); if (v.caseId) { const keep = { ...out }; fillCase(v.caseId); Object.assign(out, { cve: keep.cve, title: keep.title, risk_score: keep.risk_score, fix: keep.fix, severity: keep.severity, asset_count: keep.asset_count, affected_assets: keep.affected_assets, asset: keep.asset ?? out.asset }); } }
      break;
    }
    case "case": fillCase(id); break;
    case "ticket": {
      const t = ticketsSlice.get().find((x) => x.id === id);
      if (!t) break;
      if (t.caseId) fillCase(t.caseId);
      else { const top = t.vulnIds.map((x) => vById.get(x)).filter(Boolean).sort((a, b) => b!.score.risk - a!.score.risk)[0]; fillVuln(top); }
      fillAssets(t.assetIds); due(t.dueDate);
      const wf = workflowsSlice.get().find((w) => w.id === t.workflowId);
      Object.assign(out, {
        ticket_id: t.id, ticket_title: t.title, ticket_status: t.status, ticket_system: wf?.system ?? "Internal", assignee: t.assignee ? personName(t.assignee) : "Unassigned",
        partner: t.organization ?? "—", last_comment: t.comments.length ? t.comments[t.comments.length - 1].body.replace(/<[^>]+>/g, "").slice(0, 300) : "—", lob: t.lob,
      });
      setOwner(t.assignee);
      break;
    }
    case "asset": {
      const a = aById.get(id);
      if (!a) break;
      const ac = assetCriticality(a);
      Object.assign(out, { asset_name: a.displayName, asset: a.displayName, ip: a.ip ?? "—", node_type: a.nodeType ?? a.kind, oem: a.oem ?? "—", criticality: `${ac.level} · ${critLabel(ac.level)}`, environment: a.environment, lob: a.lob });
      topVulns((v) => v.assetIds.includes(a.id));
      setOwner(a.owner ?? ousSlice.get().find((o) => o.id === a.ou)?.ownerEmail);
      break;
    }
    case "node": {
      const n = inventoryNodesSlice.get().find((x) => x.id === id);
      if (n) {
        Object.assign(out, { node_name: n.name, node_type: n.nodeType, oem: n.vendor, site: `${n.site} · ${n.dataCenter}`, sw_release: n.swRelease, recommended_release: n.recommendedRelease ?? "not published", lob: n.lob, ip: n.interfaces[0]?.ip ?? "—" });
        const ids = new Set(n.assetIds);
        topVulns((v) => v.assetIds.some((x) => ids.has(x)));
        fillAssets(n.assetIds);
        setOwner(n.ownerEmail);
      } else {
        const a = aById.get(id);
        if (a) { Object.assign(out, { node_name: a.displayName, node_type: a.nodeType ?? a.kind, oem: a.oem ?? "—", site: a.region, sw_release: a.osVersion ?? "—", recommended_release: "not published", lob: a.lob, ip: a.ip ?? "—" }); topVulns((v) => v.assetIds.includes(a.id)); setOwner(a.owner); }
      }
      break;
    }
    case "lob": {
      const l = lobsSlice.get().find((x) => x.id === id);
      if (!l) break;
      const open = topVulns((v) => v.lob === l.name);
      Object.assign(out, {
        lob: l.name, lob_owner: personName(l.owner), prioritized_count: String(open.filter((v) => v.score.prioritized).length), critical_count: String(open.filter((v) => v.severity === "Critical").length),
        overdue_cases: String(casesSlice.get().filter((c) => c.status !== "resolved" && new Date(c.dueDate).getTime() < Date.now() && c.vulnIds.some((x) => vById.get(x)?.lob === l.name)).length),
      });
      setOwner(l.owner);
      break;
    }
    case "exception": {
      const e = exceptionsSlice.get().find((x) => x.id === id);
      if (!e) break;
      const top = e.vulnIds.map((x) => vById.get(x)).filter(Boolean).sort((a, b) => b!.score.risk - a!.score.risk)[0];
      fillVuln(top); fillAssets(e.assetIds);
      const st = exceptionStatus(e);
      Object.assign(out, {
        exception_id: e.id, exception_title: e.title, exception_status: st, justification: e.justification, compensating_control: e.compensatingControl,
        requester: personName(e.requester), approver: personName(e.approver), expires: shortDate(e.expiresAt), decision_note: e.decisionNote ?? "—",
      });
      setOwner(e.requester);
      break;
    }
    case "alert": {
      const a = alertsSlice.get().find((x) => x.id === id);
      if (!a) break;
      const top = a.vulnIds.map((x) => vById.get(x)).filter(Boolean).sort((p, q) => q!.score.risk - p!.score.risk)[0];
      fillVuln(top); fillAssets(a.assetIds);
      Object.assign(out, { alert_title: a.title, alert_severity: a.severity, alert_matches: String(a.assetIds.length + a.vulnIds.length) });
      break;
    }
  }
  return out;
}

/** Fields used in a text that are unknown, or known but empty for this record kind/record. */
export function checkFields(text: string, values?: Record<string, string>) {
  const used = [...new Set(mergeTokens(text))];
  const unknown = used.filter((k) => !MERGE_KEYS.has(k));
  const missing = values ? used.filter((k) => MERGE_KEYS.has(k) && values[k] === undefined) : [];
  return { used, unknown, missing };
}
/** Render for sending: known-but-missing fields become "n/a"; unknown fields stay visible. */
export function renderForSend(text: string, values: Record<string, string>) {
  const filled: Record<string, string> = { ...values };
  for (const f of MERGE_FIELDS) if (filled[f.key] === undefined) filled[f.key] = "n/a";
  return renderMerge(text, filled);
}
export function templatesFor(kind?: RecordKind): EmailTemplate[] {
  const all = emailTemplatesSlice.get();
  return kind ? all.filter((t) => templateKind(t) === kind) : all;
}

/* ================================================================== recipients */
export interface RecipientOption { value: string; label: string; group: string }
const isEmail = (s: string) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s.trim());
export { isEmail as isEmailAddress };
export function recipientOptions(): RecipientOption[] {
  const seen = new Set<string>();
  const out: RecipientOption[] = [];
  const add = (value: string, label: string, group: string) => { const v = value.toLowerCase(); if (!isEmail(v) || seen.has(v)) return; seen.add(v); out.push({ value: v, label, group }); };
  const types = contactTypesSlice.get();
  for (const c of contactsSlice.get()) add(c.email, `${c.name} · ${c.organization}`, `Contact · ${types.find((t) => t.id === c.typeId)?.name ?? "Contact"}`);
  for (const o of ousSlice.get()) { if (o.ownerEmail) add(o.ownerEmail, `${personName(o.ownerEmail)} · owner of ${o.name}`, "Owner"); }
  for (const u of usersSlice.get()) if (u.active) add(u.email, `${u.name}${u.organization ? ` · ${u.organization}` : ""}`, "User");
  for (const [n, e] of people()) add(e, n, "User");
  return out;
}
/** Owner (To) and CC suggestions for a record: owner, org unit's additional owners, LOB contacts. */
export function suggestedRecipients(kind: RecordKind, id: string, tpl?: EmailTemplate): { to: string[]; cc: string[] } {
  const v = mergeValues(kind, id);
  const to: string[] = [];
  const cc: string[] = [];
  const ownerEmail = v.owner_email;
  const lobName = v.lob;
  if (ownerEmail && (tpl?.toOwner ?? true)) to.push(ownerEmail);
  // additional owners of the org unit behind the record
  let ouId: string | undefined;
  if (kind === "case") ouId = casesSlice.get().find((c) => c.id === id)?.ou;
  if (kind === "asset") ouId = assetsSlice.get().find((a) => a.id === id)?.ou;
  const ou = ouId ? ousSlice.get().find((o) => o.id === ouId) : undefined;
  if (ou) { if (!to.length && ou.ownerEmail) to.push(ou.ownerEmail); cc.push(...ou.additionalOwners); }
  // template contact types scoped to the record's LOB
  if (tpl?.contactTypeIds.length) {
    for (const c of contactsSlice.get()) {
      if (!tpl.contactTypeIds.includes(c.typeId)) continue;
      if (lobName && c.lobs.length && !c.lobs.includes(lobName)) continue;
      if (tpl.lobs.length && lobName && !tpl.lobs.includes(lobName)) continue;
      (to.length ? cc : to).push(c.email);
    }
  }
  // partner tickets go to the partner's contact
  if (kind === "ticket") {
    const t = ticketsSlice.get().find((x) => x.id === id);
    if (t?.organization) { const org = t.organization.split(" ")[0].toLowerCase(); const c = contactsSlice.get().find((x) => x.organization.toLowerCase().startsWith(org)); if (c && !to.includes(c.email)) to.unshift(c.email); }
  }
  const uniq = (l: string[]) => [...new Set(l.map((x) => x.toLowerCase()))];
  const toU = uniq(to);
  return { to: toU, cc: uniq(cc).filter((x) => !toU.includes(x)) };
}

/* ================================================================== logs */
export type MailStatus = "sent_demo" | "sent" | "failed";
export const MAIL_STATUS_LABEL: Record<MailStatus, string> = { sent_demo: "Sent (demo)", sent: "Sent", failed: "Failed" };
export interface SentMail {
  id: string; at: string; by: string; templateId?: string; templateName: string;
  to: string[]; cc: string[]; subject: string; body: string; attachments: string[];
  record?: RecordRef; status: MailStatus; detail?: string; test?: boolean;
}
function seedMail(): SentMail[] {
  const mk = (d: number, templateId: string, templateName: string, to: string[], cc: string[], subject: string, record: RecordRef | undefined, test = false, status: MailStatus = "sent_demo", detail?: string): SentMail => ({
    id: uid("ml"), at: ago(d), by: "system", templateId, templateName, to, cc, subject, attachments: [], record, status, test, detail: detail ?? "Demo mode: recorded here, no mail server contacted",
    body: `${subject}\n\n(Body rendered from “${templateName}” when it was sent.)`,
  });
  return [
    mk(0.05, "et-kev", "New KEV match", ["priya.nair@telecomsec.io"], ["kenji.watanabe@telecomsec.io"], "[KEV] CVE-2025-24813 is actively exploited and affects 14 of your assets", { kind: "vuln", id: "uv-0029", label: "CVE-2025-24813 · Apache Tomcat partial PUT remote code execution" }),
    mk(0.4, "et-1", "Case assigned to owner", ["dan.okafor@telecomsec.io"], [], "[Critical] CASE-1007: Patch FortiOS SSL VPN on 6 assets", { kind: "case", id: "CASE-1007", label: "CASE-1007" }),
    mk(1, "et-2", "SLA reminder", ["maria.lopez@telecomsec.io"], [], "Reminder: CASE-1012 is due on 15 Dec 2026", { kind: "case", id: "CASE-1012", label: "CASE-1012" }),
    mk(2, "et-3", "SLA breach escalation", ["lena.hoffmann@telecomsec.io"], ["priya.nair@telecomsec.io"], "Escalation: CASE-1003 is 4 days overdue", { kind: "case", id: "CASE-1003", label: "CASE-1003" }),
    mk(3, "et-exc-req", "Exception approval request", ["priya.nair@telecomsec.io"], [], "Approval needed: EXC-2003 Mediation adaptor hotfix", { kind: "exception", id: "EXC-2003", label: "EXC-2003" }),
    mk(4.2, "et-4", "Partner update request", ["psirt@ericsson.example"], ["priya.nair@telecomsec.io"], "Status request: VMT-131 Upgrade packet core firmware", { kind: "ticket", id: "VMT-131", label: "VMT-131" }, false, "failed", "Recipient mail server rejected the message (550 mailbox unavailable) — demo record"),
    mk(6, "et-5", "Weekly digest", ["tapasvi@telecomsec.io"], [], "Weekly vulnerability digest — Core Network", { kind: "lob", id: "lob-core", label: "Core Network" }, true),
  ];
}
/** Live mode: only what is sent from this console (no demo mail or delivery log). */
export const sentMailSlice = createSlice<SentMail[]>("settings.sentMail", seedMail, { live: () => [] });

export type NotifyChannel = keyof ChannelPrefs;
export const CHANNEL_LABEL: Record<NotifyChannel, string> = { inapp: "In-app", email: "Email", teams: "Microsoft Teams", slack: "Slack" };
export type NotifyStatus = "delivered" | "demo" | "digest" | "held" | "failed" | "suppressed";
export const NOTIFY_STATUS_LABEL: Record<NotifyStatus, string> = { delivered: "Delivered", demo: "Sent (demo)", digest: "Queued for digest", held: "Held (quiet hours)", failed: "Failed", suppressed: "Below threshold" };
export interface NotifyLogEntry {
  id: string; at: string; event: NotifyEventId | "manual_email" | "channel_test"; channel: NotifyChannel; title: string; body: string;
  recipients: string[]; status: NotifyStatus; detail?: string; record?: RecordRef; link?: string; test?: boolean; severity?: Severity;
}
function seedLog(): NotifyLogEntry[] {
  const L = (d: number, event: NotifyLogEntry["event"], channel: NotifyChannel, title: string, recipients: string[], status: NotifyStatus, link?: string, severity?: Severity, detail?: string): NotifyLogEntry =>
    ({ id: uid("nl"), at: ago(d), event, channel, title, body: title, recipients, status, link, severity, detail });
  return [
    L(0.05, "kev_match", "inapp", "New KEV entry matches 14 assets", ["priya.nair@telecomsec.io", "tapasvi@telecomsec.io"], "delivered", "/vulnerabilities", "Critical"),
    L(0.05, "kev_match", "email", "[KEV] CVE-2025-24813 is actively exploited and affects 14 of your assets", ["priya.nair@telecomsec.io"], "demo", "/configure/email-log", "Critical"),
    L(0.05, "kev_match", "teams", "New KEV match: CVE-2025-24813 on 14 assets", ["Security / Vulnerability alerts"], "demo", "/vulnerabilities", "Critical"),
    L(0.05, "kev_match", "slack", "New KEV match: CVE-2025-24813 on 14 assets", ["#vuln-alerts"], "demo", "/vulnerabilities", "Critical"),
    L(0.3, "ticket_status", "inapp", "VMT-124 moved to In Review", ["dan.okafor@telecomsec.io"], "delivered", "/remediation/tickets", "High"),
    L(0.4, "case_created", "email", "[Critical] CASE-1007: Patch FortiOS SSL VPN on 6 assets", ["dan.okafor@telecomsec.io"], "demo", "/remediation", "Critical"),
    L(0.8, "sync_failure", "inapp", "Wiz sync finished with 2 warnings", ["tapasvi@telecomsec.io"], "delivered", "/integrations", undefined),
    L(1, "sla_reminder", "email", "Reminder: CASE-1012 is due on 15 Dec 2026", ["maria.lopez@telecomsec.io"], "demo", "/remediation", "High"),
    L(1.2, "case_overdue", "inapp", "3 cases are past their due date", ["priya.nair@telecomsec.io"], "delivered", "/remediation", "High"),
    L(1.3, "case_overdue", "teams", "SLA breach: 3 critical cases past due (Packet Core Ops)", ["Security / Vulnerability alerts"], "demo", "/remediation", "Critical"),
    L(1.9, "alert_fired", "inapp", "Alert rule fired: Internet-exposed critical", ["tapasvi@telecomsec.io"], "delivered", "/alerts", "Critical"),
    L(1.9, "alert_fired", "slack", "Alert rule fired: Internet-exposed critical (6 matches)", ["#vuln-alerts"], "held", "/alerts", "Critical", "Held during quiet hours, delivered at 07:00"),
    L(2.5, "ticket_status", "email", "VMT-118 moved to Waiting on vendor", ["maria.lopez@telecomsec.io"], "suppressed", "/remediation/tickets", "Low", "Rule only emails Medium severity and above"),
    L(3, "exception_request", "email", "Approval needed: EXC-2003 Mediation adaptor hotfix", ["priya.nair@telecomsec.io"], "demo", "/remediation/exceptions"),
    L(4.2, "partner_update", "email", "Status request: VMT-131 Upgrade packet core firmware", ["psirt@ericsson.example"], "failed", "/remediation/tickets", "High", "550 mailbox unavailable (demo record)"),
    L(5, "exception_expiring", "email", "EXC-2007 expires in 9 days", ["sam.chen@telecomsec.io"], "digest", "/remediation/exceptions", undefined, "Added to Monday's digest"),
  ];
}
export const notifyLogSlice = createSlice<NotifyLogEntry[]>("settings.notifyLog", seedLog, { live: () => [] });
const pushLog = (e: Omit<NotifyLogEntry, "id" | "at">) => notifyLogSlice.set((l) => [{ ...e, id: uid("nl"), at: new Date().toISOString() }, ...l].slice(0, 400));

/* ================================================================== sending */
export interface SendEmailInput {
  to: string[]; cc: string[]; subject: string; body: string; attachments?: string[];
  template?: EmailTemplate; record?: RecordRef; test?: boolean;
}
export interface SendEmailResult { ok: boolean; mail: SentMail; message: string }
/**
 * "Send" an email: recorded in the sent-mail log and the notification log, with an in-app notification
 * and an activity entry. The backend only sends template digests by its own template ids (no route takes
 * an ad-hoc message), so messages stay in demo mode; the log says so.
 */
export async function sendEmail(input: SendEmailInput): Promise<SendEmailResult> {
  const me = sessionSlice.get().userEmail;
  const base = backendBase();
  const detail = base
    ? `Queued in demo mode: the backend at ${base} only sends its own template digests (POST /api/email-templates/{id}/send), not ad-hoc messages`
    : "Demo mode: recorded here, no mail server contacted";
  const mail: SentMail = {
    id: uid("ml"), at: new Date().toISOString(), by: me, templateId: input.template?.id, templateName: input.template?.name ?? "No template",
    to: input.to, cc: input.cc, subject: input.subject, body: input.body, attachments: input.attachments ?? [], record: input.record, status: "sent_demo", detail, test: input.test,
  };
  sentMailSlice.set((l) => [mail, ...l].slice(0, 300));
  if (input.template) emailTemplatesSlice.set((l) => l.map((t) => (t.id === input.template!.id ? { ...t, lastSentAt: mail.at } : t)));
  const link = input.record ? recordPath(input.record.kind, input.record.id) : "/configure/email-log";
  pushLog({ event: "manual_email", channel: "email", title: input.subject, body: input.body.slice(0, 400), recipients: [...input.to, ...input.cc], status: "demo", detail, record: input.record, link, test: input.test });
  const n: AppNotification = { id: uid("n"), title: `${input.test ? "Test email" : "Email"} sent: ${input.subject}`.slice(0, 140), body: `To ${input.to.join(", ")}${input.cc.length ? ` · CC ${input.cc.length}` : ""} — ${MAIL_STATUS_LABEL[mail.status]}`, at: mail.at, read: false, link: "/configure/email-log", tone: "info" };
  notificationsSlice.set((l) => [n, ...l].slice(0, 100));
  logActivity(`${input.test ? "sent a test of" : "emailed"} “${input.subject}” to ${input.to.length + input.cc.length} recipient${input.to.length + input.cc.length === 1 ? "" : "s"}${input.record ? ` about ${input.record.label}` : ""}`, me, link);
  return { ok: true, mail, message: "Email queued (demo mode)" };
}

/* ================================================================== notification rules */
const SEV_RANK: Record<string, number> = { Any: 0, Low: 1, Medium: 2, High: 3, Critical: 4 };
export function teamsStatus() {
  const t = focusConfigSlice.get().teams;
  const connected = !!integrationsSlice.get().find((s) => s.id === "teams")?.connected;
  return { configured: t.url.configured && connected, connected, channel: t.channel, mode: t.mode, minRiskPct: t.minRiskPct, events: t.events, sent: t.sent };
}
function inQuietHours(now = new Date()) {
  const q = notifySettingsSlice.get().quietHours;
  if (!q.enabled) return false;
  const m = now.getHours() * 60 + now.getMinutes();
  const toMin = (s: string) => { const [h, mm] = s.split(":").map(Number); return h * 60 + (mm || 0); };
  const a = toMin(q.from), b = toMin(q.to);
  return a <= b ? m >= a && m < b : m >= a || m < b;
}
/** A record to use for a test of an event. */
export function sampleRecord(event: NotifyEventId): RecordRef | undefined {
  const kind = NOTIFY_EVENTS.find((e) => e.id === event)?.kind;
  if (!kind) return undefined;
  let id: string | undefined;
  if (kind === "vuln") id = scored().filter((v) => v.kev && v.status !== "resolved").sort((a, b) => b.score.risk - a.score.risk)[0]?.id;
  if (kind === "case" && event === "case_overdue") id = casesSlice.get().find((c) => c.status !== "resolved" && new Date(c.dueDate).getTime() < Date.now())?.id;
  if (kind === "ticket" && event === "partner_update") id = ticketsSlice.get().find((t) => t.organization)?.id;
  if (kind === "exception") id = exceptionsSlice.get().find((e) => (event === "exception_request" ? e.status === "requested" : e.status !== "requested"))?.id;
  id ??= listRecords(kind, 1)[0]?.id;
  return id ? { kind, id, label: recordLabel(kind, id) } : undefined;
}
export interface FireResult { entries: number; channels: NotifyChannel[]; recipients: string[]; note: string }
/**
 * Run one event through its rule: work out recipients and channels, apply the severity threshold,
 * digest and quiet hours, and record every delivery in the notification log.
 */
export async function fireNotification(event: NotifyEventId, opts: { record?: RecordRef; severity?: Severity; test?: boolean } = {}): Promise<FireResult> {
  const s = notifySettingsSlice.get();
  const rule = s.rules[event];
  const def = NOTIFY_EVENTS.find((e) => e.id === event)!;
  const record = opts.record ?? sampleRecord(event);
  const values = record ? mergeValues(record.kind, record.id) : {};
  const severity = opts.severity ?? (values.severity as Severity | undefined) ?? (values.priority as Severity | undefined);
  const recips = new Set<string>();
  if (rule.recipients.owner && values.owner_email) recips.add(values.owner_email);
  if (record) {
    const sug = suggestedRecipients(record.kind, record.id);
    if (rule.recipients.owner) sug.to.slice(0, 1).forEach((x) => recips.add(x));
    if (rule.recipients.cc) sug.cc.forEach((x) => recips.add(x));
  }
  if (rule.recipients.lobContacts && values.lob) contactsSlice.get().filter((c) => c.lobs.includes(values.lob)).forEach((c) => recips.add(c.email));
  rule.recipients.users.forEach((u) => recips.add(u));
  if (!recips.size) recips.add(sessionSlice.get().userEmail);
  const recipients = [...recips];
  const tpl = def.template ? emailTemplatesSlice.get().find((t) => t.event === def.template && t.enabled) : undefined;
  const subject = tpl ? renderForSend(tpl.subject, { ...values, recipient_name: firstName(recipients[0]) || "there" }) : `${def.label}${record ? `: ${record.label}` : ""}`;
  const body = tpl ? renderForSend(tpl.body, { ...values, recipient_name: firstName(recipients[0]) || "there" }) : def.desc;
  const title = `${opts.test ? "[Test] " : ""}${subject}`.slice(0, 160);
  const link = record ? recordPath(record.kind, record.id) : "/configure/notification-center";
  const below = def.severity && severity && SEV_RANK[severity] < SEV_RANK[rule.minSeverity];
  const quiet = rule.quietHours && inQuietHours() && !(s.quietHours.criticalBypass && severity === "Critical");
  const channels = (Object.keys(rule.channels) as NotifyChannel[]).filter((c) => rule.channels[c]);
  const teams = teamsStatus();
  const used: NotifyChannel[] = [];
  let entries = 0;
  if (!rule.enabled && !opts.test) return { entries: 0, channels: [], recipients, note: `${def.label} is switched off` };
  for (const ch of channels) {
    let status: NotifyStatus = ch === "inapp" ? "delivered" : "demo";
    let detail: string | undefined;
    let to = recipients;
    if (ch === "teams") {
      to = [teams.channel || "Teams channel"];
      if (!teams.configured) { status = "failed"; detail = "Microsoft Teams is not configured — set it up under Integrations › Microsoft Teams"; }
      else if (backendBase() && opts.test) {
        const r = await backendFetch<{ ok: boolean; detail: string }>("/api/teams/test", { method: "POST" });
        status = r.ok && r.data?.ok ? "delivered" : "failed"; detail = r.ok ? r.data?.detail : r.error;
      } else detail = "Demo mode: card recorded, no webhook called";
    }
    if (ch === "slack") { to = [s.slack.channel || "Slack"]; if (!s.slack.enabled || !s.slack.webhook) { status = "failed"; detail = "Slack is switched off or has no webhook"; } else detail = "Demo mode: no webhook called"; }
    if (ch === "email") { if (!s.email.enabled) { status = "failed"; detail = "Email notifications are switched off"; } else detail = "Demo mode: recorded in the sent mail log"; }
    if (below) { status = "suppressed"; detail = `${severity} is below this rule's threshold (${rule.minSeverity} and above)`; }
    else if (rule.delivery === "digest" && ch !== "inapp") { status = "digest"; detail = `Added to the ${s.digest.frequency === "off" ? "next" : s.digest.frequency} digest`; }
    else if (quiet && ch !== "inapp" && status !== "failed") { status = "held"; detail = `Held for quiet hours (${s.quietHours.from}–${s.quietHours.to})`; }
    pushLog({ event, channel: ch, title, body: body.slice(0, 600), recipients: to, status, detail, record, link, test: opts.test, severity });
    entries++; used.push(ch);
    if (ch === "inapp" && status === "delivered") {
      notificationsSlice.set((l) => [{ id: uid("n"), title, body: record ? `${def.label} · ${record.label}` : def.desc, at: new Date().toISOString(), read: false, link, tone: severity === "Critical" ? "crit" : severity === "High" ? "high" : "info" } as AppNotification, ...l].slice(0, 100));
    }
    if (ch === "email" && (status === "demo" || status === "delivered")) {
      sentMailSlice.set((l) => [{ id: uid("ml"), at: new Date().toISOString(), by: "system", templateId: tpl?.id, templateName: tpl?.name ?? def.label, to: recipients, cc: [], subject: title, body, attachments: [], record, status: "sent_demo" as MailStatus, detail, test: opts.test }, ...l].slice(0, 300));
    }
  }
  const note = `${entries} deliver${entries === 1 ? "y" : "ies"} recorded · ${used.map((c) => CHANNEL_LABEL[c]).join(", ") || "no channel on"}`;
  activitySlice.set((l) => [{ id: uid("a"), at: new Date().toISOString(), actor: sessionSlice.get().userEmail, text: `${opts.test ? "tested" : "sent"} the “${def.label}” notification (${note})`, link: "/configure/notification-center" }, ...l].slice(0, 200));
  return { entries, channels: used, recipients, note };
}
/** Send a test message on one channel only (Settings › Notifications channel cards). */
export async function testChannel(ch: NotifyChannel): Promise<{ ok: boolean; note: string }> {
  const s = notifySettingsSlice.get();
  const me = sessionSlice.get().userEmail;
  const title = `[Test] ${CHANNEL_LABEL[ch]} notifications from TelecomSec`;
  const body = "If you can read this, the channel is set up. No action needed.";
  let status: NotifyStatus = "demo";
  let detail = "Demo mode: recorded here, nothing was sent";
  let to = [me];
  if (ch === "inapp") { status = "delivered"; detail = "Shown in your notification bell"; }
  if (ch === "email") {
    if (!s.email.enabled) { status = "failed"; detail = "Email notifications are switched off"; }
    else sentMailSlice.set((l) => [{ id: uid("ml"), at: new Date().toISOString(), by: me, templateName: "Channel test", to: [me], cc: [], subject: title, body, attachments: [], status: "sent_demo" as MailStatus, detail, test: true }, ...l].slice(0, 300));
  }
  if (ch === "slack") { to = [s.slack.channel || "Slack"]; if (!s.slack.enabled || !s.slack.webhook) { status = "failed"; detail = "Slack is switched off or has no webhook"; } }
  if (ch === "teams") {
    const t = teamsStatus();
    to = [t.channel || "Teams channel"];
    if (!t.configured) { status = "failed"; detail = "Microsoft Teams is not configured — set it up under Integrations › Microsoft Teams"; }
    else if (backendBase()) {
      const r = await backendFetch<{ ok: boolean; detail: string }>("/api/teams/test", { method: "POST" });
      status = r.ok && r.data?.ok ? "delivered" : "failed"; detail = (r.ok ? r.data?.detail : r.error) ?? detail;
    }
  }
  pushLog({ event: "channel_test", channel: ch, title, body, recipients: to, status, detail, link: "/configure/notifications", test: true });
  if (ch === "inapp") notificationsSlice.set((l) => [{ id: uid("n"), title, body, at: new Date().toISOString(), read: false, link: "/configure/notification-center", tone: "info" } as AppNotification, ...l].slice(0, 100));
  return { ok: status !== "failed", note: `${CHANNEL_LABEL[ch]}: ${NOTIFY_STATUS_LABEL[status].toLowerCase()}${status === "failed" ? ` — ${detail}` : ""}` };
}
export { kindLabel };
