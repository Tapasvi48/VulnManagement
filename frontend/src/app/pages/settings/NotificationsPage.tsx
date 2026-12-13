/** Notifications (/configure/notifications): channels, one rule per event (who, where, how urgent), digest and quiet hours. */
import { useState } from "react";
import { Link } from "react-router-dom";
import { logActivity } from "../../data/core";
import { emailTemplatesSlice } from "../../data/governance";
import { CHANNEL_LABEL, fireNotification, notifyLogSlice, teamsStatus, testChannel, type NotifyChannel } from "../../data/notifications";
import { NOTIFY_EVENTS, notifySettingsSlice, type NotificationSettings, type NotifyEventId, type NotifyRule, type SeverityGate } from "../../data/settings";
import { focusConfigSlice, integrationsSlice } from "../../data/platform";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { Badge, Drawer, Field, Seg, Select, Toggle, cx, useToast } from "../../ui/kit";
import { MultiPicker, Section, SettingsFrame, isEmail, peoplePickerOptions } from "./common";

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const TIMES = Array.from({ length: 24 }, (_, h) => `${String(h).padStart(2, "0")}:00`);
const DIGEST_SECTIONS = [
  { value: "risk", label: "Portfolio risk trend" }, { value: "kev", label: "New KEV matches" }, { value: "overdue", label: "Overdue cases" },
  { value: "tickets", label: "Ticket status changes" }, { value: "exceptions", label: "Expiring exceptions" }, { value: "top", label: "Top 10 prioritized vulnerabilities" },
];
const SLACK_RE = /^https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+$/;
const CHANNELS: NotifyChannel[] = ["inapp", "email", "teams", "slack"];
const SEVERITIES: SeverityGate[] = ["Any", "Low", "Medium", "High", "Critical"];

function ChannelGlyph({ ch, size = 15 }: { ch: NotifyChannel; size?: number }) {
  if (ch === "teams") return <BrandIcon name="Microsoft Teams" size={size} />;
  if (ch === "slack") return <BrandIcon name="Slack" size={size} />;
  return <Icon name={ch === "email" ? "mail" : "bell"} size={size} />;
}

/** Text input that saves on blur or Enter. */
function CommitInput({ value, onCommit, placeholder, mono, invalid, type = "text" }: { value: string; onCommit: (v: string) => void; placeholder?: string; mono?: boolean; invalid?: (v: string) => boolean; type?: string }) {
  const [v, setV] = useState(value);
  const bad = v && invalid?.(v);
  return (
    <input className={cx("input", mono && "mono")} type={type} value={v} placeholder={placeholder} style={bad ? { borderColor: "var(--crit)" } : undefined}
      onChange={(e) => setV(e.target.value)} onBlur={() => { if (v !== value) onCommit(v.trim()); }}
      onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }} />
  );
}

function recipientsSummary(r: NotifyRule) {
  const parts = [r.recipients.owner && "Owner", r.recipients.cc && "CC owners", r.recipients.lobContacts && "LOB contacts", r.recipients.users.length > 0 && `${r.recipients.users.length} user${r.recipients.users.length === 1 ? "" : "s"}`].filter(Boolean);
  return parts.length ? parts.join(", ") : "You only";
}

export function NotificationsPage() {
  const s = notifySettingsSlice.use();
  focusConfigSlice.use(); integrationsSlice.use(); // Teams status lives in Integrations
  const log = notifyLogSlice.use();
  const toast = useToast();
  const [edit, setEdit] = useState<NotifyEventId | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const teams = teamsStatus();
  const save = (next: NotificationSettings, msg = "Notification settings saved") => { notifySettingsSlice.set(next); toast(msg); };
  const setRule = (id: NotifyEventId, r: NotifyRule, msg?: string) => save({ ...s, rules: { ...s.rules, [id]: r } }, msg);
  const channelOn: Record<NotifyChannel, boolean> = { inapp: true, email: s.email.enabled, slack: s.slack.enabled && !!s.slack.webhook, teams: teams.configured };
  const testCh = async (ch: NotifyChannel) => { setBusy(ch); const r = await testChannel(ch); setBusy(null); toast(<span>{r.note} — <Link className="link" to="/configure/notification-center">notification center</Link></span>, r.ok ? "send" : "alert"); };
  const testEvent = async (id: NotifyEventId) => {
    setBusy(id);
    const r = await fireNotification(id, { test: true });
    setBusy(null);
    toast(<span>Test “{NOTIFY_EVENTS.find((e) => e.id === id)?.label}”: {r.note} — <Link className="link" to="/configure/notification-center">see results</Link></span>, "send");
  };
  const active = NOTIFY_EVENTS.filter((e) => s.rules[e.id].enabled).length;
  const lastDay = log.filter((l) => Date.now() - Date.parse(l.at) < 864e5).length;

  return (
    <SettingsFrame id="notifications" wide title="Notifications"
      sub={`Who hears about what, where and how fast. ${active} of ${NOTIFY_EVENTS.length} events are on. Changes save automatically.`}
      actions={<Link className="btn" to="/configure/notification-center"><Icon name="bell" size={15} /> Notification center <span className="faint">· {lastDay} today</span></Link>}>
      <Section title="Channels" sub="Turn a channel on here, then pick it per event below">
        <div className="grid g4">
          <div className="card pad col" style={{ gap: 10 }}>
            <div className="row" style={{ gap: 8 }}><Icon name="bell" size={18} /><span className="strong grow">In-app</span><Badge tone="low">Always on</Badge></div>
            <div className="muted small grow">The bell in the top bar. Every event is recorded here, even during quiet hours.</div>
            <button className="btn" disabled={busy === "inapp"} onClick={() => testCh("inapp")}><Icon name="send" size={15} /> Send test</button>
          </div>
          <div className="card pad col" style={{ gap: 10 }}>
            <div className="row" style={{ gap: 8 }}><Icon name="mail" size={18} /><span className="strong grow">Email</span><Toggle label="Email notifications" on={s.email.enabled} onChange={(v) => save({ ...s, email: { ...s.email, enabled: v } })} /></div>
            <Field label="From name"><CommitInput value={s.email.fromName} onCommit={(v) => save({ ...s, email: { ...s.email, fromName: v } })} /></Field>
            <Field label="Reply-to"><CommitInput value={s.email.replyTo} invalid={(v) => !isEmail(v)} onCommit={(v) => isEmail(v) ? save({ ...s, email: { ...s.email, replyTo: v } }) : toast("Enter a valid reply-to address", "alert")} /></Field>
            <div className="row" style={{ gap: 8 }}>
              <button className="btn grow" disabled={!s.email.enabled || busy === "email"} onClick={() => testCh("email")}><Icon name="send" size={15} /> Send test</button>
              <Link className="btn" to="/configure/email-templates" title="Email templates"><Icon name="file" size={15} /></Link>
            </div>
          </div>
          <div className="card pad col" style={{ gap: 10 }}>
            <div className="row" style={{ gap: 8 }}><BrandIcon name="Microsoft Teams" size={18} /><span className="strong grow">Microsoft Teams</span><Badge tone={teams.configured ? "low" : "neutral"}>{teams.configured ? "Connected" : "Not set up"}</Badge></div>
            <div className="muted small grow">
              {teams.configured ? <>Posts to <b>{teams.channel || "the configured channel"}</b> ({teams.mode === "workflow" ? "Workflows webhook" : "incoming webhook"}). Connection is managed in Integrations.</>
                : "Connect a Teams channel in Integrations to post cards for the events you pick below."}
            </div>
            <div className="row" style={{ gap: 8 }}>
              <button className="btn grow" disabled={!teams.configured || busy === "teams"} onClick={() => testCh("teams")}><Icon name="send" size={15} /> Send test</button>
              <Link className="btn" to="/integrations/teams"><Icon name="settings" size={15} /> {teams.configured ? "Manage" : "Set up"}</Link>
            </div>
          </div>
          <div className="card pad col" style={{ gap: 10 }}>
            <div className="row" style={{ gap: 8 }}><BrandIcon name="Slack" size={18} /><span className="strong grow">Slack</span><Toggle label="Slack notifications" on={s.slack.enabled} onChange={(v) => save({ ...s, slack: { ...s.slack, enabled: v } })} /></div>
            <Field label="Incoming webhook URL"><CommitInput mono type="url" value={s.slack.webhook} placeholder="https://hooks.slack.com/services/…" invalid={(v) => !SLACK_RE.test(v)} onCommit={(v) => save({ ...s, slack: { ...s.slack, webhook: v } })} /></Field>
            <Field label="Channel"><CommitInput value={s.slack.channel} placeholder="#vuln-alerts" onCommit={(v) => save({ ...s, slack: { ...s.slack, channel: v && !v.startsWith("#") ? `#${v}` : v } })} /></Field>
            <button className="btn" disabled={!s.slack.enabled || !s.slack.webhook || busy === "slack"} onClick={() => testCh("slack")}><Icon name="send" size={15} /> Send test</button>
          </div>
        </div>
      </Section>

      <Section title="Event rules" sub="One rule per event: where it goes, who gets it, how severe it must be, and whether it waits for the digest. Test sends a sample through the rule.">
        <div className="card flat st-rules">
          <div className="st-rule head"><div>Event</div><div>Channels</div><div>Recipients</div><div>Threshold</div><div>Delivery</div><div /></div>
          {NOTIFY_EVENTS.map((e) => {
            const r = s.rules[e.id];
            return (
              <div key={e.id} className={cx("st-rule", !r.enabled && "off")}>
                <div className="row" style={{ gap: 10, alignItems: "flex-start", minWidth: 0 }}>
                  <Toggle label={`${e.label} on`} on={r.enabled} onChange={(v) => setRule(e.id, { ...r, enabled: v }, `${e.label} ${v ? "on" : "off"}`)} />
                  <div className="col" style={{ gap: 2, minWidth: 0 }}><button type="button" className="strong st-linkish" onClick={() => setEdit(e.id)}>{e.label}</button><span className="muted xs">{e.desc}</span></div>
                </div>
                <div className="row wrap" style={{ gap: 6 }} data-label="Channels">
                  {CHANNELS.filter((c) => r.channels[c]).map((c) => (
                    <span key={c} className={cx("st-chan", !channelOn[c] && "dim")} title={`${CHANNEL_LABEL[c]}${channelOn[c] ? "" : " — channel is off or not set up"}`}><ChannelGlyph ch={c} size={13} /></span>
                  ))}
                  {!CHANNELS.some((c) => r.channels[c]) && <span className="faint small">None</span>}
                </div>
                <div className="small ellipsis" data-label="Recipients" title={[recipientsSummary(r), ...r.recipients.users].join(" · ")}>{recipientsSummary(r)}</div>
                <div className="small" data-label="Threshold">{e.severity ? (r.minSeverity === "Any" ? "Any severity" : `${r.minSeverity}+`) : <span className="faint">—</span>}</div>
                <div className="small" data-label="Delivery">{r.delivery === "digest" ? <Badge tone="violet">Digest</Badge> : "Immediate"}{r.quietHours && s.quietHours.enabled && <Icon name="moon" size={13} style={{ marginLeft: 6, verticalAlign: -2 }} />}</div>
                <div className="row" style={{ gap: 6, justifyContent: "flex-end" }}>
                  <button className="btn sm" disabled={busy === e.id} onClick={() => testEvent(e.id)} title="Send a test through this rule"><Icon name="send" size={13} /> Test</button>
                  <button className="btn sm" onClick={() => setEdit(e.id)}><Icon name="pencil" size={13} /> Edit</button>
                </div>
              </div>
            );
          })}
        </div>
      </Section>

      <div className="grid g2" style={{ alignItems: "start" }}>
        <Section title="Digest" sub="Rules set to “Digest” are collected and sent together">
          <div className="row wrap" style={{ gap: 16, alignItems: "flex-end" }}>
            <Field label="Frequency"><Seg value={s.digest.frequency} onChange={(v) => save({ ...s, digest: { ...s.digest, frequency: v } })} options={[{ value: "off", label: "Off" }, { value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }]} /></Field>
            {s.digest.frequency === "weekly" && <Field label="Day"><Select style={{ width: 100 }} value={s.digest.day} onChange={(v) => save({ ...s, digest: { ...s.digest, day: v } })} options={DAYS} /></Field>}
            {s.digest.frequency !== "off" && <Field label="Time"><Select style={{ width: 100 }} value={s.digest.time} onChange={(v) => save({ ...s, digest: { ...s.digest, time: v } })} options={TIMES} /></Field>}
          </div>
          {s.digest.frequency !== "off" && <>
            <Field label="Also send the digest to" hint="On top of each rule's own recipients">
              <MultiPicker value={s.digest.recipients} onChange={(v) => save({ ...s, digest: { ...s.digest, recipients: v } })} placeholder="Add a recipient" allowCustom validate={isEmail} options={peoplePickerOptions()} />
            </Field>
            <Field label="Sections">
              <div className="row wrap" style={{ gap: 6 }}>
                {DIGEST_SECTIONS.map((sec) => {
                  const on = s.digest.includeSections.includes(sec.value);
                  return <button key={sec.value} type="button" className={cx("st-pill", on && "on")} aria-pressed={on}
                    onClick={() => save({ ...s, digest: { ...s.digest, includeSections: on ? s.digest.includeSections.filter((x) => x !== sec.value) : [...s.digest.includeSections, sec.value] } })}>{on && <Icon name="check" size={12} />}{sec.label}</button>;
                })}
              </div>
            </Field>
          </>}
        </Section>
        <Section title="Quiet hours" sub="Email, Teams and Slack wait until morning; in-app still records everything">
          <div className="row wrap" style={{ gap: 12 }}>
            <Toggle label="Quiet hours" on={s.quietHours.enabled} onChange={(v) => save({ ...s, quietHours: { ...s.quietHours, enabled: v } })} />
            <span>From</span><Select style={{ width: 100 }} disabled={!s.quietHours.enabled} value={s.quietHours.from} onChange={(v) => save({ ...s, quietHours: { ...s.quietHours, from: v } })} options={TIMES} />
            <span>to</span><Select style={{ width: 100 }} disabled={!s.quietHours.enabled} value={s.quietHours.to} onChange={(v) => save({ ...s, quietHours: { ...s.quietHours, to: v } })} options={TIMES} />
          </div>
          <label className="row small" style={{ gap: 8 }}><Toggle label="Critical bypasses quiet hours" on={s.quietHours.criticalBypass} onChange={(v) => save({ ...s, quietHours: { ...s.quietHours, criticalBypass: v } })} /> Critical items still go out immediately</label>
        </Section>
      </div>

      {edit && <RuleDrawer id={edit} rule={s.rules[edit]} channelOn={channelOn} onClose={() => setEdit(null)}
        onSave={(r) => { setRule(edit, r, `${NOTIFY_EVENTS.find((e) => e.id === edit)?.label} rule saved`); logActivity(`updated the “${NOTIFY_EVENTS.find((e) => e.id === edit)?.label}” notification rule`, undefined, "/configure/notifications"); setEdit(null); }}
        onTest={() => testEvent(edit)} />}
    </SettingsFrame>
  );
}

function RuleDrawer({ id, rule, channelOn, onClose, onSave, onTest }: { id: NotifyEventId; rule: NotifyRule; channelOn: Record<NotifyChannel, boolean>; onClose: () => void; onSave: (r: NotifyRule) => void; onTest: () => void }) {
  const ev = NOTIFY_EVENTS.find((e) => e.id === id)!;
  const [d, setD] = useState<NotifyRule>(rule);
  const tpl = ev.template ? emailTemplatesSlice.get().find((t) => t.event === ev.template) : undefined;
  const dirty = JSON.stringify(d) !== JSON.stringify(rule);
  const rc = d.recipients;
  return (
    <Drawer open onClose={onClose} title={ev.label} sub={ev.desc}
      actions={<>
        <button className="btn" onClick={onTest}><Icon name="send" size={15} /> Test</button>
        <span className="spacer" />
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!dirty} onClick={() => onSave(d)}>Save rule</button>
      </>}>
      <div className="col" style={{ gap: 18 }}>
        <label className="row" style={{ gap: 10 }}><Toggle label="Rule on" on={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} /> <span className="strong">{d.enabled ? "On" : "Off"}</span><span className="muted small">— when off, nothing is sent for this event</span></label>
        <Field label="Channels">
          <div className="col" style={{ gap: 8 }}>
            {CHANNELS.map((c) => (
              <label key={c} className="row" style={{ gap: 10, fontWeight: 400, opacity: channelOn[c] || c === "inapp" ? 1 : 0.6 }}>
                <input type="checkbox" className="checkbox" checked={d.channels[c]} disabled={c === "inapp"} onChange={(e) => setD({ ...d, channels: { ...d.channels, [c]: e.target.checked } })} />
                <ChannelGlyph ch={c} /> <span className="grow">{CHANNEL_LABEL[c]}</span>
                {!channelOn[c] && c !== "inapp" && <span className="faint xs">{c === "teams" ? "not set up in Integrations" : "channel is off"}</span>}
              </label>
            ))}
          </div>
        </Field>
        <Field label="Recipients" hint="Teams and Slack post to their channel; these people get the email and the in-app notification.">
          <div className="col" style={{ gap: 8 }}>
            <label className="row" style={{ gap: 10, fontWeight: 400 }}><input type="checkbox" className="checkbox" checked={rc.owner} onChange={(e) => setD({ ...d, recipients: { ...rc, owner: e.target.checked } })} /> Record owner <span className="faint xs">(org unit owner of the case, asset or vulnerability)</span></label>
            <label className="row" style={{ gap: 10, fontWeight: 400 }}><input type="checkbox" className="checkbox" checked={rc.cc} onChange={(e) => setD({ ...d, recipients: { ...rc, cc: e.target.checked } })} /> Additional owners in CC</label>
            <label className="row" style={{ gap: 10, fontWeight: 400 }}><input type="checkbox" className="checkbox" checked={rc.lobContacts} onChange={(e) => setD({ ...d, recipients: { ...rc, lobContacts: e.target.checked } })} /> Contacts of the line of business</label>
            <MultiPicker value={rc.users} onChange={(v) => setD({ ...d, recipients: { ...rc, users: v } })} placeholder="Also notify specific people" allowCustom validate={isEmail} options={peoplePickerOptions()} />
          </div>
        </Field>
        {ev.severity && (
          <Field label="Only when severity is at least" hint="Lower-severity items are recorded as “Below threshold” and not sent">
            <Seg value={d.minSeverity} onChange={(v) => setD({ ...d, minSeverity: v })} options={SEVERITIES.map((x) => ({ value: x, label: x }))} />
          </Field>
        )}
        <Field label="Delivery">
          <Seg value={d.delivery} onChange={(v) => setD({ ...d, delivery: v })} options={[{ value: "immediate", label: "Immediately" }, { value: "digest", label: "In the digest" }]} />
        </Field>
        <label className="row small" style={{ gap: 10 }}><Toggle label="Respect quiet hours" on={d.quietHours} onChange={(v) => setD({ ...d, quietHours: v })} /> Respect quiet hours</label>
        <div className="st-impact" style={{ gap: 10 }}>
          <Icon name="mail" size={16} />
          <span className="grow small">{tpl ? <>Email uses the template <b>{tpl.name}</b>{tpl.enabled ? "" : " (switched off — a plain message is sent instead)"}.</> : "No email template for this event — a plain message is sent."}</span>
          <Link className="btn sm" to="/configure/email-templates">Templates</Link>
        </div>
      </div>
    </Drawer>
  );
}
