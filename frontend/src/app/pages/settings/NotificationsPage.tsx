/** Notifications (/configure/notifications): channels, digest schedule and per-event routing. */
import { useState } from "react";
import { logActivity } from "../../data/core";
import { NOTIFY_EVENTS, notifySettingsSlice, type ChannelPrefs, type NotificationSettings } from "../../data/settings";
import { Icon } from "../../ui/icons";
import { Field, Seg, Select, Toggle, useToast } from "../../ui/kit";
import { MultiPicker, Section, SettingsFrame, isEmail, peoplePickerOptions } from "./common";

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const TIMES = Array.from({ length: 24 }, (_, h) => `${String(h).padStart(2, "0")}:00`);
const DIGEST_SECTIONS = [
  { value: "risk", label: "Portfolio risk trend" }, { value: "kev", label: "New KEV matches" }, { value: "overdue", label: "Overdue cases" },
  { value: "tickets", label: "Ticket status changes" }, { value: "exceptions", label: "Expiring exceptions" }, { value: "top", label: "Top 10 prioritized vulnerabilities" },
];
const SLACK_RE = /^https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+$/;
const TEAMS_RE = /^https:\/\/[a-z0-9.-]+\.(webhook\.office\.com|office\.com|logic\.azure\.com)\/\S+$/i;

/** Text input that saves on blur or Enter. */
function CommitInput({ value, onCommit, placeholder, mono, invalid, type = "text" }: { value: string; onCommit: (v: string) => void; placeholder?: string; mono?: boolean; invalid?: (v: string) => boolean; type?: string }) {
  const [v, setV] = useState(value);
  const bad = v && invalid?.(v);
  return (
    <input className={`input${mono ? " mono" : ""}`} type={type} value={v} placeholder={placeholder} style={bad ? { borderColor: "var(--crit)" } : undefined}
      onChange={(e) => setV(e.target.value)} onBlur={() => { if (v !== value) onCommit(v.trim()); }}
      onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }} />
  );
}

export function NotificationsPage() {
  const s = notifySettingsSlice.use();
  const toast = useToast();
  const save = (next: NotificationSettings, msg = "Notification settings saved") => { notifySettingsSlice.set(next); toast(msg); };
  const setEvent = (id: keyof NotificationSettings["events"], ch: keyof ChannelPrefs, v: boolean) => save({ ...s, events: { ...s.events, [id]: { ...s.events[id], [ch]: v } } });
  const channelOn: Record<keyof ChannelPrefs, boolean> = { inapp: true, email: s.email.enabled, slack: s.slack.enabled, teams: s.teams.enabled };

  const sendTest = (ch: "email" | "slack" | "teams" | "digest") => {
    if (ch === "slack" && !SLACK_RE.test(s.slack.webhook)) { toast("Slack webhook URL isn't valid — it should start with https://hooks.slack.com/services/", "alert"); return; }
    if (ch === "teams" && !TEAMS_RE.test(s.teams.webhook)) { toast("Teams webhook URL isn't valid — paste the incoming webhook URL from the channel connector", "alert"); return; }
    const msg = ch === "email" ? "Test email sent to tapasvi@telecomsec.io" : ch === "slack" ? `Test message posted to ${s.slack.channel || "Slack"}` : ch === "teams" ? "Test card posted to Microsoft Teams" : `Test digest sent to ${s.digest.recipients.length} recipient${s.digest.recipients.length === 1 ? "" : "s"}`;
    logActivity(`sent a ${ch} notification test`);
    toast(msg, "send");
  };

  const enabledEvents = NOTIFY_EVENTS.filter((e) => Object.values(s.events[e.id]).some(Boolean)).length;

  return (
    <SettingsFrame id="notifications" title="Notifications" sub={`Where alerts go and when. ${enabledEvents} of ${NOTIFY_EVENTS.length} events notify someone. Changes save automatically.`}>
      <Section title="Channels" sub="Connect the places your team already works">
        <div className="grid g3">
          <div className="card pad col" style={{ gap: 12 }}>
            <div className="row"><Icon name="mail" size={18} /><span className="strong grow">Email</span><Toggle label="Email notifications" on={s.email.enabled} onChange={(v) => save({ ...s, email: { ...s.email, enabled: v } })} /></div>
            <Field label="From name"><CommitInput value={s.email.fromName} onCommit={(v) => save({ ...s, email: { ...s.email, fromName: v } })} /></Field>
            <Field label="Reply-to"><CommitInput value={s.email.replyTo} invalid={(v) => !isEmail(v)} onCommit={(v) => isEmail(v) ? save({ ...s, email: { ...s.email, replyTo: v } }) : toast("Enter a valid reply-to address", "alert")} /></Field>
            <button className="btn" disabled={!s.email.enabled} onClick={() => sendTest("email")}><Icon name="send" size={15} /> Send test</button>
          </div>
          <div className="card pad col" style={{ gap: 12 }}>
            <div className="row"><Icon name="message" size={18} /><span className="strong grow">Slack</span><Toggle label="Slack notifications" on={s.slack.enabled} onChange={(v) => save({ ...s, slack: { ...s.slack, enabled: v } })} /></div>
            <Field label="Incoming webhook URL"><CommitInput mono type="url" value={s.slack.webhook} placeholder="https://hooks.slack.com/services/…" invalid={(v) => !SLACK_RE.test(v)} onCommit={(v) => save({ ...s, slack: { ...s.slack, webhook: v } })} /></Field>
            <Field label="Channel"><CommitInput value={s.slack.channel} placeholder="#vuln-alerts" onCommit={(v) => save({ ...s, slack: { ...s.slack, channel: v && !v.startsWith("#") ? `#${v}` : v } })} /></Field>
            <button className="btn" disabled={!s.slack.enabled || !s.slack.webhook} onClick={() => sendTest("slack")}><Icon name="send" size={15} /> Send test</button>
          </div>
          <div className="card pad col" style={{ gap: 12 }}>
            <div className="row"><Icon name="users" size={18} /><span className="strong grow">Microsoft Teams</span><Toggle label="Teams notifications" on={s.teams.enabled} onChange={(v) => save({ ...s, teams: { ...s.teams, enabled: v } })} /></div>
            <Field label="Incoming webhook URL" hint="Channel → Connectors → Incoming Webhook"><CommitInput mono type="url" value={s.teams.webhook} placeholder="https://contoso.webhook.office.com/webhookb2/…" invalid={(v) => !TEAMS_RE.test(v)} onCommit={(v) => save({ ...s, teams: { ...s.teams, webhook: v } })} /></Field>
            <div className="spacer" />
            <button className="btn" disabled={!s.teams.enabled || !s.teams.webhook} onClick={() => sendTest("teams")}><Icon name="send" size={15} /> Send test</button>
          </div>
        </div>
      </Section>

      <Section title="Events" sub="Choose which channels each event uses. Disabled channels are greyed out.">
        <div className="card flat" style={{ overflow: "hidden" }}>
          <div className="st-ev head"><div>Event</div><div>In-app</div><div>Email</div><div>Slack</div><div>Teams</div></div>
          {NOTIFY_EVENTS.map((e) => (
            <div key={e.id} className="st-ev">
              <div><div className="strong">{e.label}</div><div className="muted small">{e.desc}</div></div>
              {(["inapp", "email", "slack", "teams"] as const).map((ch) => (
                <div key={ch} style={{ opacity: channelOn[ch] ? 1 : 0.35 }}>
                  <input type="checkbox" className="checkbox" aria-label={`${e.label} via ${ch}`} disabled={!channelOn[ch]} checked={s.events[e.id][ch] && channelOn[ch]} onChange={(ev) => setEvent(e.id, ch, ev.target.checked)} />
                </div>
              ))}
            </div>
          ))}
        </div>
      </Section>

      <Section title="Email digest" sub="A scheduled summary for owners and leadership"
        right={<button className="btn" disabled={s.digest.frequency === "off" || !s.digest.recipients.length} onClick={() => sendTest("digest")}><Icon name="send" size={15} /> Send test digest</button>}>
        <div className="row wrap" style={{ gap: 16, alignItems: "flex-end" }}>
          <Field label="Frequency"><Seg value={s.digest.frequency} onChange={(v) => save({ ...s, digest: { ...s.digest, frequency: v } })} options={[{ value: "off", label: "Off" }, { value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }]} /></Field>
          {s.digest.frequency === "weekly" && <Field label="Day"><Select style={{ width: 110 }} value={s.digest.day} onChange={(v) => save({ ...s, digest: { ...s.digest, day: v } })} options={DAYS} /></Field>}
          {s.digest.frequency !== "off" && <Field label="Time (your time zone)"><Select style={{ width: 120 }} value={s.digest.time} onChange={(v) => save({ ...s, digest: { ...s.digest, time: v } })} options={TIMES} /></Field>}
          {s.digest.frequency !== "off" && <span className="muted small" style={{ paddingBottom: 8 }}>Next digest: {s.digest.frequency === "daily" ? "tomorrow" : s.digest.day} at {s.digest.time}</span>}
        </div>
        {s.digest.frequency !== "off" && (
          <div className="grid g2">
            <Field label="Recipients" hint="People in the directory, or any address.">
              <MultiPicker value={s.digest.recipients} onChange={(v) => save({ ...s, digest: { ...s.digest, recipients: v } })} placeholder="Add a recipient" allowCustom validate={isEmail} options={peoplePickerOptions()} />
            </Field>
            <Field label="Sections">
              <div className="col" style={{ gap: 6 }}>
                {DIGEST_SECTIONS.map((sec) => {
                  const on = s.digest.includeSections.includes(sec.value);
                  return (
                    <label key={sec.value} className="row" style={{ fontWeight: 400, cursor: "pointer" }}>
                      <input type="checkbox" className="checkbox" checked={on} onChange={() => save({ ...s, digest: { ...s.digest, includeSections: on ? s.digest.includeSections.filter((x) => x !== sec.value) : [...s.digest.includeSections, sec.value] } })} />
                      {sec.label}
                    </label>
                  );
                })}
              </div>
            </Field>
          </div>
        )}
      </Section>

      <Section title="Quiet hours" sub="Hold Slack and Teams messages overnight. Critical KEV matches still go out.">
        <div className="row wrap" style={{ gap: 16 }}>
          <Toggle label="Quiet hours" on={s.quietHours.enabled} onChange={(v) => save({ ...s, quietHours: { ...s.quietHours, enabled: v } })} />
          <span>From</span><Select style={{ width: 110 }} disabled={!s.quietHours.enabled} value={s.quietHours.from} onChange={(v) => save({ ...s, quietHours: { ...s.quietHours, from: v } })} options={TIMES} />
          <span>to</span><Select style={{ width: 110 }} disabled={!s.quietHours.enabled} value={s.quietHours.to} onChange={(v) => save({ ...s, quietHours: { ...s.quietHours, to: v } })} options={TIMES} />
        </div>
      </Section>
    </SettingsFrame>
  );
}
