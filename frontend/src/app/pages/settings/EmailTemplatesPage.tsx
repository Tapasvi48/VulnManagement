/** Email templates (/configure/email-templates): subject + body with merge fields and a live preview. */
import { useRef, useState, type ReactNode } from "react";
import { ago, lobsSlice, logActivity, sessionSlice } from "../../data/core";
import { EMAIL_EVENTS, MERGE_FIELDS, contactTypesSlice, contactsSlice, emailTemplatesSlice, type EmailTemplate } from "../../data/governance";
import { notifySettingsSlice } from "../../data/settings";
import { patch, remove, uid, upsert } from "../../data/store";
import { Icon } from "../../ui/icons";
import { ConfirmDialog, EmptyState, Field, Menu, SearchInput, Select, Toggle, cx, useToast } from "../../ui/kit";
import { MultiPicker, SettingsFrame } from "./common";

const SAMPLE = Object.fromEntries(MERGE_FIELDS.map((f) => [f.key, f.sample]));
const eventLabel = (e: EmailTemplate["event"]) => EMAIL_EVENTS.find((x) => x.value === e)?.label ?? e;

/** Render text with merge fields replaced by sample values; unknown fields are flagged. */
function Rendered({ text }: { text: string }) {
  const out: ReactNode[] = [];
  let last = 0;
  const re = /\{\{\s*([a-z_]+)\s*\}\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    out.push(text.slice(last, m.index));
    const v = SAMPLE[m[1]];
    out.push(v !== undefined ? <span key={m.index} style={{ background: "var(--violet-soft)", borderRadius: 3 }}>{v}</span>
      : <span key={m.index} style={{ background: "var(--crit-soft)", color: "var(--crit)", borderRadius: 3 }} title="Unknown merge field">{m[0]}</span>);
    last = m.index + m[0].length;
  }
  out.push(text.slice(last));
  return <>{out}</>;
}
const unknownFields = (t: string) => [...t.matchAll(/\{\{\s*([a-z_]+)\s*\}\}/g)].map((m) => m[1]).filter((k) => SAMPLE[k] === undefined);

export function EmailTemplatesPage() {
  const templates = emailTemplatesSlice.use();
  const toast = useToast();
  const [sel, setSel] = useState<string>(templates[0]?.id ?? "");
  const [q, setQ] = useState("");
  const current = templates.find((t) => t.id === sel) ?? templates[0];
  const shown = templates.filter((t) => !q || `${t.name} ${t.subject} ${eventLabel(t.event)}`.toLowerCase().includes(q.toLowerCase()));

  const create = () => {
    const t: EmailTemplate = { id: uid("et"), name: "New template", event: "case_created", subject: "{{cve}} needs attention", body: "Hi {{owner}},\n\n\n\n{{link}}", enabled: false, contactTypeIds: ["ct-owner"], lobs: [], updatedAt: new Date().toISOString() };
    upsert(emailTemplatesSlice, t);
    setSel(t.id);
    toast("Template created — it stays off until you enable it");
  };

  return (
    <SettingsFrame id="email-templates" wide title="Email templates" sub="Messages sent to owners, partners and escalation contacts. Merge fields fill in from the case, ticket or vulnerability."
      actions={<button className="btn primary" onClick={create}><Icon name="plus" size={15} /> New template</button>}>
      <div className="st-tpl-layout">
        <div className="card pad col" style={{ gap: 6, padding: 10 }}>
          <SearchInput value={q} onChange={setQ} placeholder="Search templates" style={{ width: "100%" }} />
          {shown.map((t) => (
            <div key={t.id} className={cx("st-tpl-item", current?.id === t.id && "on")} role="button" tabIndex={0} onClick={() => setSel(t.id)} onKeyDown={(e) => { if (e.key === "Enter") setSel(t.id); }}>
              <div className="row"><span className="status-dot" style={{ background: t.enabled ? "var(--low)" : "var(--ink-4)" }} /><span className="strong grow ellipsis">{t.name}</span></div>
              <div className="muted xs">{eventLabel(t.event)} · edited {ago(t.updatedAt)}</div>
            </div>
          ))}
          {!shown.length && <div className="muted small" style={{ padding: 10 }}>No templates match.</div>}
        </div>
        {current ? <Editor key={current.id} t={current} onDeleted={() => setSel(templates.find((x) => x.id !== current.id)?.id ?? "")} onDuplicated={setSel} />
          : <div className="card"><EmptyState icon="mail" title="No email templates" body="Create one for case assignments, SLA reminders or OEM advisory requests." action={<button className="btn primary" onClick={create}>New template</button>} /></div>}
      </div>
    </SettingsFrame>
  );
}

function Editor({ t, onDeleted, onDuplicated }: { t: EmailTemplate; onDeleted: () => void; onDuplicated: (id: string) => void }) {
  const [d, setD] = useState<EmailTemplate>(t);
  const [confirmDel, setConfirmDel] = useState(false);
  const types = contactTypesSlice.use();
  const contacts = contactsSlice.use();
  const lobs = lobsSlice.use();
  const me = sessionSlice.useSelect((s) => s.userEmail);
  const from = notifySettingsSlice.useSelect((s) => s.email);
  const toast = useToast();
  const subjRef = useRef<HTMLInputElement>(null);
  const bodyRef = useRef<HTMLTextAreaElement>(null);
  const lastFocus = useRef<"subject" | "body">("body");
  const dirty = JSON.stringify(d) !== JSON.stringify(t);
  const unknown = [...new Set([...unknownFields(d.subject), ...unknownFields(d.body)])];
  const recipients = contacts.filter((c) => d.contactTypeIds.includes(c.typeId) && (!d.lobs.length || !c.lobs.length || c.lobs.some((l) => d.lobs.includes(l))));

  const insert = (key: string) => {
    const token = `{{${key}}}`;
    const target = lastFocus.current;
    const el = target === "subject" ? subjRef.current : bodyRef.current;
    const val = target === "subject" ? d.subject : d.body;
    const s = el?.selectionStart ?? val.length, e = el?.selectionEnd ?? val.length;
    const next = val.slice(0, s) + token + val.slice(e);
    setD({ ...d, [target]: next });
    requestAnimationFrame(() => { el?.focus(); el?.setSelectionRange(s + token.length, s + token.length); });
  };
  const save = () => {
    upsert(emailTemplatesSlice, { ...d, name: d.name.trim() || "Untitled template", updatedAt: new Date().toISOString() });
    logActivity(`updated email template “${d.name}”`);
    toast("Template saved");
  };

  return (
    <div className="col" style={{ gap: 16, minWidth: 0 }}>
      <div className="card pad col" style={{ gap: 14 }}>
        <div className="row" style={{ gap: 10 }}>
          <input className="input" style={{ fontWeight: 600, fontSize: 15, border: "1px solid transparent", paddingLeft: 6 }} aria-label="Template name" value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} />
          <label className="row small muted" style={{ whiteSpace: "nowrap" }}><Toggle label="Enabled" on={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} /> {d.enabled ? "Enabled" : "Off"}</label>
          <Menu items={[
            { label: "Duplicate", icon: "copy", onClick: () => { const c = { ...d, id: uid("et"), name: `${d.name} (copy)`, enabled: false, updatedAt: new Date().toISOString(), lastSentAt: undefined }; upsert(emailTemplatesSlice, c); onDuplicated(c.id); toast("Template duplicated"); } },
            { label: "Revert changes", icon: "reset", disabled: !dirty, onClick: () => setD(t) },
            { sep: true, label: "" },
            { label: "Delete", icon: "trash", danger: true, onClick: () => setConfirmDel(true) },
          ]} />
        </div>
        <div className="grid g3">
          <Field label="Sent when"><Select value={d.event} onChange={(v) => setD({ ...d, event: v })} options={EMAIL_EVENTS} /></Field>
          <Field label="To contact types"><MultiPicker value={d.contactTypeIds} onChange={(v) => setD({ ...d, contactTypeIds: v })} placeholder="Pick contact types" options={types.map((x) => ({ value: x.id, label: x.name }))} /></Field>
          <Field label="Lines of business"><MultiPicker value={d.lobs} onChange={(v) => setD({ ...d, lobs: v })} placeholder="All lines of business" options={lobs.map((l) => ({ value: l.name, label: l.name }))} /></Field>
        </div>
        <Field label="Subject"><input ref={subjRef} className="input" value={d.subject} onFocus={() => { lastFocus.current = "subject"; }} onChange={(e) => setD({ ...d, subject: e.target.value })} /></Field>
        <Field label="Insert merge field" hint="Inserts at the cursor in the subject or body, whichever you used last.">
          <div className="row wrap" style={{ gap: 6 }}>{MERGE_FIELDS.map((f) => <button key={f.key} type="button" className="st-mergebtn" title={`${f.label} — e.g. ${f.sample}`} onMouseDown={(e) => e.preventDefault()} onClick={() => insert(f.key)}>{`{{${f.key}}}`}</button>)}</div>
        </Field>
        <Field label="Body"><textarea ref={bodyRef} className="textarea mono" style={{ minHeight: 240, fontSize: 13 }} value={d.body} onFocus={() => { lastFocus.current = "body"; }} onChange={(e) => setD({ ...d, body: e.target.value })} /></Field>
        {unknown.length > 0 && <div className="st-bad small"><Icon name="alert" size={15} /> Unknown merge field{unknown.length > 1 ? "s" : ""}: {unknown.map((u) => `{{${u}}}`).join(", ")} — they'll be sent as typed.</div>}
        <div className="row">
          <span className="muted small">{t.lastSentAt ? `Last sent ${ago(t.lastSentAt)}` : "Never sent"}</span>
          <span className="spacer" />
          <button className="btn" onClick={() => { patch(emailTemplatesSlice, t.id, { lastSentAt: new Date().toISOString() }); logActivity(`sent a test of “${d.name}”`); toast(`Test email sent to ${me}`, "send"); }}><Icon name="send" size={15} /> Send test email</button>
          <button className="btn primary" disabled={!dirty} onClick={save}>Save template</button>
        </div>
      </div>

      <div className="col" style={{ gap: 8 }}>
        <div className="row"><span className="section-label grow">Preview with sample data</span><span className="muted small">{recipients.length} recipient{recipients.length === 1 ? "" : "s"} today</span></div>
        <div className="st-mail">
          <div className="mh">
            <span>From</span><span>{from.fromName} &lt;no-reply@telecomsec.io&gt;</span>
            <span>To</span><span className="ellipsis">{recipients.length ? recipients.slice(0, 3).map((c) => c.email).join(", ") + (recipients.length > 3 ? ` +${recipients.length - 3}` : "") : <span className="faint">No contacts match these types and lines of business</span>}</span>
            <span>Subject</span><span className="strong"><Rendered text={d.subject} /></span>
          </div>
          <div className="mb"><Rendered text={d.body} /></div>
        </div>
      </div>
      <ConfirmDialog open={confirmDel} onClose={() => setConfirmDel(false)} danger confirmLabel="Delete template" title={`Delete “${t.name}”?`} body={`${eventLabel(t.event)} emails stop sending until another template covers this event.`}
        onConfirm={() => { remove(emailTemplatesSlice, t.id); logActivity(`deleted email template “${t.name}”`); toast("Template deleted", "trash"); onDeleted(); }} />
    </div>
  );
}
