/** Email templates (/configure/email-templates): one template per event, merge fields, preview with a real record, send test. */
import { useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { ago, lobsSlice, logActivity, sessionSlice } from "../../data/core";
import {
  EMAIL_EVENTS, MERGE_FIELDS, RECORD_KINDS, contactTypesSlice, emailTemplatesSlice, eventKind, kindLabel, mergeSample, templateKind, type EmailTemplate, type RecordKind,
} from "../../data/governance";
import { checkFields, listRecords, mergeValues, recordLabel, sendEmail, suggestedRecipients } from "../../data/notifications";
import { notifySettingsSlice } from "../../data/settings";
import { isLiveMode, remove, uid, upsert } from "../../data/store";
import { Icon } from "../../ui/icons";
import { ConfirmDialog, EmptyState, Field, Menu, Popover, SearchInput, Select, Toggle, cx, useToast } from "../../ui/kit";
import { RecordPicker, SendEmailModal } from "../../components/SendEmailModal";
import { MultiPicker, SettingsFrame } from "./common";

const eventLabel = (e: EmailTemplate["event"]) => EMAIL_EVENTS.find((x) => x.value === e)?.label ?? e;
const FIELD = new Map(MERGE_FIELDS.map((f) => [f.key, f]));

/** Text with merge fields replaced by the record's values; missing values amber, unknown fields red. */
function Rendered({ text, values }: { text: string; values: Record<string, string> }) {
  const out: ReactNode[] = [];
  let last = 0;
  const re = /\{\{\s*([a-z_]+)\s*\}\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    out.push(text.slice(last, m.index));
    const known = FIELD.has(m[1]);
    const v = values[m[1]];
    out.push(!known ? <span key={m.index} className="st-mf bad" title="Unknown merge field — sent as typed">{m[0]}</span>
      : v === undefined ? <span key={m.index} className="st-mf warn" title={`${FIELD.get(m[1])!.label}: not available for this record — sent as “n/a”`}>n/a</span>
      : <span key={m.index} className="st-mf" title={`{{${m[1]}}} · ${FIELD.get(m[1])!.label}`}>{v}</span>);
    last = m.index + m[0].length;
  }
  out.push(text.slice(last));
  return <>{out}</>;
}

export function EmailTemplatesPage() {
  const templates = emailTemplatesSlice.use();
  const toast = useToast();
  const [sel, setSel] = useState<string>(templates[0]?.id ?? "");
  const [q, setQ] = useState("");
  const current = templates.find((t) => t.id === sel) ?? templates[0];
  const shown = templates.filter((t) => !q || `${t.name} ${t.subject} ${eventLabel(t.event)}`.toLowerCase().includes(q.toLowerCase()));
  const groups = EMAIL_EVENTS.map((e) => ({ e, items: shown.filter((t) => t.event === e.value) })).filter((g) => g.items.length);
  const missing = EMAIL_EVENTS.filter((e) => e.value !== "manual" && !templates.some((t) => t.event === e.value && t.enabled));

  const create = (event: EmailTemplate["event"] = "manual") => {
    const kind = eventKind(event);
    const t: EmailTemplate = { id: uid("et"), name: event === "manual" ? "New template" : eventLabel(event), event, kind, toOwner: true, subject: "{{title}} needs attention".replace("{{title}}", kind === "case" ? "{{case_id}}" : kind === "vuln" ? "{{cve}}" : "{{link}}"), body: "Hi {{recipient_name}},\n\n\n\n{{link}}\n\n— {{sender_name}}", enabled: false, contactTypeIds: [], lobs: [], updatedAt: new Date().toISOString() };
    upsert(emailTemplatesSlice, t);
    setSel(t.id);
    toast("Template created — it stays off until you switch it on");
  };

  return (
    <SettingsFrame id="email-templates" wide title="Email templates"
      sub="One template per event. Merge fields fill in from the record the email is about — preview any template with a real vulnerability, case, ticket or asset before it goes out."
      actions={<>
        <Link className="btn" to="/configure/email-log"><Icon name="mail" size={15} /> Sent mail log</Link>
        <button className="btn primary" onClick={() => create()}><Icon name="plus" size={15} /> New template</button>
      </>}>
      {missing.length > 0 && (
        <div className="callout warn"><Icon name="info" size={16} style={{ marginTop: 2 }} />
          <div className="grow small">No active template for: {missing.map((e, i) => <span key={e.value}>{i > 0 && ", "}<button type="button" className="link" onClick={() => create(e.value)}>{e.label}</button></span>)}. Those events still notify in-app; click one to create its template.</div>
        </div>
      )}
      <div className="st-tpl-layout">
        <div className="card pad col" style={{ gap: 6, padding: 10 }}>
          <SearchInput value={q} onChange={setQ} placeholder="Search templates" style={{ width: "100%" }} />
          {groups.map(({ e, items }) => (
            <div key={e.value} className="col" style={{ gap: 2 }}>
              <div className="section-label" style={{ padding: "10px 6px 2px" }}>{e.label}</div>
              {items.map((t) => (
                <div key={t.id} className={cx("st-tpl-item", current?.id === t.id && "on")} role="button" tabIndex={0} onClick={() => setSel(t.id)} onKeyDown={(ev) => { if (ev.key === "Enter") setSel(t.id); }}>
                  <div className="row" style={{ gap: 8 }}><span className="status-dot" style={{ background: t.enabled ? "var(--low)" : "var(--ink-4)" }} /><span className="strong grow ellipsis">{t.name}</span></div>
                  <div className="muted xs ellipsis">{kindLabel(templateKind(t))} · {t.lastSentAt ? `sent ${ago(t.lastSentAt)}` : "never sent"}</div>
                </div>
              ))}
            </div>
          ))}
          {!shown.length && <div className="muted small" style={{ padding: 10 }}>No templates match.</div>}
        </div>
        {current ? <Editor key={current.id} t={current} onDeleted={() => setSel(templates.find((x) => x.id !== current.id)?.id ?? "")} onDuplicated={setSel} />
          : <div className="card"><EmptyState icon="mail" title="No email templates" body="Create one for KEV matches, case assignments or SLA reminders." action={<button className="btn primary" onClick={() => create()}>New template</button>} /></div>}
      </div>
    </SettingsFrame>
  );
}

/** Merge-field picker grouped by record type, with descriptions and search. */
function FieldPicker({ kind, onPick }: { kind: RecordKind; onPick: (key: string) => void }) {
  const [q, setQ] = useState("");
  const order: (RecordKind | "general")[] = ["general", kind, ...RECORD_KINDS.map((k) => k.value).filter((k) => k !== kind)];
  const s = q.toLowerCase();
  return (
    <Popover width={440} trigger={({ toggle }) => <button type="button" className="btn sm" onMouseDown={(e) => e.preventDefault()} onClick={toggle}><Icon name="code" size={14} /> Insert field <Icon name="chevronDown" size={14} /></button>}>
      {(close) => (
        <div className="st-fp">
          <div style={{ padding: 4 }}><input className="input sm" autoFocus placeholder="Search fields" value={q} onChange={(e) => setQ(e.target.value)} /></div>
          {order.map((g) => {
            const fields = MERGE_FIELDS.filter((f) => f.group === g && (!s || `${f.key} ${f.label} ${f.desc}`.toLowerCase().includes(s)));
            if (!fields.length) return null;
            const other = g !== "general" && g !== kind;
            return (
              <div key={g}>
                <div className="section-label" style={{ padding: "10px 10px 4px" }}>{g === "general" ? "Any record" : kindLabel(g)}{other && <span className="faint" style={{ textTransform: "none", letterSpacing: 0 }}> · filled only when related</span>}</div>
                {fields.map((f) => (
                  <button key={f.key} type="button" className="menu-item" style={{ alignItems: "flex-start" }} onMouseDown={(e) => e.preventDefault()} onClick={() => { onPick(f.key); close(); setQ(""); }}>
                    <span className="grow col" style={{ gap: 2, minWidth: 0 }}>
                      <span className="row" style={{ gap: 8 }}><span className="st-merge">{`{{${f.key}}}`}</span><span className="strong small ellipsis">{f.label}</span>{f.list && <span className="faint xs">list</span>}</span>
                      <span className="faint xs">{f.desc} · e.g. {mergeSample(f).split("\n")[0]}</span>
                    </span>
                  </button>
                ))}
              </div>
            );
          })}
        </div>
      )}
    </Popover>
  );
}

function Editor({ t, onDeleted, onDuplicated }: { t: EmailTemplate; onDeleted: () => void; onDuplicated: (id: string) => void }) {
  const [d, setD] = useState<EmailTemplate>({ ...t, kind: templateKind(t) });
  const [confirmDel, setConfirmDel] = useState(false);
  const [compose, setCompose] = useState(false);
  const types = contactTypesSlice.use();
  const lobs = lobsSlice.use();
  const me = sessionSlice.useSelect((s) => s.userEmail);
  const from = notifySettingsSlice.useSelect((s) => s.email);
  const toast = useToast();
  const kind = d.kind ?? eventKind(d.event);
  const [pvKind, setPvKind] = useState<RecordKind>(kind);
  const [pvId, setPvId] = useState<string>(() => listRecords(kind, 1)[0]?.id ?? "");
  const subjRef = useRef<HTMLInputElement>(null);
  const bodyRef = useRef<HTMLTextAreaElement>(null);
  const lastFocus = useRef<"subject" | "body">("body");
  const dirty = JSON.stringify(d) !== JSON.stringify({ ...t, kind: templateKind(t) });

  const sug = useMemo(() => (pvId ? suggestedRecipients(pvKind, pvId, d) : { to: [], cc: [] }), [pvKind, pvId, d]);
  const values = useMemo(() => (pvId ? mergeValues(pvKind, pvId, { to: sug.to }) : {}), [pvKind, pvId, sug.to]);
  const check = checkFields(`${d.subject}\n${d.body}`, values);
  const otherKind = check.used.filter((k) => { const g = FIELD.get(k)?.group; return g && g !== "general" && g !== kind; });

  const insert = (key: string) => {
    const token = `{{${key}}}`;
    const target = lastFocus.current;
    const el = target === "subject" ? subjRef.current : bodyRef.current;
    const val = target === "subject" ? d.subject : d.body;
    const s = el?.selectionStart ?? val.length, e = el?.selectionEnd ?? val.length;
    setD({ ...d, [target]: val.slice(0, s) + token + val.slice(e) });
    requestAnimationFrame(() => { el?.focus(); el?.setSelectionRange(s + token.length, s + token.length); });
  };
  const setKind = (k: RecordKind) => { setD({ ...d, kind: k }); setPvKind(k); setPvId(listRecords(k, 1)[0]?.id ?? ""); };
  const save = () => {
    upsert(emailTemplatesSlice, { ...d, name: d.name.trim() || "Untitled template", updatedAt: new Date().toISOString() });
    logActivity(`updated email template “${d.name}”`);
    toast("Template saved");
  };
  const fill = (text: string) => text.replace(/\{\{\s*([a-z_]+)\s*\}\}/g, (m, k: string) => (FIELD.has(k) ? values[k] ?? "n/a" : m));
  const sendTest = async () => {
    const res = await sendEmail({ to: [me], cc: [], subject: `[Test] ${fill(d.subject)}`, body: fill(d.body), template: d, record: pvId ? { kind: pvKind, id: pvId, label: recordLabel(pvKind, pvId) } : undefined, test: true });
    toast(<span>Test email to {me}: {res.message.toLowerCase()} — <Link className="link" to="/configure/email-log">sent mail log</Link></span>, "send");
  };

  return (
    <div className="col" style={{ gap: 16, minWidth: 0 }}>
      <div className="card pad col" style={{ gap: 14 }}>
        <div className="row" style={{ gap: 10 }}>
          <input className="input" style={{ fontWeight: 600, fontSize: 15, border: "1px solid transparent", paddingLeft: 6 }} aria-label="Template name" value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} />
          <label className="row small muted" style={{ whiteSpace: "nowrap", gap: 8 }}><Toggle label="Enabled" on={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} /> {d.enabled ? "On" : "Off"}</label>
          <Menu items={[
            { label: "Duplicate", icon: "copy", onClick: () => { const c = { ...d, id: uid("et"), name: `${d.name} (copy)`, enabled: false, updatedAt: new Date().toISOString(), lastSentAt: undefined }; upsert(emailTemplatesSlice, c); onDuplicated(c.id); toast("Template duplicated"); } },
            { label: "Revert changes", icon: "reset", disabled: !dirty, onClick: () => setD({ ...t, kind: templateKind(t) }) },
            { sep: true, label: "" },
            { label: "Delete", icon: "trash", danger: true, onClick: () => setConfirmDel(true) },
          ]} />
        </div>
        <div className="grid g2">
          <Field label="Sent when" hint={EMAIL_EVENTS.find((e) => e.value === d.event)?.desc}>
            <Select value={d.event} onChange={(v) => { setD({ ...d, event: v, kind: eventKind(v) }); setPvKind(eventKind(v)); setPvId(listRecords(eventKind(v), 1)[0]?.id ?? ""); }} options={EMAIL_EVENTS.map((e) => ({ value: e.value, label: e.label }))} />
          </Field>
          <Field label="About a" hint="Decides which merge fields are always filled, and where “Send email” offers this template">
            <Select value={kind} onChange={setKind} options={RECORD_KINDS.map((k) => ({ value: k.value, label: k.label }))} />
          </Field>
        </div>
        <div className="grid g3">
          <Field label="Send to">
            <label className="row small" style={{ gap: 8, height: 40 }}><Toggle label="Record owner" on={d.toOwner ?? true} onChange={(v) => setD({ ...d, toOwner: v })} /> The record's owner, org unit owners in CC</label>
          </Field>
          <Field label="Also to contact types"><MultiPicker value={d.contactTypeIds} onChange={(v) => setD({ ...d, contactTypeIds: v })} placeholder="Pick contact types" options={types.map((x) => ({ value: x.id, label: x.name }))} /></Field>
          <Field label="Lines of business"><MultiPicker value={d.lobs} onChange={(v) => setD({ ...d, lobs: v })} placeholder="All lines of business" options={lobs.map((l) => ({ value: l.name, label: l.name }))} /></Field>
        </div>
        <Field label="Subject"><input ref={subjRef} className="input" value={d.subject} onFocus={() => { lastFocus.current = "subject"; }} onChange={(e) => setD({ ...d, subject: e.target.value })} /></Field>
        <Field label={<span className="row" style={{ gap: 10, width: "100%" }}><span className="grow">Body</span><FieldPicker kind={kind} onPick={insert} /></span>} hint="Fields insert at the cursor in the subject or body, whichever you used last. List fields (affected assets, CVEs, steps) expand to one line per item.">
          <textarea ref={bodyRef} className="textarea mono" style={{ minHeight: 260, fontSize: 13 }} value={d.body} onFocus={() => { lastFocus.current = "body"; }} onChange={(e) => setD({ ...d, body: e.target.value })} />
        </Field>
        {(check.unknown.length > 0 || otherKind.length > 0) && (
          <div className="col" style={{ gap: 6 }}>
            {check.unknown.length > 0 && <div className="st-bad small"><Icon name="alert" size={15} /> Unknown merge field{check.unknown.length > 1 ? "s" : ""}: {check.unknown.map((u) => `{{${u}}}`).join(", ")} — fix or remove; they would be sent as typed.</div>}
            {otherKind.length > 0 && <div className="small muted row" style={{ gap: 6 }}><Icon name="info" size={14} /> {otherKind.map((u) => `{{${u}}}`).join(", ")} belong{otherKind.length === 1 ? "s" : ""} to another record type and show “n/a” when the {kindLabel(kind).toLowerCase()} has no related record.</div>}
          </div>
        )}
        <div className="row wrap" style={{ gap: 8 }}>
          <span className="muted small grow">{t.lastSentAt ? `Last sent ${ago(t.lastSentAt)}` : "Never sent"} · edited {ago(t.updatedAt)}</span>
          <button className="btn" onClick={sendTest} disabled={check.unknown.length > 0} title={check.unknown.length ? "Fix unknown fields first" : `Send the preview below to ${me}`}><Icon name="send" size={15} /> Send test to me</button>
          <button className="btn" onClick={() => setCompose(true)} disabled={dirty || !pvId} title={dirty ? "Save the template first" : "Compose an email from this template"}><Icon name="mail" size={15} /> Send…</button>
          <button className="btn primary" disabled={!dirty || check.unknown.length > 0} onClick={save}>Save template</button>
        </div>
      </div>

      <div className="col" style={{ gap: 8 }}>
        <div className="row wrap" style={{ gap: 10 }}>
          <span className="section-label grow">Preview with data</span>
          <Select size="sm" value={pvKind} onChange={(k) => { setPvKind(k); setPvId(listRecords(k, 1)[0]?.id ?? ""); }} options={RECORD_KINDS.map((k) => ({ value: k.value, label: k.label }))} ariaLabel="Preview record type" />
          <div style={{ width: 320, maxWidth: "100%" }}><RecordPicker kind={pvKind} value={pvId} onChange={setPvId} /></div>
        </div>
        <div className="st-mail">
          <div className="mh">
            <span>From</span><span className="ellipsis">{from.fromName}{isLiveMode() ? (from.replyTo ? <> &lt;{from.replyTo}&gt;</> : null) : <> &lt;no-reply@telecomsec.io&gt;</>}</span>
            <span>To</span><span className="ellipsis" title={sug.to.join(", ")}>{sug.to.length ? sug.to.join(", ") : <span className="faint">No owner or contact for this record — add recipients when sending</span>}</span>
            {sug.cc.length > 0 && <><span>CC</span><span className="ellipsis" title={sug.cc.join(", ")}>{sug.cc.join(", ")}</span></>}
            <span>Subject</span><span className="strong" style={{ overflowWrap: "anywhere" }}><Rendered text={d.subject} values={values} /></span>
          </div>
          <div className="mb" style={{ overflowWrap: "anywhere" }}>{pvId ? <Rendered text={d.body} values={values} /> : <span className="faint">No {kindLabel(pvKind).toLowerCase()} records to preview with.</span>}</div>
        </div>
        <div className="faint xs">Highlighted values come from {pvId ? recordLabel(pvKind, pvId) : "the selected record"}. Amber “n/a” = field has no value for this record.</div>
      </div>
      <SendEmailModal open={compose} onClose={() => setCompose(false)} context={pvId ? { kind: pvKind, id: pvId } : undefined} templateId={t.id} />
      <ConfirmDialog open={confirmDel} onClose={() => setConfirmDel(false)} danger confirmLabel="Delete template" title={`Delete “${t.name}”?`} body={`${eventLabel(t.event)} emails stop until another template covers this event; in-app notifications continue.`}
        onConfirm={() => { remove(emailTemplatesSlice, t.id); logActivity(`deleted email template “${t.name}”`); toast("Template deleted", "trash"); onDeleted(); }} />
    </div>
  );
}
