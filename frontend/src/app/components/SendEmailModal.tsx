/**
 * Compose and send an email about any record (vulnerability, case, ticket, asset, LOB, node, exception,
 * alert), using the email templates from Settings › Email templates. Sending records the message in the
 * Sent mail log, adds a notification and an activity entry (demo mode: no mail server is contacted).
 *
 *   <SendEmailModal open={open} onClose={() => setOpen(false)} context={{ kind: "case", id: c.id }} />
 */
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { sessionSlice } from "../data/core";
import { RECORD_KINDS, emailTemplatesSlice, kindLabel, templateKind, type RecordKind } from "../data/governance";
import {
  checkFields, isEmailAddress, listRecords, mergeValues, recipientOptions, recordLabel, renderForSend, sendEmail, suggestedRecipients, type RecordOption,
} from "../data/notifications";
import { backendBase } from "../data/platform";
import { Icon } from "../ui/icons";
import { Field, Modal, Popover, Select, cx, useToast } from "../ui/kit";

export interface EmailContext { kind: "vuln" | "case" | "ticket" | "asset" | "lob" | "node" | "exception" | "alert"; id: string }
export interface SendEmailModalProps { open: boolean; onClose: () => void; context?: EmailContext; defaultTo?: string[]; templateId?: string }

export function SendEmailModal(p: SendEmailModalProps) {
  if (!p.open) return null;
  return <Composer {...p} />;
}

function Composer({ onClose, context, defaultTo, templateId }: SendEmailModalProps) {
  const toast = useToast();
  const templates = emailTemplatesSlice.use();
  const me = sessionSlice.useSelect((s) => s.userEmail);
  const fixedTpl = templateId ? templates.find((t) => t.id === templateId) : undefined;
  const [kind, setKind] = useState<RecordKind>(context?.kind ?? (fixedTpl ? templateKind(fixedTpl) : "vuln"));
  const [recId, setRecId] = useState<string>(() => context?.id ?? listRecords(context?.kind ?? (fixedTpl ? templateKind(fixedTpl) : "vuln"), 1)[0]?.id ?? "");
  const forKind = useMemo(() => templates.filter((t) => templateKind(t) === kind), [templates, kind]);
  const [tplId, setTplId] = useState<string>(() => (fixedTpl && templateKind(fixedTpl) === kind ? fixedTpl.id : forKind.find((t) => t.enabled)?.id ?? forKind[0]?.id ?? ""));
  const tpl = templates.find((t) => t.id === tplId);
  const [to, setTo] = useState<string[]>([]);
  const [cc, setCc] = useState<string[]>([]);
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [edited, setEdited] = useState(false);
  const [files, setFiles] = useState<string[]>([]);
  const [fileName, setFileName] = useState("");
  const [sending, setSending] = useState(false);

  /* fill recipients and text from the record and template */
  const fill = (k: RecordKind, id: string, tId: string, keepTo = false) => {
    const t = templates.find((x) => x.id === tId);
    const sug = id ? suggestedRecipients(k, id, t) : { to: [], cc: [] };
    const nextTo = keepTo ? to : defaultTo?.length ? defaultTo.map((x) => x.toLowerCase()) : sug.to;
    if (!keepTo) { setTo(nextTo); setCc(defaultTo?.length ? [] : sug.cc); }
    const values = id ? mergeValues(k, id, { to: nextTo }) : {};
    setSubject(t ? renderForSend(t.subject, values) : id ? `About ${recordLabel(k, id)}` : "");
    setBody(t ? renderForSend(t.body, values) : `Hi,\n\n\n\n${values.link ?? ""}\n\n— ${values.sender_name ?? ""}`);
    setEdited(false);
  };
  useEffect(() => { fill(kind, recId, tplId); /* first render only */ }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const values = useMemo(() => (recId ? mergeValues(kind, recId, { to }) : {}), [kind, recId, to]);
  const rawCheck = tpl ? checkFields(`${tpl.subject}\n${tpl.body}`, values) : { unknown: [], missing: [] as string[] };
  const leftover = [...new Set([...subject.matchAll(/\{\{\s*([a-z_]+)\s*\}\}/g), ...body.matchAll(/\{\{\s*([a-z_]+)\s*\}\}/g)].map((m) => m[1]))];
  const badTo = [...to, ...cc].filter((x) => !isEmailAddress(x));
  const canSend = to.length > 0 && !badTo.length && subject.trim() && body.trim() && !sending;

  const changeKind = (k: RecordKind) => {
    const first = listRecords(k, 1)[0]?.id ?? "";
    const t = templates.filter((x) => templateKind(x) === k);
    const tId = t.find((x) => x.enabled)?.id ?? t[0]?.id ?? "";
    setKind(k); setRecId(first); setTplId(tId); fill(k, first, tId);
  };
  const send = async () => {
    setSending(true);
    const res = await sendEmail({ to, cc, subject: subject.trim(), body, attachments: files, template: tpl, record: recId ? { kind, id: recId, label: recordLabel(kind, recId) } : undefined });
    setSending(false);
    toast(<span>{res.message} — <Link className="link" to="/configure/email-log">open the sent mail log</Link></span>, "send");
    onClose();
  };
  const suggestions = recId ? [`${recordLabel(kind, recId).split(" · ")[0].replace(/[^A-Za-z0-9-]+/g, "-").toLowerCase()}-affected-assets.csv`, "remediation-evidence.pdf"] : ["report.pdf"];

  return (
    <Modal open onClose={onClose} size="wide" title="Send email"
      footer={<>
        <span className="muted small row" style={{ gap: 6, minWidth: 0 }}><Icon name="info" size={14} /><span className="ellipsis" title={backendBase() ? "The backend sends template digests only; this message is recorded in demo mode." : "Demo mode: the message is recorded in the sent mail log, no mail server is contacted."}>{backendBase() ? "Backend connected · ad-hoc messages stay in demo mode" : "Demo mode · recorded in the sent mail log"}</span></span>
        <span className="spacer" />
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!canSend} onClick={send}><Icon name="send" size={15} /> {sending ? "Sending…" : "Send"}</button>
      </>}>
      <div className="st-dlg col" style={{ gap: 14 }}>
        {context ? (
          <div className="st-impact" style={{ gap: 10 }}>
            <Icon name={RECORD_KINDS.find((k) => k.value === kind)?.icon ?? "file"} size={16} />
            <span className="col" style={{ gap: 2, minWidth: 0 }}>
              <span className="xs faint">{kindLabel(kind)}</span>
              <b className="ellipsis" title={recordLabel(kind, recId)}>{recordLabel(kind, recId)}</b>
            </span>
          </div>
        ) : (
          <div className="grid g2">
            <Field label="About">
              <Select value={kind} onChange={changeKind} options={RECORD_KINDS.map((k) => ({ value: k.value, label: k.label }))} />
            </Field>
            <Field label={kindLabel(kind)}>
              <RecordPicker kind={kind} value={recId} onChange={(id) => { setRecId(id); fill(kind, id, tplId); }} />
            </Field>
          </div>
        )}
        <Field label="Template" hint={tpl ? `${tpl.name}${tpl.enabled ? "" : " (switched off for automatic sends)"} · changing the template or record rewrites the subject and body` : "Write the message yourself"}>
          <Select value={tplId} onChange={(v) => { setTplId(v); fill(kind, recId, v, true); }} placeholder="Blank message"
            options={forKind.map((t) => ({ value: t.id, label: `${t.name}${t.enabled ? "" : " · off"}` }))} />
        </Field>
        <Field label="To" hint={badTo.length ? <span style={{ color: "var(--crit)" }}>Not a valid address: {badTo.join(", ")}</span> : "Owners, contacts and users, or type any address and press Enter"}>
          <RecipientInput value={to} onChange={setTo} placeholder="Add recipients" />
        </Field>
        <Field label="CC">
          <RecipientInput value={cc} onChange={setCc} placeholder="Add CC" />
        </Field>
        <Field label="Subject">
          <input className="input" value={subject} onChange={(e) => { setSubject(e.target.value); setEdited(true); }} placeholder="Subject" />
        </Field>
        <Field label={<span className="row" style={{ gap: 8 }}>Message{edited && tpl && <button type="button" className="btn sm ghost" onClick={() => fill(kind, recId, tplId, true)}><Icon name="reset" size={13} /> Reset from template</button>}</span>}>
          <textarea className="textarea" rows={13} value={body} onChange={(e) => { setBody(e.target.value); setEdited(true); }} style={{ fontFamily: "var(--font)", lineHeight: 1.55, resize: "vertical" }} />
        </Field>
        {(rawCheck.missing.length > 0 || leftover.length > 0) && (
          <div className="callout warn"><Icon name="alert" size={16} style={{ marginTop: 2 }} />
            <div className="grow small">
              {rawCheck.missing.length > 0 && <div>Not available for this {kindLabel(kind).toLowerCase()}, shown as “n/a”: {rawCheck.missing.map((k) => `{{${k}}}`).join(", ")}</div>}
              {leftover.length > 0 && <div>Unknown merge fields left in the text: {leftover.map((k) => `{{${k}}}`).join(", ")}</div>}
            </div>
          </div>
        )}
        <Field label="Attachments" hint="Attached by name; the file is generated when the message is sent">
          <div className="col" style={{ gap: 8 }}>
            {files.length > 0 && <div className="st-chips">{files.map((f) => <span key={f} className="st-chip"><Icon name="file" size={12} />{f}<button type="button" aria-label={`Remove ${f}`} onClick={() => setFiles(files.filter((x) => x !== f))}><Icon name="x" size={12} /></button></span>)}</div>}
            <div className="row wrap" style={{ gap: 8 }}>
              <input className="input" style={{ maxWidth: 280 }} value={fileName} placeholder="file-name.pdf" onChange={(e) => setFileName(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter" && fileName.trim()) { setFiles([...new Set([...files, fileName.trim()])]); setFileName(""); } }} />
              <button type="button" className="btn sm" disabled={!fileName.trim()} onClick={() => { setFiles([...new Set([...files, fileName.trim()])]); setFileName(""); }}><Icon name="plus" size={13} /> Attach</button>
              {suggestions.filter((s) => !files.includes(s)).map((s) => <button key={s} type="button" className="st-mergebtn" onClick={() => setFiles([...files, s])} title="Attach">{s}</button>)}
            </div>
          </div>
        </Field>
        <div className="faint xs">Sent as {me}. Values were read from the live record when the template was applied.</div>
      </div>
    </Modal>
  );
}

/** Searchable record picker (popover list). */
export function RecordPicker({ kind, value, onChange, width = 520 }: { kind: RecordKind; value: string; onChange: (id: string) => void; width?: number }) {
  const [q, setQ] = useState("");
  const all = useMemo(() => listRecords(kind), [kind]);
  const cur = all.find((r) => r.id === value);
  const shown = (q ? all.filter((r) => `${r.label} ${r.sub}`.toLowerCase().includes(q.toLowerCase())) : all).slice(0, 80);
  return (
    <Popover width={width} trigger={({ toggle }) => (
      <button type="button" className="btn st-ms" onClick={toggle} style={{ color: cur ? "var(--ink)" : undefined, width: "100%" }} title={cur?.label}>
        <span className="ellipsis">{cur?.label ?? `Pick a ${kindLabel(kind).toLowerCase()}`}</span><Icon name="chevronDown" size={16} />
      </button>
    )}>
      {(close) => (
        <>
          <div style={{ padding: 4 }}><input className="input sm" autoFocus placeholder={`Search ${RECORD_KINDS.find((k) => k.value === kind)?.plural.toLowerCase()}`} value={q} onChange={(e) => setQ(e.target.value)} /></div>
          {shown.map((r: RecordOption) => (
            <button key={r.id} className="menu-item" onClick={() => { onChange(r.id); setQ(""); close(); }} style={{ alignItems: "flex-start" }}>
              <span className="grow col" style={{ gap: 2, minWidth: 0 }}><span className="ellipsis strong">{r.label}</span><span className="faint xs ellipsis">{r.sub}</span></span>
              {r.id === value && <Icon name="check" size={14} />}
            </button>
          ))}
          {!shown.length && <div className="muted small" style={{ padding: 10 }}>No {RECORD_KINDS.find((k) => k.value === kind)?.plural.toLowerCase()} match.</div>}
        </>
      )}
    </Popover>
  );
}

/** Email chips with a grouped picker (contacts, owners, users) and validated free entry. */
export function RecipientInput({ value, onChange, placeholder = "Add recipients" }: { value: string[]; onChange: (v: string[]) => void; placeholder?: ReactNode }) {
  const [q, setQ] = useState("");
  const opts = useMemo(() => recipientOptions(), []);
  const s = q.trim().toLowerCase();
  const shown = (s ? opts.filter((o) => `${o.label} ${o.value}`.toLowerCase().includes(s)) : opts).filter((o) => !value.includes(o.value)).slice(0, 60);
  const groups = [...new Set(shown.map((o) => o.group))];
  const canAdd = isEmailAddress(s) && !value.includes(s);
  const add = (v: string) => { onChange([...new Set([...value, v.toLowerCase()])]); setQ(""); };
  const nameOf = (v: string) => opts.find((o) => o.value === v)?.label.split(" · ")[0];
  return (
    <div className="col" style={{ gap: 8 }}>
      {value.length > 0 && (
        <div className="st-chips">
          {value.map((v) => {
            const bad = !isEmailAddress(v);
            return (
              <span key={v} className={cx("st-chip")} title={v} style={bad ? { borderColor: "var(--crit)", color: "var(--crit)" } : undefined}>
                {nameOf(v) ? <><b style={{ fontWeight: 600 }}>{nameOf(v)}</b><span className="faint">{v}</span></> : v}
                <button type="button" aria-label={`Remove ${v}`} onClick={() => onChange(value.filter((x) => x !== v))}><Icon name="x" size={12} /></button>
              </span>
            );
          })}
        </div>
      )}
      <Popover width={460} trigger={({ toggle }) => (
        <button type="button" className="btn st-ms" onClick={toggle}><span className="ellipsis">{placeholder}</span><Icon name="chevronDown" size={16} /></button>
      )}>
        {() => (
          <>
            <div style={{ padding: 4 }}>
              <input className="input sm" autoFocus placeholder="Search people and contacts, or type an email" value={q} onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter") { if (canAdd) add(s); else if (shown[0]) add(shown[0].value); } }} />
            </div>
            {canAdd && <button className="menu-item" onClick={() => add(s)}><Icon name="plus" size={14} /> Add “{s}”</button>}
            {s && !canAdd && !shown.length && <div className="muted small" style={{ padding: 10 }}>Type a full email address, e.g. name@company.com</div>}
            {groups.map((g) => (
              <div key={g}>
                <div className="section-label" style={{ padding: "8px 10px 4px" }}>{g}</div>
                {shown.filter((o) => o.group === g).map((o) => (
                  <button key={o.value} className="menu-item" onClick={() => add(o.value)}>
                    <span className="grow col" style={{ gap: 1, minWidth: 0 }}><span className="ellipsis">{o.label}</span><span className="faint xs ellipsis">{o.value}</span></span>
                  </button>
                ))}
              </div>
            ))}
          </>
        )}
      </Popover>
    </div>
  );
}
