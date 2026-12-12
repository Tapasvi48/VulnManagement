/** Template fields (/configure/template-fields): custom fields on vulnerabilities and assets. */
import { useState } from "react";
import { fmtDate, logActivity } from "../../data/core";
import { templateFieldsSlice, type TemplateField, type TemplateFieldType } from "../../data/governance";
import { patch, remove, uid, upsert } from "../../data/store";
import { Icon } from "../../ui/icons";
import { Badge, ConfirmDialog, DataTable, Field, Modal, SearchInput, Seg, Select, Toggle, useToast, type Column } from "../../ui/kit";
import { SettingsFrame } from "./common";

const TYPES: { value: TemplateFieldType; label: string; icon: string }[] = [
  { value: "text", label: "Text", icon: "pencil" }, { value: "number", label: "Number", icon: "hash" },
  { value: "select", label: "Select", icon: "list" }, { value: "date", label: "Date", icon: "calendar" },
];
const slug = (s: string) => s.toLowerCase().trim().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40);

export function TemplateFieldsPage() {
  const fields = templateFieldsSlice.use();
  const toast = useToast();
  const [entity, setEntity] = useState<TemplateField["entity"]>("vulnerability");
  const [q, setQ] = useState("");
  const [edit, setEdit] = useState<TemplateField | "new" | null>(null);
  const [del, setDel] = useState<TemplateField | null>(null);
  const rows = fields.filter((f) => f.entity === entity && (!q || `${f.label} ${f.key} ${f.description}`.toLowerCase().includes(q.toLowerCase())));

  const cols: Column<TemplateField>[] = [
    { key: "label", header: "Field", sort: (f) => f.label.toLowerCase(), render: (f) => (
      <span className="col" style={{ gap: 0 }}><span className="row" style={{ gap: 8 }}><span className="strong">{f.label}</span>{f.system && <Badge tone="violet">System</Badge>}{f.required && <Badge tone="high">Required</Badge>}</span><span className="mono faint xs">{f.key}</span></span>
    ) },
    { key: "type", header: "Type", sort: (f) => f.type, render: (f) => { const t = TYPES.find((x) => x.value === f.type)!; return <span className="row" style={{ gap: 6 }}><Icon name={t.icon} size={14} />{t.label}</span>; } },
    { key: "options", header: "Options", render: (f) => f.type === "select" ? <span className="row" style={{ gap: 4 }}>{f.options.slice(0, 3).map((o) => <span key={o} className="tag">{o}</span>)}{f.options.length > 3 && <span className="faint small">+{f.options.length - 3}</span>}</span> : <span className="faint">—</span> },
    { key: "table", header: "Show as column", width: 130, render: (f) => <span onClick={(e) => e.stopPropagation()}><Toggle label={`Show ${f.label} as a column`} on={f.showInTable} onChange={(v) => { patch(templateFieldsSlice, f.id, { showInTable: v }); toast(`${f.label} ${v ? "shown" : "hidden"} in tables`); }} /></span> },
    { key: "created", header: "Added", sort: (f) => f.createdAt, render: (f) => <span className="muted">{fmtDate(f.createdAt)}</span> },
    { key: "del", header: "", width: 44, render: (f) => f.system ? <span className="faint" title="System fields are used by scoring and can't be deleted"><Icon name="lock" size={14} /></span>
      : <button className="icon-btn sm" aria-label={`Delete ${f.label}`} onClick={(e) => { e.stopPropagation(); setDel(f); }}><Icon name="trash" size={14} /></button> },
  ];

  return (
    <SettingsFrame id="template-fields" title="Template fields" sub="Custom fields on vulnerabilities and assets. They appear on detail pages, in filters and in inventory imports."
      actions={<button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={15} /> New field</button>}>
      <div className="row"><Seg value={entity} onChange={setEntity} options={[{ value: "vulnerability", label: `Vulnerabilities · ${fields.filter((f) => f.entity === "vulnerability").length}` }, { value: "asset", label: `Assets · ${fields.filter((f) => f.entity === "asset").length}` }]} /></div>
      <DataTable rows={rows} columns={cols} rowKey={(f) => f.id} onRowClick={(f) => setEdit(f)} initialSort={{ key: "label", dir: "asc" }}
        toolbar={<SearchInput value={q} onChange={setQ} placeholder="Search fields" />}
        empty={<div className="empty"><div className="strong">No fields</div><button className="btn sm primary" onClick={() => setEdit("new")}>New field</button></div>} />
      {edit && <FieldModal f={edit === "new" ? undefined : edit} entity={entity} all={fields} onClose={() => setEdit(null)}
        onSave={(f, isNew) => { upsert(templateFieldsSlice, f); logActivity(`${isNew ? "added" : "updated"} ${f.entity} field “${f.label}”`); toast(isNew ? `Field “${f.label}” added` : `Saved “${f.label}”`); setEdit(null); }} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger confirmLabel="Delete field" title={`Delete “${del?.label}”?`} body="Values stored in this field on existing records are removed. Imports that map a column to it will skip that column."
        onConfirm={() => { if (del) { remove(templateFieldsSlice, del.id); logActivity(`deleted field “${del.label}”`); toast("Field deleted", "trash"); } }} />
    </SettingsFrame>
  );
}

function FieldModal({ f, entity, all, onClose, onSave }: { f?: TemplateField; entity: TemplateField["entity"]; all: TemplateField[]; onClose: () => void; onSave: (f: TemplateField, isNew: boolean) => void }) {
  const [d, setD] = useState<TemplateField>(f ?? { id: uid("tf"), entity, key: "", label: "", type: "text", options: [], required: false, description: "", system: false, showInTable: false, createdAt: new Date().toISOString() });
  const [keyTouched, setKeyTouched] = useState(!!f);
  const [opt, setOpt] = useState("");
  const dupKey = all.some((x) => x.id !== d.id && x.entity === d.entity && x.key === d.key);
  const valid = d.label.trim() && /^[a-z][a-z0-9_]*$/.test(d.key) && !dupKey && (d.type !== "select" || d.options.length > 0);
  const addOpt = () => { const o = opt.trim(); if (o && !d.options.includes(o)) setD({ ...d, options: [...d.options, o] }); setOpt(""); };
  return (
    <Modal open onClose={onClose} title={f ? `Edit field` : "New field"}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!valid} onClick={() => onSave({ ...d, label: d.label.trim() }, !f)}>{f ? "Save" : "Add field"}</button></>}>
      <div className="grid g2">
        <Field label="Applies to"><Select value={d.entity} disabled={!!f} onChange={(v) => setD({ ...d, entity: v })} options={[{ value: "vulnerability", label: "Vulnerabilities" }, { value: "asset", label: "Assets" }]} /></Field>
        <Field label="Type"><Select value={d.type} disabled={d.system} onChange={(v) => setD({ ...d, type: v })} options={TYPES} /></Field>
      </div>
      <div className="grid g2">
        <Field label="Label"><input className="input" autoFocus value={d.label} onChange={(e) => setD({ ...d, label: e.target.value, key: keyTouched ? d.key : slug(e.target.value) })} placeholder="e.g. Change ticket" /></Field>
        <Field label="Key" hint={dupKey ? "Another field already uses this key." : "Used by imports and the query console. Lowercase, digits and _."}>
          <input className="input mono" value={d.key} disabled={d.system || !!f} onChange={(e) => { setKeyTouched(true); setD({ ...d, key: slug(e.target.value) }); }} placeholder="change_ticket" />
        </Field>
      </div>
      {d.type === "select" && (
        <Field label="Options" hint={d.options.length ? `${d.options.length} options` : "Add at least one option."}>
          <div className="row"><input className="input" value={opt} onChange={(e) => setOpt(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addOpt(); } }} placeholder="Type an option and press Enter" /><button className="btn" onClick={addOpt} disabled={!opt.trim()}>Add</button></div>
          {d.options.length > 0 && <div className="st-chips">{d.options.map((o) => <span key={o} className="st-chip">{o}<button type="button" aria-label={`Remove ${o}`} onClick={() => setD({ ...d, options: d.options.filter((x) => x !== o) })}><Icon name="x" size={12} /></button></span>)}</div>}
        </Field>
      )}
      <Field label="Description"><input className="input" value={d.description} onChange={(e) => setD({ ...d, description: e.target.value })} placeholder="Shown as help text next to the field" /></Field>
      <div className="row" style={{ gap: 24 }}>
        <label className="row" style={{ fontWeight: 500 }}><Toggle label="Required" on={d.required} onChange={(v) => setD({ ...d, required: v })} /> Required</label>
        <label className="row" style={{ fontWeight: 500 }}><Toggle label="Show as a table column" on={d.showInTable} onChange={(v) => setD({ ...d, showInTable: v })} /> Show as a table column</label>
      </div>
      <div className="card flat pad col" style={{ gap: 8, background: "var(--surface-2)" }}>
        <div className="section-label">Preview</div>
        <Field label={<>{d.label || "Field label"}{d.required && <span style={{ color: "var(--crit)" }}> *</span>}</>} hint={d.description || undefined}>
          {d.type === "select" ? <Select value="" placeholder="Select…" options={d.options} onChange={() => {}} />
            : <input className="input" type={d.type === "number" ? "number" : d.type === "date" ? "date" : "text"} placeholder={d.type === "text" ? "Text" : undefined} />}
        </Field>
      </div>
    </Modal>
  );
}
