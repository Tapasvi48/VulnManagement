/** Contacts (/configure/contacts) and Contact types (/configure/contact-types). */
import { useState } from "react";
import { Link } from "react-router-dom";
import { lobsSlice, logActivity } from "../../data/core";
import { contactTypesSlice, contactsSlice, emailTemplatesSlice, type Contact, type ContactType } from "../../data/governance";
import { remove, uid, upsert } from "../../data/store";
import { Icon } from "../../ui/icons";
import { ConfirmDialog, DataTable, EmptyState, Field, FilterChip, Menu, Modal, SearchInput, Select, Toggle, copyText, toCsv, useToast, type Column } from "../../ui/kit";
import { MultiPicker, SWATCHES, SettingsFrame, isEmail } from "./common";

export function ContactsPage() {
  const contacts = contactsSlice.use();
  const types = contactTypesSlice.use();
  const lobs = lobsSlice.use();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [typeF, setTypeF] = useState<string[]>([]);
  const [lobF, setLobF] = useState<string[]>([]);
  const [edit, setEdit] = useState<Contact | "new" | null>(null);
  const [del, setDel] = useState<Contact | null>(null);
  const typeOf = (id: string) => types.find((t) => t.id === id);
  const rows = contacts.filter((c) => (!typeF.length || typeF.includes(c.typeId)) && (!lobF.length || c.lobs.some((l) => lobF.includes(l)))
    && (!q || `${c.name} ${c.email} ${c.organization} ${c.role}`.toLowerCase().includes(q.toLowerCase())));

  const cols: Column<Contact>[] = [
    { key: "name", header: "Contact", sort: (c) => c.name.toLowerCase(), render: (c) => (
      <span className="col" style={{ gap: 0 }}><span className="row" style={{ gap: 6 }}><span className="strong">{c.name}</span>{c.isPrimary && <span title="Primary contact" style={{ color: "#d4a106", display: "inline-flex" }}><Icon name="star" size={13} /></span>}</span><span className="muted small">{c.email}</span></span>
    ) },
    { key: "org", header: "Organization", sort: (c) => c.organization, render: (c) => c.organization },
    { key: "type", header: "Type", sort: (c) => typeOf(c.typeId)?.name ?? "", render: (c) => { const t = typeOf(c.typeId); return t ? <span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: t.color }} />{t.name}</span> : <span className="faint">Unknown</span>; } },
    { key: "role", header: "Role", sort: (c) => c.role, render: (c) => <span className="muted">{c.role || "—"}</span> },
    { key: "lobs", header: "Lines of business", render: (c) => c.lobs.length ? <span className="row" style={{ gap: 4 }}>{c.lobs.slice(0, 2).map((l) => <span key={l} className="tag">{l}</span>)}{c.lobs.length > 2 && <span className="faint small">+{c.lobs.length - 2}</span>}</span> : <span className="faint">All</span> },
    { key: "phone", header: "Phone", render: (c) => <span className="mono small">{c.phone || "—"}</span> },
    { key: "menu", header: "", width: 44, render: (c) => (
      <span onClick={(e) => e.stopPropagation()}><Menu items={[
        { label: "Edit", icon: "pencil", onClick: () => setEdit(c) },
        { label: "Copy email", icon: "copy", onClick: async () => toast((await copyText(c.email)) ? "Email copied" : "Copy is blocked in this frame", "copy") },
        { sep: true, label: "" },
        { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(c) },
      ]} /></span>
    ) },
  ];

  return (
    <SettingsFrame id="contacts" title="Contacts" sub="OEM PSIRTs, managed service providers, asset owners and escalation contacts. Email templates and SLA escalations send to them."
      actions={<>
        <button className="btn" onClick={async () => { const ok = await copyText(toCsv(rows.map((c) => ({ name: c.name, email: c.email, phone: c.phone ?? "", organization: c.organization, type: typeOf(c.typeId)?.name ?? "", role: c.role, lobs: c.lobs.join("; "), primary: c.isPrimary })))); toast(ok ? `Copied ${rows.length} contacts as CSV` : "Copy is blocked in this frame", ok ? "copy" : "alert"); }}><Icon name="copy" size={15} /> Copy as CSV</button>
        <button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={15} /> New contact</button>
      </>}>
      <DataTable rows={rows} columns={cols} rowKey={(c) => c.id} onRowClick={(c) => setEdit(c)} initialSort={{ key: "name", dir: "asc" }}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search name, email, organization" />
          <FilterChip label="Type" options={types.map((t) => ({ value: t.id, label: t.name, count: contacts.filter((c) => c.typeId === t.id).length }))} selected={typeF} onChange={setTypeF} />
          <FilterChip label="Line of business" options={lobs.map((l) => ({ value: l.name, label: l.name, count: contacts.filter((c) => c.lobs.includes(l.name)).length }))} selected={lobF} onChange={setLobF} />
          <span className="spacer" /><Link className="link small" to="/configure/contact-types">Manage contact types</Link>
        </>}
        empty={<EmptyState icon="users" title={contacts.length ? "No contacts match" : "No contacts yet"} body="Add OEM and MSP contacts so escalations and advisory requests reach the right people." action={<button className="btn sm primary" onClick={() => setEdit("new")}>New contact</button>} />} />
      {edit && <ContactModal c={edit === "new" ? undefined : edit} types={types} lobs={lobs.map((l) => l.name)} all={contacts} onClose={() => setEdit(null)}
        onSave={(c, isNew) => {
          upsert(contactsSlice, c);
          if (c.isPrimary) contactsSlice.set((l) => l.map((x) => (x.id !== c.id && x.typeId === c.typeId && x.organization === c.organization && x.isPrimary ? { ...x, isPrimary: false } : x)));
          logActivity(`${isNew ? "added" : "updated"} contact ${c.name}`); toast(isNew ? `Added ${c.name}` : `Saved ${c.name}`); setEdit(null);
        }} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger confirmLabel="Delete contact" title={`Delete ${del?.name}?`} body="Escalations and email templates stop sending to this address."
        onConfirm={() => { if (del) { remove(contactsSlice, del.id); logActivity(`deleted contact ${del.name}`); toast("Contact deleted", "trash"); } }} />
    </SettingsFrame>
  );
}

function ContactModal({ c, types, lobs, all, onClose, onSave }: { c?: Contact; types: ContactType[]; lobs: string[]; all: Contact[]; onClose: () => void; onSave: (c: Contact, isNew: boolean) => void }) {
  const [d, setD] = useState<Contact>(c ?? { id: uid("co"), name: "", email: "", phone: "", organization: "", typeId: types[0]?.id ?? "", lobs: [], role: "", isPrimary: false });
  const dup = all.some((x) => x.id !== d.id && x.email.toLowerCase() === d.email.trim().toLowerCase());
  const valid = d.name.trim() && isEmail(d.email) && !dup && d.organization.trim() && d.typeId;
  return (
    <Modal open onClose={onClose} title={c ? "Edit contact" : "New contact"}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!valid} onClick={() => onSave({ ...d, name: d.name.trim(), email: d.email.trim(), organization: d.organization.trim() }, !c)}>{c ? "Save" : "Add contact"}</button></>}>
      <div className="grid g2">
        <Field label="Name"><input className="input" autoFocus value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} placeholder="Nokia PSIRT" /></Field>
        <Field label="Email" hint={dup ? "Another contact uses this email." : undefined}><input className="input" type="email" value={d.email} onChange={(e) => setD({ ...d, email: e.target.value })} placeholder="psirt@vendor.example" /></Field>
        <Field label="Organization"><input className="input" value={d.organization} onChange={(e) => setD({ ...d, organization: e.target.value })} placeholder="Nokia" /></Field>
        <Field label="Phone"><input className="input mono" value={d.phone ?? ""} onChange={(e) => setD({ ...d, phone: e.target.value })} placeholder="+44 20 7946 0000" /></Field>
        <Field label="Type"><Select value={d.typeId} onChange={(v) => setD({ ...d, typeId: v })} options={types.map((t) => ({ value: t.id, label: t.name }))} /></Field>
        <Field label="Role"><input className="input" value={d.role} onChange={(e) => setD({ ...d, role: e.target.value })} placeholder="Vendor security response" /></Field>
      </div>
      <Field label="Lines of business" hint="Leave empty to cover every line of business.">
        <MultiPicker value={d.lobs} onChange={(v) => setD({ ...d, lobs: v })} placeholder="All lines of business" options={lobs.map((l) => ({ value: l, label: l }))} />
      </Field>
      <label className="row" style={{ fontWeight: 500 }}><Toggle label="Primary contact" on={d.isPrimary} onChange={(v) => setD({ ...d, isPrimary: v })} /> Primary contact for this organization and type</label>
    </Modal>
  );
}

export function ContactTypesPage() {
  const types = contactTypesSlice.use();
  const contacts = contactsSlice.use();
  const templates = emailTemplatesSlice.use();
  const toast = useToast();
  const [edit, setEdit] = useState<ContactType | "new" | null>(null);
  const [del, setDel] = useState<ContactType | null>(null);
  const [reassign, setReassign] = useState("");
  const used = (t: ContactType) => contacts.filter((c) => c.typeId === t.id).length;

  return (
    <SettingsFrame id="contact-types" title="Contact types" sub="Categories for contacts. Email templates target contact types, so a new OEM PSIRT gets advisory requests without editing templates."
      actions={<button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={15} /> New type</button>}>
      <div className="grid g3">
        {types.map((t) => {
          const n = used(t);
          const tpl = templates.filter((x) => x.contactTypeIds.includes(t.id)).length;
          return (
            <div key={t.id} className="card pad col hover" style={{ gap: 10, cursor: "pointer" }} onClick={() => setEdit(t)}>
              <div className="row"><span className="st-dot" style={{ background: t.color, width: 14, height: 14 }} /><span className="strong grow" style={{ fontSize: 15 }}>{t.name}</span>
                <span onClick={(e) => e.stopPropagation()}><Menu items={[{ label: "Edit", icon: "pencil", onClick: () => setEdit(t) }, { sep: true, label: "" }, { label: "Delete", icon: "trash", danger: true, disabled: types.length <= 1, onClick: () => { setReassign(types.find((x) => x.id !== t.id)?.id ?? ""); setDel(t); } }]} /></span></div>
              <div className="muted small" style={{ minHeight: 36 }}>{t.description || "No description"}</div>
              <div className="row small"><Link className="link" to="/configure/contacts" onClick={(e) => e.stopPropagation()}>{n} contact{n === 1 ? "" : "s"}</Link><span className="faint">·</span><span className="muted">{tpl} email template{tpl === 1 ? "" : "s"}</span></div>
            </div>
          );
        })}
      </div>
      {!types.length && <EmptyState icon="users" title="No contact types" action={<button className="btn primary" onClick={() => setEdit("new")}>New type</button>} />}

      {edit && <TypeModal t={edit === "new" ? undefined : edit} all={types} onClose={() => setEdit(null)}
        onSave={(t, isNew) => { upsert(contactTypesSlice, t); logActivity(`${isNew ? "created" : "updated"} contact type ${t.name}`); toast(isNew ? `Created “${t.name}”` : `Saved “${t.name}”`); setEdit(null); }} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger confirmLabel="Delete type" title={`Delete “${del?.name}”?`}
        body={del && used(del) > 0 ? (
          <div className="col" style={{ gap: 10 }}>
            <span>{used(del)} contact{used(del) === 1 ? " uses" : "s use"} this type. Move them to:</span>
            <Select value={reassign} onChange={setReassign} options={types.filter((x) => x.id !== del.id).map((x) => ({ value: x.id, label: x.name }))} />
          </div>
        ) : "No contacts use this type. Email templates stop targeting it."}
        onConfirm={() => {
          if (!del) return;
          contactsSlice.set((l) => l.map((c) => (c.typeId === del.id ? { ...c, typeId: reassign } : c)));
          emailTemplatesSlice.set((l) => l.map((x) => ({ ...x, contactTypeIds: x.contactTypeIds.filter((id) => id !== del.id) })));
          remove(contactTypesSlice, del.id);
          logActivity(`deleted contact type ${del.name}`);
          toast(`Deleted “${del.name}”`, "trash");
        }} />
    </SettingsFrame>
  );
}

function TypeModal({ t, all, onClose, onSave }: { t?: ContactType; all: ContactType[]; onClose: () => void; onSave: (t: ContactType, isNew: boolean) => void }) {
  const [d, setD] = useState<ContactType>(t ?? { id: uid("ct"), name: "", description: "", color: SWATCHES[all.length % SWATCHES.length] });
  const dup = all.some((x) => x.id !== d.id && x.name.toLowerCase() === d.name.trim().toLowerCase());
  return (
    <Modal open size="small" onClose={onClose} title={t ? "Edit contact type" : "New contact type"}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!d.name.trim() || dup} onClick={() => onSave({ ...d, name: d.name.trim() }, !t)}>{t ? "Save" : "Create"}</button></>}>
      <Field label="Name" hint={dup ? "A type with this name exists." : undefined}><input className="input" autoFocus value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} placeholder="e.g. Regulator" /></Field>
      <Field label="Description"><input className="input" value={d.description} onChange={(e) => setD({ ...d, description: e.target.value })} placeholder="Who belongs in this group" /></Field>
      <Field label="Color"><div className="row" style={{ gap: 8 }}>{SWATCHES.map((c) => <button key={c} type="button" aria-label={`Color ${c}`} className={`st-swatch${d.color === c ? " on" : ""}`} style={{ background: c }} onClick={() => setD({ ...d, color: c })} />)}</div></Field>
    </Modal>
  );
}
