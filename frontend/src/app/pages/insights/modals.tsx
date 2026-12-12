/** Dashboard create/edit dialogs and the widget catalog picker. */
import { useEffect, useMemo, useState } from "react";
import { Icon } from "../../ui/icons";
import { Modal, Field, Seg, SearchInput, Badge, EmptyState, cx } from "../../ui/kit";
import { DASHBOARD_TEMPLATES, type Dashboard, type DashWidget, type WidgetSize } from "../../data/insights";
import { CATALOG, CATEGORIES, VISUAL_ICON, VISUAL_LABEL, captionFor, type CatalogEntry, type Category, type Ctx } from "./catalog";
import { WidgetBody } from "./widgets";

export const SIZE_OPTIONS: { value: "1" | "2" | "3"; label: string }[] = [{ value: "1", label: "1 col" }, { value: "2", label: "2 col" }, { value: "3", label: "Full" }];

/* ---------------------------------------------------------------- create / edit dashboard */
export function DashboardFormModal({ open, onClose, initial, onSubmit, mode }: {
  open: boolean; onClose: () => void; mode: "create" | "edit"; initial?: Pick<Dashboard, "name" | "description">;
  onSubmit: (v: { name: string; description: string; templateId?: string }) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [tpl, setTpl] = useState<string>("blank");
  useEffect(() => {
    if (!open) return;
    setName(initial?.name ?? ""); setDescription(initial?.description ?? ""); setTpl("blank");
  }, [open, initial]);
  const pickTpl = (id: string) => {
    const t = DASHBOARD_TEMPLATES.find((x) => x.id === id);
    if (t && (!name.trim() || DASHBOARD_TEMPLATES.some((x) => x.name === name))) setName(t.name);
    if (t && (!description.trim() || DASHBOARD_TEMPLATES.some((x) => x.description === description))) setDescription(t.description);
    setTpl(id);
  };
  const submit = () => { if (!name.trim()) return; onSubmit({ name: name.trim(), description: description.trim(), templateId: tpl === "blank" ? undefined : tpl }); onClose(); };
  return (
    <Modal open={open} onClose={onClose} title={mode === "create" ? "New dashboard" : "Edit dashboard details"} size={mode === "create" ? "wide" : undefined}
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim()} onClick={submit}>{mode === "create" ? "Create dashboard" : "Save"}</button></>}>
      <Field label="Name">
        <input className="input" value={name} autoFocus placeholder="e.g. Weekly patch review" onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === "Enter" && submit()} />
      </Field>
      <Field label="Description" hint="Shown on the dashboard card and under the title.">
        <textarea className="textarea" style={{ minHeight: 70 }} value={description} placeholder="What is this dashboard for, and who reads it?" onChange={(e) => setDescription(e.target.value)} />
      </Field>
      {mode === "create" && (
        <Field label="Start from">
          <div className="in-tpl-grid">
            <button className={cx("in-tpl", tpl === "blank" && "on")} onClick={() => setTpl("blank")}>
              <span className="in-tpl-ico tone-neutral"><Icon name="plus" size={18} /></span>
              <span className="grow" style={{ minWidth: 0 }}>
                <span className="strong">Blank dashboard</span>
                <span className="muted small in-clamp">Start empty and add widgets from the catalog.</span>
              </span>
            </button>
            {DASHBOARD_TEMPLATES.map((t) => (
              <button key={t.id} className={cx("in-tpl", tpl === t.id && "on")} onClick={() => pickTpl(t.id)}>
                <span className="in-tpl-ico tone-accent"><Icon name={t.icon} size={18} /></span>
                <span className="grow" style={{ minWidth: 0 }}>
                  <span className="strong">{t.name}</span>
                  <span className="muted small in-clamp">{t.widgets.length} widgets · {t.description}</span>
                </span>
              </button>
            ))}
          </div>
        </Field>
      )}
    </Modal>
  );
}

/* ---------------------------------------------------------------- edit widget */
export function WidgetEditModal({ open, onClose, widget, onSave }: { open: boolean; onClose: () => void; widget?: DashWidget; onSave: (c: { title: string; size: WidgetSize; note?: string }) => void }) {
  const [title, setTitle] = useState("");
  const [size, setSize] = useState<WidgetSize>(1);
  const [note, setNote] = useState("");
  useEffect(() => { if (open && widget) { setTitle(widget.title); setSize(widget.size); setNote(widget.note ?? ""); } }, [open, widget]);
  if (!widget) return null;
  const isNote = widget.type === "note";
  const save = () => { if (!title.trim()) return; onSave({ title: title.trim(), size, ...(isNote ? { note } : {}) }); onClose(); };
  return (
    <Modal open={open} onClose={onClose} title={isNote ? "Edit note" : "Edit widget"}
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!title.trim()} onClick={save}>Save</button></>}>
      <Field label="Title"><input className="input" value={title} autoFocus onChange={(e) => setTitle(e.target.value)} onKeyDown={(e) => e.key === "Enter" && !isNote && save()} /></Field>
      <Field label="Width"><Seg value={String(size) as "1" | "2" | "3"} options={SIZE_OPTIONS} onChange={(v) => setSize(Number(v) as WidgetSize)} /></Field>
      {isNote && (
        <Field label="Text" hint="Markdown: # heading, **bold**, *italic*, `code`, - list, 1. list, [link](/vulnerabilities).">
          <textarea className="textarea mono" style={{ minHeight: 200, fontSize: 13 }} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
      )}
    </Modal>
  );
}

/* ---------------------------------------------------------------- add widget */
export function AddWidgetModal({ open, onClose, existing, ctx, onAdd }: { open: boolean; onClose: () => void; existing: string[]; ctx: Ctx; onAdd: (e: CatalogEntry, title: string, size: WidgetSize, note?: string) => void }) {
  const [q, setQ] = useState("");
  const [cat, setCat] = useState<Category | "All">("All");
  const [sel, setSel] = useState<string>(CATALOG[0].id);
  const [title, setTitle] = useState(CATALOG[0].title);
  const [size, setSize] = useState<WidgetSize>(CATALOG[0].defaultSize);
  const [note, setNote] = useState("## Notes\nWrite context for readers of this dashboard.");
  useEffect(() => { if (open) { setQ(""); setCat("All"); choose(CATALOG[0]); } }, [open]);
  const list = useMemo(() => CATALOG.filter((e) => (cat === "All" || e.category === cat) && (!q || `${e.title} ${e.description} ${VISUAL_LABEL[e.visual]}`.toLowerCase().includes(q.toLowerCase()))), [q, cat]);
  const entry = CATALOG.find((e) => e.id === sel) ?? CATALOG[0];
  function choose(e: CatalogEntry) { setSel(e.id); setTitle(e.title); setSize(e.defaultSize); }
  const data = useMemo(() => (open ? entry.compute(ctx) : ({ kind: "note" } as const)), [open, entry, ctx]);
  const add = () => { onAdd(entry, title.trim() || entry.title, size, entry.visual === "note" ? note : undefined); };
  return (
    <Modal open={open} onClose={onClose} title="Add widget" size="wide"
      footer={<><span className="muted small">{CATALOG.length} widgets in the catalog · computed live from your data</span><div className="spacer" /><button className="btn" onClick={onClose}>Close</button><button className="btn primary" onClick={add}><Icon name="plus" size={16} /> Add to dashboard</button></>}>
      <div className="row wrap" style={{ gap: 8 }}>
        <SearchInput value={q} onChange={setQ} placeholder="Search widgets" style={{ width: 240 }} autoFocus />
        <div className="row wrap" style={{ gap: 6 }}>
          {(["All", ...CATEGORIES] as const).map((c) => (
            <button key={c} className={cx("in-pill", cat === c && "on")} onClick={() => setCat(c)}>{c}</button>
          ))}
        </div>
      </div>
      <div className="in-picker">
        <div className="in-picker-list">
          {list.map((e) => {
            const on = existing.includes(e.id);
            return (
              <button key={e.id} className={cx("in-cat", sel === e.id && "on")} onClick={() => choose(e)} onDoubleClick={() => { choose(e); onAdd(e, e.title, e.defaultSize, e.visual === "note" ? note : undefined); }}>
                <span className="in-cat-ico"><Icon name={VISUAL_ICON[e.visual]} size={16} /></span>
                <span className="grow" style={{ minWidth: 0 }}>
                  <span className="row" style={{ gap: 6 }}><span className="strong ellipsis">{e.title}</span>{on && <Badge tone="accent">On dashboard</Badge>}</span>
                  <span className="muted small in-clamp">{e.description}</span>
                </span>
                <span className="faint xs" style={{ whiteSpace: "nowrap" }}>{VISUAL_LABEL[e.visual]}</span>
              </button>
            );
          })}
          {list.length === 0 && <EmptyState icon="search" title="No widgets match" body="Try another word or category." />}
        </div>
        <div className="in-picker-side">
          <div className="section-label">Preview</div>
          <div className="card pad in-preview">
            <div className="strong ellipsis" title={title || entry.title}>{title || entry.title}</div>
            {captionFor(entry, ctx) && <div className="faint xs ellipsis">{captionFor(entry, ctx)}</div>}
            <div style={{ height: 10 }} />
            {entry.visual === "note"
              ? <WidgetBody d={data} note={note} onLink={() => {}} />
              : <div style={{ pointerEvents: "none" }}><WidgetBody d={data} height={170} onLink={() => {}} /></div>}
          </div>
          <Field label="Title"><input className="input" value={title} onChange={(e) => setTitle(e.target.value)} /></Field>
          <Field label="Width"><Seg value={String(size) as "1" | "2" | "3"} options={SIZE_OPTIONS} onChange={(v) => setSize(Number(v) as WidgetSize)} size="sm" /></Field>
          {entry.visual === "note" && <Field label="Text" hint="Markdown supported."><textarea className="textarea mono" style={{ fontSize: 12.5 }} value={note} onChange={(e) => setNote(e.target.value)} /></Field>}
          {entry.trend && <div className="muted xs row" style={{ gap: 6 }}><Icon name="clock" size={13} /> Follows the dashboard date range and granularity</div>}
        </div>
      </div>
    </Modal>
  );
}
