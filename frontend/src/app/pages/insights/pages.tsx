/** Dashboards list (/insights) and a single dashboard (/insights/:dashId). */
import { useEffect, useMemo, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Icon } from "../../ui/icons";
import {
  PageHeader, Seg, SearchInput, Menu, EmptyState, ConfirmDialog, Avatar, Select, useToast, copyText, toCsv, cx, type MenuItem,
} from "../../ui/kit";
import { personName, ago, sessionSlice } from "../../data/core";
import {
  dashboardsSlice, createDashboard, duplicateDashboard, deleteDashboard, updateDashboard, toggleStar, addWidget, updateWidget,
  moveWidget, removeWidget, setDashFilters, dashFilters, DEFAULT_FILTERS, DASHBOARD_TEMPLATES, type Dashboard, type DashWidget, type WidgetSize,
} from "../../data/insights";
import { CATALOG_BY_ID, VISUAL_ICON, useInsightsCtx, toRows, captionFor, type Ctx } from "./catalog";
import { DashFilterBar } from "./filters";
import { WidgetBody } from "./widgets";
import { DashboardFormModal, WidgetEditModal, AddWidgetModal, SIZE_OPTIONS } from "./modals";


export function StarIcon({ on, size = 16 }: { on: boolean; size?: number }) {
  return <Icon name="star" size={size} className={on ? "in-star-on" : undefined} />;
}

/* ================================================================ list */
function Thumb({ d }: { d: Dashboard }) {
  if (!d.widgets.length) return <div className="in-thumb empty"><Icon name="grid" size={22} /></div>;
  return (
    <div className="in-thumb">
      {d.widgets.slice(0, 12).map((w) => {
        const e = CATALOG_BY_ID.get(w.type);
        const v = e?.visual ?? "note";
        return (
          <span key={w.id} className={cx("in-thumb-cell", `v-${v}`)} style={{ gridColumn: `span ${w.size}` }}>
            {v === "kpi" ? <span className="in-thumb-kpi" /> : v === "note" ? <span className="in-thumb-lines" /> : <Icon name={VISUAL_ICON[v]} size={12} />}
          </span>
        );
      })}
    </div>
  );
}

export function DashboardsListPage() {
  const all = dashboardsSlice.use();
  const me = sessionSlice.useSelect((s) => s.userEmail);
  const nav = useNavigate();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const [view, setView] = useState<"all" | "starred" | "mine">("all");
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<"edited" | "name" | "widgets">("edited");
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<Dashboard | null>(null);
  const [deleting, setDeleting] = useState<Dashboard | null>(null);

  useEffect(() => {
    if (params.get("new") === "1") { setCreating(true); params.delete("new"); setParams(params, { replace: true }); }
  }, [params, setParams]);

  const list = useMemo(() => {
    let l = all.filter((d) => (view === "starred" ? d.starred : view === "mine" ? d.owner === me : true));
    if (q) l = l.filter((d) => `${d.name} ${d.description}`.toLowerCase().includes(q.toLowerCase()));
    return l.slice().sort((a, b) => sort === "name" ? a.name.localeCompare(b.name) : sort === "widgets" ? b.widgets.length - a.widgets.length : b.updatedAt.localeCompare(a.updatedAt));
  }, [all, view, q, sort, me]);

  const menu = (d: Dashboard): MenuItem[] => [
    { label: "Open", icon: "arrowUpRight", onClick: () => nav(`/insights/${d.id}`) },
    { label: "Edit layout", icon: "grid", onClick: () => nav(`/insights/${d.id}?edit=1`) },
    { label: "Edit details", icon: "pencil", onClick: () => setEditing(d) },
    { label: d.starred ? "Remove from starred" : "Star", icon: "star", onClick: () => toggleStar(d.id) },
    { label: "Duplicate", icon: "copy", onClick: () => { const c = duplicateDashboard(d.id); if (c) toast(`Created "${c.name}"`); } },
    { sep: true, label: "" },
    { label: "Delete", icon: "trash", danger: true, onClick: () => setDeleting(d) },
  ];

  return (
    <div className="page in-root">
      <PageHeader title="Dashboards" actions={<button className="btn primary" onClick={() => setCreating(true)}><Icon name="plus" size={16} /> New dashboard</button>} />
      <div className="row wrap" style={{ gap: 10 }}>
        <Seg value={view} onChange={setView} options={[
          { value: "all", label: <>All <span className="chip-count">{all.length}</span></> },
          { value: "starred", label: <>Starred <span className="chip-count">{all.filter((d) => d.starred).length}</span></> },
          { value: "mine", label: "Created by me" },
        ]} />
        <SearchInput value={q} onChange={setQ} placeholder="Search dashboards" />
        <div className="spacer" />
        <span className="muted small">Sort by</span>
        <Select value={sort} onChange={setSort} style={{ width: 160 }} options={[{ value: "edited", label: "Last edited" }, { value: "name", label: "Name" }, { value: "widgets", label: "Most widgets" }]} />
      </div>

      {list.length === 0 ? (
        <div className="card">
          <EmptyState icon={view === "starred" ? "star" : "grid"} title={q ? "No dashboards match" : view === "starred" ? "No starred dashboards" : "No dashboards yet"}
            body={view === "starred" && !q ? "Star the dashboards you open most and they will show here and in the side panel." : "Create a dashboard from a template or start blank and add widgets from the catalog."}
            action={<button className="btn primary" onClick={() => setCreating(true)}><Icon name="plus" size={16} /> New dashboard</button>} />
        </div>
      ) : (
        <div className="in-cards">
          {list.map((d) => (
            <article key={d.id} className="card hover in-dcard" onClick={() => nav(`/insights/${d.id}`)}>
              <Thumb d={d} />
              <div className="col" style={{ gap: 6, padding: "14px 16px 16px", flex: 1 }}>
                <div className="row" style={{ gap: 6 }}>
                  <h3 className="grow ellipsis" style={{ fontSize: 15 }}>{d.name}</h3>
                  <button className="icon-btn sm" aria-label={d.starred ? "Unstar" : "Star"} title={d.starred ? "Unstar" : "Star"} onClick={(e) => { e.stopPropagation(); toggleStar(d.id); }}><StarIcon on={d.starred} /></button>
                  <span onClick={(e) => e.stopPropagation()}><Menu items={menu(d)} /></span>
                </div>
                <p className="muted small in-clamp" style={{ minHeight: 36 }}>{d.description || "No description."}</p>
                <div className="spacer" />
                <div className="row small muted" style={{ gap: 8 }}>
                  <Avatar name={personName(d.owner)} size="sm" />
                  <span className="ellipsis">{personName(d.owner)}</span>
                  <span className="spacer" />
                  <span className="row" style={{ gap: 4 }}><Icon name="grid" size={13} />{d.widgets.length} widget{d.widgets.length === 1 ? "" : "s"}</span>
                  <span className="faint">·</span>
                  <span title={d.updatedAt}>Edited {ago(d.updatedAt)}</span>
                </div>
              </div>
            </article>
          ))}
          <button className="in-dcard in-newcard" onClick={() => setCreating(true)}>
            <span className="in-tpl-ico tone-neutral"><Icon name="plus" size={20} /></span>
            <span className="strong">New dashboard</span>
            <span className="muted small">From a template or blank</span>
          </button>
        </div>
      )}

      <DashboardFormModal open={creating} mode="create" onClose={() => setCreating(false)} onSubmit={(v) => {
        const d = createDashboard({ ...v, owner: me });
        toast(`Created "${d.name}"`);
        nav(v.templateId ? `/insights/${d.id}` : `/insights/${d.id}?edit=1`);
      }} />
      <DashboardFormModal open={!!editing} mode="edit" initial={editing ?? undefined} onClose={() => setEditing(null)} onSubmit={(v) => { if (editing) { updateDashboard(editing.id, { name: v.name, description: v.description }); toast("Dashboard updated"); } }} />
      <ConfirmDialog open={!!deleting} danger title="Delete dashboard?" confirmLabel="Delete"
        body={<>“{deleting?.name}” and its {deleting?.widgets.length} widgets will be removed for everyone. The underlying data is not affected.</>}
        onClose={() => setDeleting(null)} onConfirm={() => { if (deleting) { deleteDashboard(deleting.id); toast(`Deleted "${deleting.name}"`, "trash"); } }} />
    </div>
  );
}

/* ================================================================ single dashboard */
function WidgetCard({ w, ctx, editing, index, total, onEdit, onRemove, dashId }: { w: DashWidget; ctx: Ctx; editing: boolean; index: number; total: number; onEdit: () => void; onRemove: () => void; dashId: string }) {
  const nav = useNavigate();
  const toast = useToast();
  const entry = CATALOG_BY_ID.get(w.type);
  const data = useMemo(() => entry?.compute(ctx), [entry, ctx]);
  const span = w.size;
  if (!entry || !data) {
    return (
      <section className={cx("card in-widget", editing && "editing")} style={{ ["--span" as string]: span }}>
        <div className="in-wh"><h3 className="grow">{w.title}</h3>{editing && <button className="icon-btn sm" onClick={onRemove} aria-label="Remove"><Icon name="trash" size={14} /></button>}</div>
        <EmptyState icon="info" title="This widget is no longer available" body="Remove it and add a replacement from the catalog." />
      </section>
    );
  }
  const viewMenu: MenuItem[] = [
    ...(entry.link ? [{ label: "Open records", icon: "arrowUpRight", onClick: () => nav(entry.link!) }] : []),
    ...(entry.visual !== "note" ? [{ label: "Copy data as CSV", icon: "copy", onClick: async () => { const ok = await copyText(toCsv(toRows(data, w.title))); toast(ok ? "Copied as CSV" : "Clipboard is blocked here", ok ? "copy" : "info"); } }] : []),
    { label: entry.visual === "note" ? "Edit note" : "Rename or resize", icon: "pencil", onClick: onEdit },
    { sep: true, label: "" },
    { label: "Remove", icon: "trash", danger: true, onClick: onRemove },
  ];
  return (
    <section className={cx("card in-widget", editing && "editing", entry.visual === "kpi" && "kpi")} style={{ ["--span" as string]: span }}>
      <div className="in-wh">
        <div className="grow" style={{ minWidth: 0 }}>
          <h3 className="ellipsis" title={w.title}>{w.title}</h3>
          {!editing && captionFor(entry, ctx) && <div className="faint xs ellipsis" title={captionFor(entry, ctx)}>{captionFor(entry, ctx)}</div>}
        </div>
        {editing ? (
          <div className="row" style={{ gap: 2 }}>
            <Seg size="sm" value={String(w.size) as "1" | "2" | "3"} options={SIZE_OPTIONS.map((o) => ({ ...o, label: o.value }))} onChange={(v) => updateWidget(dashId, w.id, { size: Number(v) as WidgetSize })} />
            <button className="icon-btn sm" title="Move earlier" aria-label="Move earlier" disabled={index === 0} onClick={() => moveWidget(dashId, w.id, -1)}><Icon name="chevronLeft" size={14} /></button>
            <button className="icon-btn sm" title="Move later" aria-label="Move later" disabled={index === total - 1} onClick={() => moveWidget(dashId, w.id, 1)}><Icon name="chevronRight" size={14} /></button>
            <button className="icon-btn sm" title={entry.visual === "note" ? "Edit note" : "Rename"} aria-label="Rename" onClick={onEdit}><Icon name="pencil" size={14} /></button>
            <button className="icon-btn sm" title="Remove" aria-label="Remove" onClick={onRemove}><Icon name="trash" size={14} /></button>
          </div>
        ) : (
          <div className="row in-wactions" style={{ gap: 2 }}>
            {entry.link && <button className="icon-btn sm" title="Open records" aria-label="Open records" onClick={() => nav(entry.link!)}><Icon name="arrowUpRight" size={14} /></button>}
            <Menu items={viewMenu} trigger={<Icon name="moreH" size={16} />} />
          </div>
        )}
      </div>
      <div className="in-wb">
        <WidgetBody d={data} note={w.note} height={entry.visual === "stacked" || entry.visual === "bar" || entry.visual === "line" ? 230 : 240} />
      </div>
    </section>
  );
}

export function DashboardPage() {
  const { dashId } = useParams();
  const dash = dashboardsSlice.useSelect((l) => l.find((d) => d.id === dashId));
  const filters = dash ? dashFilters(dash) : DEFAULT_FILTERS;
  const ctx = useInsightsCtx(filters);
  const nav = useNavigate();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const editing = params.get("edit") === "1";
  const setEditing = (on: boolean) => { const p = new URLSearchParams(params); if (on) p.set("edit", "1"); else p.delete("edit"); setParams(p, { replace: true }); };
  const [adding, setAdding] = useState(false);
  const [editW, setEditW] = useState<DashWidget | undefined>();
  const [removing, setRemoving] = useState<DashWidget | undefined>();
  const [details, setDetails] = useState(false);
  const [deleting, setDeleting] = useState(false);

  if (!dash) {
    return (
      <div className="page in-root">
        <PageHeader title="Dashboard not found" crumbs={[{ label: "Dashboards", to: "/insights" }]} />
        <div className="card"><EmptyState icon="grid" title="This dashboard does not exist" body="It may have been deleted. Pick another dashboard or create a new one." action={<button className="btn primary" onClick={() => nav("/insights")}>All dashboards</button>} /></div>
      </div>
    );
  }
  const tplFilters = { ...DEFAULT_FILTERS, ...(DASHBOARD_TEMPLATES.find((t) => t.id === dash.template)?.filters ?? {}) };
  const actions = (
    <>
      <button className="icon-btn" title={dash.starred ? "Unstar" : "Star"} aria-label={dash.starred ? "Unstar" : "Star"} onClick={() => toggleStar(dash.id)}><StarIcon on={dash.starred} size={18} /></button>
      {editing
        ? <button className="btn primary" onClick={() => { setEditing(false); toast("Layout saved"); }}><Icon name="check" size={16} /> Done</button>
        : <button className="btn" onClick={() => setEditing(true)}><Icon name="pencil" size={15} /> Edit</button>}
      <Menu items={[
        { label: "Add widget", icon: "plus", onClick: () => setAdding(true) },
        { label: "Edit details", icon: "pencil", onClick: () => setDetails(true) },
        { label: "Duplicate", icon: "copy", onClick: () => { const c = duplicateDashboard(dash.id); if (c) { toast(`Created "${c.name}"`); nav(`/insights/${c.id}`); } } },
        { label: "Copy all data as CSV", icon: "table", onClick: async () => {
          const flat = dash.widgets.flatMap((w) => {
            const e = CATALOG_BY_ID.get(w.type);
            if (!e || e.visual === "note") return [];
            return toRows(e.compute(ctx), w.title).map((r) => ({ widget: w.title, data: Object.entries(r).map(([k, v]) => `${k}=${v}`).join("; ") }));
          });
          const ok = await copyText(toCsv(flat)); toast(ok ? `Copied ${flat.length} rows` : "Clipboard is blocked here", ok ? "copy" : "info");
        } },
        { sep: true, label: "" },
        { label: "Delete dashboard", icon: "trash", danger: true, onClick: () => setDeleting(true) },
      ]} />
    </>
  );

  return (
    <div className="page in-root">
      <PageHeader title={dash.name} crumbs={[{ label: "Dashboards", to: "/insights" }]} actions={actions} />
      <div className="row wrap" style={{ gap: 10, alignItems: "flex-start" }}>
        <div className="grow" style={{ minWidth: 260 }}>
          {dash.description && <div style={{ color: "var(--ink-2)" }}>{dash.description}</div>}
          <div className="row wrap small muted" style={{ gap: 8, rowGap: 4, marginTop: 4 }}>
            <Avatar name={personName(dash.owner)} size="sm" /> {personName(dash.owner)}
            <span className="faint">·</span> {dash.widgets.length} widgets
            <span className="faint">·</span> Edited {ago(dash.updatedAt)}
            <span className="faint">·</span> <span className="row" style={{ gap: 4 }}><span className="status-dot" style={{ background: "var(--low)" }} /> Live data</span>
          </div>
        </div>
      </div>

      <DashFilterBar f={filters} base={tplFilters} onChange={(f) => setDashFilters(dash.id, f)} />

      {editing && (
        <div className="in-editbar">
          <Icon name="grid" size={18} />
          <div className="grow">
            <div className="strong">Editing layout</div>
            <div className="small" style={{ opacity: 0.75 }}>Add widgets, set their width, reorder them and rename them. Changes save as you go.</div>
          </div>
          <button className="btn sm" onClick={() => setAdding(true)}><Icon name="plus" size={14} /> Add widget</button>
          <button className="btn sm" onClick={() => {
            const w = addWidget(dash.id, { type: "note", title: "Note", size: 1, note: "## Note\nAdd context for readers." });
            setEditW(w);
          }}><Icon name="file" size={14} /> Add note</button>
          <button className="btn sm lime" onClick={() => { setEditing(false); toast("Layout saved"); }}>Done</button>
        </div>
      )}

      {dash.widgets.length === 0 ? (
        <div className="card">
          <EmptyState icon="grid" title="This dashboard is empty" body="Add KPIs, trends, breakdowns and tables from the widget catalog. Every widget is computed live from your vulnerability, asset and remediation data."
            action={<button className="btn primary" onClick={() => { setEditing(true); setAdding(true); }}><Icon name="plus" size={16} /> Add widget</button>} />
        </div>
      ) : (
        <div className="in-grid">
          {dash.widgets.map((w, i) => (
            <WidgetCard key={w.id} w={w} ctx={ctx} editing={editing} index={i} total={dash.widgets.length} dashId={dash.id}
              onEdit={() => setEditW(w)} onRemove={() => setRemoving(w)} />
          ))}
          {editing && (
            <button className="in-addtile" onClick={() => setAdding(true)}>
              <Icon name="plus" size={20} /><span className="strong">Add widget</span>
            </button>
          )}
        </div>
      )}

      <AddWidgetModal open={adding} onClose={() => setAdding(false)} ctx={ctx} existing={dash.widgets.map((w) => w.type)}
        onAdd={(e, title, size, note) => { addWidget(dash.id, { type: e.id, title, size, ...(note ? { note } : {}) }); toast(<>Added <b>{title}</b></>, "plus"); if (!editing) setEditing(true); }} />
      <WidgetEditModal open={!!editW} widget={editW} onClose={() => setEditW(undefined)} onSave={(c) => { if (editW) { updateWidget(dash.id, editW.id, c); toast("Widget updated"); } }} />
      <ConfirmDialog open={!!removing} danger title="Remove widget?" confirmLabel="Remove" body={<>Remove “{removing?.title}” from this dashboard? You can add it again from the catalog.</>}
        onClose={() => setRemoving(undefined)} onConfirm={() => { if (removing) { removeWidget(dash.id, removing.id); toast(`Removed "${removing.title}"`, "trash"); } }} />
      <DashboardFormModal open={details} mode="edit" initial={dash} onClose={() => setDetails(false)} onSubmit={(v) => { updateDashboard(dash.id, { name: v.name, description: v.description }); toast("Dashboard updated"); }} />
      <ConfirmDialog open={deleting} danger title="Delete dashboard?" confirmLabel="Delete" body={<>“{dash.name}” and its {dash.widgets.length} widgets will be removed. The underlying data is not affected.</>}
        onClose={() => setDeleting(false)} onConfirm={() => { const n = dash.name; deleteDashboard(dash.id); toast(`Deleted "${n}"`, "trash"); nav("/insights"); }} />
    </div>
  );
}
