/**
 * Shared UI kit for the console. Pages compose these instead of styling from scratch so
 * every screen reads as one product.
 */
import {
  createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState,
  type CSSProperties, type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { Icon } from "./icons";
import type { Severity } from "../data/core";

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");

/* ------------------------------------------------------------------ top bar */
const TopbarCtx = createContext<HTMLElement | null>(null);
export const TopbarProvider = TopbarCtx.Provider;

export interface Crumb { label: string; to?: string }
/**
 * Renders the page's title row into the shell's top bar.
 * `crumbs` render before the title as links; `actions` sit on the right.
 */
export function PageHeader({ title, crumbs, actions, back }: { title: ReactNode; crumbs?: Crumb[]; actions?: ReactNode; back?: { label: string; to: string } }) {
  const host = useContext(TopbarCtx);
  if (!host) return null;
  return createPortal(
    <>
      {back && (
        <>
          <a className="btn sm pill" href={toHref(back.to)} onClick={(e) => { e.preventDefault(); navigateTo(back.to); }}>
            <Icon name="arrowLeft" size={14} /> {back.label}
          </a>
          <span style={{ width: 1, height: 22, background: "var(--line)" }} />
        </>
      )}
      <div className="crumbs">
        {crumbs?.map((c, i) => (
          <span key={i} className="row" style={{ gap: 6 }}>
            {c.to ? <a href={toHref(c.to)} onClick={(e) => { e.preventDefault(); navigateTo(c.to!); }}>{c.label}</a> : <span className="muted">{c.label}</span>}
            <span className="sep">/</span>
          </span>
        ))}
        <span className="ellipsis">{title}</span>
      </div>
      <div className="spacer" />
      {actions}
    </>,
    host
  );
}

/* Navigation helpers usable outside React Router components (set by the shell). */
let navFn: ((to: string) => void) | null = null;
export function setNavigator(fn: (to: string) => void) { navFn = fn; }
export function navigateTo(to: string) { navFn?.(to); }
export function toHref(to: string) { return "#" + pathToHash(to); }
/** Map a router path to a hash the artifact host accepts: letters, digits and hyphens only. */
export function pathToHash(path: string) {
  const [p, q] = path.split("?");
  const base = p.replace(/^\/+|\/+$/g, "").replace(/\//g, "--");
  const query = q ? "---" + q.replace(/[=&]/g, (m) => (m === "=" ? "-is-" : "-and-")).replace(/[^A-Za-z0-9-]/g, "") : "";
  return base + query;
}
export function hashToPath(hash: string) {
  const h = hash.replace(/^#/, "");
  if (!h) return "/";
  const [p, q] = h.split("---");
  const path = "/" + p.split("--").join("/");
  return q ? `${path}?${q.split("-and-").map((kv) => kv.replace("-is-", "=")).join("&")}` : path;
}

/* ------------------------------------------------------------------ primitives */
export function Card({ children, className, style, pad, onClick, title, sub, actions }: { children?: ReactNode; className?: string; style?: CSSProperties; pad?: boolean; onClick?: () => void; title?: ReactNode; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <section className={cx("card", pad && "pad", onClick && "hover", className)} style={{ ...style, cursor: onClick ? "pointer" : undefined }} onClick={onClick}>
      {(title || actions) && (
        <div className="card-head">
          <div className="grow">
            {title && <h3>{title}</h3>}
            {sub && <div className="sub">{sub}</div>}
          </div>
          {actions}
        </div>
      )}
      {title || actions ? <div className="card-body">{children}</div> : children}
    </section>
  );
}

export function Kpi({ value, label, meta, icon, tone = "neutral", onClick, delta, editable, onEdit }: { value: ReactNode; label: ReactNode; meta?: ReactNode; icon?: string; tone?: string; onClick?: () => void; delta?: { value: string; dir: "up" | "down" }; editable?: boolean; onEdit?: () => void }) {
  return (
    <section className={cx("card kpi", onClick && "clickable hover")} onClick={onClick}>
      <div className="grow">
        <div className="val num">{value}</div>
        <div className="lbl">{label}</div>
        {meta && <div className="meta">{meta}</div>}
        {delta && <div className={cx("delta", delta.dir)}>{delta.dir === "up" ? "▲" : "▼"} {delta.value}</div>}
      </div>
      <div className="col" style={{ alignItems: "flex-end", gap: 6 }}>
        {editable && <button className="icon-btn sm" title="Edit" onClick={(e) => { e.stopPropagation(); onEdit?.(); }}><Icon name="pencil" size={14} /></button>}
        {icon && <div className={cx("ico", `tone-${tone}`)}><Icon name={icon} size={20} /></div>}
      </div>
    </section>
  );
}

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const s = String(severity).toLowerCase();
  return (
    <span className={cx("badge", `sev-${s}`)}>
      {s === "critical" && <Icon name="triangle" size={12} stroke={2.25} />}
      {severity}
    </span>
  );
}
export function cvssColor(score: number) {
  return score >= 9 ? "var(--crit)" : score >= 7 ? "var(--high)" : score >= 4 ? "#d4a106" : "var(--low)";
}
export function CvssPill({ score }: { score: number }) {
  return <span className="cvss" style={{ background: cvssColor(score) }}>{score.toFixed(1)}</span>;
}
export function RiskBar({ value, width = 70 }: { value: number; width?: number }) {
  const c = value >= 0.8 ? "var(--crit)" : value >= 0.6 ? "var(--high)" : value >= 0.4 ? "#d4a106" : "var(--low)";
  return (
    <span className="row" style={{ gap: 8 }}>
      <span className="progress" style={{ width }}><div style={{ width: `${Math.round(value * 100)}%`, background: c }} /></span>
      <span className="mono small num" style={{ minWidth: 30 }}>{value.toFixed(2)}</span>
    </span>
  );
}

export function Tag({ children, tone, className, style }: { children: ReactNode; tone?: string; className?: string; style?: CSSProperties }) {
  return <span className={cx("tag", tone && `tone-${tone}`, className)} style={tone ? { borderColor: "transparent", ...style } : style}>{children}</span>;
}
export function Badge({ children, tone = "neutral", outline }: { children: ReactNode; tone?: string; outline?: boolean }) {
  return <span className={cx("badge", outline ? "outline" : `tone-${tone}`)}>{children}</span>;
}
export function StatusDot({ color }: { color: string }) { return <span className="status-dot" style={{ background: color }} />; }

export function Avatar({ name, size }: { name: string; size?: "sm" }) {
  const ini = name.split(/[\s.@]+/).filter(Boolean).slice(0, 2).map((s) => s[0]!.toUpperCase()).join("");
  const hue = [...name].reduce((h, ch) => (h * 31 + ch.charCodeAt(0)) % 360, 7);
  return <span className={cx("avatar", size)} title={name} style={{ background: `hsl(${hue} 60% 92%)`, color: `hsl(${hue} 45% 32%)` }}>{ini}</span>;
}

export function Toggle({ on, onChange, label }: { on: boolean; onChange: (v: boolean) => void; label?: string }) {
  return <button type="button" role="switch" aria-checked={on} aria-label={label} className={cx("toggle", on && "on")} onClick={() => onChange(!on)} />;
}

export function Slider({ value, min, max, step, onChange, label, style }: { value: number; min: number; max: number; step?: number; onChange: (v: number) => void; label?: string; style?: CSSProperties }) {
  const p = ((value - min) / (max - min)) * 100;
  return (
    <input type="range" className="range" aria-label={label} min={min} max={max} step={step ?? 0.01} value={value}
      style={{ ["--p" as string]: `${p}%`, ...style }} onChange={(e) => onChange(Number(e.target.value))} />
  );
}

export function Seg<T extends string>({ value, options, onChange, size }: { value: T; options: { value: T; label: ReactNode }[]; onChange: (v: T) => void; size?: "sm" }) {
  return (
    <div className={cx("seg", size)} role="tablist">
      {options.map((o) => (
        <button key={o.value} role="tab" aria-selected={o.value === value} className={cx(o.value === value && "on")} onClick={() => onChange(o.value)}>{o.label}</button>
      ))}
    </div>
  );
}

export function Tabs<T extends string>({ value, tabs, onChange, style }: { value: T; tabs: { value: T; label: ReactNode; count?: number | string }[]; onChange: (v: T) => void; style?: CSSProperties }) {
  return (
    <div className="tabs" role="tablist" style={style}>
      {tabs.map((t) => (
        <button key={t.value} role="tab" aria-selected={t.value === value} className={cx(t.value === value && "on")} onClick={() => onChange(t.value)} data-tab={t.value}>
          {t.label}{t.count !== undefined && <span className="chip-count">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Field({ label, hint, children, info }: { label?: ReactNode; hint?: ReactNode; children: ReactNode; info?: string }) {
  return (
    <div className="field">
      {label && <label className="row" style={{ gap: 6 }}>{label}{info && <span title={info} className="faint" style={{ display: "inline-flex" }}><Icon name="info" size={15} /></span>}</label>}
      {children}
      {hint && <div className="hint">{hint}</div>}
    </div>
  );
}

export function SearchInput({ value, onChange, placeholder = "Search", style, autoFocus }: { value: string; onChange: (v: string) => void; placeholder?: string; style?: CSSProperties; autoFocus?: boolean }) {
  return (
    <div className="search" style={{ width: 260, ...style }}>
      <Icon name="search" size={16} />
      <input className="input" value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} autoFocus={autoFocus} />
    </div>
  );
}

export function Select<T extends string>({ value, onChange, options, placeholder, className, style, disabled, size }: { value: T | ""; onChange: (v: T) => void; options: ({ value: T; label: string } | T)[]; placeholder?: string; className?: string; style?: CSSProperties; disabled?: boolean; size?: "sm" | "lg" }) {
  return (
    <select className={cx("select", size, className)} style={style} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value as T)}>
      {placeholder !== undefined && <option value="">{placeholder}</option>}
      {options.map((o) => {
        const opt = typeof o === "string" ? { value: o, label: o } : o;
        return <option key={opt.value} value={opt.value}>{opt.label}</option>;
      })}
    </select>
  );
}

export function EmptyState({ icon = "search", title, body, action }: { icon?: string; title: string; body?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <div className="ico"><Icon name={icon} size={22} /></div>
      <div className="strong" style={{ color: "var(--ink)" }}>{title}</div>
      {body && <div style={{ maxWidth: 420 }}>{body}</div>}
      {action}
    </div>
  );
}

export function Progress({ value, color, style }: { value: number; color?: string; style?: CSSProperties }) {
  return <div className="progress" style={style}><div style={{ width: `${Math.max(0, Math.min(100, value))}%`, background: color }} /></div>;
}

export function Callout({ tone = "info", title, children, onClose, icon }: { tone?: "info" | "warn" | "ok"; title?: ReactNode; children?: ReactNode; onClose?: () => void; icon?: string }) {
  return (
    <div className={cx("callout", tone)}>
      {icon && <Icon name={icon} size={18} style={{ marginTop: 2 }} />}
      <div className="grow">
        {title && <div className="strong" style={{ fontSize: 15, marginBottom: 2 }}>{title}</div>}
        <div style={{ color: "var(--ink-2)" }}>{children}</div>
      </div>
      {onClose && <button className="icon-btn sm" style={{ background: "rgba(220,38,38,.12)", color: "var(--crit)" }} onClick={onClose} aria-label="Dismiss"><Icon name="x" size={14} /></button>}
    </div>
  );
}

/* ------------------------------------------------------------------ overlays */
function useEscape(onClose: () => void, active = true) {
  useEffect(() => {
    if (!active) return;
    const h = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose, active]);
}

export function Modal({ open, onClose, title, children, footer, size, headerExtra }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; footer?: ReactNode; size?: "wide" | "small"; headerExtra?: ReactNode }) {
  useEscape(onClose, open);
  if (!open) return null;
  return createPortal(
    <div className="overlay" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={cx("modal", size)} role="dialog" aria-modal="true">
        <div className="modal-head">
          <h2 className="grow">{title}</h2>
          {headerExtra}
          <button className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" /></button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>,
    document.body
  );
}

export function Drawer({ open, onClose, title, sub, children, actions, wide }: { open: boolean; onClose: () => void; title: ReactNode; sub?: ReactNode; children: ReactNode; actions?: ReactNode; wide?: boolean }) {
  useEscape(onClose, open);
  if (!open) return null;
  return createPortal(
    <>
      <div className="drawer-wrap" onClick={onClose} />
      <aside className={cx("drawer", wide && "wide")} role="dialog" aria-modal="true">
        <div className="drawer-head">
          <div className="grow" style={{ minWidth: 0 }}>
            <h2 style={{ fontSize: 18 }}>{title}</h2>
            {sub && <div className="muted small" style={{ marginTop: 4 }}>{sub}</div>}
          </div>
          {actions}
          <button className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" /></button>
        </div>
        <div className="drawer-body">{children}</div>
      </aside>
    </>,
    document.body
  );
}

export function ConfirmDialog({ open, title, body, confirmLabel = "Confirm", danger, onConfirm, onClose }: { open: boolean; title: string; body: ReactNode; confirmLabel?: string; danger?: boolean; onConfirm: () => void; onClose: () => void }) {
  return (
    <Modal open={open} onClose={onClose} title={title} size="small"
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className={cx("btn", danger ? "danger solid" : "primary")} onClick={() => { onConfirm(); onClose(); }}>{confirmLabel}</button></>}>
      <div style={{ color: "var(--ink-2)" }}>{body}</div>
    </Modal>
  );
}

/** Popover anchored under a trigger. Closes on outside click and Escape. */
export function Popover({ trigger, children, align = "left", width, open: controlled, onOpenChange }: { trigger: (p: { open: boolean; toggle: () => void }) => ReactNode; children: ReactNode | ((close: () => void) => ReactNode); align?: "left" | "right"; width?: number; open?: boolean; onOpenChange?: (o: boolean) => void }) {
  const [inner, setInner] = useState(false);
  const open = controlled ?? inner;
  const setOpen = useCallback((o: boolean) => { setInner(o); onOpenChange?.(o); }, [onOpenChange]);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const h = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", h); window.addEventListener("keydown", k);
    return () => { document.removeEventListener("mousedown", h); window.removeEventListener("keydown", k); };
  }, [open, setOpen]);
  return (
    <div ref={ref} style={{ position: "relative", display: "inline-flex" }}>
      {trigger({ open, toggle: () => setOpen(!open) })}
      {open && (
        <div className="popover" style={{ top: "calc(100% + 6px)", [align]: 0, width }}>
          {typeof children === "function" ? children(() => setOpen(false)) : children}
        </div>
      )}
    </div>
  );
}

export interface MenuItem { label: ReactNode; icon?: string; onClick?: () => void; danger?: boolean; sep?: boolean; disabled?: boolean }
export function Menu({ items, trigger, align = "right" }: { items: MenuItem[]; trigger?: ReactNode; align?: "left" | "right" }) {
  return (
    <Popover align={align} trigger={({ toggle }) => (
      <button className="icon-btn" onClick={(e) => { e.stopPropagation(); toggle(); }} aria-label="More actions">{trigger ?? <Icon name="more" />}</button>
    )}>
      {(close) => items.map((it, i) => it.sep ? <div key={i} className="menu-sep" /> : (
        <button key={i} className={cx("menu-item", it.danger && "danger")} disabled={it.disabled} onClick={(e) => { e.stopPropagation(); close(); it.onClick?.(); }}>
          {it.icon && <Icon name={it.icon} size={16} />} {it.label}
        </button>
      ))}
    </Popover>
  );
}

/** Multi-select filter chip, as in the reference ("Source ▾", "Encrypted 1 ▾"). */
export function FilterChip({ label, options, selected, onChange, single, searchable }: { label: string; options: (string | { value: string; label: string; count?: number })[]; selected: string[]; onChange: (v: string[]) => void; single?: boolean; searchable?: boolean }) {
  const [q, setQ] = useState("");
  const opts = options.map((o) => (typeof o === "string" ? { value: o, label: o } : o)) as { value: string; label: string; count?: number }[];
  const shown = q ? opts.filter((o) => o.label.toLowerCase().includes(q.toLowerCase())) : opts;
  return (
    <Popover width={240} trigger={({ toggle }) => (
      <button className={cx("fchip", selected.length > 0 && "active")} onClick={toggle}>
        {label}
        {selected.length > 0 && <span className="chip-count">{selected.length}</span>}
        <Icon name="chevronDown" size={14} />
      </button>
    )}>
      {(close) => (
        <>
          {(searchable || opts.length > 8) && <div style={{ padding: 4 }}><input className="input sm" placeholder="Filter…" value={q} onChange={(e) => setQ(e.target.value)} autoFocus /></div>}
          {shown.map((o) => {
            const on = selected.includes(o.value);
            return (
              <button key={o.value} className="menu-item" onClick={() => {
                if (single) { onChange(on ? [] : [o.value]); close(); return; }
                onChange(on ? selected.filter((s) => s !== o.value) : [...selected, o.value]);
              }}>
                {!single && <input type="checkbox" className="checkbox" readOnly checked={on} tabIndex={-1} />}
                <span className="grow ellipsis">{o.label}</span>
                {o.count !== undefined && <span className="faint small">{o.count}</span>}
                {single && on && <Icon name="check" size={14} />}
              </button>
            );
          })}
          {shown.length === 0 && <div className="muted small" style={{ padding: 10 }}>No options</div>}
          {selected.length > 0 && (<><div className="menu-sep" /><button className="menu-item muted" onClick={() => { onChange([]); close(); }}>Clear</button></>)}
        </>
      )}
    </Popover>
  );
}

/* ------------------------------------------------------------------ table */
export interface Column<T> {
  key: string;
  header: ReactNode;
  render: (row: T) => ReactNode;
  sort?: (row: T) => string | number;
  width?: number | string;
  align?: "left" | "right" | "center";
  hidden?: boolean;
}

/**
 * Data table with sorting, optional row selection and paging.
 * Pass `rowKey`, `columns`, `rows`. `onRowClick` makes rows clickable.
 */
export function DataTable<T>({
  rows, columns, rowKey, onRowClick, selectable, selected, onSelectedChange, pageSize = 25, initialSort, maxHeight, empty, toolbar, dense, footerExtra,
}: {
  rows: T[]; columns: Column<T>[]; rowKey: (r: T) => string; onRowClick?: (r: T) => void;
  selectable?: boolean; selected?: string[]; onSelectedChange?: (ids: string[]) => void;
  pageSize?: number; initialSort?: { key: string; dir: "asc" | "desc" }; maxHeight?: number | string; empty?: ReactNode; toolbar?: ReactNode; dense?: boolean; footerExtra?: ReactNode;
}) {
  const [sort, setSort] = useState(initialSort);
  const [page, setPage] = useState(0);
  const cols = columns.filter((c) => !c.hidden);
  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find((c) => c.key === sort.key);
    if (!col?.sort) return rows;
    const f = col.sort;
    const out = rows.slice().sort((a, b) => {
      const x = f(a), y = f(b);
      return (x < y ? -1 : x > y ? 1 : 0) * (sort.dir === "asc" ? 1 : -1);
    });
    return out;
  }, [rows, sort, columns]);
  const pages = Math.max(1, Math.ceil(sorted.length / pageSize));
  useEffect(() => { if (page >= pages) setPage(0); }, [pages, page]);
  const view = sorted.slice(page * pageSize, page * pageSize + pageSize);
  const sel = new Set(selected ?? []);
  const allOnPage = view.length > 0 && view.every((r) => sel.has(rowKey(r)));
  return (
    <div className="card flat" style={{ overflow: "hidden" }}>
      {toolbar && <div className="tbl-toolbar">{toolbar}</div>}
      <div className="tbl-wrap" style={{ maxHeight }}>
        <table className="tbl" style={dense ? { fontSize: 12.5 } : undefined}>
          <thead>
            <tr>
              {selectable && (
                <th className="w-check"><input type="checkbox" className="checkbox" aria-label="Select page" checked={allOnPage} onChange={() => {
                  const ids = view.map(rowKey);
                  onSelectedChange?.(allOnPage ? (selected ?? []).filter((s) => !ids.includes(s)) : [...new Set([...(selected ?? []), ...ids])]);
                }} /></th>
              )}
              {cols.map((c) => (
                <th key={c.key} className={cx(c.sort && "sortable")} style={{ width: c.width, textAlign: c.align }}
                  onClick={() => c.sort && setSort((s) => (s?.key === c.key ? { key: c.key, dir: s.dir === "asc" ? "desc" : "asc" } : { key: c.key, dir: "desc" }))}>
                  <span className="row" style={{ gap: 4, justifyContent: c.align === "right" ? "flex-end" : undefined }}>
                    {c.header}
                    {c.sort && <Icon name={sort?.key === c.key ? (sort.dir === "asc" ? "chevronUp" : "chevronDown") : "sort"} size={12} style={{ opacity: sort?.key === c.key ? 1 : 0.4 }} />}
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {view.map((r) => {
              const k = rowKey(r);
              return (
                <tr key={k} className={cx(onRowClick && "clickable", sel.has(k) && "selected")} onClick={() => onRowClick?.(r)}>
                  {selectable && (
                    <td className="w-check" onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" className="checkbox" aria-label="Select row" checked={sel.has(k)} onChange={() => onSelectedChange?.(sel.has(k) ? (selected ?? []).filter((s) => s !== k) : [...(selected ?? []), k])} />
                    </td>
                  )}
                  {cols.map((c) => <td key={c.key} style={{ textAlign: c.align, padding: dense ? "7px 12px" : undefined }}>{c.render(r)}</td>)}
                </tr>
              );
            })}
          </tbody>
        </table>
        {rows.length === 0 && (empty ?? <EmptyState title="Nothing matches" body="Try removing a filter or changing the search." />)}
      </div>
      <div className="tbl-foot">
        <span>{sorted.length === 0 ? "0" : `${page * pageSize + 1}–${Math.min(sorted.length, (page + 1) * pageSize)}`} of {sorted.length.toLocaleString()}</span>
        {selectable && (selected?.length ?? 0) > 0 && <span>· {selected!.length} selected</span>}
        {footerExtra}
        <div className="spacer" />
        <span>Page {page + 1} of {pages}</span>
        <button className="icon-btn sm" disabled={page === 0} onClick={() => setPage(0)} aria-label="First page"><Icon name="chevronsLeft" size={14} /></button>
        <button className="icon-btn sm" disabled={page === 0} onClick={() => setPage(page - 1)} aria-label="Previous page"><Icon name="chevronLeft" size={14} /></button>
        <button className="icon-btn sm" disabled={page >= pages - 1} onClick={() => setPage(page + 1)} aria-label="Next page"><Icon name="chevronRight" size={14} /></button>
        <button className="icon-btn sm" disabled={page >= pages - 1} onClick={() => setPage(pages - 1)} aria-label="Last page"><Icon name="chevronsRight" size={14} /></button>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ toasts */
type ToastItem = { id: number; text: ReactNode; icon?: string };
const ToastCtx = createContext<(text: ReactNode, icon?: string) => void>(() => {});
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const push = useCallback((text: ReactNode, icon = "checkCircle") => {
    const id = Date.now() + Math.random();
    setItems((l) => [...l, { id, text, icon }]);
    setTimeout(() => setItems((l) => l.filter((t) => t.id !== id)), 3200);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      {createPortal(<div className="toasts">{items.map((t) => <div key={t.id} className="toast">{t.icon && <Icon name={t.icon} size={16} />}{t.text}</div>)}</div>, document.body)}
    </ToastCtx.Provider>
  );
}
/** `const toast = useToast(); toast("Saved")` */
export const useToast = () => useContext(ToastCtx);

/* ------------------------------------------------------------------ misc hooks */
export function useLocalState<T>(key: string, initial: T): [T, (v: T) => void] {
  const [v, setV] = useState<T>(() => {
    try { const raw = localStorage.getItem("tsuvm.ui." + key); return raw ? JSON.parse(raw) : initial; } catch { return initial; }
  });
  const set = useCallback((nv: T) => { setV(nv); try { localStorage.setItem("tsuvm.ui." + key, JSON.stringify(nv)); } catch { /* ignore */ } }, [key]);
  return [v, set];
}

/** Element rect that follows resizes - used by the product tour. */
export function useRect(el: Element | null) {
  const [rect, setRect] = useState<DOMRect | null>(null);
  useLayoutEffect(() => {
    if (!el) { setRect(null); return; }
    const update = () => setRect(el.getBoundingClientRect());
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    window.addEventListener("resize", update);
    window.addEventListener("scroll", update, true);
    return () => { ro.disconnect(); window.removeEventListener("resize", update); window.removeEventListener("scroll", update, true); };
  }, [el]);
  return rect;
}

/** Copy text to the clipboard; resolves false where the frame refuses. */
export async function copyText(text: string) {
  try { await navigator.clipboard.writeText(text); return true; } catch { return false; }
}
/** Rows to CSV text (for the Copy as CSV actions - downloads are blocked in the hosted viewer). */
export function toCsv(rows: Record<string, unknown>[]) {
  if (!rows.length) return "";
  const keys = Object.keys(rows[0]);
  const esc = (v: unknown) => { const s = v == null ? "" : String(v); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  return [keys.join(","), ...rows.map((r) => keys.map((k) => esc(r[k])).join(","))].join("\n");
}
