/** Shared building blocks for the settings pages (/configure/*). */
import { useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { PageHeader, Popover, Seg, cx } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { people as peopleList } from "../../data/core";

export const SETTINGS_PAGES: Record<string, string> = {
  risk: "Risk configuration", jira: "Jira status mapping", sla: "SLA policy", "sop-rules": "SOP rules", "unified-rules": "Unified rules",
  "node-types": "Node types", ownership: "Org units & alert workflows", contacts: "Contacts", "contact-types": "Contact types",
  "email-templates": "Email templates", "email-log": "Sent mail log", "template-fields": "Template fields", users: "Users & roles", notifications: "Notifications",
  "notification-center": "Notification center", "intel-feeds": "Prioritization sources", "advisory-sources": "Advisory sources",
};

/**
 * Page frame: renders the top-bar header and the in-page title row.
 * `pair` shows the "Jira status mapping | Risk configuration" switcher from the reference.
 */
export function SettingsFrame({ id, title, sub, actions, children, pair, wide }: { id: string; title: ReactNode; sub?: ReactNode; actions?: ReactNode; children: ReactNode; pair?: boolean; wide?: boolean }) {
  const nav = useNavigate();
  return (
    <div className="page st-page" style={wide ? { maxWidth: 1440 } : undefined}>
      {pair
        ? <PageHeader title="Settings" back={{ label: "Back to Vulnerabilities", to: "/vulnerabilities" }} />
        : <PageHeader title={SETTINGS_PAGES[id] ?? "Settings"} crumbs={[{ label: "Settings", to: "/configure/risk" }]} />}
      {pair && (
        <div>
          <Seg value={id === "jira" ? "jira" : "risk"} onChange={(v) => nav(`/configure/${v}`)}
            options={[{ value: "jira", label: "Jira status mapping" }, { value: "risk", label: "Risk configuration" }]} />
        </div>
      )}
      <div className="st-head">
        <div className="grow">
          <h1>{title}</h1>
          {sub && <div className="sub">{sub}</div>}
        </div>
        {actions && <div className="row" style={{ gap: 10, flexWrap: "wrap", justifyContent: "flex-end" }}>{actions}</div>}
      </div>
      {children}
    </div>
  );
}

export function Section({ title, sub, children, right, icon }: { title: ReactNode; sub?: ReactNode; children?: ReactNode; right?: ReactNode; icon?: string }) {
  return (
    <section className="st-sect">
      <div className="row" style={{ alignItems: "flex-start" }}>
        <div className="grow col" style={{ gap: 4 }}>
          <div className="st-sect-title row" style={{ gap: 8 }}>{icon && <Icon name={icon} size={16} />}{title}</div>
          {sub && <div className="st-sub" style={{ fontSize: 14 }}>{sub}</div>}
        </div>
        {right}
      </div>
      {children}
    </section>
  );
}

/** Hover/focus tooltip bubble. */
export function Tip({ text, children }: { text: string; children: ReactNode }) {
  return <span className="st-tip" tabIndex={0} aria-label={text}>{children}<span className="bubble" role="tooltip">{text}</span></span>;
}

const isEmail = (s: string) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s.trim());
const peopleOptions = () => peopleList().map(([name, email]) => ({ value: email as string, label: `${name} · ${email}` }));

/** Single email picker: pick from the directory or type a new address. */
export function EmailPicker({ value, onChange, placeholder = "Select or add an owner", extra = [] }: { value?: string; onChange: (v: string | undefined) => void; placeholder?: string; extra?: string[] }) {
  const [q, setQ] = useState("");
  const opts = [...peopleOptions(), ...extra.filter((e) => !peopleList().some((p) => p[1] === e)).map((e) => ({ value: e, label: e }))];
  const shown = q ? opts.filter((o) => o.label.toLowerCase().includes(q.toLowerCase())) : opts;
  const label = opts.find((o) => o.value === value)?.label ?? value;
  return (
    <Popover width={420} trigger={({ toggle }) => (
      <button type="button" className="btn st-ms" onClick={toggle} style={{ color: value ? "var(--ink)" : undefined, width: "100%" }}>
        <span className="ellipsis">{label || placeholder}</span><Icon name="chevronDown" size={16} />
      </button>
    )}>
      {(close) => (
        <>
          <div style={{ padding: 4 }}>
            <input className="input sm" autoFocus placeholder="Search people or type an email" value={q} onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && isEmail(q)) { onChange(q.trim()); setQ(""); close(); } }} />
          </div>
          {q && isEmail(q) && !opts.some((o) => o.value === q.trim()) && (
            <button className="menu-item" onClick={() => { onChange(q.trim()); setQ(""); close(); }}><Icon name="plus" size={14} /> Add “{q.trim()}”</button>
          )}
          {value && <button className="menu-item muted" onClick={() => { onChange(undefined); close(); }}><Icon name="x" size={14} /> Clear owner</button>}
          {shown.map((o) => (
            <button key={o.value} className="menu-item" onClick={() => { onChange(o.value); setQ(""); close(); }}>
              <span className="grow ellipsis">{o.label}</span>{o.value === value && <Icon name="check" size={14} />}
            </button>
          ))}
          {!shown.length && !isEmail(q) && <div className="muted small" style={{ padding: 10 }}>Type a full email address to add someone new.</div>}
        </>
      )}
    </Popover>
  );
}

/** Multi-value picker with removable chips. Options can be free-typed when `allowCustom`. */
export function MultiPicker({ value, onChange, options, placeholder = "Add…", allowCustom, validate }: { value: string[]; onChange: (v: string[]) => void; options: { value: string; label: string }[]; placeholder?: string; allowCustom?: boolean; validate?: (s: string) => boolean }) {
  const [q, setQ] = useState("");
  const shown = (q ? options.filter((o) => o.label.toLowerCase().includes(q.toLowerCase())) : options);
  const canAdd = allowCustom && q.trim() && !options.some((o) => o.value === q.trim()) && !value.includes(q.trim()) && (!validate || validate(q.trim()));
  const labelOf = (v: string) => options.find((o) => o.value === v)?.label.split(" · ")[0] ?? v;
  return (
    <div className="col" style={{ gap: 8 }}>
      <Popover width={420} trigger={({ toggle }) => (
        <button type="button" className="btn st-ms" onClick={toggle}><span className="ellipsis">{placeholder}</span><Icon name="chevronDown" size={16} /></button>
      )}>
        {() => (
          <>
            <div style={{ padding: 4 }}>
              <input className="input sm" autoFocus placeholder={allowCustom ? "Search or type to add" : "Filter…"} value={q} onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter" && canAdd) { onChange([...value, q.trim()]); setQ(""); } }} />
            </div>
            {canAdd && <button className="menu-item" onClick={() => { onChange([...value, q.trim()]); setQ(""); }}><Icon name="plus" size={14} /> Add “{q.trim()}”</button>}
            {shown.map((o) => {
              const on = value.includes(o.value);
              return (
                <button key={o.value} className="menu-item" onClick={() => onChange(on ? value.filter((x) => x !== o.value) : [...value, o.value])}>
                  <input type="checkbox" className="checkbox" readOnly checked={on} tabIndex={-1} />
                  <span className="grow ellipsis">{o.label}</span>
                </button>
              );
            })}
            {!shown.length && !canAdd && <div className="muted small" style={{ padding: 10 }}>No matches</div>}
          </>
        )}
      </Popover>
      {value.length > 0 && (
        <div className="st-chips">
          {value.map((v) => (
            <span key={v} className="st-chip">{labelOf(v)}<button type="button" aria-label={`Remove ${v}`} onClick={() => onChange(value.filter((x) => x !== v))}><Icon name="x" size={12} /></button></span>
          ))}
        </div>
      )}
    </div>
  );
}
export const peoplePickerOptions = peopleOptions;
export { isEmail };

/** Labelled slider row with a big mono value on the right (as in the reference). */
export function SliderRow({ title, desc, value, children }: { title: ReactNode; desc?: ReactNode; value: ReactNode; children: ReactNode }) {
  return (
    <div className="col" style={{ gap: 10 }}>
      <div className="st-slider-head">
        <div className="grow"><div className="t">{title}</div>{desc && <div className="d">{desc}</div>}</div>
        <div className="st-big">{value}</div>
      </div>
      {children}
    </div>
  );
}

export function WeightPill({ w }: { w: number }) {
  return <span className={cx("st-weight", w > 1.001 ? "up" : w < 0.999 ? "down" : "flat")}>×{w.toFixed(2)}</span>;
}

export const SWATCHES = ["#6d5ce7", "#ea580c", "#0f766e", "#dc2626", "#2563eb", "#db2777", "#16a34a", "#ca8a04", "#475569"];

/** 1–5 criticality picker: five compact squares, the chosen one filled in the level's colour. */
export function LevelPicker({ value, onChange, label = "Criticality", suggested }: { value?: number; onChange: (v: 1 | 2 | 3 | 4 | 5) => void; label?: string; suggested?: number }) {
  return (
    <span className="st-lvl" role="radiogroup" aria-label={label} onClick={(e) => e.stopPropagation()}>
      {([1, 2, 3, 4, 5] as const).map((l) => (
        <button key={l} type="button" role="radio" aria-checked={value === l} title={`Level ${l}${suggested === l && value !== l ? " (suggested)" : ""}`}
          className={cx(`l${l}`, value === l && "on", suggested === l && value !== l && "sugg")} onClick={() => onChange(l)}>{l}</button>
      ))}
    </span>
  );
}

/** Score out of 100 with a slim bar (risk is 0–1 internally). */
export function Score100({ r, w = 70 }: { r: number; w?: number }) {
  const p = Math.round(Math.max(0, Math.min(1, r)) * 100);
  const tone = p >= 80 ? "var(--crit)" : p >= 60 ? "var(--high)" : p >= 40 ? "var(--med)" : "var(--low)";
  return (
    <span className="st-score" title={`Risk ${p} out of 100`}>
      <b>{p}</b><span className="bar" style={{ width: w }}><span style={{ width: `${p}%`, background: tone }} /></span>
    </span>
  );
}

/**
 * Stable row order for editable tables: rows are sorted when the page mounts and when a sort header is
 * clicked, never when a value in a row changes. New rows go to the end, removed rows drop out.
 */
export function useStableSort<T>(rows: T[], id: (r: T) => string, sorters: Record<string, (r: T) => string | number>, initial: { key: string; dir: "asc" | "desc" }) {
  const sortRows = (list: T[], s: { key: string; dir: "asc" | "desc" }) => {
    const f = sorters[s.key];
    if (!f) return list.map(id);
    return list.slice().sort((a, b) => { const x = f(a), y = f(b); return (x < y ? -1 : x > y ? 1 : 0) * (s.dir === "asc" ? 1 : -1); }).map(id);
  };
  const [sort, setSortState] = useState(initial);
  const [order, setOrder] = useState<string[]>(() => sortRows(rows, initial));
  const pos = new Map(order.map((k, i) => [k, i]));
  const indexed = rows.map((r, i) => ({ r, p: pos.get(id(r)) ?? order.length + i }));
  const sorted = indexed.sort((a, b) => a.p - b.p).map((x) => x.r);
  const setSort = (key: string) => {
    const next = { key, dir: (sort.key === key ? (sort.dir === "asc" ? "desc" : "asc") : typeof sorters[key]?.(rows[0]) === "number" ? "desc" : "asc") as "asc" | "desc" };
    setSortState(next);
    setOrder(sortRows(rows, next));
  };
  const resort = () => setOrder(sortRows(rows, sort));
  return { rows: sorted, sort, setSort, resort };
}

/** Clickable column header for useStableSort. */
export function SortHead({ k, label, sort, onSort, align }: { k: string; label: ReactNode; sort: { key: string; dir: "asc" | "desc" }; onSort: (k: string) => void; align?: "right" }) {
  const on = sort.key === k;
  return (
    <button type="button" className={cx("st-sorth", on && "on")} style={align === "right" ? { justifyContent: "flex-end", width: "100%" } : undefined} onClick={() => onSort(k)} aria-sort={on ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}>
      {label}<Icon name={on ? (sort.dir === "asc" ? "chevronUp" : "chevronDown") : "sort"} size={12} />
    </button>
  );
}
