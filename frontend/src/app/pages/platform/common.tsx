import { Fragment, useCallback, useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { cx } from "../../ui/kit";
import { riskPct } from "../../data/core";
import type { ReqStatus } from "../../data/platform";
import { REQ_STATUS_LABEL } from "../../data/platform";
import { Icon } from "../../ui/icons";

const KW = /\b(FIND|WITH|AND|OR|THAT|HAS|AFFECTS|RELATES TO|date\.now)\b/g;
/** Query text with keywords highlighted. */
export function QueryText({ q, style }: { q: string; style?: React.CSSProperties }) {
  const parts: ReactNode[] = [];
  let last = 0;
  for (const m of q.matchAll(KW)) {
    parts.push(q.slice(last, m.index));
    parts.push(<span key={m.index} className="kw">{m[0]}</span>);
    last = (m.index ?? 0) + m[0].length;
  }
  parts.push(q.slice(last));
  return <div className="pf-query" style={style}>{parts.map((p, i) => <Fragment key={i}>{p}</Fragment>)}</div>;
}

export const SEV_COLOR: Record<string, string> = { Critical: "var(--crit)", High: "var(--high)", Medium: "#eab308", Low: "var(--low)", Info: "var(--ink-4)" };

export function ReqStatusPill({ status }: { status: ReqStatus }) {
  const icon = status === "pass" ? "check" : status === "fail" ? "x" : status === "unknown" ? "info" : "minus";
  return <span className={cx("pf-status", status)}><Icon name={icon} size={12} stroke={2.4} />{REQ_STATUS_LABEL[status]}</span>;
}

export function Spark({ values, color }: { values: number[]; color?: string }) {
  const max = Math.max(1, ...values);
  return <span className="pf-spark">{values.map((v, i) => <i key={i} style={{ height: `${Math.max(8, (v / max) * 100)}%`, background: color }} />)}</span>;
}

export function Monogram({ name, color, size }: { name: string; color: string; size?: "sm" | "lg" }) {
  const m = name.replace(/[^A-Za-z0-9 .]/g, " ").split(/[\s.]+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase();
  return <span className={cx("pf-mono", size)} style={{ background: color }}>{m || name.slice(0, 2)}</span>;
}

/**
 * Popover rendered into document.body with fixed positioning, so it is never clipped by a
 * scrolling table, a card with overflow hidden, a drawer or a modal. Flips above the trigger
 * when there is no room below and stays inside the viewport.
 */
export function FloatPopover({ trigger, children, align = "left", width, minWidth }: { trigger: (p: { open: boolean; toggle: () => void }) => ReactNode; children: (close: () => void) => ReactNode; align?: "left" | "right"; width?: number; minWidth?: number }) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top: number; left: number; maxH: number } | null>(null);
  const tRef = useRef<HTMLSpanElement>(null);
  const pRef = useRef<HTMLDivElement>(null);
  const place = useCallback(() => {
    const el = tRef.current; if (!el) return;
    const r = el.getBoundingClientRect();
    const vw = window.innerWidth, vh = window.innerHeight;
    const w = pRef.current?.offsetWidth ?? width ?? 220;
    const h = pRef.current?.scrollHeight ?? 200;
    const below = vh - r.bottom - 10, above = r.top - 10;
    const up = below < Math.min(h, 260) && above > below;
    const maxH = Math.max(120, Math.min(380, up ? above : below));
    const left = Math.max(8, Math.min(align === "right" ? r.right - w : r.left, vw - w - 8));
    const top = up ? Math.max(8, r.top - 6 - Math.min(h, maxH)) : r.bottom + 6;
    setPos({ top, left, maxH });
  }, [align, width]);
  useLayoutEffect(() => { if (open) place(); else setPos(null); }, [open, place]);
  useEffect(() => {
    if (!open) return;
    const down = (e: MouseEvent) => { const t = e.target as Node; if (tRef.current?.contains(t) || pRef.current?.contains(t)) return; setOpen(false); };
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    const reflow = () => place();
    document.addEventListener("mousedown", down); window.addEventListener("keydown", key);
    window.addEventListener("resize", reflow); window.addEventListener("scroll", reflow, true);
    return () => { document.removeEventListener("mousedown", down); window.removeEventListener("keydown", key); window.removeEventListener("resize", reflow); window.removeEventListener("scroll", reflow, true); };
  }, [open, place]);
  const style: CSSProperties = { position: "fixed", top: pos?.top ?? -9999, left: pos?.left ?? -9999, width, minWidth, maxHeight: pos?.maxH, visibility: pos ? "visible" : "hidden" };
  return (
    <span ref={tRef} style={{ display: "inline-flex" }}>
      {trigger({ open, toggle: () => setOpen((o) => !o) })}
      {open && createPortal(
        <div ref={pRef} className="popover pf-float" style={style} onClick={(e) => e.stopPropagation()} onMouseDown={(e) => e.stopPropagation()}>
          {children(() => setOpen(false))}
        </div>, document.body)}
    </span>
  );
}

export interface FloatItem { label: ReactNode; onClick?: () => void; icon?: string; danger?: boolean; sep?: boolean; disabled?: boolean }
function items(list: FloatItem[], close: () => void) {
  return list.map((it, i) => it.sep ? <div key={i} className="menu-sep" /> : (
    <button key={i} className={cx("menu-item", it.danger && "danger")} disabled={it.disabled} onClick={(e) => { e.stopPropagation(); close(); it.onClick?.(); }}>
      {it.icon && <Icon name={it.icon} size={16} />} {it.label}
    </button>
  ));
}
/** Row "more" menu that is safe inside tables and drawers (portal + flip). */
export function RowMenu({ items: list, align = "right", label = "More actions" }: { items: FloatItem[]; align?: "left" | "right"; label?: string }) {
  return (
    <FloatPopover align={align} minWidth={200} trigger={({ toggle, open }) => (
      <button className={cx("icon-btn", open && "on")} aria-label={label} aria-expanded={open} onClick={(e) => { e.stopPropagation(); toggle(); }}><Icon name="more" /></button>
    )}>{(close) => items(list, close)}</FloatPopover>
  );
}
/** A regular button that opens a menu (portal-based, never clipped). */
export function DropButton({ label, icon, items: list, className = "btn", align = "left" }: { label: ReactNode; icon?: string; className?: string; align?: "left" | "right"; items: FloatItem[] }) {
  return (
    <FloatPopover align={align} minWidth={200} trigger={({ toggle }) => <button className={className} onClick={(e) => { e.stopPropagation(); toggle(); }}>{icon && <Icon name={icon} size={16} />}{label}<Icon name="chevronDown" size={14} /></button>}>
      {(close) => items(list, close)}
    </FloatPopover>
  );
}

/** Risk shown out of 100. Accepts the internal 0–1 score. */
export function RiskPill({ risk, compact }: { risk: number; compact?: boolean }) {
  const p = riskPct(risk);
  const lvl = p >= 80 ? "crit" : p >= 60 ? "high" : p >= 40 ? "med" : "low";
  return <span className={cx("pf-risk", lvl)} title={`Risk ${p} out of 100`}><b className="num">{p}</b>{!compact && <span>/100</span>}</span>;
}
/** 0–100 score shown with a small bar (used for exposure scores). */
export function ScoreBar({ value }: { value: number }) {
  const p = Math.max(0, Math.min(100, Math.round(value)));
  const color = p >= 80 ? "var(--crit)" : p >= 60 ? "var(--high)" : p >= 40 ? "#eab308" : "var(--low)";
  return <span className="pf-scorebar" title={`${p} out of 100`}><span className="num strong">{p}</span><span className="bar"><i style={{ width: `${p}%`, background: color }} /></span></span>;
}

/** Clickable horizontal bar list for breakdowns (LOB, node type, OEM…). */
export function BarList({ rows, color = "var(--ink)", empty = "Nothing to show", max: maxRows = 8, onPick, suffix }: { rows: { key: string; value: number; sub?: ReactNode }[]; color?: string; empty?: string; max?: number; onPick?: (key: string) => void; suffix?: string }) {
  const [all, setAll] = useState(false);
  if (!rows.length) return <div className="muted small" style={{ padding: "8px 0" }}>{empty}</div>;
  const top = Math.max(1, ...rows.map((r) => r.value));
  const shown = all ? rows : rows.slice(0, maxRows);
  return (
    <div className="col" style={{ gap: 2 }}>
      {shown.map((r) => (
        <div key={r.key} className={cx("pf-barrow", onPick && "click")} onClick={onPick ? () => onPick(r.key) : undefined} role={onPick ? "link" : undefined} tabIndex={onPick ? 0 : undefined} onKeyDown={onPick ? (e) => e.key === "Enter" && onPick(r.key) : undefined}>
          <span className="lbl ellipsis" title={r.key}>{r.key}</span>
          <span className="track"><i style={{ width: `${(r.value / top) * 100}%`, background: color }} /></span>
          <span className="val num">{r.value.toLocaleString()}{suffix}</span>
          {r.sub !== undefined && <span className="sub xs muted">{r.sub}</span>}
        </div>
      ))}
      {rows.length > maxRows && <button className="btn sm ghost" style={{ alignSelf: "flex-start", marginTop: 4 }} onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${rows.length}`}</button>}
    </div>
  );
}

/** Recharts tooltip styling that follows the light/dark tokens. */
export const TT = {
  contentStyle: { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 10, boxShadow: "var(--shadow-lg)", color: "var(--ink)", fontSize: 12 },
  itemStyle: { color: "var(--ink)" },
  labelStyle: { color: "var(--ink-3)", marginBottom: 2 },
  wrapperStyle: { outline: "none", zIndex: 5 },
} as const;
