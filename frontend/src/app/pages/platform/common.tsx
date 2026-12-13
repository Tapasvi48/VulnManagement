import { Fragment, useState, type ReactNode } from "react";
import { Popover, cx } from "../../ui/kit";
import { riskPct } from "../../data/core";
import type { ReqStatus } from "../../data/platform";
import { REQ_STATUS_LABEL } from "../../data/platform";
import { Icon } from "../../ui/icons";
import { BrandIcon, hasBrand } from "../../ui/brands";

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

export const SEV_COLOR: Record<string, string> = { Critical: "var(--crit)", High: "var(--high)", Medium: "var(--med)", Low: "var(--low)", Info: "var(--ink-4)" };

export function ReqStatusPill({ status }: { status: ReqStatus }) {
  const icon = status === "pass" ? "check" : status === "fail" ? "x" : status === "unknown" ? "info" : "minus";
  return <span className={cx("pf-status", status)}><Icon name={icon} size={12} stroke={2.4} />{REQ_STATUS_LABEL[status]}</span>;
}

export function Spark({ values, color }: { values: number[]; color?: string }) {
  const max = Math.max(1, ...values);
  return <span className="pf-spark">{values.map((v, i) => <i key={i} style={{ height: `${Math.max(8, (v / max) * 100)}%`, background: color }} />)}</span>;
}

/** Vendor tile: the company icon on a neutral tile when we have one, else a coloured monogram. */
export function Monogram({ name, color, size }: { name: string; color: string; size?: "sm" | "lg" }) {
  if (hasBrand(name)) {
    const px = size === "sm" ? 20 : size === "lg" ? 36 : 28;
    return <span className={cx("pf-mono brand", size)} title={name}><BrandIcon name={name} size={px} title={name} /></span>;
  }
  const m = name.replace(/[^A-Za-z0-9 .]/g, " ").split(/[\s.]+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase();
  return <span className={cx("pf-mono", size)} style={{ background: color }}>{m || name.slice(0, 2)}</span>;
}
/** Vendor / product name with its company icon (falls back to the name alone). */
export function VendorName({ name, size = 16, className }: { name: string; size?: number; className?: string }) {
  return <span className={cx("pf-vname", className)} title={name}><BrandIcon name={name} size={size} /><span className="ellipsis">{name}</span></span>;
}

/**
 * Popover built on the kit Popover: portal + fixed positioning + the shared overlay layer stack,
 * so it is never clipped by a scrolling table or card and always opens above the drawer or modal
 * it was opened from. Clicks inside do not bubble to a clickable row underneath.
 */
export function FloatPopover({ trigger, children, align = "left", width, minWidth }: { trigger: (p: { open: boolean; toggle: () => void }) => ReactNode; children: (close: () => void) => ReactNode; align?: "left" | "right"; width?: number; minWidth?: number }) {
  return (
    <span style={{ display: "inline-flex", minWidth: 0 }} onClick={(e) => e.stopPropagation()}>
      <Popover align={align} width={width} trigger={trigger}>
        {(close) => <div style={{ minWidth: minWidth ? minWidth - 14 : undefined }} onClick={(e) => e.stopPropagation()}>{children(close)}</div>}
      </Popover>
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
  const color = p >= 80 ? "var(--crit)" : p >= 60 ? "var(--high)" : p >= 40 ? "var(--med)" : "var(--low)";
  return <span className="pf-scorebar" title={`${p} out of 100`}><span className="num strong">{p}</span><span className="bar"><i style={{ width: `${p}%`, background: color }} /></span></span>;
}

/** Clickable horizontal bar list for breakdowns (LOB, node type, OEM…). */
export function BarList({ rows, color = "var(--ink)", empty = "Nothing to show", max: maxRows = 8, onPick, suffix, brands }: { rows: { key: string; value: number; sub?: ReactNode }[]; color?: string; empty?: string; max?: number; onPick?: (key: string) => void; suffix?: string; /** show the company icon before each label */ brands?: boolean }) {
  const [all, setAll] = useState(false);
  if (!rows.length) return <div className="muted small" style={{ padding: "8px 0" }}>{empty}</div>;
  const top = Math.max(1, ...rows.map((r) => r.value));
  const shown = all ? rows : rows.slice(0, maxRows);
  return (
    <div className="col" style={{ gap: 2 }}>
      {shown.map((r) => (
        <div key={r.key} className={cx("pf-barrow", onPick && "click")} onClick={onPick ? () => onPick(r.key) : undefined} role={onPick ? "link" : undefined} tabIndex={onPick ? 0 : undefined} onKeyDown={onPick ? (e) => e.key === "Enter" && onPick(r.key) : undefined}>
          {brands && hasBrand(r.key) ? <span className="lbl pf-vname" title={r.key}><BrandIcon name={r.key} size={15} /><span className="ellipsis">{r.key}</span></span> : <span className="lbl ellipsis" title={r.key}>{r.key}</span>}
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

/** A list of data sources (scanners, EDR, clouds…) as company icons followed by their names. */
export function SourceList({ sources, max = 3, maxWidth = 200 }: { sources: string[]; max?: number; maxWidth?: number }) {
  if (!sources.length) return <span className="faint">—</span>;
  return (
    <span className="pf-vname" style={{ maxWidth }} title={sources.join(", ")}>
      <span className="row" style={{ gap: 3, flex: "none" }}>{sources.slice(0, max).map((s) => <BrandIcon key={s} name={s} size={15} title={s} />)}</span>
      <span className="ellipsis muted">{sources.join(", ")}</span>
    </span>
  );
}
