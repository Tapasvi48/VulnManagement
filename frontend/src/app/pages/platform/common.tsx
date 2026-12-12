import { Fragment, type ReactNode } from "react";
import { cx, Popover } from "../../ui/kit";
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

/** A regular button that opens a menu (the kit's Menu uses an icon button). */
export function DropButton({ label, icon, items, className = "btn", align = "left" }: { label: ReactNode; icon?: string; className?: string; align?: "left" | "right"; items: { label: ReactNode; onClick: () => void; danger?: boolean; sep?: boolean }[] }) {
  return (
    <Popover align={align} trigger={({ toggle }) => <button className={className} onClick={toggle}>{icon && <Icon name={icon} size={16} />}{label}<Icon name="chevronDown" size={14} /></button>}>
      {(close) => items.map((it, i) => it.sep ? <div key={i} className="menu-sep" /> : (
        <button key={i} className={cx("menu-item", it.danger && "danger")} onClick={() => { close(); it.onClick(); }}>{it.label}</button>
      ))}
    </Popover>
  );
}
