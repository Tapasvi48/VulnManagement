/** Small pieces shared by the risk pages (Exposures, Changes, Alerts, Red team). */
import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { Modal, Field } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { ESelect, fmtN, dateTime, agoShort } from "./common";
import "./css/risk.css";

export interface RkKpi { key: string; label: ReactNode; value: ReactNode; sub?: ReactNode; tone?: string; icon?: string; title?: string }
/** KPI strip. A tile with `onPick` is a button that filters the list below; `active` marks the tile whose filter is on. */
export function RkKpis({ items, active, onPick }: { items: RkKpi[]; active?: string[]; onPick?: (key: string) => void }) {
  return (
    <div className="ea-rk-kpis" style={{ "--n": items.length } as CSSProperties}>
      {items.map((k) => {
        const style = { "--tone": k.tone ?? "transparent", "--tone-text": k.tone && k.tone !== "var(--ink-4)" ? k.tone : undefined } as CSSProperties;
        const body = (<>
          <span className="l">{k.icon && <Icon name={k.icon} size={13} />}{k.label}</span>
          <span className="v">{typeof k.value === "number" ? fmtN(k.value) : k.value}</span>
          {k.sub !== undefined && <span className="s">{k.sub}</span>}
        </>);
        return onPick
          ? <button key={k.key} type="button" className={`ea-rk-kpi ${active?.includes(k.key) ? "on" : ""}`} style={style} title={k.title} aria-pressed={active?.includes(k.key)} onClick={() => onPick(k.key)}>{body}</button>
          : <div key={k.key} className="ea-rk-kpi" style={style} title={k.title}>{body}</div>;
      })}
    </div>
  );
}
/** "+3 in 7 days" style delta (a rise is bad for risk counts unless `goodUp`). */
export function Delta({ n, label = "7d", goodUp }: { n: number; label?: string; goodUp?: boolean }) {
  if (!n) return <span>no change {label}</span>;
  const up = n > 0;
  return <span><span className={up === !goodUp ? "up" : "down"}>{up ? "+" : "−"}{fmtN(Math.abs(n))}</span> {label}</span>;
}

/** Risk score 0-100 with a coloured bar. */
export function RiskBar({ v }: { v: number }) {
  const c = v >= 80 ? "var(--crit)" : v >= 60 ? "var(--high)" : v >= 40 ? "var(--med)" : "var(--low)";
  return <span className="ea-rk-risk" title={`Risk ${v}/100`}><span className="m"><span style={{ width: `${Math.max(0, Math.min(100, v))}%`, background: c }} /></span><span className="v">{v}</span></span>;
}

/** Relative time with the absolute time on hover. */
export function Ago({ iso }: { iso?: string }) {
  return <span className="small muted" title={dateTime(iso)} style={{ whiteSpace: "nowrap" }}>{agoShort(iso)}</span>;
}

/** Runs `fn` every `ms` while `on`; stops on unmount. */
export function useInterval(fn: () => void, ms: number, on: boolean) {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => {
    if (!on) return;
    const t = setInterval(() => ref.current(), ms);
    return () => clearInterval(t);
  }, [ms, on]);
}

/** A triage dialog: pick a state and write a remark (required when `need(state)` is true). */
export function TriageModal<T extends string>({ title, states, initial, need, hint, onSubmit, onClose }: {
  title: string; states: { value: T; label: string }[]; initial: T; need?: (s: T) => boolean; hint?: string;
  onSubmit: (state: T, remark: string) => Promise<boolean | void> | boolean | void; onClose: () => void;
}) {
  const [st, setSt] = useState<T>(initial);
  const [remark, setRemark] = useState("");
  const [busy, setBusy] = useState(false);
  const required = need?.(st) ?? false;
  const bad = required && remark.trim().length < 3;
  const go = async () => {
    setBusy(true);
    const keep = await onSubmit(st, remark.trim());
    setBusy(false);
    if (keep !== false) onClose();
  };
  return (
    <Modal open onClose={onClose} title={title} size="small" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={bad || busy} onClick={() => void go()}>{busy ? "Saving…" : "Save"}</button></>}>
      {states.length > 1 && <Field label="New state"><ESelect value={st} onChange={(v) => setSt(v)} options={states} /></Field>}
      <Field label={required ? "Remark (required)" : "Remark (optional)"} hint={hint}>
        <textarea className="textarea" value={remark} onChange={(e) => setRemark(e.target.value)} maxLength={2000} autoFocus placeholder={required ? "Say why: accepted, a false positive, or handled elsewhere" : ""} />
      </Field>
    </Modal>
  );
}

export const daysSince = (iso?: string) => (iso ? Math.max(0, (Date.now() - new Date(iso).getTime()) / 864e5) : 0);
export const within = (iso: string | undefined, days: number) => !!iso && Date.now() - new Date(iso).getTime() <= days * 864e5;
