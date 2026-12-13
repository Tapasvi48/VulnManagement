/** Shared pieces of the line-of-business screens: sparkline, mix bar, risk pill, comparison views, owner dialog. */
import { useMemo, useState, type CSSProperties, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { lobsSlice, logActivity, personName, type Lob, type Severity } from "../../../data/core";
import { isLiveMode } from "../../../data/store";
import * as liveApi from "../../../live/api";
import { loadLobs } from "../../../live/sync";
import { Icon } from "../../../ui/icons";
import { Avatar, EmptyState, Field, Modal, Popover, Seg, Select, useToast } from "../../../ui/kit";
import { riskBand, severityMatrix, SEVS, useOwnerOptions, type LobStats, type MatrixRow } from "./model";

export const SEV_VAR: Record<Severity, string> = { Critical: "var(--crit)", High: "var(--high)", Medium: "var(--med)", Low: "var(--low)" };
/** The LOB's own colour, always toned down: used as a small accent only, never as a band. */
export const lobVar = (color?: string) => ({ ["--lob" as string]: color || "var(--ink-4)" }) as CSSProperties;

export function LobMark({ lob, size = 34 }: { lob: Pick<Lob, "color" | "name">; size?: number }) {
  return <span className="lob-mark" style={{ ...lobVar(lob.color), width: size, height: size }} aria-hidden><Icon name="building" size={Math.round(size * 0.5)} /></span>;
}
export function LobDot({ color }: { color?: string }) { return <span className="lob-dot" style={lobVar(color)} aria-hidden />; }

/** Risk out of 100 with its band (Critical 80+, High 60+, Moderate 40+, Low). */
export function RiskPill({ value, size = "md" }: { value: number; size?: "md" | "lg" }) {
  const b = riskBand(value);
  return (
    <span className={`lob-risk ${size} tone-${b.tone}`} title={`Risk ${value} out of 100 (${b.label.toLowerCase()}): mean live risk of the ten riskiest open vulnerabilities`}>
      <span className="lob-risk-val mono">{value}</span><span className="lob-risk-of">/100</span><span className="lob-risk-band">{b.label}</span>
    </span>
  );
}

/** Tiny line + area chart of a series (oldest first). */
export function Spark({ values, width = 120, height = 32, color = "var(--ink-3)", label }: { values: number[]; width?: number; height?: number; color?: string; label?: string }) {
  if (values.length < 2) return <span className="faint xs">No history</span>;
  const max = Math.max(...values), min = Math.min(...values);
  const span = max - min || 1;
  const x = (i: number) => (i / (values.length - 1)) * (width - 2) + 1;
  const y = (v: number) => height - 3 - ((v - min) / span) * (height - 6);
  const line = values.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
  const area = `${line} L${x(values.length - 1).toFixed(1)},${height} L${x(0).toFixed(1)},${height} Z`;
  return (
    <svg className="lob-spark" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={label ?? `Trend from ${values[0]} to ${values[values.length - 1]}`} preserveAspectRatio="none">
      <path d={area} style={{ fill: color, opacity: 0.1 }} />
      <path d={line} style={{ fill: "none", stroke: color, strokeWidth: 1.6, strokeLinejoin: "round", strokeLinecap: "round" }} />
      <circle cx={x(values.length - 1)} cy={y(values[values.length - 1])} r={2.4} style={{ fill: color }} />
    </svg>
  );
}
/** "+12 this month" / "−4 this month" in the right tone (more open work is worse). */
export function Delta({ value, suffix = "vs last month" }: { value: number; suffix?: string }) {
  if (!value) return <span className="faint xs">No change {suffix}</span>;
  return <span className={`xs lob-delta ${value > 0 ? "up" : "down"}`}>{value > 0 ? "▲" : "▼"} {Math.abs(value).toLocaleString()} <span className="faint">{suffix}</span></span>;
}

/** Proportional bar of a mix (node types, OEMs) with a short legend. */
const MIX_SHADES = ["var(--ink-2)", "var(--ink-3)", "var(--ink-4)", "color-mix(in srgb, var(--ink-4) 55%, var(--surface-3))", "var(--surface-3)"];
export function MixBar({ items, max = 4, legend = true, unit = "devices" }: { items: [string, number][]; max?: number; legend?: boolean; unit?: string }) {
  const total = items.reduce((s, [, n]) => s + n, 0);
  if (!total) return <span className="faint xs">No devices yet</span>;
  const head = items.slice(0, max);
  const rest = items.slice(max).reduce((s, [, n]) => s + n, 0);
  const parts: [string, number][] = rest ? [...head, [`${items.length - max} more`, rest]] : head;
  return (
    <div className="col" style={{ gap: 6, minWidth: 0 }}>
      <div className="lob-mix" role="img" aria-label={parts.map(([k, n]) => `${k} ${n}`).join(", ")}>
        {parts.map(([k, n], i) => <span key={k} title={`${k}: ${n} ${unit} (${Math.round((n / total) * 100)}%)`} style={{ flex: n, background: MIX_SHADES[Math.min(i, MIX_SHADES.length - 1)] }} />)}
      </div>
      {legend && (
        <div className="lob-mix-legend">
          {parts.map(([k, n], i) => (
            <span key={k} className="row" style={{ gap: 5, minWidth: 0 }} title={`${k}: ${n}`}>
              <span className="lob-sw" style={{ background: MIX_SHADES[Math.min(i, MIX_SHADES.length - 1)] }} />
              <span className="ellipsis">{k}</span><span className="faint mono">{n}</span>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

/** Four-severity stacked bar. */
export function SevBar({ bySev, height = 8 }: { bySev: Record<Severity, number>; height?: number }) {
  const total = SEVS.reduce((s, k) => s + bySev[k], 0);
  if (!total) return <div className="as-sevbar" style={{ height }}><div style={{ flex: 1, background: "var(--surface-3)" }} /></div>;
  return (
    <div className="as-sevbar" style={{ height }} role="img" aria-label={SEVS.map((s) => `${s} ${bySev[s]}`).join(", ")}>
      {SEVS.map((s) => bySev[s] > 0 && <div key={s} title={`${s}: ${bySev[s]}`} style={{ flex: bySev[s], background: SEV_VAR[s] }} />)}
    </div>
  );
}

/* ------------------------------------------------------------------ comparison */
/** Lines of business ranked by risk, with their critical / high counts. */
export function RankedRisk({ stats, onOpen }: { stats: LobStats[]; onOpen: (id: string) => void }) {
  const rows = stats.slice().sort((a, b) => b.risk - a.risk || b.bySev.Critical - a.bySev.Critical);
  if (!rows.length) return <EmptyState icon="building" title="No lines of business" />;
  return (
    <div className="lob-rank" role="list">
      {rows.map((s, i) => {
        const b = riskBand(s.risk);
        return (
          <button key={s.lob.id} type="button" role="listitem" className="lob-rank-row" onClick={() => onOpen(s.lob.id)} title={`Open ${s.lob.name}`}>
            <span className="lob-rank-n mono faint">{i + 1}</span>
            <span className="row lob-rank-name" style={{ gap: 8 }}><LobDot color={s.lob.color} /><span className="ellipsis">{s.lob.name}</span></span>
            <span className="lob-rank-bar"><span className={`tone-${b.tone}`} style={{ width: `${Math.max(2, s.risk)}%` }} /></span>
            <span className="mono strong lob-rank-val">{s.risk}</span>
            <span className="lob-rank-sev xs">
              <span title="Open critical"><span className="lob-sev-dot" style={{ background: SEV_VAR.Critical }} />{s.bySev.Critical}</span>
              <span title="Open high"><span className="lob-sev-dot" style={{ background: SEV_VAR.High }} />{s.bySev.High}</span>
              <span title="SLA breaches" className={s.overdue ? "lob-breach" : "faint"}><Icon name="clock" size={12} />{s.overdue}</span>
            </span>
          </button>
        );
      })}
    </div>
  );
}

/** Heat table: rows (lines of business or node types) × severity, shaded by count within each column. */
export function HeatTable({ stats, lobs, lockLob }: { stats: LobStats[]; lobs: Lob[]; /** One line of business only: node type rows, no controls. */ lockLob?: string }) {
  const nav = useNavigate();
  const [byState, setBy] = useState<"lob" | "nodeType">("nodeType");
  const [scopeState, setScope] = useState<string>("");
  const by = lockLob ? "nodeType" : byState;
  const scope = lockLob ?? scopeState;
  const rows = useMemo(() => severityMatrix(stats, by, scope || undefined), [stats, by, scope]);
  const shown = rows.slice(0, 14);
  const colMax = (k: Severity | "kev" | "overdue") => Math.max(1, ...shown.map((r) => (k === "kev" ? r.kev : k === "overdue" ? r.overdue : r.cells[k])));
  const lobParam = (r: MatrixRow) => (by === "lob" ? r.lobId : scope) ?? "";
  const go = (r: MatrixRow, extra: Record<string, string>) => {
    const p = new URLSearchParams({ status: "unresolved", ...extra });
    const l = lobParam(r); if (l) p.set("lob", l);
    if (by === "nodeType" && r.key !== "Unclassified") p.set("nodeType", r.key);
    nav(`/vulnerabilities?${p.toString()}`);
  };
  const cell = (r: MatrixRow, k: Severity | "kev" | "overdue", value: number, color: string, extra: Record<string, string> | null, title: string) => (
    <td key={k} className="lob-heat-cell">
      <button type="button" disabled={!value || !extra} onClick={() => extra && go(r, extra)} title={title}
        style={{ ["--heat" as string]: color, ["--pct" as string]: `${value ? Math.round(10 + (value / colMax(k)) * 42) : 0}%` }}>
        {value || <span className="faint">0</span>}
      </button>
    </td>
  );
  return (
    <div className="col" style={{ gap: 10, minWidth: 0 }}>
      {!lockLob && <div className="row wrap" style={{ gap: 8 }}>
        <span className="muted small">Rows</span>
        <Seg size="sm" value={by} onChange={(v) => { setBy(v); if (v === "lob") setScope(""); }} options={[{ value: "nodeType", label: "Node type" }, { value: "lob", label: "Line of business" }]} />
        {by === "nodeType" && <Select size="sm" className="as-select" ariaLabel="Line of business" value={scope} onChange={setScope} options={[{ value: "", label: "All lines of business" }, ...lobs.map((l) => ({ value: l.id, label: l.name }))]} style={{ width: 210, maxWidth: "100%" }} />}
        <span className="spacer" />
        <span className="faint xs">Open vulnerabilities; click a cell to open them</span>
      </div>}
      {shown.length ? (
        <div className="lob-heat-wrap">
          <table className="lob-heat">
            <thead><tr><th>{by === "lob" ? "Line of business" : "Node type"}</th>{SEVS.map((s) => <th key={s}>{s}</th>)}<th>KEV</th><th>SLA breached</th><th className="num">Total</th></tr></thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.key}>
                  <th scope="row"><span className="row" style={{ gap: 8, minWidth: 0 }}>{by === "lob" && <LobDot color={r.color} />}<span className="ellipsis" title={r.label}>{r.label}</span></span></th>
                  {SEVS.map((s) => cell(r, s, r.cells[s], SEV_VAR[s], { severity: s.toLowerCase() }, `${r.label}: ${r.cells[s]} open ${s.toLowerCase()}`))}
                  {cell(r, "kev", r.kev, "var(--crit)", { kev: "1" }, `${r.label}: ${r.kev} on the CISA KEV list`)}
                  {cell(r, "overdue", r.overdue, "var(--high)", null, `${r.label}: ${r.overdue} past their SLA`)}
                  <td className="num mono strong">{r.total}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length > shown.length && <div className="faint xs" style={{ padding: "8px 2px 0" }}>{rows.length - shown.length} more node types with fewer findings are not shown.</div>}
        </div>
      ) : <EmptyState icon="checkCircle" title="No open vulnerabilities" body="Nothing to compare yet." />}
    </div>
  );
}

/* ------------------------------------------------------------------ owner */
/** Change the owner of a line of business (live: saved on the backend as owner_email). */
export function AssignOwnerModal({ lob, onClose }: { lob: Lob; onClose: () => void }) {
  const toast = useToast();
  const [owner, setOwner] = useState(lob.owner);
  const [busy, setBusy] = useState(false);
  const options = useOwnerOptions(lob.owner);
  const save = async () => {
    if (owner === lob.owner) { onClose(); return; }
    if (isLiveMode()) {
      setBusy(true);
      try {
        await liveApi.lobs.update(lob.id, { owner_email: owner || null });
        lobsSlice.set((l) => l.map((x) => (x.id === lob.id ? { ...x, owner } : x)));
        void loadLobs();
        toast(`${personName(owner)} now owns ${lob.name}`, "user");
        onClose();
      } catch (e) { toast(`Owner not saved: ${e instanceof Error ? e.message : String(e)}`, "alert"); }
      finally { setBusy(false); }
      return;
    }
    lobsSlice.set((l) => l.map((x) => (x.id === lob.id ? { ...x, owner } : x)));
    logActivity(`made ${personName(owner)} the owner of ${lob.name}`, undefined, `/lobs/${lob.id}`);
    toast(`${personName(owner)} now owns ${lob.name}`, "user");
    onClose();
  };
  return (
    <Modal open onClose={onClose} size="small" title={`Owner of ${lob.name}`}
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={busy || !owner} onClick={() => void save()}>{busy ? "Saving…" : "Assign owner"}</button></>}>
      <div className="col" style={{ gap: 14 }}>
        <div className="row small" style={{ gap: 8 }}><span className="muted">Current owner</span><span className="spacer" />{lob.owner ? <><Avatar name={personName(lob.owner)} size="sm" /><span>{personName(lob.owner)}</span></> : <span className="faint">None</span>}</div>
        <Field label="New owner" hint="The owner is the default assignee and email recipient for this line of business.">
          <Select className="as-select" value={owner} onChange={setOwner} options={options} ariaLabel="Owner" />
        </Field>
      </div>
    </Modal>
  );
}

export function StatCell({ label, value, tone, hint, onClick }: { label: ReactNode; value: ReactNode; tone?: string; hint?: string; onClick?: () => void }) {
  const inner = <><span className="lob-stat-val num" style={tone ? { color: tone } : undefined}>{value}</span><span className="lob-stat-lbl">{label}</span></>;
  return onClick
    ? <button type="button" className="lob-stat clickable" title={hint} onClick={(e) => { e.stopPropagation(); onClick(); }}>{inner}</button>
    : <span className="lob-stat" title={hint}>{inner}</span>;
}

/** A button that opens a short list of CSV exports (a labelled button, not the icon-only "more" menu). */
export function ExportMenu({ items, label = "Export CSV" }: { items: { label: ReactNode; icon?: string; onClick: () => void; disabled?: boolean }[]; label?: string }) {
  return (
    <Popover align="right" trigger={({ open, toggle }) => (
      <button type="button" className={`btn sm${open ? " on" : ""}`} onClick={(e) => { e.stopPropagation(); toggle(); }} aria-haspopup="menu" aria-expanded={open}>
        <Icon name="download" size={14} /> {label} <Icon name="chevronDown" size={13} />
      </button>
    )}>
      {(close) => (
        <div role="menu" className="menu-list">
          {items.map((it, i) => (
            <button key={i} type="button" role="menuitem" className="menu-item" disabled={it.disabled} onClick={(e) => { e.stopPropagation(); close(); it.onClick(); }}>
              {it.icon && <Icon name={it.icon} size={16} />} <span className="grow ellipsis">{it.label}</span>
            </button>
          ))}
        </div>
      )}
    </Popover>
  );
}
