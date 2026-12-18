/**
 * Small shared pieces for the External ASM operations pages (scans, scanners, query, reports, integrations, import,
 * settings): a KPI strip, a hook that reads one server route (optionally polled), active-filter chips, and the
 * settings bridge between the server's string settings and the console's typed settings slice.
 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Icon } from "../../ui/icons";
import { SETTINGS, settingsSlice, logEa, type SettingsMap } from "../../data/easm";
import { easmFetch, isRemote } from "../../live/easm";
import { configSaveFailures } from "../../live/easm-config";
import { agoShort, dateTime } from "./common";
import "./css/ops.css";

/* ---------------------------------------------------------------- KPI strip */
export interface OpsStat { key: string; label: ReactNode; value: ReactNode; sub?: ReactNode; tone?: "crit" | "warn" | "good" | "accent"; icon?: string; active?: boolean; onClick?: () => void; title?: string }
export function OpsStats({ items }: { items: OpsStat[] }) {
  return (
    <div className="ea-ostats">
      {items.map((s) => {
        const body = <>
          <span className="h">{s.icon && <Icon name={s.icon} size={13} />}{s.label}</span>
          <span className="v">{s.value}</span>
          {s.sub !== undefined && <span className="s">{s.sub}</span>}
        </>;
        const cls = `ea-ostat ${s.tone ?? ""} ${s.active ? "on" : ""}`;
        return s.onClick
          ? <button key={s.key} type="button" className={cls} onClick={s.onClick} aria-pressed={!!s.active} title={s.title}>{body}</button>
          : <div key={s.key} className={cls} title={s.title}>{body}</div>;
      })}
    </div>
  );
}

/* ---------------------------------------------------------------- active-filter chips */
export function FilterChips({ chips, onClear }: { chips: { key: string; label: ReactNode; clear: () => void }[]; onClear: () => void }) {
  if (!chips.length) return null;
  return (
    <div className="ea-chips-row">
      {chips.map((c) => <span key={c.key} className="ea-fchip">{c.label}<button type="button" aria-label="Remove filter" onClick={c.clear}><Icon name="x" size={11} /></button></span>)}
      <button type="button" className="btn sm ghost" onClick={onClear}>Clear</button>
    </div>
  );
}

/** Relative time with the absolute time on hover. */
export function Ago({ at, prefix }: { at?: string | null; prefix?: string }) {
  if (!at) return <span className="faint">—</span>;
  return <span title={dateTime(at)}>{prefix}{agoShort(at)}</span>;
}

/** Note shown where a feature only exists against the console backend. */
export function BackendOnly({ what }: { what: string }) {
  return <div className="callout info small"><Icon name="info" size={14} /> {what} is available with the console backend. The demo shows sample data only.</div>;
}

/** Where team-shared definitions (queries, lists, workflows, reports…) live: one line, with a warning when the last save of
 *  one of `keys` to the server failed. */
export function SharedNote({ keys, what }: { keys: string[]; what: string }) {
  if (!isRemote()) return <div className="small muted"><Icon name="info" size={12} /> Demo workspace: {what} are kept in this browser only.</div>;
  const bad = configSaveFailures().filter((k) => keys.includes(k));
  return bad.length
    ? <div className="callout warn small"><Icon name="alert" size={14} /> The last change to {what} did not reach the server, so your team does not see it yet. It is retried on your next change.</div>
    : <div className="small muted"><Icon name="users" size={12} /> {cap1(what)} are shared with your team: changes are saved to the server for everyone.</div>;
}
const cap1 = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** Seconds → "1 m 20 s". */
export function fmtSecs(s?: number | null) {
  if (s == null || Number.isNaN(s)) return "—";
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} m ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} m`;
}
export function fmtBytes(n?: number | null) {
  if (n == null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
/** Server timestamps are UTC without a zone ("2026-12-01 10:00:00" or "...T...") — read them as UTC. */
export function srvIso(v?: string | null) {
  if (!v) return "";
  return /[zZ]|[+-]\d\d:?\d\d$/.test(v) ? v : v.replace(" ", "T") + "Z";
}

/* ---------------------------------------------------------------- one server route */
export interface SrvState<T> { data?: T; error?: string; loading: boolean; at?: string; reload: () => Promise<void> }
/**
 * Reads `path` from the EASM API (remote mode only; `null` skips). With `poll` (ms) it re-reads on an interval while the
 * page is visible, in the background (no loading bar). Stale answers from an older path are dropped.
 */
export function useSrv<T>(path: string | null, opts: { poll?: number } = {}): SrvState<T> {
  const [st, setSt] = useState<{ data?: T; error?: string; loading: boolean; at?: string }>({ loading: !!path });
  const cur = useRef(path);
  cur.current = path;
  const load = useCallback(async (background = false) => {
    if (!path) return;
    if (!background) setSt((s) => ({ ...s, loading: true }));
    const r = await easmFetch<T>(path, { background });
    if (cur.current !== path) return;
    setSt((s) => (r.ok ? { data: r.data, loading: false, at: new Date().toISOString() } : { data: s.data, error: r.error ?? "Request failed", loading: false, at: s.at }));
  }, [path]);
  const shownPath = useRef<string | null>(path);
  useEffect(() => {
    if (!path) { shownPath.current = null; setSt({ loading: false }); return; }
    if (shownPath.current !== path) { shownPath.current = path; setSt({ loading: true }); }   // another resource: drop the old answer
    void load();
    if (!opts.poll) return;
    const t = setInterval(() => { if (typeof document === "undefined" || document.visibilityState !== "hidden") void load(true); }, opts.poll);
    return () => clearInterval(t);
  }, [path, opts.poll, load]);
  return { ...st, reload: () => load() };
}

/* ---------------------------------------------------------------- settings bridge */
export const SECRET_MASK = "********";
/** Server settings (all strings) → the typed console settings slice. `auto_scan` mirrors the server's auto_scan_minutes switch. */
export function applyServerSettings(srv: Record<string, unknown>) {
  const out: SettingsMap = {};
  for (const d of SETTINGS) {
    const key = d.key === "auto_scan" ? "auto_scan_minutes" : d.key;
    if (!(key in srv)) continue;
    const raw = srv[key];
    const s = raw == null ? "" : String(raw);
    if (d.type === "bool") out[d.key] = d.key === "auto_scan" ? Number(s) > 0 : s === "1" || s.toLowerCase() === "true";
    else if (d.type === "number") out[d.key] = s === "" || Number.isNaN(Number(s)) ? d.def : Number(s);
    else if (d.type === "secret") out[d.key] = s === SECRET_MASK ? "(set)" : s ? "(set)" : "";
    else out[d.key] = s;
  }
  // keys the page uses that are not in SETTINGS (deep profiles, default scanner, integration switches)
  for (const k of ["nessus_policy", "openvas_config", "default_scanner_id", "deep_scan_engine", "siem_webhook_enabled", "ticket_auto_system", "export_format", "auto_scan_minutes"]) {
    if (k in srv && !(k in out)) out[k] = srv[k] == null ? "" : String(srv[k]);
  }
  settingsSlice.set((s) => ({ ...s, ...out }));
}
let loadedOnce = false;
/** Loads GET /settings once per session in remote mode (call again with force to refresh). */
export async function loadServerSettings(force = false) {
  if (!isRemote() || (loadedOnce && !force)) return { ok: true };
  const r = await easmFetch<Record<string, unknown>>("/settings", { background: true });
  if (r.ok && r.data) { applyServerSettings(r.data); loadedOnce = true; }
  return r;
}
export function useServerSettings() {
  useEffect(() => { void loadServerSettings(); }, []);
  return settingsSlice.use();
}
/** Saves settings. In remote mode the server validates and answers with the stored values, which replace the slice. */
export async function saveServerSettings(changes: Record<string, string | number | boolean>): Promise<{ ok: boolean; message: string }> {
  if (isRemote()) {
    const body: Record<string, string> = {};
    for (const [k, v] of Object.entries(changes)) {
      const key = k === "auto_scan" ? "auto_scan_minutes" : k;
      if (v === "(set)") continue;          // unchanged secret marker
      body[key] = typeof v === "boolean" ? (v ? "1" : "0") : String(v);
    }
    const r = await easmFetch<Record<string, unknown>>("/settings", { method: "PUT", body });
    if (!r.ok) return { ok: false, message: r.error ?? "Save failed" };
    if (r.data) applyServerSettings(r.data);
    logEa("Changed settings", Object.keys(changes).join(", "));
    return { ok: true, message: "Settings saved" };
  }
  settingsSlice.set((s) => ({ ...s, ...changes }));
  logEa("Changed settings", Object.keys(changes).join(", "));
  return { ok: true, message: "Settings saved" };
}
