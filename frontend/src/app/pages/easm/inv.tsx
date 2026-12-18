/**
 * Shared pieces for the inventory pages (Assets, the entity drawer, Screenshots, Discovery, Shadow IT):
 * a small cached GET hook for server routes the collections don't cover, the per-host console context
 * (LOB, EDR, console inventory) the /hosts route returns, KPI tiles, a pager for server-paged lists and
 * the page viewer (screenshot, saved HTML shown safely, live link).
 */
import { useEffect, useMemo, useState, useSyncExternalStore, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { cx, useOverlayLayer, Seg } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { easmFetch, easmFileUrl, isRemote } from "../../live/easm";
import { linkAssets, type EaHost, type AssetLink } from "../../data/easm";
import type { Asset } from "../../data/core";
import { agoShort, dateTime, fmtN } from "./common";
import "./css/inventory.css";

/* ---------------------------------------------------------------- cached GET for server routes */
const cache = new Map<string, { at: number; data: unknown }>();
const bump = new Set<() => void>();
/** Forget cached answers whose path starts with one of these prefixes (after a write). */
export function invalidate(...prefixes: string[]) {
  for (const k of [...cache.keys()]) if (prefixes.some((p) => k.startsWith(p))) cache.delete(k);
  bump.forEach((f) => f());
}
export interface Got<T> { data?: T; loading: boolean; error?: string; reload: () => void }
/** GET an /api/easm route in remote mode (null path or demo mode: nothing is fetched). Answers are cached for `ttl` ms. */
export function useEaGet<T>(path: string | null, ttl = 60_000): Got<T> {
  const [n, setN] = useState(0);
  const [st, setSt] = useState<{ data?: T; loading: boolean; error?: string; path?: string | null }>(() => {
    const c = path ? cache.get(path) : undefined;
    return { data: c?.data as T | undefined, loading: !!path && isRemote() && !c, path };
  });
  useEffect(() => { const f = () => setN((x) => x + 1); bump.add(f); return () => { bump.delete(f); }; }, []);
  useEffect(() => {
    if (!path || !isRemote()) { setSt({ loading: false, path }); return; }
    let live = true;
    const c = cache.get(path);
    if (c && Date.now() - c.at < ttl) { setSt({ data: c.data as T, loading: false, path }); return; }
    setSt((s) => ({ data: s.path === path ? s.data : (c?.data as T | undefined), loading: true, path }));
    void easmFetch<T>(path, { background: true }).then((r) => {
      if (!live) return;
      if (r.ok) cache.set(path, { at: Date.now(), data: r.data });
      setSt({ data: r.ok ? r.data : (c?.data as T | undefined), loading: false, error: r.ok ? undefined : r.error, path });
    });
    return () => { live = false; };
  }, [path, n, ttl]);
  return { data: st.data, loading: st.loading, error: st.error, reload: () => { if (path) cache.delete(path); setN((x) => x + 1); } };
}

/* ---------------------------------------------------------------- server shapes used by the inventory pages */
/** What the console knows about an IP (from /hosts, /web, /host/{ip}: `asset`). */
export interface SrvConsoleAsset {
  ip?: string; name?: string; lobs?: string; msps?: string; edr_status?: string; edr_detail?: string; edr_last_seen?: string | null; exposed?: number; exposure?: string;
  node_type?: string; os?: string; in_inventory?: number; aid?: string | null; crit?: number; high?: number; last_scan?: string | null; owner?: string; oem?: string;
  criticality?: string | number; asset_id?: string; detections?: { total?: number; severe?: number; last_at?: string } | number; spotlight?: number;
}
export interface SrvVt { malicious?: number; suspicious?: number; harmless?: number; undetected?: number; reputation?: number; fetched_at?: string; link?: string }
export interface SrvHostRow { ip: string; attribution?: string | null; tags?: string | null; owner?: string | null; lob?: string | null; asset?: SrvConsoleAsset | null; vt?: SrvVt | null; nessus_status?: string | { status?: string };
  vulns?: number; vulns_critical?: number; vulns_high?: number; new_ports_7d?: number; critical_ports?: number; last_change_at?: string | null; watched?: number; first_seen?: string; risk?: number }
export interface Paged<T> { rows: T[]; total?: number; page?: number; size?: number }

/* ---------------------------------------------------------------- per-host console context */
export interface HostCtx { asset: SrvConsoleAsset | null; vt: SrvVt | null; attribution?: string; nessus?: string; newPorts7d?: number; at: number }
const ctxMap = new Map<string, HostCtx | null>();
const ctxPending = new Set<string>();
let ctxVer = 0;
const ctxSubs = new Set<() => void>();
const ctxState = { loading: false, error: "" as string | undefined };
const ctxEmit = () => { ctxVer++; ctxSubs.forEach((f) => f()); };
let ctxQueue: string[] = [];
let ctxRunning = false;
async function ctxPump() {
  if (ctxRunning) return;
  ctxRunning = true; ctxState.loading = true; ctxState.error = undefined; ctxEmit();
  try {
    while (ctxQueue.length) {
      const chunk = ctxQueue.splice(0, 250);
      const r = await easmFetch<Paged<SrvHostRow>>(`/hosts?ips=${encodeURIComponent(chunk.join(","))}&size=${chunk.length}`, { background: true });
      if (!r.ok) { ctxState.error = r.error; [...chunk, ...ctxQueue].forEach((ip) => { ctxMap.delete(ip); ctxPending.delete(ip); }); ctxQueue = []; break; }
      const got = new Map((r.data?.rows ?? []).map((x) => [x.ip, x]));
      for (const ip of chunk) {
        const x = got.get(ip);
        ctxPending.delete(ip);
        ctxMap.set(ip, x ? { asset: x.asset ?? null, vt: x.vt ?? null, attribution: x.attribution ?? "unverified", nessus: typeof x.nessus_status === "string" ? x.nessus_status : x.nessus_status?.status, newPorts7d: x.new_ports_7d, at: Date.now() } : null);
      }
      ctxEmit();
    }
  } finally { ctxRunning = false; ctxState.loading = false; ctxEmit(); }
}
/** Ask the server for the console context of these IPs (only the ones not fetched yet). */
export function loadHostCtx(ips: string[], force = false) {
  if (!isRemote()) return;
  const want = ips.filter((ip) => !ctxPending.has(ip) && (force || !ctxMap.has(ip)));
  if (!want.length) return;
  want.forEach((ip) => ctxPending.add(ip));
  ctxQueue.push(...want);
  void ctxPump();
}
export function forgetHostCtx(ips: string[]) { loadHostCtx(ips, true); }
/** Console context for hosts (remote mode), loaded in the background in chunks. */
export function useHostCtx(ips: string[] | null) {
  useSyncExternalStore((f) => { ctxSubs.add(f); return () => { ctxSubs.delete(f); }; }, () => ctxVer, () => ctxVer);
  const key = ips ? `${ips.length}:${ips[0] ?? ""}:${ips[ips.length - 1] ?? ""}` : "";
  useEffect(() => { if (ips?.length) loadHostCtx(ips); }, [key]); // eslint-disable-line react-hooks/exhaustive-deps
  const done = ips ? ips.filter((ip) => ctxMap.has(ip) && !ctxPending.has(ip)).length : 0;
  return { get: (ip: string) => ctxMap.get(ip) ?? undefined, loading: ctxState.loading, error: ctxState.error, done, total: ips?.length ?? 0, ver: ctxVer };
}

/** One normalised view of the console context for a host, in either mode. */
export interface ConsoleCtx { inv: "yes" | "no" | "unknown"; edr: string; name?: string; nodeType?: string; os?: string; owner?: string; lobs?: string; crit: number; high: number; detections?: number; lastScan?: string; oem?: string; criticality?: string }
export function consoleCtx(h: EaHost, raw: HostCtx | undefined, demo?: { lob?: string; assets: Asset[] }): ConsoleCtx {
  if (demo) {
    const link: AssetLink = linkAssets(h, demo.lob, demo.assets);
    const a = link.matches[0];
    if (!a) return { inv: "no", edr: "unknown", crit: 0, high: 0 };
    return { inv: "yes", edr: a.edrInstalled ? "installed" : "missing", name: a.displayName, nodeType: a.nodeType, os: a.os, owner: a.owner, crit: 0, high: 0, oem: a.oem, criticality: a.criticality ? `C${a.criticality}` : undefined };
  }
  if (!raw) return { inv: "unknown", edr: "unknown", crit: 0, high: 0 };
  const a = raw.asset;
  if (!a) return { inv: "no", edr: "unknown", crit: 0, high: 0 };
  const det = typeof a.detections === "number" ? a.detections : a.detections?.total;
  return { inv: a.in_inventory === 0 ? "no" : "yes", edr: (a.edr_status || "unknown").toLowerCase(), name: a.name, nodeType: a.node_type || undefined, os: a.os || undefined, owner: a.owner || undefined, lobs: a.lobs || undefined,
    crit: a.crit ?? 0, high: a.high ?? 0, detections: det, lastScan: a.last_scan ?? undefined, oem: a.oem || undefined, criticality: a.criticality ? String(a.criticality) : undefined };
}
export const EDR_LABEL = (s: string) => (s === "installed" ? "EDR installed" : s === "missing" ? "No EDR" : s === "unknown" ? "Unknown" : s.charAt(0).toUpperCase() + s.slice(1));
export function EdrPill({ s }: { s: string }) {
  return <span className={cx("ea-pill", s === "installed" ? "live" : s === "missing" ? "bad" : s === "unknown" ? "" : "demo")}>{EDR_LABEL(s)}</span>;
}
export function InvPill({ s }: { s: ConsoleCtx["inv"] }) {
  return <span className={cx("ea-pill", s === "yes" ? "live" : s === "no" ? "demo" : "")} title={s === "no" ? "The console inventory has no asset with this IP" : undefined}>{s === "yes" ? "In inventory" : s === "no" ? "Not in inventory" : "Checking…"}</span>;
}
export function VtPill({ vt }: { vt?: SrvVt | null }) {
  if (!vt) return <span className="faint small">Not checked</span>;
  const bad = (vt.malicious ?? 0) + (vt.suspicious ?? 0);
  return <span className={cx("ea-pill", bad ? "bad" : "live")} title={`Malicious ${vt.malicious ?? 0} · suspicious ${vt.suspicious ?? 0} · harmless ${vt.harmless ?? 0}${vt.fetched_at ? ` · checked ${agoShort(vt.fetched_at)}` : ""}`}>{bad ? `${bad} vendor${bad === 1 ? "" : "s"} flag it` : "Clean"}</span>;
}

/* ---------------------------------------------------------------- KPI tiles */
export function StatStrip({ children }: { children: ReactNode }) { return <div className="ea-ist-strip">{children}</div>; }
export function Stat({ label, value, sub, tone, icon, onClick, active, title }: { label: ReactNode; value: number | string; sub?: ReactNode; tone?: "crit" | "high" | "good" | "accent"; icon?: string; onClick?: () => void; active?: boolean; title?: string }) {
  const body = (
    <>
      <span className="l">{icon && <Icon name={icon} size={13} />}{label}</span>
      <span className="v">{typeof value === "number" ? fmtN(value) : value}</span>
      {sub !== undefined && <span className="s">{sub}</span>}
    </>
  );
  return onClick
    ? <button className={cx("ea-ist", tone, active && "on")} onClick={onClick} aria-pressed={active} title={title}>{body}</button>
    : <div className={cx("ea-ist", tone)} title={title}>{body}</div>;
}
/** "+3 in 7 days" / "none new this week". */
export function Delta({ n, what = "in 7 days", bad }: { n: number; what?: string; bad?: boolean }) {
  return <span className={n ? (bad ? "up" : "info") : undefined}>{n ? `+${fmtN(n)} ${what}` : `none new ${what === "in 7 days" ? "this week" : what}`}</span>;
}
export const within = (iso: string | undefined, days: number) => !!iso && Date.now() - new Date(iso).getTime() <= days * 86400000;
export function Ago({ at }: { at?: string | null }) { return <span className="small muted" title={at ? dateTime(at) : undefined}>{agoShort(at ?? undefined)}</span>; }

/* ---------------------------------------------------------------- server pager */
export function Pager({ page, size, total, onPage, loading }: { page: number; size: number; total: number; onPage: (p: number) => void; loading?: boolean }) {
  const pages = Math.max(1, Math.ceil(total / size));
  return (
    <div className="tbl-foot">
      <span>{total ? `${fmtN((page - 1) * size + 1)}–${fmtN(Math.min(total, page * size))}` : "0"} of {fmtN(total)}</span>
      {loading && <span className="ea-pulse" aria-label="Loading" />}
      <div className="spacer" />
      <span>Page {page} of {fmtN(pages)}</span>
      <button className="icon-btn sm" disabled={page <= 1} onClick={() => onPage(1)} aria-label="First page"><Icon name="chevronsLeft" size={14} /></button>
      <button className="icon-btn sm" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page"><Icon name="chevronLeft" size={14} /></button>
      <button className="icon-btn sm" disabled={page >= pages} onClick={() => onPage(page + 1)} aria-label="Next page"><Icon name="chevronRight" size={14} /></button>
      <button className="icon-btn sm" disabled={page >= pages} onClick={() => onPage(pages)} aria-label="Last page"><Icon name="chevronsRight" size={14} /></button>
    </div>
  );
}

/* ---------------------------------------------------------------- saved HTML, shown safely */
/** Blocks scripts (sandbox without allow-scripts) and every network load (CSP), so a mirrored page cannot call out. */
const SAFE_HEAD = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:">`;
export function HtmlView({ html, height }: { html: string; height?: number | string }) {
  const [mode, setMode] = useState<"source" | "render">("source");
  const shown = html.length > 600_000 ? html.slice(0, 600_000) + "\n\n… cut at 600 KB" : html;
  return (
    <div className="col" style={{ gap: 8, minHeight: 0, width: "100%" }}>
      <div className="row" style={{ gap: 8 }}>
        <Seg size="sm" value={mode} onChange={setMode} options={[{ value: "source", label: "Source" }, { value: "render", label: "Rendered" }]} />
        <span className="xs muted">{mode === "render" ? "Rendered without scripts and without loading anything from the site." : `${fmtN(html.length)} characters, shown as text.`}</span>
      </div>
      {mode === "source"
        ? <pre className="ea-pre ea-html-src" style={{ maxHeight: height ?? "60vh" }}>{shown}</pre>
        : <iframe className="ea-html-frame" title="Saved page, rendered without scripts" sandbox="" referrerPolicy="no-referrer" srcDoc={SAFE_HEAD + shown} style={{ height: height ?? "60vh" }} />}
    </div>
  );
}
/** The saved HTML of a crawled page (site mirror) or of a web service's landing page (snapshot). */
export function useSavedHtml(src: { htmlUrl?: string | null; snapshot?: { ip: string; port: number } } | null) {
  const path = !src ? null : src.htmlUrl ? `/page-html?url=${encodeURIComponent(src.htmlUrl)}` : src.snapshot ? `/web/snapshot?ip=${encodeURIComponent(src.snapshot.ip)}&port=${src.snapshot.port}` : null;
  const g = useEaGet<unknown>(path, 300_000);
  const html = typeof g.data === "string" ? g.data : g.data !== undefined ? JSON.stringify(g.data, null, 2) : undefined;
  return { html, loading: g.loading, error: g.error, none: !path };
}

/* ---------------------------------------------------------------- page viewer (lightbox) */
export interface ShotItem { url: string; title: string; ip: string; port: number; status?: number | null; file?: string | null; htmlUrl?: string | null; snapshot?: boolean; size?: number | null; server?: string; kind?: string; lastSeen?: string }
export function ShotViewer({ items, index, tab: tab0, onClose, onOpenHost }: { items: ShotItem[]; index: number; tab?: "shot" | "html" | "live"; onClose: () => void; onOpenHost?: (ip: string) => void }) {
  const [i, setI] = useState(Math.max(0, Math.min(index, items.length - 1)));
  const [tab, setTab] = useState<"shot" | "html" | "live">(tab0 ?? "shot");
  const { z } = useOverlayLayer(true, onClose, "modal");
  const it = items[i];
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.target as HTMLElement | null)?.closest?.("input, textarea, select")) return;
      if (e.key === "ArrowLeft") setI((x) => Math.max(0, x - 1));
      else if (e.key === "ArrowRight") setI((x) => Math.min(items.length - 1, x + 1));
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [items.length]);
  const html = useSavedHtml(tab === "html" && it ? { htmlUrl: it.htmlUrl, snapshot: it.snapshot ? { ip: it.ip, port: it.port } : undefined } : null);
  const src = it?.file ? easmFileUrl(`/shots/${encodeURIComponent(it.file)}`) : "";
  const kb = (n?: number | null) => (n == null ? "" : n < 1024 ? `${n} B` : `${Math.round(n / 1024)} KB`);
  if (!it) return null;
  return createPortal(
    <div className="ea-lb" style={z ? { zIndex: z } : undefined} onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }} role="dialog" aria-modal="true" aria-label="Page viewer">
      <div className="ea-lb-panel">
        <div className="ea-lb-head">
          <div className="col minw0 grow" style={{ gap: 2 }}>
            <span className="strong ellipsis">{it.title || "Untitled page"}</span>
            <span className="mono xs muted ellipsis">{it.url}</span>
          </div>
          <span className="small muted">{i + 1} of {fmtN(items.length)}</span>
          <button className="btn sm" disabled={i <= 0} onClick={() => setI(i - 1)} aria-label="Previous page"><Icon name="chevronLeft" size={14} />Prev</button>
          <button className="btn sm" disabled={i >= items.length - 1} onClick={() => setI(i + 1)} aria-label="Next page">Next<Icon name="chevronRight" size={14} /></button>
          <button className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" /></button>
        </div>
        <div className="tabs ea-lb-tabs" role="tablist">
          {([["shot", "Screenshot"], ["html", "Saved HTML"], ["live", "Live page"]] as const).map(([k, l]) => (
            <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{l}</button>
          ))}
        </div>
        <div className={cx("ea-lb-body", tab === "shot" && "center")}>
          {tab === "shot" && (src ? <img src={src} alt={`Screenshot of ${it.url}`} /> : <div className="ea-empty-sm">{isRemote() ? "No screenshot was taken for this page." : "Screenshots are available with the console backend."}</div>)}
          {tab === "html" && (!isRemote() ? <div className="ea-empty-sm">Saved HTML is available with the console backend.</div>
            : html.none ? <div className="ea-empty-sm">No HTML was saved for this page.</div>
            : html.loading && !html.html ? <div className="ea-empty-sm">Loading the HTML this page served…</div>
            : html.error ? <div className="ea-empty-sm">{html.error.replace(/^HTTP \d+ from [^:]+: /, "")}</div>
            : html.html !== undefined ? <HtmlView html={html.html} height="calc(100vh - 290px)" /> : null)}
          {tab === "live" && (
            <div className="col" style={{ gap: 12, padding: 12, alignItems: "flex-start" }}>
              <span className="small">The live page is served by the target. Opening it sends your browser to that address.</span>
              <a className="btn primary" href={it.url} target="_blank" rel="noopener noreferrer"><Icon name="external" size={14} />Open {it.url}</a>
            </div>
          )}
        </div>
        <div className="ea-lb-foot small muted">
          <span>{it.kind ?? (/\/$/.test(it.url) ? "Home page" : "Page")} · {it.ip} port {it.port} · HTTP {it.status || "—"}{it.size ? ` · ${kb(it.size)}` : ""}{it.server ? ` · ${it.server}` : ""}{it.lastSeen ? ` · seen ${agoShort(it.lastSeen)}` : ""}</span>
          <span className="spacer" />
          {onOpenHost && <button className="btn sm ghost" onClick={() => { onClose(); onOpenHost(it.ip); }}><Icon name="cpu" size={13} />Open host</button>}
          <span className="xs faint">Arrow keys move between pages</span>
        </div>
      </div>
    </div>,
    document.body,
  );
}

/* ---------------------------------------------------------------- tiny helpers */
export function useDebounced<T>(v: T, ms = 250): T {
  const [d, setD] = useState(v);
  useEffect(() => { const t = setTimeout(() => setD(v), ms); return () => clearTimeout(t); }, [v, ms]);
  return d;
}
/** Group-by helper that keeps insertion order. */
export function groupBy<T, K>(list: T[], key: (x: T) => K): Map<K, T[]> {
  const m = new Map<K, T[]>();
  for (const x of list) { const k = key(x); const a = m.get(k); if (a) a.push(x); else m.set(k, [x]); }
  return m;
}
export function useIndex<T>(list: T[], key: (x: T) => string) {
  return useMemo(() => groupBy(list, key), [list]); // eslint-disable-line react-hooks/exhaustive-deps
}
export const ipSortKey = (ip: string) => (ip.includes(".") ? ip.split(".").map((x) => x.padStart(3, "0")).join(".") : ip);
export const net24 = (ip: string) => (ip.includes(".") ? `${ip.split(".").slice(0, 3).join(".")}.0/24` : ip);
