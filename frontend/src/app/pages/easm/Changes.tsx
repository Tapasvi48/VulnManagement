/**
 * Changes: one stream of alerts and baseline changes, grouped by day.
 * Remote: GET /events (paged, up to CAP rows), GET /events/{id} for the drawer, POST /events/{id}/state (resolve / reopen,
 * a remark is required to close), PUT /alerts/{id} (acknowledge), POST /baseline/accept.
 * Demo: built from the changes and alerts collections.
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, SearchInput, ConfirmDialog, Drawer, Seg, FilterChip, PageLoading, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { personName } from "../../data/core";
import { baselineSlice, changesSlice, SEV_RANK, SEVS, type ChangeKind, type EaSev } from "../../data/easm";
import { isRemote, easmFetch, reloadRemote } from "../../live/easm";
import { useColl, useEaMode } from "./store";
import { EaFrame } from "./frame";
import { Sev, CopyMenu, ChipX, agoShort, dateShort, dateTime, openHost, BarList, SEV_COLOR, fmtN, cap } from "./common";
import { acceptBaseline, setAlertStatus } from "./actions";
import { SeriesChart } from "../insights/widgets";
import { RkKpis, TriageModal, Ago, within } from "./riskkit";

export const KIND: Record<ChangeKind, { label: string; icon: string; tone: string }> = {
  new_port: { label: "New open port", icon: "plus", tone: "var(--high)" },
  closed_port: { label: "Port closed", icon: "minus", tone: "var(--low)" },
  service_change: { label: "Service / version changed", icon: "refresh", tone: "var(--med)" },
  new_host: { label: "New host", icon: "server", tone: "var(--info)" },
  host_down: { label: "Host went offline", icon: "x", tone: "var(--ink-3)" },
  new_vuln: { label: "New finding", icon: "bug", tone: "var(--crit)" },
  fixed_vuln: { label: "Finding fixed", icon: "check", tone: "var(--low)" },
  cert_expiry: { label: "Certificate expiring", icon: "lock", tone: "var(--high)" },
  new_subdomain: { label: "New sub-domain", icon: "globe", tone: "var(--info)" },
  new_cert: { label: "New certificate", icon: "key", tone: "var(--info)" },
};
/** Label / icon / tone for any server kind, including ones the console has no entry for. */
export function kindMeta(kind: string): { label: string; icon: string; tone: string } {
  const k = (kind || "").toLowerCase();
  if (k in KIND) return KIND[k as ChangeKind];
  if (k.includes("takeover")) return { label: "Sub-domain takeover", icon: "flag", tone: "var(--crit)" };
  if (k.includes("reopen")) return { label: "Finding reopened", icon: "bug", tone: "var(--crit)" };
  if (k.includes("vuln") || k.includes("kev")) return { label: "Finding change", icon: "bug", tone: "var(--crit)" };
  if (k.includes("back_up") || k.includes("online")) return { label: "Host back online", icon: "server", tone: "var(--info)" };
  if (k.includes("down") || k.includes("offline") || k.includes("unreach")) return KIND.host_down;
  if (k.includes("clos")) return KIND.closed_port;
  if (k.includes("port")) return KIND.new_port;
  if (k.includes("cert")) return KIND.cert_expiry;
  if (k.includes("dns") || k.includes("sub")) return { label: "DNS change", icon: "globe", tone: "var(--info)" };
  return { label: cap(k.replace(/_/g, " ") || "change"), icon: "activity", tone: "var(--ink-3)" };
}
/** Same grouping the server uses for its event type, so demo mode reads the same. */
export function eventType(kind: string) {
  const k = (kind || "").toLowerCase();
  if (k.startsWith("new_vuln")) return "Network Vulnerability";
  if (k.includes("takeover")) return "Subdomain Takeover";
  if (k.includes("host_down") || k.includes("offline") || k.includes("unreachable")) return "Host Unreachable";
  if (k.includes("back_up") || k.includes("new_host")) return "Host Reachability";
  if (k.includes("subdomain")) return "New Asset";
  if (k.includes("cert")) return "Certificate";
  if (k.includes("port")) return "New Exposure";
  return "Configuration Change";
}

type EvStatus = "open" | "ack" | "closed";
interface Delivery { channel: string; status: string; detail?: string }
interface Ev {
  id: string; src: "alert" | "change"; at: string; updated_at?: string; kind: string; title: string; detail: string; severity: EaSev; ip?: string; asn?: string; port?: number | null;
  status: EvStatus; remark?: string | null; delivery?: Delivery[]; event_type: string; evidence?: string; engines?: string[]; before?: string; after?: string;
}
interface EvList { total: number; rows: Ev[] }
interface EvDetail {
  event: Ev; asset: Record<string, unknown> | null;
  diff: { family: string; subject: string; before: { label: string; value: unknown }[]; after: { label: string; value: unknown }[] } | null;
  provenance: { id: number; kind: string; status: string; tool: string; started_at: string; finished_at?: string; message?: string; asset_scope?: number } | null;
  asset_events: Ev[]; remarks: Ev[];
}
const CAP = 2000;
const PAGE = 200;
const sevOf = (s: unknown): EaSev => ((SEVS as string[]).includes(String(s)) ? (String(s) as EaSev) : "info");
const WINDOWS = [{ value: "1", label: "24 h" }, { value: "7", label: "7 days" }, { value: "30", label: "30 days" }, { value: "0", label: "All" }];
const STATUS_LABEL: Record<string, string> = { open: "Open", ack: "Acknowledged", closed: "Closed", all: "All" };
const normStatus = (s: unknown): EvStatus => (s === "ack" || s === "closed" ? s : "open");

/** The event stream. Remote: GET /events?status=… paged in 200s up to CAP. Demo: alerts plus changes not already alerted. */
function useEvents(status: string) {
  const mode = useEaMode();
  const alerts = useColl("alerts").rows;
  const changes = useColl("changes").rows;
  const [remote, setRemote] = useState<{ rows: Ev[]; total: number; loading: boolean; error?: string }>({ rows: [], total: 0, loading: true });
  const load = useCallback(async () => {
    setRemote((s) => ({ ...s, loading: true, error: undefined }));
    const qs = (page: number) => `/events?size=${PAGE}&page=${page}&status=${status || "any"}`;
    const first = await easmFetch<EvList>(qs(1));
    if (!first.ok || !first.data) { setRemote((s) => ({ ...s, loading: false, error: first.error ?? "Could not load events" })); return; }
    let rows = first.data.rows ?? [];
    const total = first.data.total ?? rows.length;
    const pages = Math.ceil(Math.min(total, CAP) / PAGE);
    if (pages > 1) {
      const rest = await Promise.all(Array.from({ length: pages - 1 }, (_, i) => easmFetch<EvList>(qs(i + 2), { background: true })));
      for (const r of rest) if (r.ok && r.data) rows = rows.concat(r.data.rows ?? []);
    }
    setRemote({ rows: rows.map((r) => ({ ...r, severity: sevOf(r.severity), status: normStatus(r.status), event_type: r.event_type || eventType(r.kind) })), total, loading: false });
  }, [status]);
  useEffect(() => { if (mode === "remote") void load(); }, [mode, load]);
  const demo = useMemo(() => {
    if (mode === "remote") return [] as Ev[];
    const out: Ev[] = alerts.map((a) => ({ id: `A${a.id}`, src: "alert" as const, at: a.at, updated_at: a.ackedAt ?? a.at, kind: a.kind, title: a.title, detail: a.detail, severity: a.severity, ip: a.ip, port: a.port ?? null, status: a.status, remark: a.remark, delivery: a.delivery, event_type: eventType(a.kind), evidence: "active" }));
    const seen = new Set(alerts.map((a) => a.changeId).filter(Boolean));
    for (const c of changes) {
      if (seen.has(c.id)) continue;
      out.push({ id: `C${c.id}`, src: "change", at: c.at, kind: c.kind, title: c.detail, detail: c.detail, severity: c.severity, ip: c.ip, port: c.port ?? null, status: c.acknowledged ? "closed" : "open", event_type: eventType(c.kind), evidence: "active", before: c.before, after: c.after });
    }
    return out.filter((e) => !status || e.status === status);
  }, [mode, alerts, changes, status]);
  if (mode !== "remote") return { rows: demo, total: demo.length, loading: false, error: undefined as string | undefined, reload: () => {}, remote: false };
  return { ...remote, reload: () => void load(), remote: true };
}

export function ChangesPage() {
  const toast = useToast();
  const [sp, setSp] = useSearchParams();
  const hosts = useColl("hosts").rows;
  const baseline = baselineSlice.use();
  const status = sp.get("status") ?? "open";
  const ev = useEvents(status === "all" ? "" : status);
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [sev, setSev] = useState<string[]>(sp.get("sev")?.split(",").filter(Boolean) ?? []);
  const [types, setTypes] = useState<string[]>([]);
  const [kinds, setKinds] = useState<string[]>(sp.get("kind")?.split(",").filter(Boolean) ?? []);
  const [srcs, setSrcs] = useState<string[]>([]);
  const [evid, setEvid] = useState<"" | "active" | "passive">("");
  const [win, setWin] = useState(sp.get("days") ?? "0");
  const [asset, setAsset] = useState(sp.get("asset") ?? "");
  const [sel, setSel] = useState<string[]>([]);
  const [limit, setLimit] = useState(150);
  const [act, setAct] = useState<{ mode: "ack" | "close"; ids: string[] } | null>(null);
  const [open, setOpen] = useState<Ev | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const byIp = useMemo(() => new Map(hosts.map((h) => [h.ip, h])), [hosts]);
  const days = Number(win);
  const aq = asset.trim().toLowerCase();
  const rows = useMemo(() => ev.rows.filter((e) => (!sev.length || sev.includes(e.severity)) && (!types.length || types.includes(e.event_type)) && (!kinds.length || kinds.includes(e.kind))
    && (!srcs.length || (e.engines ?? []).some((t) => srcs.includes(String(t).split("-")[0])))
    && (!evid || (evid === "active" ? e.evidence === "active" : e.evidence !== "active"))
    && (!days || within(e.at, days)) && (!aq || `${e.ip ?? ""} ${e.port ?? ""} ${e.asn ?? ""} ${byIp.get(e.ip ?? "")?.hostname ?? ""}`.toLowerCase().includes(aq))
    && (!q || `${e.title} ${e.detail} ${e.ip ?? ""} ${e.kind} ${e.remark ?? ""}`.toLowerCase().includes(q.toLowerCase())))
    .sort((a, b) => b.at.localeCompare(a.at)), [ev.rows, sev, types, kinds, srcs, evid, days, aq, q, byIp]);
  useEffect(() => { setSel([]); setLimit(150); }, [status, sev, types, kinds, srcs, evid, win, asset, q]);
  const groups = useMemo(() => { const m = new Map<string, Ev[]>(); for (const e of rows.slice(0, limit)) { const d = e.at.slice(0, 10); m.set(d, [...(m.get(d) ?? []), e]); } return [...m.entries()]; }, [rows, limit]);
  const sevN = (s: EaSev) => ev.rows.filter((e) => e.severity === s).length;
  const kpi = { all: ev.rows.length, crit: sevN("critical"), high: sevN("high"), d1: ev.rows.filter((e) => within(e.at, 1)).length, d7: ev.rows.filter((e) => within(e.at, 7)).length, passive: ev.rows.filter((e) => e.evidence && e.evidence !== "active").length };
  const counts = useMemo(() => {
    const t = new Map<string, number>(), k = new Map<string, number>(), s = new Map<string, number>();
    for (const e of ev.rows) {
      t.set(e.event_type, (t.get(e.event_type) ?? 0) + 1);
      k.set(e.kind, (k.get(e.kind) ?? 0) + 1);
      for (const x of new Set((e.engines ?? []).map((v) => String(v).split("-")[0]))) s.set(x, (s.get(x) ?? 0) + 1);
    }
    const sorted = (m: Map<string, number>) => [...m.entries()].sort((a, b) => b[1] - a[1]);
    return { types: sorted(t), kinds: sorted(k), srcs: sorted(s) };
  }, [ev.rows]);
  const timeline = useMemo(() => {
    const span = days && days < 30 ? Math.max(days, 7) : 30;
    const m = new Map<string, Record<EaSev, number>>();
    for (const e of rows) { const d = e.at.slice(0, 10); const c = m.get(d) ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 }; c[e.severity]++; m.set(d, c); }
    return Array.from({ length: span }, (_, i) => { const d = new Date(Date.now() - (span - 1 - i) * 864e5).toISOString().slice(0, 10); return { d: d.slice(5), ...(m.get(d) ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 }) }; });
  }, [rows, days]);

  const setStatus = (s: string) => { const n = new URLSearchParams(sp); if (s === "open") n.delete("status"); else n.set("status", s); setSp(n, { replace: true }); };
  const after = () => { ev.reload(); if (isRemote()) reloadRemote("alerts", "changes"); };
  /** Moves events between open and closed. Remote: POST /events/{id}/state; demo: the alerts / changes collections. */
  const setState = async (ids: string[], st: "open" | "closed", remark: string): Promise<boolean> => {
    if (isRemote()) {
      for (const id of ids) {
        const r = await easmFetch(`/events/${encodeURIComponent(id)}/state`, { method: "POST", body: { state: st, remark } });
        if (!r.ok) { toast(r.error ?? "Update failed", "alert"); after(); return false; }
      }
      return true;
    }
    const aIds = ids.filter((i) => i.startsWith("A")).map((i) => i.slice(1));
    const cIds = new Set(ids.filter((i) => i.startsWith("C")).map((i) => i.slice(1)));
    if (aIds.length) { const r = await setAlertStatus(aIds, st, remark || undefined); if (!r.ok) { toast(r.message, "alert"); return false; } }
    if (cIds.size) changesSlice.set((l) => l.map((c) => (cIds.has(c.id) ? { ...c, acknowledged: st === "closed" } : c)));
    return true;
  };
  /** Acknowledge: an alert moves to acknowledged (remark optional); a baseline change is marked reviewed, which closes it. */
  const doAck = async (ids: string[], remark: string) => {
    const list = ev.rows.filter((e) => ids.includes(e.id) && e.status === "open");
    const alertIds = list.filter((e) => e.src === "alert").map((e) => e.id.slice(1));
    const changeIds = list.filter((e) => e.src === "change").map((e) => e.id);
    if (!list.length) { toast("Only open events can be acknowledged", "info"); return true; }
    if (alertIds.length) { const r = await setAlertStatus(alertIds, "ack", remark || undefined); if (!r.ok) { toast(r.message, "alert"); after(); return false; } }
    if (changeIds.length && !(await setState(changeIds, "closed", remark || "Reviewed"))) return false;
    toast(`${list.length} event(s) acknowledged`, "check");
    setSel([]); setOpen(null); after(); return true;
  };
  const resolve = async (ids: string[], remark: string) => {
    const list = ev.rows.filter((e) => ids.includes(e.id) && e.status !== "closed").map((e) => e.id);
    if (!list.length) { toast("These events are already closed", "info"); return true; }
    if (!(await setState(list, "closed", remark))) return false;
    toast(`${list.length} event(s) resolved`, "check"); setSel([]); setOpen(null); after(); return true;
  };
  const reopen = async (ids: string[]) => {
    const list = ev.rows.filter((e) => ids.includes(e.id) && e.status !== "open").map((e) => e.id);
    if (!list.length) return toast("These events are already open", "info");
    setBusy(true); const ok = await setState(list, "open", ""); setBusy(false);
    if (ok) { toast(`${list.length} event(s) reopened`, "check"); setSel([]); setOpen(null); after(); }
  };

  const anyFilter = !!(sev.length || types.length || kinds.length || srcs.length || evid || win !== "0" || asset || q);
  const clear = () => { setSev([]); setTypes([]); setKinds([]); setSrcs([]); setEvid(""); setWin("0"); setAsset(""); setQ(""); };
  const kpiActive = [sev.length === 1 ? sev[0] : "", win === "1" ? "d1" : win === "7" ? "d7" : "", evid === "passive" ? "passive" : ""].filter(Boolean);
  const openShown = rows.slice(0, limit).filter((e) => e.status === "open");
  const truncated = ev.remote && ev.total > ev.rows.length;
  return (
    <EaFrame wide>
      <PageHeader title="Changes & events" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Changes" }]} actions={<>
        <CopyMenu what="events" rows={() => rows.map((e) => ({ id: e.id, at: e.at, source: e.src, kind: e.kind, type: e.event_type, severity: e.severity, ip: e.ip ?? "", port: e.port ?? "", hostname: byIp.get(e.ip ?? "")?.hostname ?? "", title: e.title, detail: e.detail, status: e.status, remark: e.remark ?? "", evidence: e.evidence ?? "", engines: (e.engines ?? []).join(" ") }))} />
        {ev.remote && <button className="btn" disabled={ev.loading} onClick={() => ev.reload()}><Icon name="refresh" size={14} />{ev.loading ? "Loading…" : "Reload"}</button>}
        <button className="btn primary" onClick={() => setConfirm(true)}><Icon name="checkCircle" size={15} />Accept as baseline</button>
      </>} />
      <RkKpis active={kpiActive} onPick={(k) => {
        if (k === "critical" || k === "high") setSev(sev.length === 1 && sev[0] === k ? [] : [k]);
        else if (k === "d1" || k === "d7") { const w = k === "d1" ? "1" : "7"; setWin(win === w ? "0" : w); }
        else if (k === "passive") setEvid(evid === "passive" ? "" : "passive");
        else if (k === "all") clear();
      }} items={[
        { key: "all", label: `${STATUS_LABEL[status] ?? cap(status)} events`, value: fmtN(kpi.all), sub: truncated ? `${fmtN(ev.total)} on the server` : "alerts and baseline changes" },
        { key: "critical", label: "Critical", value: fmtN(kpi.crit), tone: "var(--crit)" },
        { key: "high", label: "High", value: fmtN(kpi.high), tone: "var(--high)" },
        { key: "d1", label: "Last 24 hours", value: fmtN(kpi.d1), tone: "var(--info)" },
        { key: "d7", label: "Last 7 days", value: fmtN(kpi.d7), tone: "var(--info)" },
        { key: "passive", label: "Passive claims", value: fmtN(kpi.passive), tone: "var(--ink-4)", sub: "not measured by a scan", title: "Changes reported by third-party intelligence and not measured by our own scanners" },
      ]} />
      <div className="ea-grid-2-1">
        <div className="col" style={{ gap: 12, minWidth: 0 }}>
          <div className="card"><div className="card-body col" style={{ gap: 10 }}>
            <div className="ea-rk-bar">
              <Seg size="sm" value={status} onChange={setStatus} options={[{ value: "open", label: "Open" }, { value: "ack", label: "Acknowledged" }, { value: "closed", label: "Closed" }, { value: "all", label: "All" }]} />
              <SearchInput value={q} onChange={setQ} placeholder="Search events" style={{ width: 220 }} />
              <input className="input sm" style={{ width: 170 }} placeholder="Asset, host name or ASN" value={asset} onChange={(e) => setAsset(e.target.value)} aria-label="Filter by asset" />
              <Seg size="sm" value={win} onChange={setWin} options={WINDOWS} />
            </div>
            <div className="ea-rk-bar">
              {SEVS.map((s) => { const n = sevN(s); return <button key={s} className={`ea-rk-sevchip ${sev.includes(s) ? "on" : ""}`} onClick={() => setSev(sev.includes(s) ? sev.filter((x) => x !== s) : [...sev, s])}><span className="status-dot" style={{ background: SEV_COLOR[s] }} />{cap(s)}<span className={`n ${n ? "" : "z"}`}>{fmtN(n)}</span></button>; })}
              <FilterChip label="Type" options={counts.types.map(([t, n]) => ({ value: t, label: t, count: n }))} selected={types} onChange={setTypes} />
              <FilterChip label="Change" searchable options={counts.kinds.map(([k, n]) => ({ value: k, label: kindMeta(k).label, count: n }))} selected={kinds} onChange={setKinds} />
              {counts.srcs.length > 0 && <FilterChip label="Source" searchable options={counts.srcs.map(([k, n]) => ({ value: k, label: k, count: n }))} selected={srcs} onChange={setSrcs} />}
              <FilterChip label="Evidence" single options={[{ value: "active", label: "Measured by our scanners" }, { value: "passive", label: "Passive or unverified" }]} selected={evid ? [evid] : []} onChange={(v) => setEvid((v[0] ?? "") as "" | "active" | "passive")} />
              {anyFilter && <ChipX label="Clear filters" onClear={clear} />}
            </div>
          </div></div>
          {sel.length > 0 && (
            <div className="ea-bulk"><span className="strong">{sel.length} selected</span>
              <button className="btn sm" disabled={busy} onClick={() => setAct({ mode: "ack", ids: sel })}><Icon name="check" size={13} />Acknowledge</button>
              <button className="btn sm" disabled={busy} onClick={() => setAct({ mode: "close", ids: sel })}><Icon name="checkCircle" size={13} />Resolve…</button>
              <button className="btn sm" disabled={busy} onClick={() => void reopen(sel)}><Icon name="reset" size={13} />Reopen</button>
              <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button></div>
          )}
          <div className="row"><span className="small muted">{fmtN(rows.length)} event(s){truncated ? `. The ${fmtN(ev.rows.length)} most severe of ${fmtN(ev.total)} are loaded; pick a narrower status to see the rest.` : ""}</span><span className="spacer" />
            {openShown.length > 0 && <button className="btn sm" onClick={() => setSel(openShown.map((e) => e.id))}><Icon name="checkSquare" size={13} />Select {fmtN(openShown.length)} open shown</button>}
          </div>
          {ev.loading && !ev.rows.length && <div className="card"><PageLoading compact label="Loading events…" /></div>}
          {ev.error && <div className="card"><div className="ea-empty-sm">The events did not load: {ev.error} <button className="btn sm" onClick={() => ev.reload()}>Retry</button></div></div>}
          {!ev.loading && !ev.error && !groups.length && <div className="card"><div className="ea-empty-sm"><Icon name="checkCircle" size={18} /> {ev.rows.length ? "No event matches these filters." : status === "open" ? "Nothing to review. The surface matches the baseline." : "No events in this state."}</div></div>}
          {groups.map(([d, list]) => (
            <div key={d} className="ea-rk-day">
              <div className="ea-rk-day-h">{dateShort(d + "T12:00:00Z")}<span className="faint">· {list.length}</span><span className="spacer" />
                {list.some((e) => e.status === "open") && <button className="btn sm ghost" onClick={() => setSel([...new Set([...sel, ...list.filter((e) => e.status === "open").map((e) => e.id)])])}>Select day</button>}</div>
              <div className="card flat">{list.map((e) => {
                const k = kindMeta(e.kind);
                const h = e.ip ? byIp.get(e.ip) : undefined;
                return (
                  <div key={e.id} className={`ea-rk-ev ${e.status === "closed" ? "closed" : ""}`} onClick={() => setOpen(e)} role="button" tabIndex={0} onKeyDown={(x) => { if (x.key === "Enter") setOpen(e); }}>
                    <span onClick={(x) => x.stopPropagation()}><input type="checkbox" className="checkbox" aria-label="Select event" checked={sel.includes(e.id)} onChange={() => setSel(sel.includes(e.id) ? sel.filter((x) => x !== e.id) : [...sel, e.id])} /></span>
                    <span className="ic" style={{ color: k.tone, background: `color-mix(in srgb, ${k.tone} 14%, transparent)` }} title={k.label}><Icon name={k.icon} size={14} /></span>
                    <div className="minw0">
                      <div className="t1"><span className="ea-rk-tag" style={{ color: k.tone, background: `color-mix(in srgb, ${k.tone} 12%, transparent)` }}>{k.label}</span><span className="ttl" title={e.title}>{e.title || e.detail}</span></div>
                      <div className="t2">
                        {e.ip && (h ? <button className="ea-ipl" onClick={(x) => { x.stopPropagation(); openHost(h.id); }}>{e.ip}{e.port ? `:${e.port}` : ""}</button> : <span className="mono">{e.ip}{e.port ? `:${e.port}` : ""}</span>)}
                        {h?.hostname && <span className="ellipsis" style={{ maxWidth: 200 }}>{h.hostname}</span>}
                        {e.detail && e.detail !== e.title && <span className="d" title={e.detail}>{e.detail}</span>}
                        {(e.before || e.after) && <span className="mono">{e.before || "∅"} → {e.after || "∅"}</span>}
                        {e.evidence && e.evidence !== "active" && <span className="ea-pill info" style={{ height: 18 }} title="Reported by third-party intelligence, not measured by our scanners">{e.evidence}</span>}
                        {e.remark && <span className="remark" title={e.remark}>“{e.remark}”</span>}
                      </div>
                    </div>
                    <div className="rt">
                      {e.src === "alert" && !!e.delivery?.length && <span className="ea-pill" style={{ height: 18 }} title={e.delivery.map((x) => `${x.channel}: ${x.status}`).join("\n")}><Icon name="send" size={11} />{e.delivery.filter((x) => x.status === "sent").length}/{e.delivery.length}</span>}
                      <Sev s={e.severity} />
                      {e.status !== "open" && <span className={`ea-pill ${e.status === "ack" ? "info" : ""}`} style={{ height: 18 }}>{e.status === "ack" ? "acknowledged" : "closed"}</span>}
                      <Ago iso={e.at} />
                      {e.status === "closed"
                        ? <button className="icon-btn sm" title="Reopen" aria-label="Reopen" disabled={busy} onClick={(x) => { x.stopPropagation(); void reopen([e.id]); }}><Icon name="reset" size={14} /></button>
                        : <button className="icon-btn sm" title={e.status === "ack" ? "Resolve" : "Acknowledge"} aria-label={e.status === "ack" ? "Resolve" : "Acknowledge"} onClick={(x) => { x.stopPropagation(); setAct({ mode: e.status === "ack" ? "close" : "ack", ids: [e.id] }); }}><Icon name="check" size={14} /></button>}
                    </div>
                  </div>
                );
              })}</div>
            </div>
          ))}
          {rows.length > limit && <button className="btn" style={{ alignSelf: "center" }} onClick={() => setLimit(limit + 300)}>Show {fmtN(Math.min(300, rows.length - limit))} more</button>}
        </div>
        <div className="col" style={{ gap: 16, minWidth: 0 }}>
          <div className="card"><div className="card-head"><h3>Activity</h3><span className="small muted">events per day by severity</span></div><div className="card-body">
            <SeriesChart data={timeline} xKey="d" stacked height={170} legend={false} series={SEVS.map((s) => ({ key: s, label: cap(s), color: SEV_COLOR[s], as: "bar" as const }))} />
          </div></div>
          <div className="card"><div className="card-body col" style={{ gap: 8 }}>
            <div className="row"><Icon name="flag" size={16} /><b>Baseline</b></div>
            <div className="small" style={{ color: "var(--ink-2)" }}>Accepted {agoShort(baseline.at)} ({dateShort(baseline.at)}){baseline.by ? ` by ${personName(baseline.by)}` : ""}. Drift is everything that differs from it: new ports, new services, version changes, new hosts and new findings.</div>
          </div></div>
          <div className="card"><div className="card-head"><h3>By type</h3></div><div className="card-body">
            <BarList rows={counts.types.map(([t, n]) => ({ label: t, value: n, color: "var(--info)", onClick: () => setTypes(types.length === 1 && types[0] === t ? [] : [t]) }))} />
          </div></div>
          <div className="card"><div className="card-head"><h3>Riskiest open events</h3></div><div className="card-body" style={{ paddingTop: 0 }}>
            <div className="ea-list">{ev.rows.filter((e) => e.status === "open").sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || b.at.localeCompare(a.at)).slice(0, 6).map((e) => (
              <div key={e.id} className="ea-li" onClick={() => setOpen(e)}><span className="status-dot" style={{ background: SEV_COLOR[e.severity] }} /><div className="main"><div className="t1">{e.title || e.detail}</div><div className="t2">{e.ip ?? "—"} · {agoShort(e.at)}</div></div></div>
            ))}{!ev.rows.some((e) => e.status === "open") && <div className="ea-empty-sm">No open events.</div>}</div>
          </div></div>
        </div>
      </div>
      {act && (
        <TriageModal<"x"> title={act.mode === "ack" ? `Acknowledge ${act.ids.length} event(s)` : `Resolve ${act.ids.length} event(s)`} states={[]} initial="x" need={() => act.mode === "close"}
          hint={act.mode === "ack" ? "Alerts move to acknowledged. A baseline change is marked reviewed. The remark is kept in the triage history." : "Say why it is closed: expected, a false positive, or handled elsewhere. The remark is kept in the triage history."}
          onSubmit={(_s, remark) => (act.mode === "ack" ? doAck(act.ids, remark) : resolve(act.ids, remark))} onClose={() => setAct(null)} />
      )}
      {open && <EventDrawer ev={open} hostId={open.ip ? byIp.get(open.ip)?.id : undefined} busy={busy} onClose={() => setOpen(null)} onAck={() => setAct({ mode: "ack", ids: [open.id] })} onResolve={() => setAct({ mode: "close", ids: [open.id] })} onReopen={() => void reopen([open.id])} />}
      <ConfirmDialog open={confirm} title="Accept current state as the baseline?" confirmLabel="Accept baseline" onClose={() => setConfirm(false)}
        body="Every open port, service and finding seen now becomes known-good and unreviewed changes are marked reviewed. Future scans only report differences from this point. Findings stay open: accepting the baseline does not accept their risk."
        onConfirm={async () => { const r = await acceptBaseline(); toast(r.message, r.ok ? "check" : "alert"); if (r.ok) ev.reload(); }} />
    </EaFrame>
  );
}

function fmtVal(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (Array.isArray(v)) return v.join(", ") || "—";
  if (typeof v === "object") return JSON.stringify(v);
  const s = String(v);
  return /^\d{4}-\d{2}-\d{2}T/.test(s) ? dateTime(s) : s;
}
function Kvs({ rows }: { rows: { label: string; value: unknown }[] }) {
  return <div className="ea-rk-kvs">{rows.map((x, i) => <span key={i} style={{ display: "contents" }}><span>{x.label}</span><span>{fmtVal(x.value)}</span></span>)}</div>;
}
/** One event: what changed (before / after), the asset, the scan that saw it, and this asset's other events. Remote: GET /events/{id}. */
function EventDrawer({ ev, hostId, busy, onClose, onAck, onResolve, onReopen }: { ev: Ev; hostId?: string; busy: boolean; onClose: () => void; onAck: () => void; onResolve: () => void; onReopen: () => void }) {
  const remote = isRemote();
  const [d, setD] = useState<EvDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (!remote) return;
    let live = true;
    setD(null); setErr(null);
    void easmFetch<EvDetail>(`/events/${encodeURIComponent(ev.id)}`).then((r) => { if (!live) return; if (r.ok && r.data) setD(r.data); else setErr(r.error ?? "Could not load the event"); });
    return () => { live = false; };
  }, [ev.id, remote]);
  const e: Ev = d?.event ? { ...ev, ...d.event, severity: sevOf(d.event.severity), status: normStatus(d.event.status), event_type: d.event.event_type || ev.event_type } : ev;
  const k = kindMeta(e.kind);
  const asset = d?.asset;
  const assetRows = asset && !asset.missing ? ([["Host name", asset.hostname], ["Organisation", asset.org], ["ASN", [asset.asn, asset.asn_holder].filter(Boolean).join(" · ")], ["Country", asset.country], ["Open ports", asset.open_ports], ["Risk", asset.risk], ["Seed", (asset.seed as { label?: string } | null)?.label], ["First seen", asset.first_seen], ["Last seen", asset.last_seen]] as [string, unknown][])
    .filter(([, v]) => v !== undefined && v !== null && v !== "").map(([label, value]) => ({ label, value })) : [];
  const others = (d?.asset_events ?? []).filter((x) => x.id !== e.id);
  return (
    <Drawer open onClose={onClose} wide title={<span className="row" style={{ gap: 8, minWidth: 0 }}><Sev s={e.severity} /><span className="ellipsis">{e.title || e.detail}</span></span>}
      sub={`${k.label} · ${e.event_type} · ${dateTime(e.at)}`}
      actions={<>{hostId && <button className="btn" onClick={() => openHost(hostId)}><Icon name="server" size={14} />Open host</button>}
        {e.status === "open" && <button className="btn" onClick={onAck}><Icon name="check" size={14} />Acknowledge</button>}
        {e.status !== "closed" ? <button className="btn primary" onClick={onResolve}><Icon name="checkCircle" size={14} />Resolve…</button> : <button className="btn" disabled={busy} onClick={onReopen}><Icon name="reset" size={14} />Reopen</button>}</>}>
      <div className="row wrap" style={{ gap: 8 }}>
        <span className={`ea-pill ${e.status === "open" ? "bad" : e.status === "ack" ? "info" : ""}`}>{e.status === "ack" ? "acknowledged" : e.status}</span>
        <span className="ea-pill">{e.src === "alert" ? "Alert" : "Baseline change"}</span>
        {e.evidence && <span className={`ea-pill ${e.evidence === "active" ? "live" : "info"}`}>{e.evidence === "active" ? "Measured" : e.evidence === "passive" ? "Passive claim" : "Unverified"}</span>}
        {!!e.engines?.length && <span className="small muted">seen by {e.engines.join(", ")}</span>}
        {e.ip && <span className="mono small">{e.ip}{e.port ? `:${e.port}` : ""}</span>}
      </div>
      {e.detail && e.detail !== e.title && <div className="small" style={{ color: "var(--ink-2)" }}>{e.detail}</div>}
      {e.remark && <div className="callout info"><Icon name="message" size={16} /><div className="small"><b>Remark.</b> {e.remark}</div></div>}
      {remote && !d && !err && <PageLoading compact label="Loading details…" />}
      {err && <div className="small" style={{ color: "var(--crit)" }}>{err}</div>}
      {d?.diff && (d.diff.before.length > 0 || d.diff.after.length > 0) && (
        <div className="ea-sec"><h4><Icon name="flow" size={15} />What changed{d.diff.subject ? ` · ${d.diff.subject}` : ""}</h4>
          <div className="ea-rk-diff"><div className="b"><div className="h">Before</div><Kvs rows={d.diff.before} /></div><div className="a"><div className="h">After</div><Kvs rows={d.diff.after} /></div></div>
        </div>
      )}
      {!remote && (e.before || e.after) && <div className="ea-rk-diff"><div className="b"><div className="h">Before</div><span className="mono small">{e.before || "—"}</span></div><div className="a"><div className="h">After</div><span className="mono small">{e.after || "—"}</span></div></div>}
      {assetRows.length > 0 && <div className="ea-sec"><h4><Icon name="server" size={15} />Asset</h4><Kvs rows={assetRows} /></div>}
      {d?.provenance && (
        <div className="ea-sec"><h4><Icon name="refresh" size={15} />Seen by scan #{d.provenance.id}</h4>
          <div className="small muted">{[d.provenance.kind, d.provenance.tool, d.provenance.status, `started ${dateTime(d.provenance.started_at)}`, d.provenance.asset_scope ? `${fmtN(d.provenance.asset_scope)} address(es) in scope` : "", d.provenance.message ?? ""].filter(Boolean).join(" · ")}</div>
        </div>
      )}
      {e.src === "alert" && (
        <div className="ea-sec"><h4><Icon name="send" size={15} />Delivery</h4>
          {e.delivery?.length ? <table className="tbl"><thead><tr><th>Channel</th><th>Result</th><th>Detail</th></tr></thead><tbody>{e.delivery.map((x, i) => <tr key={i}><td>{x.channel}</td><td><span className={`ea-pill ${x.status === "sent" ? "live" : x.status === "failed" ? "bad" : ""}`}>{x.status}</span></td><td className="small">{x.detail}</td></tr>)}</tbody></table> : <div className="small muted">Not sent outside the console: no channel was switched on when it was raised.</div>}
        </div>
      )}
      {others.length > 0 && (
        <div className="ea-sec"><h4><Icon name="activity" size={15} />Other events on this asset</h4>
          <div className="ea-list">{others.slice(0, 15).map((x) => (
            <div key={x.id} className="ea-li" style={{ cursor: "default" }}><span className="status-dot" style={{ background: SEV_COLOR[sevOf(x.severity)] }} /><div className="main"><div className="t1">{x.title}</div><div className="t2">{kindMeta(x.kind).label}{x.port ? ` · port ${x.port}` : ""} · {x.status}{x.remark ? ` · “${x.remark}”` : ""}</div></div><Ago iso={x.at} /></div>
          ))}</div>
        </div>
      )}
    </Drawer>
  );
}
