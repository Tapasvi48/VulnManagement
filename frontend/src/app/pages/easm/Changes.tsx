import { useMemo, useState } from "react";
import { PageHeader, SearchInput, ConfirmDialog, useToast, Seg } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { personName } from "../../data/core";
import { baselineSlice, changesSlice, SEV_RANK, type EaChange, type ChangeKind } from "../../data/easm";
import { isRemote, easmFetch, loadRemote } from "../../live/easm";
import { useColl } from "./store";
import { EaFrame } from "./frame";
import { Sev, ESelect, CopyMenu, ChipX, agoShort, dateShort, dateTime, openHost, BarList, SEV_COLOR, fmtN } from "./common";
import { acceptBaseline } from "./actions";
import { SeriesChart } from "../insights/widgets";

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
const WINDOWS = [{ value: "1", label: "Last 24 h" }, { value: "7", label: "Last 7 days" }, { value: "30", label: "Last 30 days" }, { value: "0", label: "All time" }];

export function ChangesPage() {
  const toast = useToast();
  const cC = useColl("changes");
  const changes = cC.rows;
  const hosts = useColl("hosts").rows;
  const baseline = baselineSlice.use();
  const [q, setQ] = useState("");
  const [kind, setKind] = useState("");
  const [sev, setSev] = useState("");
  const [win, setWin] = useState("7");
  const [ack, setAck] = useState<"all" | "new" | "ack">("new");
  const [confirm, setConfirm] = useState(false);
  const hmap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const since = Number(win) ? Date.now() - Number(win) * 864e5 : 0;
  const rows = changes.filter((c) => new Date(c.at).getTime() >= since && (!kind || c.kind === kind) && (!sev || c.severity === sev) && (ack === "all" || (ack === "new" ? !c.acknowledged : c.acknowledged))
    && (!q || `${c.ip} ${c.detail} ${c.before ?? ""} ${c.after ?? ""} ${hmap.get(c.hostId ?? "")?.hostname ?? ""}`.toLowerCase().includes(q.toLowerCase())))
    .sort((a, b) => b.at.localeCompare(a.at));
  const days = useMemo(() => { const m = new Map<string, EaChange[]>(); for (const c of rows) { const d = c.at.slice(0, 10); const a = m.get(d) ?? []; a.push(c); m.set(d, a); } return [...m.entries()]; }, [rows]);
  const byKind = useMemo(() => { const m = new Map<ChangeKind, number>(); for (const c of changes) if (new Date(c.at).getTime() >= since) m.set(c.kind, (m.get(c.kind) ?? 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1]); }, [changes, since]);
  const unacked = changes.filter((c) => !c.acknowledged).length;
  const setAcked = async (ids: string[], v: boolean) => {
    if (isRemote()) { for (const id of ids) { const r = await easmFetch(`/events/${encodeURIComponent(id)}/state`, { method: "POST", body: { state: v ? "reviewed" : "new" } }); if (!r.ok) return toast(r.error ?? "Update failed", "alert"); } void loadRemote("changes"); }
    else { const s = new Set(ids); changesSlice.set((l) => l.map((c) => (s.has(c.id) ? { ...c, acknowledged: v } : c))); }
    toast(`${ids.length} change(s) ${v ? "marked reviewed" : "reopened"}`, "check");
  };
  return (
    <EaFrame wide>
      <PageHeader title="Changes" crumbs={[{ label: "External ASM", to: "/easm" }]} actions={<>
        <CopyMenu what="changes" rows={() => rows.map((c) => ({ at: c.at, kind: c.kind, severity: c.severity, ip: c.ip, port: c.port ?? "", hostname: hmap.get(c.hostId ?? "")?.hostname ?? "", detail: c.detail, before: c.before ?? "", after: c.after ?? "", reviewed: c.acknowledged }))} />
        <button className="btn primary" onClick={() => setConfirm(true)}><Icon name="checkCircle" size={15} />Accept as baseline</button>
      </>} />
      <DriftStrip changes={changes} days={Number(win) || 30} onKind={setKind} />
      <div className="ea-grid-2-1">
        <div className="col" style={{ gap: 12, minWidth: 0 }}>
          <div className="ea-filters">
            <SearchInput value={q} onChange={setQ} placeholder="IP, host, service, detail" />
            <ESelect value={win} onChange={setWin} options={WINDOWS} />
            <ESelect value={kind} onChange={setKind} placeholder="Any change" options={(Object.keys(KIND) as ChangeKind[]).map((k) => ({ value: k, label: KIND[k].label }))} />
            <ESelect value={sev} onChange={setSev} placeholder="Any severity" options={["critical", "high", "medium", "low", "info"]} />
            <Seg size="sm" value={ack} onChange={setAck} options={[{ value: "new", label: "To review" }, { value: "ack", label: "Reviewed" }, { value: "all", label: "All" }]} />
            {(q || kind || sev) && <ChipX label="Clear" onClear={() => { setQ(""); setKind(""); setSev(""); }} />}
            {cC.error && <span className="ea-pill bad" title={cC.error}>Load failed</span>}
          </div>
          {rows.length > 0 && ack !== "ack" && <div className="row"><span className="small muted">{fmtN(rows.length)} change(s)</span><span className="spacer" /><button className="btn sm" onClick={() => void setAcked(rows.filter((c) => !c.acknowledged).map((c) => c.id), true)}><Icon name="check" size={13} />Mark {rows.filter((c) => !c.acknowledged).length} shown as reviewed</button></div>}
          {days.length === 0 && <div className="card"><div className="ea-empty-sm"><Icon name="checkCircle" size={18} /> No drift in this window — the surface matches the baseline.</div></div>}
          {days.map(([d, list]) => (
            <div key={d} className="ea-day">
              <div className="ea-day-h">{dateShort(d + "T12:00:00Z")} <span className="faint">· {list.length}</span></div>
              <div className="card flat">{list.slice(0, 150).map((c) => {
                const k = KIND[c.kind];
                const h = c.hostId ? hmap.get(c.hostId) : undefined;
                return (
                  <div key={c.id} className={`ea-chg ${c.acknowledged ? "ack" : ""}`}>
                    <span className="ea-chg-ic" style={{ color: k.tone, background: `color-mix(in srgb, ${k.tone} 14%, transparent)` }}><Icon name={k.icon} size={14} /></span>
                    <div className="grow minw0">
                      <div className="row" style={{ gap: 8 }}><b className="small">{k.label}</b><Sev s={c.severity} />{c.hostId ? <button className="ea-ipl" onClick={() => openHost(c.hostId!)}>{c.ip}{c.port ? `:${c.port}` : ""}</button> : <span className="mono small">{c.ip}</span>}{h?.hostname && <span className="small faint ellipsis">{h.hostname}</span>}</div>
                      <div className="small ellipsis" style={{ color: "var(--ink-2)" }} title={c.detail}>{c.detail}</div>
                      {(c.before || c.after) && <div className="ea-diff"><span className="b">{c.before || "∅"}</span><Icon name="arrowRight" size={12} /><span className="a">{c.after || "∅"}</span></div>}
                    </div>
                    <span className="small muted" title={dateTime(c.at)} style={{ whiteSpace: "nowrap" }}>{agoShort(c.at)}</span>
                    <button className="icon-btn sm" title={c.acknowledged ? "Reopen" : "Mark reviewed"} aria-label={c.acknowledged ? "Reopen" : "Mark reviewed"} onClick={() => void setAcked([c.id], !c.acknowledged)}><Icon name={c.acknowledged ? "reset" : "check"} size={14} /></button>
                  </div>
                );
              })}</div>
            </div>
          ))}
        </div>
        <div className="col" style={{ gap: 16, minWidth: 0 }}>
          <div className="card"><div className="card-body col" style={{ gap: 8 }}>
            <div className="row"><Icon name="flag" size={16} /><b>Baseline</b></div>
            <div className="small" style={{ color: "var(--ink-2)" }}>Accepted {agoShort(baseline.at)} ({dateShort(baseline.at)}) by {personName(baseline.by)}. Drift is everything that differs from it: new ports, new services, version changes, new hosts and new findings.</div>
            <div className="row"><span className="mono" style={{ fontSize: 22, fontWeight: 700, color: unacked ? "var(--high)" : "var(--low)" }}>{unacked}</span><span className="small muted">changes not yet reviewed</span></div>
          </div></div>
          <div className="card"><div className="card-head"><h3>Drift by type</h3><span className="small muted">{WINDOWS.find((w) => w.value === win)?.label}</span></div><div className="card-body">
            <BarList rows={byKind.map(([k, n]) => ({ label: KIND[k].label, value: n, color: KIND[k].tone, onClick: () => setKind(k) }))} />
          </div></div>
          <div className="card"><div className="card-head"><h3>Riskiest drift</h3></div><div className="card-body" style={{ paddingTop: 0 }}>
            <div className="ea-list">{[...changes].filter((c) => !c.acknowledged).sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || b.at.localeCompare(a.at)).slice(0, 6).map((c) => (
              <div key={c.id} className="ea-li" onClick={() => c.hostId && openHost(c.hostId)}><span className="status-dot" style={{ background: SEV_COLOR[c.severity] }} /><div className="main"><div className="t1">{c.detail}</div><div className="t2">{c.ip} · {agoShort(c.at)}</div></div></div>
            ))}</div>
          </div></div>
        </div>
      </div>
      <ConfirmDialog open={confirm} title="Accept current state as the baseline?" confirmLabel="Accept baseline" onClose={() => setConfirm(false)}
        body={`Every open port, service and finding seen now becomes known-good and ${unacked} unreviewed change(s) are marked reviewed. Future scans only report differences from this point. Findings stay open — accepting the baseline does not accept their risk.`}
        onConfirm={async () => { const r = await acceptBaseline(); toast(r.message, r.ok ? "check" : "alert"); }} />
    </EaFrame>
  );
}

const ADDED: ChangeKind[] = ["new_port", "new_host", "new_vuln", "new_subdomain", "new_cert"];
const REMOVED: ChangeKind[] = ["closed_port", "host_down", "fixed_vuln"];
/** Drift per day (added / removed / changed) and the net difference over the window. */
function DriftStrip({ changes, days, onKind }: { changes: EaChange[]; days: number; onKind: (k: string) => void }) {
  const span = Math.min(Math.max(days, 7), 90);
  const data = useMemo(() => {
    const out: Record<string, string | number>[] = [];
    const m = new Map<string, { a: number; r: number; c: number }>();
    for (const c of changes) { const d = c.at.slice(0, 10); const e = m.get(d) ?? { a: 0, r: 0, c: 0 }; if (ADDED.includes(c.kind)) e.a++; else if (REMOVED.includes(c.kind)) e.r++; else e.c++; m.set(d, e); }
    for (let i = span - 1; i >= 0; i--) { const d = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10); const e = m.get(d) ?? { a: 0, r: 0, c: 0 }; out.push({ d: d.slice(5), added: e.a, removed: e.r, changed: e.c }); }
    return out;
  }, [changes, span]);
  const since = Date.now() - span * 864e5;
  const win = changes.filter((c) => new Date(c.at).getTime() >= since);
  const n = (k: ChangeKind) => win.filter((c) => c.kind === k).length;
  const tiles: { k: ChangeKind; l: string; v: string; tone: string }[] = [
    { k: "new_host", l: "Hosts", v: `+${n("new_host")} / −${n("host_down")}`, tone: "var(--info)" },
    { k: "new_port", l: "Open ports", v: `+${n("new_port")} / −${n("closed_port")}`, tone: "var(--high)" },
    { k: "new_vuln", l: "Findings", v: `+${n("new_vuln")} / −${n("fixed_vuln")}`, tone: "var(--crit)" },
    { k: "service_change", l: "Version changes", v: String(n("service_change")), tone: "var(--med)" },
    { k: "new_subdomain", l: "New names & certs", v: String(n("new_subdomain") + n("new_cert")), tone: "var(--info)" },
  ];
  return (
    <div className="card"><div className="card-body ea-drift">
      <div className="ea-drift-tiles">{tiles.map((t) => (
        <button key={t.k} className="ea-drift-tile" onClick={() => onKind(t.k)} title={`Show ${t.l.toLowerCase()} changes`}>
          <span className="v" style={{ color: t.tone }}>{t.v}</span><span className="l">{t.l}</span>
        </button>
      ))}<span className="xs muted">Net difference, last {span} days</span></div>
      <div className="minw0" style={{ flex: 1 }}>
        <SeriesChart data={data} xKey="d" stacked height={150} series={[
          { key: "added", label: "Added", color: "var(--high)", as: "bar" }, { key: "removed", label: "Removed / fixed", color: "var(--low)", as: "bar" }, { key: "changed", label: "Changed", color: "var(--med)", as: "bar" },
        ]} />
      </div>
    </div></div>
  );
}
