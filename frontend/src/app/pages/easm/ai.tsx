import { useMemo, useState } from "react";
import { useToast, Seg } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { assetsSlice } from "../../data/core";
import { telcoClassify, isOpen, linkAssets, lobName, SEV_RANK, type EaHost } from "../../data/easm";
import { isRemote, easmFetch } from "../../live/easm";
import { useColl } from "./store";
import { RiskMeter, fmtN, openHost, hostLob, Sev } from "./common";

/* ---------------------------------------------------------------- AI risk model + anomaly */
interface Scored { h: EaHost; score: number; parts: { l: string; v: number }[] }
export function AiTab() {
  const toast = useToast();
  const targets = useColl("targets").rows;
  const hosts = useColl("hosts").rows;
  const ports = useColl("ports").rows;
  const findings = useColl("findings").rows;
  const changes = useColl("changes").rows;
  const assets = assetsSlice.use();
  const [view, setView] = useState<"priorities" | "anomaly">("priorities");
  const [remoteSummary, setRemoteSummary] = useState<string | null>(null);
  const tmap = useMemo(() => new Map(targets.map((t) => [t.id, t])), [targets]);
  const scored: Scored[] = useMemo(() => hosts.map((h) => {
    const f = findings.filter((x) => x.hostId === h.id && isOpen(x));
    const ps = ports.filter((p) => p.hostId === h.id);
    const tel = ps.filter((p) => telcoClassify(p.port, p.proto, p.service, p.product, p.title)).length;
    const link = linkAssets(h, tmap.get(h.targetId)?.lob, assets);
    const parts = [
      { l: "KEV exposure", v: Math.min(30, f.filter((x) => x.kev).length * 15) },
      { l: "Exploit probability (EPSS)", v: Math.round(Math.min(20, Math.max(0, ...f.map((x) => x.epss)) * 20)) },
      { l: "Severity load", v: Math.min(15, f.reduce((s, x) => s + SEV_RANK[x.severity] - 1, 0)) },
      { l: "Telecom plane", v: Math.min(15, tel * 8) },
      { l: "Internet exposure", v: h.surface === "external" ? Math.min(10, ps.length * 2) : 0 },
      { l: "No owner / unlinked", v: link.state === "unlinked" && !h.owner ? 5 : link.state === "ambiguous" ? 3 : 0 },
      { l: "Missing EDR on linked asset", v: link.matches.some((a) => a.edrInstalled === false) ? 5 : 0 },
    ];
    return { h, score: Math.min(100, parts.reduce((s, p) => s + p.v, 0)), parts };
  }).sort((a, b) => b.score - a.score), [hosts, findings, ports, tmap, assets]);
  const anomalies = useMemo(() => {
    const week = Date.now() - 7 * 864e5;
    const per = hosts.map((h) => { const cs = changes.filter((c) => c.hostId === h.id); return { h, recent: cs.filter((c) => new Date(c.at).getTime() >= week).length, total: cs.length, worst: cs.reduce((m, c) => Math.max(m, SEV_RANK[c.severity]), 0) }; });
    const vals = per.map((p) => p.recent);
    const mean = vals.reduce((s, v) => s + v, 0) / Math.max(1, vals.length);
    const sd = Math.sqrt(vals.reduce((s, v) => s + (v - mean) ** 2, 0) / Math.max(1, vals.length)) || 1;
    return per.map((p) => ({ ...p, z: (p.recent - mean) / sd })).filter((p) => p.recent > 0 && p.z >= 1).sort((a, b) => b.z - a.z);
  }, [hosts, changes]);
  const top = scored.slice(0, 3);
  const summary = `${fmtN(hosts.length)} hosts scored. The three highest-risk hosts are ${top.map((s) => `${s.h.ip} (${s.score}/100, mostly ${[...s.parts].sort((a, b) => b.v - a.v)[0].l.toLowerCase()})`).join(", ")}. ${anomalies.length} host(s) changed noticeably faster than the rest of the surface this week${anomalies[0] ? `, led by ${anomalies[0].h.ip} with ${anomalies[0].recent} change(s)` : ""}. ${scored.filter((s) => s.parts.find((p) => p.l === "Telecom plane")!.v > 0).length} host(s) expose a telecom plane.`;
  return (
    <>
      <div className="card"><div className="card-body row" style={{ gap: 12, alignItems: "flex-start" }}>
        <Icon name="sparkle" size={20} style={{ color: "var(--violet)", marginTop: 2 }} />
        <div className="col grow minw0" style={{ gap: 6 }}>
          <b>Summary</b>
          <div className="small" style={{ color: "var(--ink-2)" }}>{remoteSummary ?? summary}</div>
          <div className="xs faint">Explainable scoring: every point comes from a listed factor below. {isRemote() ? "Load the server's model summary to compare." : "Computed in the browser from the current inventory."}</div>
        </div>
        {isRemote() && <button className="btn sm" onClick={async () => { const r = await easmFetch<{ headline?: string; summary?: string; error?: string }>("/ai/summary"); const err = r.ok ? r.data?.error : r.error; if (err || !r.ok) return toast(err ?? "Could not load the server summary", "alert"); setRemoteSummary(r.data?.headline ?? r.data?.summary ?? "The server returned no summary."); }}><Icon name="refresh" size={13} />Server summary</button>}
      </div></div>
      <div className="ea-filters"><Seg size="sm" value={view} onChange={setView} options={[{ value: "priorities", label: "Risk priorities" }, { value: "anomaly", label: `Anomalies · ${anomalies.length}` }]} /></div>
      {view === "priorities" ? (
        <div className="card"><div className="card-body" style={{ padding: 0 }}><div className="ea-tbl-scroll"><table className="tbl">
          <thead><tr><th>Host</th><th>LOB</th><th style={{ width: 150 }}>Model score</th><th>Top factors</th></tr></thead>
          <tbody>{scored.slice(0, 25).map((s) => (
            <tr key={s.h.id} className="clickable" onClick={() => openHost(s.h.id)}>
              <td><span className="ea-cell2"><span className="mono small">{s.h.ip}</span><span className="s ellipsis" title={s.h.hostname}>{s.h.hostname}</span></span></td>
              <td className="small">{lobName(hostLob(s.h, tmap))}</td>
              <td><RiskMeter v={s.score} /></td>
              <td><span className="ea-chips">{s.parts.filter((p) => p.v > 0).sort((a, b) => b.v - a.v).slice(0, 3).map((p) => <span key={p.l} className="tag">{p.l} +{p.v}</span>)}</span></td>
            </tr>
          ))}</tbody>
        </table></div></div></div>
      ) : (
        <div className="card"><div className="card-body col" style={{ gap: 8 }}>
          {!anomalies.length && <div className="ea-empty-sm">No host is changing faster than usual this week.</div>}
          {anomalies.map((a) => (
            <div key={a.h.id} className="ea-li" onClick={() => openHost(a.h.id)}>
              <span className="mono small" style={{ width: 120, flex: "none" }}>{a.h.ip}</span>
              <div className="main"><div className="t1">{a.recent} change(s) in 7 days · {a.z.toFixed(1)}σ above the surface average</div><div className="t2">{a.h.hostname} · {a.total} change(s) all time</div></div>
              {a.worst > 0 && <Sev s={(["info", "info", "low", "medium", "high", "critical"] as const)[a.worst]} />}
            </div>
          ))}
          <div className="xs faint">Change-rate outliers feed the drift stream: a host that suddenly opens services or swaps versions is worth a look even when no single change is severe.</div>
        </div></div>
      )}
    </>
  );
}
