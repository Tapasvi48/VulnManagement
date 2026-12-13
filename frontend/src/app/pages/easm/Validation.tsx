import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, Modal, Field, ConfirmDialog, useToast, Seg } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { assetsSlice } from "../../data/core";
import {
  useColl, campaignsSlice, TECHNIQUES, telcoClassify, isOpen, linkAssets, isRemote, easmFetch, logEa, lobName, SEV_RANK,
  type Campaign, type EaHost,
} from "../../data/easm";
import { EaFrame } from "./frame";
import { ESelect, EaMenu, RiskMeter, agoShort, fmtN, openHost, hostLob, Sev } from "./common";

type Tab = "campaigns" | "ai";

export function ValidationPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") as Tab) || "campaigns";
  const cps = campaignsSlice.use();
  return (
    <EaFrame>
      <PageHeader title="Validation & AI" crumbs={[{ label: "External ASM", to: "/easm" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "campaigns" ? {} : { tab: t })} tabs={[{ value: "campaigns", label: "Validation campaigns", count: cps.filter((c) => c.status === "running").length || undefined }, { value: "ai", label: "AI risk & anomalies" }]} />
      {tab === "campaigns" ? <Campaigns /> : <Ai />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- campaigns (continuous validation, evidence only) */
function useEvidenceCounts() {
  const ports = useColl("ports").rows;
  const findings = useColl("findings").rows;
  const takeovers = useColl("takeovers").rows;
  const web = useColl("web").rows;
  return useMemo(() => ({
    "telecom-signalling": ports.filter((p) => { const t = telcoClassify(p.port, p.proto, p.service, p.product, p.title); return t && ["Signalling", "Mobile core", "Voice / IMS", "RAN backhaul"].includes(t.plane); }).length,
    "kev-edge": findings.filter((f) => isOpen(f) && f.kev).length,
    "takeover-chain": takeovers.filter((t) => t.state === "open" && t.fingerprint !== "dns-only").length,
    "mgmt-plane": ports.filter((p) => ["bmc", "ems", "netconf", "snmp", "tr069"].includes(telcoClassify(p.port, p.proto, p.service, p.product, p.title)?.key ?? "")).length + web.filter((w) => /ilo|idrac|enm|netact|imaster/i.test(w.title)).length,
  } as Record<string, number>), [ports, findings, takeovers, web]);
}
function advance(c: Campaign, evidence: Record<string, number>): Campaign {
  const steps = c.steps.map((s) => ({ ...s }));
  const cur = steps.findIndex((s) => s.status === "running");
  if (cur >= 0) steps[cur].status = "done";
  const next = steps.findIndex((s) => s.status === "pending");
  if (next >= 0) steps[next].status = "running";
  const done = next < 0;
  const n = steps.filter((s) => s.status === "done").length;
  return { ...c, steps, stepIndex: next >= 0 ? next : steps.length - 1, progress: Math.round((n / steps.length) * 100), status: done ? "completed" : "running", findings: done ? evidence[c.technique] ?? 0 : Math.round(((evidence[c.technique] ?? 0) * n) / steps.length), lastRunAt: new Date().toISOString() };
}
function Campaigns() {
  const toast = useToast();
  const cps = campaignsSlice.use();
  const ev = useEvidenceCounts();
  const [create, setCreate] = useState(false);
  const [del, setDel] = useState<Campaign | null>(null);
  const auto = cps.some((c) => c.status === "running" && c.mode === "Fully Automated");
  useEffect(() => {
    if (!auto || isRemote()) return;
    const t = setInterval(() => campaignsSlice.set((l) => l.map((c) => (c.status === "running" && c.mode === "Fully Automated" ? advance(c, ev) : c))), 2500);
    return () => clearInterval(t);
  }, [auto, ev]);
  const run = async (c: Campaign) => {
    if (isRemote()) { const r = await easmFetch(`/pentest/${encodeURIComponent(c.id)}/run`, { method: "POST" }); if (!r.ok) return toast(r.error ?? "Failed", "alert"); }
    campaignsSlice.set((l) => l.map((x) => (x.id === c.id ? advance({ ...x, status: "running", steps: x.status === "running" ? x.steps : x.steps.map((s) => ({ ...s, status: "pending" as const })) }, ev) : x)));
    logEa("Ran validation campaign", c.name); toast(c.mode === "Step-by-step" ? "First step running — press Next step to continue" : `${c.name} running`, "play");
  };
  const stop = async (c: Campaign) => {
    if (isRemote()) { const r = await easmFetch(`/pentest/${encodeURIComponent(c.id)}/stop`, { method: "POST" }); if (!r.ok) return toast(r.error ?? "Failed", "alert"); }
    campaignsSlice.set((l) => l.map((x) => (x.id === c.id ? { ...x, status: "stopped", steps: x.steps.map((s) => (s.status === "running" ? { ...s, status: "blocked" as const, note: "Stopped by user" } : s)) } : x)));
    toast("Campaign stopped", "check");
  };
  return (
    <>
      <div className="callout info"><Icon name="shieldCheck" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>Campaigns re-check reachable attack paths using stored scan evidence and handshake-level probes only. They never exploit, log in or send payloads, and need no credentials.</div></div>
      <div className="row"><span className="small muted">{cps.length} campaign(s) · {cps.filter((c) => c.status === "running").length} running</span><span className="spacer" /><button className="btn primary" onClick={() => setCreate(true)}><Icon name="plus" size={14} />New campaign</button></div>
      <div className="col" style={{ gap: 12 }}>
        {cps.map((c) => {
          const tq = TECHNIQUES.find((t) => t.key === c.technique);
          return (
            <section key={c.id} className="card"><div className="card-body col" style={{ gap: 10 }}>
              <div className="row wrap" style={{ gap: 8 }}>
                <b className="ellipsis" style={{ maxWidth: 360 }} title={c.name}>{c.name}</b>
                <span className={`ea-pill ${c.status === "running" ? "info" : c.status === "completed" ? "live" : c.status === "stopped" ? "bad" : ""}`}>{c.status === "running" && <span className="ea-pulse" />}{c.status}</span>
                <span className="tag">{tq?.label ?? c.technique}</span><span className="small muted">target {c.target} · {c.mode} · timeout {c.timeoutMinutes} min</span>
                <span className="spacer" />
                {c.findings > 0 && <span className="ea-pill bad">{c.findings} path(s) confirmed</span>}
                {c.status === "running" && c.mode === "Step-by-step" && <button className="btn sm primary" onClick={() => campaignsSlice.set((l) => l.map((x) => (x.id === c.id ? advance(x, ev) : x)))}><Icon name="arrowRight" size={13} />Next step</button>}
                {c.status === "running" ? <button className="btn sm" onClick={() => void stop(c)}><Icon name="x" size={13} />Stop</button> : <button className="btn sm" onClick={() => void run(c)}><Icon name="play" size={13} />{c.status === "ready" ? "Launch" : "Run again"}</button>}
                <EaMenu items={[{ label: "Delete campaign", icon: "trash", danger: true, disabled: c.status === "running", onClick: () => setDel(c) }]} />
              </div>
              <div className="ea-flow">
                <span className="st done"><Icon name="play" size={12} /><span>Start</span></span>
                {c.steps.map((s, i) => <span key={i} className="row" style={{ gap: 6 }}><span className="arr">→</span><span className={`st ${s.status}`} title={s.note ?? s.label}>{s.status === "done" ? <Icon name="check" size={12} /> : s.status === "running" ? <span className="ea-pulse" /> : s.status === "blocked" ? <Icon name="x" size={12} /> : <span className="faint">{i + 1}</span>}<span>{s.label}</span></span></span>)}
                <span className="arr">→</span><span className={`st ${c.status === "completed" ? "done" : ""}`}><Icon name="flag" size={12} /><span>End</span></span>
              </div>
              <div className="row small" style={{ gap: 10 }}><span className="grow" style={{ height: 6, borderRadius: 6, background: "var(--surface-3)", overflow: "hidden" }}><span style={{ display: "block", height: "100%", width: `${c.progress}%`, background: "var(--accent)" }} /></span><span className="mono">{c.progress}%</span><span className="muted">{c.lastRunAt ? `last run ${agoShort(c.lastRunAt)}` : "never run"}</span></div>
              {tq && <div className="xs faint">{tq.what}</div>}
            </div></section>
          );
        })}
        {!cps.length && <div className="card"><div className="ea-empty-sm">No campaigns yet.</div></div>}
      </div>
      {create && <NewCampaign onClose={() => setCreate(false)} />}
      <ConfirmDialog open={!!del} danger title="Delete campaign?" confirmLabel="Delete" body={`“${del?.name}” and its run history are removed. Findings it raised stay.`} onClose={() => setDel(null)}
        onConfirm={async () => { if (!del) return; if (isRemote()) { const r = await easmFetch(`/pentest/${encodeURIComponent(del.id)}`, { method: "DELETE" }); if (!r.ok) return toast(r.error ?? "Failed", "alert"); } campaignsSlice.set((l) => l.filter((x) => x.id !== del.id)); toast("Campaign deleted", "trash"); }} />
    </>
  );
}
function NewCampaign({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const targets = useColl("targets").rows;
  const [name, setName] = useState("");
  const [tech, setTech] = useState(TECHNIQUES[0].key);
  const [target, setTarget] = useState(targets[0]?.label ?? "");
  const [mode, setMode] = useState<Campaign["mode"]>("Fully Automated");
  const [timeout, setTo] = useState("60");
  const tq = TECHNIQUES.find((t) => t.key === tech)!;
  const tn = Number(timeout);
  const save = async () => {
    const c: Campaign = { id: uid("cp"), name: name.trim() || tq.label, technique: tech, target, mode, region: "auto", timeoutMinutes: tn, status: "ready", progress: 0, stepIndex: -1, steps: tq.steps.map((s) => ({ label: s, status: "pending" })), findings: 0, createdAt: new Date().toISOString() };
    if (isRemote()) { const r = await easmFetch("/pentest", { method: "POST", body: { name: c.name, technique: tech, target, mode, timeout_minutes: tn } }); if (!r.ok) return toast(r.error ?? "Failed", "alert"); }
    campaignsSlice.set((l) => [c, ...l]); logEa("Created validation campaign", c.name); toast("Campaign created — launch it when ready", "check"); onClose();
  };
  return (
    <Modal open onClose={onClose} title="New validation campaign" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!target || !(tn >= 5 && tn <= 720)} onClick={() => void save()}>Create</button></>}>
      <Field label="Technique"><ESelect value={tech} onChange={setTech} options={TECHNIQUES.map((t) => ({ value: t.key, label: t.label }))} /></Field>
      <div className="small muted">{tq.what}</div>
      <Field label="Campaign name"><input className="input" value={name} maxLength={120} placeholder={tq.label} onChange={(e) => setName(e.target.value)} /></Field>
      <div className="grid g2">
        <Field label="Target seed"><ESelect value={target} onChange={setTarget} options={targets.map((t) => t.label)} /></Field>
        <Field label="Timeout (minutes)" hint="5–720"><input className="input" type="number" min={5} max={720} value={timeout} onChange={(e) => setTo(e.target.value)} /></Field>
      </div>
      <Field label="Execution"><Seg value={mode} onChange={setMode} options={[{ value: "Fully Automated", label: "Fully automated" }, { value: "Step-by-step", label: "Step by step" }]} /></Field>
      <div className="ea-flow">{tq.steps.map((s, i) => <span key={i} className="row" style={{ gap: 6 }}>{i > 0 && <span className="arr">→</span>}<span className="st"><span className="faint">{i + 1}</span><span>{s}</span></span></span>)}</div>
    </Modal>
  );
}

/* ---------------------------------------------------------------- AI risk model + anomaly */
interface Scored { h: EaHost; score: number; parts: { l: string; v: number }[] }
function Ai() {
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
        {isRemote() && <button className="btn sm" onClick={async () => { const r = await easmFetch<{ summary?: string; text?: string }>("/ai/summary"); if (!r.ok) return toast(r.error ?? "Failed", "alert"); setRemoteSummary(r.data?.summary ?? r.data?.text ?? JSON.stringify(r.data)); }}><Icon name="refresh" size={13} />Server summary</button>}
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
