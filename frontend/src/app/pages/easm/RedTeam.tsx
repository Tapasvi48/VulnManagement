import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, Modal, Field, ConfirmDialog, PageLoading, useToast, Seg, FilterChip } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { TECHNIQUES, lobName, type AttackPath, type Campaign } from "../../data/easm";
import { EaFrame } from "./frame";
import { useEa, useColl } from "./store";
import { ESelect, EaMenu, RiskMeter, LobTag, agoShort, cap, openFinding, openEntity } from "./common";
import { setPathStatus, createCampaign, runCampaign, stepCampaign, stopCampaign, deleteCampaign, createTickets } from "./actions";
import { AiTab } from "./ai";

type Tab = "paths" | "campaigns" | "ai";

export function RedTeamPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["paths", "campaigns", "ai"] as Tab[]).find((t) => t === sp.get("tab")) ?? "paths") as Tab;
  const ea = useEa();
  return (
    <EaFrame wide>
      <PageHeader title="Red team" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Red team" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "paths" ? {} : { tab: t })} tabs={[
        { value: "paths", label: "Attack paths", count: ea.paths.filter((p) => p.status !== "mitigated").length },
        { value: "campaigns", label: "Validation campaigns", count: ea.campaigns.filter((c) => c.status === "running").length || undefined },
        { value: "ai", label: "AI risk & anomalies" },
      ]} />
      {tab === "paths" && <Paths onCampaigns={() => setSp({ tab: "campaigns" })} />}
      {tab === "campaigns" && <Campaigns />}
      {tab === "ai" && <AiTab />}
    </EaFrame>
  );
}

const techniqueFor = (p: AttackPath) => (/cname|takeover/i.test(p.name) ? "takeover-chain" : p.steps.some((s) => /signal|diameter|gtp|ss7|sigtran|sctp|pfcp|telecom/i.test(s.label + s.evidence)) ? "telecom-signalling" : /kev|cve/i.test(p.name + p.steps[0]?.label) ? "kev-edge" : "mgmt-plane");
const KIND_ICON: Record<string, string> = { entry: "target", pivot: "arrowRight", impact: "zap" };

/* ---------------------------------------------------------------- attack paths */
function Paths({ onCampaigns }: { onCampaigns: () => void }) {
  const ea = useEa();
  const toast = useToast();
  const [sp] = useSearchParams();
  const [st, setSt] = useState<string[]>(["open", "validating", "validated"]);
  const [open, setOpen] = useState<string | null>(sp.get("path"));
  const focused = ea.paths.find((p) => p.id === sp.get("path"));
  useEffect(() => { if (focused && !st.includes(focused.status)) setSt((x) => [...x, focused.status]); }, [focused?.id]); // eslint-disable-line react-hooks/exhaustive-deps
  const rows = ea.paths.filter((p) => !st.length || st.includes(p.status));
  const derived = ea.mode === "remote";
  const validate = async (p: AttackPath) => {
    const tech = techniqueFor(p);
    const target = ea.targets.find((t) => t.lob === p.lob)?.label ?? ea.targets[0]?.label ?? "";
    if (!target) return toast("Add a seed before running a campaign", "alert");
    const r = await createCampaign({ name: `Validate: ${p.name}`.slice(0, 120), technique: tech, target, mode: "Fully Automated", timeoutMinutes: 60 });
    if (!r.ok) return toast(r.message, "alert");
    if (r.data) { await runCampaign(r.data); if (!derived) setPathStatus(p.id, "validating"); }
    toast("Validation campaign started", "play"); onCampaigns();
  };
  return (
    <>
      <div className="callout info"><Icon name="flow" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>
        Attack paths chain exposures an outside attacker could combine — an entry point, the pivots it unlocks and the impact. Each step cites the evidence it rests on. The highlighted step is the cheapest place to break the chain.
        {derived && " Paths here are derived in the console from the server's findings, takeovers and leaked accounts."}
      </div></div>
      <div className="ea-toolbar">
        <FilterChip label="Status" options={(["open", "validating", "validated", "mitigated"] as const).map((s) => ({ value: s, label: cap(s), count: ea.paths.filter((p) => p.status === s).length }))} selected={st} onChange={setSt} />
        <span className="spacer" /><span className="small muted">{rows.length} path(s)</span>
      </div>
      {!rows.length && <div className="card"><div className="ea-empty-sm">{ea.paths.length ? "No attack path in these states." : "No attack path found. Paths appear when an exposure chains into something worse."}</div></div>}
      <div className="col" style={{ gap: 12 }}>
        {rows.map((p) => {
          const exp = open === p.id;
          return (
            <section key={p.id} className={`card ea-path ${focused?.id === p.id ? "focus" : ""}`}>
              <div className="card-body col" style={{ gap: 10 }}>
                <div className="row wrap" style={{ gap: 10 }}>
                  <RiskMeter v={p.score} />
                  <button className="ea-linkbtn strong ellipsis" style={{ maxWidth: 520, textAlign: "left" }} onClick={() => setOpen(exp ? null : p.id)} title={p.name}>{p.name}</button>
                  <span className={`ea-pill ${p.likelihood === "high" ? "bad" : p.likelihood === "medium" ? "demo" : ""}`}>{cap(p.likelihood)} likelihood</span>
                  <span className={`ea-pill ${p.status === "validated" ? "bad" : p.status === "validating" ? "info" : p.status === "mitigated" ? "live" : ""}`}>{cap(p.status)}</span>
                  {p.lob && <LobTag id={p.lob} />}
                  <span className="spacer" />
                  <span className="xs muted">first seen {agoShort(p.firstSeen)}</span>
                  <button className="btn sm" onClick={() => void validate(p)}><Icon name="play" size={13} />Validate</button>
                  <EaMenu items={[
                    { label: exp ? "Hide details" : "Show details", icon: "eye", onClick: () => setOpen(exp ? null : p.id) },
                    { label: "Create Jira issue", icon: "ticket", onClick: async () => { const r = await createTickets([{ refKind: "path", refId: p.id, title: `Attack path: ${p.name}`, severity: p.score >= 80 ? "critical" : p.score >= 60 ? "high" : "medium" }], "jira"); toast(r.message, r.ok ? "check" : "alert"); } },
                    ...(derived ? [] : [
                      { sep: true, label: "" },
                      { label: "Mark validated", icon: "checkCircle", onClick: () => toast(setPathStatus(p.id, "validated").message, "check") },
                      { label: "Mark mitigated (chain broken)", icon: "shieldCheck", onClick: () => toast(setPathStatus(p.id, "mitigated").message, "check") },
                      { label: "Reopen", icon: "refresh", onClick: () => toast(setPathStatus(p.id, "open").message, "check") },
                    ]),
                  ]} />
                </div>
                <div className="ea-chain">
                  {p.steps.map((s, i) => (
                    <div key={i} className={`ea-chain-step ${s.kind} ${i === p.breakAt ? "break" : ""}`} onClick={() => (s.findingId ? openFinding(s.findingId) : s.hostId ? openEntity("ip", s.hostId) : setOpen(p.id))} role="button" tabIndex={0}>
                      <span className="k"><Icon name={KIND_ICON[s.kind]} size={12} />{s.kind === "entry" ? "Entry" : s.kind === "pivot" ? "Pivot" : "Impact"}{i === p.breakAt && <span className="brk">Break here</span>}</span>
                      <span className="l" title={s.label}>{s.label}</span>
                      <span className="t">{s.tactic} · {s.technique.split(" ")[0]}</span>
                    </div>
                  ))}
                </div>
                {exp && (
                  <div className="ea-path-detail">
                    <div className="small" style={{ color: "var(--ink-2)" }}>{p.summary}</div>
                    {p.steps.map((s, i) => (
                      <div key={i} className="ea-path-ev">
                        <span className="n">{i + 1}</span>
                        <div className="col minw0" style={{ gap: 2 }}>
                          <span className="small strong">{s.label}</span>
                          <span className="xs muted">{s.tactic} · {s.technique}</span>
                          <pre className="ea-pre sm">{s.evidence}</pre>
                        </div>
                      </div>
                    ))}
                    <div className="row" style={{ gap: 16, flexWrap: "wrap" }}>
                      <div className="col" style={{ gap: 2, minWidth: 220, flex: 1 }}><span className="xs muted upper">Impact</span><span className="small">{p.impact}</span></div>
                      <div className="col" style={{ gap: 2, minWidth: 220, flex: 2 }}><span className="xs muted upper">Break the chain</span><span className="small">{p.fix}</span></div>
                    </div>
                  </div>
                )}
              </div>
            </section>
          );
        })}
      </div>
    </>
  );
}

/* ---------------------------------------------------------------- campaigns */
function Campaigns() {
  const toast = useToast();
  const cC = useColl("campaigns");
  const cps = cC.rows;
  const [create, setCreate] = useState(false);
  const [del, setDel] = useState<Campaign | null>(null);
  const act = async (p: Promise<{ ok: boolean; message: string }>) => { const r = await p; toast(r.message, r.ok ? "check" : "alert"); };
  return (
    <>
      <div className="callout info"><Icon name="shieldCheck" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>Campaigns re-check reachable attack paths using stored scan evidence and handshake-level probes only. They never exploit, log in or send payloads, and need no credentials.</div></div>
      <div className="row"><span className="small muted">{cps.length} campaign(s) · {cps.filter((c) => c.status === "running").length} running</span>{cC.error && <span className="ea-pill bad" title={cC.error}>Load failed</span>}<span className="spacer" /><button className="btn primary" onClick={() => setCreate(true)}><Icon name="plus" size={14} />New campaign</button></div>
      <div className="col" style={{ gap: 12 }}>
        {cps.map((c) => {
          const tq = TECHNIQUES.find((t) => t.key === c.technique);
          return (
            <section key={c.id} className="card"><div className="card-body col" style={{ gap: 10 }}>
              <div className="row wrap" style={{ gap: 8 }}>
                <b className="ellipsis" style={{ maxWidth: 360 }} title={c.name}>{c.name}</b>
                <span className={`ea-pill ${c.status === "running" ? "info" : c.status === "completed" ? "live" : c.status === "stopped" ? "bad" : ""}`}>{c.status === "running" && <span className="ea-pulse" />}{cap(c.status)}</span>
                <span className="tag">{tq?.label ?? c.technique}</span><span className="small muted">target {c.target} · {c.mode} · timeout {c.timeoutMinutes} min</span>
                <span className="spacer" />
                {c.findings > 0 && <span className="ea-pill bad">{c.findings} path(s) confirmed</span>}
                {c.status === "running" && c.mode === "Step-by-step" && <button className="btn sm primary" onClick={() => void act(stepCampaign(c.id))}><Icon name="arrowRight" size={13} />Next step</button>}
                {c.status === "running" ? <button className="btn sm" onClick={() => void act(stopCampaign(c.id))}><Icon name="x" size={13} />Stop</button> : <button className="btn sm" onClick={() => void act(runCampaign(c.id))}><Icon name="play" size={13} />{c.status === "ready" ? "Launch" : "Run again"}</button>}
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
        {!cps.length && <div className="card">{cC.loading ? <PageLoading compact label="Loading campaigns…" /> : <div className="ea-empty-sm">No campaigns yet. Create one, or validate an attack path.</div>}</div>}
      </div>
      {create && <NewCampaign onClose={() => setCreate(false)} />}
      <ConfirmDialog open={!!del} danger title="Delete campaign?" confirmLabel="Delete" body={`“${del?.name}” and its run history are removed. Findings it raised stay.`} onClose={() => setDel(null)}
        onConfirm={() => { if (del) void act(deleteCampaign(del.id)); }} />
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
    const r = await createCampaign({ name: name.trim() || tq.label, technique: tech, target, mode, timeoutMinutes: tn });
    toast(r.ok ? "Campaign created — launch it when ready" : r.message, r.ok ? "check" : "alert");
    if (r.ok) onClose();
  };
  return (
    <Modal open onClose={onClose} title="New validation campaign" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!target || !(tn >= 5 && tn <= 720)} onClick={() => void save()}>Create</button></>}>
      <Field label="Technique"><ESelect value={tech} onChange={setTech} options={TECHNIQUES.map((t) => ({ value: t.key, label: t.label }))} /></Field>
      <div className="small muted">{tq.what}</div>
      <Field label="Campaign name"><input className="input" value={name} maxLength={120} placeholder={tq.label} onChange={(e) => setName(e.target.value)} /></Field>
      <div className="grid g2">
        <Field label="Target seed">{targets.length ? <ESelect value={target} onChange={setTarget} options={targets.map((t) => ({ value: t.label, label: `${t.label} · ${lobName(t.lob)}` }))} /> : <div className="small muted">Add a seed first.</div>}</Field>
        <Field label="Timeout (minutes)" hint="5–720"><input className="input" type="number" min={5} max={720} value={timeout} onChange={(e) => setTo(e.target.value)} /></Field>
      </div>
      <Field label="Execution"><Seg value={mode} onChange={setMode} options={[{ value: "Fully Automated", label: "Fully automated" }, { value: "Step-by-step", label: "Step by step" }]} /></Field>
      <div className="ea-flow">{tq.steps.map((s, i) => <span key={i} className="row" style={{ gap: 6 }}>{i > 0 && <span className="arr">→</span>}<span className="st"><span className="faint">{i + 1}</span><span>{s}</span></span></span>)}</div>
    </Modal>
  );
}
