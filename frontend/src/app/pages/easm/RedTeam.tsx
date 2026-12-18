/**
 * Red team: attack paths, validation campaigns and AI risk.
 * Campaigns only review evidence that scans already produced; nothing is sent to a target.
 * Remote: GET /pentest (campaigns with raw step results and the server's technique library), POST /pentest (create),
 * POST /pentest/{id}/run (advances one step; the console repeats it until the campaign leaves "running"),
 * POST /pentest/{id}/stop, DELETE /pentest/{id}. Demo: the campaigns collection and its local runner.
 */
import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, Modal, Field, ConfirmDialog, PageLoading, useToast, Seg, FilterChip } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { TECHNIQUES, lobName, type AttackPath, type Campaign } from "../../data/easm";
import { easmFetch, reloadRemote } from "../../live/easm";
import { EaFrame } from "./frame";
import { useEa, useColl, useEaMode } from "./store";
import { ESelect, EaMenu, RiskMeter, LobTag, agoShort, dateTime, cap, fmtN, openFinding, openEntity } from "./common";
import { setPathStatus, createCampaign, runCampaign, stepCampaign, stopCampaign, deleteCampaign, createTickets } from "./actions";
import { AiTab } from "./ai";
import { RkKpis, useInterval } from "./riskkit";

type Tab = "paths" | "campaigns" | "ai";
type Toast = (text: string, icon?: string) => void;

export function RedTeamPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["paths", "campaigns", "ai"] as Tab[]).find((t) => t === sp.get("tab")) ?? "paths") as Tab;
  const ea = useEa();
  const driving = useDriving();
  return (
    <EaFrame wide>
      <PageHeader title="Red team" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Red team" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "paths" ? {} : { tab: t })} tabs={[
        { value: "paths", label: "Attack paths", count: ea.paths.filter((p) => p.status !== "mitigated").length },
        { value: "campaigns", label: "Validation campaigns", count: (ea.campaigns.filter((c) => c.status === "running").length || Object.keys(driving).length) || undefined },
        { value: "ai", label: "AI risk & anomalies" },
      ]} />
      {tab === "paths" && <Paths onCampaigns={(id) => setSp(id ? { tab: "campaigns", cid: id } : { tab: "campaigns" })} />}
      {tab === "campaigns" && <Campaigns />}
      {tab === "ai" && <AiTab />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- remote run loop */
/** Campaign ids the console is driving right now, shared by every view so a run survives a tab switch. */
let driving: Record<string, { since: string }> = {};
const stopReq = new Set<string>();
const subs = new Set<() => void>();
const emit = () => subs.forEach((f) => f());
const setDriving = (id: string, on: boolean) => { const n = { ...driving }; if (on) n[id] = { since: new Date().toISOString() }; else delete n[id]; driving = n; emit(); };
function useDriving() { return useSyncExternalStore((f) => { subs.add(f); return () => subs.delete(f); }, () => driving); }
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Repeats POST /pentest/{id}/run until the campaign completes, is stopped, or a call fails. One call per step, 550 ms apart. */
async function drive(id: string, toast: Toast, once = false) {
  if (driving[id]) return;
  stopReq.delete(id);
  setDriving(id, true);
  let status = "running", err = "", steps = 0;
  try {
    while (!stopReq.has(id) && steps < 50) {
      const r = await easmFetch<{ status?: string; progress?: number }>(`/pentest/${encodeURIComponent(id)}/run`, { method: "POST", background: steps > 0 });
      if (!r.ok) { err = r.error ?? "The step failed"; break; }
      steps++;
      status = r.data?.status ?? "completed";
      emit();
      if (status !== "running" || once) break;
      await sleep(550);
    }
  } finally {
    setDriving(id, false);
    reloadRemote("campaigns");
  }
  if (err) toast(err, "alert");
  else if (stopReq.has(id)) toast("Campaign stopped", "check");
  else if (status === "completed") toast("Campaign completed", "checkCircle");
  stopReq.delete(id);
}

/* ---------------------------------------------------------------- attack paths */
/** Console path kinds mapped to the server's technique library. */
const SERVER_TECH: Record<string, string> = { "takeover-chain": "subdomain-takeover", "telecom-signalling": "telecom-signalling", "kev-edge": "network-attack-path", "mgmt-plane": "exposed-interfaces" };
const techniqueFor = (p: AttackPath) => (/cname|takeover/i.test(p.name) ? "takeover-chain" : p.steps.some((s) => /signal|diameter|gtp|ss7|sigtran|sctp|pfcp|telecom/i.test(s.label + s.evidence)) ? "telecom-signalling" : /kev|cve/i.test(p.name + p.steps[0]?.label) ? "kev-edge" : "mgmt-plane");
const KIND_ICON: Record<string, string> = { entry: "target", pivot: "arrowRight", impact: "zap" };

/* ---------------------------------------------------------------- attack paths */
function Paths({ onCampaigns }: { onCampaigns: (id?: string) => void }) {
  const ea = useEa();
  const toast = useToast();
  const [sp] = useSearchParams();
  const [st, setSt] = useState<string[]>(["open", "validating", "validated"]);
  const [open, setOpen] = useState<string | null>(sp.get("path"));
  const focused = ea.paths.find((p) => p.id === sp.get("path"));
  useEffect(() => { if (focused && !st.includes(focused.status)) setSt((x) => [...x, focused.status]); }, [focused?.id]); // eslint-disable-line react-hooks/exhaustive-deps
  const rows = ea.paths.filter((p) => !st.length || st.includes(p.status));
  const derived = ea.mode === "remote";
  const [starting, setStarting] = useState<string | null>(null);
  /** Creates a campaign for the path and starts it. Remote: POST /pentest with a server technique and the entry host as target, then the run loop. */
  const validate = async (p: AttackPath) => {
    const tech = techniqueFor(p);
    let target = ea.targets.find((t) => t.lob === p.lob)?.label ?? ea.targets[0]?.label ?? "";
    if (derived) { const hid = p.steps.find((s) => s.hostId)?.hostId; target = (hid && ea.hostById.get(hid)?.ip) || ""; }
    else if (!target) return toast("Add a seed before running a campaign", "alert");
    setStarting(p.id);
    const r = await createCampaign({ name: `Validate: ${p.name}`.slice(0, 120), technique: derived ? SERVER_TECH[tech] ?? "network-attack-path" : tech, target, mode: "Fully Automated", timeoutMinutes: 60 });
    setStarting(null);
    if (!r.ok || !r.data) return toast(r.message, "alert");
    if (derived) void drive(r.data, toast); else { await runCampaign(r.data); setPathStatus(p.id, "validating"); }
    toast("Validation campaign started", "play"); onCampaigns(r.data);
  };
  return (
    <>
      <div className="callout info"><Icon name="flow" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>
        Attack paths chain exposures an outside attacker could combine: an entry point, the pivots it unlocks and the impact. Each step cites the evidence it rests on. The highlighted step is the cheapest place to break the chain.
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
                  <button className="btn sm" disabled={starting === p.id} onClick={() => void validate(p)}><Icon name="play" size={13} />{starting === p.id ? "Starting…" : "Validate"}</button>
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
type StepState = "pending" | "done" | "noev" | "cur" | "blocked";
interface CStep { label: string; state: StepState; evidence?: number; note?: string }
interface Camp { id: string; name: string; technique: string; target: string; mode: string; status: Campaign["status"]; progress: number; steps: CStep[]; findings: number; createdAt: string; lastRunAt?: string; timeout: number }
interface SrvStep { label?: string; name?: string; status?: string; evidence?: number }
interface SrvCamp { id: number; name: string; technique: string; target: string; mode: string; status: string; progress: number; step_index: number; steps: SrvStep[] | string; findings: number; created_at: string; last_run_at?: string; timeout_minutes?: number }
interface Tech { key: string; label: string; steps: string[]; what?: string }
const pct = (p: number) => Math.round(p <= 1 ? p * 100 : p);
const statusOf = (s: string): Campaign["status"] => (s === "running" || s === "completed" || s === "stopped" ? s : "ready");
function fromServer(c: SrvCamp): Camp {
  const raw: SrvStep[] = Array.isArray(c.steps) ? c.steps : (() => { try { return JSON.parse(String(c.steps || "[]")) as SrvStep[]; } catch { return []; } })();
  const status = statusOf(c.status);
  const idx = Number(c.step_index ?? -1);
  const steps = raw.map((s, i): CStep => {
    const st = typeof s === "string" ? "pending" : String(s.status ?? "pending");
    const label = typeof s === "string" ? String(s) : String(s.label ?? s.name ?? `Step ${i + 1}`);
    const state: StepState = st === "done" ? "done" : st === "no evidence" ? "noev" : status === "running" && i === idx ? "cur" : status === "stopped" && i === idx ? "blocked" : "pending";
    return { label, state, evidence: typeof s === "object" && typeof s.evidence === "number" ? s.evidence : undefined };
  });
  return { id: String(c.id), name: c.name, technique: c.technique, target: c.target ?? "", mode: c.mode || "Fully Automated", status, progress: pct(Number(c.progress) || 0), steps, findings: Number(c.findings) || 0, createdAt: c.created_at, lastRunAt: c.last_run_at || undefined, timeout: Number(c.timeout_minutes) || 0 };
}
function fromDemo(c: Campaign): Camp {
  return { id: c.id, name: c.name, technique: c.technique, target: c.target, mode: c.mode, status: c.status, progress: pct(c.progress), findings: c.findings, createdAt: c.createdAt, lastRunAt: c.lastRunAt, timeout: c.timeoutMinutes,
    steps: c.steps.map((s) => ({ label: s.label, state: s.status === "running" ? "cur" : s.status === "blocked" ? "blocked" : s.status, note: s.note })) };
}
/** Campaign list. Remote: GET /pentest, polled every 2 s while one runs. Demo: the campaigns collection. */
function useCampaigns() {
  const mode = useEaMode();
  const demo = useColl("campaigns");
  const drv = useDriving();
  const [st, setSt] = useState<{ rows: Camp[]; techs: Tech[]; loading: boolean; error?: string }>({ rows: [], techs: [], loading: true });
  const load = useCallback(async (bg = false) => {
    if (!bg) setSt((s) => ({ ...s, loading: true }));
    const r = await easmFetch<{ rows: SrvCamp[]; techniques: Tech[] }>("/pentest", { background: bg });
    if (r.ok && r.data) setSt({ rows: (r.data.rows ?? []).map(fromServer), techs: r.data.techniques ?? [], loading: false });
    else setSt((s) => ({ ...s, loading: false, error: r.error ?? "Could not load campaigns" }));
  }, []);
  const remote = mode === "remote";
  useEffect(() => { if (remote) void load(); }, [remote, load]);
  const live = remote && (Object.keys(drv).length > 0 || st.rows.some((c) => c.status === "running"));
  useInterval(() => void load(true), 2000, live);
  const wasLive = useMemo(() => ({ v: false }), []);
  useEffect(() => { if (wasLive.v && !live && remote) void load(true); wasLive.v = live; }, [live, remote, load, wasLive]);
  if (!remote) return { rows: demo.rows.map(fromDemo), techs: TECHNIQUES as Tech[], loading: demo.loading, error: demo.error, reload: () => demo.reload(), remote: false };
  return { ...st, reload: () => void load(), remote: true };
}

function Campaigns() {
  const toast = useToast();
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const cs = useCampaigns();
  const drv = useDriving();
  const [create, setCreate] = useState(false);
  const [del, setDel] = useState<Camp | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [filter, setFilter] = useState<string>("");
  const sel = cs.rows.find((c) => c.id === sp.get("cid")) ?? cs.rows[0];
  const pick = (id: string) => setSp({ tab: "campaigns", cid: id }, { replace: true });
  const techLabel = (k: string) => cs.techs.find((t) => t.key === k)?.label ?? cap(k.replace(/-/g, " "));
  const running = (c: Camp) => c.status === "running" || !!drv[c.id];
  const act = async (id: string, p: Promise<{ ok: boolean; message: string }>) => { setBusy(id); const r = await p; setBusy(null); toast(r.message, r.ok ? "check" : "alert"); if (cs.remote) cs.reload(); };
  const run = (c: Camp) => { if (cs.remote) void drive(c.id, toast); else void act(c.id, runCampaign(c.id)); };
  const step = (c: Camp) => { if (cs.remote) void drive(c.id, toast, true); else void act(c.id, stepCampaign(c.id)); };
  const stop = (c: Camp) => { stopReq.add(c.id); void act(c.id, stopCampaign(c.id)); };
  const list = cs.rows.filter((c) => !filter || (filter === "running" ? running(c) : c.status === filter));
  const noev = cs.rows.reduce((n, c) => n + c.steps.filter((s) => s.state === "noev").length, 0);
  return (
    <>
      <div className="callout info"><Icon name="shieldCheck" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>Campaigns walk an attack flow over evidence your scans already collected. They send nothing to the target: no exploits, no log-ins, no payloads, and they need no credentials. A step with no scan evidence behind it is marked as such, not passed.</div></div>
      <RkKpis active={filter ? [filter] : []} onPick={(k) => setFilter(filter === k || k === "all" ? "" : k)} items={[
        { key: "all", label: "Campaigns", value: fmtN(cs.rows.length) },
        { key: "running", label: "Running", value: fmtN(cs.rows.filter(running).length), tone: "var(--info)" },
        { key: "completed", label: "Completed", value: fmtN(cs.rows.filter((c) => c.status === "completed").length), tone: "var(--low)" },
        { key: "stopped", label: "Stopped", value: fmtN(cs.rows.filter((c) => c.status === "stopped").length), tone: "var(--ink-4)" },
        { key: "f", label: "Critical / high backing paths", value: fmtN(cs.rows.reduce((n, c) => n + c.findings, 0)), tone: "var(--crit)", sub: "on completed campaigns", title: "Open critical and high findings each completed campaign counted on its target" },
        { key: "n", label: "Steps without evidence", value: fmtN(noev), tone: "var(--high)", sub: "scan more to cover them" },
      ]} />
      <div className="row"><span className="small muted">{list.length} campaign(s)</span>{cs.error && <span className="ea-pill bad" title={cs.error}>Load failed</span>}<span className="spacer" />
        {cs.remote && <button className="btn sm" disabled={cs.loading} onClick={() => cs.reload()}><Icon name="refresh" size={13} />Reload</button>}
        <button className="btn primary" onClick={() => setCreate(true)}><Icon name="plus" size={14} />New campaign</button></div>
      {cs.loading && !cs.rows.length ? <div className="card"><PageLoading compact label="Loading campaigns…" /></div>
        : !cs.rows.length ? <div className="card"><div className="ea-empty-sm">{cs.error ? `The campaigns did not load: ${cs.error}` : "No campaigns yet. Create one, or validate an attack path."}</div></div>
        : (
          <div className="ea-rk-rt">
            <div className="col" style={{ gap: 8 }}>
              {list.map((c) => (
                <button key={c.id} className={`ea-rk-camp ${sel?.id === c.id ? "on" : ""}`} onClick={() => pick(c.id)}>
                  <span className="row" style={{ gap: 8, width: "100%" }}><span className="nm" title={c.name}>{c.name}</span><CampStatus c={c} live={running(c)} /></span>
                  <span className="xs muted">{techLabel(c.technique)} · {c.target || "all assets"}</span>
                  <span className="row" style={{ gap: 8, width: "100%" }}><span className="ea-rk-bar6 grow"><span style={{ width: `${c.progress}%` }} /></span><span className="mono xs">{c.progress}%</span></span>
                </button>
              ))}
              {!list.length && <div className="ea-empty-sm">No campaign in this state.</div>}
            </div>
            {sel && (
              <section className="card"><div className="card-body col" style={{ gap: 12 }}>
                <div className="row wrap" style={{ gap: 8 }}>
                  <b className="ellipsis" style={{ maxWidth: 420, fontSize: 15 }} title={sel.name}>{sel.name}</b>
                  <CampStatus c={sel} live={running(sel)} />
                  <span className="spacer" />
                  {running(sel) && sel.mode === "Step-by-step" && !drv[sel.id] && <button className="btn sm primary" disabled={busy === sel.id} onClick={() => step(sel)}><Icon name="arrowRight" size={13} />Next step</button>}
                  {running(sel)
                    ? <button className="btn sm" disabled={busy === sel.id} onClick={() => stop(sel)}><Icon name="x" size={13} />Stop</button>
                    : <button className="btn sm primary" disabled={busy === sel.id} onClick={() => (sel.mode === "Step-by-step" ? step(sel) : run(sel))}><Icon name="play" size={13} />{sel.status === "ready" ? "Launch" : "Run again"}</button>}
                  <EaMenu items={[{ label: "Delete campaign", icon: "trash", danger: true, disabled: running(sel), onClick: () => setDel(sel) }]} />
                </div>
                <div className="row wrap small muted" style={{ gap: 14 }}>
                  <span>{techLabel(sel.technique)}</span><span>Target {sel.target || "all assets"}</span><span>{sel.mode === "Step-by-step" ? "Step by step" : "Fully automated"}</span>
                  {sel.timeout > 0 && <span>Timeout {sel.timeout} min</span>}<span title={dateTime(sel.createdAt)}>Created {agoShort(sel.createdAt)}</span>
                  <span title={sel.lastRunAt ? dateTime(sel.lastRunAt) : undefined}>{sel.lastRunAt ? `Last run ${agoShort(sel.lastRunAt)}` : "Never run"}</span>
                </div>
                <div className="ea-rk-flow">
                  <span className="ea-rk-term">Start</span>
                  {sel.steps.map((s, i) => (
                    <span key={i} className="row" style={{ gap: 0 }}>
                      <span className="ea-rk-arrow"><Icon name="arrowRight" size={14} /></span>
                      <span className={`ea-rk-step ${s.state}`} title={s.note ?? s.label}>
                        <span className="n">Step {i + 1}</span>
                        <span className="l">{s.label}</span>
                        <span className="s">{s.state === "done" ? <><Icon name="check" size={12} />{s.evidence !== undefined ? `${fmtN(s.evidence)} item(s) of evidence` : "Done"}</>
                          : s.state === "noev" ? <><Icon name="minus" size={12} />No scan evidence</>
                          : s.state === "cur" ? <><span className="ea-pulse" />{drv[sel.id] ? "Reviewing…" : "Next"}</>
                          : s.state === "blocked" ? <><Icon name="x" size={12} />Stopped here</> : "Pending"}</span>
                      </span>
                    </span>
                  ))}
                  <span className="ea-rk-arrow"><Icon name="arrowRight" size={14} /></span><span className="ea-rk-term">{sel.status === "completed" ? "Done" : "End"}</span>
                </div>
                <div className="row small" style={{ gap: 10 }}><span className="ea-rk-bar6 grow"><span style={{ width: `${sel.progress}%` }} /></span><span className="mono">{sel.progress}%</span></div>
                {sel.status === "completed" && (
                  <div className={`callout ${sel.findings ? "warn" : "ok"}`}><Icon name={sel.findings ? "alert" : "checkCircle"} size={16} />
                    <div className="small">{sel.findings ? <>{fmtN(sel.findings)} open critical or high finding(s) back this flow on {sel.target || "the estate"}. <button className="ea-linkbtn" style={{ color: "var(--accent)" }} onClick={() => nav(`/easm/exposures?sev=critical,high${sel.target ? `&asset=${encodeURIComponent(sel.target)}` : ""}`)}>Open them in Exposures</button></> : "No open critical or high finding backs this flow. The chain is not reachable on current evidence."}
                      {sel.steps.some((s) => s.state === "noev") && ` ${sel.steps.filter((s) => s.state === "noev").length} step(s) had no scan evidence, so the result is only as complete as the last scans.`}</div></div>
                )}
                {(cs.techs.find((t) => t.key === sel.technique) as Tech | undefined)?.what && <div className="xs faint">{cs.techs.find((t) => t.key === sel.technique)?.what}</div>}
              </div></section>
            )}
          </div>
        )}
      {create && <NewCampaign techs={cs.techs} remote={cs.remote} onClose={() => setCreate(false)} onCreated={(id, start) => { if (cs.remote) cs.reload(); pick(id); if (start) { if (cs.remote) void drive(id, toast); else void act(id, runCampaign(id)); } }} />}
      <ConfirmDialog open={!!del} danger title="Delete campaign?" confirmLabel="Delete" body={`“${del?.name}” and its run history are removed. Findings stay.`} onClose={() => setDel(null)}
        onConfirm={() => { if (del) void act(del.id, deleteCampaign(del.id)); }} />
    </>
  );
}
function CampStatus({ c, live }: { c: Camp; live: boolean }) {
  const s = live ? "running" : c.status;
  return <span className={`ea-pill ${s === "running" ? "info" : s === "completed" ? "live" : s === "stopped" ? "bad" : ""}`}>{s === "running" && <span className="ea-pulse" />}{cap(s)}</span>;
}
function NewCampaign({ techs, remote, onClose, onCreated }: { techs: Tech[]; remote: boolean; onClose: () => void; onCreated: (id: string, start: boolean) => void }) {
  const toast = useToast();
  const targets = useColl("targets").rows;
  const hosts = useColl("hosts").rows;
  const [name, setName] = useState("");
  const [tech, setTech] = useState(techs[0]?.key ?? "");
  const [target, setTarget] = useState(remote ? "" : targets[0]?.label ?? "");
  const [mode, setMode] = useState<Campaign["mode"]>("Fully Automated");
  const [timeout, setTo] = useState("60");
  const [busy, setBusy] = useState(false);
  const tq = techs.find((t) => t.key === tech);
  const tn = Number(timeout);
  const hostOpts = useMemo(() => [{ value: "", label: "All assets" }, ...hosts.slice().sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0)).slice(0, 500).map((h) => ({ value: h.ip, label: h.hostname ? `${h.ip} · ${h.hostname}` : h.ip }))], [hosts]);
  const save = async (start: boolean) => {
    if (!tq) return;
    setBusy(true);
    const r = await createCampaign({ name: name.trim() || tq.label, technique: tech, target, mode, timeoutMinutes: tn });
    setBusy(false);
    if (!r.ok || !r.data) return toast(r.message, "alert");
    toast(start ? "Campaign created and started" : "Campaign created. Launch it when ready.", "check");
    onCreated(r.data, start); onClose();
  };
  const bad = !tq || !(tn >= 5 && tn <= 720) || (!remote && !target);
  return (
    <Modal open onClose={onClose} title="New validation campaign" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn" disabled={bad || busy} onClick={() => void save(false)}>Create</button><button className="btn primary" disabled={bad || busy} onClick={() => void save(true)}>{busy ? "Creating…" : "Create and launch"}</button></>}>
      <Field label="Technique">{techs.length ? <ESelect value={tech} onChange={setTech} options={techs.map((t) => ({ value: t.key, label: t.label }))} /> : <div className="small muted">The technique library did not load.</div>}</Field>
      {tq?.what && <div className="small muted">{tq.what}</div>}
      <Field label="Campaign name"><input className="input" value={name} maxLength={120} placeholder={tq?.label ?? ""} onChange={(e) => setName(e.target.value)} /></Field>
      <div className="grid g2">
        {remote
          ? <Field label="Target" hint="Results count the open critical and high findings on this address, or on every asset."><ESelect value={target} onChange={setTarget} options={hostOpts} /></Field>
          : <Field label="Target seed">{targets.length ? <ESelect value={target} onChange={setTarget} options={targets.map((t) => ({ value: t.label, label: `${t.label} · ${lobName(t.lob)}` }))} /> : <div className="small muted">Add a seed first.</div>}</Field>}
        <Field label="Timeout (minutes)" hint="5 to 720"><input className="input" type="number" min={5} max={720} value={timeout} onChange={(e) => setTo(e.target.value)} /></Field>
      </div>
      <Field label="Execution"><Seg value={mode} onChange={setMode} options={[{ value: "Fully Automated", label: "Fully automated" }, { value: "Step-by-step", label: "Step by step" }]} /></Field>
      {tq && <div className="ea-rk-flow">{tq.steps.map((s, i) => <span key={i} className="row" style={{ gap: 0 }}>{i > 0 && <span className="ea-rk-arrow"><Icon name="arrowRight" size={14} /></span>}<span className="ea-rk-step"><span className="n">Step {i + 1}</span><span className="l">{s}</span></span></span>)}</div>}
    </Modal>
  );
}
