/**
 * Manual prioritization. Uploads, deduplication and field corrections only queue vulnerabilities
 * for scoring; scores change when someone runs prioritization (unless an admin turns
 * auto-prioritize on). Everything here reads GET /api/prioritization/status:
 *
 *   - <PrioritizeIndicator> : the top bar pill - "Prioritizing 1,240 of 5,000 · 25%" while a run
 *     goes, "1,240 to prioritize" while vulnerabilities wait. A click shows <PrioritizationControls>.
 *   - <PrioritizationControls> : the waiting count, "Prioritize pending", "Reprioritize all"
 *     (confirmed), the running job's progress with Cancel, and the auto-prioritize toggle (admins).
 *   - <PendingPrioritizationBar> : one line for pages that show scores ("N waiting · Prioritize pending").
 *
 * Older backend runs that are not jobs (an intel sync rescoring changed CVEs) still show through
 * GET /api/system/scoring-progress.
 */
import { useEffect, useRef, useState } from "react";
import { ConfirmDialog, PageLoading, Popover, Spinner, Toggle, cx, useToast } from "../ui/kit";
import { Icon } from "../ui/icons";
import * as api from "./api";
import { inBackground } from "../data/platform";
import { isLive, loadCounts, loadDashboard, loadDetails, loadVulns } from "./sync";
import { ProgressRing } from "./ImportIndicator";
import { JobProgress } from "./JobsUI";
import { isActiveJob, jobPercent, setAutoPrioritize, startPrioritization, useActiveJob, useJob, usePrioritizationStatus } from "./jobs";
import { useLiveSession } from "./ui";

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const POKE = "vx:prioritize-poke";

/** Score the vulnerabilities waiting for it (or every one); the indicator follows the job. */
export async function runPrioritization(scope: "pending" | "all" = "pending", lobId: string | null = null) {
  const r = await startPrioritization(scope, lobId);
  window.dispatchEvent(new Event(POKE));
  return r;
}

/** Legacy scoring runs that are not background jobs (intel sync rescoring, public exploit lookups). */
function useLegacyScoring(): api.ScoringProgress | null {
  const [p, setP] = useState<api.ScoringProgress | null>(null);
  const running = p?.status === "running" || !!p?.queue?.running;
  useEffect(() => {
    if (!isLive()) return;
    let alive = true;
    const read = () => inBackground(() => api.vulns.scoringProgress()).then((x) => { if (alive) setP(x); }).catch(() => undefined);
    void read();
    const t = setInterval(read, running ? 3000 : 30000);
    const poke = () => { void read(); setTimeout(read, 1500); };
    window.addEventListener(POKE, poke);
    return () => { alive = false; clearInterval(t); window.removeEventListener(POKE, poke); };
  }, [running]);
  return p;
}

/** The current prioritization job: a running one, else the status's most recent one. */
function usePrioJob(): api.Job | null {
  const { status } = usePrioritizationStatus();
  const active = useActiveJob(/^prioritize$/);
  const tracked = useJob(active ? null : status?.job?.id ?? null);
  return active ?? tracked ?? status?.job ?? null;
}

const canRun = (role?: string) => role === "admin" || role === "analyst";

export function PrioritizationControls({ lobId, lobName, compact }: { lobId?: string | null; lobName?: string; compact?: boolean }) {
  const role = useLiveSession()?.user?.role;
  const admin = role === "admin";
  const toast = useToast();
  const { status, error } = usePrioritizationStatus();
  const job = usePrioJob();
  const legacy = useLegacyScoring();
  const [busy, setBusy] = useState<"pending" | "all" | "auto" | null>(null);
  const [confirmAll, setConfirmAll] = useState(false);
  const running = isActiveJob(job);
  const pending = status?.pending_keys ?? 0;
  const unscored = status?.unscored_groups ?? 0;

  const run = async (scope: "pending" | "all") => {
    setBusy(scope);
    try { await runPrioritization(scope, lobId ?? null); toast(scope === "all" ? `Reprioritizing every vulnerability${lobName ? ` of ${lobName}` : ""}` : "Prioritizing the waiting vulnerabilities", "checkCircle"); }
    catch (e) { toast(msg(e), "alert"); }
    finally { setBusy(null); }
  };
  const toggleAuto = async (on: boolean) => {
    setBusy("auto");
    try { await setAutoPrioritize(on); toast(on ? "Auto-prioritize on: uploads score their vulnerabilities" : "Auto-prioritize off: run prioritization by hand", "checkCircle"); }
    catch (e) { toast(msg(e), "alert"); }
    finally { setBusy(null); }
  };

  if (error && !status) return <div className="lv-status error" role="alert"><Icon name="alert" size={15} className="lv-status-ico" /><span className="lv-status-msg"><b>Could not read the prioritization status.</b> {error}</span></div>;
  if (!status) return <PageLoading compact label="Reading the prioritization status…" />;
  return (
    <div className="lv-prio">
      <div className="lv-prio-num">
        <b>{pending.toLocaleString()}</b>
        <span>{pending === 1 ? "vulnerability" : "vulnerabilities"} waiting to be prioritized</span>
        {unscored > 0 && <span className="faint small">· {unscored.toLocaleString()} never scored</span>}
      </div>
      {!compact && <div className="faint small">New uploads, deduplication changes and field corrections queue vulnerabilities here. Their scores change when you run prioritization.</div>}
      {job && (running || !compact) && <JobProgress job={job} compact={compact} canCancel={canRun(role)} />}
      {!running && legacy?.status === "running" && (
        <div className="lv-job compact">
          <div className="lv-job-head"><ProgressRing value={legacy.total ? ((legacy.done ?? 0) / legacy.total) * 100 : 0} indeterminate={!legacy.total} size={16} /><span className="strong grow">{legacy.label ?? "Scoring vulnerabilities"}</span></div>
          <div className="faint xs">{legacy.phase ?? "Scoring"}{legacy.total ? ` · ${(legacy.done ?? 0).toLocaleString()} of ${legacy.total.toLocaleString()}` : ""}</div>
        </div>
      )}
      {!!legacy?.queue?.running && <div className="faint xs">Checking public exploit sources for new CVEs; changed scores update when it finishes.</div>}
      {canRun(role) ? (
        <div className="row wrap" style={{ gap: 8 }}>
          <button className="btn sm primary" disabled={running || !!busy || pending === 0} onClick={() => void run("pending")} title={pending ? undefined : "Nothing is waiting"}>
            {busy === "pending" ? <><Spinner size="sm" />Starting…</> : <><Icon name="target" size={13} />{lobName ? `Prioritize pending in ${lobName}` : "Prioritize pending"}</>}
          </button>
          <button className="btn sm" disabled={running || !!busy} onClick={() => setConfirmAll(true)}>{busy === "all" ? <><Spinner size="sm" />Starting…</> : <><Icon name="refresh" size={13} />Reprioritize all</>}</button>
        </div>
      ) : <div className="faint xs">An analyst or admin runs prioritization.</div>}
      <div className="lv-prio-auto">
        <Toggle label="Auto-prioritize after uploads" on={status.auto_prioritize} disabled={!admin || busy === "auto"} onChange={(v) => void toggleAuto(v)} />
        <div className="col" style={{ gap: 2 }}>
          <span className="small strong">Auto-prioritize {status.auto_prioritize ? "on" : "off"}</span>
          <span className="faint xs">{status.auto_prioritize ? "Every upload scores its own vulnerabilities when it finishes." : "Uploads only queue vulnerabilities; nothing is scored until someone runs prioritization."}{!admin ? " Only an admin can change this." : ""}</span>
        </div>
      </div>
      <ConfirmDialog open={confirmAll} onClose={() => setConfirmAll(false)} title={lobName ? `Reprioritize every vulnerability of ${lobName}?` : "Reprioritize every vulnerability?"} confirmLabel="Reprioritize all"
        body={<>Every vulnerability{lobName ? ` of ${lobName}` : ""} is scored again with the current weights, node criticality, rules and intel, not only the {pending.toLocaleString()} waiting. On a large estate this takes a while; it runs in the background and you can cancel it.</>}
        onConfirm={() => void run("all")} />
    </div>
  );
}

/** One line for pages that show scores: what waits and the button to score it. Nothing while nothing waits. */
export function PendingPrioritizationBar({ lobId, lobName }: { lobId?: string | null; lobName?: string }) {
  const role = useLiveSession()?.user?.role;
  const toast = useToast();
  const { status } = usePrioritizationStatus();
  const job = usePrioJob();
  const [busy, setBusy] = useState(false);
  if (!isLive() || !status) return null;
  const running = isActiveJob(job);
  const pct = job && running ? jobPercent(job) : null;
  if (!running && !status.pending_keys) return null;
  const p = job?.progress;
  return (
    <div className="lv-prio-bar" role="status">
      {running ? <ProgressRing value={pct ?? 0} indeterminate={pct == null} size={16} /> : <Icon name="target" size={15} />}
      <span className="grow">
        {running ? <>Prioritizing{p?.total ? ` ${Math.min(p.done, p.total).toLocaleString()} of ${p.total.toLocaleString()}` : ""}{pct != null ? ` · ${Math.round(pct)}%` : ""}. Scores update when it finishes.</>
          : <><b>{status.pending_keys.toLocaleString()}</b> vulnerabilit{status.pending_keys === 1 ? "y" : "ies"} waiting to be prioritized. Scores shown are from the last run{status.auto_prioritize ? "" : "; prioritization runs only when someone starts it"}.</>}
      </span>
      {!running && canRun(role) && (
        <button className="btn sm primary" disabled={busy} onClick={async () => { setBusy(true); try { await runPrioritization("pending", lobId ?? null); } catch (e) { toast(msg(e), "alert"); } finally { setBusy(false); } }}>
          {busy ? <><Spinner size="sm" />Starting…</> : <><Icon name="target" size={13} />{lobName ? `Prioritize pending in ${lobName}` : "Prioritize pending"}</>}
        </button>
      )}
    </div>
  );
}

export function PrioritizeIndicator() {
  const { status } = usePrioritizationStatus();
  const job = usePrioJob();
  const [open, setOpen] = useState(false);
  const [ended, setEnded] = useState(false);
  const running = isActiveJob(job);
  const wasRunning = useRef(false);

  useEffect(() => {
    if (wasRunning.current && !running) {
      // A run just ended: the scores on screen are stale.
      void loadVulns(); void loadCounts(); void loadDashboard(); void loadDetails();
      setEnded(true);
      const t = setTimeout(() => setEnded(false), 5000);
      wasRunning.current = running;
      return () => clearTimeout(t);
    }
    wasRunning.current = running;
  }, [running]);

  if (!isLive()) return null;
  const pct = job && running ? jobPercent(job) : null;
  const p = job?.progress;
  const pending = status?.pending_keys ?? 0;
  const failed = job?.status === "failed";
  const label = running
    ? `Prioritizing${p?.total ? ` ${Math.min(p.done, p.total).toLocaleString()} of ${p.total.toLocaleString()}` : ""}${pct != null ? ` · ${Math.round(pct)}%` : ""}`
    : ended ? (failed ? "Prioritization failed" : "Prioritization finished")
      : pending ? `${pending.toLocaleString()} to prioritize` : "Prioritize";

  return (
    <Popover align="right" width={380} open={open} onOpenChange={setOpen} trigger={({ toggle, open: o }) => (
      <button className={cx("btn sm pill imp-pill", !running && ended && (failed ? "ended fail" : "ended ok"))} onClick={toggle} aria-expanded={o} aria-label={`${label}. Show prioritization`} title="Prioritization">
        {running ? <ProgressRing value={pct ?? 0} indeterminate={pct == null} /> : <Icon name={ended ? (failed ? "alert" : "checkCircle") : "target"} size={15} />}
        <span className="lbl" aria-live="polite">{label}</span>
      </button>
    )}>
      <div className="imp-pop" style={{ padding: 12 }}>
        <div className="row" style={{ gap: 8, marginBottom: 8 }}>
          <span className="strong grow">Prioritization</span>
          {running ? <span className="badge tone-accent">Running</span> : <span className="badge tone-neutral">{status?.auto_prioritize ? "Automatic" : "Manual"}</span>}
        </div>
        {open && <PrioritizationControls compact />}
      </div>
    </Popover>
  );
}
