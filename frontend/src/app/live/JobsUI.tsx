/**
 * Background job progress, shared by every page that starts a job (Unified rules rebuild, field
 * value renames, asset edits, prioritization) and by the top bar:
 *
 *   - <JobProgress job> : title, stage, "done of total", a percent bar, Cancel, and how it ended.
 *   - <JobsIndicator>   : the top bar pill while regroup / rename jobs run ("Regrouping · 42%"),
 *                         a check (or an alert) for a few seconds when the last one ends; a click
 *                         lists the running jobs and those ended this session. Prioritization has
 *                         its own pill (PrioritizeIndicator).
 */
import { useEffect, useRef, useState } from "react";
import { Popover, Progress, cx, useToast } from "../ui/kit";
import { Icon } from "../ui/icons";
import type * as api from "./api";
import { ProgressRing } from "./ImportIndicator";
import { cancelJob, isActiveJob, jobPercent, jobTitle, useJobs } from "./jobs";
import { liveDataSlice, isLive } from "./sync";

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const STATUS_LABEL: Record<string, string> = { queued: "Queued", running: "Running", complete: "Finished", failed: "Failed", cancelled: "Cancelled" };
const STATUS_TONE: Record<string, string> = { queued: "tone-neutral", running: "tone-accent", complete: "tone-low", failed: "tone-crit", cancelled: "tone-neutral" };

/** "Regrouping hosts · 1,200 of 5,000 · 24%" */
export function jobLine(j: api.Job): string {
  const p = j.progress ?? { stage: "", done: 0, total: 0, percent: null, detail: null };
  const pct = jobPercent(j);
  const parts = [p.stage ? p.stage.charAt(0).toUpperCase() + p.stage.slice(1).replace(/_/g, " ") : STATUS_LABEL[j.status] ?? j.status];
  if (p.total) parts.push(`${Math.min(p.done, p.total).toLocaleString()} of ${p.total.toLocaleString()}`);
  if (pct != null && isActiveJob(j)) parts.push(`${Math.round(pct)}%`);
  return parts.join(" · ");
}

/** What a finished job did, from its result (counts it reports), in a short line. */
function resultLine(j: api.Job): string {
  const r = j.result;
  if (!r || typeof r !== "object") return "";
  const bits: string[] = [];
  for (const [k, v] of Object.entries(r)) {
    if (typeof v === "number") bits.push(`${v.toLocaleString()} ${k.replace(/_/g, " ")}`);
    if (bits.length >= 4) break;
  }
  return bits.join(" · ");
}

/** One job: title, stage, counts, a percent bar and Cancel while it runs; how it ended once it has. */
export function JobProgress({ job, compact, canCancel = true, lobName }: { job: api.Job; compact?: boolean; canCancel?: boolean; lobName?: string | null }) {
  const toast = useToast();
  const [cancelling, setCancelling] = useState(false);
  const active = isActiveJob(job);
  const pct = jobPercent(job);
  const lobs = liveDataSlice.useSelect((d) => d.apiLobs);
  const lob = lobName ?? (job.lob_id ? lobs?.find((l) => l.id === job.lob_id)?.name : null);
  useEffect(() => { if (!active) setCancelling(false); }, [active]);
  const cancel = async () => {
    setCancelling(true);
    try { await cancelJob(job.id); toast("Cancel requested: the job stops after its current batch", "info"); }
    catch (e) { toast(msg(e), "alert"); setCancelling(false); }
  };
  return (
    <div className={cx("lv-job", compact && "compact", job.status)} role="status" aria-live="polite">
      <div className="lv-job-head">
        {active ? <ProgressRing value={pct ?? 0} indeterminate={pct == null} size={16} />
          : <Icon name={job.status === "complete" ? "checkCircle" : job.status === "failed" ? "alert" : "x"} size={15} className="lv-job-ico" />}
        <span className="strong grow ellipsis" title={jobTitle(job)}>{jobTitle(job)}{lob ? <span className="faint"> · {lob}</span> : null}</span>
        <span className={cx("badge", STATUS_TONE[job.status] ?? "tone-neutral")}>{cancelling && active ? "Cancelling…" : STATUS_LABEL[job.status] ?? job.status}</span>
        {active && canCancel && <button className="btn xs ghost" disabled={cancelling} onClick={() => void cancel()} aria-label={`Cancel ${jobTitle(job)}`}>Cancel</button>}
      </div>
      {active && <Progress value={pct ?? 0} indeterminate={pct == null} style={{ height: 5 }} label={`${jobTitle(job)} progress`} />}
      <div className="faint xs lv-job-sub">
        {active ? jobLine(job) : job.status === "failed" ? <span style={{ color: "var(--crit)" }}>{job.error ?? "The job failed."}</span>
          : job.status === "cancelled" ? "Stopped before it finished; what it had done is kept."
            : resultLine(job) || "Done."}
        {active && job.progress?.detail ? <> · {job.progress.detail}</> : null}
      </div>
    </div>
  );
}

/** Top bar: regroup / rename jobs with progress (prioritization has its own pill). */
export function JobsIndicator() {
  const s = useJobs();
  const [open, setOpen] = useState(false);
  const [ended, setEnded] = useState<"ok" | "fail" | null>(null);
  // Every job but prioritization (regroup, rename and kinds added later).
  const running = s.active.filter((j) => j.kind !== "prioritize");
  const before = useRef<string[]>([]);
  const key = running.map((j) => j.id).join(",");
  useEffect(() => {
    const was = before.current;
    before.current = running.map((j) => j.id);
    if (running.length) { setEnded(null); return; }
    if (!was.length) return;
    const finished = was.map((id) => s.byId[id]).filter(Boolean) as api.Job[];
    setEnded(finished.some((j) => j.status === "failed") ? "fail" : "ok");
    const t = setTimeout(() => setEnded(null), 5000);
    return () => clearTimeout(t);
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!isLive() || (!running.length && !ended && !open)) return null;
  const pcts = running.map(jobPercent).filter((p): p is number => p != null);
  const pct = pcts.length ? Math.round(pcts.reduce((a, b) => a + b, 0) / pcts.length) : 0;
  const label = running.length === 1 ? `${jobTitle(running[0])}${pcts.length ? ` · ${pct}%` : ""}`
    : running.length ? `${running.length} background jobs${pcts.length ? ` · ${pct}%` : ""}`
      : ended === "fail" ? "A background job failed" : "Regrouping finished";
  const recent = s.finished.map((id) => s.byId[id]).filter((j): j is api.Job => !!j && j.kind !== "prioritize").slice(0, 5);
  return (
    <Popover align="right" width={380} open={open} onOpenChange={setOpen} trigger={({ toggle, open: o }) => (
      <button className={cx("btn sm pill imp-pill", !running.length && ended && `ended ${ended}`)} onClick={toggle} aria-expanded={o} aria-label={`${label}. Show background jobs`} title="Background jobs">
        {running.length ? <ProgressRing value={pct} indeterminate={!pcts.length} /> : <Icon name={ended === "fail" ? "alert" : "checkCircle"} size={15} />}
        <span className="lbl" aria-live="polite">{label}</span>
      </button>
    )}>
      <div className="imp-pop" style={{ padding: 12, gap: 10 }}>
        <div className="row" style={{ gap: 8 }}>
          <span className="strong grow">Background jobs</span>
          {running.length > 0 && <span className="badge tone-accent">{running.length} running</span>}
        </div>
        {!running.length && !recent.length && <div className="muted small">Nothing running.</div>}
        {running.map((j) => <JobProgress key={j.id} job={j} compact />)}
        {recent.length > 0 && <>
          <div className="section-label" style={{ marginTop: 4 }}>Ended this session</div>
          {recent.map((j) => <JobProgress key={j.id} job={j} compact />)}
        </>}
        <div className="faint xs">Regrouping applies deduplication rules and field corrections to existing vulnerabilities. It never changes scores: run prioritization for that.</div>
      </div>
    </Popover>
  );
}
