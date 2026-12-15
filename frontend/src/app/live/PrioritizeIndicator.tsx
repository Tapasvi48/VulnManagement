/**
 * The top bar's prioritization indicator: while the backend unifies or scores vulnerabilities
 * (after an upload, an intel sync, a CrowdStrike sync or a manual run) a pill with a progress
 * ring - "Prioritizing 1,240 of 5,000 · 25%". A click shows the phase, the public-intel lookups
 * still queued, Stop, and "Run prioritization" (rescore every open vulnerability now). When a
 * run ends the scores on screen are reloaded.
 */
import { useEffect, useRef, useState } from "react";
import { Popover, Progress, cx } from "../ui/kit";
import { Icon } from "../ui/icons";
import * as api from "./api";
import { isLive, loadCounts, loadDashboard, loadDetails, loadVulns } from "./sync";
import { ProgressRing } from "./ImportIndicator";

const POKE = "vx:prioritize-poke";

/** Rescore every vulnerability now; the indicator follows the run. */
export async function runPrioritization(): Promise<api.ReprioritizeStatus> {
  const s = await api.vulns.reprioritize();
  window.dispatchEvent(new Event(POKE));
  return s;
}

function useScoringProgress(): [api.ScoringProgress | null, () => void] {
  const [p, setP] = useState<api.ScoringProgress | null>(null);
  const [tick, setTick] = useState(0);
  const running = p?.status === "running" || !!p?.queue?.running;
  useEffect(() => {
    if (!isLive()) return;
    let alive = true;
    const read = () => api.vulns.scoringProgress().then((x) => { if (alive) setP(x); }).catch(() => undefined);
    void read();
    const t = setInterval(read, running ? 2500 : 15000);
    const poke = () => { void read(); setTimeout(read, 1200); };
    window.addEventListener(POKE, poke);
    return () => { alive = false; clearInterval(t); window.removeEventListener(POKE, poke); };
  }, [running, tick]);
  return [p, () => setTick((n) => n + 1)];
}

export function PrioritizeIndicator() {
  const [p, refresh] = useScoringProgress();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState<"run" | "stop" | null>(null);
  const [ended, setEnded] = useState(false);
  const running = p?.status === "running";
  const queued = p?.queue?.queued ?? 0;
  const lookingUp = !!p?.queue?.running && !running;
  const wasRunning = useRef(false);

  useEffect(() => {
    const now = running || lookingUp;
    if (wasRunning.current && !now) {
      // A run just ended: the scores on screen are stale.
      void loadVulns(); void loadCounts(); void loadDashboard(); void loadDetails();
      setEnded(true);
      const t = setTimeout(() => setEnded(false), 5000);
      wasRunning.current = now;
      return () => clearTimeout(t);
    }
    wasRunning.current = now;
  }, [running, lookingUp]);

  if (!isLive() || !p) return null;
  const total = p.total ?? 0, done = Math.min(p.done ?? 0, total);
  const pct = total ? Math.round((done / total) * 100) : 0;
  const active = running || lookingUp;
  const label = running
    ? `${p.phase && p.phase !== "Scoring" ? p.phase : "Prioritizing"}${total ? ` ${done.toLocaleString()} of ${total.toLocaleString()} · ${pct}%` : ""}`
    : lookingUp ? "Checking exploit sources" : ended ? "Prioritization finished" : "Prioritize";

  const run = async () => { setBusy("run"); try { await runPrioritization(); refresh(); } catch { /* shown by the status */ } finally { setBusy(null); } };
  const stop = async () => { setBusy("stop"); try { await api.vulns.stopPrioritization(); refresh(); } finally { setBusy(null); } };

  return (
    <Popover align="right" width={360} open={open} onOpenChange={setOpen} trigger={({ toggle, open: o }) => (
      <button className={cx("btn sm pill imp-pill", !active && ended && "ended ok")} onClick={toggle} aria-expanded={o} aria-label={`${label}. Show prioritization`} title="Prioritization">
        {active ? <ProgressRing value={pct} indeterminate={!total || lookingUp} /> : <Icon name={ended ? "checkCircle" : "target"} size={15} />}
        <span className="lbl" aria-live="polite">{label}</span>
      </button>
    )}>
      <div className="imp-pop" style={{ padding: 12 }}>
        <div className="row" style={{ gap: 8, marginBottom: 8 }}>
          <span className="strong grow">Prioritization</span>
          {active ? <span className="badge tone-accent">Running</span> : <span className="badge tone-neutral">{p.status === "interrupted" ? "Interrupted" : "Idle"}</span>}
        </div>
        {running && (
          <>
            <div className="small">{p.label ?? "Scoring vulnerabilities"}</div>
            <Progress value={pct} indeterminate={!total} style={{ height: 6, margin: "8px 0 4px" }} />
            <div className="faint xs">{p.phase ?? "Scoring"}{total ? ` · ${done.toLocaleString()} of ${total.toLocaleString()} vulnerabilities` : ""}</div>
          </>
        )}
        {lookingUp && <div className="small muted">Checking public exploit sources for new CVEs; changed scores are updated when it finishes.</div>}
        {queued > 0 && <div className="faint xs" style={{ marginTop: 6 }}>{queued.toLocaleString()} more vulnerabilities queued from later uploads; they are checked together next.</div>}
        {!active && p.status !== "idle" && p.label && <div className="small muted">Last run: {p.label}{p.total ? `, ${(p.done ?? 0).toLocaleString()} of ${p.total.toLocaleString()}` : ""}.</div>}
        <div className="row" style={{ gap: 8, marginTop: 12 }}>
          {running && <button className="btn sm" disabled={!!busy} onClick={() => void stop()}><Icon name="x" size={13} />{busy === "stop" ? "Stopping…" : "Stop"}</button>}
          <div className="spacer" />
          <button className="btn sm primary" disabled={running || !!busy} onClick={() => void run()}><Icon name="refresh" size={13} />{busy === "run" ? "Starting…" : "Run prioritization"}</button>
        </div>
        <div className="faint xs" style={{ marginTop: 8 }}>Uploads unify and score their own vulnerabilities automatically. Run it by hand after changing weights, node criticality or rules.</div>
      </div>
    </Popover>
  );
}
