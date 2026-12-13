/**
 * Threat intel feeds (/configure/intel-feeds): the public feeds that keep vulnerability scores
 * current - CISA KEV, FIRST EPSS and NVD CVSS. Shows each feed's last successful pull, its age,
 * how many items it returned, what the last refresh changed and any error, with a "Refresh now"
 * button that starts a refresh and follows its progress.
 *
 * Live mode reads GET /api/intel/status (polled; faster while a refresh runs), starts a refresh
 * with POST /api/intel/refresh (admins) and edits the schedule through the exploit-intel
 * settings API. Demo mode shows believable sample status and simulates a refresh.
 */
import { useEffect, useRef, useState } from "react";
import { Icon } from "../../ui/icons";
import { Badge, Callout, Progress, useToast } from "../../ui/kit";
import { isLive } from "../../live/sync";
import { useLiveSession, LiveBadge } from "../../live/ui";
import * as api from "../../live/api";
import type { IntelFeedStatus, IntelRefreshJob, IntelStatus } from "../../live/api";
import { SettingsFrame, Section } from "./common";

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const HOUR = 3_600_000;

/** "3 min ago" / "5 h ago" / "2 d ago" / "in 4 h" against the real clock. */
export function relTime(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "—";
  const diff = now - new Date(iso).getTime();
  const abs = Math.abs(diff);
  const s = abs < 90_000 ? "1 min" : abs < HOUR ? `${Math.round(abs / 60_000)} min` : abs < 48 * HOUR ? `${Math.round(abs / HOUR)} h` : `${Math.round(abs / (24 * HOUR))} d`;
  return diff < 0 ? `in ${s}` : `${s} ago`;
}
const fmtTime = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");
const fmtNum = (n: number) => n.toLocaleString();

/** The refresh steps in order; the job's `phase` text starts with one of these. */
const STEPS = ["Queued", "CISA KEV", "EPSS", "NVD", "Rescoring", "Done"] as const;
export function stepOf(phase: string | null | undefined): number {
  const i = STEPS.findIndex((s) => (phase ?? "").startsWith(s));
  return i < 0 ? 0 : i;
}

/** A feed is stale when its last success is older than twice the refresh interval (and at least a day). */
function feedState(f: IntelFeedStatus, intervalHours: number): { tone: string; label: string } {
  if (!f.last_success_at) return f.last_attempt_at ? { tone: "crit", label: "Never succeeded" } : { tone: "neutral", label: "Not pulled yet" };
  if (!f.ok) return { tone: "crit", label: "Last pull failed" };
  if (f.last_error) return { tone: "med", label: "Partial" };
  const limit = Math.max(24, (intervalHours || 24) * 2);
  if ((f.age_hours ?? 0) > limit) return { tone: "high", label: "Stale" };
  return { tone: "low", label: "OK" };
}

/* ------------------------------------------------------------------ demo sample */
const iso = (msAgo: number, now: number) => new Date(now - msAgo).toISOString();
export function demoIntelStatus(now = Date.now()): IntelStatus {
  const started = now - 5 * HOUR - 12 * 60_000;
  return {
    offline: false,
    interval_hours: 24,
    next_run_at: new Date(started + 24 * HOUR).toISOString(),
    job: {
      status: "complete", trigger: "scheduled", phase: "Done", started_at: iso(now - started, now),
      finished_at: iso(now - started - 6 * 60_000 - 41_000, now), updated_at: iso(now - started - 6 * 60_000 - 41_000, now),
      error: null, open_cves: 1912,
      summary: { open_cves: 1912, kev_changed: ["CVE-2026-20127", "CVE-2026-1340"], epss_changed: 23, nvd_changed: 11, cves_changed: 36, vulns_rescored: 58 },
    },
    feeds: [
      { feed: "cisa_kev", label: "CISA KEV catalog", description: "Known exploited vulnerabilities (whole catalog)",
        last_attempt_at: iso(5 * HOUR + 12 * 60_000, now), last_success_at: iso(5 * HOUR + 12 * 60_000 - 2_400, now), age_hours: 5.2,
        last_error: null, ok: true, item_count: 1486, cached_count: 1486, cves_changed: 2, vulns_rescored: 9, duration_seconds: 2.4 },
      { feed: "epss", label: "FIRST EPSS", description: "Exploit prediction score of every CVE on an open vulnerability",
        last_attempt_at: iso(5 * HOUR + 11 * 60_000, now), last_success_at: iso(5 * HOUR + 10 * 60_000, now), age_hours: 5.17,
        last_error: null, ok: true, item_count: 1874, cached_count: 2390, cves_changed: 23, vulns_rescored: 41, duration_seconds: 38.6 },
      { feed: "nvd", label: "NVD CVSS", description: "CVSS base score for CVEs that still have none",
        last_attempt_at: iso(5 * HOUR + 10 * 60_000, now), last_success_at: iso(5 * HOUR + 4 * 60_000, now), age_hours: 5.07,
        last_error: "128 CVE(s) still without CVSS are left for the next run (NVD rate limit)", ok: true, item_count: 50,
        cached_count: 2207, cves_changed: 11, vulns_rescored: 12, duration_seconds: 352.0 },
    ],
  };
}

/** Demo refresh: walks the same phases as the backend job, then marks every feed fresh. */
function simulateRefresh(set: (fn: (s: IntelStatus) => IntelStatus) => void, done: (s: IntelRefreshJob) => void): () => void {
  const timers: number[] = [];
  const at = (ms: number, fn: () => void) => timers.push(window.setTimeout(fn, ms));
  const startedAt = new Date().toISOString();
  const phase = (p: string) => set((s) => ({ ...s, job: { ...s.job, status: "running", trigger: "manual", phase: p, started_at: startedAt, finished_at: null, error: null, updated_at: new Date().toISOString() } }));
  phase("Queued");
  at(500, () => phase("CISA KEV catalog"));
  at(1700, () => phase("EPSS for 1912 CVE(s)"));
  at(3300, () => phase("NVD CVSS for CVEs without a score"));
  at(4900, () => phase("Rescoring 7 open vulnerabilities"));
  at(6000, () => set((s) => {
    const now = new Date().toISOString();
    const summary = { open_cves: 1912, kev_changed: ["CVE-2026-21887"], epss_changed: 4, nvd_changed: 2, cves_changed: 7, vulns_rescored: 7 };
    const job: IntelRefreshJob = { ...s.job, status: "complete", phase: "Done", finished_at: now, updated_at: now, open_cves: 1912, summary };
    const fresh = (f: IntelFeedStatus, changes: Partial<IntelFeedStatus>): IntelFeedStatus => ({ ...f, last_attempt_at: startedAt, last_success_at: now, age_hours: 0, ok: true, ...changes });
    window.setTimeout(() => done(job), 0);
    return {
      ...s, job, next_run_at: new Date(Date.now() + s.interval_hours * HOUR).toISOString(),
      feeds: s.feeds.map((f) => f.feed === "cisa_kev" ? fresh(f, { item_count: f.item_count + 1, cached_count: f.cached_count + 1, cves_changed: 1, vulns_rescored: 3, last_error: null, duration_seconds: 2.1 })
        : f.feed === "epss" ? fresh(f, { cves_changed: 4, vulns_rescored: 4, last_error: null, duration_seconds: 36.2 })
          : fresh(f, { item_count: 50, cves_changed: 2, vulns_rescored: 2, duration_seconds: 351.4, last_error: "78 CVE(s) still without CVSS are left for the next run (NVD rate limit)" })),
    };
  }));
  return () => timers.forEach((t) => window.clearTimeout(t));
}

function summaryText(job: IntelRefreshJob): string {
  const s = job.summary;
  if (!s) return "";
  const kev = s.kev_changed?.length ?? 0;
  const parts = [
    `${fmtNum(s.cves_changed ?? 0)} CVE${s.cves_changed === 1 ? "" : "s"} changed`,
    kev ? `${kev} newly in KEV` : null,
    s.epss_changed ? `${s.epss_changed} EPSS moves` : null,
    s.nvd_changed ? `${s.nvd_changed} new CVSS` : null,
  ].filter(Boolean);
  return `${parts.join(" · ")} — ${fmtNum(s.vulns_rescored ?? 0)} open vulnerabilit${s.vulns_rescored === 1 ? "y" : "ies"} rescored`;
}

/* ------------------------------------------------------------------ page */
export function IntelFeedsPage() {
  const live = isLive();
  const session = useLiveSession();
  const admin = !live || session?.user?.role === "admin";
  const toast = useToast();
  const [status, setStatus] = useState<IntelStatus | null>(() => (live ? null : demoIntelStatus()));
  const [loadError, setLoadError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [interval, setIntervalDraft] = useState<string>("");
  const [savingInterval, setSavingInterval] = useState(false);
  const running = status?.job.status === "running";
  const runningRef = useRef(running);
  runningRef.current = running;
  const wasRunning = useRef(false);
  const cancelDemo = useRef<(() => void) | null>(null);

  // Live: poll the status - every 2 s while a refresh runs, every 30 s otherwise.
  useEffect(() => {
    if (!live) return;
    let alive = true;
    let timer: number | undefined;
    const tick = async () => {
      try {
        const s = await api.intel.status();
        if (!alive) return;
        setStatus(s);
        setLoadError(null);
      } catch (e) {
        if (alive) setLoadError(msg(e));
      } finally {
        if (alive) timer = window.setTimeout(tick, runningRef.current ? 2000 : 30000);
      }
    };
    void tick();
    return () => { alive = false; window.clearTimeout(timer); };
  }, [live]);

  // Ages tick on their own; the demo refresh is cancelled when leaving the page.
  useEffect(() => { const t = window.setInterval(() => setNow(Date.now()), 30_000); return () => { window.clearInterval(t); cancelDemo.current?.(); }; }, []);
  useEffect(() => { if (status && interval === "") setIntervalDraft(String(status.interval_hours)); }, [status, interval]);

  // A live refresh that finishes while the page is open is announced once.
  useEffect(() => {
    if (!status) return;
    if (wasRunning.current && !running && live) {
      if (status.job.status === "complete") toast(`Threat intel refreshed: ${summaryText(status.job)}`, "checkCircle");
      else if (status.job.status === "failed") toast(`Threat intel refresh failed: ${status.job.error ?? "unknown error"}`, "alert");
    }
    wasRunning.current = running;
  }, [running, status, live, toast]);

  const refreshNow = async () => {
    if (!status) return;
    if (!live) {
      cancelDemo.current = simulateRefresh((fn) => setStatus((s) => (s ? fn(s) : s)), (job) => toast(`Threat intel refreshed: ${summaryText(job)}`, "checkCircle"));
      return;
    }
    setStarting(true);
    try {
      const job = await api.intel.refresh();
      setStatus((s) => (s ? { ...s, job } : s));
    } catch (e) {
      toast(msg(e), "alert");
    } finally {
      setStarting(false);
    }
  };

  const saveInterval = async () => {
    const hours = Number(interval);
    if (!Number.isFinite(hours) || hours < 0 || hours > 168) { toast("Enter 0 to 168 hours (0 turns the schedule off).", "alert"); return; }
    if (!live) {
      setStatus((s) => (s ? { ...s, interval_hours: hours, next_run_at: hours > 0 && s.job.started_at ? new Date(new Date(s.job.started_at).getTime() + hours * HOUR).toISOString() : null } : s));
      toast(hours > 0 ? `Feeds refresh every ${hours} h` : "Scheduled refresh turned off", "checkCircle");
      return;
    }
    setSavingInterval(true);
    try {
      await api.intel.setInterval(hours);
      setStatus(await api.intel.status());
      toast(hours > 0 ? `Feeds refresh every ${hours} h` : "Scheduled refresh turned off", "checkCircle");
    } catch (e) {
      toast(msg(e), "alert");
    } finally {
      setSavingInterval(false);
    }
  };

  const job = status?.job;
  const step = stepOf(job?.phase);
  const pct = running ? Math.round((Math.max(step, 0.5) / (STEPS.length - 1)) * 100) : 100;
  const canRefresh = admin && !!status && !running && !starting && !status.offline;

  return (
    <SettingsFrame id="intel-feeds" title={<span className="row" style={{ gap: 10 }}>Threat intel feeds <LiveBadge title="Read live from the backend" /></span>}
      sub="CISA KEV, FIRST EPSS and NVD CVSS are pulled on a schedule; open vulnerabilities whose KEV listing, EPSS or CVSS changed are rescored."
      actions={<>
        {!admin && <span className="muted small">Only an admin can start a refresh</span>}
        <button className="btn primary" disabled={!canRefresh} onClick={() => void refreshNow()}
          title={status?.offline ? "Public threat intel is offline on this installation" : undefined}>
          <Icon name="refresh" size={15} /> {running ? "Refreshing…" : starting ? "Starting…" : "Refresh now"}
        </button>
      </>}>
      {loadError && (
        <div className="lv-status error" role="alert">
          <Icon name="alert" size={16} className="lv-status-ico" />
          <span className="lv-status-msg"><b>Could not load the feed status.</b> {loadError}</span>
        </div>
      )}
      {!status && !loadError && <div className="lv-status" aria-live="polite"><span className="lv-spin" /><span className="lv-status-msg">Loading feed status from the backend…</span></div>}
      {status?.offline && (
        <Callout tone="warn" title="Public threat intel is offline">
          This installation runs with PUBLIC_INTEL_OFFLINE set: the feeds are never contacted and scores use the cached data below.
        </Callout>
      )}

      {status && job && (
        <Section title="Refresh" icon="activity"
          sub={status.interval_hours > 0
            ? <>Runs every {status.interval_hours} h{status.next_run_at && !status.offline ? <> · next run {relTime(status.next_run_at, now)} ({fmtTime(status.next_run_at)})</> : null}</>
            : "The scheduled refresh is off; use Refresh now."}>
          {running ? (
            <div className="col" style={{ gap: 8 }} aria-live="polite">
              <div className="row" style={{ gap: 8 }}><span className="lv-spin" /><span><b>{job.phase ?? "Starting"}</b>{job.trigger ? <span className="muted"> · {job.trigger} run started {relTime(job.started_at, now)}</span> : null}</span></div>
              <Progress value={pct} />
              <div className="muted small">Step {Math.min(step, STEPS.length - 2) || 1} of 4: CISA KEV → EPSS → NVD CVSS → rescoring. NVD is rate-limited, so that step can take a few minutes.</div>
            </div>
          ) : job.status === "complete" ? (
            <div className="row wrap" style={{ gap: 8 }}>
              <Badge tone="low">Last refresh OK</Badge>
              <span>{fmtTime(job.finished_at)} ({relTime(job.finished_at, now)}, {job.trigger ?? "manual"}) — {summaryText(job)}</span>
              {!!job.summary?.kev_changed?.length && <span className="muted small">New in KEV: {job.summary.kev_changed.slice(0, 5).join(", ")}{job.summary.kev_changed.length > 5 ? ` +${job.summary.kev_changed.length - 5}` : ""}</span>}
            </div>
          ) : job.status === "failed" ? (
            <div className="row wrap" style={{ gap: 8 }}><Badge tone="crit">Last refresh failed</Badge><span>{fmtTime(job.finished_at)} — {job.error}</span></div>
          ) : (
            <div className="muted">No refresh has run yet.</div>
          )}
        </Section>
      )}

      {status && (
        <Section title="Feeds" icon="database" sub="Each feed keeps its last good data when a pull fails; the error is shown here until the next successful pull.">
          <table className="lv-table">
            <thead>
              <tr><th>Feed</th><th>Status</th><th>Last success</th><th>Age</th><th style={{ textAlign: "right" }}>Items</th><th style={{ textAlign: "right" }}>Cached</th><th style={{ textAlign: "right" }}>CVEs changed</th><th style={{ textAlign: "right" }}>Rescored</th></tr>
            </thead>
            <tbody>
              {status.feeds.map((f) => {
                const st = feedState(f, status.interval_hours);
                return [
                  <tr key={f.feed}>
                    <td><div className="strong">{f.label}</div><div className="muted small">{f.description}</div></td>
                    <td><Badge tone={st.tone}>{st.label}</Badge></td>
                    <td title={f.last_attempt_at ? `Last attempt ${fmtTime(f.last_attempt_at)}` : undefined}>{fmtTime(f.last_success_at)}</td>
                    <td>{f.last_success_at ? relTime(f.last_success_at, now).replace(" ago", "") : "—"}</td>
                    <td style={{ textAlign: "right" }}>{f.last_success_at ? fmtNum(f.item_count) : "—"}</td>
                    <td style={{ textAlign: "right" }}>{fmtNum(f.cached_count)}</td>
                    <td style={{ textAlign: "right" }}>{fmtNum(f.cves_changed)}</td>
                    <td style={{ textAlign: "right" }}>{fmtNum(f.vulns_rescored)}</td>
                  </tr>,
                  f.last_error ? (
                    <tr key={`${f.feed}-err`}>
                      <td colSpan={8} style={{ paddingTop: 0 }}>
                        <span className={f.ok ? "muted small" : "small"} style={{ color: f.ok ? undefined : "var(--crit)" }}>
                          <Icon name={f.ok ? "info" : "alert"} size={13} /> {f.ok ? "Note" : "Error"}{f.last_attempt_at ? ` (${relTime(f.last_attempt_at, now)})` : ""}: {f.last_error}
                        </span>
                      </td>
                    </tr>
                  ) : null,
                ];
              })}
            </tbody>
          </table>
        </Section>
      )}

      {status && (
        <Section title="Schedule" icon="clock" sub="Hours between scheduled refreshes (0 turns the schedule off). Also on the exploit-intel settings API as intel_refresh_interval_hours.">
          <div className="row wrap" style={{ gap: 10, alignItems: "center" }}>
            <input className="input" type="number" min={0} max={168} step={1} style={{ width: 120 }} value={interval} disabled={!admin || savingInterval}
              aria-label="Refresh interval in hours" onChange={(e) => setIntervalDraft(e.target.value)} />
            <span className="muted">hours</span>
            {admin && <button className="btn" disabled={savingInterval || Number(interval) === status.interval_hours || interval === ""} onClick={() => void saveInterval()}>{savingInterval ? "Saving…" : "Save"}</button>}
          </div>
        </Section>
      )}
    </SettingsFrame>
  );
}
