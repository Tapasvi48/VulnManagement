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
import { Link } from "react-router-dom";
import { Icon } from "../../ui/icons";
import { Badge, Callout, Progress, useToast } from "../../ui/kit";
import { isLive } from "../../live/sync";
import { useLiveSession, LiveBadge } from "../../live/ui";
import * as api from "../../live/api";
import type { IntelFeedStatus, IntelRefreshJob, IntelStatus, NewCveStatus } from "../../live/api";
import { SettingsFrame, Section } from "./common";
import { ConnectivitySection, CrowdStrikeCard, PrioritizationInputs } from "./IntelConnectivity";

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

/* ------------------------------------------------------------------ new vulnerabilities */
export function demoNewCveStatus(now = Date.now()): NewCveStatus {
  return {
    pending_cves: 14, running: false, refresh_running: false, offline: false,
    last_run_at: iso(3 * HOUR + 20 * 60_000, now), last_success_at: iso(3 * HOUR + 19 * 60_000, now), last_result: "ok",
    last_error: null, last_warning: null, last_cves: 31, last_cves_changed: 27,
  };
}

/**
 * "Sync new vulnerabilities": CVEs on open vulnerabilities that have no EPSS / CVSS / KEV data yet
 * (new scan imports, new advisories for estate products, CVEs a case watches). Ingestion enriches
 * them right away and the intel scheduler picks up stragglers; this card shows what is pending and
 * runs it now. Live: GET /api/intel/new-cves/status, POST /api/intel/new-cves. Demo: simulated.
 */
function NewCveSync({ admin, now }: { admin: boolean; now: number }) {
  const live = isLive();
  const toast = useToast();
  const [st, setSt] = useState<NewCveStatus | null>(() => (live ? null : demoNewCveStatus()));
  const [err, setErr] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const runningRef = useRef(false);
  runningRef.current = !!st?.running;
  const was = useRef(false);
  const demoTimer = useRef<number | undefined>(undefined);

  useEffect(() => {
    if (!live) return () => window.clearTimeout(demoTimer.current);
    let alive = true;
    let timer: number | undefined;
    const tick = async () => {
      try { const s = await api.newCves.status(); if (alive) { setSt(s); setErr(null); } }
      catch (e) { if (alive) setErr(msg(e)); }
      finally { if (alive) timer = window.setTimeout(tick, runningRef.current ? 3000 : 30000); }
    };
    void tick();
    return () => { alive = false; window.clearTimeout(timer); };
  }, [live]);

  useEffect(() => {
    if (!st) return;
    if (was.current && !st.running && live) {
      if (st.last_result === "failed") toast(`New-vulnerability sync failed: ${st.last_error ?? "unknown error"}`, "alert");
      else toast(`New vulnerabilities synced: ${fmtNum(st.last_cves)} CVE${st.last_cves === 1 ? "" : "s"}, ${fmtNum(st.last_cves_changed)} with new intel`, "checkCircle");
    }
    was.current = st.running;
  }, [st, live, toast]);

  const run = async () => {
    if (!st) return;
    if (!live) {
      const pending = st.pending_cves;
      setSt({ ...st, running: true });
      demoTimer.current = window.setTimeout(() => {
        const at = new Date().toISOString();
        setSt((s) => (s ? { ...s, running: false, pending_cves: 0, last_run_at: at, last_success_at: at, last_result: "ok", last_error: null, last_cves: pending, last_cves_changed: Math.max(0, pending - 3) } : s));
        toast(`New vulnerabilities synced: ${pending} CVE${pending === 1 ? "" : "s"}, ${Math.max(0, pending - 3)} with new intel`, "checkCircle");
      }, 2500);
      return;
    }
    setStarting(true);
    try {
      const r = await api.newCves.run();
      if (!r.started) toast(r.pending_cves ? "A sync is already running" : "No new CVEs are waiting for intel", "info");
      setSt(await api.newCves.status());
    } catch (e) { toast(msg(e), "alert"); } finally { setStarting(false); }
  };

  const tone = !st?.last_result ? "neutral" : st.last_result === "ok" ? "low" : st.last_result === "partial" ? "med" : "crit";
  const label = !st?.last_result ? "Not run yet" : st.last_result === "ok" ? "Last run OK" : st.last_result === "partial" ? "Last run partial" : "Last run failed";
  const busy = !!st?.running || starting;
  return (
    <Section title="Sync new vulnerabilities" icon="zap"
      sub="CVEs on open vulnerabilities that have no EPSS, CVSS or KEV data yet: new scan findings, new advisories for products in the estate and CVEs a case watches. Ingestion enriches them at once; the scheduler picks up any left behind on every intel cycle.">
      {err && <div className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not load the status: {err}</div>}
      {!st && !err && <div className="lv-status"><span className="lv-spin" /><span className="lv-status-msg">Loading…</span></div>}
      {st && (
        <div className="row wrap" style={{ gap: 16, alignItems: "center" }}>
          <div className="col" style={{ gap: 2, minWidth: 120 }}>
            <span style={{ fontSize: 22, fontWeight: 600 }}>{fmtNum(st.pending_cves)}</span>
            <span className="muted small">CVE{st.pending_cves === 1 ? "" : "s"} waiting for intel</span>
          </div>
          <div className="col grow" style={{ gap: 4, minWidth: 220 }}>
            {busy ? (
              <span className="row" style={{ gap: 8 }} aria-live="polite"><span className="lv-spin" /><b>Syncing new vulnerabilities…</b></span>
            ) : (
              <span className="row wrap" style={{ gap: 8 }}>
                <Badge tone={tone}>{label}</Badge>
                {st.last_run_at && <span className="small">{fmtTime(st.last_run_at)} ({relTime(st.last_run_at, now)}) — {fmtNum(st.last_cves)} CVE{st.last_cves === 1 ? "" : "s"}, {fmtNum(st.last_cves_changed)} with new intel</span>}
              </span>
            )}
            {st.last_error && !busy && <span className="small" style={{ color: st.last_result === "failed" ? "var(--crit)" : undefined }}><Icon name="info" size={13} /> {st.last_error}</span>}
            {st.last_warning && !busy && <span className="muted small"><Icon name="info" size={13} /> {st.last_warning}</span>}
            {st.refresh_running && <span className="muted small">The full refresh is running; it covers these CVEs too.</span>}
          </div>
          {admin && (
            <button className="btn" disabled={busy || st.offline || st.refresh_running} onClick={() => void run()}
              title={st.offline ? "Public threat intel is offline on this installation" : undefined}>
              <Icon name="refresh" size={15} /> {busy ? "Syncing…" : "Sync new vulnerabilities"}
            </button>
          )}
        </div>
      )}
    </Section>
  );
}

/**
 * Vendor advisory sources (CSAF, OSV, GitHub, MSRC, PSIRT RSS): each syncs on its own interval,
 * daily by default, run by the same scheduler as the intel refresh. New advisories that touch the
 * estate show up in Vulnerabilities → New this week. Live: GET /api/advisories/sources.
 */
const DEMO_ADV_SOURCES: [string, string, number][] = [["csaf", "CSAF providers (Cisco, Nokia, Red Hat, Siemens)", 5], ["osv", "OSV.dev", 3], ["ghsa", "GitHub advisories", 4], ["msrc", "Microsoft MSRC", 6], ["rss", "PSIRT RSS (Ericsson, Juniper, Fortinet)", 2]];
function AdvisoryEditor({ source, onClose, onSaved }: {
  source: api.AdvisorySourceStatus; onClose: () => void; onSaved: () => void;
}) {
  const [enabled, setEnabled] = useState(source.enabled);
  const [hours, setHours] = useState(String(source.interval_hours));
  const [feeds, setFeeds] = useState<api.AdvisoryFeed[] | null>(source.source === "rss" ? null : []);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    if (source.source !== "rss") return;
    let alive = true;
    api.advisories.settings().then((s) => { if (alive) setFeeds(s.rss.feeds); })
      .catch((e) => { if (alive) setError(msg(e)); });
    return () => { alive = false; };
  }, [source.source]);
  const save = async () => {
    if (!feeds || saving) return;
    setSaving(true); setError("");
    try {
      await api.advisories.updateSource(source.source, {
        enabled, interval_hours: Number(hours), ...(source.source === "rss" ? { feeds } : {}),
      });
      onSaved();
    } catch (e) { setError(msg(e)); setSaving(false); }
  };
  return (
    <form className="col" style={{ gap: 10, padding: 12 }} onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <strong>{source.label}</strong>
      <div className="row wrap" style={{ gap: 12 }}>
        <label><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled</label>
        <label>Sync every <input className="input sm" type="number" required min={0} max={720} step="any"
          value={hours} style={{ width: 90 }} onChange={(e) => setHours(e.target.value)} /> hours</label>
        <span className="small muted">Use 0 for manual sync only.</span>
      </div>
      {source.source === "rss" && feeds && <>
        {feeds.map((feed, i) => (
          <div className="row wrap" key={i} style={{ gap: 8 }}>
            {(["name", "vendor", "url"] as const).map((field) => (
              <input key={field} className="input sm" style={{ flex: field === "url" ? 3 : 1, minWidth: 130 }}
                aria-label={`Feed ${i + 1} ${field}`} placeholder={field === "url" ? "https://…" : field === "name" ? "Feed name" : "Vendor"}
                type={field === "url" ? "url" : "text"} required={field === "url"} value={feed[field] ?? ""}
                onChange={(e) => setFeeds(feeds.map((f, j) => j === i ? { ...f, [field]: e.target.value } : f))} />
            ))}
            <button type="button" className="btn sm" onClick={() => setFeeds(feeds.filter((_, j) => j !== i))}>Remove</button>
          </div>
        ))}
        <div><button type="button" className="btn sm" onClick={() => setFeeds([...feeds, { name: "", vendor: "", url: "" }])}>Add RSS or Atom feed</button></div>
      </>}
      {error && <div role="alert" className="small" style={{ color: "var(--crit)" }}>{error}</div>}
      <div className="row" style={{ gap: 8 }}>
        <button type="submit" className="btn sm primary" disabled={saving || !feeds}>{saving ? "Saving…" : "Save source"}</button>
        <button type="button" className="btn sm" disabled={saving} onClick={onClose}>Cancel</button>
      </div>
    </form>
  );
}

function AdvisorySources({ admin, now }: { admin: boolean; now: number }) {
  const live = isLive();
  const toast = useToast();
  const [rows, setRows] = useState<api.AdvisorySourceStatus[] | null>(() => (live ? null : DEMO_ADV_SOURCES.map(([source, label, h]) => ({
    source, feed: source, label, enabled: true, interval_hours: 24, last_attempt_at: new Date(now - h * HOUR).toISOString(), last_success_at: new Date(now - h * HOUR).toISOString(),
    last_error: null, ok: true, item_count: 0, next_run_at: new Date(now + (24 - h) * HOUR).toISOString(),
  }))));
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [phase, setPhase] = useState("");
  const [offline, setOffline] = useState(false);
  const [editing, setEditing] = useState<api.AdvisorySourceStatus | null>(null);
  const [jobError, setJobError] = useState<string | null>(null);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    if (!live) return;
    let alive = true;
    let timer: number | undefined;
    const poll = async () => {
      let delay = 30000;
      try {
        const r = await api.advisories.sources();
        if (!alive) return;
        const running = r.job?.status === "running";
        setRows(r.sources);
        setOffline(r.offline);
        setPhase(running ? r.job?.phase || "Syncing" : "");
        setJobError(r.job?.error || null);
        setErr(null);
        if (running) delay = 5000;
      } catch (e) {
        if (alive) { setErr(msg(e)); setPhase(""); }
      }
      if (alive) timer = window.setTimeout(poll, delay);
    };
    void poll();
    return () => { alive = false; window.clearTimeout(timer); };
  }, [live, refresh]);
  const sync = async () => {
    if (!live) { toast("Demo data: advisories are seeded, nothing to sync", "info"); return; }
    setBusy(true);
    try { await api.advisories.sync(); setPhase("Queued"); setRefresh((x) => x + 1); toast("Advisory sync started", "refresh"); } catch (e) { toast(msg(e), "alert"); } finally { setBusy(false); }
  };
  return (
    <Section title="Vendor advisories" icon="file"
      sub={<>Each source syncs on its own schedule (daily by default). New advisories that touch the estate land in <Link className="link" to="/vulnerabilities/new">New this week</Link>, where you open a case or run a Tenable scan.</>}
      right={admin ? <button className="btn sm" disabled={busy || !!phase || offline || !!editing || !rows?.some((r) => r.enabled && r.configured !== false)} onClick={() => void sync()}><Icon name="refresh" size={13} /> {busy ? "Starting…" : phase ? "Syncing…" : "Sync advisories"}</button> : undefined}>
      {editing && <AdvisoryEditor key={editing.source} source={editing} onClose={() => setEditing(null)}
        onSaved={() => { setEditing(null); setRefresh((x) => x + 1); toast("Advisory source saved", "checkCircle"); }} />}
      {phase && <div role="status" className="small">Advisory sync · {phase}</div>}
      {offline && <div className="small">Public feeds are offline. Showing cached advisories.</div>}
      {jobError && <div role="alert" className="small" style={{ color: "var(--crit)" }}>{jobError}</div>}
      {err && <div className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not load the advisory sources: {err}</div>}
      {!rows && !err && <div className="lv-status"><span className="lv-spin" /><span className="lv-status-msg">Loading…</span></div>}
      {rows && (
        <table className="lv-table">
          <thead><tr><th>Source</th><th>Status</th><th>Schedule</th><th>Last sync</th><th>Next run</th>{live && admin && <th>Settings</th>}</tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.source}>
                <td><div className="strong">{r.label}</div>{r.last_error && <div className="small" style={{ color: r.ok ? undefined : "var(--crit)" }}>{r.last_error}</div>}</td>
                <td>{!r.enabled ? <Badge>Off</Badge> : r.configured === false ? <Badge>Not configured</Badge> : !r.last_attempt_at ? <Badge>Never synced</Badge> : r.ok && r.last_error ? <Badge>Partial</Badge> : r.ok ? <Badge tone="low">OK</Badge> : <Badge tone="crit">Failed</Badge>}</td>
                <td className="small">{!r.enabled || r.configured === false ? "—" : !r.interval_hours ? "Manual" : r.interval_hours === 24 ? "Daily" : `Every ${r.interval_hours} h`}</td>
                <td className="small">{r.last_success_at ? relTime(r.last_success_at, now) : "never"}</td>
                <td className="small">{r.enabled && r.next_run_at ? relTime(r.next_run_at, now) : "—"}</td>
                {live && admin && <td><button className="btn sm" disabled={!!editing || busy || !!phase}
                  onClick={() => setEditing(r)} aria-label={`Configure ${r.label}`}>Edit</button></td>}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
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
  const [testReq, setTestReq] = useState<{ id: string; n: number } | null>(null);
  const testSource = (id: string) => setTestReq((r) => ({ id, n: (r?.n ?? 0) + 1 }));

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
      sub="CrowdStrike ExPRT when connected, then CISA KEV, FIRST EPSS, NVD CVSS, public exploit sources and vendor advisories. Feeds are pulled on a schedule; open vulnerabilities whose intel changed are rescored."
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

      {(status || loadError) && <CrowdStrikeCard admin={admin} />}
      {(status || loadError) && <NewCveSync admin={admin} now={now} />}
      {(status || loadError) && <AdvisorySources admin={admin} now={now} />}
      {(status || loadError) && <ConnectivitySection admin={admin} request={testReq} />}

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
                    <td><div className="strong">{f.label}</div><div className="muted small">{f.description}</div>{f.url && <div className="mono small muted" style={{ wordBreak: "break-all" }}>{f.url}</div>}</td>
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
                        {!f.ok && (
                          <span className="small row wrap" style={{ gap: 8, marginTop: 2 }}>
                            <span className="muted">{f.guard_note ? f.guard_note : f.retry_at ? `Retried after ${fmtTime(f.retry_at)}` : status.interval_hours > 0 && status.next_run_at ? `Next try with the scheduled refresh ${relTime(status.next_run_at, now)}` : "Retried on the next refresh"}{f.host ? ` · host ${f.host}` : ""}</span>
                            {f.source_id && <button className="btn ghost sm" onClick={() => testSource(f.source_id!)}><Icon name="activity" size={12} /> Test connection</button>}
                          </span>
                        )}
                      </td>
                    </tr>
                  ) : null,
                ];
              })}
            </tbody>
          </table>
        </Section>
      )}

      {(status || loadError) && <PrioritizationInputs />}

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
