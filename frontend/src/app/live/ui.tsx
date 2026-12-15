/**
 * Live mode building blocks for pages: load / error banners with the server's own message, the
 * subtle "Local only" label for screens with no backend counterpart, the toaster for write errors,
 * and the backend score breakdown (0–100).
 */
import { createContext, Fragment, useContext, useEffect, useState, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { Icon } from "../ui/icons";
import { useToast, cx } from "../ui/kit";
import { liveFactors, riskPct, type ScoredVuln } from "../data/core";
import { liveDataSlice, liveStatusSlice, isLive, loadAll, type Resource, type LoadState } from "./sync";
import { LIVE_ERROR_EVENT, LIVE_INFO_EVENT } from "./writes";
import type { LiveSession } from "./LiveGate";
import "./live.css";

export const LiveSessionCtx = createContext<LiveSession | null>(null);
export const useLiveSession = () => useContext(LiveSessionCtx);
/** True when the console runs on the backend (also true before sign-in finished). */
export function useIsLive() { return isLive(); }

/** Shows write errors / notices from live mode as toasts. Mount once inside the ToastProvider. */
export function LiveToaster() {
  const toast = useToast();
  useEffect(() => {
    const err = (e: Event) => toast(String((e as CustomEvent).detail), "alert");
    const inf = (e: Event) => toast(String((e as CustomEvent).detail), "checkCircle");
    window.addEventListener(LIVE_ERROR_EVENT, err);
    window.addEventListener(LIVE_INFO_EVENT, inf);
    return () => { window.removeEventListener(LIVE_ERROR_EVENT, err); window.removeEventListener(LIVE_INFO_EVENT, inf); };
  }, [toast]);
  return null;
}

const LABEL: Record<Resource, string> = {
  lobs: "lines of business", vulns: "vulnerabilities", details: "affected hosts and findings", assets: "assets", findings: "raw findings", tickets: "tickets",
  exceptions: "exceptions", controls: "compensating controls", policy: "SLA policy", scoring: "scoring configuration", telecom: "node types",
  sop: "SOP rules", jira: "Jira settings", dashboard: "dashboard numbers", scans: "scan imports", users: "users", counts: "queue counts", cases: "remediation cases",
};

/**
 * One line per page: loading (spinner), the first error with the server's message and a retry, or nothing.
 * `empty` renders when every resource loaded and the page has nothing to show.
 */
export function LiveStatus({ resources, empty, retry }: { resources: Resource[]; empty?: { when: boolean; title: string; body?: ReactNode }; retry?: () => void }) {
  const st = liveStatusSlice.use();
  if (!isLive()) return null;
  const list = resources.map((r) => [r, st[r]] as [Resource, LoadState | undefined]);
  const failed = list.find(([, s]) => s?.state === "error");
  const busy = list.filter(([, s]) => !s || s.state === "loading" || s.state === "idle");
  if (failed) {
    return (
      <div className="lv-status error" role="alert">
        <Icon name="alert" size={16} className="lv-status-ico" />
        <span className="lv-status-msg"><b>Could not load {LABEL[failed[0]]}.</b> {failed[1]!.error}</span>
        <button className="btn sm" onClick={() => (retry ? retry() : void loadAll())}><Icon name="refresh" size={14} /> Retry</button>
      </div>
    );
  }
  if (busy.length) {
    return <div className="lv-status" aria-live="polite"><span className="lv-spin" /><span className="lv-status-msg">Loading {busy.map(([r]) => LABEL[r]).join(", ")} from the backend…</span></div>;
  }
  if (empty?.when) {
    return <div className="lv-status"><Icon name="info" size={16} /><span className="lv-status-msg"><b>{empty.title}</b>{empty.body ? <> {empty.body}</> : null}</span></div>;
  }
  return null;
}

/* ------------------------------------------------------------------ per-route coverage */
type Cover = { live: Resource[]; empty?: { resource: Resource; title: string; body?: ReactNode } } | { local: string };
const NO_VULNS = { resource: "vulns" as Resource, title: "No vulnerabilities yet.", body: <>Upload a scan file under <Link to="/vulnerabilities/imports">Scan imports</Link> to start.</> };
/** Which backend data each screen reads in live mode; first match wins. Screens not listed stay local. */
const COVERAGE: [RegExp, Cover][] = [
  [/^\/$/, { live: ["vulns", "counts", "dashboard"], empty: NO_VULNS }],
  [/^\/vulnerabilities\/imports/, { live: ["scans", "lobs"] }],
  [/^\/vulnerabilities\/[^/]+/, { live: ["vulns", "details", "tickets", "exceptions"] }],
  [/^\/vulnerabilities$/, { live: ["vulns", "counts", "scoring", "assets"], empty: NO_VULNS }],
  [/^\/remediation\/tickets/, { live: ["tickets"], empty: { resource: "tickets", title: "No tickets yet.", body: "Create one from a vulnerability or a selection in the queue." } }],
  [/^\/remediation\/exceptions/, { live: ["exceptions", "vulns"], empty: { resource: "exceptions", title: "No exceptions recorded.", body: "Request one from a vulnerability." } }],
  [/^\/remediation\/deadlines/, { live: ["policy", "vulns", "exceptions"] }],
  [/^\/remediation\/portal/, { local: "This preview of the partner portal" }],
  [/^\/remediation/, { local: "Remediation cases" }],
  [/^\/assets\/sbom/, { live: ["lobs"] }],
  [/^\/assets\/smart-classes/, { local: "This screen" }],
  [/^\/(assets|search)/, { live: ["assets", "vulns"], empty: { resource: "assets", title: "No assets yet.", body: "Hosts appear here once a scan is imported." } }],
  [/^\/lobs/, { live: ["lobs", "assets", "vulns", "tickets", "dashboard"] }],
  [/^\/configure\/risk/, { live: ["scoring", "controls"] }],
  [/^\/configure\/jira/, { live: ["jira"] }],
  [/^\/configure\/users/, { live: ["users"] }],
  [/^\/configure\/sla/, { live: ["policy"] }],
  [/^\/configure\/sop-rules/, { live: ["sop"] }],
  [/^\/configure\/node-types/, { live: ["telecom", "assets"] }],
  // The page loads and polls GET /api/intel/status itself and shows its own load state.
  [/^\/configure\/intel-feeds/, { live: [] }],
];
export function coverageOf(path: string): Cover { return COVERAGE.find(([re]) => re.test(path))?.[1] ?? { local: "This screen" }; }

/** Top of every screen in live mode: load/error/empty state for live screens, a quiet "Local only" note otherwise. */
export function LiveRouteBanner() {
  const { pathname } = useLocation();
  const st = liveStatusSlice.use();
  if (!isLive()) return null;
  const c = coverageOf(pathname);
  if ("local" in c) return <div className="lv-route-local"><LocalOnly what={c.local} /></div>;
  const e = c.empty;
  const s = e ? st[e.resource] : undefined;
  return <LiveStatus resources={c.live} empty={e && s?.state === "ready" ? { when: s.total === 0, title: e.title, body: e.body } : undefined} />;
}

/** Subtle marker for screens (or parts) that stay on in-browser data in live mode. */
export function LocalOnly({ what }: { what?: string }) {
  if (!isLive()) return null;
  return <span className="lv-local" title={`${what ?? "This screen"} has no backend counterpart yet: it runs on data kept in this browser.`}><Icon name="database" size={11} />Local only</span>;
}
export function LiveBadge({ title }: { title?: string }) {
  if (!isLive()) return null;
  return <span className="lv-live" title={title ?? "Read from and saved to the backend"}>Live</span>;
}

/* ------------------------------------------------------------------ backend score */
interface Contribution { key: string; label: string; weight: number; normalized: number; points: number; detail: string }
interface Bd {
  contributions?: Contribution[]; evidence_tier?: string | null;
  node_criticality?: { value: number; source: string; reason: string; catalog_entry?: { name: string; domain: string } | null };
  cve_profile?: { rating?: string; rating_source?: string; epss_score?: number | null; cvss_v3?: number | null; is_kev?: boolean };
  crowdstrike?: { actors?: string[]; telecom_actors?: string[] };
  /** What the scanner's own columns said (Tenable): VPR, Exploit?, exploit frameworks, accepted risk, end of life. */
  /** Set when the threat cap lowered the score (see the Risk configuration page). */
  cap?: { limit: number; level: string; uncapped: number; label: string } | null;
  threat_level?: string;
  scanner?: { vpr_score?: number | null; exploit_reported?: boolean; exploit_frameworks?: string[]; risk_accepted?: boolean; security_eol_date?: string | null; end_of_life?: boolean };
}

/** Scanner facts that shape the public rating or need attention, as tags beside the score. */
export function ScannerTags({ bd }: { bd: Bd }) {
  const sc = bd.scanner;
  if (!sc) return null;
  const tags: ReactNode[] = [];
  for (const fw of sc.exploit_frameworks ?? []) tags.push(<span key={`fw-${fw}`} className="badge tone-crit" title="The scanner names an exploit framework with a module for this: counted as a weaponized exploit">{fw}</span>);
  if (sc.exploit_reported && !(sc.exploit_frameworks ?? []).length) tags.push(<span key="exp" className="badge tone-high" title="The scanner's Exploit? column says an exploit exists: counted like a public PoC">Exploit available (scanner)</span>);
  if (sc.vpr_score != null) tags.push(<span key="vpr" className={cx("badge", sc.vpr_score >= 9 ? "tone-crit" : sc.vpr_score >= 7 ? "tone-high" : "tone-neutral")} title="Tenable Vulnerability Priority Rating: 9.0+ sets the public rating to at least High, 7.0+ to at least Medium">VPR {sc.vpr_score.toFixed(1)}</span>);
  if (sc.end_of_life) tags.push(<span key="eol" className="badge tone-high" title={sc.security_eol_date ? `Security end of life ${sc.security_eol_date.slice(0, 10)}` : "Past its security end of life"}>End of life</span>);
  if (sc.risk_accepted) tags.push(<span key="acc" className="badge tone-med" title="The scanner marks a recast or accepted risk on some findings. The vulnerability stays listed and scored.">Risk accepted in scanner</span>);
  return tags.length ? <div className="row wrap" style={{ gap: 6 }}>{tags}</div> : null;
}
const tone = (r: number) => (r >= 0.8 ? "var(--crit)" : r >= 0.6 ? "var(--high)" : r >= 0.4 ? "var(--med)" : "var(--low)");

/** The backend's score for a unified vulnerability, on 0–100: each weighted signal's points, then the adjustments. */
export function LiveScoreBreakdown({ v, compact }: { v: ScoredVuln; compact?: boolean }) {
  const threshold = liveDataSlice.useSelect((d) => d.scoring?.options?.prioritize_threshold);
  const live = v.live!;
  const bd = live.breakdown as Bd;
  const thr = threshold ?? riskPct(0.6);
  const score = live.score;
  const contributions = new Map((bd.contributions ?? []).map((c) => [c.key, c]));
  const [all, setAll] = useState(false);
  const ranked = liveFactors(live).filter((f) => Math.abs(f.effect) >= 0.5 || contributions.has(f.key))
    .sort((a, b) => Math.abs(b.effect) - Math.abs(a.effect));
  const factors = all ? ranked : ranked.slice(0, compact ? 4 : 5);
  const facts: string[] = [];
  if (live.bucket) facts.push(`Bucket: ${live.bucket}`);
  if (bd.evidence_tier) facts.push(`Evidence: ${bd.evidence_tier.replace(/_/g, " ")}`);
  if (bd.node_criticality) facts.push(`Node criticality ${bd.node_criticality.value}/10 (${bd.node_criticality.source.replace(/_/g, " ")}${bd.node_criticality.catalog_entry ? `: ${bd.node_criticality.catalog_entry.name}` : ""})`);
  if (bd.cve_profile?.rating) facts.push(`CVE rating ${bd.cve_profile.rating}${bd.cve_profile.rating_source ? ` (${bd.cve_profile.rating_source})` : ""}`);
  if (live.hostCount) facts.push(`${live.hostCount} host${live.hostCount === 1 ? "" : "s"}`);
  if (bd.crowdstrike?.telecom_actors?.length) facts.push(`Telecom actors: ${bd.crowdstrike.telecom_actors.join(", ")}`);
  if (live.source) facts.push(`Source: ${live.source.replace(/_/g, " ")}`);
  return (
    <div className={cx("lv-score", compact && "compact")}>
      <div className="lv-score-head">
        <span className="lv-score-num" style={{ color: score === null ? "var(--ink-3)" : tone(score / 100) }}>{score === null ? "—" : Math.round(score)}<small>/100</small></span>
        <span className={cx("badge", v.score.prioritized ? "tone-crit" : "tone-neutral")}>{score === null ? "Not scored yet" : v.score.prioritized ? `Prioritized · ≥ ${thr}` : score < thr ? `Below ${thr}` : live.exception ? `Excepted · ${live.exception.ref}` : v.status === "resolved" ? "Resolved" : `Below ${thr}`}</span>
        <LiveBadge title="Score computed by the backend from the weights on Settings → Risk configuration" />
        {!live.hostsLoaded && !(bd.contributions ?? []).length && <span className="faint xs">Loading the full breakdown…</span>}
      </div>
      <ScannerTags bd={bd} />
      {bd.cap && (
        <div className="small" style={{ color: "var(--ink-2)" }} title={`Without the cap the context signals would have scored it ${Math.round(bd.cap.uncapped)}`}>
          <Icon name="shield" size={13} /> <b>{bd.cap.label}</b> <span className="muted">· {Math.round(bd.cap.uncapped)} before the cap: node criticality and blast radius alone cannot lift a {bd.cap.level === "info" ? "informational finding" : `${bd.cap.level} threat`} higher</span>
        </div>
      )}
      <div className="lv-score-meter" title={`Prioritize threshold ${thr}`}>
        <span style={{ width: `${Math.max(0, Math.min(100, score ?? 0))}%`, background: score === null ? "var(--line)" : tone((score ?? 0) / 100) }} />
        <i style={{ left: `${thr}%` }} />
      </div>
      {factors.length > 0 && (
        <div className="lv-score-rows" aria-label="Score by signal, points out of 100">
          {factors.map((f) => {
            const c = contributions.get(f.key);
            return (
              <Fragment key={f.key}>
                <span className="ellipsis" title={f.label}>{f.label}</span>
                {c ? (
                  <span className="bar" title={`${Math.round(c.normalized * 100)}% of ${Math.round(c.weight)} points`}><b style={{ width: `${Math.round(Math.max(0, Math.min(1, c.normalized)) * 100)}%` }} /></span>
                ) : <span className="faint xs ellipsis" title={f.value}>{f.value}</span>}
                <span className="pts" style={{ color: f.effect < -0.4 ? "var(--low)" : undefined }}>{Math.abs(f.effect) < 0.05 ? "±0" : `${f.effect > 0 ? "+" : "−"}${Math.abs(Math.round(f.effect * 10) / 10)}`}</span>
                {all && c?.detail && <span className="det">{c.detail}</span>}
              </Fragment>
            );
          })}
        </div>
      )}
      {(ranked.length > factors.length || all || facts.length > 0) && (
        <button type="button" className="vx-sc-toggle" onClick={() => setAll(!all)} aria-expanded={all}>
          <Icon name={all ? "chevronUp" : "chevronDown"} size={13} />{all ? "Hide calculation" : `How it's calculated${ranked.length > factors.length ? ` · ${ranked.length - factors.length} more signals` : ""}`}
        </button>
      )}
      {all && live.rationale && <div className="small muted">{live.rationale}</div>}
      {all && (
        <div className="small muted">
          Weights: threat rating 40, node criticality 40, blast radius 20, out of 100. Without a CrowdStrike rating the threat rating is the public rating,
          where the scanner's columns set floors: an exploit framework it names (Metasploit, Core Impact, CANVAS) counts as a weaponized exploit,
          its Exploit? = Yes counts like a public PoC, and Tenable VPR 9.0+ raises the rating to at least High, 7.0+ to at least Medium. They never change the weights.
        </div>
      )}
      {all && facts.length > 0 && <div className="lv-score-facts">{facts.map((f) => <span key={f}>{f}</span>)}</div>}
    </div>
  );
}
