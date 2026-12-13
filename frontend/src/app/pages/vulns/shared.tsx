/**
 * Building blocks shared by the vulnerability list, the detail page and the VulnDrawer.
 */
import { Fragment, useMemo, useState, type ReactNode } from "react";
import {
  PEOPLE, personName, riskPct, RESOLUTION_LABEL, STATUS_LABEL, riskSlice, ago,
  type RiskConfig, type ScoredVuln, type Source, type Vulnerability, type VulnResolution, type VulnStatus,
} from "../../data/core";
import { slaSlice } from "../../data/governance";
import { addVulnNote, assignVulns, linkTicket, setVulnStatus } from "../../data/vulns";
import { BrandIcon } from "../../ui/brands";
import { SendEmailModal } from "../../components/SendEmailModal";
import { completeStep } from "../../shell/onboarding";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, Field, Menu, Modal, Seg, Select, copyText, cx, navigateTo, useToast } from "../../ui/kit";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { CreateExceptionModal } from "../../components/CreateExceptionModal";
import { LiveScoreBreakdown } from "../../live/ui";

/* ------------------------------------------------------------------ small cells */
export function VulnIcon({ v }: { v: Pick<Vulnerability, "kev" | "cve" | "severity"> }) {
  const tone = v.kev ? "tone-pink" : v.severity === "Critical" ? "tone-crit" : v.severity === "High" ? "tone-high" : "tone-neutral";
  return <span className={cx("vx-vicon", tone)} title={v.kev ? "CISA KEV listed" : v.cve.startsWith("CVE") ? "CVE" : "Scanner plugin"}><Icon name={v.kev ? "flag" : v.cve.startsWith("CVE") ? "bug" : "shield"} size={12} stroke={2} /></span>;
}

export function SourceTag({ source }: { source: Source | string }) {
  return <span className="vx-src" title={source}><BrandIcon name={source} size={14} />{source}</span>;
}
export function SourceList({ sources, max = 2 }: { sources: (Source | string)[]; max?: number }) {
  const shown = sources.slice(0, max);
  return (
    <span className="row" style={{ gap: 4 }} title={sources.join(", ")}>
      {shown.map((s) => <SourceTag key={s} source={s} />)}
      {sources.length > max && <span className="chip-count">+{sources.length - max}</span>}
    </span>
  );
}

export const STATUS_TONE: Record<VulnStatus, string> = { open: "info", in_progress: "violet", resolved: "low" };
export function StatusBadge({ v }: { v: Pick<Vulnerability, "status" | "resolution"> }) {
  return (
    <span className={cx("badge", `tone-${STATUS_TONE[v.status]}`)}>
      {v.status === "resolved" && v.resolution ? RESOLUTION_LABEL[v.resolution] : STATUS_LABEL[v.status]}
    </span>
  );
}

export function Person({ email, empty = "Unassigned" }: { email?: string; empty?: string }) {
  if (!email) return <span className="faint">{empty}</span>;
  return <span className="row" style={{ gap: 6 }}><Avatar name={personName(email)} size="sm" /><span className="ellipsis">{personName(email)}</span></span>;
}

export function fmtPct(x: number) { return `${Math.round(x * 100)}%`; }

/** SLA due date from first seen and the SLA policy for the vulnerability's severity. */
export function useSla(v: Pick<Vulnerability, "severity" | "firstSeen" | "status"> | undefined) {
  const sla = slaSlice.use();
  if (!v) return undefined;
  const days = sla[v.severity.toLowerCase() as "critical" | "high" | "medium" | "low"];
  const due = new Date(new Date(v.firstSeen).getTime() + days * 86_400_000);
  const overdue = v.status !== "resolved" && due.getTime() < Date.now();
  return { days, due: due.toISOString(), overdue };
}

/* ------------------------------------------------------------------ risk out of 100 */
export function riskTone(r: number) { return r >= 0.8 ? "var(--crit)" : r >= 0.6 ? "var(--high)" : r >= 0.4 ? "var(--med)" : "var(--low)"; }

/** Risk bar with the score out of 100 ("73"); risk stays 0–1 internally. */
export function RiskMeter({ value, width = 56, suffix }: { value: number; width?: number; suffix?: boolean }) {
  const p = riskPct(value);
  return (
    <span className="row vx-riskm" style={{ gap: 8 }} title={`Risk ${p} / 100`}>
      <span className="progress" style={{ width, flex: "none" }}><div style={{ width: `${p}%`, background: riskTone(value) }} /></span>
      <span className="mono small num" style={{ minWidth: 22 }}>{p}{suffix && <span className="faint">/100</span>}</span>
    </span>
  );
}

/** Optional per-factor list that the scoring model may add to the breakdown. */
interface ScoreFactor { label: string; value?: unknown; effect?: unknown; layer?: unknown }
function factorsOf(s: unknown): ScoreFactor[] {
  const f = (s as { factors?: unknown } | undefined)?.factors;
  if (!Array.isArray(f)) return [];
  return f.filter((x): x is ScoreFactor => !!x && typeof x === "object" && "label" in x).slice(0, 20);
}
function fmtEffect(x: unknown): string {
  if (typeof x !== "number") return fmtFactor(x);
  const r = Math.round(x);
  return r > 0 ? `+${r}` : r < 0 ? `−${Math.abs(r)}` : "±0";
}
function fmtFactor(x: unknown): string {
  if (x === undefined || x === null || x === "") return "";
  if (typeof x === "number") return Number.isInteger(x) ? String(x) : x.toFixed(2);
  if (typeof x === "boolean") return x ? "yes" : "no";
  return String(x);
}

/* ------------------------------------------------------------------ score breakdown */
/**
 * The "How this risk is scored" block, computed from the live risk configuration. All scores out of 100.
 * Compact: one equation line, a meter with the threshold, contributing factors as small chips, and the
 * long explanation behind a Details toggle.
 */
export function ScoreBreakdown({ v, cfg, compact }: { v: ScoredVuln; cfg?: RiskConfig; compact?: boolean }) {
  // Live mode: the backend's own score and signal breakdown (cfg previews of local weights do not apply).
  if (v.live && !cfg) return <LiveScoreBreakdown v={v} compact={compact} />;
  return <LocalScoreBreakdown v={v} cfg={cfg} compact={compact} />;
}
function LocalScoreBreakdown({ v, cfg, compact }: { v: ScoredVuln; cfg?: RiskConfig; compact?: boolean }) {
  const live = riskSlice.use();
  const c = cfg ?? live;
  const [details, setDetails] = useState(false);
  const s = v.score;
  const critMult = c.criticalityMultipliers[String(s.criticality)] ?? 1;
  const expMult = s.exposed ? c.exposedMultiplier : 1;
  const capped = critMult * expMult > c.contextCap;
  const impactW = Math.round(c.impactWeight * 100);
  const thr = riskPct(c.threshold);
  const impactPts = Math.round(Math.min(1, v.impact / 6) * 100);
  const epssPts = Math.round(v.epss * 100);
  const time = (s as { time?: unknown }).time;
  const hasTime = typeof time === "number" && Math.abs(time - 1) > 0.001;
  const factors = factorsOf(s);
  const byLayer = (layer: string) => factors.filter((f) => f.layer === layer).map((f) => `${fmtFactor(f.label)}${f.value !== undefined && f.value !== "" ? ` ${fmtFactor(f.value)}` : ""}`).join(" · ");
  const kevNote = s.kevFloorApplied ? ` · raised to the KEV floor (${riskPct(c.kevFloor)})` : "";
  const notes: [string, ReactNode][] = [
    ["Threat", byLayer("threat") ? <>{byLayer("threat")}{kevNote}</> : <>{impactW}% × impact {impactPts} + {100 - impactW}% × EPSS {epssPts}{kevNote}{v.kev && !c.kevEnabled ? " (KEV floor disabled)" : ""}</>],
    ["Context", byLayer("context") || <>criticality {s.criticality} ×{critMult.toFixed(2)} · {s.exposed ? <>internet-exposed ×{expMult.toFixed(2)}</> : "internal ×1.00"}{capped && <> · capped at ×{c.contextCap.toFixed(2)}</>}</>],
    ["Controls", byLayer("controls") || (s.passingControls ? <>{s.passingControls} passing compensating control · −{Math.round(c.controlDiscount * 100)}%</> : "no passing compensating control · no discount")],
    ...(hasTime ? [["Time", byLayer("time") || "SLA breach boost"] as [string, ReactNode]] : []),
  ];
  const chips = factors.filter((f) => typeof f.effect !== "number" || Math.abs(f.effect) >= 0.5)
    .sort((x, y) => Math.abs(Number(y.effect) || 0) - Math.abs(Number(x.effect) || 0));
  const quiet = factors.length - chips.length;
  const pct = riskPct(s.risk);
  return (
    <div className={cx("vx-sc", compact && "compact")}>
      <div className="vx-sc-eq" title="Risk = threat × context × controls, out of 100">
        <span className="vx-sc-term"><span className="lbl">Threat</span><b className="mono">{riskPct(s.threat)}</b></span>
        <span className="op">×</span>
        <span className="vx-sc-term"><span className="lbl">Context</span><b className="mono">{s.context.toFixed(2)}</b></span>
        <span className="op">×</span>
        <span className="vx-sc-term"><span className="lbl">Controls</span><b className="mono">{s.controls.toFixed(2)}</b></span>
        {hasTime && <><span className="op">×</span><span className="vx-sc-term"><span className="lbl">Time</span><b className="mono">{(time as number).toFixed(2)}</b></span></>}
        <span className="op">=</span>
        <span className={cx("vx-sc-total mono", s.prioritized && "hot")}>{pct}<span className="of">/100</span></span>
        {Math.abs(riskPct(Math.min(1, s.threat * s.context * s.controls * (hasTime ? (time as number) : 1))) - pct) >= 2 && (
          <span className="faint xs" title="The product is kept on the 0–100 scale by the soft ceiling and the other factors listed below">after ceiling</span>
        )}
      </div>
      <div className="vx-sc-meter-row">
        <div className="vx-score-meter"><span style={{ width: `${pct}%`, background: riskTone(s.risk) }} /><i style={{ left: `${thr}%` }} title={`Threshold: risk ≥ ${thr}`} /></div>
        <span className={cx("vx-sc-verdict", s.prioritized && "hot")}>{s.prioritized ? `Prioritized · ≥ ${thr}` : `Below ${thr}`}</span>
      </div>
      {chips.length > 0 && (
        <div className="vx-sc-chips" aria-label="Contributing factors, points out of 100">
          {chips.slice(0, details ? chips.length : 10).map((x, i) => {
            const e = typeof x.effect === "number" ? x.effect : 0;
            return (
              <span key={i} className={cx("vx-sc-chip", e > 0.5 ? "up" : e < -0.5 ? "down" : "")} title={`${fmtFactor(x.label)}${x.value !== undefined && x.value !== "" ? `: ${fmtFactor(x.value)}` : ""}`}>
                <b className="mono">{fmtEffect(x.effect)}</b><span className="ellipsis">{fmtFactor(x.label)}</span>
              </span>
            );
          })}
          {!details && chips.length > 10 && <span className="faint xs">+{chips.length - 10} more</span>}
        </div>
      )}
      <button type="button" className="vx-sc-toggle" onClick={() => setDetails(!details)} aria-expanded={details}>
        <Icon name={details ? "chevronUp" : "chevronDown"} size={13} />{details ? "Hide details" : "Details"}
      </button>
      {details && (
        <div className="vx-sc-details">
          <div className="vx-sc-ex">CVSS {v.cvss.toFixed(1)} (impact {v.impact.toFixed(1)}/6) · EPSS {fmtPct(v.epss)}{v.kev ? " · KEV-listed" : ""}, on {s.exposed ? "an internet-exposed" : "an internal"} asset at criticality {s.criticality}. Risk {pct} {s.prioritized ? "≥" : "<"} threshold {thr}.</div>
          <div className="vx-sc-notes">
            {notes.map(([k, n]) => <Fragment key={k}><span className="lbl">{k}</span><span className="note">{n}</span></Fragment>)}
          </div>
          {factors.length > 0 && (
            <div className="vx-sc-ftable">
              {factors.map((x, i) => (
                <Fragment key={i}>
                  <span className="ellipsis" title={fmtFactor(x.label)}>{fmtFactor(x.label)}</span>
                  <span className="ellipsis faint" title={fmtFactor(x.value)}>{fmtFactor(x.value)}</span>
                  <b className={cx("mono eff", typeof x.effect === "number" && (x.effect > 0.5 ? "up" : x.effect < -0.5 ? "down" : ""))}>{fmtEffect(x.effect)}</b>
                </Fragment>
              ))}
            </div>
          )}
          {quiet > 0 && <div className="faint xs">{quiet} factor{quiet === 1 ? "" : "s"} changed nothing for this vulnerability.</div>}
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ assign */
/**
 * Assign one or more vulnerabilities. Opens a small dialog (kit Modal, portaled and stacked above any
 * drawer or sticky bar), so it can never be clipped or hidden. `children` renders the trigger.
 */
export function AssignPopover({ ids, current, children, onDone }: { ids: string[]; current?: string; children: (toggle: () => void) => ReactNode; onDone?: () => void; align?: "left" | "right" }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      {children(() => setOpen((o) => !o))}
      <AssignModal open={open} onClose={() => setOpen(false)} ids={ids} current={current} onDone={onDone} />
    </>
  );
}

export function AssignModal({ open, onClose, ids, current, onDone }: { open: boolean; onClose: () => void; ids: string[]; current?: string; onDone?: () => void }) {
  const toast = useToast();
  const [q, setQ] = useState("");
  const people = PEOPLE.filter(([n, e]) => !q || n.toLowerCase().includes(q.toLowerCase()) || e.includes(q.toLowerCase()));
  const close = () => { setQ(""); onClose(); };
  const pick = (email: string | undefined, name?: string) => {
    assignVulns(ids, email);
    toast(email ? `Assigned ${ids.length === 1 ? "" : `${ids.length} vulnerabilities `}to ${name}` : ids.length === 1 ? "Unassigned" : `${ids.length} vulnerabilities unassigned`);
    close(); onDone?.();
  };
  return (
    <Modal open={open} onClose={close} size="small" title={ids.length === 1 ? "Assign vulnerability" : `Assign ${ids.length} vulnerabilities`}
      footer={<>{current && <button className="btn sm ghost" onClick={() => pick(undefined)}><Icon name="x" size={14} />Unassign</button>}<div className="spacer" /><button className="btn" onClick={close}>Cancel</button></>}>
      <input className="input" placeholder="Find a person by name or email…" value={q} onChange={(e) => setQ(e.target.value)} autoFocus
        onKeyDown={(e) => { if (e.key === "Enter" && people.length === 1) pick(people[0][1], people[0][0]); }} />
      <div className="vx-people">
        {people.map(([name, email]) => (
          <button key={email} className={cx("menu-item", current === email && "on")} onClick={() => pick(email, name)}>
            <Avatar name={name} size="sm" />
            <span className="grow" style={{ minWidth: 0 }}><span className="ellipsis" style={{ display: "block" }}>{name}</span><span className="faint xs ellipsis" style={{ display: "block" }}>{email}</span></span>
            {current === email && <span className="row faint xs" style={{ gap: 4 }}><Icon name="check" size={14} />Current</span>}
          </button>
        ))}
        {people.length === 0 && <div className="muted small" style={{ padding: 10 }}>No one matches “{q}”.</div>}
      </div>
    </Modal>
  );
}

/* ------------------------------------------------------------------ status */
const RESOLUTIONS = Object.keys(RESOLUTION_LABEL) as VulnResolution[];
export function StatusModal({ open, onClose, ids, initial, onDone }: { open: boolean; onClose: () => void; ids: string[]; initial?: VulnStatus; onDone?: () => void }) {
  const toast = useToast();
  const [status, setStatus] = useState<VulnStatus>(initial ?? "in_progress");
  const [resolution, setResolution] = useState<VulnResolution | "">("");
  const [note, setNote] = useState("");
  const invalid = status === "resolved" && !resolution;
  const reset = () => { setStatus(initial ?? "in_progress"); setResolution(""); setNote(""); };
  return (
    <Modal open={open} onClose={() => { reset(); onClose(); }} title={`Change status${ids.length > 1 ? ` of ${ids.length} vulnerabilities` : ""}`} size="small"
      footer={<>
        <div className="spacer" />
        <button className="btn" onClick={() => { reset(); onClose(); }}>Cancel</button>
        <button className="btn primary" disabled={invalid} onClick={() => {
          setVulnStatus(ids, status, status === "resolved" ? (resolution as VulnResolution) : undefined);
          if (note.trim()) ids.forEach((id) => addVulnNote(id, note.trim()));
          toast(`${ids.length === 1 ? "Status" : `${ids.length} vulnerabilities`} set to ${STATUS_LABEL[status]}`);
          reset(); onClose(); onDone?.();
        }}>Apply</button>
      </>}>
      <Field label="Status">
        <Seg value={status} onChange={setStatus} options={[{ value: "open", label: "Open" }, { value: "in_progress", label: "In progress" }, { value: "resolved", label: "Resolved" }]} />
      </Field>
      {status === "resolved" && (
        <Field label="Resolution" hint="Required. Resolved vulnerabilities drop out of the prioritized list and the risk score.">
          <Select value={resolution} onChange={setResolution} placeholder="Choose a resolution" options={RESOLUTIONS.map((r) => ({ value: r, label: RESOLUTION_LABEL[r] }))} />
        </Field>
      )}
      <Field label="Note" hint="Optional. Added to each vulnerability's notes.">
        <textarea className="textarea" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why is the status changing?" />
      </Field>
    </Modal>
  );
}

/* ------------------------------------------------------------------ action bar */
/** Assign · Change status · Create ticket · Request exception · more. */
export function VulnActions({ v, size, primaryTicket = true, onNavigate, emailInMenu }: { v: Vulnerability; size?: "sm"; primaryTicket?: boolean; onNavigate?: () => void; emailInMenu?: boolean }) {
  const toast = useToast();
  const [statusOpen, setStatusOpen] = useState(false);
  const [ticketOpen, setTicketOpen] = useState(false);
  const [excOpen, setExcOpen] = useState(false);
  const [fpOpen, setFpOpen] = useState(false);
  const [emailOpen, setEmailOpen] = useState(false);
  const ids = useMemo(() => [v.id], [v.id]);
  const btn = cx("btn", size);
  return (
    <>
      <AssignPopover ids={ids} current={v.assignee} align="right">
        {(toggle) => <button className={btn} onClick={toggle}><Icon name="user" size={15} />{v.assignee ? personName(v.assignee) : "Assign"}</button>}
      </AssignPopover>
      <button className={btn} onClick={() => setStatusOpen(true)}><Icon name="refresh" size={15} />Change status</button>
      <button className={btn} onClick={() => setExcOpen(true)}><Icon name="shieldCheck" size={15} />Request exception</button>
      {!emailInMenu && <button className={btn} onClick={() => setEmailOpen(true)}><Icon name="mail" size={15} />Send email</button>}
      <button className={cx(btn, primaryTicket && "primary")} onClick={() => setTicketOpen(true)}><Icon name="ticket" size={15} />Create ticket</button>
      <Menu items={[
        ...(emailInMenu ? [{ label: "Send email", icon: "mail", onClick: () => setEmailOpen(true) }] : []),
        { label: "Mark false positive", icon: "x", onClick: () => setFpOpen(true), disabled: v.status === "resolved" && v.resolution === "false_positive" },
        ...(v.status === "resolved" ? [{ label: "Reopen", icon: "refresh", onClick: () => { setVulnStatus(ids, "open"); toast(`${v.cve} reopened`); } }] : []),
        { sep: true, label: "" },
        { label: "Copy CVE", icon: "copy", onClick: async () => { const ok = await copyText(v.cve); toast(ok ? `Copied ${v.cve}` : "Copy is blocked in this frame", ok ? "copy" : "info"); } },
        ...(v.caseId ? [{ label: "Open remediation case", icon: "folderOpen", onClick: () => { onNavigate?.(); navigateTo(`/remediation/cases/${v.caseId}`); } }] : []),
        { label: "Find affected assets", icon: "server", onClick: () => { onNavigate?.(); navigateTo(`/search?q=${encodeURIComponent(v.cve)}`); } },
      ]} />
      <StatusModal open={statusOpen} onClose={() => setStatusOpen(false)} ids={ids} initial={v.status === "open" ? "in_progress" : v.status} />
      <CreateTicketModal open={ticketOpen} onClose={() => setTicketOpen(false)} vulnIds={ids} assetIds={v.assetIds}
        defaultTitle={`Remediate ${v.cve} — ${v.title}`}
        onCreated={(t) => { linkTicket(t.id, ids); completeStep("ticket"); toast(`Ticket ${t.id} created`, "ticket"); }} />
      <SendEmailModal open={emailOpen} onClose={() => setEmailOpen(false)} context={{ kind: "vuln", id: v.id }} defaultTo={v.assignee ? [v.assignee] : undefined} />
      <CreateExceptionModal open={excOpen} onClose={() => setExcOpen(false)} vulnIds={ids} onCreated={() => toast("Exception requested", "shieldCheck")} />
      <ConfirmDialog open={fpOpen} onClose={() => setFpOpen(false)} title="Mark as false positive?" confirmLabel="Mark false positive"
        body={<>{v.cve} will be resolved as a false positive on all {v.assetIds.length} affected assets and drop out of the prioritized list. You can reopen it later.</>}
        onConfirm={() => { setVulnStatus(ids, "resolved", "false_positive"); toast(`${v.cve} marked as false positive`); }} />
    </>
  );
}

export function LastSeen({ iso }: { iso?: string }) { return <span className="muted">{ago(iso)}</span>; }
