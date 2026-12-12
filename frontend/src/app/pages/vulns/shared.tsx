/**
 * Building blocks shared by the vulnerability list, the detail page and the VulnDrawer.
 */
import { useMemo, useState, type ReactNode } from "react";
import {
  PEOPLE, personName, RESOLUTION_LABEL, STATUS_LABEL, riskSlice, ago,
  type RiskConfig, type ScoredVuln, type Source, type Vulnerability, type VulnResolution, type VulnStatus,
} from "../../data/core";
import { slaSlice } from "../../data/governance";
import { addVulnNote, assignVulns, linkTicket, setVulnStatus, SOURCE_COLOR } from "../../data/vulns";
import { completeStep } from "../../shell/onboarding";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, Field, Menu, Modal, Popover, Seg, Select, copyText, cx, navigateTo, useToast } from "../../ui/kit";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { CreateExceptionModal } from "../../components/CreateExceptionModal";

/* ------------------------------------------------------------------ small cells */
export function VulnIcon({ v }: { v: Pick<Vulnerability, "kev" | "cve" | "severity"> }) {
  const tone = v.kev ? "tone-pink" : v.severity === "Critical" ? "tone-crit" : v.severity === "High" ? "tone-high" : "tone-neutral";
  return <span className={cx("vx-vicon", tone)} title={v.kev ? "CISA KEV listed" : v.cve.startsWith("CVE") ? "CVE" : "Scanner plugin"}><Icon name={v.kev ? "flag" : v.cve.startsWith("CVE") ? "bug" : "shield"} size={12} stroke={2} /></span>;
}

export function SourceTag({ source }: { source: Source | string }) {
  return <span className="vx-src"><span className="dot" style={{ background: SOURCE_COLOR[source as Source] ?? "var(--ink-4)" }} />{source}</span>;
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

/* ------------------------------------------------------------------ score breakdown */
/** The "How this risk is scored" block, computed from the live risk configuration. */
export function ScoreBreakdown({ v, cfg, compact }: { v: ScoredVuln; cfg?: RiskConfig; compact?: boolean }) {
  const live = riskSlice.use();
  const c = cfg ?? live;
  const s = v.score;
  const critMult = c.criticalityMultipliers[String(s.criticality)] ?? 1;
  const expMult = s.exposed ? c.exposedMultiplier : 1;
  const capped = critMult * expMult > c.contextCap;
  const impactW = Math.round(c.impactWeight * 100);
  const threatNote = (() => {
    const base = `${impactW}% technical impact + ${100 - impactW}% exploitation likelihood`;
    if (s.kevFloorApplied) return `${base}, raised to the KEV floor (${c.kevFloor.toFixed(2)})`;
    if (v.kev && c.kevEnabled) return `${base}, above the KEV floor`;
    if (v.kev && !c.kevEnabled) return `${base} (KEV floor disabled)`;
    return base;
  })();
  const pct = Math.round(c.threshold * 100);
  const lines: { op: string; label: string; val: string; note: ReactNode; total?: boolean }[] = [
    { op: "", label: "Threat", val: s.threat.toFixed(2), note: threatNote },
    { op: "×", label: "Context", val: s.context.toFixed(2), note: <>criticality ×{critMult.toFixed(2)} · {s.exposed ? <>exposed ×{expMult.toFixed(2)}</> : "not internet-exposed ×1.00"}{capped && <> · capped at ×{c.contextCap.toFixed(1)}</>}</> },
    { op: "×", label: "Controls", val: s.controls.toFixed(2), note: s.passingControls ? <>{s.passingControls} passing relevant control — single −{Math.round(c.controlDiscount * 100)}% discount</> : "no passing relevant control — no discount" },
    { op: "=", label: "Risk score", val: s.risk.toFixed(2), note: s.prioritized ? <>at or above the {pct}% threshold — <b>prioritized</b></> : <>below the {pct}% threshold — not prioritized</>, total: true },
  ];
  return (
    <div className={cx("vx-score", compact && "compact")}>
      <div className="vx-score-ex">
        CVSS {v.cvss.toFixed(1)} (impact {v.impact.toFixed(1)}) · EPSS {fmtPct(v.epss)}{v.kev ? " · KEV-listed" : ""}, on {s.exposed ? "an internet-exposed" : "an internal"} asset at criticality {s.criticality}
      </div>
      {lines.map((l) => (
        <div key={l.label} className={cx("vx-score-line", l.total && "total")}>
          <span className="op">{l.op}</span>
          <span className="lbl">{l.label}</span>
          <span className={cx("val", l.total && s.prioritized && "hot")}>{l.val}</span>
          <span className="note">{l.note}</span>
        </div>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ assign */
export function AssignPopover({ ids, current, children, onDone, align = "left" }: { ids: string[]; current?: string; children: (toggle: () => void) => ReactNode; onDone?: () => void; align?: "left" | "right" }) {
  const toast = useToast();
  const [q, setQ] = useState("");
  const people = PEOPLE.filter(([n, e]) => !q || n.toLowerCase().includes(q.toLowerCase()) || e.includes(q.toLowerCase()));
  return (
    <Popover width={260} align={align} trigger={({ toggle }) => children(toggle)}>
      {(close) => (
        <>
          <div style={{ padding: 4 }}><input className="input sm" placeholder="Find a person…" value={q} onChange={(e) => setQ(e.target.value)} autoFocus /></div>
          {people.map(([name, email]) => (
            <button key={email} className="menu-item" onClick={() => {
              assignVulns(ids, email); toast(`Assigned ${ids.length === 1 ? "" : `${ids.length} vulnerabilities `}to ${name}`); close(); onDone?.();
            }}>
              <Avatar name={name} size="sm" /><span className="grow ellipsis">{name}</span>
              {current === email && <Icon name="check" size={14} />}
            </button>
          ))}
          {people.length === 0 && <div className="muted small" style={{ padding: 10 }}>No one matches</div>}
          <div className="menu-sep" />
          <button className="menu-item muted" onClick={() => { assignVulns(ids, undefined); toast("Unassigned"); close(); onDone?.(); }}>
            <Icon name="x" size={14} /> Unassign
          </button>
        </>
      )}
    </Popover>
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
export function VulnActions({ v, size, primaryTicket = true, onNavigate }: { v: Vulnerability; size?: "sm"; primaryTicket?: boolean; onNavigate?: () => void }) {
  const toast = useToast();
  const [statusOpen, setStatusOpen] = useState(false);
  const [ticketOpen, setTicketOpen] = useState(false);
  const [excOpen, setExcOpen] = useState(false);
  const [fpOpen, setFpOpen] = useState(false);
  const ids = useMemo(() => [v.id], [v.id]);
  const btn = cx("btn", size);
  return (
    <>
      <AssignPopover ids={ids} current={v.assignee} align="right">
        {(toggle) => <button className={btn} onClick={toggle}><Icon name="user" size={15} />{v.assignee ? personName(v.assignee) : "Assign"}</button>}
      </AssignPopover>
      <button className={btn} onClick={() => setStatusOpen(true)}><Icon name="refresh" size={15} />Change status</button>
      <button className={btn} onClick={() => setExcOpen(true)}><Icon name="shieldCheck" size={15} />Request exception</button>
      <button className={cx(btn, primaryTicket && "primary")} onClick={() => setTicketOpen(true)}><Icon name="ticket" size={15} />Create ticket</button>
      <Menu items={[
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
      <CreateExceptionModal open={excOpen} onClose={() => setExcOpen(false)} vulnIds={ids} onCreated={() => toast("Exception requested", "shieldCheck")} />
      <ConfirmDialog open={fpOpen} onClose={() => setFpOpen(false)} title="Mark as false positive?" confirmLabel="Mark false positive"
        body={<>{v.cve} will be resolved as a false positive on all {v.assetIds.length} affected assets and drop out of the prioritized list. You can reopen it later.</>}
        onConfirm={() => { setVulnStatus(ids, "resolved", "false_positive"); toast(`${v.cve} marked as false positive`); }} />
    </>
  );
}

export function LastSeen({ iso }: { iso?: string }) { return <span className="muted">{ago(iso)}</span>; }
