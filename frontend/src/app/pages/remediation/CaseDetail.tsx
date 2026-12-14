import { useEffect, useMemo, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import {
  casesSlice, findingsSlice, ousSlice, ticketsSlice, usersSlice, useAssetMap, useScoredVulns, CASE_ORIGIN_LABEL, CLOSURE_LABEL, STATUS_LABEL, fmtDate, personName,
  assetParty, partyLabel, ago, INTERNAL_PARTY,
  type ClosureReason, type ScoredVuln, type Asset, type CaseStatus, type Ticket,
} from "../../data/core";
import { caseEventsSlice, caseStepsDoneSlice, exceptionsSlice, exceptionStatus, setCaseStatus, updateCase, addCaseEvent, caseRiskReduction, vendorUpdatesSlice, latestVendor, latestVendorForVuln, ticketProgress, EXC_STATUS_LABEL, EXC_TONE } from "../../data/remediation";
import { SplitTicketsModal } from "./SplitTicketsModal";
import { TargetedScanModal } from "../../components/TargetedScanModal";
import { SCAN_SOURCE_LABEL, lastScan, targetedScansSlice } from "../../data/scans";
import { caseScans } from "../../live/cases";
import { isLive } from "../../live/writes";
import {
  Avatar, Badge, Card, CvssPill, DataTable, EmptyState, Menu, Modal, PageHeader, SeverityBadge, Tag, copyText, cx, toHref, useToast, type Column,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { CreateExceptionModal } from "../../components/CreateExceptionModal";
import { SendEmailModal } from "../../components/SendEmailModal";
import { BrandIcon } from "../../ui/brands";
import { VulnDrawer } from "../../components/VulnDrawer";
import { AssetDrawer } from "../../components/AssetDrawer";
import { CaseStatusBadge, Due, Priority, ProgressMini, RiskScore, ScoreBar, Section, TicketStatusBadge, Timeline } from "./shared";
import { VendorBadge, VendorUpdatesPanel } from "./vendor";
import { useCaseLob } from "./CasesPage";
import { caseOrigin, unseenWatch } from "../../data/cases";

const STEPS: { status: CaseStatus; label: string }[] = [
  { status: "open", label: "Open" }, { status: "awaiting_verification", label: "Awaiting verification" }, { status: "resolved", label: "Resolved" },
];
const CLOSURE_HELP: Record<ClosureReason, string> = {
  patched: "The fix was applied and a rescan confirmed it.",
  compensating_control: "A control (WAF, isolation, EDR) blocks exploitation.",
  accepted_risk: "The owner accepts the remaining risk.",
  false_positive: "The scanner finding does not apply.",
};

function Stepper({ status }: { status: CaseStatus }) {
  const idx = STEPS.findIndex((s) => s.status === status);
  return (
    <div className="rm-stepper" aria-label="Case progress">
      {STEPS.map((s, i) => (
        <div key={s.status} className={cx("rm-step", i < idx && "done", i === idx && (status === "resolved" ? "done" : "current"))} style={i === STEPS.length - 1 ? { flex: "none" } : undefined}>
          <span className="dot">{i < idx || (i === idx && status === "resolved") ? <Icon name="check" size={14} stroke={2.5} /> : i + 1}</span>
          <span className="lbl">{s.label}</span>
          {i < STEPS.length - 1 && <span className="bar" />}
        </div>
      ))}
    </div>
  );
}

export function CaseDetail() {
  const { caseId = "" } = useParams();
  const toast = useToast();
  const cases = casesSlice.use();
  const ous = ousSlice.use();
  const users = usersSlice.use();
  const tickets = ticketsSlice.use();
  const events = caseEventsSlice.use();
  const stepsDone = caseStepsDoneSlice.use();
  const exceptions = exceptionsSlice.use();
  const vendorUpdates = vendorUpdatesSlice.use();
  const findings = findingsSlice.use();
  const scans = targetedScansSlice.use();
  const [params] = useSearchParams();
  const scored = useScoredVulns();
  const assetMap = useAssetMap();
  const lobOf = useCaseLob();
  const c = cases.find((x) => x.id === caseId);
  const [ticketOpen, setTicketOpen] = useState(false);
  const [splitOpen, setSplitOpen] = useState(params.get("split") === "1");
  useEffect(() => { if (params.get("split") === "1") setSplitOpen(true); }, [params]);
  const [scanOpen, setScanOpen] = useState(false);
  const [excOpen, setExcOpen] = useState(false);
  const [emailOpen, setEmailOpen] = useState(false);
  const [closeOpen, setCloseOpen] = useState(false);
  const [reason, setReason] = useState<ClosureReason>("patched");
  const [note, setNote] = useState("");
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [assetId, setAssetId] = useState<string | null>(null);
  const [newStep, setNewStep] = useState("");
  const [comment, setComment] = useState("");

  const vulns = useMemo(() => (c ? scored.filter((v) => c.vulnIds.includes(v.id)) : []), [scored, c]);
  const assets = useMemo(() => (c ? c.assetIds.map((id) => assetMap.get(id)).filter(Boolean) as Asset[] : []), [assetMap, c]);

  if (!c) {
    return (
      <div className="page">
        <PageHeader title="Case not found" crumbs={[{ label: "Remediation", to: "/remediation" }]} />
        <Card pad><EmptyState icon="folder" title={`No case ${caseId}`} body="It may have been removed when the demo data was reset." action={<Link className="btn primary" to="/remediation">Back to cases</Link>} /></Card>
      </div>
    );
  }
  // A case holds many tickets: one per responsible party (OEM / MSP / internal) per LOB.
  const caseTix = tickets.filter((t) => t.caseId === c.id);
  const byParty = new Map<string, Ticket[]>();
  for (const t of caseTix) { const p = t.party ?? (t.organization || INTERNAL_PARTY); byParty.set(p, [...(byParty.get(p) ?? []), t]); }
  const partyOrder = [...byParty.keys()].sort((a, b) => Number(a === INTERNAL_PARTY) - Number(b === INTERNAL_PARTY) || a.localeCompare(b));
  const vendorTix = caseTix.filter((t) => t.organization && latestVendor(vendorUpdates, t.id).size > 0);
  const hasVendor = vendorTix.length > 0;
  const progressAll = caseTix.reduce((acc, t) => { const p = ticketProgress(t, findings); return { fixed: acc.fixed + p.fixed, total: acc.total + p.total }; }, { fixed: 0, total: 0 });
  const uncovered = c.status === "resolved" ? 0 : (() => {
    const covered = new Set(caseTix.filter((t) => t.status !== "Done").flatMap((t) => t.vulnIds.flatMap((v) => t.assetIds.map((a) => `${v}|${a}`))));
    return vulns.filter((v) => v.status !== "resolved").reduce((n, v) => n + v.assetIds.filter((a) => !covered.has(`${v.id}|${a}`)).length, 0);
  })();
  const liveScans = isLive() ? caseScans.get(c.id) ?? [] : [];
  const scan = isLive() ? liveScans[0] : undefined;
  const demoScan = isLive() ? undefined : lastScan(scans, { caseId: c.id });
  const scanAt = scan?.requested_at ?? demoScan?.requestedAt;
  const lastSeen = vulns.reduce((m, v) => (v.lastSeen > m ? v.lastSeen : m), "");
  const openRisk = vulns.filter((v) => v.status !== "resolved").reduce((m, v) => Math.max(m, v.score.risk), 0);
  const ou = ous.find((o) => o.id === c.ou);
  const done = new Set(stepsDone[c.id] ?? []);
  const kev = vulns.filter((v) => v.kev).length;
  const excs = exceptions.filter((e) => e.vulnIds.some((id) => c.vulnIds.includes(id)));
  const timeline = [
    ...(events[c.id] ?? []),
    ...caseTix.flatMap((t) => t.events.map((e) => ({ ...e, id: `t-${t.id}-${e.id}`, text: `${e.text} (${t.id})`, icon: "ticket" }))),
    { id: "created", at: c.createdAt, actor: "system", text: c.vulnIds.length || !c.watchCves?.length ? `opened the case for ${c.vulnIds.length} vulnerabilities on ${c.assetIds.length} assets` : `opened the case watching ${c.watchCves.length} CVEs`, icon: "plus" },
  ].sort((a, b) => b.at.localeCompare(a.at));

  const toggleStep = (i: number) => {
    const next = done.has(i) ? [...done].filter((x) => x !== i) : [...done, i];
    caseStepsDoneSlice.set((m) => ({ ...m, [c.id]: next }));
    if (!done.has(i)) addCaseEvent(c.id, `completed step ${i + 1}: ${c.steps[i]}`);
  };
  const removeStep = (i: number) => {
    casesSlice.set((l) => l.map((x) => (x.id === c.id ? { ...x, steps: x.steps.filter((_, j) => j !== i) } : x)));
    caseStepsDoneSlice.set((m) => ({ ...m, [c.id]: (m[c.id] ?? []).filter((x) => x !== i).map((x) => (x > i ? x - 1 : x)) }));
  };
  const addStep = () => {
    if (!newStep.trim()) return;
    updateCase(c.id, { steps: [...c.steps, newStep.trim()] }, `added step “${newStep.trim()}”`);
    setNewStep("");
  };

  const vcols: Column<ScoredVuln>[] = [
    { key: "cve", header: "Vulnerability", render: (v) => <div className="col" style={{ gap: 0, maxWidth: 360 }}><span className="mono small strong">{v.cve}</span><span className="faint xs ellipsis">{v.title}</span></div>, sort: (v) => v.cve },
    { key: "sev", header: "Severity", render: (v) => <SeverityBadge severity={v.severity} />, sort: (v) => v.cvss },
    { key: "cvss", header: "CVSS", render: (v) => <CvssPill score={v.cvss} />, sort: (v) => v.cvss },
    { key: "risk", header: "Risk", render: (v) => <RiskScore value={v.score.risk} width={48} />, sort: (v) => v.score.risk },
    { key: "kev", header: "KEV", render: (v) => (v.kev ? <Tag tone="crit">KEV</Tag> : <span className="faint">—</span>), sort: (v) => (v.kev ? 1 : 0) },
    { key: "assets", header: "Assets", align: "right", render: (v) => <span className="num">{v.assetIds.length}</span>, sort: (v) => v.assetIds.length },
    { key: "status", header: "Status", render: (v) => <Badge tone={v.status === "resolved" ? "low" : v.status === "in_progress" ? "info" : "neutral"}>{STATUS_LABEL[v.status]}</Badge>, sort: (v) => v.status },
    { key: "vendor", header: "Vendor", hidden: !hasVendor, render: (v) => { const u = latestVendorForVuln(vendorUpdates, v.id); return u ? <VendorBadge status={u.status} /> : <span className="faint">—</span>; }, sort: (v) => latestVendorForVuln(vendorUpdates, v.id)?.status ?? "" },
  ];
  const acols: Column<Asset>[] = [
    { key: "name", header: "Asset", render: (a) => <div className="col" style={{ gap: 0, maxWidth: 300 }}><span className="strong small ellipsis" title={a.displayName}>{a.displayName}</span><span className="faint xs">{a.os ? `${a.os} · ${a.osVersion ?? ""}` : a.kind}</span></div>, sort: (a) => a.displayName },
    { key: "kind", header: "Type", render: (a) => <Tag>{a.nodeType ?? a.kind}</Tag>, sort: (a) => a.nodeType ?? a.kind },
    { key: "oem", header: "OEM", render: (a) => (a.oem ? <span className="row small" style={{ gap: 6, flexWrap: "nowrap" }}><BrandIcon name={a.oem} size={16} /><span className="ellipsis">{a.oem}</span></span> : <span className="faint">—</span>), sort: (a) => a.oem ?? "" },
    { key: "party", header: "Responsible", render: (a) => <span className="small">{partyLabel(assetParty(a))}</span>, sort: (a) => partyLabel(assetParty(a)) },
    { key: "env", header: "Env", render: (a) => <span className="small">{a.environment}</span>, sort: (a) => a.environment },
    { key: "crit", header: "Criticality", render: (a) => <span className="mono small">{a.criticality}/5</span>, sort: (a) => a.criticality },
    { key: "exp", header: "Exposure", render: (a) => (a.public ? <Tag tone="high">Internet-facing</Tag> : <span className="faint small">Internal</span>), sort: (a) => (a.public ? 1 : 0) },
    { key: "region", header: "Region", render: (a) => <span className="small muted">{a.region}</span>, sort: (a) => a.region },
  ];

  const owners = users.filter((u) => u.active && u.role !== "oem" && u.role !== "msp");
  return (
    <div className="page rm-page">
      <PageHeader title={c.id} crumbs={[{ label: "Remediation", to: "/remediation" }, { label: "Cases", to: "/remediation" }]}
        actions={<>
          <button className={caseTix.length && !uncovered ? "btn sm" : "btn sm primary"} onClick={() => setSplitOpen(true)}><Icon name="ticket" size={14} /> Split into vendor tickets</button>
          <button className="btn sm" onClick={() => setScanOpen(true)}><Icon name="refresh" size={14} /> Run Tenable scan</button>
          <button className="btn sm" onClick={() => setEmailOpen(true)}><Icon name="mail" size={14} /> Send email</button>
          <Menu items={[
            { label: "Mark fix deployed", icon: "refresh", disabled: c.status !== "open", onClick: () => { setCaseStatus(c.id, "awaiting_verification"); toast(`${c.id} is awaiting verification`); } },
            { label: "Close case…", icon: "checkCircle", disabled: c.status === "resolved", onClick: () => { setReason("patched"); setNote(""); setCloseOpen(true); } },
            { label: "Reopen case", icon: "reset", disabled: c.status !== "resolved", onClick: () => { setCaseStatus(c.id, "open"); toast(`${c.id} reopened`); } },
            { sep: true, label: "" },
            { label: "Create a single ticket…", icon: "ticket", onClick: () => setTicketOpen(true) },
            { label: "Request risk exception", icon: "shieldCheck", onClick: () => setExcOpen(true) },
            { label: "Copy link", icon: "link", onClick: () => copyText(location.origin + location.pathname + toHref(`/remediation/cases/${c.id}`)).then((ok) => toast(ok ? "Link copied" : "Clipboard is blocked in this frame")) },
          ]} />
        </>} />

      <Card pad>
        <div className="row" style={{ alignItems: "flex-start", gap: 16 }}>
          <div className="grow col" style={{ gap: 10 }}>
            <div className="row wrap" style={{ gap: 8 }}>
              <span className="mono small muted">{c.id}</span>
              <CaseStatusBadge status={c.status} />
              {c.status === "resolved" && c.closureReason && <Tag>{CLOSURE_LABEL[c.closureReason]}</Tag>}
              {kev > 0 && <Tag tone="crit"><Icon name="triangle" size={12} /> {kev} KEV</Tag>}
            </div>
            <h1 className="rm-title">{c.title}</h1>
            <div className="row wrap muted small" style={{ gap: 14 }}>
              <span className="row" style={{ gap: 6 }}><Icon name="package" size={14} /> {c.product}</span>
              <span className="row" style={{ gap: 6 }}><Icon name="layers" size={14} /> {lobOf(c)}</span>
              <span className="row" style={{ gap: 6 }}><Icon name="calendar" size={14} /> Opened {fmtDate(c.createdAt)}</span>
              <span className="row" style={{ gap: 6 }} title={scan?.message ?? demoScan?.message ?? undefined}><Icon name="refresh" size={14} /> {scanAt ? <>Scan requested {ago(scanAt)}</> : "No targeted scan yet"}{lastSeen ? <> · last scanned {ago(lastSeen)}</> : null}</span>
              <Tag tone={caseOrigin(c) === "advisory" ? "info" : undefined}>{CASE_ORIGIN_LABEL[caseOrigin(c)]}</Tag>
            </div>
            {(() => { const unseen = unseenWatch(c, new Map(scored.map((v) => [v.id, v]))); return unseen.length > 0 ? <div className="small row wrap" style={{ gap: 6, color: "var(--info)" }}><Icon name="eye" size={14} /> Watching {unseen.length} CVE{unseen.length === 1 ? "" : "s"} not yet seen: <span className="mono xs">{unseen.slice(0, 8).join(", ")}{unseen.length > 8 ? ` +${unseen.length - 8}` : ""}</span></div> : null; })()}
          </div>
          <div className="row" style={{ gap: 8 }}>
            {c.status === "open" && <button className="btn" onClick={() => { setCaseStatus(c.id, "awaiting_verification"); toast(`${c.id} is awaiting verification`); }}><Icon name="refresh" size={15} /> Mark fix deployed</button>}
            {c.status !== "resolved" ? <button className="btn primary" onClick={() => { setReason("patched"); setNote(""); setCloseOpen(true); }}><Icon name="checkCircle" size={15} /> Close case</button>
              : <button className="btn" onClick={() => { setCaseStatus(c.id, "open"); toast(`${c.id} reopened`); }}><Icon name="reset" size={15} /> Reopen</button>}
          </div>
        </div>
        <div style={{ marginTop: 20, paddingTop: 18, borderTop: "1px solid var(--line)" }}><Stepper status={c.status} /></div>
      </Card>

      <div className="grid g4">
        <Card pad><div className="muted small">Priority</div><div className="row wrap" style={{ marginTop: 6 }}><select className="select sm" style={{ width: 140, maxWidth: "100%" }} value={c.priority} onChange={(e) => { updateCase(c.id, { priority: e.target.value as typeof c.priority }, `changed priority to ${e.target.value}`); toast("Priority updated"); }}>{["Critical", "High", "Medium", "Low"].map((p) => <option key={p}>{p}</option>)}</select><Priority value={c.priority} /></div></Card>
        <Card pad><div className="muted small">Risk reduction if closed</div><div className="row" style={{ marginTop: 2, gap: 10, alignItems: "baseline" }}><span className="mono strong" style={{ fontSize: 24 }}>{caseRiskReduction(c.riskReduction)}<span className="faint" style={{ fontSize: 14, fontWeight: 400 }}>/100</span></span><span className="faint xs">highest open risk {Math.round(openRisk * 100)}/100</span></div><div style={{ marginTop: 8 }}><ScoreBar value={caseRiskReduction(c.riskReduction)} width={120} /></div></Card>
        <Card pad><div className="muted small">Scope</div><div className="strong" style={{ fontSize: 20, marginTop: 4 }}>{c.vulnIds.length} <span className="muted small">vulns</span> · {c.assetIds.length} <span className="muted small">assets</span></div>{progressAll.total > 0 && <div style={{ marginTop: 6 }}><ProgressMini value={(progressAll.fixed / progressAll.total) * 100} label={`fixed ${progressAll.fixed}/${progressAll.total}`} width={180} title={`${progressAll.fixed} of ${progressAll.total} vulnerability x node pairs fixed across ${caseTix.length} tickets`} /></div>}</Card>
        <Card pad><div className="muted small">Due date</div><div className="row wrap" style={{ marginTop: 6, justifyContent: "space-between" }}><Due iso={c.dueDate} done={c.status === "resolved"} /><input type="date" className="input sm" style={{ width: 140 }} value={c.dueDate.slice(0, 10)} onChange={(e) => { if (!e.target.value) return; updateCase(c.id, { dueDate: new Date(e.target.value + "T17:00:00").toISOString() }, `changed the due date to ${e.target.value}`); toast("Due date updated"); }} /></div></Card>
      </div>

      <div className="rm-detail">
        <div className="col" style={{ gap: 16 }}>
          <Section title={<>Remediation steps <span className="chip-count">{done.size}/{c.steps.length}</span></>}>
            <div>
              {c.steps.map((s, i) => (
                <div key={i} className={cx("rm-check", done.has(i) && "done")}>
                  <span className="num">{done.has(i) ? <Icon name="check" size={13} stroke={2.5} /> : i + 1}</span>
                  <input type="checkbox" className="checkbox" style={{ marginTop: 4 }} checked={done.has(i)} onChange={() => toggleStep(i)} aria-label={`Step ${i + 1} done`} />
                  <span className="txt">{s}</span>
                  <button className="icon-btn sm" onClick={() => removeStep(i)} aria-label="Remove step"><Icon name="trash" size={14} /></button>
                </div>
              ))}
              {c.steps.length === 0 && <div className="muted small">No steps yet.</div>}
            </div>
            <div className="row" style={{ marginTop: 10 }}>
              <input className="input sm" placeholder="Add a step, e.g. Notify the NOC before the change window" value={newStep} onChange={(e) => setNewStep(e.target.value)} onKeyDown={(e) => e.key === "Enter" && addStep()} />
              <button className="btn sm" onClick={addStep} disabled={!newStep.trim()}><Icon name="plus" size={14} /> Add</button>
            </div>
          </Section>

          <Section title={<>Tickets by responsible party <span className="chip-count">{caseTix.length}</span></>}
            actions={<button className="btn sm" onClick={() => setSplitOpen(true)}><Icon name="ticket" size={13} /> {caseTix.length ? "Update split" : "Split into vendor tickets"}</button>}>
            {caseTix.length === 0 ? (
              <div className="col" style={{ gap: 8, alignItems: "flex-start" }}>
                <div className="muted small">No tickets yet. Split the case so each OEM or MSP gets a ticket for the nodes it maintains, and the LOB owner one for the rest.</div>
                <button className="btn primary sm" onClick={() => setSplitOpen(true)}><Icon name="ticket" size={14} /> Split into vendor tickets</button>
              </div>
            ) : (
              <div className="col" style={{ gap: 12 }}>
                {uncovered > 0 && <div className="small row" style={{ gap: 6, color: "var(--info)" }}><Icon name="info" size={14} /> {uncovered} open vulnerability x node pair{uncovered === 1 ? " is" : "s are"} on no open ticket yet. <button className="link" onClick={() => setSplitOpen(true)}>Update the split</button></div>}
                {partyOrder.map((p) => {
                  const ts = byParty.get(p)!;
                  return (
                    <div key={p} className="col" style={{ gap: 6 }}>
                      <div className="row small" style={{ gap: 8 }}>{p === INTERNAL_PARTY ? <span className="strong">{partyLabel(p)}</span> : <Link className="strong" to={`/remediation/vendors?org=${encodeURIComponent(p)}`} title="Open the vendor's bucket">{partyLabel(p)}</Link>}{p === INTERNAL_PARTY ? <span className="faint xs">LOB owner</span> : <Tag tone={p.includes("MSP") ? "high" : "violet"}>{p.includes("MSP") ? "MSP" : "OEM"}</Tag>}<span className="faint xs">{ts.length} ticket{ts.length === 1 ? "" : "s"}</span></div>
                      {ts.map((t) => { const pr = ticketProgress(t, findings); const vu = latestVendor(vendorUpdates, t.id).get(""); return (
                        <Link key={t.id} to={`/remediation/tickets/${t.id}`} className="card flat hover row" style={{ padding: "8px 12px", gap: 10, flexWrap: "wrap" }}>
                          <Icon name="ticket" size={14} /><span className="mono small strong">{t.id}</span>
                          <span className="small muted">{t.lob}</span>
                          <span className="faint xs">{t.assetIds.length} node{t.assetIds.length === 1 ? "" : "s"}</span>
                          <span className="spacer" />
                          {vu && <VendorBadge status={vu.status} />}
                          {pr.total > 0 && <ProgressMini value={(pr.fixed / pr.total) * 100} width={130} label={`fixed ${pr.fixed}/${pr.total}`} title={`${pr.fixed} of ${pr.total} vulnerability x node pairs fixed`} />}
                          {t.dueDate && <Due iso={t.dueDate} done={t.status === "Done"} />}
                          <TicketStatusBadge status={t.status} />
                        </Link>
                      ); })}
                    </div>
                  );
                })}
              </div>
            )}
          </Section>

          <div className="col" style={{ gap: 8 }}>
            <div className="rm-section-title">Vulnerabilities <span className="chip-count">{vulns.length}</span></div>
            <DataTable rows={vulns} columns={vcols} rowKey={(v) => v.id} onRowClick={(v) => setVulnId(v.id)} pageSize={8} initialSort={{ key: "risk", dir: "desc" }} dense />
          </div>
          <div className="col" style={{ gap: 8 }}>
            <div className="rm-section-title">Affected assets <span className="chip-count">{assets.length}</span></div>
            <DataTable rows={assets} columns={acols} rowKey={(a) => a.id} onRowClick={(a) => setAssetId(a.id)} pageSize={8} initialSort={{ key: "crit", dir: "desc" }} dense />
          </div>

          {vendorTix.map((t) => (
            <Section key={t.id} title={<>Vendor updates <span className="faint small" style={{ fontWeight: 400 }}>via {t.id}</span><Tag tone={t.organization!.includes("MSP") ? "high" : "violet"}>{t.organization}</Tag></>}
              actions={<Link className="btn sm ghost" to={`/remediation/tickets/${t.id}`}>Open ticket <Icon name="arrowRight" size={13} /></Link>}>
              <VendorUpdatesPanel ticket={t} compact />
            </Section>
          ))}

          <Section title="Timeline">
            <div className="row" style={{ marginBottom: 14 }}>
              <Avatar name="Tapasvi Arora" size="sm" />
              <input className="input sm" placeholder="Add a note to the timeline…" value={comment} onChange={(e) => setComment(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && comment.trim()) { addCaseEvent(c.id, `noted: “${comment.trim()}”`); setComment(""); } }} />
              <button className="btn sm" disabled={!comment.trim()} onClick={() => { addCaseEvent(c.id, `noted: “${comment.trim()}”`); setComment(""); toast("Note added"); }}>Add note</button>
            </div>
            <Timeline events={timeline} />
          </Section>
        </div>

        <div className="rm-side">
          <Section title="Ownership">
            <dl className="rm-props">
              <dt>Org unit</dt>
              <dd><select className="select sm" value={c.ou} onChange={(e) => { const o = ous.find((x) => x.id === e.target.value)!; updateCase(c.id, { ou: o.id, owner: o.ownerEmail ?? c.owner }, `reassigned to ${o.name}`); toast(`Reassigned to ${o.name}`); }}>
                {ous.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
              </select></dd>
              <dt>Owner</dt>
              <dd><select className="select sm" value={c.owner ?? ""} onChange={(e) => { updateCase(c.id, { owner: e.target.value || undefined }, e.target.value ? `set the owner to ${personName(e.target.value)}` : "cleared the owner"); toast("Owner updated"); }}>
                <option value="">Unassigned</option>
                {owners.map((u) => <option key={u.id} value={u.email}>{u.name}</option>)}
              </select></dd>
              <dt>Type</dt><dd className="small">{ou?.type ?? "—"}</dd>
              <dt>OU owner</dt><dd className="small">{ou?.ownerEmail ? personName(ou.ownerEmail) : <span className="faint">Not set · <Link className="link" to="/configure/ownership">Set owner</Link></span>}</dd>
            </dl>
          </Section>

          <Section title="Targeted scans" actions={<button className="btn sm" onClick={() => setScanOpen(true)}><Icon name="refresh" size={13} /> Run</button>}>
            {(isLive() ? liveScans.length : scans.filter((x) => x.caseId === c.id).length) === 0 ? <div className="muted small">No targeted Tenable scan requested for this case yet.</div> : (
              <div className="col" style={{ gap: 6 }}>
                {isLive() ? liveScans.slice(0, 5).map((x) => (
                  <div key={x.id} className="row small" style={{ gap: 6 }} title={x.message ?? undefined}><Badge tone={x.status === "launched" ? "low" : x.status === "failed" ? "crit" : "neutral"}>{x.status === "not_sent" ? "Not sent" : x.status}</Badge><span>{SCAN_SOURCE_LABEL[x.source] ?? x.source} · {x.lob} · {x.target_count} hosts</span><span className="spacer" /><span className="faint xs">{x.requested_at ? ago(x.requested_at) : ""}</span></div>
                )) : scans.filter((x) => x.caseId === c.id).slice(0, 5).map((x) => (
                  <div key={x.id} className="row small" style={{ gap: 6 }} title={x.message}><Badge tone={x.status === "launched" ? "low" : "neutral"}>{x.status}</Badge><span>{SCAN_SOURCE_LABEL[x.source]} · {x.lob} · {x.targets.length} hosts</span><span className="spacer" /><span className="faint xs">{ago(x.requestedAt)}</span></div>
                ))}
              </div>
            )}
          </Section>

          <Section title="Risk exceptions" actions={<button className="btn sm" onClick={() => setExcOpen(true)}><Icon name="plus" size={14} /> Request</button>}>
            {excs.length === 0 ? <div className="muted small">No exceptions cover this case.</div> : (
              <div className="col" style={{ gap: 8 }}>
                {excs.map((e) => { const s = exceptionStatus(e); return (
                  <Link key={e.id} to="/remediation/exceptions" className="row small" style={{ gap: 8 }}>
                    <span className="mono">{e.id}</span><Badge tone={EXC_TONE[s]}>{EXC_STATUS_LABEL[s]}</Badge><span className="spacer" /><span className="faint xs">until {fmtDate(e.expiresAt)}</span>
                  </Link>
                ); })}
              </div>
            )}
          </Section>
        </div>
      </div>

      <Modal open={closeOpen} onClose={() => setCloseOpen(false)} title={`Close ${c.id}`}
        footer={<><div className="spacer" /><button className="btn" onClick={() => setCloseOpen(false)}>Cancel</button><button className="btn primary" onClick={() => { setCaseStatus(c.id, "resolved", reason, note.trim() || undefined); setCloseOpen(false); toast(`${c.id} closed as ${CLOSURE_LABEL[reason]}`); }}>Close case</button></>}>
        <div className="muted small" style={{ marginTop: -6 }}>Choose why the case is closed. Its {c.vulnIds.length} vulnerabilities are resolved with the matching reason{caseTix.some((t) => t.status !== "Done") ? `, and its ${caseTix.filter((t) => t.status !== "Done").length} open ticket(s) move to Done with the mapped Jira resolution` : ""}.</div>
        <div className="col" style={{ gap: 8 }}>
          {(Object.keys(CLOSURE_LABEL) as ClosureReason[]).map((r) => (
            <label key={r} className={cx("rm-radio", reason === r && "on")}>
              <input type="radio" name="closure" checked={reason === r} onChange={() => setReason(r)} />
              <span><span className="strong">{CLOSURE_LABEL[r]}</span><div className="muted small">{CLOSURE_HELP[r]}</div></span>
            </label>
          ))}
        </div>
        <div className="field"><label>Note (optional)</label><textarea className="textarea" style={{ minHeight: 64 }} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Evidence, change number or rescan reference" /></div>
      </Modal>
      <CreateTicketModal open={ticketOpen} onClose={() => setTicketOpen(false)} caseId={c.id} />
      <SplitTicketsModal open={splitOpen} onClose={() => setSplitOpen(false)} kase={c} />
      <TargetedScanModal open={scanOpen} onClose={() => setScanOpen(false)} target={{ label: c.id, cves: [...new Set([...(c.watchCves ?? []), ...vulns.map((v) => v.cve).filter((x) => x.startsWith("CVE-"))])], caseId: c.id, caseLiveId: c.liveId, vulnIds: c.vulnIds, product: c.product, vendor: c.vendor }} />
      <CreateExceptionModal open={excOpen} onClose={() => setExcOpen(false)} vulnIds={c.vulnIds.filter((id) => vulns.find((v) => v.id === id)?.status !== "resolved")} />
      <SendEmailModal open={emailOpen} onClose={() => setEmailOpen(false)} context={{ kind: "case", id: c.id }} defaultTo={[c.owner, ou?.ownerEmail].filter((x, i, l): x is string => !!x && l.indexOf(x) === i)} />
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </div>
  );
}
