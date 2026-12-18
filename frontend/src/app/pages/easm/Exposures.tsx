/**
 * Exposures: issue tracking for everything found on the external surface.
 * Data: the findings / takeovers / tickets collections (remote: GET /api/easm/vulns, /takeovers, /tickets).
 * Writes: PUT /vulns/{id} and POST /vulns/bulk (status + remark), POST /takeovers/{id}, POST /tickets, and the
 * Vulnerability Management push (vmpush.tsx).
 */
import { useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, Tabs, FilterChip, SearchInput, Card, Seg, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { people as peopleList, personName } from "../../data/core";
import {
  isOpen, findingPriority, daysLeft, lobName, remediationSlice, remediationSig, TELCO, CATEGORIES, SEV_RANK, SEVS, telcoClassify, dateOnly,
  type EaFinding, type EaSev, type Triage, type Validation, type EaTakeover, type RemediationItem,
} from "../../data/easm";
import { EaFrame } from "./frame";
import {
  Sev, Kev, Cvss, Epss, TriagePill, ValidationPill, PriorityPill, LobTag, Cell, CopyMenu, EaMenu, ChipX, fmtN, cap, sevCounts, SevStack,
  openFinding, openEntity, findingRow, VALIDATION_LABEL, TRIAGE_LABEL, ESelect,
} from "./common";
import { useEa, emptyNote } from "./store";
import { matchQuery } from "./Assets";
import { setFindingStatus, setTakeoverState, overlaySlice, validationOf, validateFindings, createTickets, pushToVm } from "./actions";
import { RkKpis, Delta, TriageModal, Ago, daysSince, within } from "./riskkit";
import { VmPushModal } from "./vmpush";

type Tab = "all" | "plan" | "takeover" | "telecom";
type Group = "list" | "issue" | "asset";
const csvSplit = (v: string | null) => (v ? v.split(",").filter(Boolean) : []);
const OPEN_STATES: Triage[] = ["open", "in-progress"];
const ALL_STATES: Triage[] = ["open", "in-progress", "accepted", "false-positive", "fixed"];
const DAYS = [{ value: "1", label: "Last 24 hours" }, { value: "7", label: "Last 7 days" }, { value: "30", label: "Last 30 days" }, { value: "90", label: "Last 90 days" }];
const EPSS_BANDS = [{ value: "high", label: "EPSS 50% or more" }, { value: "mid", label: "EPSS 10–50%" }, { value: "low", label: "EPSS under 10%" }];
const epssBand = (e: number) => (e >= 0.5 ? "high" : e >= 0.1 ? "mid" : "low");
/** Triage choices offered in the bulk and per-row dialog; accepted and false positive need a remark (kept in the audit trail). */
const TRIAGE_STATES = ALL_STATES.map((s) => ({ value: s, label: TRIAGE_LABEL[s] }));
const needsRemark = (s: Triage) => s === "accepted" || s === "false-positive";

export function ExposuresPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (["all", "plan", "takeover", "telecom"].includes(sp.get("tab") ?? "") ? sp.get("tab") : "all") as Tab;
  const ea = useEa();
  const [vm, setVm] = useState(false);
  const openN = ea.findings.filter(isOpen).length;
  return (
    <EaFrame wide>
      <PageHeader title="Exposures" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Exposures" }]}
        actions={<button className="btn" onClick={() => setVm(true)} title="Import open external findings into Vulnerability Management"><Icon name="upload" size={14} />Push to Vulnerability Management</button>} />
      <Tabs value={tab} onChange={(t) => setSp(t === "all" ? {} : { tab: t })} tabs={[
        { value: "all", label: "All exposures", count: openN },
        { value: "plan", label: "Remediation plan" },
        { value: "takeover", label: "Takeover risk", count: ea.takeovers.filter((t) => t.state === "open").length },
        { value: "telecom", label: "Telecom planes", count: ea.findings.filter((f) => isOpen(f) && f.telco).length },
      ]} />
      {tab === "all" && <AllExposures />}
      {tab === "plan" && <Plan />}
      {tab === "takeover" && <Takeovers />}
      {tab === "telecom" && <Telecom />}
      {vm && <VmPushModal onClose={() => setVm(false)} />}
    </EaFrame>
  );
}

function AllExposures() {
  const ea = useEa();
  const toast = useToast();
  const ov = overlaySlice.use();
  const [sp, setSp] = useSearchParams();
  const [sel, setSel] = useState<string[]>([]);
  const [triage, setTriage] = useState<Triage | "remark" | null>(null);
  const [busy, setBusy] = useState(false);
  const fC = ea.colls.findings;
  const q = sp.get("q") ?? "";
  const sev = csvSplit(sp.get("sev")) as EaSev[];
  const statusParam = sp.get("status");
  const status = (statusParam ? csvSplit(statusParam) : OPEN_STATES) as Triage[];
  const group = (["issue", "asset"].includes(sp.get("group") ?? "") ? sp.get("group") : "list") as Group;
  const f = {
    cat: csvSplit(sp.get("cat")), val: csvSplit(sp.get("val")), lob: csvSplit(sp.get("lob")), owner: csvSplit(sp.get("owner")), engine: csvSplit(sp.get("engine")), surface: csvSplit(sp.get("surface")), epss: csvSplit(sp.get("epss")),
    kev: sp.get("kev") === "1", overdue: sp.get("overdue") === "1", telco: sp.get("telco") === "1", fresh: sp.get("new") === "1", fixed7: sp.get("fixed7") === "1",
    ev: sp.get("ev") ?? "", cve: sp.get("cve") ?? "", cvss: Number(sp.get("cvss")) || 0, asset: sp.get("asset") ?? "", port: sp.get("port") ?? "", first: Number(sp.get("first")) || 0, last: Number(sp.get("last")) || 0, vid: sp.get("vid") ?? "",
  };
  const set = (k: string, v: string | null) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); setSel([]); };
  const setMany = (c: Record<string, string | null>) => { const n = new URLSearchParams(sp); for (const [k, v] of Object.entries(c)) { if (v) n.set(k, v); else n.delete(k); } setSp(n, { replace: true }); setSel([]); };
  const rows = useMemo(() => ea.findings.map((x) => {
    const h = ea.hostById.get(x.hostId); const val = validationOf(ov, x).v;
    return { ...x, _h: h, _lob: ea.lobOf(h), _val: val, _p: findingPriority({ ...x, validation: val }, h) };
  }), [ea.findings, ea.hostById, ov, ea.lobOf]); // eslint-disable-line react-hooks/exhaustive-deps
  type R = (typeof rows)[number];

  /* KPI strip: always over the open set, so the numbers do not jump with the filters below */
  const kpi = useMemo(() => {
    const open = rows.filter(isOpen);
    const fresh = open.filter((x) => within(x.firstSeen, 7));
    const fixed = rows.filter((x) => x.status === "fixed" && within(x.lastSeen, 7));
    const ages = open.map((x) => daysSince(x.firstSeen));
    return {
      crit: open.filter((x) => x.severity === "critical").length, critNew: fresh.filter((x) => x.severity === "critical").length,
      high: open.filter((x) => x.severity === "high").length, highNew: fresh.filter((x) => x.severity === "high").length,
      kev: open.filter((x) => x.kev).length, kevNew: fresh.filter((x) => x.kev).length,
      fresh: fresh.length, fixed: fixed.length, open: open.length,
      age: ages.length ? Math.round(ages.reduce((a, b) => a + b, 0) / ages.length) : 0, old: ages.filter((a) => a > 90).length,
    };
  }, [rows]);
  const kpiActive = [sev.length === 1 && sev[0] === "critical" ? "crit" : "", sev.length === 1 && sev[0] === "high" ? "high" : "", f.kev ? "kev" : "", f.fresh ? "new" : "", f.fixed7 ? "fixed" : ""].filter(Boolean);
  const pickKpi = (k: string) => {
    if (k === "crit" || k === "high") { const s = k === "crit" ? "critical" : "high"; set("sev", sev.length === 1 && sev[0] === s ? null : s); }
    else if (k === "kev") set("kev", f.kev ? null : "1");
    else if (k === "new") setMany({ new: f.fresh ? null : "1", fixed7: null, status: null });
    else if (k === "fixed") setMany(f.fixed7 ? { fixed7: null, status: null } : { fixed7: "1", new: null, status: "fixed" });
    else if (k === "age") setMany({ first: null, status: null });
  };

  const portN = Number(f.port) || 0;
  const assetQ = f.asset.toLowerCase();
  const base = rows.filter((x) => status.includes(x.status)
    && (!f.cat.length || f.cat.includes(x.category)) && (!f.val.length || f.val.includes(x._val)) && (!f.lob.length || f.lob.includes(x._lob ?? "")) && (!f.owner.length || f.owner.includes(x.owner ?? ""))
    && (!f.engine.length || x.engines.some((e) => f.engine.includes(e))) && (!f.kev || x.kev) && (!f.telco || !!x.telco) && (!f.surface.length || f.surface.includes(x._h?.surface ?? "external"))
    && (!f.overdue || (!!x.dueAt && daysLeft(x.dueAt) < 0)) && (!f.epss.length || f.epss.includes(epssBand(x.epss)))
    && (!f.ev || (f.ev === "passive" ? x.verdict === "Passive" : x.verdict === "Active"))
    && (!f.cve || (f.cve === "only" ? x.vulnId.startsWith("CVE-") : !x.vulnId.startsWith("CVE-"))) && (!f.cvss || x.cvss >= f.cvss)
    && (!assetQ || `${x.ip} ${x._h?.hostname ?? ""} ${x._h?.asn ?? ""} ${x._h?.org ?? ""}`.toLowerCase().includes(assetQ)) && (!portN || x.port === portN)
    && (!f.first || within(x.firstSeen, f.first)) && (!f.last || within(x.lastSeen, f.last)) && (!f.fresh || within(x.firstSeen, 7)) && (!f.fixed7 || within(x.lastSeen, 7))
    && (!f.vid || x.vulnId === f.vid)
    && (!q || matchQuery(q, `${x.name} ${x.vulnId} ${x.ip} ${x._h?.hostname ?? ""} ${x.evidence.matched}`, { cve: x.vulnId, ip: x.ip, port: x.port, sev: x.severity, cvss: x.cvss, epss: x.epss, priority: x._p.score, owner: x.owner, lob: x._lob })));
  const shown = sev.length ? base.filter((x) => sev.includes(x.severity)) : base;
  const selRows = shown.filter((x) => sel.includes(x.id));
  const run = async (p: Promise<{ ok: boolean; message: string }> | { ok: boolean; message: string }) => {
    setBusy(true);
    try { const r = await p; toast(r.message, r.ok ? "check" : "alert"); if (r.ok) setSel([]); return r.ok; } finally { setBusy(false); }
  };
  /** A remark on its own: the server stores remarks with a status, so each finding keeps its current status. */
  const remarkOnly = async (remark: string) => {
    const by = new Map<Triage, string[]>();
    for (const x of selRows) by.set(x.status, [...(by.get(x.status) ?? []), x.id]);
    let ok = true; let msg = "";
    for (const [st, ids] of by) { const r = await setFindingStatus(ids, st, remark); ok &&= r.ok; if (!r.ok) msg = r.message; }
    return { ok, message: ok ? `Remark added to ${selRows.length} exposure(s)` : msg };
  };
  const opts = (vals: string[], label?: (v: string) => string) => [...new Set(vals)].filter(Boolean).sort().map((v) => ({ value: v, label: label ? label(v) : v, count: rows.filter((r) => (r._lob === v || r.owner === v || r.engines.includes(v)) && status.includes(r.status)).length }));

  const columns: Column<R>[] = [
    { key: "p", header: "Priority", render: (x) => <PriorityPill v={x._p.score} title={x._p.factors.map((y) => `${y.points > 0 ? "+" : ""}${y.points} ${y.label}`).join("\n")} />, sort: (x) => x._p.score, width: 76 },
    { key: "sev", header: "Severity", render: (x) => <Sev s={x.severity} />, sort: (x) => SEV_RANK[x.severity] * 100 + x.cvss, width: 100 },
    { key: "name", header: "Exposure", render: (x) => <Cell sub={<>{x.vulnId} · {x.category}</>} title={`${x.name}\n${x.remediation}`}>{x.name}</Cell>, sort: (x) => x.name },
    { key: "asset", header: "Asset", render: (x) => <Cell mono sub={x._h?.hostname}>{x.ip}{x.port ? `:${x.port}` : ""}</Cell>, sort: (x) => x.ip },
    { key: "exp", header: "Exploitability", render: (x) => <span className="row" style={{ gap: 6 }}>{x.kev && <Kev />}<Cvss v={x.cvss} /><Epss v={x.epss} /></span>, sort: (x) => (x.kev ? 100 : 0) + x.epss * 50 + x.cvss },
    { key: "src", header: "Source", render: (x) => <span className="col" style={{ gap: 2 }}><span className={`ea-pill ${x.verdict === "Active" ? "live" : "info"}`} style={{ height: 18 }} title={x.verdict === "Active" ? "Measured by a scanner we ran" : "Reported by third-party intelligence, not confirmed by a scan"}>{x.verdict === "Active" ? "Measured" : "Passive"}</span><span className="xs muted ellipsis" style={{ maxWidth: 120 }} title={x.engines.join(", ")}>{x.engines.slice(0, 2).join(", ")}</span></span>, sort: (x) => x.verdict },
    { key: "val", header: "Validation", render: (x) => <ValidationPill v={x._val} />, sort: (x) => ["false-positive", "unvalidated", "likely", "validated"].indexOf(x._val), hidden: false },
    { key: "status", header: "Status", render: (x) => <span title={x.remark}><TriagePill s={x.status} />{x.remark && <Icon name="message" size={12} style={{ marginLeft: 4, color: "var(--ink-4)" }} />}</span>, sort: (x) => x.status },
    { key: "owner", header: "Owner", render: (x) => <span className="small ellipsis">{x.owner ? personName(x.owner) : "—"}</span>, sort: (x) => x.owner ?? "" },
    { key: "due", header: "Due", render: (x) => (x.dueAt && isOpen(x) ? <span className="small" style={{ color: daysLeft(x.dueAt) < 0 ? "var(--crit)" : undefined }}>{daysLeft(x.dueAt) < 0 ? `${-daysLeft(x.dueAt)}d late` : `${daysLeft(x.dueAt)}d`}</span> : <span className="faint">—</span>), sort: (x) => (x.dueAt ? daysLeft(x.dueAt) : 9999) },
    { key: "lob", header: "LOB", render: (x) => <LobTag id={x._lob} />, sort: (x) => lobName(x._lob) },
    { key: "tk", header: "Ticket", render: (x) => (x.ticketId ? <span className="tag mono">{x.ticketId}</span> : x.pushedAt ? <span className="ea-pill info" title="Pushed to Vulnerability Management">VM</span> : null), sort: (x) => x.ticketId ?? "" },
    { key: "first", header: "First seen", render: (x) => <Ago iso={x.firstSeen} />, sort: (x) => x.firstSeen },
    { key: "seen", header: "Last seen", render: (x) => <Ago iso={x.lastSeen} />, sort: (x) => x.lastSeen },
  ];

  /* active-filter chips (defaults are not repeated here) */
  const chips: [string, string][] = [];
  if (f.vid) chips.push(["vid", `Issue: ${f.vid}`]);
  if (f.kev) chips.push(["kev", "KEV only"]);
  if (f.fresh) chips.push(["new", "New this week"]);
  if (f.fixed7) chips.push(["fixed7", "Fixed this week"]);
  if (f.overdue) chips.push(["overdue", "Past due"]);
  if (f.telco) chips.push(["telco", "Telecom planes"]);
  if (f.ev) chips.push(["ev", f.ev === "passive" ? "Passive only" : "Measured only"]);
  if (f.cve) chips.push(["cve", f.cve === "only" ? "Has a CVE" : "No CVE"]);
  if (f.cvss) chips.push(["cvss", `CVSS ${f.cvss}+`]);
  if (f.asset) chips.push(["asset", `Asset: ${f.asset}`]);
  if (f.port) chips.push(["port", `Port ${f.port}`]);
  if (f.first) chips.push(["first", `First seen: ${DAYS.find((d) => d.value === String(f.first))?.label ?? `${f.first} days`}`]);
  if (f.last) chips.push(["last", `Last seen: ${DAYS.find((d) => d.value === String(f.last))?.label ?? `${f.last} days`}`]);
  if (q) chips.push(["q", `Search: ${q}`]);
  const facetOn = sev.length + f.cat.length + f.val.length + f.lob.length + f.owner.length + f.engine.length + f.surface.length + f.epss.length + (statusParam ? 1 : 0);
  const clearAll = () => { const n = new URLSearchParams(); if (sp.get("group")) n.set("group", sp.get("group")!); setSp(n, { replace: true }); setSel([]); };

  const toolbar = (
    <div className="ea-toolbar">
      <SearchInput value={q} onChange={(v) => set("q", v || null)} placeholder="Search, or cve:CVE-2024 port:443 priority>=80 epss>=0.1" style={{ width: 320 }} />
      <FilterChip label="Severity" options={SEVS.map((s) => ({ value: s, label: cap(s), count: base.filter((r) => r.severity === s).length }))} selected={sev} onChange={(v) => set("sev", v.join(",") || null)} />
      <FilterChip label="Status" options={ALL_STATES.map((s) => ({ value: s, label: TRIAGE_LABEL[s], count: rows.filter((r) => r.status === s).length }))} selected={status} onChange={(v) => set("status", v.length ? v.join(",") : ALL_STATES.join(","))} />
      <FilterChip label="Category" options={CATEGORIES.map((c) => ({ value: c, label: c }))} selected={f.cat} onChange={(v) => set("cat", v.join(",") || null)} />
      <FilterChip label="Source" searchable options={opts(rows.flatMap((r) => r.engines))} selected={f.engine} onChange={(v) => set("engine", v.join(",") || null)} />
      <FilterChip label="EPSS" options={EPSS_BANDS} selected={f.epss} onChange={(v) => set("epss", v.join(",") || null)} />
      <FilterChip label="LOB" options={opts(rows.map((r) => r._lob ?? ""), lobName)} selected={f.lob} onChange={(v) => set("lob", v.join(",") || null)} />
      <FilterChip label="Owner" searchable options={opts(rows.map((r) => r.owner ?? ""), personName)} selected={f.owner} onChange={(v) => set("owner", v.join(",") || null)} />
      <FilterChip label="Validation" options={(["validated", "likely", "unvalidated", "false-positive"] as Validation[]).map((v) => ({ value: v, label: VALIDATION_LABEL[v] }))} selected={f.val} onChange={(v) => set("val", v.join(",") || null)} />
      <FilterChip label="Surface" options={[{ value: "external", label: "External" }, { value: "internal", label: "Internal" }]} selected={f.surface} onChange={(v) => set("surface", v.join(",") || null)} />
      <EaMenu button="btn" icon="filter" label="More" width={250} items={[
        { label: f.ev === "active" ? "Measured only (on)" : "Measured by our scanners only", onClick: () => set("ev", f.ev === "active" ? null : "active") },
        { label: f.ev === "passive" ? "Passive only (on)" : "Passive (third-party) only", onClick: () => set("ev", f.ev === "passive" ? null : "passive") },
        { sep: true, label: "" },
        { label: "Has a CVE", onClick: () => set("cve", f.cve === "only" ? null : "only") },
        { label: "No CVE (configuration, crypto, end of life)", onClick: () => set("cve", f.cve === "none" ? null : "none") },
        { label: "CVSS 9 or higher", onClick: () => set("cvss", f.cvss === 9 ? null : "9") },
        { label: "CVSS 7 or higher", onClick: () => set("cvss", f.cvss === 7 ? null : "7") },
        { sep: true, label: "" },
        ...DAYS.map((d) => ({ label: `First seen: ${d.label.toLowerCase()}`, onClick: () => set("first", String(f.first) === d.value ? null : d.value) })),
        ...DAYS.slice(0, 2).map((d) => ({ label: `Last seen: ${d.label.toLowerCase()}`, onClick: () => set("last", String(f.last) === d.value ? null : d.value) })),
        { sep: true, label: "" },
        { label: f.telco ? "Telecom planes (on)" : "Telecom planes only", onClick: () => set("telco", f.telco ? null : "1") },
        { label: f.overdue ? "Past due (on)" : "Past due only", onClick: () => set("overdue", f.overdue ? null : "1") },
      ]} />
      <input className="input sm" style={{ width: 150 }} placeholder="Asset, host or ASN" defaultValue={f.asset} key={`a-${f.asset}`} onKeyDown={(e) => { if (e.key === "Enter") set("asset", (e.target as HTMLInputElement).value.trim() || null); }} onBlur={(e) => { const v = e.target.value.trim(); if (v !== f.asset) set("asset", v || null); }} aria-label="Filter by asset" />
      <input className="input sm" style={{ width: 76 }} placeholder="Port" inputMode="numeric" defaultValue={f.port} key={`p-${f.port}`} onKeyDown={(e) => { if (e.key === "Enter") set("port", (e.target as HTMLInputElement).value.replace(/\D/g, "") || null); }} onBlur={(e) => { const v = e.target.value.replace(/\D/g, ""); if (v !== f.port) set("port", v || null); }} aria-label="Filter by port" />
      <button className={`fchip ${f.kev ? "active" : ""}`} onClick={() => set("kev", f.kev ? null : "1")}>KEV</button>
    </div>
  );
  const capped = ea.mode === "remote" && ea.findings.length >= 10000;
  return (
    <>
      <RkKpis active={kpiActive} onPick={pickKpi} items={[
        { key: "crit", label: "Critical open", value: kpi.crit, tone: "var(--crit)", sub: <Delta n={kpi.critNew} label="new in 7 days" /> },
        { key: "high", label: "High open", value: kpi.high, tone: "var(--high)", sub: <Delta n={kpi.highNew} label="new in 7 days" /> },
        { key: "kev", label: "Known exploited", value: kpi.kev, tone: "var(--crit)", icon: "zap", sub: <Delta n={kpi.kevNew} label="new in 7 days" />, title: "Open findings listed in CISA's Known Exploited Vulnerabilities catalog" },
        { key: "new", label: "New this week", value: kpi.fresh, tone: "var(--info)", sub: `of ${fmtN(kpi.open)} open` },
        { key: "fixed", label: "Fixed this week", value: kpi.fixed, tone: "var(--low)", sub: "closed by a re-scan or by hand" },
        { key: "age", label: "Mean age (open)", value: `${kpi.age}d`, tone: "var(--ink-4)", sub: `${fmtN(kpi.old)} older than 90 days`, title: "Average days since first seen, over open findings" },
      ]} />
      {capped && <div className="callout warn small"><Icon name="info" size={14} /> The server returned its first 10,000 findings; counts here cover those. Narrow by status or severity to see the rest.</div>}
      <div className="ea-rk-bar">
        <Seg size="sm" value={group} onChange={(g) => set("group", g === "list" ? null : g)} options={[{ value: "list", label: "List" }, { value: "issue", label: "By issue" }, { value: "asset", label: "By asset" }]} />
        {chips.map(([k, l]) => <ChipX key={k} label={l} onClear={() => set(k, null)} />)}
        {(chips.length > 0 || facetOn > 0) && <button className="btn sm ghost" onClick={clearAll}>Clear all</button>}
        <span className="spacer" />
        {fC?.error && <span className="ea-pill bad" title={fC.error}>Load failed</span>}
      </div>
      {sel.length > 0 && group === "list" && (
        <div className="ea-bulk">
          <span className="strong">{sel.length} selected</span>
          <EaMenu button="btn" label="Set status" icon="checkSquare" items={ALL_STATES.map((s) => ({ label: `${TRIAGE_LABEL[s]}…`, disabled: busy, onClick: () => setTriage(s) }))} />
          <button className="btn sm" disabled={busy} onClick={() => setTriage("remark")}><Icon name="message" size={13} />Add remark</button>
          <button className="btn sm" disabled={busy} onClick={() => void run(validateFindings(selRows))}><Icon name="refresh" size={13} />Re-test</button>
          <EaMenu button="btn" label="Ticket" icon="ticket" items={[
            { label: "Create Jira issues", disabled: busy, onClick: () => void run(createTickets(selRows.map((x) => ({ refKind: "finding", refId: x.id, title: x.name, severity: x.severity, owner: x.owner })), "jira")) },
            { label: "Create ServiceNow incidents", disabled: busy, onClick: () => void run(createTickets(selRows.map((x) => ({ refKind: "finding", refId: x.id, title: x.name, severity: x.severity, owner: x.owner })), "servicenow")) },
          ]} />
          <button className="btn sm" disabled={busy} onClick={() => void run(pushToVm(selRows, ea.hostById, ea.lobOf))}><Icon name="upload" size={13} />Push to Vulnerabilities</button>
          <span className="spacer" />
          <button className="btn sm ghost" onClick={() => setSel([])}>Clear</button>
        </div>
      )}
      {group === "list" && (
        <DataTable rows={shown} columns={columns} rowKey={(x) => x.id} onRowClick={(x) => openFinding(x.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={50} toolbar={toolbar} initialSort={{ key: "p", dir: "desc" }} maxHeight="calc(100vh - 400px)"
          empty={<div className="ea-empty-sm">{ea.findings.length ? "No exposure matches these filters." : emptyNote({ loading: fC?.loading, error: fC?.error }, "No exposures found yet. They appear after the first scan.")}</div>}
          footerExtra={<><span className="xs muted">{fmtN(shown.length)} of {fmtN(ea.findings.length)}</span><CopyMenu what="exposures" rows={() => shown.map((x) => ({ ...findingRow(x, x._h, ea.targetById.get(x._h?.targetId ?? "")), priority: x._p.score, validation: x._val, evidence: x.verdict, owner: x.owner ?? "", due: x.dueAt ?? "", remark: x.remark ?? "", ticket: x.ticketId ?? "" }))} /></>} />
      )}
      {group === "issue" && <ByIssue rows={shown} toolbar={toolbar} loading={!!fC?.loading} error={fC?.error} onPick={(vid) => setMany({ group: null, vid })} />}
      {group === "asset" && <ByAsset rows={shown} toolbar={toolbar} loading={!!fC?.loading} error={fC?.error} onPick={(ip) => setMany({ group: null, asset: ip })} />}
      {triage && (
        <TriageModal<Triage> title={triage === "remark" ? `Add a remark to ${sel.length} exposure(s)` : `Set ${sel.length} exposure(s) to ${TRIAGE_LABEL[triage].toLowerCase()}`}
          states={triage === "remark" ? [] : TRIAGE_STATES} initial={triage === "remark" ? "open" : triage} need={(s) => triage === "remark" || needsRemark(s)}
          hint="Stored with each finding and shown in the audit trail. A risk-accepted finding is never auto-closed or auto-reopened by a scan."
          onSubmit={(s, remark) => run(triage === "remark" ? remarkOnly(remark) : setFindingStatus(sel, s, remark || undefined))} onClose={() => setTriage(null)} />
      )}
    </>
  );
}

type FRow = EaFinding & { _h?: { hostname?: string; id: string }; _lob?: string; _p: { score: number } };
/** One row per issue type (vulnerability id) across every asset it appears on. */
function ByIssue({ rows, toolbar, loading, error, onPick }: { rows: FRow[]; toolbar: ReactNode; loading: boolean; error?: string; onPick: (vid: string) => void }) {
  const groups = useMemo(() => {
    const m = new Map<string, FRow[]>();
    for (const r of rows) m.set(r.vulnId, [...(m.get(r.vulnId) ?? []), r]);
    return [...m.entries()].map(([vid, fs]) => {
      const top = fs.reduce((a, b) => (SEV_RANK[b.severity] > SEV_RANK[a.severity] ? b : a));
      return { vid, fs, top, assets: new Set(fs.map((x) => x.ip)).size, open: fs.filter(isOpen).length, kev: fs.some((x) => x.kev), cvss: Math.max(...fs.map((x) => x.cvss)), epss: Math.max(...fs.map((x) => x.epss)),
        p: Math.max(...fs.map((x) => x._p.score)), first: fs.map((x) => x.firstSeen).sort()[0], last: fs.map((x) => x.lastSeen).sort().reverse()[0], lobs: new Set(fs.map((x) => x._lob).filter(Boolean)).size };
    });
  }, [rows]);
  type G = (typeof groups)[number];
  const cols: Column<G>[] = [
    { key: "p", header: "Priority", width: 76, sort: (g) => g.p, render: (g) => <PriorityPill v={g.p} /> },
    { key: "sev", header: "Severity", width: 100, sort: (g) => SEV_RANK[g.top.severity] * 100 + g.cvss, render: (g) => <Sev s={g.top.severity} /> },
    { key: "n", header: "Issue", sort: (g) => g.top.name, render: (g) => <Cell sub={<>{g.vid} · {g.top.category}</>} title={g.top.remediation}>{g.top.name}</Cell> },
    { key: "exp", header: "Exploitability", sort: (g) => (g.kev ? 100 : 0) + g.epss * 50 + g.cvss, render: (g) => <span className="row" style={{ gap: 6 }}>{g.kev && <Kev />}<Cvss v={g.cvss} /><Epss v={g.epss} /></span> },
    { key: "a", header: "Assets", align: "right", sort: (g) => g.assets, render: (g) => <span className="mono">{fmtN(g.assets)}</span> },
    { key: "o", header: "Open", align: "right", sort: (g) => g.open, render: (g) => <span className="mono">{fmtN(g.open)}<span className="faint"> / {fmtN(g.fs.length)}</span></span> },
    { key: "l", header: "LOBs", align: "right", sort: (g) => g.lobs, render: (g) => <span className="mono small">{g.lobs || "—"}</span> },
    { key: "f", header: "First seen", sort: (g) => g.first, render: (g) => <Ago iso={g.first} /> },
    { key: "s", header: "Last seen", sort: (g) => g.last, render: (g) => <Ago iso={g.last} /> },
    { key: "x", header: "", width: 44, render: (g) => <EaMenu items={[{ label: "Show affected assets", icon: "list", onClick: () => onPick(g.vid) }, { label: "Open a sample finding", icon: "eye", onClick: () => openFinding(g.top.id) }]} /> },
  ];
  return <DataTable rows={groups} columns={cols} rowKey={(g) => g.vid} onRowClick={(g) => onPick(g.vid)} pageSize={50} toolbar={toolbar} initialSort={{ key: "p", dir: "desc" }} maxHeight="calc(100vh - 400px)"
    empty={<div className="ea-empty-sm">{loading || error ? emptyNote({ loading, error }, "") : "No exposure matches these filters."}</div>}
    footerExtra={<><span className="xs muted">{fmtN(groups.length)} issue types</span><CopyMenu what="issue types" rows={() => groups.map((g) => ({ vuln_id: g.vid, name: g.top.name, severity: g.top.severity, kev: g.kev, cvss: g.cvss, epss: g.epss, assets: g.assets, open: g.open, findings: g.fs.length, first_seen: g.first, last_seen: g.last, remediation: g.top.remediation }))} /></>} />;
}
/** One row per asset with its exposure mix. */
function ByAsset({ rows, toolbar, loading, error, onPick }: { rows: FRow[]; toolbar: ReactNode; loading: boolean; error?: string; onPick: (ip: string) => void }) {
  const groups = useMemo(() => {
    const m = new Map<string, FRow[]>();
    for (const r of rows) m.set(r.ip, [...(m.get(r.ip) ?? []), r]);
    return [...m.entries()].map(([ip, fs]) => {
      const top = fs.reduce((a, b) => (SEV_RANK[b.severity] > SEV_RANK[a.severity] ? b : a));
      return { ip, fs, top, host: fs[0]._h, lob: fs[0]._lob, kev: fs.filter((x) => x.kev).length, ports: new Set(fs.map((x) => x.port).filter(Boolean)).size, p: Math.max(...fs.map((x) => x._p.score)), last: fs.map((x) => x.lastSeen).sort().reverse()[0] };
    });
  }, [rows]);
  type G = (typeof groups)[number];
  const cols: Column<G>[] = [
    { key: "p", header: "Priority", width: 76, sort: (g) => g.p, render: (g) => <PriorityPill v={g.p} /> },
    { key: "a", header: "Asset", sort: (g) => g.ip, render: (g) => <Cell mono sub={g.host?.hostname}>{g.ip}</Cell> },
    { key: "sev", header: "Worst", width: 100, sort: (g) => SEV_RANK[g.top.severity], render: (g) => <Sev s={g.top.severity} /> },
    { key: "mix", header: "Exposures", sort: (g) => g.fs.length, render: (g) => <span className="row" style={{ gap: 8 }}><span style={{ width: 90, display: "inline-block" }}><SevStack counts={sevCounts(g.fs)} /></span><span className="mono small">{fmtN(g.fs.length)}</span></span> },
    { key: "k", header: "KEV", align: "right", sort: (g) => g.kev, render: (g) => (g.kev ? <span className="mono" style={{ color: "var(--crit)" }}>{g.kev}</span> : <span className="faint">—</span>) },
    { key: "pt", header: "Ports", align: "right", sort: (g) => g.ports, render: (g) => <span className="mono small">{g.ports || "—"}</span> },
    { key: "lob", header: "LOB", sort: (g) => lobName(g.lob), render: (g) => <LobTag id={g.lob} /> },
    { key: "s", header: "Last seen", sort: (g) => g.last, render: (g) => <Ago iso={g.last} /> },
    { key: "x", header: "", width: 44, render: (g) => <EaMenu items={[{ label: "Show its exposures", icon: "list", onClick: () => onPick(g.ip) }, ...(g.host ? [{ label: "Open asset", icon: "server", onClick: () => openEntity("ip", g.host!.id) }] : [])]} /> },
  ];
  return <DataTable rows={groups} columns={cols} rowKey={(g) => g.ip} onRowClick={(g) => onPick(g.ip)} pageSize={50} toolbar={toolbar} initialSort={{ key: "p", dir: "desc" }} maxHeight="calc(100vh - 400px)"
    empty={<div className="ea-empty-sm">{loading || error ? emptyNote({ loading, error }, "") : "No exposure matches these filters."}</div>}
    footerExtra={<><span className="xs muted">{fmtN(groups.length)} assets</span><CopyMenu what="assets" rows={() => groups.map((g) => ({ ip: g.ip, hostname: g.host?.hostname ?? "", lob: lobName(g.lob), worst: g.top.severity, exposures: g.fs.length, kev: g.kev, ports: g.ports, priority: g.p, last_seen: g.last }))} /></>} />;
}

/* ---------------------------------------------------------------- remediation plan: one row per fix */
function Plan() {
  const ea = useEa();
  const toast = useToast();
  const ov = overlaySlice.use();
  const plan = remediationSlice.use();
  const [sel, setSel] = useState<string[]>([]);
  const groups = useMemo(() => {
    const m = new Map<string, EaFinding[]>();
    for (const f of ea.findings.filter(isOpen)) { const k = remediationSig(f); m.set(k, [...(m.get(k) ?? []), f]); }
    return [...m.entries()].map(([sig, fs]) => {
      const top = fs.reduce((a, b) => (SEV_RANK[b.severity] > SEV_RANK[a.severity] ? b : a));
      const pr = fs.map((f) => findingPriority({ ...f, validation: validationOf(ov, f).v }, ea.hostById.get(f.hostId)).score);
      const item = plan[sig];
      return { sig, fs, top, name: top.name.replace(/\s*\(\d+\)$/, ""), maxP: Math.max(...pr), sumP: pr.reduce((a, b) => a + b, 0), hosts: new Set(fs.map((f) => f.hostId)).size, kev: fs.some((f) => f.kev), item, lobs: [...new Set(fs.map((f) => ea.lobOf(ea.hostById.get(f.hostId))).filter(Boolean))] as string[] };
    }).sort((a, b) => b.maxP - a.maxP || b.sumP - a.sumP);
  }, [ea.findings, ea.hostById, ov, plan]); // eslint-disable-line react-hooks/exhaustive-deps
  type G = (typeof groups)[number];
  const upd = (sig: string, c: Partial<RemediationItem>) => remediationSlice.set((p) => ({ ...p, [sig]: { ...({ sig, owner: "", status: "open", note: "" } as RemediationItem), ...p[sig], ...c, updatedAt: new Date().toISOString() } }));
  const done = groups.filter((g) => g.item?.status === "done").length;
  const columns: Column<G>[] = [
    { key: "p", header: "Priority", render: (g) => <PriorityPill v={g.maxP} />, sort: (g) => g.maxP, width: 76 },
    { key: "n", header: "Fix", render: (g) => <Cell sub={<>{g.sig} · {g.fs.length} exposure{g.fs.length === 1 ? "" : "s"} on {g.hosts} host{g.hosts === 1 ? "" : "s"}</>}>{g.name}</Cell>, sort: (g) => g.name },
    { key: "s", header: "Severity", render: (g) => <span className="row" style={{ gap: 6 }}><Sev s={g.top.severity} />{g.kev && <Kev />}</span>, sort: (g) => SEV_RANK[g.top.severity] },
    { key: "mix", header: "Affected", render: (g) => <span style={{ width: 80, display: "inline-block" }}><SevStack counts={sevCounts(g.fs)} /></span>, sort: (g) => g.fs.length },
    { key: "lob", header: "LOBs", render: (g) => <span className="row" style={{ gap: 4 }}>{g.lobs.slice(0, 2).map((l) => <LobTag key={l} id={l} />)}{g.lobs.length > 2 && <span className="xs muted">+{g.lobs.length - 2}</span>}</span> },
    { key: "o", header: "Owner", render: (g) => <span onClick={(e) => e.stopPropagation()}><ESelect size="sm" value={g.item?.owner ?? ""} placeholder="Unassigned" onChange={(v) => upd(g.sig, { owner: v })} options={peopleList().map(([n, e]) => ({ value: e, label: n }))} /></span>, sort: (g) => g.item?.owner ?? "" },
    { key: "st", header: "Plan status", render: (g) => <span onClick={(e) => e.stopPropagation()}><ESelect size="sm" value={g.item?.status ?? "open"} onChange={(v) => upd(g.sig, { status: v as RemediationItem["status"] })} options={[{ value: "open", label: "To do" }, { value: "in-progress", label: "In progress" }, { value: "done", label: "Done (awaiting re-scan)" }]} /></span>, sort: (g) => g.item?.status ?? "open" },
    { key: "d", header: "Target date", render: (g) => <span onClick={(e) => e.stopPropagation()}><input type="date" className="input sm" style={{ width: 140 }} value={g.item?.dueAt ? dateOnly(g.item.dueAt) : ""} onChange={(e) => upd(g.sig, { dueAt: e.target.value ? new Date(e.target.value).toISOString() : undefined })} /></span>, sort: (g) => g.item?.dueAt ?? "9" },
  ];
  return (
    <>
      <Card pad>
        <div className="row" style={{ gap: 18, flexWrap: "wrap" }}>
          <div className="col" style={{ gap: 2 }}><span className="ea-big">{groups.length}</span><span className="xs muted">distinct fixes cover {fmtN(ea.findings.filter(isOpen).length)} open exposures</span></div>
          <div className="col" style={{ gap: 2 }}><span className="ea-big">{groups.filter((g) => g.kev).length}</span><span className="xs muted">fixes remove a KEV</span></div>
          <div className="col" style={{ gap: 2 }}><span className="ea-big">{done}</span><span className="xs muted">marked done, waiting for the re-scan to confirm</span></div>
          <span className="grow" />
          <div className="small muted" style={{ maxWidth: 420 }}>Each row is one change (patch, config, DNS clean-up) that closes every listed exposure. The next scan that no longer sees an exposure closes it automatically.</div>
        </div>
      </Card>
      {sel.length > 0 && (
        <div className="ea-bulk">
          <span className="strong">{sel.length} fix(es) selected</span>
          <button className="btn sm" onClick={async () => { const fs = groups.filter((g) => sel.includes(g.sig)).flatMap((g) => g.fs); const r = await createTickets(groups.filter((g) => sel.includes(g.sig)).map((g) => ({ refKind: "finding", refId: g.top.id, title: `${g.name} (${g.fs.length} exposures)`, severity: g.top.severity, owner: g.item?.owner || g.top.owner })), "jira"); toast(r.message, r.ok ? "check" : "alert"); void fs; }}><Icon name="ticket" size={13} />One Jira issue per fix</button>
          <button className="btn sm" onClick={() => { sel.forEach((s) => upd(s, { status: "in-progress" })); toast(`${sel.length} fix(es) in progress`); setSel([]); }}>Start</button>
          <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button>
        </div>
      )}
      <DataTable rows={groups} columns={columns} rowKey={(g) => g.sig} onRowClick={(g) => openFinding(g.top.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={40} initialSort={{ key: "p", dir: "desc" }} empty={<div className="ea-empty-sm">Nothing to fix.</div>}
        footerExtra={<CopyMenu what="fixes" rows={() => groups.map((g) => ({ fix: g.name, signature: g.sig, severity: g.top.severity, kev: g.kev, exposures: g.fs.length, hosts: g.hosts, priority: g.maxP, owner: g.item?.owner ?? "", status: g.item?.status ?? "open", target_date: g.item?.dueAt ?? "", remediation: g.top.remediation }))} />} />
    </>
  );
}

/* ---------------------------------------------------------------- takeovers (dangling DNS) */
const TO_STATES: EaTakeover["state"][] = ["open", "acknowledged", "resolved", "ignored"];
function Takeovers() {
  const ea = useEa();
  const toast = useToast();
  const tC = ea.colls.takeovers;
  const [state, setState] = useState<string[]>(["open", "acknowledged"]);
  const [fp, setFp] = useState<string[]>([]);
  const [svc, setSvc] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const rows = ea.takeovers.filter((t) => state.includes(t.state) && (!fp.length || fp.includes(t.fingerprint)) && (!svc.length || svc.includes(t.service))
    && (!q || `${t.host} ${t.cname} ${t.service}`.toLowerCase().includes(q.toLowerCase())));
  const open = ea.takeovers.filter((t) => t.state === "open");
  const run = async (p: Promise<{ ok: boolean; message: string }>) => { setBusy(true); try { const r = await p; toast(r.message, r.ok ? "check" : "alert"); return r.ok; } finally { setBusy(false); } };
  const bulk = async (st: EaTakeover["state"]) => {
    setBusy(true);
    let done = 0; let err = "";
    for (const id of sel) { const r = await setTakeoverState(id, st); if (r.ok) done++; else err = r.message; }
    setBusy(false);
    toast(err ? `${done} updated, then: ${err}` : `${done} candidate(s) ${st}`, err ? "alert" : "check");
    if (!err) setSel([]);
  };
  const ticketOf = (t: EaTakeover) => ea.tickets.find((x) => x.refKind === "takeover" && x.refId === t.id);
  const columns: Column<EaTakeover>[] = [
    { key: "h", header: "Sub-domain", render: (t) => <Cell sub={`CNAME → ${t.cname}`}>{t.host}</Cell>, sort: (t) => t.host },
    { key: "svc", header: "Service", render: (t) => <span className="small">{t.service}</span>, sort: (t) => t.service },
    { key: "fp", header: "Fingerprint", render: (t) => <span className={`ea-pill ${t.fingerprint === "confirmed" ? "bad" : t.fingerprint === "likely" ? "demo" : ""}`}>{t.fingerprint === "dns-only" ? "DNS only" : cap(t.fingerprint)}</span>, sort: (t) => ["dns-only", "likely", "confirmed"].indexOf(t.fingerprint) },
    { key: "sev", header: "Severity", render: (t) => <Sev s={t.severity} />, sort: (t) => SEV_RANK[t.severity] },
    { key: "ev", header: "Evidence", render: (t) => <span className="small muted ellipsis" title={t.evidence} style={{ maxWidth: 340, display: "inline-block" }}>{t.evidence}</span> },
    { key: "st", header: "State", render: (t) => <span className={`ea-pill ${t.state === "open" ? "bad" : t.state === "acknowledged" ? "info" : t.state === "resolved" ? "live" : ""}`}>{cap(t.state)}</span>, sort: (t) => t.state },
    { key: "tk", header: "Ticket", render: (t) => { const k = ticketOf(t); return k ? (k.url ? <a className="tag mono" href={k.url} target="_blank" rel="noreferrer noopener" onClick={(e) => e.stopPropagation()}>{k.key}</a> : <span className="tag mono">{k.key}</span>) : null; } },
    { key: "first", header: "First seen", render: (t) => <Ago iso={t.firstSeen} />, sort: (t) => t.firstSeen },
    { key: "last", header: "Last seen", render: (t) => <Ago iso={t.lastSeen} />, sort: (t) => t.lastSeen },
    { key: "a", header: "", width: 44, render: (t) => <EaMenu items={[
      { label: "Acknowledge", icon: "check", disabled: busy || t.state === "acknowledged", onClick: () => void run(setTakeoverState(t.id, "acknowledged")) },
      { label: "Resolved (CNAME removed)", icon: "checkCircle", disabled: busy || t.state === "resolved", onClick: () => void run(setTakeoverState(t.id, "resolved")) },
      { label: "Ignore (false positive)", icon: "x", disabled: busy || t.state === "ignored", onClick: () => void run(setTakeoverState(t.id, "ignored")) },
      { label: "Reopen", icon: "refresh", disabled: busy || t.state === "open", onClick: () => void run(setTakeoverState(t.id, "open")) },
      { sep: true, label: "" },
      { label: "Create Jira issue", icon: "ticket", disabled: busy || !!ticketOf(t), onClick: () => void run(createTickets([{ refKind: "takeover", refId: t.id, title: `Dangling CNAME ${t.host} → ${t.service}`, severity: t.severity }], "jira")) },
      { label: "Create ServiceNow incident", icon: "ticket", disabled: busy || !!ticketOf(t), onClick: () => void run(createTickets([{ refKind: "takeover", refId: t.id, title: `Dangling CNAME ${t.host} → ${t.service}`, severity: t.severity }], "servicenow")) },
      { label: "Open sub-domain", icon: "link", onClick: () => { const s = ea.subdomains.find((x) => x.host === t.host); if (s) openEntity("subdomain", s.id); else toast("This sub-domain is not in the inventory", "alert"); } },
    ]} /> },
  ];
  const fpActive = fp.length === 1 ? [fp[0]] : [];
  return (
    <>
      <RkKpis active={[...fpActive, state.length === 1 ? `st-${state[0]}` : ""]} onPick={(k) => {
        if (k === "confirmed" || k === "likely") { setFp(fp.length === 1 && fp[0] === k ? [] : [k]); setState(["open"]); }
        else if (k === "high") { setFp([]); setState(["open"]); setQ(""); }
        else if (k.startsWith("st-")) { const s = k.slice(3); setState(state.length === 1 && state[0] === s ? ["open", "acknowledged"] : [s]); setFp([]); }
        setSel([]);
      }} items={[
        { key: "st-open", label: "Open candidates", value: open.length, tone: open.length ? "var(--high)" : "var(--low)" },
        { key: "confirmed", label: "Confirmed", value: open.filter((t) => t.fingerprint === "confirmed").length, tone: "var(--crit)", sub: "unclaimed resource page seen" },
        { key: "likely", label: "Likely", value: open.filter((t) => t.fingerprint === "likely").length, tone: "var(--med)", sub: "target does not resolve" },
        { key: "high", label: "High severity", value: open.filter((t) => SEV_RANK[t.severity] >= SEV_RANK.high).length, tone: "var(--crit)" },
        { key: "st-resolved", label: "Resolved", value: ea.takeovers.filter((t) => t.state === "resolved").length, tone: "var(--low)" },
      ]} />
      <div className="callout info small"><Icon name="info" size={14} /> A takeover candidate is a CNAME that points at a third-party service where the target resource is missing. <b>Confirmed</b> means the provider's unclaimed-resource page was seen; <b>likely</b> means the target does not resolve; <b>DNS only</b> means the CNAME exists but nothing was probed.</div>
      {sel.length > 0 && (
        <div className="ea-bulk"><span className="strong">{sel.length} selected</span>
          {TO_STATES.map((s) => <button key={s} className="btn sm" disabled={busy} onClick={() => void bulk(s)}>{s === "open" ? "Reopen" : s === "acknowledged" ? "Acknowledge" : s === "resolved" ? "Resolved" : "Ignore"}</button>)}
          <button className="btn sm" disabled={busy} onClick={() => void run(createTickets(ea.takeovers.filter((t) => sel.includes(t.id) && !ticketOf(t)).map((t) => ({ refKind: "takeover" as const, refId: t.id, title: `Dangling CNAME ${t.host} → ${t.service}`, severity: t.severity })), "jira"))}><Icon name="ticket" size={13} />Jira issues</button>
          <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button></div>
      )}
      <DataTable rows={rows} columns={columns} rowKey={(t) => t.id} pageSize={40} initialSort={{ key: "fp", dir: "desc" }} selectable selected={sel} onSelectedChange={setSel}
        onRowClick={(t) => { const s = ea.subdomains.find((x) => x.host === t.host); if (s) openEntity("subdomain", s.id); }}
        toolbar={<div className="ea-toolbar">
          <SearchInput value={q} onChange={(v) => { setQ(v); setSel([]); }} placeholder="Sub-domain, CNAME or service" />
          <FilterChip label="State" options={TO_STATES.map((s) => ({ value: s, label: cap(s), count: ea.takeovers.filter((t) => t.state === s).length }))} selected={state} onChange={(v) => { setState(v); setSel([]); }} />
          <FilterChip label="Fingerprint" options={[{ value: "confirmed", label: "Confirmed" }, { value: "likely", label: "Likely" }, { value: "dns-only", label: "DNS only" }]} selected={fp} onChange={(v) => { setFp(v); setSel([]); }} />
          <FilterChip label="Service" searchable options={[...new Set(ea.takeovers.map((t) => t.service))].filter(Boolean).sort().map((s) => ({ value: s, label: s, count: ea.takeovers.filter((t) => t.service === s).length }))} selected={svc} onChange={(v) => { setSvc(v); setSel([]); }} />
          {(q || fp.length > 0 || svc.length > 0) && <button className="btn sm ghost" onClick={() => { setQ(""); setFp([]); setSvc([]); }}>Clear</button>}
        </div>}
        footerExtra={<CopyMenu what="takeover candidates" rows={() => rows.map((t) => ({ host: t.host, cname: t.cname, service: t.service, fingerprint: t.fingerprint, confidence: t.confidence, severity: t.severity, state: t.state, evidence: t.evidence, first_seen: t.firstSeen, last_seen: t.lastSeen }))} />}
        empty={<div className="ea-empty-sm">{ea.takeovers.length ? "No takeover candidate matches these filters." : emptyNote({ loading: tC?.loading, error: tC?.error }, "No takeover candidates. Scan a domain seed with sub-domain discovery to check for dangling CNAMEs.")}</div>} />
    </>
  );
}

/* ---------------------------------------------------------------- telecom planes */
function Telecom() {
  const ea = useEa();
  const planes = [...new Set(TELCO.map((t) => t.plane))];
  const ext = new Set(ea.hosts.filter((h) => h.surface === "external").map((h) => h.id));
  const exposed = ea.ports.filter((p) => p.state === "open" && ext.has(p.hostId)).map((p) => ({ p, t: telcoClassify(p.port, p.proto, p.service, p.product, p.title) })).filter((x) => x.t);
  return (
    <>
      <div className="callout info small"><Icon name="wifi" size={14} /> Signalling (SS7/SIGTRAN, Diameter), mobile-core (GTP, PFCP), RAN backhaul, voice, AAA and network-element management must answer only partners and the OAM network. Every listener here answered from the internet.</div>
      <div className="ea-planes">
        {planes.map((pl) => {
          const rules = TELCO.filter((t) => t.plane === pl);
          const hits = exposed.filter((x) => x.t!.plane === pl);
          return (
            <Card key={pl} className={hits.length ? "ea-planecard bad" : "ea-planecard"} title={<span className="row" style={{ gap: 8 }}>{pl}{hits.length ? <span className="ea-pill bad">{hits.length} exposed</span> : <span className="ea-pill live">Clean</span>}</span>} sub={rules.map((r) => r.short).join(" · ")}>
              {hits.length ? (
                <div className="ea-list">{hits.map(({ p, t }) => {
                  const f = ea.findings.find((x) => x.hostId === p.hostId && x.port === p.port && x.telco && isOpen(x));
                  return (
                    <button key={p.id} className="ea-li" onClick={() => (f ? openFinding(f.id) : openEntity("service", p.id))}>
                      <span className="mono small" style={{ width: 170 }}>{p.ip}:{p.port}/{p.proto}</span>
                      <span className="small grow ellipsis" style={{ textAlign: "left" }}>{t!.short} · {p.product || p.service}</span>
                      <Sev s={t!.severity} />
                    </button>
                  );
                })}</div>
              ) : <div className="small muted">{rules[0].guidance}</div>}
            </Card>
          );
        })}
      </div>
    </>
  );
}
