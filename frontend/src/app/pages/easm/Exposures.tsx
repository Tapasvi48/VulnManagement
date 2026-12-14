import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, Tabs, FilterChip, SearchInput, Card, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { people as peopleList, personName } from "../../data/core";
import {
  isOpen, findingPriority, daysLeft, lobName, remediationSlice, remediationSig, TELCO, CATEGORIES, SEV_RANK, telcoClassify, dateOnly,
  type EaFinding, type EaSev, type Triage, type Validation, type EaTakeover, type RemediationItem,
} from "../../data/easm";
import { EaFrame } from "./frame";
import {
  Sev, Kev, Cvss, Epss, TriagePill, ValidationPill, PriorityPill, SevCounters, LobTag, Cell, CopyMenu, EaMenu, ChipX, agoShort, dateShort, fmtN, cap, sevCounts, SevStack,
  openFinding, openEntity, findingRow, VALIDATION_LABEL, TRIAGE_LABEL, ESelect,
} from "./common";
import { RemarkModal } from "./drawers";
import { useEa, emptyNote } from "./store";
import { matchQuery } from "./Assets";
import { setFindingStatus, setTakeoverState, overlaySlice, validationOf, validateFindings, createTickets, pushToVm } from "./actions";

type Tab = "all" | "plan" | "takeover" | "telecom";
const csvSplit = (v: string | null) => (v ? v.split(",").filter(Boolean) : []);

export function ExposuresPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (["all", "plan", "takeover", "telecom"].includes(sp.get("tab") ?? "") ? sp.get("tab") : "all") as Tab;
  const ea = useEa();
  const openN = ea.findings.filter(isOpen).length;
  return (
    <EaFrame wide>
      <PageHeader title="Exposures" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Exposures" }]} />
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
    </EaFrame>
  );
}

function AllExposures() {
  const ea = useEa();
  const toast = useToast();
  const ov = overlaySlice.use();
  const [sp, setSp] = useSearchParams();
  const [sel, setSel] = useState<string[]>([]);
  const [remark, setRemark] = useState<Triage | null>(null);
  const q = sp.get("q") ?? "";
  const sev = csvSplit(sp.get("sev")) as EaSev[];
  const status = sp.get("status") ? csvSplit(sp.get("status")) : ["open", "in-progress"];
  const f = { cat: csvSplit(sp.get("cat")), val: csvSplit(sp.get("val")), lob: csvSplit(sp.get("lob")), owner: csvSplit(sp.get("owner")), engine: csvSplit(sp.get("engine")), kev: sp.get("kev") === "1", overdue: sp.get("overdue") === "1", telco: sp.get("telco") === "1", surface: csvSplit(sp.get("surface")) };
  const set = (k: string, v: string | null) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); setSel([]); };
  const rows = useMemo(() => ea.findings.map((x) => {
    const h = ea.hostById.get(x.hostId); const val = validationOf(ov, x).v;
    return { ...x, _h: h, _lob: ea.lobOf(h), _val: val, _p: findingPriority({ ...x, validation: val }, h) };
  }), [ea.findings, ea.hostById, ov, ea.lobOf]); // eslint-disable-line react-hooks/exhaustive-deps
  type R = (typeof rows)[number];
  const base = rows.filter((x) => status.includes(x.status)
    && (!f.cat.length || f.cat.includes(x.category)) && (!f.val.length || f.val.includes(x._val)) && (!f.lob.length || f.lob.includes(x._lob ?? "")) && (!f.owner.length || f.owner.includes(x.owner ?? ""))
    && (!f.engine.length || x.engines.some((e) => f.engine.includes(e))) && (!f.kev || x.kev) && (!f.telco || !!x.telco) && (!f.surface.length || f.surface.includes(x._h?.surface ?? "external"))
    && (!f.overdue || (!!x.dueAt && daysLeft(x.dueAt) < 0))
    && (!q || matchQuery(q, `${x.name} ${x.vulnId} ${x.ip} ${x._h?.hostname ?? ""} ${x.evidence.matched}`, { cve: x.vulnId, ip: x.ip, port: x.port, sev: x.severity, cvss: x.cvss, epss: x.epss, priority: x._p.score, owner: x.owner, lob: x._lob })));
  const shown = sev.length ? base.filter((x) => sev.includes(x.severity)) : base;
  const selRows = shown.filter((x) => sel.includes(x.id));
  const run = async (p: Promise<{ ok: boolean; message: string }> | { ok: boolean; message: string }) => { const r = await p; toast(r.message, r.ok ? "check" : "alert"); if (r.ok) setSel([]); };
  const opts = (vals: string[], label?: (v: string) => string) => [...new Set(vals)].filter(Boolean).sort().map((v) => ({ value: v, label: label ? label(v) : v, count: rows.filter((r) => status.includes(r.status)).length && undefined }));
  const columns: Column<R>[] = [
    { key: "p", header: "Priority", render: (x) => <PriorityPill v={x._p.score} title={x._p.factors.map((y) => `${y.points > 0 ? "+" : ""}${y.points} ${y.label}`).join("\n")} />, sort: (x) => x._p.score, width: 76 },
    { key: "sev", header: "Severity", render: (x) => <Sev s={x.severity} />, sort: (x) => SEV_RANK[x.severity] * 100 + x.cvss, width: 100 },
    { key: "name", header: "Exposure", render: (x) => <Cell sub={<>{x.vulnId} · {x.category}</>}>{x.name}</Cell>, sort: (x) => x.name },
    { key: "asset", header: "Asset", render: (x) => <Cell mono sub={x._h?.hostname}>{x.ip}{x.port ? `:${x.port}` : ""}</Cell>, sort: (x) => x.ip },
    { key: "exp", header: "Exploitability", render: (x) => <span className="row" style={{ gap: 6 }}>{x.kev && <Kev />}<Cvss v={x.cvss} /><Epss v={x.epss} /></span>, sort: (x) => (x.kev ? 100 : 0) + x.epss * 50 + x.cvss },
    { key: "val", header: "Validation", render: (x) => <ValidationPill v={x._val} />, sort: (x) => ["false-positive", "unvalidated", "likely", "validated"].indexOf(x._val) },
    { key: "status", header: "Status", render: (x) => <TriagePill s={x.status} />, sort: (x) => x.status },
    { key: "owner", header: "Owner", render: (x) => <span className="small ellipsis">{x.owner ? personName(x.owner) : "—"}</span>, sort: (x) => x.owner ?? "" },
    { key: "due", header: "Due", render: (x) => (x.dueAt && isOpen(x) ? <span className="small" style={{ color: daysLeft(x.dueAt) < 0 ? "var(--crit)" : undefined }}>{daysLeft(x.dueAt) < 0 ? `${-daysLeft(x.dueAt)}d late` : `${daysLeft(x.dueAt)}d`}</span> : <span className="faint">—</span>), sort: (x) => (x.dueAt ? daysLeft(x.dueAt) : 9999) },
    { key: "lob", header: "LOB", render: (x) => <LobTag id={x._lob} />, sort: (x) => lobName(x._lob), hidden: false },
    { key: "tk", header: "Ticket", render: (x) => (x.ticketId ? <span className="tag mono">{x.ticketId}</span> : x.pushedAt ? <span className="ea-pill info" title="Pushed to Vulnerabilities">VM</span> : null), sort: (x) => x.ticketId ?? "" },
    { key: "seen", header: "Last seen", render: (x) => <span className="small muted">{agoShort(x.lastSeen)}</span>, sort: (x) => x.lastSeen },
  ];
  const chips: [string, string][] = [];
  if (f.kev) chips.push(["kev", "KEV only"]);
  if (f.overdue) chips.push(["overdue", "Past due"]);
  if (f.telco) chips.push(["telco", "Telecom planes"]);
  if (q) chips.push(["q", `Search: ${q}`]);
  const toolbar = (
    <div className="ea-toolbar">
      <SearchInput value={q} onChange={(v) => set("q", v || null)} placeholder="Search, or cve:CVE-2024 port:443 priority>=80 epss>=0.1" style={{ width: 340 }} />
      <FilterChip label="Status" options={(["open", "in-progress", "accepted", "false-positive", "fixed"] as Triage[]).map((s) => ({ value: s, label: TRIAGE_LABEL[s], count: rows.filter((r) => r.status === s).length }))} selected={status} onChange={(v) => set("status", v.length ? v.join(",") : "open,in-progress,accepted,false-positive,fixed")} />
      <FilterChip label="Validation" options={(["validated", "likely", "unvalidated", "false-positive"] as Validation[]).map((v) => ({ value: v, label: VALIDATION_LABEL[v] }))} selected={f.val} onChange={(v) => set("val", v.join(",") || null)} />
      <FilterChip label="Category" options={CATEGORIES.map((c) => ({ value: c, label: c }))} selected={f.cat} onChange={(v) => set("cat", v.join(",") || null)} />
      <FilterChip label="LOB" options={opts(rows.map((r) => r._lob ?? ""), lobName)} selected={f.lob} onChange={(v) => set("lob", v.join(",") || null)} />
      <FilterChip label="Owner" searchable options={opts(rows.map((r) => r.owner ?? ""), personName)} selected={f.owner} onChange={(v) => set("owner", v.join(",") || null)} />
      <FilterChip label="Engine" searchable options={opts(rows.flatMap((r) => r.engines))} selected={f.engine} onChange={(v) => set("engine", v.join(",") || null)} />
      <FilterChip label="Surface" options={[{ value: "external", label: "External" }, { value: "internal", label: "Internal" }]} selected={f.surface} onChange={(v) => set("surface", v.join(",") || null)} />
      <button className={`fchip ${f.kev ? "active" : ""}`} onClick={() => set("kev", f.kev ? null : "1")}>KEV</button>
      <button className={`fchip ${f.overdue ? "active" : ""}`} onClick={() => set("overdue", f.overdue ? null : "1")}>Past due</button>
    </div>
  );
  return (
    <>
      <SevCounters counts={sevCounts(base)} active={sev} onPick={(s) => set("sev", sev.includes(s) ? sev.filter((x) => x !== s).join(",") || null : [...sev, s].join(","))}
        extra={<div className="ea-sevextra"><span className="xs muted">Validated</span><span className="strong">{base.filter((x) => x._val === "validated").length}</span><span className="xs muted">KEV</span><span className="strong" style={{ color: "var(--crit)" }}>{base.filter((x) => x.kev).length}</span></div>} />
      {chips.length > 0 && <div className="ea-chips">{chips.map(([k, l]) => <ChipX key={k} label={l} onClear={() => set(k, null)} />)}</div>}
      {sel.length > 0 && (
        <div className="ea-bulk">
          <span className="strong">{sel.length} selected</span>
          <EaMenu button="btn" label="Status" icon="checkSquare" items={[
            { label: "Open", onClick: () => void run(setFindingStatus(sel, "open")) }, { label: "In progress", onClick: () => void run(setFindingStatus(sel, "in-progress")) },
            { label: "Accept risk…", onClick: () => setRemark("accepted") }, { label: "False positive…", onClick: () => setRemark("false-positive") }, { label: "Fixed", onClick: () => void run(setFindingStatus(sel, "fixed")) },
          ]} />
          <button className="btn sm" onClick={() => void run(validateFindings(selRows))}><Icon name="refresh" size={13} />Re-test</button>
          <EaMenu button="btn" label="Ticket" icon="ticket" items={[
            { label: "Create Jira issues", onClick: () => void run(createTickets(selRows.map((x) => ({ refKind: "finding", refId: x.id, title: x.name, severity: x.severity, owner: x.owner })), "jira")) },
            { label: "Create ServiceNow incidents", onClick: () => void run(createTickets(selRows.map((x) => ({ refKind: "finding", refId: x.id, title: x.name, severity: x.severity, owner: x.owner })), "servicenow")) },
          ]} />
          <button className="btn sm" onClick={() => void run(pushToVm(selRows, ea.hostById, ea.lobOf))}><Icon name="upload" size={13} />Push to Vulnerabilities</button>
          <span className="spacer" />
          <button className="btn sm ghost" onClick={() => setSel([])}>Clear</button>
        </div>
      )}
      <DataTable rows={shown} columns={columns} rowKey={(x) => x.id} onRowClick={(x) => openFinding(x.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={50} toolbar={toolbar} initialSort={{ key: "p", dir: "desc" }} maxHeight="calc(100vh - 380px)"
        empty={<div className="ea-empty-sm">{ea.findings.length ? "No exposure matches these filters." : emptyNote({ loading: ea.loading, error: ea.mode === "remote" ? ea.errors[0]?.error : undefined }, "No exposures found yet. They appear after the first scan.")}</div>}
        footerExtra={<><span className="xs muted">{fmtN(shown.length)} of {fmtN(ea.findings.length)}</span><CopyMenu what="exposures" rows={() => shown.map((x) => ({ ...findingRow(x, x._h, ea.targetById.get(x._h?.targetId ?? "")), priority: x._p.score, validation: x._val, owner: x.owner ?? "", due: x.dueAt ?? "" }))} /></>} />
      {remark && <RemarkModal title={remark === "accepted" ? `Accept risk on ${sel.length} exposure(s)` : `Mark ${sel.length} exposure(s) false positive`} label={remark === "accepted" ? "Why is the risk acceptable?" : "What did you check?"} onSubmit={(r) => void run(setFindingStatus(sel, remark, r))} onClose={() => setRemark(null)} />}
    </>
  );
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

/* ---------------------------------------------------------------- takeovers */
function Takeovers() {
  const ea = useEa();
  const toast = useToast();
  const [state, setState] = useState<string[]>(["open", "acknowledged"]);
  const rows = ea.takeovers.filter((t) => state.includes(t.state));
  const run = async (p: Promise<{ ok: boolean; message: string }>) => { const r = await p; toast(r.message, r.ok ? "check" : "alert"); };
  const columns: Column<EaTakeover>[] = [
    { key: "h", header: "Sub-domain", render: (t) => <Cell sub={`CNAME → ${t.cname}`}>{t.host}</Cell>, sort: (t) => t.host },
    { key: "svc", header: "Service", render: (t) => <span className="small">{t.service}</span>, sort: (t) => t.service },
    { key: "fp", header: "Fingerprint", render: (t) => <span className={`ea-pill ${t.fingerprint === "confirmed" ? "bad" : t.fingerprint === "likely" ? "demo" : ""}`}>{cap(t.fingerprint)}</span>, sort: (t) => ["dns-only", "likely", "confirmed"].indexOf(t.fingerprint) },
    { key: "sev", header: "Severity", render: (t) => <Sev s={t.severity} />, sort: (t) => SEV_RANK[t.severity] },
    { key: "ev", header: "Evidence", render: (t) => <span className="small muted ellipsis" title={t.evidence} style={{ maxWidth: 360, display: "inline-block" }}>{t.evidence}</span> },
    { key: "st", header: "State", render: (t) => <span className="small">{cap(t.state)}</span>, sort: (t) => t.state },
    { key: "tk", header: "Ticket", render: (t) => { const k = ea.tickets.find((x) => x.refKind === "takeover" && x.refId === t.id); return k ? <span className="tag mono">{k.key}</span> : null; } },
    { key: "first", header: "First seen", render: (t) => <span className="small muted">{dateShort(t.firstSeen)}</span>, sort: (t) => t.firstSeen },
    { key: "a", header: "", width: 44, render: (t) => <EaMenu items={[
      { label: "Acknowledge", icon: "check", onClick: () => void run(setTakeoverState(t.id, "acknowledged")) },
      { label: "Resolved (CNAME removed)", icon: "checkCircle", onClick: () => void run(setTakeoverState(t.id, "resolved")) },
      { label: "Ignore", icon: "x", onClick: () => void run(setTakeoverState(t.id, "ignored")) },
      { label: "Reopen", icon: "refresh", onClick: () => void run(setTakeoverState(t.id, "open")) },
      { sep: true, label: "" },
      { label: "Create Jira issue", icon: "ticket", onClick: () => void run(createTickets([{ refKind: "takeover", refId: t.id, title: `Dangling CNAME ${t.host} → ${t.service}`, severity: t.severity }], "jira")) },
      { label: "Open sub-domain", icon: "link", onClick: () => { const s = ea.subdomains.find((x) => x.host === t.host); if (s) openEntity("subdomain", s.id); else toast("This sub-domain is not in the inventory", "alert"); } },
    ]} /> },
  ];
  return (
    <>
      <div className="callout info small"><Icon name="info" size={14} /> A takeover candidate is a CNAME that points at a third-party service where the target resource is missing. <b>Confirmed</b> means the provider's unclaimed-resource page was seen; <b>likely</b> means the target does not resolve; <b>DNS only</b> means the CNAME exists but nothing was probed.</div>
      <DataTable rows={rows} columns={columns} rowKey={(t) => t.id} pageSize={40} initialSort={{ key: "fp", dir: "desc" }}
        toolbar={<div className="ea-toolbar"><FilterChip label="State" options={["open", "acknowledged", "resolved", "ignored"].map((s) => ({ value: s, label: cap(s), count: ea.takeovers.filter((t) => t.state === s).length }))} selected={state} onChange={setState} /></div>}
        empty={<div className="ea-empty-sm">No takeover candidates in these states.</div>} />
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
