import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, Tabs, SearchInput, useToast, Modal, Field, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { LOBS_SEED, PEOPLE, personName, assetsSlice } from "../../data/core";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { SendEmailModal } from "../../components/SendEmailModal";
import {
  useColl, linkAssets, remediationSlice, findingsSlice, CATEGORIES, SEVS, SEV_RANK, isOpen, priorityOf, remediationSig, lobName, isRemote, easmFetch, logEa,
  type EaFinding, type EaSev, type Triage, type RemediationItem,
} from "../../data/easm";
import { EaFrame } from "./frame";
import { Sev, Kev, Cvss, Epss, TriagePill, TRIAGE_LABEL, LobTag, Cell, ESelect, EaMenu, CopyMenu, ChipX, SevCounters, IpLink, agoShort, dateShort, openFinding, hostLob, findingRow, CAT_SLUG, catFromSlug, sevCounts, fmtN, BarList, SEV_COLOR } from "./common";
import { RemarkModal } from "./drawers";
import { setFindingStatus } from "./actions";

type Tab = "list" | "plan" | "categories";

export function FindingsPage() {
  const toast = useToast();
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") as Tab) || "list";
  const fC = useColl("findings");
  const findings = fC.rows;
  const hosts = useColl("hosts").rows;
  const targets = useColl("targets").rows;
  const hmap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const tmap = useMemo(() => new Map(targets.map((t) => [t.id, t])), [targets]);
  const [q, setQ] = useState("");
  const [sevs, setSevs] = useState<EaSev[]>(() => (sp.get("sev") ? [sp.get("sev") as EaSev] : []));
  const [status, setStatus] = useState(sp.get("status") ?? "active");
  const [engine, setEngine] = useState("");
  const [lob, setLob] = useState(sp.get("lob") ?? "");
  const [verdict, setVerdict] = useState("");
  const cat = catFromSlug(sp.get("category"));
  const kev = sp.get("kev") === "1";
  const cveOnly = sp.get("cve") === "1";
  const telco = sp.get("telco") === "1";
  const seed = sp.get("seed") ?? "";
  const [sel, setSel] = useState<string[]>([]);
  const [remark, setRemark] = useState<Triage | null>(null);
  const [ticket, setTicket] = useState(false);
  const [mail, setMail] = useState(false);
  const assets = assetsSlice.use();
  const setParam = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n); };
  const lobOf = (f: EaFinding) => { const h = hmap.get(f.hostId); return h ? hostLob(h, tmap) : undefined; };
  const base = findings.filter((f) => (status === "active" ? isOpen(f) : !status || f.status === status)
    && (!cat || f.category === cat) && (!kev || f.kev) && (!cveOnly || f.vulnId.startsWith("CVE-")) && (!telco || !!f.telco)
    && (!seed || hmap.get(f.hostId)?.targetId === seed) && (!engine || f.engines.includes(engine)) && (!lob || lobOf(f) === lob) && (!verdict || f.verdict === verdict)
    && (!q || `${f.name} ${f.vulnId} ${f.ip} ${hmap.get(f.hostId)?.hostname ?? ""} ${f.cwe ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  const rows = base.filter((f) => !sevs.length || sevs.includes(f.severity));
  const engines = [...new Set(findings.flatMap((f) => f.engines))].sort();
  const cols: Column<EaFinding>[] = [
    { key: "sev", header: "Severity", sort: (f) => SEV_RANK[f.severity], render: (f) => <Sev s={f.severity} /> },
    { key: "name", header: "Finding", sort: (f) => f.name, width: 360, render: (f) => <Cell sub={<span className="row" style={{ gap: 6 }}><span className="mono">{f.vulnId}</span>{f.kev && <Kev />}{f.telco && <span className="ea-pill bad" style={{ height: 16, fontSize: 10.5 }}><Icon name="wifi" size={10} />telecom</span>}{f.ticketId && <span className="tag"><Icon name="ticket" size={11} />{f.ticketId}</span>}</span>} title={f.name}>{f.name}</Cell> },
    { key: "host", header: "Asset", sort: (f) => f.ip, render: (f) => <Cell sub={hmap.get(f.hostId)?.hostname || undefined}><IpLink host={f.hostId} ip={f.ip} />{f.port ? <span className="mono small faint">:{f.port}</span> : null}</Cell>, width: 190 },
    { key: "cvss", header: "CVSS", sort: (f) => f.cvss, render: (f) => <Cvss v={f.cvss} /> },
    { key: "epss", header: "EPSS", sort: (f) => f.epss, render: (f) => <Epss v={f.epss} /> },
    { key: "prio", header: "Priority", sort: (f) => priorityOf(f, hmap.get(f.hostId)), render: (f) => <span className="mono small">{Math.round(Math.min(100, priorityOf(f, hmap.get(f.hostId)) / 2.2))}</span> },
    { key: "cat", header: "Category", sort: (f) => f.category, render: (f) => <Cell>{f.category}</Cell> },
    { key: "eng", header: "Engine", render: (f) => <Cell sub={f.verdict}>{f.engines.join(", ")}</Cell> },
    { key: "lob", header: "LOB", sort: (f) => lobName(lobOf(f)), render: (f) => <LobTag id={lobOf(f)} /> },
    { key: "st", header: "Status", sort: (f) => f.status, render: (f) => <TriagePill s={f.status} /> },
    { key: "age", header: "First seen", sort: (f) => f.firstSeen, render: (f) => <span className="small">{agoShort(f.firstSeen)}</span> },
  ];
  const togSev = (s: EaSev) => setSevs((x) => (x.includes(s) ? x.filter((y) => y !== s) : [...x, s]));
  const apply = async (st: Triage, rm?: string) => { const r = await setFindingStatus(sel, st, rm); toast(r.message, r.ok ? "check" : "alert"); if (r.ok) setSel([]); };
  const selF = findings.filter((f) => sel.includes(f.id));
  // console assets linked by IP within the host's LOB; ambiguous IPs are left out rather than guessed
  const selAssets = [...new Set(selF.flatMap((f) => { const h = hmap.get(f.hostId); if (!h) return []; const l = linkAssets(h, tmap.get(h.targetId)?.lob, assets); return l.state === "linked" ? l.matches.map((a) => a.id) : []; }))];
  const chips = [cat && ["category", `Category: ${cat}`], kev && ["kev", "KEV only"], cveOnly && ["cve", "CVE-backed"], telco && ["telco", "Telecom"], seed && ["seed", `Seed: ${tmap.get(seed)?.label ?? seed}`]].filter(Boolean) as [string, string][];
  return (
    <EaFrame wide>
      <PageHeader title="Findings" crumbs={[{ label: "External ASM", to: "/easm" }]} actions={<CopyMenu what="findings" rows={() => rows.map((f) => findingRow(f, hmap.get(f.hostId), tmap.get(hmap.get(f.hostId)?.targetId ?? "")))} />} />
      <Tabs value={tab} onChange={(t) => { const n = new URLSearchParams(sp); if (t === "list") n.delete("tab"); else n.set("tab", t); setSp(n); }} tabs={[{ value: "list", label: "Findings", count: findings.filter(isOpen).length }, { value: "plan", label: "Remediation plan" }, { value: "categories", label: "By category" }]} />
      {tab === "list" && <>
        <SevCounters counts={sevCounts(base)} active={sevs} onPick={togSev} extra={<button className={`ea-sevc ${kev ? "on" : ""}`} onClick={() => setParam("kev", kev ? "" : "1")}><span className="sw" style={{ background: "var(--crit)" }} /><span className="col" style={{ gap: 4 }}><span className="n ea-t-critical">{fmtN(base.filter((f) => f.kev).length)}</span><span className="t">KEV</span></span></button>} />
        <div className="ea-filters">
          <SearchInput value={q} onChange={setQ} placeholder="Name, CVE, IP, host name, CWE" />
          <ESelect value={status} onChange={setStatus} placeholder="Any status" options={[{ value: "active", label: "Open + in progress" }, ...(Object.keys(TRIAGE_LABEL) as Triage[]).map((t) => ({ value: t, label: TRIAGE_LABEL[t] }))]} />
          <ESelect value={cat ? CAT_SLUG[cat] : ""} onChange={(v) => setParam("category", v)} placeholder="Any category" options={CATEGORIES.map((c) => ({ value: CAT_SLUG[c], label: c }))} />
          <ESelect value={engine} onChange={setEngine} placeholder="Any engine" options={engines} />
          <ESelect value={lob} onChange={setLob} placeholder="All LOBs" options={LOBS_SEED.map((l) => ({ value: l.id, label: l.name }))} />
          <ESelect value={verdict} onChange={setVerdict} placeholder="Active + passive" options={[{ value: "Active", label: "Confirmed by active scan" }, { value: "Passive", label: "Passive only (unconfirmed)" }]} />
          <label className="row small" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={telco} onChange={(e) => setParam("telco", e.target.checked ? "1" : "")} />Telecom</label>
          {chips.map(([k, l]) => <ChipX key={k} label={l} onClear={() => setParam(k, "")} />)}
          {(q || sevs.length || engine || lob || verdict || status !== "active") && <ChipX label="Reset" onClear={() => { setQ(""); setSevs([]); setEngine(""); setLob(""); setVerdict(""); setStatus("active"); setSp({}); }} />}
          {fC.loading && <span className="small muted">Loading…</span>}
          {fC.error && <span className="ea-pill bad" title={fC.error}>Load failed</span>}
          <span className="spacer" /><span className="small muted">{fmtN(rows.length)} shown</span>
        </div>
        {sel.length > 0 && (
          <div className="bulkbar">
            <b>{sel.length} selected</b>
            <button className="btn sm" onClick={() => void apply("in-progress")}><Icon name="play" size={13} />In progress</button>
            <button className="btn sm" onClick={() => setRemark("accepted")}><Icon name="shieldCheck" size={13} />Accept risk</button>
            <button className="btn sm" onClick={() => setRemark("false-positive")}><Icon name="x" size={13} />False positive</button>
            <button className="btn sm" onClick={() => void apply("fixed")}><Icon name="check" size={13} />Fixed</button>
            <button className="btn sm" onClick={() => void apply("open")}><Icon name="reset" size={13} />Reopen</button>
            <button className="btn sm" onClick={() => setTicket(true)}><Icon name="ticket" size={13} />Create ticket</button>
            <button className="btn sm" onClick={() => setMail(true)}><Icon name="mail" size={13} />Send email</button>
            <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button>
          </div>
        )}
        <DataTable rows={rows} columns={cols} rowKey={(f) => f.id} onRowClick={(f) => openFinding(f.id)} selectable selected={sel} onSelectedChange={setSel} initialSort={{ key: "prio", dir: "desc" }}
          empty={<div className="ea-empty-sm">No findings match. Clear a filter or include closed statuses.</div>} />
      </>}
      {tab === "plan" && <Plan findings={findings} />}
      {tab === "categories" && <Categories findings={findings} onPick={(c) => setSp({ category: CAT_SLUG[c] })} />}
      {remark && <RemarkModal title={remark === "accepted" ? `Accept risk on ${sel.length} finding(s)` : `Mark ${sel.length} finding(s) as false positive`} label={remark === "accepted" ? "Why is this risk accepted? (recorded on every finding)" : "Why are these false positives?"} onSubmit={(rm) => void apply(remark, rm)} onClose={() => setRemark(null)} />}
      <SendEmailModal open={mail} onClose={() => setMail(false)} context={selAssets[0] ? { kind: "asset", id: selAssets[0] } : undefined} defaultTo={[...new Set(selF.map((f) => { const h = hmap.get(f.hostId); return h ? h.owner ?? tmap.get(h.targetId)?.owner : undefined; }).filter((x): x is string => !!x))]} />
      <CreateTicketModal open={ticket} onClose={() => setTicket(false)} assetIds={selAssets} defaultTitle={selF.length === 1 ? `[EASM] ${selF[0].name} on ${selF[0].ip}` : `[EASM] ${selF.length} external findings: ${[...new Set(selF.map((f) => f.vulnId))].slice(0, 3).join(", ")}`}
        onCreated={(tk) => { const ids = new Set(sel); findingsSlice.set((l) => l.map((x) => (ids.has(x.id) ? { ...x, ticketId: tk.id, status: x.status === "open" ? "in-progress" : x.status } : x))); logEa("ticket.create", `${tk.id} for ${ids.size} finding(s)`); toast(`Ticket ${tk.id} created for ${ids.size} finding(s)`, "ticket"); setSel([]); }} />
    </EaFrame>
  );
}

/* ------------------------------------------------------------------ remediation plan */
interface Group { sig: string; name: string; vulnId: string; severity: EaSev; kev: boolean; cvss: number; epss: number; items: EaFinding[]; prio: number; remediation: string }
function Plan({ findings }: { findings: EaFinding[] }) {
  const toast = useToast();
  const plan = remediationSlice.use();
  const [edit, setEdit] = useState<Group | null>(null);
  const [st, setSt] = useState("");
  const groups = useMemo(() => {
    const m = new Map<string, Group>();
    for (const f of findings) {
      if (!isOpen(f)) continue;
      const sig = remediationSig(f);
      const g = m.get(sig) ?? { sig, name: f.name, vulnId: f.vulnId, severity: f.severity, kev: f.kev, cvss: f.cvss, epss: f.epss, items: [], prio: 0, remediation: f.remediation };
      g.items.push(f); g.prio = Math.max(g.prio, priorityOf(f)); if (SEV_RANK[f.severity] > SEV_RANK[g.severity]) g.severity = f.severity;
      m.set(sig, g);
    }
    return [...m.values()].sort((a, b) => b.prio + b.items.length * 0.5 - (a.prio + a.items.length * 0.5));
  }, [findings]);
  const rows = groups.filter((g) => !st || (plan[g.sig]?.status ?? "open") === st);
  const done = groups.filter((g) => plan[g.sig]?.status === "done").length;
  const cols: Column<Group>[] = [
    { key: "rank", header: "#", width: 40, render: (g) => <span className="mono faint">{groups.indexOf(g) + 1}</span> },
    { key: "name", header: "Fix", width: 380, render: (g) => <Cell sub={<span className="row" style={{ gap: 6 }}><span className="mono">{g.vulnId}</span>{g.kev && <Kev />}</span>} title={g.remediation}>{g.name}</Cell> },
    { key: "sev", header: "Severity", sort: (g) => SEV_RANK[g.severity], render: (g) => <Sev s={g.severity} /> },
    { key: "n", header: "Affected", align: "right", sort: (g) => g.items.length, render: (g) => <span className="mono">{g.items.length}</span> },
    { key: "cvss", header: "CVSS / EPSS", render: (g) => <span className="row" style={{ gap: 8 }}><Cvss v={g.cvss} /><Epss v={g.epss} /></span> },
    { key: "owner", header: "Owner", render: (g) => <Cell>{plan[g.sig]?.owner ? personName(plan[g.sig].owner) : <span className="faint">unassigned</span>}</Cell> },
    { key: "due", header: "Due", sort: (g) => plan[g.sig]?.dueAt ?? "~", render: (g) => { const d = plan[g.sig]?.dueAt; return d ? <span className="small" style={{ color: new Date(d) < new Date() && plan[g.sig]?.status !== "done" ? "var(--crit)" : undefined }}>{dateShort(d)}</span> : <span className="faint">—</span>; } },
    { key: "st", header: "Plan status", sort: (g) => plan[g.sig]?.status ?? "open", render: (g) => { const s = plan[g.sig]?.status ?? "open"; return <span className={`ea-pill ${s === "done" ? "live" : s === "in-progress" ? "info" : ""}`}>{s}</span>; } },
    { key: "act", header: "", width: 44, render: (g) => <EaMenu items={[
      { label: "Edit plan item", icon: "pencil", onClick: () => setEdit(g) },
      { label: "Open first affected", icon: "eye", onClick: () => openFinding(g.items[0].id) },
    ]} /> },
  ];
  return (
    <>
      <div className="row wrap"><span className="small muted">One row per fix, not per host: patch once, close everywhere. Ordered KEV first, then exploit likelihood × severity × reach. {done}/{groups.length} done.</span><span className="spacer" />
        <ESelect value={st} onChange={setSt} placeholder="Any plan status" options={["open", "in-progress", "done"]} />
        <CopyMenu what="remediation plan" rows={() => rows.map((g, i) => ({ rank: i + 1, vuln_id: g.vulnId, fix: g.name, severity: g.severity, kev: g.kev, affected: g.items.length, hosts: g.items.map((f) => f.ip + (f.port ? ":" + f.port : "")).join(" "), owner: plan[g.sig]?.owner ?? "", due: plan[g.sig]?.dueAt ?? "", status: plan[g.sig]?.status ?? "open", remediation: g.remediation }))} /></div>
      <DataTable rows={rows} columns={cols} rowKey={(g) => g.sig} onRowClick={(g) => setEdit(g)} />
      {edit && <PlanModal g={edit} item={plan[edit.sig]} onClose={() => setEdit(null)} onSave={async (it) => {
        if (isRemote()) { const r = await easmFetch(`/remediation/${encodeURIComponent(edit.sig)}`, { method: "POST", body: { owner: it.owner, status: it.status, due_at: it.dueAt, note: it.note } }); if (!r.ok) return toast(r.error ?? "Save failed", "alert"); }
        remediationSlice.set((p) => ({ ...p, [edit.sig]: it }));
        if (it.status === "done" && !isRemote()) { const ids = new Set(edit.items.map((f) => f.id)); findingsSlice.set((l) => l.map((f) => (ids.has(f.id) ? { ...f, status: "fixed" } : f))); }
        logEa("remediation.update", edit.vulnId); toast(it.status === "done" ? `Marked done — ${edit.items.length} finding(s) set to fixed; the next scan verifies` : "Plan item saved", "check"); setEdit(null);
      }} />}
    </>
  );
}

function PlanModal({ g, item, onClose, onSave }: { g: Group; item?: RemediationItem; onClose: () => void; onSave: (it: RemediationItem) => void }) {
  const [owner, setOwner] = useState(item?.owner ?? "");
  const [status, setStatus] = useState<RemediationItem["status"]>(item?.status ?? "open");
  const [due, setDue] = useState(item?.dueAt?.slice(0, 10) ?? new Date(Date.now() + (g.kev ? 14 : g.severity === "critical" ? 15 : 30) * 864e5).toISOString().slice(0, 10));
  const [note, setNote] = useState(item?.note ?? "");
  return (
    <Modal open onClose={onClose} title={g.name} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={() => onSave({ sig: g.sig, owner, status, dueAt: due ? new Date(due).toISOString() : undefined, note, updatedAt: new Date().toISOString() })}>Save</button></>}>
      <div className="small"><b>Fix.</b> {g.remediation}</div>
      <div className="row wrap" style={{ gap: 4 }}>{g.items.slice(0, 12).map((f) => <span key={f.id} className="tag mono">{f.ip}{f.port ? `:${f.port}` : ""}</span>)}{g.items.length > 12 && <span className="small faint">+{g.items.length - 12}</span>}</div>
      <div className="grid g2">
        <Field label="Owner"><ESelect value={owner} onChange={setOwner} placeholder="Unassigned" options={PEOPLE.map(([n, e]) => ({ value: e, label: n }))} /></Field>
        <Field label="Status"><ESelect value={status} onChange={(v) => setStatus(v as RemediationItem["status"])} options={[{ value: "open", label: "Open" }, { value: "in-progress", label: "In progress" }, { value: "done", label: "Done (set findings fixed)" }]} /></Field>
        <Field label="Due" hint={g.kev ? "KEV items default to 14 days" : undefined}><input className="input" type="date" value={due} onChange={(e) => setDue(e.target.value)} /></Field>
      </div>
      <Field label="Note"><textarea className="textarea" rows={3} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Change ticket, maintenance window, compensating control…" /></Field>
    </Modal>
  );
}

function Categories({ findings, onPick }: { findings: EaFinding[]; onPick: (c: typeof CATEGORIES[number]) => void }) {
  const open = findings.filter(isOpen);
  return (
    <div className="ea-cats">
      {CATEGORIES.map((c) => {
        const list = open.filter((f) => f.category === c);
        const counts = sevCounts(list);
        const top = [...list].sort((a, b) => priorityOf(b) - priorityOf(a)).slice(0, 4);
        return (
          <div key={c} className="card ea-cat" onClick={() => onPick(c)} role="button" tabIndex={0}>
            <div className="row"><b className="grow">{c}</b><span className="mono" style={{ fontSize: 20, fontWeight: 700 }}>{list.length}</span></div>
            <BarList rows={SEVS.filter((s) => counts[s]).map((s) => ({ label: s, value: counts[s], color: SEV_COLOR[s] }))} max={Math.max(1, list.length)} />
            <div className="col" style={{ gap: 4 }}>{top.map((f) => <span key={f.id} className="small ellipsis" title={f.name}><Sev s={f.severity} /> {f.name}</span>)}{!list.length && <span className="small faint">Nothing open.</span>}</div>
          </div>
        );
      })}
    </div>
  );
}
