import { useMemo, useState, type ReactNode } from "react";
import { useSearchParams, useNavigate } from "react-router-dom";
import { PageHeader, Tabs, DataTable, Modal, Field, Toggle, ConfirmDialog, SearchInput, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { personName, currentUser } from "../../data/core";
import { certsSlice, savedQueriesSlice, refListsSlice, workflowsSlice, channelsSlice, hostsSlice, findingsSlice, telcoClassify, isOpen, daysLeft, linkAssets, logEa, lobName, type QueryType, type QueryCond, type SavedQuery, type RefList, type Workflow, type EaHost, type EaTarget } from "../../data/easm";
import { useColl } from "./store";
import { assetsSlice } from "../../data/core";
import { EaFrame } from "./frame";
import { ESelect, EaMenu, CopyMenu, Cell, agoShort, fmtN, openHost, openFinding, hostLob } from "./common";
import { startScan } from "./actions";
import { OpsStats, SharedNote } from "./opsKit";

type Tab = "query" | "saved" | "lists" | "workflows";
type Row = Record<string, string | number | boolean>;
const TYPES: QueryType[] = ["Hosts", "Services", "Web apps", "Certificates", "Findings", "Subdomains"];
const OPS: QueryCond["op"][] = ["is", "is not", "contains", ">=", "<=", "in list", "not in list"];

/** Fields each query type exposes; the row builders below fill them. */
const FIELDS: Record<QueryType, string[]> = {
  Hosts: ["ip", "hostname", "surface", "lob", "owner", "risk", "attribution", "watched", "tags", "open_findings", "linked_asset", "up"],
  Services: ["ip", "port", "proto", "service", "product", "version", "telecom", "surface", "lob", "risk", "new"],
  "Web apps": ["url", "status", "title", "server", "tech", "missing_header", "waf", "cdn", "tls_grade"],
  Certificates: ["cn", "issuer", "days_left", "grade", "self_signed", "protocols", "ip"],
  Findings: ["vuln_id", "name", "severity", "cvss", "epss", "kev", "category", "status", "ip", "port", "lob", "telecom", "engine"],
  Subdomains: ["host", "domain", "cname", "live", "attribution", "source"],
};

function useRows() {
  const targets = useColl("targets").rows;
  const hosts = useColl("hosts").rows;
  const ports = useColl("ports").rows;
  const web = useColl("web").rows;
  const findings = useColl("findings").rows;
  const subs = useColl("subdomains").rows;
  const domains = useColl("domains").rows;
  const certs = certsSlice.use();
  const assets = assetsSlice.use();
  return useMemo(() => {
    const tmap = new Map<string, EaTarget>(targets.map((t) => [t.id, t]));
    const hmap = new Map<string, EaHost>(hosts.map((h) => [h.id, h]));
    const lobOf = (hid: string) => { const h = hmap.get(hid); return h ? hostLob(h, tmap) ?? "" : ""; };
    const dmap = new Map(domains.map((d) => [d.id, d.domain]));
    const out: Record<QueryType, (Row & { _id: string; _host?: string; _finding?: string })[]> = {
      Hosts: hosts.map((h) => ({ _id: h.id, _host: h.id, ip: h.ip, hostname: h.hostname, surface: h.surface, lob: hostLob(h, tmap) ?? "", owner: h.owner ?? tmap.get(h.targetId)?.owner ?? "", risk: h.risk, attribution: h.attribution, watched: h.watched ? "yes" : "no", tags: h.tags.join(","), open_findings: findings.filter((f) => f.hostId === h.id && isOpen(f)).length, linked_asset: linkAssets(h, tmap.get(h.targetId)?.lob, assets).state, up: h.up ? "yes" : "no" })),
      Services: ports.map((p) => ({ _id: p.id, _host: p.hostId, ip: p.ip, port: p.port, proto: p.proto, service: p.service, product: p.product, version: p.version, telecom: telcoClassify(p.port, p.proto, p.service, p.product, p.title) ? "yes" : "no", surface: hmap.get(p.hostId)?.surface ?? "", lob: lobOf(p.hostId), risk: p.risk, new: p.baselined ? "no" : "yes" })),
      "Web apps": web.map((w) => ({ _id: w.id, _host: w.hostId, url: w.url, status: w.status, title: w.title, server: w.server, tech: w.tech.join(","), missing_header: w.missingHeaders.join(","), waf: w.waf ?? "", cdn: w.cdn ?? "", tls_grade: w.tlsGrade ?? "" })),
      Certificates: certs.map((c) => ({ _id: c.id, _host: c.hostId, cn: c.cn, issuer: c.issuer, days_left: daysLeft(c.notAfter), grade: c.grade, self_signed: c.selfSigned ? "yes" : "no", protocols: c.protocols.join(","), ip: c.ip })),
      Findings: findings.map((f) => ({ _id: f.id, _finding: f.id, vuln_id: f.vulnId, name: f.name, severity: f.severity, cvss: f.cvss, epss: f.epss, kev: f.kev ? "yes" : "no", category: f.category, status: f.status, ip: f.ip, port: f.port ?? "", lob: lobOf(f.hostId), telecom: f.telco ? "yes" : "no", engine: f.engines.join(",") })),
      Subdomains: subs.map((s) => ({ _id: s.id, host: s.host, domain: dmap.get(s.domainId) ?? "", cname: s.cname ?? "", live: s.live ? "yes" : "no", attribution: s.attribution, source: s.source.join(",") })),
    };
    return out;
  }, [targets, hosts, ports, web, findings, subs, domains, certs, assets]);
}

function matches(row: Row, c: QueryCond, lists: RefList[]) {
  const raw = row[c.field];
  const v = String(raw ?? "").toLowerCase();
  const want = c.value.trim().toLowerCase();
  const n = Number(raw), w = Number(c.value);
  switch (c.op) {
    case "is": return v === want || (c.field === "lob" && lobName(String(raw)).toLowerCase() === want);
    case "is not": return v !== want;
    case "contains": return v.includes(want);
    case ">=": return !Number.isNaN(n) && n >= w;
    case "<=": return !Number.isNaN(n) && n <= w;
    case "in list":
    case "not in list": {
      const l = lists.find((x) => x.name.toLowerCase() === want);
      const hit = !!l && l.values.some((x) => x.toLowerCase() === v || v.split(",").includes(x.toLowerCase()));
      return c.op === "in list" ? hit : !hit;
    }
  }
}
export function runQuery(rows: ReturnType<typeof useRows>, type: QueryType, conds: QueryCond[], lists: RefList[]) {
  return rows[type].filter((r) => conds.every((c) => !c.field || matches(r, c, lists)));
}

/** Plain-language → conditions. Small, predictable vocabulary; unknown words become a text search. */
export function parseNl(text: string): { type: QueryType; conds: QueryCond[]; note: string } {
  const t = text.toLowerCase();
  const conds: QueryCond[] = [];
  let type: QueryType = /cert/.test(t) ? "Certificates" : /sub-?domain/.test(t) ? "Subdomains" : /web|site|app|header|hsts/.test(t) ? "Web apps" : /finding|vuln|cve|kev/.test(t) ? "Findings" : /port|service|telecom|ss7|diameter|gtp|sip|rdp|ssh/.test(t) ? "Services" : "Hosts";
  if (/kev/.test(t)) { type = "Findings"; conds.push({ field: "kev", op: "is", value: "yes" }); }
  const sev = t.match(/\b(critical|high|medium|low)\b/);
  if (sev && type === "Findings") conds.push({ field: "severity", op: "is", value: sev[1] });
  if (/\bopen\b/.test(t) && type === "Findings") conds.push({ field: "status", op: "is", value: "open" });
  if (/telecom|ss7|sigtran|diameter|gtp|pfcp/.test(t)) conds.push({ field: "telecom", op: "is", value: "yes" });
  const port = t.match(/\bport\s*(\d{1,5})\b/) ?? (/\brdp\b/.test(t) ? [, "3389"] : /\bssh\b/.test(t) ? [, "22"] : null);
  if (port && type === "Services") conds.push({ field: "port", op: "is", value: String(port[1]) });
  const days = t.match(/(\d+)\s*days?/);
  if (type === "Certificates" && (/expir/.test(t) || days)) conds.push({ field: "days_left", op: "<=", value: days?.[1] ?? "30" });
  if (/hsts/.test(t)) conds.push({ field: "missing_header", op: "contains", value: "strict-transport-security" });
  const risk = t.match(/risk\s*(?:>=|over|above|≥)\s*(\d+)/);
  if (risk) conds.push({ field: "risk", op: ">=", value: risk[1] });
  if (/external|internet/.test(t) && (type === "Hosts" || type === "Services")) conds.push({ field: "surface", op: "is", value: "external" });
  if (/unlinked|shadow/.test(t) && type === "Hosts") conds.push({ field: "linked_asset", op: "is", value: "unlinked" });
  const lob = t.match(/\b(?:in|lob)\s+(core|ran|it|bss|oss|enterprise|wholesale)\b/);
  if (lob) conds.push({ field: "lob", op: "contains", value: lob[1] });
  return { type, conds, note: conds.length ? `Understood as ${type} where ${conds.map((c) => `${c.field} ${c.op} ${c.value}`).join(" and ")}` : `No filters recognised — showing all ${type}` };
}

export function QueryPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["query", "saved", "lists", "workflows"] as Tab[]).find((t) => t === sp.get("tab")) ?? "query") as Tab;
  const saved = savedQueriesSlice.use();
  const lists = refListsSlice.use();
  const wfs = workflowsSlice.use();
  const go = (t: Tab) => setSp(t === "query" ? {} : { tab: t });
  const day = Date.now() - 864e5;
  const runs24 = wfs.reduce((n, w) => n + w.runs.filter((r) => new Date(r.at).getTime() > day).length, 0);
  return (
    <EaFrame wide>
      <PageHeader title="Query and automation" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Query" }]} />
      <OpsStats items={[
        { key: "saved", label: "Saved queries", value: saved.length, sub: `${saved.filter((q) => !q.shipped).length} made by your team`, icon: "bookmark", active: tab === "saved", onClick: () => go("saved") },
        { key: "lists", label: "Reference lists", value: lists.length, sub: `${fmtN(lists.reduce((n, l) => n + l.values.length, 0))} values`, icon: "list", active: tab === "lists", onClick: () => go("lists") },
        { key: "wf", label: "Workflows on", value: wfs.filter((w) => w.enabled).length, sub: `of ${wfs.length}`, icon: "flow", tone: "accent", active: tab === "workflows", onClick: () => go("workflows") },
        { key: "runs", label: "Workflow runs, 24 h", value: runs24, sub: wfs.some((w) => w.runs[0]) ? "latest " + agoShort([...wfs].flatMap((w) => w.runs.map((r) => r.at)).sort().pop()) : "none yet", icon: "activity" },
      ]} />
      <SharedNote keys={["queries", "reflists", "workflows"]} what="saved queries, reference lists and workflows" />
      <Tabs value={tab} onChange={go} tabs={[
        { value: "query", label: "Query builder" }, { value: "saved", label: "Saved queries", count: saved.length },
        { value: "lists", label: "Reference lists", count: lists.length }, { value: "workflows", label: "Workflows", count: wfs.filter((w) => w.enabled).length },
      ]} />
      {tab === "query" && <QueryBuilder key={sp.get("q") ?? ""} />}
      {tab === "saved" && <Saved />}
      {tab === "lists" && <Lists />}
      {tab === "workflows" && <Workflows />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- query builder */
function QueryBuilder() {
  const toast = useToast();
  const [sp] = useSearchParams();
  const all = useRows();
  const lists = refListsSlice.use();
  const savedQ = savedQueriesSlice.useSelect((l) => l.find((q) => q.id === sp.get("q")));
  const [type, setType] = useState<QueryType>(savedQ?.type ?? "Services");
  const [conds, setConds] = useState<QueryCond[]>(savedQ?.conditions ?? [{ field: "telecom", op: "is", value: "yes" }]);
  const [nl, setNl] = useState("");
  const [note, setNote] = useState("");
  const [saveOpen, setSaveOpen] = useState(false);
  const [name, setName] = useState(savedQ?.name ?? "");
  const rows = useMemo(() => runQuery(all, type, conds, lists), [all, type, conds, lists]);
  const fields = FIELDS[type];
  const cols: Column<Row & { _id: string; _host?: string; _finding?: string }>[] = fields.map((f) => ({ key: f, header: f.replace(/_/g, " "), sort: (r) => (typeof r[f] === "number" ? (r[f] as number) : String(r[f] ?? "")), render: (r) => <Cell mono={["ip", "port", "cvss", "risk", "days_left", "epss", "url", "cn", "host"].includes(f)}>{f === "lob" ? lobName(String(r[f]) || undefined) : String(r[f] ?? "")}</Cell> }));
  const setCond = (i: number, c: Partial<QueryCond>) => setConds((l) => l.map((x, j) => (j === i ? { ...x, ...c } : x)));
  const ask = () => { const p = parseNl(nl); setType(p.type); setConds(p.conds); setNote(p.note); };
  const canUpdate = savedQ && !savedQ.shipped;
  const dupName = (n: string, except: string) => savedQueriesSlice.get().some((q) => q.id !== except && q.name.toLowerCase() === n.trim().toLowerCase());
  const saveQuery = (update: boolean) => {
    const clean = conds.filter((c) => c.field);
    if (update && savedQ) savedQueriesSlice.set((l) => l.map((q) => (q.id === savedQ.id ? { ...q, name: name.trim(), type, conditions: clean, lastRun: new Date().toISOString() } : q)));
    else savedQueriesSlice.set((l) => [...l, { id: uid("q"), name: name.trim(), type, conditions: clean, by: currentUser(), lastRun: new Date().toISOString() }]);
    logEa(update ? "Updated saved query" : "Saved query", name.trim()); toast(update ? "Query updated" : "Query saved", "bookmark"); setSaveOpen(false);
  };
  return (
    <>
      <div className="card"><div className="card-body col" style={{ gap: 12 }}>
        <div className="row wrap" style={{ gap: 8 }}>
          <Icon name="sparkle" size={16} />
          <input className="input grow" style={{ minWidth: 240 }} value={nl} onChange={(e) => setNl(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") ask(); }} placeholder="Ask in plain words, e.g. “open critical KEV findings in core” or “certificates expiring in 14 days”" aria-label="Plain-language query" />
          <button className="btn" onClick={ask} disabled={!nl.trim()}>Build query</button>
        </div>
        {note && <div className="small muted">{note}</div>}
        <div className="row wrap" style={{ gap: 8 }}>
          <span className="small strong">Find</span>
          <ESelect value={type} onChange={(v) => { setType(v); setConds([{ field: FIELDS[v][0], op: "contains", value: "" }]); }} options={TYPES} />
          <span className="small strong">where</span>
        </div>
        {conds.map((c, i) => (
          <div key={i} className="row wrap" style={{ gap: 8 }}>
            <ESelect value={c.field} onChange={(v) => setCond(i, { field: v })} options={fields} style={{ minWidth: 160 }} />
            <ESelect value={c.op} onChange={(v) => setCond(i, { op: v as QueryCond["op"] })} options={OPS} style={{ minWidth: 120 }} />
            {c.op.includes("list") ? <ESelect value={c.value} onChange={(v) => setCond(i, { value: v })} placeholder="Choose a list" options={lists.map((l) => l.name)} style={{ minWidth: 220 }} />
              : <input className="input" style={{ maxWidth: 260 }} value={c.value} onChange={(e) => setCond(i, { value: e.target.value })} placeholder="value" aria-label="Value" />}
            <button className="icon-btn sm" aria-label="Remove condition" onClick={() => setConds((l) => l.filter((_, j) => j !== i))}><Icon name="x" size={14} /></button>
          </div>
        ))}
        <div className="row wrap">
          <button className="btn sm" onClick={() => setConds((l) => [...l, { field: fields[0], op: "contains", value: "" }])}><Icon name="plus" size={13} />Add condition</button>
          <span className="spacer" />
          <span className="small muted">{fmtN(rows.length)} result(s)</span>
          <CopyMenu what={type.toLowerCase()} rows={() => rows.map(({ _id, _host, _finding, ...r }) => r)} />
          <button className="btn sm primary" onClick={() => setSaveOpen(true)}><Icon name="bookmark" size={13} />Save query</button>
        </div>
      </div></div>
      <DataTable rows={rows} columns={cols} rowKey={(r) => r._id} onRowClick={(r) => (r._finding ? openFinding(r._finding) : r._host ? openHost(r._host) : undefined)} empty={<div className="ea-empty-sm">No rows match all conditions.</div>} />
      {saveOpen && <Modal open onClose={() => setSaveOpen(false)} title={canUpdate ? `Save “${savedQ?.name}”` : "Save query"} size="small" footer={<><div className="spacer" /><button className="btn" onClick={() => setSaveOpen(false)}>Cancel</button>
        {canUpdate && <button className="btn" disabled={!name.trim() || dupName(name, "")} onClick={() => saveQuery(false)}>Save as new</button>}
        <button className="btn primary" disabled={!name.trim() || dupName(name, canUpdate ? savedQ!.id : "")} onClick={() => saveQuery(!!canUpdate)}>{canUpdate ? "Update query" : "Save"}</button></>}>
        <Field label="Name" hint={name.trim() && dupName(name, canUpdate ? savedQ!.id : "") ? "Another saved query has this name" : undefined}><input className="input" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} autoFocus /></Field>
        <div className="small muted">{type} where {conds.length ? conds.map((c) => `${c.field} ${c.op} ${c.value || "(empty)"}`).join(" and ") : "anything"}.</div>
        <SharedNote keys={["queries"]} what="saved queries" />
      </Modal>}
    </>
  );
}

/* ---------------------------------------------------------------- saved queries */
function Saved() {
  const toast = useToast();
  const nav = useNavigate();
  const saved = savedQueriesSlice.use();
  const lists = refListsSlice.use();
  const all = useRows();
  const [del, setDel] = useState<SavedQuery | null>(null);
  const [ren, setRen] = useState<SavedQuery | null>(null);
  const [newName, setNewName] = useState("");
  const [q, setQ] = useState("");
  const shown = saved.filter((x) => !q || `${x.name} ${x.type} ${x.conditions.map((c) => `${c.field} ${c.value}`).join(" ")}`.toLowerCase().includes(q.toLowerCase()));
  const cols: Column<SavedQuery>[] = [
    { key: "n", header: "Name", sort: (q) => q.name, render: (q) => <Cell sub={q.conditions.map((c) => `${c.field} ${c.op} ${c.value}`).join(" · ")}>{q.name}</Cell>, width: 420 },
    { key: "t", header: "Type", sort: (q) => q.type, render: (q) => <span className="tag">{q.type}</span> },
    { key: "r", header: "Results", align: "right", sort: (q) => runQuery(all, q.type, q.conditions, lists).length, render: (q) => <span className="mono">{runQuery(all, q.type, q.conditions, lists).length}</span> },
    { key: "by", header: "Owner", render: (q) => q.shipped ? <span className="ea-pill">built-in</span> : <span className="small">{personName(q.by)}</span> },
    { key: "act", header: "", width: 44, render: (q) => <EaMenu items={[
      { label: "Open in builder", icon: "terminal", onClick: () => nav(`/easm/query?q=${q.id}`) },
      { label: "Rename", icon: "pencil", disabled: q.shipped, onClick: () => { setRen(q); setNewName(q.name); } },
      { label: "Duplicate", icon: "copy", onClick: () => { savedQueriesSlice.set((l) => [...l, { ...q, id: uid("q"), name: `${q.name} (copy)`, shipped: false, by: currentUser() }]); toast("Query duplicated", "copy"); } },
      { sep: true, label: "" },
      { label: "Delete", icon: "trash", danger: true, disabled: q.shipped, onClick: () => setDel(q) },
    ]} /> },
  ];
  return (
    <>
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search saved queries" />
        <span className="spacer" />
        <CopyMenu what="saved queries" rows={() => shown.map((x) => ({ name: x.name, type: x.type, conditions: x.conditions.map((c) => `${c.field} ${c.op} ${c.value}`).join(" and "), results: runQuery(all, x.type, x.conditions, lists).length, owner: x.shipped ? "built-in" : x.by }))} />
        <button className="btn sm primary" onClick={() => nav("/easm/query")}><Icon name="plus" size={13} />New query</button>
      </div>
      <DataTable rows={shown} columns={cols} rowKey={(q) => q.id} onRowClick={(q) => nav(`/easm/query?q=${q.id}`)} empty={<div className="ea-empty-sm">{saved.length ? "No saved query matches." : "No saved queries yet. Build one and press Save query."}</div>} />
      {ren && <Modal open onClose={() => setRen(null)} title="Rename saved query" size="small" footer={<><div className="spacer" /><button className="btn" onClick={() => setRen(null)}>Cancel</button>
        <button className="btn primary" disabled={!newName.trim() || saved.some((x) => x.id !== ren.id && x.name.toLowerCase() === newName.trim().toLowerCase())} onClick={() => { savedQueriesSlice.set((l) => l.map((x) => (x.id === ren.id ? { ...x, name: newName.trim() } : x))); logEa("Renamed saved query", newName.trim()); toast("Query renamed", "check"); setRen(null); }}>Rename</button></>}>
        <Field label="Name"><input className="input" value={newName} maxLength={120} autoFocus onChange={(e) => setNewName(e.target.value)} /></Field>
      </Modal>}
      <ConfirmDialog open={!!del} danger title="Delete saved query?" confirmLabel="Delete" body={`“${del?.name}” is removed for everyone. Workflows that used it keep running on their own copy.`} onClose={() => setDel(null)}
        onConfirm={() => { savedQueriesSlice.set((l) => l.filter((x) => x.id !== del?.id)); logEa("Deleted saved query", del?.name ?? ""); toast("Query deleted", "trash"); }} />
    </>
  );
}

/* ---------------------------------------------------------------- reference lists */
function Lists() {
  const toast = useToast();
  const lists = refListsSlice.use();
  const [edit, setEdit] = useState<RefList | "new" | null>(null);
  const [del, setDel] = useState<RefList | null>(null);
  return (
    <>
      <div className="row"><span className="small muted">Curated values that queries and exposure controls match against (e.g. the only peers allowed to reach signalling ports).</span><span className="spacer" /><button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={14} />New list</button></div>
      <div className="ea-cats">
        {lists.map((l) => (
          <section key={l.id} className="card ea-cat" onClick={() => setEdit(l)}>
            <div className="row" style={{ gap: 8 }}><b className="grow ellipsis" title={l.name}>{l.name}</b><span className="tag">{l.type}</span><span onClick={(e) => e.stopPropagation()}><EaMenu items={[{ label: "Edit", icon: "pencil", onClick: () => setEdit(l) }, { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(l) }]} /></span></div>
            <div className="small muted">{l.description}</div>
            <div className="ea-chips">{l.values.slice(0, 8).map((v) => <span key={v} className="tag mono">{v}</span>)}{l.values.length > 8 && <span className="faint small">+{l.values.length - 8}</span>}</div>
            <div className="xs faint">{l.values.length} value(s) · updated {agoShort(l.updatedAt)}</div>
          </section>
        ))}
      </div>
      {edit && <ListModal list={edit === "new" ? null : edit} onClose={() => setEdit(null)} onSaved={(n) => toast(`List “${n}” saved`, "check")} />}
      <ConfirmDialog open={!!del} danger title="Delete reference list?" confirmLabel="Delete" body={`Queries that use “${del?.name}” will match nothing for that condition.`} onClose={() => setDel(null)}
        onConfirm={() => { refListsSlice.set((x) => x.filter((l) => l.id !== del?.id)); logEa("Deleted reference list", del?.name ?? ""); toast("List deleted", "trash"); }} />
    </>
  );
}
function ListModal({ list, onClose, onSaved }: { list: RefList | null; onClose: () => void; onSaved: (n: string) => void }) {
  const [name, setName] = useState(list?.name ?? "");
  const [type, setType] = useState<RefList["type"]>(list?.type ?? "IP");
  const [desc, setDesc] = useState(list?.description ?? "");
  const [vals, setVals] = useState((list?.values ?? []).join("\n"));
  const values = [...new Set(vals.split(/[\n,]+/).map((v) => v.trim()).filter(Boolean))];
  const bad = type === "IP" ? values.filter((v) => !/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(v)) : type === "Port" ? values.filter((v) => !/^\d{1,5}$/.test(v) || Number(v) > 65535) : [];
  const dup = refListsSlice.get().some((x) => x.id !== list?.id && x.name.toLowerCase() === name.trim().toLowerCase());
  const save = () => {
    const item: RefList = { id: list?.id ?? uid("rl"), name: name.trim(), type, description: desc.trim(), values, updatedAt: new Date().toISOString() };
    refListsSlice.set((l) => (list ? l.map((x) => (x.id === list.id ? item : x)) : [...l, item]));
    logEa(list ? "Edited reference list" : "Created reference list", item.name); onSaved(item.name); onClose();
  };
  return (
    <Modal open onClose={onClose} title={list ? "Edit reference list" : "New reference list"} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim() || !values.length || bad.length > 0 || dup} onClick={save}>Save</button></>}>
      <div className="grid g2"><Field label="Name" hint={dup ? "Another list has this name" : undefined}><input className="input" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} /></Field>
        <Field label="Type"><ESelect value={type} onChange={(v) => setType(v as RefList["type"])} options={["IP", "Port", "Domain", "Text"]} /></Field></div>
      <Field label="Description"><input className="input" value={desc} maxLength={200} onChange={(e) => setDesc(e.target.value)} /></Field>
      <Field label="Values" hint="One per line or comma-separated."><textarea className="textarea mono" rows={8} value={vals} onChange={(e) => setVals(e.target.value)} /></Field>
      {bad.length > 0 && <div className="small" style={{ color: "var(--crit)" }}>Not a valid {type}: {bad.slice(0, 5).join(", ")}{bad.length > 5 ? "…" : ""}</div>}
    </Modal>
  );
}

/* ---------------------------------------------------------------- workflows */
const ACTION_LABEL: Record<Workflow["action"], string> = { ticket: "Create ticket", notify: "Notify channel", tag: "Tag hosts", owner: "Set owner", rescan: "Re-scan hosts" };
function Workflows() {
  const toast = useToast();
  const wfs = workflowsSlice.use();
  const channels = channelsSlice.use();
  const all = useRows();
  const lists = refListsSlice.use();
  const [edit, setEdit] = useState<Workflow | "new" | null>(null);
  const [del, setDel] = useState<Workflow | null>(null);
  const run = async (w: Workflow) => {
    const type = w.types[0];
    let items = 0, detail = "";
    if (w.action === "ticket") {
      const list = findingsSlice.get().filter((f) => isOpen(f) && f.kev && !f.ticketId);
      items = list.length;
      const ids = new Set(list.map((f) => f.id));
      findingsSlice.set((l) => l.map((f, i) => (ids.has(f.id) ? { ...f, ticketId: `EASM-${4100 + i}`, status: "in-progress" } : f)));
      detail = `${items} ticket(s) created`;
    } else if (w.action === "notify") {
      items = runQuery(all, type, type === "Services" ? [{ field: "telecom", op: "is", value: "yes" }, { field: "surface", op: "is", value: "external" }] : [], lists).length;
      const ch = channels.find((c) => c.id === w.param) ?? channels.find((c) => c.enabled);
      detail = ch ? `${items} item(s) sent to ${ch.name}` : "No channel to notify";
    } else if (w.action === "tag") {
      const hs = all.Hosts.filter((h) => h.linked_asset === "unlinked" && !String(h.tags).split(",").includes(w.param));
      items = hs.length;
      const ids = new Set(hs.map((h) => h._id));
      hostsSlice.set((l) => l.map((h) => (ids.has(h.id) ? { ...h, tags: [...h.tags, w.param] } : h)));
      detail = `Tagged ${items} host(s) “${w.param}”`;
    } else if (w.action === "rescan") {
      const r = await startScan({ mode: w.param === "fast" ? "fast" : "full", deep: false });
      items = 1; detail = r.message;
    } else { detail = "Owner rule applied"; }
    workflowsSlice.set((l) => l.map((x) => (x.id === w.id ? { ...x, runs: [{ at: new Date().toISOString(), items, detail }, ...x.runs].slice(0, 20) } : x)));
    logEa("Ran workflow", `${w.name}: ${detail}`);
    toast(`${w.name}: ${detail}`, "check");
  };
  return (
    <>
      <div className="row"><span className="small muted">Automations that act on query results. Run now applies one immediately from this console; the server keeps the definitions for your team but does not run them on its own schedule.</span><span className="spacer" /><button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={14} />New workflow</button></div>
      <div className="ea-steps">
        {wfs.map((w) => (
          <div key={w.id} className={`ea-flow-step ${w.enabled ? "" : "off"}`}>
            <Icon name="flow" size={18} style={{ marginTop: 2 }} />
            <div className="col grow minw0" style={{ gap: 4 }}>
              <div className="row" style={{ gap: 8 }}><b className="ellipsis">{w.name}</b>{w.shipped && <span className="ea-pill">built-in</span>}<span className="tag">{w.types.join(", ")}</span><span className="tag">{ACTION_LABEL[w.action]}{w.param ? `: ${w.action === "notify" ? channels.find((c) => c.id === w.param)?.name ?? w.param : w.param}` : ""}</span></div>
              <div className="small muted">{w.description}</div>
              <div className="xs faint">{w.runs[0] ? `Last run ${agoShort(w.runs[0].at)} — ${w.runs[0].detail}` : "Never run"}</div>
            </div>
            <Toggle on={w.enabled} label="Enabled" onChange={(v) => { workflowsSlice.set((l) => l.map((x) => (x.id === w.id ? { ...x, enabled: v } : x))); toast(v ? "Workflow enabled" : "Workflow paused"); }} />
            <button className="btn sm" onClick={() => void run(w)}><Icon name="play" size={13} />Run now</button>
            <EaMenu items={[{ label: "Edit", icon: "pencil", onClick: () => setEdit(w) }, { label: "Delete", icon: "trash", danger: true, disabled: w.shipped, onClick: () => setDel(w) }]} />
          </div>
        ))}
        {!wfs.length && <div className="card"><div className="ea-empty-sm">No workflows yet.</div></div>}
      </div>
      {edit && <WorkflowModal wf={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
      <ConfirmDialog open={!!del} danger title="Delete workflow?" confirmLabel="Delete" body={`“${del?.name}” stops running. Its history is removed.`} onClose={() => setDel(null)} onConfirm={() => { workflowsSlice.set((l) => l.filter((x) => x.id !== del?.id)); logEa("Deleted workflow", del?.name ?? ""); toast("Workflow deleted", "trash"); }} />
    </>
  );
}
function WorkflowModal({ wf, onClose }: { wf: Workflow | null; onClose: () => void }) {
  const toast = useToast();
  const channels = channelsSlice.use();
  const [name, setName] = useState(wf?.name ?? "");
  const [desc, setDesc] = useState(wf?.description ?? "");
  const [type, setType] = useState<QueryType>(wf?.types[0] ?? "Findings");
  const [action, setAction] = useState<Workflow["action"]>(wf?.action ?? "notify");
  const [param, setParam] = useState(wf?.param ?? "");
  const paramField: ReactNode = action === "notify" ? <ESelect value={param} onChange={setParam} placeholder="Choose a channel" options={channels.map((c) => ({ value: c.id, label: c.name }))} />
    : action === "rescan" ? <ESelect value={param || "full"} onChange={setParam} options={[{ value: "full", label: "Full scan" }, { value: "fast", label: "Fast scan" }]} />
    : action === "ticket" ? <ESelect value={param || "High"} onChange={setParam} options={["Critical", "High", "Medium"]} />
    : <input className="input" value={param} maxLength={60} onChange={(e) => setParam(e.target.value)} placeholder={action === "tag" ? "tag name" : "owner e-mail"} />;
  return (
    <Modal open onClose={onClose} title={wf ? "Edit workflow" : "New workflow"} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn primary" disabled={!name.trim() || (action === "notify" && !param)} onClick={() => {
        const item: Workflow = { id: wf?.id ?? uid("wf"), name: name.trim(), description: desc.trim(), types: [type], action, param, enabled: wf?.enabled ?? true, shipped: wf?.shipped, runs: wf?.runs ?? [] };
        workflowsSlice.set((l) => (wf ? l.map((x) => (x.id === wf.id ? item : x)) : [...l, item]));
        logEa(wf ? "Edited workflow" : "Created workflow", item.name); toast("Workflow saved", "check"); onClose();
      }}>Save</button></>}>
      <Field label="Name"><input className="input" value={name} maxLength={100} onChange={(e) => setName(e.target.value)} /></Field>
      <Field label="Description"><input className="input" value={desc} maxLength={240} onChange={(e) => setDesc(e.target.value)} /></Field>
      <div className="grid g3">
        <Field label="Acts on"><ESelect value={type} onChange={(v) => setType(v as QueryType)} options={TYPES} /></Field>
        <Field label="Action"><ESelect value={action} onChange={(v) => { setAction(v as Workflow["action"]); setParam(""); }} options={(Object.keys(ACTION_LABEL) as Workflow["action"][]).map((a) => ({ value: a, label: ACTION_LABEL[a] }))} /></Field>
        <Field label="Parameter">{paramField}</Field>
      </div>
    </Modal>
  );
}

/* ---------------------------------------------------------------- asset graph */
export function SeedMap() {
  const targets = useColl("targets").rows;
  const hosts = useColl("hosts").rows;
  const ports = useColl("ports").rows;
  const [seed, setSeed] = useState(targets[0]?.id ?? "");
  const [showPorts, setShowPorts] = useState(true);
  const t = targets.find((x) => x.id === seed) ?? targets[0];
  if (!t) return <div className="card"><div className="ea-empty-sm">Add a seed to see its graph.</div></div>;
  const hs = hosts.filter((h) => h.targetId === t.id).sort((a, b) => b.risk - a.risk).slice(0, 14);
  const asns = [...new Set(hs.map((h) => h.asn || "unknown"))];
  const W = 1000, rowH = 44, H = Math.max(240, hs.length * rowH + 40);
  const xSeed = 20, xAsn = 230, xHost = 450, xPort = 720;
  const yOf = (i: number, n: number) => 20 + ((H - 40) / Math.max(1, n)) * (i + 0.5);
  const node = (x: number, y: number, w: number, label: string, sub: string | undefined, mono: boolean, onClick?: () => void, color?: string, k?: string) => (
    <g key={k} className="node" transform={`translate(${x},${y - 16})`} onClick={onClick}>
      <rect width={w} height={32} rx={8} style={color ? { stroke: color } : undefined} />
      <text x={10} y={sub ? 13 : 20} className={mono ? "m" : undefined}>{label.length > 26 ? label.slice(0, 25) + "…" : label}</text>
      {sub && <text x={10} y={26} style={{ fontSize: 10, fill: "var(--ink-4)" }}>{sub.length > 30 ? sub.slice(0, 29) + "…" : sub}</text>}
    </g>
  );
  const edge = (x1: number, y1: number, x2: number, y2: number, k: string) => <path key={k} className="e" d={`M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`} />;
  return (
    <>
      <div className="ea-filters">
        <ESelect value={t.id} onChange={setSeed} options={targets.map((x) => ({ value: x.id, label: `${x.label} (${x.value})` }))} style={{ minWidth: 280 }} />
        <label className="row small" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={showPorts} onChange={(e) => setShowPorts(e.target.checked)} />Show services</label>
        <span className="small muted">Seed → network (ASN) → host → exposed services. Riskiest 14 hosts shown; click a host for detail.</span>
      </div>
      <div className="card"><div className="card-body" style={{ overflowX: "auto" }}>
        {!hs.length ? <div className="ea-empty-sm">This seed has no hosts yet — scan it first.</div> : (
          <svg className="ea-graph" viewBox={`0 0 ${W} ${H}`} style={{ minWidth: 760 }} role="img" aria-label={`Graph of ${t.label}`}>
            {asns.map((a, i) => edge(xSeed + 180, H / 2, xAsn, yOf(i, asns.length), `se-${a}`))}
            {hs.map((h, i) => edge(xAsn + 190, yOf(asns.indexOf(h.asn || "unknown"), asns.length), xHost, yOf(i, hs.length), `ah-${h.id}`))}
            {showPorts && hs.map((h, i) => { const ps = ports.filter((p) => p.hostId === h.id); return ps.length ? edge(xHost + 230, yOf(i, hs.length), xPort, yOf(i, hs.length), `hp-${h.id}`) : null; })}
            {node(xSeed, H / 2, 180, t.label, t.value, false)}
            {asns.map((a, i) => node(xAsn, yOf(i, asns.length), 190, a, hs.find((h) => (h.asn || "unknown") === a)?.asnHolder, true, undefined, undefined, `a-${a}`))}
            {hs.map((h, i) => node(xHost, yOf(i, hs.length), 230, h.ip, `${h.hostname || "no PTR"} · risk ${h.risk}`, true, () => openHost(h.id), h.risk >= 80 ? "var(--crit)" : h.risk >= 60 ? "var(--high)" : undefined, `h-${h.id}`))}
            {showPorts && hs.map((h, i) => { const ps = ports.filter((p) => p.hostId === h.id); if (!ps.length) return null; const tel = ps.some((p) => telcoClassify(p.port, p.proto, p.service, p.product, p.title));
              return <g key={`p-${h.id}`}>{node(xPort, yOf(i, hs.length), 260, ps.slice(0, 5).map((p) => `${p.port}/${p.proto}`).join(" ") + (ps.length > 5 ? ` +${ps.length - 5}` : ""), tel ? "telecom interface exposed" : ps.map((p) => p.service).slice(0, 3).join(", "), true, () => openHost(h.id), tel ? "var(--crit)" : undefined)}</g>; })}
          </svg>
        )}
      </div></div>
      <div className="small faint">Hosts are drawn per seed and LOB; the same IP in another LOB is a separate node and is never merged. Owner: {personName(t.owner)} · {lobName(t.lob)}.</div>
    </>
  );
}
