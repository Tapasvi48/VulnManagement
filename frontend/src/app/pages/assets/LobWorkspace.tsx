/** Line-of-business workspace: overview, scoped vulnerabilities and assets, contacts, uploads and inventory mapping. */
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { assetsSlice, ago, fmtDate, logActivity, personName, STATUS_LABEL, type Asset, type ScoredVuln, type Severity } from "../../data/core";
import { contactsSlice, contactTypesSlice, slaSlice } from "../../data/governance";
import { INVENTORY_FIELDS, inventoryMappingsSlice, uploadsSlice, type InventoryMapping, type UploadRecord } from "../../data/assets";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, copyText, CvssPill, DataTable, EmptyState, FilterChip, Kpi, Menu, PageHeader, Progress, RiskBar, SearchInput, Seg, Select, SeverityBadge, Tabs, toCsv, useToast, type Column } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { VulnDrawer } from "../../components/VulnDrawer";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { useEntities } from "./model";
import { columnsFor } from "./cells";
import { dueDate, LobModal, SevBar, slaDays, useLobStats, type LobStats } from "./Lobs";

type TabKey = "overview" | "vulnerabilities" | "assets" | "contacts" | "uploads" | "mapping";
const SEVS: Severity[] = ["Critical", "High", "Medium", "Low"];
const SEV_FILL: Record<Severity, string> = { Critical: "#dc2626", High: "#ea580c", Medium: "#eab308", Low: "#16a34a" };

export function LobWorkspace() {
  const { lobId } = useParams();
  const stats = useLobStats();
  const s = stats.find((x) => x.lob.id === lobId);
  const [params, setParams] = useSearchParams();
  const nav = useNavigate();
  const [edit, setEdit] = useState(false);
  const tab = (params.get("tab") as TabKey) || "overview";
  const setTab = (t: TabKey) => setParams(t === "overview" ? {} : { tab: t });
  const uploads = uploadsSlice.use();
  const contacts = contactsSlice.use();
  if (!s) return <div className="page"><PageHeader title="Line of business" back={{ label: "Lines of business", to: "/lobs" }} /><div className="card"><EmptyState icon="building" title="This line of business no longer exists" action={<button className="btn" onClick={() => nav("/lobs")}>All lines of business</button>} /></div></div>;
  const lobUploads = uploads.filter((u) => u.lobId === s.lob.id);
  return (
    <div className="page as-page">
      <PageHeader title={s.lob.name} crumbs={[{ label: "Lines of business", to: "/lobs" }]} actions={<>
        <button className="btn sm" onClick={() => setTab("uploads")}><Icon name="upload" size={14} /> Upload</button>
        <button className="btn sm" onClick={() => setEdit(true)}><Icon name="pencil" size={14} /> Edit</button>
      </>} />
      <div className="row as-lob-head">
        <span className="as-sc-ico lg" style={{ background: s.lob.color + "1f", color: s.lob.color }}><Icon name="building" size={24} /></span>
        <div className="grow">
          <div className="muted">{s.lob.description || "No description yet."}</div>
          <div className="row small" style={{ gap: 10, marginTop: 6 }}>
            <Avatar name={personName(s.lob.owner)} size="sm" /><span>{personName(s.lob.owner)}</span>
            {s.lob.tenableRepository && <span className="tag mono">repo: {s.lob.tenableRepository}</span>}
            <span className="faint">Created {fmtDate(s.lob.createdAt)}</span>
          </div>
        </div>
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[
        { value: "overview", label: "Overview" }, { value: "vulnerabilities", label: "Vulnerabilities", count: s.open.length }, { value: "assets", label: "Assets", count: s.assets },
        { value: "contacts", label: "Contacts", count: contacts.filter((c) => c.lobs.includes(s.lob.name)).length }, { value: "uploads", label: "Uploads", count: lobUploads.length }, { value: "mapping", label: "Inventory mapping" },
      ]} />
      {tab === "overview" && <Overview s={s} onTab={setTab} />}
      {tab === "vulnerabilities" && <VulnsTab s={s} />}
      {tab === "assets" && <AssetsTab s={s} />}
      {tab === "contacts" && <ContactsTab s={s} />}
      {tab === "uploads" && <UploadsTab s={s} onMap={(id) => setParams({ tab: "mapping", upload: id })} />}
      {tab === "mapping" && <MappingTab s={s} initialUpload={params.get("upload") ?? undefined} />}
      {edit && <LobModal initial={s.lob} onClose={() => setEdit(false)} />}
    </div>
  );
}

/* ------------------------------------------------------------------ overview */
function Overview({ s, onTab }: { s: LobStats; onTab: (t: TabKey) => void }) {
  const [vulnId, setVulnId] = useState<string | null>(null);
  const sla = slaSlice.use();
  const top = s.open.slice().sort((a, b) => b.score.risk - a.score.risk).slice(0, 8);
  const sevData = SEVS.map((sev) => ({ sev, count: s.bySev[sev] }));
  const trend = useMemo(() => {
    const out: { week: string; open: number; resolved: number }[] = [];
    for (let w = 11; w >= 0; w--) {
      const t = Date.now() - w * 7 * 86_400_000;
      let open = 0, resolved = 0;
      for (const v of s.vulns) {
        if (new Date(v.firstSeen).getTime() > t) continue;
        // resolved vulnerabilities are spread over the weeks after they were first seen
        const closedAt = v.status === "resolved" ? new Date(v.firstSeen).getTime() + ((Date.now() - new Date(v.firstSeen).getTime()) * ((parseInt(v.id.slice(-2), 10) % 7) + 3)) / 10 : Infinity;
        if (closedAt <= t) resolved++; else open++;
      }
      out.push({ week: new Date(t).toLocaleDateString(undefined, { month: "short", day: "numeric" }), open, resolved });
    }
    return out;
  }, [s.vulns]);
  const nodeTypes = useMemo(() => {
    const m = new Map<string, number>();
    for (const a of assetsSlice.get()) if (s.assetIds.has(a.id)) { const k = a.nodeType ?? (a.class === "UnifiedIdentity" ? (a.nhi ? "Non-human identity" : "Identity") : a.kind); m.set(k, (m.get(k) ?? 0) + 1); }
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  }, [s.assetIds]);
  const maxNt = Math.max(1, ...nodeTypes.map(([, n]) => n));
  return (
    <>
      <div className="grid g6">
        <Kpi value={s.assets} label="Assets" meta={`${s.devices} devices`} onClick={() => onTab("assets")} />
        <Kpi value={s.open.length} label="Open vulnerabilities" onClick={() => onTab("vulnerabilities")} />
        <Kpi value={<span style={{ color: s.bySev.Critical ? "var(--crit)" : undefined }}>{s.bySev.Critical}</span>} label="Critical" />
        <Kpi value={s.kev} label="KEV listed" />
        <Kpi value={`${s.sla}%`} label="SLA compliance" meta={`${s.overdue} past due`} />
        <Kpi value={<span className="mono">{s.risk.toFixed(1)}</span>} label="Risk score" meta="0-10, top-decile mean" />
      </div>
      <div className="grid g2">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Open vulnerabilities by severity</h3><div className="sub">SLA: critical {sla.critical}d · high {sla.high}d · medium {sla.medium}d · low {sla.low}d</div></div></div>
          <div className="card-body" style={{ height: 240 }}>
            <ResponsiveContainer>
              <BarChart data={sevData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid vertical={false} />
                <XAxis dataKey="sev" tickLine={false} axisLine={false} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} />
                <Tooltip cursor={{ fill: "var(--surface-2)" }} />
                <Bar dataKey="count" name="Open" radius={[6, 6, 0, 0]} maxBarSize={56}>{sevData.map((d) => <Cell key={d.sev} fill={SEV_FILL[d.sev]} />)}</Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Trend, last 12 weeks</h3><div className="sub">Open and resolved vulnerabilities on this line's assets</div></div></div>
          <div className="card-body" style={{ height: 240 }}>
            <ResponsiveContainer>
              <AreaChart data={trend} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <defs><linearGradient id={`as-tr-${s.lob.id}`} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={s.lob.color} stopOpacity={0.3} /><stop offset="100%" stopColor={s.lob.color} stopOpacity={0} /></linearGradient></defs>
                <CartesianGrid vertical={false} />
                <XAxis dataKey="week" tickLine={false} axisLine={false} interval={2} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} />
                <Tooltip />
                <Area type="monotone" dataKey="open" name="Open" stroke={s.lob.color} strokeWidth={2} fill={`url(#as-tr-${s.lob.id})`} />
                <Area type="monotone" dataKey="resolved" name="Resolved" stroke="#16a34a" strokeWidth={2} fill="transparent" strokeDasharray="4 3" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>
      <div className="grid g2">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Top risky vulnerabilities</h3><div className="sub">Ranked by live risk under the current scoring model</div></div><button className="btn sm ghost" onClick={() => onTab("vulnerabilities")}>View all</button></div>
          <div className="card-body" style={{ paddingTop: 6 }}>
            {top.length ? top.map((v) => (
              <div key={v.id} className="list-row" onClick={() => setVulnId(v.id)}>
                <SeverityBadge severity={v.severity} />
                <div className="grow" style={{ minWidth: 0 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit">KEV</span>}</div><div className="muted small ellipsis">{v.title}</div></div>
                <span className="faint small">{v.assetIds.filter((id) => s.assetIds.has(id)).length} assets</span>
                <RiskBar value={v.score.risk} width={56} />
              </div>
            )) : <EmptyState icon="checkCircle" title="No open vulnerabilities" />}
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Inventory composition</h3><div className="sub">Assets by node type</div></div><button className="btn sm ghost" onClick={() => onTab("assets")}>View assets</button></div>
          <div className="card-body col" style={{ gap: 10 }}>
            {nodeTypes.length ? nodeTypes.map(([k, n]) => (
              <div key={k} className="row" style={{ gap: 10 }}>
                <span className="small" style={{ width: 150 }}>{k}</span>
                <div className="grow"><Progress value={(n / maxNt) * 100} color={s.lob.color} /></div>
                <span className="mono small" style={{ width: 30, textAlign: "right" }}>{n}</span>
              </div>
            )) : <EmptyState icon="server" title="No assets yet" body="Upload an inventory or a scan to populate this line of business." action={<button className="btn sm" onClick={() => onTab("uploads")}>Upload</button>} />}
            <div className="section-label" style={{ marginTop: 6 }}>Severity mix</div>
            <SevBar bySev={s.bySev} height={10} />
            <div className="row small wrap" style={{ gap: 12 }}>{SEVS.map((sev) => <span key={sev} className="row" style={{ gap: 6 }}><span className="status-dot" style={{ background: SEV_FILL[sev] }} />{sev} <span className="mono">{s.bySev[sev]}</span></span>)}</div>
          </div>
        </section>
      </div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
    </>
  );
}

/* ------------------------------------------------------------------ vulnerabilities */
function VulnsTab({ s }: { s: LobStats }) {
  const sla = slaSlice.use();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [sev, setSev] = useState<string[]>([]);
  const [status, setStatus] = useState<string[]>(["open", "in_progress"]);
  const [extra, setExtra] = useState<string[]>([]);
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [sel, setSel] = useState<string[]>([]);
  const [ticket, setTicket] = useState(false);
  const rows = s.vulns.filter((v) =>
    (!q || `${v.cve} ${v.title} ${v.product}`.toLowerCase().includes(q.toLowerCase())) && (!sev.length || sev.includes(v.severity)) && (!status.length || status.includes(v.status)) &&
    (!extra.length || extra.every((e) => (e === "kev" ? v.kev : e === "overdue" ? v.status !== "resolved" && dueDate(v, sla).getTime() < Date.now() : e === "prioritized" ? v.score.prioritized : true))));
  const cols: Column<ScoredVuln>[] = [
    { key: "cve", header: "Vulnerability", sort: (v) => v.cve, render: (v) => <div style={{ maxWidth: 380 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit">KEV</span>}</div><div className="muted small ellipsis">{v.title}</div></div> },
    { key: "sev", header: "Severity", sort: (v) => ({ Critical: 4, High: 3, Medium: 2, Low: 1 })[v.severity], render: (v) => <SeverityBadge severity={v.severity} /> },
    { key: "cvss", header: "CVSS", sort: (v) => v.cvss, render: (v) => <CvssPill score={v.cvss} /> },
    { key: "risk", header: "Risk", sort: (v) => v.score.risk, render: (v) => <RiskBar value={v.score.risk} width={56} /> },
    { key: "assets", header: "Assets here", align: "right", sort: (v) => v.assetIds.filter((id) => s.assetIds.has(id)).length, render: (v) => <span className="mono small">{v.assetIds.filter((id) => s.assetIds.has(id)).length}</span> },
    { key: "status", header: "Status", sort: (v) => v.status, render: (v) => <span className={`badge tone-${v.status === "resolved" ? "low" : v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[v.status]}</span> },
    { key: "due", header: "SLA due", sort: (v) => dueDate(v, sla).getTime(), render: (v) => { if (v.status === "resolved") return <span className="faint">—</span>; const d = dueDate(v, sla); const late = d.getTime() < Date.now(); return <span className={late ? "badge tone-crit" : "muted"} title={`${slaDays(v.severity, sla)}-day SLA from first seen`}>{late ? `${ago(d.toISOString()).replace(" ago", "")} overdue` : `due ${ago(d.toISOString())}`}</span>; } },
    { key: "seen", header: "First seen", sort: (v) => v.firstSeen, render: (v) => <span className="muted">{fmtDate(v.firstSeen)}</span> },
  ];
  return (
    <>
      <DataTable rows={rows} columns={cols} rowKey={(v) => v.id} onRowClick={(v) => setVulnId(v.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={25} initialSort={{ key: "risk", dir: "desc" }}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search CVE, title or product" />
          <FilterChip label="Severity" options={SEVS} selected={sev} onChange={setSev} />
          <FilterChip label="Status" options={[{ value: "open", label: "Open" }, { value: "in_progress", label: "In progress" }, { value: "resolved", label: "Resolved" }]} selected={status} onChange={setStatus} />
          <FilterChip label="More" options={[{ value: "kev", label: "KEV listed" }, { value: "prioritized", label: "Prioritized" }, { value: "overdue", label: "Past SLA" }]} selected={extra} onChange={setExtra} />
          <span className="spacer" />
          {sel.length > 0 && <button className="btn sm primary" onClick={() => setTicket(true)}><Icon name="ticket" size={14} /> Create ticket ({sel.length})</button>}
          <button className="btn sm" onClick={async () => { const ok = await copyText(toCsv(rows.map((v) => ({ cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss, risk: v.score.risk.toFixed(2), kev: v.kev ? "yes" : "no", status: v.status, sla_due: v.status === "resolved" ? "" : dueDate(v, sla).toISOString().slice(0, 10) })))); toast(ok ? `Copied ${rows.length} vulnerabilities as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy CSV</button>
        </>} />
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <CreateTicketModal open={ticket} onClose={() => { setTicket(false); setSel([]); }} vulnIds={sel} assetIds={[...new Set(s.vulns.filter((v) => sel.includes(v.id)).flatMap((v) => v.assetIds.filter((id) => s.assetIds.has(id))))]} defaultTitle={`${s.lob.name}: remediate ${sel.length} vulnerabilities`} />
    </>
  );
}

/* ------------------------------------------------------------------ assets */
function AssetsTab({ s }: { s: LobStats }) {
  const g = useEntities();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [cls, setCls] = useState<string[]>([]);
  const [env, setEnv] = useState<string[]>([]);
  const [assetId, setAssetId] = useState<string | null>(null);
  const base = g.records.filter((r) => s.assetIds.has(r.id));
  const rows = base.filter((r) => (!q || `${r.displayName} ${r.ip ?? ""} ${r.email ?? ""} ${r.osVersion ?? ""}`.toLowerCase().includes(q.toLowerCase())) && (!cls.length || cls.includes(r._class)) && (!env.length || env.includes(String(r.environment))));
  const keys = ["displayName", "_class", "hostname", "ip", "osVersion", "nodeType", "environment", "criticality", "managed", "openVulnCount", "criticalVulnCount", "maxRisk", "lastSeen"];
  return (
    <>
      <DataTable rows={rows} columns={columnsFor(keys)} rowKey={(r) => r.id} onRowClick={(r) => setAssetId(r.id)} pageSize={25} initialSort={{ key: "maxRisk", dir: "desc" }}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search name, IP, OS" />
          <FilterChip label="Class" options={[{ value: "UnifiedDevice", label: "UnifiedDevice", count: base.filter((r) => r._class === "UnifiedDevice").length }, { value: "UnifiedIdentity", label: "UnifiedIdentity", count: base.filter((r) => r._class === "UnifiedIdentity").length }]} selected={cls} onChange={setCls} />
          <FilterChip label="Environment" options={["prod", "uat", "dev"]} selected={env} onChange={setEnv} />
          <span className="spacer" />
          <Link to={`/assets?lob=${encodeURIComponent(s.lob.name.replace(/[^A-Za-z0-9]/g, ""))}`} className="btn sm ghost"><Icon name="compass" size={14} /> Open in explorer</Link>
          <button className="btn sm" onClick={async () => { const ok = await copyText(toCsv(rows.map((r) => ({ name: r.displayName, class: r._class, ip: r.ip ?? "", os: r.osVersion ?? "", criticality: r.criticality, open_vulns: r.openVulnCount ?? "" })))); toast(ok ? `Copied ${rows.length} assets as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy CSV</button>
        </>}
        empty={<EmptyState icon="server" title="No assets in this line of business" body="Upload an inventory, or move assets here from the asset drawer." />} />
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </>
  );
}

/* ------------------------------------------------------------------ contacts */
function ContactsTab({ s }: { s: LobStats }) {
  const contacts = contactsSlice.use().filter((c) => c.lobs.includes(s.lob.name));
  const types = contactTypesSlice.use();
  return (
    <section className="card">
      <div className="card-head"><div className="grow"><h3>Contacts for {s.lob.name}</h3><div className="sub">Who is notified and escalated to for this line of business. Contacts are managed in settings.</div></div><Link to="/configure/contacts" className="btn sm"><Icon name="external" size={14} /> Manage contacts</Link></div>
      <div className="card-body">
        {contacts.length ? (
          <div className="mtable">
            <div className="mhead" style={{ gridTemplateColumns: "1.4fr 1.4fr 1fr 1.1fr 1fr 90px" }}><span>Name</span><span>Email</span><span>Organization</span><span>Type</span><span>Role</span><span>Primary</span></div>
            {contacts.map((c) => {
              const t = types.find((x) => x.id === c.typeId);
              return (
                <div key={c.id} className="mrow" style={{ gridTemplateColumns: "1.4fr 1.4fr 1fr 1.1fr 1fr 90px" }}>
                  <span className="row" style={{ gap: 8 }}><Avatar name={c.name} size="sm" /><span className="strong" style={{ fontWeight: 500 }}>{c.name}</span></span>
                  <span className="muted ellipsis">{c.email}{c.phone ? ` · ${c.phone}` : ""}</span>
                  <span>{c.organization}</span>
                  <span>{t ? <span className="badge" style={{ background: t.color + "1f", color: t.color }}>{t.name}</span> : <span className="faint">—</span>}</span>
                  <span className="muted">{c.role}</span>
                  <span>{c.isPrimary ? <span className="badge tone-low">Primary</span> : <span className="faint">—</span>}</span>
                </div>
              );
            })}
          </div>
        ) : <EmptyState icon="users" title="No contacts cover this line of business" body="Add an OEM, MSP, owner or escalation contact and tag it with this line of business." action={<Link to="/configure/contacts" className="btn primary sm">Add a contact</Link>} />}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ uploads */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [], cur = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; continue; }
    if (c === '"') q = true;
    else if (c === ",") { row.push(cur.trim()); cur = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(cur.trim()); if (row.some((x) => x)) rows.push(row); row = []; cur = ""; }
    else cur += c;
  }
  row.push(cur.trim()); if (row.some((x) => x)) rows.push(row);
  return rows;
}

const STAGES = ["Uploading", "Parsing", "Matching hosts to inventory", "Deduplicating findings", "Scoring"];

function UploadsTab({ s, onMap }: { s: LobStats; onMap: (id: string) => void }) {
  const uploads = uploadsSlice.use().filter((u) => u.lobId === s.lob.id);
  const toast = useToast();
  const input = useRef<HTMLInputElement>(null);
  const [kind, setKind] = useState<"scan" | "inventory">("scan");
  const [drag, setDrag] = useState(false);
  const [job, setJob] = useState<{ name: string; pct: number; stage: number } | null>(null);
  const [del, setDel] = useState<UploadRecord | null>(null);
  const timer = useRef<number>();
  useEffect(() => () => window.clearInterval(timer.current), []);

  const handle = (file: File) => {
    const ext = file.name.split(".").pop()?.toLowerCase() ?? "";
    if (!["nessus", "csv", "xlsx", "xml"].includes(ext)) { toast("Use a .nessus, .csv or .xlsx file", "alert"); return; }
    const format: UploadRecord["format"] = ext === "csv" ? "csv" : ext === "xlsx" ? "xlsx" : "nessus";
    const k: UploadRecord["kind"] = format === "nessus" ? "scan" : kind;
    const finish = (rec: Omit<UploadRecord, "id" | "lobId" | "fileName" | "format" | "sizeBytes" | "uploadedAt" | "uploadedBy" | "kind">) => {
      let pct = 0;
      setJob({ name: file.name, pct: 0, stage: 0 });
      window.clearInterval(timer.current);
      timer.current = window.setInterval(() => {
        pct = Math.min(100, pct + 4 + Math.random() * 9);
        setJob({ name: file.name, pct, stage: Math.min(STAGES.length - 1, Math.floor(pct / (100 / STAGES.length))) });
        if (pct >= 100) {
          window.clearInterval(timer.current);
          const id = uid("up");
          uploadsSlice.set((l) => [{ id, lobId: s.lob.id, fileName: file.name, format, kind: k, sizeBytes: file.size, uploadedAt: new Date().toISOString(), uploadedBy: "tapasvi@telecomsec.io", ...rec }, ...l]);
          logActivity(`uploaded ${file.name} to ${s.lob.name}`, undefined, `/lobs/${s.lob.id}?tab=uploads`);
          setJob(null);
          if (rec.status === "awaiting_mapping") { toast(`${file.name}: ${rec.columns?.length} columns detected. Map them to inventory fields.`, "columns"); onMap(id); }
          else toast(rec.status === "failed" ? `${file.name} could not be parsed` : `${file.name}: ${rec.hosts} hosts, ${rec.findings} findings, ${rec.newVulns} new vulnerabilities`, rec.status === "failed" ? "alert" : "checkCircle");
        }
      }, 160);
    };
    const reader = new FileReader();
    reader.onerror = () => toast("The file could not be read", "alert");
    if (format === "xlsx") {
      const est = Math.max(5, Math.round(file.size / 140));
      finish(k === "inventory"
        ? { status: "awaiting_mapping", hosts: Math.min(est, s.devices || est), findings: 0, newVulns: 0, columns: ["Hostname", "IP Address", "Node Type", "Owner", "Criticality", "Vendor", "Environment", "Site"], rows: [], note: "Columns read from the first sheet" }
        : { status: "completed", hosts: Math.min(Math.round(est / 8) + 1, Math.max(1, s.devices)), findings: est, newVulns: Math.round(est / 40), note: "Parsed from the first sheet" });
      return;
    }
    reader.onload = () => {
      const text = String(reader.result ?? "");
      if (format === "nessus") {
        const hosts = (text.match(/<ReportHost\b/g) ?? []).length;
        const items = (text.match(/<ReportItem\b/g) ?? []).length;
        if (!hosts && !items && !/NessusClientData/.test(text)) { finish({ status: "failed", hosts: 0, findings: 0, newVulns: 0, note: "Not a Nessus v2 export" }); return; }
        finish({ status: "completed", hosts, findings: items, newVulns: Math.round(items * 0.06) });
        return;
      }
      const rows = parseCsv(text);
      if (rows.length < 1) { finish({ status: "failed", hosts: 0, findings: 0, newVulns: 0, note: "The file is empty" }); return; }
      const [header, ...body] = rows;
      if (k === "inventory") {
        finish({ status: "awaiting_mapping", hosts: body.length, findings: 0, newVulns: 0, columns: header, rows: body.slice(0, 500) });
      } else {
        const hostCol = header.findIndex((h) => /host|ip|asset/i.test(h));
        const hosts = hostCol >= 0 ? new Set(body.map((r) => r[hostCol])).size : Math.max(1, Math.round(body.length / 6));
        finish({ status: "completed", hosts, findings: body.length, newVulns: Math.round(body.length * 0.05) });
      }
    };
    reader.readAsText(file);
  };

  const cols: Column<UploadRecord>[] = [
    { key: "file", header: "File", sort: (u) => u.fileName, render: (u) => <div className="row" style={{ gap: 8 }}><Icon name="file" size={16} /><div><div className="strong" style={{ fontWeight: 500 }}>{u.fileName}</div><div className="faint xs">{(u.sizeBytes / 1024 / 1024).toFixed(u.sizeBytes > 1_000_000 ? 1 : 2)} MB · {u.format}{u.note ? ` · ${u.note}` : ""}</div></div></div> },
    { key: "kind", header: "Type", sort: (u) => u.kind, render: (u) => <span className={`badge tone-${u.kind === "scan" ? "info" : "violet"}`}>{u.kind === "scan" ? "Scan results" : "Inventory"}</span> },
    { key: "hosts", header: "Hosts", align: "right", sort: (u) => u.hosts, render: (u) => <span className="mono small">{u.hosts}</span> },
    { key: "findings", header: "Findings", align: "right", sort: (u) => u.findings, render: (u) => <span className="mono small">{u.kind === "scan" ? u.findings : "—"}</span> },
    { key: "new", header: "New vulns", align: "right", sort: (u) => u.newVulns, render: (u) => <span className="mono small">{u.kind === "scan" ? u.newVulns : u.matched !== undefined ? `${u.matched} matched` : "—"}</span> },
    { key: "status", header: "Status", sort: (u) => u.status, render: (u) => <span className={`badge tone-${u.status === "completed" || u.status === "mapped" ? "low" : u.status === "failed" ? "crit" : "high"}`}>{u.status === "awaiting_mapping" ? "Awaiting mapping" : u.status === "mapped" ? "Mapped" : u.status === "failed" ? "Failed" : "Completed"}</span> },
    { key: "by", header: "Uploaded", sort: (u) => u.uploadedAt, render: (u) => <span className="muted">{personName(u.uploadedBy)} · {ago(u.uploadedAt)}</span> },
    { key: "act", header: "", render: (u) => <span onClick={(e) => e.stopPropagation()}><Menu items={[
      ...(u.kind === "inventory" ? [{ label: u.status === "awaiting_mapping" ? "Map columns" : "Edit mapping", icon: "columns", onClick: () => onMap(u.id) }] : []),
      { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(u) },
    ]} /></span> },
  ];
  return (
    <>
      <section className="card pad col" style={{ gap: 14 }}>
        <div className="row"><div className="grow"><h3 style={{ fontSize: 15 }}>Upload to {s.lob.name}</h3><div className="muted small">Nessus (.nessus) scan exports, or CSV / Excel files of scan results or asset inventory.</div></div>
          <span className="muted small">CSV / Excel contains</span><Seg size="sm" value={kind} onChange={setKind} options={[{ value: "scan", label: "Scan results" }, { value: "inventory", label: "Asset inventory" }]} /></div>
        <div className={`as-drop${drag ? " on" : ""}`} onClick={() => !job && input.current?.click()}
          onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={(e) => { e.preventDefault(); setDrag(false); const f = e.dataTransfer.files?.[0]; if (f && !job) handle(f); }}>
          {job ? (
            <div className="col" style={{ gap: 8, width: "min(460px, 100%)" }}>
              <div className="row"><Icon name="file" size={16} /><span className="strong grow ellipsis">{job.name}</span><span className="mono small">{Math.round(job.pct)}%</span></div>
              <Progress value={job.pct} color="var(--primary)" />
              <div className="muted small">{STAGES[job.stage]}…</div>
            </div>
          ) : (
            <>
              <span className="as-drop-ico"><Icon name="upload" size={22} /></span>
              <div className="strong">Drop a file here or click to browse</div>
              <div className="muted small">.nessus · .csv · .xlsx, up to 200 MB</div>
            </>
          )}
        </div>
        <input ref={input} type="file" accept=".nessus,.csv,.xlsx,.xml" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) handle(f); e.target.value = ""; }} />
      </section>
      <DataTable rows={uploads} columns={cols} rowKey={(u) => u.id} pageSize={15} initialSort={{ key: "by", dir: "desc" }} onRowClick={(u) => u.kind === "inventory" && onMap(u.id)}
        toolbar={<><span className="strong">Upload history</span><span className="chip-count">{uploads.length}</span></>}
        empty={<EmptyState icon="upload" title="No uploads yet" body="Upload a scan export or an inventory file to populate this line of business." />} />
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger title={`Delete ${del?.fileName}?`} confirmLabel="Delete upload"
        body="The upload record and its parsed rows are removed. Findings already merged into vulnerabilities stay until the next scan." onConfirm={() => { uploadsSlice.set((l) => l.filter((x) => x.id !== del?.id)); toast("Upload deleted"); }} />
    </>
  );
}

/* ------------------------------------------------------------------ inventory mapping */
const GUESS: Record<string, RegExp> = {
  nodeType: /node|type|role|function/i, owner: /owner|contact|responsible|email/i, criticality: /critical|priority|tier|importance/i, oem: /hardware|hw|oem|vendor|manufacturer/i,
  appOem: /software|application|app|sw/i, environment: /env/i, region: /site|region|location|dc|datacent/i, domain: /domain|circle|zone|segment/i,
};

function MappingTab({ s, initialUpload }: { s: LobStats; initialUpload?: string }) {
  const uploads = uploadsSlice.use().filter((u) => u.lobId === s.lob.id && u.kind === "inventory");
  const mappings = inventoryMappingsSlice.use();
  const saved = mappings.find((m) => m.lobId === s.lob.id);
  const toast = useToast();
  const [uploadId, setUploadId] = useState<string>(initialUpload && uploads.some((u) => u.id === initialUpload) ? initialUpload : saved?.uploadId && uploads.some((u) => u.id === saved.uploadId) ? saved.uploadId : uploads[0]?.id ?? "");
  const up = uploads.find((u) => u.id === uploadId);
  const columns = up?.columns ?? [];
  const autoMap = (cols: string[]) => {
    const f: Record<string, string> = {};
    for (const fld of INVENTORY_FIELDS) { const c = cols.find((h) => GUESS[fld.key]?.test(h) && !Object.values(f).includes(h)); if (c) f[fld.key] = c; }
    const hostCol = cols.find((h) => /host|fqdn|name/i.test(h)) ?? cols.find((h) => /ip/i.test(h)) ?? cols[0] ?? "";
    return { fields: f, hostIdColumn: hostCol, hostIdField: (/ip/i.test(hostCol) && !/host/i.test(hostCol) ? "ip" : "hostname") as InventoryMapping["hostIdField"] };
  };
  const initial = (): Omit<InventoryMapping, "lobId" | "updatedAt"> => {
    if (saved && columns.length && Object.values(saved.fields).every((c) => columns.includes(c)) && columns.includes(saved.hostIdColumn)) return { ...saved, uploadId };
    return { uploadId, ...autoMap(columns) };
  };
  const [m, setM] = useState(initial);
  useEffect(() => { setM(initial()); }, [uploadId]); // eslint-disable-line react-hooks/exhaustive-deps

  const assets = assetsSlice.use();
  const lobAssets = assets.filter((a) => a.lob === s.lob.name && a.class === "UnifiedDevice");
  const idx = (col?: string) => (col ? columns.indexOf(col) : -1);
  const findAsset = (row: string[]) => {
    const v = (row[idx(m.hostIdColumn)] ?? "").trim().toLowerCase();
    if (!v) return undefined;
    return lobAssets.find((a) => (m.hostIdField === "ip" ? a.ip : m.hostIdField === "deviceId" ? a.deviceId : a.hostname ?? a.displayName)?.toLowerCase() === v)
      ?? assets.find((a) => a.class === "UnifiedDevice" && (m.hostIdField === "ip" ? a.ip : m.hostIdField === "deviceId" ? a.deviceId : a.hostname)?.toLowerCase() === v);
  };
  const rows = up?.rows ?? [];
  const matches = rows.map(findAsset);
  const matched = matches.filter(Boolean).length;

  const save = (apply: boolean) => {
    const rec: InventoryMapping = { lobId: s.lob.id, uploadId, hostIdColumn: m.hostIdColumn, hostIdField: m.hostIdField, fields: m.fields, updatedAt: new Date().toISOString(), appliedAt: apply ? new Date().toISOString() : saved?.appliedAt };
    inventoryMappingsSlice.set((l) => [...l.filter((x) => x.lobId !== s.lob.id), rec]);
    if (!apply) { toast("Mapping saved for " + s.lob.name); return; }
    const get = (row: string[], key: string) => { const i = idx(m.fields[key]); return i >= 0 ? (row[i] ?? "").trim() : ""; };
    const updates = new Map<string, Partial<Asset>>();
    rows.forEach((row, i) => {
      const a = matches[i]; if (!a) return;
      const ch: Partial<Asset> = { lob: s.lob.name };
      const nt = get(row, "nodeType"); if (nt) ch.nodeType = nt;
      const ow = get(row, "owner"); if (ow.includes("@")) ch.owner = ow.toLowerCase();
      const cr = parseInt(get(row, "criticality"), 10); if (cr >= 1 && cr <= 5) ch.criticality = cr as Asset["criticality"];
      const oem = get(row, "oem"); if (oem) ch.oem = oem;
      const env = get(row, "environment").toLowerCase(); if (["prod", "uat", "dev"].includes(env)) ch.environment = env as Asset["environment"];
      const reg = get(row, "region"); if (reg) ch.region = reg;
      const extraTags = [get(row, "domain") && `domain:${get(row, "domain").toLowerCase()}`, get(row, "appOem") && `app:${get(row, "appOem").toLowerCase().replace(/\s+/g, "-")}`].filter(Boolean) as string[];
      if (extraTags.length) ch.tags = [...new Set([...a.tags.filter((t) => !t.startsWith("domain:") && !t.startsWith("app:")), ...extraTags])];
      updates.set(a.id, ch);
    });
    assetsSlice.set((l) => l.map((a) => (updates.has(a.id) ? { ...a, ...updates.get(a.id) } : a)));
    uploadsSlice.set((l) => l.map((u) => (u.id === uploadId ? { ...u, status: "mapped", matched: updates.size } : u)));
    logActivity(`applied the inventory mapping for ${s.lob.name} (${updates.size} assets updated)`, undefined, `/lobs/${s.lob.id}?tab=mapping`);
    toast(`${updates.size} assets updated · ${rows.length - updates.size} rows had no matching host`);
  };

  if (!uploads.length) return <div className="card"><EmptyState icon="columns" title="No inventory uploads yet" body="Upload a CSV or Excel export of your CMDB on the Uploads tab, then map its columns to inventory fields here." /></div>;
  const colOptions = [{ value: "", label: "— Not mapped —" }, ...columns.map((c) => ({ value: c, label: c }))];
  const sample = (col?: string) => { const i = idx(col); return i >= 0 ? rows.slice(0, 3).map((r) => r[i]).filter(Boolean).join(", ") : ""; };
  return (
    <div className="col" style={{ gap: 16 }}>
      <section className="card pad col" style={{ gap: 14 }}>
        <div className="row wrap" style={{ gap: 12 }}>
          <div className="grow"><h3 style={{ fontSize: 15 }}>Map inventory columns</h3><div className="muted small">Tell the platform which column identifies the host and which columns carry node type, owner and criticality. The mapping is saved for {s.lob.name} and reused for its next upload.</div></div>
          <Select value={uploadId} onChange={setUploadId} options={uploads.map((u) => ({ value: u.id, label: `${u.fileName} · ${ago(u.uploadedAt)}` }))} style={{ width: 300 }} size="sm" />
        </div>
        {up?.status === "awaiting_mapping" && <div className="callout warn" style={{ padding: "10px 14px" }}><Icon name="info" size={16} style={{ marginTop: 2 }} /><div className="small grow">This file has not been mapped yet, so its {up.hosts} rows have not updated any asset.</div></div>}
        <div className="grid g2">
          <div className="field"><label>Host identifier column</label><Select value={m.hostIdColumn} onChange={(v) => setM({ ...m, hostIdColumn: v })} options={columns} size="sm" /><div className="hint">Sample: {sample(m.hostIdColumn) || "—"}</div></div>
          <div className="field"><label>Matches asset property</label><Seg size="sm" value={m.hostIdField} onChange={(v) => setM({ ...m, hostIdField: v })} options={[{ value: "hostname", label: "Hostname / FQDN" }, { value: "ip", label: "IP address" }, { value: "deviceId", label: "Device ID" }]} /></div>
        </div>
        <div className="mtable">
          <div className="mhead" style={{ gridTemplateColumns: "1.1fr 1.3fr 1.6fr" }}><span>Inventory field</span><span>Column in file</span><span>Sample values</span></div>
          {INVENTORY_FIELDS.map((f) => (
            <div key={f.key} className="mrow" style={{ gridTemplateColumns: "1.1fr 1.3fr 1.6fr" }}>
              <div><div className="strong" style={{ fontWeight: 500 }}>{f.label}</div><div className="faint xs">{f.hint}</div></div>
              <Select value={m.fields[f.key] ?? ""} onChange={(v) => { const fields = { ...m.fields }; if (v) fields[f.key] = v; else delete fields[f.key]; setM({ ...m, fields }); }} options={colOptions} size="sm" />
              <span className="muted small ellipsis">{sample(m.fields[f.key]) || <span className="faint">—</span>}</span>
            </div>
          ))}
        </div>
        <div className="row wrap" style={{ gap: 8 }}>
          <button className="btn sm ghost" onClick={() => { setM({ ...m, ...autoMap(columns) }); toast("Columns auto-mapped by name"); }}><Icon name="sparkle" size={14} /> Auto-map</button>
          <span className="muted small grow">{rows.length ? <><b style={{ color: "var(--ink)" }}>{matched}</b> of {rows.length} rows match a known host{saved?.appliedAt ? ` · last applied ${ago(saved.appliedAt)}` : ""}</> : "No rows were parsed from this file; the mapping is saved for future uploads."}</span>
          <button className="btn sm" onClick={() => save(false)}>Save mapping</button>
          <button className="btn sm primary" disabled={!rows.length || !m.hostIdColumn} onClick={() => save(true)}><Icon name="check" size={14} /> Save and apply to {matched} assets</button>
        </div>
      </section>
      {rows.length > 0 && (
        <section className="card flat" style={{ overflow: "hidden" }}>
          <div className="tbl-toolbar"><span className="strong">Preview</span><span className="muted small">First 10 rows as they will be applied</span></div>
          <div className="tbl-wrap">
            <table className="tbl">
              <thead><tr><th>{m.hostIdColumn || "Host"}</th><th>Matched asset</th>{INVENTORY_FIELDS.filter((f) => m.fields[f.key]).map((f) => <th key={f.key}>{f.label}</th>)}</tr></thead>
              <tbody>
                {rows.slice(0, 10).map((r, i) => (
                  <tr key={i}>
                    <td className="mono small">{r[idx(m.hostIdColumn)]}</td>
                    <td>{matches[i] ? <span className="badge tone-low"><Icon name="check" size={12} />{matches[i]!.displayName}</span> : <span className="badge tone-neutral">No match</span>}</td>
                    {INVENTORY_FIELDS.filter((f) => m.fields[f.key]).map((f) => <td key={f.key}>{r[idx(m.fields[f.key])] || <span className="faint">—</span>}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
