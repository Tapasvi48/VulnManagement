/** Line-of-business workspace: overview, scoped vulnerabilities and assets, contacts, uploads and inventory mapping. */
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, ComposedChart, Legend, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { assetsSlice, ago, fmtDate, logActivity, personName, riskPct, STATUS_LABEL, type Asset, type ScoredVuln, type Severity } from "../../data/core";
import { filterExposures, getExposures, trend } from "../../data/history";
import { NOW } from "../../data/rng";
import { contactsSlice, contactTypesSlice, slaSlice } from "../../data/governance";
import { INVENTORY_FIELDS, inventoryMappingsSlice, uploadsSlice, type InventoryMapping, type UploadRecord } from "../../data/assets";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, copyText, CvssPill, DataTable, EmptyState, FilterChip, Kpi, PageHeader, Progress, SearchInput, Seg, Select, SeverityBadge, Tabs, toCsv, useToast, type Column } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { VulnDrawer } from "../../components/VulnDrawer";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { SendEmailModal } from "../../components/SendEmailModal";
import { BrandIcon, hasBrand } from "../../ui/brands";
import { useEntities } from "./model";
import { columnsFor, EdrPill, RiskScore, VulnCounts } from "./cells";
import { dueDate, LobModal, riskTone, slaDays, useLobStats, type LobStats } from "./Lobs";
import { LocalOnly } from "../../live/ui";
import { isLive } from "../../live/sync";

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
  const [emailOpen, setEmailOpen] = useState(false);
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
        <button className="btn sm" onClick={() => setEmailOpen(true)}><Icon name="mail" size={14} /> Send email</button>
        <button className="btn sm" onClick={() => setEdit(true)}><Icon name="pencil" size={14} /> Edit</button>
      </>} />
      <section className="card as-ws-head soft" style={{ ["--lob" as string]: s.lob.color }}>
        <span className="as-ws-ico"><Icon name="building" size={24} /></span>
        <div className="grow" style={{ minWidth: 0 }}>
          <div className="muted">{s.lob.description || "No description yet."}</div>
          <div className="row small wrap" style={{ gap: 10, marginTop: 6 }}>
            <Avatar name={personName(s.lob.owner)} size="sm" /><span>{personName(s.lob.owner)}</span>
            {s.lob.tenableRepository && <span className="tag mono">repo: {s.lob.tenableRepository}</span>}
            <span className="faint">Created {fmtDate(s.lob.createdAt)}</span>
          </div>
        </div>
        <div className="as-ws-sev">
          <div><div className="num as-big" style={{ color: s.bySev.Critical ? "var(--crit)" : undefined }}>{s.bySev.Critical}</div><div className="faint xs">Critical</div></div>
          <div><div className="num as-big" style={{ color: s.bySev.High ? "var(--high)" : undefined }}>{s.bySev.High}</div><div className="faint xs">High</div></div>
          <div><div className="mono as-big" style={{ color: riskTone(s.risk) }}>{s.risk}<span className="faint" style={{ fontSize: 12 }}>/100</span></div><div className="faint xs">Risk</div></div>
        </div>
      </section>
      <Tabs value={tab} onChange={setTab} tabs={[
        { value: "overview", label: "Overview" }, { value: "vulnerabilities", label: "Vulnerabilities", count: s.open.length }, { value: "assets", label: "Assets", count: s.assets },
        { value: "contacts", label: "Contacts", count: contacts.filter((c) => c.lobs.includes(s.lob.name)).length }, { value: "uploads", label: "Uploads", count: lobUploads.length }, { value: "mapping", label: "Inventory mapping" },
      ]} />
      {isLive() && (tab === "contacts" || tab === "uploads" || tab === "mapping") && (
        <div className="row" style={{ gap: 8, margin: "-4px 0 8px" }}>
          <LocalOnly what={tab === "contacts" ? "Contacts" : tab === "uploads" ? "Inventory uploads" : "Inventory mapping"} />
          {tab === "uploads" && <span className="faint xs">Scan files go to the backend under <Link to="/vulnerabilities/imports">Scan imports</Link>.</span>}
        </div>
      )}
      {tab === "overview" && <Overview s={s} onTab={setTab} />}
      {tab === "vulnerabilities" && <VulnsTab s={s} />}
      {tab === "assets" && <AssetsTab s={s} />}
      {tab === "contacts" && <ContactsTab s={s} />}
      {tab === "uploads" && <UploadsTab s={s} onMap={(id) => setParams({ tab: "mapping", upload: id })} />}
      {tab === "mapping" && <MappingTab s={s} initialUpload={params.get("upload") ?? undefined} />}
      {edit && <LobModal initial={s.lob} onClose={() => setEdit(false)} />}
      <SendEmailModal open={emailOpen} onClose={() => setEmailOpen(false)} context={{ kind: "lob", id: s.lob.id }} defaultTo={s.lob.owner ? [s.lob.owner] : undefined} />
    </div>
  );
}

/* ------------------------------------------------------------------ overview */
const TT = {
  contentStyle: { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 10, fontSize: 12, color: "var(--ink)", boxShadow: "var(--shadow-lg)", padding: "8px 10px" },
  labelStyle: { color: "var(--ink)", fontWeight: 600 }, itemStyle: { color: "var(--ink-2)" }, cursor: { fill: "var(--surface-2)" },
};
const AX = { tickLine: false, axisLine: false, tick: { fill: "var(--ink-3)", fontSize: 11 } } as const;

/** Open exposures (vulnerability on an asset of this LOB) grouped by an asset property, split by severity. */
function useBreakdown(s: LobStats, prop: "oem" | "nodeType") {
  return useMemo(() => {
    const byId = new Map(assetsSlice.get().map((a) => [a.id, a]));
    const m = new Map<string, { name: string; Critical: number; High: number; Other: number; total: number }>();
    for (const v of s.open) for (const id of v.assetIds) {
      if (!s.assetIds.has(id)) continue;
      const a = byId.get(id); if (!a || a.class !== "UnifiedDevice") continue;
      const k = a[prop] ?? "Unknown";
      const row = m.get(k) ?? { name: k, Critical: 0, High: 0, Other: 0, total: 0 };
      if (v.severity === "Critical") row.Critical++; else if (v.severity === "High") row.High++; else row.Other++;
      row.total++; m.set(k, row);
    }
    return [...m.values()].sort((a, b) => b.Critical * 1000 + b.High * 10 + b.total / 100 - (a.Critical * 1000 + a.High * 10 + a.total / 100)).slice(0, 8);
  }, [s, prop]);
}

function BrandTick({ x, y, payload }: { x?: number; y?: number; payload?: { value: string } }) {
  const v = String(payload?.value ?? "");
  const brand = hasBrand(v);
  const max = brand ? 12 : 15;
  return (
    <g transform={`translate(${x ?? 0},${y ?? 0})`}>
      <title>{v}</title>
      <text x={-4} y={0} dy={4} textAnchor="end" fontSize={11.5} style={{ fill: "var(--ink-3)" }}>{v.length > max ? v.slice(0, max - 1) + "…" : v}</text>
      {brand && <g transform="translate(-112,-7)"><BrandIcon name={v} size={14} /></g>}
    </g>
  );
}

function Breakdown({ title, sub, data, brands }: { title: string; sub: string; data: { name: string; Critical: number; High: number; Other: number }[]; brands?: boolean }) {
  return (
    <section className="card">
      <div className="card-head"><div className="grow"><h3>{title}</h3><div className="sub">{sub}</div></div></div>
      <div className="card-body" style={{ height: Math.max(180, data.length * 30 + 40) }}>
        {data.length ? (
          <ResponsiveContainer>
            <BarChart data={data} layout="vertical" margin={{ top: 0, right: 12, left: 0, bottom: 0 }} barCategoryGap={6}>
              <CartesianGrid horizontal={false} stroke="var(--line)" />
              <XAxis type="number" allowDecimals={false} {...AX} />
              {brands
                ? <YAxis type="category" dataKey="name" width={118} {...AX} tick={<BrandTick />} />
                : <YAxis type="category" dataKey="name" width={110} {...AX} tickFormatter={(v: string) => (v.length > 15 ? v.slice(0, 14) + "…" : v)} />}
              <Tooltip {...TT} />
              <Bar dataKey="Critical" stackId="s" fill={SEV_FILL.Critical} maxBarSize={18} />
              <Bar dataKey="High" stackId="s" fill={SEV_FILL.High} maxBarSize={18} />
              <Bar dataKey="Other" name="Medium / low" stackId="s" fill="var(--surface-3)" radius={[0, 4, 4, 0]} maxBarSize={18} />
            </BarChart>
          </ResponsiveContainer>
        ) : <EmptyState icon="checkCircle" title="No open exposures" />}
      </div>
    </section>
  );
}

function Overview({ s, onTab }: { s: LobStats; onTab: (t: TabKey) => void }) {
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [assetId, setAssetId] = useState<string | null>(null);
  const [focus, setFocus] = useState<"both" | "Critical" | "High">("both");
  const [hq, setHq] = useState("");
  const sla = slaSlice.use();
  const g = useEntities();
  const assets = assetsSlice.use();
  const byId = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);
  const sevData = SEVS.map((sev) => ({ sev, count: s.bySev[sev] }));

  // open Critical + High vulnerabilities on this line's assets, with the OEMs and node types they hit here
  const hot = useMemo(() => s.open.filter((v) => v.severity === "Critical" || v.severity === "High").map((v) => {
    const here = v.assetIds.filter((id) => s.assetIds.has(id)).map((id) => byId.get(id)!).filter(Boolean);
    const oems = [...new Set(here.map((a) => a.oem).filter(Boolean) as string[])];
    const nts = [...new Set(here.map((a) => a.nodeType).filter(Boolean) as string[])];
    return { v, here: here.length, oems, nts };
  }), [s, byId]);
  const hotRows = hot.filter((h) => (focus === "both" || h.v.severity === focus) && (!hq || `${h.v.cve} ${h.v.title} ${h.oems.join(" ")} ${h.nts.join(" ")}`.toLowerCase().includes(hq.toLowerCase())));
  type Hot = (typeof hot)[number];
  const hotCols: Column<Hot>[] = [
    { key: "cve", header: "Vulnerability", sort: (h) => h.v.cve, render: (h) => <div style={{ maxWidth: 300 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{h.v.cve}</span>{h.v.kev && <span className="badge tone-crit">KEV</span>}</div><div className="muted small ellipsis" title={h.v.title}>{h.v.title}</div></div> },
    { key: "sev", header: "Severity", sort: (h) => (h.v.severity === "Critical" ? 2 : 1), render: (h) => <SeverityBadge severity={h.v.severity} /> },
    { key: "risk", header: "Risk /100", sort: (h) => h.v.score.risk, render: (h) => <RiskScore value={h.v.score.risk} fraction width={36} /> },
    { key: "assets", header: "Assets here", align: "right", sort: (h) => h.here, render: (h) => <span className="mono small">{h.here}</span> },
    { key: "oem", header: "OEM", sort: (h) => h.oems[0] ?? "", render: (h) => <Multi values={h.oems} brand /> },
    { key: "nt", header: "Node type", sort: (h) => h.nts[0] ?? "", render: (h) => <Multi values={h.nts} /> },
    { key: "status", header: "Status", sort: (h) => h.v.status, render: (h) => <span className={`badge tone-${h.v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[h.v.status]}</span> },
    { key: "owner", header: "Owner", sort: (h) => personName(h.v.assignee ?? s.lob.owner), render: (h) => <span className="row" style={{ gap: 6, maxWidth: 160 }}><Avatar name={personName(h.v.assignee ?? s.lob.owner)} size="sm" /><span className={`ellipsis small${h.v.assignee ? "" : " muted"}`} title={h.v.assignee ? personName(h.v.assignee) : `${personName(s.lob.owner)} (line owner)`}>{personName(h.v.assignee ?? s.lob.owner)}</span></span> },
    { key: "due", header: "SLA", sort: (h) => dueDate(h.v, sla).getTime(), render: (h) => { const d = dueDate(h.v, sla); const late = d.getTime() < Date.now(); return <span className={late ? "badge tone-crit" : "muted small"} title={`${slaDays(h.v.severity, sla)}-day SLA from first seen`}>{late ? "Overdue" : `due ${ago(d.toISOString())}`}</span>; } },
  ];

  const trendData = useMemo(() => {
    const list = filterExposures(getExposures(), { lob: [s.lob.name] });
    const from = new Date(NOW); from.setMonth(from.getMonth() - 11);
    return trend(list, from.getTime(), NOW, "month").map((p) => ({ label: p.label, New: p.opened, Closed: p.closed, Open: p.backlog }));
  }, [s.lob.name, assets]); // eslint-disable-line react-hooks/exhaustive-deps
  const newTotal = trendData.reduce((a, p) => a + p.New, 0), closedTotal = trendData.reduce((a, p) => a + p.Closed, 0);

  const byOem = useBreakdown(s, "oem");
  const byNt = useBreakdown(s, "nodeType");
  const riskyAssets = useMemo(() => g.records.filter((r) => s.assetIds.has(r.id) && r._class === "UnifiedDevice" && Number(r.openVulnCount ?? 0) > 0)
    .sort((a, b) => Number(b.maxRisk ?? 0) - Number(a.maxRisk ?? 0) || Number(b.criticalVulnCount ?? 0) - Number(a.criticalVulnCount ?? 0)).slice(0, 8), [g, s.assetIds]);
  const edr = useMemo(() => {
    const devs = assets.filter((a) => s.assetIds.has(a.id) && a.class === "UnifiedDevice");
    const m = new Map<string, number>();
    for (const a of devs) { const k = a.edrInstalled ? a.edrProduct ?? "Other EDR" : "No EDR"; m.set(k, (m.get(k) ?? 0) + 1); }
    return { total: devs.length, rows: [...m.entries()].sort((a, b) => (a[0] === "No EDR" ? 1 : 0) - (b[0] === "No EDR" ? 1 : 0) || b[1] - a[1]), missingCrit: devs.filter((a) => !a.edrInstalled && a.criticality >= 4).length };
  }, [assets, s.assetIds]);

  return (
    <>
      <div className="as-kpis">
        <Kpi value={s.assets} label="Assets" meta={`${s.devices} devices`} onClick={() => onTab("assets")} />
        <Kpi value={s.open.length} label="Open vulnerabilities" onClick={() => onTab("vulnerabilities")} />
        <Kpi value={<span style={{ color: s.bySev.Critical ? "var(--crit)" : undefined }}>{s.bySev.Critical}</span>} label="Critical" onClick={() => setFocus("Critical")} />
        <Kpi value={<span style={{ color: s.bySev.High ? "var(--high)" : undefined }}>{s.bySev.High}</span>} label="High" onClick={() => setFocus("High")} />
        <Kpi value={s.kev} label="KEV listed" />
        <Kpi value={`${s.sla}%`} label="SLA compliance" meta={`${s.overdue} past due`} />
        <Kpi value={`${s.edrCoverage}%`} label="EDR coverage" meta={`${edr.rows.find(([k]) => k === "No EDR")?.[1] ?? 0} devices without EDR`} />
        <Kpi value={<span className="mono" style={{ color: riskTone(s.risk) }}>{s.risk}<span className="faint" style={{ fontSize: 14 }}>/100</span></span>} label="Risk score" meta="Mean of the 10 riskiest" />
      </div>

      <div className="as-tblcard">
        <DataTable rows={hotRows} columns={hotCols} rowKey={(h) => h.v.id} onRowClick={(h) => setVulnId(h.v.id)} pageSize={10} initialSort={{ key: "risk", dir: "desc" }}
          toolbar={<>
            <div className="col" style={{ gap: 2, marginRight: 8 }}>
              <span className="strong" style={{ fontSize: 15 }}>Critical and high vulnerabilities</span>
              <span className="muted xs">Open on {s.lob.name} assets, riskiest first</span>
            </div>
            <Seg size="sm" value={focus} onChange={setFocus} options={[
              { value: "both", label: `Both ${hot.length}` }, { value: "Critical", label: `Critical ${s.bySev.Critical}` }, { value: "High", label: `High ${s.bySev.High}` },
            ]} />
            <span className="spacer" />
            <SearchInput value={hq} onChange={setHq} placeholder="CVE, title, OEM, node type" />
          </>}
          empty={<EmptyState icon="checkCircle" title={hot.length ? "Nothing matches" : "No open critical or high vulnerabilities"} body={hot.length ? "Change the severity or clear the search." : "This line of business has no open critical or high findings."} />} />
      </div>

      <div className="grid g2">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Open vulnerabilities by severity</h3><div className="sub">SLA: critical {sla.critical}d · high {sla.high}d · medium {sla.medium}d · low {sla.low}d</div></div></div>
          <div className="card-body" style={{ height: 250 }}>
            <ResponsiveContainer>
              <BarChart data={sevData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid vertical={false} stroke="var(--line)" />
                <XAxis dataKey="sev" {...AX} />
                <YAxis allowDecimals={false} {...AX} />
                <Tooltip {...TT} />
                <Bar dataKey="count" name="Open" radius={[6, 6, 0, 0]} maxBarSize={56}>{sevData.map((d) => <Cell key={d.sev} fill={SEV_FILL[d.sev]} />)}</Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>New vs closed, last 12 months</h3><div className="sub">{newTotal.toLocaleString()} new · {closedTotal.toLocaleString()} closed exposures on this line's assets</div></div></div>
          <div className="card-body" style={{ height: 250 }}>
            <ResponsiveContainer>
              <ComposedChart data={trendData} margin={{ top: 8, right: 8, left: -14, bottom: 0 }}>
                <CartesianGrid vertical={false} stroke="var(--line)" />
                <XAxis dataKey="label" {...AX} interval={1} />
                <YAxis allowDecimals={false} {...AX} />
                <Tooltip {...TT} />
                <Legend wrapperStyle={{ fontSize: 12, color: "var(--ink-3)" }} iconSize={9} />
                <Bar dataKey="New" fill={s.lob.color} fillOpacity={0.55} radius={[4, 4, 0, 0]} maxBarSize={16} />
                <Bar dataKey="Closed" fill="#16a34a" radius={[4, 4, 0, 0]} maxBarSize={16} />
                <Line type="monotone" dataKey="Open" name="Open backlog" stroke="var(--ink-2)" strokeWidth={2} dot={false} />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      <div className="grid g2">
        <Breakdown title="Open exposures by OEM" sub="Vulnerability × device, split by severity" data={byOem} brands />
        <Breakdown title="Open exposures by node type" sub="Where the critical and high findings sit" data={byNt} />
      </div>

      <div className="grid g2">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Top risky assets</h3><div className="sub">Devices ranked by their riskiest open vulnerability</div></div><button className="btn sm ghost" onClick={() => onTab("assets")}>View all</button></div>
          <div className="card-body" style={{ paddingTop: 6 }}>
            {riskyAssets.length ? riskyAssets.map((r) => (
              <div key={r.id} className="list-row" onClick={() => setAssetId(r.id)}>
                <div className="grow" style={{ minWidth: 0 }}>
                  <div className="strong ellipsis" style={{ fontWeight: 500 }} title={r.displayName}>{r.displayName}</div>
                  <div className="muted small ellipsis">{[r.nodeType, r.oem, r.hostType].filter(Boolean).join(" · ")}</div>
                </div>
                <span className="as-nowrap"><VulnCounts open={r.openVulnCount as number} crit={r.criticalVulnCount as number} high={r.highVulnCount as number} /></span>
                <span className="as-nowrap"><EdrPill installed={r.edrInstalled as boolean} product={r.edrProduct as string | undefined} /></span>
                <RiskScore value={Number(r.maxRisk ?? 0)} width={40} />
              </div>
            )) : <EmptyState icon="checkCircle" title="No device has open vulnerabilities" />}
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>EDR coverage</h3><div className="sub">{edr.total} devices · {s.edrCoverage}% run an EDR agent</div></div><Link className="btn sm ghost" to={`/assets/devices?lob=${encodeURIComponent(s.lob.name)}&edrInstalled=0`}>Devices without EDR</Link></div>
          <div className="card-body col" style={{ gap: 10 }}>
            <Progress value={s.edrCoverage} color={s.edrCoverage >= 80 ? "var(--low)" : s.edrCoverage >= 50 ? "#d4a106" : "var(--crit)"} style={{ height: 10 }} />
            {edr.rows.map(([k, n]) => (
              <div key={k} className="row" style={{ gap: 10 }}>
                <span className="small row" style={{ width: 190, gap: 6, minWidth: 0 }}>{k === "No EDR" ? <EdrPill installed={false} /> : <><BrandIcon name={k} size={16} /><span className="ellipsis" title={k}>{k}</span></>}</span>
                <div className="grow"><Progress value={edr.total ? (n / edr.total) * 100 : 0} color={k === "No EDR" ? "var(--crit)" : "var(--low)"} /></div>
                <span className="mono small" style={{ width: 34, textAlign: "right" }}>{n}</span>
              </div>
            ))}
            {edr.missingCrit > 0 && <div className="callout warn small" style={{ padding: "8px 12px" }}><Icon name="alert" size={15} style={{ marginTop: 2 }} /><span>{edr.missingCrit} device{edr.missingCrit === 1 ? "" : "s"} with criticality 4 or 5 have no EDR agent.</span></div>}
            <div className="section-label" style={{ marginTop: 4 }}>Top node types</div>
            <div className="row wrap" style={{ gap: 6 }}>{s.nodeTypes.slice(0, 10).map(([k, n]) => <span key={k} className="tag">{k} <span className="faint mono">{n}</span></span>)}{!s.nodeTypes.length && <span className="faint small">No devices yet</span>}</div>
          </div>
        </section>
      </div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </>
  );
}

function Multi({ values, brand }: { values: string[]; brand?: boolean }) {
  if (!values.length) return <span className="faint">—</span>;
  return <span className="row" style={{ gap: 4, maxWidth: 160 }} title={values.join(", ")}>{brand && hasBrand(values[0]) && <BrandIcon name={values[0]} size={15} />}<span className="ellipsis small">{values[0]}</span>{values.length > 1 && <span className="faint xs as-nowrap">+{values.length - 1}</span>}</span>;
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
    { key: "risk", header: "Risk /100", sort: (v) => v.score.risk, render: (v) => <RiskScore value={v.score.risk} fraction width={40} /> },
    { key: "assets", header: "Assets here", align: "right", sort: (v) => v.assetIds.filter((id) => s.assetIds.has(id)).length, render: (v) => <span className="mono small">{v.assetIds.filter((id) => s.assetIds.has(id)).length}</span> },
    { key: "status", header: "Status", sort: (v) => v.status, render: (v) => <span className={`badge tone-${v.status === "resolved" ? "low" : v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[v.status]}</span> },
    { key: "due", header: "SLA due", sort: (v) => dueDate(v, sla).getTime(), render: (v) => { if (v.status === "resolved") return <span className="faint">—</span>; const d = dueDate(v, sla); const late = d.getTime() < Date.now(); return <span className={late ? "badge tone-crit" : "muted"} title={`${slaDays(v.severity, sla)}-day SLA from first seen`}>{late ? `${ago(d.toISOString()).replace(" ago", "")} overdue` : `due ${ago(d.toISOString())}`}</span>; } },
    { key: "seen", header: "First seen", sort: (v) => v.firstSeen, render: (v) => <span className="muted">{fmtDate(v.firstSeen)}</span> },
  ];
  return (
    <>
      <div className="as-tblcard"><DataTable rows={rows} columns={cols} rowKey={(v) => v.id} onRowClick={(v) => setVulnId(v.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={25} initialSort={{ key: "risk", dir: "desc" }}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search CVE, title or product" />
          <FilterChip label="Severity" options={SEVS} selected={sev} onChange={setSev} />
          <FilterChip label="Status" options={[{ value: "open", label: "Open" }, { value: "in_progress", label: "In progress" }, { value: "resolved", label: "Resolved" }]} selected={status} onChange={setStatus} />
          <FilterChip label="More" options={[{ value: "kev", label: "KEV listed" }, { value: "prioritized", label: "Prioritized" }, { value: "overdue", label: "Past SLA" }]} selected={extra} onChange={setExtra} />
          <span className="spacer" />
          {sel.length > 0 && <button className="btn sm primary" onClick={() => setTicket(true)}><Icon name="ticket" size={14} /> Create ticket ({sel.length})</button>}
          <button className="btn sm" onClick={async () => { const ok = await copyText(toCsv(rows.map((v) => ({ cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss, risk: riskPct(v.score.risk), kev: v.kev ? "yes" : "no", status: v.status, sla_due: v.status === "resolved" ? "" : dueDate(v, sla).toISOString().slice(0, 10) })))); toast(ok ? `Copied ${rows.length} vulnerabilities as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy CSV</button>
        </>} /></div>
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
  const [nt, setNt] = useState<string[]>([]);
  const [edr, setEdr] = useState<string[]>([]);
  const [hostT, setHostT] = useState<string[]>([]);
  const [assetId, setAssetId] = useState<string | null>(null);
  const base = g.records.filter((r) => s.assetIds.has(r.id));
  const opts = (k: string) => { const m = new Map<string, number>(); for (const r of base) if (r[k] !== undefined && r[k] !== null && r[k] !== "") m.set(String(r[k]), (m.get(String(r[k])) ?? 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([value, count]) => ({ value, label: value, count })); };
  const rows = base.filter((r) => (!q || `${r.displayName} ${r.ip ?? ""} ${r.email ?? ""} ${r.osVersion ?? ""} ${r.nodeType ?? ""} ${r.oem ?? ""}`.toLowerCase().includes(q.toLowerCase()))
    && (!cls.length || cls.includes(r._class)) && (!env.length || env.includes(String(r.environment))) && (!nt.length || nt.includes(String(r.nodeType)))
    && (!hostT.length || hostT.includes(String(r.hostType))) && (!edr.length || edr.includes(r.edrInstalled === undefined ? "na" : r.edrInstalled ? "yes" : "no")));
  const keys = ["displayName", "nodeType", "oem", "edrInstalled", "hostType", "openVulnCount", "topVuln", "maxRisk", "ip", "osVersion", "environment", "criticality", "lastSeen"];
  return (
    <>
      <div className="as-tblcard">
        <DataTable rows={rows} columns={columnsFor(keys)} rowKey={(r) => r.id} onRowClick={(r) => setAssetId(r.id)} pageSize={25} initialSort={{ key: "maxRisk", dir: "desc" }}
          toolbar={<>
            <SearchInput value={q} onChange={setQ} placeholder="Search name, IP, OS, OEM" />
            <FilterChip label="Node type" options={opts("nodeType")} selected={nt} onChange={setNt} searchable />
            <FilterChip label="EDR" options={[{ value: "yes", label: "Installed", count: base.filter((r) => r.edrInstalled === true).length }, { value: "no", label: "Not installed", count: base.filter((r) => r.edrInstalled === false).length }]} selected={edr} onChange={setEdr} />
            <FilterChip label="Host type" options={opts("hostType")} selected={hostT} onChange={setHostT} />
            <FilterChip label="Class" options={[{ value: "UnifiedDevice", label: "UnifiedDevice", count: base.filter((r) => r._class === "UnifiedDevice").length }, { value: "UnifiedIdentity", label: "UnifiedIdentity", count: base.filter((r) => r._class === "UnifiedIdentity").length }]} selected={cls} onChange={setCls} />
            <FilterChip label="Environment" options={["prod", "uat", "dev"]} selected={env} onChange={setEnv} />
            <span className="spacer" />
            <Link to={`/assets?lob=${encodeURIComponent(s.lob.name)}`} className="btn sm ghost"><Icon name="compass" size={14} /> Open in explorer</Link>
            <button className="btn sm" onClick={async () => { const ok = await copyText(toCsv(rows.map((r) => ({ name: r.displayName, class: r._class, node_type: r.nodeType ?? "", oem: r.oem ?? "", edr: r.edrInstalled ? r.edrProduct ?? "yes" : r.edrInstalled === false ? "none" : "", host_type: r.hostType ?? "", ip: r.ip ?? "", os: r.osVersion ?? "", criticality: r.criticality, open_vulns: r.openVulnCount ?? "", critical_vulns: r.criticalVulnCount ?? "", risk: r.maxRisk ?? "" })))); toast(ok ? `Copied ${rows.length} assets as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy CSV</button>
          </>}
          empty={<EmptyState icon="server" title="No assets match" body={base.length ? "Clear a filter or the search." : "Upload an inventory, or move assets here from the asset drawer."} />} />
      </div>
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
    { key: "act", header: "", render: (u) => <span className="row" style={{ gap: 2, justifyContent: "flex-end" }} onClick={(e) => e.stopPropagation()}>
      {u.kind === "inventory" && <button className="icon-btn sm" title={u.status === "awaiting_mapping" ? "Map columns" : "Edit mapping"} aria-label={u.status === "awaiting_mapping" ? "Map columns" : "Edit mapping"} onClick={() => onMap(u.id)}><Icon name="columns" size={15} /></button>}
      <button className="icon-btn sm" title="Delete upload" aria-label={`Delete ${u.fileName}`} onClick={() => setDel(u)}><Icon name="trash" size={15} /></button>
    </span> },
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
      <div className="as-tblcard"><DataTable rows={uploads} columns={cols} rowKey={(u) => u.id} pageSize={15} initialSort={{ key: "by", dir: "desc" }} onRowClick={(u) => u.kind === "inventory" && onMap(u.id)}
        toolbar={<><span className="strong">Upload history</span><span className="chip-count">{uploads.length}</span></>}
        empty={<EmptyState icon="upload" title="No uploads yet" body="Upload a scan export or an inventory file to populate this line of business." />} /></div>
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
  /** Match a row to one asset. IPs are not identities: an IP only matches inside this line of business and only
   *  when exactly one device there reports it (a VM can share its KVM host's IP; other LOBs reuse the range). */
  const findAsset = (row: string[]): { asset?: Asset; ambiguous?: number } => {
    const v = (row[idx(m.hostIdColumn)] ?? "").trim().toLowerCase();
    if (!v) return {};
    if (m.hostIdField === "ip") {
      const hits = lobAssets.filter((a) => a.ip?.toLowerCase() === v);
      return hits.length === 1 ? { asset: hits[0] } : hits.length > 1 ? { ambiguous: hits.length } : {};
    }
    const key = (a: Asset) => (m.hostIdField === "deviceId" ? a.deviceId : a.hostname ?? a.displayName)?.toLowerCase();
    return { asset: lobAssets.find((a) => key(a) === v) ?? assets.find((a) => a.class === "UnifiedDevice" && key(a) === v) };
  };
  const rows = up?.rows ?? [];
  const results = rows.map(findAsset);
  const matches = results.map((r) => r.asset);
  const matched = matches.filter(Boolean).length;
  const ambiguous = results.filter((r) => r.ambiguous).length;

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
          <Select className="as-select" value={uploadId} onChange={setUploadId} options={uploads.map((u) => ({ value: u.id, label: `${u.fileName} · ${ago(u.uploadedAt)}` }))} style={{ width: 300, maxWidth: "100%" }} size="sm" />
        </div>
        {up?.status === "awaiting_mapping" && <div className="callout warn" style={{ padding: "10px 14px" }}><Icon name="info" size={16} style={{ marginTop: 2 }} /><div className="small grow">This file has not been mapped yet, so its {up.hosts} rows have not updated any asset.</div></div>}
        <div className="grid g2">
          <div className="field"><label>Host identifier column</label><Select className="as-select" value={m.hostIdColumn} onChange={(v) => setM({ ...m, hostIdColumn: v })} options={columns} size="sm" /><div className="hint">Sample: {sample(m.hostIdColumn) || "—"}</div></div>
          <div className="field"><label>Matches asset property</label><Seg size="sm" value={m.hostIdField} onChange={(v) => setM({ ...m, hostIdField: v })} options={[{ value: "hostname", label: "Hostname / FQDN" }, { value: "ip", label: "IP address" }, { value: "deviceId", label: "Device ID" }]} />
            {m.hostIdField === "ip" && <div className="hint">IPs match only inside {s.lob.name} and only when one device reports them. VMs that share their KVM host's IP stay unmatched rather than being merged.</div>}</div>
        </div>
        <div className="mtable">
          <div className="mhead" style={{ gridTemplateColumns: "1.1fr 1.3fr 1.6fr" }}><span>Inventory field</span><span>Column in file</span><span>Sample values</span></div>
          {INVENTORY_FIELDS.map((f) => (
            <div key={f.key} className="mrow" style={{ gridTemplateColumns: "1.1fr 1.3fr 1.6fr" }}>
              <div><div className="strong" style={{ fontWeight: 500 }}>{f.label}</div><div className="faint xs">{f.hint}</div></div>
              <Select className="as-select" value={m.fields[f.key] ?? ""} onChange={(v) => { const fields = { ...m.fields }; if (v) fields[f.key] = v; else delete fields[f.key]; setM({ ...m, fields }); }} options={colOptions} size="sm" />
              <span className="muted small ellipsis">{sample(m.fields[f.key]) || <span className="faint">—</span>}</span>
            </div>
          ))}
        </div>
        <div className="row wrap" style={{ gap: 8 }}>
          <button className="btn sm ghost" onClick={() => { setM({ ...m, ...autoMap(columns) }); toast("Columns auto-mapped by name"); }}><Icon name="sparkle" size={14} /> Auto-map</button>
          <span className="muted small grow">{rows.length ? <><b style={{ color: "var(--ink)" }}>{matched}</b> of {rows.length} rows match a known host{ambiguous ? ` · ${ambiguous} shared IP${ambiguous === 1 ? "" : "s"} left unmatched` : ""}{saved?.appliedAt ? ` · last applied ${ago(saved.appliedAt)}` : ""}</> : "No rows were parsed from this file; the mapping is saved for future uploads."}</span>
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
                    <td>{matches[i] ? <span className="badge tone-low"><Icon name="check" size={12} />{matches[i]!.displayName}</span> : results[i].ambiguous ? <span className="badge tone-high" title={`${results[i].ambiguous} devices in this line of business report this IP; assets are never merged on IP`}>Shared IP, not matched</span> : <span className="badge tone-neutral">No match</span>}</td>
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
