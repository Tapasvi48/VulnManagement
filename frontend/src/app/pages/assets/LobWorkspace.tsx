/**
 * Line-of-business workspace: header with owner and key numbers, then tabs for the overview, top risks,
 * every vulnerability, assets by node type and OEM, remediation progress and SLA, tickets, contacts,
 * and imports with inventory mapping. Actions: assign owner, send email, create ticket, export CSV.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, ComposedChart, Legend, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { assetsSlice, ago, fmtDate, lobsSlice, logActivity, personName, riskPct, sessionSlice, STATUS_LABEL, ticketsSlice, type Asset, type ScoredVuln, type Severity, type Ticket } from "../../data/core";
import { closedBetween, filterExposures, getExposures, mttr, trend } from "../../data/history";
import { NOW } from "../../data/rng";
import { contactsSlice, contactTypesSlice } from "../../data/governance";
import { INVENTORY_FIELDS, inventoryMappingsSlice, uploadsSlice, type InventoryMapping, type UploadRecord } from "../../data/assets";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, copyText, CvssPill, DataTable, EmptyState, FilterChip, Kpi, Menu, PageHeader, Progress, SearchInput, Seg, Select, SeverityBadge, Tabs, toCsv, useToast, type Column } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { VulnDrawer } from "../../components/VulnDrawer";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { SendEmailModal } from "../../components/SendEmailModal";
import { BrandIcon, hasBrand } from "../../ui/brands";
import { useEntities } from "./model";
import { columnsFor, EdrPill, RiskScore, VulnCounts } from "./cells";
import { LobModal, LobTicketModal } from "./Lobs";
import { exportCsv, exportMessage, SEVS, slaDays, summaryRow, ticketSeed, useLobStats, type LobStats } from "./lob/model";
import { AssignOwnerModal, ExportMenu, HeatTable, LobMark, MixBar, RiskPill, SEV_VAR, StatCell } from "./lob/ui";
import { LiveBadge, LocalOnly } from "../../live/ui";
import { isLive, liveDataSlice, liveStatusSlice, loadScans } from "../../live/sync";
import { liveDeleteLob } from "../../live/writes";
import * as liveApi from "../../live/api";
import { TicketStatusBadge, Priority, TICKET_TONE } from "../remediation/shared";

type TabKey = "overview" | "risks" | "vulnerabilities" | "assets" | "remediation" | "tickets" | "contacts" | "imports";
type ImportView = "uploads" | "mapping" | "scans";
const TABS: TabKey[] = ["overview", "risks", "vulnerabilities", "assets", "remediation", "tickets", "contacts", "imports"];
const SEV_FILL: Record<Severity, string> = { Critical: "#dc2626", High: "#ea580c", Medium: "#eab308", Low: "#16a34a" };
const DAY = 86_400_000;

/** Older links: ?tab=uploads and ?tab=mapping open the imports tab on that view. */
function readTab(raw: string | null): { tab: TabKey; view?: ImportView } {
  if (raw === "uploads" || raw === "mapping") return { tab: "imports", view: raw };
  return { tab: TABS.includes(raw as TabKey) ? (raw as TabKey) : "overview" };
}

export function LobWorkspace() {
  const { lobId } = useParams();
  const stats = useLobStats();
  const s = stats.find((x) => x.lob.id === lobId);
  const [params, setParams] = useSearchParams();
  const nav = useNavigate();
  const toast = useToast();
  const status = liveStatusSlice.use();
  const [dialog, setDialog] = useState<"edit" | "owner" | "email" | "ticket" | "delete" | null>(null);
  const { tab, view: legacyView } = readTab(params.get("tab"));
  const view: ImportView = (params.get("view") as ImportView) || legacyView || "uploads";
  const setTab = (t: TabKey, extra?: Record<string, string>) => setParams(t === "overview" && !extra ? {} : { tab: t, ...extra });
  const uploads = uploadsSlice.use();
  const contacts = contactsSlice.use();

  if (!s) {
    const loading = isLive() && (!status.lobs || status.lobs.state === "loading" || status.lobs.state === "idle");
    return (
      <div className="page"><PageHeader title="Line of business" back={{ label: "Lines of business", to: "/lobs" }} />
        <div className="card">{loading
          ? <EmptyState icon="building" title="Loading the line of business…" />
          : <EmptyState icon="building" title="This line of business no longer exists" body="It may have been deleted or renamed." action={<button className="btn" onClick={() => nav("/lobs")}>All lines of business</button>} />}</div>
      </div>
    );
  }
  const lobUploads = uploads.filter((u) => u.lobId === s.lob.id);
  const lobContacts = contacts.filter((c) => c.lobs.includes(s.lob.name));
  const seed = ticketSeed(s);
  const exportRows = async (what: "vulns" | "assets" | "breaches" | "summary") => {
    const byId = new Map(assetsSlice.get().map((a) => [a.id, a]));
    const vrow = (v: ScoredVuln) => ({ cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss, risk_100: riskPct(v.score.risk), prioritized: v.score.prioritized ? "yes" : "no", kev: v.kev ? "yes" : "no", status: STATUS_LABEL[v.status], assignee: v.assignee ?? "", assets_here: v.assetIds.filter((id) => s.assetIds.has(id)).length, sla_due: s.due.get(v.id)?.toISOString().slice(0, 10) ?? (v.status === "resolved" ? "" : "exception"), first_seen: v.firstSeen.slice(0, 10) });
    const rows: Record<string, unknown>[] = what === "summary" ? [summaryRow(s)]
      : what === "vulns" ? s.open.map(vrow)
      : what === "breaches" ? s.open.filter((v) => { const d = s.due.get(v.id); return !!d && d.getTime() < Date.now(); }).map(vrow)
      : [...s.assetIds].map((id) => byId.get(id)).filter(Boolean).map((a) => ({ name: a!.displayName, class: a!.class, node_type: a!.nodeType ?? "", oem: a!.oem ?? "", host_type: a!.hostType ?? "", ip: a!.ip ?? "", environment: a!.environment, criticality: a!.criticality, edr: a!.edrInstalled ? a!.edrProduct ?? "yes" : a!.edrInstalled === false ? "none" : "", owner: a!.owner ?? "" }));
    const label = { vulns: "open vulnerabilities", assets: "assets", breaches: "SLA breaches", summary: "summary row" }[what];
    const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-${label}`, rows), rows.length, label);
    toast(msg, icon);
  };
  const live = isLive();
  const ownerName = s.lob.owner ? personName(s.lob.owner) : "";
  const policy = s.slaPolicy;
  return (
    <div className="page as-page">
      <PageHeader title={s.lob.name} crumbs={[{ label: "Lines of business", to: "/lobs" }]} actions={<>
        <button className="btn sm" onClick={() => setDialog("owner")}><Icon name="user" size={14} /> Assign owner</button>
        <button className="btn sm" onClick={() => setDialog("email")}><Icon name="mail" size={14} /> Send email</button>
        <button className="btn sm" onClick={() => setDialog("ticket")} disabled={!seed.vulnIds.length} title={seed.vulnIds.length ? `Prefilled with ${seed.vulnIds.length} vulnerabilities` : "No open critical, high or prioritized vulnerabilities"}><Icon name="ticket" size={14} /> Create ticket</button>
        <ExportMenu items={[
          { label: `Open vulnerabilities (${s.open.length})`, icon: "bug", onClick: () => void exportRows("vulns"), disabled: !s.open.length },
          { label: `SLA breaches (${s.overdue})`, icon: "clock", onClick: () => void exportRows("breaches"), disabled: !s.overdue },
          { label: `Assets (${s.assets})`, icon: "server", onClick: () => void exportRows("assets"), disabled: !s.assets },
          { label: "Summary row", icon: "table", onClick: () => void exportRows("summary") },
        ]} />
        <Menu items={[
          { label: "Edit details", icon: "pencil", onClick: () => setDialog("edit") },
          { label: "Upload scan or inventory", icon: "upload", onClick: () => setTab("imports", { view: "uploads" }) },
          { label: "Open in asset explorer", icon: "compass", onClick: () => nav(`/assets?lob=${encodeURIComponent(s.lob.name)}`) },
          { label: "Open in vulnerabilities", icon: "bug", onClick: () => nav(`/vulnerabilities?lob=${encodeURIComponent(s.lob.id)}&status=unresolved`) },
          { sep: true, label: "" },
          { label: "Delete line of business", icon: "trash", danger: true, onClick: () => setDialog("delete") },
        ]} />
      </>} />

      <section className="card lob-ws-head" style={{ ["--lob" as string]: s.lob.color }}>
        <div className="lob-ws-id">
          <LobMark lob={s.lob} size={44} />
          <div className="col grow" style={{ minWidth: 0, gap: 6 }}>
            <div className="muted lob-ws-desc">{s.lob.description || "No description yet."}</div>
            <div className="row wrap small" style={{ gap: 8 }}>
              <span className="lob-owner">
                {ownerName ? <><Avatar name={ownerName} size="sm" /><span className="col" style={{ minWidth: 0, lineHeight: 1.2 }}><span className="strong ellipsis">{ownerName}</span><span className="faint xs ellipsis">Owner · {s.lob.owner}</span></span></> : <span className="faint">No owner yet</span>}
                <button type="button" className="btn xs ghost" onClick={() => setDialog("owner")}>{ownerName ? "Change" : "Assign"}</button>
              </span>
              {s.lob.tenableRepository && <span className="tag mono" title="Tenable repository">repo: {s.lob.tenableRepository}</span>}
              <span className="tag" title={policy.note ?? (policy.source === "backend" ? "From the backend's remediation policy" : "Global SLA policy")}><Icon name="clock" size={12} />SLA {policy.critical}/{policy.high}/{policy.medium}/{policy.low} days{policy.source === "override" ? " · override" : ""}</span>
              <span className="faint xs">Created {fmtDate(s.lob.createdAt)}</span>
            </div>
          </div>
        </div>
        <div className="lob-ws-stats">
          <RiskPill value={s.risk} size="lg" />
          <StatCell label="Critical" value={s.bySev.Critical} tone={s.bySev.Critical ? "var(--crit)" : undefined} onClick={() => setTab("risks", { focus: "Critical" })} hint="Open critical vulnerabilities" />
          <StatCell label="High" value={s.bySev.High} tone={s.bySev.High ? "var(--high)" : undefined} onClick={() => setTab("risks", { focus: "High" })} hint="Open high vulnerabilities" />
          <StatCell label="Prioritized" value={s.prioritized} onClick={() => setTab("vulnerabilities", { more: "prioritized" })} hint="Open, at or above the risk threshold" />
          <StatCell label="KEV" value={s.kev} onClick={() => setTab("vulnerabilities", { more: "kev" })} hint="On the CISA KEV list" />
          <StatCell label="SLA breached" value={s.overdue} tone={s.overdue ? "var(--crit)" : undefined} onClick={() => setTab("remediation")} hint={`${s.sla}% within SLA`} />
          <StatCell label="EDR coverage" value={s.devices ? `${s.edrCoverage}%` : "—"} onClick={() => setTab("assets")} hint={`${s.devices} devices`} />
          <StatCell label="Assets" value={s.assets.toLocaleString()} onClick={() => setTab("assets")} />
        </div>
      </section>

      <Tabs value={tab} onChange={(t) => setTab(t)} tabs={[
        { value: "overview", label: "Overview" },
        { value: "risks", label: "Top risks", count: s.top.length },
        { value: "vulnerabilities", label: "Vulnerabilities", count: s.open.length },
        { value: "assets", label: "Assets", count: s.assets },
        { value: "remediation", label: "Remediation & SLA", count: s.overdue || undefined },
        { value: "tickets", label: "Tickets", count: s.openTickets || undefined },
        { value: "contacts", label: "Contacts", count: lobContacts.length },
        { value: "imports", label: "Imports & mapping", count: lobUploads.length || undefined },
      ]} />
      {live && (tab === "contacts" || (tab === "imports" && view !== "scans")) && (
        <div className="row wrap" style={{ gap: 8, margin: "-4px 0 0" }}>
          <LocalOnly what={tab === "contacts" ? "Contacts" : view === "uploads" ? "Inventory uploads" : "Inventory mapping"} />
          
        </div>
      )}
      {tab === "overview" && <Overview s={s} stats={stats} onTab={setTab} />}
      {tab === "risks" && <TopRisksTab key={params.get("focus") ?? ""} s={s} initialFocus={(params.get("focus") as "Critical" | "High" | null) ?? "both"} />}
      {tab === "vulnerabilities" && <VulnsTab key={params.get("more") ?? ""} s={s} initialMore={params.get("more") ? [params.get("more")!] : []} />}
      {tab === "assets" && <AssetsTab s={s} />}
      {tab === "remediation" && <RemediationTab s={s} onTicket={() => setDialog("ticket")} onEmail={() => setDialog("email")} />}
      {tab === "tickets" && <TicketsTab s={s} onCreate={() => setDialog("ticket")} canCreate={seed.vulnIds.length > 0} />}
      {tab === "contacts" && <ContactsTab s={s} onEmail={() => setDialog("email")} onOwner={() => setDialog("owner")} />}
      {tab === "imports" && <ImportsTab s={s} view={view} onView={(v) => setTab("imports", { view: v })} onMap={(id) => setTab("imports", { view: "mapping", upload: id })} initialUpload={params.get("upload") ?? undefined} />}

      {dialog === "edit" && <LobModal initial={s.lob} onClose={() => setDialog(null)} />}
      {dialog === "owner" && <AssignOwnerModal lob={s.lob} onClose={() => setDialog(null)} />}
      {dialog === "ticket" && <LobTicketModal s={s} onClose={() => setDialog(null)} />}
      <SendEmailModal open={dialog === "email"} onClose={() => setDialog(null)} context={{ kind: "lob", id: s.lob.id }} defaultTo={[...new Set([s.lob.owner, ...lobContacts.filter((c) => c.isPrimary).map((c) => c.email)].filter(Boolean))]} />
      <ConfirmDialog open={dialog === "delete"} onClose={() => setDialog(null)} danger title={`Delete ${s.lob.name}?`} confirmLabel="Delete line of business"
        body={live ? <>The line of business is deactivated on the backend and no longer listed. Its {s.assets} assets, vulnerabilities, tickets and scan history are kept.</> : <>The {s.assets} assets in this line of business become <b>Unassigned</b>. Vulnerabilities, tickets and upload history are kept.</>}
        onConfirm={() => {
          const { lob } = s;
          if (live) { void liveDeleteLob(lob.id).then(() => { toast(`${lob.name} deactivated`); nav("/lobs"); }, (e) => toast(`${lob.name} not deleted: ${e instanceof Error ? e.message : String(e)}`, "alert")); return; }
          lobsSlice.set((l) => l.filter((x) => x.id !== lob.id));
          assetsSlice.set((l) => l.map((a) => (a.lob === lob.name ? { ...a, lob: "Unassigned" } : a)));
          logActivity(`deleted line of business ${lob.name}`);
          toast(`${lob.name} deleted`);
          nav("/lobs");
        }} />
    </div>
  );
}

/* ------------------------------------------------------------------ shared chart bits */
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

function BreakdownChart({ data, brands }: { data: { name: string; Critical: number; High: number; Other: number }[]; brands?: boolean }) {
  if (!data.length) return <EmptyState icon="checkCircle" title="No open exposures" />;
  return (
    <div style={{ height: Math.max(180, data.length * 30 + 40) }}>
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
    </div>
  );
}

function useTrendData(s: LobStats) {
  const assets = assetsSlice.use();
  return useMemo(() => {
    const list = filterExposures(getExposures(), { lob: [s.lob.name] });
    const from = new Date(NOW); from.setMonth(from.getMonth() - 11);
    return trend(list, from.getTime(), NOW, "month").map((p) => ({ label: p.label, New: p.opened, Closed: p.closed, Open: p.backlog }));
  }, [s.lob.name, assets, s.vulns]); // eslint-disable-line react-hooks/exhaustive-deps
}

function dueBadge(d: Date | null | undefined, sev: Severity, days: number) {
  if (d === null) return <span className="badge tone-violet" title="An approved exception holds this vulnerability">Exception</span>;
  if (!d) return <span className="faint">—</span>;
  const late = d.getTime() < Date.now();
  return <span className={late ? "badge tone-crit" : "muted small"} title={`${days}-day SLA for ${sev.toLowerCase()} · due ${fmtDate(d.toISOString())}`}>{late ? `${ago(d.toISOString()).replace(" ago", "")} overdue` : `due ${ago(d.toISOString())}`}</span>;
}

function Multi({ values, brand }: { values: string[]; brand?: boolean }) {
  if (!values.length) return <span className="faint">—</span>;
  return <span className="row" style={{ gap: 4, maxWidth: 160 }} title={values.join(", ")}>{brand && hasBrand(values[0]) && <BrandIcon name={values[0]} size={15} />}<span className="ellipsis small">{values[0]}</span>{values.length > 1 && <span className="faint xs as-nowrap">+{values.length - 1}</span>}</span>;
}

/* ------------------------------------------------------------------ overview */
function Overview({ s, stats, onTab }: { s: LobStats; stats: LobStats[]; onTab: (t: TabKey, extra?: Record<string, string>) => void }) {
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [assetId, setAssetId] = useState<string | null>(null);
  const g = useEntities();
  const assets = assetsSlice.use();
  const lobs = lobsSlice.use();
  const trendData = useTrendData(s);
  const newTotal = trendData.reduce((a, p) => a + p.New, 0), closedTotal = trendData.reduce((a, p) => a + p.Closed, 0);
  const sevData = SEVS.map((sev) => ({ sev, count: s.bySev[sev] }));
  const riskyAssets = useMemo(() => g.records.filter((r) => s.assetIds.has(r.id) && r._class === "UnifiedDevice" && Number(r.openVulnCount ?? 0) > 0)
    .sort((a, b) => Number(b.maxRisk ?? 0) - Number(a.maxRisk ?? 0) || Number(b.criticalVulnCount ?? 0) - Number(a.criticalVulnCount ?? 0)).slice(0, 8), [g, s.assetIds]);
  const edr = useMemo(() => {
    const devs = assets.filter((a) => s.assetIds.has(a.id) && a.class === "UnifiedDevice");
    const m = new Map<string, number>();
    for (const a of devs) { const k = a.edrInstalled ? a.edrProduct ?? "Other EDR" : "No EDR"; m.set(k, (m.get(k) ?? 0) + 1); }
    return { total: devs.length, rows: [...m.entries()].sort((a, b) => (a[0] === "No EDR" ? 1 : 0) - (b[0] === "No EDR" ? 1 : 0) || b[1] - a[1]), missingCrit: devs.filter((a) => !a.edrInstalled && a.criticality >= 4).length };
  }, [assets, s.assetIds]);
  const rank = stats.slice().sort((a, b) => b.risk - a.risk || b.bySev.Critical - a.bySev.Critical).findIndex((x) => x.lob.id === s.lob.id) + 1;
  const pctResolved = s.vulns.length ? Math.round((s.resolved / s.vulns.length) * 100) : 0;

  return (
    <>
      <div className="lob-ws-cols">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Highest-risk critical and high</h3><div className="sub">Open on {s.lob.name} assets, riskiest first{stats.length > 1 ? ` · ranked ${rank} of ${stats.length} lines by risk` : ""}</div></div>
            <button className="btn sm ghost" onClick={() => onTab("risks")} disabled={!s.top.length}>All {s.top.length}</button></div>
          <div className="card-body" style={{ paddingTop: 4 }}>
            {s.top.length ? s.top.slice(0, 6).map((v) => {
              const here = v.assetIds.filter((id) => s.assetIds.has(id)).length;
              return (
                <div key={v.id} className="list-row" onClick={() => setVulnId(v.id)}>
                  <span className="lob-sev-dot lg" style={{ background: SEV_VAR[v.severity] }} title={v.severity} />
                  <div className="grow" style={{ minWidth: 0 }}>
                    <div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit sq">KEV</span>}{v.score.prioritized && <span className="badge outline">Prioritized</span>}</div>
                    <div className="muted small ellipsis" title={v.title}>{v.title}</div>
                  </div>
                  <span className="faint xs as-nowrap">{here} asset{here === 1 ? "" : "s"}</span>
                  <span className="as-nowrap">{dueBadge(s.due.get(v.id), v.severity, slaDays(v.severity, s.slaPolicy))}</span>
                  <RiskScore value={v.score.risk} fraction width={36} />
                </div>
              );
            }) : <EmptyState icon="checkCircle" title="No open critical or high vulnerabilities" body="This line of business has no open critical or high findings." />}
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Remediation progress</h3><div className="sub">{s.resolved.toLocaleString()} of {s.vulns.length.toLocaleString()} vulnerabilities resolved</div></div><button className="btn sm ghost" onClick={() => onTab("remediation")}>Details</button></div>
          <div className="card-body col" style={{ gap: 14 }}>
            <div className="lob-progress-stack" role="img" aria-label={`${s.resolved} resolved, ${s.inProgress} in progress, ${s.open.length - s.inProgress} open`}>
              <span style={{ flex: s.resolved, background: "var(--low)" }} title={`Resolved: ${s.resolved}`} />
              <span style={{ flex: s.inProgress, background: "var(--info)" }} title={`In progress: ${s.inProgress}`} />
              <span style={{ flex: s.open.length - s.inProgress, background: "var(--surface-3)" }} title={`Open: ${s.open.length - s.inProgress}`} />
            </div>
            <div className="lob-legend3">
              <span><i style={{ background: "var(--low)" }} />Resolved <b className="mono">{s.resolved}</b></span>
              <span><i style={{ background: "var(--info)" }} />In progress <b className="mono">{s.inProgress}</b></span>
              <span><i style={{ background: "var(--surface-3)" }} />Open <b className="mono">{s.open.length - s.inProgress}</b></span>
              <span className="faint">{pctResolved}% done</span>
            </div>
            <div className="grid g2" style={{ gap: 12 }}>
              <div className="col" style={{ gap: 4 }}><div className="row xs"><span className="muted grow">Within SLA</span><span className="mono strong">{s.sla}%</span></div><Progress value={s.sla} color={s.sla >= 85 ? "var(--low)" : s.sla >= 65 ? "var(--med)" : "var(--crit)"} /></div>
              <div className="col" style={{ gap: 4 }}><div className="row xs"><span className="muted grow">EDR coverage</span><span className="mono strong">{s.edrCoverage}%</span></div><Progress value={s.edrCoverage} color={s.edrCoverage >= 80 ? "var(--low)" : s.edrCoverage >= 50 ? "var(--med)" : "var(--crit)"} /></div>
            </div>
            <div className="row wrap small" style={{ gap: 14 }}>
              <span><b className="mono" style={{ color: s.overdue ? "var(--crit)" : undefined }}>{s.overdue}</b> <span className="muted">past SLA</span></span>
              <span><b className="mono">{s.dueSoon}</b> <span className="muted">due in 7 days</span></span>
              <span><b className="mono">{s.openTickets}</b> <span className="muted">open tickets</span></span>
            </div>
          </div>
        </section>
      </div>

      <div className="grid g2">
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
                <Bar dataKey="New" fill="var(--ink-4)" fillOpacity={0.55} radius={[4, 4, 0, 0]} maxBarSize={16} />
                <Bar dataKey="Closed" fill="#16a34a" fillOpacity={0.8} radius={[4, 4, 0, 0]} maxBarSize={16} />
                <Line type="monotone" dataKey="Open" name="Open backlog" stroke="var(--ink-2)" strokeWidth={2} dot={false} />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Open vulnerabilities by severity</h3><div className="sub">SLA: critical {s.slaPolicy.critical}d · high {s.slaPolicy.high}d · medium {s.slaPolicy.medium}d · low {s.slaPolicy.low}d</div></div></div>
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
      </div>

      <section className="card">
        <div className="card-head"><div className="grow"><h3>Node type × severity</h3><div className="sub">Open vulnerabilities on each kind of node; a vulnerability counts once per node type it touches</div></div><button className="btn sm ghost" onClick={() => onTab("assets")}>Assets by node type</button></div>
        <div className="card-body"><HeatTable stats={[s]} lobs={lobs} lockLob={s.lob.id} /></div>
      </section>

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
            <Progress value={s.edrCoverage} color={s.edrCoverage >= 80 ? "var(--low)" : s.edrCoverage >= 50 ? "var(--med)" : "var(--crit)"} style={{ height: 10 }} />
            {edr.rows.map(([k, n]) => (
              <div key={k} className="row" style={{ gap: 10 }}>
                <span className="small row" style={{ width: 190, gap: 6, minWidth: 0 }}>{k === "No EDR" ? <EdrPill installed={false} /> : <><BrandIcon name={k} size={16} /><span className="ellipsis" title={k}>{k}</span></>}</span>
                <div className="grow"><Progress value={edr.total ? (n / edr.total) * 100 : 0} color={k === "No EDR" ? "var(--crit)" : "var(--low)"} /></div>
                <span className="mono small" style={{ width: 34, textAlign: "right" }}>{n}</span>
              </div>
            ))}
            {!edr.rows.length && <span className="faint small">No devices yet</span>}
            {edr.missingCrit > 0 && <div className="callout warn small" style={{ padding: "8px 12px" }}><Icon name="alert" size={15} style={{ marginTop: 2 }} /><span>{edr.missingCrit} device{edr.missingCrit === 1 ? "" : "s"} with criticality 4 or 5 have no EDR agent.</span></div>}
            <div className="section-label" style={{ marginTop: 4 }}>Node type mix</div>
            <MixBar items={s.nodeTypes} max={5} />
          </div>
        </section>
      </div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </>
  );
}

/* ------------------------------------------------------------------ top risks */
const vulnCsvRow = (s: LobStats, v: ScoredVuln) => ({
  cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss, risk_100: riskPct(v.score.risk), prioritized: v.score.prioritized ? "yes" : "no", kev: v.kev ? "yes" : "no",
  status: STATUS_LABEL[v.status], assignee: v.assignee ?? "", assets_here: v.assetIds.filter((id) => s.assetIds.has(id)).length,
  sla_due: v.status === "resolved" ? "" : s.due.get(v.id)?.toISOString().slice(0, 10) ?? "exception", first_seen: v.firstSeen.slice(0, 10),
});

function TopRisksTab({ s, initialFocus }: { s: LobStats; initialFocus: "both" | "Critical" | "High" }) {
  const toast = useToast();
  const assets = assetsSlice.use();
  const byId = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);
  const [focus, setFocus] = useState<"both" | "Critical" | "High">(initialFocus);
  const [hq, setHq] = useState("");
  const [more, setMore] = useState<string[]>([]);
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [sel, setSel] = useState<string[]>([]);
  const [ticket, setTicket] = useState(false);
  // Open critical and high vulnerabilities on this line's assets, with the OEMs and node types they hit here.
  const hot = useMemo(() => s.top.map((v) => {
    const here = v.assetIds.filter((id) => s.assetIds.has(id)).map((id) => byId.get(id)!).filter(Boolean);
    return { v, here: here.length, oems: [...new Set(here.map((a) => a.oem).filter(Boolean) as string[])], nts: [...new Set(here.map((a) => a.nodeType).filter(Boolean) as string[])] };
  }), [s, byId]);
  const now = Date.now();
  const rows = hot.filter((h) => (focus === "both" || h.v.severity === focus)
    && (!hq || `${h.v.cve} ${h.v.title} ${h.oems.join(" ")} ${h.nts.join(" ")}`.toLowerCase().includes(hq.toLowerCase()))
    && more.every((m) => (m === "kev" ? h.v.kev : m === "prioritized" ? h.v.score.prioritized : m === "overdue" ? (s.due.get(h.v.id)?.getTime() ?? Infinity) < now : m === "unassigned" ? !h.v.assignee : true)));
  type Hot = (typeof hot)[number];
  const cols: Column<Hot>[] = [
    { key: "cve", header: "Vulnerability", sort: (h) => h.v.cve, render: (h) => <div style={{ maxWidth: 300 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{h.v.cve}</span>{h.v.kev && <span className="badge tone-crit sq">KEV</span>}{h.v.score.prioritized && <span className="badge outline">Prioritized</span>}</div><div className="muted small ellipsis" title={h.v.title}>{h.v.title}</div></div> },
    { key: "sev", header: "Severity", sort: (h) => (h.v.severity === "Critical" ? 2 : 1), render: (h) => <SeverityBadge severity={h.v.severity} /> },
    { key: "risk", header: "Risk /100", sort: (h) => h.v.score.risk, render: (h) => <RiskScore value={h.v.score.risk} fraction width={36} /> },
    { key: "assets", header: "Assets here", align: "right", sort: (h) => h.here, render: (h) => <span className="mono small">{h.here}</span> },
    { key: "oem", header: "OEM", sort: (h) => h.oems[0] ?? "", render: (h) => <Multi values={h.oems} brand /> },
    { key: "nt", header: "Node type", sort: (h) => h.nts[0] ?? "", render: (h) => <Multi values={h.nts} /> },
    { key: "status", header: "Status", sort: (h) => h.v.status, render: (h) => <span className={`badge tone-${h.v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[h.v.status]}</span> },
    { key: "owner", header: "Owner", sort: (h) => personName(h.v.assignee ?? s.lob.owner), render: (h) => { const who = h.v.assignee ?? s.lob.owner; return who ? <span className="row" style={{ gap: 6, maxWidth: 160 }}><Avatar name={personName(who)} size="sm" /><span className={`ellipsis small${h.v.assignee ? "" : " muted"}`} title={h.v.assignee ? personName(h.v.assignee) : `${personName(who)} (line owner)`}>{personName(who)}</span></span> : <span className="faint small">Unassigned</span>; } },
    { key: "due", header: "SLA", sort: (h) => s.due.get(h.v.id)?.getTime() ?? Infinity, render: (h) => dueBadge(s.due.get(h.v.id), h.v.severity, slaDays(h.v.severity, s.slaPolicy)) },
  ];
  const exportNow = async () => {
    const list = rows.map((h) => ({ ...vulnCsvRow(s, h.v), oems_here: h.oems.join("; "), node_types_here: h.nts.join("; ") }));
    const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-top-risks`, list), list.length, "vulnerabilities");
    toast(msg, icon);
  };
  return (
    <>
      <div className="as-tblcard">
        <DataTable rows={rows} columns={cols} rowKey={(h) => h.v.id} onRowClick={(h) => setVulnId(h.v.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={25} initialSort={{ key: "risk", dir: "desc" }}
          toolbar={<>
            <Seg size="sm" value={focus} onChange={setFocus} options={[
              { value: "both", label: `Both ${hot.length}` }, { value: "Critical", label: `Critical ${s.bySev.Critical}` }, { value: "High", label: `High ${s.bySev.High}` },
            ]} />
            <SearchInput value={hq} onChange={setHq} placeholder="CVE, title, OEM, node type" />
            <FilterChip label="More" options={[{ value: "prioritized", label: "Prioritized" }, { value: "kev", label: "KEV listed" }, { value: "overdue", label: "Past SLA" }, { value: "unassigned", label: "No assignee" }]} selected={more} onChange={setMore} />
            <span className="spacer" />
            {sel.length > 0 && <button className="btn sm primary" onClick={() => setTicket(true)}><Icon name="ticket" size={14} /> Create ticket ({sel.length})</button>}
            <button className="btn sm" onClick={() => void exportNow()} disabled={!rows.length}><Icon name="download" size={14} /> Export CSV</button>
          </>}
          empty={<EmptyState icon="checkCircle" title={hot.length ? "Nothing matches" : "No open critical or high vulnerabilities"} body={hot.length ? "Change the severity, the filters or the search." : "This line of business has no open critical or high findings."} />} />
      </div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <CreateTicketModal open={ticket} onClose={() => { setTicket(false); setSel([]); }} vulnIds={sel} assetIds={[...new Set(s.vulns.filter((v) => sel.includes(v.id)).flatMap((v) => v.assetIds.filter((id) => s.assetIds.has(id))))]} defaultTitle={`${s.lob.name}: remediate ${sel.length} critical and high vulnerabilities`} />
    </>
  );
}

/* ------------------------------------------------------------------ vulnerabilities */
function VulnsTab({ s, initialMore }: { s: LobStats; initialMore: string[] }) {
  const toast = useToast();
  const [q, setQ] = useState("");
  const [sev, setSev] = useState<string[]>([]);
  const [status, setStatus] = useState<string[]>(["open", "in_progress"]);
  const [extra, setExtra] = useState<string[]>(initialMore.filter((x) => ["kev", "prioritized", "overdue"].includes(x)));
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [sel, setSel] = useState<string[]>([]);
  const [ticket, setTicket] = useState(false);
  const now = Date.now();
  const late = (v: ScoredVuln) => v.status !== "resolved" && (s.due.get(v.id)?.getTime() ?? Infinity) < now;
  const rows = s.vulns.filter((v) =>
    (!q || `${v.cve} ${v.title} ${v.product}`.toLowerCase().includes(q.toLowerCase())) && (!sev.length || sev.includes(v.severity)) && (!status.length || status.includes(v.status)) &&
    extra.every((e) => (e === "kev" ? v.kev : e === "overdue" ? late(v) : e === "prioritized" ? v.score.prioritized : true)));
  const cols: Column<ScoredVuln>[] = [
    { key: "cve", header: "Vulnerability", sort: (v) => v.cve, render: (v) => <div style={{ maxWidth: 380 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit sq">KEV</span>}{v.score.prioritized && v.status !== "resolved" && <span className="badge outline">Prioritized</span>}</div><div className="muted small ellipsis" title={v.title}>{v.title}</div></div> },
    { key: "sev", header: "Severity", sort: (v) => ({ Critical: 4, High: 3, Medium: 2, Low: 1 })[v.severity], render: (v) => <SeverityBadge severity={v.severity} /> },
    { key: "cvss", header: "CVSS", sort: (v) => v.cvss, render: (v) => <CvssPill score={v.cvss} /> },
    { key: "risk", header: "Risk /100", sort: (v) => v.score.risk, render: (v) => <RiskScore value={v.score.risk} fraction width={40} /> },
    { key: "assets", header: "Assets here", align: "right", sort: (v) => v.assetIds.filter((id) => s.assetIds.has(id)).length, render: (v) => <span className="mono small">{v.assetIds.filter((id) => s.assetIds.has(id)).length}</span> },
    { key: "status", header: "Status", sort: (v) => v.status, render: (v) => <span className={`badge tone-${v.status === "resolved" ? "low" : v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[v.status]}</span> },
    { key: "due", header: "SLA due", sort: (v) => (v.status === "resolved" ? Infinity : s.due.get(v.id)?.getTime() ?? Infinity), render: (v) => (v.status === "resolved" ? <span className="faint">—</span> : dueBadge(s.due.get(v.id), v.severity, slaDays(v.severity, s.slaPolicy))) },
    { key: "seen", header: "First seen", sort: (v) => v.firstSeen, render: (v) => <span className="muted as-nowrap">{fmtDate(v.firstSeen)}</span> },
  ];
  const csvRows = () => rows.map((v) => vulnCsvRow(s, v));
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
          <button className="btn sm" disabled={!rows.length} onClick={async () => { const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-vulnerabilities`, csvRows()), rows.length, "vulnerabilities"); toast(msg, icon); }}><Icon name="download" size={14} /> Export CSV</button>
          <button className="btn sm ghost" disabled={!rows.length} onClick={async () => { const ok = await copyText(toCsv(csvRows())); toast(ok ? `Copied ${rows.length} vulnerabilities as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy</button>
        </>}
        empty={<EmptyState icon="bug" title={s.vulns.length ? "No vulnerabilities match" : "No vulnerabilities on this line of business"} body={s.vulns.length ? "Clear a filter or the search." : "Upload a scan, or move assets here, to see their vulnerabilities."} />} /></div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <CreateTicketModal open={ticket} onClose={() => { setTicket(false); setSel([]); }} vulnIds={sel} assetIds={[...new Set(s.vulns.filter((v) => sel.includes(v.id)).flatMap((v) => v.assetIds.filter((id) => s.assetIds.has(id))))]} defaultTitle={`${s.lob.name}: remediate ${sel.length} vulnerabilities`} />
    </>
  );
}

/* ------------------------------------------------------------------ assets */
interface GroupRow { key: string; devices: number; edr: number; Critical: number; High: number; open: number }
function useGroups(s: LobStats, prop: "nodeType" | "oem", assets: Asset[]): GroupRow[] {
  return useMemo(() => {
    const m = new Map<string, GroupRow>();
    const keyOf = (a: Asset) => (prop === "nodeType" ? a.nodeType ?? a.kind : a.oem || "Unknown");
    const row = (k: string) => { let r = m.get(k); if (!r) { r = { key: k, devices: 0, edr: 0, Critical: 0, High: 0, open: 0 }; m.set(k, r); } return r; };
    const byId = new Map<string, Asset>();
    for (const a of assets) if (s.assetIds.has(a.id) && a.class === "UnifiedDevice") { byId.set(a.id, a); const r = row(keyOf(a)); r.devices++; if (a.edrInstalled) r.edr++; }
    for (const v of s.open) for (const id of v.assetIds) {
      const a = byId.get(id); if (!a) continue;
      const r = row(keyOf(a)); r.open++;
      if (v.severity === "Critical") r.Critical++; else if (v.severity === "High") r.High++;
    }
    return [...m.values()].sort((a, b) => b.Critical - a.Critical || b.High - a.High || b.devices - a.devices);
  }, [s, prop, assets]);
}

function AssetsTab({ s }: { s: LobStats }) {
  const g = useEntities();
  const toast = useToast();
  const allAssets = assetsSlice.use();
  const [by, setBy] = useState<"nodeType" | "oem">("nodeType");
  const [q, setQ] = useState("");
  const [cls, setCls] = useState<string[]>([]);
  const [env, setEnv] = useState<string[]>([]);
  const [nt, setNt] = useState<string[]>([]);
  const [oem, setOem] = useState<string[]>([]);
  const [edr, setEdr] = useState<string[]>([]);
  const [hostT, setHostT] = useState<string[]>([]);
  const [assetId, setAssetId] = useState<string | null>(null);
  const groups = useGroups(s, by, allAssets);
  const chart = useBreakdown(s, by);
  const base = g.records.filter((r) => s.assetIds.has(r.id));
  const opts = (k: string) => { const m = new Map<string, number>(); for (const r of base) if (r[k] !== undefined && r[k] !== null && r[k] !== "") m.set(String(r[k]), (m.get(String(r[k])) ?? 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([value, count]) => ({ value, label: value, count })); };
  const rows = base.filter((r) => (!q || `${r.displayName} ${r.ip ?? ""} ${r.email ?? ""} ${r.osVersion ?? ""} ${r.nodeType ?? ""} ${r.oem ?? ""}`.toLowerCase().includes(q.toLowerCase()))
    && (!cls.length || cls.includes(r._class)) && (!env.length || env.includes(String(r.environment))) && (!nt.length || nt.includes(String(r.nodeType))) && (!oem.length || oem.includes(String(r.oem)))
    && (!hostT.length || hostT.includes(String(r.hostType))) && (!edr.length || edr.includes(r.edrInstalled === undefined ? "na" : r.edrInstalled ? "yes" : "no")));
  const keys = ["displayName", "nodeType", "oem", "edrInstalled", "hostType", "openVulnCount", "topVuln", "maxRisk", "ip", "osVersion", "environment", "criticality", "lastSeen"];
  const pick = (k: string) => { if (by === "nodeType") { setNt(nt.length === 1 && nt[0] === k ? [] : [k]); setOem([]); } else { setOem(oem.length === 1 && oem[0] === k ? [] : [k]); setNt([]); } };
  const active = by === "nodeType" ? nt : oem;
  const csv = () => rows.map((r) => ({ name: r.displayName, class: r._class, node_type: r.nodeType ?? "", oem: r.oem ?? "", edr: r.edrInstalled ? r.edrProduct ?? "yes" : r.edrInstalled === false ? "none" : "", host_type: r.hostType ?? "", ip: r.ip ?? "", os: r.osVersion ?? "", criticality: r.criticality, open_vulns: r.openVulnCount ?? "", critical_vulns: r.criticalVulnCount ?? "", risk_100: r.maxRisk !== undefined ? Math.round(Number(r.maxRisk)) : "" }));
  return (
    <>
      <section className="card">
        <div className="card-head">
          <div className="grow"><h3>Devices by {by === "nodeType" ? "node type" : "OEM"}</h3><div className="sub">Open critical and high exposures on each group · pick a row to filter the asset table below</div></div>
          <Seg size="sm" value={by} onChange={setBy} options={[{ value: "nodeType", label: "Node type" }, { value: "oem", label: "OEM" }]} />
        </div>
        <div className="card-body lob-ws-cols tight">
          {groups.length ? (
            <div className="lob-group" role="table" aria-label={`Devices by ${by === "nodeType" ? "node type" : "OEM"}`}>
              <div className="lob-group-row head" role="row"><span role="columnheader">{by === "nodeType" ? "Node type" : "OEM"}</span><span role="columnheader">Devices</span><span role="columnheader">Critical</span><span role="columnheader">High</span><span role="columnheader">EDR</span></div>
              {groups.slice(0, 12).map((r) => (
                <button type="button" role="row" key={r.key} className={`lob-group-row${active.includes(r.key) ? " on" : ""}`} onClick={() => pick(r.key)} aria-pressed={active.includes(r.key)}>
                  <span className="row ellipsis" style={{ gap: 6 }} title={r.key}>{by === "oem" && hasBrand(r.key) && <BrandIcon name={r.key} size={15} />}<span className="ellipsis">{r.key}</span></span>
                  <span className="mono">{r.devices}</span>
                  <span className="mono" style={{ color: r.Critical ? "var(--crit)" : "var(--ink-4)" }}>{r.Critical}</span>
                  <span className="mono" style={{ color: r.High ? "var(--high)" : "var(--ink-4)" }}>{r.High}</span>
                  <span className="mono" style={{ color: r.devices && r.edr / r.devices < 0.5 ? "var(--crit)" : undefined }}>{r.devices ? `${Math.round((r.edr / r.devices) * 100)}%` : "—"}</span>
                </button>
              ))}
              {groups.length > 12 && <div className="faint xs" style={{ padding: "6px 10px" }}>{groups.length - 12} more in the table filters</div>}
            </div>
          ) : <EmptyState icon="server" title="No devices yet" body="Upload an inventory or move devices into this line of business." />}
          <BreakdownChart data={chart} brands={by === "oem"} />
        </div>
      </section>
      <div className="as-tblcard">
        <DataTable rows={rows} columns={columnsFor(keys)} rowKey={(r) => r.id} onRowClick={(r) => setAssetId(r.id)} pageSize={25} initialSort={{ key: "maxRisk", dir: "desc" }}
          toolbar={<>
            <SearchInput value={q} onChange={setQ} placeholder="Search name, IP, OS, OEM" />
            <FilterChip label="Node type" options={opts("nodeType")} selected={nt} onChange={setNt} searchable />
            <FilterChip label="OEM" options={opts("oem")} selected={oem} onChange={setOem} searchable />
            <FilterChip label="EDR" options={[{ value: "yes", label: "Installed", count: base.filter((r) => r.edrInstalled === true).length }, { value: "no", label: "Not installed", count: base.filter((r) => r.edrInstalled === false).length }]} selected={edr} onChange={setEdr} />
            <FilterChip label="Host type" options={opts("hostType")} selected={hostT} onChange={setHostT} />
            <FilterChip label="Class" options={[{ value: "UnifiedDevice", label: "UnifiedDevice", count: base.filter((r) => r._class === "UnifiedDevice").length }, { value: "UnifiedIdentity", label: "UnifiedIdentity", count: base.filter((r) => r._class === "UnifiedIdentity").length }]} selected={cls} onChange={setCls} />
            <FilterChip label="Environment" options={["prod", "uat", "dev"]} selected={env} onChange={setEnv} />
            <span className="spacer" />
            <Link to={`/assets?lob=${encodeURIComponent(s.lob.name)}`} className="btn sm ghost"><Icon name="compass" size={14} /> Open in explorer</Link>
            <button className="btn sm" disabled={!rows.length} onClick={async () => { const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-assets`, csv()), rows.length, "assets"); toast(msg, icon); }}><Icon name="download" size={14} /> Export CSV</button>
            <button className="btn sm ghost" disabled={!rows.length} onClick={async () => { const ok = await copyText(toCsv(csv())); toast(ok ? `Copied ${rows.length} assets as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy</button>
          </>}
          empty={<EmptyState icon="server" title="No assets match" body={base.length ? "Clear a filter or the search." : "Upload an inventory, or move assets here from the asset drawer."} />} />
      </div>
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </>
  );
}

/* ------------------------------------------------------------------ remediation & SLA */
function RemediationTab({ s, onTicket, onEmail }: { s: LobStats; onTicket: () => void; onEmail: () => void }) {
  const toast = useToast();
  const live = isLive();
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [sel, setSel] = useState<string[]>([]);
  const [ticket, setTicket] = useState(false);
  const [backend, setBackend] = useState<{ state: "idle" | "loading" | "ok" | "error"; data?: liveApi.CisoOverview; error?: string }>({ state: "idle" });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!live) return;
    let off = false;
    setBackend((b) => ({ ...b, state: "loading" }));
    liveApi.dashboard.ciso("node_type", s.lob.name).then((data) => { if (!off) setBackend({ state: "ok", data }); }, (e) => { if (!off) setBackend({ state: "error", error: e instanceof Error ? e.message : String(e) }); });
    return () => { off = true; };
  }, [live, s.lob.name, tick]);

  const now = Date.now();
  const hist = useMemo(() => filterExposures(getExposures(), { lob: [s.lob.name] }), [s.lob.name, s.vulns]); // eslint-disable-line react-hooks/exhaustive-deps
  const closed30 = closedBetween(hist, now - 30 * DAY, now).length;
  const mttrDays = mttr(hist, now - 90 * DAY, now);
  const perSev = SEVS.map((sev) => {
    const all = s.vulns.filter((v) => v.severity === sev);
    const open = all.filter((v) => v.status !== "resolved");
    let breached = 0, soon = 0, exc = 0;
    for (const v of open) { const d = s.due.get(v.id); if (d === null) exc++; else if (d) { if (d.getTime() < now) breached++; else if (d.getTime() < now + 7 * DAY) soon++; } }
    return { sev, days: slaDays(sev, s.slaPolicy), total: all.length, open: open.length, resolved: all.length - open.length, breached, soon, exc, within: open.length ? Math.round(((open.length - breached) / open.length) * 100) : 100 };
  });
  const breaches = s.open.filter((v) => (s.due.get(v.id)?.getTime() ?? Infinity) < now);
  const cols: Column<ScoredVuln>[] = [
    { key: "cve", header: "Vulnerability", sort: (v) => v.cve, render: (v) => <div style={{ maxWidth: 340 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit sq">KEV</span>}</div><div className="muted small ellipsis" title={v.title}>{v.title}</div></div> },
    { key: "sev", header: "Severity", sort: (v) => ({ Critical: 4, High: 3, Medium: 2, Low: 1 })[v.severity], render: (v) => <SeverityBadge severity={v.severity} /> },
    { key: "risk", header: "Risk /100", sort: (v) => v.score.risk, render: (v) => <RiskScore value={v.score.risk} fraction width={36} /> },
    { key: "late", header: "Overdue by", sort: (v) => now - (s.due.get(v.id)?.getTime() ?? now), render: (v) => { const d = s.due.get(v.id)!; return <span className="badge tone-crit as-nowrap">{Math.max(1, Math.round((now - d.getTime()) / DAY))} days</span>; } },
    { key: "status", header: "Status", sort: (v) => v.status, render: (v) => <span className={`badge tone-${v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[v.status]}</span> },
    { key: "who", header: "Assignee", sort: (v) => v.assignee ?? "", render: (v) => (v.assignee ? <span className="small ellipsis">{personName(v.assignee)}</span> : <span className="faint small">Unassigned</span>) },
  ];
  const b = backend.data;
  return (
    <>
      <div className="as-kpis">
        <Kpi value={`${s.sla}%`} label="Within SLA" meta={`${s.open.length.toLocaleString()} open`} tone={s.sla >= 85 ? "low" : s.sla >= 65 ? "med" : "crit"} />
        <Kpi value={<span style={{ color: s.overdue ? "var(--crit)" : undefined }}>{s.overdue}</span>} label="SLA breaches" meta={`${s.kev ? `${breaches.filter((v) => v.kev).length} on KEV` : "None on KEV"}`} />
        <Kpi value={s.dueSoon} label="Due in 7 days" />
        <Kpi value={s.inProgress} label="In progress" meta={`${s.openTickets} open tickets`} />
        <Kpi value={closed30} label="Closed, last 30 days" meta="Exposures fixed" />
        <Kpi value={mttrDays ? `${Math.round(mttrDays)}d` : "—"} label="Mean time to remediate" meta="Closed in the last 90 days" />
      </div>

      <div className="lob-ws-cols">
        <section className="card">
          <div className="card-head"><div className="grow"><h3>SLA by severity</h3><div className="sub">{s.slaPolicy.source === "override" ? `Override for ${s.lob.name}${s.slaPolicy.note ? `: ${s.slaPolicy.note}` : ""}` : s.slaPolicy.source === "backend" ? "Due dates come from the backend's remediation policy" : "Global SLA policy"}</div></div><Link className="btn sm ghost" to="/configure/sla"><Icon name="clock" size={14} /> SLA settings</Link></div>
          <div className="card-body">
            <div className="tbl-wrap">
              <table className="tbl lob-sla-tbl">
                <thead><tr><th>Severity</th><th className="num">SLA</th><th className="num">Open</th><th className="num">Breached</th><th className="num">Due ≤ 7d</th><th>Within SLA</th><th>Resolved</th></tr></thead>
                <tbody>
                  {perSev.map((r) => (
                    <tr key={r.sev}>
                      <td><SeverityBadge severity={r.sev} /></td>
                      <td className="num mono">{r.days}d</td>
                      <td className="num mono">{r.open}</td>
                      <td className="num mono" style={{ color: r.breached ? "var(--crit)" : "var(--ink-4)" }}>{r.breached}</td>
                      <td className="num mono">{r.soon}{r.exc ? <span className="faint xs" title="Held by an approved exception"> · {r.exc} exc.</span> : null}</td>
                      <td><div className="row" style={{ gap: 8, minWidth: 110 }}><div className="grow"><Progress value={r.within} color={r.within >= 85 ? "var(--low)" : r.within >= 65 ? "var(--med)" : "var(--crit)"} /></div><span className="mono xs" style={{ width: 34, textAlign: "right" }}>{r.within}%</span></div></td>
                      <td><div className="row" style={{ gap: 8, minWidth: 110 }}><div className="grow"><Progress value={r.total ? (r.resolved / r.total) * 100 : 0} color="var(--info)" /></div><span className="mono xs as-nowrap" style={{ width: 54, textAlign: "right" }}>{r.resolved}/{r.total}</span></div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div className="grow"><h3>Backend view</h3><div className="sub">{live ? "This line's numbers as the remediation dashboard counts them" : "Shown when the console is connected to the backend"}</div></div>{live && <LiveBadge />}</div>
          <div className="card-body">
            {!live ? <EmptyState icon="info" title="Demo data" body="In demo mode the figures on this tab are computed from the sample data. Connect a backend to compare them with the remediation dashboard." />
              : backend.state === "loading" || backend.state === "idle" ? <div className="col" style={{ gap: 10 }}>{[0, 1, 2, 3].map((i) => <div key={i} className="lob-skel-line" />)}</div>
              : backend.state === "error" ? <EmptyState icon="alert" title="Could not load the dashboard numbers" body={backend.error} action={<button className="btn sm" onClick={() => setTick((t) => t + 1)}>Retry</button>} />
              : b && (
                <div className="col" style={{ gap: 12 }}>
                  <div className="lob-facts">
                    <div><b className="mono">{b.open_total.toLocaleString()}</b><span>Open findings</span></div>
                    <div><b className="mono" style={{ color: b.overdue ? "var(--crit)" : undefined }}>{b.overdue.toLocaleString()}</b><span>Past due</span></div>
                    <div><b className="mono">{b.due_soon.toLocaleString()}</b><span>Due soon</span></div>
                    <div><b className="mono">{b.exceptions.toLocaleString()}</b><span>Under exception</span></div>
                    <div><b className="mono">{b.closed_this_month.toLocaleString()}</b><span>Closed this month</span></div>
                    <div><b className="mono">{b.mean_days_to_close != null ? `${Math.round(b.mean_days_to_close)}d` : "—"}</b><span>Mean days to close</span></div>
                  </div>
                  {b.breakdown.length > 0 && (
                    <div className="tbl-wrap">
                      <table className="tbl lob-sla-tbl">
                        <thead><tr><th>Node type</th><th className="num">Open</th><th className="num">Critical</th><th className="num">High</th><th className="num">Past due</th></tr></thead>
                        <tbody>{b.breakdown.slice(0, 8).map((r) => <tr key={r.key}><td className="ellipsis" style={{ maxWidth: 180 }} title={r.key}>{r.key || "Unknown"}</td><td className="num mono">{r.open}</td><td className="num mono" style={{ color: r.critical ? "var(--crit)" : "var(--ink-4)" }}>{r.critical}</td><td className="num mono" style={{ color: r.high ? "var(--high)" : "var(--ink-4)" }}>{r.high}</td><td className="num mono">{r.overdue}</td></tr>)}</tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
          </div>
        </section>
      </div>

      <div className="as-tblcard">
        <DataTable rows={breaches} columns={cols} rowKey={(v) => v.id} onRowClick={(v) => setVulnId(v.id)} selectable selected={sel} onSelectedChange={setSel} pageSize={15} initialSort={{ key: "late", dir: "desc" }}
          toolbar={<>
            <div className="col" style={{ gap: 2, marginRight: 8 }}><span className="strong" style={{ fontSize: 15 }}>SLA breaches</span><span className="muted xs">Open vulnerabilities past their due date, longest overdue first</span></div>
            <span className="spacer" />
            {sel.length > 0 ? <button className="btn sm primary" onClick={() => setTicket(true)}><Icon name="ticket" size={14} /> Create ticket ({sel.length})</button> : <button className="btn sm" onClick={onTicket}><Icon name="ticket" size={14} /> Create ticket</button>}
            <button className="btn sm" onClick={onEmail}><Icon name="mail" size={14} /> Escalate by email</button>
            <button className="btn sm" disabled={!breaches.length} onClick={async () => { const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-sla-breaches`, breaches.map((v) => vulnCsvRow(s, v))), breaches.length, "SLA breaches"); toast(msg, icon); }}><Icon name="download" size={14} /> Export CSV</button>
          </>}
          empty={<EmptyState icon="checkCircle" title="No SLA breaches" body={s.open.length ? "Every open vulnerability is inside its SLA or held by an exception." : "Nothing is open on this line of business."} />} />
      </div>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <CreateTicketModal open={ticket} onClose={() => { setTicket(false); setSel([]); }} vulnIds={sel} assetIds={[...new Set(s.vulns.filter((v) => sel.includes(v.id)).flatMap((v) => v.assetIds.filter((id) => s.assetIds.has(id))))]} defaultTitle={`${s.lob.name}: ${sel.length} SLA breach${sel.length === 1 ? "" : "es"}`} />
    </>
  );
}

/* ------------------------------------------------------------------ tickets */
function TicketsTab({ s, onCreate, canCreate }: { s: LobStats; onCreate: () => void; canCreate: boolean }) {
  const all = ticketsSlice.use();
  const nav = useNavigate();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [st, setSt] = useState<string[]>([]);
  const vulnIds = useMemo(() => new Set(s.vulns.map((v) => v.id)), [s.vulns]);
  const tickets = useMemo(() => all.filter((t) => t.lob === s.lob.name || t.assetIds.some((id) => s.assetIds.has(id)) || t.vulnIds.some((id) => vulnIds.has(id))), [all, s.lob.name, s.assetIds, vulnIds]);
  const statuses = Object.keys(TICKET_TONE);
  const rows = tickets.filter((t) => (!st.length || st.includes(t.status)) && (!q || `${t.id} ${t.title} ${t.assignee ?? ""} ${t.organization ?? ""} ${t.externalRef ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  const now = Date.now();
  const cols: Column<Ticket>[] = [
    { key: "id", header: "Ticket", sort: (t) => t.id, render: (t) => <div style={{ maxWidth: 380 }}><div className="row" style={{ gap: 6 }}><span className="mono small strong">{t.id}</span>{t.externalRef && <span className="tag mono" title={t.externalSystem ?? "External ticket"}>{t.externalRef}</span>}{t.lob !== s.lob.name && <span className="badge outline" title={`Filed under ${t.lob}; covers assets here`}>{t.lob}</span>}</div><div className="muted small ellipsis" title={t.title}>{t.title}</div></div> },
    { key: "status", header: "Status", sort: (t) => statuses.indexOf(t.status), render: (t) => <TicketStatusBadge status={t.status} /> },
    { key: "prio", header: "Priority", sort: (t) => ({ Highest: 4, High: 3, Medium: 2, Low: 1 })[t.priority], render: (t) => <Priority value={t.priority} /> },
    { key: "who", header: "Assignee", sort: (t) => t.assignee ?? t.organization ?? "", render: (t) => (t.assignee ? <span className="row" style={{ gap: 6, maxWidth: 170 }}><Avatar name={personName(t.assignee)} size="sm" /><span className="ellipsis small">{personName(t.assignee)}</span></span> : t.organization ? <span className="small ellipsis">{t.organization}</span> : <span className="faint small">Unassigned</span>) },
    { key: "vulns", header: "Vulns", align: "right", sort: (t) => t.vulnIds.length, render: (t) => <span className="mono small">{t.vulnIds.length}</span> },
    { key: "due", header: "Due", sort: (t) => t.dueDate ?? "9", render: (t) => (t.dueDate ? <span className={t.status !== "Done" && new Date(t.dueDate).getTime() < now ? "badge tone-crit as-nowrap" : "muted small as-nowrap"}>{fmtDate(t.dueDate)}</span> : <span className="faint">—</span>) },
    { key: "updated", header: "Updated", sort: (t) => t.updatedAt, render: (t) => <span className="muted small as-nowrap">{ago(t.updatedAt)}</span> },
  ];
  const counts = statuses.map((x) => ({ value: x, label: x, count: tickets.filter((t) => t.status === x).length }));
  return (
    <div className="as-tblcard">
      <DataTable rows={rows} columns={cols} rowKey={(t) => t.id} onRowClick={(t) => nav(`/remediation/tickets/${encodeURIComponent(t.id)}`)} pageSize={20} initialSort={{ key: "updated", dir: "desc" }}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search ticket, title, assignee" />
          <FilterChip label="Status" options={counts} selected={st} onChange={setSt} />
          <span className="spacer" />
          <Link to="/remediation/tickets" className="btn sm ghost"><Icon name="ticket" size={14} /> All tickets</Link>
          <button className="btn sm" disabled={!rows.length} onClick={async () => { const list = rows.map((t) => ({ ticket: t.id, title: t.title, status: t.status, priority: t.priority, assignee: t.assignee ?? "", organization: t.organization ?? "", line_of_business: t.lob, vulnerabilities: t.vulnIds.length, assets: t.assetIds.length, due: t.dueDate?.slice(0, 10) ?? "", external: t.externalRef ?? "", updated: t.updatedAt.slice(0, 10) })); const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-tickets`, list), list.length, "tickets"); toast(msg, icon); }}><Icon name="download" size={14} /> Export CSV</button>
          <button className="btn sm primary" onClick={onCreate} disabled={!canCreate} title={canCreate ? undefined : "No open critical, high or prioritized vulnerabilities to put on a ticket"}><Icon name="plus" size={14} /> Create ticket</button>
        </>}
        empty={<EmptyState icon="ticket" title={tickets.length ? "No tickets match" : "No tickets for this line of business yet"} body={tickets.length ? "Clear the status filter or the search." : "Create one from the riskiest open vulnerabilities, or from a selection on the Top risks tab."} />} />
    </div>
  );
}

/* ------------------------------------------------------------------ contacts */
function ContactsTab({ s, onEmail, onOwner }: { s: LobStats; onEmail: () => void; onOwner: () => void }) {
  const contacts = contactsSlice.use().filter((c) => c.lobs.includes(s.lob.name));
  const types = contactTypesSlice.use();
  const toast = useToast();
  const owner = s.lob.owner;
  return (
    <>
      <section className="card lob-owner-card">
        <div className="card-body row wrap" style={{ gap: 14 }}>
          {owner ? <Avatar name={personName(owner)} /> : <span className="lob-owner-empty"><Icon name="user" size={18} /></span>}
          <div className="grow col" style={{ minWidth: 0, gap: 2 }}>
            <span className="section-label">Owner</span>
            {owner ? <><span className="strong">{personName(owner)}</span><span className="muted small ellipsis">{owner} · accountable for remediation and SLA on {s.lob.name}</span></> : <span className="muted">No owner yet. Assign one so breaches and tickets have someone to go to.</span>}
          </div>
          {owner && <button className="btn sm ghost" onClick={async () => { const ok = await copyText(owner); toast(ok ? "Owner email copied" : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy email</button>}
          <button className="btn sm" onClick={onOwner}><Icon name="user" size={14} /> {owner ? "Change owner" : "Assign owner"}</button>
        </div>
      </section>
      <section className="card">
        <div className="card-head"><div className="grow"><h3>Contacts for {s.lob.name}</h3><div className="sub">Who is notified and escalated to for this line of business. Contacts are managed in settings.</div></div>
          <button className="btn sm" onClick={onEmail} disabled={!contacts.length && !owner}><Icon name="mail" size={14} /> Email contacts</button>
          <Link to="/configure/contacts" className="btn sm"><Icon name="external" size={14} /> Manage contacts</Link></div>
        <div className="card-body">
          {contacts.length ? (
            <div className="tbl-wrap">
              <table className="tbl">
                <thead><tr><th>Name</th><th>Email</th><th>Organization</th><th>Type</th><th>Role</th><th>Primary</th></tr></thead>
                <tbody>{contacts.map((c) => {
                  const t = types.find((x) => x.id === c.typeId);
                  return (
                    <tr key={c.id}>
                      <td><span className="row" style={{ gap: 8 }}><Avatar name={c.name} size="sm" /><span className="strong" style={{ fontWeight: 500 }}>{c.name}</span></span></td>
                      <td className="muted"><span className="ellipsis" style={{ display: "inline-block", maxWidth: 260 }} title={c.email}>{c.email}{c.phone ? ` · ${c.phone}` : ""}</span></td>
                      <td>{hasBrand(c.organization) ? <span className="row" style={{ gap: 6 }}><BrandIcon name={c.organization} size={15} />{c.organization}</span> : c.organization}</td>
                      <td>{t ? <span className="badge lob-type" style={{ ["--t" as string]: t.color }}>{t.name}</span> : <span className="faint">—</span>}</td>
                      <td className="muted">{c.role}</td>
                      <td>{c.isPrimary ? <span className="badge tone-low">Primary</span> : <span className="faint">—</span>}</td>
                    </tr>
                  );
                })}</tbody>
              </table>
            </div>
          ) : <EmptyState icon="users" title="No contacts cover this line of business" body="Add an OEM, MSP, owner or escalation contact and tag it with this line of business." action={<Link to="/configure/contacts" className="btn primary sm">Add a contact</Link>} />}
        </div>
      </section>
    </>
  );
}

/* ------------------------------------------------------------------ imports */
function ImportsTab({ s, view, onView, onMap, initialUpload }: { s: LobStats; view: ImportView; onView: (v: ImportView) => void; onMap: (id: string) => void; initialUpload?: string }) {
  const live = isLive();
  const v: ImportView = view === "scans" && !live ? "uploads" : view;
  return (
    <>
      <div className="row wrap" style={{ gap: 10 }}>
        <Seg size="sm" value={v} onChange={onView} options={[
          { value: "uploads", label: "Uploads" }, { value: "mapping", label: "Inventory mapping" },
          ...(live ? [{ value: "scans" as ImportView, label: "Backend scans" }] : []),
        ]} />
        <span className="muted small grow">{v === "uploads" ? "Scan results and asset inventories for this line of business" : v === "mapping" ? "How inventory columns map onto asset properties" : "Scan files imported on the backend for this line of business"}</span>
        <Link to="/vulnerabilities/imports" className="btn sm ghost"><Icon name="upload" size={14} /> Scan imports</Link>
      </div>
      {v === "uploads" && <UploadsTab s={s} onMap={onMap} />}
      {v === "mapping" && <MappingTab s={s} initialUpload={initialUpload} />}
      {v === "scans" && <ScansView s={s} />}
    </>
  );
}

function ScansView({ s }: { s: LobStats }) {
  const data = liveDataSlice.use();
  const status = liveStatusSlice.use().scans;
  useEffect(() => { if (!data.scans && status?.state !== "loading") void loadScans(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const scans = (data.scans ?? []).filter((x) => x.lob_id === s.lob.id);
  const cols: Column<liveApi.ScanImport>[] = [
    { key: "file", header: "File", sort: (x) => x.filename, render: (x) => <div style={{ maxWidth: 340 }}><div className="strong small ellipsis" title={x.filename}>{x.filename}</div><div className="faint xs">{x.file_format}</div></div> },
    { key: "status", header: "Status", sort: (x) => x.status, render: (x) => <span className={`badge tone-${/^(complete|completed|done|success)/i.test(x.status) ? "low" : /fail|error/i.test(x.status) ? "crit" : "info"}`} title={x.error_message ?? undefined}>{x.status}</span> },
    { key: "findings", header: "Findings", align: "right", sort: (x) => x.finding_count, render: (x) => <span className="mono small">{x.finding_count.toLocaleString()}</span> },
    { key: "groups", header: "Vulnerabilities", align: "right", sort: (x) => x.groups_total ?? 0, render: (x) => <span className="mono small">{x.groups_total ?? "—"}</span> },
    { key: "pri", header: "Prioritized", align: "right", sort: (x) => x.groups_prioritized ?? 0, render: (x) => <span className="mono small">{x.groups_prioritized ?? "—"}</span> },
    { key: "at", header: "Uploaded", sort: (x) => x.uploaded_at, render: (x) => <span className="muted small as-nowrap" title={fmtDate(x.uploaded_at)}>{ago(x.uploaded_at)}</span> },
  ];
  if (!data.scans && status?.state === "error") return <section className="card"><EmptyState icon="alert" title="Could not load scans" body={status.error} action={<button className="btn sm" onClick={() => void loadScans()}>Retry</button>} /></section>;
  if (!data.scans) return <section className="card"><div className="card-body col" style={{ gap: 10 }}>{[0, 1, 2].map((i) => <div key={i} className="lob-skel-line" />)}</div></section>;
  return (
    <div className="as-tblcard">
      <DataTable rows={scans} columns={cols} rowKey={(x) => x.id} pageSize={15} initialSort={{ key: "at", dir: "desc" }}
        toolbar={<><span className="strong">Backend scans</span><span className="muted small">{scans.length} for {s.lob.name}</span><span className="spacer" /><button className="btn sm ghost" onClick={() => void loadScans()} disabled={status?.state === "loading"}><Icon name="refresh" size={14} /> Refresh</button></>}
        empty={<EmptyState icon="upload" title="No scans imported for this line of business" body="Import a scan file and choose this line of business." action={<Link to="/vulnerabilities/imports" className="btn sm primary">Import a scan</Link>} />} />
    </div>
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
          uploadsSlice.set((l) => [{ id, lobId: s.lob.id, fileName: file.name, format, kind: k, sizeBytes: file.size, uploadedAt: new Date().toISOString(), uploadedBy: sessionSlice.get().userEmail, ...rec }, ...l]);
          logActivity(`uploaded ${file.name} to ${s.lob.name}`, undefined, `/lobs/${s.lob.id}?tab=imports&view=uploads`);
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
    logActivity(`applied the inventory mapping for ${s.lob.name} (${updates.size} assets updated)`, undefined, `/lobs/${s.lob.id}?tab=imports&view=mapping`);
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
