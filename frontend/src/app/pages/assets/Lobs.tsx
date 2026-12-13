/** Lines of business: portfolio overview (cards or table), cross-LOB comparison, and create / edit / delete. */
import { isLive, liveDeleteLob, liveSaveLob } from "../../live/writes";
import { liveStatusSlice, loadAll } from "../../live/sync";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { assetsSlice, lobsSlice, sessionSlice, logActivity, PEOPLE, personName, riskPct, ticketsSlice, vulnsSlice, type Lob } from "../../data/core";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, DataTable, EmptyState, Field, Kpi, Menu, Modal, PageHeader, Progress, SearchInput, Seg, Select, useLocalState, useToast, type Column } from "../../ui/kit";
import { VulnDrawer } from "../../components/VulnDrawer";
import { SendEmailModal } from "../../components/SendEmailModal";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { RiskScore } from "./cells";
import { exportCsv, exportMessage, riskTone, summaryRow, ticketSeed, useLobStats, useOwnerOptions, type LobStats } from "./lob/model";
import { AssignOwnerModal, Delta, HeatTable, LobMark, MixBar, RankedRisk, RiskPill, SevBar, SEV_VAR, Spark, StatCell } from "./lob/ui";

// Kept for other screens that import them from here.
export { dueDate, slaDays, useLobStats, riskTone, type LobStats } from "./lob/model";
export { SevBar } from "./lob/ui";

type SortKey = "risk" | "critical" | "breaches" | "name";
type Dialog = { kind: "edit"; lob: Lob | "new" } | { kind: "owner"; lob: Lob } | { kind: "email"; lob: Lob } | { kind: "ticket"; s: LobStats } | { kind: "delete"; s: LobStats };

export function LobsPage() {
  const stats = useLobStats();
  const lobs = lobsSlice.use();
  const assets = assetsSlice.use();
  const status = liveStatusSlice.use();
  const nav = useNavigate();
  const toast = useToast();
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [view, setView] = useLocalState<"cards" | "table">("lobs.view", "cards");
  const [sortBy, setSortBy] = useLocalState<SortKey>("lobs.sort.v2", "risk");
  const open = (id: string, tab?: string) => nav(`/lobs/${id}${tab ? `?tab=${tab}` : ""}`);

  const live = isLive();
  const lobState = status.lobs?.state;
  const loading = live && !stats.length && (!lobState || lobState === "loading" || lobState === "idle");
  const failed = live && !stats.length && lobState === "error";

  const totals = useMemo(() => {
    const names = new Set(stats.map((s) => s.lob.name));
    const devices = assets.filter((a) => a.class === "UnifiedDevice" && names.has(a.lob));
    const openIds = new Set(stats.flatMap((s) => s.open.map((v) => v.id)));
    const sum = (f: (s: LobStats) => number) => stats.reduce((n, s) => n + f(s), 0);
    return {
      assets: sum((s) => s.assets), unassigned: assets.filter((a) => !names.has(a.lob)).length, open: openIds.size,
      critical: sum((s) => s.bySev.Critical), high: sum((s) => s.bySev.High), kev: sum((s) => s.kev), prioritized: sum((s) => s.prioritized),
      overdue: sum((s) => s.overdue), avgSla: stats.length ? Math.round(sum((s) => s.sla) / stats.length) : 100,
      edr: devices.length ? Math.round((devices.filter((a) => a.edrInstalled).length / devices.length) * 100) : 0, noEdr: devices.filter((a) => !a.edrInstalled).length,
    };
  }, [stats, assets]);

  const needle = q.trim().toLowerCase();
  const shown = stats
    .filter((s) => !needle || `${s.lob.name} ${s.lob.description} ${s.lob.owner} ${personName(s.lob.owner)}`.toLowerCase().includes(needle))
    .sort((a, b) => sortBy === "name" ? a.lob.name.localeCompare(b.lob.name)
      : sortBy === "critical" ? b.bySev.Critical - a.bySev.Critical || b.bySev.High - a.bySev.High
      : sortBy === "breaches" ? b.overdue - a.overdue || b.risk - a.risk : b.risk - a.risk || b.bySev.Critical - a.bySev.Critical);

  const doExport = async () => {
    const rows = shown.map(summaryRow);
    const [msg, icon] = exportMessage(await exportCsv("lines-of-business", rows), rows.length, "lines of business");
    toast(msg, icon);
  };
  const actions = (s: LobStats) => ({
    open: () => open(s.lob.id),
    upload: () => open(s.lob.id, "imports"),
    owner: () => setDialog({ kind: "owner", lob: s.lob }),
    email: () => setDialog({ kind: "email", lob: s.lob }),
    ticket: () => setDialog({ kind: "ticket", s }),
    edit: () => setDialog({ kind: "edit", lob: s.lob }),
    del: () => setDialog({ kind: "delete", s }),
    exportVulns: async () => {
      const rows = s.open.map((v) => ({ cve: v.cve, title: v.title, severity: v.severity, risk_100: riskPct(v.score.risk), prioritized: v.score.prioritized ? "yes" : "no", kev: v.kev ? "yes" : "no", status: v.status, sla_due: s.due.get(v.id)?.toISOString().slice(0, 10) ?? "exception" }));
      const [msg, icon] = exportMessage(await exportCsv(`${s.lob.name}-open-vulnerabilities`, rows), rows.length, `open vulnerabilities of ${s.lob.name}`);
      toast(msg, icon);
    },
  });

  const cols: Column<LobStats>[] = [
    { key: "name", header: "Line of business", sort: (s) => s.lob.name, render: (s) => (
      <span className="row" style={{ gap: 10, minWidth: 0, maxWidth: 260 }}><LobMark lob={s.lob} size={28} />
        <span className="col" style={{ minWidth: 0 }}><span className="strong ellipsis" title={s.lob.name}>{s.lob.name}</span><span className="faint xs ellipsis">{s.lob.owner ? personName(s.lob.owner) : "No owner"}</span></span></span>) },
    { key: "risk", header: "Risk /100", sort: (s) => s.risk, render: (s) => <RiskScore value={s.risk} width={44} /> },
    { key: "trend", header: "Open, 12 months", sort: (s) => s.trendDelta, render: (s) => <span className="row" style={{ gap: 8 }}><Spark values={s.trend} width={84} height={24} /><Delta value={s.trendDelta} suffix="" /></span> },
    { key: "crit", header: "Critical", align: "right", sort: (s) => s.bySev.Critical, render: (s) => <span className="mono strong" style={{ color: s.bySev.Critical ? "var(--crit)" : undefined }}>{s.bySev.Critical}</span> },
    { key: "high", header: "High", align: "right", sort: (s) => s.bySev.High, render: (s) => <span className="mono strong" style={{ color: s.bySev.High ? "var(--high)" : undefined }}>{s.bySev.High}</span> },
    { key: "pri", header: "Prioritized", align: "right", sort: (s) => s.prioritized, render: (s) => <span className="mono">{s.prioritized}</span> },
    { key: "kev", header: "KEV", align: "right", sort: (s) => s.kev, render: (s) => <span className="mono">{s.kev}</span> },
    { key: "breach", header: "SLA breaches", align: "right", sort: (s) => s.overdue, render: (s) => s.overdue ? <span className="badge tone-crit">{s.overdue}</span> : <span className="faint mono">0</span> },
    { key: "sla", header: "SLA met", align: "right", sort: (s) => s.sla, render: (s) => <span className="mono">{s.sla}%</span> },
    { key: "edr", header: "EDR", align: "right", sort: (s) => s.edrCoverage, render: (s) => <span className="mono" style={{ color: s.devices && s.edrCoverage < 50 ? "var(--crit)" : undefined }}>{s.devices ? `${s.edrCoverage}%` : "—"}</span> },
    { key: "assets", header: "Assets", align: "right", sort: (s) => s.assets, render: (s) => <span className="mono">{s.assets.toLocaleString()}</span> },
    { key: "mix", header: "Node types", render: (s) => <div style={{ width: 120 }}><MixBar items={s.nodeTypes} legend={false} /></div> },
    { key: "act", header: "", render: (s) => <span onClick={(e) => e.stopPropagation()}><LobMenu a={actions(s)} canTicket={s.top.length > 0 || s.prioritized > 0} /></span> },
  ];

  const d = dialog;
  return (
    <div className="page as-page">
      <PageHeader title="Lines of business" actions={<>
        <button className="btn sm" onClick={() => void doExport()} disabled={!shown.length}><Icon name="download" size={14} /> Export CSV</button>
        <button className="btn sm primary" onClick={() => setDialog({ kind: "edit", lob: "new" })}><Icon name="plus" size={14} /> New line of business</button>
      </>} />
      <div className="as-kpis">
        <Kpi value={stats.length} label="Lines of business" meta={`${totals.assets.toLocaleString()} assets · ${totals.unassigned.toLocaleString()} unassigned`} icon="building" tone="neutral" />
        <Kpi value={<><span style={{ color: totals.critical ? "var(--crit)" : undefined }}>{totals.critical}</span><span className="faint"> + </span><span style={{ color: totals.high ? "var(--high)" : undefined }}>{totals.high}</span></>} label="Open critical + high" meta={`${totals.open.toLocaleString()} open in all · ${totals.kev} on KEV`} icon="bug" tone="crit" />
        <Kpi value={totals.prioritized.toLocaleString()} label="Prioritized" meta="Open, at or above the risk threshold" icon="target" tone="high" />
        <Kpi value={totals.overdue.toLocaleString()} label="SLA breaches" meta={`${totals.avgSla}% within SLA on average`} icon="clock" tone={totals.overdue ? "high" : "low"} />
        <Kpi value={`${totals.edr}%`} label="EDR coverage" meta={`${totals.noEdr.toLocaleString()} devices without an agent`} icon="shieldCheck" tone={totals.edr >= 80 ? "low" : "high"} />
      </div>

      {stats.length > 0 && (
        <div className="row wrap lob-toolbar">
          <SearchInput value={q} onChange={setQ} placeholder="Find a line of business or owner" style={{ width: 260, maxWidth: "100%" }} />
          <span className="spacer" />
          <span className="muted small">Sort</span>
          <Seg size="sm" value={sortBy} onChange={setSortBy} options={[{ value: "risk", label: "Risk" }, { value: "critical", label: "Critical + high" }, { value: "breaches", label: "SLA breaches" }, { value: "name", label: "Name" }]} />
          <Seg size="sm" value={view} onChange={setView} options={[{ value: "cards", label: <span className="row" style={{ gap: 5 }}><Icon name="grid" size={13} />Cards</span> }, { value: "table", label: <span className="row" style={{ gap: 5 }}><Icon name="list" size={13} />Table</span> }]} />
        </div>
      )}

      {loading ? (
        <div className="lob-grid" aria-busy="true">{[0, 1, 2].map((i) => <section key={i} className="card lob-card lob-skel"><span /><span /><span /><span /></section>)}</div>
      ) : failed ? (
        <div className="card"><EmptyState icon="alert" title="Lines of business could not be loaded" body={status.lobs?.error} action={<button className="btn" onClick={() => void loadAll()}><Icon name="refresh" size={14} /> Retry</button>} /></div>
      ) : stats.length === 0 ? (
        <div className="card"><EmptyState icon="building" title="No lines of business" body="Create one to group assets so owners, contacts and SLAs follow the business." action={<button className="btn primary" onClick={() => setDialog({ kind: "edit", lob: "new" })}>New line of business</button>} /></div>
      ) : !shown.length ? (
        <div className="card"><EmptyState icon="search" title="No line of business matches" body={`Nothing matches "${q}".`} action={<button className="btn" onClick={() => setQ("")}>Clear search</button>} /></div>
      ) : view === "cards" ? (
        <div className="lob-grid">{shown.map((s) => <LobCard key={s.lob.id} s={s} a={actions(s)} onVuln={setVulnId} />)}</div>
      ) : (
        <div className="as-tblcard"><DataTable rows={shown} columns={cols} rowKey={(s) => s.lob.id} onRowClick={(s) => open(s.lob.id)} pageSize={50} /></div>
      )}

      {stats.length > 0 && (
        <div className="lob-compare">
          <section className="card">
            <div className="card-head"><div className="grow"><h3>Risk ranking</h3><div className="sub">Risk out of 100, with open critical, high and SLA breaches</div></div></div>
            <div className="card-body"><RankedRisk stats={stats} onOpen={(id) => open(id)} /></div>
          </section>
          <section className="card">
            <div className="card-head"><div className="grow"><h3>Where the open findings sit</h3><div className="sub">Severity by node type or by line of business</div></div></div>
            <div className="card-body"><HeatTable stats={stats} lobs={lobs} /></div>
          </section>
        </div>
      )}

      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      {d?.kind === "edit" && <LobModal initial={d.lob === "new" ? undefined : d.lob} onClose={() => setDialog(null)} onCreated={(id) => open(id)} />}
      {d?.kind === "owner" && <AssignOwnerModal lob={d.lob} onClose={() => setDialog(null)} />}
      <SendEmailModal open={d?.kind === "email"} onClose={() => setDialog(null)} context={d?.kind === "email" ? { kind: "lob", id: d.lob.id } : undefined} defaultTo={d?.kind === "email" && d.lob.owner ? [d.lob.owner] : undefined} />
      {d?.kind === "ticket" && <LobTicketModal s={d.s} onClose={() => setDialog(null)} />}
      <ConfirmDialog open={d?.kind === "delete"} onClose={() => setDialog(null)} danger title={`Delete ${d?.kind === "delete" ? d.s.lob.name : ""}?`} confirmLabel="Delete line of business"
        body={d?.kind !== "delete" ? "" : live ? <>The line of business is deactivated on the backend and no longer listed. Its {d.s.assets} assets, vulnerabilities, tickets and scan history are kept.</> : <>The {d.s.assets} assets in this line of business become <b>Unassigned</b>. Vulnerabilities, tickets and upload history are kept.</>}
        onConfirm={() => {
          if (d?.kind !== "delete") return;
          const { lob } = d.s;
          if (live) { void liveDeleteLob(lob.id).then(() => toast(`${lob.name} deactivated`), (e) => toast(`${lob.name} not deleted: ${e instanceof Error ? e.message : String(e)}`, "alert")); return; }
          lobsSlice.set((l) => l.filter((x) => x.id !== lob.id));
          assetsSlice.set((l) => l.map((a) => (a.lob === lob.name ? { ...a, lob: "Unassigned" } : a)));
          logActivity(`deleted line of business ${lob.name}`);
          toast(`${lob.name} deleted`);
        }} />
    </div>
  );
}

type Actions = { open: () => void; upload: () => void; owner: () => void; email: () => void; ticket: () => void; edit: () => void; del: () => void; exportVulns: () => Promise<void> };
function LobMenu({ a, canTicket }: { a: Actions; canTicket: boolean }) {
  return (
    <Menu items={[
      { label: "Open workspace", icon: "arrowUpRight", onClick: a.open },
      { label: "Assign owner", icon: "user", onClick: a.owner },
      { label: "Send email", icon: "mail", onClick: a.email },
      { label: "Create ticket", icon: "ticket", onClick: a.ticket, disabled: !canTicket },
      { label: "Export open vulnerabilities", icon: "download", onClick: () => void a.exportVulns() },
      { label: "Upload scan or inventory", icon: "upload", onClick: a.upload },
      { label: "Edit details", icon: "pencil", onClick: a.edit },
      { sep: true, label: "" },
      { label: "Delete", icon: "trash", danger: true, onClick: a.del },
    ]} />
  );
}

/** Create a ticket for a line of business, prefilled with its prioritized (else critical and high) open vulnerabilities. */
export function LobTicketModal({ s, onClose }: { s: LobStats; onClose: () => void }) {
  const seed = useMemo(() => ticketSeed(s), [s]);
  return <CreateTicketModal open onClose={onClose} vulnIds={seed.vulnIds} assetIds={seed.assetIds} defaultTitle={seed.title} />;
}

function LobCard({ s, a, onVuln }: { s: LobStats; a: Actions; onVuln: (id: string) => void }) {
  const ownerName = s.lob.owner ? personName(s.lob.owner) : "";
  const edrColor = !s.devices ? "var(--surface-3)" : s.edrCoverage >= 80 ? "var(--low)" : s.edrCoverage >= 50 ? "var(--med)" : "var(--crit)";
  return (
    <section className="card hover lob-card" style={{ ["--lob" as string]: s.lob.color }} onClick={a.open} role="link" tabIndex={0} aria-label={`Open ${s.lob.name}`} onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) a.open(); }}>
      <header className="lob-card-head">
        <LobMark lob={s.lob} />
        <div className="grow" style={{ minWidth: 0 }}>
          <div className="lob-card-name ellipsis" title={s.lob.name}>{s.lob.name}</div>
          <div className="faint xs ellipsis" title={s.lob.description}>{s.lob.description || "No description"}</div>
        </div>
        <span onClick={(e) => e.stopPropagation()}><LobMenu a={a} canTicket={s.top.length > 0 || s.prioritized > 0} /></span>
      </header>

      <div className="lob-card-risk">
        <RiskPill value={s.risk} size="lg" />
        <div className="lob-card-trend">
          <Spark values={s.trend} width={128} height={34} color={riskTone(s.risk)} label={`Open exposures over 12 months: ${s.trend[0] ?? 0} to ${s.trend[s.trend.length - 1] ?? 0}`} />
          <Delta value={s.trendDelta} />
        </div>
      </div>

      <div className="lob-card-stats">
        <StatCell label="Critical" value={s.bySev.Critical} tone={s.bySev.Critical ? "var(--crit)" : undefined} />
        <StatCell label="High" value={s.bySev.High} tone={s.bySev.High ? "var(--high)" : undefined} />
        <StatCell label="Prioritized" value={s.prioritized} hint="Open vulnerabilities at or above the risk threshold" />
        <StatCell label="KEV" value={s.kev} hint="On the CISA Known Exploited Vulnerabilities list" />
        <StatCell label="SLA breached" value={s.overdue} tone={s.overdue ? "var(--crit)" : undefined} hint={`${s.sla}% of open vulnerabilities are within SLA`} />
      </div>
      <SevBar bySev={s.bySev} height={6} />

      <div className="lob-card-top">
        <div className="row"><span className="section-label grow">Top critical and high</span>{s.top.length > 3 && <span className="faint xs">+{s.top.length - 3} more</span>}</div>
        {s.top.length ? s.top.slice(0, 3).map((v) => (
          <button key={v.id} type="button" className="lob-vuln" onClick={(e) => { e.stopPropagation(); onVuln(v.id); }} title={`${v.cve}: ${v.title}`}>
            <span className="lob-sev-dot" style={{ background: SEV_VAR[v.severity] }} title={v.severity} />
            <span className="mono xs strong as-nowrap">{v.cve}</span>
            <span className="ellipsis small muted grow">{v.title}</span>
            {v.kev && <span className="badge tone-crit sq" style={{ height: 18, fontSize: 10.5 }}>KEV</span>}
            <span className="mono xs strong as-nowrap" style={{ color: riskTone(riskPct(v.score.risk)) }}>{riskPct(v.score.risk)}</span>
          </button>
        )) : <div className="row small muted" style={{ gap: 6, padding: "4px 0" }}><Icon name="checkCircle" size={15} style={{ color: "var(--low)" }} />No open critical or high vulnerabilities</div>}
      </div>

      <div className="lob-card-split">
        <div className="col" style={{ gap: 5, minWidth: 0 }}>
          <div className="row xs"><span className="muted grow">EDR coverage</span><span className="mono strong">{s.devices ? `${s.edrCoverage}%` : "—"}</span></div>
          <Progress value={s.edrCoverage} color={edrColor} />
        </div>
        <div className="col" style={{ gap: 5, minWidth: 0 }}>
          <div className="row xs"><span className="muted grow">SLA met</span><span className="mono strong">{s.sla}%</span></div>
          <Progress value={s.sla} color={s.sla >= 85 ? "var(--low)" : s.sla >= 65 ? "var(--med)" : "var(--crit)"} />
        </div>
      </div>

      <div className="col" style={{ gap: 6, minWidth: 0 }}>
        <div className="row xs"><span className="muted grow">{s.assets.toLocaleString()} assets · {s.devices.toLocaleString()} devices</span><span className="faint">Node types</span></div>
        <MixBar items={s.nodeTypes} max={3} />
      </div>

      <footer className="lob-card-foot">
        {ownerName ? <><Avatar name={ownerName} size="sm" /><span className="ellipsis small grow" title={s.lob.owner}>{ownerName}</span></> : <button type="button" className="btn sm ghost" onClick={(e) => { e.stopPropagation(); a.owner(); }}><Icon name="user" size={13} /> Assign owner</button>}
        {!ownerName && <span className="grow" />}
        <span className="lob-open xs">Open workspace <Icon name="arrowRight" size={13} /></span>
      </footer>
    </section>
  );
}

/** Muted swatches: the LOB colour is only ever a small accent. */
const PALETTE = ["#5b8a84", "#7b78a6", "#5f7fa8", "#b08463", "#a8798f", "#7a9468", "#a87272", "#a39260", "#5e93a0", "#8a8a94"];

export function LobModal({ initial, onClose, onCreated }: { initial?: Lob; onClose: () => void; onCreated?: (id: string) => void }) {
  const lobs = lobsSlice.use();
  const toast = useToast();
  const [name, setName] = useState(initial?.name ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const live = isLive();
  const me = sessionSlice.use();
  const [owner, setOwner] = useState<string>(initial?.owner ?? (live ? me.userEmail : PEOPLE[0][1]));
  const ownerOptions = useOwnerOptions(owner);
  const [color, setColor] = useState(initial?.color ?? PALETTE[lobs.length % PALETTE.length]);
  const [repo, setRepo] = useState(initial?.tenableRepository ?? "");
  const [busy, setBusy] = useState(false);
  const clash = lobs.some((l) => l.name.toLowerCase() === name.trim().toLowerCase() && l.id !== initial?.id);
  const save = () => {
    const n = name.trim();
    if (isLive()) {
      // The backend keeps name, description, owner and Tenable repository; the colour stays in this browser.
      setBusy(true);
      void liveSaveLob({ name: n, description: description.trim(), owner_email: owner || null, tenable_repository: repo.trim() || null }, initial?.id).then((l) => {
        lobsSlice.set((list) => list.map((x) => (x.id === l.id ? { ...x, owner: l.owner_email ?? owner, color, tenableRepository: l.tenable_repository ?? (repo.trim() || undefined) } : x)));
        toast(initial ? `${n} saved` : `${n} created. Upload a scan to populate it.`);
        onClose(); if (!initial) onCreated?.(l.id);
      }, (e) => toast(`${n} not saved: ${e instanceof Error ? e.message : String(e)}`, "alert")).finally(() => setBusy(false));
      return;
    }
    if (initial) {
      lobsSlice.set((l) => l.map((x) => (x.id === initial.id ? { ...x, name: n, description: description.trim(), owner, color, tenableRepository: repo.trim() || undefined } : x)));
      if (n !== initial.name) {
        assetsSlice.set((l) => l.map((a) => (a.lob === initial.name ? { ...a, lob: n } : a)));
        vulnsSlice.set((l) => l.map((v) => (v.lob === initial.name ? { ...v, lob: n } : v)));
        ticketsSlice.set((l) => l.map((t) => (t.lob === initial.name ? { ...t, lob: n } : t)));
      }
      logActivity(`updated line of business ${n}`);
      toast(`${n} saved`);
      onClose();
    } else {
      const id = "lob-" + (n.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 24) || uid("x").slice(0, 8));
      const finalId = lobs.some((l) => l.id === id) ? `${id}-${Date.now().toString(36).slice(-4)}` : id;
      lobsSlice.set((l) => [...l, { id: finalId, name: n, description: description.trim(), owner, color, tenableRepository: repo.trim() || undefined, createdAt: new Date().toISOString() }]);
      logActivity(`created line of business ${n}`, undefined, `/lobs/${finalId}`);
      toast(`${n} created. Upload a scan or inventory to populate it.`);
      onClose(); onCreated?.(finalId);
    }
  };
  return (
    <Modal open onClose={onClose} title={initial ? `Edit ${initial.name}` : "New line of business"}
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim() || clash || busy} onClick={save}>{busy ? "Saving…" : initial ? "Save changes" : "Create"}</button></>}>
      <Field label="Name" hint={clash ? <span style={{ color: "var(--crit)" }}>A line of business with this name already exists.</span> : undefined}>
        <input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Fixed Broadband" />
      </Field>
      <Field label="Description"><textarea className="textarea" style={{ minHeight: 70 }} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Systems and services this line of business covers" /></Field>
      <div className="grid g2">
        <Field label="Owner"><Select className="as-select" value={owner} onChange={setOwner} options={ownerOptions} ariaLabel="Owner" /></Field>
        <Field label="Tenable repository" hint="Optional: scans from this repository land here"><input className="input" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="e.g. core-repo" /></Field>
      </div>
      <Field label="Accent colour" hint={live ? "Kept in this browser; used as a small marker only." : "Used as a small marker only."}>
        <div className="row wrap" style={{ gap: 6 }}>
          {[...new Set([...PALETTE, ...(initial?.color && !PALETTE.includes(initial.color) ? [initial.color] : [])])].map((c) => (
            <button key={c} type="button" className="as-swatch lob-swatch" aria-label={`Colour ${c}`} aria-pressed={c === color} style={{ ["--lob" as string]: c, outline: c === color ? "2px solid var(--ink)" : undefined }} onClick={() => setColor(c)} />
          ))}
        </div>
      </Field>
    </Modal>
  );
}
