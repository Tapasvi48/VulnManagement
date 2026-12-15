/**
 * New this week (/vulnerabilities/new): CVEs that are new in the last days and touch the estate
 * (first found by a scan, newly in CISA KEV or NVD, or named by a vendor advisory published in the
 * window), with the products and hosts they affect per line of business, whether a scan has
 * confirmed them, and the case that covers them. Each row can open a case (prefilled) or ask
 * Tenable for a targeted scan of the affected hosts.
 *
 * Threat intel (KEV, EPSS, NVD) and every advisory source sync daily; the header shows when.
 * Live: GET /api/intel/new. Demo: data/inbox.ts over the seeded vulnerabilities and advisories.
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { assetsSlice, casesSlice, vulnsSlice, ago, CASE_STATUS_LABEL, type CaseStatus } from "../../data/core";
import { advisoriesSlice } from "../../data/advisories";
import { targetedScansSlice } from "../../data/scans";
import { demoInbox, inboxFromApi, INBOX_SOURCE_LABEL, type InboxItem, type InboxSource } from "../../data/inbox";
import { NewCaseModal, type NewCaseAdvisory, type NewCaseProps } from "../../components/NewCaseModal";
import { TargetedScanModal, type ScanTarget } from "../../components/TargetedScanModal";
import { Badge, Callout, CvssPill, DataTable, FilterChip, Kpi, PageHeader, SearchInput, Seg, SeverityBadge, Tag, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { isLive } from "../../live/writes";
import * as api from "../../live/api";

const DAYS = ["7", "14", "30"] as const;
const SRC_TONE: Record<InboxSource, string | undefined> = { kev: "crit", nvd: "info", advisory: "violet", scan: undefined };
const SEV_RANK: Record<string, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 };
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const LIVE_CASE: Record<string, string> = { open: "Open", in_progress: "Open", awaiting_verification: "Awaiting verification", resolved: "Resolved", closed: "Resolved" };

export function NewThisWeekPage() {
  const live = isLive();
  const nav = useNavigate();
  const toast = useToast();
  const vulns = vulnsSlice.use();
  const advisories = advisoriesSlice.use();
  const assets = assetsSlice.use();
  const cases = casesSlice.use();
  const scans = targetedScansSlice.use();
  const [days, setDays] = useState<(typeof DAYS)[number]>("7");
  const [q, setQ] = useState("");
  const [src, setSrc] = useState<string[]>([]);
  const [lob, setLob] = useState<string[]>([]);
  const [conf, setConf] = useState<string[]>([]);
  const [caseF, setCaseF] = useState<string[]>([]);
  const [livePage, setLivePage] = useState<api.ApiNewPage | null>(null);
  const [liveItems, setLiveItems] = useState<InboxItem[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [more, setMore] = useState(false);
  const [caseFor, setCaseFor] = useState<{ vulnIds: string[]; advisory?: NewCaseAdvisory; prefill: NonNullable<NewCaseProps["prefill"]> } | null>(null);
  const [scanFor, setScanFor] = useState<ScanTarget | null>(null);

  const load = useCallback(async () => {
    if (!live) return;
    try {
      const r = await api.inbox.list({ days: Number(days) });
      setLivePage(r); setLiveItems(r.items.map(inboxFromApi)); setErr(null);
    } catch (e) { setErr(msg(e)); }
  }, [live, days]);
  useEffect(() => { setLiveItems(null); void load(); }, [load]);

  const demoItems = useMemo(() => (live ? [] : demoInbox(Number(days), vulns, advisories, assets, cases, scans)), [live, days, vulns, advisories, assets, cases, scans]);
  const items = live ? liveItems ?? [] : demoItems;

  const loadMore = async () => {
    if (!livePage?.next_cursor) return;
    setMore(true);
    try {
      const r = await api.inbox.list({ days: Number(days), after: livePage.next_cursor });
      setLivePage(r); setLiveItems((l) => [...(l ?? []), ...r.items.map(inboxFromApi)]);
    } catch (e) { toast(msg(e), "alert"); } finally { setMore(false); }
  };

  const lobs = useMemo(() => [...new Set(items.flatMap((i) => Object.keys(i.affected.byLob)))].sort(), [items]);
  const needle = q.trim().toLowerCase();
  const rows = items.filter((i) =>
    (!src.length || i.sources.some((s) => src.includes(s)))
    && (!lob.length || Object.keys(i.affected.byLob).some((l) => lob.includes(l)))
    && (!conf.length || conf.includes(i.confirmed ? "yes" : "no"))
    && (!caseF.length || caseF.includes(i.case ? "yes" : "no"))
    && (!needle || [i.cve ?? "", i.title, ...i.products, ...i.advisories.map((a) => a.sourceId)].some((s) => s.toLowerCase().includes(needle))));

  const kpi = {
    total: items.length,
    confirmed: items.filter((i) => i.confirmed).length,
    unscanned: items.filter((i) => !i.confirmed && i.affected.total > 0).length,
    kev: items.filter((i) => i.kev).length,
    noCase: items.filter((i) => !i.case).length,
  };

  const openCase = (i: InboxItem) => {
    const a = i.advisories[0];
    setCaseFor({
      vulnIds: i.vulnIds,
      advisory: a ? { id: a.id, liveId: a.liveId, sourceId: a.sourceId, title: a.title, vendor: a.vendor, product: a.product, cves: i.cve ? [i.cve] : [], severity: a.severity } : undefined,
      prefill: {
        title: i.cve ? `${i.products[0] ?? i.vendor ?? "Fix"}: ${i.title} (${i.cve})` : i.title, product: i.products[0], vendor: i.vendor,
        cves: i.cve ? [i.cve] : [], lob: Object.keys(i.affected.byLob).length === 1 ? Object.keys(i.affected.byLob)[0] : undefined, severity: i.severity,
      },
    });
  };
  const openScan = (i: InboxItem) => setScanFor({
    label: i.cve ?? i.advisories[0]?.sourceId ?? i.title, cves: i.cve ? [i.cve] : [], vulnIds: i.vulnIds,
    vulnLiveId: live && i.vulnIds.length === 1 ? i.vulnIds[0] : undefined, advisoryId: live && !i.cve ? i.advisories[0]?.liveId : undefined,
    product: i.products[0], vendor: i.vendor, itemKey: i.key,
    lobs: live ? Object.entries(i.affected.byLob).map(([l, n]) => ({ lob: l, hosts: n, basis: i.affected.basis === "product" ? "product" as const : "affected" as const })) : undefined,
  });

  const cols: Column<InboxItem>[] = [
    {
      key: "cve", header: "Vulnerability", sort: (i) => i.cve ?? i.title, render: (i) => (
        <div className="col" style={{ gap: 0, minWidth: 0, maxWidth: 440 }}>
          <span className="row" style={{ gap: 6 }}>
            {i.cve ? (i.vulnIds.length === 1 ? <Link className="mono small strong" to={`/vulnerabilities/${i.vulnIds[0]}`} onClick={(e) => e.stopPropagation()}>{i.cve}</Link> : <span className="mono small strong">{i.cve}</span>) : <span className="mono small strong">{i.advisories[0]?.sourceId}</span>}
            {i.kev && <Tag tone="crit">KEV</Tag>}
          </span>
          <span className="faint xs ellipsis" title={i.title}>{i.title}</span>
        </div>
      ),
    },
    { key: "src", header: "Source", width: 170, sort: (i) => i.sources.join(), render: (i) => <span className="row wrap" style={{ gap: 4 }}>{i.sources.map((s) => <Tag key={s} tone={SRC_TONE[s]}>{s === "advisory" && i.advisories[0]?.vendor ? i.advisories[0].vendor : INBOX_SOURCE_LABEL[s] ?? s}</Tag>)}</span> },
    { key: "sev", header: "Severity", width: 130, sort: (i) => (SEV_RANK[i.severity ?? ""] ?? 0) * 100 + (i.cvss ?? 0), render: (i) => <span className="row" style={{ gap: 6 }}>{i.severity ? <SeverityBadge severity={i.severity} /> : <span className="faint">—</span>}{i.cvss != null && <CvssPill score={i.cvss} />}</span> },
    { key: "epss", header: "EPSS", width: 70, align: "right", sort: (i) => i.epss ?? -1, render: (i) => (i.epss != null ? <span className="mono small">{(i.epss * 100).toFixed(i.epss < 0.1 ? 1 : 0)}%</span> : <span className="faint">—</span>) },
    { key: "prod", header: "Products", width: 160, sort: (i) => i.products.join(), render: (i) => <span className="small ellipsis" title={i.products.join(", ")}>{i.products.slice(0, 2).join(", ") || "—"}{i.products.length > 2 ? ` +${i.products.length - 2}` : ""}</span> },
    {
      key: "aff", header: "Affected", width: 170, sort: (i) => i.affected.total, render: (i) => i.affected.total ? (
        <span title={Object.entries(i.affected.byLob).map(([l, n]) => `${l}: ${n}`).join("\n")}>
          <b>{i.affected.total}</b> <span className="muted small">host{i.affected.total === 1 ? "" : "s"} · {Object.keys(i.affected.byLob).length} LOB{Object.keys(i.affected.byLob).length === 1 ? "" : "s"}</span>
          <div className="faint xs">{i.affected.basis === "product" ? "run the product" : "carry it"}</div>
        </span>
      ) : <span className="faint">—</span>,
    },
    {
      key: "scan", header: "Scan", width: 150, sort: (i) => (i.confirmed ? 2 : i.scan ? 1 : 0), render: (i) => (
        <div className="col" style={{ gap: 0 }} title={i.scan?.message}>
          {i.confirmed ? <span><Badge tone="low">Confirmed</Badge></span> : <span><Badge tone="med">Not confirmed</Badge></span>}
          <span className="faint xs">{i.scan ? `scan requested ${ago(i.scan.at)}` : i.lastSeen ? `last scanned ${ago(i.lastSeen)}` : "no scan yet"}</span>
        </div>
      ),
    },
    { key: "case", header: "Case", width: 150, sort: (i) => i.case?.id ?? "", render: (i) => (i.case ? <div className="col" style={{ gap: 0 }}><Link className="mono small" to={`/remediation/cases/${i.case.id}`} onClick={(e) => e.stopPropagation()}>{i.case.id}</Link><span className="faint xs">{live ? LIVE_CASE[i.case.status] ?? i.case.status : CASE_STATUS_LABEL[i.case.status as CaseStatus] ?? i.case.status}</span></div> : <span className="faint">—</span>) },
    { key: "at", header: "New since", width: 100, sort: (i) => i.at, render: (i) => <span className="small">{ago(i.at)}</span> },
    {
      key: "act", header: "", width: 200, render: (i) => (
        <span className="row" style={{ gap: 6, justifyContent: "flex-end" }} onClick={(e) => e.stopPropagation()}>
          {!i.case && <button className="btn sm" onClick={() => openCase(i)}><Icon name="plus" size={13} /> Case</button>}
          <button className="btn sm" disabled={!i.affected.total} title={i.affected.total ? "Ask Tenable to rescan the affected hosts" : "No host is known to carry it or run the product"} onClick={() => openScan(i)}><Icon name="refresh" size={13} /> Scan</button>
        </span>
      ),
    },
  ];

  const sync = livePage?.sync;
  const advDays = sync ? Object.values(sync.advisory_intervals) : [];
  const syncLine = live
    ? sync ? <>Threat intel {sync.offline ? "is offline" : sync.intel_interval_hours ? `syncs every ${sync.intel_interval_hours} h` : "schedule is off"}{sync.intel_last_success_at ? <> · last {ago(sync.intel_last_success_at)}</> : null} · {advDays.length} advisory source{advDays.length === 1 ? "" : "s"}{advDays.length && advDays.every((h) => h === 24) ? " daily" : ""}</> : null
    : <>Threat intel and vendor advisories sync daily (demo data)</>;

  return (
    <div className="page">
      <PageHeader title="New this week" crumbs={[{ label: "Vulnerabilities", to: "/vulnerabilities" }, { label: "New" }]}
        actions={<>
          <Seg size="sm" value={days} onChange={setDays} options={DAYS.map((d) => ({ value: d, label: `${d} days` }))} />
          <button className="btn" onClick={() => nav("/configure/advisory-sources")}><Icon name="database" size={15} /> Advisory sources</button>
          <button className="btn primary" onClick={() => setCaseFor({ vulnIds: [], prefill: {} })}><Icon name="plus" size={15} /> New case</button>
        </>} />
      <div className="muted small row" style={{ gap: 6, marginTop: -8 }}><Icon name="clock" size={13} /> {syncLine}</div>
      {err && <Callout tone="warn" title="Could not load new vulnerabilities">{err}</Callout>}
      <div className="grid g5" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: 12 }}>
        <Kpi value={kpi.total} label={`New in ${days} days`} icon="zap" />
        <Kpi value={kpi.confirmed} label="Confirmed by a scan" icon="checkCircle" tone="high" onClick={() => setConf(["yes"])} />
        <Kpi value={kpi.unscanned} label="On estate products, not scanned" icon="target" tone="med" onClick={() => setConf(["no"])} />
        <Kpi value={kpi.kev} label="In CISA KEV" icon="bolt" tone="crit" onClick={() => setSrc(["kev"])} />
        <Kpi value={kpi.noCase} label="No case yet" icon="folder" onClick={() => setCaseF(["no"])} />
      </div>
      <DataTable rows={rows} columns={cols} rowKey={(i) => i.key} initialSort={{ key: "at", dir: "desc" }}
        onRowClick={(i) => { if (i.case) nav(`/remediation/cases/${i.case.id}`); else if (i.vulnIds.length === 1) nav(`/vulnerabilities/${i.vulnIds[0]}`); }}
        empty={live && liveItems === null && !err ? <div className="lv-status"><span className="lv-spin" /><span className="lv-status-msg">Loading new vulnerabilities…</span></div> : <div className="muted small" style={{ padding: 16 }}>Nothing new touches the estate in the last {days} days.</div>}
        footerExtra={live && livePage?.next_cursor ? <button className="btn sm" disabled={more} onClick={() => void loadMore()}>{more ? "Loading…" : "Load more"}</button> : undefined}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="CVE, product, advisory…" style={{ width: 240 }} />
          <FilterChip label="Source" options={(["nvd", "kev", "advisory", "scan"] as InboxSource[]).map((s) => ({ value: s, label: INBOX_SOURCE_LABEL[s] }))} selected={src} onChange={setSrc} />
          <FilterChip label="LOB" options={lobs} selected={lob} onChange={setLob} />
          <FilterChip label="Scan" single options={[{ value: "yes", label: "Confirmed" }, { value: "no", label: "Not confirmed" }]} selected={conf} onChange={setConf} />
          <FilterChip label="Case" single options={[{ value: "yes", label: "Has a case" }, { value: "no", label: "No case" }]} selected={caseF} onChange={setCaseF} />
        </>} />
      <NewCaseModal open={!!caseFor} onClose={() => setCaseFor(null)} vulnIds={caseFor?.vulnIds} advisory={caseFor?.advisory} prefill={caseFor?.prefill}
        onCreated={(c) => { void load(); nav(`/remediation/cases/${c.id}`); }} />
      <TargetedScanModal open={!!scanFor} onClose={() => setScanFor(null)} target={scanFor} onDone={() => void load()} />
    </div>
  );
}

