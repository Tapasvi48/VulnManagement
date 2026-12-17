/**
 * /vulnerabilities — KPIs, the funnel + Sankey, and four tabs (raw findings, unified,
 * prioritized, remediation plans) with filters, bulk actions and the VulnDrawer.
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  assetsSlice, casesSlice, findingsSlice, ticketsSlice, lobsSlice, riskSlice, useScoredVulns, useAssetMap, riskPct,
  ago, compact, personName, people as peopleList, SOURCES, SEV_ORDER, STATUS_LABEL, CASE_STATUS_LABEL, RESOLUTION_LABEL,
  type Asset, type Finding, type Lob, type RemediationCase, type ScoredVuln, type Severity, type VulnStatus,
} from "../../data/core";
import { linkTicket, portfolioRiskPct } from "../../data/vulns";
import { slaSlice } from "../../data/governance";
import { dueOf } from "../assets/lob/model";
import { completeStep } from "../../shell/onboarding";
import { Icon } from "../../ui/icons";
import {
  PageHeader, Kpi, Tabs, SearchInput, FilterChip, DataTable, CvssPill, SeverityBadge, Popover, Badge, Callout,
  PageLoading, copyText, toCsv, cx, useToast, useLocalState, type Column,
} from "../../ui/kit";
import { VulnDrawer } from "../../components/VulnDrawer";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { CreateExceptionModal } from "../../components/CreateExceptionModal";
import { NewCaseModal } from "../../components/NewCaseModal";
import { Sankey, type SankeyData } from "./Sankey";
import { BrandIcon, hasBrand } from "../../ui/brands";
import { AssignPopover, Person, RiskMeter, SourceList, SourceTag, StatusBadge, StatusModal, VulnIcon } from "./shared";
import { Trends } from "./Trends";
import { isLive, liveDataSlice, liveStatusSlice, loadMatchingVulns, VULN_CAP } from "../../live/sync";
import { SummaryBy } from "../../live/Summary";
import { PendingPrioritizationBar } from "../../live/PrioritizeIndicator";
import * as liveApi from "../../live/api";

type Tab = "vulnerabilities" | "unified" | "prioritized" | "remediation" | "trends" | "summary";
const TABS: Tab[] = ["vulnerabilities", "unified", "prioritized", "remediation", "trends", "summary"];

interface Filters {
  search: string; source: string[]; cvss: string[]; severity: string[]; status: string[]; kev: string[]; lob: string[]; assignee: string[];
  oem: string[]; nodeType: string[];
  // remediation tab
  priority: string[]; caseStatus: string[]; owner: string[];
}
const EMPTY: Filters = { search: "", source: [], cvss: [], severity: [], status: [], kev: [], lob: [], assignee: [], oem: [], nodeType: [], priority: [], caseStatus: [], owner: [] };
const UNKNOWN = "Unknown";
const assetOem = (a?: Asset) => a?.oem || UNKNOWN;
const assetNode = (a?: Asset) => a?.nodeType || UNKNOWN;
const CVSS_BUCKETS = [
  { value: "9", label: "9.0 – 10.0", lo: 9, hi: 10 },
  { value: "7", label: "7.0 – 8.9", lo: 7, hi: 8.95 },
  { value: "4", label: "4.0 – 6.9", lo: 4, hi: 6.95 },
  { value: "0", label: "0.1 – 3.9", lo: 0, hi: 3.95 },
];
const UNRESOLVED: VulnStatus[] = ["open", "in_progress"];

interface FRow { id: string; f: Finding; v: ScoredVuln; a?: Asset }

function parseParams(search: string, lobs: Lob[]): { tab?: Tab; filters: Filters } | null {
  const p = new URLSearchParams(search);
  if (![...p.keys()].length) return null;
  const t = p.get("tab");
  const list = (k: string) => (p.get(k) ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  return {
    tab: t && TABS.includes(t as Tab) && (t !== "summary" || isLive()) ? (t as Tab) : undefined,
    filters: {
      ...EMPTY,
      search: p.get("search") ?? p.get("q") ?? "",
      kev: p.get("kev") === "1" || p.get("kev") === "true" ? ["kev"] : p.get("kev") === "0" ? ["nokev"] : [],
      severity: list("severity").map(cap),
      status: list("status").flatMap((s) => (s === "unresolved" ? UNRESOLVED : [s.replace("-", "_")])),
      lob: list("lob").map((x) => lobs.find((l) => l.id === x || l.name.toLowerCase() === x.toLowerCase())?.name ?? x),
      source: list("source"),
      assignee: list("assignee"),
      oem: list("oem"),
      nodeType: list("nodeType").concat(list("node")),
      priority: list("priority").map(cap),
    },
  };
}

function cap(s: string) { return s ? s[0].toUpperCase() + s.slice(1).toLowerCase() : s; }

/** Risk severity: the band the risk score lands in (the backend's priority bucket in live mode,
 *  else the default thresholds 80 / 60 / 35), shown beside the scanner's own severity. */
function riskSeverityOf(v: ScoredVuln): Severity {
  const b = v.live?.bucket?.toLowerCase();
  if (b === "critical") return "Critical";
  if (b === "high") return "High";
  if (b === "medium") return "Medium";
  if (b === "low") return "Low";
  const r = riskPct(v.score.risk);
  return r >= 80 ? "Critical" : r >= 60 ? "High" : r >= 35 ? "Medium" : "Low";
}

export function VulnsPage() {
  const toast = useToast();
  const nav = useNavigate();
  const loc = useLocation();
  const scored = useScoredVulns();
  const findings = findingsSlice.use();
  const cases = casesSlice.use();
  const allTickets = ticketsSlice.use();
  /** Each case's ticket ids (one per responsible party per LOB once split). */
  const caseTicketIds = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const t of allTickets) if (t.caseId) m.set(t.caseId, [...(m.get(t.caseId) ?? []), t.id]);
    return (id: string) => m.get(id) ?? [];
  }, [allTickets]);
  const lobs = lobsSlice.use();
  const cfg = riskSlice.use();
  const assetMap = useAssetMap();
  assetsSlice.use();

  const initial = useMemo(() => parseParams(loc.search, lobs), []); // eslint-disable-line react-hooks/exhaustive-deps
  const [tab, setTab] = useState<Tab>(initial?.tab ?? "vulnerabilities");
  const [f, setF] = useState<Filters>(initial?.filters ?? EMPTY);
  const [selected, setSelected] = useState<string[]>([]);
  const [drawer, setDrawer] = useState<string | null>(null);
  const [sankeyOpen, setSankeyOpen] = useLocalState("vx.sankeyOpen", true);
  const [hiddenCols, setHiddenCols] = useLocalState<string[]>("vx.hiddenCols.v2", []);
  // Inventory field columns (grouping fields and template fields): explicit on/off choices;
  // a field with no choice shows when the vulnerabilities are grouped by it.
  const [fieldCols, setFieldCols] = useLocalState<Record<string, boolean>>("vx.fieldCols.v1", {});
  const [dedupFields, setDedupFields] = useState<string[]>([]);
  const [fieldDefs, setFieldDefs] = useState<{ key: string; label: string }[]>([]);
  useEffect(() => {
    if (!isLive()) return;
    let alive = true;
    liveApi.dedup.get().then((d) => { if (alive) setDedupFields(d); }).catch(() => {});
    liveApi.templates.list().then((defs) => {
      if (!alive) return;
      setFieldDefs(defs.filter((d) => d.source === "inventory" || !d.is_system).map((d) => ({ key: d.field_key, label: d.label })));
    }).catch(() => {});
    return () => { alive = false; };
  }, []);
  const [statusOpen, setStatusOpen] = useState(false);
  const [ticket, setTicket] = useState<{ vulnIds?: string[]; assetIds?: string[]; caseId?: string; title?: string } | null>(null);
  const [excOpen, setExcOpen] = useState(false);
  const [caseOpen, setCaseOpen] = useState(false);

  /* ---------- query params: tab, kev=1, severity, search, lob, status ---------- */
  const [appliedSearch, setAppliedSearch] = useState(loc.search);
  if (appliedSearch !== loc.search) {
    // a new link into this page while it is mounted: apply its params (render-phase update)
    setAppliedSearch(loc.search);
    const p = parseParams(loc.search, lobs);
    if (p) { if (p.tab) setTab(p.tab); setF(p.filters); setSelected([]); }
  }

  /* ---------- live: the backend holds more than the browser ---------- */
  // The browser keeps the top VULN_CAP vulnerabilities by priority. When the backend holds more,
  // a search or a severity / line-of-business / KEV filter on the Unified or Prioritized tab also
  // asks the backend for its matches (up to 500), so nothing outside the top is out of reach.
  const vulnTotal = liveDataSlice.useSelect((d) => d.vulnTotal);
  const serverCounts = liveDataSlice.useSelect((d) => d.counts);
  const deadlines = liveDataSlice.useSelect((d) => d.deadlines);
  // Live, first load: the tables say so instead of "Nothing matches" (a reload keeps the rows shown).
  const vulnsState = liveStatusSlice.useSelect((s) => s.vulns?.state);
  const firstLoad = isLive() && !scored.length && (!vulnsState || vulnsState === "idle" || vulnsState === "loading");
  const loadingTable = firstLoad ? <PageLoading compact label="Loading vulnerabilities from the backend…" /> : undefined;
  const sla = slaSlice.use();
  const partial = isLive() && !!vulnTotal && vulnTotal > scored.length;
  const [lookup, setLookup] = useState<{ key: string; busy: boolean; total?: number; error?: string } | null>(null);
  const lookupKey = useMemo(() => {
    if (!partial || (tab !== "unified" && tab !== "prioritized")) return "";
    const q: Record<string, string> = {};
    if (tab === "prioritized") q.tab = "prioritized";
    else if (f.kev.includes("kev")) q.tab = "kev";
    const search = f.search.trim();
    if (search.length >= 2) q.search = search;
    if (f.severity.length === 1) q.severity = f.severity[0].toLowerCase();
    if (f.lob.length === 1) q.lob = f.lob[0];
    const narrowed = q.search || q.severity || q.lob || q.tab === "kev";
    return narrowed ? JSON.stringify(q) : "";
  }, [partial, tab, f.search, f.severity, f.lob, f.kev]);
  useEffect(() => {
    if (!lookupKey) { setLookup(null); return; }
    let alive = true;
    const t = window.setTimeout(() => {
      setLookup({ key: lookupKey, busy: true });
      loadMatchingVulns(JSON.parse(lookupKey) as liveApi.UniqueVulnerabilityFilters)
        .then((r) => { if (alive) setLookup({ key: lookupKey, busy: false, total: r.total }); })
        .catch((e) => { if (alive) setLookup({ key: lookupKey, busy: false, error: e instanceof Error ? e.message : String(e) }); });
    }, 350);
    return () => { alive = false; window.clearTimeout(t); };
  }, [lookupKey]);

  /* ---------- derived ---------- */
  const vulnById = useMemo(() => new Map(scored.map((v) => [v.id, v])), [scored]);
  const caseById = useMemo(() => new Map(cases.map((c) => [c.id, c])), [cases]);
  const unresolved = useMemo(() => scored.filter((v) => v.status !== "resolved"), [scored]);
  const prioritizedAll = useMemo(() => unresolved.filter((v) => v.score.prioritized).sort((a, b) => b.score.risk - a.score.risk), [unresolved]);
  const activeCases = useMemo(() => cases.filter((c) => c.status !== "resolved"), [cases]);
  const openFindings = useMemo(() => findings.filter((x) => x.state === "open"), [findings]);

  const stats = useMemo(() => {
    const prioSet = new Set(prioritizedAll.map((v) => v.id));
    const inst = new Set<string>(); const prioInst = new Set<string>();
    const bySource = new Map<string, number>();
    let crit = 0, critPrio = 0, critNoPlan = 0;
    for (const x of openFindings) {
      const key = `${x.vulnId}|${x.assetId}`;
      inst.add(key); if (prioSet.has(x.vulnId)) prioInst.add(key);
      bySource.set(x.source, (bySource.get(x.source) ?? 0) + 1);
      const v = vulnById.get(x.vulnId);
      if (v && v.severity === "Critical" && v.status !== "resolved") {
        crit++; if (v.score.prioritized) critPrio++; if (!v.caseId || caseById.get(v.caseId)?.status === "resolved") critNoPlan++;
      }
    }
    const sankey: SankeyData = {
      sources: SOURCES.map((s) => ({ name: s, findings: bySource.get(s) ?? 0 })),
      instances: inst.size, unified: scored.length, prioritizedInstances: prioInst.size, prioritized: prioritizedAll.length, plans: activeCases.length,
    };
    return { crit, critPrio, critNoPlan, sankey, bySource };
  }, [openFindings, prioritizedAll, vulnById, caseById, scored.length, activeCases.length]);

  const risk = useMemo(() => portfolioRiskPct(scored), [scored]);
  const thr = riskPct(cfg.threshold);

  /* ---------- filtering ---------- */
  const matchVuln = useCallback((v: ScoredVuln, opts: { skipSource?: boolean; extraText?: string; asset?: Asset } = {}) => {
    if (f.search) {
      const q = f.search.toLowerCase();
      const hay = `${v.title} ${v.cve} ${v.vendor} ${v.product} ${v.cwe} ${opts.extraText ?? ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (!opts.skipSource && f.source.length && !v.sources.some((s) => f.source.includes(s))) return false;
    if (f.cvss.length && !f.cvss.some((b) => { const k = CVSS_BUCKETS.find((x) => x.value === b)!; return v.cvss >= k.lo && v.cvss <= k.hi; })) return false;
    if (f.severity.length && !f.severity.includes(v.severity)) return false;
    if (f.status.length && !f.status.includes(v.status)) return false;
    if (f.kev.length && !((f.kev.includes("kev") && v.kev) || (f.kev.includes("nokev") && !v.kev))) return false;
    if (f.assignee.length && !f.assignee.includes(v.assignee ?? "__none")) return false;
    if (opts.asset) return assetOk(opts.asset, v);
    if (f.lob.length || f.oem.length || f.nodeType.length) {
      // line of business, OEM and node type must all hold on the same affected asset
      const as = v.assetIds.map((id) => assetMap.get(id)).filter(Boolean) as Asset[];
      if (!as.length) return (!f.lob.length || f.lob.includes(v.lob)) && !f.oem.length && !f.nodeType.length;
      if (!as.some((a) => assetOk(a, v))) return false;
    }
    return true;
  }, [f, assetMap]); // eslint-disable-line react-hooks/exhaustive-deps

  function assetOk(a: Asset, v: ScoredVuln) {
    if (f.lob.length && !f.lob.includes(a.lob || v.lob)) return false;
    if (f.oem.length && !f.oem.includes(assetOem(a))) return false;
    if (f.nodeType.length && !f.nodeType.includes(assetNode(a))) return false;
    return true;
  }

  const findingRows = useMemo<FRow[]>(() => {
    if (tab !== "vulnerabilities") return [];
    const out: FRow[] = [];
    for (const x of openFindings) {
      const v = vulnById.get(x.vulnId); if (!v) continue;
      if (f.source.length && !f.source.includes(x.source)) continue;
      const a = assetMap.get(x.assetId);
      if (!matchVuln(v, { skipSource: true, extraText: `${a?.displayName ?? ""} ${a?.oem ?? ""} ${a?.nodeType ?? ""}`, asset: a })) continue;
      out.push({ id: x.id, f: x, v, a });
    }
    return out;
  }, [tab, openFindings, vulnById, assetMap, matchVuln, f.source]);

  const vulnRows = useMemo(() => {
    if (tab === "unified") return scored.filter((v) => matchVuln(v));
    if (tab === "prioritized") return prioritizedAll.filter((v) => matchVuln(v));
    return [];
  }, [tab, scored, prioritizedAll, matchVuln]);

  const caseRows = useMemo(() => {
    if (tab !== "remediation") return [];
    const q = f.search.toLowerCase();
    return cases.filter((c) => {
      if (q && !`${c.title} ${c.product} ${c.id} ${caseTicketIds(c.id).join(" ")}`.toLowerCase().includes(q)) return false;
      if (f.priority.length && !f.priority.includes(c.priority)) return false;
      if (f.caseStatus.length ? !f.caseStatus.includes(c.status) : c.status === "resolved") return false;
      if (f.owner.length && !f.owner.includes(c.owner ?? "__none")) return false;
      return true;
    });
  }, [tab, cases, f]);

  /* ---------- selection → vulns / assets ---------- */
  const selection = useMemo(() => {
    if (tab === "vulnerabilities") {
      const fs = selected.map((id) => findings.find((x) => x.id === id)).filter(Boolean) as Finding[];
      return { vulnIds: [...new Set(fs.map((x) => x.vulnId))], assetIds: [...new Set(fs.map((x) => x.assetId))] };
    }
    const vs = selected.map((id) => vulnById.get(id)).filter(Boolean) as ScoredVuln[];
    return { vulnIds: vs.map((v) => v.id), assetIds: [...new Set(vs.flatMap((v) => v.assetIds))] };
  }, [tab, selected, findings, vulnById]);

  const changeTab = (t: Tab) => { setTab(t); setSelected([]); };
  const applyKpi = (t: Tab, patchF: Partial<Filters>) => { setTab(t); setSelected([]); setF({ ...EMPTY, ...patchF }); };
  const filtersActive = JSON.stringify({ ...f }) !== JSON.stringify(EMPTY);

  /* ---------- columns ---------- */
  const assetDims = useMemo(() => {
    const m = new Map<string, { oem: string[]; node: string[] }>();
    for (const v of scored) {
      const oem = new Map<string, number>(), node = new Map<string, number>();
      for (const id of v.assetIds) { const a = assetMap.get(id); if (!a) continue; oem.set(assetOem(a), (oem.get(assetOem(a)) ?? 0) + 1); node.set(assetNode(a), (node.get(assetNode(a)) ?? 0) + 1); }
      const order = (x: Map<string, number>) => [...x.entries()].sort((p, q) => q[1] - p[1]).map(([k]) => k);
      m.set(v.id, { oem: order(oem), node: order(node) });
    }
    return m;
  }, [scored, assetMap]);
  const multi = (vals: string[] | undefined, brand?: boolean) => {
    if (!vals?.length) return <span className="faint">—</span>;
    return <span className="vx-cellmulti" title={vals.join(", ")}>{brand && hasBrand(vals[0]) && <BrandIcon name={vals[0]} size={15} />}<span className="ellipsis">{vals[0]}</span>{vals.length > 1 && <span className="chip-count">+{vals.length - 1}</span>}</span>;
  };
  const vulnCell = (v: ScoredVuln) => (
    <span className="row" style={{ gap: 8, maxWidth: 340 }}><VulnIcon v={v} /><span className="ellipsis strong-ish" title={v.title}>{v.title}</span></span>
  );
  const common = (get: (r: any) => ScoredVuln): Column<any>[] => [
    { key: "cve", header: "CVE", render: (r) => <span className="mono small">{get(r).cve}</span>, sort: (r) => get(r).cve, width: 150 },
    { key: "cvss", header: "CVSS", render: (r) => <CvssPill score={get(r).cvss} />, sort: (r) => get(r).cvss, width: 80 },
    { key: "severity", header: "Severity", render: (r) => <SeverityBadge severity={get(r).severity} />, sort: (r) => SEV_ORDER[get(r).severity as Severity], width: 100 },
    { key: "riskSeverity", header: "Risk severity", render: (r) => <span title={`Severity ${get(r).severity}, risk ${riskSeverityOf(get(r))} (${riskPct(get(r).score.risk)}/100)`}><SeverityBadge severity={riskSeverityOf(get(r))} /></span>, sort: (r) => SEV_ORDER[riskSeverityOf(get(r))], width: 110 },
    { key: "risk", header: "Risk /100", render: (r) => <RiskMeter value={get(r).score.risk} width={52} />, sort: (r) => get(r).score.risk, width: 120 },
    { key: "epss", header: "EPSS", render: (r) => <span className="mono small">{(get(r).epss * 100).toFixed(1)}%</span>, sort: (r) => get(r).epss, width: 80 },
    { key: "kev", header: "KEV", render: (r) => (get(r).kev ? <Badge tone="pink">KEV</Badge> : <span className="faint">—</span>), sort: (r) => (get(r).kev ? 1 : 0), width: 70 },
  ];
  const tail = (get: (r: any) => ScoredVuln, ageOf: (r: any) => string): Column<any>[] => [
    { key: "age", header: "Age", render: (r) => <span className="muted">{ago(ageOf(r))}</span>, sort: (r) => -new Date(ageOf(r)).getTime(), width: 120 },
    { key: "remediation", header: "Remediation", render: (r) => { const c = get(r).caseId ? caseById.get(get(r).caseId!) : undefined; return c ? <span className="ellipsis" style={{ display: "inline-block", maxWidth: 220 }} title={c.title}>{c.title}</span> : <span className="faint">—</span>; }, sort: (r) => (get(r).caseId ? caseById.get(get(r).caseId!)?.title ?? "" : "~"), width: 220 },
    { key: "status", header: "Status", render: (r) => <StatusBadge v={get(r)} />, sort: (r) => get(r).status, width: 120 },
    { key: "assignee", header: "Assignee", render: (r) => <Person email={get(r).assignee} empty="—" />, sort: (r) => personName(get(r).assignee) ?? "~", width: 160 },
    { key: "lob", header: "Line of business", render: (r) => <span className="muted">{get(r).lob}</span>, sort: (r) => get(r).lob, width: 150 },
  ];

  const findingCols: Column<FRow>[] = [
    { key: "title", header: "Vulnerability", render: (r) => vulnCell(r.v), sort: (r) => r.v.title, width: 340 },
    common((r: FRow) => r.v)[0],
    { key: "asset", header: "Asset", render: (r) => <span className="row" style={{ gap: 6 }}><Icon name="server" size={14} style={{ color: "var(--ink-4)" }} /><span className="ellipsis" title={r.a?.displayName ?? r.f.assetId}>{r.a?.displayName ?? r.f.assetId}</span>{r.a?.public && <span title="Internet-exposed" style={{ color: "var(--high)", display: "inline-flex" }}><Icon name="globe" size={13} /></span>}</span>, sort: (r) => r.a?.displayName ?? "", width: 190 },
    { key: "nodeType", header: "Node type", render: (r) => <span className="ellipsis vx-cell" title={assetNode(r.a)}>{assetNode(r.a)}</span>, sort: (r) => assetNode(r.a), width: 130 },
    { key: "oem", header: "OEM", render: (r) => <span className="vx-cellmulti" title={assetOem(r.a)}>{hasBrand(assetOem(r.a)) && <BrandIcon name={assetOem(r.a)} size={15} />}<span className="ellipsis">{assetOem(r.a)}</span></span>, sort: (r) => assetOem(r.a), width: 110 },
    { key: "sources", header: "Sources", render: (r) => <SourceTag source={r.f.source} />, sort: (r) => r.f.source, width: 130 },
    ...common((r: FRow) => r.v).slice(1),
    ...tail((r: FRow) => r.v, (r: FRow) => r.f.detectedAt),
  ];
  /** When the vulnerability falls due under the SLA policy (the backend's deadline in live mode). */
  const dueTime = (v: ScoredVuln) => {
    if (v.status === "resolved") return Number.MAX_SAFE_INTEGER;
    const d = dueOf(v, sla, deadlines); return d ? d.getTime() : Number.MAX_SAFE_INTEGER - 1;
  };
  const dueCell = (v: ScoredVuln) => {
    if (v.status === "resolved") return <span className="faint">—</span>;
    if (v.live?.exception) return <span className="muted small" title={`Exception ${v.live.exception.ref}`}>Excepted</span>;
    const d = dueOf(v, sla, deadlines);
    if (!d) return <span className="faint">—</span>;
    const days = Math.ceil((d.getTime() - Date.now()) / 86_400_000);
    const tone = days < 0 ? "var(--crit)" : days <= 7 ? "var(--high)" : undefined;
    return <span className="small" style={{ color: tone, fontWeight: tone ? 600 : undefined }} title={d.toLocaleDateString()}>
      {days < 0 ? `${-days}d overdue` : days === 0 ? "Due today" : `in ${days}d`}
    </span>;
  };
  const vulnCols: Column<ScoredVuln>[] = [
    { key: "title", header: "Vulnerability", render: (v) => vulnCell(v), sort: (v) => v.title, width: 340 },
    common((v: ScoredVuln) => v)[0],
    { key: "sources", header: "Sources", render: (v) => <SourceList sources={v.sources} />, sort: (v) => v.sources.length, width: 200 },
    { key: "assets", header: "Assets", render: (v) => <span className="num">{v.assetIds.length}</span>, sort: (v) => v.assetIds.length, width: 70, align: "right" },
    { key: "nodeType", header: "Node type", render: (v) => multi(assetDims.get(v.id)?.node), sort: (v) => assetDims.get(v.id)?.node[0] ?? "~", width: 140 },
    { key: "oem", header: "OEM", render: (v) => multi(assetDims.get(v.id)?.oem, true), sort: (v) => assetDims.get(v.id)?.oem[0] ?? "~", width: 120 },
    ...common((v: ScoredVuln) => v).slice(1),
    { key: "due", header: "SLA due", render: (v) => dueCell(v), sort: (v) => dueTime(v), width: 120 },
    ...tail((v: ScoredVuln) => v, (v: ScoredVuln) => v.firstSeen),
  ];
  /* Inventory field columns: the grouping (dedup) fields first, then every other inventory
     template field. Values come from the vulnerability's hosts (backend custom_field_values). */
  const FIELD_LABELS: Record<string, string> = {
    domain_name: "Domain name", msp: "MSP", oem: "OEM (inventory)", os_version: "OS / software version",
    node_name: "Node name", node_type: "Node type", oem_vendor: "Vendor", software_product: "Product", owner: "Owner",
  };
  const fieldCatalog = useMemo(() => {
    const seen = new Map<string, string>();
    const add = (k: string, label?: string) => { if (k && k !== "ip" && !seen.has(k)) seen.set(k, label || FIELD_LABELS[k] || k.replace(/_/g, " ")); };
    for (const k of dedupFields) add(k, fieldDefs.find((d) => d.key === k)?.label);
    for (const k of ["domain_name", "node_name", "msp", "os_version"]) add(k, fieldDefs.find((d) => d.key === k)?.label);
    for (const d of fieldDefs) add(d.key, d.label);
    return [...seen.entries()].map(([key, label]) => ({ key, label, grouped: dedupFields.includes(key) }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dedupFields, fieldDefs]);
  const groupedBy = new Set(dedupFields);
  const fieldCol = (key: string, label: string): Column<ScoredVuln> => {
    if (key === "oem_vendor") return { key: "gf:oem_vendor", header: label, render: (v) => multi(v.vendor ? [v.vendor] : [], true), sort: (v) => v.vendor || "~", width: 130 };
    if (key === "software_product") return { key: "gf:software_product", header: label, render: (v) => multi(v.product ? [v.product] : []), sort: (v) => v.product || "~", width: 150 };
    const vals = (v: ScoredVuln) => v.live?.fieldValues?.[key];
    return {
      key: `gf:${key}`, header: label,
      render: (v) => multi(vals(v), key === "oem" || key === "msp"),
      sort: (v) => vals(v)?.[0] ?? "~", width: key === "domain_name" ? 200 : 150,
    };
  };
  // node_type is already the Node type column; the rest become their own columns.
  const fieldCols_ = fieldCatalog.filter((c) => c.key !== "node_type").map((c) => fieldCol(c.key, c.label));
  vulnCols.splice(2, 0, ...fieldCols_);
  const OPTIONAL = ["epss", "kev", "lob", "assets", "asset", "oem", "nodeType", ...fieldCols_.map((c) => c.key)];
  const DEFAULT_HIDDEN = ["epss", "kev", "lob", "oem"];
  const isHidden = (k: string) => {
    if (k.startsWith("gf:")) {
      const f = k.slice(3);
      return k in fieldCols ? !fieldCols[k] : !groupedBy.has(f);
    }
    // Grouped by node type: its column stays on unless switched off.
    if (k === "nodeType" && groupedBy.has("node_type") && !hiddenCols.includes(k)) return false;
    return hiddenCols.length ? hiddenCols.includes(k) : DEFAULT_HIDDEN.includes(k);
  };
  const withHidden = <T,>(cols: Column<T>[]) => cols.map((c) => ({ ...c, hidden: c.key !== "title" && isHidden(c.key) }));
  const allColDefs = tab === "vulnerabilities" ? findingCols : vulnCols;

  const caseCols: Column<RemediationCase>[] = [
    { key: "title", header: "Remediation plan", render: (c) => <div style={{ minWidth: 0 }}><div className="ellipsis" style={{ fontWeight: 550, maxWidth: 360 }}>{c.title}</div><div className="faint xs">{c.id} · {c.product}</div></div>, sort: (c) => c.title, width: 360 },
    { key: "priority", header: "Priority", render: (c) => <SeverityBadge severity={c.priority} />, sort: (c) => SEV_ORDER[c.priority], width: 100 },
    { key: "vulns", header: "Vulns", render: (c) => <span className="num">{c.vulnIds.length}</span>, sort: (c) => c.vulnIds.length, align: "right", width: 70 },
    { key: "assets", header: "Assets", render: (c) => <span className="num">{c.assetIds.length}</span>, sort: (c) => c.assetIds.length, align: "right", width: 70 },
    { key: "rr", header: "Risk reduction", render: (c) => <span className="row" style={{ gap: 8 }}><span className="progress" style={{ width: 60 }}><div style={{ width: `${Math.min(100, (c.riskReduction / Math.max(1, cases[0]?.riskReduction ?? 1)) * 100)}%`, background: "var(--pink)" }} /></span><span className="mono small">{c.riskReduction.toFixed(1)}</span></span>, sort: (c) => c.riskReduction, width: 150 },
    { key: "owner", header: "Owner", render: (c) => <Person email={c.owner} />, sort: (c) => personName(c.owner), width: 160 },
    { key: "status", header: "Status", render: (c) => <span className={cx("badge", c.status === "resolved" ? "tone-low" : c.status === "awaiting_verification" ? "tone-violet" : "tone-info")}>{CASE_STATUS_LABEL[c.status]}</span>, sort: (c) => c.status, width: 170 },
    { key: "due", header: "Due", render: (c) => { const over = c.status !== "resolved" && new Date(c.dueDate).getTime() < Date.now(); return <span className={over ? "" : "muted"} style={over ? { color: "var(--crit)", fontWeight: 600 } : undefined}>{over ? `Overdue ${ago(c.dueDate).replace(" ago", "")}` : ago(c.dueDate)}</span>; }, sort: (c) => new Date(c.dueDate).getTime(), width: 130 },
    { key: "ticket", header: "Tickets", render: (c) => { const ids = caseTicketIds(c.id); return ids.length
        ? <button className="link small" onClick={(e) => { e.stopPropagation(); nav(`/remediation/cases/${c.id}`); }} title={ids.join(", ")}>{ids.length} ticket{ids.length === 1 ? "" : "s"}</button>
        : c.status === "resolved" ? <span className="faint">—</span>
        : <button className="btn sm" onClick={(e) => { e.stopPropagation(); nav(`/remediation/cases/${c.id}?split=1`); }}><Icon name="ticket" size={13} />Split into tickets</button>; },
      sort: (c) => caseTicketIds(c.id).length, width: 150 },
  ];

  /* ---------- CSV ---------- */
  const csvRows = (): Record<string, unknown>[] => {
    if (tab === "remediation") return caseRows.map((c) => ({ id: c.id, title: c.title, priority: c.priority, vulnerabilities: c.vulnIds.length, assets: c.assetIds.length, risk_reduction: c.riskReduction, owner: c.owner ?? "", status: CASE_STATUS_LABEL[c.status], tickets: caseTicketIds(c.id).join(" "), due: c.dueDate.slice(0, 10) }));
    const vrow = (v: ScoredVuln) => ({ cve: v.cve, title: v.title, cvss: v.cvss, severity: v.severity, risk: riskPct(v.score.risk), epss: v.epss, kev: v.kev ? "yes" : "no", status: v.status === "resolved" && v.resolution ? `Resolved (${RESOLUTION_LABEL[v.resolution]})` : STATUS_LABEL[v.status], assignee: v.assignee ?? "", lob: v.lob, remediation: v.caseId ? caseById.get(v.caseId)?.title ?? "" : "" });
    if (tab === "vulnerabilities") {
      const rows = selected.length ? findingRows.filter((r) => selected.includes(r.id)) : findingRows;
      return rows.map((r) => ({ finding: r.f.id, asset: r.a?.displayName ?? r.f.assetId, node_type: assetNode(r.a), oem: assetOem(r.a), source: r.f.source, detected: r.f.detectedAt.slice(0, 10), ...vrow(r.v) }));
    }
    const rows = selected.length ? vulnRows.filter((v) => selected.includes(v.id)) : vulnRows;
    return rows.map((v) => ({ ...vrow(v), sources: v.sources.join("; "), assets: v.assetIds.length, node_types: assetDims.get(v.id)?.node.join("; ") ?? "", oems: assetDims.get(v.id)?.oem.join("; ") ?? "", first_seen: v.firstSeen.slice(0, 10) }));
  };
  const copyCsv = async () => {
    const rows = csvRows();
    if (!rows.length) { toast("Nothing to copy", "info"); return; }
    const ok = await copyText(toCsv(rows));
    toast(ok ? `Copied ${rows.length.toLocaleString()} rows as CSV` : "Clipboard is blocked in this frame", ok ? "copy" : "info");
  };

  /* ---------- filter options ---------- */
  const sourceOpts = SOURCES.map((s) => ({ value: s, label: s, count: stats.bySource.get(s) ?? 0 }));
  const dimCounts = useMemo(() => {
    // open findings per line of business / OEM / node type of the affected asset
    const lob = new Map<string, number>(), oem = new Map<string, number>(), node = new Map<string, number>();
    for (const x of openFindings) {
      const a = assetMap.get(x.assetId); const v = vulnById.get(x.vulnId);
      const l = a?.lob || v?.lob; if (l) lob.set(l, (lob.get(l) ?? 0) + 1);
      oem.set(assetOem(a), (oem.get(assetOem(a)) ?? 0) + 1);
      node.set(assetNode(a), (node.get(assetNode(a)) ?? 0) + 1);
    }
    return { lob, oem, node };
  }, [openFindings, assetMap, vulnById]);
  const toOpts = (m: Map<string, number>) => [...m.entries()].sort((a, b) => (a[0] === UNKNOWN ? 1 : b[0] === UNKNOWN ? -1 : a[0].localeCompare(b[0]))).map(([value, count]) => ({ value, label: value, count }));
  const lobOpts = lobs.map((l) => ({ value: l.name, label: l.name, count: dimCounts.lob.get(l.name) ?? 0 }));
  const oemOpts = toOpts(dimCounts.oem);
  const nodeOpts = toOpts(dimCounts.node);
  const assigneeOpts = [{ value: "__none", label: "Unassigned" }, ...peopleList().map(([n, e]) => ({ value: e, label: n }))];
  const setFilter = (k: keyof Filters) => (v: string[]) => { setF({ ...f, [k]: v }); setSelected([]); };

  const live = isLive();
  /** Backend export: the tab, plus line of business / severity / search when one value is picked. */
  const exportLive = async () => {
    const q: Record<string, string> = {};
    if (tab === "prioritized") q.tab = "prioritized";
    else if (f.kev.includes("kev")) q.tab = "kev";
    if (f.lob.length === 1) q.lob = f.lob[0];
    if (f.severity.length === 1) q.severity = f.severity[0].toLowerCase();
    if (f.search.trim()) q.search = f.search.trim();
    try {
      const csv = await liveApi.vulns.exportCsv(q);
      const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
      const a = document.createElement("a");
      a.href = url; a.download = `vulnerabilities-${q.tab ?? "unified"}-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      toast(`Exported ${Math.max(0, csv.trim().split("\n").length - 1)} vulnerabilities`, "download");
    } catch (e) { toast(`Export failed: ${e instanceof Error ? e.message : String(e)}`, "alert"); }
  };
  // Live: the tab badges are the backend's totals (the browser may hold only the top of them).
  const tabCounts = {
    vulnerabilities: openFindings.length,
    unified: live && serverCounts ? Math.max(serverCounts.ranked, scored.length) : scored.length,
    prioritized: live && serverCounts && partial ? Math.max(serverCounts.prioritized, prioritizedAll.length) : prioritizedAll.length,
    remediation: activeCases.length,
  };
  const unresolvedTotal = live && serverCounts && partial ? Math.max(serverCounts.unresolved, unresolved.length) : unresolved.length;
  const rowsShown = tab === "vulnerabilities" ? findingRows.length : tab === "remediation" ? caseRows.length : vulnRows.length;

  return (
    <div className="page vx-page">
      <PageHeader title="Vulnerabilities" actions={<>
        <button className="btn" onClick={() => nav("/vulnerabilities/new")}><Icon name="zap" size={15} />New this week</button>
        <button className="btn" onClick={() => nav("/vulnerabilities/advisories")}><Icon name="file" size={15} />Advisories</button>
        {live && <button className="btn" onClick={() => nav("/vulnerabilities/imports")}><Icon name="upload" size={15} />Scan imports</button>}
        {live && tab !== "trends" && tab !== "summary" && <button className="btn" onClick={() => void exportLive()} title="Download the unified vulnerabilities of this tab from the backend (CSV)"><Icon name="download" size={15} />Export CSV</button>}
        {tab !== "trends" && tab !== "summary" && <button className="btn" onClick={copyCsv}><Icon name="copy" size={15} />Copy as CSV</button>}
        <button className="btn" onClick={() => nav("/configure/risk")}><Icon name="sliders" size={15} />Risk settings</button>
      </>} />

      {live && <PendingPrioritizationBar />}

      <div className="grid g4" data-tour="kpis">
        <Kpi value={<span className="vx-kpi-risk">{risk}<span className="of"> /100</span></span>} label="Overall risk score" icon="hash" tone="neutral" editable onEdit={() => nav("/configure/risk")}
          meta={<>Top-decile open risk · prioritized at risk ≥ {thr}</>} onClick={() => applyKpi("prioritized", {})} />
        <Kpi value={unresolvedTotal.toLocaleString()} label="Unresolved vulnerabilities" icon="bell" tone="crit"
          meta={partial
            ? <>{(serverCounts?.kev ?? 0).toLocaleString()} known exploited · {(serverCounts?.prioritized ?? 0).toLocaleString()} prioritized</>
            : <>{unresolved.filter((v) => v.kev).length} KEV-listed · {unresolved.filter((v) => !v.assignee).length} unassigned</>}
          onClick={() => applyKpi("unified", { status: UNRESOLVED })} />
        <Kpi value={stats.crit.toLocaleString()} label="Critical findings" icon="binoculars" tone="high"
          meta={<>{stats.critPrio.toLocaleString()} prioritized · {stats.critNoPlan.toLocaleString()} without a plan</>}
          onClick={() => applyKpi("vulnerabilities", { severity: ["Critical"], status: UNRESOLVED })} />
        <Kpi value={activeCases.length.toLocaleString()} label="Active remediation cases" icon="folderOpen" tone="low"
          meta={<>{activeCases.filter((c) => !caseTicketIds(c.id).length).length} without a ticket · {activeCases.filter((c) => new Date(c.dueDate).getTime() < Date.now()).length} overdue</>}
          onClick={() => applyKpi("remediation", { caseStatus: ["open", "awaiting_verification"] })} />
      </div>

      <section className="card vx-flow" data-tour="sankey">
        <div className="vx-funnel-row" data-tour="funnel">
          <div className="funnel">
            <button className="vx-fstep" onClick={() => applyKpi("vulnerabilities", {})}><b>{compact(openFindings.length)}</b> raw findings</button>
            <Icon name="chevronRight" size={14} className="chev" />
            <button className="vx-fstep" onClick={() => applyKpi("unified", {})}><b>{compact(stats.sankey.instances)}</b> deduplicated <span className="faint">({compact(scored.length)} unique)</span></button>
            <Icon name="chevronRight" size={14} className="chev" />
            <button className="vx-fstep" onClick={() => applyKpi("prioritized", {})}><b>{compact(prioritizedAll.length)}</b> prioritized (risk ≥ {thr})</button>
            <Icon name="chevronRight" size={14} className="chev" />
            <button className="vx-fstep" onClick={() => applyKpi("remediation", {})}><b>{activeCases.length}</b> remediation plans</button>
          </div>
          <div className="spacer" />
          <button className="icon-btn sm" onClick={() => setSankeyOpen(!sankeyOpen)} aria-label={sankeyOpen ? "Hide chart" : "Show chart"} title={sankeyOpen ? "Hide chart" : "Show chart"}>
            <Icon name={sankeyOpen ? "chevronUp" : "chevronDown"} size={16} />
          </button>
        </div>
        {sankeyOpen && (
          <div className="vx-flow-body">
            <Sankey data={stats.sankey}
              onSource={(s) => applyKpi("vulnerabilities", { source: [s] })}
              onUnified={() => applyKpi("unified", {})}
              onPrioritized={() => applyKpi("prioritized", {})}
              onPlans={() => applyKpi("remediation", {})} />
          </div>
        )}
      </section>

      <div className="col" style={{ gap: 12 }}>
        <div data-tour="tabs">
          <Tabs value={tab} onChange={changeTab} tabs={[
            { value: "vulnerabilities", label: "Vulnerabilities", count: compact(tabCounts.vulnerabilities) },
            { value: "unified", label: "Unified", count: compact(tabCounts.unified) },
            { value: "prioritized", label: "Prioritized", count: compact(tabCounts.prioritized) },
            { value: "remediation", label: "Remediation", count: compact(tabCounts.remediation) },
            { value: "trends", label: <span className="row" style={{ gap: 6 }}><Icon name="activity" size={14} />Trends</span> },
            ...(live ? [{ value: "summary" as Tab, label: <span className="row" style={{ gap: 6 }}><Icon name="table" size={14} />Summary by</span> }] : []),
          ]} />
        </div>

        {tab === "trends" ? <Trends onOpenVuln={(id) => setDrawer(id)} /> : tab === "summary" ? (live ? <SummaryBy /> : null) : <>
        <div className="row wrap vx-filters" data-tour="filters" style={{ gap: 8 }}>
          <SearchInput value={f.search} onChange={(s) => setF({ ...f, search: s })} placeholder={tab === "remediation" ? "Search plans, products, tickets" : "Search CVE, title, product…"} />
          {tab !== "remediation" ? (
            <>
              <FilterChip label="Source" options={sourceOpts} selected={f.source} onChange={setFilter("source")} />
              <FilterChip label="CVSS" options={CVSS_BUCKETS} selected={f.cvss} onChange={setFilter("cvss")} />
              <FilterChip label="Severity" options={["Critical", "High", "Medium", "Low"]} selected={f.severity} onChange={setFilter("severity")} />
              <FilterChip label="Status" options={(Object.keys(STATUS_LABEL) as VulnStatus[]).map((s) => ({ value: s, label: STATUS_LABEL[s] }))} selected={f.status} onChange={setFilter("status")} />
              <FilterChip label="KEV" single options={[{ value: "kev", label: "KEV listed" }, { value: "nokev", label: "Not KEV listed" }]} selected={f.kev} onChange={setFilter("kev")} />
              <FilterChip label="Line of business" options={lobOpts} selected={f.lob} onChange={setFilter("lob")} />
              <FilterChip label="OEM" options={oemOpts} selected={f.oem} onChange={setFilter("oem")} searchable />
              <FilterChip label="Node type" options={nodeOpts} selected={f.nodeType} onChange={setFilter("nodeType")} searchable />
              <FilterChip label="Assignee" options={assigneeOpts} selected={f.assignee} onChange={setFilter("assignee")} searchable />
            </>
          ) : (
            <>
              <FilterChip label="Priority" options={["Critical", "High", "Medium", "Low"]} selected={f.priority} onChange={setFilter("priority")} />
              <FilterChip label="Status" options={Object.entries(CASE_STATUS_LABEL).map(([value, label]) => ({ value, label }))} selected={f.caseStatus} onChange={setFilter("caseStatus")} />
              <FilterChip label="Owner" options={[{ value: "__none", label: "No owner" }, ...peopleList().map(([n, e]) => ({ value: e, label: n }))]} selected={f.owner} onChange={setFilter("owner")} searchable />
            </>
          )}
          {filtersActive && <button className="btn ghost" onClick={() => { setF(EMPTY); setSelected([]); }}><Icon name="x" size={14} />Clear filters</button>}
          <div className="spacer" />
          <span className="muted small">
            {lookup?.busy && <span className="faint">Searching all {compact(vulnTotal ?? 0)}… · </span>}
            {rowsShown.toLocaleString()} {tab === "remediation" ? `plans${f.caseStatus.length ? "" : " · resolved hidden"}` : tab === "vulnerabilities" ? "findings" : "vulnerabilities"}
            {!lookup?.busy && lookup?.total !== undefined && lookup.total > rowsShown && <span className="faint"> · {lookup.total.toLocaleString()} match on the server</span>}
          </span>
          {tab !== "remediation" && (
            <Popover align="right" width={260} trigger={({ toggle }) => <button className="btn" onClick={toggle}><Icon name="columns" size={15} />Columns</button>}>
              {allColDefs.filter((c) => c.key !== "title").map((c) => {
                const on = !isHidden(c.key);
                return (
                  <button key={c.key} className="menu-item" onClick={() => {
                    if (c.key.startsWith("gf:")) { setFieldCols({ ...fieldCols, [c.key]: !on }); return; }
                    const base = hiddenCols.length ? hiddenCols : DEFAULT_HIDDEN;
                    const next = on ? [...base, c.key] : base.filter((k) => k !== c.key);
                    setHiddenCols(next.length ? next : ["__none"]);
                  }}>
                    <input type="checkbox" className="checkbox" readOnly checked={on} tabIndex={-1} />
                    <span className="grow">{c.header}</span>
                    {(c.key.startsWith("gf:") ? groupedBy.has(c.key.slice(3)) : c.key === "nodeType" && groupedBy.has("node_type"))
                      ? <span className="faint xs">grouped by</span>
                      : OPTIONAL.includes(c.key) && <span className="faint xs">extra</span>}
                  </button>
                );
              })}
            </Popover>
          )}
        </div>

        {partial && (tab === "unified" || tab === "prioritized") && (
          <Callout tone={lookup?.error ? "warn" : "info"} icon="info">
            {lookup?.error
              ? <>The backend search failed ({lookup.error}); showing matches among the {scored.length.toLocaleString()} vulnerabilities loaded.</>
              : <>Showing the top {Math.min(VULN_CAP, scored.length).toLocaleString()} of {(vulnTotal ?? 0).toLocaleString()} vulnerabilities by priority.
                {" "}Search, or filter by one severity or line of business, to look through all of them; the export covers every row.</>}
          </Callout>
        )}

        {selected.length > 0 && tab !== "remediation" && (
          <div className="bulkbar vx-bulk">
            <span className="strong">{selected.length} selected</span>
            <span style={{ opacity: 0.7 }} className="small">· {selection.vulnIds.length} vulnerabilit{selection.vulnIds.length === 1 ? "y" : "ies"} on {selection.assetIds.length} asset{selection.assetIds.length === 1 ? "" : "s"}</span>
            <div className="spacer" />
            <AssignPopover ids={selection.vulnIds} align="right" onDone={() => setSelected([])}>
              {(toggle) => <button className="btn sm" onClick={toggle}><Icon name="user" size={14} />Assign</button>}
            </AssignPopover>
            <button className="btn sm" onClick={() => setStatusOpen(true)}><Icon name="refresh" size={14} />Change status</button>
            <button className="btn sm" onClick={() => setTicket({ vulnIds: selection.vulnIds, assetIds: selection.assetIds })}><Icon name="ticket" size={14} />Create ticket</button>
            <button className="btn sm" onClick={() => setExcOpen(true)}><Icon name="shieldCheck" size={14} />Request exception</button>
            <button className="btn sm" onClick={() => setCaseOpen(true)}><Icon name="folderOpen" size={14} />New case</button>
            <button className="btn sm" onClick={copyCsv}><Icon name="copy" size={14} />Copy as CSV</button>
            <button className="icon-btn sm" style={{ color: "inherit" }} onClick={() => setSelected([])} aria-label="Clear selection"><Icon name="x" size={14} /></button>
          </div>
        )}

        <div data-tour="table">
          {tab === "vulnerabilities" && (
            <DataTable key="f" rows={findingRows} columns={withHidden(findingCols)} rowKey={(r) => r.id} onRowClick={(r) => setDrawer(r.v.id)}
              selectable selected={selected} onSelectedChange={setSelected} initialSort={{ key: "risk", dir: "desc" }} pageSize={25} empty={loadingTable} />
          )}
          {(tab === "unified" || tab === "prioritized") && (
            <DataTable key={tab} rows={vulnRows} columns={withHidden(vulnCols)} rowKey={(v) => v.id} onRowClick={(v) => setDrawer(v.id)}
              selectable selected={selected} onSelectedChange={setSelected} initialSort={{ key: "risk", dir: "desc" }} pageSize={25}
              empty={loadingTable ?? (tab === "prioritized" && !filtersActive ? <div className="empty"><div className="strong" style={{ color: "var(--ink)" }}>Nothing above the threshold</div><div>No unresolved vulnerability has risk ≥ {thr} (out of 100).</div></div> : undefined)} />
          )}
          {tab === "remediation" && (
            <DataTable key="r" rows={caseRows} columns={caseCols} rowKey={(c) => c.id} onRowClick={(c) => nav(`/remediation/cases/${c.id}`)}
              initialSort={{ key: "rr", dir: "desc" }} pageSize={25} />
          )}
        </div>
        </>}
      </div>

      <VulnDrawer vulnId={drawer} onClose={() => setDrawer(null)} />
      <StatusModal open={statusOpen} onClose={() => setStatusOpen(false)} ids={selection.vulnIds} onDone={() => setSelected([])} />
      <NewCaseModal open={caseOpen} onClose={() => setCaseOpen(false)} vulnIds={selection.vulnIds} onCreated={(c) => { setSelected([]); nav(`/remediation/cases/${c.id}`); }} />
      <CreateExceptionModal open={excOpen} onClose={() => setExcOpen(false)} vulnIds={selection.vulnIds} onCreated={() => { toast("Exception requested", "shieldCheck"); setSelected([]); }} />
      <CreateTicketModal open={!!ticket} onClose={() => setTicket(null)} caseId={ticket?.caseId} vulnIds={ticket?.vulnIds} assetIds={ticket?.assetIds}
        defaultTitle={ticket?.title ?? (ticket?.vulnIds && ticket.vulnIds.length === 1 ? `Remediate ${vulnById.get(ticket.vulnIds[0])?.cve}` : ticket?.vulnIds ? `Remediate ${ticket.vulnIds.length} vulnerabilities` : undefined)}
        onCreated={(t) => {
          if (ticket?.vulnIds) linkTicket(t.id, ticket.vulnIds);
          completeStep("ticket"); toast(`Ticket ${t.id} created`, "ticket"); setSelected([]);
        }} />
    </div>
  );
}
