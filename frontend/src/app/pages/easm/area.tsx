import { Navigate, Route, useLocation } from "react-router-dom";
import type { Area } from "../../shell/area";
import { SubnavPanel, type SubnavGroup } from "../../shell/area";
import { isOpen } from "../../data/easm";
import "./easm.css";
import { useColl, useEaMode } from "./store";
import { lazy, Suspense, type ComponentType } from "react";
import { PageLoading } from "../../ui/kit";

/** Each page loads on first visit, so the rest of the console does not download External ASM up front. */
function lazyPage<K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K) {
  const Lazy = lazy(async () => ({ default: (await load())[name] as ComponentType }));
  return function Page() {
    return <Suspense fallback={<PageLoading label="Loading External ASM…" />}><Lazy /></Suspense>;
  };
}

const OverviewPage = lazyPage(() => import("./Overview"), "OverviewPage");
const InsightsPage = lazyPage(() => import("./Insights"), "InsightsPage");
const AssetsPage = lazyPage(() => import("./Assets"), "AssetsPage");
const GraphPage = lazyPage(() => import("./Graph"), "GraphPage");
const ExposuresPage = lazyPage(() => import("./Exposures"), "ExposuresPage");
const ChangesPage = lazyPage(() => import("./Changes"), "ChangesPage");
const ShadowPage = lazyPage(() => import("./Shadow"), "ShadowPage");
const RedTeamPage = lazyPage(() => import("./RedTeam"), "RedTeamPage");
const DiscoveryPage = lazyPage(() => import("./Discovery"), "DiscoveryPage");
const ScansPage = lazyPage(() => import("./Scans"), "ScansPage");
const ScannersPage = lazyPage(() => import("./Scanners"), "ScannersPage");
const QueryPage = lazyPage(() => import("./Query"), "QueryPage");
const AlertsPage = lazyPage(() => import("./Alerts"), "AlertsPage");
const ReportsPage = lazyPage(() => import("./Reports"), "ReportsPage");
const IntegrationsPage = lazyPage(() => import("./Integrations"), "IntegrationsPage");
const SettingsPage = lazyPage(() => import("./Settings"), "SettingsPage");
const AnomaliesPage = lazyPage(() => import("./Anomalies"), "AnomaliesPage");
const AiCenterPage = lazyPage(() => import("./AiCenter"), "AiCenterPage");
const ScreenshotsPage = lazyPage(() => import("./Screenshots"), "ScreenshotsPage");
const ImportPage = lazyPage(() => import("./Import"), "ImportPage");

const n = (v: number) => (v > 999 ? `${Math.round(v / 100) / 10}k` : v || undefined);

function EasmSubnav() {
  const mode = useEaMode();
  const hosts = useColl("hosts").rows;
  const subs = useColl("subdomains").rows;
  const web = useColl("web").rows;
  const findings = useColl("findings").rows;
  const changes = useColl("changes").rows;
  const alerts = useColl("alerts").rows;
  const scans = useColl("scans").rows;
  const nodes = useColl("nodes").rows;
  const targets = useColl("targets").rows;
  const cands = useColl("candidates").rows;
  const leaked = useColl("leaked").rows;
  const campaigns = useColl("campaigns").rows;
  const live = scans.filter((s) => s.status === "running" || s.status === "queued").length;
  const running = campaigns.filter((c) => c.status === "running").length;
  const pending = cands.filter((c) => c.status === "pending").length;
  const off = mode === "connect";
  const groups: SubnavGroup[] = [
    { items: [
      { label: "Overview", to: "/easm", icon: "compass" },
      { label: "Insights", to: "/easm/insights", icon: "trending" },
      { label: "AI center", to: "/easm/ai", icon: "sparkle" },
    ] },
    { label: "Inventory", items: [
      { label: "Assets", to: "/easm/assets", icon: "layers", count: off ? undefined : n(hosts.length + subs.length + web.length) },
      { label: "Graph", to: "/easm/graph", icon: "graph" },
      { label: "Screenshots", to: "/easm/screenshots", icon: "eye" },
    ] },
    { label: "Risk", items: [
      { label: "Exposures", to: "/easm/exposures", icon: "bug", count: off ? undefined : n(findings.filter(isOpen).length) },
      { label: "Changes", to: "/easm/changes", icon: "activity", count: off ? undefined : n(changes.filter((c) => !c.acknowledged).length) },
      { label: "Anomalies", to: "/easm/anomalies", icon: "activity" },
      { label: "Shadow IT & leaks", to: "/easm/shadow", icon: "eye", count: off ? undefined : n(leaked.filter((l) => (l.status ?? "new") === "new").length) },
      { label: "Red team", to: "/easm/redteam", icon: "target", count: running ? `${running} running` : undefined },
    ] },
    { label: "Discovery", items: [
      { label: "Discovery & scope", to: "/easm/discovery", icon: "binoculars", count: off ? undefined : pending ? `${pending} to review` : n(targets.length) },
      { label: "Scans", to: "/easm/scans", icon: "refresh", count: off ? undefined : live ? `${live} live` : n(scans.length) },
      { label: "Scanners", to: "/easm/scanners", icon: "server", count: off ? undefined : n(nodes.length) },
    ] },
    { label: "Operate", items: [
      { label: "Query", to: "/easm/query", icon: "terminal" },
      { label: "Alerts & policies", to: "/easm/alerts", icon: "bell", count: off ? undefined : n(alerts.filter((a) => a.status === "open").length) },
      { label: "Reports", to: "/easm/reports", icon: "file" },
      { label: "Import feeds", to: "/easm/import", icon: "upload" },
      { label: "Integrations", to: "/easm/integrations", icon: "plug" },
      { label: "Settings", to: "/easm/settings", icon: "settings" },
    ] },
  ];
  return <SubnavPanel title="External ASM" groups={groups} />;
}

/** Old addresses keep working: they land on the page that replaced them, with their query string. */
function Moved({ to }: { to: string }) {
  const loc = useLocation();
  const [path, q] = to.split("?");
  const p = new URLSearchParams(q);
  new URLSearchParams(loc.search).forEach((v, k) => { if (!p.has(k)) p.set(k, v); });
  const s = p.toString();
  return <Navigate to={`${path}${s ? `?${s}` : ""}`} replace />;
}

export const area: Area = {
  id: "easm",
  subnavPrefixes: ["/easm"],
  Subnav: EasmSubnav,
  routes: (
    <>
      <Route path="/easm" element={<OverviewPage />} />
      <Route path="/easm/insights" element={<InsightsPage />} />
      <Route path="/easm/assets" element={<AssetsPage />} />
      <Route path="/easm/graph" element={<GraphPage />} />
      <Route path="/easm/exposures" element={<ExposuresPage />} />
      <Route path="/easm/changes" element={<ChangesPage />} />
      <Route path="/easm/shadow" element={<ShadowPage />} />
      <Route path="/easm/redteam" element={<RedTeamPage />} />
      <Route path="/easm/discovery" element={<DiscoveryPage />} />
      <Route path="/easm/scans" element={<ScansPage />} />
      <Route path="/easm/scanners" element={<ScannersPage />} />
      <Route path="/easm/query" element={<QueryPage />} />
      <Route path="/easm/alerts" element={<AlertsPage />} />
      <Route path="/easm/reports" element={<ReportsPage />} />
      <Route path="/easm/integrations" element={<IntegrationsPage />} />
      <Route path="/easm/settings" element={<SettingsPage />} />
      <Route path="/easm/ai" element={<AiCenterPage />} />
      <Route path="/easm/anomalies" element={<AnomaliesPage />} />
      <Route path="/easm/screenshots" element={<ScreenshotsPage />} />
      <Route path="/easm/import" element={<ImportPage />} />
      {/* previous information architecture */}
      <Route path="/easm/hosts" element={<Moved to="/easm/assets?type=ip" />} />
      <Route path="/easm/services" element={<Moved to="/easm/assets?type=service" />} />
      <Route path="/easm/web" element={<Moved to="/easm/assets?type=webapp" />} />
      <Route path="/easm/certificates" element={<Moved to="/easm/assets?type=certificate" />} />
      <Route path="/easm/domains" element={<Moved to="/easm/assets?type=domain" />} />
      <Route path="/easm/findings" element={<Moved to="/easm/exposures" />} />
      <Route path="/easm/scope" element={<Moved to="/easm/discovery" />} />
      <Route path="/easm/explore" element={<Moved to="/easm/query" />} />
      <Route path="/easm/validation" element={<Moved to="/easm/redteam?tab=campaigns" />} />
      <Route path="/easm/policies" element={<Moved to="/easm/scans?tab=policies" />} />
      <Route path="/easm/*" element={<Navigate to="/easm" replace />} />
    </>
  ),
};
