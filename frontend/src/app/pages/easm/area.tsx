import { Navigate, Route, useLocation } from "react-router-dom";
import type { Area } from "../../shell/area";
import { SubnavPanel, type SubnavGroup } from "../../shell/area";
import { isOpen } from "../../data/easm";
import "./easm.css";
import { useColl, useEaMode } from "./store";
import { OverviewPage } from "./Overview";
import { InsightsPage } from "./Insights";
import { AssetsPage } from "./Assets";
import { GraphPage } from "./Graph";
import { ExposuresPage } from "./Exposures";
import { ChangesPage } from "./Changes";
import { ShadowPage } from "./Shadow";
import { RedTeamPage } from "./RedTeam";
import { DiscoveryPage } from "./Discovery";
import { ScansPage } from "./Scans";
import { ScannersPage } from "./Scanners";
import { QueryPage } from "./Query";
import { AlertsPage } from "./Alerts";
import { ReportsPage } from "./Reports";
import { IntegrationsPage } from "./Integrations";
import { SettingsPage } from "./Settings";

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
    ] },
    { label: "Inventory", items: [
      { label: "Assets", to: "/easm/assets", icon: "layers", count: off ? undefined : n(hosts.length + subs.length + web.length) },
      { label: "Graph", to: "/easm/graph", icon: "graph" },
    ] },
    { label: "Risk", items: [
      { label: "Exposures", to: "/easm/exposures", icon: "bug", count: off ? undefined : n(findings.filter(isOpen).length) },
      { label: "Changes", to: "/easm/changes", icon: "activity", count: off ? undefined : n(changes.filter((c) => !c.acknowledged).length) },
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
