import { Navigate, Route } from "react-router-dom";
import type { Area } from "../../shell/area";
import { SubnavPanel, type SubnavGroup } from "../../shell/area";
import { useColl, isOpen, campaignsSlice } from "../../data/easm";
import "./easm.css";
import { OverviewPage } from "./Overview";
import { ScopePage } from "./Scope";
import { ScansPage } from "./Scans";
import { ScannersPage } from "./Scanners";
import { HostsPage } from "./Hosts";
import { ServicesPage } from "./Services";
import { WebPage } from "./Web";
import { CertificatesPage } from "./Certificates";
import { FindingsPage } from "./Findings";
import { ChangesPage } from "./Changes";
import { AlertsPage } from "./Alerts";
import { PoliciesPage } from "./Policies";
import { DomainsPage } from "./Domains";
import { ReportsPage } from "./Reports";
import { ExplorePage } from "./Explore";
import { ValidationPage } from "./Validation";
import { SettingsPage } from "./Settings";

const n = (v: number) => (v > 999 ? `${Math.round(v / 100) / 10}k` : v);

function EasmSubnav() {
  const targets = useColl("targets").rows;
  const scans = useColl("scans").rows;
  const nodes = useColl("nodes").rows;
  const hosts = useColl("hosts").rows;
  const ports = useColl("ports").rows;
  const web = useColl("web").rows;
  const findings = useColl("findings").rows;
  const changes = useColl("changes").rows;
  const alerts = useColl("alerts").rows;
  const domains = useColl("domains").rows;
  const subs = useColl("subdomains").rows;
  const running = campaignsSlice.useSelect((l) => l.filter((c) => c.status === "running").length);
  const live = scans.filter((s) => s.status === "running" || s.status === "queued").length;
  const groups: SubnavGroup[] = [
    { items: [
      { label: "Overview", to: "/easm", icon: "compass" },
      { label: "Assessment report", to: "/easm/reports", icon: "file" },
    ] },
    { label: "Discovery", items: [
      { label: "Scope & targets", to: "/easm/scope", icon: "target", count: n(targets.length) },
      { label: "Scans", to: "/easm/scans", icon: "activity", count: live ? `${live} live` : n(scans.length) },
      { label: "Scanners", to: "/easm/scanners", icon: "server", count: n(nodes.length) },
    ] },
    { label: "Inventory", items: [
      { label: "Hosts", to: "/easm/hosts", icon: "cpu", count: n(hosts.length) },
      { label: "Services & ports", to: "/easm/services", icon: "plug", count: n(ports.length) },
      { label: "Web apps", to: "/easm/web", icon: "globe", count: n(web.length) },
      { label: "Certificates", to: "/easm/certificates", icon: "lock" },
      { label: "Domains & attribution", to: "/easm/domains", icon: "link", count: n(domains.length + subs.length) },
    ] },
    { label: "Risk", items: [
      { label: "Findings", to: "/easm/findings", icon: "bug", count: n(findings.filter(isOpen).length) },
      { label: "Changes", to: "/easm/changes", icon: "trending", count: n(changes.filter((c) => !c.acknowledged).length) },
      { label: "Alerts & channels", to: "/easm/alerts", icon: "bell", count: n(alerts.filter((a) => a.status === "open").length) },
      { label: "Policies & controls", to: "/easm/policies", icon: "shieldCheck" },
    ] },
    { label: "Automation", items: [
      { label: "Queries & automation", to: "/easm/explore", icon: "terminal" },
      { label: "Validation & AI", to: "/easm/validation", icon: "sparkle", count: running ? `${running} running` : undefined },
      { label: "Settings", to: "/easm/settings", icon: "settings" },
    ] },
  ];
  return <SubnavPanel title="External ASM" groups={groups} />;
}

export const area: Area = {
  id: "easm",
  subnavPrefixes: ["/easm"],
  Subnav: EasmSubnav,
  routes: (
    <>
      <Route path="/easm" element={<OverviewPage />} />
      <Route path="/easm/scope" element={<ScopePage />} />
      <Route path="/easm/scans" element={<ScansPage />} />
      <Route path="/easm/scanners" element={<ScannersPage />} />
      <Route path="/easm/hosts" element={<HostsPage />} />
      <Route path="/easm/services" element={<ServicesPage />} />
      <Route path="/easm/web" element={<WebPage />} />
      <Route path="/easm/certificates" element={<CertificatesPage />} />
      <Route path="/easm/findings" element={<FindingsPage />} />
      <Route path="/easm/changes" element={<ChangesPage />} />
      <Route path="/easm/alerts" element={<AlertsPage />} />
      <Route path="/easm/policies" element={<PoliciesPage />} />
      <Route path="/easm/domains" element={<DomainsPage />} />
      <Route path="/easm/reports" element={<ReportsPage />} />
      <Route path="/easm/explore" element={<ExplorePage />} />
      <Route path="/easm/validation" element={<ValidationPage />} />
      <Route path="/easm/settings" element={<SettingsPage />} />
      <Route path="/easm/*" element={<Navigate to="/easm" replace />} />
    </>
  ),
};
