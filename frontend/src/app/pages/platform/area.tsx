import { Route, useLocation } from "react-router-dom";
import { SubnavPanel, type Area } from "../../shell/area";
import { alertsSlice, alertRulesSlice, frameworksSlice, frameworkStats, useQueryCtx } from "../../data/platform";
import { AlertsPage } from "./Alerts";
import { AlertRulesPage } from "./AlertRules";
import { CompliancePage, FrameworkPage } from "./Compliance";
import { AttackSurfacePage } from "./AttackSurface";
import { IntegrationsPage, IntegrationDetailPage } from "./Integrations";
import { OnboardingPage } from "./Onboarding";
import "./platform.css";

function PlatformSubnav() {
  const loc = useLocation();
  const alerts = alertsSlice.use();
  const rules = alertRulesSlice.use();
  const fws = frameworksSlice.use();
  const ctx = useQueryCtx();
  if (loc.pathname.startsWith("/alerts")) {
    const now = Date.now();
    const open = alerts.filter((a) => a.status === "open" && !(a.snoozedUntil && new Date(a.snoozedUntil).getTime() > now)).length;
    return (
      <SubnavPanel title="Alerts" groups={[
        { items: [
          { label: "Alerts", to: "/alerts", icon: "bell", count: open },
          { label: "Rules", to: "/alerts/rules", icon: "sliders", count: rules.length },
        ] },
      ]} />
    );
  }
  if (loc.pathname.startsWith("/compliance")) {
    return (
      <SubnavPanel title="Compliance" groups={[
        { items: [{ label: "Overview", to: "/compliance", icon: "grid" }] },
        { label: "Frameworks", items: fws.map((f) => ({ label: f.short, to: `/compliance/${f.id}`, icon: "file", count: `${frameworkStats(f, ctx).pct}%` })) },
      ]} />
    );
  }
  return null;
}

export const area: Area = {
  id: "platform",
  subnavPrefixes: ["/alerts", "/compliance"],
  Subnav: PlatformSubnav,
  routes: (
    <>
      <Route path="/alerts" element={<AlertsPage />} />
      <Route path="/alerts/rules" element={<AlertRulesPage />} />
      <Route path="/compliance" element={<CompliancePage />} />
      <Route path="/compliance/:frameworkId" element={<FrameworkPage />} />
      <Route path="/ai-asm" element={<AttackSurfacePage />} />
      <Route path="/attack-surface" element={<AttackSurfacePage />} />
      <Route path="/integrations" element={<IntegrationsPage />} />
      <Route path="/integrations/:integrationId" element={<IntegrationDetailPage />} />
      <Route path="/onboarding" element={<OnboardingPage />} />
    </>
  ),
};
