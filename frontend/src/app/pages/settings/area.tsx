/** Settings area (/configure/*): scoring, ticketing, ownership, governance and access. */
import { Navigate, Route } from "react-router-dom";
import { SubnavPanel, type Area } from "../../shell/area";
import { assetsSlice, ousSlice, registerExceptionSource, usersSlice } from "../../data/core";
import { contactsSlice, emailTemplatesSlice, nodeTypeKey, nodeTypesSlice, sopRulesSlice } from "../../data/governance";
import { exceptionsSlice } from "../../data/remediation";
import "./settings.css";
import { RiskPage } from "./RiskPage";
import { JiraPage } from "./JiraPage";
import { OwnershipPage } from "./OwnershipPage";
import { UsersPage } from "./UsersPage";
import { SlaPage } from "./SlaPage";
import { NotificationsPage } from "./NotificationsPage";
import { SopRulesPage } from "./SopRulesPage";
import { UnifiedRulesPage } from "./UnifiedRulesPage";
import { NotificationCenterPage } from "./NotificationCenterPage";
import { EmailLogPage } from "./EmailLogPage";
import { NodeTypesPage } from "./NodeTypesPage";
import { AdvisorySourcesPage, IntelFeedsPage } from "./IntelFeedsPage";
import { isLive, liveDataSlice } from "../../live/sync";
import { LiveJiraPage, LiveNodeTypesPage, LiveRiskPage, LiveSlaPage, LiveSopPage, LiveTemplateFieldsPage, LiveUnifiedPage, LiveUsersPage } from "../../live/SettingsPages";
import type { ReactElement } from "react";

/** Live mode swaps in the screen that reads and writes the backend's settings. */
const Pick = ({ live, demo }: { live: ReactElement; demo: ReactElement }) => (isLive() ? live : demo);

// Approved, unexpired risk exceptions discount the risk score (core reads them through this source).
registerExceptionSource({ get: () => exceptionsSlice.get(), subscribe: (fn) => exceptionsSlice.subscribe(fn) });

/** Node types reported by assets that the registry has not classified yet. */
function useNewNodeTypes() {
  const types = nodeTypesSlice.use();
  const assets = assetsSlice.use();
  const known = new Set(types.map((t) => nodeTypeKey(t.name)));
  const seen = new Set<string>();
  for (const a of assets) if (a.nodeType?.trim() && !known.has(nodeTypeKey(a.nodeType))) seen.add(nodeTypeKey(a.nodeType));
  return seen.size;
}
import { TemplateFieldsPage } from "./TemplateFieldsPage";
import { ContactTypesPage, ContactsPage } from "./ContactsPage";
import { EmailTemplatesPage } from "./EmailTemplatesPage";

function SettingsSubnav() {
  const unowned = ousSlice.useSelect((l) => l.filter((o) => !o.ownerEmail).length);
  const users = usersSlice.useSelect((l) => l.length);
  const contacts = contactsSlice.useSelect((l) => l.length);
  const localSop = sopRulesSlice.useSelect((l) => l.filter((r) => r.enabled).length);
  const liveSop = liveDataSlice.useSelect((d) => d.sop?.filter((r) => r.is_active).length ?? 0);
  const sop = isLive() ? liveSop : localSop;
  const tpl = emailTemplatesSlice.useSelect((l) => l.length);
  const localNew = useNewNodeTypes();
  const liveNew = liveDataSlice.useSelect((d) => d.telecom?.inventory.filter((r) => r.match === "none" && r.rule_weight === null).length ?? 0);
  const newTypes = isLive() ? liveNew : localNew;
  return (
    <SubnavPanel title="Settings" groups={[
      { label: "Vulnerability management", items: [
        { label: "Risk configuration", to: "/configure/risk", icon: "sliders" },
        { label: "Jira status mapping", to: "/configure/jira", icon: "ticket" },
        { label: "SLA policy", to: "/configure/sla", icon: "clock" },
        { label: "SOP rules", to: "/configure/sop-rules", icon: "list", count: sop },
        { label: "Unified rules", to: "/configure/unified-rules", icon: "layers" },
        { label: "Node types", to: "/configure/node-types", icon: "server", count: newTypes ? `${newTypes} ${isLive() ? "unmatched" : "new"}` : undefined },
        { label: "Prioritization sources", to: "/configure/intel-feeds", icon: "shield" },
        { label: "Advisory sources", to: "/configure/advisory-sources", icon: "file" },
      ] },
      { label: "Ownership", items: [
        { label: "Org units & alert workflows", to: "/configure/ownership", icon: "building", count: unowned ? `${unowned} unowned` : undefined },
        { label: "Contacts", to: "/configure/contacts", icon: "users", count: contacts },
        { label: "Contact types", to: "/configure/contact-types", icon: "bookmark" },
        { label: "Email templates", to: "/configure/email-templates", icon: "mail", count: tpl },
        { label: "Sent mail", to: "/configure/email-log", icon: "send" },
      ] },
      { label: "Data", items: [
        { label: "Template fields", to: "/configure/template-fields", icon: "table" },
      ] },
      { label: "Access", items: [
        { label: "Users & roles", to: "/configure/users", icon: "user", count: users },
        { label: "Notification rules", to: "/configure/notifications", icon: "bell" },
        { label: "Notification center", to: "/configure/notification-center", icon: "message" },
      ] },
    ]} />
  );
}

export const area: Area = {
  id: "settings",
  subnavPrefixes: ["/configure"],
  Subnav: SettingsSubnav,
  routes: (
    <>
      <Route path="/configure" element={<Navigate to="/configure/risk" replace />} />
      <Route path="/configure/risk" element={<Pick live={<LiveRiskPage />} demo={<RiskPage />} />} />
      <Route path="/configure/jira" element={<Pick live={<LiveJiraPage />} demo={<JiraPage />} />} />
      <Route path="/configure/ownership" element={<OwnershipPage />} />
      <Route path="/configure/users" element={<Pick live={<LiveUsersPage />} demo={<UsersPage />} />} />
      <Route path="/configure/sla" element={<Pick live={<LiveSlaPage />} demo={<SlaPage />} />} />
      <Route path="/configure/notifications" element={<NotificationsPage />} />
      <Route path="/configure/sop-rules" element={<Pick live={<LiveSopPage />} demo={<SopRulesPage />} />} />
      <Route path="/configure/unified-rules" element={<Pick live={<LiveUnifiedPage />} demo={<UnifiedRulesPage />} />} />
      <Route path="/configure/node-criticality" element={<Navigate to="/configure/node-types" replace />} />
      <Route path="/configure/notification-center" element={<NotificationCenterPage />} />
      <Route path="/configure/email-log" element={<EmailLogPage />} />
      <Route path="/configure/node-types" element={<Pick live={<LiveNodeTypesPage />} demo={<NodeTypesPage />} />} />
      <Route path="/configure/intel-feeds" element={<IntelFeedsPage />} />
      <Route path="/configure/advisory-sources" element={<AdvisorySourcesPage />} />
      <Route path="/configure/template-fields" element={<Pick live={<LiveTemplateFieldsPage />} demo={<TemplateFieldsPage />} />} />
      <Route path="/configure/contacts" element={<ContactsPage />} />
      <Route path="/configure/contact-types" element={<ContactTypesPage />} />
      <Route path="/configure/email-templates" element={<EmailTemplatesPage />} />
      <Route path="/configure/*" element={<Navigate to="/configure/risk" replace />} />
    </>
  ),
};
