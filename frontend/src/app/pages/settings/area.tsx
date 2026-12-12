/** Settings area (/configure/*): scoring, ticketing, ownership, governance and access. */
import { Navigate, Route } from "react-router-dom";
import { SubnavPanel, type Area } from "../../shell/area";
import { ousSlice, usersSlice } from "../../data/core";
import { contactsSlice, emailTemplatesSlice, sopRulesSlice } from "../../data/governance";
import "./settings.css";
import { RiskPage } from "./RiskPage";
import { JiraPage } from "./JiraPage";
import { OwnershipPage } from "./OwnershipPage";
import { UsersPage } from "./UsersPage";
import { SlaPage } from "./SlaPage";
import { NotificationsPage } from "./NotificationsPage";
import { SopRulesPage } from "./SopRulesPage";
import { UnifiedRulesPage } from "./UnifiedRulesPage";
import { NodeCriticalityPage } from "./NodeCriticalityPage";
import { TemplateFieldsPage } from "./TemplateFieldsPage";
import { ContactTypesPage, ContactsPage } from "./ContactsPage";
import { EmailTemplatesPage } from "./EmailTemplatesPage";

function SettingsSubnav() {
  const unowned = ousSlice.useSelect((l) => l.filter((o) => !o.ownerEmail).length);
  const users = usersSlice.useSelect((l) => l.length);
  const contacts = contactsSlice.useSelect((l) => l.length);
  const sop = sopRulesSlice.useSelect((l) => l.filter((r) => r.enabled).length);
  const tpl = emailTemplatesSlice.useSelect((l) => l.length);
  return (
    <SubnavPanel title="Settings" groups={[
      { label: "Vulnerability management", items: [
        { label: "Risk configuration", to: "/configure/risk", icon: "sliders" },
        { label: "Jira status mapping", to: "/configure/jira", icon: "ticket" },
        { label: "SLA policy", to: "/configure/sla", icon: "clock" },
        { label: "SOP rules", to: "/configure/sop-rules", icon: "list", count: sop },
        { label: "Unified rules", to: "/configure/unified-rules", icon: "layers" },
        { label: "Node criticality", to: "/configure/node-criticality", icon: "target" },
      ] },
      { label: "Ownership", items: [
        { label: "Org units & alert workflows", to: "/configure/ownership", icon: "building", count: unowned ? `${unowned} unowned` : undefined },
        { label: "Contacts", to: "/configure/contacts", icon: "users", count: contacts },
        { label: "Contact types", to: "/configure/contact-types", icon: "bookmark" },
        { label: "Email templates", to: "/configure/email-templates", icon: "mail", count: tpl },
      ] },
      { label: "Data", items: [
        { label: "Template fields", to: "/configure/template-fields", icon: "table" },
      ] },
      { label: "Access", items: [
        { label: "Users & roles", to: "/configure/users", icon: "user", count: users },
        { label: "Notifications", to: "/configure/notifications", icon: "bell" },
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
      <Route path="/configure/risk" element={<RiskPage />} />
      <Route path="/configure/jira" element={<JiraPage />} />
      <Route path="/configure/ownership" element={<OwnershipPage />} />
      <Route path="/configure/users" element={<UsersPage />} />
      <Route path="/configure/sla" element={<SlaPage />} />
      <Route path="/configure/notifications" element={<NotificationsPage />} />
      <Route path="/configure/sop-rules" element={<SopRulesPage />} />
      <Route path="/configure/unified-rules" element={<UnifiedRulesPage />} />
      <Route path="/configure/node-criticality" element={<NodeCriticalityPage />} />
      <Route path="/configure/template-fields" element={<TemplateFieldsPage />} />
      <Route path="/configure/contacts" element={<ContactsPage />} />
      <Route path="/configure/contact-types" element={<ContactTypesPage />} />
      <Route path="/configure/email-templates" element={<EmailTemplatesPage />} />
      <Route path="/configure/*" element={<Navigate to="/configure/risk" replace />} />
    </>
  ),
};
