import { Navigate, Route, useLocation } from "react-router-dom";
import type { Area } from "../../shell/area";
import { SubnavPanel } from "../../shell/area";
import { casesSlice, sessionSlice, ticketsSlice, vulnsSlice } from "../../data/core";
import { slaSlice } from "../../data/governance";
import { exceptionsSlice, exceptionStatus, exceptedVulnIds, slaDue, daysLeft } from "../../data/remediation";
import "./remediation.css";
import { CasesPage } from "./CasesPage";
import { CaseDetail } from "./CaseDetail";
import { TicketsPage } from "./TicketsPage";
import { TicketDetail } from "./TicketDetail";
import { ExceptionsPage } from "./ExceptionsPage";
import { DeadlinesPage } from "./DeadlinesPage";
import { PortalPage } from "./PortalPage";
import { VendorsPage } from "./VendorsPage";

/** /remediation is the cases list; keep any query string (e.g. ?status=open&overdue=1). */
function ToCases() {
  const loc = useLocation();
  return <Navigate to={{ pathname: "/remediation/cases", search: loc.search }} replace />;
}

function Subnav() {
  const cases = casesSlice.use();
  const tickets = ticketsSlice.use();
  const exceptions = exceptionsSlice.use();
  const vulns = vulnsSlice.use();
  const sla = slaSlice.use();
  const session = sessionSlice.use();
  const partner = session.viewAs === "oem" || session.viewAs === "msp";
  const portalCount = tickets.filter((t) => t.organization && t.status !== "Done" && (!partner || t.organization === session.organization)).length;
  if (partner) {
    return <SubnavPanel title="Partner portal" groups={[{ items: [{ label: "My tickets", to: "/remediation/portal", icon: "building", count: portalCount }] }]} />;
  }
  const openCases = cases.filter((c) => c.status !== "resolved").length;
  const vendorCount = new Set(tickets.filter((t) => t.caseId && t.organization && t.status !== "Done").map((t) => t.organization)).size;
  const openTickets = tickets.filter((t) => t.status !== "Done").length;
  const pending = exceptions.filter((e) => exceptionStatus(e) === "requested").length;
  const excepted = exceptedVulnIds(exceptions);
  const caseStart = new Map(cases.map((c) => [c.id, c.createdAt]));
  const overdue = vulns.filter((v) => v.status !== "resolved" && !excepted.has(v.id) && daysLeft(slaDue(v, sla, v.caseId ? caseStart.get(v.caseId) : undefined)) < 0).length;
  return (
    <SubnavPanel title="Remediation" groups={[
      { items: [
        { label: "Cases", to: "/remediation/cases", icon: "folderOpen", count: openCases, end: false },
        { label: "Tickets", to: "/remediation/tickets", icon: "ticket", count: openTickets, end: false },
      ] },
      { label: "Governance", items: [
        { label: "Exceptions", to: "/remediation/exceptions", icon: "shieldCheck", count: pending || undefined },
        { label: "SLA deadlines", to: "/remediation/deadlines", icon: "clock", count: overdue },
      ] },
      { label: "Partners", items: [
        { label: "Vendor buckets", to: "/remediation/vendors", icon: "package", count: vendorCount || undefined },
        { label: "Partner portal", to: "/remediation/portal", icon: "building", count: portalCount },
      ] },
    ]} />
  );
}

export const area: Area = {
  id: "remediation",
  subnavPrefixes: ["/remediation"],
  Subnav,
  routes: (
    <>
      <Route path="/remediation" element={<ToCases />} />
      <Route path="/remediation/cases" element={<CasesPage />} />
      <Route path="/remediation/cases/:caseId" element={<CaseDetail />} />
      <Route path="/remediation/tickets" element={<TicketsPage />} />
      <Route path="/remediation/tickets/:ticketId" element={<TicketDetail />} />
      <Route path="/remediation/exceptions" element={<ExceptionsPage />} />
      <Route path="/remediation/deadlines" element={<DeadlinesPage />} />
      <Route path="/remediation/portal" element={<PortalPage />} />
      <Route path="/remediation/vendors" element={<VendorsPage />} />
      <Route path="/remediation/*" element={<Navigate to="/remediation" replace />} />
    </>
  ),
};
