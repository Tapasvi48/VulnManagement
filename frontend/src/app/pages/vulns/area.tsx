import { Route } from "react-router-dom";
import type { Area } from "../../shell/area";
import { VulnsPage } from "./VulnsPage";
import { VulnDetailPage } from "./VulnDetail";
import { ImportsPage } from "../../live/ImportsPage";
import { AdvisoriesPage } from "./AdvisoriesPage";
import { NewThisWeekPage } from "./NewThisWeekPage";
import "./vulns.css";

export const area: Area = {
  id: "vulns",
  routes: (
    <>
      <Route path="/vulnerabilities" element={<VulnsPage />} />
      <Route path="/vulnerabilities/imports" element={<ImportsPage />} />
      <Route path="/vulnerabilities/advisories" element={<AdvisoriesPage />} />
      <Route path="/vulnerabilities/new" element={<NewThisWeekPage />} />
      <Route path="/vulnerabilities/:vulnId" element={<VulnDetailPage />} />
    </>
  ),
};
