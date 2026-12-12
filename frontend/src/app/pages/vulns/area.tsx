import { Route } from "react-router-dom";
import type { Area } from "../../shell/area";
import { VulnsPage } from "./VulnsPage";
import { VulnDetailPage } from "./VulnDetail";
import "./vulns.css";

export const area: Area = {
  id: "vulns",
  routes: (
    <>
      <Route path="/vulnerabilities" element={<VulnsPage />} />
      <Route path="/vulnerabilities/:vulnId" element={<VulnDetailPage />} />
    </>
  ),
};
