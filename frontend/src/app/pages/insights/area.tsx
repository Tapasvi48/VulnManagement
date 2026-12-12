import { Route, useNavigate } from "react-router-dom";
import type { Area } from "../../shell/area";
import { SubnavPanel, type SubnavGroup } from "../../shell/area";
import { Icon } from "../../ui/icons";
import { dashboardsSlice } from "../../data/insights";
import { DashboardsListPage, DashboardPage } from "./pages";
import "./insights.css";

function InsightsSubnav() {
  const list = dashboardsSlice.use();
  const nav = useNavigate();
  const starred = list.filter((d) => d.starred);
  const groups: SubnavGroup[] = [
    { items: [{ label: "All dashboards", to: "/insights", icon: "grid", count: list.length }] },
    ...(starred.length ? [{ label: "Starred", items: starred.map((d) => ({ label: d.name, to: `/insights/${d.id}`, icon: "star" })) }] : []),
    { label: "Dashboards", items: list.filter((d) => !d.starred).map((d) => ({ label: d.name, to: `/insights/${d.id}`, icon: "layers" })) },
  ];
  return (
    <SubnavPanel title="Dashboards" groups={groups}
      headerAction={<button className="icon-btn sm" title="New dashboard" aria-label="New dashboard" onClick={() => nav("/insights?new=1")}><Icon name="plus" size={16} /></button>} />
  );
}

export const area: Area = {
  id: "insights",
  subnavPrefixes: ["/insights"],
  Subnav: InsightsSubnav,
  routes: (
    <>
      <Route path="/insights" element={<DashboardsListPage />} />
      <Route path="/insights/:dashId" element={<DashboardPage />} />
    </>
  ),
};
