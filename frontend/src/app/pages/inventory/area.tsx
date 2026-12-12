import { useMemo } from "react";
import { Route } from "react-router-dom";
import type { Area } from "../../shell/area";
import { SubnavPanel } from "../../shell/area";
import { assetsSlice } from "../../data/core";
import { cmdbSlice, duplicates, inventoryNodesSlice, ipDecisionsSlice, needsAction, reconcile, scanObsSlice, uploadsSlice, NF_CATALOG } from "../../data/inventory";
import "./inventory.css";
import { OverviewPage } from "./Overview";
import { NodesPage } from "./Nodes";
import { NodeDetailPage } from "./NodeDetail";
import { IpPlanPage } from "./IpPlan";
import { ReconciliationPage } from "./Reconciliation";
import { LifecyclePage } from "./Lifecycle";
import { UploadsPage } from "./Uploads";
import { KnowledgePage } from "./Knowledge";

function InventorySubnav() {
  const nodes = inventoryNodesSlice.use();
  const obs = scanObsSlice.use();
  const cmdb = cmdbSlice.use();
  const decisions = ipDecisionsSlice.use();
  const assets = assetsSlice.use();
  const uploads = uploadsSlice.useSelect((l) => l.length);
  const { conflicts, gaps } = useMemo(() => {
    const am = new Map(assets.map((a) => [a.id, a]));
    const d = duplicates(nodes, am, decisions).filter(needsAction).length;
    const r = reconcile(nodes, obs, cmdb).filter((x) => x.bucket !== "matched").length;
    return { conflicts: d, gaps: r };
  }, [nodes, obs, cmdb, decisions, assets]);
  const active = nodes.filter((n) => !["live", "maintenance", "non_live", "archived"].includes(n.state)).length;
  return (
    <SubnavPanel title="Network inventory" groups={[
      { items: [
        { label: "Overview", to: "/inventory", icon: "grid" },
        { label: "Nodes", to: "/inventory/nodes", icon: "server", count: nodes.length, end: false },
        { label: "IP plan", to: "/inventory/ip-plan", icon: "hash", count: conflicts || undefined },
        { label: "Reconciliation", to: "/inventory/reconciliation", icon: "columns", count: gaps || undefined },
        { label: "Lifecycle", to: "/inventory/lifecycle", icon: "kanban", count: active || undefined },
      ] },
      { label: "Data", items: [
        { label: "Uploads", to: "/inventory/uploads", icon: "upload", count: uploads },
        { label: "Telco knowledge", to: "/inventory/knowledge", icon: "bookmark", count: NF_CATALOG.length },
      ] },
    ]} />
  );
}

export const area: Area = {
  id: "inventory",
  subnavPrefixes: ["/inventory"],
  Subnav: InventorySubnav,
  routes: (
    <>
      <Route path="/inventory" element={<OverviewPage />} />
      <Route path="/inventory/nodes" element={<NodesPage />} />
      <Route path="/inventory/nodes/:nodeId" element={<NodeDetailPage />} />
      <Route path="/inventory/ip-plan" element={<IpPlanPage />} />
      <Route path="/inventory/reconciliation" element={<ReconciliationPage />} />
      <Route path="/inventory/lifecycle" element={<LifecyclePage />} />
      <Route path="/inventory/uploads" element={<UploadsPage />} />
      <Route path="/inventory/knowledge" element={<KnowledgePage />} />
      <Route path="/inventory/*" element={<OverviewPage />} />
    </>
  ),
};
