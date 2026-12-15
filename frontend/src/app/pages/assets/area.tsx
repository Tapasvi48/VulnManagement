import { NavLink, Route, useLocation, useParams, Navigate } from "react-router-dom";
import type { Area } from "../../shell/area";
import { SubnavPanel } from "../../shell/area";
import { assetsSlice, vulnsSlice } from "../../data/core";
import { isLive, liveDataSlice } from "../../live/sync";
import { sbomSlice, smartClassesSlice } from "../../data/assets";
import { Icon } from "../../ui/icons";
import { cx, useLocalState } from "../../ui/kit";
import "./assets.css";
import { Explorer, type ExplorerView } from "./Explorer";
import { LiveSbom } from "./LiveSbom";
import { SbomPage } from "./Sbom";
import { SmartClassDetail, SmartClassesPage } from "./SmartClasses";
import { SearchPage } from "./Search";
import { LobsPage } from "./Lobs";
import { LobWorkspace } from "./LobWorkspace";

function ClassRoute() {
  const { cls } = useParams();
  const map: Record<string, ExplorerView> = { devices: "devices", identities: "identities", vulnerabilities: "vulnerabilities" };
  const view = cls ? map[cls] : undefined;
  if (!view) return <Navigate to="/assets" replace />;
  return <ExplorerRoute view={view} />;
}

/** Remount the explorer when its filter query string changes (links from other pages), but not when only the open drawer changes. */
function ExplorerRoute({ view }: { view: ExplorerView }) {
  const loc = useLocation();
  const p = new URLSearchParams(loc.search);
  p.delete("id"); p.delete("vuln");
  return <Explorer key={`${view}?${p.toString()}`} view={view} />;
}

function AssetsSubnav() {
  const assets = assetsSlice.use();
  const vulnCount = vulnsSlice.useSelect((l) => l.length);
  const sbom = sbomSlice.useSelect((l) => l.length);
  const classes = smartClassesSlice.useSelect((l) => l.length);
  const [pinned, setPinned] = useLocalState("assets.subnav.pinned", true);
  const loc = useLocation();
  // Live mode: the browser holds part of a large estate, so device counts come from the backend.
  const hostTotal = liveDataSlice.useSelect((d) => d.hostCounts?.total ?? null);
  const loadedDevices = assets.filter((a) => a.class === "UnifiedDevice").length;
  const identities = assets.length - loadedDevices;
  const devices = hostTotal ?? loadedDevices;
  const items = [
    { label: "All assets", to: "/assets", icon: "layers", count: devices + identities },
    { label: "UnifiedDevice", to: "/assets/devices", icon: "server", count: devices },
    { label: "UnifiedIdentity", to: "/assets/identities", icon: "user", count: identities },
    { label: "UnifiedVulnerability", to: "/assets/vulnerabilities", icon: "bug", count: vulnCount },
    { label: "SBOM", to: "/assets/sbom", icon: "package", count: isLive() ? undefined : sbom },
    { label: "Smart classes", to: "/assets/smart-classes", icon: "target", count: classes, end: false },
  ];
  if (!pinned) {
    return (
      <nav className="subnav as-subnav-mini" aria-label="Assets">
        <div className="subnav-head" style={{ padding: 0, justifyContent: "center" }}>
          <button className="icon-btn" title="Pin the Assets menu open" aria-label="Pin the Assets menu" onClick={() => setPinned(true)}><Icon name="pin" size={16} /></button>
        </div>
        <div className="subnav-body" style={{ alignItems: "center" }}>
          {items.map((it) => {
            const active = it.end === false ? loc.pathname.startsWith(it.to) : loc.pathname === it.to;
            return (
              <NavLink key={it.to} to={it.to} className={cx("rail-btn", active && "active")} aria-label={it.label} style={{ width: 36, height: 36 }}>
                <Icon name={it.icon} size={18} /><span className="as-mini-tip">{it.label} · {it.count}</span>
              </NavLink>
            );
          })}
        </div>
      </nav>
    );
  }
  return (
    <SubnavPanel title="Assets"
      headerAction={<button className="icon-btn sm" title="Unpin: collapse the Assets menu" aria-label="Collapse the Assets menu" onClick={() => setPinned(false)}><Icon name="pinOff" size={16} /></button>}
      groups={[{ items }]} />
  );
}

export const area: Area = {
  id: "assets",
  subnavPrefixes: ["/assets"],
  Subnav: AssetsSubnav,
  routes: (
    <>
      <Route path="/assets" element={<ExplorerRoute view="all" />} />
      <Route path="/assets/sbom" element={isLive() ? <LiveSbom /> : <SbomPage />} />
      <Route path="/assets/smart-classes" element={<SmartClassesPage />} />
      <Route path="/assets/smart-classes/:id" element={<SmartClassDetail />} />
      <Route path="/assets/:cls" element={<ClassRoute />} />
      <Route path="/search" element={<SearchPage />} />
      <Route path="/lobs" element={<LobsPage />} />
      <Route path="/lobs/:lobId" element={<LobWorkspace />} />
    </>
  ),
};
