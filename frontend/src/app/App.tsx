/**
 * TelecomSec UVM console. With no backend configured it runs entirely in the browser on seeded
 * data, so it can be hosted as a static page (demo mode). With a backend URL (Settings →
 * Integrations → Backend connection, or VITE_API_BASE_URL at build time) it runs in live mode:
 * sign-in first, then every vulnerability management and prioritization screen reads and writes
 * the FastAPI backend (src/app/live).
 */
import { MemoryRouter, Navigate, Route, Routes } from "react-router-dom";
import "./styles/app.css";
import { Shell } from "./shell/Shell";
import { ToastProvider, hashToPath } from "./ui/kit";
import { HomePage } from "./pages/home/HomePage";
import { area as vulns } from "./pages/vulns/area";
import { area as remediation } from "./pages/remediation/area";
import { area as assets } from "./pages/assets/area";
import { area as settings } from "./pages/settings/area";
import { area as platform } from "./pages/platform/area";
import { area as insights } from "./pages/insights/area";
import { area as inventory } from "./pages/inventory/area";
import { area as easm } from "./pages/easm/area";
import { initMode } from "./live/sync";
import { LiveGate } from "./live/LiveGate";
import { LiveSessionCtx, LiveToaster } from "./live/ui";
import { LivePortal } from "./live/Portal";

const AREAS = [vulns, remediation, assets, settings, platform, insights, inventory, easm];

export function ConsoleRoutes() {
  const initial = hashToPath(window.location.hash);
  return (
    <MemoryRouter initialEntries={[initial]}>
      <ToastProvider>
        <LiveToaster />
        <Shell areas={AREAS}>
          <Routes>
            <Route path="/" element={<HomePage />} />
            {AREAS.map((a) => <Route key={a.id}>{a.routes}</Route>)}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Shell>
      </ToastProvider>
    </MemoryRouter>
  );
}

export function ConsoleApp() {
  const live = initMode();
  if (!live) return <ConsoleRoutes />;
  return (
    <LiveGate
      console={(s) => <LiveSessionCtx.Provider value={s}><ConsoleRoutes /></LiveSessionCtx.Provider>}
      portal={(s) => <LiveSessionCtx.Provider value={s}><ToastProvider><LivePortal /></ToastProvider></LiveSessionCtx.Provider>}
    />
  );
}
