/**
 * TelecomSec UVM console (demo build). Runs entirely in the browser on seeded data, so it
 * can be hosted as a static page. The API-backed classic app is still in src/ (see main.tsx).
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

const AREAS = [vulns, remediation, assets, settings, platform, insights, inventory, easm];

export function ConsoleApp() {
  const initial = hashToPath(window.location.hash);
  return (
    <MemoryRouter initialEntries={[initial]}>
      <ToastProvider>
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
