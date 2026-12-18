import { useEffect, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { Icon } from "../../ui/icons";
import { tickDemoScans, scansSlice, type AssetType } from "../../data/easm";
import { easmConnSlice, easmSampleSlice, remoteSlice, reloadAll, checkEasm } from "../../live/easm";
import { eaUi, openEntity } from "./common";
import { AssetLayer } from "./drawers";
import { EntityDrawer, FindingDrawer } from "./entity";
import { useEaMode, type EaMode } from "./store";
import { startConfigSync } from "../../live/easm-config";

const TYPES: AssetType[] = ["domain", "subdomain", "ip", "netblock", "asn", "cloud", "webapp", "service", "technology", "certificate"];

/** Advances demo scans while any EASM page is open. */
function useScanTicker(mode: EaMode) {
  useEffect(() => {
    if (mode !== "demo") return;
    const t = setInterval(() => tickDemoScans(), 1800);
    return () => clearInterval(t);
  }, [mode]);
}

export function ModeBar() {
  const mode = useEaMode();
  const conn = easmConnSlice.use();
  const remote = remoteSlice.use();
  const sample = easmSampleSlice.use();
  const running = scansSlice.useSelect((l) => l.filter((s) => s.status === "running").length);
  useEffect(() => { if (mode === "remote" && !conn.lastCheck) void checkEasm(); }, [mode, conn.lastCheck]);
  if (mode === "demo") {
    return (
      <div className="ea-mode">
        <span className="ea-pill demo"><Icon name="flag" size={12} />{sample ? "Sample data" : "Demo"}</span>
        <span className="grow">{sample ? "Sample data for an example operator, for this session only." : "Sample data for an example operator. Connect the console to its backend to work on your own attack surface."}</span>
        {running > 0 && <span className="ea-pill live"><span className="ea-pulse" />{running} scan{running === 1 ? "" : "s"} running</span>}
        {sample && <button className="btn sm ghost" onClick={() => easmSampleSlice.set(false)}>Leave sample data</button>}
      </div>
    );
  }
  const errs = Object.entries(remote).filter(([, v]) => v.error);
  if (!errs.length) return null;
  const loading = Object.values(remote).some((v) => v.loading);
  return (
    <div className="ea-mode remote err">
      <span className="ea-pill bad"><Icon name="alert" size={12} />{`${errs.length} request${errs.length === 1 ? "" : "s"} failed`}</span>
      <span className="ellipsis grow small" title={errs.map(([k, v]) => `${k}: ${v.error}`).join("\n")}><b>{errs[0][0]}</b>: {errs[0][1].error}</span>
      <button className="btn sm" onClick={() => reloadAll()} disabled={loading}><Icon name="refresh" size={13} />Retry</button>
    </div>
  );
}

/** Every EASM page renders inside this: mode strip, connect state, scan ticker and the shared drawers. */
export function EaFrame({ children, wide }: { children: ReactNode; wide?: boolean }) {
  const mode = useEaMode();
  useScanTicker(mode);
  useEffect(() => { if (mode === "remote") void startConfigSync(); }, [mode]);
  const [sp] = useSearchParams();
  const ent = sp.get("entity") ?? (sp.get("host") ? `ip:${sp.get("host")}` : null), fp = sp.get("finding");
  useEffect(() => {
    if (!ent) return;
    const i = ent.indexOf(":");
    const t = ent.slice(0, i) as AssetType;
    if (TYPES.includes(t)) openEntity(t, ent.slice(i + 1));
  }, [ent]);
  useEffect(() => { if (fp) eaUi.set((s) => ({ ...s, finding: fp })); }, [fp]);
  return (
    <div className="page ea" style={wide ? { maxWidth: 1800 } : undefined}>
      <ModeBar />
      {children}
      <EntityDrawer />
      <FindingDrawer />
      <AssetLayer />
    </div>
  );
}
