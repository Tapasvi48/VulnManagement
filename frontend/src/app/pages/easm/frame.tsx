import { useEffect, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Icon } from "../../ui/icons";
import { easmConnSlice, remoteSlice, tickDemoScans, reloadAll, scansSlice } from "../../data/easm";
import { agoShort, eaUi } from "./common";
import { HostDrawer, FindingDrawer, AssetLayer } from "./drawers";

/** Advances demo scans while any EASM page is open. */
function useScanTicker(remote: boolean) {
  useEffect(() => {
    if (remote) return;
    const t = setInterval(() => tickDemoScans(), 1800);
    return () => clearInterval(t);
  }, [remote]);
}

export function ModeBar() {
  const conn = easmConnSlice.use();
  const remote = remoteSlice.use();
  const nav = useNavigate();
  const running = scansSlice.useSelect((l) => l.filter((s) => s.status === "running").length);
  const base = conn.baseUrl.trim();
  if (!base) {
    return (
      <div className="ea-mode">
        <span className="ea-pill demo"><Icon name="flag" size={12} />Demo mode</span>
        <span>Sample data for an example operator. Connect your EASM server to work on real scans.</span>
        {running > 0 && <span className="ea-pill live"><span className="ea-pulse" />{running} scan{running === 1 ? "" : "s"} running</span>}
        <span className="spacer" />
        <button className="btn sm" onClick={() => nav("/easm/settings?tab=server")}><Icon name="plug" size={13} />Connect server</button>
      </div>
    );
  }
  const errs = Object.entries(remote).filter(([, v]) => v.error);
  return (
    <div className={`ea-mode remote ${errs.length ? "err" : ""}`}>
      <span className={`ea-pill ${errs.length ? "bad" : "live"}`}>{errs.length ? <Icon name="alert" size={12} /> : <span className="ea-pulse" />}{errs.length ? "Server errors" : "Connected"}</span>
      <span className="mono small ellipsis" style={{ maxWidth: 320 }} title={base}>{base}</span>
      {errs.length ? <span className="ellipsis grow" title={errs.map(([k, v]) => `${k}: ${v.error}`).join("\n")}><b>{errs[0][0]}</b>: {errs[0][1].error}{errs.length > 1 ? ` (+${errs.length - 1} more)` : ""}</span> : <span className="grow">Last sync {agoShort(conn.lastSync)}</span>}
      <button className="btn sm" onClick={() => reloadAll()}><Icon name="refresh" size={13} />Reload</button>
      <button className="btn sm ghost" onClick={() => nav("/easm/settings?tab=server")}>Settings</button>
    </div>
  );
}

/** Every EASM page renders inside this: mode strip, scan ticker and the shared host/finding/asset drawers. */
export function EaFrame({ children, wide }: { children: ReactNode; wide?: boolean }) {
  const remote = !!easmConnSlice.useSelect((c) => c.baseUrl.trim());
  useScanTicker(remote);
  const [sp] = useSearchParams();
  const hp = sp.get("host"), fp = sp.get("finding");
  useEffect(() => { if (hp) eaUi.set((s) => ({ ...s, host: hp })); }, [hp]);
  useEffect(() => { if (fp) eaUi.set((s) => ({ ...s, finding: fp })); }, [fp]);
  return (
    <div className="page ea" style={wide ? { maxWidth: 1800 } : undefined}>
      <ModeBar />
      {children}
      <HostDrawer />
      <FindingDrawer />
      <AssetLayer />
    </div>
  );
}
