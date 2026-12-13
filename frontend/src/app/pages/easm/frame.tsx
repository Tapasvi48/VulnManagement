import { useEffect, useState, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Icon } from "../../ui/icons";
import { Field, useToast } from "../../ui/kit";
import { tickDemoScans, scansSlice, type AssetType } from "../../data/easm";
import { easmConnSlice, easmSampleSlice, remoteSlice, reloadAll, checkEasm, setEasmToken, forgetRemote } from "../../live/easm";
import { agoShort, eaUi, openEntity } from "./common";
import { AssetLayer } from "./drawers";
import { EntityDrawer, FindingDrawer } from "./entity";
import { useEaMode, type EaMode } from "./store";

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
  const nav = useNavigate();
  const running = scansSlice.useSelect((l) => l.filter((s) => s.status === "running").length);
  if (mode === "connect") return null;
  if (mode === "demo") {
    return (
      <div className="ea-mode">
        <span className="ea-pill demo"><Icon name="flag" size={12} />{sample ? "Sample data" : "Demo"}</span>
        <span className="grow">{sample ? "You are looking at sample data for an example operator, for this session only. Nothing here comes from your backend." : "Sample data for an example operator. Connect your EASM server to work on real scans."}</span>
        {running > 0 && <span className="ea-pill live"><span className="ea-pulse" />{running} scan{running === 1 ? "" : "s"} running</span>}
        {sample && <button className="btn sm ghost" onClick={() => easmSampleSlice.set(false)}>Leave sample data</button>}
        <button className="btn sm" onClick={() => nav("/easm/settings?tab=server")}><Icon name="plug" size={13} />Connect server</button>
      </div>
    );
  }
  const errs = Object.entries(remote).filter(([, v]) => v.error);
  const loading = Object.values(remote).some((v) => v.loading);
  return (
    <div className={`ea-mode remote ${errs.length ? "err" : ""}`}>
      <span className={`ea-pill ${errs.length ? "bad" : "live"}`}>{errs.length ? <Icon name="alert" size={12} /> : <span className="ea-pulse" />}{errs.length ? `${errs.length} request${errs.length === 1 ? "" : "s"} failed` : "Connected"}</span>
      <span className="mono small ellipsis" style={{ maxWidth: 300 }} title={conn.baseUrl}>{conn.baseUrl}</span>
      {errs.length ? <span className="ellipsis grow small" title={errs.map(([k, v]) => `${k}: ${v.error}`).join("\n")}><b>{errs[0][0]}</b>: {errs[0][1].error}</span> : <span className="grow small">{loading ? "Loading…" : conn.lastSync ? `Synced ${agoShort(conn.lastSync)}` : "Reads data as you open each page"}</span>}
      <button className="btn sm" onClick={() => reloadAll()} disabled={loading}><Icon name="refresh" size={13} />Reload</button>
      <button className="btn sm ghost" onClick={() => nav("/easm/settings?tab=server")}>Server settings</button>
    </div>
  );
}

/** Console is live but no EASM server is configured: say so clearly and offer the two ways forward. */
export function ConnectState() {
  const toast = useToast();
  const conn = easmConnSlice.use();
  const [url, setUrl] = useState(conn.baseUrl);
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const connect = async () => {
    const u = url.trim().replace(/\/+$/, "");
    if (!/^https?:\/\/[^\s/]+/i.test(u)) { toast("Enter the server's http(s) address, e.g. https://easm.internal.example", "alert"); return; }
    setBusy(true);
    setEasmToken(token);
    forgetRemote();
    easmConnSlice.set((c) => ({ ...c, baseUrl: u }));
    const r = await checkEasm();
    setBusy(false);
    if (!r.ok) { easmConnSlice.set((c) => ({ ...c, baseUrl: "" })); toast(r.error ?? "Could not reach the server", "alert"); return; }
    toast("EASM server connected", "check");
  };
  return (
    <div className="ea-connect card">
      <div className="ea-connect-ic"><Icon name="globe" size={28} /></div>
      <div className="col" style={{ gap: 6 }}>
        <h2>Connect your EASM server</h2>
        <p className="muted">This console is connected to your vulnerability backend, but no external attack surface server is set up. The EASM area reads seeds, scans, hosts, services, findings and changes from that server's <span className="mono">/api/easm</span> routes.</p>
      </div>
      <div className="grid g2" style={{ gap: 12 }}>
        <Field label="Server URL" hint="Same origin or a reverse proxy that forwards /api/easm. The server has no CORS headers of its own."><input className="input" placeholder="https://easm.internal.example" value={url} onChange={(e) => setUrl(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void connect()} /></Field>
        <Field label="API token (optional)" hint="EASM_API_TOKEN. Kept in this tab's memory only; without it the server's sign-in cookie is used."><input className="input" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} /></Field>
      </div>
      {conn.lastCheck && !conn.lastCheck.ok && <div className="callout warn small"><Icon name="alert" size={14} /> Last attempt {agoShort(conn.lastCheck.at)}: {conn.lastCheck.detail}</div>}
      <div className="row" style={{ gap: 8 }}>
        <button className="btn primary" disabled={busy} onClick={() => void connect()}><Icon name="plug" size={14} />{busy ? "Checking…" : "Connect"}</button>
        <button className="btn" onClick={() => easmSampleSlice.set(true)}><Icon name="eye" size={14} />Explore sample data</button>
        <span className="muted small">Sample data is for this session only and never mixes with your backend's data.</span>
      </div>
    </div>
  );
}

/** Every EASM page renders inside this: mode strip, connect state, scan ticker and the shared drawers. */
export function EaFrame({ children, wide, allowConnect }: { children: ReactNode; wide?: boolean; allowConnect?: boolean }) {
  const mode = useEaMode();
  useScanTicker(mode);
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
      {mode === "connect" && !allowConnect ? <ConnectState /> : children}
      <EntityDrawer />
      <FindingDrawer />
      <AssetLayer />
    </div>
  );
}
