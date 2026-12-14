import { useEffect, useMemo, useState } from "react";
import { Callout, Modal, Seg, navigateTo, useToast } from "../ui/kit";
import { Icon } from "../ui/icons";
import { isLive, reportLiveError } from "../live/writes";
import { SCAN_SOURCE_LABEL, loadTargetedScanSettings, requestTargetedScan, scanLobs, targetedScanSettingsSlice, type ScanRequest, type ScanSource } from "../data/scans";

export interface ScanTarget extends Omit<ScanRequest, "lob" | "source"> {
  /** What is being rescanned, for the title ("CVE-2024-4577", "CASE-1001"). */
  label: string;
  /** Live: LOBs and host counts the backend reported (the demo works them out from its data). */
  lobs?: { lob: string; hosts: number; basis: "affected" | "product" }[];
}

/**
 * Ask Tenable to rescan the hosts that carry a CVE (or run the affected product) in one or more
 * lines of business. Each LOB is its own scan, with the LOB's configured Tenable scan or policy.
 */
export function TargetedScanModal({ open, onClose, target, onDone }: { open: boolean; onClose: () => void; target: ScanTarget | null; onDone?: () => void }) {
  const toast = useToast();
  const cfg = targetedScanSettingsSlice.use();
  const [source, setSource] = useState<ScanSource>(cfg.default_source);
  const [chosen, setChosen] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState<string[]>([]);
  const lobs = useMemo(() => (target ? target.lobs ?? (isLive() ? [] : scanLobs(target)) : []), [target]);
  useEffect(() => { if (open && isLive()) void loadTargetedScanSettings().catch(() => undefined); }, [open]);
  useEffect(() => { if (open) { setChosen(lobs.map((l) => l.lob).slice(0, 1)); setErrors([]); setSource(cfg.default_source); } }, [open, lobs, cfg.default_source]);
  if (!target) return null;
  const offInDemo = !cfg.enabled;

  const run = async () => {
    setBusy(true); setErrors([]);
    const errs: string[] = [];
    let ok = 0;
    for (const lob of chosen) {
      try { await requestTargetedScan({ ...target, lob, source }); ok++; } catch (e) { errs.push(`${lob}: ${e instanceof Error ? e.message : String(e)}`); }
    }
    setBusy(false);
    if (ok) { toast(`${SCAN_SOURCE_LABEL[source]} scan requested for ${ok} line${ok === 1 ? "" : "s"} of business`, "refresh"); onDone?.(); }
    if (errs.length) { setErrors(errs); if (isLive() && !ok) reportLiveError("Scan not requested", new Error(errs[0])); } else onClose();
  };

  return (
    <Modal open={open} onClose={onClose} title={`Run a Tenable scan for ${target.label}`}
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={busy || !chosen.length || offInDemo} onClick={() => void run()}>{busy ? <span className="pf-spin" /> : <Icon name="refresh" size={14} />} Request scan</button></>}>
      <div className="muted small" style={{ marginTop: -6 }}>
        Rescans only the hosts known to carry {target.cves.length ? target.cves.slice(0, 3).join(", ") : "the vulnerability"}; when none is known yet, the hosts running {target.product ?? "the affected product"}. Each line of business uses its own targeted scan.
      </div>
      {offInDemo && <Callout tone="warn" title="Targeted scans are off">An admin turns them on in <button className="link" onClick={() => { onClose(); navigateTo("/integrations/tenable-io"); }}>the Tenable integration settings</button> (Settings tab), with a scan id per line of business.</Callout>}
      <div className="field"><label>Scanner</label><Seg value={source} onChange={setSource} options={[{ value: "tenable_io", label: "Tenable.io" }, { value: "tenable_sc", label: "Tenable.sc" }]} /></div>
      <div className="field">
        <label>Lines of business</label>
        {lobs.length === 0 ? (
          isLive()
            ? <div className="col" style={{ gap: 6 }}><div className="muted small">The backend works out the hosts; type the LOB to scan.</div><input className="input sm" style={{ maxWidth: 260 }} placeholder="e.g. Core Network" value={chosen[0] ?? ""} onChange={(e) => setChosen(e.target.value.trim() ? [e.target.value] : [])} /></div>
            : <div className="muted small">No host is known to carry it or to run the product - nothing to scan yet.</div>
        ) : (
          <div className="col" style={{ gap: 6 }}>
            {lobs.map((l) => (
              <label key={l.lob} className="row small" style={{ gap: 8 }}>
                <input type="checkbox" className="checkbox" checked={chosen.includes(l.lob)} onChange={() => setChosen((c) => (c.includes(l.lob) ? c.filter((x) => x !== l.lob) : [...c, l.lob]))} />
                <span className="strong">{l.lob}</span><span className="faint">{l.hosts} host{l.hosts === 1 ? "" : "s"} · {l.basis === "affected" ? "carry it" : "run the product"}</span>
              </label>
            ))}
          </div>
        )}
      </div>
      {errors.length > 0 && <Callout tone="warn" title="Not requested">{errors.map((e) => <div key={e} className="small">{e}</div>)}</Callout>}
    </Modal>
  );
}
