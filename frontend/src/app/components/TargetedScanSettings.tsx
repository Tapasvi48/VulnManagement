/**
 * Tenable integration → Settings: targeted scans. Off by default; when on, "Run Tenable scan"
 * (on a case, a vulnerability or a "New this week" item) launches the LOB's configured scan with
 * only the affected hosts as targets: Tenable.io scan id (alt_targets), Tenable.sc scan id, or a
 * Tenable.sc policy id (+ repository) for an on-demand scan. Live: GET/PUT /api/scans/targeted/settings.
 */
import { useEffect, useState } from "react";
import { lobsSlice } from "../data/core";
import { loadTargetedScanSettings, saveTargetedScanSettings, targetedScanSettingsSlice, type ScanSource, type TargetedScanSettings } from "../data/scans";
import { isLive } from "../live/writes";
import { useLiveSession } from "../live/ui";
import { Card, Field, Seg, Toggle, useToast } from "../ui/kit";
import { Icon } from "../ui/icons";

type LobRow = TargetedScanSettings["lobs"][number];
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function TargetedScanSettingsCard({ source }: { source: ScanSource }) {
  const toast = useToast();
  const live = isLive();
  const session = useLiveSession();
  const admin = !live || session?.user?.role === "admin";
  const saved = targetedScanSettingsSlice.use();
  const lobs = lobsSlice.use();
  const [draft, setDraft] = useState<TargetedScanSettings>(saved);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { if (live) loadTargetedScanSettings().then(setDraft).catch((e) => setErr(msg(e))); }, [live]);
  useEffect(() => setDraft(saved), [saved]);

  // one row per LOB, configured or not
  const rows: LobRow[] = [...draft.lobs, ...lobs.filter((l) => !draft.lobs.some((x) => x.lob.toLowerCase() === l.name.toLowerCase())).map((l) => ({ lob: l.name }))];
  const setRow = (lob: string, patch: Partial<LobRow>) => setDraft((d) => {
    const has = d.lobs.some((x) => x.lob === lob);
    return { ...d, lobs: has ? d.lobs.map((x) => (x.lob === lob ? { ...x, ...patch } : x)) : [...d.lobs, { lob, ...patch }] };
  });
  const dirty = JSON.stringify(draft) !== JSON.stringify(saved);
  const save = async () => {
    setBusy(true); setErr(null);
    try { await saveTargetedScanSettings(draft); toast("Targeted scan settings saved"); } catch (e) { setErr(msg(e)); } finally { setBusy(false); }
  };
  const io = source === "tenable_io";
  const val = (v?: string | null) => v ?? "";

  return (
    <Card pad style={{ maxWidth: 760, marginTop: 16 }}>
      <div className="col" style={{ gap: 14 }}>
        <div className="row" style={{ gap: 16, alignItems: "flex-start" }}>
          <div className="grow">
            <div className="strong row" style={{ gap: 6 }}><Icon name="target" size={15} /> Targeted scans</div>
            <div className="small muted">“Run Tenable scan” on a case or a new vulnerability rescans only the affected hosts in one line of business, with the scan set below. Results come back with the regular Tenable pull.</div>
          </div>
          <Toggle on={draft.enabled} label="Allow targeted scans" onChange={(v) => setDraft({ ...draft, enabled: v })} />
        </div>
        <div className="row wrap" style={{ gap: 16 }}>
          <Field label="Default scanner"><Seg size="sm" value={draft.default_source} onChange={(v) => setDraft({ ...draft, default_source: v })} options={[{ value: "tenable_io", label: "Tenable.io" }, { value: "tenable_sc", label: "Tenable.sc" }]} /></Field>
          <Field label="Max hosts per scan"><input className="input sm" type="number" min={1} max={10000} style={{ width: 110 }} value={draft.max_targets} onChange={(e) => setDraft({ ...draft, max_targets: Number(e.target.value) || 1 })} /></Field>
        </div>
        <table className="lv-table">
          <thead><tr><th>Line of business</th>{io ? <th>Tenable.io scan id</th> : <><th>Tenable.sc scan id</th><th>or policy id</th><th>repository id</th></>}</tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.lob}>
                <td className="strong small">{r.lob}</td>
                {io ? <td><input className="input sm mono" style={{ width: 160 }} placeholder="e.g. 311" value={val(r.tenable_io_scan_id)} onChange={(e) => setRow(r.lob, { tenable_io_scan_id: e.target.value.trim() })} /></td> : <>
                  <td><input className="input sm mono" style={{ width: 120 }} placeholder="scan id" value={val(r.tenable_sc_scan_id)} onChange={(e) => setRow(r.lob, { tenable_sc_scan_id: e.target.value.trim() })} /></td>
                  <td><input className="input sm mono" style={{ width: 120 }} placeholder="policy id" value={val(r.tenable_sc_policy_id)} onChange={(e) => setRow(r.lob, { tenable_sc_policy_id: e.target.value.trim() })} /></td>
                  <td><input className="input sm mono" style={{ width: 120 }} placeholder="repository" value={val(r.tenable_sc_repository_id)} onChange={(e) => setRow(r.lob, { tenable_sc_repository_id: e.target.value.trim() })} /></td>
                </>}
              </tr>
            ))}
          </tbody>
        </table>
        {err && <div className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> {err}</div>}
        <div className="row"><span className="faint xs">{io ? "Launched with alt_targets: the hosts' FQDN, else IP. Targets are scan addresses, never identity." : "A scan id is launched with the hosts as targets; a policy id creates an on-demand scan with ipList."}</span><div className="spacer" />
          {!admin && <span className="muted small">Only an admin can change these</span>}
          <button className="btn" disabled={!dirty || busy} onClick={() => setDraft(saved)}>Discard</button>
          <button className="btn primary" disabled={!dirty || busy || !admin} onClick={() => void save()}>{busy ? "Saving…" : "Save"}</button>
        </div>
      </div>
    </Card>
  );
}
