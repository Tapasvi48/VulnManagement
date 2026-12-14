/**
 * The LOB workspace's "Imports & mapping" tab in live mode: the shared upload panel fixed to the
 * line of business, the history of its scan and inventory imports from the backend (a failed one
 * shows its reason in the row), and the inventory mapping screen - the file's columns and first
 * rows with a dropdown per column - which re-applies the mapping to an inventory already uploaded.
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { DataTable, EmptyState, Badge, type Column } from "../ui/kit";
import { Icon } from "../ui/icons";
import { ago, fmtDate } from "../data/core";
import { ColumnMapper, inventoryRequirements } from "../components/ColumnMapper";
import { ImportPanel } from "./ImportPanel";
import { ScanStatusCell } from "./ImportsPage";
import { liveDataSlice, liveStatusSlice, loadScans } from "./sync";
import { importJobsSlice, trackInventory } from "./imports";
import { useLiveSession } from "./ui";
import * as api from "./api";
import type { ScanImport } from "../../api/client";

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const INV_LABEL: Record<string, string> = { awaiting_mapping: "Awaiting mapping", matching: "Applying", complete: "Applied", failed: "Failed" };

/** This LOB's inventory imports, re-read when an inventory job of the LOB ends. */
function useInventories(lobId: string) {
  const [list, setList] = useState<api.InventoryImportRecord[] | null>(null);
  const [err, setErr] = useState("");
  const reload = useCallback(() => { api.inventory.list(lobId).then((l) => { setList(l); setErr(""); }, (e) => setErr(errText(e))); }, [lobId]);
  const ended = importJobsSlice.useSelect((l) => l.filter((j) => j.lobId === lobId && j.kind === "inventory" && (j.phase === "done" || j.phase === "failed" || j.phase === "processing")).map((j) => `${j.key}:${j.phase}`).join(","));
  useEffect(() => { reload(); }, [reload, ended]);
  return { list, err, reload };
}

export function LiveLobUploads({ lobId, lobName, onMap }: { lobId: string; lobName: string; onMap: (id: string) => void }) {
  const data = liveDataSlice.use();
  const status = liveStatusSlice.use().scans;
  useEffect(() => { if (!data.scans && status?.state !== "loading") void loadScans(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const scans = (data.scans ?? []).filter((x) => x.lob_id === lobId);
  const inv = useInventories(lobId);
  const role = useLiveSession()?.user?.role;
  const remove = async (r: api.InventoryImportRecord) => {
    if (!window.confirm(`Delete the inventory ${r.filename}? Its rows stop enriching this line of business's assets.`)) return;
    try { await api.inventory.remove(r.id); inv.reload(); } catch (e) { window.alert(`Could not delete ${r.filename}: ${errText(e)}`); }
  };

  const scanCols: Column<ScanImport>[] = [
    { key: "file", header: "Scan file", sort: (x) => x.filename, render: (x) => <div style={{ maxWidth: 320 }}><div className="strong small ellipsis" title={x.filename}>{x.filename}</div><div className="faint xs">{x.file_format}</div></div> },
    { key: "status", header: "Status", sort: (x) => x.status, render: (x) => <ScanStatusCell s={x} /> },
    { key: "findings", header: "Findings", align: "right", sort: (x) => x.finding_count, render: (x) => <span className="mono small">{x.finding_count.toLocaleString()}</span> },
    { key: "groups", header: "Unique / prioritized", align: "right", sort: (x) => x.groups_total ?? 0, render: (x) => <span className="mono small">{x.groups_total === null ? "—" : `${x.groups_total} / ${x.groups_prioritized ?? 0}`}</span> },
    { key: "at", header: "Uploaded", sort: (x) => x.uploaded_at, render: (x) => <span className="muted small as-nowrap" title={fmtDate(x.uploaded_at)}>{ago(x.uploaded_at)}</span> },
  ];
  const invCols: Column<api.InventoryImportRecord>[] = [
    { key: "file", header: "Inventory file", sort: (x) => x.filename, render: (x) => <div style={{ maxWidth: 320 }}><div className="strong small ellipsis" title={x.filename}>{x.filename}</div><div className="faint xs">{x.file_format} · {x.detected_columns.length} columns</div></div> },
    { key: "status", header: "Status", sort: (x) => x.status, render: (x) => (
      <div className="col" style={{ gap: 3, maxWidth: 360 }}>
        <span><Badge tone={x.status === "complete" ? "low" : x.status === "failed" ? "crit" : x.status === "awaiting_mapping" ? "high" : "info"}>{INV_LABEL[x.status] ?? x.status}</Badge></span>
        {x.error_message && <span className="small" style={{ color: x.status === "failed" ? "var(--crit)" : "var(--ink-3)", whiteSpace: "normal" }}>{x.error_message}</span>}
      </div>) },
    { key: "rows", header: "Rows", align: "right", sort: (x) => x.row_count, render: (x) => <span className="mono small">{x.row_count.toLocaleString()}</span> },
    { key: "matched", header: "Matched / not scanned", align: "right", sort: (x) => x.matched_count, render: (x) => <span className="mono small">{x.status === "complete" ? `${x.matched_count} / ${x.unmatched_count}` : "—"}</span> },
    { key: "at", header: "Uploaded", sort: (x) => x.uploaded_at, render: (x) => <span className="muted small as-nowrap" title={fmtDate(x.uploaded_at)}>{ago(x.uploaded_at)}</span> },
    { key: "act", header: "", render: (x) => <span className="row" style={{ gap: 2, justifyContent: "flex-end" }} onClick={(e) => e.stopPropagation()}>
      <button className="icon-btn sm" title={x.status === "awaiting_mapping" ? "Map columns" : "Edit mapping"} aria-label={`Map columns of ${x.filename}`} onClick={() => onMap(x.id)}><Icon name="columns" size={15} /></button>
      {(role === "admin" || role === "analyst") && <button className="icon-btn sm" title="Delete inventory" aria-label={`Delete ${x.filename}`} onClick={() => void remove(x)}><Icon name="trash" size={15} /></button>}
    </span> },
  ];
  return (
    <>
      <ImportPanel lobId={lobId} title={`Upload to ${lobName}`} sub="Scan exports (Tenable / Nessus CSV, Excel, .nessus) or an asset inventory (CSV / Excel). Check every column's mapping on the first rows before importing." />
      <div className="as-tblcard">
        <DataTable rows={scans} columns={scanCols} rowKey={(x) => x.id} pageSize={10} initialSort={{ key: "at", dir: "desc" }}
          toolbar={<><span className="strong">Scan imports</span><span className="chip-count">{scans.length}</span><span className="spacer" /><button className="btn sm ghost" onClick={() => void loadScans()} disabled={status?.state === "loading"}><Icon name="refresh" size={14} /> Refresh</button></>}
          empty={<EmptyState icon="upload" title="No scans imported for this line of business" body="Upload a scan export above. Its vulnerabilities show at once, with or without an inventory." />} />
      </div>
      <div className="as-tblcard">
        <DataTable rows={inv.list ?? []} columns={invCols} rowKey={(x) => x.id} pageSize={10} initialSort={{ key: "at", dir: "desc" }} onRowClick={(x) => onMap(x.id)}
          toolbar={<><span className="strong">Inventory imports</span><span className="chip-count">{inv.list?.length ?? 0}</span><span className="spacer" /><button className="btn sm ghost" onClick={inv.reload}><Icon name="refresh" size={14} /> Refresh</button></>}
          empty={inv.err ? <EmptyState icon="alert" title="Could not load the inventories" body={inv.err} /> : <EmptyState icon="columns" title="No inventory uploaded" body="An inventory is optional: scanned hosts are listed without one. Upload one to add node type, owner and criticality." />} />
      </div>
    </>
  );
}

/** Re-map the columns of an inventory already uploaded and apply it. */
export function LiveLobMapping({ lobId, lobName, initialId }: { lobId: string; lobName: string; initialId?: string }) {
  const inv = useInventories(lobId);
  const [id, setId] = useState(initialId ?? "");
  const [rec, setRec] = useState<api.InventoryImportRecord | null>(null);
  const [fields, setFields] = useState<api.ImportField[]>(api.INVENTORY_HOST_TARGETS);
  const [mapping, setMapping] = useState<Record<string, string>>({});
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const role = useLiveSession()?.user?.role;
  const canWrite = role === "admin" || role === "analyst";

  useEffect(() => { if (!id && inv.list?.length) setId(inv.list[0]!.id); }, [inv.list, id]);
  useEffect(() => { api.inventory.fields().then(setFields, () => undefined); }, []);
  useEffect(() => {
    if (!id) return;
    let off = false;
    setRec(null); setErr(""); setMsg("");
    api.inventory.get(id).then((r) => { if (off) return; setRec(r); setMapping(api.byColumn(r.column_mapping)); }, (e) => { if (!off) setErr(errText(e)); });
    return () => { off = true; };
  }, [id]);

  const columns = rec?.detected_columns ?? [];
  const rows = useMemo(() => (rec?.sample_rows ?? []).slice(0, 5).map((r) => columns.map((c) => String(r[c] ?? ""))), [rec, columns]);
  const req = inventoryRequirements(mapping);
  const apply = async () => {
    const body = api.toColumnMapping(mapping);
    if (!body || !rec) return;
    setBusy(true); setErr(""); setMsg("");
    try {
      const r = await api.inventory.applyMapping(rec.id, body);
      trackInventory(r);
      setRec((x) => (x ? { ...x, status: r.status, column_mapping: r.column_mapping } : x));
      setMsg("Applying the mapping. The assets, vulnerabilities and scores of this line of business update when it finishes; a notification follows.");
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };

  if (inv.list && !inv.list.length) return <div className="card"><EmptyState icon="columns" title="No inventory uploads yet" body={`Upload a CSV or Excel inventory for ${lobName} on the Uploads view; its columns are mapped there, before the import. Come back here to change the mapping later.`} /></div>;
  return (
    <section className="card pad col" style={{ gap: 14 }}>
      <div className="row wrap" style={{ gap: 12 }}>
        <div className="grow"><h3 style={{ fontSize: 15 }}>Map inventory columns</h3><div className="muted small">Pick what every column of the file is: one host identifier (hostname, IP or NetBIOS; an IP matches only inside {lobName}), asset properties, or Ignore.</div></div>
        <select className="select sm as-select" style={{ width: 300, maxWidth: "100%" }} value={id} onChange={(e) => setId(e.target.value)} aria-label="Inventory upload">
          {(inv.list ?? []).map((u) => <option key={u.id} value={u.id}>{u.filename} · {ago(u.uploaded_at)}</option>)}
        </select>
      </div>
      {err && <div className="lv-status error" role="alert"><Icon name="alert" size={15} className="lv-status-ico" /><span className="lv-status-msg">{err}</span></div>}
      {!rec && !err && <div className="lv-status"><span className="lv-spin" /><span className="lv-status-msg">Reading the file's columns…</span></div>}
      {rec && (
        <>
          {rec.status === "awaiting_mapping" && <div className="callout warn" style={{ padding: "10px 14px" }}><Icon name="info" size={16} style={{ marginTop: 2 }} /><div className="small grow">This file has not been mapped yet, so its {rec.row_count} rows have not updated any asset.</div></div>}
          {rec.status === "failed" && rec.error_message && <div className="lv-status error"><span className="lv-status-msg"><b>The last attempt failed.</b> {rec.error_message}</span></div>}
          <ColumnMapper columns={columns} rows={rows} targets={fields.map((f) => ({ key: f.key, label: f.label, group: f.group, required: f.required }))} value={mapping} onChange={setMapping}
            headerRow={rec.column_mapping?.header_row ?? null} totalRows={rec.row_count} requirements={req} disabled={!canWrite} />
          <div className="row wrap" style={{ gap: 8 }}>
            <span className="muted small grow">{rec.status === "complete" ? `Last applied: ${rec.matched_count} matched scanned hosts, ${rec.unmatched_count} not scanned yet.` : ""}{msg && <> {msg}</>}</span>
            {canWrite && <button className="btn sm primary" disabled={busy || !req.every((r) => r.met) || rec.status === "matching"} onClick={() => void apply()}><Icon name="check" size={14} /> {rec.status === "matching" ? "Applying…" : "Apply mapping"}</button>}
          </div>
        </>
      )}
    </section>
  );
}
