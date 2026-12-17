/**
 * The LOB workspace's "Imports & mapping" tab in live mode: the shared upload panel fixed to the
 * line of business, the history of its scan and inventory imports from the backend (a failed one
 * shows its reason in the row), and the inventory mapping screen - the seven template fields, each
 * taking a column of the file, with the file's first rows - which re-applies the mapping to an
 * inventory already uploaded.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { DataTable, EmptyState, Badge, Progress, type Column } from "../ui/kit";
import { Icon } from "../ui/icons";
import { ago, fmtDate } from "../data/core";
import { FieldMapper, FilePreview, INVENTORY_TEMPLATE, guessInventory, inventoryRequirements, type FieldMapping } from "../components/FieldMapper";
import { ImportPanel, JobCard } from "./ImportPanel";
import { ScanStatusCell } from "./ImportsPage";
import { liveDataSlice, liveStatusSlice, loadScans } from "./sync";
import { importJobsSlice, trackInventory, stageLabel, hasPercent, overallPct } from "./imports";
import { useLiveSession } from "./ui";
import * as api from "./api";
import type { ScanImport } from "../../api/client";

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const INV_LABEL: Record<string, string> = { awaiting_mapping: "Awaiting mapping", queued: "Waiting", matching: "Applying", complete: "Applied", failed: "Failed" };

function InventoryStatus({ item }: { item: api.InventoryImportRecord }) {
  const job = importJobsSlice.useSelect((jobs) => jobs.find((j) => j.kind === "inventory" && j.id === item.id));
  const active = job?.phase === "processing";
  if (!active && !/^(queued|matching)$/.test(item.status)) {
    return <Badge tone={item.status === "complete" ? "low" : item.status === "failed" ? "crit" : "high"}>
      {INV_LABEL[item.status] ?? item.status}
    </Badge>;
  }
  const label = active ? stageLabel(job) : INV_LABEL[item.status];
  const pct = active ? (hasPercent(job) ? overallPct(job) : null) : item.progress?.percent;
  const rows = active ? job.rows : item.progress?.rows;
  const total = active ? job.rowsTotal : item.row_count;
  return <div className="col" style={{ minWidth: 155, gap: 4 }}>
    <span className="small">{label}{pct != null && pct > 0 ? ` · ${Math.min(99, Math.round(pct))}%` : ""}</span>
    <Progress value={pct ?? 0} indeterminate={!pct} label={`${item.filename} · ${label}`} />
    {rows != null && !!total && <span className="xs muted">{rows.toLocaleString()} of {total.toLocaleString()} rows</span>}
  </div>;
}

/** This LOB's inventory imports, re-read when an inventory job of the LOB ends. */
function useInventories(lobId: string) {
  const [list, setList] = useState<api.InventoryImportRecord[] | null>(null);
  const [err, setErr] = useState("");
  const reload = useCallback(() => { api.inventory.list(lobId).then((l) => { setList(l); setErr(""); }, (e) => setErr(errText(e))); }, [lobId]);
  const ended = importJobsSlice.useSelect((l) => l.filter((j) => j.lobId === lobId && j.kind === "inventory" && (j.phase === "done" || j.phase === "failed" || j.phase === "processing")).map((j) => `${j.key}:${j.phase}`).join(","));
  useEffect(() => { reload(); }, [reload, ended]);
  useEffect(() => {
    for (const item of list ?? []) {
      if (/^(queued|matching)$/.test(item.status) && !importJobsSlice.get().some((j) => j.id === item.id)) {
        trackInventory(item);
      }
    }
  }, [list]);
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
        <InventoryStatus item={x} />
        {x.error_message && <span className="small" style={{ color: x.status === "failed" ? "var(--crit)" : "var(--ink-3)", whiteSpace: "normal" }}>{x.error_message}</span>}
      </div>) },
    { key: "rows", header: "Rows", align: "right", sort: (x) => x.row_count, render: (x) => <span className="mono small">{x.row_count.toLocaleString()}</span> },
    { key: "distinct", header: "Distinct assets", align: "right", sort: (x) => x.progress?.distinct_assets ?? -1,
      render: (x) => <span className="mono small">{x.progress?.distinct_assets?.toLocaleString() ?? "—"}</span> },
    { key: "matched", header: "Scan match / no match", align: "right", sort: (x) => x.matched_count, render: (x) => <span className="mono small">{x.status === "complete" ? `${x.matched_count} / ${x.unmatched_count}` : "—"}</span> },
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

/** The stored mapping of an inventory as {template field: column}; an older per-column one is translated. */
function templateOf(rec: api.InventoryImportRecord): FieldMapping {
  const cm = rec.column_mapping ?? {};
  if (cm.fields) return Object.fromEntries(Object.entries(cm.fields).filter(([, c]) => c && rec.detected_columns.includes(c)));
  const out: FieldMapping = guessInventory(rec.detected_columns);
  if (cm.host_id_column) out[cm.host_id_field === "ip" ? "ip" : "node_name"] = cm.host_id_column;
  const from: Record<string, string> = { node_type: "node_type", oem: "oem", hardware_make_oem: "oem", support_org: "msp", msp: "msp" };
  for (const [f, c] of Object.entries(cm.field_map ?? {})) if (from[f] && c) out[from[f]!] = c;
  return out;
}

/** Re-map the columns of an inventory already uploaded and apply it. */
export function LiveLobMapping({ lobId, lobName, initialId }: { lobId: string; lobName: string; initialId?: string }) {
  const inv = useInventories(lobId);
  const [id, setId] = useState(initialId ?? "");
  const [rec, setRec] = useState<api.InventoryImportRecord | null>(null);
  const [mapping, setMapping] = useState<FieldMapping>({});
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [fileBusy, setFileBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [transfer, setTransfer] = useState<number | null>(null);
  const current = importJobsSlice.useSelect((jobs) => jobs.find((j) => j.kind === "inventory" && j.id === id));
  const fileInput = useRef<HTMLInputElement | null>(null);
  const role = useLiveSession()?.user?.role;
  const canWrite = role === "admin" || role === "analyst";

  useEffect(() => { if (!id && inv.list?.length) setId(inv.list[0]!.id); }, [inv.list, id]);
  useEffect(() => {
    if (!id) return;
    let off = false;
    setRec(null); setErr(""); setMsg("");
    api.inventory.get(id).then((r) => { if (off) return; setRec(r); setMapping(templateOf(r)); }, (e) => { if (!off) setErr(errText(e)); });
    return () => { off = true; };
  }, [id]);

  useEffect(() => {
    if (!id || !current || !/^(queued|matching)$/.test(rec?.status ?? "") ||
        (current.phase !== "done" && current.phase !== "failed")) return;
    let off = false;
    api.inventory.get(id, false).then((r) => {
      if (off) return;
      setMsg("");
      setRec((old) => old && { ...old, status: r.status, error_message: r.error_message,
        progress: r.progress, matched_count: r.matched_count, unmatched_count: r.unmatched_count, row_count: r.row_count });
    }, (e) => { if (!off) setErr(errText(e)); });
    return () => { off = true; };
  }, [id, current?.phase, rec?.status]);

  const columns = rec?.detected_columns ?? [];
  const rows = useMemo(() => (rec?.sample_rows ?? []).slice(0, 5).map((r) => columns.map((c) => String(r[c] ?? ""))), [rec, columns]);
  const req = inventoryRequirements(mapping);
  const apply = async () => {
    if (!rec || !req.every((r) => r.met)) return;
    setBusy(true); setErr(""); setMsg("");
    try {
      const fields = Object.fromEntries(Object.entries(mapping).filter(([, c]) => c));
      const r = await api.inventory.applyMapping(rec.id, { fields, sheet: rec.column_mapping?.sheet, header_row: rec.column_mapping?.header_row });
      trackInventory(r);
      setRec((x) => (x ? { ...x, status: r.status, column_mapping: r.column_mapping } : x));
      setMsg("Applying the mapping. The assets and vulnerability groups of this line of business update when it finishes (a notification follows); scores change when prioritization runs.");
    } catch (e) {
      if (e instanceof api.LiveError && e.status === 410) setRec((x) => x && { ...x, file_missing: true });
      setErr(errText(e));
    } finally { setBusy(false); }
  };

  const selectSheet = async (sheet: string) => {
    if (!rec) return;
    setFileBusy(true); setErr(""); setMsg("");
    try {
      const next = await api.inventory.get(rec.id, true, sheet);
      setRec(next);
      setMapping({ ...guessInventory(next.detected_columns), ...templateOf(next) });
      setMsg("Review the selected sheet and apply the mapping to save it.");
    } catch (e) { setErr(errText(e)); } finally { setFileBusy(false); }
  };
  const replace = async (f: File) => {
    if (!rec) return;
    setFileBusy(true); setErr(""); setMsg("");
    try {
      setTransfer(0);
      const r = await api.inventory.replaceFile(rec.id, f, (sent, total) =>
        setTransfer(total ? Math.min(100, sent / total * 100) : 100));
      setRec(r); setMapping(templateOf(r));
      setMsg(`File sent again (${r.row_count.toLocaleString()} rows). Check the mapping, then apply it.`);
      inv.reload();
    } catch (e) { setErr(errText(e)); } finally { setFileBusy(false); setTransfer(null); if (fileInput.current) fileInput.current.value = ""; }
  };
  const lostFile = rec?.file_missing === true;

  if (inv.list && !inv.list.length) return <div className="card"><EmptyState icon="columns" title="No inventory uploads yet" body={`Upload a CSV or Excel inventory for ${lobName} on the Uploads view; its fields are mapped there, before the import. Come back here to change the mapping later.`} /></div>;
  return (
    <section className="card pad col" style={{ gap: 14 }}>
      <div className="row wrap" style={{ gap: 12 }}>
        <div className="grow" style={{ minWidth: 220 }}><h3 style={{ fontSize: 15 }}>Map inventory fields</h3><div className="muted small">Pick the column of the file for each template field. Other columns are not imported. A host needs a Node name, Domain name or IP; an IP alone matches only inside {lobName}.</div></div>
        <select className="select sm as-select" style={{ width: 300, maxWidth: "100%" }} value={id} onChange={(e) => setId(e.target.value)} aria-label="Inventory upload" disabled={fileBusy || busy}>
          {(inv.list ?? []).map((u) => <option key={u.id} value={u.id}>{u.filename} · {ago(u.uploaded_at)}</option>)}
        </select>
      </div>
      {err && <div className="imp-error" role="alert"><Icon name="alert" size={16} className="ico" /><div><b>The mapping could not be applied</b><span className="why">{err}</span></div></div>}
      {!rec && !err && <div className="imp-busy"><Progress value={0} indeterminate label="Reading the file's columns" style={{ width: 140, flex: "none" }} />Reading the file's columns…</div>}
      {rec && (
        <>
          {rec.status === "awaiting_mapping" && <div className="callout warn" style={{ padding: "10px 14px" }}><Icon name="info" size={16} style={{ marginTop: 2 }} /><div className="small grow">This file has not been mapped yet, so its {rec.row_count} rows have not updated any asset.</div></div>}
          {rec.status === "failed" && rec.error_message && <div className="imp-error"><Icon name="alert" size={16} className="ico" /><div><b>The last attempt failed</b><span className="why">{rec.error_message}</span></div></div>}
          {current?.phase === "processing" && <JobCard job={current} />}
          {transfer !== null && <div className="imp-busy">
            <Progress value={transfer} indeterminate={transfer >= 100} label="Restoring inventory" />
            {transfer >= 100 ? "Counting rows and saving the file…" : `Uploading ${Math.floor(transfer)}%`}
          </div>}
          {lostFile && <div className="callout warn" style={{ padding: "10px 14px" }}><Icon name="upload" size={16} style={{ marginTop: 2 }} /><div className="small grow">The original file and its backup are missing. Upload the same file to keep this mapping.<div style={{ marginTop: 6 }}><input ref={fileInput} type="file" accept=".csv,.xlsx,.xlsm,.tsv,.txt" style={{ display: "none" }} onChange={(e) => { const f = e.target.files?.[0]; if (f) void replace(f); }} /><button className="btn sm" disabled={!canWrite || fileBusy} onClick={() => fileInput.current?.click()}><Icon name="upload" size={14} /> {fileBusy ? "Uploading…" : "Re-upload this file"}</button></div></div></div>}
          {!!rec.sheets && rec.sheets.length > 1 && <label className="small">Worksheet{" "}
            <select className="select sm" value={rec.column_mapping?.sheet ?? ""} disabled={fileBusy || busy || /^(queued|matching)$/.test(rec.status)}
              onChange={(e) => void selectSheet(e.target.value)}>
              {rec.sheets.map((name) => <option key={name} value={name}>{name}</option>)}
            </select>{fileBusy && " Reading worksheet…"}
          </label>}
          <FieldMapper fields={INVENTORY_TEMPLATE} columns={columns} rows={rows} value={mapping} onChange={setMapping} requirements={req} disabled={!canWrite} title="Inventory template fields" />
          {rec.column_mapping?.sheet && <span className="small muted">Sheet {rec.column_mapping.sheet} · {rec.row_count.toLocaleString()} data rows</span>}
          <FilePreview columns={columns} rows={rows} fields={INVENTORY_TEMPLATE} value={mapping} headerRow={rec.column_mapping?.header_row ?? null} totalRows={rec.row_count} />
          <div className="row wrap" style={{ gap: 8 }}>
            <span className="muted small grow">{rec.status === "complete" ? `${rec.row_count.toLocaleString()} rows read${rec.progress?.distinct_assets != null ? " · " + rec.progress.distinct_assets.toLocaleString() + " distinct assets" : ""} · ${rec.matched_count.toLocaleString()} rows matched scanned hosts.` : ""}{msg && <> {msg}</>}</span>
            {canWrite && <button className="btn sm primary" disabled={lostFile || fileBusy || busy || !req.every((r) => r.met) || /^(queued|matching)$/.test(rec.status)} title={!req.every((r) => r.met) ? req[0]!.message : undefined} onClick={() => void apply()}><Icon name="check" size={14} /> {/^(queued|matching)$/.test(rec.status) ? "Applying…" : "Apply mapping"}</button>}
          </div>
        </>
      )}
    </section>
  );
}
