/**
 * /vulnerabilities/imports — upload a scanner export (Tenable / Nessus CSV or .nessus, CrowdStrike
 * Spotlight…) for a line of business and follow the import job. Live mode only: in the demo the
 * page explains that imports need the backend.
 */
import { useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { PageHeader, Card, DataTable, EmptyState, Badge, type Column } from "../ui/kit";
import { ago } from "../data/core";
import { Icon } from "../ui/icons";
import { liveDataSlice, isLive, loadScans } from "./sync";
import { liveUploadScan, pollScan, reloadVulnData } from "./writes";
import { useLiveSession } from "./ui";
import * as api from "./api";
import type { ScanImport } from "../../api/client";

const tone = (s: string) => (/fail|error/i.test(s) ? "crit" : /complete|done|processed|success/i.test(s) ? "low" : "info");
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function ImportsPage() {
  const scans = liveDataSlice.useSelect((d) => d.scans);
  const lobs = liveDataSlice.useSelect((d) => d.apiLobs) ?? [];
  const session = useLiveSession();
  const role = session?.user?.role;
  const [lobId, setLobId] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [job, setJob] = useState<ScanImport | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const lobName = useMemo(() => new Map(lobs.map((l) => [l.id, l.name])), [lobs]);

  if (!isLive()) {
    return (
      <div className="page">
        <PageHeader title="Scan imports" back={{ label: "Vulnerabilities", to: "/vulnerabilities" }} />
        <Card pad><EmptyState icon="upload" title="Scan imports need the backend" body={<>Connect the console to the TelecomSec backend under <Link className="link" to="/integrations">Integrations → Backend connection</Link> to upload Tenable, Nessus or CrowdStrike exports.</>} /></Card>
      </div>
    );
  }
  const canWrite = role === "admin" || role === "analyst";
  const upload = async () => {
    if (!file || !lobId) return;
    setBusy(true); setError(""); setJob(null);
    try {
      const s = await liveUploadScan(file, lobId);
      setJob(s);
      setFile(null); if (input.current) input.current.value = "";
      const done = await pollScan(s.id, setJob);
      if (done && /fail|error/i.test(done.status)) setError(done.error_message || `The import ended with status ${done.status}`);
    } catch (e) { setError(msg(e)); } finally { setBusy(false); }
  };
  const remove = async (s: ScanImport) => {
    if (!window.confirm(`Delete the import ${s.filename} and the findings it brought in?`)) return;
    try { await api.scans.remove(s.id); await loadScans(); void reloadVulnData(); } catch (e) { setError(msg(e)); }
  };
  const cols: Column<ScanImport>[] = [
    { key: "file", header: "File", render: (s) => <span className="mono small">{s.filename}</span>, sort: (s) => s.filename },
    { key: "lob", header: "Line of business", render: (s) => (s.lob_id ? lobName.get(s.lob_id) ?? "—" : "—") },
    { key: "fmt", header: "Format", render: (s) => s.file_format },
    { key: "status", header: "Status", render: (s) => <span title={s.error_message ?? undefined}><Badge tone={tone(s.status)}>{s.status}</Badge></span>, sort: (s) => s.status },
    { key: "findings", header: "Findings", align: "right", render: (s) => s.finding_count.toLocaleString(), sort: (s) => s.finding_count },
    { key: "groups", header: "Unique / prioritized", align: "right", render: (s) => (s.groups_total === null ? "—" : `${s.groups_total} / ${s.groups_prioritized ?? 0}`) },
    { key: "at", header: "Uploaded", render: (s) => ago(s.uploaded_at), sort: (s) => s.uploaded_at },
    ...(role === "admin" ? [{ key: "del", header: "", width: 40, render: (s: ScanImport) => <button className="icon-btn" aria-label={`Delete ${s.filename}`} title="Delete this import" onClick={(e) => { e.stopPropagation(); void remove(s); }}><Icon name="trash" size={15} /></button> }] : []),
  ];
  return (
    <div className="page">
      <PageHeader title="Scan imports" back={{ label: "Vulnerabilities", to: "/vulnerabilities" }} />
      {canWrite && (
        <Card pad title="Upload a scan" sub="Tenable.sc / Nessus CSV or .nessus, CrowdStrike Spotlight export. Findings are deduplicated into unique vulnerabilities and re-scored.">
          <div className="lv-drop">
            <div className="field" style={{ minWidth: 220 }}>
              <label htmlFor="imp-lob">Line of business</label>
              <select id="imp-lob" className="select" value={lobId} onChange={(e) => setLobId(e.target.value)}>
                <option value="">Select…</option>
                {lobs.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
              </select>
            </div>
            <div className="field grow">
              <label htmlFor="imp-file">Scan file</label>
              <input id="imp-file" ref={input} className="input" type="file" accept=".csv,.nessus,.xml,.json,.zip" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </div>
            <button className="btn primary" disabled={!file || !lobId || busy} onClick={() => void upload()}><Icon name="upload" size={14} /> {busy ? "Importing…" : "Upload"}</button>
          </div>
          {job && <div className="lv-status" style={{ marginTop: 10 }}>{busy && <span className="lv-spin" />}<span className="lv-status-msg"><b>{job.filename}</b>: {job.status}{job.finding_count ? ` · ${job.finding_count} findings` : ""}{job.groups_total !== null ? ` · ${job.groups_total} unique, ${job.groups_prioritized ?? 0} prioritized` : ""}</span></div>}
          {error && <div className="lv-status error" role="alert" style={{ marginTop: 10 }}><span className="lv-status-msg"><b>Import failed.</b> {error}</span></div>}
        </Card>
      )}
      <Card title="Import history" style={{ marginTop: 16 }}>
        <DataTable rows={scans ?? []} columns={cols} rowKey={(s) => s.id} initialSort={{ key: "at", dir: "desc" }}
          empty={<EmptyState icon="upload" title="No scans imported yet" body={canWrite ? "Upload a scanner export above." : "An analyst or admin uploads scans."} />} />
      </Card>
    </div>
  );
}
