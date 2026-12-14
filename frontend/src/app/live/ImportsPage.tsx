/**
 * /vulnerabilities/imports — upload a scanner export (Tenable / Nessus CSV, Excel or .nessus,
 * CrowdStrike Spotlight…) or an asset inventory for a line of business, check its columns, and
 * follow the import job (the shared ImportPanel). The history shows every import with its status;
 * a failed one shows its reason in the row. Live mode only.
 */
import { useMemo } from "react";
import { Link } from "react-router-dom";
import { PageHeader, Card, DataTable, EmptyState, Badge, type Column } from "../ui/kit";
import { ago } from "../data/core";
import { Icon } from "../ui/icons";
import { liveDataSlice, isLive, loadScans } from "./sync";
import { reloadVulnData } from "./writes";
import { useLiveSession } from "./ui";
import { ImportPanel } from "./ImportPanel";
import * as api from "./api";
import type { ScanImport } from "../../api/client";

const tone = (s: string) => (/fail|error|interrupt/i.test(s) ? "crit" : /cancel/i.test(s) ? "medium" : /complete|done|processed|success/i.test(s) ? "low" : "info");
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const FAILED = /fail|error|interrupt|cancel/i;

/** The status cell: the status, and for a failed import its reason as text (not only a tooltip). */
export function ScanStatusCell({ s }: { s: ScanImport }) {
  const failed = FAILED.test(s.status);
  return (
    <div className="col" style={{ gap: 3, maxWidth: 360 }}>
      <span><Badge tone={tone(s.status)}>{failed && /fail/i.test(s.status) ? "Failed" : s.status}</Badge></span>
      {s.error_message && <span className={failed ? "small" : "xs muted"} style={{ color: failed ? "var(--crit)" : undefined, whiteSpace: "normal" }}>{s.error_message}</span>}
    </div>
  );
}

export function ImportsPage() {
  const scans = liveDataSlice.useSelect((d) => d.scans);
  const lobs = liveDataSlice.useSelect((d) => d.apiLobs) ?? [];
  const session = useLiveSession();
  const role = session?.user?.role;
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
  const remove = async (s: ScanImport) => {
    if (!window.confirm(`Delete the import ${s.filename} and the findings it brought in?`)) return;
    try { await api.scans.remove(s.id); await loadScans(); void reloadVulnData(); } catch (e) { window.alert(`Could not delete ${s.filename}: ${msg(e)}`); }
  };
  const cols: Column<ScanImport>[] = [
    { key: "file", header: "File", render: (s) => <span className="mono small">{s.filename}</span>, sort: (s) => s.filename },
    { key: "lob", header: "Line of business", render: (s) => (s.lob_id ? lobName.get(s.lob_id) ?? "—" : "—") },
    { key: "fmt", header: "Format", render: (s) => s.file_format },
    { key: "status", header: "Status", render: (s) => <ScanStatusCell s={s} />, sort: (s) => s.status },
    { key: "findings", header: "Findings", align: "right", render: (s) => s.finding_count.toLocaleString(), sort: (s) => s.finding_count },
    { key: "groups", header: "Unique / prioritized", align: "right", render: (s) => (s.groups_total === null ? "—" : `${s.groups_total} / ${s.groups_prioritized ?? 0}`) },
    { key: "at", header: "Uploaded", render: (s) => ago(s.uploaded_at), sort: (s) => s.uploaded_at },
    ...(role === "admin" ? [{ key: "del", header: "", width: 40, render: (s: ScanImport) => <button className="icon-btn" aria-label={`Delete ${s.filename}`} title="Delete this import" onClick={(e) => { e.stopPropagation(); void remove(s); }}><Icon name="trash" size={15} /></button> }] : []),
  ];
  return (
    <div className="page">
      <PageHeader title="Scan imports" back={{ label: "Vulnerabilities", to: "/vulnerabilities" }} />
      <ImportPanel />
      <Card title="Import history" style={{ marginTop: 16 }}>
        <DataTable rows={scans ?? []} columns={cols} rowKey={(s) => s.id} initialSort={{ key: "at", dir: "desc" }}
          empty={<EmptyState icon="upload" title="No scans imported yet" body={canWrite ? "Upload a scanner export above." : "An analyst or admin uploads scans."} />} />
      </Card>
    </div>
  );
}
