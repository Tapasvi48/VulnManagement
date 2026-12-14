/**
 * The one upload flow of live mode, used by /vulnerabilities/imports, the LOB workspace's
 * "Imports & mapping" tab and /inventory/uploads: pick the line of business, the file and what it
 * is (scan or inventory, detected from its headers), look at its headers and first 5 rows, set
 * what every column is, then import - with the upload's real progress from the first byte and the
 * backend job's stages after it. Errors (a file that cannot be read, a missing column, rows that
 * could not be imported) show here as the backend words them.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { Card, Seg, Progress, Badge, cx } from "../ui/kit";
import { Icon } from "../ui/icons";
import { ColumnMapper, scanRequirements, inventoryRequirements, type MapTarget } from "../components/ColumnMapper";
import { liveDataSlice } from "./sync";
import { useLiveSession } from "./ui";
import * as api from "./api";
import { importJobsSlice, startScanImport, startInventoryImport, clearFinished, stageIndex, overallPct, SCAN_STAGES, INVENTORY_STAGES, type ImportJob } from "./imports";

type Kind = "auto" | "scan" | "inventory";
const TABULAR = /\.(csv|tsv|txt|xlsx|xlsm|xls)$/i;
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const fmtBytes = (n: number) => (n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} B`);

export function ImportPanel({ lobId: fixedLob, defaultKind = "auto", title = "Upload a scan or inventory", sub }: {
  lobId?: string; defaultKind?: Kind; title?: string; sub?: string;
}) {
  const lobs = liveDataSlice.useSelect((d) => d.apiLobs) ?? [];
  const role = useLiveSession()?.user?.role;
  const canWrite = role === "admin" || role === "analyst";
  const [lob, setLob] = useState(fixedLob ?? "");
  const [kind, setKind] = useState<Kind>(defaultKind);
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<api.ImportPreview | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [error, setError] = useState("");
  const [mapping, setMapping] = useState<Record<string, string>>({});
  const [sheet, setSheet] = useState<string | null>(null);
  const [headerRow, setHeaderRow] = useState<number | null>(null);
  const [profiles, setProfiles] = useState<Record<string, api.ImportProfile>>({});
  const [profileName, setProfileName] = useState("");
  const [savedMsg, setSavedMsg] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [lastKey, setLastKey] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const reqSeq = useRef(0);
  useEffect(() => { if (fixedLob) setLob(fixedLob); }, [fixedLob]);

  const tabular = !!file && TABULAR.test(file.name);
  const effKind: "scan" | "inventory" = kind === "auto" ? (preview?.kind_guess ?? "scan") : kind;
  const side = preview ? (effKind === "scan" ? preview.scan : preview.inventory) : null;
  const targets: MapTarget[] = useMemo(() => (side?.fields ?? []).map((f) => ({ key: f.key, label: f.label, group: f.group, required: f.required })), [side]);
  const requirements = effKind === "scan" ? scanRequirements(mapping) : inventoryRequirements(mapping);

  /** Read the file's header and first rows (again, after a sheet / header-row change). */
  const runPreview = async (f: File, o: { sheet?: string | null; headerRow?: number | null; kind?: Kind } = {}): Promise<api.ImportPreview | null> => {
    const my = ++reqSeq.current;
    setPreviewing(true); setError("");
    try {
      const p = await api.imports.preview(f, { kind: o.kind ?? kind, sheet: o.sheet ?? undefined, headerRow: o.headerRow ?? undefined });
      if (my !== reqSeq.current) return null;
      setPreview(p);
      setSheet(p.sheet); setHeaderRow(p.header_row);
      const k = (o.kind ?? kind) === "auto" ? p.kind_guess : (o.kind ?? kind) as "scan" | "inventory";
      setMapping({ ...((k === "scan" ? p.scan : p.inventory)?.mapping ?? {}) });
      return p;
    } catch (e) {
      if (my === reqSeq.current) { setPreview(null); setError(errText(e)); }
      return null;
    } finally { if (my === reqSeq.current) setPreviewing(false); }
  };

  const pick = (f: File | null) => {
    setFile(f); setPreview(null); setError(""); setMapping({}); setSheet(null); setHeaderRow(null); setSavedMsg("");
    if (f && TABULAR.test(f.name)) void runPreview(f, { sheet: null, headerRow: null });
  };
  const changeKind = (k: Kind) => {
    setKind(k); setSavedMsg("");
    if (!preview) return;
    const eff = k === "auto" ? preview.kind_guess : k;
    setMapping({ ...((eff === "scan" ? preview.scan : preview.inventory)?.mapping ?? {}) });
  };

  // Saved mappings of the kind in use.
  useEffect(() => {
    if (!canWrite) return;
    let off = false;
    api.imports.profiles(effKind).then((r) => { if (!off) setProfiles(r.profiles ?? {}); }).catch(() => { if (!off) setProfiles({}); });
    return () => { off = true; };
  }, [effKind, canWrite]);

  const applyProfile = async (name: string) => {
    const p = profiles[name];
    if (!p || !preview || !file) return;
    setProfileName(name);
    // A profile saved on another sheet or header row: read the file there first.
    const other = (p.sheet && p.sheet !== sheet) || (p.header_row && p.header_row !== headerRow);
    const pv = other ? await runPreview(file, { sheet: p.sheet ?? sheet, headerRow: p.header_row ?? headerRow }) : preview;
    if (!pv) return;
    const cols = new Set(pv.columns);
    const next: Record<string, string> = {};
    for (const [c, k] of Object.entries(p.mapping)) if (cols.has(c)) next[c] = k;
    setMapping(next);
    const missing = Object.keys(p.mapping).filter((c) => !cols.has(c));
    setSavedMsg(missing.length ? `Applied "${name}". Not in this file: ${missing.join(", ")}.` : `Applied "${name}".`);
  };
  const saveProfile = async () => {
    const name = profileName.trim();
    if (!name) return;
    const m = Object.fromEntries(Object.entries(mapping).filter(([, v]) => v));
    try {
      await api.imports.saveProfile(effKind, name, { mapping: m, sheet: sheet ?? undefined, header_row: headerRow ?? undefined });
      setProfiles((p) => ({ ...p, [name]: { mapping: m, sheet: sheet ?? undefined, header_row: headerRow ?? undefined } }));
      setSavedMsg(`Saved the mapping as "${name}".`);
    } catch (e) { setSavedMsg(`Could not save the mapping: ${errText(e)}`); }
  };

  const nessus = !!file && !tabular;
  const ready = !!file && !!lob && !submitting && !previewing && (nessus ? effKind === "scan" : !!preview && requirements.every((r) => r.met));
  const submit = async () => {
    if (!file || !lob) return;
    setSubmitting(true); setError("");
    const m = Object.fromEntries(Object.entries(mapping).filter(([, v]) => v));
    const opts: api.ImportOptions = tabular ? { mapping: m, sheet, headerRow } : {};
    const job = effKind === "inventory" ? await startInventoryImport(file, lob, opts) : await startScanImport(file, lob, opts);
    setLastKey(job.key);
    setSubmitting(false);
    if (job.phase !== "failed") { setFile(null); setPreview(null); setMapping({}); if (input.current) input.current.value = ""; }
  };

  const jobs = importJobsSlice.useSelect((l) => l);
  const shown = jobs.filter((j) => (fixedLob ? j.lobId === fixedLob : true)).slice(0, 6);
  const lobName = new Map(lobs.map((l) => [l.id, l.name]));

  return (
    <Card pad title={title} sub={sub ?? "Tenable / Nessus CSV, Excel (.xlsx) or .nessus scans, and asset inventories (CSV / Excel). Check the columns before importing; progress shows from the first byte."}>
      {!canWrite ? (
        <div className="muted small">An analyst or admin uploads scans and inventories.</div>
      ) : (
        <div className="col" style={{ gap: 12 }}>
          <div className="row wrap" style={{ gap: 12, alignItems: "flex-end" }}>
            {!fixedLob && (
              <div className="field" style={{ minWidth: 200 }}>
                <label htmlFor="imp-lob">Line of business</label>
                <select id="imp-lob" className="select" value={lob} onChange={(e) => setLob(e.target.value)}>
                  <option value="">Select…</option>
                  {lobs.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
                </select>
              </div>
            )}
            <div className="field grow" style={{ minWidth: 240 }}>
              <label htmlFor="imp-file">File</label>
              <input id="imp-file" ref={input} className="input" type="file" accept=".csv,.tsv,.txt,.xlsx,.xlsm,.xls,.nessus,.xml,.json,.zip" onChange={(e) => pick(e.target.files?.[0] ?? null)} />
            </div>
            <div className="field">
              <label>What it is</label>
              <Seg<Kind> size="sm" value={kind} onChange={changeKind} options={[
                { value: "auto", label: preview && kind === "auto" ? `Auto (${preview.kind_guess})` : "Auto-detect" },
                { value: "scan", label: "Scan" },
                { value: "inventory", label: "Inventory" },
              ]} />
            </div>
          </div>

          {previewing && <div className="lv-status"><span className="lv-spin" /><span className="lv-status-msg">Reading the file's headers and first rows…</span></div>}
          {error && <div className="lv-status error" role="alert"><Icon name="alert" size={15} className="lv-status-ico" /><span className="lv-status-msg"><b>{preview || !file ? "Import failed." : "Could not read the file."}</b> {error}</span></div>}
          {nessus && effKind === "inventory" && <div className="lv-status error" role="alert"><span className="lv-status-msg">An inventory must be a CSV or Excel file.</span></div>}
          {nessus && effKind === "scan" && <div className="lv-status"><Icon name="info" size={15} /><span className="lv-status-msg">{file!.name} ({fmtBytes(file!.size)}) is read as a scanner export; it has no columns to map.</span></div>}

          {preview && (
            <div className="col" style={{ gap: 10 }}>
              <div className="row wrap" style={{ gap: 12, alignItems: "flex-end" }}>
                {preview.sheets.length > 1 && (
                  <div className="field">
                    <label htmlFor="imp-sheet">Sheet</label>
                    <select id="imp-sheet" className="select sm" value={sheet ?? ""} onChange={(e) => { setSheet(e.target.value); void runPreview(file!, { sheet: e.target.value, headerRow: null }); }}>
                      {preview.sheets.map((s) => <option key={s} value={s}>{s}</option>)}
                    </select>
                  </div>
                )}
                <div className="field">
                  <label htmlFor="imp-hdr">Header row</label>
                  <input id="imp-hdr" className="input sm" type="number" min={1} style={{ width: 90 }} value={headerRow ?? ""} onChange={(e) => setHeaderRow(e.target.value ? Number(e.target.value) : null)}
                    onBlur={() => { if (headerRow && headerRow !== preview.header_row) void runPreview(file!, { sheet, headerRow }); }}
                    onKeyDown={(e) => { if (e.key === "Enter" && headerRow) void runPreview(file!, { sheet, headerRow }); }} />
                </div>
                <div className="field">
                  <label htmlFor="imp-prof">Saved mapping</label>
                  <select id="imp-prof" className="select sm" value="" onChange={(e) => void applyProfile(e.target.value)} disabled={!Object.keys(profiles).length}>
                    <option value="">{Object.keys(profiles).length ? "Apply a saved mapping…" : "None saved yet"}</option>
                    {Object.keys(profiles).sort().map((n) => <option key={n} value={n}>{n}</option>)}
                  </select>
                </div>
                <button className="btn sm ghost" onClick={() => setMapping({ ...(side?.guessed ?? side?.mapping ?? {}) })} title="Back to the mapping detected from the headers"><Icon name="reset" size={13} /> Detected mapping</button>
                <span className="spacer grow" />
                <span className="faint xs">{preview.format.toUpperCase()}{preview.encoding ? ` · ${preview.encoding}` : ""}{preview.delimiter ? ` · "${preview.delimiter === "\t" ? "tab" : preview.delimiter}" separated` : ""}</span>
              </div>
              {preview.notes.map((n) => <div key={n} className="faint small">{n}</div>)}
              <ColumnMapper columns={preview.columns} rows={preview.rows} targets={targets} value={mapping} onChange={(m) => { setMapping(m); setSavedMsg(""); }}
                headerRow={preview.header_row} totalRows={preview.total_rows} requirements={requirements} />
              <div className="row wrap" style={{ gap: 8 }}>
                <input className="input sm" style={{ width: 220 }} placeholder="Name to save this mapping as" value={profileName} onChange={(e) => setProfileName(e.target.value)} aria-label="Mapping name" />
                <button className="btn sm" disabled={!profileName.trim() || !Object.values(mapping).some(Boolean)} onClick={() => void saveProfile()}><Icon name="check" size={13} /> Save mapping</button>
                {savedMsg && <span className="muted small">{savedMsg}</span>}
              </div>
            </div>
          )}

          <div className="row wrap" style={{ gap: 10 }}>
            <button className="btn primary" disabled={!ready} onClick={() => void submit()}>
              <Icon name="upload" size={14} /> {submitting ? "Starting…" : effKind === "inventory" ? "Import inventory" : "Import scan"}
            </button>
            {!lob && file && <span className="muted small">Pick the line of business.</span>}
            {preview && !requirements.every((r) => r.met) && <span className="small" style={{ color: "var(--crit)" }}>Map the required {requirements.filter((r) => !r.met).map((r) => r.label.toLowerCase()).join(" and ")} column first.</span>}
          </div>
        </div>
      )}

      {shown.length > 0 && (
        <div className="col" style={{ gap: 8, marginTop: 14 }}>
          <div className="row"><span className="strong small">This session's imports</span><span className="spacer grow" />
            {shown.some((j) => j.phase === "done" || j.phase === "failed") && <button className="btn sm ghost" onClick={clearFinished}>Clear finished</button>}</div>
          {shown.map((j) => <JobProgress key={j.key} job={j} lobName={fixedLob ? undefined : lobName.get(j.lobId)} highlight={j.key === lastKey} />)}
        </div>
      )}
    </Card>
  );
}

/** One import, live: the upload bar, then the job's stages with rows read of the total. */
export function JobProgress({ job, lobName, highlight }: { job: ImportJob; lobName?: string; highlight?: boolean }) {
  const stages = job.kind === "scan" ? SCAN_STAGES : INVENTORY_STAGES;
  const at = stageIndex(job);
  const running = job.phase === "uploading" || job.phase === "processing";
  const pct = Math.round(overallPct(job));
  const rowsLine = job.rows ? `${job.rows.toLocaleString()}${job.rowsTotal ? ` of ${job.rowsTotal.toLocaleString()}` : ""} rows read` : job.rowsTotal ? `${job.rowsTotal.toLocaleString()} rows` : "";
  return (
    <div className={cx("lv-status", job.phase === "failed" && "error")} style={{ flexDirection: "column", alignItems: "stretch", gap: 8, marginBottom: 0, outline: highlight ? "1px solid color-mix(in srgb, var(--accent) 40%, transparent)" : undefined }}>
      <div className="row" style={{ gap: 8 }}>
        {running ? <span className="lv-spin" /> : <Icon name={job.phase === "failed" ? "alert" : "check"} size={15} className={job.phase === "failed" ? "lv-status-ico" : undefined} />}
        <span className="lv-status-msg">
          <b>{job.kind === "scan" ? "Scan" : "Inventory"} {job.filename}</b>{lobName ? <span className="muted"> · {lobName}</span> : null}
          {job.phase === "uploading" && <> · uploading {Math.round(job.uploadPct)}%{job.size ? ` of ${fmtBytes(job.size)}` : ""}</>}
          {job.phase === "processing" && <> · {stages[at]?.label ?? job.stage}{rowsLine ? ` · ${rowsLine}` : ""}{job.stage === "scoring" && job.toScore ? ` · ${job.scored ?? 0} of ${job.toScore} scored` : ""}</>}
          {job.phase === "done" && job.kind === "scan" && <> · imported: {(job.findings ?? 0).toLocaleString()} findings, {(job.unique ?? 0).toLocaleString()} unique vulnerabilities, {(job.prioritized ?? 0).toLocaleString()} prioritized</>}
          {job.phase === "done" && job.kind === "inventory" && (job.status === "complete" ? <> · applied: {(job.rowsTotal ?? 0).toLocaleString()} rows, {(job.matched ?? 0).toLocaleString()} matched scanned hosts, {(job.unmatched ?? 0).toLocaleString()} not scanned yet</> : <> · {job.note}</>)}
          {job.phase === "failed" && <> · <b>failed</b></>}
        </span>
        <span className="mono xs muted">{job.phase === "failed" ? "" : `${pct}%`}</span>
      </div>
      {running && <Progress value={job.phase === "uploading" ? job.uploadPct : pct} />}
      {running && (
        <div className="row wrap xs" style={{ gap: 6 }}>
          {stages.slice(0, -1).map((s, i) => (
            <Badge key={s.key} tone={i < at ? "low" : i === at ? "info" : "neutral"}>{s.label}</Badge>
          ))}
        </div>
      )}
      {job.phase === "failed" && job.error && <div className="small" style={{ whiteSpace: "pre-wrap" }}>{job.error}</div>}
      {job.phase === "done" && job.note && job.kind === "scan" && <div className="small muted">{job.note}</div>}
    </div>
  );
}
