/**
 * The upload screen, in three steps, used by /vulnerabilities/imports, the LOB workspace's
 * "Imports & mapping" tab and /inventory/uploads, in live mode and in the demo:
 *
 *   1 Choose file - drop zone, the file as a chip, the line of business, Scan / Inventory (detected
 *     from the headers).
 *   2 Map fields - one row per template field (inventory: IP, Domain name, Node type, Node name,
 *     OEM, MSP, OS / software version; scan: Host / IP, DNS name, Plugin ID, CVE...), each taking a
 *     column of the file or "Not in this file", with a sample value; then a compact preview of the
 *     file with the mapped columns tagged. Other columns are not imported.
 *   3 Import - what will be imported, the progress through the job's stages, then the counts and
 *     links to the vulnerabilities / assets.
 *
 * Live mode sends the file once, as soon as it is chosen (POST /api/imports/uploads, with real
 * progress: bytes, speed, time left); the backend stores it and previews the stored copy, and the
 * mapping and the import refer to it by id - nothing is uploaded twice. The demo reads the file in
 * the browser (CSV, or the first sheet of an .xlsx) and simulates the import.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Card, Seg, Progress, Spinner, cx } from "../ui/kit";
import { Icon } from "../ui/icons";
import { lobsSlice, sessionSlice } from "../data/core";
import {
  FieldMapper, FilePreview, INVENTORY_TEMPLATE, type TemplateField, SCAN_TEMPLATE, SCAN_ROW_KEYS, guessInventory, inventoryRequirements, scanRequirements, type FieldMapping,
} from "../components/FieldMapper";
import { liveDataSlice, isLive } from "./sync";
import { useLiveSession } from "./ui";
import * as api from "./api";
import { readLocalTable, demoProfilesSlice } from "./localImport";
import {
  importJobsSlice, startScanImport, startInventoryImport, simulateImport, clearFinished, resumeJob, stageIndex, stageLabel, overallPct, hasPercent, isRunning,
  elapsedSec, fmtElapsed, stageFile, uploadLine, stageDuration, SCAN_STAGES, INVENTORY_STAGES, type ImportJob,
} from "./imports";
import { useNow } from "./ImportIndicator";

type Kind = "auto" | "scan" | "inventory";
type EffKind = "scan" | "inventory";
const TABULAR = /\.(csv|tsv|txt|xlsx|xlsm|xls)$/i;
const ACCEPT = ".csv,.tsv,.txt,.xlsx,.xlsm,.xls,.nessus,.xml";
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const fmtBytes = (n: number) => (n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} B`);
const fmtSec = (s: number) => (s < 10 ? `${s.toFixed(1)} s` : s < 60 ? `${Math.round(s)} s` : fmtElapsed(Math.round(s)));
/** The file sent once and stored by the backend (live mode): what the import refers to. */
interface Staged { uploadId: string; uploadSec: number; startedAt: string }
const clean = (m: FieldMapping) => Object.fromEntries(Object.entries(m).filter(([, v]) => v)) as FieldMapping;

/** What the panel works from, live (backend preview) or demo (read in the browser). */
interface Pv {
  format: string; columns: string[]; rows: string[][]; allRows?: string[][]; totalRows: number | null;
  sheets: string[]; sheet: string | null; headerRow: number | null; notes: string[]; encoding?: string | null; delimiter?: string | null;
  kindGuess: EffKind;
  inv: FieldMapping; invGuess: FieldMapping; invProfile?: string | null;
  scan: FieldMapping; scanGuess: FieldMapping; scanExtras: Record<string, string>; scanProfile?: string | null;
  /** The inventory template the backend maps against (built-in plus your own fields). */
  invTemplate?: TemplateField[];
}
/** {column: field} of a scan to the field rows plus the other recognised columns (kept as they are). */
function splitScan(byColumn: Record<string, string>): { rows: FieldMapping; extras: Record<string, string> } {
  const rows: FieldMapping = {}, extras: Record<string, string> = {};
  for (const [c, f] of Object.entries(byColumn ?? {})) { if (!f) continue; if (SCAN_ROW_KEYS.has(f)) { if (!rows[f]) rows[f] = c; } else extras[c] = f; }
  return { rows, extras };
}
function fromLive(p: api.ImportPreview): Pv {
  const s = splitScan(p.scan?.mapping ?? {});
  const g = splitScan(p.scan?.guessed ?? p.scan?.mapping ?? {});
  const inv = p.inventory?.template_mapping ?? guessInventory(p.columns);
  return { format: p.format, columns: p.columns, rows: p.rows, totalRows: p.total_rows, sheets: p.sheets ?? [], sheet: p.sheet, headerRow: p.header_row, notes: p.notes ?? [],
    encoding: p.encoding, delimiter: p.delimiter, kindGuess: p.kind_guess,
    inv, invGuess: p.inventory?.template_guessed ?? inv, invProfile: p.inventory?.profile ?? null,
    scan: s.rows, scanGuess: g.rows, scanExtras: s.extras, scanProfile: p.scan?.profile ?? null,
    invTemplate: p.inventory?.template?.length ? p.inventory.template.map((f) => ({ key: f.key, label: f.label, hint: f.hint, group: f.identifier ? "identifier" as const : undefined })) : undefined };
}
/** Column -> field for the scan upload: the field rows, then the other recognised columns no row took. */
function scanColumnMapping(rows: FieldMapping, extras: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  const taken = new Set(Object.values(rows).filter(Boolean));
  for (const [c, f] of Object.entries(extras)) if (!taken.has(c)) out[c] = f;
  for (const [f, c] of Object.entries(rows)) if (c) out[c] = f;
  return out;
}
/** A demo-read .nessus: one row per finding (host, plugin ID). */
async function readNessus(file: File): Promise<{ columns: string[]; rows: string[][] }> {
  const text = await file.text();
  if (!/NessusClientData/.test(text.slice(0, 65536))) throw new Error("This is not a Nessus v2 export (.nessus): no NessusClientData_v2 element.");
  const rows: string[][] = [];
  for (const block of text.split("<ReportHost").slice(1)) {
    const host = /name="([^"]*)"/.exec(block)?.[1] ?? "";
    for (const m of block.matchAll(/pluginID="(\d+)"/g)) rows.push([host, m[1]!]);
  }
  return { columns: ["host", "plugin_id"], rows };
}

export function ImportPanel({ lobId: fixedLob, defaultKind = "auto", title = "Upload a scan or inventory", sub }: {
  lobId?: string; defaultKind?: Kind; title?: string; sub?: string;
}) {
  const live = isLive();
  const apiLobs = liveDataSlice.useSelect((d) => d.apiLobs) ?? [];
  const demoLobs = lobsSlice.use();
  const lobs: { id: string; name: string }[] = live ? apiLobs : demoLobs;
  const role = useLiveSession()?.user?.role;
  const viewAs = sessionSlice.useSelect((s) => s.viewAs);
  const canWrite = live ? role === "admin" || role === "analyst" : viewAs === "admin" || viewAs === "analyst";
  const [lob, setLob] = useState(fixedLob ?? "");
  const [kind, setKind] = useState<Kind>(defaultKind);
  const [file, setFile] = useState<File | null>(null);
  const [pv, setPv] = useState<Pv | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [error, setError] = useState("");
  const [inv, setInv] = useState<FieldMapping>({});
  const [scan, setScan] = useState<FieldMapping>({});
  const [sheet, setSheet] = useState<string | null>(null);
  const [headerRow, setHeaderRow] = useState<number | null>(null);
  const [profiles, setProfiles] = useState<Record<string, api.ImportProfile>>({});
  const [profileName, setProfileName] = useState("");
  const [profileMsg, setProfileMsg] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [jobKey, setJobKey] = useState<string | null>(null);
  const [over, setOver] = useState(false);
  const [staged, setStaged] = useState<Staged | null>(null);
  const [sending, setSending] = useState<ImportJob | null>(null);
  const abort = useRef<AbortController | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const reqSeq = useRef(0);
  const demoProfiles = demoProfilesSlice.use();
  const [batch, setBatch] = useState<File[] | null>(null);
  useEffect(() => { if (fixedLob) setLob(fixedLob); }, [fixedLob]);
  /** Several files at once go to the queue; one file goes through the three steps. */
  const pickMany = (list: FileList | File[] | null | undefined) => {
    const files = Array.from(list ?? []);
    if (input.current) input.current.value = "";
    if (files.length > 1) { pick(null); setBatch(files); return; }
    pick(files[0] ?? null);
  };

  const tabular = !!file && TABULAR.test(file.name);
  const nessus = !!file && !tabular;
  const effKind: EffKind = nessus ? "scan" : kind === "auto" ? (pv?.kindGuess ?? "inventory") : kind;
  const fields = effKind === "inventory" ? pv?.invTemplate ?? INVENTORY_TEMPLATE : SCAN_TEMPLATE;
  const value = effKind === "inventory" ? inv : scan;
  const setValue = (m: FieldMapping) => { (effKind === "inventory" ? setInv : setScan)(m); setProfileMsg(""); };
  const requirements = effKind === "inventory" ? inventoryRequirements(inv) : scanRequirements(scan, pv?.scanExtras);
  const lobName = useMemo(() => new Map(lobs.map((l) => [l.id, l.name])), [lobs]);

  /** Profiles of the kind in use: the backend's, or the demo's saved in this browser. */
  useEffect(() => {
    if (!canWrite) return;
    if (!live) { setProfiles(demoProfiles[effKind] ?? {}); return; }
    let off = false;
    api.imports.profiles(effKind).then((r) => { if (!off) setProfiles(r.profiles ?? {}); }).catch(() => { if (!off) setProfiles({}); });
    return () => { off = true; };
  }, [effKind, canWrite, live, demoProfiles]);

  /** Applies a saved profile to the current preview; returns what it could not find in the file. */
  const profileInto = (p: api.ImportProfile, k: EffKind, cols: string[], extras: Record<string, string>): { inv?: FieldMapping; scan?: FieldMapping; extras?: Record<string, string>; missing: string[] } => {
    const have = new Set(cols);
    if (k === "inventory") {
      const next: FieldMapping = {};
      const missing: string[] = [];
      for (const [f, c] of Object.entries(p.fields ?? {})) { if (!c) continue; if (have.has(c)) next[f] = c; else missing.push(c); }
      return { inv: next, missing };
    }
    const s = splitScan(Object.fromEntries(Object.entries(p.mapping ?? {}).filter(([c]) => have.has(c))));
    return { scan: s.rows, extras: { ...extras, ...s.extras }, missing: Object.keys(p.mapping ?? {}).filter((c) => !have.has(c)) };
  };

  const readFile = async (f: File, o: { sheet?: string | null; headerRow?: number | null } = {}): Promise<Pv | null> => {
    const my = ++reqSeq.current;
    setPreviewing(true); setError("");
    try {
      let next: Pv;
      if (live) {
        if (!staged) throw new Error("The file has not been uploaded yet.");
        next = fromLive(await api.imports.preview({ uploadId: staged.uploadId }, { kind: "auto", sheet: o.sheet ?? undefined, headerRow: o.headerRow ?? undefined }));
      } else {
        const t = await readLocalTable(f);
        const s = splitScan(Object.fromEntries(Object.entries(t.scan).map(([k, c]) => [c, k])));
        next = { format: t.format, columns: t.columns, rows: t.rows.slice(0, 5), allRows: t.rows, totalRows: t.totalRows, sheets: [], sheet: null, headerRow: t.headerRow, notes: t.notes,
          delimiter: t.delimiter, kindGuess: t.kindGuess, inv: t.inventory, invGuess: t.inventory, scan: s.rows, scanGuess: s.rows, scanExtras: {} };
        // A saved mapping whose columns are all in this file is applied at once (as the backend does).
        const fits = (p: api.ImportProfile, k: EffKind) => { const used = k === "inventory" ? Object.values(p.fields ?? {}).filter(Boolean) : Object.keys(p.mapping ?? {}); return used.length > 0 && used.every((c) => t.columns.includes(c)); };
        for (const k of ["inventory", "scan"] as const) {
          const hit = Object.entries(demoProfilesSlice.get()[k] ?? {}).filter(([, p]) => fits(p, k)).sort((a, b) => Object.keys(b[1].fields ?? b[1].mapping ?? {}).length - Object.keys(a[1].fields ?? a[1].mapping ?? {}).length)[0];
          if (!hit) continue;
          const r = profileInto(hit[1], k, t.columns, {});
          if (k === "inventory") { next.inv = r.inv!; next.invProfile = hit[0]; } else { next.scan = r.scan!; next.scanExtras = r.extras!; next.scanProfile = hit[0]; }
        }
      }
      if (my !== reqSeq.current) return null;
      setPv(next); setSheet(next.sheet); setHeaderRow(next.headerRow);
      setInv({ ...next.inv }); setScan({ ...next.scan });
      const auto = [next.invProfile && `inventory mapping "${next.invProfile}"`, next.scanProfile && `scan mapping "${next.scanProfile}"`].filter(Boolean);
      setProfileMsg(auto.length ? `Applied the saved ${auto.join(" and ")}: its columns are all in this file.` : "");
      return next;
    } catch (e) {
      if (my === reqSeq.current) { setPv(null); setError(errText(e)); }
      return null;
    } finally { if (my === reqSeq.current) setPreviewing(false); }
  };

  /** Live: send the file now, once - the preview comes back with it. */
  const sendFile = async (f: File) => {
    const my = ++reqSeq.current;
    const ctrl = new AbortController();
    abort.current = ctrl;
    setPreviewing(true); setError("");
    try {
      const { staged: up, uploadSec } = await stageFile(f, lob, kind, {}, ctrl.signal, (j) => { if (my === reqSeq.current) setSending(j); });
      if (my !== reqSeq.current) { void api.imports.discard(up.upload_id).catch(() => undefined); return; }
      setStaged({ uploadId: up.upload_id, uploadSec, startedAt: new Date(Date.now() - uploadSec * 1000).toISOString() });
      if (up.preview) {
        const next = fromLive(up.preview);
        setPv(next); setSheet(next.sheet); setHeaderRow(next.headerRow); setInv({ ...next.inv }); setScan({ ...next.scan });
        const auto = [next.invProfile && `inventory mapping "${next.invProfile}"`, next.scanProfile && `scan mapping "${next.scanProfile}"`].filter(Boolean);
        setProfileMsg(auto.length ? `Applied the saved ${auto.join(" and ")}: its columns are all in this file.` : "");
      } else if (up.preview_error) setError(up.preview_error);
    } catch (e) {
      if (my === reqSeq.current && !ctrl.signal.aborted) { setPv(null); setError(errText(e)); }
    } finally {
      if (my === reqSeq.current) { setPreviewing(false); setSending(null); }
    }
  };
  const dropStaged = () => {
    abort.current?.abort(); abort.current = null;
    if (staged && !jobKey) void api.imports.discard(staged.uploadId).catch(() => undefined);
    setStaged(null); setSending(null);
  };
  const pick = (f: File | null) => {
    dropStaged();
    reqSeq.current++;
    setFile(f); setPv(null); setError(""); setInv({}); setScan({}); setSheet(null); setHeaderRow(null); setProfileMsg(""); setJobKey(null); setPreviewing(false);
    if (!f) { if (input.current) input.current.value = ""; return; }
    const known = TABULAR.test(f.name) || /\.(nessus|xml)$/i.test(f.name);
    if (!known) { setError(`Unsupported file type for '${f.name}'. Use .csv, .xlsx or .nessus.`); return; }
    if (live) void sendFile(f);
    else if (TABULAR.test(f.name)) void readFile(f);
  };
  const reset = () => { pick(null); setKind(defaultKind); };

  const applyProfile = async (name: string) => {
    const p = profiles[name];
    if (!p || !pv || !file) return;
    const other = live && ((p.sheet && p.sheet !== sheet) || (p.header_row && p.header_row !== headerRow));
    const base = other ? await readFile(file, { sheet: p.sheet ?? sheet, headerRow: p.header_row ?? headerRow }) : pv;
    if (!base) return;
    const r = profileInto(p, effKind, base.columns, base.scanExtras);
    if (r.inv) setInv(r.inv);
    if (r.scan) { setScan(r.scan); setPv({ ...base, scanExtras: r.extras ?? base.scanExtras }); }
    setProfileMsg(r.missing.length ? `Applied "${name}". Not in this file: ${r.missing.join(", ")}.` : `Applied "${name}".`);
  };
  const saveProfile = async () => {
    const name = profileName.trim();
    if (!name || !pv) return;
    const body: api.ImportProfile = effKind === "inventory" ? { fields: clean(inv) } : { mapping: scanColumnMapping(scan, pv.scanExtras) };
    if (sheet) body.sheet = sheet;
    if (headerRow) body.header_row = headerRow;
    try {
      if (live) await api.imports.saveProfile(effKind, name, body);
      else demoProfilesSlice.set((s) => ({ ...s, [effKind]: { ...(s[effKind] ?? {}), [name]: body } }));
      setProfiles((x) => ({ ...x, [name]: body }));
      setProfileMsg(`Saved as "${name}". It is applied by itself to the next file with these columns.`);
      setProfileName("");
    } catch (e) { setProfileMsg(`Could not save the mapping: ${errText(e)}`); }
  };

  const job = importJobsSlice.useSelect((l) => (jobKey ? l.find((j) => j.key === jobKey) ?? null : null));
  const started = !!job;
  const activeCard = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (started) activeCard.current?.scrollIntoView?.({ block: "nearest" });
  }, [started, jobKey]);
  const lobObj = lob ? { id: lob, name: lobName.get(lob) ?? "this line of business" } : null;
  const mappedCount = fields.filter((f) => value[f.key]).length;
  const blocker = !file ? "Choose a file first."
    : error && !pv ? "Fix the file problem above."
      : previewing ? (sending ? "Uploading the file…" : "Reading the file…")
        : live && !staged ? "The file has not been uploaded."
        : !lob ? "Pick the line of business."
          : nessus && kind === "inventory" ? "An inventory must be a CSV or Excel file."
            : tabular && !pv ? "The file could not be read."
              : tabular && !requirements.every((r) => r.met) ? requirements.find((r) => !r.met)!.message
                : "";
  const submit = async () => {
    if (!file || !lobObj || blocker) return;
    setSubmitting(true); setError("");
    try {
      if (!live) {
        let table: { columns: string[]; rows: string[][]; format: "csv" | "xlsx" | "nessus" };
        let map: FieldMapping;
        if (nessus) { const t = await readNessus(file); table = { ...t, format: "nessus" }; map = { host: "host", plugin_id: "plugin_id" }; }
        else { table = { columns: pv!.columns, rows: pv!.allRows ?? pv!.rows, format: pv!.format === "xlsx" ? "xlsx" : "csv" }; map = clean(value); }
        setJobKey(simulateImport(file, lobObj, effKind, table, map).key);
        return;
      }
      const opts: api.ImportOptions = !tabular ? { uploadId: staged?.uploadId } : effKind === "inventory"
        ? { fields: clean(inv), sheet, headerRow, uploadId: staged?.uploadId }
        : { mapping: scanColumnMapping(scan, pv!.scanExtras), sheet, headerRow, uploadId: staged?.uploadId };
      const uploaded = staged ? { uploadSec: staged.uploadSec, startedAt: staged.startedAt } : undefined;
      const j = effKind === "inventory" ? await startInventoryImport(file, lob, opts, uploaded, setJobKey) : await startScanImport(file, lob, opts, uploaded);
      // The staged file now belongs to the import (or stays for a retry when it was refused).
      if (j.phase !== "failed") setStaged(null);
      setJobKey(j.key);
    } catch (e) { setError(errText(e)); } finally { setSubmitting(false); }
  };

  const jobs = importJobsSlice.useSelect((l) => l);
  const others = jobs.filter((j) => !j.staging && j.key !== jobKey && (fixedLob ? j.lobId === fixedLob : true)).slice(0, 5);
  const stepOn = started ? 3 : !file || !pv && !nessus ? 1 : 2;

  return (
    <Card pad title={title} sub={sub ?? "Tenable / Nessus CSV, Excel or .nessus scans, and asset inventories (CSV / Excel)."}>
      {!canWrite ? (
        <div className="imp-note"><Icon name="lock" size={14} className="ico" />An analyst or admin uploads scans and inventories.</div>
      ) : batch ? (
        <BatchImport files={batch} lobs={lobs} fixedLob={fixedLob} defaultKind={defaultKind} onAdd={(more) => setBatch((b) => [...(b ?? []), ...more])}
          onClose={() => setBatch(null)} onMapOne={(f) => { setBatch((b) => (b ?? []).filter((x) => x !== f)); pick(f); }} />
      ) : (
        <div className="imp">
          <ol className="imp-stepper" aria-label="Steps">
            {["Choose file", "Map fields", "Import"].map((l, i) => (
              <li key={l} className={cx(stepOn === i + 1 && "on", stepOn > i + 1 && "done")}><span className="n">{stepOn > i + 1 ? <Icon name="check" size={12} /> : i + 1}</span>{l}</li>
            ))}
          </ol>

          {/* ------------------------------------------------ 1 choose file */}
          <section className={cx("imp-step", stepOn === 1 ? "on" : "done")} aria-labelledby="imp-s1">
            <div className="imp-step-head"><span className="t" id="imp-s1"><span className="n">1</span>Choose file</span><span className="d">A scanner export or an asset inventory of one line of business.</span></div>
            <div className="imp-step-body">
              {!file ? (
                <div className={cx("imp-drop", over && "over")} role="button" tabIndex={0} aria-label="Choose a file to upload"
                  onClick={() => input.current?.click()} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.current?.click(); } }}
                  onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
                  onDrop={(e) => { e.preventDefault(); setOver(false); pickMany(e.dataTransfer.files); }}>
                  <span className="ico"><Icon name="upload" size={20} /></span>
                  <span className="big">Drop files here, or click to browse</span>
                  <span className="muted small">One file, or several scans or inventories: several files are imported one after another</span>
                  <span className="fmts"><span>.csv</span><span>.xlsx</span><span>.nessus</span></span>
                </div>
              ) : (
                <div className="imp-file">
                  <span className="ico"><Icon name={nessus ? "shield" : "table"} size={18} /></span>
                  <div className="grow" style={{ minWidth: 0 }}>
                    <div className="nm" title={file.name}>{file.name}</div>
                    <div className="meta"><span>{fmtBytes(file.size)}</span>{pv && <span>{pv.format.toUpperCase()}{pv.sheet ? ` · sheet ${pv.sheet}` : ""}</span>}{pv?.totalRows != null && <span>{pv.totalRows.toLocaleString()} rows</span>}{nessus && <span>Nessus export</span>}</div>
                  </div>
                  {!started && <button className="btn sm ghost" onClick={() => input.current?.click()}>Replace</button>}
                  {!started && <button className="icon-btn sm" aria-label="Remove the file" title="Remove the file" onClick={reset}><Icon name="x" size={15} /></button>}
                </div>
              )}
              <input ref={input} type="file" hidden multiple accept={ACCEPT} onChange={(e) => pickMany(e.target.files)} />
              {previewing && sending && <UploadBar job={sending} />}
              {previewing && !sending && <div className="imp-upload" role="status">
                Reading the selected sheet and counting rows…
                <Progress value={0} indeterminate label="Reading the file" />
              </div>}
              {staged && !previewing && !started && <div className="imp-upload" role="status">
                <div className="row wrap"><strong className="small grow">File uploaded · {fmtBytes(file?.size ?? 0)} in {fmtSec(staged.uploadSec)}</strong>
                  <span className="pct">100% transferred</span></div>
                <Progress value={100} label="File transfer complete" />
                <span className="small muted">{pv ? "Review the mapping and start the import." : "Check the file preview before importing."}</span>
              </div>}
              {error && (
                <div className="imp-error" role="alert"><Icon name="alert" size={16} className="ico" /><div><b>{pv || !file ? "The import could not start" : "The file could not be read"}</b><span className="why">{error}</span></div></div>
              )}
              <div className="imp-opts">
                {!fixedLob ? (
                  <div className="field">
                    <label htmlFor="imp-lob">Line of business</label>
                    <select id="imp-lob" className={cx("select", !lob && "placeholder")} value={lob} disabled={started} onChange={(e) => setLob(e.target.value)}>
                      <option value="">Select a line of business…</option>
                      {lobs.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
                    </select>
                  </div>
                ) : <div className="field"><label>Line of business</label><div className="strong" style={{ height: 36, display: "flex", alignItems: "center" }}>{lobName.get(fixedLob) ?? "This line of business"}</div></div>}
                <div className="field">
                  <label>File type</label>
                  <Seg<Kind> value={nessus ? "scan" : kind} onChange={(k) => { if (!started && !nessus) { setKind(k); setProfileMsg(""); } }} options={[
                    { value: "auto", label: "Auto-detect" }, { value: "scan", label: "Scan" }, { value: "inventory", label: "Inventory" },
                  ]} />
                </div>
              </div>
              {file && (pv || nessus) && <span className="imp-detect"><Icon name="sparkle" size={13} />{nessus ? "A .nessus file is always a scan." : kind === "auto" ? `Detected from the headers: ${pv!.kindGuess === "scan" ? "scan results" : "asset inventory"}.` : `Set to ${kind}. The headers look like ${pv!.kindGuess === "scan" ? "scan results" : "an asset inventory"}.`}</span>}
            </div>
          </section>

          {/* ------------------------------------------------ 2 map fields */}
          <section className={cx("imp-step", stepOn === 2 ? "on" : stepOn > 2 ? "done" : "off")} aria-labelledby="imp-s2">
            <div className="imp-step-head"><span className="t" id="imp-s2"><span className="n">2</span>Map fields</span>
              <span className="d">{effKind === "inventory" ? "Pick the column of your file for each template field. Other columns are kept as asset attributes." : "Pick the column for each scan field. Other columns the scanner export is known to have are kept as detected."}
                {live && <> <Link to="/configure/template-fields">Edit the {effKind} template</Link></>}</span></div>
            <div className="imp-step-body">
              {!file || (!pv && !nessus) ? <div className="imp-note"><Icon name="info" size={14} className="ico" />{previewing ? "Reading the file…" : "Choose a CSV or Excel file to map its columns."}</div>
                : nessus ? <div className="imp-note"><Icon name="checkCircle" size={14} className="ico" />Nothing to map: a .nessus export carries its own fields.</div>
                  : started ? <div className="imp-note"><Icon name="checkCircle" size={14} className="ico" />{mappedCount} of {fields.length} fields mapped.</div>
                    : pv && (
                      <>
                        <div className="imp-tools">
                          {live && pv.sheets.length > 1 && (
                            <div className="field">
                              <label htmlFor="imp-sheet">Sheet</label>
                              <select id="imp-sheet" className="select sm" value={sheet ?? ""} onChange={(e) => { setSheet(e.target.value); void readFile(file!, { sheet: e.target.value, headerRow: null }); }}>
                                {pv.sheets.map((s) => <option key={s} value={s}>{s}</option>)}
                              </select>
                            </div>
                          )}
                          {live && (
                            <div className="field">
                              <label htmlFor="imp-hdr">Header row</label>
                              <input id="imp-hdr" className="input sm" type="number" min={1} style={{ width: 90 }} value={headerRow ?? ""} onChange={(e) => setHeaderRow(e.target.value ? Number(e.target.value) : null)}
                                onBlur={() => { if (headerRow && headerRow !== pv.headerRow) void readFile(file!, { sheet, headerRow }); }}
                                onKeyDown={(e) => { if (e.key === "Enter" && headerRow) void readFile(file!, { sheet, headerRow }); }} />
                            </div>
                          )}
                          <div className="field">
                            <label htmlFor="imp-prof">Saved mapping</label>
                            <select id="imp-prof" className="select sm" style={{ minWidth: 200 }} value="" onChange={(e) => void applyProfile(e.target.value)} disabled={!Object.keys(profiles).length}
                              title={Object.keys(profiles).length ? undefined : "Save a mapping below to reuse it"}>
                              <option value="">{Object.keys(profiles).length ? "Apply a saved mapping…" : "None saved yet"}</option>
                              {Object.keys(profiles).sort().map((n) => <option key={n} value={n}>{n}</option>)}
                            </select>
                          </div>
                          <button className="btn sm ghost" onClick={() => { setValue({ ...(effKind === "inventory" ? pv.invGuess : pv.scanGuess) }); setProfileMsg("Back to the mapping detected from the headers."); }}><Icon name="reset" size={13} /> Use detected</button>
                          <span className="fmt">{pv.format.toUpperCase()}{pv.encoding ? ` · ${pv.encoding}` : ""}{pv.delimiter ? ` · "${pv.delimiter === "\t" ? "tab" : pv.delimiter}" separated` : ""}</span>
                        </div>
                        {profileMsg && <div className="imp-note"><Icon name="info" size={14} className="ico" />{profileMsg}</div>}
                        {pv.notes.map((n) => <div key={n} className="imp-note"><Icon name="info" size={14} className="ico" />{n}</div>)}
                        <FieldMapper fields={fields} columns={pv.columns} rows={pv.rows} value={value} onChange={setValue} requirements={requirements}
                          title={effKind === "inventory" ? "Inventory template fields" : "Scan fields"} />
                        {effKind === "scan" && Object.keys(pv.scanExtras).length > 0 && (
                          <div className="imp-note"><Icon name="info" size={14} className="ico" />Also imported as detected: {Object.entries(pv.scanExtras).filter(([c]) => !Object.values(scan).includes(c)).map(([c]) => c).join(", ") || "none"}.</div>
                        )}
                        <FilePreview columns={pv.columns} rows={pv.rows} fields={fields} value={value} headerRow={pv.headerRow} totalRows={pv.totalRows} />
                        <div className="row wrap" style={{ gap: 8 }}>
                          <input className="input sm" style={{ width: 240, maxWidth: "100%" }} placeholder="Name this mapping to reuse it" value={profileName} onChange={(e) => setProfileName(e.target.value)} aria-label="Mapping name"
                            onKeyDown={(e) => { if (e.key === "Enter") void saveProfile(); }} />
                          <button className="btn sm" disabled={!profileName.trim() || !mappedCount} title={!mappedCount ? "Map at least one field first" : !profileName.trim() ? "Type a name first" : undefined} onClick={() => void saveProfile()}><Icon name="bookmark" size={13} /> Save mapping</button>
                        </div>
                      </>
                    )}
            </div>
          </section>

          {/* ------------------------------------------------ 3 import */}
          <section className={cx("imp-step", stepOn === 3 ? "on" : "off")} aria-labelledby="imp-s3">
            <div className="imp-step-head"><span className="t" id="imp-s3"><span className="n">3</span>Import</span><span className="d">Check the summary, then import. Progress shows from the first byte.</span></div>
            <div className="imp-step-body">
              <div className="imp-sum">
                <div><div className="k">Rows found</div><div className="v">{pv?.totalRows != null ? pv.totalRows.toLocaleString() : nessus ? "—" : "0"}</div></div>
                <div><div className="k">Fields mapped</div><div className="v">{nessus ? "—" : `${pv ? mappedCount : 0} of ${fields.length}`}</div></div>
                <div><div className="k">Type</div><div className="v sm">{!file ? "—" : effKind === "inventory" ? "Asset inventory" : "Scan results"}</div></div>
                <div><div className="k">Line of business</div><div className="v sm" title={lobObj?.name}>{lobObj?.name ?? "—"}</div></div>
              </div>
              {!started ? (
                <div className="imp-go">
                  <button className="btn primary" disabled={!!blocker || submitting} onClick={() => void submit()}>
                    {submitting ? <Spinner size="sm" /> : <Icon name="upload" size={14} />} {submitting ? "Starting…" : effKind === "inventory" ? "Import inventory" : "Import scan"}
                  </button>
                  {blocker && <span className="imp-why"><Icon name="info" size={13} />{blocker}</span>}
                </div>
              ) : (
                <>
                  <div ref={activeCard} className="imp-current"><JobCard job={job!} /></div>
                  <div className="imp-go"><button className="btn" disabled={submitting} onClick={reset}><Icon name="plus" size={14} /> Upload another file</button></div>
                </>
              )}
            </div>
          </section>

          {others.length > 0 && (
            <div className="imp-recent">
              <div className="row"><span className="strong small">{fixedLob ? "Recent imports of this line of business" : "Recent imports"}</span><span className="spacer grow" />
                {others.some((j) => j.phase === "done" || j.phase === "failed") && <button className="btn sm ghost" onClick={() => { clearFinished(); }}>Clear finished</button>}</div>
              {others.map((j) => <JobCard key={j.key} job={j} lobName={fixedLob ? undefined : lobName.get(j.lobId)} compact />)}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}


/* ------------------------------------------------------------------ several files */
type BatchState = "waiting" | "uploading" | "importing" | "done" | "failed" | "needs";
interface BatchItem { file: File; state: BatchState; kind?: EffKind; jobKey?: string; note?: string }
const BATCH_LABEL: Record<BatchState, string> = { waiting: "Waiting", uploading: "Uploading", importing: "Importing", done: "Done", failed: "Failed", needs: "Needs mapping" };
const waitForJob = (key: string, signal: AbortSignal) => new Promise<ImportJob | null>((resolve) => {
  const t = setInterval(() => {
    const j = importJobsSlice.get().find((x) => x.key === key);
    if (signal.aborted || !j || j.phase === "done" || j.phase === "failed") { clearInterval(t); resolve(j ?? null); }
  }, 700);
});
/** What one file of the queue becomes before its import: uploaded (live) and read, its kind and
 *  mapping taken from the upload templates and saved mappings, or why it needs mapping by hand. */
interface Prepared { file: File; kind: EffKind; opts?: api.ImportOptions; uploaded?: { uploadSec: number; startedAt: string }; demo?: { table: { columns: string[]; rows: string[][]; format: "csv" | "xlsx" | "nessus" }; map: FieldMapping }; needs?: string }

/**
 * The queue for several files chosen at once: each file is uploaded and mapped with the upload
 * templates (and any saved mapping whose columns it has), then imported, one after another so two
 * imports of one line of business never run together. The next file is uploaded while the one
 * before it is being imported. A file whose columns the templates cannot place waits for "Map".
 */
function BatchImport({ files, lobs, fixedLob, defaultKind, onAdd, onClose, onMapOne }: {
  files: File[]; lobs: { id: string; name: string }[]; fixedLob?: string; defaultKind: Kind;
  onAdd: (f: File[]) => void; onClose: () => void; onMapOne: (f: File) => void;
}) {
  const live = isLive();
  const [lob, setLob] = useState(fixedLob ?? "");
  const [kind, setKind] = useState<Kind>(defaultKind);
  const [items, setItems] = useState<BatchItem[]>(() => files.map((file) => ({ file, state: "waiting" })));
  const [running, setRunning] = useState(false);
  const stop = useRef<AbortController | null>(null);
  const more = useRef<HTMLInputElement>(null);
  const jobs = importJobsSlice.useSelect((l) => l);
  useEffect(() => {
    setItems((cur) => [...cur, ...files.filter((f) => !cur.some((i) => i.file === f)).map((file) => ({ file, state: "waiting" as const }))]);
  }, [files]);
  const set = (file: File, p: Partial<BatchItem>) => setItems((l) => l.map((i) => (i.file === file ? { ...i, ...p } : i)));
  const lobObj = lob ? { id: lob, name: lobs.find((l) => l.id === lob)?.name ?? "this line of business" } : null;

  const prepare = async (file: File, signal: AbortSignal): Promise<Prepared> => {
    const tabular = TABULAR.test(file.name);
    if (!tabular && !/\.(nessus|xml)$/i.test(file.name)) return { file, kind: "scan", needs: `Unsupported file type for '${file.name}'. Use .csv, .xlsx or .nessus.` };
    if (!tabular && kind === "inventory") return { file, kind: "inventory", needs: "An inventory must be a CSV or Excel file." };
    if (!live) {
      if (!tabular) { const t = await readNessus(file); return { file, kind: "scan", demo: { table: { ...t, format: "nessus" }, map: { host: "host", plugin_id: "plugin_id" } } }; }
      const t = await readLocalTable(file);
      const k: EffKind = kind === "auto" ? t.kindGuess : kind;
      const sc = splitScan(Object.fromEntries(Object.entries(t.scan).map(([f, c]) => [c, f])));
      const map = k === "inventory" ? t.inventory : sc.rows;
      const req = k === "inventory" ? inventoryRequirements(map) : scanRequirements(map, sc.extras);
      const miss = req.find((r) => !r.met);
      return { file, kind: k, needs: miss?.message, demo: { table: { columns: t.columns, rows: t.rows, format: t.format === "xlsx" ? "xlsx" : "csv" }, map: clean(map) } };
    }
    const { staged: up, uploadSec } = await stageFile(file, lob, kind, {}, signal);
    const uploaded = { uploadSec, startedAt: new Date(Date.now() - uploadSec * 1000).toISOString() };
    if (!tabular) return { file, kind: "scan", opts: { uploadId: up.upload_id }, uploaded };
    if (!up.preview) return { file, kind: kind === "auto" ? "inventory" : kind, needs: up.preview_error ?? "The file could not be read." };
    const p = fromLive(up.preview);
    const k: EffKind = kind === "auto" ? p.kindGuess : kind;
    const req = k === "inventory" ? inventoryRequirements(p.inv) : scanRequirements(p.scan, p.scanExtras);
    const miss = req.find((r) => !r.met);
    if (miss) { void api.imports.discard(up.upload_id).catch(() => undefined); return { file, kind: k, needs: miss.message }; }
    const opts: api.ImportOptions = k === "inventory"
      ? { fields: clean(p.inv), sheet: p.sheet, headerRow: p.headerRow, uploadId: up.upload_id }
      : { mapping: scanColumnMapping(p.scan, p.scanExtras), sheet: p.sheet, headerRow: p.headerRow, uploadId: up.upload_id };
    return { file, kind: k, opts, uploaded };
  };

  const run = async () => {
    if (!lobObj) return;
    const ctrl = new AbortController();
    stop.current = ctrl;
    setRunning(true);
    const queue = items.filter((i) => i.state === "waiting" || i.state === "failed").map((i) => i.file);
    const start = (f: File): Promise<Prepared | null> => {
      set(f, { state: "uploading", note: undefined });
      return prepare(f, ctrl.signal).catch((e) => { set(f, { state: "failed", note: errText(e) }); return null; });
    };
    let next = queue.length ? start(queue[0]) : null;
    for (let n = 0; n < queue.length && next; n++) {
      const ready = await next;
      if (ctrl.signal.aborted) break;
      // The next file is uploaded while this one is imported.
      next = n + 1 < queue.length ? start(queue[n + 1]) : null;
      if (!ready) continue;
      if (ready.needs) { set(ready.file, { state: "needs", kind: ready.kind, note: ready.needs }); continue; }
      set(ready.file, { state: "importing", kind: ready.kind });
      try {
        const j = !live
          ? simulateImport(ready.file, lobObj, ready.kind, ready.demo!.table, ready.demo!.map)
          : ready.kind === "inventory"
            ? await startInventoryImport(ready.file, lobObj.id, ready.opts, ready.uploaded)
            : await startScanImport(ready.file, lobObj.id, ready.opts, ready.uploaded);
        set(ready.file, { jobKey: j.key });
        const end = j.phase === "failed" ? j : await waitForJob(j.key, ctrl.signal);
        set(ready.file, { state: end?.phase === "failed" ? "failed" : "done", note: end?.phase === "failed" ? end.error : undefined });
      } catch (e) { set(ready.file, { state: "failed", note: errText(e) }); }
    }
    setRunning(false);
    stop.current = null;
  };

  const counts = items.reduce<Record<BatchState, number>>((a, i) => ({ ...a, [i.state]: (a[i.state] ?? 0) + 1 }), {} as Record<BatchState, number>);
  const pending = (counts.waiting ?? 0) + (counts.failed ?? 0);
  const finished = !running && items.every((i) => i.state === "done" || i.state === "needs");
  return (
    <div className="imp">
      <div className="imp-opts">
        {!fixedLob ? (
          <div className="field">
            <label htmlFor="imp-batch-lob">Line of business</label>
            <select id="imp-batch-lob" className={cx("select", !lob && "placeholder")} value={lob} disabled={running} onChange={(e) => setLob(e.target.value)}>
              <option value="">Select a line of business…</option>
              {lobs.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
            </select>
          </div>
        ) : <div className="field"><label>Line of business</label><div className="strong" style={{ height: 36, display: "flex", alignItems: "center" }}>{lobObj?.name}</div></div>}
        <div className="field">
          <label>File type</label>
          <Seg<Kind> value={kind} onChange={(k) => { if (!running) setKind(k); }} options={[
            { value: "auto", label: "Auto-detect each" }, { value: "scan", label: "All scans" }, { value: "inventory", label: "All inventories" },
          ]} />
        </div>
      </div>
      <div className="imp-note"><Icon name="info" size={14} className="ico" />Each file is mapped with your upload templates (Settings, Template fields) and saved mappings, then imported one after another. A file whose columns cannot be placed waits for you to map it.</div>
      <div className="col" style={{ gap: 8 }}>
        {items.map((i) => {
          const job = i.jobKey ? jobs.find((j) => j.key === i.jobKey) : undefined;
          return (
            <div key={`${i.file.name}-${i.file.size}-${i.file.lastModified}`} className="imp-file" style={{ alignItems: "flex-start" }}>
              <span className="ico"><Icon name={TABULAR.test(i.file.name) ? "table" : "shield"} size={18} /></span>
              <div className="grow" style={{ minWidth: 0 }}>
                <div className="nm" title={i.file.name}>{i.file.name}</div>
                <div className="meta"><span>{fmtBytes(i.file.size)}</span>{i.kind && <span>{i.kind === "scan" ? "Scan" : "Inventory"}</span>}
                  <span className={cx(i.state === "failed" && "tone-crit", i.state === "needs" && "tone-high", i.state === "done" && "tone-low")}>{job && i.state === "importing" ? stageLabel(job) : BATCH_LABEL[i.state]}</span></div>
                {job && i.state === "importing" && <Progress value={overallPct(job)} indeterminate={!hasPercent(job)} label={`Importing ${i.file.name}`} />}
                {i.note && <div className="small muted" style={{ marginTop: 4 }}>{i.note}</div>}
              </div>
              {i.state === "needs" && <button className="btn sm" disabled={running} onClick={() => onMapOne(i.file)}>Map</button>}
              {!running && (i.state === "waiting" || i.state === "failed" || i.state === "needs") &&
                <button className="icon-btn sm" aria-label={`Remove ${i.file.name}`} onClick={() => setItems((l) => l.filter((x) => x !== i))}><Icon name="x" size={15} /></button>}
            </div>
          );
        })}
      </div>
      <input ref={more} type="file" hidden multiple accept={ACCEPT} onChange={(e) => { const f = Array.from(e.target.files ?? []); e.target.value = ""; if (f.length) onAdd(f); }} />
      <div className="imp-go">
        {pending > 0 && <button className="btn primary" disabled={running || !lobObj} onClick={() => void run()}>
          {running ? <Spinner size="sm" /> : <Icon name="upload" size={14} />} {running ? "Importing…" : `Import ${pending} file${pending === 1 ? "" : "s"}`}</button>}
        {running && <button className="btn" onClick={() => stop.current?.abort()}>Stop after this file</button>}
        {!running && <button className="btn" onClick={() => more.current?.click()}><Icon name="plus" size={14} /> Add files</button>}
        {!running && <button className="btn ghost" onClick={onClose}>{finished ? "Done" : "Cancel"}</button>}
        {!lobObj && pending > 0 && <span className="imp-why"><Icon name="info" size={13} />Pick the line of business.</span>}
        {(counts.done ?? 0) > 0 && <span className="small muted">{counts.done} imported{counts.needs ? `, ${counts.needs} need mapping` : ""}{counts.failed ? `, ${counts.failed} failed` : ""}</span>}
      </div>
    </div>
  );
}

/** What a finished step says: the upload's size and time, a backend stage's seconds. */
function stepDone(job: ImportJob, key: string): string {
  if (key === "uploading") return job.size ? `${fmtBytes(job.size)}${job.uploadSec != null ? ` in ${fmtSec(job.uploadSec)}` : ""}` : "";
  const sec = stageDuration(job, key);
  return sec != null ? fmtSec(sec) : "";
}

/** The bytes of a file being sent: a determinate bar, percent, "12.4 of 20.1 MB · speed · time left". */
export function UploadBar({ job }: { job: ImportJob }) {
  const now = useNow(true);
  const reading = job.uploadPct >= 100;
  const pct = Math.floor(job.uploadPct);
  return (
    <div className="imp-upload" aria-live="polite">
      <div className="row"><span className="strong small">{reading ? "Reading preview and counting rows" : "Uploading"} · {job.filename}</span><span className="spacer grow" />{!reading && <span className="pct">{pct}%</span>}</div>
      <Progress value={job.uploadPct} indeterminate={reading || pct === 0} label={stageLabel(job)} style={{ height: 8 }} />
      <div className="imp-job-meta"><span>{uploadLine(job, now)}</span><span className="el" title="Time elapsed"><Icon name="clock" size={12} />{fmtElapsed(elapsedSec(job, now))}</span></div>
    </div>
  );
}

/** One import: a determinate bar with its percent (a shimmer while the backend gives none), the
 *  stage it is in, the stages as a checklist, rows read of the total and the time elapsed; then the
 *  counts and where to look, or the reason it failed (and a way to resume it). */
export function JobCard({ job, lobName, compact }: { job: ImportJob; lobName?: string; compact?: boolean }) {
  const stages = job.kind === "scan" ? SCAN_STAGES : INVENTORY_STAGES;
  const at = stageIndex(job);
  const running = isRunning(job);
  const now = useNow(running);
  const [resuming, setResuming] = useState(false);
  const determinate = hasPercent(job);
  const pct = running ? Math.min(99, Math.round(overallPct(job))) : Math.round(overallPct(job));
  const recover = job.kind === "inventory" && /no stored copy|no source file|no longer on (the server|disk)|backup is incomplete/i.test(job.error ?? "");
  const original = useRef<HTMLInputElement>(null);
  const stats = job.inventoryStats;
  const rowsLine = job.phase === "uploading"
    ? uploadLine(job, now)
    : job.rows != null && job.rowsTotal ? `${job.rows.toLocaleString()} of ${job.rowsTotal.toLocaleString()} rows`
      : job.rows ? `${job.rows.toLocaleString()} rows read` : job.rowsTotal ? `${job.rowsTotal.toLocaleString()} rows` : "";
  const scoring = job.stage === "scoring" && job.toScore ? `${(job.scored ?? 0).toLocaleString()} of ${job.toScore.toLocaleString()} scored` : "";
  const elapsed = fmtElapsed(elapsedSec(job, now));
  const lobLink = `/lobs/${job.lobId}`;
  const kindLabel = job.kind === "scan" ? "Scan" : "Inventory";
  return (
    <div className={cx("imp-job", job.phase === "failed" && "failed", job.phase === "done" && "done", running && "running")}>
      <div className="top">
        <span className={cx("imp-job-ico", job.phase)}>
          <Icon name={job.phase === "failed" ? "alert" : job.phase === "done" ? "checkCircle" : job.kind === "scan" ? "shield" : "table"} size={16} />
        </span>
        <span className="nm" title={job.filename}>{kindLabel} · {job.filename}{lobName ? <span className="muted" style={{ fontWeight: 400 }}> · {lobName}</span> : null}</span>
        <span className="pct">{job.phase === "failed" ? (job.interrupted ? "Interrupted" : "Failed") : job.phase === "done" ? `Done in ${elapsed}` : determinate ? `${pct}%` : ""}</span>
      </div>
      {job.phase === "done" && !compact && <Progress value={100} label="Finished" />}
      {running && (
        <>
          <Progress value={pct} indeterminate={!determinate} label={`${kindLabel} ${job.filename}: ${stageLabel(job)}`} style={{ height: 8 }} />
          <div className="imp-job-meta">
            <span className="stage">{stageLabel(job)}</span>
            {rowsLine && <span>{rowsLine}</span>}
            {scoring && <span>{scoring}</span>}
            <span className="el" title="Time elapsed"><Icon name="clock" size={12} />{elapsed}</span>
          </div>
          {!compact && (
            <ol className="imp-checklist" aria-label="Stages">
              {stages.slice(0, -1).map((s, i) => (
                <li key={s.key} className={cx(i < at && "done", i === at && "on")} aria-current={i === at ? "step" : undefined}>
                  <span className="tick">{i < at ? <Icon name="check" size={11} stroke={2.5} /> : null}</span>
                  <span className="lbl">{s.label}</span>
                  {i === at && rowsLine && s.key !== "scoring" && <span className="rows">{rowsLine}</span>}
                  {i === at && scoring && <span className="rows">{scoring}</span>}
                  {i < at && <span className="dur">{stepDone(job, s.key)}</span>}
                  {i === at && <span className="now">{job.stage === "queued" ? "waiting" : "now"}</span>}
                </li>
              ))}
            </ol>
          )}
        </>
      )}
      {job.phase === "done" && job.kind === "scan" && (
        <div className="imp-counts">
          <div><span className="v">{(job.findings ?? 0).toLocaleString()}</span><span className="k">findings</span></div>
          <div><span className="v">{(job.unique ?? 0).toLocaleString()}</span><span className="k">unique vulnerabilities</span></div>
          <div><span className="v">{(job.prioritized ?? 0).toLocaleString()}</span><span className="k">prioritized</span></div>
          {job.hosts != null && <div><span className="v">{job.hosts.toLocaleString()}</span><span className="k">hosts</span></div>}
        </div>
      )}
      {job.phase === "done" && job.kind === "inventory" && (job.status === "complete" ? (
        <div className="imp-counts">
          <div><span className="v">{(job.rowsTotal ?? job.rows ?? 0).toLocaleString()}</span><span className="k">rows read</span></div>
          {stats?.distinct_assets != null && <>
            <div><span className="v">{stats.distinct_assets.toLocaleString()}</span><span className="k">distinct assets</span></div>
            <div><span className="v">{(stats.repeated_rows ?? 0).toLocaleString()}</span><span className="k">repeated rows</span></div>
            <div><span className="v">{(stats.missing_ids ?? 0).toLocaleString()}</span><span className="k">missing identifiers</span></div>
            <div><span className="v">{(stats.ambiguous_rows ?? 0).toLocaleString()}</span><span className="k">kept for review</span></div>
          </>}
          <div><span className="v">{(job.matched ?? 0).toLocaleString()}</span><span className="k">{job.key.startsWith("demo-") ? "matched assets" : "rows linked to scanned hosts"}</span></div>
          <div><span className="v">{Math.max(0, (job.unmatched ?? 0) - (stats?.missing_ids ?? 0)).toLocaleString()}</span><span className="k">{job.key.startsWith("demo-") ? "not in this LOB yet" : stats?.distinct_assets != null ? "rows linked to unscanned hosts" : "rows without a scan match"}</span></div>
        </div>
      ) : <div className="small muted">{job.note}</div>)}
      {job.phase === "done" && job.note && job.status === "complete" && <div className="imp-note"><Icon name="info" size={14} className="ico" />{job.note}</div>}
      {job.phase === "done" && job.kind === "scan" && job.note && <div className="imp-note"><Icon name="info" size={14} className="ico" />{job.note}</div>}
      {job.phase === "failed" && (
        <div className="imp-error" role="alert"><Icon name="alert" size={16} className="ico" />
          <div className="grow"><b>{job.interrupted ? (job.id ? "The import was interrupted" : "The upload was interrupted") : compact ? "Earlier attempt failed" : "The import failed"}</b><span className="why">{job.error || "No reason was given."}</span></div>
          {job.resumable && job.id && recover && <>
            <input hidden type="file" ref={original} accept=".csv,.xlsx,.tsv,.txt,.xlsm" onChange={(e) => {
              const picked = e.target.files?.[0]; e.target.value = "";
              if (!picked) return;
              setResuming(true);
              void resumeJob(job, picked).finally(() => setResuming(false));
            }} />
            <button className="btn sm" disabled={resuming} onClick={() => original.current?.click()}>
              <Icon name="upload" size={13} /> Choose original file
            </button>
          </>}
          {job.resumable && job.id && !recover && (
            <button className="btn sm" disabled={resuming} onClick={() => { setResuming(true); void resumeJob(job).finally(() => setResuming(false)); }}>
              {resuming ? <Spinner size="sm" /> : <Icon name="refresh" size={13} />} {resuming ? "Resuming…" : job.kind === "scan" ? "Resume import" : "Apply again"}
            </button>
          )}
        </div>
      )}
      {job.phase === "done" && !compact && (
        <div className="imp-links">
          {job.kind === "scan" ? <Link className="btn sm" to={`${lobLink}?tab=vulnerabilities`}><Icon name="shield" size={13} /> View vulnerabilities</Link>
            : <Link className="btn sm" to={`${lobLink}?tab=assets`}><Icon name="server" size={13} /> View assets</Link>}
          <Link className="btn sm ghost" to={`${lobLink}?tab=imports`}><Icon name="list" size={13} /> Imports of this line of business</Link>
        </div>
      )}
    </div>
  );
}
