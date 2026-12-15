import { useState } from "react";
import { lobsSlice } from "../../data/core";
import { sbom, type BomPreview } from "../../live/api";
import { Icon } from "../../ui/icons";

export const fields: Record<string, string> = {
  name: "Component name", version: "Version", supplier: "Supplier", license: "License",
  purl: "Package URL", ecosystem: "Ecosystem", group: "Namespace", reference: "Reference",
};
const accepted = ".json,.jsonl,.ndjson,.xml,.spdx,.csv,.tsv,.xlsx,.xlsm";
export function SbomImport({ done, cancel }: { done: (id: string, duplicate: boolean) => void; cancel: () => void }) {
  const lobs = lobsSlice.use();
  const [lob, setLob] = useState(lobs.length === 1 ? lobs[0].id : "");
  const [product, setProduct] = useState("");
  const [release, setRelease] = useState("");
  const [file, setFile] = useState<File>();
  const [preview, setPreview] = useState<BomPreview>();
  const [mapping, setMapping] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [accept, setAccept] = useState(false);
  const dirty = preview && JSON.stringify(mapping) !== JSON.stringify(preview.mapping);

  async function read(f: File, selected = "", map = {}, save = false) {
    setBusy(save ? "Saving release…" : "Reading components…");
    setError("");
    try {
      const form = new FormData();
      form.append("file", f);
      form.append("selected", selected);
      form.append("mapping", JSON.stringify(map));
      if (save) {
        form.append("save", "true");
        form.append("lob_id", lob);
        form.append("product", product.trim());
        form.append("release", release.trim());
        form.append("accept_skips", String(accept));
        const result = await sbom.save(form);
        done(result.id, result.duplicate);
      } else {
        const result = await sbom.preview(form);
        setPreview(result);
        setMapping(result.mapping);
        setAccept(false);
      }
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(""); }
  }

  function choose(f?: File) {
    if (!f || busy) return;
    setPreview(undefined); setFile(f); setAccept(false);
    if (f.size > 32 * 1024 * 1024) { setError("Choose a file up to 32 MB."); return; }
    void read(f);
  }

  return <section className="card bom-import" aria-label="Import SBOM">
    <div className="row wrap"><h2 className="grow">Import a software bill of materials</h2>
      <button className="btn sm" disabled={!!busy} onClick={cancel}>Cancel</button></div>
    <fieldset disabled={!!busy}>
      <label className="bom-drop" onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => { e.preventDefault(); choose(e.dataTransfer.files[0]); }}>
        <Icon name="upload" size={22} />
        <span><strong>{file?.name || "Choose a file or drop it here"}</strong>
          <span className="small muted">CycloneDX, SPDX, Syft, vendor JSON, JSON Lines, CSV, TSV or Excel · 32 MB · 100,000 rows</span></span>
        <input type="file" accept={accepted} aria-label="Choose SBOM file"
          onChange={(e) => { choose(e.target.files?.[0]); e.target.value = ""; }} />
      </label>
      {preview && file && <>
        <div className="bom-grid">
          <label>Business unit<select className="select" value={lob} onChange={(e) => setLob(e.target.value)}>
            <option value="">Choose business unit</option>{lobs.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
          </select></label>
          <label>Product<input className="input" maxLength={200} placeholder="e.g. Billing gateway" value={product} onChange={(e) => setProduct(e.target.value)} /></label>
          <label>Release<input className="input" maxLength={100} placeholder="e.g. 3.2.1" value={release} onChange={(e) => setRelease(e.target.value)} /></label>
        </div>
        {!lobs.length && <span className="small">Create a business unit under Lines of business before saving.</span>}
        <div className="row wrap"><strong>{preview.format}</strong>
          {preview.choices.length > 0 && <label>Component list <select className="select sm" value={preview.selected}
            onChange={(e) => void read(file, e.target.value)}>{preview.choices.map((c) => <option key={c}>{c}</option>)}</select></label>}
          <span className="muted small">{preview.rows.toLocaleString()} source rows</span></div>
        <details open={!preview.count || undefined}>
          <summary>Map vendor fields</summary>
          <div className="bom-grid">{Object.entries(fields).map(([key, label]) => <label key={key}>{label}
            <select className="select sm" value={mapping[key] || ""} onChange={(e) => setMapping({ ...mapping, [key]: e.target.value })}>
              <option value="">Unmapped</option>{Object.keys(preview.columns).map((col) => <option key={col} value={col}>{col}</option>)}
            </select><span className="small muted ellipsis">{preview.columns[mapping[key]] || "—"}</span>
          </label>)}</div>
        </details>
        {dirty ? <div><button className="btn sm primary" onClick={() => void read(file, preview.selected, mapping)}>Update preview</button></div> : <>
          <div className="row wrap bom-stats"><strong>{preview.count.toLocaleString()} components</strong>
            <span>{preview.duplicates} exact duplicates</span><span>{preview.skipped} skipped</span>
            <span>{preview.missing_version} without versions</span><span>{preview.missing_license} without licenses</span></div>
          {!!preview.count && <div className="bom-scroll"><table className="lv-table">
            <thead><tr><th>Component</th><th>Version</th><th>Supplier</th><th>License</th></tr></thead>
            <tbody>{preview.sample.map((c, i) => <tr key={i}><td>{c.name}</td><td>{c.version || "—"}</td><td>{c.supplier || "—"}</td><td>{c.license || "—"}</td></tr>)}</tbody>
          </table></div>}
          {!preview.count ? <span role="alert">Choose a list and map a component name or package URL.</span> :
            preview.skipped > 0 && <label><input type="checkbox" checked={accept} onChange={(e) => setAccept(e.target.checked)} /> Skip {preview.skipped} unnamed records. First affected positions: {preview.skipped_rows.join(", ")}.</label>}
          <div><button className="btn primary" disabled={!lob || !product.trim() || !release.trim() || !preview.count || (!!preview.skipped && !accept)}
            onClick={() => void read(file, preview.selected, mapping, true)}>Save release</button></div>
        </>}
      </>}
    </fieldset>
    {busy && <div role="status" className="small">{busy}</div>}
    {error && <div role="alert" className="bom-error">{error}</div>}
  </section>;
}
