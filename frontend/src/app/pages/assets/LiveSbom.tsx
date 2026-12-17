import { useEffect, useMemo, useState } from "react";
import { lobsSlice } from "../../data/core";
import { sbom, type BomComponent, type BomSnapshot } from "../../live/api";
import { useLiveSession } from "../../live/ui";
import { Icon } from "../../ui/icons";
import { DataTable, Drawer, EmptyState, PageHeader, PageLoading, SearchInput, useToast, type Column } from "../../ui/kit";
import { exportCsv, exportMessage } from "./lob/model";
import { fields, SbomImport } from "./SbomImport";
import "./sbom.css";

type Row = BomComponent & { key: string; change: string; previous?: BomComponent };
const msg = (e: unknown) => e instanceof Error ? e.message : String(e);
const date = (s: BomSnapshot) => new Date(s.uploaded_at).toLocaleString();
const identity = (c: BomComponent) => JSON.stringify([c.ecosystem, c.group, c.name, c.version, c.purl]);
const attributes = (c: BomComponent) => JSON.stringify([c.license, c.supplier]);
function compare(current: BomComponent[], previous?: BomComponent[]): Row[] {
  // Reserve unchanged components first so reordered rows do not become supplier changes.
  const exact = new Map<string, BomComponent[]>();
  const old = new Map<string, BomComponent[]>();
  function index(map: Map<string, BomComponent[]>, k: string, c: BomComponent) {
    if (!map.has(k)) map.set(k, []);
    map.get(k)!.push(c);
  }
  const signature = (c: BomComponent) => identity(c) + attributes(c);
  for (const c of previous ?? []) index(exact, signature(c), c);
  const unchanged = previous ? current.map((c) => exact.get(signature(c))?.pop()) : [];
  for (const list of exact.values()) for (const c of list) index(old, identity(c), c);
  const rows: Row[] = current.map((c, i) => {
    const list = old.get(identity(c));
    const prior = unchanged[i] ?? list?.pop();
    const change = !previous ? "" : !prior ? "Added" : attributes(prior) !== attributes(c) ? "Updated" : "Unchanged";
    return { ...c, key: String(i), change, previous: prior };
  });
  for (const list of old.values()) for (const c of list) rows.push({ ...c, key: String(rows.length), change: "Removed" });
  return rows;
}

export function LiveSbom() {
  const toast = useToast();
  const lobs = lobsSlice.use();
  const role = useLiveSession()?.user?.role;
  const canWrite = role === "admin" || role === "analyst";
  const [imports, setImports] = useState<BomSnapshot[]>();
  const [id, setId] = useState("");
  const [baseline, setBaseline] = useState("");
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);
  const [rows, setRows] = useState<Row[]>();
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("");
  const [detail, setDetail] = useState<Row>();
  const active = imports?.find((s) => s.id === id);
  const other = active ? imports?.filter((s) => s.id !== id && s.lob_id === active.lob_id && s.product === active.product) : [];
  const unit = (s: BomSnapshot) => lobs.find((l) => l.id === s.lob_id)?.name ?? "Inactive unit";
  function select(next: string) {
    setId(next); setBaseline(""); setDetail(undefined); setQuery(""); setFilter(""); setRows(undefined);
  }
  useEffect(() => {
    let alive = true;
    setError("");
    sbom.list().then((list) => {
      if (!alive) return;
      setImports(list);
      setId((prev) => list.some((s) => s.id === prev) ? prev : list[0]?.id ?? "");
    }).catch((e) => { if (alive) setError(msg(e)); });
    return () => { alive = false; };
  }, [reload]);
  useEffect(() => {
    if (!id) return;
    let alive = true;
    setRows(undefined); setError("");
    Promise.all([sbom.read(id), baseline ? sbom.read(baseline) : undefined]).then(([a, b]) => {
      if (alive) setRows(compare(a.components, b?.components));
    }).catch((e) => { if (alive) setError(msg(e)); });
    return () => { alive = false; };
  }, [id, baseline, reload]);

  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    return (rows ?? []).filter((r) => {
      if (filter === "version" ? !!r.version : filter === "license" ? !!r.license : filter && filter !== r.change) return false;
      return !term || [r.name, r.group, r.supplier, r.version, r.license, r.purl, r.ecosystem, r.reference].some((s) => s.toLowerCase().includes(term));
    });
  }, [rows, query, filter]);
  const columns: Column<Row>[] = [
    { key: "name", header: "Component", sort: (c) => c.name, render: (c) =>
      <button className="bom-component" onClick={() => setDetail(c)}><strong>{c.name}</strong>
        <span className="mono muted xs ellipsis">{c.purl || c.group || c.reference}</span></button> },
    { key: "version", header: "Version", sort: (c) => c.version, render: (c) => <span className="mono">{c.version || "Unknown"}</span> },
    { key: "supplier", header: "Supplier", sort: (c) => c.supplier, render: (c) => c.supplier || "—" },
    { key: "ecosystem", header: "Ecosystem", sort: (c) => c.ecosystem, render: (c) => c.ecosystem || "—" },
    { key: "license", header: "License", sort: (c) => c.license, render: (c) => c.license || <span className="muted">Missing</span> },
    { key: "change", header: "Change", hidden: !baseline, sort: (c) => c.change, render: (c) => <span className="tag">{c.change}</span> },
  ];
  async function download() {
    const data = filtered.map(({ key: _key, previous, ...c }) => Object.fromEntries(Object.entries({
      ...c, previous_license: previous?.license ?? "", previous_supplier: previous?.supplier ?? "",
    }).map(([k, v]) => [k, /^[=+\-@\t\r]/.test(v) ? "'" + v : v])));
    const [text, icon] = exportMessage(await exportCsv("sbom-" + active?.product + "-" + active?.release, data), data.length, "components");
    toast(text, icon);
  }
  return <div className="page as-page bom-page">
    <PageHeader title="Software bill of materials" crumbs={[{ label: "Assets", to: "/assets" }]} actions={
      !editing && canWrite && <button className="btn primary" onClick={() => setEditing(true)}><Icon name="upload" size={15} /> Import SBOM</button>} />
    {editing && <SbomImport cancel={() => setEditing(false)} done={(next, duplicate) => {
      select(next); setEditing(false); setReload((n) => n + 1);
      toast(duplicate ? "This release was already saved. Opened the existing copy." : "Release saved", "checkCircle");
    }} />}
    {error && <div className="bom-error" role="alert">{error} <button className="btn sm" onClick={() => setReload((n) => n + 1)}>Retry</button></div>}
    {!editing && !error && !imports && <PageLoading label="Loading releases…" />}
    {!editing && !error && imports?.length === 0 && <EmptyState icon="package" title="No software bills of materials yet"
      body={canWrite ? "Import a vendor file to review versions and licenses, then compare it with the next release." : "An analyst or admin can import vendor files for your business unit."} />}
    {!editing && active && <>
      <div className="bom-context">
        <label>Saved release<select className="select" value={id} onChange={(e) => select(e.target.value)}>
          {imports?.map((s) => <option key={s.id} value={s.id}>{unit(s)} · {s.product} · {s.release} · {date(s)}</option>)}
        </select></label>
        <label>Compare with<select className="select" value={baseline} disabled={!other?.length} onChange={(e) => {
          setBaseline(e.target.value); setFilter(""); setRows(undefined);
        }}><option value="">{other?.length ? "No comparison" : "No other releases"}</option>
          {other?.map((s) => <option key={s.id} value={s.id}>{s.release} · {date(s)}</option>)}</select></label>
        <button className="btn sm" disabled={!filtered.length} onClick={() => void download()}><Icon name="download" size={14} /> Export CSV</button>
      </div>
      <div className="bom-meta">
        <strong>{active.count.toLocaleString()} components</strong>
        <span>{active.format} · {active.filename}{active.selected && " / " + active.selected}</span>
        <span>{active.duplicates} duplicates · {active.skipped} skipped</span>
        <span>{active.missing_version} missing versions · {active.missing_license} missing licenses</span>
      </div>
      {baseline && <p className="muted small">Changes are relative to the comparison release. A version change removes the old version and adds the new one. Updated means the supplier or license changed.</p>}
      {!rows && !error && <PageLoading compact label="Loading components…" />}
      {rows && <div className="as-tblcard"><DataTable rows={filtered} columns={columns} rowKey={(c) => c.key}
        onRowClick={setDetail} pageSize={30} maxHeight="60vh" toolbar={<>
          <SearchInput value={query} onChange={setQuery} placeholder="Search components, suppliers or licenses" />
          <select className="select sm" aria-label="Filter components" value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="">All rows</option><option value="version">Missing version</option><option value="license">Missing license</option>
            {baseline && ["Added", "Removed", "Updated", "Unchanged"].map((x) => <option key={x} value={x}>{x} ({rows.filter((r) => r.change === x).length})</option>)}
          </select>
          <span className="muted small">{filtered.length.toLocaleString()} rows</span>
          {(query || filter) && <button className="btn sm ghost" onClick={() => { setQuery(""); setFilter(""); }}>Clear</button>}
        </>} /></div>}
    </>}
    <Drawer open={!!detail} title={detail?.name} sub={active?.product} onClose={() => setDetail(undefined)}>
      {detail && <dl className="bom-detail">{Object.entries(fields).map(([k, label]) => {
        const field = k as keyof BomComponent;
        const old = detail.previous?.[field];
        return <div key={k}><dt>{label}</dt><dd>{detail[field] || "Unknown"}
          {old !== undefined && old !== detail[field] && <span className="muted small"> · Previously {old || "unknown"}</span>}</dd></div>;
      })}</dl>}
    </Drawer>
  </div>;
}
