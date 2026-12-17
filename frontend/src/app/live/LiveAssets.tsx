/**
 * The asset list in live mode, paged, sorted, filtered and searched by the backend - so an
 * 80,000-asset inventory lists every asset, not the part of it the browser could hold.
 *
 *   - Counts across the whole estate (GET /api/hosts/counts): total, scanned / not scanned,
 *     in inventory / not in inventory, with vulnerabilities. Each count filters the table.
 *   - Filters: search (name, IP, NetBIOS, node type), Scanned, In inventory, Has vulnerabilities,
 *     Node type (facets from the backend).
 *   - Sort by any column header (risk ranking by default); inventory columns sort too.
 *   - Columns picker: the template fields plus every inventory column kept on the assets
 *     (GET /api/hosts/attribute-columns), under the file's own headers. Saved in this browser.
 *   - A row opens the asset drawer (template fields, every extra column, source file and time).
 */
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { assetsSlice } from "../data/core";
import { Icon } from "../ui/icons";
import { cx, EmptyState, FilterChip, PageLoading, Popover, SearchInput, Spinner, useLocalState, useToast } from "../ui/kit";
import { AssetDrawer } from "../components/AssetDrawer";
import * as api from "./api";
import { mapAsset } from "./map";
import { importJobsSlice } from "./imports";
import { liveDataSlice, setLiveData } from "./sync";
import { canEditInventory, HostFieldsModal, InlineFieldEdit, saveHostFields } from "./InventoryFields";
import { useLiveSession } from "./ui";
import "./liveAssets.css";

type YesNo = "" | "yes" | "no";
interface Col {
  key: string; header: string; sort?: string; render: (h: api.LiveHost) => ReactNode; attr?: boolean;
  /** Editable in place (inventory corrections): the host field PATCH /api/hosts/{id} sets. */
  edit?: "node_type" | "oem" | "support_org" | "software_version";
}

const sevCount = (h: api.LiveHost, k: string) => h.severity_counts?.find((c) => c.key === k)?.count ?? 0;
const nameOf = (h: api.LiveHost) => (h.custom_fields?.node_name as string | undefined) ?? h.host_fqdn ?? h.netbios_name ?? h.host_ip ?? h.id;
const dash = <span className="faint">—</span>;
const txt = (v: unknown) => (v === undefined || v === null || v === "" ? dash : String(v));

const BASE_COLS: Col[] = [
  { key: "name", header: "Node name", sort: "name", render: (h) => <span className="strong ellipsis" title={nameOf(h)}>{nameOf(h)}</span> },
  { key: "ip", header: "IP", sort: "ip", render: (h) => <span className="mono small">{txt(h.host_ip)}</span> },
  { key: "fqdn", header: "Domain name", sort: "host", render: (h) => <span className="ellipsis small">{txt(h.host_fqdn)}</span> },
  { key: "node_type", header: "Node type", sort: "node_type", edit: "node_type", render: (h) => txt(h.node_type) },
  { key: "oem", header: "OEM", sort: "oem", edit: "oem", render: (h) => txt(h.oem) },
  { key: "msp", header: "MSP", sort: "support_org", edit: "support_org", render: (h) => txt(h.support_org) },
  { key: "os_version", header: "OS / software version", sort: "software_version", edit: "software_version", render: (h) => txt(h.software_version) },
  { key: "lob", header: "Line of business", sort: "lob", render: (h) => txt(h.lob) },
  {
    key: "vulns", header: "Vulnerabilities", sort: "vulns", render: (h) => {
      const total = (h.severity_counts ?? []).reduce((a, c) => a + c.count, 0);
      if (!total) return <span className="faint">None</span>;
      const crit = sevCount(h, "critical"), high = sevCount(h, "high");
      return <span className="row" style={{ gap: 6 }}><span className="mono">{total}</span>{crit > 0 && <span className="badge tone-crit sq">{crit} C</span>}{high > 0 && <span className="badge tone-high sq">{high} H</span>}</span>;
    },
  },
  { key: "last_scanned", header: "Last scanned", sort: "last_scanned", render: (h) => (h.last_scanned_at ? <span className="small">{new Date(h.last_scanned_at).toLocaleDateString()}</span> : <span className="badge outline">Not scanned</span>) },
  { key: "inventory", header: "Inventory", render: (h) => (h.in_inventory === false ? <span className="badge tone-med">Not in inventory</span> : h.in_inventory ? <span className="small muted">In inventory</span> : dash) },
  { key: "criticality", header: "Node criticality", render: (h) => (h.node_criticality != null ? <span className="mono" title={h.node_criticality_reason ?? undefined}>{h.node_criticality}/10</span> : dash) },
  { key: "eol", header: "End of life", render: (h) => (h.end_of_life ? <span className="badge tone-high">EOL</span> : dash) },
];
const DEFAULT_COLS = ["name", "ip", "node_type", "oem", "msp", "os_version", "lob", "vulns", "last_scanned", "inventory"];
const PAGE = 50;

/**
 * `refreshKey`: bump to read the page again (after a field value rename). `nodeType`: a node type
 * picked elsewhere (the field values panel) to filter the table by; `nodeType.seq` re-applies it.
 */
export function LiveAssets({ lob, title, refreshKey = 0, nodeType }: { lob?: string; title?: string; refreshKey?: number; nodeType?: { value: string; seq: number } | null }) {
  const role = useLiveSession()?.user?.role;
  const canEdit = canEditInventory(role);
  const toast = useToast();
  const [editHost, setEditHost] = useState<api.LiveHost | null>(null);
  const [search, setSearch] = useState("");
  const [q, setQ] = useState("");
  const [scanned, setScanned] = useState<YesNo>("");
  const [inInv, setInInv] = useState<YesNo>("");
  const [hasVulns, setHasVulns] = useState<YesNo>("");
  const [nodeTypes, setNodeTypes] = useState<string[]>([]);
  const [sort, setSort] = useState<{ key: string; dir: "asc" | "desc" }>({ key: "risk", dir: "asc" });
  const [page, setPage] = useState(0);
  const [rows, setRows] = useState<api.LiveHost[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [counts, setCounts] = useState<api.HostCounts | null>(null);
  const [attrCols, setAttrCols] = useState<{ key: string; count: number }[]>([]);
  const [shown, setShown] = useLocalState<string[]>("assets.live.columns", DEFAULT_COLS);
  const [ntOptions, setNtOptions] = useState<{ value: string; label: string; count: number }[]>([]);
  const [assetId, setAssetId] = useState<string | null>(null);
  const seq = useRef(0);
  useEffect(() => { if (nodeType) { setNodeTypes([nodeType.value]); setPage(0); } }, [nodeType?.seq]); // eslint-disable-line react-hooks/exhaustive-deps
  // Re-read when an import ends (new assets, new columns).
  const doneImports = importJobsSlice.useSelect((l) => l.filter((j) => j.phase === "done").length);

  // Debounced search.
  useEffect(() => { const t = setTimeout(() => { setQ(search.trim()); setPage(0); }, 300); return () => clearTimeout(t); }, [search]);

  const cf = nodeTypes.length ? JSON.stringify({ node_type: { values: nodeTypes } }) : undefined;
  const query: api.HostQuery = useMemo(() => ({
    lob, search: q || undefined, scanned: scanned || undefined, in_inventory: inInv || undefined, has_vulns: hasVulns || undefined, cf,
    sort: sort.key, dir: sort.dir,
  }), [lob, q, scanned, inInv, hasVulns, cf, sort]);

  useEffect(() => {
    const my = ++seq.current;
    setLoading(true); setError("");
    api.hosts.page(query, PAGE, page * PAGE)
      .then((r) => { if (my === seq.current) { setRows(r.items); setTotal(r.total); } })
      .catch((e) => { if (my === seq.current) setError(e instanceof Error ? e.message : String(e)); })
      .finally(() => { if (my === seq.current) setLoading(false); });
  }, [query, page, doneImports, refreshKey]);

  useEffect(() => {
    let off = false;
    api.hosts.counts(lob).then((c) => { if (off) return; setCounts(c); if (!lob) setLiveData({ hostCounts: c }); }).catch(() => undefined);
    api.hosts.attributeColumns(lob).then((c) => { if (!off) setAttrCols(c); }).catch(() => undefined);
    return () => { off = true; };
  }, [lob, doneImports, refreshKey]);

  useEffect(() => {
    let off = false;
    api.hosts.facets("node_type", { lob, scanned: scanned || undefined, in_inventory: inInv || undefined, has_vulns: hasVulns || undefined, search: q || undefined })
      .then((f) => { if (!off) setNtOptions(f.map((x) => ({ value: x.value, label: x.value, count: x.count }))); }).catch(() => undefined);
    return () => { off = true; };
  }, [lob, scanned, inInv, hasVulns, q, doneImports, refreshKey]);

  const columns: Col[] = useMemo(() => [
    ...BASE_COLS,
    ...attrCols.map((a): Col => ({ key: `attr:${a.key}`, header: a.key, sort: `attr:${a.key}`, attr: true, render: (h) => <span className="ellipsis small" title={h.inventory_attributes?.[a.key]}>{txt(h.inventory_attributes?.[a.key])}</span> })),
  ], [attrCols]);
  const visible = columns.filter((c) => shown.includes(c.key));
  const pages = total != null ? Math.max(1, Math.ceil(total / PAGE)) : 1;
  const setFilter = (f: () => void) => { f(); setPage(0); };
  const open = (h: api.LiveHost) => {
    // The drawer reads the asset from the browser's list; one not loaded there is added.
    if (!assetsSlice.get().some((a) => a.id === h.id)) assetsSlice.set((l) => [...l, mapAsset(h)]);
    setAssetId(h.id);
  };
  const tile = (label: string, value: number | undefined, on: boolean, act: () => void, tone?: string) => (
    <button className={cx("la-tile", on && "on")} onClick={act} aria-pressed={on}>
      <span className="v" style={tone ? { color: tone } : undefined}>{value != null ? value.toLocaleString() : "—"}</span><span className="k">{label}</span>
    </button>
  );
  const anyFilter = !!(q || scanned || inInv || hasVulns || nodeTypes.length);
  /** Values already on this page, as suggestions while editing a field. */
  const suggest = (k: "oem" | "support_org" | "software_version" | "node_type") => [...new Set(rows.map((r) => r[k]).filter((x): x is string => !!x))].sort();
  const applyHost = (r: api.HostPatchResult) => setRows((l) => l.map((x) => (x.id === r.id ? { ...x, ...r } : x)));
  const saveField = async (h: api.LiveHost, k: NonNullable<Col["edit"]>, v: string | null) => {
    try {
      const r = await saveHostFields(h.id, { [k]: v });
      applyHost(r);
      toast(r.regroup_job_id ? "Saved; regrouping this asset's vulnerabilities" : "Saved", "checkCircle");
    } catch (e) { toast(e instanceof Error ? e.message : String(e), "alert"); throw e; }
  };

  return (
    <div className="la">
      <div className="la-tiles" role="group" aria-label="Asset counts">
        {tile(lob ? "Assets in this line of business" : "All assets", counts?.total, !scanned && !inInv && !hasVulns, () => setFilter(() => { setScanned(""); setInInv(""); setHasVulns(""); }))}
        {tile("Scanned", counts?.scanned, scanned === "yes", () => setFilter(() => setScanned(scanned === "yes" ? "" : "yes")))}
        {tile("Not scanned", counts?.not_scanned, scanned === "no", () => setFilter(() => setScanned(scanned === "no" ? "" : "no")), counts?.not_scanned ? "var(--high)" : undefined)}
        {tile("In inventory", counts?.in_inventory, inInv === "yes", () => setFilter(() => setInInv(inInv === "yes" ? "" : "yes")))}
        {tile("Not in inventory", counts?.not_in_inventory, inInv === "no", () => setFilter(() => setInInv(inInv === "no" ? "" : "no")), counts?.not_in_inventory ? "var(--med)" : undefined)}
        {tile("With vulnerabilities", counts?.with_vulns, hasVulns === "yes", () => setFilter(() => setHasVulns(hasVulns === "yes" ? "" : "yes")), counts?.with_vulns ? "var(--crit)" : undefined)}
      </div>
      <div className="card flat dtable">
        <div className="tbl-toolbar">
          {title && <span className="strong">{title}</span>}
          <SearchInput value={search} onChange={setSearch} placeholder="Search name, IP, NetBIOS, node type" />
          <FilterChip label="Scanned" single options={[{ value: "yes", label: "Scanned" }, { value: "no", label: "Not scanned" }]} selected={scanned ? [scanned] : []} onChange={(v) => setFilter(() => setScanned((v[0] as YesNo) ?? ""))} />
          <FilterChip label="In inventory" single options={[{ value: "yes", label: "In inventory" }, { value: "no", label: "Not in inventory" }]} selected={inInv ? [inInv] : []} onChange={(v) => setFilter(() => setInInv((v[0] as YesNo) ?? ""))} />
          <FilterChip label="Has vulnerabilities" single options={[{ value: "yes", label: "Has vulnerabilities" }, { value: "no", label: "No vulnerabilities" }]} selected={hasVulns ? [hasVulns] : []} onChange={(v) => setFilter(() => setHasVulns((v[0] as YesNo) ?? ""))} />
          <FilterChip label="Node type" searchable options={ntOptions} selected={nodeTypes} onChange={(v) => setFilter(() => setNodeTypes(v))} />
          {anyFilter && <button className="btn sm ghost" onClick={() => setFilter(() => { setSearch(""); setQ(""); setScanned(""); setInInv(""); setHasVulns(""); setNodeTypes([]); })}>Clear filters</button>}
          <span className="spacer grow" />
          <ColumnsPicker columns={columns} shown={shown} onChange={setShown} attrCount={attrCols.length} />
        </div>
        <div className="tbl-wrap">
          <table className="tbl la-tbl" aria-busy={loading}>
            <thead>
              <tr>
                {visible.map((c) => {
                  const on = sort.key === c.sort;
                  return (
                    <th key={c.key} className={cx(c.sort && "sortable", c.attr && "la-attr")} aria-sort={on ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}
                      onClick={() => { if (!c.sort) return; setSort(on ? { key: c.sort, dir: sort.dir === "asc" ? "desc" : "asc" } : { key: c.sort, dir: "asc" }); setPage(0); }}>
                      <span className="row" style={{ gap: 4 }}>{c.header}{c.sort && <Icon name={on ? (sort.dir === "asc" ? "chevronUp" : "chevronDown") : "sort"} size={12} style={{ opacity: on ? 1 : 0.4 }} />}</span>
                    </th>
                  );
                })}
                {canEdit && <th className="la-act" aria-label="Edit" />}
              </tr>
            </thead>
            <tbody className={cx(loading && "la-loading")}>
              {rows.map((h) => (
                <tr key={h.id} className="clickable" onClick={() => open(h)}>
                  {visible.map((c) => <td key={c.key}>{canEdit && c.edit
                    ? <InlineFieldEdit value={(h[c.edit] as string | null | undefined) ?? null} label={`${c.header} of ${nameOf(h)}`} display={c.render(h)}
                      suggestions={c.edit === "node_type" ? ntOptions.map((o) => o.value) : suggest(c.edit)} onSave={(v) => saveField(h, c.edit!, v)} />
                    : c.render(h)}</td>)}
                  {canEdit && <td className="la-act"><button className="icon-btn sm" aria-label={`Edit the inventory fields of ${nameOf(h)}`} title="Edit inventory fields" onClick={(e) => { e.stopPropagation(); setEditHost(h); }}><Icon name="pencil" size={13} /></button></td>}
                </tr>
              ))}
            </tbody>
          </table>
          {loading && !error && rows.length === 0 && <PageLoading compact label="Loading the assets…" />}
          {!loading && !error && rows.length === 0 && <EmptyState icon="server" title={anyFilter ? "No asset matches" : "No assets yet"} body={anyFilter ? "Try removing a filter or changing the search." : "Upload an inventory or a scan to list assets here."} />}
          {error && <div className="imp-error" role="alert" style={{ margin: 12 }}><Icon name="alert" size={16} className="ico" /><div><b>The assets could not be loaded</b><span className="why">{error}</span></div></div>}
        </div>
        <div className="tbl-foot">
          <span>{total == null ? "…" : total === 0 ? "0" : `${(page * PAGE + 1).toLocaleString()}–${Math.min(total, (page + 1) * PAGE).toLocaleString()}`} of {total?.toLocaleString() ?? "…"}{sort.key === "risk" ? " · most critical node first" : ""}</span>
          {loading && rows.length > 0 && <span className="inline-loading"><Spinner size="sm" />Loading…</span>}
          <div className="spacer" />
          <span>Page {(page + 1).toLocaleString()} of {pages.toLocaleString()}</span>
          <button className="icon-btn sm" disabled={page === 0} onClick={() => setPage(0)} aria-label="First page"><Icon name="chevronsLeft" size={14} /></button>
          <button className="icon-btn sm" disabled={page === 0} onClick={() => setPage(page - 1)} aria-label="Previous page"><Icon name="chevronLeft" size={14} /></button>
          <button className="icon-btn sm" disabled={page >= pages - 1} onClick={() => setPage(page + 1)} aria-label="Next page"><Icon name="chevronRight" size={14} /></button>
          <button className="icon-btn sm" disabled={page >= pages - 1} onClick={() => setPage(pages - 1)} aria-label="Last page"><Icon name="chevronsRight" size={14} /></button>
        </div>
      </div>
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
      {editHost && <HostFieldsModal host={editHost} onClose={() => setEditHost(null)} onSaved={applyHost} />}
    </div>
  );
}

/** Which columns the table shows: the template fields and every inventory column kept on the assets. */
function ColumnsPicker({ columns, shown, onChange, attrCount }: { columns: Col[]; shown: string[]; onChange: (v: string[]) => void; attrCount: number }) {
  const [f, setF] = useState("");
  const list = columns.filter((c) => !f || c.header.toLowerCase().includes(f.toLowerCase()));
  const toggle = (k: string) => onChange(shown.includes(k) ? shown.filter((x) => x !== k) : [...shown, k]);
  return (
    <Popover align="right" width={300} trigger={({ toggle: t }) => (
      <button className="btn sm" onClick={t} title="Choose the columns"><Icon name="columns" size={14} /> Columns{attrCount ? <span className="chip-count">{attrCount}</span> : null}</button>
    )}>
      <div className="la-cols">
        <input className="input sm" placeholder="Find a column…" value={f} onChange={(e) => setF(e.target.value)} aria-label="Find a column" />
        <div className="section-label">Asset fields</div>
        {list.filter((c) => !c.attr).map((c) => (
          <label key={c.key} className="menu-item"><input type="checkbox" className="checkbox" checked={shown.includes(c.key)} onChange={() => toggle(c.key)} /><span className="grow">{c.header}</span></label>
        ))}
        <div className="section-label">From the inventory file{attrCount ? ` (${attrCount})` : ""}</div>
        {attrCount === 0 && <div className="muted small" style={{ padding: "4px 8px" }}>No other inventory columns yet. Columns of an uploaded inventory that are not template fields show here.</div>}
        {list.filter((c) => c.attr).map((c) => (
          <label key={c.key} className="menu-item"><input type="checkbox" className="checkbox" checked={shown.includes(c.key)} onChange={() => toggle(c.key)} /><span className="grow ellipsis" title={c.header}>{c.header}</span></label>
        ))}
        <div className="menu-sep" />
        <button className="menu-item muted" onClick={() => onChange(DEFAULT_COLS)}>Reset to the default columns</button>
      </div>
    </Popover>
  );
}

/** The whole estate's asset total (counts endpoint) where a page shows it; null before it is read. */
export function useHostTotal(): number | null {
  return liveDataSlice.useSelect((d) => d.hostCounts?.total ?? null);
}
