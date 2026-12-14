/** Asset explorer: filter chips, table / graph views, find, bulk actions and a column picker. */
import { useMemo, useState, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { assetsSlice, lobsSlice, logActivity, ousSlice, vulnsSlice, currentUser } from "../../data/core";
import { openInSearch, smartClassesSlice, type Rule } from "../../data/assets";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { copyText, cx, DataTable, EmptyState, FilterChip, Modal, Field, PageHeader, Popover, Seg, toCsv, useLocalState, useToast } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { VulnDrawer } from "../../components/VulnDrawer";
import { chipValues, PROP_BY_KEY, PROPS, relationshipGraph, resolveProp, sharedIpGroups, useEntities, type EntityClass, type Rec, type SharedIpGroup } from "./model";
import { columnsFor, csvRows, headerFor, HostType, renderCell } from "./cells";
import { RelationshipGraph } from "./Graph";
import { termToText } from "./query";
import { isLive, liveSaveAssets } from "../../live/writes";
import { LiveAssets } from "../../live/LiveAssets";

export type ExplorerView = "all" | "devices" | "identities" | "vulnerabilities";

interface ViewCfg { title: string; classes: EntityClass[]; chips: [string, string][]; cols: string[] }
const DEVICE_CHIPS: [string, string][] = [["nodeType", "Node type"], ["oem", "OEM"], ["edrInstalled", "EDR installed"], ["hostType", "Host type"], ["lob", "Line of business"]];
const VIEWS: Record<ExplorerView, ViewCfg> = {
  all: {
    title: "All assets", classes: ["UnifiedDevice", "UnifiedIdentity"],
    chips: [["_class", "Class"], ...DEVICE_CHIPS, ["sources", "Source integration"], ["os", "OS type"], ["criticality", "Criticality"], ["lastSeen", "Last seen"]],
    cols: ["displayName", "_class", "nodeType", "oem", "lob", "edrInstalled", "hostType", "openVulnCount", "topVuln", "maxRisk", "ip", "email", "criticality", "lastSeen"],
  },
  devices: {
    title: "UnifiedDevice", classes: ["UnifiedDevice"],
    chips: [...DEVICE_CHIPS, ["sources", "Source integration"], ["os", "OS type"], ["osVersion", "OS version"], ["managed", "Managed"], ["criticality", "Criticality"], ["lastSeen", "Last seen"]],
    cols: ["displayName", "nodeType", "oem", "lob", "edrInstalled", "hostType", "openVulnCount", "topVuln", "maxRisk", "ip", "osVersion", "owner", "criticality", "lastSeen"],
  },
  identities: {
    title: "UnifiedIdentity", classes: ["UnifiedIdentity"],
    chips: [["sources", "Source integration"], ["nhi", "Identity type"], ["nhiType", "NHI type"], ["aiPlatform", "AI platform"], ["mfa", "MFA"], ["privileged", "Privileged"], ["managed", "Managed"], ["public", "Public"], ["lob", "Line of business"], ["lastSeen", "Last seen"]],
    cols: ["displayName", "_class", "_type", "email", "mfa", "privileged", "nhi", "nhiType", "aiPlatform", "managed", "protected", "sources", "lob", "criticality", "lastSeen"],
  },
  vulnerabilities: {
    title: "UnifiedVulnerability", classes: ["UnifiedVulnerability"],
    chips: [["severity", "Severity"], ["status", "Status"], ["kev", "KEV"], ["exploitMaturity", "Exploit maturity"], ["sources", "Source integration"], ["lob", "Line of business"], ["vendor", "Vendor"], ["lastSeen", "Last seen"]],
    cols: ["displayName", "_class", "title", "severity", "cvss", "risk", "kev", "status", "assetCount", "product", "lob", "sources", "lastSeen"],
  },
};

interface SortOpt { id: string; label: string; key: string; dir: "asc" | "desc" }
const ASSET_SORTS: SortOpt[] = [
  { id: "risk", label: "Riskiest first", key: "maxRisk", dir: "desc" },
  { id: "open", label: "Most open vulnerabilities", key: "openVulnCount", dir: "desc" },
  { id: "crit", label: "Most critical vulnerabilities", key: "criticalVulnCount", dir: "desc" },
  { id: "kev", label: "Most KEV vulnerabilities", key: "kevCount", dir: "desc" },
  { id: "criticality", label: "Highest criticality", key: "criticality", dir: "desc" },
  { id: "seen", label: "Recently seen", key: "lastSeen", dir: "desc" },
  { id: "name", label: "Name A to Z", key: "displayName", dir: "asc" },
];
const SORTS: Record<ExplorerView, SortOpt[]> = {
  all: ASSET_SORTS,
  devices: ASSET_SORTS,
  identities: [{ id: "criticality", label: "Highest criticality", key: "criticality", dir: "desc" }, { id: "seen", label: "Recently seen", key: "lastSeen", dir: "desc" }, { id: "name", label: "Name A to Z", key: "displayName", dir: "asc" }],
  vulnerabilities: [{ id: "risk", label: "Riskiest first", key: "risk", dir: "desc" }, { id: "cvss", label: "Highest CVSS", key: "cvss", dir: "desc" }, { id: "assets", label: "Most affected assets", key: "assetCount", dir: "desc" }, { id: "seen", label: "Recently seen", key: "lastSeen", dir: "desc" }],
};

type Mode = "table" | "graph" | "shared";
const LAST_SEEN = [{ value: "1", label: "Last 24 hours" }, { value: "7", label: "Last 7 days" }, { value: "30", label: "Last 30 days" }, { value: "old7", label: "Not seen for 7+ days" }];
const CRIT_LABEL: Record<string, string> = { "1": "1 · Low", "2": "2 · Moderate", "3": "3 · Important", "4": "4 · High", "5": "5 · Crown jewel" };
const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");

function lastSeenOk(sel: string, iso: unknown) {
  if (!iso) return false;
  const d = (Date.now() - new Date(String(iso)).getTime()) / 86_400_000;
  return sel === "old7" ? d > 7 : d <= Number(sel);
}

/**
 * In live mode the device views open on the backend's list of every asset (LiveAssets: paged,
 * sorted and filtered by the server, with the inventory's own columns). The explorer below, with its
 * graph, smart classes and bulk edits, works on the assets loaded in the browser and stays one click away.
 */
export function Explorer({ view }: { view: ExplorerView }) {
  const [mode, setMode] = useLocalState<"all" | "explorer">("assets.live.mode", "all");
  if (!isLive() || (view !== "all" && view !== "devices")) return <EntityExplorer view={view} />;
  const modeSwitch = (
    <Seg size="sm" value={mode} onChange={setMode} options={[{ value: "all", label: "Every asset" }, { value: "explorer", label: "Explorer" }]} />
  );
  if (mode === "explorer") return <EntityExplorer view={view} modeSwitch={modeSwitch} />;
  return (
    <div className="page as-page">
      <PageHeader title={VIEWS[view].title} actions={modeSwitch} />
      <LiveAssets />
    </div>
  );
}

function EntityExplorer({ view, modeSwitch }: { view: ExplorerView; modeSwitch?: ReactNode }) {
  const cfg = VIEWS[view];
  const g = useEntities();
  const ous = ousSlice.use();
  const toast = useToast();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const base = useMemo(() => g.records.filter((r) => cfg.classes.includes(r._class)), [g.records, cfg.classes]);

  // initial filters may come from the URL (?nhi=1&aiPlatform=OpenAI&public=1)
  const [init] = useState(() => {
    const filters: Record<string, string[]> = {};
    const extra: string[] = [];
    params.forEach((raw, k) => {
      if (["id", "q", "view", "vuln"].includes(k)) return;
      const key = k === "lastSeen" ? "lastSeen" : resolveProp(k);
      if (!key) return;
      const p = PROP_BY_KEY.get(key);
      let val = raw;
      if (key === "lastSeen") val = raw;
      else if (p?.type === "boolean") val = /^(1|true|yes)$/i.test(raw) ? (p.boolLabels?.[0] ?? "Yes") : (p.boolLabels?.[1] ?? "No");
      else if (p?.truthy && /^(1|0|true|false)$/i.test(raw)) val = /^(1|true)$/i.test(raw) ? p.truthy : base.map((r) => String(r[key] ?? "")).find((s) => s && s !== p.truthy) ?? raw;
      else { const opt = new Set(base.flatMap((r) => chipValues(key, r))); val = [...opt].find((o) => norm(o) === norm(raw)) ?? raw; }
      filters[key] = [...(filters[key] ?? []), val];
      if (!cfg.chips.some(([c]) => c === key)) extra.push(key);
    });
    return { filters, extra };
  });
  const [filters, setFilters] = useState<Record<string, string[]>>(init.filters);
  const [extra, setExtra] = useState<string[]>(init.extra);
  const [match, setMatch] = useState<"all" | "any">("all");
  const canShare = view === "all" || view === "devices";
  const [storedMode, setStoredMode] = useLocalState<Mode>(`assets.mode.${view}`, "table");
  const [urlShared, setUrlShared] = useState(() => canShare && params.get("view") === "shared-ips");
  const mode: Mode = urlShared ? "shared" : storedMode === "shared" && !canShare ? "table" : storedMode;
  const setMode = (m: Mode) => { setUrlShared(false); setStoredMode(m); };
  const [sortId, setSortId] = useLocalState<string>(`assets.sort.${view}`, SORTS[view][0].id);
  const sortOpt = SORTS[view].find((o) => o.id === sortId) ?? SORTS[view][0];
  const [findOpen, setFindOpen] = useState(false);
  const [q, setQ] = useState("");
  const [selecting, setSelecting] = useState(false);
  const [selected, setSelected] = useState<string[]>([]);
  const [visible, setVisible] = useLocalState<string[]>(`assets.cols.v2.${view}`, cfg.cols);
  const [vulnId, setVulnId] = useState<string | null>(params.get("vuln"));
  const [saveOpen, setSaveOpen] = useState(false);
  const assetId = params.get("id");

  const chipKeys = [...cfg.chips.map(([k]) => k), ...extra.filter((k) => !cfg.chips.some(([c]) => c === k))];
  const options = useMemo(() => {
    const out: Record<string, { value: string; label: string; count: number }[]> = {};
    for (const k of chipKeys) {
      if (k === "lastSeen") { out[k] = LAST_SEEN.map((o) => ({ ...o, count: base.filter((r) => lastSeenOk(o.value, r.lastSeen)).length })); continue; }
      const counts = new Map<string, number>();
      for (const r of base) for (const v of chipValues(k, r)) counts.set(v, (counts.get(v) ?? 0) + 1);
      out[k] = [...counts.entries()].sort((a, b) => (k === "criticality" ? Number(b[0]) - Number(a[0]) : b[1] - a[1])).slice(0, 60)
        .map(([v, c]) => ({ value: v, label: k === "criticality" ? CRIT_LABEL[v] ?? v : v === "(none)" && PROP_BY_KEY.get(k)?.classes.length === 1 && PROP_BY_KEY.get(k)?.classes[0] === "UnifiedDevice" && cfg.classes.length > 1 ? "Not a device" : v, count: c }));
    }
    return out;
  }, [base, chipKeys.join("|")]); // eslint-disable-line react-hooks/exhaustive-deps

  const active = Object.entries(filters).filter(([, v]) => v.length > 0);
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return base.filter((r) => {
      if (active.length) {
        const test = ([k, vals]: [string, string[]]) => k === "lastSeen" ? vals.some((v) => lastSeenOk(v, r.lastSeen)) : chipValues(k, r).some((x) => vals.includes(x));
        if (match === "all" ? !active.every(test) : !active.some(test)) return false;
      }
      if (s) {
        const hay = [r.displayName, r.hostname, r.ip, r.email, r.title, r.deviceId, r.osVersion, r.product, r.macAddress].filter(Boolean).join(" ").toLowerCase();
        if (!hay.includes(s)) return false;
      }
      return true;
    });
  }, [base, filters, match, q]); // eslint-disable-line react-hooks/exhaustive-deps

  const allCols = PROPS.filter((p) => p.classes.some((c) => cfg.classes.includes(c))).map((p) => p.key);
  const shownKeys = visible.filter((k) => allCols.includes(k));
  // sort presets work even when their column is hidden
  const cols = [...columnsFor(shownKeys), ...columnsFor(SORTS[view].map((o) => o.key).filter((k, i, l) => !shownKeys.includes(k) && l.indexOf(k) === i)).map((c) => ({ ...c, hidden: true }))];
  const groups = useMemo(() => (canShare ? sharedIpGroups(g) : []), [g, canShare]);
  const visibleGroups = useMemo(() => { const ids = new Set(rows.map((r) => r.id)); return groups.filter((gr) => gr.members.some((m) => ids.has(m.id))); }, [groups, rows]);
  const graph = useMemo(() => (mode === "graph" ? relationshipGraph(rows, g, 60) : { nodes: [], edges: [] }), [mode, rows, g]);

  const openRow = (r: Rec) => {
    if (selecting) { setSelected((s) => (s.includes(r.id) ? s.filter((x) => x !== r.id) : [...s, r.id])); return; }
    if (r._class === "UnifiedVulnerability") setVulnId(r.id);
    else openAsset(r.id);
  };
  const closeAsset = () => { const p = new URLSearchParams(params); p.delete("id"); setParams(p); };
  const setChip = (k: string, v: string[]) => setFilters((f) => ({ ...f, [k]: v }));
  const clear = () => {
    setFilters({}); setExtra([]); setQ("");
    // keep the open drawer and the shared-IP view; drop URL filters
    const keep: Record<string, string> = {};
    if (assetId) keep.id = assetId;
    const v = params.get("view"); if (v) keep.view = v;
    if ([...params.keys()].some((k) => k !== "id" && k !== "view")) setParams(keep);
  };
  const openAsset = (id: string) => { const p = new URLSearchParams(params); p.set("id", id); setParams(p); };

  const filterQuery = () => {
    const cls = cfg.classes.length === 1 ? cfg.classes[0] : "*";
    const parts = active.map(([k, vals]) => {
      const terms = vals.map((v) => {
        if (k === "lastSeen") return v === "old7" ? "lastSeen > 7" : `lastSeen <= ${v}`;
        const p = PROP_BY_KEY.get(k);
        if (v === "(none)") return `${k} = null`;
        if (p?.type === "boolean") return `${k} = ${p.boolLabels ? String(v === p.boolLabels[0]) : String(v === "Yes")}`;
        return termToText(k, "=", v);
      });
      return terms.length > 1 ? `(${terms.join(" OR ")})` : terms[0];
    });
    if (q.trim()) parts.push(`displayName ~= '${q.trim().replace(/'/g, "")}'`);
    return `FIND ${cls}${parts.length ? ` WITH ${parts.join(match === "all" ? " AND " : " OR ")}` : ""}`;
  };

  const toolbarProps = {
    mode, setMode, canShare, findOpen, setFindOpen, q, setQ, selecting, setSelecting: (b: boolean) => { setSelecting(b); if (!b) setSelected([]); },
    visible, setVisible, allCols, defaults: cfg.cols, count: mode === "shared" ? visibleGroups.length : rows.length, countLabel: mode === "shared" ? "shared IPs" : "entities",
    sorts: mode === "table" ? SORTS[view] : undefined, sortId: sortOpt.id, setSortId,
    onCopy: async () => { const ok = await copyText(toCsv(csvRows(rows, shownKeys))); toast(ok ? `Copied ${rows.length} rows as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); },
  };
  const selRows = rows.filter((r) => selected.includes(r.id));
  const patchAssets = (fn: (a: ReturnType<typeof assetsSlice.get>[number]) => typeof a, live?: Parameters<typeof liveSaveAssets>[1]) => {
    const ids = new Set(selected);
    assetsSlice.set((list) => list.map((a) => (ids.has(a.id) ? fn(a) : a)));
    // Live mode: fields the backend stores are saved there (it rescores the vulnerabilities on those hosts).
    if (live && isLive()) void liveSaveAssets([...ids], live);
  };

  return (
    <div className="page as-page">
      <PageHeader title={cfg.title}
        actions={<>
          {modeSwitch}
          <button className="btn sm" onClick={() => openInSearch(filterQuery(), nav)}><Icon name="terminal" size={14} /> Open as query</button>
          {view !== "vulnerabilities" && <button className="btn sm primary" onClick={() => setSaveOpen(true)}><Icon name="layers" size={14} /> Save as smart class</button>}
        </>} />

      <div className="row wrap as-chips">
        {chipKeys.map((k) => {
          const label = cfg.chips.find(([c]) => c === k)?.[1] ?? PROP_BY_KEY.get(k)?.label ?? k;
          return (
            <span key={k} className="row" style={{ gap: 0 }}>
              <FilterChip label={label} options={options[k] ?? []} selected={filters[k] ?? []} onChange={(v) => setChip(k, v)} searchable={(options[k]?.length ?? 0) > 8} />
              {extra.includes(k) && <button className="icon-btn sm" aria-label={`Remove ${label} filter`} onClick={() => { setExtra((e) => e.filter((x) => x !== k)); setChip(k, []); }}><Icon name="x" size={12} /></button>}
            </span>
          );
        })}
        {canShare && (
          <button className={cx("fchip as-quick", mode === "shared" && "active on")} onClick={() => setMode(mode === "shared" ? "table" : "shared")} title="IPs reported by more than one asset. They are kept as separate assets.">
            <Icon name="link" size={14} /> Shared IPs <span className="chip-count">{groups.length}</span>
          </button>
        )}
        <Popover width={260} trigger={({ toggle }) => <button className="fchip" onClick={toggle}><Icon name="plus" size={14} /> Add filter</button>}>
          {(close) => <AddFilter classes={cfg.classes} exclude={chipKeys} onPick={(k) => { setExtra((e) => [...e, k]); close(); }} />}
        </Popover>
        <span className="row" style={{ gap: 8, marginLeft: 4 }}>
          <span className="muted small">Match</span>
          <Seg size="sm" value={match} onChange={setMatch} options={[{ value: "all", label: "All" }, { value: "any", label: "Any" }]} />
        </span>
        {(active.length > 0 || extra.length > 0 || q) && <button className="btn ghost sm" onClick={clear}><Icon name="x" size={14} /> Clear filters</button>}
      </div>

      {selecting && selected.length > 0 && (
        <div className="bulkbar">
          <span className="strong">{selected.length} selected</span>
          <span className="grow" />
          {view !== "vulnerabilities" && (
            <Popover align="right" width={260} trigger={({ toggle }) => <button className="btn sm" onClick={toggle}><Icon name="users" size={14} /> Set owner org unit</button>}>
              {(close) => ous.map((o) => (
                <button key={o.id} className="menu-item" onClick={() => {
                  patchAssets((a) => ({ ...a, ou: o.id, owner: o.ownerEmail ?? a.owner }), o.ownerEmail ? { owner: o.ownerEmail } : undefined);
                  logActivity(`set the owner org unit of ${selected.length} assets to ${o.name}`);
                  toast(`${selected.length} assets now owned by ${o.name}`); close();
                }}><span className="grow">{o.name}</span><span className="faint small">{o.type}</span></button>
              ))}
            </Popover>
          )}
          {view !== "vulnerabilities" && (
            <Popover align="right" width={220} trigger={({ toggle }) => <button className="btn sm" onClick={toggle}><Icon name="target" size={14} /> Set criticality</button>}>
              {(close) => [5, 4, 3, 2, 1].map((c) => (
                <button key={c} className="menu-item" onClick={() => { patchAssets((a) => ({ ...a, criticality: c as 1 | 2 | 3 | 4 | 5 }), { criticality: c as 1 | 2 | 3 | 4 | 5 }); toast(`Criticality set to ${c} on ${selected.length} assets`); close(); }}>{CRIT_LABEL[String(c)]}</button>
              ))}
            </Popover>
          )}
          <Popover align="right" width={260} trigger={({ toggle }) => <button className="btn sm" onClick={toggle}><Icon name="bookmark" size={14} /> Add tag</button>}>
            {(close) => <TagForm onAdd={(t) => {
              const ids = new Set(selected);
              if (view === "vulnerabilities") vulnsSlice.set((l) => l.map((v) => (ids.has(v.id) && !v.tags.includes(t) ? { ...v, tags: [...v.tags, t] } : v)));
              else patchAssets((a) => (a.tags.includes(t) ? a : { ...a, tags: [...a.tags, t] }));
              logActivity(`tagged ${selected.length} ${view === "vulnerabilities" ? "vulnerabilities" : "assets"} with "${t}"`);
              toast(`Tagged ${selected.length} with "${t}"`); close();
            }} />}
          </Popover>
          <button className="btn sm" onClick={async () => { const ok = await copyText(toCsv(csvRows(selRows, visible))); toast(ok ? `Copied ${selRows.length} rows as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy as CSV</button>
          <button className="btn sm" onClick={() => setSelected([])}>Clear</button>
        </div>
      )}

      {mode === "table" ? (
        <div className="as-tblcard">
          <DataTable key={`${sortOpt.key}-${sortOpt.dir}`} rows={rows} columns={cols} rowKey={(r) => r.id} onRowClick={openRow} pageSize={20}
            selectable={selecting} selected={selected} onSelectedChange={setSelected}
            initialSort={{ key: sortOpt.key, dir: sortOpt.dir }}
            toolbar={<Toolbar {...toolbarProps} />}
            maxHeight="calc(100vh - 300px)" />
        </div>
      ) : mode === "graph" ? (
        <div className="card flat as-tblcard-graph">
          <div className="tbl-toolbar">
            <Toolbar {...toolbarProps} selecting={false} setSelecting={() => setMode("table")} onCopy={undefined} />
          </div>
          {rows.length > 24 && <div className="muted small" style={{ padding: "8px 14px 0" }}>Showing the first {Math.min(rows.length, 24)} of {rows.length.toLocaleString()} matches with their relationships. Add a filter to focus the graph.</div>}
          <div style={{ overflow: "hidden", borderRadius: "0 0 var(--radius-lg) var(--radius-lg)" }}>
            <RelationshipGraph nodes={graph.nodes} edges={graph.edges} height={560}
              onNodeClick={(n) => {
                if (n.cls === "UnifiedVulnerability") setVulnId(n.id);
                else if (n.cls === "LineOfBusiness") nav(`/lobs/${n.id}`);
                else openAsset(n.id);
              }} />
          </div>
        </div>
      ) : (
        <SharedIps groups={visibleGroups} total={groups.length} filtered={active.length > 0 || !!q} onOpen={openAsset} toolbar={<Toolbar {...toolbarProps} selecting={false} setSelecting={() => setMode("table")} onCopy={async () => {
          const ok = await copyText(toCsv(visibleGroups.flatMap((gr) => gr.members.map((m) => ({ ip: gr.ip, asset: m.displayName, line_of_business: String(m.lob), host_type: String(m.hostType ?? ""), node_type: String(m.nodeType ?? ""), identity_key: String(m.identityKey ?? "") })))));
          toast(ok ? `Copied ${visibleGroups.length} shared IPs as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert");
        }} />} />
      )}

      <AssetDrawer assetId={assetId} onClose={closeAsset} />
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <SaveClassModal open={saveOpen} onClose={() => setSaveOpen(false)} target={cfg.classes.length === 1 ? (cfg.classes[0] as "UnifiedDevice" | "UnifiedIdentity") : "*"} filters={active} match={match} count={rows.length} />
    </div>
  );
}

function Toolbar(p: {
  mode: Mode; setMode: (m: Mode) => void; canShare: boolean; findOpen: boolean; setFindOpen: (b: boolean) => void; q: string; setQ: (s: string) => void;
  selecting: boolean; setSelecting: (b: boolean) => void; visible: string[]; setVisible: (v: string[]) => void; allCols: string[]; defaults: string[]; count: number; countLabel: string;
  sorts?: SortOpt[]; sortId: string; setSortId: (s: string) => void; onCopy?: () => void;
}) {
  const modes: { value: Mode; label: string; icon: string }[] = [{ value: "table", label: "Table", icon: "table" }, { value: "graph", label: "Graph", icon: "graph" }, ...(p.canShare ? [{ value: "shared" as Mode, label: "Shared IPs", icon: "link" }] : [])];
  const cur = modes.find((m) => m.value === p.mode) ?? modes[0];
  const sort = p.sorts?.find((o) => o.id === p.sortId);
  return (
    <>
      <Popover width={200} trigger={({ toggle }) => (
        <button className="btn sm" onClick={toggle}><Icon name={cur.icon} size={14} /> {cur.label} <Icon name="chevronDown" size={12} /></button>
      )}>
        {(close) => modes.map((m) => (
          <button key={m.value} className="menu-item" onClick={() => { p.setMode(m.value); close(); }}>
            <Icon name={m.icon} size={16} /><span className="grow">{m.label}</span>{p.mode === m.value && <Icon name="check" size={14} />}
          </button>
        ))}
      </Popover>
      <span className="as-vsep" />
      {p.findOpen ? (
        <div className="search" style={{ width: 240, maxWidth: "100%" }}>
          <Icon name="search" size={15} />
          <input className="input sm" autoFocus placeholder="Find by name, IP, email…" value={p.q} onChange={(e) => p.setQ(e.target.value)} onKeyDown={(e) => { if (e.key === "Escape") { p.setQ(""); p.setFindOpen(false); } }} />
        </div>
      ) : <button className="btn sm ghost" onClick={() => p.setFindOpen(true)}><Icon name="search" size={14} /> Find</button>}
      {p.mode === "table" && <button className={cx("btn sm", p.selecting ? "primary" : "ghost")} onClick={() => p.setSelecting(!p.selecting)}><Icon name="checkSquare" size={14} /> {p.selecting ? "Done selecting" : "Select"}</button>}
      {p.sorts && (
        <Popover width={250} trigger={({ toggle }) => <button className="btn sm ghost" onClick={toggle}><Icon name="sort" size={14} /> {sort?.label ?? "Sort"} <Icon name="chevronDown" size={12} /></button>}>
          {(close) => (
            <>
              <div className="section-label" style={{ padding: "6px 10px 4px" }}>Sort rows by</div>
              {p.sorts!.map((o) => (
                <button key={o.id} className="menu-item" onClick={() => { p.setSortId(o.id); close(); }}>
                  <span className="grow">{o.label}</span>{o.id === p.sortId && <Icon name="check" size={14} />}
                </button>
              ))}
            </>
          )}
        </Popover>
      )}
      <span className="spacer" />
      <span className="muted small">{p.count.toLocaleString()} {p.countLabel}</span>
      <Popover align="right" width={280} trigger={({ toggle }) => <button className="icon-btn" onClick={toggle} aria-label="Table options" title="Columns and export"><Icon name="columns" /></button>}>
        {(close) => (
          <>
            {p.onCopy && <button className="menu-item" onClick={() => { p.onCopy!(); close(); }}><Icon name="copy" size={16} /> Copy {p.mode === "shared" ? "shared IPs" : "all rows"} as CSV</button>}
            {p.mode === "table" && (
              <>
                <div className="menu-sep" />
                <div className="row" style={{ padding: "4px 10px" }}><span className="section-label grow">Columns</span><button className="link small" onClick={() => p.setVisible(p.defaults)}>Reset</button></div>
                {[...p.allCols].sort((a, b) => Number(!p.visible.includes(a)) - Number(!p.visible.includes(b))).map((k) => {
                  const on = p.visible.includes(k);
                  return (
                    <button key={k} className="menu-item" onClick={() => p.setVisible(on ? p.visible.filter((x) => x !== k) : [...p.visible, k])}>
                      <input type="checkbox" className="checkbox" readOnly checked={on} tabIndex={-1} />
                      <span className="grow ellipsis">{headerFor(k)}</span>
                      {headerFor(k) !== (PROP_BY_KEY.get(k)?.label ?? k) && <span className="mono faint xs">{PROP_BY_KEY.get(k)?.label ?? k}</span>}
                    </button>
                  );
                })}
              </>
            )}
          </>
        )}
      </Popover>
    </>
  );
}

const REASON_LABEL: Record<SharedIpGroup["reasons"][number], { label: string; tone: string }> = {
  lob: { label: "Reused across lines of business", tone: "violet" },
  kvm: { label: "VM on KVM host IP", tone: "info" },
  device: { label: "Different device IDs", tone: "neutral" },
};

function SharedIps({ groups, total, filtered, onOpen, toolbar }: { groups: SharedIpGroup[]; total: number; filtered: boolean; onOpen: (id: string) => void; toolbar: ReactNode }) {
  const lobs = lobsSlice.use();
  const [limit, setLimit] = useState(25);
  const lobColor = (name: unknown) => lobs.find((l) => l.name === name)?.color ?? "var(--ink-4)";
  const assetsInvolved = groups.reduce((s, gr) => s + gr.members.length, 0);
  return (
    <div className="card flat as-tblcard-graph">
      <div className="tbl-toolbar">{toolbar}</div>
      <div className="as-shared-body">
        <div className="callout info as-shared-note">
          <Icon name="info" size={16} style={{ marginTop: 2, flex: "none" }} />
          <div className="small">
            <b>Kept separate, never merged on IP.</b> {groups.length} IP address{groups.length === 1 ? " is" : "es are"} reported by {assetsInvolved} assets{filtered ? " matching your filters" : ""}{filtered && total !== groups.length ? ` (${total} in the whole inventory)` : ""}.
            Assets are unified on line of business + stable device ID (agent ID, serial or cloud instance ID). Telco lines of business reuse the same private ranges, and VMs often answer on their KVM host's management IP, so an IP is never treated as an identity.
          </div>
        </div>
        {groups.length === 0 ? (
          <EmptyState icon="link" title="No shared IPs here" body={filtered ? "None of the assets that match your filters share an IP with another asset." : "Every device reports a unique IP address."} />
        ) : groups.slice(0, limit).map((gr) => (
          <section key={gr.ip} className="as-ipgroup">
            <div className="as-ipgroup-head">
              <span className="mono strong">{gr.ip}</span>
              <span className="chip-count">{gr.members.length} assets</span>
              {gr.reasons.map((k) => <span key={k} className={`badge tone-${REASON_LABEL[k].tone}`}>{REASON_LABEL[k].label}</span>)}
              <span className="spacer" />
              <span className="badge outline"><Icon name="checkCircle" size={12} />Shared IP, not merged</span>
            </div>
            <div className="tbl-wrap">
              <table className="tbl as-iptbl">
                <thead><tr><th>Asset</th><th>Line of business</th><th>Host type</th><th>Node type</th><th>Runs on</th><th>Identity key</th><th>Open vulns</th></tr></thead>
                <tbody>
                  {gr.members.map((m) => (
                    <tr key={m.id} className="clickable" onClick={() => onOpen(m.id)}>
                      <td>{renderCell("displayName", m)}</td>
                      <td><span className="row" style={{ gap: 6 }}><span className="as-lob-dot" style={{ ["--lob" as string]: lobColor(m.lob) }} /><span className="ellipsis" style={{ maxWidth: 140 }} title={String(m.lob)}>{String(m.lob)}</span></span></td>
                      <td><HostType value={m.hostType as string | undefined} /></td>
                      <td>{renderCell("nodeType", m)}</td>
                      <td>{m.hypervisorName ? <span className="ellipsis small" style={{ display: "inline-block", maxWidth: 150, verticalAlign: "middle" }} title={String(m.hypervisorName)}>{String(m.hypervisorName)}</span> : <span className="faint">—</span>}</td>
                      <td>{renderCell("identityKey", m)}</td>
                      <td>{renderCell("openVulnCount", m)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        ))}
        {groups.length > limit && <button className="btn sm" style={{ alignSelf: "center" }} onClick={() => setLimit(limit + 25)}>Show {Math.min(25, groups.length - limit)} more of {groups.length - limit}</button>}
      </div>
    </div>
  );
}

function AddFilter({ classes, exclude, onPick }: { classes: EntityClass[]; exclude: string[]; onPick: (k: string) => void }) {
  const [q, setQ] = useState("");
  const props = PROPS.filter((p) => p.classes.some((c) => classes.includes(c)) && !exclude.includes(p.key) && p.label.toLowerCase().includes(q.toLowerCase()));
  return (
    <>
      <div style={{ padding: 4 }}><input className="input sm" autoFocus placeholder="Filter on any property…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      {props.map((p) => <button key={p.key} className="menu-item" onClick={() => onPick(p.key)}><span className="mono small grow">{p.label}</span><span className="faint xs">{p.type}</span></button>)}
      {!props.length && <div className="muted small" style={{ padding: 10 }}>No more properties</div>}
    </>
  );
}

function TagForm({ onAdd }: { onAdd: (t: string) => void }) {
  const [t, setT] = useState("");
  const ok = t.trim().length > 0;
  return (
    <form className="col" style={{ padding: 8, gap: 8 }} onSubmit={(e) => { e.preventDefault(); if (ok) onAdd(t.trim().toLowerCase().replace(/\s+/g, "-")); }}>
      <input className="input sm" autoFocus placeholder="e.g. pci-scope" value={t} onChange={(e) => setT(e.target.value)} />
      <button className="btn sm primary" disabled={!ok}>Add tag</button>
    </form>
  );
}

function SaveClassModal({ open, onClose, target, filters, match, count }: { open: boolean; onClose: () => void; target: "UnifiedDevice" | "UnifiedIdentity" | "*"; filters: [string, string[]][]; match: "all" | "any"; count: number }) {
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const toast = useToast();
  const nav = useNavigate();
  const rules: Rule[] = filters.flatMap(([k, vals]) => vals.map((v) => {
    if (k === "lastSeen") return { id: uid("r"), prop: "lastSeen", op: v === "old7" ? ">" : "<=", value: v === "old7" ? "7" : v } as Rule;
    const p = PROP_BY_KEY.get(k);
    if (v === "(none)") return { id: uid("r"), prop: k, op: "missing", value: "" } as Rule;
    if (p?.type === "boolean") return { id: uid("r"), prop: k, op: "=", value: String(p.boolLabels ? v === p.boolLabels[0] : v === "Yes") } as Rule;
    return { id: uid("r"), prop: k, op: "=", value: v } as Rule;
  }));
  const multi = match === "all" && filters.some(([, v]) => v.length > 1);
  return (
    <Modal open={open} onClose={onClose} title="Save as smart class"
      footer={<><span className="muted small">{count} members today</span><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!name.trim() || multi} onClick={() => {
          const id = uid("sc");
          smartClassesSlice.set((l) => [...l, { id, name: name.trim(), description: desc.trim() || "Saved from the asset explorer.", target, match, rules, color: "#4f46e5", icon: "layers", owner: currentUser(), createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }]);
          logActivity(`created smart class "${name.trim()}"`);
          toast(`Smart class "${name.trim()}" saved`); onClose(); setName(""); setDesc(""); nav(`/assets/smart-classes/${id}`);
        }}>Save smart class</button></>}>
      <Field label="Name"><input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Unmanaged Windows servers" /></Field>
      <Field label="Description"><textarea className="textarea" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="What this group is for and who should look at it" /></Field>
      <div className="col" style={{ gap: 6 }}>
        <div className="section-label">Rules (match {match})</div>
        {rules.length ? rules.map((r) => <div key={r.id} className="codeblock" style={{ padding: "6px 12px" }}>{termToText(r.prop, r.op, r.value)}</div>) : <div className="muted small">No filters applied: every {target === "*" ? "asset" : target} becomes a member.</div>}
        {multi && <div className="callout warn small">A filter has several values while matching All. Keep one value per filter, or switch Match to Any, to save it as a smart class.</div>}
      </div>
    </Modal>
  );
}
