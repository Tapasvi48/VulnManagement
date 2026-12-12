/** Asset explorer: filter chips, table / graph views, find, bulk actions and a column picker. */
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { assetsSlice, logActivity, ousSlice, vulnsSlice } from "../../data/core";
import { openInSearch, smartClassesSlice, type Rule } from "../../data/assets";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { copyText, cx, DataTable, FilterChip, Modal, Field, PageHeader, Popover, Seg, toCsv, useLocalState, useToast } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { VulnDrawer } from "../../components/VulnDrawer";
import { chipValues, PROP_BY_KEY, PROPS, relationshipGraph, resolveProp, useEntities, type EntityClass, type Rec } from "./model";
import { columnsFor, csvRows } from "./cells";
import { RelationshipGraph } from "./Graph";
import { termToText } from "./query";

export type ExplorerView = "all" | "devices" | "identities" | "vulnerabilities";

interface ViewCfg { title: string; classes: EntityClass[]; chips: [string, string][]; cols: string[] }
const VIEWS: Record<ExplorerView, ViewCfg> = {
  all: {
    title: "All assets", classes: ["UnifiedDevice", "UnifiedIdentity"],
    chips: [["_class", "Class"], ["sources", "Source integration"], ["os", "OS type"], ["managed", "Managed"], ["lastSeen", "Last seen"], ["lob", "Line of business"], ["criticality", "Criticality"]],
    cols: ["displayName", "_class", "protected", "encrypted", "managed", "_type", "kind", "public", "ip", "os", "email", "lob", "owner", "criticality", "openVulnCount", "lastSeen"],
  },
  devices: {
    title: "UnifiedDevice", classes: ["UnifiedDevice"],
    chips: [["sources", "Source integration"], ["os", "OS type"], ["osVersion", "OS version"], ["encrypted", "Encrypted"], ["protected", "Protected"], ["managed", "Managed"], ["lastSeen", "Last seen"], ["lob", "Line of business"], ["criticality", "Criticality"]],
    cols: ["displayName", "_class", "protected", "encrypted", "managed", "_type", "deviceId", "hostname", "public", "macAddress", "ip", "os", "osVersion", "lob", "owner", "criticality", "openVulnCount", "lastSeen"],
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

const LAST_SEEN = [{ value: "1", label: "Last 24 hours" }, { value: "7", label: "Last 7 days" }, { value: "30", label: "Last 30 days" }, { value: "old7", label: "Not seen for 7+ days" }];
const CRIT_LABEL: Record<string, string> = { "1": "1 · Low", "2": "2 · Moderate", "3": "3 · Important", "4": "4 · High", "5": "5 · Crown jewel" };
const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");

function lastSeenOk(sel: string, iso: unknown) {
  if (!iso) return false;
  const d = (Date.now() - new Date(String(iso)).getTime()) / 86_400_000;
  return sel === "old7" ? d > 7 : d <= Number(sel);
}

export function Explorer({ view }: { view: ExplorerView }) {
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
  const [mode, setMode] = useLocalState<"table" | "graph">(`assets.mode.${view}`, "table");
  const [findOpen, setFindOpen] = useState(false);
  const [q, setQ] = useState("");
  const [selecting, setSelecting] = useState(false);
  const [selected, setSelected] = useState<string[]>([]);
  const [visible, setVisible] = useLocalState<string[]>(`assets.cols.${view}`, cfg.cols);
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
        .map(([v, c]) => ({ value: v, label: k === "criticality" ? CRIT_LABEL[v] ?? v : k === "owner" ? v : v, count: c }));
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
  const cols = columnsFor(visible.filter((k) => allCols.includes(k)));
  const graph = useMemo(() => (mode === "graph" ? relationshipGraph(rows, g, 60) : { nodes: [], edges: [] }), [mode, rows, g]);

  const openRow = (r: Rec) => {
    if (selecting) { setSelected((s) => (s.includes(r.id) ? s.filter((x) => x !== r.id) : [...s, r.id])); return; }
    if (r._class === "UnifiedVulnerability") setVulnId(r.id);
    else { const p = new URLSearchParams(params); p.set("id", r.id); setParams(p); }
  };
  const closeAsset = () => { const p = new URLSearchParams(params); p.delete("id"); setParams(p); };
  const setChip = (k: string, v: string[]) => setFilters((f) => ({ ...f, [k]: v }));
  const clear = () => { setFilters({}); setExtra([]); setQ(""); if ([...params.keys()].some((k) => k !== "id")) setParams(assetId ? { id: assetId } : {}); };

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

  const selRows = rows.filter((r) => selected.includes(r.id));
  const patchAssets = (fn: (a: ReturnType<typeof assetsSlice.get>[number]) => typeof a) => {
    const ids = new Set(selected);
    assetsSlice.set((list) => list.map((a) => (ids.has(a.id) ? fn(a) : a)));
  };

  return (
    <div className="page as-page">
      <PageHeader title={cfg.title}
        actions={<>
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
                  patchAssets((a) => ({ ...a, ou: o.id, owner: o.ownerEmail ?? a.owner }));
                  logActivity(`set the owner org unit of ${selected.length} assets to ${o.name}`);
                  toast(`${selected.length} assets now owned by ${o.name}`); close();
                }}><span className="grow">{o.name}</span><span className="faint small">{o.type}</span></button>
              ))}
            </Popover>
          )}
          {view !== "vulnerabilities" && (
            <Popover align="right" width={220} trigger={({ toggle }) => <button className="btn sm" onClick={toggle}><Icon name="target" size={14} /> Set criticality</button>}>
              {(close) => [5, 4, 3, 2, 1].map((c) => (
                <button key={c} className="menu-item" onClick={() => { patchAssets((a) => ({ ...a, criticality: c as 1 | 2 | 3 | 4 | 5 })); toast(`Criticality set to ${c} on ${selected.length} assets`); close(); }}>{CRIT_LABEL[String(c)]}</button>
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
        <DataTable rows={rows} columns={cols} rowKey={(r) => r.id} onRowClick={openRow} pageSize={20}
          selectable={selecting} selected={selected} onSelectedChange={setSelected}
          initialSort={view === "vulnerabilities" ? { key: "risk", dir: "desc" } : undefined}
          toolbar={<Toolbar {...{ mode, setMode, findOpen, setFindOpen, q, setQ, selecting, setSelecting: (b: boolean) => { setSelecting(b); if (!b) setSelected([]); }, visible, setVisible, allCols, defaults: cfg.cols, count: rows.length, onCopy: async () => { const ok = await copyText(toCsv(csvRows(rows, visible))); toast(ok ? `Copied ${rows.length} rows as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); } }} />}
          maxHeight="calc(100vh - 290px)" />
      ) : (
        <div className="card flat" style={{ overflow: "hidden" }}>
          <div className="tbl-toolbar">
            <Toolbar {...{ mode, setMode, findOpen, setFindOpen, q, setQ, selecting: false, setSelecting: () => setMode("table"), visible, setVisible, allCols, defaults: cfg.cols, count: rows.length, onCopy: undefined }} />
          </div>
          {rows.length > 24 && <div className="muted small" style={{ padding: "8px 14px 0" }}>Showing the first {Math.min(rows.length, 24)} of {rows.length.toLocaleString()} matches with their relationships. Add a filter to focus the graph.</div>}
          <RelationshipGraph nodes={graph.nodes} edges={graph.edges} height={560}
            onNodeClick={(n) => {
              if (n.cls === "UnifiedVulnerability") setVulnId(n.id);
              else if (n.cls === "LineOfBusiness") nav(`/lobs/${n.id}`);
              else { const p = new URLSearchParams(params); p.set("id", n.id); setParams(p); }
            }} />
        </div>
      )}

      <AssetDrawer assetId={assetId} onClose={closeAsset} />
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <SaveClassModal open={saveOpen} onClose={() => setSaveOpen(false)} target={cfg.classes.length === 1 ? (cfg.classes[0] as "UnifiedDevice" | "UnifiedIdentity") : "*"} filters={active} match={match} count={rows.length} />
    </div>
  );
}

function Toolbar(p: {
  mode: "table" | "graph"; setMode: (m: "table" | "graph") => void; findOpen: boolean; setFindOpen: (b: boolean) => void; q: string; setQ: (s: string) => void;
  selecting: boolean; setSelecting: (b: boolean) => void; visible: string[]; setVisible: (v: string[]) => void; allCols: string[]; defaults: string[]; count: number; onCopy?: () => void;
}) {
  return (
    <>
      <Popover width={180} trigger={({ toggle }) => (
        <button className="btn sm" onClick={toggle}><Icon name={p.mode === "table" ? "table" : "graph"} size={14} /> {p.mode === "table" ? "Table" : "Graph"} <Icon name="chevronDown" size={12} /></button>
      )}>
        {(close) => (["table", "graph"] as const).map((m) => (
          <button key={m} className="menu-item" onClick={() => { p.setMode(m); close(); }}>
            <Icon name={m === "table" ? "table" : "graph"} size={16} /><span className="grow">{m === "table" ? "Table" : "Graph"}</span>{p.mode === m && <Icon name="check" size={14} />}
          </button>
        ))}
      </Popover>
      <span className="as-vsep" />
      {p.findOpen ? (
        <div className="search" style={{ width: 240 }}>
          <Icon name="search" size={15} />
          <input className="input sm" autoFocus placeholder="Find by name, IP, email…" value={p.q} onChange={(e) => p.setQ(e.target.value)} onKeyDown={(e) => { if (e.key === "Escape") { p.setQ(""); p.setFindOpen(false); } }} />
        </div>
      ) : <button className="btn sm ghost" onClick={() => p.setFindOpen(true)}><Icon name="search" size={14} /> Find</button>}
      {p.mode === "table" && <button className={cx("btn sm", p.selecting ? "primary" : "ghost")} onClick={() => p.setSelecting(!p.selecting)}><Icon name="checkSquare" size={14} /> {p.selecting ? "Done selecting" : "Select"}</button>}
      <span className="spacer" />
      <span className="muted small">{p.count.toLocaleString()} entities</span>
      <Popover align="right" width={260} trigger={({ toggle }) => <button className="icon-btn" onClick={toggle} aria-label="Table options"><Icon name="more" /></button>}>
        {(close) => (
          <>
            {p.onCopy && <button className="menu-item" onClick={() => { p.onCopy!(); close(); }}><Icon name="copy" size={16} /> Copy all rows as CSV</button>}
            <div className="menu-sep" />
            <div className="row" style={{ padding: "4px 10px" }}><span className="section-label grow">Columns</span><button className="link small" onClick={() => p.setVisible(p.defaults)}>Reset</button></div>
            {p.allCols.map((k) => {
              const on = p.visible.includes(k);
              return (
                <button key={k} className="menu-item" onClick={() => p.setVisible(on ? p.visible.filter((x) => x !== k) : [...p.visible, k])}>
                  <input type="checkbox" className="checkbox" readOnly checked={on} tabIndex={-1} /> <span className="mono small">{PROP_BY_KEY.get(k)?.label ?? k}</span>
                </button>
              );
            })}
          </>
        )}
      </Popover>
    </>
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
          smartClassesSlice.set((l) => [...l, { id, name: name.trim(), description: desc.trim() || "Saved from the asset explorer.", target, match, rules, color: "#4f46e5", icon: "layers", owner: "tapasvi@telecomsec.io", createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }]);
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
