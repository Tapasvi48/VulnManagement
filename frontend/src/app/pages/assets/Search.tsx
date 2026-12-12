/** Query console: query language editor, results as table / graph / JSON, history and a saved query library. */
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ago, logActivity, personName } from "../../data/core";
import { queryHistorySlice, savedQueriesSlice, searchDraftSlice, smartClassesSlice, type SavedQuery } from "../../data/assets";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { ConfirmDialog, copyText, cx, DataTable, EmptyState, Field, Modal, PageHeader, Seg, Tabs, toCsv, useLocalState, useToast, type Column } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { VulnDrawer } from "../../components/VulnDrawer";
import { fmtValue, PROPS, relationshipGraph, useEntities, type GEdge, type GNode, type Rec } from "./model";
import { columnsFor, csvRows, ClassIcon } from "./cells";
import { RelationshipGraph } from "./Graph";
import { interpret, QueryError, runQuery, type QueryResult } from "./query";

const EXAMPLES: { label: string; q: string }[] = [
  { label: "Critical vulns on exposed crown jewels", q: "FIND UnifiedDevice WITH public = true AND criticality >= 4 THAT HAS UnifiedVulnerability WITH severity = 'Critical' RETURN displayName, ip, lob, owner LIMIT 50" },
  { label: "AI identities on OpenAI", q: "FIND UnifiedIdentity WITH nhi = true AND aiPlatform = 'OpenAI' RETURN displayName, nhiType, privileged, managed" },
  { label: "KEV vulns without a fix", q: "FIND UnifiedVulnerability WITH kev = true AND solutionStatus = 'solution_not_available'" },
  { label: "Devices owned by admins without MFA", q: "FIND UnifiedDevice THAT HAS UnifiedIdentity WITH privileged = true AND mfa = false" },
  { label: "Devices with no vulnerabilities", q: "FIND UnifiedDevice THAT NOT HAS UnifiedVulnerability RETURN displayName, os, lob" },
  { label: "Plain English: unmanaged devices", q: "unmanaged devices" },
];

type Mode = "table" | "graph" | "json";

export function SearchPage() {
  const g = useEntities();
  const toast = useToast();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const saved = savedQueriesSlice.use();
  const history = queryHistorySlice.use();
  const [last, setLast] = useLocalState("search.last", EXAMPLES[0].q);
  const [text, setText] = useState<string>(() => searchDraftSlice.get()?.query ?? params.get("q") ?? last);
  const [ran, setRan] = useState<{ src: string; via?: string } | null>(null);
  const [mode, setMode] = useLocalState<Mode>("search.mode", "table");
  const [side, setSide] = useState<"library" | "history">("library");
  const [saveOpen, setSaveOpen] = useState(false);
  const [refOpen, setRefOpen] = useState(false);
  const [delQ, setDelQ] = useState<SavedQuery | null>(null);
  const [assetId, setAssetId] = useState<string | null>(null);
  const [vulnId, setVulnId] = useState<string | null>(null);
  const ta = useRef<HTMLTextAreaElement>(null);

  const run = (src = text, record = true) => {
    const t = src.trim();
    if (!t) return;
    const alt = interpret(t);
    const q = alt ? alt.query : t;
    setRan({ src: q, via: alt?.via });
    setLast(t);
    if (!record) return;
    let count = 0, ok = true, ms = 1;
    try { const r = runQuery(q, g); count = r.total; ms = r.ms; } catch { ok = false; }
    queryHistorySlice.set((h) => [{ id: uid("h"), query: t, at: new Date().toISOString(), count, ms, ok }, ...h.filter((x) => x.query !== t)].slice(0, 40));
  };
  // run a query handed over by another page, or the ?q= param, once on open
  useEffect(() => {
    const draft = searchDraftSlice.get();
    if (draft) { setText(draft.query); run(draft.query); searchDraftSlice.set(null); }
    else if (params.get("q")) { run(params.get("q")!); setParams({}, { replace: true }); }
    else run(text, false);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const result = useMemo<{ res?: QueryResult; err?: QueryError }>(() => {
    if (!ran) return {};
    try { return { res: runQuery(ran.src, g) }; } catch (e) { return { err: e instanceof QueryError ? e : new QueryError(String(e)) }; }
  }, [ran, g]);

  const load = (q: string, go = true) => { setText(q); if (go) run(q); ta.current?.focus(); };
  const open = (r: Rec) => (r._class === "UnifiedVulnerability" ? setVulnId(r.id) : setAssetId(r.id));
  const res = result.res;
  const hasRel = !!res?.parsed.rels.some((r) => !r.negate);
  const cols: Column<Rec>[] = res ? [
    ...columnsFor(res.columns),
    ...(hasRel ? [{ key: "_rel", header: res.parsed.rels.filter((r) => !r.negate).map((r) => `${r.verb} ${r.target.length > 1 ? "*" : r.target[0]}`).join(", "), render: (r: Rec) => {
      const l = res.links.get(r.id) ?? [];
      return <span className="row" style={{ gap: 4 }}>{l.slice(0, 3).map((x) => <span key={x.id} className="tag" title={x.displayName}><ClassIcon cls={x._class} size={14} />{x.displayName.length > 18 ? x.displayName.slice(0, 17) + "…" : x.displayName}</span>)}{l.length > 3 && <span className="faint small">+{l.length - 3}</span>}</span>;
    }, sort: (r: Rec) => res.links.get(r.id)?.length ?? 0 }] : []),
  ] : [];

  const graph = useMemo(() => {
    if (!res || mode !== "graph") return { nodes: [] as GNode[], edges: [] as GEdge[] };
    if (!hasRel) return relationshipGraph(res.rows, g, 60);
    const nodes = new Map<string, GNode>(); const edges: GEdge[] = [];
    for (const r of res.rows.slice(0, 24)) {
      nodes.set(r.id, { id: r.id, label: r.displayName, cls: r._class });
      for (const x of (res.links.get(r.id) ?? []).slice(0, 4)) {
        if (nodes.size >= 60 && !nodes.has(x.id)) break;
        nodes.set(x.id, { id: x.id, label: x.displayName, cls: x._class });
        edges.push({ a: r.id, b: x.id, label: res.parsed.rels[0]?.verb ?? "HAS" });
      }
    }
    return { nodes: [...nodes.values()], edges };
  }, [res, mode, hasRel, g]);

  const isAssetOnly = res && res.parsed.target.every((c) => c !== "UnifiedVulnerability") && res.parsed.rels.length === 0;

  return (
    <div className="page as-page">
      <PageHeader title="Search" actions={<>
        <button className="btn sm" onClick={() => setRefOpen(true)}><Icon name="info" size={14} /> Query reference</button>
        <button className="btn sm" onClick={() => setSaveOpen(true)} disabled={!text.trim()}><Icon name="bookmark" size={14} /> Save query</button>
      </>} />
      <div className="as-search-grid">
        <div className="col" style={{ gap: 16, minWidth: 0 }}>
          <section className="card as-editor">
            <div className="row as-editor-head">
              <Icon name="terminal" size={16} /><span className="strong grow">Query</span>
              <span className="faint small"><span className="kbd">Ctrl</span> + <span className="kbd">Enter</span> to run</span>
              <button className="btn sm primary" onClick={() => run()}><Icon name="play" size={14} /> Run</button>
            </div>
            <textarea ref={ta} className="as-query mono" spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} rows={4}
              placeholder="FIND UnifiedDevice WITH public = true THAT HAS UnifiedVulnerability WITH severity = 'Critical'   — or ask in plain English"
              onKeyDown={(e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); run(); } }} />
            <div className="row wrap as-examples">
              <span className="faint small">Try</span>
              {EXAMPLES.map((x) => <button key={x.label} className="as-ex-chip" onClick={() => load(x.q)}>{x.label}</button>)}
            </div>
          </section>

          {ran?.via && !result.err && (
            <div className="callout info" style={{ padding: "10px 14px" }}>
              <Icon name="sparkle" size={16} style={{ marginTop: 2 }} />
              <div className="grow small">Read as <b>{ran.via}</b>: <span className="mono">{ran.src}</span></div>
              <button className="btn sm" onClick={() => setText(ran.src)}>Edit as query</button>
            </div>
          )}

          {result.err ? (
            <div className="callout warn">
              <Icon name="alert" size={18} style={{ marginTop: 2 }} />
              <div className="grow">
                <div className="strong">The query could not run</div>
                <div className="small" style={{ color: "var(--ink-2)" }}>{result.err.message}</div>
                {result.err.pos !== undefined && ran && <pre className="as-caret mono">{ran.src}{"\n"}{" ".repeat(result.err.pos)}^</pre>}
              </div>
              <button className="btn sm" onClick={() => setRefOpen(true)}>Syntax help</button>
            </div>
          ) : res ? (
            <section className="card flat" style={{ overflow: "hidden" }}>
              <div className="tbl-toolbar">
                <span className="strong">{res.total.toLocaleString()} result{res.total === 1 ? "" : "s"}</span>
                {res.parsed.limit && res.total > res.rows.length && <span className="muted small">showing {res.rows.length} (LIMIT {res.parsed.limit})</span>}
                <span className="faint small">{res.ms} ms</span>
                <span className="spacer" />
                {isAssetOnly && (
                  <button className="btn sm ghost" onClick={() => {
                    const c = res.parsed.cond;
                    const flat = !c ? [] : c.kind === "term" ? [c] : c.items.every((x) => x.kind === "term") ? c.items : null;
                    if (!flat) { toast("Nested AND/OR can't become a smart class. Simplify the query first.", "alert"); return; }
                    const id = uid("sc");
                    const target = res.parsed.target.length === 1 ? (res.parsed.target[0] as "UnifiedDevice" | "UnifiedIdentity") : "*";
                    smartClassesSlice.set((l) => [...l, { id, name: `Saved search ${l.length + 1}`, description: `Created from the query console: ${ran?.src}`, target, match: c && c.kind === "or" ? "any" : "all",
                      rules: flat.map((t) => t.kind === "term" ? { id: uid("r"), prop: t.prop, op: t.value === null ? (t.op === "=" ? "missing" : "exists") : t.op, value: t.value === null ? "" : String(t.value) } : { id: uid("r"), prop: "displayName", op: "exists", value: "" }),
                      color: "#2563eb", icon: "terminal", owner: "tapasvi@telecomsec.io", createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }]);
                    toast("Saved as a smart class"); nav(`/assets/smart-classes/${id}`);
                  }}><Icon name="layers" size={14} /> Save as smart class</button>
                )}
                <button className="btn sm ghost" onClick={async () => { const ok = await copyText(toCsv(csvRows(res.rows, res.columns))); toast(ok ? `Copied ${res.rows.length} rows as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy CSV</button>
                <Seg size="sm" value={mode} onChange={setMode} options={[{ value: "table", label: "Table" }, { value: "graph", label: "Graph" }, { value: "json", label: "JSON" }]} />
              </div>
              {mode === "table" && (
                <div className="as-flush">
                  <div className="as-tblcard"><DataTable rows={res.rows} columns={cols} rowKey={(r) => r.id} onRowClick={open} pageSize={25} maxHeight="calc(100vh - 430px)"
                    empty={<EmptyState title="No entities match" body="Loosen a condition, or check the property names in the query reference." />} /></div>
                </div>
              )}
              {mode === "graph" && <RelationshipGraph nodes={graph.nodes} edges={graph.edges} height={520} onNodeClick={(n) => { if (n.cls === "LineOfBusiness") nav(`/lobs/${n.id}`); else if (n.cls === "UnifiedVulnerability") setVulnId(n.id); else setAssetId(n.id); }} />}
              {mode === "json" && (
                <pre className="codeblock as-json">{JSON.stringify(res.rows.slice(0, 50).map((r) => ({ _id: r.id, _class: r._class, ...Object.fromEntries(res.columns.filter((k) => k !== "_class").map((k) => [k, r[k] ?? null])), ...(hasRel ? { _related: (res.links.get(r.id) ?? []).map((x) => x.displayName) } : {}) })), null, 2)}{res.rows.length > 50 ? `\n// … ${res.rows.length - 50} more` : ""}</pre>
              )}
            </section>
          ) : null}
        </div>

        <aside className="card as-side">
          <Tabs value={side} onChange={setSide} tabs={[{ value: "library", label: "Saved queries", count: saved.length }, { value: "history", label: "History", count: history.length }]} style={{ padding: "0 12px" }} />
          <div className="as-side-body">
            {side === "library" ? (
              saved.length ? saved.slice().sort((a, b) => Number(!!b.pinned) - Number(!!a.pinned)).map((s) => (
                <div key={s.id} className="as-saved" onClick={() => load(s.query)}>
                  <div className="row" style={{ gap: 6 }}>
                    {s.pinned && <Icon name="pin" size={13} style={{ color: "var(--accent)" }} />}
                    <span className="strong grow ellipsis" style={{ fontSize: 13 }}>{s.name}</span>
                    <button className="icon-btn sm" title={s.pinned ? "Unpin" : "Pin"} onClick={(e) => { e.stopPropagation(); savedQueriesSlice.set((l) => l.map((x) => (x.id === s.id ? { ...x, pinned: !x.pinned } : x))); }}><Icon name={s.pinned ? "pinOff" : "pin"} size={13} /></button>
                    <button className="icon-btn sm" title="Delete" onClick={(e) => { e.stopPropagation(); setDelQ(s); }}><Icon name="trash" size={13} /></button>
                  </div>
                  <div className="muted small">{s.description}</div>
                  <div className="mono xs faint as-clamp">{s.query}</div>
                  <div className="row xs faint" style={{ gap: 6 }}>{s.tags.map((t) => <span key={t} className="tag" style={{ height: 18, fontSize: 11 }}>{t}</span>)}<span className="grow" />{personName(s.owner)}</div>
                </div>
              )) : <EmptyState icon="bookmark" title="No saved queries" body="Save a query to reuse it and share it with the team." />
            ) : (
              history.length ? (
                <>
                  {history.map((h) => (
                    <div key={h.id} className={cx("as-saved", !h.ok && "err")} onClick={() => load(h.query)}>
                      <div className="mono xs as-clamp" style={{ color: "var(--ink-2)" }}>{h.query}</div>
                      <div className="row xs faint" style={{ gap: 6 }}>{h.ok ? <span>{h.count} results</span> : <span style={{ color: "var(--crit)" }}>error</span>}<span>· {h.ms} ms</span><span className="grow" />{ago(h.at)}</div>
                    </div>
                  ))}
                  <button className="btn sm ghost" style={{ alignSelf: "center" }} onClick={() => { queryHistorySlice.set([]); toast("History cleared"); }}>Clear history</button>
                </>
              ) : <EmptyState icon="clock" title="No queries yet" body="Queries you run appear here." />
            )}
          </div>
        </aside>
      </div>

      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      {saveOpen && <SaveQueryModal query={interpret(text)?.query ?? text} onClose={() => setSaveOpen(false)} />}
      <ConfirmDialog open={!!delQ} onClose={() => setDelQ(null)} danger title="Delete saved query?" confirmLabel="Delete" body={<>“{delQ?.name}” is removed from the library for everyone.</>}
        onConfirm={() => { savedQueriesSlice.set((l) => l.filter((x) => x.id !== delQ?.id)); toast("Saved query deleted"); }} />
      <ReferenceModal open={refOpen} onClose={() => setRefOpen(false)} onPick={(q) => { load(q); setRefOpen(false); }} />
    </div>
  );
}

function SaveQueryModal({ query, onClose }: { query: string; onClose: () => void }) {
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [tags, setTags] = useState("");
  const toast = useToast();
  return (
    <Modal open onClose={onClose} title="Save query"
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim()} onClick={() => {
        savedQueriesSlice.set((l) => [{ id: uid("q"), name: name.trim(), description: desc.trim() || "Saved from the query console.", query, tags: tags.split(",").map((t) => t.trim().toLowerCase()).filter(Boolean), owner: "tapasvi@telecomsec.io", createdAt: new Date().toISOString() }, ...l]);
        logActivity(`saved query "${name.trim()}"`, undefined, "/search");
        toast("Query saved to the library"); onClose();
      }}>Save</button></>}>
      <Field label="Name"><input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Exposed crown jewels" /></Field>
      <Field label="Description"><input className="input" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="What it answers" /></Field>
      <Field label="Tags" hint="Comma separated"><input className="input" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="exposure, kev" /></Field>
      <div className="codeblock">{query}</div>
    </Modal>
  );
}

function ReferenceModal({ open, onClose, onPick }: { open: boolean; onClose: () => void; onPick: (q: string) => void }) {
  const [cls, setCls] = useState<"UnifiedDevice" | "UnifiedIdentity" | "UnifiedVulnerability">("UnifiedDevice");
  return (
    <Modal open={open} onClose={onClose} size="wide" title="Query reference">
      <div className="codeblock">{`FIND <Class | *> [WITH <conditions>]
  [THAT HAS | THAT NOT HAS <Class> [WITH <conditions>]]
  [RETURN prop, prop, ...] [LIMIT n]

conditions:  prop op value, joined with AND / OR, grouped with ( )
operators:   =  !=  >  >=  <  <=  ~= (contains)
values:      'text'  "text"  42  0.8  true  false  null
classes:     UnifiedDevice  UnifiedIdentity  UnifiedVulnerability  *`}</div>
      <div className="small muted">Text comparisons ignore case. <span className="mono">severity</span> compares by rank (Critical &gt; High &gt; Medium &gt; Low). Numbers against <span className="mono">lastSeen</span> mean days ago, so <span className="mono">lastSeen &gt; 7</span> finds stale assets. Anything that does not start with FIND is read as plain English.</div>
      <div className="row"><span className="strong grow">Properties</span><Seg size="sm" value={cls} onChange={setCls} options={[{ value: "UnifiedDevice", label: "Device" }, { value: "UnifiedIdentity", label: "Identity" }, { value: "UnifiedVulnerability", label: "Vulnerability" }]} /></div>
      <div className="as-prop-grid">
        {PROPS.filter((p) => p.classes.includes(cls)).map((p) => (
          <button key={p.key} className="as-prop" onClick={() => onPick(`FIND ${cls} WITH ${p.label} ${p.type === "number" ? ">= 1" : p.type === "boolean" ? "= true" : p.type === "date" ? "<= 7" : "!= null"}`)}>
            <span className="mono small strong">{p.label}</span><span className="faint xs">{p.type}{p.truthy ? ` · ${p.truthy}` : ""}</span>
          </button>
        ))}
      </div>
      <div className="faint xs">Click a property to start a query with it. Values: {fmtValue("public", true)} / {fmtValue("public", false)} for public, Managed / Unmanaged for managed.</div>
    </Modal>
  );
}
