/**
 * Node types (/configure/node-types): the registry that marks how critical each kind of network
 * element or host is. Risk scoring reads the effective level of every asset from here.
 */
import { Fragment, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { assetsSlice, logActivity, lobsSlice, riskSlice, vulnsSlice, sessionSlice, type Asset } from "../../data/core";
import {
  CRIT_LEVELS, CRIT_SOURCE_LABEL, DEFAULT_FACTORS, NODE_FACTORS, assessNode, presetFor, withAssessment, type NodeFactors, assetCritPinsSlice, buildCritIndex, critBaselineOf, critLabel, nodeTypeKey,
  nodeTypePolicySlice, nodeTypesSlice, noteCritBaseline, resolveCriticality, type AssetCritPin, type CritLevel, type NodeTypeDef, type OemOverride,
} from "../../data/governance";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import {
  Badge, ConfirmDialog, EmptyState, Field, FilterChip, Kpi, Modal, SearchInput, Seg, Select, copyText, cx, navigateTo, toCsv, useLocalState, useToast,
} from "../../ui/kit";
import { LevelPicker, Section, SettingsFrame, WeightPill } from "./common";

interface TypeRow {
  key: string; name: string; lob: string; def?: NodeTypeDef; isNew: boolean;
  oems: [string, number][]; assets: number; openVulns: number; lobs: string[];
  /** level a new type is scored with until classified */
  suggested: CritLevel; suggestedFrom: string;
}
const lobOrder = (lobs: string[], name: string) => { const i = lobs.indexOf(name); return i < 0 ? 99 : i; };

export function NodeTypesPage() {
  const types = nodeTypesSlice.use();
  const policy = nodeTypePolicySlice.use();
  const pins = assetCritPinsSlice.use();
  const assets = assetsSlice.use();
  const vulns = vulnsSlice.use();
  const lobs = lobsSlice.use();
  const cfg = riskSlice.use();
  const me = sessionSlice.useSelect((s) => s.userEmail);
  const toast = useToast();
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<"all" | "new" | "classified">("all");
  const [lobF, setLobF] = useState<string[]>([]);
  const [sel, setSel] = useState<string[]>([]);
  const [edit, setEdit] = useState<{ row?: TypeRow; name?: string } | null>(null);
  const [bulk, setBulk] = useState(false);
  const [pinOpen, setPinOpen] = useState(false);
  const [del, setDel] = useState<NodeTypeDef | null>(null);
  const [showHow, setShowHow] = useLocalState("st.nt.how", true);
  const lobNames = lobs.map((l) => l.name);

  noteCritBaseline(assets);
  const devices = useMemo(() => assets.filter((a) => a.class === "UnifiedDevice"), [assets]);

  /* ---------- registry rows: every node type seen in assets plus every registered type ---------- */
  const rows = useMemo<TypeRow[]>(() => {
    const byKey = new Map(types.map((t) => [nodeTypeKey(t.name), t]));
    const seen = new Map<string, { name: string; lobs: Map<string, number>; oems: Map<string, number>; assets: number; ids: Set<string> }>();
    for (const a of devices) {
      if (!a.nodeType?.trim()) continue;
      const k = nodeTypeKey(a.nodeType);
      let s = seen.get(k);
      if (!s) { s = { name: a.nodeType.trim(), lobs: new Map(), oems: new Map(), assets: 0, ids: new Set() }; seen.set(k, s); }
      s.assets++; s.ids.add(a.id);
      s.lobs.set(a.lob, (s.lobs.get(a.lob) ?? 0) + 1);
      if (a.oem) s.oems.set(a.oem, (s.oems.get(a.oem) ?? 0) + 1);
    }
    const typeOfAsset = new Map<string, string>();
    for (const [k, s] of seen) for (const id of s.ids) typeOfAsset.set(id, k);
    const vulnCount = new Map<string, number>();
    for (const v of vulns) {
      if (v.status === "resolved") continue;
      const ks = new Set<string>();
      for (const id of v.assetIds) { const k = typeOfAsset.get(id); if (k) ks.add(k); }
      ks.forEach((k) => vulnCount.set(k, (vulnCount.get(k) ?? 0) + 1));
    }
    const keys = new Set([...seen.keys(), ...byKey.keys()]);
    return [...keys].map((key) => {
      const def = byKey.get(key); const s = seen.get(key);
      const lobsSorted = s ? [...s.lobs].sort((a, b) => b[1] - a[1]).map(([l]) => l) : [];
      const lob = def?.lob ?? lobsSorted[0] ?? "Unassigned";
      const ld = policy.lobDefaults[lob];
      return {
        key, name: def?.name ?? s!.name, lob, def, isNew: !def,
        oems: s ? [...s.oems].sort((a, b) => b[1] - a[1]) : [], assets: s?.assets ?? 0, openVulns: vulnCount.get(key) ?? 0, lobs: lobsSorted,
        suggested: ld ?? policy.fallback, suggestedFrom: ld ? `${lob} default` : "fallback",
      };
    });
  }, [types, devices, vulns, policy]);

  const counts = { all: rows.length, new: rows.filter((r) => r.isNew).length, classified: rows.filter((r) => !r.isNew).length };
  const covered = devices.filter((a) => a.nodeType && types.some((t) => nodeTypeKey(t.name) === nodeTypeKey(a.nodeType))).length;
  const shown = rows.filter((r) => (status === "all" || (status === "new" ? r.isNew : !r.isNew))
    && (!lobF.length || lobF.includes(r.lob))
    && (!q || `${r.name} ${r.lob} ${r.oems.map((o) => o[0]).join(" ")} ${r.def?.description ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  // Order is fixed when the page opens, so editing a level never moves the row you are working on. It re-sorts on reload.
  const orderRef = useRef<Map<string, number> | null>(null);
  if (!orderRef.current && rows.length) {
    const sorted = [...rows].sort((a, b) => Number(b.isNew) - Number(a.isNew) || (b.def?.criticality ?? 0) - (a.def?.criticality ?? 0) || b.assets - a.assets);
    orderRef.current = new Map(sorted.map((r, i) => [r.key, i]));
  }
  const rank = (k: string) => orderRef.current?.get(k) ?? 1e6;
  const groups = useMemo(() => {
    const m = new Map<string, TypeRow[]>();
    for (const r of shown) { const l = m.get(r.lob) ?? []; l.push(r); m.set(r.lob, l); }
    for (const l of m.values()) l.sort((a, b) => rank(a.key) - rank(b.key) || a.name.localeCompare(b.name));
    return [...m].sort((a, b) => lobOrder(lobNames, a[0]) - lobOrder(lobNames, b[0]) || a[0].localeCompare(b[0]));
  }, [shown, lobNames]);
  const newRows = rows.filter((r) => r.isNew);

  /* ---------- writes ---------- */
  const now = () => new Date().toISOString();
  const saveDef = (d: NodeTypeDef, verb: string) => {
    nodeTypesSlice.set((l) => (l.some((x) => x.id === d.id) ? l.map((x) => (x.id === d.id ? d : x)) : [...l, d]));
    logActivity(`${verb} node type ${d.name}: level ${d.criticality} (${critLabel(d.criticality)}), weight ×${d.impactWeight.toFixed(2)}`, me, "/configure/node-types");
  };
  const setLevel = (r: TypeRow, level: CritLevel) => {
    if (r.def) {
      if (r.def.criticality === level) return;
      saveDef(applyLevel(r.def, level, "Set in the node type table"), "set");
      toast(`${r.name} set to level ${level} · ${critLabel(level)}`);
    } else {
      saveDef(newDef(r, level), "classified");
      toast(`${r.name} classified as level ${level} · ${critLabel(level)}`);
    }
  };
  const newDef = (r: TypeRow, level: CritLevel): NodeTypeDef => {
    const preset = presetFor(r.name);
    return applyLevel(withAssessment({
      id: uid("nt"), name: r.name, lob: r.lob, criticality: level, impactWeight: 1, description: preset?.description ?? "", oemOverrides: [], origin: "classified",
      factors: { ...(preset?.factors ?? DEFAULT_FACTORS) }, updatedAt: now(), updatedBy: me,
    }), level, preset ? "Suggested level" : "Line of business default");
  };
  const acceptSuggested = (list: TypeRow[]) => {
    const add = list.filter((r) => r.isNew).map((r) => newDef(r, r.suggested));
    if (!add.length) return;
    nodeTypesSlice.set((l) => [...l, ...add]);
    logActivity(`classified ${add.length} new node type${add.length === 1 ? "" : "s"} with their LOB defaults (${add.map((d) => d.name).join(", ")})`, me, "/configure/node-types");
    toast(`${add.length} node type${add.length === 1 ? "" : "s"} classified with the suggested level`);
  };
  const exportCsv = async () => {
    const ok = await copyText(toCsv(rows.map((r) => ({
      node_type: r.name, lob: r.lob, status: r.isNew ? "New - not classified" : "Classified", criticality: r.def?.criticality ?? r.suggested,
      impact_score: r.def?.impactScore ?? "", weight: (r.def?.impactWeight ?? 1).toFixed(2), oems: r.oems.map((o) => o[0]).join(" "), oem_overrides: r.def?.oemOverrides.map((o) => `${o.oem}=${o.criticality}`).join(" ") ?? "",
      assets: r.assets, open_vulnerabilities: r.openVulns,
    }))));
    toast(ok ? `Copied ${rows.length} node types as CSV` : "Copy failed — clipboard unavailable", ok ? "copy" : "alert");
  };

  /* ---------- explicit asset overrides ---------- */
  const idx = useMemo(() => buildCritIndex(types, policy, pins), [types, policy, pins]);
  const overrides = useMemo(() => {
    const out: { a: Asset; level: number; typeLevel?: number; kind: "pinned" | "asset"; pin?: AssetCritPin; baseline?: number }[] = [];
    const pinBy = new Map(pins.map((p) => [p.assetId, p]));
    const noPins = buildCritIndex(types, policy, []);
    for (const a of devices) {
      const r = resolveCriticality(a, idx);
      if (r.source !== "pinned" && r.source !== "asset") continue;
      const base = { ...a, criticality: (critBaselineOf(a.id) ?? a.criticality) as Asset["criticality"] };
      const typeLevel = resolveCriticality(base, noPins).level;
      out.push({ a, level: r.level, typeLevel, kind: r.source, pin: pinBy.get(a.id), baseline: critBaselineOf(a.id) });
    }
    return out.sort((x, y) => y.level - x.level || x.a.displayName.localeCompare(y.a.displayName));
  }, [devices, idx, pins, types, policy]);

  const allSelected = shown.length > 0 && shown.every((r) => sel.includes(r.key));

  return (
    <SettingsFrame id="node-types" wide title="Node types"
      sub="Every node type seen in the inventory, with its criticality level (1–5) and business-impact weight. Risk scoring reads these to decide how much an affected asset matters."
      actions={<>
        <button className="btn" onClick={exportCsv}><Icon name="copy" size={15} /> Copy as CSV</button>
        <button className="btn primary" onClick={() => setEdit({})}><Icon name="plus" size={15} /> Add node type</button>
      </>}>

      <div className="grid g4">
        <Kpi value={counts.all} label="Node types" icon="layers" meta={`${lobs.length} lines of business`} />
        <Kpi value={counts.classified} label="Classified" icon="checkCircle" tone="low" meta={`${types.filter((t) => t.oemOverrides.length).length} with OEM overrides`} />
        <Kpi value={counts.new} label="New — not classified" icon="flag" tone={counts.new ? "high" : "neutral"} meta={counts.new ? "Scored with their LOB default" : "Nothing waiting"} onClick={() => setStatus("new")} />
        <Kpi value={`${devices.length ? Math.round((covered / devices.length) * 100) : 0}%`} label="Devices on a classified type" icon="server" tone="info" meta={`${covered} of ${devices.length} devices`} />
      </div>

      {!cfg.useNodeTypes && (
        <div className="callout warn"><Icon name="alert" size={18} style={{ marginTop: 2 }} />
          <div className="grow"><div className="strong">Node type criticality is switched off in Risk configuration</div>
            <div className="muted">Scoring uses each asset's own criticality value until you switch it back on. <Link className="link" to="/configure/risk">Open Risk configuration</Link></div></div>
        </div>
      )}

      {newRows.length > 0 && (
        <div className="callout warn st-callout">
          <Icon name="flag" size={18} style={{ marginTop: 2 }} />
          <div className="grow" style={{ minWidth: 0 }}>
            <div className="strong">{newRows.length} new node type{newRows.length === 1 ? "" : "s"} not classified yet</div>
            <div className="muted">
              {newRows.slice(0, 6).map((r) => `${r.name} (${r.lob}, ${r.assets} asset${r.assets === 1 ? "" : "s"})`).join(" · ")}{newRows.length > 6 ? ` · +${newRows.length - 6} more` : ""}.
              {" "}Until someone sets a level they are scored with their line of business default, so they are never left out of prioritization.
            </div>
          </div>
          <div className="row" style={{ gap: 8, flexWrap: "wrap", justifyContent: "flex-end" }}>
            <button className="btn sm" onClick={() => { setStatus("new"); setSel(newRows.map((r) => r.key)); }}>Review</button>
            <button className="btn sm primary" onClick={() => acceptSuggested(newRows)}>Accept suggested levels</button>
          </div>
        </div>
      )}

      <div className="card st-how">
        <div className="row" style={{ gap: 10 }}>
          <Icon name="info" size={18} />
          <div className="st-h2 grow">How criticality is assigned</div>
          <button className="btn sm ghost" onClick={() => setShowHow(!showHow)}>{showHow ? "Hide" : "Show"}<Icon name={showHow ? "chevronUp" : "chevronDown"} size={14} /></button>
        </div>
        {showHow && (
          <div className="st-how-body">
            <ol className="st-steps">
              <li><b>Every device carries a node type</b> from its source — scanner, CMDB or the LOB inventory import (for example HSS, MME, Domain controller).</li>
              <li><b>Seven business-impact factors mark the type:</b> subscriber impact, service impact, data sensitivity (PII/CPNI, call records, Ki/OPc), regulatory exposure, network exposure, redundancy and revenue. They add up to a score out of 100, which sets the level (1 minimal to 5 crown jewel) and the weight (×0.60–×1.45). You can override the level with a reason, and a per-OEM override can change it for one vendor's boxes.</li>
              <li><b>A new node type is flagged “New — not classified”</b> the first time an asset reports it. Until someone classifies it, it is scored with the default level of its line of business{Object.keys(policy.lobDefaults).length ? ` (e.g. ${Object.entries(policy.lobDefaults).slice(0, 2).map(([l, v]) => `${l} ${v}`).join(", ")})` : ""}, or level {policy.fallback} if the LOB has none, with weight ×1.00. Classify it here inline, in bulk, or accept the suggestion.</li>
              <li><b>An explicit asset value wins.</b> If someone pins an asset below, or changes the criticality on the asset itself (asset drawer, bulk edit, inventory import), that value is used instead of the node type.</li>
              <li><b>Scoring</b> turns the level into a multiplier (<Link className="link" to="/configure/risk">Risk configuration</Link>: level 5 = ×{(cfg.criticalityMultipliers["5"] ?? 1).toFixed(2)}, level 1 = ×{(cfg.criticalityMultipliers["1"] ?? 1).toFixed(2)}) and multiplies it by the weight in the asset-context layer.</li>
            </ol>
            <div className="st-prec" aria-label="Precedence">
              <div className="section-label">Precedence (first match wins)</div>
              {["Asset pinned or set on the asset", "OEM override on the node type", "Node type level", "LOB default for a new type", `Fallback level ${policy.fallback}`].map((t, i) => (
                <div key={t} className="st-prec-step"><span className="n">{i + 1}</span><span className="ellipsis" title={t}>{t}</span></div>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="row wrap" style={{ gap: 10 }}>
        <SearchInput value={q} onChange={setQ} placeholder="Search node types, OEMs" />
        <Seg size="sm" value={status} onChange={(v) => setStatus(v)} options={[
          { value: "all", label: `All ${counts.all}` }, { value: "new", label: `New ${counts.new}` }, { value: "classified", label: `Classified ${counts.classified}` },
        ]} />
        <FilterChip label="Line of business" options={[...new Set(rows.map((r) => r.lob))].sort((a, b) => lobOrder(lobNames, a) - lobOrder(lobNames, b))} selected={lobF} onChange={setLobF} />
        <span className="spacer" />
        {sel.length > 0 && <>
          <span className="muted small">{sel.length} selected</span>
          <button className="btn sm ghost" onClick={() => setSel([])}>Clear</button>
          <button className="btn sm primary" onClick={() => setBulk(true)}><Icon name="target" size={14} /> Classify selected</button>
        </>}
      </div>

      <div className="card flat st-nt-card">
        <div className="tbl-wrap">
          <table className="tbl st-nt">
            <thead><tr>
              <th className="w-check"><input type="checkbox" className="checkbox" aria-label="Select all shown" checked={allSelected}
                onChange={() => setSel(allSelected ? sel.filter((k) => !shown.some((r) => r.key === k)) : [...new Set([...sel, ...shown.map((r) => r.key)])])} /></th>
              <th>Node type</th><th>OEMs</th><th style={{ textAlign: "right" }}>Assets</th><th style={{ textAlign: "right" }}>Open vulns</th>
              <th>Criticality</th><th>Business impact</th><th>OEM overrides</th><th style={{ width: 120 }} />
            </tr></thead>
            <tbody>
              {groups.map(([lob, list]) => {
                const ld = policy.lobDefaults[lob];
                return (
                  <Fragment key={lob}>
                    <tr className="st-grp"><td colSpan={9}>
                      <span className="row" style={{ gap: 10 }}>
                        <span className="st-dot" style={{ background: lobs.find((l) => l.name === lob)?.color ?? "var(--ink-4)" }} />
                        <b>{lob}</b><span className="faint">{list.length} type{list.length === 1 ? "" : "s"} · {list.reduce((s, r) => s + r.assets, 0)} assets</span>
                        <span className="spacer" />
                        <span className="faint">New types in this LOB start at level <b className="mono">{ld ?? policy.fallback}</b>{ld ? "" : " (fallback)"}</span>
                      </span>
                    </td></tr>
                    {list.map((r) => {
                      const on = sel.includes(r.key);
                      const lvl = r.def?.criticality;
                      return (
                        <tr key={r.key} className={cx("clickable", on && "selected", r.isNew && "st-new-row")} onClick={() => setEdit({ row: r })}>
                          <td className="w-check" onClick={(e) => e.stopPropagation()}><input type="checkbox" className="checkbox" aria-label={`Select ${r.name}`} checked={on} onChange={() => setSel(on ? sel.filter((k) => k !== r.key) : [...sel, r.key])} /></td>
                          <td style={{ maxWidth: 300 }}>
                            <div className="row" style={{ gap: 8, minWidth: 0 }}>
                              <span className="strong ellipsis" title={r.name}>{r.name}</span>
                              {r.isNew && <Badge tone="high">New — not classified</Badge>}
                              {r.def?.origin === "manual" && r.assets === 0 && <Badge tone="neutral">No assets yet</Badge>}
                            </div>
                            {(r.def?.description || r.isNew) && <div className="faint xs ellipsis" title={r.def?.description}>{r.isNew ? `Scored at level ${r.suggested} (${r.suggestedFrom}) until classified` : r.def?.description}</div>}
                          </td>
                          <td style={{ maxWidth: 220 }}>
                            <span className="row" style={{ gap: 4, minWidth: 0 }} title={r.oems.map(([o, n]) => `${o} (${n})`).join(", ")}>
                              {r.oems.slice(0, 3).map(([o]) => <span key={o} className="tag">{o}</span>)}
                              {r.oems.length > 3 && <span className="faint small">+{r.oems.length - 3}</span>}
                              {!r.oems.length && <span className="faint">—</span>}
                            </span>
                          </td>
                          <td className="mono" style={{ textAlign: "right" }}>{r.assets}</td>
                          <td className="mono" style={{ textAlign: "right" }}>{r.openVulns || <span className="faint">0</span>}</td>
                          <td><LevelPicker value={lvl} suggested={r.isNew ? r.suggested : undefined} label={`${r.name} criticality`} onChange={(l) => setLevel(r, l)} /></td>
                          <td style={{ maxWidth: 300 }}>{r.def ? <ImpactCell d={r.def} /> : <span className="faint small">Not assessed · ×1.00</span>}</td>
                          <td className="small">{r.def?.oemOverrides.length ? <span title={r.def.oemOverrides.map((o) => `${o.oem} → ${o.criticality}`).join(", ")}>{r.def.oemOverrides.map((o) => `${o.oem} → ${o.criticality}`).join(", ")}</span> : <span className="faint">—</span>}</td>
                          <td style={{ textAlign: "right" }} onClick={(e) => e.stopPropagation()}>
                            {r.isNew
                              ? <button className="btn sm" onClick={() => setLevel(r, r.suggested)} title={`Classify at the suggested level ${r.suggested}`}>Accept {r.suggested}</button>
                              : <button className="icon-btn sm" aria-label={`Edit ${r.name}`} onClick={() => setEdit({ row: r })}><Icon name="pencil" size={14} /></button>}
                          </td>
                        </tr>
                      );
                    })}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
          {!shown.length && <EmptyState icon="layers" title={status === "new" ? "Every node type is classified" : "No node types match"} body={status === "new" ? "New node types appear here as soon as an asset reports one." : "Try another search or filter."}
            action={status !== "all" || q || lobF.length ? <button className="btn sm" onClick={() => { setStatus("all"); setQ(""); setLobF([]); }}>Show all</button> : undefined} />}
        </div>
      </div>

      <Section title="Defaults for new node types" icon="flag" sub="The level a node type gets the moment it first appears, before anyone classifies it. Pick per line of business; the fallback covers LOBs without a default.">
        <div className="st-defaults">
          {lobs.map((l) => {
            const v = policy.lobDefaults[l.name];
            return (
              <div key={l.id} className="st-mini">
                <div className="row" style={{ gap: 8, minWidth: 0 }}><span className="st-dot" style={{ background: l.color }} /><span className="strong ellipsis" title={l.name}>{l.name}</span></div>
                <Select size="sm" value={v ? String(v) : ""} placeholder={`Use fallback (${policy.fallback})`}
                  options={CRIT_LEVELS.map((c) => ({ value: String(c.value), label: `${c.value} · ${c.label}` }))}
                  onChange={(nv) => {
                    nodeTypePolicySlice.set((p) => { const lobDefaults = { ...p.lobDefaults }; if (nv) lobDefaults[l.name] = Number(nv) as CritLevel; else delete lobDefaults[l.name]; return { ...p, lobDefaults }; });
                    logActivity(`set the default level for new ${l.name} node types to ${nv || "the fallback"}`, me, "/configure/node-types");
                    toast(`New ${l.name} node types start at ${nv ? `level ${nv}` : "the fallback level"}`);
                  }} />
              </div>
            );
          })}
          <div className="st-mini st-mini-fallback">
            <div className="strong">Fallback</div>
            <Select size="sm" value={String(policy.fallback)} options={CRIT_LEVELS.map((c) => ({ value: String(c.value), label: `${c.value} · ${c.label}` }))}
              onChange={(nv) => { nodeTypePolicySlice.set((p) => ({ ...p, fallback: Number(nv) as CritLevel })); toast(`Fallback level set to ${nv}`); }} />
          </div>
        </div>
      </Section>

      <Section title="Asset-level overrides" icon="pin" sub="Assets whose own criticality wins over their node type — pinned here, or changed on the asset itself."
        right={<button className="btn sm" onClick={() => setPinOpen(true)}><Icon name="pin" size={14} /> Pin an asset</button>}>
        <div className="card flat st-nt-card">
          <div className="tbl-wrap" style={{ maxHeight: 420 }}>
            <table className="tbl">
              <thead><tr><th>Asset</th><th>Node type</th><th>LOB</th><th style={{ textAlign: "right" }}>Node type level</th><th style={{ textAlign: "right" }}>Effective</th><th>Source</th><th>Note</th><th style={{ width: 90 }} /></tr></thead>
              <tbody>
                {overrides.map((o) => (
                  <tr key={o.a.id} className="clickable" onClick={() => navigateTo(`/assets?id=${o.a.id}`)}>
                    <td className="strong" style={{ maxWidth: 220 }}><span className="ellipsis" title={o.a.displayName} style={{ display: "block" }}>{o.a.displayName}</span></td>
                    <td>{o.a.nodeType ?? "—"}</td>
                    <td className="muted" style={{ maxWidth: 160 }}>{o.a.lob}</td>
                    <td className="mono" style={{ textAlign: "right" }}>{o.typeLevel ?? "—"}</td>
                    <td className="mono strong" style={{ textAlign: "right" }}>{o.level}</td>
                    <td><Badge tone={o.kind === "pinned" ? "violet" : "info"}>{CRIT_SOURCE_LABEL[o.kind]}</Badge></td>
                    <td className="muted small" style={{ maxWidth: 240 }}><span className="ellipsis" style={{ display: "block" }} title={o.pin?.note}>{o.kind === "pinned" ? o.pin?.note || "—" : `Was ${o.baseline} when imported`}</span></td>
                    <td style={{ textAlign: "right" }} onClick={(e) => e.stopPropagation()}>
                      {o.kind === "pinned"
                        ? <button className="btn sm ghost" onClick={() => { assetCritPinsSlice.set((l) => l.filter((p) => p.assetId !== o.a.id)); logActivity(`removed the criticality pin on ${o.a.displayName}`, me, "/configure/node-types"); toast(`${o.a.displayName} follows its node type again`); }}>Unpin</button>
                        : <button className="btn sm ghost" onClick={() => { assetsSlice.set((l) => l.map((a) => (a.id === o.a.id ? { ...a, criticality: (o.baseline ?? a.criticality) as Asset["criticality"] } : a))); toast(`${o.a.displayName} reverted to its imported value`); }}>Revert</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!overrides.length && <EmptyState icon="pin" title="No asset overrides" body="Every device takes its criticality from its node type. Pin an asset when one box matters more or less than the rest of its type." />}
          </div>
        </div>
      </Section>

      {edit && <NodeTypeModal row={edit.row} types={types} lobNames={lobNames} devices={devices} me={me} onClose={() => setEdit(null)}
        onDelete={(d) => { setEdit(null); setDel(d); }}
        onSave={(d, isNew) => { saveDef(d, isNew ? (edit.row?.isNew ? "classified" : "added") : "updated"); toast(isNew ? `${d.name} ${edit.row?.isNew ? "classified" : "added"} at level ${d.criticality}` : `${d.name} saved`); setEdit(null); }} />}
      {bulk && <BulkModal rows={rows.filter((r) => sel.includes(r.key))} onClose={() => setBulk(false)} onApply={(level) => {
        const picked = rows.filter((r) => sel.includes(r.key));
        const t = now();
        nodeTypesSlice.set((l) => {
          const next = l.map((d) => (picked.some((r) => r.def?.id === d.id) ? { ...applyLevel(d, level, "Bulk classification"), updatedAt: t, updatedBy: me } : d));
          return [...next, ...picked.filter((r) => r.isNew).map((r) => newDef(r, level))];
        });
        logActivity(`bulk-classified ${picked.length} node types at level ${level}`, me, "/configure/node-types");
        toast(`${picked.length} node type${picked.length === 1 ? "" : "s"} set to level ${level}`);
        setSel([]); setBulk(false);
      }} />}
      {pinOpen && <PinModal devices={devices} pins={pins} idx={idx} onClose={() => setPinOpen(false)} onSave={(p, a) => {
        assetCritPinsSlice.set((l) => [...l.filter((x) => x.assetId !== p.assetId), p]);
        logActivity(`pinned ${a.displayName} at criticality ${p.criticality}`, me, "/configure/node-types");
        toast(`${a.displayName} pinned at level ${p.criticality}`); setPinOpen(false);
      }} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger confirmLabel="Remove" title={`Remove ${del?.name} from the registry?`}
        body={`Assets that report ${del?.name} become “New — not classified” again and are scored with their LOB default.`}
        onConfirm={() => { if (del) { nodeTypesSlice.set((l) => l.filter((x) => x.id !== del.id)); logActivity(`removed node type ${del.name} from the registry`, me, "/configure/node-types"); toast(`${del.name} removed`, "trash"); } }} />
    </SettingsFrame>
  );
}

/** Set a level: matches the factors → drop the override; otherwise keep the factors and record an override. */
function applyLevel(d: NodeTypeDef, level: CritLevel, reason: string): NodeTypeDef {
  const factors = d.factors ?? { ...DEFAULT_FACTORS };
  const computed = assessNode(factors).level;
  return withAssessment({ ...d, factors, override: computed === level ? undefined : { level, reason } });
}

/** Compact business-impact breakdown for a table row: score, then the factors that drive it. */
function ImpactCell({ d }: { d: NodeTypeDef }) {
  if (!d.factors) return <WeightPill w={d.impactWeight} />;
  const a = assessNode(d.factors, d.override);
  const top = [...a.contributions].filter((c) => c.points >= 50).sort((x, y) => y.contribution - x.contribution).slice(0, 3);
  return (
    <div className="col" style={{ gap: 3, minWidth: 0 }} title={a.why}>
      <span className="row" style={{ gap: 6 }}>
        <span className="st-impact-bar" aria-hidden><span style={{ width: `${a.score}%` }} /></span>
        <b className="mono small">{a.score}</b><span className="faint xs">/100</span><WeightPill w={a.weight} />
        {a.overridden && <Badge tone="violet">Override</Badge>}
      </span>
      <span className="faint xs ellipsis">{top.length ? top.map((c) => c.short).join(" · ") : "No high-impact factor"}</span>
    </div>
  );
}

/** The seven business-impact questions with a live score, level and weight. */
function FactorEditor({ d, setD }: { d: NodeTypeDef; setD: (d: NodeTypeDef) => void }) {
  const factors: NodeFactors = d.factors ?? { ...DEFAULT_FACTORS };
  const a = assessNode(factors, d.override);
  const preset = presetFor(d.name);
  const set = (f: NodeFactors) => setD(withAssessment({ ...d, factors: f }));
  return (
    <div className="st-factors">
      <div className="st-factor-head">
        <div className="col" style={{ gap: 2 }}>
          <span className="section-label">Business impact</span>
          <span className="row" style={{ gap: 8 }}>
            <b className="mono" style={{ fontSize: 22 }}>{a.score}</b><span className="faint">/100</span>
            <span className={cx("st-lvl-tag", `l${a.level}`)}>Level {a.level} · {critLabel(a.level)}</span>
            <WeightPill w={a.weight} />
          </span>
        </div>
        <span className="spacer" />
        {preset && <button type="button" className="btn sm ghost" onClick={() => set({ ...preset.factors })}><Icon name="sparkle" size={14} /> Use {d.name} preset</button>}
      </div>
      {a.floor && <div className="faint small">{a.floor}.</div>}
      <div className="st-factor-list">
        {NODE_FACTORS.map((f) => {
          const c = a.contributions.find((x) => x.key === f.key)!;
          return (
            <div key={f.key} className="st-factor">
              <div className="col" style={{ gap: 2, minWidth: 0 }}>
                <span className="strong small">{f.label} <span className="faint xs">· {f.weight}%</span></span>
                <span className="faint xs">{f.question}</span>
              </div>
              <Select size="sm" value={String(factors[f.key] ?? 0)} options={f.options.map((o, i) => ({ value: String(i), label: o.label }))}
                onChange={(v) => set({ ...factors, [f.key]: Number(v) })} />
              <span className="mono small st-factor-pts" title="Points this factor adds to the score">+{Math.round(c.contribution)}</span>
            </div>
          );
        })}
      </div>
      <label className="row" style={{ gap: 10, cursor: "pointer" }}>
        <input type="checkbox" className="checkbox" checked={!!d.override}
          onChange={(e) => setD(withAssessment({ ...d, factors, override: e.target.checked ? { level: a.computedLevel, reason: "" } : undefined }))} />
        <span className="small">Override the level {d.override ? "" : <span className="faint">(factors give level {a.computedLevel})</span>}</span>
      </label>
      {d.override && (
        <div className="grid g2">
          <Seg size="sm" value={String(d.override.level)} onChange={(v) => setD(withAssessment({ ...d, factors, override: { ...d.override!, level: Number(v) as CritLevel } }))}
            options={CRIT_LEVELS.map((c) => ({ value: String(c.value), label: String(c.value) }))} />
          <input className="input" value={d.override.reason} placeholder="Why (required for audit)" onChange={(e) => setD({ ...d, override: { ...d.override!, reason: e.target.value } })} />
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ add / edit / classify */
function NodeTypeModal({ row, types, lobNames, devices, me, onClose, onSave, onDelete }: {
  row?: TypeRow; types: NodeTypeDef[]; lobNames: string[]; devices: Asset[]; me: string;
  onClose: () => void; onSave: (d: NodeTypeDef, isNew: boolean) => void; onDelete: (d: NodeTypeDef) => void;
}) {
  const isNew = !row?.def;
  const [d, setD] = useState<NodeTypeDef>(() => {
    if (row?.def) return withAssessment({ ...row.def, factors: { ...(row.def.factors ?? DEFAULT_FACTORS) }, oemOverrides: row.def.oemOverrides.map((o) => ({ ...o })) });
    const preset = row ? presetFor(row.name) : undefined;
    return withAssessment({
      id: uid("nt"), name: row?.name ?? "", lob: row?.lob && row.lob !== "Unassigned" ? row.lob : lobNames[0] ?? "", criticality: row?.suggested ?? 3, impactWeight: 1,
      description: preset?.description ?? "", oemOverrides: [], origin: row ? "classified" : "manual", factors: { ...(preset?.factors ?? DEFAULT_FACTORS) }, updatedAt: "", updatedBy: me,
    });
  });
  const key = nodeTypeKey(d.name);
  const dup = types.some((t) => t.id !== d.id && nodeTypeKey(t.name) === key);
  const matching = useMemo(() => devices.filter((a) => nodeTypeKey(a.nodeType) === key && key), [devices, key]);
  const oemsSeen = useMemo(() => { const m = new Map<string, number>(); for (const a of matching) if (a.oem) m.set(a.oem, (m.get(a.oem) ?? 0) + 1); return [...m].sort((a, b) => b[1] - a[1]); }, [matching]);
  const allOems = useMemo(() => [...new Set(devices.map((a) => a.oem).filter(Boolean) as string[])].sort(), [devices]);
  const renameLocked = !isNew && matching.length > 0 && row?.def?.origin !== "manual";
  const setOv = (i: number, p: Partial<OemOverride>) => setD({ ...d, oemOverrides: d.oemOverrides.map((o, j) => (j === i ? { ...o, ...p } : o)) });
  const freeOems = [...oemsSeen.map((o) => o[0]), ...allOems].filter((o, i, l) => l.indexOf(o) === i && !d.oemOverrides.some((x) => x.oem === o));
  const overridden = matching.filter((a) => d.oemOverrides.some((o) => o.oem.toLowerCase() === (a.oem ?? "").toLowerCase())).length;
  const title = row?.isNew ? `Classify ${row.name}` : isNew ? "Add node type" : `Edit ${d.name}`;
  return (
    <Modal open onClose={onClose} title={title} size="wide"
      footer={<>
        {!isNew && row?.def && <button className="btn ghost danger" onClick={() => onDelete(row.def!)}><Icon name="trash" size={14} /> Remove from registry</button>}
        <span className="spacer" />
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!d.name.trim() || dup || !d.lob || (!!d.override && !d.override.reason.trim())} onClick={() => onSave({ ...withAssessment(d), name: d.name.trim(), oemOverrides: d.oemOverrides.filter((o) => o.oem.trim()), updatedAt: new Date().toISOString(), updatedBy: me }, isNew)}>
          {row?.isNew ? "Classify" : isNew ? "Add node type" : "Save"}
        </button>
      </>}>
      <div className="st-dlg col" style={{ gap: 16 }}>
        {row?.isNew && <div className="callout info"><Icon name="info" size={16} style={{ marginTop: 2 }} /><div className="grow small">First reported by {row.assets} asset{row.assets === 1 ? "" : "s"} in {row.lobs.join(", ") || row.lob}. It is currently scored at level {row.suggested} ({row.suggestedFrom}). Pick its real level below.</div></div>}
        <div className="grid g2">
          <Field label="Node type name" hint={dup ? "This node type is already in the registry." : renameLocked ? "Assets report this name, so it can't be renamed here." : matching.length ? `${matching.length} asset${matching.length === 1 ? "" : "s"} report this node type` : "No asset reports this name yet — it is matched as soon as one does."}>
            <input className="input" value={d.name} disabled={renameLocked} onChange={(e) => setD({ ...d, name: e.target.value })} placeholder="e.g. AMF" autoFocus={isNew && !row} />
          </Field>
          <Field label="Line of business"><Select value={d.lob} onChange={(v) => setD({ ...d, lob: v })} options={lobNames} /></Field>
        </div>
        <FactorEditor d={d} setD={setD} />
        <Field label="What it does"><input className="input" value={d.description} onChange={(e) => setD({ ...d, description: e.target.value })} placeholder="e.g. 5G access and mobility management" /></Field>
        <Field label="Per-OEM overrides" hint="Set a different level for one vendor's boxes of this type, e.g. a pilot cluster or a restricted vendor.">
          <div className="col" style={{ gap: 8 }}>
            {d.oemOverrides.map((o, i) => (
              <div key={i} className="st-ov-row">
                <Select value={o.oem} onChange={(v) => setOv(i, { oem: v })} options={[...new Set([o.oem, ...freeOems])].filter(Boolean)} placeholder="OEM" />
                <Select value={String(o.criticality)} onChange={(v) => setOv(i, { criticality: Number(v) as CritLevel })} options={CRIT_LEVELS.map((c) => ({ value: String(c.value), label: `${c.value} · ${c.label}` }))} />
                <input className="input" value={o.note ?? ""} onChange={(e) => setOv(i, { note: e.target.value })} placeholder="Why" />
                <button className="icon-btn" aria-label={`Remove ${o.oem} override`} onClick={() => setD({ ...d, oemOverrides: d.oemOverrides.filter((_, j) => j !== i) })}><Icon name="trash" size={15} /></button>
              </div>
            ))}
            <div className="row" style={{ gap: 10 }}>
              <button className="btn sm ghost" disabled={!freeOems.length} onClick={() => setD({ ...d, oemOverrides: [...d.oemOverrides, { oem: freeOems[0] ?? "", criticality: Math.min(5, d.criticality + 1) as CritLevel, note: "" }] })}><Icon name="plus" size={14} /> Add OEM override</button>
              {oemsSeen.length > 0 && <span className="faint small ellipsis">Seen on: {oemsSeen.map(([o, n]) => `${o} ${n}`).join(" · ")}</span>}
            </div>
          </div>
        </Field>
        {matching.length > 0 && (
          <div className="st-impact">
            <Icon name="target" size={16} />
            <span><b className="mono">{matching.length - overridden}</b> asset{matching.length - overridden === 1 ? "" : "s"} at level <b className="mono">{d.criticality}</b>{overridden ? <> · <b className="mono">{overridden}</b> on an OEM override</> : null}, weight <b className="mono">×{d.impactWeight.toFixed(2)}</b></span>
          </div>
        )}
      </div>
    </Modal>
  );
}

function BulkModal({ rows, onClose, onApply }: { rows: TypeRow[]; onClose: () => void; onApply: (level: CritLevel) => void }) {
  const [level, setLevel] = useState<CritLevel>(() => (rows[0]?.def?.criticality ?? rows[0]?.suggested ?? 3) as CritLevel);
  const newCount = rows.filter((r) => r.isNew).length;
  return (
    <Modal open onClose={onClose} title={`Classify ${rows.length} node type${rows.length === 1 ? "" : "s"}`}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!rows.length} onClick={() => onApply(level)}>Apply to {rows.length}</button></>}>
      <div className="st-dlg col" style={{ gap: 16 }}>
        <div className="st-chips">{rows.map((r) => <span key={r.key} className="st-chip" style={{ paddingRight: 10 }} title={r.lob}>{r.name}{r.isNew && <span className="faint xs">new</span>}</span>)}</div>
        {newCount > 0 && <div className="muted small">{newCount} of them {newCount === 1 ? "is" : "are"} new and will be added to the registry.</div>}
        <Field label="Criticality level" hint={CRIT_LEVELS.find((c) => c.value === level)?.hint}>
          <Seg value={String(level)} onChange={(v) => setLevel(Number(v) as CritLevel)} options={CRIT_LEVELS.map((c) => ({ value: String(c.value), label: `${c.value} · ${c.label}` }))} />
        </Field>
        <div className="muted small">Each type keeps its business-impact factors; where the level differs from what they give, it is saved as an override.</div>
      </div>
    </Modal>
  );
}

function PinModal({ devices, pins, idx, onClose, onSave }: { devices: Asset[]; pins: AssetCritPin[]; idx: ReturnType<typeof buildCritIndex>; onClose: () => void; onSave: (p: AssetCritPin, a: Asset) => void }) {
  const [q, setQ] = useState("");
  const [asset, setAsset] = useState<Asset | null>(null);
  const [level, setLevel] = useState<CritLevel>(5);
  const [note, setNote] = useState("");
  const me = sessionSlice.useSelect((s) => s.userEmail);
  const matches = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return devices.slice(0, 8);
    return devices.filter((a) => `${a.displayName} ${a.hostname ?? ""} ${a.ip ?? ""} ${a.nodeType ?? ""} ${a.lob}`.toLowerCase().includes(s)).slice(0, 8);
  }, [q, devices]);
  const cur = asset ? resolveCriticality(asset, idx) : undefined;
  const pinned = asset ? pins.find((p) => p.assetId === asset.id) : undefined;
  return (
    <Modal open onClose={onClose} title="Pin an asset's criticality"
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!asset} onClick={() => asset && onSave({ assetId: asset.id, criticality: level, note: note.trim(), at: new Date().toISOString(), by: me }, asset)}>{pinned ? "Update pin" : "Pin"}</button></>}>
      <div className="st-dlg col" style={{ gap: 14 }}>
        {!asset ? (
          <>
            <SearchInput value={q} onChange={setQ} placeholder="Search by name, IP, node type or LOB" autoFocus />
            <div className="st-pick">
              {matches.map((a) => (
                <button key={a.id} className="menu-item" onClick={() => { setAsset(a); const r = resolveCriticality(a, idx); setLevel(r.level); }}>
                  <span className="grow col" style={{ gap: 2, minWidth: 0 }}>
                    <span className="strong ellipsis">{a.displayName}</span>
                    <span className="faint xs ellipsis">{a.nodeType ?? "No node type"} · {a.oem ?? "—"} · {a.lob} · {a.ip ?? ""}</span>
                  </span>
                  <span className="mono small">L{resolveCriticality(a, idx).level}</span>
                </button>
              ))}
              {!matches.length && <div className="muted small" style={{ padding: 10 }}>No devices match.</div>}
            </div>
          </>
        ) : (
          <>
            <div className="st-impact" style={{ justifyContent: "space-between" }}>
              <span className="col" style={{ gap: 2, minWidth: 0 }}><b className="ellipsis">{asset.displayName}</b><span className="faint xs">{asset.nodeType ?? "No node type"} · {asset.lob} · now level {cur?.level} ({cur ? CRIT_SOURCE_LABEL[cur.source].toLowerCase() : ""})</span></span>
              <button className="btn sm ghost" onClick={() => setAsset(null)}>Change</button>
            </div>
            <Field label="Pinned level" hint={CRIT_LEVELS.find((c) => c.value === level)?.hint}>
              <Seg value={String(level)} onChange={(v) => setLevel(Number(v) as CritLevel)} options={CRIT_LEVELS.map((c) => ({ value: String(c.value), label: `${c.value} · ${c.label}` }))} />
            </Field>
            <Field label="Why"><input className="input" value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. Hosts the lawful-intercept mediation function" /></Field>
          </>
        )}
      </div>
    </Modal>
  );
}
