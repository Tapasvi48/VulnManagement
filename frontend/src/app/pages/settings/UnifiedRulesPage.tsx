/** Unified rules (/configure/unified-rules): which raw findings collapse into one vulnerability. */
import { useMemo, useState } from "react";
import { ago, findingsSlice, logActivity, useAssetMap, vulnsSlice, type Asset, type Finding, type Vulnerability } from "../../data/core";
import { DEDUP_KEYS, UNIFIED_SCOPES, unifiedRulesSlice, type DedupKey, type UnifiedRule, type UnifiedScope } from "../../data/governance";
import { patch, remove, uid, upsert } from "../../data/store";
import { Icon } from "../../ui/icons";
import { ConfirmDialog, EmptyState, Field, Menu, Modal, Select, Toggle, cx, useToast } from "../../ui/kit";
import { Section, SettingsFrame } from "./common";

const keyLabel = (k: DedupKey) => DEDUP_KEYS.find((x) => x.value === k)?.label ?? k;
function keyValue(k: DedupKey, f: Finding, v: Vulnerability | undefined, a: Asset | undefined): string {
  switch (k) {
    case "plugin": return v?.cve ?? f.pluginId;
    case "product": return v ? `${v.vendor} ${v.product}` : "—";
    case "nodeType": return a?.nodeType ?? "—";
    case "oem": return a?.oem ?? "—";
    case "lob": return a?.lob ?? v?.lob ?? "—";
    case "asset": return a?.displayName ?? f.assetId;
    case "port": return f.port ? String(f.port) : "—";
    case "source": return f.source;
    default: return "—";
  }
}
const inScope = (s: UnifiedScope, a?: Asset) => s === "all" || (s === "network" ? !!a?.nodeType : !a?.nodeType);

interface Sim { findings: number; groups: number; top: { key: string[]; count: number }[]; perRule: Map<string, { findings: number; groups: number }>; unmatched: number }
function simulate(rules: UnifiedRule[], findings: Finding[], vulnById: Map<string, Vulnerability>, assets: Map<string, Asset>): Sim {
  const active = rules.filter((r) => r.enabled && r.keys.length).sort((a, b) => a.order - b.order);
  const groups = new Map<string, { key: string[]; count: number }>();
  const perRule = new Map<string, { findings: number; keys: Set<string> }>();
  let n = 0, unmatched = 0;
  for (const f of findings) {
    if (f.state !== "open") continue;
    n++;
    const a = assets.get(f.assetId), v = vulnById.get(f.vulnId);
    const r = active.find((x) => inScope(x.scope, a));
    const parts = r ? r.keys.map((k) => keyValue(k, f, v, a)) : [v?.cve ?? f.pluginId, f.assetId];
    if (!r) unmatched++;
    const id = (r?.id ?? "none") + "|" + parts.join("::");
    const g = groups.get(id);
    if (g) g.count++; else groups.set(id, { key: parts, count: 1 });
    if (r) { const p = perRule.get(r.id) ?? { findings: 0, keys: new Set<string>() }; p.findings++; p.keys.add(id); perRule.set(r.id, p); }
  }
  return {
    findings: n, groups: groups.size, unmatched,
    top: [...groups.values()].sort((a, b) => b.count - a.count).slice(0, 5),
    perRule: new Map([...perRule].map(([k, v]) => [k, { findings: v.findings, groups: v.keys.size }])),
  };
}

export function UnifiedRulesPage() {
  const rules = unifiedRulesSlice.use();
  const findings = findingsSlice.use();
  const vulns = vulnsSlice.use();
  const assets = useAssetMap();
  const toast = useToast();
  const [edit, setEdit] = useState<UnifiedRule | "new" | null>(null);
  const [del, setDel] = useState<UnifiedRule | null>(null);
  const vulnById = useMemo(() => new Map(vulns.map((v) => [v.id, v])), [vulns]);
  const sim = useMemo(() => simulate(rules, findings, vulnById, assets), [rules, findings, vulnById, assets]);
  const sorted = rules.slice().sort((a, b) => a.order - b.order);

  const move = (r: UnifiedRule, dir: -1 | 1) => {
    const i = sorted.findIndex((x) => x.id === r.id), o = sorted[i + dir];
    if (!o) return;
    unifiedRulesSlice.set((l) => l.map((x) => (x.id === r.id ? { ...x, order: o.order } : x.id === o.id ? { ...x, order: r.order } : x)));
  };

  return (
    <SettingsFrame id="unified-rules" title="Unified rules" sub="Deduplication keys decide which raw scanner findings collapse into one unified vulnerability. Rules apply in order; the first rule whose scope matches the asset wins."
      actions={<>
        <button className="btn" onClick={() => { logActivity(`rebuilt unified vulnerabilities: ${sim.findings} findings → ${sim.groups} groups`); toast(`Rebuilt ${sim.groups.toLocaleString()} unified vulnerabilities from ${sim.findings.toLocaleString()} findings`, "refresh"); }}><Icon name="refresh" size={15} /> Rebuild groups</button>
        <button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={15} /> New rule</button>
      </>}>
      <Section title="Live result" sub="Open findings in the current inventory, grouped with the enabled rules">
        <div className="st-collapse">
          <div className="box"><div className="muted small">Raw findings</div><div className="n">{sim.findings.toLocaleString()}</div></div>
          <div className="col" style={{ alignItems: "center", gap: 2 }}><Icon name="arrowRight" size={22} /><span className="mono small strong">{(sim.findings / Math.max(1, sim.groups)).toFixed(1)}× collapse</span></div>
          <div className="box"><div className="muted small">Unified vulnerabilities</div><div className="n">{sim.groups.toLocaleString()}</div></div>
        </div>
        {sim.unmatched > 0 && <div className="muted small"><Icon name="info" size={14} /> {sim.unmatched.toLocaleString()} findings match no enabled rule and stay one row per plugin per asset.</div>}
        {sim.top.length > 0 && (
          <div className="card flat" style={{ overflow: "hidden" }}>
            <table className="tbl"><thead><tr><th>Largest groups (key)</th><th style={{ textAlign: "right" }}>Findings</th></tr></thead>
              <tbody>{sim.top.map((g, i) => <tr key={i}><td className="mono small">{g.key.join("  ::  ")}</td><td className="mono" style={{ textAlign: "right" }}>{g.count}</td></tr>)}</tbody></table>
          </div>
        )}
      </Section>

      <Section title="Rules">
        <div className="card flat" style={{ overflow: "hidden" }}>
          {sorted.map((r, i) => {
            const p = sim.perRule.get(r.id);
            return (
              <div key={r.id} className={cx("st-rule", !r.enabled && "off")}>
                <span className="st-order">{i + 1}</span>
                <div className="grow col" style={{ gap: 8, minWidth: 0 }}>
                  <button className="strong" style={{ border: 0, background: "none", padding: 0, cursor: "pointer", fontSize: 14.5, textAlign: "left" }} onClick={() => setEdit(r)}>{r.name}</button>
                  <div className="st-sentence"><span className="st-kw">Scope</span><span className="st-cond">{UNIFIED_SCOPES.find((s) => s.value === r.scope)?.label}</span></div>
                  <div className="st-sentence"><span className="st-kw">Key</span>{r.keys.map((k, j) => <span key={k} className="row" style={{ gap: 6 }}>{j > 0 && <span className="faint">+</span>}<span className="st-cond"><b>{keyLabel(k)}</b></span></span>)}<span className="faint">→ one vulnerability</span></div>
                  {r.description && <div className="muted small">{r.description}</div>}
                  <div className="faint xs">{r.enabled ? (p ? <><b className="mono" style={{ color: "var(--ink-2)" }}>{p.findings.toLocaleString()}</b> findings → <b className="mono" style={{ color: "var(--ink-2)" }}>{p.groups.toLocaleString()}</b> vulnerabilities</> : "No findings reach this rule — an earlier rule covers its scope") : "Disabled"} · updated {ago(r.updatedAt)}</div>
                </div>
                <Toggle label={`Enable ${r.name}`} on={r.enabled} onChange={(v) => { patch(unifiedRulesSlice, r.id, { enabled: v }); toast(`${v ? "Enabled" : "Disabled"} “${r.name}”`); }} />
                <Menu items={[
                  { label: "Edit", icon: "pencil", onClick: () => setEdit(r) },
                  { label: "Move up", icon: "chevronUp", disabled: i === 0, onClick: () => move(r, -1) },
                  { label: "Move down", icon: "chevronDown", disabled: i === sorted.length - 1, onClick: () => move(r, 1) },
                  { sep: true, label: "" },
                  { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(r) },
                ]} />
              </div>
            );
          })}
          {!rules.length && <EmptyState icon="layers" title="No unified rules" body="Without rules every finding stays one row per plugin per asset." action={<button className="btn primary" onClick={() => setEdit("new")}>New rule</button>} />}
        </div>
      </Section>

      {edit && <UnifiedModal rule={edit === "new" ? undefined : edit} others={rules} findings={findings} vulnById={vulnById} assets={assets} onClose={() => setEdit(null)}
        onSave={(r, isNew) => { upsert(unifiedRulesSlice, r); logActivity(`${isNew ? "created" : "updated"} unified rule “${r.name}”`); toast(isNew ? "Rule created — rebuild groups to apply" : "Rule saved"); setEdit(null); }} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger confirmLabel="Delete rule" title={`Delete “${del?.name}”?`} body="Findings it grouped fall through to the next matching rule on the next rebuild."
        onConfirm={() => { if (del) { remove(unifiedRulesSlice, del.id); toast("Rule deleted", "trash"); } }} />
    </SettingsFrame>
  );
}

function UnifiedModal({ rule, others, findings, vulnById, assets, onClose, onSave }: { rule?: UnifiedRule; others: UnifiedRule[]; findings: Finding[]; vulnById: Map<string, Vulnerability>; assets: Map<string, Asset>; onClose: () => void; onSave: (r: UnifiedRule, isNew: boolean) => void }) {
  const [d, setD] = useState<UnifiedRule>(rule ?? { id: uid("ur"), name: "", description: "", scope: "network", keys: ["plugin", "nodeType"], enabled: true, order: Math.max(0, ...others.map((o) => o.order)) + 1, updatedAt: "" });
  const solo = useMemo(() => simulate([{ ...d, enabled: true, order: 0 }], findings.filter((f) => inScope(d.scope, assets.get(f.assetId))), vulnById, assets), [d, findings, vulnById, assets]);
  const toggleKey = (k: DedupKey) => setD({ ...d, keys: d.keys.includes(k) ? d.keys.filter((x) => x !== k) : [...d.keys, k] });
  const valid = d.name.trim() && d.keys.length > 0;
  return (
    <Modal open size="wide" onClose={onClose} title={rule ? "Edit unified rule" : "New unified rule"}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!valid} onClick={() => onSave({ ...d, name: d.name.trim(), updatedAt: new Date().toISOString() }, !rule)}>{rule ? "Save rule" : "Create rule"}</button></>}>
      <div className="grid g2">
        <Field label="Name"><input className="input" autoFocus value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} placeholder="e.g. Core network by plugin and OEM" /></Field>
        <Field label="Applies to"><Select value={d.scope} onChange={(v) => setD({ ...d, scope: v })} options={UNIFIED_SCOPES} /></Field>
      </div>
      <Field label="Deduplication key" hint="Findings that share every selected value become one unified vulnerability. Click in the order you want them shown.">
        <div className="row wrap" style={{ gap: 6 }}>
          {DEDUP_KEYS.map((k) => <button key={k.value} type="button" title={k.hint} className={cx("st-key", d.keys.includes(k.value) && "on")} onClick={() => toggleKey(k.value)}>{d.keys.includes(k.value) && <Icon name="check" size={13} />}{k.label}</button>)}
        </div>
      </Field>
      <div className="st-keyline">{d.keys.length ? d.keys.map((k) => `<${keyLabel(k).toLowerCase()}>`).join(" :: ") : "Pick at least one key"}</div>
      <div className="st-collapse">
        <div className="box"><div className="muted small">Findings in scope</div><div className="n">{solo.findings.toLocaleString()}</div></div>
        <div className="col" style={{ alignItems: "center", gap: 2 }}><Icon name="arrowRight" size={20} /><span className="mono small strong">{(solo.findings / Math.max(1, solo.groups)).toFixed(1)}×</span></div>
        <div className="box"><div className="muted small">Would become</div><div className="n">{solo.groups.toLocaleString()}</div></div>
      </div>
      {solo.top[0] && <div className="muted small">Example: <span className="mono">{solo.top[0].key.join(" :: ")}</span> collapses {solo.top[0].count} findings into one vulnerability.</div>}
      <Field label="Description"><textarea className="textarea" style={{ minHeight: 60 }} value={d.description} onChange={(e) => setD({ ...d, description: e.target.value })} placeholder="Why findings are grouped this way" /></Field>
    </Modal>
  );
}
