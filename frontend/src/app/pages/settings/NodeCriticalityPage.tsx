/** Node criticality (/configure/node-criticality): weight inventory values to raise or lower asset importance. */
import { useMemo, useState } from "react";
import { assetsSlice, logActivity, type Asset } from "../../data/core";
import { CRIT_FIELDS, nodeCriticalitySlice, nodeWeight, type CritField, type NodeCriticalityRule } from "../../data/governance";
import { patch, remove, uid, upsert } from "../../data/store";
import { Icon } from "../../ui/icons";
import { ConfirmDialog, DataTable, Field, Modal, SearchInput, Select, Slider, Tabs, Toggle, navigateTo, useToast, type Column } from "../../ui/kit";
import { Section, SettingsFrame, WeightPill } from "./common";

const fieldLabel = (f: CritField) => CRIT_FIELDS.find((x) => x.value === f)?.label ?? f;
const valOf = (a: Asset, f: CritField) => (a as unknown as Record<string, unknown>)[f] as string | undefined;

export function NodeCriticalityPage() {
  const rules = nodeCriticalitySlice.use();
  const assets = assetsSlice.use();
  const toast = useToast();
  const [tab, setTab] = useState<"all" | CritField>("all");
  const [q, setQ] = useState("");
  const [edit, setEdit] = useState<NodeCriticalityRule | "new" | null>(null);
  const [del, setDel] = useState<NodeCriticalityRule | null>(null);
  const devices = useMemo(() => assets.filter((a) => a.class === "UnifiedDevice"), [assets]);
  const matchCount = (r: NodeCriticalityRule) => devices.filter((a) => (valOf(a, r.field) ?? "").toLowerCase() === r.value.toLowerCase()).length;
  const rows = rules.filter((r) => (tab === "all" || r.field === tab) && (!q || `${r.value} ${r.note}`.toLowerCase().includes(q.toLowerCase())));
  const top = useMemo(() => devices.map((a) => ({ a, w: nodeWeight(a, rules) })).filter((x) => x.w !== 1).sort((x, y) => y.w - x.w).slice(0, 6), [devices, rules]);
  const raised = useMemo(() => devices.filter((a) => nodeWeight(a, rules) > 1).length, [devices, rules]);
  const lowered = useMemo(() => devices.filter((a) => nodeWeight(a, rules) < 1).length, [devices, rules]);

  const cols: Column<NodeCriticalityRule>[] = [
    { key: "field", header: "Field", sort: (r) => r.field, render: (r) => <span className="muted">{fieldLabel(r.field)}</span> },
    { key: "value", header: "Value", sort: (r) => r.value, render: (r) => <span className="strong">{r.value}</span> },
    { key: "weight", header: "Weight", sort: (r) => r.weight, width: 280, render: (r) => (
      <span className="row" style={{ gap: 12 }} onClick={(e) => e.stopPropagation()}>
        <Slider label={`${r.value} weight`} min={0.5} max={2} step={0.05} value={r.weight} style={{ width: 150 }} onChange={(v) => patch(nodeCriticalitySlice, r.id, { weight: Math.round(v * 100) / 100, updatedAt: new Date().toISOString() })} />
        <WeightPill w={r.weight} />
      </span>
    ) },
    { key: "assets", header: "Assets", sort: matchCount, align: "right", render: (r) => <span className="mono">{matchCount(r)}</span> },
    { key: "note", header: "Why", render: (r) => <span className="muted ellipsis" style={{ maxWidth: 260, display: "inline-block" }}>{r.note || "—"}</span> },
    { key: "on", header: "Enabled", width: 80, render: (r) => <span onClick={(e) => e.stopPropagation()}><Toggle label={`Enable ${r.value}`} on={r.enabled} onChange={(v) => { patch(nodeCriticalitySlice, r.id, { enabled: v }); toast(`${v ? "Enabled" : "Disabled"} ${fieldLabel(r.field)} = ${r.value}`); }} /></span> },
    { key: "del", header: "", width: 44, render: (r) => <button className="icon-btn sm" aria-label={`Delete ${r.value}`} onClick={(e) => { e.stopPropagation(); setDel(r); }}><Icon name="trash" size={14} /></button> },
  ];

  return (
    <SettingsFrame id="node-criticality" title="Node criticality" sub="Weight inventory values — node type, OEM, environment and more — to raise or lower how much an asset matters. Matching weights multiply; ×1.00 has no effect. The result feeds the asset context layer of risk."
      actions={<button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={15} /> Add weight</button>}>
      <div className="grid g3">
        <div className="card pad"><div className="muted small">Weights</div><div className="st-big" style={{ marginTop: 6 }}>{rules.filter((r) => r.enabled).length}<span className="muted" style={{ fontSize: 14 }}> / {rules.length} enabled</span></div></div>
        <div className="card pad"><div className="muted small">Assets weighted up</div><div className="st-big" style={{ marginTop: 6, color: "var(--crit)" }}>{raised}</div></div>
        <div className="card pad"><div className="muted small">Assets weighted down</div><div className="st-big" style={{ marginTop: 6, color: "var(--low)" }}>{lowered}</div></div>
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ value: "all", label: "All fields", count: rules.length }, ...CRIT_FIELDS.map((f) => ({ value: f.value, label: f.label, count: rules.filter((r) => r.field === f.value).length }))]} />
      <DataTable rows={rows} columns={cols} rowKey={(r) => r.id} onRowClick={(r) => setEdit(r)} initialSort={{ key: "weight", dir: "desc" }}
        toolbar={<SearchInput value={q} onChange={setQ} placeholder="Search values" />}
        empty={<div className="empty"><div className="strong">No weights here yet</div><button className="btn sm primary" onClick={() => setEdit("new")}>Add weight</button></div>} />

      {top.length > 0 && (
        <Section title="Most affected assets" sub="Combined weight from every matching enabled rule">
          <div className="card flat" style={{ overflow: "hidden" }}>
            <table className="tbl"><thead><tr><th>Asset</th><th>Node type</th><th>OEM</th><th>LOB</th><th style={{ textAlign: "right" }}>Weight</th></tr></thead>
              <tbody>{top.map(({ a, w }) => (
                <tr key={a.id} className="clickable" onClick={() => navigateTo(`/assets?id=${a.id}`)}>
                  <td className="strong">{a.displayName}</td><td>{a.nodeType ?? "—"}</td><td>{a.oem ?? "—"}</td><td className="muted">{a.lob}</td><td style={{ textAlign: "right" }}><WeightPill w={w} /></td>
                </tr>))}</tbody></table>
          </div>
        </Section>
      )}

      {edit && <WeightModal rule={edit === "new" ? undefined : edit} defaultField={tab === "all" ? "nodeType" : tab} rules={rules} devices={devices} onClose={() => setEdit(null)}
        onSave={(r, isNew) => { upsert(nodeCriticalitySlice, r); logActivity(`${isNew ? "added" : "updated"} node criticality ${fieldLabel(r.field)} = ${r.value} ×${r.weight.toFixed(2)}`); toast(isNew ? "Weight added" : "Weight saved"); setEdit(null); }} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger confirmLabel="Delete" title={`Delete ${del ? fieldLabel(del.field) : ""} = ${del?.value}?`} body="Matching assets go back to ×1.00 for this value."
        onConfirm={() => { if (del) { remove(nodeCriticalitySlice, del.id); toast("Weight deleted", "trash"); } }} />
    </SettingsFrame>
  );
}

function WeightModal({ rule, defaultField, rules, devices, onClose, onSave }: { rule?: NodeCriticalityRule; defaultField: CritField; rules: NodeCriticalityRule[]; devices: Asset[]; onClose: () => void; onSave: (r: NodeCriticalityRule, isNew: boolean) => void }) {
  const [d, setD] = useState<NodeCriticalityRule>(rule ?? { id: uid("nc"), field: defaultField, value: "", weight: 1.2, note: "", enabled: true, updatedAt: "" });
  const values = useMemo(() => {
    const m = new Map<string, number>();
    for (const a of devices) { const v = valOf(a, d.field); if (v) m.set(v, (m.get(v) ?? 0) + 1); }
    return [...m].sort((a, b) => b[1] - a[1]);
  }, [devices, d.field]);
  const dup = rules.some((r) => r.id !== d.id && r.field === d.field && r.value.toLowerCase() === d.value.trim().toLowerCase());
  const count = values.find(([v]) => v.toLowerCase() === d.value.trim().toLowerCase())?.[1] ?? 0;
  return (
    <Modal open onClose={onClose} title={rule ? "Edit weight" : "Add weight"}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!d.value.trim() || dup} onClick={() => onSave({ ...d, value: d.value.trim(), updatedAt: new Date().toISOString() }, !rule)}>{rule ? "Save" : "Add weight"}</button></>}>
      <div className="grid g2">
        <Field label="Field"><Select value={d.field} onChange={(v) => setD({ ...d, field: v, value: "" })} options={CRIT_FIELDS} /></Field>
        <Field label="Value" hint={dup ? "This value already has a weight." : d.value ? `${count} asset${count === 1 ? "" : "s"} match` : `${values.length} values in the inventory`}>
          <input className="input" list="nc-values" value={d.value} onChange={(e) => setD({ ...d, value: e.target.value })} placeholder={values[0]?.[0] ?? "Value"} />
          <datalist id="nc-values">{values.map(([v, n]) => <option key={v} value={v}>{`${n} assets`}</option>)}</datalist>
        </Field>
      </div>
      <Field label={<span className="row">Weight <WeightPill w={d.weight} /></span>} hint="Below ×1.00 lowers importance (lab, decommissioning); above raises it. Range ×0.50 – ×2.00.">
        <Slider label="Weight" min={0.5} max={2} step={0.05} value={d.weight} onChange={(v) => setD({ ...d, weight: Math.round(v * 100) / 100 })} />
      </Field>
      <Field label="Why"><input className="input" value={d.note} onChange={(e) => setD({ ...d, note: e.target.value })} placeholder="e.g. Subscriber data and authentication vectors" /></Field>
    </Modal>
  );
}
