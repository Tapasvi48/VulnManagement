/** SOP rules (/configure/sop-rules): house policy that re-rates or re-times matching vulnerabilities. */
import { useCallback, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { assetsSlice, ago, lobsSlice, logActivity, personName, useAssetMap, vulnsSlice, type Severity, type Vulnerability, currentUser } from "../../data/core";
import { SOP_FIELDS, SOP_OPS, sopMatches, sopRulesSlice, type SopAction, type SopCondition, type SopRule } from "../../data/governance";
import { patch, remove, uid, upsert } from "../../data/store";
import { Icon } from "../../ui/icons";
import { ConfirmDialog, EmptyState, Field, Menu, Modal, SearchInput, Seg, Select, SeverityBadge, Toggle, useToast } from "../../ui/kit";
import { SettingsFrame } from "./common";

const fieldMeta = (f: SopCondition["field"]) => SOP_FIELDS.find((x) => x.value === f)!;
const opLabel = (c: SopCondition) => SOP_OPS[fieldMeta(c.field).kind].find((o) => o.value === c.op)?.label ?? c.op;
const valueLabel = (c: SopCondition) => fieldMeta(c.field).kind === "bool" ? (c.value === "true" ? "yes" : "no") : c.field === "epss" ? `${Math.round(Number(c.value) * 1000) / 10}%` : c.value;

export function ActionChip({ a }: { a: SopAction }) {
  if (a.type === "set_priority") return <span className="st-act">set priority <SeverityBadge severity={a.priority ?? "High"} /></span>;
  if (a.type === "add_score") return <span className="st-act">{(a.score ?? 0) >= 0 ? "add" : "subtract"} {Math.round(Math.abs(a.score ?? 0) * 100)} risk points</span>;
  return <span className="st-act">SLA {a.slaDays} days</span>;
}
function Sentence({ r }: { r: SopRule }) {
  return (
    <div className="st-sentence">
      <span className="st-kw">If</span>
      {r.conditions.map((c, i) => (
        <span key={i} className="row" style={{ gap: 6 }}>
          {i > 0 && <span className="st-kw">{r.match === "all" ? "and" : "or"}</span>}
          <span className="st-cond">{fieldMeta(c.field).label} <span className="muted">{opLabel(c)}</span> <b>{valueLabel(c)}</b></span>
        </span>
      ))}
      <span className="st-kw">then</span><ActionChip a={r.action} />
    </div>
  );
}

function useMatcher() {
  const vulns = vulnsSlice.use();
  const map = useAssetMap();
  return useCallback((r: SopRule) => vulns.filter((v) => v.status !== "resolved" && sopMatches(r, v, map)), [vulns, map]);
}

export function SopRulesPage() {
  const rules = sopRulesSlice.use();
  const toast = useToast();
  const match = useMatcher();
  const [q, setQ] = useState("");
  const [edit, setEdit] = useState<SopRule | "new" | null>(null);
  const [del, setDel] = useState<SopRule | null>(null);
  const sorted = rules.slice().sort((a, b) => a.order - b.order);
  const counts = useMemo(() => new Map(rules.map((r) => [r.id, match(r).length])), [rules, match]);
  const shown = sorted.filter((r) => !q || `${r.name} ${r.rationale} ${r.conditions.map((c) => c.value).join(" ")}`.toLowerCase().includes(q.toLowerCase()));

  const move = (r: SopRule, dir: -1 | 1) => {
    const i = sorted.findIndex((x) => x.id === r.id), j = i + dir;
    if (j < 0 || j >= sorted.length) return;
    const other = sorted[j];
    sopRulesSlice.set((l) => l.map((x) => (x.id === r.id ? { ...x, order: other.order } : x.id === other.id ? { ...x, order: r.order } : x)));
    toast(`Moved “${r.name}” ${dir < 0 ? "up" : "down"}`);
  };
  const reindex = () => sopRulesSlice.set((l) => l.slice().sort((a, b) => a.order - b.order).map((x, i) => ({ ...x, order: i + 1 })));

  return (
    <SettingsFrame id="sop-rules" title="SOP rules" sub={`House policy: when a vulnerability matches, change its priority, risk or SLA. Rules run in order and the first match wins. ${rules.filter((r) => r.enabled).length} active.`}
      actions={<button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={15} /> New rule</button>}>
      <div className="row"><SearchInput value={q} onChange={setQ} placeholder="Search rules" /><span className="spacer" /><Link className="link small" to="/configure/risk">How scoring works</Link></div>
      <div className="card flat st-list">
        {shown.map((r, i) => (
          <div key={r.id} className={`st-rule${r.enabled ? "" : " off"}`}>
            <span className="st-order">{i + 1}</span>
            <div className="grow col" style={{ gap: 8, minWidth: 0 }}>
              <div className="row" style={{ gap: 10 }}>
                <button className="strong" style={{ border: 0, background: "none", padding: 0, cursor: "pointer", fontSize: 14.5, textAlign: "left" }} onClick={() => setEdit(r)}>{r.name}</button>
                {!r.enabled && <span className="badge tone-neutral">Disabled</span>}
              </div>
              <Sentence r={r} />
              {r.rationale && <div className="muted small">{r.rationale}</div>}
              <div className="faint xs">Matches <b className="mono" style={{ color: "var(--ink-2)" }}>{counts.get(r.id) ?? 0}</b> open vulnerabilities · updated {ago(r.updatedAt)} by {personName(r.updatedBy)}</div>
            </div>
            <Toggle label={`Enable ${r.name}`} on={r.enabled} onChange={(v) => { patch(sopRulesSlice, r.id, { enabled: v }); logActivity(`${v ? "enabled" : "disabled"} SOP rule “${r.name}”`); toast(`${v ? "Enabled" : "Disabled"} “${r.name}”`); }} />
            <Menu items={[
              { label: "Edit", icon: "pencil", onClick: () => setEdit(r) },
              { label: "Move up", icon: "chevronUp", disabled: i === 0 || !!q, onClick: () => move(r, -1) },
              { label: "Move down", icon: "chevronDown", disabled: i === shown.length - 1 || !!q, onClick: () => move(r, 1) },
              { label: "Duplicate", icon: "copy", onClick: () => { upsert(sopRulesSlice, { ...r, id: uid("sop"), name: `${r.name} (copy)`, enabled: false, order: Math.max(...rules.map((x) => x.order)) + 1, updatedAt: new Date().toISOString() }); toast("Rule duplicated (disabled)"); } },
              { sep: true, label: "" },
              { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(r) },
            ]} />
          </div>
        ))}
        {!shown.length && <EmptyState icon="list" title={rules.length ? "No rules match" : "No SOP rules yet"} body="Rules encode your operating procedures, e.g. “KEV on the signalling core is always critical”." action={!rules.length ? <button className="btn primary" onClick={() => setEdit("new")}>New rule</button> : undefined} />}
      </div>

      {edit && <RuleModal rule={edit === "new" ? undefined : edit} nextOrder={Math.max(0, ...rules.map((r) => r.order)) + 1} onClose={() => setEdit(null)}
        onSave={(r, isNew) => { upsert(sopRulesSlice, r); reindex(); logActivity(`${isNew ? "created" : "updated"} SOP rule “${r.name}”`); toast(isNew ? "Rule created" : "Rule saved"); setEdit(null); }} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger confirmLabel="Delete rule" title={`Delete “${del?.name}”?`}
        body="Vulnerabilities it matched are rescored without it on the next run."
        onConfirm={() => { if (del) { remove(sopRulesSlice, del.id); reindex(); logActivity(`deleted SOP rule “${del.name}”`); toast("Rule deleted", "trash"); } }} />
    </SettingsFrame>
  );
}

function RuleModal({ rule, nextOrder, onClose, onSave }: { rule?: SopRule; nextOrder: number; onClose: () => void; onSave: (r: SopRule, isNew: boolean) => void }) {
  const [d, setD] = useState<SopRule>(rule ?? { id: uid("sop"), name: "", order: nextOrder, enabled: true, match: "all", conditions: [{ field: "nodeType", op: "is", value: "" }], action: { type: "set_priority", priority: "High" }, rationale: "", updatedAt: "", updatedBy: "" });
  const assets = assetsSlice.use();
  const lobs = lobsSlice.use();
  const match = useMatcher();
  const suggestions = useMemo(() => ({
    nodeType: [...new Set(assets.map((a) => a.nodeType).filter(Boolean) as string[])].sort(),
    oem: [...new Set(assets.map((a) => a.oem).filter(Boolean) as string[])].sort(),
    lob: lobs.map((l) => l.name),
  }), [assets, lobs]);
  const complete = d.conditions.length > 0 && d.conditions.every((c) => c.value.trim() !== "");
  const matched: Vulnerability[] = complete ? match(d) : [];
  const valid = complete && (d.action.type !== "set_sla" || (d.action.slaDays ?? 0) > 0);
  const setCond = (i: number, c: Partial<SopCondition>) => setD({ ...d, conditions: d.conditions.map((x, j) => (j === i ? { ...x, ...c } : x)) });
  const autoName = () => `${d.conditions.map((c) => `${fieldMeta(c.field).label} ${opLabel(c)} ${valueLabel(c)}`).join(d.match === "all" ? " and " : " or ")}`;

  return (
    <Modal open size="wide" onClose={onClose} title={rule ? "Edit SOP rule" : "New SOP rule"}
      footer={<><span className="muted small">{complete ? <>Matches <b className="mono">{matched.length}</b> open vulnerabilities right now</> : "Fill in every condition to preview matches"}</span><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!valid} onClick={() => onSave({ ...d, name: d.name.trim() || autoName(), updatedAt: new Date().toISOString(), updatedBy: currentUser() }, !rule)}>{rule ? "Save rule" : "Create rule"}</button></>}>
      <Field label="Name"><input className="input" autoFocus value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} placeholder={complete ? autoName() : "e.g. HSS nodes on KEV are critical"} /></Field>
      <Field label={<span className="row" style={{ gap: 10 }}>Conditions <Seg size="sm" value={d.match} onChange={(v) => setD({ ...d, match: v })} options={[{ value: "all", label: "Match all" }, { value: "any", label: "Match any" }]} /></span>}>
        <div className="col" style={{ gap: 8 }}>
          {d.conditions.map((c, i) => {
            const meta = fieldMeta(c.field);
            const sug = (suggestions as Record<string, string[]>)[c.field];
            return (
              <div key={i} className="st-cond-row">
                <Select value={c.field} options={SOP_FIELDS.map((f) => ({ value: f.value, label: f.label }))}
                  onChange={(v) => { const k = fieldMeta(v).kind; setCond(i, { field: v, op: SOP_OPS[k][0].value, value: k === "bool" ? "true" : "" }); }} />
                <Select value={c.op} options={SOP_OPS[meta.kind]} onChange={(v) => setCond(i, { op: v })} />
                {meta.kind === "bool"
                  ? <Select value={c.value} options={[{ value: "true", label: "Yes" }, { value: "false", label: "No" }]} onChange={(v) => setCond(i, { value: v })} />
                  : <>
                    <input className="input" list={sug ? `sop-sug-${c.field}` : undefined} type={meta.kind === "number" ? "number" : "text"} step={c.field === "epss" ? 0.01 : 0.1}
                      value={c.value} onChange={(e) => setCond(i, { value: e.target.value })} placeholder={c.field === "cvss" ? "7.0" : c.field === "epss" ? "0.10 (10%)" : c.field === "title" ? "Diameter" : "Value"} />
                    {sug && <datalist id={`sop-sug-${c.field}`}>{sug.map((s) => <option key={s} value={s} />)}</datalist>}
                  </>}
                <button className="icon-btn" aria-label="Remove condition" disabled={d.conditions.length === 1} onClick={() => setD({ ...d, conditions: d.conditions.filter((_, j) => j !== i) })}><Icon name="x" size={16} /></button>
              </div>
            );
          })}
          <button className="btn sm ghost" style={{ alignSelf: "flex-start" }} onClick={() => setD({ ...d, conditions: [...d.conditions, { field: "cvss", op: "gte", value: "" }] })}><Icon name="plus" size={14} /> Add condition</button>
        </div>
      </Field>
      <Field label="Then">
        <div className="row wrap" style={{ gap: 8 }}>
          <Select style={{ width: 200 }} value={d.action.type} onChange={(v) => setD({ ...d, action: v === "set_priority" ? { type: v, priority: "High" } : v === "add_score" ? { type: v, score: 0.1 } : { type: v, slaDays: 15 } })}
            options={[{ value: "set_priority", label: "Set priority to" }, { value: "add_score", label: "Adjust risk score by (points)" }, { value: "set_sla", label: "Set SLA to (days)" }]} />
          {d.action.type === "set_priority" && <Select style={{ width: 160 }} value={d.action.priority ?? "High"} onChange={(v) => setD({ ...d, action: { ...d.action, priority: v as Severity } })} options={["Critical", "High", "Medium", "Low"]} />}
          {d.action.type === "add_score" && <span className="row" style={{ gap: 6 }}><input className="input mono" style={{ width: 100 }} type="number" step={1} min={-50} max={50} aria-label="Risk points (−50 to +50)" value={Math.round((d.action.score ?? 0) * 100)} onChange={(e) => setD({ ...d, action: { ...d.action, score: Math.max(-50, Math.min(50, Math.round(Number(e.target.value) || 0))) / 100 } })} /><span className="muted small">points out of 100</span></span>}
          {d.action.type === "set_sla" && <input className="input mono" style={{ width: 120 }} type="number" min={1} max={365} value={d.action.slaDays ?? 15} onChange={(e) => setD({ ...d, action: { ...d.action, slaDays: Math.max(1, Number(e.target.value) || 1) } })} />}
        </div>
      </Field>
      <Field label="Rationale" hint="Shown on every vulnerability the rule changes, so owners know why."><textarea className="textarea" value={d.rationale} onChange={(e) => setD({ ...d, rationale: e.target.value })} placeholder="Why this policy exists" /></Field>
      {complete && matched.length > 0 && (
        <div className="col" style={{ gap: 6 }}>
          <div className="section-label">Sample matches</div>
          {matched.slice(0, 4).map((v) => <div key={v.id} className="row small"><SeverityBadge severity={v.severity} /><span className="mono">{v.cve}</span><span className="ellipsis muted">{v.title}</span><span className="spacer" /><span className="faint">{v.lob}</span></div>)}
        </div>
      )}
    </Modal>
  );
}
