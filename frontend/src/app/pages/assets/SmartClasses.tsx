/** Smart classes: saved, rule-defined asset groups with live membership. */
import { useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { logActivity, personName, ago, currentUser } from "../../data/core";
import { openInSearch, smartClassesSlice, type Rule, type RuleOp, type SmartClass } from "../../data/assets";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, copyText, DataTable, EmptyState, Field, Kpi, Modal, PageHeader, Seg, toCsv, useToast } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { chipValues, PROP_BY_KEY, PROPS, parseVal, useEntities, type EntityClass, type Graphable, type Rec } from "./model";
import { columnsFor, csvRows } from "./cells";
import { evalCond, termToText, type Cond } from "./query";

export function classCond(sc: Pick<SmartClass, "rules" | "match">): Cond | undefined {
  const items: Cond[] = sc.rules.filter((r) => r.prop).map((r) => ({ kind: "term", prop: r.prop, op: r.op, value: r.op === "exists" || r.op === "missing" ? null : parseVal(r.value) }));
  if (!items.length) return undefined;
  return { kind: sc.match === "all" ? "and" : "or", items };
}
const targetClasses = (t: SmartClass["target"]): EntityClass[] => (t === "*" ? ["UnifiedDevice", "UnifiedIdentity"] : [t]);
export function members(sc: Pick<SmartClass, "rules" | "match" | "target">, g: Graphable): Rec[] {
  const cls = targetClasses(sc.target);
  const c = classCond(sc);
  return g.records.filter((r) => cls.includes(r._class) && evalCond(c, r));
}
export function classQuery(sc: Pick<SmartClass, "rules" | "match" | "target">) {
  const terms = sc.rules.filter((r) => r.prop).map((r) => termToText(r.prop, r.op, r.value));
  return `FIND ${sc.target}${terms.length ? ` WITH ${terms.join(sc.match === "all" ? " AND " : " OR ")}` : ""}`;
}

export function SmartClassesPage() {
  const list = smartClassesSlice.use();
  const g = useEntities();
  const nav = useNavigate();
  const [edit, setEdit] = useState<SmartClass | "new" | null>(null);
  return (
    <div className="page as-page">
      <PageHeader title="Smart classes" crumbs={[{ label: "Assets", to: "/assets" }]} actions={<button className="btn sm primary" onClick={() => setEdit("new")}><Icon name="plus" size={14} /> New smart class</button>} />
      <div className="muted" style={{ marginTop: -4 }}>Smart classes are saved groups defined by rules on asset properties. Membership updates live as the inventory and vulnerability data change, and every class can drive alerts, dashboards and ownership.</div>
      {list.length === 0 ? (
        <div className="card"><EmptyState icon="layers" title="No smart classes yet" body="Group assets by rule, for example every internet-facing production server." action={<button className="btn primary" onClick={() => setEdit("new")}>New smart class</button>} /></div>
      ) : (
        <div className="grid g3">
          {list.map((sc) => {
            const m = members(sc, g);
            const risky = m.filter((r) => Number(r.criticalVulnCount ?? 0) > 0).length;
            return (
              <section key={sc.id} className="card hover as-sc-card" onClick={() => nav(`/assets/smart-classes/${sc.id}`)}>
                <div className="row" style={{ gap: 12, alignItems: "flex-start" }}>
                  <span className="as-sc-ico" style={{ background: sc.color + "1f", color: sc.color }}><Icon name={sc.icon} size={20} /></span>
                  <div className="grow">
                    <div className="strong" style={{ fontSize: 15 }}>{sc.name}</div>
                    <div className="row" style={{ gap: 6, marginTop: 4 }}><span className="tag class">{sc.target === "*" ? "Any asset" : sc.target}</span><span className="faint small">match {sc.match}</span></div>
                  </div>
                  <div style={{ textAlign: "right" }}><div className="num" style={{ fontSize: 26, fontWeight: 650, lineHeight: 1 }}>{m.length}</div><div className="faint xs">members</div></div>
                </div>
                <div className="muted small as-clamp">{sc.description}</div>
                <div className="as-rule-preview mono">{sc.rules.map((r) => termToText(r.prop, r.op, r.value)).join(sc.match === "all" ? "  AND  " : "  OR  ") || "every asset"}</div>
                <div className="row small" style={{ gap: 8 }}>
                  <Avatar name={personName(sc.owner)} size="sm" /><span className="muted grow ellipsis">{personName(sc.owner)} · updated {ago(sc.updatedAt)}</span>
                  {risky > 0 && <span className="badge tone-crit">{risky} with critical vulns</span>}
                </div>
              </section>
            );
          })}
        </div>
      )}
      {edit && <ClassEditor initial={edit === "new" ? undefined : edit} onClose={() => setEdit(null)} onSaved={(id) => nav(`/assets/smart-classes/${id}`)} />}
    </div>
  );
}

export function SmartClassDetail() {
  const { id } = useParams();
  const list = smartClassesSlice.use();
  const sc = list.find((s) => s.id === id);
  const g = useEntities();
  const nav = useNavigate();
  const toast = useToast();
  const [edit, setEdit] = useState(false);
  const [del, setDel] = useState(false);
  const [assetId, setAssetId] = useState<string | null>(null);
  const m = useMemo(() => (sc ? members(sc, g) : []), [sc, g]);
  if (!sc) return <div className="page"><PageHeader title="Smart class" back={{ label: "Smart classes", to: "/assets/smart-classes" }} /><div className="card"><EmptyState icon="layers" title="This smart class was deleted" action={<button className="btn" onClick={() => nav("/assets/smart-classes")}>Back to smart classes</button>} /></div></div>;
  const isId = sc.target === "UnifiedIdentity";
  const keys = isId ? ["displayName", "_class", "email", "mfa", "privileged", "nhiType", "aiPlatform", "managed", "lob", "lastSeen"] : ["displayName", "nodeType", "oem", "lob", "edrInstalled", "hostType", "openVulnCount", "topVuln", "maxRisk", "ip", "osVersion", "public", "criticality", "lastSeen"];
  const q = classQuery(sc);
  return (
    <div className="page as-page">
      <PageHeader title={sc.name} back={{ label: "Smart classes", to: "/assets/smart-classes" }} actions={<>
        <button className="btn sm" onClick={() => openInSearch(q, nav)}><Icon name="terminal" size={14} /> Open in query console</button>
        <button className="btn sm" onClick={() => {
          const nid = uid("sc");
          smartClassesSlice.set((l) => [...l, { ...sc, id: nid, name: `${sc.name} (copy)`, rules: sc.rules.map((r) => ({ ...r, id: uid("r") })), createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }]);
          toast("Smart class duplicated"); nav(`/assets/smart-classes/${nid}`);
        }}><Icon name="copy" size={14} /> Duplicate</button>
        <button className="btn sm" onClick={() => setEdit(true)}><Icon name="pencil" size={14} /> Edit rules</button>
        <button className="btn sm danger" onClick={() => setDel(true)}><Icon name="trash" size={14} /></button>
      </>} />
      <div className="row" style={{ gap: 14, alignItems: "flex-start" }}>
        <span className="as-sc-ico lg" style={{ background: sc.color + "1f", color: sc.color }}><Icon name={sc.icon} size={24} /></span>
        <div className="grow"><div className="muted">{sc.description}</div><div className="row small" style={{ gap: 8, marginTop: 6 }}><span className="tag class">{sc.target === "*" ? "Any asset" : sc.target}</span><span className="faint">Owned by {personName(sc.owner)} · created {ago(sc.createdAt)}</span></div></div>
      </div>
      <div className="grid g4">
        <Kpi value={m.length} label="Members" icon="layers" tone="neutral" />
        {isId ? (<>
          <Kpi value={m.filter((r) => r.privileged).length} label="Privileged" icon="key" tone="high" />
          <Kpi value={m.filter((r) => r.mfa === false && !r.nhi).length} label="Humans without MFA" icon="lock" tone="crit" />
          <Kpi value={m.filter((r) => r.aiPlatform).length} label="Used by AI platforms" icon="bot" tone="violet" />
        </>) : (<>
          <Kpi value={m.filter((r) => Number(r.criticalVulnCount) > 0).length} label="With critical vulnerabilities" icon="triangle" tone="crit" />
          <Kpi value={m.filter((r) => r.public).length} label="Internet-facing" icon="globe" tone="high" />
          <Kpi value={m.filter((r) => r.managed === "Unmanaged").length} label="Unmanaged" icon="laptop" tone="violet" />
        </>)}
      </div>
      <section className="card pad">
        <div className="row" style={{ marginBottom: 10 }}><h3 className="grow" style={{ fontSize: 15 }}>Rules</h3><span className="muted small">Match {sc.match === "all" ? "all rules" : "any rule"}</span></div>
        <div className="col" style={{ gap: 6 }}>
          {sc.rules.map((r, i) => (
            <div key={r.id} className="row as-rule-line">
              <span className="faint small" style={{ width: 40 }}>{i === 0 ? "WHERE" : sc.match === "all" ? "AND" : "OR"}</span>
              <span className="mono small strong">{PROP_BY_KEY.get(r.prop)?.label ?? r.prop}</span><span className="badge outline mono">{opLabel(r.op)}</span>{r.op !== "exists" && r.op !== "missing" && <span className="tag mono">{r.value}</span>}
            </div>
          ))}
          {!sc.rules.length && <div className="muted small">No rules: every {sc.target === "*" ? "asset" : sc.target} is a member.</div>}
        </div>
        <div className="section-label" style={{ margin: "14px 0 6px" }}>Equivalent query</div>
        <div className="codeblock">{q}</div>
      </section>
      <div className="as-tblcard"><DataTable rows={m} columns={columnsFor(keys)} rowKey={(r) => r.id} onRowClick={(r) => setAssetId(r.id)} pageSize={20} initialSort={isId ? undefined : { key: "maxRisk", dir: "desc" }}
        toolbar={<><span className="strong">Members</span><span className="chip-count">{m.length}</span><span className="spacer" />
          <button className="btn sm" onClick={async () => { const ok = await copyText(toCsv(csvRows(m, keys))); toast(ok ? `Copied ${m.length} members as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert"); }}><Icon name="copy" size={14} /> Copy as CSV</button></>}
        empty={<EmptyState icon="layers" title="No members right now" body="No asset currently matches these rules. Membership updates as data changes." />} /></div>
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
      {edit && <ClassEditor initial={sc} onClose={() => setEdit(false)} />}
      <ConfirmDialog open={del} onClose={() => setDel(false)} danger title={`Delete "${sc.name}"?`} confirmLabel="Delete smart class"
        body="The class and its rules are removed. Assets are not changed." onConfirm={() => { smartClassesSlice.set((l) => l.filter((x) => x.id !== sc.id)); logActivity(`deleted smart class "${sc.name}"`); toast("Smart class deleted"); nav("/assets/smart-classes"); }} />
    </div>
  );
}

const OPS: { value: RuleOp; label: string }[] = [
  { value: "=", label: "equals" }, { value: "!=", label: "does not equal" }, { value: "~=", label: "contains" }, { value: ">", label: "greater than" }, { value: ">=", label: "at least" },
  { value: "<", label: "less than" }, { value: "<=", label: "at most" }, { value: "exists", label: "is set" }, { value: "missing", label: "is not set" },
];
const opLabel = (op: RuleOp) => OPS.find((o) => o.value === op)?.label ?? op;
const COLORS = ["#4f46e5", "#0f766e", "#dc2626", "#ea580c", "#db2777", "#2563eb", "#a16207", "#16a34a"];
const ICONS = ["layers", "globe", "star", "laptop", "key", "bot", "server", "shield", "flag", "cloud", "database", "target"];

export function ClassEditor({ initial, onClose, onSaved }: { initial?: SmartClass; onClose: () => void; onSaved?: (id: string) => void }) {
  const g = useEntities();
  const toast = useToast();
  const [name, setName] = useState(initial?.name ?? "");
  const [desc, setDesc] = useState(initial?.description ?? "");
  const [target, setTarget] = useState<SmartClass["target"]>(initial?.target ?? "UnifiedDevice");
  const [match, setMatch] = useState<SmartClass["match"]>(initial?.match ?? "all");
  const [rules, setRules] = useState<Rule[]>(initial?.rules.map((r) => ({ ...r })) ?? [{ id: uid("r"), prop: "public", op: "=", value: "true" }]);
  const [color, setColor] = useState(initial?.color ?? COLORS[0]);
  const [icon, setIcon] = useState(initial?.icon ?? "layers");
  const cls = targetClasses(target);
  const props = PROPS.filter((p) => p.classes.some((c) => cls.includes(c)) && p.key !== "_type");
  const preview = members({ rules, match, target }, g);
  const setRule = (id: string, ch: Partial<Rule>) => setRules((l) => l.map((r) => (r.id === id ? { ...r, ...ch } : r)));
  const suggestions = (prop: string) => {
    const set = new Map<string, number>();
    for (const r of g.records) if (cls.includes(r._class)) for (const v of chipValues(prop, r)) if (v !== "(none)") set.set(v, (set.get(v) ?? 0) + 1);
    const p = PROP_BY_KEY.get(prop);
    if (p?.type === "boolean") return ["true", "false"];
    return [...set.entries()].sort((a, b) => b[1] - a[1]).slice(0, 30).map(([v]) => v);
  };
  const save = () => {
    const now = new Date().toISOString();
    const clean = rules.filter((r) => r.prop && (r.op === "exists" || r.op === "missing" || r.value.trim() !== ""));
    if (initial) {
      smartClassesSlice.set((l) => l.map((x) => (x.id === initial.id ? { ...x, name: name.trim(), description: desc.trim(), target, match, rules: clean, color, icon, updatedAt: now } : x)));
      logActivity(`updated the rules of smart class "${name.trim()}"`);
      toast("Smart class saved");
      onClose();
    } else {
      const id = uid("sc");
      smartClassesSlice.set((l) => [...l, { id, name: name.trim(), description: desc.trim() || "Custom smart class.", target, match, rules: clean, color, icon, owner: currentUser(), createdAt: now, updatedAt: now }]);
      logActivity(`created smart class "${name.trim()}"`);
      toast(`Smart class "${name.trim()}" created`);
      onClose(); onSaved?.(id);
    }
  };
  return (
    <Modal open onClose={onClose} size="wide" title={initial ? `Edit ${initial.name}` : "New smart class"}
      footer={<><span className="muted small"><span className="strong" style={{ color: "var(--ink)" }}>{preview.length}</span> matching {target === "*" ? "assets" : target} right now</span><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim()} onClick={save}>{initial ? "Save changes" : "Create smart class"}</button></>}>
      <div className="grid g2">
        <Field label="Name"><input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Internet-facing Windows servers" /></Field>
        <Field label="Applies to">
          <Seg value={target} onChange={(t) => { setTarget(t); setRules((l) => l.filter((r) => PROP_BY_KEY.get(r.prop)?.classes.some((c) => targetClasses(t).includes(c)))); }}
            options={[{ value: "UnifiedDevice", label: "Devices" }, { value: "UnifiedIdentity", label: "Identities" }, { value: "*", label: "Any asset" }]} />
        </Field>
      </div>
      <Field label="Description"><input className="input" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="What the group is for" /></Field>
      <div className="grid g2">
        <Field label="Color"><div className="row" style={{ gap: 6 }}>{COLORS.map((c) => <button key={c} type="button" className="as-swatch" style={{ background: c, outline: c === color ? "2px solid var(--ink)" : undefined }} onClick={() => setColor(c)} aria-label={`Color ${c}`} />)}</div></Field>
        <Field label="Icon"><div className="row wrap" style={{ gap: 4 }}>{ICONS.map((i) => <button key={i} type="button" className="icon-btn sm" style={{ background: i === icon ? "var(--surface-3)" : undefined, color: i === icon ? color : undefined }} onClick={() => setIcon(i)} aria-label={i}><Icon name={i} size={16} /></button>)}</div></Field>
      </div>
      <div className="col" style={{ gap: 8 }}>
        <div className="row"><span className="strong grow" style={{ fontSize: 13 }}>Rules</span><span className="muted small">Match</span><Seg size="sm" value={match} onChange={setMatch} options={[{ value: "all", label: "All" }, { value: "any", label: "Any" }]} /></div>
        {rules.map((r, i) => {
          const sugg = suggestions(r.prop);
          return (
            <div key={r.id} className="row as-rule-row">
              <span className="faint small" style={{ width: 44 }}>{i === 0 ? "Where" : match === "all" ? "and" : "or"}</span>
              <select className="select sm as-select" style={{ width: 190, maxWidth: "100%" }} value={r.prop} onChange={(e) => setRule(r.id, { prop: e.target.value, value: "" })}>
                {props.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}
              </select>
              <select className="select sm as-select" style={{ width: 150, maxWidth: "100%" }} value={r.op} onChange={(e) => setRule(r.id, { op: e.target.value as RuleOp })}>
                {OPS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
              {r.op !== "exists" && r.op !== "missing" ? (
                <>
                  <input className="input sm grow as-rule-val" list={`sugg-${r.id}`} value={r.value} placeholder="Value" onChange={(e) => setRule(r.id, { value: e.target.value })} />
                  <datalist id={`sugg-${r.id}`}>{sugg.map((s) => <option key={s} value={s} />)}</datalist>
                </>
              ) : <span className="grow" />}
              <button className="icon-btn sm" aria-label="Remove rule" onClick={() => setRules((l) => l.filter((x) => x.id !== r.id))}><Icon name="trash" size={14} /></button>
            </div>
          );
        })}
        <div><button className="btn sm" onClick={() => setRules((l) => [...l, { id: uid("r"), prop: props[0]?.key ?? "displayName", op: "=", value: "" }])}><Icon name="plus" size={14} /> Add rule</button></div>
      </div>
      <div className="col" style={{ gap: 6 }}>
        <div className="section-label">Preview</div>
        <div className="codeblock" style={{ padding: "8px 12px" }}>{classQuery({ rules, match, target })}</div>
        <div className="row wrap" style={{ gap: 6 }}>
          {preview.slice(0, 12).map((r) => <span key={r.id} className="tag">{r.displayName}</span>)}
          {preview.length > 12 && <span className="faint small">and {preview.length - 12} more</span>}
          {!preview.length && <span className="muted small">No assets match these rules yet.</span>}
        </div>
      </div>
    </Modal>
  );
}
