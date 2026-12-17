/**
 * Inventory corrections in live mode. Uploaded inventories have gaps and spelling variants (a node
 * type left blank, "Cisco" and "CISCO Systems"), and deduplication follows these fields, so they
 * can be corrected here:
 *
 *   - <FieldValuesPanel> : per line of business, every value of one field (node type by default,
 *     or OEM, MSP, domain, OS version, your own fields, extra inventory columns) with how many
 *     assets carry it and their open vulnerabilities (GET /api/lobs/{id}/field-values). Rename a
 *     value (merging it into another) or fill the blanks (POST …/field-values/rename); the assets
 *     are then regrouped in a background job whose progress shows here.
 *   - <InlineFieldEdit> : one asset's value edited in place in the asset table (PATCH /api/hosts/{id}).
 *   - <HostFieldsModal> : every inventory field of one asset (built-ins and your own fields).
 *
 * Nothing here rescores: corrected vulnerabilities wait for the next prioritization run.
 */
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Modal, PageLoading, SearchInput, Spinner, cx, useToast } from "../ui/kit";
import { Icon } from "../ui/icons";
import * as api from "./api";
import { JobProgress } from "./JobsUI";
import { isActiveJob, trackJob, useActiveJob, useJob, useJobEnded } from "./jobs";
import { useLiveSession } from "./ui";

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
export const canEditInventory = (role?: string) => role === "admin" || role === "analyst";
const BLANK = "(blank)";
/** Vulnerability-side fields (from the scan): not stored on the asset, so not correctable here. */
const SCAN_ONLY = new Set(["oem_vendor", "software_product"]);
const FALLBACK_FIELDS: api.DedupFieldOption[] = [
  { key: "node_type", label: "Node type", source: "inventory" },
  { key: "oem", label: "OEM", source: "inventory" },
  { key: "msp", label: "MSP", source: "inventory" },
  { key: "domain_name", label: "Domain name", source: "inventory" },
  { key: "os_version", label: "OS / software version", source: "inventory" },
];

/** The asset fields a value can be corrected for (from the dedup rules' field list; a short built-in list on failure). */
export function useAssetFields(): api.DedupFieldOption[] {
  const [fields, setFields] = useState<api.DedupFieldOption[]>(FALLBACK_FIELDS);
  useEffect(() => {
    let alive = true;
    api.dedupRules.get().then((d) => {
      if (!alive) return;
      const list = d.fields.filter((f) => !SCAN_ONLY.has(f.key));
      if (list.length) setFields(list.some((f) => f.key === "node_type") ? list : [FALLBACK_FIELDS[0], ...list]);
    }).catch(() => undefined);
    return () => { alive = false; };
  }, []);
  return fields;
}

const SOURCE_GROUP: Record<string, string> = { scan: "From the scan", inventory: "Inventory template", custom: "Your fields", attribute: "Extra inventory columns" };
/** A native select with the fields grouped by where they come from. */
export function FieldSelect({ fields, value, onChange, ariaLabel }: { fields: api.DedupFieldOption[]; value: string; onChange: (k: string) => void; ariaLabel: string }) {
  const groups = [...new Set(fields.map((f) => f.source))];
  return (
    <select className="select sm" value={value} aria-label={ariaLabel} onChange={(e) => onChange(e.target.value)}>
      {groups.map((g) => (
        <optgroup key={g} label={SOURCE_GROUP[g] ?? "Other"}>
          {fields.filter((f) => f.source === g).map((f) => <option key={f.key} value={f.key}>{f.label}</option>)}
        </optgroup>
      ))}
    </select>
  );
}

export function FieldValuesPanel({ lobId, lobName, onChanged, onPickNodeType }: { lobId: string; lobName: string; onChanged?: () => void; onPickNodeType?: (v: string) => void }) {
  const role = useLiveSession()?.user?.role;
  const canEdit = canEditInventory(role);
  const toast = useToast();
  const fields = useAssetFields();
  const [field, setField] = useState("node_type");
  const [data, setData] = useState<api.FieldValues | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<{ key: "value" | "hosts" | "open"; dir: "asc" | "desc" }>({ key: "hosts", dir: "desc" });
  const [edit, setEdit] = useState<{ from: string | null; hosts: number } | null>(null);
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const job = useJob(jobId);
  const other = useActiveJob(/^(regroup|rename)/, lobId);
  const shown = job && (isActiveJob(job) || !other) ? job : other;

  useEffect(() => {
    let alive = true;
    setLoading(true); setError(null);
    api.fieldValues.list(lobId, field)
      .then((d) => { if (alive) setData(d); })
      .catch((e) => { if (alive) setError(msg(e)); })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [lobId, field, tick]);
  useJobEnded((j) => { if (j.lob_id === lobId || j.id === jobId) { setTick((n) => n + 1); onChanged?.(); } });

  const label = data?.label ?? fields.find((f) => f.key === field)?.label ?? field;
  const rows = useMemo(() => {
    const list = (data?.values ?? []).filter((r) => !q || (r.value ?? BLANK).toLowerCase().includes(q.toLowerCase()));
    const k = sort.key, d = sort.dir === "asc" ? 1 : -1;
    return [...list].sort((a, b) => {
      if (k === "value") return d * (a.value ?? "").localeCompare(b.value ?? "");
      const x = k === "hosts" ? a.hosts - b.hosts : a.open_vulnerabilities - b.open_vulnerabilities;
      return d * x || (a.value ?? "").localeCompare(b.value ?? "");
    });
  }, [data, q, sort]);
  const blanks = data?.values.find((r) => r.value === null);
  const totalHosts = (data?.values ?? []).reduce((a, r) => a + r.hosts, 0);
  const target = to.trim();
  const merging = data?.values.find((r) => r.value !== null && r.value === target && r.value !== edit?.from);
  const th = (key: "value" | "hosts" | "open", text: ReactNode, num?: boolean) => {
    const on = sort.key === key;
    return (
      <th className={cx("sortable", num && "num")} aria-sort={on ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}
        onClick={() => setSort(on ? { key, dir: sort.dir === "asc" ? "desc" : "asc" } : { key, dir: key === "value" ? "asc" : "desc" })} style={{ cursor: "pointer" }}>
        <span className="row" style={{ gap: 4, justifyContent: num ? "flex-end" : undefined }}>{text}<Icon name={on ? (sort.dir === "asc" ? "chevronUp" : "chevronDown") : "sort"} size={12} style={{ opacity: on ? 1 : 0.4 }} /></span>
      </th>
    );
  };
  const submit = async () => {
    if (!edit || !target) return;
    setBusy(true);
    try {
      const r = await api.fieldValues.rename(lobId, { field, from: edit.from, to: target });
      toast(`${label}: ${r.hosts_changed.toLocaleString()} asset${r.hosts_changed === 1 ? "" : "s"} updated${r.job_id ? "; regrouping their vulnerabilities" : ""}`, "checkCircle");
      if (r.job_id) { setJobId(r.job_id); trackJob(r.job_id); }
      setEdit(null); setTick((n) => n + 1); onChanged?.();
    } catch (e) { toast(msg(e), "alert"); }
    finally { setBusy(false); }
  };

  return (
    <section className="card">
      <div className="card-head">
        <div className="grow">
          <h3>Values of {label}</h3>
          <div className="sub">Every value in {lobName}, with its assets and their open vulnerabilities.{canEdit ? " Rename a value to correct it on all those assets at once, merge two spellings, or fill the blanks." : ""}</div>
        </div>
        <FieldSelect fields={fields} value={field} onChange={(k) => { setField(k); setQ(""); }} ariaLabel="Field" />
      </div>
      <div className="card-body col" style={{ gap: 10 }}>
        {shown && <JobProgress job={shown} compact canCancel={canEdit} />}
        <div className="row wrap" style={{ gap: 8 }}>
          <SearchInput value={q} onChange={setQ} placeholder={`Find a ${label.toLowerCase()}`} style={{ width: 240 }} />
          <span className="spacer grow" />
          {data && loading && <span className="inline-loading" role="status"><Spinner size="sm" />Updating…</span>}
          {data && <span className="muted small">{data.values.filter((v) => v.value !== null).length.toLocaleString()} values · {totalHosts.toLocaleString()} assets{blanks ? ` · ${blanks.hosts.toLocaleString()} blank` : ""}</span>}
          {canEdit && blanks && blanks.hosts > 0 && <button className="btn sm" onClick={() => { setEdit({ from: null, hosts: blanks.hosts }); setTo(""); }}><Icon name="pencil" size={13} /> Fill {blanks.hosts.toLocaleString()} blank</button>}
        </div>
        {error && <div className="lv-status error" role="alert"><Icon name="alert" size={15} className="lv-status-ico" /><span className="lv-status-msg"><b>Could not load the values.</b> {error}</span><button className="btn sm" onClick={() => setTick((n) => n + 1)}><Icon name="refresh" size={14} /> Retry</button></div>}
        {!error && !data && loading && <PageLoading compact label={`Reading the values of ${label}…`} />}
        {data && (
          <div className="fv-scroll">
            <table className="lv-table" aria-busy={loading}>
              <thead><tr>{th("value", label)}{th("hosts", "Assets", true)}{th("open", "Open vulnerabilities", true)}<th style={{ width: 110 }} /></tr></thead>
              <tbody>
                {rows.map((r) => {
                  const pick = field === "node_type" && r.value !== null && onPickNodeType;
                  return (
                    <tr key={r.value ?? "\u0000blank"} className={cx(pick && "clickable")} onClick={() => pick && onPickNodeType!(r.value!)} title={pick ? "Show these assets in the table below" : undefined}>
                      <td>{r.value === null ? <span className="badge tone-med">Blank</span> : <span className="strong">{r.value}</span>}</td>
                      <td className="num mono">{r.hosts.toLocaleString()}</td>
                      <td className="num mono" style={{ color: r.open_vulnerabilities ? undefined : "var(--ink-4)" }}>{r.open_vulnerabilities.toLocaleString()}</td>
                      <td style={{ textAlign: "right" }}>{canEdit && (
                        <button className="btn xs" onClick={(e) => { e.stopPropagation(); setEdit({ from: r.value, hosts: r.hosts }); setTo(r.value ?? ""); }}>
                          {r.value === null ? "Fill blanks" : "Rename"}
                        </button>
                      )}</td>
                    </tr>
                  );
                })}
                {!rows.length && <tr><td colSpan={4} className="muted small">{q ? "No value matches." : `No asset of ${lobName} has a ${label.toLowerCase()} yet.`}</td></tr>}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <Modal open={!!edit} onClose={() => setEdit(null)} size="small" title={edit?.from === null ? `Fill the blank ${label.toLowerCase()}` : `Rename “${edit?.from ?? ""}”`}
        footer={<><span className="spacer" /><button className="btn" onClick={() => setEdit(null)}>Cancel</button>
          <button className="btn primary" disabled={busy || !target || target === edit?.from} onClick={() => void submit()}>
            {busy ? "Saving…" : `${merging ? "Merge" : edit?.from === null ? "Fill" : "Rename"} on ${edit?.hosts.toLocaleString() ?? 0} asset${edit?.hosts === 1 ? "" : "s"}`}
          </button></>}>
        <div className="col" style={{ gap: 10 }}>
          <label className="col" style={{ gap: 4 }}>
            <span className="small strong">New {label.toLowerCase()}</span>
            <input className="input" autoFocus list="fv-values" value={to} onChange={(e) => setTo(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && target && target !== edit?.from) void submit(); }} placeholder="Type a value or pick an existing one" />
            <datalist id="fv-values">{(data?.values ?? []).filter((v) => v.value !== null && v.value !== edit?.from).map((v) => <option key={v.value!} value={v.value!} />)}</datalist>
          </label>
          {merging && <div className="small" style={{ color: "var(--high)" }}><Icon name="info" size={13} /> “{target}” already exists on {merging.hosts.toLocaleString()} assets: the two are merged.</div>}
          <p className="muted small" style={{ margin: 0 }}>
            {edit?.from === null ? <>Sets {label.toLowerCase()} to “{target || "…"}” on the {edit?.hosts.toLocaleString()} assets of {lobName} where it is blank.</>
              : <>Changes {label.toLowerCase()} from “{edit?.from}” to “{target || "…"}” on the {edit?.hosts.toLocaleString()} assets of {lobName} that have it.</>}
            {" "}Their vulnerabilities are regrouped in the background; scores are not recalculated until you run prioritization.
          </p>
        </div>
      </Modal>
    </section>
  );
}

/** One asset's value edited in place: a pencil beside the value; Enter saves, Escape cancels, blank clears. */
export function InlineFieldEdit({ value, label, display, suggestions, onSave }: {
  value: string | null | undefined; label: string; display: ReactNode; suggestions?: string[]; onSave: (v: string | null) => Promise<void>;
}) {
  const [editing, setEditing] = useState(false);
  const [v, setV] = useState(value ?? "");
  const [busy, setBusy] = useState(false);
  const listId = useMemo(() => `ife-${Math.random().toString(36).slice(2)}`, []);
  const save = async () => {
    const next = v.trim() || null;
    if (next === (value ?? null)) { setEditing(false); return; }
    setBusy(true);
    try { await onSave(next); setEditing(false); } catch { /* the caller shows the error */ } finally { setBusy(false); }
  };
  if (!editing) {
    return (
      <span className="ife" onClick={(e) => e.stopPropagation()}>
        <span className="ife-v">{display}</span>
        <button type="button" className="icon-btn sm ife-btn" aria-label={`Edit ${label}`} title={`Edit ${label}`} onClick={() => { setV(value ?? ""); setEditing(true); }}><Icon name="pencil" size={12} /></button>
      </span>
    );
  }
  return (
    <span className="ife editing" onClick={(e) => e.stopPropagation()}>
      <input className="input sm" autoFocus value={v} disabled={busy} aria-label={label} placeholder="Blank" list={suggestions?.length ? listId : undefined}
        onChange={(e) => setV(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void save(); if (e.key === "Escape") setEditing(false); }} />
      {suggestions?.length ? <datalist id={listId}>{suggestions.slice(0, 200).map((s) => <option key={s} value={s} />)}</datalist> : null}
      <button type="button" className="icon-btn sm" disabled={busy} onClick={() => void save()} aria-label={`Save ${label}`}><Icon name="check" size={13} /></button>
      <button type="button" className="icon-btn sm" disabled={busy} onClick={() => setEditing(false)} aria-label="Cancel"><Icon name="x" size={13} /></button>
    </span>
  );
}

/** The built-in inventory fields an asset edit can set, with the host's own key and the template key that names it. */
const BUILTIN_EDITS: { patch: "node_type" | "oem" | "support_org" | "software_version"; tpl: string; label: string }[] = [
  { patch: "node_type", tpl: "node_type", label: "Node type" },
  { patch: "oem", tpl: "oem", label: "OEM" },
  { patch: "support_org", tpl: "msp", label: "MSP" },
  { patch: "software_version", tpl: "os_version", label: "OS / software version" },
];

/** Save one asset's fields; follows the regroup job the backend started (if any). */
export async function saveHostFields(id: string, p: api.HostPatch): Promise<api.HostPatchResult> {
  const r = await api.hosts.update(id, p);
  if (r.regroup_job_id) trackJob(r.regroup_job_id);
  return r;
}

/** Every inventory field of one asset: node type, OEM, MSP, version and your own fields. Blank clears a value. */
export function HostFieldsModal({ host, onClose, onSaved }: { host: api.LiveHost; onClose: () => void; onSaved: (h: api.HostPatchResult) => void }) {
  const toast = useToast();
  const [tpl, setTpl] = useState<api.UploadTemplateField[] | null>(null);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const custom = (host.custom_fields ?? {}) as Record<string, unknown>;
  useEffect(() => {
    let alive = true;
    api.imports.templates().then((t) => { if (alive) setTpl(t.inventory); }).catch(() => { if (alive) setTpl([]); });
    return () => { alive = false; };
  }, []);
  const own = (tpl ?? []).filter((f) => (f.removable ?? !f.builtin) && !f.identifier && !f.hidden);
  const labelOf = (key: string, fallback: string) => tpl?.find((f) => f.key === key)?.label ?? fallback;
  const initial: Record<string, string> = useMemo(() => {
    const m: Record<string, string> = {};
    for (const b of BUILTIN_EDITS) m[b.patch] = String((host as unknown as Record<string, unknown>)[b.patch] ?? "");
    for (const f of own) m[`cf:${f.key}`] = custom[f.key] == null ? "" : String(custom[f.key]);
    return m;
  }, [host, tpl]); // eslint-disable-line react-hooks/exhaustive-deps
  const val = (k: string) => draft[k] ?? initial[k] ?? "";
  const changed = Object.keys(draft).filter((k) => (draft[k] ?? "").trim() !== (initial[k] ?? "").trim());
  const save = async () => {
    const p: api.HostPatch = {};
    const cf: Record<string, string | null> = {};
    for (const k of changed) {
      const v = draft[k].trim() || null;
      if (k.startsWith("cf:")) cf[k.slice(3)] = v; else (p as Record<string, unknown>)[k] = v;
    }
    if (Object.keys(cf).length) p.custom_fields = cf;
    setBusy(true);
    try {
      const r = await saveHostFields(host.id, p);
      toast(r.regroup_job_id ? "Asset saved; regrouping its vulnerabilities" : "Asset saved", "checkCircle");
      onSaved(r); onClose();
    } catch (e) { toast(msg(e), "alert"); }
    finally { setBusy(false); }
  };
  const name = (host.custom_fields?.node_name as string | undefined) ?? host.host_fqdn ?? host.host_ip ?? host.id;
  return (
    <Modal open onClose={onClose} title={`Inventory fields of ${name}`}
      footer={<><span className="faint xs grow">Blank clears a value. Changing a deduplication field regroups this asset's vulnerabilities; scores wait for the next prioritization run.</span>
        <button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={busy || !changed.length} onClick={() => void save()}>{busy ? "Saving…" : "Save"}</button></>}>
      <div className="grid g2">
        {BUILTIN_EDITS.map((b) => (
          <label key={b.patch} className="col" style={{ gap: 4 }}>
            <span className="small strong">{labelOf(b.tpl, b.label)}</span>
            <input className="input" value={val(b.patch)} placeholder="Blank" onChange={(e) => setDraft((d) => ({ ...d, [b.patch]: e.target.value }))} />
          </label>
        ))}
        {own.map((f) => (
          <label key={f.key} className="col" style={{ gap: 4 }}>
            <span className="small strong">{f.label} <span className="faint xs">your field</span></span>
            <input className="input" value={val(`cf:${f.key}`)} placeholder="Blank" onChange={(e) => setDraft((d) => ({ ...d, [`cf:${f.key}`]: e.target.value }))} />
          </label>
        ))}
      </div>
      {tpl === null && <div className="faint xs" style={{ marginTop: 8 }}>Reading your inventory fields…</div>}
    </Modal>
  );
}
