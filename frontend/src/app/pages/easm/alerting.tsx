/** Alert rules and exposure policies (console-owned configuration; evaluated against whatever data source is active). */
import { useMemo, useState } from "react";
import { DataTable, Modal, Field, Toggle, ConfirmDialog, Drawer, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { LOBS_SEED } from "../../data/core";
import {
  rulesSlice, exposurePoliciesSlice, channelsSlice, evaluatePolicy, logEa, lobName, SEVS, SEV_RANK, isOpen, daysLeft,
  type AlertRule, type RuleTrigger, type ExposurePolicy, type PolicyCheck, type EaSev,
} from "../../data/easm";
import { useEa, type Ea } from "./store";
import { Sev, ESelect, EaMenu, CopyMenu, agoShort, cap, LobTag, openEntity } from "./common";

export const TRIGGER_LABEL: Record<RuleTrigger, string> = {
  new_port: "New open port", new_host: "New host", new_vuln: "New exposure", kev: "New KEV exposure", telco: "Telecom plane exposed", takeover: "Takeover candidate",
  cert_expiry: "Certificate expiring", new_subdomain: "New sub-domain", leaked_cred: "Leaked credential", policy: "Exposure policy violated",
};
/** How many items in the current data the rule would match (used for the "Test" preview). */
function ruleMatches(r: AlertRule, ea: Ea): number {
  const week = Date.now() - 7 * 864e5;
  const inLob = (hostId?: string) => !r.lob || ea.lobOf(hostId ? ea.hostById.get(hostId) : undefined) === r.lob;
  const sevOk = (s: EaSev) => SEV_RANK[s] >= SEV_RANK[r.minSeverity];
  const recent = (iso: string) => new Date(iso).getTime() >= week;
  switch (r.trigger) {
    case "new_port": case "new_host": case "new_subdomain": return ea.changes.filter((c) => c.kind === r.trigger && recent(c.at) && sevOk(c.severity) && inLob(c.hostId)).length;
    case "new_vuln": return ea.findings.filter((f) => isOpen(f) && recent(f.firstSeen) && sevOk(f.severity) && inLob(f.hostId)).length;
    case "kev": return ea.findings.filter((f) => isOpen(f) && f.kev && sevOk(f.severity) && inLob(f.hostId)).length;
    case "telco": return ea.findings.filter((f) => isOpen(f) && !!f.telco && sevOk(f.severity) && inLob(f.hostId)).length;
    case "takeover": return ea.takeovers.filter((t) => t.state === "open" && sevOk(t.severity)).length;
    case "cert_expiry": return ea.certs.filter((c) => daysLeft(c.notAfter) <= 30 && inLob(c.hostId)).length;
    case "leaked_cred": return ea.leaked.filter((l) => (l.status ?? "new") === "new").length;
    case "policy": return exposurePoliciesSlice.get().filter((p) => p.enabled && SEV_RANK[p.severity] >= SEV_RANK[r.minSeverity]).reduce((n, p) => n + evaluatePolicy(p, ea).length, 0);
  }
}

/* ---------------------------------------------------------------- alert rules */
export function RulesTab() {
  const ea = useEa();
  const toast = useToast();
  const rules = rulesSlice.use();
  const channels = channelsSlice.use();
  const [edit, setEdit] = useState<AlertRule | "new" | null>(null);
  const [del, setDel] = useState<AlertRule | null>(null);
  const chName = (id: string) => channels.find((c) => c.id === id)?.name ?? id;
  const cols: Column<AlertRule>[] = [
    { key: "on", header: "On", width: 60, render: (r) => <span onClick={(e) => e.stopPropagation()}><Toggle on={r.enabled} label="Enabled" onChange={(v) => { rulesSlice.set((l) => l.map((x) => (x.id === r.id ? { ...x, enabled: v } : x))); logEa(v ? "Enabled alert rule" : "Disabled alert rule", r.name); toast(v ? "Rule on" : "Rule off", "check"); }} /></span> },
    { key: "n", header: "Rule", sort: (r) => r.name, render: (r) => <span className="col" style={{ gap: 2 }}><span className="strong small">{r.name}</span><span className="xs muted">{TRIGGER_LABEL[r.trigger]}{r.throttleMin ? ` · at most once per ${r.throttleMin >= 60 ? `${r.throttleMin / 60} h` : `${r.throttleMin} min`}` : ""}</span></span>, width: 320 },
    { key: "s", header: "Min severity", sort: (r) => SEV_RANK[r.minSeverity], render: (r) => <Sev s={r.minSeverity} /> },
    { key: "lob", header: "Scope", sort: (r) => lobName(r.lob), render: (r) => (r.lob ? <LobTag id={r.lob} /> : <span className="small muted">All LOBs</span>) },
    { key: "c", header: "Deliver to", render: (r) => <span className="small ellipsis" title={r.channels.map(chName).join(", ")}>{r.channels.map(chName).join(", ") || <span className="faint">nowhere</span>}{r.createTicket && <span className="ea-pill info" style={{ marginLeft: 6 }}>+ ticket</span>}</span> },
    { key: "f", header: "Fired", align: "right", sort: (r) => r.fired, render: (r) => <span className="col" style={{ gap: 0, alignItems: "flex-end" }}><span className="mono small">{r.fired}</span><span className="xs muted">{r.lastFired ? agoShort(r.lastFired) : "never"}</span></span> },
    { key: "x", header: "", width: 44, render: (r) => <EaMenu items={[
      { label: "Edit", icon: "pencil", onClick: () => setEdit(r) },
      { label: "Test against current data", icon: "play", onClick: () => { const n = ruleMatches(r, ea); toast(n ? `${n} item(s) would trigger “${r.name}” now` : "Nothing in the current data triggers this rule", n ? "bell" : "check"); } },
      { label: "Duplicate", icon: "copy", onClick: () => { rulesSlice.set((l) => [...l, { ...r, id: uid("ar"), name: `${r.name} (copy)`, shipped: false, fired: 0, lastFired: undefined }]); toast("Rule duplicated", "copy"); } },
      { sep: true, label: "" },
      { label: "Delete", icon: "trash", danger: true, disabled: r.shipped, onClick: () => setDel(r) },
    ]} /> },
  ];
  return (
    <>
      <div className="row"><span className="small muted">Rules decide which events become alerts, where they go and whether a ticket is opened. They are evaluated after every scan.</span><span className="spacer" />
        <CopyMenu what="alert rules" rows={() => rules.map((r) => ({ name: r.name, trigger: TRIGGER_LABEL[r.trigger], min_severity: r.minSeverity, lob: lobName(r.lob), channels: r.channels.map(chName).join(" "), ticket: r.createTicket, enabled: r.enabled, fired: r.fired }))} />
        <button className="btn sm primary" onClick={() => setEdit("new")}><Icon name="plus" size={13} />New rule</button></div>
      <DataTable rows={rules} columns={cols} rowKey={(r) => r.id} onRowClick={(r) => setEdit(r)} initialSort={{ key: "f", dir: "desc" }} empty={<div className="ea-empty-sm">No alert rules. Without one, changes are recorded but nobody is told.</div>} />
      {edit && <RuleModal rule={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
      <ConfirmDialog open={!!del} danger title="Delete alert rule?" confirmLabel="Delete" body={`“${del?.name}” stops firing. Alerts it already raised stay.`} onClose={() => setDel(null)}
        onConfirm={() => { if (!del) return; rulesSlice.set((l) => l.filter((x) => x.id !== del.id)); logEa("Deleted alert rule", del.name); toast("Rule deleted", "trash"); }} />
    </>
  );
}
function RuleModal({ rule, onClose }: { rule: AlertRule | null; onClose: () => void }) {
  const toast = useToast();
  const channels = channelsSlice.use();
  const [d, setD] = useState<AlertRule>(rule ?? { id: uid("ar"), name: "", trigger: "new_vuln", minSeverity: "high", lob: "", channels: channels.filter((c) => c.enabled).map((c) => c.id).slice(0, 1), enabled: true, throttleMin: 0, fired: 0, createTicket: false });
  const set = (c: Partial<AlertRule>) => setD((x) => ({ ...x, ...c }));
  const save = () => {
    if (!d.name.trim()) return toast("Name the rule", "alert");
    rulesSlice.set((l) => (rule ? l.map((x) => (x.id === rule.id ? d : x)) : [...l, d]));
    logEa(rule ? "Edited alert rule" : "Created alert rule", d.name); toast("Rule saved", "check"); onClose();
  };
  return (
    <Modal open onClose={onClose} title={rule ? "Edit alert rule" : "New alert rule"} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={save}>Save rule</button></>}>
      <Field label="Name"><input className="input" value={d.name} maxLength={120} onChange={(e) => set({ name: e.target.value })} placeholder="e.g. New KEV on the billing edge" autoFocus /></Field>
      <div className="grid g2">
        <Field label="When"><ESelect value={d.trigger} onChange={(v) => set({ trigger: v as RuleTrigger })} options={(Object.keys(TRIGGER_LABEL) as RuleTrigger[]).map((k) => ({ value: k, label: TRIGGER_LABEL[k] }))} /></Field>
        <Field label="Minimum severity"><ESelect value={d.minSeverity} onChange={(v) => set({ minSeverity: v as EaSev })} options={SEVS.map((s) => ({ value: s, label: cap(s) }))} /></Field>
        <Field label="Line of business"><ESelect value={d.lob} onChange={(v) => set({ lob: v })} options={[{ value: "", label: "All LOBs" }, ...LOBS_SEED.map((l) => ({ value: l.id, label: l.name }))]} /></Field>
        <Field label="Throttle" hint="Group repeats into one alert"><ESelect value={String(d.throttleMin)} onChange={(v) => set({ throttleMin: Number(v) })} options={[{ value: "0", label: "Every event" }, { value: "60", label: "Once an hour" }, { value: "240", label: "Every 4 hours" }, { value: "1440", label: "Once a day" }]} /></Field>
      </div>
      <Field label="Deliver to">
        <div className="col" style={{ gap: 6 }}>{channels.map((c) => (
          <label key={c.id} className="row small" style={{ gap: 8 }}><input type="checkbox" className="checkbox" checked={d.channels.includes(c.id)} onChange={(e) => set({ channels: e.target.checked ? [...d.channels, c.id] : d.channels.filter((x) => x !== c.id) })} />{c.name}<span className="faint">· {c.kind}{c.enabled ? "" : " · off"}</span></label>
        ))}{!channels.length && <span className="small muted">No channels yet — add one in the Channels tab.</span>}</div>
      </Field>
      <label className="row small" style={{ gap: 8 }}><input type="checkbox" className="checkbox" checked={d.createTicket} onChange={(e) => set({ createTicket: e.target.checked })} />Also open a ticket in the default tracker (Integrations)</label>
    </Modal>
  );
}

/* ---------------------------------------------------------------- exposure policies */
const CHECK_LABEL: Record<PolicyCheck, string> = {
  no_telco_internet: "No telecom signalling / user plane on the internet", no_remote_admin: "No remote administration ports", tls_modern: "Only TLS 1.2 or newer", cert_valid: "Valid, trusted certificates",
  hsts: "HSTS on every HTTPS app", no_kev: "No known-exploited (KEV) exposure", no_takeover: "No dangling CNAMEs", dmarc_enforced: "DMARC enforced on brand domains", no_public_bucket: "No public storage buckets",
  no_db_internet: "No databases on the internet", mgmt_not_public: "Element managers and BMCs not public", no_file_sharing: "No file sharing (FTP, SMB, NFS) on the internet",
};
export function PoliciesTab() {
  const ea = useEa();
  const toast = useToast();
  const list = exposurePoliciesSlice.use();
  const [open, setOpen] = useState<ExposurePolicy | null>(null);
  const [add, setAdd] = useState(false);
  const evald = useMemo(() => list.map((p) => ({ p, v: p.enabled ? evaluatePolicy(p, ea) : [] })), [list, ea]);
  const failing = evald.filter((x) => x.p.enabled && x.v.length);
  const fw = [...new Set(list.map((p) => p.framework))];
  const cols: Column<(typeof evald)[number]>[] = [
    { key: "st", header: "Result", width: 110, sort: (x) => (x.p.enabled ? (x.v.length ? 2 : 1) : 0), render: (x) => (!x.p.enabled ? <span className="ea-pill">Off</span> : x.v.length ? <span className="ea-pill bad">{x.v.length} violation{x.v.length === 1 ? "" : "s"}</span> : <span className="ea-pill live">Passing</span>) },
    { key: "n", header: "Policy", sort: (x) => x.p.name, render: (x) => <span className="col" style={{ gap: 2 }}><span className="strong small">{x.p.name}</span><span className="xs muted">{x.p.description}</span></span>, width: 420 },
    { key: "fw", header: "Framework", sort: (x) => x.p.framework, render: (x) => <span className="col" style={{ gap: 0 }}><span className="small">{x.p.framework}</span><span className="xs muted">{x.p.control}</span></span> },
    { key: "s", header: "Severity", sort: (x) => SEV_RANK[x.p.severity], render: (x) => <Sev s={x.p.severity} /> },
    { key: "lob", header: "Scope", render: (x) => (x.p.lob ? <LobTag id={x.p.lob} /> : <span className="small muted">All LOBs</span>) },
    { key: "on", header: "On", width: 60, render: (x) => <span onClick={(e) => e.stopPropagation()}><Toggle on={x.p.enabled} label="Enabled" onChange={(v) => { exposurePoliciesSlice.set((l) => l.map((y) => (y.id === x.p.id ? { ...y, enabled: v } : y))); toast(v ? "Policy on — evaluated after every scan" : "Policy off", "check"); }} /></span> },
  ];
  return (
    <>
      <div className="ea-kpigrid">
        <div className={`ea-kp ${failing.length ? "crit" : ""}`}><span className="ea-kp-v">{failing.length}</span><span className="ea-kp-m">policies failing</span></div>
        <div className="ea-kp"><span className="ea-kp-v">{evald.filter((x) => x.p.enabled && !x.v.length).length}</span><span className="ea-kp-m">policies passing</span></div>
        <div className="ea-kp"><span className="ea-kp-v">{failing.reduce((n, x) => n + x.v.length, 0)}</span><span className="ea-kp-m">violations to fix</span></div>
        <div className="ea-kp"><span className="ea-kp-v">{fw.length}</span><span className="ea-kp-m">frameworks mapped</span></div>
      </div>
      <div className="row"><span className="small muted">Exposure policies are rules the external surface must always meet. A violation raises an alert through any rule set to “Exposure policy violated”.</span><span className="spacer" />
        <CopyMenu what="policy results" rows={() => evald.flatMap((x) => (x.v.length ? x.v : [{ id: "", label: "" }]).map((v) => ({ policy: x.p.name, framework: x.p.framework, control: x.p.control, enabled: x.p.enabled, result: x.p.enabled ? (x.v.length ? "fail" : "pass") : "off", violation: v.label })))} />
        <button className="btn sm primary" onClick={() => setAdd(true)}><Icon name="plus" size={13} />New policy</button></div>
      <DataTable rows={evald} columns={cols} rowKey={(x) => x.p.id} onRowClick={(x) => setOpen(x.p)} initialSort={{ key: "st", dir: "desc" }} />
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open?.name ?? ""} sub={open ? `${open.framework} ${open.control} · ${CHECK_LABEL[open.check]}` : ""}
        actions={<span className="ea-pill">{open?.lob ? lobName(open.lob) : "All LOBs"}</span>}>
        {open && (() => {
          const v = evald.find((x) => x.p.id === open.id)?.v ?? [];
          return (
            <div className="col" style={{ gap: 12 }}>
              <div className="small" style={{ color: "var(--ink-2)" }}>{open.description}</div>
              {v.length ? <div className="ea-list">{v.map((x) => (
                <button key={x.id} className="ea-li" onClick={() => { if (x.hostId) openEntity("ip", x.hostId); }} disabled={!x.hostId}>
                  <Icon name="alert" size={14} style={{ color: "var(--crit)" }} /><span className="main"><span className="t1 mono">{x.label}</span></span>{x.hostId && <Icon name="chevronRight" size={14} />}
                </button>
              ))}</div> : <div className="ea-empty-sm"><Icon name="checkCircle" size={16} /> Nothing violates this policy right now.</div>}
              <div className="row"><span className="spacer" />{!open.id.startsWith("ep-") && <button className="btn sm danger" onClick={() => { exposurePoliciesSlice.set((l) => l.filter((p) => p.id !== open.id)); setOpen(null); toast("Policy deleted", "trash"); }}><Icon name="trash" size={13} />Delete policy</button>}</div>
            </div>
          );
        })()}
      </Drawer>
      {add && <PolicyModal onClose={() => setAdd(false)} />}
    </>
  );
}
function PolicyModal({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const [d, setD] = useState<ExposurePolicy>({ id: uid("epx"), name: "", framework: "Internal", control: "", description: "", check: "no_kev", severity: "high", enabled: true, lob: "" });
  const set = (c: Partial<ExposurePolicy>) => setD((x) => ({ ...x, ...c }));
  return (
    <Modal open onClose={onClose} title="New exposure policy" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={() => { exposurePoliciesSlice.set((l) => [...l, { ...d, name: d.name.trim() || CHECK_LABEL[d.check], description: d.description.trim() || CHECK_LABEL[d.check] }]); logEa("Created exposure policy", d.name || CHECK_LABEL[d.check]); toast("Policy added", "check"); onClose(); }}>Add policy</button></>}>
      <Field label="Check"><ESelect value={d.check} onChange={(v) => set({ check: v as PolicyCheck })} options={(Object.keys(CHECK_LABEL) as PolicyCheck[]).map((k) => ({ value: k, label: CHECK_LABEL[k] }))} /></Field>
      <Field label="Name"><input className="input" value={d.name} maxLength={120} onChange={(e) => set({ name: e.target.value })} placeholder={CHECK_LABEL[d.check]} /></Field>
      <div className="grid g2">
        <Field label="Framework"><ESelect value={d.framework} onChange={(v) => set({ framework: v as ExposurePolicy["framework"] })} options={["Internal", "GSMA FS.11", "NIS2", "PCI DSS 4.0", "ISO 27001", "CIS"]} /></Field>
        <Field label="Control reference"><input className="input" value={d.control} maxLength={40} onChange={(e) => set({ control: e.target.value })} placeholder="e.g. 4.2.1" /></Field>
        <Field label="Severity"><ESelect value={d.severity} onChange={(v) => set({ severity: v as EaSev })} options={SEVS.map((s) => ({ value: s, label: cap(s) }))} /></Field>
        <Field label="Line of business"><ESelect value={d.lob} onChange={(v) => set({ lob: v })} options={[{ value: "", label: "All LOBs" }, ...LOBS_SEED.map((l) => ({ value: l.id, label: l.name }))]} /></Field>
      </div>
      <Field label="Description"><textarea className="textarea" rows={3} value={d.description} maxLength={400} onChange={(e) => set({ description: e.target.value })} /></Field>
    </Modal>
  );
}
