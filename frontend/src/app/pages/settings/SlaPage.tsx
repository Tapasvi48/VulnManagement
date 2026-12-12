/** SLA policy (/configure/sla): days to remediate per severity, reminders, escalation, LOB overrides. */
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { lobsSlice, logActivity, vulnsSlice, type Severity } from "../../data/core";
import { DEFAULT_SLA, contactsSlice, slaOverridesSlice, slaSlice, type SlaOverride, type SlaPolicy } from "../../data/governance";
import { remove, uid, upsert } from "../../data/store";
import { Icon } from "../../ui/icons";
import { ConfirmDialog, EmptyState, Field, Modal, Select, Slider, cx, useToast } from "../../ui/kit";
import { Section, SettingsFrame } from "./common";

const SEVS: { key: "critical" | "high" | "medium" | "low"; label: Severity; color: string }[] = [
  { key: "critical", label: "Critical", color: "var(--crit)" }, { key: "high", label: "High", color: "var(--high)" },
  { key: "medium", label: "Medium", color: "var(--med)" }, { key: "low", label: "Low", color: "var(--low)" },
];
const DAY = 86_400_000;

export function SlaPage() {
  const saved = slaSlice.use();
  const overrides = slaOverridesSlice.use();
  const vulns = vulnsSlice.use();
  const lobs = lobsSlice.use();
  const contacts = contactsSlice.use();
  const toast = useToast();
  const [d, setD] = useState<SlaPolicy>(saved);
  const [ov, setOv] = useState<SlaOverride | "new" | null>(null);
  const [delOv, setDelOv] = useState<SlaOverride | null>(null);
  const dirty = JSON.stringify(d) !== JSON.stringify(saved);
  const valid = d.critical <= d.high && d.high <= d.medium && d.medium <= d.low && d.critical >= 1 && d.reminderDays >= 0 && d.escalateAfterDays >= 0;

  const stats = useMemo(() => {
    const now = Date.now();
    const calc = (p: SlaPolicy) => {
      const out: Record<string, { overdue: number; soon: number; open: number }> = {};
      for (const s of SEVS) out[s.key] = { overdue: 0, soon: 0, open: 0 };
      for (const v of vulns) {
        if (v.status === "resolved") continue;
        const key = v.severity.toLowerCase();
        const o = overrides.find((x) => x.lob === v.lob);
        const days = (o ?? p)[key as "critical"];
        const due = new Date(v.firstSeen).getTime() + days * DAY;
        out[key].open++;
        if (due < now) out[key].overdue++;
        else if (due - now < Math.max(1, p.reminderDays) * DAY) out[key].soon++;
      }
      return out;
    };
    return { now: calc(saved), next: calc(d) };
  }, [vulns, saved, d, overrides]);
  const totalNow = SEVS.reduce((s, x) => s + stats.now[x.key].overdue, 0);
  const totalNext = SEVS.reduce((s, x) => s + stats.next[x.key].overdue, 0);
  const escContacts = contacts.filter((c) => c.typeId === "ct-esc").length;

  const save = () => {
    slaSlice.set(d);
    logActivity(`updated SLA policy: critical ${d.critical}d, high ${d.high}d, medium ${d.medium}d, low ${d.low}d`);
    toast("SLA policy saved — due dates recalculated");
  };

  return (
    <SettingsFrame id="sla" title="SLA policy" sub="Days to remediate from first detection, by severity. Due dates on cases, tickets and exceptions follow this policy."
      actions={<>
        <button className="btn ghost" onClick={() => setD(DEFAULT_SLA)}><Icon name="reset" size={15} /> Reset to defaults</button>
        {dirty && <button className="btn" onClick={() => setD(saved)}>Discard</button>}
        <button className="btn primary" disabled={!dirty || !valid} onClick={save}>Save policy</button>
      </>}>
      <Section title="Days to remediate" sub="Shorter windows for higher severities. Severity follows the vulnerability's priority after SOP rules.">
        <div className="st-sla-grid">
          {SEVS.map((s) => (
            <div key={s.key} className="st-mini" style={{ padding: 16 }}>
              <div className="row"><span className="st-dot" style={{ background: s.color }} /><span className="strong grow">{s.label}</span></div>
              <div className="st-num-input">
                <input className="input" type="number" min={1} max={365} value={d[s.key]} aria-label={`${s.label} days`} onChange={(e) => setD({ ...d, [s.key]: Math.max(1, Math.min(365, Number(e.target.value) || 1)) })} />
                <span className="muted">days</span>
              </div>
              <Slider label={`${s.label} SLA days`} min={1} max={180} step={1} value={Math.min(180, d[s.key])} onChange={(v) => setD({ ...d, [s.key]: v })} />
              <div className="small muted">
                <b className="mono" style={{ color: stats.next[s.key].overdue ? "var(--crit)" : "var(--ink)" }}>{stats.next[s.key].overdue}</b> overdue
                {stats.next[s.key].overdue !== stats.now[s.key].overdue && <span className={stats.next[s.key].overdue > stats.now[s.key].overdue ? "st-delta-up" : "st-delta-down"}> ({stats.next[s.key].overdue > stats.now[s.key].overdue ? "+" : "−"}{Math.abs(stats.next[s.key].overdue - stats.now[s.key].overdue)})</span>}
                {" · "}{stats.next[s.key].soon} due soon · {stats.next[s.key].open} open
              </div>
            </div>
          ))}
        </div>
        {!valid && <div className="st-bad small"><Icon name="alert" size={15} /> Windows must get longer as severity drops: critical ≤ high ≤ medium ≤ low.</div>}
        {dirty && valid && (
          <div className="st-preview"><Icon name="clock" size={18} /><span><b>{totalNow}</b> open vulnerabilities overdue now</span><Icon name="arrowRight" size={16} /><span><b>{totalNext}</b> with this policy</span>
            <span className={totalNext > totalNow ? "st-delta-up" : totalNext < totalNow ? "st-delta-down" : "muted"}>({totalNext >= totalNow ? "+" : "−"}{Math.abs(totalNext - totalNow)})</span></div>
        )}
      </Section>

      <Section title="Reminders and escalation" sub="What happens as a due date approaches and passes">
        <div className="grid g2">
          <Field label="Remind owners before the due date" hint="Uses the “SLA reminder” email template and notification.">
            <div className="st-num-input"><input className="input" type="number" min={0} max={60} value={d.reminderDays} onChange={(e) => setD({ ...d, reminderDays: Math.max(0, Number(e.target.value) || 0) })} /><span className="muted">days before</span></div>
          </Field>
          <Field label="Escalate after the due date" hint={<>Goes to {escContacts} escalation contact{escContacts === 1 ? "" : "s"} — <Link className="link" to="/configure/contacts">manage contacts</Link>.</>}>
            <div className="st-num-input"><input className="input" type="number" min={0} max={60} value={d.escalateAfterDays} onChange={(e) => setD({ ...d, escalateAfterDays: Math.max(0, Number(e.target.value) || 0) })} /><span className="muted">days overdue</span></div>
          </Field>
        </div>
        <div className="card flat pad">
          <div className="row" style={{ gap: 0, alignItems: "stretch" }}>
            {[
              { t: "Day 0", d: "Detected · case opened, owner notified", c: "var(--info)" },
              { t: `Day ${Math.max(0, d.critical - d.reminderDays)}`, d: `Reminder (${d.reminderDays} days before a critical is due)`, c: "var(--med)" },
              { t: `Day ${d.critical}`, d: "Critical due · marked overdue", c: "var(--high)" },
              { t: `Day ${d.critical + d.escalateAfterDays}`, d: "Escalated to escalation contacts", c: "var(--crit)" },
            ].map((step, i, arr) => (
              <div key={i} className="col grow" style={{ gap: 6, position: "relative" }}>
                <div className="row" style={{ gap: 0 }}><span className="st-dot" style={{ background: step.c, width: 12, height: 12 }} />{i < arr.length - 1 && <span style={{ flex: 1, height: 2, background: "var(--line-2)" }} />}</div>
                <div className="mono strong small">{step.t}</div>
                <div className="muted small" style={{ paddingRight: 12 }}>{step.d}</div>
              </div>
            ))}
          </div>
        </div>
      </Section>

      <Section title="Line-of-business overrides" sub="Overrides replace the default windows for every vulnerability in that line of business. Saved immediately."
        right={<button className="btn" onClick={() => setOv("new")} disabled={overrides.length >= lobs.length}><Icon name="plus" size={15} /> Add override</button>}>
        <div className="card flat" style={{ overflow: "hidden" }}>
          {overrides.length ? (
            <table className="tbl">
              <thead><tr><th>Line of business</th>{SEVS.map((s) => <th key={s.key} style={{ textAlign: "right" }}>{s.label}</th>)}<th>Why</th><th /></tr></thead>
              <tbody>
                {overrides.map((o) => (
                  <tr key={o.id} className="clickable" onClick={() => setOv(o)}>
                    <td className="strong">{o.lob}</td>
                    {SEVS.map((s) => <td key={s.key} className="mono" style={{ textAlign: "right" }}><span className={cx(o[s.key] < saved[s.key] ? "st-delta-up" : o[s.key] > saved[s.key] ? "st-delta-down" : "")}>{o[s.key]}d</span></td>)}
                    <td className="muted ellipsis" style={{ maxWidth: 260 }}>{o.note || "—"}</td>
                    <td style={{ textAlign: "right" }} onClick={(e) => e.stopPropagation()}><button className="icon-btn sm" aria-label={`Remove override for ${o.lob}`} onClick={() => setDelOv(o)}><Icon name="trash" size={14} /></button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <EmptyState icon="clock" title="No overrides" body="Every line of business uses the default windows above." />}
        </div>
      </Section>

      {ov && <OverrideModal o={ov === "new" ? undefined : ov} used={overrides.map((x) => x.lob)} lobs={lobs.map((l) => l.name)} base={saved} onClose={() => setOv(null)}
        onSave={(o) => { upsert(slaOverridesSlice, o); logActivity(`set SLA override for ${o.lob}`); toast(`Override saved for ${o.lob}`); setOv(null); }} />}
      <ConfirmDialog open={!!delOv} onClose={() => setDelOv(null)} title={`Remove the ${delOv?.lob} override?`} confirmLabel="Remove" danger
        body="Vulnerabilities in this line of business go back to the default windows."
        onConfirm={() => { if (delOv) { remove(slaOverridesSlice, delOv.id); toast(`Removed override for ${delOv.lob}`, "trash"); } }} />
    </SettingsFrame>
  );
}

function OverrideModal({ o, used, lobs, base, onClose, onSave }: { o?: SlaOverride; used: string[]; lobs: string[]; base: SlaPolicy; onClose: () => void; onSave: (o: SlaOverride) => void }) {
  const free = lobs.filter((l) => !used.includes(l) || l === o?.lob);
  const [d, setD] = useState<SlaOverride>(o ?? { id: uid("so"), lob: free[0] ?? "", critical: base.critical, high: base.high, medium: base.medium, low: base.low, note: "" });
  const valid = d.lob && d.critical <= d.high && d.high <= d.medium && d.medium <= d.low && d.critical >= 1;
  return (
    <Modal open onClose={onClose} title={o ? `Override for ${o.lob}` : "Add SLA override"}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!valid} onClick={() => onSave(d)}>Save override</button></>}>
      <Field label="Line of business"><Select value={d.lob} onChange={(v) => setD({ ...d, lob: v })} options={free} disabled={!!o} /></Field>
      <div className="grid g4">
        {SEVS.map((s) => (
          <Field key={s.key} label={<span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: s.color }} />{s.label}</span>} hint={`Default ${base[s.key]}d`}>
            <input className="input mono" type="number" min={1} value={d[s.key]} onChange={(e) => setD({ ...d, [s.key]: Math.max(1, Number(e.target.value) || 1) })} />
          </Field>
        ))}
      </div>
      {!valid && d.lob && <div className="st-bad small"><Icon name="alert" size={15} /> Windows must get longer as severity drops.</div>}
      <Field label="Why" hint="Shown to owners next to the due date."><input className="input" value={d.note} onChange={(e) => setD({ ...d, note: e.target.value })} placeholder="e.g. Regulator-facing systems" /></Field>
    </Modal>
  );
}
