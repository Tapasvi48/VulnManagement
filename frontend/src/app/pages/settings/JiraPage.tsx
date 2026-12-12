/** Jira status mapping (/configure/jira): how ticket resolutions and statuses sync back. */
import { useState } from "react";
import { Link } from "react-router-dom";
import { CASE_STATUS_LABEL, CLOSURE_LABEL, RESOLUTION_LABEL, STATUS_LABEL, logActivity, workflowsSlice, ticketsSlice, type VulnResolution, type VulnStatus } from "../../data/core";
import { JIRA_RESOLUTIONS, JIRA_STATUSES, defaultMapping, jiraMappingSlice, type JiraMapping } from "../../data/settings";
import { uid } from "../../data/store";
import { completeStep } from "../../shell/onboarding";
import { Icon } from "../../ui/icons";
import { Callout, ConfirmDialog, EmptyState, Popover, Select, useLocalState, useToast } from "../../ui/kit";
import { SettingsFrame, Tip } from "./common";

const STATUS_OPTS = (Object.keys(STATUS_LABEL) as VulnStatus[]).map((s) => ({ value: s, label: STATUS_LABEL[s] }));
const RES_OPTS = (Object.keys(RESOLUTION_LABEL) as VulnResolution[]).map((r) => ({ value: r, label: RESOLUTION_LABEL[r] }));

export function JiraPage() {
  const workflows = workflowsSlice.use();
  const all = jiraMappingSlice.use();
  const tickets = ticketsSlice.use();
  const toast = useToast();
  const [wfId, setWfId] = useLocalState<string>("st.jiraWorkflow", workflows[0]?.id ?? "");
  const [showCallout, setShowCallout] = useLocalState<boolean>("st.jiraCallout", true);
  const [custom, setCustom] = useState("");
  const [confirmReset, setConfirmReset] = useState(false);

  const wf = workflows.find((w) => w.id === wfId) ?? workflows[0];
  if (!wf) {
    return (
      <SettingsFrame id="jira" pair title="Jira status mapping" sub="Map ticket resolutions and statuses to vulnerability and case states">
        <EmptyState icon="ticket" title="No ticketing workflow yet" body="Create a Jira or ServiceNow workflow first, then map its statuses here."
          action={<Link className="btn primary" to="/configure/ownership">Create a workflow</Link>} />
      </SettingsFrame>
    );
  }
  const m: JiraMapping = all[wf.id] ?? defaultMapping();
  const sysName = wf.system === "Internal" ? "the tracker" : wf.system;

  const update = (next: JiraMapping, msg = "Mapping saved") => {
    jiraMappingSlice.set((s) => ({ ...s, [wf.id]: next }));
    completeStep("jira");
    toast(msg);
  };
  const setRes = (id: string, ch: Partial<JiraMapping["resolutions"][number]>) =>
    update({ ...m, resolutions: m.resolutions.map((r) => (r.id === id ? { ...r, ...ch } : r)) });

  const mapped = new Set(m.resolutions.map((r) => r.jira.toLowerCase()));
  const available = JIRA_RESOLUTIONS.filter((r) => !mapped.has(r.toLowerCase()));
  const jiraResNames = [...new Set([...JIRA_RESOLUTIONS, ...m.resolutions.map((r) => r.jira)])];
  const addRes = (name: string, isCustom: boolean) => {
    const n = name.trim();
    if (!n) return;
    if (mapped.has(n.toLowerCase())) { toast(`“${n}” is already mapped`, "info"); return; }
    update({ ...m, resolutions: [...m.resolutions, { id: uid("r"), jira: n, status: "in_progress", custom: isCustom || !JIRA_RESOLUTIONS.includes(n) }] }, `Added “${n}”`);
    logActivity(`added Jira resolution “${n}” to the ${wf.name} mapping`);
  };
  const ticketCount = tickets.filter((t) => t.workflowId === wf.id).length;

  return (
    <SettingsFrame id="jira" pair title="Jira status mapping" sub="Changes save automatically and apply to the next ticket sync"
      actions={<button className="btn" onClick={() => setConfirmReset(true)}><Icon name="reset" size={15} /> Reset this mapping</button>}>
      <div className="row wrap" style={{ gap: 12 }}>
        <Select size="lg" style={{ width: "min(560px, 100%)" }} value={wf.id} onChange={(v) => setWfId(v)}
          options={workflows.map((w) => ({ value: w.id, label: `${w.name} (${w.project} · ${w.issueType})${w.system !== "Jira" ? ` — ${w.system}` : ""}` }))} />
        <span className="muted small">{ticketCount} ticket{ticketCount === 1 ? "" : "s"} use this workflow · <Link className="link" to="/configure/ownership">Manage workflows</Link></span>
      </div>

      {showCallout && (
        <Callout tone="warn" title={`${wf.system === "Jira" ? "Jira" : wf.system} transitions depend on your workflow`} onClose={() => setShowCallout(false)}>
          A mapping only takes effect if the {sysName} workflow allows that transition from the issue's current status. TelecomSec can't verify reachability, so review your workflow's transitions if a status change doesn't sync.
        </Callout>
      )}

      <div className="col" style={{ gap: 12 }}>
        <div><div className="st-h2">Jira resolutions</div><div className="st-sub">How each Jira resolution maps to a vulnerability state</div></div>
        <div className="mtable st-res">
          <div className="mhead"><span>Jira resolution</span><span>Vulnerability status</span><span>Vulnerability resolution</span><span /></div>
          {m.resolutions.map((r) => {
            const notInJira = r.custom || !JIRA_RESOLUTIONS.includes(r.jira);
            return (
              <div key={r.id} className="mrow">
                <span className="st-mname">{r.jira}
                  {notInJira && <Tip text={`“${r.jira}” is a custom resolution that isn't in this Jira project's resolution scheme yet. Add it in Jira, or tickets will never close with it.`}><span className="st-warn-ico"><Icon name="triangle" size={16} /></span></Tip>}
                </span>
                <Select value={r.status} options={STATUS_OPTS}
                  onChange={(v) => setRes(r.id, { status: v, resolution: v === "resolved" ? (r.resolution ?? "patched") : undefined })} />
                <Select value={r.status === "resolved" ? (r.resolution ?? "patched") : ""} disabled={r.status !== "resolved"} options={RES_OPTS}
                  placeholder={r.status === "resolved" ? undefined : "—"} onChange={(v) => setRes(r.id, { resolution: v })} />
                <button className="icon-btn" aria-label={`Remove ${r.jira}`} title="Remove"
                  onClick={() => update({ ...m, resolutions: m.resolutions.filter((x) => x.id !== r.id) }, `Removed “${r.jira}”`)}><Icon name="trash" size={18} /></button>
              </div>
            );
          })}
          {!m.resolutions.length && <div className="muted" style={{ padding: 16 }}>No resolutions mapped — closed tickets won't change vulnerability state.</div>}
          <Popover width={300} trigger={({ toggle }) => <button className="st-addrow" onClick={toggle}><Icon name="plus" size={16} /> Add resolution</button>}>
            {(close) => (
              <>
                {available.length > 0 && <div className="faint xs" style={{ padding: "6px 10px" }}>Resolutions in this Jira project</div>}
                {available.map((r) => <button key={r} className="menu-item" onClick={() => { addRes(r, false); close(); }}>{r}</button>)}
                <div className="menu-sep" />
                <div className="faint xs" style={{ padding: "6px 10px" }}>Custom resolution</div>
                <div className="row" style={{ padding: 4 }}>
                  <input className="input sm" placeholder="e.g. Vendor fix pending" value={custom} onChange={(e) => setCustom(e.target.value)}
                    onKeyDown={(e) => { if (e.key === "Enter" && custom.trim()) { addRes(custom, true); setCustom(""); close(); } }} />
                  <button className="btn sm primary" disabled={!custom.trim()} onClick={() => { addRes(custom, true); setCustom(""); close(); }}>Add</button>
                </div>
              </>
            )}
          </Popover>
        </div>
      </div>

      <div className="col" style={{ gap: 12, marginTop: 12 }}>
        <div><div className="st-h2">Case closure reasons</div><div className="st-sub">Which Jira resolution a case closure records</div></div>
        <div className="mtable st-two">
          <div className="mhead"><span>Closure reason</span><span>Jira resolution</span></div>
          {m.closureReasons.map((c) => (
            <div key={c.reason} className="mrow">
              <span className="st-mname">{CLOSURE_LABEL[c.reason]}</span>
              <Select value={c.jira} options={jiraResNames}
                onChange={(v) => update({ ...m, closureReasons: m.closureReasons.map((x) => (x.reason === c.reason ? { ...x, jira: v } : x)) })} />
            </div>
          ))}
        </div>
      </div>

      <div className="col" style={{ gap: 12, marginTop: 12 }}>
        <div><div className="st-h2">Case statuses</div><div className="st-sub">Which Jira status a case transition drives</div></div>
        <div className="mtable st-two">
          <div className="mhead"><span>Case status</span><span>Jira status</span></div>
          {m.caseStatuses.map((c) => (
            <div key={c.status} className="mrow">
              <span className="st-mname">{CASE_STATUS_LABEL[c.status]}</span>
              <Select value={c.jira ?? ""} placeholder="—" options={JIRA_STATUSES}
                onChange={(v) => update({ ...m, caseStatuses: m.caseStatuses.map((x) => (x.status === c.status ? { ...x, jira: v || undefined } : x)) })} />
            </div>
          ))}
        </div>
        <div className="muted small">“—” means the case transition leaves the ticket where it is.</div>
      </div>

      <ConfirmDialog open={confirmReset} onClose={() => setConfirmReset(false)} title="Reset this mapping?" confirmLabel="Reset mapping" danger
        body={<>The resolutions, closure reasons and case statuses for <b>{wf.name}</b> go back to the defaults. Custom resolutions are removed.</>}
        onConfirm={() => { update(defaultMapping(), "Mapping reset to defaults"); logActivity(`reset the Jira mapping for ${wf.name}`); }} />
    </SettingsFrame>
  );
}
