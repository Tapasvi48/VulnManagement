/** Org units & alert workflows (/configure/ownership). */
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { logActivity, ousSlice, personName, riskSlice, ticketsSlice, workflowsSlice, type OrgUnit, type TicketWorkflow } from "../../data/core";
import { defaultMapping, jiraMappingSlice } from "../../data/settings";
import { patch, remove, uid, upsert } from "../../data/store";
import { completeStep } from "../../shell/onboarding";
import { Icon } from "../../ui/icons";
import { Avatar, Badge, ConfirmDialog, Drawer, EmptyState, Field, Kpi, Modal, SearchInput, Seg, Select, Tag, cx, useToast } from "../../ui/kit";
import { EmailPicker, MultiPicker, SettingsFrame, isEmail, peoplePickerOptions } from "./common";

const TYPES: OrgUnit["type"][] = ["Team", "Integration", "Account", "Business unit"];
const SYS_ICON: Record<TicketWorkflow["system"], string> = { Jira: "ticket", ServiceNow: "layers", Internal: "list" };

export function OwnershipPage() {
  const ous = ousSlice.use();
  const workflows = workflowsSlice.use();
  const tickets = ticketsSlice.use();
  const ns = riskSlice.useSelect((r) => r.ownershipNamespace);
  const toast = useToast();
  const nav = useNavigate();
  const [q, setQ] = useState("");
  const [type, setType] = useState<"all" | OrgUnit["type"]>("all");
  const [onlyGaps, setOnlyGaps] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const [newOu, setNewOu] = useState(false);
  const [wfEdit, setWfEdit] = useState<TicketWorkflow | "new" | null>(null);
  const [wfDelete, setWfDelete] = useState<TicketWorkflow | null>(null);

  const wfName = (id?: string) => workflows.find((w) => w.id === id)?.name;
  const filtered = ous.filter((o) => (type === "all" || o.type === type) && (!onlyGaps || !o.ownerEmail || !o.workflowId)
    && (!q || `${o.name} ${o.ownerEmail ?? ""} ${wfName(o.workflowId) ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  const unowned = ous.filter((o) => !o.ownerEmail).length;
  const noWf = ous.filter((o) => !o.workflowId).length;
  const assetsTotal = ous.reduce((s, o) => s + o.assetCount, 0);
  const covered = ous.filter((o) => o.ownerEmail && o.workflowId).reduce((s, o) => s + o.assetCount, 0);
  const current = ous.find((o) => o.id === openId) ?? null;

  return (
    <SettingsFrame id="ownership" title="Org units & alert workflows" sub="Cases and tickets route to the owner of the matching org unit. Set an owner and a ticketing workflow for each unit."
      actions={<><button className="btn" onClick={() => setWfEdit("new")}><Icon name="plus" size={15} /> New workflow</button><button className="btn primary" onClick={() => setNewOu(true)}><Icon name="plus" size={15} /> Add org unit</button></>}>
      <div className="grid g4">
        <Kpi value={ous.length} label="Org units" icon="building" tone="neutral" />
        <Kpi value={unowned} label="Without an owner" icon="user" tone={unowned ? "med" : "low"} onClick={() => { setOnlyGaps(true); setType("all"); }} />
        <Kpi value={noWf} label="Without a ticketing workflow" icon="ticket" tone={noWf ? "high" : "low"} onClick={() => { setOnlyGaps(true); setType("all"); }} />
        <Kpi value={`${Math.round((covered / Math.max(1, assetsTotal)) * 100)}%`} label="Assets fully routed" meta={`${covered.toLocaleString()} of ${assetsTotal.toLocaleString()} assets`} icon="shieldCheck" tone="accent" />
      </div>

      <div className="row wrap" style={{ gap: 10 }}>
        <SearchInput value={q} onChange={setQ} placeholder="Search org units, owners, workflows" style={{ width: 300 }} />
        <Seg size="sm" value={type} onChange={setType} options={[{ value: "all", label: "All" }, ...TYPES.map((t) => ({ value: t, label: t }))]} />
        <button className={cx("fchip", onlyGaps && "active")} onClick={() => setOnlyGaps(!onlyGaps)}>
          <input type="checkbox" className="checkbox" readOnly checked={onlyGaps} tabIndex={-1} /> Needs attention
        </button>
        <span className="spacer" />
        <span className="muted small">Cases use the <b>{ns}</b> namespace</span>
      </div>

      <div className="card flat" style={{ overflow: "hidden" }}>
        <div className="st-ou head"><span>Org unit</span><span>Owner</span><span>Assets</span><span>Ticketing workflow</span><span /></div>
        {TYPES.map((t) => {
          const list = filtered.filter((o) => o.type === t);
          if (!list.length) return null;
          return (
            <div key={t}>
              <div className="st-group-h">{t}<span className="chip-count">{list.length}</span>{t === ns && <Badge tone="accent">Case namespace</Badge>}</div>
              {list.map((o) => (
                <div key={o.id} className="st-ou" role="button" tabIndex={0} onClick={() => setOpenId(o.id)} onKeyDown={(e) => { if (e.key === "Enter") setOpenId(o.id); }}>
                  <span className="strong ellipsis">{o.name}</span>
                  <span className="row" style={{ minWidth: 0 }}>
                    {o.ownerEmail ? <><Avatar size="sm" name={personName(o.ownerEmail)} /><span className="ellipsis">{personName(o.ownerEmail)}</span>{o.additionalOwners.length > 0 && <span className="faint small">+{o.additionalOwners.length}</span>}</>
                      : <span className="badge st-noowner">No owner</span>}
                  </span>
                  <span className="mono num">{o.assetCount.toLocaleString()}</span>
                  <span className="row" style={{ minWidth: 0 }}>
                    {o.workflowId && wfName(o.workflowId) ? <><Icon name={SYS_ICON[workflows.find((w) => w.id === o.workflowId)!.system]} size={15} /><span className="ellipsis">{wfName(o.workflowId)}</span></> : <span className="faint">None</span>}
                  </span>
                  <Icon name="chevronRight" size={16} style={{ color: "var(--ink-4)" }} />
                </div>
              ))}
            </div>
          );
        })}
        {!filtered.length && <EmptyState icon="building" title="No org units match" body="Clear the search or the Needs attention filter." />}
      </div>

      <div className="col" style={{ gap: 12, marginTop: 12 }}>
        <div className="row"><div className="grow"><div className="st-h2">Ticketing workflows</div><div className="st-sub">Where tickets are created for each org unit: a Jira project, a ServiceNow table or the internal tracker</div></div>
          <button className="btn" onClick={() => setWfEdit("new")}><Icon name="plus" size={15} /> New workflow</button></div>
        <div className="card flat" style={{ overflow: "hidden" }}>
          <table className="tbl">
            <thead><tr><th>Workflow</th><th>System</th><th>Project · issue type</th><th>Default assignee</th><th>Org units</th><th>Tickets</th><th /></tr></thead>
            <tbody>
              {workflows.map((w) => {
                const used = ous.filter((o) => o.workflowId === w.id).length;
                return (
                  <tr key={w.id}>
                    <td className="strong">{w.name}</td>
                    <td><span className="row" style={{ gap: 6 }}><Icon name={SYS_ICON[w.system]} size={15} />{w.system}</span></td>
                    <td className="mono small">{w.project} · {w.issueType}</td>
                    <td>{w.defaultAssignee ? personName(w.defaultAssignee) : <span className="faint">Org unit owner</span>}</td>
                    <td className="num">{used}</td>
                    <td className="num">{tickets.filter((t) => t.workflowId === w.id).length}</td>
                    <td style={{ textAlign: "right" }}>
                      <span className="row" style={{ gap: 2, justifyContent: "flex-end" }}>
                        {w.system !== "Internal" && <button className="btn sm ghost" onClick={() => { try { localStorage.setItem("tsuvm.ui.st.jiraWorkflow", JSON.stringify(w.id)); } catch { /* ignore */ } nav("/configure/jira"); }}>Map statuses</button>}
                        <button className="icon-btn sm" aria-label={`Edit ${w.name}`} onClick={() => setWfEdit(w)}><Icon name="pencil" size={14} /></button>
                        <button className="icon-btn sm" aria-label={`Delete ${w.name}`} onClick={() => setWfDelete(w)}><Icon name="trash" size={14} /></button>
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!workflows.length && <EmptyState icon="ticket" title="No workflows" body="Create one so tickets can be raised for org units." action={<button className="btn primary" onClick={() => setWfEdit("new")}>New workflow</button>} />}
        </div>
      </div>

      {current && <AlertWorkflowsDrawer key={current.id} ou={current} onClose={() => setOpenId(null)} onNewWorkflow={() => setWfEdit("new")} />}
      <NewOuModal open={newOu} onClose={() => setNewOu(false)} onCreated={(id) => { setNewOu(false); setOpenId(id); }} />
      {wfEdit && <WorkflowModal wf={wfEdit === "new" ? undefined : wfEdit} onClose={() => setWfEdit(null)} onSaved={(w, isNew) => {
        setWfEdit(null);
        toast(isNew ? `Workflow “${w.name}” created` : `Workflow “${w.name}” saved`);
        if (isNew && current) window.dispatchEvent(new CustomEvent("st-new-workflow", { detail: w.id }));
      }} />}
      <ConfirmDialog open={!!wfDelete} onClose={() => setWfDelete(null)} danger confirmLabel="Delete workflow" title={`Delete “${wfDelete?.name}”?`}
        body={<>{ous.filter((o) => o.workflowId === wfDelete?.id).length} org units use this workflow and will be left without one; tickets can't be created for their assets until a new workflow is set. Existing tickets keep their history.</>}
        onConfirm={() => {
          if (!wfDelete) return;
          ousSlice.set((l) => l.map((o) => (o.workflowId === wfDelete.id ? { ...o, workflowId: undefined } : o)));
          remove(workflowsSlice, wfDelete.id);
          jiraMappingSlice.set((s) => { const c = { ...s }; delete c[wfDelete.id]; return c; });
          logActivity(`deleted ticketing workflow ${wfDelete.name}`);
          toast(`Deleted “${wfDelete.name}”`, "trash");
        }} />
    </SettingsFrame>
  );
}

function AlertWorkflowsDrawer({ ou, onClose, onNewWorkflow }: { ou: OrgUnit; onClose: () => void; onNewWorkflow: () => void }) {
  const workflows = workflowsSlice.use();
  const toast = useToast();
  const [owner, setOwner] = useState<string | undefined>(ou.ownerEmail);
  const [extra, setExtra] = useState<string[]>(ou.additionalOwners);
  const [wf, setWf] = useState<string>(ou.workflowId ?? "");
  const [confirmDel, setConfirmDel] = useState(false);
  useEffect(() => {
    const h = (e: Event) => setWf((e as CustomEvent<string>).detail);
    window.addEventListener("st-new-workflow", h);
    return () => window.removeEventListener("st-new-workflow", h);
  }, []);
  const dirty = owner !== ou.ownerEmail || wf !== (ou.workflowId ?? "") || JSON.stringify(extra) !== JSON.stringify(ou.additionalOwners);
  const save = () => {
    patch(ousSlice, ou.id, { ownerEmail: owner, additionalOwners: extra.filter((e) => e !== owner), workflowId: wf || undefined });
    logActivity(`updated alert workflow for ${ou.name}: owner ${owner ? personName(owner) : "none"}, workflow ${workflows.find((w) => w.id === wf)?.name ?? "none"}`);
    if (owner) completeStep("owners");
    toast(`Saved ${ou.name}`);
    onClose();
  };
  return (
    <Drawer open onClose={onClose} title="Alert Workflows" sub={ou.name}>
      <div className="row" style={{ gap: 8, color: "var(--ink-2)" }}>
        <span>{ou.type}</span><span className="faint">·</span><span>{ou.assetCount.toLocaleString()} assets</span><span className="faint">·</span>
        {owner ? <Tag>{personName(owner)}</Tag> : <span className="badge st-noowner">No owner</span>}
      </div>
      <Field label="Owner email" hint="Tickets for this unit's assets are assigned to this person.">
        <EmailPicker value={owner} onChange={setOwner} extra={ou.ownerEmail ? [ou.ownerEmail] : []} />
      </Field>
      <Field label="Additional owners" hint="Additional owners will be CC'd on tickets.">
        <MultiPicker value={extra} onChange={setExtra} placeholder="Add an owner" allowCustom validate={isEmail}
          options={peoplePickerOptions().filter((o) => o.value !== owner)} />
      </Field>
      <Field label="Ticketing workflow" info="The Jira project, ServiceNow table or internal tracker where tickets for this unit's assets are created."
        hint={wf ? `New tickets are created in ${workflows.find((w) => w.id === wf)?.project ?? ""} as ${workflows.find((w) => w.id === wf)?.issueType ?? ""}.` : "Tickets can't be created for this unit's assets until a workflow is set."}>
        <Select size="lg" value={wf} onChange={setWf} placeholder="None" options={workflows.map((w) => ({ value: w.id, label: `${w.name} (${w.project} · ${w.issueType})` }))} />
      </Field>
      <button className="st-newwf" onClick={onNewWorkflow}><Icon name="plus" size={16} /> New workflow</button>
      <div className="row" style={{ marginTop: "auto", paddingTop: 12, borderTop: "1px solid var(--line)" }}>
        <button className="btn danger" onClick={() => setConfirmDel(true)}><Icon name="trash" size={14} /> Delete org unit</button>
        <span className="spacer" />
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!dirty} onClick={save}>Save</button>
      </div>
      <ConfirmDialog open={confirmDel} onClose={() => setConfirmDel(false)} danger confirmLabel="Delete" title={`Delete ${ou.name}?`}
        body="Cases already assigned to this org unit keep their owner. New cases for its assets fall back to the default owner."
        onConfirm={() => { remove(ousSlice, ou.id); logActivity(`deleted org unit ${ou.name}`); toast(`Deleted ${ou.name}`, "trash"); onClose(); }} />
    </Drawer>
  );
}

function NewOuModal({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (id: string) => void }) {
  const [name, setName] = useState("");
  const [type, setType] = useState<OrgUnit["type"]>("Team");
  const [count, setCount] = useState("0");
  const toast = useToast();
  const create = () => {
    const id = uid("ou");
    upsert(ousSlice, { id, name: name.trim(), type, assetCount: Math.max(0, Number(count) || 0), additionalOwners: [] });
    logActivity(`created org unit ${name.trim()}`);
    toast(`Created ${name.trim()}`);
    setName(""); setCount("0");
    onCreated(id);
  };
  return (
    <Modal open={open} onClose={onClose} title="Add org unit" size="small"
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim()} onClick={create}>Create</button></>}>
      <Field label="Name"><input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Interconnect Security" /></Field>
      <Field label="Namespace" hint="Cases are matched to org units in the namespace chosen on Risk configuration."><Select value={type} onChange={setType} options={TYPES} /></Field>
      <Field label="Assets" hint="Assets are matched automatically on the next sync; set an estimate for now."><input className="input" type="number" min={0} value={count} onChange={(e) => setCount(e.target.value)} /></Field>
    </Modal>
  );
}

export function WorkflowModal({ wf, onClose, onSaved }: { wf?: TicketWorkflow; onClose: () => void; onSaved: (w: TicketWorkflow, isNew: boolean) => void }) {
  const [name, setName] = useState(wf?.name ?? "");
  const [system, setSystem] = useState<TicketWorkflow["system"]>(wf?.system ?? "Jira");
  const [project, setProject] = useState(wf?.project ?? "");
  const [issueType, setIssueType] = useState(wf?.issueType ?? "Task");
  const [assignee, setAssignee] = useState<string | undefined>(wf?.defaultAssignee);
  const types = system === "ServiceNow" ? ["Incident", "Change", "Problem", "Vulnerable item"] : system === "Jira" ? ["Task", "Bug", "Story", "Vulnerability", "Change"] : ["Ticket"];
  const valid = name.trim() && /^[A-Z][A-Z0-9_]{1,9}$/.test(project);
  const save = () => {
    const next: TicketWorkflow = { id: wf?.id ?? uid("wf"), name: name.trim(), system, project, issueType, defaultAssignee: assignee, createdAt: wf?.createdAt ?? new Date().toISOString() };
    upsert(workflowsSlice, next);
    if (!wf) jiraMappingSlice.set((s) => ({ ...s, [next.id]: defaultMapping() }));
    logActivity(`${wf ? "updated" : "created"} ticketing workflow ${next.name} (${next.system} ${next.project})`);
    onSaved(next, !wf);
  };
  return (
    <Modal open onClose={onClose} title={wf ? "Edit workflow" : "New workflow"}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!valid} onClick={save}>{wf ? "Save" : "Create workflow"}</button></>}>
      <Field label="Name"><input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Core network remediation" /></Field>
      <Field label="System">
        <Seg value={system} onChange={(v) => { setSystem(v); setIssueType(v === "ServiceNow" ? "Incident" : v === "Jira" ? "Task" : "Ticket"); }} options={[{ value: "Jira", label: "Jira" }, { value: "ServiceNow", label: "ServiceNow" }, { value: "Internal", label: "Internal tracker" }]} />
      </Field>
      <div className="grid g2">
        <Field label={system === "ServiceNow" ? "Assignment group key" : "Project key"} hint="2–10 capital letters or digits, e.g. VMT">
          <input className="input mono" value={project} onChange={(e) => setProject(e.target.value.toUpperCase().replace(/[^A-Z0-9_]/g, ""))} placeholder="VMT" />
        </Field>
        <Field label="Issue type"><Select value={issueType} onChange={setIssueType} options={types} /></Field>
      </div>
      <Field label="Default assignee" hint="Leave empty to assign tickets to the org unit owner.">
        <EmailPicker value={assignee} onChange={setAssignee} placeholder="Org unit owner" />
      </Field>
    </Modal>
  );
}
