/** Org units & alert workflows (/configure/ownership): one table of owners and workflows, a three-field edit drawer, workflows in a card. */
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { logActivity, ousSlice, personName, riskSlice, ticketsSlice, workflowsSlice, type OrgUnit, type TicketWorkflow } from "../../data/core";
import { defaultMapping, jiraMappingSlice } from "../../data/settings";
import { patch, remove, uid, upsert } from "../../data/store";
import { completeStep } from "../../shell/onboarding";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { Avatar, Badge, ConfirmDialog, Drawer, EmptyState, Field, Menu, Modal, SearchInput, Seg, Select, cx, useToast } from "../../ui/kit";
import { EmailPicker, MultiPicker, SettingsFrame, SortHead, isEmail, peoplePickerOptions, useStableSort } from "./common";

const TYPES: OrgUnit["type"][] = ["Team", "Integration", "Account", "Business unit"];

export function OwnershipPage() {
  const ous = ousSlice.use();
  const workflows = workflowsSlice.use();
  const tickets = ticketsSlice.use();
  const ns = riskSlice.useSelect((r) => r.ownershipNamespace);
  const toast = useToast();
  const nav = useNavigate();
  const [q, setQ] = useState("");
  const [type, setType] = useState<"" | OrgUnit["type"]>("");
  const [onlyGaps, setOnlyGaps] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const [newOu, setNewOu] = useState(false);
  const [wfEdit, setWfEdit] = useState<TicketWorkflow | "new" | null>(null);
  const [wfDelete, setWfDelete] = useState<TicketWorkflow | null>(null);

  const wf = (id?: string) => workflows.find((w) => w.id === id);
  const needs = (o: OrgUnit) => !o.ownerEmail || !wf(o.workflowId);
  const sorters = {
    name: (o: OrgUnit) => o.name.toLowerCase(), type: (o: OrgUnit) => o.type, owner: (o: OrgUnit) => (o.ownerEmail ? personName(o.ownerEmail).toLowerCase() : "~"),
    wf: (o: OrgUnit) => wf(o.workflowId)?.name.toLowerCase() ?? "~", assets: (o: OrgUnit) => o.assetCount, status: (o: OrgUnit) => (!o.ownerEmail ? 0 : !wf(o.workflowId) ? 1 : 2),
  };
  const { rows, sort, setSort } = useStableSort(ous, (o) => o.id, sorters, { key: "status", dir: "asc" });
  const filtered = rows.filter((o) => (!type || o.type === type) && (!onlyGaps || needs(o))
    && (!q || `${o.name} ${o.ownerEmail ?? ""} ${o.additionalOwners.join(" ")} ${wf(o.workflowId)?.name ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  const gaps = ous.filter(needs).length;
  const assetsTotal = ous.reduce((s, o) => s + o.assetCount, 0);
  const covered = ous.filter((o) => !needs(o)).reduce((s, o) => s + o.assetCount, 0);
  const current = ous.find((o) => o.id === openId) ?? null;

  return (
    <SettingsFrame id="ownership" wide title="Org units & alert workflows"
      sub="Cases and tickets for an org unit's assets go to its owner (additional owners in CC) and are raised in its ticketing workflow."
      actions={<button className="btn primary" onClick={() => setNewOu(true)}><Icon name="plus" size={15} /> Add org unit</button>}>
      <div className="st-impact">
        <Icon name="shieldCheck" size={16} />
        <span className="grow small"><b>{Math.round((covered / Math.max(1, assetsTotal)) * 100)}%</b> of assets are fully routed ({covered.toLocaleString()} of {assetsTotal.toLocaleString()}). {gaps ? <><b>{gaps}</b> org unit{gaps === 1 ? "" : "s"} need an owner or a workflow.</> : "Every org unit has an owner and a workflow."} Cases use the <b>{ns}</b> namespace.</span>
      </div>

      <div className="row wrap" style={{ gap: 10 }}>
        <SearchInput value={q} onChange={setQ} placeholder="Search org units, owners, workflows" style={{ width: 300 }} />
        <Select size="sm" value={type} onChange={setType} placeholder="All types" options={TYPES} ariaLabel="Type" style={{ width: 150 }} />
        <button className={cx("fchip", onlyGaps && "active")} onClick={() => setOnlyGaps(!onlyGaps)} aria-pressed={onlyGaps}>
          <input type="checkbox" className="checkbox" readOnly checked={onlyGaps} tabIndex={-1} /> Needs attention <span className="chip-count">{gaps}</span>
        </button>
        <span className="spacer" />
        <span className="muted small">{filtered.length} of {ous.length}</span>
      </div>

      <div className="card flat" style={{ overflow: "hidden" }}>
        <div className="tbl-wrap">
          <table className="tbl st-outbl">
            <thead><tr>
              <th><SortHead k="name" label="Org unit" sort={sort} onSort={setSort} /></th>
              <th style={{ width: 120 }}><SortHead k="type" label="Type" sort={sort} onSort={setSort} /></th>
              <th><SortHead k="owner" label="Owner" sort={sort} onSort={setSort} /></th>
              <th style={{ width: 130 }}>CC</th>
              <th><SortHead k="wf" label="Ticketing workflow" sort={sort} onSort={setSort} /></th>
              <th style={{ width: 90, textAlign: "right" }}><SortHead k="assets" label="Assets" sort={sort} onSort={setSort} align="right" /></th>
              <th style={{ width: 190 }}><SortHead k="status" label="Status" sort={sort} onSort={setSort} /></th>
              <th style={{ width: 44 }} />
            </tr></thead>
            <tbody>
              {filtered.map((o) => {
                const w = wf(o.workflowId);
                return (
                  <tr key={o.id} className="clickable" onClick={() => setOpenId(o.id)} tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter") setOpenId(o.id); }}>
                    <td className="strong"><span className="ellipsis" style={{ display: "block", maxWidth: 260 }} title={o.name}>{o.name}</span></td>
                    <td className="small muted">{o.type}{o.type === ns && <span className="faint" title="Cases are matched to this namespace"> ·ns</span>}</td>
                    <td>{o.ownerEmail ? <span className="row" style={{ gap: 8, minWidth: 0 }}><Avatar size="sm" name={personName(o.ownerEmail)} /><span className="ellipsis" title={o.ownerEmail}>{personName(o.ownerEmail)}</span></span> : <span className="faint">—</span>}</td>
                    <td className="small">{o.additionalOwners.length ? <span className="ellipsis" style={{ display: "block", maxWidth: 130 }} title={o.additionalOwners.join(", ")}>{personName(o.additionalOwners[0]).split(" ")[0]}{o.additionalOwners.length > 1 && <span className="faint"> +{o.additionalOwners.length - 1}</span>}</span> : <span className="faint">—</span>}</td>
                    <td>{w ? <span className="row" style={{ gap: 8, minWidth: 0 }}><SystemMark system={w.system} /><span className="ellipsis" style={{ maxWidth: 220 }} title={`${w.name} · ${w.project} · ${w.issueType}`}>{w.name}</span></span> : <span className="faint">—</span>}</td>
                    <td className="num mono" style={{ textAlign: "right" }}>{o.assetCount.toLocaleString()}</td>
                    <td><span className="row wrap" style={{ gap: 6 }}>
                      {!o.ownerEmail && <span className="badge st-noowner">No owner</span>}
                      {!w && <Badge tone="high">No workflow</Badge>}
                      {!needs(o) && <Badge tone="low">Routed</Badge>}
                    </span></td>
                    <td><Icon name="pencil" size={14} style={{ color: "var(--ink-4)" }} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {!filtered.length && <EmptyState icon="building" title="No org units match" body="Clear the search, the type or the Needs attention filter." />}
      </div>

      <section className="card pad col" style={{ gap: 12 }}>
        <div className="row" style={{ gap: 10 }}>
          <div className="grow"><div className="st-sect-title">Ticketing workflows</div><div className="st-sub">Where tickets are raised: a Jira project, a ServiceNow assignment group or the internal tracker.</div></div>
          <button className="btn" onClick={() => setWfEdit("new")}><Icon name="plus" size={15} /> New workflow</button>
        </div>
        <div className="st-wfgrid">
          {workflows.map((w) => {
            const used = ous.filter((o) => o.workflowId === w.id).length;
            return (
              <div key={w.id} className="st-wf">
                <SystemMark system={w.system} size={20} />
                <div className="col grow" style={{ gap: 2, minWidth: 0 }}>
                  <span className="strong ellipsis" title={w.name}>{w.name}</span>
                  <span className="muted xs ellipsis">{w.system} · <span className="mono">{w.project}</span> · {w.issueType} · {used} unit{used === 1 ? "" : "s"} · {tickets.filter((t) => t.workflowId === w.id).length} tickets</span>
                </div>
                <Menu items={[
                  { label: "Edit", icon: "pencil", onClick: () => setWfEdit(w) },
                  ...(w.system !== "Internal" ? [{ label: "Map statuses", icon: "flow", onClick: () => { try { localStorage.setItem("tsuvm.ui.st.jiraWorkflow", JSON.stringify(w.id)); } catch { /* ignore */ } nav("/configure/jira"); } }] : []),
                  { sep: true, label: "" },
                  { label: "Delete", icon: "trash", danger: true, onClick: () => setWfDelete(w) },
                ]} />
              </div>
            );
          })}
          {!workflows.length && <div className="muted small">No workflows yet — create one so tickets can be raised.</div>}
        </div>
      </section>

      {current && <OwnerDrawer key={current.id} ou={current} onClose={() => setOpenId(null)} onNewWorkflow={() => setWfEdit("new")} />}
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

function SystemMark({ system, size = 16 }: { system: TicketWorkflow["system"]; size?: number }) {
  return system === "Internal" ? <Icon name="list" size={size} /> : <BrandIcon name={system} size={size} />;
}

/** Edit drawer: owner, additional owners (CC) and ticketing workflow. */
function OwnerDrawer({ ou, onClose, onNewWorkflow }: { ou: OrgUnit; onClose: () => void; onNewWorkflow: () => void }) {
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
  const cur = workflows.find((w) => w.id === wf);
  const save = () => {
    patch(ousSlice, ou.id, { ownerEmail: owner, additionalOwners: extra.filter((e) => e !== owner), workflowId: wf || undefined });
    logActivity(`updated routing for ${ou.name}: owner ${owner ? personName(owner) : "none"}, workflow ${cur?.name ?? "none"}`);
    if (owner) completeStep("owners");
    toast(`Saved ${ou.name}`);
    onClose();
  };
  return (
    <Drawer open onClose={onClose} title={ou.name} sub={`${ou.type} · ${ou.assetCount.toLocaleString()} assets`}
      actions={<>
        <button className="btn ghost" onClick={() => setConfirmDel(true)}><Icon name="trash" size={14} /> Delete</button>
        <span className="spacer" />
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!dirty} onClick={save}>Save</button>
      </>}>
      <div className="col" style={{ gap: 18 }}>
        <Field label="Owner" hint="Cases and tickets for this unit's assets are assigned to this person.">
          <EmailPicker value={owner} onChange={setOwner} extra={ou.ownerEmail ? [ou.ownerEmail] : []} />
        </Field>
        <Field label="Additional owners" hint="CC'd on cases, tickets and notification emails.">
          <MultiPicker value={extra} onChange={setExtra} placeholder="Add an owner" allowCustom validate={isEmail} options={peoplePickerOptions().filter((o) => o.value !== owner)} />
        </Field>
        <Field label="Ticketing workflow" hint={cur ? `New tickets are raised in ${cur.system} ${cur.project} as ${cur.issueType}.` : "Tickets can't be raised for this unit's assets until a workflow is set."}>
          <Select size="lg" value={wf} onChange={setWf} placeholder="None" options={workflows.map((w) => ({ value: w.id, label: `${w.name} (${w.system} ${w.project})` }))} />
        </Field>
        <button className="st-newwf" onClick={onNewWorkflow}><Icon name="plus" size={16} /> New workflow</button>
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
