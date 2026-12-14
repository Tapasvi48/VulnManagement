/**
 * OWNER: remediation area. Create ticket modal (workflow, title, rich-text description
 * listing affected assets, assignee).
 */
import { useEffect, useMemo, useState } from "react";
import type { Ticket } from "../data/core";
import { assetsSlice, casesSlice, ousSlice, usersSlice, vulnsSlice, workflowsSlice } from "../data/core";
import { createTicket } from "../data/remediation";
import { usePartnerOrgs } from "../data/partners";
import { isLive, liveCreateTicket } from "../live/writes";
import { Modal, useToast } from "../ui/kit";
import { BrandIcon } from "../ui/brands";
import { RichTextEditor } from "../pages/remediation/RichText";

export interface CreateTicketProps {
  open: boolean;
  onClose: () => void;
  /** Prefill from a remediation case. */
  caseId?: string;
  /** Or from a set of vulnerabilities (bulk action). */
  vulnIds?: string[];
  assetIds?: string[];
  defaultTitle?: string;
  onCreated?: (t: Ticket) => void;
}

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function buildPrefill(p: CreateTicketProps) {
  const c = p.caseId ? casesSlice.get().find((x) => x.id === p.caseId) : undefined;
  const vulnIds = p.vulnIds?.length ? p.vulnIds : c?.vulnIds ?? [];
  const vulns = vulnsSlice.get().filter((v) => vulnIds.includes(v.id));
  const assetIds = p.assetIds?.length ? p.assetIds : c?.assetIds ?? [...new Set(vulns.flatMap((v) => v.assetIds))];
  const byId = new Map(assetsSlice.get().map((a) => [a.id, a]));
  const names = assetIds.map((id) => byId.get(id)?.displayName ?? id);
  let title = p.defaultTitle ?? "";
  if (!title && c) title = `${c.title} — ${c.product.toLowerCase().replace(/\s+/g, "-")}`;
  if (!title && vulns.length === 1) title = `Remediate ${vulns[0].cve} — ${vulns[0].title}`;
  if (!title && vulns.length > 1) {
    const cves = [...new Set(vulns.map((v) => v.cve).filter((x) => x.startsWith("CVE")))];
    title = `Remediate ${vulns.length} vulnerabilities${cves.length ? ` (${cves.slice(0, 2).join(" + ")}${cves.length > 2 ? ` +${cves.length - 2}` : ""})` : ""}`;
  }
  let html = "";
  if (names.length) html += `<p><strong>Affected assets (${names.length})</strong></p><ul>${names.map((n) => `<li><p>${esc(n)}</p></li>`).join("")}</ul>`;
  if (vulns.length) html += `<p><strong>Vulnerabilities (${vulns.length})</strong></p><ul>${vulns.slice(0, 60).map((v) => `<li><p><code>${esc(v.cve)}</code> ${esc(v.title)} — CVSS ${v.cvss.toFixed(1)}${v.kev ? " · CISA KEV" : ""}</p></li>`).join("")}</ul>`;
  const steps = c?.steps ?? (vulns.length ? [...new Set(vulns.map((v) => v.fix))].slice(0, 6) : []);
  if (steps.length) html += `<p><strong>Remediation</strong></p><ol>${steps.map((s) => `<li><p>${esc(s)}</p></li>`).join("")}</ol>`;
  const ou = c ? ousSlice.get().find((o) => o.id === c.ou) : undefined;
  const workflowId = ou?.workflowId ?? workflowsSlice.get()[0]?.id ?? "wf-uvm";
  return { title, html, workflowId, caseId: c?.id, vulnIds, assetIds };
}

export function CreateTicketModal(p: CreateTicketProps) {
  const { open, onClose, onCreated } = p;
  const toast = useToast();
  const workflows = workflowsSlice.use();
  const users = usersSlice.use();
  const partners = usePartnerOrgs();
  const [workflowId, setWorkflowId] = useState("");
  const [title, setTitle] = useState("");
  const [html, setHtml] = useState("");
  const [assignee, setAssignee] = useState("");
  const [org, setOrg] = useState("");
  const [seedKey, setSeedKey] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const prefill = useMemo(() => (open ? buildPrefill(p) : null), // eslint-disable-next-line react-hooks/exhaustive-deps
    [open, p.caseId, (p.vulnIds ?? []).join(","), (p.assetIds ?? []).join(","), p.defaultTitle]);

  useEffect(() => {
    if (!open || !prefill) return;
    setWorkflowId(prefill.workflowId); setTitle(prefill.title); setHtml(prefill.html); setAssignee(""); setOrg(""); setSeedKey((k) => k + 1); setError(""); setBusy(false);
  }, [open, prefill]);

  if (!open || !prefill) return null;
  const people = users.filter((u) => u.active && u.role !== "oem" && u.role !== "msp");
  const live = isLive();
  const orgName = org.replace(/\s*\((OEM|MSP)\)$/, "");
  const submitLive = async () => {
    setBusy(true); setError("");
    try {
      // The backend shares the ticket with the partner organization on its portal (older backends: by assignee).
      const { ticket, externalError } = await liveCreateTicket({ workflowId, title, descriptionHtml: html, assignee: assignee || undefined, organization: org || undefined, caseId: prefill.caseId, vulnIds: prefill.vulnIds, assetIds: prefill.assetIds });
      if (externalError) toast(`${ticket.id} created, but not in ${workflows.find((w) => w.id === workflowId)?.system ?? "the tracker"}: ${externalError}`, "alert");
      else toast(`${ticket.id} created${ticket.externalRef ? ` as ${ticket.externalRef}` : ""}${org ? ` and shared with ${orgName}` : ""}`, "ticket");
      onCreated?.(ticket);
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally { setBusy(false); }
  };
  const submit = () => {
    if (!title.trim()) return;
    if (live) { void submitLive(); return; }
    const t = createTicket({ workflowId, title, descriptionHtml: html, assignee: assignee || undefined, organization: org || undefined, caseId: prefill.caseId, vulnIds: prefill.vulnIds, assetIds: prefill.assetIds });
    toast(`${t.id} created in ${workflows.find((w) => w.id === workflowId)?.name ?? "the workflow"}${org ? ` and shared with ${org}` : ""}`, "ticket");
    onCreated?.(t);
    onClose();
  };
  return (
    <Modal open={open} onClose={onClose} title="Create ticket"
      footer={<><button className="btn lg" onClick={onClose}>Cancel</button><div className="spacer" /><button className="btn primary lg" disabled={!title.trim() || !workflowId || busy} onClick={submit}>{busy ? "Creating…" : "Create ticket"}</button></>}>
      <div className="field">
        <label htmlFor="ct-wf" className="row" style={{ gap: 6 }}>Workflow{(() => { const sys = workflows.find((w) => w.id === workflowId)?.system; return sys ? <span className="faint xs row" style={{ gap: 5, marginLeft: "auto", fontWeight: 400 }}>{sys !== "Internal" && <BrandIcon name={sys} size={14} />}Creates an issue in {sys === "Internal" ? "the internal tracker" : sys}</span> : null; })()}</label>
        <select id="ct-wf" className="select lg rm-sel" value={workflowId} onChange={(e) => setWorkflowId(e.target.value)}>
          {workflows.map((w) => <option key={w.id} value={w.id}>{w.name} · {w.system}</option>)}
        </select>
      </div>
      {error && <div className="lv-status error" role="alert"><span className="lv-status-msg"><b>Ticket not created.</b> {error}</span></div>}
      {live && prefill.vulnIds.length === 0 && <div className="lv-status"><span className="lv-status-msg">Backend tickets are raised for vulnerabilities: open this from a vulnerability or a selection in the queue.</span></div>}
      <div className="field">
        <label htmlFor="ct-title">Title</label>
        <input id="ct-title" className="input lg" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="What needs to be fixed?" />
      </div>
      <div className="field">
        <label>Description (optional)</label>
        <RichTextEditor key={seedKey} value={html} onChange={setHtml} maxHeight={300} />
      </div>
      <div className="grid g2" style={{ gap: 12 }}>
        <div className="field" style={{ minWidth: 0 }}>
          <label htmlFor="ct-assignee">Assignee (optional)</label>
          <select id="ct-assignee" className={`select lg rm-sel${assignee ? "" : " rm-placeholder"}`} value={assignee} onChange={(e) => setAssignee(e.target.value)}>
            <option value="">Select assignee...</option>
            {people.map((u) => <option key={u.id} value={u.email}>{u.name}</option>)}
          </select>
        </div>
        <div className="field" style={{ minWidth: 0 }}>
          <label htmlFor="ct-org">Share with partner (optional)</label>
          <select id="ct-org" className={`select lg rm-sel${org ? "" : " rm-placeholder"}`} value={org} onChange={(e) => setOrg(e.target.value)}>
            <option value="">Internal only</option>
            {partners.map((o) => <option key={o} value={o}>{o}</option>)}
          </select>
        </div>
      </div>
      {org && <div className="faint xs row" style={{ marginTop: -8, gap: 6, alignItems: "flex-start", flexWrap: "nowrap" }}><BrandIcon name={org.replace(/\s*\((OEM|MSP)\)$/, "")} size={14} /><span>{org} will see this ticket, its vulnerabilities and affected assets in the partner portal, and can report progress and vendor status.</span></div>}
    </Modal>
  );
}
