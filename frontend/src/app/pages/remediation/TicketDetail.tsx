import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  casesSlice, ticketsSlice, usersSlice, workflowsSlice, useAssetMap, useScoredVulns, personName, fmtDate, ago, STATUS_LABEL,
  type Ticket, type TicketStatus, currentUser } from "../../data/core";
import { addTicketComment, externalKey, moveTicket, partnerProgressSlice, useTicketFix, vendorUpdatesSlice, latestVendor, attachmentsSlice, caseRiskReduction, TICKET_STATUSES, updateTicketField, patchTicket } from "../../data/remediation";
import { Avatar, Badge, Card, CvssPill, EmptyState, Menu, PageHeader, SeverityBadge, Tag, copyText, cx, toHref, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { usePartnerOrgs } from "../../data/partners";
import { VulnDrawer } from "../../components/VulnDrawer";
import { AssetDrawer } from "../../components/AssetDrawer";
import { CaseStatusBadge, OrgName, Priority, FixProgress, ResolveDialog, RiskScore, Section, SystemName, TICKET_DOT, TicketStatusBadge, Timeline, partnerEmails } from "./shared";
import { SendEmailModal } from "../../components/SendEmailModal";
import { BrandIcon } from "../../ui/brands";
import { Attachments, VendorBadge, VendorUpdatesPanel } from "./vendor";
import { RichTextEditor, RichTextView } from "./RichText";
import { isLive, liveStatusSlice } from "../../live/sync";
import { TicketTracker } from "../../live/TicketTracker";

export function TicketDetail() {
  const partners = usePartnerOrgs();
  const { ticketId = "" } = useParams();
  const toast = useToast();
  const tickets = ticketsSlice.use();
  const cases = casesSlice.use();
  const users = usersSlice.use();
  const workflows = workflowsSlice.use();
  const progress = partnerProgressSlice.use();
  const vendorUpdates = vendorUpdatesSlice.use();
  const attachments = attachmentsSlice.use();
  const scored = useScoredVulns();
  const assetMap = useAssetMap();
  const t = tickets.find((x) => x.id === ticketId);
  const [resolving, setResolving] = useState(false);
  const [comment, setComment] = useState("");
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const [editTitle, setEditTitle] = useState<string | null>(null);
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [assetId, setAssetId] = useState<string | null>(null);
  const [showAllAssets, setShowAllAssets] = useState(false);
  const [email, setEmail] = useState<null | "team" | "partner">(null);
  const vulns = useMemo(() => (t ? scored.filter((v) => t.vulnIds.includes(v.id)) : []), [scored, t]);
  const ticketsLoad = liveStatusSlice.useSelect((m) => m.tickets?.state);

  if (!t && isLive() && ticketsLoad !== "ready") return <div className="page"><PageHeader title={ticketId} crumbs={[{ label: "Remediation", to: "/remediation" }, { label: "Tickets", to: "/remediation/tickets" }]} /></div>;
  if (!t) {
    return (
      <div className="page">
        <PageHeader title="Ticket not found" crumbs={[{ label: "Remediation", to: "/remediation" }, { label: "Tickets", to: "/remediation/tickets" }]} />
        <Card pad><EmptyState icon="ticket" title={`No ticket ${ticketId}`} body={isLive() ? "The backend has no ticket with this reference." : "It may have been removed when the demo data was reset."} action={<Link className="btn primary" to="/remediation/tickets">Back to tickets</Link>} /></Card>
      </div>
    );
  }
  const c = t.caseId ? cases.find((x) => x.id === t.caseId) : undefined;
  const wf = workflows.find((w) => w.id === t.workflowId);
  const people = users.filter((u) => u.active && u.role !== "oem" && u.role !== "msp");
  const assets = t.assetIds.map((id) => assetMap.get(id)).filter(Boolean);
  const pp = progress[t.id];
  const fixOf = useTicketFix();
  const latest = latestVendor(vendorUpdates, t.id);
  const hasVendor = !!t.organization || latest.size > 0 || !!pp;
  const nFiles = attachments.filter((a) => a.ticketId === t.id).length;
  const move = (s: TicketStatus) => {
    if (s === t.status) return;
    if (s === "Done") { setResolving(true); return; }
    const msg = moveTicket(t.id, s);
    if (msg) toast(msg, "arrowRight");
  };
  const idx = TICKET_STATUSES.indexOf(t.status);
  const nextStatus = t.status === "Done" ? null : TICKET_STATUSES[idx + 1];
  const postComment = () => {
    if (!comment.trim()) return;
    addTicketComment(t.id, comment.trim());
    setComment("");
    toast("Comment added", "message");
  };
  const set = <K extends keyof Ticket>(k: K, v: Ticket[K], text: string, msg = "Ticket updated") => { updateTicketField(t.id, k, v, text); toast(msg); };

  return (
    <div className="page rm-page">
      <PageHeader title={t.id} crumbs={[{ label: "Remediation", to: "/remediation" }, { label: "Tickets", to: "/remediation/tickets" }]}
        actions={<>
          {isLive() ? <TicketTracker t={t} /> : <span className="btn sm pill" title={`Issue key in ${wf?.system ?? "the tracker"}`} style={{ cursor: "default" }}>{wf?.system && wf.system !== "Internal" ? <BrandIcon name={wf.system} size={14} /> : <Icon name="external" size={14} />} Open in {wf?.system ?? "Jira"}: <span className="mono">{externalKey(t)}</span></span>}
          <button className="btn sm" onClick={() => setEmail("team")}><Icon name="mail" size={14} /> Send email</button>
          <Menu items={[
            { label: "Copy link", icon: "link", onClick: () => copyText(location.origin + location.pathname + toHref(`/remediation/tickets/${t.id}`)).then((ok) => toast(ok ? "Link copied" : "Clipboard is blocked in this frame")) },
            { label: "Copy issue key", icon: "copy", onClick: () => copyText(externalKey(t)).then((ok) => toast(ok ? `Copied ${externalKey(t)}` : "Clipboard is blocked in this frame")) },
            { label: "Edit description", icon: "pencil", onClick: () => { setDraft(t.descriptionHtml); setEditing(true); } },
            ...(t.organization ? [{ label: `Email ${t.organization.replace(/\s*\((OEM|MSP)\)$/, "")}`, icon: "mail", onClick: () => setEmail("partner") }] : []),
            { sep: true, label: "" },
            { label: t.status === "Done" ? "Reopen ticket" : "Resolve ticket…", icon: t.status === "Done" ? "reset" : "checkCircle", onClick: () => (t.status === "Done" ? move("To Do") : setResolving(true)) },
          ]} />
        </>} />

      <div className="rm-detail">
        <div className="col" style={{ gap: 16 }}>
          <Card pad>
            <div className="row wrap" style={{ gap: 8, marginBottom: 8 }}>
              <span className="mono small muted">{t.id}</span>
              <TicketStatusBadge status={t.status} />
              {t.resolution && <Tag>{t.resolution}</Tag>}
              <span className="faint small">· {wf?.name} · created {ago(t.createdAt)} by {personName(t.reporter)}</span>
            </div>
            {editTitle === null ? (
              <h1 className="rm-title" style={{ cursor: "text" }} title="Click to edit" onClick={() => setEditTitle(t.title)}>{t.title}</h1>
            ) : (
              <div className="row">
                <input className="input lg" autoFocus value={editTitle} onChange={(e) => setEditTitle(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && editTitle.trim()) { set("title", editTitle.trim(), "renamed the ticket"); setEditTitle(null); } if (e.key === "Escape") setEditTitle(null); }} />
                <button className="btn primary" disabled={!editTitle.trim()} onClick={() => { set("title", editTitle.trim(), "renamed the ticket"); setEditTitle(null); }}>Save</button>
                <button className="btn" onClick={() => setEditTitle(null)}>Cancel</button>
              </div>
            )}
            <div className="row wrap" style={{ gap: 6, marginTop: 16 }}>
              {TICKET_STATUSES.map((s, i) => (
                <button key={s} className={cx("btn sm pill", s === t.status && "primary")} onClick={() => move(s)} title={s === "Done" ? "Asks for a Jira resolution" : undefined}>
                  {i < idx || t.status === "Done" ? <Icon name="check" size={12} /> : <span className="status-dot" style={{ background: TICKET_DOT[s] }} />} {s}
                </button>
              ))}
              <span className="spacer" />
              {nextStatus && <button className="btn sm" onClick={() => move(nextStatus)}>Move to {nextStatus} <Icon name="arrowRight" size={13} /></button>}
            </div>
          </Card>

          <Section title="Description" actions={!editing && <button className="btn sm ghost" onClick={() => { setDraft(t.descriptionHtml); setEditing(true); }}><Icon name="pencil" size={14} /> Edit</button>}>
            {editing ? (
              <div className="col" style={{ gap: 10 }}>
                <RichTextEditor value={draft} onChange={setDraft} autoFocus />
                <div className="row"><span className="spacer" /><button className="btn" onClick={() => setEditing(false)}>Cancel</button><button className="btn primary" onClick={() => { patchTicket(t.id, (x) => ({ ...x, descriptionHtml: draft, updatedAt: new Date().toISOString(), events: [...x.events, { id: `e${Date.now()}`, at: new Date().toISOString(), actor: currentUser(), text: "edited the description" }] })); setEditing(false); toast("Description saved"); }}>Save</button></div>
              </div>
            ) : <div style={{ maxHeight: 420, overflow: "auto" }}><RichTextView html={t.descriptionHtml} /></div>}
          </Section>

          <Section title={<>Vulnerabilities <span className="chip-count">{vulns.length}</span></>}>
            {vulns.length === 0 ? <div className="muted small">No vulnerabilities linked.</div> : (
              <div className="rm-tblscroll">
              <table className="tbl">
                <thead><tr><th>CVE</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Risk</th><th>Status</th>{hasVendor && <th>Vendor status</th>}</tr></thead>
                <tbody>
                  {vulns.map((v) => (
                    <tr key={v.id} className="clickable" onClick={() => setVulnId(v.id)}>
                      <td className="mono small strong">{v.cve}</td>
                      <td style={{ maxWidth: 280 }}><span className="ellipsis" style={{ display: "block" }} title={v.title}>{v.title}</span></td>
                      <td><SeverityBadge severity={v.severity} /></td>
                      <td><CvssPill score={v.cvss} /></td>
                      <td><RiskScore value={v.score.risk} width={44} /></td>
                      <td><Badge tone={v.status === "resolved" ? "low" : v.status === "in_progress" ? "info" : "neutral"}>{STATUS_LABEL[v.status]}</Badge></td>
                      {hasVendor && <td><VendorBadge status={latest.get(v.id)?.status} /></td>}
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            )}
          </Section>

          {hasVendor && (
            <Section title={<>Vendor updates {t.organization && <Tag tone={t.organization.includes("MSP") ? "high" : "violet"}>{t.organization}</Tag>}</>} actions={t.organization && <Link className="btn sm ghost" to="/remediation/portal">Partner portal <Icon name="arrowRight" size={13} /></Link>}>
              <VendorUpdatesPanel ticket={t} />
            </Section>
          )}

          <Section title={<>Comments <span className="chip-count">{t.comments.length}</span></>}>
            <div className="col" style={{ gap: 12 }}>
              {t.comments.map((cm) => (
                <div key={cm.id} className="rm-comment">
                  <Avatar name={cm.author.includes("@") ? personName(cm.author) : cm.author} size="sm" />
                  <div className="bubble">
                    <div className="who"><b>{cm.author.includes("@") ? personName(cm.author) : cm.author}</b> <span className="faint">· {ago(cm.at)}</span>{!cm.author.includes("@") && <Tag tone="violet" style={{ marginLeft: 6, height: 18 }}>Partner</Tag>}</div>
                    <div style={{ whiteSpace: "pre-wrap", marginTop: 2, overflowWrap: "anywhere" }}>{cm.body}</div>
                  </div>
                </div>
              ))}
              {t.comments.length === 0 && <div className="muted small">No comments yet.</div>}
              <div className="rm-comment">
                <Avatar name="Tapasvi Arora" size="sm" />
                <div className="grow col" style={{ gap: 8 }}>
                  <textarea className="textarea" style={{ minHeight: 70 }} placeholder="Add a comment… (⌘/Ctrl + Enter to post)" value={comment} onChange={(e) => setComment(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) postComment(); }} />
                  <div className="row"><span className="faint xs">Comments sync to {wf?.system ?? "the tracker"} as {externalKey(t)}.</span><span className="spacer" /><button className="btn sm primary" disabled={!comment.trim()} onClick={postComment}>Comment</button></div>
                </div>
              </div>
            </div>
          </Section>

          <Section title={<>Attachments <span className="chip-count">{nFiles}</span></>}>
            <Attachments ticketId={t.id} by={currentUser()} />
          </Section>

          <Section title="Activity">
            <Timeline events={[...t.events].sort((a, b) => b.at.localeCompare(a.at))} />
          </Section>
        </div>

        <div className="rm-side">
          <Section title="Details">
            <dl className="rm-props">
              <dt>Status</dt>
              <dd><select className="select sm" value={t.status} onChange={(e) => move(e.target.value as TicketStatus)}>{TICKET_STATUSES.map((s) => <option key={s}>{s}</option>)}</select></dd>
              {t.resolution && <><dt>Resolution</dt><dd className="small strong">{t.resolution}</dd></>}
              <dt>Assignee</dt>
              <dd><select className="select sm" value={t.assignee ?? ""} onChange={(e) => set("assignee", e.target.value || undefined, e.target.value ? `assigned to ${personName(e.target.value)}` : "unassigned the ticket", e.target.value ? `Assigned to ${personName(e.target.value)}` : "Unassigned")}>
                <option value="">Unassigned</option>{people.map((u) => <option key={u.id} value={u.email}>{u.name}</option>)}
              </select></dd>
              <dt>Priority</dt>
              <dd className="row"><select className="select sm" value={t.priority} onChange={(e) => set("priority", e.target.value as Ticket["priority"], `changed priority to ${e.target.value}`)}>{["Highest", "High", "Medium", "Low"].map((p) => <option key={p}>{p}</option>)}</select><Priority value={t.priority} /></dd>
              <dt>Due date</dt>
              <dd><input type="date" className="input sm" value={t.dueDate?.slice(0, 10) ?? ""} onChange={(e) => set("dueDate", e.target.value ? new Date(e.target.value + "T17:00:00").toISOString() : undefined, e.target.value ? `set the due date to ${e.target.value}` : "cleared the due date")} /></dd>
              <dt>Partner org</dt>
              <dd><select className="select sm" value={t.organization ?? ""} onChange={(e) => set("organization", e.target.value || undefined, e.target.value ? `shared with ${e.target.value} in the partner portal` : "removed the partner organization", e.target.value ? `Shared with ${e.target.value}` : "Partner removed")}>
                <option value="">None (internal)</option>{[...partners, ...(t.organization && !partners.includes(t.organization) ? [t.organization] : [])].map((o) => <option key={o}>{o}</option>)}
              </select></dd>
              <dt>Workflow</dt><dd className="small row" style={{ gap: 6, flexWrap: "wrap" }}><span>{wf?.name}</span><span className="faint"><SystemName system={wf?.system} size={13} /></span></dd>
              <dt>{wf?.system ?? "Jira"} key</dt><dd className="mono small">{externalKey(t)}</dd>
              <dt>Reporter</dt><dd className="small">{personName(t.reporter)}</dd>
              <dt>Line of business</dt><dd className="small">{t.lob}</dd>
              <dt>Created</dt><dd className="small">{fmtDate(t.createdAt)}</dd>
              <dt>Updated</dt><dd className="small">{ago(t.updatedAt)}</dd>
            </dl>
          </Section>

          {t.organization && (
            <Section title="Partner progress" actions={<><button className="btn sm ghost" onClick={() => setEmail("partner")} title={`Email ${t.organization}`}><Icon name="mail" size={13} /> Email</button><Link className="btn sm ghost" to="/remediation/portal">Portal</Link></>}>
              <div className="row small" style={{ marginBottom: 6 }}><span className="grow" style={{ minWidth: 0 }}><OrgName org={t.organization} /></span><VendorBadge status={latest.get("")?.status} /></div>
              <FixProgress fix={fixOf(t)} width="100%" />
              <div className="faint xs" style={{ marginTop: 6 }}>{pp ? `Partner update ${ago(pp.updatedAt)}${pp.eta ? ` · ETA ${fmtDate(pp.eta)}` : ""}` : "No update from the partner yet"}</div>
            </Section>
          )}

          <Section title="Linked case">
            {c ? (
              <Link to={`/remediation/cases/${c.id}`} className="card flat hover" style={{ padding: 12, display: "block" }}>
                <div className="row"><span className="mono small strong">{c.id}</span><span className="spacer" /><CaseStatusBadge status={c.status} /></div>
                <div className="small" style={{ marginTop: 6 }}>{c.title}</div>
                <div className="faint xs" style={{ marginTop: 4 }}>{c.vulnIds.length} vulns · {c.assetIds.length} assets · risk reduction {caseRiskReduction(c.riskReduction)}/100</div>
              </Link>
            ) : <div className="muted small">Not linked to a case.</div>}
          </Section>

          <Section title={<>Assets <span className="chip-count">{assets.length}</span></>}>
            <div className="col" style={{ gap: 2 }}>
              {(showAllAssets ? assets : assets.slice(0, 8)).map((a) => a && (
                <button key={a.id} className="menu-item" onClick={() => setAssetId(a.id)}>
                  <Icon name={a.class === "UnifiedIdentity" ? "user" : "server"} size={15} />
                  <span className="grow ellipsis small">{a.displayName}</span>
                  {a.public && <Tag tone="high">Exposed</Tag>}
                </button>
              ))}
              {assets.length === 0 && <div className="muted small">No assets linked.</div>}
              {assets.length > 8 && <button className="link small" style={{ alignSelf: "flex-start", marginTop: 4 }} onClick={() => setShowAllAssets(!showAllAssets)}>{showAllAssets ? "Show fewer" : `Show all ${assets.length}`}</button>}
            </div>
          </Section>
        </div>
      </div>

      <ResolveDialog ticket={t} open={resolving} onClose={() => setResolving(false)} onConfirm={(res) => { toast(moveTicket(t.id, "Done", res), "checkCircle"); setResolving(false); }} />
      <SendEmailModal open={email !== null} onClose={() => setEmail(null)} context={{ kind: "ticket", id: t.id }}
        defaultTo={email === "partner" ? partnerEmails(t.organization) : [t.assignee, c?.owner].filter((x, i, l): x is string => !!x && l.indexOf(x) === i)} />
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </div>
  );
}
