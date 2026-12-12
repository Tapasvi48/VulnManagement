/** Vendor / partner building blocks shared by the partner portal and the internal ticket and case views. */
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { ago, fmtDate, personName, vulnsSlice, type Ticket } from "../../data/core";
import {
  addAttachment, addTicketComment, attachmentsSlice, fmtBytes, latestVendor, partnerProgressSlice, removeAttachment, vendorUpdatesSlice, verifyNotAffected,
  FP_PENDING_TAG, ME, VENDOR_STATUSES, VENDOR_STATUS_HELP, VENDOR_STATUS_LABEL, VENDOR_STATUS_TONE, type VendorInput, type VendorStatus, type VendorUpdate,
} from "../../data/remediation";
import { Avatar, Badge, ConfirmDialog, Tag, cx, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { ProgressMini } from "./shared";

export function VendorBadge({ status, title }: { status?: VendorStatus; title?: string }) {
  if (!status) return <span className="faint xs">No vendor status</span>;
  return <span title={title ?? VENDOR_STATUS_HELP[status]} style={{ display: "inline-flex" }}><Badge tone={VENDOR_STATUS_TONE[status]}>{VENDOR_STATUS_LABEL[status]}</Badge></span>;
}

const isoDay = (iso?: string) => (iso ? iso.slice(0, 10) : "");
const fromDay = (d: string) => (d ? new Date(d + "T17:00:00").toISOString() : undefined);

/** Status + optional patch version, ETA, advisory and comment. */
export function VendorStatusForm({ initial, onSave, onCancel, saveLabel = "Save vendor status", compact, resetKey }: {
  initial?: Partial<VendorUpdate>; onSave: (v: VendorInput) => void; onCancel?: () => void; saveLabel?: string; compact?: boolean; resetKey?: string;
}) {
  const [status, setStatus] = useState<VendorStatus>(initial?.status ?? "acknowledged");
  const [version, setVersion] = useState(initial?.version ?? "");
  const [eta, setEta] = useState(isoDay(initial?.eta));
  const [advisory, setAdvisory] = useState(initial?.advisory ?? "");
  const [comment, setComment] = useState("");
  useEffect(() => {
    setStatus(initial?.status ?? "acknowledged"); setVersion(initial?.version ?? ""); setEta(isoDay(initial?.eta)); setAdvisory(initial?.advisory ?? ""); setComment("");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [resetKey]);
  const needsVersion = status === "patch_available" || status === "patch_scheduled" || status === "fixed";
  return (
    <div className="rm-vform">
      <div className="field">
        <label>Vendor status</label>
        <div className="rm-vchoices" role="radiogroup" aria-label="Vendor status">
          {VENDOR_STATUSES.map((s) => (
            <button key={s} type="button" role="radio" aria-checked={status === s} className={cx("rm-vchoice", status === s && "on")} onClick={() => setStatus(s)} title={VENDOR_STATUS_HELP[s]}>
              <span className={cx("rm-vdot", `tone-${VENDOR_STATUS_TONE[s]}`)} />{VENDOR_STATUS_LABEL[s]}
            </button>
          ))}
        </div>
        <div className="hint">{VENDOR_STATUS_HELP[status]}</div>
      </div>
      <div className={cx("grid", compact ? "g2" : "g3")} style={{ gap: 12 }}>
        <div className="field"><label>Patch / firmware version {needsVersion ? "" : <span className="faint" style={{ fontWeight: 400 }}>(optional)</span>}</label><input className="input sm" value={version} onChange={(e) => setVersion(e.target.value)} placeholder="e.g. 23.10 R2 / CP3" /></div>
        <div className="field"><label>ETA <span className="faint" style={{ fontWeight: 400 }}>(optional)</span></label><input type="date" className="input sm" value={eta} onChange={(e) => setEta(e.target.value)} /></div>
        <div className="field"><label>Advisory reference <span className="faint" style={{ fontWeight: 400 }}>(optional)</span></label><input className="input sm" value={advisory} onChange={(e) => setAdvisory(e.target.value)} placeholder="e.g. PSIRT-2025-0412" /></div>
      </div>
      <div className="field"><label>Comment <span className="faint" style={{ fontWeight: 400 }}>(optional)</span></label><textarea className="textarea" style={{ minHeight: 60 }} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Details for the TelecomSec security team" /></div>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        {onCancel && <button type="button" className="btn sm" onClick={onCancel}>Cancel</button>}
        <button type="button" className="btn sm primary" onClick={() => onSave({ status, version, eta: fromDay(eta), advisory, comment })}><Icon name="check" size={14} /> {saveLabel}</button>
      </div>
    </div>
  );
}

/** Who wrote a comment, from the point of view of the reader. */
export function authorLabel(author: string) { return author.includes("@") ? personName(author) : author; }

export function CommentThread({ ticket, author, partnerView }: { ticket: Ticket; author: string; partnerView?: boolean }) {
  const toast = useToast();
  const [body, setBody] = useState("");
  const post = () => {
    if (!body.trim()) return;
    addTicketComment(ticket.id, body.trim(), author);
    setBody("");
    toast(partnerView ? "Message sent to TelecomSec" : "Comment added", "message");
  };
  return (
    <div className="col" style={{ gap: 12 }}>
      {ticket.comments.length === 0 && <div className="muted small">No messages yet. {partnerView ? "Ask a question or share an update with the TelecomSec security team." : "Comments are visible to the partner."}</div>}
      {ticket.comments.map((cm) => {
        const internal = cm.author.includes("@");
        const mine = partnerView ? !internal : internal;
        return (
          <div key={cm.id} className={cx("rm-comment", mine && "mine")}>
            <Avatar name={authorLabel(cm.author)} size="sm" />
            <div className="bubble">
              <div className="who row wrap" style={{ gap: 6 }}>
                <b>{authorLabel(cm.author)}</b>
                {internal ? <Tag tone="accent">TelecomSec</Tag> : <Tag tone="violet">Partner</Tag>}
                <span className="faint" title={new Date(cm.at).toLocaleString()}>· {ago(cm.at)}</span>
              </div>
              <div style={{ whiteSpace: "pre-wrap", marginTop: 4, overflowWrap: "anywhere" }}>{cm.body}</div>
            </div>
          </div>
        );
      })}
      <div className="rm-comment">
        <Avatar name={authorLabel(author)} size="sm" />
        <div className="grow col" style={{ gap: 8, minWidth: 0 }}>
          <textarea className="textarea" style={{ minHeight: 70 }} placeholder={partnerView ? "Message the TelecomSec security team… (⌘/Ctrl + Enter to send)" : "Reply to the partner… (⌘/Ctrl + Enter to post)"} value={body}
            onChange={(e) => setBody(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) post(); }} />
          <div className="row"><span className="faint xs">{partnerView ? "Visible to TelecomSec and your organization." : `Visible to ${ticket.organization ?? "the assignee"}.`}</span><span className="spacer" /><button className="btn sm primary" disabled={!body.trim()} onClick={post}><Icon name="send" size={14} /> {partnerView ? "Send" : "Comment"}</button></div>
        </div>
      </div>
    </div>
  );
}

export function Attachments({ ticketId, by, canAdd = true }: { ticketId: string; by: string; canAdd?: boolean }) {
  const toast = useToast();
  const all = attachmentsSlice.use();
  const files = useMemo(() => all.filter((a) => a.ticketId === ticketId).sort((a, b) => b.at.localeCompare(a.at)), [all, ticketId]);
  const input = useRef<HTMLInputElement>(null);
  const [del, setDel] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const add = (list: FileList | null) => {
    if (!list?.length) return;
    [...list].forEach((f) => addAttachment(ticketId, { name: f.name, size: f.size, type: f.type }, by));
    toast(list.length === 1 ? `Attached ${list[0].name}` : `Attached ${list.length} files`, "upload");
  };
  const target = files.find((f) => f.id === del);
  return (
    <div className="col" style={{ gap: 10 }}>
      {canAdd && (
        <label className={cx("rm-drop", dragOver && "over")} onDragOver={(e) => { e.preventDefault(); setDragOver(true); }} onDragLeave={() => setDragOver(false)}
          onDrop={(e) => { e.preventDefault(); setDragOver(false); add(e.dataTransfer.files); }}>
          <Icon name="upload" size={18} />
          <span><b>Choose files</b> or drop them here</span>
          <span className="faint xs">Advisories, release notes, change plans, evidence. Only the file name and size are kept in this demo.</span>
          <input ref={input} type="file" multiple hidden onChange={(e) => { add(e.target.files); e.target.value = ""; }} />
        </label>
      )}
      {files.length === 0 && <div className="muted small">No attachments yet.</div>}
      {files.map((f) => (
        <div key={f.id} className="rm-file">
          <span className="ico"><Icon name="file" size={16} /></span>
          <div className="grow" style={{ minWidth: 0 }}>
            <div className="ellipsis small strong" title={f.name}>{f.name}</div>
            <div className="faint xs">{fmtBytes(f.size)} · {authorLabel(f.by)} · {ago(f.at)}</div>
          </div>
          {canAdd && <button className="icon-btn sm" aria-label={`Remove ${f.name}`} onClick={() => setDel(f.id)}><Icon name="trash" size={14} /></button>}
        </div>
      ))}
      <ConfirmDialog open={!!target} title="Remove attachment?" body={<>Remove <b>{target?.name}</b> from {ticketId}?</>} confirmLabel="Remove" danger
        onConfirm={() => { if (target) { removeAttachment(target.id, by); toast(`Removed ${target.name}`); } }} onClose={() => setDel(null)} />
    </div>
  );
}

/**
 * Internal view of what the partner reported: progress, overall vendor status, the latest status
 * per vulnerability, and the partner's comments. "Not affected" statements can be verified here.
 */
export function VendorUpdatesPanel({ ticket, compact }: { ticket: Ticket; compact?: boolean }) {
  const toast = useToast();
  const updates = vendorUpdatesSlice.use();
  const progress = partnerProgressSlice.use();
  const vulns = vulnsSlice.use();
  const [verify, setVerify] = useState<{ vulnId: string; confirm: boolean } | null>(null);
  const latest = useMemo(() => latestVendor(updates, ticket.id), [updates, ticket.id]);
  const overall = latest.get("");
  const pp = progress[ticket.id];
  const pct = ticket.status === "Done" ? 100 : pp?.progress ?? 0;
  const rows = ticket.vulnIds.map((id) => ({ v: vulns.find((x) => x.id === id), u: latest.get(id) })).filter((r) => r.v);
  const partnerComments = ticket.comments.filter((c) => !c.author.includes("@")).slice(-3).reverse();
  const etas = [overall?.eta, pp?.eta, ...rows.map((r) => r.u?.eta)].filter(Boolean) as string[];
  const eta = etas.sort()[etas.length - 1];
  const pendingFp = rows.filter((r) => r.v!.tags.includes(FP_PENDING_TAG) && r.v!.status !== "resolved");
  const counts = rows.reduce<Record<string, number>>((m, r) => { const k = r.u?.status ?? "none"; m[k] = (m[k] ?? 0) + 1; return m; }, {});
  const hasAny = !!overall || !!pp || rows.some((r) => r.u);
  return (
    <div className="col" style={{ gap: 14 }}>
      <div className="rm-vsum">
        <div className="col" style={{ gap: 6, minWidth: 0 }}>
          <span className="muted xs">Progress</span>
          <ProgressMini value={pct} />
          <span className="faint xs">{pp ? `Updated ${ago(pp.updatedAt)} by ${authorLabel(pp.by)}` : "No progress reported yet"}</span>
        </div>
        <div className="col" style={{ gap: 6 }}><span className="muted xs">Overall vendor status</span><VendorBadge status={overall?.status} /></div>
        <div className="col" style={{ gap: 6 }}><span className="muted xs">ETA</span><span className="small strong">{eta ? fmtDate(eta) : "—"}</span></div>
      </div>
      {pp?.note && <div className="small" style={{ overflowWrap: "anywhere" }}><span className="muted">Latest note: </span>“{pp.note}”</div>}
      {overall && (overall.version || overall.advisory) && (
        <div className="row wrap small" style={{ gap: 8 }}>
          {overall.version && <Tag><Icon name="package" size={12} /> {overall.version}</Tag>}
          {overall.advisory && <Tag><Icon name="file" size={12} /> {overall.advisory}</Tag>}
        </div>
      )}
      {pendingFp.length > 0 && (
        <div className="rm-fp">
          <Icon name="alert" size={16} />
          <div className="grow small"><b>{pendingFp.length} vulnerabilit{pendingFp.length === 1 ? "y" : "ies"}</b> reported as <b>not affected</b>. Verify before closing as false positive.</div>
        </div>
      )}
      {rows.length > 0 && (
        <>
          <div className="row wrap" style={{ gap: 6 }}>
            {VENDOR_STATUSES.filter((s) => counts[s]).map((s) => <span key={s} className="row xs" style={{ gap: 4 }}><VendorBadge status={s} /><span className="mono">{counts[s]}</span></span>)}
            {counts.none ? <span className="faint xs">{counts.none} without status</span> : null}
          </div>
          <div className="rm-tblscroll" style={{ maxHeight: compact ? 260 : 360 }}>
            <table className="tbl" style={{ fontSize: 12.5 }}>
              <thead><tr><th>CVE</th><th>Vendor status</th><th>Version</th><th>ETA</th>{!compact && <th>Advisory</th>}<th>Updated</th><th /></tr></thead>
              <tbody>
                {rows.map(({ v, u }) => {
                  const pending = v!.tags.includes(FP_PENDING_TAG) && v!.status !== "resolved";
                  return (
                    <tr key={v!.id}>
                      <td><span className="mono strong" title={v!.title}>{v!.cve}</span></td>
                      <td><span className="row" style={{ gap: 4 }}><VendorBadge status={u?.status} title={u?.comment} />{v!.status === "resolved" && <Tag tone="low">Resolved</Tag>}</span></td>
                      <td className="rm-cell-ellipsis" title={u?.version}>{u?.version ?? <span className="faint">—</span>}</td>
                      <td>{u?.eta ? fmtDate(u.eta) : <span className="faint">—</span>}</td>
                      {!compact && <td className="rm-cell-ellipsis" title={u?.advisory}>{u?.advisory ?? <span className="faint">—</span>}</td>}
                      <td className="faint">{u ? ago(u.at) : "—"}</td>
                      <td style={{ textAlign: "right" }}>
                        {pending && (
                          <span className="row" style={{ gap: 4, justifyContent: "flex-end" }}>
                            <button className="btn sm" onClick={() => setVerify({ vulnId: v!.id, confirm: true })}>Close as FP</button>
                            <button className="btn sm ghost" onClick={() => setVerify({ vulnId: v!.id, confirm: false })}>Reject</button>
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
      {partnerComments.length > 0 && (
        <div className="col" style={{ gap: 8 }}>
          <span className="muted xs">Latest from {ticket.organization ?? "the vendor"}</span>
          {partnerComments.map((c) => (
            <div key={c.id} className="rm-vnote"><div className="small" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{c.body}</div><div className="faint xs">{authorLabel(c.author)} · {ago(c.at)}</div></div>
          ))}
        </div>
      )}
      {!hasAny && <div className="muted small">The partner hasn't posted an update yet. {ticket.organization ? <>They see this ticket in the <Link className="link" to="/remediation/portal">partner portal</Link>.</> : "Share the ticket with a partner organization to collect vendor updates."}</div>}
      <ConfirmDialog open={!!verify} title={verify?.confirm ? "Close as false positive?" : "Reject the not-affected statement?"}
        body={verify?.confirm ? "The vulnerability is resolved as a false positive based on the vendor's statement. It reopens if a rescan finds it again." : "The vulnerability stays open in this ticket and the vendor's statement is kept in the history."}
        confirmLabel={verify?.confirm ? "Close as false positive" : "Reject"}
        onConfirm={() => { if (verify) { verifyNotAffected(ticket.id, verify.vulnId, verify.confirm); toast(verify.confirm ? "Closed as false positive" : "Statement rejected"); } }} onClose={() => setVerify(null)} />
    </div>
  );
}

export { ME };
