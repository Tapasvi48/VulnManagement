import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { sessionSlice, ticketsSlice, vulnsSlice, useAssetMap, ago, fmtDate, type Ticket, type TicketStatus, type SolutionStatus } from "../../data/core";
import { addTicketComment, partnerProgressSlice, partnerUpdate, setSolutionStatus, PARTNER_ORGS, daysLeft } from "../../data/remediation";
import { Avatar, Card, EmptyState, Kpi, Modal, PageHeader, Progress, SearchInput, Seg, SeverityBadge, Slider, Tabs, Tag, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { Due, Priority, TicketStatusBadge } from "./shared";

const PARTNER_STATUSES: TicketStatus[] = ["To Do", "In Progress", "Waiting on vendor", "In Review"];

export function PortalPage() {
  const nav = useNavigate();
  const toast = useToast();
  const session = sessionSlice.use();
  const tickets = ticketsSlice.use();
  const vulns = vulnsSlice.use();
  const progress = partnerProgressSlice.use();
  const assetMap = useAssetMap();
  const isPartner = session.viewAs === "oem" || session.viewAs === "msp";
  const [preview, setPreview] = useState(session.organization ?? "Ericsson (OEM)");
  const org = isPartner ? session.organization ?? "Ericsson (OEM)" : preview;
  const [tab, setTab] = useState<"open" | "done">("open");
  const [q, setQ] = useState("");
  const [upd, setUpd] = useState<Ticket | null>(null);
  const [pct, setPct] = useState(0);
  const [st, setSt] = useState<TicketStatus>("In Progress");
  const [eta, setEta] = useState("");
  const [note, setNote] = useState("");
  const [cmt, setCmt] = useState<Ticket | null>(null);
  const [cmtBody, setCmtBody] = useState("");

  const mine = useMemo(() => tickets.filter((t) => t.organization === org), [tickets, org]);
  const vulnById = useMemo(() => new Map(vulns.map((v) => [v.id, v])), [vulns]);
  const solutionOf = (t: Ticket): SolutionStatus => {
    const vs = t.vulnIds.map((id) => vulnById.get(id)).filter(Boolean);
    if (vs.length && vs.every((v) => v!.status === "resolved")) return "resolved";
    return vs.some((v) => v!.solutionStatus === "solution_not_available") ? "solution_not_available" : "solution_available";
  };
  const shown = mine.filter((t) => (tab === "open" ? t.status !== "Done" : t.status === "Done") && (!q.trim() || `${t.id} ${t.title}`.toLowerCase().includes(q.trim().toLowerCase())));
  const open = mine.filter((t) => t.status !== "Done");

  const openUpdate = (t: Ticket) => {
    setUpd(t); setPct(progress[t.id]?.progress ?? 0); setSt(t.status === "Done" ? "In Review" : t.status === "To Do" ? "In Progress" : t.status);
    setEta((progress[t.id]?.eta ?? t.dueDate ?? "").slice(0, 10)); setNote("");
  };

  return (
    <div className="page">
      <PageHeader title="Partner portal" crumbs={isPartner ? [] : [{ label: "Remediation", to: "/remediation" }]} actions={isPartner ? (
        <button className="btn sm" onClick={() => { sessionSlice.set((s) => ({ ...s, viewAs: "admin", organization: undefined })); nav("/remediation"); toast("Back to the admin view"); }}><Icon name="logout" size={14} /> Exit partner view</button>
      ) : undefined} />
      <div className="rm-banner">
        <span className="ico"><Icon name="building" size={22} /></span>
        <div className="grow">
          <div className="strong" style={{ fontSize: 15 }}>{isPartner ? `You're signed in as ${org}` : `Previewing the partner view for ${org}`}</div>
          <div className="muted small">This is the restricted OEM / MSP view. Partners only see tickets assigned to their organization and the assets and vulnerabilities on them. They can report progress, comment and say whether a fix or hotfix is available — they can't close tickets or see anything else in TelecomSec.</div>
        </div>
        {!isPartner && (
          <div className="field" style={{ minWidth: 220 }}>
            <label className="small">Organization</label>
            <select className="select sm" value={preview} onChange={(e) => setPreview(e.target.value)}>{PARTNER_ORGS.map((o) => <option key={o}>{o}</option>)}</select>
          </div>
        )}
      </div>

      <div className="grid g4">
        <Kpi value={open.length} label="Open tickets" icon="ticket" tone="info" onClick={() => setTab("open")} />
        <Kpi value={open.filter((t) => t.dueDate && daysLeft(t.dueDate) < 0).length} label="Past due" icon="alert" tone="crit" meta="Agreed fix date has passed" />
        <Kpi value={open.filter((t) => solutionOf(t) === "solution_not_available").length} label="No solution yet" icon="wrench" tone="high" meta="Waiting on a vendor fix" />
        <Kpi value={mine.length - open.length} label="Completed" icon="checkCircle" tone="low" onClick={() => setTab("done")} />
      </div>

      <div className="row wrap">
        <Tabs value={tab} onChange={setTab} tabs={[{ value: "open", label: "Open", count: open.length }, { value: "done", label: "Completed", count: mine.length - open.length }]} />
        <span className="spacer" />
        <SearchInput value={q} onChange={setQ} placeholder="Search your tickets" />
      </div>

      {shown.length === 0 && <Card pad><EmptyState icon="ticket" title={tab === "open" ? "No open tickets for your organization" : "No completed tickets yet"} body={isPartner ? "New remediation requests from TelecomSec will appear here." : `Assign a ticket to ${org} from its detail page (Partner org) to share it here.`} action={!isPartner ? <button className="btn sm" onClick={() => nav("/remediation/tickets")}>Go to tickets</button> : undefined} /></Card>}

      {shown.map((t) => {
        const p = progress[t.id];
        const sol = solutionOf(t);
        const tv = t.vulnIds.map((id) => vulnById.get(id)).filter(Boolean);
        const names = t.assetIds.map((id) => assetMap.get(id)?.displayName).filter(Boolean) as string[];
        return (
          <Card key={t.id} pad>
            <div className="rm-pticket">
              <div className="col" style={{ gap: 10, minWidth: 0 }}>
                <div className="row wrap" style={{ gap: 8 }}>
                  <span className="mono small strong">{t.id}</span><TicketStatusBadge status={t.status} /><Priority value={t.priority} />
                  {sol === "solution_not_available" && <Tag tone="high">No solution yet</Tag>}
                  {sol === "solution_available" && <Tag tone="low">Solution available</Tag>}
                </div>
                <div className="strong" style={{ fontSize: 16 }}>{t.title}</div>
                <div className="row wrap muted small" style={{ gap: 14 }}>
                  <span className="row" style={{ gap: 6 }}><Icon name="calendar" size={14} /> Due <Due iso={t.dueDate} done={t.status === "Done"} /></span>
                  <span className="row" style={{ gap: 6 }}><Icon name="server" size={14} /> {names.length} asset{names.length === 1 ? "" : "s"}</span>
                  <span className="row" style={{ gap: 6 }}><Icon name="clock" size={14} /> Updated {ago(t.updatedAt)}</span>
                </div>
                <div className="col" style={{ gap: 4 }}>
                  {tv.slice(0, 4).map((v) => v && (
                    <div key={v.id} className="row small" style={{ gap: 8 }}><SeverityBadge severity={v.severity} /><span className="mono">{v.cve}</span><span className="ellipsis muted">{v.title}</span></div>
                  ))}
                  {tv.length > 4 && <span className="faint xs">+{tv.length - 4} more vulnerabilities</span>}
                </div>
                {names.length > 0 && <div className="row wrap" style={{ gap: 6 }}>{names.slice(0, 8).map((n, i) => <span key={i} className="tag">{n}</span>)}{names.length > 8 && <span className="faint xs">+{names.length - 8} more</span>}</div>}
                {t.comments.length > 0 && (
                  <div className="col" style={{ gap: 8, marginTop: 4 }}>
                    {t.comments.slice(-2).map((cm) => (
                      <div key={cm.id} className="rm-comment"><Avatar name={cm.author.includes("@") ? "TelecomSec" : cm.author} size="sm" /><div className="bubble"><div className="who"><b>{cm.author.includes("@") ? "TelecomSec" : cm.author}</b> <span className="faint">· {ago(cm.at)}</span></div><div className="small" style={{ whiteSpace: "pre-wrap" }}>{cm.body}</div></div></div>
                    ))}
                  </div>
                )}
              </div>
              <div className="col" style={{ gap: 12, borderLeft: "1px solid var(--line)", paddingLeft: 18 }}>
                <div>
                  <div className="row small"><span className="grow muted">Progress</span><span className="mono strong">{t.status === "Done" ? 100 : p?.progress ?? 0}%</span></div>
                  <Progress value={t.status === "Done" ? 100 : p?.progress ?? 0} style={{ marginTop: 6 }} />
                  <div className="faint xs" style={{ marginTop: 6 }}>{p ? `Last update ${ago(p.updatedAt)}${p.eta ? ` · ETA ${fmtDate(p.eta)}` : ""}` : "No progress reported yet"}</div>
                </div>
                <div className="col" style={{ gap: 6 }}>
                  <span className="muted small">Solution status</span>
                  {sol === "resolved" ? <Tag tone="low">Resolved</Tag> : (
                    <Seg size="sm" value={sol} onChange={(s) => { setSolutionStatus(t.id, s, org); toast(s === "solution_available" ? "Marked: solution available" : "Marked: solution not available"); }}
                      options={[{ value: "solution_available", label: "Available" }, { value: "solution_not_available", label: "Not available" }]} />
                  )}
                </div>
                {t.status !== "Done" && <button className="btn primary sm" onClick={() => openUpdate(t)}><Icon name="activity" size={14} /> Update progress</button>}
                <button className="btn sm" onClick={() => { setCmt(t); setCmtBody(""); }}><Icon name="message" size={14} /> Comment</button>
                {!isPartner && <button className="btn sm ghost" onClick={() => nav(`/remediation/tickets/${t.id}`)}>Open internal ticket <Icon name="arrowRight" size={13} /></button>}
              </div>
            </div>
          </Card>
        );
      })}

      <Modal open={!!upd} onClose={() => setUpd(null)} title={`Update progress · ${upd?.id ?? ""}`} size="small"
        footer={<><div className="spacer" /><button className="btn" onClick={() => setUpd(null)}>Cancel</button><button className="btn primary" onClick={() => {
          partnerUpdate(upd!.id, org, { progress: pct, status: st !== upd!.status ? st : undefined, note: note.trim() || undefined, eta: eta ? new Date(eta + "T17:00:00").toISOString() : undefined });
          toast(`Progress on ${upd!.id} updated to ${pct}%`); setUpd(null);
        }}>Save update</button></>}>
        <div className="muted small" style={{ marginTop: -6 }}>{upd?.title}</div>
        <div className="field"><label>Progress <span className="mono" style={{ marginLeft: 6 }}>{pct}%</span></label><Slider value={pct} min={0} max={100} step={5} onChange={setPct} label="Progress" /></div>
        <div className="grid g2" style={{ gap: 12 }}>
          <div className="field"><label>Status</label><select className="select" value={st} onChange={(e) => setSt(e.target.value as TicketStatus)}>{PARTNER_STATUSES.map((s) => <option key={s}>{s}</option>)}</select></div>
          <div className="field"><label>Fix ETA</label><input type="date" className="input" value={eta} onChange={(e) => setEta(e.target.value)} /></div>
        </div>
        <div className="field"><label>Note (optional)</label><textarea className="textarea" style={{ minHeight: 70 }} value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. Hotfix built, validating in the lab" /></div>
        <div className="faint xs">Only TelecomSec can close a ticket after verifying the fix with a rescan. Use In Review when your work is complete.</div>
      </Modal>
      <Modal open={!!cmt} onClose={() => setCmt(null)} title={`Comment on ${cmt?.id ?? ""}`} size="small"
        footer={<><div className="spacer" /><button className="btn" onClick={() => setCmt(null)}>Cancel</button><button className="btn primary" disabled={!cmtBody.trim()} onClick={() => { addTicketComment(cmt!.id, cmtBody.trim(), org); toast("Comment posted"); setCmt(null); }}>Post comment</button></>}>
        <textarea className="textarea" autoFocus value={cmtBody} onChange={(e) => setCmtBody(e.target.value)} placeholder="Your message to the TelecomSec security team" />
      </Modal>
    </div>
  );
}
