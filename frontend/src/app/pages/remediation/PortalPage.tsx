/**
 * Partner portal: the restricted OEM / MSP view. A partner picks a ticket from the list and works it
 * in the detail panel: report progress, give a vendor status per vulnerability and for the ticket,
 * talk to the TelecomSec security team and attach files. Admins preview it for any partner org.
 */
import { Fragment, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  sessionSlice, ticketsSlice, useAssetMap, useScoredVulns, ago, fmtDate, SEV_ORDER, STATUS_LABEL,
  type ScoredVuln, type Ticket, type TicketStatus,
} from "../../data/core";
import {
  partnerProgressSlice, partnerUpdate, useTicketFix, setVendorStatus, vendorUpdatesSlice, latestVendor, attachmentsSlice,
  FP_PENDING_TAG, VENDOR_STATUSES, VENDOR_STATUS_LABEL, daysLeft, type VendorStatus, type VendorUpdate,
} from "../../data/remediation";
import { Badge, Callout, Card, CvssPill, EmptyState, Modal, PageHeader, SearchInput, SeverityBadge, Tabs, Tag, cx, useLocalState, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { usePartnerOrgs, NO_PARTNERS_NOTE } from "../../data/partners";
import { Due, FixProgress, Priority, ProgressMini, RiskScore, TicketStatusBadge, Timeline, orgBrand, partnerEmails } from "./shared";
import { BrandIcon } from "../../ui/brands";
import { SendEmailModal } from "../../components/SendEmailModal";
import { RichTextView } from "./RichText";
import { Attachments, CommentThread, VendorBadge, VendorStatusForm } from "./vendor";

const PARTNER_STATUSES: TicketStatus[] = ["In Progress", "Waiting on vendor", "In Review"];
type DetailTab = "progress" | "vulns" | "conversation" | "files" | "activity";

export function PortalPage() {
  const nav = useNavigate();
  const toast = useToast();
  const session = sessionSlice.use();
  const tickets = ticketsSlice.use();
  const updates = vendorUpdatesSlice.use();
  const scored = useScoredVulns();
  const isPartner = session.viewAs === "oem" || session.viewAs === "msp";
  const partners = usePartnerOrgs();
  const [preview, setPreview] = useLocalState<string>("rm.portal.org", partners[0] ?? "");
  const org = isPartner ? session.organization ?? partners[0] ?? "" : partners.includes(preview) ? preview : partners[0] ?? "";
  const [tab, setTab] = useState<"open" | "done">("open");
  const [q, setQ] = useState("");
  const [vstat, setVstat] = useState<string>("");
  const [selId, setSelId] = useState<string | null>(null);

  const vulnById = useMemo(() => new Map(scored.map((v) => [v.id, v])), [scored]);
  const mine = useMemo(() => tickets.filter((t) => t.organization === org), [tickets, org]);
  const open = mine.filter((t) => t.status !== "Done");
  const overallOf = (t: Ticket) => latestVendor(updates, t.id).get("")?.status;
  const fixOf = useTicketFix();
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return mine
      .filter((t) => (tab === "open" ? t.status !== "Done" : t.status === "Done"))
      .filter((t) => !vstat || (vstat === "none" ? !latestVendor(updates, t.id).get("") : latestVendor(updates, t.id).get("")?.status === vstat))
      .filter((t) => !s || `${t.id} ${t.title} ${t.vulnIds.map((id) => vulnById.get(id)?.cve ?? "").join(" ")}`.toLowerCase().includes(s))
      .sort((a, b) => (a.dueDate ?? "9").localeCompare(b.dueDate ?? "9"));
  }, [mine, tab, q, vstat, updates, vulnById]);
  const sel = shown.find((t) => t.id === selId) ?? shown[0] ?? null;

  const openVulnIds = new Set(open.flatMap((t) => t.vulnIds).filter((id) => vulnById.get(id)?.status !== "resolved"));
  const overdue = open.filter((t) => t.dueDate && daysLeft(t.dueDate) < 0).length;
  const fixAll = open.reduce((m, t) => { const f = fixOf(t); return { fixed: m.fixed + f.fixed, total: m.total + f.total }; }, { fixed: 0, total: 0 });
  const avg = fixAll.total ? Math.round((fixAll.fixed / fixAll.total) * 100) : 0;
  const kind = org.includes("MSP") ? "Managed service provider" : "OEM vendor";

  if (!org) {
    return (
      <div className="page rm-page">
        <PageHeader title="Partner portal" crumbs={isPartner ? [] : [{ label: "Remediation", to: "/remediation" }]} />
        <Card pad><EmptyState icon="building" title="No partner organizations yet" body={NO_PARTNERS_NOTE}
          action={!isPartner ? <button className="btn sm" onClick={() => nav("/configure/contacts")}>Add a contact</button> : undefined} /></Card>
      </div>
    );
  }

  return (
    <div className="page rm-page">
      <PageHeader title="Partner portal" crumbs={isPartner ? [] : [{ label: "Remediation", to: "/remediation" }]} actions={isPartner ? (
        <button className="btn sm" onClick={() => { sessionSlice.set((s) => ({ ...s, viewAs: "admin", organization: undefined })); nav("/remediation/tickets"); toast("Back to the admin view"); }}><Icon name="logout" size={14} /> Exit partner view</button>
      ) : (
        <button className="btn sm" onClick={() => { sessionSlice.set((s) => ({ ...s, viewAs: org.includes("MSP") ? "msp" : "oem", organization: org })); toast(`Viewing as ${org}`); }}><Icon name="eye" size={14} /> View as {org}</button>
      )} />

      <Card>
        <div className="rm-phead">
          <span className="logo"><BrandIcon name={orgBrand(org)} size={30} title={org} /></span>
          <div className="grow" style={{ minWidth: 200 }}>
            <div className="row wrap" style={{ gap: 8 }}>
              <span className="strong" style={{ fontSize: 18 }}>{org}</span>
              <Tag tone={org.includes("MSP") ? "high" : "violet"}>{kind}</Tag>
              {!isPartner && <Tag tone="info">Admin preview</Tag>}
            </div>
            <div className="muted small" style={{ marginTop: 4 }}>
              {isPartner ? "Tickets TelecomSec shared with your organization. Set the ticket status, give a vendor status for each vulnerability and message the security team." : "This is exactly what the partner sees. Updates you make here are recorded as the partner organization."}
            </div>
          </div>
          {!isPartner && (
            <div className="field orgsel">
              <label className="small">Partner organization</label>
              <select className="select sm" value={org} onChange={(e) => { setPreview(e.target.value); setSelId(null); }}>
                {partners.map((o) => <option key={o} value={o}>{o} ({tickets.filter((t) => t.organization === o && t.status !== "Done").length} open)</option>)}
              </select>
            </div>
          )}
        </div>
        <div className="rm-pstats">
          <div><div className="v">{open.length}</div><div className="l">Open tickets</div></div>
          <div><div className="v">{openVulnIds.size}</div><div className="l">Open vulnerabilities</div></div>
          <div><div className="v" style={{ color: overdue ? "var(--crit)" : undefined }}>{overdue}</div><div className="l">Overdue tickets</div></div>
          <div><div className="v">{fixAll.fixed}/{fixAll.total}</div><div className="l">Vulnerabilities fixed</div><ProgressMini value={avg} width="100%" /></div>
        </div>
      </Card>

      <div className="rm-portal">
        <Card className="rm-plist">
          <div className="rm-plist-head">
            <Tabs value={tab} onChange={(v) => { setTab(v); setSelId(null); }} tabs={[{ value: "open", label: "Open", count: open.length }, { value: "done", label: "Completed", count: mine.length - open.length }]} />
            <SearchInput value={q} onChange={setQ} placeholder="Search ticket, title or CVE" style={{ width: "100%" }} />
            <select className="select sm" value={vstat} onChange={(e) => setVstat(e.target.value)} aria-label="Filter by vendor status">
              <option value="">Any vendor status</option>
              <option value="none">No vendor status yet</option>
              {VENDOR_STATUSES.map((s) => <option key={s} value={s}>{VENDOR_STATUS_LABEL[s]}</option>)}
            </select>
          </div>
          <div className="rm-plist-body">
            {shown.map((t) => {
              const ov = overallOf(t);
              return (
                <button key={t.id} className={cx("rm-pitem", t.id === sel?.id && "on")} onClick={() => setSelId(t.id)}>
                  <div className="row" style={{ gap: 6, minWidth: 0 }}>
                    <span className="mono xs strong">{t.id}</span>
                    <TicketStatusBadge status={t.status} />
                    <span className="spacer" />
                    {t.dueDate && t.status !== "Done" && <span className={cx("xs", daysLeft(t.dueDate) < 0 ? "rm-overdue" : "faint")}>{daysLeft(t.dueDate) < 0 ? `${-daysLeft(t.dueDate)}d late` : `due in ${daysLeft(t.dueDate)}d`}</span>}
                  </div>
                  <div className="t" title={t.title}>{t.title}</div>
                  <div className="row" style={{ gap: 8, minWidth: 0 }}>
                    <FixProgress fix={fixOf(t)} width={120} />
                    <span className="spacer" />
                    {ov ? <VendorBadge status={ov} /> : <span className="faint xs">{t.vulnIds.length} vuln{t.vulnIds.length === 1 ? "" : "s"}</span>}
                  </div>
                </button>
              );
            })}
            {shown.length === 0 && (
              <div style={{ padding: 8 }}><EmptyState icon="ticket" title={tab === "open" ? "No open tickets" : "No completed tickets"}
                body={q || vstat ? "Clear the search or the vendor status filter." : isPartner ? "New remediation requests from TelecomSec will appear here." : `Share a ticket with ${org} from its detail page (Partner org) to see it here.`}
                action={!isPartner && !q && !vstat ? <button className="btn sm" onClick={() => nav("/remediation/tickets")}>Go to tickets</button> : undefined} /></div>
            )}
          </div>
        </Card>

        {sel ? <PortalDetail key={sel.id} ticket={sel} org={org} isPartner={isPartner} vulnById={vulnById} />
          : <Card pad><EmptyState icon="kanban" title="Select a ticket" body="Pick a ticket on the left to update its status, vendor status and conversation." /></Card>}
      </div>
    </div>
  );
}

function PortalDetail({ ticket: t, org, isPartner, vulnById }: { ticket: Ticket; org: string; isPartner: boolean; vulnById: Map<string, ScoredVuln> }) {
  const nav = useNavigate();
  const updates = vendorUpdatesSlice.use();
  const attachments = attachmentsSlice.use();
  const [tab, setTab] = useState<DetailTab>("progress");
  const latest = useMemo(() => latestVendor(updates, t.id), [updates, t.id]);
  const overall = latest.get("");
  const fixOf = useTicketFix();
  const done = t.status === "Done";
  const vulns = t.vulnIds.map((id) => vulnById.get(id)).filter(Boolean) as ScoredVuln[];
  const nFiles = attachments.filter((a) => a.ticketId === t.id).length;
  const [emailOpen, setEmailOpen] = useState(false);
  const emailTo = isPartner ? [t.assignee, t.reporter].filter((x, i, l): x is string => !!x && l.indexOf(x) === i) : partnerEmails(org);

  return (
    <Card className="rm-pdetail">
      <div className="rm-pdetail-head">
        <div className="row wrap" style={{ gap: 8 }}>
          <span className="mono small strong">{t.id}</span>
          <TicketStatusBadge status={t.status} />
          <Priority value={t.priority} />
          <VendorBadge status={overall?.status} />
          <span className="spacer" />
          <button className="btn sm" onClick={() => setEmailOpen(true)} title={isPartner ? "Email the TelecomSec security team about this ticket" : `Email ${org} about this ticket`}><Icon name="mail" size={14} /> {isPartner ? "Email TelecomSec" : "Email the partner"}</button>
          {!isPartner && <button className="btn sm ghost" onClick={() => nav(`/remediation/tickets/${t.id}`)}>Internal ticket <Icon name="arrowRight" size={13} /></button>}
        </div>
        <div className="ttl">{t.title}</div>
        <div className="row wrap muted small" style={{ gap: 16 }}>
          <span className="row" style={{ gap: 6 }}><Icon name="calendar" size={14} /> Due <Due iso={t.dueDate} done={done} /></span>
          <span className="row" style={{ gap: 6 }}><Icon name="bug" size={14} /> {vulns.length} vulnerabilit{vulns.length === 1 ? "y" : "ies"}</span>
          <span className="row" style={{ gap: 6 }}><Icon name="server" size={14} /> {t.assetIds.length} asset{t.assetIds.length === 1 ? "" : "s"}</span>
          <span className="row" style={{ gap: 6 }}><Icon name="clock" size={14} /> Updated {ago(t.updatedAt)}</span>
        </div>
        <div className="row" style={{ gap: 10 }}>
          <span className="muted xs" style={{ flex: "none" }}>Fixed</span>
          <FixProgress fix={fixOf(t)} width="100%" />
        </div>
      </div>
      <div className="rm-pdetail-tabs">
        <Tabs value={tab} onChange={setTab} tabs={[
          { value: "progress", label: "Status & update" },
          { value: "vulns", label: "Vulnerabilities", count: vulns.length },
          { value: "conversation", label: "Conversation", count: t.comments.length },
          { value: "files", label: "Files", count: nFiles },
          { value: "activity", label: "Activity" },
        ]} />
      </div>
      <div className="rm-pdetail-body">
        {tab === "progress" && <ProgressTab t={t} org={org} overall={overall} />}
        {tab === "vulns" && <VulnsTab t={t} org={org} vulns={vulns} latest={latest} />}
        {tab === "conversation" && <CommentThread ticket={t} author={org} partnerView />}
        {tab === "files" && <Attachments ticketId={t.id} by={org} />}
        {tab === "activity" && <Timeline events={[...t.events].sort((a, b) => b.at.localeCompare(a.at))} />}
      </div>
      <SendEmailModal open={emailOpen} onClose={() => setEmailOpen(false)} context={{ kind: "ticket", id: t.id }} defaultTo={emailTo} />
      {!isPartner && tab !== "activity" && <div style={{ padding: "0 20px 16px" }}><span className="faint xs">Admin preview: changes are saved as {org}.</span></div>}
    </Card>
  );
}

const PARTNER_STATUS_HELP: Record<string, string> = {
  "In Progress": "You are working on the fix.",
  "Waiting on vendor": "Blocked on a patch or answer from the product vendor.",
  "In Review": "Your work is done. TelecomSec closes the ticket after a rescan.",
};

export function ProgressTab({ t, org, overall }: { t: Ticket; org: string; overall?: VendorUpdate }) {
  const toast = useToast();
  const progress = partnerProgressSlice.use();
  const fixOf = useTicketFix();
  const fix = fixOf(t);
  const pp = progress[t.id];
  const done = t.status === "Done";
  const current: TicketStatus = PARTNER_STATUSES.includes(t.status) ? t.status : "In Progress";
  const [st, setSt] = useState<TicketStatus>(current);
  const [note, setNote] = useState("");
  const [eta, setEta] = useState(pp?.eta?.slice(0, 10) ?? "");
  const changed = note.trim() !== "" || st !== t.status || eta !== (pp?.eta?.slice(0, 10) ?? "");
  const save = () => {
    partnerUpdate(t.id, org, { status: st !== t.status ? st : undefined, note: note.trim() || undefined, eta: eta && eta !== pp?.eta?.slice(0, 10) ? eta : undefined });
    toast(st !== t.status ? `${t.id} moved to ${st}` : `${t.id}: update posted`, "check");
    setNote("");
  };
  return (
    <>
      {done ? (
        <Callout tone="ok" icon="checkCircle" title="Completed">TelecomSec verified the fix and closed this ticket{t.resolution ? ` as ${t.resolution}` : ""}.</Callout>
      ) : (
        <section className="col" style={{ gap: 14 }}>
          <div className="row" style={{ gap: 10, alignItems: "center" }}>
            <span className="section-label" style={{ margin: 0 }}>Ticket status</span>
            <span className="spacer" />
            <span className="faint xs">{fix.fixed} of {fix.total} vulnerabilities fixed, from rescans</span>
          </div>
          <div className="rm-vchoices" role="radiogroup" aria-label="Ticket status">
            {PARTNER_STATUSES.map((s) => (
              <button key={s} type="button" role="radio" aria-checked={st === s} className={cx("rm-vchoice", st === s && "on")} onClick={() => setSt(s)} title={PARTNER_STATUS_HELP[s]}>
                <span className={cx("rm-vdot", `tone-${s === "Waiting on vendor" ? "med" : s === "In Review" ? "low" : "info"}`)} />{s}{s === t.status ? " (now)" : ""}
              </button>
            ))}
          </div>
          <div className="hint" style={{ marginTop: -6 }}>{PARTNER_STATUS_HELP[st]}</div>
          <div className="grid g2" style={{ gap: 12, gridTemplateColumns: "1fr 170px" }}>
            <div className="field">
              <label>Progress note <span className="faint" style={{ fontWeight: 400 }}>(optional)</span></label>
              <textarea className="textarea" style={{ minHeight: 64 }} value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. Hotfix validated in the lab, rollout to 4 of 9 nodes done" />
            </div>
            <div className="field">
              <label>Expected fix date</label>
              <input className="input sm" type="date" value={eta} onChange={(e) => setEta(e.target.value)} />
            </div>
          </div>
          <div className="row">
            {pp?.note ? <span className="faint xs ellipsis" title={pp.note}>Last note {ago(pp.updatedAt)}: “{pp.note}”</span> : <span className="faint xs">No update posted yet</span>}
            <span className="spacer" />
            <button className="btn sm" disabled={!changed} onClick={() => { setNote(""); setSt(current); setEta(pp?.eta?.slice(0, 10) ?? ""); }}>Reset</button>
            <button className="btn sm primary" disabled={!changed} onClick={save}><Icon name="check" size={14} /> Post update</button>
          </div>
        </section>
      )}

      <section className="col" style={{ gap: 12, paddingTop: 16, borderTop: "1px solid var(--line)" }}>
        <div className="row wrap" style={{ gap: 8 }}>
          <span className="section-label" style={{ margin: 0 }}>Vendor status for the ticket</span>
          <span className="spacer" />
          {overall ? <span className="row xs faint" style={{ gap: 6 }}><VendorBadge status={overall.status} /> {ago(overall.at)}{overall.version ? ` · ${overall.version}` : ""}{overall.eta ? ` · ETA ${fmtDate(overall.eta)}` : ""}</span> : <span className="faint xs">Not set yet</span>}
        </div>
        <VendorStatusForm initial={overall} resetKey={`${t.id}-${overall?.id ?? "none"}`} saveLabel="Save ticket status"
          onSave={(v) => { setVendorStatus(t.id, org, [], v, { overall: true }); toast(`${t.id}: vendor status set to ${VENDOR_STATUS_LABEL[v.status]}`, "check"); }} />
      </section>

      <section className="col" style={{ gap: 8, paddingTop: 16, borderTop: "1px solid var(--line)" }}>
        <span className="section-label" style={{ margin: 0 }}>Request from TelecomSec</span>
        <div style={{ maxHeight: 280, overflow: "auto" }}><RichTextView html={t.descriptionHtml} /></div>
      </section>
    </>
  );
}

export function VulnsTab({ t, org, vulns, latest }: { t: Ticket; org: string; vulns: ScoredVuln[]; latest: Map<string, VendorUpdate> }) {
  const toast = useToast();
  const assetMap = useAssetMap();
  const updates = vendorUpdatesSlice.use();
  const [open, setOpen] = useState<string | null>(null);
  const [sel, setSel] = useState<string[]>([]);
  const [bulk, setBulk] = useState(false);
  const [filter, setFilter] = useState<string>("");
  const wrapRef = useRef<HTMLDivElement>(null);
  const [wrapW, setWrapW] = useState<number | undefined>(undefined);
  useLayoutEffect(() => {
    const el = wrapRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => setWrapW(el.clientWidth));
    ro.observe(el);
    setWrapW(el.clientWidth);
    return () => ro.disconnect();
  }, []);
  const rows = useMemo(() => vulns.slice().sort((a, b) => b.score.risk - a.score.risk || SEV_ORDER[b.severity] - SEV_ORDER[a.severity]), [vulns]);
  const shown = rows.filter((v) => !filter || (filter === "none" ? !latest.get(v.id) : latest.get(v.id)?.status === filter));
  const allOn = shown.length > 0 && shown.every((v) => sel.includes(v.id));
  const targets = sel.length ? sel : rows.map((v) => v.id);
  const noStatus = rows.filter((v) => !latest.get(v.id)).length;
  if (!rows.length) return <EmptyState icon="bug" title="No vulnerabilities on this ticket" body="TelecomSec hasn't linked vulnerabilities to this request." />;
  return (
    <>
      <div className="row wrap" style={{ gap: 8 }}>
        <select className="select sm" style={{ width: 210 }} value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter by vendor status">
          <option value="">All vendor statuses ({rows.length})</option>
          <option value="none">No status yet ({noStatus})</option>
          {VENDOR_STATUSES.map((s) => <option key={s} value={s}>{VENDOR_STATUS_LABEL[s]}</option>)}
        </select>
        {sel.length > 0 && <span className="small muted">{sel.length} selected · <button className="link" onClick={() => setSel([])}>clear</button></span>}
        <span className="spacer" />
        <button className="btn sm primary" onClick={() => setBulk(true)}><Icon name="checkSquare" size={14} /> {sel.length ? `Set vendor status for ${sel.length} selected` : "Set vendor status for all"}</button>
      </div>
      <div className="rm-tblscroll" ref={wrapRef}>
        <table className="tbl">
          <thead>
            <tr>
              <th className="w-check"><input type="checkbox" className="checkbox" aria-label="Select all" checked={allOn} onChange={() => setSel(allOn ? sel.filter((id) => !shown.some((v) => v.id === id)) : [...new Set([...sel, ...shown.map((v) => v.id)])])} /></th>
              <th style={{ width: 28 }} />
              <th>CVE</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Risk</th><th>Affected assets</th><th>Fix guidance</th><th>Vendor status</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((v) => {
              const u = latest.get(v.id);
              const as = v.assetIds.filter((id) => t.assetIds.includes(id)).map((id) => assetMap.get(id)).filter(Boolean);
              const list = as.length ? as : v.assetIds.map((id) => assetMap.get(id)).filter(Boolean);
              const first = list[0];
              const isOpen = open === v.id;
              const hist = updates.filter((x) => x.ticketId === t.id && x.vulnId === v.id).sort((a, b) => b.at.localeCompare(a.at));
              return (
                <Fragment key={v.id}>
                  <tr className={cx("clickable", sel.includes(v.id) && "selected")} onClick={() => setOpen(isOpen ? null : v.id)}>
                    <td className="w-check" onClick={(e) => e.stopPropagation()}><input type="checkbox" className="checkbox" aria-label={`Select ${v.cve}`} checked={sel.includes(v.id)} onChange={() => setSel(sel.includes(v.id) ? sel.filter((x) => x !== v.id) : [...sel, v.id])} /></td>
                    <td><Icon name={isOpen ? "chevronDown" : "chevronRight"} size={14} /></td>
                    <td><span className="mono small strong">{v.cve}</span>{v.kev && <Tag tone="crit" style={{ marginLeft: 6 }}>KEV</Tag>}</td>
                    <td style={{ maxWidth: 220 }}><span className="ellipsis" style={{ display: "block" }} title={v.title}>{v.title}</span></td>
                    <td><SeverityBadge severity={v.severity} /></td>
                    <td><CvssPill score={v.cvss} /></td>
                    <td><RiskScore value={v.score.risk} width={44} /></td>
                    <td style={{ maxWidth: 220 }}>
                      <div className="col" style={{ gap: 0 }}>
                        <span className="small"><b className="num">{list.length}</b> asset{list.length === 1 ? "" : "s"}</span>
                        {first && <span className="faint xs ellipsis" title={`${first.displayName} · ${first.nodeType ?? first.kind} · ${first.oem ?? "—"}`}>{first.nodeType ?? first.kind} · {first.oem ?? "—"}</span>}
                      </div>
                    </td>
                    <td style={{ maxWidth: 200 }}><span className="ellipsis small muted" style={{ display: "block" }} title={v.fix}>{v.fix}</span></td>
                    <td><span className="row" style={{ gap: 4 }}><VendorBadge status={u?.status} />{v.status === "resolved" && <Badge tone="low">Resolved</Badge>}</span></td>
                  </tr>
                  {isOpen && (
                    <tr className="rm-vrow-x">
                      <td colSpan={10}>
                        <div className="rm-vexp" style={wrapW ? { position: "sticky", left: 12, width: wrapW - 26, gridTemplateColumns: wrapW < 820 ? "minmax(0, 1fr)" : undefined } : undefined}>
                          <div className="col" style={{ gap: 12, minWidth: 0 }}>
                            <div className="small" style={{ overflowWrap: "anywhere" }}>{v.description}</div>
                            <div className="row wrap" style={{ gap: 6 }}>
                              <Tag>EPSS {(v.epss * 100).toFixed(1)}%</Tag><Tag>{v.exploitMaturity}</Tag><Tag>{v.cwe}</Tag><Tag>{v.vendor} {v.product}</Tag>
                              <Tag tone="neutral">Risk {Math.round(v.score.risk * 100)}/100</Tag><Tag>{STATUS_LABEL[v.status]}</Tag>
                              {v.tags.includes(FP_PENDING_TAG) && v.status !== "resolved" && <Tag tone="pink">Not affected · pending verification</Tag>}
                            </div>
                            <div>
                              <div className="section-label" style={{ marginBottom: 4 }}>Fix guidance</div>
                              <div className="small" style={{ overflowWrap: "anywhere" }}>{v.fix}</div>
                            </div>
                            <div>
                              <div className="section-label" style={{ marginBottom: 4 }}>Affected assets ({list.length})</div>
                              <div className="rm-assetlist">
                                {list.map((a) => a && (
                                  <div key={a.id}>
                                    <span className="ellipsis strong" title={a.displayName}>{a.displayName}</span>
                                    <span className="ellipsis" title={a.nodeType ?? a.kind}>{a.nodeType ?? a.kind}</span>
                                    <span className="ellipsis muted" title={a.oem}>{a.oem ?? "—"}</span>
                                    <span className="faint xs">{a.environment}{a.public ? " · exposed" : ""}</span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          </div>
                          <div className="col" style={{ gap: 12, minWidth: 0 }}>
                            <div className="section-label" style={{ margin: 0 }}>Vendor status for {v.cve}</div>
                            {v.status === "resolved" ? <div className="muted small">Resolved by TelecomSec{v.resolution ? ` (${v.resolution.replace(/_/g, " ")})` : ""}.</div> : (
                              <VendorStatusForm compact initial={u} resetKey={`${v.id}-${u?.id ?? "none"}`} saveLabel={`Save for ${v.cve}`}
                                onSave={(input) => { setVendorStatus(t.id, org, [v.id], input); toast(`${v.cve}: ${VENDOR_STATUS_LABEL[input.status]}`, "check"); }} />
                            )}
                            {hist.length > 0 && (
                              <div className="rm-hist">
                                <span className="muted xs">History</span>
                                {hist.slice(0, 5).map((h) => (
                                  <div key={h.id}><VendorBadge status={h.status} /><span className="faint">{ago(h.at)}</span>{h.version && <span className="mono">{h.version}</span>}{h.eta && <span>ETA {fmtDate(h.eta)}</span>}{h.advisory && <span>{h.advisory}</span>}</div>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
            {shown.length === 0 && <tr><td colSpan={10}><div className="muted small" style={{ padding: 10 }}>No vulnerabilities with this vendor status.</div></td></tr>}
          </tbody>
        </table>
      </div>
      <div className="faint xs">Patch available, Patch scheduled, Workaround and Fixed mark the vulnerability as having a solution. Not affected asks TelecomSec to verify and close it as a false positive. Won't fix marks it as having no solution.</div>
      <Modal open={bulk} onClose={() => setBulk(false)} title={sel.length ? `Vendor status for ${sel.length} selected` : `Vendor status for all ${rows.length} vulnerabilities`} size="wide">
        <div className="rm-form">
          <div className="muted small" style={{ marginTop: -6 }}>Applies to {targets.length} vulnerabilit{targets.length === 1 ? "y" : "ies"} on {t.id}{sel.length ? "" : " and sets the ticket's overall vendor status"}. Resolved ones keep their status.</div>
          <VendorStatusForm resetKey={bulk ? "open" : "closed"} saveLabel={`Apply to ${targets.length}`} onCancel={() => setBulk(false)}
            onSave={(input) => {
              const ids = targets.filter((id) => vulns.find((v) => v.id === id)?.status !== "resolved");
              setVendorStatus(t.id, org, ids, input, { overall: !sel.length });
              toast(`${VENDOR_STATUS_LABEL[input.status as VendorStatus]} set for ${ids.length} vulnerabilit${ids.length === 1 ? "y" : "ies"}`, "check");
              setBulk(false); setSel([]);
            }} />
        </div>
      </Modal>
    </>
  );
}
