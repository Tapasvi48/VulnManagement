import { useMemo, useState } from "react";
import { vulnsSlice, personName, fmtDate, ago, useAssetMap, currentUser } from "../../data/core";
import {
  exceptionsSlice, exceptionStatus, decideException, extendException, syncServiceNow, daysLeft,
  EXC_STATUS_LABEL, EXC_TONE, type ExceptionStatus, type RiskException,
} from "../../data/remediation";
import {
  Avatar, Badge, Callout, ConfirmDialog, DataTable, Drawer, Kpi, Modal, PageHeader, SearchInput, SeverityBadge, Tabs, copyText, toCsv, useToast, type Column,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { CreateExceptionModal } from "../../components/CreateExceptionModal";
import { VulnDrawer } from "../../components/VulnDrawer";
import { AssetDrawer } from "../../components/AssetDrawer";
import { Timeline } from "./shared";
import { SendEmailModal } from "../../components/SendEmailModal";
import { BrandIcon } from "../../ui/brands";

type Tab = "all" | ExceptionStatus;

export function ExceptionsPage() {
  const toast = useToast();
  const exceptions = exceptionsSlice.use();
  const vulns = vulnsSlice.use();
  const assetMap = useAssetMap();
  const [tab, setTab] = useState<Tab>("all");
  const [q, setQ] = useState("");
  const [creating, setCreating] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const [decide, setDecide] = useState<{ id: string; kind: "approved" | "rejected" } | null>(null);
  const [note, setNote] = useState("");
  const [revoke, setRevoke] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [assetId, setAssetId] = useState<string | null>(null);
  const [emailFor, setEmailFor] = useState<(RiskException & { eff: ExceptionStatus }) | null>(null);

  const withStatus = useMemo(() => exceptions.map((e) => ({ ...e, eff: exceptionStatus(e) })), [exceptions]);
  const counts = (s: ExceptionStatus) => withStatus.filter((e) => e.eff === s).length;
  const rows = withStatus.filter((e) => (tab === "all" || e.eff === tab) && (!q.trim() || `${e.id} ${e.title} ${e.justification} ${e.snowId ?? ""}`.toLowerCase().includes(q.trim().toLowerCase())));
  const expiringSoon = withStatus.filter((e) => e.eff === "approved" && daysLeft(e.expiresAt) <= 14);
  const sel = openId ? withStatus.find((e) => e.id === openId) : undefined;
  const vulnById = new Map(vulns.map((v) => [v.id, v]));

  const doSync = () => {
    setSyncing(true);
    setTimeout(() => {
      const r = syncServiceNow();
      setSyncing(false);
      toast(`ServiceNow sync complete · ${r.created} request item${r.created === 1 ? "" : "s"} created, ${r.updated} updated`, "refresh");
    }, 900);
  };

  const actions = (e: RiskException & { eff: ExceptionStatus }, small = true) => (
    <span className="row" style={{ gap: 6 }} onClick={(ev) => ev.stopPropagation()}>
      {e.eff === "requested" && <>
        <button className={`btn ${small ? "sm" : ""} primary`} onClick={() => { setNote(""); setDecide({ id: e.id, kind: "approved" }); }}>Approve</button>
        <button className={`btn ${small ? "sm" : ""} danger`} onClick={() => { setNote(""); setDecide({ id: e.id, kind: "rejected" }); }}>Reject</button>
      </>}
      {e.eff === "approved" && <>
        <button className={`btn ${small ? "sm" : ""}`} onClick={() => { extendException(e.id, 30); toast(`${e.id} extended by 30 days`); }}>Extend 30d</button>
        <button className={`btn ${small ? "sm" : ""} danger`} onClick={() => setRevoke(e.id)}>Revoke</button>
      </>}
      {e.eff === "expired" && <button className={`btn ${small ? "sm" : ""}`} onClick={() => { extendException(e.id, 30); toast(`${e.id} renewed for 30 days`); }}>Renew 30d</button>}
      <button className="icon-btn sm" title={e.eff === "requested" ? `Email ${personName(e.approver)} an approval request` : `Email ${personName(e.requester)} about ${e.id}`} aria-label={`Email about ${e.id}`} onClick={() => setEmailFor(e)}><Icon name="mail" size={15} /></button>
    </span>
  );

  const cols: Column<RiskException & { eff: ExceptionStatus }>[] = [
    { key: "id", header: "ID", width: 90, render: (e) => <span className="mono small strong">{e.id}</span>, sort: (e) => e.id },
    { key: "scope", header: "Scope", render: (e) => <div className="col" style={{ gap: 0, maxWidth: 320 }}><span className="ellipsis strong">{e.title}</span><span className="faint xs">{e.vulnIds.length} vuln{e.vulnIds.length === 1 ? "" : "s"} · {e.assetIds.length} asset{e.assetIds.length === 1 ? "" : "s"}</span></div>, sort: (e) => e.vulnIds.length },
    { key: "just", header: "Justification", render: (e) => <span className="small muted" style={{ display: "block", maxWidth: 280, overflow: "hidden", textOverflow: "ellipsis" }} title={e.justification}>{e.justification}</span> },
    { key: "ctrl", header: "Compensating control", render: (e) => (e.compensatingControl ? <span className="small" style={{ display: "block", maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis" }} title={e.compensatingControl}>{e.compensatingControl}</span> : <span className="faint">None</span>) },
    { key: "req", header: "Requester", render: (e) => <span className="row" style={{ gap: 6 }}><Avatar name={personName(e.requester)} size="sm" /><span className="small">{personName(e.requester)}</span></span>, sort: (e) => personName(e.requester) },
    { key: "appr", header: "Approver", render: (e) => <span className="small">{personName(e.approver)}</span>, sort: (e) => personName(e.approver) },
    { key: "exp", header: "Expiry", render: (e) => { const d = daysLeft(e.expiresAt); return <span className="col" style={{ gap: 0 }}><span className="small">{fmtDate(e.expiresAt)}</span><span className={`xs ${e.eff === "approved" && d <= 14 ? "rm-soon" : "faint"}`}>{d < 0 ? `${-d}d ago` : `in ${d}d`}</span></span>; }, sort: (e) => e.expiresAt },
    { key: "status", header: "Status", render: (e) => <Badge tone={EXC_TONE[e.eff]}>{EXC_STATUS_LABEL[e.eff]}</Badge>, sort: (e) => e.eff },
    { key: "snow", header: <span className="row" style={{ gap: 5 }}><BrandIcon name="ServiceNow" size={13} />ServiceNow</span>, render: (e) => (e.snowId ? <span className="mono xs">{e.snowId}</span> : <span className="faint xs">Not synced</span>), sort: (e) => e.snowId ?? "" },
    { key: "actions", header: "", render: (e) => actions(e) },
  ];

  return (
    <div className="page rm-page">
      <PageHeader title="Exceptions" crumbs={[{ label: "Remediation", to: "/remediation" }]} actions={<>
        <button className="btn sm" onClick={() => copyText(toCsv(rows.map((e) => ({ id: e.id, scope: e.title, vulns: e.vulnIds.length, assets: e.assetIds.length, status: EXC_STATUS_LABEL[e.eff], requester: e.requester, approver: e.approver, expires: e.expiresAt.slice(0, 10), servicenow: e.snowId ?? "", justification: e.justification, control: e.compensatingControl })))).then((ok) => toast(ok ? `Copied ${rows.length} exceptions as CSV` : "Clipboard is blocked in this frame"))}><Icon name="copy" size={14} /> Copy as CSV</button>
        <button className="btn sm" onClick={doSync} disabled={syncing}>{syncing ? <Icon name="refresh" size={14} style={{ animation: "spin 1s linear infinite" }} /> : <BrandIcon name="ServiceNow" size={14} />} {syncing ? "Syncing…" : "Sync with ServiceNow"}</button>
        <button className="btn sm primary" onClick={() => setCreating(true)}><Icon name="plus" size={14} /> Request exception</button>
      </>} />
      <style>{"@keyframes spin { to { transform: rotate(360deg); } }"}</style>
      <div className="grid g4">
        <Kpi value={counts("requested")} label="Awaiting approval" icon="clock" tone="info" onClick={() => setTab("requested")} meta="Segregation of duties: approver ≠ requester" />
        <Kpi value={counts("approved")} label="Active exceptions" icon="shieldCheck" tone="low" onClick={() => setTab("approved")} meta={`${withStatus.filter((e) => e.eff === "approved").reduce((s, e) => s + e.vulnIds.length, 0)} vulnerabilities risk-accepted`} />
        <Kpi value={expiringSoon.length} label="Expiring in 14 days" icon="calendar" tone="high" onClick={() => setTab("approved")} meta="Renew or remediate before expiry" />
        <Kpi value={counts("expired") + counts("rejected")} label="Expired or rejected" icon="archive" tone="neutral" onClick={() => setTab("expired")} />
      </div>
      {expiringSoon.length > 0 && (
        <Callout tone="warn" icon="clock" title={`${expiringSoon.length} exception${expiringSoon.length === 1 ? "" : "s"} expire within two weeks`}>
          {expiringSoon.map((e) => e.id).join(", ")} — when an exception expires its vulnerabilities return to the open queue and count against SLA again.
        </Callout>
      )}
      <Tabs value={tab} onChange={setTab} tabs={[
        { value: "all", label: "All", count: withStatus.length },
        { value: "requested", label: "Requested", count: counts("requested") },
        { value: "approved", label: "Approved", count: counts("approved") },
        { value: "rejected", label: "Rejected", count: counts("rejected") },
        { value: "expired", label: "Expired", count: counts("expired") },
      ]} />
      <DataTable rows={rows} columns={cols} rowKey={(e) => e.id} onRowClick={(e) => setOpenId(e.id)} initialSort={{ key: "exp", dir: "asc" }}
        toolbar={<><SearchInput value={q} onChange={setQ} placeholder="Search exceptions, RITM numbers" /><span className="spacer" /><span className="faint small row" style={{ gap: 6 }}><Icon name="refresh" size={13} /> Last ServiceNow sync {ago(exceptions.map((e) => e.syncedAt ?? "").sort().pop() || undefined)}</span></>}
        empty={<div className="empty"><div className="ico"><Icon name="shieldCheck" size={22} /></div><div className="strong" style={{ color: "var(--ink)" }}>No exceptions here</div><div>Request one when a vulnerability can't be fixed before its SLA.</div><button className="btn primary sm" onClick={() => setCreating(true)}>Request exception</button></div>} />

      <Drawer open={!!sel} onClose={() => setOpenId(null)} title={sel ? `${sel.id} · ${EXC_STATUS_LABEL[sel.eff]}` : ""} sub={sel?.title} actions={sel && actions(sel, true)}>
        {sel && (
          <>
            <dl className="kv">
              <dt>Status</dt><dd><Badge tone={EXC_TONE[sel.eff]}>{EXC_STATUS_LABEL[sel.eff]}</Badge></dd>
              <dt>Requester</dt><dd>{personName(sel.requester)} · {fmtDate(sel.createdAt)}</dd>
              <dt>Approver</dt><dd>{personName(sel.approver)}{sel.decidedAt && ` · decided ${fmtDate(sel.decidedAt)}`}</dd>
              <dt>Expires</dt><dd>{fmtDate(sel.expiresAt)}</dd>
              <dt><span className="row" style={{ gap: 5 }}><BrandIcon name="ServiceNow" size={13} />ServiceNow</span></dt><dd>{sel.snowId ? <><span className="mono">{sel.snowId}</span> <span className="faint small">· synced {ago(sel.syncedAt)}</span></> : <span className="faint">Not synced yet</span>}</dd>
              {sel.decisionNote && <><dt>Decision note</dt><dd>{sel.decisionNote}</dd></>}
            </dl>
            <div className="col" style={{ gap: 6 }}><div className="section-label">Justification</div><div>{sel.justification}</div></div>
            <div className="col" style={{ gap: 6 }}><div className="section-label">Compensating control</div><div>{sel.compensatingControl || <span className="faint">None recorded</span>}</div></div>
            <div className="row wrap" style={{ gap: 8 }}>
              <button className="btn sm" onClick={() => setEmailFor(sel)}><Icon name="mail" size={14} /> {sel.eff === "requested" ? `Email approval request to ${personName(sel.approver)}` : `Email ${personName(sel.requester)}`}</button>
            </div>
            {sel.requester === currentUser() && sel.eff === "requested" && <Callout tone="info" icon="info">You requested this exception. Segregation of duties means {personName(sel.approver)} approves it; admins can still decide in this demo.</Callout>}
            <div className="col" style={{ gap: 6 }}>
              <div className="section-label">Vulnerabilities ({sel.vulnIds.length})</div>
              {sel.vulnIds.map((id) => { const v = vulnById.get(id); return v && (
                <button key={id} className="menu-item" onClick={() => setVulnId(id)}><SeverityBadge severity={v.severity} /><span className="mono small">{v.cve}</span><span className="grow ellipsis small muted">{v.title}</span></button>
              ); })}
            </div>
            <div className="col" style={{ gap: 6 }}>
              <div className="section-label">Assets ({sel.assetIds.length})</div>
              <div className="row wrap" style={{ gap: 6 }}>
                {sel.assetIds.map((id) => { const a = assetMap.get(id); return a && <button key={id} className="tag" style={{ cursor: "pointer" }} onClick={() => setAssetId(id)}>{a.displayName}</button>; })}
                {sel.assetIds.length === 0 && <span className="faint small">No assets</span>}
              </div>
            </div>
            <div className="col" style={{ gap: 6 }}><div className="section-label">History</div><Timeline events={[...sel.history].sort((a, b) => b.at.localeCompare(a.at))} /></div>
          </>
        )}
      </Drawer>

      <Modal open={!!decide} onClose={() => setDecide(null)} title={decide?.kind === "approved" ? `Approve ${decide.id}` : `Reject ${decide?.id ?? ""}`} size="small"
        footer={<><div className="spacer" /><button className="btn" onClick={() => setDecide(null)}>Cancel</button><button className={decide?.kind === "approved" ? "btn primary" : "btn danger solid"} onClick={() => { decideException(decide!.id, decide!.kind, note.trim() || undefined); toast(`${decide!.id} ${decide!.kind}`, decide!.kind === "approved" ? "shieldCheck" : "x"); setDecide(null); }}>{decide?.kind === "approved" ? "Approve" : "Reject"}</button></>}>
        <div className="muted">{decide?.kind === "approved" ? "The vulnerabilities in scope are marked risk accepted until the expiry date and leave the SLA queue." : "The requester is notified and the vulnerabilities stay in the remediation queue."}</div>
        <div className="field"><label>Note (optional)</label><textarea className="textarea" style={{ minHeight: 64 }} value={note} onChange={(e) => setNote(e.target.value)} placeholder={decide?.kind === "approved" ? "Conditions of approval" : "Reason for rejecting"} /></div>
      </Modal>
      <ConfirmDialog open={!!revoke} onClose={() => setRevoke(null)} title={`Revoke ${revoke ?? ""}?`} danger confirmLabel="Revoke"
        body="The exception ends now and its vulnerabilities return to the open queue." onConfirm={() => { decideException(revoke!, "revoked"); toast(`${revoke} revoked`); }} />
      <CreateExceptionModal open={creating} onClose={() => setCreating(false)} vulnIds={[]} />
      <SendEmailModal open={!!emailFor} onClose={() => setEmailFor(null)} context={emailFor ? { kind: "exception", id: emailFor.id } : undefined}
        defaultTo={emailFor ? (emailFor.eff === "requested" ? [emailFor.approver] : [emailFor.requester]) : undefined} />
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </div>
  );
}
