import { useState } from "react";
import { useSearchParams, useNavigate } from "react-router-dom";
import { PageHeader, Tabs, DataTable, Modal, Field, Toggle, FilterChip, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { personName } from "../../data/core";
import { eaLobs } from "../../data/easm";
import { integrationsSlice, vmPushSlice, logEa, lobName, SEVS, SEV_RANK, isOpen, type Integration, type EaTicket, type EaSev } from "../../data/easm";
import { isLive as consoleLive } from "../../live/writes";
import { EaFrame } from "./frame";
import { useEa } from "./store";
import { Sev, ESelect, CopyMenu, agoShort, dateTime, cap, openFinding, openEntity } from "./common";
import { createTickets, syncTickets, pushToVm } from "./actions";

type Tab = "connectors" | "tickets" | "vm";
const META: Record<Integration["id"], { name: string; brand?: string; icon?: string; what: string; fields: { k: "url" | "project" | "user" | "token" | string; label: string; hint?: string; secret?: boolean; extra?: boolean }[] }> = {
  jira: { name: "Jira", brand: "jira", what: "Open an issue per exposure, takeover or attack path; status syncs back.", fields: [{ k: "url", label: "Site URL" }, { k: "project", label: "Project key" }, { k: "user", label: "Account e-mail" }, { k: "token", label: "API token", secret: true }, { k: "issueType", label: "Issue type", extra: true }, { k: "priorityMap", label: "Severity → priority", extra: true, hint: "critical=Highest,high=High,…" }] },
  servicenow: { name: "ServiceNow", brand: "servicenow", what: "Raise incidents for the exposures you choose; state syncs back.", fields: [{ k: "url", label: "Instance URL" }, { k: "project", label: "Table", hint: "incident" }, { k: "user", label: "User" }, { k: "token", label: "Password or token", secret: true }, { k: "assignmentGroup", label: "Assignment group", extra: true }] },
  teams: { name: "Microsoft Teams", brand: "teams", what: "Post alerts to a channel through an incoming webhook.", fields: [{ k: "url", label: "Incoming webhook URL" }] },
  vm: { name: "Vulnerabilities module", icon: "bug", what: "Send confirmed exposures to the console's vulnerability module, linked to assets within the same line of business.", fields: [] },
  splunk: { name: "Splunk HEC", brand: "splunk", what: "Stream alerts, changes and exposures to the SIEM.", fields: [{ k: "url", label: "HEC URL" }, { k: "token", label: "HEC token", secret: true }, { k: "index", label: "Index", extra: true }, { k: "sourcetype", label: "Source type", extra: true }] },
  webhook: { name: "Generic webhook", icon: "link", what: "POST a JSON event for every alert to any endpoint.", fields: [{ k: "url", label: "Endpoint URL" }, { k: "token", label: "Shared secret (HMAC)", secret: true }] },
};

export function IntegrationsPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["connectors", "tickets", "vm"] as Tab[]).find((t) => t === sp.get("tab")) ?? "connectors") as Tab;
  const ea = useEa();
  const pushes = vmPushSlice.use();
  return (
    <EaFrame wide>
      <PageHeader title="Integrations" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Integrations" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "connectors" ? {} : { tab: t })} tabs={[
        { value: "connectors", label: "Connectors" },
        { value: "tickets", label: "Tickets", count: ea.tickets.filter((t) => t.status !== "Closed" && t.status !== "Resolved").length },
        { value: "vm", label: "Vulnerabilities module", count: pushes.length || undefined },
      ]} />
      {tab === "connectors" && <Connectors />}
      {tab === "tickets" && <Tickets />}
      {tab === "vm" && <VmPushes />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- connectors */
function Connectors() {
  const toast = useToast();
  const list = integrationsSlice.use();
  const ea = useEa();
  const [edit, setEdit] = useState<Integration | null>(null);
  const test = (i: Integration) => {
    const url = i.url.trim();
    let ok = i.enabled && (i.id === "vm" || /^https:\/\/[^\s/]+/.test(url));
    let detail = !i.enabled ? "Connector is switched off" : i.id === "vm" ? (consoleLive() ? "Console backend reachable — pushes upload a scan import" : "Demo mode — pushes write to the local vulnerability list") : !/^https:\/\//.test(url) ? "Use an https:// URL" : "";
    if (ok && !detail) {
      if (ea.mode === "remote") detail = "Saved — the EASM server uses its own copy of these credentials; test from the server's settings";
      else detail = i.id === "jira" ? `Authenticated as ${i.user || "the API account"} · project ${i.project || "?"} (demo)` : i.id === "servicenow" ? `Table API reachable · ${i.project || "incident"} (demo)` : `200 OK in ${200 + Math.round(Math.random() * 500)} ms (demo)`;
    }
    if (i.id === "splunk" && ok && !i.token && ea.mode === "demo") { ok = false; detail = "HEC token missing"; }
    integrationsSlice.set((l) => l.map((x) => (x.id === i.id ? { ...x, lastTest: { at: new Date().toISOString(), ok, detail } } : x)));
    toast(ok ? `${META[i.id].name}: ${detail}` : `${META[i.id].name}: ${detail}`, ok ? "check" : "alert");
  };
  return (
    <>
      {ea.mode === "remote" && <div className="callout info small"><Icon name="info" size={14} /> Ticketing and SIEM delivery run on the EASM server. Settings here describe the connection for the console; tickets you create are sent through the server's own configured Jira or ServiceNow.</div>}
      <div className="ea-integ">
        {list.map((i) => {
          const m = META[i.id];
          return (
            <section key={i.id} className="card ea-integ-card">
              <div className="card-body col" style={{ gap: 10 }}>
                <div className="row" style={{ gap: 10 }}>
                  <span className="ea-integ-logo">{m.brand ? <BrandIcon name={m.brand} size={22} /> : <Icon name={m.icon ?? "plug"} size={20} />}</span>
                  <div className="col grow minw0" style={{ gap: 2 }}><b>{m.name}</b><span className="xs muted ellipsis" title={i.url}>{i.id === "vm" ? `Default LOB ${lobName(i.extra?.lob)}` : i.url || "Not configured"}</span></div>
                  <Toggle on={i.enabled} label={`${m.name} enabled`} onChange={(v) => { integrationsSlice.set((l) => l.map((x) => (x.id === i.id ? { ...x, enabled: v } : x))); logEa(v ? "Enabled integration" : "Disabled integration", m.name); toast(`${m.name} ${v ? "on" : "off"}`, "check"); }} />
                </div>
                <div className="small" style={{ color: "var(--ink-2)" }}>{m.what}</div>
                <div className="row small" style={{ gap: 6 }}>
                  {i.lastTest ? <><span className={`ea-pill ${i.lastTest.ok ? "live" : "bad"}`}>{i.lastTest.ok ? "Working" : "Failing"}</span><span className="muted ellipsis" title={i.lastTest.detail}>{i.lastTest.detail} · {agoShort(i.lastTest.at)}</span></> : <span className="ea-pill">Not tested</span>}
                </div>
                <div className="row" style={{ gap: 6 }}>
                  <button className="btn sm" onClick={() => setEdit(i)}><Icon name="settings" size={13} />Configure</button>
                  <button className="btn sm" onClick={() => test(i)}><Icon name="play" size={13} />Test</button>
                </div>
              </div>
            </section>
          );
        })}
      </div>
      {edit && <ConnectorModal integ={edit} onClose={() => setEdit(null)} />}
    </>
  );
}
function ConnectorModal({ integ, onClose }: { integ: Integration; onClose: () => void }) {
  const toast = useToast();
  const m = META[integ.id];
  const [d, setD] = useState<Integration>({ ...integ, extra: { ...(integ.extra ?? {}) } });
  const get = (f: (typeof m.fields)[number]) => (f.extra ? d.extra?.[f.k] ?? "" : String((d as unknown as Record<string, unknown>)[f.k] ?? ""));
  const put = (f: (typeof m.fields)[number], v: string) => setD((x) => (f.extra ? { ...x, extra: { ...(x.extra ?? {}), [f.k]: v } } : { ...x, [f.k]: v }));
  const save = () => {
    if (d.url && !/^https:\/\/[^\s]+$/.test(d.url.trim())) return toast("Use an https:// URL", "alert");
    integrationsSlice.set((l) => l.map((x) => (x.id === d.id ? { ...d, url: d.url.trim() } : x)));
    logEa("Configured integration", m.name); toast(`${m.name} saved`, "check"); onClose();
  };
  return (
    <Modal open onClose={onClose} title={`Configure ${m.name}`} footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={save}>Save</button></>}>
      {integ.id === "vm" ? (
        <>
          <Field label="Default line of business" hint="Used when a pushed exposure's host has no LOB of its own"><ESelect value={d.extra?.lob ?? ""} onChange={(v) => setD((x) => ({ ...x, extra: { ...(x.extra ?? {}), lob: v } }))} options={eaLobs().map((l) => ({ value: l.id, label: l.name }))} /></Field>
          <Field label="Push exposures from severity"><ESelect value={d.extra?.minSeverity ?? "medium"} onChange={(v) => setD((x) => ({ ...x, extra: { ...(x.extra ?? {}), minSeverity: v } }))} options={SEVS.map((s) => ({ value: s, label: cap(s) }))} /></Field>
          <label className="row small" style={{ gap: 8 }}><input type="checkbox" className="checkbox" checked={d.extra?.auto === "validated"} onChange={(e) => setD((x) => ({ ...x, extra: { ...(x.extra ?? {}), auto: e.target.checked ? "validated" : "off" } }))} />Offer “Push validated” for every exposure that a re-test confirms</label>
          <div className="small muted">Assets are linked by IP address <b>within the same line of business only</b>. When an address matches several assets there, the vulnerability is created without an asset link so nobody fixes the wrong machine.</div>
        </>
      ) : m.fields.map((f) => (
        <Field key={f.k} label={f.label} hint={f.hint}>
          <input className="input" type={f.secret ? "password" : "text"} autoComplete="off" value={get(f)} onChange={(e) => put(f, e.target.value)} placeholder={f.secret && integ.token ? "•••••• (unchanged)" : ""} />
        </Field>
      ))}
      {m.fields.some((f) => f.secret) && <div className="xs faint">Secrets stay in this browser for the demo. Against a live EASM server they are stored server-side, never in the console.</div>}
    </Modal>
  );
}

/* ---------------------------------------------------------------- tickets */
function Tickets() {
  const ea = useEa();
  const toast = useToast();
  const nav = useNavigate();
  const [sys, setSys] = useState<string[]>([]);
  const [st, setSt] = useState<string[]>(["Open", "In Progress"]);
  const [busy, setBusy] = useState(false);
  const rows = ea.tickets.filter((t) => (!sys.length || sys.includes(t.system)) && (!st.length || st.includes(t.status)));
  const unticketed = ea.findings.filter((f) => isOpen(f) && f.kev && !f.ticketId && !ea.tickets.some((t) => t.refKind === "finding" && t.refId === f.id));
  const openRef = (t: EaTicket) => {
    if (t.refKind === "finding") return openFinding(t.refId);
    if (t.refKind === "host") return openEntity("ip", t.refId);
    if (t.refKind === "takeover") return nav("/easm/exposures?tab=takeover");
    return nav("/easm/redteam");
  };
  const cols: Column<EaTicket>[] = [
    { key: "k", header: "Ticket", sort: (t) => t.key, render: (t) => <span className="row" style={{ gap: 6 }}><BrandIcon name={t.system} size={14} /><span className="mono small strong">{t.key}</span></span>, width: 150 },
    { key: "t", header: "Title", sort: (t) => t.title, render: (t) => <span className="col" style={{ gap: 0 }}><span className="small ellipsis" title={t.title}>{t.title}</span><span className="xs muted">{cap(t.refKind)}{t.auto ? " · opened by an alert rule" : ""}</span></span>, width: 380 },
    { key: "s", header: "Severity", sort: (t) => SEV_RANK[t.severity], render: (t) => <Sev s={t.severity} /> },
    { key: "st", header: "Status", sort: (t) => t.status, render: (t) => <span className={`ea-pill ${t.status === "Open" ? "demo" : t.status === "In Progress" ? "info" : "live"}`}>{t.status}</span> },
    { key: "a", header: "Assignee", sort: (t) => t.assignee ?? "", render: (t) => <span className="small">{t.assignee ? personName(t.assignee) : <span className="faint">—</span>}</span> },
    { key: "c", header: "Created", sort: (t) => t.createdAt, render: (t) => <span className="small muted">{agoShort(t.createdAt)}</span> },
    { key: "y", header: "Synced", sort: (t) => t.syncedAt, render: (t) => <span className="small muted" title={dateTime(t.syncedAt)}>{agoShort(t.syncedAt)}</span> },
  ];
  const sync = async () => { setBusy(true); const r = await syncTickets(); setBusy(false); toast(r.message, r.ok ? "check" : "alert"); };
  return (
    <>
      {unticketed.length > 0 && <div className="callout warn"><Icon name="alert" size={18} style={{ marginTop: 2 }} /><div className="small grow" style={{ color: "var(--ink-2)" }}><b>{unticketed.length} KEV exposure{unticketed.length === 1 ? " has" : "s have"} no ticket.</b> Known-exploited exposures should always have an owner tracking the fix.</div>
        <button className="btn sm" onClick={async () => { const r = await createTickets(unticketed.map((f) => ({ refKind: "finding", refId: f.id, title: f.name, severity: f.severity, owner: f.owner })), "jira"); toast(r.message, r.ok ? "check" : "alert"); }}><Icon name="ticket" size={13} />Open {unticketed.length} in Jira</button></div>}
      <DataTable rows={rows} columns={cols} rowKey={(t) => t.id} onRowClick={openRef} initialSort={{ key: "c", dir: "desc" }} pageSize={30}
        toolbar={<div className="ea-toolbar">
          <FilterChip label="System" options={[{ value: "jira", label: "Jira" }, { value: "servicenow", label: "ServiceNow" }]} selected={sys} onChange={setSys} />
          <FilterChip label="Status" options={(["Open", "In Progress", "Resolved", "Closed"] as const).map((s) => ({ value: s, label: s, count: ea.tickets.filter((t) => t.status === s).length }))} selected={st} onChange={setSt} />
          <span className="spacer" />
          <CopyMenu what="tickets" rows={() => rows.map((t) => ({ key: t.key, system: t.system, title: t.title, severity: t.severity, status: t.status, ref: `${t.refKind}:${t.refId}`, assignee: t.assignee ?? "", created: t.createdAt, synced: t.syncedAt, url: t.url }))} />
          <button className="btn sm" disabled={busy} onClick={() => void sync()}><Icon name="refresh" size={13} />{busy ? "Syncing…" : "Sync status"}</button>
        </div>}
        empty={<div className="ea-empty-sm">{ea.tickets.length ? "No ticket in these states." : "No tickets yet. Create them from Exposures, an attack path or an asset."}</div>} />
    </>
  );
}

/* ---------------------------------------------------------------- vulnerabilities module */
function VmPushes() {
  const ea = useEa();
  const toast = useToast();
  const nav = useNavigate();
  const pushes = vmPushSlice.use();
  const cfg = integrationsSlice.use().find((i) => i.id === "vm");
  const minSev = (cfg?.extra?.minSeverity ?? "medium") as EaSev;
  const ready = ea.findings.filter((f) => isOpen(f) && !f.pushedAt && SEV_RANK[f.severity] >= SEV_RANK[minSev] && (f.validation === "validated" || f.kev));
  const [confirm, setConfirm] = useState(false);
  const cols: Column<(typeof pushes)[number]>[] = [
    { key: "at", header: "When", sort: (p) => p.at, render: (p) => <span className="small">{dateTime(p.at)}</span> },
    { key: "n", header: "Exposures", align: "right", sort: (p) => p.findingIds.length, render: (p) => <span className="mono small">{p.findingIds.length}</span> },
    { key: "c", header: "Created", align: "right", sort: (p) => p.created, render: (p) => <span className="mono small">{p.created}</span> },
    { key: "u", header: "Merged", align: "right", sort: (p) => p.updated, render: (p) => <span className="mono small">{p.updated}</span> },
    { key: "m", header: "Mode", render: (p) => <span className={`ea-pill ${p.mode === "live" ? "live" : "demo"}`}>{p.mode === "live" ? "Live import" : "Demo"}</span> },
    { key: "d", header: "Detail", render: (p) => <span className="small muted ellipsis" title={p.detail}>{p.detail}</span>, width: 380 },
    { key: "by", header: "By", render: (p) => <span className="small">{personName(p.by)}</span> },
  ];
  return (
    <>
      <div className="card"><div className="card-body row wrap" style={{ gap: 16 }}>
        <span className="ea-integ-logo"><Icon name="bug" size={20} /></span>
        <div className="col grow minw0" style={{ gap: 4 }}>
          <b>{ready.length} exposure{ready.length === 1 ? "" : "s"} ready to hand over</b>
          <span className="small muted">Open, {minSev} or worse, validated or KEV-listed, and not pushed before. {consoleLive() ? "They are uploaded to the console backend as a scan import." : "Demo mode: they are added to the local vulnerability list, tagged easm."}</span>
        </div>
        <button className="btn" onClick={() => nav("/vulnerabilities")}><Icon name="external" size={13} />Open Vulnerabilities</button>
        <button className="btn primary" disabled={!ready.length || !cfg?.enabled} onClick={() => setConfirm(true)} title={cfg?.enabled ? "" : "Turn the connector on first"}><Icon name="upload" size={14} />Push {ready.length || ""}</button>
      </div></div>
      <DataTable rows={pushes} columns={cols} rowKey={(p) => p.id} initialSort={{ key: "at", dir: "desc" }} empty={<div className="ea-empty-sm">Nothing pushed yet. Push from here, or select exposures and choose Push to Vulnerabilities.</div>} />
      <Modal open={confirm} onClose={() => setConfirm(false)} title="Push to the vulnerability module" size="small"
        footer={<><div className="spacer" /><button className="btn" onClick={() => setConfirm(false)}>Cancel</button><button className="btn primary" onClick={async () => { setConfirm(false); const r = await pushToVm(ready, ea.hostById, ea.lobOf); toast(r.message, r.ok ? "check" : "alert"); }}>Push {ready.length}</button></>}>
        <div className="small">{ready.length} exposure(s) become vulnerabilities, merged by CVE within each line of business. Assets are linked by address inside the same LOB only; addresses that match more than one asset stay unlinked.</div>
      </Modal>
    </>
  );
}
