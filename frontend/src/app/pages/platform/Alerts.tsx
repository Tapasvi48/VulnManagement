import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  PageHeader, Kpi, SeverityBadge, DataTable, SearchInput, FilterChip, Seg, Drawer, Badge, Tag, EmptyState, ConfirmDialog,
  useToast, copyText, toCsv, type Column,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { ago, fmtDate, personName, useAssetMap, useScoredVulns, riskPct, currentUser } from "../../data/core";
import { alertsSlice, alertRulesSlice, addAlertEvent, evaluateRule, ALERT_SEVERITIES, type Alert } from "../../data/platform";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { SendEmailModal } from "../../components/SendEmailModal";
import { BrandIcon } from "../../ui/brands";
import { DropButton, QueryText, RiskPill, RowMenu, SEV_COLOR } from "./common";

type View = "open" | "snoozed" | "acknowledged" | "dismissed" | "all";
const SEV_RANK: Record<string, number> = { Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1 };

const isSnoozed = (a: Alert) => a.status === "open" && !!a.snoozedUntil && new Date(a.snoozedUntil).getTime() > Date.now();
function viewOf(a: Alert): Exclude<View, "all"> { return isSnoozed(a) ? "snoozed" : a.status; }

export function setAlertStatus(ids: string[], status: Alert["status"], text: string) {
  const now = new Date().toISOString();
  alertsSlice.set((l) => l.map((a) => ids.includes(a.id) ? {
    ...a, status, snoozedUntil: status === "open" ? a.snoozedUntil : undefined,
    acknowledgedBy: status === "acknowledged" ? currentUser() : a.acknowledgedBy,
    events: [...a.events, { id: `ev-${now}-${a.id}`, at: now, actor: currentUser(), text }],
  } : a));
}
export function snoozeAlert(id: string, days: number) {
  const until = new Date(Date.now() + days * 86400000).toISOString();
  alertsSlice.set((l) => l.map((a) => (a.id === id ? { ...a, status: "open", snoozedUntil: until } : a)));
  addAlertEvent(id, `snoozed for ${days === 1 ? "1 day" : `${days} days`}`);
}

export function AlertsPage() {
  const alerts = alertsSlice.use();
  const rules = alertRulesSlice.use();
  const toast = useToast();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const [view, setView] = useState<View>("open");
  const [q, setQ] = useState("");
  const [sev, setSev] = useState<string[]>([]);
  const [ruleF, setRuleF] = useState<string[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const openId = params.get("id");
  const current = alerts.find((a) => a.id === openId);

  const counts = useMemo(() => {
    const c = { open: 0, snoozed: 0, acknowledged: 0, dismissed: 0, all: alerts.length };
    alerts.forEach((a) => { c[viewOf(a)]++; });
    return c;
  }, [alerts]);
  const ruleName = (id: string) => rules.find((r) => r.id === id)?.name ?? "Deleted rule";
  const scored = useScoredVulns();
  /** Highest open-vulnerability risk behind each alert (its own vulnerabilities, else those on its assets). */
  const maxRisk = useMemo(() => {
    const byId = new Map(scored.map((v) => [v.id, v]));
    const open = scored.filter((v) => v.status !== "resolved");
    const m = new Map<string, number>();
    alerts.forEach((a) => {
      let r = 0;
      if (a.vulnIds.length) a.vulnIds.forEach((id) => { const v = byId.get(id); if (v && v.status !== "resolved") r = Math.max(r, v.score.risk); });
      else if (a.assetIds.length) { const set = new Set(a.assetIds); open.forEach((v) => { if (v.score.risk > r && v.assetIds.some((x) => set.has(x))) r = v.score.risk; }); }
      m.set(a.id, r);
    });
    return m;
  }, [alerts, scored]);

  const rows = useMemo(() => alerts.filter((a) =>
    (view === "all" || viewOf(a) === view) &&
    (!sev.length || sev.includes(a.severity)) &&
    (!ruleF.length || ruleF.includes(a.ruleId || "none")) &&
    (!q || `${a.id} ${a.title} ${ruleName(a.ruleId)}`.toLowerCase().includes(q.toLowerCase()))
  ), [alerts, view, sev, ruleF, q, rules]); // eslint-disable-line react-hooks/exhaustive-deps

  const critOpen = alerts.filter((a) => viewOf(a) === "open" && a.severity === "Critical").length;
  const entities = alerts.filter((a) => viewOf(a) === "open").reduce((s, a) => s + a.assetIds.length + a.vulnIds.length, 0);

  const open = (id: string | null) => setParams(id ? { id } : {}, { replace: true });

  const cols: Column<Alert>[] = [
    { key: "sev", header: "Severity", width: 120, sort: (a) => SEV_RANK[a.severity], render: (a) => <span className="row" style={{ gap: 10 }}><span className="pf-sev-strip" style={{ background: SEV_COLOR[a.severity], height: 22 }} /><SeverityBadge severity={a.severity} /></span> },
    { key: "title", header: "Alert", sort: (a) => a.title, render: (a) => (
      <div style={{ minWidth: 0, maxWidth: 380 }}>
        <div className="strong ellipsis" title={a.title}>{a.title}</div>
        <div className="xs faint mono">{a.id}</div>
      </div>
    ) },
    { key: "rule", header: "Rule", sort: (a) => ruleName(a.ruleId), render: (a) => a.ruleId ? <span className="muted ellipsis" style={{ display: "inline-block", maxWidth: 220 }}>{ruleName(a.ruleId)}</span> : <span className="faint">—</span> },
    { key: "matches", header: "Matched entities", align: "right", sort: (a) => a.assetIds.length + a.vulnIds.length, render: (a) => (
      <span className="row" style={{ gap: 6, justifyContent: "flex-end" }}>
        {a.assetIds.length > 0 && <Tag><Icon name="server" size={12} /> {a.assetIds.length}</Tag>}
        {a.vulnIds.length > 0 && <Tag><Icon name="bug" size={12} /> {a.vulnIds.length}</Tag>}
      </span>
    ) },
    { key: "risk", header: "Max risk", align: "right", sort: (a) => maxRisk.get(a.id) ?? 0, render: (a) => (maxRisk.get(a.id) ?? 0) > 0 ? <RiskPill risk={maxRisk.get(a.id)!} /> : <span className="faint">—</span> },
    { key: "ticket", header: "Ticket", render: (a) => a.ticketId ? <a className="link mono small" onClick={(e) => { e.stopPropagation(); nav(`/remediation/tickets/${a.ticketId}`); }}>{a.ticketId}</a> : <span className="faint">—</span> },
    { key: "first", header: "First seen", sort: (a) => a.firstSeen, render: (a) => <span className="muted" title={fmtDate(a.firstSeen)}>{ago(a.firstSeen)}</span> },
    { key: "last", header: "Last seen", sort: (a) => a.lastSeen, render: (a) => <span className="muted" title={fmtDate(a.lastSeen)}>{ago(a.lastSeen)}</span> },
    { key: "status", header: "Status", sort: (a) => viewOf(a), render: (a) => <StatusBadge a={a} /> },
    { key: "act", header: "", width: 44, render: (a) => (
      <RowMenu items={[
        { label: "Open details", icon: "eye", onClick: () => open(a.id) },
        { label: "Acknowledge", icon: "check", disabled: a.status === "acknowledged", onClick: () => { setAlertStatus([a.id], "acknowledged", "acknowledged the alert"); toast(`${a.id} acknowledged`); } },
        { label: "Snooze 1 day", icon: "clock", disabled: a.status === "dismissed", onClick: () => { snoozeAlert(a.id, 1); toast(`${a.id} snoozed for 1 day`); } },
        { label: "Snooze 1 week", icon: "clock", disabled: a.status === "dismissed", onClick: () => { snoozeAlert(a.id, 7); toast(`${a.id} snoozed for 1 week`); } },
        { label: a.status === "dismissed" ? "Reopen" : "Dismiss", icon: a.status === "dismissed" ? "refresh" : "x", onClick: () => {
          if (a.status === "dismissed") { setAlertStatus([a.id], "open", "reopened the alert"); toast(`${a.id} reopened`); }
          else { setAlertStatus([a.id], "dismissed", "dismissed the alert"); toast(`${a.id} dismissed`); }
        } },
      ]} />
    ) },
  ];

  return (
    <div className="page pf-page">
      <PageHeader title="Alerts" actions={<>
        <button className="btn" onClick={async () => {
          const ok = await copyText(toCsv(rows.map((a) => ({ id: a.id, title: a.title, severity: a.severity, status: viewOf(a), maxRisk: maxRisk.get(a.id) ? riskPct(maxRisk.get(a.id)!) : "", rule: ruleName(a.ruleId), assets: a.assetIds.length, vulnerabilities: a.vulnIds.length, firstSeen: a.firstSeen, lastSeen: a.lastSeen, ticket: a.ticketId ?? "" }))));
          toast(ok ? `Copied ${rows.length} alerts as CSV` : "Clipboard is not available here", ok ? "copy" : "info");
        }}><Icon name="copy" size={16} /> Copy as CSV</button>
        <button className="btn primary" onClick={() => nav("/alerts/rules")}><Icon name="sliders" size={16} /> Manage rules</button>
      </>} />

      <div className="grid g4">
        <Kpi value={counts.open} label="Open alerts" icon="bell" tone="info" onClick={() => setView("open")} />
        <Kpi value={critOpen} label="Critical and open" icon="triangle" tone="crit" onClick={() => { setView("open"); setSev(["Critical"]); }} />
        <Kpi value={entities.toLocaleString()} label="Entities in open alerts" icon="layers" tone="violet" />
        <Kpi value={`${rules.filter((r) => r.enabled).length} / ${rules.length}`} label="Rules enabled" icon="sliders" tone="accent" onClick={() => nav("/alerts/rules")} />
      </div>

      <div className="row wrap" style={{ gap: 10 }}>
        <Seg value={view} onChange={(v) => { setView(v); setSelected([]); }} options={[
          { value: "open", label: <>Open <span className="chip-count">{counts.open}</span></> },
          { value: "snoozed", label: <>Snoozed <span className="chip-count">{counts.snoozed}</span></> },
          { value: "acknowledged", label: <>Acknowledged <span className="chip-count">{counts.acknowledged}</span></> },
          { value: "dismissed", label: <>Dismissed <span className="chip-count">{counts.dismissed}</span></> },
          { value: "all", label: "All" },
        ]} />
        <div className="spacer" />
        <SearchInput value={q} onChange={setQ} placeholder="Search alerts" />
        <FilterChip label="Severity" options={ALERT_SEVERITIES.map((s) => ({ value: s, label: s, count: alerts.filter((a) => a.severity === s).length }))} selected={sev} onChange={setSev} />
        <FilterChip label="Rule" options={[...rules.map((r) => ({ value: r.id, label: r.name })), { value: "none", label: "Deleted rules" }]} selected={ruleF} onChange={setRuleF} />
      </div>

      {selected.length > 0 && (
        <div className="bulkbar">
          <span className="strong">{selected.length} selected</span>
          <div className="spacer" />
          <button className="btn sm" onClick={() => { setAlertStatus(selected, "acknowledged", "acknowledged the alert"); toast(`${selected.length} alerts acknowledged`); setSelected([]); }}><Icon name="check" size={14} /> Acknowledge</button>
          <button className="btn sm" onClick={() => { setAlertStatus(selected, "dismissed", "dismissed the alert"); toast(`${selected.length} alerts dismissed`); setSelected([]); }}><Icon name="x" size={14} /> Dismiss</button>
          <button className="btn sm" onClick={() => setSelected([])}>Clear</button>
        </div>
      )}

      <DataTable rows={rows} columns={cols} rowKey={(a) => a.id} onRowClick={(a) => open(a.id)} selectable selected={selected} onSelectedChange={setSelected}
        initialSort={{ key: "last", dir: "desc" }}
        empty={<EmptyState icon="bell" title={view === "open" ? "No open alerts" : "No alerts here"} body={view === "open" ? "Rules are quiet right now. Create a rule or run one from the rules page to check again." : "Try another status or clear the filters."} action={<button className="btn" onClick={() => nav("/alerts/rules")}>Go to rules</button>} />} />

      {current && <AlertDrawer alert={current} onClose={() => open(null)} />}
    </div>
  );
}

function StatusBadge({ a }: { a: Alert }) {
  const v = viewOf(a);
  if (v === "snoozed") return <Badge tone="violet">Snoozed · {ago(a.snoozedUntil).replace("in ", "")}</Badge>;
  return <Badge tone={v === "open" ? "high" : v === "acknowledged" ? "info" : "neutral"}>{v === "open" ? "Open" : v === "acknowledged" ? "Acknowledged" : "Dismissed"}</Badge>;
}

function AlertDrawer({ alert: a, onClose }: { alert: Alert; onClose: () => void }) {
  const rules = alertRulesSlice.use();
  const rule = rules.find((r) => r.id === a.ruleId);
  const assetMap = useAssetMap();
  const vulns = useScoredVulns();
  const nav = useNavigate();
  const toast = useToast();
  const [ticketOpen, setTicketOpen] = useState(false);
  const [confirmDismiss, setConfirmDismiss] = useState(false);
  const [emailOpen, setEmailOpen] = useState(false);
  const [showAll, setShowAll] = useState<{ assets: boolean; vulns: boolean }>({ assets: false, vulns: false });
  const assets = a.assetIds.map((id) => assetMap.get(id)).filter(Boolean) as NonNullable<ReturnType<typeof assetMap.get>>[];
  const vl = (a.vulnIds.map((id) => vulns.find((v) => v.id === id)).filter(Boolean) as typeof vulns).sort((x, y) => y.score.risk - x.score.risk);
  const v = viewOf(a);

  return (
    <Drawer open onClose={onClose} wide title={<span className="row" style={{ gap: 10, minWidth: 0 }}><SeverityBadge severity={a.severity} /><span className="ellipsis" title={a.title}>{a.title}</span></span>}
      sub={<span className="row" style={{ gap: 8 }}><span className="mono">{a.id}</span>·<StatusBadge a={a} />{a.acknowledgedBy && a.status === "acknowledged" && <span>by {personName(a.acknowledgedBy)}</span>}</span>}>
      <div className="row wrap" style={{ gap: 8 }}>
        {a.status !== "acknowledged" && <button className="btn primary" onClick={() => { setAlertStatus([a.id], "acknowledged", "acknowledged the alert"); toast(`${a.id} acknowledged`); }}><Icon name="check" size={16} /> Acknowledge</button>}
        <DropButton label="Snooze" icon="clock" items={[
          { label: "For 1 day", onClick: () => { snoozeAlert(a.id, 1); toast("Snoozed for 1 day"); } },
          { label: "For 3 days", onClick: () => { snoozeAlert(a.id, 3); toast("Snoozed for 3 days"); } },
          { label: "For 1 week", onClick: () => { snoozeAlert(a.id, 7); toast("Snoozed for 1 week"); } },
          ...(v === "snoozed" ? [{ sep: true, label: "", onClick: () => {} }, { label: "Unsnooze", onClick: () => { alertsSlice.set((l) => l.map((x) => x.id === a.id ? { ...x, snoozedUntil: undefined } : x)); addAlertEvent(a.id, "removed the snooze"); toast("Snooze removed"); } }] : []),
        ]} />
        {a.ticketId
          ? <button className="btn" onClick={() => nav(`/remediation/tickets/${a.ticketId}`)}><Icon name="ticket" size={16} /> Open {a.ticketId}</button>
          : <button className="btn" onClick={() => setTicketOpen(true)} disabled={!a.assetIds.length && !a.vulnIds.length}><Icon name="ticket" size={16} /> Create ticket</button>}
        {rule && <button className="btn" onClick={() => {
          const r = evaluateRule(rule.id);
          toast(r.ok ? `Re-evaluated: ${r.count} matches` : `Could not run: ${r.error}`, r.ok ? "refresh" : "info");
        }}><Icon name="refresh" size={16} /> Re-run rule</button>}
        <button className="btn" onClick={() => setEmailOpen(true)}><Icon name="mail" size={16} /> Send email</button>
        <div className="spacer" />
        {a.status === "dismissed"
          ? <button className="btn" onClick={() => { setAlertStatus([a.id], "open", "reopened the alert"); toast(`${a.id} reopened`); }}><Icon name="refresh" size={16} /> Reopen</button>
          : <button className="btn danger" onClick={() => setConfirmDismiss(true)}><Icon name="x" size={16} /> Dismiss</button>}
      </div>

      <dl className="kv">
        <dt>Rule</dt><dd>{rule ? <a className="link" onClick={() => nav(`/alerts/rules?id=${rule.id}`)}>{rule.name}</a> : <span className="muted">Rule deleted</span>}</dd>
        <dt>First seen</dt><dd>{fmtDate(a.firstSeen)} <span className="muted">({ago(a.firstSeen)})</span></dd>
        <dt>Last seen</dt><dd>{fmtDate(a.lastSeen)} <span className="muted">({ago(a.lastSeen)})</span></dd>
        {a.snoozedUntil && v === "snoozed" && <><dt>Snoozed until</dt><dd>{fmtDate(a.snoozedUntil)}</dd></>}
        {rule && <><dt>Notifies</dt><dd className="row wrap" style={{ gap: 6 }}>{rule.actions.emails.map((e) => <Tag key={e}><Icon name="mail" size={12} /> {e}</Tag>)}{rule.actions.slackChannel && <Tag><BrandIcon name="Slack" size={12} /> {rule.actions.slackChannel}</Tag>}{!rule.actions.emails.length && !rule.actions.slackChannel && <span className="muted">Nobody</span>}</dd></>}
      </dl>
      {rule && <div className="col" style={{ gap: 6 }}><div className="section-label">Query</div><QueryText q={rule.query} /></div>}

      <div className="col" style={{ gap: 8 }}>
        <div className="row"><div className="section-label grow">Matched assets ({assets.length})</div>{assets.length > 0 && <button className="btn sm ghost" onClick={() => nav(`/assets?id=${assets[0].id}`)}>Open first in Assets</button>}</div>
        {assets.length === 0 && <div className="muted small">No assets matched.</div>}
        <div className="grid g2" style={{ gap: 8 }}>
          {(showAll.assets ? assets : assets.slice(0, 12)).map((x) => (
            <div key={x.id} className="pf-entity" onClick={() => nav(`/assets?id=${x.id}`)}>
              <Icon name={x.class === "UnifiedIdentity" ? (x.nhi ? "bot" : "user") : x.kind === "workstation" ? "laptop" : "server"} size={16} />
              <div className="grow" style={{ minWidth: 0 }}>
                <div className="strong ellipsis small">{x.displayName}</div>
                <div className="xs muted ellipsis">{x.lob} · {x.class === "UnifiedIdentity" ? (x.nhiType ?? "user") : x.ip}{x.public ? " · internet-facing" : ""}</div>
              </div>
              <Icon name="chevronRight" size={14} style={{ color: "var(--ink-4)" }} />
            </div>
          ))}
        </div>
        {assets.length > 12 && <button className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => setShowAll((s) => ({ ...s, assets: !s.assets }))}>{showAll.assets ? "Show fewer" : `Show all ${assets.length}`}</button>}
      </div>

      {vl.length > 0 && (
        <div className="col" style={{ gap: 8 }}>
          <div className="section-label">Matched vulnerabilities ({vl.length})</div>
          <div className="card flat tbl-wrap" style={{ overflowX: "auto" }}>
            <table className="tbl">
              <thead><tr><th>Vulnerability</th><th>Severity</th><th>Risk</th><th>KEV</th><th style={{ textAlign: "right" }}>Assets</th></tr></thead>
              <tbody>
                {(showAll.vulns ? vl : vl.slice(0, 10)).map((x) => (
                  <tr key={x.id} className="clickable" onClick={() => nav(`/vulnerabilities/${x.id}`)}>
                    <td style={{ maxWidth: 380 }}><div className="strong mono small">{x.cve}</div><div className="xs muted ellipsis" title={x.title}>{x.title}</div></td>
                    <td><SeverityBadge severity={x.severity} /></td>
                    <td><RiskPill risk={x.score.risk} /></td>
                    <td>{x.kev ? <Badge tone="crit">KEV</Badge> : <span className="faint">—</span>}</td>
                    <td className="num" style={{ textAlign: "right" }}>{x.assetIds.length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {vl.length > 10 && <button className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => setShowAll((s) => ({ ...s, vulns: !s.vulns }))}>{showAll.vulns ? "Show fewer" : `Show all ${vl.length}`}</button>}
        </div>
      )}

      <div className="col" style={{ gap: 8 }}>
        <div className="section-label">Activity</div>
        {[...a.events].reverse().map((e) => (
          <div key={e.id} className="row" style={{ alignItems: "flex-start", gap: 10 }}>
            <span className="status-dot" style={{ background: e.actor === "system" ? "var(--ink-4)" : "var(--accent)", marginTop: 7 }} />
            <div className="grow small" style={{ minWidth: 0, overflowWrap: "anywhere" }}><span className="strong">{e.actor === "system" ? "System" : personName(e.actor)}</span> {e.text}</div>
            <span className="xs faint" style={{ whiteSpace: "nowrap" }}>{ago(e.at)}</span>
          </div>
        ))}
      </div>

      <CreateTicketModal open={ticketOpen} onClose={() => setTicketOpen(false)} vulnIds={a.vulnIds} assetIds={a.assetIds} defaultTitle={`[${a.id}] ${a.title}`}
        onCreated={(t) => {
          alertsSlice.set((l) => l.map((x) => x.id === a.id ? { ...x, ticketId: t.id, status: x.status === "open" ? "acknowledged" : x.status, acknowledgedBy: x.acknowledgedBy ?? currentUser() } : x));
          addAlertEvent(a.id, `created ticket ${t.id}`);
          toast(`Ticket ${t.id} created`, "ticket");
        }} />
      <SendEmailModal open={emailOpen} onClose={() => setEmailOpen(false)} context={{ kind: "alert", id: a.id }} defaultTo={rule?.actions.emails ?? []} />
      <ConfirmDialog open={confirmDismiss} onClose={() => setConfirmDismiss(false)} title="Dismiss this alert?" confirmLabel="Dismiss" danger
        body={<>The alert moves to Dismissed. If the rule matches again on a later run, a new alert is raised.</>}
        onConfirm={() => { setAlertStatus([a.id], "dismissed", "dismissed the alert"); toast(`${a.id} dismissed`); }} />
    </Drawer>
  );
}
