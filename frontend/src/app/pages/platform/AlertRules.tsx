import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  PageHeader, Card, SeverityBadge, DataTable, SearchInput, Toggle, Modal, Field, Select, Seg, Tag, Badge, ConfirmDialog, EmptyState,
  useToast, type Column,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { ago, fmtDate, personName, workflowsSlice, currentUser } from "../../data/core";
import { isLiveMode, uid } from "../../data/store";
import {
  alertRulesSlice, alertsSlice, evaluateRule, focusConfigSlice, integrationsSlice, runQuery, currentCtx, useQueryCtx, cachedQuery, RULE_TEMPLATES, ALERT_SEVERITIES,
  type AlertRule, type AlertSeverity, type Schedule, type RuleTemplate,
} from "../../data/platform";
import { completeStep } from "../../shell/onboarding";
import { QueryText, RowMenu, Spark } from "./common";

const TONE: Record<string, string> = { Exposure: "crit", Endpoint: "high", Identity: "violet", Vulnerability: "info", Remediation: "accent", "AI ASM": "pink" };

export function AlertRulesPage() {
  const rules = alertRulesSlice.use();
  const alerts = alertsSlice.use();
  const toast = useToast();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const [modal, setModal] = useState<{ rule?: AlertRule; template?: RuleTemplate } | null>(null);
  const [del, setDel] = useState<AlertRule | null>(null);
  const [running, setRunning] = useState<string[]>([]);
  const editId = params.get("id");
  const editing = editId ? rules.find((r) => r.id === editId) : undefined;
  const modalState = modal ?? (editing ? { rule: editing } : null);
  const closeModal = () => { setModal(null); if (editId) setParams({}, { replace: true }); };

  const rows = useMemo(() => rules.filter((r) => !q || `${r.name} ${r.description} ${r.query}`.toLowerCase().includes(q.toLowerCase())), [rules, q]);

  const run = (ids: string[]) => {
    setRunning(ids);
    setTimeout(() => {
      let total = 0, fired = 0, tickets = 0;
      const errs: string[] = [];
      ids.forEach((id) => {
        const r = evaluateRule(id);
        if (!r.ok) errs.push(r.error ?? "error");
        total += r.count;
        if (r.isNew) fired++;
        if (r.ticketId) tickets++;
      });
      setRunning([]);
      if (errs.length) toast(`Could not run: ${errs[0]}`, "info");
      else toast(ids.length === 1 ? `${total} matches${fired ? " · new alert raised" : ""}${tickets ? " · ticket created" : ""}` : `Ran ${ids.length} rules: ${total} matches, ${fired} new alerts`, "refresh");
    }, 650);
  };

  const cols: Column<AlertRule>[] = [
    { key: "on", header: "Enabled", width: 80, render: (r) => <span onClick={(e) => e.stopPropagation()}><Toggle on={r.enabled} label={`Enable ${r.name}`} onChange={(v) => { alertRulesSlice.set((l) => l.map((x) => x.id === r.id ? { ...x, enabled: v } : x)); toast(v ? `${r.name} enabled` : `${r.name} paused`); }} /></span> },
    { key: "name", header: "Rule", sort: (r) => r.name, render: (r) => (
      <div style={{ minWidth: 0, maxWidth: 420 }}>
        <div className="strong ellipsis">{r.name}</div>
        <div className="xs muted ellipsis">{r.description || r.query}</div>
      </div>
    ) },
    { key: "sev", header: "Severity", sort: (r) => ALERT_SEVERITIES.indexOf(r.severity) * -1, render: (r) => <SeverityBadge severity={r.severity} /> },
    { key: "sched", header: "Schedule", sort: (r) => r.schedule, render: (r) => <span className="muted" style={{ textTransform: "capitalize" }}>{r.schedule}</span> },
    { key: "last", header: "Last evaluated", sort: (r) => r.lastEvaluated ?? "", render: (r) => <span className="muted" title={fmtDate(r.lastEvaluated)}>{r.lastEvaluated ? ago(r.lastEvaluated) : "Never"}</span> },
    { key: "count", header: "Matches", align: "right", sort: (r) => r.matchCount, render: (r) => (
      <span className="row" style={{ gap: 10, justifyContent: "flex-end" }}>
        <Spark values={r.history.slice(-14).map((h) => h.count)} color={r.enabled ? "var(--ink-3)" : "var(--line-2)"} />
        <span className="num strong" style={{ minWidth: 32, textAlign: "right" }}>{r.matchCount}</span>
      </span>
    ) },
    { key: "actions", header: "Actions", render: (r) => (
      <span className="row" style={{ gap: 4 }}>
        {r.actions.emails.length > 0 && <Tag><Icon name="mail" size={12} /> {r.actions.emails.length}</Tag>}
        {r.actions.slackChannel && <Tag><BrandIcon name="Slack" size={12} /> Slack</Tag>}
        {r.actions.teams && <Tag><BrandIcon name="Microsoft Teams" size={12} /> Teams</Tag>}
        {r.actions.ticketWorkflowId && <Tag><Icon name="ticket" size={12} /> Ticket</Tag>}
      </span>
    ) },
    { key: "run", header: "", width: 120, render: (r) => (
      <span className="row" style={{ gap: 4 }} onClick={(e) => e.stopPropagation()}>
        <button className="btn sm" disabled={running.includes(r.id)} onClick={() => run([r.id])}>
          {running.includes(r.id) ? <span className="pf-spin" style={{ width: 12, height: 12 }} /> : <Icon name="play" size={12} />} Run now
        </button>
        <RowMenu items={[
          { label: "Edit", icon: "pencil", onClick: () => setModal({ rule: r }) },
          { label: "Duplicate", icon: "copy", onClick: () => { const c = { ...r, id: uid("rule"), name: `${r.name} (copy)`, createdAt: new Date().toISOString(), createdBy: currentUser(), enabled: false, history: [] }; alertRulesSlice.set((l) => [c, ...l]); toast("Rule duplicated (paused)"); } },
          { label: `View alerts (${alerts.filter((a) => a.ruleId === r.id).length})`, icon: "bell", onClick: () => { const a = alerts.find((x) => x.ruleId === r.id); nav(a ? `/alerts?id=${a.id}` : "/alerts"); } },
          { sep: true, label: "" },
          { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(r) },
        ]} />
      </span>
    ) },
  ];

  return (
    <div className="page pf-page">
      <PageHeader title="Rules" crumbs={[{ label: "Alerts", to: "/alerts" }]} actions={<>
        <button className="btn" disabled={running.length > 0} onClick={() => run(rules.filter((r) => r.enabled).map((r) => r.id))}><Icon name="refresh" size={16} /> Run all enabled</button>
        <button className="btn primary" onClick={() => setModal({})}><Icon name="plus" size={16} /> New rule</button>
      </>} />

      <Card title="Start from a template" sub="Rules evaluate a query against your assets, vulnerabilities and cases on a schedule, and raise an alert when anything matches."
        actions={<span className="muted small">{RULE_TEMPLATES.length} templates</span>}>
        <div className="grid g4" style={{ gap: 12 }}>
          {RULE_TEMPLATES.map((t) => {
            const used = rules.some((r) => r.templateId === t.id);
            return (
              <div key={t.id} className="card flat hover pf-tpl" onClick={() => setModal({ template: t })} role="button" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && setModal({ template: t })}>
                <div className={`ico tone-${TONE[t.category] ?? "neutral"}`}><Icon name={t.icon} size={18} /></div>
                <div className="grow" style={{ minWidth: 0 }}>
                  <div className="strong small" style={{ lineHeight: 1.35, overflowWrap: "anywhere" }}>{t.name}</div>
                  <div className="xs muted" style={{ marginTop: 4 }}>{t.description}</div>
                  <div className="row wrap" style={{ gap: 6, marginTop: 8 }}><SeverityBadge severity={t.severity} /><TemplateCount q={t.query} />{used && <Badge tone="accent">In use</Badge>}</div>
                </div>
              </div>
            );
          })}
        </div>
      </Card>

      <div className="row">
        <h3 className="grow" style={{ fontSize: 15 }}>Your rules <span className="muted" style={{ fontWeight: 400 }}>· {rules.filter((r) => r.enabled).length} enabled</span></h3>
        <SearchInput value={q} onChange={setQ} placeholder="Search rules" />
      </div>
      <DataTable rows={rows} columns={cols} rowKey={(r) => r.id} onRowClick={(r) => setModal({ rule: r })} initialSort={{ key: "count", dir: "desc" }}
        empty={<EmptyState icon="sliders" title="No rules yet" body="Pick a template above or write your own query." action={<button className="btn primary" onClick={() => setModal({})}>New rule</button>} />} />

      {modalState && <RuleModal key={modalState.rule?.id ?? modalState.template?.id ?? "new"} rule={modalState.rule} template={modalState.template} onClose={closeModal} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} title="Delete this rule?" danger confirmLabel="Delete rule"
        body={<>“{del?.name}” stops evaluating. Alerts it already raised stay in the alert list.</>}
        onConfirm={() => { if (!del) return; alertRulesSlice.set((l) => l.filter((x) => x.id !== del.id)); toast("Rule deleted", "trash"); }} />
    </div>
  );
}

function TemplateCount({ q }: { q: string }) {
  const ctx = useQueryCtx();
  const r = cachedQuery(q, ctx);
  return r.ok ? <span className="xs muted">{r.count} match{r.count === 1 ? "" : "es"} now</span> : null;
}

function RuleModal({ rule, template, onClose }: { rule?: AlertRule; template?: RuleTemplate; onClose: () => void }) {
  const toast = useToast();
  const nav = useNavigate();
  const workflows = workflowsSlice.use();
  const [name, setName] = useState(rule?.name ?? template?.name ?? "");
  const [desc, setDesc] = useState(rule?.description ?? template?.description ?? "");
  const [query, setQuery] = useState(rule?.query ?? template?.query ?? "FIND UnifiedDevice WITH ");
  const [severity, setSeverity] = useState<AlertSeverity>(rule?.severity ?? template?.severity ?? "High");
  const [schedule, setSchedule] = useState<Schedule>(rule?.schedule ?? template?.schedule ?? "daily");
  const [emails, setEmails] = useState<string[]>(rule?.actions.emails ?? [currentUser()]);
  const [emailDraft, setEmailDraft] = useState("");
  const [slack, setSlack] = useState(rule?.actions.slackChannel ?? "");
  const [wf, setWf] = useState(rule?.actions.ticketWorkflowId ?? "");
  const [teams, setTeams] = useState(!!rule?.actions.teams);
  const teamsCfg = focusConfigSlice.use().teams;
  const teamsReady = !!integrationsSlice.use().find((s) => s.id === "teams")?.connected && teamsCfg.url.configured;
  const [test, setTest] = useState<ReturnType<typeof runQuery> | null>(null);
  const [tplId, setTplId] = useState(rule?.templateId ?? template?.id ?? "");
  const emailOk = (e: string) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

  const applyTemplate = (id: string) => {
    setTplId(id);
    const t = RULE_TEMPLATES.find((x) => x.id === id);
    if (!t) return;
    setName(t.name); setDesc(t.description); setQuery(t.query); setSeverity(t.severity); setSchedule(t.schedule); setTest(null);
  };
  const addEmail = () => {
    const parts = emailDraft.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
    const bad = parts.filter((p) => !emailOk(p));
    if (bad.length) { toast(`Not an email address: ${bad[0]}`, "info"); return; }
    setEmails([...new Set([...emails, ...parts])]); setEmailDraft("");
  };
  const parsed = runQuery(query, currentCtx());
  const save = () => {
    if (!name.trim()) { toast("Give the rule a name", "info"); return; }
    if (!parsed.ok) { toast(`Fix the query first: ${parsed.error}`, "info"); return; }
    const pendingEmails = emailDraft.trim() && emailOk(emailDraft.trim()) ? [...emails, emailDraft.trim()] : emails;
    const actions = { emails: pendingEmails, slackChannel: slack.trim() ? (slack.trim().startsWith("#") ? slack.trim() : `#${slack.trim()}`) : undefined, ticketWorkflowId: wf || undefined, teams: teams || undefined };
    const templateId = RULE_TEMPLATES.find((t) => t.id === tplId && t.query === query) ? tplId : undefined;
    if (rule) {
      alertRulesSlice.set((l) => l.map((x) => x.id === rule.id ? { ...x, name: name.trim(), description: desc.trim(), query, severity, schedule, actions, templateId } : x));
      toast("Rule saved");
    } else {
      const id = uid("rule");
      const r: AlertRule = { id, name: name.trim(), description: desc.trim(), query, severity, schedule, enabled: true, templateId, matchCount: 0, actions, createdAt: new Date().toISOString(), createdBy: currentUser(), history: [] };
      alertRulesSlice.set((l) => [r, ...l]);
      const res = evaluateRule(id);
      completeStep("alert");
      toast(`Rule created · ${res.count} matches on the first run`);
    }
    onClose();
  };

  return (
    <Modal open onClose={onClose} size="wide" title={rule ? "Edit rule" : "New alert rule"}
      footer={<>
        {rule && <span className="xs muted">Created by {personName(rule.createdBy)} · {fmtDate(rule.createdAt)}</span>}
        <div className="spacer" />
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save}>{rule ? "Save rule" : "Create rule"}</button>
      </>}>
      {!rule && (
        <Field label="Start from a template">
          <Select value={tplId} onChange={applyTemplate} placeholder="Blank rule" options={RULE_TEMPLATES.map((t) => ({ value: t.id, label: t.name }))} />
        </Field>
      )}
      <div className="grid g2">
        <Field label="Name"><input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Internet-exposed asset with a KEV vulnerability" autoFocus={!template && !rule} /></Field>
        <Field label="Severity"><Select value={severity} onChange={(v) => setSeverity(v as AlertSeverity)} options={ALERT_SEVERITIES} /></Field>
      </div>
      <Field label="Description"><input className="input" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="What this rule watches for and who should act" /></Field>
      <Field label="Query" info="FIND <Class> WITH field = value AND … THAT HAS <Class> WITH …" hint={<>Classes: UnifiedDevice, UnifiedIdentity, Asset, UnifiedVulnerability, RemediationCase. Operators: = != &gt; &lt; &gt;= &lt;= ~= (contains). Dates: <span className="mono">date.now - 30 days</span>.</>}>
        <textarea className="textarea mono" style={{ fontSize: 13, minHeight: 84 }} value={query} spellCheck={false} onChange={(e) => { setQuery(e.target.value); setTest(null); }} />
        <div className="row" style={{ gap: 10 }}>
          <button className="btn sm" onClick={() => setTest(runQuery(query, currentCtx()))}><Icon name="play" size={12} /> Test query</button>
          {!parsed.ok && <span className="small" style={{ color: "var(--crit)" }}>{parsed.error}</span>}
          {parsed.ok && !test && <span className="small muted">Valid query · {parsed.cls}</span>}
          {test?.ok && <span className="small"><b className="num">{test.count}</b> {test.cls} match{test.count === 1 ? "" : "es"}{test.assetIds.length && test.cls !== "UnifiedDevice" && test.cls !== "UnifiedIdentity" && test.cls !== "Asset" ? ` · ${test.assetIds.length} assets` : ""}{test.vulnIds.length && test.cls !== "UnifiedVulnerability" ? ` · ${test.vulnIds.length} vulnerabilities` : ""}</span>}
        </div>
        {test?.ok && test.count > 0 && <TestPreview ids={test.ids} cls={test.cls} />}
      </Field>
      <Field label="Schedule">
        <Seg value={schedule} onChange={setSchedule} options={[{ value: "hourly", label: "Hourly" }, { value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }]} />
      </Field>
      <div className="section-label" style={{ marginTop: 4 }}>When the rule matches</div>
      <Field label="Email recipients" hint="Press Enter or comma to add.">
        <div className="row wrap" style={{ gap: 6 }}>
          {emails.map((e) => <Tag key={e}>{e}<button className="icon-btn sm" style={{ width: 16, height: 16 }} onClick={() => setEmails(emails.filter((x) => x !== e))} aria-label={`Remove ${e}`}><Icon name="x" size={11} /></button></Tag>)}
          <input className="input sm" style={{ width: 260 }} value={emailDraft} placeholder={isLiveMode() ? "name@company.com" : "name@telecomsec.io"} onChange={(e) => setEmailDraft(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === ",") { e.preventDefault(); addEmail(); } }} onBlur={() => emailDraft.trim() && addEmail()} />
        </div>
      </Field>
      <div className="grid g2">
        <Field label={<span className="row" style={{ gap: 6 }}><BrandIcon name="Slack" size={14} />Slack channel</span>}><input className="input" value={slack} onChange={(e) => setSlack(e.target.value)} placeholder="#vuln-alerts" /></Field>
        <Field label="Create ticket in workflow" hint={wf ? "A ticket is raised when a new alert opens." : "No ticket is created."}>
          <Select value={wf} onChange={setWf} placeholder="Don't create tickets" options={workflows.map((w) => ({ value: w.id, label: `${w.name} (${w.system} · ${w.project})` }))} />
        </Field>
      </div>
      <div className="row" style={{ gap: 14, alignItems: "flex-start" }}>
        <div className="grow" style={{ minWidth: 0 }}>
          <div className="strong small row" style={{ gap: 6 }}><BrandIcon name="Microsoft Teams" size={14} />Post to Microsoft Teams</div>
          <div className="xs muted">{teamsReady ? <>New alerts are posted to <b>{teamsCfg.channel}</b> as an adaptive card.</> : <>Teams is not set up yet. <a className="link" onClick={() => { onClose(); nav("/integrations/teams"); }}>Configure Microsoft Teams</a></>}</div>
        </div>
        <Toggle on={teams && teamsReady} label="Post to Microsoft Teams" onChange={(v) => { if (!teamsReady) { toast("Set up Microsoft Teams first", "info"); return; } setTeams(v); }} />
      </div>
      {rule && rule.history.length > 1 && (
        <div className="col" style={{ gap: 6 }}>
          <div className="section-label">Recent evaluations</div>
          <div className="row" style={{ gap: 12 }}><Spark values={rule.history.slice(-30).map((h) => h.count)} /><span className="small muted">Last {Math.min(30, rule.history.length)} runs · now {rule.matchCount} matches</span></div>
          <QueryText q={rule.query} />
        </div>
      )}
    </Modal>
  );
}

function TestPreview({ ids, cls }: { ids: string[]; cls: string }) {
  const ctx = useQueryCtx();
  const label = (id: string) => {
    if (cls === "UnifiedVulnerability") { const v = ctx.vulns.find((x) => x.id === id); return v ? `${v.cve} · ${v.title}` : id; }
    if (cls === "RemediationCase") { const c = ctx.cases.find((x) => x.id === id); return c ? `${c.id} · ${c.title}` : id; }
    const a = ctx.assets.find((x) => x.id === id); return a ? `${a.displayName} · ${a.lob}` : id;
  };
  return (
    <div className="card flat" style={{ padding: "6px 10px", maxHeight: 150, overflow: "auto" }}>
      {ids.slice(0, 8).map((id) => <div key={id} className="small ellipsis" style={{ padding: "3px 0" }}>{label(id)}</div>)}
      {ids.length > 8 && <div className="xs muted" style={{ padding: "3px 0" }}>and {ids.length - 8} more</div>}
    </div>
  );
}
