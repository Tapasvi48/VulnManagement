/**
 * /vulnerabilities/:vulnId — full detail: scoring, affected assets, findings by source,
 * remediation guidance, case and tickets, notes and activity.
 */
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { ensureDetail, isLive, liveStatusSlice } from "../../live/sync";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  activitySlice, casesSlice, findingsSlice, ticketsSlice, useAssetMap, useScoredVulns, riskSlice, riskPct,
  ago, fmtDate, personName, CASE_STATUS_LABEL, type Asset, type Finding,
} from "../../data/core";
import { addVulnNote, setVulnTags, vulnNotesSlice, SOURCE_COLOR } from "../../data/vulns";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { PageHeader, Card, CvssPill, SeverityBadge, Badge, Tag, DataTable, EmptyState, copyText, useToast, cx, type Column } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { ScannerDetailsCard } from "../../live/ScannerDetails";
import { AssignPopover, Person, ScoreBreakdown, SourceTag, StatusBadge, VulnActions, VulnIcon, fmtPct, useSla } from "./shared";

interface AssetRow { a: Asset; sources: string[]; detected: string; port?: number }

export function VulnDetailPage() {
  const { vulnId } = useParams();
  const nav = useNavigate();
  const toast = useToast();
  const scored = useScoredVulns();
  const v = scored.find((x) => x.id === vulnId);
  const findings = findingsSlice.use();
  const cases = casesSlice.use();
  const tickets = ticketsSlice.use();
  const notes = vulnNotesSlice.use();
  const activity = activitySlice.use();
  const cfg = riskSlice.use();
  const assetMap = useAssetMap();
  const sla = useSla(v);
  const [assetId, setAssetId] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [tagDraft, setTagDraft] = useState("");
  const vulnsLoad = liveStatusSlice.useSelect((m) => m.vulns?.state);
  useEffect(() => { if (vulnId) void ensureDetail(vulnId); }, [vulnId, vulnsLoad]);

  const vf = useMemo(() => findings.filter((x) => x.vulnId === vulnId), [findings, vulnId]);
  const assetRows = useMemo<AssetRow[]>(() => {
    if (!v) return [];
    return v.assetIds.map((id) => {
      const fs = vf.filter((x) => x.assetId === id);
      const a = assetMap.get(id);
      return a ? { a, sources: [...new Set(fs.map((x) => x.source))], detected: fs.map((x) => x.detectedAt).sort()[0] ?? v.firstSeen, port: fs.find((x) => x.port)?.port } : null;
    }).filter(Boolean) as AssetRow[];
  }, [v, vf, assetMap]);
  const bySource = useMemo(() => {
    const m = new Map<string, Finding[]>();
    vf.forEach((x) => m.set(x.source, [...(m.get(x.source) ?? []), x]));
    return [...m.entries()].sort((a, b) => b[1].length - a[1].length);
  }, [vf]);

  if (!v && isLive() && vulnsLoad !== "ready") return <div className="page"><PageHeader title="Vulnerability" back={{ label: "Back to Vulnerabilities", to: "/vulnerabilities" }} /></div>;
  if (!v) {
    return (
      <div className="page">
        <PageHeader title="Vulnerability not found" back={{ label: "Back to Vulnerabilities", to: "/vulnerabilities" }} />
        <div className="card"><EmptyState icon="alert" title="This vulnerability does not exist" body={isLive() ? "The backend has no vulnerability with this id. It may have been merged or removed by a newer scan." : "It may have been removed by a reset of the demo data."} action={<Link className="btn primary" to="/vulnerabilities">Back to Vulnerabilities</Link>} /></div>
      </div>
    );
  }

  const kase = v.caseId ? cases.find((c) => c.id === v.caseId) : undefined;
  const vTickets = tickets.filter((t) => v.ticketIds.includes(t.id) || t.vulnIds.includes(v.id));
  const vNotes = notes.filter((n) => n.vulnId === v.id);

  // timeline
  type Ev = { at: string; text: ReactNode; actor?: string; icon: string; tone?: string };
  const events: Ev[] = [];
  bySource.forEach(([src, fs]) => {
    const first = fs.map((x) => x.detectedAt).sort()[0];
    events.push({ at: first, icon: "zap", text: <>First detected by <b>{src}</b> ({fs.length} finding{fs.length === 1 ? "" : "s"})</>, actor: "system" });
  });
  if (kase) events.push({ at: kase.createdAt, icon: "folderOpen", tone: "accent", text: <>Added to remediation plan <Link className="link" to={`/remediation/cases/${kase.id}`}>{kase.title}</Link></>, actor: "system" });
  vTickets.forEach((t) => events.push({ at: t.createdAt, icon: "ticket", tone: "info", text: <>Ticket <Link className="link" to={`/remediation/tickets/${t.id}`}>{t.id}</Link> created · {t.status}</>, actor: t.reporter }));
  vNotes.forEach((n) => events.push({ at: n.at, icon: "message", text: <span className="vx-note">{n.body}</span>, actor: n.author }));
  activity.filter((a) => a.link === `/vulnerabilities/${v.id}` || a.text.includes(v.cve)).forEach((a) => events.push({ at: a.at, icon: "activity", text: a.text, actor: a.actor }));
  events.push({ at: v.lastSeen, icon: "eye", text: "Last seen by connected scanners", actor: "system" });
  events.sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime());

  const assetCols: Column<AssetRow>[] = [
    { key: "name", header: "Asset", render: (r) => <span className="row" style={{ gap: 6 }}><Icon name="server" size={14} style={{ color: "var(--ink-4)" }} /><span className="ellipsis strong-ish" style={{ maxWidth: 240 }} title={r.a.displayName}>{r.a.displayName}</span></span>, sort: (r) => r.a.displayName },
    { key: "kind", header: "Type", render: (r) => <span className="muted">{r.a.nodeType ?? r.a.kind}{r.a.osVersion ? ` · ${r.a.osVersion}` : ""}</span>, sort: (r) => r.a.kind },
    { key: "crit", header: "Criticality", render: (r) => <span className="mono small">{"●".repeat(r.a.criticality)}<span className="faint">{"●".repeat(5 - r.a.criticality)}</span></span>, sort: (r) => r.a.criticality },
    { key: "exp", header: "Exposure", render: (r) => (r.a.public ? <Badge tone="high">Internet</Badge> : <span className="muted">Internal</span>), sort: (r) => (r.a.public ? 1 : 0) },
    { key: "env", header: "Env", render: (r) => <span className="muted">{r.a.environment}</span>, sort: (r) => r.a.environment },
    { key: "src", header: "Detected by", render: (r) => <span className="row" style={{ gap: 4 }}>{r.sources.map((s) => <SourceTag key={s} source={s} />)}</span> },
    { key: "port", header: "Port", render: (r) => <span className="mono small">{r.port ?? "—"}</span>, sort: (r) => r.port ?? 0 },
    { key: "det", header: "Detected", render: (r) => <span className="muted">{ago(r.detected)}</span>, sort: (r) => new Date(r.detected).getTime() },
  ];
  const findingCols: Column<Finding>[] = [
    { key: "id", header: "Finding", render: (x) => <span className="mono small">{x.id}</span> },
    { key: "src", header: "Source", render: (x) => <SourceTag source={x.source} />, sort: (x) => x.source },
    { key: "asset", header: "Asset", render: (x) => <span className="ellipsis vx-cell" style={{ maxWidth: 220 }} title={assetMap.get(x.assetId)?.displayName ?? x.assetId}>{assetMap.get(x.assetId)?.displayName ?? x.assetId}</span>, sort: (x) => assetMap.get(x.assetId)?.displayName ?? "" },
    { key: "plugin", header: "Plugin", render: (x) => <span className="mono small">{x.pluginId}</span> },
    { key: "port", header: "Port", render: (x) => <span className="mono small">{x.port ?? "—"}</span> },
    { key: "at", header: "Detected", render: (x) => <span className="muted">{ago(x.detectedAt)}</span>, sort: (x) => new Date(x.detectedAt).getTime() },
  ];

  const addTag = () => {
    const t = tagDraft.trim().toLowerCase().replace(/\s+/g, "-");
    if (!t || v.tags.includes(t)) { setTagDraft(""); return; }
    setVulnTags(v.id, [...v.tags, t]); setTagDraft(""); toast(`Tagged ${t}`);
  };

  return (
    <div className="page vx-page">
      <PageHeader title={v.cve} back={{ label: "Back to Vulnerabilities", to: "/vulnerabilities" }}
        actions={<div className="row" style={{ gap: 6 }}><VulnActions v={v} size="sm" emailInMenu /></div>} />

      <section className="card pad vx-hero">
        <div className="row" style={{ gap: 14, alignItems: "flex-start" }}>
          <span className="vx-hero-ico"><VulnIcon v={v} /></span>
          <div className="grow">
            <div className="row" style={{ gap: 8 }}>
              <span className="mono muted">{v.cve}</span>
              <button className="icon-btn sm" title="Copy CVE" onClick={async () => { const ok = await copyText(v.cve); toast(ok ? `Copied ${v.cve}` : "Copy is blocked in this frame", "copy"); }}><Icon name="copy" size={13} /></button>
              <span className="faint xs">· {v.id}</span>
            </div>
            <h1 className="vx-title">{v.title}</h1>
            <div className="row wrap" style={{ gap: 6, marginTop: 10 }}>
              <SeverityBadge severity={v.severity} />
              <span className="row" style={{ gap: 4 }}><span className="faint xs">CVSS</span><CvssPill score={v.cvss} /></span>
              {v.kev && <Badge tone="pink">CISA KEV</Badge>}
              <Badge tone={v.epss >= 0.5 ? "crit" : v.epss >= 0.1 ? "high" : "neutral"}>EPSS {fmtPct(v.epss)}</Badge>
              <Badge tone={v.exploitMaturity === "Weaponized" ? "crit" : v.exploitMaturity === "PoC" ? "high" : "neutral"}>{v.exploitMaturity}</Badge>
              <Tag>{v.cwe}</Tag>
              <Tag className="vx-brandtag"><BrandIcon name={v.vendor} size={14} />{v.vendor}</Tag>
              <Tag>{v.product}</Tag>
              <StatusBadge v={v} />
              {sla && v.status !== "resolved" && <Badge tone={sla.overdue ? "crit" : "neutral"}>{sla.overdue ? `SLA breached ${ago(sla.due).replace(" ago", "")} ago` : `SLA due ${ago(sla.due)}`}</Badge>}
            </div>
            <p className="muted" style={{ marginTop: 12, maxWidth: 900 }}>{v.description}</p>
          </div>
          <div className="vx-hero-risk">
            <div className="faint xs">Risk score</div>
            <div className={cx("mono vx-risk-big", v.score.prioritized && "hot")}>{riskPct(v.score.risk)}<span className="of">/100</span></div>
            <div className="xs muted">{v.score.prioritized ? "Prioritized" : "Below threshold"} · risk ≥ {riskPct(cfg.threshold)}</div>
          </div>
        </div>
      </section>

      <div className="vx-detail">
        <div className="col" style={{ gap: 16, minWidth: 0 }}>
          <Card title={<span className="row" style={{ gap: 8 }}><Icon name="info" size={16} />How this risk is scored</span>}
            actions={<Link className="btn sm" to="/configure/risk"><Icon name="sliders" size={14} />Tune scoring</Link>}>
            <ScoreBreakdown v={v} />
          </Card>

          <Card title={`Affected assets (${assetRows.length})`} sub="Click an asset for its properties, vulnerabilities and relationships">
            <DataTable rows={assetRows} columns={assetCols} rowKey={(r) => r.a.id} onRowClick={(r) => setAssetId(r.a.id)} pageSize={8} dense initialSort={{ key: "crit", dir: "desc" }} />
          </Card>

          <Card title={`Findings by source (${vf.length})`} sub="Raw scanner and EDR findings deduplicated into this vulnerability">
            <div className="vx-srcbars">
              {bySource.map(([src, fs]) => (
                <div key={src} className="vx-srcbar">
                  <SourceTag source={src} />
                  <span className="progress grow"><div style={{ width: `${(fs.length / Math.max(1, vf.length)) * 100}%`, background: SOURCE_COLOR[src as keyof typeof SOURCE_COLOR] ?? "var(--ink-3)", opacity: 0.75 }} /></span>
                  <span className="mono small num" style={{ width: 36, textAlign: "right" }}>{fs.length}</span>
                </div>
              ))}
            </div>
            <div style={{ marginTop: 14 }}>
              <DataTable rows={vf} columns={findingCols} rowKey={(x) => x.id} pageSize={8} dense initialSort={{ key: "at", dir: "desc" }} />
            </div>
          </Card>

          <Card title="Activity and notes">
            <div className="col" style={{ gap: 8, marginBottom: 14 }}>
              <textarea className="textarea" style={{ minHeight: 70 }} placeholder="Add a note for the team…" value={note} onChange={(e) => setNote(e.target.value)} />
              <div className="row"><div className="spacer" /><button className="btn primary sm" disabled={!note.trim()} onClick={() => { addVulnNote(v.id, note.trim()); setNote(""); toast("Note added"); }}>Add note</button></div>
            </div>
            <ol className="vx-timeline">
              {events.map((e, i) => (
                <li key={i}>
                  <span className={cx("dot", e.tone && `tone-${e.tone}`)}><Icon name={e.icon} size={12} /></span>
                  <div className="grow">
                    <div className="vx-tl-text">{e.text}</div>
                    <div className="faint xs">{e.actor && e.actor !== "system" ? `${personName(e.actor)} · ` : e.actor === "system" ? "System · " : ""}{ago(e.at)} · {fmtDate(e.at)}</div>
                  </div>
                </li>
              ))}
            </ol>
          </Card>
        </div>

        <div className="col" style={{ gap: 16, minWidth: 0 }}>
          {v.live && isLive() && <ScannerDetailsCard vulnId={v.id} />}
          <Card title={<span className="row" style={{ gap: 8 }}><Icon name="wrench" size={16} />Remediation guidance</span>}
            actions={<Badge tone={v.solutionStatus === "solution_available" ? "low" : v.solutionStatus === "resolved" ? "neutral" : "high"}>{v.solutionStatus === "solution_available" ? "Fix available" : v.solutionStatus === "resolved" ? "Resolved" : "No fix yet"}</Badge>}>
            <div className="vx-fix">{v.fix}</div>
            {kase && (
              <ol className="vx-steps">{kase.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
            )}
            <button className="btn sm" style={{ marginTop: 10 }} onClick={async () => { const ok = await copyText(v.fix); toast(ok ? "Fix copied" : "Copy is blocked in this frame", "copy"); }}><Icon name="copy" size={14} />Copy fix</button>
          </Card>

          <Card title="Remediation case">
            {kase ? (
              <div className="col" style={{ gap: 10 }}>
                <Link to={`/remediation/cases/${kase.id}`} className="vx-case">
                  <div className="row" style={{ gap: 8 }}><span className="mono xs faint">{kase.id}</span><div className="spacer" /><SeverityBadge severity={kase.priority} /></div>
                  <div className="strong">{kase.title}</div>
                  <div className="row small muted" style={{ gap: 10 }}>
                    <span>{kase.vulnIds.length} vulns · {kase.assetIds.length} assets</span>
                    <span>Risk −{kase.riskReduction.toFixed(1)}</span>
                  </div>
                  <div className="row small" style={{ gap: 8 }}>
                    <span className={cx("badge", kase.status === "resolved" ? "tone-low" : kase.status === "awaiting_verification" ? "tone-violet" : "tone-info")}>{CASE_STATUS_LABEL[kase.status]}</span>
                    <span className="muted">Due {ago(kase.dueDate)}</span>
                    <div className="spacer" /><Person email={kase.owner} empty="No owner" />
                  </div>
                </Link>
              </div>
            ) : (
              <div className="muted small">Not part of a remediation plan yet. Create a ticket to send it to an owner's queue.</div>
            )}
          </Card>

          <Card title={`Tickets (${vTickets.length})`}>
            {vTickets.length ? (
              <div className="col" style={{ gap: 0 }}>
                {vTickets.map((t) => (
                  <div key={t.id} className="list-row" onClick={() => nav(`/remediation/tickets/${t.id}`)}>
                    <Icon name="ticket" size={15} style={{ color: "var(--ink-4)" }} />
                    <span className="mono small">{t.id}</span>
                    <span className="grow ellipsis small">{t.title}</span>
                    <Badge tone={t.status === "Done" ? "low" : t.status === "To Do" ? "neutral" : "info"}>{t.status}</Badge>
                  </div>
                ))}
              </div>
            ) : <div className="muted small">No tickets yet.</div>}
          </Card>

          <Card title="Details">
            <dl className="kv">
              <dt>Assignee</dt>
              <dd>
                <AssignPopover ids={[v.id]} current={v.assignee}>
                  {(toggle) => <button className="vx-inline-btn" onClick={toggle}><Person email={v.assignee} /><Icon name="chevronDown" size={12} /></button>}
                </AssignPopover>
              </dd>
              <dt>Status</dt><dd><StatusBadge v={v} /></dd>
              <dt>Line of business</dt><dd><Link className="link" to={`/vulnerabilities?lob=${encodeURIComponent(v.lob)}`}>{v.lob}</Link></dd>
              <dt>First seen</dt><dd>{fmtDate(v.firstSeen)} <span className="faint">({ago(v.firstSeen)})</span></dd>
              <dt>Last seen</dt><dd>{ago(v.lastSeen)}</dd>
              {sla && <><dt>SLA</dt><dd>{sla.days} days · due {fmtDate(sla.due)}{sla.overdue && <span style={{ color: "var(--crit)", fontWeight: 600 }}> · breached</span>}</dd></>}
              <dt>Sources</dt><dd className="row wrap" style={{ gap: 4 }}>{v.sources.map((s) => <SourceTag key={s} source={s} />)}</dd>
              <dt>Findings</dt><dd>{v.findingsCount}</dd>
              <dt>Exploit maturity</dt><dd>{v.exploitMaturity}</dd>
              <dt>Technical impact</dt><dd className="mono">{v.impact.toFixed(1)} / 6.0</dd>
              <dt>Vendor / product</dt><dd><span className="row" style={{ gap: 6, minWidth: 0 }}><BrandIcon name={v.vendor} size={16} /><span>{v.vendor} · {v.product}</span></span></dd>
              <dt>Weakness</dt><dd>{v.cwe}</dd>
              <dt>Tags</dt>
              <dd>
                <div className="row wrap" style={{ gap: 4 }}>
                  {v.tags.map((t) => (
                    <Tag key={t}>{t}<button className="vx-tag-x" aria-label={`Remove ${t}`} onClick={() => setVulnTags(v.id, v.tags.filter((x) => x !== t))}><Icon name="x" size={10} /></button></Tag>
                  ))}
                  <input className="input sm" style={{ width: 110 }} placeholder="Add tag" value={tagDraft} onChange={(e) => setTagDraft(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") addTag(); }} onBlur={addTag} />
                </div>
              </dd>
            </dl>
          </Card>
        </div>
      </div>

      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </div>
  );
}
