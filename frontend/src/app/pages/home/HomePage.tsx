/** Home: the security lead's landing page — posture, trends, what to fix first and what changed. */
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ResponsiveContainer, AreaChart, Area, Tooltip } from "recharts";
import { Icon } from "../../ui/icons";
import { PageHeader, Card, Kpi, Seg, Avatar, SeverityBadge, Progress, EmptyState, Badge, cx } from "../../ui/kit";
import {
  activitySlice, notificationsSlice, sessionSlice, personName, ago, fmtDate, compact, SOURCES, type Severity,
} from "../../data/core";
import { onboardingSlice } from "../../shell/onboarding";
import { historyFor, type TimeRange } from "../../data/insights";
import { NOW, DAY } from "../../data/rng";
import { useInsightsCtx, lobRows, riskBand, SEV_COLOR, PAL, OPENED_COLOR, FIXED_COLOR, RISK_COLOR, seriesFromHistory, type SeriesDef } from "../insights/catalog";
import { SeriesChart, Donut, HBars, tooltipProps } from "../insights/widgets";
import "./home.css";

function greeting(d = new Date()) {
  const h = d.getHours();
  return h < 5 ? "Good evening" : h < 12 ? "Good morning" : h < 17 ? "Good afternoon" : "Good evening";
}
const bandTone = (r: number) => (r >= 8 ? "crit" : r >= 6 ? "high" : r >= 4 ? "med" : "low");

type TrendView = "risk" | "flow" | "backlog";

export function HomePage() {
  const nav = useNavigate();
  const ctx = useInsightsCtx();
  const me = sessionSlice.useSelect((s) => s.userEmail);
  const activity = activitySlice.use();
  const notes = notificationsSlice.use();
  const onboarding = onboardingSlice.use();
  const [view, setView] = useState<TrendView>("risk");
  const firstName = personName(me).split(" ")[0];

  const m = useMemo(() => {
    const prioritized = ctx.open.filter((v) => v.score.prioritized);
    const kev = ctx.open.filter((v) => v.kev);
    const activeCases = ctx.cases.filter((c) => c.status !== "resolved");
    const overdue = activeCases.filter((c) => new Date(c.dueDate).getTime() < NOW);
    const exposedCrit = ctx.open.filter((v) => v.severity === "Critical" && v.score.exposed);
    const h90 = historyFor(ctx.live, "90d");
    const h30 = h90.slice(-31);
    const fixFirst = activeCases.slice().sort((a, b) => b.riskReduction - a.riskReduction).slice(0, 5);
    const bySource = SOURCES.map((s, i) => ({ name: s, value: ctx.findings.filter((f) => f.source === s).length, color: PAL[i % PAL.length], link: "/integrations" })).sort((a, b) => b.value - a.value);
    return { prioritized, kev, activeCases, overdue, exposedCrit, h90, h30, fixFirst, bySource };
  }, [ctx]);

  const trendRange: TimeRange = "90d";
  const trend = useMemo(() => {
    const series: SeriesDef[] = view === "risk" ? [{ key: "risk", label: "Risk score", color: RISK_COLOR, as: "area" }]
      : view === "flow" ? [{ key: "opened", label: "Opened", color: OPENED_COLOR, as: "bar" }, { key: "fixed", label: "Fixed", color: FIXED_COLOR, as: "bar" }]
        : [{ key: "backlog", label: "Open vulnerabilities", color: PAL[1], as: "area" }];
    return { series, data: seriesFromHistory(historyFor(ctx.live, trendRange, view === "flow"), series) };
  }, [view, ctx.live]);
  const opened90 = m.h90.reduce((s, p) => s + p.opened, 0);
  const fixed90 = m.h90.reduce((s, p) => s + p.fixed, 0);
  const risk30 = m.h30[0]?.risk ?? ctx.risk;
  const riskDelta = ctx.risk - risk30;
  const backlog30 = m.h30[0]?.backlog ?? ctx.open.length;
  const lobs = useMemo(() => lobRows(ctx), [ctx]);
  const steps = onboarding.steps;
  const done = steps.filter((s) => s.done).length;
  const showOnboarding = !onboarding.dismissed && done < steps.length;
  const unread = notes.filter((n) => !n.read).length;

  const sevCounts = (["Critical", "High", "Medium", "Low"] as Severity[]).map((s) => ({ name: s, value: ctx.open.filter((v) => v.severity === s).length, color: SEV_COLOR[s], link: "/vulnerabilities" }));

  const openNote = (id: string, link?: string) => {
    notificationsSlice.set((l) => l.map((n) => (n.id === id ? { ...n, read: true } : n)));
    if (link) nav(link);
  };

  return (
    <div className="page">
      <PageHeader title="Home" actions={<>
        <button className="btn" onClick={() => nav("/insights")}><Icon name="grid" size={15} /> Dashboards</button>
        <button className="btn primary" onClick={() => nav("/vulnerabilities?tab=prioritized")}>Review prioritized <Icon name="arrowRight" size={15} /></button>
      </>} />

      {/* ---------------------------------------------------------------- greeting */}
      <section className="card hm-hero">
        <div className="grow" style={{ minWidth: 0 }}>
          <div className="muted small">{new Date().toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" })}</div>
          <h1 className="hm-greet">{greeting()}, {firstName}</h1>
          <p className="hm-summary">
            Portfolio risk is <b className={cx("hm-band", `tone-${bandTone(ctx.risk)}`)}>{ctx.risk.toFixed(1)} · {riskBand(ctx.risk).toLowerCase()}</b>
            {" "}and {riskDelta <= 0 ? "down" : "up"} {Math.abs(riskDelta).toFixed(1)} over 30 days.{" "}
            {m.kev.length} known-exploited {m.kev.length === 1 ? "vulnerability is" : "vulnerabilities are"} open
            {m.overdue.length ? <>, and {m.overdue.length} remediation {m.overdue.length === 1 ? "case is" : "cases are"} past due.</> : <> and no case is past due.</>}
          </p>
          <div className="row wrap" style={{ gap: 8, marginTop: 14 }}>
            {m.exposedCrit.length > 0 && <button className="hm-chip crit" onClick={() => nav("/vulnerabilities?tab=prioritized")}><Icon name="globe" size={14} /> {m.exposedCrit.length} critical on internet-facing assets</button>}
            {m.overdue.length > 0 && <button className="hm-chip high" onClick={() => nav("/remediation/deadlines")}><Icon name="clock" size={14} /> {m.overdue.length} overdue cases</button>}
            {unread > 0 && <button className="hm-chip" onClick={() => nav("/alerts")}><Icon name="bell" size={14} /> {unread} unread alerts</button>}
            <button className="hm-chip" onClick={() => nav("/remediation")}><Icon name="checkCircle" size={14} /> {m.activeCases.length} active cases</button>
          </div>
        </div>
        <div className="hm-spark" title="Risk score, last 30 days">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <span className="muted small">Risk, 30 days</span>
            <span className="small strong" style={{ color: riskDelta <= 0 ? "var(--low)" : "var(--crit)" }}>{riskDelta <= 0 ? "▼" : "▲"} {Math.abs(riskDelta).toFixed(1)}</span>
          </div>
          <div style={{ height: 64 }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={m.h30} margin={{ top: 6, right: 0, left: 0, bottom: 0 }}>
                <defs>
                  <linearGradient id="hmSpark" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" style={{ stopColor: "var(--accent)", stopOpacity: 0.35 }} />
                    <stop offset="100%" style={{ stopColor: "var(--accent)", stopOpacity: 0 }} />
                  </linearGradient>
                </defs>
                <Tooltip {...tooltipProps} formatter={(v: number) => v.toFixed(2)} labelFormatter={(_l, p) => (p?.[0]?.payload as { label?: string } | undefined)?.label ?? ""} />
                <Area type="monotone" dataKey="risk" name="Risk" stroke="var(--accent)" strokeWidth={2} fill="url(#hmSpark)" dot={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
          <div className="row xs muted" style={{ justifyContent: "space-between" }}><span>{m.h30[0]?.label}</span><span>Today</span></div>
        </div>
      </section>

      {/* ---------------------------------------------------------------- KPIs */}
      <div className="grid g6">
        <Kpi value={ctx.risk.toFixed(1)} label="Overall risk score" icon="hash" tone={bandTone(ctx.risk)} meta={`${riskBand(ctx.risk)} · 0-10 scale`}
          delta={Math.abs(riskDelta) >= 0.05 ? { value: `${Math.abs(riskDelta).toFixed(1)} vs 30d`, dir: riskDelta > 0 ? "up" : "down" } : undefined} onClick={() => nav("/vulnerabilities?tab=prioritized")} />
        <Kpi value={ctx.open.length.toLocaleString()} label="Unresolved vulnerabilities" icon="alert" tone="crit" meta={`${ctx.findings.length.toLocaleString()} raw findings`}
          delta={backlog30 !== ctx.open.length ? { value: `${Math.abs(ctx.open.length - backlog30)} vs 30d`, dir: ctx.open.length > backlog30 ? "up" : "down" } : undefined} onClick={() => nav("/vulnerabilities")} />
        <Kpi value={m.prioritized.length.toLocaleString()} label="Prioritized" icon="target" tone="high" meta={`${m.prioritized.filter((v) => !v.caseId).length} without a plan`} onClick={() => nav("/vulnerabilities?tab=prioritized")} />
        <Kpi value={m.kev.length.toLocaleString()} label="KEV open" icon="bolt" tone="pink" meta={`${m.kev.filter((v) => v.score.exposed).length} internet-facing`} onClick={() => nav("/vulnerabilities?tab=prioritized&kev=1")} />
        <Kpi value={m.overdue.length.toLocaleString()} label="Overdue cases" icon="clock" tone={m.overdue.length ? "high" : "low"} meta={`of ${m.activeCases.length} active cases`} onClick={() => nav("/remediation/deadlines")} />
        <Kpi value={`${ctx.mttr.toFixed(1)}d`} label="Mean time to remediate" icon="activity" tone="info" meta={`SLA compliance ${ctx.slaPct.toFixed(0)}%`} onClick={() => nav("/insights/remediation-sla")} />
      </div>

      {/* ---------------------------------------------------------------- main columns */}
      <div className="hm-cols">
        <div className="col" style={{ gap: 16, minWidth: 0 }}>
          <Card title="Risk over the last 90 days" sub={view === "risk" ? "Daily portfolio risk score (0-10), ending at today's live score" : view === "flow" ? "Vulnerabilities opened and fixed each week" : "Open vulnerabilities at the end of each day"}
            actions={<Seg size="sm" value={view} onChange={setView} options={[{ value: "risk", label: "Risk score" }, { value: "flow", label: "Opened vs fixed" }, { value: "backlog", label: "Backlog" }]} />}>
            <SeriesChart data={trend.data} xKey="label" series={trend.series} yMax={view === "risk" ? 10 : undefined} height={250} />
            <div className="hm-stats">
              <div><span className="muted small">Opened</span><b className="num">{opened90.toLocaleString()}</b></div>
              <div><span className="muted small">Fixed</span><b className="num">{fixed90.toLocaleString()}</b></div>
              <div><span className="muted small">Net change</span><b className="num" style={{ color: fixed90 >= opened90 ? "var(--low)" : "var(--crit)" }}>{opened90 - fixed90 > 0 ? "+" : ""}{(opened90 - fixed90).toLocaleString()}</b></div>
              <div><span className="muted small">Risk 90 days ago</span><b className="num mono">{m.h90[0]?.risk.toFixed(1)}</b></div>
              <div className="spacer" />
              <button className="btn sm ghost" onClick={() => nav("/insights/exec-summary")}>Open executive summary <Icon name="arrowUpRight" size={14} /></button>
            </div>
          </Card>

          <Card title="Fix these first" sub="Open remediation cases that remove the most risk when closed"
            actions={<button className="btn sm" onClick={() => nav("/remediation")}>All cases</button>}>
            {m.fixFirst.length === 0 ? <EmptyState icon="checkCircle" title="No open cases" body="Every remediation case is resolved." /> : (
              <div className="col" style={{ gap: 0, margin: "-4px -8px 0" }}>
                {m.fixFirst.map((c, i) => {
                  const overdue = new Date(c.dueDate).getTime() < NOW;
                  const soon = !overdue && new Date(c.dueDate).getTime() < NOW + 7 * DAY;
                  const max = m.fixFirst[0].riskReduction || 1;
                  return (
                    <button key={c.id} className="hm-case" onClick={() => nav(`/remediation/cases/${c.id}`)}>
                      <span className="hm-rank num">{i + 1}</span>
                      <span className="grow" style={{ minWidth: 0 }}>
                        <span className="row" style={{ gap: 8 }}>
                          <span className="strong ellipsis">{c.title}</span>
                          {c.status === "awaiting_verification" && <Badge tone="violet">Verifying</Badge>}
                        </span>
                        <span className="row small muted" style={{ gap: 8, marginTop: 2 }}>
                          <span className="mono">{c.id}</span><span className="faint">·</span>
                          <span>{c.assetIds.length} assets</span><span className="faint">·</span>
                          <span>{c.vulnIds.length} vulnerabilities</span><span className="faint">·</span>
                          <span style={{ color: overdue ? "var(--crit)" : soon ? "var(--high)" : undefined, fontWeight: overdue || soon ? 600 : undefined }}>
                            {overdue ? `Overdue ${ago(c.dueDate).replace(" ago", "")}` : `Due ${fmtDate(c.dueDate)}`}
                          </span>
                        </span>
                      </span>
                      <SeverityBadge severity={c.priority} />
                      <span className="hm-owner" title={personName(c.owner)}><Avatar name={personName(c.owner)} size="sm" /></span>
                      <span className="hm-rr" title="Risk points removed when this case closes">
                        <span className="mono num strong">−{Math.round(c.riskReduction).toLocaleString()} <span className="xs" style={{ fontWeight: 500 }}>pts</span></span>
                        <span className="hm-rr-bar"><span style={{ width: `${(c.riskReduction / max) * 100}%` }} /></span>
                      </span>
                      <Icon name="chevronRight" size={16} style={{ color: "var(--ink-4)" }} />
                    </button>
                  );
                })}
              </div>
            )}
          </Card>

          <Card title="Lines of business" sub="Open exposure and SLA compliance by business owner"
            actions={<button className="btn sm" onClick={() => nav("/lobs")}>Manage</button>}>
            <div className="tbl-wrap" style={{ margin: "0 -20px -18px", borderTop: "1px solid var(--line)" }}>
              <table className="tbl">
                <thead><tr><th>Line of business</th><th>Owner</th><th style={{ textAlign: "right" }}>Open</th><th style={{ textAlign: "right" }}>Critical</th><th style={{ textAlign: "right" }}>KEV</th><th style={{ width: 200 }}>SLA compliance</th></tr></thead>
                <tbody>
                  {lobs.map((r) => (
                    <tr key={r.lob.id} className="clickable" onClick={() => nav(`/lobs/${r.lob.id}`)}>
                      <td><span className="row" style={{ gap: 8 }}><span className="status-dot" style={{ background: r.lob.color }} /><span className="strong">{r.lob.name}</span></span></td>
                      <td><span className="row muted" style={{ gap: 6 }}><Avatar name={personName(r.lob.owner)} size="sm" />{personName(r.lob.owner)}</span></td>
                      <td className="num" style={{ textAlign: "right" }}>{r.open}</td>
                      <td className="num" style={{ textAlign: "right", color: r.critical ? "var(--crit)" : undefined, fontWeight: r.critical ? 600 : undefined }}>{r.critical}</td>
                      <td className="num" style={{ textAlign: "right" }}>{r.kev}</td>
                      <td>
                        <span className="row" style={{ gap: 8 }}>
                          <Progress value={r.sla} color={r.sla >= 80 ? "var(--low)" : r.sla >= 60 ? "#eab308" : "var(--crit)"} style={{ flex: 1 }} />
                          <span className="num small strong" style={{ width: 44, textAlign: "right" }}>{r.sla.toFixed(0)}%</span>
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {lobs.length === 0 && <EmptyState icon="building" title="No lines of business" body="Create lines of business to see exposure by owner." />}
            </div>
          </Card>
        </div>

        <div className="col" style={{ gap: 16, minWidth: 0 }}>
          <Card title="Severity mix" sub="Open vulnerabilities" actions={<button className="btn sm ghost" onClick={() => nav("/vulnerabilities")}>View</button>}>
            <Donut items={sevCounts} center={{ value: compact(ctx.open.length), label: "open" }} size={150} onPick={(to) => nav(to)} />
          </Card>

          {showOnboarding && (
            <Card title="Get started" sub={`${done} of ${steps.length} steps complete`}
              actions={<button className="icon-btn sm" title="Hide" aria-label="Hide get started" onClick={() => onboardingSlice.set((s) => ({ ...s, dismissed: true }))}><Icon name="x" size={14} /></button>}>
              <Progress value={(done / steps.length) * 100} />
              <div className="col" style={{ gap: 0, marginTop: 10 }}>
                {steps.filter((s) => !s.done).slice(0, 3).map((s) => (
                  <button key={s.id} className="hm-step" onClick={() => nav(s.to)}>
                    <span className="hm-step-dot" />
                    <span className="grow" style={{ minWidth: 0 }}>
                      <span className="strong" style={{ display: "block" }}>{s.title}</span>
                      <span className="muted small hm-clamp">{s.body}</span>
                    </span>
                    <span className="link small" style={{ whiteSpace: "nowrap" }}>{s.cta}</span>
                  </button>
                ))}
              </div>
              <button className="btn sm" style={{ marginTop: 10, width: "100%" }} onClick={() => nav("/onboarding")}>View all steps</button>
            </Card>
          )}

          <Card title="Coverage by source" sub={`${ctx.findings.length.toLocaleString()} findings across ${m.bySource.filter((s) => s.value > 0).length} sources`}
            actions={<button className="btn sm ghost" onClick={() => nav("/integrations")}>Integrations</button>}>
            <HBars items={m.bySource.map((s) => ({ ...s, display: compact(s.value) }))} onPick={(to) => nav(to)} compact />
            <div className="row small muted" style={{ gap: 14, marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--line)" }}>
              <span><b className="num" style={{ color: "var(--ink)" }}>{ctx.devices.length}</b> devices</span>
              <span><b className="num" style={{ color: "var(--ink)" }}>{ctx.identities.length}</b> identities</span>
              <span><b className="num" style={{ color: "var(--ink)" }}>{Math.round((ctx.devices.filter((d) => d.protected === "Protected").length / Math.max(1, ctx.devices.length)) * 100)}%</b> EDR coverage</span>
            </div>
          </Card>

          <Card title="Recent alerts" sub={unread ? `${unread} unread` : "All caught up"} actions={<button className="btn sm ghost" onClick={() => nav("/alerts")}>All alerts</button>}>
            {notes.length === 0 ? <EmptyState icon="bell" title="No alerts" /> : (
              <div className="col" style={{ gap: 0, margin: "-6px -8px 0" }}>
                {notes.slice(0, 5).map((n) => (
                  <button key={n.id} className="hm-note" onClick={() => openNote(n.id, n.link)}>
                    <span className={cx("hm-note-ico", `tone-${n.tone === "crit" ? "crit" : n.tone === "high" ? "high" : n.tone === "low" ? "low" : "info"}`)}>
                      <Icon name={n.tone === "crit" ? "alert" : n.tone === "high" ? "clock" : n.tone === "low" ? "checkCircle" : "bell"} size={15} />
                    </span>
                    <span className="grow" style={{ minWidth: 0 }}>
                      <span className="row" style={{ gap: 6 }}><span className={cx("ellipsis", !n.read && "strong")}>{n.title}</span>{!n.read && <span className="status-dot" style={{ background: "var(--info)" }} />}</span>
                      <span className="muted small hm-clamp">{n.body}</span>
                    </span>
                    <span className="faint xs" style={{ whiteSpace: "nowrap" }}>{ago(n.at)}</span>
                  </button>
                ))}
              </div>
            )}
          </Card>
        </div>
      </div>

      {/* ---------------------------------------------------------------- bottom */}
      <div className="hm-cols">
        <Card title="Recent activity" sub="Changes by your team and by automation">
          {activity.length === 0 ? <EmptyState icon="activity" title="No activity yet" /> : (
            <div className="hm-feed">
              {activity.slice(0, 8).map((a) => {
                const sys = a.actor === "system";
                return (
                  <div key={a.id} className={cx("hm-feed-row", a.link && "click")} onClick={() => a.link && nav(a.link)}>
                    {sys ? <span className="hm-sys"><Icon name="refresh" size={13} /></span> : <Avatar name={personName(a.actor)} size="sm" />}
                    <span className="grow" style={{ minWidth: 0 }}>
                      <b>{sys ? "Automation" : personName(a.actor)}</b> <span style={{ color: "var(--ink-2)" }}>{a.text}</span>
                    </span>
                    <span className="faint xs" style={{ whiteSpace: "nowrap" }}>{ago(a.at)}</span>
                    {a.link && <Icon name="chevronRight" size={14} style={{ color: "var(--ink-4)" }} />}
                  </div>
                );
              })}
            </div>
          )}
        </Card>
        <Card title="Quick links">
          <div className="hm-links">
            {QUICK_LINKS.map((q) => (
              <button key={q.to} className="hm-link" onClick={() => nav(q.to)}>
                <span className={cx("hm-link-ico", `tone-${q.tone}`)}><Icon name={q.icon} size={16} /></span>
                <span className="grow" style={{ minWidth: 0 }}>
                  <span className="strong small" style={{ display: "block" }}>{q.label}</span>
                  <span className="faint xs ellipsis" style={{ display: "block" }}>{q.sub}</span>
                </span>
              </button>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}

const QUICK_LINKS = [
  { label: "Prioritized", sub: "Vulnerabilities above threshold", to: "/vulnerabilities?tab=prioritized", icon: "target", tone: "crit" },
  { label: "Remediation plans", sub: "Grouped fixes", to: "/vulnerabilities?tab=remediation", icon: "wrench", tone: "accent" },
  { label: "Tickets", sub: "Jira and ServiceNow", to: "/remediation/tickets", icon: "ticket", tone: "info" },
  { label: "Exceptions", sub: "Accepted risk", to: "/remediation/exceptions", icon: "shield", tone: "violet" },
  { label: "Assets", sub: "Devices and identities", to: "/assets", icon: "server", tone: "neutral" },
  { label: "Query console", sub: "Search everything", to: "/search", icon: "search", tone: "neutral" },
  { label: "Alert rules", sub: "Notify on new risk", to: "/alerts/rules", icon: "bell", tone: "high" },
  { label: "Compliance", sub: "Framework coverage", to: "/compliance", icon: "file", tone: "low" },
  { label: "Risk configuration", sub: "Scoring and threshold", to: "/configure/risk", icon: "sliders", tone: "neutral" },
  { label: "AI ASM", sub: "Agents and NHIs", to: "/ai-asm", icon: "bot", tone: "pink" },
];
