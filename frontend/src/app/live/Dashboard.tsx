/**
 * Live mode: the backend's own dashboard numbers (GET /api/dashboard/metrics and /api/dashboard/ciso)
 * on Home, so the headline figures match what the API reports: open, prioritized, SLA state,
 * this week / month, the weekly opened-vs-closed trend and the per-LOB rows. Below them, "By scan
 * date" (GET /api/dashboard/scan-metrics): new / fixed / ageing / time to fix and the weekly trend,
 * dated by when the scans found and stopped finding each vulnerability on each host - not when a
 * file was uploaded.
 */
import { useNavigate } from "react-router-dom";
import { ResponsiveContainer, AreaChart, Area, ComposedChart, Bar, Line, CartesianGrid, XAxis, YAxis, Tooltip, Legend } from "recharts";
import type { ScanMetrics } from "./api";
import { Icon } from "../ui/icons";
import { liveDataSlice, liveStatusSlice, isLive } from "./sync";
import { PageLoading } from "../ui/kit";
import { LiveBadge } from "./ui";

const n = (x: number | null | undefined) => (x === null || x === undefined ? "—" : x.toLocaleString());

const SEV = [
  { key: "critical", label: "Critical", color: "var(--crit)" },
  { key: "high", label: "High", color: "var(--high)" },
  { key: "medium", label: "Medium", color: "var(--med)" },
  { key: "low", label: "Low", color: "var(--low)" },
];
const pct = (a: number, b: number) => (b > 0 ? Math.round((a / b) * 100) : 0);

/** A ring gauge, 0-100. */
function Ring({ value, color, size = 58 }: { value: number; color: string; size?: number }) {
  const r = (size - 8) / 2, c = 2 * Math.PI * r, v = Math.max(0, Math.min(100, value));
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="et-ring" aria-hidden>
      <circle cx={size / 2} cy={size / 2} r={r} className="trk" />
      <circle cx={size / 2} cy={size / 2} r={r} stroke={color} strokeDasharray={c} strokeDashoffset={c * (1 - v / 100)} strokeLinecap="round" transform={`rotate(-90 ${size / 2} ${size / 2})`} />
      <text x="50%" y="50%" dominantBaseline="central" textAnchor="middle">{v}%</text>
    </svg>
  );
}

/** A segmented bar with its legend. */
function Segments({ parts }: { parts: { label: string; value: number; color: string }[] }) {
  const total = parts.reduce((a, p) => a + p.value, 0);
  return (
    <div className="et-seg-wrap">
      <div className="et-seg">{total > 0 ? parts.filter((p) => p.value > 0).map((p) => <span key={p.label} title={`${p.label}: ${p.value.toLocaleString()}`} style={{ width: `${(p.value / total) * 100}%`, background: p.color }} />) : <span style={{ width: "100%", background: "var(--surface-3)" }} />}</div>
      <div className="et-legend">{parts.map((p) => <span key={p.label}><i style={{ background: p.color }} />{p.label} <b>{p.value.toLocaleString()}</b></span>)}</div>
    </div>
  );
}

export function LiveDashboard() {
  const nav = useNavigate();
  const m = liveDataSlice.useSelect((d) => d.metrics);
  const c = liveDataSlice.useSelect((d) => d.ciso);
  const counts = liveDataSlice.useSelect((d) => d.counts);
  const sm = liveDataSlice.useSelect((d) => d.scanMetrics);
  const st = liveStatusSlice.useSelect((s) => s.dashboard?.state);
  if (!isLive()) return null;
  // Until the first numbers arrive: a loading panel (a failed load shows in the route banner above).
  if (!m || !c) {
    return st === "error" ? null : (
      <section className="lv-panel et" aria-label="Estate today">
        <div className="lv-panel-head"><h3>Estate today</h3><LiveBadge title="Figures from the backend's dashboard endpoints" /></div>
        <PageLoading label="Loading the dashboard figures from the backend…" />
      </section>
    );
  }
  const trend = c.trend.map((t) => ({ week: new Date(t.week_start).toLocaleDateString(undefined, { day: "numeric", month: "short" }), Opened: t.opened, Closed: t.closed }));
  const sev = new Map(m.open_by_severity.map((b) => [b.key.toLowerCase(), b.count]));
  const sevParts = SEV.map((s) => ({ label: s.label, color: s.color, value: sev.get(s.key) ?? (s.key === "critical" ? m.open_critical : s.key === "high" ? m.open_high : 0) }));
  const slaTotal = c.overdue + c.due_soon + c.within_sla;
  // remediation_rate is already a percentage (0-100).
  const rate = c.remediation_rate === null ? null : Math.round(c.remediation_rate);
  const excepted = (counts as { excepted?: number } | undefined)?.excepted;
  const maxOpen = Math.max(1, ...m.lob_rows.map((r) => r.open));
  const go = (to: string) => () => nav(to);
  return (
    <section className="lv-panel et" aria-label="Estate today">
      <div className="lv-panel-head">
        <h3>Estate today</h3><LiveBadge title="Figures from the backend's dashboard endpoints" />
        <span className="spacer" /><span className="faint xs">as of {new Date(c.as_of).toLocaleString()}</span>
      </div>

      <div className="et-grid">
        <button className="et-card hero" onClick={go("/vulnerabilities?tab=unified")}>
          <div className="et-top"><span className="et-ico crit"><Icon name="shield" size={16} /></span><span className="et-l">Open vulnerabilities</span></div>
          <div className="et-v">{n(m.total_open)}</div>
          <Segments parts={sevParts} />
        </button>

        <button className="et-card" onClick={go("/vulnerabilities?tab=prioritized")}>
          <div className="et-top"><span className="et-ico accent"><Icon name="target" size={16} /></span><span className="et-l">Prioritized</span></div>
          <div className="et-v">{n(counts?.prioritized)}</div>
          <div className="et-m">Score {counts?.prioritize_threshold ?? "—"} or more{excepted ? ` · ${n(excepted)} excepted` : ""}</div>
          <div className="et-bar"><span style={{ width: `${pct(counts?.prioritized ?? 0, m.total_open)}%`, background: "var(--accent)" }} /></div>
          <div className="et-m">{pct(counts?.prioritized ?? 0, m.total_open)}% of open</div>
        </button>

        <button className="et-card" onClick={go("/vulnerabilities?tab=prioritized")} disabled={!c.exploited_open}>
          <div className="et-top"><span className="et-ico crit"><Icon name="alert" size={16} /></span><span className="et-l">Known exploited, open</span></div>
          <div className="et-v" style={{ color: c.exploited_open ? "var(--crit)" : undefined }}>{n(c.exploited_open)}</div>
          <div className="et-m">{n(c.unique_cves_open)} unique CVEs open</div>
        </button>

        <button className="et-card" onClick={go("/remediation/deadlines")}>
          <div className="et-top"><span className="et-ico high"><Icon name="clock" size={16} /></span><span className="et-l">SLA</span>
            <span className="et-pill" style={{ marginLeft: "auto" }}>{pct(c.within_sla, slaTotal)}% within SLA</span></div>
          <Segments parts={[
            { label: "Past SLA", value: c.overdue, color: "var(--crit)" },
            { label: "Due soon", value: c.due_soon, color: "var(--high)" },
            { label: "Within SLA", value: c.within_sla, color: "var(--low)" },
          ]} />
        </button>

        <div className="et-card">
          <div className="et-top"><span className="et-ico low"><Icon name="checkCircle" size={16} /></span><span className="et-l">Fixed this month</span></div>
          <div className="row" style={{ gap: 12, alignItems: "center" }}>
            {rate !== null && <Ring value={rate} color="var(--low)" />}
            <div className="col" style={{ gap: 2 }}>
              <div className="et-v sm">{n(c.remediated_this_month)}</div>
              <div className="et-m">{n(c.new_this_month)} new this month</div>
              <div className="et-m">{n(c.remediated_this_week)} fixed this week</div>
            </div>
          </div>
        </div>

        <button className="et-card" onClick={go("/assets")}>
          <div className="et-top"><span className="et-ico med"><Icon name="server" size={16} /></span><span className="et-l">Hosts with open findings</span></div>
          <div className="et-v">{n(m.hosts_with_open)}<small> / {n(m.total_hosts)}</small></div>
          <div className="et-bar"><span style={{ width: `${pct(m.hosts_with_open, m.total_hosts)}%`, background: "var(--med)" }} /></div>
          <div className="et-m">{n(c.assets_stale_30d)} not scanned in 30 days</div>
        </button>

        <button className="et-card" onClick={go("/remediation/exceptions")}>
          <div className="et-top"><span className="et-ico neutral"><Icon name="file" size={16} /></span><span className="et-l">Exceptions</span></div>
          <div className="et-v">{n(c.exceptions)}</div>
          <div className="et-m" style={{ color: c.exceptions_expiring_30d ? "var(--high)" : undefined }}>{n(c.exceptions_expiring_30d)} expiring in 30 days</div>
        </button>
      </div>

      <div className="lv-dash">
        <div className="et-sub">
          <div className="et-sub-h"><span className="strong">Opened vs closed</span><span className="faint xs">by week</span></div>
          <div style={{ height: 190 }}>
            {trend.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trend} margin={{ top: 8, right: 6, left: -18, bottom: 0 }}>
                  <defs>
                    <linearGradient id="etOpened" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="var(--high)" stopOpacity={0.35} /><stop offset="100%" stopColor="var(--high)" stopOpacity={0} /></linearGradient>
                    <linearGradient id="etClosed" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="var(--low)" stopOpacity={0.35} /><stop offset="100%" stopColor="var(--low)" stopOpacity={0} /></linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--line)" />
                  <XAxis dataKey="week" tick={{ fontSize: 11 }} tickLine={false} axisLine={false} />
                  <YAxis tick={{ fontSize: 11 }} allowDecimals={false} tickLine={false} axisLine={false} />
                  <Tooltip />
                  <Legend wrapperStyle={{ fontSize: 12 }} iconType="circle" />
                  <Area type="monotone" dataKey="Opened" stroke="var(--high)" strokeWidth={2} fill="url(#etOpened)" isAnimationActive={false} />
                  <Area type="monotone" dataKey="Closed" stroke="var(--low)" strokeWidth={2} fill="url(#etClosed)" isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            ) : <div className="faint small">No weekly history yet.</div>}
          </div>
        </div>
        <div className="et-sub">
          <div className="et-sub-h"><span className="strong">By line of business</span><span className="faint xs">open · critical and high</span></div>
          {!m.lob_rows.length && <div className="faint small">No lines of business yet.</div>}
          <div className="et-lobs">
            {m.lob_rows.map((r) => (
              <button key={r.key} className="et-lob" onClick={go(`/vulnerabilities?lob=${encodeURIComponent(r.key)}`)}>
                <span className="nm ellipsis" title={r.key}>{r.key}</span>
                <span className="et-lob-bar" style={{ width: `${Math.max(4, (r.open / maxOpen) * 100)}%` }}>
                  <span style={{ flex: r.open_critical, background: "var(--crit)" }} />
                  <span style={{ flex: r.open_high, background: "var(--high)" }} />
                  <span style={{ flex: Math.max(0, r.open - r.open_critical - r.open_high), background: "var(--surface-3)" }} />
                </span>
                <span className="num mono">{n(r.open)}</span>
                <span className="faint xs fixed">{n(r.remediated)} fixed</span>
              </button>
            ))}
          </div>
        </div>
      </div>
      {sm && <ScanDated m={sm} go={go} />}
    </section>
  );
}

const days = (x: number | null | undefined) => (x === null || x === undefined ? "—" : `${x.toLocaleString()} d`);

/** Tops: the OEMs / node types holding the most open critical (then high) findings. */
function TopList({ title, rows }: { title: string; rows: ScanMetrics["top_oem"] }) {
  const max = Math.max(1, ...rows.map((r) => r.open));
  return (
    <div className="et-sub">
      <div className="et-sub-h"><span className="strong">{title}</span><span className="faint xs">open findings · critical and high</span></div>
      {!rows.length && <div className="faint small">Nothing open.</div>}
      <div className="et-lobs">
        {rows.map((r) => (
          <div key={r.key} className="et-lob" title={`${r.hosts.toLocaleString()} hosts with open findings`}>
            <span className="nm ellipsis" title={r.key}>{r.key}</span>
            <span className="et-lob-bar" style={{ width: `${Math.max(4, (r.open / max) * 100)}%` }}>
              <span style={{ flex: r.critical, background: "var(--crit)" }} />
              <span style={{ flex: r.high, background: "var(--high)" }} />
              <span style={{ flex: Math.max(0, r.open - r.critical - r.high), background: "var(--surface-3)" }} />
            </span>
            <span className="num mono">{n(r.critical)}</span>
            <span className="faint xs fixed">{n(r.open)} open</span>
          </div>
        ))}
      </div>
    </div>
  );
}

/** The scan-dated posture: every date is when a scan found / stopped finding it on a host. */
function ScanDated({ m, go }: { m: ScanMetrics; go: (to: string) => () => void }) {
  const trend = m.trend.map((t) => ({ week: new Date(t.week_start).toLocaleDateString(undefined, { day: "numeric", month: "short" }), New: t.new, Fixed: t.fixed, Open: t.open }));
  const old = m.ageing.filter((a) => a.key === "91-180" || a.key === "181+").reduce((x, a) => x + a.open, 0);
  const ageMax = Math.max(1, ...m.ageing.map((a) => a.open));
  return (
    <>
      <div className="lv-panel-head" style={{ marginTop: 18 }}>
        <h3>By scan date</h3>
        <span className="faint xs">findings per host, dated by the scans themselves{m.last_scan_at ? ` · last scan ${new Date(m.last_scan_at).toLocaleString()}` : ""}</span>
      </div>
      <div className="et-grid">
        <div className="et-card">
          <div className="et-top"><span className="et-ico high"><Icon name="alert" size={16} /></span><span className="et-l">New in {m.days} days</span></div>
          <div className="et-v">{n(m.new_instances)}</div>
          <div className="et-m">{n(m.new_unique)} new vulnerabilities</div>
        </div>
        <div className="et-card">
          <div className="et-top"><span className="et-ico low"><Icon name="checkCircle" size={16} /></span><span className="et-l">Fixed in {m.days} days</span></div>
          <div className="et-v">{n(m.fixed_instances)}</div>
          <div className="et-m">{n(m.fixed_unique)} vulnerabilities closed</div>
        </div>
        <div className="et-card">
          <div className="et-top"><span className="et-ico accent"><Icon name="clock" size={16} /></span><span className="et-l">Mean time to fix</span></div>
          <div className="et-v">{days(m.mttr_days)}</div>
          <div className="et-m">median {days(m.mttr_median_days)} · {n(m.fixed_last_90d)} fixed in 90 days</div>
        </div>
        <button className="et-card" onClick={go("/vulnerabilities?tab=unified")}>
          <div className="et-top"><span className="et-ico crit"><Icon name="shield" size={16} /></span><span className="et-l">Open over 90 days</span></div>
          <div className="et-v">{n(old)}</div>
          <div className="et-m">{n(m.reopened_open)} found again after a fix</div>
        </button>
      </div>
      <div className="lv-dash">
        <div className="et-sub">
          <div className="et-sub-h"><span className="strong">New vs fixed</span><span className="faint xs">by scan week · open at week end</span></div>
          <div style={{ height: 200 }}>
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={trend} margin={{ top: 8, right: 6, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--line)" />
                <XAxis dataKey="week" tick={{ fontSize: 11 }} tickLine={false} axisLine={false} />
                <YAxis yAxisId="l" tick={{ fontSize: 11 }} allowDecimals={false} tickLine={false} axisLine={false} />
                <YAxis yAxisId="r" orientation="right" tick={{ fontSize: 11 }} allowDecimals={false} tickLine={false} axisLine={false} />
                <Tooltip />
                <Legend wrapperStyle={{ fontSize: 12 }} iconType="circle" />
                <Bar yAxisId="l" dataKey="New" fill="var(--high)" isAnimationActive={false} />
                <Bar yAxisId="l" dataKey="Fixed" fill="var(--low)" isAnimationActive={false} />
                <Line yAxisId="r" type="monotone" dataKey="Open" stroke="var(--accent)" strokeWidth={2} dot={false} isAnimationActive={false} />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="et-sub">
          <div className="et-sub-h"><span className="strong">Age of open findings</span><span className="faint xs">since first found by a scan</span></div>
          <div className="et-lobs">
            {m.ageing.map((a) => (
              <div key={a.key} className="et-lob" title={a.label}>
                <span className="nm ellipsis">{a.label}</span>
                <span className="et-lob-bar" style={{ width: `${Math.max(4, (a.open / ageMax) * 100)}%` }}>
                  <span style={{ flex: a.critical, background: "var(--crit)" }} />
                  <span style={{ flex: a.high, background: "var(--high)" }} />
                  <span style={{ flex: Math.max(0, a.open - a.critical - a.high), background: "var(--surface-3)" }} />
                </span>
                <span className="num mono">{n(a.open)}</span>
                <span className="faint xs fixed">{n(a.critical)} critical</span>
              </div>
            ))}
          </div>
          <div className="faint xs">Time to fix by severity: {m.by_severity.map((r) => `${r.severity} ${days(r.mttr_days)}`).join(" · ")}</div>
        </div>
      </div>
      <div className="lv-dash" style={{ marginTop: 18 }}>
        <TopList title="OEMs by open critical" rows={m.top_oem} />
        <TopList title="Node types by open critical" rows={m.top_node_type} />
      </div>
    </>
  );
}
