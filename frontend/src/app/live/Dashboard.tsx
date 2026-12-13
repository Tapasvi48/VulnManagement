/**
 * Live mode: the backend's own dashboard numbers (GET /api/dashboard/metrics and /api/dashboard/ciso)
 * on Home, so the headline figures match what the API reports: open, prioritized, SLA state,
 * this week / month, the weekly opened-vs-closed trend and the per-LOB rows.
 */
import { useNavigate } from "react-router-dom";
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Legend } from "recharts";
import { liveDataSlice, isLive } from "./sync";
import { LiveBadge } from "./ui";

const n = (x: number | null | undefined) => (x === null || x === undefined ? "—" : x.toLocaleString());

export function LiveDashboard() {
  const nav = useNavigate();
  const m = liveDataSlice.useSelect((d) => d.metrics);
  const c = liveDataSlice.useSelect((d) => d.ciso);
  const counts = liveDataSlice.useSelect((d) => d.counts);
  if (!isLive() || !m || !c) return null;
  const trend = c.trend.map((t) => ({ week: new Date(t.week_start).toLocaleDateString(undefined, { day: "numeric", month: "short" }), Opened: t.opened, Closed: t.closed }));
  const kpis: [string, string, string, string?][] = [
    ["Open vulnerabilities", n(m.total_open), `${n(m.open_critical)} critical · ${n(m.open_high)} high`, "/vulnerabilities?tab=unified"],
    ["Prioritized", n(counts?.prioritized), `score ≥ ${counts?.prioritize_threshold ?? "—"} · ${n((counts as { excepted?: number } | undefined)?.excepted)} excepted`, "/vulnerabilities?tab=prioritized"],
    ["Past SLA", n(c.overdue), `${n(c.due_soon)} due soon · ${n(c.within_sla)} within SLA`, "/remediation/deadlines"],
    ["Fixed this month", n(c.remediated_this_month), `${n(c.new_this_month)} new · rate ${c.remediation_rate === null ? "—" : `${Math.round(c.remediation_rate * 100)}%`}`],
    ["Hosts with open findings", n(m.hosts_with_open), `of ${n(m.total_hosts)} hosts · ${n(c.assets_stale_30d)} not scanned in 30 days`, "/assets"],
    ["Exceptions", n(c.exceptions), `${n(c.exceptions_expiring_30d)} expiring in 30 days`, "/remediation/exceptions"],
  ];
  return (
    <section className="lv-panel" aria-label="Backend dashboard">
      <div className="lv-panel-head"><h3>Estate today</h3><LiveBadge title="Figures from the backend's dashboard endpoints" /><span className="spacer" /><span className="faint xs">as of {new Date(c.as_of).toLocaleString()}</span></div>
      <div className="lv-kpis">
        {kpis.map(([label, value, meta, to]) => (
          <button key={label} className="lv-kpi" onClick={to ? () => nav(to) : undefined} disabled={!to}>
            <span className="lv-kpi-v">{value}</span><span className="lv-kpi-l">{label}</span><span className="lv-kpi-m">{meta}</span>
          </button>
        ))}
      </div>
      <div className="lv-dash">
        <div style={{ minWidth: 0 }}>
          <div className="small strong">Opened vs closed, by week</div>
          <div style={{ height: 180 }}>
            {trend.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={trend} margin={{ top: 8, right: 4, left: -16, bottom: 0 }}>
                  <XAxis dataKey="week" tick={{ fontSize: 11 }} />
                  <YAxis tick={{ fontSize: 11 }} allowDecimals={false} />
                  <Tooltip />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="Opened" fill="var(--high)" isAnimationActive={false} />
                  <Bar dataKey="Closed" fill="var(--low)" isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            ) : <div className="faint small">No weekly history yet.</div>}
          </div>
        </div>
        <div style={{ minWidth: 0 }}>
          <div className="small strong">By line of business</div>
          <table className="lv-table">
            <thead><tr><th>LOB</th><th>Open</th><th>Critical</th><th>High</th><th>Fixed</th></tr></thead>
            <tbody>{m.lob_rows.map((r) => (
              <tr key={r.key} className="lv-click" onClick={() => nav(`/vulnerabilities?lob=${encodeURIComponent(r.key)}`)}>
                <td>{r.key}</td><td>{n(r.open)}</td><td>{n(r.open_critical)}</td><td>{n(r.open_high)}</td><td>{n(r.remediated)}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
