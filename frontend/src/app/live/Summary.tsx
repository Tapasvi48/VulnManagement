/**
 * "Summary by": vulnerabilities summed by one field, overall or for one line of business
 * (GET /api/vulnerabilities/summary). The field list comes from the endpoint itself - node type,
 * OEM, domain, MSP, OS version, severity, priority, status, your own inventory fields and the extra
 * columns kept from uploaded inventories (`attr:<header>`).
 *
 * Each row: distinct vulnerabilities, open host × vulnerability pairs, hosts, and the severity and
 * priority split as stacked bars. Paged by the backend (50 a page); the column sort orders the
 * rows of the page shown (the endpoint returns them largest first). A row opens the vulnerability
 * list filtered to its value where that list has such a filter (line of business, node type, OEM,
 * severity, status).
 */
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { PageLoading, Seg, Spinner, cx } from "../ui/kit";
import { Icon } from "../ui/icons";
import * as api from "./api";
import { FieldSelect } from "./InventoryFields";
import { useJobEnded } from "./jobs";

const PAGE = 50;
const SEV = [["critical", "Critical", "var(--crit)"], ["high", "High", "var(--high)"], ["medium", "Medium", "var(--med)"], ["low", "Low", "var(--low)"]] as const;
const PRIO = [...SEV, ["unscored", "Not scored", "var(--line-2, var(--line))"]] as const;
const BASE_FIELDS: api.DedupFieldOption[] = [
  { key: "lob", label: "Line of business", source: "scan" }, { key: "node_type", label: "Node type", source: "inventory" },
  { key: "max_severity", label: "Severity", source: "scan" }, { key: "priority_bucket", label: "Priority", source: "scan" },
];

/** The vulnerability list's own URL filters for a summary value (null: the list has no such filter). */
function drillParams(groupBy: string, v: string | null): Record<string, string> | null {
  switch (groupBy) {
    case "lob": return v ? { lob: v } : null;
    case "node_type": return { nodeType: v ?? "Unknown" };
    case "oem": return { oem: v ?? "Unknown" };
    case "max_severity": return v ? { severity: v.toLowerCase() } : null;
    // The list's statuses: resolved, in progress (a solution is being applied) and open.
    case "solution_status": return v ? { status: v === "resolved" ? "resolved" : v === "solution_available" ? "in_progress" : "open" } : null;
    default: return null;
  }
}

/** A stacked bar of counts (severity or priority split), with the numbers in its tooltip. */
function SplitBar({ parts, counts }: { parts: readonly (readonly [string, string, string])[]; counts: Record<string, number> }) {
  const total = parts.reduce((a, [k]) => a + (counts[k] ?? 0), 0);
  const tip = parts.filter(([k]) => counts[k]).map(([k, l]) => `${l}: ${(counts[k] ?? 0).toLocaleString()}`).join(" · ") || "None";
  return (
    <span className="sb-bar" title={tip} aria-label={tip} role="img">
      {total ? parts.map(([k, , c]) => (counts[k] ? <i key={k} style={{ flexGrow: counts[k], background: c }} /> : null)) : <i style={{ flexGrow: 1, background: "var(--line)" }} />}
    </span>
  );
}

type SortKey = "value" | "vulnerabilities" | "open_instances" | "hosts" | "sev" | "prio";

export function SummaryBy({ lob, defaultGroupBy = "lob", title }: { lob?: { id: string; name: string }; defaultGroupBy?: string; title?: ReactNode }) {
  const nav = useNavigate();
  const [groupBy, setGroupBy] = useState(defaultGroupBy);
  const [status, setStatus] = useState<"open" | "all">("open");
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<api.VulnSummary | null>(null);
  const [fields, setFields] = useState<api.DedupFieldOption[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [sort, setSort] = useState<{ key: SortKey; dir: "asc" | "desc" } | null>(null);
  const [tick, setTick] = useState(0);
  useJobEnded((j) => { if (/^(regroup|rename|prioritize)/.test(j.kind)) setTick((n) => n + 1); });

  useEffect(() => {
    let alive = true;
    setLoading(true); setError(null);
    api.vulns.summary({ group_by: groupBy, lob: lob?.id, status, limit: PAGE, offset })
      .then((d) => { if (!alive) return; setData(d); if (d.fields?.length) setFields(d.fields.filter((f) => !(lob && f.key === "lob"))); })
      .catch((e) => { if (alive) setError(e instanceof Error ? e.message : String(e)); })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [groupBy, status, offset, lob?.id, tick]);

  const options = fields.length ? fields : BASE_FIELDS.filter((f) => !(lob && f.key === "lob"));
  const opts = options.some((f) => f.key === groupBy) ? options : [{ key: groupBy, label: data?.label ?? groupBy, source: "scan" }, ...options];
  const label = data?.label ?? opts.find((f) => f.key === groupBy)?.label ?? groupBy;
  const rows = useMemo(() => {
    const list = [...(data?.rows ?? [])];
    if (!sort) return list;
    const d = sort.dir === "asc" ? 1 : -1;
    const sevScore = (r: api.SummaryRow) => r.by_severity.critical * 1e9 + r.by_severity.high * 1e6 + r.by_severity.medium * 1e3 + r.by_severity.low;
    const prioScore = (r: api.SummaryRow) => r.by_priority.critical * 1e9 + r.by_priority.high * 1e6 + r.by_priority.medium * 1e3 + r.by_priority.low;
    return list.sort((a, b) => {
      switch (sort.key) {
        case "value": return d * (a.value ?? "").localeCompare(b.value ?? "");
        case "sev": return d * (sevScore(a) - sevScore(b));
        case "prio": return d * (prioScore(a) - prioScore(b));
        default: return d * (a[sort.key] - b[sort.key]);
      }
    });
  }, [data, sort]);
  const total = data?.total_rows ?? 0;
  const drillable = drillParams(groupBy, "x") !== null;
  const drill = (r: api.SummaryRow) => {
    const p = drillParams(groupBy, r.value);
    if (!p) return;
    const q = new URLSearchParams({ tab: "unified", ...p });
    if (lob && !p.lob) q.set("lob", lob.id);
    if (status === "open" && !p.status) q.set("status", "unresolved");
    nav(`/vulnerabilities?${q.toString()}`);
  };
  const th = (key: SortKey, text: ReactNode, num?: boolean, hint?: string) => {
    const on = sort?.key === key;
    return (
      <th className={cx("sortable", num && "num")} title={hint} aria-sort={on ? (sort!.dir === "asc" ? "ascending" : "descending") : undefined} style={{ cursor: "pointer" }}
        onClick={() => setSort(on ? (sort!.dir === "desc" ? { key, dir: "asc" } : null) : { key, dir: key === "value" ? "asc" : "desc" })}>
        <span className="row" style={{ gap: 4, justifyContent: num ? "flex-end" : undefined }}>{text}<Icon name={on ? (sort!.dir === "asc" ? "chevronUp" : "chevronDown") : "sort"} size={12} style={{ opacity: on ? 1 : 0.4 }} /></span>
      </th>
    );
  };

  return (
    <section className="card">
      <div className="card-head">
        <div className="grow">
          <h3>{title ?? "Summary by"} {label.toLowerCase()}</h3>
          <div className="sub">{lob ? `Vulnerabilities of ${lob.name}` : "Every vulnerability"} summed by {label.toLowerCase()}{drillable ? " · click a row to list them" : ""}</div>
        </div>
        {loading && data && <span className="inline-loading" role="status"><Spinner size="sm" />Updating…</span>}
        <FieldSelect fields={opts} value={groupBy} onChange={(k) => { setGroupBy(k); setOffset(0); setSort(null); }} ariaLabel="Summary by" />
        <Seg size="sm" value={status} onChange={(v) => { setStatus(v); setOffset(0); }} options={[{ value: "open", label: "Open" }, { value: "all", label: "All" }]} />
      </div>
      <div className="card-body">
        {error && <div className="lv-status error" role="alert"><Icon name="alert" size={15} className="lv-status-ico" /><span className="lv-status-msg"><b>Could not load the summary.</b> {error}</span><button className="btn sm" onClick={() => setTick((n) => n + 1)}><Icon name="refresh" size={14} /> Retry</button></div>}
        {!error && !data && <PageLoading compact label={`Summing the vulnerabilities by ${label.toLowerCase()}…`} />}
        {data && (
          <div className="tbl-wrap">
            <table className="lv-table sb-table" aria-busy={loading}>
              <thead><tr>
                {th("value", label)}
                {th("vulnerabilities", "Vulnerabilities", true, "Distinct unified vulnerabilities")}
                {th("open_instances", "Open instances", true, "Open host × vulnerability pairs")}
                {th("hosts", "Hosts", true)}
                {th("sev", "Severity")}
                {th("prio", "Priority")}
              </tr></thead>
              <tbody className={cx(loading && "la-loading")}>
                {rows.map((r) => (
                  <tr key={r.value ?? "\u0000blank"} className={cx(drillable && drillParams(groupBy, r.value) && "clickable")} onClick={() => drill(r)}>
                    <td className="sb-val">{r.value === null ? <span className="badge tone-med">Blank</span> : <span className="strong ellipsis" title={r.value}>{r.value}</span>}</td>
                    <td className="num mono">{r.vulnerabilities.toLocaleString()}</td>
                    <td className="num mono">{r.open_instances.toLocaleString()}</td>
                    <td className="num mono">{r.hosts.toLocaleString()}</td>
                    <td><span className="row" style={{ gap: 8 }}><SplitBar parts={SEV} counts={r.by_severity} /><span className="faint xs mono">{r.by_severity.critical ? `${r.by_severity.critical} C` : ""}{r.by_severity.high ? ` ${r.by_severity.high} H` : ""}</span></span></td>
                    <td><span className="row" style={{ gap: 8 }}><SplitBar parts={PRIO} counts={r.by_priority} />{r.by_priority.unscored > 0 && <span className="faint xs mono" title="Not scored yet">{r.by_priority.unscored} unscored</span>}</span></td>
                  </tr>
                ))}
                {!rows.length && <tr><td colSpan={6} className="muted small">No vulnerabilities{status === "open" ? " open" : ""}{lob ? ` in ${lob.name}` : ""}.</td></tr>}
              </tbody>
            </table>
          </div>
        )}
        {data && total > PAGE && (
          <div className="tbl-foot">
            <span>{(offset + 1).toLocaleString()}–{Math.min(total, offset + PAGE).toLocaleString()} of {total.toLocaleString()} values{sort ? " · sorted within this page" : ""}</span>
            <div className="spacer" />
            <button className="icon-btn sm" disabled={offset === 0 || loading} onClick={() => setOffset(Math.max(0, offset - PAGE))} aria-label="Previous page"><Icon name="chevronLeft" size={14} /></button>
            <button className="icon-btn sm" disabled={offset + PAGE >= total || loading} onClick={() => setOffset(offset + PAGE)} aria-label="Next page"><Icon name="chevronRight" size={14} /></button>
          </div>
        )}
        {data && !drillable && rows.length > 0 && <div className="faint xs" style={{ marginTop: 8 }}>The vulnerability list has no filter for {label.toLowerCase()}, so these rows do not open it.</div>}
      </div>
    </section>
  );
}
