/** Cell renderers and column builders shared by the explorer, smart classes and search results. */
import type { ReactNode } from "react";
import { ago, personName, STATUS_LABEL, type VulnStatus } from "../../data/core";
import { Icon } from "../../ui/icons";
import { CvssPill, RiskBar, SeverityBadge, type Column } from "../../ui/kit";
import { CLASS_COLOR, CLASS_ICON, fmtValue, PROP_BY_KEY, type Rec } from "./model";

export function ClassIcon({ cls, size = 18 }: { cls: string; size?: number }) {
  const c = CLASS_COLOR[cls] ?? "#71717a";
  return (
    <span className="as-cls-ico" style={{ width: size, height: size, background: c }}>
      <Icon name={CLASS_ICON[cls] ?? "layers"} size={Math.round(size * 0.66)} stroke={2.2} />
    </span>
  );
}

export function CritPill({ value }: { value: number }) {
  const tone = value >= 5 ? "crit" : value >= 4 ? "high" : value >= 3 ? "med" : "neutral";
  return <span className={`badge tone-${tone} mono`} title={`Criticality ${value} of 5`} style={{ minWidth: 28, justifyContent: "center" }}>{value}</span>;
}

const dash = <span className="faint">—</span>;

export function renderCell(key: string, r: Rec): ReactNode {
  const v = r[key];
  switch (key) {
    case "displayName":
      return <span className="row" style={{ gap: 8, maxWidth: 240 }}><ClassIcon cls={r._class} /><span className="ellipsis strong" style={{ fontWeight: 500 }}>{r.displayName}</span></span>;
    case "_class": return <span className="tag class">{String(v)}</span>;
    case "_type": return <span className="badge outline" style={{ fontWeight: 500 }}>{String(v)}</span>;
    case "deviceId": return v ? <span className="ellipsis mono small" style={{ display: "inline-block", maxWidth: 150, verticalAlign: "middle" }} title={String(v)}>{String(v)}</span> : dash;
    case "macAddress": case "ip": return v ? <span className="mono small">{String(v)}</span> : dash;
    case "criticality": return typeof v === "number" ? <CritPill value={v} /> : dash;
    case "severity": return v ? <SeverityBadge severity={String(v)} /> : dash;
    case "cvss": return typeof v === "number" ? <CvssPill score={v} /> : dash;
    case "risk": case "maxRisk": return typeof v === "number" ? <RiskBar value={v} width={56} /> : dash;
    case "epss": return typeof v === "number" ? <span className="mono small">{(v * 100).toFixed(1)}%</span> : dash;
    case "kev": return v ? <span className="badge tone-crit">KEV</span> : <span className="muted">No</span>;
    case "status": return v ? <span className={`badge tone-${v === "resolved" ? "low" : v === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[v as VulnStatus] ?? String(v)}</span> : dash;
    case "lastSeen": case "firstSeen": return v ? <span title={new Date(String(v)).toLocaleString()}>{ago(String(v))}</span> : dash;
    case "owner": return v ? <span className="ellipsis" style={{ display: "inline-block", maxWidth: 160, verticalAlign: "middle" }}>{personName(String(v))}</span> : <span className="faint">Unassigned</span>;
    case "mfa": return v === undefined ? dash : v ? <span className="badge tone-low">Enabled</span> : <span className="badge tone-crit">Disabled</span>;
    case "privileged": return v === undefined ? dash : v ? <span className="badge tone-high">Privileged</span> : <span className="muted">No</span>;
    case "nhi": return v === undefined ? dash : v ? <span className="badge tone-violet">Non-human</span> : <span className="muted">Human</span>;
    case "aiPlatform": return v ? <span className="badge tone-pink"><Icon name="bot" size={12} />{String(v)}</span> : dash;
    case "tags": return Array.isArray(v) && v.length ? <span className="row" style={{ gap: 4 }}>{v.slice(0, 3).map((t) => <span key={String(t)} className="tag">{String(t)}</span>)}{v.length > 3 && <span className="faint small">+{v.length - 3}</span>}</span> : dash;
    case "title": return <span className="ellipsis" style={{ display: "inline-block", maxWidth: 320, verticalAlign: "middle" }} title={String(v)}>{String(v)}</span>;
    case "openVulnCount": case "criticalVulnCount": case "kevCount": case "vulnCount": case "assetCount": case "findingsCount":
      return <span className={`mono small${key === "criticalVulnCount" && Number(v) > 0 ? " as-crit-num" : ""}`}>{String(v ?? 0)}</span>;
    default: {
      const s = fmtValue(key, v);
      return s ? s : dash;
    }
  }
}

export function sortValue(key: string, r: Rec): string | number {
  const v = r[key];
  if (key === "severity") return ({ Critical: 4, High: 3, Medium: 2, Low: 1 } as Record<string, number>)[String(v)] ?? 0;
  if (typeof v === "number") return v;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (Array.isArray(v)) return v.join(",");
  return v === undefined || v === null ? "" : String(v).toLowerCase();
}

export function columnsFor(keys: string[]): Column<Rec>[] {
  return keys.map((k) => ({
    key: k,
    header: PROP_BY_KEY.get(k)?.label ?? k,
    render: (r: Rec) => renderCell(k, r),
    sort: (r: Rec) => sortValue(k, r),
  }));
}

/** Rows for Copy as CSV. */
export function csvRows(rows: Rec[], keys: string[]) {
  return rows.map((r) => Object.fromEntries(keys.map((k) => [PROP_BY_KEY.get(k)?.label ?? k, fmtValue(k, r[k])])));
}
