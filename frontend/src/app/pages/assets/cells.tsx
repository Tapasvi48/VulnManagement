/** Cell renderers and column builders shared by the explorer, smart classes and search results. */
import type { ReactNode } from "react";
import { ago, personName, riskPct, STATUS_LABEL, type VulnStatus } from "../../data/core";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { CvssPill, SeverityBadge, type Column } from "../../ui/kit";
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

/** Risk out of 100 with a small bar. Accepts 0-100 (records) or 0-1 (live scores, pass `fraction`). */
export function RiskScore({ value, fraction, width = 48, suffix }: { value: number; fraction?: boolean; width?: number; suffix?: boolean }) {
  const pct = fraction ? riskPct(value) : Math.round(Math.max(0, Math.min(100, value)));
  const c = pct >= 80 ? "var(--crit)" : pct >= 60 ? "var(--high)" : pct >= 40 ? "#d4a106" : "var(--low)";
  return (
    <span className="row as-risk" style={{ gap: 8 }} title={`Risk ${pct} out of 100`}>
      {width > 0 && <span className="progress" style={{ width }}><div style={{ width: `${pct}%`, background: c }} /></span>}
      <span className="mono small num strong" style={{ minWidth: 22 }}>{pct}{suffix && <span className="faint" style={{ fontWeight: 400 }}>/100</span>}</span>
    </span>
  );
}

export const EDR_SHORT: Record<string, string> = { "CrowdStrike Falcon": "Falcon", "Microsoft Defender": "Defender", "Microsoft Defender for Endpoint": "Defender", SentinelOne: "SentinelOne" };
/** EDR product with its company mark (e.g. CrowdStrike mark + "Falcon"), or a subtle red-outline "No EDR" badge. */
export function EdrPill({ installed, product, full }: { installed?: boolean; product?: string; full?: boolean }) {
  if (installed === undefined) return dash;
  if (!installed) return <span className="as-edr-none" title="No EDR agent on this device"><Icon name="alert" size={12} />No EDR</span>;
  const p = product ?? "EDR agent";
  return <span className="as-edr-ok" title={`${p} agent reporting`}><BrandIcon name={p} size={15} /><span className="ellipsis">{full ? p : EDR_SHORT[p] ?? p}</span></span>;
}

/** Company mark + name for an OEM, vendor or source. */
export function BrandName({ name, max = 160, size = 15 }: { name?: string; max?: number; size?: number }) {
  if (!name) return dash;
  return <span className="as-brand" style={{ maxWidth: max }} title={name}><BrandIcon name={name} size={size} /><span className="ellipsis">{name}</span></span>;
}

/** Row of source marks (hover shows the names). */
export function SourceMarks({ sources, max = 4 }: { sources?: string[]; max?: number }) {
  if (!sources?.length) return dash;
  return (
    <span className="as-srcs" title={sources.join(", ")}>
      {sources.slice(0, max).map((s) => <BrandIcon key={s} name={s} size={16} />)}
      {sources.length > max && <span className="faint xs">+{sources.length - max}</span>}
      {sources.length === 1 && <span className="small ellipsis">{sources[0]}</span>}
    </span>
  );
}

export const HOST_ICON: Record<string, string> = { "Virtual machine": "layers", "KVM host": "server", "Bare metal": "cpu", "Container host": "package", "Cloud instance": "cloud", Endpoint: "laptop" };
export function HostType({ value }: { value?: string }) {
  if (!value) return dash;
  return <span className="row as-host" style={{ gap: 6 }}><Icon name={HOST_ICON[value] ?? "server"} size={14} /><span>{value}</span></span>;
}

/** "12 open · 3 crit" for an asset row. */
export function VulnCounts({ open, crit, high }: { open?: number; crit?: number; high?: number }) {
  if (open === undefined) return dash;
  if (!open) return <span className="faint small">0</span>;
  return (
    <span className="row" style={{ gap: 6 }}>
      <span className="mono small strong">{open}</span>
      {!!crit && <span className="badge sev-critical as-cnt" title={`${crit} critical`}>{crit} C</span>}
      {!!high && <span className="badge sev-high as-cnt" title={`${high} high`}>{high} H</span>}
    </span>
  );
}

export function renderCell(key: string, r: Rec): ReactNode {
  const v = r[key];
  switch (key) {
    case "displayName":
      return <span className="row" style={{ gap: 8, maxWidth: 240 }} title={r.displayName}><ClassIcon cls={r._class} /><span className="ellipsis strong" style={{ fontWeight: 500 }}>{r.displayName}</span></span>;
    case "_class": return <span className="tag class">{String(v)}</span>;
    case "_type": return <span className="badge outline" style={{ fontWeight: 500 }}>{String(v)}</span>;
    case "deviceId": return v ? <span className="ellipsis mono small" style={{ display: "inline-block", maxWidth: 150, verticalAlign: "middle" }} title={String(v)}>{String(v)}</span> : dash;
    case "macAddress": return v ? <span className="mono small">{String(v)}</span> : dash;
    case "ip": return v ? (
      <span className="row" style={{ gap: 6 }}>
        <span className="mono small">{String(v)}</span>
        {Number(r.sharedIpCount ?? 0) > 0 && <span className="badge outline as-shared" title={`${r.sharedIpCount} other asset${Number(r.sharedIpCount) === 1 ? "" : "s"} report this IP. They are kept separate: assets are never merged on IP.`}>shared</span>}
      </span>
    ) : dash;
    case "edrInstalled": return <EdrPill installed={v as boolean | undefined} product={r.edrProduct as string | undefined} />;
    case "edrProduct": return v ? <EdrPill installed product={String(v)} full /> : <span className="faint">None</span>;
    case "sources": return <SourceMarks sources={Array.isArray(v) ? v.map(String) : v ? [String(v)] : []} />;
    case "oem": return <BrandName name={v ? String(v) : undefined} />;
    case "hostType": return <HostType value={v as string | undefined} />;
    case "nodeType": return v ? <span className="ellipsis" style={{ display: "inline-block", maxWidth: 160, verticalAlign: "middle" }} title={String(v)}>{String(v)}</span> : dash;
    case "lob": return v ? <span className="ellipsis" style={{ display: "inline-block", maxWidth: 150, verticalAlign: "middle" }} title={String(v)}>{String(v)}</span> : dash;
    case "identityKey": case "hypervisorName": return v ? <span className="ellipsis mono small" style={{ display: "inline-block", maxWidth: 200, verticalAlign: "middle" }} title={String(v)}>{String(v)}</span> : dash;
    case "sharedIpCount": return Number(v ?? 0) > 0 ? <span className="badge outline" title="Other assets with the same IP, kept separate">{String(v)} other</span> : v === undefined ? dash : <span className="faint small">0</span>;
    case "topVuln": return v ? (
      <span className="row" style={{ gap: 6 }} title={`Riskiest open vulnerability: ${v} · risk ${r.maxRisk}/100`}>
        {r.topVulnSeverity ? <span className={`status-dot as-sevdot-${String(r.topVulnSeverity).toLowerCase()}`} /> : null}
        <span className="mono small">{String(v)}</span>
        <span className="faint small mono">{String(r.maxRisk)}</span>
      </span>
    ) : dash;
    case "criticality": return typeof v === "number" ? <CritPill value={v} /> : dash;
    case "severity": return v ? <SeverityBadge severity={String(v)} /> : dash;
    case "cvss": return typeof v === "number" ? <CvssPill score={v} /> : dash;
    case "risk": case "maxRisk": return typeof v === "number" ? <RiskScore value={v} width={44} /> : dash;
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
    case "openVulnCount": return <VulnCounts open={v as number | undefined} crit={r.criticalVulnCount as number | undefined} high={r.highVulnCount as number | undefined} />;
    case "criticalVulnCount": case "highVulnCount": case "kevCount": case "vulnCount": case "assetCount": case "findingsCount":
      if (v === undefined) return dash;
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
  if (key === "topVuln") return Number(r.maxRisk ?? -1);
  if (key === "openVulnCount") return v === undefined ? -1 : Number(v) * 10000 + Number(r.criticalVulnCount ?? 0) * 100 + Number(r.highVulnCount ?? 0);
  if (key === "edrInstalled") return v === undefined ? -1 : v ? 1 : 0;
  if (v === undefined && PROP_BY_KEY.get(key)?.type === "number") return -1;
  if (typeof v === "number") return v;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (Array.isArray(v)) return v.join(",");
  return v === undefined || v === null ? "" : String(v).toLowerCase();
}

/** Friendly column headers for the columns people scan most; the rest keep their property name. */
export const HEADER: Record<string, string> = {
  nodeType: "Node type", oem: "OEM", lob: "Line of business", edrInstalled: "EDR", edrProduct: "EDR product", hostType: "Host type", openVulnCount: "Open vulns",
  topVuln: "Riskiest vuln", maxRisk: "Risk /100", risk: "Risk /100", hypervisorName: "KVM host", sharedIpCount: "Shared IP", identityKey: "Identity key", ip: "ipAddress",
  criticalVulnCount: "Critical", highVulnCount: "High",
};
export const headerFor = (k: string) => HEADER[k] ?? PROP_BY_KEY.get(k)?.label ?? k;

export function columnsFor(keys: string[]): Column<Rec>[] {
  return keys.map((k) => ({
    key: k,
    header: headerFor(k),
    render: (r: Rec) => renderCell(k, r),
    sort: (r: Rec) => sortValue(k, r),
  }));
}

/** Rows for Copy as CSV. */
export function csvRows(rows: Rec[], keys: string[]) {
  return rows.map((r) => Object.fromEntries(keys.map((k) => [headerFor(k), k === "edrInstalled" && r.edrInstalled ? String(r.edrProduct ?? "Installed") : fmtValue(k, r[k])])));
}
