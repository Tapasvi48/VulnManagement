import { easmFileUrl, isRemote } from "../../live/easm";
import { useEffect, useRef, type CSSProperties, type ReactNode } from "react";
import { Icon } from "../../ui/icons";
import { cx, copyText, toCsv, useToast, Select, Popover } from "../../ui/kit";
import { BrandIcon } from "../../ui/brands";
import { createSlice } from "../../data/store";
import { CATEGORIES, type Category, lobName, lobColor, SEVS, telcoClassify, type EaSev, type EaHost, type EaTarget, type Grade, type ScanPhase, type ScanLog, type Triage, type EaFinding, type AssetType, type TestingStatus, type Validation } from "../../data/easm";

/* ---------------------------------------------------------------- UI state shared by every EASM page */
export interface EntityRef { type: AssetType; id: string }
export const eaUi = createSlice<{ entity: EntityRef | null; back: EntityRef[]; finding: string | null; asset: string | null }>("easm3.ui", () => ({ entity: null, back: [], finding: null, asset: null }), { persist: false, live: "shared" });
/** Open an entity in the drawer; opening from inside the drawer keeps a back stack. */
export const openEntity = (type: AssetType, id: string) => eaUi.set((s) => ({ ...s, back: s.entity && (s.entity.type !== type || s.entity.id !== id) ? [...s.back, s.entity].slice(-8) : s.back, entity: { type, id } }));
export const closeEntity = () => eaUi.set((s) => ({ ...s, entity: null, back: [] }));
export const backEntity = () => eaUi.set((s) => ({ ...s, entity: s.back[s.back.length - 1] ?? null, back: s.back.slice(0, -1) }));
export const openHost = (id: string) => openEntity("ip", id);
export const openFinding = (id: string) => eaUi.set((s) => ({ ...s, finding: id }));
export const openAsset = (id: string) => eaUi.set((s) => ({ ...s, asset: id }));

export const SEV_COLOR: Record<EaSev, string> = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)", info: "var(--ink-4)" };
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
export const fmtN = (n: number) => n.toLocaleString();
export function agoShort(iso?: string) {
  if (!iso) return "—";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (Number.isNaN(s)) return "—";
  if (s < 0) { const d = -s / 86400; return d < 1 ? `in ${Math.max(1, Math.round(-s / 3600))}h` : `in ${Math.round(d)}d`; }
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
export const dateShort = (iso?: string) => (iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "—");
export const dateTime = (iso?: string) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");

/* ---------------------------------------------------------------- small pieces */
export function Sev({ s }: { s: EaSev }) {
  return <span className={cx("badge", `sev-${s}`)}>{s === "critical" && <Icon name="triangle" size={12} stroke={2.25} />}{cap(s)}</span>;
}
export function Kev() { return <span className="badge" style={{ background: "var(--crit-soft)", color: "var(--crit)" }} title="Listed in CISA's Known Exploited Vulnerabilities catalog">KEV</span>; }
export function Cvss({ v }: { v: number }) {
  if (!v) return <span className="faint mono small">—</span>;
  const c = v >= 9 ? "var(--crit)" : v >= 7 ? "var(--high)" : v >= 4 ? "#d4a106" : "var(--low)";
  return <span className="cvss" style={{ background: c }}>{v.toFixed(1)}</span>;
}
export function Epss({ v }: { v: number }) { return <span className="mono small" title="EPSS: probability of exploitation in the next 30 days" style={{ color: v >= 0.5 ? "var(--crit)" : v >= 0.1 ? "var(--high)" : "var(--ink-3)" }}>{v ? `${(v * 100).toFixed(v < 0.1 ? 1 : 0)}%` : "—"}</span>; }
export function GradeBadge({ g }: { g?: Grade }) {
  if (!g) return <span className="faint">—</span>;
  return <span className={cx("ea-grade", `ea-g-${g === "A+" ? "Ap" : g}`)} title={`TLS grade ${g}`}>{g}</span>;
}
export function RiskMeter({ v }: { v: number }) {
  const c = v >= 80 ? "var(--crit)" : v >= 60 ? "var(--high)" : v >= 40 ? "#d4a106" : "var(--low)";
  return <span className="ea-risk" title={`Risk ${v}/100`}><span className="m"><span style={{ width: `${v}%`, background: c }} /></span><span className="v">{v}</span></span>;
}
export const TRIAGE_LABEL: Record<Triage, string> = { open: "Open", "in-progress": "In progress", accepted: "Risk accepted", "false-positive": "False positive", fixed: "Fixed" };
const TRIAGE_TONE: Record<Triage, string> = { open: "", "in-progress": "info", accepted: "violet", "false-positive": "", fixed: "live" };
export function TriagePill({ s }: { s: Triage }) { return <span className={cx("ea-pill", TRIAGE_TONE[s])}>{TRIAGE_LABEL[s]}</span>; }
export function LobTag({ id }: { id?: string }) {
  if (!id) return <span className="faint">—</span>;
  return <span className="tag" title={lobName(id)} style={{ maxWidth: 160 }}><span className="status-dot" style={{ background: lobColor(id) }} /><span className="ellipsis">{lobName(id)}</span></span>;
}
export function TelcoTag({ port, proto, service, product, title }: { port: number; proto: string; service?: string; product?: string; title?: string }) {
  const t = telcoClassify(port, proto, service, product, title);
  if (!t) return null;
  return <span className="ea-pill bad" title={t.risk}><Icon name="wifi" size={12} />{t.short}</span>;
}
export function IpLink({ host, ip }: { host?: string; ip: string }) {
  if (!host) return <span className="mono small">{ip}</span>;
  return <button className="ea-ipl" onClick={(e) => { e.stopPropagation(); openHost(host); }} title="Open host">{ip}</button>;
}
export function Cell({ children, title, mono, sub }: { children: ReactNode; title?: string; mono?: boolean; sub?: ReactNode }) {
  if (sub !== undefined) return <span className="ea-cell2" title={title}><span className={mono ? "mono small" : undefined}>{children}</span><span className="s">{sub}</span></span>;
  return <span className={cx("ea-cell", mono && "mono small")} title={title ?? (typeof children === "string" ? children : undefined)}>{children}</span>;
}
export function ESelect<T extends string>(p: { value: T | ""; onChange: (v: T) => void; options: ({ value: T; label: string } | T)[]; placeholder?: string; style?: CSSProperties; size?: "sm" | "lg"; disabled?: boolean }) {
  return <Select {...p} className="ea-sel" />;
}

/* ---------------------------------------------------------------- charts (SVG, SSR-safe) */
export function Spark({ data, color = "var(--accent)", height = 34 }: { data: number[]; color?: string; height?: number }) {
  if (data.length < 2) return <svg className="ea-spark" style={{ height }} />;
  const w = 120, h = height, min = Math.min(...data), max = Math.max(...data), span = max - min || 1;
  const pts = data.map((v, i) => [(i / (data.length - 1)) * w, h - 3 - ((v - min) / span) * (h - 6)]);
  const d = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
  return (
    <svg className="ea-spark" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" style={{ height }} aria-hidden>
      <path className="a" d={`${d} L${w},${h} L0,${h} Z`} fill={color} />
      <path className="l" d={d} stroke={color} vectorEffect="non-scaling-stroke" />
      <circle cx={pts[pts.length - 1][0]} cy={pts[pts.length - 1][1]} r={2.6} fill={color} />
    </svg>
  );
}
export function Ring({ value, size = 168, label, sub, color }: { value: number; size?: number; label?: ReactNode; sub?: string; color?: string }) {
  const r = size / 2 - 12, c = 2 * Math.PI * r;
  const col = color ?? (value >= 80 ? "var(--low)" : value >= 65 ? "#65a30d" : value >= 50 ? "#d4a106" : value >= 35 ? "var(--high)" : "var(--crit)");
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`Score ${value} out of 100`}>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--surface-3)" strokeWidth={12} />
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={col} strokeWidth={12} strokeLinecap="round" strokeDasharray={`${(value / 100) * c} ${c}`} transform={`rotate(-90 ${size / 2} ${size / 2})`} />
      <text x="50%" y="48%" textAnchor="middle" className="ea-ring-num" dominantBaseline="middle">{label ?? value}</text>
      {sub && <text x="50%" y="66%" textAnchor="middle" className="ea-ring-sub">{sub}</text>}
    </svg>
  );
}
export function SevStack({ counts, total }: { counts: Partial<Record<EaSev, number>>; total?: number }) {
  const t = total ?? SEVS.reduce((s, k) => s + (counts[k] ?? 0), 0);
  return <div className="ea-stack">{SEVS.map((k) => (counts[k] ? <span key={k} title={`${cap(k)}: ${counts[k]}`} className={`ea-c-${k}`} style={{ width: `${((counts[k] ?? 0) / Math.max(1, t)) * 100}%` }} /> : null))}</div>;
}
export function SevCounters({ counts, active, onPick, extra }: { counts: Record<EaSev, number>; active: EaSev[]; onPick: (s: EaSev) => void; extra?: ReactNode }) {
  return (
    <div className="ea-sevbar">
      {SEVS.map((s) => (
        <button key={s} className={cx("ea-sevc", active.includes(s) && "on")} onClick={() => onPick(s)} aria-pressed={active.includes(s)}>
          <span className={cx("sw", `ea-c-${s}`)} />
          <span className="col" style={{ gap: 4 }}><span className={cx("n", `ea-t-${s}`)}>{fmtN(counts[s] ?? 0)}</span><span className="t">{s}</span></span>
        </button>
      ))}
      {extra}
    </div>
  );
}
export interface BarRow { label: ReactNode; value: number; color?: string; onClick?: () => void; segs?: { value: number; color: string; title?: string }[]; title?: string }
export function BarList({ rows, max, unit }: { rows: BarRow[]; max?: number; unit?: string }) {
  const m = max ?? Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length) return <div className="ea-empty-sm">Nothing to show</div>;
  return (
    <div className="ea-bars">
      {rows.map((r, i) => (
        <div key={i} className="ea-bar" onClick={r.onClick} role={r.onClick ? "button" : undefined} title={r.title}>
          <span className="ellipsis">{r.label}</span>
          <span className="track">{r.segs ? r.segs.map((s, j) => <span key={j} title={s.title} style={{ width: `${(s.value / m) * 100}%`, background: s.color }} />) : <span style={{ width: `${(r.value / m) * 100}%`, background: r.color ?? "var(--ink-2)" }} />}</span>
          <span className="n">{fmtN(r.value)}{unit}</span>
        </div>
      ))}
    </div>
  );
}
export function PhaseStrip({ phases }: { phases: ScanPhase[] }) {
  return (
    <div className="ea-phases">
      {phases.map((p) => (
        <div key={p.key} className={cx("ea-ph", p.status)} title={`${p.label}: ${p.status}${p.engines.length ? " · " + p.engines.join(", ") : ""}`}>
          <div className="k"><span className="ea-ph-dot" />{p.label}</div>
          <div className="e">{p.status === "running" ? "running…" : p.status === "skipped" ? "skipped" : p.durationMs ? `${Math.round(p.durationMs / 1000)}s` : p.status}{p.found !== undefined ? ` · ${p.found}` : ""}</div>
        </div>
      ))}
    </div>
  );
}
export function MiniPhases({ phases }: { phases: ScanPhase[] }) {
  return <span className="ea-mini-ph" title={phases.map((p) => `${p.label}: ${p.status}`).join("\n")}>{phases.map((p) => <span key={p.key} className={p.status} />)}</span>;
}
export function LogView({ logs, filter }: { logs: ScanLog[]; filter?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const shown = filter ? logs.filter((l) => l.phase === filter) : logs;
  useEffect(() => { if (ref.current) ref.current.scrollTop = ref.current.scrollHeight; }, [shown.length]);
  if (!shown.length) return <div className="ea-log"><span className="faint">No log lines for this phase.</span></div>;
  return (
    <div className="ea-log" ref={ref}>
      {shown.map((l, i) => (
        <div key={i} className={cx("ln", l.level)}><span className="ts">{new Date(l.at).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</span><span className="ph">{l.phase}</span><span className="tx">{l.text}</span></div>
      ))}
    </div>
  );
}
const SHOT_COLORS = ["var(--accent)", "var(--info)", "var(--violet)", "var(--high)", "var(--pink)", "var(--low)"];
export function Shot({ url, title, seed, status, file }: { url: string; title: string; seed: number; status?: number; file?: string }) {
  const c = SHOT_COLORS[seed % SHOT_COLORS.length];
  const login = /log ?in|sign in|login/i.test(title);
  const src = file ? easmFileUrl(`/shots/${encodeURIComponent(file)}`) : "";
  if (src) return (
    <div className="ea-shot real" title={`${title} — ${url}`}>
      <div className="bar"><i /><i /><i /><span>{url}</span></div>
      <img src={src} alt={`Screenshot of ${url}`} loading="lazy" />
    </div>
  );
  if (isRemote()) return (
    <div className="ea-shot" title={`${title} — ${url}`}>
      <div className="bar"><i /><i /><i /><span>{url}</span></div>
      <div className="body ea-shot-none"><Icon name="eye" size={18} /><span>No screenshot yet</span><div className="ttl">{status && status >= 400 ? `${status} · ` : ""}{title}</div></div>
    </div>
  );
  return (
    <div className="ea-shot" title={`${title} — ${url}`}>
      <div className="bar"><i /><i /><i /><span>{url}</span></div>
      <div className="body">
        <div className="hd" style={{ background: c, opacity: 0.75 }} />
        {login ? (
          <div className="col" style={{ alignItems: "center", gap: 6, marginTop: 6 }}>
            <div className="ln" style={{ width: "50%", height: 9 }} /><div className="ln" style={{ width: "50%", height: 9 }} /><div style={{ width: "26%", height: 10, borderRadius: 4, background: c, opacity: 0.6 }} />
          </div>
        ) : (<><div className="ln" style={{ width: "80%" }} /><div className="ln" style={{ width: "64%" }} /><div className="box" style={{ background: c }} /></>)}
        <div className="ttl">{status && status >= 400 ? `${status} · ` : ""}{title}</div>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- action menu (kit Popover: portal + overlay layer, never clipped) */
export interface EaMenuItem { label: ReactNode; icon?: string; onClick?: () => void; danger?: boolean; sep?: boolean; disabled?: boolean }
export function EaMenu({ items, label, icon = "more", button, width = 220 }: { items: EaMenuItem[]; label?: ReactNode; icon?: string; button?: "btn" | "icon"; width?: number }) {
  return (
    <Popover align="right" width={width} trigger={({ open, toggle }) => (button === "btn" || label ? (
      <button className="btn sm" onClick={(e) => { e.stopPropagation(); toggle(); }} aria-haspopup="menu" aria-expanded={open}>{icon && <Icon name={icon} size={14} />}{label}<Icon name="chevronDown" size={13} /></button>
    ) : (
      <button className={cx("icon-btn sm", open && "on")} onClick={(e) => { e.stopPropagation(); toggle(); }} aria-label="More actions" aria-haspopup="menu" aria-expanded={open}><Icon name={icon} size={16} /></button>
    ))}>
      {(close) => (
        <div role="menu" className="menu-list" onClick={(e) => e.stopPropagation()}>
          {items.map((it, i) => it.sep ? <div key={i} className="menu-sep" /> : (
            <button key={i} role="menuitem" className={cx("menu-item", it.danger && "danger")} disabled={it.disabled} style={it.disabled ? { opacity: 0.5, cursor: "not-allowed" } : undefined}
              onClick={() => { close(); it.onClick?.(); }}>{it.icon && <Icon name={it.icon} size={15} />}<span className="grow ellipsis">{it.label}</span></button>
          ))}
        </div>
      )}
    </Popover>
  );
}
/** Copy as CSV / JSON (downloads are blocked in the hosted viewer). */
export function CopyMenu({ rows, what }: { rows: () => Record<string, unknown>[]; what: string }) {
  const toast = useToast();
  const go = async (kind: "csv" | "json") => {
    const data = rows();
    const ok = await copyText(kind === "csv" ? toCsv(data) : JSON.stringify(data, null, 2));
    toast(ok ? `Copied ${data.length} ${what} as ${kind.toUpperCase()}` : "The browser blocked clipboard access", ok ? "copy" : "alert");
  };
  return <EaMenu button="btn" icon="copy" label="Copy" width={190} items={[{ label: "Copy as CSV", icon: "table", onClick: () => void go("csv") }, { label: "Copy as JSON", icon: "code", onClick: () => void go("json") }]} />;
}

/* ---------------------------------------------------------------- misc helpers */
export function hostLob(h: EaHost, tmap: Map<string, EaTarget>) { return h.lob ?? tmap.get(h.targetId)?.lob; }
export function hostOwner(h: EaHost, tmap: Map<string, EaTarget>) { return h.owner ?? tmap.get(h.targetId)?.owner; }
export function sevCounts(list: { severity: EaSev }[]) {
  const c: Record<EaSev, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const x of list) c[x.severity]++;
  return c;
}
export function findingRow(f: EaFinding, h?: EaHost, t?: EaTarget) {
  return { id: f.id, vuln_id: f.vulnId, name: f.name, severity: f.severity, cvss: f.cvss, epss: f.epss, kev: f.kev ? "yes" : "no", category: f.category, ip: f.ip, port: f.port ?? "", hostname: h?.hostname ?? "", seed: t?.label ?? "", lob: lobName(h?.lob ?? t?.lob), status: f.status, engines: f.engines.join(" "), first_seen: f.firstSeen, last_seen: f.lastSeen, remediation: f.remediation };
}
export function ChipX({ label, onClear }: { label: ReactNode; onClear: () => void }) {
  return <span className="ea-chipx">{label}<button onClick={onClear} aria-label="Remove filter"><Icon name="x" size={12} /></button></span>;
}

/* category slugs keep query strings to letters, digits and hyphens */
export const CAT_SLUG: Record<Category, string> = { "Outdated software": "outdated", "Weak cryptography": "crypto", "Security headers": "headers", "Information disclosure": "disclosure", "Misconfiguration": "misconfig", "Exposed service/interface": "exposed", "Subdomain takeover": "takeover" };
export const catFromSlug = (s: string | null) => CATEGORIES.find((c) => CAT_SLUG[c] === s);

/* ---------------------------------------------------------------- vendor / technology marks */
const VENDOR_RULES: [RegExp, string][] = [
  [/fortinet|fortios|fortigate/i, "Fortinet"], [/ivanti|pulse secure/i, "Ivanti"], [/citrix|netscaler/i, "Citrix"], [/exchange|\biis\b|microsoft|outlook|azure|terminal services/i, "Microsoft"],
  [/ericsson|\benm\b/i, "Ericsson"], [/nokia|netact/i, "Nokia"], [/huawei|imaster|u20[02]0/i, "Huawei"], [/\bzte\b|netnumen/i, "ZTE"], [/samsung/i, "Samsung"],
  [/cisco/i, "Cisco"], [/juniper|junos/i, "Juniper"], [/\bhpe\b|\bilo\b/i, "HPE"], [/dell|idrac/i, "Dell"], [/lenovo|xclarity/i, "Lenovo"], [/oracle/i, "Oracle"], [/amdocs/i, "Amdocs"],
  [/vmware|vcenter|esxi/i, "VMware"], [/red ?hat|jboss/i, "Red Hat"], [/kubernetes|k8s/i, "Kubernetes"], [/cloudflare/i, "Cloudflare"], [/akamai/i, "Akamai"],
  [/\baws\b|amazon|cloudfront/i, "AWS"], [/\bgcp\b|google/i, "Google Cloud"], [/grafana/i, "Grafana"], [/jenkins/i, "Jenkins"], [/confluence|atlassian|jira/i, "Atlassian"],
  [/nginx/i, "nginx"], [/apache|tomcat/i, "Apache"], [/openssh/i, "OpenSSH"], [/redis/i, "Redis"], [/elastic/i, "Elastic"], [/mysql/i, "MySQL"], [/postgres/i, "PostgreSQL"],
  [/wordpress/i, "WordPress"], [/react/i, "React"], [/jquery/i, "jQuery"], [/php/i, "PHP"], [/teams/i, "Microsoft Teams"], [/splunk/i, "Splunk"], [/slack/i, "Slack"],
];
/** Best-effort vendor/technology name from a product string, banner or title. */
export function vendorOf(...text: (string | undefined)[]): string | undefined {
  const t = text.filter(Boolean).join(" ");
  if (!t) return undefined;
  return VENDOR_RULES.find(([re]) => re.test(t))?.[1];
}
/** Name with its company / technology icon. */
export function Brand({ name, children, size = 14, title }: { name?: string; children?: ReactNode; size?: number; title?: string }) {
  const label = children ?? name;
  if (!name) return <span className="ea-cell" title={title}>{label}</span>;
  return <span className="ea-brand" title={title ?? (typeof label === "string" ? label : name)}><BrandIcon name={name} size={size} title={name} /><span className="ellipsis">{label}</span></span>;
}

/* ---------------------------------------------------------------- rebuild: shared pills */
export const TESTING_LABEL: Record<TestingStatus, string> = { approved: "Approved for testing", "not-reviewed": "Not reviewed", rejected: "Rejected", "not-approved": "Not approved", saas: "SaaS / third party", unknown: "Unknown" };
const TESTING_TONE: Record<TestingStatus, string> = { approved: "live", "not-reviewed": "demo", rejected: "bad", "not-approved": "bad", saas: "violet", unknown: "" };
export function TestingPill({ s }: { s: TestingStatus }) { return <span className={cx("ea-pill", TESTING_TONE[s])} title="Testing status: whether active testing of this asset is approved">{TESTING_LABEL[s]}</span>; }
export const VALIDATION_LABEL: Record<Validation, string> = { validated: "Validated", likely: "Likely", unvalidated: "Unvalidated", "false-positive": "False positive" };
const VALIDATION_TONE: Record<Validation, string> = { validated: "bad", likely: "demo", unvalidated: "", "false-positive": "" };
export function ValidationPill({ v }: { v: Validation }) {
  return <span className={cx("ea-pill", VALIDATION_TONE[v])} title={v === "validated" ? "Re-tested and confirmed reachable / matching" : v === "likely" ? "Active detection, not yet re-tested" : v === "unvalidated" ? "Passive source only" : "Dismissed after review"}>{v === "validated" && <Icon name="checkCircle" size={12} />}{VALIDATION_LABEL[v]}</span>;
}
export function PriorityPill({ v, title }: { v: number; title?: string }) {
  const tone = v >= 80 ? "var(--crit)" : v >= 60 ? "var(--high)" : v >= 40 ? "var(--med-strong, #b45309)" : "var(--ink-3)";
  return <span className="ea-prio" title={title ?? `Priority ${v}/100`} style={{ color: tone, borderColor: tone }}>{v}</span>;
}
export const ASSET_LABEL: Record<AssetType, string> = { domain: "Domains", subdomain: "Sub-domains", ip: "IP addresses", netblock: "Netblocks", asn: "ASNs", cloud: "Cloud resources", webapp: "Web apps", service: "Services", technology: "Technologies", certificate: "Certificates" };
export const ASSET_ICON: Record<AssetType, string> = { domain: "globe", subdomain: "link", ip: "cpu", netblock: "layers", asn: "graph", cloud: "cloud", webapp: "laptop", service: "plug", technology: "package", certificate: "lock" };
