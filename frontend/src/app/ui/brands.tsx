/**
 * Small vendor marks (security tools, clouds, SaaS, OEMs) used next to names.
 * Every mark is a simple self-drawn shape in the company's main color on a 24×24 grid, made to read
 * at 14–20px in light and dark mode. Unknown names fall back to a neutral monogram.
 */
import type { CSSProperties, ReactNode } from "react";

type Mark = () => ReactNode;
const W = "#fff";

/** Brand-colored rounded tile with a white glyph or letter. */
const tile = (bg: string, glyph: ReactNode, r = 5, edge?: boolean): Mark => () => (<><rect x="1.5" y="1.5" width="21" height="21" rx={r} fill={bg} style={edge ? { stroke: "var(--line-2)" } : undefined} strokeWidth={edge ? 1 : undefined} />{glyph}</>);
const letter = (t: string, size = 13, dy = 0, extra?: Partial<Record<"fontStyle" | "letterSpacing", string>>) => (
  <text x="12" y={12 + size * 0.36 + dy} textAnchor="middle" fontSize={size} fontWeight={800} fill={W} fontFamily="Inter, system-ui, -apple-system, Segoe UI, Arial, sans-serif" style={extra as CSSProperties}>{t}</text>
);
const mono = (bg: string, t: string, size?: number) => tile(bg, letter(t, size ?? (t.length > 1 ? 10 : 13)));

const MARKS: Record<string, Mark> = {
  // security tools
  crowdstrike: () => (
    <g fill="#E3001B">
      {/* falcon: a wing sweeping up from the left with the head and beak at the right */}
      <path d="M1.5 15.2c4.3-.3 8.2-2.6 11-6.6.7 2.1.4 4-.9 5.6 3.4-.5 6.7-2.6 9.4-5.9-.4 4.7-3.4 8.3-7.8 9.8 1.3.5 2.9.6 4.4.3-2.6 2.5-7.2 3.3-10.9 1.2-1.5.8-3.4 1-5.2.5 1.2-.6 2.2-1.4 2.8-2.4-1-.6-1.9-1.4-2.8-2.5z" />
      <path d="M17.2 3.3c1.6.3 2.9 1.1 3.7 2.4l1.6.2-1.5 1.1c-.6-.3-1.4-.4-2.2-.2.1-1.2-.4-2.4-1.6-3.5z" />
    </g>
  ),
  sentinelone: tile("#6B2FBA", <g fill={W}><rect x="6" y="6.2" width="12" height="2.6" rx="1.3" /><rect x="6" y="10.7" width="12" height="2.6" rx="1.3" opacity=".75" /><rect x="6" y="15.2" width="12" height="2.6" rx="1.3" opacity=".5" /></g>),
  defender: () => (<><path d="M12 1.8l8.6 3.2v6.3c0 5.3-3.6 9.3-8.6 11-5-1.7-8.6-5.7-8.6-11V5z" fill="#0F6CBD" /><path d="M12 1.8v20.5c5-1.7 8.6-5.7 8.6-11V5z" fill="#2B88D8" /><path d="M8.2 12l2.6 2.6 5-5.2" fill="none" stroke={W} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></>),
  microsoft: () => (<><rect x="2" y="2" width="9.5" height="9.5" fill="#F25022" /><rect x="12.5" y="2" width="9.5" height="9.5" fill="#7FBA00" /><rect x="2" y="12.5" width="9.5" height="9.5" fill="#00A4EF" /><rect x="12.5" y="12.5" width="9.5" height="9.5" fill="#FFB900" /></>),
  azure: () => (<><path d="M9.3 2.5h5.1L7.6 21.5H2.2z" fill="#0062AD" /><path d="M15 6.8l6.8 14.7H8.9l5.7-3.3-2.7-5.1z" fill="#1490DF" /></>),
  azuread: () => (<><path d="M12 1.8l9.5 11.4L12 22.2l-9.5-9z" fill="#1490DF" /><path d="M12 1.8v20.4l9.5-9z" fill="#0062AD" /><path d="M12 7.5l4.2 5.6L12 17l-4.2-3.9z" fill="#8CCBFF" /></>),
  teams: () => (<><circle cx="18.2" cy="6.6" r="3" fill="#7B83EB" /><rect x="14.4" y="10.6" width="8" height="8.6" rx="2.6" fill="#7B83EB" /><rect x="1.6" y="4.6" width="14.8" height="14.8" rx="3" fill="#4B53BC" /><path d="M5.6 8.8h6.8M9 8.8v7.2" stroke={W} strokeWidth="2.2" strokeLinecap="round" /></>),
  tenable: tile("#0A6EB4", <path d="M10 5.5v10.2c0 1.6 1 2.6 2.6 2.6H16M6.8 9.4H15.8" fill="none" stroke={W} strokeWidth="2.6" strokeLinecap="round" />),
  qualys: () => (<><path d="M12 1.8l8.4 3.4v6.6c0 5-3.5 8.7-8.4 10.4-4.9-1.7-8.4-5.4-8.4-10.4V5.2z" fill="#E4252B" />{letter("Q", 11, 0.4)}</>),
  rapid7: () => <path d="M3.5 3.5h8.3l8.7 8.5-8.7 8.5H3.5L12.1 12z" fill="#E95420" />,
  wiz: tile("#0254EC", <path d="M5 7.5l2.6 9.2L12 9.5l4.4 7.2L19 7.5" fill="none" stroke={W} strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />),
  snyk: mono("#4C4A73", "S"),
  splunk: () => <path d="M5 4.5l13 7.5-13 7.5" fill="none" stroke="#E9157B" strokeWidth="3.6" strokeLinecap="round" strokeLinejoin="round" />,
  fortinet: () => (<g fill="#EE3124"><rect x="2" y="3" width="6" height="5" rx="1" /><rect x="9" y="3" width="6" height="5" rx="1" /><rect x="16" y="3" width="6" height="5" rx="1" /><rect x="2" y="9.5" width="6" height="5" rx="1" /><rect x="16" y="9.5" width="6" height="5" rx="1" /><rect x="2" y="16" width="6" height="5" rx="1" /><rect x="9" y="16" width="6" height="5" rx="1" /><rect x="16" y="16" width="6" height="5" rx="1" /></g>),
  paloalto: () => (<g fill="#FA582D"><path d="M3 9.2l5-5 3 3-5 5z" /><path d="M8 14.2l5-5 3 3-5 5z" /><path d="M13 9.2l5-5 3 3-5 5z" opacity=".8" /><path d="M8 19.8l2.6-2.6 2.8 2.8-2.6 2.6z" opacity=".7" /></g>),
  // clouds and SaaS
  aws: () => (<><rect x="1.5" y="3.5" width="21" height="17" rx="4" fill="#232F3E" style={{ stroke: "var(--line-2)" }} strokeWidth="1" /><path d="M5.3 13.6c4.3 2.7 9.2 2.7 13.4 0" fill="none" stroke="#FF9900" strokeWidth="2" strokeLinecap="round" /><path d="M16.2 12.4l2.9.8-.8 2.8" fill="none" stroke="#FF9900" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" /><path d="M7.2 10.3l1.4-3.4 1.4 3.4M11.2 7l.9 3.3 1-2.6 1 2.6.9-3.3" fill="none" stroke={W} strokeWidth="1.2" strokeLinecap="round" strokeLinejoin="round" /></>),
  gcp: () => (
    <g fill="none" strokeWidth="2.6" strokeLinecap="round">
      <path d="M8 9.6a5.6 5.6 0 0 1 9.9 1.6" stroke="#EA4335" />
      <path d="M17.9 11.2A3.5 3.5 0 0 1 16.6 18" stroke="#4285F4" />
      <path d="M16.6 18H8.2" stroke="#34A853" />
      <path d="M8.2 18A4.1 4.1 0 0 1 8 9.6" stroke="#FBBC05" />
    </g>
  ),
  google: () => (
    <g fill="none" strokeWidth="3.6">
      <path d="M17.4 7.5A7 7 0 0 0 6.6 7.5" stroke="#EA4335" />
      <path d="M6.6 7.5a7 7 0 0 0 0 9" stroke="#FBBC05" />
      <path d="M6.6 16.5a7 7 0 0 0 10.8 0" stroke="#34A853" />
      <path d="M17.4 16.5A7 7 0 0 0 19 12h-7" stroke="#4285F4" />
    </g>
  ),
  okta: () => <circle cx="12" cy="12" r="7.4" fill="none" stroke="#007DC1" strokeWidth="4.2" />,
  jira: () => (<><path d="M12 1.8L22.2 12 12 22.2 1.8 12z" fill="#2684FF" /><path d="M12 7.6l4.4 4.4-4.4 4.4L7.6 12z" fill={W} /></>),
  atlassian: () => (<><path d="M7.4 11.4c.4-.5 1.1-.4 1.4.2l3.6 8.6H2.9c-.6 0-1-.7-.6-1.2z" fill="#2684FF" /><path d="M11.4 3.2c-2 3.4-2.3 7.3-.6 10.8l3 6.2h6.1c.6 0 1-.7.7-1.2L13 3.2c-.3-.6-1.2-.6-1.6 0z" fill="#0052CC" /></>),
  servicenow: tile("#293E40", <circle cx="12" cy="12.6" r="5" fill="none" stroke="#62D84E" strokeWidth="3" />, 5, true),
  slack: () => (<><rect x="7.6" y="2" width="3.8" height="10" rx="1.9" fill="#36C5F0" /><rect x="12" y="7.6" width="10" height="3.8" rx="1.9" fill="#2EB67D" /><rect x="12.6" y="12" width="3.8" height="10" rx="1.9" fill="#ECB22E" /><rect x="2" y="12.6" width="10" height="3.8" rx="1.9" fill="#E01E5A" /></>),
  pagerduty: mono("#06AC38", "P"),
  github: () => (<><circle cx="12" cy="12" r="10.5" style={{ fill: "var(--ink)" }} /><path d="M9.2 19.6v-2.4c-1.8-.9-2.9-2.4-2.9-4.3 0-1 .4-1.9 1-2.6-.2-.7-.2-1.6.2-2.4 1.1 0 2 .5 2.7 1.1a8 8 0 0 1 3.6 0c.7-.6 1.6-1.1 2.7-1.1.4.8.4 1.7.2 2.4.6.7 1 1.6 1 2.6 0 1.9-1.1 3.4-2.9 4.3v2.4z" style={{ fill: "var(--surface)" }} /></>),
  gitlab: () => (<><path d="M12 21.3L2.4 13.6l2.3-9.3 3 7.2h8.6l3-7.2 2.3 9.3z" fill="#FC6D26" /><path d="M12 21.3l-4.3-9.8h8.6z" fill="#E24329" /></>),
  intercom: tile("#1F8DED", <><path d="M7 7.5v5M9.7 6.6v7.2M12.4 6.3v7.8M15.1 6.6v7.2M17.8 7.5v5" stroke={W} strokeWidth="1.5" strokeLinecap="round" /><path d="M6.6 16.2c3.5 2.3 7.3 2.3 10.8 0" fill="none" stroke={W} strokeWidth="1.5" strokeLinecap="round" /></>),
  openai: () => (
    <g fill="none" style={{ stroke: "var(--ink)" }} strokeWidth="1.7">
      <ellipse cx="12" cy="12" rx="3.6" ry="8.8" />
      <ellipse cx="12" cy="12" rx="3.6" ry="8.8" transform="rotate(60 12 12)" />
      <ellipse cx="12" cy="12" rx="3.6" ry="8.8" transform="rotate(120 12 12)" />
    </g>
  ),
  anthropic: () => (
    <g stroke="#D97757" strokeWidth="2.6" strokeLinecap="round">
      <path d="M12 3v18M3 12h18M5.6 5.6l12.8 12.8M18.4 5.6L5.6 18.4" />
    </g>
  ),
  cursor: () => (<><path d="M12 2.2l8.6 4.9v9.8L12 21.8l-8.6-4.9V7.1z" style={{ fill: "var(--ink)" }} /><path d="M8.4 8.2l8 3.3-3.4 1.3-1.3 3.4z" style={{ fill: "var(--surface)" }} /></>),
  // network OEMs and enterprise vendors
  ericsson: () => (<g fill="#0082F0"><path d="M4 8.2l13.6-4.7 1.2 2.8L5.2 11z" /><path d="M4.6 13.4l13.6-4.7 1.2 2.8-13.6 4.7z" /><path d="M5.2 18.6l13.6-4.7 1.2 2.8-13.6 4.7z" /></g>),
  nokia: tile("#124191", <path d="M7.2 17V7l9.6 10V7" fill="none" stroke={W} strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />),
  huawei: () => (
    <g fill="#C7000B">
      {[-62, -38, -14, 14, 38, 62].map((a) => <ellipse key={a} cx="12" cy="10.2" rx="2.1" ry="7.2" transform={`rotate(${a} 12 19.5)`} />)}
    </g>
  ),
  samsung: () => (<><ellipse cx="12" cy="12" rx="11" ry="6.6" transform="rotate(-14 12 12)" fill="#1428A0" /><path d="M8 13.6c.6.6 1.6.9 2.5.7 1.2-.3 1.3-1.6.2-2-1.2-.4-2.3-.7-2.1-1.7.2-1 1.7-1.2 2.7-.5M13.3 9.8v4.4M16.1 9.4v4.4" fill="none" stroke={W} strokeWidth="1.3" strokeLinecap="round" /></>),
  cisco: () => (
    <g stroke="#049FD9" strokeWidth="2" strokeLinecap="round">
      <path d="M3 10.5v3M6 8.5v7M9 10.5v3M12 6.5v11M15 10.5v3M18 8.5v7M21 10.5v3" />
    </g>
  ),
  juniper: tile("#2E8540", <path d="M13.8 6v8.2c0 2.3-1.3 3.8-3.4 3.8-1.3 0-2.3-.5-3-1.4" fill="none" stroke={W} strokeWidth="2.6" strokeLinecap="round" />),
  zte: mono("#008ED3", "Z"),
  mavenir: mono("#E4002B", "M"),
  oracle: () => <rect x="2.8" y="7" width="18.4" height="10" rx="5" fill="none" stroke="#C74634" strokeWidth="3" />,
  amdocs: mono("#E1007A", "a", 14),
  netcracker: mono("#D52B1E", "N"),
  dell: () => (<><circle cx="12" cy="12" r="9.6" fill="none" stroke="#007DB8" strokeWidth="2" />{<text x="12" y="15.6" textAnchor="middle" fontSize="10" fontWeight={800} fill="#007DB8" fontFamily="Inter, system-ui, Arial, sans-serif">D</text>}</>),
  hp: () => (<><circle cx="12" cy="12" r="10.5" fill="#0096D6" />{letter("hp", 10.5, 0, { fontStyle: "italic", letterSpacing: "-0.5px" })}</>),
  hpe: () => <rect x="3" y="7" width="18" height="10" rx="1" fill="none" stroke="#01A982" strokeWidth="3" />,
  lenovo: tile("#E2231A", <path d="M8.5 6.5v11h7" fill="none" stroke={W} strokeWidth="2.8" strokeLinecap="round" strokeLinejoin="round" />, 3),
  apple: () => (<g style={{ fill: "var(--ink)" }}><path d="M12 8.1c-1-.8-2.2-1.2-3.4-1C6 7.4 4.5 9.7 4.8 12.9c.3 3.8 2.6 7.6 4.8 7.6 1 0 1.5-.5 2.4-.5s1.4.5 2.4.5c1.8 0 3.4-2.6 4-4.5-1.6-.6-2.6-2.1-2.6-3.8 0-1.4.7-2.6 1.8-3.3-.8-1.2-2.2-1.8-3.4-1.7-.8.1-1.5.4-2.2.9z" /><path d="M12.2 6.3c0-1.8 1.3-3.2 3-3.4.1 1.8-1.3 3.3-3 3.4z" /></g>),
  vmware: () => (<g fill="none" stroke="#0091DA" strokeWidth="2.2"><rect x="3" y="3" width="11.5" height="11.5" rx="2" /><rect x="9.5" y="9.5" width="11.5" height="11.5" rx="2" /></g>),
  redhat: () => (<g fill="#EE0000"><path d="M7.3 12.6c.3-2.6 1.4-5.4 2.9-5.4.9 0 1.2.6 1.8.6s1-.6 1.8-.6c1.5 0 2.6 2.8 2.9 5.4z" /><ellipse cx="12" cy="14.6" rx="9.6" ry="2.8" /></g>),
  linux: () => (<><ellipse cx="12" cy="12.4" rx="6.4" ry="9" style={{ fill: "var(--ink)" }} /><ellipse cx="12" cy="14.6" rx="4" ry="5.6" style={{ fill: "var(--surface)" }} /><path d="M10.6 8.6l1.4 1.3 1.4-1.3z" fill="#F5B700" /><path d="M6 20.2h4.4M13.6 20.2H18" stroke="#F5B700" strokeWidth="2.4" strokeLinecap="round" /></>),
  apache: () => (<g fill="none" strokeLinecap="round" strokeWidth="2.6"><path d="M7 20c1.2-4.8 4-10 10-16" stroke="#D22128" /><path d="M10.5 14.5c2-.4 4.3-1.6 6-3.8" stroke="#F69923" /><path d="M9 17c1.6 0 3.4-.5 5-1.6" stroke="#8B2F8F" /></g>),
  f5: () => (<><circle cx="12" cy="12" r="10.5" fill="#E4002B" />{letter("f5", 10)}</>),
  citrix: mono("#452170", "C"),
  ivanti: mono("#C41230", "i", 14),
};

/** Ordered: the first pattern that matches the normalized name wins (specific before generic). */
const RULES: [RegExp, string][] = [
  [/crowd ?strike|falcon/, "crowdstrike"],
  [/sentinel ?one|sentinelone|\bs1\b/, "sentinelone"],
  [/defender|\bmde\b|\bmdatp\b/, "defender"],
  [/azure ?ad|entra|active directory/, "azuread"],
  [/\bteams\b/, "teams"],
  [/azure/, "azure"],
  [/microsoft|windows|\bmsft\b|office ?365|\bm365\b|\biis\b|exchange server|sharepoint|outlook/, "microsoft"],
  [/tenable|nessus/, "tenable"],
  [/qualys/, "qualys"],
  [/rapid ?7|insightvm|nexpose/, "rapid7"],
  [/\bwiz\b/, "wiz"],
  [/snyk/, "snyk"],
  [/splunk/, "splunk"],
  [/fortinet|fortigate|fortios/, "fortinet"],
  [/palo ?alto|pan-?os/, "paloalto"],
  [/\baws\b|amazon|\bec2\b|bedrock|sagemaker/, "aws"],
  [/google workspace|g ?suite|gmail/, "google"],
  [/\bgcp\b|google cloud|\bgke\b/, "gcp"],
  [/\bgoogle\b|chrome|android/, "google"],
  [/okta/, "okta"],
  [/\bjira\b/, "jira"],
  [/atlassian|confluence/, "atlassian"],
  [/service ?now/, "servicenow"],
  [/slack/, "slack"],
  [/pager ?duty/, "pagerduty"],
  [/github/, "github"],
  [/gitlab/, "gitlab"],
  [/intercom/, "intercom"],
  [/openai|chatgpt|\bgpt\b/, "openai"],
  [/anthropic|claude/, "anthropic"],
  [/\bcursor\b/, "cursor"],
  [/ericsson/, "ericsson"],
  [/nokia/, "nokia"],
  [/huawei/, "huawei"],
  [/samsung/, "samsung"],
  [/cisco/, "cisco"],
  [/juniper/, "juniper"],
  [/\bzte\b/, "zte"],
  [/mavenir/, "mavenir"],
  [/oracle/, "oracle"],
  [/amdocs/, "amdocs"],
  [/netcracker/, "netcracker"],
  [/\bdell\b/, "dell"],
  [/\bhpe\b|hewlett packard enterprise|aruba/, "hpe"],
  [/\bhp\b|hewlett/, "hp"],
  [/lenovo/, "lenovo"],
  [/\bapple\b|macos|\bios\b|iphone|ipad/, "apple"],
  [/vmware|vsphere|esxi|broadcom/, "vmware"],
  [/red ?hat|\brhel\b/, "redhat"],
  [/\blinux\b/, "linux"],
  [/apache|tomcat|log4j|struts/, "apache"],
  [/\bf5\b|big-?ip/, "f5"],
  [/citrix|netscaler/, "citrix"],
  [/ivanti|pulse secure/, "ivanti"],
];

const cache = new Map<string, string | null>();
function brandKey(name: string | undefined): string | null {
  if (!name) return null;
  const hit = cache.get(name);
  if (hit !== undefined) return hit;
  const n = name.toLowerCase().replace(/[_]+/g, " ").replace(/\s+/g, " ").trim();
  const k = RULES.find(([re]) => re.test(n))?.[1] ?? null;
  cache.set(name, k);
  return k;
}

/** True when `name` has a drawn company mark (not the monogram fallback). */
export function hasBrand(name: string | undefined): boolean { return brandKey(name) !== null; }

function initials(name: string) {
  const words = name.replace(/\(.*?\)/g, "").split(/[\s._/-]+/).filter((w) => /[a-z0-9]/i.test(w));
  if (!words.length) return "?";
  return (words.length > 1 ? words[0][0] + words[1][0] : words[0].slice(0, 2)).toUpperCase();
}

/** Company mark for a vendor, tool, cloud or OEM. Unknown names get a neutral monogram. */
export function BrandIcon({ name, size = 16, title }: { name: string; size?: number; title?: string }) {
  const key = brandKey(name);
  const label = title ?? name;
  if (!key) {
    const t = initials(name || "?");
    return (
      <span role="img" aria-label={label} title={label} className="brand-mono" style={{
        display: "inline-grid", placeItems: "center", width: size, height: size, flex: "none", borderRadius: Math.max(3, Math.round(size * 0.24)),
        fontSize: Math.max(7, Math.round(size * (t.length > 1 ? 0.44 : 0.56))), fontWeight: 700, lineHeight: 1, letterSpacing: "-0.02em",
        background: "var(--surface-2)", color: "var(--ink-3)", boxShadow: "inset 0 0 0 1px var(--line-2)", verticalAlign: "middle",
      }}>{t}</span>
    );
  }
  return (
    <svg role="img" aria-label={label} width={size} height={size} viewBox="0 0 24 24" style={{ flex: "none", display: "inline-block", verticalAlign: "middle", overflow: "visible" }}>
      <title>{label}</title>
      {MARKS[key]()}
    </svg>
  );
}

/** Icon + name, e.g. <Brand name="CrowdStrike Falcon" label="Falcon" />. */
export function Brand({ name, size = 16, label, className, style, title }: { name: string; size?: number; label?: ReactNode; className?: string; style?: CSSProperties; title?: string }) {
  return (
    <span className={className} title={title ?? name} style={{ display: "inline-flex", alignItems: "center", gap: Math.round(size * 0.4), minWidth: 0, maxWidth: "100%", verticalAlign: "middle", ...style }}>
      <BrandIcon name={name} size={size} title={title ?? name} />
      {label !== null && <span style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{label ?? name}</span>}
    </span>
  );
}
