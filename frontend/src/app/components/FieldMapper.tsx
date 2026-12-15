/**
 * Field-first column mapping: one row per TEMPLATE field (the inventory's seven fields, or the
 * scan fields), each with a dropdown of the uploaded sheet's column headers plus "Not in this
 * file", and beside it a sample value from the first rows so the choice can be checked at a
 * glance. Columns of the sheet that no field takes are simply not imported.
 *
 * Also: the compact file preview (header + first rows, mapped columns tagged with their field),
 * the two templates, and the header guesses the demo uses (live mode gets its guess from
 * POST /api/imports/preview, which uses the same tables - app/ingestion/import_mapping.py).
 */
import { Icon } from "../ui/icons";
import { cx } from "../ui/kit";
import "./importer.css";

export interface TemplateField {
  key: string; label: string; hint?: string;
  /** Rows of the same group satisfy one requirement (e.g. any host identifier). */
  group?: "identifier" | "host" | "vuln";
}
export interface Requirement { label: string; met: boolean; message: string }
export type FieldMapping = Record<string, string>;

/** The inventory template, in this order (backend: INVENTORY_TEMPLATE). */
export const INVENTORY_TEMPLATE: TemplateField[] = [
  { key: "ip", label: "IP", hint: "Management / OAM IP. Matched only inside this line of business.", group: "identifier" },
  { key: "domain_name", label: "Domain name", hint: "Full hostname such as server01.example.com. Leave unmapped for a shared domain.", group: "identifier" },
  { key: "node_type", label: "Node type", hint: "MME, AMF, HSS, router… Drives criticality." },
  { key: "node_name", label: "Node name", hint: "Hostname / network element name. The strongest identifier.", group: "identifier" },
  { key: "oem", label: "OEM", hint: "Equipment or software maker." },
  { key: "msp", label: "MSP", hint: "Partner that maintains the node." },
  { key: "os_version", label: "OS / software version", hint: "OS or software release on the node." },
];

/** The scan fields shown as rows (backend keys of SCAN_FIELDS). */
export const SCAN_TEMPLATE: TemplateField[] = [
  { key: "host", label: "Host / IP", hint: "IP address of the scanned host.", group: "host" },
  { key: "fqdn", label: "DNS name", hint: "Hostname / FQDN the scanner reported.", group: "host" },
  { key: "plugin_id", label: "Plugin ID", hint: "Scanner check ID.", group: "vuln" },
  { key: "cve", label: "CVE", hint: "One or more CVE IDs." },
  { key: "severity_num", label: "Severity", hint: "0–4 or Critical / High / Medium / Low." },
  { key: "cvss_v3_score", label: "CVSS", hint: "CVSS v3 base score." },
  { key: "port", label: "Port" },
  { key: "protocol", label: "Protocol" },
  { key: "plugin_name", label: "Plugin name", hint: "Vulnerability title.", group: "vuln" },
  { key: "solution", label: "Solution" },
  { key: "first_discovered", label: "First seen" },
  { key: "last_observed", label: "Last seen" },
];
export const SCAN_ROW_KEYS = new Set(SCAN_TEMPLATE.map((f) => f.key));

export function inventoryRequirements(m: FieldMapping): Requirement[] {
  return [{ label: "Host identifier", met: ["ip", "domain_name", "node_name"].some((k) => !!m[k]),
    message: "Map at least one of IP, Domain name or Node name: a host needs an identifier." }];
}
export function scanRequirements(m: FieldMapping, extras: Record<string, string> = {}): Requirement[] {
  const extra = new Set(Object.values(extras));
  return [
    { label: "Host", met: !!(m.host || m.fqdn) || extra.has("netbios_name"), message: "Map Host / IP or DNS name: every finding needs its host." },
    { label: "Vulnerability", met: !!(m.plugin_id || m.plugin_name), message: "Map Plugin ID or Plugin name: every finding needs its vulnerability." },
  ];
}

const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
/** First non-empty value of `column` in the preview rows. */
export function sampleOf(columns: string[], rows: string[][], column: string | undefined): string | null {
  if (!column) return null;
  const i = columns.indexOf(column);
  if (i < 0) return null;
  for (const r of rows) { const v = (r[i] ?? "").trim(); if (v) return v; }
  return "";
}

/* ---------------------------------------------------------------- guesses (demo; same tables as the backend) */
const INV_EXACT: Record<string, string[]> = {
  node_name: ["nodename", "nename", "hostname", "host", "devicename", "elementname", "networkelement", "ne", "nodeid", "neid", "node", "servername", "assetname", "systemname", "name", "device", "system"],
  domain_name: ["domainname", "fqdn", "dnsname", "domain", "hostnamefqdn", "fullyqualifieddomainname", "dns"],
  ip: ["ip", "ipaddress", "managementip", "mgmtip", "oamip", "hostip", "nodeip", "neip", "ipv4", "assetip", "mgmtaddress", "managementaddress", "oamaddress", "primaryip", "address"],
  node_type: ["nodetype", "netype", "nftype", "devicetype", "elementtype", "assettype", "type", "role", "function", "nodeclass"],
  oem: ["oem", "vendor", "oemvendor", "hardwarevendor", "manufacturer", "make", "hardwaremakeoem", "supplier"],
  msp: ["msp", "managedserviceprovider", "managedby", "supportorg", "supportorganization", "supportpartner", "maintainer", "amcvendor", "partner"],
  os_version: ["ossoftwareversion", "osversion", "softwareversion", "swversion", "osrelease", "os", "operatingsystem", "osandversion", "firmwareversion", "firmware", "release", "swrelease", "version", "software", "sw", "swload"],
};
const INV_CONTAINS: Record<string, string[]> = {
  node_name: ["nodename", "hostname", "nename", "devicename", "nelabel", "nodelabel", "elementname", "elementlabel"], domain_name: ["fqdn", "domain", "dnsname", "fullyqualified"],
  ip: ["ipaddress", "ipaddr", "mgmtip", "oamip", "managementip", "ipv4", "oamaddr", "mgmtaddr", "managementaddr"], node_type: ["nodetype", "netype", "devicetype", "elementtype", "function", "nodeclass"],
  oem: ["oem", "vendor", "manufacturer", "maker"], msp: ["msp", "managedservice", "managedby", "maintainedby", "supportorg", "supportedby"],
  os_version: ["osversion", "softwareversion", "swversion", "ossw", "ossoftware", "firmware", "osver", "swver", "software", "release"],
};
const SCAN_EXACT: Record<string, string[]> = {
  host: ["host", "ip", "ipaddress", "hostip", "assetip", "ipv4", "address", "target"],
  fqdn: ["dnsname", "fqdn", "hostname", "dns", "netbiosname", "assetname"],
  plugin_id: ["pluginid", "plugin", "checkid", "qid", "vulnid", "id"],
  cve: ["cve", "cves", "cveid", "cvelist"],
  severity_num: ["severity", "sev", "risk", "riskfactor"],
  cvss_v3_score: ["cvssv3basescore", "cvss3basescore", "cvssv3", "cvss3", "cvss", "cvssscore", "cvssbasescore"],
  port: ["port", "svcport", "serviceport"],
  protocol: ["protocol", "proto"],
  plugin_name: ["pluginname", "name", "title", "vulnerability", "vulnerabilityname", "findingtitle", "synopsis"],
  solution: ["solution", "fix", "remediation", "recommendation"],
  first_discovered: ["firstdiscovered", "firstseen", "firstfound", "firstdetected"],
  last_observed: ["lastobserved", "lastseen", "lastfound", "lastdetected"],
};
function guess(columns: string[], exact: Record<string, string[]>, contains: Record<string, string[]>, order: string[]): FieldMapping {
  const out: FieldMapping = {};
  const used = new Set<string>();
  const n = new Map(columns.map((c) => [c, norm(c)]));
  for (const k of order) for (const name of exact[k] ?? []) {
    const hit = columns.find((c) => !used.has(c) && n.get(c) === name);
    if (hit) { out[k] = hit; used.add(hit); break; }
  }
  for (const k of order) {
    if (out[k]) continue;
    const hit = columns.find((c) => !used.has(c) && (contains[k] ?? []).some((s) => n.get(c)!.includes(s)));
    if (hit) { out[k] = hit; used.add(hit); }
  }
  return out;
}
export const guessInventory = (columns: string[]) => guess(columns, INV_EXACT, INV_CONTAINS, ["node_name", "domain_name", "ip", "node_type", "oem", "msp", "os_version"]);
export const guessScan = (columns: string[]) => guess(columns, SCAN_EXACT, { cve: ["cve"], plugin_name: ["pluginname", "vulnerab"], severity_num: ["severity"], cvss_v3_score: ["cvss"], first_discovered: ["firstseen", "firstdiscovered"], last_observed: ["lastseen", "lastobserved"] },
  ["plugin_id", "plugin_name", "host", "fqdn", "cve", "severity_num", "cvss_v3_score", "port", "protocol", "solution", "first_discovered", "last_observed"]);
/** scan when the headers name a check and something only a scan has. */
export function guessKind(columns: string[]): "scan" | "inventory" {
  const s = guessScan(columns);
  return (s.plugin_id || s.plugin_name) && (s.cve || s.severity_num || s.cvss_v3_score || s.solution) ? "scan" : "inventory";
}

/* ---------------------------------------------------------------- the rows */
export function FieldMapper({ fields, columns, rows, value, onChange, requirements = [], disabled, title }: {
  fields: TemplateField[]; columns: string[]; rows: string[][]; value: FieldMapping; onChange: (next: FieldMapping) => void;
  requirements?: Requirement[]; disabled?: boolean; title?: string;
}) {
  const usedBy = new Map<string, string[]>();
  for (const f of fields) if (value[f.key]) usedBy.set(value[f.key]!, [...(usedBy.get(value[f.key]!) ?? []), f.label]);
  const mapped = fields.filter((f) => value[f.key]).length;
  const unmet = requirements.filter((r) => !r.met);
  const groupNeeded = (g?: TemplateField["group"]) => !!g && unmet.some((r) => (g === "identifier" && r.label === "Host identifier") || (g === "host" && r.label === "Host") || (g === "vuln" && r.label === "Vulnerability"));
  const reqLabel = (g?: TemplateField["group"]) => (g === "identifier" ? "Identifier" : g ? "Required" : "");
  return (
    <div className="col" style={{ gap: 10, minWidth: 0 }}>
      <div className="fm" role="table" aria-label={title ?? "Field mapping"}>
        <div className="fm-head" role="row"><span role="columnheader">Template field</span><span role="columnheader">Column in your file</span><span role="columnheader">Sample value</span><span /></div>
        {fields.map((f) => {
          const col = value[f.key] ?? "";
          const sample = sampleOf(columns, rows, col);
          const others = col ? (usedBy.get(col) ?? []).filter((l) => l !== f.label) : [];
          return (
            <div key={f.key} className={cx("fm-row", col && "on")} role="row">
              <div className="fm-label" role="cell">
                <span className="l">{f.label}{f.group && <span className={cx("fm-req", groupNeeded(f.group) && "need")} title={f.group === "identifier" ? "Map at least one of IP, Domain name or Node name" : f.group === "host" ? "Map Host / IP or DNS name" : "Map Plugin ID or Plugin name"}>{reqLabel(f.group)}</span>}</span>
                {f.hint && <span className="h">{f.hint}</span>}
              </div>
              <div className="fm-pick" role="cell">
                <select className="select sm" aria-label={`Column for ${f.label}`} value={col} disabled={disabled} onChange={(e) => onChange({ ...value, [f.key]: e.target.value })}>
                  <option value="">Not in this file</option>
                  {columns.map((c) => { const u = (usedBy.get(c) ?? []).filter((l) => l !== f.label); return <option key={c} value={c}>{c}{u.length ? ` (used for ${u.join(", ")})` : ""}</option>; })}
                </select>
              </div>
              <div className="fm-sample" role="cell" title={sample ?? undefined}>
                {!col ? <span className="none">Not imported</span> : sample ? <><span className="v">{sample}</span>{others.length > 0 && <span className="faint xs"> · also {others.join(", ")}</span>}</> : <span className="none">Empty in the first rows</span>}
              </div>
              <span className={cx("fm-state", col && "ok")} role="cell" aria-label={col ? "Mapped" : "Not mapped"}><Icon name={col ? "checkCircle" : "minus"} size={16} /></span>
            </div>
          );
        })}
      </div>
      <div className="fm-foot">
        <span><b style={{ color: "var(--ink)" }}>{mapped}</b> of {fields.length} fields mapped · other columns of the file are not imported</span>
      </div>
      {unmet.map((r) => (
        <div key={r.label} className="imp-error" role="alert"><Icon name="alert" size={16} className="ico" /><div><b>{r.label} not mapped</b><span className="why">{r.message}</span></div></div>
      ))}
    </div>
  );
}

/** The header row and the first rows of the file, mapped columns highlighted and tagged with their field. */
export function FilePreview({ columns, rows, fields, value, headerRow, totalRows, max = 5 }: {
  columns: string[]; rows: string[][]; fields: TemplateField[]; value: FieldMapping; headerRow?: number | null; totalRows?: number | null; max?: number;
}) {
  const tags = new Map<string, string[]>();
  for (const f of fields) if (value[f.key]) tags.set(value[f.key]!, [...(tags.get(value[f.key]!) ?? []), f.label]);
  const shown = rows.slice(0, max);
  const first = (headerRow ?? 1) + 1;
  return (
    <div className="fp">
      <div className="fp-bar"><Icon name="table" size={15} /><span className="t">File preview</span><span className="m">{columns.length} columns{headerRow ? ` · headers on row ${headerRow}` : ""}{typeof totalRows === "number" ? ` · ${totalRows.toLocaleString()} data rows` : ""} · first {shown.length} shown</span></div>
      <div className="fp-scroll">
        <table>
          <thead><tr><th className="rn">#</th>{columns.map((c) => {
            const t = tags.get(c);
            return <th key={c} className={cx(t && "on")} title={c}>{t && <div className="tags">{t.map((l) => <span key={l} className="tag-f">{l}</span>)}</div>}{c}</th>;
          })}</tr></thead>
          <tbody>
            {shown.length ? shown.map((r, i) => (
              <tr key={i}><td className="rn">{first + i}</td>{columns.map((c, j) => <td key={c} className={tags.has(c) ? "on" : "off"} title={r[j] ?? ""}>{r[j] || "—"}</td>)}</tr>
            )) : <tr><td className="rn" /><td colSpan={Math.max(1, columns.length)} className="off">No data rows under the header.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
