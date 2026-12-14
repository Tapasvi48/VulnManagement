/**
 * The uploaded file as a table - its headers and first rows - with a dropdown above every column
 * to pick what that column is (a scan or inventory field) or "Ignore". Picking a field another
 * column already has moves it (one column per field; one host identifier for an inventory).
 * Shared by the live import panel and the demo's inventory mapping.
 */
import { Icon } from "../ui/icons";
import { cx } from "../ui/kit";

export interface MapTarget { key: string; label: string; group?: string; required?: string }
export interface Requirement { label: string; met: boolean }

/** Targets that share one slot: any host_id:* (an inventory has one host identifier column). */
const slotOf = (key: string) => (key.startsWith("host_id:") ? "host_id" : key);

export function ColumnMapper({ columns, rows, targets, value, onChange, headerRow, totalRows, requirements, disabled }: {
  columns: string[]; rows: string[][]; targets: MapTarget[]; value: Record<string, string>;
  onChange: (next: Record<string, string>) => void; headerRow?: number | null; totalRows?: number | null;
  requirements?: Requirement[]; disabled?: boolean;
}) {
  const groups = [...new Set(targets.map((t) => t.group ?? "Fields"))];
  const label = new Map(targets.map((t) => [t.key, t.label]));
  const set = (column: string, key: string) => {
    const next: Record<string, string> = { ...value };
    if (key) for (const [c, k] of Object.entries(next)) if (c !== column && k && slotOf(k) === slotOf(key)) next[c] = "";
    next[column] = key;
    onChange(next);
  };
  const mapped = columns.filter((c) => value[c]).length;
  return (
    <div className="col" style={{ gap: 8, minWidth: 0 }}>
      <div className="row wrap small" style={{ gap: 10 }}>
        <span className="muted">{columns.length} columns{headerRow ? ` · headers on row ${headerRow}` : ""}{typeof totalRows === "number" ? ` · ${totalRows.toLocaleString()} data rows` : ""} · {mapped} mapped, {columns.length - mapped} ignored</span>
        <span className="spacer grow" />
        {requirements?.map((r) => (
          <span key={r.label} className={cx("badge", r.met ? "tone-low" : "tone-crit")} title={r.met ? "Mapped" : "Required: map a column to this"}>
            <Icon name={r.met ? "check" : "alert"} size={12} />{r.label}
          </span>
        ))}
      </div>
      <div className="tbl-wrap im-map" style={{ overflowX: "auto", border: "1px solid var(--line)", borderRadius: 12 }}>
        <table className="tbl" style={{ minWidth: Math.max(480, columns.length * 170) }}>
          <thead>
            <tr>{columns.map((c, i) => (
              <th key={c} style={{ verticalAlign: "bottom", minWidth: 160 }}>
                <div className="faint xs">Column {i + 1}</div>
                <div className="strong ellipsis" title={c} style={{ maxWidth: 220 }}>{c}</div>
              </th>
            ))}</tr>
            <tr>{columns.map((c) => (
              <th key={c} style={{ background: value[c] ? "color-mix(in srgb, var(--accent) 8%, transparent)" : undefined }}>
                <select className="select sm as-select" aria-label={`Field for column ${c}`} value={value[c] ?? ""} disabled={disabled}
                  title={value[c] ? label.get(value[c]) : "Ignored"} onChange={(e) => set(c, e.target.value)} style={{ width: "100%", minWidth: 140 }}>
                  <option value="">Ignore</option>
                  {groups.map((g) => (
                    <optgroup key={g} label={g}>
                      {targets.filter((t) => (t.group ?? "Fields") === g).map((t) => <option key={t.key} value={t.key}>{t.label}{t.required ? " *" : ""}</option>)}
                    </optgroup>
                  ))}
                </select>
              </th>
            ))}</tr>
          </thead>
          <tbody>
            {rows.length ? rows.map((r, i) => (
              <tr key={i}>{columns.map((c, j) => <td key={c} className={cx("small", !value[c] && "faint")} style={{ maxWidth: 240 }}><span className="ellipsis" style={{ display: "block" }} title={r[j] ?? ""}>{r[j] || <span className="faint">—</span>}</span></td>)}</tr>
            )) : <tr><td colSpan={Math.max(1, columns.length)} className="muted small">No data rows under the header.</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="faint xs">The first {rows.length} row{rows.length === 1 ? "" : "s"} of the file, as read. * = can satisfy a required field. Columns set to Ignore are not imported.</div>
    </div>
  );
}

/** What a scan mapping still lacks: a host column and a vulnerability column. */
export function scanRequirements(mapping: Record<string, string>): Requirement[] {
  const v = new Set(Object.values(mapping).filter(Boolean));
  return [
    { label: "Host (IP, DNS or NetBIOS)", met: ["host", "fqdn", "netbios_name"].some((k) => v.has(k)) },
    { label: "Vulnerability (name or plugin ID)", met: ["plugin_name", "plugin_id"].some((k) => v.has(k)) },
  ];
}
/** What an inventory mapping still lacks: one host identifier column. */
export function inventoryRequirements(mapping: Record<string, string>): Requirement[] {
  return [{ label: "Host identifier", met: Object.values(mapping).some((k) => k.startsWith("host_id:")) }];
}
