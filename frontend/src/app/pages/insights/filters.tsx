/** Dashboard-level filter bar: date range (presets or custom), granularity, severity, LOB, OEM and node type. */
import { useEffect, useState } from "react";
import { Icon } from "../../ui/icons";
import { Popover, Seg, FilterChip, cx } from "../../ui/kit";
import type { Severity } from "../../data/core";
import {
  RANGE_PRESETS, DEFAULT_FILTERS, GRANULARITY_LABEL, resolveRange, isoDay, fmtDay, type DashFilters, type GranularityOpt,
} from "../../data/insights";
import { NOW, DAY } from "../../data/rng";
import { useFilterOptions } from "./catalog";

const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low"];
const GRANS: { value: GranularityOpt; label: string }[] = [
  { value: "auto", label: "Auto" }, { value: "day", label: "Day" }, { value: "week", label: "Week" }, { value: "month", label: "Month" }, { value: "year", label: "Year" },
];
/** History reaches back 24 months; allow a little slack for custom ranges. */
const MIN_DAY = isoDay(NOW - 760 * DAY);

export function isDefaultFilters(f: DashFilters, base: DashFilters = DEFAULT_FILTERS) {
  return JSON.stringify(f) === JSON.stringify(base);
}

function RangePicker({ f, onChange }: { f: DashFilters; onChange: (f: DashFilters) => void }) {
  const r = resolveRange(f);
  const [from, setFrom] = useState(f.from ?? isoDay(r.from));
  const [to, setTo] = useState(f.to ?? isoDay(r.to));
  useEffect(() => { setFrom(f.from ?? isoDay(r.from)); setTo(f.to ?? isoDay(r.to)); }, [f.preset, f.from, f.to, r.from, r.to]);
  const valid = !!from && !!to && from <= to;
  return (
    <Popover width={460} trigger={({ toggle, open }) => (
      <button className={cx("fchip in-range-btn", open && "active")} onClick={toggle} title="Date range">
        <Icon name="calendar" size={14} /> <span className="ellipsis">{r.label}</span> <Icon name="chevronDown" size={14} />
      </button>
    )}>
      {(close) => (
        <div className="in-range-pop">
          <div className="in-range-presets">
            <div className="section-label" style={{ padding: "4px 8px" }}>Presets</div>
            {RANGE_PRESETS.filter((p) => p.value !== "custom").map((p) => (
              <button key={p.value} className={cx("menu-item", f.preset === p.value && "on")} onClick={() => { onChange({ ...f, preset: p.value, from: undefined, to: undefined }); close(); }}>
                <span className="grow">{p.label}</span>{f.preset === p.value && <Icon name="check" size={14} />}
              </button>
            ))}
          </div>
          <div className="in-range-custom">
            <div className="section-label">Custom range</div>
            <label className="field"><span className="label">From</span>
              <input type="date" className="input sm" value={from} min={MIN_DAY} max={to || isoDay(NOW)} onChange={(e) => setFrom(e.target.value)} />
            </label>
            <label className="field"><span className="label">To</span>
              <input type="date" className="input sm" value={to} min={from || MIN_DAY} max={isoDay(NOW)} onChange={(e) => setTo(e.target.value)} />
            </label>
            {!valid && <div className="xs" style={{ color: "var(--crit)" }}>Pick a start date on or before the end date.</div>}
            <div className="faint xs">History covers the last 24 months.</div>
            <button className="btn sm primary" disabled={!valid} onClick={() => { onChange({ ...f, preset: "custom", from, to }); close(); }}>Apply range</button>
          </div>
        </div>
      )}
    </Popover>
  );
}

export function DashFilterBar({ f, onChange, base }: { f: DashFilters; onChange: (f: DashFilters) => void; base?: DashFilters }) {
  const opts = useFilterOptions();
  const r = resolveRange(f);
  const set = <K extends keyof DashFilters>(k: K, v: DashFilters[K]) => onChange({ ...f, [k]: v });
  const reset = base ?? DEFAULT_FILTERS;
  const narrowed = f.severity.length + f.lob.length + f.oem.length + f.nodeType.length;
  return (
    <div className="in-fbar" role="group" aria-label="Dashboard filters">
      <div className="in-fbar-row">
        <RangePicker f={f} onChange={onChange} />
        <div className="in-fbar-gran">
          <span className="muted xs">Granularity</span>
          <Seg size="sm" value={f.granularity} onChange={(v) => set("granularity", v)}
            options={GRANS.map((g) => ({ value: g.value, label: g.value === "auto" && f.granularity === "auto" ? `Auto · ${r.g}` : g.label }))} />
        </div>
        <span className="in-fbar-sep" />
        <FilterChip label="Severity" options={SEVERITIES} selected={f.severity} onChange={(v) => set("severity", v as Severity[])} />
        <FilterChip label="Line of business" options={opts.lob} selected={f.lob} onChange={(v) => set("lob", v)} />
        <FilterChip label="OEM" options={opts.oem} selected={f.oem} onChange={(v) => set("oem", v)} searchable />
        <FilterChip label="Node type" options={opts.nodeType} selected={f.nodeType} onChange={(v) => set("nodeType", v)} searchable />
        <span className="spacer" />
        {!isDefaultFilters(f, reset) && <button className="btn sm ghost" onClick={() => onChange(reset)}><Icon name="reset" size={14} /> Reset</button>}
      </div>
      <div className="in-fbar-sum">
        <Icon name="clock" size={13} />
        <span>{fmtDay(r.from)} – {fmtDay(r.to)} · {GRANULARITY_LABEL[r.g]}</span>
        {narrowed > 0 && (
          <>
            <span className="faint">·</span>
            {[...f.severity, ...f.lob, ...f.oem, ...f.nodeType].slice(0, 6).map((x) => <span key={x} className="tag in-fbar-tag" title={x}>{x}</span>)}
            {narrowed > 6 && <span className="faint">+{narrowed - 6} more</span>}
          </>
        )}
        <span className="faint in-fbar-hint">· Dates drive trend widgets; severity, LOB, OEM and node type narrow every widget</span>
      </div>
    </div>
  );
}
