/**
 * The top bar's import indicator: while scans or inventories import (started here, or picked up
 * again after a reload) a compact pill with a progress ring - "Importing 2 files · 64%". While a
 * file's bytes are sent the row shows "12.4 of 20.1 MB · 4.2 MB/s · 3 s left". A click
 * opens the list of imports: file, line of business, kind, stage, percent, rows, time elapsed and
 * where to look at the result (or the reason it failed). When the last one ends the pill shows a
 * check (or an alert) for a few seconds, then goes; the bell keeps the notification.
 */
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Popover, Progress, cx } from "../ui/kit";
import { Icon } from "../ui/icons";
import { lobsSlice } from "../data/core";
import { liveDataSlice, isLive } from "./sync";
import {
  importJobsSlice, isRunning, overallPct, hasPercent, stageLabel, elapsedSec, fmtElapsed, clearFinished, uploadLine, type ImportJob,
} from "./imports";

/** The current time, re-read every second while `active` (elapsed times). */
export function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [active]);
  return now;
}

/** A small progress ring; without a percent, a turning arc. */
export function ProgressRing({ value, size = 18, indeterminate, tone }: { value: number; size?: number; indeterminate?: boolean; tone?: "ok" | "fail" }) {
  const r = (size - 4) / 2, c = 2 * Math.PI * r;
  const v = Math.max(0, Math.min(100, value));
  return (
    <svg className={cx("imp-ring", indeterminate && "spin", tone)} width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden>
      <circle className="track" cx={size / 2} cy={size / 2} r={r} />
      <circle className="bar" cx={size / 2} cy={size / 2} r={r} strokeDasharray={c} strokeDashoffset={indeterminate ? c * 0.72 : c * (1 - v / 100)}
        transform={`rotate(-90 ${size / 2} ${size / 2})`} />
    </svg>
  );
}

const jobPct = (j: ImportJob) => isRunning(j) ? Math.min(99, overallPct(j)) : overallPct(j);
const linkOf = (j: ImportJob) => !j.lobId ? "/vulnerabilities/imports"
  : j.phase === "done" ? `/lobs/${j.lobId}?tab=${j.kind === "scan" ? "vulnerabilities" : "assets"}` : `/lobs/${j.lobId}?tab=imports`;

export function ImportIndicator() {
  const jobs = importJobsSlice.use();
  const nav = useNavigate();
  const live = isLive();
  const apiLobs = liveDataSlice.useSelect((d) => d.apiLobs);
  const demoLobs = lobsSlice.use();
  const lobName = (j: ImportJob) => (live ? apiLobs : demoLobs)?.find((l) => l.id === j.lobId)?.name ?? j.lobName ?? "";
  const running = jobs.filter(isRunning);
  const [open, setOpen] = useState(false);
  const [ended, setEnded] = useState<"ok" | "fail" | null>(null);
  const wasRunning = useRef<string[]>(running.map((j) => j.key));
  const now = useNow(running.length > 0 || open);

  // The last running import just ended: a check (or an alert) for a few seconds.
  const runningKeys = running.map((j) => j.key).join(",");
  useEffect(() => {
    const before = wasRunning.current;
    wasRunning.current = running.map((j) => j.key);
    if (!before.length || running.length) { if (running.length) setEnded(null); return; }
    const finished = jobs.filter((j) => before.includes(j.key));
    if (!finished.length) { setEnded(null); return; }
    setEnded(finished.some((j) => j.phase === "failed") ? "fail" : "ok");
    const t = setTimeout(() => setEnded(null), 5000);
    return () => clearTimeout(t);
  }, [runningKeys]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!running.length && !ended && !open) return null;
  const known = running.filter(hasPercent);
  const pct = known.length ? Math.round(known.reduce((a, j) => a + jobPct(j), 0) / known.length) : 0;
  const label = running.length
    ? running.length === 1 && running[0].staging ? `${stageLabel(running[0])}${known.length ? ` · ${pct}%` : ""}`
    : `Importing ${running.length} file${running.length === 1 ? "" : "s"}${known.length ? ` · ${pct}%` : ""}`
    : ended === "fail" ? "Import failed" : "Import finished";
  const list = [...running, ...jobs.filter((j) => !isRunning(j))].slice(0, 8);

  return (
    <Popover align="right" width={400} open={open} onOpenChange={setOpen} trigger={({ toggle, open: o }) => (
      <button className={cx("btn sm pill imp-pill", !running.length && ended && `ended ${ended}`)} onClick={toggle} aria-expanded={o} aria-label={`${label}. Show imports`} title="Imports">
        {running.length ? <ProgressRing value={pct} indeterminate={!known.length} />
          : <Icon name={ended === "fail" ? "alert" : "checkCircle"} size={15} />}
        <span className="lbl" aria-live="polite">{label}</span>
      </button>
    )}>
      {(close) => (
        <div className="imp-pop">
          <div className="panel-head">
            <span className="strong grow">Imports</span>
            {running.length > 0 && <span className="badge tone-accent">{running.length} running</span>}
            {jobs.some((j) => !isRunning(j)) && <button className="link small" onClick={() => clearFinished()}>Clear finished</button>}
          </div>
          {!list.length && <div className="muted small" style={{ padding: "10px 12px" }}>No imports in this session.</div>}
          {list.map((j) => {
            const run = isRunning(j);
            const det = hasPercent(j);
            const p = Math.round(jobPct(j));
            const rows = j.phase === "uploading" ? uploadLine(j, now)
              : j.rows != null && j.rowsTotal ? `${j.rows.toLocaleString()} of ${j.rowsTotal.toLocaleString()} rows`
                : j.rowsTotal ? `${j.rowsTotal.toLocaleString()} rows` : "";
            return (
              <button key={j.key} className={cx("menu-item imp-pop-row", j.phase)} onClick={() => { close(); nav(linkOf(j)); }}>
                <span className={cx("imp-pop-ico", j.phase)}>
                  {run ? <ProgressRing value={p} indeterminate={!det} size={20} /> : <Icon name={j.phase === "failed" ? "alert" : "checkCircle"} size={16} />}
                </span>
                <span className="grow" style={{ minWidth: 0 }}>
                  <span className="nm" title={j.filename}>{j.filename}</span>
                  <span className="sub">{j.staging ? "File" : j.kind === "scan" ? "Scan" : "Inventory"}{lobName(j) ? ` · ${lobName(j)}` : ""}</span>
                  {run && <Progress value={p} indeterminate={!det} style={{ height: 4, margin: "5px 0 3px" }} />}
                  <span className="sub">
                    {stageLabel(j)}{run && det ? ` · ${p}%` : ""}{rows ? ` · ${rows}` : ""} · {fmtElapsed(elapsedSec(j, now))}{run ? " elapsed" : ""}
                  </span>
                  {j.phase === "failed" && j.error && <span className="why">{j.error}</span>}
                </span>
                <Icon name="chevronRight" size={14} className="imp-pop-go" />
              </button>
            );
          })}
          <div className="menu-sep" />
          <button className="menu-item" onClick={() => { close(); nav("/vulnerabilities/imports"); }}><Icon name="upload" size={16} /> <span className="grow">All scan imports</span><Icon name="chevronRight" size={14} /></button>
        </div>
      )}
    </Popover>
  );
}
