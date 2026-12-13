/** Notification center (/configure/notification-center): every notification sent, per channel, with its outcome. */
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ago, fmtDate } from "../../data/core";
import { kindLabel } from "../../data/governance";
import { CHANNEL_LABEL, NOTIFY_STATUS_LABEL, notifyLogSlice, type NotifyChannel, type NotifyLogEntry, type NotifyStatus } from "../../data/notifications";
import { NOTIFY_EVENTS } from "../../data/settings";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { Badge, ConfirmDialog, DataTable, Drawer, FilterChip, Kpi, SearchInput, Seg, copyText, toCsv, useToast, type Column } from "../../ui/kit";
import { SettingsFrame } from "./common";

const TONE: Record<NotifyStatus, string> = { delivered: "low", demo: "info", digest: "violet", held: "med", failed: "crit", suppressed: "neutral" };
const eventName = (e: NotifyLogEntry["event"]) => (e === "manual_email" ? "Email from a record" : e === "channel_test" ? "Channel test" : NOTIFY_EVENTS.find((x) => x.id === e)?.label ?? e);
const RANGES = { "1": 864e5, "7": 7 * 864e5, "30": 30 * 864e5, all: Infinity } as const;

function Channel({ ch }: { ch: NotifyChannel }) {
  return (
    <span className="row" style={{ gap: 6 }}>
      {ch === "teams" ? <BrandIcon name="Microsoft Teams" size={14} /> : ch === "slack" ? <BrandIcon name="Slack" size={14} /> : <Icon name={ch === "email" ? "mail" : "bell"} size={14} />}
      <span className="small">{CHANNEL_LABEL[ch]}</span>
    </span>
  );
}

export function NotificationCenterPage() {
  const log = notifyLogSlice.use();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [ch, setCh] = useState<string[]>([]);
  const [st, setSt] = useState<string[]>([]);
  const [ev, setEv] = useState<string[]>([]);
  const [range, setRange] = useState<keyof typeof RANGES>("7");
  const [hideTests, setHideTests] = useState(false);
  const [open, setOpen] = useState<NotifyLogEntry | null>(null);
  const [clear, setClear] = useState(false);

  const inRange = useMemo(() => log.filter((l) => Date.now() - Date.parse(l.at) <= RANGES[range]), [log, range]);
  const shown = useMemo(() => inRange.filter((l) =>
    (!ch.length || ch.includes(l.channel)) && (!st.length || st.includes(l.status)) && (!ev.length || ev.includes(l.event)) && (!hideTests || !l.test)
    && (!q || `${l.title} ${l.recipients.join(" ")} ${l.record?.label ?? ""} ${eventName(l.event)}`.toLowerCase().includes(q.toLowerCase()))), [inRange, ch, st, ev, hideTests, q]);
  const count = (f: (l: NotifyLogEntry) => boolean) => inRange.filter(f).length;
  const failed = count((l) => l.status === "failed");

  const cols: Column<NotifyLogEntry>[] = [
    { key: "at", header: "Time", width: 110, sort: (l) => l.at, render: (l) => <span className="small" title={fmtDate(l.at)}>{ago(l.at)}</span> },
    { key: "event", header: "Event", width: 180, sort: (l) => eventName(l.event), render: (l) => <span className="small ellipsis" style={{ display: "block", maxWidth: 180 }}>{eventName(l.event)}{l.test && <span className="faint"> · test</span>}</span> },
    { key: "title", header: "Notification", sort: (l) => l.title, render: (l) => <span className="small strong ellipsis" style={{ display: "block", maxWidth: 440 }} title={l.title}>{l.title}</span> },
    { key: "ch", header: "Channel", width: 150, sort: (l) => l.channel, render: (l) => <Channel ch={l.channel} /> },
    { key: "to", header: "Recipients", width: 190, render: (l) => <span className="small ellipsis" style={{ display: "block", maxWidth: 190 }} title={l.recipients.join(", ")}>{l.recipients[0] ?? "—"}{l.recipients.length > 1 && <span className="faint"> +{l.recipients.length - 1}</span>}</span> },
    { key: "status", header: "Outcome", width: 150, sort: (l) => l.status, render: (l) => <span title={l.detail}><Badge tone={TONE[l.status]}>{NOTIFY_STATUS_LABEL[l.status]}</Badge></span> },
  ];
  const csv = () => {
    copyText(toCsv(shown.map((l) => ({ time: l.at, event: eventName(l.event), title: l.title, channel: CHANNEL_LABEL[l.channel], recipients: l.recipients.join("; "), outcome: NOTIFY_STATUS_LABEL[l.status], detail: l.detail ?? "", record: l.record?.label ?? "", test: l.test ? "yes" : "" }))));
    toast(`Copied ${shown.length} rows as CSV`, "copy");
  };
  const any = ch.length || st.length || ev.length || q || hideTests;

  return (
    <SettingsFrame id="notification-center" wide title="Notification center"
      sub="Everything the notification rules sent, held or skipped — per channel, with the reason. Use it to check that the right people heard about the right things."
      actions={<>
        <button className="btn" onClick={csv}><Icon name="copy" size={15} /> Copy as CSV</button>
        <Link className="btn" to="/configure/notifications"><Icon name="settings" size={15} /> Rules</Link>
      </>}>
      <div className="grid g4">
        <Kpi value={count((l) => l.status === "delivered" || l.status === "demo")} label="Sent" icon="send" meta={range === "all" ? "all time" : `last ${range === "1" ? "24 hours" : `${range} days`}`} />
        <Kpi value={count((l) => l.status === "digest" || l.status === "held")} label="Waiting (digest / quiet hours)" icon="clock" onClick={() => setSt(["digest", "held"])} />
        <Kpi value={count((l) => l.status === "suppressed")} label="Below threshold" icon="filter" onClick={() => setSt(["suppressed"])} />
        <Kpi value={failed} label="Failed" icon="alert" tone={failed ? "crit" : "neutral"} onClick={failed ? () => setSt(["failed"]) : undefined} />
      </div>
      <DataTable rows={shown} columns={cols} rowKey={(l) => l.id} onRowClick={setOpen} initialSort={{ key: "at", dir: "desc" }} pageSize={25}
        toolbar={<div className="row wrap" style={{ gap: 8 }}>
          <SearchInput value={q} onChange={setQ} placeholder="Search notifications" style={{ width: 240 }} />
          <Seg value={range} onChange={setRange} options={[{ value: "1", label: "24h" }, { value: "7", label: "7d" }, { value: "30", label: "30d" }, { value: "all", label: "All" }]} />
          <FilterChip label="Channel" selected={ch} onChange={setCh} options={(Object.keys(CHANNEL_LABEL) as NotifyChannel[]).map((c) => ({ value: c, label: CHANNEL_LABEL[c], count: count((l) => l.channel === c) }))} />
          <FilterChip label="Outcome" selected={st} onChange={setSt} options={(Object.keys(NOTIFY_STATUS_LABEL) as NotifyStatus[]).map((s) => ({ value: s, label: NOTIFY_STATUS_LABEL[s], count: count((l) => l.status === s) }))} />
          <FilterChip label="Event" selected={ev} onChange={setEv} searchable options={[...new Set(inRange.map((l) => l.event))].map((e) => ({ value: e, label: eventName(e), count: count((l) => l.event === e) }))} />
          <label className="row small muted" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={hideTests} onChange={(e) => setHideTests(e.target.checked)} /> Hide tests</label>
          {any ? <button className="btn sm ghost" onClick={() => { setCh([]); setSt([]); setEv([]); setQ(""); setHideTests(false); }}>Clear</button> : null}
          <span className="spacer" />
          <button className="btn sm ghost" onClick={() => setClear(true)} disabled={!log.length}><Icon name="trash" size={13} /> Clear log</button>
        </div>}
        empty={<div className="muted small" style={{ padding: 24, textAlign: "center" }}>No notifications match. Send a test from <Link className="link" to="/configure/notifications">Notifications</Link>.</div>} />

      <Drawer open={!!open} onClose={() => setOpen(null)} title={open?.title ?? ""} sub={open ? `${eventName(open.event)} · ${fmtDate(open.at)}` : undefined}
        actions={open?.link ? <Link className="btn" to={open.link} onClick={() => setOpen(null)}><Icon name="arrowUpRight" size={15} /> Open {open.record ? kindLabel(open.record.kind).toLowerCase() : "page"}</Link> : undefined}>
        {open && (
          <div className="col" style={{ gap: 14 }}>
            <div className="row wrap" style={{ gap: 10 }}><Channel ch={open.channel} /><Badge tone={TONE[open.status]}>{NOTIFY_STATUS_LABEL[open.status]}</Badge>{open.test && <Badge>Test</Badge>}{open.severity && <Badge outline>{open.severity}</Badge>}</div>
            {open.detail && <div className={open.status === "failed" ? "st-bad small" : "muted small"}><Icon name={open.status === "failed" ? "alert" : "info"} size={14} /> {open.detail}</div>}
            <div className="col" style={{ gap: 4 }}><span className="section-label">Recipients</span><span className="small" style={{ overflowWrap: "anywhere" }}>{open.recipients.join(", ") || "—"}</span></div>
            {open.record && <div className="col" style={{ gap: 4 }}><span className="section-label">About</span><span className="small">{kindLabel(open.record.kind)} · {open.record.label}</span></div>}
            <div className="col" style={{ gap: 4 }}><span className="section-label">Message</span><div className="st-mail"><div className="mb" style={{ minHeight: 0, overflowWrap: "anywhere" }}>{open.body}</div></div></div>
          </div>
        )}
      </Drawer>
      <ConfirmDialog open={clear} onClose={() => setClear(false)} danger confirmLabel="Clear log" title="Clear the notification log?" body={`Removes all ${log.length} entries from this list. Notifications already delivered are not recalled, and the sent mail log is kept.`}
        onConfirm={() => { notifyLogSlice.set([]); toast("Notification log cleared", "trash"); }} />
    </SettingsFrame>
  );
}
