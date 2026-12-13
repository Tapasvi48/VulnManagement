/**
 * Live partner portal: what an OEM / MSP account sees after signing in (nothing else of the
 * console). Their organization's tickets, each ticket's vulnerabilities with the hosts to fix,
 * and the updates a partner may make: In progress / Waiting on vendor / Resolved, comments, and
 * the solution status of each vulnerability. Backed by /api/portal/*.
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { Icon, Mark } from "../ui/icons";
import { Badge, EmptyState, SeverityBadge, Tabs, cx, useToast } from "../ui/kit";
import * as api from "./api";
import { useLiveSession } from "./ui";
import { severityOf } from "./map";
import "./live.css";

const STATUS_LABEL: Record<string, string> = { open: "Open", in_progress: "In progress", waiting_vendor: "Waiting on vendor", resolved: "Resolved, awaiting rescan", verified: "Verified" };
const STATUS_TONE: Record<string, string> = { open: "info", in_progress: "violet", waiting_vendor: "med", resolved: "accent", verified: "low" };
const SOLUTION: { value: string; label: string }[] = [
  { value: "solution_available", label: "Rollout pending (fix available)" },
  { value: "solution_not_available", label: "No solution yet" },
  { value: "no_remark", label: "No remark" },
];
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function LivePortal() {
  const session = useLiveSession();
  const toast = useToast();
  const [list, setList] = useState<{ organization: string; counts: Record<string, number>; items: api.TicketSummary[] } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [tab, setTab] = useState<"open" | "done">("open");
  const [selId, setSelId] = useState<string | null>(null);
  const [detail, setDetail] = useState<api.PortalTicketDetail | null>(null);
  const [detailErr, setDetailErr] = useState<string | null>(null);
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setErr(null);
    try { setList(await api.portal.tickets()); } catch (e) { setErr(errText(e)); }
  }, []);
  useEffect(() => { void load(); }, [load]);
  const shown = useMemo(() => (list?.items ?? []).filter((t) => (tab === "open" ? !["resolved", "verified"].includes(t.status) : ["resolved", "verified"].includes(t.status))), [list, tab]);
  const sel = shown.find((t) => t.id === selId) ?? shown[0] ?? null;
  useEffect(() => {
    if (!sel) { setDetail(null); return; }
    let on = true;
    setDetailErr(null);
    api.portal.ticket(sel.id).then((d) => on && setDetail(d), (e) => on && setDetailErr(errText(e)));
    return () => { on = false; };
  }, [sel?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const act = async (what: string, fn: () => Promise<unknown>) => {
    setBusy(true);
    try { await fn(); toast(what, "checkCircle"); if (sel) setDetail(await api.portal.ticket(sel.id)); void load(); }
    catch (e) { toast(errText(e), "alert"); }
    finally { setBusy(false); }
  };
  const open = (list?.items ?? []).filter((t) => !["resolved", "verified"].includes(t.status));
  const user = session?.user;

  return (
    <div className="lv-portal">
      <header className="lv-portal-top">
        <Mark size={24} />
        <span className="strong">TelecomSec partner portal</span>
        <span className="spacer" />
        {user && <span className="small muted">{user.name} · {user.organization ?? user.role_label}</span>}
        <button className="btn sm" onClick={() => session?.signOut()}><Icon name="logout" size={14} /> Sign out</button>
      </header>
      <main className="lv-portal-main">
        <div className="lv-kpis">
          <div className="lv-kpi"><div className="v">{open.length}</div><div className="l">Open tickets</div></div>
          <div className="lv-kpi"><div className="v">{open.filter((t) => t.overdue).length}</div><div className="l">Overdue</div></div>
          <div className="lv-kpi"><div className="v">{open.reduce((s, t) => s + t.vulnerabilities_open, 0)}</div><div className="l">Open vulnerabilities</div></div>
          <div className="lv-kpi"><div className="v">{open.reduce((s, t) => s + t.hosts_open, 0)}</div><div className="l">Hosts to fix</div></div>
        </div>
        {err && <div className="lv-status error" role="alert"><Icon name="alert" size={16} /><span className="lv-status-msg"><b>Could not load your tickets.</b> {err}</span><button className="btn sm" onClick={() => void load()}>Retry</button></div>}
        {!list && !err && <div className="lv-status"><span className="lv-spin" /><span className="lv-status-msg">Loading your tickets…</span></div>}
        {list && (
          <div className="lv-portal-split">
            <section className="lv-panel" style={{ padding: 10 }}>
              <Tabs value={tab} onChange={setTab} tabs={[{ value: "open", label: "Open", count: open.length }, { value: "done", label: "Resolved", count: list.items.length - open.length }]} />
              {shown.length === 0 && <EmptyState icon="ticket" title={tab === "open" ? "No open tickets" : "Nothing resolved yet"} body={`Tickets assigned to ${list.organization} show up here.`} />}
              {shown.map((t) => (
                <button key={t.id} className={cx("lv-portal-row", sel?.id === t.id && "on")} onClick={() => setSelId(t.id)}>
                  <span className="row" style={{ gap: 8 }}><span className="mono small">{t.ref}</span><span className={cx("badge", `tone-${STATUS_TONE[t.status] ?? "neutral"}`)}>{STATUS_LABEL[t.status] ?? t.status_label}</span>{t.overdue && <Badge tone="crit">Overdue</Badge>}</span>
                  <span className="strong ellipsis">{t.title}</span>
                  <span className="faint xs">{t.vulnerabilities_open} open of {t.vulnerabilities} · {t.hosts_open} hosts{t.due_date ? ` · due ${t.due_date}` : ""}</span>
                </button>
              ))}
            </section>
            <section className="lv-panel">
              {!sel && <EmptyState icon="ticket" title="Pick a ticket" />}
              {sel && detailErr && <div className="lv-status error"><Icon name="alert" size={16} /><span className="lv-status-msg">{detailErr}</span></div>}
              {sel && !detail && !detailErr && <div className="lv-status"><span className="lv-spin" />Loading {sel.ref}…</div>}
              {sel && detail && detail.id === sel.id && (
                <>
                  <div className="lv-panel-head">
                    <h3>{detail.ref} · {detail.title}</h3>
                    <span className="spacer" />
                    {(["in_progress", "waiting_vendor", "resolved"] as const).map((s) => (
                      <button key={s} className={cx("btn sm", detail.status === s && "primary")} disabled={busy || detail.status === s || detail.status === "verified"}
                        onClick={() => void act(`${detail.ref}: ${STATUS_LABEL[s]}`, () => api.portal.updateTicket(detail.id, { status: s }))}>{STATUS_LABEL[s].replace(", awaiting rescan", "")}</button>
                    ))}
                  </div>
                  {detail.notes && <p className="small muted" style={{ margin: 0, whiteSpace: "pre-wrap" }}>{detail.notes}</p>}
                  <table className="lv-table">
                    <thead><tr><th>Vulnerability</th><th>Severity</th><th>Hosts to fix</th><th>Your status</th></tr></thead>
                    <tbody>
                      {detail.vulnerability_items.map((v) => (
                        <tr key={v.id}>
                          <td><div className="strong">{v.vulnerability_name}</div><div className="faint xs mono">{v.cves.slice(0, 4).join(", ") || v.node_type}</div></td>
                          <td><SeverityBadge severity={severityOf(v.priority_bucket)} /></td>
                          <td className="small">{v.hosts.slice(0, 4).join(", ")}{v.hosts.length > 4 ? ` +${v.hosts.length - 4}` : ""}{!v.hosts.length && <span className="faint">{v.open_hosts} host(s)</span>}</td>
                          <td>
                            {v.solution_status === "resolved" ? <Badge tone="low">Resolved</Badge> : (
                              <select className="select sm" value={v.solution_status} disabled={busy}
                                onChange={(e) => void act("Status saved", () => api.portal.updateVulnerability(v.id, e.target.value))}>
                                {SOLUTION.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                              </select>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <div className="col" style={{ gap: 6 }}>
                    <label className="small strong" htmlFor="lv-pc">Message to the TelecomSec security team</label>
                    <textarea id="lv-pc" className="input" rows={3} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Progress, ETA, workaround…" />
                    <div><button className="btn primary sm" disabled={busy || !comment.trim()} onClick={() => void act("Comment sent", async () => { await api.portal.updateTicket(detail.id, { comment: comment.trim() }); setComment(""); })}>Send</button></div>
                  </div>
                  <div className="col" style={{ gap: 4 }}>
                    <span className="small strong">Activity</span>
                    {detail.events.slice().reverse().slice(0, 20).map((e, i) => (
                      <div key={i} className="small"><span className="faint xs">{e.at ? new Date(e.at).toLocaleString() : ""}</span> · <b>{e.actor}</b> {e.detail}</div>
                    ))}
                  </div>
                </>
              )}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
