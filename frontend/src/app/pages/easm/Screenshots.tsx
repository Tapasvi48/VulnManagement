/**
 * Screenshots: every crawled page of every web service, grouped by host and then by service, with a viewer that
 * shows the screenshot, the HTML the page served (sandboxed, no scripts, no network) and a link to the live page.
 * Remote: GET /page-shots (pages + service summaries), images from /shots/{file}, HTML from /page-html or
 * /web/snapshot. Demo: built from the web inventory.
 */
import { useMemo, useState } from "react";
import { PageHeader, SearchInput, Seg, FilterChip } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { EaFrame } from "./frame";
import { openEntity, GradeBadge, Shot, CopyMenu, fmtN, ChipX, LobTag } from "./common";
import { easmFileUrl } from "../../live/easm";
import { useEa, emptyNote } from "./store";
import { lobName } from "../../data/easm";
import { useEaGet, StatStrip, Stat, Ago, ShotViewer, groupBy, ipSortKey, useDebounced, type ShotItem } from "./inv";

interface SrvShot { ip: string; port: number; path: string; url: string; scheme: string; host: string; title: string; status: number | null; file: string | null; html_url: string | null; size: number | null; content_type: string | null; first_seen: string | null; last_seen: string | null; last_scan_id: number; stale: boolean; error: boolean }
interface SrvSvc { ip: string; port: number; scheme: string; host: string; title: string; status: number | null; server: string; tech: string; tls_grade: string; cdn: string; waf: string; pages: number; shots: number; html: number; stale: number }
interface Page extends ShotItem { id: string; path: string; host: string; stale: boolean; error: boolean; seed?: number; firstSeen?: string }
interface Svc { ip: string; port: number; scheme: string; host: string; title: string; server: string; tls: string; cdn: string; waf: string; tech: string[] }

type Show = "all" | "shot" | "html" | "errors" | "stale";
const STATUS_CLASS = (s?: number | null) => (!s ? "none" : s >= 500 ? "5xx" : s >= 400 ? "4xx" : s >= 300 ? "3xx" : "2xx");
const STATUS_LABEL: Record<string, string> = { "2xx": "2xx OK", "3xx": "3xx Redirect", "4xx": "4xx Client error", "5xx": "5xx Server error", none: "No answer" };
const kb = (n?: number | null) => (n == null ? "" : n < 1024 ? `${n} B` : `${Math.round(n / 1024)} KB`);
const HOSTS_PER_PAGE = 20;

export function ScreenshotsPage() {
  const ea = useEa();
  const remote = ea.mode === "remote";
  const g = useEaGet<{ rows: SrvShot[]; total: number; services: SrvSvc[] }>(remote ? "/page-shots" : null);
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 200).trim().toLowerCase();
  const [show, setShow] = useState<Show>("all");
  const [status, setStatus] = useState<string[]>([]);
  const [lobs, setLobs] = useState<string[]>([]);
  const [limit, setLimit] = useState(HOSTS_PER_PAGE);
  const [view, setView] = useState<{ i: number; tab: "shot" | "html" | "live" } | null>(null);

  const hostByIp = useMemo(() => new Map(ea.hosts.filter((h) => h.surface === "external").map((h) => [h.ip, h])), [ea.hosts]);
  const { pages, svcs } = useMemo(() => {
    const svcs = new Map<string, Svc>();
    const pages: Page[] = [];
    if (remote) {
      for (const s of g.data?.services ?? []) svcs.set(`${s.ip}:${s.port}`, { ip: s.ip, port: s.port, scheme: s.scheme, host: s.host, title: s.title, server: s.server, tls: s.tls_grade, cdn: s.cdn, waf: s.waf, tech: (s.tech || "").split(/[,;]\s*/).filter(Boolean) });
      for (const r of g.data?.rows ?? []) {
        const home = r.path === "/";
        pages.push({ id: `${r.ip}:${r.port}${r.path}`, url: r.url, title: r.title, ip: r.ip, port: r.port, path: r.path, host: r.host, status: r.status, file: r.file, htmlUrl: r.html_url,
          snapshot: home && !r.html_url && svcs.has(`${r.ip}:${r.port}`), size: r.size, server: svcs.get(`${r.ip}:${r.port}`)?.server, kind: home ? "Home page" : "Page", lastSeen: r.last_seen ?? undefined, firstSeen: r.first_seen ?? undefined, stale: r.stale, error: r.error });
      }
    } else {
      for (const w of ea.web) {
        svcs.set(`${w.ip}:${w.port}`, { ip: w.ip, port: w.port, scheme: w.scheme, host: w.url.replace(/^https?:\/\//, "").split(/[:/]/)[0], title: w.title, server: w.server, tls: w.tlsGrade ?? "", cdn: w.cdn ?? "", waf: w.waf ?? "", tech: w.tech });
        pages.push({ id: `${w.ip}:${w.port}/`, url: w.url, title: w.title, ip: w.ip, port: w.port, path: "/", host: w.ip, status: w.status, file: w.shotFile, htmlUrl: null, snapshot: true, server: w.server, kind: "Home page", lastSeen: w.lastSeen, firstSeen: w.firstSeen, stale: false, error: w.status >= 400, seed: w.shot });
        w.pages.forEach((p, i) => {
          let path = "/";
          try { path = new URL(p.url).pathname.replace(/\/$/, "") || "/"; } catch { /* keep "/" */ }
          if (path === "/") return;
          pages.push({ id: `${w.ip}:${w.port}${path}`, url: p.url, title: p.title, ip: w.ip, port: w.port, path, host: w.ip, status: p.status, file: null, htmlUrl: null, server: w.server, kind: "Page", lastSeen: w.lastSeen, firstSeen: w.firstSeen, stale: false, error: p.status >= 400, seed: w.shot + i + 1 });
        });
      }
    }
    return { pages, svcs };
  }, [remote, g.data, ea.web]);
  const lobOfIp = (ip: string) => { const h = hostByIp.get(ip); return h ? ea.lobOf(h) : undefined; };

  const shown = useMemo(() => pages.filter((p) => {
    if (show === "shot" && !p.file) return false;
    if (show === "html" && !p.htmlUrl) return false;
    if (show === "errors" && !p.error) return false;
    if (show === "stale" && !p.stale) return false;
    if (status.length && !status.includes(STATUS_CLASS(p.status))) return false;
    if (lobs.length && !lobs.includes(lobOfIp(p.ip) ?? "")) return false;
    if (dq) { const h = hostByIp.get(p.ip); if (!`${p.ip} ${p.host} ${p.path} ${p.title} ${p.url} ${h?.hostname ?? ""}`.toLowerCase().includes(dq)) return false; }
    return true;
  }).sort((a, b) => ipSortKey(a.ip).localeCompare(ipSortKey(b.ip)) || a.port - b.port || (a.path === "/" ? -1 : b.path === "/" ? 1 : a.path.localeCompare(b.path))),
  [pages, show, status, lobs, dq, hostByIp]); // eslint-disable-line react-hooks/exhaustive-deps
  const byHost = useMemo(() => [...groupBy(shown, (p) => p.ip)], [shown]);
  const indexOf = useMemo(() => new Map(shown.map((p, i) => [p.id, i])), [shown]);

  const k = {
    pages: pages.length, shots: pages.filter((p) => p.file).length, html: pages.filter((p) => p.htmlUrl).length,
    errors: pages.filter((p) => p.error).length, stale: pages.filter((p) => p.stale).length, svcs: svcs.size,
    hosts: new Set(pages.map((p) => p.ip)).size,
  };
  const statusOpts = (["2xx", "3xx", "4xx", "5xx", "none"] as const).map((s) => ({ value: s, label: STATUS_LABEL[s], count: pages.filter((p) => STATUS_CLASS(p.status) === s).length })).filter((o) => o.count);
  const lobOpts = useMemo(() => { const m = new Map<string, number>(); for (const p of pages) { const l = lobOfIp(p.ip); if (l) m.set(l, (m.get(l) ?? 0) + 1); } return [...m].map(([v, n]) => ({ value: v, label: v, count: n })); }, [pages, hostByIp]); // eslint-disable-line react-hooks/exhaustive-deps
  const filtered = show !== "all" || status.length > 0 || lobs.length > 0 || !!dq;
  const clear = () => { setQ(""); setShow("all"); setStatus([]); setLobs([]); setLimit(HOSTS_PER_PAGE); };
  const openHost = (ip: string) => { const h = hostByIp.get(ip); if (h) openEntity("ip", h.id); };
  const pick = (s: Show) => { setShow(show === s ? "all" : s); setLimit(HOSTS_PER_PAGE); };

  return (
    <EaFrame wide>
      <PageHeader title="Screenshots" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Inventory", to: "/easm/assets" }, { label: "Screenshots" }]} actions={<>
        {remote && <button className="btn" disabled={g.loading} onClick={g.reload}><Icon name="refresh" size={14} />{g.loading ? "Loading…" : "Reload"}</button>}
        <CopyMenu what="pages" rows={() => shown.map((p) => ({ ip: p.ip, port: p.port, host: p.host, path: p.path, url: p.url, title: p.title, status: p.status ?? "", screenshot: p.file ? "yes" : "no", saved_html: p.htmlUrl ? "yes" : "no", stale: p.stale, first_seen: p.firstSeen ?? "", last_seen: p.lastSeen ?? "" }))} />
      </>} />
      <StatStrip>
        <Stat label="Pages" icon="file" value={fmtN(k.pages)} sub={`${fmtN(k.svcs)} web services on ${fmtN(k.hosts)} hosts`} onClick={clear} active={!filtered} />
        <Stat label="With screenshot" icon="eye" value={fmtN(k.shots)} tone="accent" sub={k.pages ? `${Math.round((k.shots / k.pages) * 100)}% of pages` : undefined} onClick={() => pick("shot")} active={show === "shot"} />
        <Stat label="Saved HTML" icon="code" value={fmtN(k.html)} sub="mirrored on the last crawl" onClick={() => pick("html")} active={show === "html"} />
        <Stat label="Errors" icon="alert" value={fmtN(k.errors)} tone={k.errors ? "high" : undefined} sub="answered 400 or above" onClick={() => pick("errors")} active={show === "errors"} />
        <Stat label="Not in latest scan" icon="clock" value={fmtN(k.stale)} sub="the last crawl did not see them" onClick={() => pick("stale")} active={show === "stale"} />
      </StatStrip>
      <div className="ea-toolbar">
        <SearchInput value={q} onChange={(v) => { setQ(v); setLimit(HOSTS_PER_PAGE); }} placeholder="IP, host name, path or title" style={{ width: 300 }} />
        <Seg size="sm" value={show} onChange={(v) => { setShow(v); setLimit(HOSTS_PER_PAGE); }} options={[{ value: "all", label: "All" }, { value: "shot", label: "Has screenshot" }, { value: "html", label: "HTML only" }, { value: "errors", label: "Errors" }, { value: "stale", label: "Not in latest scan" }]} />
        {statusOpts.length > 0 && <FilterChip label="HTTP status" options={statusOpts} selected={status} onChange={(v) => { setStatus(v); setLimit(HOSTS_PER_PAGE); }} />}
        {lobOpts.length > 1 && <FilterChip label="LOB" options={lobOpts.map((o) => ({ ...o, label: lobName(o.value) }))} selected={lobs} onChange={(v) => { setLobs(v); setLimit(HOSTS_PER_PAGE); }} />}
        <span className="spacer" />
        <span className="small muted">{fmtN(shown.length)} page{shown.length === 1 ? "" : "s"} on {fmtN(byHost.length)} host{byHost.length === 1 ? "" : "s"}</span>
      </div>
      {filtered && (
        <div className="ea-chips">
          {dq && <ChipX label={<>Search: <b>{q}</b></>} onClear={() => setQ("")} />}
          {show !== "all" && <ChipX label={<>Show: <b>{show === "shot" ? "Has screenshot" : show === "html" ? "HTML only" : show === "errors" ? "Errors" : "Not in latest scan"}</b></>} onClear={() => setShow("all")} />}
          {status.length > 0 && <ChipX label={<>HTTP status: <b>{status.join(", ")}</b></>} onClear={() => setStatus([])} />}
          {lobs.length > 0 && <ChipX label={<>LOB: <b>{lobs.length} selected</b></>} onClear={() => setLobs([])} />}
          <button className="btn sm ghost" onClick={clear}>Clear all</button>
        </div>
      )}
      {remote && g.loading && !g.data ? <div className="card ea-loading"><span className="ea-pulse" /> Loading crawled pages from the EASM server…</div>
        : remote && g.error && !g.data ? <div className="card ea-empty-sm">{emptyNote({ error: g.error }, "")}</div>
        : !byHost.length ? <div className="card ea-empty-sm">{pages.length ? "No page matches these filters." : remote ? "No pages have been crawled yet. Web services are screenshotted when a scan reaches the web step." : "No web services in the inventory."}</div>
        : (
          <div className="col" style={{ gap: 14 }}>
            {byHost.slice(0, limit).map(([ip, list]) => {
              const h = hostByIp.get(ip);
              const bySvc = [...groupBy(list, (p) => p.port)];
              return (
                <section key={ip} className="card ea-sg-host">
                  <div className="ea-sg-hosthead">
                    <button className="ea-link mono strong" onClick={() => openHost(ip)} disabled={!h}>{ip}</button>
                    {h?.hostname && <span className="small muted">{h.hostname}</span>}
                    {h && <LobTag id={ea.lobOf(h)} />}
                    <span className="spacer" />
                    <span className="xs muted">{fmtN(list.length)} page{list.length === 1 ? "" : "s"} · {fmtN(bySvc.length)} service{bySvc.length === 1 ? "" : "s"}</span>
                  </div>
                  {bySvc.map(([port, pl]) => {
                    const s = svcs.get(`${ip}:${port}`);
                    return (
                      <div key={port}>
                        <div className="ea-sg-svc small">
                          <span className="mono strong">{s?.scheme ?? "http"}://{s?.host && s.host !== ip ? s.host : ip}:{port}</span>
                          {s?.title && <span className="ellipsis" style={{ maxWidth: 320 }} title={s.title}>{s.title}</span>}
                          {s?.server && <span className="muted">{s.server}</span>}
                          {s?.tls && <GradeBadge g={s.tls as never} />}
                          {s?.waf && <span className="ea-pill info">WAF {s.waf}</span>}
                          {s?.cdn && <span className="ea-pill">CDN {s.cdn}</span>}
                          <span className="spacer" />
                          <span className="xs muted">{fmtN(pl.filter((p) => p.file).length)} screenshot{pl.filter((p) => p.file).length === 1 ? "" : "s"} · {fmtN(pl.filter((p) => p.htmlUrl).length)} saved HTML</span>
                        </div>
                        <div className="ea-sg">
                          {pl.map((p) => <PageCard key={p.id} p={p} remote={remote} onOpen={(tab) => setView({ i: indexOf.get(p.id) ?? 0, tab })} />)}
                        </div>
                      </div>
                    );
                  })}
                </section>
              );
            })}
            {byHost.length > limit && (
              <div className="row" style={{ justifyContent: "center", gap: 10 }}>
                <span className="small muted">Showing {fmtN(limit)} of {fmtN(byHost.length)} hosts</span>
                <button className="btn" onClick={() => setLimit(limit + HOSTS_PER_PAGE)}>Show {fmtN(Math.min(HOSTS_PER_PAGE, byHost.length - limit))} more</button>
                <button className="btn ghost" onClick={() => setLimit(byHost.length)}>Show all</button>
              </div>
            )}
          </div>
        )}
      {view && shown.length > 0 && <ShotViewer items={shown} index={view.i} tab={view.tab} onClose={() => setView(null)} onOpenHost={openHost} />}
    </EaFrame>
  );
}

function PageCard({ p, remote, onOpen }: { p: Page; remote: boolean; onOpen: (tab: "shot" | "html" | "live") => void }) {
  const src = p.file ? easmFileUrl(`/shots/${encodeURIComponent(p.file)}`) : "";
  const tone = p.error ? "var(--high)" : p.status && p.status >= 300 ? "var(--ink-3)" : "var(--low)";
  return (
    <div className={`ea-sg-card ${p.stale ? "stale" : ""}`}>
      <button className="ea-sg-thumb" onClick={() => onOpen(p.file || !remote ? "shot" : "html")} aria-label={`View ${p.url}`}>
        {src ? <img src={src} alt={`Screenshot of ${p.url}`} loading="lazy" />
          : !remote && p.seed !== undefined ? <Shot url={p.url} title={p.title} seed={p.seed} status={p.status ?? undefined} />
          : <span className="none"><Icon name={p.htmlUrl ? "code" : "eye"} size={18} />{p.htmlUrl ? "No screenshot, HTML saved" : "No screenshot taken"}</span>}
      </button>
      <div className="ea-sg-meta">
        <span className="row" style={{ gap: 6 }}><span className="p ellipsis grow" title={p.path}>{p.path}</span><span className="mono xs" style={{ color: tone }}>{p.status || "—"}</span></span>
        <span className="small ellipsis" title={p.title}>{p.title || <span className="faint">No title</span>}</span>
        <span className="acts">
          <span title={p.lastSeen}>{p.stale ? "Not in latest scan" : <>Seen <Ago at={p.lastSeen} /></>}</span>
          {p.size ? <span>· {kb(p.size)}</span> : null}
          <span className="spacer" />
          <button className="btn sm ghost" onClick={() => onOpen("shot")}>View</button>
          {(p.htmlUrl || p.snapshot) && <button className="btn sm ghost" onClick={() => onOpen("html")}>HTML</button>}
        </span>
      </div>
    </div>
  );
}
