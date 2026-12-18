/**
 * IP drawer tabs that read the EASM server directly when the console has a backend: console context, services
 * (all port states), web services with crawled pages, certificates, changes, scan history and passive intel.
 * Routes: GET /host/{ip}, GET /page-shots?ip=, GET /intel/{ip}, POST /host/{ip}/intel, GET /whois?domain=, GET /dns?q=.
 * Demo mode falls back to the local inventory.
 */
import { useState, type ReactNode } from "react";
import { useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { assetsSlice } from "../../data/core";
import { linkAssets, daysLeft, type EaHost } from "../../data/easm";
import { isRemote } from "../../live/easm";
import { openEntity, Brand, vendorOf, TelcoTag, GradeBadge, Shot, RiskMeter, SEV_COLOR, dateShort, dateTime, agoShort, cap } from "./common";
import { ConsoleContextCard, SnapshotModal } from "./drawers";
import { useEa } from "./store";
import { refreshIntel } from "./actions";
import { useEaGet, invalidate, ShotViewer, VtPill, Ago, type ShotItem, type SrvConsoleAsset, type SrvVt } from "./inv";

/* eslint-disable @typescript-eslint/no-explicit-any */
export interface SrvHostDetail {
  ip: string; hostname?: string; asset?: SrvConsoleAsset | null; ports?: { port: number; proto: string; service?: string; product?: string; version?: string; state?: string; risk?: number; first_seen?: string; last_seen?: string; baselined?: number }[];
  port_counts?: Record<string, number>; changes?: { id: number; at: string; port?: number | null; kind: string; severity: string; detail: string; acknowledged?: number }[];
  scan_history?: { id: number; kind: string; status: string; tool?: string; started_at?: string; finished_at?: string; message?: string }[];
  intel?: Record<string, any>; whois?: any; tags?: string[]; seed?: { label?: string; value?: string; owner?: string; lob?: string } | null; nessus_status?: any;
}
export function useHostDetail(h?: EaHost) {
  const remote = isRemote();
  return useEaGet<SrvHostDetail>(remote && h && h.surface === "external" ? `/host/${encodeURIComponent(h.ip)}` : null, 30_000);
}

function KV({ rows }: { rows: [ReactNode, ReactNode][] }) {
  return <div className="ea-kv">{rows.filter((r) => r[1] !== undefined && r[1] !== null && r[1] !== "").map(([k, v], i) => <div key={i} className="r"><span className="k">{k}</span><span className="v">{v}</span></div>)}</div>;
}
function Sec({ title, children, actions }: { title: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return <section className="ea-sec"><div className="ea-sec-h"><span>{title}</span><span className="spacer" />{actions}</div>{children}</section>;
}
const errText = (e?: string) => (e ?? "").replace(/^HTTP \d+ from [^:]+: /, "");

/** Console context: the console asset with this IP, its LOB, owner, EDR status and open console findings. */
export function HostConsole({ h }: { h: EaHost }) {
  const ea = useEa();
  const assets = assetsSlice.use();
  const d = useHostDetail(h);
  if (!isRemote()) return <ConsoleContextCard demoLink={linkAssets(h, ea.lobOf(h), assets)} />;
  if (d.error && !d.data) return <div className="ea-empty-sm">Could not read the console context: {errText(d.error)}</div>;
  return <ConsoleContextCard asset={d.data ? d.data.asset ?? null : undefined} loading={d.loading} />;
}

/** Every port the scanners recorded, with its state (remote), or the open ports (demo). */
export function HostServices({ h }: { h: EaHost }) {
  const ea = useEa();
  const d = useHostDetail(h);
  const [all, setAll] = useState(false);
  const local = ea.ports.filter((p) => p.hostId === h.id);
  if (isRemote() && d.data?.ports) {
    const rows = d.data.ports.filter((p) => all || (p.state ?? "open") === "open");
    const pc = d.data.port_counts ?? {};
    return (
      <>
        <div className="row small" style={{ gap: 8, marginBottom: 8 }}>
          <span>{pc.open ?? 0} open</span>{(pc.claimed ?? 0) > 0 && <span className="muted">· {pc.claimed} claimed by a passive source</span>}{(pc.unverified ?? 0) > 0 && <span className="muted">· {pc.unverified} unverified</span>}{(pc.closed ?? 0) > 0 && <span className="muted">· {pc.closed} closed</span>}
          <span className="spacer" />
          {rows.length !== d.data.ports.length || all ? <label className="row xs" style={{ gap: 4 }}><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />Show every state</label> : null}
        </div>
        {!rows.length ? <div className="ea-empty-sm">No open ports recorded.</div> : (
          <div className="ea-list">{rows.map((p) => {
            const lp = local.find((x) => x.port === p.port && x.proto === p.proto);
            return (
              <button key={`${p.port}/${p.proto}`} className="ea-li" onClick={() => lp && openEntity("service", lp.id)} disabled={!lp}>
                <span className="mono small" style={{ width: 84 }}>{p.port}/{p.proto}</span>
                <Brand name={vendorOf(p.product ?? "")}>{p.product || p.service || "—"}</Brand>
                <span className="muted small grow ellipsis" style={{ textAlign: "left" }}>{p.version}</span>
                <TelcoTag port={p.port} proto={p.proto as "tcp"} service={p.service ?? ""} product={p.product ?? ""} />
                {p.state && p.state !== "open" && <span className="ea-pill">{cap(p.state)}</span>}
                {p.state === "open" && !p.baselined && <span className="ea-pill info">New</span>}
                {typeof p.risk === "number" && <span style={{ width: 90 }}><RiskMeter v={p.risk} /></span>}
              </button>
            );
          })}</div>
        )}
      </>
    );
  }
  if (isRemote() && d.loading) return <div className="ea-empty-sm">Loading services…</div>;
  if (!local.length) return <div className="ea-empty-sm">No open services recorded.</div>;
  return (
    <div className="ea-list">{local.map((p) => (
      <button key={p.id} className="ea-li" onClick={() => openEntity("service", p.id)}>
        <span className="mono small" style={{ width: 84 }}>{p.port}/{p.proto}</span>
        <Brand name={vendorOf(p.product, p.title)}>{p.product || p.service}</Brand>
        <span className="muted small grow ellipsis" style={{ textAlign: "left" }}>{p.version}</span>
        <TelcoTag port={p.port} proto={p.proto} service={p.service} product={p.product} title={p.title} />
        {!p.baselined && <span className="ea-pill info">New</span>}
        <span style={{ width: 90 }}><RiskMeter v={p.risk} /></span>
      </button>
    ))}</div>
  );
}

interface SrvShotRow { ip: string; port: number; path: string; url: string; title: string; status: number | null; file: string | null; html_url: string | null; size: number | null; last_seen: string | null; stale: boolean }
/** Web services on the host, each with its screenshot, headers and the pages the crawler saved. */
export function HostWeb({ h }: { h: EaHost }) {
  const ea = useEa();
  const remote = isRemote();
  const web = ea.web.filter((w) => w.hostId === h.id);
  const shots = useEaGet<{ rows: SrvShotRow[] }>(remote ? `/page-shots?ip=${encodeURIComponent(h.ip)}` : null);
  const [snap, setSnap] = useState<(typeof web)[number] | null>(null);
  const [view, setView] = useState<{ items: ShotItem[]; i: number } | null>(null);
  if (!web.length) return <div className="ea-empty-sm">No web service answered on this host.</div>;
  return (
    <>
      {web.map((w) => {
        const items: ShotItem[] = remote
          ? (shots.data?.rows ?? []).filter((r) => r.port === w.port).map((r) => ({ url: r.url, title: r.title, ip: r.ip, port: r.port, status: r.status, file: r.file, htmlUrl: r.html_url, snapshot: r.path === "/" && !r.html_url, size: r.size, server: w.server, kind: r.path === "/" ? "Home page" : "Page", lastSeen: r.last_seen ?? undefined }))
          : [{ url: w.url, title: w.title, ip: w.ip, port: w.port, status: w.status, file: w.shotFile, server: w.server, kind: "Home page", lastSeen: w.lastSeen }, ...w.pages.map((p) => ({ url: p.url, title: p.title, ip: w.ip, port: w.port, status: p.status, server: w.server, kind: "Page" }))];
        return (
          <Sec key={w.id} title={<span className="mono">{w.url}</span>} actions={<>
            <button className="btn sm ghost" onClick={() => openEntity("webapp", w.id)}>Open web app</button>
            <button className="btn sm ghost" onClick={() => setSnap(w)}><Icon name="code" size={13} />Saved HTML</button>
          </>}>
            <div className="row" style={{ gap: 14, alignItems: "flex-start" }}>
              <button style={{ width: 220, flex: "none", padding: 0, border: 0, background: "none", cursor: "pointer" }} onClick={() => setView({ items, i: 0 })} aria-label={`View ${w.url}`}>
                <Shot url={w.url} title={w.title} seed={w.shot} status={w.status} file={w.shotFile} />
              </button>
              <KV rows={[["Status", w.status], ["Title", w.title || "—"], ["Server", <Brand key="s" name={vendorOf(w.server)}>{w.server || "—"}</Brand>], ["TLS grade", <GradeBadge key="g" g={w.tlsGrade} />], ["CDN / WAF", [w.cdn, w.waf].filter(Boolean).join(" · ") || "—"], ["Technologies", w.tech.join(", ") || "—"], ["Missing headers", w.missingHeaders.join(", ") || "None"]]} />
            </div>
            <div className="small strong" style={{ margin: "10px 0 4px" }}>Crawled pages ({items.length})</div>
            {remote && shots.loading && !shots.data ? <div className="ea-empty-sm">Loading crawled pages…</div>
              : !items.length ? <div className="ea-empty-sm">{shots.error ? errText(shots.error) : "No pages crawled on this service yet."}</div>
              : <div className="ea-list">{items.slice(0, 40).map((p, i) => (
                <button key={p.url + i} className="ea-li" onClick={() => setView({ items, i })}>
                  <span className="mono small" style={{ width: 36, color: p.status && p.status >= 400 ? "var(--high)" : undefined }}>{p.status ?? "—"}</span>
                  <span className="grow ellipsis mono small" style={{ textAlign: "left" }}>{p.url}</span>
                  <span className="muted small ellipsis" style={{ maxWidth: 200 }}>{p.title}</span>
                  {p.file && <Icon name="eye" size={13} />}{p.htmlUrl && <Icon name="code" size={13} />}
                </button>
              ))}</div>}
          </Sec>
        );
      })}
      {snap && <SnapshotModal url={snap.url} title={snap.title} server={snap.server} ip={snap.ip} port={snap.port} onClose={() => setSnap(null)} />}
      {view && <ShotViewer items={view.items} index={view.i} onClose={() => setView(null)} />}
    </>
  );
}

export function HostCerts({ h }: { h: EaHost }) {
  const ea = useEa();
  const certs = ea.certs.filter((c) => c.hostId === h.id);
  if (!certs.length) return <div className="ea-empty-sm">No TLS certificate was collected from this host.</div>;
  return (
    <div className="ea-list">{certs.map((c) => { const d = daysLeft(c.notAfter); return (
      <button key={c.id} className="ea-li" onClick={() => openEntity("certificate", c.id)}>
        <span className="mono small" style={{ width: 54 }}>:{c.port}</span>
        <span className="grow ellipsis" style={{ textAlign: "left" }}><span className="strong">{c.cn}</span> <span className="muted small">{c.issuer}</span></span>
        <GradeBadge g={c.grade} />
        <span className="small" style={{ width: 120, textAlign: "right", color: d < 0 ? "var(--crit)" : d <= 30 ? "var(--high)" : undefined }}>{d < 0 ? `expired ${-d}d ago` : `${d} days left`}</span>
        {c.selfSigned && <span className="ea-pill bad">Self-signed</span>}
      </button>
    ); })}</div>
  );
}

export function HostChanges({ h }: { h: EaHost }) {
  const ea = useEa();
  const d = useHostDetail(h);
  const list = isRemote() && d.data?.changes
    ? d.data.changes.map((c) => ({ id: String(c.id), at: c.at, kind: c.kind, severity: (c.severity in SEV_COLOR ? c.severity : "info") as keyof typeof SEV_COLOR, detail: c.detail, ack: !!c.acknowledged, port: c.port ?? undefined }))
    : ea.changes.filter((c) => c.hostId === h.id).slice(0, 80).map((c) => ({ id: c.id, at: c.at, kind: c.kind, severity: c.severity, detail: c.detail + (c.before ? ` (${c.before} → ${c.after})` : ""), ack: c.acknowledged, port: c.port }));
  if (isRemote() && d.loading && !d.data) return <div className="ea-empty-sm">Loading changes…</div>;
  if (!list.length) return <div className="ea-empty-sm">No changes recorded since the baseline.</div>;
  return (
    <div className="ea-timeline">
      {list.map((c) => (
        <div key={c.id} className="ea-tl">
          <span className="dot" style={{ background: SEV_COLOR[c.severity] }} />
          <div className="col minw0" style={{ gap: 2 }}>
            <span className="small strong">{c.detail}</span>
            <span className="xs muted" title={dateTime(c.at)}>{agoShort(c.at)} · {c.kind.replace(/_/g, " ")}{c.port ? ` · port ${c.port}` : ""}{c.ack ? " · acknowledged" : ""}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

export function HostHistory({ h }: { h: EaHost }) {
  const d = useHostDetail(h);
  const scans = d.data?.scan_history ?? [];
  return (
    <>
      <KV rows={[["First seen", <span key="f" title={dateTime(h.firstSeen)}>{dateShort(h.firstSeen)}</span>], ["Last seen", <Ago key="l" at={h.lastSeen} />], ["Seed", d.data?.seed?.label ?? undefined]]} />
      <Sec title="Scans that covered this host">
        {!isRemote() ? <div className="ea-empty-sm">Scan history is available with the console backend.</div>
          : d.loading && !d.data ? <div className="ea-empty-sm">Loading scan history…</div>
          : !scans.length ? <div className="ea-empty-sm">{d.error ? errText(d.error) : "No scan has covered this host yet."}</div>
          : <div className="ea-list">{scans.map((s) => (
            <div key={s.id} className="ea-li">
              <span className="mono small" style={{ width: 50 }}>#{s.id}</span>
              <span className={`ea-pill ${s.status === "done" || s.status === "finished" ? "live" : s.status === "failed" || s.status === "error" ? "bad" : ""}`}>{cap(s.status)}</span>
              <span className="small" style={{ width: 90 }}>{cap(s.kind || "scan")}</span>
              <span className="grow ellipsis small muted" title={s.message}>{s.tool ? `${s.tool} · ` : ""}{s.message}</span>
              <span className="xs muted" title={s.started_at ? dateTime(s.started_at) : undefined}>{agoShort(s.finished_at || s.started_at)}</span>
            </div>
          ))}</div>}
      </Sec>
    </>
  );
}

interface SrvIntel { query?: string; ip?: string; resolved?: string; fetched_at?: string; errors?: Record<string, string>;
  whois?: { handle?: string; name?: string; org?: string; description?: string; range?: string; cidr?: string; country?: string; type?: string; registry?: string; abuse?: string; abuse_email?: string; registered?: string; last_changed?: string };
  routing?: { prefix?: string; announced?: boolean; asns?: { asn: string | number; holder?: string }[]; origin?: string | number; holder?: string; rir_block?: string };
  passive?: { ports?: number[]; vulns?: string[]; hostnames?: string[]; cpes?: string[]; tags?: string[] } }
/** Reputation (stored VirusTotal record, refresh on demand) and passive registry / routing / InternetDB data. */
export function HostIntel({ h, fallback }: { h: EaHost; fallback: ReactNode }) {
  const toast = useToast();
  const d = useHostDetail(h);
  const p = useEaGet<SrvIntel>(isRemote() ? `/intel/${encodeURIComponent(h.ip)}` : null, 600_000);
  const [busy, setBusy] = useState(false);
  if (!isRemote()) return <>{fallback}</>;
  const vt = d.data?.intel?.virustotal as (SrvVt & { fetched_at?: string }) | undefined;
  const refresh = async () => { setBusy(true); try { const r = await refreshIntel(h.id, h.ip); toast(r.message, r.ok ? "check" : "alert"); if (r.ok) { invalidate(`/host/${encodeURIComponent(h.ip)}`, "/hosts"); d.reload(); } } finally { setBusy(false); } };
  const w = p.data?.whois, rt = p.data?.routing, pv = p.data?.passive;
  const list = (a?: (string | number)[]) => (a?.length ? a.join(", ") : "—");
  return (
    <>
      <Sec title="Reputation" actions={<button className="btn sm" disabled={busy} onClick={() => void refresh()}><Icon name="refresh" size={13} />{busy ? "Checking…" : "Check now"}</button>}>
        {vt ? <KV rows={[["Verdict", <VtPill key="v" vt={vt} />], ["Malicious", <span key="m" style={{ color: vt.malicious ? "var(--crit)" : undefined }}>{vt.malicious ?? 0}</span>], ["Suspicious", vt.suspicious ?? 0], ["Harmless", vt.harmless ?? 0], ["Undetected", vt.undetected ?? 0], ["Reputation score", vt.reputation], ["Checked", <Ago key="c" at={vt.fetched_at} />]]} />
          : <div className="ea-empty-sm">{d.loading ? "Loading…" : "No reputation lookup yet. Check now uses the VirusTotal key set in Settings."}</div>}
      </Sec>
      {p.loading && !p.data ? <div className="ea-empty-sm">Reading registry, routing and passive data…</div>
        : p.error && !p.data ? <div className="ea-empty-sm">Passive lookup failed: {errText(p.error)}</div>
        : <>
          <Sec title="Registry (whois / RDAP)">{w ? <KV rows={[["Network name", w.name], ["Organisation", w.org], ["Description", w.description], ["Range", w.range || w.cidr], ["Country", w.country], ["Registry", w.registry], ["Handle", w.handle], ["Abuse contact", w.abuse_email || w.abuse], ["Registered", w.registered && dateShort(w.registered)], ["Last changed", w.last_changed && dateShort(w.last_changed)]]} /> : <div className="ea-empty-sm">{p.data?.errors?.whois ?? "No registry record."}</div>}</Sec>
          <Sec title="Routing (BGP)">{rt ? <KV rows={[["Prefix", rt.prefix], ["Announced", rt.announced === undefined ? undefined : rt.announced ? "Yes" : "No"], ["Origin", rt.origin ? `AS${String(rt.origin).replace(/^AS/i, "")}${rt.holder ? ` · ${rt.holder}` : ""}` : undefined], ["All origins", rt.asns?.length ? rt.asns.map((a) => `AS${String(a.asn).replace(/^AS/i, "")}${a.holder ? ` ${a.holder}` : ""}`).join(", ") : undefined], ["RIR block", rt.rir_block]]} /> : <div className="ea-empty-sm">{p.data?.errors?.routing ?? "No routing data."}</div>}</Sec>
          <Sec title="Passive scan data (InternetDB)">{pv ? <KV rows={[["Ports", list(pv.ports)], ["Host names", list(pv.hostnames)], ["CPEs", list(pv.cpes)], ["Tags", list(pv.tags)], ["Known CVEs", list(pv.vulns)]]} /> : <div className="ea-empty-sm">{p.data?.errors?.passive ?? "No passive record."}</div>}</Sec>
          {p.data?.fetched_at && <div className="xs muted">Passive data read <Ago at={p.data.fetched_at} />.</div>}
        </>}
    </>
  );
}

/** Domain registration and DNS records from the server (whois + recorded DNS). */
export function DomainServer({ domain }: { domain: string }) {
  const w = useEaGet<{ domain: string; error?: string; whois?: { registrar?: string; registered?: string; expiry?: string; changed?: string; status?: string | string[]; nameservers?: string[] | string; dnssec?: string | boolean } }>(isRemote() ? `/whois?domain=${encodeURIComponent(domain)}` : null, 600_000);
  const dns = useEaGet<{ rows: { host: string; type: string; value: string; first_seen?: string; last_seen?: string }[]; total: number }>(isRemote() ? `/dns?q=${encodeURIComponent(domain)}&size=200` : null);
  if (!isRemote()) return null;
  const r = w.data?.whois;
  const arr = (v?: string | string[]) => (Array.isArray(v) ? v.join(", ") : v);
  const exp = r?.expiry ? daysLeft(r.expiry) : NaN;
  return (
    <>
      <Sec title="Registration (whois)">
        {w.loading && !w.data ? <div className="ea-empty-sm">Reading whois…</div> : w.error || w.data?.error || !r ? <div className="ea-empty-sm">{errText(w.error) || w.data?.error || "No whois record."}</div>
          : <KV rows={[["Registrar", r.registrar], ["Registered", r.registered && dateShort(r.registered)], ["Expires", r.expiry && <span key="e" style={{ color: exp < 30 ? "var(--crit)" : undefined }}>{dateShort(r.expiry)}{Number.isNaN(exp) ? "" : exp < 0 ? " (lapsed)" : ` (${exp} days)`}</span>], ["Last changed", r.changed && dateShort(r.changed)], ["Status", arr(r.status)], ["Name servers", arr(r.nameservers)], ["DNSSEC", r.dnssec === undefined ? undefined : String(r.dnssec)]]} />}
      </Sec>
      <Sec title={`DNS records${dns.data ? ` (${dns.data.total})` : ""}`}>
        {dns.loading && !dns.data ? <div className="ea-empty-sm">Loading DNS records…</div> : !dns.data?.rows.length ? <div className="ea-empty-sm">{errText(dns.error) || "No DNS records recorded for this domain."}</div>
          : <div className="ea-list">{dns.data.rows.slice(0, 80).map((x, i) => <div key={i} className="ea-li"><span className="mono small" style={{ width: 54 }}>{x.type}</span><span className="mono small ellipsis" style={{ width: 220 }}>{x.host}</span><span className="mono small grow ellipsis" title={x.value}>{x.value}</span></div>)}</div>}
      </Sec>
    </>
  );
}
