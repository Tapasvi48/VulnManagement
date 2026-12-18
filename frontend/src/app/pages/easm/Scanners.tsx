/**
 * Scanners: the console's own scanner plus remote scanners that pull jobs over HTTPS.
 * Remote mode reads GET /nodes directly (online flag, heartbeat age, queued/running/finished jobs, tools, default and
 * next-pick scanner) and writes POST /nodes, POST /nodes/{id}/rotate, DELETE /nodes/{id}; the default scanner is the
 * default_scanner_id setting (PUT /settings).
 */
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { PageHeader, Modal, Field, ConfirmDialog, DataTable, Seg, SearchInput, useToast, copyText, Progress, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { personName, currentUser } from "../../data/core";
import { nodesSlice, logEa, type ScannerNode, type EaTarget } from "../../data/easm";
import { easmFetch, reloadRemote, easmBase } from "../../live/easm";
import { useColl, useEaMode, emptyNote } from "./store";
import { EaFrame } from "./frame";
import { dateShort, EaMenu, CopyMenu, ESelect, LobTag, fmtN } from "./common";
import { OpsStats, Ago, fmtSecs, srvIso, useSrv, useServerSettings, saveServerSettings } from "./opsKit";

const token = () => { const a = new Uint32Array(40); crypto.getRandomValues(a); return Array.from(a, (x) => "abcdefghijkmnpqrstuvwxyz23456789"[x % 32]).join(""); };

interface SrvNodeRow { id: number; name: string; token_hint?: string; created_at?: string; created_by?: string; last_seen_at?: string | null; last_ip?: string | null; version?: string | null; status?: string; note?: string | null; queued?: number; running?: number; finished?: number; online?: boolean; seen_seconds?: number | null; tools?: string[] }
interface SrvNodes { rows: SrvNodeRow[]; public_url?: string; remote_only?: boolean; default_scanner_id?: string; next_scanner_id?: number | null }
/** One scanner as this page shows it, from either the server's /nodes row or the demo slice. */
interface Vm { id: string; name: string; state: "online" | "busy" | "offline"; builtIn: boolean; version: string; lastSeen?: string; seenSeconds?: number | null; lastIp?: string; tokenHint: string; createdAt?: string; createdBy?: string; queued: number; running: number; finished?: number; tools: string[]; site: string; slots?: number }
const STATE: Record<Vm["state"], { tone: string; label: string }> = { online: { tone: "live", label: "Online" }, busy: { tone: "info", label: "Busy" }, offline: { tone: "bad", label: "Offline" } };

export function ScannersPage() {
  const toast = useToast();
  const nav = useNavigate();
  const remote = useEaMode() === "remote";
  const coll = useColl("nodes");
  const srv = useSrv<SrvNodes>(remote ? "/nodes" : null, { poll: 15000 });
  const targets = useColl("targets").rows;
  const scans = useColl("scans").rows;
  const settings = useServerSettings();
  const [create, setCreate] = useState(false);
  const [shownToken, setShownToken] = useState<{ node: string; token: string; id: string; deploy?: Deploy } | null>(null);
  const [del, setDel] = useState<Vm | null>(null);
  const [install, setInstall] = useState<Vm | null>(null);
  const [view, setView] = useState<"cards" | "table">("cards");
  const [q, setQ] = useState("");
  const [only, setOnly] = useState<"" | "online" | "offline" | "busy">("");

  const list: Vm[] = useMemo(() => {
    if (!remote) return coll.rows.map((n) => ({ id: n.id, name: n.name, state: n.status, builtIn: !!n.builtIn, version: n.version, lastSeen: n.lastSeen, lastIp: n.lastIp, tokenHint: n.tokenHint, createdAt: n.createdAt, createdBy: n.createdBy,
      queued: n.queue, running: scans.filter((s) => s.nodeId === n.id && s.status === "running").length, tools: [], site: n.site || n.note, slots: n.maxConcurrent }));
    const rows = (srv.data?.rows ?? []).map((n): Vm => ({ id: String(n.id), name: n.name, state: !n.online ? "offline" : (n.running ?? 0) > 0 ? "busy" : "online", builtIn: false, version: n.version || "—", lastSeen: srvIso(n.last_seen_at) || undefined,
      seenSeconds: n.seen_seconds, lastIp: n.last_ip ?? undefined, tokenHint: n.token_hint ?? "", createdAt: srvIso(n.created_at) || undefined, createdBy: n.created_by, queued: n.queued ?? 0, running: n.running ?? 0, finished: n.finished ?? 0, tools: n.tools ?? [], site: n.note ?? "" }));
    return srv.data?.remote_only ? rows : [{ id: "local", name: "Console scanner", state: "online", builtIn: true, version: "built in", tokenHint: "", queued: 0, running: 0, tools: [], site: "Runs on the console itself" }, ...rows];
  }, [remote, coll.rows, srv.data, scans]);
  const defaultId = remote ? srv.data?.default_scanner_id ?? "" : String(settings.default_scanner_id ?? "");
  const nextId = srv.data?.next_scanner_id != null ? String(srv.data.next_scanner_id) : "";
  const seedsOf = (n: Vm) => targets.filter((t) => (n.builtIn ? !t.scannerId || t.scannerId === "local" : t.scannerId === n.id));
  const reload = () => { if (remote) { void srv.reload(); reloadRemote("nodes"); } };

  const rotate = async (n: Vm) => {
    if (remote) {
      const r = await easmFetch<DeployResult>(`/nodes/${encodeURIComponent(n.id)}/rotate`, { method: "POST" });
      if (!r.ok) return toast(r.status === 403 ? "Only an admin can rotate scanner tokens" : r.error ?? "Could not rotate the token", "alert");
      reload();
      setShownToken({ node: n.name, id: n.id, token: r.data?.token ?? "", deploy: r.data });
      return;
    }
    const t = token();
    nodesSlice.set((l) => l.map((x) => (x.id === n.id ? { ...x, tokenHint: t.slice(-4) } : x)));
    logEa("node.rotate", n.name);
    setShownToken({ node: n.name, id: n.id, token: t });
  };
  const setDefault = async (id: string) => {
    const r = await saveServerSettings({ default_scanner_id: id });
    toast(r.ok ? (id ? `New scans without a pinned scanner run on ${list.find((n) => n.id === id)?.name ?? "that scanner"}` : "New scans pick a scanner automatically") : r.message, r.ok ? "check" : "alert");
    if (r.ok) reload();
  };

  const s = q.trim().toLowerCase();
  const shown = list.filter((n) => (!only || n.state === only) && (!s || `${n.name} ${n.site} ${n.lastIp ?? ""} ${n.version}`.toLowerCase().includes(s)));
  const online = list.filter((n) => n.state !== "offline").length;
  const stale = list.filter((n) => n.state === "offline" && seedsOf(n).length).length;
  const running = list.reduce((x, n) => x + n.running, 0), queued = list.reduce((x, n) => x + n.queued, 0);
  const pinned = targets.filter((t) => t.scannerId && t.scannerId !== "local").length;
  const err = remote ? srv.error : coll.error;
  const loading = remote ? srv.loading && !srv.data : coll.loading;

  const menu = (n: Vm) => n.builtIn ? null : <EaMenu items={[
    { label: "Refresh status", icon: "refresh", onClick: () => { reload(); toast("Scanner list refreshed", "refresh"); } },
    { label: "Make default", icon: "star", disabled: defaultId === n.id, onClick: () => void setDefault(n.id) },
    { label: "Install command", icon: "terminal", onClick: () => setInstall(n) },
    { label: "Rotate token", icon: "key", onClick: () => void rotate(n) },
    { sep: true, label: "" },
    { label: "Remove scanner", icon: "trash", danger: true, onClick: () => setDel(n) },
  ]} />;
  const cols: Column<Vm>[] = [
    { key: "name", header: "Scanner", sort: (n) => n.name.toLowerCase(), render: (n) => <span className="col" style={{ gap: 2 }}><b>{n.name}{defaultId === n.id && <span className="ea-pill info" style={{ marginLeft: 6 }}>Default</span>}</b><span className="xs muted ellipsis">{n.site || "—"}</span></span> },
    { key: "st", header: "Status", sort: (n) => n.state, render: (n) => <span className={`ea-pill ${STATE[n.state].tone}`}>{n.state !== "offline" && <span className="ea-pulse" />}{STATE[n.state].label}</span> },
    { key: "hb", header: "Heartbeat", sort: (n) => n.seenSeconds ?? (n.builtIn ? -1 : 9e9), render: (n) => n.builtIn ? <span className="small muted">always</span> : <span className="small">{n.lastSeen ? <Ago at={n.lastSeen} /> : "never"}{n.lastIp && <span className="mono faint"> · {n.lastIp}</span>}</span> },
    { key: "ver", header: "Version", sort: (n) => n.version, render: (n) => <span className="mono small">{n.version}</span> },
    { key: "run", header: "Running", align: "right", sort: (n) => n.running, render: (n) => <span className="mono">{n.running}</span> },
    { key: "q", header: "Queued", align: "right", sort: (n) => n.queued, render: (n) => <span className="mono">{n.queued}</span> },
    { key: "done", header: "Finished", align: "right", sort: (n) => n.finished ?? 0, render: (n) => <span className="mono">{n.finished == null ? "—" : fmtN(n.finished)}</span> },
    { key: "seeds", header: "Seeds", align: "right", sort: (n) => seedsOf(n).length, render: (n) => <span className="mono">{seedsOf(n).length}</span> },
    { key: "tools", header: "Tools", render: (n) => <span className="small muted ellipsis" style={{ maxWidth: 220, display: "block" }} title={n.tools.join(", ")}>{n.tools.length ? n.tools.join(", ") : "—"}</span> },
    { key: "act", header: "", width: 44, render: (n) => menu(n) },
  ];

  return (
    <EaFrame>
      <PageHeader title="Scanners" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Scanners" }]} actions={<>
        <CopyMenu what="scanners" rows={() => list.map((n) => ({ name: n.name, status: n.state, version: n.version, last_seen: n.lastSeen ?? "", last_ip: n.lastIp ?? "", running: n.running, queued: n.queued, finished: n.finished ?? "", tools: n.tools.join(" "), seeds: seedsOf(n).map((t) => t.value).join(" ") }))} />
        <button className="btn primary" onClick={() => setCreate(true)}><Icon name="plus" size={15} />Add scanner</button>
      </>} />
      <OpsStats items={[
        { key: "all", label: "Scanners", value: list.length, sub: remote && srv.data?.remote_only ? "this console only dispatches" : "including the console's own", icon: "server", active: !only, onClick: () => setOnly("") },
        { key: "on", label: "Online", value: online, sub: `${list.length - online} offline`, tone: online === list.length ? "good" : "warn", icon: "activity", active: only === "online", onClick: () => setOnly(only === "online" ? "" : "online") },
        { key: "busy", label: "Running jobs", value: running, sub: `${queued} queued`, tone: running ? "accent" : undefined, icon: "play", active: only === "busy", onClick: () => setOnly(only === "busy" ? "" : "busy") },
        { key: "pin", label: "Seeds pinned", value: pinned, sub: `of ${targets.length} seeds`, icon: "pin" },
        { key: "stale", label: "Offline with seeds", value: stale, sub: "their seeds wait in queue", tone: stale ? "crit" : "good", icon: "alert", active: only === "offline", onClick: () => setOnly(only === "offline" ? "" : "offline") },
      ]} />
      <div className="card"><div className="card-body row wrap" style={{ gap: 12 }}>
        <Icon name="server" size={18} />
        <div className="small grow minw0" style={{ color: "var(--ink-2)", flex: "1 1 320px" }}>Remote scanners sit inside a network segment (a core VRF, a cloud VPC, a partner DMZ) and pull jobs from the console over HTTPS; nothing connects in to them. A seed pinned to an offline scanner waits in its queue; it is never silently re-routed.</div>
        <Field label="Default scanner" hint={nextId && !defaultId ? `Automatic: next job goes to ${list.find((n) => n.id === nextId)?.name ?? "the least busy scanner"}` : "Used for seeds that are not pinned"}>
          <ESelect size="sm" value={defaultId} onChange={(v) => void setDefault(v)} options={[{ value: "", label: "Pick automatically" }, ...list.filter((n) => !n.builtIn).map((n) => ({ value: n.id, label: `${n.name}${n.state === "offline" ? " (offline)" : ""}` }))]} style={{ minWidth: 200 }} />
        </Field>
      </div></div>
      {err && <div className="callout warn"><Icon name="alert" size={16} /><div className="small">{/403|forbidden|admin/i.test(err) ? "Only an admin can see and manage scanners." : `Scanners did not load: ${err}`}</div></div>}
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search name, note, IP or version" />
        <span className="spacer" />
        {remote && <span className="small muted">Updated <Ago at={srv.at} /></span>}
        <Seg size="sm" value={view} onChange={setView} options={[{ value: "cards", label: "Cards" }, { value: "table", label: "Table" }]} />
      </div>
      {loading ? <div className="ea-empty-sm">Loading scanners…</div> : view === "table" ? (
        <DataTable rows={shown} columns={cols} rowKey={(n) => n.id} initialSort={{ key: "name", dir: "asc" }} dense empty={<div className="ea-empty-sm">{list.length ? "No scanner matches." : emptyNote(coll, "No scanners yet.")}</div>} />
      ) : (
        <div className="ea-nodes">
          {shown.map((n) => {
            const seeds = seedsOf(n);
            const last = scans.filter((x) => x.nodeId === n.id).sort((a, b) => b.startedAt.localeCompare(a.startedAt))[0];
            const cap = n.slots ?? Math.max(1, n.running + n.queued);
            return (
              <div key={n.id} className={`card ea-node s-${n.state}`}>
                <div className="row">
                  <span className="ea-node-ic"><Icon name={n.builtIn ? "cpu" : "server"} size={18} /></span>
                  <div className="grow minw0"><b className="ellipsis" style={{ display: "block" }}>{n.name}</b><span className="small muted ellipsis" style={{ display: "block" }}>{n.site || "—"}</span></div>
                  {defaultId === n.id && <span className="ea-pill info">Default</span>}
                  {!defaultId && nextId === n.id && <span className="ea-pill" title="The scanner that gets the next unpinned job">Next pick</span>}
                  <span className={`ea-pill ${STATE[n.state].tone}`}>{n.state !== "offline" && <span className="ea-pulse" />}{STATE[n.state].label}</span>
                  {menu(n)}
                </div>
                <div className="ea-kv">
                  <span>Version</span><b className="mono">{n.version || "—"}</b>
                  <span>Heartbeat</span><b>{n.builtIn ? "always" : n.lastSeen ? <><Ago at={n.lastSeen} />{n.seenSeconds != null && n.state === "offline" ? <span className="faint"> ({fmtSecs(n.seenSeconds)} silent)</span> : null}</> : "never checked in"}{n.lastIp ? <span className="mono faint"> · {n.lastIp}</span> : null}</b>
                  {!n.builtIn && <><span>Token</span><b className="mono">{n.tokenHint ? (n.tokenHint.includes("…") ? n.tokenHint : `••••${n.tokenHint}`) : "—"}</b></>}
                  {n.createdAt && <><span>Added</span><b>{dateShort(n.createdAt)}{n.createdBy ? ` by ${remote ? n.createdBy : personName(n.createdBy)}` : ""}</b></>}
                  {n.tools.length > 0 && <><span>Tools</span><b className="small" title={n.tools.join(", ")}>{n.tools.slice(0, 6).join(", ")}{n.tools.length > 6 ? ` +${n.tools.length - 6}` : ""}</b></>}
                </div>
                {!n.builtIn && (
                  <div>
                    <div className="row small"><span className="muted">Jobs</span><span className="spacer" /><span className="mono">{n.running} running · {n.queued} queued{n.finished != null ? ` · ${fmtN(n.finished)} done` : ""}</span></div>
                    <Progress value={Math.min(100, ((n.running + n.queued) / Math.max(1, cap)) * 100)} color={n.queued > 0 && n.state === "offline" ? "var(--high)" : undefined} />
                  </div>
                )}
                <SeedList seeds={seeds} builtIn={n.builtIn} onOpen={() => nav("/easm/scans")} />
                {!remote && <div className="small muted">Last job: {last ? <>#{last.num} {last.status} · <Ago at={last.startedAt} /></> : "none yet"}</div>}
                {n.state === "offline" && seeds.length > 0 && <div className="callout warn small"><Icon name="alert" size={14} /> {seeds.length} seed(s) wait until this scanner checks in again.</div>}
              </div>
            );
          })}
          {!shown.length && <div className="ea-empty-sm">{list.length ? "No scanner matches." : "No scanners yet."}</div>}
        </div>
      )}
      {create && <CreateNode remote={remote} names={list.map((n) => n.name)} onClose={() => setCreate(false)} onCreated={(n, t) => { setCreate(false); reload(); setShownToken({ node: n, token: t.token, id: t.id, deploy: t.deploy }); }} />}
      <Modal open={!!shownToken} onClose={() => setShownToken(null)} title={`Token for ${shownToken?.node ?? ""}`} size="small"
        footer={<><div className="spacer" /><button className="btn primary" onClick={() => setShownToken(null)}>I've stored it</button></>}>
        <div className="callout warn"><Icon name="key" size={16} /><div className="small">Shown once. The console keeps only a hash; rotate it if it is lost. The scanner uses it to pull jobs and post results.</div></div>
        <div className="ea-token"><code className="mono">{shownToken?.token || "(the server did not return a token)"}</code><button className="btn sm" onClick={() => { void copyText(shownToken?.token ?? ""); toast("Token copied", "copy"); }}><Icon name="copy" size={13} />Copy</button></div>
        {shownToken && (shownToken.deploy ? <ServerDeploy d={shownToken.deploy} /> : <InstallCmd id={shownToken.id} token={shownToken.token} />)}
      </Modal>
      <Modal open={!!install} onClose={() => setInstall(null)} title={`Install ${install?.name ?? ""}`} size="small" footer={<><div className="spacer" /><button className="btn" onClick={() => setInstall(null)}>Close</button>{remote && install && <button className="btn primary" onClick={() => { const n = install; setInstall(null); void rotate(n); }}><Icon name="key" size={13} />Rotate and show</button>}</>}>
        {install && (remote ? <div className="small">The server shows the environment and compose files only with a token. Rotate the token to get fresh ones (the old token stops working at once), or reuse the files you saved when it was added.</div> : <InstallCmd id={install.id} token="<token>" />)}
        <div className="small muted">The token is not shown again.</div>
      </Modal>
      <ConfirmDialog open={!!del} title="Remove scanner?" danger confirmLabel="Remove scanner" onClose={() => setDel(null)}
        body={<>Revokes <b>{del?.name}</b>'s token. {del && seedsOf(del).length ? <>{seedsOf(del).length} seed(s) pinned to it must be pinned elsewhere; the server refuses to remove a scanner that still has jobs it cannot hand over.</> : "No seed is pinned to it."}</>}
        onConfirm={async () => {
          if (!del) return;
          if (remote) { const r = await easmFetch(`/nodes/${encodeURIComponent(del.id)}`, { method: "DELETE" }); if (!r.ok) return toast(r.error ?? "Remove failed", "alert"); reload(); }
          else nodesSlice.set((l) => l.filter((x) => x.id !== del.id));
          logEa("node.delete", del.name); toast(`${del.name} removed`, "trash");
        }} />
    </EaFrame>
  );
}

function SeedList({ seeds, builtIn, onOpen }: { seeds: EaTarget[]; builtIn: boolean; onOpen: () => void }) {
  return (
    <div className="col" style={{ gap: 4 }}>
      <span className="small muted">{builtIn ? "Seeds not pinned to a scanner" : "Pinned seeds"} ({seeds.length})</span>
      <div className="row wrap" style={{ gap: 4 }}>
        {seeds.slice(0, 6).map((t) => <span key={t.id} className="tag" title={t.label}><span className="mono">{t.value}</span></span>)}
        {seeds.length > 6 && <button className="tag" onClick={onOpen}>+{seeds.length - 6}</button>}
        {!seeds.length && <span className="small faint">None. Pin seeds from the Scans console.</span>}
      </div>
      {seeds[0] && <div className="row" style={{ gap: 4 }}><LobTag id={seeds[0].lob} />{new Set(seeds.map((t) => t.lob)).size > 1 && <span className="small faint">+ more LOBs</span>}</div>}
    </div>
  );
}

interface Deploy { central_url?: string; deploy_compose?: string; deploy_docker?: string; deploy_env?: string; env_file?: string; warning?: string }
interface DeployResult extends Deploy { token?: string; node?: { id?: string | number } }

/** The server's own deploy text for this scanner: an env file (holds the token) and a compose file. */
function ServerDeploy({ d }: { d: Deploy }) {
  const toast = useToast();
  const [how, setHow] = useState<"compose" | "docker">("compose");
  const body = how === "compose" ? d.deploy_compose : d.deploy_docker;
  const copy = (t: string | undefined, what: string) => { void copyText(t ?? ""); toast(`${what} copied`, "copy"); };
  return (
    <div className="col" style={{ gap: 10 }}>
      {d.warning && <div className="callout warn small"><Icon name="alert" size={14} /> {d.warning}</div>}
      <Field label={`Environment file (${d.env_file ?? "scanner.env"})`} hint="Holds the token. Save it next to the compose file and run chmod 600 on it.">
        <pre className="ea-pre">{d.deploy_env}</pre>
        <div><button className="btn sm" onClick={() => copy(d.deploy_env, "Environment file")}><Icon name="copy" size={13} />Copy</button></div>
      </Field>
      <div className="row" style={{ gap: 6 }}>
        <button className={`btn sm ${how === "compose" ? "primary" : "ghost"}`} onClick={() => setHow("compose")}>Docker Compose</button>
        <button className={`btn sm ${how === "docker" ? "primary" : "ghost"}`} onClick={() => setHow("docker")}>docker run</button>
      </div>
      <pre className="ea-pre">{body}</pre>
      <div><button className="btn sm" onClick={() => copy(body, how === "compose" ? "Compose file" : "Command")}><Icon name="copy" size={13} />Copy</button></div>
      <div className="small muted">Build the image once on that host from this repository with <span className="mono">docker compose --profile easm build easm-scanner</span>, or push it to your registry and set EASM_SCANNER_IMAGE on the console.</div>
    </div>
  );
}

function InstallCmd({ id, token: tk }: { id: string; token: string }) {
  const toast = useToast();
  const base = easmBase() || "https://console.example.net";
  const cmd = `docker run -d --name easm-scanner-${id} --restart unless-stopped --cap-add NET_RAW --cap-add NET_ADMIN \\\n  -e EASM_CENTRAL_URL=${base} -e EASM_NODE_ID=${id} -e EASM_NODE_TOKEN=${tk} \\\n  vuln-easm-scanner:latest`;
  return (
    <Field label="Run on the scanner host" hint="Needs outbound HTTPS to the console and raw-socket capability for SYN discovery.">
      <pre className="ea-pre">{cmd}</pre>
      <div><button className="btn sm" onClick={() => { void copyText(cmd); toast("Install command copied", "copy"); }}><Icon name="copy" size={13} />Copy command</button></div>
    </Field>
  );
}

function CreateNode({ remote, names, onClose, onCreated }: { remote: boolean; names: string[]; onClose: () => void; onCreated: (name: string, t: { token: string; id: string; deploy?: Deploy }) => void }) {
  const toast = useToast();
  const [name, setName] = useState("");
  const [site, setSite] = useState("");
  const [slots, setSlots] = useState(2);
  const [busy, setBusy] = useState(false);
  const err = !name.trim() ? "Name the scanner" : !/^[\w .-]{2,40}$/.test(name.trim()) ? "Letters, digits, spaces, dot, dash, underscore (2 to 40)" : names.some((n) => n.toLowerCase() === name.trim().toLowerCase()) ? "A scanner with that name exists" : null;
  const save = async () => {
    if (remote) {
      setBusy(true);
      const r = await easmFetch<DeployResult>("/nodes", { method: "POST", body: { name: name.trim() } });
      setBusy(false);
      if (!r.ok) return toast(r.status === 403 ? "Only an admin can add scanners" : r.error ?? "Could not add the scanner", "alert");
      return onCreated(name.trim(), { token: r.data?.token ?? "", id: String(r.data?.node?.id ?? ""), deploy: r.data });
    }
    const t = token(); const id = `sn-${uid().slice(0, 6)}`;
    nodesSlice.set((l) => [...l, { id, name: name.trim(), status: "offline", version: "", tokenHint: t.slice(-4), createdAt: new Date().toISOString(), createdBy: currentUser(), queue: 0, site, note: site, os: "", cpu: 0, maxConcurrent: slots } satisfies ScannerNode]);
    logEa("node.create", name.trim());
    onCreated(name.trim(), { token: t, id });
  };
  return (
    <Modal open onClose={onClose} title="Add remote scanner" size="small" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!!err || busy} onClick={() => void save()}>{busy ? "Creating…" : "Create and show token"}</button></>}>
      <Field label="Name" hint={name ? err ?? undefined : undefined}><input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="sn-core-oam-2" /></Field>
      {!remote && <>
        <Field label="Site or note"><input className="input" value={site} onChange={(e) => setSite(e.target.value)} placeholder="Core DC, OAM VRF" /></Field>
        <Field label="Concurrent jobs"><input className="input mono" type="number" min={1} max={8} value={slots} onChange={(e) => setSlots(Math.max(1, Math.min(8, Number(e.target.value) || 1)))} /></Field>
      </>}
      <div className="small muted">It shows as offline until the agent first checks in with its token.</div>
    </Modal>
  );
}
