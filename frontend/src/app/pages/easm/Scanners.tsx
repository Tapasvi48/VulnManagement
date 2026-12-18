import { useState } from "react";
import { PageHeader, Modal, Field, ConfirmDialog, useToast, copyText, Progress } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { personName, currentUser } from "../../data/core";
import { nodesSlice, logEa, type ScannerNode } from "../../data/easm";
import { isRemote, easmFetch, loadRemote, easmBase } from "../../live/easm";
import { useColl } from "./store";
import { EaFrame } from "./frame";
import { agoShort, dateShort, EaMenu, CopyMenu, LobTag } from "./common";

const token = () => Array.from({ length: 40 }, (_, i) => "abcdefghijkmnpqrstuvwxyz23456789"[(Math.floor(Math.random() * 1e9) + i * 7) % 32]).join("");
const STATUS: Record<ScannerNode["status"], { tone: string; label: string }> = { online: { tone: "live", label: "Online" }, busy: { tone: "info", label: "Busy" }, offline: { tone: "bad", label: "Offline" } };

export function ScannersPage() {
  const toast = useToast();
  const nodes = useColl("nodes");
  const targets = useColl("targets").rows;
  const scans = useColl("scans").rows;
  const [create, setCreate] = useState(false);
  const [shownToken, setShownToken] = useState<{ node: string; token: string; id: string; deploy?: Deploy } | null>(null);
  const [del, setDel] = useState<ScannerNode | null>(null);
  const [install, setInstall] = useState<ScannerNode | null>(null);

  const rotate = async (n: ScannerNode) => {
    if (isRemote()) {
      const r = await easmFetch<DeployResult>(`/nodes/${encodeURIComponent(n.id)}/rotate`, { method: "POST" });
      if (!r.ok) return toast(r.error ?? "Could not rotate the token", "alert");
      void loadRemote("nodes");
      setShownToken({ node: n.name, id: n.id, token: r.data?.token ?? "", deploy: r.data });
      return;
    }
    const t = token();
    nodesSlice.set((l) => l.map((x) => (x.id === n.id ? { ...x, tokenHint: t.slice(-4) } : x)));
    logEa("node.rotate", n.name);
    setShownToken({ node: n.name, id: n.id, token: t });
  };
  const check = async (n: ScannerNode) => {
    if (isRemote()) { await loadRemote("nodes"); toast("Scanner list reloaded from the server", "refresh"); return; }
    if (n.status === "offline") return toast(`${n.name} has not checked in since ${agoShort(n.lastSeen)} — check the agent service on ${n.lastIp ?? "the host"}`, "alert");
    nodesSlice.set((l) => l.map((x) => (x.id === n.id ? { ...x, lastSeen: new Date().toISOString() } : x)));
    toast(`${n.name} answered — heartbeat updated`, "check");
  };
  const list = nodes.rows;
  const online = list.filter((n) => n.status !== "offline").length;
  return (
    <EaFrame>
      <PageHeader title="Scanners" crumbs={[{ label: "External ASM", to: "/easm" }]} actions={<>
        <CopyMenu what="scanners" rows={() => list.map((n) => ({ name: n.name, status: n.status, version: n.version, last_seen: n.lastSeen ?? "", last_ip: n.lastIp ?? "", queue: n.queue, site: n.site, seeds: targets.filter((t) => t.scannerId === n.id).map((t) => t.value).join(" ") }))} />
        <button className="btn primary" onClick={() => setCreate(true)}><Icon name="plus" size={15} />Add scanner</button>
      </>} />
      <div className="callout info"><Icon name="server" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>
        Remote scanners sit inside a network segment (a core OAM VRF, a cloud VPC, a partner DMZ) and pull jobs from the console over HTTPS — nothing connects in to them. {online} of {list.length} are reachable now. A seed assigned to an offline scanner waits in its queue; it is never silently re-routed.
      </div></div>
      {nodes.error && <div className="callout warn"><Icon name="alert" size={16} /><div className="small">{nodes.error}</div></div>}
      <div className="ea-nodes">
        {list.map((n) => {
          const seeds = targets.filter((t) => (n.builtIn ? !t.scannerId || t.scannerId === "local" : t.scannerId === n.id));
          const last = scans.filter((s) => s.nodeId === n.id).sort((a, b) => b.startedAt.localeCompare(a.startedAt))[0];
          const running = scans.filter((s) => s.nodeId === n.id && s.status === "running").length;
          return (
            <div key={n.id} className={`card ea-node s-${n.status}`}>
              <div className="row">
                <span className="ea-node-ic"><Icon name={n.builtIn ? "cpu" : "server"} size={18} /></span>
                <div className="grow minw0"><b className="ellipsis" style={{ display: "block" }}>{n.name}</b><span className="small muted ellipsis" style={{ display: "block" }}>{n.site || n.note || (n.builtIn ? "Runs on the console" : "—")}</span></div>
                <span className={`ea-pill ${STATUS[n.status].tone}`}>{n.status !== "offline" && <span className="ea-pulse" />}{STATUS[n.status].label}</span>
                {!n.builtIn && <EaMenu items={[
                  { label: "Check heartbeat", icon: "activity", onClick: () => void check(n) },
                  { label: "Install command", icon: "terminal", onClick: () => setInstall(n) },
                  { label: "Rotate token", icon: "key", onClick: () => void rotate(n) },
                  { sep: true, label: "" },
                  { label: "Remove scanner", icon: "trash", danger: true, onClick: () => setDel(n) },
                ]} />}
              </div>
              <div className="ea-kv">
                <span>Version</span><b className="mono">{n.version || "—"}</b>
                <span>Heartbeat</span><b>{n.builtIn ? "always" : agoShort(n.lastSeen)}{n.lastIp ? <span className="mono faint"> · {n.lastIp}</span> : null}</b>
                <span>Host</span><b>{n.os || "—"}{n.cpu ? ` · ${n.cpu} vCPU` : ""}</b>
                <span>Token</span><b className="mono">{n.builtIn ? "—" : `••••${n.tokenHint}`}</b>
                <span>Added</span><b>{dateShort(n.createdAt)} by {personName(n.createdBy)}</b>
              </div>
              <div>
                <div className="row small"><span className="muted">Queue</span><span className="spacer" /><span className="mono">{running} running · {n.queue} queued / {n.maxConcurrent} slots</span></div>
                <Progress value={Math.min(100, ((running + n.queue) / Math.max(1, n.maxConcurrent)) * 100)} color={n.queue > n.maxConcurrent ? "var(--high)" : undefined} />
              </div>
              <div className="col" style={{ gap: 4 }}>
                <span className="small muted">Assigned seeds ({seeds.length})</span>
                <div className="row wrap" style={{ gap: 4 }}>{seeds.slice(0, 6).map((t) => <span key={t.id} className="tag" title={t.label}><span className="mono">{t.value}</span></span>)}{seeds.length > 6 && <span className="tag">+{seeds.length - 6}</span>}{!seeds.length && <span className="small faint">None — assign one from Scope & targets</span>}</div>
                {seeds[0] && <div className="row" style={{ gap: 4 }}><LobTag id={seeds[0].lob} />{[...new Set(seeds.map((t) => t.lob))].length > 1 && <span className="small faint">+ more LOBs</span>}</div>}
              </div>
              <div className="small muted">Last job: {last ? <>#{last.num} {last.status} · {agoShort(last.startedAt)}</> : "none yet"}</div>
            </div>
          );
        })}
      </div>
      {create && <CreateNode onClose={() => setCreate(false)} onCreated={(n, t) => { setCreate(false); setShownToken({ node: n, token: t.token, id: t.id, deploy: t.deploy }); }} />}
      <Modal open={!!shownToken} onClose={() => setShownToken(null)} title={`Token for ${shownToken?.node ?? ""}`} size="small"
        footer={<><div className="spacer" /><button className="btn primary" onClick={() => setShownToken(null)}>I've stored it</button></>}>
        <div className="callout warn"><Icon name="key" size={16} /><div className="small">Shown once. The console keeps only a hash; rotate it if it is lost. The scanner uses it to pull jobs and post results.</div></div>
        <div className="ea-token"><code className="mono">{shownToken?.token || "(the server did not return a token)"}</code><button className="btn sm" onClick={() => { void copyText(shownToken?.token ?? ""); toast("Token copied", "copy"); }}><Icon name="copy" size={13} />Copy</button></div>
        {shownToken && (shownToken.deploy ? <ServerDeploy d={shownToken.deploy} /> : <InstallCmd id={shownToken.id} token={shownToken.token} />)}
      </Modal>
      <Modal open={!!install} onClose={() => setInstall(null)} title={`Install ${install?.name ?? ""}`} size="small" footer={<><div className="spacer" /><button className="btn" onClick={() => setInstall(null)}>Close</button></>}>
        {install && (isRemote() ? <div className="small">Rotate the token to get a fresh environment file and compose file for this scanner, or reuse the ones you saved when it was added.</div> : <InstallCmd id={install.id} token="<token>" />)}
        <div className="small muted">The token is not shown again. Use the one you stored, or rotate to issue a new one.</div>
      </Modal>
      <ConfirmDialog open={!!del} title="Remove scanner?" danger confirmLabel="Remove scanner" onClose={() => setDel(null)}
        body={<>Revokes <b>{del?.name}</b>'s token and drops its queued jobs. Seeds assigned to it fall back to the console scanner — internal seeds then cannot reach their ranges until another scanner is assigned.</>}
        onConfirm={async () => {
          if (!del) return;
          if (isRemote()) { const r = await easmFetch(`/nodes/${encodeURIComponent(del.id)}`, { method: "DELETE" }); if (!r.ok) return toast(r.error ?? "Remove failed", "alert"); void loadRemote("nodes"); }
          else nodesSlice.set((l) => l.filter((x) => x.id !== del.id));
          logEa("node.delete", del.name); toast(`${del.name} removed`, "trash");
        }} />
    </EaFrame>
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

function CreateNode({ onClose, onCreated }: { onClose: () => void; onCreated: (name: string, t: { token: string; id: string; deploy?: Deploy }) => void }) {
  const toast = useToast();
  const [name, setName] = useState("");
  const [site, setSite] = useState("");
  const [slots, setSlots] = useState(2);
  const err = !name.trim() ? "Name the scanner" : !/^[\w .-]{2,40}$/.test(name.trim()) ? "Letters, digits, spaces, dot, dash, underscore (2–40)" : nodesSlice.get().some((n) => n.name.toLowerCase() === name.trim().toLowerCase()) ? "A scanner with that name exists" : null;
  const save = async () => {
    if (isRemote()) {
      const r = await easmFetch<DeployResult>("/nodes", { method: "POST", body: { name: name.trim(), note: site } });
      if (!r.ok) return toast(r.error ?? "Could not add the scanner", "alert");
      void loadRemote("nodes");
      return onCreated(name.trim(), { token: r.data?.token ?? "", id: String(r.data?.node?.id ?? ""), deploy: r.data });
    }
    const t = token(); const id = `sn-${uid().slice(0, 6)}`;
    nodesSlice.set((l) => [...l, { id, name: name.trim(), status: "offline", version: "", tokenHint: t.slice(-4), createdAt: new Date().toISOString(), createdBy: currentUser(), queue: 0, site, note: site, os: "", cpu: 0, maxConcurrent: slots }]);
    logEa("node.create", name.trim());
    onCreated(name.trim(), { token: t, id });
  };
  return (
    <Modal open onClose={onClose} title="Add remote scanner" size="small" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!!err} onClick={() => void save()}>Create and show token</button></>}>
      <Field label="Name" hint={name ? err ?? undefined : undefined}><input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="sn-core-oam-2" /></Field>
      <Field label="Site / note"><input className="input" value={site} onChange={(e) => setSite(e.target.value)} placeholder="Mumbai core DC · OAM VRF" /></Field>
      <Field label="Concurrent jobs"><input className="input mono" type="number" min={1} max={8} value={slots} onChange={(e) => setSlots(Math.max(1, Math.min(8, Number(e.target.value) || 1)))} /></Field>
      <div className="small muted">It shows as offline until the agent first checks in with its token.</div>
    </Modal>
  );
}
