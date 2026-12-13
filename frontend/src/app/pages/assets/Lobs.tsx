/** Lines of business: portfolio cards and create / edit / delete. */
import { isLive, liveDeleteLob, liveSaveLob } from "../../live/writes";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { assetsSlice, lobsSlice, sessionSlice, usersSlice, logActivity, personName, PEOPLE, riskPct, ticketsSlice, useScoredVulns, vulnsSlice, type Lob, type ScoredVuln, type Severity } from "../../data/core";
import { slaSlice } from "../../data/governance";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, EmptyState, Field, Kpi, Menu, Modal, PageHeader, Progress, Seg, Select, useLocalState, useToast } from "../../ui/kit";

export interface LobStats {
  lob: Lob; assetIds: Set<string>; assets: number; devices: number; vulns: ScoredVuln[]; open: ScoredVuln[]; bySev: Record<Severity, number>; kev: number; sla: number; overdue: number;
  /** 0-100: mean live risk of the ten riskiest open vulnerabilities. */
  risk: number;
  /** % of devices with an EDR agent. */
  edrCoverage: number;
  nodeTypes: [string, number][];
}

const DAY = 86_400_000;
export function slaDays(sev: Severity, sla: { critical: number; high: number; medium: number; low: number }) {
  return sev === "Critical" ? sla.critical : sev === "High" ? sla.high : sev === "Medium" ? sla.medium : sla.low;
}
export function dueDate(v: ScoredVuln, sla: { critical: number; high: number; medium: number; low: number }) {
  return new Date(new Date(v.firstSeen).getTime() + slaDays(v.severity, sla) * DAY);
}

export function useLobStats(): LobStats[] {
  const lobs = lobsSlice.use();
  const assets = assetsSlice.use();
  const scored = useScoredVulns();
  const sla = slaSlice.use();
  return useMemo(() => lobs.map((lob) => {
    const mine = assets.filter((a) => a.lob === lob.name);
    const ids = new Set(mine.map((a) => a.id));
    const vulns = scored.filter((v) => v.assetIds.some((id) => ids.has(id)) || (v.lob === lob.name && v.assetIds.length === 0));
    const open = vulns.filter((v) => v.status !== "resolved");
    const bySev: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    let within = 0;
    for (const v of open) { bySev[v.severity]++; if (dueDate(v, sla).getTime() >= Date.now()) within++; }
    const top = open.map((v) => v.score.risk).sort((a, b) => b - a).slice(0, 10);
    const devs = mine.filter((a) => a.class === "UnifiedDevice");
    const nt = new Map<string, number>();
    for (const a of devs) { const k = a.nodeType ?? a.kind; nt.set(k, (nt.get(k) ?? 0) + 1); }
    return {
      lob, assetIds: ids, assets: mine.length, devices: devs.length, vulns, open, bySev, kev: open.filter((v) => v.kev).length,
      sla: open.length ? Math.round((within / open.length) * 100) : 100, overdue: open.length - within,
      risk: top.length ? riskPct(top.reduce((s, x) => s + x, 0) / top.length) : 0,
      edrCoverage: devs.length ? Math.round((devs.filter((a) => a.edrInstalled).length / devs.length) * 100) : 0,
      nodeTypes: [...nt.entries()].sort((a, b) => b[1] - a[1]),
    };
  }), [lobs, assets, scored, sla]);
}

const SEV_COLOR: Record<Severity, string> = { Critical: "var(--crit)", High: "var(--high)", Medium: "#facc15", Low: "var(--low)" };
export function SevBar({ bySev, height = 8 }: { bySev: Record<Severity, number>; height?: number }) {
  const total = Object.values(bySev).reduce((s, x) => s + x, 0);
  if (!total) return <div className="as-sevbar" style={{ height }}><div style={{ flex: 1, background: "var(--surface-3)" }} /></div>;
  return (
    <div className="as-sevbar" style={{ height }}>
      {(Object.keys(bySev) as Severity[]).map((s) => bySev[s] > 0 && <div key={s} title={`${s}: ${bySev[s]}`} style={{ flex: bySev[s], background: SEV_COLOR[s] }} />)}
    </div>
  );
}

export function LobsPage() {
  const stats = useLobStats();
  const nav = useNavigate();
  const toast = useToast();
  const [edit, setEdit] = useState<Lob | "new" | null>(null);
  const [del, setDel] = useState<LobStats | null>(null);
  const totalAssets = stats.reduce((s, x) => s + x.assets, 0);
  const totalOpen = new Set(stats.flatMap((s) => s.open.map((v) => v.id))).size;
  const avgSla = stats.length ? Math.round(stats.reduce((s, x) => s + x.sla, 0) / stats.length) : 100;
  const [sortBy, setSortBy] = useLocalState<"risk" | "critical" | "open" | "name">("lobs.sort", "risk");
  const sorted = stats.slice().sort((a, b) => sortBy === "name" ? a.lob.name.localeCompare(b.lob.name)
    : sortBy === "critical" ? b.bySev.Critical - a.bySev.Critical || b.bySev.High - a.bySev.High
    : sortBy === "open" ? b.open.length - a.open.length : b.risk - a.risk);
  return (
    <div className="page as-page">
      <PageHeader title="Lines of business" actions={<button className="btn sm primary" onClick={() => setEdit("new")}><Icon name="plus" size={14} /> New line of business</button>} />
      <div className="grid g4">
        <Kpi value={stats.length} label="Lines of business" icon="building" tone="neutral" />
        <Kpi value={totalAssets.toLocaleString()} label="Assets mapped" meta={`${assetsSlice.get().filter((a) => !stats.some((s) => s.lob.name === a.lob)).length} not in any line of business`} icon="server" tone="info" />
        <Kpi value={totalOpen.toLocaleString()} label="Open vulnerabilities" meta={`${stats.reduce((s, x) => s + x.bySev.Critical, 0)} critical across lines`} icon="bug" tone="crit" />
        <Kpi value={`${avgSla}%`} label="Average SLA compliance" meta={`${stats.reduce((s, x) => s + x.overdue, 0)} findings past due`} icon="clock" tone={avgSla >= 80 ? "low" : "high"} />
      </div>
      {stats.length > 0 && (
        <div className="row wrap" style={{ gap: 10 }}>
          <span className="strong">{stats.length} lines of business</span>
          <span className="spacer" />
          <span className="muted small">Sort by</span>
          <Seg size="sm" value={sortBy} onChange={setSortBy} options={[{ value: "risk", label: "Risk" }, { value: "critical", label: "Critical + high" }, { value: "open", label: "Open vulns" }, { value: "name", label: "Name" }]} />
        </div>
      )}
      {stats.length === 0 ? (
        <div className="card"><EmptyState icon="building" title="No lines of business" body="Create one to group assets so owners, contacts and SLAs follow the business." action={<button className="btn primary" onClick={() => setEdit("new")}>New line of business</button>} /></div>
      ) : (
        <div className="grid g3">
          {sorted.map((s) => <LobCard key={s.lob.id} s={s} onOpen={() => nav(`/lobs/${s.lob.id}`)} onUpload={() => nav(`/lobs/${s.lob.id}?tab=uploads`)} onEdit={() => setEdit(s.lob)} onDelete={() => setDel(s)} />)}
        </div>
      )}
      {edit && <LobModal initial={edit === "new" ? undefined : edit} onClose={() => setEdit(null)} onCreated={(id) => nav(`/lobs/${id}`)} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger title={`Delete ${del?.lob.name}?`} confirmLabel="Delete line of business"
        body={isLive() ? <>The line of business is deactivated on the backend and no longer listed. Its {del?.assets} assets, vulnerabilities, tickets and scan history are kept.</> : <>The {del?.assets} assets in this line of business become <b>Unassigned</b>. Vulnerabilities, tickets and upload history are kept.</>}
        onConfirm={() => {
          if (!del) return;
          const name = del.lob.name;
          if (isLive()) { void liveDeleteLob(del.lob.id).then(() => toast(`${name} deactivated`), (e) => toast(`${name} not deleted: ${e instanceof Error ? e.message : String(e)}`, "alert")); return; }
          lobsSlice.set((l) => l.filter((x) => x.id !== del.lob.id));
          assetsSlice.set((l) => l.map((a) => (a.lob === name ? { ...a, lob: "Unassigned" } : a)));
          logActivity(`deleted line of business ${name}`);
          toast(`${name} deleted`);
        }} />
    </div>
  );
}

export function riskTone(r: number) { return r >= 80 ? "var(--crit)" : r >= 60 ? "var(--high)" : r >= 40 ? "#d4a106" : "var(--low)"; }

function LobCard({ s, onOpen, onUpload, onEdit, onDelete }: { s: LobStats; onOpen: () => void; onUpload: () => void; onEdit: () => void; onDelete: () => void }) {
  const c = s.lob.color;
  const slaColor = s.sla >= 85 ? "var(--low)" : s.sla >= 65 ? "#d4a106" : "var(--crit)";
  return (
    <section className="card hover as-lob-card" onClick={onOpen} role="link" tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter") onOpen(); }}>
      <div className="as-lob-band soft" style={{ ["--lob" as string]: c }}>
        <span className="as-lob-ico"><Icon name="building" size={18} /></span>
        <div className="grow" style={{ minWidth: 0 }}>
          <div className="as-lob-name ellipsis" title={s.lob.name}>{s.lob.name}</div>
          <div className="as-lob-desc ellipsis" title={s.lob.description}>{s.lob.description || "No description"}</div>
        </div>
        <div className="as-lob-risk" title="Risk score: mean live risk of the ten riskiest open vulnerabilities, out of 100">
          <span className="mono">{s.risk}</span><span className="as-lob-risk-of">/100</span>
          <span className="as-lob-risk-lbl">risk</span>
        </div>
        <span className="as-lob-menu" onClick={(e) => e.stopPropagation()}>
          <Menu items={[
            { label: "Open workspace", icon: "arrowUpRight", onClick: onOpen },
            { label: "Upload scan", icon: "upload", onClick: onUpload },
            { label: "Edit", icon: "pencil", onClick: onEdit },
            { sep: true, label: "" },
            { label: "Delete", icon: "trash", danger: true, onClick: onDelete },
          ]} />
        </span>
      </div>
      <div className="as-lob-body">
        <div className="row small" style={{ gap: 8, minWidth: 0 }}>
          <Avatar name={personName(s.lob.owner)} size="sm" />
          <span className="ellipsis grow" title={s.lob.owner}>{personName(s.lob.owner)}</span>
          <span className="faint xs as-nowrap">Owner</span>
        </div>
        <div className="as-lob-stats">
          <div><div className="num strong as-big">{s.assets.toLocaleString()}</div><div className="faint xs">Assets</div></div>
          <div><div className="num strong as-big">{s.open.length.toLocaleString()}</div><div className="faint xs">Open vulns</div></div>
          <div><div className="num strong as-big" style={{ color: s.bySev.Critical ? "var(--crit)" : undefined }}>{s.bySev.Critical}</div><div className="faint xs">Critical</div></div>
          <div><div className="num strong as-big" style={{ color: s.bySev.High ? "var(--high)" : undefined }}>{s.bySev.High}</div><div className="faint xs">High</div></div>
          <div><div className="num strong as-big" style={{ color: s.kev ? "var(--crit)" : undefined }}>{s.kev}</div><div className="faint xs">KEV</div></div>
        </div>
        <div className="col" style={{ gap: 6 }}>
          <SevBar bySev={s.bySev} height={7} />
          <div className="row xs muted wrap" style={{ gap: 10 }}>
            {(Object.keys(s.bySev) as Severity[]).map((k) => <span key={k} className="row" style={{ gap: 4 }}><span className="status-dot" style={{ background: SEV_COLOR[k], width: 6, height: 6 }} />{k} <span className="mono">{s.bySev[k]}</span></span>)}
          </div>
        </div>
        <div className="grid g2" style={{ gap: 12 }}>
          <div className="col" style={{ gap: 4, minWidth: 0 }}>
            <div className="row xs"><span className="muted grow">SLA compliance</span><span className="mono strong" style={{ color: slaColor }}>{s.sla}%</span></div>
            <Progress value={s.sla} color={slaColor} />
          </div>
          <div className="col" style={{ gap: 4, minWidth: 0 }}>
            <div className="row xs"><span className="muted grow">EDR coverage</span><span className="mono strong">{s.edrCoverage}%</span></div>
            <Progress value={s.edrCoverage} color={s.edrCoverage >= 80 ? "var(--low)" : s.edrCoverage >= 50 ? "#d4a106" : "var(--crit)"} />
          </div>
        </div>
        <div className="row as-lob-nt">
          {s.nodeTypes.length ? s.nodeTypes.slice(0, 4).map(([k, n]) => <span key={k} className="tag" title={`${n} ${k}`}><span className="ellipsis" style={{ maxWidth: 110 }}>{k}</span><span className="faint mono">{n}</span></span>) : <span className="faint xs">No devices yet</span>}
          {s.nodeTypes.length > 4 && <span className="faint xs">+{s.nodeTypes.length - 4}</span>}
        </div>
      </div>
    </section>
  );
}

const PALETTE = ["#0f766e", "#6d5ce7", "#2563eb", "#ea580c", "#db2777", "#16a34a", "#dc2626", "#a16207", "#0891b2", "#4f46e5"];

export function LobModal({ initial, onClose, onCreated }: { initial?: Lob; onClose: () => void; onCreated?: (id: string) => void }) {
  const lobs = lobsSlice.use();
  const toast = useToast();
  const [name, setName] = useState(initial?.name ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const live = isLive();
  const users = usersSlice.use();
  const me = sessionSlice.use();
  const [owner, setOwner] = useState<string>(initial?.owner ?? (live ? me.userEmail : PEOPLE[0][1]));
  // Live: the backend's users (admins see them all) plus the signed-in user and the current owner.
  const ownerOptions = live
    ? [...new Map([...users.filter((u) => u.active !== false && u.role !== "oem" && u.role !== "msp").map((u) => [u.email, u.name] as const), [me.userEmail, me.userName || me.userEmail] as const, ...(owner ? [[owner, owner] as const] : [])].filter(([e]) => !!e)).entries()].map(([e, n]) => ({ value: e, label: n }))
    : PEOPLE.map(([n, e]) => ({ value: e, label: n }));
  const [color, setColor] = useState(initial?.color ?? PALETTE[lobs.length % PALETTE.length]);
  const [repo, setRepo] = useState(initial?.tenableRepository ?? "");
  const clash = lobs.some((l) => l.name.toLowerCase() === name.trim().toLowerCase() && l.id !== initial?.id);
  const save = () => {
    const n = name.trim();
    if (isLive()) {
      // The backend keeps name, description, owner and Tenable repository; the colour stays in this browser.
      void liveSaveLob({ name: n, description: description.trim(), owner_email: owner || null, tenable_repository: repo.trim() || null }, initial?.id).then((l) => {
        lobsSlice.set((list) => list.map((x) => (x.id === l.id ? { ...x, owner: l.owner_email ?? owner, color, tenableRepository: l.tenable_repository ?? (repo.trim() || undefined) } : x)));
        toast(initial ? `${n} saved` : `${n} created. Upload a scan to populate it.`);
        onClose(); if (!initial) onCreated?.(l.id);
      }, (e) => toast(`${n} not saved: ${e instanceof Error ? e.message : String(e)}`, "alert"));
      return;
    }
    if (initial) {
      lobsSlice.set((l) => l.map((x) => (x.id === initial.id ? { ...x, name: n, description: description.trim(), owner, color, tenableRepository: repo.trim() || undefined } : x)));
      if (n !== initial.name) {
        assetsSlice.set((l) => l.map((a) => (a.lob === initial.name ? { ...a, lob: n } : a)));
        vulnsSlice.set((l) => l.map((v) => (v.lob === initial.name ? { ...v, lob: n } : v)));
        ticketsSlice.set((l) => l.map((t) => (t.lob === initial.name ? { ...t, lob: n } : t)));
      }
      logActivity(`updated line of business ${n}`);
      toast(`${n} saved`);
      onClose();
    } else {
      const id = "lob-" + (n.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 24) || uid("x").slice(0, 8));
      const finalId = lobs.some((l) => l.id === id) ? `${id}-${Date.now().toString(36).slice(-4)}` : id;
      lobsSlice.set((l) => [...l, { id: finalId, name: n, description: description.trim(), owner, color, tenableRepository: repo.trim() || undefined, createdAt: new Date().toISOString() }]);
      logActivity(`created line of business ${n}`, undefined, `/lobs/${finalId}`);
      toast(`${n} created. Upload a scan or inventory to populate it.`);
      onClose(); onCreated?.(finalId);
    }
  };
  return (
    <Modal open onClose={onClose} title={initial ? `Edit ${initial.name}` : "New line of business"}
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim() || clash} onClick={save}>{initial ? "Save changes" : "Create"}</button></>}>
      <Field label="Name" hint={clash ? <span style={{ color: "var(--crit)" }}>A line of business with this name already exists.</span> : undefined}>
        <input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Fixed Broadband" />
      </Field>
      <Field label="Description"><textarea className="textarea" style={{ minHeight: 70 }} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Systems and services this line of business covers" /></Field>
      <div className="grid g2">
        <Field label="Owner"><Select className="as-select" value={owner} onChange={setOwner} options={ownerOptions} /></Field>
        <Field label="Tenable repository" hint="Optional: scans from this repository land here"><input className="input" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="e.g. core-repo" /></Field>
      </div>
      <Field label="Color"><div className="row" style={{ gap: 6 }}>{PALETTE.map((c) => <button key={c} type="button" className="as-swatch" aria-label={`Color ${c}`} style={{ background: c, outline: c === color ? "2px solid var(--ink)" : undefined }} onClick={() => setColor(c)} />)}</div></Field>
    </Modal>
  );
}
