/** Lines of business: portfolio cards and create / edit / delete. */
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { assetsSlice, lobsSlice, logActivity, personName, PEOPLE, ticketsSlice, useScoredVulns, vulnsSlice, type Lob, type ScoredVuln, type Severity } from "../../data/core";
import { slaSlice } from "../../data/governance";
import { uid } from "../../data/store";
import { Icon } from "../../ui/icons";
import { Avatar, ConfirmDialog, EmptyState, Field, Kpi, Menu, Modal, PageHeader, Progress, Select, useToast } from "../../ui/kit";

export interface LobStats { lob: Lob; assetIds: Set<string>; assets: number; devices: number; vulns: ScoredVuln[]; open: ScoredVuln[]; bySev: Record<Severity, number>; kev: number; sla: number; overdue: number; risk: number }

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
    return {
      lob, assetIds: ids, assets: mine.length, devices: mine.filter((a) => a.class === "UnifiedDevice").length, vulns, open, bySev, kev: open.filter((v) => v.kev).length,
      sla: open.length ? Math.round((within / open.length) * 100) : 100, overdue: open.length - within,
      risk: top.length ? Math.round((top.reduce((s, x) => s + x, 0) / top.length) * 100) / 10 : 0,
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
  return (
    <div className="page as-page">
      <PageHeader title="Lines of business" actions={<button className="btn sm primary" onClick={() => setEdit("new")}><Icon name="plus" size={14} /> New line of business</button>} />
      <div className="grid g4">
        <Kpi value={stats.length} label="Lines of business" icon="building" tone="neutral" />
        <Kpi value={totalAssets.toLocaleString()} label="Assets mapped" meta={`${assetsSlice.get().filter((a) => !stats.some((s) => s.lob.name === a.lob)).length} not in any line of business`} icon="server" tone="info" />
        <Kpi value={totalOpen.toLocaleString()} label="Open vulnerabilities" meta={`${stats.reduce((s, x) => s + x.bySev.Critical, 0)} critical across lines`} icon="bug" tone="crit" />
        <Kpi value={`${avgSla}%`} label="Average SLA compliance" meta={`${stats.reduce((s, x) => s + x.overdue, 0)} findings past due`} icon="clock" tone={avgSla >= 80 ? "low" : "high"} />
      </div>
      {stats.length === 0 ? (
        <div className="card"><EmptyState icon="building" title="No lines of business" body="Create one to group assets so owners, contacts and SLAs follow the business." action={<button className="btn primary" onClick={() => setEdit("new")}>New line of business</button>} /></div>
      ) : (
        <div className="grid g3">
          {stats.map((s) => (
            <section key={s.lob.id} className="card hover as-lob-card" onClick={() => nav(`/lobs/${s.lob.id}`)}>
              <div className="as-lob-stripe" style={{ background: s.lob.color }} />
              <div className="row" style={{ alignItems: "flex-start", gap: 10 }}>
                <span className="as-sc-ico" style={{ background: s.lob.color + "1f", color: s.lob.color }}><Icon name="building" size={20} /></span>
                <div className="grow" style={{ minWidth: 0 }}>
                  <div className="strong" style={{ fontSize: 16 }}>{s.lob.name}</div>
                  <div className="muted small as-clamp">{s.lob.description}</div>
                </div>
                <span onClick={(e) => e.stopPropagation()}>
                  <Menu items={[
                    { label: "Open workspace", icon: "arrowUpRight", onClick: () => nav(`/lobs/${s.lob.id}`) },
                    { label: "Upload scan", icon: "upload", onClick: () => nav(`/lobs/${s.lob.id}?tab=uploads`) },
                    { label: "Edit", icon: "pencil", onClick: () => setEdit(s.lob) },
                    { sep: true, label: "" },
                    { label: "Delete", icon: "trash", danger: true, onClick: () => setDel(s) },
                  ]} />
                </span>
              </div>
              <div className="grid g3 as-lob-stats">
                <div><div className="num strong as-big">{s.assets}</div><div className="faint xs">Assets</div></div>
                <div><div className="num strong as-big">{s.open.length}</div><div className="faint xs">Open vulns</div></div>
                <div><div className="num strong as-big" style={{ color: s.bySev.Critical ? "var(--crit)" : undefined }}>{s.bySev.Critical}</div><div className="faint xs">Critical</div></div>
              </div>
              <SevBar bySev={s.bySev} />
              <div className="col" style={{ gap: 4 }}>
                <div className="row small"><span className="muted grow">SLA compliance</span><span className="mono strong">{s.sla}%</span></div>
                <Progress value={s.sla} color={s.sla >= 85 ? "var(--low)" : s.sla >= 65 ? "#d4a106" : "var(--crit)"} />
              </div>
              <div className="row small" style={{ gap: 8 }}>
                <Avatar name={personName(s.lob.owner)} size="sm" /><span className="grow ellipsis muted">{personName(s.lob.owner)}</span>
                {s.kev > 0 && <span className="badge tone-crit">{s.kev} KEV</span>}
                <span className="badge outline mono" title="Line-of-business risk (0-10)">risk {s.risk.toFixed(1)}</span>
              </div>
            </section>
          ))}
        </div>
      )}
      {edit && <LobModal initial={edit === "new" ? undefined : edit} onClose={() => setEdit(null)} onCreated={(id) => nav(`/lobs/${id}`)} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger title={`Delete ${del?.lob.name}?`} confirmLabel="Delete line of business"
        body={<>The {del?.assets} assets in this line of business become <b>Unassigned</b>. Vulnerabilities, tickets and upload history are kept.</>}
        onConfirm={() => {
          if (!del) return;
          const name = del.lob.name;
          lobsSlice.set((l) => l.filter((x) => x.id !== del.lob.id));
          assetsSlice.set((l) => l.map((a) => (a.lob === name ? { ...a, lob: "Unassigned" } : a)));
          logActivity(`deleted line of business ${name}`);
          toast(`${name} deleted`);
        }} />
    </div>
  );
}

const PALETTE = ["#0f766e", "#6d5ce7", "#2563eb", "#ea580c", "#db2777", "#16a34a", "#dc2626", "#a16207", "#0891b2", "#4f46e5"];

export function LobModal({ initial, onClose, onCreated }: { initial?: Lob; onClose: () => void; onCreated?: (id: string) => void }) {
  const lobs = lobsSlice.use();
  const toast = useToast();
  const [name, setName] = useState(initial?.name ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const [owner, setOwner] = useState<string>(initial?.owner ?? PEOPLE[0][1]);
  const [color, setColor] = useState(initial?.color ?? PALETTE[lobs.length % PALETTE.length]);
  const [repo, setRepo] = useState(initial?.tenableRepository ?? "");
  const clash = lobs.some((l) => l.name.toLowerCase() === name.trim().toLowerCase() && l.id !== initial?.id);
  const save = () => {
    const n = name.trim();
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
        <Field label="Owner"><Select value={owner} onChange={setOwner} options={PEOPLE.map(([n, e]) => ({ value: e, label: n }))} /></Field>
        <Field label="Tenable repository" hint="Optional: scans from this repository land here"><input className="input" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="e.g. core-repo" /></Field>
      </div>
      <Field label="Color"><div className="row" style={{ gap: 6 }}>{PALETTE.map((c) => <button key={c} type="button" className="as-swatch" aria-label={`Color ${c}`} style={{ background: c, outline: c === color ? "2px solid var(--ink)" : undefined }} onClick={() => setColor(c)} />)}</div></Field>
    </Modal>
  );
}
