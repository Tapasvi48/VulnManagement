import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { DataTable, Modal, Field, Toggle, SearchInput, ConfirmDialog, Spinner, useToast, Seg, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { people as peopleList, personName, currentUser } from "../../data/core";
import { eaLobs, defaultEaLob } from "../../data/easm";
import { parseScope, scopeOverlap, SCHEDULES, scheduleLabel, lobName, settingsSlice, type EaTarget, type ScanMode, type ScanProfile } from "../../data/easm";
import { useColl, emptyNote } from "./store";
import { Cell, LobTag, EaMenu, CopyMenu, ESelect, agoShort, fmtN, ChipX, cap } from "./common";
import { RemarkModal } from "./drawers";
import { addTarget, editTarget, deleteTarget, startScan, type TargetInput } from "./actions";

const KIND_LABEL: Record<string, string> = { cidr: "CIDR", range: "Range", ip: "IP", host: "Host", domain: "Domain", asn: "ASN" };
const blank = (): TargetInput => ({ label: "", value: "", owner: currentUser(), lob: defaultEaLob(), tags: [], scheduleMinutes: 10080, maxIps: 1024, profile: "standard", surface: "external", scannerId: "", note: "", autoscan: true });

export function SeedsTab() {
  const toast = useToast();
  const [sp] = useSearchParams();
  const targets = useColl("targets");
  const hosts = useColl("hosts").rows;
  const ports = useColl("ports").rows;
  const nodes = useColl("nodes").rows;
  const [q, setQ] = useState("");
  const [lob, setLob] = useState("");
  const [surface, setSurface] = useState("");
  const [edit, setEdit] = useState<EaTarget | "new" | null>(sp.get("new") === "1" ? "new" : null);
  const focusSeed = sp.get("seed");
  useEffect(() => { const t = focusSeed ? targets.rows.find((x) => x.id === focusSeed) : undefined; if (t) setEdit(t); }, [focusSeed, targets.rows.length]); // eslint-disable-line react-hooks/exhaustive-deps
  const [scanFor, setScanFor] = useState<EaTarget | "all" | null>(null);
  const [del, setDel] = useState<EaTarget | null>(null);
  const [block, setBlock] = useState<EaTarget | null>(null);
  const stats = useMemo(() => {
    const m = new Map<string, { up: number; ports: number }>();
    for (const t of targets.rows) {
      const hs = hosts.filter((h) => h.targetId === t.id || (t.kind === "host" || t.kind === "domain" ? h.hostname === t.value || h.hostname.endsWith("." + t.value) : false));
      const ids = new Set(hs.map((h) => h.id));
      m.set(t.id, { up: hs.filter((h) => h.up).length, ports: ports.filter((p) => ids.has(p.hostId)).length });
    }
    return m;
  }, [targets.rows, hosts, ports]);
  const rows = targets.rows.filter((t) => (!q || `${t.label} ${t.value} ${t.owner} ${t.tags.join(" ")}`.toLowerCase().includes(q.toLowerCase())) && (!lob || t.lob === lob) && (!surface || t.surface === surface));
  const cols: Column<EaTarget>[] = [
    { key: "label", header: "Seed", sort: (t) => t.label, render: (t) => <Cell sub={<span className="mono">{t.value}</span>} title={`${t.label} — ${t.value}`}>{t.label}{t.expandedFrom && <span className="faint small"> · {t.expandedFrom}</span>}</Cell>, width: 260 },
    { key: "st", header: "Status", sort: (t) => t.status ?? "allowed", render: (t) => (t.status === "blocked" ? <span className="ea-pill bad" title={t.blockReason}>Blocked</span> : <span className="ea-pill live">Allowed</span>) },
    { key: "src", header: "Source", sort: (t) => t.source ?? "manual", render: (t) => <span className="small muted">{cap(t.source ?? "manual")}</span> },
    { key: "kind", header: "Type", sort: (t) => t.kind, render: (t) => <span className="tag">{KIND_LABEL[t.kind]}</span> },
    { key: "surface", header: "Surface", sort: (t) => t.surface, render: (t) => <span className={`ea-pill ${t.surface === "internal" ? "violet" : "info"}`}>{t.surface}</span> },
    { key: "size", header: "Addresses", align: "right", sort: (t) => t.scopeSize, render: (t) => <span className="mono small">{t.kind === "host" || t.kind === "domain" ? "name" : fmtN(t.scopeSize)}</span> },
    { key: "lob", header: "LOB", sort: (t) => lobName(t.lob), render: (t) => <LobTag id={t.lob} /> },
    { key: "owner", header: "Owner", sort: (t) => t.owner, render: (t) => <Cell title={t.owner}>{personName(t.owner)}</Cell> },
    { key: "sched", header: "Schedule", sort: (t) => t.scheduleMinutes || 1e9, render: (t) => <Cell sub={`${t.profile}${t.scannerId ? " · " + (nodes.find((n) => n.id === t.scannerId)?.name ?? t.scannerId) : ""}`}>{scheduleLabel(t.scheduleMinutes)}</Cell> },
    { key: "hosts", header: "Live hosts", align: "right", sort: (t) => stats.get(t.id)?.up ?? 0, render: (t) => <span className="mono">{stats.get(t.id)?.up ?? 0}</span> },
    { key: "ports", header: "Open ports", align: "right", sort: (t) => stats.get(t.id)?.ports ?? 0, render: (t) => <span className="mono">{stats.get(t.id)?.ports ?? 0}</span> },
    { key: "last", header: "Last scan", sort: (t) => t.lastScanAt ?? "", render: (t) => <span className="row" style={{ gap: 6 }}><span className={`ea-pill ${t.lastScanStatus === "failed" ? "bad" : t.lastScanStatus === "running" || t.lastScanStatus === "queued" ? "info" : t.lastScanStatus ? "live" : ""}`}>{t.lastScanStatus ?? "never"}</span><span className="small muted">{agoShort(t.lastScanAt)}</span></span> },
    { key: "on", header: "Enabled", render: (t) => <span onClick={(e) => e.stopPropagation()}><Toggle on={t.enabled} label="Enabled" onChange={async (v) => { const r = await editTarget(t.id, { enabled: v }); toast(r.ok ? (v ? "Seed enabled" : "Seed paused — the scheduler skips it") : r.message, r.ok ? "check" : "alert"); }} /></span> },
    { key: "act", header: "", width: 44, render: (t) => <EaMenu items={[
      { label: "Scan now…", icon: "play", onClick: () => setScanFor(t), disabled: !t.enabled },
      { label: "Edit seed", icon: "pencil", onClick: () => setEdit(t) },
      { label: t.enabled ? "Pause" : "Enable", icon: t.enabled ? "pinOff" : "check", onClick: async () => { const r = await editTarget(t.id, { enabled: !t.enabled }); toast(r.message); } },
      t.status === "blocked"
        ? { label: "Allow scanning", icon: "check", onClick: async () => { const r = await editTarget(t.id, { status: "allowed", blockReason: undefined }); toast(r.ok ? `${t.label} allowed` : r.message, r.ok ? "check" : "alert"); } }
        : { label: "Block (never scan)…", icon: "x", onClick: () => setBlock(t) },
      { sep: true, label: "" },
      { label: "Delete seed and results", icon: "trash", danger: true, onClick: () => setDel(t) },
    ]} /> },
  ];
  const totals = { seeds: targets.rows.length, addrs: targets.rows.filter((t) => t.kind !== "host" && t.kind !== "domain").reduce((s, t) => s + Math.min(t.scopeSize, t.maxIps), 0), names: targets.rows.filter((t) => t.kind === "host" || t.kind === "domain").length };
  return (
    <>
      <div className="callout info"><Icon name="info" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>
        Nothing is touched unless it is a seed here. {fmtN(totals.seeds)} seeds cover {fmtN(totals.addrs)} addresses (capped per seed) and {totals.names} names. Internal seeds only overlap-check within their LOB, because lines of business reuse private ranges; hosts found by them stay separate per LOB.
      </div></div>
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Search seeds, owners, tags" />
        <ESelect value={lob} onChange={setLob} placeholder="All LOBs" options={eaLobs().map((l) => ({ value: l.id, label: l.name }))} />
        <ESelect value={surface} onChange={setSurface} placeholder="Any surface" options={[{ value: "external", label: "External" }, { value: "internal", label: "Internal" }]} />
        {(q || lob || surface) && <ChipX label="Clear filters" onClear={() => { setQ(""); setLob(""); setSurface(""); }} />}
        {targets.loading && <span className="inline-loading"><Spinner size="sm" />Loading…</span>}
        {targets.error && <span className="ea-pill bad" title={targets.error}>Load failed</span>}
        <span className="spacer" />
        <CopyMenu what="seeds" rows={() => rows.map((t) => ({ label: t.label, value: t.value, kind: t.kind, surface: t.surface, lob: lobName(t.lob), owner: t.owner, schedule: scheduleLabel(t.scheduleMinutes), profile: t.profile, max_ips: t.maxIps, enabled: t.enabled, tags: t.tags.join(" "), last_scan: t.lastScanAt ?? "" }))} />
        <button className="btn sm" onClick={() => setScanFor("all")}><Icon name="play" size={14} />Scan all</button>
        <button className="btn sm primary" onClick={() => setEdit("new")}><Icon name="plus" size={14} />Add seed</button>
      </div>
      <DataTable rows={rows} columns={cols} rowKey={(t) => t.id} onRowClick={(t) => setEdit(t)} initialSort={{ key: "label", dir: "asc" }} empty={<div className="ea-empty-sm">{targets.rows.length ? "No seed matches these filters." : emptyNote(targets, "No seeds yet. Add a domain, range, ASN or host with Add seed.")}</div>} />
      {edit && <SeedModal target={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
      {scanFor && <ScanModal target={scanFor === "all" ? null : scanFor} onClose={() => setScanFor(null)} />}
      {block && <RemarkModal title={`Block ${block.label}`} label="Why must this seed never be scanned? (shared hosting, partner network, legal hold…)" onClose={() => setBlock(null)}
        onSubmit={async (r) => { const o = await editTarget(block.id, { status: "blocked", blockReason: r, enabled: false }); toast(o.ok ? `${block.label} blocked — the scanner will not send it packets` : o.message, o.ok ? "check" : "alert"); }} />}
      <ConfirmDialog open={!!del} title="Delete seed?" danger confirmLabel="Delete seed and results" onClose={() => setDel(null)}
        body={<>Deletes <b>{del?.label}</b> ({del?.value}) and every host, port, web service and finding only it discovered. Alerts and history stay. This cannot be undone.</>}
        onConfirm={async () => { if (!del) return; const r = await deleteTarget(del.id); toast(r.message, r.ok ? "trash" : "alert"); }} />
    </>
  );
}

export function SeedModal({ target, onClose }: { target: EaTarget | null; onClose: () => void }) {
  const toast = useToast();
  const targets = useColl("targets").rows;
  const nodes = useColl("nodes").rows;
  const [f, setF] = useState<TargetInput>(() => target ? { label: target.label, value: target.value, owner: target.owner, lob: target.lob, tags: target.tags, scheduleMinutes: target.scheduleMinutes, maxIps: target.maxIps, profile: target.profile, surface: target.surface, scannerId: target.scannerId ?? "", note: target.note, autoscan: false } : blank());
  const [mode, setMode] = useState<"one" | "bulk">("one");
  const [bulk, setBulk] = useState("");
  const [tagText, setTagText] = useState(f.tags.join(", "));
  const [overlap, setOverlap] = useState<string | null>(null);
  const [choose, setChoose] = useState<{ asn: string; list: { cidr: string; addresses: number; coveredBy: string }[] } | null>(null);
  const [picked, setPicked] = useState<Record<string, { add: boolean; scan: boolean }>>({});
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof TargetInput>(k: K, v: TargetInput[K]) => setF((x) => ({ ...x, [k]: v }));
  const p = parseScope(f.value);
  const max = Number(settingsSlice.get().max_scope) || 16777216;
  const ov = !target && !p.error ? scopeOverlap(f.value, f.surface, f.lob, targets) : { covering: [], inside: [] };
  const bulkLines = bulk.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
  const bulkParsed = bulkLines.map((l) => ({ l, p: parseScope(l), c: scopeOverlap(l, f.surface, f.lob, targets).covering[0] }));
  const err = target ? null : mode === "bulk" ? (bulkLines.length ? null : "Paste one seed per line") : p.error ?? (p.size > max ? `Scope too large (${fmtN(p.size)} addresses, limit ${fmtN(max)})` : ov.covering[0] ? `Already covered by “${ov.covering[0].label}” (${ov.covering[0].value})` : null);
  const save = async () => {
    const inp = { ...f, tags: tagText.split(",").map((s) => s.trim()).filter(Boolean) };
    setBusy(true);
    try {
      if (target) { const r = await editTarget(target.id, { label: inp.label || target.value, owner: inp.owner, lob: inp.lob, tags: inp.tags, scheduleMinutes: inp.scheduleMinutes, maxIps: inp.maxIps, profile: inp.profile, scannerId: inp.scannerId || undefined, note: inp.note }); toast(r.message, r.ok ? "check" : "alert"); if (r.ok) onClose(); return; }
      if (mode === "bulk") {
        let added = 0; const errs: string[] = [];
        for (const { l, p: bp } of bulkParsed) { if (bp.error || bp.kind === "asn") { errs.push(`${l}: ${bp.error ?? "add ASNs one at a time"}`); continue; } const r = await addTarget({ ...inp, value: l, label: l, confirmOverlap: true }); if (r.ok) added++; else errs.push(`${l}: ${r.message}`); }
        toast(`Added ${added} seed(s)${errs.length ? ` · ${errs.length} refused` : ""}`, errs.length ? "alert" : "check");
        if (!errs.length) onClose(); else setOverlap(errs.join("\n"));
        return;
      }
      if (choose) {
        const cidrs = Object.entries(picked).filter(([, v]) => v.add).map(([k]) => k);
        const r = await addTarget({ ...inp, value: choose.asn, cidrs, scan: Object.entries(picked).filter(([, v]) => v.add && v.scan).map(([k]) => k) });
        toast(r.message, r.ok ? "check" : "alert"); if (r.ok) onClose(); return;
      }
      const r = await addTarget({ ...inp, confirmOverlap: !!overlap });
      if (r.ok && r.data?.choose) { setChoose({ asn: r.data.asn!, list: r.data.choose }); setPicked(Object.fromEntries(r.data.choose.map((c) => [c.cidr, { add: !c.coveredBy, scan: false }]))); return; }
      if (!r.ok && r.message.startsWith("OVERLAP:")) { setOverlap(r.message.slice(8)); return; }
      toast(r.message, r.ok ? "check" : "alert");
      if (r.ok) onClose();
    } finally { setBusy(false); }
  };
  return (
    <Modal open onClose={onClose} title={target ? `Edit seed · ${target.label}` : choose ? `Choose subnets announced by ${choose.asn}` : "Add seed"} size="wide"
      footer={<>{!target && !choose && <Seg size="sm" value={mode} onChange={(v) => setMode(v)} options={[{ value: "one", label: "One seed" }, { value: "bulk", label: "Paste several" }]} />}<div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!!err || busy} onClick={save}>{busy ? "Saving…" : target ? "Save seed" : choose ? `Add ${Object.values(picked).filter((v) => v.add).length} subnet(s)` : overlap ? "Add anyway" : mode === "bulk" ? `Add ${bulkLines.length} seed(s)` : p.kind === "asn" ? "Look up prefixes" : "Add seed"}</button></>}>
      {choose ? (
        <>
          <div className="muted small">Nothing is added or scanned until you pick subnets. Prefixes already covered by a seed are skipped.</div>
          <div className="card flat ea-tbl-scroll" style={{ maxHeight: 360 }}>
            <table className="tbl"><thead><tr><th>Add</th><th>Scan now</th><th>Prefix</th><th style={{ textAlign: "right" }}>Addresses</th><th>Covered by</th></tr></thead>
              <tbody>{choose.list.map((c) => (
                <tr key={c.cidr}><td><input type="checkbox" className="checkbox" disabled={!!c.coveredBy} checked={!!picked[c.cidr]?.add} onChange={(e) => setPicked((s) => ({ ...s, [c.cidr]: { add: e.target.checked, scan: e.target.checked && !!s[c.cidr]?.scan } }))} /></td>
                  <td><input type="checkbox" className="checkbox" disabled={!picked[c.cidr]?.add} checked={!!picked[c.cidr]?.scan} onChange={(e) => setPicked((s) => ({ ...s, [c.cidr]: { add: true, scan: e.target.checked } }))} /></td>
                  <td className="mono">{c.cidr}</td><td className="mono" style={{ textAlign: "right" }}>{fmtN(c.addresses)}</td><td className="small muted">{c.coveredBy || "—"}</td></tr>
              ))}</tbody></table>
          </div>
        </>
      ) : (<>
        {!target && mode === "one" && (
          <Field label="Seed" hint={p.error && f.value ? undefined : "An IP, CIDR (203.0.113.0/26), range (198.51.100.10-40), host name, domain or ASN (AS64500)."}>
            <input className="input mono" value={f.value} autoFocus placeholder="203.0.113.0/26" onChange={(e) => { set("value", e.target.value); setOverlap(null); }} />
            {f.value && (
              <div className="row wrap small" style={{ gap: 8 }}>
                {p.error ? <span style={{ color: "var(--crit)" }}>{p.error}</span> : <><span className="ea-pill live">{KIND_LABEL[p.kind!]}</span>{p.kind !== "asn" && p.kind !== "host" && p.kind !== "domain" && <span className="muted">{fmtN(p.size)} address{p.size === 1 ? "" : "es"}{p.size > f.maxIps ? ` · first ${fmtN(f.maxIps)} per run` : ""}</span>}</>}
                {ov.covering[0] && <span style={{ color: "var(--crit)" }}>Already covered by “{ov.covering[0].label}”</span>}
                {ov.inside.length > 0 && <span style={{ color: "var(--high)" }}>Contains {ov.inside.length} existing seed(s): {ov.inside.slice(0, 3).map((t) => t.value).join(", ")}</span>}
              </div>
            )}
          </Field>
        )}
        {!target && mode === "bulk" && (
          <Field label="Seeds (one per line)" hint="Each line is validated; seeds already covered are refused. Settings below apply to all of them.">
            <textarea className="textarea mono" rows={6} value={bulk} onChange={(e) => setBulk(e.target.value)} placeholder={"203.0.113.64/28\nportal.telecomsec.example\n198.51.100.120-130"} />
            {bulkParsed.length > 0 && <div className="col small" style={{ gap: 2, maxHeight: 120, overflow: "auto" }}>{bulkParsed.map(({ l, p: bp, c }) => <span key={l} style={{ color: bp.error || c ? "var(--crit)" : "var(--ink-2)" }}><span className="mono">{l}</span> — {bp.error ?? (c ? `covered by ${c.label}` : KIND_LABEL[bp.kind!])}</span>)}</div>}
          </Field>
        )}
        {overlap && <div className="callout warn"><Icon name="alert" size={16} /><div className="small" style={{ whiteSpace: "pre-wrap" }}>{mode === "bulk" ? overlap : <>This seed contains seeds already added ({overlap}). Add it anyway? Hosts are de-duplicated per seed.</>}</div></div>}
        <div className="grid g2">
          <Field label="Label"><input className="input" value={f.label} placeholder={f.value || "e.g. Corporate edge"} onChange={(e) => set("label", e.target.value)} /></Field>
          <Field label="Surface" info="Internal seeds are swept from a scanner inside the network; their hosts are keyed by LOB + IP."><ESelect value={f.surface} disabled={!!target} onChange={(v) => set("surface", v as "external" | "internal")} options={[{ value: "external", label: "External (internet-facing)" }, { value: "internal", label: "Internal (remote scanner)" }]} /></Field>
          <Field label="Line of business"><ESelect value={f.lob} onChange={(v) => set("lob", v)} options={eaLobs().map((l) => ({ value: l.id, label: l.name }))} /></Field>
          <Field label="Owner"><ESelect value={f.owner} onChange={(v) => set("owner", v)} options={peopleList().map(([n, e]) => ({ value: e, label: n }))} /></Field>
          <Field label="Repeat"><ESelect value={String(f.scheduleMinutes)} onChange={(v) => set("scheduleMinutes", Number(v))} options={SCHEDULES.map((s) => ({ value: String(s.value), label: s.label }))} /></Field>
          <Field label="Scan profile"><ESelect value={f.profile} onChange={(v) => set("profile", v as ScanProfile)} options={[{ value: "fast", label: "Fast — top 100 ports" }, { value: "standard", label: "Standard — top 1000 + safe scripts" }, { value: "thorough", label: "Thorough — all 65,535 ports + TLS/HTTP" }]} /></Field>
          <Field label="Most addresses per run" hint="A per-run cap; larger ranges are swept in shards."><input className="input mono" type="number" min={1} max={65536} value={f.maxIps} onChange={(e) => set("maxIps", Math.max(1, Math.min(65536, Number(e.target.value) || 1)))} /></Field>
          <Field label="Scanner" hint={f.surface === "internal" ? "Internal seeds need a scanner inside the network." : "Leave on the console unless a remote scanner is closer."}><ESelect value={f.scannerId ?? ""} onChange={(v) => set("scannerId", v)} placeholder="Console (local) / least busy" options={nodes.filter((n) => !n.builtIn).map((n) => ({ value: n.id, label: `${n.name}${n.status === "offline" ? " (offline)" : ""}` }))} /></Field>
        </div>
        <Field label="Tags" hint="Comma-separated"><input className="input" value={tagText} onChange={(e) => setTagText(e.target.value)} placeholder="perimeter, pci" /></Field>
        <Field label="Note"><textarea className="textarea" rows={2} value={f.note} onChange={(e) => set("note", e.target.value)} placeholder="Authorisation reference, change window…" /></Field>
        {!target && <div className="row"><Toggle on={f.autoscan} onChange={(v) => set("autoscan", v)} label="Scan after adding" /><span className="small">Start the first full scan as soon as the seed is added</span></div>}
      </>)}
    </Modal>
  );
}

export function ScanModal({ target, onClose, ips }: { target: EaTarget | null; onClose: () => void; ips?: string[] }) {
  const toast = useToast();
  const nodes = useColl("nodes").rows;
  const [mode, setMode] = useState<ScanMode>("full");
  const [deep, setDeep] = useState(false);
  const [node, setNode] = useState(target?.scannerId ?? "local");
  const desc: Record<ScanMode, string> = { passive: "Internet databases only — no packets to the target.", fast: "Passive + SYN sweep and service ID. No web, TLS or vulnerability engines.", full: "The whole pipeline: discovery → ports → services → web → TLS → vulns → screenshots.", nessus: "Full scan plus a Nessus deep scan with the configured policy.", openvas: "Full scan plus an OpenVAS / Greenbone deep scan." };
  return (
    <Modal open onClose={onClose} title={target ? `Scan ${target.label}` : "Scan all enabled seeds"} size="small"
      footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={async () => { const r = await startScan({ targetId: target?.id, mode, deep: deep || mode === "nessus" || mode === "openvas", nodeId: target ? node : undefined, ips }); toast(r.message, r.ok ? "play" : "alert"); if (r.ok) onClose(); }}><Icon name="play" size={14} />Start scan</button></>}>
      {ips?.length ? <div className="small muted">Limited to {ips.length} selected asset(s): <span className="mono">{ips.slice(0, 4).join(", ")}{ips.length > 4 ? "…" : ""}</span></div> : null}
      <Field label="Mode"><ESelect value={mode} onChange={(v) => setMode(v as ScanMode)} options={[{ value: "passive", label: "Passive" }, { value: "fast", label: "Fast" }, { value: "full", label: "Full" }, { value: "nessus", label: "Full + Nessus" }, { value: "openvas", label: "Full + OpenVAS" }]} /></Field>
      <div className="small muted">{desc[mode]}</div>
      {(mode === "full") && <div className="row"><Toggle on={deep} onChange={setDeep} label="Deep scan" /><span className="small">Add the deep vulnerability scan on top</span></div>}
      {target && <Field label="Run on"><ESelect value={node} onChange={setNode} options={nodes.map((n) => ({ value: n.id, label: `${n.name}${n.status === "offline" ? " — offline" : n.status === "busy" ? ` — busy (${n.queue} queued)` : ""}` }))} /></Field>}
    </Modal>
  );
}
