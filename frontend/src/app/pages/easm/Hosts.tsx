import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, Tabs, SearchInput, useToast, Modal, Field, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { assetsSlice, LOBS_SEED, personName } from "../../data/core";
import { useColl, linkAssets, tagLibrarySlice, lobName, ipNum, numIp, telcoClassify, type EaHost, type AssetLink, type Attribution } from "../../data/easm";
import { EaFrame } from "./frame";
import { RiskMeter, LobTag, Cell, ESelect, EaMenu, CopyMenu, ChipX, agoShort, openHost, hostLob, hostOwner, fmtN, cap } from "./common";
import { MixCell } from "./drawers";
import { setHostWatch, setHostTags, setAttribution } from "./actions";
import { ScanModal } from "./Scope";

type Tab = "all" | "watch" | "netblocks";
const LINK_TONE: Record<AssetLink["state"], string> = { linked: "live", ambiguous: "demo", unlinked: "" };

export function HostsPage() {
  const toast = useToast();
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") as Tab) || "all";
  const hostsC = useColl("hosts");
  const hosts = hostsC.rows;
  const targets = useColl("targets").rows;
  const ports = useColl("ports").rows;
  const findings = useColl("findings").rows;
  const assets = assetsSlice.use();
  const tags = tagLibrarySlice.use();
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [lob, setLob] = useState(sp.get("lob") ?? "");
  const [surface, setSurface] = useState(sp.get("surface") ?? "");
  const [link, setLink] = useState(sp.get("link") ?? "");
  const [attr, setAttr] = useState("");
  const [tag, setTag] = useState("");
  const [down, setDown] = useState(false);
  const [sel, setSel] = useState<string[]>([]);
  const [scanIps, setScanIps] = useState<string[] | null>(null);
  const [tagFor, setTagFor] = useState<string[] | null>(null);
  const tmap = useMemo(() => new Map(targets.map((t) => [t.id, t])), [targets]);
  const portsBy = useMemo(() => { const m = new Map<string, typeof ports>(); for (const p of ports) { const a = m.get(p.hostId) ?? []; a.push(p); m.set(p.hostId, a); } return m; }, [ports]);
  const findBy = useMemo(() => { const m = new Map<string, typeof findings>(); for (const f of findings) { const a = m.get(f.hostId) ?? []; a.push(f); m.set(f.hostId, a); } return m; }, [findings]);
  const links = useMemo(() => new Map(hosts.map((h) => [h.id, linkAssets(h, tmap.get(h.targetId)?.lob, assets)])), [hosts, tmap, assets]);
  const rows = hosts.filter((h) => (down || h.up) && (tab !== "watch" || h.watched)
    && (!q || `${h.ip} ${h.hostname} ${h.org} ${h.asn} ${h.asnHolder} ${h.os} ${h.tags.join(" ")}`.toLowerCase().includes(q.toLowerCase()))
    && (!lob || hostLob(h, tmap) === lob) && (!surface || h.surface === surface) && (!link || links.get(h.id)?.state === link) && (!attr || h.attribution === attr) && (!tag || h.tags.includes(tag)));
  const cols: Column<EaHost>[] = [
    { key: "ip", header: "Address", sort: (h) => ipNum(h.ip) || 0, width: 210, render: (h) => <Cell sub={h.hostname || <span className="faint">no name</span>} title={`${h.ip} ${h.hostname}`}><span className="mono">{h.ip}</span>{h.watched && <Icon name="eye" size={12} style={{ marginLeft: 6, color: "var(--accent)" }} />}{!h.up && <span className="ea-pill" style={{ marginLeft: 6, height: 18 }}>down</span>}</Cell> },
    { key: "risk", header: "Risk", sort: (h) => h.risk, render: (h) => <RiskMeter v={h.risk} /> },
    { key: "ports", header: "Ports", align: "right", sort: (h) => portsBy.get(h.id)?.length ?? 0, render: (h) => { const ps = portsBy.get(h.id) ?? []; const tel = ps.some((p) => telcoClassify(p.port, p.proto, p.service, p.product, p.title)); return <span className="row" style={{ gap: 6, justifyContent: "flex-end" }}>{tel && <span className="ea-pill bad" style={{ height: 18 }} title="Telecom or management plane exposed"><Icon name="wifi" size={11} /></span>}<span className="mono">{ps.length}</span></span>; } },
    { key: "find", header: "Open findings", sort: (h) => (findBy.get(h.id) ?? []).filter((f) => f.status === "open").length, render: (h) => <MixCell list={findBy.get(h.id) ?? []} /> },
    { key: "lob", header: "LOB", sort: (h) => lobName(hostLob(h, tmap)), render: (h) => <LobTag id={hostLob(h, tmap)} /> },
    { key: "owner", header: "Owner", sort: (h) => hostOwner(h, tmap) ?? "", render: (h) => <Cell>{hostOwner(h, tmap) ? personName(hostOwner(h, tmap)) : <span className="faint">—</span>}</Cell> },
    { key: "net", header: "Network", sort: (h) => h.asn, render: (h) => <Cell sub={h.cloud || h.cdn || h.country} title={`${h.asn} ${h.asnHolder}`}>{h.surface === "internal" ? <span className="ea-pill violet" style={{ height: 18 }}>internal</span> : <span className="mono small">{h.asn || "—"}</span>} <span className="small">{h.asnHolder}</span></Cell>, width: 200 },
    { key: "asset", header: "Console asset", sort: (h) => links.get(h.id)?.state ?? "", render: (h) => { const l = links.get(h.id)!; return <span className={`ea-pill ${LINK_TONE[l.state]}`} title={l.state === "ambiguous" ? `${l.matches.length} console assets share this IP in ${lobName(l.lob)} — not merged` : l.state === "unlinked" && l.elsewhere.length ? `Same IP exists in another LOB (${l.elsewhere.length}); not linked` : undefined}>{l.state === "linked" ? <><Icon name="link" size={11} />{l.matches[0]?.displayName}</> : l.state === "ambiguous" ? `${l.matches.length} matches` : l.elsewhere.length ? "other LOB only" : "unlinked"}</span>; } },
    { key: "attr", header: "Attribution", sort: (h) => h.attribution, render: (h) => <span className={`ea-pill ${h.attribution === "owned" ? "live" : h.attribution === "unverified" ? "demo" : ""}`}>{h.attribution}</span> },
    { key: "seen", header: "Last seen", sort: (h) => h.lastSeen, render: (h) => <span className="small">{agoShort(h.lastSeen)}</span> },
    { key: "act", header: "", width: 44, render: (h) => <EaMenu items={[
      { label: "Open host", icon: "eye", onClick: () => openHost(h.id) },
      { label: h.watched ? "Remove from watchlist" : "Add to watchlist", icon: "eye", onClick: async () => { const r = await setHostWatch(h.id, h.ip, !h.watched); toast(r.message); } },
      { label: "Scan this host…", icon: "play", onClick: () => setScanIps([h.ip]) },
      { label: "Tags…", icon: "hash", onClick: () => setTagFor([h.id]) },
      { sep: true, label: "" },
      ...(["owned", "third-party", "out-of-scope"] as Attribution[]).filter((a) => a !== h.attribution).map((a) => ({ label: `Mark ${a}`, icon: "flag", onClick: async () => { const r = await setAttribution("host", h.ip, a); toast(r.message); } })),
    ]} /> },
  ];
  const selHosts = hosts.filter((h) => sel.includes(h.id));
  const ambiguous = [...links.values()].filter((l) => l.state === "ambiguous").length;
  const setTab = (t: Tab) => { const n = new URLSearchParams(); if (t !== "all") n.set("tab", t); setSp(n); setSel([]); };
  return (
    <EaFrame wide>
      <PageHeader title="Hosts" crumbs={[{ label: "External ASM", to: "/easm" }]} actions={<>
        <CopyMenu what="hosts" rows={() => rows.map((h) => { const l = links.get(h.id)!; return { ip: h.ip, hostname: h.hostname, surface: h.surface, risk: h.risk, open_ports: portsBy.get(h.id)?.length ?? 0, lob: lobName(hostLob(h, tmap)), owner: hostOwner(h, tmap) ?? "", asn: h.asn, asn_holder: h.asnHolder, country: h.country, cloud: h.cloud ?? "", attribution: h.attribution, console_asset: l.state === "linked" ? l.matches[0]?.displayName : l.state, tags: h.tags.join(" "), first_seen: h.firstSeen, last_seen: h.lastSeen }; })} />
      </>} />
      <Tabs value={tab} onChange={setTab} tabs={[{ value: "all", label: "All hosts", count: hosts.filter((h) => h.up).length }, { value: "watch", label: "Watchlist", count: hosts.filter((h) => h.watched).length }, { value: "netblocks", label: "Net blocks" }]} />
      {tab === "netblocks" ? <NetBlocks hosts={hosts} portsBy={portsBy} /> : <>
        {ambiguous > 0 && !link && <div className="callout warn"><Icon name="alert" size={16} /><div className="small"><b>{ambiguous} host(s) match more than one console asset</b> in the same LOB (VMs sharing a hypervisor IP, NAT pools). They are never merged — open one to pick the right asset context. <button className="link" style={{ background: "none", border: 0, padding: 0, font: "inherit", cursor: "pointer" }} onClick={() => setLink("ambiguous")}>Show them</button></div></div>}
        <div className="ea-filters">
          <SearchInput value={q} onChange={setQ} placeholder="IP, host name, ASN, org, tag" />
          <ESelect value={surface} onChange={setSurface} placeholder="Any surface" options={[{ value: "external", label: "External" }, { value: "internal", label: "Internal" }]} />
          <ESelect value={lob} onChange={setLob} placeholder="All LOBs" options={LOBS_SEED.map((l) => ({ value: l.id, label: l.name }))} />
          <ESelect value={link} onChange={setLink} placeholder="Any asset link" options={[{ value: "linked", label: "Linked to console asset" }, { value: "ambiguous", label: "Ambiguous (several assets)" }, { value: "unlinked", label: "Not in console (shadow)" }]} />
          <ESelect value={attr} onChange={setAttr} placeholder="Any attribution" options={["owned", "third-party", "out-of-scope", "unverified"].map((a) => ({ value: a, label: cap(a) }))} />
          <ESelect value={tag} onChange={setTag} placeholder="Any tag" options={[...new Set([...tags, ...hosts.flatMap((h) => h.tags)])].sort()} />
          <label className="row small" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={down} onChange={(e) => setDown(e.target.checked)} />Include down hosts</label>
          {(q || lob || surface || link || attr || tag) && <ChipX label="Clear filters" onClear={() => { setQ(""); setLob(""); setSurface(""); setLink(""); setAttr(""); setTag(""); }} />}
          {hostsC.loading && <span className="small muted">Loading…</span>}
          {hostsC.error && <span className="ea-pill bad" title={hostsC.error}>Load failed</span>}
        </div>
        {sel.length > 0 && (
          <div className="bulkbar">
            <b>{sel.length} selected</b>
            <button className="btn sm" onClick={async () => { for (const h of selHosts) await setHostWatch(h.id, h.ip, true); toast(`${sel.length} host(s) added to the watchlist`, "eye"); }}><Icon name="eye" size={13} />Watch</button>
            <button className="btn sm" onClick={() => setTagFor(sel)}><Icon name="hash" size={13} />Tag</button>
            <button className="btn sm" onClick={() => setScanIps(selHosts.map((h) => h.ip))}><Icon name="play" size={13} />Scan selected</button>
            <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button>
          </div>
        )}
        <DataTable rows={rows} columns={cols} rowKey={(h) => h.id} onRowClick={(h) => openHost(h.id)} selectable selected={sel} onSelectedChange={setSel} initialSort={{ key: "risk", dir: "desc" }}
          empty={tab === "watch" ? <div className="ea-empty-sm">No watched hosts. Watch a host to get every change on it, whatever the alert rules say.</div> : undefined} />
      </>}
      {scanIps && <ScanModal target={targets.find((t) => hosts.find((h) => h.ip === scanIps[0])?.targetId === t.id) ?? null} ips={scanIps} onClose={() => setScanIps(null)} />}
      {tagFor && <BulkTags ids={tagFor} onClose={() => setTagFor(null)} />}
    </EaFrame>
  );
}

function BulkTags({ ids, onClose }: { ids: string[]; onClose: () => void }) {
  const toast = useToast();
  const hosts = useColl("hosts").rows.filter((h) => ids.includes(h.id));
  const lib = tagLibrarySlice.use();
  const [add, setAdd] = useState<string[]>([]);
  const [txt, setTxt] = useState("");
  const all = [...new Set([...lib, ...hosts.flatMap((h) => h.tags)])].sort();
  return (
    <Modal open onClose={onClose} title={`Tag ${ids.length} host(s)`} size="small" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn primary" disabled={!add.length && !txt.trim()} onClick={async () => {
        const extra = txt.split(",").map((s) => s.trim().toLowerCase().replace(/[^a-z0-9-]/g, "-")).filter(Boolean);
        const tagsAdd = [...new Set([...add, ...extra])];
        if (extra.length) tagLibrarySlice.set((l) => [...new Set([...l, ...extra])]);
        for (const h of hosts) await setHostTags(h.id, h.ip, [...new Set([...h.tags, ...tagsAdd])]);
        toast(`Tagged ${hosts.length} host(s)`, "hash"); onClose();
      }}>Apply tags</button></>}>
      <div className="row wrap" style={{ gap: 6 }}>{all.map((t) => { const on = add.includes(t); return <button key={t} className={`ea-chipt ${on ? "on" : ""}`} onClick={() => setAdd(on ? add.filter((x) => x !== t) : [...add, t])}>{on && <Icon name="check" size={12} />}{t}</button>; })}</div>
      <Field label="New tags" hint="Comma-separated; added to the tag library"><input className="input" value={txt} onChange={(e) => setTxt(e.target.value)} placeholder="roaming-edge, pci" /></Field>
    </Modal>
  );
}

function NetBlocks({ hosts, portsBy }: { hosts: EaHost[]; portsBy: Map<string, unknown[]> }) {
  const [by, setBy] = useState<"prefix" | "24" | "asn">("prefix");
  const blocks = useMemo(() => {
    const m = new Map<string, { key: string; sub: string; hosts: EaHost[] }>();
    for (const h of hosts) {
      if (!h.up) continue;
      const key = by === "asn" ? (h.asn || "unknown") : by === "24" ? (ipNum(h.ip) ? `${numIp(Math.floor(ipNum(h.ip) / 256) * 256)}/24` : h.ip) : (h.intel.bgp?.prefix || h.intel.rdap?.range || (ipNum(h.ip) ? `${numIp(Math.floor(ipNum(h.ip) / 256) * 256)}/24` : h.ip));
      const sub = by === "asn" ? h.asnHolder : `${h.intel.rdap?.netname || h.netname || ""} ${h.asn ? "· " + h.asn : ""}`;
      const b = m.get(key) ?? { key, sub, hosts: [] }; b.hosts.push(h); m.set(key, b);
    }
    return [...m.values()].sort((a, b) => b.hosts.length - a.hosts.length);
  }, [hosts, by]);
  return (
    <>
      <div className="ea-filters"><span className="small muted">Group live hosts by</span><ESelect value={by} onChange={(v) => setBy(v as typeof by)} options={[{ value: "prefix", label: "Announced prefix (BGP / RDAP)" }, { value: "24", label: "/24" }, { value: "asn", label: "ASN" }]} /><span className="small muted">{blocks.length} block(s)</span></div>
      <div className="card flat"><table className="tbl"><thead><tr><th>Block</th><th>Registration</th><th style={{ textAlign: "right" }}>Live hosts</th><th style={{ textAlign: "right" }}>Open ports</th><th style={{ textAlign: "right" }}>Max risk</th><th>Hosts</th></tr></thead>
        <tbody>{blocks.slice(0, 200).map((b) => (
          <tr key={b.key}><td className="mono">{b.key}</td><td className="small ellipsis" style={{ maxWidth: 260 }} title={b.sub}>{b.sub || "—"}</td><td className="mono" style={{ textAlign: "right" }}>{fmtN(b.hosts.length)}</td>
            <td className="mono" style={{ textAlign: "right" }}>{b.hosts.reduce((s, h) => s + (portsBy.get(h.id)?.length ?? 0), 0)}</td>
            <td style={{ textAlign: "right" }}><RiskMeter v={Math.max(...b.hosts.map((h) => h.risk))} /></td>
            <td><div className="row wrap" style={{ gap: 4 }}>{b.hosts.slice(0, 5).map((h) => <button key={h.id} className="ea-ipl" onClick={() => openHost(h.id)}>{h.ip}</button>)}{b.hosts.length > 5 && <span className="small faint">+{b.hosts.length - 5}</span>}</div></td></tr>
        ))}</tbody></table></div>
    </>
  );
}
