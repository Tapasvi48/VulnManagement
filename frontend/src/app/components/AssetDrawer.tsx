/** OWNER: assets area. Asset detail drawer: properties, editable ownership, vulnerabilities with live risk, findings, relationships. */
import { Fragment, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { assetsSlice, findingsSlice, lobsSlice, logActivity, ousSlice, ago, fmtDate, personName, type Asset } from "../data/core";
import { openInSearch } from "../data/assets";
import { Icon } from "../ui/icons";
import { copyText, Drawer, EmptyState, Menu, RiskBar, Seg, Select, SeverityBadge, Tabs, CvssPill, useToast } from "../ui/kit";
import { VulnDrawer } from "./VulnDrawer";
import { relationshipGraph, useEntities, type Rec } from "../pages/assets/model";
import { ClassIcon } from "../pages/assets/cells";
import { RelationshipGraph } from "../pages/assets/Graph";

export interface AssetDrawerProps { assetId: string | null; onClose: () => void }

export function AssetDrawer({ assetId, onClose }: AssetDrawerProps) {
  const assets = assetsSlice.use();
  const asset = assetId ? assets.find((a) => a.id === assetId) : undefined;
  if (!assetId) return null;
  if (!asset) {
    return (
      <Drawer open onClose={onClose} title="Asset not found">
        <EmptyState icon="server" title="This asset is no longer in the inventory" body="It may have been decommissioned or merged into another entity." />
      </Drawer>
    );
  }
  return <AssetDrawerBody asset={asset} onClose={onClose} />;
}

type Tab = "overview" | "vulns" | "findings" | "graph";

function AssetDrawerBody({ asset: a, onClose }: { asset: Asset; onClose: () => void }) {
  const g = useEntities();
  const rec = g.byId.get(a.id) as Rec | undefined;
  const ous = ousSlice.use();
  const lobs = lobsSlice.use();
  const allFindings = findingsSlice.use();
  const toast = useToast();
  const nav = useNavigate();
  const [tab, setTab] = useState<Tab>("overview");
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [tagDraft, setTagDraft] = useState("");
  const vulns = useMemo(() => (g.vulnsByAsset.get(a.id) ?? []).slice().sort((x, y) => (x.status === "resolved" ? 1 : 0) - (y.status === "resolved" ? 1 : 0) || y.score.risk - x.score.risk), [g, a.id]);
  const open = vulns.filter((v) => v.status !== "resolved");
  const findings = useMemo(() => allFindings.filter((f) => f.assetId === a.id), [allFindings, a.id]);
  const owned = useMemo(() => (a.class === "UnifiedIdentity" && a.email && !a.nhi ? g.records.filter((r) => r._class === "UnifiedDevice" && r.owner === a.email) : []), [g, a]);
  const lob = lobs.find((l) => l.name === a.lob);
  const graph = useMemo(() => (tab === "graph" || tab === "overview") && rec ? relationshipGraph([rec, ...owned.slice(0, 6)], g, 24) : { nodes: [], edges: [] }, [tab, rec, owned, g]);

  const patchAsset = (changes: Partial<Asset>, msg: string) => {
    assetsSlice.set((l) => l.map((x) => (x.id === a.id ? { ...x, ...changes } : x)));
    logActivity(`${msg} on ${a.displayName}`, undefined, `/assets?id=${a.id}`);
    toast(msg.charAt(0).toUpperCase() + msg.slice(1));
  };
  const addTag = () => {
    const t = tagDraft.trim().toLowerCase().replace(/\s+/g, "-");
    if (!t || a.tags.includes(t)) { setTagDraft(""); return; }
    patchAsset({ tags: [...a.tags, t] }, `added tag "${t}"`);
    setTagDraft("");
  };

  const bySource = new Map<string, typeof findings>();
  for (const f of findings) bySource.set(f.source, [...(bySource.get(f.source) ?? []), f]);

  const props: [string, ReactNode][] = a.class === "UnifiedDevice" ? [
    ["hostname", a.hostname], ["ipAddress", <span className="mono">{a.ip}</span>], ["macAddress", <span className="mono">{a.mac}</span>], ["deviceId", <span className="mono small">{a.deviceId}</span>],
    ["os", a.os], ["osVersion", a.osVersion], ["kind", a.kind], ["nodeType", a.nodeType], ["oem", a.oem], ["environment", a.environment], ["region", a.region],
    ["public", a.public ? <span className="badge tone-high">Public</span> : "Not Public"], ["protected", a.protected], ["encrypted", a.encrypted], ["managed", a.managed],
    ["sources", (a.sources as string[]).join(", ")], ["owner", personName(a.owner)], ["lastSeen", `${ago(a.lastSeen)} · ${fmtDate(a.lastSeen)}`],
  ] : [
    ["email", a.email], ["kind", a.kind], ["nhi", a.nhi ? "Non-human identity" : "Human"], ["nhiType", a.nhiType], ["aiPlatform", a.aiPlatform],
    ["mfa", a.mfa ? <span className="badge tone-low">Enabled</span> : <span className="badge tone-crit">Disabled</span>], ["privileged", a.privileged ? <span className="badge tone-high">Privileged</span> : "No"],
    ["public", a.public ? "Public" : "Not Public"], ["managed", a.managed], ["protected", a.protected], ["sources", (a.sources as string[]).join(", ")], ["lastSeen", `${ago(a.lastSeen)} · ${fmtDate(a.lastSeen)}`],
  ];

  const tabs: { value: Tab; label: string; count?: number }[] = [
    { value: "overview", label: "Overview" },
    ...(a.class === "UnifiedDevice" ? [{ value: "vulns" as Tab, label: "Vulnerabilities", count: open.length }, { value: "findings" as Tab, label: "Findings", count: findings.length }] : owned.length ? [{ value: "vulns" as Tab, label: "Owned devices", count: owned.length }] : []),
    { value: "graph", label: "Relationships" },
  ];

  return (
    <>
      <Drawer open onClose={onClose} wide
        title={<span className="row" style={{ gap: 10 }}><ClassIcon cls={a.class} size={24} /><span className="ellipsis">{a.displayName}</span></span>}
        sub={<span className="row wrap" style={{ gap: 6 }}>
          <span className="tag class">{a.class}</span><span className="badge outline">{a.type}</span>
          {lob ? <Link to={`/lobs/${lob.id}`} className="tag" onClick={onClose}><span className="status-dot" style={{ background: lob.color }} />{lob.name}</Link> : <span className="tag">{a.lob}</span>}
          {a.tags.includes("crown-jewel") && <span className="badge tone-crit"><Icon name="star" size={12} />Crown jewel</span>}
        </span>}
        actions={<Menu items={[
          { label: "Copy asset ID", icon: "copy", onClick: async () => toast((await copyText(a.id)) ? "Asset ID copied" : "Clipboard is blocked here") },
          { label: "Copy properties as JSON", icon: "code", onClick: async () => toast((await copyText(JSON.stringify(a, null, 2))) ? "Properties copied as JSON" : "Clipboard is blocked here") },
          { label: "Find similar in query console", icon: "terminal", onClick: () => { onClose(); openInSearch(a.class === "UnifiedDevice" ? `FIND UnifiedDevice WITH osVersion = '${a.osVersion}' AND lob = '${a.lob}'` : `FIND UnifiedIdentity WITH kind = '${a.kind}' AND lob = '${a.lob}'`, nav); } },
          ...(lob ? [{ label: `Open ${lob.name} workspace`, icon: "building", onClick: () => { onClose(); nav(`/lobs/${lob.id}`); } }] : []),
        ]} />}>
        {a.class === "UnifiedDevice" && (
          <div className="grid g4" style={{ gap: 10 }}>
            <Mini label="Open vulnerabilities" value={open.length} />
            <Mini label="Critical" value={open.filter((v) => v.severity === "Critical").length} tone={open.some((v) => v.severity === "Critical") ? "var(--crit)" : undefined} />
            <Mini label="KEV listed" value={open.filter((v) => v.kev).length} tone={open.some((v) => v.kev) ? "var(--crit)" : undefined} />
            <Mini label="Max risk" value={open.length ? Math.max(...open.map((v) => v.score.risk)).toFixed(2) : "0.00"} mono />
          </div>
        )}
        <Tabs value={tab} onChange={setTab} tabs={tabs} />

        {tab === "overview" && (
          <>
            <div className="as-edit-grid">
              <div className="field">
                <label>Criticality</label>
                <Seg size="sm" value={String(a.criticality)} onChange={(v) => patchAsset({ criticality: Number(v) as Asset["criticality"] }, `set criticality to ${v}`)}
                  options={["1", "2", "3", "4", "5"].map((v) => ({ value: v, label: v }))} />
                <div className="hint">Feeds the context multiplier of every vulnerability on this asset.</div>
              </div>
              <div className="field">
                <label>Owner org unit</label>
                <Select value={a.ou} onChange={(v) => { const o = ous.find((x) => x.id === v); patchAsset({ ou: v, owner: o?.ownerEmail ?? a.owner }, `set owner org unit to ${o?.name ?? v}`); }}
                  options={ous.map((o) => ({ value: o.id, label: `${o.name} (${o.type})` }))} size="sm" />
                <div className="hint">Owner: {personName(ous.find((o) => o.id === a.ou)?.ownerEmail ?? a.owner)}</div>
              </div>
              <div className="field">
                <label>Line of business</label>
                <Select value={a.lob} onChange={(v) => patchAsset({ lob: v }, `moved to ${v}`)} options={[...lobs.map((l) => l.name), ...(lobs.some((l) => l.name === a.lob) ? [] : [a.lob])]} size="sm" />
              </div>
            </div>
            <div className="field">
              <label>Tags</label>
              <div className="row wrap" style={{ gap: 6 }}>
                {a.tags.map((t) => (
                  <span key={t} className="tag">{t}<button className="as-tag-x" aria-label={`Remove ${t}`} onClick={() => patchAsset({ tags: a.tags.filter((x) => x !== t) }, `removed tag "${t}"`)}><Icon name="x" size={11} /></button></span>
                ))}
                <form onSubmit={(e) => { e.preventDefault(); addTag(); }} className="row" style={{ gap: 4 }}>
                  <input className="input sm" style={{ width: 140 }} placeholder="Add tag…" value={tagDraft} onChange={(e) => setTagDraft(e.target.value)} />
                  {tagDraft && <button className="btn sm">Add</button>}
                </form>
              </div>
            </div>
            <div>
              <div className="section-label" style={{ marginBottom: 8 }}>Properties</div>
              <dl className="kv">
                {props.filter(([, v]) => v !== undefined && v !== "" && v !== null).map(([k, v]) => (<Fragment key={k}><dt className="mono small">{k}</dt><dd>{v}</dd></Fragment>))}
              </dl>
            </div>
            {graph.nodes.length > 1 && (
              <div>
                <div className="row" style={{ marginBottom: 8 }}><span className="section-label grow">Relationships</span><button className="link small" onClick={() => setTab("graph")}>Expand</button></div>
                <div className="card flat" style={{ overflow: "hidden" }}>
                  <RelationshipGraph nodes={graph.nodes} edges={graph.edges} height={260} compact focusId={a.id}
                    onNodeClick={(n) => { if (n.cls === "UnifiedVulnerability") setVulnId(n.id); else if (n.cls === "LineOfBusiness") { onClose(); nav(`/lobs/${n.id}`); } }} />
                </div>
              </div>
            )}
          </>
        )}

        {tab === "vulns" && a.class === "UnifiedDevice" && (
          vulns.length ? (
            <div className="card flat" style={{ overflow: "hidden" }}>
              <div className="tbl-wrap">
                <table className="tbl">
                  <thead><tr><th>Vulnerability</th><th>Severity</th><th>CVSS</th><th>Risk</th><th>Status</th></tr></thead>
                  <tbody>
                    {vulns.map((v) => (
                      <tr key={v.id} className="clickable" onClick={() => setVulnId(v.id)} style={{ opacity: v.status === "resolved" ? 0.55 : 1 }}>
                        <td><div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit">KEV</span>}{v.score.prioritized && v.status !== "resolved" && <span className="badge tone-high">Prioritized</span>}</div>
                          <div className="muted small ellipsis" style={{ maxWidth: 300 }}>{v.title}</div></td>
                        <td><SeverityBadge severity={v.severity} /></td>
                        <td><CvssPill score={v.cvss} /></td>
                        <td><RiskBar value={v.score.risk} width={60} /></td>
                        <td><span className={`badge tone-${v.status === "resolved" ? "low" : v.status === "in_progress" ? "info" : "neutral"}`}>{v.status === "in_progress" ? "In progress" : v.status === "resolved" ? "Resolved" : "Open"}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : <EmptyState icon="checkCircle" title="No vulnerabilities on this asset" body="Every scanner that reports this host is clean." />
        )}
        {tab === "vulns" && a.class === "UnifiedIdentity" && (
          <div className="col" style={{ gap: 0 }}>
            {owned.map((d) => (
              <div key={d.id} className="list-row" onClick={() => nav(`/assets?id=${d.id}`)}>
                <ClassIcon cls="UnifiedDevice" /><span className="grow strong" style={{ fontWeight: 500 }}>{d.displayName}</span>
                <span className="muted small">{String(d.osVersion ?? "")}</span><span className="mono small">{String(d.openVulnCount)} open</span>
              </div>
            ))}
          </div>
        )}

        {tab === "findings" && (
          findings.length ? [...bySource.entries()].map(([src, list]) => (
            <div key={src} className="card flat">
              <div className="card-head"><div className="grow"><h3>{src}</h3><div className="sub">{list.length} finding{list.length === 1 ? "" : "s"} · {list.filter((f) => f.state === "open").length} open</div></div></div>
              <div className="card-body" style={{ paddingTop: 8 }}>
                {list.map((f) => {
                  const v = g.scored.find((x) => x.id === f.vulnId);
                  return (
                    <div key={f.id} className="list-row" onClick={() => setVulnId(f.vulnId)}>
                      <span className="mono small" style={{ width: 70 }}>#{f.pluginId}</span>
                      <span className="grow ellipsis">{v?.cve} · {v?.title}</span>
                      {f.port && <span className="tag mono">:{f.port}</span>}
                      <span className="muted small">{ago(f.detectedAt)}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )) : <EmptyState icon="search" title="No raw findings" body="No scanner has reported a finding on this asset yet." />
        )}

        {tab === "graph" && (
          <div className="card flat" style={{ overflow: "hidden" }}>
            <RelationshipGraph nodes={graph.nodes} edges={graph.edges} height={460} focusId={a.id}
              onNodeClick={(n) => { if (n.cls === "UnifiedVulnerability") setVulnId(n.id); else if (n.cls === "LineOfBusiness") { onClose(); nav(`/lobs/${n.id}`); } else if (n.id !== a.id) nav(`/assets?id=${n.id}`); }} />
          </div>
        )}
      </Drawer>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
    </>
  );
}

function Mini({ label, value, tone, mono }: { label: string; value: ReactNode; tone?: string; mono?: boolean }) {
  return (
    <div className="as-mini">
      <div className={mono ? "mono" : "num"} style={{ fontSize: 20, fontWeight: 650, color: tone }}>{value}</div>
      <div className="muted small">{label}</div>
    </div>
  );
}
