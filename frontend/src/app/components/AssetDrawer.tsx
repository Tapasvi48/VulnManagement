/** OWNER: assets area. Asset detail drawer: vulnerabilities first, then properties (EDR & controls), relationships
 *  (KVM host / VMs, same-IP assets with why they are not merged) and raw findings. */
import { Fragment, useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { assetsSlice, findingsSlice, lobsSlice, logActivity, ousSlice, riskSlice, ago, fmtDate, personName, riskPct, STATUS_LABEL, type Asset, type Severity } from "../data/core";
import { openInSearch } from "../data/assets";
import { Icon } from "../ui/icons";
import { copyText, cx, Drawer, EmptyState, Menu, Seg, Select, SeverityBadge, Tabs, CvssPill, toCsv, useToast } from "../ui/kit";
import { VulnDrawer } from "./VulnDrawer";
import { relationshipGraph, sharedIpReason, useEntities, type Rec } from "../pages/assets/model";
import { BrandName, ClassIcon, EdrPill, HostType, RiskScore, SourceMarks } from "../pages/assets/cells";
import { BrandIcon } from "../ui/brands";
import { SendEmailModal } from "./SendEmailModal";
import { RelationshipGraph } from "../pages/assets/Graph";
import { isLive, liveSaveAssets } from "../live/writes";
import * as liveApi from "../live/api";

export interface AssetDrawerProps { assetId: string | null; onClose: () => void }

export function AssetDrawer({ assetId, onClose }: AssetDrawerProps) {
  const assets = assetsSlice.use();
  // related assets opened from inside the drawer (KVM host, VMs, same-IP assets) stack here
  const [trail, setTrail] = useState<string[]>([]);
  useEffect(() => { setTrail([]); }, [assetId]);
  if (!assetId) return null;
  const curId = trail.length ? trail[trail.length - 1] : assetId;
  const asset = assets.find((a) => a.id === curId);
  const prevId = trail.length > 1 ? trail[trail.length - 2] : trail.length === 1 ? assetId : undefined;
  const prev = prevId ? assets.find((a) => a.id === prevId) : undefined;
  if (!asset) {
    return (
      <Drawer open onClose={onClose} title="Asset not found">
        <EmptyState icon="server" title="This asset is no longer in the inventory" body="It may have been decommissioned or removed by its source integration." />
      </Drawer>
    );
  }
  return (
    <AssetDrawerBody key={asset.id} asset={asset} onClose={onClose}
      onOpenAsset={(id) => { if (id !== asset.id) setTrail((t) => [...t, id]); }}
      back={prev ? { label: prev.displayName, onBack: () => setTrail((t) => t.slice(0, -1)) } : undefined} />
  );
}

type Tab = "vulns" | "props" | "rel" | "findings" | "owned";
const SEVS: Severity[] = ["Critical", "High", "Medium", "Low"];

function AssetDrawerBody({ asset: a, onClose, onOpenAsset, back }: { asset: Asset; onClose: () => void; onOpenAsset: (id: string) => void; back?: { label: string; onBack: () => void } }) {
  const g = useEntities();
  const rec = g.byId.get(a.id) as Rec | undefined;
  const ous = ousSlice.use();
  const lobs = lobsSlice.use();
  const risk = riskSlice.use();
  const allFindings = findingsSlice.use();
  const toast = useToast();
  const nav = useNavigate();
  const isDev = a.class === "UnifiedDevice";
  const [tabState, setTab] = useState<Tab>(isDev ? "vulns" : "props");
  const [emailOpen, setEmailOpen] = useState(false);
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [tagDraft, setTagDraft] = useState("");
  const [sevF, setSevF] = useState<Severity[]>([]);
  const [statusF, setStatusF] = useState<"open" | "resolved" | "all">("open");

  const vulns = useMemo(() => (g.vulnsByAsset.get(a.id) ?? []).slice().sort((x, y) => (x.status === "resolved" ? 1 : 0) - (y.status === "resolved" ? 1 : 0) || y.score.risk - x.score.risk), [g, a.id]);
  const open = vulns.filter((v) => v.status !== "resolved");
  const bySev = useMemo(() => { const m: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 }; for (const v of open) m[v.severity]++; return m; }, [open]);
  const shownVulns = vulns.filter((v) => (statusF === "all" || (statusF === "open" ? v.status !== "resolved" : v.status === "resolved")) && (!sevF.length || sevF.includes(v.severity)));
  const findings = useMemo(() => allFindings.filter((f) => f.assetId === a.id), [allFindings, a.id]);
  const owned = useMemo(() => (a.class === "UnifiedIdentity" && a.email && !a.nhi ? g.records.filter((r) => r._class === "UnifiedDevice" && r.owner === a.email) : []), [g, a]);
  const lob = lobs.find((l) => l.name === a.lob);
  const lobColor = (name: unknown) => lobs.find((l) => l.name === name)?.color ?? "var(--ink-4)";

  // relationships: hypervisor, VMs, same-IP assets (never merged)
  const host = a.hypervisorId ? g.byId.get(a.hypervisorId) : undefined;
  const vms = useMemo(() => (isDev && a.hostType === "KVM host" ? g.records.filter((r) => r.hypervisorId === a.id) : []), [g, a, isDev]);
  const sameIp = useMemo(() => (isDev && a.ip && rec ? g.records.filter((r) => r._class === "UnifiedDevice" && r.id !== a.id && r.ip === a.ip) : []), [g, a, rec, isDev]);
  const nameOf = (id: string) => g.byId.get(id)?.displayName ?? id;
  const graph = useMemo(() => (tabState === "rel" && rec ? relationshipGraph([rec, ...owned.slice(0, 6)], g, 28) : { nodes: [], edges: [] }), [tabState, rec, owned, g]);

  const patchAsset = (changes: Partial<Asset>, msg: string) => {
    assetsSlice.set((l) => l.map((x) => (x.id === a.id ? { ...x, ...changes } : x)));
    logActivity(`${msg} on ${a.displayName}`, undefined, `/assets?id=${a.id}`);
    const text = msg.charAt(0).toUpperCase() + msg.slice(1);
    // Live mode: criticality / owner / node type / exposure / EDR are saved on the backend; this asset's
    // vulnerabilities are regrouped if needed and wait for the next prioritization run.
    if (isLive()) {
      void liveSaveAssets([a.id], changes).then((r) => {
        if (r.saved) toast(`${text}: saved; scores update at the next prioritization run`);
        else if (!r.failed) toast(`${text} (kept in this browser only: the backend has no field for it)`, "info");
      });
      return;
    }
    toast(text);
  };
  const addTag = () => {
    const t = tagDraft.trim().toLowerCase().replace(/\s+/g, "-");
    if (!t || a.tags.includes(t)) { setTagDraft(""); return; }
    patchAsset({ tags: [...a.tags, t] }, `added tag "${t}"`);
    setTagDraft("");
  };

  const bySource = new Map<string, typeof findings>();
  for (const f of findings) bySource.set(f.source, [...(bySource.get(f.source) ?? []), f]);

  const props: [string, ReactNode][] = isDev ? [
    ["hostname", a.hostname], ["domainName", a.domainName], ["ipAddress", <span className="mono">{a.ip}</span>], ["macAddress", <span className="mono">{a.mac}</span>], ["deviceId", <span className="mono small">{a.deviceId}</span>],
    ["identityKey", <span className="mono small">{a.identityKey}</span>], ["nodeType", a.nodeType], ["oem", a.oem ? <BrandName name={a.oem} /> : undefined], ["hostType", a.hostType], ["hypervisor", host?.displayName],
    ["os", a.os], ["osVersion", a.osVersion], ["kind", a.kind], ["environment", a.environment], ["region", a.region],
    ["public", a.public ? <span className="badge tone-high">Public</span> : "Not Public"], ["edrProduct", <EdrPill installed={!!a.edrInstalled} product={a.edrProduct} full />], ["protected", a.protected], ["encrypted", a.encrypted], ["managed", a.managed],
    ["sources", <SourceMarks sources={a.sources as string[]} max={6} />], ["owner", personName(a.owner)], ["lastSeen", `${ago(a.lastSeen)} · ${fmtDate(a.lastSeen)}`],
  ] : [
    ["email", a.email], ["kind", a.kind], ["nhi", a.nhi ? "Non-human identity" : "Human"], ["nhiType", a.nhiType], ["aiPlatform", a.aiPlatform],
    ["mfa", a.mfa ? <span className="badge tone-low">Enabled</span> : <span className="badge tone-crit">Disabled</span>], ["privileged", a.privileged ? <span className="badge tone-high">Privileged</span> : "No"],
    ["public", a.public ? "Public" : "Not Public"], ["managed", a.managed], ["protected", a.protected], ["sources", <SourceMarks sources={a.sources as string[]} max={6} />], ["lastSeen", `${ago(a.lastSeen)} · ${fmtDate(a.lastSeen)}`],
  ];

  const relCount = (host ? 1 : 0) + vms.length + sameIp.length;
  const tabs: { value: Tab; label: string; count?: number }[] = isDev ? [
    { value: "vulns", label: "Vulnerabilities", count: open.length },
    { value: "props", label: "Properties" },
    { value: "rel", label: "Relationships", count: relCount || undefined },
    { value: "findings", label: "Findings", count: findings.length },
  ] : [
    { value: "props", label: "Properties" },
    ...(owned.length ? [{ value: "owned" as Tab, label: "Owned devices", count: owned.length }] : []),
    { value: "rel", label: "Relationships" },
  ];
  // a tab that does not exist for this asset (e.g. "Findings" on an identity) falls back to the first one
  const tab: Tab = tabs.some((t) => t.value === tabState) ? tabState : tabs[0].value;
  const maxRisk = open.length ? Math.max(...open.map((v) => v.score.risk)) : 0;

  return (
    <>
      <Drawer open onClose={onClose} wide
        title={<span className="row" style={{ gap: 10, minWidth: 0 }}><ClassIcon cls={a.class} size={24} /><span className="ellipsis" title={[a.displayName, a.ip, a.domainName].filter(Boolean).join(" · ")}>{a.displayName}</span>{a.ip && a.ip !== a.displayName && <span className="muted mono" style={{ fontSize: 13, fontWeight: 400, flex: "none" }}>{a.ip}</span>}</span>}
        sub={<span className="row wrap" style={{ gap: 6 }}>
          <span className="tag class">{a.class}</span>
          {lob ? <Link to={`/lobs/${lob.id}`} className="tag" onClick={onClose}><span className="as-lob-dot" style={{ ["--lob" as string]: lob.color }} />{lob.name}</Link> : <span className="tag">{a.lob}</span>}
          {isDev && a.nodeType && <span className="tag">{a.nodeType}</span>}
          {isDev && a.oem && <span className="tag"><BrandName name={a.oem} size={14} max={150} /></span>}
          {isDev && <EdrPill installed={!!a.edrInstalled} product={a.edrProduct} />}
          {isDev && a.hostType && <span className="tag"><HostType value={a.hostType} /></span>}
          {a.tags.includes("crown-jewel") && <span className="badge tone-crit"><Icon name="star" size={12} />Crown jewel</span>}
          {a.endOfLife && <span className="badge tone-high" title="A scanner reports software on this asset past its security end of life">End of life</span>}
          {a.inInventory === false && <span className="badge tone-med" title="Found by a scan; no inventory upload lists it">Not in inventory</span>}
          {sameIp.length > 0 && <button className="badge outline as-badge-btn" onClick={() => setTab("rel")} title="Other assets report this IP. They are kept separate."><Icon name="link" size={12} />Shared IP, not merged</button>}
        </span>}
        actions={<><button className="btn sm" onClick={() => setEmailOpen(true)} title="Email the owner about this asset"><Icon name="mail" size={14} />Send email</button><Menu items={[
          { label: "Copy asset ID", icon: "copy", onClick: async () => toast((await copyText(a.id)) ? "Asset ID copied" : "Clipboard is blocked here") },
          { label: "Copy properties as JSON", icon: "code", onClick: async () => toast((await copyText(JSON.stringify(a, null, 2))) ? "Properties copied as JSON" : "Clipboard is blocked here") },
          { label: "Find similar in query console", icon: "terminal", onClick: () => { onClose(); openInSearch(isDev ? `FIND UnifiedDevice WITH nodeType = '${a.nodeType ?? ""}' AND lob = '${a.lob}'` : `FIND UnifiedIdentity WITH kind = '${a.kind}' AND lob = '${a.lob}'`, nav); } },
          ...(sameIp.length ? [{ label: "All shared IPs in the explorer", icon: "link", onClick: () => { onClose(); nav("/assets/devices?view=shared-ips"); } }] : []),
          ...(lob ? [{ label: `Open ${lob.name} workspace`, icon: "building", onClick: () => { onClose(); nav(`/lobs/${lob.id}`); } }] : []),
        ]} /></>}>
        {back && <button className="link small as-back" onClick={back.onBack}><Icon name="arrowLeft" size={13} /> Back to {back.label}</button>}
        {isDev && (
          <div className="as-minis">
            <Mini label="Open vulnerabilities" value={open.length} onClick={() => { setTab("vulns"); setSevF([]); setStatusF("open"); }} />
            <Mini label="Critical" value={bySev.Critical} tone={bySev.Critical ? "var(--crit)" : undefined} onClick={() => { setTab("vulns"); setSevF(["Critical"]); setStatusF("open"); }} />
            <Mini label="High" value={bySev.High} tone={bySev.High ? "var(--high)" : undefined} onClick={() => { setTab("vulns"); setSevF(["High"]); setStatusF("open"); }} />
            <Mini label="KEV listed" value={open.filter((v) => v.kev).length} tone={open.some((v) => v.kev) ? "var(--crit)" : undefined} />
            <Mini label="Max risk" value={<>{riskPct(maxRisk)}<span className="faint" style={{ fontSize: 13, fontWeight: 500 }}>/100</span></>} mono />
          </div>
        )}
        <div className="as-dtabs"><Tabs value={tab} onChange={setTab} tabs={tabs} /></div>

        {tab === "vulns" && isDev && (
          <div className="col" style={{ gap: 12 }}>
            <div className="row wrap" style={{ gap: 8 }}>
              {SEVS.map((s) => {
                const on = sevF.includes(s);
                return (
                  <button key={s} className={cx("as-sevchip", `as-sevchip-${s.toLowerCase()}`, on && "on")} onClick={() => setSevF(on ? sevF.filter((x) => x !== s) : [...sevF, s])} title={`Show ${s.toLowerCase()} only`}>
                    <span className="num">{bySev[s]}</span><span>{s}</span>
                  </button>
                );
              })}
              <span className="spacer" />
              <Seg size="sm" value={statusF} onChange={setStatusF} options={[
                { value: "open", label: `Open ${open.length}` }, { value: "resolved", label: `Resolved ${vulns.length - open.length}` }, { value: "all", label: "All" },
              ]} />
              <button className="icon-btn sm" title="Copy these vulnerabilities as CSV" aria-label="Copy as CSV" onClick={async () => {
                const ok = await copyText(toCsv(shownVulns.map((v) => ({ cve: v.cve, title: v.title, severity: v.severity, cvss: v.cvss, risk: riskPct(v.score.risk), status: STATUS_LABEL[v.status], first_seen: v.firstSeen.slice(0, 10), fix: v.fix, case: v.caseId ?? "", tickets: v.ticketIds.join(" ") }))));
                toast(ok ? `Copied ${shownVulns.length} vulnerabilities as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert");
              }}><Icon name="copy" size={15} /></button>
            </div>
            {shownVulns.length ? (
              <div className="card flat" style={{ overflow: "hidden" }}>
                <div className="tbl-wrap" style={{ maxHeight: "calc(100vh - 340px)" }}>
                  <table className="tbl as-vtbl">
                    <thead><tr><th>Vulnerability</th><th>Severity</th><th>CVSS</th><th>Risk /100</th><th>Status</th><th>First seen</th><th>Fix</th><th>Case / ticket</th></tr></thead>
                    <tbody>
                      {shownVulns.map((v) => (
                        <tr key={v.id} className="clickable" onClick={() => setVulnId(v.id)} style={{ opacity: v.status === "resolved" ? 0.6 : 1 }}>
                          <td>
                            <div className="row" style={{ gap: 6 }}><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit">KEV</span>}</div>
                            <div className="muted small ellipsis" style={{ maxWidth: 240 }} title={v.title}>{v.title}</div>
                          </td>
                          <td><SeverityBadge severity={v.severity} /></td>
                          <td><CvssPill score={v.cvss} /></td>
                          <td><RiskScore value={v.score.risk} fraction width={32} /></td>
                          <td><span className={`badge tone-${v.status === "resolved" ? "low" : v.status === "in_progress" ? "info" : "neutral"}`}>{STATUS_LABEL[v.status]}</span></td>
                          <td><span className="small" title={fmtDate(v.firstSeen)}>{ago(v.firstSeen)}</span></td>
                          <td><span className="ellipsis small muted" style={{ display: "inline-block", maxWidth: 170, verticalAlign: "middle" }} title={v.fix}>{v.fix}</span></td>
                          <td onClick={(e) => e.stopPropagation()}>
                            <span className="col" style={{ gap: 2, alignItems: "flex-start" }}>
                              {v.caseId ? <Link className="mono small" to={`/remediation/cases/${v.caseId}`}>{v.caseId}</Link> : null}
                              {v.ticketIds[0] ? <Link className="mono small" to={`/remediation/tickets/${v.ticketIds[0]}`}>{v.ticketIds[0]}{v.ticketIds.length > 1 ? ` +${v.ticketIds.length - 1}` : ""}</Link> : null}
                              {!v.caseId && !v.ticketIds.length && <span className="faint small">None</span>}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : vulns.length ? (
              <EmptyState icon="filter" title="Nothing matches these filters" body="Clear the severity filter or switch the status to All." action={<button className="btn sm" onClick={() => { setSevF([]); setStatusF("all"); }}>Show all</button>} />
            ) : <EmptyState icon="checkCircle" title="No vulnerabilities on this asset" body="Every scanner that reports this host is clean." />}
          </div>
        )}

        {tab === "props" && (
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
                <Select className="as-select" value={a.ou} onChange={(v) => { const o = ous.find((x) => x.id === v); patchAsset({ ou: v, owner: o?.ownerEmail ?? a.owner }, `set owner org unit to ${o?.name ?? v}`); }}
                  options={ous.map((o) => ({ value: o.id, label: `${o.name} (${o.type})` }))} size="sm" />
                <div className="hint">Owner: {personName(ous.find((o) => o.id === a.ou)?.ownerEmail ?? a.owner)}</div>
              </div>
              <div className="field">
                <label>Line of business</label>
                <Select className="as-select" value={a.lob} onChange={(v) => patchAsset({ lob: v }, `moved to ${v}`)} options={[...lobs.map((l) => l.name), ...(lobs.some((l) => l.name === a.lob) ? [] : [a.lob])]} size="sm" disabled={isLive()} />
                {isLive() && <div className="hint">Set by the line of business of the scans that report it.</div>}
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

            {isDev ? (
              <section className="as-sect">
                <div className="as-sect-head"><Icon name="shieldCheck" size={16} /><span className="strong grow">EDR & controls</span><EdrPill installed={!!a.edrInstalled} product={a.edrProduct} /></div>
                <div className="as-ctrl-grid">
                  <Control label="EDR agent" ok={!!a.edrInstalled} value={a.edrInstalled ? <span className="row" style={{ gap: 6, minWidth: 0 }}>{a.edrProduct && <BrandIcon name={a.edrProduct} size={14} />}<span className="ellipsis">{a.edrProduct ?? "Installed"}</span></span> : "Not installed"} hint={a.edrInstalled ? `Last check-in ${ago(a.lastSeen)}` : "No endpoint detection and response agent"} />
                  <Control label="Protected" ok={a.protected === "Protected"} value={a.protected} />
                  <Control label="Managed" ok={a.managed === "Managed"} value={a.managed} hint={a.managed === "Managed" ? "Configuration management reporting" : "No management agent"} />
                  <Control label="Disk encryption" ok={a.encrypted === "Encrypted"} warn={a.encrypted === "Unknown"} value={a.encrypted} />
                  <Control label="Internet exposure" ok={!a.public} value={a.public ? "Internet-facing" : "Internal only"} hint={a.public ? `Raises risk ×${risk.exposedMultiplier.toFixed(2)}` : undefined} />
                  <Control label="Criticality" ok={a.criticality < 4} warn={a.criticality === 4} value={`${a.criticality} of 5`} hint={`Context ×${(risk.criticalityMultipliers[String(a.criticality)] ?? 1).toFixed(2)}`} />
                </div>
                {a.edrDetails && (() => {
                  const e = a.edrDetails;
                  const ou = Array.isArray(e.ou) ? e.ou.join(" / ") : e.ou;
                  const items: [string, string | undefined][] = [
                    ["Sensor", e.sensor_state ?? e.status ?? "unknown"],
                    ["Last seen", e.last_seen ? new Date(e.last_seen).toLocaleString() : undefined],
                    ["Version", e.sensor_version],
                    ["Policy", e.prevention_policy],
                    ["Mode", e.reduced_functionality ? "Reduced functionality" : undefined],
                    ["Containment", e.filesystem_containment],
                    ["Domain", e.machine_domain],
                    ["Site", e.site_name],
                    ["OU", ou || undefined],
                    ["Hardware", [e.manufacturer, e.model].filter(Boolean).join(" ") || undefined],
                    ["OS", [e.platform_name, e.os_version].filter(Boolean).join(" ") || undefined],
                    ["Kernel", e.kernel_version],
                    ["Host groups", e.host_groups != null ? String(e.host_groups) : undefined],
                  ];
                  return (
                    <div className="col" style={{ gap: 4 }}>
                      <div className="section-label">CrowdStrike Falcon host</div>
                      <dl className="kv">{items.filter(([, v]) => v).map(([k, v]) => <Fragment key={k}><dt className="small">{k}</dt><dd className="small">{v}</dd></Fragment>)}</dl>
                      {!a.edrInstalled && <div className="muted small">A stale or limited sensor gets no EDR discount.</div>}
                    </div>
                  );
                })()}
                <div className="muted small">
                  {a.edrInstalled
                    ? <>A vulnerability whose affected assets all run EDR gets a {Math.round(risk.controlDiscount * 100)}% control discount in its risk score.</>
                    : <>Without EDR this device gives no control discount, so every vulnerability on it keeps its full risk. Deploy an agent to lower it by {Math.round(risk.controlDiscount * 100)}%.</>}
                </div>
              </section>
            ) : (
              <section className="as-sect">
                <div className="as-sect-head"><Icon name="key" size={16} /><span className="strong grow">Access controls</span></div>
                <div className="as-ctrl-grid">
                  <Control label="MFA" ok={!!a.mfa || !!a.nhi} value={a.nhi ? "Not applicable" : a.mfa ? "Enabled" : "Disabled"} />
                  <Control label="Privileged" ok={!a.privileged} warn={!!a.privileged && !!a.mfa} value={a.privileged ? "Privileged" : "Standard"} />
                  <Control label="Managed" ok={a.managed === "Managed"} value={a.managed} />
                </div>
              </section>
            )}

            {isDev && <InventorySection a={a} />}

            <div>
              <div className="section-label" style={{ marginBottom: 8 }}>Properties</div>
              <dl className="kv">
                {props.filter(([, v]) => v !== undefined && v !== "" && v !== null).map(([k, v]) => (<Fragment key={k}><dt className="mono small">{k}</dt><dd>{v}</dd></Fragment>))}
              </dl>
            </div>
          </>
        )}

        {tab === "owned" && (
          <div className="col" style={{ gap: 0 }}>
            {owned.map((d) => (
              <div key={d.id} className="list-row" onClick={() => onOpenAsset(d.id)}>
                <ClassIcon cls="UnifiedDevice" /><span className="grow strong ellipsis" style={{ fontWeight: 500 }}>{d.displayName}</span>
                <span className="muted small">{String(d.nodeType ?? d.osVersion ?? "")}</span><span className="mono small">{String(d.openVulnCount ?? 0)} open</span>
              </div>
            ))}
          </div>
        )}

        {tab === "rel" && (
          <>
            {isDev && (
              <section className="as-sect">
                <div className="as-sect-head"><Icon name="key" size={16} /><span className="strong grow">Identity & duplicates</span>
                  <button className="icon-btn sm" title="Copy identity key" aria-label="Copy identity key" onClick={async () => toast((await copyText(a.identityKey ?? a.id)) ? "Identity key copied" : "Clipboard is blocked here")}><Icon name="copy" size={14} /></button>
                </div>
                <div className="as-idkey">
                  <div className="faint xs">Identity key (line of business + device ID)</div>
                  <div className="mono small strong as-wrap">{a.identityKey ?? `${a.lob}:${a.deviceId ?? a.id}`}</div>
                </div>
                <div className="muted small">
                  Assets are unified only when the line of business and a stable device ID (agent ID, serial or cloud instance ID) match. The IP address is never used, because lines of business reuse private ranges and VMs can answer on their KVM host's management IP.
                </div>
                {sameIp.length ? (
                  <div className="col" style={{ gap: 6 }}>
                    <div className="small"><b>{sameIp.length}</b> other asset{sameIp.length === 1 ? "" : "s"} report <span className="mono">{a.ip}</span>:</div>
                    {sameIp.map((o) => {
                      const why = sharedIpReason(rec!, o, nameOf);
                      return (
                        <div key={o.id} className="as-relrow" onClick={() => onOpenAsset(o.id)}>
                          <ClassIcon cls={o._class} />
                          <div className="grow" style={{ minWidth: 0 }}>
                            <div className="row" style={{ gap: 6, minWidth: 0 }}><span className="strong ellipsis" title={o.displayName}>{o.displayName}</span><span className="badge outline as-nowrap">Shared IP, not merged</span></div>
                            <div className="muted small as-wrap"><b style={{ fontWeight: 600 }}>{why.label}.</b> {why.detail}.</div>
                          </div>
                          <span className="row small as-nowrap" style={{ gap: 6 }}><span className="as-lob-dot" style={{ ["--lob" as string]: lobColor(o.lob) }} /><span className="ellipsis" style={{ maxWidth: 120 }}>{String(o.lob)}</span></span>
                          <span className="as-nowrap small"><HostType value={o.hostType as string | undefined} /></span>
                        </div>
                      );
                    })}
                  </div>
                ) : <div className="small faint">{a.ip ? <>No other asset reports <span className="mono">{a.ip}</span>.</> : "This device reports no IP address."}</div>}
              </section>
            )}

            {isDev && (
              <section className="as-sect">
                <div className="as-sect-head"><Icon name="server" size={16} /><span className="strong grow">Hypervisor</span><HostType value={a.hostType} /></div>
                {host ? (
                  <>
                    <div className="small muted">This virtual machine runs on a KVM host{host.ip === a.ip ? " and shares its management IP" : ""}.</div>
                    <RelRow r={host} sub={`KVM host · ${String(host.ip ?? "no IP")}`} onOpen={onOpenAsset} />
                  </>
                ) : a.hostType === "KVM host" ? (
                  vms.length ? (
                    <>
                      <div className="small muted">{vms.length} virtual machine{vms.length === 1 ? " runs" : "s run"} on this host{vms.some((v) => v.ip === a.ip) ? `; ${vms.filter((v) => v.ip === a.ip).length} answer on its management IP` : ""}.</div>
                      <div className="col" style={{ gap: 6 }}>{vms.map((v) => <RelRow key={v.id} r={v} sub={`VM · ${String(v.ip ?? "")}${v.ip === a.ip ? " (host IP)" : ""}`} onOpen={onOpenAsset} />)}</div>
                    </>
                  ) : <div className="small faint">No virtual machines are reported on this KVM host.</div>
                ) : a.hostType === "Virtual machine" ? (
                  <div className="small faint">The hypervisor for this VM is not in the inventory.</div>
                ) : <div className="small faint">{a.hostType ? `${a.hostType}: not part of a KVM host.` : "Host type not reported."}</div>}
              </section>
            )}

            {graph.nodes.length > 1 ? (
              <div>
                <div className="section-label" style={{ marginBottom: 8 }}>Graph</div>
                <div className="card flat" style={{ overflow: "hidden" }}>
                  <RelationshipGraph nodes={graph.nodes} edges={graph.edges} height={380} focusId={a.id}
                    onNodeClick={(n) => { if (n.cls === "UnifiedVulnerability") setVulnId(n.id); else if (n.cls === "LineOfBusiness") { onClose(); nav(`/lobs/${n.id}`); } else if (n.id !== a.id) onOpenAsset(n.id); }} />
                </div>
              </div>
            ) : !isDev && <EmptyState icon="graph" title="No relationships yet" body="This identity owns no devices and has no other recorded relationships." />}
          </>
        )}

        {tab === "findings" && (
          findings.length ? [...bySource.entries()].map(([src, list]) => (
            <div key={src} className="card flat">
              <div className="card-head"><BrandIcon name={src} size={20} /><div className="grow"><h3>{src}</h3><div className="sub">{list.length} finding{list.length === 1 ? "" : "s"} · {list.filter((f) => f.state === "open").length} open</div></div></div>
              <div className="card-body" style={{ paddingTop: 8 }}>
                {list.map((f) => {
                  const v = g.scored.find((x) => x.id === f.vulnId);
                  return (
                    <div key={f.id} className="list-row" onClick={() => setVulnId(f.vulnId)}>
                      <span className="mono small" style={{ width: 70, flex: "none" }}>#{f.pluginId}</span>
                      <span className="grow ellipsis" title={`${v?.cve} · ${v?.title}`}>{v?.cve} · {v?.title}</span>
                      {f.port && <span className="tag mono">:{f.port}</span>}
                      <span className="muted small as-nowrap">{ago(f.detectedAt)}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )) : <EmptyState icon="search" title="No raw findings" body="No scanner has reported a finding on this asset yet." />
        )}
      </Drawer>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <SendEmailModal open={emailOpen} onClose={() => setEmailOpen(false)} context={{ kind: "asset", id: a.id }} defaultTo={[...new Set([a.owner, ous.find((o) => o.id === a.ou)?.ownerEmail].filter((x): x is string => !!x && x.includes("@")))]} />
    </>
  );
}

function RelRow({ r, sub, onOpen }: { r: Rec; sub: string; onOpen: (id: string) => void }) {
  return (
    <div className="as-relrow" onClick={() => onOpen(r.id)}>
      <ClassIcon cls={r._class} />
      <div className="grow" style={{ minWidth: 0 }}><div className="strong ellipsis" title={r.displayName}>{r.displayName}</div><div className="muted small mono ellipsis">{sub}</div></div>
      <span className="small as-nowrap">{String(r.nodeType ?? "")}</span>
      <span className="as-nowrap"><EdrPill installed={r.edrInstalled as boolean | undefined} product={r.edrProduct as string | undefined} /></span>
      <span className="mono small as-nowrap">{String(r.openVulnCount ?? 0)} open</span>
      <Icon name="chevronRight" size={14} />
    </div>
  );
}

function Control({ label, value, ok, warn, hint }: { label: string; value: ReactNode; ok: boolean; warn?: boolean; hint?: string }) {
  const tone = ok ? "var(--low)" : warn ? "var(--high)" : "var(--crit)";
  return (
    <div className="as-ctrl">
      <span className="as-ctrl-ico" style={{ color: tone }}><Icon name={ok ? "checkCircle" : "alert"} size={15} /></span>
      <div style={{ minWidth: 0 }}>
        <div className="faint xs">{label}</div>
        <div className="small strong ellipsis" title={typeof value === "string" ? value : undefined}>{value}</div>
        {hint && <div className="faint xs">{hint}</div>}
      </div>
    </div>
  );
}

function Mini({ label, value, tone, mono, onClick }: { label: string; value: ReactNode; tone?: string; mono?: boolean; onClick?: () => void }) {
  return (
    <div className={cx("as-mini", onClick && "as-mini-btn")} onClick={onClick} role={onClick ? "button" : undefined}>
      <div className={mono ? "mono" : "num"} style={{ fontSize: 20, fontWeight: 650, color: tone }}>{value}</div>
      <div className="muted small ellipsis">{label}</div>
    </div>
  );
}

/**
 * What the inventory file said about this asset: the 7 template fields, then every other column of
 * the file under its own header, then which upload it came from. In live mode the asset is read
 * again from the backend, because the asset list loads without the extra columns.
 */
function InventorySection({ a }: { a: Asset }) {
  const [host, setHost] = useState<liveApi.LiveHost | null>(null);
  const [state, setState] = useState<"idle" | "loading" | "error">("idle");
  useEffect(() => {
    if (!isLive()) return;
    let off = false;
    setState("loading");
    liveApi.hosts.liveDetail(a.id).then((h) => { if (!off) { setHost(h); setState("idle"); } }).catch(() => { if (!off) setState("error"); });
    return () => { off = true; };
  }, [a.id]);
  const attrs = host?.inventory_attributes ?? a.inventoryAttributes ?? {};
  const source = host?.inventory_source ? { filename: host.inventory_source.filename, uploadedAt: host.inventory_source.uploaded_at } : a.inventorySource;
  const inInventory = host?.in_inventory ?? a.inInventory;
  const eol = host?.end_of_life ?? a.endOfLife;
  const nodeName = (host?.custom_fields?.node_name as string | undefined) ?? a.nodeName;
  const template: [string, ReactNode][] = [
    ["IP", (host?.host_ip ?? a.ip) ? <span className="mono">{host?.host_ip ?? a.ip}</span> : undefined],
    ["Domain name", host?.host_fqdn ?? a.domainName],
    ["Node type", host?.node_type ?? a.nodeType],
    ["Node name", nodeName],
    ["OEM", host?.oem ?? a.oem],
    ["MSP", host?.support_org ?? a.supportOrg],
    ["OS / software version", host?.software_version ?? a.osVersion],
  ];
  const extra = Object.entries(attrs);
  if (!isLive() && !extra.length && !source) return null;
  const blank = <span className="faint">Not given</span>;
  return (
    <section className="as-sect" aria-label="Inventory">
      <div className="as-sect-head">
        <Icon name="file" size={16} /><span className="strong grow">Inventory</span>
        {eol && <span className="badge tone-high" title="A scanner reports software on this asset past its security end of life">End of life</span>}
        {inInventory === false && <span className="badge tone-med">Not in inventory</span>}
        {inInventory === true && <span className="badge outline">In inventory</span>}
      </div>
      {state === "loading" && !host && <div className="muted small">Reading the inventory record…</div>}
      {state === "error" && <div className="muted small">The inventory record could not be read just now.</div>}
      <dl className="kv">
        {template.map(([k, v]) => (<Fragment key={k}><dt className="small">{k}</dt><dd>{v === undefined || v === null || v === "" ? blank : v}</dd></Fragment>))}
      </dl>
      {extra.length > 0 && (
        <>
          <div className="section-label" style={{ margin: "10px 0 6px" }}>Other columns of the file ({extra.length})</div>
          <dl className="kv">
            {extra.map(([k, v]) => (<Fragment key={k}><dt className="small" title={k}>{k}</dt><dd style={{ overflowWrap: "anywhere" }}>{v === "" ? blank : String(v)}</dd></Fragment>))}
          </dl>
        </>
      )}
      <div className="muted small">
        {source ? <>From <span className="strong">{source.filename}</span>{source.uploadedAt ? <>, uploaded {fmtDate(source.uploadedAt)} ({ago(source.uploadedAt)})</> : null}.</>
          : inInventory === false ? "No inventory upload lists this asset; a scan found it." : "No inventory upload is linked to this asset."}
      </div>
    </section>
  );
}
