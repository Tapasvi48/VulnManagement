/** OWNER: vulnerabilities area. Vulnerability detail drawer (why prioritized, assets, fix). */
import { useEffect, useMemo, useState } from "react";
import { ensureDetail } from "../live/sync";
import { casesSlice, findingsSlice, useAssetMap, useScoredVulns, ago, riskPct, CASE_STATUS_LABEL } from "../data/core";
import { Icon } from "../ui/icons";
import { Drawer, CvssPill, SeverityBadge, Badge, Tag, navigateTo, cx } from "../ui/kit";
import { AssetDrawer } from "./AssetDrawer";
import { BrandIcon, hasBrand } from "../ui/brands";
import { Person, ScoreBreakdown, SourceTag, StatusBadge, VulnActions, VulnIcon, fmtPct } from "../pages/vulns/shared";

export interface VulnDrawerProps { vulnId: string | null; onClose: () => void }

export function VulnDrawer({ vulnId, onClose }: VulnDrawerProps) {
  const scored = useScoredVulns();
  const v = vulnId ? scored.find((x) => x.id === vulnId) : undefined;
  if (!vulnId || !v) return null;
  return <VulnDrawerBody key={v.id} vulnId={v.id} onClose={onClose} />;
}

function VulnDrawerBody({ vulnId, onClose }: { vulnId: string; onClose: () => void }) {
  const scored = useScoredVulns();
  const v = scored.find((x) => x.id === vulnId)!;
  const findings = findingsSlice.use();
  const cases = casesSlice.use();
  const assetMap = useAssetMap();
  const [assetId, setAssetId] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);
  useEffect(() => { void ensureDetail(vulnId); }, [vulnId]);
  const kase = v.caseId ? cases.find((c) => c.id === v.caseId) : undefined;
  const assets = useMemo(() => {
    const fs = findings.filter((f) => f.vulnId === v.id);
    return v.assetIds.map((id) => ({ a: assetMap.get(id), sources: [...new Set(fs.filter((f) => f.assetId === id).map((f) => f.source))] }))
      .filter((x) => x.a)
      .sort((x, y) => (y.a!.criticality - x.a!.criticality) || Number(y.a!.public) - Number(x.a!.public));
  }, [findings, v.id, v.assetIds, assetMap]);
  const shown = showAll ? assets : assets.slice(0, 6);
  const openFull = () => { onClose(); navigateTo(`/vulnerabilities/${v.id}`); };

  return (
    <>
      <Drawer open onClose={onClose} wide
        title={<span className="row" style={{ gap: 8, alignItems: "flex-start", minWidth: 0 }}><VulnIcon v={v} /><span style={{ overflowWrap: "anywhere" }}>{v.title}</span></span>}
        sub={<span className="row wrap" style={{ gap: 6 }}>
          <span className="mono">{v.cve}</span>
          <SeverityBadge severity={v.severity} />
          <CvssPill score={v.cvss} />
          {v.kev && <Badge tone="pink">KEV</Badge>}
          <Badge tone="neutral">EPSS {fmtPct(v.epss)}</Badge>
          <StatusBadge v={v} />
        </span>}
        actions={<button className="btn sm" onClick={openFull}><Icon name="external" size={14} />Open full page</button>}>
        <div className="row wrap" style={{ gap: 6 }}>
          <VulnActions v={v} size="sm" onNavigate={onClose} />
        </div>

        <div className="vx-dsum">
          <div><div className="faint xs">Risk score</div><div className={cx("mono vx-risk-mid", v.score.prioritized && "hot")} title={v.score.prioritized ? "Prioritized" : "Below the prioritization threshold"}>{riskPct(v.score.risk)}<span className="of">/100</span></div></div>
          <div><div className="faint xs">Assets</div><div className="vx-risk-mid">{v.assetIds.length}</div></div>
          <div><div className="faint xs">Findings</div><div className="vx-risk-mid">{v.findingsCount}</div></div>
          <div><div className="faint xs">First seen</div><div className="strong" style={{ marginTop: 6 }}>{ago(v.firstSeen)}</div></div>
          <div><div className="faint xs">Assignee</div><div style={{ marginTop: 6 }}><Person email={v.assignee} /></div></div>
        </div>

        <section className="col" style={{ gap: 8 }}>
          <div className="section-label row" style={{ gap: 6 }}><Icon name="info" size={14} />How this risk is scored</div>
          <ScoreBreakdown v={v} compact />
        </section>

        <section className="col" style={{ gap: 8 }}>
          <div className="section-label">Remediation</div>
          <div className="vx-fix">{v.fix}</div>
          {kase ? (
            <button className="vx-case" style={{ textAlign: "left" }} onClick={() => { onClose(); navigateTo(`/remediation/cases/${kase.id}`); }}>
              <div className="row" style={{ gap: 8 }}><Icon name="folderOpen" size={14} /><span className="strong grow ellipsis">{kase.title}</span><SeverityBadge severity={kase.priority} /></div>
              <div className="small muted">{CASE_STATUS_LABEL[kase.status]} · due {ago(kase.dueDate)}{v.ticketIds.length ? ` · ${v.ticketIds.length} ticket${v.ticketIds.length === 1 ? "" : "s"}` : ""}</div>
            </button>
          ) : <div className="muted small">Not part of a remediation plan.</div>}
        </section>

        <section className="col" style={{ gap: 8 }}>
          <div className="row"><div className="section-label grow">Affected assets ({assets.length})</div></div>
          <div className="vx-dassets">
            {shown.map(({ a, sources }) => (
              <button key={a!.id} className="list-row" style={{ width: "100%", border: 0, borderBottom: "1px solid var(--line)", background: "none", textAlign: "left" }} onClick={() => setAssetId(a!.id)}>
                {a!.oem && hasBrand(a!.oem) ? <BrandIcon name={a!.oem} size={16} /> : <Icon name="server" size={15} style={{ color: "var(--ink-4)" }} />}
                <span className="grow" style={{ minWidth: 0 }}>
                  <span className="ellipsis strong-ish" style={{ display: "block" }} title={[a!.displayName, a!.ip, a!.domainName].filter(Boolean).join(" · ")}>{a!.displayName}{a!.ip && a!.ip !== a!.displayName && <span className="muted mono" style={{ fontWeight: 400, marginLeft: 8 }}>{a!.ip}</span>}</span>
                  <span className="faint xs ellipsis" style={{ display: "block" }} title={`${a!.lob} · ${a!.nodeType ?? a!.kind} · ${a!.oem ?? ""}`}>{a!.lob} · {a!.nodeType ?? a!.kind}{a!.oem ? ` · ${a!.oem}` : ""} · {a!.environment} · criticality {a!.criticality}</span>
                </span>
                {a!.public && <Badge tone="high">Internet</Badge>}
                <span className="row" style={{ gap: 4 }}>{sources.slice(0, 2).map((s) => <SourceTag key={s} source={s} />)}</span>
                <Icon name="chevronRight" size={14} style={{ color: "var(--ink-4)" }} />
              </button>
            ))}
          </div>
          {assets.length > 6 && <button className="link small" style={{ alignSelf: "flex-start" }} onClick={() => setShowAll(!showAll)}>{showAll ? "Show fewer" : `Show all ${assets.length}`}</button>}
        </section>

        <section className="col" style={{ gap: 8 }}>
          <div className="section-label">About</div>
          <p className="muted">{v.description}</p>
          <div className="row wrap" style={{ gap: 6 }}>
            <Tag>{v.cwe}</Tag><Tag className="vx-brandtag"><BrandIcon name={v.vendor} size={14} />{v.vendor}</Tag><Tag>{v.product}</Tag><Tag>{v.exploitMaturity}</Tag>
            {v.tags.map((t) => <Tag key={t}>{t}</Tag>)}
          </div>
        </section>

        <button className="btn" style={{ alignSelf: "flex-start" }} onClick={openFull}>Open full page<Icon name="arrowRight" size={14} /></button>
      </Drawer>
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
    </>
  );
}
