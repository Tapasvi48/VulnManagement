import { useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } from "recharts";
import { Card, Kpi, DataTable, Badge, Tag, EmptyState, type Column } from "../../ui/kit";
import { ScoreBar, SourceList, TT, VendorName } from "./common";
import { BrandIcon, hasBrand } from "../../ui/brands";
import { Icon } from "../../ui/icons";
import { assetsSlice, ago, type Asset } from "../../data/core";
import { frameworksSlice, reqStatus, useQueryCtx, lastRotated, NHI_TYPE_COLORS, AI_PLATFORMS } from "../../data/platform";

const PRIORITY = [
  { key: "P1", label: "P1 · Critical", color: "var(--crit)" },
  { key: "P2", label: "P2 · High", color: "var(--high)" },
  { key: "P3", label: "P3 · Medium", color: "var(--med)" },
  { key: "none", label: "Unprioritized", color: "var(--ink-4)" },
];
const qs = (o: Record<string, string>) => new URLSearchParams(o).toString();
/** Identities filter for every AI platform that has at least one NHI (repeated aiPlatform keys are OR-ed). */
const allAi = (names: string[]) => { const u = new URLSearchParams({ nhi: "1" }); names.forEach((n) => u.append("aiPlatform", n)); return u.toString(); };

/** Identity & AI tab of the Attack surface page (the former AI ASM dashboard). */
export function AiIdentityTab() {
  const assets = assetsSlice.use();
  const fws = frameworksSlice.use();
  const ctx = useQueryCtx();
  const nav = useNavigate();

  const d = useMemo(() => {
    const nhis = assets.filter((a) => a.class === "UnifiedIdentity" && a.nhi);
    const ai = nhis.filter((a) => a.aiPlatform);
    const reaching = nhis.filter((a) => a.privileged && a.nhiType !== "bot");
    const lobs = new Set(reaching.map((a) => a.lob));
    const reachable = assets.filter((a) => a.class === "UnifiedDevice" && lobs.has(a.lob) && a.environment === "prod");
    const failing: { fw: string; fwId: string; code: string; title: string; priority?: string }[] = [];
    const fwRisk: { id: string; name: string; failing: number }[] = [];
    fws.forEach((f) => {
      let n = 0;
      f.requirements.forEach((r) => {
        if (!r.ai) return;
        if (reqStatus(r, ctx).status === "fail") { n++; failing.push({ fw: f.short, fwId: f.id, code: r.code, title: r.title, priority: r.priority }); }
      });
      if (n) fwRisk.push({ id: f.id, name: f.name, failing: n });
    });
    fwRisk.sort((a, b) => b.failing - a.failing);
    const types = new Map<string, number>();
    nhis.forEach((a) => types.set(a.nhiType ?? "other", (types.get(a.nhiType ?? "other") ?? 0) + 1));
    const typeRows = [...types.entries()].sort((a, b) => b[1] - a[1]).map(([name, value]) => ({ name, value, pct: Math.round((value / Math.max(1, nhis.length)) * 100) }));
    const platforms = AI_PLATFORMS.map((p) => ({ name: p, count: ai.filter((a) => a.aiPlatform === p).length })).filter((p) => p.count > 0).sort((a, b) => b.count - a.count);
    const risky = ai.map((a) => {
      const rotatedDays = Math.round((Date.now() - new Date(lastRotated(a)).getTime()) / 86400000);
      // Exposure out of 100: privilege 35, internet 20, credential age 15, unprotected 10, unmanaged 10, criticality 10.
      const score = Math.min(100, (a.privileged ? 35 : 0) + (a.public ? 20 : 0) + Math.min(15, Math.floor(rotatedDays / 24)) + (a.protected === "Unprotected" ? 10 : 0) + (a.managed === "Unmanaged" ? 10 : 0) + a.criticality * 2);
      return { a, rotatedDays, score };
    }).sort((x, y) => y.score - x.score);
    const humans = assets.filter((a) => a.class === "UnifiedIdentity" && !a.nhi);
    const noMfa = humans.filter((a) => a.mfa === false);
    const staleNhi = nhis.filter((a) => a.privileged && Date.now() - new Date(lastRotated(a)).getTime() > 90 * 86400000);
    return { nhis, ai, reaching, reachable, failing, fwRisk, typeRows, platforms, risky, humans, noMfa, staleNhi };
  }, [assets, fws, ctx]);

  const byPriority = PRIORITY.map((p) => ({ ...p, n: d.failing.filter((f) => (f.priority ?? "none") === p.key).length }));
  const totalFailing = Math.max(1, d.failing.length);
  const maxPlat = Math.max(1, ...d.platforms.map((p) => p.count));
  const BLOCKS = 16;

  const cols: Column<(typeof d.risky)[number]>[] = [
    { key: "name", header: "Identity", sort: (r) => r.a.displayName, render: (r) => <span className="row" style={{ gap: 8, minWidth: 0 }}><Icon name="bot" size={15} style={{ color: "var(--ink-3)", flex: "none" }} /><span className="strong ellipsis" style={{ maxWidth: 260 }} title={r.a.displayName}>{r.a.displayName}</span></span> },
    { key: "type", header: "Type", sort: (r) => r.a.nhiType ?? "", render: (r) => <Tag style={{ borderColor: NHI_TYPE_COLORS[r.a.nhiType ?? "other"] }}>{r.a.nhiType}</Tag> },
    { key: "plat", header: "AI platform", sort: (r) => r.a.aiPlatform ?? "", render: (r) => (r.a.aiPlatform ? <VendorName name={r.a.aiPlatform} size={15} /> : <span className="faint">—</span>) },
    { key: "flags", header: "Risk factors", render: (r) => (
      <span className="row wrap" style={{ gap: 4 }}>
        {r.a.privileged && <Badge tone="crit">Privileged</Badge>}
        {r.a.public && <Badge tone="high">Internet</Badge>}
        {r.a.managed === "Unmanaged" && <Badge tone="med">Unmanaged</Badge>}
        {r.a.protected === "Unprotected" && <Badge tone="neutral">Unprotected</Badge>}
      </span>
    ) },
    { key: "rot", header: "Last rotated", sort: (r) => r.rotatedDays, render: (r) => <span style={{ color: r.rotatedDays > 90 ? "var(--crit)" : "var(--ink-3)" }}>{ago(lastRotated(r.a))}</span> },
    { key: "src", header: "Source", render: (r) => <SourceList sources={r.a.sources as string[]} maxWidth={200} /> },
    { key: "score", header: "Exposure (0–100)", align: "right", sort: (r) => r.score, render: (r) => <ScoreBar value={r.score} /> },
  ];

  return (
    <>
      <div className="row wrap" style={{ gap: 10 }}>
        <div className="grow muted small" style={{ minWidth: 240 }}>Non-human identities (service accounts, bots, OAuth apps, roles and secrets) and the AI platforms that use them, with the controls that govern them.</div>
        <button className="btn" onClick={() => nav(`/assets/identities?${qs({ nhi: "0", mfa: "0" })}`)}><Icon name="user" size={16} /> {d.noMfa.length} humans without MFA</button>
        <button className="btn" onClick={() => nav("/compliance/ai-asm-nhi")}><Icon name="file" size={16} /> NHI governance framework</button>
      </div>

      <div className="pf-kpi-row">
        <Kpi value={d.nhis.length.toLocaleString()} label="Total NHIs" icon="bot" tone="accent" onClick={() => nav(`/assets/identities?${qs({ nhi: "1" })}`)} />
        <Kpi value={d.ai.length} label="AI NHIs" icon="sparkle" tone="low" onClick={() => nav(`/assets/identities?${allAi(d.platforms.map((p) => p.name))}`)} />
        <Kpi value={`${d.fwRisk.length} impacted`} label="Frameworks" icon="file" tone="high" onClick={() => nav("/compliance")} />
        <Kpi value={`${d.failing.length} failing`} label="Controls" icon="triangle" tone="crit" onClick={() => nav("/compliance/ai-asm-nhi")} />
        <Kpi value={`${d.reaching.length} NHIs`} label="Reaching data" icon="database" tone="info" onClick={() => nav(`/assets/identities?${qs({ nhi: "1", privileged: "1" })}`)} />
        <Kpi value={d.reachable.length} label="Reachable prod assets" icon="archive" tone="low" meta={`${d.staleNhi.length} privileged NHIs not rotated in 90 days`} onClick={() => nav("/assets/devices?environment=prod")} />
      </div>

      <div className="pf-split">
        <div className="col" style={{ gap: 16 }}>
          <Card title="Frameworks at risk" sub="Frameworks with at least one failing control on an AI identity" actions={<button className="btn sm ghost" onClick={() => nav("/compliance")}>View all <Icon name="arrowRight" size={14} /></button>}>
            {d.fwRisk.length === 0 && <EmptyState icon="shieldCheck" title="No framework is at risk" body="Every AI identity control passes right now." />}
            {d.fwRisk.map((f) => (
              <div key={f.id} className="pf-linkrow" onClick={() => nav(`/compliance/${f.id}`)} role="link" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && nav(`/compliance/${f.id}`)}>
                <Icon name="alert" size={17} style={{ color: "var(--crit)" }} />
                <span className="grow ellipsis">{f.name}</span>
                <span className="xs muted">{f.failing} failing</span>
                <Icon name="chevronRight" size={16} className="chev" />
              </div>
            ))}
          </Card>

          <Card title="AI platforms" sub="Non-human identities by the AI platform they belong to" actions={<button className="btn sm ghost" onClick={() => nav(`/assets/identities?${allAi(d.platforms.map((p) => p.name))}`)}>View all <Icon name="arrowRight" size={14} /></button>}>
            <div className="grid g3" style={{ gap: "6px 24px" }}>
              {d.platforms.map((p) => {
                const filled = Math.max(1, Math.round((p.count / maxPlat) * BLOCKS));
                return (
                  <div key={p.name} className="pf-platform" onClick={() => nav(`/assets/identities?${qs({ nhi: "1", aiPlatform: p.name })}`)} role="link" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && nav(`/assets/identities?${qs({ nhi: "1", aiPlatform: p.name })}`)}>
                    <div className="row" style={{ gap: 8 }}>
                      {hasBrand(p.name) ? <span className="pf-pmark brand"><BrandIcon name={p.name} size={18} title={p.name} /></span> : <span className="pf-pmark">{p.name.split(/\s+/).map((w) => w[0]).join("").slice(0, 2)}</span>}
                      <span className="grow strong small ellipsis">{p.name}</span>
                      <span className="num small muted">{p.count}</span>
                    </div>
                    <div className="pf-blocks" aria-label={`${p.count} identities`}>{Array.from({ length: BLOCKS }, (_, i) => <i key={i} className={i < filled ? "on" : ""} />)}</div>
                  </div>
                );
              })}
            </div>
            {!d.platforms.length && <EmptyState icon="bot" title="No AI platforms found" />}
          </Card>
        </div>

        <div className="col" style={{ gap: 16 }}>
          <Card title="Failing controls" sub="All failing controls on AI identities, grouped by priority">
            <div className="pf-stack" role="img" aria-label="Failing controls by priority">
              {byPriority.filter((p) => p.n).map((p) => <div key={p.key} title={`${p.label}: ${p.n}`} style={{ width: `${(p.n / totalFailing) * 100}%`, background: p.color }} />)}
            </div>
            <div className="pf-legend">
              {byPriority.map((p) => <span key={p.key}><span className="sw" style={{ background: p.color }} />{p.label} <span className="muted">({p.n} · {Math.round((p.n / totalFailing) * 100)}%)</span></span>)}
            </div>
            {d.failing.length > 0 && (
              <div className="col" style={{ gap: 0, marginTop: 12 }}>
                {d.failing.slice(0, 5).map((f, i) => (
                  <div key={i} className="pf-linkrow small" onClick={() => nav(`/compliance/${f.fwId}`)} style={{ padding: "8px 4px" }}>
                    <span className="status-dot" style={{ background: PRIORITY.find((p) => p.key === (f.priority ?? "none"))!.color }} />
                    <span className="mono xs muted" style={{ minWidth: 72 }}>{f.code}</span>
                    <span className="grow ellipsis" style={{ fontWeight: 400 }}>{f.title}</span>
                    <span className="xs faint">{f.fw}</span>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card title="NHI types">
            <div className="row" style={{ gap: 20, alignItems: "center", flexWrap: "wrap" }}>
              <div className="pf-donut-wrap">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={d.typeRows} dataKey="value" nameKey="name" innerRadius={72} outerRadius={118} startAngle={90} endAngle={-270} stroke="var(--surface)" strokeWidth={2} isAnimationActive={false}
                      onClick={(e: { name?: string }) => e?.name && nav(`/assets/identities?${qs({ nhi: "1", nhiType: e.name })}`)} style={{ cursor: "pointer" }}>
                      {d.typeRows.map((t) => <Cell key={t.name} fill={NHI_TYPE_COLORS[t.name] ?? "#9a9aa2"} />)}
                    </Pie>
                    <Tooltip {...TT} formatter={(v: number, n: string) => [`${v} identities`, n]} />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pf-donut-center"><div><b className="num">{d.typeRows.length}</b><span className="muted small">Groups</span></div></div>
              </div>
              <div className="row wrap grow" style={{ gap: 8, alignContent: "flex-start", minWidth: 200 }}>
                {d.typeRows.map((t) => (
                  <button key={t.name} className="pf-pill" style={{ borderColor: NHI_TYPE_COLORS[t.name] ?? "var(--line-2)" }} onClick={() => nav(`/assets/identities?${qs({ nhi: "1", nhiType: t.name })}`)}>
                    {t.name} <span className="pct">{t.pct}%</span>
                  </button>
                ))}
              </div>
            </div>
          </Card>
        </div>
      </div>

      <Card title="Most exposed AI identities" sub="Ranked by privilege, internet exposure, management state and credential age" actions={<span className="muted small">{d.ai.length} AI identities</span>}>
        <DataTable rows={d.risky} columns={cols} rowKey={(r) => r.a.id} pageSize={8} initialSort={{ key: "score", dir: "desc" }} onRowClick={(r: { a: Asset }) => nav(`/assets?id=${r.a.id}`)} dense
          empty={<EmptyState icon="bot" title="No AI identities" body="Connect an identity or cloud integration to discover AI service accounts." />} />
      </Card>
    </>
  );
}
