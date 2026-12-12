/** Risk configuration (/configure/risk) — the four-layer scoring model with a live preview. Scores show out of 100. */
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  DEFAULT_RISK, SOFT_KNEE, casesSlice, getScoreContext, lobsSlice, logActivity, ousSlice, riskSlice, scoreVuln, useAssetMap, useScoredVulns,
  vulnsSlice, withRiskDefaults, type Asset, type OrgUnit, type RiskConfig, type RiskFactor, type Vulnerability,
} from "../../data/core";
import { nodeTypeKey, nodeTypesSlice } from "../../data/governance";
import { NOW } from "../../data/rng";
import { completeStep } from "../../shell/onboarding";
import { Icon } from "../../ui/icons";
import { Seg, Select, Slider, Toggle, cx, useToast } from "../../ui/kit";
import { Score100, Section, SettingsFrame, SliderRow } from "./common";

/* standard normal CDF (Abramowitz–Stegun erf approximation) */
function phi(x: number) {
  const t = 1 / (1 + 0.3275911 * Math.abs(x) / Math.SQRT2);
  const y = 1 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-(x * x) / 2);
  return x >= 0 ? (1 + y) / 2 : (1 - y) / 2;
}
const pct = (x: number) => `${Math.round(x * 100)}%`;
const pts = (x: number) => Math.round(x * 100);
const sd = (x: number) => `${x >= 0 ? "+" : "−"}${Math.abs(x).toFixed(1)} SD`;
const mult = (x: number) => `×${x.toFixed(2)}`;
const signed = (n: number) => (n > 0 ? `+${n}` : n < 0 ? `−${Math.abs(n)}` : "±0");
const r2 = (x: number) => Math.round(x * 100) / 100;

/* ------------------------------------------------------------------ worked examples (scored by the real model) */
const DAY = 86_400_000;
function exampleAsset(id: string, p: Partial<Asset>): Asset {
  return {
    id, displayName: id, class: "UnifiedDevice", type: "unified_entity", kind: "server", sources: ["Tenable.io"], encrypted: "Unknown", protected: "Unprotected",
    managed: "Managed", public: false, criticality: 3, lob: "Core Network", ou: "ou-packet-core", region: "dc-frankfurt", environment: "prod", lastSeen: new Date(NOW).toISOString(), tags: [], ...p,
  };
}
function exampleVuln(id: string, p: Partial<Vulnerability>): Vulnerability {
  return {
    id, cve: id, title: id, description: "", vendor: "", product: "", cvss: 9.8, impact: 5.9, epss: 0.5, kev: false, exploitMaturity: "PoC", cwe: "", severity: "Critical",
    sources: ["Tenable.io"], assetIds: [], findingsCount: 1, firstSeen: new Date(NOW - 10 * DAY).toISOString(), lastSeen: new Date(NOW).toISOString(), status: "open",
    solutionStatus: "solution_available", fix: "", ticketIds: [], lob: "Core Network", tags: [], ...p,
  };
}
const EX_ASSETS: Asset[] = [
  ...Array.from({ length: 8 }, (_, i) => exampleAsset(`ex-pgw-${i + 1}`, { displayName: `pgw-0${i + 1}`, nodeType: "PGW", oem: "Nokia", public: i === 0, edrInstalled: false, kind: "network-element" })),
  ...Array.from({ length: 3 }, (_, i) => exampleAsset(`ex-file-${i + 1}`, { displayName: `file-0${i + 1}`, nodeType: "File server", oem: "Dell", lob: "Enterprise IT", region: "us-east-1", edrInstalled: true, protected: "Protected" })),
  exampleAsset("ex-wks-1", { displayName: "wks-14", nodeType: "Workstation", oem: "Lenovo", lob: "Enterprise IT", public: true, environment: "uat", edrInstalled: true, protected: "Protected", kind: "workstation", region: "us-east-1" }),
];
const EX_MAP = new Map(EX_ASSETS.map((a) => [a.id, a]));
const EXAMPLES = [
  { id: "kev", label: "KEV, exposed", text: "CVSS 9.8 (impact 5.9) · EPSS 97% · weaponized and KEV-listed · 8 packet gateways (PGW), one internet-exposed · open 40 days",
    v: exampleVuln("ex-v-kev", { impact: 5.9, epss: 0.97, kev: true, exploitMaturity: "Weaponized", assetIds: EX_ASSETS.slice(0, 8).map((a) => a.id), firstSeen: new Date(NOW - 40 * DAY).toISOString() }) },
  { id: "int", label: "Internal, likely", text: "CVSS 8.1 (impact 5.9) · EPSS 39% · public PoC, not KEV · 3 internal file servers with EDR · open 12 days",
    v: exampleVuln("ex-v-int", { cvss: 8.1, severity: "High", impact: 5.9, epss: 0.39, exploitMaturity: "PoC", lob: "Enterprise IT", assetIds: EX_ASSETS.slice(8, 11).map((a) => a.id), firstSeen: new Date(NOW - 12 * DAY).toISOString() }) },
  { id: "low", label: "Exposed, unlikely", text: "CVSS 5.3 (impact 3.6) · EPSS 2% · no known exploit · one internet-exposed UAT workstation with EDR · open 5 days",
    v: exampleVuln("ex-v-low", { cvss: 5.3, severity: "Medium", impact: 3.6, epss: 0.02, exploitMaturity: "Unproven", lob: "Enterprise IT", assetIds: ["ex-wks-1"], firstSeen: new Date(NOW - 5 * DAY).toISOString() }) },
] as const;

const PLAN_LEVELS = [
  { key: "critical", label: "Critical", color: "var(--crit)", def: DEFAULT_RISK.planThresholds.critical },
  { key: "high", label: "High", color: "var(--high)", def: DEFAULT_RISK.planThresholds.high },
  { key: "medium", label: "Medium", color: "var(--med)", def: DEFAULT_RISK.planThresholds.medium },
] as const;
const NAMESPACES: OrgUnit["type"][] = ["Team", "Integration", "Account", "Business unit"];
const LAYER_OP: Record<RiskFactor["layer"], string> = { threat: "Threat", context: "Context", controls: "Controls", time: "Time" };

export function RiskPage() {
  const saved = riskSlice.use();
  const [draft, setDraft] = useState<RiskConfig>(() => withRiskDefaults(saved));
  const [exId, setExId] = useState<string>("kev");
  const [realId, setRealId] = useState<string>("");
  const toast = useToast();
  const vulns = vulnsSlice.use();
  const assetMap = useAssetMap();
  const cases = casesSlice.use();
  const ous = ousSlice.use();
  const lobs = lobsSlice.use();
  const types = nodeTypesSlice.use();
  const scoredNow = useScoredVulns(); // also re-renders on node type, SLA and exception changes
  const ctx = getScoreContext();

  const dirty = JSON.stringify(draft) !== JSON.stringify(withRiskDefaults(saved));
  const set = <K extends keyof RiskConfig>(k: K, v: RiskConfig[K]) => setDraft((d) => ({ ...d, [k]: v }));
  const pt = draft.planThresholds;
  const ordered = pt.critical >= pt.high && pt.high >= pt.medium;

  /* draft scores for every open vulnerability */
  const open = useMemo(() => vulns.filter((v) => v.status !== "resolved"), [vulns]);
  const draftScores = useMemo(() => open.map((v) => ({ v, s: scoreVuln(v, assetMap, draft, ctx) })), [open, assetMap, draft, ctx]);
  const current = useMemo(() => scoredNow.filter((v) => v.status !== "resolved" && v.score.prioritized).length, [scoredNow]);
  const next = draftScores.filter((x) => x.s.prioritized).length;
  const delta = next - current;
  const hist = useMemo(() => { const b = new Array(20).fill(0); for (const x of draftScores) b[Math.min(19, Math.floor(x.s.risk * 20))]++; return b; }, [draftScores]);
  const histMax = Math.max(1, ...hist);
  const stats = useMemo(() => ({
    edr: draftScores.filter((x) => x.s.edrAll).length, exc: draftScores.filter((x) => x.s.exception).length, sla: draftScores.filter((x) => x.s.slaBreached).length,
    kev: draftScores.filter((x) => x.s.kevFloorApplied).length, capped: draftScores.filter((x) => x.s.contextCapped).length,
    median: (() => { const r = draftScores.map((x) => x.s.risk).sort((a, b) => a - b); return r.length ? r[Math.floor(r.length / 2)] : 0; })(),
  }), [draftScores]);
  const newTypes = useMemo(() => { const known = new Set(types.map((t) => nodeTypeKey(t.name))); const s = new Set<string>(); for (const a of assetMap.values()) if (a.nodeType && !known.has(nodeTypeKey(a.nodeType))) s.add(nodeTypeKey(a.nodeType)); return s.size; }, [types, assetMap]);

  /* worked example */
  const realList = useMemo(() => draftScores.slice().sort((a, b) => b.s.risk - a.s.risk), [draftScores]);
  const realPick = realList.find((x) => x.v.id === realId) ?? realList[0];
  const syn = EXAMPLES.find((e) => e.id === exId);
  const ex = exId === "real" ? realPick && { text: `${realPick.v.cve} · ${realPick.v.title} · ${realPick.v.assetIds.length} affected assets · ${realPick.v.lob}`, s: realPick.s }
    : syn && { text: syn.text, s: scoreVuln(syn.v, EX_MAP, draft, ctx) };

  /* plan priority distribution under draft SD thresholds */
  const planDist = useMemo(() => {
    const list = cases.filter((c) => c.status !== "resolved").map((c) => c.riskReduction);
    if (!list.length) return null;
    const mean = list.reduce((s, x) => s + x, 0) / list.length;
    const dev = Math.sqrt(list.reduce((s, x) => s + (x - mean) ** 2, 0) / list.length) || 1;
    const out = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const x of list) {
      const z = (x - mean) / dev;
      if (z >= pt.critical) out.critical++; else if (z >= pt.high) out.high++; else if (z >= pt.medium) out.medium++; else out.low++;
    }
    return out;
  }, [cases, pt]);
  const share = (k: "critical" | "high" | "medium") => k === "critical" ? `Top ~${pct(1 - phi(pt.critical))} of plans`
    : k === "high" ? `Top ~${pct(1 - phi(pt.high))} of plans` : `Middle ~${pct(Math.max(0, phi(pt.high) - phi(pt.medium)))} of plans`;

  const apply = () => {
    riskSlice.set(draft);
    logActivity(`updated risk configuration: threshold ${pts(draft.threshold)}/100, KEV floor ${draft.kevEnabled ? pts(draft.kevFloor) : "off"}, ${pct(draft.impactWeight)} impact / ${pct(1 - draft.impactWeight)} likelihood`, undefined, "/configure/risk");
    completeStep("risk");
    toast(`Risk configuration applied — ${next} vulnerabilities prioritized`);
  };
  const likelihood = 1 - draft.impactWeight;
  const blastAt = (n: number) => (draft.blastRadius.enabled && n > 1 ? 1 + draft.blastRadius.max * Math.min(1, Math.log(n) / Math.log(Math.max(2, draft.blastRadius.cap))) : 1);
  const disabled = (on: boolean) => ({ opacity: on ? 1 : 0.45, pointerEvents: on ? undefined : "none" as const });

  return (
    <SettingsFrame id="risk" pair title="Risk configuration" sub="Every vulnerability gets a risk score out of 100 from four layers: threat, asset context, compensating controls and time"
      actions={<>
        {dirty && (
          <span className="st-prev-pill" title="Open vulnerabilities prioritized now → with these settings">
            <b>{current}</b><Icon name="arrowRight" size={13} /><b>{next}</b> prioritized
            <span className={delta > 0 ? "st-delta-up" : delta < 0 ? "st-delta-down" : "muted"}>{signed(delta)}</span>
          </span>
        )}
        {dirty && <button className="btn ghost" onClick={() => setDraft(withRiskDefaults(saved))}>Discard</button>}
        <button className="btn ghost lg" onClick={() => { setDraft(withRiskDefaults(DEFAULT_RISK)); toast("Defaults loaded — apply to save", "reset"); }}>
          <Icon name="reset" size={16} /> Reset to defaults
        </button>
        <button className={cx("btn lg", dirty && ordered ? "primary" : "st-btn-off")} disabled={!dirty || !ordered} onClick={apply}>Apply changes</button>
      </>}>

      <Section title="Scoring method" icon="info" sub="Deterministic and explainable: the same inputs always give the same score, and every vulnerability shows the points each factor added or removed.">
        <div className="st-method">
          <div className="st-formula" aria-label="Risk equals threat times context times controls times time">
            <span className="t">Risk</span><span className="op">=</span><span className="t">Threat</span><span className="op">×</span><span className="t">Context</span><span className="op">×</span><span className="t">Controls</span><span className="op">×</span><span className="t">Time</span>
            <span className="faint small" style={{ fontFamily: "var(--font)" }}>shown out of 100</span>
          </div>
          <div className="st-layers">
            <div className="st-layer"><div className="h"><Icon name="bolt" size={15} /> Threat</div><p>How dangerous the flaw is anywhere: CVSS impact blended with EPSS exploitation likelihood, boosted by exploit maturity (weaponized &gt; PoC &gt; unproven). CISA KEV entries never drop below the KEV floor.</p></div>
            <div className="st-layer"><div className="h"><Icon name="server" size={15} /> Context</div><p>How much the affected assets matter. Each asset gets criticality (from its <Link className="link" to="/configure/node-types">node type</Link>) × business weight × internet exposure × environment; the highest one drives the score. More affected assets add a capped blast-radius boost, and a LOB weight can apply. The whole layer is capped.</p></div>
            <div className="st-layer"><div className="h"><Icon name="shieldCheck" size={15} /> Controls</div><p>EDR running on every affected device, and an approved, unexpired risk exception, each take a discount.</p></div>
            <div className="st-layer"><div className="h"><Icon name="clock" size={15} /> Time</div><p>A vulnerability still open past its severity's <Link className="link" to="/configure/sla">SLA</Link> gets a small boost, so old debt rises instead of hiding.</p></div>
          </div>
          <div className="faint small">{draft.softCeiling ? `Scores above ${pts(SOFT_KNEE)} are compressed so they approach 100 without piling up at 100 — the worst stay ranked.` : "Scores are capped at 100."} Prioritized means a score at or above the threshold ({pts(draft.threshold)}).</div>
        </div>
      </Section>

      <Section title="How risk is scored" icon="list" right={<Seg size="sm" value={exId} onChange={setExId} options={[...EXAMPLES.map((e) => ({ value: e.id, label: e.label })), { value: "real", label: "Real vulnerability" }]} />}>
        {exId === "real" && (
          <Select value={realPick?.v.id ?? ""} onChange={setRealId} style={{ maxWidth: 620 }}
            options={realList.slice(0, 60).map((x) => ({ value: x.v.id, label: `${pts(x.s.risk)} · ${x.v.cve} · ${x.v.title}`.slice(0, 110) }))} />
        )}
        {ex ? (
          <div className="st-explain" aria-live="polite">
            <div className="ex-title">Example: {ex.text}</div>
            {ex.s.factors.map((f, i) => (
              <div key={f.key} className={cx("ex-row", f.effect === 0 && "ex-zero")}>
                <span className="ex-op">{i === 0 || ex.s.factors[i - 1].layer !== f.layer ? LAYER_OP[f.layer] : ""}</span>
                <span className="ex-name">{f.label}</span>
                <span className={cx("ex-val", f.effect > 0 ? "up" : f.effect < 0 ? "down" : "")}>{i === 0 ? f.effect : signed(f.effect)}</span>
                <span className="ex-note" title={f.value}>{f.value}</span>
              </div>
            ))}
            <div className="ex-row ex-total"><span className="ex-op">=</span><span className="ex-name">Risk score</span><span className="ex-val">{pts(ex.s.risk)}</span>
              <span className="ex-note" style={{ color: ex.s.prioritized ? "var(--crit)" : "var(--ink-3)" }}>
                out of 100 · {ex.s.prioritized ? `at or above the threshold of ${pts(draft.threshold)} — prioritized` : `below the threshold of ${pts(draft.threshold)} — not prioritized`}
              </span></div>
          </div>
        ) : <div className="muted">No open vulnerabilities to explain.</div>}
      </Section>

      <Section title="Threat — how dangerous is the vulnerability?" sub="Balance technical impact (CVSS impact subscore) against exploitation likelihood (EPSS, updated daily)">
        <div className="row"><span className="strong" style={{ fontSize: 15 }}>Technical impact {pct(draft.impactWeight)}</span><span className="spacer" /><span className="strong" style={{ fontSize: 15 }}>Exploitation likelihood {pct(likelihood)}</span></div>
        <Slider label="Impact versus likelihood balance" min={0} max={1} step={0.05} value={likelihood} onChange={(v) => set("impactWeight", r2(1 - v))} />
        <div className="st-ends"><span>All impact</span><span>All likelihood</span></div>
        <div className="col" style={{ gap: 10, marginTop: 8 }}>
          <div><div className="strong" style={{ fontSize: 15 }}>Exploit maturity</div><div className="st-sub" style={{ fontSize: 14 }}>Boosts (or trims) the threat by how far exploitation has come. Weaponized should be above PoC, PoC above unproven.</div></div>
          <div className="st-mult-grid st-g3">
            {([["Weaponized", "Working exploit in the wild or in kits", -0.1, 0.4], ["PoC", "Public proof of concept", -0.1, 0.3], ["Unproven", "No known exploit code", -0.3, 0.1]] as const).map(([k, d, min, max]) => (
              <div key={k} className="st-mini">
                <div className="row" style={{ gap: 6 }}><span className="strong grow">{k}</span><span className="v">{draft.maturityBoost[k] >= 0 ? "+" : "−"}{pct(Math.abs(draft.maturityBoost[k]))}</span></div>
                <div className="faint xs">{d}</div>
                <Slider label={`${k} threat boost`} min={min} max={max} step={0.01} value={draft.maturityBoost[k]} onChange={(v) => set("maturityBoost", { ...draft.maturityBoost, [k]: r2(v) })} />
              </div>
            ))}
          </div>
          {!(draft.maturityBoost.Weaponized >= draft.maturityBoost.PoC && draft.maturityBoost.PoC >= draft.maturityBoost.Unproven) && <div className="st-bad small"><Icon name="alert" size={14} /> Weaponized is usually set at or above PoC, and PoC at or above unproven.</div>}
        </div>
      </Section>

      <Section title="KEV handling">
        <div className="row" style={{ alignItems: "flex-start", gap: 24 }}>
          <div className="grow"><div className="strong" style={{ fontSize: 15 }}>Raise score for KEV-listed vulnerabilities</div>
            <div className="st-sub" style={{ fontSize: 14 }}>Vulnerabilities in the CISA Known Exploited Vulnerabilities catalog get a threat of at least the floor below, independent of the impact/likelihood balance{stats.kev ? ` — lifts ${stats.kev} open vulnerabilities today` : ""}</div></div>
          <Toggle label="Raise score for KEV-listed vulnerabilities" on={draft.kevEnabled} onChange={(v) => set("kevEnabled", v)} />
        </div>
        <div style={disabled(draft.kevEnabled)}>
          <SliderRow title="KEV threat floor" desc="Minimum threat for a KEV-listed vulnerability, out of 100" value={pts(draft.kevFloor)}>
            <Slider label="KEV threat floor (0 to 100)" min={0} max={100} step={1} value={pts(draft.kevFloor)} onChange={(v) => set("kevFloor", v / 100)} />
          </SliderRow>
        </div>
      </Section>

      <Section title="Asset context — how much does the asset matter?" sub={`Context scales the threat. It can never make a harmless vulnerability critical — the combined multiplier is capped at ${mult(draft.contextCap)}`}>
        <div className="st-toggles">
          <div className="st-toggle-card">
            <div className="grow"><div className="strong">Criticality from node types</div>
              <div className="st-sub">Each asset's level comes from its node type (with OEM and asset overrides). Off: only the asset's own value is used. <Link className="link" to="/configure/node-types">Manage node types{newTypes ? ` · ${newTypes} new` : ""}</Link></div></div>
            <Toggle label="Criticality from node types" on={draft.useNodeTypes} onChange={(v) => set("useNodeTypes", v)} />
          </div>
          <div className="st-toggle-card">
            <div className="grow"><div className="strong">Apply advanced weight rules</div>
              <div className="st-sub">Multiplies the node type's business weight by matching OEM, region or kind rules. <Link className="link" to="/configure/node-criticality">Advanced weight rules</Link></div></div>
            <Toggle label="Apply advanced weight rules" on={draft.advancedWeightRules} onChange={(v) => set("advancedWeightRules", v)} />
          </div>
        </div>
        <div className="col" style={{ gap: 10, marginTop: 4 }}>
          <div><div className="strong" style={{ fontSize: 15 }}>Criticality levels</div><div className="st-sub" style={{ fontSize: 14 }}>Multiplier for each asset criticality level (1 = minimal, 5 = crown jewel)</div></div>
          <div className="st-mult-grid">
            {["1", "2", "3", "4", "5"].map((lvl) => {
              const v = draft.criticalityMultipliers[lvl] ?? 1;
              return (
                <div key={lvl} className="st-mini">
                  <div className="row"><span className="muted small grow">Level {lvl}{lvl === "5" ? " · crown jewel" : lvl === "1" ? " · minimal" : ""}</span></div>
                  <div className="v">{mult(v)}</div>
                  <Slider label={`Criticality level ${lvl} multiplier`} min={0.3} max={1.5} step={0.05} value={v} onChange={(nv) => set("criticalityMultipliers", { ...draft.criticalityMultipliers, [lvl]: r2(nv) })} />
                </div>
              );
            })}
          </div>
        </div>
        <SliderRow title="Internet-exposed assets" desc="Multiplies risk on assets reachable from the internet — ×1.00 means no effect" value={mult(draft.exposedMultiplier)}>
          <Slider label="Internet-exposed multiplier" min={1} max={1.5} step={0.01} value={draft.exposedMultiplier} onChange={(v) => set("exposedMultiplier", r2(v))} />
        </SliderRow>
        <div className="col" style={{ gap: 10 }}>
          <div><div className="strong" style={{ fontSize: 15 }}>Environment</div><div className="st-sub" style={{ fontSize: 14 }}>Discount for non-production assets. A vulnerability is scored by its most production-like affected asset.</div></div>
          <div className="st-mult-grid st-g3">
            <div className="st-mini"><div className="row"><span className="strong grow">Production</span><span className="v">×1.00</span></div><div className="faint xs">Always the reference</div></div>
            {(["uat", "dev"] as const).map((k) => (
              <div key={k} className="st-mini">
                <div className="row"><span className="strong grow">{k === "uat" ? "UAT / staging" : "Development"}</span><span className="v">{mult(draft.envWeights[k])}</span></div>
                <Slider label={`${k} environment weight`} min={0.3} max={1} step={0.05} value={draft.envWeights[k]} onChange={(v) => set("envWeights", { ...draft.envWeights, [k]: r2(v) })} />
              </div>
            ))}
          </div>
        </div>
        <div className="col" style={{ gap: 10 }}>
          <div className="row" style={{ alignItems: "flex-start", gap: 24 }}>
            <div className="grow"><div className="strong" style={{ fontSize: 15 }}>Blast radius</div>
              <div className="st-sub" style={{ fontSize: 14 }}>More affected assets, more risk — log-scaled and capped. Today: 1 asset {mult(blastAt(1))} · 5 assets {mult(blastAt(5))} · 15 assets {mult(blastAt(15))} · {draft.blastRadius.cap}+ assets {mult(blastAt(draft.blastRadius.cap))}</div></div>
            <Toggle label="Blast radius boost" on={draft.blastRadius.enabled} onChange={(v) => set("blastRadius", { ...draft.blastRadius, enabled: v })} />
          </div>
          <div className="grid g2" style={disabled(draft.blastRadius.enabled)}>
            <SliderRow title="Maximum boost" desc="Reached at the asset count on the right" value={`+${pct(draft.blastRadius.max)}`}>
              <Slider label="Maximum blast radius boost" min={0} max={0.4} step={0.01} value={draft.blastRadius.max} onChange={(v) => set("blastRadius", { ...draft.blastRadius, max: r2(v) })} />
            </SliderRow>
            <SliderRow title="Full boost at" desc="Affected assets for the maximum" value={draft.blastRadius.cap}>
              <Slider label="Assets for full blast radius boost" min={5} max={100} step={1} value={draft.blastRadius.cap} onChange={(v) => set("blastRadius", { ...draft.blastRadius, cap: Math.round(v) })} />
            </SliderRow>
          </div>
        </div>
        <div className="col" style={{ gap: 10 }}>
          <div className="row"><div className="grow"><div className="strong" style={{ fontSize: 15 }}>Line of business weight</div><div className="st-sub" style={{ fontSize: 14 }}>Optional multiplier for vulnerabilities owned by a LOB — ×1.00 means no effect</div></div>
            {Object.keys(draft.lobWeights).length > 0 && <button className="btn sm ghost" onClick={() => set("lobWeights", {})}>Reset all to ×1.00</button>}</div>
          <div className="st-mult-grid st-g3">
            {lobs.map((l) => {
              const v = draft.lobWeights[l.name] ?? 1;
              return (
                <div key={l.id} className="st-mini">
                  <div className="row" style={{ gap: 8, minWidth: 0 }}><span className="st-dot" style={{ background: l.color }} /><span className="strong grow ellipsis" title={l.name}>{l.name}</span><span className="v">{mult(v)}</span></div>
                  <Slider label={`${l.name} weight`} min={0.5} max={1.5} step={0.05} value={v} onChange={(nv) => { const w = { ...draft.lobWeights }; const x = r2(nv); if (x === 1) delete w[l.name]; else w[l.name] = x; set("lobWeights", w); }} />
                </div>
              );
            })}
          </div>
        </div>
        <SliderRow title="Combined context cap" desc={`Upper bound for the whole context layer${stats.capped ? ` — reached by ${stats.capped} open vulnerabilities` : ""}`} value={mult(draft.contextCap)}>
          <Slider label="Context cap" min={1} max={2} step={0.05} value={draft.contextCap} onChange={(v) => set("contextCap", r2(v))} />
        </SliderRow>
      </Section>

      <Section title="Compensating controls" sub="Controls on the affected assets lower the score. 0% means the control is ignored.">
        <SliderRow title="EDR on every affected device" desc={`CrowdStrike Falcon, SentinelOne or Defender running on all affected devices — ${stats.edr} of ${open.length} open vulnerabilities qualify`} value={`−${pct(draft.controlDiscount)}`}>
          <Slider label="EDR discount" min={0} max={0.5} step={0.01} value={draft.controlDiscount} onChange={(v) => set("controlDiscount", r2(v))} />
        </SliderRow>
        <SliderRow title="Approved risk exception" desc={<>An approved, unexpired <Link className="link" to="/remediation/exceptions">risk exception</Link> with a compensating control — {stats.exc} open vulnerabilities covered</>} value={`−${pct(draft.exceptionDiscount)}`}>
          <Slider label="Exception discount" min={0} max={0.6} step={0.01} value={draft.exceptionDiscount} onChange={(v) => set("exceptionDiscount", r2(v))} />
        </SliderRow>
      </Section>

      <Section title="Time — how long has it been open?">
        <div className="row" style={{ alignItems: "flex-start", gap: 24 }}>
          <div className="grow"><div className="strong" style={{ fontSize: 15 }}>Boost vulnerabilities past their SLA</div>
            <div className="st-sub" style={{ fontSize: 14 }}>Open longer than the <Link className="link" to="/configure/sla">SLA days</Link> for its severity (LOB overrides apply) — {stats.sla} of {open.length} open vulnerabilities are past SLA</div></div>
          <Toggle label="Boost vulnerabilities past their SLA" on={draft.slaEnabled} onChange={(v) => set("slaEnabled", v)} />
        </div>
        <div style={disabled(draft.slaEnabled)}>
          <SliderRow title="SLA breach boost" desc="Kept small on purpose: age should break ties, not outrank exploitability" value={`+${pct(draft.slaBoost)}`}>
            <Slider label="SLA breach boost" min={0} max={0.25} step={0.01} value={draft.slaBoost} onChange={(v) => set("slaBoost", r2(v))} />
          </SliderRow>
        </div>
      </Section>

      <Section title="Prioritization threshold" sub="Minimum score, out of 100, to prioritize a vulnerability" right={<div className="st-big">{pts(draft.threshold)}</div>}>
        <Slider label="Prioritization threshold (0 to 100)" min={0} max={100} step={1} value={pts(draft.threshold)} onChange={(v) => set("threshold", v / 100)} />
        <div className="st-hist" aria-label="Distribution of open vulnerability scores with these settings">
          {hist.map((n, i) => (
            <div key={i} className={cx("b", i * 5 >= pts(draft.threshold) && "on")} title={`${i * 5}–${i * 5 + 4}: ${n} vulnerabilit${n === 1 ? "y" : "ies"}`}>
              <span style={{ height: `${Math.max(n ? 6 : 0, (n / histMax) * 100)}%` }} />
            </div>
          ))}
          <span className="mk" style={{ left: `${draft.threshold * 100}%` }} />
        </div>
        <div className="st-ends" style={{ marginTop: 0 }}><span>0</span><span>Median {pts(stats.median)}</span><span>100</span></div>
        <div className="st-preview">
          {dirty ? (
            <>
              <Icon name="target" size={18} />
              <span><b>{current}</b> vulnerabilities prioritized now</span>
              <Icon name="arrowRight" size={16} />
              <span><b>{next}</b> with these settings</span>
              <span className={delta > 0 ? "st-delta-up" : delta < 0 ? "st-delta-down" : "muted"}>({signed(delta)})</span>
              <span className="spacer" />
              <span className="muted small">{pct(next / Math.max(1, open.length))} of {open.length} open</span>
            </>
          ) : (
            <><Icon name="info" size={16} /><span>Adjust any weight or the threshold to preview its effect on prioritized vulnerabilities</span><span className="spacer" /><span className="muted small"><b>{current}</b> of {open.length} open prioritized today</span></>
          )}
        </div>
        <div className="row" style={{ alignItems: "flex-start", gap: 24 }}>
          <div className="grow"><div className="strong" style={{ fontSize: 15 }}>Compress scores above {pts(SOFT_KNEE)}</div>
            <div className="st-sub" style={{ fontSize: 14 }}>Above {pts(SOFT_KNEE)}, scores approach 100 smoothly instead of all capping at 100, so the very worst stay ranked. Off: a hard cap at 100.</div></div>
          <Toggle label="Compress scores above 80" on={draft.softCeiling} onChange={(v) => set("softCeiling", v)} />
        </div>
        {ex && <div className="row small muted" style={{ gap: 8 }}><span>Example above scores</span><Score100 r={ex.s.risk} /></div>}
      </Section>

      <Section title="Plan priority thresholds" sub="Standard deviations from mean risk reduction. Plans above each threshold get that priority level.">
        {PLAN_LEVELS.map((l) => (
          <SliderRow key={l.key} value={sd(pt[l.key])}
            title={<span className="row" style={{ gap: 10 }}><span className="st-dot" style={{ background: l.color }} />{l.label}</span>}
            desc={`${share(l.key)} (default: ${sd(l.def)})`}>
            <Slider label={`${l.label} plan threshold`} min={-3} max={3} step={0.1} value={pt[l.key]} onChange={(v) => set("planThresholds", { ...pt, [l.key]: Math.round(v * 10) / 10 })} />
          </SliderRow>
        ))}
        {ordered
          ? <div className="st-ok"><Icon name="check" size={16} /> Thresholds ordered correctly: critical ≥ high ≥ medium</div>
          : <div className="st-bad"><Icon name="alert" size={16} /> Thresholds must be ordered critical ≥ high ≥ medium before you can apply changes</div>}
        {planDist && (
          <div className="row wrap small muted" style={{ gap: 14 }}>
            <span>Open plans with these thresholds:</span>
            <span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: "var(--crit)" }} /><b className="mono">{planDist.critical}</b> critical</span>
            <span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: "var(--high)" }} /><b className="mono">{planDist.high}</b> high</span>
            <span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: "var(--med)" }} /><b className="mono">{planDist.medium}</b> medium</span>
            <span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: "var(--low)" }} /><b className="mono">{planDist.low}</b> low</span>
          </div>
        )}
      </Section>

      <Section title="Cases — ownership assignment" sub="When a vulnerability remediation Case is created, it is assigned to the matching OU in this namespace. The owner of that OU is then notified.">
        <div className="row wrap" style={{ gap: 12 }}>
          <Select size="lg" style={{ width: 200 }} value={draft.ownershipNamespace} onChange={(v) => set("ownershipNamespace", v)} options={NAMESPACES.map((n) => ({ value: n, label: n }))} />
          <span className="muted small">
            {(() => { const list = ous.filter((o) => o.type === draft.ownershipNamespace); const unowned = list.filter((o) => !o.ownerEmail).length; return `${list.length} org units in this namespace${unowned ? ` · ${unowned} without an owner` : " · all owned"}`; })()}
          </span>
          <Link className="link small" to="/configure/ownership">Manage org units</Link>
        </div>
      </Section>
    </SettingsFrame>
  );
}
