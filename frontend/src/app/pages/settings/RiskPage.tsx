/** Risk configuration (/configure/risk) — the three-layer scoring model with a live preview. */
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { DEFAULT_RISK, casesSlice, logActivity, ousSlice, riskSlice, scoreAll, scoreVuln, useAssetMap, vulnsSlice, assetsSlice, type RiskConfig, type OrgUnit } from "../../data/core";
import { completeStep } from "../../shell/onboarding";
import { Icon } from "../../ui/icons";
import { Seg, Select, Slider, Toggle, cx, useToast } from "../../ui/kit";
import { Section, SettingsFrame, SliderRow } from "./common";

/* standard normal CDF (Abramowitz–Stegun erf approximation) */
function phi(x: number) {
  const t = 1 / (1 + 0.3275911 * Math.abs(x) / Math.SQRT2);
  const y = 1 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-(x * x) / 2);
  return x >= 0 ? (1 + y) / 2 : (1 - y) / 2;
}
const pct = (x: number) => `${Math.round(x * 100)}%`;
const sd = (x: number) => `${x >= 0 ? "+" : "−"}${Math.abs(x).toFixed(1)} SD`;

const EXAMPLES = [
  { id: "kev", label: "KEV, exposed", text: "CVSS 9.8 (impact 5.9) · EPSS 97% · KEV-listed, on an internet-exposed server at the most critical level", impact: 5.9, epss: 0.97, kev: true, crit: 5, exposed: true, controls: 1 },
  { id: "int", label: "Internal, likely", text: "CVSS 8.1 (impact 5.9) · EPSS 39% · not KEV-listed, on an internal server at criticality level 3", impact: 5.9, epss: 0.39, kev: false, crit: 3, exposed: false, controls: 0 },
  { id: "low", label: "Exposed, unlikely", text: "CVSS 5.3 (impact 3.6) · EPSS 2% · not KEV-listed, on an internet-exposed workstation at criticality level 2", impact: 3.6, epss: 0.02, kev: false, crit: 2, exposed: true, controls: 1 },
] as const;

const PLAN_LEVELS = [
  { key: "critical", label: "Critical", color: "var(--crit)", def: DEFAULT_RISK.planThresholds.critical },
  { key: "high", label: "High", color: "var(--high)", def: DEFAULT_RISK.planThresholds.high },
  { key: "medium", label: "Medium", color: "var(--med)", def: DEFAULT_RISK.planThresholds.medium },
] as const;

const NAMESPACES: OrgUnit["type"][] = ["Team", "Integration", "Account", "Business unit"];

export function RiskPage() {
  const saved = riskSlice.use();
  const [draft, setDraft] = useState<RiskConfig>(saved);
  const [exId, setExId] = useState<string>("kev");
  const toast = useToast();
  const vulns = vulnsSlice.use();
  const assets = assetsSlice.use();
  const assetMap = useAssetMap();
  const cases = casesSlice.use();
  const ous = ousSlice.use();

  const dirty = JSON.stringify(draft) !== JSON.stringify(saved);
  const set = <K extends keyof RiskConfig>(k: K, v: RiskConfig[K]) => setDraft((d) => ({ ...d, [k]: v }));
  const pt = draft.planThresholds;
  const ordered = pt.critical >= pt.high && pt.high >= pt.medium;

  /* worked example */
  const ex = EXAMPLES.find((e) => e.id === exId) ?? EXAMPLES[0];
  const iw = draft.impactWeight;
  const rawThreat = iw * Math.min(1, ex.impact / 6) + (1 - iw) * ex.epss;
  const floorApplied = draft.kevEnabled && ex.kev && rawThreat < draft.kevFloor;
  const threat = floorApplied ? draft.kevFloor : rawThreat;
  const critM = draft.criticalityMultipliers[String(ex.crit)] ?? 1;
  const ctxRaw = critM * (ex.exposed ? draft.exposedMultiplier : 1);
  const context = Math.min(draft.contextCap, ctxRaw);
  const controls = 1 - draft.controlDiscount * ex.controls;
  const risk = Math.min(1, threat * context * controls);
  const prioritized = risk >= draft.threshold;

  /* portfolio preview: current (cached) vs draft */
  const current = useMemo(() => scoreAll(vulns, assets, saved).filter((v) => v.status !== "resolved" && v.score.prioritized).length, [vulns, assets, saved]);
  const next = useMemo(() => {
    let n = 0;
    for (const v of vulns) if (v.status !== "resolved" && scoreVuln(v, assetMap, draft).prioritized) n++;
    return n;
  }, [vulns, assetMap, draft]);
  const openCount = useMemo(() => vulns.filter((v) => v.status !== "resolved").length, [vulns]);
  const delta = next - current;

  /* plan priority distribution under draft SD thresholds */
  const planDist = useMemo(() => {
    const open = cases.filter((c) => c.status !== "resolved").map((c) => c.riskReduction);
    if (!open.length) return null;
    const mean = open.reduce((s, x) => s + x, 0) / open.length;
    const dev = Math.sqrt(open.reduce((s, x) => s + (x - mean) ** 2, 0) / open.length) || 1;
    const out = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const x of open) {
      const z = (x - mean) / dev;
      if (z >= pt.critical) out.critical++; else if (z >= pt.high) out.high++; else if (z >= pt.medium) out.medium++; else out.low++;
    }
    return out;
  }, [cases, pt]);

  const share = (k: "critical" | "high" | "medium") => k === "critical" ? `Top ~${pct(1 - phi(pt.critical))} of plans`
    : k === "high" ? `Top ~${pct(1 - phi(pt.high))} of plans`
    : `Middle ~${pct(Math.max(0, phi(pt.high) - phi(pt.medium)))} of plans`;

  const apply = () => {
    riskSlice.set(draft);
    logActivity(`updated risk configuration: threshold ${pct(draft.threshold)}, KEV floor ${draft.kevEnabled ? draft.kevFloor.toFixed(2) : "off"}, ${pct(draft.impactWeight)} impact / ${pct(1 - draft.impactWeight)} likelihood`);
    completeStep("risk");
    toast(`Risk configuration applied — ${next} vulnerabilities prioritized`);
  };

  const likelihood = 1 - draft.impactWeight;

  return (
    <SettingsFrame id="risk" pair title="Risk configuration" sub="Risk is scored in three layers: threat, asset context, and compensating controls"
      actions={<>
        {dirty && <button className="btn ghost" onClick={() => setDraft(saved)}>Discard</button>}
        <button className="btn ghost lg" onClick={() => { setDraft({ ...DEFAULT_RISK, criticalityMultipliers: { ...DEFAULT_RISK.criticalityMultipliers }, planThresholds: { ...DEFAULT_RISK.planThresholds } }); toast("Defaults loaded — apply to save", "reset"); }}>
          <Icon name="reset" size={16} /> Reset to defaults
        </button>
        <button className={cx("btn lg", dirty && ordered ? "primary" : "")} disabled={!dirty || !ordered} onClick={apply}
          style={!dirty || !ordered ? { background: "var(--ink-4)", color: "#fff", borderColor: "transparent", opacity: 1 } : undefined}>Apply changes</button>
      </>}>

      <Section title="How risk is scored" icon="info" right={<Seg size="sm" value={exId} onChange={setExId} options={EXAMPLES.map((e) => ({ value: e.id, label: e.label }))} />}>
        <div className="st-explain" aria-live="polite">
          <div className="ex-title">Example: {ex.text}</div>
          <div className="ex-row"><span className="ex-op" /><span className="ex-name">Threat</span><span className="ex-val">{threat.toFixed(2)}</span>
            <span className="ex-note">{pct(iw)} technical impact + {pct(1 - iw)} exploitation likelihood{ex.kev ? (draft.kevEnabled ? (floorApplied ? `, raised to the KEV floor ${draft.kevFloor.toFixed(2)}` : ", above the KEV floor") : ", KEV floor off") : ""}</span></div>
          <div className="ex-row"><span className="ex-op">×</span><span className="ex-name">Context</span><span className="ex-val">{context.toFixed(2)}</span>
            <span className="ex-note">criticality ×{critM.toFixed(2)}{ex.exposed ? ` · exposed ×${draft.exposedMultiplier.toFixed(2)}` : " · not exposed"}{ctxRaw > draft.contextCap ? ` · capped at ×${draft.contextCap.toFixed(1)}` : ""}</span></div>
          <div className="ex-row"><span className="ex-op">×</span><span className="ex-name">Controls</span><span className="ex-val">{controls.toFixed(2)}</span>
            <span className="ex-note">{ex.controls ? `1 passing relevant control — single −${pct(draft.controlDiscount)} discount` : "no passing relevant control — no discount"}</span></div>
          <div className="ex-row ex-total"><span className="ex-op">=</span><span className="ex-name">Risk score</span><span className="ex-val">{risk.toFixed(2)}</span>
            <span className="ex-note" style={{ color: prioritized ? "var(--crit)" : "var(--ink-3)" }}>{prioritized ? `at or above the ${pct(draft.threshold)} threshold — prioritized` : `below the ${pct(draft.threshold)} threshold — not prioritized`}</span></div>
        </div>
      </Section>

      <Section title="Threat — how dangerous is the vulnerability?" sub="Balance technical impact (CVSS impact subscore) against exploitation likelihood (EPSS, updated daily)">
        <div className="row"><span className="strong" style={{ fontSize: 15 }}>Technical impact {pct(draft.impactWeight)}</span><span className="spacer" /><span className="strong" style={{ fontSize: 15 }}>Exploitation likelihood {pct(likelihood)}</span></div>
        <Slider label="Impact versus likelihood balance" min={0} max={1} step={0.05} value={likelihood} onChange={(v) => set("impactWeight", Math.round((1 - v) * 100) / 100)} />
        <div className="st-ends"><span>All impact</span><span>All likelihood</span></div>
      </Section>

      <Section title="KEV handling">
        <div className="row" style={{ alignItems: "flex-start", gap: 24 }}>
          <div className="grow"><div className="strong" style={{ fontSize: 15 }}>Raise score for KEV-listed vulnerabilities</div>
            <div className="st-sub" style={{ fontSize: 14 }}>Vulnerabilities in the CISA Known Exploited Vulnerabilities catalog get a threat of at least the floor below, independent of the severity/exploitability balance</div></div>
          <Toggle label="Raise score for KEV-listed vulnerabilities" on={draft.kevEnabled} onChange={(v) => set("kevEnabled", v)} />
        </div>
        <div style={{ opacity: draft.kevEnabled ? 1 : 0.45, pointerEvents: draft.kevEnabled ? undefined : "none" }}>
          <SliderRow title="KEV score floor" desc="Minimum score for a KEV-listed vulnerability" value={draft.kevFloor.toFixed(2)}>
            <Slider label="KEV score floor" min={0} max={1} step={0.01} value={draft.kevFloor} onChange={(v) => set("kevFloor", v)} />
          </SliderRow>
        </div>
      </Section>

      <Section title="Asset context — how much does the asset matter?" sub={`Context scales the threat. It can never make a harmless vulnerability critical — the combined multiplier is capped at ×${draft.contextCap.toFixed(1)}`}>
        <SliderRow title="Internet-exposed assets" desc="Multiplies risk on assets reachable from the internet — ×1.0 means no effect" value={`×${draft.exposedMultiplier.toFixed(2)}`}>
          <Slider label="Internet-exposed multiplier" min={1} max={1.5} step={0.01} value={draft.exposedMultiplier} onChange={(v) => set("exposedMultiplier", v)} />
        </SliderRow>
        <div className="col" style={{ gap: 10, marginTop: 8 }}>
          <div><div className="strong" style={{ fontSize: 15 }}>Criticality levels</div><div className="st-sub" style={{ fontSize: 14 }}>Multiplier for each asset criticality level (1 = lowest, 5 = crown jewel). Node criticality rules feed the level.</div></div>
          <div className="st-mult-grid">
            {["1", "2", "3", "4", "5"].map((lvl) => {
              const v = draft.criticalityMultipliers[lvl] ?? 1;
              return (
                <div key={lvl} className="st-mini">
                  <div className="row"><span className="muted small grow">Level {lvl}{lvl === "5" ? " · most critical" : lvl === "1" ? " · lowest" : ""}</span></div>
                  <div className="v">×{v.toFixed(2)}</div>
                  <Slider label={`Criticality level ${lvl} multiplier`} min={0.5} max={1.5} step={0.05} value={v} onChange={(nv) => set("criticalityMultipliers", { ...draft.criticalityMultipliers, [lvl]: Math.round(nv * 100) / 100 })} />
                </div>
              );
            })}
          </div>
        </div>
        <SliderRow title="Combined multiplier cap" desc="Upper bound for criticality × exposure" value={`×${draft.contextCap.toFixed(2)}`}>
          <Slider label="Context cap" min={1} max={2} step={0.05} value={draft.contextCap} onChange={(v) => set("contextCap", v)} />
        </SliderRow>
      </Section>

      <Section title="Compensating controls" sub="EDR coverage, segmentation and WAF rules on every affected asset reduce the score">
        <SliderRow title="Discount per passing relevant control" desc="Applied when all affected assets are protected — 0% means controls are ignored" value={`−${pct(draft.controlDiscount)}`}>
          <Slider label="Control discount" min={0} max={0.5} step={0.01} value={draft.controlDiscount} onChange={(v) => set("controlDiscount", v)} />
        </SliderRow>
      </Section>

      <Section title="Prioritization threshold" sub="Minimum score to prioritize a vulnerability" right={<div className="st-big">{pct(draft.threshold)}</div>}>
        <Slider label="Prioritization threshold" min={0} max={1} step={0.01} value={draft.threshold} onChange={(v) => set("threshold", v)} />
        <div className="st-gradient" aria-hidden><span className="mk" style={{ left: `${draft.threshold * 100}%` }} /></div>
        <div className="st-ends" style={{ marginTop: 0 }}><span>Low risk</span><span>High risk</span></div>
        <div className="st-preview">
          {dirty ? (
            <>
              <Icon name="target" size={18} />
              <span><b>{current}</b> vulnerabilities prioritized now</span>
              <Icon name="arrowRight" size={16} />
              <span><b>{next}</b> with these settings</span>
              <span className={delta > 0 ? "st-delta-up" : delta < 0 ? "st-delta-down" : "muted"}>({delta > 0 ? "+" : delta < 0 ? "−" : "±"}{Math.abs(delta)})</span>
              <span className="spacer" />
              <span className="muted small">{pct(next / Math.max(1, openCount))} of {openCount} open</span>
            </>
          ) : (
            <><Icon name="info" size={16} /><span>Adjust weights or threshold to preview impact on prioritized vulnerabilities</span><span className="spacer" /><span className="muted small"><b>{current}</b> of {openCount} open prioritized today</span></>
          )}
        </div>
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
        <div className="row" style={{ gap: 12 }}>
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
