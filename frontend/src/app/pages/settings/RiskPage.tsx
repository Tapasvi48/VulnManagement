/** Risk configuration (/configure/risk): six main settings with live previews, a compact explainer, and an Advanced section. Scores show out of 100. */
import { useMemo, useState, type ReactNode } from "react";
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
import { Section, SettingsFrame, SliderRow } from "./common";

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

type SimpleKey = "threshold" | "balance" | "kev" | "exposed" | "edr" | "sla";
/** Which config fields each main control changes (for its own "now → with this change" preview). */
const SIMPLE_FIELDS: Record<SimpleKey, (keyof RiskConfig)[]> = {
  threshold: ["threshold"], balance: ["impactWeight"], kev: ["kevEnabled", "kevFloor"], exposed: ["exposedMultiplier"], edr: ["controlDiscount"], sla: ["slaEnabled", "slaBoost"],
};

export function RiskPage() {
  const saved = riskSlice.use();
  const [draft, setDraft] = useState<RiskConfig>(() => withRiskDefaults(saved));
  const [exId, setExId] = useState<string>("kev");
  const [realId, setRealId] = useState<string>("");
  const [showExample, setShowExample] = useState(false);
  const [advanced, setAdvanced] = useState(false);
  const toast = useToast();
  const vulns = vulnsSlice.use();
  const assetMap = useAssetMap();
  const cases = casesSlice.use();
  const ous = ousSlice.use();
  const lobs = lobsSlice.use();
  const types = nodeTypesSlice.use();
  const scoredNow = useScoredVulns(); // also re-renders on node type, SLA and exception changes
  const ctx = getScoreContext();

  const base = useMemo(() => withRiskDefaults(saved), [saved]);
  const dirty = JSON.stringify(draft) !== JSON.stringify(base);
  const set = <K extends keyof RiskConfig>(k: K, v: RiskConfig[K]) => setDraft((d) => ({ ...d, [k]: v }));
  const pt = draft.planThresholds;
  const ordered = pt.critical >= pt.high && pt.high >= pt.medium;

  /* draft scores for every open vulnerability */
  const open = useMemo(() => vulns.filter((v) => v.status !== "resolved"), [vulns]);
  const draftScores = useMemo(() => open.map((v) => ({ v, s: scoreVuln(v, assetMap, draft, ctx) })), [open, assetMap, draft, ctx]);
  const current = useMemo(() => scoredNow.filter((v) => v.status !== "resolved" && v.score.prioritized).length, [scoredNow]);
  const next = draftScores.filter((x) => x.s.prioritized).length;
  const delta = next - current;
  /* per-control preview: the saved settings with only that control's change */
  const perControl = useMemo(() => {
    const out = {} as Record<SimpleKey, number | null>;
    for (const k of Object.keys(SIMPLE_FIELDS) as SimpleKey[]) {
      const fields = SIMPLE_FIELDS[k];
      if (fields.every((f) => JSON.stringify(draft[f]) === JSON.stringify(base[f]))) { out[k] = null; continue; }
      const cfg = { ...base } as RiskConfig;
      for (const f of fields) (cfg as unknown as Record<string, unknown>)[f] = draft[f];
      out[k] = open.reduce((n, v) => n + (scoreVuln(v, assetMap, cfg, ctx).prioritized ? 1 : 0), 0);
    }
    return out;
  }, [draft, base, open, assetMap, ctx]);
  const hist = useMemo(() => { const b = new Array(20).fill(0); for (const x of draftScores) b[Math.min(19, Math.floor(x.s.risk * 20))]++; return b; }, [draftScores]);
  const histMax = Math.max(1, ...hist);
  const stats = useMemo(() => ({
    edr: draftScores.filter((x) => x.s.edrAll).length, exc: draftScores.filter((x) => x.s.exception).length, sla: draftScores.filter((x) => x.s.slaBreached).length,
    kev: draftScores.filter((x) => x.s.kevFloorApplied).length, capped: draftScores.filter((x) => x.s.contextCapped).length,
    exposed: open.filter((v) => v.assetIds.some((id) => assetMap.get(id)?.public)).length,
    median: (() => { const r = draftScores.map((x) => x.s.risk).sort((a, b) => a - b); return r.length ? r[Math.floor(r.length / 2)] : 0; })(),
  }), [draftScores, open, assetMap]);
  const newTypes = useMemo(() => { const known = new Set(types.map((t) => nodeTypeKey(t.name))); const s = new Set<string>(); for (const a of assetMap.values()) if (a.nodeType && !known.has(nodeTypeKey(a.nodeType))) s.add(nodeTypeKey(a.nodeType)); return s.size; }, [types, assetMap]);
  const advChanged = (Object.keys(draft) as (keyof RiskConfig)[]).filter((k) => !Object.values(SIMPLE_FIELDS).flat().includes(k) && JSON.stringify(draft[k]) !== JSON.stringify(DEFAULT_RISK[k])).length;

  /* worked example */
  const realList = useMemo(() => draftScores.slice().sort((a, b) => b.s.risk - a.s.risk), [draftScores]);
  const realPick = realList.find((x) => x.v.id === realId) ?? realList[0];
  const syn = EXAMPLES.find((e) => e.id === exId);
  const ex = exId === "real" ? realPick && { text: `${realPick.v.cve} · ${realPick.v.title} · ${realPick.v.assetIds.length} affected assets · ${realPick.v.lob}`, s: realPick.s }
    : syn && { text: syn.text, s: scoreVuln(syn.v, EX_MAP, draft, ctx) };
  const layerPts = ex ? (["threat", "context", "controls", "time"] as const).map((l) => ({ l, n: ex.s.factors.filter((f) => f.layer === l).reduce((s, f) => s + f.effect, 0) })) : [];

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
    logActivity(`updated risk configuration: threshold ${pts(draft.threshold)}/100, KEV floor ${draft.kevEnabled ? pts(draft.kevFloor) : "off"}, ${pct(1 - draft.impactWeight)} exploitability / ${pct(draft.impactWeight)} impact`, undefined, "/configure/risk");
    completeStep("risk");
    toast(`Risk configuration applied — ${next} vulnerabilities prioritized`);
  };
  const likelihood = 1 - draft.impactWeight;
  const blastAt = (n: number) => (draft.blastRadius.enabled && n > 1 ? 1 + draft.blastRadius.max * Math.min(1, Math.log(n) / Math.log(Math.max(2, draft.blastRadius.cap))) : 1);
  const disabled = (on: boolean) => ({ opacity: on ? 1 : 0.45, pointerEvents: on ? undefined : "none" as const });
  const Preview = ({ k }: { k: SimpleKey }) => {
    const n = perControl[k];
    if (n === null) return <span className="st-cprev muted"><b>{current}</b> prioritized now</span>;
    const d = n - current;
    return <span className="st-cprev"><b>{current}</b><Icon name="arrowRight" size={12} /><b>{n}</b> prioritized <span className={d > 0 ? "st-delta-up" : d < 0 ? "st-delta-down" : "muted"}>{signed(d)}</span></span>;
  };

  return (
    <SettingsFrame id="risk" pair title="Risk configuration" sub="Each vulnerability gets a risk score out of 100. Six settings cover what most teams tune; everything else sits under Advanced."
      actions={<>
        {dirty && (
          <span className="st-prev-pill" title="Open vulnerabilities prioritized now → with these settings">
            <b>{current}</b><Icon name="arrowRight" size={13} /><b>{next}</b> prioritized
            <span className={delta > 0 ? "st-delta-up" : delta < 0 ? "st-delta-down" : "muted"}>{signed(delta)}</span>
          </span>
        )}
        {dirty && <button className="btn ghost" onClick={() => setDraft(base)}>Discard</button>}
        <button className="btn ghost" onClick={() => { setDraft(withRiskDefaults(DEFAULT_RISK)); toast("Defaults loaded — apply to save", "reset"); }}>
          <Icon name="reset" size={16} /> Reset to defaults
        </button>
        <button className={cx("btn lg", dirty && ordered ? "primary" : "st-btn-off")} disabled={!dirty || !ordered} onClick={apply}>Apply changes</button>
      </>}>

      <Section title="How the score is calculated" icon="info">
        <div className="st-method">
          <div className="st-formula" aria-label="Risk equals threat times asset context times controls times time, out of 100">
            <span className="t">Risk</span><span className="op">=</span><span className="t">Threat</span><span className="op">×</span><span className="t">Asset context</span><span className="op">×</span><span className="t">Controls</span><span className="op">×</span><span className="t">Time</span>
            <span className="faint small" style={{ fontFamily: "var(--font)" }}>out of 100</span>
          </div>
          <div className="st-layers">
            <div className="st-layer"><div className="h"><Icon name="bolt" size={15} /> Threat</div><p>How likely and how damaging: CVSS impact blended with EPSS exploit likelihood. KEV-listed flaws get a floor.</p></div>
            <div className="st-layer"><div className="h"><Icon name="server" size={15} /> Asset context</div><p>How much the affected assets matter: <Link className="link" to="/configure/node-types">node type</Link> business impact, internet exposure, environment, how many assets.</p></div>
            <div className="st-layer"><div className="h"><Icon name="shieldCheck" size={15} /> Controls</div><p>EDR on every affected device, or an approved risk exception, lowers the score.</p></div>
            <div className="st-layer"><div className="h"><Icon name="clock" size={15} /> Time</div><p>Still open past its <Link className="link" to="/configure/sla">SLA</Link>? A small boost so old debt doesn't hide.</p></div>
          </div>
          {ex && (
            <div className="st-impact" style={{ flexWrap: "wrap" }}>
              <span className="small grow" style={{ minWidth: 220 }}>Example — {EXAMPLES.find((e) => e.id === exId)?.label ?? "real vulnerability"}: {layerPts.map((x, i) => <span key={x.l}>{i > 0 && " · "}{LAYER_OP[x.l]} <b className="mono">{i === 0 ? x.n : signed(x.n)}</b></span>)} = <b className="mono">{pts(ex.s.risk)}</b>/100 {ex.s.prioritized ? "→ prioritized" : "→ not prioritized"}</span>
              <button type="button" className="btn sm ghost" onClick={() => setShowExample(!showExample)} aria-expanded={showExample}>{showExample ? "Hide" : "Show"} the full calculation <Icon name={showExample ? "chevronUp" : "chevronDown"} size={14} /></button>
            </div>
          )}
          {showExample && (
            <div className="col" style={{ gap: 10 }}>
              <div className="row wrap" style={{ gap: 10 }}>
                <Seg size="sm" value={exId} onChange={setExId} options={[...EXAMPLES.map((e) => ({ value: e.id, label: e.label })), { value: "real", label: "Real vulnerability" }]} />
                {exId === "real" && <Select size="sm" value={realPick?.v.id ?? ""} onChange={setRealId} style={{ maxWidth: 520 }} options={realList.slice(0, 60).map((x) => ({ value: x.v.id, label: `${pts(x.s.risk)} · ${x.v.cve} · ${x.v.title}`.slice(0, 100) }))} />}
              </div>
              {ex && (
                <div className="st-explain" aria-live="polite">
                  <div className="ex-title">{ex.text}</div>
                  {ex.s.factors.map((f, i) => (
                    <div key={f.key} className={cx("ex-row", f.effect === 0 && "ex-zero")}>
                      <span className="ex-op">{i === 0 || ex.s.factors[i - 1].layer !== f.layer ? LAYER_OP[f.layer] : ""}</span>
                      <span className="ex-name">{f.label}</span>
                      <span className={cx("ex-val", f.effect > 0 ? "up" : f.effect < 0 ? "down" : "")}>{i === 0 ? f.effect : signed(f.effect)}</span>
                      <span className="ex-note" title={f.value}>{f.value}</span>
                    </div>
                  ))}
                  <div className="ex-row ex-total"><span className="ex-op">=</span><span className="ex-name">Risk score</span><span className="ex-val">{pts(ex.s.risk)}</span>
                    <span className="ex-note" style={{ color: ex.s.prioritized ? "var(--crit)" : "var(--ink-3)" }}>out of 100 · {ex.s.prioritized ? `at or above ${pts(draft.threshold)} — prioritized` : `below ${pts(draft.threshold)} — not prioritized`}</span></div>
                </div>
              )}
            </div>
          )}
        </div>
      </Section>

      <Section title="Main settings" sub="Each card shows how many open vulnerabilities would be prioritized with just that change.">
        <div className="st-simple">
          <div className="st-scard wide">
            <div className="row" style={{ gap: 10, alignItems: "flex-start" }}>
              <div className="grow"><div className="strong">Prioritization threshold</div><div className="st-why">Vulnerabilities scoring at or above this go to the prioritized list and get cases. Lower it to widen the net.</div></div>
              <div className="st-big">{pts(draft.threshold)}<span className="faint" style={{ fontSize: 14 }}>/100</span></div>
            </div>
            <Slider label="Prioritization threshold (0 to 100)" min={0} max={100} step={1} value={pts(draft.threshold)} onChange={(v) => set("threshold", v / 100)} />
            <div className="st-hist" aria-label="Distribution of open vulnerability scores with these settings">
              {hist.map((n, i) => (
                <div key={i} className={cx("b", i * 5 >= pts(draft.threshold) && "on")} title={`${i * 5}–${i * 5 + 4}: ${n} vulnerabilit${n === 1 ? "y" : "ies"}`}>
                  <span style={{ height: `${Math.max(n ? 6 : 0, (n / histMax) * 100)}%` }} />
                </div>
              ))}
              <span className="mk" style={{ left: `${draft.threshold * 100}%` }} />
            </div>
            <div className="row"><span className="faint xs grow">0 · median {pts(stats.median)} · 100</span><Preview k="threshold" /></div>
          </div>

          <div className="st-scard">
            <div className="row" style={{ gap: 10, alignItems: "flex-start" }}>
              <div className="grow"><div className="strong">Exploitability vs impact</div><div className="st-why">Attackers use what is exploitable. More weight on exploitability (EPSS) ranks likely-to-be-used flaws above merely severe ones.</div></div>
            </div>
            <div className="row small"><span className="grow">Impact <b className="mono">{pct(draft.impactWeight)}</b></span><span>Exploitability <b className="mono">{pct(likelihood)}</b></span></div>
            <Slider label="Weight on exploitability" min={0} max={1} step={0.05} value={likelihood} onChange={(v) => set("impactWeight", r2(1 - v))} />
            <Preview k="balance" />
          </div>

          <div className="st-scard">
            <div className="row" style={{ gap: 10, alignItems: "flex-start" }}>
              <div className="grow"><div className="strong">Known-exploited (KEV) boost</div><div className="st-why">CISA KEV flaws are being used in real attacks now; their threat never drops below this floor{stats.kev ? ` (lifts ${stats.kev} today)` : ""}.</div></div>
              <Toggle label="KEV boost" on={draft.kevEnabled} onChange={(v) => set("kevEnabled", v)} />
            </div>
            <div style={disabled(draft.kevEnabled)}>
              <div className="row small"><span className="grow">Threat floor</span><b className="mono">{pts(draft.kevFloor)}/100</b></div>
              <Slider label="KEV threat floor (0 to 100)" min={0} max={100} step={1} value={pts(draft.kevFloor)} onChange={(v) => set("kevFloor", v / 100)} />
            </div>
            <Preview k="kev" />
          </div>

          <div className="st-scard">
            <div className="row" style={{ gap: 10, alignItems: "flex-start" }}>
              <div className="grow"><div className="strong">Internet-exposed boost</div><div className="st-why">Assets reachable from the internet can be attacked by anyone. {stats.exposed} open vulnerabilities touch an exposed asset.</div></div>
              <div className="st-big" style={{ fontSize: 22 }}>+{pct(draft.exposedMultiplier - 1)}</div>
            </div>
            <Slider label="Internet-exposed boost" min={1} max={1.5} step={0.01} value={draft.exposedMultiplier} onChange={(v) => set("exposedMultiplier", r2(v))} />
            <Preview k="exposed" />
          </div>

          <div className="st-scard">
            <div className="row" style={{ gap: 10, alignItems: "flex-start" }}>
              <div className="grow"><div className="strong">EDR / controls discount</div><div className="st-why">EDR running on every affected device makes exploitation harder to land unnoticed. {stats.edr} of {open.length} open vulnerabilities qualify.</div></div>
              <div className="st-big" style={{ fontSize: 22 }}>−{pct(draft.controlDiscount)}</div>
            </div>
            <Slider label="EDR discount" min={0} max={0.5} step={0.01} value={draft.controlDiscount} onChange={(v) => set("controlDiscount", r2(v))} />
            <Preview k="edr" />
          </div>

          <div className="st-scard">
            <div className="row" style={{ gap: 10, alignItems: "flex-start" }}>
              <div className="grow"><div className="strong">SLA-overdue boost</div><div className="st-why">Past its <Link className="link" to="/configure/sla">SLA</Link>, a flaw rises a little so it doesn't sit forever. Keep it small: age breaks ties. {stats.sla} are overdue.</div></div>
              <Toggle label="SLA-overdue boost" on={draft.slaEnabled} onChange={(v) => set("slaEnabled", v)} />
            </div>
            <div style={disabled(draft.slaEnabled)}>
              <div className="row small"><span className="grow">Boost</span><b className="mono">+{pct(draft.slaBoost)}</b></div>
              <Slider label="SLA breach boost" min={0} max={0.25} step={0.01} value={draft.slaBoost} onChange={(v) => set("slaBoost", r2(v))} />
            </div>
            <Preview k="sla" />
          </div>
        </div>
        <div className="st-preview">
          {dirty ? (
            <>
              <Icon name="target" size={18} />
              <span><b>{current}</b> prioritized now</span>
              <Icon name="arrowRight" size={16} />
              <span><b>{next}</b> with all changes</span>
              <span className={delta > 0 ? "st-delta-up" : delta < 0 ? "st-delta-down" : "muted"}>({signed(delta)})</span>
              <span className="spacer" />
              <span className="muted small">{pct(next / Math.max(1, open.length))} of {open.length} open</span>
            </>
          ) : (
            <><Icon name="info" size={16} /><span>Move any setting to preview its effect, then apply.</span><span className="spacer" /><span className="muted small"><b>{current}</b> of {open.length} open prioritized today</span></>
          )}
        </div>
      </Section>

      <section className="st-sect">
        <button type="button" className="st-adv-toggle" onClick={() => setAdvanced(!advanced)} aria-expanded={advanced}>
          <Icon name={advanced ? "chevronDown" : "chevronRight"} size={16} />
          <span className="st-sect-title grow" style={{ textAlign: "left" }}>Advanced</span>
          <span className="muted small">{advChanged ? `${advChanged} changed from default` : "All at defaults"} · exploit maturity, asset context, compression, plan priorities, case ownership</span>
        </button>
        {advanced && (
          <div className="col" style={{ gap: 26, marginTop: 6 }}>
            <AdvBlock title="Exploit maturity" why="Boosts the threat by how far exploitation has come. Keep weaponized ≥ PoC ≥ unproven.">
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
            </AdvBlock>

            <AdvBlock title="Asset criticality" why={<>Each asset's level and business weight come from its node type's business-impact assessment (subscribers, services, data, regulation…), with vendor and site adjustments. <Link className="link" to="/configure/node-types">Node types{newTypes ? ` · ${newTypes} new` : ""}</Link></>}
              right={<Toggle label="Criticality from node types" on={draft.useNodeTypes} onChange={(v) => set("useNodeTypes", v)} />}>
              <div className="st-mult-grid">
                {["1", "2", "3", "4", "5"].map((lvl) => {
                  const v = draft.criticalityMultipliers[lvl] ?? 1;
                  return (
                    <div key={lvl} className="st-mini">
                      <span className="muted small">Level {lvl}{lvl === "5" ? " · crown jewel" : lvl === "1" ? " · minimal" : ""}</span>
                      <div className="v">{mult(v)}</div>
                      <Slider label={`Criticality level ${lvl} multiplier`} min={0.3} max={1.5} step={0.05} value={v} onChange={(nv) => set("criticalityMultipliers", { ...draft.criticalityMultipliers, [lvl]: r2(nv) })} />
                    </div>
                  );
                })}
              </div>
            </AdvBlock>

            <AdvBlock title="Environment" why="Discount for non-production assets. A vulnerability is scored by its most production-like affected asset.">
              <div className="st-mult-grid st-g3">
                <div className="st-mini"><div className="row"><span className="strong grow">Production</span><span className="v">×1.00</span></div><div className="faint xs">Always the reference</div></div>
                {(["uat", "dev"] as const).map((k) => (
                  <div key={k} className="st-mini">
                    <div className="row"><span className="strong grow">{k === "uat" ? "UAT / staging" : "Development"}</span><span className="v">{mult(draft.envWeights[k])}</span></div>
                    <Slider label={`${k} environment weight`} min={0.3} max={1} step={0.05} value={draft.envWeights[k]} onChange={(v) => set("envWeights", { ...draft.envWeights, [k]: r2(v) })} />
                  </div>
                ))}
              </div>
            </AdvBlock>

            <AdvBlock title="Blast radius" why={`More affected assets, more risk — log-scaled and capped. Now: 5 assets ${mult(blastAt(5))} · 15 assets ${mult(blastAt(15))} · ${draft.blastRadius.cap}+ assets ${mult(blastAt(draft.blastRadius.cap))}`}
              right={<Toggle label="Blast radius boost" on={draft.blastRadius.enabled} onChange={(v) => set("blastRadius", { ...draft.blastRadius, enabled: v })} />}>
              <div className="grid g2" style={disabled(draft.blastRadius.enabled)}>
                <SliderRow title="Maximum boost" value={`+${pct(draft.blastRadius.max)}`}>
                  <Slider label="Maximum blast radius boost" min={0} max={0.4} step={0.01} value={draft.blastRadius.max} onChange={(v) => set("blastRadius", { ...draft.blastRadius, max: r2(v) })} />
                </SliderRow>
                <SliderRow title="Full boost at (assets)" value={draft.blastRadius.cap}>
                  <Slider label="Assets for full blast radius boost" min={5} max={100} step={1} value={draft.blastRadius.cap} onChange={(v) => set("blastRadius", { ...draft.blastRadius, cap: Math.round(v) })} />
                </SliderRow>
              </div>
            </AdvBlock>

            <AdvBlock title="Line of business weight" why="Optional multiplier per line of business — ×1.00 means no effect."
              right={Object.keys(draft.lobWeights).length > 0 ? <button className="btn sm ghost" onClick={() => set("lobWeights", {})}>Reset all</button> : undefined}>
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
            </AdvBlock>

            <div className="grid g2">
              <SliderRow title="Combined context cap" desc={`Upper bound for the asset-context layer${stats.capped ? ` — reached by ${stats.capped} open vulnerabilities` : ""}`} value={mult(draft.contextCap)}>
                <Slider label="Context cap" min={1} max={2} step={0.05} value={draft.contextCap} onChange={(v) => set("contextCap", r2(v))} />
              </SliderRow>
              <SliderRow title="Approved risk exception discount" desc={<>An approved, unexpired <Link className="link" to="/remediation/exceptions">exception</Link> — {stats.exc} open covered</>} value={`−${pct(draft.exceptionDiscount)}`}>
                <Slider label="Exception discount" min={0} max={0.6} step={0.01} value={draft.exceptionDiscount} onChange={(v) => set("exceptionDiscount", r2(v))} />
              </SliderRow>
            </div>

            <AdvBlock title={`Compress scores above ${pts(SOFT_KNEE)}`} why={`Above ${pts(SOFT_KNEE)}, scores approach 100 smoothly instead of all capping at 100, so the very worst stay ranked. Off: a hard cap at 100.`}
              right={<Toggle label={`Compress scores above ${pts(SOFT_KNEE)}`} on={draft.softCeiling} onChange={(v) => set("softCeiling", v)} />} />

            <AdvBlock title="Plan priority thresholds" why="Standard deviations from the mean risk reduction of open plans; plans above each threshold get that priority.">
              {PLAN_LEVELS.map((l) => (
                <SliderRow key={l.key} value={sd(pt[l.key])}
                  title={<span className="row" style={{ gap: 10 }}><span className="st-dot" style={{ background: l.color }} />{l.label}</span>}
                  desc={`${share(l.key)} (default: ${sd(l.def)})`}>
                  <Slider label={`${l.label} plan threshold`} min={-3} max={3} step={0.1} value={pt[l.key]} onChange={(v) => set("planThresholds", { ...pt, [l.key]: Math.round(v * 10) / 10 })} />
                </SliderRow>
              ))}
              {ordered
                ? <div className="st-ok"><Icon name="check" size={16} /> Ordered correctly: critical ≥ high ≥ medium</div>
                : <div className="st-bad"><Icon name="alert" size={16} /> Must be ordered critical ≥ high ≥ medium before you can apply changes</div>}
              {planDist && (
                <div className="row wrap small muted" style={{ gap: 14 }}>
                  <span>Open plans:</span>
                  <span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: "var(--crit)" }} /><b className="mono">{planDist.critical}</b> critical</span>
                  <span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: "var(--high)" }} /><b className="mono">{planDist.high}</b> high</span>
                  <span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: "var(--med)" }} /><b className="mono">{planDist.medium}</b> medium</span>
                  <span className="row" style={{ gap: 6 }}><span className="st-dot" style={{ background: "var(--low)" }} /><b className="mono">{planDist.low}</b> low</span>
                </div>
              )}
            </AdvBlock>

            <AdvBlock title="Case ownership namespace" why="New remediation cases are assigned to the matching org unit of this type, and its owner is notified.">
              <div className="row wrap" style={{ gap: 12 }}>
                <Select style={{ width: 200 }} value={draft.ownershipNamespace} onChange={(v) => set("ownershipNamespace", v)} options={NAMESPACES.map((n) => ({ value: n, label: n }))} />
                <span className="muted small">
                  {(() => { const list = ous.filter((o) => o.type === draft.ownershipNamespace); const unowned = list.filter((o) => !o.ownerEmail).length; return `${list.length} org units${unowned ? ` · ${unowned} without an owner` : " · all owned"}`; })()}
                </span>
                <Link className="link small" to="/configure/ownership">Manage org units</Link>
              </div>
            </AdvBlock>
          </div>
        )}
      </section>
    </SettingsFrame>
  );
}

function AdvBlock({ title, why, right, children }: { title: ReactNode; why?: ReactNode; right?: ReactNode; children?: ReactNode }) {
  return (
    <div className="col" style={{ gap: 10 }}>
      <div className="row" style={{ alignItems: "flex-start", gap: 20 }}>
        <div className="grow"><div className="strong" style={{ fontSize: 15 }}>{title}</div>{why && <div className="st-sub" style={{ fontSize: 13.5 }}>{why}</div>}</div>
        {right}
      </div>
      {children}
    </div>
  );
}
