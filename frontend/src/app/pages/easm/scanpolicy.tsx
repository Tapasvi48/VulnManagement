import { useState } from "react";
import { Toggle, useToast, Seg } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { personName, currentUser } from "../../data/core";
import { policiesSlice, POLICY_STEPS, POLICY_DEFAULTS, logEa, type Policy, type PolicyValue } from "../../data/easm";
import { isRemote, easmFetch } from "../../live/easm";
import { agoShort } from "./common";

/* ------------------------------------------------------------------ scan policies */
export function PolicyEditor({ which }: { which: "ondemand" | "weekly" }) {
  const toast = useToast();
  const all = policiesSlice.use();
  const [draft, setDraft] = useState<Policy>(() => ({ ...all[which] }));
  const dirty = JSON.stringify(draft) !== JSON.stringify(all[which]);
  const set = (k: string, v: PolicyValue) => setDraft((d) => ({ ...d, [k]: v }));
  const save = async () => {
    if (isRemote()) { const r = await easmFetch("/policies", { method: "PUT", body: { [which]: draft } }); if (!r.ok) return toast(r.error ?? "Save failed", "alert"); }
    policiesSlice.set((p) => ({ ...p, [which]: draft, updatedAt: new Date().toISOString(), updatedBy: currentUser() }));
    logEa("policy.save", which); toast("Scan policy saved — the next run uses it", "check");
  };
  return (
    <>
      <div className="row wrap">
        <span className="small muted">{which === "ondemand" ? "Used by Scan now, seed-added and scheduled per-seed runs." : "Used by the weekly re-scan of every enabled seed (Settings → Pipeline → Weekly scan policy)."} Last changed {agoShort(all.updatedAt)} by {personName(all.updatedBy)}.</span>
        <span className="spacer" />
        <button className="btn" onClick={() => setDraft({ ...POLICY_DEFAULTS, ...(which === "weekly" ? { ports: "auto" } : {}) })}><Icon name="reset" size={14} />Defaults</button>
        <button className="btn" disabled={!dirty} onClick={() => setDraft({ ...all[which] })}>Discard</button>
        <button className="btn primary" disabled={!dirty} onClick={() => void save()}><Icon name="check" size={14} />Save policy</button>
      </div>
      <div className="ea-steps">
        {POLICY_STEPS.map((s, i) => {
          const v = draft[s.key];
          const on = s.type === "tools" ? Array.isArray(v) && v.length > 0 : s.type === "bool" ? !!v : s.type === "deep" ? v !== "off" : true;
          return (
            <div key={s.key} className={`ea-flow-step ${on ? "" : "off"}`}>
              <span className="ea-phase-n">{i + 1}</span>
              <div className="grow minw0">
                <div className="row"><b>{s.label}</b><span className="spacer" />{s.type === "bool" && <Toggle on={!!v} onChange={(x) => set(s.key, x)} label={s.label} />}</div>
                <div className="small muted">{s.what}</div>
                {s.type === "tools" && <div className="row wrap" style={{ gap: 6, marginTop: 6 }}>{s.tools!.map((t) => { const sel = Array.isArray(v) && v.includes(t); return <button key={t} className={`ea-chipt ${sel ? "on" : ""}`} onClick={() => set(s.key, sel ? (v as string[]).filter((x) => x !== t) : [...(Array.isArray(v) ? v : []), t])}>{sel && <Icon name="check" size={12} />}{t}</button>; })}</div>}
                {s.type === "ports" && <div style={{ marginTop: 6 }}><Seg size="sm" value={String(v ?? "top")} onChange={(x) => set(s.key, x)} options={[{ value: "top", label: "Top 1000" }, { value: "auto", label: "Automatic" }, { value: "full", label: "All 65,535" }]} /></div>}
                {s.type === "deep" && <div style={{ marginTop: 6 }}><Seg size="sm" value={String(v ?? "due")} onChange={(x) => set(s.key, x)} options={[{ value: "off", label: "Off" }, { value: "due", label: "When due" }, { value: "always", label: "Every run" }]} /></div>}
              </div>
            </div>
          );
        })}
      </div>
    </>
  );
}
