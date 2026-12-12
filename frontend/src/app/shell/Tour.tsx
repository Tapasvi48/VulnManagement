/**
 * Guided product tour: a spotlight on one element at a time with a popover card
 * ("From noise to a to-do list", 2 of 12). Targets are elements with data-tour="…".
 */
import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useRect, navigateTo } from "../ui/kit";
import { Icon } from "../ui/icons";
import { completeStep, onboardingSlice } from "./onboarding";

interface Step { target?: string; title: string; body: string; path?: string }
export const TOUR: Step[] = [
  { title: "Welcome to unified vulnerability management", body: "Every scanner and EDR you connect lands here. This tour walks through how findings become a short, owned list of fixes.", path: "/vulnerabilities" },
  { target: "funnel", title: "From noise to a to-do list", body: "The whole story in one line: raw findings, deduplicated to unique vulnerabilities, prioritized to the ones that carry real risk, then organized into remediation plans with step-by-step fixes. Every stage is automatic.", path: "/vulnerabilities" },
  { target: "kpis", title: "Your headline numbers", body: "Overall risk, what is still unresolved, how many critical findings exist and how many remediation cases are active. Click any tile to filter the table.", path: "/vulnerabilities" },
  { target: "sankey", title: "Where findings come from", body: "Each source on the left flows into the unified set and then into the prioritized set, so you can see which tools contribute signal and which add noise.", path: "/vulnerabilities" },
  { target: "tabs", title: "Four views of the same data", body: "Raw vulnerabilities, unified (deduplicated) records, the prioritized list above your risk threshold, and remediation plans.", path: "/vulnerabilities" },
  { target: "filters", title: "Slice it any way", body: "Search by CVE or title and filter by source, CVSS, severity, KEV status, line of business or owner.", path: "/vulnerabilities" },
  { target: "table", title: "Open any row for the full story", body: "Each vulnerability shows why it is prioritized (threat, asset context, controls), the affected assets and the fix.", path: "/vulnerabilities" },
  { target: "rail-remediation", title: "Cases and tickets", body: "Remediation plans become cases owned by a team. Send a case to Jira or ServiceNow and its status syncs back.", path: "/vulnerabilities" },
  { target: "rail-settings", title: "Make the scoring yours", body: "Adjust the threat balance, the KEV floor, the internet-exposure multiplier and the prioritization threshold, and preview the impact before applying.", path: "/vulnerabilities" },
  { target: "ask-ai", title: "Ask in plain language", body: "Ask things like ‘which critical vulnerabilities are internet exposed?’ and get an answer from your own data.", path: "/vulnerabilities" },
  { title: "Owners and alerts", body: "Assign owners to teams, accounts and integrations under Settings, and set alert rules that notify the right people when something new matches.", path: "/vulnerabilities" },
  { title: "You're all set", body: "Your Get started checklist on the rail tracks the remaining setup steps. You can replay this tour from your account menu.", path: "/vulnerabilities" },
];

let setOpenRef: ((i: number | null) => void) | null = null;
export function startTour() { setOpenRef?.(0); }

export function Tour() {
  const [i, setI] = useState<number | null>(null);
  const [el, setEl] = useState<Element | null>(null);
  useEffect(() => { setOpenRef = setI; return () => { setOpenRef = null; }; }, []);
  const step = i === null ? null : TOUR[i];
  useEffect(() => {
    if (!step) return;
    if (step.path && !window.location.hash.includes("vulnerabilities")) navigateTo(step.path);
    let tries = 0;
    const find = () => {
      const t = step.target ? document.querySelector(`[data-tour="${step.target}"]`) : null;
      if (t || tries > 20 || !step.target) { setEl(t); t?.scrollIntoView({ block: "center", behavior: "smooth" }); return; }
      tries++; setTimeout(find, 100);
    };
    find();
  }, [step]);
  const rect = useRect(el);
  useEffect(() => {
    if (i === null) return;
    const h = (e: KeyboardEvent) => { if (e.key === "Escape") finish(); if (e.key === "ArrowRight") next(); if (e.key === "ArrowLeft") back(); };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  });
  if (i === null || !step) return null;
  const finish = () => { setI(null); onboardingSlice.set((s) => ({ ...s, tourSeen: true })); completeStep("tour"); };
  const next = () => (i >= TOUR.length - 1 ? finish() : setI(i + 1));
  const back = () => i > 0 && setI(i - 1);

  const W = Math.min(380, window.innerWidth - 32);
  let style: React.CSSProperties = { left: "50%", top: "50%", transform: "translate(-50%,-50%)" };
  if (rect) {
    const below = rect.bottom + 16 + 260 < window.innerHeight;
    const left = Math.min(window.innerWidth - W - 16, Math.max(16, rect.left + rect.width / 2 - W / 2));
    style = rect.width < 80 && rect.left < 100
      ? { left: rect.right + 16, top: Math.min(window.innerHeight - 280, Math.max(16, rect.top - 40)) }
      : below ? { left, top: rect.bottom + 14 } : { left, top: Math.max(16, rect.top - 14 - 250) };
    // A target taller than the viewport: keep the card on screen, in the lower right corner.
    if (!(rect.width < 80 && rect.left < 100) && rect.height > window.innerHeight - 300) style = { right: 24, bottom: 24 };
  }
  return createPortal(
    <>
      {rect ? <div className="tour-hl" style={{ left: rect.left - 6, top: rect.top - 6, width: rect.width + 12, height: rect.height + 12 }} /> : <div className="tour-scrim" />}
      <div className="tour-pop" style={style} role="dialog" aria-label="Product tour">
        <div className="bar"><div style={{ width: `${((i + 1) / TOUR.length) * 100}%` }} /></div>
        <div style={{ padding: "18px 20px 6px" }}>
          <div className="row"><h3 className="grow" style={{ fontSize: 18 }}>{step.title}</h3><button className="icon-btn sm" onClick={finish} aria-label="Close tour"><Icon name="x" size={14} /></button></div>
          <p style={{ marginTop: 10, color: "var(--ink-2)", lineHeight: 1.6 }}>{step.body}</p>
        </div>
        <div className="row" style={{ padding: "12px 14px 14px" }}>
          <button className="btn" onClick={back} disabled={i === 0} style={{ color: "var(--accent)", borderColor: "var(--accent)" }}>Back</button>
          <span className="grow muted" style={{ textAlign: "center" }}>{i + 1} of {TOUR.length}</span>
          <button className="btn lime" onClick={next}>{i === TOUR.length - 1 ? "Finish" : "Next"}</button>
        </div>
      </div>
    </>,
    document.body
  );
}
