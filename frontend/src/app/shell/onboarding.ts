/** Onboarding checklist state, shared by the rail badge, Home and the Get started page. */
import { createSlice } from "../data/store";

export interface OnboardingStep { id: string; title: string; body: string; to: string; done: boolean; cta: string }
type Onboarding = { steps: OnboardingStep[]; tourSeen: boolean; dismissed: boolean };
const seedOnboarding = (): Onboarding => ({
  tourSeen: false,
  dismissed: false,
  steps: [
    { id: "connect", title: "Connect a scanner or EDR", body: "Bring in findings from CrowdStrike, Tenable, Qualys, SentinelOne or Wiz.", to: "/integrations", done: true, cta: "Open integrations" },
    { id: "lob", title: "Map assets to lines of business", body: "Group assets so owners and SLAs follow the business.", to: "/lobs", done: true, cta: "Review lines of business" },
    { id: "risk", title: "Tune risk scoring", body: "Balance technical impact against exploitation likelihood and set the prioritization threshold.", to: "/configure/risk", done: false, cta: "Open risk configuration" },
    { id: "owners", title: "Assign owners to org units", body: "Cases route to the owner of the matching team, account or integration.", to: "/configure/ownership", done: false, cta: "Set owners" },
    { id: "jira", title: "Connect ticketing and map statuses", body: "Choose a Jira or ServiceNow workflow and map its resolutions.", to: "/configure/jira", done: false, cta: "Map Jira statuses" },
    { id: "ticket", title: "Raise your first ticket", body: "Open a remediation plan and send it to the owner's queue.", to: "/vulnerabilities?tab=remediation", done: false, cta: "Pick a plan" },
    { id: "alert", title: "Create an alert rule", body: "Get notified when an internet-exposed asset gets a KEV vulnerability.", to: "/alerts/rules", done: false, cta: "Create a rule" },
    { id: "tour", title: "Take the product tour", body: "Two minutes on how raw findings become a to-do list.", to: "/vulnerabilities", done: false, cta: "Start the tour" },
  ],
});
/** Live mode: nothing done yet (the demo marks the first steps as done). */
export const onboardingSlice = createSlice<Onboarding>("onboarding", seedOnboarding, { live: () => { const o = seedOnboarding(); return { ...o, steps: o.steps.map((x) => ({ ...x, done: false })) }; } });
export function completeStep(id: string) {
  onboardingSlice.set((s) => ({ ...s, steps: s.steps.map((x) => (x.id === id ? { ...x, done: true } : x)) }));
}
