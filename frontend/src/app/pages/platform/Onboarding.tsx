import { useNavigate } from "react-router-dom";
import { PageHeader, Card, Callout, useToast, cx } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { onboardingSlice, completeStep } from "../../shell/onboarding";
import { startTour } from "../../shell/Tour";

const CONCEPTS = [
  { icon: "layers", tone: "violet", title: "Unified vulnerabilities", body: "Findings from every scanner and EDR are deduplicated into one record per vulnerability, with each source and affected asset kept as evidence.", to: "/vulnerabilities?tab=unified", cta: "See unified records" },
  { icon: "target", tone: "crit", title: "Risk scoring", body: "Each vulnerability gets a risk score out of 100 from threat (impact versus exploitation likelihood, with a KEV floor), asset context (criticality, internet exposure) and compensating controls.", to: "/configure/risk", cta: "Tune the model" },
  { icon: "checkCircle", tone: "accent", title: "Remediation cases", body: "Prioritized vulnerabilities that share a fix are grouped into one case with steps, a due date and a ticket, so owners work a short list instead of thousands of findings.", to: "/remediation", cta: "Open cases" },
  { icon: "users", tone: "info", title: "Ownership", body: "Assets roll up to teams, accounts and integrations. Each org unit has an owner and a ticketing workflow, so cases route to the right queue automatically.", to: "/configure/ownership", cta: "Assign owners" },
];

export function OnboardingPage() {
  const ob = onboardingSlice.use();
  const nav = useNavigate();
  const toast = useToast();
  const done = ob.steps.filter((s) => s.done).length;
  const totalSteps = ob.steps.length;
  const pct = totalSteps ? done / totalSteps : 0;
  const r = 50, C = 2 * Math.PI * r;
  const next = ob.steps.find((s) => !s.done);

  const tour = () => { nav("/vulnerabilities"); setTimeout(() => startTour(), 150); };
  const go = (id: string, to: string) => { if (id === "tour") tour(); else nav(to); };
  const setDone = (id: string, v: boolean) => {
    onboardingSlice.set((s) => ({ ...s, steps: s.steps.map((x) => (x.id === id ? { ...x, done: v } : x)) }));
    if (v) completeStep(id);
    toast(v ? "Step marked done" : "Step reopened");
  };

  return (
    <div className="page narrow">
      <PageHeader title="Get started" />

      <Card pad>
        <div className="row" style={{ gap: 28, flexWrap: "wrap" }}>
          <div className="pf-ring" aria-label={`${done} of ${totalSteps} steps done`}>
            <svg width="120" height="120" viewBox="0 0 120 120">
              <circle cx="60" cy="60" r={r} fill="none" stroke="var(--surface-3)" strokeWidth="11" />
              <circle cx="60" cy="60" r={r} fill="none" stroke="var(--accent)" strokeWidth="11" strokeLinecap="round" strokeDasharray={`${pct * C} ${C}`} style={{ transition: "stroke-dasharray .3s" }} />
            </svg>
            <div className="lbl"><div><div className="num" style={{ fontSize: 26, fontWeight: 700 }}>{done}/{totalSteps}</div><div className="xs muted">steps done</div></div></div>
          </div>
          <div className="grow" style={{ minWidth: 260 }}>
            <h2 style={{ fontSize: 22 }}>{done === totalSteps ? "Your workspace is set up" : "Set up your workspace"}</h2>
            <p className="muted" style={{ marginTop: 6, maxWidth: 560 }}>
              {done === totalSteps
                ? "Every setup step is done. Findings flow in, risk is scored your way, owners get tickets and alerts watch for what matters."
                : `A few steps turn raw scanner output into an owned, prioritized list of fixes. ${totalSteps - done} step${totalSteps - done === 1 ? "" : "s"} left.`}
            </p>
            {next && <button className="btn primary" style={{ marginTop: 14 }} onClick={() => go(next.id, next.to)}>Next: {next.title} <Icon name="arrowRight" size={15} /></button>}
          </div>
        </div>
      </Card>

      <Card title="Setup checklist" sub="Steps complete themselves when you do them; you can also mark them by hand.">
        <div style={{ margin: "0 -20px -18px" }}>
          {ob.steps.map((s, i) => (
            <div key={s.id} className={cx("pf-step", s.done && "done")}>
              <button className={cx("pf-check", s.done && "done")} onClick={() => setDone(s.id, !s.done)} aria-label={s.done ? `Mark “${s.title}” not done` : `Mark “${s.title}” done`}><Icon name="check" size={14} stroke={2.6} /></button>
              <div className="grow" style={{ minWidth: 0 }}>
                <div className="row" style={{ gap: 8 }}><span className="xs faint num">{i + 1}</span><span className="strong title">{s.title}</span></div>
                <div className="small muted" style={{ marginTop: 2 }}>{s.body}</div>
              </div>
              <div className="row" style={{ gap: 6, flex: "none" }}>
                {!s.done && <button className="btn sm ghost" onClick={() => setDone(s.id, true)}>Mark done</button>}
                <button className={cx("btn sm", !s.done && s.id === next?.id && "primary")} onClick={() => go(s.id, s.to)}>{s.cta} <Icon name="arrowRight" size={13} /></button>
              </div>
            </div>
          ))}
        </div>
      </Card>

      <section className="card pf-tour" style={{ padding: "20px 22px" }}>
        <div className="row" style={{ gap: 18, flexWrap: "wrap" }}>
          <div className="pf-concept" style={{ padding: 0 }}><div className="ico tone-accent" style={{ width: 48, height: 48 }}><Icon name="play" size={22} /></div></div>
          <div className="grow" style={{ minWidth: 240 }}>
            <h3 style={{ fontSize: 17 }}>Take the product tour</h3>
            <p className="muted" style={{ marginTop: 4 }}>Two minutes on how raw findings become a short, owned to-do list: the funnel, risk scoring, the four views and where to tune the model.{ob.tourSeen ? " You have seen it before; it's worth a replay after changing the risk settings." : ""}</p>
          </div>
          <button className="btn lime lg" onClick={tour}><Icon name="play" size={16} /> {ob.tourSeen ? "Replay the tour" : "Start the tour"}</button>
        </div>
      </section>

      <div>
        <div className="section-label" style={{ marginBottom: 10 }}>Key concepts</div>
        <div className="grid g2">
          {CONCEPTS.map((c) => (
            <Card key={c.title} className="pf-concept hover" onClick={() => nav(c.to)}>
              <div className={`ico tone-${c.tone}`}><Icon name={c.icon} size={20} /></div>
              <h3 style={{ fontSize: 15 }}>{c.title}</h3>
              <p className="small muted" style={{ lineHeight: 1.6 }}>{c.body}</p>
              <span className="link small row" style={{ gap: 4, marginTop: "auto" }}>{c.cta} <Icon name="arrowRight" size={13} /></span>
            </Card>
          ))}
        </div>
      </div>

      <Callout tone="info" icon="info" title="This workspace runs on sample data">
        Assets, findings, tickets and alerts are a realistic demo telecom estate, and everything you change is saved in this browser. To start over, open your account menu (the avatar at the bottom of the left rail) and choose <b>Reset demo data</b>.
      </Callout>
    </div>
  );
}
