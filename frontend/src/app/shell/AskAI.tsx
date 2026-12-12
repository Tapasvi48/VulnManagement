/**
 * "Ask AI" assistant. Answers common questions from the data in this workspace with a
 * small set of intents; every answer links to the view it was computed from.
 */
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Drawer, navigateTo } from "../ui/kit";
import { Icon } from "../ui/icons";
import { assetsSlice, casesSlice, riskSlice, scoreAll, vulnsSlice, ticketsSlice, ousSlice, portfolioRisk100, personName, compact, fmtRisk } from "../data/core";

interface Msg { who: "me" | "ai"; body: ReactNode }
const SUGGESTIONS = [
  "Which critical vulnerabilities are internet exposed?",
  "What should we fix first?",
  "Which cases are overdue?",
  "How many KEV vulnerabilities are open?",
  "Which team has the most risk?",
  "Summarize our posture",
];

function Link({ to, children }: { to: string; children: ReactNode }) {
  return <button className="link" onClick={() => navigateTo(to)}>{children}</button>;
}

function answer(q: string): ReactNode {
  const s = q.toLowerCase();
  const scored = scoreAll(vulnsSlice.get(), assetsSlice.get(), riskSlice.get());
  const open = scored.filter((v) => v.status !== "resolved");
  const assets = new Map(assetsSlice.get().map((a) => [a.id, a]));
  if (/(internet|exposed|public)/.test(s)) {
    const list = open.filter((v) => v.score.exposed && (v.severity === "Critical" || /critical/.test(s) === false)).sort((a, b) => b.score.risk - a.score.risk).slice(0, 6);
    return <>
      <p><b>{open.filter((v) => v.score.exposed && v.severity === "Critical").length}</b> critical vulnerabilities sit on at least one internet-exposed asset. The riskiest:</p>
      <ul>{list.map((v) => <li key={v.id}><Link to={`/vulnerabilities/${v.id}`}>{v.cve}</Link> · {v.product} · risk {fmtRisk(v.score.risk)}/100 · {v.assetIds.filter((id) => assets.get(id)?.public).length} exposed assets</li>)}</ul>
    </>;
  }
  if (/(first|priorit|top|fix)/.test(s)) {
    const cases = casesSlice.get().filter((c) => c.status === "open").slice(0, 5);
    return <>
      <p>These remediation plans remove the most risk for the effort:</p>
      <ol>{cases.map((c) => <li key={c.id}><Link to={`/remediation/cases/${c.id}`}>{c.title}</Link> · {c.assetIds.length} assets · {c.priority}</li>)}</ol>
      <p className="muted small">Ranked by risk reduction under your current risk configuration.</p>
    </>;
  }
  if (/(overdue|late|due|sla)/.test(s)) {
    const now = Date.now();
    const late = casesSlice.get().filter((c) => c.status !== "resolved" && new Date(c.dueDate).getTime() < now);
    return <>
      <p><b>{late.length}</b> cases are past their due date.</p>
      <ul>{late.slice(0, 6).map((c) => <li key={c.id}><Link to={`/remediation/cases/${c.id}`}>{c.id}</Link> · {c.title} · owner {personName(c.owner)}</li>)}</ul>
    </>;
  }
  if (/kev|known exploited/.test(s)) {
    const k = open.filter((v) => v.kev);
    return <p><b>{k.length}</b> open vulnerabilities are in the CISA KEV catalog, across {new Set(k.flatMap((v) => v.assetIds)).size} assets. <Link to="/vulnerabilities?kev=1">Show them</Link>.</p>;
  }
  if (/(team|owner|who)/.test(s)) {
    const by = new Map<string, number>();
    for (const v of open) for (const id of v.assetIds) { const ou = assets.get(id)?.ou; if (ou) by.set(ou, (by.get(ou) ?? 0) + v.score.risk); }
    const ous = ousSlice.get();
    const rows = [...by.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
    return <>
      <p>Risk carried by each team (sum of open risk points, each vulnerability scored out of 100, on their assets):</p>
      <ol>{rows.map(([id, r]) => <li key={id}>{ous.find((o) => o.id === id)?.name ?? id} · {compact(Math.round(r * 100))} risk points</li>)}</ol>
    </>;
  }
  const t = ticketsSlice.get();
  return <>
    <p>Overall risk is <b>{portfolioRisk100(scored)}/100</b>. There are <b>{compact(open.length)}</b> unresolved vulnerabilities, <b>{open.filter((v) => v.score.prioritized).length}</b> above your prioritization threshold, and <b>{t.filter((x) => x.status !== "Done").length}</b> open tickets.</p>
    <p>Most of the risk comes from {[...new Set(open.sort((a, b) => b.score.risk - a.score.risk).slice(0, 8).map((v) => v.product))].slice(0, 3).join(", ")}. <Link to="/vulnerabilities?tab=prioritized">Open the prioritized list</Link>.</p>
  </>;
}

export function AskAI({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [q, setQ] = useState("");
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { end.current?.scrollIntoView({ behavior: "smooth" }); }, [msgs]);
  const ask = (text: string) => {
    if (!text.trim()) return;
    setMsgs((m) => [...m, { who: "me", body: text }, { who: "ai", body: answer(text) }]);
    setQ("");
  };
  return (
    <Drawer open={open} onClose={onClose} title={<span className="row"><Icon name="sparkle" size={18} style={{ color: "var(--pink)" }} /> Ask AI</span>} sub="Answers come from the data in this workspace.">
      <div className="col" style={{ gap: 10, flex: 1 }}>
        {msgs.length === 0 && (
          <div className="col" style={{ gap: 8 }}>
            <div className="muted">Try one of these:</div>
            {SUGGESTIONS.map((s) => <button key={s} className="btn" style={{ justifyContent: "flex-start", height: "auto", padding: "10px 12px", whiteSpace: "normal", textAlign: "left" }} onClick={() => ask(s)}>{s}</button>)}
          </div>
        )}
        {msgs.map((m, i) => <div key={i} className={`chat-msg ${m.who}`}>{m.body}</div>)}
        <div ref={end} />
      </div>
      <form className="row" style={{ position: "sticky", bottom: -18, background: "var(--surface)", padding: "10px 0 18px", marginBottom: -18, borderTop: msgs.length ? "1px solid var(--line)" : undefined }} onSubmit={(e) => { e.preventDefault(); ask(q); }}>
        <input className="input" placeholder="Ask about your vulnerabilities, assets or cases…" value={q} onChange={(e) => setQ(e.target.value)} autoFocus />
        <button className="btn primary" type="submit" aria-label="Send"><Icon name="send" size={16} /></button>
      </form>
    </Drawer>
  );
}
