import { useMemo, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import {
  PageHeader, Card, Kpi, Avatar, Seg, SearchInput, FilterChip, Drawer, Field, Select, EmptyState, Badge, Tag,
  useToast, copyText, toCsv,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { ago, fmtDate, personName, useScoredVulns, currentUser } from "../../data/core";
import { uid } from "../../data/store";
import {
  frameworksSlice, frameworkStats, reqStatus, useQueryCtx, cachedQuery, runQuery, currentCtx, REQ_STATUS_LABEL,
  type Framework, type Requirement, type ReqStatus,
} from "../../data/platform";
import { QueryText, ReqStatusPill, RiskPill } from "./common";

const STATUS_COLOR: Record<ReqStatus, string> = { pass: "var(--low)", fail: "var(--crit)", unknown: "var(--med)", na: "var(--line-2)" };

function patchReq(fwId: string, reqId: string, changes: Partial<Requirement>) {
  frameworksSlice.set((l) => l.map((f) => f.id !== fwId ? f : { ...f, requirements: f.requirements.map((r) => (r.id === reqId ? { ...r, ...changes } : r)) }));
}

function PassBar({ stats }: { stats: ReturnType<typeof frameworkStats> }) {
  const t = Math.max(1, stats.total);
  return (
    <div className="pf-pass-bar" title={`${stats.pass} pass · ${stats.fail} fail · ${stats.unknown} unknown · ${stats.na} n/a`}>
      <div style={{ width: `${(stats.pass / t) * 100}%`, background: STATUS_COLOR.pass }} />
      <div style={{ width: `${(stats.fail / t) * 100}%`, background: STATUS_COLOR.fail }} />
      <div style={{ width: `${(stats.unknown / t) * 100}%`, background: STATUS_COLOR.unknown }} />
    </div>
  );
}

export function CompliancePage() {
  const fws = frameworksSlice.use();
  const ctx = useQueryCtx();
  const nav = useNavigate();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [cat, setCat] = useState<string[]>([]);
  const stats = useMemo(() => fws.map((f) => ({ f, s: frameworkStats(f, ctx) })), [fws, ctx]);
  const totals = stats.reduce((acc, { s }) => ({ pass: acc.pass + s.pass, fail: acc.fail + s.fail, unknown: acc.unknown + s.unknown, applicable: acc.applicable + s.applicable }), { pass: 0, fail: 0, unknown: 0, applicable: 0 });
  const shown = stats.filter(({ f }) => (!cat.length || cat.includes(f.category)) && (!q || `${f.name} ${f.short} ${f.description}`.toLowerCase().includes(q.toLowerCase())));
  const cats = [...new Set(fws.map((f) => f.category))];

  return (
    <div className="page pf-page">
      <PageHeader title="Compliance" actions={
        <button className="btn" onClick={async () => {
          const ok = await copyText(toCsv(stats.map(({ f, s }) => ({ framework: f.name, version: f.version, owner: f.owner, passing: `${s.pct}%`, pass: s.pass, fail: s.fail, unknown: s.unknown, notApplicable: s.na, lastReview: f.lastReview }))));
          toast(ok ? "Copied framework summary as CSV" : "Clipboard is not available here", ok ? "copy" : "info");
        }}><Icon name="copy" size={16} /> Copy as CSV</button>
      } />
      <div className="grid g4">
        <Kpi value={fws.length} label="Frameworks tracked" icon="file" tone="info" />
        <Kpi value={`${totals.applicable ? Math.round((totals.pass / totals.applicable) * 100) : 0}%`} label="Requirements passing" icon="checkCircle" tone="low" meta={`${totals.pass} of ${totals.applicable} applicable`} />
        <Kpi value={totals.fail} label="Failing requirements" icon="triangle" tone="crit" meta="Evidence queries with violations" />
        <Kpi value={totals.unknown} label="Need evidence" icon="info" tone="med" meta="Status unknown" />
      </div>

      <Card title="Frameworks" sub="Each requirement links to an evidence query that runs against your live asset and vulnerability data." actions={
        <div className="row wrap" style={{ gap: 8, justifyContent: "flex-end" }}>
          <SearchInput value={q} onChange={setQ} placeholder="Search frameworks" style={{ width: 220, maxWidth: "100%" }} />
          <FilterChip label="Category" options={cats} selected={cat} onChange={setCat} />
        </div>
      }>
        <div className="card flat" style={{ overflow: "hidden", margin: "0 -4px" }}>
          <div className="pf-fw head"><span>Framework</span><span>Passing</span><span className="hide-sm">Failing</span><span className="hide-sm">Owner</span><span className="hide-sm">Last review</span><span /></div>
          {shown.map(({ f, s }) => (
            <div key={f.id} className="pf-fw" onClick={() => nav(`/compliance/${f.id}`)} role="link" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && nav(`/compliance/${f.id}`)}>
              <div style={{ minWidth: 0 }}>
                <div className="row" style={{ gap: 8 }}><span className="strong ellipsis">{f.name}</span></div>
                <div className="xs muted ellipsis">{f.category} · v{f.version} · {f.requirements.length} requirements</div>
              </div>
              <div className="row" style={{ gap: 10 }}><div className="grow"><PassBar stats={s} /></div><span className="num strong small" style={{ minWidth: 36, textAlign: "right" }}>{s.pct}%</span></div>
              <div className="hide-sm">{s.fail ? <Badge tone="crit">{s.fail} failing</Badge> : <Badge tone="low">None</Badge>}</div>
              <div className="hide-sm row" style={{ gap: 8, minWidth: 0 }}><Avatar name={personName(f.owner)} size="sm" /><span className="small ellipsis">{personName(f.owner)}</span></div>
              <div className="hide-sm small muted" title={fmtDate(f.lastReview)}>{ago(f.lastReview)}</div>
              <Icon name="chevronRight" size={16} style={{ color: "var(--ink-4)" }} />
            </div>
          ))}
          {!shown.length && <EmptyState icon="file" title="No frameworks match" body="Clear the search or category filter." />}
        </div>
      </Card>
    </div>
  );
}

export function FrameworkPage() {
  const { frameworkId } = useParams();
  const fws = frameworksSlice.use();
  const f = fws.find((x) => x.id === frameworkId);
  const nav = useNavigate();
  if (!f) {
    return (
      <div className="page pf-page">
        <PageHeader title="Framework not found" crumbs={[{ label: "Compliance", to: "/compliance" }]} />
        <Card pad><EmptyState icon="file" title="This framework does not exist" action={<button className="btn" onClick={() => nav("/compliance")}>Back to compliance</button>} /></Card>
      </div>
    );
  }
  return <FrameworkView f={f} />;
}

function FrameworkView({ f }: { f: Framework }) {
  const ctx = useQueryCtx();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState<ReqStatus | "all">("all");
  const [q, setQ] = useState("");
  const [sections, setSections] = useState<string[]>([]);
  const [aiOnly, setAiOnly] = useState(false);
  const stats = useMemo(() => frameworkStats(f, ctx), [f, ctx]);
  const reqId = params.get("req");
  const current = f.requirements.find((r) => r.id === reqId);
  const counts = { all: stats.total, pass: stats.pass, fail: stats.fail, unknown: stats.unknown, na: stats.na };
  const rows = stats.rows.filter(({ q: r, status }) =>
    (filter === "all" || status === filter) && (!sections.length || sections.includes(r.section)) && (!aiOnly || r.ai) &&
    (!q || `${r.code} ${r.title} ${r.description}`.toLowerCase().includes(q.toLowerCase())));
  const r = 52, C = 2 * Math.PI * r;

  return (
    <div className="page pf-page">
      <PageHeader title={f.short} crumbs={[{ label: "Compliance", to: "/compliance" }]} actions={<>
        <button className="btn" onClick={async () => {
          const ok = await copyText(toCsv(stats.rows.map(({ q: x, status, count }) => ({ code: x.code, requirement: x.title, section: x.section, status: REQ_STATUS_LABEL[status], evidenceQuery: x.query ?? "", liveCount: count ?? "", evidenceItems: x.evidence.length, notes: x.notes, reviewed: x.reviewedAt ?? "" }))));
          toast(ok ? `Copied ${stats.rows.length} requirements as CSV` : "Clipboard is not available here", ok ? "copy" : "info");
        }}><Icon name="copy" size={16} /> Copy as CSV</button>
        <button className="btn primary" onClick={() => { frameworksSlice.set((l) => l.map((x) => x.id === f.id ? { ...x, lastReview: new Date().toISOString() } : x)); toast(`${f.short} marked reviewed`); }}><Icon name="checkCircle" size={16} /> Mark framework reviewed</button>
      </>} />

      <Card pad>
        <div className="row" style={{ gap: 28, alignItems: "center", flexWrap: "wrap" }}>
          <div className="pf-ring" aria-label={`${stats.pct}% passing`}>
            <svg width="120" height="120" viewBox="0 0 120 120">
              <circle cx="60" cy="60" r={r} fill="none" stroke="var(--surface-3)" strokeWidth="12" />
              <circle cx="60" cy="60" r={r} fill="none" stroke="var(--low)" strokeWidth="12" strokeLinecap="round" strokeDasharray={`${(stats.pct / 100) * C} ${C}`} />
            </svg>
            <div className="lbl"><div><div className="num" style={{ fontSize: 26, fontWeight: 700 }}>{stats.pct}%</div><div className="xs muted">passing</div></div></div>
          </div>
          <div className="grow" style={{ minWidth: 260 }}>
            <h2 style={{ fontSize: 20 }}>{f.name}</h2>
            <p className="muted" style={{ marginTop: 4 }}>{f.description}</p>
            <div className="row wrap" style={{ gap: 16, marginTop: 12 }}>
              <span className="row small" style={{ gap: 6 }}><Avatar name={personName(f.owner)} size="sm" /> Owner: <b>{personName(f.owner)}</b></span>
              <span className="small muted">Version {f.version}</span>
              <span className="small muted">Last reviewed {ago(f.lastReview)}</span>
              <Tag>{f.category}</Tag>
            </div>
          </div>
          <div className="grid g2" style={{ gap: 10, minWidth: 260 }}>
            {(["pass", "fail", "unknown", "na"] as ReqStatus[]).map((s) => (
              <button key={s} className="card flat hover" style={{ padding: "10px 14px", textAlign: "left", cursor: "pointer", borderColor: filter === s ? "var(--ink-3)" : undefined }} onClick={() => setFilter(filter === s ? "all" : s)}>
                <div className="num" style={{ fontSize: 22, fontWeight: 650, color: s === "na" ? "var(--ink-3)" : STATUS_COLOR[s] }}>{counts[s]}</div>
                <div className="xs muted">{REQ_STATUS_LABEL[s]}</div>
              </button>
            ))}
          </div>
        </div>
      </Card>

      <div className="row wrap" style={{ gap: 10 }}>
        <Seg value={filter} onChange={setFilter} options={(["all", "pass", "fail", "unknown", "na"] as const).map((s) => ({ value: s, label: <>{s === "all" ? "All" : REQ_STATUS_LABEL[s]} <span className="chip-count">{counts[s]}</span></> }))} />
        <div className="spacer" />
        <label className="row small" style={{ gap: 6, cursor: "pointer" }}><input type="checkbox" className="checkbox" checked={aiOnly} onChange={(e) => setAiOnly(e.target.checked)} /> AI identity controls only</label>
        <FilterChip label="Section" options={f.sections} selected={sections} onChange={setSections} />
        <SearchInput value={q} onChange={setQ} placeholder="Search requirements" style={{ width: 230 }} />
      </div>

      <div className="card" style={{ overflow: "hidden" }}>
        {f.sections.map((sec) => {
          const list = rows.filter((x) => x.q.section === sec);
          if (!list.length) return null;
          const all = stats.rows.filter((x) => x.q.section === sec);
          return (
            <div key={sec}>
              <div className="pf-section-head"><span className="grow">{sec}</span><span className="xs muted" style={{ fontWeight: 500 }}>{all.filter((x) => x.status === "pass").length} of {all.filter((x) => x.status !== "na").length} passing</span></div>
              {list.map(({ q: req, status, count, error, noData }) => (
                <div key={req.id} className="pf-req" onClick={() => setParams({ req: req.id }, { replace: true })} role="button" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && setParams({ req: req.id }, { replace: true })}>
                  <span className="mono small strong">{req.code}</span>
                  <div style={{ minWidth: 0 }}>
                    <div className="strong small ellipsis">{req.title}{req.ai && <span className="badge tone-pink" style={{ marginLeft: 8, height: 18, fontSize: 10.5 }}>AI</span>}</div>
                    <div className="xs muted ellipsis">{req.description}</div>
                  </div>
                  <div className="small">
                    {req.query ? (error ? <span style={{ color: "var(--crit)" }}>Query error</span> : noData ? <span className="faint">No data yet</span> : (
                      <span className="row" style={{ gap: 6 }}><Icon name="search" size={13} style={{ color: "var(--ink-4)" }} /><b className="num">{count}</b><span className="muted">{req.expect === "some" ? "in scope" : count === 1 ? "violation" : "violations"}</span></span>
                    )) : <span className="faint">{req.evidence.length ? `${req.evidence.length} evidence item${req.evidence.length === 1 ? "" : "s"}` : "Manual"}</span>}
                  </div>
                  <span className="row" style={{ gap: 6 }}><ReqStatusPill status={status} />{req.query && req.auto && <span className="xs faint" title="Status follows the evidence query">auto</span>}</span>
                  <Icon name="chevronRight" size={16} style={{ color: "var(--ink-4)" }} />
                </div>
              ))}
            </div>
          );
        })}
        {!rows.length && <EmptyState icon="filter" title="No requirements match" body="Change the status filter or search." />}
      </div>

      {current && <RequirementDrawer f={f} req={current} onClose={() => setParams({}, { replace: true })} />}
    </div>
  );
}

function RequirementDrawer({ f, req, onClose }: { f: Framework; req: Requirement; onClose: () => void }) {
  const ctx = useQueryCtx();
  const nav = useNavigate();
  const toast = useToast();
  const eff = reqStatus(req, ctx);
  const result = req.query ? cachedQuery(req.query, ctx) : null;
  const scored = useScoredVulns();
  const riskOf = useMemo(() => new Map(scored.map((v) => [v.id, v.score.risk])), [scored]);
  const [notes, setNotes] = useState(req.notes);
  const [editQuery, setEditQuery] = useState(false);
  const [queryDraft, setQueryDraft] = useState(req.query ?? "FIND UnifiedDevice WITH ");
  const [evNote, setEvNote] = useState("");
  const [evFile, setEvFile] = useState<string | undefined>();
  const [fileKey, setFileKey] = useState(0);
  const draftCheck = editQuery ? runQuery(queryDraft, currentCtx()) : null;

  const addEvidence = () => {
    if (!evNote.trim() && !evFile) { toast("Write a note or attach a file", "info"); return; }
    patchReq(f.id, req.id, { evidence: [...req.evidence, { id: uid("evd"), at: new Date().toISOString(), by: currentUser(), note: evNote.trim() || "File attached", fileName: evFile }] });
    setEvNote(""); setEvFile(undefined); setFileKey((k) => k + 1);
    toast("Evidence added");
  };

  return (
    <Drawer open onClose={onClose} wide title={<span className="ellipsis" style={{ display: "block", maxWidth: "100%" }} title={`${req.code} ${req.title}`}><span className="mono" style={{ marginRight: 10 }}>{req.code}</span>{req.title}</span>}
      sub={<span className="row wrap" style={{ gap: 8 }}>{f.short} · {req.section} <ReqStatusPill status={eff.status} />{req.priority && <Badge tone={req.priority === "P1" ? "crit" : req.priority === "P2" ? "high" : "med"}>{req.priority}</Badge>}</span>}>
      <p style={{ color: "var(--ink-2)", lineHeight: 1.6 }}>{req.description}</p>

      <div className="grid g2">
        <Field label="Status" hint={req.query ? (req.auto ? `Follows the evidence query: ${req.expect === "some" ? "passes when it finds entities in scope" : "passes when it finds no violations"}.` : "Set manually. Choose Automatic to follow the evidence query again.") : "No evidence query; set the status from your review."}>
          <Select value={req.auto && req.query ? "auto" : req.status} onChange={(v) => {
            if (v === "auto") patchReq(f.id, req.id, { auto: true });
            else patchReq(f.id, req.id, { auto: false, status: v as ReqStatus });
            toast(`Status set to ${v === "auto" ? "automatic" : REQ_STATUS_LABEL[v as ReqStatus]}`);
          }} options={[...(req.query ? [{ value: "auto", label: `Automatic (${REQ_STATUS_LABEL[reqStatus({ ...req, auto: true }, ctx).status]})` }] : []), ...(["pass", "fail", "unknown", "na"] as ReqStatus[]).map((s) => ({ value: s, label: REQ_STATUS_LABEL[s] }))]} />
        </Field>
        <Field label="Review">
          <div className="row" style={{ gap: 10, minHeight: 36 }}>
            <span className="small grow">{req.reviewedAt ? <>Reviewed {ago(req.reviewedAt)} by <b>{personName(req.reviewedBy)}</b></> : <span className="muted">Not reviewed yet</span>}</span>
            <button className="btn sm primary" onClick={() => { patchReq(f.id, req.id, { reviewedAt: new Date().toISOString(), reviewedBy: currentUser() }); toast("Marked reviewed"); }}><Icon name="check" size={14} /> Mark reviewed</button>
          </div>
        </Field>
      </div>

      <div className="col" style={{ gap: 8 }}>
        <div className="row"><div className="section-label grow">Evidence query</div>
          {!editQuery && <button className="btn sm ghost" onClick={() => { setQueryDraft(req.query ?? "FIND UnifiedDevice WITH "); setEditQuery(true); }}><Icon name="pencil" size={13} /> {req.query ? "Edit" : "Add query"}</button>}
        </div>
        {editQuery ? (
          <>
            <textarea className="textarea mono" style={{ fontSize: 13, minHeight: 70 }} value={queryDraft} onChange={(e) => setQueryDraft(e.target.value)} spellCheck={false} />
            <div className="row" style={{ gap: 8 }}>
              {draftCheck && (draftCheck.ok ? <span className="small muted">{draftCheck.count} matches</span> : <span className="small" style={{ color: "var(--crit)" }}>{draftCheck.error}</span>)}
              <div className="spacer" />
              {req.query && <button className="btn sm danger" onClick={() => { patchReq(f.id, req.id, { query: undefined, auto: false }); setEditQuery(false); toast("Evidence query removed"); }}>Remove query</button>}
              <button className="btn sm" onClick={() => setEditQuery(false)}>Cancel</button>
              <button className="btn sm primary" disabled={!draftCheck?.ok} onClick={() => { patchReq(f.id, req.id, { query: queryDraft.trim(), expect: req.expect ?? "none", auto: true }); setEditQuery(false); toast("Evidence query saved"); }}>Save query</button>
            </div>
          </>
        ) : req.query ? (
          <>
            <QueryText q={req.query} />
            {result && (result.ok ? (
              <div className="callout" style={{ borderColor: "var(--line)", background: "var(--surface-2)", padding: "10px 14px", alignItems: "center" }}>
                <Icon name={eff.status === "pass" ? "checkCircle" : "triangle"} size={18} style={{ color: eff.status === "pass" ? "var(--low)" : "var(--crit)" }} />
                <div className="grow small"><b className="num">{result.count}</b> {result.cls} {req.expect === "some" ? "in scope" : result.count === 1 ? "violation" : "violations"} right now</div>
                {result.count > 0 && (result.cls === "UnifiedVulnerability"
                  ? <button className="btn sm" onClick={() => nav(`/vulnerabilities/${result.ids[0]}`)}>Open first</button>
                  : result.cls === "RemediationCase" ? <button className="btn sm" onClick={() => nav(`/remediation/cases/${result.ids[0]}`)}>Open first</button>
                  : <button className="btn sm" onClick={() => nav(`/assets?id=${result.ids[0]}`)}>Open first</button>)}
              </div>
            ) : <div className="small" style={{ color: "var(--crit)" }}>{result.error}</div>)}
            {result?.ok && result.count > 0 && (
              <div className="card flat" style={{ maxHeight: 180, overflow: "auto", padding: 4 }}>
                {result.ids.slice(0, 25).map((id) => {
                  const a = ctx.assets.find((x) => x.id === id), v = ctx.vulns.find((x) => x.id === id), c = ctx.cases.find((x) => x.id === id);
                  const to = v ? `/vulnerabilities/${id}` : c ? `/remediation/cases/${id}` : `/assets?id=${id}`;
                  return (
                    <button key={id} className="menu-item small" onClick={() => nav(to)}>
                      <Icon name={v ? "bug" : c ? "checkCircle" : a?.class === "UnifiedIdentity" ? "user" : "server"} size={14} />
                      <span className="grow ellipsis">{v ? `${v.cve} · ${v.title}` : c ? `${c.id} · ${c.title}` : `${a?.displayName} · ${a?.lob}`}</span>
                      {v && riskOf.has(id) && <RiskPill risk={riskOf.get(id)!} />}
                      <Icon name="arrowUpRight" size={13} style={{ color: "var(--ink-4)" }} />
                    </button>
                  );
                })}
                {result.ids.length > 25 && <div className="xs muted" style={{ padding: "6px 10px" }}>and {result.ids.length - 25} more</div>}
              </div>
            )}
          </>
        ) : <div className="small muted">This requirement is assessed manually from the evidence below.</div>}
      </div>

      <Field label="Notes">
        <textarea className="textarea" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Scope decisions, compensating controls, links to the policy…" style={{ minHeight: 80 }} />
        {notes !== req.notes && <div className="row"><div className="spacer" /><button className="btn sm" onClick={() => setNotes(req.notes)}>Discard</button><button className="btn sm primary" onClick={() => { patchReq(f.id, req.id, { notes }); toast("Notes saved"); }}>Save notes</button></div>}
      </Field>

      <div className="col" style={{ gap: 8 }}>
        <div className="section-label">Evidence ({req.evidence.length})</div>
        {req.evidence.map((e) => (
          <div key={e.id} className="card flat row" style={{ padding: "10px 12px", alignItems: "flex-start", gap: 10 }}>
            <Icon name={e.fileName ? "file" : "message"} size={16} style={{ marginTop: 2, color: "var(--ink-3)" }} />
            <div className="grow" style={{ minWidth: 0 }}>
              <div className="small" style={{ overflowWrap: "anywhere" }}>{e.note}</div>
              {e.fileName && <div className="xs mono ellipsis" title={e.fileName} style={{ marginTop: 2, color: "var(--accent)" }}>{e.fileName}</div>}
              <div className="xs faint" style={{ marginTop: 2 }}>{personName(e.by)} · {ago(e.at)}</div>
            </div>
            <button className="icon-btn sm" aria-label="Remove evidence" onClick={() => { patchReq(f.id, req.id, { evidence: req.evidence.filter((x) => x.id !== e.id) }); toast("Evidence removed", "trash"); }}><Icon name="trash" size={14} /></button>
          </div>
        ))}
        <div className="card flat col" style={{ padding: 12, gap: 8, background: "var(--surface-2)" }}>
          <textarea className="textarea" style={{ minHeight: 60 }} value={evNote} onChange={(e) => setEvNote(e.target.value)} placeholder="Describe the evidence: what it shows, where it lives, who approved it" />
          <div className="row wrap" style={{ gap: 8 }}>
            <label className="btn sm" style={{ cursor: "pointer" }}>
              <Icon name="upload" size={13} /> {evFile ? "Change file" : "Attach file"}
              <input key={fileKey} type="file" style={{ display: "none" }} onChange={(e) => setEvFile(e.target.files?.[0]?.name)} />
            </label>
            {evFile && <Tag><span className="ellipsis" style={{ maxWidth: 200 }} title={evFile}>{evFile}</span><button className="icon-btn sm" style={{ width: 16, height: 16 }} onClick={() => { setEvFile(undefined); setFileKey((k) => k + 1); }} aria-label="Remove file"><Icon name="x" size={11} /></button></Tag>}
            <div className="spacer" />
            <button className="btn sm primary" onClick={addEvidence}><Icon name="plus" size={13} /> Add evidence</button>
          </div>
        </div>
      </div>
    </Drawer>
  );
}
