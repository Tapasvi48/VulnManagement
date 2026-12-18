/**
 * Discovery and shadow-IT tabs: DNS records and mail authentication, the attribution review queue, recon
 * intelligence, identities and leaked credentials, ASN lookup. With the console backend each tab reads its own
 * server route: GET /dns (paged), GET /attribution/candidates + POST /attribution/run + POST /attribution/candidates/{id},
 * GET /recon/events (paged), POST /leaked/import, POST /asn/resolve. Demo mode uses the local collections.
 */
import { currentUser } from "../../data/core";
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { DataTable, SearchInput, Modal, Field, Seg, useToast, ConfirmDialog, FilterChip, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { eaLobs, defaultEaLob } from "../../data/easm";
import {
  dnsSlice, candidatesSlice, leakedSlice, asnPrefixes, logEa, targetsSlice, scopeOverlap,
  type EaDns, type AttributionCandidate, type EaIdentity, type LeakedCred, type ReconEvent,
} from "../../data/easm";
import { isRemote, easmFetch, loadRemote } from "../../live/easm";
import { useColl } from "./store";
import { Cell, ESelect, CopyMenu, LobTag, agoShort, fmtN, Brand, vendorOf, dateTime } from "./common";
import { decideCandidate, addTarget } from "./actions";
import { useEaGet, invalidate, Pager, Ago, useDebounced, StatStrip, Stat } from "./inv";

const errText = (e?: string) => (e ?? "").replace(/^HTTP \d+ from [^:]+: /, "");

/* ---------------------------------------------------------------- DNS */
interface SrvDns { host: string; type: string; value: string; first_seen?: string; last_seen?: string }
interface DnsRow { id: string; host: string; type: string; value: string; lastSeen?: string; firstSeen?: string }
const DNS_PAGE = 100;
export function DnsTab() {
  const [sp] = useSearchParams();
  const remote = isRemote();
  const local = dnsSlice.use();
  const [q, setQ] = useState(sp.get("q") ?? "");
  const dq = useDebounced(q.trim(), 300);
  const [type, setType] = useState("");
  const [page, setPage] = useState(1);
  const path = remote ? `/dns?page=${page}&size=${DNS_PAGE}${type ? `&type=${encodeURIComponent(type)}` : ""}${dq ? `&q=${encodeURIComponent(dq)}` : ""}` : null;
  const srv = useEaGet<{ rows: SrvDns[]; total: number; types: string[] }>(path, 30_000);
  const txt = useEaGet<{ rows: SrvDns[]; total: number }>(remote ? "/dns?type=TXT&size=2000" : null, 120_000);
  const rows: DnsRow[] = remote
    ? (srv.data?.rows ?? []).map((d, i) => ({ id: `${d.host}-${d.type}-${i}`, host: d.host, type: d.type, value: d.value, lastSeen: d.last_seen, firstSeen: d.first_seen }))
    : local.filter((d) => (!type || d.type === type) && (!q || `${d.host} ${d.value}`.toLowerCase().includes(q.toLowerCase()))).map((d: EaDns) => ({ id: d.id, host: d.host, type: d.type, value: d.value, lastSeen: d.lastSeen }));
  const types = remote ? srv.data?.types ?? ["A", "AAAA", "CNAME", "MX", "NS", "TXT"] : ["A", "CNAME", "MX", "TXT", "NS"];
  const domains = useColl("domains").rows;
  const txtRecs = remote ? (txt.data?.rows ?? []) : local.filter((x) => x.type === "TXT");
  const mailIssues = domains.map((d) => {
    const mine = txtRecs.filter((x) => x.host === d.domain || x.host === `_dmarc.${d.domain}`);
    const spf = mine.find((x) => x.value.replace(/^"/, "").startsWith("v=spf1"));
    const dmarc = mine.find((x) => x.value.replace(/^"/, "").startsWith("v=DMARC1"));
    return { d: d.domain, spf: spf ? (/[~?]all/.test(spf.value) ? "soft-fail (~all)" : "ok") : "missing", dmarc: dmarc ? (/p=none/.test(dmarc.value) ? "monitor only" : "enforced") : "missing" };
  });
  const cols: Column<DnsRow>[] = [
    { key: "h", header: "Name", sort: remote ? undefined : (d) => d.host, render: (d) => <Cell mono>{d.host}</Cell>, width: 280 },
    { key: "t", header: "Type", sort: remote ? undefined : (d) => d.type, render: (d) => <span className="tag mono">{d.type}</span> },
    { key: "v", header: "Value", render: (d) => <Cell mono title={d.value}>{d.value}</Cell>, width: 380 },
    { key: "seen", header: "Last seen", sort: remote ? undefined : (d) => d.lastSeen ?? "", render: (d) => <Ago at={d.lastSeen} /> },
  ];
  return (
    <div className="ea-grid-2-1">
      <div className="col" style={{ gap: 12, minWidth: 0 }}>
        <div className="ea-filters">
          <SearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="Name or value" />
          <Seg size="sm" value={type || "all"} onChange={(v) => { setType(v === "all" ? "" : v); setPage(1); }} options={["all", ...types].map((t) => ({ value: t, label: t === "all" ? "All" : t }))} />
          <span className="spacer" /><CopyMenu what="DNS records" rows={() => rows.map((d) => ({ name: d.host, type: d.type, value: d.value, last_seen: d.lastSeen ?? "" }))} />
        </div>
        <DataTable rows={rows} columns={cols} rowKey={(d) => d.id} initialSort={remote ? undefined : { key: "h", dir: "asc" }} pageSize={remote ? DNS_PAGE : 50} dense
          empty={<div className="ea-empty-sm">{srv.error ? errText(srv.error) : srv.loading ? "Loading DNS records…" : remote && !dq && !type ? "No DNS records recorded yet. They are collected when a domain seed is scanned." : "No records match."}</div>} />
        {remote && <Pager page={page} size={DNS_PAGE} total={srv.data?.total ?? 0} onPage={setPage} loading={srv.loading} />}
      </div>
      <div className="card"><div className="card-head"><h3>Mail authentication</h3></div><div className="card-body col" style={{ gap: 10 }}>
        {!mailIssues.length && <div className="small muted">No domain seeds yet.</div>}
        {mailIssues.map((m) => (
          <div key={m.d} className="col" style={{ gap: 4 }}>
            <span className="mono small strong">{m.d}</span>
            <span className="row small" style={{ gap: 6 }}>SPF <span className={`ea-pill ${m.spf === "ok" ? "live" : m.spf === "missing" ? "bad" : "demo"}`}>{m.spf}</span> DMARC <span className={`ea-pill ${m.dmarc === "enforced" ? "live" : m.dmarc === "missing" ? "bad" : "demo"}`}>{m.dmarc}</span></span>
          </div>
        ))}
        <div className="small muted">Missing or soft SPF/DMARC lets anyone send mail that looks like it came from your brand domains.{remote ? " Read from the TXT records the server resolved." : ""}</div>
      </div></div>
    </div>
  );
}

/* ---------------------------------------------------------------- attribution review */
type CandStatus = "pending" | "owned" | "third-party" | "out-of-scope";
interface SrvReason { pivot?: string; label?: string; weight?: number; detail?: string }
interface SrvCand { id: number; seed_id: number | null; kind: string; value: string; score: number; confidence: string; reasons: SrvReason[] | string | null; status: CandStatus; first_seen?: string; last_seen?: string; reviewed_by?: string | null; reviewed_at?: string | null; note?: string | null; created_target_id?: number | null; seed_value?: string | null; seed_label?: string | null }
const CAND_LABEL: Record<CandStatus | "all", string> = { pending: "Pending", owned: "Owned", "third-party": "Third-party", "out-of-scope": "Out of scope", all: "All" };
const reasonsOf = (r: SrvCand["reasons"]): SrvReason[] => { if (Array.isArray(r)) return r; if (typeof r === "string") { try { const j = JSON.parse(r); return Array.isArray(j) ? j : []; } catch { return [{ label: r }]; } } return []; };

export function AttributionTab() {
  return isRemote() ? <AttributionServer /> : <AttributionDemo />;
}

function AttributionServer() {
  const toast = useToast();
  const targets = useColl("targets").rows;
  const [st, setSt] = useState<CandStatus | "all">("pending");
  const [seed, setSeed] = useState("");
  const [kind, setKind] = useState("");
  const [minScore, setMinScore] = useState("");
  const [lookup, setLookup] = useState(false);
  const [running, setRunning] = useState(false);
  const [busy, setBusy] = useState<Record<number, boolean>>({});
  const [sel, setSel] = useState<string[]>([]);
  const [seedAsk, setSeedAsk] = useState<SrvCand | null>(null);
  const path = `/attribution/candidates?status=${st}${seed ? `&seed_id=${encodeURIComponent(seed)}` : ""}${kind ? `&kind=${encodeURIComponent(kind)}` : ""}${minScore ? `&min_score=${minScore}` : ""}`;
  const g = useEaGet<{ rows: SrvCand[]; total: number; counts: Record<string, number> }>(path, 15_000);
  const rows = g.data?.rows ?? [];
  const counts = g.data?.counts ?? {};
  const kinds = useMemo(() => [...new Set(["domain", "subdomain", "ip", "netblock", "asn", ...rows.map((r) => r.kind)])], [rows]);
  const refresh = () => { invalidate("/attribution/"); g.reload(); loadRemote("candidates"); };
  const decide = async (ids: number[], status: CandStatus, extra?: { create_seed?: boolean; confirm?: boolean }) => {
    setBusy((b) => ({ ...b, ...Object.fromEntries(ids.map((i) => [i, true])) }));
    let ok = 0; const errs: string[] = []; let seeded = 0;
    for (const id of ids) {
      const r = await easmFetch<{ ok: boolean; seed_created?: boolean }>(`/attribution/candidates/${id}`, { method: "POST", body: { status, ...(extra ?? {}) } });
      if (r.ok) { ok++; if (r.data?.seed_created) seeded++; } else errs.push(errText(r.error));
    }
    setBusy((b) => { const n = { ...b }; for (const i of ids) delete n[i]; return n; });
    if (seeded) loadRemote("targets");
    if (errs.length) toast(`${ok} updated, ${errs.length} failed: ${errs[0]}`, "alert");
    else toast(extra?.create_seed ? `Added as a seed${seeded ? "" : " (already covered by a seed)"}` : `${ok} candidate(s) marked ${CAND_LABEL[status].toLowerCase()}`, "check");
    setSel([]); refresh();
  };
  const run = async () => {
    setRunning(true);
    try {
      const r = await easmFetch<{ ok: boolean; seeds: number; proposed: number; new: number }>("/attribution/run", { method: "POST", body: { ...(seed ? { seed_id: Number(seed) } : {}), lookup } });
      if (!r.ok) toast(errText(r.error) || "Could not look for candidates", "alert");
      else toast(`Checked ${fmtN(r.data?.seeds ?? 0)} seed(s): ${fmtN(r.data?.proposed ?? 0)} candidate(s), ${fmtN(r.data?.new ?? 0)} new`, "check");
      refresh();
    } finally { setRunning(false); }
  };
  const conf = (c: SrvCand) => <span className="ea-conf" title={`Score ${c.score}`}><span className="bar"><span style={{ width: `${Math.max(4, Math.min(100, c.score))}%`, background: c.confidence === "high" ? "var(--low)" : c.confidence === "medium" ? "var(--med)" : "var(--ink-4)" }} /></span><span className="mono small">{c.score}</span><span className="xs muted">{c.confidence}</span></span>;
  const cols: Column<SrvCand>[] = [
    { key: "v", header: "Candidate", sort: (c) => c.value, render: (c) => <Cell mono sub={c.kind}>{c.value}</Cell>, width: 260 },
    { key: "s", header: "Score", sort: (c) => c.score, render: conf, width: 150 },
    { key: "r", header: "Why it looks like yours", render: (c) => { const rs = reasonsOf(c.reasons); return (
      <ul className="ea-reasons">{rs.slice(0, 3).map((x, i) => <li key={i}><span className="w">+{x.weight ?? 0}</span><span><b>{x.label ?? x.pivot}</b>{x.detail ? <span className="muted"> · {x.detail}</span> : null}</span></li>)}{rs.length > 3 && <li className="xs muted">+{rs.length - 3} more signal(s)</li>}</ul>
    ); } },
    { key: "seed", header: "From seed", sort: (c) => c.seed_label ?? "", render: (c) => <Cell sub={c.seed_value ?? undefined}>{c.seed_label || c.seed_value || "—"}</Cell> },
    { key: "f", header: "Found", sort: (c) => c.first_seen ?? "", render: (c) => <Ago at={c.first_seen} /> },
    { key: "st", header: "Decision", sort: (c) => c.status, render: (c) => c.status === "pending" ? <span className="ea-pill demo">Pending</span> : <span className="col" style={{ gap: 2 }}><span className={`ea-pill ${c.status === "owned" ? "live" : ""}`}>{CAND_LABEL[c.status]}</span>{c.reviewed_by && <span className="xs muted" title={c.reviewed_at ? dateTime(c.reviewed_at) : undefined}>{c.reviewed_by}</span>}</span> },
    { key: "a", header: "", width: 250, render: (c) => (
      <span className="row" style={{ gap: 4 }} onClick={(e) => e.stopPropagation()}>
        {c.status === "pending" ? <>
          <button className="btn sm primary" disabled={busy[c.id]} onClick={() => void decide([c.id], "owned")}>Owned</button>
          <button className="btn sm" disabled={busy[c.id]} onClick={() => void decide([c.id], "third-party")}>Third-party</button>
          <button className="btn sm" disabled={busy[c.id]} onClick={() => void decide([c.id], "out-of-scope")}>Out of scope</button>
        </> : <>
          {c.status === "owned" && !c.created_target_id && <button className="btn sm" disabled={busy[c.id]} onClick={() => setSeedAsk(c)}><Icon name="plus" size={13} />Add as seed</button>}
          {c.created_target_id ? <span className="xs muted">Seed added</span> : null}
          <button className="btn sm ghost" disabled={busy[c.id]} onClick={() => void decide([c.id], "pending")}><Icon name="reset" size={13} />Undo</button>
        </>}
      </span>
    ) },
  ];
  const selIds = sel.map(Number);
  return (
    <>
      <StatStrip>
        {(["pending", "owned", "third-party", "out-of-scope"] as CandStatus[]).map((s) => (
          <Stat key={s} label={CAND_LABEL[s]} value={fmtN(counts[s] ?? 0)} tone={s === "pending" && counts[s] ? "accent" : undefined} onClick={() => { setSt(s); setSel([]); }} active={st === s} />
        ))}
      </StatStrip>
      <div className="ea-toolbar">
        <Seg size="sm" value={st} onChange={(v) => { setSt(v); setSel([]); }} options={(["pending", "owned", "third-party", "out-of-scope", "all"] as const).map((s) => ({ value: s, label: s === "all" ? "All" : `${CAND_LABEL[s]}${counts[s] !== undefined ? ` · ${fmtN(counts[s])}` : ""}` }))} />
        <ESelect value={seed} onChange={setSeed} options={[{ value: "", label: "Every seed" }, ...targets.map((t) => ({ value: t.id, label: t.label }))]} />
        <ESelect value={kind} onChange={setKind} options={[{ value: "", label: "Every kind" }, ...kinds.map((k) => ({ value: k, label: k }))]} />
        <ESelect value={minScore} onChange={setMinScore} options={[{ value: "", label: "Any score" }, { value: "40", label: "Score 40+" }, { value: "60", label: "Score 60+" }, { value: "80", label: "Score 80+" }]} />
        <span className="spacer" />
        <label className="row small" style={{ gap: 6 }} title="Also run passive RDAP and reverse-DNS lookups from the server. Without it only stored data and the intel cache are read. Nothing is scanned."><input type="checkbox" checked={lookup} onChange={(e) => setLookup(e.target.checked)} />Include passive lookups</label>
        <button className="btn primary" disabled={running} onClick={() => void run()}><Icon name="search" size={14} />{running ? "Looking…" : seed ? "Find candidates for this seed" : "Find candidates"}</button>
      </div>
      {sel.length > 0 && (
        <div className="ea-bulk"><span className="strong">{sel.length} selected</span>
          {st === "pending" ? <>
            <button className="btn sm primary" onClick={() => void decide(selIds, "owned")}>Mark owned</button>
            <button className="btn sm" onClick={() => void decide(selIds, "third-party")}>Third-party</button>
            <button className="btn sm" onClick={() => void decide(selIds, "out-of-scope")}>Out of scope</button>
          </> : <button className="btn sm" onClick={() => void decide(selIds, "pending")}><Icon name="reset" size={13} />Back to pending</button>}
          <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button></div>
      )}
      <DataTable rows={rows} columns={cols} rowKey={(c) => String(c.id)} selectable={st !== "all"} selected={sel} onSelectedChange={setSel} initialSort={{ key: "s", dir: "desc" }} pageSize={50}
        toolbar={<div className="ea-toolbar"><span className="small muted">Proposed from certificates, registrant data, DNS, favicons and routing. Nothing is added or scanned until you decide.</span><span className="spacer" />
          <CopyMenu what="candidates" rows={() => rows.map((c) => ({ value: c.value, kind: c.kind, score: c.score, confidence: c.confidence, status: c.status, seed: c.seed_label ?? c.seed_value ?? "", reasons: reasonsOf(c.reasons).map((x) => x.label ?? x.pivot).join("; "), first_seen: c.first_seen ?? "" }))} /></div>}
        empty={<div className="ea-empty-sm">{g.error ? errText(g.error) : g.loading ? "Loading candidates…" : st === "pending" ? "Nothing waiting for review. Find candidates to look again." : "No candidates in this state."}</div>} />
      <ConfirmDialog open={!!seedAsk} title={`Add ${seedAsk?.value ?? ""} as a seed?`} confirmLabel="Add seed"
        body={<>The candidate becomes an allowed seed in scope with no repeat schedule. Nothing is scanned until someone starts a scan on it.</>}
        onConfirm={() => { if (seedAsk) void decide([seedAsk.id], "owned", { create_seed: true, confirm: true }); }} onClose={() => setSeedAsk(null)} />
    </>
  );
}

function AttributionDemo() {
  const toast = useToast();
  const cands = useColl("candidates").rows;
  const [st, setSt] = useState<"pending" | "accepted" | "rejected" | "all">("pending");
  const rows = cands.filter((c) => st === "all" || c.status === st).sort((a, b) => b.confidence - a.confidence);
  const decide = async (c: AttributionCandidate, s: "accepted" | "rejected") => {
    const r = await decideCandidate(c.id, s);
    if (r.ok && s === "accepted" && (c.kind === "domain" || c.kind === "netblock" || c.kind === "ip")) {
      const surface = "external";
      if (!scopeOverlap(c.value, surface, c.lob ?? defaultEaLob(), targetsSlice.get()).covering.length) {
        const a = await addTarget({ label: `${c.value} (attribution)`, value: c.value, owner: currentUser(), lob: c.lob ?? defaultEaLob(), tags: ["attribution"], scheduleMinutes: 10080, maxIps: 1024, profile: "standard", surface, note: `Accepted from attribution review: ${c.reason}`, autoscan: false, confirmOverlap: true });
        if (a.ok) { toast(`${c.value} accepted and added as a seed`, "check"); return; }
      }
    }
    toast(r.message, r.ok ? "check" : "alert");
  };
  return (
    <>
      <div className="ea-filters">
        <Seg size="sm" value={st} onChange={setSt} options={[{ value: "pending", label: `Pending · ${cands.filter((c) => c.status === "pending").length}` }, { value: "accepted", label: "Accepted" }, { value: "rejected", label: "Rejected" }, { value: "all", label: "All" }]} />
        <span className="small muted">Proposed from certificates, registrant data, DNS, favicons and BGP. Nothing is added or scanned until you accept it.</span>
      </div>
      {rows.length === 0 && <div className="card"><div className="ea-empty-sm"><Icon name="checkCircle" size={18} /> Nothing waiting for review.</div></div>}
      <div className="ea-cats">
        {rows.map((c) => (
          <section key={c.id} className="card ea-cat" style={{ cursor: "default" }}>
            <div className="row" style={{ gap: 8 }}><span className="tag">{c.kind}</span><span className="mono strong ellipsis grow" title={c.value}>{c.value}</span><span className={`ea-pill ${c.status === "accepted" ? "live" : c.status === "rejected" ? "" : "demo"}`}>{c.status}</span></div>
            <div className="small" style={{ color: "var(--ink-2)" }}>{c.reason}</div>
            <div className="ea-chips">{c.signals.map((s) => <span key={s} className="tag">{s}</span>)}</div>
            <div className="row small" style={{ gap: 8 }}><span className="muted">Confidence</span><span className="grow" style={{ height: 6, borderRadius: 6, background: "var(--surface-3)", overflow: "hidden" }}><span style={{ display: "block", height: "100%", width: `${c.confidence}%`, background: c.confidence >= 80 ? "var(--low)" : c.confidence >= 50 ? "var(--med)" : "var(--crit)" }} /></span><span className="mono">{c.confidence}%</span></div>
            <div className="small muted">From seed {c.seed} · {agoShort(c.proposedAt)}{c.lob ? <> · <LobTag id={c.lob} /></> : null}</div>
            {c.status === "pending" ? (
              <div className="row"><button className="btn sm primary" onClick={() => void decide(c, "accepted")}><Icon name="check" size={13} />Accept</button><button className="btn sm" onClick={() => void decide(c, "rejected")}><Icon name="x" size={13} />Reject</button></div>
            ) : <div><button className="btn sm ghost" onClick={() => candidatesSlice.set((l) => l.map((x) => (x.id === c.id ? { ...x, status: "pending" } : x)))}><Icon name="reset" size={13} />Back to pending</button></div>}
          </section>
        ))}
      </div>
    </>
  );
}

/* ---------------------------------------------------------------- recon intelligence */
export const RECON_TYPES: Record<string, { l: string; icon: string }> = {
  CODE_REPOSITORY: { l: "Code repositories", icon: "git" }, STORAGE_BUCKET: { l: "Cloud storage", icon: "database" }, AZURE_TENANT: { l: "Microsoft tenant", icon: "cloud" },
  SOCIAL: { l: "Social profiles", icon: "users" }, MOBILE_APP: { l: "Mobile apps", icon: "phone" }, EMAIL_ADDRESS: { l: "E-mail addresses", icon: "mail" },
  ORG_STUB: { l: "Organisation names", icon: "building" }, FINDING: { l: "Findings", icon: "flag" }, VULNERABILITY: { l: "Vulnerabilities", icon: "bug" }, TECHNOLOGY: { l: "Technologies", icon: "layers" },
  WAF: { l: "Web firewalls", icon: "shield" }, DNS_NAME: { l: "Host names", icon: "globe" }, DNS_NAME_SISTER: { l: "Sister domains", icon: "globe" }, URL: { l: "URLs", icon: "link" }, FILESYSTEM: { l: "Files", icon: "folder" },
  ASN: { l: "Autonomous systems", icon: "graph" }, OPEN_TCP_PORT: { l: "Open ports", icon: "plug" }, PROTOCOL: { l: "Protocols", icon: "terminal" }, IP_ADDRESS: { l: "IP addresses", icon: "cpu" },
};
const reconLabel = (t: string) => RECON_TYPES[t]?.l ?? t.replace(/_/g, " ").toLowerCase().replace(/^./, (c) => c.toUpperCase());
interface SrvRecon { target_id: number; seed?: string | null; type: string; data: string; host?: string | null; module?: string | null; evidence?: string | null; tags?: string | null; detail?: string | null; first_seen?: string; last_seen?: string }
/** The readable value of a recon event: JSON payloads carry url / host / description fields. */
function reconValue(e: SrvRecon): { main: string; sub?: string; url?: string } {
  const d = e.data ?? "";
  if (d.startsWith("{")) {
    try {
      const j = JSON.parse(d) as Record<string, unknown>;
      const url = [j.url, j.html_url, j.link].find((x) => typeof x === "string") as string | undefined;
      const main = String(j.description ?? j.name ?? j.url ?? j.host ?? j.technology ?? d);
      const sub = [j.host && j.host !== main ? j.host : "", j.severity ? `severity ${j.severity}` : "", j.technology && j.technology !== main ? j.technology : ""].filter(Boolean).join(" · ");
      return { main, sub: sub || undefined, url };
    } catch { /* plain text */ }
  }
  return { main: d, url: /^https?:\/\//.test(d) ? d : undefined };
}
const RECON_PAGE = 100;
export function ReconTab() {
  return isRemote() ? <ReconServer /> : <ReconDemo />;
}
function ReconServer() {
  const targets = useColl("targets").rows;
  const [type, setType] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const dq = useDebounced(q.trim(), 300);
  const [seed, setSeed] = useState("");
  const [all, setAll] = useState(false);
  const [page, setPage] = useState(1);
  const path = `/recon/events?page=${page}&size=${RECON_PAGE}${type.length === 1 ? `&type=${encodeURIComponent(type[0])}` : ""}${dq ? `&q=${encodeURIComponent(dq)}` : ""}${seed ? `&target=${encodeURIComponent(seed)}` : ""}${all ? "&all=1" : ""}`;
  const g = useEaGet<{ rows: SrvRecon[]; total: number; types: { type: string; n: number }[]; covered_elsewhere: number }>(path, 30_000);
  const types = g.data?.types ?? [];
  const rows = (g.data?.rows ?? []).map((e, i) => ({ ...e, _id: `${page}-${i}`, _v: reconValue(e) }));
  type R = (typeof rows)[number];
  const cols: Column<R>[] = [
    { key: "t", header: "Kind", render: (e) => <span className="row small" style={{ gap: 6 }}><Icon name={RECON_TYPES[e.type]?.icon ?? "dot"} size={14} />{reconLabel(e.type)}</span>, width: 170 },
    { key: "v", header: "What was found", render: (e) => <Cell sub={e._v.sub} title={e.data}>{vendorOf(e._v.main) ? <Brand name={vendorOf(e._v.main)}>{e._v.main}</Brand> : e._v.main}</Cell>, width: 380 },
    { key: "h", header: "Host", render: (e) => <span className="mono small">{e.host || "—"}</span> },
    { key: "m", header: "Found by", render: (e) => <span className="row small" style={{ gap: 6 }}>{e.module || "—"}<span className={`ea-pill ${e.evidence === "active" ? "demo" : ""}`}>{e.evidence === "active" ? "Active" : "Passive"}</span></span> },
    { key: "s", header: "Seed", render: (e) => <span className="small">{e.seed || "—"}</span> },
    { key: "l", header: "Last seen", render: (e) => <Ago at={e.last_seen} /> },
    { key: "o", header: "", width: 44, render: (e) => (e._v.url ? <a className="icon-btn sm" href={e._v.url} target="_blank" rel="noopener noreferrer" aria-label="Open the found address" onClick={(ev) => ev.stopPropagation()}><Icon name="external" size={14} /></a> : null) },
  ];
  return (
    <>
      <div className="callout info"><Icon name="bot" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>What recursive recon found beyond hosts and ports: code repositories, cloud storage, tenants, social profiles, mobile apps. These are leads, not inventory; add real assets as seeds.{g.data?.covered_elsewhere && !all ? ` ${fmtN(g.data.covered_elsewhere)} event(s) of kinds already shown on the inventory pages are hidden.` : ""}</div></div>
      <div className="ea-typechips">
        <button className={`ea-view ${!type.length ? "on" : ""}`} onClick={() => { setType([]); setPage(1); }}>All kinds · {fmtN(types.reduce((s, t) => s + t.n, 0))}</button>
        {types.map((t) => <button key={t.type} className={`ea-view ${type.includes(t.type) ? "on" : ""}`} onClick={() => { setType(type[0] === t.type ? [] : [t.type]); setPage(1); }}><Icon name={RECON_TYPES[t.type]?.icon ?? "dot"} size={12} />{reconLabel(t.type)} · {fmtN(t.n)}</button>)}
      </div>
      <DataTable rows={rows} columns={cols} rowKey={(e) => e._id} pageSize={RECON_PAGE} dense
        toolbar={<div className="ea-toolbar"><SearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="Value, host, module or tag" />
          <ESelect value={seed} onChange={(v) => { setSeed(v); setPage(1); }} options={[{ value: "", label: "Every seed" }, ...targets.map((t) => ({ value: t.id, label: t.label }))]} />
          <label className="row small" style={{ gap: 6 }}><input type="checkbox" checked={all} onChange={(e) => { setAll(e.target.checked); setPage(1); }} />Include kinds shown elsewhere</label>
          <span className="spacer" /><CopyMenu what="recon events" rows={() => rows.map((e) => ({ kind: e.type, value: e._v.main, detail: e._v.sub ?? "", host: e.host ?? "", module: e.module ?? "", evidence: e.evidence ?? "", seed: e.seed ?? "", first_seen: e.first_seen ?? "", last_seen: e.last_seen ?? "" }))} /></div>}
        empty={<div className="ea-empty-sm">{g.error ? errText(g.error) : g.loading ? "Loading recon events…" : dq || type.length || seed ? "No events match." : "No recon events yet. Recursive recon runs when it is enabled for a scan."}</div>} />
      <Pager page={page} size={RECON_PAGE} total={g.data?.total ?? 0} onPage={setPage} loading={g.loading} />
    </>
  );
}
function ReconDemo() {
  const recon = useColl("recon").rows;
  const [type, setType] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const counts = useMemo(() => { const m = new Map<string, number>(); for (const r of recon) m.set(r.type, (m.get(r.type) ?? 0) + 1); return [...m]; }, [recon]);
  const rows = recon.filter((r) => (!type.length || type.includes(r.type)) && (!q || `${r.value} ${r.note} ${r.source}`.toLowerCase().includes(q.toLowerCase())));
  const cols: Column<ReconEvent>[] = [
    { key: "t", header: "Kind", sort: (r) => r.type, render: (r) => <span className="row small" style={{ gap: 6 }}><Icon name={RECON_TYPES[r.type]?.icon ?? "dot"} size={14} />{reconLabel(r.type)}</span>, width: 170 },
    { key: "v", header: "What was found", sort: (r) => r.value, render: (r) => <Cell mono sub={r.note} title={r.value}>{vendorOf(r.value) ? <Brand name={vendorOf(r.value)}>{r.value}</Brand> : r.value}</Cell>, width: 420 },
    { key: "s", header: "Found by", sort: (r) => r.source, render: (r) => <span className="small">{r.source}</span> },
    { key: "a", header: "Seen", sort: (r) => r.at, render: (r) => <Ago at={r.at} /> },
  ];
  return (
    <>
      <div className="callout info"><Icon name="bot" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>What recursive recon found beyond hosts and ports. These are leads, not inventory: review each and add real assets as seeds.</div></div>
      <DataTable rows={rows} columns={cols} rowKey={(r) => r.id} initialSort={{ key: "a", dir: "desc" }} pageSize={50} dense
        toolbar={<div className="ea-toolbar"><SearchInput value={q} onChange={setQ} placeholder="Value, note or source" />
          <FilterChip label="Kind" options={counts.map(([t, n]) => ({ value: t, label: reconLabel(t), count: n }))} selected={type} onChange={setType} />
          <span className="spacer" /><CopyMenu what="recon events" rows={() => rows.map((r) => ({ kind: r.type, value: r.value, note: r.note, source: r.source, at: r.at }))} /></div>}
        empty={<div className="ea-empty-sm">{recon.length ? "No events match." : "No recon events yet."}</div>} />
    </>
  );
}

/* ---------------------------------------------------------------- identities + leaked credentials */
export function IdentitiesTab() {
  const toast = useToast();
  const ids = useColl("identities").rows;
  const leaked = useColl("leaked").rows;
  const [q, setQ] = useState("");
  const [imp, setImp] = useState(false);
  const leakedSet = new Set(leaked.map((l) => l.account.toLowerCase()));
  const rows = ids.filter((i) => !q || `${i.value} ${i.source} ${i.context}`.toLowerCase().includes(q.toLowerCase()));
  const cols: Column<EaIdentity>[] = [
    { key: "v", header: "Identity", sort: (i) => i.value, render: (i) => <Cell mono sub={i.domain}>{i.value}</Cell>, width: 280 },
    { key: "p", header: "Privileged", sort: (i) => Number(i.privileged), render: (i) => i.privileged ? <span className="ea-pill bad">role account</span> : <span className="faint">—</span> },
    { key: "l", header: "Leaked", sort: (i) => Number(leakedSet.has(i.value.toLowerCase())), render: (i) => leakedSet.has(i.value.toLowerCase()) ? <span className="ea-pill bad">in breach data</span> : <span className="faint">—</span> },
    { key: "s", header: "Source", sort: (i) => i.source, render: (i) => <Cell sub={i.context}>{i.source}</Cell> },
    { key: "f", header: "First seen", sort: (i) => i.firstSeen, render: (i) => <span className="small">{agoShort(i.firstSeen)}</span> },
  ];
  const lcols: Column<LeakedCred>[] = [
    { key: "a", header: "Account", sort: (l) => l.account, render: (l) => <Cell mono>{l.account}</Cell>, width: 280 },
    { key: "s", header: "Breach / source", sort: (l) => l.source, render: (l) => <Cell>{l.source}</Cell> },
    { key: "d", header: "Breach date", sort: (l) => l.breachDate, render: (l) => <span className="small">{l.breachDate}</span> },
    { key: "f", header: "Imported", sort: (l) => l.firstSeen, render: (l) => <span className="small">{agoShort(l.firstSeen)}</span> },
  ];
  return (
    <>
      <div className="callout info"><Icon name="users" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>E-mail identities from OSINT and accounts from breach data you import. No passwords are stored — only the account, the breach name and its date. Reset and enforce MFA for every leaked account still in use.</div></div>
      <div className="ea-filters"><SearchInput value={q} onChange={setQ} placeholder="Address, source, context" /><span className="spacer" />
        <CopyMenu what="identities" rows={() => rows.map((i) => ({ identity: i.value, privileged: i.privileged, leaked: leakedSet.has(i.value.toLowerCase()), source: i.source, context: i.context, first_seen: i.firstSeen }))} /></div>
      <DataTable rows={rows} columns={cols} rowKey={(i) => i.id} initialSort={{ key: "l", dir: "desc" }} pageSize={15} />
      <div className="row"><h3 style={{ fontSize: 15 }}>Leaked credentials</h3><span className="small muted">{leaked.length} account(s)</span><span className="spacer" /><button className="btn sm" onClick={() => setImp(true)}><Icon name="upload" size={13} />Import breach data</button></div>
      <DataTable rows={leaked} columns={lcols} rowKey={(l) => l.id} initialSort={{ key: "f", dir: "desc" }} pageSize={10} empty={<div className="ea-empty-sm">No breach data imported.</div>} />
      {imp && <LeakImport onClose={() => setImp(false)} onDone={(n) => toast(`Imported ${n} account(s)`, "check")} />}
    </>
  );
}
export function LeakImport({ onClose, onDone }: { onClose: () => void; onDone: (n: number) => void }) {
  const [text, setText] = useState("");
  const [source, setSource] = useState("");
  const [date, setDate] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const parse = () => text.split(/\r?\n/).map((l) => l.split(/[,;:\t]/)[0].trim().toLowerCase()).filter((a) => /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/.test(a));
  const accounts = [...new Set(parse())];
  const go = async () => {
    if (!accounts.length) return setErr("No e-mail addresses found. Paste one account per line (anything after a comma or colon is ignored, so passwords are never kept).");
    if (!source.trim()) return setErr("Name the breach or source");
    const src = source.trim().replace(/[",\r\n]/g, " ");
    if (isRemote()) {
      setBusy(true);
      // the server takes CSV lines of account,source,breach_date
      const csv = accounts.map((a) => `${a},${src},${date}`).join("\n");
      const r = await easmFetch<{ ok: boolean; imported: number }>("/leaked/import", { method: "POST", body: { csv } });
      setBusy(false);
      if (!r.ok) return setErr(errText(r.error) || "Import failed");
      loadRemote("leaked");
      logEa("Imported breach data", `${r.data?.imported ?? accounts.length} account(s) from ${src}`);
      onDone(r.data?.imported ?? accounts.length); onClose(); return;
    }
    const existing = new Set(leakedSlice.get().map((l) => l.account));
    const add = accounts.filter((a) => !existing.has(a)).map((a, i) => ({ id: `lc-${Date.now()}-${i}`, account: a, domain: a.split("@")[1], source: src, breachDate: date || new Date().toISOString().slice(0, 10), firstSeen: new Date().toISOString() }));
    leakedSlice.set((l) => [...add, ...l]);
    logEa("Imported breach data", `${add.length} account(s) from ${src}`);
    onDone(add.length); onClose();
  };
  return (
    <Modal open onClose={onClose} title="Import breach data" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={busy} onClick={() => void go()}>{busy ? "Importing…" : `Import ${accounts.length || ""}`}</button></>}>
      <div className="row" style={{ gap: 10 }}>
        <Field label="Breach or source name"><input className="input" value={source} maxLength={120} onChange={(e) => setSource(e.target.value)} placeholder="e.g. Combolist 2024-05" /></Field>
        <Field label="Breach date (optional)"><input className="input" type="date" value={date} onChange={(e) => setDate(e.target.value)} /></Field>
      </div>
      <Field label="Accounts" hint="One per line. Only the e-mail address is kept; anything after , ; : or a tab is dropped before import."><textarea className="textarea mono" rows={8} value={text} onChange={(e) => setText(e.target.value)} placeholder={"alice@telecomsec.example\nbob@mytelco.example"} /></Field>
      <div className="row"><label className="btn sm"><Icon name="upload" size={13} />Load a file<input type="file" accept=".txt,.csv" style={{ display: "none" }} onChange={(e) => { const f = e.target.files?.[0]; if (!f) return; const r = new FileReader(); r.onload = () => setText(String(r.result ?? "")); r.readAsText(f); }} /></label><span className="small muted">{accounts.length} address(es) recognised</span></div>
      {err && <div className="small" style={{ color: "var(--crit)" }}>{err}</div>}
    </Modal>
  );
}

/* ---------------------------------------------------------------- ASN & whois */
export function AsnTab() {
  const toast = useToast();
  const targets = useColl("targets").rows;
  const [sp] = useSearchParams();
  const [asn, setAsn] = useState(sp.get("asn") ?? "AS64500");
  const [lob, setLob] = useState("lob-core");
  const [res, setRes] = useState<{ asn: string; holder: string; prefixes: { cidr: string; addresses: number }[] } | null>(null);
  const [pick, setPick] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const look = async () => {
    const m = asn.trim().match(/^as(?:n:?)?\s*(\d{1,10})$/i) ?? asn.trim().match(/^(\d{1,10})$/);
    if (!m) return setErr("Enter an AS number, e.g. AS64500");
    setErr(""); setBusy(true);
    if (isRemote()) {
      const r = await easmFetch<{ asn: string; holder: string; prefixes: string[] }>("/asn/resolve", { method: "POST", body: { asn: `AS${m[1]}` } });
      setBusy(false);
      if (!r.ok || !r.data) return setErr(r.error ?? "Lookup failed");
      setRes({ asn: r.data.asn, holder: r.data.holder, prefixes: r.data.prefixes.map((c) => ({ cidr: c, addresses: 2 ** (32 - Number(c.split("/")[1] ?? 32)) })) });
    } else {
      setBusy(false);
      setRes({ asn: `AS${m[1]}`, holder: m[1] === "64500" ? "TELECOMSEC-EXAMPLE (demo)" : `EXAMPLE-NET-${m[1]} (demo)`, prefixes: asnPrefixes(`AS${m[1]}`) });
    }
    setPick([]);
  };
  const covered = (c: string) => scopeOverlap(c, "external", lob, targets).covering[0];
  const add = async () => {
    const r = await addTarget({ label: "", value: res!.asn, owner: currentUser(), lob, tags: ["asn"], scheduleMinutes: 10080, maxIps: 4096, profile: "standard", surface: "external", note: "", autoscan: false, cidrs: pick, scan: [] });
    toast(r.message, r.ok ? "check" : "alert"); if (r.ok) setPick([]);
  };
  return (
    <div className="ea-grid-2-1">
      <div className="card"><div className="card-head"><h3>Announced prefixes</h3></div><div className="card-body col" style={{ gap: 12 }}>
        <div className="row wrap">
          <input className="input" style={{ maxWidth: 220 }} value={asn} onChange={(e) => setAsn(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void look(); }} placeholder="AS64500" aria-label="AS number" />
          <ESelect value={lob} onChange={setLob} options={eaLobs().map((l) => ({ value: l.id, label: l.name }))} />
          <button className="btn primary" disabled={busy} onClick={() => void look()}><Icon name="search" size={14} />{busy ? "Looking up…" : "Look up"}</button>
        </div>
        {err && <div className="small" style={{ color: "var(--crit)" }}>{err}</div>}
        {res && <>
          <div className="small"><b>{res.asn}</b> · {res.holder} · {res.prefixes.length} IPv4 prefix(es)</div>
          <div className="ea-tbl-scroll"><table className="tbl"><thead><tr><th style={{ width: 36 }} /><th>Prefix</th><th>Addresses</th><th>Coverage</th></tr></thead><tbody>
            {res.prefixes.map((p) => { const c = covered(p.cidr); return (
              <tr key={p.cidr}><td><input type="checkbox" className="checkbox" disabled={!!c} checked={pick.includes(p.cidr)} onChange={() => setPick((x) => (x.includes(p.cidr) ? x.filter((y) => y !== p.cidr) : [...x, p.cidr]))} aria-label={`Select ${p.cidr}`} /></td>
                <td className="mono">{p.cidr}</td><td className="mono">{fmtN(p.addresses)}</td><td>{c ? <span className="ea-pill live" title={c.value}>covered by {c.label}</span> : <span className="ea-pill demo">not in scope</span>}</td></tr>
            ); })}
          </tbody></table></div>
          <div className="row"><button className="btn primary" disabled={!pick.length} onClick={() => void add()}><Icon name="plus" size={14} />Add {pick.length || ""} as seeds</button><span className="small muted">Adds them to Scope paused for scanning until their schedule is due.</span></div>
        </>}
      </div></div>
      <div className="card"><div className="card-head"><h3>Why look up an ASN</h3></div><div className="card-body small col" style={{ gap: 8, color: "var(--ink-2)" }}>
        <div>Operators usually announce more address space than any single team tracks. Comparing BGP announcements with your seeds shows ranges nobody scans.</div>
        <div>Prefixes already inside a seed are greyed out. Lookups are passive (RIPEstat on the server); nothing is scanned until you add and scan a seed.</div>
      </div></div>
    </div>
  );
}
