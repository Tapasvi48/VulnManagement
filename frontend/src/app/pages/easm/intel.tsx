import { currentUser } from "../../data/core";
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { DataTable, SearchInput, Modal, Field, Seg, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { eaLobs, defaultEaLob } from "../../data/easm";
import {
  dnsSlice, candidatesSlice, leakedSlice, asnPrefixes, logEa, targetsSlice, scopeOverlap,
  type EaDns, type AttributionCandidate, type EaIdentity, type LeakedCred, type ReconEvent,
} from "../../data/easm";
import { isRemote, easmFetch } from "../../live/easm";
import { useColl } from "./store";
import { Cell, ESelect, CopyMenu, LobTag, agoShort, fmtN, Brand, vendorOf } from "./common";
import { decideCandidate, addTarget } from "./actions";

/* ---------------------------------------------------------------- DNS */
export function DnsTab() {
  const [sp] = useSearchParams();
  const dns = dnsSlice.use();
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [type, setType] = useState("");
  const rows = dns.filter((d) => (!type || d.type === type) && (!q || `${d.host} ${d.value}`.toLowerCase().includes(q.toLowerCase())));
  const domains = useColl("domains").rows;
  const mailIssues = domains.map((d) => {
    const txt = dns.filter((x) => x.type === "TXT" && (x.host === d.domain || x.host === `_dmarc.${d.domain}`));
    const spf = txt.find((x) => x.value.startsWith("v=spf1"));
    const dmarc = txt.find((x) => x.value.startsWith("v=DMARC1"));
    return { d: d.domain, spf: spf ? (spf.value.includes("~all") ? "soft-fail (~all)" : "ok") : "missing", dmarc: dmarc ? (dmarc.value.includes("p=none") ? "monitor only" : "enforced") : "missing" };
  });
  const cols: Column<EaDns>[] = [
    { key: "h", header: "Name", sort: (d) => d.host, render: (d) => <Cell mono>{d.host}</Cell>, width: 280 },
    { key: "t", header: "Type", sort: (d) => d.type, render: (d) => <span className="tag mono">{d.type}</span> },
    { key: "v", header: "Value", render: (d) => <Cell mono title={d.value}>{d.value}</Cell>, width: 380 },
    { key: "seen", header: "Last seen", sort: (d) => d.lastSeen, render: (d) => <span className="small">{agoShort(d.lastSeen)}</span> },
  ];
  return (
    <div className="ea-grid-2-1">
      <div className="col" style={{ gap: 12, minWidth: 0 }}>
        <div className="ea-filters">
          <SearchInput value={q} onChange={setQ} placeholder="Name or value" />
          <Seg size="sm" value={type || "all"} onChange={(v) => setType(v === "all" ? "" : v)} options={["all", "A", "CNAME", "MX", "TXT", "NS"].map((t) => ({ value: t, label: t === "all" ? "All" : t }))} />
          <span className="spacer" /><CopyMenu what="DNS records" rows={() => rows.map((d) => ({ name: d.host, type: d.type, value: d.value, last_seen: d.lastSeen }))} />
        </div>
        <DataTable rows={rows} columns={cols} rowKey={(d) => d.id} initialSort={{ key: "h", dir: "asc" }} />
      </div>
      <div className="card"><div className="card-head"><h3>Mail authentication</h3></div><div className="card-body col" style={{ gap: 10 }}>
        {mailIssues.map((m) => (
          <div key={m.d} className="col" style={{ gap: 4 }}>
            <span className="mono small strong">{m.d}</span>
            <span className="row small" style={{ gap: 6 }}>SPF <span className={`ea-pill ${m.spf === "ok" ? "live" : m.spf === "missing" ? "bad" : "demo"}`}>{m.spf}</span> DMARC <span className={`ea-pill ${m.dmarc === "enforced" ? "live" : m.dmarc === "missing" ? "bad" : "demo"}`}>{m.dmarc}</span></span>
          </div>
        ))}
        <div className="small muted">Missing or soft SPF/DMARC lets anyone send mail that looks like it came from your brand domains.</div>
      </div></div>
    </div>
  );
}

/* ---------------------------------------------------------------- attribution review */
export function AttributionTab() {
  const toast = useToast();
  const cands = useColl("candidates").rows;
  const [st, setSt] = useState<"pending" | "accepted" | "rejected" | "all">("pending");
  const rows = cands.filter((c) => st === "all" || c.status === st).sort((a, b) => b.confidence - a.confidence);
  const decide = async (c: AttributionCandidate, s: "accepted" | "rejected") => {
    const r = await decideCandidate(c.id, s);
    if (r.ok && s === "accepted" && !isRemote() && (c.kind === "domain" || c.kind === "netblock" || c.kind === "ip")) {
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

/* ---------------------------------------------------------------- recon (BBOT) */
const RECON_LABEL: Record<ReconEvent["type"], { l: string; icon: string }> = {
  CODE_REPOSITORY: { l: "Code repositories", icon: "git" }, STORAGE_BUCKET: { l: "Storage buckets", icon: "database" }, SOCIAL: { l: "Social profiles", icon: "users" },
  MOBILE_APP: { l: "Mobile apps", icon: "phone" }, AZURE_TENANT: { l: "Cloud tenants", icon: "cloud" }, EMAIL_ADDRESS: { l: "E-mail addresses", icon: "mail" }, DNS_NAME_SISTER: { l: "Sister domains", icon: "globe" },
};
export function ReconTab() {
  const recon = useColl("recon").rows;
  const groups = useMemo(() => [...recon.reduce((m, r) => m.set(r.type, [...(m.get(r.type) ?? []), r]), new Map<ReconEvent["type"], ReconEvent[]>())], [recon]);
  return (
    <>
      <div className="callout info"><Icon name="bot" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>What recursive recon (BBOT) found beyond hosts and ports. These are leads, not inventory: review each and add real assets as seeds. BBOT runs only when enabled in Settings → Engines.</div></div>
      {!recon.length && <div className="card"><div className="ea-empty-sm">No recon events yet.</div></div>}
      <div className="ea-cats">
        {groups.map(([type, list]) => (
          <section key={type} className="card ea-cat" style={{ cursor: "default" }}>
            <div className="row" style={{ gap: 8 }}><Icon name={RECON_LABEL[type].icon} size={16} /><b className="grow">{RECON_LABEL[type].l}</b><span className="mono">{list.length}</span></div>
            {list.map((r) => (
              <div key={r.id} className="col" style={{ gap: 2, borderTop: "1px solid var(--line)", paddingTop: 8 }}>
                <span className="mono small ellipsis" title={r.value}>{vendorOf(r.value) ? <Brand name={vendorOf(r.value)}>{r.value}</Brand> : r.value}</span>
                <span className="small" style={{ color: "var(--ink-2)" }}>{r.note}</span>
                <span className="xs faint">{r.source} · {agoShort(r.at)}</span>
              </div>
            ))}
          </section>
        ))}
      </div>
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
  const [err, setErr] = useState("");
  const parse = () => text.split(/\r?\n/).map((l) => l.split(/[,;:\t]/)[0].trim().toLowerCase()).filter((a) => /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/.test(a));
  const accounts = parse();
  const go = async () => {
    if (!accounts.length) return setErr("No e-mail addresses found. Paste one account per line (anything after a comma or colon is ignored, so passwords are never kept).");
    if (!source.trim()) return setErr("Name the breach or source");
    if (isRemote()) { const r = await easmFetch("/leaked/import", { method: "POST", body: { source, accounts } }); if (!r.ok) return setErr(r.error ?? "Import failed"); }
    const existing = new Set(leakedSlice.get().map((l) => l.account));
    const add = [...new Set(accounts)].filter((a) => !existing.has(a)).map((a, i) => ({ id: `lc-${Date.now()}-${i}`, account: a, domain: a.split("@")[1], source: source.trim(), breachDate: new Date().toISOString().slice(0, 10), firstSeen: new Date().toISOString() }));
    leakedSlice.set((l) => [...add, ...l]);
    logEa("Imported breach data", `${add.length} account(s) from ${source}`);
    onDone(add.length); onClose();
  };
  return (
    <Modal open onClose={onClose} title="Import breach data" footer={<><div className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={() => void go()}>Import {accounts.length || ""}</button></>}>
      <Field label="Breach or source name"><input className="input" value={source} maxLength={120} onChange={(e) => setSource(e.target.value)} placeholder="e.g. Combolist 2024-05" /></Field>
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
